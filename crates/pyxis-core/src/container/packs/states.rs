//! Roots, and which states of a pack vault there are.
//!
//! Every save adds a root and none is ever changed, so a folder has many of
//! them. A root **counts** if its index can be read. It has been **replaced**
//! if another one that counts has seen its save (the change stamps say so).
//! What is left are the current states: one, or several if devices saved
//! without knowing of each other. The one with the greatest generation is
//! opened.
//!
//! A file whose data has not arrived does not keep a root from counting. If
//! it did, one lost pack would hide every later change of the vault for ever.

use super::{
    MAX_PACK_PAGES, PackId, PackSource, Packs, ROOT_ENDING, ROOT_LEN, ROOTS_DIR, RootId, file_name,
    list_files, side_by_side, table,
};
use crate::container::merge::take_in;
use crate::container::read::PageSource;
use crate::container::stamps::{Dot, SeenWriter};
use crate::container::{
    Container, ContainerError, Disk, IndexReader, KIND_ROOT, LogicalIndex, MAX_INDEX_BYTES,
    Opening, PackState, PageRef, decode_index, index_room, open_page, pages_for_bytes,
    payload_size, read_at, seal_page,
};
use crate::vault::{ContainerParams, EntryId, VaultKey};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const ROOT_MAGIC: &[u8; 4] = b"PXRT";
const ROOT_VERSION: u8 = 1;
const MAX_EXTENTS: usize = 128;

/// What a root file says: one save.
#[derive(Clone, Default)]
pub(super) struct Root {
    pub(super) id: RootId,
    pub(super) generation: u64,
    /// In seconds since 1970, by the clock of the device that saved it.
    pub(super) saved_at: i64,
    /// The stamp of this save. No other root has it.
    pub(super) stamp: Dot,
    pub(super) index_len: u32,
    pub(super) index_pages: Vec<PageRef>,
}

/// Of the size of a root, for sealing and opening one.
fn root_params(params: &ContainerParams) -> ContainerParams {
    ContainerParams {
        page_size: ROOT_LEN,
        ..params.clone()
    }
}

impl Root {
    /// The file.
    pub(super) fn seal(
        &self,
        key: &VaultKey,
        params: &ContainerParams,
    ) -> Result<Vec<u8>, ContainerError> {
        let mut plain = Vec::with_capacity(ROOT_LEN as usize);
        plain.extend_from_slice(ROOT_MAGIC);
        plain.push(ROOT_VERSION);
        plain.extend_from_slice(&params.vault_id);
        plain.extend_from_slice(&self.generation.to_le_bytes());
        plain.extend_from_slice(&self.saved_at.to_le_bytes());
        plain.extend_from_slice(&self.stamp.writer);
        plain.extend_from_slice(&self.stamp.count.to_le_bytes());
        plain.extend_from_slice(&self.index_len.to_le_bytes());
        let runs: Vec<&[PageRef]> = table::extents(&self.index_pages).collect();
        plain.extend_from_slice(&(runs.len() as u32).to_le_bytes());
        for run in &runs {
            plain.extend_from_slice(&run[0].instance);
            plain.extend_from_slice(&run[0].index.to_le_bytes());
            plain.extend_from_slice(&(run.len() as u32).to_le_bytes());
        }
        if runs.len() > MAX_EXTENTS {
            return Err(ContainerError::InvalidInput(
                "the directory of this vault is too large",
            ));
        }
        plain.resize(payload_size(ROOT_LEN) as usize, 0);
        let params = root_params(params);
        seal_page(key, &params, KIND_ROOT, 0, &self.id, &plain, &mut None)
    }

    fn open(
        id: RootId,
        key: &VaultKey,
        params: &ContainerParams,
        envelope: &[u8],
    ) -> Result<Root, ContainerError> {
        const SHORT: ContainerError = ContainerError::Damaged("a root is damaged");
        let plain = open_page(key, &root_params(params), KIND_ROOT, 0, &id, envelope)?;
        let mut r = IndexReader {
            data: &plain,
            pos: 0,
        };
        if r.take(4)? != ROOT_MAGIC {
            return Err(SHORT);
        }
        match r.take(1)?[0] {
            ROOT_VERSION => {}
            v if v > ROOT_VERSION => return Err(ContainerError::UnsupportedFormat("root")),
            _ => return Err(SHORT),
        }
        if r.take(16)? != params.vault_id {
            return Err(ContainerError::Damaged("a root belongs to another vault"));
        }
        let generation = u64::from_le_bytes(r.take_array()?);
        let saved_at = i64::from_le_bytes(r.take_array()?);
        let stamp = Dot {
            writer: r.take_array()?,
            count: r.u32()?,
        };
        let index_len = r.u32()?;
        let n_extents = r.u32()? as usize;
        if stamp.count == 0
            || index_len as usize > MAX_INDEX_BYTES
            || !(1..=MAX_EXTENTS).contains(&n_extents)
        {
            return Err(SHORT);
        }
        let mut index_pages = Vec::new();
        for _ in 0..n_extents {
            let instance = r.take_array()?;
            let (first, count) = (r.u32()?, r.u32()?);
            let end = first.saturating_add(count);
            if count == 0 || end > MAX_PACK_PAGES {
                return Err(SHORT);
            }
            index_pages.extend((first..end).map(|index| PageRef { index, instance }));
        }
        let room = index_room(params.page_size) as u32;
        if pages_for_bytes(room, u64::from(index_len))? as usize != index_pages.len()
            || plain[r.pos..].iter().any(|byte| *byte != 0)
        {
            return Err(SHORT);
        }
        Ok(Root {
            id,
            generation,
            saved_at,
            stamp,
            index_len,
            index_pages,
        })
    }

    /// Which of the current states is opened: the greatest.
    pub(super) fn rank(&self) -> (u64, Dot) {
        (self.generation, self.stamp)
    }

    /// Whether a state with these writers has seen this save.
    pub(super) fn is_replaced_by(&self, writers: &[SeenWriter]) -> bool {
        writers
            .iter()
            .any(|w| w.id == self.stamp.writer && self.stamp.count <= w.last)
    }

    pub(super) fn read_index(
        &self,
        disk: &Disk,
        key: &VaultKey,
        params: &ContainerParams,
    ) -> Result<LogicalIndex, ContainerError> {
        let pages = PageSource {
            disk,
            key,
            params,
            repair: None,
        };
        let blob = pages.index_blob(&self.index_pages)?;
        if blob.len() != self.index_len as usize {
            return Err(ContainerError::Damaged("an index has the wrong length"));
        }
        let index = decode_index(params, self.generation, &self.index_pages, &blob)?;
        let is_last = (index.stamps.writers.iter())
            .any(|w| w.id == self.stamp.writer && w.last == self.stamp.count);
        if !is_last {
            return Err(ContainerError::Damaged("a root has the wrong stamp"));
        }
        Ok(index)
    }
}

/// A state of the vault that can be opened.
pub(crate) struct State {
    pub(super) root: Root,
    pub(crate) index: LogicalIndex,
}

impl State {
    /// The state with this root, whether another one has replaced it or not.
    pub(crate) fn read(
        disk: &Disk,
        id: RootId,
        key: &VaultKey,
        params: &ContainerParams,
    ) -> Result<State, ContainerError> {
        let root = disk.packs()?.read_root(id, key, params)?;
        let index = root.read_index(disk, key, params)?;
        Ok(State { root, index })
    }

    pub(crate) fn id(&self) -> RootId {
        self.root.id
    }

    pub(crate) fn generation(&self) -> u64 {
        self.root.generation
    }
}

pub(crate) struct States {
    /// Those that no other one has replaced, the one to open first.
    pub(crate) current: Vec<State>,
    pub(super) replaced: Vec<Root>,
    /// Roots that cannot be read: they are not completely here yet, or they
    /// are damaged.
    pub(crate) unread: Vec<RootId>,
}

/// Reads which states the vault has. `disk` must be packs.
pub(crate) fn read_states(
    disk: &Disk,
    key: &VaultKey,
    params: &ContainerParams,
    opening: &Opening<'_>,
) -> Result<States, ContainerError> {
    let packs = disk.packs()?;
    let mut states = States {
        current: Vec::new(),
        replaced: Vec::new(),
        unread: Vec::new(),
    };
    let mut roots = Vec::new();
    let files = list_files(&packs.dir.join(ROOTS_DIR), ROOT_ENDING)?;
    let read = packs.read_roots(&files, key, params, opening)?;
    for ((id, _), root) in files.into_iter().zip(read) {
        match root {
            Ok(root) => roots.push(root),
            Err(e @ ContainerError::UnsupportedFormat(_)) => return Err(e),
            Err(_) => states.unread.push(id),
        }
    }
    let mut without_index = Vec::new();
    // A state mostly has a greater generation than those it replaced.
    roots.sort_by_key(|root| std::cmp::Reverse(root.rank()));
    for root in roots {
        opening.check()?;
        let is_replaced = (states.current.iter())
            .any(|newer: &State| root.is_replaced_by(&newer.index.stamps.writers));
        if is_replaced {
            states.replaced.push(root);
            continue;
        }
        match root.read_index(disk, key, params) {
            Ok(index) => {
                // Not if they got into it through a copy of the vault with
                // another layout.
                let writers = &index.stamps.writers;
                let replaced =
                    (states.current).extract_if(.., |state| state.root.is_replaced_by(writers));
                states.replaced.extend(replaced.map(|state| state.root));
                states.current.push(State { root, index });
            }
            // It may be the newest state: that one is not to be passed over
            // because a server does not answer.
            Err(e @ (ContainerError::UnsupportedFormat(_) | ContainerError::Unreachable)) => {
                return Err(e);
            }
            Err(_) => without_index.push(root),
        }
    }
    // Of a state that was replaced, nothing more is needed. If its root could
    // not be deleted, its packs may have been.
    for root in without_index {
        let is_replaced =
            (states.current.iter()).any(|state| root.is_replaced_by(&state.index.stamps.writers));
        if is_replaced {
            states.replaced.push(root);
        } else {
            states.unread.push(root.id);
        }
    }
    Ok(states)
}

impl Packs {
    /// Reads these roots: (id, length of the file). There is one for every save
    /// of the last month. On a server, each of them takes several round trips.
    fn read_roots(
        &self,
        files: &[(RootId, u64)],
        key: &VaultKey,
        params: &ContainerParams,
        opening: &Opening<'_>,
    ) -> Result<Vec<Result<Root, ContainerError>>, ContainerError> {
        let done = AtomicU64::new(0);
        let roots = side_by_side(files, |(id, len)| {
            opening.check()?;
            let root = if *len == u64::from(ROOT_LEN) {
                self.read_root(*id, key, params)
            } else {
                Err(ContainerError::NotHere)
            };
            let done = done.fetch_add(1, Ordering::Relaxed) + 1;
            (opening.progress)(done, files.len() as u64);
            Ok(root)
        });
        roots.into_iter().collect()
    }

    fn read_root(
        &self,
        id: RootId,
        key: &VaultKey,
        params: &ContainerParams,
    ) -> Result<Root, ContainerError> {
        let file = File::open(self.root_path(&id))?;
        Root::open(id, key, params, &read_at(&file, 0, ROOT_LEN)?)
    }

    /// These are the other current states. Those that `index`, the open one,
    /// has all of already are not to be merged any more.
    fn add_others(&mut self, index: &mut LogicalIndex, others: Vec<State>) {
        (self.others).extend(others.iter().map(|other| other.root.clone()));
        for other in others {
            take_in(index, &other.index, self);
        }
    }

    /// One of the other current states.
    pub(crate) fn read_other(
        disk: &Disk,
        file: &Path,
        key: &VaultKey,
        params: &ContainerParams,
    ) -> Result<State, ContainerError> {
        let packs = disk.packs()?;
        let root = (packs.others.iter())
            .find(|root| packs.root_path(&root.id) == file)
            .ok_or(ContainerError::NotFound)?;
        Ok(State {
            root: root.clone(),
            index: root.read_index(disk, key, params)?,
        })
    }
}

/// How much of a pack vault has arrived in this folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncState {
    /// Saves that cannot be read yet. They may hold newer changes.
    pub unread: usize,
    /// Other current states of the vault, to be merged into the open one.
    pub others: usize,
    /// Files whose data is still being synced, or lost.
    pub missing: Vec<EntryId>,
}

/// A current state of the vault that is not the open one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherState {
    /// Its root.
    pub file: PathBuf,
    /// In seconds since 1970, by the clock of the device that saved it.
    pub saved_at: i64,
}

impl SyncState {
    pub fn is_complete(&self) -> bool {
        self.unread == 0 && self.others == 0 && self.missing.is_empty()
    }
}

impl Container {
    /// Opens the newest state of a pack vault that can be read. Its packs are
    /// in `source`, or in the folder. When `read_only` is true, no writes or
    /// deletions are permitted.
    pub(in crate::container) fn open_packs(
        dir: &Path,
        params: ContainerParams,
        key: VaultKey,
        source: Option<Arc<dyn PackSource>>,
        read_only: bool,
        opening: &Opening<'_>,
    ) -> Result<Container, ContainerError> {
        let mut disk = Disk::Packs(Packs::new(dir));
        let is_view_only = read_only || source.is_some();
        if let Some(source) = source {
            disk.packs_mut()?.read_from(source);
        }
        if read_only {
            disk.packs_mut()?.set_read_only();
        }
        let mut states = read_states(&disk, &key, &params, opening)?;
        if states.current.is_empty() {
            return Err(ContainerError::NotSynced);
        }
        let State { root, mut index } = states.current.remove(0);
        index.stamps.forget_old_writers();
        let packs = disk.packs_mut()?;
        packs.root = root.clone();
        packs.replaced = states.replaced;
        packs.unread = states.unread;
        packs.add_others(&mut index, states.current);
        Ok(Container {
            read_only: is_view_only,
            generation: root.generation,
            index,
            index_pages: root.index_pages,
            ..Container::on(dir, disk, key, params)
        })
    }

    /// The other current states of a pack vault.
    /// [`OtherCopy::open_state`](crate::container::OtherCopy::open_state)
    /// takes their files.
    pub fn other_states(&self) -> Vec<OtherState> {
        let Disk::Packs(packs) = &self.disk else {
            return Vec::new();
        };
        (packs.others.iter())
            .map(|root| OtherState {
                file: packs.root_path(&root.id),
                saved_at: root.saved_at,
            })
            .collect()
    }

    /// Looks which states of a pack vault have arrived since it was opened, or
    /// since the last look. The open state stays the one it is: a newer one is
    /// one of the [`other_states`](Self::other_states).
    pub fn look_for_states(&mut self) -> Result<(), ContainerError> {
        let Disk::Packs(packs) = &self.disk else {
            return Ok(());
        };
        let known: HashSet<RootId> = [&packs.others, &packs.absorbed, &packs.replaced]
            .into_iter()
            .flatten()
            .chain([&packs.root])
            .map(|root| root.id)
            .collect();
        let here = list_files(&packs.dir.join(ROOTS_DIR), ROOT_ENDING)?;
        if packs.unread.is_empty() && here.iter().all(|(id, _)| known.contains(id)) {
            return Ok(());
        }
        let mut states = read_states(&self.disk, &self.key, &self.params, &Opening::default())?;
        let writers = &self.index.stamps.writers;
        let packs = self.disk.packs_mut()?;
        (states.current)
            .retain(|State { root, .. }| root.id != packs.root.id && !root.is_replaced_by(writers));
        packs.others.clear();
        packs.replaced = states.replaced;
        packs.unread = states.unread;
        packs.add_others(&mut self.index, states.current);
        Ok(())
    }

    /// What the sync app still has to bring, as far as this vault can tell.
    /// `None` if it is not one of packs. Which roots there are is from the
    /// last [`look_for_states`](Self::look_for_states), or from when the
    /// vault was opened, and which packs there are from now.
    pub fn sync_state(&self) -> Result<Option<SyncState>, ContainerError> {
        let Disk::Packs(packs) = &self.disk else {
            return Ok(None);
        };
        Ok(Some(SyncState {
            unread: packs.unread.len(),
            others: packs.others.len(),
            missing: packs.missing(self.params.page_size, &self.index)?,
        }))
    }
}

impl Packs {
    /// The files that cannot be read completely, because a pack is not here.
    pub(crate) fn missing(&self, page_size: u32, index: &LogicalIndex) -> io::Result<Vec<EntryId>> {
        let here: HashMap<_, _> = self.list_packs(page_size)?.into_iter().collect();
        let missing: HashSet<_> = (index.packs.list.iter())
            .filter(|p| p.state == PackState::InUse && here.get(&p.id) != Some(&p.pages))
            .map(|p| p.id)
            .collect();
        if missing.is_empty() {
            return Ok(Vec::new());
        }
        let is_missing = |page: &PageRef| missing.contains(&page.instance);
        Ok((index.entries.iter())
            .filter(|e| e.pages.iter().any(is_missing))
            .map(|e| e.id)
            .collect())
    }

    /// [`ContainerError::NotHere`] unless the packs of all these pages are
    /// completely here.
    pub(crate) fn check_here(
        &self,
        page_size: u32,
        index: &LogicalIndex,
        pages: &[PageRef],
    ) -> Result<(), ContainerError> {
        let needed: HashSet<PackId> = pages.iter().map(|p| p.instance).collect();
        let here: Option<HashMap<PackId, u64>> =
            (self.source.as_ref()).map(|source| source.packs().into_iter().collect());
        for pack in index.packs.list.iter().filter(|p| needed.contains(&p.id)) {
            let len = u64::from(pack.pages) * u64::from(page_size);
            match &here {
                Some(here) if here.get(&pack.id) == Some(&len) => {}
                Some(_) => return Err(ContainerError::NotHere),
                None => check_file_here(&self.pack_path(&pack.id), len)?,
            }
        }
        Ok(())
    }

    /// [`ContainerError::NotHere`] unless the root of the state that is open
    /// is here.
    pub(crate) fn check_root_here(&self) -> Result<(), ContainerError> {
        check_file_here(&self.root_path(&self.root.id), u64::from(ROOT_LEN))
    }

    pub(super) fn write_root(
        &self,
        root: &Root,
        key: &VaultKey,
        params: &ContainerParams,
    ) -> Result<(), ContainerError> {
        let bytes = root.seal(key, params)?;
        // The copy first, if it is one: a root that is only here is deleted
        // when the copy is brought up to date.
        self.write_new(ROOTS_DIR, &file_name(&root.id, ROOT_ENDING), &bytes)?;
        self.send_root(&root.id, &bytes)
    }
}

fn check_file_here(path: &Path, len: u64) -> Result<(), ContainerError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.len() == len => Ok(()),
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
        _ => Err(ContainerError::NotHere),
    }
}
