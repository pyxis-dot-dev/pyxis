//! The pack layout: a vault of many files that are written once.
//!
//! In the usual layout every save changes a few pages of `vault.pxc`. A sync
//! app then uploads much or all of a large file again, and two devices that
//! save at the same time get a conflict over it. Here each save makes new
//! files instead and never changes an old one:
//!
//! ```text
//! packs/<id>.pxp    16 to 256 pages with data, the index, or only dummies
//! roots/<id>.pxr    one per save: where its index is
//! ```
//!
//! A save writes its packs first and its root last. So whichever of the files
//! have arrived on another device, a root there either leads to a complete
//! index or does not count yet. Which root to open, and what to do with two
//! that do not know of each other, is in `packs/states.rs`; saving is in
//! `packs/save.rs`.
//!
//! The pages themselves are the same as in `vault.pxc`, with the number of
//! the page in its pack as the location and the pack id as the instance.
//! See `docs/FORMAT.md` §4.5.

use super::stamps::SeenWriter;
use super::{
    ContainerError, KIND_DUMMY, LogicalIndex, PageRef, payload_size, read_at, seal_dummy_pages,
    seal_page_into,
};
use crate::cipher::FILE_RANDOM_LEN;
use crate::store;
use crate::vault::{ContainerParams, VaultKey};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

mod clean;
mod place;
mod save;
mod source;
mod states;
mod table;
mod target;
#[cfg(test)]
pub(crate) mod tests;
mod tidy;

pub use clean::{CleanupPlan, Expired};
pub use place::{PackPlace, root_name};
pub(super) use save::{MAX_PAGES_TO_FILL, too_large};
pub use source::{Ahead, PackPage, PackSource, SourceError, is_root_name, pack_id, pack_name};
pub use states::{OtherState, SyncState};
pub(super) use states::{State, read_states};
pub(super) use table::{
    MAX_PAGES, check_page_use, decode_extents, encode_extents, list_len, max_list_len, table_len,
};
pub(crate) use table::{PackInfo, PackState, PackTable};
pub use target::PackTarget;

/// The random name of a pack, and the instance of all its pages.
pub(crate) type PackId = [u8; 16];
pub(crate) type RootId = [u8; 16];

pub(crate) const MAX_PACK_PAGES: u32 = 256;
pub(crate) const MIN_PACK_PAGES: u32 = 16;
/// The page size of a new pack vault: a pack has 1 to 16 MiB, and the vault
/// at most 1 TiB.
pub const PACK_PAGE_SIZE: u32 = 64 * 1024;
/// The largest one, for a vault of at most 4 TiB. A pack then has 4 to 64 MiB.
/// It is put together in memory.
pub const MAX_PACK_PAGE_SIZE: u32 = 256 * 1024;
/// What the header of a pack vault has as page count, which means nothing.
pub(crate) const PACK_PAGE_COUNT: u32 = 8;

pub const PACKS_DIR: &str = "packs";
pub const ROOTS_DIR: &str = "roots";
/// Length of a root file, whatever the page size of the vault is.
pub const ROOT_LEN: u32 = 4096;
const PACK_ENDING: &str = "pxp";
const ROOT_ENDING: &str = "pxr";
/// Pack files that stay open for reading.
const MAX_HANDLES: usize = 16;

/// The files of a pack vault, and the packs that are being written.
pub(crate) struct Packs {
    /// The vault folder.
    dir: PathBuf,
    /// Where the packs are, if they are not in that folder. The vault can't be
    /// changed then, unless `place` says how.
    source: Option<Arc<dyn PackSource>>,
    /// The same, if new files can be written there.
    place: Option<Arc<dyn PackPlace>>,
    /// Opened strictly read-only (e.g. a USB drive on Android TV; no lock, zero writes).
    read_only: bool,
    /// Where new packs go, if not to that folder.
    target: Option<Arc<dyn PackTarget>>,
    /// The packs that were read last, the latest at the end.
    handles: Mutex<Vec<(PackId, Arc<File>)>>,
    /// What the change that is being made has written.
    draft: Draft,
    /// What the open streams have written, by their number. Each has packs of
    /// its own: a pack that a root lists may get deleted a while after the
    /// last file in it that the root knows of.
    streams: BTreeMap<u64, Draft>,
    /// The ids for the next new packs, if they are settled already.
    next_ids: VecDeque<PackId>,
    /// Padding that no root needs any more and that is still to be deleted.
    surplus: Vec<PackId>,
    /// The root of the state that is open.
    root: states::Root,
    /// The other current states, saved by devices that did not know of it.
    others: Vec<states::Root>,
    /// Those that the open state stands for as well, but only here: it was
    /// not saved since.
    absorbed: Vec<states::Root>,
    /// Those that a saved state has replaced.
    replaced: Vec<states::Root>,
    /// Roots that could not be read.
    unread: Vec<RootId>,
    /// Generations up to this one are taken by states that a save replaces.
    floor: u64,
    /// The vault is still being made, and no other device has seen it. It may
    /// have no `vault.pxh` yet.
    is_unseen: bool,
}

/// Packs that no root lists yet.
#[derive(Default)]
struct Draft {
    /// The pack that takes the next page.
    filling: Option<Filling>,
    /// Those that are complete: (id, pages).
    written: Vec<(PackId, u32)>,
    /// One could not be written. There may be files of which some pages were
    /// in it, so nothing of all this may be saved.
    is_lost: bool,
}

impl Draft {
    fn has(&self, id: &PackId) -> bool {
        self.filling.as_ref().is_some_and(|pack| pack.id == *id)
            || self.written.iter().any(|(written, _)| written == id)
    }
}

/// A pack that is not full yet. Only ciphertext.
struct Filling {
    id: PackId,
    pages: u32,
    bytes: Vec<u8>,
}

impl Packs {
    pub(super) fn new(dir: &Path) -> Box<Packs> {
        Box::new(Packs {
            dir: dir.to_path_buf(),
            source: None,
            place: None,
            read_only: false,
            target: None,
            handles: Mutex::new(Vec::new()),
            draft: Draft::default(),
            streams: BTreeMap::new(),
            next_ids: VecDeque::new(),
            surplus: Vec::new(),
            root: states::Root::default(),
            others: Vec::new(),
            absorbed: Vec::new(),
            replaced: Vec::new(),
            unread: Vec::new(),
            floor: 0,
            is_unseen: false,
        })
    }

    /// For a vault that has no `vault.pxh` yet.
    pub(super) fn for_new_vault(dir: &Path) -> Box<Packs> {
        let mut packs = Packs::new(dir);
        packs.is_unseen = true;
        packs
    }

    pub(super) fn set_unseen(&mut self, unseen: bool) {
        self.is_unseen = unseen;
    }

    /// The same files, for reading only.
    pub(super) fn reader(&self) -> Box<Packs> {
        let mut packs = Packs::new(&self.dir);
        packs.source.clone_from(&self.source);
        packs.read_only = self.read_only;
        packs
    }

    /// `index`, the one that is open, now stands for the state `other` as
    /// well: it has the same files, and has seen the same changes. The next
    /// save replaces both.
    pub(super) fn absorb(&mut self, index: &mut LogicalIndex, other: &LogicalIndex) {
        let known = index.packs.numbers();
        for pack in &other.packs.list {
            if let Some(&at) = known.get(&pack.id) {
                let state = &mut index.packs.list[at as usize].state;
                *state = state.join(pack.state);
            } else {
                index.packs.list.push(pack.clone());
            }
        }
        index.packs.padded = index.packs.padded.max(other.packs.padded);
        self.saw(&index.stamps.writers);
    }

    /// The open state has seen what these writers did.
    fn saw(&mut self, writers: &[SeenWriter]) {
        let seen = |root: &mut states::Root| root.is_replaced_by(writers);
        for root in self.others.extract_if(.., seen) {
            self.floor = self.floor.max(root.generation);
            self.absorbed.push(root);
        }
    }

    /// The next save is a later state than the one of this generation.
    pub(super) fn save_after(&mut self, generation: u64) {
        self.floor = self.floor.max(generation);
    }

    pub(super) fn root(&self) -> RootId {
        self.root.id
    }

    /// The root of the state that is open, and how many others it stands for.
    /// Both together tell whether the index is still the same.
    pub(super) fn version(&self) -> (RootId, usize) {
        (self.root.id, self.absorbed.len())
    }

    pub(super) fn pack_path(&self, id: &PackId) -> PathBuf {
        self.dir.join(PACKS_DIR).join(file_name(id, PACK_ENDING))
    }

    pub(super) fn root_path(&self, id: &RootId) -> PathBuf {
        self.dir.join(ROOTS_DIR).join(file_name(id, ROOT_ENDING))
    }

    /// The envelope of a page. [`ContainerError::NotHere`] if its pack is
    /// not, or not completely.
    pub(super) fn read_page(
        &self,
        page_size: u32,
        page: &PageRef,
        ahead: Ahead<'_>,
    ) -> Result<Vec<u8>, ContainerError> {
        if let Some(source) = &self.source {
            let page = source.read(page.into(), ahead)?;
            return if page.len() == page_size as usize {
                Ok(page)
            } else {
                Err(ContainerError::NotHere)
            };
        }
        let file = self.open_pack(&page.instance)?;
        let offset = u64::from(page.index) * u64::from(page_size);
        read_at(&file, offset, page_size).map_err(|e| match e.kind() {
            ErrorKind::UnexpectedEof => ContainerError::NotHere,
            _ => e.into(),
        })
    }

    /// What was read of this page is not right. Whether to read it again.
    pub(super) fn forget(&self, page: &PageRef) -> bool {
        match &self.source {
            Some(source) => source.forget(page.into()),
            None => self.forget_handle(&page.instance),
        }
    }

    /// Whether the pack was open. The next read opens it anew.
    fn forget_handle(&self, id: &PackId) -> bool {
        let mut handles = self.handles.lock().unwrap_or_else(PoisonError::into_inner);
        let before = handles.len();
        handles.retain(|(open, _)| open != id);
        handles.len() < before
    }

    fn open_pack(&self, id: &PackId) -> Result<Arc<File>, ContainerError> {
        let mut handles = self.handles.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = handles.iter().position(|(open, _)| open == id) {
            let used = handles.remove(at);
            let file = used.1.clone();
            handles.push(used);
            return Ok(file);
        }
        let path = self.pack_path(id);
        let found = fs::symlink_metadata(&path).and_then(|meta| {
            if meta.file_type().is_file() {
                File::open(&path)
            } else {
                Err(ErrorKind::NotFound.into())
            }
        });
        let file = Arc::new(found.map_err(|e| match e.kind() {
            ErrorKind::NotFound => ContainerError::NotHere,
            _ => e.into(),
        })?);
        if handles.len() >= MAX_HANDLES {
            handles.remove(0);
        }
        handles.push((*id, file.clone()));
        Ok(file)
    }

    /// Seals a page into the pack that is being filled, and writes the pack
    /// if that was its last one. Returns where the page is, and its `R`.
    pub(super) fn append(
        &mut self,
        key: &VaultKey,
        params: &ContainerParams,
        kind: u8,
        plain: &[u8],
    ) -> Result<(PageRef, [u8; FILE_RANDOM_LEN]), ContainerError> {
        let mut pack = match self.draft.filling.take() {
            Some(pack) => pack,
            None => Filling::new(self.new_pack_id()),
        };
        let page = PageRef {
            index: pack.pages,
            instance: pack.id,
        };
        let start = pack.bytes.len();
        pack.bytes.resize(start + params.page_size as usize, 0);
        let sealed = seal_page_into(
            key,
            params,
            kind,
            page.index,
            &pack.id,
            plain,
            &mut pack.bytes[start..],
        );
        if sealed.is_err() {
            pack.bytes.truncate(start);
        } else {
            pack.pages += 1;
        }
        self.draft.filling = Some(pack);
        let r = sealed?;
        if page.index + 1 == MAX_PACK_PAGES {
            self.finish_pack(key, params)?;
        }
        Ok((page, r))
    }

    /// Writes the pack that is being filled, with dummy pages up to the next
    /// size a pack may have.
    fn finish_pack(
        &mut self,
        key: &VaultKey,
        params: &ContainerParams,
    ) -> Result<(), ContainerError> {
        let Some(pack) = self.draft.filling.take() else {
            return Ok(());
        };
        let written = self.fill_up_and_write(key, params, pack);
        self.draft.is_lost |= written.is_err();
        written
    }

    fn fill_up_and_write(
        &mut self,
        key: &VaultKey,
        params: &ContainerParams,
        mut pack: Filling,
    ) -> Result<(), ContainerError> {
        let pages = pack_size_for(pack.pages);
        let start = pack.bytes.len();
        pack.bytes
            .resize(pages as usize * params.page_size as usize, 0);
        seal_dummy_pages(
            key,
            params,
            pack.pages,
            Some(&pack.id),
            &mut pack.bytes[start..],
        )?;
        self.write_pack(pack.id, pages, pack.bytes)
    }

    fn write_padding(
        &mut self,
        key: &VaultKey,
        params: &ContainerParams,
        id: PackId,
        pages: u32,
    ) -> Result<(), ContainerError> {
        let mut bytes = vec![0; pages as usize * params.page_size as usize];
        seal_dummy_pages(key, params, 0, Some(&id), &mut bytes)?;
        self.write_pack(id, pages, bytes)
    }

    fn write_pack(&mut self, id: PackId, pages: u32, bytes: Vec<u8>) -> Result<(), ContainerError> {
        // Listed first: if writing fails half way, what is there is removed.
        self.draft.written.push((id, pages));
        self.check_writable()?;
        match (&self.target, &self.place) {
            (Some(target), _) => target.write(id, bytes),
            (None, Some(place)) => place.write_pack(id, bytes),
            (None, None) => self.write_new(PACKS_DIR, &file_name(&id, PACK_ENDING), &bytes),
        }
    }

    fn write_new(&self, folder: &str, name: &str, bytes: &[u8]) -> Result<(), ContainerError> {
        self.check_writable()?;
        let folder = self.dir.join(folder);
        match store::create_private_dir(&folder) {
            Ok(()) => store::sync_dir(&self.dir),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        store::write_file_atomic(&folder, name, bytes).map_err(super::grow::write_error)?;
        #[cfg(test)]
        tests::disk::fault::after_writing(&folder.join(name))?;
        Ok(())
    }

    /// The id for a new pack. No file has it, and no other pack ever gets it:
    /// two different packs with one name would be mixed up by a sync app.
    fn new_pack_id(&mut self) -> PackId {
        self.next_ids.pop_front().unwrap_or_else(super::fresh_id)
    }

    /// Removes the packs that were written for a change that was not saved.
    pub(super) fn discard_draft(&mut self) {
        self.next_ids.clear();
        let draft = std::mem::take(&mut self.draft);
        self.delete_draft(draft);
    }

    fn delete_draft(&self, draft: Draft) {
        for (id, _) in draft.written {
            self.delete_pack(&id);
        }
    }

    pub(super) fn has_lost_draft(&self) -> bool {
        self.draft.is_lost
    }

    /// Leaves the packs that were written where they are: a root that lists
    /// them may be on the disk.
    fn keep_draft(&mut self) {
        self.next_ids.clear();
        self.draft = Draft::default();
    }

    /// Changes between writing for the change that is being made and writing
    /// for the stream `number`.
    pub(super) fn swap_stream(&mut self, number: u64) {
        let draft = self.streams.entry(number).or_default();
        std::mem::swap(&mut self.draft, draft);
    }

    /// The stream is what the change that is being made adds.
    pub(super) fn finish_stream(&mut self, number: u64) {
        self.discard_draft();
        self.draft = self.streams.remove(&number).unwrap_or_default();
    }

    pub(super) fn abort_stream(&mut self, number: u64) {
        if let Some(draft) = self.streams.remove(&number) {
            self.delete_draft(draft);
        }
    }

    /// Whether the file is not there. If that cannot be known, it may be.
    fn is_gone(&self, id: &PackId) -> bool {
        if self.source.is_some() {
            return false; // Nobody asks there just for this.
        }
        matches!(self.pack_path(id).try_exists(), Ok(false))
    }

    /// Whether the file is gone. If not, it is in nobody's way: without a
    /// root that lists it, it is not part of the vault.
    fn delete_pack(&self, id: &PackId) -> bool {
        self.forget_handle(id);
        if let (Some(place), Ok(())) = (&self.place, self.check_writable()) {
            place.delete_pack(*id);
            return true;
        }
        self.check_local().is_ok() && delete(&self.pack_path(id))
    }

    /// Whether the file is gone, also in the place where the vault is.
    fn delete_root(&self, id: &RootId) -> bool {
        if self.check_writable().is_err() {
            return false;
        }
        let is_gone = delete(&self.root_path(id));
        (self.place.as_ref()).map_or(is_gone, |place| place.delete_root(*id))
    }

    /// The packs that are completely there: (id, pages).
    fn list_packs(&self, page_size: u32) -> io::Result<Vec<(PackId, u32)>> {
        let mut packs = match &self.source {
            Some(source) => source.packs(),
            None => list_files(&self.dir.join(PACKS_DIR), PACK_ENDING)?,
        };
        packs.retain(|(_, len)| len.is_multiple_of(u64::from(page_size)));
        Ok(packs
            .into_iter()
            .filter_map(|(id, len)| {
                let pages = u32::try_from(len / u64::from(page_size)).ok()?;
                is_pack_size(pages).then_some((id, pages))
            })
            .collect())
    }

    /// The packs that the open state lists and that are here, and their bytes.
    fn packs_to_copy(
        &self,
        page_size: u32,
        index: &LogicalIndex,
    ) -> Result<(Vec<PackId>, u64), ContainerError> {
        let here: HashSet<(PackId, u32)> = self.list_packs(page_size)?.into_iter().collect();
        let packs = (index.packs.list.iter()).filter(|p| here.contains(&(p.id, p.pages)));
        let (mut ids, mut len) = (Vec::new(), 0);
        for pack in packs {
            ids.push(pack.id);
            len += u64::from(pack.pages) * u64::from(page_size);
        }
        Ok((ids, len))
    }

    pub(super) fn len_to_copy(
        &self,
        page_size: u32,
        index: &LogicalIndex,
    ) -> Result<u64, ContainerError> {
        Ok(self.packs_to_copy(page_size, index)?.1)
    }

    /// Copies the open state to the new vault folder `dest`. `progress` gets
    /// the bytes that are done.
    pub(super) fn copy_into(
        &self,
        page_size: u32,
        index: &LogicalIndex,
        dest: &Path,
        progress: &mut dyn FnMut(u64),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(), ContainerError> {
        self.check_local()?;
        let copy = Packs::new(dest);
        let mut done = 0;
        for id in self.packs_to_copy(page_size, index)?.0 {
            if should_stop() {
                return Err(ContainerError::Cancelled);
            }
            let bytes = fs::read(self.pack_path(&id))?;
            copy.write_new(PACKS_DIR, &file_name(&id, PACK_ENDING), &bytes)?;
            done += bytes.len() as u64;
            progress(done);
        }
        let root = fs::read(self.root_path(&self.root()))?;
        copy.write_new(ROOTS_DIR, &file_name(&self.root(), ROOT_ENDING), &root)
    }

    /// Removes all that was written for a new vault that could not be
    /// finished. `table` is what its root lists.
    pub(super) fn remove_new_vault(&mut self, table: &PackTable) {
        self.discard_draft();
        self.delete_root(&self.root());
        for pack in &table.list {
            self.delete_pack(&pack.id);
        }
        // Not if there is anything else in them.
        let _ = fs::remove_dir(self.dir.join(PACKS_DIR));
        let _ = fs::remove_dir(self.dir.join(ROOTS_DIR));
    }
}

impl Drop for Packs {
    fn drop(&mut self) {
        self.discard_draft();
        for (_, draft) in std::mem::take(&mut self.streams) {
            self.delete_draft(draft);
        }
    }
}

impl Filling {
    fn new(id: PackId) -> Filling {
        Filling {
            id,
            pages: 0,
            bytes: Vec::new(),
        }
    }
}

/// Whether the file is gone.
fn delete(path: &Path) -> bool {
    #[cfg(test)]
    if !tests::disk::fault::can_delete() {
        return !path.exists();
    }
    match fs::remove_file(path) {
        Ok(()) => true,
        Err(e) => e.kind() == ErrorKind::NotFound,
    }
}

/// The plaintext of a dummy page.
pub(super) fn dummy_page(page_size: u32) -> Vec<u8> {
    let mut plain = vec![0u8; payload_size(page_size) as usize];
    plain[0] = KIND_DUMMY;
    plain
}

fn file_name(id: &[u8; 16], ending: &str) -> String {
    format!("{}.{ending}", store::to_hex(id))
}

/// The id that is the name of a file with this ending.
fn id_of(name: &str, ending: &str) -> Option<[u8; 16]> {
    store::from_hex(name.strip_suffix(ending)?.strip_suffix('.')?)
}

/// A file of a pack vault, other than `vault.pxh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackFile {
    /// Relative to the vault folder.
    pub path: PathBuf,
    pub bytes: u64,
}

/// The files that a pack vault has next to `vault.pxh`, the roots last.
/// Everybody who can see the folder knows these.
pub fn pack_files(dir: &Path) -> io::Result<Vec<PackFile>> {
    let mut found = Vec::new();
    for (folder, ending) in [(PACKS_DIR, PACK_ENDING), (ROOTS_DIR, ROOT_ENDING)] {
        let mut files = list_files(&dir.join(folder), ending)?;
        files.sort_unstable();
        found.extend(files.into_iter().map(|(id, bytes)| PackFile {
            path: Path::new(folder).join(file_name(&id, ending)),
            bytes,
        }));
    }
    Ok(found)
}

/// The files with this ending whose names are ids, with their lengths.
fn list_files(folder: &Path, ending: &str) -> io::Result<Vec<([u8; 16], u64)>> {
    let listing = match fs::read_dir(folder) {
        Ok(listing) => listing,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut items = Vec::new();
    for item in listing {
        let item = item?;
        if let Some(id) = (item.file_name().to_str()).and_then(|name| id_of(name, ending)) {
            items.push((id, item));
        }
    }
    let found = side_by_side(&items, |(id, item)| match item.metadata() {
        Ok(meta) => Ok(meta.file_type().is_file().then_some((*id, meta.len()))),
        // A sync app may have removed it since.
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    });
    found.into_iter().filter_map(Result::transpose).collect()
}

/// `f` of each of them, in the same order. A vault can have thousands of files,
/// and the folder can be on a server, where each one takes a round trip. So
/// they are not looked at one after the other.
fn side_by_side<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    const THREADS: usize = 16;
    let f = &f;
    let share = items.len().div_ceil(THREADS).max(8);
    std::thread::scope(|scope| {
        let mut shares = items.chunks(share);
        let first = shares.next().unwrap_or_default();
        let others: Vec<_> = shares
            .map(|share| {
                let thread = std::thread::Builder::new().name("pyxis-files".into());
                let started =
                    thread.spawn_scoped(scope, move || share.iter().map(f).collect::<Vec<R>>());
                (share, started)
            })
            .collect();
        let mut done: Vec<R> = first.iter().map(f).collect();
        for (share, started) in others {
            match started.map(|thread| thread.join()) {
                Ok(Ok(results)) => done.extend(results),
                Ok(Err(panic)) => std::panic::resume_unwind(panic),
                // There can be no more threads.
                Err(_) => done.extend(share.iter().map(f)),
            }
        }
        done
    })
}

/// The page counts a pack may have.
pub(crate) fn is_pack_size(pages: u32) -> bool {
    pages.is_power_of_two() && (MIN_PACK_PAGES..=MAX_PACK_PAGES).contains(&pages)
}

/// The smallest pack for this many pages, at most [`MAX_PACK_PAGES`].
fn pack_size_for(pages: u32) -> u32 {
    pages.max(MIN_PACK_PAGES).next_power_of_two()
}
