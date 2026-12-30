//! Integrity check and salvage for experimental container vaults.
//!
//! A check authenticates the header, both superblock slots, the encrypted
//! index and every page the index still points at, and reports each entry
//! by its decrypted name (names stay in memory; they are not written to
//! disk). Salvage writes a *new* container with every entry that still
//! authenticates fully, plus folders, tags and thumbnails that can be
//! read. The source file is never modified. If the newest superblock or
//! its index cannot be used, the older authenticated generation is used
//! when it is still readable.
//!
//! Partially readable files are listed and, if requested, copied only as
//! far as a contiguous authenticated prefix (every included page must
//! check out). Unauthenticated bytes are never returned or written.
//! Plaintext never touches the disk: the destination is a new container.
//! Its `vault.pxh` is written last, so an unfinished one is no vault.
//!
//! If the source has an unfinished container rekey, check and salvage first
//! finish or undo that rekey under the held lock, then inspect the live pair.

use super::merge::take_in;
use super::packs::{
    MAX_PAGES_TO_FILL, MIN_PACK_PAGES, PACK_PAGE_SIZE, PackTarget, Packs, RootId, State, SyncState,
    read_states, too_large,
};
use super::{
    CONTAINER_FILE, Container, ContainerError, ContainerParams, DEFAULT_PAGE_SIZE, Disk, EntryKind,
    HEADER_FILE, IndexEntry, KIND_DATA, KIND_THUMB, LogicalIndex, MAX_PAGE_SIZE, NO_MOVES, PageRef,
    PageSource, SuperParsed, SuperblockHealth, check_lock, create_staged_container,
    create_unfinished, data_room, decode_index, expected_file_len, index_room, pages_for_bytes,
    repair_slots, validate_superblock_pair, vault_path_exists,
};
use crate::cipher::FILE_RANDOM_LEN;
use crate::repair::Repair;
use crate::store::{self, VaultLock};
use crate::vault::{EntryId, Layout, VaultError, VaultKey};
use crate::{KdfParams, container::capacity_buckets, new_password_ok};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// One superblock slot as a check found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotStatus {
    pub authentic: bool,
    pub generation: Option<u64>,
    pub reason: Option<&'static str>,
}

/// An entry whose data (and, for a folder, the index record) all checked out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthyEntry {
    pub id: EntryId,
    pub name: String,
    pub kind: EntryKind,
    pub size: u64,
    pub thumbnail_ok: bool,
}

/// An entry that could not be recovered in full.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryIssue {
    pub id: Option<EntryId>,
    pub name: Option<String>,
    pub kind: Option<EntryKind>,
    pub size: Option<u64>,
    pub reason: &'static str,
}

/// A file whose first pages authenticated but a later page did not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialEntry {
    pub id: EntryId,
    pub name: String,
    pub original_size: u64,
    pub authentic_bytes: u64,
    pub authentic_pages: u32,
    pub total_pages: u32,
    pub reason: &'static str,
}

/// Result of authenticating a container without changing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReport {
    pub header_ok: bool,
    pub slots: [SlotStatus; 2],
    pub health: Option<SuperblockHealth>,
    pub generation: Option<u64>,
    /// True when the live index came from the older of two readable roots
    /// because the newer root's pages did not authenticate.
    pub used_older_generation: bool,
    pub index_ok: bool,
    pub index_reason: Option<&'static str>,
    pub healthy: Vec<HealthyEntry>,
    pub damaged: Vec<EntryIssue>,
    pub partial: Vec<PartialEntry>,
    /// Of a pack vault: what the sync app still has to bring.
    pub sync: Option<SyncState>,
    /// So many damaged pages could only be read with the repair file.
    pub repaired_pages: usize,
}

impl CheckReport {
    /// True when both slots, the index, and every referenced page checked out.
    pub fn is_fully_ok(&self) -> bool {
        self.header_ok
            && self.slots[0].authentic
            && self.slots[1].authentic
            && self.health == Some(SuperblockHealth::Clean)
            && self.index_ok
            && !self.used_older_generation
            && self.damaged.is_empty()
            && self.partial.is_empty()
            && self.sync.as_ref().is_none_or(SyncState::is_complete)
            && self.repaired_pages == 0
    }
}

/// Options for writing a recovered container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SalvageOptions {
    /// Copy a damaged file's authenticated prefix into the new container.
    /// Every included page must authenticate; a hole stops the prefix.
    pub include_partial: bool,
    /// The layout of the new vault. `None` for the one of the source.
    pub layout: Option<Layout>,
    /// The page size of the new vault. `None` for the one of the source, or the
    /// usual one if that does not fit the layout.
    pub page_size: Option<u32>,
    /// Copy nothing unless every file can be read.
    pub complete: bool,
}

/// What [`Container::salvage`] wrote (or why an entry was skipped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SalvageReport {
    pub dest: PathBuf,
    pub used_older_generation: bool,
    pub generation: Option<u64>,
    pub recovered: Vec<HealthyEntry>,
    pub partial_recovered: Vec<PartialEntry>,
    pub lost: Vec<EntryIssue>,
    pub partial_skipped: Vec<PartialEntry>,
    /// What the source did not have in one state, if it is a pack vault. The
    /// new vault has nothing of the other states ([`SyncState::others`]), nor
    /// of those that could not be read.
    pub sync: Option<SyncState>,
}

/// Inspect a container that may or may not open as a session. The source
/// is never written.
pub fn check(
    dir: &Path,
    key: VaultKey,
    lock: &VaultLock,
    progress: &mut dyn FnMut(u32, u32),
    should_stop: &dyn Fn() -> bool,
) -> Result<CheckReport, ContainerError> {
    finish_pending_rekey(dir, lock)?;
    let mut inspector = Inspector::open(dir, key, lock)?;
    inspector.check(progress, should_stop)
}

/// Copy every fully authenticated entry into a new container at `dest`.
/// `dest` must not already exist as a vault. The source is never written.
/// The new container uses `password` (the same password as the source is
/// fine) and a fresh master key and vault id.
///
/// **Not carried over:** any keyfile 2FA requirement, any Recovery Key slot
/// (Header v3 Key Slot Type 2), and any pyxisOS TPM-sealed phrase files
/// (`pyxisos-phrase/`). Re-enroll them on the recovered vault if wanted.
#[allow(clippy::too_many_arguments)]
pub fn salvage(
    dir: &Path,
    key: VaultKey,
    lock: &VaultLock,
    dest: &Path,
    password: &[u8],
    options: SalvageOptions,
    progress: &mut dyn FnMut(u32, u32),
    should_stop: &dyn Fn() -> bool,
) -> Result<SalvageReport, ContainerError> {
    finish_pending_rekey(dir, lock)?;
    let mut inspector = Inspector::open(dir, key, lock)?;
    inspector.salvage(dest, None, password, None, options, progress, should_stop)
}

/// Copy every fully authenticated entry from `source` into an **existing,
/// empty** destination directory `dest`, staging all files inside `dest` and
/// never writing outside `dest` or inside `source`.
///
/// Designed for environments such as pyxisOS where:
/// - `source` lives on a read-only mount (`/run/pyxis/mounts/<uuid>/<dir>`),
///   so `.pyxis.lock` cannot be created and in-place rekey recovery cannot run;
/// - `dest` is an already-mounted empty directory (`/run/pyxis/vaults/<uuid>`)
///   whose parent is not writable and which cannot be replaced by `rename(2)`.
///
/// Crash safety: temporary `vault.pxc` and `vault.pxh` files are staged inside
/// `dest` and `sync_all`'d; `vault.pxc` is renamed into place first and `dest`
/// is fsynced before `vault.pxh` is renamed into place and `dest` is fsynced
/// again. A power cut therefore never leaves a `vault.pxh` next to an
/// incomplete `vault.pxc`. On any error or cancellation, staged temp files are
/// removed.
///
/// The new container uses `password` (the same password as the source is fine)
/// with a fresh master key and fresh vault id. Plaintext stays strictly in
/// `Zeroizing` RAM and never touches disk.
///
/// **Not carried over:** any keyfile 2FA requirement, any Recovery Key slot
/// (Header v3 Key Slot Type 2), and any pyxisOS TPM-sealed phrase files
/// (`pyxisos-phrase/`). Re-enroll them on the recovered vault if wanted.
#[allow(clippy::too_many_arguments)]
pub fn salvage_into_empty_dir(
    source: &Path,
    key: VaultKey,
    dest: &Path,
    password: &[u8],
    options: SalvageOptions,
    progress: &mut dyn FnMut(u32, u32),
    should_stop: &dyn Fn() -> bool,
) -> Result<SalvageReport, ContainerError> {
    let mut inspector = Inspector::open_readonly(source, key)?;
    inspector.salvage_into_empty_dir(dest, password, options, progress, should_stop)
}

/// If a container rekey crashed mid-way, finish or undo it under the
/// already-held lock so check/salvage inspect a consistent live pair.
fn finish_pending_rekey(dir: &Path, lock: &VaultLock) -> Result<(), ContainerError> {
    if !crate::container::needs_recover(dir) {
        return Ok(());
    }
    crate::container::rekey::recover(dir, lock)?;
    Ok(())
}

impl Container {
    /// Authenticate this open container's header, both superblock slots,
    /// index and every referenced page. Does not write.
    pub fn check(
        &mut self,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<CheckReport, ContainerError> {
        let mut inspector = Inspector::from_open(self)?;
        inspector.check(progress, should_stop)
    }

    /// Write a new container at `dest` with every fully authenticated
    /// entry from this (possibly degraded) container. The source is not
    /// modified.
    ///
    /// Uses `password` with a fresh master key and vault id. **Not carried
    /// over:** keyfile 2FA, recovery key slot, and `pyxisos-phrase/`.
    pub fn salvage(
        &mut self,
        dest: &Path,
        password: &[u8],
        options: SalvageOptions,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<SalvageReport, ContainerError> {
        let mut inspector = Inspector::from_open(self)?;
        inspector.salvage(dest, None, password, None, options, progress, should_stop)
    }

    /// Makes a vault with another layout at `dest`, with everything that is in
    /// this one and what it knows about past changes, so the two can still be
    /// merged. This one stays as it is. If anything in it cannot be read,
    /// nothing is made: [`salvage`](Self::salvage) takes what there is.
    ///
    /// The new vault gets a new master key and vault id. `password` and
    /// `keyfile_digest` open it. A recovery key is not carried over. For
    /// `page_size`, see [`SalvageOptions::page_size`].
    #[allow(clippy::too_many_arguments)]
    pub fn convert(
        &mut self,
        dest: &Path,
        password: &[u8],
        keyfile_digest: Option<&[u8; 32]>,
        layout: Layout,
        page_size: Option<u32>,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<SalvageReport, ContainerError> {
        self.convert_inner(
            dest,
            None,
            password,
            keyfile_digest,
            layout,
            page_size,
            progress,
            should_stop,
        )
    }

    /// [`convert`](Self::convert) into a pack vault that is to be somewhere
    /// else. All its packs go to `target`, and are stored there when this
    /// returns. Everything else of it is in the new folder `dir` then:
    /// `vault.pxh` and a root. Whoever brings them there has to do that last,
    /// `vault.pxh` after everything else. If this fails, `dir` is gone, but
    /// not what `target` got.
    #[allow(clippy::too_many_arguments)]
    pub fn convert_to(
        &mut self,
        dir: &Path,
        target: Arc<dyn PackTarget>,
        password: &[u8],
        keyfile_digest: Option<&[u8; 32]>,
        layout: Layout,
        page_size: Option<u32>,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<SalvageReport, ContainerError> {
        self.convert_inner(
            dir,
            Some(target),
            password,
            keyfile_digest,
            layout,
            page_size,
            progress,
            should_stop,
        )
    }

    /// About how many bytes the packs have that [`convert`](Self::convert)
    /// makes.
    pub fn converted_len(&self, hide_used: bool, page_size: u32) -> Result<u64, ContainerError> {
        let room = data_room(page_size) as u32;
        let mut pages = 1;
        for entry in &self.index.entries {
            for len in [entry.size, u64::from(entry.thumb_size)] {
                pages += u64::from(pages_for_bytes(room, len)?);
            }
        }
        let units = pages.div_ceil(u64::from(MIN_PACK_PAGES));
        let units = match u32::try_from(units) {
            Ok(units) if hide_used => u64::from(super::capacity_pages_at_least(units)?),
            _ => units,
        };
        Ok(units * u64::from(MIN_PACK_PAGES) * u64::from(page_size))
    }

    #[allow(clippy::too_many_arguments)]
    fn convert_inner(
        &mut self,
        dest: &Path,
        target: Option<Arc<dyn PackTarget>>,
        password: &[u8],
        keyfile_digest: Option<&[u8; 32]>,
        layout: Layout,
        page_size: Option<u32>,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<SalvageReport, ContainerError> {
        let options = SalvageOptions {
            layout: Some(layout),
            page_size,
            complete: true,
            ..SalvageOptions::default()
        };
        let mut inspector = Inspector::from_open(self)?;
        inspector.salvage(
            dest,
            target,
            password,
            keyfile_digest,
            options,
            progress,
            should_stop,
        )
    }

    /// Write a new container into an **existing, empty** directory `dest` with
    /// every fully authenticated entry from this (possibly degraded)
    /// container, staging temporary files strictly inside `dest` (never outside
    /// it). See [`salvage_into_empty_dir`] for the crash-safety guarantees.
    ///
    /// Uses `password` with a fresh master key and vault id. **Not carried
    /// over:** keyfile 2FA, recovery key slot, and `pyxisos-phrase/`.
    pub fn salvage_into_empty_dir(
        &mut self,
        dest: &Path,
        password: &[u8],
        options: SalvageOptions,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<SalvageReport, ContainerError> {
        let mut inspector = Inspector::from_open(self)?;
        inspector.salvage_into_empty_dir(dest, password, options, progress, should_stop)
    }
}

/// The newest state of a vault that can be read.
pub(super) struct Snapshot {
    pub(super) disk: Disk,
    pub(super) key: VaultKey,
    pub(super) params: ContainerParams,
    pub(super) index: LogicalIndex,
    /// The `R` of its superblock or the id of its root, which no other state
    /// has.
    pub(super) commit: [u8; FILE_RANDOM_LEN],
    pub(super) generation: u64,
    /// Another state of the pack vault it is merged into, in the same folder.
    pub(super) in_same_folder: bool,
    /// If not, there may have been a newer one.
    pub(super) complete: bool,
}

pub(super) struct Inspector {
    disk: Disk,
    /// Not for the pages of another file.
    repair: Option<Repair>,
    key: VaultKey,
    /// Create-time header parameters (page_count may be smaller than live).
    header_params: ContainerParams,
    algorithm: crate::vault::Algorithm,
    kdf: KdfParams,
    /// The state of a pack vault to look at, if not the newest one.
    root: Option<RootId>,
}

/// The state that was found to be the live one.
struct Usable {
    generation: u64,
    commit: [u8; FILE_RANDOM_LEN],
    /// With the live page count.
    params: ContainerParams,
    index: LogicalIndex,
    used_older: bool,
    health: SuperblockHealth,
}

/// The slots of `vault.pxc`, or the roots of a pack vault, and the state they
/// lead to.
struct Loaded {
    slots: [SlotStatus; 2],
    usable: Option<Usable>,
    sync: Option<SyncState>,
}

impl Inspector {
    fn open(dir: &Path, key: VaultKey, lock: &VaultLock) -> Result<Inspector, ContainerError> {
        check_lock(lock, dir)?;
        Self::open_readonly(dir, key)
    }

    /// Open a source vault strictly read-only, with no `.pyxis.lock` and no
    /// in-place rekey recovery. Authenticates the header MAC before touching
    /// any page.
    pub(super) fn open_readonly(dir: &Path, key: VaultKey) -> Result<Inspector, ContainerError> {
        let header_path = dir.join(HEADER_FILE);
        let header_meta = fs::symlink_metadata(&header_path)?;
        if header_meta.file_type().is_symlink() || !header_meta.file_type().is_file() {
            return Err(ContainerError::InvalidInput(
                "vault.pxh must be a regular file",
            ));
        }
        let header = store::read_header(dir)?;
        let params = header.container().clone();
        if key.algorithm() != header.algorithm {
            return Err(ContainerError::Damaged(
                "the key does not match this vault's algorithm",
            ));
        }
        header.verify_mac(&key)?;
        let disk = match params.layout {
            Layout::SingleFile => Disk::File(open_container_file(&dir.join(CONTAINER_FILE))?),
            Layout::Packs { .. } => Disk::Packs(Packs::new(dir)),
        };
        let kdf = header.kdf()?;
        Ok(Inspector {
            repair: Some(Repair::new(dir, &params.vault_id, params.page_size)),
            disk,
            key,
            header_params: params,
            algorithm: header.algorithm,
            kdf,
            root: None,
        })
    }

    fn from_open(container: &Container) -> Result<Inspector, ContainerError> {
        container.disk.check_local()?;
        let header = store::read_header(&container.dir)?;
        let params = header.container().clone();
        let (disk, root) = match &container.disk {
            Disk::File(_) => {
                let file = open_container_file(&container.dir.join(CONTAINER_FILE))?;
                (Disk::File(file), None)
            }
            Disk::Packs(packs) => (Disk::Packs(packs.reader()), Some(packs.root())),
        };
        let kdf = header.kdf()?;
        Ok(Inspector {
            repair: Some(Repair::new(
                &container.dir,
                &params.vault_id,
                params.page_size,
            )),
            disk,
            key: container.key_ref_clone(),
            header_params: params,
            algorithm: header.algorithm,
            kdf,
            root,
        })
    }

    /// Another file with the key of the open `container`, such as the one a
    /// sync app leaves next to it after a conflict.
    pub(super) fn open_sibling(
        container: &Container,
        path: &Path,
    ) -> Result<Inspector, ContainerError> {
        let mut inspector = Self::from_open(container)?;
        inspector.disk.file()?;
        inspector.disk = Disk::File(open_container_file(path)?);
        inspector.repair = None;
        Ok(inspector)
    }

    /// Another current state of the pack vault that is open.
    pub(super) fn open_state(
        container: &Container,
        file: &Path,
    ) -> Result<Snapshot, ContainerError> {
        let (key, params) = (container.key_ref_clone(), container.params.clone());
        let state = Packs::read_other(&container.disk, file, &key, &params)?;
        Ok(Snapshot {
            disk: container.disk.reader()?,
            key,
            params,
            commit: state.id(),
            generation: state.generation(),
            index: state.index,
            complete: true,
            in_same_folder: true,
        })
    }

    /// `None` if no superblock can be read with this key.
    pub(super) fn into_newest(mut self) -> Result<Option<Snapshot>, ContainerError> {
        let (usable, complete) = if let Disk::File(_) = self.disk {
            let slots = self.inspect_slots()?;
            let usable = self.load_root(&slots)?;
            if usable.is_none() {
                if slots.iter().any(Result::is_ok) {
                    return Err(ContainerError::Damaged("the index did not authenticate"));
                }
                for slot in slots {
                    match slot {
                        Err(ContainerError::Damaged(_)) => {}
                        Err(ContainerError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {}
                        Err(e) => return Err(e),
                        Ok(_) => {}
                    }
                }
            }
            (usable, true)
        } else {
            let loaded = self.load()?;
            let sync = loaded.sync.unwrap_or_default();
            (loaded.usable, sync.is_complete())
        };
        Ok(usable.map(|live| Snapshot {
            disk: self.disk,
            key: self.key,
            params: live.params,
            index: live.index,
            commit: live.commit,
            generation: live.generation,
            complete: complete && live.health == SuperblockHealth::Clean,
            in_same_folder: false,
        }))
    }

    fn live_params(&self, page_count: u32) -> ContainerParams {
        let mut p = self.header_params.clone();
        p.page_count = page_count;
        p
    }

    fn inspect_slots(&mut self) -> Result<Slots, ContainerError> {
        let (file, p) = (self.disk.file()?, &self.header_params);
        let mut s0 = Container::try_open_slot(file, &self.key, p, 0);
        let mut s1 = Container::try_open_slot(file, &self.key, p, 1);
        if let Some(repair) = &self.repair {
            repair_slots(repair, file, &self.key, p, [&mut s0, &mut s1]);
        }
        Ok([s0, s1])
    }

    /// Finds the live state.
    fn load(&mut self) -> Result<Loaded, ContainerError> {
        if let Disk::File(_) = self.disk {
            let slots = self.inspect_slots()?;
            return Ok(Loaded {
                slots: [Self::slot_status(&slots[0]), Self::slot_status(&slots[1])],
                usable: self.load_root(&slots)?,
                sync: None,
            });
        }
        let (key, params) = (&self.key, &self.header_params);
        let mut states = read_states(&self.disk, key, params, &super::Opening::default())?;
        let at = match self.root {
            None => 0,
            Some(root) => match states.current.iter().position(|state| state.id() == root) {
                Some(at) => at,
                // Another device has replaced it since it was opened.
                None => {
                    states
                        .current
                        .push(State::read(&self.disk, root, key, params)?);
                    states.current.len() - 1
                }
            },
        };
        let mut sync = SyncState {
            unread: states.unread.len(),
            ..SyncState::default()
        };
        let mut slot = SlotStatus {
            authentic: false,
            generation: None,
            reason: Some("no saved state of the vault can be read"),
        };
        let mut usable = None;
        if at < states.current.len() {
            let mut state = states.current.remove(at);
            let packs = self.disk.packs_mut()?;
            (states.current).retain(|other| !take_in(&mut state.index, &other.index, packs));
            sync.others = states.current.len();
            sync.missing = packs.missing(params.page_size, &state.index)?;
            slot = SlotStatus {
                authentic: true,
                generation: Some(state.generation()),
                reason: None,
            };
            usable = Some(Usable {
                generation: state.generation(),
                commit: state.id(),
                params: params.clone(),
                index: state.index,
                used_older: false,
                health: SuperblockHealth::Clean,
            });
        }
        Ok(Loaded {
            slots: [slot.clone(), slot],
            usable,
            sync: Some(sync),
        })
    }

    fn slot_status(result: &Result<SuperParsed, ContainerError>) -> SlotStatus {
        match result {
            Ok(s) => SlotStatus {
                authentic: true,
                generation: Some(s.generation),
                reason: None,
            },
            Err(ContainerError::Damaged(why)) => SlotStatus {
                authentic: false,
                generation: None,
                reason: Some(*why),
            },
            Err(_) => SlotStatus {
                authentic: false,
                generation: None,
                reason: Some("this superblock slot could not be read"),
            },
        }
    }

    fn load_root(&mut self, slots: &Slots) -> Result<Option<Usable>, ContainerError> {
        let newer_first = ordered_roots(slots);
        if newer_first.is_empty() {
            return Ok(None);
        }
        // Only a slot pair that passes the same pairing rules as Container::open
        // (initial create state or linked consecutive generations) can be Clean.
        let pair_ok = match (&slots[0], &slots[1]) {
            (Ok(a), Ok(b)) => validate_superblock_pair(a, b).is_ok(),
            _ => false,
        };
        // Try the newest authentic root first; fall back to the older one
        // when its index and pages still authenticate.
        let mut last_index_err: Option<&'static str> = None;
        for (i, root) in newer_first.iter().enumerate() {
            let live = self.live_params(root.page_count);
            let len = self.disk.file()?.metadata()?.len();
            if len < expected_file_len(live.page_size, live.page_count) {
                last_index_err = Some("container file is shorter than the reserved capacity");
                continue;
            }
            match self.load_index(&live, root) {
                Ok(index) => {
                    let used_older = i > 0;
                    let health = if used_older || !pair_ok {
                        SuperblockHealth::Degraded
                    } else {
                        SuperblockHealth::Clean
                    };
                    return Ok(Some(Usable {
                        generation: root.generation,
                        commit: root.commit,
                        params: live,
                        index,
                        used_older,
                        health,
                    }));
                }
                Err(ContainerError::Damaged(why)) => last_index_err = Some(why),
                Err(e) => return Err(e),
            }
        }
        let _ = last_index_err;
        Ok(None)
    }

    fn load_index(
        &mut self,
        params: &ContainerParams,
        root: &SuperParsed,
    ) -> Result<LogicalIndex, ContainerError> {
        if root.index_pages.is_empty() {
            return Ok(super::empty_index());
        }
        let blob = self.pages(params).index_blob(&root.index_pages)?;
        decode_index(params, root.generation, &root.index_pages, &blob)
    }

    fn pages<'a>(&'a self, params: &'a ContainerParams) -> PageSource<'a> {
        PageSource {
            disk: &self.disk,
            key: &self.key,
            params,
            repair: self.repair.as_ref(),
        }
    }

    fn check(
        &mut self,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<CheckReport, ContainerError> {
        let (loaded, report) = self.check_state(progress, should_stop)?;
        drop(loaded);
        Ok(report)
    }

    /// [`check`](Self::check), with the state that was checked.
    fn check_state(
        &mut self,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(Option<Usable>, CheckReport), ContainerError> {
        let loaded = self.load()?;
        let no_slot = loaded.slots.iter().all(|slot| !slot.authentic);
        let mut report = CheckReport {
            header_ok: true,
            slots: loaded.slots,
            health: None,
            generation: None,
            used_older_generation: false,
            index_ok: false,
            index_reason: None,
            healthy: Vec::new(),
            damaged: Vec::new(),
            partial: Vec::new(),
            sync: loaded.sync,
            repaired_pages: 0,
        };
        match &loaded.usable {
            None => {
                report.index_reason = Some(if report.sync.is_some() {
                    "no saved state of the vault can be read"
                } else if no_slot {
                    "neither superblock slot authenticated"
                } else {
                    "the index pages for the readable superblock did not authenticate"
                });
                progress(1, 1);
            }
            Some(live) => {
                report.health = Some(live.health);
                report.generation = Some(live.generation);
                report.used_older_generation = live.used_older;
                report.index_ok = true;
                let index = &live.index;
                self.classify_entries(&live.params, index, &mut report, progress, should_stop)?;
            }
        }
        report.repaired_pages = (self.repair.as_ref()).map_or(0, |repair| repair.used_for().len());
        Ok((loaded.usable, report))
    }

    fn classify_entries(
        &mut self,
        params: &ContainerParams,
        index: &LogicalIndex,
        report: &mut CheckReport,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(), ContainerError> {
        let total = index.entries.len() as u32;
        for (i, entry) in index.entries.iter().enumerate() {
            if should_stop() {
                return Err(ContainerError::Cancelled);
            }
            progress(i as u32, total.max(1));
            match self.classify_one(params, entry) {
                Class::Healthy(h) => report.healthy.push(h),
                Class::Partial(p) => report.partial.push(p),
                Class::Damaged(d) => report.damaged.push(d),
            }
        }
        progress(total, total.max(1));
        Ok(())
    }

    fn classify_one(&mut self, params: &ContainerParams, entry: &IndexEntry) -> Class {
        if entry.kind == EntryKind::Folder {
            if !entry.pages.is_empty() || entry.size != 0 {
                return Class::Damaged(EntryIssue {
                    id: Some(entry.id),
                    name: Some(entry.name.clone()),
                    kind: Some(EntryKind::Folder),
                    size: Some(entry.size),
                    reason: "a folder record has data pages, which the format does not allow",
                });
            }
            return Class::Healthy(HealthyEntry {
                id: entry.id,
                name: entry.name.clone(),
                kind: EntryKind::Folder,
                size: 0,
                thumbnail_ok: false,
            });
        }
        let data = self.probe_file_pages(params, entry, KIND_DATA, entry.size, &entry.pages);
        let thumbnail_ok = if entry.thumb_pages.is_empty() {
            false
        } else {
            let thumb = self.probe_file_pages(
                params,
                entry,
                KIND_THUMB,
                u64::from(entry.thumb_size),
                &entry.thumb_pages,
            );
            thumb.ok
        };
        if data.ok {
            Class::Healthy(HealthyEntry {
                id: entry.id,
                name: entry.name.clone(),
                kind: EntryKind::File,
                size: entry.size,
                thumbnail_ok,
            })
        } else if data.authentic_bytes > 0 && data.prefix_pages > 0 {
            Class::Partial(PartialEntry {
                id: entry.id,
                name: entry.name.clone(),
                original_size: entry.size,
                authentic_bytes: data.authentic_bytes,
                authentic_pages: data.prefix_pages,
                total_pages: entry.pages.len() as u32,
                reason: data.reason,
            })
        } else {
            Class::Damaged(EntryIssue {
                id: Some(entry.id),
                name: Some(entry.name.clone()),
                kind: Some(EntryKind::File),
                size: Some(entry.size),
                reason: data.reason,
            })
        }
    }

    fn probe_file_pages(
        &mut self,
        params: &ContainerParams,
        entry: &IndexEntry,
        kind: u8,
        logical_size: u64,
        pages: &[PageRef],
    ) -> PageProbe {
        let room = data_room(params.page_size) as u64;
        if logical_size == 0 && pages.is_empty() {
            return PageProbe {
                ok: true,
                prefix_pages: 0,
                authentic_bytes: 0,
                reason: "ok",
            };
        }
        if room == 0 {
            return PageProbe {
                ok: false,
                prefix_pages: 0,
                authentic_bytes: 0,
                reason: "page size is too small",
            };
        }
        let expected_pages = match pages_for_bytes(room as u32, logical_size) {
            Ok(n) => n as usize,
            Err(_) => {
                return PageProbe {
                    ok: false,
                    prefix_pages: 0,
                    authentic_bytes: 0,
                    reason: "the stored length does not fit in the page list",
                };
            }
        };
        if pages.len() != expected_pages {
            return PageProbe {
                ok: false,
                prefix_pages: 0,
                authentic_bytes: 0,
                reason: "index page list does not match the file size",
            };
        }
        let mut prefix_pages = 0u32;
        let mut prefix_bytes = 0u64;
        let mut broken = false;
        let mut reason = "a data page failed its integrity check";
        for (i, pref) in pages.iter().enumerate() {
            if broken {
                // Still try later pages so a check can mention a hole, but
                // the recoverable prefix stops at the first failure.
                let _ = self.pages(params).page(pref, kind);
                continue;
            }
            match self.pages(params).page(pref, kind) {
                Ok((id, offset, chunk)) => {
                    if id != *entry.pages_id() {
                        broken = true;
                        reason = "a data page belongs to another file";
                        continue;
                    }
                    if offset != i as u64 * room {
                        broken = true;
                        reason = "a data page offset does not match its position";
                        continue;
                    }
                    let remain = logical_size.saturating_sub(prefix_bytes);
                    if chunk.len() as u64 > remain {
                        broken = true;
                        reason = "a data page is longer than the remaining file length";
                        continue;
                    }
                    if i + 1 < pages.len() && chunk.len() as u64 != room {
                        broken = true;
                        reason = "a data page in the middle of the file is short";
                        continue;
                    }
                    prefix_pages += 1;
                    prefix_bytes += chunk.len() as u64;
                }
                Err(e) => {
                    broken = true;
                    reason = match e {
                        ContainerError::NotHere => "its data is still being synced, or was lost",
                        _ => "a data page failed its integrity check",
                    };
                }
            }
        }
        if !broken && prefix_bytes == logical_size {
            PageProbe {
                ok: true,
                prefix_pages,
                authentic_bytes: prefix_bytes,
                reason: "ok",
            }
        } else {
            if !broken && prefix_bytes != logical_size {
                reason = "authenticated pages did not add up to the stored length";
            }
            PageProbe {
                ok: false,
                prefix_pages,
                authentic_bytes: prefix_bytes,
                reason,
            }
        }
    }

    /// Checks the vault, and works out which files to copy into which new one:
    /// (the check, the state to copy from, the files, page size and layout).
    fn plan_salvage(
        &mut self,
        options: SalvageOptions,
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(CheckReport, Usable, WorkPlan, Shape), ContainerError> {
        let (live, report) = self.check_state(&mut |_, _| {}, should_stop)?;
        let live = live.ok_or(ContainerError::Damaged(
            report
                .index_reason
                .unwrap_or("the index could not be authenticated"),
        ))?;
        if options.complete {
            if (report.sync.as_ref()).is_some_and(|sync| !sync.is_complete()) {
                return Err(ContainerError::InvalidInput(
                    "not everything that was saved in this vault is here and merged, so it was not copied; let the sync finish, merge what other devices saved, and try again",
                ));
            }
            if !(report.damaged.is_empty() && report.partial.is_empty()) {
                return Err(ContainerError::InvalidInput(
                    "some files in this vault cannot be read, so it was not copied; check it first",
                ));
            }
        }
        let plan = build_plan(&report, options);
        let (old, layout) = (&live.params, options.layout.unwrap_or(live.params.layout));
        let page_size = options.page_size.unwrap_or(match (old.layout, layout) {
            (Layout::SingleFile, Layout::Packs { .. }) => old.page_size.min(PACK_PAGE_SIZE),
            // One file with such small pages could not become very large.
            (Layout::Packs { .. }, Layout::SingleFile) if old.page_size >= PACK_PAGE_SIZE => {
                DEFAULT_PAGE_SIZE
            }
            _ => old.page_size,
        });
        let (page_size, page_count) = match layout {
            Layout::SingleFile => dest_size(page_size, &plan, &live.index)?,
            // Said now, and not after the first TiB was copied.
            Layout::Packs { .. }
                if data_pages(page_size, &plan, &live.index).0 > MAX_PAGES_TO_FILL =>
            {
                return Err(too_large(page_size));
            }
            Layout::Packs { .. } => (page_size, 0),
        };
        let new = Shape {
            page_size,
            page_count,
            layout,
        };
        Ok((report, live, plan, new))
    }

    #[allow(clippy::too_many_arguments)]
    fn salvage(
        &mut self,
        dest: &Path,
        target: Option<Arc<dyn PackTarget>>,
        password: &[u8],
        keyfile_digest: Option<&[u8; 32]>,
        options: SalvageOptions,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<SalvageReport, ContainerError> {
        refuse_existing_dest(dest)?;
        let (mut report, live, plan, new) = self.plan_salvage(options, should_stop)?;
        if should_stop() {
            return Err(ContainerError::Cancelled);
        }

        let create_progress = &mut |done: u32, total: u32| {
            // Create fills reserved pages first; map into the first half
            // of the overall bar so later copies still have room.
            progress(done, total.saturating_mul(2).max(1));
        };
        let mut unfinished = create_unfinished(
            dest,
            password,
            keyfile_digest,
            self.algorithm,
            self.kdf,
            new.page_size,
            new.page_count,
            new.layout,
            false,
            create_progress,
            should_stop,
        )?;
        let new_c = &mut unfinished.container;
        new_c.set_auto_grow(true);

        let copied = target
            .map_or(Ok(()), |target| new_c.write_packs_to(target))
            .and_then(|()| {
                self.copy_plan(
                    &live,
                    &plan,
                    new_c,
                    &unfinished.lock,
                    &mut report,
                    options,
                    progress,
                    should_stop,
                )
            })
            .and_then(|()| new_c.finish_target(should_stop));
        let copied = match copied {
            Ok(()) if should_stop() => Err(ContainerError::Cancelled),
            copied => copied,
        };
        if let Err(e) = copied {
            unfinished.abandon();
            return Err(e);
        }
        drop(unfinished.finish()?);
        let (partial_recovered, partial_skipped) = split_partial(&report.partial, options);
        Ok(SalvageReport {
            dest: dest.to_path_buf(),
            used_older_generation: report.used_older_generation,
            generation: report.generation,
            recovered: report.healthy,
            partial_recovered,
            lost: report.damaged,
            partial_skipped,
            sync: report.sync,
        })
    }

    fn salvage_into_empty_dir(
        &mut self,
        dest: &Path,
        password: &[u8],
        options: SalvageOptions,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<SalvageReport, ContainerError> {
        self.salvage_into_empty_dir_inner(dest, password, options, progress, should_stop, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn salvage_into_empty_dir_inner(
        &mut self,
        dest: &Path,
        password: &[u8],
        options: SalvageOptions,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
        fail_at: Option<StageFail>,
    ) -> Result<SalvageReport, ContainerError> {
        let _ = fail_at;
        // What is staged here is one file.
        let options = match options.layout {
            Some(Layout::Packs { .. }) => {
                return Err(ContainerError::InvalidInput(
                    "a vault for a synced folder is not made this way",
                ));
            }
            _ => SalvageOptions {
                layout: Some(Layout::SingleFile),
                ..options
            },
        };
        check_existing_empty_dest(dest)?;
        if !new_password_ok(password) {
            return Err(VaultError::PasswordTooShort.into());
        }
        if should_stop() {
            return Err(ContainerError::Cancelled);
        }
        let (mut report, live, plan, new) = self.plan_salvage(options, should_stop)?;
        if should_stop() {
            return Err(ContainerError::Cancelled);
        }

        // Take the exclusive advisory lock inside `dest` (never outside it) so
        // two callers cannot stage into the same empty directory concurrently.
        let dest_lock = match store::VaultLock::try_exclusive(dest)? {
            Some(lock) => lock,
            None => return Err(ContainerError::Busy),
        };
        if let Err(e) = check_existing_empty_dest(dest) {
            drop(dest_lock);
            if !vault_path_exists(dest) {
                let _ = fs::remove_file(dest.join(store::LOCK_FILE));
            }
            return Err(e);
        }

        let tmp_pxc = store::temp_path_for(dest, CONTAINER_FILE);
        let tmp_pxh = store::temp_path_for(dest, HEADER_FILE);
        let final_pxc = dest.join(CONTAINER_FILE);
        let final_pxh = dest.join(HEADER_FILE);

        let staging_res: Result<(), ContainerError> = (|| {
            let mut pxc_guard = store::UnlinkOnDrop::new(&tmp_pxc);
            let mut pxh_guard = store::UnlinkOnDrop::new(&tmp_pxh);

            let create_progress = &mut |done: u32, total: u32| {
                progress(done, total.saturating_mul(2).max(1));
            };
            let (header, mut dest_c) = create_staged_container(
                dest,
                &tmp_pxc,
                &dest_lock,
                password,
                self.algorithm,
                self.kdf,
                new.page_size,
                new.page_count,
                create_progress,
                should_stop,
            )?;
            dest_c.set_auto_grow(true);

            let copy_res = self.copy_plan(
                &live,
                &plan,
                &mut dest_c,
                &dest_lock,
                &mut report,
                options,
                progress,
                should_stop,
            );
            if let Err(e) = copy_res {
                drop(dest_c);
                return Err(e);
            }
            if should_stop() {
                drop(dest_c);
                return Err(ContainerError::Cancelled);
            }
            if let Err(e) = dest_c.disk.file()?.sync_all() {
                drop(dest_c);
                return Err(e.into());
            }
            drop(dest_c);

            let mut hdr_file = store::create_new_file(&tmp_pxh)?;
            if let Err(e) = hdr_file
                .write_all(&header.to_bytes())
                .and_then(|()| hdr_file.sync_all())
            {
                drop(hdr_file);
                return Err(e.into());
            }
            drop(hdr_file);

            #[cfg(test)]
            if fail_at == Some(StageFail::BeforeRename) {
                return Err(ContainerError::SimulatedCrash);
            }

            if should_stop() {
                return Err(ContainerError::Cancelled);
            }
            if vault_path_exists(dest) {
                return Err(ContainerError::AlreadyExists);
            }

            // Publish vault.pxc first and fsync `dest` so the complete
            // container is durably linked before vault.pxh appears. Then
            // publish vault.pxh last and fsync `dest` again.
            fs::rename(&tmp_pxc, &final_pxc)?;
            pxc_guard.disarm();
            let mut final_pxc_guard = store::UnlinkOnDrop::new(&final_pxc);
            store::sync_dir(dest);

            #[cfg(test)]
            if fail_at == Some(StageFail::AfterContainerRename) {
                return Err(ContainerError::SimulatedCrash);
            }

            fs::rename(&tmp_pxh, &final_pxh)?;
            pxh_guard.disarm();
            final_pxc_guard.disarm();
            store::sync_dir(dest);
            Ok(())
        })();

        drop(dest_lock);
        if let Err(e) = staging_res {
            if !vault_path_exists(dest) {
                let _ = fs::remove_file(dest.join(store::LOCK_FILE));
            }
            store::sync_dir(dest);
            return Err(e);
        }

        let (partial_recovered, partial_skipped) = split_partial(&report.partial, options);
        Ok(SalvageReport {
            dest: dest.to_path_buf(),
            used_older_generation: report.used_older_generation,
            generation: report.generation,
            recovered: report.healthy,
            partial_recovered,
            lost: report.damaged,
            partial_skipped,
            sync: report.sync,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn copy_plan(
        &mut self,
        live: &Usable,
        plan: &WorkPlan,
        dest: &mut Container,
        dest_lock: &VaultLock,
        report: &mut CheckReport,
        options: SalvageOptions,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(), ContainerError> {
        let (params, index) = (&live.params, &live.index);
        let total = (plan.folders.len() + plan.files.len() + plan.partials.len()) as u32;
        let mut done = 0u32;
        if let Disk::Packs(_) = dest.disk {
            let copied = self.copy_at_once(live, plan, dest, report, should_stop, &mut || {
                done += 1;
                progress(done, total.max(1));
            })?;
            return dest.save_copied(dest_lock, copied);
        }
        // Folders first so a later file path is not treated as creating
        // an implicit parent that then collides with mkdir.
        let mut folders = plan.folders.clone();
        folders.sort_by_key(|id| {
            index
                .entries
                .iter()
                .find(|e| e.id == *id)
                .map(|e| e.name.matches('/').count())
                .unwrap_or(0)
        });
        let mut copied = Vec::new();
        for id in &folders {
            if should_stop() {
                return Err(ContainerError::Cancelled);
            }
            let entry = index
                .entries
                .iter()
                .find(|e| e.id == *id)
                .ok_or(ContainerError::Damaged("entry is missing from the index"))?;
            dest.mkdir_as(dest_lock, *id, &entry.name)?;
            copied.push(*id);
            done += 1;
            progress(done, total.max(1));
        }
        for id in &plan.files {
            if should_stop() {
                return Err(ContainerError::Cancelled);
            }
            let entry = index
                .entries
                .iter()
                .find(|e| e.id == *id)
                .ok_or(ContainerError::Damaged("entry is missing from the index"))?;
            self.copy_file(params, entry, entry.size, dest, dest_lock)?;
            if let Some(h) = report.healthy.iter().find(|h| h.id == *id)
                && h.thumbnail_ok
                && let Ok(Some(thumb)) = self.pages(params).thumbnail(entry)
            {
                let _ = dest.set_thumbnail(dest_lock, id, &thumb);
            }
            copied.push(*id);
            done += 1;
            progress(done, total.max(1));
        }
        if options.include_partial {
            for part in &plan.partials {
                if should_stop() {
                    return Err(ContainerError::Cancelled);
                }
                let entry = index
                    .entries
                    .iter()
                    .find(|e| e.id == part.id)
                    .ok_or(ContainerError::Damaged("entry is missing from the index"))?;
                self.copy_file(params, entry, part.authentic_bytes, dest, dest_lock)?;
                copied.push(part.id);
                done += 1;
                progress(done, total.max(1));
            }
        }
        // Tags for recovered ids (folders and files). Unknown ids are
        // dropped by prune.
        if !copied.is_empty() {
            dest.update_tags(dest_lock, |dest_tags| {
                for id in &copied {
                    for tag in index.tags.get(id) {
                        let _ = dest_tags.add(&[*id], tag);
                    }
                }
                Ok(())
            })?;
        }
        // Only a complete copy may claim the source's history: a merge would
        // take a file that is missing here for one that was deleted, and a
        // shortened one for the original.
        if copied.len() == index.entries.len() && plan.partials.is_empty() {
            dest.adopt_stamps(dest_lock, index)?;
        }
        progress(total, total.max(1));
        Ok(())
    }

    /// Writes all files of `plan` into the packs of `dest`, for one save: each
    /// save of a pack vault makes at least three new files.
    fn copy_at_once(
        &self,
        live: &Usable,
        plan: &WorkPlan,
        dest: &mut Container,
        report: &CheckReport,
        should_stop: &dyn Fn() -> bool,
        copied: &mut dyn FnMut(),
    ) -> Result<LogicalIndex, ContainerError> {
        let whole: HashSet<&EntryId> = plan.folders.iter().chain(&plan.files).collect();
        let partial: HashMap<&EntryId, u64> = (plan.partials.iter())
            .map(|p| (&p.id, p.authentic_bytes))
            .collect();
        let has_thumb: HashSet<&EntryId> = (report.healthy.iter())
            .filter(|h| h.thumbnail_ok)
            .map(|h| &h.id)
            .collect();
        let pages = self.pages(&live.params);
        let mut entries = Vec::new();
        for old in &live.index.entries {
            if should_stop() {
                return Err(ContainerError::Cancelled);
            }
            let size = match partial.get(&old.id) {
                Some(&size) => size,
                None if whole.contains(&old.id) => old.size,
                None => continue,
            };
            let mut new = IndexEntry {
                size,
                pages: Vec::new(),
                thumb_size: 0,
                thumb_pages: Vec::new(),
                pages_id: None,
                moves: NO_MOVES,
                name: old.name.clone(),
                about: if size == old.size {
                    old.about.clone()
                } else {
                    old.about.of_a_part()
                },
                ..*old
            };
            if new.kind == EntryKind::File {
                let mut reader = pages.reader(old, size);
                new.pages = dest.write_file(&new.id, size, &mut reader)?;
            }
            if has_thumb.contains(&old.id)
                && let Ok(Some(thumb)) = pages.thumbnail(old)
            {
                new.thumb_size = thumb.len() as u32;
                new.thumb_pages = dest.write_thumbnail(&new.id, &thumb)?;
            }
            entries.push(new);
            copied();
        }
        // As in `copy_plan`: only a complete copy may claim the history.
        let is_complete = entries.len() == live.index.entries.len() && partial.is_empty();
        let mut tags = live.index.tags.clone();
        let kept: HashSet<EntryId> = entries.iter().map(|e| e.id).collect();
        tags.prune(|id| kept.contains(id));
        if is_complete {
            let stamps = live.index.stamps.clone();
            LogicalIndex::to_save(&dest.params, entries, tags, stamps)
        } else {
            dest.next_index(entries, tags)
        }
    }

    fn copy_file(
        &mut self,
        params: &ContainerParams,
        entry: &IndexEntry,
        size: u64,
        dest: &mut Container,
        dest_lock: &VaultLock,
    ) -> Result<(), ContainerError> {
        let mut reader = self.pages(params).reader(entry, size);
        let about = if size == entry.size {
            entry.about.clone()
        } else {
            entry.about.of_a_part()
        };
        dest.add_as(dest_lock, entry.id, &entry.name, size, about, &mut reader)
    }
}

/// What the two superblock slots of `vault.pxc` hold.
type Slots = [Result<SuperParsed, ContainerError>; 2];

/// Opens a `vault.pxc` for reading only, and not through a symlink.
fn open_container_file(path: &Path) -> Result<File, ContainerError> {
    if !fs::symlink_metadata(path)?.file_type().is_file() {
        return Err(ContainerError::InvalidInput(
            "vault.pxc must be a regular file",
        ));
    }
    Ok(File::open(path)?)
}

/// Simulated failure points for [`Inspector::salvage_into_empty_dir_inner`] tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
enum StageFail {
    /// Both temp files are staged and fsynced; neither has been renamed yet.
    BeforeRename,
    /// `vault.pxc` has been renamed into place and synced; `vault.pxh` has not.
    AfterContainerRename,
}

enum Class {
    Healthy(HealthyEntry),
    Partial(PartialEntry),
    Damaged(EntryIssue),
}

struct PageProbe {
    ok: bool,
    prefix_pages: u32,
    authentic_bytes: u64,
    reason: &'static str,
}

/// Of a new vault.
struct Shape {
    page_size: u32,
    page_count: u32,
    layout: Layout,
}

struct WorkPlan {
    folders: Vec<EntryId>,
    files: Vec<EntryId>,
    partials: Vec<PartialEntry>,
}

fn build_plan(report: &CheckReport, options: SalvageOptions) -> WorkPlan {
    let mut folders = Vec::new();
    let mut files = Vec::new();
    for h in &report.healthy {
        match h.kind {
            EntryKind::Folder => folders.push(h.id),
            EntryKind::File => files.push(h.id),
        }
    }
    let partials = if options.include_partial {
        report.partial.clone()
    } else {
        Vec::new()
    };
    WorkPlan {
        folders,
        files,
        partials,
    }
}

/// How many pages the data of the files to copy takes, and about how many bytes
/// their entries do.
fn data_pages(page_size: u32, plan: &WorkPlan, index: &LogicalIndex) -> (u32, usize) {
    let room = data_room(page_size) as u32;
    let pages = |bytes: u64| pages_for_bytes(room, bytes).unwrap_or(u32::MAX);
    let whole: HashSet<EntryId> = plan.folders.iter().chain(&plan.files).copied().collect();
    let partial: HashMap<EntryId, u64> =
        (plan.partials.iter().map(|p| (p.id, p.authentic_bytes))).collect();
    let (mut data, mut names_len) = (0u32, 0usize);
    for e in &index.entries {
        let (bytes, thumb) = if whole.contains(&e.id) {
            (e.size, e.thumb_size)
        } else if let Some(bytes) = partial.get(&e.id) {
            (*bytes, 0)
        } else {
            continue;
        };
        data = data.saturating_add(pages(bytes));
        data = data.saturating_add(pages(u64::from(thumb)));
        names_len = names_len.saturating_add(e.name.len().saturating_add(96));
    }
    (data, names_len)
}

/// Page size and page count for a single file with what is copied. The pages
/// are larger than asked for if there would be too many of them.
fn dest_size(
    mut page_size: u32,
    plan: &WorkPlan,
    index: &LogicalIndex,
) -> Result<(u32, u32), ContainerError> {
    loop {
        let (data, names_len) = data_pages(page_size, plan, index);
        let index_bytes = (names_len.saturating_add(4096)) as u64;
        let n_index = pages_for_bytes(index_room(page_size) as u32, index_bytes.max(1))?;
        let needed = data
            .saturating_add(n_index.saturating_mul(2))
            .saturating_add(2)
            .max(super::RECOMMENDED_MIN_PAGE_COUNT);
        let fits = capacity_buckets().iter().copied().find(|&b| b >= needed);
        if let Some(page_count) = fits {
            return Ok((page_size, page_count));
        }
        if page_size >= MAX_PAGE_SIZE {
            return Err(ContainerError::Full);
        }
        page_size = page_size.saturating_mul(2).min(MAX_PAGE_SIZE);
    }
}

fn split_partial(
    partial: &[PartialEntry],
    options: SalvageOptions,
) -> (Vec<PartialEntry>, Vec<PartialEntry>) {
    if options.include_partial {
        (partial.to_vec(), Vec::new())
    } else {
        (Vec::new(), partial.to_vec())
    }
}

fn ordered_roots(slots: &Slots) -> Vec<&SuperParsed> {
    let mut roots: Vec<&SuperParsed> = slots.iter().filter_map(|s| s.as_ref().ok()).collect();
    roots.sort_by_key(|s| std::cmp::Reverse(s.generation));
    roots.dedup_by(|a, b| a.same_root(b));
    roots
}

fn check_existing_empty_dest(dest: &Path) -> Result<(), ContainerError> {
    let meta = match fs::symlink_metadata(dest) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(ContainerError::InvalidInput(
                "the recovery destination directory does not exist",
            ));
        }
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(ContainerError::InvalidInput(
            "the recovery destination must be an existing directory",
        ));
    }
    if fs::symlink_metadata(dest.join(HEADER_FILE)).is_ok()
        || fs::symlink_metadata(dest.join(CONTAINER_FILE)).is_ok()
    {
        return Err(ContainerError::AlreadyExists);
    }
    for entry in fs::read_dir(dest)? {
        let entry = entry?;
        if entry.file_name() == store::LOCK_FILE {
            let lock_meta = fs::symlink_metadata(entry.path())?;
            if lock_meta.file_type().is_symlink() || !lock_meta.file_type().is_file() {
                return Err(ContainerError::InvalidInput(
                    "the recovery destination contains an invalid .pyxis.lock entry",
                ));
            }
            continue;
        }
        return Err(ContainerError::InvalidInput(
            "the recovery destination is not empty; a recovered container is only written to an empty folder and never overwrites an existing vault",
        ));
    }
    Ok(())
}

fn refuse_existing_dest(dest: &Path) -> Result<(), ContainerError> {
    if dest.join(HEADER_FILE).exists() || dest.join(CONTAINER_FILE).exists() {
        return Err(ContainerError::AlreadyExists);
    }
    if dest.exists() && dest.is_file() {
        return Err(ContainerError::InvalidInput(
            "the recovery destination must be a new folder, not an existing file",
        ));
    }
    if dest.exists() && dest.is_dir() {
        let empty = fs::read_dir(dest)?
            .flatten()
            .all(|item| item.file_name() == store::LOCK_FILE);
        if !empty {
            return Err(ContainerError::InvalidInput(
                "the recovery destination is not empty; a recovered container is only written to a new or empty folder and never overwrites an existing vault",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
impl Container {
    pub(crate) fn test_data_offsets(&self, id: &EntryId) -> Vec<u64> {
        let e = self.lookup(id).expect("entry");
        e.pages
            .iter()
            .map(|p| super::data_offset(self.params.page_size, p.index))
            .collect()
    }

    pub(crate) fn test_index_offsets(&self) -> Vec<u64> {
        self.index_pages
            .iter()
            .map(|p| super::data_offset(self.params.page_size, p.index))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::data_offset;
    use crate::container::{MAX_PACK_PAGE_SIZE, SuperblockHealth};
    use crate::store;
    use crate::store::CONTAINER_FILE;
    use crate::vault::Algorithm;
    use std::collections::HashSet;
    use std::fs::{self, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const PW: &[u8] = b"testpass";
    const PAGE: u32 = 1024;
    const PAGES: u32 = 16;

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Scratch {
            static N: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "pyxis-recover-test-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Scratch(dir)
        }
        fn vault(&self) -> PathBuf {
            self.0.join("vault")
        }
        fn dest(&self) -> PathBuf {
            self.0.join("recovered")
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn create_at(dir: &Path) -> (store::VaultLock, Container) {
        let (_h, _k, lock, c) =
            Container::create_for_tests(dir, PW, Algorithm::XChaCha20Poly1305, PAGE, PAGES)
                .unwrap();
        (lock, c)
    }

    fn reopen(dir: &Path) -> (VaultKey, store::VaultLock, Container) {
        let (lock, header) = store::open_exclusive(dir).unwrap();
        let key = crate::vault::unlock(&header, PW).unwrap();
        let c = Container::open(dir, key.duplicate(), &lock).unwrap();
        (key, lock, c)
    }

    fn patch(path: &Path, offset: u64) {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        let mut buf = [0u8; 1];
        file.read_exact(&mut buf).unwrap();
        buf[0] ^= 0xff;
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&buf).unwrap();
    }

    fn pxc_bytes(dir: &Path) -> Vec<u8> {
        fs::read(dir.join(CONTAINER_FILE)).unwrap()
    }

    fn names(list: &[impl AsRef<str>]) -> HashSet<String> {
        list.iter().map(|s| s.as_ref().to_string()).collect()
    }

    fn healthy_names(report: &CheckReport) -> HashSet<String> {
        report.healthy.iter().map(|e| e.name.clone()).collect()
    }

    #[test]
    fn check_reports_a_healthy_container_as_fully_ok() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, mut c) = create_at(&vault);
        c.add(&lock, "ok.txt", b"hello").unwrap();
        c.mkdir(&lock, "Album").unwrap();
        let report = c.check(&mut |_, _| {}, &|| false).unwrap();
        assert!(report.is_fully_ok(), "{report:?}");
        assert_eq!(healthy_names(&report), names(&["ok.txt", "Album"]));
        assert!(report.damaged.is_empty());
        assert!(report.partial.is_empty());
    }

    #[test]
    fn check_and_salvage_isolate_a_corrupt_data_page() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, mut c) = create_at(&vault);
        c.mkdir(&lock, "Album").unwrap();
        c.add(&lock, "Album/good.txt", b"keep me").unwrap();
        let bad_id = c
            .add(&lock, "Album/bad.txt", b"this page will be damaged")
            .unwrap();
        c.update_tags(&lock, |tags| {
            tags.add(&[bad_id], "keep-tag").unwrap();
            // also tag the good file after we know its id
            Ok(())
        })
        .unwrap();
        let good_id = c
            .list()
            .into_iter()
            .find(|e| e.name == "Album/good.txt")
            .unwrap()
            .id;
        c.update_tags(&lock, |tags| tags.add(&[good_id], "holiday"))
            .unwrap();
        c.set_thumbnail(&lock, &good_id, b"\xff\xd8thumb").unwrap();
        let offsets = c.test_data_offsets(&bad_id);
        drop(c);
        drop(lock);
        patch(&vault.join(CONTAINER_FILE), offsets[0] + 50);
        let before = pxc_bytes(&vault);

        let (key, lock, mut c) = reopen(&vault);
        let report = c.check(&mut |_, _| {}, &|| false).unwrap();
        assert!(!report.is_fully_ok());
        assert_eq!(healthy_names(&report), names(&["Album", "Album/good.txt"]));
        assert_eq!(report.damaged.len(), 1);
        assert_eq!(report.damaged[0].name.as_deref(), Some("Album/bad.txt"));
        assert!(
            report.damaged[0].reason.contains("integrity"),
            "{:?}",
            report.damaged[0]
        );
        let good = report
            .healthy
            .iter()
            .find(|e| e.name == "Album/good.txt")
            .unwrap();
        assert!(good.thumbnail_ok);

        let dest = tmp.dest();
        let salvaged = c
            .salvage(
                &dest,
                PW,
                SalvageOptions::default(),
                &mut |_, _| {},
                &|| false,
            )
            .unwrap();
        assert_eq!(pxc_bytes(&vault), before, "source container was modified");
        assert_eq!(
            salvaged
                .recovered
                .iter()
                .map(|e| e.name.clone())
                .collect::<HashSet<_>>(),
            names(&["Album", "Album/good.txt"])
        );
        assert_eq!(salvaged.lost.len(), 1);
        assert_eq!(salvaged.lost[0].name.as_deref(), Some("Album/bad.txt"));
        drop(c);
        drop(lock);
        drop(key);

        let (_k, dlock, dest_c) = reopen(&dest);
        let listed: HashSet<_> = dest_c.list().into_iter().map(|e| e.name).collect();
        assert_eq!(listed, names(&["Album", "Album/good.txt"]));
        let dest_good = dest_c
            .list()
            .into_iter()
            .find(|e| e.name == "Album/good.txt")
            .unwrap();
        assert_eq!(*dest_c.read(&dest_good.id).unwrap(), b"keep me");
        assert_eq!(
            dest_c
                .thumbnail(&dest_good.id)
                .unwrap()
                .as_ref()
                .map(|v| v.as_slice()),
            Some(&b"\xff\xd8thumb"[..])
        );
        assert!(dest_c.tags().has(&dest_good.id, "holiday"));
        assert!(!dest_c.list().iter().any(|e| e.name == "Album/bad.txt"));
        drop(dest_c);
        drop(dlock);
    }

    #[test]
    fn salvage_uses_the_older_root_when_the_newest_superblock_is_corrupt() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, mut c) = create_at(&vault);
        c.add(&lock, "first.txt", b"generation two").unwrap();
        c.add(&lock, "second.txt", b"generation three").unwrap();
        // After two adds the newest root is slot 0 (create wrote both as
        // gen 1; first add wrote slot 1; second add wrote slot 0).
        drop(c);
        drop(lock);
        patch(&vault.join(CONTAINER_FILE), 50);

        let (_k, lock, mut c) = reopen(&vault);
        assert_eq!(c.health(), SuperblockHealth::Degraded);
        let report = c.check(&mut |_, _| {}, &|| false).unwrap();
        assert!(!report.slots[0].authentic);
        assert!(report.slots[1].authentic);
        assert_eq!(healthy_names(&report), names(&["first.txt"]));
        assert!(report.damaged.is_empty());

        let dest = tmp.dest();
        let salvaged = c
            .salvage(
                &dest,
                PW,
                SalvageOptions::default(),
                &mut |_, _| {},
                &|| false,
            )
            .unwrap();
        assert_eq!(
            salvaged
                .recovered
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            vec!["first.txt"]
        );
        drop(c);
        drop(lock);
        let (_k, dlock, dest_c) = reopen(&dest);
        let listed: HashSet<_> = dest_c.list().into_iter().map(|e| e.name).collect();
        assert_eq!(listed, names(&["first.txt"]));
        drop(dest_c);
        drop(dlock);
    }

    #[test]
    fn a_corrupt_older_superblock_still_recovers_the_live_generation() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, mut c) = create_at(&vault);
        c.add(&lock, "first.txt", b"one").unwrap();
        c.add(&lock, "second.txt", b"two").unwrap();
        drop(c);
        drop(lock);
        // Slot 1 holds the older generation after the second add.
        patch(&vault.join(CONTAINER_FILE), u64::from(PAGE) + 50);

        let (_k, lock, mut c) = reopen(&vault);
        assert_eq!(c.health(), SuperblockHealth::Degraded);
        let report = c.check(&mut |_, _| {}, &|| false).unwrap();
        assert!(!report.slots[1].authentic);
        assert!(report.slots[0].authentic);
        assert!(!report.used_older_generation);
        assert_eq!(healthy_names(&report), names(&["first.txt", "second.txt"]));

        let dest = tmp.dest();
        c.salvage(
            &dest,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap();
        drop(c);
        drop(lock);
        let (_k, dlock, dest_c) = reopen(&dest);
        let listed: HashSet<_> = dest_c.list().into_iter().map(|e| e.name).collect();
        assert_eq!(listed, names(&["first.txt", "second.txt"]));
        drop(dest_c);
        drop(dlock);
    }

    #[test]
    fn a_corrupt_newer_index_falls_back_to_the_older_generation() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, mut c) = create_at(&vault);
        c.add(&lock, "first.txt", b"kept").unwrap();
        c.add(&lock, "second.txt", b"only in the newer index")
            .unwrap();
        let index_pages = c.test_index_offsets();
        drop(c);
        drop(lock);
        assert!(!index_pages.is_empty());
        patch(&vault.join(CONTAINER_FILE), index_pages[0] + 50);

        let (_k, lock, mut c) = reopen(&vault);
        assert_eq!(c.health(), SuperblockHealth::Degraded);
        let report = c.check(&mut |_, _| {}, &|| false).unwrap();
        assert!(report.used_older_generation);
        assert!(report.index_ok);
        assert_eq!(healthy_names(&report), names(&["first.txt"]));

        let dest = tmp.dest();
        c.salvage(
            &dest,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap();
        drop(c);
        drop(lock);
        let (_k, dlock, dest_c) = reopen(&dest);
        let listed: HashSet<_> = dest_c.list().into_iter().map(|e| e.name).collect();
        assert_eq!(listed, names(&["first.txt"]));
        drop(dest_c);
        drop(dlock);
    }

    #[test]
    fn partial_files_are_reported_and_optionally_copied_as_an_authenticated_prefix() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, mut c) = create_at(&vault);
        // Three data pages at a 1 KiB page size (payload is 963 bytes).
        let body = vec![b'x'; 2000];
        let id = c.add(&lock, "big.bin", &body).unwrap();
        let offsets = c.test_data_offsets(&id);
        assert!(
            offsets.len() >= 3,
            "need a multi-page file, got {}",
            offsets.len()
        );
        drop(c);
        drop(lock);
        // Corrupt the second page so the first page is still a valid prefix.
        patch(&vault.join(CONTAINER_FILE), offsets[1] + 50);

        let (_k, lock, mut c) = reopen(&vault);
        let report = c.check(&mut |_, _| {}, &|| false).unwrap();
        assert!(report.healthy.is_empty());
        assert_eq!(report.partial.len(), 1);
        let part = &report.partial[0];
        assert_eq!(part.name, "big.bin");
        assert_eq!(part.original_size, 2000);
        assert!(part.authentic_bytes > 0 && part.authentic_bytes < 2000);
        assert_eq!(part.authentic_pages, 1);

        let skipped = tmp.0.join("skipped");
        let skipped_report = c
            .salvage(
                &skipped,
                PW,
                SalvageOptions {
                    include_partial: false,
                    ..SalvageOptions::default()
                },
                &mut |_, _| {},
                &|| false,
            )
            .unwrap();
        assert!(skipped_report.recovered.is_empty());
        assert_eq!(skipped_report.partial_skipped.len(), 1);
        drop(c);
        drop(lock);
        let (_k, dlock, skipped_c) = reopen(&skipped);
        assert!(skipped_c.list().is_empty());
        drop(skipped_c);
        drop(dlock);

        let (_k, lock, mut c) = reopen(&vault);
        let dest = tmp.dest();
        let included = c
            .salvage(
                &dest,
                PW,
                SalvageOptions {
                    include_partial: true,
                    ..SalvageOptions::default()
                },
                &mut |_, _| {},
                &|| false,
            )
            .unwrap();
        assert_eq!(included.partial_recovered.len(), 1);
        drop(c);
        drop(lock);
        let (_k, dlock, dest_c) = reopen(&dest);
        let entry = dest_c.list().into_iter().next().unwrap();
        assert_eq!(entry.name, "big.bin");
        let got = dest_c.read(&entry.id).unwrap();
        assert_eq!(
            got.len() as u64,
            included.partial_recovered[0].authentic_bytes
        );
        assert_eq!(*got, body[..got.len()]);
        drop(dest_c);
        drop(dlock);
    }

    #[test]
    fn salvage_refuses_an_existing_vault_and_cancel_leaves_no_destination() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, mut c) = create_at(&vault);
        c.add(&lock, "a.txt", b"data").unwrap();
        let dest = tmp.dest();
        // A folder that already contains a vault must not be overwritten.
        let (_h, _k, _l, _c) =
            Container::create_for_tests(&dest, PW, Algorithm::XChaCha20Poly1305, PAGE, PAGES)
                .unwrap();
        let err = c
            .salvage(
                &dest,
                PW,
                SalvageOptions::default(),
                &mut |_, _| {},
                &|| false,
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                ContainerError::AlreadyExists | ContainerError::InvalidInput(_)
            ),
            "{err}"
        );

        let other = tmp.0.join("other");
        let err = c
            .salvage(
                &other,
                PW,
                SalvageOptions::default(),
                &mut |_, _| {},
                &|| true,
            )
            .unwrap_err();
        assert!(matches!(err, ContainerError::Cancelled), "{err}");
        assert!(!other.exists());
        assert_eq!(names_in(&tmp.0), ["recovered", "vault"]);
        drop(c);
        drop(lock);
    }

    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = (dir.read_dir().unwrap())
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Renaming a folder with files that are still being uploaded fails or
    /// loses some of them on a network mount, so there must be no other folder.
    #[test]
    fn a_copy_is_made_in_its_folder_and_is_no_vault_until_it_is_complete() {
        for layout in [Layout::SingleFile, Layout::Packs { hide_used: false }] {
            for is_there in [false, true] {
                let tmp = Scratch::new();
                let (lock, mut c) = create_at(&tmp.vault());
                c.add(&lock, "a.txt", b"first").unwrap();
                c.add(&lock, "b.txt", b"second").unwrap();
                let dest = tmp.dest();
                if is_there {
                    fs::create_dir(&dest).unwrap();
                }

                // Cancelled after the first file.
                let copied = std::cell::Cell::new(0);
                let result = c.convert(
                    &dest,
                    PW,
                    None,
                    layout,
                    None,
                    &mut |done, total| {
                        if total == 2 {
                            copied.set(done);
                        }
                    },
                    &|| copied.get() == 1,
                );
                assert!(matches!(result, Err(ContainerError::Cancelled)));
                assert_eq!(copied.get(), 1);
                assert_eq!(dest.exists(), is_there);
                if is_there {
                    assert!(names_in(&dest).is_empty());
                }

                let mut seen = 0;
                c.convert(
                    &dest,
                    PW,
                    None,
                    layout,
                    None,
                    &mut |_, _| {
                        seen += 1;
                        assert_eq!(names_in(&tmp.0), ["recovered", "vault"]);
                        assert!(!dest.join(HEADER_FILE).exists());
                    },
                    &|| false,
                )
                .unwrap();
                assert!(seen > 0);
                assert_eq!(names_in(&tmp.0), ["recovered", "vault"]);
                let (_k, _lock, copy) = reopen(&dest);
                assert_eq!(copy.list().len(), 2);
            }
        }
    }

    #[test]
    fn check_reports_both_superblocks_unreadable_without_writing() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, c) = create_at(&vault);
        drop(c);
        drop(lock);
        patch(&vault.join(CONTAINER_FILE), 50);
        patch(&vault.join(CONTAINER_FILE), u64::from(PAGE) + 50);
        let (lock, header) = store::open_exclusive(&vault).unwrap();
        let key = crate::vault::unlock(&header, PW).unwrap();
        let report = check(&vault, key, &lock, &mut |_, _| {}, &|| false).unwrap();
        assert!(!report.slots[0].authentic);
        assert!(!report.slots[1].authentic);
        assert!(!report.index_ok);
        assert!(report.healthy.is_empty());
        drop(lock);
    }

    #[test]
    fn check_and_salvage_finish_an_interrupted_rekey_first() {
        use crate::container::{
            COMMIT_MARKER, OLD_CONTAINER, OLD_HEADER, PENDING_CONTAINER, PENDING_HEADER,
            needs_recover,
        };

        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, mut c) = create_at(&vault);
        c.add(&lock, "keep.txt", b"payload").unwrap();
        drop(c);
        drop(lock);

        // Crash after commit, mid-install: live files already at *.old,
        // new files still at *.rekey. The password is unchanged.
        fs::copy(vault.join(HEADER_FILE), vault.join(PENDING_HEADER)).unwrap();
        fs::copy(vault.join(CONTAINER_FILE), vault.join(PENDING_CONTAINER)).unwrap();
        fs::write(vault.join(COMMIT_MARKER), b"").unwrap();
        let header_bytes = fs::read(vault.join(HEADER_FILE)).unwrap();
        fs::rename(vault.join(HEADER_FILE), vault.join(OLD_HEADER)).unwrap();
        fs::rename(vault.join(CONTAINER_FILE), vault.join(OLD_CONTAINER)).unwrap();
        assert!(needs_recover(&vault));
        assert!(!vault.join(HEADER_FILE).exists());

        // Take the lock without open_exclusive, which would recover first,
        // so check() itself has to finish the rekey.
        let lock = store::VaultLock::try_exclusive(&vault)
            .unwrap()
            .expect("lock");
        let header = crate::vault::Header::from_bytes(&header_bytes).unwrap();
        let key = crate::vault::unlock(&header, PW).unwrap();
        let report = check(&vault, key.duplicate(), &lock, &mut |_, _| {}, &|| false).unwrap();
        assert!(report.is_fully_ok(), "{report:?}");
        assert!(
            report.healthy.iter().any(|e| e.name == "keep.txt"),
            "{report:?}"
        );
        assert!(vault.join(HEADER_FILE).is_file());
        assert!(vault.join(CONTAINER_FILE).is_file());
        assert!(!needs_recover(&vault));

        let dest = tmp.dest();
        let salvaged = salvage(
            &vault,
            key,
            &lock,
            &dest,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap();
        assert_eq!(salvaged.recovered.len(), 1);
        drop(lock);
        let (_k, dlock, dest_c) = reopen(&dest);
        let entry = dest_c
            .list()
            .into_iter()
            .find(|e| e.name == "keep.txt")
            .unwrap();
        assert_eq!(*dest_c.read(&entry.id).unwrap(), b"payload");
        drop(dest_c);
        drop(dlock);
    }

    #[test]
    fn check_and_salvage_aes_corrupt_thumb_middle_hole_and_truncated_file() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (_h, old_key, lock, mut c) =
            Container::create_for_tests(&vault, PW, Algorithm::Aes256Gcm, PAGE, 64).unwrap();
        let unit = crate::container::data_payload_bytes(PAGE) as usize;

        // 1) Healthy file whose thumbnail page will be corrupted.
        let thumb_id = c.add(&lock, "with_thumb.jpg", b"photo-bytes").unwrap();
        c.set_thumbnail(&lock, &thumb_id, b"\xFF\xD8\xFFthumb")
            .unwrap();

        // 2) 3-page file whose MIDDLE page (page 1 of 3) will be corrupted:
        //    salvage with include_partial must copy ONLY page 0 (never post-hole bytes).
        let multi: Vec<u8> = (0..(unit * 3)).map(|i| (i % 251) as u8).collect();
        let multi_id = c.add(&lock, "three_pages.bin", &multi).unwrap();
        let multi_offsets = c.test_data_offsets(&multi_id);
        assert_eq!(multi_offsets.len(), 3);

        // Find thumbnail page offset from container index.
        let thumb_page = c
            .index
            .entries
            .iter()
            .find(|e| e.id == thumb_id)
            .expect("thumb entry")
            .thumb_pages[0]
            .index;
        let thumb_offset = data_offset(PAGE, thumb_page);
        drop(c);
        drop(lock);

        patch(&vault.join(CONTAINER_FILE), thumb_offset + 50);
        patch(&vault.join(CONTAINER_FILE), multi_offsets[1] + 50);

        let (_k, lock, mut c) = reopen(&vault);
        let report = c.check(&mut |_, _| {}, &|| false).unwrap();
        assert!(!report.is_fully_ok());
        let thumb_entry = report
            .healthy
            .iter()
            .find(|e| e.name == "with_thumb.jpg")
            .expect("file itself is still healthy");
        assert!(!thumb_entry.thumbnail_ok);

        let partial = report
            .partial
            .iter()
            .find(|e| e.name == "three_pages.bin")
            .expect("middle-hole file reported as partial");
        assert_eq!(partial.authentic_bytes, unit as u64);

        let dest = tmp.dest();
        let salvaged = c
            .salvage(
                &dest,
                PW,
                SalvageOptions {
                    include_partial: true,
                    ..SalvageOptions::default()
                },
                &mut |_, _| {},
                &|| false,
            )
            .unwrap();
        assert_eq!(salvaged.recovered.len(), 1);
        assert_eq!(salvaged.partial_recovered.len(), 1);
        drop(c);
        drop(lock);

        // Reopen salvaged AES vault: fresh master key (old key rejected), exact
        // healthy file without corrupt thumb, and strict authenticated prefix only.
        let (new_key, dlock, dest_c) = reopen(&dest);
        assert_eq!(new_key.algorithm(), Algorithm::Aes256Gcm);
        assert_ne!(new_key.master(), old_key.master());
        let ok_entry = dest_c
            .list()
            .into_iter()
            .find(|e| e.name == "with_thumb.jpg")
            .unwrap();
        assert_eq!(*dest_c.read(&ok_entry.id).unwrap(), b"photo-bytes");
        assert_eq!(dest_c.thumbnail(&ok_entry.id).unwrap(), None);
        let part_entry = dest_c
            .list()
            .into_iter()
            .find(|e| e.name == "three_pages.bin")
            .unwrap();
        assert_eq!(*dest_c.read(&part_entry.id).unwrap(), &multi[..unit]);
        drop(dest_c);
        assert!(Container::open(&dest, old_key, &dlock).is_err());
        drop(dlock);

        // Truncated vault.pxc is refused cleanly by check().
        let trunc_tmp = Scratch::new();
        let trunc_vault = trunc_tmp.vault();
        let (tlock, tc) = create_at(&trunc_vault);
        drop(tc);
        drop(tlock);
        let pxc = trunc_vault.join(CONTAINER_FILE);
        let f = OpenOptions::new().write(true).open(&pxc).unwrap();
        f.set_len(u64::from(PAGE) * 2).unwrap();
        drop(f);
        let (tlock, header) = store::open_exclusive(&trunc_vault).unwrap();
        let tkey = crate::vault::unlock(&header, PW).unwrap();
        let trunc_report = check(&trunc_vault, tkey, &tlock, &mut |_, _| {}, &|| false).unwrap();
        assert!(!trunc_report.is_fully_ok());
        assert!(!trunc_report.index_ok);
        assert!(trunc_report.index_reason.is_some_and(|r| !r.is_empty()));
    }

    #[cfg(unix)]
    struct RestoreMode(Vec<(PathBuf, u32)>);
    #[cfg(unix)]
    impl RestoreMode {
        fn new() -> Self {
            Self(Vec::new())
        }
        fn set(&mut self, path: &Path, mode: u32, restore_mode: u32) {
            use std::os::unix::fs::PermissionsExt;
            self.0.push((path.to_path_buf(), restore_mode));
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }
    }
    #[cfg(unix)]
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            for (path, mode) in self.0.iter().rev() {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(*mode));
            }
        }
    }

    #[test]
    fn salvage_into_empty_dir_recovers_degraded_vault_and_passes_check() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (old_header, old_key, lock, mut c) =
            Container::create_for_tests(&vault, PW, Algorithm::XChaCha20Poly1305, PAGE, PAGES)
                .unwrap();
        c.mkdir(&lock, "Docs").unwrap();
        let id1 = c
            .add(&lock, "Docs/keep.txt", b"important-plaintext")
            .unwrap();
        c.set_thumbnail(&lock, &id1, b"\xff\xd8thumb-bytes")
            .unwrap();
        c.update_tags(&lock, |tags| tags.add(&[id1], "vital"))
            .unwrap();
        c.add(&lock, "Docs/torn.txt", b"in newer slot").unwrap();
        drop(c);
        drop(lock);

        // 5 mutations after create (gen 1): mkdir -> slot 1 (gen 2),
        // add(keep) -> slot 0 (gen 3), thumb -> slot 1 (gen 4),
        // tags -> slot 0 (gen 5), add(torn) -> slot 1 (gen 6).
        // Corrupt slot 1 (newest superblock) -> degraded vault falling back to slot 0.
        patch(&vault.join(CONTAINER_FILE), u64::from(PAGE) + 50);
        let before = pxc_bytes(&vault);

        // Place `dest` inside a read-only parent (like `/run/pyxis/vaults` on
        // pyxisOS) so any attempt to create a sibling temp folder fails.
        let mount_parent = tmp.0.join("vaults-parent");
        let dest = mount_parent.join("exposed-uuid");
        fs::create_dir_all(&dest).unwrap();

        #[cfg(unix)]
        let mut modes = RestoreMode::new();
        #[cfg(unix)]
        modes.set(&mount_parent, 0o555, 0o700);

        let dest_pw = b"recovered-pass";
        let salvaged = salvage_into_empty_dir(
            &vault,
            old_key.duplicate(),
            &dest,
            dest_pw,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap();

        assert_eq!(salvaged.dest, dest);
        assert_eq!(pxc_bytes(&vault), before, "source container was modified");
        assert_eq!(
            salvaged
                .recovered
                .iter()
                .map(|e| e.name.clone())
                .collect::<HashSet<_>>(),
            names(&["Docs", "Docs/keep.txt"])
        );

        // No sibling created in parent; no leftover temp files inside `dest`.
        let parent_entries: Vec<_> = fs::read_dir(&mount_parent)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(parent_entries, vec!["exposed-uuid"]);
        let dest_entries: HashSet<String> = fs::read_dir(&dest)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(dest_entries.contains(HEADER_FILE));
        assert!(dest_entries.contains(CONTAINER_FILE));
        assert!(
            !dest_entries.iter().any(|n| n.ends_with(".pxtmp")),
            "leftover temp file in dest: {dest_entries:?}"
        );

        // Plaintext never reached disk in `dest`.
        for name in [HEADER_FILE, CONTAINER_FILE] {
            let raw = fs::read(dest.join(name)).unwrap();
            assert!(!raw.windows(19).any(|w| w == b"important-plaintext"));
            assert!(!raw.windows(8).any(|w| w == b"keep.txt"));
        }

        // Reopen with new password: fresh key, fresh vault id, clean health, check passes.
        let (dlock, new_header) = store::open_exclusive(&dest).unwrap();
        assert_ne!(
            new_header.container().vault_id,
            old_header.container().vault_id
        );
        let new_key = crate::vault::unlock(&new_header, dest_pw).unwrap();
        assert_ne!(new_key.master(), old_key.master());
        assert!(crate::vault::unlock(&new_header, PW).is_err());

        let mut dest_c = Container::open(&dest, new_key, &dlock).unwrap();
        assert_eq!(dest_c.health(), SuperblockHealth::Clean);
        let check_report = dest_c.check(&mut |_, _| {}, &|| false).unwrap();
        assert!(check_report.is_fully_ok(), "{check_report:?}");
        let entry = dest_c
            .list()
            .into_iter()
            .find(|e| e.name == "Docs/keep.txt")
            .unwrap();
        assert_eq!(*dest_c.read(&entry.id).unwrap(), b"important-plaintext");
        assert_eq!(
            dest_c
                .thumbnail(&entry.id)
                .unwrap()
                .as_ref()
                .map(|v| v.as_slice()),
            Some(&b"\xff\xd8thumb-bytes"[..])
        );
        assert!(dest_c.tags().has(&entry.id, "vital"));
        drop(dest_c);
        assert!(Container::open(&dest, old_key, &dlock).is_err());
        drop(dlock);
        #[cfg(unix)]
        drop(modes);
    }

    #[test]
    fn salvage_into_empty_dir_refuses_non_empty_or_invalid_destination() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (_h, key, lock, mut c) =
            Container::create_for_tests(&vault, PW, Algorithm::XChaCha20Poly1305, PAGE, PAGES)
                .unwrap();
        c.add(&lock, "a.txt", b"data").unwrap();
        drop(c);
        drop(lock);

        // Missing directory.
        let missing = tmp.0.join("does-not-exist");
        let err = salvage_into_empty_dir(
            &vault,
            key.duplicate(),
            &missing,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap_err();
        assert!(matches!(err, ContainerError::InvalidInput(_)), "{err}");

        // Regular file.
        let as_file = tmp.0.join("plain.txt");
        fs::write(&as_file, b"keep").unwrap();
        let err = salvage_into_empty_dir(
            &vault,
            key.duplicate(),
            &as_file,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap_err();
        assert!(matches!(err, ContainerError::InvalidInput(_)), "{err}");
        assert_eq!(fs::read(&as_file).unwrap(), b"keep");

        // Directory with an unrelated file.
        let non_empty = tmp.0.join("non-empty");
        fs::create_dir(&non_empty).unwrap();
        fs::write(non_empty.join("note.txt"), b"do not touch").unwrap();
        let err = salvage_into_empty_dir(
            &vault,
            key.duplicate(),
            &non_empty,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap_err();
        assert!(matches!(err, ContainerError::InvalidInput(_)), "{err}");
        assert_eq!(
            fs::read(non_empty.join("note.txt")).unwrap(),
            b"do not touch"
        );

        // Directory already holding vault.pxh.
        let has_pxh = tmp.0.join("has-pxh");
        fs::create_dir(&has_pxh).unwrap();
        fs::write(has_pxh.join(HEADER_FILE), b"existing-header").unwrap();
        let err = salvage_into_empty_dir(
            &vault,
            key.duplicate(),
            &has_pxh,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap_err();
        assert!(matches!(err, ContainerError::AlreadyExists), "{err}");
        assert_eq!(
            fs::read(has_pxh.join(HEADER_FILE)).unwrap(),
            b"existing-header"
        );

        // Directory already holding vault.pxc.
        let has_pxc = tmp.0.join("has-pxc");
        fs::create_dir(&has_pxc).unwrap();
        fs::write(has_pxc.join(CONTAINER_FILE), b"existing-container").unwrap();
        let err = salvage_into_empty_dir(
            &vault,
            key.duplicate(),
            &has_pxc,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap_err();
        assert!(matches!(err, ContainerError::AlreadyExists), "{err}");
        assert_eq!(
            fs::read(has_pxc.join(CONTAINER_FILE)).unwrap(),
            b"existing-container"
        );

        // Symlink to an empty directory must be refused.
        #[cfg(unix)]
        {
            let real_empty = tmp.0.join("real-empty");
            fs::create_dir(&real_empty).unwrap();
            let link = tmp.0.join("link-empty");
            std::os::unix::fs::symlink(&real_empty, &link).unwrap();
            let err = salvage_into_empty_dir(
                &vault,
                key.duplicate(),
                &link,
                PW,
                SalvageOptions::default(),
                &mut |_, _| {},
                &|| false,
            )
            .unwrap_err();
            assert!(matches!(err, ContainerError::InvalidInput(_)), "{err}");
            assert!(fs::read_dir(&real_empty).unwrap().next().is_none());
        }
    }

    #[test]
    fn salvage_into_empty_dir_reads_readonly_source_without_lock_file() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, mut c) = create_at(&vault);
        c.add(&lock, "ro-file.txt", b"read only source payload")
            .unwrap();
        c.add(&lock, "ro-newer.txt", b"torn slot").unwrap();
        drop(c);
        drop(lock);

        // Remove `.pyxis.lock` and degrade slot 0, then make `vault` read-only.
        let _ = fs::remove_file(vault.join(store::LOCK_FILE));
        patch(&vault.join(CONTAINER_FILE), 50);

        #[cfg(unix)]
        let mut modes = RestoreMode::new();
        #[cfg(unix)]
        {
            modes.set(&vault.join(HEADER_FILE), 0o444, 0o600);
            modes.set(&vault.join(CONTAINER_FILE), 0o444, 0o600);
            modes.set(&vault, 0o555, 0o700);
        }

        let header = store::read_header(&vault).unwrap();
        let key = crate::vault::unlock(&header, PW).unwrap();
        let dest = tmp.dest();
        fs::create_dir(&dest).unwrap();

        let report = salvage_into_empty_dir(
            &vault,
            key,
            &dest,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap();
        assert_eq!(report.recovered.len(), 1);
        assert_eq!(report.recovered[0].name, "ro-file.txt");
        assert!(
            !vault.join(store::LOCK_FILE).exists(),
            "read-only source must not have .pyxis.lock created"
        );

        let (_k, dlock, mut dest_c) = reopen(&dest);
        assert_eq!(dest_c.health(), SuperblockHealth::Clean);
        assert!(
            dest_c
                .check(&mut |_, _| {}, &|| false)
                .unwrap()
                .is_fully_ok()
        );
        let entry = dest_c.list().into_iter().next().unwrap();
        assert_eq!(entry.name, "ro-file.txt");
        assert_eq!(
            *dest_c.read(&entry.id).unwrap(),
            b"read only source payload"
        );
        drop(dest_c);
        drop(dlock);
        #[cfg(unix)]
        drop(modes);
    }

    #[test]
    fn salvage_into_empty_dir_cleans_up_temp_files_on_failure_and_cancel() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (_h, key, lock, mut c) =
            Container::create_for_tests(&vault, PW, Algorithm::XChaCha20Poly1305, PAGE, PAGES)
                .unwrap();
        c.add(&lock, "one.txt", b"first file").unwrap();
        c.add(&lock, "two.txt", b"second file").unwrap();
        drop(c);
        drop(lock);

        let dest = tmp.dest();
        fs::create_dir(&dest).unwrap();

        // 1) Simulated failure after both temp files are staged and fsynced,
        //    before either rename.
        let mut inspector = Inspector::open_readonly(&vault, key.duplicate()).unwrap();
        let err = inspector
            .salvage_into_empty_dir_inner(
                &dest,
                PW,
                SalvageOptions::default(),
                &mut |_, _| {},
                &|| false,
                Some(StageFail::BeforeRename),
            )
            .unwrap_err();
        assert!(matches!(err, ContainerError::SimulatedCrash), "{err}");
        let leftover: Vec<_> = fs::read_dir(&dest).unwrap().flatten().collect();
        assert!(
            leftover.is_empty(),
            "expected empty dest after BeforeRename failure, found: {leftover:?}"
        );

        // 2) Simulated failure after `vault.pxc` is renamed into place, before
        //    `vault.pxh` is renamed.
        let mut inspector = Inspector::open_readonly(&vault, key.duplicate()).unwrap();
        let err = inspector
            .salvage_into_empty_dir_inner(
                &dest,
                PW,
                SalvageOptions::default(),
                &mut |_, _| {},
                &|| false,
                Some(StageFail::AfterContainerRename),
            )
            .unwrap_err();
        assert!(matches!(err, ContainerError::SimulatedCrash), "{err}");
        let leftover: Vec<_> = fs::read_dir(&dest).unwrap().flatten().collect();
        assert!(
            leftover.is_empty(),
            "expected empty dest after AfterContainerRename failure, found: {leftover:?}"
        );

        // 3) Cancellation mid-write (after staged temp file has been created).
        let stop_flag = std::sync::atomic::AtomicBool::new(false);
        let err = salvage_into_empty_dir(
            &vault,
            key.duplicate(),
            &dest,
            PW,
            SalvageOptions::default(),
            &mut |done, _| {
                if done >= 1 {
                    stop_flag.store(true, Ordering::SeqCst);
                }
            },
            &|| stop_flag.load(Ordering::SeqCst),
        )
        .unwrap_err();
        assert!(matches!(err, ContainerError::Cancelled), "{err}");
        let leftover: Vec<_> = fs::read_dir(&dest).unwrap().flatten().collect();
        assert!(
            leftover.is_empty(),
            "expected empty dest after mid-write cancel, found: {leftover:?}"
        );

        // 4) Because cleanup left `dest` clean, a retry succeeds cleanly.
        let ok = salvage_into_empty_dir(
            &vault,
            key,
            &dest,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap();
        assert_eq!(ok.recovered.len(), 2);
        let (_k, dlock, mut dest_c) = reopen(&dest);
        assert!(
            dest_c
                .check(&mut |_, _| {}, &|| false)
                .unwrap()
                .is_fully_ok()
        );
        drop(dest_c);
        drop(dlock);
    }

    #[cfg(unix)]
    #[test]
    fn salvage_into_empty_dir_rejects_symlinked_or_non_regular_dest_lock_file() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (_h, key, lock, mut c) =
            Container::create_for_tests(&vault, PW, Algorithm::XChaCha20Poly1305, PAGE, PAGES)
                .unwrap();
        c.add(&lock, "a.txt", b"payload").unwrap();
        drop(c);
        drop(lock);

        // 1) `.pyxis.lock` symlink pointing to an existing outside file.
        let outside = tmp.0.join("outside-target");
        fs::write(&outside, b"do-not-touch").unwrap();
        let dest_link = tmp.0.join("dest-lock-link");
        fs::create_dir(&dest_link).unwrap();
        std::os::unix::fs::symlink(&outside, dest_link.join(store::LOCK_FILE)).unwrap();

        let err = salvage_into_empty_dir(
            &vault,
            key.duplicate(),
            &dest_link,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap_err();
        assert!(matches!(err, ContainerError::InvalidInput(_)), "{err}");
        assert_eq!(fs::read(&outside).unwrap(), b"do-not-touch");
        assert!(
            fs::symlink_metadata(dest_link.join(store::LOCK_FILE))
                .unwrap()
                .file_type()
                .is_symlink()
        );

        // 2) Dangling `.pyxis.lock` symlink.
        let dest_dangling = tmp.0.join("dest-lock-dangling");
        fs::create_dir(&dest_dangling).unwrap();
        std::os::unix::fs::symlink(
            tmp.0.join("does-not-exist"),
            dest_dangling.join(store::LOCK_FILE),
        )
        .unwrap();

        let err = salvage_into_empty_dir(
            &vault,
            key.duplicate(),
            &dest_dangling,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap_err();
        assert!(matches!(err, ContainerError::InvalidInput(_)), "{err}");
        assert!(!tmp.0.join("does-not-exist").exists());

        // 3) `.pyxis.lock` is a directory instead of a regular file.
        let dest_dir_lock = tmp.0.join("dest-lock-dir");
        fs::create_dir(&dest_dir_lock).unwrap();
        fs::create_dir(dest_dir_lock.join(store::LOCK_FILE)).unwrap();

        let err = salvage_into_empty_dir(
            &vault,
            key,
            &dest_dir_lock,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap_err();
        assert!(matches!(err, ContainerError::InvalidInput(_)), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn salvage_into_empty_dir_rejects_symlink_or_fifo_source_files() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (_h, key, lock, mut c) =
            Container::create_for_tests(&vault, PW, Algorithm::XChaCha20Poly1305, PAGE, PAGES)
                .unwrap();
        c.add(&lock, "a.txt", b"payload").unwrap();
        drop(c);
        drop(lock);

        let dest = tmp.dest();
        fs::create_dir(&dest).unwrap();

        // 1) Symlinked vault.pxh.
        let sym_hdr = tmp.0.join("src-sym-hdr");
        fs::create_dir(&sym_hdr).unwrap();
        std::os::unix::fs::symlink(vault.join(HEADER_FILE), sym_hdr.join(HEADER_FILE)).unwrap();
        fs::copy(vault.join(CONTAINER_FILE), sym_hdr.join(CONTAINER_FILE)).unwrap();
        let err = salvage_into_empty_dir(
            &sym_hdr,
            key.duplicate(),
            &dest,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap_err();
        assert!(matches!(err, ContainerError::InvalidInput(_)), "{err}");

        // 2) Symlinked vault.pxc.
        let sym_ctr = tmp.0.join("src-sym-ctr");
        fs::create_dir(&sym_ctr).unwrap();
        fs::copy(vault.join(HEADER_FILE), sym_ctr.join(HEADER_FILE)).unwrap();
        std::os::unix::fs::symlink(vault.join(CONTAINER_FILE), sym_ctr.join(CONTAINER_FILE))
            .unwrap();
        let err = salvage_into_empty_dir(
            &sym_ctr,
            key.duplicate(),
            &dest,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap_err();
        assert!(matches!(err, ContainerError::InvalidInput(_)), "{err}");

        // 3) FIFO vault.pxh (would hang if opened without symlink_metadata check).
        let fifo_hdr = tmp.0.join("src-fifo-hdr");
        fs::create_dir(&fifo_hdr).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            fifo_hdr.join(HEADER_FILE),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_bits_truncate(0o600),
            0,
        )
        .unwrap();
        fs::copy(vault.join(CONTAINER_FILE), fifo_hdr.join(CONTAINER_FILE)).unwrap();
        let err = salvage_into_empty_dir(
            &fifo_hdr,
            key.duplicate(),
            &dest,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap_err();
        assert!(matches!(err, ContainerError::InvalidInput(_)), "{err}");

        // 4) FIFO vault.pxc (would hang if opened without symlink_metadata check).
        let fifo_ctr = tmp.0.join("src-fifo-ctr");
        fs::create_dir(&fifo_ctr).unwrap();
        fs::copy(vault.join(HEADER_FILE), fifo_ctr.join(HEADER_FILE)).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            fifo_ctr.join(CONTAINER_FILE),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_bits_truncate(0o600),
            0,
        )
        .unwrap();
        let err = salvage_into_empty_dir(
            &fifo_ctr,
            key,
            &dest,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap_err();
        assert!(matches!(err, ContainerError::InvalidInput(_)), "{err}");
    }

    #[test]
    fn check_marks_non_consecutive_superblock_pair_degraded_and_salvages() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let dest = tmp.dest();
        let (lock, mut c) = create_at(&vault);
        // gen 2 lands in slot 1 (slot 0 = gen 1, slot 1 = gen 2).
        c.add(&lock, "f1.txt", b"one").unwrap();
        let pxc_path = vault.join(CONTAINER_FILE);
        let mut gen2_slot1 = vec![0u8; PAGE as usize];
        {
            let mut f = File::open(&pxc_path).unwrap();
            f.seek(SeekFrom::Start(super::super::slot_offset(PAGE, 1)))
                .unwrap();
            f.read_exact(&mut gen2_slot1).unwrap();
        }
        // Advance to gen 5: gen 3 (slot 0), gen 4 (slot 1), gen 5 (slot 0).
        c.add(&lock, "f2.txt", b"two").unwrap();
        c.add(&lock, "f3.txt", b"three").unwrap();
        c.add(&lock, "f4.txt", b"four").unwrap();
        drop(c);
        drop(lock);

        // Overwrite slot 1 with the older authentic gen 2 page: now slot 0 = gen 5
        // and slot 1 = gen 2 (both authentic, but not consecutive).
        {
            let mut f = OpenOptions::new().write(true).open(&pxc_path).unwrap();
            f.seek(SeekFrom::Start(super::super::slot_offset(PAGE, 1)))
                .unwrap();
            f.write_all(&gen2_slot1).unwrap();
            f.sync_all().unwrap();
        }

        let (lock, header) = store::open_exclusive(&vault).unwrap();
        let key = crate::vault::unlock(&header, PW).unwrap();
        let open_err = match Container::open(&vault, key.duplicate(), &lock) {
            Ok(_) => panic!("non-consecutive superblock pair must fail Container::open"),
            Err(e) => e,
        };
        assert!(
            matches!(open_err, ContainerError::Damaged(why) if why.contains("not consecutive")),
            "{open_err}"
        );

        let report = check(&vault, key.duplicate(), &lock, &mut |_, _| {}, &|| false).unwrap();
        assert!(report.slots[0].authentic);
        assert!(report.slots[1].authentic);
        assert_eq!(report.slots[0].generation, Some(5));
        assert_eq!(report.slots[1].generation, Some(2));
        assert_eq!(report.health, Some(SuperblockHealth::Degraded));
        assert!(!report.is_fully_ok());
        assert!(report.index_ok);
        assert_eq!(report.generation, Some(5));
        assert_eq!(
            healthy_names(&report),
            names(&["f1.txt", "f2.txt", "f3.txt", "f4.txt"])
        );

        // Salvage still recovers all files from the newest usable root (gen 5).
        let salvaged = salvage(
            &vault,
            key,
            &lock,
            &dest,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap();
        assert_eq!(salvaged.generation, Some(5));
        assert_eq!(salvaged.recovered.len(), 4);
        let (_dk, _dl, dest_c) = reopen(&dest);
        assert_eq!(dest_c.health(), SuperblockHealth::Clean);
        let got_names: HashSet<String> = dest_c.list().into_iter().map(|e| e.name).collect();
        assert_eq!(got_names, names(&["f1.txt", "f2.txt", "f3.txt", "f4.txt"]));
    }

    /// How large a new vault has to be is known before anything is copied.
    #[test]
    fn the_page_size_goes_up_if_a_single_file_needs_too_many_pages() {
        let scratch = Scratch::new();
        let dir = scratch.0.join("vault");
        let (_h, _k, lock, mut c) =
            Container::create_for_tests(&dir, PW, Algorithm::Aes256Gcm, PAGE, PAGES).unwrap();
        let id = c.add(&lock, "film.mkv", b"film").unwrap();
        let plan = WorkPlan {
            folders: Vec::new(),
            files: vec![id],
            partials: Vec::new(),
        };
        let mut index = c.index.clone();
        let mut size_for = |tib: u64| {
            index.entries[0].size = tib << 40;
            let packs = [PACK_PAGE_SIZE, MAX_PACK_PAGE_SIZE]
                .map(|page_size| data_pages(page_size, &plan, &index).0 <= MAX_PAGES_TO_FILL);
            let single = dest_size(DEFAULT_PAGE_SIZE, &plan, &index);
            (packs, single.map(|(page_size, _)| page_size >> 20).ok())
        };
        assert_eq!(size_for(0), ([true, true], Some(1)));
        assert_eq!(size_for(1), ([false, true], Some(2)));
        assert_eq!(size_for(3), ([false, true], Some(4)));
        assert_eq!(size_for(4), ([false, false], Some(8)));
        assert_eq!(size_for(16), ([false, false], None));
    }
}
