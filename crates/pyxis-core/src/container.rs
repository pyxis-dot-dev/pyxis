//! Experimental optional container vault (header format version 3).
//!
//! A container vault is a folder with `vault.pxh` (version 3) and one
//! pre-allocated file `vault.pxc`. Entries, the logical index and
//! thumbnails live inside authenticated fixed-size pages. Unused pages
//! are filled with real dummy ciphertext so a listing of the folder does
//! not reveal how many files are stored — only the reserved capacity.
//!
//! This module is the storage core. The CLI and the desktop app can create
//! and use a container when asked. Rename, path-prefix move, copy, empty
//! folders, tags, a header-only password change and a crash-safe
//! master-key rekey of every page are implemented. Reserved
//! capacity can grow in coarse buckets. A damaged or
//! degraded container can be checked and recovered into a new container.
//! It is
//! **experimental**: external review is required before any production
//! confidence or privacy claims. Whole-container rollback (replacing the
//! file with an older copy) cannot be detected. Pages still reachable from
//! an older authenticated superblock are not recycled until that slot is
//! overwritten; an unreadable fallback is refused rather than presented as
//! a clean vault.
//!
//! Each page is sealed with a fresh `FILE_RANDOM_LEN` (16) byte `R` from
//! `OsRng`, stored in the clear as the envelope prefix — the same length,
//! entropy source, and `derive_record_key` construction used for other
//! container records (index and thumbnails). Confidentiality comes from
//! the AEAD, not from hiding `R`. This construction has not been
//! independently reviewed.
//!
//! See `docs/FORMAT.md` §14 and `docs/METADATA-PRIVACY.md`.

use crate::cipher::{FILE_RANDOM_LEN, derive_record_key, open_once, seal_once_in_place};
use crate::repair::Repair;
use crate::store::{self, CONTAINER_FILE, HEADER_FILE, VaultLock};
use crate::vault::{
    self, ContainerParams, EntryId, Header, Layout, VaultError, VaultKey, clean_entry_path,
};
use crate::{KdfParams, TAG_LEN, new_password_ok};
use chacha20poly1305::aead::{OsRng, rand_core::RngCore};
use dates::About;
pub(crate) use packs::PACK_PAGE_COUNT;
use packs::{PackState, PackTable, Packs};
use read::PageSource;
use stamps::Stamps;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

mod compact;
mod dates;
mod grow;
mod guard;
#[cfg(test)]
mod guard_tests;
mod merge;
mod mutate;
pub(crate) mod packs;
mod plan;
mod read;
mod recover;
pub(crate) mod rekey;
mod stamps;
#[cfg(test)]
mod stamps_tests;
mod stream;
#[cfg(test)]
mod tests;
mod trash;
#[cfg(test)]
mod trash_tests;

pub use compact::{CompactionPlan, describe_compaction};
pub use dates::{EntryDates, Taken};
pub use grow::{
    GrowthPlan, PlannedEntry, available_disk_bytes, capacity_buckets, capacity_pages_at_least,
    describe_growth, format_byte_size, next_capacity_pages, page_count_for_contents,
};
pub use merge::{
    AutoMerge, MergeChoices, MergeConflict, MergePlan, MergeReport, MergeUnsure, MergeVersion,
    OtherCopy, find_copies,
};
pub use mutate::{ContainerChanges, ContainerOutcome};
pub use packs::{
    Ahead, CleanupPlan, Expired, MAX_PACK_PAGE_SIZE, OtherState, PACK_PAGE_SIZE, PACKS_DIR,
    PackFile, PackPage, PackPlace, PackSource, PackTarget, ROOT_LEN, ROOTS_DIR, SourceError,
    SyncState, is_root_name, pack_files, pack_id, pack_name, root_name,
};
pub use plan::{
    ContainerConflict, ContainerConflictKind, ContainerSource, Planned, available_name,
    find_conflicts, find_source, is_implicit_folder, plan_into, plan_relocate, plan_rename,
    taken_names,
};
pub use recover::{
    CheckReport, EntryIssue, HealthyEntry, PartialEntry, SalvageOptions, SalvageReport, SlotStatus,
    check, salvage, salvage_into_empty_dir,
};
pub use rekey::{
    COMMIT_MARKER, OLD_CONTAINER, OLD_HEADER, PENDING_CONTAINER, PENDING_HEADER, needs_recover,
};
pub use stream::StreamId;
pub use trash::{TRASH_DAYS, TRASH_FOLDER, TrashOutcome, TrashedEntry, is_reserved, is_trashed};

/// Domain-separation label for every container page and superblock slot.
/// FORMAT: part of the on-disk format; never change it.
const PAGE_INFO_LABEL: &[u8] = b"pyxis/v1/container-page";

/// Mixed into every page's AAD and key context. It was the header version
/// (2) when pages were first written; it is its own constant now so a new
/// header version doesn't invalidate existing pages. FORMAT: never change
/// it for existing containers.
const PAGE_FORMAT: u8 = 2;

const SUPER_MAGIC: &[u8; 4] = b"PXSB";
const INDEX_MAGIC: &[u8; 4] = b"PXCI";
const SUPER_VERSION: u8 = 1;
/// Written by current builds: every entry is a length-prefixed record
/// (fixed fields, then TLV fields), followed by TLV sections (tags).
/// TEMPORARY: older containers used [`INDEX_VERSION_V1`] or
/// [`INDEX_VERSION_V2`]; they still open, and the next copy-on-write
/// commit rewrites the index at this version.
const INDEX_VERSION: u8 = 3;
/// The index of a pack vault. It lists the packs, and entries refer to runs
/// of pages in them. Else it is like [`INDEX_VERSION`].
const PACK_INDEX_VERSION: u8 = 4;
/// First index layout: entries only, no tags table.
const INDEX_VERSION_V1: u8 = 1;
/// Second layout: entries, then the raw tags table.
const INDEX_VERSION_V2: u8 = 2;
/// Index TLV types (entry fields and sections) with this bit set must be
/// understood. Of the other unknown ones, a field stays with its entry until
/// the content changes, and a section is skipped and not kept.
const INDEX_CRITICAL: u16 = 0x8000;
/// Index section: the tags table.
const INDEX_SECTION_TAGS: u16 = 1;
/// Index section: the change stamps (see `container/stamps.rs`).
const INDEX_SECTION_STAMPS: u16 = 2;
/// Entry field: the id its pages were written for, if that is another one.
/// Only in a pack vault, where a merge gives a version a new id without
/// writing it again.
const ENTRY_FIELD_PAGES_ID: u16 = INDEX_CRITICAL | 1;
/// Entry field: its [`Moves`], if there were any. Only in a pack vault.
const ENTRY_FIELD_MOVES: u16 = INDEX_CRITICAL | 2;
const MOVES_LEN: usize = 4 + 4;
/// With its type and length.
const ENTRY_FIELD_MOVES_LEN: usize = TLV_HEADER_LEN + MOVES_LEN;
/// Type and length in front of a TLV value.
const TLV_HEADER_LEN: usize = 2 + 4;
/// An entry record without its name and page references: length(4) + id(16)
/// + kind(1) + size(8) + name_len(2) + pages_len(4) + thumb_size(4)
/// + thumb_pages_len(4).
const ENTRY_FIXED_LEN: usize = 43;
/// One page number and instance, in an entry record or a superblock.
const PAGE_REF_LEN: usize = 20;

/// The superblocks are the first pages of the file, before page 0.
const SLOTS: u32 = 2;

const KIND_DUMMY: u8 = 0;
const KIND_DATA: u8 = 1;
const KIND_INDEX: u8 = 2;
const KIND_THUMB: u8 = 3;
const KIND_SUPER: u8 = 4;
const KIND_ROOT: u8 = 5;

const ENVELOPE: u32 = (FILE_RANDOM_LEN + TAG_LEN) as u32;

/// Smallest page we accept (tests use this). Production default is 1 MiB.
pub const MIN_PAGE_SIZE: u32 = 1024;
pub const MAX_PAGE_SIZE: u32 = 16 * 1024 * 1024;
pub const DEFAULT_PAGE_SIZE: u32 = 1024 * 1024;
pub const MIN_PAGE_COUNT: u32 = 8;
pub const MAX_PAGE_COUNT: u32 = 1_048_576;
/// Practical floor for a useful vault: a few pages stay free so the
/// encrypted index can be rewritten after each change (copy-on-write
/// slack). The storage layer still accepts [`MIN_PAGE_COUNT`].
pub const RECOMMENDED_MIN_PAGE_COUNT: u32 = 16;
const MAX_ENTRIES: u32 = 100_000;
const MAX_INDEX_BYTES: usize = 16 * 1024 * 1024;

/// Where a write should pretend to crash (tests use this; production callers
/// never pass it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashAt {
    /// Data and new index pages are on disk; the superblock was not updated.
    BeforeSuperblock,
    /// Superblock was committed to disk; the file was not truncated yet.
    AfterSuperblockBeforeTruncate,
    /// The superblock was written, and then its fsync failed: it may or may
    /// not be on the disk.
    SuperblockNotConfirmed,
}

#[derive(Debug)]
pub enum ContainerError {
    Io(io::Error),
    Vault(VaultError),
    Busy,
    /// `vault.pxh` or `vault.pxc` is already here; we never overwrite them.
    AlreadyExists,
    /// Authentication failed, the file is torn, or the two superblock slots
    /// disagree in a way we refuse to guess about.
    Damaged(&'static str),
    /// No free pages left for this write, and the container cannot grow
    /// enough (the page-count limit was reached, or the superblock cannot
    /// hold a larger free-map). Existing entries were not changed.
    Full,
    /// A write would not fit, auto-grow is off, and a larger bucket would
    /// cover it. Nothing was written; the caller should ask before growing.
    NeedsGrowth(GrowthPlan),
    /// Not enough free disk space to grow the reserved file. The previous
    /// committed capacity is still valid.
    NoDiskSpace,
    /// Only one superblock slot authenticated (or the container is
    /// otherwise degraded). Reads are allowed; mutations are refused
    /// until the vault is recovered into a new container.
    UncertainState,
    InvalidInput(&'static str),
    WrongLock,
    NotFound,
    /// Another entry already uses this exact name. Nothing was changed.
    NameTaken(String),
    /// Cancelled before anything was saved. After a cancelled create, nothing
    /// that would look like a valid vault is left behind.
    Cancelled,
    SimulatedCrash,
    /// A tag change was refused (bad name, too many, …).
    Tag(crate::tags::TagError),
    /// The superblock or index (named here) was written by a newer Pyxis.
    UnsupportedFormat(&'static str),
    /// Another program replaced or overwrote `vault.pxc` while it was open
    /// here (see `container/guard.rs`). The change was not saved. Reads
    /// still work, and [`Container::save_copy`] can keep this version.
    ChangedOnDisk,
    /// Another program replaced `vault.pxh` while we were about to; ours was
    /// not written.
    HeaderChanged,
    /// In a pack vault: the data of this file is not in the folder. It is
    /// still being synced, or it was lost.
    NotHere,
    /// A pack vault without any state that can be read. Its files are still
    /// being synced, or were lost.
    NotSynced,
    /// The packs are read from somewhere else than the vault folder (see
    /// [`PackSource`]), and that place cannot be reached. This says nothing
    /// about the vault.
    Unreachable,
    /// The packs are read from somewhere else than the vault folder. Such a
    /// vault can only be read.
    ViewOnly,
}

impl From<SourceError> for ContainerError {
    fn from(e: SourceError) -> Self {
        match e {
            SourceError::NotHere => ContainerError::NotHere,
            SourceError::Unreachable => ContainerError::Unreachable,
        }
    }
}

impl fmt::Display for ContainerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContainerError::Io(e) => write!(f, "{e}"),
            ContainerError::Vault(e) => write!(f, "{e}"),
            ContainerError::Busy => write!(f, "this vault is already open in another program"),
            ContainerError::AlreadyExists => write!(
                f,
                "a vault already exists in this folder; the container format never overwrites one"
            ),
            ContainerError::Damaged(why) => {
                write!(f, "the container is damaged or incomplete ({why})")
            }
            ContainerError::Full => write!(
                f,
                "this container is full (its reserved capacity is used up and cannot grow enough for this write)"
            ),
            ContainerError::NeedsGrowth(plan) => write!(f, "{}", describe_growth(plan)),
            ContainerError::NoDiskSpace => write!(
                f,
                "there is not enough free disk space to grow this container; the original capacity is still valid"
            ),
            ContainerError::UncertainState => write!(
                f,
                "this container's two superblock copies do not both check out; changing it is refused until the vault is recovered"
            ),
            ContainerError::InvalidInput(why) => write!(f, "{why}"),
            ContainerError::WrongLock => write!(f, "vault lock is for a different folder"),
            ContainerError::NotFound => write!(f, "that file is not in this container"),
            ContainerError::NameTaken(n) => write!(f, "\"{n}\" already exists"),
            ContainerError::Cancelled => write!(f, "cancelled; nothing was changed"),
            ContainerError::SimulatedCrash => write!(f, "simulated crash"),
            ContainerError::Tag(e) => write!(f, "{e}"),
            ContainerError::UnsupportedFormat(part) => write!(
                f,
                "this vault's {part} was written by a newer version of Pyxis"
            ),
            ContainerError::ChangedOnDisk => write!(
                f,
                "another program replaced or changed the vault while it was open here"
            ),
            ContainerError::HeaderChanged => {
                write!(f, "{}", store::StoreError::HeaderChanged)
            }
            ContainerError::NotHere => write!(
                f,
                "the data of this file is not here: it is still being synced, or it was lost"
            ),
            ContainerError::NotSynced => write!(
                f,
                "no saved state of this vault can be read: its files are still being synced, or were lost"
            ),
            ContainerError::Unreachable => {
                write!(f, "the place where this vault is stored cannot be reached")
            }
            ContainerError::ViewOnly => {
                write!(
                    f,
                    "this vault is stored somewhere else and can only be viewed"
                )
            }
        }
    }
}

impl std::error::Error for ContainerError {}
impl From<io::Error> for ContainerError {
    fn from(e: io::Error) -> Self {
        ContainerError::Io(e)
    }
}
impl From<VaultError> for ContainerError {
    fn from(e: VaultError) -> Self {
        ContainerError::Vault(e)
    }
}
impl From<crate::tags::TagError> for ContainerError {
    fn from(e: crate::tags::TagError) -> Self {
        ContainerError::Tag(e)
    }
}
impl From<store::StoreError> for ContainerError {
    fn from(e: store::StoreError) -> Self {
        match e {
            store::StoreError::Io(e) => ContainerError::Io(e),
            store::StoreError::Vault(e) => ContainerError::Vault(e),
            store::StoreError::Busy => ContainerError::Busy,
            store::StoreError::HeaderChanged => ContainerError::HeaderChanged,
        }
    }
}

/// How the two superblock slots looked when the container was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuperblockHealth {
    /// Both slots authenticated and their generations follow each other.
    Clean,
    /// Only one slot authenticated. This is the expected result of a crash
    /// while writing the other slot, AND of someone damaging the other slot
    /// (which may hide a newer generation). We open the readable slot for
    /// reads but refuse writes until the vault is recovered into a new
    /// container.
    Degraded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File = 0,
    Folder = 1,
}

impl EntryKind {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(EntryKind::File),
            1 => Some(EntryKind::Folder),
            _ => None,
        }
    }
}

/// One file (or empty-folder marker) as the encrypted index describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedEntry {
    pub id: EntryId,
    pub name: String,
    pub kind: EntryKind,
    pub size: u64,
    pub has_thumbnail: bool,
    pub dates: EntryDates,
    /// When the content was saved in the vault, in seconds since 1970 by the
    /// clock of the device that did it.
    pub saved_at: Option<i64>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PageRef {
    pub(crate) index: u32,
    pub(crate) instance: [u8; 16],
}

#[derive(Clone)]
pub(crate) struct IndexEntry {
    pub(crate) id: EntryId,
    pub(crate) kind: EntryKind,
    pub(crate) name: String,
    pub(crate) size: u64,
    pub(crate) pages: Vec<PageRef>,
    pub(crate) thumb_size: u32,
    pub(crate) thumb_pages: Vec<PageRef>,
    /// The id its pages were written for, if it is not `id`.
    pub(crate) pages_id: Option<EntryId>,
    pub(crate) moves: Moves,
    pub(crate) about: About,
}

/// How often this content and its thumbnail were put on other pages. Only
/// counted in a pack vault, where two states that hold the same content on
/// different pages have to agree on which ones stay (see `merge/pages.rs`).
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Moves {
    pub(crate) data: u32,
    /// Also counts another thumbnail as a move.
    pub(crate) thumb: u32,
}

impl IndexEntry {
    /// The numbers of its data and thumbnail pages in `vault.pxc`.
    fn all_pages(&self) -> Vec<u32> {
        self.pages
            .iter()
            .chain(&self.thumb_pages)
            .map(|p| p.index)
            .collect()
    }

    /// The id that is in its pages.
    pub(crate) fn pages_id(&self) -> &EntryId {
        self.pages_id.as_ref().unwrap_or(&self.id)
    }
}

const NO_MOVES: Moves = Moves { data: 0, thumb: 0 };

impl Moves {
    fn encode(self) -> [u8; MOVES_LEN] {
        let mut out = [0; MOVES_LEN];
        out[..4].copy_from_slice(&self.data.to_le_bytes());
        out[4..].copy_from_slice(&self.thumb.to_le_bytes());
        out
    }

    /// `None` also for no moves at all: they are not written.
    fn decode(value: &[u8]) -> Option<Moves> {
        let (data, thumb) = value.split_first_chunk()?;
        let moves = Moves {
            data: u32::from_le_bytes(*data),
            thumb: u32::from_le_bytes(thumb.try_into().ok()?),
        };
        (moves != NO_MOVES).then_some(moves)
    }
}

impl PageRef {
    /// Stands for a page that is not written yet.
    const NONE: PageRef = PageRef {
        index: 0,
        instance: [0; 16],
    };
}

impl Drop for IndexEntry {
    /// Overwrite the decrypted name in RAM (best effort).
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.name);
    }
}

#[derive(Clone)]
pub(crate) struct LogicalIndex {
    /// Version last loaded from disk. The next commit always writes the one
    /// for the layout of the vault ([`index_version`]).
    pub(crate) version: u8,
    pub(crate) entries: Vec<IndexEntry>,
    /// Maps entry id to its position in `entries` for O(1) lookups.
    pub(crate) by_id: HashMap<EntryId, usize>,
    pub(crate) tags: crate::tags::Tags,
    pub(crate) stamps: Stamps,
    /// `stamps` as they will be saved, in an index that is about to be.
    /// `None` if this save leaves them out, and always in the live index.
    stamps_section: Option<Zeroizing<Vec<u8>>>,
    /// The packs of a pack vault. In an index that is about to be saved, only
    /// those that a merge adds: saving works out the rest.
    pub(crate) packs: PackTable,
}

impl LogicalIndex {
    fn new(version: u8, entries: Vec<IndexEntry>, tags: crate::tags::Tags, stamps: Stamps) -> Self {
        let by_id = entries.iter().enumerate().map(|(i, e)| (e.id, i)).collect();
        Self {
            version,
            entries,
            by_id,
            tags,
            stamps,
            stamps_section: None,
            packs: PackTable::default(),
        }
    }

    /// An index to save in a container like `params`. Its stamps are left out
    /// if no such container could hold it with them: a merge then has to ask
    /// more, but the vault can list as many files as before there were
    /// stamps.
    pub(crate) fn to_save(
        params: &ContainerParams,
        entries: Vec<IndexEntry>,
        tags: crate::tags::Tags,
        stamps: Stamps,
    ) -> Result<LogicalIndex, ContainerError> {
        let version = index_version(params.layout);
        let mut index = LogicalIndex::new(version, entries, tags, stamps);
        index.stamps_section = index.stamps.encode(&index.entries, &index.tags);
        if !IndexSize::of(&index)?.keeps_stamps(params) {
            index.stamps_section = None;
        }
        Ok(index)
    }

    /// This index with the same contents on other pages, or for a container
    /// of another size.
    pub(crate) fn moved(
        &self,
        params: &ContainerParams,
        entries: Vec<IndexEntry>,
    ) -> Result<LogicalIndex, ContainerError> {
        LogicalIndex::to_save(params, entries, self.tags.clone(), self.stamps.clone())
    }
}

/// The index version we write.
fn index_version(layout: Layout) -> u8 {
    match layout {
        Layout::SingleFile => INDEX_VERSION,
        Layout::Packs { .. } => PACK_INDEX_VERSION,
    }
}

fn empty_index() -> LogicalIndex {
    LogicalIndex::new(
        INDEX_VERSION_V1,
        Vec::new(),
        crate::tags::Tags::new(),
        Stamps::default(),
    )
}

/// Where the pages of a container are.
pub(crate) enum Disk {
    /// `vault.pxc`.
    File(File),
    /// Many files (see `packs.rs`).
    Packs(Box<Packs>),
}

impl Disk {
    fn is_packs(&self) -> bool {
        matches!(self, Disk::Packs(_))
    }

    /// `vault.pxc`, for what only that layout does.
    fn file(&self) -> Result<&File, ContainerError> {
        match self {
            Disk::File(file) => Ok(file),
            Disk::Packs(_) => Err(NO_SINGLE_FILE),
        }
    }

    fn file_mut(&mut self) -> Result<&mut File, ContainerError> {
        match self {
            Disk::File(file) => Ok(file),
            Disk::Packs(_) => Err(NO_SINGLE_FILE),
        }
    }

    /// A second handle, for reading.
    fn reader(&self) -> Result<Disk, ContainerError> {
        Ok(match self {
            Disk::File(file) => Disk::File(file.try_clone()?),
            Disk::Packs(packs) => Disk::Packs(packs.reader()),
        })
    }

    /// [`ContainerError::ViewOnly`] unless the vault folder has all of it.
    fn check_local(&self) -> Result<(), ContainerError> {
        match self {
            Disk::File(_) => Ok(()),
            Disk::Packs(packs) => packs.check_local(),
        }
    }

    /// [`ContainerError::ViewOnly`] unless new files can be written, wherever
    /// the vault is.
    fn check_writable(&self) -> Result<(), ContainerError> {
        match self {
            Disk::File(_) => Ok(()),
            Disk::Packs(packs) => packs.check_writable(),
        }
    }

    /// The envelope of a page.
    fn read_page(
        &self,
        page_size: u32,
        page: &PageRef,
        ahead: Ahead<'_>,
    ) -> Result<Vec<u8>, ContainerError> {
        match self {
            Disk::File(file) => Ok(read_at(
                file,
                data_offset(page_size, page.index),
                page_size,
            )?),
            Disk::Packs(packs) => packs.read_page(page_size, page, ahead),
        }
    }

    /// What was read of this page is not right. Whether to read it again: a
    /// sync app may have put the complete file in the place of the one that is
    /// open.
    fn forget(&self, page: &PageRef) -> bool {
        match self {
            Disk::File(_) => false,
            Disk::Packs(packs) => packs.forget(page),
        }
    }
}

const NO_SINGLE_FILE: ContainerError =
    ContainerError::InvalidInput("internal: a pack vault has no vault.pxc");

/// Somebody who waits until a vault is open.
#[derive(Clone, Copy)]
pub struct Opening<'a> {
    /// Gets how many of the vault's saves were read, and how many there are.
    pub progress: &'a (dyn Fn(u64, u64) + Sync),
    /// Then it ends with [`ContainerError::Cancelled`].
    pub should_stop: &'a (dyn Fn() -> bool + Sync),
}

impl Default for Opening<'_> {
    fn default() -> Self {
        Opening {
            progress: &|_, _| {},
            should_stop: &|| false,
        }
    }
}

impl Opening<'_> {
    fn check(&self) -> Result<(), ContainerError> {
        if (self.should_stop)() {
            return Err(ContainerError::Cancelled);
        }
        Ok(())
    }
}

/// An unlocked container. The caller must keep the `VaultLock` they opened
/// it with for as long as they write (and until they drop this).
pub struct Container {
    dir: PathBuf,
    /// Where `vault.pxc` was opened: in `dir`, except while a new container
    /// is staged under a temporary name.
    path: PathBuf,
    disk: Disk,
    /// Not for a file with another name than `vault.pxc`.
    repair: Option<Arc<Repair>>,
    /// True when opened read-only (no lock, zero writes) or from a `PackSource`
    /// that is no `PackPlace`.
    read_only: bool,
    /// The commit `vault.pxc` must still be at when we write to it.
    mark: guard::DiskMark,
    key: VaultKey,
    params: ContainerParams,
    generation: u64,
    /// Generation stored in each superblock slot (`None` = unreadable).
    slot_gen: [Option<u64>; 2],
    health: SuperblockHealth,
    index: LogicalIndex,
    /// Stamps the changes made through this container.
    writer: stamps::Writer,
    index_pages: Vec<PageRef>,
    /// Bit i is 1 when data page i is free (filled with dummy ciphertext).
    free: Vec<u8>,
    /// Pages the older authenticated superblock still needs. They appear
    /// free in the live free-map so the next slot overwrite can retire
    /// them, but they must not be reused or dummy-overwritten until that
    /// older slot is itself replaced.
    pinned: BTreeSet<u32>,
    /// When a write would not fit, grow to the smallest fitting bucket
    /// first. Off by default so a caller can ask before growing.
    auto_grow: bool,
    /// Told how a grow is going (see [`GrowProgress`]). Only reports; it
    /// cannot change or stop the grow, so crash safety is untouched.
    grow_progress: Option<GrowProgressFn>,
    /// Keeps a long write from piling up in the OS cache (see
    /// [`WRITEBACK_SYNC_BYTES`]).
    writeback: Writeback,
    /// When a long write must check `vault.pxc` again (see `guard.rs`).
    recheck: guard::Recheck,
    /// Files being written a piece at a time ([`Container::stream_begin`]).
    /// Their pages are marked used in `free` (so nothing else allocates
    /// them) but are saved as free in every superblock until the stream's
    /// own commit, so a crash or a lock leaves them as ordinary free pages.
    streams: stream::Streams,
    #[cfg(test)]
    written_r: Vec<[u8; FILE_RANDOM_LEN]>,
    /// Test hook: the n-th `add_batch` commit (0-based) fails as if the
    /// app crashed before the superblock write.
    #[cfg(test)]
    batch_crash_at_commit: Option<usize>,
    /// Test hook: the next stream commit fails as if the app crashed
    /// before the superblock write.
    #[cfg(test)]
    stream_crash_at_commit: bool,
}

/// How far a grow has got. A grow first writes dummy pages (`written` of
/// `total` bytes), then flushes them to disk (`syncing`, which can take a
/// while on a slow card), then publishes the new size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrowProgress {
    pub written: u64,
    pub total: u64,
    pub syncing: bool,
}

/// Callback for [`GrowProgress`] updates (see [`Container::set_grow_progress`]).
pub type GrowProgressFn = std::sync::Arc<dyn Fn(GrowProgress) + Send + Sync>;

pub fn payload_size(page_size: u32) -> u32 {
    page_size.saturating_sub(ENVELOPE)
}

fn validate_params(page_size: u32, page_count: u32) -> Result<(), ContainerError> {
    if !(MIN_PAGE_SIZE..=MAX_PAGE_SIZE).contains(&page_size) {
        return Err(ContainerError::InvalidInput(
            "page size must be between 1 KiB and 16 MiB",
        ));
    }
    if !(MIN_PAGE_COUNT..=MAX_PAGE_COUNT).contains(&page_count) {
        return Err(ContainerError::InvalidInput(
            "page count must be between 8 and 1 048 576",
        ));
    }
    if payload_size(page_size) < 64 {
        return Err(ContainerError::InvalidInput("page size is too small"));
    }
    Ok(())
}

/// The header, if it belongs to this key.
fn read_checked_header(path: &Path, key: &VaultKey) -> Result<Header, ContainerError> {
    let header = Header::from_bytes(&store::read_header_bytes(path)?)?;
    let params = header.container();
    validate_params(params.page_size, params.page_count)?;
    if key.algorithm() != header.algorithm {
        return Err(ContainerError::Damaged(
            "the key does not match this vault's algorithm",
        ));
    }
    // The header MAC, before the key touches any page. Password unlock
    // already checked it; quick unlock (a stored master key) did not.
    header.verify_mac(key)?;
    Ok(header)
}

pub(crate) fn check_lock(lock: &VaultLock, dir: &Path) -> Result<(), ContainerError> {
    if lock.dir() != dir {
        return Err(ContainerError::WrongLock);
    }
    Ok(())
}

pub(crate) fn data_offset(page_size: u32, page: u32) -> u64 {
    (2 + u64::from(page)) * u64::from(page_size)
}

pub(crate) fn slot_offset(page_size: u32, slot: u32) -> u64 {
    u64::from(slot) * u64::from(page_size)
}

pub(crate) fn expected_file_len(page_size: u32, page_count: u32) -> u64 {
    (2 + u64::from(page_count)) * u64::from(page_size)
}

/// On-disk size of `vault.pxc`: two superblock slots plus `page_count`
/// reserved data pages.
pub fn reserved_file_len(page_size: u32, page_count: u32) -> u64 {
    expected_file_len(page_size, page_count)
}

/// Reserved data pages implied by a `vault.pxc` length (no password needed).
/// After a grow this is the live capacity; the header's `page_count` is only
/// the create-time value and must not be shown as capacity. A crashed grow
/// can leave a few trailing bytes, so the authenticated superblock count
/// ([`Container::page_count`]) is the source of truth once unlocked.
pub fn reserved_pages_for_len(page_size: u32, file_len: u64) -> u32 {
    if page_size == 0 {
        return 0;
    }
    let pages = (file_len / u64::from(page_size)).saturating_sub(2);
    u32::try_from(pages).unwrap_or(u32::MAX)
}

/// How many file-payload bytes fit in one data page after the envelope
/// and the per-page data header.
pub fn data_payload_bytes(page_size: u32) -> u32 {
    data_room(page_size) as u32
}

/// Checks page size and count against the format limits.
pub fn validate_create_params(page_size: u32, page_count: u32) -> Result<(), ContainerError> {
    validate_params(page_size, page_count)
}

/// Honest reserved-capacity figures for a create screen. This does not
/// claim an exact number of usable bytes: some pages stay free so the
/// encrypted index can be rewritten after each change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacityPreview {
    pub page_size: u32,
    pub page_count: u32,
    /// Size of `vault.pxc` (superblock slots included).
    pub reserved_bytes: u64,
    /// File-payload bytes that fit in one data page.
    pub payload_per_page: u32,
}

pub fn capacity_preview(
    page_size: u32,
    page_count: u32,
) -> Result<CapacityPreview, ContainerError> {
    validate_params(page_size, page_count)?;
    Ok(CapacityPreview {
        page_size,
        page_count,
        reserved_bytes: reserved_file_len(page_size, page_count),
        payload_per_page: data_payload_bytes(page_size),
    })
}

pub(crate) fn bit_get(map: &[u8], i: u32) -> bool {
    let i = i as usize;
    map[i / 8] & (1 << (i % 8)) != 0
}

pub(crate) fn bit_set(map: &mut [u8], i: u32, free: bool) {
    let i = i as usize;
    if free {
        map[i / 8] |= 1 << (i % 8);
    } else {
        map[i / 8] &= !(1 << (i % 8));
    }
}

pub(crate) fn free_map_len(page_count: u32) -> usize {
    page_count.div_ceil(8) as usize
}

pub(crate) fn count_free(map: &[u8], page_count: u32) -> u32 {
    (0..page_count).filter(|&i| bit_get(map, i)).count() as u32
}

/// Marks pages as free again that were not written after all. In a pack vault
/// there is no map and nothing to do.
fn give_back(map: &mut [u8], pages: &[u32]) {
    for page in pages {
        if (*page as usize) / 8 < map.len() {
            bit_set(map, *page, true);
        }
    }
}

fn alloc_pages(
    map: &mut [u8],
    page_count: u32,
    n: u32,
    pinned: &BTreeSet<u32>,
) -> Result<Vec<u32>, ContainerError> {
    let mut out = Vec::with_capacity(n as usize);
    for i in 0..page_count {
        if out.len() == n as usize {
            break;
        }
        if bit_get(map, i) && !pinned.contains(&i) {
            bit_set(map, i, false);
            out.push(i);
        }
    }
    if out.len() != n as usize {
        return Err(ContainerError::Full);
    }
    Ok(out)
}

const ZERO_NONCE: [u8; 24] = [0u8; 24];

fn page_aad(vault_id: &[u8; 16], kind: u8, loc: u32, instance: &[u8; 16]) -> [u8; 38] {
    let mut aad = [0u8; 38];
    aad[..16].copy_from_slice(vault_id);
    aad[16] = PAGE_FORMAT;
    aad[17] = kind;
    aad[18..22].copy_from_slice(&loc.to_le_bytes());
    aad[22..].copy_from_slice(instance);
    aad
}

fn fresh_id() -> [u8; 16] {
    let mut id = [0u8; 16];
    OsRng.fill_bytes(&mut id);
    id
}

fn seal_page(
    key: &VaultKey,
    params: &ContainerParams,
    kind: u8,
    loc: u32,
    instance: &[u8; 16],
    plaintext: &[u8],
    written_r: &mut Option<&mut Vec<[u8; FILE_RANDOM_LEN]>>,
) -> Result<Vec<u8>, ContainerError> {
    let mut out = vec![0u8; params.page_size as usize];
    let r = seal_page_into(key, params, kind, loc, instance, plaintext, &mut out)?;
    if let Some(log) = written_r {
        log.push(r);
    }
    Ok(out)
}

/// Seals one page straight into `out` (exactly `page_size` bytes): the
/// fresh random `R`, then the ciphertext, then the tag. Returns `R`.
/// Same bytes as sealing into a new buffer, without the extra copies.
fn seal_page_into(
    key: &VaultKey,
    params: &ContainerParams,
    kind: u8,
    loc: u32,
    instance: &[u8; 16],
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<[u8; FILE_RANDOM_LEN], ContainerError> {
    let payload = payload_size(params.page_size) as usize;
    if plaintext.len() != payload {
        return Err(ContainerError::InvalidInput(
            "internal: bad page plaintext length",
        ));
    }
    if out.len() != params.page_size as usize {
        return Err(ContainerError::Damaged("encrypted page has the wrong size"));
    }
    // Same length and entropy source as other container records (index,
    // thumbnails): 16 bytes from OsRng, stored in the clear as
    // the envelope prefix. The page key is `derive_record_key` with
    // label `pyxis/v1/container-page`. Confidentiality is from the AEAD,
    // not from hiding R. Not independently reviewed.
    let mut r = [0u8; FILE_RANDOM_LEN];
    OsRng.fill_bytes(&mut r);
    // Same fields for context and AAD, so the key is bound to one location and one write.
    let aad = page_aad(&params.vault_id, kind, loc, instance);
    // The record-key derivation cannot fail for a 32-byte output (see
    // `derive_record_key`); the map_err keeps the (unreachable) failure an
    // error, not a panic.
    let sub = derive_record_key(key.master(), PAGE_INFO_LABEL, key.algorithm(), &r, &aad)
        .map_err(|_| ContainerError::InvalidInput("internal: record key derivation failed"))?;
    let nonce = &ZERO_NONCE[..key.algorithm().nonce_len()];
    let (head, rest) = out.split_at_mut(FILE_RANDOM_LEN);
    let (body, tail) = rest.split_at_mut(payload);
    head.copy_from_slice(&r);
    body.copy_from_slice(plaintext);
    match seal_once_in_place(key.algorithm(), &sub, nonce, &aad, body) {
        Ok(tag) => tail.copy_from_slice(&tag),
        Err(()) => {
            // Never leave the plaintext behind in an output buffer.
            body.fill(0);
            return Err(ContainerError::Damaged("could not encrypt a page"));
        }
    }
    Ok(r)
}

/// Fills `buf` (a whole number of pages) with dummy pages for the
/// consecutive page numbers starting at `first`, on several threads.
/// Each page gets its own fresh `R`, and unless there is an `instance` for
/// all of them (they go into a pack) its own fresh one, exactly as
/// [`Container::write_dummy`] would. Returns the `R`s in page order.
fn seal_dummy_pages(
    key: &VaultKey,
    params: &ContainerParams,
    first: u32,
    instance: Option<&[u8; 16]>,
    buf: &mut [u8],
) -> Result<Vec<[u8; FILE_RANDOM_LEN]>, ContainerError> {
    let page_size = params.page_size as usize;
    if page_size == 0 || !buf.len().is_multiple_of(page_size) {
        return Err(ContainerError::InvalidInput("internal: bad dummy batch"));
    }
    let mut plain = vec![0u8; payload_size(params.page_size) as usize];
    plain[0] = KIND_DUMMY;
    let plain = plain.as_slice();
    let pages: Vec<_> = buf.chunks_exact_mut(page_size).collect();
    let sealed = work_on_pages(pages, |i, out| {
        let loc = (u32::try_from(i).ok())
            .and_then(|n| first.checked_add(n))
            .ok_or(ContainerError::InvalidInput(
                "internal: page number overflow",
            ))?;
        let instance = instance.copied().unwrap_or_else(fresh_id);
        seal_page_into(key, params, KIND_DUMMY, loc, &instance, plain, out)
    })?;
    sealed.into_iter().collect()
}

/// At most this many threads encrypt or decrypt pages at once.
const MAX_PAGE_THREADS: usize = 8;

/// About how much of a file is encrypted or decrypted at once.
const BATCH_BYTES: usize = if cfg!(test) {
    8 * 1024
} else {
    8 * 1024 * 1024
};

/// How many pages a batch has.
fn batch_pages(page_size: u32) -> usize {
    (BATCH_BYTES / page_size.max(1) as usize).max(1)
}

/// Calls `work` with the number of each page and the page, on several
/// threads. Returns what it returned, in the order of the pages.
fn work_on_pages<P: Send, T: Send>(
    pages: Vec<P>,
    work: impl Fn(usize, P) -> T + Sync,
) -> Result<Vec<T>, ContainerError> {
    let n_pages = pages.len();
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(MAX_PAGE_THREADS)
        .min(n_pages);
    let mut pages = pages.into_iter().enumerate();
    if threads <= 1 {
        return Ok(pages.map(|(i, page)| work(i, page)).collect());
    }
    let per_thread = n_pages.div_ceil(threads);
    let work = &work;
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..threads)
            .map(|_| {
                let part: Vec<_> = pages.by_ref().take(per_thread).collect();
                scope.spawn(move || -> Vec<T> {
                    part.into_iter().map(|(i, page)| work(i, page)).collect()
                })
            })
            .collect();
        let mut all = Vec::with_capacity(n_pages);
        for thread in threads {
            all.extend(
                (thread.join()).map_err(|_| ContainerError::Damaged("could not work on a page"))?,
            );
        }
        Ok(all)
    })
}

/// During a long write (a grow, a large import), ask the OS to start
/// writing to disk after this many bytes...
const WRITEBACK_KICK_BYTES: u64 = 32 * 1024 * 1024;
/// ...and wait until it is on disk after this many. Without this the OS can
/// hold gigabytes in RAM, so progress races ahead and then the final
/// fsync sits for minutes on a USB stick looking frozen. Only adds syncs;
/// the commit order (Vault Law 13) is unchanged.
const WRITEBACK_SYNC_BYTES: u64 = 256 * 1024 * 1024;

/// Bytes written to `vault.pxc` since the last writeback kick / sync.
#[derive(Default)]
struct Writeback {
    since_kick: u64,
    since_sync: u64,
}

impl Writeback {
    fn note(&mut self, file: &File, bytes: u64) -> io::Result<()> {
        self.since_kick = self.since_kick.saturating_add(bytes);
        self.since_sync = self.since_sync.saturating_add(bytes);
        if self.since_sync >= WRITEBACK_SYNC_BYTES {
            file.sync_data()?;
            *self = Writeback::default();
            // Everything is on disk now: this only drops it from the cache.
            start_writeback(file);
        } else if self.since_kick >= WRITEBACK_KICK_BYTES {
            self.since_kick = 0;
            start_writeback(file);
        }
        Ok(())
    }
}

/// Start writing the file's dirty pages to disk without waiting, and drop
/// pages already on disk from the cache. Only advice: errors are ignored
/// (a real write error still surfaces at the next sync).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn start_writeback(file: &File) {
    let _ = rustix::fs::fadvise(file, 0, None, rustix::fs::Advice::DontNeed);
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn start_writeback(_file: &File) {}

fn open_page(
    key: &VaultKey,
    params: &ContainerParams,
    kind: u8,
    loc: u32,
    instance: &[u8; 16],
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
    if envelope.len() != params.page_size as usize {
        return Err(ContainerError::Damaged("page has the wrong size"));
    }
    let r: [u8; FILE_RANDOM_LEN] = envelope[..FILE_RANDOM_LEN]
        .try_into()
        .map_err(|_| ContainerError::Damaged("page is truncated"))?;
    let sealed = &envelope[FILE_RANDOM_LEN..];
    let aad = page_aad(&params.vault_id, kind, loc, instance);
    // The record-key derivation cannot fail for a 32-byte output (see
    // `derive_record_key`); the map_err keeps the (unreachable) failure an
    // error, not a panic.
    let sub = derive_record_key(key.master(), PAGE_INFO_LABEL, key.algorithm(), &r, &aad)
        .map_err(|_| ContainerError::InvalidInput("internal: record key derivation failed"))?;
    let nonce = &ZERO_NONCE[..key.algorithm().nonce_len()];
    open_once(key.algorithm(), &sub, nonce, &aad, sealed)
        .map_err(|_| ContainerError::Damaged("a page failed its integrity check"))
}

fn padded(payload: usize, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
    if bytes.len() > payload {
        return Err(ContainerError::InvalidInput(
            "internal: page contents too large",
        ));
    }
    let mut out = Zeroizing::new(vec![0u8; payload]);
    out[..bytes.len()].copy_from_slice(bytes);
    Ok(out)
}

fn write_at(file: &mut File, offset: u64, bytes: &[u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(bytes)?;
    Ok(())
}

pub(crate) fn read_at(file: &File, offset: u64, len: u32) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len as usize];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(&mut buf, offset)?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = file.seek_read(&mut buf[filled..], offset + filled as u64)?;
            if n == 0 {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            filled += n;
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut handle = file.try_clone()?;
        handle.seek(SeekFrom::Start(offset))?;
        handle.read_exact(&mut buf)?;
    }
    Ok(buf)
}

// ---- Superblock and index encoding -----------------------------------------

/// Length of a superblock without its lists: magic(4) + version(1) +
/// vault_id(16) + two generations(8 each) + page size, page count and number
/// of index pages(4 each).
const SUPER_FIXED_LEN: usize = 49;

/// How many index pages a superblock can list next to the free map.
fn max_index_pages(params: &ContainerParams) -> usize {
    (payload_size(params.page_size) as usize)
        .saturating_sub(SUPER_FIXED_LEN)
        .saturating_sub(free_map_len(params.page_count))
        / PAGE_REF_LEN
}

fn encode_superblock(
    params: &ContainerParams,
    generation: u64,
    other_gen: u64,
    index_pages: &[PageRef],
    free: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
    let payload = payload_size(params.page_size) as usize;
    let mut body = Vec::new();
    body.extend_from_slice(SUPER_MAGIC);
    body.push(SUPER_VERSION);
    body.extend_from_slice(&params.vault_id);
    body.extend_from_slice(&generation.to_le_bytes());
    body.extend_from_slice(&other_gen.to_le_bytes());
    body.extend_from_slice(&params.page_size.to_le_bytes());
    body.extend_from_slice(&params.page_count.to_le_bytes());
    body.extend_from_slice(&(index_pages.len() as u32).to_le_bytes());
    for p in index_pages {
        body.extend_from_slice(&p.index.to_le_bytes());
        body.extend_from_slice(&p.instance);
    }
    if free.len() != free_map_len(params.page_count) {
        return Err(ContainerError::Damaged("free-map size mismatch"));
    }
    body.extend_from_slice(free);
    if body.len() > payload {
        return Err(ContainerError::InvalidInput(
            "the directory of this container no longer fits in the superblock",
        ));
    }
    padded(payload, &body)
}

#[derive(Clone)]
pub(crate) struct SuperParsed {
    /// The `R` this slot was sealed with. No other superblock has it.
    pub(crate) commit: [u8; FILE_RANDOM_LEN],
    pub(crate) generation: u64,
    pub(crate) other_gen: u64,
    pub(crate) page_count: u32,
    pub(crate) index_pages: Vec<PageRef>,
    pub(crate) free: Vec<u8>,
}

impl SuperParsed {
    /// The two slots of a new container hold the same root, sealed twice.
    fn same_root(&self, other: &SuperParsed) -> bool {
        self.generation == other.generation
            && self.other_gen == other.other_gen
            && self.page_count == other.page_count
            && self.index_pages == other.index_pages
            && self.free == other.free
    }
}

pub(crate) fn decode_superblock(
    params: &ContainerParams,
    commit: [u8; FILE_RANDOM_LEN],
    plain: &[u8],
) -> Result<SuperParsed, ContainerError> {
    let mut i = 0;
    let take = |i: &mut usize, n: usize| -> Result<&[u8], ContainerError> {
        let end = i.saturating_add(n);
        if end > plain.len() {
            return Err(ContainerError::Damaged("superblock is truncated"));
        }
        let s = &plain[*i..end];
        *i = end;
        Ok(s)
    };
    let magic = take(&mut i, 4)?;
    if magic != SUPER_MAGIC {
        return Err(ContainerError::Damaged("superblock magic is wrong"));
    }
    match take(&mut i, 1)?[0] {
        SUPER_VERSION => {}
        v if v > SUPER_VERSION => return Err(ContainerError::UnsupportedFormat("superblock")),
        _ => return Err(ContainerError::Damaged("unsupported superblock version")),
    }
    let vault_id: [u8; 16] = take(&mut i, 16)?
        .try_into()
        .map_err(|_| ContainerError::Damaged("superblock is truncated"))?;
    if vault_id != params.vault_id {
        return Err(ContainerError::Damaged(
            "superblock belongs to another vault",
        ));
    }
    // `take` already guarantees the length, so these conversions cannot
    // fail; the map_err keeps any (unreachable) failure an error, not a panic.
    let conv_err = || ContainerError::Damaged("superblock is truncated");
    let generation = u64::from_le_bytes(take(&mut i, 8)?.try_into().map_err(|_| conv_err())?);
    let other_gen = u64::from_le_bytes(take(&mut i, 8)?.try_into().map_err(|_| conv_err())?);
    let page_size = u32::from_le_bytes(take(&mut i, 4)?.try_into().map_err(|_| conv_err())?);
    let page_count = u32::from_le_bytes(take(&mut i, 4)?.try_into().map_err(|_| conv_err())?);
    // Live capacity is the superblock's page_count. The header keeps the
    // create-time count (its wrap AAD includes it, and we may not have the
    // password during a grow or compaction). After a grow, page_count may
    // be larger; after a compaction, it may be smaller.
    if page_size != params.page_size {
        return Err(ContainerError::Damaged(
            "superblock page size does not match the header",
        ));
    }
    validate_params(page_size, page_count)?;
    let n_index = u32::from_le_bytes(take(&mut i, 4)?.try_into().map_err(|_| conv_err())?);
    if n_index > page_count {
        return Err(ContainerError::Damaged(
            "superblock lists too many index pages",
        ));
    }
    let mut index_pages = Vec::with_capacity(n_index as usize);
    for _ in 0..n_index {
        let index = u32::from_le_bytes(take(&mut i, 4)?.try_into().map_err(|_| conv_err())?);
        let instance: [u8; 16] = take(&mut i, 16)?.try_into().map_err(|_| conv_err())?;
        if index >= page_count {
            return Err(ContainerError::Damaged("index page number is out of range"));
        }
        index_pages.push(PageRef { index, instance });
    }
    let map_len = free_map_len(page_count);
    let free = take(&mut i, map_len)?.to_vec();
    Ok(SuperParsed {
        commit,
        generation,
        other_gen,
        page_count,
        index_pages,
        free,
    })
}

fn encode_index(
    params: &ContainerParams,
    generation: u64,
    index: &LogicalIndex,
) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
    let version = index.version;
    let entries = &index.entries;
    if entries.len() > MAX_ENTRIES as usize {
        return Err(TOO_MANY_FILES);
    }
    // All of it at once: a vector that grows leaves copies behind that are not
    // wiped.
    let mut body = Zeroizing::new(Vec::with_capacity(IndexSize::of(index)?.bytes()));
    body.extend_from_slice(&encode_index_head(params, version, generation));
    if version >= INDEX_VERSION {
        encode_index_body(index, PageLists::Pages, &mut body)?;
    } else {
        body.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for e in entries {
            encode_entry_fixed(e, PageLists::Pages, &mut body)?;
        }
        if version == INDEX_VERSION_V2 {
            body.extend_from_slice(&Zeroizing::new(index.tags.encode_plain()?));
        }
    }
    if body.len() > MAX_INDEX_BYTES {
        return Err(DIRECTORY_TOO_LARGE);
    }
    Ok(body)
}

fn encode_index_head(params: &ContainerParams, version: u8, generation: u64) -> Vec<u8> {
    let mut head = Vec::new();
    head.extend_from_slice(INDEX_MAGIC);
    head.push(version);
    head.extend_from_slice(&params.vault_id);
    head.extend_from_slice(&generation.to_le_bytes());
    head
}

/// The entries and the sections, as they are since [`INDEX_VERSION`].
fn encode_index_body(
    index: &LogicalIndex,
    lists: PageLists<'_>,
    body: &mut Vec<u8>,
) -> Result<(), ContainerError> {
    if index.entries.len() > MAX_ENTRIES as usize {
        return Err(TOO_MANY_FILES);
    }
    body.extend_from_slice(&(index.entries.len() as u32).to_le_bytes());
    let mut rec = Zeroizing::new(Vec::new());
    for e in &index.entries {
        // Record: length (u32), fixed fields, then TLV fields.
        rec.clear();
        encode_entry_fixed(e, lists, &mut rec)?;
        if let Some(id) = &e.pages_id {
            encode_tlv(ENTRY_FIELD_PAGES_ID, id, &mut rec);
        }
        if e.moves != NO_MOVES {
            encode_tlv(ENTRY_FIELD_MOVES, &e.moves.encode(), &mut rec);
        }
        e.about.encode(&mut rec);
        body.extend_from_slice(&(rec.len() as u32).to_le_bytes());
        body.extend_from_slice(&rec);
    }
    let tags = Zeroizing::new(index.tags.encode_plain()?);
    encode_tlv(INDEX_SECTION_TAGS, &tags, body);
    if let Some(stamps) = &index.stamps_section {
        encode_tlv(INDEX_SECTION_STAMPS, stamps, body);
    }
    Ok(())
}

fn encode_tlv(kind: u16, value: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value);
}

/// How an index says where the pages of an entry are.
#[derive(Clone, Copy)]
enum PageLists<'a> {
    /// The number and the instance of each page.
    Pages,
    /// Runs of pages, with the number that each pack has in the index.
    Extents(&'a HashMap<packs::PackId, u32>),
}

impl PageLists<'_> {
    fn encode(self, pages: &[PageRef], out: &mut Vec<u8>) -> Result<(), ContainerError> {
        match self {
            PageLists::Pages => {
                out.extend_from_slice(&(pages.len() as u32).to_le_bytes());
                for p in pages {
                    out.extend_from_slice(&p.index.to_le_bytes());
                    out.extend_from_slice(&p.instance);
                }
                Ok(())
            }
            PageLists::Extents(numbers) => packs::encode_extents(pages, numbers, out),
        }
    }
}

const TOO_MANY_FILES: ContainerError =
    ContainerError::InvalidInput("too many files for this container");
const DIRECTORY_TOO_LARGE: ContainerError =
    ContainerError::InvalidInput("the container directory is too large");

/// The length [`encode_index`] gives, known before the pages that the index
/// will point to are written.
#[derive(Clone, Copy)]
struct IndexSize {
    /// Without the stamps section.
    plain: usize,
    /// The stamps section, unless it is left out.
    stamps: Option<usize>,
    /// Of a pack vault: not exact, but never too small.
    in_packs: bool,
}

impl IndexSize {
    fn of(index: &LogicalIndex) -> Result<IndexSize, ContainerError> {
        let stamps = index.stamps_section.as_ref().map(|s| s.len());
        IndexSize::with_stamps(index, stamps)
    }

    /// The live index, saved again with a change by `writer`.
    fn after_change_by(
        index: &LogicalIndex,
        writer: &stamps::Writer,
    ) -> Result<IndexSize, ContainerError> {
        let stamps = index
            .stamps
            .len_after_change_by(writer, &index.entries, &index.tags);
        IndexSize::with_stamps(index, stamps)
    }

    fn with_stamps(
        index: &LogicalIndex,
        stamps: Option<usize>,
    ) -> Result<IndexSize, ContainerError> {
        if index.entries.len() > MAX_ENTRIES as usize {
            return Err(TOO_MANY_FILES);
        }
        // Index header: magic(4) + version(1) + vault_id(16) + generation(8)
        // + count(4).
        let mut size = IndexSize {
            plain: 33 + TLV_HEADER_LEN + index.tags.encode_plain()?.len(),
            stamps: stamps.map(|len| TLV_HEADER_LEN + len),
            in_packs: index.version == PACK_INDEX_VERSION,
        };
        if size.in_packs {
            size.plain += packs::table_len(&index.packs);
        }
        for e in &index.entries {
            if e.name.len() > vault::MAX_NAME_LEN {
                return Err(ContainerError::Vault(VaultError::NameTooLong));
            }
            size = if size.in_packs {
                let refs = packs::list_len(&e.pages) + packs::list_len(&e.thumb_pages);
                let fields = TLV_HEADER_LEN + vault::ID_LEN + ENTRY_FIELD_MOVES_LEN;
                size.plus_record(e.name.len(), 0).plus_bytes(refs + fields)
            } else {
                size.plus_record(e.name.len(), e.pages.len() + e.thumb_pages.len())
            };
            size = size.plus_bytes(e.about.len());
            if size.plain > MAX_INDEX_BYTES {
                return Err(DIRECTORY_TOO_LARGE);
            }
        }
        Ok(size)
    }

    fn plus_bytes(self, len: usize) -> IndexSize {
        IndexSize {
            plain: self.plain.saturating_add(len),
            ..self
        }
    }

    fn plus_record(self, name_len: usize, pages: usize) -> IndexSize {
        let refs = if self.in_packs {
            packs::max_list_len(pages)
        } else {
            pages.saturating_mul(PAGE_REF_LEN)
        };
        self.plus_bytes(
            ENTRY_FIXED_LEN
                .saturating_add(name_len)
                .saturating_add(refs),
        )
    }

    /// With one more file, added by the writer whose change this is. Its
    /// optional fields take `about` bytes.
    fn plus_new_file(self, name_len: usize, pages: u32, about: usize) -> IndexSize {
        IndexSize {
            stamps: self.stamps.map(|len| len.saturating_add(stamps::ENTRY_LEN)),
            ..self.plus_record(name_len, pages as usize).plus_bytes(about)
        }
    }

    fn plus_page_refs(self, pages: u32) -> IndexSize {
        // In a pack vault, each of them a run of its own takes less.
        self.plus_bytes((pages as usize).saturating_mul(PAGE_REF_LEN))
    }

    fn without_stamps(self) -> IndexSize {
        IndexSize {
            stamps: None,
            ..self
        }
    }

    /// If the index is saved with its stamps: it has some, and a container
    /// like `params` can hold it with them, however much free space there is.
    fn keeps_stamps(&self, params: &ContainerParams) -> bool {
        if self.in_packs {
            return true;
        }
        // The superblock, which is one page, has to list the index pages.
        let listed = max_index_pages(params).saturating_mul(index_room(params.page_size));
        self.stamps
            .is_some_and(|len| self.plain.saturating_add(len) <= listed.min(MAX_INDEX_BYTES))
    }

    /// Index pages the index takes in a container like `params`, or an error
    /// if it is too large for any.
    /// With the stamps, if there are any.
    fn bytes(&self) -> usize {
        self.plain.saturating_add(self.stamps.unwrap_or(0))
    }

    fn pages(&self, params: &ContainerParams) -> Result<u32, ContainerError> {
        if self.plain > MAX_INDEX_BYTES {
            return Err(DIRECTORY_TOO_LARGE);
        }
        let stamps = self.stamps.filter(|_| self.keeps_stamps(params));
        let len = self.plain.saturating_add(stamps.unwrap_or(0));
        if self.in_packs && len > MAX_INDEX_BYTES {
            return Err(DIRECTORY_TOO_LARGE);
        }
        pages_for_bytes(index_room(params.page_size) as u32, len as u64)
    }

    /// Leaves the stamps out of `next` if this size does, and returns how
    /// many pages it then takes.
    fn settle(
        &self,
        next: &mut LogicalIndex,
        params: &ContainerParams,
    ) -> Result<u32, ContainerError> {
        if !self.keeps_stamps(params) {
            next.stamps_section = None;
        }
        self.pages(params)
    }
}

fn encode_entry_fixed(
    e: &IndexEntry,
    lists: PageLists<'_>,
    body: &mut Vec<u8>,
) -> Result<(), ContainerError> {
    body.extend_from_slice(&e.id);
    body.push(e.kind as u8);
    body.extend_from_slice(&e.size.to_le_bytes());
    let name = e.name.as_bytes();
    if name.len() > vault::MAX_NAME_LEN {
        return Err(ContainerError::Vault(VaultError::NameTooLong));
    }
    body.extend_from_slice(&(name.len() as u16).to_le_bytes());
    body.extend_from_slice(name);
    lists.encode(&e.pages, body)?;
    body.extend_from_slice(&e.thumb_size.to_le_bytes());
    lists.encode(&e.thumb_pages, body)
}

/// A bounds-checked reader over decrypted index bytes.
struct IndexReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> IndexReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ContainerError> {
        let end = self.pos.saturating_add(n);
        if end > self.data.len() {
            return Err(ContainerError::Damaged("index is truncated"));
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    /// `take` already guarantees the length, so this cannot fail; the
    /// map_err keeps the (unreachable) failure an error, not a panic.
    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], ContainerError> {
        self.take(N)?
            .try_into()
            .map_err(|_| ContainerError::Damaged("index is truncated"))
    }
    fn u16(&mut self) -> Result<u16, ContainerError> {
        Ok(u16::from_le_bytes(self.take_array()?))
    }
    fn u32(&mut self) -> Result<u32, ContainerError> {
        Ok(u32::from_le_bytes(self.take_array()?))
    }
    fn done(&self) -> bool {
        self.pos >= self.data.len()
    }
    /// How many bytes come after this.
    fn left(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
    /// One TLV record: (type, value).
    fn tlv(&mut self) -> Result<(u16, &'a [u8]), ContainerError> {
        let kind = self.u16()?;
        let len = self.u32()? as usize;
        Ok((kind, self.take(len)?))
    }
}

/// `plain` is what was read from `pages`.
pub(crate) fn decode_index(
    params: &ContainerParams,
    generation: u64,
    pages: &[PageRef],
    plain: &[u8],
) -> Result<LogicalIndex, ContainerError> {
    let mut r = IndexReader {
        data: plain,
        pos: 0,
    };
    let magic = r.take(4)?;
    let version = r.take(1)?[0];
    if magic != INDEX_MAGIC {
        return Err(ContainerError::Damaged("index magic is wrong"));
    }
    let in_packs = params.layout != Layout::SingleFile;
    match version {
        PACK_INDEX_VERSION if in_packs => {}
        INDEX_VERSION | INDEX_VERSION_V1 | INDEX_VERSION_V2 if !in_packs => {}
        v if v > index_version(params.layout) => {
            return Err(ContainerError::UnsupportedFormat("index"));
        }
        _ => return Err(ContainerError::Damaged("unsupported index version")),
    }
    let vault_id: [u8; 16] = r.take_array()?;
    if vault_id != params.vault_id {
        return Err(ContainerError::Damaged("index belongs to another vault"));
    }
    let stored_gen = u64::from_le_bytes(r.take_array()?);
    if stored_gen != generation {
        return Err(ContainerError::Damaged(
            "index generation does not match the superblock",
        ));
    }
    let packs = if in_packs {
        PackTable::decode(&mut r)?
    } else {
        PackTable::default()
    };
    let mut lists = PageListReader {
        params,
        packs: in_packs.then_some(&packs),
        left: packs::MAX_PAGES,
    };
    let count = r.u32()?;
    if count > MAX_ENTRIES {
        return Err(ContainerError::Damaged("index claims too many files"));
    }
    let mut entries = Vec::with_capacity(count as usize);
    let mut seen = std::collections::BTreeSet::new();
    let mut used_pages = std::collections::BTreeSet::new();
    for _ in 0..count {
        let entry = if version >= INDEX_VERSION {
            let len = r.u32()? as usize;
            let mut rec = IndexReader {
                data: r.take(len)?,
                pos: 0,
            };
            let mut entry = decode_entry_fixed(params, &mut lists, &mut rec)?;
            while !rec.done() {
                let (kind, value) = rec.tlv()?;
                if kind == ENTRY_FIELD_PAGES_ID && in_packs {
                    let id = value
                        .try_into()
                        .ok()
                        .filter(|_| entry.kind == EntryKind::File && entry.pages_id.is_none());
                    entry.pages_id =
                        Some(id.ok_or(ContainerError::Damaged("index has a wrong content id"))?);
                } else if kind == ENTRY_FIELD_MOVES && in_packs {
                    let moves = Moves::decode(value)
                        .filter(|_| entry.kind == EntryKind::File && entry.moves == NO_MOVES);
                    entry.moves =
                        moves.ok_or(ContainerError::Damaged("index has a wrong move count"))?;
                } else if kind & INDEX_CRITICAL != 0 {
                    return Err(ContainerError::UnsupportedFormat("index"));
                } else {
                    entry.about.read_field(kind, value);
                }
            }
            entry
        } else {
            decode_entry_fixed(params, &mut lists, &mut r)?
        };
        if !seen.insert(entry.id) {
            return Err(ContainerError::Damaged("index has a duplicate id"));
        }
        // Those of a pack vault are checked below, all at once.
        for p in entry.pages.iter().chain(&entry.thumb_pages) {
            if !in_packs && !used_pages.insert(p.index) {
                return Err(ContainerError::Damaged("a page is referenced twice"));
            }
        }
        entries.push(entry);
    }
    let rest = &plain[r.pos..];
    let mut stamps_section = None;
    let mut tags = match version {
        INDEX_VERSION_V1 => {
            if !rest.is_empty() {
                return Err(ContainerError::Damaged("version 1 index has trailing data"));
            }
            crate::tags::Tags::new()
        }
        INDEX_VERSION_V2 => crate::tags::Tags::decode_plain(rest)
            .map_err(|_| ContainerError::Damaged("index tags table is damaged"))?,
        _ => {
            let mut tags = None;
            while !r.done() {
                let (kind, value) = r.tlv()?;
                match kind {
                    INDEX_SECTION_TAGS if tags.is_none() => {
                        tags =
                            Some(crate::tags::Tags::decode_plain(value).map_err(|_| {
                                ContainerError::Damaged("index tags table is damaged")
                            })?);
                    }
                    INDEX_SECTION_TAGS => {
                        return Err(ContainerError::Damaged("index has two tags tables"));
                    }
                    INDEX_SECTION_STAMPS => stamps_section = Some(value),
                    k if k & INDEX_CRITICAL != 0 => {
                        return Err(ContainerError::UnsupportedFormat("index"));
                    }
                    _ => {} // a newer, optional section: skipped
                }
            }
            tags.unwrap_or_else(crate::tags::Tags::new)
        }
    };
    let known: std::collections::BTreeSet<_> = entries.iter().map(|e| e.id).collect();
    tags.prune(|id| known.contains(id));
    tags.mark_clean();
    let stamps = stamps_section.and_then(|section| Stamps::decode(section, &entries, &tags));
    if !in_packs {
        let stamps = stamps.unwrap_or_else(|| Stamps::baseline(pages, &entries, &tags));
        return Ok(LogicalIndex::new(version, entries, tags, stamps));
    }
    // Without them nobody knows which other states this one has replaced.
    let stamps = stamps.ok_or(ContainerError::Damaged("the change stamps are damaged"))?;
    packs::check_page_use(&packs, &entries, &stamps.entries, pages)?;
    let mut index = LogicalIndex::new(version, entries, tags, stamps);
    index.packs = packs;
    Ok(index)
}

/// Reads the page lists of an index: the other side of [`PageLists`].
struct PageListReader<'a> {
    params: &'a ContainerParams,
    packs: Option<&'a PackTable>,
    /// How many more pages an index of packs may list.
    left: usize,
}

impl PageListReader<'_> {
    fn read(
        &mut self,
        r: &mut IndexReader<'_>,
        too_many: &'static str,
        out_of_range: &'static str,
    ) -> Result<Vec<PageRef>, ContainerError> {
        if let Some(packs) = self.packs {
            return packs::decode_extents(r, packs, &mut self.left);
        }
        let n_pages = r.u32()?;
        if n_pages > self.params.page_count {
            return Err(ContainerError::Damaged(too_many));
        }
        let mut pages = Vec::with_capacity(n_pages as usize);
        for _ in 0..n_pages {
            let index = r.u32()?;
            let instance: [u8; 16] = r.take_array()?;
            if index >= self.params.page_count {
                return Err(ContainerError::Damaged(out_of_range));
            }
            pages.push(PageRef { index, instance });
        }
        Ok(pages)
    }
}

/// Fast scanner for [`Container::pin_surviving_older_root`]: verifies index
/// header/entry framing and collects data/thumbnail page numbers without
/// allocating entry name strings, `Tags` maps, or lookup hashes.
fn decode_index_page_indices(
    params: &ContainerParams,
    generation: u64,
    plain: &[u8],
    out: &mut Vec<u32>,
) -> Result<(), ContainerError> {
    let mut r = IndexReader {
        data: plain,
        pos: 0,
    };
    let magic = r.take(4)?;
    let version = r.take(1)?[0];
    if magic != INDEX_MAGIC {
        return Err(ContainerError::Damaged("index magic is wrong"));
    }
    match version {
        INDEX_VERSION | INDEX_VERSION_V1 | INDEX_VERSION_V2 => {}
        v if v > INDEX_VERSION => return Err(ContainerError::UnsupportedFormat("index")),
        _ => return Err(ContainerError::Damaged("unsupported index version")),
    }
    let vault_id: [u8; 16] = r.take_array()?;
    if vault_id != params.vault_id {
        return Err(ContainerError::Damaged("index belongs to another vault"));
    }
    let stored_gen = u64::from_le_bytes(r.take_array()?);
    if stored_gen != generation {
        return Err(ContainerError::Damaged(
            "index generation does not match the superblock",
        ));
    }
    let count = r.u32()?;
    if count > MAX_ENTRIES {
        return Err(ContainerError::Damaged("index claims too many files"));
    }
    let scan_pages =
        |rec: &mut IndexReader<'_>, out: &mut Vec<u32>| -> Result<(), ContainerError> {
            let _id = rec.take(16)?;
            let kind = EntryKind::from_u8(rec.take(1)?[0])
                .ok_or(ContainerError::Damaged("index has an unknown file type"))?;
            let _size = rec.take(8)?;
            let name_len = rec.u16()? as usize;
            if name_len > vault::MAX_NAME_LEN {
                return Err(ContainerError::Damaged("index has an overlong name"));
            }
            let _name = rec.take(name_len)?;
            let n_pages = rec.u32()?;
            if n_pages > params.page_count || (kind == EntryKind::Folder && n_pages != 0) {
                return Err(ContainerError::Damaged("index entry lists too many pages"));
            }
            for _ in 0..n_pages {
                let index = rec.u32()?;
                let _inst = rec.take(16)?;
                if index >= params.page_count {
                    return Err(ContainerError::Damaged("entry page number is out of range"));
                }
                out.push(index);
            }
            let _thumb_size = rec.take(4)?;
            let n_thumbs = rec.u32()?;
            if n_thumbs > params.page_count {
                return Err(ContainerError::Damaged("thumbnail lists too many pages"));
            }
            for _ in 0..n_thumbs {
                let index = rec.u32()?;
                let _inst = rec.take(16)?;
                if index >= params.page_count {
                    return Err(ContainerError::Damaged(
                        "thumbnail page number is out of range",
                    ));
                }
                out.push(index);
            }
            Ok(())
        };
    for _ in 0..count {
        if version >= INDEX_VERSION {
            let len = r.u32()? as usize;
            let mut rec = IndexReader {
                data: r.take(len)?,
                pos: 0,
            };
            scan_pages(&mut rec, out)?;
            while !rec.done() {
                let (kind, _value) = rec.tlv()?;
                if kind & INDEX_CRITICAL != 0 {
                    return Err(ContainerError::UnsupportedFormat("index"));
                }
            }
        } else {
            scan_pages(&mut r, out)?;
        }
    }
    Ok(())
}

/// The fixed fields of one entry (every index version has them, in this
/// order). Duplicate ids and pages are checked by the caller.
fn decode_entry_fixed(
    params: &ContainerParams,
    lists: &mut PageListReader<'_>,
    r: &mut IndexReader<'_>,
) -> Result<IndexEntry, ContainerError> {
    let room = data_room(params.page_size) as u32;
    let id: EntryId = r.take_array()?;
    let kind = EntryKind::from_u8(r.take(1)?[0])
        .ok_or(ContainerError::Damaged("index has an unknown file type"))?;
    let size = u64::from_le_bytes(r.take_array()?);
    let name_len = r.u16()? as usize;
    if name_len > vault::MAX_NAME_LEN {
        return Err(ContainerError::Damaged("index has an overlong name"));
    }
    let name_bytes = r.take(name_len)?;
    let name = std::str::from_utf8(name_bytes)
        .map_err(|_| ContainerError::Damaged("index name is not UTF-8"))?;
    let name =
        clean_entry_path(name).ok_or(ContainerError::Damaged("index name is not a safe path"))?;
    let pages = lists.read(
        r,
        "index entry lists too many pages",
        "entry page number is out of range",
    )?;
    let thumb_size = r.u32()?;
    let thumb_pages = lists.read(
        r,
        "thumbnail lists too many pages",
        "thumbnail page number is out of range",
    )?;
    let expect = pages_for_bytes(room, size)?;
    if pages.len() as u32 != expect {
        return Err(ContainerError::Damaged(
            "a file's page list does not match its stored length",
        ));
    }
    let expect_thumb = pages_for_bytes(room, u64::from(thumb_size))?;
    if thumb_pages.len() as u32 != expect_thumb {
        return Err(ContainerError::Damaged(
            "a thumbnail's page list does not match its stored length",
        ));
    }
    if kind == EntryKind::Folder && (size != 0 || !pages.is_empty()) {
        return Err(ContainerError::Damaged("a folder entry has file contents"));
    }
    Ok(IndexEntry {
        id,
        kind,
        name,
        size,
        pages,
        thumb_size,
        thumb_pages,
        pages_id: None,
        moves: NO_MOVES,
        about: About::default(),
    })
}

fn pages_for_bytes(payload: u32, len: u64) -> Result<u32, ContainerError> {
    if payload == 0 {
        return Err(ContainerError::InvalidInput("page payload size is zero"));
    }
    if len == 0 {
        return Ok(0);
    }
    let n = len.div_ceil(u64::from(payload));
    u32::try_from(n).map_err(|_| ContainerError::Full)
}

/// What comes before the bytes in a data or thumbnail page: the kind, the id of
/// the file, where in the file they belong, and how many they are.
const DATA_PAGE_HEAD_LEN: usize = 1 + vault::ID_LEN + 8 + 4;

fn data_page_head(
    kind: u8,
    id: &EntryId,
    offset_in_file: u64,
    len: usize,
) -> [u8; DATA_PAGE_HEAD_LEN] {
    let mut head = [0u8; DATA_PAGE_HEAD_LEN];
    head[0] = kind;
    head[1..17].copy_from_slice(id);
    head[17..25].copy_from_slice(&offset_in_file.to_le_bytes());
    head[25..].copy_from_slice(&(len as u32).to_le_bytes());
    head
}

fn data_room(page_size: u32) -> usize {
    (payload_size(page_size) as usize).saturating_sub(DATA_PAGE_HEAD_LEN)
}

fn index_room(page_size: u32) -> usize {
    (payload_size(page_size) as usize).saturating_sub(9)
}

/// Source of entries for [`Container::add_batch`].
pub trait BatchAddSource {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn name(&self, i: usize) -> &str;
    fn size(&self, i: usize) -> u64;
    /// Asked just before [`open_reader`](Self::open_reader).
    fn dates(&mut self, _i: usize) -> EntryDates {
        EntryDates::default()
    }
    fn stopped(&self) -> bool;
    fn open_reader(&mut self, i: usize) -> Result<Box<dyn Read + '_>, String>;
}

/// Outcome of one entry passed to [`Container::add_batch`].
pub enum BatchAddStatus {
    Added(EntryId),
    Failed(ContainerError),
    OpenFailed(String),
    NotRun,
}

/// Result of a batched import commit in [`Container::add_batch`].
pub struct BatchAddOutcome {
    /// One per source item. `Added` means committed to disk: items that
    /// were written but not yet committed when `error` struck are `NotRun`.
    pub statuses: Vec<BatchAddStatus>,
    pub stopped: bool,
    /// An error that ended the batch early (e.g. a failed commit). Every
    /// item reported `Added` before it is safely in the vault.
    pub error: Option<ContainerError>,
}

/// Checks a new file name against the names already taken (kept across
/// an `add_batch`, so each item sees the ones staged before it).
fn check_new_entry_name(
    raw_name: &str,
    all_names: &HashSet<String>,
    file_names: &HashSet<String>,
) -> Result<String, ContainerError> {
    let name = clean_entry_path(raw_name)
        .ok_or(ContainerError::InvalidInput("that name is not a safe path"))?;
    if all_names.contains(name.as_str()) {
        return Err(ContainerError::NameTaken(name));
    }
    let mut parent = crate::ops::parent(&name);
    while !parent.is_empty() {
        if file_names.contains(parent) {
            return Err(ContainerError::NameTaken(parent.to_owned()));
        }
        parent = crate::ops::parent(parent);
    }
    Ok(name)
}

fn alloc_unique_id(
    by_id: &HashMap<EntryId, usize>,
    extra: &HashSet<EntryId>,
) -> Result<EntryId, ContainerError> {
    let mut id = vault::new_entry_id();
    let mut spins = 0u32;
    while by_id.contains_key(&id) || extra.contains(&id) {
        spins += 1;
        if spins > 32 {
            return Err(ContainerError::Damaged(
                "could not allocate a unique file id",
            ));
        }
        id = vault::new_entry_id();
    }
    Ok(id)
}

impl Container {
    fn write_envelope(
        &mut self,
        kind: u8,
        loc: u32,
        instance: &[u8; 16],
        offset: u64,
        plaintext: &[u8],
    ) -> Result<(), ContainerError> {
        #[cfg(test)]
        let mut log = Some(&mut self.written_r);
        #[cfg(not(test))]
        let mut log = None;
        let env = seal_page(
            &self.key,
            &self.params,
            kind,
            loc,
            instance,
            plaintext,
            &mut log,
        )?;
        if kind == KIND_SUPER {
            let mut r = [0u8; FILE_RANDOM_LEN];
            r.copy_from_slice(&env[..FILE_RANDOM_LEN]);
            self.mark.writing(loc, r);
        } else {
            self.check_file_if_due(env.len() as u64)?;
        }
        write_at(self.disk.file_mut()?, offset, &env)?;
        self.note_written(env.len() as u64)?;
        Ok(())
    }

    /// Counts bytes written to `vault.pxc` and keeps the OS from holding
    /// too many of them unwritten (see [`WRITEBACK_SYNC_BYTES`]).
    fn note_written(&mut self, bytes: u64) -> Result<(), ContainerError> {
        Ok(self.writeback.note(self.disk.file()?, bytes)?)
    }

    /// Writes the page number `page`. In a pack vault the page comes behind
    /// the last one that was written, whatever `page` says.
    fn write_page(&mut self, kind: u8, page: u32, plain: &[u8]) -> Result<PageRef, ContainerError> {
        if let Disk::Packs(packs) = &mut self.disk {
            let (page, _r) = packs.append(&self.key, &self.params, kind, plain)?;
            #[cfg(test)]
            self.written_r.push(_r);
            return Ok(page);
        }
        let instance = fresh_id();
        let off = data_offset(self.params.page_size, page);
        self.write_envelope(kind, page, &instance, off, plain)?;
        Ok(PageRef {
            index: page,
            instance,
        })
    }

    /// Numbers for `n` new pages, marked used in `map`. In a pack vault a
    /// page gets its number when it is written.
    fn take_pages(&self, map: &mut [u8], n: u32) -> Result<Vec<u32>, ContainerError> {
        match self.disk {
            Disk::File(_) => alloc_pages(map, self.params.page_count, n, &self.pinned),
            Disk::Packs(_) => Ok(vec![0; n as usize]),
        }
    }

    pub(crate) fn write_dummy(&mut self, page: u32) -> Result<PageRef, ContainerError> {
        let plain = packs::dummy_page(self.params.page_size);
        self.write_page(KIND_DUMMY, page, &plain)
    }

    pub(crate) fn write_data_page(
        &mut self,
        kind: u8,
        page: u32,
        id: &EntryId,
        offset_in_file: u64,
        chunk: &[u8],
    ) -> Result<PageRef, ContainerError> {
        if chunk.len() > data_room(self.params.page_size) {
            return Err(ContainerError::InvalidInput(
                "internal: page contents too large",
            ));
        }
        let payload = payload_size(self.params.page_size) as usize;
        let mut plain = Zeroizing::new(vec![0u8; payload]);
        let (head, body) = plain.split_at_mut(DATA_PAGE_HEAD_LEN);
        head.copy_from_slice(&data_page_head(kind, id, offset_in_file, chunk.len()));
        body[..chunk.len()].copy_from_slice(chunk);
        self.write_page(kind, page, &plain)
    }

    /// [`write_page`](Self::write_page) for each of `pages`, whose contents are
    /// in `plain`, one after the other. The pages of `vault.pxc` are encrypted
    /// on several threads and then written in order.
    fn write_pages(
        &mut self,
        kind: u8,
        pages: &[u32],
        plain: &[u8],
        refs: &mut Vec<PageRef>,
    ) -> Result<(), ContainerError> {
        let payload = payload_size(self.params.page_size) as usize;
        if plain.len() != pages.len() * payload {
            return Err(ContainerError::InvalidInput("internal: bad page batch"));
        }
        if self.disk.is_packs() || pages.len() == 1 {
            for (&page, plain) in pages.iter().zip(plain.chunks_exact(payload)) {
                refs.push(self.write_page(kind, page, plain)?);
            }
            return Ok(());
        }
        let (key, params) = (&self.key, &self.params);
        let work = pages.iter().zip(plain.chunks_exact(payload)).collect();
        let sealed = work_on_pages(work, |_, (&page, plain): (&u32, &[u8])| {
            let instance = fresh_id();
            let page = PageRef {
                index: page,
                instance,
            };
            let mut envelope = vec![0u8; params.page_size as usize];
            let r = seal_page_into(
                key,
                params,
                kind,
                page.index,
                &page.instance,
                plain,
                &mut envelope,
            )?;
            Ok::<_, ContainerError>((page, r, envelope))
        })?;
        for page in sealed {
            let (page, _r, envelope) = page?;
            #[cfg(test)]
            self.written_r.push(_r);
            self.check_file_if_due(envelope.len() as u64)?;
            let offset = data_offset(self.params.page_size, page.index);
            write_at(self.disk.file_mut()?, offset, &envelope)?;
            self.note_written(envelope.len() as u64)?;
            refs.push(page);
        }
        Ok(())
    }

    /// Where the contents of the files are read from.
    pub(crate) fn pages(&self) -> PageSource<'_> {
        PageSource {
            disk: &self.disk,
            key: &self.key,
            params: &self.params,
            repair: self.repair.as_deref(),
        }
    }

    pub(crate) fn read_data_page(
        &self,
        pref: &PageRef,
        kind: u8,
    ) -> Result<(EntryId, u64, Zeroizing<Vec<u8>>), ContainerError> {
        self.pages().page(pref, kind)
    }

    pub(crate) fn write_index_pages(
        &mut self,
        allocated: &[u32],
        blob: &[u8],
    ) -> Result<Vec<PageRef>, ContainerError> {
        let payload = payload_size(self.params.page_size) as usize;
        // Each index page stores kind + seq + chunk_len + bytes.
        let data_room = payload.saturating_sub(9);
        if data_room == 0 {
            return Err(ContainerError::InvalidInput(
                "page size is too small for the index",
            ));
        }
        let chunks = blob.chunks(data_room);
        if blob.is_empty() {
            return Ok(Vec::new());
        }
        if chunks.len() != allocated.len() {
            return Err(ContainerError::InvalidInput(
                "internal: index page count mismatch",
            ));
        }
        let mut refs = Vec::new();
        for (seq, (page, chunk)) in allocated.iter().zip(chunks).enumerate() {
            let mut body = Zeroizing::new(Vec::with_capacity(9 + chunk.len()));
            body.push(KIND_INDEX);
            body.extend_from_slice(&(seq as u32).to_le_bytes());
            body.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            body.extend_from_slice(chunk);
            let plain = padded(payload, &body)?;
            refs.push(self.write_page(KIND_INDEX, *page, &plain)?);
        }
        Ok(refs)
    }

    fn write_super_slot(
        &mut self,
        slot: u32,
        generation: u64,
        other_gen: u64,
        index_pages: &[PageRef],
        free: &[u8],
    ) -> Result<(), ContainerError> {
        // Superblock slots use a fixed instance of all zeros: the reader
        // cannot know a random instance before decrypting. Freshness (and
        // nonce uniqueness) comes from a new R in the envelope on every
        // write. AAD still names the vault, the kind and the slot.
        let instance = [0u8; 16];
        let plain = encode_superblock(&self.params, generation, other_gen, index_pages, free)?;
        let off = slot_offset(self.params.page_size, slot);
        self.write_envelope(KIND_SUPER, slot, &instance, off, &plain)
    }

    /// Writes both slots of a container that is still being created.
    fn write_first_super_slot(
        &mut self,
        slot: u32,
        generation: u64,
        other_gen: u64,
        index_pages: &[PageRef],
        free: &[u8],
    ) -> Result<(), ContainerError> {
        self.write_super_slot(slot, generation, other_gen, index_pages, free)?;
        self.mark.confirm();
        Ok(())
    }

    fn try_open_slot(
        file: &File,
        key: &VaultKey,
        params: &ContainerParams,
        slot: u32,
    ) -> Result<SuperParsed, ContainerError> {
        let env = read_at(file, slot_offset(params.page_size, slot), params.page_size)?;
        Container::open_slot_envelope(key, params, slot, &env)
    }

    fn open_slot_envelope(
        key: &VaultKey,
        params: &ContainerParams,
        slot: u32,
        env: &[u8],
    ) -> Result<SuperParsed, ContainerError> {
        let instance = [0u8; 16];
        let plain = open_page(key, params, KIND_SUPER, slot, &instance, env)?;
        let mut commit = [0u8; FILE_RANDOM_LEN];
        commit.copy_from_slice(&env[..FILE_RANDOM_LEN]);
        decode_superblock(params, commit, &plain)
    }
}

impl Container {
    /// An empty container on `disk` that nothing was saved to yet.
    fn on(dir: &Path, disk: Disk, key: VaultKey, params: ContainerParams) -> Container {
        Container {
            dir: dir.to_path_buf(),
            path: dir.join(CONTAINER_FILE),
            repair: (params.layout == Layout::SingleFile)
                .then(|| Arc::new(Repair::new(dir, &params.vault_id, params.page_size))),
            disk,
            read_only: false,
            mark: guard::DiskMark::default(),
            key,
            free: match params.layout {
                Layout::SingleFile => all_free(params.page_count),
                Layout::Packs { .. } => Vec::new(),
            },
            // The first save of a pack vault is number 1.
            generation: u64::from(params.layout == Layout::SingleFile),
            params,
            slot_gen: [Some(1), Some(1)],
            health: SuperblockHealth::Clean,
            index: empty_index(),
            writer: stamps::Writer::new(),
            index_pages: Vec::new(),
            pinned: BTreeSet::new(),
            auto_grow: false,
            grow_progress: None,
            writeback: Writeback::default(),
            recheck: guard::Recheck::default(),
            streams: stream::Streams::default(),
            #[cfg(test)]
            written_r: Vec::new(),
            #[cfg(test)]
            batch_crash_at_commit: None,
            #[cfg(test)]
            stream_crash_at_commit: false,
        }
    }
}

/// The map of a container in which no page is used.
fn all_free(page_count: u32) -> Vec<u8> {
    let mut free = vec![0xffu8; free_map_len(page_count)];
    for i in page_count..((free_map_len(page_count) as u32) * 8) {
        bit_set(&mut free, i, false);
    }
    free
}

fn inactive_slot(slot_gen: [Option<u64>; 2], current_gen: u64) -> u32 {
    // Write into the slot that does not currently hold `current_gen`.
    match (slot_gen[0], slot_gen[1]) {
        (Some(g), _) if g == current_gen => 1,
        (_, Some(g)) if g == current_gen => 0,
        _ => 1,
    }
}

impl Container {
    /// Creates a new container vault in `dir`. Refuses if `vault.pxh` or
    /// `vault.pxc` already exists, so an existing vault cannot be
    /// overwritten. Holds `.pyxis.lock` on success.
    pub fn create(
        dir: &Path,
        password: &[u8],
        algorithm: vault::Algorithm,
        kdf: KdfParams,
        page_size: u32,
        page_count: u32,
    ) -> Result<(Header, VaultKey, VaultLock, Container), ContainerError> {
        Container::create_with(
            dir,
            password,
            algorithm,
            kdf,
            page_size,
            page_count,
            &mut |_, _| {},
            &|| false,
        )
    }

    /// Like [`create`], with progress (`done` / `total` data pages filled)
    /// and a cancel check. If `should_stop` becomes true before the header
    /// is written, files this call created are removed so the folder does
    /// not look like a valid vault.
    #[allow(clippy::too_many_arguments)]
    pub fn create_with(
        dir: &Path,
        password: &[u8],
        algorithm: vault::Algorithm,
        kdf: KdfParams,
        page_size: u32,
        page_count: u32,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(Header, VaultKey, VaultLock, Container), ContainerError> {
        Self::create_with_keyfile(
            dir,
            password,
            None,
            algorithm,
            kdf,
            page_size,
            page_count,
            progress,
            should_stop,
        )
    }

    /// Like [`create_with`], with an optional SHA-256 keyfile digest for 2FA.
    #[allow(clippy::too_many_arguments)]
    pub fn create_with_keyfile(
        dir: &Path,
        password: &[u8],
        keyfile_digest: Option<&[u8; 32]>,
        algorithm: vault::Algorithm,
        kdf: KdfParams,
        page_size: u32,
        page_count: u32,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(Header, VaultKey, VaultLock, Container), ContainerError> {
        create_inner(
            dir,
            password,
            keyfile_digest,
            algorithm,
            kdf,
            page_size,
            page_count,
            Layout::SingleFile,
            true,
            progress,
            should_stop,
        )
    }

    /// Creates a vault in the pack layout, for a folder that is synced. It
    /// needs no room reserved in advance. With `hide_used`, it is padded so
    /// that its size does not say how much is in it.
    #[allow(clippy::too_many_arguments)]
    pub fn create_packs(
        dir: &Path,
        password: &[u8],
        keyfile_digest: Option<&[u8; 32]>,
        algorithm: vault::Algorithm,
        kdf: KdfParams,
        page_size: u32,
        hide_used: bool,
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(Header, VaultKey, VaultLock, Container), ContainerError> {
        create_inner(
            dir,
            password,
            keyfile_digest,
            algorithm,
            kdf,
            page_size,
            PACK_PAGE_COUNT,
            Layout::Packs { hide_used },
            true,
            &mut |_, _| {},
            should_stop,
        )
    }

    /// Like [`create`], but allows the cheap Argon2 settings automated tests
    /// use. Never use this to create a real vault.
    #[cfg(any(test, feature = "testkit"))]
    #[doc(hidden)]
    pub fn create_for_tests(
        dir: &Path,
        password: &[u8],
        algorithm: vault::Algorithm,
        page_size: u32,
        page_count: u32,
    ) -> Result<(Header, VaultKey, VaultLock, Container), ContainerError> {
        let cheap = KdfParams {
            mem_kib: 64,
            iterations: 1,
            parallelism: 1,
        };
        create_inner(
            dir,
            password,
            None,
            algorithm,
            cheap,
            page_size,
            page_count,
            Layout::SingleFile,
            false,
            &mut |_, _| {},
            &|| false,
        )
    }

    /// [`create_packs`](Self::create_packs) with the cheap Argon2 settings.
    #[cfg(any(test, feature = "testkit"))]
    #[doc(hidden)]
    pub fn create_packs_for_tests(
        dir: &Path,
        password: &[u8],
        algorithm: vault::Algorithm,
        page_size: u32,
        hide_used: bool,
    ) -> Result<(Header, VaultKey, VaultLock, Container), ContainerError> {
        let cheap = KdfParams {
            mem_kib: 64,
            iterations: 1,
            parallelism: 1,
        };
        create_inner(
            dir,
            password,
            None,
            algorithm,
            cheap,
            page_size,
            PACK_PAGE_COUNT,
            Layout::Packs { hide_used },
            false,
            &mut |_, _| {},
            &|| false,
        )
    }

    #[cfg(test)]
    pub(crate) fn create_with_for_tests(
        dir: &Path,
        password: &[u8],
        algorithm: vault::Algorithm,
        page_size: u32,
        page_count: u32,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(Header, VaultKey, VaultLock, Container), ContainerError> {
        let cheap = KdfParams {
            mem_kib: 64,
            iterations: 1,
            parallelism: 1,
        };
        create_inner(
            dir,
            password,
            None,
            algorithm,
            cheap,
            page_size,
            page_count,
            Layout::SingleFile,
            false,
            progress,
            should_stop,
        )
    }

    /// Opens an existing container vault. `lock` must be the exclusive lock
    /// for `dir` (from `store::open_exclusive`).
    pub fn open(dir: &Path, key: VaultKey, lock: &VaultLock) -> Result<Container, ContainerError> {
        Container::open_watched(dir, key, lock, &Opening::default())
    }

    /// [`open`](Self::open) for somebody who waits. A pack vault has a small
    /// file for every save of the last month, which takes long if its folder is
    /// on a server.
    pub fn open_watched(
        dir: &Path,
        key: VaultKey,
        lock: &VaultLock,
        opening: &Opening<'_>,
    ) -> Result<Container, ContainerError> {
        let (header, container) = (dir.join(HEADER_FILE), dir.join(CONTAINER_FILE));
        Container::open_paths(dir, &header, &container, key, lock, opening)
    }

    /// Opens a pack vault for viewing whose packs are in `source`. `dir` has
    /// only `vault.pxh` and the roots, which are a copy: nothing is written to
    /// it either.
    pub fn open_from(
        dir: &Path,
        key: VaultKey,
        lock: &VaultLock,
        source: Arc<dyn PackSource>,
    ) -> Result<Container, ContainerError> {
        check_lock(lock, dir)?;
        let header = read_checked_header(&dir.join(HEADER_FILE), &key)?;
        let params = header.container().clone();
        if params.layout == Layout::SingleFile {
            return Err(ContainerError::InvalidInput(
                "only a vault for a synced folder can be opened from somewhere else",
            ));
        }
        Container::open_packs(dir, params, key, Some(source), true, &Opening::default())
    }

    /// Opens an existing vault (either single-file `vault.pxc` or pack layout)
    /// strictly read-only without acquiring `.pyxis.lock` or opening any file
    /// for writing. Safe on read-only filesystems and removable USB drives.
    pub fn open_readonly(dir: &Path, key: VaultKey) -> Result<Container, ContainerError> {
        let header_path = dir.join(HEADER_FILE);
        let container_path = dir.join(CONTAINER_FILE);
        let params = read_checked_header(&header_path, &key)?.container().clone();
        if params.layout != Layout::SingleFile {
            return Container::open_packs(dir, params, key, None, true, &Opening::default());
        }
        Container::open_single_file(dir, &container_path, params, key, true)
    }

    /// The damaged pages that were read from the repair file so far. The next
    /// [`crate::repair::update`] writes them back.
    pub fn repaired_pages(&self) -> Vec<u32> {
        (self.repair.as_ref()).map_or_else(Vec::new, |repair| repair.used_for())
    }

    /// After an update for these, which was finished: they are not damaged any
    /// more, or can't be repaired.
    pub fn pages_were_repaired(&self, pages: &[u32]) {
        if let Some(repair) = &self.repair {
            repair.were_repaired(pages);
        }
    }

    /// Which pages of `vault.pxc` a file is in.
    #[cfg(test)]
    pub(crate) fn pages_of(&self, id: &EntryId) -> Vec<u32> {
        let pages = &self.lookup(id).unwrap().pages;
        pages.iter().map(|page| page.index + SLOTS).collect()
    }

    /// Whether this vault can only be read (remote `PackSource` or opened
    /// strictly read-only via [`Container::open_readonly`]).
    pub fn is_view_only(&self) -> bool {
        self.read_only || self.disk.check_writable().is_err()
    }

    /// Opens a container from explicit header and container paths (used to
    /// verify a rekey temp pair before it is swapped into place).
    pub(crate) fn open_at(
        dir: &Path,
        header_path: &Path,
        container_path: &Path,
        key: VaultKey,
        lock: &VaultLock,
    ) -> Result<Container, ContainerError> {
        let opening = Opening::default();
        Container::open_paths(dir, header_path, container_path, key, lock, &opening)
    }

    fn open_paths(
        dir: &Path,
        header_path: &Path,
        container_path: &Path,
        key: VaultKey,
        lock: &VaultLock,
        opening: &Opening<'_>,
    ) -> Result<Container, ContainerError> {
        check_lock(lock, dir)?;
        let params = read_checked_header(header_path, &key)?.container().clone();
        if params.layout != Layout::SingleFile {
            return Container::open_packs(dir, params, key, None, false, opening);
        }
        Container::open_single_file(dir, container_path, params, key, false)
    }

    fn open_single_file(
        dir: &Path,
        container_path: &Path,
        params: ContainerParams,
        key: VaultKey,
        read_only: bool,
    ) -> Result<Container, ContainerError> {
        let mut file = if read_only {
            File::open(container_path)?
        } else {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(container_path)?
        };
        let len = file.metadata()?.len();
        // Superblock slots are the first two pages. Live capacity is in
        // the authenticated superblock and may be larger than the header
        // (after a grow). Trailing bytes past the live size are ignored
        // (a crashed grow, or a harmless extension).
        if len < 2 * u64::from(params.page_size) {
            return Err(ContainerError::Damaged(
                "container file is shorter than two superblock slots",
            ));
        }
        // The marks come from the same bytes we decrypt, so they always
        // belong to the index we load.
        let mut randoms = [[0u8; FILE_RANDOM_LEN]; 2];
        let mut open_slot = |slot: u32| {
            let offset = slot_offset(params.page_size, slot);
            let env = read_at(&file, offset, params.page_size)?;
            randoms[slot as usize].copy_from_slice(&env[..FILE_RANDOM_LEN]);
            Container::open_slot_envelope(&key, &params, slot, &env)
        };
        let mut slot0 = open_slot(0);
        let mut slot1 = open_slot(1);
        let repair = repair_of(dir, container_path, &params);
        if let Some(repair) = &repair {
            for (slot, env) in repair_slots(repair, &file, &key, &params, [&mut slot0, &mut slot1])
            {
                randoms[slot as usize].copy_from_slice(&env[..FILE_RANDOM_LEN]);
                if !read_only {
                    // A save compares the slots with the ones on the disk.
                    write_at(&mut file, slot_offset(params.page_size, slot), &env)?;
                    file.sync_all()?;
                }
            }
        }
        let (chosen, older, health, slot_gen) = pick_superblock(slot0, slot1)?;
        if len < expected_file_len(params.page_size, chosen.page_count) {
            return Err(ContainerError::Damaged(
                "container file is shorter than the reserved capacity",
            ));
        }
        let mut live = params.clone();
        live.page_count = chosen.page_count;

        let mut container = Container {
            path: container_path.to_path_buf(),
            repair,
            read_only,
            mark: guard::DiskMark::new(randoms),
            generation: chosen.generation,
            slot_gen,
            health,
            index_pages: chosen.index_pages,
            free: chosen.free,
            ..Container::on(dir, Disk::File(file), key, live)
        };
        if container.free.len() != free_map_len(container.params.page_count) {
            return Err(ContainerError::Damaged("free-map size mismatch"));
        }
        if let Err(first) = container.load_live_index() {
            // The chosen (usually newer) root authenticated but its pages
            // did not. Prefer a still-readable older root as Degraded
            // rather than claiming the vault is gone.
            if health == SuperblockHealth::Clean
                && let Some((older_slot, older_root)) = older
                && container.adopt_older_if_readable(older_slot, older_root)?
            {
                check_allocation(&container)?;
                return Ok(container);
            }
            return Err(first);
        }
        container.index.stamps.forget_old_writers();
        check_allocation(&container)?;
        container.pin_surviving_older_root(health, older.as_ref().map(|(_, r)| r))?;
        Ok(container)
    }

    /// Live parameters: vault id and page size from the header, reserved
    /// page count from the authenticated superblock (not the header's
    /// create-time count).
    pub fn params(&self) -> &ContainerParams {
        &self.params
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn health(&self) -> SuperblockHealth {
        self.health
    }

    /// How many data pages are currently free (filled with dummy ciphertext).
    /// A pack vault has none.
    pub fn free_pages(&self) -> u32 {
        if let Disk::Packs(_) = self.disk {
            return 0;
        }
        count_free(&self.free, self.params.page_count)
    }

    pub fn page_count(&self) -> u32 {
        self.params.page_count
    }

    /// Bytes of the pages with files, thumbnails and the index.
    pub fn used_bytes(&self) -> u64 {
        let entries = self.index.entries.iter();
        let pages: usize = entries.map(|e| e.pages.len() + e.thumb_pages.len()).sum();
        (pages + self.index_pages.len()) as u64 * u64::from(self.params.page_size)
    }

    pub fn page_size(&self) -> u32 {
        self.params.page_size
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The tags stored in the encrypted index (empty on a v1 index).
    pub fn tags(&self) -> &crate::tags::Tags {
        &self.index.tags
    }

    /// Names, sizes and types from the encrypted index (already decrypted).
    pub fn list(&self) -> Vec<ListedEntry> {
        (0..self.index.entries.len())
            .map(|at| self.listed(at))
            .collect()
    }

    /// One entry of [`list`](Self::list).
    pub fn entry(&self, id: &EntryId) -> Result<ListedEntry, ContainerError> {
        let at = self.index.by_id.get(id);
        at.map(|&at| self.listed(at))
            .ok_or(ContainerError::NotFound)
    }

    fn listed(&self, at: usize) -> ListedEntry {
        let e = &self.index.entries[at];
        let stamp = self.index.stamps.entries.get(at);
        ListedEntry {
            id: e.id,
            name: e.name.clone(),
            kind: e.kind,
            size: e.size,
            has_thumbnail: !e.thumb_pages.is_empty(),
            dates: e.about.dates(),
            saved_at: stamp.map(|s| s.saved_at).filter(|&secs| secs != 0),
        }
    }

    /// Name and logical size from the encrypted index.
    pub fn meta(&self, id: &EntryId) -> Result<(String, u64), ContainerError> {
        let e = self.lookup(id)?;
        Ok((e.name.clone(), e.size))
    }

    /// Adds a file from an in-memory buffer. The returned length on a later
    /// `read` is exactly `data.len()`: page padding is never returned.
    pub fn add(
        &mut self,
        lock: &VaultLock,
        name: &str,
        data: &[u8],
    ) -> Result<EntryId, ContainerError> {
        self.add_from_reader(
            lock,
            name,
            data.len() as u64,
            &mut std::io::Cursor::new(data),
        )
    }

    /// Streams `size` bytes from `reader` into the container. The size must
    /// be known first so a full container can be refused before anything is
    /// written.
    pub fn add_from_reader<R: Read>(
        &mut self,
        lock: &VaultLock,
        name: &str,
        size: u64,
        reader: &mut R,
    ) -> Result<EntryId, ContainerError> {
        self.add_with_dates(lock, name, size, EntryDates::default(), reader)
    }

    /// [`add_from_reader`](Self::add_from_reader) for a file whose dates are
    /// known.
    pub fn add_with_dates<R: Read>(
        &mut self,
        lock: &VaultLock,
        name: &str,
        size: u64,
        dates: EntryDates,
        reader: &mut R,
    ) -> Result<EntryId, ContainerError> {
        let id = alloc_unique_id(&self.index.by_id, &HashSet::new())?;
        self.add_as(lock, id, name, size, dates.into(), reader)?;
        Ok(id)
    }

    /// [`add_from_reader`](Self::add_from_reader) for a file that keeps its
    /// id from another container.
    pub(crate) fn add_as<R: Read>(
        &mut self,
        lock: &VaultLock,
        id: EntryId,
        name: &str,
        size: u64,
        about: About,
        reader: &mut R,
    ) -> Result<(), ContainerError> {
        let added = self.add_inner(lock, id, name, size, about, reader, None);
        self.discard_failed(added)
    }

    #[cfg(test)]
    pub(crate) fn add_crashing<R: Read>(
        &mut self,
        lock: &VaultLock,
        name: &str,
        size: u64,
        reader: &mut R,
        crash: CrashAt,
    ) -> Result<EntryId, ContainerError> {
        let id = alloc_unique_id(&self.index.by_id, &HashSet::new())?;
        let about = About::default();
        self.add_inner(lock, id, name, size, about, reader, Some(crash))?;
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    fn add_inner<R: Read>(
        &mut self,
        lock: &VaultLock,
        id: EntryId,
        name: &str,
        size: u64,
        about: About,
        reader: &mut R,
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        check_lock(lock, &self.dir)?;
        self.ensure_can_commit()?;
        let name = clean_entry_path(name)
            .ok_or(ContainerError::InvalidInput("that name is not a safe path"))?;
        if self.index.entries.iter().any(|e| e.name == name) {
            return Err(ContainerError::NameTaken(name));
        }
        let mut parent = crate::ops::parent(&name).to_owned();
        while !parent.is_empty() {
            if let Some(e) = self.index.entries.iter().find(|e| e.name == parent)
                && e.kind == EntryKind::File
            {
                return Err(ContainerError::NameTaken(parent));
            }
            parent = crate::ops::parent(&parent).to_owned();
        }
        let room = data_room(self.params.page_size);
        if room == 0 {
            return Err(ContainerError::InvalidInput("page size is too small"));
        }
        let n_data = pages_for_bytes(room as u32, size)?;
        let about = IndexSize::after_change_by(&self.index, &self.writer)?.that_fits(
            about,
            name.len(),
            n_data,
            &self.params,
        );
        let mut new_entries = self.index.entries.clone();
        let pos = new_entries.len();
        new_entries.push(IndexEntry {
            id,
            kind: EntryKind::File,
            name,
            size,
            pages: placeholder_pages(n_data),
            thumb_size: 0,
            thumb_pages: Vec::new(),
            pages_id: None,
            moves: NO_MOVES,
            about,
        });
        let mut next = self.next_index(new_entries, self.index.tags.clone())?;
        let n_index = self.reserve(lock, &mut next, n_data)?;

        let mut work_free = self.free.clone();
        let data_pages = self.take_pages(&mut work_free, n_data)?;
        next.entries[pos].pages = self.stream_entry_pages(&id, size, reader, &data_pages, room)?;
        self.commit_index(lock, next, work_free, n_index, Vec::new(), crash)
    }

    /// Streams multiple files into data pages and commits them in one
    /// copy-on-write superblock transaction (splitting if growth is needed).
    pub fn add_batch(
        &mut self,
        lock: &VaultLock,
        source: &mut dyn BatchAddSource,
    ) -> Result<BatchAddOutcome, ContainerError> {
        check_lock(lock, &self.dir)?;
        self.ensure_can_commit()?;
        let count = source.len();
        let mut statuses = Vec::with_capacity(count);
        statuses.resize_with(count, || BatchAddStatus::NotRun);
        // Status slots of items written but not committed yet.
        let mut uncommitted: Vec<usize> = Vec::new();
        let mut stopped = false;
        let result =
            self.add_batch_inner(lock, source, &mut statuses, &mut uncommitted, &mut stopped);
        let error = match result {
            Ok(()) => None,
            Err(e) => {
                // Not in the vault: their pages are just free pages again.
                for i in uncommitted {
                    statuses[i] = BatchAddStatus::NotRun;
                }
                self.discard_draft();
                Some(e)
            }
        };
        Ok(BatchAddOutcome {
            statuses,
            stopped,
            error,
        })
    }

    fn add_batch_inner(
        &mut self,
        lock: &VaultLock,
        source: &mut dyn BatchAddSource,
        statuses: &mut [BatchAddStatus],
        uncommitted: &mut Vec<usize>,
        stopped: &mut bool,
    ) -> Result<(), ContainerError> {
        let room = data_room(self.params.page_size);
        if room == 0 {
            return Err(ContainerError::InvalidInput("page size is too small"));
        }
        if statuses.is_empty() {
            return Ok(());
        }
        // Built once; every staged name is added as it is staged (a staged
        // entry is always a file), so later items see earlier ones.
        let mut all_names: HashSet<String> =
            self.index.entries.iter().map(|e| e.name.clone()).collect();
        let mut file_names: HashSet<String> = self
            .index
            .entries
            .iter()
            .filter(|e| e.kind == EntryKind::File)
            .map(|e| e.name.clone())
            .collect();

        let mut work_free = self.free.clone();
        let mut staged: Vec<IndexEntry> = Vec::new();
        let mut used_ids: HashSet<EntryId> = HashSet::new();
        let mut staged_size = IndexSize::after_change_by(&self.index, &self.writer)?;
        let mut commits = 0usize;

        for (i, status) in statuses.iter_mut().enumerate() {
            if source.stopped() {
                *stopped = true;
                break;
            }
            let raw_name = source.name(i);
            let size = source.size(i);
            let name = match check_new_entry_name(raw_name, &all_names, &file_names) {
                Ok(n) => n,
                Err(e) => {
                    *status = BatchAddStatus::Failed(e);
                    continue;
                }
            };
            let n_data = match pages_for_bytes(room as u32, size) {
                Ok(n) => n,
                Err(e) => {
                    *status = BatchAddStatus::Failed(e);
                    continue;
                }
            };
            let about = source.dates(i).into();
            let about = staged_size.that_fits(about, name.len(), n_data, &self.params);
            let mut next_size = staged_size.plus_new_file(name.len(), n_data, about.len());
            let n_index = match next_size.pages(&self.params) {
                Ok(n) if self.index.entries.len() + staged.len() < MAX_ENTRIES as usize => n,
                _ => {
                    *status = BatchAddStatus::Failed(DIRECTORY_TOO_LARGE);
                    continue;
                }
            };
            let need = n_data.saturating_add(n_index);
            if self.free_would_exhaust_slack(&work_free, need, n_index) {
                if !staged.is_empty() {
                    self.commit_staged(lock, &mut staged, work_free, staged_size, commits)?;
                    commits += 1;
                    uncommitted.clear();
                    work_free = self.free.clone();
                    used_ids.clear();
                    staged_size = IndexSize::after_change_by(&self.index, &self.writer)?;
                }
                let solo = staged_size.plus_new_file(name.len(), n_data, about.len());
                next_size = match self.reserve_size(lock, solo, n_data) {
                    Ok(size) => size,
                    Err(e) => {
                        *status = BatchAddStatus::Failed(e);
                        break;
                    }
                };
                work_free = self.free.clone();
            }

            let id = alloc_unique_id(&self.index.by_id, &used_ids)?;
            let data_pages = self.take_pages(&mut work_free, n_data)?;
            let stream_res = match source.open_reader(i) {
                Ok(mut reader) => {
                    self.stream_entry_pages(&id, size, &mut reader, &data_pages, room)
                }
                Err(msg) => {
                    give_back(&mut work_free, &data_pages);
                    *status = BatchAddStatus::OpenFailed(msg);
                    continue;
                }
            };
            match stream_res {
                Ok(refs) => {
                    used_ids.insert(id);
                    all_names.insert(name.clone());
                    file_names.insert(name.clone());
                    staged_size = next_size;
                    staged.push(IndexEntry {
                        id,
                        kind: EntryKind::File,
                        name,
                        size,
                        pages: refs,
                        thumb_size: 0,
                        thumb_pages: Vec::new(),
                        pages_id: None,
                        moves: NO_MOVES,
                        about,
                    });
                    *status = BatchAddStatus::Added(id);
                    uncommitted.push(i);
                }
                // The files before it are gone as well.
                Err(e) if self.has_lost_draft() => return Err(e),
                Err(e) => {
                    give_back(&mut work_free, &data_pages);
                    if source.stopped() {
                        *status = BatchAddStatus::NotRun;
                        *stopped = true;
                        break;
                    }
                    *status = BatchAddStatus::Failed(e);
                }
            }
        }

        if !staged.is_empty() {
            self.commit_staged(lock, &mut staged, work_free, staged_size, commits)?;
            uncommitted.clear();
        }
        Ok(())
    }

    /// Commits the staged entries of an `add_batch` (one superblock write).
    /// `size` is what the index was reserved with.
    fn commit_staged(
        &mut self,
        lock: &VaultLock,
        staged: &mut Vec<IndexEntry>,
        work_free: Vec<u8>,
        size: IndexSize,
        nth: usize,
    ) -> Result<(), ContainerError> {
        #[cfg(test)]
        let crash = (self.batch_crash_at_commit == Some(nth)).then_some(CrashAt::BeforeSuperblock);
        #[cfg(not(test))]
        let crash = {
            let _ = nth;
            None
        };
        let mut new_entries = self.index.entries.clone();
        new_entries.append(staged);
        let mut next = self.next_index(new_entries, self.index.tags.clone())?;
        let n_index = size.settle(&mut next, &self.params)?;
        self.commit_index(lock, next, work_free, n_index, Vec::new(), crash)
    }

    #[cfg(test)]
    pub(crate) fn set_batch_crash_at_commit(&mut self, nth: Option<usize>) {
        self.batch_crash_at_commit = nth;
    }

    fn stream_entry_pages(
        &mut self,
        id: &EntryId,
        size: u64,
        reader: &mut dyn Read,
        data_pages: &[u32],
        room: usize,
    ) -> Result<Vec<PageRef>, ContainerError> {
        let mut refs = Vec::with_capacity(data_pages.len());
        let mut remaining = size;
        let mut offset = 0u64;
        let payload = payload_size(self.params.page_size) as usize;
        let batch = batch_pages(self.params.page_size).min(data_pages.len());
        let mut plain = Zeroizing::new(vec![0u8; batch * payload]);
        for pages in data_pages.chunks(batch.max(1)) {
            let plain = &mut plain[..pages.len() * payload];
            for page in plain.chunks_exact_mut(payload) {
                let take = remaining.min(room as u64) as usize;
                let (head, body) = page.split_at_mut(DATA_PAGE_HEAD_LEN);
                head.copy_from_slice(&data_page_head(KIND_DATA, id, offset, take));
                let (body, padding) = body.split_at_mut(take);
                reader.read_exact(body)?;
                // There may be some of the batch before.
                padding.fill(0);
                offset += take as u64;
                remaining -= take as u64;
            }
            self.write_pages(KIND_DATA, pages, plain, &mut refs)?;
        }
        if remaining != 0 {
            return Err(ContainerError::InvalidInput(
                "internal: file length did not match the page plan",
            ));
        }
        // Declared-length imports must not silently truncate a longer body
        // or commit a short read as if it matched.
        let mut extra = [0u8; 1];
        loop {
            match reader.read(&mut extra) {
                Ok(0) => break,
                Ok(_) => {
                    return Err(ContainerError::InvalidInput(
                        "the file was longer than its declared size; nothing was saved",
                    ));
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(refs)
    }

    /// The index that a change makes of the live one: `entries` and `tags`,
    /// with this change's stamp on whatever is different.
    pub(crate) fn next_index(
        &self,
        entries: Vec<IndexEntry>,
        tags: crate::tags::Tags,
    ) -> Result<LogicalIndex, ContainerError> {
        let stamps = Stamps::after_change(&self.index, &entries, &tags, self.writer.next());
        LogicalIndex::to_save(&self.params, entries, tags, stamps)
    }

    /// Makes sure `n_data` new pages and the pages of `next` fit, and returns
    /// how many pages `next` takes.
    pub(crate) fn reserve(
        &mut self,
        lock: &VaultLock,
        next: &mut LogicalIndex,
        n_data: u32,
    ) -> Result<u32, ContainerError> {
        self.reserve_size(lock, IndexSize::of(next)?, n_data)?
            .settle(next, &self.params)
    }

    /// Makes sure `n_data` new pages and an index of this size fit (see
    /// [`ensure_capacity`](Self::ensure_capacity)), and returns the size to
    /// save it with.
    ///
    /// If `vault.pxc` is full and cannot grow, that is one without the stamps,
    /// if this is enough. A full vault must stay usable, above all for
    /// deleting files.
    fn reserve_size(
        &mut self,
        lock: &VaultLock,
        size: IndexSize,
        n_data: u32,
    ) -> Result<IndexSize, ContainerError> {
        let n_index = size.pages(&self.params)?;
        let refused = match self.ensure_capacity(lock, n_data.saturating_add(n_index), n_index, 0) {
            Ok(()) => return Ok(size),
            Err(
                e @ (ContainerError::Full
                | ContainerError::NeedsGrowth(_)
                | ContainerError::NoDiskSpace),
            ) if matches!(self.disk, Disk::File(_)) => e,
            // Nothing that less space would help with. Above all, nothing may
            // be written after another program replaced the file.
            Err(e) => return Err(e),
        };
        let size = size.without_stamps();
        let n_index = size.pages(&self.params)?;
        if self.would_exhaust_slack(n_data.saturating_add(n_index), n_index, 0) {
            return Err(refused);
        }
        Ok(size)
    }

    /// Saves `next` as the live index. The data pages it lists are written
    /// and marked used in `work_free`; `freed` are the ones it no longer
    /// lists. `n_index` is what [`reserve`](Self::reserve) returned.
    pub(crate) fn commit_index(
        &mut self,
        lock: &VaultLock,
        next: LogicalIndex,
        mut work_free: Vec<u8>,
        n_index: u32,
        freed: Vec<u32>,
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        if let Disk::Packs(_) = self.disk {
            return self.save_packs(lock, next, crash);
        }
        let blob = encode_index(&self.params, self.next_generation()?, &next)?;
        let index_pages =
            pages_for_bytes(index_room(self.params.page_size) as u32, blob.len() as u64)?;
        if index_pages != n_index {
            return Err(ContainerError::Damaged("index size changed while writing"));
        }
        let index_page_nums = alloc_pages(
            &mut work_free,
            self.params.page_count,
            n_index,
            &self.pinned,
        )?;
        // What was written since the last check may have taken a while. A free
        // page of ours can be a used one in a version put in place meanwhile.
        self.check_file()?;
        let new_index_pages = self.write_index_pages(&index_page_nums, &blob)?;
        let mut retired: Vec<u32> = self.index_pages.iter().map(|p| p.index).collect();
        retired.extend(freed);
        for page in &retired {
            bit_set(&mut work_free, *page, true);
        }
        self.commit(lock, next, new_index_pages, work_free, retired, crash)
    }

    fn free_would_exhaust_slack(
        &self,
        free_map: &[u8],
        n_alloc: u32,
        new_index_pages: u32,
    ) -> bool {
        if let Disk::Packs(_) = self.disk {
            return self.check_pack_room(n_alloc, new_index_pages).is_err();
        }
        let free_now = count_free(free_map, self.params.page_count);
        let pinned_free = self
            .pinned
            .iter()
            .copied()
            .filter(|&p| p < self.params.page_count && bit_get(free_map, p))
            .count() as u32;
        let allocable = free_now.saturating_sub(pinned_free);
        if n_alloc > allocable {
            return true;
        }
        let allocatable_after = free_now - n_alloc;
        new_index_pages > 0 && allocatable_after < new_index_pages
    }

    /// Reads the whole file. The vector length is the stored logical size:
    /// padding inside pages is discarded. The plaintext is wrapped in
    /// `Zeroizing`: it is wiped when the caller is done with it.
    pub fn read(&self, id: &EntryId) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
        let size = self.lookup(id)?.size;
        self.read_range(id, 0, size)
    }

    /// Reads `[start, start+len)` of the file, clipped to the logical size.
    /// Only the overlapping pages are decrypted. The plaintext is wrapped
    /// in `Zeroizing`: partially assembled bytes are wiped automatically
    /// if a later page fails authentication.
    pub fn read_range(
        &self,
        id: &EntryId,
        start: u64,
        len: u64,
    ) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
        let e = self.lookup(id)?;
        if e.kind != EntryKind::File {
            return Err(ContainerError::InvalidInput("that entry is not a file"));
        }
        let (size, pages, pages_id) = (e.size, &e.pages, e.pages_id());
        if start >= size || len == 0 {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let end = start.saturating_add(len).min(size);
        let room = data_room(self.params.page_size) as u64;
        if room == 0 {
            return Err(ContainerError::Damaged("page size is too small"));
        }
        let first = (start / room) as usize;
        let last = ((end - 1) / room) as usize;
        if last >= pages.len() {
            return Err(ContainerError::Damaged(
                "index page list is shorter than the file size",
            ));
        }
        let mut out = Zeroizing::new(Vec::with_capacity((end - start) as usize));
        for i in first..=last {
            let (got_id, offset, chunk) = self.pages().nth_page(pages, i, last + 1, KIND_DATA)?;
            if got_id != *pages_id {
                return Err(ContainerError::Damaged("data page belongs to another file"));
            }
            let expected = i as u64 * room;
            if offset != expected {
                return Err(ContainerError::Damaged(
                    "data page offset does not match its position",
                ));
            }
            let chunk_end = offset + chunk.len() as u64;
            let lo = start.max(offset);
            let hi = end.min(chunk_end);
            if lo < hi {
                let a = (lo - offset) as usize;
                let b = (hi - offset) as usize;
                out.extend_from_slice(&chunk[a..b]);
            }
        }
        if out.len() as u64 != end - start {
            return Err(ContainerError::Damaged(
                "range read did not yield the expected length",
            ));
        }
        Ok(out)
    }

    /// Streams the file to `writer` without assembling it in memory first.
    pub fn export<W: Write>(&self, id: &EntryId, writer: &mut W) -> Result<u64, ContainerError> {
        let e = self.lookup(id)?;
        if e.kind != EntryKind::File {
            return Err(ContainerError::InvalidInput("that entry is not a file"));
        }
        let (size, pages, pages_id) = (e.size, &e.pages, e.pages_id());
        let room = data_room(self.params.page_size) as u64;
        let mut written = 0u64;
        for (i, page) in self.pages().each(pages, KIND_DATA).enumerate() {
            let (got_id, offset, chunk) = page?;
            if got_id != *pages_id {
                return Err(ContainerError::Damaged("data page belongs to another file"));
            }
            if offset != i as u64 * room {
                return Err(ContainerError::Damaged(
                    "data page offset does not match its position",
                ));
            }
            let remain = size.saturating_sub(written);
            let take = chunk.len().min(remain as usize);
            writer.write_all(&chunk[..take])?;
            written += take as u64;
            if written >= size {
                break;
            }
        }
        if written != size {
            return Err(ContainerError::Damaged(
                "exported length does not match the index",
            ));
        }
        Ok(written)
    }

    pub fn delete(&mut self, lock: &VaultLock, id: &EntryId) -> Result<(), ContainerError> {
        self.delete_inner(lock, id, None)
    }

    #[cfg(test)]
    pub(crate) fn delete_crashing(
        &mut self,
        lock: &VaultLock,
        id: &EntryId,
        crash: CrashAt,
    ) -> Result<(), ContainerError> {
        self.delete_inner(lock, id, Some(crash))
    }

    fn delete_inner(
        &mut self,
        lock: &VaultLock,
        id: &EntryId,
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        check_lock(lock, &self.dir)?;
        self.ensure_can_commit()?;
        let pos = self
            .index
            .by_id
            .get(id)
            .copied()
            .ok_or(ContainerError::NotFound)?;
        let mut new_entries = self.index.entries.clone();
        let removed = new_entries.remove(pos);
        let mut new_tags = self.index.tags.clone();
        new_tags.prune(|id| *id != removed.id);
        self.replace_index(lock, new_entries, new_tags, removed.all_pages(), crash)
    }

    /// Stores (or replaces) a thumbnail inside the container. An empty slice
    /// removes the thumbnail. There is no sidecar file.
    pub fn set_thumbnail(
        &mut self,
        lock: &VaultLock,
        id: &EntryId,
        image: &[u8],
    ) -> Result<(), ContainerError> {
        self.set_thumbnail_inner(lock, id, image, None)
    }

    #[cfg(test)]
    pub(crate) fn set_thumbnail_crashing(
        &mut self,
        lock: &VaultLock,
        id: &EntryId,
        image: &[u8],
        crash: CrashAt,
    ) -> Result<(), ContainerError> {
        self.set_thumbnail_inner(lock, id, image, Some(crash))
    }

    fn set_thumbnail_inner(
        &mut self,
        lock: &VaultLock,
        id: &EntryId,
        image: &[u8],
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        check_lock(lock, &self.dir)?;
        self.ensure_can_commit()?;
        if image.len() > crate::thumbs::THUMB_MAX_IMAGE {
            return Err(ContainerError::InvalidInput("thumbnail is too large"));
        }
        let pos = self
            .index
            .by_id
            .get(id)
            .copied()
            .ok_or(ContainerError::NotFound)?;
        let room = data_room(self.params.page_size);
        let n_thumb = pages_for_bytes(room as u32, image.len() as u64)?;
        let mut new_entries = self.index.entries.clone();
        let entry = &mut new_entries[pos];
        entry.thumb_size = image.len() as u32;
        if self.disk.is_packs() {
            entry.moves.thumb = entry.moves.thumb.saturating_add(1);
        }
        let old_thumbs = std::mem::replace(&mut entry.thumb_pages, placeholder_pages(n_thumb));
        let mut next = self.next_index(new_entries, self.index.tags.clone())?;
        let n_index = self.reserve(lock, &mut next, n_thumb)?;

        let mut work_free = self.free.clone();
        let thumb_pages = self.take_pages(&mut work_free, n_thumb)?;
        let pages_id = *next.entries[pos].pages_id();
        next.entries[pos].thumb_pages =
            self.write_thumb_pages(&pages_id, image, &thumb_pages, room)?;
        let freed = old_thumbs.iter().map(|p| p.index).collect();
        self.commit_index(lock, next, work_free, n_index, freed, crash)
    }

    /// Writes the content of a file into the packs of a pack vault. The next
    /// save has to list its pages.
    fn write_file(
        &mut self,
        id: &EntryId,
        size: u64,
        reader: &mut dyn Read,
    ) -> Result<Vec<PageRef>, ContainerError> {
        self.disk.packs()?;
        let room = data_room(self.params.page_size);
        let n_pages = pages_for_bytes(room as u32, size)?;
        self.stream_entry_pages(id, size, reader, &vec![0; n_pages as usize], room)
    }

    /// [`write_file`](Self::write_file) for a thumbnail.
    fn write_thumbnail(
        &mut self,
        id: &EntryId,
        image: &[u8],
    ) -> Result<Vec<PageRef>, ContainerError> {
        self.disk.packs()?;
        let room = data_room(self.params.page_size);
        let n_pages = image.len().div_ceil(room);
        self.write_thumb_pages(id, image, &vec![0; n_pages], room)
    }

    /// Saves what was written with [`write_file`](Self::write_file).
    fn save_copied(&mut self, lock: &VaultLock, next: LogicalIndex) -> Result<(), ContainerError> {
        self.save_packs(lock, next, None)
    }

    fn write_thumb_pages(
        &mut self,
        id: &EntryId,
        image: &[u8],
        pages: &[u32],
        room: usize,
    ) -> Result<Vec<PageRef>, ContainerError> {
        let mut refs = Vec::with_capacity(pages.len());
        let mut offset = 0;
        for (&page, chunk) in pages.iter().zip(image.chunks(room)) {
            refs.push(self.write_data_page(KIND_THUMB, page, id, offset, chunk)?);
            offset += chunk.len() as u64;
        }
        Ok(refs)
    }

    /// Atomically replaces the file contents of an existing file entry while
    /// preserving its [`EntryId`], name, and tags. Writes new encrypted pages
    /// with fresh per-page random nonces before flipping the superblock so a
    /// crash or full container leaves the previous content intact.
    pub fn replace_content(
        &mut self,
        lock: &VaultLock,
        id: &EntryId,
        data: &[u8],
    ) -> Result<(), ContainerError> {
        self.replace_content_inner(lock, id, data, None)
    }

    #[cfg(test)]
    pub(crate) fn replace_content_crashing(
        &mut self,
        lock: &VaultLock,
        id: &EntryId,
        data: &[u8],
        crash: CrashAt,
    ) -> Result<(), ContainerError> {
        self.replace_content_inner(lock, id, data, Some(crash))
    }

    fn replace_content_inner(
        &mut self,
        lock: &VaultLock,
        id: &EntryId,
        data: &[u8],
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        check_lock(lock, &self.dir)?;
        self.ensure_can_commit()?;
        let pos = self
            .index
            .by_id
            .get(id)
            .copied()
            .ok_or(ContainerError::NotFound)?;
        if self.index.entries[pos].kind != EntryKind::File {
            return Err(ContainerError::InvalidInput(
                "cannot replace the content of a folder",
            ));
        }
        let size = data.len() as u64;
        let room = data_room(self.params.page_size);
        if room == 0 {
            return Err(ContainerError::InvalidInput("page size is too small"));
        }
        let n_data = pages_for_bytes(room as u32, size)?;
        let mut new_entries = self.index.entries.clone();
        let entry = &mut new_entries[pos];
        let freed = entry.all_pages();
        entry.size = size;
        entry.pages = placeholder_pages(n_data);
        entry.thumb_size = 0;
        entry.thumb_pages = Vec::new();
        entry.pages_id = None;
        entry.moves = NO_MOVES;
        entry.about = entry.about.with_new_content(stamps::now());
        let mut next = self.next_index(new_entries, self.index.tags.clone())?;
        let n_index = self.reserve(lock, &mut next, n_data)?;

        let mut work_free = self.free.clone();
        let data_pages = self.take_pages(&mut work_free, n_data)?;
        next.entries[pos].pages =
            self.stream_entry_pages(id, size, &mut std::io::Cursor::new(data), &data_pages, room)?;
        self.commit_index(lock, next, work_free, n_index, freed, crash)
    }

    /// Returns the stored thumbnail bytes (no padding), or `None`. The
    /// bytes are wiped when the caller is done with them (`Zeroizing`).
    pub fn thumbnail(&self, id: &EntryId) -> Result<Option<Zeroizing<Vec<u8>>>, ContainerError> {
        self.pages().thumbnail(self.lookup(id)?)
    }

    /// Stores new thumbnails in one copy-on-write commit, without growing.
    ///
    /// Used for opportunistic image previews: if an entry is missing, is a
    /// folder, already has a thumbnail, or the image is empty or too large,
    /// that item is skipped. If the whole batch would not fit in the remaining
    /// slack, as many as will fit are written and the rest are left unset.
    /// Returns how many were stored. Never grows the container and never
    /// returns [`ContainerError::NeedsGrowth`].
    pub fn try_set_thumbnails(
        &mut self,
        lock: &VaultLock,
        items: &[(EntryId, Vec<u8>)],
    ) -> Result<usize, ContainerError> {
        let slices: Vec<(EntryId, &[u8])> =
            items.iter().map(|(id, v)| (*id, v.as_slice())).collect();
        self.try_set_thumbnail_slices(lock, &slices)
    }

    /// Zero-copy slice variant of [`Self::try_set_thumbnails`].
    pub fn try_set_thumbnail_slices(
        &mut self,
        lock: &VaultLock,
        items: &[(EntryId, &[u8])],
    ) -> Result<usize, ContainerError> {
        check_lock(lock, &self.dir)?;
        self.ensure_can_commit()?;
        let room = data_room(self.params.page_size);
        if room == 0 {
            return Err(ContainerError::InvalidInput("page size is too small"));
        }

        let mut chosen: Vec<(usize, EntryId, &[u8], u32)> = Vec::new();
        let mut seen_pos: HashMap<usize, usize> = HashMap::new();
        for &(id, image) in items {
            if image.is_empty() || image.len() > crate::thumbs::THUMB_MAX_IMAGE {
                continue;
            }
            let Some(pos) = self.index.by_id.get(&id).copied() else {
                continue;
            };
            let entry = &self.index.entries[pos];
            if entry.kind != EntryKind::File || !entry.thumb_pages.is_empty() {
                continue;
            }
            let n_pages = pages_for_bytes(room as u32, image.len() as u64)?;
            if let Some(&idx) = seen_pos.get(&pos) {
                chosen[idx].2 = image;
                chosen[idx].3 = n_pages;
                continue;
            }
            seen_pos.insert(pos, chosen.len());
            chosen.push((pos, id, image, n_pages));
        }
        if chosen.is_empty() {
            return Ok(0);
        }

        // Built with the new thumbnails' pages still missing.
        let mut next = self.next_index(self.index.entries.clone(), self.index.tags.clone())?;
        let base_size = IndexSize::of(&next)?;
        let mut prefix_pages: Vec<u32> = Vec::with_capacity(chosen.len() + 1);
        prefix_pages.push(0);
        for (_, _, _, n) in &chosen {
            // `prefix_pages` always holds the seed 0 pushed above, so
            // `last` cannot be `None`; `unwrap_or` keeps it panic-free.
            let prev = *prefix_pages.last().unwrap_or(&0);
            prefix_pages.push(prev.saturating_add(*n));
        }

        let fits = |k: usize| -> Result<(bool, u32), ContainerError> {
            let n_thumb = prefix_pages[k];
            let size = base_size.plus_page_refs(n_thumb);
            if size.plain > MAX_INDEX_BYTES {
                return Ok((false, 0));
            }
            let n_index = size.pages(&self.params)?;
            let ok = !self.would_exhaust_slack(n_thumb.saturating_add(n_index), n_index, 0);
            Ok((ok, n_index))
        };

        let mut take = chosen.len();
        let (all_fit, mut n_index) = fits(take)?;
        if !all_fit {
            let mut lo = 0usize;
            let mut hi = take;
            let mut best_n_index = 0u32;
            while lo < hi {
                let mid = lo + (hi - lo).div_ceil(2);
                let (ok, ni) = fits(mid)?;
                if ok {
                    lo = mid;
                    best_n_index = ni;
                } else {
                    hi = mid - 1;
                }
            }
            take = lo;
            n_index = best_n_index;
        }
        if take == 0 {
            return Ok(0);
        }
        let chosen = &chosen[..take];
        base_size
            .plus_page_refs(prefix_pages[take])
            .settle(&mut next, &self.params)?;

        let mut work_free = self.free.clone();
        for (pos, _, image, n) in chosen {
            let thumb_pages = self.take_pages(&mut work_free, *n)?;
            let entry = &mut next.entries[*pos];
            entry.thumb_size = image.len() as u32;
            if self.disk.is_packs() {
                entry.moves.thumb = entry.moves.thumb.saturating_add(1);
            }
            entry.thumb_pages =
                self.write_thumb_pages(entry.pages_id(), image, &thumb_pages, room)?;
        }
        self.commit_index(lock, next, work_free, n_index, Vec::new(), None)?;
        Ok(take)
    }

    #[cfg(test)]
    pub(crate) fn written_randoms(&self) -> &[[u8; FILE_RANDOM_LEN]] {
        &self.written_r
    }

    /// The data pages of one entry, in file order (the laws tests edit
    /// these pages on disk).
    #[cfg(test)]
    pub(crate) fn data_pages(&self, id: &EntryId) -> Vec<u32> {
        self.lookup(id)
            .map(|e| e.pages.iter().map(|p| p.index).collect())
            .unwrap_or_default()
    }

    /// The data pages of one entry in a pack vault: the file that each one is
    /// in, and its number there.
    #[cfg(test)]
    pub(crate) fn pack_pages_for_test(&self, id: &EntryId) -> Vec<(PathBuf, u32)> {
        let packs = self.disk.packs().unwrap();
        let pages = self.lookup(id).unwrap().pages.iter();
        pages
            .map(|p| (packs.pack_path(&p.instance), p.index))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn root_path_for_test(&self) -> PathBuf {
        let packs = self.disk.packs().unwrap();
        packs.root_path(&packs.root())
    }

    /// Writes the in-memory root into `slot` with the given generations
    /// (tests use this to build inconsistent same-generation pairs).
    #[cfg(test)]
    pub(crate) fn test_data_page_indexes(&self, id: &EntryId) -> Vec<u32> {
        self.lookup(id)
            .map(|e| e.pages.iter().map(|p| p.index).collect())
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(crate) fn test_overwrite_super_slot(
        &mut self,
        slot: u32,
        generation: u64,
        other_gen: u64,
    ) -> Result<(), ContainerError> {
        let pages = self.index_pages.clone();
        let free = self.free.clone();
        self.write_first_super_slot(slot, generation, other_gen, &pages, &free)
    }

    fn lookup(&self, id: &EntryId) -> Result<&IndexEntry, ContainerError> {
        self.index
            .by_id
            .get(id)
            .map(|&pos| &self.index.entries[pos])
            .ok_or(ContainerError::NotFound)
    }

    fn next_generation(&self) -> Result<u64, ContainerError> {
        self.generation
            .checked_add(1)
            .ok_or(ContainerError::InvalidInput(
                "this container has used every generation number",
            ))
    }

    /// Removes what a change wrote into a pack vault, if it failed before it
    /// was saved. The next change would do it too, but until then a sync app
    /// may upload it.
    fn discard_failed<T>(
        &mut self,
        result: Result<T, ContainerError>,
    ) -> Result<T, ContainerError> {
        if result.is_err() {
            self.discard_draft();
        }
        result
    }

    fn discard_draft(&mut self) {
        if let Disk::Packs(packs) = &mut self.disk {
            packs.discard_draft();
        }
    }

    /// Whether pages that were written for the change that is being made are
    /// gone. It can't be saved then.
    fn has_lost_draft(&self) -> bool {
        matches!(&self.disk, Disk::Packs(packs) if packs.has_lost_draft())
    }

    /// Every change starts here, before it writes anything.
    pub(crate) fn ensure_can_commit(&mut self) -> Result<(), ContainerError> {
        self.check_can_commit()?;
        self.discard_draft();
        if let Disk::Packs(_) = self.disk {
            return self.check_pack_header();
        }
        self.check_file_and_adopt()
    }

    /// [`ensure_can_commit`](Self::ensure_can_commit) for a change that only
    /// writes `vault.pxh`.
    pub(crate) fn ensure_can_write_header(&self) -> Result<(), ContainerError> {
        self.check_can_commit()?;
        // Another place may have no way to put a new file in the place of an
        // old one at once. A vault without `vault.pxh` is lost.
        self.disk.check_local()?;
        self.check_file()
    }

    fn check_can_commit(&self) -> Result<(), ContainerError> {
        if self.read_only {
            return Err(ContainerError::ViewOnly);
        }
        self.disk.check_writable()?;
        if self.health != SuperblockHealth::Clean {
            return Err(ContainerError::UncertainState);
        }
        if self.generation.checked_add(1).is_none() {
            return Err(ContainerError::InvalidInput(
                "this container has used every generation number",
            ));
        }
        match self.disk {
            Disk::File(_) => check_allocation(self),
            // Checked with each save.
            Disk::Packs(_) => Ok(()),
        }
    }

    /// True if allocating `n_alloc` pages now would leave too little free
    /// space to rewrite the index again afterwards (COW slack).
    /// `extra_free` is pages this transaction will free (old data, etc.).
    pub(crate) fn pinned_free_count(&self) -> u32 {
        self.pinned
            .iter()
            .copied()
            .filter(|&p| p < self.params.page_count && bit_get(&self.free, p))
            .count() as u32
    }

    pub(crate) fn would_exhaust_slack(
        &self,
        n_alloc: u32,
        new_index_pages: u32,
        extra_free: u32,
    ) -> bool {
        if let Disk::Packs(_) = self.disk {
            return self.check_pack_room(n_alloc, new_index_pages).is_err();
        }
        let free_now = count_free(&self.free, self.params.page_count);
        let allocable = free_now.saturating_sub(self.pinned_free_count());
        let _ = extra_free;
        if n_alloc > allocable {
            return true;
        }
        // After this commit the older slot is overwritten, so previously
        // pinned pages become allocatable, and this transaction's retired
        // pages (old index + extra_free) become the new pin set. That
        // cancels out: allocatable_after = free_now - n_alloc.
        let allocatable_after = free_now - n_alloc;
        new_index_pages > 0 && allocatable_after < new_index_pages
    }

    pub(crate) fn commit(
        &mut self,
        lock: &VaultLock,
        mut new_index: LogicalIndex,
        new_index_pages: Vec<PageRef>,
        new_free: Vec<u8>,
        retired: Vec<u32>,
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        check_lock(lock, &self.dir)?;
        let new_gen = self
            .generation
            .checked_add(1)
            .ok_or(ContainerError::InvalidInput(
                "this container has used every generation number",
            ))?;
        // Pages of unfinished streams are not part of this root: save them
        // as free, so a crash or lock before their commit just frees them.
        let saved_free = self.streams.saved_free_map(&new_free);
        encode_superblock(
            &self.params,
            new_gen,
            self.generation,
            &new_index_pages,
            &saved_free,
        )?;
        self.disk.file()?.sync_all()?;
        if crash == Some(CrashAt::BeforeSuperblock) {
            return Err(ContainerError::SimulatedCrash);
        }
        self.check_file()?;
        let slot = inactive_slot(self.slot_gen, self.generation);
        // Until this has worked, nothing in memory says the change was saved,
        // and whatever comes next is by another writer.
        let writer = std::mem::replace(&mut self.writer, stamps::Writer::new());
        if let Err(e) = self.publish_root(slot, new_gen, &new_index_pages, &saved_free, crash) {
            self.pin_unconfirmed_root(&new_index, &new_index_pages);
            return Err(e);
        }
        self.writer = writer.after_saving(&new_index.stamps);
        self.writeback = Writeback::default();
        self.generation = new_gen;
        self.slot_gen[slot as usize] = Some(new_gen);
        self.health = if self.slot_gen[0].is_some() && self.slot_gen[1].is_some() {
            SuperblockHealth::Clean
        } else {
            SuperblockHealth::Degraded
        };
        new_index.tags.mark_clean();
        if new_index.stamps_section.take().is_none() {
            // Saved without stamps: from here on it is what the next start
            // will read. That goes for the writer too. If this one went on, a
            // merge would take the versions it stamped, which other copies
            // still have, for replaced.
            self.writer = stamps::Writer::new();
            new_index.stamps =
                Stamps::baseline(&new_index_pages, &new_index.entries, &new_index.tags);
        }
        self.index = new_index;
        self.index_pages = new_index_pages;
        self.free = new_free;
        // The slot we just wrote over held the previous older root. Those
        // pages are no longer reachable from an authenticated superblock,
        // so they may be dummy-overwritten (best-effort hygiene, not
        // secure delete). Pages retired by *this* commit stay pinned
        // until a later commit overwrites the live older slot.
        let previously_pinned = std::mem::replace(&mut self.pinned, retired.into_iter().collect());
        for page in previously_pinned {
            if page < self.params.page_count && bit_get(&self.free, page) {
                // The commit itself is done. After a failure, more writes
                // could land in another program's version of the file.
                if self.write_dummy(page).is_err() {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Writes the superblock of a new root and makes sure it is on the disk,
    /// in the file at our path.
    fn publish_root(
        &mut self,
        slot: u32,
        new_gen: u64,
        index_pages: &[PageRef],
        free: &[u8],
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        self.write_super_slot(slot, new_gen, self.generation, index_pages, free)?;
        if crash == Some(CrashAt::SuperblockNotConfirmed) {
            return Err(ContainerError::SimulatedCrash);
        }
        self.disk.file()?.sync_all()?;
        self.confirm_commit()
    }

    /// Keeps the pages of a root whose superblock may be on the disk although
    /// its commit failed. The next start may open that root, so its pages must
    /// stay as they are until a later commit writes over the same slot.
    fn pin_unconfirmed_root(&mut self, index: &LogicalIndex, index_pages: &[PageRef]) {
        let pages = |entries: &[IndexEntry], index_pages: &[PageRef]| -> BTreeSet<u32> {
            entries
                .iter()
                .flat_map(|e| e.pages.iter().chain(&e.thumb_pages))
                .chain(index_pages)
                .map(|p| p.index)
                .collect()
        };
        let live = pages(&self.index.entries, &self.index_pages);
        let unconfirmed = pages(&index.entries, index_pages);
        self.pinned.extend(unconfirmed.difference(&live));
    }

    fn load_live_index(&mut self) -> Result<(), ContainerError> {
        if self.index_pages.is_empty() {
            return Ok(());
        }
        let pages = self.index_pages.clone();
        let blob = self.pages().index_blob(&pages)?;
        self.index = decode_index(&self.params, self.generation, &pages, &blob)?;
        Ok(())
    }

    /// Switch to the older authenticated slot when the chosen root's pages
    /// are unreadable. Returns whether a usable fallback was adopted.
    fn adopt_older_if_readable(
        &mut self,
        older_slot: u32,
        older: SuperParsed,
    ) -> Result<bool, ContainerError> {
        self.generation = older.generation;
        self.params.page_count = older.page_count;
        self.index_pages = older.index_pages.clone();
        self.free = older.free;
        self.health = SuperblockHealth::Degraded;
        let mut gens = [None, None];
        gens[older_slot as usize] = Some(older.generation);
        self.slot_gen = gens;
        self.pinned.clear();
        match self.load_live_index() {
            Ok(()) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    /// If both superblock slots authenticated, pin pages the older root
    /// still needs so a later allocation cannot recycle them. If that
    /// older root's pages no longer authenticate, leave the pin set empty
    /// rather than failing an otherwise readable newer generation.
    fn pin_surviving_older_root(
        &mut self,
        health: SuperblockHealth,
        older: Option<&SuperParsed>,
    ) -> Result<(), ContainerError> {
        self.pinned.clear();
        if health != SuperblockHealth::Clean {
            return Ok(());
        }
        let Some(older) = older else {
            return Ok(());
        };
        match self.reachable_pages(older) {
            Ok(pages) => {
                self.pinned = pages
                    .into_iter()
                    .filter(|&p| p < self.params.page_count && bit_get(&self.free, p))
                    .collect();
            }
            Err(_) => self.pinned.clear(),
        }
        Ok(())
    }

    fn reachable_pages(&self, root: &SuperParsed) -> Result<Vec<u32>, ContainerError> {
        let mut pages: Vec<u32> = root.index_pages.iter().map(|p| p.index).collect();
        if !root.index_pages.is_empty() {
            let blob = self.pages().index_blob(&root.index_pages)?;
            decode_index_page_indices(&self.params, root.generation, &blob, &mut pages)?;
        }
        Ok(pages)
    }

    fn key_ref_clone(&self) -> VaultKey {
        VaultKey::new(
            self.key.algorithm(),
            zeroize::Zeroizing::new(*self.key.master()),
        )
    }
}

fn placeholder_pages(n: u32) -> Vec<PageRef> {
    vec![PageRef::NONE; n as usize]
}

/// Not for another file than `vault.pxc`, such as the one that a rekey is making.
fn repair_of(dir: &Path, container_path: &Path, params: &ContainerParams) -> Option<Arc<Repair>> {
    (container_path == dir.join(CONTAINER_FILE))
        .then(|| Arc::new(Repair::new(dir, &params.vault_id, params.page_size)))
}

/// Puts superblocks from the repair file in the place of damaged ones, if they
/// make a pair again. Returns their envelopes.
fn repair_slots(
    repair: &Repair,
    file: &File,
    key: &VaultKey,
    params: &ContainerParams,
    slots: [&mut Result<SuperParsed, ContainerError>; 2],
) -> Vec<(u32, Vec<u8>)> {
    let mut found = Vec::new();
    for (slot, now) in (0..).zip(&slots) {
        if !matches!(
            **now,
            Err(ContainerError::Damaged(_) | ContainerError::Io(_))
        ) {
            continue;
        }
        if let Some(env) = repair.rebuild_slot(file, slot)
            && let Ok(parsed) = Container::open_slot_envelope(key, params, slot, &env)
        {
            found.push((slot, env, parsed));
        }
    }
    let good = |slot: u32| {
        let repaired = found.iter().find(|found| found.0 == slot);
        repaired.map_or(slots[slot as usize].as_ref().ok(), |found| Some(&found.2))
    };
    let is_pair = matches!((good(0), good(1)), (Some(a), Some(b))
        if validate_superblock_pair(a, b).is_ok());
    if !is_pair {
        return Vec::new();
    }
    let mut envelopes = Vec::new();
    for (slot, env, parsed) in found {
        repair.was_used_for(slot);
        *slots[slot as usize] = Ok(parsed);
        envelopes.push((slot, env));
    }
    envelopes
}

type PickedSuperblocks = (
    SuperParsed,
    Option<(u32, SuperParsed)>,
    SuperblockHealth,
    [Option<u64>; 2],
);

/// Validates that two authenticated superblock slots form a valid committed pair:
/// either the identical initial create state (generation 1, `other_gen` 1, empty
/// index), or two consecutive generations linked by `newer.other_gen == older.generation`.
fn validate_superblock_pair(a: &SuperParsed, b: &SuperParsed) -> Result<(), ContainerError> {
    if a.generation == b.generation {
        if a.generation == 0 {
            return Err(ContainerError::Damaged("superblock generation is zero"));
        }
        if !a.same_root(b) {
            return Err(ContainerError::Damaged(
                "the two superblock copies have the same generation but do not match",
            ));
        }
        // Clean equal is only the initial create state: both slots
        // written identically with generation 1, other_gen 1, and
        // an empty index. Any later same-generation pair is
        // inconsistent (we never rewrite both slots with one gen).
        if a.generation != 1 || a.other_gen != 1 || !a.index_pages.is_empty() {
            return Err(ContainerError::Damaged(
                "both superblock copies have the same generation after the initial create state",
            ));
        }
        Ok(())
    } else {
        let (newer, older) = if a.generation > b.generation {
            (a, b)
        } else {
            (b, a)
        };
        if newer.generation == 0 || older.generation == 0 {
            return Err(ContainerError::Damaged("superblock generation is zero"));
        }
        if newer.generation != older.generation.saturating_add(1)
            || newer.other_gen != older.generation
        {
            return Err(ContainerError::Damaged(
                "the two superblock copies disagree and are not consecutive generations",
            ));
        }
        Ok(())
    }
}

fn pick_superblock(
    slot0: Result<SuperParsed, ContainerError>,
    slot1: Result<SuperParsed, ContainerError>,
) -> Result<PickedSuperblocks, ContainerError> {
    // A slot that authenticated but has a newer layout was written by a
    // newer Pyxis: refuse rather than fall back to the older slot.
    for slot in [&slot0, &slot1] {
        if let Err(ContainerError::UnsupportedFormat(part)) = slot {
            return Err(ContainerError::UnsupportedFormat(part));
        }
    }
    match (slot0, slot1) {
        (Ok(a), Ok(b)) => {
            validate_superblock_pair(&a, &b)?;
            if a.generation == b.generation {
                let g = a.generation;
                Ok((a, None, SuperblockHealth::Clean, [Some(g), Some(g)]))
            } else {
                let gens = [Some(a.generation), Some(b.generation)];
                let (newer, older, older_slot) = if a.generation > b.generation {
                    (a, b, 1)
                } else {
                    (b, a, 0)
                };
                Ok((
                    newer,
                    Some((older_slot, older)),
                    SuperblockHealth::Clean,
                    gens,
                ))
            }
        }
        (Ok(a), Err(_)) => {
            if a.generation == 0 {
                return Err(ContainerError::Damaged("superblock generation is zero"));
            }
            let g = a.generation;
            Ok((a, None, SuperblockHealth::Degraded, [Some(g), None]))
        }
        (Err(_), Ok(b)) => {
            if b.generation == 0 {
                return Err(ContainerError::Damaged("superblock generation is zero"));
            }
            let g = b.generation;
            Ok((b, None, SuperblockHealth::Degraded, [None, Some(g)]))
        }
        (Err(_), Err(_)) => Err(ContainerError::Damaged(
            "neither superblock copy could be authenticated",
        )),
    }
}

fn check_allocation(c: &Container) -> Result<(), ContainerError> {
    let mut seen = std::collections::BTreeSet::new();
    let mut use_page = |p: u32| -> Result<(), ContainerError> {
        if p >= c.params.page_count {
            return Err(ContainerError::Damaged("a page number is out of range"));
        }
        if bit_get(&c.free, p) {
            return Err(ContainerError::Damaged("a used page is marked free"));
        }
        if !seen.insert(p) {
            return Err(ContainerError::Damaged("a page is referenced twice"));
        }
        Ok(())
    };
    for pref in &c.index_pages {
        use_page(pref.index)?;
    }
    let room = data_room(c.params.page_size) as u32;
    for e in &c.index.entries {
        let expect = pages_for_bytes(room, e.size)?;
        if e.pages.len() as u32 != expect {
            return Err(ContainerError::Damaged(
                "a file's page list does not match its stored length",
            ));
        }
        if e.kind == EntryKind::Folder && (e.size != 0 || !e.pages.is_empty()) {
            return Err(ContainerError::Damaged("a folder entry has file contents"));
        }
        for pref in &e.pages {
            use_page(pref.index)?;
        }
        let expect_thumb = pages_for_bytes(room, u64::from(e.thumb_size))?;
        if e.thumb_pages.len() as u32 != expect_thumb {
            return Err(ContainerError::Damaged(
                "a thumbnail's page list does not match its stored length",
            ));
        }
        for pref in &e.thumb_pages {
            use_page(pref.index)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn create_inner(
    dir: &Path,
    password: &[u8],
    keyfile_digest: Option<&[u8; 32]>,
    algorithm: vault::Algorithm,
    kdf: KdfParams,
    page_size: u32,
    page_count: u32,
    layout: Layout,
    check_kdf: bool,
    progress: &mut dyn FnMut(u32, u32),
    should_stop: &dyn Fn() -> bool,
) -> Result<(Header, VaultKey, VaultLock, Container), ContainerError> {
    create_unfinished(
        dir,
        password,
        keyfile_digest,
        algorithm,
        kdf,
        page_size,
        page_count,
        layout,
        check_kdf,
        progress,
        should_stop,
    )?
    .finish()
}

/// A new vault that has everything but `vault.pxh`, so nothing takes its
/// folder for a vault yet. Either [`finish`](Self::finish) or
/// [`abandon`](Self::abandon) it.
///
/// It is made where it is to be, and not in another folder that is renamed at
/// the end: a network mount such as rclone uploads files in the background,
/// and renaming a folder meanwhile fails or loses some of them.
struct UnfinishedVault {
    header: Header,
    lock: VaultLock,
    container: Container,
    created_dir: bool,
}

impl UnfinishedVault {
    /// Writes `vault.pxh`. If that fails, nothing is left of the vault.
    fn finish(mut self) -> Result<(Header, VaultKey, VaultLock, Container), ContainerError> {
        let dir = self.container.dir.clone();
        // All that `vault.pxh` stands for is there before it is.
        store::sync_dir(&dir);
        if dir.join(HEADER_FILE).exists() {
            self.abandon();
            return Err(ContainerError::AlreadyExists);
        }
        if let Err(e) = store::write_header_atomic(&dir, &self.header) {
            self.remove(true);
            return Err(e.into());
        }
        if self.created_dir
            && let Some(parent) = dir.parent()
        {
            store::sync_dir(parent);
        }
        self.container.set_unseen(false);
        let key = self.container.key_ref_clone();
        Ok((self.header, key, self.lock, self.container))
    }

    /// Removes what was written, and the folder if it was not there before.
    fn abandon(self) {
        self.remove(false);
    }

    fn remove(mut self, attempted_header: bool) {
        let dir = self.container.dir.clone();
        let created_file = matches!(self.container.disk, Disk::File(_));
        self.container.remove_new_packs();
        drop(self.container);
        drop(self.lock);
        cleanup_failed_create(&dir, self.created_dir, created_file, attempted_header);
    }
}

/// Creates an empty vault in `dir`, all but its `vault.pxh`.
#[allow(clippy::too_many_arguments)]
fn create_unfinished(
    dir: &Path,
    password: &[u8],
    keyfile_digest: Option<&[u8; 32]>,
    algorithm: vault::Algorithm,
    kdf: KdfParams,
    page_size: u32,
    page_count: u32,
    layout: Layout,
    check_kdf: bool,
    progress: &mut dyn FnMut(u32, u32),
    should_stop: &dyn Fn() -> bool,
) -> Result<UnfinishedVault, ContainerError> {
    let page_count = match layout {
        Layout::SingleFile => page_count,
        Layout::Packs { .. } => PACK_PAGE_COUNT,
    };
    validate_params(page_size, page_count)?;
    if layout != Layout::SingleFile && page_size > MAX_PACK_PAGE_SIZE {
        return Err(ContainerError::InvalidInput(
            "the page size of a vault for a synced folder must be at most 256 KiB",
        ));
    }
    if !new_password_ok(password) {
        return Err(VaultError::PasswordTooShort.into());
    }
    if check_kdf && !crate::kdf::acceptable_for_new(&kdf) {
        return Err(VaultError::WeakKdf.into());
    }
    if should_stop() {
        return Err(ContainerError::Cancelled);
    }

    let mut vault_id = [0u8; 16];
    OsRng.fill_bytes(&mut vault_id);
    let params = ContainerParams {
        vault_id,
        page_size,
        page_count,
        layout,
    };
    // Refuse a combination whose empty superblock would not fit (very small
    // pages and a huge free-map). Better here than after writing dummy pages.
    if layout == Layout::SingleFile {
        encode_superblock(&params, 1, 1, &[], &all_free(page_count))?;
    }

    if vault_path_exists(dir) {
        return Err(ContainerError::AlreadyExists);
    }
    if dir.exists() && dir_has_unrelated_contents(dir) {
        return Err(ContainerError::InvalidInput(
            "this folder is not empty; a container vault is only created in an empty folder and never overwrites existing files",
        ));
    }
    let created_dir = if !dir.exists() {
        // Owner-only on Unix: the folder will hold the key-wrapped header
        // and the encrypted container, and may be created in a
        // permissively-ACL'd location (USB stick, network share).
        store::create_private_dir(dir)?;
        true
    } else {
        false
    };
    let lock = match store::VaultLock::try_exclusive(dir) {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            if created_dir {
                let _ = fs::remove_file(dir.join(store::LOCK_FILE));
                let _ = fs::remove_dir(dir);
            }
            return Err(ContainerError::Busy);
        }
        Err(e) => {
            if created_dir {
                let _ = fs::remove_dir(dir);
            }
            return Err(e.into());
        }
    };
    if vault_path_exists(dir) {
        drop(lock);
        return Err(ContainerError::AlreadyExists);
    }
    if dir_has_unrelated_contents(dir) {
        drop(lock);
        cleanup_failed_create(dir, created_dir, false, false);
        return Err(ContainerError::InvalidInput(
            "this folder is not empty; a container vault is only created in an empty folder and never overwrites existing files",
        ));
    }
    if should_stop() {
        drop(lock);
        cleanup_failed_create(dir, created_dir, false, false);
        return Err(ContainerError::Cancelled);
    }

    let mut master = zeroize::Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *master);
    let header = match vault::wrap_container_header_with_keyfile(
        algorithm,
        &master,
        password,
        keyfile_digest,
        kdf,
        params.clone(),
    ) {
        Ok(h) => h,
        Err(e) => {
            drop(lock);
            cleanup_failed_create(dir, created_dir, false, false);
            return Err(e.into());
        }
    };
    if should_stop() {
        drop(lock);
        cleanup_failed_create(dir, created_dir, false, false);
        return Err(ContainerError::Cancelled);
    }
    let key = VaultKey::new(algorithm, master);

    let created = match layout {
        Layout::SingleFile => store::create_new_rw_file(&dir.join(CONTAINER_FILE)).map(Disk::File),
        Layout::Packs { .. } => Ok(Disk::Packs(Packs::for_new_vault(dir))),
    };
    let disk = match created {
        Ok(disk) => disk,
        Err(e) => {
            drop(lock);
            cleanup_failed_create(dir, created_dir, false, false);
            return Err(match e.kind() {
                ErrorKind::AlreadyExists => ContainerError::AlreadyExists,
                _ => e.into(),
            });
        }
    };
    let mut new = UnfinishedVault {
        header,
        lock,
        container: Container::on(dir, disk, key, params),
        created_dir,
    };
    let filled = new.container.fill_new(&new.lock, progress, should_stop);
    match filled {
        Ok(()) if !should_stop() => Ok(new),
        Ok(()) => {
            new.abandon();
            Err(ContainerError::Cancelled)
        }
        Err(e) => {
            new.abandon();
            Err(e)
        }
    }
}

/// Creates a new container written to an explicit staged file path
/// `container_path` inside `dir` under an already-held `VaultLock` for `dir`,
/// without writing `vault.pxh` yet.
///
/// Generates a fresh master key and fresh vault id, wraps `header` with
/// `password` (no keyfile 2FA and no recovery key slot), and fills
/// `container_path` with both superblock slots and dummy ciphertext pages.
/// Used by [`recover::salvage_into_empty_dir`] so both `vault.pxc` and
/// `vault.pxh` are staged inside `dir` and renamed into place only after all
/// entries have been copied and synced.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_staged_container(
    dir: &Path,
    container_path: &Path,
    lock: &VaultLock,
    password: &[u8],
    algorithm: vault::Algorithm,
    kdf: KdfParams,
    page_size: u32,
    page_count: u32,
    progress: &mut dyn FnMut(u32, u32),
    should_stop: &dyn Fn() -> bool,
) -> Result<(Header, Container), ContainerError> {
    check_lock(lock, dir)?;
    validate_params(page_size, page_count)?;
    if !new_password_ok(password) {
        return Err(VaultError::PasswordTooShort.into());
    }
    if should_stop() {
        return Err(ContainerError::Cancelled);
    }

    let mut vault_id = [0u8; 16];
    OsRng.fill_bytes(&mut vault_id);
    let params = ContainerParams {
        vault_id,
        page_size,
        page_count,
        layout: Layout::SingleFile,
    };
    encode_superblock(&params, 1, 1, &[], &all_free(page_count))?;

    let mut master = zeroize::Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *master);
    let header = vault::wrap_container_header_with_keyfile(
        algorithm,
        &master,
        password,
        None,
        kdf,
        params.clone(),
    )?;
    if should_stop() {
        return Err(ContainerError::Cancelled);
    }
    let key = VaultKey::new(algorithm, master);

    let file = match store::create_new_rw_file(container_path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            return Err(ContainerError::AlreadyExists);
        }
        Err(e) => return Err(e.into()),
    };

    let mut container = Container {
        path: container_path.to_path_buf(),
        repair: None,
        ..Container::on(dir, Disk::File(file), key, params)
    };

    container.fill_new(lock, progress, should_stop)?;
    Ok((header, container))
}

pub(crate) fn vault_path_exists(dir: &Path) -> bool {
    dir.join(HEADER_FILE).exists() || dir.join(CONTAINER_FILE).exists()
}

/// True if `dir` contains anything other than an advisory `.pyxis.lock`.
fn dir_has_unrelated_contents(dir: &Path) -> bool {
    let Ok(listing) = fs::read_dir(dir) else {
        return false;
    };
    listing
        .flatten()
        .any(|item| item.file_name() != store::LOCK_FILE)
}

fn cleanup_failed_create(
    dir: &Path,
    created_dir: bool,
    created_container: bool,
    attempted_header: bool,
) {
    // Remove only files this attempt created. A header or note that appeared
    // concurrently (or was already here) stays put.
    if created_container {
        let _ = fs::remove_file(dir.join(CONTAINER_FILE));
    }
    if attempted_header {
        let _ = fs::remove_file(dir.join(HEADER_FILE));
        let _ = fs::remove_file(dir.join(format!("{HEADER_FILE}.pxtmp")));
    }
    if created_dir {
        let _ = fs::remove_file(dir.join(store::LOCK_FILE));
        let _ = fs::remove_dir(dir);
    } else if !vault_path_exists(dir) {
        // We created the lock file (and maybe a torn container that we just
        // removed). Drop the leftover so an empty folder stays empty and
        // classify() does not report "other".
        let _ = fs::remove_file(dir.join(store::LOCK_FILE));
    }
}

impl Container {
    /// Makes the files of a container that is being created: an empty vault.
    fn fill_new(
        &mut self,
        lock: &VaultLock,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(), ContainerError> {
        if let Disk::File(_) = self.disk {
            return fill_new_container(self, progress, should_stop);
        }
        let nothing = LogicalIndex::to_save(
            &self.params,
            Vec::new(),
            crate::tags::Tags::new(),
            Stamps::default(),
        )?;
        self.save_packs(lock, nothing, None)?;
        progress(1, 1);
        Ok(())
    }

    /// Removes the files of a pack vault that could not be created.
    fn remove_new_packs(&mut self) {
        if let Disk::Packs(packs) = &mut self.disk {
            packs.remove_new_vault(&self.index.packs);
        }
    }

    /// Whether no other device can have seen this pack vault, because it is
    /// still being made. What a save replaces is then deleted at once.
    fn set_unseen(&mut self, unseen: bool) {
        if let Disk::Packs(packs) = &mut self.disk {
            packs.set_unseen(unseen);
        }
    }
}

fn fill_new_container(
    container: &mut Container,
    progress: &mut dyn FnMut(u32, u32),
    should_stop: &dyn Fn() -> bool,
) -> Result<(), ContainerError> {
    // Write the two superblock slots first so the file grows from offset 0
    // and is never sparse during construction, then fill every data page
    // with real dummy ciphertext (not zeros, not a different visible magic).
    if should_stop() {
        return Err(ContainerError::Cancelled);
    }
    let free = container.free.clone();
    container.write_first_super_slot(0, 1, 1, &[], &free)?;
    container.write_first_super_slot(1, 1, 1, &[], &free)?;
    let total = container.params.page_count;
    for page in 0..total {
        if should_stop() {
            return Err(ContainerError::Cancelled);
        }
        container.write_dummy(page)?;
        progress(page + 1, total);
    }
    if should_stop() {
        return Err(ContainerError::Cancelled);
    }
    container.disk.file()?.sync_all()?;
    store::sync_dir(&container.dir);
    Ok(())
}
