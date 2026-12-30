//! Merging another copy of a vault into this one.
//!
//! Two devices that change a synced vault at the same time leave two copies
//! of `vault.pxc`. The sync app keeps one and saves the other next to it.
//! [`Container::plan_merge`] compares such a copy with the open vault and says
//! what would happen, and [`Container::merge`] does it in one commit. The
//! other copy is only read, never changed or deleted. What stays is decided
//! in `merge/rule.rs`.
//!
//! The other copy can also be a vault folder of its own, with its own
//! password: this vault from before a rekey, or a recovered copy. If the two
//! never were the same vault, its files are only added.
//!
//! After a merge, this vault counts everything in the other copy as seen. So
//! a file that cannot be read there stops the merge before anything is saved.
//! If it were left out, the next merge would take it for deleted.

use super::packs::Packs;
use super::recover::{Inspector, Snapshot};
use super::stamps::{SeenWriter, WriterId};
use super::{
    Container, ContainerError, CrashAt, Disk, IndexEntry, IndexSize, LogicalIndex, NO_MOVES,
    PageSource, check_lock, data_room, is_trashed, pages_for_bytes, placeholder_pages,
};
use crate::quick::same_key;
use crate::store::{self, VaultLock};
use crate::vault::{EntryId, VaultKey};
use rule::{At, Merged, Side};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

mod pages;
mod rule;
#[cfg(test)]
mod tests;

pub use rule::MergeChoices;
pub(crate) use rule::{aside_id, is_aside};

/// Not [`ContainerError::Damaged`]: that is said of the open vault.
const UNREADABLE: ContainerError = ContainerError::InvalidInput(
    "the other copy is damaged or not completely synced yet; nothing was merged",
);

const OVER_BUDGET: ContainerError = ContainerError::InvalidInput(
    "large files have to be compared or written to merge what another device saved",
);

/// Files with at most this many bytes are compared or written to merge one
/// state without being asked.
const AUTO_MERGE_BUDGET: u64 = 64 * 1024 * 1024;

/// Another copy of a vault, opened for reading only.
pub struct OtherCopy(Snapshot);

impl OtherCopy {
    /// A copy of `vault.pxc` with the same key as the open `vault`, such as
    /// the one a sync app leaves in the folder after a conflict.
    pub fn open_file(vault: &Container, path: &Path) -> Result<OtherCopy, ContainerError> {
        Self::newest(Inspector::open_sibling(vault, path)?)?.ok_or(ContainerError::InvalidInput(
            "this file is not a copy of this vault, is not completely synced yet, or is from before the vault got a new encryption key",
        ))
    }

    /// The vault in the folder `dir` if it has the same key as the open
    /// `vault`. `None` if it needs a password of its own.
    pub fn open_folder(vault: &Container, dir: &Path) -> Result<Option<OtherCopy>, ContainerError> {
        let header = store::read_header(dir)?;
        if header.algorithm != vault.key.algorithm() || header.verify_mac(&vault.key).is_err() {
            return Ok(None);
        }
        Self::open_vault(dir, vault.key_ref_clone()).map(Some)
    }

    /// The vault in the folder `dir`. Takes no lock and repairs nothing.
    pub fn open_vault(dir: &Path, key: VaultKey) -> Result<OtherCopy, ContainerError> {
        Self::newest(Inspector::open_readonly(dir, key)?)?.ok_or(UNREADABLE)
    }

    /// One of the other current states of the pack vault `vault`, by its
    /// root ([`Container::other_states`] lists them).
    pub fn open_state(vault: &Container, file: &Path) -> Result<OtherCopy, ContainerError> {
        Inspector::open_state(vault, file).map(OtherCopy)
    }

    fn newest(inspector: Inspector) -> Result<Option<OtherCopy>, ContainerError> {
        match inspector.into_newest() {
            Ok(newest) => Ok(newest.map(OtherCopy)),
            Err(ContainerError::Damaged(_)) => Err(UNREADABLE),
            Err(e) => Err(e),
        }
    }

    #[cfg(test)]
    pub(crate) fn index(&self) -> &LogicalIndex {
        &self.0.index
    }

    fn pages(&self) -> PageSource<'_> {
        PageSource {
            disk: &self.0.disk,
            key: &self.0.key,
            params: &self.0.params,
            repair: None,
        }
    }
}

/// The files next to `vault.pxc` that may be other copies of it, by name.
/// Sync apps change the name, but keep the ending.
pub fn find_copies(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_file()
            && path.extension().is_some_and(|ext| ext == "pxc")
            && entry.file_name() != super::CONTAINER_FILE
        {
            found.push(path);
        }
    }
    found.sort();
    Ok(found)
}

/// One of the two versions of a file that was changed in both copies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeVersion {
    pub size: u64,
    /// Seconds since 1970, by the clock of the device that saved it.
    pub saved_at: Option<i64>,
    /// The name it gets if both versions are kept.
    pub name: String,
}

/// A file that was changed in both copies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeConflict {
    pub id: EntryId,
    pub ours: MergeVersion,
    pub theirs: MergeVersion,
}

/// A file that only one copy has, where it cannot be known whether the other
/// one deleted it or never had it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeUnsure {
    pub id: EntryId,
    pub name: String,
    pub size: u64,
    /// This vault has it, and the other copy does not.
    pub is_ours: bool,
}

/// What a merge does. All names are decrypted ones, for the screen only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeReport {
    /// The two are copies of one vault. If not, files are only added.
    pub same_vault: bool,
    /// The other copy could be read in full. If not, its last change may be
    /// missing: perhaps it is not completely synced yet.
    pub complete: bool,
    /// Files and folders that come from the other copy. Those of
    /// [`Self::unsure`] are only listed there.
    pub added: Vec<String>,
    /// Files that only the other copy has a newer content of.
    pub updated: Vec<String>,
    /// Files and folders that were deleted in the other copy.
    pub deleted: Vec<String>,
    /// Files and folders in this vault that get another name (old, new).
    pub renamed: Vec<(String, String)>,
    /// How many files and folders change in the trash only. One that goes
    /// there is in `deleted`, and one that comes out of it in `added`.
    pub in_trash: usize,
    /// How many files and folders in this vault get other tags.
    pub retagged: usize,
    /// Both versions are kept unless [`MergeChoices`] says otherwise.
    pub conflicts: Vec<MergeConflict>,
    /// Kept unless [`MergeChoices`] says otherwise.
    pub unsure: Vec<MergeUnsure>,
    /// Files of another vault that are here already.
    pub skipped: usize,
    /// Tags that do not fit in the vault and are left out.
    pub tags_left_out: usize,
    /// How much has to be written.
    pub bytes: u64,
}

impl MergeReport {
    /// If the merge changes nothing that can be seen in the vault.
    pub fn is_nothing_new(&self) -> bool {
        self.added.is_empty()
            && self.updated.is_empty()
            && self.deleted.is_empty()
            && self.renamed.is_empty()
            && self.in_trash == 0
            && self.retagged == 0
            && self.conflicts.is_empty()
            && self.unsure.iter().all(|file| file.is_ours)
    }

    fn new(
        ours: &LogicalIndex,
        theirs: &LogicalIndex,
        merged: &Merged,
        shared: Shared,
    ) -> MergeReport {
        let mut report = MergeReport {
            skipped: merged.skipped,
            tags_left_out: merged.tags_left_out,
            ..MergeReport::default()
        };
        let at: HashMap<EntryId, usize> = (merged.entries.iter().enumerate())
            .map(|(i, e)| (e.id, i))
            .collect();
        let version = |i: usize| MergeVersion {
            size: merged.entries[i].size,
            saved_at: Some(merged.stamps.entries[i].saved_at).filter(|&secs| secs != 0),
            name: merged.entries[i].name.clone(),
        };
        // Files that have a place of their own in the report.
        let mut listed: HashSet<EntryId> = merged.unsure.iter().copied().collect();
        for (id, aside) in &merged.conflicts {
            listed.extend([*id, *aside]);
            let (first, second) = (version(at[id]), version(at[aside]));
            let (ours, theirs) = match merged.from[at[id]].0 {
                Side::Ours => (first, second),
                Side::Theirs => (second, first),
            };
            report.conflicts.push(MergeConflict {
                id: *id,
                ours,
                theirs,
            });
        }
        for id in &merged.unsure {
            let entry = &merged.entries[at[id]];
            report.unsure.push(MergeUnsure {
                id: *id,
                name: entry.name.clone(),
                size: entry.size,
                is_ours: ours.by_id.contains_key(id),
            });
        }
        let entries = merged.entries.iter().zip(&merged.from);
        for (at, ((e, from), stamp)) in entries.zip(&merged.stamps.entries).enumerate() {
            if merged.is_written(at, ours, theirs, shared) {
                report.bytes = report.bytes.saturating_add(e.size);
            }
            // The same file may have been here under another id.
            let same = (merged.joined.get(&e.id)).filter(|_| !ours.by_id.contains_key(&e.id));
            let Some(&pos) = ours.by_id.get(same.unwrap_or(&e.id)) else {
                if is_trashed(&e.name) {
                    report.in_trash += 1;
                } else if !listed.contains(&e.id) {
                    report.added.push(e.name.clone());
                }
                continue;
            };
            let old = &ours.entries[pos];
            let is_updated = stamp.content != ours.stamps.entries[pos].content
                && *from != (Side::Ours, pos)
                && same.is_none()
                && !listed.contains(&e.id);
            match (is_trashed(&old.name), is_trashed(&e.name)) {
                (false, true) => report.deleted.push(old.name.clone()),
                (true, false) => report.added.push(e.name.clone()),
                (true, true) => {
                    report.in_trash += usize::from(is_updated || old.name != e.name);
                }
                (false, false) => {
                    if is_updated {
                        report.updated.push(e.name.clone());
                    }
                    if old.name != e.name {
                        report.renamed.push((old.name.clone(), e.name.clone()));
                    }
                }
            }
            report.retagged += usize::from(ours.tags.get(&old.id) != merged.tags.get(&e.id));
        }
        let elsewhere: HashSet<&EntryId> = merged.joined.values().collect();
        for e in &ours.entries {
            if at.contains_key(&e.id) || elsewhere.contains(&e.id) {
                continue;
            }
            if is_trashed(&e.name) {
                report.in_trash += 1;
            } else {
                report.deleted.push(e.name.clone());
            }
        }
        for list in [&mut report.added, &mut report.updated, &mut report.deleted] {
            list.sort();
        }
        report.renamed.sort();
        report
            .conflicts
            .sort_by(|a, b| a.ours.name.cmp(&b.ours.name));
        report.unsure.sort_by(|a, b| a.name.cmp(&b.name));
        report
    }
}

/// What the merged vault can take over without writing it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shared {
    /// `vault.pxc`: what is in it already, under the same id. Each page names
    /// its entry.
    SameEntry,
    /// The packs of this vault.
    OurPacks,
    /// Two states of a pack vault, which are in one folder: the packs of both.
    AllPacks,
}

impl Merged {
    /// If the content of an entry has to be written into this vault.
    fn is_written(
        &self,
        at: usize,
        ours: &LogicalIndex,
        theirs: &LogicalIndex,
        shared: Shared,
    ) -> bool {
        let (side, pos) = self.from[at];
        let index = match side {
            Side::Ours => ours,
            Side::Theirs => theirs,
        };
        if shared == Shared::SameEntry || side == Side::Theirs && shared == Shared::OurPacks {
            return side == Side::Theirs || index.entries[pos].id != self.entries[at].id;
        }
        // In a pack vault, a new content stamp always means new pages (see
        // docs/FORMAT.md §4.5).
        index.stamps.entries[pos].content != self.stamps.entries[at].content
    }
}

/// A merge that was worked out, but not saved.
pub struct MergePlan {
    report: MergeReport,
    merged: Merged,
    /// The states that were compared.
    ours: ([u8; 16], usize),
    theirs: [u8; 16],
}

impl MergePlan {
    pub fn report(&self) -> &MergeReport {
        &self.report
    }
}

/// What [`Container::merge_other_states`] did.
#[derive(Debug, Default)]
pub struct AutoMerge {
    /// The states that were merged, and what that did.
    pub merged: Vec<MergeReport>,
    /// Files that were changed on two devices: the two versions, which are
    /// ordinary files now.
    pub both_kept: Vec<(EntryId, EntryId)>,
    /// Why others were not. They are still among the
    /// [`other_states`](Container::other_states).
    pub left: Vec<ContainerError>,
}

/// Ours and theirs.
type Indexes<'a> = [Cow<'a, LogicalIndex>; 2];

fn entry_at<'a>([ours, theirs]: &'a Indexes<'_>, (side, pos): At) -> &'a IndexEntry {
    match side {
        Side::Ours => &ours.entries[pos],
        Side::Theirs => &theirs.entries[pos],
    }
}

impl Container {
    /// The `R` of the superblock that is open, or the id of the root. Every
    /// commit has another one. And how many states were taken in since: they
    /// change the index as well, without a commit.
    fn version(&self) -> ([u8; 16], usize) {
        match &self.disk {
            Disk::File(_) => {
                let slot = u32::from(self.slot_gen[0] != Some(self.generation));
                (self.mark.slot(slot), 0)
            }
            Disk::Packs(packs) => packs.version(),
        }
    }

    /// Works out what merging `other` into this vault would do. Contents are
    /// read only where two versions of a file may be the same.
    pub fn plan_merge(
        &self,
        other: &OtherCopy,
        should_stop: &dyn Fn() -> bool,
    ) -> Result<MergePlan, ContainerError> {
        self.plan_merge_within(other, u64::MAX, should_stop)
    }

    /// [`plan_merge`](Self::plan_merge), unless files with more than `budget`
    /// bytes would have to be compared or written.
    fn plan_merge_within(
        &self,
        other: &OtherCopy,
        budget: u64,
        should_stop: &dyn Fn() -> bool,
    ) -> Result<MergePlan, ContainerError> {
        self.check_can_commit()?;
        self.check_file()?;
        let indexes = self.indexes(other);
        let [ours, theirs] = &indexes;
        let reader = |at: At| {
            let pages = match at.0 {
                Side::Ours => self.pages(),
                Side::Theirs => other.pages(),
            };
            let entry = entry_at(&indexes, at);
            pages.reader(entry, entry.size)
        };
        let mut left = budget;
        let mut same_content = |x: At, y: At| {
            let size = entry_at(&indexes, x).size;
            left = left.checked_sub(size).ok_or(OVER_BUDGET)?;
            same_bytes((x.0, reader(x)), (y.0, reader(y)), size, should_stop)
        };
        // The vault id is no secret, so it says nothing about a vault with
        // another key.
        let same_vault = same_key(&self.key, &other.0.key)
            && self.params.vault_id == other.0.params.vault_id
            || shares_history(ours, theirs);
        let merged = if same_vault {
            rule::merge(ours, theirs, self.shared_with(other), &mut same_content)?
        } else {
            rule::add_all(ours, theirs, self.writer.next(), &mut same_content)?
        };
        let report = MergeReport {
            same_vault,
            complete: other.0.complete,
            ..MergeReport::new(ours, theirs, &merged, self.shared_with(other))
        };
        if report.bytes > left {
            return Err(OVER_BUDGET);
        }
        Ok(MergePlan {
            report,
            merged,
            ours: self.version(),
            theirs: other.0.commit,
        })
    }

    /// Ours and theirs, as they are merged.
    fn indexes<'a>(&'a self, other: &'a OtherCopy) -> Indexes<'a> {
        let (ours, theirs) = (&self.index, &other.0.index);
        match self.shared_with(other) {
            Shared::AllPacks => pages::agree(ours, theirs),
            _ => [Cow::Borrowed(ours), Cow::Borrowed(theirs)],
        }
    }

    fn shared_with(&self, other: &OtherCopy) -> Shared {
        match self.disk {
            Disk::File(_) => Shared::SameEntry,
            Disk::Packs(_) if other.0.in_same_folder => Shared::AllPacks,
            Disk::Packs(_) => Shared::OurPacks,
        }
    }

    /// Merges the other current states of a pack vault that can be merged
    /// without much work. No question is asked: every version is kept that
    /// anybody may want.
    pub fn merge_other_states(
        &mut self,
        lock: &VaultLock,
        should_stop: &dyn Fn() -> bool,
    ) -> AutoMerge {
        let mut done = AutoMerge::default();
        loop {
            let before = self.other_states().len();
            done.left.clear();
            for state in self.other_states() {
                // One that was merged may have seen this one.
                if !self.other_states().contains(&state) {
                    continue;
                }
                let merged = OtherCopy::open_state(self, &state.file).and_then(|other| {
                    let plan = self.plan_merge_within(&other, AUTO_MERGE_BUDGET, should_stop)?;
                    let choices = MergeChoices::default();
                    self.merge(lock, &other, &plan, &choices, &mut |_, _| {}, should_stop)?;
                    Ok(plan)
                });
                match merged {
                    Ok(plan) => {
                        done.both_kept.extend(plan.merged.conflicts);
                        done.merged.push(plan.report);
                    }
                    Err(e) => done.left.push(e),
                }
            }
            // One that was left may have needed a pack that was deleted
            // because of another one. With that one merged, it does not.
            if done.left.is_empty() || self.other_states().len() == before {
                return done;
            }
        }
    }

    /// Does what `plan` says, in one commit: after a crash the vault is as it
    /// was before, or fully merged. `progress` gets the bytes written so far
    /// and in all.
    ///
    /// The vault may have been saved after the plan was made, if the plan
    /// still says the same: a new thumbnail or more room changes nothing.
    pub fn merge(
        &mut self,
        lock: &VaultLock,
        other: &OtherCopy,
        plan: &MergePlan,
        choices: &MergeChoices,
        progress: &mut dyn FnMut(u64, u64),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(), ContainerError> {
        let merged = self.merge_inner(lock, other, plan, choices, progress, should_stop, None);
        self.discard_failed(merged)
    }

    /// Merges without asking anything, with a pretended crash.
    #[cfg(test)]
    pub(crate) fn merge_crashing(
        &mut self,
        lock: &VaultLock,
        other: &OtherCopy,
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        let plan = self.plan_merge(other, &|| false)?;
        let choices = MergeChoices::default();
        self.merge_inner(
            lock,
            other,
            &plan,
            &choices,
            &mut |_, _| {},
            &|| false,
            crash,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn merge_inner(
        &mut self,
        lock: &VaultLock,
        other: &OtherCopy,
        plan: &MergePlan,
        choices: &MergeChoices,
        progress: &mut dyn FnMut(u64, u64),
        should_stop: &dyn Fn() -> bool,
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        check_lock(lock, &self.dir)?;
        self.ensure_can_commit()?;
        if plan.theirs != other.0.commit {
            return Err(ContainerError::InvalidInput(
                "the plan is for another copy of the vault",
            ));
        }
        let newer;
        let plan = if plan.ours == self.version() {
            plan
        } else {
            newer = self.plan_merge(other, should_stop)?;
            if newer.report != plan.report || !newer.merged.asks_like(&plan.merged) {
                return Err(ContainerError::InvalidInput(
                    "the vault was changed after the two copies were compared; compare them again",
                ));
            }
            &newer
        };
        let mut merged = plan.merged.clone();
        let indexes = self.indexes(other);
        let [ours, theirs] = &indexes;
        merged.decide(choices, ours, theirs, self.writer.next())?;
        if merged.is_like(ours) && matches!(ours, Cow::Borrowed(_)) {
            return Ok(());
        }
        let shared = self.shared_with(other);
        if shared == Shared::AllPacks && merged.has_files_of(ours) {
            absorb(
                &mut self.index,
                merged,
                &other.0.index,
                self.disk.packs_mut()?,
            );
            return Ok(());
        }

        let room = data_room(self.params.page_size);
        let written: Vec<bool> = (0..merged.entries.len())
            .map(|at| merged.is_written(at, ours, theirs, shared))
            .collect();
        let mut writes = Vec::new();
        let mut kept_pages = HashSet::new();
        let (mut n_pages, mut bytes) = (0u32, 0u64);
        for (at, entry) in merged.entries.iter_mut().enumerate() {
            let from = merged.from[at];
            if !written[at] {
                kept_pages.extend(entry.all_pages());
                continue;
            }
            entry.pages_id = None;
            entry.moves = NO_MOVES;
            // A thumbnail can be made again, so an unreadable one is left out.
            let source = entry_at(&indexes, from);
            let pages = match from.0 {
                Side::Ours => self.pages(),
                Side::Theirs => other.pages(),
            };
            if should_stop() {
                return Err(ContainerError::Cancelled);
            }
            if pages.thumbnail(source).is_err() {
                entry.thumb_size = 0;
            }
            let n_data = pages_for_bytes(room as u32, entry.size)?;
            let n_thumb = pages_for_bytes(room as u32, u64::from(entry.thumb_size))?;
            entry.pages = placeholder_pages(n_data);
            entry.thumb_pages = placeholder_pages(n_thumb);
            n_pages = n_pages.saturating_add(n_data).saturating_add(n_thumb);
            bytes = bytes.saturating_add(entry.size);
            writes.push((at, source.clone(), n_data, n_thumb));
        }
        let mut next =
            LogicalIndex::to_save(&self.params, merged.entries, merged.tags, merged.stamps)?;
        // Not `reserve`: that saves without the stamps if the vault is full,
        // and the next merge would bring back what was deleted.
        if let Disk::Packs(packs) = &mut self.disk {
            packs.save_after(other.0.generation);
        }
        if shared == Shared::AllPacks {
            next.packs = other.0.index.packs.clone();
        }
        let size = IndexSize::of(&next)?;
        let n_index = size.pages(&self.params)?;
        self.ensure_capacity(lock, n_pages.saturating_add(n_index), n_index, 0)?;
        size.settle(&mut next, &self.params)?;

        // The pages of ours are read through a second handle: writing needs
        // all of `self`.
        let (disk, key, params) = (
            self.disk.reader()?,
            self.key_ref_clone(),
            self.params.clone(),
        );
        let repair = self.repair.clone();
        let mut work_free = self.free.clone();
        let mut done = 0u64;
        progress(0, bytes);
        for (at, source, n_data, n_thumb) in writes {
            let side = merged.from[at].0;
            let pages = match side {
                Side::Ours => PageSource {
                    disk: &disk,
                    key: &key,
                    params: &params,
                    repair: repair.as_deref(),
                },
                Side::Theirs => other.pages(),
            };
            let entry = &mut next.entries[at];
            let to = self.take_pages(&mut work_free, n_data)?;
            let mut reader = Watched {
                reader: pages.reader(&source, source.size),
                done,
                progress: &mut |done| progress(done, bytes),
                should_stop,
            };
            entry.pages = self
                .stream_entry_pages(&entry.id, source.size, &mut reader, &to, room)
                .map_err(|e| match e {
                    ContainerError::Io(e) => read_error(side, e),
                    e => e,
                })?;
            done = reader.done;
            if n_thumb > 0 {
                let thumb = pages.thumbnail(&source)?.unwrap_or_default();
                let to = self.take_pages(&mut work_free, n_thumb)?;
                entry.thumb_pages = self.write_thumb_pages(&entry.id, &thumb, &to, room)?;
            }
        }
        let freed = (self.index.entries.iter())
            .flat_map(IndexEntry::all_pages)
            .filter(|page| !kept_pages.contains(page))
            .collect();
        self.commit_index(lock, next, work_free, n_index, freed, crash)
    }
}

/// Lets `index`, a state of the vault in `packs`, stand for the state `other`
/// as well, if a merge would change no file in it. Whether it does now.
pub(super) fn take_in(index: &mut LogicalIndex, other: &LogicalIndex, packs: &mut Packs) -> bool {
    let indexes = pages::agree(index, other);
    let [ours, theirs] = &indexes;
    // If contents would have to be compared, or anything else is in the way,
    // it is a state to be merged like any other.
    let merged = rule::merge(ours, theirs, Shared::AllPacks, &mut |_, _| Err(OVER_BUDGET));
    let merged = merged.ok().filter(|merged| merged.has_files_of(ours));
    drop(indexes);
    let is_equal = merged.is_some();
    if let Some(merged) = merged {
        absorb(index, merged, other, packs);
    }
    is_equal
}

/// `index` has all of `other` in it. That is not saved: two devices that merge
/// the same two states would each get a new state out of it, and so on for
/// ever. The next change replaces both.
fn absorb(index: &mut LogicalIndex, merged: Merged, other: &LogicalIndex, packs: &mut Packs) {
    index.entries = merged.entries;
    index.stamps.writers = merged.stamps.writers;
    packs.absorb(index, other);
}

/// If the two were one vault once: they have seen changes of the same writer.
/// Nobody can read a writer's id without the key of a vault that has it.
fn shares_history(ours: &LogicalIndex, theirs: &LogicalIndex) -> bool {
    let known: HashSet<&WriterId> = ours.stamps.writers.iter().map(|w| &w.id).collect();
    (theirs.stamps.writers.iter()).any(|SeenWriter { id, .. }| known.contains(id))
}

/// What to say when a file in one of the copies could not be read.
fn read_error(side: Side, e: io::Error) -> ContainerError {
    match e.downcast::<ContainerError>() {
        Ok(ContainerError::Damaged(_)) if side == Side::Theirs => UNREADABLE,
        Ok(e) => e,
        Err(e) => e.into(),
    }
}

fn same_bytes(
    (x_side, mut x): (Side, impl Read),
    (y_side, mut y): (Side, impl Read),
    size: u64,
    should_stop: &dyn Fn() -> bool,
) -> Result<bool, ContainerError> {
    const CHUNK: usize = 256 * 1024;
    let mut left = size;
    let len = CHUNK.min(usize::try_from(size).unwrap_or(CHUNK));
    let (mut a, mut b) = (Zeroizing::new(vec![0; len]), Zeroizing::new(vec![0; len]));
    while left > 0 {
        if should_stop() {
            return Err(ContainerError::Cancelled);
        }
        let n = len.min(usize::try_from(left).unwrap_or(len));
        x.read_exact(&mut a[..n])
            .map_err(|e| read_error(x_side, e))?;
        y.read_exact(&mut b[..n])
            .map_err(|e| read_error(y_side, e))?;
        if a[..n] != b[..n] {
            return Ok(false);
        }
        left -= n as u64;
    }
    Ok(true)
}

/// Reads on while nobody wants to stop, and says how far it got.
struct Watched<'a, R> {
    reader: R,
    done: u64,
    progress: &'a mut dyn FnMut(u64),
    should_stop: &'a dyn Fn() -> bool,
}

impl<R: Read> Read for Watched<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if (self.should_stop)() {
            return Err(io::Error::other(ContainerError::Cancelled));
        }
        let n = self.reader.read(out)?;
        self.done += n as u64;
        if n > 0 {
            (self.progress)(self.done);
        }
        Ok(n)
    }
}
