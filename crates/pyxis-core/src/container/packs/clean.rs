//! Deleting what a pack vault does not need any more.
//!
//! No merge ever needs a page that a state has given up (see
//! `merge/pages.rs`), however long a device was away. So what is given up can
//! be deleted as soon as all that replaces it is here. If it is not, the old
//! files may be all there is.
//!
//! By itself, Pyxis still waits for [`KEPT_FOR`]. A device that has not got the
//! newer states can so go on reading, and older states can be recovered.
//! [`Container::compact_packs`] does not wait.
//!
//! What cannot be read, or belongs to no state, is another matter. It may be
//! a part of a save that is still arriving, and that one may have replaced
//! what is here. It is only deleted if the user wants that, and never before
//! it has been here for [`KEPT_FOR`].

use super::save::{UNIT, Why, fit_padding, index_pack_sizes, live_packs};
use super::states::Root;
use super::table::KEPT_FOR;
use super::tidy::Live;
use super::{
    PACK_ENDING, PackId, PackState, PackTable, Packs, ROOT_ENDING, ROOTS_DIR, RootId, list_files,
};
use crate::container::grow::check_disk_space;
use crate::container::stamps::now;
use crate::container::{
    Container, ContainerError, CrashAt, Disk, LogicalIndex, PACKS_DIR, capacity_pages_at_least,
    check_lock,
};
use crate::store::{self, VaultLock};
use crate::vault::Layout;
use std::collections::HashSet;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// A pack is worth emptying in a compaction if at most this many percent of
/// it are in use.
const SPARSE: u32 = 75;
/// What [`Container::delete_expired`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Expired {
    pub packs: usize,
    pub roots: usize,
}

/// What a compaction of a pack vault would do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupPlan {
    /// The size of all files in the folder now, and about what it is then.
    pub current_bytes: u64,
    pub proposed_bytes: u64,
    /// About how much has to be written for it, and uploaded.
    pub written_bytes: u64,
    /// How many saves cannot be read although they have been here for a
    /// month, as far as this device can tell. They are deleted if the user
    /// says so. `proposed_bytes` is without that.
    pub unread: usize,
}

impl Container {
    /// The roots that were replaced long enough ago: a state that was saved
    /// then had seen them.
    fn expired_roots(&self, now: i64) -> Result<HashSet<RootId>, ContainerError> {
        let packs = self.disk.packs()?;
        let start = now.saturating_sub(KEPT_FOR);
        let mut old: Vec<&Root> = (packs.replaced.iter())
            .chain(&packs.absorbed)
            .chain([&packs.root])
            .filter(|root| root.saved_at <= start)
            .collect();
        old.sort_by_key(|root| std::cmp::Reverse(root.rank()));
        for newest in old {
            if packs.replaced.iter().all(|r| r.rank() >= newest.rank()) {
                break;
            }
            // One whose index is not here says nothing.
            let Ok(index) = newest.read_index(&self.disk, &self.key, &self.params) else {
                continue;
            };
            return Ok((packs.replaced.iter())
                .filter(|r| r.id != newest.id && r.is_replaced_by(&index.stamps.writers))
                .map(|root| root.id)
                .collect());
        }
        Ok(HashSet::new())
    }

    /// Deletes the packs of a pack vault that have not been needed for a
    /// month, and the roots that were replaced before that time. Does nothing
    /// while data is missing, or while other states are to be merged or cannot
    /// be read yet.
    pub fn delete_expired(&mut self, lock: &VaultLock) -> Result<Expired, ContainerError> {
        self.delete_expired_while(lock, &|| true)
    }

    /// The same as long as `goes_on` says so. The rest is for the next time.
    pub fn delete_expired_while(
        &mut self,
        lock: &VaultLock,
        goes_on: &dyn Fn() -> bool,
    ) -> Result<Expired, ContainerError> {
        check_lock(lock, &self.dir)?;
        let now = now();
        let Disk::Packs(packs) = &self.disk else {
            return Ok(Expired::default());
        };
        packs.check_local()?;
        if !packs.others.is_empty()
            || !packs.unread.is_empty()
            || !(packs.missing(self.params.page_size, &self.index)?).is_empty()
        {
            return Ok(Expired::default());
        }
        let roots = self.expired_roots(now)?;
        let packs = self.disk.packs_mut()?;
        let roots = packs.delete_roots(&roots, goes_on);
        // In case that a clock was wrong.
        let in_roots: HashSet<PackId> = (packs.replaced.iter())
            .chain(&packs.absorbed)
            .chain([&packs.root])
            .flat_map(|root| &root.index_pages)
            .map(|page| page.instance)
            .collect();
        let expired: Vec<PackId> = (self.index.packs.list.iter())
            .filter(|pack| pack.state.is_expired(now) && !in_roots.contains(&pack.id))
            .map(|pack| pack.id)
            .collect();
        let packs = packs.delete_packs(&expired, goes_on);
        Ok(Expired { packs, roots })
    }

    /// The packs that a compaction empties. One that is not here can only have
    /// thumbnails that do not matter much, and stays.
    fn sparse_to_empty(
        &self,
        index: &LogicalIndex,
    ) -> Result<Vec<(PackId, u32, Live)>, ContainerError> {
        let mut sparse = self.index.sparse_packs(index, SPARSE);
        if !sparse.is_empty() {
            let here = self.disk.packs()?.list_packs(self.params.page_size)?;
            let here: HashSet<(PackId, u32)> = here.into_iter().collect();
            sparse.retain(|(id, pages, _)| here.contains(&(*id, *pages)));
        }
        Ok(sparse)
    }

    /// What [`compact_packs`](Self::compact_packs) would do. `None` if there
    /// is nothing to gain.
    pub fn cleanup_plan(&self) -> Result<Option<CleanupPlan>, ContainerError> {
        let Disk::Packs(packs) = &self.disk else {
            return Ok(None);
        };
        packs.check_local()?;
        let sparse = self.sparse_to_empty(&self.index)?;
        let moved: u32 = sparse.iter().map(|(_, _, live)| live.pages).sum();
        let sparse: HashSet<PackId> = sparse.into_iter().map(|(id, _, _)| id).collect();
        let live = live_packs(&self.index);
        let list = &self.index.packs.list;
        let stay: u32 = (list.iter())
            .filter(|pack| live.contains(&pack.id) && !sparse.contains(&pack.id))
            .map(|pack| pack.pages)
            .sum();
        let new = moved + self.index_pages.len() as u32;
        let new: u32 = index_pack_sizes(0, new).iter().sum();
        let mut pages = stay + new;
        let mut written = new;
        if self.params.layout == (Layout::Packs { hide_used: true }) {
            let padding: Vec<_> = (list.iter())
                .filter(|pack| pack.state == PackState::Padding)
                .cloned()
                .collect();
            let used = pages / UNIT;
            let padded = capacity_pages_at_least(used)?;
            let fitted = fit_padding(&padding, padded, used, u32::MAX, true);
            let new_padding = fitted.new as u32 * fitted.pack_size;
            written += new_padding;
            pages += new_padding + fitted.kept.iter().map(|pack| pack.pages).sum::<u32>();
        }
        let bytes = |pages: u32| u64::from(pages) * u64::from(self.params.page_size);
        let mut current_bytes = 0;
        for (folder, ending) in [(PACKS_DIR, PACK_ENDING), (ROOTS_DIR, ROOT_ENDING)] {
            let files = list_files(&packs.dir.join(folder), ending)?;
            current_bytes += files.iter().map(|(_, len)| len).sum::<u64>();
        }
        let unlisted = packs.unlisted(&self.index.packs)?;
        let unlisted_bytes: u64 = unlisted.iter().map(|(_, len)| len).sum();
        let roots = 1 + packs.unread.len() as u64;
        let root_len = u64::from(super::ROOT_LEN);
        let plan = CleanupPlan {
            current_bytes,
            proposed_bytes: bytes(pages) + unlisted_bytes + roots * root_len,
            written_bytes: bytes(written) + root_len,
            unread: packs.count_old_unread(&unlisted),
        };
        let is_smaller = plan.proposed_bytes < plan.current_bytes;
        Ok((is_smaller || plan.unread > 0).then_some(plan))
    }

    /// Makes a pack vault as small as it can be, now: puts what is left in
    /// sparse packs into new ones, saves, and deletes everything the new state
    /// does not need. A device that has not got all states until then finds
    /// files missing until it has.
    ///
    /// Refuses while there is anything to merge or missing. Saves that cannot
    /// be read stay. With `drop_unread`, those are deleted that have been here
    /// for a month. If they still are to be completed, that may take files
    /// along that nobody has touched: the device that saved them may have put
    /// them into these packs. `progress` gets the bytes written so far and in
    /// all.
    pub fn compact_packs(
        &mut self,
        lock: &VaultLock,
        drop_unread: bool,
        progress: &mut dyn FnMut(u64, u64),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(), ContainerError> {
        let compacted = self.compact_packs_inner(lock, drop_unread, progress, should_stop, None);
        self.discard_failed(compacted)
    }

    #[cfg(test)]
    pub(crate) fn compact_packs_crashing(
        &mut self,
        lock: &VaultLock,
        crash: CrashAt,
    ) -> Result<(), ContainerError> {
        self.compact_packs_inner(lock, false, &mut |_, _| {}, &|| false, Some(crash))
    }

    fn compact_packs_inner(
        &mut self,
        lock: &VaultLock,
        drop_unread: bool,
        progress: &mut dyn FnMut(u64, u64),
        should_stop: &dyn Fn() -> bool,
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        check_lock(lock, &self.dir)?;
        self.disk.packs()?.check_local()?;
        self.ensure_can_commit()?;
        if self.has_open_streams() {
            return Err(ContainerError::InvalidInput(
                "a file is still being written into the vault; compact when it has finished",
            ));
        }
        self.look_for_states()?;
        let sync = self.sync_state()?.unwrap_or_default();
        if sync.others > 0 {
            return Err(ContainerError::InvalidInput(
                "another device has saved changes; merge them first",
            ));
        }
        if !sync.missing.is_empty() {
            return Err(ContainerError::InvalidInput(
                "some files are still being synced, or were lost",
            ));
        }
        let plan = self.cleanup_plan()?;
        check_disk_space(&self.dir, plan.map_or(0, |plan| plan.written_bytes))?;
        let mut next = self.index.moved(&self.params, self.index.entries.clone())?;
        let sparse = self.sparse_to_empty(&next)?;
        let n_pages: u32 = sparse.iter().map(|(_, _, live)| live.pages).sum();
        let n_index = self.index_pages.len() as u32;
        self.check_pack_room(n_pages + n_index, n_index)?;
        let page_size = u64::from(self.params.page_size);
        let total = u64::from(n_pages) * page_size;
        let sparse: Vec<Live> = sparse.into_iter().map(|(_, _, live)| live).collect();
        self.move_pages(&mut next, sparse, &mut |done| {
            if should_stop() {
                return Err(ContainerError::Cancelled);
            }
            progress(u64::from(done) * page_size, total);
            Ok(())
        })?;
        progress(total, total);
        self.save_draft(next, Why::Compaction, crash)?;
        let now = now();
        let packs = self.disk.packs_mut()?;
        packs.delete_roots(
            &packs.replaced.iter().map(|root| root.id).collect(),
            &|| true,
        );
        let retired: Vec<PackId> = (self.index.packs.list.iter())
            .filter(|pack| pack.state.is_expired(now))
            .map(|pack| pack.id)
            .collect();
        packs.delete_packs(&retired, &|| true);
        if drop_unread {
            packs.delete_old_unread(&self.index.packs)?;
        }
        Ok(())
    }
}

impl Packs {
    /// Deletes these of the roots that were replaced. How many are gone.
    fn delete_roots(&mut self, roots: &HashSet<RootId>, goes_on: &dyn Fn() -> bool) -> usize {
        let before = self.replaced.len();
        let mut replaced = std::mem::take(&mut self.replaced);
        replaced
            .retain(|root| !(roots.contains(&root.id) && goes_on() && self.delete_root(&root.id)));
        self.replaced = replaced;
        let gone = before - self.replaced.len();
        if gone > 0 {
            // Before the packs: a root without its packs would look like a
            // state that is still being synced.
            store::sync_dir(&self.dir.join(ROOTS_DIR));
        }
        gone
    }

    /// Deletes the files of these packs that are here. How many are gone.
    fn delete_packs(&self, packs: &[PackId], goes_on: &dyn Fn() -> bool) -> usize {
        (packs.iter())
            .take_while(|_| goes_on())
            .filter(|id| self.pack_path(id).exists() && self.delete_pack(id))
            .count()
    }

    /// The packs that are here, but not in `table`, and not written by us
    /// either, and their lengths. A save writes its root last. So they belong
    /// to one that has not arrived completely, or that was interrupted.
    fn unlisted(&self, table: &PackTable) -> io::Result<Vec<(PackId, u64)>> {
        let drafts = self.streams.values().chain([&self.draft]);
        let known: HashSet<PackId> = (table.list.iter().map(|pack| pack.id))
            .chain(drafts.flat_map(|draft| draft.written.iter().map(|(id, _)| *id)))
            .chain(self.surplus.iter().copied())
            .collect();
        let mut here = list_files(&self.dir.join(PACKS_DIR), PACK_ENDING)?;
        here.retain(|(id, _)| !known.contains(id));
        Ok(here)
    }

    /// How many saves cannot be read and have been here for a month. How many
    /// there are without a root is not known, or if these packs are those of a
    /// root that cannot be read.
    fn count_old_unread(&self, unlisted: &[(PackId, u64)]) -> usize {
        let roots = (self.unread.iter()).filter(|id| is_old(&self.root_path(id)));
        let roots = roots.count();
        if roots < self.unread.len() {
            return roots; // the packs may be of the others
        }
        let has_packs = (unlisted.iter()).any(|(id, _)| is_old(&self.pack_path(id)));
        roots.max(usize::from(has_packs))
    }

    /// Deletes the roots that cannot be read, and packs that no root lists, if
    /// they have been here for a month.
    fn delete_old_unread(&mut self, table: &PackTable) -> io::Result<()> {
        for id in std::mem::take(&mut self.unread) {
            if !is_old(&self.root_path(&id)) || !self.delete_root(&id) {
                self.unread.push(id);
            }
        }
        if !self.unread.is_empty() {
            return Ok(()); // the packs may be theirs
        }
        for (id, _) in self.unlisted(table)? {
            if is_old(&self.pack_path(&id)) {
                self.delete_pack(&id);
            }
        }
        Ok(())
    }
}

/// Whether the file has been here for [`KEPT_FOR`]. Not if that cannot be
/// known.
fn is_old(path: &Path) -> bool {
    let came = std::fs::symlink_metadata(path).ok().and_then(came_at);
    came.is_some_and(|came| came <= now().saturating_sub(KEPT_FOR))
}

/// When a file came here at the latest, in seconds since 1970. The time of the
/// last change alone does not say it: a sync app may set the one that the file
/// has on the device that wrote it.
fn came_at(meta: std::fs::Metadata) -> Option<i64> {
    let secs = |time: SystemTime| {
        let time = time.duration_since(UNIX_EPOCH).ok()?;
        i64::try_from(time.as_secs()).ok()
    };
    let modified = secs(meta.modified().ok()?)?;
    let made = meta.created().ok().and_then(secs);
    // Nobody can set this one.
    #[cfg(unix)]
    let made = made.max(Some(std::os::unix::fs::MetadataExt::ctime(&meta)));
    Some(modified.max(made?))
}
