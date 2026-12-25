//! Deleting what a pack vault does not need any more.
//!
//! By itself, that is only what has been out of use for [`KEPT_FOR`]. Every
//! state that was a current one in that time can still be opened completely.
//! No merge ever needs what is deleted (see `merge/pages.rs`), however long a
//! device was away. The time is for devices that have not got the newer
//! states yet.
//!
//! [`Container::compact_packs`] does not wait. It is for when the user knows
//! that all devices have everything.

use super::save::{UNIT, Why, fit_padding, index_pack_sizes, live_packs};
use super::states::Root;
use super::table::KEPT_FOR;
use super::tidy::Live;
use super::{
    PACK_ENDING, PackId, PackState, PackTable, Packs, ROOT_ENDING, ROOTS_DIR, RootId, list_files,
};
use crate::container::stamps::now;
use crate::container::{
    Container, ContainerError, CrashAt, Disk, PACKS_DIR, capacity_pages_at_least, check_lock,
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
/// A compaction leaves saves that cannot be read, and packs that no root
/// lists, if they are not older than this. They may be just arriving.
const NEW_FOR: i64 = 24 * 60 * 60;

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
    /// How many saves cannot be read, as far as this device can tell: they
    /// are damaged or not completely here. They are deleted if the user says
    /// so.
    pub unread: usize,
}

/// The roots to delete of those that were replaced. The newest state that
/// was saved long enough ago stays, as everything after it does: it was still
/// the current one when the time began.
fn expired_roots(current: &Root, replaced: &[Root], now: i64) -> Vec<RootId> {
    let start = now.saturating_sub(KEPT_FOR);
    let newest = (replaced.iter().chain([current]))
        .filter(|root| root.saved_at <= start)
        .map(Root::rank)
        .max();
    let Some(newest) = newest else {
        return Vec::new();
    };
    (replaced.iter())
        .filter(|root| root.rank() < newest)
        // If the clock was wrong and the time is still to come, the root would
        // stay for years.
        .filter(|root| root.saved_at <= start || root.saved_at > now)
        .map(|root| root.id)
        .collect()
}

impl Container {
    /// Deletes the packs of a pack vault that have not been needed for a
    /// month, and the roots before those of that time. Does nothing while
    /// other states are to be merged, or cannot be read yet.
    pub fn delete_expired(&mut self, lock: &VaultLock) -> Result<Expired, ContainerError> {
        check_lock(lock, &self.dir)?;
        let now = now();
        let Disk::Packs(packs) = &mut self.disk else {
            return Ok(Expired::default());
        };
        if !packs.others.is_empty() || !packs.absorbed.is_empty() || !packs.unread.is_empty() {
            return Ok(Expired::default());
        }
        let roots = expired_roots(&packs.root, &packs.replaced, now);
        let roots = packs.delete_roots(&roots.into_iter().collect());
        // In case that a clock was wrong.
        let in_roots: HashSet<PackId> = (packs.replaced.iter().chain([&packs.root]))
            .flat_map(|root| &root.index_pages)
            .map(|page| page.instance)
            .collect();
        let expired: Vec<PackId> = (self.index.packs.list.iter())
            .filter(|pack| pack.state.is_expired(now) && !in_roots.contains(&pack.id))
            .map(|pack| pack.id)
            .collect();
        let packs = packs.delete_packs(&expired);
        Ok(Expired { packs, roots })
    }

    /// What [`compact_packs`](Self::compact_packs) would do. `None` if there
    /// is nothing to gain.
    pub fn cleanup_plan(&self) -> Result<Option<CleanupPlan>, ContainerError> {
        let Disk::Packs(packs) = &self.disk else {
            return Ok(None);
        };
        let sparse = self.index.sparse_packs(&self.index, SPARSE);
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
        let plan = CleanupPlan {
            current_bytes,
            proposed_bytes: bytes(pages) + u64::from(super::states::ROOT_LEN),
            written_bytes: bytes(written) + u64::from(super::states::ROOT_LEN),
            unread: packs.count_unread(&self.index.packs)?,
        };
        let is_smaller = plan.proposed_bytes < plan.current_bytes;
        Ok((is_smaller || plan.unread > 0).then_some(plan))
    }

    /// Makes a pack vault as small as it can be, now: puts what is left in
    /// sparse packs into new ones, saves, and deletes everything the new state
    /// does not need. A device that has not got all states until then finds
    /// files missing until it has, and what a device has saved but not
    /// uploaded completely may be lost.
    ///
    /// Refuses while there is anything to merge or missing. Saves that cannot
    /// be read are only deleted with `drop_unread`. `progress` gets the bytes
    /// written so far and in all.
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
        self.disk.packs()?;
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
        if !drop_unread && self.disk.packs()?.count_unread(&self.index.packs)? > 0 {
            return Err(ContainerError::InvalidInput(
                "some saved changes cannot be read; they are still being synced, or damaged",
            ));
        }
        let mut next = self.index.moved(&self.params, self.index.entries.clone())?;
        let sparse = self.index.sparse_packs(&next, SPARSE);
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
        packs.delete_roots(&packs.replaced.iter().map(|root| root.id).collect());
        let retired: Vec<PackId> = (self.index.packs.list.iter())
            .filter(|pack| pack.state.is_expired(now))
            .map(|pack| pack.id)
            .collect();
        packs.delete_packs(&retired);
        if drop_unread {
            packs.delete_unread(&self.index.packs)?;
        }
        Ok(())
    }
}

impl Packs {
    /// Deletes these of the roots that were replaced. How many are gone.
    fn delete_roots(&mut self, roots: &HashSet<RootId>) -> usize {
        let before = self.replaced.len();
        let mut replaced = std::mem::take(&mut self.replaced);
        replaced.retain(|root| !(roots.contains(&root.id) && self.delete_root(&root.id)));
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
    fn delete_packs(&self, packs: &[PackId]) -> usize {
        (packs.iter())
            .filter(|id| self.pack_path(id).exists() && self.delete_pack(id))
            .count()
    }

    /// The packs that are here, but not in `table`, and not written by us
    /// either. A save writes its root last. So they belong to one that another
    /// device has not uploaded completely, or that was interrupted.
    fn unlisted(&self, table: &PackTable) -> io::Result<Vec<PackId>> {
        let drafts = self.streams.values().chain([&self.draft]);
        let known: HashSet<PackId> = (table.list.iter().map(|pack| pack.id))
            .chain(drafts.flat_map(|draft| draft.written.iter().map(|(id, _)| *id)))
            .chain(self.surplus.iter().copied())
            .collect();
        let mut here = list_files(&self.dir.join(PACKS_DIR), PACK_ENDING)?;
        here.retain(|(id, _)| !known.contains(id));
        Ok(here.into_iter().map(|(id, _)| id).collect())
    }

    /// How many saves cannot be read. How many there are without a root is
    /// not known, or if their packs are those of a root that cannot be read.
    fn count_unread(&self, table: &PackTable) -> io::Result<usize> {
        let has_unlisted = !self.unlisted(table)?.is_empty();
        Ok(self.unread.len().max(usize::from(has_unlisted)))
    }

    /// Deletes the roots that cannot be read, and packs that no root lists.
    /// Not those that have just arrived.
    fn delete_unread(&mut self, table: &PackTable) -> io::Result<()> {
        for id in std::mem::take(&mut self.unread) {
            if is_new(&self.root_path(&id)) || !self.delete_root(&id) {
                self.unread.push(id);
            }
        }
        if !self.unread.is_empty() {
            return Ok(()); // the packs may be theirs
        }
        for id in self.unlisted(table)? {
            if !is_new(&self.pack_path(&id)) {
                self.delete_pack(&id);
            }
        }
        Ok(())
    }
}

/// Whether the file came here less than a day ago, or it cannot be known.
fn is_new(path: &Path) -> bool {
    let secs = |time: SystemTime| time.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
    let came = std::fs::symlink_metadata(path).ok().and_then(|meta| {
        // A sync app may keep the time of the device that wrote it.
        let modified = secs(meta.modified().ok()?)?;
        let made = meta.created().ok().and_then(secs).unwrap_or(0);
        i64::try_from(modified.max(made)).ok()
    });
    !came.is_some_and(|came| came <= now() - NEW_FOR)
}
