//! Saving a state of a pack vault: its packs, then its root.

use super::states::Root;
use super::table::{EXTENT_LEN, KEPT_FOR, MAX_PAGES, ROW_LEN, TABLE_FIXED_LEN, extents};
use super::{
    MAX_PACK_PAGE_SIZE, MAX_PACK_PAGES, MIN_PACK_PAGES, PACK_PAGE_SIZE, PackId, PackInfo,
    PackState, PackTable, Packs, pack_size_for,
};
use crate::container::grow::check_disk_space;
use crate::container::stamps::{Dot, now};
use crate::container::{
    Container, ContainerError, CrashAt, Disk, IndexSize, KIND_DATA, KIND_THUMB, LogicalIndex,
    MAX_INDEX_BYTES, NO_MOVES, PACK_INDEX_VERSION, PageLists, PageRef, capacity_pages_at_least,
    check_lock, encode_index_body, encode_index_head, fresh_id, index_room, pages_for_bytes,
    stamps,
};
use crate::store::{self, StoreError, VaultLock};
use crate::vault::Layout;
use std::collections::{HashMap, HashSet};
use std::io::{self, ErrorKind};
use zeroize::Zeroizing;

/// Sizes of the whole vault are counted in these many pages.
pub(super) const UNIT: u32 = MIN_PACK_PAGES;
/// The most that a reader accepts.
const MAX_UNITS: u32 = MAX_PAGES as u32 / UNIT;
/// No data and no padding is added to a vault with more than this. The rest
/// is for saving other changes, above all deleted files.
const MAX_UNITS_TO_FILL: u32 = MAX_UNITS - MAX_UNITS / 64;
/// No vault can have more pages with data.
pub(in crate::container) const MAX_PAGES_TO_FILL: u32 = MAX_UNITS_TO_FILL * UNIT;

pub(in crate::container) fn too_large(page_size: u32) -> ContainerError {
    ContainerError::InvalidInput(match page_size {
        PACK_PAGE_SIZE => {
            "this vault for a synced folder cannot get larger than 1 TiB, with all it hides and has replaced; a new one can be made for up to 4 TiB"
        }
        MAX_PACK_PAGE_SIZE => {
            "a vault for a synced folder cannot get larger than 4 TiB, with all it hides and has replaced"
        }
        _ => "a vault for a synced folder cannot get this large with its page size",
    })
}

/// What a save writes after the data.
pub(super) struct Plan {
    table: PackTable,
    /// The packs for the rest of the index if it does not fit in the one that
    /// is being filled, and before them that one, if there is none yet.
    index_packs: Vec<PackId>,
    /// Those of `table` that have to be written: (id, pages).
    new_padding: Vec<(PackId, u32)>,
    surplus: Vec<PackId>,
    index: Zeroizing<Vec<u8>>,
    pub(super) room: Room,
}

/// What still fits in the packs of a save without a new one or a larger one.
#[derive(Clone, Copy)]
pub(super) struct Room {
    /// Pages in the packs that the index goes to, without those that have
    /// data already.
    pages: u32,
    index_len: usize,
    /// Bytes of the index that a page takes.
    index_room: u32,
}

impl Room {
    /// Whether `pages` more pages fit, if the index gets longer by `len`
    /// bytes because of them.
    pub(super) fn fits(&self, pages: u32, len: usize) -> bool {
        // They may be in two packs instead of one.
        let index_len = self.index_len + len + EXTENT_LEN;
        pages_for_bytes(self.index_room, index_len as u64)
            .is_ok_and(|index| pages.saturating_add(index) <= self.pages)
    }
}

/// Why a state is saved.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Why {
    Change,
    /// To give back as much room as possible (see `clean.rs`). No device
    /// needs any older state.
    Compaction,
}

impl Container {
    /// Saves `next`, whose data pages are written, as a new state.
    pub(in crate::container) fn save_packs(
        &mut self,
        lock: &VaultLock,
        next: LogicalIndex,
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        check_lock(lock, &self.dir)?;
        self.save_draft(next, Why::Change, crash)
    }

    pub(super) fn save_draft(
        &mut self,
        next: LogicalIndex,
        why: Why,
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        let result = if self.disk.packs()?.has_lost_draft() {
            Err(io::Error::other("not everything that is to be saved could be written").into())
        } else {
            self.save_packs_inner(next, why, crash)
        };
        self.disk.packs_mut()?.discard_draft();
        result
    }

    fn save_packs_inner(
        &mut self,
        mut next: LogicalIndex,
        why: Why,
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        // Each save has a stamp of its own. Without a change of a file, the
        // index does not have it yet.
        let stamp = self.writer.next();
        next.stamps.saw(stamp);
        self.write_settled(&mut next, stamp)?;
        let section = next.stamps.encode(&next.entries, &next.tags);
        next.stamps_section = Some(section.ok_or(ContainerError::Damaged(
            "the change stamps do not fit the files",
        ))?);
        let floor = self.disk.packs()?.floor.max(self.generation);
        let generation = floor.checked_add(1).ok_or(ContainerError::InvalidInput(
            "this vault has used every generation number",
        ))?;

        self.disk.packs_mut()?.drop_unused(&next);
        self.tidy(&mut next, generation, why)?;
        let plan = self.plan_save(&next, generation, why)?;
        let index_pages = self.write_plan(&plan)?;
        super::check_page_use(
            &plan.table,
            &next.entries,
            &next.stamps.entries,
            &index_pages,
        )?;
        if crash == Some(CrashAt::BeforeSuperblock) {
            self.disk.packs_mut()?.keep_draft();
            return Err(ContainerError::SimulatedCrash);
        }
        // Writing all that may have taken a while.
        self.check_file()?;
        let root = Root {
            id: fresh_id(),
            generation,
            saved_at: now(),
            stamp,
            index_len: plan.index.len() as u32,
            index_pages,
        };
        // Until this has worked, nothing in memory says the change was saved,
        // and whatever comes next is by another writer.
        let writer = std::mem::replace(&mut self.writer, stamps::Writer::new());
        let packs = self.disk.packs_mut()?;
        let written = packs.write_root(&root, &self.key, &self.params);
        if crash == Some(CrashAt::SuperblockNotConfirmed) {
            packs.keep_draft();
            return Err(ContainerError::SimulatedCrash);
        }
        if let Err(e) = written {
            // An error does not always mean that the file is not there. If it
            // stays, it is a state that did not see what is saved next.
            if !packs.delete_root(&root.id) {
                packs.keep_draft();
                packs.save_after(generation);
            }
            return Err(e);
        }

        next.tags.mark_clean();
        next.stamps_section = None;
        packs.keep_draft();
        self.index_pages.clone_from(&root.index_pages);
        packs.saw(&next.stamps.writers);
        let replaced = std::mem::replace(&mut packs.root, root);
        if packs.is_unseen {
            packs.delete_root(&replaced.id);
        } else {
            packs.replaced.push(replaced);
        }
        packs.replaced.append(&mut packs.absorbed);
        packs.surplus.extend(plan.surplus);
        for id in std::mem::take(&mut packs.surplus) {
            if !packs.delete_pack(&id) {
                packs.surplus.push(id);
            }
        }
        next.packs = plan.table;
        self.generation = generation;
        self.writer = writer.after_saving(&next.stamps);
        self.index = next;
        Ok(())
    }

    /// Writes the data of files again that this save gives a new content stamp
    /// although they have the pages they had: one of two versions of a file
    /// was deleted, which is a decision for the other one
    /// ([`Stamps::settle_conflicts`](stamps::Stamps::settle_conflicts)).
    /// Another device may have dropped the old pages long ago, and nobody
    /// there can know that they are needed again.
    fn write_settled(&mut self, next: &mut LogicalIndex, stamp: Dot) -> Result<(), ContainerError> {
        for at in 0..next.entries.len() {
            let entry = &next.entries[at];
            let draft = &self.disk.packs()?.draft;
            let is_new = (entry.pages.first()).is_none_or(|page| draft.has(&page.instance));
            if next.stamps.entries[at].content != stamp || is_new {
                continue;
            }
            let entry = entry.clone();
            let mut new = entry.clone();
            new.pages_id = None;
            new.moves = NO_MOVES;
            // A thumbnail can be made again, so an unreadable one is left out.
            let mut thumb_pages = entry.thumb_pages.as_slice();
            if self.pages().thumbnail(&entry).is_err() {
                (new.thumb_size, thumb_pages) = (0, &[]);
            }
            let lists = [
                (KIND_DATA, entry.pages.as_slice(), &mut new.pages),
                (KIND_THUMB, thumb_pages, &mut new.thumb_pages),
            ];
            for (kind, from, to) in lists {
                to.clear();
                for page in from {
                    let (id, offset, chunk) = self.read_data_page(page, kind)?;
                    if id != *entry.pages_id() {
                        return Err(ContainerError::Damaged("data page belongs to another file"));
                    }
                    to.push(self.write_data_page(kind, 0, &entry.id, offset, &chunk)?);
                }
            }
            next.entries[at] = new;
        }
        Ok(())
    }

    /// Refuses a change before anything of it is written, if there is not
    /// enough space for `n_alloc` more pages, `n_index` of them for the index:
    /// [`ContainerError::NoDiskSpace`], or an error about the size of the
    /// vault. What the change has written already counts as written.
    pub(in crate::container) fn check_pack_room(
        &self,
        n_alloc: u32,
        n_index: u32,
    ) -> Result<(), ContainerError> {
        let packs = self.disk.packs()?;
        let now = now();
        let units = |which: &dyn Fn(PackState) -> bool| -> u64 {
            (self.index.packs.list.iter())
                .filter(|p| which(p.state))
                .map(|p| u64::from(p.pages / UNIT))
                .sum()
        };
        let padding = units(&|state| state == PackState::Padding);
        let drafts = packs.streams.values().chain([&packs.draft]);
        let written: u64 = (drafts.flat_map(|draft| &draft.written))
            .map(|(_, pages)| u64::from(pages / UNIT))
            .sum();
        let filled = packs.draft.filling.as_ref().map_or(0, |pack| pack.pages);
        let new = u64::from(filled) + u64::from(n_alloc);
        let last = match (new % u64::from(MAX_PACK_PAGES)) as u32 {
            0 => 0,
            pages => pack_size_for(pages),
        };
        let new = (new / u64::from(MAX_PACK_PAGES) * u64::from(MAX_PACK_PAGES) + u64::from(last))
            / u64::from(UNIT);
        let is_used = |state: PackState| state != PackState::Padding && !state.is_expired(now);
        let used = units(&is_used) + written + new;
        let limit = if n_alloc > n_index {
            MAX_UNITS_TO_FILL
        } else {
            MAX_UNITS
        };
        if used > u64::from(limit) {
            return Err(too_large(self.params.page_size));
        }
        let mut new_padding = 0;
        if self.params.layout == (Layout::Packs { hide_used: true }) {
            let padded = capacity_pages_at_least(used as u32)?;
            if padded > self.index.packs.padded {
                new_padding = u64::from(padded).saturating_sub(used + padding);
            }
        }
        if !packs.is_for_folder() {
            return Ok(());
        }
        let bytes = (new + new_padding) * u64::from(UNIT) * u64::from(self.params.page_size);
        check_disk_space(&self.dir, bytes)
    }

    /// Works out where the index goes and which packs the vault has then.
    ///
    /// The index lists all packs, also those it is in itself and the padding.
    /// So its length depends on how many packs there are, and the other way
    /// round. Both only go up here until they fit.
    ///
    /// It changes nothing, so it can also be asked just to see what fits.
    pub(super) fn plan_save(
        &self,
        next: &LogicalIndex,
        generation: u64,
        why: Why,
    ) -> Result<Plan, ContainerError> {
        let hide_used = self.params.layout == Layout::Packs { hide_used: true };
        let lists = (next.entries.iter()).flat_map(|e| [&e.pages, &e.thumb_pages]);
        if lists.map(Vec::len).sum::<usize>() > MAX_PAGES {
            return Err(too_large(self.params.page_size));
        }
        let packs = self.disk.packs()?;
        let (first_pack, filled) = match &packs.draft.filling {
            Some(pack) => (pack.id, pack.pages),
            None => (fresh_id(), 0),
        };
        let live = live_packs(next);
        let now = now();

        let mut table = PackTable::default();
        let mut known: HashMap<PackId, usize> = HashMap::new();
        for pack in self.index.packs.list.iter().chain(&next.packs.list) {
            if let Some(&at) = known.get(&pack.id) {
                let state = &mut table.list[at].state;
                *state = state.join(pack.state);
                continue;
            }
            known.insert(pack.id, table.list.len());
            table.list.push(pack.clone());
        }
        let is_padding = |pack: &mut PackInfo| pack.state == PackState::Padding;
        let padding: Vec<PackInfo> = table.list.extract_if(.., is_padding).collect();
        for pack in &mut table.list {
            pack.state = match pack.state {
                _ if live.contains(&pack.id) => PackState::InUse,
                _ if why == Why::Compaction => PackState::Retired { since: 0 },
                // Not later than now: if some clock was wrong, the pack would
                // stay for years.
                PackState::Retired { since } => PackState::Retired {
                    since: since.min(now),
                },
                _ => PackState::Retired { since: now },
            };
        }
        (table.list).retain(|pack| !(pack.state.is_forgotten(now) && packs.is_gone(&pack.id)));
        let mut surplus = Vec::new();
        if packs.is_unseen {
            table.list.retain(|pack| {
                let stays = pack.state == PackState::InUse;
                surplus.extend((!stays).then_some(pack.id));
                stays
            });
        }
        let new_packs = packs.draft.written.iter();
        table.list.extend(new_packs.map(|(id, pages)| PackInfo {
            id: *id,
            pages: *pages,
            state: PackState::InUse,
        }));
        let units =
            |packs: &mut dyn Iterator<Item = &PackInfo>| packs.map(|p| p.pages / UNIT).sum();
        // Nobody needs the others, so they may be deleted at any time.
        let used: u32 = units(&mut (table.list.iter()).filter(|p| !p.state.is_expired(now)));
        let old_padded = match why {
            Why::Change => self.index.packs.padded.max(next.packs.padded),
            Why::Compaction => 0,
        };

        let mut numbers = table.numbers();
        numbers.insert(first_pack, table.list.len() as u32);
        let head = encode_index_head(&self.params, PACK_INDEX_VERSION, generation);
        // All of it at once: a vector that grows leaves copies behind that are
        // not wiped.
        let mut body = Zeroizing::new(Vec::with_capacity(IndexSize::of(next)?.bytes()));
        encode_index_body(next, PageLists::Extents(&numbers), &mut body)?;
        let room = index_room(self.params.page_size) as u32;

        // Padding that is given up stays in the list for a while, or a merge
        // with a state that still has it would take it for some that has not
        // arrived yet.
        let n_dropped = |fitted: &Padding| match packs.is_unseen {
            true => 0,
            false => padding.len() - fitted.kept.len(),
        };
        let listed = table.list.len();
        let (mut index_pages, mut n_padding) = (0u32, 0usize);
        let (sizes, padded, fitted) = loop {
            let sizes = index_pack_sizes(filled, index_pages);
            let used = used + sizes.iter().map(|pages| pages / UNIT).sum::<u32>();
            if used > MAX_UNITS {
                return Err(too_large(self.params.page_size));
            }
            let padded = if hide_used {
                capacity_pages_at_least(used)?.max(old_padded)
            } else {
                0
            };
            let is_larger = padded > old_padded;
            let fitted = fit_padding(&padding, padded, used, MAX_UNITS_TO_FILL, is_larger);
            n_padding = n_padding.max(fitted.kept.len() + n_dropped(&fitted) + fitted.new);
            let rows = listed + sizes.len() + n_padding;
            let len = head.len() + TABLE_FIXED_LEN + rows * ROW_LEN + body.len();
            if len > MAX_INDEX_BYTES {
                return Err(super::super::DIRECTORY_TOO_LARGE);
            }
            let needed = pages_for_bytes(room, len as u64)?;
            if needed <= index_pages {
                break (sizes, padded, fitted);
            }
            index_pages = needed;
        };

        let mut index_packs = vec![first_pack];
        index_packs.extend(sizes[1..].iter().map(|_| fresh_id()));
        table
            .list
            .extend(index_packs.iter().zip(&sizes).map(|(id, pages)| PackInfo {
                id: *id,
                pages: *pages,
                state: PackState::InUse,
            }));
        // More than are needed if a longer index left less room to fill.
        let n_new = n_padding - fitted.kept.len() - n_dropped(&fitted);
        let new_padding: Vec<(PackId, u32)> =
            (0..n_new).map(|_| (fresh_id(), fitted.pack_size)).collect();
        let mut dropped = padding.clone();
        dropped.retain(|pack| !fitted.kept.contains(pack));
        surplus.extend(dropped.iter().map(|pack| pack.id));
        if !packs.is_unseen {
            // Nobody ever needed it, so its time is up already.
            let since = match why {
                Why::Change => now.saturating_sub(KEPT_FOR),
                Why::Compaction => 0,
            };
            table.list.extend(dropped.into_iter().map(|pack| PackInfo {
                state: PackState::Retired { since },
                ..pack
            }));
        }
        table.list.extend(fitted.kept);
        table
            .list
            .extend(new_padding.iter().map(|(id, pages)| PackInfo {
                id: *id,
                pages: *pages,
                state: PackState::Padding,
            }));
        table.padded = padded;
        let len = head.len() + TABLE_FIXED_LEN + table.list.len() * ROW_LEN + body.len();
        let mut index = Zeroizing::new(Vec::with_capacity(len));
        index.extend_from_slice(&head);
        table.encode(&mut index);
        index.extend_from_slice(&body);
        if pages_for_bytes(room, index.len() as u64)? != index_pages {
            return Err(ContainerError::Damaged("index size changed while writing"));
        }
        if filled > 0 {
            index_packs.remove(0);
        }
        let room = Room {
            pages: sizes.iter().sum::<u32>() - filled,
            index_len: index.len(),
            index_room: room,
        };
        Ok(Plan {
            room,
            table,
            index_packs,
            new_padding,
            surplus,
            index,
        })
    }

    /// Writes the index and the padding. Returns the pages of the index.
    fn write_plan(&mut self, plan: &Plan) -> Result<Vec<PageRef>, ContainerError> {
        let packs = self.disk.packs_mut()?;
        packs.next_ids.clear();
        packs.next_ids.extend(&plan.index_packs);
        let n_index = pages_for_bytes(
            index_room(self.params.page_size) as u32,
            plan.index.len() as u64,
        )?;
        // A page gets its number when it is written.
        let index_pages = self.write_index_pages(&vec![0; n_index as usize], &plan.index)?;
        let packs = self.disk.packs_mut()?;
        packs.finish_pack(&self.key, &self.params)?;
        for (id, pages) in &plan.new_padding {
            packs.write_padding(&self.key, &self.params, *id, *pages)?;
        }
        let planned: HashMap<_, _> = plan.table.list.iter().map(|p| (p.id, p.pages)).collect();
        if (packs.draft.written.iter()).any(|(id, pages)| planned.get(id) != Some(pages)) {
            return Err(ContainerError::Damaged("a pack got another size"));
        }
        Ok(index_pages)
    }

    /// Refuses with [`ContainerError::ChangedOnDisk`] if `vault.pxh` does not
    /// belong to our key any more: the vault got a new one on another device,
    /// and what we save could be read by nobody.
    pub(in crate::container) fn check_pack_header(&self) -> Result<(), ContainerError> {
        if self.disk.packs()?.is_unseen {
            return Ok(());
        }
        match store::read_header(&self.dir) {
            Ok(now) if *now.container() == self.params && now.verify_mac(&self.key).is_ok() => {
                Ok(())
            }
            Ok(_) | Err(StoreError::Vault(_)) => Err(ContainerError::ChangedOnDisk),
            Err(StoreError::Io(e)) if e.kind() == ErrorKind::NotFound && self.dir.is_dir() => {
                Err(ContainerError::ChangedOnDisk)
            }
            Err(e) => Err(e.into()),
        }
    }
}

/// The packs that entries have pages in.
pub(super) fn live_packs(index: &LogicalIndex) -> HashSet<PackId> {
    (index.entries.iter())
        .flat_map(|e| extents(&e.pages).chain(extents(&e.thumb_pages)))
        .map(|run| run[0].instance)
        .collect()
}

impl Packs {
    /// Deletes the packs that were written for this save, but that nothing in
    /// `next` is in: they have only pages of a file that could not be read to
    /// its end.
    fn drop_unused(&mut self, next: &LogicalIndex) {
        let live = live_packs(next);
        let written = std::mem::take(&mut self.draft.written);
        let (written, unused): (Vec<_>, _) =
            (written.into_iter()).partition(|(id, _)| live.contains(id));
        self.draft.written = written;
        for (id, _) in unused {
            if !self.delete_pack(&id) {
                self.surplus.push(id);
            }
        }
    }
}

/// The page counts of the packs that `index_pages` more pages go to, if the
/// first one has `filled` already.
pub(super) fn index_pack_sizes(filled: u32, index_pages: u32) -> Vec<u32> {
    let mut left = filled + index_pages;
    let mut sizes = Vec::new();
    while left > MAX_PACK_PAGES {
        sizes.push(MAX_PACK_PAGES);
        left -= MAX_PACK_PAGES;
    }
    sizes.push(pack_size_for(left));
    sizes
}

pub(super) struct Padding {
    pub(super) kept: Vec<PackInfo>,
    /// How many new packs are needed, and their page count.
    pub(super) new: usize,
    pub(super) pack_size: u32,
}

/// Which padding makes the vault `padded` units large. `used` is the size of
/// everything else, and `old` the padding there is. The vault gets no larger
/// than `limit` because of it. New padding is only made if `is_larger`: the
/// vault has a greater padded size than before. If it is smaller than that
/// because deleted files are gone, that does not cost another upload.
pub(super) fn fit_padding(
    old: &[PackInfo],
    padded: u32,
    used: u32,
    limit: u32,
    is_larger: bool,
) -> Padding {
    let mut kept = old.to_vec();
    kept.sort_by_key(|p| p.id);
    let mut total = used + kept.iter().map(|p| p.pages / UNIT).sum::<u32>();
    // The greatest id first, so that two devices delete the same ones.
    for at in (0..kept.len()).rev() {
        let units = kept[at].pages / UNIT;
        if total - units >= padded || total > limit {
            total -= units;
            kept.remove(at);
        }
    }
    // The largest pack that is at most 1/32 of the vault.
    let units = (padded / 32).clamp(1, MAX_PACK_PAGES / UNIT);
    let units = 1 << units.ilog2();
    let missing = if is_larger {
        padded.saturating_sub(total).div_ceil(units)
    } else {
        0
    };
    Padding {
        kept,
        new: missing.min(limit.saturating_sub(total) / units) as usize,
        pack_size: units * UNIT,
    }
}

impl Disk {
    /// The packs, for what only that layout does.
    pub(in crate::container) fn packs(&self) -> Result<&Packs, ContainerError> {
        match self {
            Disk::Packs(packs) => Ok(packs),
            Disk::File(_) => Err(ContainerError::InvalidInput("internal: not a pack vault")),
        }
    }

    pub(in crate::container) fn packs_mut(&mut self) -> Result<&mut Packs, ContainerError> {
        match self {
            Disk::Packs(packs) => Ok(packs),
            Disk::File(_) => Err(ContainerError::InvalidInput("internal: not a pack vault")),
        }
    }
}
