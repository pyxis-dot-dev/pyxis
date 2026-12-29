//! Emptying packs that few pages are left in.
//!
//! A pack is only deleted when nothing in it is needed any more. Without
//! this, a vault with many small saves would keep one pack for each of them,
//! nearly all of it given up. So pages move to new packs, while other states
//! may still hold them where they were (see `merge/pages.rs`).

use super::save::Why;
use super::table::{PageSet, extents, insert};
use super::{PackId, PackState};
use crate::container::{
    Container, ContainerError, ENTRY_FIELD_MOVES_LEN, KIND_DATA, KIND_THUMB, LogicalIndex, PageRef,
};
use std::collections::{HashMap, HashSet};

/// A page of a pack, in a list of an entry.
#[derive(Clone, Copy)]
struct Use {
    entry: usize,
    is_thumb: bool,
    /// Where it is in that list.
    at: usize,
}

/// The pages of a pack that entries still have.
#[derive(Default)]
pub(super) struct Live {
    pub(super) pages: u32,
    uses: Vec<Use>,
}

impl Live {
    /// How many entries change if these pages move.
    fn entries(&self) -> usize {
        self.uses.chunk_by(|a, b| a.entry == b.entry).count()
    }
}

impl LogicalIndex {
    /// The packs from which at most `percent` of the pages are needed, but
    /// at least one is. `other` is a state that is merged into this one.
    pub(super) fn sparse_packs(
        &self,
        next: &LogicalIndex,
        percent: u32,
    ) -> Vec<(PackId, u32, Live)> {
        let known: HashMap<PackId, u32> = (self.packs.list.iter().chain(&next.packs.list))
            .filter(|pack| pack.state != PackState::Padding)
            .map(|pack| (pack.id, pack.pages))
            .collect();
        let lists = || {
            next.entries
                .iter()
                .enumerate()
                .flat_map(|(entry, e)| [(entry, false, &e.pages), (entry, true, &e.thumb_pages)])
        };
        let mut used: HashMap<PackId, (PageSet, u32)> = HashMap::new();
        for run in lists().flat_map(|(_, _, pages)| extents(pages)) {
            if known.contains_key(&run[0].instance) {
                let (set, count) = used.entry(run[0].instance).or_default();
                *count += (run.iter())
                    .map(|page| u32::from(insert(set, page.index)))
                    .sum::<u32>();
            }
        }
        let mut sparse: HashMap<PackId, Live> = (used.into_iter())
            .filter(|(id, (_, live))| live * 100 <= known[id] * percent)
            .map(|(id, (_, pages))| {
                let uses = Vec::new();
                (id, Live { pages, uses })
            })
            .collect();
        if !sparse.is_empty() {
            for (entry, is_thumb, pages) in lists() {
                for (at, page) in pages.iter().enumerate() {
                    if let Some(live) = sparse.get_mut(&page.instance) {
                        live.uses.push(Use {
                            entry,
                            is_thumb,
                            at,
                        });
                    }
                }
            }
        }
        (sparse.into_iter())
            .map(|(id, live)| (id, known[&id], live))
            .collect()
    }
}

impl Container {
    /// The last pack of a save is seldom full. Instead of dummies, it takes
    /// what is left in packs that are at least half given up. That costs
    /// nothing: the save writes as many bytes as without it.
    pub(super) fn tidy(
        &mut self,
        next: &mut LogicalIndex,
        generation: u64,
        why: Why,
    ) -> Result<(), ContainerError> {
        if why == Why::Compaction {
            return Ok(()); // which has moved more than this would
        }
        if self.disk.check_local().is_err() {
            // Each of these packs would have to be fetched first. A device
            // that has them all does this with its next save.
            return Ok(());
        }
        let mut sparse = self.index.sparse_packs(next, 50);
        if sparse.is_empty() {
            return Ok(());
        }
        let room = self.plan_save(next, generation, why)?.room;
        // The ones first that give back the most for each page that moves.
        sparse.sort_by_key(|(id, pages, live)| {
            (u64::from(live.pages) * 1_000_000 / u64::from(*pages), *id)
        });
        let (mut moved, mut entries) = (0, 0);
        let mut chosen = Vec::new();
        for (_, _, live) in sparse {
            let (pages, changed) = (moved + live.pages, entries + live.entries());
            if room.fits(pages, changed * ENTRY_FIELD_MOVES_LEN) && self.can_read(next, &live) {
                (moved, entries) = (pages, changed);
                chosen.push(live);
            }
        }
        self.move_pages(next, chosen, &mut |_| Ok(()))
    }

    /// Whether all these pages are here and undamaged. If not, they stay
    /// where they are.
    fn can_read(&self, index: &LogicalIndex, live: &Live) -> bool {
        (live.uses.iter()).all(|used| self.read_for_move(index, *used).is_ok())
    }

    fn read_for_move(
        &self,
        index: &LogicalIndex,
        used: Use,
    ) -> Result<(u8, u64, zeroize::Zeroizing<Vec<u8>>), ContainerError> {
        let entry = &index.entries[used.entry];
        let (kind, page) = if used.is_thumb {
            (KIND_THUMB, &entry.thumb_pages[used.at])
        } else {
            (KIND_DATA, &entry.pages[used.at])
        };
        let (id, offset, chunk) = self.read_data_page(page, kind)?;
        if id != *entry.pages_id() {
            return Err(ContainerError::Damaged("data page belongs to another file"));
        }
        Ok((kind, offset, chunk))
    }

    /// Writes all these pages again, into the packs of the change that is
    /// being made. `each` gets the number of pages that are done, and can stop
    /// it.
    pub(super) fn move_pages(
        &mut self,
        next: &mut LogicalIndex,
        packs: Vec<Live>,
        each: &mut dyn FnMut(u32) -> Result<(), ContainerError>,
    ) -> Result<(), ContainerError> {
        let mut uses: Vec<Use> = packs.into_iter().flat_map(|live| live.uses).collect();
        // One list after the other, so that each becomes one run of pages.
        uses.sort_unstable_by_key(|used| (used.entry, used.is_thumb, used.at));
        let mut moved: HashMap<([u8; 16], u32), PageRef> = HashMap::new();
        let mut counted = HashSet::new();
        for used in uses {
            each(moved.len() as u32)?;
            let entry = &next.entries[used.entry];
            let old = if used.is_thumb {
                &entry.thumb_pages[used.at]
            } else {
                &entry.pages[used.at]
            };
            let old = (old.instance, old.index);
            let new = match moved.get(&old) {
                Some(new) => new.clone(),
                None => {
                    let (kind, offset, chunk) = self.read_for_move(next, used)?;
                    let id = *entry.pages_id();
                    let new = self.write_data_page(kind, 0, &id, offset, &chunk)?;
                    moved.insert(old, new.clone());
                    new
                }
            };
            let entry = &mut next.entries[used.entry];
            let (list, count) = if used.is_thumb {
                (&mut entry.thumb_pages, &mut entry.moves.thumb)
            } else {
                (&mut entry.pages, &mut entry.moves.data)
            };
            list[used.at] = new;
            if counted.insert((used.entry, used.is_thumb)) {
                *count = count.saturating_add(1);
            }
        }
        Ok(())
    }
}
