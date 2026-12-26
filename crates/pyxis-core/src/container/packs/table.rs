//! The list of packs in the index of a pack vault, and how entries refer to
//! pages by it.

use super::{MAX_PACK_PAGES, PackId, is_pack_size};
use crate::container::stamps::EntryStamp;
use crate::container::{ContainerError, IndexEntry, IndexReader, PageRef};
use std::collections::{HashMap, HashSet};

/// A pack vault has at most this many pages (1 TiB with the usual page size, 4
/// TiB with the largest), and its entries as many page references.
pub(crate) const MAX_PAGES: usize = 1 << 24;

/// The id, page count, state and time of a pack in the index.
pub(super) const ROW_LEN: usize = 16 + 2 + 1 + 8;
/// The padded size and the number of packs.
pub(super) const TABLE_FIXED_LEN: usize = 4 + 4;
/// Pack number, first page and page count.
pub(crate) const EXTENT_LEN: usize = 4 + 2 + 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PackState {
    /// An entry or the index has pages in it.
    InUse,
    /// Only dummies, to hide how much of the vault is used.
    Padding,
    /// Nothing has pages in it any more, since this time (seconds since 1970).
    Retired { since: i64 },
}

/// How long a pack stays after nothing needs it any more, in seconds. A
/// device that has not got the newer states until then finds files missing,
/// but only until it has them. The states of all this time can be recovered.
pub(super) const KEPT_FOR: i64 = 30 * 24 * 60 * 60;

impl PackState {
    /// Whether nobody needs the pack any more.
    pub(super) fn is_expired(self, now: i64) -> bool {
        matches!(self, PackState::Retired { since } if since <= now.saturating_sub(KEPT_FOR))
    }

    /// Whether the list can do without the pack if its file is gone. That is
    /// later, so that a device that gets the file late still deletes it.
    pub(super) fn is_forgotten(self, now: i64) -> bool {
        matches!(self, PackState::Retired { since } if since <= now.saturating_sub(2 * KEPT_FOR))
    }

    /// The state of a pack after a merge of two states that list it, if
    /// nothing of the merged one is in it: it is retired since the later time.
    /// [`PackState::InUse`] stands for now. Padding is over as soon as one of
    /// them did not need it.
    pub(super) fn join(self, other: PackState) -> PackState {
        match (self, other) {
            (PackState::Retired { since }, PackState::Retired { since: other }) => {
                PackState::Retired {
                    since: since.max(other),
                }
            }
            (PackState::Padding, PackState::Padding) => PackState::Padding,
            (PackState::Padding, PackState::Retired { since })
            | (PackState::Retired { since }, PackState::Padding) => PackState::Retired { since },
            _ => PackState::InUse,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct PackInfo {
    pub(crate) id: PackId,
    pub(crate) pages: u32,
    pub(crate) state: PackState,
}

/// All packs of a state of the vault.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub(crate) struct PackTable {
    /// The packs together have at least this size, in units of 16 pages. 0 if
    /// the vault does not hide how much of it is used.
    pub(crate) padded: u32,
    pub(crate) list: Vec<PackInfo>,
}

impl PackTable {
    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.padded.to_le_bytes());
        out.extend_from_slice(&(self.list.len() as u32).to_le_bytes());
        for pack in &self.list {
            let (state, since) = match pack.state {
                PackState::InUse => (0, 0),
                PackState::Padding => (1, 0),
                PackState::Retired { since } => (2, since),
            };
            out.extend_from_slice(&pack.id);
            out.extend_from_slice(&(pack.pages as u16).to_le_bytes());
            out.push(state);
            out.extend_from_slice(&since.to_le_bytes());
        }
    }

    pub(in crate::container) fn decode(
        r: &mut IndexReader<'_>,
    ) -> Result<PackTable, ContainerError> {
        let padded = r.u32()?;
        let count = r.u32()? as usize;
        if count > r.left() / ROW_LEN {
            return Err(ContainerError::Damaged("index claims too many packs"));
        }
        let mut list = Vec::with_capacity(count);
        let mut ids = HashSet::with_capacity(count);
        let mut total = 0usize;
        for _ in 0..count {
            let id: PackId = r.take_array()?;
            let pages = u32::from(r.u16()?);
            let state = r.take(1)?[0];
            let since = i64::from_le_bytes(r.take_array()?);
            let state = match (state, since) {
                (0, 0) => PackState::InUse,
                (1, 0) => PackState::Padding,
                (2, since) => PackState::Retired { since },
                _ => return Err(ContainerError::Damaged("a pack has an unknown state")),
            };
            if !matches!(state, PackState::Retired { .. }) {
                total = total.saturating_add(pages as usize);
            }
            if !is_pack_size(pages) || total > MAX_PAGES {
                return Err(ContainerError::Damaged("a pack has an impossible size"));
            }
            if !ids.insert(id) {
                return Err(ContainerError::Damaged("index lists a pack twice"));
            }
            list.push(PackInfo { id, pages, state });
        }
        Ok(PackTable { padded, list })
    }

    /// Where each pack is in the list.
    pub(crate) fn numbers(&self) -> HashMap<PackId, u32> {
        (self.list.iter().zip(0..))
            .map(|(p, n)| (p.id, n))
            .collect()
    }
}

/// How many bytes the table takes, with room for the packs of one more save.
pub(crate) fn table_len(table: &PackTable) -> usize {
    TABLE_FIXED_LEN + (table.list.len() + 2) * ROW_LEN
}

/// How many bytes the runs of a page list take, at most. For pages that are
/// not written yet, `pages` has only their number.
pub(crate) fn list_len(pages: &[PageRef]) -> usize {
    match pages.first() {
        Some(page) if *page == PageRef::NONE => max_list_len(pages.len()),
        _ => extents(pages).count() * EXTENT_LEN,
    }
}

/// How many bytes the runs of `pages` pages take if they are written one
/// after the other.
pub(crate) fn max_list_len(pages: usize) -> usize {
    pages.min(pages.div_ceil(MAX_PACK_PAGES as usize) + 1) * EXTENT_LEN
}

/// Splits a page list where the next page is not the one behind the last.
pub(super) fn extents(pages: &[PageRef]) -> impl Iterator<Item = &[PageRef]> {
    pages.chunk_by(|a, b| a.instance == b.instance && a.index + 1 == b.index)
}

pub(crate) fn encode_extents(
    pages: &[PageRef],
    numbers: &HashMap<PackId, u32>,
    out: &mut Vec<u8>,
) -> Result<(), ContainerError> {
    out.extend_from_slice(&(extents(pages).count() as u32).to_le_bytes());
    for run in extents(pages) {
        let number = numbers
            .get(&run[0].instance)
            .ok_or(ContainerError::Damaged("a page is in an unknown pack"))?;
        out.extend_from_slice(&number.to_le_bytes());
        out.extend_from_slice(&(run[0].index as u16).to_le_bytes());
        out.extend_from_slice(&(run.len() as u16).to_le_bytes());
    }
    Ok(())
}

/// Reads a page list. `left` is how many more pages the index may list.
pub(crate) fn decode_extents(
    r: &mut IndexReader<'_>,
    table: &PackTable,
    left: &mut usize,
) -> Result<Vec<PageRef>, ContainerError> {
    let count = r.u32()? as usize;
    if count > r.left() / EXTENT_LEN {
        return Err(ContainerError::Damaged("index entry lists too many pages"));
    }
    let mut pages = Vec::new();
    for _ in 0..count {
        let pack = (table.list)
            .get(r.u32()? as usize)
            .ok_or(ContainerError::Damaged("a page is in an unknown pack"))?;
        let first = u32::from(r.u16()?);
        let n = u32::from(r.u16()?);
        if n == 0 || first + n > pack.pages {
            return Err(ContainerError::Damaged("page number is out of range"));
        }
        *left = left
            .checked_sub(n as usize)
            .ok_or(ContainerError::Damaged("index lists too many pages"))?;
        pages.extend((first..first + n).map(|index| PageRef {
            index,
            instance: pack.id,
        }));
    }
    Ok(pages)
}

/// The pages of one pack, a bit each.
pub(super) type PageSet = [u64; MAX_PACK_PAGES as usize / 64];

/// Adds a page. False if it was there already.
pub(super) fn insert(set: &mut PageSet, page: u32) -> bool {
    let (word, bit) = (page as usize / 64, 1u64 << (page % 64));
    let is_new = set[word] & bit == 0;
    set[word] |= bit;
    is_new
}

/// Refuses an index in which a page is used for two things. Two versions of
/// an entry with the same content stamp are the same content, so they may
/// share pages. Also refuses a pack whose state does not say if it is in use.
pub(crate) fn check_page_use(
    table: &PackTable,
    entries: &[IndexEntry],
    stamps: &[EntryStamp],
    index_pages: &[PageRef],
) -> Result<(), ContainerError> {
    const TWICE: ContainerError = ContainerError::Damaged("a page is referenced twice");
    let numbers = table.numbers();
    let mut used: Vec<PageSet> = vec![PageSet::default(); table.list.len()];
    // Marks a run of pages, and says which of them were marked already.
    let mut mark = |run: &[PageRef]| -> Result<Vec<(PackId, u32)>, ContainerError> {
        let number = numbers
            .get(&run[0].instance)
            .ok_or(ContainerError::Damaged("a page is in an unknown pack"))?;
        let number = *number as usize;
        if run[run.len() - 1].index >= table.list[number].pages {
            return Err(ContainerError::Damaged("page number is out of range"));
        }
        Ok((run.iter())
            .filter(|page| !insert(&mut used[number], page.index))
            .map(|page| (page.instance, page.index))
            .collect())
    };
    for run in extents(index_pages) {
        if !mark(run)?.is_empty() {
            return Err(TWICE);
        }
    }
    let mut shared: HashSet<(PackId, u32)> = HashSet::new();
    for e in entries {
        for run in extents(&e.pages).chain(extents(&e.thumb_pages)) {
            shared.extend(mark(run)?);
        }
    }
    if !shared.is_empty() {
        if (index_pages.iter()).any(|page| shared.contains(&(page.instance, page.index))) {
            return Err(TWICE);
        }
        let mut owners = HashMap::new();
        for (at, (e, stamp)) in entries.iter().zip(stamps).enumerate() {
            for page in e.pages.iter().chain(&e.thumb_pages) {
                let page = (page.instance, page.index);
                if !shared.contains(&page) {
                    continue;
                }
                let (content, last) = owners.entry(page).or_insert((stamp.content, usize::MAX));
                if *content != stamp.content || *last == at {
                    return Err(TWICE);
                }
                *last = at;
            }
        }
    }
    for (pack, pages) in table.list.iter().zip(&used) {
        if (pack.state == PackState::InUse) != pages.iter().any(|word| *word != 0) {
            return Err(ContainerError::Damaged("a pack has the wrong state"));
        }
    }
    Ok(())
}
