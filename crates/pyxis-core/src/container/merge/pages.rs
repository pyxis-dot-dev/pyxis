//! Which pages of a version stay when two states of a pack vault are merged.
//!
//! The same version of a file can be on different pages in two states: a
//! device put it on others to empty a pack ([`Moves`]), added a thumbnail, or
//! took the version over from another folder, where a second device did the
//! same. All devices have to choose alike, whichever of them merges, and in
//! whichever order. They also must never go back to pages that some state
//! has given up, because the pack may be deleted.
//!
//! So the pages of a version have an order, and the greatest stay: first
//! those of the entry that the version was made in, before those written for
//! an entry that a merge set aside; then those that were moved more often;
//! then by the pages themselves. A state gives up pages only for greater ones,
//! or together with the version. That is why the greatest pages of two states
//! are never ones that either of them has given up.

use super::rule::{aside_id, is_aside};
use crate::container::stamps::Dot;
use crate::container::{EntryKind, IndexEntry, LogicalIndex, Moves, PageRef};
use crate::vault::EntryId;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

/// How often one version can have been set aside again (see `rule.rs`).
const MAX_ASIDE: usize = 4;

/// The content stamp, and the id that is in the pages. A batch of new files
/// has one stamp, so that alone does not name a file.
type Written = (Dot, EntryId);

fn written(index: &LogicalIndex, pos: usize) -> Written {
    (
        index.stamps.entries[pos].content,
        *index.entries[pos].pages_id(),
    )
}

/// Tells whether pages that were written for two entries are of one version.
pub(super) struct Versions {
    /// What was written for an entry that a merge set aside, and the first
    /// entry with that version, if its pages are known as well.
    first: HashMap<Written, Written>,
}

impl Versions {
    pub(super) fn of(ours: &LogicalIndex, theirs: &LogicalIndex) -> Versions {
        let all = || {
            [ours, theirs]
                .into_iter()
                .flat_map(|index| (0..index.entries.len()).map(|pos| written(index, pos)))
        };
        let aside: HashSet<Written> = all().filter(|(_, id)| is_aside(id)).collect();
        let stamps: HashSet<Dot> = aside.iter().map(|(content, _)| *content).collect();
        let mut first = HashMap::new();
        if !aside.is_empty() {
            for (content, from) in all().filter(|(content, _)| stamps.contains(content)) {
                let mut id = from;
                for _ in 0..MAX_ASIDE {
                    id = aside_id(&id, &content);
                    if aside.contains(&(content, id)) {
                        first.insert((content, id), (content, from));
                        break;
                    }
                }
            }
        }
        Versions { first }
    }

    /// The same for all pages of one version.
    pub(super) fn first(&self, mut written: Written) -> Written {
        // It ends: an id is a hash of the one before.
        while let Some(first) = self.first.get(&written) {
            written = *first;
        }
        written
    }

    /// The version of an entry, by the first pages of it that are known.
    pub(super) fn name(&self, index: &LogicalIndex, pos: usize) -> Written {
        self.first(written(index, pos))
    }
}

/// The greatest pages of one version that the two states have.
struct Best<'a> {
    data: &'a IndexEntry,
    thumb: &'a IndexEntry,
}

fn order(pages: &[PageRef]) -> impl Iterator<Item = ([u8; 16], u32)> {
    pages.iter().map(|page| (page.instance, page.index))
}

fn has_greater_data(a: &IndexEntry, b: &IndexEntry) -> bool {
    (a.moves.data.cmp(&b.moves.data))
        .then_with(|| order(&a.pages).cmp(order(&b.pages)))
        .is_gt()
}

fn has_greater_thumb(a: &IndexEntry, b: &IndexEntry) -> bool {
    (a.moves.thumb.cmp(&b.moves.thumb))
        .then_with(|| order(&a.thumb_pages).cmp(order(&b.thumb_pages)))
        .is_gt()
}

/// Two states of a pack vault, in which every version that both hold is on
/// the same pages.
pub(super) fn agree<'a>(
    ours: &'a LogicalIndex,
    theirs: &'a LogicalIndex,
) -> [Cow<'a, LogicalIndex>; 2] {
    let versions = Versions::of(ours, theirs);
    let mut best: HashMap<Written, Best<'_>> = HashMap::with_capacity(ours.entries.len());
    for index in [ours, theirs] {
        for (pos, e) in index.entries.iter().enumerate() {
            if e.kind != EntryKind::File {
                continue;
            }
            let known = best
                .entry(written(index, pos))
                .or_insert(Best { data: e, thumb: e });
            if has_greater_data(e, known.data) {
                known.data = e;
            }
            if has_greater_thumb(e, known.thumb) {
                known.thumb = e;
            }
        }
    }
    [ours, theirs].map(|index| {
        let mut changes = Vec::new();
        for (pos, e) in index.entries.iter().enumerate() {
            let Some(best) = best.get(&versions.name(index, pos)) else {
                continue;
            };
            let is_same = best.data.pages_id() == e.pages_id()
                && !has_greater_data(best.data, e)
                && !has_greater_thumb(best.thumb, e);
            if !is_same {
                changes.push((pos, best));
            }
        }
        if changes.is_empty() {
            return Cow::Borrowed(index);
        }
        let mut index = index.clone();
        for (pos, best) in changes {
            put_on_pages_of(&mut index.entries[pos], best.data, best.thumb);
        }
        Cow::Owned(index)
    })
}

/// Lets `entry` use the data of `data` and the thumbnail of `thumb`, which
/// are the same version.
fn put_on_pages_of(entry: &mut IndexEntry, data: &IndexEntry, thumb: &IndexEntry) {
    entry.pages_id = super::rule::pages_id_for(&entry.id, data);
    entry.pages.clone_from(&data.pages);
    entry.thumb_size = thumb.thumb_size;
    entry.thumb_pages.clone_from(&thumb.thumb_pages);
    entry.moves = Moves {
        data: data.moves.data,
        thumb: thumb.moves.thumb,
    };
}
