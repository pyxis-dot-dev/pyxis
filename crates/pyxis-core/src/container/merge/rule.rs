//! What a merge keeps. This part reads and writes no files.
//!
//! **The rule.** A version of a file stays if both copies hold it, or if one
//! holds it and the other has never seen it. A version that a copy has seen
//! and no longer holds was replaced or deleted there. Names and tags follow
//! the same rule.
//!
//! So if two devices changed the same file, both versions stay, and if one
//! deleted a file that the other changed, the changed one stays. The merge
//! never picks a winner. The newer version keeps the entry. The other one
//! becomes an ordinary entry next to it, with an id that follows from the
//! first entry and its stamp ([`aside_id`]). Whichever device merges, and in
//! whichever order, the same files come out, and an older Pyxis sees two
//! files like any others.
//!
//! A file in the trash is deleted in this sense as well. If another device
//! has changed it at the same time, it comes back out of the trash
//! ([`Merger::settle_name`]).
//!
//! What a merge adds is worked out from the two copies alone, never from who
//! merges or when. Two devices that merge at the same time so end up equal,
//! and do not have to merge again because of it.
//!
//! One thing cannot be known: a copy without stamps (an older Pyxis saved it)
//! does not say what it has seen. A file that is missing there may be deleted
//! or unknown. It stays, and is reported ([`Merged::unsure`]).

use super::Shared;
use super::pages::Versions;
use crate::container::stamps::{Dot, EntryStamp, SeenWriter, Stamps, WriterId};
use crate::container::{About, ContainerError, EntryKind, IndexEntry, LogicalIndex, is_trashed};
use crate::ops;
use crate::tags::{MAX_TAGS_PER_ENTRY, TagError, Tags, tag_key};
use crate::vault::{EntryId, MAX_NAME_LEN};
use sha2::{Digest, Sha256};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[cfg(test)]
#[path = "rule_tests.rs"]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Side {
    Ours,
    Theirs,
}

/// A file in one of the copies: its position in that copy's index.
pub(crate) type At = (Side, usize);

/// Tells whether two files of the same size have the same content.
pub(crate) type SameContent<'a> = &'a mut dyn FnMut(At, At) -> Result<bool, ContainerError>;

/// The index of the merged vault, and where the contents are now.
#[derive(Clone)]
pub(crate) struct Merged {
    /// `pages` and `thumb_pages` are those of the side the entry is from.
    pub(crate) entries: Vec<IndexEntry>,
    /// Where the content of each entry is.
    pub(crate) from: Vec<At>,
    pub(crate) tags: Tags,
    pub(crate) stamps: Stamps,
    /// Files changed in both copies: the entry, and the version set aside.
    pub(crate) conflicts: Vec<(EntryId, EntryId)>,
    /// Files that only one copy has, where it cannot be known whether the
    /// other one deleted them. They are kept.
    pub(crate) unsure: Vec<EntryId>,
    /// Files of ours that go on under another id: that one, and the one they
    /// had here.
    pub(crate) joined: HashMap<EntryId, EntryId>,
    /// Tags left out because an entry or the vault has too many.
    pub(crate) tags_left_out: usize,
    /// Files of another vault that were here already.
    pub(crate) skipped: usize,
}

/// What the user decided about the open questions in a merge.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeChoices {
    /// Conflicts of which only one version is kept: the one in this vault
    /// (`true`) or the one in the other copy.
    pub keep_only: BTreeMap<EntryId, bool>,
    /// Files to delete because they are missing in one copy
    /// ([`MergeReport::unsure`](super::MergeReport::unsure)).
    pub delete: BTreeSet<EntryId>,
}

/// First bytes of the id of a version that was set aside. A random id has
/// them too now and then, which only costs a comparison.
const ASIDE_MARK: [u8; 4] = *b"\0alt";

/// The id for the version `content` of the entry `id` if another version
/// keeps that id.
pub(crate) fn aside_id(id: &EntryId, content: &Dot) -> EntryId {
    let hash = Sha256::new()
        .chain_update(b"pyxis/v1/merge-entry")
        .chain_update(id)
        .chain_update(content.writer)
        .chain_update(content.count.to_le_bytes())
        .finalize();
    let mut aside = [0; 16];
    aside[..4].copy_from_slice(&ASIDE_MARK);
    aside[4..].copy_from_slice(&hash[..12]);
    aside
}

/// Whether `id` can be an [`aside_id`].
pub(crate) fn is_aside(id: &EntryId) -> bool {
    id.starts_with(&ASIDE_MARK)
}

/// The stamp for what a merge makes of `parts` in the entry `id`. A new one:
/// with one of the `parts`, a copy that deleted that part would delete all.
fn merged_dot(id: &EntryId, mut parts: Vec<Dot>) -> Dot {
    parts.sort_unstable();
    let mut hash = Sha256::new()
        .chain_update(b"pyxis/v1/merge-stamp")
        .chain_update(id);
    for dot in parts {
        hash.update(dot.writer);
        hash.update(dot.count.to_le_bytes());
    }
    let mut writer = [0; 16];
    writer.copy_from_slice(&hash.finalize()[..16]);
    Dot { writer, count: 1 }
}

/// One of the two copies.
struct Copy<'a> {
    side: Side,
    index: &'a LogicalIndex,
    writers: HashMap<WriterId, &'a SeenWriter>,
    /// The entries of this copy by the id they have where they were set
    /// aside. Empty if the other copy set nothing aside.
    aside: HashMap<EntryId, usize>,
}

/// An entry in one copy.
#[derive(Clone, Copy)]
struct Held<'a> {
    side: Side,
    pos: usize,
    entry: &'a IndexEntry,
    stamp: &'a EntryStamp,
    tags: &'a [String],
}

/// Tag key to spelling and stamp.
type TagStamps = BTreeMap<String, (Dot, String)>;

impl<'a> Copy<'a> {
    fn new(side: Side, index: &'a LogicalIndex, other: &LogicalIndex) -> Copy<'a> {
        let mut aside = HashMap::new();
        if other.entries.iter().any(|e| is_aside(&e.id)) {
            let stamps = index.entries.iter().zip(&index.stamps.entries);
            aside.extend(
                stamps
                    .enumerate()
                    .map(|(i, (e, s))| (aside_id(&e.id, &s.content), i)),
            );
        }
        Copy {
            side,
            index,
            writers: index.stamps.writers.iter().map(|w| (w.id, w)).collect(),
            aside,
        }
    }

    fn at(&self, pos: usize) -> Held<'a> {
        let entry = &self.index.entries[pos];
        Held {
            side: self.side,
            pos,
            entry,
            stamp: &self.index.stamps.entries[pos],
            tags: self.index.tags.get(&entry.id),
        }
    }

    fn get(&self, id: &EntryId) -> Option<Held<'a>> {
        self.index.by_id.get(id).map(|&pos| self.at(pos))
    }

    fn has_seen(&self, dot: &Dot) -> bool {
        self.writers
            .get(&dot.writer)
            .is_some_and(|w| dot.count <= w.last)
    }

    fn is_baseline(&self, dot: &Dot) -> bool {
        self.writers.get(&dot.writer).is_some_and(|w| w.baseline)
    }

    /// Whether this copy was saved without stamps after the other one last
    /// saw it. What it deleted until then cannot be known.
    fn forgot_what_it_saw(&self, other: &Copy<'_>) -> bool {
        let mut writers = self.index.stamps.writers.iter();
        writers.any(|w| w.baseline && !other.writers.contains_key(&w.id))
    }

    /// Whether this copy holds the version `content` of `id` set aside.
    fn has_aside(&self, id: &EntryId, content: &Dot) -> bool {
        self.get(&aside_id(id, content))
            .is_some_and(|held| held.stamp.content == *content)
    }

    /// The entry of this copy with the version that the other copy has set
    /// aside as `id`, unless that copy or this one changed it since.
    fn set_aside_as(&self, id: &EntryId) -> Option<Held<'a>> {
        self.aside.get(id).map(|&pos| self.at(pos))
    }
}

impl Held<'_> {
    /// Which of two versions keeps the entry: the greater one. Only a choice
    /// of who gets the plain name, so a wrong clock loses nothing.
    fn rank(&self) -> (i64, Dot) {
        (self.stamp.saved_at, self.stamp.content)
    }

    fn same_pages(&self, other: &Held<'_>) -> bool {
        // Two files never share a page, and a page that is written again
        // gets a new random instance.
        self.entry.kind == other.entry.kind
            && self.entry.size == other.entry.size
            && self.entry.pages == other.entry.pages
    }

    /// If the two are the same file, or folder record, by what they contain.
    fn same_content(
        &self,
        other: &Held<'_>,
        same_content: SameContent<'_>,
    ) -> Result<bool, ContainerError> {
        Ok(self.same_pages(other)
            || self.entry.kind == other.entry.kind
                && self.entry.size == other.entry.size
                && same_content((self.side, self.pos), (other.side, other.pos))?)
    }

    fn tag_stamps(&self) -> TagStamps {
        self.tags
            .iter()
            .zip(&self.stamp.tags)
            .map(|(tag, dot)| (tag_key(tag), (*dot, tag.clone())))
            .collect()
    }
}

/// An entry of the merged vault.
struct Kept<'a> {
    id: EntryId,
    held: Held<'a>,
    content: Dot,
    saved_at: i64,
    name: (Dot, String),
    tags: TagStamps,
    about: About,
}

impl<'a> Kept<'a> {
    fn as_it_is(held: Held<'a>) -> Kept<'a> {
        Kept {
            id: held.entry.id,
            held,
            content: held.stamp.content,
            saved_at: held.stamp.saved_at,
            name: (held.stamp.name, held.entry.name.clone()),
            tags: held.tag_stamps(),
            about: held.entry.about.clone(),
        }
    }
}

struct Merger<'a> {
    shared: Shared,
    ours: Copy<'a>,
    theirs: Copy<'a>,
    kept: Vec<Kept<'a>>,
    /// Stamps this merge makes.
    made: Vec<Dot>,
    conflicts: Vec<(EntryId, EntryId)>,
    unsure: Vec<EntryId>,
    joined: HashMap<EntryId, EntryId>,
}

/// Merges two copies of one vault.
pub(crate) fn merge(
    ours: &LogicalIndex,
    theirs: &LogicalIndex,
    shared: Shared,
    same_content: SameContent<'_>,
) -> Result<Merged, ContainerError> {
    let mut m = Merger {
        shared,
        ours: Copy::new(Side::Ours, ours, theirs),
        theirs: Copy::new(Side::Theirs, theirs, ours),
        kept: Vec::with_capacity(ours.entries.len()),
        made: Vec::new(),
        conflicts: Vec::new(),
        unsure: Vec::new(),
        joined: HashMap::new(),
    };
    // Both copies may have set a version aside, but not the same one. The
    // version that keeps the entry then is not kept aside as well.
    let mut settled = HashMap::new();
    let mut twice = HashMap::new();
    for pos in 0..ours.entries.len() {
        let x = m.ours.at(pos);
        let id = &x.entry.id;
        if let Some(y) = m.theirs.get(id)
            && x.stamp.content != y.stamp.content
            && m.theirs.has_aside(id, &x.stamp.content)
            && m.ours.has_aside(id, &y.stamp.content)
        {
            let stays = if x.rank() > y.rank() { x } else { y };
            settled.insert(*id, stays);
            twice.insert(aside_id(id, &stays.stamp.content), *id);
        }
    }
    let new_there = theirs
        .entries
        .iter()
        .map(|e| &e.id)
        .filter(|id| !ours.by_id.contains_key(*id));
    for id in ours.entries.iter().map(|e| &e.id).chain(new_there) {
        match twice.get(id) {
            None => m.entry(id, settled.get(id).copied(), &mut *same_content)?,
            Some(entry) if ours.by_id.contains_key(id) => {
                m.joined.insert(*entry, *id);
            }
            Some(_) => {}
        }
    }
    m.join_twins(same_content)?;
    m.finish()
}

/// Adds the files of another vault to this one. Without a common history
/// there is nothing to tell a deleted file from a new one, so nothing is ever
/// removed. `dot` is the stamp for the change.
pub(crate) fn add_all(
    ours: &LogicalIndex,
    theirs: &LogicalIndex,
    dot: Dot,
    same_content: SameContent<'_>,
) -> Result<Merged, ContainerError> {
    let (mine, other) = (
        Copy::new(Side::Ours, ours, theirs),
        Copy::new(Side::Theirs, theirs, ours),
    );
    let mut kept: Vec<_> = (0..ours.entries.len())
        .map(|pos| Kept::as_it_is(mine.at(pos)))
        .collect();
    let by_name: HashMap<&str, usize> = ours
        .entries
        .iter()
        .enumerate()
        .map(|(pos, e)| (e.name.as_str(), pos))
        .collect();
    let mut skipped = 0;
    let mut changed = false;
    let mut new_folders = HashSet::new();
    for pos in 0..theirs.entries.len() {
        let held = other.at(pos);
        // Not a random id: the same file added twice, here or on another
        // device, is then the same entry.
        let id = aside_id(&held.entry.id, &held.stamp.content);
        let mut known = ours.by_id.get(&id).copied();
        if known.is_none()
            && let Some(&at) = by_name.get(held.entry.name.as_str())
            && held.same_content(&mine.at(at), &mut *same_content)?
        {
            known = Some(at);
        }
        // Two records of one folder: no Pyxis writes that.
        if known.is_none()
            && held.entry.kind == EntryKind::Folder
            && !new_folders.insert(&held.entry.name)
        {
            continue;
        }
        let mut tags = held.tag_stamps();
        for (tag_dot, _) in tags.values_mut() {
            *tag_dot = dot;
        }
        if let Some(at) = known {
            skipped += usize::from(held.entry.kind == EntryKind::File);
            for (key, tag) in tags {
                kept[at].tags.entry(key).or_insert_with(|| {
                    changed = true;
                    tag
                });
            }
        } else {
            changed = true;
            kept.push(Kept {
                id,
                content: dot,
                name: (dot, held.entry.name.clone()),
                tags,
                ..Kept::as_it_is(held)
            });
        }
    }
    settle_names(&mut kept);
    let mut stamps = Stamps {
        writers: ours.stamps.writers.clone(),
        entries: Vec::new(),
    };
    if changed {
        stamps.saw(dot);
    }
    Ok(Merged {
        skipped,
        ..finish(kept, stamps.writers)?
    })
}

impl<'a> Merger<'a> {
    fn entry(
        &mut self,
        id: &EntryId,
        settled: Option<Held<'a>>,
        same_content: SameContent<'_>,
    ) -> Result<(), ContainerError> {
        let (x, y) = (self.ours.get(id), self.theirs.get(id));
        let mut twin = None;
        let (name, tags) = match (x, y) {
            (Some(x), Some(y)) => (self.settle_name(id, x, y), self.join_tags(x, y)),
            // A copy without the entry has no say about its name and tags,
            // unless it has the same version under the first id.
            (Some(one), None) | (None, Some(one)) => {
                if let Some(there) = self.other(one.side).set_aside_as(id)
                    && (one.stamp.content == there.stamp.content
                        || self.is_known_aside(&there, &one)
                            && one.same_content(&there, &mut *same_content)?)
                {
                    twin = Some(there);
                }
                let tags = match (one.side, twin) {
                    (Side::Ours, Some(there)) => self.join_tags(one, there),
                    (Side::Theirs, Some(here)) => self.join_tags(here, one),
                    (_, None) => one.tag_stamps(),
                };
                ((one.stamp.name, one.entry.name.clone()), tags)
            }
            (None, None) => return Ok(()),
        };
        let mut stay: Vec<Held<'a>> = match (x, y) {
            (Some(x), Some(y)) if x.stamp.content == y.stamp.content => vec![x],
            _ => match settled {
                Some(held) => vec![held],
                None => [x, y]
                    .into_iter()
                    .flatten()
                    .filter(|held| twin.is_some() || self.stays(id, held))
                    .collect(),
            },
        };
        stay.sort_by_key(|held| std::cmp::Reverse(held.rank()));
        let Some(&first) = stay.first() else {
            return Ok(());
        };
        let mut kept = Kept {
            id: *id,
            name,
            tags,
            ..Kept::as_it_is(first)
        };
        // An older Pyxis leaves out what it does not know, and a device may
        // have found out more about the same content.
        if let (Some(x), Some(y)) = (x, y)
            && x.stamp.content == y.stamp.content
        {
            kept.about = x.entry.about.join(&y.entry.about);
        }
        let mut set_aside = None;
        if let Some(&second) = stay.get(1) {
            if first.same_content(&second, same_content)? {
                (kept.content, kept.saved_at) = self.same_content_stamp(id, &first, &second);
                kept.about = kept.about.join(&second.entry.about);
                kept.held = self.cheaper(&kept.content, first, second);
            } else {
                let mut aside = aside_id(id, &second.stamp.content);
                // An older Pyxis may have dropped the stamp of this version
                // there. The two are not known to be the same then.
                while self.ours.get(&aside).is_some() || self.theirs.get(&aside).is_some() {
                    aside = aside_id(&aside, &second.stamp.content);
                }
                self.conflicts.push((*id, aside));
                set_aside = Some(Kept {
                    id: aside,
                    name: kept.name.clone(),
                    tags: kept.tags.clone(),
                    ..Kept::as_it_is(second)
                });
            }
        } else if let Some(twin) = twin {
            kept.about = kept.about.join(&twin.entry.about);
            if twin.stamp.content != first.stamp.content {
                (kept.content, kept.saved_at) = self.same_content_stamp(id, &first, &twin);
                kept.held = self.cheaper(&kept.content, first, twin);
            }
        } else if (x.is_none() || y.is_none())
            && first.entry.kind == EntryKind::File
            && self.is_unsure(&first)
        {
            self.unsure.push(*id);
        }
        // Nothing to copy if the same pages are here.
        if let Some(x) = x
            && x.same_pages(&kept.held)
        {
            kept.held = x;
        }
        self.kept.push(kept);
        self.kept.extend(set_aside);
        Ok(())
    }

    fn copy(&self, side: Side) -> &Copy<'a> {
        match side {
            Side::Ours => &self.ours,
            Side::Theirs => &self.theirs,
        }
    }

    fn other(&self, side: Side) -> &Copy<'a> {
        match side {
            Side::Ours => &self.theirs,
            Side::Theirs => &self.ours,
        }
    }

    /// Whether a version stays in the entry `id`, of which the other copy
    /// does not hold the same version.
    fn stays(&self, id: &EntryId, held: &Held<'_>) -> bool {
        let other = self.other(held.side);
        let content = &held.stamp.content;
        if let Some(aside) = other.get(&aside_id(id, content))
            && (aside.stamp.content == *content || self.is_known_aside(held, &aside))
        {
            return false;
        }
        !other.has_seen(content)
    }

    /// The other copy has set the version `held` aside, going by the id of
    /// `aside`. Whether that copy knows it although its stamps do not say so,
    /// because an older Pyxis dropped them. The version is in `aside` then, or
    /// was replaced there.
    fn is_known_aside(&self, held: &Held<'_>, aside: &Held<'_>) -> bool {
        !self.other(held.side).has_seen(&held.stamp.content)
            && !self.copy(held.side).has_seen(&aside.stamp.content)
    }

    /// Whether the copy without the entry may have deleted it all the same.
    fn is_unsure(&self, held: &Held<'_>) -> bool {
        let (own, other) = (self.copy(held.side), self.other(held.side));
        let content = &held.stamp.content;
        !other.has_seen(content) && (own.is_baseline(content) || other.forgot_what_it_saw(own))
    }

    /// The stamp for a content that each copy saved on its own, and its time.
    fn same_content_stamp(&mut self, id: &EntryId, x: &Held<'_>, y: &Held<'_>) -> (Dot, i64) {
        let is_baseline = |held: &Held<'_>| self.copy(held.side).is_baseline(&held.stamp.content);
        let (a, b) = (x.stamp.content, y.stamp.content);
        // A baseline stands for a stamp that was lost, not for a change.
        let x_stays = match (is_baseline(x), is_baseline(y)) {
            (true, false) => false,
            (false, true) => true,
            (true, true) => a > b,
            (false, false) => {
                let dot = merged_dot(id, vec![a, b]);
                self.made.push(dot);
                return (dot, x.stamp.saved_at.max(y.stamp.saved_at));
            }
        };
        let stays = if x_stays { x } else { y };
        (stays.stamp.content, stays.stamp.saved_at)
    }

    /// Which of two equal files the merged vault takes its content from. It
    /// gets the stamp `content`.
    fn cheaper<'b>(&self, content: &Dot, x: Held<'b>, y: Held<'b>) -> Held<'b> {
        // In a folder with both states, the pages that belong to the stamp
        // have to stay: other states may hold them as well.
        let is_here = |held: &Held<'_>| match self.shared {
            Shared::AllPacks => held.stamp.content == *content,
            Shared::SameEntry | Shared::OurPacks => held.side == Side::Ours,
        };
        if is_here(&y) && !is_here(&x) { y } else { x }
    }

    /// The later of two changes of the same thing, if one of them was made
    /// after the other. If not, one of the two that both copies agree on.
    fn ours_is_later(&self, ours: &Dot, theirs: &Dot) -> bool {
        match (self.theirs.has_seen(ours), self.ours.has_seen(theirs)) {
            (true, false) => false,
            (false, true) => true,
            _ => {
                let rank = |copy: &Copy<'_>, dot: &Dot| (!copy.is_baseline(dot), *dot);
                rank(&self.ours, ours) > rank(&self.theirs, theirs)
            }
        }
    }

    /// The name of an entry that both copies have. If one device has put the
    /// file in the trash without knowing what another one saved in it, the
    /// file comes back: that version was never deleted by anybody.
    fn settle_name(&mut self, id: &EntryId, x: Held<'_>, y: Held<'_>) -> (Dot, String) {
        let (dot, name) = self.join_names(x, y);
        let stays = match (is_trashed(&x.entry.name), is_trashed(&y.entry.name)) {
            (true, false) => y,
            (false, true) => x,
            _ => return (dot, name),
        };
        let trash = self.other(stays.side);
        if !is_trashed(&name)
            || x.stamp.content == y.stamp.content
            || trash.has_seen(&stays.stamp.content)
        {
            return (dot, name);
        }
        // A new stamp, so that a device that has only seen the trash follows.
        let dot = merged_dot(id, vec![x.stamp.name, y.stamp.name]);
        self.made.push(dot);
        (dot, stays.entry.name.clone())
    }

    fn join_names(&self, x: Held<'_>, y: Held<'_>) -> (Dot, String) {
        let (a, b) = (x.stamp.name, y.stamp.name);
        // The same stamp with two names: a clash made one of them different.
        let ours = if a == b {
            let plain = |held: Held<'_>| (held.entry.name.len(), held.entry.name.clone());
            plain(x) <= plain(y)
        } else {
            self.ours_is_later(&a, &b)
        };
        let held = if ours { x } else { y };
        (held.stamp.name, held.entry.name.clone())
    }

    fn join_tags(&self, x: Held<'_>, y: Held<'_>) -> TagStamps {
        let mut theirs = y.tag_stamps();
        let mut out = TagStamps::new();
        for (key, ours) in x.tag_stamps() {
            match theirs.remove(&key) {
                Some(theirs) => {
                    let ours_is_later = ours.0 == theirs.0 && ours.1 <= theirs.1
                        || ours.0 != theirs.0 && self.ours_is_later(&ours.0, &theirs.0);
                    out.insert(key, if ours_is_later { ours } else { theirs });
                }
                None if self.theirs.has_seen(&ours.0) => {}
                None => {
                    out.insert(key, ours);
                }
            }
        }
        out.extend(
            theirs
                .into_iter()
                .filter(|(_, t)| !self.ours.has_seen(&t.0)),
        );
        out
    }

    /// The same file may have been added in both copies: two entries with
    /// the same name and content, or two records of one folder. One is
    /// enough. It takes over the tags of the others.
    fn join_twins(&mut self, same_content: SameContent<'_>) -> Result<(), ContainerError> {
        let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, k) in self.kept.iter().enumerate() {
            by_name.entry(&k.name.1).or_default().push(i);
        }
        let mut groups: Vec<Vec<usize>> = by_name
            .into_values()
            .filter(|same_name| same_name.len() > 1)
            .collect();
        let mut gone = HashSet::new();
        let mut joined = HashSet::new();
        for same_name in &mut groups {
            same_name.sort_unstable_by_key(|&i| self.kept[i].id);
            while let Some((&first, rest)) = same_name.split_first() {
                let (mut twins, mut others) = (Vec::new(), Vec::new());
                for &i in rest {
                    let (a, b) = (&self.kept[first], &self.kept[i]);
                    let twin = self.may_be_twins(a, b)
                        && a.held.same_content(&b.held, &mut *same_content)?;
                    if twin { &mut twins } else { &mut others }.push(i);
                }
                if !twins.is_empty() {
                    self.join_into(first, &twins);
                    joined.extend(twins.iter().chain([&first]).map(|&i| self.kept[i].id));
                    gone.extend(twins);
                }
                *same_name = others;
            }
        }
        if !gone.is_empty() {
            // Both copies have them, so there is nothing to ask.
            self.unsure.retain(|id| !joined.contains(id));
            let mut i = 0;
            self.kept.retain(|_| {
                i += 1;
                !gone.contains(&(i - 1))
            });
        }
        Ok(())
    }

    /// Files that are next to each other in one of the copies are meant to
    /// be two, whatever is in them. A folder has only one record.
    fn may_be_twins(&self, a: &Kept<'_>, b: &Kept<'_>) -> bool {
        let is_folder = |k: &Kept<'_>| k.held.entry.kind == EntryKind::Folder;
        let only_in = |x: &Copy<'_>, y: &Copy<'_>, k: &Kept<'_>| {
            x.get(&k.id).is_some() && y.get(&k.id).is_none()
        };
        let (x, y) = (&self.ours, &self.theirs);
        is_folder(a) && is_folder(b)
            || only_in(x, y, a) && only_in(y, x, b)
            || only_in(y, x, a) && only_in(x, y, b)
    }

    fn join_into(&mut self, first: usize, twins: &[usize]) {
        let id = self.kept[first].id;
        let mut contents = vec![self.kept[first].content];
        for &i in twins {
            let twin = &mut self.kept[i];
            contents.push(twin.content);
            let (twin_id, saved_at, tags, about) = (
                twin.id,
                twin.saved_at,
                std::mem::take(&mut twin.tags),
                std::mem::take(&mut twin.about),
            );
            if self.ours.get(&twin_id).is_some() {
                self.joined.insert(id, twin_id);
            }
            let kept = &mut self.kept[first];
            kept.saved_at = kept.saved_at.max(saved_at);
            kept.about = kept.about.join(&about);
            for (key, (dot, tag)) in tags {
                let dot = merged_dot(&id, vec![dot]);
                // If it was seen, the tag was taken over once before, and
                // then removed.
                let removed = self.ours.has_seen(&dot) || self.theirs.has_seen(&dot);
                if !removed && !kept.tags.contains_key(&key) {
                    kept.tags.insert(key, (dot, tag));
                    self.made.push(dot);
                }
            }
        }
        let dot = merged_dot(&id, contents);
        self.kept[first].content = dot;
        self.made.push(dot);
    }

    /// Lets the versions that this vault has under any id come from here.
    /// There is nothing to copy then.
    fn prefer_ours(&mut self) {
        let is_theirs = |k: &Kept<'_>| k.held.side == Side::Theirs;
        if !self.kept.iter().any(is_theirs) {
            return;
        }
        let (ours, theirs) = (self.ours.index, self.theirs.index);
        let versions = Versions::of(ours, theirs);
        let here: HashMap<_, usize> = (0..ours.entries.len())
            .map(|pos| (versions.name(ours, pos), pos))
            .collect();
        for k in self.kept.iter_mut().filter(|k| is_theirs(k)) {
            if let Some(&pos) = here.get(&versions.name(theirs, k.held.pos)) {
                k.held = self.ours.at(pos);
            }
        }
    }

    fn finish(mut self) -> Result<Merged, ContainerError> {
        self.prefer_ours();
        settle_names(&mut self.kept);
        let mut writers = self.ours.index.stamps.writers.clone();
        let mut at: HashMap<WriterId, usize> =
            writers.iter().enumerate().map(|(i, w)| (w.id, i)).collect();
        let made = self.made.iter().map(|dot| SeenWriter {
            id: dot.writer,
            baseline: false,
            last: dot.count,
        });
        for w in self.theirs.index.stamps.writers.iter().cloned().chain(made) {
            match at.entry(w.id) {
                Entry::Occupied(known) => {
                    let known = &mut writers[*known.get()];
                    known.last = known.last.max(w.last);
                    known.baseline |= w.baseline;
                }
                Entry::Vacant(new) => {
                    new.insert(writers.len());
                    writers.push(w);
                }
            }
        }
        Ok(Merged {
            conflicts: self.conflicts,
            unsure: self.unsure,
            joined: self.joined,
            ..finish(self.kept, writers)?
        })
    }
}

fn finish(kept: Vec<Kept<'_>>, writers: Vec<SeenWriter>) -> Result<Merged, ContainerError> {
    let (tags, tags_left_out) = collect_tags(&kept)?;
    let mut merged = Merged {
        entries: Vec::with_capacity(kept.len()),
        from: Vec::with_capacity(kept.len()),
        stamps: Stamps {
            writers,
            entries: Vec::with_capacity(kept.len()),
        },
        conflicts: Vec::new(),
        unsure: Vec::new(),
        joined: HashMap::new(),
        tags_left_out,
        skipped: 0,
        tags,
    };
    for k in kept {
        merged.stamps.entries.push(EntryStamp {
            saved_at: k.saved_at,
            content: k.content,
            name: k.name.0,
            tags: (merged.tags.get(&k.id).iter())
                .map(|tag| k.tags[&tag_key(tag)].0)
                .collect(),
        });
        merged.from.push((k.held.side, k.held.pos));
        merged.entries.push(IndexEntry {
            id: k.id,
            name: k.name.1,
            kind: k.held.entry.kind,
            size: k.held.entry.size,
            pages: k.held.entry.pages.clone(),
            thumb_size: k.held.entry.thumb_size,
            thumb_pages: k.held.entry.thumb_pages.clone(),
            pages_id: pages_id_for(&k.id, k.held.entry),
            moves: k.held.entry.moves,
            about: k.about,
        });
    }
    Ok(merged)
}

/// What `IndexEntry::pages_id` is if the entry `id` has the pages of `source`.
pub(super) fn pages_id_for(id: &EntryId, source: &IndexEntry) -> Option<EntryId> {
    Some(*source.pages_id()).filter(|pages_id| pages_id != id)
}

impl Merged {
    /// If saving this would change nothing in `ours`, but maybe what it has
    /// seen.
    pub(crate) fn has_files_of(&self, ours: &LogicalIndex) -> bool {
        self.stamps.entries == ours.stamps.entries
            && self.entries.len() == ours.entries.len()
            && (self.entries.iter().zip(&self.from).enumerate()).all(|(i, (e, from))| {
                let old = &ours.entries[i];
                *from == (Side::Ours, i)
                    && e.id == old.id
                    && e.name == old.name
                    && self.tags.get(&e.id) == ours.tags.get(&e.id)
            })
    }

    /// If saving this would change nothing in `ours`.
    pub(crate) fn is_like(&self, ours: &LogicalIndex) -> bool {
        self.stamps.writers == ours.stamps.writers
            && self.has_files_of(ours)
            && (self.entries.iter().zip(&ours.entries)).all(|(e, old)| e.about == old.about)
    }

    /// If the questions to the user are about the same versions of the files
    /// as in `other`, so that a decision about those fits these too.
    pub(crate) fn asks_like(&self, other: &Merged) -> bool {
        fn questions(m: &Merged) -> Vec<(EntryId, Dot)> {
            let conflicts = m
                .conflicts
                .iter()
                .flat_map(|(first, second)| [first, second]);
            let asked: HashSet<&EntryId> = conflicts.chain(&m.unsure).collect();
            (m.entries.iter().zip(&m.stamps.entries))
                .filter(|(e, _)| asked.contains(&e.id))
                .map(|(e, stamp)| (e.id, stamp.content))
                .collect()
        }
        questions(self) == questions(other)
    }

    /// Carries out what the user decided. `dot` is the stamp for it.
    pub(crate) fn decide(
        &mut self,
        choices: &MergeChoices,
        ours: &LogicalIndex,
        theirs: &LogicalIndex,
        dot: Dot,
    ) -> Result<(), ContainerError> {
        const UNKNOWN: ContainerError =
            ContainerError::InvalidInput("a choice does not belong to this merge");
        let at: HashMap<EntryId, usize> = self
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| (e.id, i))
            .collect();
        let mut gone = HashSet::new();
        for (id, &keep_ours) in &choices.keep_only {
            let known = self.conflicts.iter().find(|(first, _)| first == id);
            let (_, aside) = known.ok_or(UNKNOWN)?;
            let (first, second) = (at[id], at[aside]);
            if (self.from[first].0 == Side::Ours) != keep_ours {
                self.from[first] = self.from[second];
                let (side, pos) = self.from[first];
                let index = if side == Side::Ours { ours } else { theirs };
                let (entry, version) = (&mut self.entries[first], &index.entries[pos]);
                entry.size = version.size;
                entry.pages = version.pages.clone();
                entry.thumb_size = version.thumb_size;
                entry.thumb_pages = version.thumb_pages.clone();
                entry.pages_id = pages_id_for(&entry.id, version);
                entry.moves = version.moves;
                entry.about = version.about.clone();
                self.stamps.entries[first].saved_at = self.stamps.entries[second].saved_at;
            }
            // A new version, although nothing in it is new: if another device
            // chooses the other one, both stay, and not none.
            self.stamps.entries[first].content = dot;
            gone.insert(second);
        }
        let mut deleted = Vec::new();
        for id in &choices.delete {
            if !self.unsure.contains(id) {
                return Err(UNKNOWN);
            }
            deleted.push((*id, self.stamps.entries[at[id]].content));
            gone.insert(at[id]);
        }
        if gone.is_empty() {
            return Ok(());
        }
        fn keep<T>(list: &mut Vec<T>, gone: &HashSet<usize>) {
            let mut i = 0;
            list.retain(|_| {
                i += 1;
                !gone.contains(&(i - 1))
            });
        }
        keep(&mut self.entries, &gone);
        keep(&mut self.from, &gone);
        keep(&mut self.stamps.entries, &gone);
        self.tags
            .prune(|id| !at.get(id).is_some_and(|i| gone.contains(i)));
        self.stamps.settle_conflicts(&self.entries, &deleted, dot);
        self.stamps.saw(dot);
        Ok(())
    }
}

/// Makes the names unique, and no file the folder of another entry. Files
/// get another name; folders keep theirs.
fn settle_names(kept: &mut [Kept<'_>]) {
    let mut folders: HashSet<String> = HashSet::new();
    for k in kept.iter() {
        if k.held.entry.kind == EntryKind::Folder {
            folders.insert(k.name.1.clone());
        }
        let mut parent = ops::parent(&k.name.1);
        while !parent.is_empty() && folders.insert(parent.to_owned()) {
            parent = ops::parent(parent);
        }
    }
    let mut files: Vec<_> = kept
        .iter_mut()
        .filter(|k| k.held.entry.kind == EntryKind::File)
        .collect();
    files.sort_by_key(|k| (is_aside(&k.id), k.id));
    let mut taken = HashSet::new();
    for k in files {
        let mut n = 0;
        let mut name = k.name.1.clone();
        while folders.contains(&name) || taken.contains(&name) {
            n += 1;
            name = other_name(&k.name.1, &k.id, n);
        }
        taken.insert(name.clone());
        k.name.1 = name;
    }
}

/// The `n`-th name (from 1) to try for a file that cannot have `name`:
/// "photo (1a2b3c).jpg", or "photo (conflict 1a2b3c).jpg" for a version that
/// was set aside. Always the same for one file: it must not matter when, or
/// how often, the copies are merged.
fn other_name(name: &str, id: &EntryId, n: usize) -> String {
    let hex: String = id[4..].iter().map(|b| format!("{b:02x}")).collect();
    let mut mark = String::from(if is_aside(id) { " (conflict " } else { " (" });
    mark.push_str(&hex[..6]);
    if n > 1 {
        mark.push_str(&format!("-{n}"));
    }
    mark.push(')');

    let (mut folder, leaf) = (ops::parent(name), ops::leaf(name));
    let (stem, ext) = match leaf.rfind('.') {
        Some(dot) if dot > 0 && leaf.len() - dot <= 16 => leaf.split_at(dot),
        _ => (leaf, ""),
    };
    // Room for the mark and at least a little of the name. If the folder's
    // path is that long, the file goes to the top.
    if folder.len() + 1 + mark.len() + ext.len() + 16 > MAX_NAME_LEN {
        folder = "";
    }
    let room = MAX_NAME_LEN - folder.len() - 1 - mark.len() - ext.len();
    let mut end = stem.len().min(room);
    while !stem.is_char_boundary(end) {
        end -= 1;
    }
    ops::join(folder, &format!("{}{mark}{ext}", &stem[..end]))
}

/// The tags table, and how many tags did not fit.
fn collect_tags(kept: &[Kept<'_>]) -> Result<(Tags, usize), ContainerError> {
    // A tag has one spelling in the whole vault.
    let mut entries_with: BTreeMap<&str, (&str, Vec<EntryId>)> = BTreeMap::new();
    let mut left_out = 0;
    for k in kept {
        left_out += k.tags.len().saturating_sub(MAX_TAGS_PER_ENTRY);
        for (key, (_, tag)) in k.tags.iter().take(MAX_TAGS_PER_ENTRY) {
            let (spelling, ids) = entries_with.entry(key).or_insert((tag, Vec::new()));
            *spelling = tag.as_str().min(spelling);
            ids.push(k.id);
        }
    }
    let mut tags = Tags::new();
    for (spelling, ids) in entries_with.into_values() {
        match tags.add(&ids, spelling) {
            Ok(_) => {}
            Err(TagError::TooManyTags) => left_out += ids.len(),
            Err(e) => return Err(e.into()),
        }
    }
    Ok((tags, left_out))
}
