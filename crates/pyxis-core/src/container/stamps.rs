//! Change stamps: which change last set each file's content, name and tags.
//!
//! Two copies of a vault that were changed separately can only be merged
//! safely if one question has an answer: a file is in this copy and not in
//! that one, so did that one delete it, or never have it? Every change
//! therefore gets a stamp ([`Dot`]), and the index records, for every writer,
//! the last change this copy has seen. A stamp the other copy has seen but
//! no longer holds was deleted or replaced there. One it has not seen is new.
//!
//! **Writers.** Each time a container is opened it picks a new random writer
//! id. The id is never stored outside the vault: a stored one would come back
//! with a restored backup or a cloned phone, and two devices would then give
//! the same stamp to different changes. A merge would take those for the same
//! change and silently drop one.
//!
//! **Baselines.** An index without stamps (from an older Pyxis, which also
//! drops them when it saves) gets one stamp for everything in it, named after
//! the commit it was read from. Two devices that start from the same commit so
//! agree on it without talking to each other. The name is the random instance
//! of the first index page: nobody can read it without the key, so nobody
//! else can make a vault that claims to know this one's files.
//!
//! **Forgetting.** Only a writer with no change left in the vault can be
//! forgotten ([`Stamps::forget_old_writers`]). Its deleted files then look
//! new to a merge: a file may come back, but none is lost.
//!
//! The stamps are one optional index section, kept or dropped as a whole.
//! See `docs/FORMAT.md` §4.4.

use super::merge::{aside_id, is_aside};
use super::{IndexEntry, IndexReader, LogicalIndex, PageRef};
use crate::tags::{MAX_TAGS_PER_ENTRY, Tags};
use crate::vault::EntryId;
use chacha20poly1305::aead::{OsRng, rand_core::RngCore};
use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// First byte of the section. A reader that finds another number ignores the
/// whole section.
const FORMAT: u8 = 1;
/// Writers kept although none of their changes is still in the vault. A
/// session with changes is one, and so is every file that a merge joined from
/// two copies of it.
const MAX_IDLE_WRITERS: usize = 100_000;

const WRITER_LEN: usize = 16 + 1 + 4;
/// An entry without tags: saved time, content and name stamps, tag count.
pub(crate) const ENTRY_LEN: usize = 8 + 2 * (4 + 4) + 1;

pub(crate) type WriterId = [u8; 16];

/// One change: the `count`-th one (from 1) of a writer.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub(crate) struct Dot {
    pub(crate) writer: WriterId,
    pub(crate) count: u32,
}

/// Every change of `id` up to number `last` is part of this copy's history.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct SeenWriter {
    pub(crate) id: WriterId,
    /// Stands for everything a vault without stamps held, not for changes.
    pub(crate) baseline: bool,
    pub(crate) last: u32,
}

/// The stamps of one entry.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct EntryStamp {
    /// When the content was saved, in seconds since 1970 by the clock of the
    /// device that saved it (0: unknown). For people to read. A merge never
    /// drops a version because of it, only picks which of two that both stay
    /// keeps the entry.
    pub(crate) saved_at: i64,
    pub(crate) content: Dot,
    pub(crate) name: Dot,
    /// One per tag, in the order of [`Tags::get`].
    pub(crate) tags: Vec<Dot>,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Stamps {
    /// The ones that changed something longest ago first.
    pub(crate) writers: Vec<SeenWriter>,
    /// In the order of [`LogicalIndex::entries`].
    pub(crate) entries: Vec<EntryStamp>,
}

/// Hands out the stamps for the changes made through one open container.
///
/// Not for all of them if a commit fails. Its superblock may be on the disk
/// all the same, and another device may get that version. A writer that went
/// on counting would claim that this copy has seen the failed change, and a
/// merge would drop it. So a new writer takes over ([`Container::commit`]).
/// The same goes for a save without stamps: this copy no longer says which
/// changes it has seen, and one more by the same writer would claim them all.
///
/// [`Container::commit`]: super::Container::commit
pub(crate) struct Writer {
    id: WriterId,
    /// The count of the last change that was saved.
    last: u32,
}

impl Writer {
    pub(crate) fn new() -> Writer {
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut id);
        Writer { id, last: 0 }
    }

    /// The stamp for the change that is being prepared.
    pub(crate) fn next(&self) -> Dot {
        Dot {
            writer: self.id,
            count: self.last.saturating_add(1),
        }
    }

    /// The writer to go on with now that `stamps` are saved.
    pub(crate) fn after_saving(self, stamps: &Stamps) -> Writer {
        match stamps.writers.iter().find(|w| w.id == self.id) {
            Some(seen) if seen.last == u32::MAX => Writer::new(),
            Some(seen) => Writer {
                last: seen.last,
                ..self
            },
            None => self,
        }
    }
}

pub(crate) fn now() -> i64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0);
    #[cfg(test)]
    let now = now + clock::AHEAD.get();
    now
}

impl Stamps {
    /// The stamps of an index that was saved without any, on `index_pages`.
    pub(crate) fn baseline(index_pages: &[PageRef], entries: &[IndexEntry], tags: &Tags) -> Stamps {
        // Each page gets a new random instance whenever it is written.
        let id = index_pages.first().map_or([0; 16], |page| page.instance);
        let dot = Dot {
            writer: id,
            count: 1,
        };
        Stamps {
            writers: vec![SeenWriter {
                id,
                baseline: true,
                last: 1,
            }],
            entries: entries
                .iter()
                .map(|e| EntryStamp::new(dot, tags.get(&e.id).len(), 0))
                .collect(),
        }
    }

    /// The stamps for changing `old` into `entries` and `tags`: whatever
    /// differs gets `dot`. A change of thumbnails alone is none. Not for
    /// moving pages around ([`LogicalIndex::moved`]): new pages mean new
    /// content here.
    pub(crate) fn after_change(
        old: &LogicalIndex,
        entries: &[IndexEntry],
        tags: &Tags,
        dot: Dot,
    ) -> Stamps {
        let saved_at = now();
        let mut kept = 0;
        let mut changed = false;
        let mut stamps = Vec::with_capacity(entries.len());
        for e in entries {
            let new_tags = tags.get(&e.id);
            let before = old
                .by_id
                .get(&e.id)
                .and_then(|&pos| old.entries.get(pos).zip(old.stamps.entries.get(pos)));
            let Some((was, stamp)) = before else {
                changed = true;
                stamps.push(EntryStamp::new(dot, new_tags.len(), saved_at));
                continue;
            };
            kept += 1;
            let mut stamp = stamp.clone();
            if was.name != e.name {
                changed = true;
                stamp.name = dot;
            }
            if was.size != e.size || was.pages != e.pages {
                changed = true;
                stamp.content = dot;
                stamp.saved_at = saved_at;
            }
            let old_tags = old.tags.get(&e.id);
            if old_tags != new_tags {
                changed = true;
                stamp.tags = new_tags
                    .iter()
                    .map(|tag| {
                        old_tags
                            .iter()
                            .position(|t| t == tag)
                            .and_then(|i| stamp.tags.get(i).copied())
                            .unwrap_or(dot)
                    })
                    .collect();
            }
            stamps.push(stamp);
        }
        let mut next = Stamps {
            writers: old.stamps.writers.clone(),
            entries: stamps,
        };
        if kept != old.entries.len() {
            changed = true;
            let stay: HashSet<&EntryId> = entries.iter().map(|e| &e.id).collect();
            let deleted: Vec<(EntryId, Dot)> = (old.entries.iter().zip(&old.stamps.entries))
                .filter(|(e, _)| !stay.contains(&e.id))
                .map(|(e, stamp)| (e.id, stamp.content))
                .collect();
            next.settle_conflicts(entries, &deleted, dot);
        }
        if changed {
            next.saw(dot);
        }
        next
    }

    /// The change `dot` is part of this copy's history now.
    pub(crate) fn saw(&mut self, dot: Dot) {
        self.writers.retain(|w| w.id != dot.writer);
        self.writers.push(SeenWriter {
            id: dot.writer,
            baseline: false,
            last: dot.count,
        });
    }

    /// Of the two versions a merge leaves of a file that was changed on two
    /// devices, the user deleted one (it is in `deleted`, with its content
    /// stamp). The other one gets `dot`, as if it was saved again: if another
    /// device meanwhile deletes that one and keeps the first, a merge must
    /// find two versions to keep, and not two that were deleted.
    ///
    /// `entries` are the ones that are left, with their stamps in `self`.
    pub(crate) fn settle_conflicts(
        &mut self,
        entries: &[IndexEntry],
        deleted: &[(EntryId, Dot)],
        dot: Dot,
    ) {
        let left = Versions::of(
            entries
                .iter()
                .zip(&self.entries)
                .map(|(e, s)| (&e.id, s.content)),
        );
        let gone = Versions::of(deleted.iter().map(|(id, content)| (id, *content)));
        let mut chosen = Vec::new();
        for (id, _) in deleted {
            chosen.extend(left.set_aside_from(id));
        }
        for (pos, e) in entries.iter().enumerate() {
            if gone.set_aside_from(&e.id).next().is_some() {
                chosen.push(pos);
            }
        }
        for pos in chosen {
            self.entries[pos].content = dot;
        }
    }

    /// No change was ever saved into this vault.
    pub(crate) fn is_empty(&self) -> bool {
        self.writers.is_empty()
    }

    /// Forgets the longest idle writers beyond [`MAX_IDLE_WRITERS`]. Never one
    /// whose change is still in the vault.
    pub(crate) fn forget_old_writers(&mut self) {
        if self.writers.len() <= MAX_IDLE_WRITERS {
            return;
        }
        let used: HashSet<WriterId> = self
            .entries
            .iter()
            .flat_map(|s| [&s.content, &s.name].into_iter().chain(&s.tags))
            .map(|dot| dot.writer)
            .collect();
        let idle = self
            .writers
            .iter()
            .filter(|w| !used.contains(&w.id))
            .count();
        let mut forget = idle.saturating_sub(MAX_IDLE_WRITERS);
        self.writers.retain(|w| {
            let drop = forget > 0 && !used.contains(&w.id);
            forget -= usize::from(drop);
            !drop
        });
    }

    /// The length of the section once `writer` has made another change, as
    /// long as it adds and changes no entries. `None` if there is none.
    pub(crate) fn len_after_change_by(
        &self,
        writer: &Writer,
        entries: &[IndexEntry],
        tags: &Tags,
    ) -> Option<usize> {
        let is_known = self.writers.iter().any(|w| w.id == writer.id);
        let len = self.encode(entries, tags)?.len();
        Some(len + if is_known { 0 } else { WRITER_LEN })
    }

    /// The section, with the entries' stamps in the order of `entries`.
    /// `None` if they do not belong together.
    pub(crate) fn encode(&self, entries: &[IndexEntry], tags: &Tags) -> Option<Zeroizing<Vec<u8>>> {
        if self.entries.len() != entries.len() {
            return None;
        }
        let number: HashMap<&WriterId, u32> = (self.writers.iter())
            .zip(0..)
            .map(|(w, n)| (&w.id, n))
            .collect();
        let put = |out: &mut Vec<u8>, dot: &Dot| -> Option<()> {
            out.extend_from_slice(&number.get(&dot.writer)?.to_le_bytes());
            out.extend_from_slice(&dot.count.to_le_bytes());
            Some(())
        };
        let mut out = Zeroizing::new(Vec::new());
        out.push(FORMAT);
        out.extend_from_slice(&(self.writers.len() as u32).to_le_bytes());
        for w in &self.writers {
            out.extend_from_slice(&w.id);
            out.push(u8::from(w.baseline));
            out.extend_from_slice(&w.last.to_le_bytes());
        }
        out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for (e, stamp) in entries.iter().zip(&self.entries) {
            if stamp.tags.len() != tags.get(&e.id).len() {
                return None;
            }
            out.extend_from_slice(&stamp.saved_at.to_le_bytes());
            put(&mut out, &stamp.content)?;
            put(&mut out, &stamp.name)?;
            out.push(stamp.tags.len() as u8);
            for dot in &stamp.tags {
                put(&mut out, dot)?;
            }
        }
        Some(out)
    }

    /// Reads the section that belongs to `entries` and `tags`. `None` if it
    /// is not one we write: the stamps then count as missing, because a vault
    /// must not become unreadable over them.
    pub(crate) fn decode(section: &[u8], entries: &[IndexEntry], tags: &Tags) -> Option<Stamps> {
        let mut r = IndexReader {
            data: section,
            pos: 0,
        };
        if r.take(1).ok()? != [FORMAT] {
            return None;
        }
        let count = r.u32().ok()? as usize;
        if count > section.len() / WRITER_LEN {
            return None;
        }
        let mut writers = Vec::with_capacity(count);
        let mut ids = HashSet::with_capacity(count);
        for _ in 0..count {
            let id: WriterId = r.take_array().ok()?;
            let baseline = match r.take(1).ok()? {
                [0] => false,
                [1] => true,
                _ => return None,
            };
            let last = r.u32().ok()?;
            if last == 0 || !ids.insert(id) {
                return None;
            }
            writers.push(SeenWriter { id, baseline, last });
        }
        let dot = |r: &mut IndexReader<'_>| -> Option<Dot> {
            let writer: &SeenWriter = writers.get(r.u32().ok()? as usize)?;
            let count = r.u32().ok()?;
            (1..=writer.last).contains(&count).then_some(Dot {
                writer: writer.id,
                count,
            })
        };
        if r.u32().ok()? as usize != entries.len() {
            return None;
        }
        let mut stamps = Vec::with_capacity(entries.len());
        for e in entries {
            let saved_at = i64::from_le_bytes(r.take_array().ok()?);
            let content = dot(&mut r)?;
            let name = dot(&mut r)?;
            let n_tags = usize::from(r.take(1).ok()?[0]);
            if n_tags != tags.get(&e.id).len() || n_tags > MAX_TAGS_PER_ENTRY {
                return None;
            }
            let tags = (0..n_tags).map(|_| dot(&mut r)).collect::<Option<_>>()?;
            stamps.push(EntryStamp {
                saved_at,
                content,
                name,
                tags,
            });
        }
        r.done().then_some(Stamps {
            writers,
            entries: stamps,
        })
    }
}

/// Versions of files, to look for those that a merge set aside.
struct Versions {
    /// By id: the position in the list, and the content stamp.
    aside: HashMap<EntryId, (usize, Dot)>,
    contents: HashSet<Dot>,
}

impl Versions {
    fn of<'a>(list: impl Iterator<Item = (&'a EntryId, Dot)>) -> Versions {
        let aside: HashMap<_, _> = (list.enumerate())
            .filter(|(_, (id, _))| is_aside(id))
            .map(|(pos, (id, content))| (*id, (pos, content)))
            .collect();
        let contents = aside.values().map(|(_, content)| *content).collect();
        Versions { aside, contents }
    }

    /// Where the versions are that were set aside from the entry `id`.
    fn set_aside_from(&self, id: &EntryId) -> impl Iterator<Item = usize> {
        self.contents.iter().filter_map(|content| {
            let (pos, held) = self.aside.get(&aside_id(id, content))?;
            (held == content).then_some(*pos)
        })
    }
}

impl EntryStamp {
    /// Everything about the entry comes from the change `dot`.
    fn new(dot: Dot, n_tags: usize, saved_at: i64) -> EntryStamp {
        EntryStamp {
            saved_at,
            content: dot,
            name: dot,
            tags: vec![dot; n_tags],
        }
    }
}

/// Lets tests go to another time.
#[cfg(test)]
pub(crate) mod clock {
    use std::cell::Cell;

    thread_local! {
        /// By how many seconds the clock of this test is ahead.
        pub(crate) static AHEAD: Cell<i64> = const { Cell::new(0) };
    }
}
