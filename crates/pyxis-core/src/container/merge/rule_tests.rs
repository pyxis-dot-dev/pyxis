//! The merge rule, tried on random histories of several devices: no version
//! gets lost, nothing deleted comes back, and all devices end up equal.
//!
//! Some of the devices share the folder of a pack vault, and the others each
//! have a `vault.pxc`. In the folder, no state may ever need pages again that
//! another one has given up, because the packs of those may be deleted.

use super::super::Shared;
use super::super::pages;
use super::*;
use crate::container::{INDEX_VERSION, NO_MOVES, PageRef};
use crate::vault::clean_entry_path;
use proptest::prelude::*;
use proptest::test_runner::Config;

/// Random bytes that are the same in every run.
fn bytes(n: u32) -> [u8; 16] {
    let mut out = [0; 16];
    out.copy_from_slice(&Sha256::digest(n.to_le_bytes())[..16]);
    out
}

/// What a file contains, for these tests.
fn value(e: &IndexEntry) -> Option<u32> {
    let page = e.pages.first()?;
    Some(u32::from_le_bytes(page.instance[..4].try_into().unwrap()))
}

fn page(value: u32, written: u32) -> Vec<PageRef> {
    let mut instance = [0; 16];
    instance[..4].copy_from_slice(&value.to_le_bytes());
    instance[4..8].copy_from_slice(&written.to_le_bytes());
    vec![PageRef { index: 0, instance }]
}

/// A page of a pack vault, or a whole pack: what matters here is the same.
type Page = [u8; 16];

fn pages_of(index: &LogicalIndex) -> HashSet<Page> {
    let pages = (index.entries.iter()).flat_map(|e| e.pages.iter().chain(&e.thumb_pages));
    pages.map(|page| page.instance).collect()
}

/// A copy of the vault, or a state of the pack vault.
#[derive(Clone)]
struct Saved {
    index: LogicalIndex,
    /// It is in the folder of the pack vault.
    in_folder: bool,
    /// Pages that one of the states it was made from had, and it has not.
    given_up: HashSet<Page>,
}

impl Saved {
    fn shared_with(&self, theirs: &Saved) -> Shared {
        match (self.in_folder, theirs.in_folder) {
            (true, true) => Shared::AllPacks,
            (true, false) => Shared::OurPacks,
            (false, _) => Shared::SameEntry,
        }
    }

    /// The state that is saved after this one, and after `theirs` as well if
    /// it was merged.
    fn followed_by(&self, index: LogicalIndex, theirs: Option<&Saved>) -> Saved {
        let mut given_up = HashSet::new();
        if self.in_folder {
            let pages = pages_of(&index);
            for old in [Some(self), theirs.filter(|theirs| theirs.in_folder)] {
                let Some(old) = old else { continue };
                let again = old.given_up.intersection(&pages).count();
                assert_eq!(again, 0, "pages that were given up are needed again");
                given_up.extend(&old.given_up);
                given_up.extend(pages_of(&old.index).difference(&pages));
            }
        }
        Saved {
            index,
            in_folder: self.in_folder,
            given_up,
        }
    }
}

/// A merge, and the two copies as it saw them.
struct Joined {
    merged: Merged,
    ours: LogicalIndex,
    theirs: LogicalIndex,
    shared: Shared,
}

fn merge_values(ours: &Saved, theirs: &Saved) -> Joined {
    let shared = ours.shared_with(theirs);
    let [x, y] = if shared == Shared::AllPacks {
        pages::agree(&ours.index, &theirs.index).map(|index| index.into_owned())
    } else {
        [ours, theirs].map(|copy| copy.index.clone())
    };
    let value_at = |(side, pos): At| {
        let entry = match side {
            Side::Ours => &x.entries[pos],
            Side::Theirs => &y.entries[pos],
        };
        for page in &entry.pages {
            let gone = |copy: &Saved| copy.in_folder && copy.given_up.contains(&page.instance);
            let is_gone = match (shared, side) {
                (Shared::AllPacks, _) => gone(ours) || gone(theirs),
                (_, Side::Ours) => gone(ours),
                (_, Side::Theirs) => gone(theirs),
            };
            assert!(!is_gone, "a merge compares pages that were given up");
        }
        value(entry)
    };
    let mut same = |a: At, b: At| Ok(value_at(a) == value_at(b));
    let merged = merge(&x, &y, shared, &mut same).unwrap();
    Joined {
        merged,
        ours: x,
        theirs: y,
        shared,
    }
}

/// The same content on pages of its own.
fn rewrite(e: &mut IndexEntry, written: u32) {
    e.pages = page(value(e).unwrap(), written);
    if !e.thumb_pages.is_empty() {
        e.thumb_pages = page(u32::MAX, written);
    }
    (e.pages_id, e.moves) = (None, NO_MOVES);
}

/// What two equal copies have in common. The order of the entries and of the
/// writers is no part of it, and neither is where the pages are.
type Canon = (
    BTreeMap<EntryId, (EntryKind, Option<u32>, String, EntryStamp, Vec<String>)>,
    BTreeMap<WriterId, (bool, u32)>,
);

fn canon(index: &LogicalIndex) -> Canon {
    let entries = index.entries.iter().zip(&index.stamps.entries);
    let writers = &index.stamps.writers;
    (
        entries
            .map(|(e, s)| {
                let tags = index.tags.get(&e.id).to_vec();
                (e.id, (e.kind, value(e), e.name.clone(), s.clone(), tags))
            })
            .collect(),
        writers
            .iter()
            .map(|w| (w.id, (w.baseline, w.last)))
            .collect(),
    )
}

/// The id in the pages of an entry, its pages and its page counters.
type Place = (EntryId, [Vec<Page>; 2], [u32; 2]);

/// Where the contents of the versions `known` are.
fn places(index: &LogicalIndex, known: &HashSet<Dot>) -> BTreeMap<EntryId, Place> {
    let list = |pages: &[PageRef]| pages.iter().map(|page| page.instance).collect();
    let entries = index.entries.iter().zip(&index.stamps.entries);
    entries
        .filter(|(_, s)| known.contains(&s.content))
        .map(|(e, _)| {
            let pages = [&e.pages, &e.thumb_pages].map(|pages| list(pages));
            (e.id, (*e.pages_id(), pages, [e.moves.data, e.moves.thumb]))
        })
        .collect()
}

fn content_stamps(index: &LogicalIndex) -> impl Iterator<Item = Dot> {
    index.stamps.entries.iter().map(|s| s.content)
}

/// A stamp alone is not enough: one change can save several files.
type Version = (Dot, Option<u32>);

fn versions(index: &LogicalIndex) -> impl Iterator<Item = Version> {
    let entries = index.entries.iter().zip(&index.stamps.entries);
    entries
        .filter(|(e, _)| e.kind == EntryKind::File)
        .map(|(e, s)| (s.content, value(e)))
}

fn contents(index: &LogicalIndex) -> BTreeSet<Version> {
    versions(index).collect()
}

/// Unlike stamps, these tell versions apart in a copy without stamps too.
fn values(index: &LogicalIndex) -> BTreeSet<u32> {
    index.entries.iter().filter_map(value).collect()
}

fn assert_sound(index: &LogicalIndex) {
    let names: HashSet<&str> = index.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names.len(), index.entries.len(), "a name twice: {names:?}");
    let files: HashSet<&str> = (index.entries.iter())
        .filter(|e| e.kind == EntryKind::File)
        .map(|e| e.name.as_str())
        .collect();
    for e in &index.entries {
        assert_eq!(clean_entry_path(&e.name).as_ref(), Some(&e.name));
        let mut parent = ops::parent(&e.name);
        while !parent.is_empty() {
            assert!(!files.contains(parent), "{parent} is a file and a folder");
            parent = ops::parent(parent);
        }
    }
    let section = index.stamps.encode(&index.entries, &index.tags).unwrap();
    let read = Stamps::decode(&section, &index.entries, &index.tags);
    assert!(read.is_some_and(|read| read == index.stamps));
}

struct Device {
    copy: Saved,
    writer: WriterId,
    count: u32,
}

#[derive(Default)]
struct World {
    devices: Vec<Device>,
    /// Backups, and versions that a failed save left on some other device.
    snapshots: Vec<Saved>,
    next: u32,
    /// All files have one of a few contents, so the same one is often saved
    /// twice.
    few_values: bool,
    /// Whether an older Pyxis has saved a copy without stamps.
    old_pyxis: bool,
    written: BTreeSet<Version>,
    written_values: BTreeSet<u32>,
    /// Versions somebody replaced or deleted.
    replaced: BTreeSet<Version>,
    replaced_values: BTreeSet<u32>,
    /// The same, in a save that failed: they may be gone or not.
    maybe: BTreeSet<Version>,
    maybe_values: BTreeSet<u32>,
    /// Versions somebody chose in a conflict.
    chosen: BTreeSet<u32>,
}

/// One thing that one device does. `a` and `b` choose with what.
#[derive(Debug, Clone)]
struct Step {
    device: usize,
    act: Act,
    a: usize,
    b: usize,
    saved_at: i64,
    fails: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Act {
    Add,
    Mkdir,
    Edit,
    Rename,
    Tag,
    Untag,
    Delete,
    Backup,
    MergeBackup,
    Merge,
    MergeAndDecide,
    SaveWithOldPyxis,
    /// Puts the content of a file on other pages.
    Move,
    MoveThumb,
    SetThumb,
}

fn act() -> impl Strategy<Value = Act> {
    prop_oneof![
        8 => Just(Act::Add),
        2 => Just(Act::Mkdir),
        11 => Just(Act::Edit),
        5 => Just(Act::Rename),
        4 => Just(Act::Tag),
        2 => Just(Act::Untag),
        6 => Just(Act::Delete),
        2 => Just(Act::Backup),
        2 => Just(Act::MergeBackup),
        9 => Just(Act::Merge),
        3 => Just(Act::MergeAndDecide),
        1 => Just(Act::SaveWithOldPyxis),
        6 => Just(Act::Move),
        2 => Just(Act::MoveThumb),
        3 => Just(Act::SetThumb),
    ]
}

fn step() -> impl Strategy<Value = Step> {
    (
        0usize..5,
        act(),
        0usize..1000,
        0usize..1000,
        0i64..5,
        0u8..12,
    )
        .prop_map(|(device, act, a, b, saved_at, fails)| Step {
            device,
            act,
            a,
            b,
            saved_at,
            fails: fails == 0,
        })
}

const NAMES: [&str; 13] = [
    "a",
    "b",
    "c",
    "d",
    "d/a",
    "d/b",
    "d/a/c",
    "a.txt",
    "d/a.txt",
    "d.txt",
    // In the trash.
    ".pyxis-trash/5-0a1b2c3d/a",
    ".pyxis-trash/5-0a1b2c3d/d/a",
    ".pyxis-trash/7-0a1b2c3d/a",
];
const TAGS: [&str; 4] = ["x", "X", "y", "z"];

impl World {
    /// The bits of `in_folder` say which devices share the pack vault.
    fn new(devices: usize, few_values: bool, in_folder: usize) -> World {
        let mut world = World {
            few_values,
            ..World::default()
        };
        for k in 0..devices {
            let writer = world.id();
            world.devices.push(Device {
                copy: Saved {
                    index: LogicalIndex::new(
                        INDEX_VERSION,
                        Vec::new(),
                        Tags::new(),
                        Stamps::default(),
                    ),
                    in_folder: in_folder >> k & 1 == 1,
                    given_up: HashSet::new(),
                },
                writer,
                count: 0,
            });
        }
        world
    }

    fn id(&mut self) -> [u8; 16] {
        self.next += 1;
        bytes(self.next)
    }

    fn new_pages(&mut self, choice: usize) -> Vec<PageRef> {
        self.next += 1;
        let value = if self.few_values {
            choice as u32 % 3
        } else {
            self.next
        };
        page(value, self.next)
    }

    fn free_name(&mut self, index: &LogicalIndex, choice: usize, kind: EntryKind) -> String {
        let is_free = |name: &str| {
            index.entries.iter().all(|e| {
                e.name != name
                    && !(e.kind == EntryKind::File && name.starts_with(&format!("{}/", e.name)))
                    && !(kind == EntryKind::File && e.name.starts_with(&format!("{name}/")))
            })
        };
        let known = (0..NAMES.len()).map(|i| NAMES[(choice + i) % NAMES.len()]);
        self.next += 1;
        { known }
            .find(|name| is_free(name))
            .map_or(format!("new {}", self.next), str::to_owned)
    }

    fn run(&mut self, step: &Step) {
        let k = step.device % self.devices.len();
        let copy = self.devices[k].copy.clone();
        let old = copy.index.clone();
        let mut entries = old.entries.clone();
        let mut tags = old.tags.clone();
        let files: Vec<usize> = (0..entries.len())
            .filter(|&i| entries[i].kind == EntryKind::File)
            .collect();
        let dot = Dot {
            writer: self.devices[k].writer,
            count: self.devices[k].count + 1,
        };
        let any = (!entries.is_empty()).then(|| step.a % entries.len().max(1));
        match step.act {
            Act::Add | Act::Mkdir => {
                let kind = if step.act == Act::Add {
                    EntryKind::File
                } else {
                    EntryKind::Folder
                };
                let is_file = kind == EntryKind::File;
                entries.push(IndexEntry {
                    id: self.id(),
                    kind,
                    name: self.free_name(&old, step.a, kind),
                    size: u64::from(is_file),
                    pages: if is_file {
                        self.new_pages(step.b)
                    } else {
                        Vec::new()
                    },
                    thumb_size: 0,
                    thumb_pages: Vec::new(),
                    pages_id: None,
                    moves: NO_MOVES,
                    about: Default::default(),
                });
            }
            Act::Edit | Act::SaveWithOldPyxis => {
                if !files.is_empty() {
                    let e = &mut entries[files[step.a % files.len()]];
                    e.pages = self.new_pages(step.b);
                    (e.thumb_size, e.thumb_pages) = (0, Vec::new());
                    (e.pages_id, e.moves) = (None, NO_MOVES);
                }
            }
            Act::Rename => {
                let Some(i) = any else { return };
                let name = self.free_name(&old, step.b, entries[i].kind);
                if !name.starts_with(&format!("{}/", entries[i].name)) {
                    entries[i].name = name;
                }
            }
            Act::Tag | Act::Untag => {
                let Some(i) = any else { return };
                let (id, tag) = ([entries[i].id], TAGS[step.b % TAGS.len()]);
                if step.act == Act::Tag {
                    tags.add(&id, tag).unwrap();
                } else {
                    let _ = tags.remove(&id, tag);
                }
            }
            Act::Delete => {
                let Some(i) = any else { return };
                let gone = entries.remove(i);
                tags.prune(|id| *id != gone.id);
            }
            Act::Backup => return self.snapshots.push(copy),
            Act::Move | Act::MoveThumb | Act::SetThumb => {
                if files.is_empty() || !copy.in_folder {
                    return;
                }
                let e = &mut entries[files[step.a % files.len()]];
                self.next += 1;
                match step.act {
                    Act::Move => {
                        e.pages = page(value(e).unwrap(), self.next);
                        e.moves.data += 1;
                    }
                    Act::MoveThumb if e.thumb_pages.is_empty() => return,
                    _ => {
                        e.thumb_size = 1;
                        e.thumb_pages = page(u32::MAX, self.next);
                        e.moves.thumb += 1;
                    }
                }
                let mut stamps = old.stamps.clone();
                stamps.saw(dot);
                let new = LogicalIndex::new(INDEX_VERSION, entries, tags, stamps);
                return self.changed(k, &copy, new, step.fails);
            }
            Act::MergeBackup | Act::Merge | Act::MergeAndDecide => {
                let from = if step.act == Act::MergeBackup {
                    &self.snapshots
                } else {
                    &self.devices.iter().map(|d| d.copy.clone()).collect()
                };
                if from.is_empty() {
                    return;
                }
                let theirs = from[step.a % from.len()].clone();
                let decide = (step.act == Act::MergeAndDecide).then_some((step.b, dot));
                return self.merge(k, &theirs, decide, step.fails);
            }
        }
        let mut stamps = Stamps::after_change(&old, &entries, &tags, dot);
        for s in &mut stamps.entries {
            if s.content == dot && s.saved_at != 0 {
                s.saved_at = step.saved_at;
            }
        }
        if step.act == Act::SaveWithOldPyxis {
            if self.few_values || copy.in_folder {
                return;
            }
            self.old_pyxis = true;
            let instance = self.id();
            let page = [PageRef { index: 0, instance }];
            stamps = Stamps::baseline(&page, &entries, &tags);
            if !step.fails {
                self.devices[k].writer = self.id();
                self.devices[k].count = 0;
            }
        }
        let mut new = LogicalIndex::new(INDEX_VERSION, entries, tags, stamps);
        if copy.in_folder {
            new.stamps.saw(dot);
            self.write_settled(&mut new, dot, &pages_of(&old));
        }
        self.changed(k, &copy, new, step.fails);
    }

    /// As in the pack vault: a version with a new stamp is on new pages.
    fn write_settled(&mut self, new: &mut LogicalIndex, dot: Dot, old: &HashSet<Page>) {
        for (e, stamp) in new.entries.iter_mut().zip(&new.stamps.entries) {
            let is_old = (e.pages.first()).is_some_and(|page| old.contains(&page.instance));
            if stamp.content == dot && is_old {
                self.next += 1;
                rewrite(e, self.next);
            }
        }
    }

    /// The user of device `k` changed `copy` into `new`.
    fn changed(&mut self, k: usize, copy: &Saved, new: LogicalIndex, fails: bool) {
        assert_sound(&new);
        let old = &copy.index;
        let saved = copy.followed_by(new.clone(), None);
        let after = contents(&new);
        // One decision can give two files with the same content one stamp.
        let files_with = |index, v: &Version| versions(index).filter(|x| x == v).count();
        let gone: Vec<Version> = (contents(old).into_iter())
            .filter(|v| files_with(&new, v) < files_with(old, v))
            .collect();
        // In a copy without stamps, a merge can leave the same version in two
        // files. Deleting one of them is a decision all the same.
        let count = |index: &LogicalIndex, v: &u32| {
            index
                .entries
                .iter()
                .filter(|e| value(e) == Some(*v))
                .count()
        };
        let gone_values: Vec<u32> = (values(old).into_iter())
            .filter(|v| count(&new, v) < count(old, v))
            .collect();
        for (e, stamp) in new.entries.iter().zip(&new.stamps.entries) {
            if let Some(&pos) = old.by_id.get(&e.id)
                && value(&old.entries[pos]) == value(e)
                && old.stamps.entries[pos].content != stamp.content
            {
                self.chosen.extend(value(e));
            }
        }
        let device = &mut self.devices[k];
        if fails {
            // Another device may have got this version all the same.
            device.writer = bytes(1_000_000 + self.next);
            self.next += 1;
            device.count = 0;
            self.maybe.extend(gone);
            self.maybe_values.extend(gone_values);
            if self.next.is_multiple_of(2) {
                self.snapshots.push(saved);
            }
            return;
        }
        let seen = new.stamps.writers.iter().find(|w| w.id == device.writer);
        device.count = seen.map_or(device.count, |w| w.last);
        self.replaced.extend(gone);
        self.replaced_values.extend(gone_values);
        self.written.extend(after);
        self.written_values.extend(values(&new));
        device.copy = saved;
    }

    /// Device `k` merges `theirs` into its copy.
    fn merge(&mut self, k: usize, theirs: &Saved, decide: Option<(usize, Dot)>, fails: bool) {
        let copy = self.devices[k].copy.clone();
        let joined = merge_values(&copy, theirs);
        let (merged, ours) = (&joined.merged, &copy.index);
        assert!(self.old_pyxis || merged.unsure.is_empty());
        let saved = self.saved(&joined, merged, &copy, theirs);
        let plain = saved.index.clone();
        assert_sound(&plain);
        for (id, old) in &merged.joined {
            let value_in = |index: &LogicalIndex, id| value(&index.entries[index.by_id[id]]);
            assert_eq!(value_in(&plain, id), value_in(ours, old));
            assert!(!plain.by_id.contains_key(old));
        }

        // The same content saved twice became one version.
        let after = contents(&plain);
        let before = &contents(ours) | &contents(&theirs.index);
        for (dot, new_value) in after.difference(&before) {
            let twins = before.difference(&after).filter(|(_, v)| v == new_value);
            let twins: Vec<Version> = twins.copied().collect();
            // One change can save the same content into two files.
            let least = if self.few_values { 1 } else { 2 };
            assert!(
                self.old_pyxis || twins.len() >= least,
                "from nowhere: {dot:?}"
            );
            if fails {
                self.maybe.extend(twins);
            } else {
                self.replaced.extend(twins);
            }
        }
        if !fails {
            self.written.extend(after);
        }
        let Some((choice, dot)) = decide else {
            if !fails {
                self.devices[k].copy = saved;
            }
            return;
        };

        let mut decided = merged.clone();
        let mut choices = MergeChoices::default();
        for (i, (id, _)) in merged.conflicts.iter().enumerate() {
            if choice >> (2 * (i % 4)) & 1 == 1 {
                choices
                    .keep_only
                    .insert(*id, choice >> (2 * (i % 4) + 1) & 1 == 1);
            }
        }
        for (i, id) in merged.unsure.iter().enumerate() {
            if choice >> (i % 9) & 1 == 1 {
                choices.delete.insert(*id);
            }
        }
        (decided.decide(&choices, &joined.ours, &joined.theirs, dot)).unwrap();
        let mut decided = self.saved(&joined, &decided, &copy, theirs).index;
        if copy.in_folder {
            decided.stamps.saw(dot);
            let old = &pages_of(&joined.ours) | &pages_of(&joined.theirs);
            self.write_settled(&mut decided, dot, &old);
        }
        // As if it was saved twice. What the first save writes is given up
        // then, but nobody else ever sees it.
        self.changed(k, &saved, decided, fails);
    }

    /// `merged` as it is once its contents are written.
    fn saved(&mut self, joined: &Joined, merged: &Merged, ours: &Saved, theirs: &Saved) -> Saved {
        let mut entries = merged.entries.clone();
        for (at, (e, (side, pos))) in entries.iter_mut().zip(&merged.from).enumerate() {
            let from = match side {
                Side::Ours => &joined.ours.entries[*pos],
                Side::Theirs => &joined.theirs.entries[*pos],
            };
            assert_eq!((from.kind, value(from)), (e.kind, value(e)));
            assert_eq!(from.pages_id(), e.pages_id());
            if e.kind == EntryKind::File
                && merged.is_written(at, &joined.ours, &joined.theirs, joined.shared)
            {
                self.next += 1;
                rewrite(e, self.next);
            }
        }
        let index = LogicalIndex::new(
            INDEX_VERSION,
            entries,
            merged.tags.clone(),
            merged.stamps.clone(),
        );
        ours.followed_by(index, Some(theirs))
    }

    /// What must hold for a merge of any two or three copies.
    fn check_merge(&mut self, picks: [usize; 3]) {
        let pool: Vec<Saved> = (self.devices.iter().map(|d| &d.copy))
            .chain(&self.snapshots)
            .cloned()
            .collect();
        let [a, b, c] = picks.map(|i| &pool[i % pool.len()]);
        let mut merged = |x: &Saved, y: &Saved| {
            let joined = merge_values(x, y);
            self.saved(&joined, &joined.merged, x, y)
        };
        let is_like = |x: &Saved, y: &Saved| {
            let joined = merge_values(x, y);
            let all = content_stamps(&x.index).collect();
            joined.merged.is_like(&x.index) && places(&joined.ours, &all) == places(&x.index, &all)
        };
        let (ab, ba) = (merged(a, b), merged(b, a));
        assert_eq!(canon(&ab.index), canon(&ba.index), "it matters who merges");
        if a.in_folder && b.in_folder {
            let known = content_stamps(&a.index).chain(content_stamps(&b.index));
            let known = known.collect();
            let (ab, ba) = (places(&ab.index, &known), places(&ba.index, &known));
            assert_eq!(ab, ba, "it matters who chooses the pages");
        }
        assert!(is_like(a, a), "a copy differs from itself");
        assert!(is_like(&ab, b), "merging again changes something");
        assert!(is_like(&ab, a), "merging again changes something");
        let bc = merged(b, c);
        let (left, right) = (merged(&ab, c).index, merged(a, &bc).index);
        // A file may come back in one order and not in the other: if an older
        // Pyxis dropped the stamps, or if the two copies of it that a third
        // device deleted one by one were joined on the way.
        if !self.few_values && !self.old_pyxis {
            assert_eq!(values(&left), values(&right), "the order matters");
            // Two devices may choose the same version of three, and one has
            // it set aside and the other has not. It is there twice then.
            let mut once = BTreeSet::new();
            for v in left.entries.iter().filter_map(value) {
                let first = once.insert(v);
                assert!(first || self.chosen.contains(&v), "a version twice");
            }
        }
    }

    /// Every device merges what every other one has until nothing is new.
    fn sync_all(&mut self, mut order: usize) {
        let n = self.devices.len();
        for _ in 0..3 {
            let mut pairs: Vec<(usize, usize)> = (0..n)
                .flat_map(|a| (0..n).map(move |b| (a, b)))
                .filter(|(a, b)| a != b)
                .collect();
            while !pairs.is_empty() {
                order = order.wrapping_mul(6_364_136_223).wrapping_add(1_013);
                let (a, b) = pairs.swap_remove((order >> 8) % pairs.len());
                let theirs = self.devices[b].copy.clone();
                self.merge(a, &theirs, None, false);
            }
        }
        let end = &self.devices[0].copy.index;
        let all = content_stamps(end).collect();
        let mut in_folder = None;
        for Device { copy, .. } in &self.devices {
            let same = canon(end) == canon(&copy.index);
            assert!(same, "two devices ended up different");
            if copy.in_folder {
                let places = places(&copy.index, &all);
                let first = in_folder.get_or_insert_with(|| places.clone());
                assert_eq!(*first, places, "two devices use different pages");
            }
        }
        let alive = contents(end);
        if self.old_pyxis {
            let alive = values(end);
            for v in &self.written_values {
                let may_be_gone = self.replaced_values.contains(v) || self.maybe_values.contains(v);
                assert!(may_be_gone || alive.contains(v), "a version got lost");
            }
            return;
        }
        for version in &self.written {
            let may_be_gone = self.replaced.contains(version) || self.maybe.contains(version);
            assert!(may_be_gone || alive.contains(version), "a version got lost");
        }
        for version in &alive {
            let came_back = self.replaced.contains(version) && !self.few_values;
            assert!(!came_back, "a replaced version came back");
        }
    }
}

proptest! {
    #![proptest_config(Config { cases: Config::default().cases, failure_persistence: None, ..Config::default() })]

    #[test]
    fn no_version_gets_lost_and_all_devices_end_up_equal(
        devices in 2usize..5,
        few_values in proptest::bool::weighted(0.3),
        in_folder in 0usize..16,
        steps in proptest::collection::vec(step(), 1..60),
        picks in any::<[usize; 3]>(),
        order in any::<usize>(),
    ) {
        let mut world = World::new(devices, few_values, in_folder);
        for step in &steps {
            world.run(step);
        }
        world.check_merge(picks);
        world.sync_all(order);
    }
}

/// No Pyxis writes two records of one folder, but a vault from somewhere else
/// may have them.
#[test]
fn a_folder_of_another_vault_is_added_once() {
    let folder = |id| IndexEntry {
        id,
        kind: EntryKind::Folder,
        name: "album".to_owned(),
        size: 0,
        pages: Vec::new(),
        thumb_size: 0,
        thumb_pages: Vec::new(),
        pages_id: None,
        moves: NO_MOVES,
        about: Default::default(),
    };
    let index = |entries: Vec<IndexEntry>, instance| {
        let page = [PageRef { index: 0, instance }];
        let stamps = Stamps::baseline(&page, &entries, &Tags::new());
        LogicalIndex::new(INDEX_VERSION, entries, Tags::new(), stamps)
    };
    let ours = index(Vec::new(), [1; 16]);
    let theirs = index(vec![folder([3; 16]), folder([4; 16])], [2; 16]);
    let dot = Dot {
        writer: [5; 16],
        count: 1,
    };
    let merged = add_all(&ours, &theirs, dot, &mut |_, _| Ok(true)).unwrap();
    assert_eq!(merged.entries.len(), 1);
}
