//! The merge rule, tried on random histories of several devices: no version
//! gets lost, nothing deleted comes back, and all devices end up equal.

use super::*;
use crate::container::{INDEX_VERSION, PageRef};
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

fn merge_values(ours: &LogicalIndex, theirs: &LogicalIndex) -> Merged {
    let value_at = |(side, pos): At| match side {
        Side::Ours => value(&ours.entries[pos]),
        Side::Theirs => value(&theirs.entries[pos]),
    };
    let mut same = |x: At, y: At| Ok(value_at(x) == value_at(y));
    merge(ours, theirs, &mut same).unwrap()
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

/// A stamp alone is not enough: one change can save several files.
type Version = (Dot, Option<u32>);

fn contents(index: &LogicalIndex) -> BTreeSet<Version> {
    let entries = index.entries.iter().zip(&index.stamps.entries);
    entries
        .filter(|(e, _)| e.kind == EntryKind::File)
        .map(|(e, s)| (s.content, value(e)))
        .collect()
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
    index: LogicalIndex,
    writer: WriterId,
    count: u32,
}

#[derive(Default)]
struct World {
    devices: Vec<Device>,
    /// Backups, and versions that a failed save left on some other device.
    snapshots: Vec<LogicalIndex>,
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

const NAMES: [&str; 10] = [
    "a", "b", "c", "d", "d/a", "d/b", "d/a/c", "a.txt", "d/a.txt", "d.txt",
];
const TAGS: [&str; 4] = ["x", "X", "y", "z"];

impl World {
    fn new(devices: usize, few_values: bool) -> World {
        let mut world = World {
            few_values,
            ..World::default()
        };
        for _ in 0..devices {
            let writer = world.id();
            world.devices.push(Device {
                index: LogicalIndex::new(INDEX_VERSION, Vec::new(), Tags::new(), Stamps::default()),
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
        let old = self.devices[k].index.clone();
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
                });
            }
            Act::Edit | Act::SaveWithOldPyxis => {
                if !files.is_empty() {
                    entries[files[step.a % files.len()]].pages = self.new_pages(step.b);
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
            Act::Backup => return self.snapshots.push(old),
            Act::MergeBackup | Act::Merge | Act::MergeAndDecide => {
                let from = if step.act == Act::MergeBackup {
                    &self.snapshots
                } else {
                    &self.devices.iter().map(|d| d.index.clone()).collect()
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
            if self.few_values {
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
        let new = LogicalIndex::new(INDEX_VERSION, entries, tags, stamps);
        self.changed(k, &old, new, step.fails);
    }

    /// The user of device `k` changed `old` into `new`.
    fn changed(&mut self, k: usize, old: &LogicalIndex, new: LogicalIndex, fails: bool) {
        assert_sound(&new);
        let after = contents(&new);
        let before = contents(old);
        let gone = before.difference(&after);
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
                self.snapshots.push(new);
            }
            return;
        }
        let seen = new.stamps.writers.iter().find(|w| w.id == device.writer);
        device.count = seen.map_or(device.count, |w| w.last);
        self.replaced.extend(gone);
        self.replaced_values.extend(gone_values);
        self.written.extend(after);
        self.written_values.extend(values(&new));
        device.index = new;
    }

    /// Device `k` merges `theirs` into its copy.
    fn merge(
        &mut self,
        k: usize,
        theirs: &LogicalIndex,
        decide: Option<(usize, Dot)>,
        fails: bool,
    ) {
        let ours = self.devices[k].index.clone();
        let merged = merge_values(&ours, theirs);
        assert!(self.old_pyxis || merged.unsure.is_empty());
        let plain = self.saved(&merged, &ours, theirs);
        assert_sound(&plain);
        for (id, old) in &merged.joined {
            let value_in = |index: &LogicalIndex, id| value(&index.entries[index.by_id[id]]);
            assert_eq!(value_in(&plain, id), value_in(&ours, old));
            assert!(!plain.by_id.contains_key(old));
        }

        // The same content saved twice became one version.
        let after = contents(&plain);
        let before = &contents(&ours) | &contents(theirs);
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
                self.devices[k].index = plain;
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
        decided.decide(&choices, &ours, theirs, dot).unwrap();
        let decided = self.saved(&decided, &ours, theirs);
        self.changed(k, &plain, decided, fails);
    }

    /// `merged` as it is once its contents are written.
    fn saved(
        &mut self,
        merged: &Merged,
        ours: &LogicalIndex,
        theirs: &LogicalIndex,
    ) -> LogicalIndex {
        let mut entries = merged.entries.clone();
        for (e, (side, pos)) in entries.iter_mut().zip(&merged.from) {
            let from = match side {
                Side::Ours => &ours.entries[*pos],
                Side::Theirs => &theirs.entries[*pos],
            };
            assert_eq!((from.kind, value(from)), (e.kind, value(e)));
            if e.kind == EntryKind::File && (*side == Side::Theirs || from.id != e.id) {
                self.next += 1;
                e.pages = page(value(e).unwrap(), self.next);
            }
        }
        LogicalIndex::new(
            INDEX_VERSION,
            entries,
            merged.tags.clone(),
            merged.stamps.clone(),
        )
    }

    /// What must hold for a merge of any two or three copies.
    fn check_merge(&mut self, picks: [usize; 3]) {
        let pool: Vec<LogicalIndex> = (self.devices.iter().map(|d| &d.index))
            .chain(&self.snapshots)
            .cloned()
            .collect();
        let [a, b, c] = picks.map(|i| &pool[i % pool.len()]);
        let mut merged = |x: &LogicalIndex, y: &LogicalIndex| {
            let merged = merge_values(x, y);
            self.saved(&merged, x, y)
        };
        let ab = merged(a, b);
        assert_eq!(canon(&ab), canon(&merged(b, a)), "it matters who merges");
        assert!(merge_values(a, a).is_like(a), "a copy differs from itself");
        assert!(
            merge_values(&ab, b).is_like(&ab),
            "merging again changes something"
        );
        assert!(
            merge_values(&ab, a).is_like(&ab),
            "merging again changes something"
        );
        let bc = merged(b, c);
        let (left, right) = (merged(&ab, c), merged(a, &bc));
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
                let theirs = self.devices[b].index.clone();
                self.merge(a, &theirs, None, false);
            }
        }
        let first = canon(&self.devices[0].index);
        for d in &self.devices {
            assert_eq!(first, canon(&d.index), "two devices ended up different");
        }
        let alive = contents(&self.devices[0].index);
        if self.old_pyxis {
            let alive = values(&self.devices[0].index);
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
        steps in proptest::collection::vec(step(), 1..60),
        picks in any::<[usize; 3]>(),
        order in any::<usize>(),
    ) {
        let mut world = World::new(devices, few_values);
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
