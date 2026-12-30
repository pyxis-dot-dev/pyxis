//! Change stamps: every way to change a container stamps exactly what it
//! changed, and nothing else touches or loses a stamp. See `stamps.rs`.

use super::stamps::{Dot, EntryStamp, SeenWriter, Stamps, Writer, WriterId};
use super::*;
use crate::rekey::{RekeyObserver, RekeyOptions};
use crate::store;
use crate::tags::{Tags, tag_key};
use crate::vault::{Algorithm, unlock};
use proptest::prelude::*;
use proptest::test_runner::Config;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

const PW: &[u8] = b"testpass";
const PAGE: u32 = 1024;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pyxis-container-stamps-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn vault(&self) -> PathBuf {
        self.0.join("vault")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create(dir: &Path, pages: u32) -> (VaultLock, Container) {
    let (_h, _k, lock, c) =
        Container::create_for_tests(dir, PW, Algorithm::XChaCha20Poly1305, PAGE, pages).unwrap();
    (lock, c)
}

fn open(dir: &Path) -> (VaultLock, Container) {
    let (lock, header) = store::open_exclusive(dir).unwrap();
    let c = Container::open(dir, unlock(&header, PW).unwrap(), &lock).unwrap();
    (lock, c)
}

/// The same vault on another device.
fn copy_folder(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for file in [HEADER_FILE, CONTAINER_FILE] {
        fs::copy(from.join(file), to.join(file)).unwrap();
    }
}

fn stamp_of<'a>(c: &'a Container, id: &EntryId) -> &'a EntryStamp {
    &c.index.stamps.entries[c.index.by_id[id]]
}

fn last_seen(stamps: &Stamps, id: &WriterId) -> Option<u32> {
    stamps.writers.iter().find(|w| w.id == *id).map(|w| w.last)
}

/// What must hold for any index: every entry is stamped, and no stamp is
/// newer than what the index says it has seen.
fn assert_sound(index: &LogicalIndex) {
    assert!(index.stamps_section.is_none(), "only kept while saving");
    assert_eq!(index.stamps.entries.len(), index.entries.len());
    for (e, s) in index.entries.iter().zip(&index.stamps.entries) {
        assert_eq!(s.tags.len(), index.tags.get(&e.id).len());
        for dot in [&s.content, &s.name].into_iter().chain(&s.tags) {
            let last = last_seen(&index.stamps, &dot.writer);
            assert!(dot.count >= 1 && last.is_some_and(|last| dot.count <= last));
        }
    }
}

fn assert_same_stamps(a: &Stamps, b: &Stamps) {
    assert!(a.writers == b.writers, "{:?} {:?}", a.writers, b.writers);
    assert!(a.entries == b.entries, "entry stamps differ");
}

fn index_page(instance: [u8; 16]) -> [PageRef; 1] {
    [PageRef { index: 0, instance }]
}

fn without_stamps(c: &mut Container, lock: &VaultLock) {
    c.rewrite_as_old_version_for_test(lock, INDEX_VERSION)
        .unwrap();
}

#[derive(Debug, Clone)]
enum Op {
    Add,
    Batch(usize),
    Stream { replace: Option<usize> },
    Mkdir,
    Replace(usize),
    Rename(usize),
    MoveFolder,
    Copy(usize),
    Delete(usize),
    ReplaceByRename(usize, usize),
    Tag(usize, u8),
    Untag(usize, u8),
    RenameTag(u8, u8),
    Thumb(usize),
    Thumbs,
    Grow,
    Compact,
    Rekey,
    Reopen,
    Failed(usize),
}

fn op() -> impl Strategy<Value = Op> {
    let i = || 0usize..1000;
    prop_oneof![
        3 => Just(Op::Add),
        2 => (1usize..4).prop_map(Op::Batch),
        2 => proptest::option::of(i()).prop_map(|replace| Op::Stream { replace }),
        1 => Just(Op::Mkdir),
        3 => i().prop_map(Op::Replace),
        3 => i().prop_map(Op::Rename),
        1 => Just(Op::MoveFolder),
        2 => i().prop_map(Op::Copy),
        2 => i().prop_map(Op::Delete),
        1 => (i(), i()).prop_map(|(a, b)| Op::ReplaceByRename(a, b)),
        3 => (i(), 0u8..3).prop_map(|(i, t)| Op::Tag(i, t)),
        2 => (i(), 0u8..3).prop_map(|(i, t)| Op::Untag(i, t)),
        1 => (0u8..3, 0u8..3).prop_map(|(a, b)| Op::RenameTag(a, b)),
        1 => i().prop_map(Op::Thumb),
        1 => Just(Op::Thumbs),
        1 => Just(Op::Grow),
        1 => Just(Op::Compact),
        1 => Just(Op::Rekey),
        1 => Just(Op::Reopen),
        1 => i().prop_map(Op::Failed),
    ]
}

/// What the stamps should be, worked out from the operations alone.
#[derive(Clone)]
struct Expected {
    name: String,
    is_file: bool,
    content: Dot,
    name_dot: Dot,
    tags: BTreeMap<String, Dot>,
}

struct Batch(Vec<(String, Vec<u8>)>);

impl BatchAddSource for Batch {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn name(&self, i: usize) -> &str {
        &self.0[i].0
    }
    fn size(&self, i: usize) -> u64 {
        self.0[i].1.len() as u64
    }
    fn stopped(&self) -> bool {
        false
    }
    fn open_reader(&mut self, i: usize) -> Result<Box<dyn Read + '_>, String> {
        Ok(Box::new(self.0[i].1.as_slice()))
    }
}

struct Quiet;
impl RekeyObserver for Quiet {}

fn tag_name(t: u8) -> String {
    format!("tag{t}")
}

struct World {
    dir: PathBuf,
    lock: Option<VaultLock>,
    c: Option<Container>,
    model: BTreeMap<EntryId, Expected>,
    seen: BTreeMap<WriterId, u32>,
    n: u32,
    in_packs: bool,
}

impl World {
    fn new(dir: PathBuf, in_packs: bool) -> World {
        let (lock, mut c) = if in_packs {
            let new =
                Container::create_packs_for_tests(&dir, PW, Algorithm::Aes256Gcm, PAGE, false)
                    .unwrap();
            (new.2, new.3)
        } else {
            create(&dir, 64)
        };
        c.set_auto_grow(true);
        // In a pack vault every save has a stamp, the first one too.
        let seen = (c.index.stamps.writers.iter())
            .map(|w| (w.id, w.last))
            .collect();
        World {
            dir,
            lock: Some(lock),
            c: Some(c),
            model: BTreeMap::new(),
            seen,
            n: 0,
            in_packs,
        }
    }

    fn reopen(&mut self) {
        self.c = None;
        self.lock = None;
        let (lock, mut c) = open(&self.dir);
        c.set_auto_grow(true);
        self.lock = Some(lock);
        self.c = Some(c);
    }

    fn fresh_name(&mut self) -> String {
        self.n += 1;
        let folder = ["", "a/", "b/"][self.n as usize % 3];
        format!("{folder}file {}", self.n)
    }

    /// Some content of its own; empty files too.
    fn bytes(&mut self) -> Vec<u8> {
        self.n += 1;
        vec![self.n as u8; (self.n as usize * 397) % 2500]
    }

    fn pick(&self, i: usize, file: bool) -> Option<EntryId> {
        let ids: Vec<_> = self
            .model
            .iter()
            .filter(|(_, e)| e.is_file || !file)
            .map(|(id, _)| *id)
            .collect();
        (!ids.is_empty()).then(|| ids[i % ids.len()])
    }

    fn added(&mut self, id: EntryId, name: String, is_file: bool, dot: Dot) {
        self.model.insert(
            id,
            Expected {
                name,
                is_file,
                content: dot,
                name_dot: dot,
                tags: BTreeMap::new(),
            },
        );
    }

    fn renamed(&mut self, id: &EntryId, name: String, dot: Dot) {
        let e = self.model.get_mut(id).unwrap();
        e.name = name;
        e.name_dot = dot;
    }

    /// Runs one operation, and does to the model what it should do.
    fn run(&mut self, op: &Op) {
        let dot = self.c.as_ref().unwrap().writer.next();
        let lock = self.lock.take().unwrap();
        let mut c = self.c.take().unwrap();
        let mut stamped = true;
        let generation = c.generation();
        let in_packs = self.in_packs;
        match *op {
            Op::Add => {
                let (name, data) = (self.fresh_name(), self.bytes());
                let id = c.add(&lock, &name, &data).unwrap();
                self.added(id, name, true, dot);
            }
            Op::Batch(n) => {
                let items: Vec<_> = (0..n).map(|_| (self.fresh_name(), self.bytes())).collect();
                let out = c.add_batch(&lock, &mut Batch(items.clone())).unwrap();
                assert!(out.error.is_none());
                for (status, (name, _)) in out.statuses.iter().zip(items) {
                    let BatchAddStatus::Added(id) = status else {
                        panic!("not added");
                    };
                    // It may have needed a second commit, so a second stamp.
                    let dot = stamp_of(&c, id).content;
                    assert_eq!(dot.writer, c.writer.next().writer);
                    self.added(*id, name, true, dot);
                }
            }
            Op::Stream { replace } => {
                let old = replace.and_then(|i| self.pick(i, true));
                let name = match &old {
                    Some(id) => self.model.remove(id).unwrap().name,
                    None => self.fresh_name(),
                };
                let data = self.bytes();
                let sid = c.stream_begin(&lock, &name, old.as_ref()).unwrap();
                for part in data.chunks(700) {
                    c.stream_write(&lock, sid, part).unwrap();
                }
                let id = c.stream_finish(&lock, sid).unwrap();
                self.added(id, name, true, dot);
            }
            Op::Mkdir => {
                let name = self.fresh_name();
                let id = c.mkdir(&lock, &name).unwrap();
                self.added(id, name, false, dot);
            }
            Op::Replace(i) => {
                let mut data = self.bytes();
                data.push(0); // never the same as an empty file
                if let Some(id) = self.pick(i, true) {
                    c.replace_content(&lock, &id, &data).unwrap();
                    let e = self.model.get_mut(&id).unwrap();
                    e.content = dot;
                } else {
                    stamped = false;
                }
            }
            Op::Rename(i) => {
                let name = self.fresh_name();
                if let Some(id) = self.pick(i, true) {
                    c.rename(&lock, &id, &name).unwrap();
                    self.renamed(&id, name, dot);
                } else {
                    stamped = false;
                }
            }
            Op::MoveFolder => {
                self.n += 1;
                let to = format!("a/moved {}", self.n);
                let moves: Vec<_> = self
                    .model
                    .iter()
                    .filter_map(|(id, e)| {
                        let rest = e.name.strip_prefix("b/")?;
                        Some((*id, format!("{to}/{rest}")))
                    })
                    .collect();
                c.rename_entries(&lock, &moves).unwrap();
                stamped = !moves.is_empty();
                for (id, name) in moves {
                    self.renamed(&id, name, dot);
                }
            }
            Op::Copy(i) => {
                let name = self.fresh_name();
                if let Some(src) = self.pick(i, true) {
                    let id = c.copy(&lock, &src, &name).unwrap();
                    self.added(id, name, true, dot);
                    let tags = self.model[&src].tags.keys().map(|t| (t.clone(), dot));
                    self.model.get_mut(&id).unwrap().tags = tags.collect();
                } else {
                    stamped = false;
                }
            }
            Op::Delete(i) => match self.pick(i, false) {
                Some(id) => {
                    c.delete(&lock, &id).unwrap();
                    self.model.remove(&id);
                }
                None => stamped = false,
            },
            Op::ReplaceByRename(a, b) => match (self.pick(a, true), self.pick(b, true)) {
                (Some(a), Some(b)) if a != b => {
                    let name = self.model.remove(&b).unwrap().name;
                    let changes = ContainerChanges {
                        renames: vec![(a, name.clone())],
                        deletes: vec![b],
                        ..ContainerChanges::default()
                    };
                    c.apply_changes(&lock, changes).unwrap();
                    self.renamed(&a, name, dot);
                }
                _ => stamped = false,
            },
            Op::Tag(i, t) => match self.pick(i, false) {
                Some(id) => {
                    c.update_tags(&lock, |tags| tags.add(&[id], &tag_name(t)))
                        .unwrap();
                    let tags = &mut self.model.get_mut(&id).unwrap().tags;
                    stamped = !tags.contains_key(&tag_name(t));
                    tags.entry(tag_name(t)).or_insert(dot);
                }
                None => stamped = false,
            },
            Op::Untag(i, t) => match self.pick(i, false) {
                Some(id) => {
                    c.update_tags(&lock, |tags| tags.remove(&[id], &tag_name(t)))
                        .unwrap();
                    let tags = &mut self.model.get_mut(&id).unwrap().tags;
                    stamped = tags.remove(&tag_name(t)).is_some();
                }
                None => stamped = false,
            },
            Op::RenameTag(from, to) => {
                let (from, to) = (tag_name(from), tag_name(to));
                let done = c.update_tags(&lock, |tags| tags.rename(&from, &to));
                stamped = done.is_ok() && from != to;
                if stamped {
                    for e in self.model.values_mut() {
                        if e.tags.remove(&from).is_some() {
                            e.tags.entry(to.clone()).or_insert(dot);
                        }
                    }
                }
            }
            Op::Thumb(i) => {
                if let Some(id) = self.pick(i, true) {
                    c.set_thumbnail(&lock, &id, &[7; 1200]).unwrap();
                }
                stamped = false;
            }
            Op::Thumbs => {
                let items: Vec<_> = self.model.keys().map(|id| (*id, vec![8; 90])).collect();
                c.try_set_thumbnails(&lock, &items).unwrap();
                stamped = false;
            }
            Op::Grow | Op::Compact if in_packs => {
                assert!(c.grow(&lock).is_err() && c.compact(&lock).unwrap().is_none());
                stamped = false;
            }
            Op::Grow => {
                c.grow(&lock).unwrap();
                stamped = false;
            }
            Op::Compact => {
                // Pages of the last change that are still kept can be in
                // the way: refused, not stamped either.
                match c.compact(&lock) {
                    Ok(_) | Err(ContainerError::InvalidInput(_)) => {}
                    Err(e) => panic!("{e}"),
                }
                stamped = false;
            }
            Op::Failed(i) if in_packs => {
                if let Some(id) = self.pick(i, false) {
                    let crash = CrashAt::BeforeSuperblock;
                    let err = c.delete_crashing(&lock, &id, crash).unwrap_err();
                    assert!(matches!(err, ContainerError::SimulatedCrash));
                }
                stamped = false;
            }
            Op::Failed(i) => {
                // The superblock may have reached the disk, so another
                // writer takes over although nothing changed here.
                if let Some(id) = self.pick(i, false) {
                    let crash = CrashAt::SuperblockNotConfirmed;
                    let err = c.delete_crashing(&lock, &id, crash).unwrap_err();
                    assert!(matches!(err, ContainerError::SimulatedCrash));
                    assert_ne!(c.writer.next().writer, dot.writer);
                }
                self.lock = Some(lock);
                self.c = Some(c);
                self.check();
                // Until another change is saved, the next start may find the
                // failed one.
                return self.run(&Op::Mkdir);
            }
            Op::Rekey | Op::Reopen => {
                drop(c);
                if matches!(op, Op::Rekey) {
                    let options = RekeyOptions::default();
                    let done =
                        rekey::rekey_container(&self.dir, PW, &options, &mut Quiet, None, &lock);
                    assert_eq!(done.is_ok(), !in_packs);
                }
                drop(lock);
                self.reopen();
                assert_ne!(self.c.as_ref().unwrap().writer.next().writer, dot.writer);
                return;
            }
        }
        if stamped || in_packs && c.generation() != generation {
            let used = c.writer.next().count - 1;
            assert!(used >= dot.count);
            self.seen.insert(dot.writer, used);
        } else {
            assert_eq!(c.writer.next(), dot, "a stamp was used for {op:?}");
        }
        self.lock = Some(lock);
        self.c = Some(c);
    }

    fn check(&self) {
        let index = &self.c.as_ref().unwrap().index;
        assert_sound(index);
        assert_eq!(index.entries.len(), self.model.len());
        for (id, want) in &self.model {
            let got = stamp_of(self.c.as_ref().unwrap(), id);
            assert_eq!(index.entries[index.by_id[id]].name, want.name);
            assert_eq!(got.content, want.content, "content of {}", want.name);
            assert_eq!(got.name, want.name_dot, "name of {}", want.name);
            assert!(got.saved_at > 1_700_000_000);
            let tags = index.tags.get(id).iter().cloned();
            let tags: BTreeMap<_, _> = tags.zip(got.tags.iter().copied()).collect();
            assert_eq!(tags, want.tags, "tags of {}", want.name);
        }
        let seen: BTreeMap<_, _> = index
            .stamps
            .writers
            .iter()
            .map(|w| (w.id, w.last))
            .collect();
        assert_eq!(seen, self.seen);
        assert!(index.stamps.writers.iter().all(|w| !w.baseline));
    }
}

proptest! {
    #![proptest_config(Config { cases: 48, failure_persistence: None, ..Config::default() })]

    /// Every way to change a container, in any order: exactly the changed
    /// things get the change's stamp, and the next start reads back the same.
    #[test]
    fn every_change_is_stamped_and_nothing_else_is(
        ops in proptest::collection::vec(op(), 1..30),
        in_packs in any::<bool>(),
    ) {
        let scratch = Scratch::new();
        let mut world = World::new(scratch.vault(), in_packs);
        for op in &ops {
            world.run(op);
            world.check();
        }
        let live = world.c.as_ref().unwrap().index.stamps.clone();
        world.reopen();
        world.check();
        assert_same_stamps(&world.c.as_ref().unwrap().index.stamps, &live);
    }

    /// The stamps section can hold anything; reading it gives sound stamps
    /// or none.
    #[test]
    fn a_damaged_section_gives_sound_stamps_or_none(
        at in any::<proptest::sample::Index>(),
        with in proptest::collection::vec(any::<u8>(), 1..6),
        cut in proptest::option::of(any::<proptest::sample::Index>()),
    ) {
        let index = sample_index();
        let mut section = index.stamps.encode(&index.entries, &index.tags).unwrap().to_vec();
        let at = at.index(section.len());
        for (byte, new) in section[at..].iter_mut().zip(with) {
            *byte = new;
        }
        if let Some(cut) = cut {
            section.truncate(cut.index(section.len()));
        }
        if let Some(stamps) = Stamps::decode(&section, &index.entries, &index.tags) {
            let read = LogicalIndex::new(
                INDEX_VERSION,
                index.entries.clone(),
                index.tags.clone(),
                stamps,
            );
            assert_sound(&read);
        }
    }
}

/// Three entries with tags, a rename and two writers. Not on disk.
fn sample_index() -> LogicalIndex {
    let entry = |n: u8, name: &str| IndexEntry {
        id: [n; 16],
        kind: EntryKind::Folder,
        name: name.to_owned(),
        size: 0,
        pages: Vec::new(),
        thumb_size: 0,
        thumb_pages: Vec::new(),
        pages_id: None,
        moves: NO_MOVES,
        about: Default::default(),
    };
    let mut tags = Tags::new();
    tags.add(&[[1; 16], [3; 16]], "beach").unwrap();
    tags.add(&[[1; 16]], "2026").unwrap();
    let entries = vec![entry(1, "one"), entry(2, "two"), entry(3, "three")];
    let stamps = Stamps::baseline(&index_page([9; 16]), &entries, &tags);
    let before = LogicalIndex::new(INDEX_VERSION, entries.clone(), tags.clone(), stamps);
    let mut entries = entries;
    entries[1].name = "zwei".to_owned();
    let stamps = Stamps::after_change(&before, &entries, &tags, Writer::new().next());
    LogicalIndex::new(INDEX_VERSION, entries, tags, stamps)
}

#[test]
fn the_section_reads_back_as_it_was_written() {
    let index = sample_index();
    let section = index.stamps.encode(&index.entries, &index.tags).unwrap();
    let read = Stamps::decode(&section, &index.entries, &index.tags).unwrap();
    assert_same_stamps(&read, &index.stamps);

    // Format numbers we do not know, leftover bytes, or stamps for other
    // entries are not read as something else.
    let mut newer = section.to_vec();
    newer[0] += 1;
    assert!(Stamps::decode(&newer, &index.entries, &index.tags).is_none());
    let mut longer = section.to_vec();
    longer.push(0);
    assert!(Stamps::decode(&longer, &index.entries, &index.tags).is_none());
    assert!(Stamps::decode(&section, &index.entries[..2], &index.tags).is_none());
    assert!(Stamps::decode(&section, &index.entries, &Tags::new()).is_none());
}

/// Byte by byte what docs/FORMAT.md §4.4 says. Change both or neither.
#[test]
fn the_section_is_laid_out_as_documented() {
    let mut index = sample_index();
    index.stamps.writers[1].id = [7; 16];
    index.stamps.writers[1].last = 5;
    let renamed = &mut index.stamps.entries[1];
    renamed.name = Dot {
        writer: [7; 16],
        count: 5,
    };
    renamed.saved_at = 0x0102;

    let (none, first) = ([0; 8], [0, 0, 0, 0, 1, 0, 0, 0]);
    let want: [&[u8]; 24] = [
        &[1],
        &[2, 0, 0, 0],
        &[9; 16],
        &[1],
        &[1, 0, 0, 0],
        &[7; 16],
        &[0],
        &[5, 0, 0, 0],
        &[3, 0, 0, 0],
        // "one", with two tags
        &none,
        &first,
        &first,
        &[2],
        &first,
        &first,
        // renamed to "zwei"
        &[2, 1, 0, 0, 0, 0, 0, 0],
        &first,
        &[1, 0, 0, 0, 5, 0, 0, 0],
        &[0],
        // "three", with one tag
        &none,
        &first,
        &first,
        &[1],
        &first,
    ];
    let section = index.stamps.encode(&index.entries, &index.tags).unwrap();
    assert_eq!(*section, want.concat());

    let doc = include_str!("../../../../docs/FORMAT.md");
    assert_eq!(INDEX_SECTION_STAMPS, 2);
    assert!(doc.contains("### 4.4 Change stamps (index section `2`, optional)"));
    assert!(doc.contains("section format 1 (u8)"));
    assert!(doc.contains("At most 100,000 writers are kept"));
}

#[test]
fn the_size_of_an_index_is_known_before_files_are_added() {
    let scratch = Scratch::new();
    let (lock, mut c) = create(&scratch.vault(), 64);
    c.mkdir(&lock, "folder").unwrap();
    without_stamps(&mut c, &lock);
    // By a new writer, then by one that is in the list already.
    for name in ["first file", "2"] {
        let size = IndexSize::after_change_by(&c.index, &c.writer)
            .unwrap()
            .plus_new_file(name.len(), 3, 0);
        let data = vec![1; data_room(PAGE) * 2 + 1];
        c.add(&lock, name, &data).unwrap();
        let saved =
            IndexSize::of(&c.index.moved(&c.params, c.index.entries.clone()).unwrap()).unwrap();
        assert_eq!((size.plain, size.stamps), (saved.plain, saved.stamps));
    }
}

#[test]
fn two_devices_name_the_same_old_commit_the_same() {
    let scratch = Scratch::new();
    let (here, there) = (scratch.vault(), scratch.0.join("there"));
    let (lock, mut c) = create(&here, 64);
    let shared = c.add(&lock, "shared", b"both have it").unwrap();
    without_stamps(&mut c, &lock);
    drop((c, lock));
    copy_folder(&here, &there);

    let (lock_a, mut a) = open(&here);
    let (lock_b, mut b) = open(&there);
    let baseline = a.index.stamps.clone();
    assert_same_stamps(&baseline, &b.index.stamps);
    assert_eq!(baseline.writers.len(), 1);
    assert!(baseline.writers[0].baseline);
    assert_eq!(stamp_of(&a, &shared).saved_at, 0, "unknown");

    // Each changes something else. Both still agree on the shared file, and
    // each knows it has not seen what the other did.
    let only_a = a.add(&lock_a, "from a", b"a").unwrap();
    let only_b = b.add(&lock_b, "from b", b"b").unwrap();
    drop((a, lock_a, b, lock_b));
    let (_la, a) = open(&here);
    let (_lb, b) = open(&there);
    let stamp = |c: &Container, id| stamp_of(c, id).content;
    assert_eq!(stamp(&a, &shared), stamp(&b, &shared));
    assert_eq!(last_seen(&b.index.stamps, &stamp(&a, &only_a).writer), None);
    assert_eq!(last_seen(&a.index.stamps, &stamp(&b, &only_b).writer), None);
}

#[test]
fn a_save_by_an_older_pyxis_starts_a_new_baseline() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (mut lock, mut c) = create(&dir, 64);
    let id = c.add(&lock, "a", b"a").unwrap();
    let before = c.index.stamps.clone();
    for version in [INDEX_VERSION_V2, INDEX_VERSION] {
        c.rewrite_as_old_version_for_test(&lock, version).unwrap();
        // What is in memory is what the next start reads.
        let live = c.index.stamps.clone();
        assert_sound(&c.index);
        assert!(live.writers.iter().all(|w| !before.writers.contains(w)));
        assert!(live.writers.len() == 1 && live.writers[0].baseline);
        drop((c, lock));
        let (l, reopened) = open(&dir);
        assert_same_stamps(&reopened.index.stamps, &live);
        (c, lock) = (reopened, l);
    }
    // A change after that is stamped as usual, and only it.
    let baseline = stamp_of(&c, &id).content;
    c.rename(&lock, &id, "b").unwrap();
    let stamp = stamp_of(&c, &id);
    assert_eq!(stamp.content, baseline);
    assert_eq!(stamp.name.writer, c.writer.next().writer);
}

/// A failed commit may be on the disk all the same, and a sync client may
/// take it to the other device. If this copy went on as if it had seen that
/// change, a merge would find each side's version replaced by the other.
#[test]
fn a_copy_does_not_claim_a_change_that_failed_here() {
    let scratch = Scratch::new();
    let (dir, copy) = (scratch.vault(), scratch.0.join("copy"));
    let (lock, mut c) = create(&dir, 64);
    let thesis = c.add(&lock, "thesis", b"old").unwrap();
    let other = c.add(&lock, "other", b"x").unwrap();
    let saved = c.writer.next();

    let crash = CrashAt::SuperblockNotConfirmed;
    let data = &mut b"new".as_slice();
    c.replace_content_crashing(&lock, &thesis, data, crash)
        .unwrap_err();
    copy_folder(&dir, &copy);
    c.rename(&lock, &other, "y").unwrap();

    let (_l, theirs) = open(&copy);
    let failed = stamp_of(&theirs, &thesis).content;
    assert_eq!(failed, saved);
    assert_eq!(last_seen(&c.index.stamps, &failed.writer), Some(2));
    // They did see the version we still have.
    let ours = stamp_of(&c, &thesis).content;
    assert!(last_seen(&theirs.index.stamps, &ours.writer) >= Some(ours.count));
    assert_ne!(stamp_of(&c, &other).name.writer, failed.writer);
    assert_sound(&c.index);
}

/// Fills a vault that must not grow, with names so long that the stamps need
/// an index page of their own.
fn full_vault(dir: &Path) -> (VaultLock, Container, Vec<EntryId>) {
    let (lock, mut c) = create(dir, 8);
    let mut ids = Vec::new();
    for i in 0..5 {
        let name = format!("{i}{}", "n".repeat(99));
        ids.push(c.add(&lock, &name, b"x").unwrap());
    }
    let more = c.add(&lock, "more", b"x").unwrap_err();
    assert!(matches!(more, ContainerError::NeedsGrowth(_)));
    (lock, c, ids)
}

#[test]
fn a_full_vault_gives_up_its_stamps_and_not_the_change() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    // Five files fit, as many as before there were stamps.
    let (lock, c, ids) = full_vault(&dir);
    let size = IndexSize::of(&c.index.moved(&c.params, c.index.entries.clone()).unwrap()).unwrap();
    assert_eq!(size.pages(&c.params).unwrap(), 2);
    assert_eq!(size.without_stamps().pages(&c.params).unwrap(), 1);
    assert!(c.index.stamps.writers[0].baseline);
    drop((c, lock));

    let (lock, mut c) = open(&dir);
    assert_sound(&c.index);
    assert!(c.index.stamps.writers[0].baseline);
    c.rename(&lock, &ids[0], &"m".repeat(100)).unwrap();
    assert_eq!(c.index.stamps.writers.len(), 1);
    drop(c);

    // A rekey cannot grow the vault either.
    let options = RekeyOptions::default();
    rekey::rekey_container(&dir, PW, &options, &mut Quiet, None, &lock).unwrap();
    drop(lock);
    let (lock, mut c) = open(&dir);
    c.rename(&lock, &ids[0], &"k".repeat(100)).unwrap();

    // Stamps come back as soon as there is room.
    c.delete(&lock, &ids[2]).unwrap();
    c.delete(&lock, &ids[3]).unwrap();
    c.delete(&lock, &ids[4]).unwrap();
    assert!(!c.index.stamps.writers.last().unwrap().baseline);
    let live = c.index.stamps.clone();
    drop((c, lock));
    assert_same_stamps(&open(&dir).1.index.stamps, &live);
}

/// A save without stamps forgets what this copy has seen. If the writer went
/// on after it, its next stamp would claim all it had stamped before, and a
/// merge would take those versions, which another copy still has, for
/// replaced.
#[test]
fn a_save_without_stamps_ends_the_writer() {
    let scratch = Scratch::new();
    let (lock, mut c) = create(&scratch.vault(), 8);
    let before = c.writer.next().writer;
    let ids: Vec<_> = (0..5)
        .map(|i| {
            let name = format!("{i}{}", "n".repeat(99));
            c.add(&lock, &name, b"x").unwrap()
        })
        .collect();
    assert!(c.index.stamps.writers[0].baseline);
    for id in &ids[2..] {
        c.delete(&lock, id).unwrap();
    }
    assert!(!c.index.stamps.writers.last().unwrap().baseline);
    assert_eq!(last_seen(&c.index.stamps, &before), None);
}

/// Importing and extracting give up the stamps as adding one file does.
#[test]
fn a_full_vault_takes_as_many_files_whichever_way_they_come() {
    for way in 0..3 {
        let scratch = Scratch::new();
        let (lock, mut c) = create(&scratch.vault(), 8);
        for i in 0..5 {
            let name = format!("{i}{}", "n".repeat(99));
            match way {
                0 => drop(c.add(&lock, &name, b"x").unwrap()),
                1 => {
                    let items = vec![(name, b"x".to_vec())];
                    let out = c.add_batch(&lock, &mut Batch(items)).unwrap();
                    assert!(matches!(out.statuses[0], BatchAddStatus::Added(_)));
                }
                _ => {
                    let sid = c.stream_begin(&lock, &name, None).unwrap();
                    c.stream_write(&lock, sid, b"x").unwrap();
                    c.stream_finish(&lock, sid).unwrap();
                }
            }
        }
        assert!(c.index.stamps.writers[0].baseline);
    }
    // In one batch too, where the last file gives up what the others had.
    let scratch = Scratch::new();
    let (lock, mut c) = create(&scratch.vault(), 8);
    let names = (0..6).map(|i| format!("{i}{}", "n".repeat(99)));
    let items = names.map(|name| (name, b"x".to_vec())).collect();
    let out = c.add_batch(&lock, &mut Batch(items)).unwrap();
    let added = |s: &&BatchAddStatus| matches!(s, BatchAddStatus::Added(_));
    assert_eq!(out.statuses.iter().filter(added).count(), 5);
    assert!(out.error.is_none());
}

/// Small pages: the superblock can list only so many index pages.
#[test]
fn a_directory_that_fills_the_superblock_is_saved_without_stamps() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (lock, mut c) = create(&dir, 256);
    let name =
        |i: usize, c: char| format!("{i:02}{}", c.to_string().repeat(vault::MAX_NAME_LEN - 2));
    let mut ids = Vec::new();
    let full = loop {
        match c.mkdir(&lock, &name(ids.len(), 'n')) {
            Ok(id) => ids.push(id),
            Err(e) => break e,
        }
    };
    assert!(full.to_string().contains("superblock"), "{full}");
    assert!(c.index.stamps.writers[0].baseline);
    let limit = max_index_pages(&c.params);
    let size = IndexSize::of(&c.index).unwrap();
    assert_eq!(size.pages(&c.params).unwrap() as usize, limit);
    drop((c, lock));

    // Everything still works in it.
    let (lock, mut c) = open(&dir);
    c.rename(&lock, &ids[0], &name(99, 'm')).unwrap();
    let report = salvage_to(&mut c, &scratch.0.join("salvaged"), false);
    assert_eq!(report.lost.len(), 0);
    drop(c);
    let options = RekeyOptions::default();
    rekey::rekey_container(&dir, PW, &options, &mut Quiet, None, &lock).unwrap();
    drop(lock);
    let (lock, mut c) = open(&dir);
    assert_sound(&c.index);
    for id in &ids[..5] {
        c.delete(&lock, id).unwrap();
    }
    assert!(!c.index.stamps.writers.last().unwrap().baseline);
    // The free map of a larger vault leaves the list less room.
    c.grow(&lock).unwrap();
    assert_sound(&c.index);
}

/// The vault has to grow for its stamps, and while it does, a sync client
/// writes another version into the file. Nothing may be written after that,
/// also not the smaller change that would fit without growing.
#[test]
fn a_change_does_not_go_on_in_a_file_that_was_replaced() {
    let scratch = Scratch::new();
    let (dir, there) = (scratch.vault(), scratch.0.join("there"));
    let (lock, c, ids) = full_vault(&dir);
    drop((c, lock));
    copy_folder(&dir, &there);
    let (lock_b, mut b) = open(&there);
    b.rename(&lock_b, &ids[1], "theirs").unwrap();
    drop((b, lock_b));
    let theirs = fs::read(there.join(CONTAINER_FILE)).unwrap();

    let (lock, mut c) = open(&dir);
    c.set_auto_grow(true);
    let (path, bytes) = (dir.join(CONTAINER_FILE), theirs.clone());
    c.set_grow_progress(Some(std::sync::Arc::new(move |p| {
        if p.syncing {
            let mut file = OpenOptions::new().write(true).open(&path).unwrap();
            write_at(&mut file, 0, &bytes).unwrap();
        }
    })));
    let err = c.rename(&lock, &ids[0], &"m".repeat(100)).unwrap_err();
    assert!(matches!(err, ContainerError::ChangedOnDisk), "{err}");
    let now = fs::read(dir.join(CONTAINER_FILE)).unwrap();
    assert!(now[..theirs.len()] == theirs, "their version was damaged");
}

#[test]
fn a_full_vault_grows_for_its_stamps_if_it_may() {
    let scratch = Scratch::new();
    let (lock, mut c, ids) = full_vault(&scratch.vault());
    c.set_auto_grow(true);
    c.rename(&lock, &ids[0], &"m".repeat(100)).unwrap();
    assert!(c.page_count() > 8);
    assert!(!c.index.stamps.writers.last().unwrap().baseline);
}

/// The grow writes the first stamps, which take a page of their own, and
/// then the file has to fit as well.
#[test]
fn growing_a_vault_without_stamps_leaves_room_for_them() {
    for n_data in 1..6 {
        let scratch = Scratch::new();
        let (lock, mut c, _) = full_vault(&scratch.vault());
        let data = vec![1; data_room(PAGE) * n_data];
        let sizes = [data.len() as u64];
        let asked = c.growth_needed_for_files(&sizes).unwrap().unwrap();
        c.set_auto_grow(true);
        c.add(&lock, "file", &data).unwrap();
        assert_eq!(c.page_count(), asked.proposed_pages);
        assert!(!c.index.stamps.writers.last().unwrap().baseline);
    }
}

#[test]
fn an_index_at_the_size_limit_is_saved_without_stamps() {
    let n = 15_600;
    let entries: Vec<IndexEntry> = (0..n)
        .map(|i| IndexEntry {
            id: {
                let mut id = [0; 16];
                id[..4].copy_from_slice(&u32::to_le_bytes(i));
                id
            },
            kind: EntryKind::Folder,
            name: format!("{i:0width$}", width = vault::MAX_NAME_LEN),
            size: 0,
            pages: Vec::new(),
            thumb_size: 0,
            thumb_pages: Vec::new(),
            pages_id: None,
            moves: NO_MOVES,
            about: Default::default(),
        })
        .collect();
    let stamps = Stamps::baseline(&index_page([1; 16]), &entries, &Tags::new());
    let params = ContainerParams {
        vault_id: [0; 16],
        page_size: 1 << 20,
        page_count: 64,
        layout: Layout::SingleFile,
    };
    let index = LogicalIndex::to_save(&params, entries, Tags::new(), stamps).unwrap();
    let size = IndexSize::of(&index).unwrap();
    assert!(size.plain <= MAX_INDEX_BYTES);
    assert!(size.plus_new_file(0, 0, 0).stamps.is_none());
    assert!(index.stamps_section.is_none());

    let blob = encode_index(&params, 7, &index).unwrap();
    assert_eq!(blob.len(), size.plain);
    let read = decode_index(&params, 7, &index_page([5; 16]), &blob).unwrap();
    assert_eq!(read.stamps.writers[0].id, [5; 16]);
}

#[test]
fn only_writers_without_a_change_in_the_vault_are_forgotten() {
    let dot = |n: u32| {
        let mut writer = [0; 16];
        writer[..4].copy_from_slice(&n.to_le_bytes());
        Dot { writer, count: 1 }
    };
    let mut stamps = sample_index().stamps;
    let stamp = |content, name, tag| EntryStamp {
        saved_at: 0,
        content: dot(content),
        name: dot(name),
        tags: vec![dot(tag)],
    };
    stamps.entries = vec![stamp(0, 1, 2), stamp(9, 9, 102_000)];
    stamps.writers = (0..102_001)
        .map(|n| SeenWriter {
            id: dot(n).writer,
            baseline: n == 5,
            last: 1,
        })
        .collect();
    let all = stamps.writers.clone();
    stamps.forget_old_writers();
    // 100,000 idle ones stay, the newest, and the five that are still needed.
    assert_eq!(stamps.writers.len(), 100_000 + 5);
    let mut kept: Vec<_> = [0, 1, 2, 9].map(|n: usize| all[n].clone()).into();
    kept.extend_from_slice(&all[2_000..]);
    assert_eq!(stamps.writers, kept);
    let again = stamps.clone();
    stamps.forget_old_writers();
    assert_same_stamps(&stamps, &again);
}

fn salvage_to(c: &mut Container, dest: &Path, include_partial: bool) -> SalvageReport {
    let options = SalvageOptions {
        include_partial,
        ..SalvageOptions::default()
    };
    c.salvage(dest, PW, options, &mut |_, _| {}, &|| false)
        .unwrap()
}

#[test]
fn a_complete_salvage_keeps_the_history_and_a_lossy_one_does_not() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (lock, mut c) = create(&dir, 64);
    let folder = c.mkdir(&lock, "folder").unwrap();
    let file = c.add(&lock, "folder/file", b"fine").unwrap();
    let long = c.add(&lock, "long", &[3; 3000]).unwrap();
    c.rename(&lock, &file, "folder/renamed").unwrap();
    c.update_tags(&lock, |tags| tags.add(&[file, folder], "Beach"))
        .unwrap();

    let whole = scratch.0.join("whole");
    salvage_to(&mut c, &whole, false);
    let (_l, salvaged) = open(&whole);
    assert_eq!(salvaged.index.stamps.writers, c.index.stamps.writers);
    for id in [folder, file, long] {
        assert!(stamp_of(&salvaged, &id) == stamp_of(&c, &id));
    }
    assert_eq!(tag_key(&salvaged.tags().get(&file)[0]), "beach");

    // One page of "long" is gone. The copy must not say it has seen the
    // file: a merge would delete the good one on the other device.
    let page = c.data_pages(&long)[1];
    write_at(
        c.disk.file_mut().unwrap(),
        data_offset(PAGE, page) + 40,
        &[0xff; 16],
    )
    .unwrap();
    for partial in [false, true] {
        let lossy = scratch.0.join(format!("lossy-{partial}"));
        let report = salvage_to(&mut c, &lossy, partial);
        assert_eq!(
            report.lost.len() + report.partial_skipped.len(),
            usize::from(!partial)
        );
        let (_l, salvaged) = open(&lossy);
        assert_sound(&salvaged.index);
        assert_eq!(salvaged.index.by_id.contains_key(&long), partial);
        for w in &c.index.stamps.writers {
            assert_eq!(last_seen(&salvaged.index.stamps, &w.id), None);
        }
    }
}

#[test]
fn an_emptied_vault_remembers_its_deletes_through_a_rekey() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (lock, mut c) = create(&dir, 16);
    let id = c.add(&lock, "a", b"a").unwrap();
    c.delete(&lock, &id).unwrap();
    let stamps = c.index.stamps.clone();
    assert_eq!(stamps.writers.len(), 1);
    assert_eq!(stamps.writers[0].last, 2);
    drop(c);
    let options = RekeyOptions::default();
    rekey::rekey_container(&dir, PW, &options, &mut Quiet, None, &lock).unwrap();
    drop(lock);
    let (lock, mut c) = open(&dir);
    assert_same_stamps(&c.index.stamps, &stamps);
    c.add(&lock, "b", b"b").unwrap();
}

#[test]
fn the_room_for_a_new_writer_is_known_before_the_change_is_made() {
    let mut index = sample_index();
    let mut writer = Writer::new();
    for _ in 0..3 {
        let (entries, tags) = (&index.entries, &index.tags);
        let expected = index.stamps.len_after_change_by(&writer, entries, tags);
        index.stamps.saw(writer.next());
        let len = index.stamps.encode(entries, tags).map(|s| s.len());
        assert!(len.is_some() && len == expected);
        // The first change of the next writer needs room, its second none.
        if writer.next().count == 1 {
            writer = writer.after_saving(&index.stamps);
        } else {
            writer = Writer::new();
        }
    }
}

/// Everyone can read the `R` of a superblock. Named after it, a vault from
/// someone else could claim to have seen all the files of this one, and to
/// have deleted them.
#[test]
fn the_name_of_a_baseline_cannot_be_read_without_the_key() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (lock, mut c) = create(&dir, 64);
    c.add(&lock, "a", b"a").unwrap();
    without_stamps(&mut c, &lock);
    let name = c.index.stamps.writers[0].id;
    let raw = fs::read(dir.join(CONTAINER_FILE)).unwrap();
    assert_ne!(name, [0; 16]);
    assert!(!raw.windows(16).any(|bytes| bytes == name));
}
