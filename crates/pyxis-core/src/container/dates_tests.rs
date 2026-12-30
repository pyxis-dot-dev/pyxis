//! Dates stay with their file through everything that can happen to it, and
//! never keep a file out of the vault or an index from being read.

use super::super::merge::{MergeChoices, OtherCopy};
use super::super::*;
use super::*;
use crate::rekey::{RekeyObserver, RekeyOptions};
use crate::store;
use crate::tags::Tags;
use crate::vault::{Algorithm, MAX_NAME_LEN, unlock};
use proptest::prelude::*;
use std::sync::atomic::{AtomicUsize, Ordering};

const PW: &[u8] = b"testpass";
const PAGE: u32 = 1024;
const PACKS: Layout = Layout::Packs { hide_used: false };

const PHOTO: EntryDates = EntryDates {
    modified: Some(1_700_000_000),
    taken: Some(Taken {
        local: 1_699_990_000,
        offset_minutes: Some(-150),
    }),
};
/// A field that this Pyxis does not know.
const NEWER: u16 = 77;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pyxis-container-dates-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.0.join(name)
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

fn add(c: &mut Container, lock: &VaultLock, name: &str, dates: EntryDates) -> EntryId {
    let data = name.as_bytes();
    c.add_with_dates(lock, name, data.len() as u64, dates, &mut { data })
        .unwrap()
}

fn dates_of(c: &Container, name: &str) -> EntryDates {
    let list = c.list();
    list.iter().find(|e| e.name == name).unwrap().dates
}

/// As if a newer Pyxis had noted something. Saved with the next change.
fn note(c: &mut Container, id: &EntryId, value: &[u8]) {
    let at = c.index.by_id[id];
    c.index.entries[at].about.unknown.clear();
    encode_tlv(NEWER, value, &mut c.index.entries[at].about.unknown);
}

fn noted(c: &Container, id: &EntryId) -> Vec<u8> {
    c.index.entries[c.index.by_id[id]].about.unknown.clone()
}

#[test]
fn dates_stay_with_a_file() {
    let scratch = Scratch::new();
    let dir = scratch.dir("vault");
    let (lock, mut c) = create(&dir, 64);
    let id = add(&mut c, &lock, "photo.jpg", PHOTO);
    note(&mut c, &id, b"new");
    let field = noted(&c, &id);
    assert_eq!(field.len(), TLV_HEADER_LEN + 3);
    c.rename(&lock, &id, "album/photo.jpg").unwrap();
    c.set_thumbnail(&lock, &id, b"small").unwrap();
    c.update_tags(&lock, |t| t.add(&[id], "sea")).unwrap();
    let copy = c.copy(&lock, &id, "copy.jpg").unwrap();
    let plain = c.add(&lock, "plain", b"no dates").unwrap();
    drop((c, lock));

    let (lock, mut c) = open(&dir);
    for (name, id) in [("album/photo.jpg", &id), ("copy.jpg", &copy)] {
        assert_eq!(dates_of(&c, name), PHOTO);
        assert_eq!(noted(&c, id), field);
    }
    assert_eq!(dates_of(&c, "plain"), EntryDates::default());
    let saved = c.list().iter().find(|e| e.id == plain).unwrap().saved_at;
    assert!(saved.is_some_and(|secs| secs > 1_700_000_000));

    // Another content: it was changed now. The day it was taken stays, and
    // what is not known here may no longer be true.
    c.replace_content(&lock, &id, b"cropped").unwrap();
    let new = dates_of(&c, "album/photo.jpg");
    assert!(new.modified > PHOTO.modified);
    assert_eq!(new.taken, PHOTO.taken);
    assert!(noted(&c, &id).is_empty());
    assert_eq!(dates_of(&c, "copy.jpg"), PHOTO);
}

struct TwoFiles([EntryDates; 2]);

impl BatchAddSource for TwoFiles {
    fn len(&self) -> usize {
        2
    }
    fn name(&self, i: usize) -> &str {
        ["one", "two"][i]
    }
    fn size(&self, _: usize) -> u64 {
        3
    }
    fn dates(&mut self, i: usize) -> EntryDates {
        self.0[i]
    }
    fn stopped(&self) -> bool {
        false
    }
    fn open_reader(&mut self, i: usize) -> Result<Box<dyn Read + '_>, String> {
        Ok(Box::new([b"one", b"two"][i].as_slice()))
    }
}

#[test]
fn batches_and_streams_store_dates() {
    let scratch = Scratch::new();
    let dir = scratch.dir("vault");
    let (lock, mut c) = create(&dir, 64);
    let only_modified = EntryDates {
        taken: None,
        ..PHOTO
    };
    let batch = c.add_batch(&lock, &mut TwoFiles([PHOTO, only_modified]));
    assert!(batch.unwrap().error.is_none());
    let sid = c
        .stream_begin_with_dates(&lock, "film", PHOTO, None)
        .unwrap();
    c.stream_write(&lock, sid, &[7; 3000]).unwrap();
    c.stream_finish(&lock, sid).unwrap();
    drop((c, lock));
    let (_lock, c) = open(&dir);
    assert_eq!(dates_of(&c, "one"), PHOTO);
    assert_eq!(dates_of(&c, "two"), only_modified);
    assert_eq!(dates_of(&c, "film"), PHOTO);
}

#[test]
fn dates_can_be_filled_in_later() {
    let scratch = Scratch::new();
    let dir = scratch.dir("vault");
    let (lock, mut c) = create(&dir, 64);
    let old = c.add(&lock, "old", b"from before").unwrap();
    let edited = add(&mut c, &lock, "edited", PHOTO);
    let stamps = c.index.stamps.clone();
    let other = EntryDates {
        modified: Some(1),
        taken: None,
    };
    let found = [(old, PHOTO), (edited, other), ([7; 16], PHOTO)];
    assert_eq!(c.fill_in_dates(&lock, &found).unwrap(), 1);
    let generation = c.generation();
    assert_eq!(c.fill_in_dates(&lock, &found).unwrap(), 0);
    assert_eq!(c.generation(), generation, "nothing to save");
    drop((c, lock));
    let (_lock, c) = open(&dir);
    assert_eq!(dates_of(&c, "old"), PHOTO);
    assert_eq!(dates_of(&c, "edited"), PHOTO);
    assert!(c.index.stamps.entries == stamps.entries);
}

#[test]
fn an_exported_file_has_its_time_of_change() {
    let scratch = Scratch::new();
    let file = fs::File::create(scratch.dir("out")).unwrap();
    for secs in [1_700_000_000, 0, -86_400] {
        let dates = EntryDates {
            modified: Some(secs),
            ..PHOTO
        };
        dates.set_on(&file).unwrap();
        let time = file.metadata().unwrap().modified().unwrap();
        assert_eq!(EntryDates::changed_at(time).modified, Some(secs));
    }
}

struct Quiet;
impl RekeyObserver for Quiet {}

#[test]
fn dates_survive_a_rekey_and_new_layouts() {
    let scratch = Scratch::new();
    let mut dir = scratch.dir("vault");
    let (lock, mut c) = create(&dir, 64);
    let id = add(&mut c, &lock, "photo.jpg", PHOTO);
    note(&mut c, &id, b"new");
    let field = noted(&c, &id);
    c.rename(&lock, &id, "a.jpg").unwrap();
    c.grow_to(&lock, 512).unwrap();
    c.compact(&lock).unwrap();
    drop(c);
    rekey::rekey_container(&dir, PW, &RekeyOptions::default(), &mut Quiet, None, &lock).unwrap();
    drop(lock);

    for (i, layout) in [PACKS, Layout::SingleFile].into_iter().enumerate() {
        let (_lock, mut c) = open(&dir);
        assert_eq!(
            (dates_of(&c, "a.jpg"), noted(&c, &id)),
            (PHOTO, field.clone())
        );
        dir = scratch.dir(&format!("copy {i}"));
        c.convert(&dir, PW, None, layout, None, &mut |_, _| {}, &|| false)
            .unwrap();
    }
    let (_lock, c) = open(&dir);
    assert_eq!((dates_of(&c, "a.jpg"), noted(&c, &id)), (PHOTO, field));
}

/// Another device without the dates (an older Pyxis dropped them), or with
/// others for the same content: both end up with the same ones.
#[test]
fn a_merge_knows_what_either_device_knew() {
    for ours_first in [true, false] {
        let scratch = Scratch::new();
        let dirs = [scratch.dir("a"), scratch.dir("b")];
        let (lock, mut c) = create(&dirs[0], 64);
        let photo = add(&mut c, &lock, "photo.jpg", PHOTO);
        let edited = add(&mut c, &lock, "text", PHOTO);
        drop((c, lock));
        fs::create_dir_all(&dirs[1]).unwrap();
        for file in [HEADER_FILE, CONTAINER_FILE] {
            fs::copy(dirs[0].join(file), dirs[1].join(file)).unwrap();
        }

        let (lock, mut c) = open(&dirs[1]);
        c.index.entries[c.index.by_id[&photo]].about = About::default();
        c.replace_content(&lock, &edited, b"newer").unwrap();
        let newer = dates_of(&c, "text");
        // The same file, added on both.
        let twin = EntryDates {
            modified: Some(5),
            taken: None,
        };
        add(&mut c, &lock, "twin", twin);
        drop((c, lock));
        let (lock, mut c) = open(&dirs[0]);
        add(&mut c, &lock, "twin", PHOTO);
        drop((c, lock));

        let order = if ours_first { [0, 1] } else { [1, 0] };
        for (here, there) in [(order[0], order[1]), (order[1], order[0])] {
            let (lock, mut c) = open(&dirs[here]);
            let other = OtherCopy::open_vault(&dirs[there], c.key_ref_clone()).unwrap();
            let plan = c.plan_merge(&other, &|| false).unwrap();
            let choices = MergeChoices::default();
            c.merge(&lock, &other, &plan, &choices, &mut |_, _| {}, &|| false)
                .unwrap();
            assert_eq!(dates_of(&c, "photo.jpg"), PHOTO);
            assert_eq!(dates_of(&c, "text"), newer);
            let want = EntryDates {
                modified: Some(5),
                ..PHOTO
            };
            assert_eq!(dates_of(&c, "twin"), want);
            assert_eq!(c.list().len(), 3);
        }
    }
}

/// `n` folders with the longest names, as in a nearly full index.
fn large_index(params: &ContainerParams, n: u32) -> LogicalIndex {
    let entries: Vec<IndexEntry> = (0..n)
        .map(|i| {
            let mut id = [0; 16];
            id[..4].copy_from_slice(&i.to_le_bytes());
            IndexEntry {
                id,
                kind: EntryKind::Folder,
                name: format!("{i:0width$}", width = MAX_NAME_LEN),
                size: 0,
                pages: Vec::new(),
                thumb_size: 0,
                thumb_pages: Vec::new(),
                pages_id: None,
                moves: NO_MOVES,
                about: About::default(),
            }
        })
        .collect();
    let first = [PageRef {
        index: 0,
        instance: [1; 16],
    }];
    let stamps = Stamps::baseline(&first, &entries, &Tags::new());
    LogicalIndex::to_save(params, entries, Tags::new(), stamps).unwrap()
}

#[test]
fn dates_go_before_the_change_stamps_do() {
    let params = ContainerParams {
        vault_id: [0; 16],
        page_size: 1 << 20,
        page_count: 64,
        layout: Layout::SingleFile,
    };
    let about = About::from(PHOTO);
    assert_eq!(about.len(), MAX_DATES_LEN);
    let empty = IndexSize::of(&large_index(&params, 0)).unwrap();
    let one = IndexSize::of(&large_index(&params, 1)).unwrap();
    let bytes = |s: IndexSize| s.plain + s.stamps.unwrap();
    let n = (MAX_INDEX_BYTES - bytes(empty)) / (bytes(one) - bytes(empty)) - 1;
    let full = IndexSize::of(&large_index(&params, n as u32)).unwrap();

    // A name so long that the file and its stamps just fit, or do not.
    let room = |name: usize, about: usize| full.plus_new_file(name, 0, about).keeps_stamps(&params);
    let longest = (0..=2 * MAX_NAME_LEN).rfind(|&name| room(name, 0)).unwrap();
    let with_dates = longest - about.len();
    assert!(room(with_dates, about.len()) && !room(with_dates + 1, about.len()));

    let fits = |name| full.that_fits(about.clone(), name, 0, &params) == about;
    assert!(fits(with_dates));
    assert!(!fits(with_dates + 1), "the stamps would have to go");
    assert!(!fits(longest));
    assert!(fits(longest + 1), "the stamps are gone either way");
}

#[test]
fn a_date_that_makes_no_sense_is_unknown() {
    let read = |kind, value: &[u8]| {
        let mut about = About::default();
        about.read_field(kind, value);
        assert!(about.unknown.is_empty());
        about.dates
    };
    let taken = |local: i64, offset: i16| {
        let value = [&local.to_le_bytes()[..], &offset.to_le_bytes()].concat();
        read(ENTRY_FIELD_TAKEN, &value).taken
    };
    assert_eq!(read(ENTRY_FIELD_MODIFIED, &[0; 7]), EntryDates::default());
    assert_eq!(read(ENTRY_FIELD_MODIFIED, &[0; 9]), EntryDates::default());
    assert_eq!(read(ENTRY_FIELD_TAKEN, &[0; 9]), EntryDates::default());
    assert_eq!(read(ENTRY_FIELD_TAKEN, &[0; 11]), EntryDates::default());
    for secs in [i64::MIN, SECONDS.start() - 1, SECONDS.end() + 1, i64::MAX] {
        let value = secs.to_le_bytes();
        assert_eq!(read(ENTRY_FIELD_MODIFIED, &value).modified, None);
        assert_eq!(taken(secs, 0), None);
    }
    assert_eq!(taken(0, 18 * 60 + 1), None);
    assert_eq!(taken(0, i16::MIN + 1), None);
    let unknown_offset = Taken {
        local: 9,
        offset_minutes: None,
    };
    assert_eq!(taken(9, i16::MIN), Some(unknown_offset));
}

/// Byte by byte what docs/FORMAT.md §4.3 says. Change both or neither.
#[test]
fn the_fields_are_laid_out_as_documented() {
    let mut out = Vec::new();
    About::from(EntryDates {
        modified: Some(0x0102),
        taken: Some(Taken {
            local: 3,
            offset_minutes: Some(60),
        }),
    })
    .encode(&mut out);
    let want: [&[u8]; 6] = [
        &[1, 0, 8, 0, 0, 0],
        &[2, 1, 0, 0, 0, 0, 0, 0],
        &[2, 0, 10, 0, 0, 0],
        &[3, 0, 0, 0, 0, 0, 0, 0],
        &[60, 0],
        &[],
    ];
    assert_eq!(out, want.concat());

    let doc = include_str!("../../../../docs/FORMAT.md");
    assert!(doc.contains("| `1` | changed: seconds since 1970 UTC (i64) |"));
    assert!(
        doc.contains("| `2` | taken: seconds since 1970-01-01 00:00 on the camera's clock (i64)")
    );
}

impl std::fmt::Debug for About {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?} {:?}", self.dates, self.unknown)
    }
}

fn any_about() -> impl Strategy<Value = About> {
    let secs = || prop::option::of(0..4i64);
    (
        secs(),
        secs(),
        prop::option::of(0..3i16),
        prop::option::of(0..3u8),
    )
        .prop_map(|(modified, local, offset_minutes, field)| {
            let mut about = About::from(EntryDates {
                modified,
                taken: local.map(|local| Taken {
                    local,
                    offset_minutes,
                }),
            });
            if let Some(byte) = field {
                encode_tlv(NEWER, &vec![byte; byte.into()], &mut about.unknown);
            }
            about
        })
}

proptest! {
    /// Devices can merge in any order, and as often as they like.
    #[test]
    fn joining_does_not_depend_on_the_order(a in any_about(), b in any_about(), c in any_about()) {
        prop_assert!(a.join(&b) == b.join(&a));
        prop_assert!(a.join(&b).join(&c) == a.join(&b.join(&c)));
        prop_assert!(a.join(&a) == a);
        prop_assert!(a.join(&About::default()) == a);
    }

    #[test]
    fn what_is_written_is_read(about in any_about()) {
        let mut out = Vec::new();
        about.encode(&mut out);
        prop_assert_eq!(out.len(), about.len());
        let mut reader = IndexReader { data: &out, pos: 0 };
        let mut read = About::default();
        while !reader.done() {
            let (kind, value) = reader.tlv().unwrap();
            read.read_field(kind, value);
        }
        prop_assert!(read == about);
    }
}
