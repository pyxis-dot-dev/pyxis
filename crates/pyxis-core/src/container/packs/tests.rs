//! Pack vaults on a real disk: what is written, what is never changed, and
//! what another device sees when only some of the files have arrived.

use super::states::Root;
use super::*;
use crate::container::merge::{MergeChoices, MergeReport, OtherCopy};
use crate::container::stamps::{Dot, now};
use crate::container::{
    BatchAddSource, BatchAddStatus, Container, CrashAt, DEFAULT_PAGE_SIZE, Disk, HEADER_FILE,
    PACK_INDEX_VERSION, PageLists, SalvageOptions, SyncState, data_room, decode_index,
    encode_index_body, encode_index_head,
};
use crate::store::VaultLock;
use crate::vault::{self, Algorithm, EntryId, Layout, VaultError, unlock, unlock_with_keyfile};
use proptest::prelude::*;
use proptest::test_runner::Config;
use rand_like::Dice;
use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) mod clean;
pub(super) mod disk;
pub(crate) mod place;
pub(crate) mod remote;
mod target;

const PW: &[u8] = b"testpass";
const PAGE: u32 = 1024;
/// A file of this length has more than half of a pack for itself, so no later
/// save puts it into another one.
const LONG: usize = 9000;

/// Numbers that look random, the same in each run.
mod rand_like {
    pub(crate) struct Dice(pub(super) u64);

    impl Dice {
        pub(crate) fn roll(&mut self, sides: usize) -> usize {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            ((z ^ (z >> 31)) % sides as u64) as usize
        }

        pub(super) fn bytes(&mut self, len: usize) -> Vec<u8> {
            let first = self.roll(256) as u8;
            (0..len)
                .map(|i| first.wrapping_add((i / 7) as u8))
                .collect()
        }
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pyxis-container-packs-{}-{}",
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

/// Name, content, thumbnail and tags of everything in a vault. The content is
/// `None` if it is not in the folder.
pub(crate) type Files = BTreeMap<String, (Option<Vec<u8>>, Option<Vec<u8>>, Vec<String>)>;

/// An open vault.
pub(crate) struct Vault {
    dir: PathBuf,
    lock: VaultLock,
    pub(crate) c: Container,
}

impl Vault {
    fn create(dir: PathBuf, hide_used: bool) -> Vault {
        let alg = Algorithm::XChaCha20Poly1305;
        let (_h, _k, lock, c) =
            Container::create_packs_for_tests(&dir, PW, alg, PAGE, hide_used).unwrap();
        Vault { dir, lock, c }
    }

    pub(crate) fn try_open(dir: &Path) -> Result<Vault, ContainerError> {
        let (lock, header) = store::open_exclusive(dir)?;
        let c = Container::open(dir, unlock(&header, PW)?, &lock)?;
        Ok(Vault {
            dir: dir.to_path_buf(),
            lock,
            c,
        })
    }

    fn open(dir: &Path) -> Vault {
        Vault::try_open(dir).unwrap()
    }

    fn reopen(self) -> Vault {
        let dir = self.dir.clone();
        drop(self);
        Vault::open(&dir)
    }

    fn add(&mut self, name: &str, data: &[u8]) -> EntryId {
        self.c.add(&self.lock, name, data).unwrap()
    }

    fn edit(&mut self, id: &EntryId, data: &[u8]) {
        self.c.replace_content(&self.lock, id, data).unwrap();
    }

    fn delete(&mut self, id: &EntryId) {
        self.c.delete(&self.lock, id).unwrap();
    }

    pub(crate) fn files(&self) -> Files {
        files(&self.c)
    }

    fn sync(&self) -> SyncState {
        self.c.sync_state().unwrap().unwrap()
    }

    /// Merges the other current states, as opening a vault will do.
    fn merge_states(&mut self) -> Vec<MergeReport> {
        let mut reports = Vec::new();
        while self.sync().others > 0 {
            let other = OtherCopy::open_state(&self.c, &self.c.other_states()[0].file).unwrap();
            let before = self.sync().others;
            reports.push(self.merge(&other).unwrap());
            assert!(self.sync().others < before, "it is still another state");
        }
        reports
    }

    fn merge(&mut self, other: &OtherCopy) -> Result<MergeReport, ContainerError> {
        let plan = self.c.plan_merge(other, &|| false)?;
        let choices = MergeChoices::default();
        self.c
            .merge(&self.lock, other, &plan, &choices, &mut |_, _| {}, &|| {
                false
            })?;
        Ok(plan.report().clone())
    }

    /// The packs that are not to be deleted yet.
    fn kept_packs(&self) -> impl Iterator<Item = &PackInfo> {
        (self.table().list.iter()).filter(|pack| !pack.state.is_expired(now()))
    }

    fn table(&self) -> &PackTable {
        &self.c.index.packs
    }
}

fn files(c: &Container) -> Files {
    (c.list().iter())
        .map(|e| {
            let content = match c.read(&e.id) {
                Ok(data) => Some(data.to_vec()),
                Err(ContainerError::InvalidInput(_)) => Some(Vec::new()), // a folder
                Err(ContainerError::NotHere) => None,
                Err(e) => panic!("{e}"),
            };
            let thumb = match c.thumbnail(&e.id) {
                Ok(thumb) => thumb.map(|t| t.to_vec()),
                Err(ContainerError::NotHere) => None,
                Err(e) => panic!("{e}"),
            };
            let tags = c.tags().get(&e.id).to_vec();
            (e.name.clone(), (content, thumb, tags))
        })
        .collect()
}

fn assert_same(found: &Files, want: &Files) {
    let names = |files: &Files| files.keys().cloned().collect::<Vec<_>>();
    assert_eq!(names(found), names(want));
    for (name, (content, thumb, tags)) in found {
        assert!(*content == want[name].0, "the content of {name}");
        assert!(*thumb == want[name].1, "the thumbnail of {name}");
        assert_eq!(*tags, want[name].2, "the tags of {name}");
    }
}

/// The files in the vault folder, by their path in it.
pub(crate) fn on_disk(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut found = BTreeMap::new();
    for item in fs::read_dir(dir).unwrap().flatten() {
        let name = item.file_name().into_string().unwrap();
        if item.file_type().unwrap().is_dir() {
            for (inner, bytes) in on_disk(&item.path()) {
                found.insert(format!("{name}/{inner}"), bytes);
            }
        } else if name != store::LOCK_FILE {
            found.insert(name, fs::read(item.path()).unwrap());
        }
    }
    found
}

pub(crate) fn put(dir: &Path, name: &str, bytes: &[u8]) {
    let path = dir.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

/// What a sync app keeps between devices: all files, and which were deleted.
#[derive(Default)]
struct Cloud {
    files: BTreeMap<String, Vec<u8>>,
    deleted: HashSet<String>,
}

impl Cloud {
    /// Takes those of the changes that `picks` accepts. `had` is what the
    /// device had after the last sync.
    fn upload(
        &mut self,
        dir: &Path,
        had: &mut HashSet<String>,
        mut picks: impl FnMut(&str) -> bool,
    ) {
        let now = on_disk(dir);
        let is_gone = |name: &String| !now.contains_key(name);
        for name in had.extract_if(|name| is_gone(name) && picks(name)) {
            self.files.remove(&name);
            self.deleted.insert(name);
        }
        for (name, bytes) in now {
            if let Some(old) = self.files.get(&name) {
                assert!(*old == bytes, "{name} was changed");
            } else if !self.deleted.contains(&name) {
                if !picks(&name) {
                    continue;
                }
                self.files.insert(name.clone(), bytes);
            }
            had.insert(name);
        }
    }

    /// Brings the files that `picks` accepts.
    fn download(&self, dir: &Path, had: &mut HashSet<String>, mut picks: impl FnMut(&str) -> bool) {
        for name in had.clone() {
            if self.deleted.contains(&name) {
                let _ = fs::remove_file(dir.join(&name));
                had.remove(&name);
            }
        }
        for (name, bytes) in &self.files {
            if !had.contains(name) && picks(name) {
                put(dir, name, bytes);
                had.insert(name.clone());
            }
        }
    }
}

struct Batch(Vec<(String, u64, Vec<u8>)>);

impl BatchAddSource for Batch {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn name(&self, i: usize) -> &str {
        &self.0[i].0
    }
    fn size(&self, i: usize) -> u64 {
        self.0[i].1
    }
    fn stopped(&self) -> bool {
        false
    }
    fn open_reader(&mut self, i: usize) -> Result<Box<dyn Read + '_>, String> {
        Ok(Box::new(self.0[i].2.as_slice()))
    }
}

/// A vault and what must be in it.
pub(crate) struct World {
    vault: Option<Vault>,
    pub(crate) want: Files,
    /// What was in it after each save.
    pub(crate) saved: Vec<Files>,
    pub(crate) dice: Dice,
    n: usize,
}

impl World {
    pub(crate) fn new(dir: PathBuf, hide_used: bool, seed: u64) -> World {
        World {
            vault: Some(Vault::create(dir, hide_used)),
            want: Files::new(),
            saved: vec![Files::new()],
            dice: Dice(seed),
            n: 0,
        }
    }

    fn vault(&mut self) -> &mut Vault {
        self.vault.as_mut().unwrap()
    }

    fn name(&mut self) -> String {
        self.n += 1;
        format!("{}file {}.txt", ["", "a/", "a/b/"][self.n % 3], self.n)
    }

    /// Mostly small, sometimes more than fits in one pack.
    fn data(&mut self) -> Vec<u8> {
        let len = match self.dice.roll(12) {
            0 => 0,
            1 => 300_000,
            _ => self.dice.roll(9000),
        };
        self.dice.bytes(len)
    }

    fn pick(&mut self) -> Option<(String, EntryId)> {
        let vault = self.vault.as_ref().unwrap();
        let files: Vec<_> = (vault.c.list().iter())
            .map(|e| (e.name.clone(), e.id))
            .collect();
        (!files.is_empty()).then(|| files[self.dice.roll(files.len())].clone())
    }

    /// Changes something.
    pub(crate) fn step(&mut self) {
        self.change();
        self.saved.push(self.want.clone());
    }

    fn change(&mut self) {
        let what = self.dice.roll(13);
        let (name, data) = (self.name(), self.data());
        let old = self.pick();
        let Some((old, id)) = old.filter(|_| what > 3) else {
            return match what {
                1 => self.add_batch(),
                2 => self.stream(name, data, None),
                _ => {
                    self.vault().add(&name, &data);
                    self.want.insert(name, (Some(data), None, Vec::new()));
                }
            };
        };
        let Vault { c, lock, .. } = self.vault.as_mut().unwrap();
        match what {
            4 | 5 => {
                c.replace_content(lock, &id, &data).unwrap();
                let file = self.want.get_mut(&old).unwrap();
                (file.0, file.1) = (Some(data), None);
            }
            6 => {
                c.rename(lock, &id, &name).unwrap();
                let file = self.want.remove(&old).unwrap();
                self.want.insert(name, file);
            }
            7 => {
                c.copy(lock, &id, &name).unwrap();
                let file = self.want[&old].clone();
                self.want.insert(name, file);
            }
            8 => {
                c.delete(lock, &id).unwrap();
                self.want.remove(&old);
            }
            9 => {
                let tag = format!("tag {}", self.n);
                c.update_tags(lock, |tags| tags.add(&[id], &tag)).unwrap();
                let tags = &mut self.want.get_mut(&old).unwrap().2;
                tags.push(tag);
                tags.sort();
            }
            10 => {
                let thumb = self.dice.bytes(1500);
                c.set_thumbnail(lock, &id, &thumb).unwrap();
                self.want.get_mut(&old).unwrap().1 = Some(thumb);
            }
            11 => self.stream(old, data, Some(id)),
            _ => {
                // A failed change leaves nothing.
                let before = on_disk(&self.vault().dir);
                let short = &data[..data.len() / 2];
                let Vault { c, lock, .. } = self.vault.as_mut().unwrap();
                let size = data.len() as u64 + 1;
                let mut reader = short;
                c.add_from_reader(lock, "never", size, &mut reader)
                    .unwrap_err();
                assert!(on_disk(&self.vault().dir) == before, "something is left");
            }
        }
    }

    fn add_batch(&mut self) {
        let mut items = Vec::new();
        for i in 0..4 {
            let (name, data) = (self.name(), self.data());
            // One of them is cut short while it is read.
            let size = data.len() as u64 + u64::from(i == 2);
            items.push((name, size, data));
        }
        let Vault { c, lock, .. } = self.vault();
        let mut batch = Batch(items);
        let out = c.add_batch(lock, &mut batch).unwrap();
        assert!(out.error.is_none());
        for (i, (status, (name, _, data))) in out.statuses.iter().zip(batch.0).enumerate() {
            assert_eq!(matches!(status, BatchAddStatus::Added(_)), i != 2);
            if i != 2 {
                self.want.insert(name, (Some(data), None, Vec::new()));
            }
        }
    }

    /// Streams a file while another change is made.
    fn stream(&mut self, name: String, data: Vec<u8>, replace: Option<EntryId>) {
        let other = self.name();
        let Vault { c, lock, .. } = self.vault();
        let sid = c.stream_begin(lock, &name, replace.as_ref()).unwrap();
        let (first, last) = data.split_at(data.len() / 2);
        c.stream_write(lock, sid, first).unwrap();
        c.add(lock, &other, b"meanwhile").unwrap();
        c.stream_write(lock, sid, last).unwrap();
        c.stream_finish(lock, sid).unwrap();
        let meanwhile = (Some(b"meanwhile".to_vec()), None, Vec::new());
        self.want.insert(other, meanwhile);
        self.saved.push(self.want.clone());
        self.want.insert(name, (Some(data), None, Vec::new()));
    }

    fn check(&mut self) {
        let vault = self.vault.take().unwrap();
        assert_same(&vault.files(), &self.want);
        let generation = vault.c.generation();
        let vault = vault.reopen();
        assert_eq!(vault.c.generation(), generation);
        assert_same(&vault.files(), &self.want);
        assert!(vault.sync().is_complete());

        // The folder has what the index lists but for given up padding, and
        // nothing else.
        let disk = on_disk(&vault.dir);
        let listed: BTreeMap<String, u64> = vault
            .kept_packs()
            .map(|p| {
                let len = u64::from(p.pages) * u64::from(PAGE);
                (format!("packs/{}", file_name(&p.id, PACK_ENDING)), len)
            })
            .collect();
        let packs = (disk.iter())
            .filter(|(name, _)| name.starts_with("packs/"))
            .map(|(name, bytes)| (name.clone(), bytes.len() as u64))
            .collect();
        assert_eq!(listed, packs);
        self.vault = Some(vault);
    }
}

proptest! {
    #![proptest_config(Config { cases: Config::default().cases.div_ceil(10), failure_persistence: None, ..Config::default() })]

    /// After any changes the vault has what it should, on disk too. A file
    /// that was written once stays as it is, and only padding is deleted.
    #[test]
    fn every_change_is_saved_and_no_file_is_ever_changed(
        seed in any::<u64>(),
        hide_used in any::<bool>(),
        steps in 1usize..18,
    ) {
        let scratch = Scratch::new();
        let mut world = World::new(scratch.dir("vault"), hide_used, seed);
        let mut disk = on_disk(&scratch.dir("vault"));
        for _ in 0..steps {
            let padding: HashSet<_> = (world.vault().table().list.iter())
                .filter(|p| p.state == PackState::Padding)
                .map(|p| format!("packs/{}", file_name(&p.id, PACK_ENDING)))
                .collect();
            prop_assert!(hide_used || padding.is_empty());
            world.step();
            let now = on_disk(&scratch.dir("vault"));
            for (name, bytes) in &disk {
                match now.get(name) {
                    Some(same) => prop_assert!(same == bytes, "{} was changed", name),
                    None => prop_assert!(padding.contains(name), "{} was deleted", name),
                }
            }
            disk = now;
            world.check();
        }
    }
}

#[test]
fn a_crash_leaves_the_state_before_or_after() {
    for crash in [CrashAt::BeforeSuperblock, CrashAt::SuperblockNotConfirmed] {
        let scratch = Scratch::new();
        let mut v = Vault::create(scratch.dir("vault"), true);
        let id = v.add("a.txt", b"first");
        let before = v.files();
        let mut data = &b"second file"[..];
        let err =
            v.c.add_crashing(&v.lock, "b.txt", 11, &mut data, crash)
                .unwrap_err();
        assert!(matches!(err, ContainerError::SimulatedCrash));
        let mut v = v.reopen();
        let has_new = crash == CrashAt::SuperblockNotConfirmed;
        assert_eq!(v.files().contains_key("b.txt"), has_new);
        assert_eq!(v.files().len(), before.len() + usize::from(has_new));
        assert_eq!(v.files()["a.txt"], before["a.txt"]);
        v.edit(&id, b"third");
        let v = v.reopen();
        assert_eq!(v.files()["a.txt"].0.as_deref(), Some(&b"third"[..]));
        assert_eq!(v.files().contains_key("b.txt"), has_new);
        assert!(v.sync().is_complete());
    }
}

/// The total length of all packs.
fn size_of_packs(dir: &Path) -> usize {
    (on_disk(dir).iter())
        .filter(|(name, _)| name.starts_with("packs/"))
        .map(|(_, bytes)| bytes.len())
        .sum()
}

#[test]
fn a_padded_vault_only_shows_its_size_in_steps() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), true);
    let mut steps = Vec::new();
    let unit = MIN_PACK_PAGES as usize * PAGE as usize;
    let mut id = v.add("a", b"a");
    for i in 0..60 {
        match i % 3 {
            0 => id = v.add(&format!("{i}"), &vec![1; 3000 * i]),
            1 => v.edit(&id, b"changed"),
            _ => v.delete(&id),
        }
        let padded = v.table().padded as usize;
        if steps.last() != Some(&padded) {
            steps.push(padded);
        }
        // Not less than it says, and at most one more pack of padding.
        let more = size_of_packs(&v.dir) / unit - padded;
        assert!(
            more < (padded / 32).clamp(1, 16),
            "{more} more than {padded}"
        );
    }
    assert!(steps.is_sorted() && steps.len() < 25, "{steps:?}");

    let mut plain = Vault::create(scratch.dir("plain"), false);
    plain.add("a", b"a");
    assert_eq!(plain.table().padded, 0);
    assert!((plain.table().list.iter()).all(|p| p.state != PackState::Padding));
    assert_eq!(size_of_packs(&plain.dir), 2 * 16 * PAGE as usize);
}

#[test]
fn an_index_of_many_packs_is_split_over_packs() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), true);
    // More than 256 pages of index.
    let items = (0..900)
        .map(|i| (format!("{i:0900}"), 1, vec![i as u8]))
        .collect();
    let out = v.c.add_batch(&v.lock, &mut Batch(items)).unwrap();
    assert!(out.error.is_none());
    assert!(v.c.index_pages.len() > 2 * MAX_PACK_PAGES as usize);
    let v = v.reopen();
    assert_eq!(v.files().len(), 900);
    assert!(v.sync().is_complete());
}

/// Another folder may have two states of its own.
#[test]
fn a_folder_with_states_to_merge_is_not_complete() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    v.add("base.txt", b"base");
    let mut devices = Devices::new(&scratch, v);
    let [mut a, mut b] = devices.open();
    let copy = scratch.dir("copy");
    for (name, bytes) in on_disk(&a.dir) {
        put(&copy, &name, &bytes);
    }
    a.add("from a.txt", b"a");
    b.add("from b.txt", b"b");
    drop((a, b));
    devices.sync();
    let mut v = Vault::open(&copy);
    let other = OtherCopy::open_folder(&v.c, &devices.dirs[0]);
    let report = v.merge(&other.unwrap().unwrap()).unwrap();
    assert!(!report.complete && report.added.len() == 1);
    let [mut a, _b] = devices.open();
    a.merge_states();
    a.add("last.txt", b"last");
    let other = OtherCopy::open_folder(&v.c, &a.dir).unwrap().unwrap();
    let report = v.merge(&other).unwrap();
    assert!(report.complete);
    assert_same(&v.files(), &a.files());
}

/// What was replaced stays replaced, also if it got into this vault through a
/// copy with another layout, whose generations are lower.
#[test]
fn a_replaced_state_is_not_opened_again() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    let id = v.add("note.txt", b"first");
    let single = scratch.dir("single");
    let layout = Layout::SingleFile;
    v.c.convert(&single, PW, None, layout, None, &mut |_, _| {}, &|| false)
        .unwrap();
    let copy = scratch.dir("copy");
    for (name, bytes) in on_disk(&v.dir) {
        put(&copy, &name, &bytes);
    }
    let mut there = Vault::open(&copy);
    for i in 0..10 {
        there.edit(&id, &[i; 10]);
    }
    let read = |v: &Vault| OtherCopy::open_vault(&v.dir, v.c.key_ref_clone()).unwrap();
    let mut single = Vault::open(&single);
    single.c.set_auto_grow(true);
    single.merge(&read(&there)).unwrap();
    v.merge(&read(&single)).unwrap();
    v.edit(&id, b"the last word");
    assert!(v.c.generation() < there.c.generation());
    for (name, bytes) in on_disk(&copy) {
        put(&v.dir, &name, &bytes);
    }
    let v = v.reopen();
    assert!(v.sync().is_complete(), "{:?}", v.sync());
    assert_eq!(**v.c.read(&id).unwrap(), b"the last word"[..]);
}

/// A pack is retired since the last state that had it in use was replaced.
#[test]
fn a_merge_retires_what_the_other_state_used_until_now() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    let old = v.add("old.txt", b"old");
    let other = v.add("other.txt", b"other");
    let pack = v.c.lookup(&old).unwrap().pages[0].instance;
    let mut devices = Devices::new(&scratch, v);
    let [mut a, mut b] = devices.open();
    a.delete(&old);
    // That was long ago.
    for pack in &mut a.c.index.packs.list {
        if let PackState::Retired { since } = &mut pack.state {
            *since = 1000;
        }
    }
    a.add("new.txt", b"new");
    b.c.rename(&b.lock, &other, "renamed.txt").unwrap();
    drop((a, b));
    devices.sync();
    for v in &mut devices.open() {
        v.merge_states();
        let state = (v.table().list.iter()).find(|p| p.id == pack);
        let state = state.unwrap().state;
        assert!(
            matches!(state, PackState::Retired { since } if since > 1000),
            "{state:?}"
        );
    }
}

/// Two devices with a synced folder.
struct Devices {
    cloud: Cloud,
    dirs: [PathBuf; 2],
    had: [HashSet<String>; 2],
}

impl Devices {
    fn new(scratch: &Scratch, v: Vault) -> Devices {
        let mut devices = Devices {
            cloud: Cloud::default(),
            dirs: [v.dir.clone(), scratch.dir("other device")],
            had: Default::default(),
        };
        drop(v);
        devices.sync();
        devices
    }

    fn sync(&mut self) {
        for _ in 0..2 {
            for (dir, had) in self.dirs.iter().zip(&mut self.had) {
                fs::create_dir_all(dir).unwrap();
                self.cloud.upload(dir, had, |_| true);
                self.cloud.download(dir, had, |_| true);
            }
        }
    }

    fn open(&self) -> [Vault; 2] {
        [Vault::open(&self.dirs[0]), Vault::open(&self.dirs[1])]
    }
}

#[test]
fn two_devices_that_saved_at_once_agree_after_a_merge() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), true);
    let photo = v.add("photo.jpg", b"photo");
    let note = v.add("note.txt", b"note");
    let old = v.add("old.txt", b"old");
    v.c.set_thumbnail(&v.lock, &photo, b"small").unwrap();
    let mut devices = Devices::new(&scratch, v);

    let [mut a, mut b] = devices.open();
    a.add("from a.txt", &[1; 5000]);
    a.edit(&note, b"note of a");
    a.delete(&old);
    b.edit(&note, b"note of b");
    b.c.rename(&b.lock, &photo, "album/photo.jpg").unwrap();
    drop((a, b));
    devices.sync();

    let [mut a, mut b] = devices.open();
    for v in [&mut a, &mut b] {
        assert_eq!(v.sync().others, 1);
        assert!(v.sync().missing.is_empty());
        let packs = size_of_packs(&v.dir);
        let [report] = &v.merge_states()[..] else {
            panic!("not one merge")
        };
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.bytes, 0, "contents were written again");
        assert!(size_of_packs(&v.dir) < 2 * packs);
    }
    assert!(a.files() == b.files());
    let files = a.files();
    assert_eq!(files.len(), 4, "{:?}", files.keys());
    assert_eq!(files["album/photo.jpg"].1.as_deref(), Some(&b"small"[..]));
    assert_eq!(files["from a.txt"].0.as_deref(), Some(&[1; 5000][..]));
    assert!(!files.contains_key("old.txt"));
    drop((a, b));

    // Both saved a merged state. Neither has seen the other's, but they are
    // the same, so there is nothing to merge.
    devices.sync();
    let [mut a, mut b] = devices.open();
    for (i, v) in [&mut a, &mut b].into_iter().enumerate() {
        assert!(v.sync().is_complete());
        assert!(v.files() == files);
        let check = v.c.check(&mut |_, _| {}, &|| false).unwrap();
        assert!(check.is_fully_ok(), "{check:?}");
        let copy = scratch.dir(&format!("copy {i}"));
        let single = Layout::SingleFile;
        (v.c)
            .convert(&copy, PW, None, single, None, &mut |_, _| {}, &|| false)
            .unwrap();
    }
    // The next change replaces both.
    a.edit(&photo, b"new photo");
    drop((a, b));
    devices.sync();
    let [a, b] = devices.open();
    assert!(a.sync().is_complete() && b.sync().is_complete());
    assert!(a.files() == b.files());
    let photo = &b.files()["album/photo.jpg"];
    assert_eq!(photo, &(Some(b"new photo".to_vec()), None, Vec::new()));
}

/// If one of two versions is deleted, the other one is a new version. Its data
/// is written again, because a device that never merged may drop the old one.
#[test]
fn deciding_for_one_version_writes_it_again() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    let note = v.add("note.txt", b"note");
    let mut devices = Devices::new(&scratch, v);
    let [mut a, mut b] = devices.open();
    a.edit(&note, b"note of a");
    b.edit(&note, b"note of b");
    drop((a, b));
    devices.sync();
    let [mut a, _b] = devices.open();
    a.merge_states();
    assert_eq!(a.files().len(), 2);
    let pages = |v: &Vault, id| v.c.lookup(id).unwrap().pages.clone();
    let [first, second] = &a.c.list()[..] else {
        panic!("not two versions")
    };
    let (gone, kept) = (first.id, second.id);
    let old_pages = pages(&a, &kept);
    let content = a.c.read(&kept).unwrap();
    a.delete(&gone);
    assert!(pages(&a, &kept) != old_pages);
    assert_eq!(a.c.read(&kept).unwrap(), content);
    let a = a.reopen();
    assert_eq!(a.c.read(&kept).unwrap(), content);
}

#[test]
fn a_thumbnail_that_is_not_here_is_no_reason_to_keep_two_versions() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    let note = v.add("note.txt", b"note");
    let mut devices = Devices::new(&scratch, v);
    let mut both = devices.open();
    for (v, n) in both.iter_mut().zip([1, 2]) {
        v.edit(&note, &[n; LONG]);
        v.c.set_thumbnail(&v.lock, &note, &[n; LONG]).unwrap();
    }
    drop(both);
    devices.sync();
    let [mut a, _b] = devices.open();
    a.merge_states();
    let ids: Vec<_> = a.c.list().iter().map(|e| e.id).collect();
    let thumb = a.c.lookup(&ids[1]).unwrap().thumb_pages[0].instance;
    fs::remove_file(a.c.disk.packs().unwrap().pack_path(&thumb)).unwrap();
    let mut a = a.reopen();
    let content = a.c.read(&ids[1]).unwrap();
    a.delete(&ids[0]);
    assert_eq!(a.c.read(&ids[1]).unwrap(), content);
    assert!(a.c.thumbnail(&ids[1]).unwrap().is_none());
}

proptest! {
    #![proptest_config(Config { cases: Config::default().cases.div_ceil(10), failure_persistence: None, ..Config::default() })]

    /// Two devices change, sync some of the files in any order, and merge
    /// what they can. When everything has arrived they have the same files,
    /// and no content was ever mixed up.
    #[test]
    fn devices_agree_when_everything_has_arrived(seed in any::<u64>()) {
        let scratch = Scratch::new();
        let mut dice = Dice(seed);
        let v = Vault::create(scratch.dir("vault"), seed % 2 == 0);
        let mut devices = Devices::new(&scratch, v);
        // What was written under each content stamp.
        let mut written: BTreeMap<Dot, Vec<u8>> = BTreeMap::new();
        let mut n = 0;
        for _ in 0..25 {
            let at = dice.roll(2);
            let (dir, had) = (&devices.dirs[at], &mut devices.had[at]);
            if dice.roll(2) == 0 {
                devices.cloud.upload(dir, had, |_| true);
                let keep = 1 + dice.roll(10);
                devices.cloud.download(dir, had, |_| dice.roll(10) < keep);
            }
            let mut v = Vault::open(dir);
            check_contents(&v, &written)?;
            if dice.roll(3) > 0 && v.sync().others > 0 {
                let others = v.c.other_states();
                let other = &others[dice.roll(others.len())].file;
                let other = OtherCopy::open_state(&v.c, other).unwrap();
                v.merge(&other).unwrap();
                note_contents(&v, &mut written);
            }
            for _ in 0..dice.roll(3) {
                n += 1;
                let data = dice.bytes(1 + n * 40);
                let ids: Vec<_> = v.c.list().iter().map(|e| e.id).collect();
                let id = (!ids.is_empty()).then(|| ids[dice.roll(ids.len())]);
                let result = match (dice.roll(6), id) {
                    (1, Some(id)) => v.c.replace_content(&v.lock, &id, &data),
                    (2, Some(id)) => v.c.rename(&v.lock, &id, &format!("renamed {n}")),
                    (3, Some(id)) => v.c.delete(&v.lock, &id),
                    (4, Some(id)) => v.c.set_thumbnail(&v.lock, &id, &data),
                    _ => v.c.add(&v.lock, &format!("file {n}"), &data).map(drop),
                };
                match result {
                    // A version that is decided for is written again, and may
                    // not be here.
                    Ok(()) | Err(ContainerError::NotHere) => {}
                    Err(e) => prop_assert!(false, "{}", e),
                }
                note_contents(&v, &mut written);
            }
        }
        // Until nobody has anything to save any more.
        for round in 0.. {
            devices.sync();
            let before = devices.cloud.files.len();
            for v in &mut devices.open() {
                check_contents(v, &written)?;
                v.merge_states();
                note_contents(v, &mut written);
            }
            devices.sync();
            if devices.cloud.files.len() == before {
                break;
            }
            prop_assert!(round < 6, "they do not come to an end");
        }
        let [mut a, mut b] = devices.open();
        a.merge_states();
        b.merge_states();
        let (a, b) = (a.files(), b.files());
        prop_assert!(a == b, "{:?} {:?}", a.keys(), b.keys());
        prop_assert!(a.values().all(|file| file.0.is_some()));
    }
}

fn contents(v: &Vault) -> Vec<(Dot, Vec<u8>)> {
    (v.c.index.entries.iter().zip(&v.c.index.stamps.entries))
        .filter_map(|(e, stamp)| match v.c.read(&e.id) {
            Ok(data) => Some((stamp.content, data.to_vec())),
            Err(ContainerError::NotHere) => None,
            Err(e) => panic!("{e}"),
        })
        .collect()
}

fn note_contents(v: &Vault, written: &mut BTreeMap<Dot, Vec<u8>>) {
    for (stamp, data) in contents(v) {
        let known = written.entry(stamp).or_insert_with(|| data.clone());
        assert!(*known == data, "one stamp for two contents");
    }
}

fn check_contents(v: &Vault, written: &BTreeMap<Dot, Vec<u8>>) -> Result<(), TestCaseError> {
    for (stamp, data) in contents(v) {
        prop_assert!(written[&stamp] == data, "another content than was written");
    }
    Ok(())
}

#[test]
fn a_save_is_refused_if_the_vault_has_another_header() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), true);
    let id = v.add("a.txt", b"first");
    let other = Vault::create(scratch.dir("other"), true);
    let ours = store::read_header(&v.dir).unwrap();
    let before = on_disk(&v.dir);

    fs::copy(other.dir.join(HEADER_FILE), v.dir.join(HEADER_FILE)).unwrap();
    let refused = v.c.replace_content(&v.lock, &id, b"second");
    assert!(matches!(refused, Err(ContainerError::ChangedOnDisk)));
    assert!(matches!(
        v.c.check_file(),
        Err(ContainerError::ChangedOnDisk)
    ));
    fs::remove_file(v.dir.join(HEADER_FILE)).unwrap();
    let refused = v.c.replace_content(&v.lock, &id, b"second");
    assert!(matches!(refused, Err(ContainerError::ChangedOnDisk)));

    // What is open can still be kept.
    let copy = scratch.dir("copy");
    let mut last = (0, 0);
    v.c.save_copy(&ours, &copy, &mut |done, all| last = (done, all), &|| false)
        .unwrap();
    assert!(last.0 == last.1 && last.0 > 0);
    assert_eq!(on_disk(&copy).len(), 1 + v.kept_packs().count() + 1);
    assert!(Vault::open(&copy).files() == v.files());

    fs::write(v.dir.join(HEADER_FILE), &before[HEADER_FILE]).unwrap();
    assert!(on_disk(&v.dir) == before, "something is left");
    // A new password is not another key.
    let changed = vault::change_password(&ours, PW, b"another password").unwrap();
    store::write_header_atomic(&v.dir, &changed).unwrap();
    v.edit(&id, b"second");
}

#[test]
fn a_vault_can_change_its_layout_and_back() {
    let scratch = Scratch::new();
    let digest = [5; 32];
    let alg = Algorithm::Aes256Gcm;
    let (_h, _k, lock, mut c) =
        Container::create_for_tests(&scratch.dir("one"), PW, alg, PAGE, 512).unwrap();
    let big = Dice(5).bytes(200_000);
    let film = c.add(&lock, "film.mp4", &big).unwrap();
    let note = c.add(&lock, "a/note.txt", b"").unwrap();
    c.mkdir(&lock, "empty folder").unwrap();
    c.set_thumbnail(&lock, &film, &[3; 3000]).unwrap();
    c.update_tags(&lock, |tags| tags.add(&[film, note], "holiday"))
        .unwrap();
    let want = files(&c);

    let mut dir = scratch.dir("one");
    let layouts = [
        Layout::Packs { hide_used: true },
        Layout::Packs { hide_used: false },
        Layout::SingleFile,
    ];
    drop(lock);
    let mut key = c.key_ref_clone();
    for (i, layout) in layouts.into_iter().enumerate() {
        let (lock, _) = store::open_exclusive(&dir).unwrap();
        let mut c = Container::open(&dir, key, &lock).unwrap();
        let dest = scratch.dir(&format!("copy {i}"));
        let mut last = (0, 0);
        let mut progress = |done, all| last = (done, all);
        let report = c
            .convert(
                &dest,
                PW,
                Some(&digest),
                layout,
                None,
                &mut progress,
                &|| false,
            )
            .unwrap();
        assert_eq!((report.recovered.len(), last), (3, (3, 3)));
        assert!(files(&c) == want);

        let header = store::read_header(&dest).unwrap();
        assert_eq!(header.container().layout, layout);
        assert!(matches!(
            unlock(&header, PW),
            Err(VaultError::KeyfileRequired)
        ));
        key = unlock_with_keyfile(&header, PW, Some(&digest)).unwrap();
        let (lock, _) = store::open_exclusive(&dest).unwrap();
        let copy = Container::open(&dest, key.duplicate(), &lock).unwrap();
        assert!(files(&copy) == want);
        for (id, at) in &c.index.by_id {
            let new = &copy.index.stamps.entries[copy.index.by_id[id]];
            assert!(*new == c.index.stamps.entries[*at], "copy {i}");
        }
        // Files of the usual layout and packs do not mix.
        let names: Vec<_> = on_disk(&dest).into_keys().collect();
        let is_one_file = layout == Layout::SingleFile;
        assert_eq!(names.contains(&"vault.pxc".to_owned()), is_one_file);
        assert_eq!(names.len() == 2, is_one_file, "{names:?}");
        if let Disk::Packs(_) = &copy.disk {
            // As if it had been one save.
            assert_eq!(on_disk(&dest.join(ROOTS_DIR)).len(), 1);
            assert!(
                (copy.index.packs.list.iter())
                    .all(|p| !matches!(p.state, PackState::Retired { .. }))
            );
            assert_eq!(
                on_disk(&dest.join(PACKS_DIR)).len(),
                copy.index.packs.list.len()
            );
        }
        dir = dest;
    }
}

/// A vault for up to 4 TiB has larger pages, and is otherwise like any other.
#[test]
fn a_vault_can_be_copied_into_a_large_one_and_back() {
    let scratch = Scratch::new();
    let alg = Algorithm::XChaCha20Poly1305;
    let dir = scratch.dir("usual");
    let (_h, key, lock, mut c) =
        Container::create_packs_for_tests(&dir, PW, alg, PACK_PAGE_SIZE, false).unwrap();
    c.add(&lock, "note.txt", b"note").unwrap();
    c.add(&lock, "film.mkv", &vec![7; 5 << 20]).unwrap();
    let want = files(&c);
    drop((lock, c));

    let packs = Layout::Packs { hide_used: false };
    let mut last = (dir.clone(), key);
    for (name, layout, asked, page_size) in [
        ("large", packs, Some(MAX_PACK_PAGE_SIZE), MAX_PACK_PAGE_SIZE),
        // Only a new master key.
        ("large 2", packs, None, MAX_PACK_PAGE_SIZE),
        ("single", Layout::SingleFile, None, DEFAULT_PAGE_SIZE),
        ("usual 2", packs, None, PACK_PAGE_SIZE),
    ] {
        let (dir, key) = last;
        let (lock, _) = store::open_exclusive(&dir).unwrap();
        let mut c = Container::open(&dir, key, &lock).unwrap();
        let dest = scratch.dir(name);
        c.convert(&dest, PW, None, layout, asked, &mut |_, _| {}, &|| false)
            .unwrap();
        let header = store::read_header(&dest).unwrap();
        assert_eq!(header.container().page_size, page_size, "{name}");
        let key = unlock(&header, PW).unwrap();
        let (lock, _) = store::open_exclusive(&dest).unwrap();
        let copy = Container::open(&dest, key.duplicate(), &lock).unwrap();
        assert!(files(&copy) == want, "{name}");
        last = (dest, key);
    }

    // What was saved in the old vault later on still gets into the large one.
    let mut old = Vault::open(&dir);
    old.add("late.txt", b"late");
    let mut large = Vault::open(&scratch.dir("large"));
    let small_packs = on_disk(&large.dir.join(PACKS_DIR));
    let theirs = OtherCopy::open_vault(&dir, old.c.key_ref_clone()).unwrap();
    assert!(large.merge(&theirs).unwrap().complete);
    let large = large.reopen();
    assert_eq!(large.files(), old.files());
    // The smallest pack is what a small change costs.
    let new: Vec<_> = (on_disk(&large.dir.join(PACKS_DIR)).into_iter())
        .filter(|(name, _)| !small_packs.contains_key(name))
        .map(|(_, bytes)| bytes.len())
        .collect();
    assert_eq!(new, [4 << 20]);
}

/// A vault and its copy in the other layout still know the same past.
#[test]
fn vaults_of_both_layouts_can_be_merged() {
    let scratch = Scratch::new();
    let alg = Algorithm::Aes256Gcm;
    let (_h, _k, lock, mut c) =
        Container::create_for_tests(&scratch.dir("one"), PW, alg, PAGE, 256).unwrap();
    c.set_auto_grow(true);
    let note = c.add(&lock, "note.txt", b"note").unwrap();
    let old = c.add(&lock, "old.txt", b"old").unwrap();
    let dest = scratch.dir("packs");
    let layout = Layout::Packs { hide_used: true };
    c.convert(&dest, PW, None, layout, None, &mut |_, _| {}, &|| false)
        .unwrap();
    let mut one = Vault {
        dir: scratch.dir("one"),
        lock,
        c,
    };
    let mut packs = Vault::open(&dest);

    let film = one.add("film.mp4", &Dice(3).bytes(20_000));
    one.c.set_thumbnail(&one.lock, &film, b"small").unwrap();
    one.edit(&note, b"note of one");
    packs.delete(&old);
    packs.edit(&note, b"note of packs");
    let copy = |v: &Vault| OtherCopy::open_vault(&v.dir, v.c.key_ref_clone()).unwrap();
    let report = packs.merge(&copy(&one)).unwrap();
    assert!(report.same_vault);
    assert_eq!(
        (report.conflicts.len(), &report.added[..]),
        (1, &["film.mp4".to_owned()][..])
    );
    let report = one.merge(&copy(&packs)).unwrap();
    assert_eq!(report.deleted, ["old.txt"]);
    assert_same(&one.files(), &packs.files());
    assert_eq!(one.files().len(), 3);
    assert_eq!(one.files()["film.mp4"].1.as_deref(), Some(&b"small"[..]));
    let (one, mut packs) = (one.reopen(), packs.reopen());
    assert_same(&one.files(), &packs.files());
    assert!(packs.merge(&copy(&one)).unwrap().is_nothing_new());

    // The packs of another folder are not here, so its data is written.
    let mut elsewhere = Vault::create(scratch.dir("elsewhere"), false);
    let report = elsewhere.merge(&copy(&packs)).unwrap();
    assert!(!report.same_vault && report.bytes > 20_000);
    assert_same(&elsewhere.reopen().files(), &packs.files());
}

#[test]
fn a_vault_with_missing_data_is_checked_and_salvaged_but_not_converted() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    let lost = v.add("lost.txt", &[1; LONG]);
    v.add("kept.txt", b"kept");
    let pack = v.c.lookup(&lost).unwrap().pages[0].instance;
    fs::remove_file(v.dir.join(PACKS_DIR).join(file_name(&pack, PACK_ENDING))).unwrap();
    let mut v = v.reopen();
    assert_eq!(v.sync().missing, [lost]);
    assert!(matches!(v.c.read(&lost), Err(ContainerError::NotHere)));
    // Everything that does not need it works.
    v.c.rename(&v.lock, &lost, "renamed.txt").unwrap();

    let report = v.c.check(&mut |_, _| {}, &|| false).unwrap();
    assert!(!report.is_fully_ok() && report.index_ok);
    assert_eq!((report.healthy.len(), report.damaged.len()), (1, 1));
    assert_eq!(report.sync.unwrap().missing, [lost]);
    let quiet = &mut |_, _| {};
    refuses_to_convert(&mut v, &scratch.dir("converted"));

    let options = SalvageOptions::default();
    let dest = scratch.dir("salvaged");
    let report = v.c.salvage(&dest, PW, options, quiet, &|| false).unwrap();
    assert_eq!((report.recovered.len(), report.lost.len()), (1, 1));
    let salvaged = Vault::open(&dest);
    assert_eq!(
        salvaged.files().into_keys().collect::<Vec<_>>(),
        ["kept.txt"]
    );
    assert!(salvaged.sync().is_complete());
}

fn refuses_to_convert(v: &mut Vault, dest: &Path) {
    for layout in [Layout::SingleFile, Layout::Packs { hide_used: true }] {
        let refused =
            v.c.convert(dest, PW, None, layout, None, &mut |_, _| {}, &|| false);
        assert!(matches!(refused, Err(ContainerError::InvalidInput(why)) if why.contains("sync")));
        assert!(!dest.exists());
    }
}

/// Whoever converts a vault deletes the old one, and with it what other
/// devices saved.
#[test]
fn a_vault_with_other_or_unread_states_is_not_converted() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    v.add("base.txt", b"base");
    let mut devices = Devices::new(&scratch, v);
    let [mut a, mut b] = devices.open();
    a.add("from a.txt", b"a");
    b.add("from b.txt", b"b");
    let index_pack =
        b.c.disk
            .packs()
            .unwrap()
            .pack_path(&b.c.index_pages[0].instance);
    drop((a, b));
    devices.sync();
    let dest = scratch.dir("converted");
    let [mut a, b] = devices.open();
    refuses_to_convert(&mut a, &dest);
    let options = SalvageOptions::default();
    let salvaged = scratch.dir("salvaged");
    let report =
        (a.c.salvage(&salvaged, PW, options, &mut |_, _| {}, &|| false)).unwrap();
    assert_eq!(report.sync.unwrap().others, 1);

    let here = a.dir.join(PACKS_DIR).join(index_pack.file_name().unwrap());
    let bytes = fs::read(&here).unwrap();
    fs::remove_file(&here).unwrap();
    let mut a = a.reopen();
    assert_eq!((a.sync().others, a.sync().unread), (0, 1));
    refuses_to_convert(&mut a, &dest);
    fs::write(&here, bytes).unwrap();
    let mut a = a.reopen();
    a.merge_states();
    a.c.convert(
        &dest,
        PW,
        None,
        Layout::SingleFile,
        None,
        &mut |_, _| {},
        &|| false,
    )
    .unwrap();
    assert_same(&Vault::open(&dest).files(), &a.files());
    drop(b);
}

#[test]
fn a_cancelled_copy_leaves_nothing() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), true);
    for i in 0..5 {
        v.add(&format!("{i}"), &[i; 3000]);
    }
    for stop_at in 0..12 {
        let asked = std::cell::Cell::new(0);
        let stop = || {
            asked.set(asked.get() + 1);
            asked.get() > stop_at
        };
        let dest = scratch.dir("copy");
        let layout = Layout::Packs { hide_used: true };
        let result =
            v.c.convert(&dest, PW, None, layout, None, &mut |_, _| {}, &stop);
        match result {
            Err(ContainerError::Cancelled) => {
                let left: Vec<_> = fs::read_dir(&scratch.0).unwrap().flatten().collect();
                assert_eq!(left.len(), 1, "{left:?}");
            }
            Ok(_) => return fs::remove_dir_all(dest).unwrap(),
            Err(e) => panic!("{e}"),
        }
    }
}

proptest! {
    #![proptest_config(Config { failure_persistence: None, ..Config::default() })]

    /// An index can hold anything. Reading it gives one in which no page is
    /// used twice and each is in a pack, or an error.
    #[test]
    fn a_damaged_index_is_refused_or_sound(
        at in any::<proptest::sample::Index>(),
        with in proptest::collection::vec(any::<u8>(), 1..6),
    ) {
        thread_local! {
            static SAMPLE: (Vec<u8>, ContainerParams, u64, Vec<PageRef>) = sample_index();
        }
        SAMPLE.with(|(blob, params, generation, pages)| {
            let good = decode_index(params, *generation, pages, blob);
            prop_assert!(good.is_ok());
            let mut blob = blob.clone();
            let at = at.index(blob.len());
            for (byte, new) in blob[at..].iter_mut().zip(&with) {
                *byte = *new;
            }
            if let Ok(index) = decode_index(params, *generation, pages, &blob) {
                let stamps = &index.stamps.entries;
                prop_assert!(
                    check_page_use(&index.packs, &index.entries, stamps, pages).is_ok()
                );
                for e in &index.entries {
                    let room = data_room(params.page_size) as u64;
                    prop_assert_eq!(e.pages.len() as u64, e.size.div_ceil(room));
                }
            }
            Ok(())
        })?;
    }
}

/// The index of a vault with some files, and what is needed to read it.
fn sample_index() -> (Vec<u8>, ContainerParams, u64, Vec<PageRef>) {
    let scratch = Scratch::new();
    let mut world = World::new(scratch.dir("vault"), true, 11);
    for _ in 0..12 {
        world.step();
    }
    let c = &world.vault().c;
    let pages = c.index_pages.clone();
    let blob = c.pages().index_blob(&pages).unwrap().to_vec();
    (blob, c.params.clone(), c.generation(), pages)
}

/// Byte by byte what docs/FORMAT.md §4.5 says. Change both or neither.
#[test]
fn the_index_is_laid_out_as_documented() {
    let (_, params, _, _) = sample_index();
    let index_pages = [PageRef {
        index: 15,
        instance: [1; 16],
    }];
    let size = (data_room(PAGE) * 3 - 5) as u64;
    let field = |kind: u16, value: &[u8]| {
        let mut out = kind.to_le_bytes().to_vec();
        out.extend((value.len() as u32).to_le_bytes());
        out.extend(value);
        out
    };
    let extent = |pack: u32, first: u16, count: u16| {
        let mut out = pack.to_le_bytes().to_vec();
        out.extend(first.to_le_bytes());
        out.extend(count.to_le_bytes());
        out
    };
    let record = |parts: &[&[u8]]| {
        let record = parts.concat();
        [&(record.len() as u32).to_le_bytes(), record.as_slice()].concat()
    };
    let index_with = |of_file: &[u8], of_folder: &[u8]| {
        let file = record(&[
            &[5; 16],
            &[0],
            &size.to_le_bytes(),
            &[5, 0],
            b"a.txt",
            &[2, 0, 0, 0],
            &extent(0, 3, 2),
            &extent(0, 9, 1),
            &[10, 0, 0, 0],
            &[1, 0, 0, 0],
            &extent(0, 0, 1),
            of_file,
        ]);
        let folder = record(&[
            &[7; 16],
            &[1],
            &[0; 8],
            &[3, 0],
            b"dir",
            &[0; 12],
            of_folder,
        ]);
        let stamps = [
            [1, 1, 0, 0, 0].as_slice(),
            &[9; 16],
            &[0, 4, 0, 0, 0],
            &[2, 0, 0, 0],
            &[&[0; 12], [3, 0, 0, 0].as_slice(), &[0; 4], &[4, 0, 0, 0, 0]].concat(),
            &[&[0; 12], [1, 0, 0, 0].as_slice(), &[0; 4], &[1, 0, 0, 0, 0]].concat(),
        ];
        let blob: [&[u8]; 17] = [
            b"PXCI",
            &[4],
            &params.vault_id,
            &77u64.to_le_bytes(),
            &[8, 0, 0, 0],
            &[3, 0, 0, 0],
            &[1; 16],
            &[&[16, 0, 0], [0; 8].as_slice()].concat(),
            &[2; 16],
            &[&[32, 0, 1], [0; 8].as_slice()].concat(),
            &[3; 16],
            &[&[0, 1, 2], 0x0102_0304_i64.to_le_bytes().as_slice()].concat(),
            &[2, 0, 0, 0],
            &file,
            &folder,
            &field(1, &crate::tags::Tags::new().encode_plain().unwrap()),
            &field(2, &stamps.concat()),
        ];
        blob.concat()
    };
    let read = |blob: &[u8]| decode_index(&params, 77, &index_pages, blob);

    let content_id = field(0x8001, &[6; 16]);
    let moves = field(0x8002, &[1, 0, 0, 0, 2, 0, 0, 0]);
    let blob = index_with(&[content_id.as_slice(), &moves].concat(), &[]);
    let mut index = read(&blob).unwrap();
    let states = [
        PackState::InUse,
        PackState::Padding,
        PackState::Retired { since: 0x0102_0304 },
    ];
    assert!(index.packs.list.iter().map(|p| p.state).eq(states));
    assert_eq!(index.packs.padded, 8);
    let file = &index.entries[0];
    assert_eq!(file.pages_id(), &[6; 16]);
    assert_eq!((file.moves.data, file.moves.thumb), (1, 2));
    let pages: Vec<u32> = file.pages.iter().map(|page| page.index).collect();
    assert_eq!((pages, file.thumb_pages[0].index), (vec![3, 4, 9], 0));
    assert_eq!(index.stamps.entries[0].content.count, 3);

    index.stamps_section = index.stamps.encode(&index.entries, &index.tags);
    let mut again = encode_index_head(&params, PACK_INDEX_VERSION, 77);
    index.packs.encode(&mut again);
    let lists = PageLists::Extents(&index.packs.numbers());
    encode_index_body(&index, lists, &mut again).unwrap();
    assert!(again == blob);

    let two = |field: &[u8]| [field, field].concat();
    assert!(read(&index_with(&[], &[])).is_ok());
    for (of_file, of_folder) in [
        (two(&content_id), vec![]),
        (two(&moves), vec![]),
        (field(0x8002, &[0; 8]), vec![]),
        (field(0x8002, &[1; 9]), vec![]),
        (field(0x8002, &[1; 7]), vec![]),
        (field(0x8001, &[1; 15]), vec![]),
        (vec![], content_id),
        (vec![], moves),
    ] {
        let refused = read(&index_with(&of_file, &of_folder));
        assert!(matches!(refused, Err(ContainerError::Damaged(_))));
    }
    let newer = read(&index_with(&field(0x8003, &[]), &[]));
    assert!(matches!(newer, Err(ContainerError::UnsupportedFormat(_))));

    let doc = include_str!("../../../../../docs/FORMAT.md");
    assert!(doc.contains("critical field `0x8001`, content id (16 bytes)"));
    assert!(doc.contains("critical field `0x8002`, **move counters** (8 bytes)"));
    assert_eq!(super::table::KEPT_FOR, 30 * 24 * 60 * 60);
    assert!(doc.contains("packs that were retired at least 30 days ago"));
    assert!(doc.contains("out of the list 60 days after it was retired"));
}

/// Each way in which an index can say something impossible about pages.
#[test]
fn an_index_that_uses_pages_wrongly_is_refused() {
    type Change<'a> = &'a dyn Fn(&mut LogicalIndex, &mut Vec<PageRef>);
    let (blob, params, generation, pages) = sample_index();
    let index = decode_index(&params, generation, &pages, &blob).unwrap();
    let check = |change: Change| {
        let (mut index, mut pages) = (index.clone(), pages.clone());
        change(&mut index, &mut pages);
        let stamps = &index.stamps.entries;
        check_page_use(&index.packs, &index.entries, stamps, &pages).is_ok()
    };
    assert!(check(&|_, _| {}));
    let mut files = (0..index.entries.len()).filter(|at| !index.entries[*at].pages.is_empty());
    let (a, b) = (files.next().unwrap(), files.next().unwrap());
    let first = |index: &LogicalIndex, at: usize| index.entries[at].pages[0].clone();

    // Two files with one page, unless they are the same version.
    let share: Change = &|index, _| {
        let page = first(index, a);
        index.entries[b].pages.push(page);
    };
    assert!(!check(share));
    assert!(check(&|index, pages| {
        index.stamps.entries[b].content = index.stamps.entries[a].content;
        share(index, pages);
    }));
    let wrong: [Change; 7] = [
        // One page twice in a file, or as its thumbnail.
        &|index, _| {
            let page = first(index, a);
            index.entries[a].pages.push(page);
        },
        &|index, _| {
            let page = first(index, a);
            index.entries[a].thumb_pages.push(page);
        },
        // A page of the index in a file, or twice in the index.
        &|index, pages| index.entries[a].pages.push(pages[0].clone()),
        &|_, pages| pages.push(pages[0].clone()),
        // A pack that is not listed, a page behind its end, a wrong state.
        &|index, _| index.entries[a].pages[0].instance = [9; 16],
        &|index, _| index.entries[a].pages[0].index = MAX_PACK_PAGES,
        &|index, _| {
            let used = first(index, a).instance;
            let pack = index.packs.list.iter_mut().find(|p| p.id == used);
            pack.unwrap().state = PackState::Padding;
        },
    ];
    for (i, change) in wrong.into_iter().enumerate() {
        assert!(!check(change), "change {i}");
    }
}

/// A root that lies about anything counts as one that is not here yet.
#[test]
fn a_root_with_a_wrong_value_does_not_count() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    v.add("a.txt", b"a");
    let (key, params) = (v.c.key_ref_clone(), v.c.params.clone());
    let root = |v: &Vault| {
        let states = read_states(
            &v.c.disk,
            &key,
            &params,
            &crate::container::Opening::default(),
        )
        .unwrap();
        states.current[0].root.clone()
    };
    let good = root(&v);
    let replaced = read_states(
        &v.c.disk,
        &key,
        &params,
        &crate::container::Opening::default(),
    )
    .unwrap()
    .replaced
    .len();
    let page = &good.index_pages[0];
    type Change<'a> = &'a dyn Fn(&mut Root);
    let changes: &[Change] = &[
        &|r| r.generation += 1,
        &|r| r.stamp.count += 1,
        &|r| r.stamp.count = 0,
        &|r| r.stamp.writer = [7; 16],
        &|r| r.index_len += 1,
        &|r| r.index_len = u32::MAX,
        &|r| r.index_pages.push(page.clone()),
        &|r| r.index_pages.clear(),
        &|r| r.index_pages[0].index += 1,
        &|r| r.index_pages[0].index = MAX_PACK_PAGES,
        &|r| r.index_pages[0].instance = [9; 16],
    ];
    for (i, change) in changes.iter().enumerate() {
        let mut bad = good.clone();
        change(&mut bad);
        bad.id = [i as u8; 16];
        let bytes = bad.seal(&key, &params).unwrap();
        let name = format!("roots/{}", file_name(&bad.id, ROOT_ENDING));
        put(&v.dir, &name, &bytes);
        let opened = read_states(
            &v.c.disk,
            &key,
            &params,
            &crate::container::Opening::default(),
        )
        .unwrap();
        // Some can still be told to be of a state that was replaced.
        let others = opened.unread.len() + opened.replaced.len() - replaced;
        assert_eq!((opened.current.len(), others), (1, 1), "change {i}");
        assert_eq!(opened.current[0].id(), good.id);
        // The name is part of what is authenticated.
        fs::remove_file(v.dir.join(&name)).unwrap();
        let bytes = good.seal(&key, &params).unwrap();
        put(&v.dir, &name, &bytes);
        let opened = read_states(
            &v.c.disk,
            &key,
            &params,
            &crate::container::Opening::default(),
        )
        .unwrap();
        assert_eq!((opened.current.len(), opened.unread.len()), (1, 1));
        fs::remove_file(v.dir.join(&name)).unwrap();
    }

    // Other files are none of ours.
    put(&v.dir, "roots/notes.txt", b"x");
    put(&v.dir, "packs/00.pxp", b"x");
    put(&v.dir, "packs/desktop.ini", b"x");
    fs::create_dir(v.dir.join("roots").join(file_name(&[1; 16], ROOT_ENDING))).unwrap();
    assert!(v.reopen().sync().is_complete());
}
