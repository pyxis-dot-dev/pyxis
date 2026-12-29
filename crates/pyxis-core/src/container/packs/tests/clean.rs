//! Tidying, cleaning up and merging by itself: nothing that is still needed
//! is ever deleted, however long a device was away.

use super::*;
use crate::container::EntryKind;
use crate::container::packs::states::State;
use crate::container::stamps::clock;
use std::collections::BTreeSet;

const DAY: i64 = 24 * 60 * 60;

/// Lets this test go on so many seconds later.
fn wait(secs: i64) {
    clock::AHEAD.set(clock::AHEAD.get() + secs);
}

impl Vault {
    /// What opening a vault in the app does.
    fn open_and_merge(dir: &Path) -> Vault {
        let mut v = Vault::open(dir);
        v.c.merge_other_states(&v.lock, &|| false);
        v.c.delete_expired(&v.lock).unwrap();
        v
    }

    fn compact(&mut self) -> Result<(), ContainerError> {
        (self.c).compact_packs(&self.lock, false, &mut |_, _| {}, &|| false)
    }

    fn compact_and_drop_unread(&mut self) -> Result<(), ContainerError> {
        (self.c).compact_packs(&self.lock, true, &mut |_, _| {}, &|| false)
    }
}

/// A version of a file: its content stamp, and what is in it.
type Version = (Dot, Vec<u8>);

/// What several devices did, by the versions of files.
#[derive(Default)]
struct Story {
    /// The content of each version, by the stamp and the id in its pages.
    contents: BTreeMap<(Dot, EntryId), Vec<u8>>,
    /// Versions that a user replaced or deleted, or that a merge joined with
    /// an equal one.
    dropped: HashSet<Version>,
}

impl Story {
    /// Takes in what is new in the vault. Whoever saves a version can read it.
    fn note(&mut self, index: &LogicalIndex, c: &Container) {
        for (e, stamp) in index.entries.iter().zip(&index.stamps.entries) {
            if e.kind == EntryKind::File {
                (self.contents.entry((stamp.content, *e.pages_id())))
                    .or_insert_with(|| c.read(&e.id).expect("a new version").to_vec());
            }
        }
    }

    fn versions(&self, index: &LogicalIndex) -> HashSet<Version> {
        (index.entries.iter().zip(&index.stamps.entries))
            .filter(|(e, _)| e.kind == EntryKind::File)
            .map(|(e, stamp)| {
                let data = &self.contents[&(stamp.content, *e.pages_id())];
                (stamp.content, data.clone())
            })
            .collect()
    }

    /// A merge made `after` out of `before`. Nobody decided anything.
    fn merged(&mut self, before: HashSet<Version>, after: &HashSet<Version>) {
        let held: HashSet<&Vec<u8>> = after.iter().map(|(_, data)| data).collect();
        for gone in before.difference(after) {
            let is_joined = held.contains(&gone.1);
            assert!(
                is_joined || self.dropped.contains(gone),
                "a merge lost {:?}",
                gone.0
            );
        }
        self.dropped.extend(before.difference(after).cloned());
    }
}

/// All data and all thumbnails can be read.
fn assert_all_here(v: &Vault) {
    assert!(v.sync().is_complete(), "{:?}", v.sync());
    let files = v.files();
    for e in (v.c.index.entries.iter()).filter(|e| e.kind == EntryKind::File) {
        let (data, thumb, _) = &files[&e.name];
        assert!(data.is_some(), "the data of {}", e.name);
        let has_thumb = !e.thumb_pages.is_empty();
        assert_eq!(thumb.is_some(), has_thumb, "the thumbnail of {}", e.name);
    }
}

/// Some devices that share a folder over a cloud. For Vault Law 18.
pub(crate) struct Fleet {
    _scratch: Scratch,
    dice: Dice,
    cloud: Cloud,
    dirs: Vec<PathBuf>,
    had: Vec<HashSet<String>>,
    /// Vaults that stay open while the sync app goes on.
    open: Vec<Option<Vault>>,
    /// How far each clock is ahead.
    skew: Vec<i64>,
    time: i64,
    story: Story,
    n: usize,
}

impl Drop for Fleet {
    fn drop(&mut self) {
        clock::AHEAD.set(0);
    }
}

impl Fleet {
    pub(crate) fn new(seed: u64) -> Fleet {
        let scratch = Scratch::new();
        let mut dice = Dice(seed);
        let dirs: Vec<PathBuf> = ["a", "b", "c"].map(|name| scratch.dir(name)).to_vec();
        drop(Vault::create(dirs[0].clone(), dice.roll(2) == 0));
        // Most clocks are right.
        let skew = [0, 1, 2].map(|_| match dice.roll(6) {
            0 => -100 * DAY,
            1 => 100 * DAY,
            _ => 0,
        });
        let mut fleet = Fleet {
            _scratch: scratch,
            dice,
            cloud: Cloud::default(),
            had: vec![HashSet::new(); dirs.len()],
            open: dirs.iter().map(|_| None).collect(),
            dirs,
            skew: skew.to_vec(),
            time: 0,
            story: Story::default(),
            n: 0,
        };
        fleet.sync_all();
        fleet
    }

    /// Brings some of what is new from the device to the cloud, and some to
    /// the device. Of 10, `up` and `down` arrive.
    fn sync(&mut self, at: usize, up: usize, down: usize) {
        fs::create_dir_all(&self.dirs[at]).unwrap();
        let (dir, had, dice) = (&self.dirs[at], &mut self.had[at], &mut self.dice);
        self.cloud.upload(dir, had, |_| dice.roll(10) < up);
        self.cloud.download(dir, had, |_| dice.roll(10) < down);
    }

    /// Whether the cloud has all that any device has.
    fn is_uploaded(&self) -> bool {
        (self.dirs.iter().zip(&self.had))
            .all(|(dir, had)| on_disk(dir).keys().eq(had.iter().collect::<BTreeSet<_>>()))
    }

    fn sync_all(&mut self) {
        for _ in 0..2 {
            for at in 0..self.dirs.len() {
                self.sync(at, 10, 10);
            }
        }
    }

    /// Goes to the device `at`: from now on, its clock is the one that counts.
    fn at(&self, at: usize) {
        clock::AHEAD.set(self.time + self.skew[at]);
    }

    /// Opens the vault on the device `at`, and merges and cleans up. `None` if
    /// the old state was deleted, and no newer one is completely here yet.
    fn unlock(&mut self, at: usize) -> Option<Vault> {
        self.at(at);
        let mut v = match Vault::try_open(&self.dirs[at]) {
            Err(ContainerError::NotSynced) => return None,
            v => v.unwrap(),
        };
        self.merge(&mut v);
        let before = self.readable(&v);
        v.c.delete_expired(&v.lock).unwrap();
        let after = self.readable(&v);
        for (stamp, data) in self.story.versions(&v.c.index) {
            let version = (stamp, data);
            let is_lost = before.contains(&version) && !after.contains(&version);
            assert!(!is_lost, "{stamp:?} was only in an older state");
        }
        Some(v)
    }

    /// The versions whose data is in this folder, whichever state has it.
    fn readable(&self, v: &Vault) -> HashSet<Version> {
        let packs = v.c.disk.packs().unwrap();
        let roots = list_files(&v.dir.join(ROOTS_DIR), ROOT_ENDING).unwrap();
        let states = (roots.into_iter())
            .filter_map(|(id, _)| State::read(&v.c.disk, id, &v.c.key, &v.c.params).ok());
        let mut found = HashSet::new();
        for state in states {
            for (e, stamp) in state.index.entries.iter().zip(&state.index.stamps.entries) {
                let is_here = || packs.check_here(PAGE, &state.index, &e.pages).is_ok();
                if e.kind == EntryKind::File && is_here() {
                    let data = &self.story.contents[&(stamp.content, *e.pages_id())];
                    found.insert((stamp.content, data.clone()));
                }
            }
        }
        found
    }

    fn merge(&mut self, v: &mut Vault) {
        let roots = |v: &Vault| list_files(&v.dir.join(ROOTS_DIR), ROOT_ENDING).unwrap();
        let known = roots(v);
        let mut before = self.story.versions(&v.c.index);
        let mut others = Vec::new();
        for state in v.c.other_states() {
            let other = OtherCopy::open_state(&v.c, &state.file).unwrap();
            others.push((state, self.story.versions(other.index())));
        }
        let done = v.c.merge_other_states(&v.lock, &|| false);
        for e in &done.left {
            let is_missing = matches!(e, ContainerError::NotHere)
                || e.to_string().contains("not completely synced");
            assert!(is_missing, "{e}");
        }
        // Each merge saves a state, and another device may get only that.
        for (id, _) in roots(v).into_iter().filter(|root| !known.contains(root)) {
            let state = State::read(&v.c.disk, id, &v.c.key, &v.c.params).unwrap();
            let open = std::mem::replace(&mut v.c.index, state.index);
            self.story.note(&v.c.index, &v.c);
            before.extend(self.story.versions(&v.c.index));
            v.c.index = open;
        }
        self.story.note(&v.c.index, &v.c);
        let left = v.c.other_states();
        assert_eq!(left.len(), done.left.len());
        others.retain(|(state, _)| !left.contains(state));
        before.extend(others.into_iter().flat_map(|(_, versions)| versions));
        let after = self.story.versions(&v.c.index);
        self.story.merged(before, &after);
    }

    /// The user does something on this device.
    fn change(&mut self, v: &mut Vault) {
        self.n += 1;
        let (n, dice) = (self.n, &mut self.dice);
        let len = [0, 40, 700, 3000, 20_000][dice.roll(5)];
        let mut data = dice.bytes(len);
        data.extend(n.to_le_bytes());
        let ids: Vec<EntryId> = v.c.list().iter().map(|e| e.id).collect();
        let id = (!ids.is_empty()).then(|| ids[dice.roll(ids.len())]);
        let before = self.story.versions(&v.c.index);
        let done = match (dice.roll(10), id) {
            (0, Some(id)) => v.c.replace_content(&v.lock, &id, &data),
            (1, Some(id)) => v.c.rename(&v.lock, &id, &format!("renamed {n}")),
            (2 | 3, Some(id)) => v.c.delete(&v.lock, &id),
            (4, Some(id)) => v.c.set_thumbnail(&v.lock, &id, &data),
            (5, Some(id)) => v.c.copy(&v.lock, &id, &format!("copy {n}")).map(drop),
            // The same file on several devices.
            (6, _) => match v.c.add(&v.lock, &format!("same {}", n % 4), b"same") {
                Err(ContainerError::NameTaken(_)) => Ok(()),
                done => done.map(drop),
            },
            (7, _) => {
                let files = (0..4).map(|i| {
                    let mut data = data.clone();
                    data.push(i);
                    (format!("batch {n} {i}"), data.len() as u64, data)
                });
                let mut batch = Batch(files.collect());
                v.c.add_batch(&v.lock, &mut batch).map(drop)
            }
            _ => v.c.add(&v.lock, &format!("file {n}"), &data).map(drop),
        };
        match done {
            Ok(()) | Err(ContainerError::NotHere) => {}
            Err(e) => panic!("{e}"),
        }
        self.story.note(&v.c.index, &v.c);
        let after = self.story.versions(&v.c.index);
        self.story
            .dropped
            .extend(before.difference(&after).cloned());
    }

    /// Some time later, a device gets some of the files, merges, cleans up and
    /// makes changes. Panics if something is lost that was not dropped.
    pub(crate) fn step(&mut self) {
        let at = self.dice.roll(self.dirs.len());
        self.time += [0, 0, 1, 5, 12, 40][self.dice.roll(6)] * DAY;
        self.at(at);
        let mut all_here = false;
        if self.dice.roll(2) == 0 {
            let (up, down) = (1 + self.dice.roll(15), 1 + self.dice.roll(15));
            self.sync(at, up, down);
            all_here = down > 9 && self.is_uploaded();
        }
        let mut v = match self.open[at].take() {
            Some(mut v) => {
                v.c.look_for_states().unwrap();
                if self.dice.roll(2) == 0 {
                    self.merge(&mut v);
                }
                v
            }
            None => match self.unlock(at) {
                None if !all_here => return,
                v => v.unwrap(),
            },
        };
        if all_here && v.c.other_states().is_empty() {
            assert_all_here(&v);
        }
        // The others may have saved something that has not arrived.
        let sync = v.sync();
        if sync.others == 0 && sync.missing.is_empty() && self.dice.roll(8) == 0 {
            let before = v.files();
            if all_here {
                v.compact_and_drop_unread().unwrap();
            } else {
                v.compact().unwrap();
            }
            assert_same(&v.files(), &before);
        }
        for _ in 0..self.dice.roll(4) {
            self.change(&mut v);
        }
        let stays_open = self.dice.roll(3) == 0;
        self.open[at] = stays_open.then_some(v);
    }

    /// Syncs everything until nothing changes, and compares the devices. Panics
    /// if they differ, or do not have exactly what nobody dropped.
    pub(crate) fn finish(&mut self) {
        self.open.iter_mut().for_each(|v| *v = None);
        for round in 0.. {
            self.sync_all();
            let before: Vec<String> = self.cloud.files.keys().cloned().collect();
            for at in 0..self.dirs.len() {
                assert_all_here(&self.unlock(at).unwrap());
            }
            self.sync_all();
            if self.cloud.files.keys().eq(&before) {
                break;
            }
            assert!(round < 6, "the devices never stop saving");
        }
        let all: Vec<Vault> = (0..self.dirs.len())
            .map(|at| self.unlock(at).unwrap())
            .collect();
        for v in &all {
            assert_same(&v.files(), &all[0].files());
        }
        let alive = self.story.versions(&all[0].c.index);
        for (stamp, version) in &self.story.contents {
            let version = (stamp.0, version.clone());
            let is_dropped = self.story.dropped.contains(&version);
            assert!(is_dropped != alive.contains(&version), "{stamp:?}");
        }
    }
}

/// The packs and roots that are here.
fn count(dir: &Path) -> (usize, usize) {
    let files = pack_files(dir).unwrap();
    let roots = files.iter().filter(|f| f.path.starts_with(ROOTS_DIR));
    let roots = roots.count();
    (files.len() - roots, roots)
}

#[test]
fn small_saves_share_packs() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    for i in 0..100u8 {
        v.add(&format!("{i}"), &[i; 50]);
    }
    let in_use = |v: &Vault| {
        (v.table().list.iter())
            .filter(|p| p.state == PackState::InUse)
            .count()
    };
    assert!(in_use(&v) < 20, "{}", in_use(&v));
    let files = v.files();
    assert!((0..100u8).all(|i| files[&format!("{i}")].0 == Some(vec![i; 50])));
    wait(31 * DAY);
    let dir = v.dir.clone();
    drop(v);
    let v = Vault::open_and_merge(&dir);
    assert_same(&v.files(), &files);
    assert_eq!(count(&dir), (in_use(&v), 1));
}

#[test]
fn a_month_can_be_recovered_and_not_more() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    let dir = v.dir.clone();
    let ids = ["a", "b", "c"].map(|name| v.add(name, &[1; LONG]));
    let pack = |v: &Vault, id| v.c.pack_pages_for_test(id)[0].0.clone();
    let [a, b, _] = ids.each_ref().map(|id| pack(&v, id));
    wait(40 * DAY);
    v.delete(&ids[0]);
    let after_a = v.files();
    wait(20 * DAY);
    v.delete(&ids[1]);
    wait(9 * DAY);
    drop(v);
    let v = Vault::open_and_merge(&dir);
    assert!(a.exists() && b.exists());
    drop(v);
    wait(2 * DAY);
    let v = Vault::open_and_merge(&dir);
    assert!(!a.exists() && b.exists());
    assert_eq!(count(&dir).1, 2);
    let after_b = v.files();
    let newest = v.c.root_path_for_test();
    drop(v);
    // The state of a month ago is complete, should the newest one get lost.
    let bytes = fs::read(&newest).unwrap();
    fs::remove_file(&newest).unwrap();
    let v = Vault::open_and_merge(&dir);
    assert!(v.sync().is_complete());
    assert_same(&v.files(), &after_a);
    drop(v);
    fs::write(&newest, bytes).unwrap();
    wait(40 * DAY);
    let mut v = Vault::open_and_merge(&dir);
    assert_eq!((b.exists(), count(&dir).1), (false, 1));
    assert_same(&v.files(), &after_b);
    // The list forgets a pack some time after its file is gone.
    let len = v.table().list.len();
    v.add("d", b"d");
    assert!(v.table().list.len() < len + 1);
}

#[test]
fn what_was_not_deleted_in_time_is_deleted_the_next_time() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    let dir = v.dir.clone();
    for i in 0..40 {
        let id = v.add(&format!("old {i}"), &[1; LONG]);
        v.delete(&id);
    }
    v.add("kept", b"kept");
    let files = v.files();
    wait(70 * DAY);
    v.add("new", b"new");
    wait(70 * DAY);
    v.add("newer", b"newer");
    drop(v);
    let all = count(&dir);
    for left in [0_usize, 3, 30, 1000] {
        let mut v = Vault::try_open(&dir).unwrap();
        let before = count(&dir);
        let left = std::cell::Cell::new(left);
        let goes_on = || left.replace(left.get().saturating_sub(1)) > 0;
        v.c.delete_expired_while(&v.lock, &goes_on).unwrap();
        assert!(count(&dir).0 <= before.0 && count(&dir).1 <= before.1);
        drop(v);
        // What is left is a vault like any other.
        let v = Vault::try_open(&dir).unwrap();
        assert!(v.sync().is_complete());
        let now = v.files();
        assert!(files.iter().all(|(name, file)| now.get(name) == Some(file)));
    }
    let (packs, roots) = count(&dir);
    assert!(packs < all.0 && roots < 4, "{packs} {roots}");
}

#[test]
fn opening_says_how_far_it_is_and_can_be_cancelled() {
    use crate::container::Opening;
    use std::sync::atomic::{AtomicU64, Ordering};
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    for i in 0..40 {
        v.add(&format!("file {i}"), b"x");
    }
    let (dir, key) = (v.dir.clone(), v.c.key_ref_clone());
    let roots = count(&dir).1 as u64;
    drop(v);
    let lock = store::open_exclusive(&dir).unwrap().0;
    let read = AtomicU64::new(0);
    let progress = |done, total| {
        assert_eq!(total, roots);
        read.fetch_max(done, Ordering::SeqCst);
    };
    let open = |should_stop: &(dyn Fn() -> bool + Sync)| {
        let (progress, should_stop): (&(dyn Fn(u64, u64) + Sync), _) = (&progress, should_stop);
        let opening = Opening {
            progress,
            should_stop,
        };
        Container::open_watched(&dir, key.duplicate(), &lock, &opening).map(drop)
    };
    open(&|| false).unwrap();
    assert_eq!(read.swap(0, Ordering::SeqCst), roots);
    let stopped = open(&|| read.load(Ordering::SeqCst) >= 5);
    assert!(matches!(stopped, Err(ContainerError::Cancelled)));
    assert!(read.load(Ordering::SeqCst) < roots);
    open(&|| false).unwrap();
}

#[test]
fn nothing_is_deleted_before_other_states_are_merged() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    let id = v.add("a", &[1; LONG]);
    v.delete(&id);
    let mut devices = Devices::new(&scratch, v);
    let [mut a, mut b] = devices.open();
    a.add("of a", b"a");
    b.add("of b", b"b");
    drop([a, b]);
    devices.sync();
    wait(50 * DAY);
    let [mut a, _b] = devices.open();
    let before = count(&a.dir);
    a.c.delete_expired(&a.lock).unwrap();
    assert_eq!(count(&a.dir), before);
    assert_eq!(a.c.merge_other_states(&a.lock, &|| false).merged.len(), 1);
    let done = a.c.delete_expired(&a.lock).unwrap();
    assert!(done.packs > 0 && done.roots > 0, "{done:?}");
    assert_eq!(a.files().len(), 2);
}

/// Merging one state may need a pack that another one has replaced, but not
/// after that one is merged.
#[test]
fn it_does_not_matter_which_state_is_first() {
    let scratch = Scratch::new();
    let dirs = ["a", "b", "c"].map(|name| scratch.dir(name));
    let copy = |from: usize, to: usize| {
        for (name, bytes) in on_disk(&dirs[from]) {
            put(&dirs[to], &name, &bytes);
        }
    };
    drop(Vault::create(dirs[0].clone(), false));
    copy(0, 1);
    let mut b = Vault::open(&dirs[1]);
    let id = b.add("same", &[7; LONG]);
    let old = b.c.pack_pages_for_test(&id)[0].0.clone();
    copy(1, 2);
    b.add("1 of b", b"b");
    b.add("2 of b", b"b");
    Vault::open(&dirs[2]).compact().unwrap();
    let mut a = Vault::open(&dirs[0]);
    a.add("same", &[7; LONG]);
    for i in 0..5 {
        a.add(&format!("{i} of a"), b"a");
    }
    drop((a, b));
    copy(1, 0);
    copy(2, 0);
    fs::remove_file(dirs[0].join(old.strip_prefix(&dirs[1]).unwrap())).unwrap();

    let mut a = Vault::open(&dirs[0]);
    let others = a.c.other_states();
    assert_eq!(others.len(), 2);
    let of_b = OtherCopy::open_state(&a.c, &others[0].file).unwrap();
    assert!(a.c.plan_merge(&of_b, &|| false).is_err());
    let done = a.c.merge_other_states(&a.lock, &|| false);
    assert_eq!((done.merged.len(), done.left.len()), (2, 0));
    assert!(a.sync().is_complete());
    assert_eq!(a.files().len(), 8);
}

/// Two devices merge the same states, and each saves that. Merging these two
/// must not lead to another save, or they would never come to an end.
#[test]
fn devices_that_merge_at_once_come_to_an_end() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), true);
    let note = v.add("note", b"note");
    let mut devices = Devices::new(&scratch, v);
    let [mut a, mut b] = devices.open();
    a.edit(&note, b"note of a");
    b.edit(&note, b"note of b");
    b.add("same", b"same");
    a.add("same", b"same");
    drop([a, b]);
    devices.sync();
    let both = devices.dirs.clone().map(|dir| Vault::open_and_merge(&dir));
    assert_same(&both[0].files(), &both[1].files());
    assert_eq!(both[0].files().len(), 3);
    drop(both);
    devices.sync();
    let before = devices.dirs.clone().map(|dir| count(&dir));
    let both = devices.dirs.clone().map(|dir| Vault::open_and_merge(&dir));
    assert_eq!(devices.dirs.clone().map(|dir| count(&dir)), before);
    for v in &both {
        assert!(v.sync().is_complete());
        let places = |v: &Vault| -> Vec<_> {
            let list = v.c.index.entries.iter();
            let mut list: Vec<_> = list
                .map(|e| (e.id, e.pages.first().map(|page| page.instance)))
                .collect();
            list.sort();
            list
        };
        assert_eq!(places(v), places(&both[0]));
    }
}

/// A device is away for months, with a change of its own. Meanwhile all that
/// it had was put into other packs and the old ones were deleted.
#[test]
fn a_device_can_be_away_for_months() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    let ids = ["x", "y"].map(|name| v.add(name, name.as_bytes()));
    let mut devices = Devices::new(&scratch, v);
    let [mut a, mut b] = devices.open();
    let old = b.c.pack_pages_for_test(&ids[0])[0].0.clone();
    b.c.rename(&b.lock, &ids[0], "x of b").unwrap();
    b.add("new of b", b"b");
    drop(b);
    a.c.set_thumbnail(&a.lock, &ids[1], b"thumbnail").unwrap();
    wait(100 * DAY);
    a.compact().unwrap();
    drop(a);
    devices.sync();
    assert!(!old.exists());
    let [mut a, mut b] = devices.dirs.clone().map(|dir| Vault::open_and_merge(&dir));
    for v in [&mut a, &mut b] {
        assert!(v.sync().is_complete());
        let files = v.files();
        let names: Vec<_> = files.keys().map(String::as_str).collect();
        assert_eq!(names, ["new of b", "x of b", "y"]);
        assert_eq!(files["x of b"].0.as_deref(), Some(b"x".as_slice()));
        assert_eq!(files["y"].1.as_deref(), Some(b"thumbnail".as_slice()));
    }
}

#[test]
fn a_session_sees_what_arrives() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    v.add("a", b"a");
    let mut devices = Devices::new(&scratch, v);
    let [mut a, mut b] = devices.open();
    b.add("b", b"b");
    drop(b);
    devices.sync();
    assert_eq!(a.sync().others, 0);
    a.c.look_for_states().unwrap();
    assert_eq!(a.sync().others, 1);
    assert_eq!(a.files().len(), 1);
    // A change is not in the way of it.
    a.add("c", b"c");
    assert_eq!(a.sync().others, 1);
    a.merge_states();
    assert!(a.sync().is_complete());
    assert_eq!(a.files().len(), 3);
    a.c.look_for_states().unwrap();
    assert!(a.sync().is_complete());
    let a = a.reopen();
    assert!(a.sync().is_complete());
}

#[test]
fn a_compacted_vault_has_only_what_it_needs() {
    for hide_used in [false, true] {
        let scratch = Scratch::new();
        let mut v = Vault::create(scratch.dir("vault"), hide_used);
        let ids: Vec<_> = (0..80u8)
            .map(|i| v.add(&format!("{i}"), &vec![i; 100 + 200 * usize::from(i)]))
            .collect();
        for id in ids.iter().step_by(3) {
            v.delete(id);
        }
        let files = v.files();
        let before = size_of_packs(&v.dir);
        let old = on_disk(&v.dir);
        let plan = v.c.cleanup_plan().unwrap().unwrap();
        v.compact().unwrap();
        assert_same(&v.files(), &files);
        assert_eq!(v.c.cleanup_plan().unwrap(), None);
        let after = size_of_packs(&v.dir);
        assert!(after < before / 2, "{before} {after}");
        // The plan does not know exactly how long the index gets.
        let proposed = plan.proposed_bytes as usize;
        assert!(proposed.abs_diff(after) <= 40 * 1024, "{proposed} {after}");
        let written = on_disk(&v.dir).into_iter();
        let written = written.filter(|(name, _)| !old.contains_key(name));
        let written: usize = written.map(|(_, bytes)| bytes.len()).sum();
        let planned = plan.written_bytes as usize;
        assert!(
            planned.abs_diff(written) <= 40 * 1024,
            "{planned} {written}"
        );
        let mut v = v.reopen();
        assert_same(&v.files(), &files);
        let needed =
            (v.table().list.iter()).filter(|p| !matches!(p.state, PackState::Retired { .. }));
        let needed: usize = needed.map(|p| p.pages as usize).sum();
        assert_eq!(needed * PAGE as usize, after);
        assert_eq!(count(&v.dir).1, 1);
        if hide_used {
            let padding = (v.table().list.iter()).filter(|p| p.state == PackState::Padding);
            let largest = padding.map(|p| p.pages as usize).max().unwrap_or(0);
            let padded = v.table().padded as usize * 16;
            assert!((padded..=padded + largest).contains(&needed));
        }
        v.add("more", b"more");
        assert!(
            (v.table().list.iter()).all(|p| v.c.disk.packs().unwrap().pack_path(&p.id).exists())
        );
    }
}

#[test]
fn a_crash_while_compacting_loses_nothing() {
    for crash in [CrashAt::BeforeSuperblock, CrashAt::SuperblockNotConfirmed] {
        let scratch = Scratch::new();
        let mut v = Vault::create(scratch.dir("vault"), true);
        let ids: Vec<_> = (0..30u8)
            .map(|i| v.add(&format!("{i}"), &vec![i; 3000]))
            .collect();
        for id in ids.iter().step_by(2) {
            v.delete(id);
        }
        let files = v.files();
        let crashed = v.c.compact_packs_crashing(&v.lock, crash);
        assert!(matches!(crashed, Err(ContainerError::SimulatedCrash)));
        let mut v = v.reopen();
        assert_same(&v.files(), &files);
        v.add("later", b"later");
        wait(2 * DAY);
        // Whose the packs without a root are cannot be known. After a month,
        // the user can say that nobody needs them.
        v.compact_and_drop_unread().unwrap();
        wait(30 * DAY);
        v.compact_and_drop_unread().unwrap();
        assert_eq!(v.files().len(), files.len() + 1);
        let in_use = v.table().list.iter();
        let in_use = in_use.filter(|p| !matches!(p.state, PackState::Retired { .. }));
        assert_eq!(count(&v.dir), (in_use.count(), 1));
    }
}

#[test]
fn what_nothing_refers_to_is_deleted_after_a_month_if_the_user_says_so() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    v.add("a", b"a");
    let (pack, root) = (
        format!("{PACKS_DIR}/{}.pxp", "5".repeat(32)),
        format!("{ROOTS_DIR}/{}.pxr", "6".repeat(32)),
    );
    put(&v.dir, &pack, &[7; 16 * PAGE as usize]);
    put(&v.dir, &root, &[7; 4096]);
    // A sync app may set the time the file has on another device.
    let long_ago = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1 << 30);
    for name in [&pack, &root] {
        let file = File::options().append(true).open(v.dir.join(name)).unwrap();
        file.set_modified(long_ago).unwrap();
    }
    let here = |v: &Vault| [&pack, &root].map(|name| v.dir.join(name).exists());
    let old = |v: &Vault| v.c.cleanup_plan().unwrap().map_or(0, |plan| plan.unread);
    for day in [0, 29] {
        wait(day * DAY);
        v.compact_and_drop_unread().unwrap();
        assert_eq!((here(&v), old(&v)), ([true, true], 0));
    }
    wait(2 * DAY);
    assert_eq!(old(&v), 1);
    v.compact().unwrap();
    v.c.delete_expired(&v.lock).unwrap();
    assert_eq!(here(&v), [true, true]);
    v.compact_and_drop_unread().unwrap();
    assert_eq!((here(&v), old(&v)), ([false, false], 0));
    assert!(v.sync().is_complete());
    assert_eq!(v.files().len(), 1);
}

/// A vault with a hundred files in half empty packs, on two devices.
fn sparse_vault(scratch: &Scratch) -> Devices {
    let mut v = Vault::create(scratch.dir("vault"), false);
    let files = (0..200u8).map(|i| (format!("{i}"), LONG as u64, vec![i; LONG]));
    (v.c.add_batch(&v.lock, &mut Batch(files.collect()))).unwrap();
    let deletes = v.c.list().iter().step_by(2).map(|e| e.id).collect();
    let changes = crate::container::ContainerChanges {
        deletes,
        ..Default::default()
    };
    v.c.apply_changes(&v.lock, changes).unwrap();
    Devices::new(scratch, v)
}

fn index_packs(v: &Vault) -> HashSet<String> {
    (v.c.index_pages.iter())
        .map(|page| format!("{PACKS_DIR}/{}", file_name(&page.instance, PACK_ENDING)))
        .collect()
}

/// What B has compacted may never arrive. Then the old packs are all there is.
#[test]
fn nothing_is_deleted_before_what_replaces_it_is_here() {
    let scratch = Scratch::new();
    let mut devices = sparse_vault(&scratch);
    let [a, mut b] = devices.open();
    let (dir, want, old) = (a.dir.clone(), a.files(), on_disk(&a.dir));
    drop(a);
    b.compact().unwrap();
    let first = index_packs(&b);
    for (name, bytes) in on_disk(&b.dir) {
        if name.starts_with(ROOTS_DIR) || first.contains(&name) {
            put(&dir, &name, &bytes);
        }
    }
    drop(b);
    for _ in 0..2 {
        wait(40 * DAY);
        let mut a = Vault::open_and_merge(&dir);
        assert!(!a.sync().missing.is_empty());
        assert!(matches!(a.compact(), Err(ContainerError::InvalidInput(_))));
        assert!(old.keys().all(|name| dir.join(name).exists()));
    }
    devices.sync();
    let a = Vault::open_and_merge(&dir);
    assert!(a.sync().is_complete());
    assert_same(&a.files(), &want);
}

/// B has only cleaned up. A part of that arrives, and then nothing for a
/// while. If A deleted it, both would have deleted what the other one kept.
#[test]
fn a_part_of_a_save_is_kept_for_the_rest() {
    let scratch = Scratch::new();
    let mut devices = sparse_vault(&scratch);
    let [mut a, mut b] = devices.open();
    let (want, old) = (a.files(), on_disk(&a.dir));
    b.compact().unwrap();
    let last = index_packs(&b);
    drop(b);
    let (cloud, had) = (&mut devices.cloud, &mut devices.had);
    cloud.upload(&devices.dirs[1], &mut had[1], |name| {
        name.starts_with(PACKS_DIR) && !last.contains(name) && !old.contains_key(name)
    });
    cloud.download(&devices.dirs[0], &mut had[0], |_| true);
    wait(20 * DAY);
    assert!(a.sync().is_complete());
    a.compact_and_drop_unread().unwrap();
    assert_same(&a.files(), &want);
    drop(a);
    devices.sync();
    for dir in devices.dirs.clone() {
        let v = Vault::open_and_merge(&dir);
        assert!(v.sync().is_complete());
        assert_same(&v.files(), &want);
    }
}

/// A plan is worked out from the index. That changes when a state is taken
/// in, and what that one brought must not get lost.
#[test]
fn a_plan_is_void_when_a_state_is_taken_in() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    let id = v.add("f", &[7; 2000]);
    let mut devices = Devices::new(&scratch, v);
    let [mut a, mut b] = devices.open();
    let c = scratch.dir("c");
    on_disk(&a.dir)
        .iter()
        .for_each(|(name, bytes)| put(&c, name, bytes));
    b.add("of b", b"b");
    drop(b);
    devices.sync();
    a.c.look_for_states().unwrap();
    let other = OtherCopy::open_state(&a.c, &a.c.other_states()[0].file).unwrap();
    let plan = a.c.plan_merge(&other, &|| false).unwrap();
    let mut c = Vault::open(&c);
    c.c.set_thumbnail(&c.lock, &id, b"thumbnail").unwrap();
    on_disk(&c.dir)
        .iter()
        .for_each(|(name, bytes)| put(&a.dir, name, bytes));
    a.c.look_for_states().unwrap();
    assert_eq!(a.sync().others, 1, "the state of C is taken in");
    let choices = MergeChoices::default();
    (a.c)
        .merge(&a.lock, &other, &plan, &choices, &mut |_, _| {}, &|| false)
        .unwrap();
    for a in [a.files(), a.reopen().files()] {
        assert_eq!(a["f"].1.as_deref(), Some(b"thumbnail".as_slice()));
        assert_eq!(a.len(), 2);
    }
}

/// Also above one that was taken in while the vault was open. If the root of
/// that one cannot be deleted, it is still known as replaced.
#[test]
fn a_save_ranks_above_all_it_replaces() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    let id = v.add("f", &[7; LONG]);
    let mut devices = Devices::new(&scratch, v);
    let [mut a, mut b] = devices.open();
    for i in 0..5 {
        b.c.set_thumbnail(&b.lock, &id, &[i; 10]).unwrap();
    }
    let (generation, root) = (b.c.generation, b.c.root_path_for_test());
    let root = format!("{ROOTS_DIR}/{}", root.file_name().unwrap().display());
    drop(b);
    devices.sync();
    a.c.look_for_states().unwrap();
    assert!(a.sync().is_complete());
    a.add("later", b"later");
    assert!(a.c.generation > generation);
    let bytes = fs::read(a.dir.join(&root)).unwrap();
    a.compact().unwrap();
    put(&a.dir, &root, &bytes);
    let dir = a.dir.clone();
    drop(a);
    wait(40 * DAY);
    let a = Vault::open_and_merge(&dir);
    assert!(a.sync().is_complete());
    assert!(!dir.join(&root).exists());
}

/// The time starts when a state is replaced, not when a later one is saved
/// that does not know of it.
#[test]
fn a_state_stays_for_a_month_after_it_was_replaced() {
    let scratch = Scratch::new();
    let v = Vault::create(scratch.dir("vault"), false);
    let mut devices = Devices::new(&scratch, v);
    let [mut a, mut b] = devices.open();
    a.add("of a", b"a");
    let root = a.c.root_path_for_test();
    let want = a.files();
    wait(DAY);
    for i in 0..5 {
        b.add(&format!("{i} of b"), b"b");
    }
    drop((a, b));
    wait(39 * DAY);
    devices.sync();
    for day in [0, 1, 28] {
        wait(day * DAY);
        drop(Vault::open_and_merge(&devices.dirs[0]));
        assert!(root.exists(), "day {day}");
    }
    // It opens completely, should the later ones get lost.
    let id = root.file_stem().unwrap().to_str().unwrap().to_owned();
    let copy = scratch.dir("copy");
    for (name, bytes) in on_disk(&devices.dirs[0]) {
        if !name.starts_with(ROOTS_DIR) || name.contains(&id) {
            put(&copy, &name, &bytes);
        }
    }
    let old = Vault::open(&copy);
    assert!(old.sync().is_complete());
    assert_same(&old.files(), &want);
    wait(2 * DAY);
    drop(Vault::open_and_merge(&devices.dirs[0]));
    assert!(!root.exists());
}

/// Two equal states stay until the next change. Deleted data does not.
#[test]
fn equal_states_do_not_stop_the_cleanup() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    let id = v.add("secret", &[7; LONG]);
    let note = v.add("note", b"note");
    let secret = v.c.pack_pages_for_test(&id)[0].0.clone();
    v.delete(&id);
    let mut devices = Devices::new(&scratch, v);
    let [mut a, mut b] = devices.open();
    a.c.set_thumbnail(&a.lock, &note, b"1").unwrap();
    b.c.set_thumbnail(&b.lock, &note, b"2").unwrap();
    drop((a, b));
    devices.sync();
    wait(40 * DAY);
    let v = Vault::open_and_merge(&devices.dirs[0]);
    assert!(!secret.exists());
    assert_all_here(&v);
    let v = v.reopen();
    assert_all_here(&v);
    assert!(v.files()["note"].1.is_some());
}

/// Padding that arrives after a merge of the state it is from is still
/// padding: it is given up when the vault fills. Some that was given up stays
/// so, whichever state is merged later.
#[test]
fn late_padding_is_not_forgotten() {
    let scratch = Scratch::new();
    let v = Vault::create(scratch.dir("vault"), true);
    let devices = Devices::new(&scratch, v);
    let [mut a, mut b] = devices.open();
    b.add("of b", b"b");
    while a.table().padded == b.table().padded {
        a.add(&format!("{}", a.table().list.len()), &[1; LONG]);
    }
    let is_padding = |pack: &&PackInfo| pack.state == PackState::Padding;
    let new: Vec<_> = (a.table().list.iter().filter(is_padding))
        .filter(|pack| !b.table().list.contains(pack))
        .map(|pack| format!("{PACKS_DIR}/{}", file_name(&pack.id, PACK_ENDING)))
        .collect();
    assert!(!new.is_empty());
    let of_a = on_disk(&a.dir);
    for (name, bytes) in &of_a {
        if !new.contains(name) {
            put(&b.dir, name, bytes);
        }
    }
    let mut b = b.reopen();
    b.merge_states();
    new.iter().for_each(|name| put(&b.dir, name, &of_a[name]));
    let plan = |v: &Vault| v.c.cleanup_plan().unwrap();
    assert_eq!(plan(&b).map_or(0, |plan| plan.unread), 0);

    let here = |v: &Vault| new.iter().filter(|name| v.dir.join(name).exists()).count();
    let padded = b.table().padded;
    while here(&b) > 0 {
        b.add(&format!("more {}", b.table().list.len()), &[1; LONG]);
        assert_eq!(b.table().padded, padded);
    }
    // To A, it has not got its deletion yet.
    for name in on_disk(&b.dir)
        .keys()
        .filter(|name| !of_a.contains_key(*name))
    {
        put(&a.dir, name, &fs::read(b.dir.join(name)).unwrap());
    }
    assert_eq!(here(&a), new.len());
    a.add("of a", b"a");
    let mut a = a.reopen();
    a.merge_states();
    a.c.delete_expired(&a.lock).unwrap();
    assert_eq!(here(&a), 0);
    assert!(a.sync().is_complete());
}
