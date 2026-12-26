//! Merging real vault files. What the rule keeps is tested in
//! `rule_tests.rs`; here it is about reading, writing and refusing.

use super::*;
use crate::container::{CONTAINER_FILE, HEADER_FILE, INDEX_VERSION, data_offset, rekey};
use crate::rekey::{RekeyObserver, RekeyOptions};
use crate::store;
use crate::vault::{Algorithm, unlock};
use std::sync::atomic::{AtomicUsize, Ordering};

const PW: &[u8] = b"testpass";
const PAGE: u32 = 1024;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pyxis-container-merge-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// An open vault.
struct Vault {
    dir: PathBuf,
    lock: VaultLock,
    c: Container,
}

impl Vault {
    fn create(dir: PathBuf, page_size: u32, pages: u32) -> Vault {
        let alg = Algorithm::XChaCha20Poly1305;
        let (_h, _k, lock, c) =
            Container::create_for_tests(&dir, PW, alg, page_size, pages).unwrap();
        Vault { dir, lock, c }
    }

    fn open(dir: PathBuf) -> Vault {
        let (lock, header) = store::open_exclusive(&dir).unwrap();
        let c = Container::open(&dir, unlock(&header, PW).unwrap(), &lock).unwrap();
        Vault { dir, lock, c }
    }

    fn reopen(self) -> Vault {
        let dir = self.dir.clone();
        drop(self);
        Vault::open(dir)
    }

    /// The same vault on another device.
    fn copy_to(&self, dir: PathBuf) -> Vault {
        fs::create_dir_all(&dir).unwrap();
        for file in [HEADER_FILE, CONTAINER_FILE] {
            fs::copy(self.dir.join(file), dir.join(file)).unwrap();
        }
        Vault::open(dir)
    }

    /// What a sync app does with another device's version.
    fn leave_conflict_copy_in(&self, vault: &Vault) -> PathBuf {
        let to = vault.dir.join("vault (conflicted copy).pxc");
        fs::copy(self.dir.join(CONTAINER_FILE), &to).unwrap();
        to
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

    fn tag(&mut self, id: &EntryId, tag: &str) {
        self.c
            .update_tags(&self.lock, |t| t.add(&[*id], tag))
            .unwrap();
    }

    fn plan(&self, other: &OtherCopy) -> MergePlan {
        self.c.plan_merge(other, &|| false).unwrap()
    }

    fn merge_with(&mut self, other: &OtherCopy, choices: &MergeChoices) -> MergeReport {
        let plan = self.plan(other);
        self.try_merge(other, &plan, choices).unwrap();
        plan.report().clone()
    }

    fn try_merge(
        &mut self,
        other: &OtherCopy,
        plan: &MergePlan,
        choices: &MergeChoices,
    ) -> Result<(), ContainerError> {
        self.c
            .merge(&self.lock, other, plan, choices, &mut |_, _| {}, &|| false)
    }

    /// Takes in the version of another device.
    fn merge(&mut self, other: &Vault) -> MergeReport {
        self.merge_with(&other.as_other(), &MergeChoices::default())
    }

    fn as_other(&self) -> OtherCopy {
        OtherCopy::open_vault(&self.dir, self.c.key_ref_clone()).unwrap()
    }

    /// Everything in the vault, by name.
    fn files(&self) -> Vec<(String, Vec<u8>)> {
        let mut files: Vec<_> = (self.c.list().iter())
            .map(|e| {
                (
                    e.name.clone(),
                    self.c.read(&e.id).unwrap_or_default().to_vec(),
                )
            })
            .collect();
        files.sort();
        files
    }

    fn names(&self) -> Vec<String> {
        self.files().into_iter().map(|(name, _)| name).collect()
    }

    fn state(&self) -> (u64, Vec<(String, Vec<u8>)>) {
        (self.c.generation(), self.files())
    }
}

/// Two devices with the same vault: "photo.jpg" and "note.txt".
fn two_devices(scratch: &Scratch) -> (Vault, Vault, [EntryId; 2]) {
    let mut a = Vault::create(scratch.0.join("a"), PAGE, 128);
    let ids = [
        a.add("photo.jpg", b"first photo"),
        a.add("note.txt", b"first note"),
    ];
    let b = a.copy_to(scratch.0.join("b"));
    (a, b, ids)
}

#[test]
fn a_conflict_copy_brings_what_the_other_device_did() {
    let scratch = Scratch::new();
    let (mut a, mut b, [photo, note]) = two_devices(&scratch);
    let big: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    let film = b.add("film.mp4", &big);
    b.c.set_thumbnail(&b.lock, &film, b"small picture").unwrap();
    b.tag(&film, "holiday");
    b.edit(&note, b"second note");
    b.c.rename(&b.lock, &photo, "album/photo.jpg").unwrap();
    let mine = a.add("mine.txt", b"only here");
    a.tag(&photo, "family");

    let copy = b.leave_conflict_copy_in(&a);
    assert_eq!(find_copies(&a.dir).unwrap(), std::slice::from_ref(&copy));
    let before = fs::read(&copy).unwrap();
    let other = OtherCopy::open_file(&a.c, &copy).unwrap();
    let report = a.merge_with(&other, &MergeChoices::default());
    assert_eq!(
        report,
        MergeReport {
            same_vault: true,
            complete: true,
            added: vec!["film.mp4".into()],
            updated: vec!["note.txt".into()],
            renamed: vec![("photo.jpg".into(), "album/photo.jpg".into())],
            bytes: 5000 + 11,
            ..MergeReport::default()
        }
    );
    assert_eq!(
        fs::read(&copy).unwrap(),
        before,
        "the other copy was touched"
    );

    let mut a = a.reopen();
    assert_eq!(a.c.health(), crate::container::SuperblockHealth::Clean);
    assert_eq!(
        a.files(),
        [
            ("album/photo.jpg".into(), b"first photo".to_vec()),
            ("film.mp4".into(), big),
            ("mine.txt".into(), b"only here".to_vec()),
            ("note.txt".into(), b"second note".to_vec()),
        ]
    );
    assert_eq!(
        a.c.thumbnail(&film).unwrap().unwrap().as_slice(),
        b"small picture"
    );
    assert_eq!(a.c.tags().get(&film), ["holiday"]);
    assert_eq!(a.c.tags().get(&photo), ["family"]);

    // The same copy again: nothing to do, and nothing is written.
    let state = a.state();
    let other = OtherCopy::open_file(&a.c, &copy).unwrap();
    let report = a.merge_with(&other, &MergeChoices::default());
    assert!(report.is_nothing_new());
    assert_eq!(a.state(), state);

    // The other device then only takes what is new for it.
    let report = b.merge(&a);
    assert_eq!(report.added, ["mine.txt"]);
    assert_eq!((report.retagged, report.bytes), (1, 9));
    assert_eq!(b.files(), a.files());
    b.delete(&mine);
    assert_eq!(a.merge(&b).deleted, ["mine.txt"]);
    assert_eq!(b.files(), a.files());
}

#[test]
fn both_versions_stay_until_the_user_decides() {
    let scratch = Scratch::new();
    let (mut a, mut b, [photo, note]) = two_devices(&scratch);
    a.edit(&photo, b"photo of a");
    b.edit(&photo, b"photo of b, longer");
    b.c.set_thumbnail(&b.lock, &photo, b"thumb of b").unwrap();
    a.delete(&note);
    b.edit(&note, b"changed on b");
    a.c.index.stamps.entries[0].saved_at = 1_000;

    let other = b.as_other();
    let plan = a.plan(&other);
    let report = plan.report().clone();
    // An edit on one device beats a delete on the other.
    assert_eq!(report.added, ["note.txt"]);
    let [conflict] = &report.conflicts[..] else {
        panic!("{:?}", report.conflicts)
    };
    let aside = conflict.ours.name.clone();
    assert!(
        aside.starts_with("photo (conflict ") && aside.ends_with(").jpg"),
        "{aside}"
    );
    assert_eq!(
        conflict.theirs.name, "photo.jpg",
        "the newer one keeps the name"
    );
    assert_eq!((conflict.ours.size, conflict.theirs.size), (10, 18));
    assert_eq!(conflict.ours.saved_at, Some(1_000));
    assert!(conflict.theirs.saved_at.unwrap() > 1_000);

    let fresh = |name: &str| a.copy_to(scratch.0.join(name));
    let (mut both, mut only_a, mut only_b) = (fresh("both"), fresh("only-a"), fresh("only-b"));
    for v in [&mut both, &mut only_a, &mut only_b] {
        v.c.index.stamps.entries[0].saved_at = 1_000;
    }
    both.merge(&b);
    assert_eq!(
        both.files(),
        [
            ("note.txt".into(), b"changed on b".to_vec()),
            (aside, b"photo of a".to_vec()),
            ("photo.jpg".into(), b"photo of b, longer".to_vec()),
        ]
    );

    let keep = |ours| MergeChoices {
        keep_only: [(photo, ours)].into(),
        ..MergeChoices::default()
    };
    only_a.merge_with(&other, &keep(true));
    assert_eq!(
        only_a.files()[1],
        ("photo.jpg".into(), b"photo of a".to_vec())
    );
    assert_eq!(only_a.names().len(), 2);
    assert_eq!(only_a.c.thumbnail(&photo).unwrap(), None);
    only_b.merge_with(&other, &keep(false));
    assert_eq!(
        only_b.files()[1],
        ("photo.jpg".into(), b"photo of b, longer".to_vec())
    );
    let thumb = only_b.c.thumbnail(&photo).unwrap().unwrap();
    assert_eq!(thumb.as_slice(), b"thumb of b");

    // The decision counts as a new version: the undecided device follows it,
    // and two that decided differently have a conflict again.
    both.merge(&only_a);
    assert_eq!(both.files(), only_a.files());
    let report = only_b.merge(&only_a);
    assert_eq!(report.conflicts.len(), 1);
    assert_eq!(only_b.names().len(), 3);

    let unknown = MergeChoices {
        delete: [photo].into(),
        ..MergeChoices::default()
    };
    let state = a.state();
    let refused = a.try_merge(&other, &plan, &unknown);
    assert!(matches!(refused, Err(ContainerError::InvalidInput(_))));
    assert_eq!(a.state(), state);
}

/// An older Pyxis drops the stamps when it saves.
#[test]
fn what_an_older_pyxis_may_have_deleted_is_kept_and_reported() {
    let scratch = Scratch::new();
    let (mut a, mut b, [photo, note]) = two_devices(&scratch);
    a.add("new.txt", b"new");
    b.delete(&photo);
    b.edit(&note, b"second note");
    b.c.rewrite_as_old_version_for_test(&b.lock, INDEX_VERSION)
        .unwrap();
    let b = b.reopen();

    let other = b.as_other();
    let plan = a.plan(&other);
    let unsure: Vec<_> = plan
        .report()
        .unsure
        .iter()
        .map(|u| (&*u.name, u.is_ours))
        .collect();
    assert_eq!(unsure, [("new.txt", true), ("photo.jpg", true)]);
    // It cannot know which note is the newer one either.
    assert_eq!(plan.report().conflicts.len(), 1);
    let mut asked = a.copy_to(scratch.0.join("asked"));
    let choices = MergeChoices {
        keep_only: [(note, false)].into(),
        delete: [photo].into(),
    };
    asked.merge_with(&other, &choices);
    assert_eq!(
        asked.files(),
        [
            ("new.txt".into(), b"new".to_vec()),
            ("note.txt".into(), b"second note".to_vec()),
        ]
    );
    a.merge(&b);
    assert_eq!(a.names().len(), 4);
    a.merge(&asked);
    assert_eq!(a.files(), asked.files());
}

struct Quiet;
impl RekeyObserver for Quiet {}

#[test]
fn a_copy_from_before_a_rekey_still_merges_as_the_same_vault() {
    let scratch = Scratch::new();
    let (mut a, mut b, [photo, _]) = two_devices(&scratch);
    b.delete(&photo);
    b.add("late.txt", b"made before b knew of the rekey");
    a.add("mine.txt", b"mine");
    let dir = a.dir.clone();
    drop(a.c);
    rekey::rekey_container(
        &dir,
        PW,
        &RekeyOptions::default(),
        &mut Quiet,
        None,
        &a.lock,
    )
    .unwrap();
    drop(a.lock);
    let mut a = Vault::open(dir);

    let copy = b.leave_conflict_copy_in(&a);
    let refused = OtherCopy::open_file(&a.c, &copy).err();
    assert!(
        matches!(refused, Some(ContainerError::InvalidInput(_))),
        "{refused:?}"
    );

    let report = a.merge(&b);
    assert!(report.same_vault);
    assert_eq!(
        (report.added, report.deleted),
        (vec!["late.txt".into()], vec!["photo.jpg".into()])
    );
    assert_eq!(a.reopen().names(), ["late.txt", "mine.txt", "note.txt"]);
}

#[test]
fn the_files_of_another_vault_are_only_added() {
    let scratch = Scratch::new();
    let (mut a, _, [photo, _]) = two_devices(&scratch);
    a.tag(&photo, "mine");
    let mut other = Vault::create(scratch.0.join("other"), 4096, 32);
    let same = other.add("photo.jpg", b"first photo");
    other.tag(&same, "theirs");
    other.add("note.txt", b"another note");
    other.add("deep/er/file", &[7; 9000]);
    other.c.mkdir(&other.lock, "empty").unwrap();

    let report = a.merge(&other);
    assert!(!report.same_vault);
    assert_eq!((report.skipped, report.retagged), (1, 1));
    let note = report
        .added
        .iter()
        .find(|n| n.starts_with("note ("))
        .unwrap()
        .clone();
    assert_eq!(report.added.len(), 3);
    assert_eq!(
        a.files(),
        [
            ("deep/er/file".into(), vec![7; 9000]),
            ("empty".into(), Vec::new()),
            (note, b"another note".to_vec()),
            ("note.txt".into(), b"first note".to_vec()),
            ("photo.jpg".into(), b"first photo".to_vec()),
        ]
    );
    assert_eq!(a.c.tags().get(&photo), ["mine", "theirs"]);

    // Once more: they are here, and deleting there is no news here.
    let state = a.state();
    let report = a.merge(&other);
    assert_eq!((report.skipped, report.is_nothing_new()), (3, true));
    other.delete(&same);
    assert!(a.merge(&other).is_nothing_new());
    assert_eq!(a.state(), state);
}

#[test]
fn the_same_file_added_on_both_devices_is_one_file() {
    let scratch = Scratch::new();
    let (mut a, mut b, _) = two_devices(&scratch);
    let data = vec![3; 3000];
    let (x, y) = (a.add("new.jpg", &data), b.add("new.jpg", &data));
    a.tag(&x, "one");
    b.tag(&y, "two");
    a.add("other.jpg", &data);
    let mut changed = data.clone();
    changed[2999] = 4;
    b.add("other.jpg", &changed);

    let report = a.merge(&b);
    // Nothing happens to "new.jpg" here, except that it has more tags.
    assert_eq!((report.added.len(), report.retagged), (1, 1));
    assert!(report.added[0].starts_with("other"), "{:?}", report.added);
    assert!(report.updated.is_empty() && report.deleted.is_empty());
    let names = a.names();
    assert_eq!(
        names
            .iter()
            .filter(|n| n.starts_with("new"))
            .collect::<Vec<_>>(),
        ["new.jpg"]
    );
    assert_eq!(names.iter().filter(|n| n.starts_with("other")).count(), 2);
    let id = a.c.id_by_name("new.jpg").unwrap();
    assert_eq!(a.c.tags().get(&id), ["one", "two"]);
    b.merge(&a);
    assert_eq!(a.files(), b.files());
}

/// Whatever goes wrong, the vault stays as it was, and another try works.
#[test]
fn a_merge_that_fails_changes_nothing() {
    let scratch = Scratch::new();
    let (mut a, mut b, _) = two_devices(&scratch);
    let big = b.add("big.bin", &[9; 20_000]);
    let copy = b.leave_conflict_copy_in(&a);
    let other = OtherCopy::open_file(&a.c, &copy).unwrap();
    let choices = MergeChoices::default();
    let plan = a.plan(&other);
    let state = a.state();

    // Cancelled half-way.
    let done = std::cell::Cell::new(0);
    let result = a.c.merge(
        &a.lock,
        &other,
        &plan,
        &choices,
        &mut |n, all| {
            assert_eq!(all, 20_000);
            done.set(n);
        },
        &|| done.get() > 9_000,
    );
    assert!(
        matches!(result, Err(ContainerError::Cancelled)),
        "{result:?}"
    );
    assert!((9_000..20_000).contains(&done.get()));
    assert_eq!(a.state(), state);

    // A crash just before the commit.
    let crash = Some(CrashAt::BeforeSuperblock);
    let result = a.c.merge_crashing(&a.lock, &other, crash);
    assert!(matches!(result, Err(ContainerError::SimulatedCrash)));
    let mut a = a.reopen();
    assert_eq!(a.state(), state);

    // One page of the big file is not synced yet.
    let page = b.c.data_pages(&big)[7];
    let mut bytes = fs::read(&copy).unwrap();
    bytes[data_offset(PAGE, page) as usize + 100] ^= 1;
    fs::write(&copy, &bytes).unwrap();
    let other = OtherCopy::open_file(&a.c, &copy).unwrap();
    let plan = a.plan(&other);
    let result = a.try_merge(&other, &plan, &choices);
    let Err(ContainerError::InvalidInput(why)) = result else {
        panic!("{result:?}")
    };
    assert!(why.contains("not completely synced"));
    assert_eq!(a.state(), state);

    // Now it is, but the vault was saved since the comparison.
    let copy = b.leave_conflict_copy_in(&a);
    let other = OtherCopy::open_file(&a.c, &copy).unwrap();
    let plan = a.plan(&other);
    let mine = a.add("big.bin", b"mine");
    let result = a.try_merge(&other, &plan, &choices);
    assert!(matches!(result, Err(ContainerError::InvalidInput(_))));
    assert_eq!(a.c.read(&mine).unwrap().as_slice(), b"mine");
    a.c.delete(&a.lock, &mine).unwrap();

    // That is no problem if the plan still says what was shown.
    let plan = a.plan(&other);
    let photo = a.c.id_by_name("photo.jpg").unwrap();
    a.c.set_thumbnail(&a.lock, &photo, b"preview").unwrap();
    a.add("in between", b"x");
    a.try_merge(&other, &plan, &choices).unwrap();
    let a = a.reopen();
    assert_eq!(
        a.names(),
        ["big.bin", "in between", "note.txt", "photo.jpg"]
    );
    assert!(a.c.thumbnail(&photo).unwrap().is_some());
}

/// Files that were saved in one commit have the same stamp. Deleting one of
/// them is reported all the same, also if another file has its name now.
#[test]
fn every_deleted_file_is_reported() {
    let scratch = Scratch::new();
    let (mut a, _, [photo, note]) = two_devices(&scratch);
    a.add("stays.txt", b"stays");
    a.c.rewrite_as_old_version_for_test(&a.lock, INDEX_VERSION)
        .unwrap();
    let mut b = a.copy_to(scratch.0.join("c"));
    b.delete(&photo);
    b.delete(&note);
    b.add("note.txt", b"another note");
    let report = a.merge(&b);
    assert_eq!(report.deleted, ["note.txt", "photo.jpg"]);
    assert_eq!(report.added, ["note.txt"]);
    assert_eq!(a.files(), b.files());
}

/// The user said "delete it" of the version that was shown, not of one that
/// was saved after that.
#[test]
fn a_decision_is_only_about_the_versions_that_were_shown() {
    let scratch = Scratch::new();
    let (mut a, mut b, [photo, note]) = two_devices(&scratch);
    a.edit(&note, b"note of a");
    b.delete(&photo);
    b.edit(&note, b"note of b");
    b.c.rewrite_as_old_version_for_test(&b.lock, INDEX_VERSION)
        .unwrap();
    let other = b.as_other();
    let delete = MergeChoices {
        delete: [photo].into(),
        ..MergeChoices::default()
    };
    let keep_theirs = MergeChoices {
        keep_only: [(note, false)].into(),
        ..MergeChoices::default()
    };
    for (id, choices) in [(photo, delete), (note, keep_theirs)] {
        let plan = a.plan(&other);
        let old = a.c.read(&id).unwrap().to_vec();
        let pos = a.c.index.by_id[&id];
        let saved_at = a.c.index.stamps.entries[pos].saved_at;
        // Just as long, and in the same second: the report is the same.
        let new: Vec<u8> = old.iter().rev().copied().collect();
        a.edit(&id, &new);
        a.c.index.stamps.entries[pos].saved_at = saved_at;
        assert_eq!(a.plan(&other).report(), plan.report());
        let result = a.try_merge(&other, &plan, &choices);
        assert!(
            matches!(result, Err(ContainerError::InvalidInput(_))),
            "{result:?}"
        );
        assert_eq!(a.c.read(&id).unwrap().to_vec(), new);
    }
}

/// Someone may offer a vault of their own to be merged, made to look like a
/// copy that deleted everything. All they know is what stands in the files
/// for everyone to read.
#[test]
fn a_vault_of_someone_else_cannot_claim_to_be_a_copy() {
    let scratch = Scratch::new();
    let (mut a, _, _) = two_devices(&scratch);
    let stranger = Vault::create(scratch.0.join("stranger"), PAGE, 16);
    for has_stamps in [true, false] {
        if !has_stamps {
            a.c.rewrite_as_old_version_for_test(&a.lock, INDEX_VERSION)
                .unwrap();
        }
        let mut claims = Vec::new();
        for file in [HEADER_FILE, CONTAINER_FILE] {
            let raw = fs::read(a.dir.join(file)).unwrap();
            claims.extend(raw.windows(16).map(|w| <[u8; 16]>::try_from(w).unwrap()));
        }
        let claims: HashSet<[u8; 16]> = claims.into_iter().collect();
        let mut other = stranger.as_other();
        other.0.params.vault_id = a.c.params.vault_id;
        other.0.index.stamps.writers = (claims.into_iter())
            .map(|id| SeenWriter {
                id,
                baseline: true,
                last: u32::MAX,
            })
            .collect();
        let files = a.files();
        let report = a.merge_with(&other, &MergeChoices::default());
        assert!(!report.same_vault && report.is_nothing_new());
        assert_eq!(a.files(), files);
    }
}

/// Saved without stamps, the vault would forget what the merge has seen, and
/// the next one would bring back what was deleted.
#[test]
fn a_merge_into_a_full_vault_does_not_give_up_the_stamps() {
    let mut refused = 0;
    for n in 0..30 {
        let scratch = Scratch::new();
        let mut a = Vault::create(scratch.0.join("a"), PAGE, 8);
        let old = a.add("old", b"x");
        let mut b = a.copy_to(scratch.0.join("b"));
        b.c.set_auto_grow(true);
        b.delete(&old);
        for i in 0..n {
            b.add(&format!("{i}{}", "n".repeat(99)), b"");
        }
        let state = a.state();
        let other = b.as_other();
        let plan = a.plan(&other);
        match a.try_merge(&other, &plan, &MergeChoices::default()) {
            Ok(()) => assert_eq!(a.files(), b.files()),
            Err(ContainerError::NeedsGrowth(_)) => {
                refused += 1;
                assert_eq!(a.state(), state);
                a.c.set_auto_grow(true);
                a.merge(&b);
            }
            Err(e) => panic!("{e}"),
        }
        let a = a.reopen();
        assert_eq!(a.c.index.stamps.writers, b.c.index.stamps.writers);
        assert_eq!(a.files(), b.files());
    }
    assert!((1..30).contains(&refused), "{refused}");
}

#[test]
fn a_merge_asks_before_the_vault_grows() {
    let scratch = Scratch::new();
    let mut a = Vault::create(scratch.0.join("a"), PAGE, 16);
    a.add("small", b"x");
    let mut b = a.copy_to(scratch.0.join("b"));
    b.c.set_auto_grow(true);
    b.add("large", &vec![1; 40_000]);

    let other = b.as_other();
    let plan = a.plan(&other);
    let choices = MergeChoices::default();
    let result = a.try_merge(&other, &plan, &choices);
    assert!(
        matches!(result, Err(ContainerError::NeedsGrowth(_))),
        "{result:?}"
    );
    a.c.set_auto_grow(true);
    a.try_merge(&other, &plan, &choices).unwrap();
    assert_eq!(a.reopen().files(), b.files());
}

#[test]
fn an_unreadable_thumbnail_is_left_out() {
    let scratch = Scratch::new();
    let (mut a, mut b, _) = two_devices(&scratch);
    let id = b.add("new.jpg", b"picture");
    b.c.set_thumbnail(&b.lock, &id, &[5; 2000]).unwrap();
    let page = b.c.index.entries[b.c.index.by_id[&id]].thumb_pages[1].index;
    let copy = b.leave_conflict_copy_in(&a);
    let mut bytes = fs::read(&copy).unwrap();
    bytes[data_offset(PAGE, page) as usize + 100] ^= 1;
    fs::write(&copy, &bytes).unwrap();
    let other = OtherCopy::open_file(&a.c, &copy).unwrap();
    a.merge_with(&other, &MergeChoices::default());
    let a = a.reopen();
    assert_eq!(&**a.c.read(&id).unwrap(), b"picture");
    assert_eq!(a.c.thumbnail(&id).unwrap(), None);
}

#[test]
fn files_that_are_no_copy_of_the_vault_are_refused() {
    let scratch = Scratch::new();
    let (a, _, _) = two_devices(&scratch);
    let stranger = Vault::create(scratch.0.join("stranger"), PAGE, 16);
    let path = a.dir.join("other.pxc");
    let refused = |bytes: &[u8]| {
        fs::write(&path, bytes).unwrap();
        OtherCopy::open_file(&a.c, &path).err()
    };
    let whole = fs::read(a.dir.join(CONTAINER_FILE)).unwrap();
    let foreign = fs::read(stranger.dir.join(CONTAINER_FILE)).unwrap();
    for bytes in [&b""[..], &[0; 5000], &foreign] {
        let why = refused(bytes);
        assert!(
            matches!(why, Some(ContainerError::InvalidInput(_))),
            "{why:?}"
        );
    }
    // The first pages are there, the rest is still coming.
    let Some(ContainerError::InvalidInput(why)) = refused(&whole[..4096]) else {
        panic!("opened half a file")
    };
    assert!(why.contains("not completely synced yet; nothing was merged"));
    fs::remove_file(&path).unwrap();
    assert!(OtherCopy::open_file(&a.c, &path).is_err());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(a.dir.join(CONTAINER_FILE), &path).unwrap();
        assert!(find_copies(&a.dir).unwrap().is_empty());
        assert!(OtherCopy::open_file(&a.c, &path).is_err());
    }
    // The vault itself is a copy without anything new.
    let own = OtherCopy::open_file(&a.c, &a.dir.join(CONTAINER_FILE)).unwrap();
    assert!(a.plan(&own).report().is_nothing_new());
    let own = OtherCopy::open_folder(&a.c, &a.dir).unwrap().unwrap();
    assert!(a.plan(&own).report().is_nothing_new());
    // Another vault needs its own password.
    let other = OtherCopy::open_folder(&a.c, &stranger.dir).unwrap();
    assert!(other.is_none());
}
