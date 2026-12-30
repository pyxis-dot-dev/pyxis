//! The trash loses nothing that somebody still wants, and nothing else gets
//! into it or is deleted because of it.

use super::merge::{MergeChoices, MergeReport, OtherCopy};
use super::trash::split;
use super::*;
use crate::vault::{Algorithm, MAX_NAME_LEN, unlock};
use std::sync::atomic::{AtomicUsize, Ordering};

const PW: &[u8] = b"testpass";
const DAY: u64 = 24 * 60 * 60 * 1000;
const NOW: u64 = 1_767_225_600_000;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch() -> Scratch {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "pyxis-container-trash-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    Scratch(dir)
}

struct Vault {
    dir: PathBuf,
    lock: VaultLock,
    c: Container,
}

impl Vault {
    fn create(dir: PathBuf) -> Vault {
        let alg = Algorithm::XChaCha20Poly1305;
        let (_h, _k, lock, c) = Container::create_for_tests(&dir, PW, alg, 1024, 128).unwrap();
        Vault { dir, lock, c }
    }

    /// The same vault on another device.
    fn copy_to(&self, dir: PathBuf) -> Vault {
        fs::create_dir_all(&dir).unwrap();
        for file in [HEADER_FILE, CONTAINER_FILE] {
            fs::copy(self.dir.join(file), dir.join(file)).unwrap();
        }
        let (lock, header) = store::open_exclusive(&dir).unwrap();
        let c = Container::open(&dir, unlock(&header, PW).unwrap(), &lock).unwrap();
        Vault { dir, lock, c }
    }

    fn add(&mut self, name: &str) -> EntryId {
        self.c.add(&self.lock, name, name.as_bytes()).unwrap()
    }

    fn trash(&mut self, ids: &[EntryId], now: u64) -> TrashOutcome {
        self.c.trash(&self.lock, ids, now).unwrap()
    }

    fn restore(&mut self, ids: &[EntryId]) -> Vec<(EntryId, String)> {
        self.c.restore(&self.lock, ids).unwrap()
    }

    fn merge(&mut self, other: &Vault) -> MergeReport {
        let other = OtherCopy::open_vault(&other.dir, self.c.key_ref_clone()).unwrap();
        let plan = self.c.plan_merge(&other, &|| false).unwrap();
        let choices = MergeChoices::default();
        self.c
            .merge(&self.lock, &other, &plan, &choices, &mut |_, _| {}, &|| {
                false
            })
            .unwrap();
        plan.report().clone()
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<_> = self.c.visible().into_iter().map(|e| e.name).collect();
        names.sort();
        names
    }

    fn in_trash(&self) -> Vec<String> {
        self.c.trashed().into_iter().map(|e| e.name).collect()
    }
}

#[test]
fn only_names_that_pyxis_wrote_are_in_the_trash() {
    let good = ".pyxis-trash/1767225600000-0a1b2c3d/Trip/a.jpg";
    assert_eq!(split(good), Some((NOW, "Trip/a.jpg")));
    for name in [
        "Trip/a.jpg",
        ".pyxis-trash",
        ".pyxis-trash/a.jpg",
        ".pyxis-trash/1767225600000/a.jpg",
        ".pyxis-trash/1767225600000-0a1b2c3d",
        ".pyxis-trash/1767225600000-0A1B2C3D/a.jpg",
        ".pyxis-trash/1767225600000-0a1b2c/a.jpg",
        ".pyxis-trash/-0a1b2c3d/a.jpg",
        ".pyxis-trash/99999999999999999999999-0a1b2c3d/a.jpg",
        "Trip/.pyxis-trash/1767225600000-0a1b2c3d/a.jpg",
        ".pyxis-trashed/1767225600000-0a1b2c3d/a.jpg",
    ] {
        assert!(!is_trashed(name), "{name}");
    }
    assert!(is_reserved(".pyxis-trash/a.jpg") && is_reserved(".pyxis-trash"));
    assert!(!is_reserved("Trip/.pyxis-trash") && !is_reserved(".pyxis-trash2"));
}

#[test]
fn deleted_files_come_back_as_they_were() {
    let scratch = scratch();
    let mut v = Vault::create(scratch.0.join("a"));
    let album = v.c.mkdir(&v.lock, "Album").unwrap();
    let (a, b, c) = (v.add("Album/a.jpg"), v.add("Album/b.jpg"), v.add("c.txt"));
    v.c.update_tags(&v.lock, |t| t.add(&[a, c], "family"))
        .unwrap();

    let out = v.trash(&[album, a, b], NOW);
    assert_eq!((out.moved.len(), out.too_long.len()), (3, 0));
    assert_eq!(v.names(), ["c.txt"]);
    assert_eq!(v.in_trash(), ["Album", "Album/a.jpg", "Album/b.jpg"]);
    assert!(v.c.trashed().iter().all(|e| e.deleted_at == NOW));
    assert_eq!(v.c.visible_tags(), [("family".to_owned(), 1)]);
    // What is there already does not get a second name.
    assert_eq!(v.trash(&[a], NOW + 1), TrashOutcome::default());

    let mut back = v.restore(&[b, a, album]);
    back.sort_by(|x, y| x.1.cmp(&y.1));
    assert_eq!(back, [(a, "Album/a.jpg".into()), (b, "Album/b.jpg".into())]);
    assert_eq!(v.names(), ["Album", "Album/a.jpg", "Album/b.jpg", "c.txt"]);
    assert_eq!(v.c.read(&a).unwrap().as_slice(), b"Album/a.jpg");
    assert_eq!(v.c.visible_tags(), [("family".to_owned(), 2)]);
    assert!(v.c.restore(&v.lock, &[a]).is_err(), "not in the trash");
    assert!(v.c.delete_trashed(&v.lock, &[a]).is_err());
}

#[test]
fn a_file_that_comes_back_replaces_nothing() {
    let scratch = scratch();
    let mut v = Vault::create(scratch.0.join("a"));
    let record = v.c.mkdir(&v.lock, "x").unwrap();
    let old = [
        v.add("a.txt"),
        v.add("x/b.txt"),
        v.add("y/c.txt"),
        v.add("z"),
    ];
    v.trash(&old, NOW);
    v.trash(&[record], NOW + 1);
    // A new file, the folder again, and a file and a folder the other way
    // round.
    v.add("a.txt");
    v.c.mkdir(&v.lock, "x").unwrap();
    v.add("y");
    v.add("z/d.txt");

    v.restore(&[old[0], old[1], old[2], old[3], record]);
    assert_eq!(
        v.names(),
        [
            "a (2).txt",
            "a.txt",
            "x",
            "x/b.txt",
            "y",
            "y (2)/c.txt",
            "z (2)",
            "z/d.txt"
        ]
    );
    assert!(v.in_trash().is_empty());
}

#[test]
fn only_what_is_old_is_deleted_for_good() {
    let scratch = scratch();
    let mut v = Vault::create(scratch.0.join("a"));
    let [old, new, kept] = ["old", "new", "kept"].map(|name| v.add(name));
    v.trash(&[old], NOW);
    v.trash(&[new], NOW + DAY);

    let generation = v.c.generation();
    let nothing = v.c.delete_old_trash(&v.lock, NOW + 30 * DAY).unwrap();
    assert!(nothing.is_empty());
    // A clock that is wrong by years does not count as "a long time ago".
    v.c.delete_old_trash(&v.lock, 0).unwrap();
    assert_eq!(v.c.generation(), generation, "nothing to write");

    let gone = v.c.delete_old_trash(&v.lock, NOW + 30 * DAY + 1).unwrap();
    assert_eq!(gone, [old]);
    assert_eq!(
        (v.names(), v.in_trash()),
        (vec!["kept".into()], vec!["new".into()])
    );

    // Deleting something else cleans up as well.
    let out = v.trash(&[kept], NOW + 60 * DAY);
    assert_eq!(out.removed, [new]);
    assert_eq!(v.in_trash(), ["kept"]);
}

#[test]
fn a_name_with_no_room_for_the_trash_stays_and_is_reported() {
    let scratch = scratch();
    let mut v = Vault::create(scratch.0.join("a"));
    let long = "x".repeat(MAX_NAME_LEN);
    let ids = [v.add(&long), v.add("short")];
    let out = v.trash(&ids, NOW);
    assert_eq!(out.too_long, [long.as_str()]);
    assert_eq!(v.names(), [long]);
    assert_eq!(v.in_trash(), ["short"]);
}

#[test]
fn nothing_can_be_named_or_moved_into_the_trash() {
    let scratch = scratch();
    let mut v = Vault::create(scratch.0.join("a"));
    let id = v.add("a.txt");
    assert!(v.c.mkdir(&v.lock, ".pyxis-trash/1-0a1b2c3d").is_err());
    let list = v.c.visible();
    let source = ContainerSource::Entry(id);
    assert!(plan_rename(&list, &source, TRASH_FOLDER).is_err());
    assert!(plan_into(&list, &[source], ".pyxis-trash/1-0a1b2c3d", false).is_err());
}

#[test]
fn a_file_that_another_device_changed_comes_out_of_the_trash() {
    let scratch = scratch();
    let mut a = Vault::create(scratch.0.join("a"));
    let ids = ["edited", "other", "untouched", "known"].map(|name| a.add(name));
    let mut b = a.copy_to(scratch.0.join("b"));
    let mut c = a.copy_to(scratch.0.join("c"));

    b.c.replace_content(&b.lock, &ids[3], b"known edit")
        .unwrap();
    a.merge(&b);
    a.trash(&ids, NOW);
    b.c.replace_content(&b.lock, &ids[0], b"new text").unwrap();
    // A third device only knows about the trash.
    c.merge(&a);
    assert!(c.names().is_empty());

    let report = a.merge(&b);
    assert_eq!(report.added, ["edited"]);
    assert_eq!(a.names(), ["edited"]);
    assert_eq!(a.c.read(&ids[0]).unwrap().as_slice(), b"new text");
    assert_eq!(a.in_trash(), ["known", "other", "untouched"]);

    let report = b.merge(&a);
    assert_eq!(report.deleted, ["known", "other", "untouched"]);
    assert!(report.added.is_empty() && report.renamed.is_empty());
    c.merge(&b);
    for other in [&b, &c] {
        assert_eq!(other.names(), a.names());
        assert_eq!(other.in_trash(), a.in_trash());
    }

    // To delete it again counts: everybody has seen the change now.
    a.trash(&ids[..1], NOW + 1);
    b.merge(&a);
    c.merge(&b);
    assert!(b.names().is_empty() && c.names().is_empty());

    // What happens in the trash alone is no news about files.
    a.c.delete_trashed(&a.lock, &ids).unwrap();
    let report = b.merge(&a);
    assert_eq!((report.in_trash, report.is_nothing_new()), (4, false));
    assert!(report.deleted.is_empty() && b.in_trash().is_empty());
}
