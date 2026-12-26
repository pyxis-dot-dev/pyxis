//! `vault.pxc` replaced or overwritten by another program (a sync client,
//! a backup tool) while it is open here. See `guard.rs`.

use super::*;
use crate::rekey::{RekeyError, RekeyObserver, RekeyOptions, rekey_with_held_options};
use crate::store;
use crate::vault::{Algorithm, VaultKey, unlock};
use std::sync::atomic::{AtomicUsize, Ordering};

const PW: &[u8] = b"testpass";
const PAGE: u32 = 1024;
const PAGES: u32 = 32;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pyxis-container-guard-{}-{}",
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

fn open_vault(dir: &Path) -> (VaultKey, VaultLock, Container) {
    let (lock, header) = store::open_exclusive(dir).unwrap();
    let key = unlock(&header, PW).unwrap();
    let c = Container::open(dir, key.duplicate(), &lock).unwrap();
    (key, lock, c)
}

/// This device's vault, open, with "shared.txt" in it, and the bytes of the
/// same vault after another device added "theirs.txt".
struct TwoDevices {
    _scratch: Scratch,
    dir: PathBuf,
    lock: VaultLock,
    c: Container,
    shared: EntryId,
    newer: Vec<u8>,
}

fn two_devices() -> TwoDevices {
    let scratch = Scratch::new();
    let dir = scratch.0.join("vault");
    let (_h, _k, lock, mut c) =
        Container::create_for_tests(&dir, PW, Algorithm::XChaCha20Poly1305, PAGE, PAGES).unwrap();
    let shared = c.add(&lock, "shared.txt", b"on both devices").unwrap();

    let other = scratch.0.join("other-device");
    fs::create_dir_all(&other).unwrap();
    for f in [HEADER_FILE, CONTAINER_FILE] {
        fs::copy(dir.join(f), other.join(f)).unwrap();
    }
    let (_key, other_lock, mut oc) = open_vault(&other);
    oc.add(&other_lock, "theirs.txt", b"added elsewhere")
        .unwrap();
    drop(oc);
    let newer = fs::read(other.join(CONTAINER_FILE)).unwrap();
    TwoDevices {
        _scratch: scratch,
        dir,
        lock,
        c,
        shared,
        newer,
    }
}

/// How Syncthing (and most sync clients) install a new version.
fn swap_in(dir: &Path, bytes: &[u8]) {
    let tmp = dir.join(".syncthing.vault.pxc.tmp");
    fs::write(&tmp, bytes).unwrap();
    fs::rename(&tmp, dir.join(CONTAINER_FILE)).unwrap();
}

fn names_after_reopen(dir: &Path) -> Vec<String> {
    let (_key, _lock, c) = open_vault(dir);
    assert_eq!(c.health(), SuperblockHealth::Clean);
    let mut names: Vec<String> = c.list().into_iter().map(|e| e.name).collect();
    names.sort();
    names
}

/// The bug this module exists for: `add` said Ok, and the file was gone.
#[test]
fn a_save_is_never_reported_ok_and_then_lost_when_the_file_was_swapped() {
    // The same version again (a client that re-downloads, a restored backup).
    let mut d = two_devices();
    let same = fs::read(d.dir.join(CONTAINER_FILE)).unwrap();
    swap_in(&d.dir, &same);
    let saved = d.c.add(&d.lock, "mine.txt", b"written after the swap");
    drop((d.c, d.lock));
    let names = names_after_reopen(&d.dir);
    assert_eq!(saved.is_ok(), names.contains(&"mine.txt".to_owned()));

    // A newer version from another device.
    let mut d = two_devices();
    swap_in(&d.dir, &d.newer);
    let saved = d.c.add(&d.lock, "mine.txt", b"written after the swap");
    drop((d.c, d.lock));
    let names = names_after_reopen(&d.dir);
    assert_eq!(saved.is_ok(), names.contains(&"mine.txt".to_owned()));
    assert!(names.contains(&"theirs.txt".to_owned()));
}

type Mutation = (
    &'static str,
    fn(&mut Container, &VaultLock, &EntryId) -> Result<(), ContainerError>,
);

struct OneFile;

impl BatchAddSource for OneFile {
    fn len(&self) -> usize {
        1
    }
    fn name(&self, _i: usize) -> &str {
        "batch.txt"
    }
    fn size(&self, _i: usize) -> u64 {
        5
    }
    fn stopped(&self) -> bool {
        false
    }
    fn open_reader(&mut self, _i: usize) -> Result<Box<dyn Read + '_>, String> {
        Ok(Box::new(io::Cursor::new(b"batch")))
    }
}

/// Everything that writes `vault.pxc` or `vault.pxh`. A new way to change a
/// vault belongs in this list.
const MUTATIONS: &[Mutation] = &[
    ("add", |c, l, _| c.add(l, "new.txt", b"new").map(drop)),
    ("add_batch", |c, l, _| {
        c.add_batch(l, &mut OneFile).map(drop)
    }),
    ("delete", |c, l, id| c.delete(l, id)),
    ("rename", |c, l, id| c.rename(l, id, "renamed.txt")),
    ("copy", |c, l, id| c.copy(l, id, "copy.txt").map(drop)),
    ("mkdir", |c, l, _| c.mkdir(l, "Folder").map(drop)),
    ("delete_tree", |c, l, _| {
        c.delete_tree(l, "shared.txt").map(drop)
    }),
    ("update_tags", |c, l, id| {
        c.update_tags(l, |t| t.add(&[*id], "beach")).map(drop)
    }),
    ("set_thumbnail", |c, l, id| c.set_thumbnail(l, id, b"thumb")),
    ("try_set_thumbnails", |c, l, id| {
        c.try_set_thumbnails(l, &[(*id, b"thumb".to_vec())])
            .map(drop)
    }),
    ("replace_content", |c, l, id| {
        c.replace_content(l, id, b"edited")
    }),
    ("stream_begin", |c, l, _| {
        c.stream_begin(l, "s.bin", None).map(drop)
    }),
    ("grow", |c, l, _| c.grow(l).map(drop)),
    ("compact", |c, l, _| c.compact(l).map(drop)),
    ("change_password", |c, l, _| {
        c.change_password(l, PW, b"another password", None)
            .map(drop)
    }),
    ("write_updated_header", |c, l, _| {
        let header = store::read_header(c.dir())?;
        c.write_updated_header(l, &header, &header)
    }),
];

fn assert_changed<T>(what: &str, result: Result<T, ContainerError>) {
    match result {
        Err(ContainerError::ChangedOnDisk) => {}
        Err(e) => panic!("{what}: expected ChangedOnDisk, got {e}"),
        Ok(_) => panic!("{what}: the change was accepted"),
    }
}

fn folder_bytes(dir: &Path) -> Vec<Vec<u8>> {
    [HEADER_FILE, CONTAINER_FILE]
        .iter()
        .map(|f| fs::read(dir.join(f)).unwrap())
        .collect()
}

#[test]
fn every_change_is_refused_once_another_version_is_in_place() {
    for in_place in [false, true] {
        for (what, change) in MUTATIONS {
            let mut d = two_devices();
            if in_place {
                fs::write(d.dir.join(CONTAINER_FILE), &d.newer).unwrap();
            } else {
                swap_in(&d.dir, &d.newer);
            }
            let before = folder_bytes(&d.dir);
            let shared = d.shared;
            assert_changed(what, change(&mut d.c, &d.lock, &shared));
            // Not one byte of the other version was touched.
            assert!(folder_bytes(&d.dir) == before, "{what} wrote to the file");
            drop((d.c, d.lock));
            assert_eq!(names_after_reopen(&d.dir), ["shared.txt", "theirs.txt"]);
        }
    }
}

#[test]
fn every_change_lands_in_an_identical_file_swapped_in() {
    for (what, change) in MUTATIONS {
        let mut d = two_devices();
        // Room for the compact case to do something.
        d.c.grow(&d.lock).unwrap();
        let same = fs::read(d.dir.join(CONTAINER_FILE)).unwrap();
        swap_in(&d.dir, &same);
        let shared = d.shared;
        change(&mut d.c, &d.lock, &shared).unwrap_or_else(|e| panic!("{what}: {e}"));
        let mut in_memory: Vec<String> = d.c.list().into_iter().map(|e| e.name).collect();
        in_memory.sort();
        let (pages, generation) = (d.c.page_count(), d.c.generation());
        drop((d.c, d.lock));
        if *what == "change_password" {
            continue; // `names_after_reopen` uses the old password.
        }
        assert_eq!(names_after_reopen(&d.dir), in_memory, "{what}");
        let (_k, _l, c) = open_vault(&d.dir);
        assert_eq!((c.page_count(), c.generation()), (pages, generation));
    }
}

#[test]
fn a_missing_or_cut_short_file_is_refused() {
    let mut d = two_devices();
    fs::remove_file(d.dir.join(CONTAINER_FILE)).unwrap();
    assert_changed("missing", d.c.add(&d.lock, "a.txt", b"a"));
    // Reads of the open version still work.
    assert_eq!(d.c.read(&d.shared).unwrap().as_slice(), b"on both devices");

    fs::write(d.dir.join(CONTAINER_FILE), b"").unwrap();
    assert_changed("empty", d.c.add(&d.lock, "a.txt", b"a"));
    fs::write(d.dir.join(CONTAINER_FILE), &d.newer[..PAGE as usize + 3]).unwrap();
    assert_changed("cut short", d.c.add(&d.lock, "a.txt", b"a"));
    // Our own version, still being copied into place.
    let mut d = two_devices();
    let same = fs::read(d.dir.join(CONTAINER_FILE)).unwrap();
    fs::write(d.dir.join(CONTAINER_FILE), &same[..same.len() / 2]).unwrap();
    assert_changed("half", d.c.add(&d.lock, "a.txt", b"a"));
    fs::write(d.dir.join(CONTAINER_FILE), &same).unwrap();
    d.c.add(&d.lock, "a.txt", b"a").unwrap();
}

/// An unplugged drive or a renamed folder is not another version. Windows
/// does not rename a folder with open files in it.
#[cfg(not(windows))]
#[test]
fn a_vault_folder_that_is_gone_is_an_io_error() {
    let mut d = two_devices();
    let away = d._scratch.0.join("renamed");
    fs::rename(&d.dir, &away).unwrap();
    match d.c.add(&d.lock, "a.txt", b"a") {
        Err(ContainerError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::NotFound),
        other => panic!("{:?}", other.map(drop)),
    }
    fs::rename(&away, &d.dir).unwrap();
    d.c.add(&d.lock, "a.txt", b"a").unwrap();
}

/// Another version copied over ours, in place, while we write: once the next
/// check has seen it, nothing more is written into it.
#[test]
fn a_version_arriving_in_place_mid_write_is_left_alone() {
    let mut d = two_devices();
    let file = d.dir.join(CONTAINER_FILE);
    let newer = d.newer.clone();
    let mut reader = Interrupting {
        left: 6000,
        after: 3000,
        at: || {
            fs::write(&file, &newer).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(40));
        },
    };
    assert_changed(
        "import",
        d.c.add_from_reader(&d.lock, "big.bin", 6000, &mut reader),
    );
    assert!(fs::read(d.dir.join(CONTAINER_FILE)).unwrap() == d.newer);

    // Quicker than the periodic check: some pages may land in it, but never
    // our superblock.
    let mut d = two_devices();
    let file = d.dir.join(CONTAINER_FILE);
    let newer = d.newer.clone();
    let mut reader = Interrupting {
        left: 3000,
        after: 0,
        at: || fs::write(&file, &newer).unwrap(),
    };
    assert_changed(
        "import",
        d.c.add_from_reader(&d.lock, "big.bin", 3000, &mut reader),
    );
    let slots = 2 * PAGE as usize;
    let now = fs::read(d.dir.join(CONTAINER_FILE)).unwrap();
    assert!(now[..slots] == d.newer[..slots]);
}

#[test]
fn growing_and_compacting_stop_when_another_version_arrives() {
    let mut d = two_devices();
    let (file, newer) = (d.dir.join(CONTAINER_FILE), d.newer.clone());
    d.c.set_grow_progress(Some(std::sync::Arc::new(move |p| {
        if p.written == 0 {
            fs::write(&file, &newer).unwrap();
        }
    })));
    assert_changed("grow", d.c.grow(&d.lock));
    assert!(fs::read(d.dir.join(CONTAINER_FILE)).unwrap() == d.newer);
    assert_eq!(d.c.page_count(), PAGES);

    // After the compaction's commit, before the end of the file is cut off.
    let mut d = two_devices();
    swap_in(&d.dir, &d.newer);
    assert_changed("cut", d.c.cut_to_page_count());
    assert!(fs::read(d.dir.join(CONTAINER_FILE)).unwrap() == d.newer);
}

/// Runs `at` once, after `after` bytes were read.
struct Interrupting<F: FnMut()> {
    left: usize,
    after: usize,
    at: F,
}

impl<F: FnMut()> Read for Interrupting<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.left);
        buf[..n].fill(7);
        if self.left > self.after && self.left - n <= self.after {
            (self.at)();
        }
        self.left -= n;
        Ok(n)
    }
}

#[test]
fn a_swap_in_the_middle_of_a_write_is_refused() {
    for newer in [false, true] {
        let mut d = two_devices();
        let bytes = if newer {
            d.newer.clone()
        } else {
            fs::read(d.dir.join(CONTAINER_FILE)).unwrap()
        };
        let dir = d.dir.clone();
        let mut reader = Interrupting {
            left: 3000,
            after: 1500,
            at: || swap_in(&dir, &bytes),
        };
        let generation = d.c.generation();
        assert_changed(
            "swap mid-write",
            d.c.add_from_reader(&d.lock, "big.bin", 3000, &mut reader),
        );
        assert_eq!(d.c.generation(), generation);
        assert!(d.c.id_by_name("big.bin").is_none());

        // With the same version in place nothing was lost: the next save
        // goes into the new file. With a newer one, saves stay refused.
        let retry = d.c.add(&d.lock, "retry.txt", b"again");
        if newer {
            assert_changed("retry", retry);
        } else {
            retry.unwrap();
        }
        drop((d.c, d.lock));
        let expected = if newer { "theirs.txt" } else { "retry.txt" };
        let mut names = vec![expected, "shared.txt"];
        names.sort();
        assert_eq!(names_after_reopen(&d.dir), names);
    }
}

/// An open stream's pages exist only in the handle they were written
/// through, so not even an identical file can take over from it.
#[test]
fn a_swap_during_a_stream_is_refused_and_later_saves_work() {
    let mut d = two_devices();
    let sid = d.c.stream_begin(&d.lock, "s.bin", None).unwrap();
    d.c.stream_write(&d.lock, sid, &[1u8; 2000]).unwrap();
    let same = fs::read(d.dir.join(CONTAINER_FILE)).unwrap();
    swap_in(&d.dir, &same);
    d.c.stream_write(&d.lock, sid, &[2u8; 2000]).unwrap();
    assert_changed("finish", d.c.stream_finish(&d.lock, sid));
    assert!(!d.c.has_open_streams());
    d.c.add(&d.lock, "after.txt", b"after").unwrap();
    drop((d.c, d.lock));
    assert_eq!(names_after_reopen(&d.dir), ["after.txt", "shared.txt"]);

    let mut d = two_devices();
    let sid = d.c.stream_begin(&d.lock, "s.bin", None).unwrap();
    fs::write(d.dir.join(CONTAINER_FILE), &d.newer).unwrap();
    assert_changed("write", d.c.stream_write(&d.lock, sid, &[2u8; 2000]));
    assert!(fs::read(d.dir.join(CONTAINER_FILE)).unwrap() == d.newer);
}

/// A superblock write that reached the disk although its commit failed (a
/// sync error) is ours, not another program's.
#[test]
fn our_own_unconfirmed_superblock_is_not_a_foreign_change() {
    let mut d = two_devices();
    let (generation, pages, free) = (d.c.generation(), d.c.index_pages.clone(), d.c.free.clone());
    let slot = inactive_slot(d.c.slot_gen, generation);
    d.c.write_super_slot(slot, generation + 1, generation, &pages, &free)
        .unwrap();
    d.c.add(&d.lock, "next.txt", b"next").unwrap();
    d.c.add(&d.lock, "after.txt", b"after").unwrap();
    drop((d.c, d.lock));
    assert_eq!(
        names_after_reopen(&d.dir),
        ["after.txt", "next.txt", "shared.txt"]
    );
}

#[test]
fn two_unconfirmed_superblocks_in_a_row_are_both_ours() {
    let mut d = two_devices();
    let (generation, pages, free) = (d.c.generation(), d.c.index_pages.clone(), d.c.free.clone());
    let slot = inactive_slot(d.c.slot_gen, generation);
    d.c.write_super_slot(slot, generation + 1, generation, &pages, &free)
        .unwrap();
    // The next one never reached the disk.
    d.c.mark.writing(slot, [9; FILE_RANDOM_LEN]);
    d.c.add(&d.lock, "next.txt", b"next").unwrap();
    drop((d.c, d.lock));
    assert_eq!(names_after_reopen(&d.dir), ["next.txt", "shared.txt"]);
}

/// A commit that failed after its superblock was written may still be what
/// the next start opens, so nothing may be written over its pages.
#[test]
fn the_pages_of_an_unconfirmed_root_are_not_reused() {
    let mut d = two_devices();
    let note = vec![5u8; 3000];
    let result = d.c.add_crashing(
        &d.lock,
        "note.txt",
        note.len() as u64,
        &mut note.as_slice(),
        CrashAt::SuperblockNotConfirmed,
    );
    assert!(matches!(result, Err(ContainerError::SimulatedCrash)));
    // An import that is given up takes free pages, and frees them again.
    let sid = d.c.stream_begin(&d.lock, "import.bin", None).unwrap();
    d.c.stream_write(&d.lock, sid, &[1u8; 8000]).unwrap();
    d.c.stream_abort(sid);

    drop((d.c, d.lock));
    assert_eq!(names_after_reopen(&d.dir), ["note.txt", "shared.txt"]);
    let (_k, lock, mut c) = open_vault(&d.dir);
    let id = c.id_by_name("note.txt").unwrap();
    assert!(c.read(&id).unwrap().as_slice() == note);
    c.add(&lock, "after.txt", b"after").unwrap();
}

/// They are free again after the commit that writes over that superblock.
#[test]
fn an_unconfirmed_root_does_not_keep_its_pages_for_ever() {
    let mut d = two_devices();
    let free = |c: &Container| c.free_pages() - c.pinned_free_count();
    d.c.add(&d.lock, "a.txt", b"a").unwrap();
    d.c.delete(&d.lock, &d.c.id_by_name("a.txt").unwrap())
        .unwrap();
    let before = free(&d.c);
    let result = d.c.add_crashing(
        &d.lock,
        "note.txt",
        3000,
        &mut [5u8; 3000].as_slice(),
        CrashAt::SuperblockNotConfirmed,
    );
    assert!(matches!(result, Err(ContainerError::SimulatedCrash)));
    assert!(free(&d.c) < before);
    d.c.add(&d.lock, "a.txt", b"a").unwrap();
    d.c.delete(&d.lock, &d.c.id_by_name("a.txt").unwrap())
        .unwrap();
    assert_eq!(free(&d.c), before);
}

struct SwapWhenStarted<'a> {
    dir: &'a Path,
    bytes: &'a [u8],
    done: bool,
    committed: bool,
}

impl RekeyObserver for SwapWhenStarted<'_> {
    fn progress(&mut self, done: u64, _total: u64) {
        if done > 0 && !self.done {
            self.done = true;
            swap_in(self.dir, self.bytes);
        }
    }
    fn committed(&mut self) {
        self.committed = true;
    }
}

/// The rekey install deletes the live file, so it must be the one that was
/// re-encrypted.
#[test]
fn a_rekey_does_not_delete_a_version_that_arrived_meanwhile() {
    let d = two_devices();
    drop(d.c);
    let mut observer = SwapWhenStarted {
        dir: &d.dir,
        bytes: &d.newer,
        done: false,
        committed: false,
    };
    let result =
        rekey_with_held_options(&d.lock, &d.dir, PW, &RekeyOptions::default(), &mut observer);
    assert!(matches!(result, Err(RekeyError::ChangedOnDisk)));
    assert!(observer.done && !observer.committed);
    drop(d.lock);
    assert_eq!(names_after_reopen(&d.dir), ["shared.txt", "theirs.txt"]);
    assert!(!needs_recover(&d.dir));
}

/// `vault.pxh` with another password: what arrives after a password change on
/// another device.
fn other_header(dir: &Path) -> crate::vault::Header {
    let header = store::read_header(dir).unwrap();
    crate::vault::change_password(&header, PW, b"their password").unwrap()
}

struct NewHeaderWhenStarted<'a>(&'a Path, Option<crate::vault::Header>);

impl RekeyObserver for NewHeaderWhenStarted<'_> {
    fn progress(&mut self, done: u64, _total: u64) {
        if done > 0
            && let Some(header) = self.1.take()
        {
            store::write_header_atomic(self.0, &header).unwrap();
        }
    }
}

/// Writing our header over another device's could leave the vault with a key
/// that does not open its container.
#[test]
fn a_header_that_arrived_meanwhile_is_never_overwritten() {
    let d = two_devices();
    let ours = store::read_header(&d.dir).unwrap();
    let theirs = other_header(&d.dir);
    let changed = other_header(&d.dir);
    store::write_header_atomic(&d.dir, &theirs).unwrap();
    assert!(matches!(
        d.c.write_updated_header(&d.lock, &ours, &changed),
        Err(ContainerError::HeaderChanged)
    ));
    assert!(matches!(
        store::replace_header(&d.dir, &ours, &changed),
        Err(store::StoreError::HeaderChanged)
    ));
    assert!(store::read_header(&d.dir).unwrap() == theirs);
    // With the header that is there, it works; and no temp file stays.
    d.c.write_updated_header(&d.lock, &theirs, &changed)
        .unwrap();
    assert!(store::read_header(&d.dir).unwrap() == changed);
    assert!(!d.dir.join("vault.pxh.pxtmp").exists());

    let d = two_devices();
    drop(d.c);
    let theirs = other_header(&d.dir);
    let mut observer = NewHeaderWhenStarted(&d.dir, Some(theirs.clone()));
    let result =
        rekey_with_held_options(&d.lock, &d.dir, PW, &RekeyOptions::default(), &mut observer);
    assert!(matches!(result, Err(RekeyError::ChangedOnDisk)));
    assert!(store::read_header(&d.dir).unwrap() == theirs);
    assert!(!needs_recover(&d.dir));
}

fn save_copy(d: &TwoDevices, dest: &Path) -> Result<(), ContainerError> {
    let header = store::read_header(&d.dir).unwrap();
    d.c.save_copy(&header, dest, &mut |_, _| {}, &|| false)
}

#[test]
fn the_open_version_can_be_kept_as_a_copy() {
    let mut d = two_devices();
    d.c.add(&d.lock, "mine.txt", b"only here").unwrap();
    d.c.set_thumbnail(&d.lock, &d.shared, b"thumb").unwrap();
    swap_in(&d.dir, &d.newer);
    assert_changed("add", d.c.add(&d.lock, "refused.txt", b"refused"));

    let dest = d._scratch.0.join("vault (my version)");
    let mut last = (0, 0);
    let header = store::read_header(&d.dir).unwrap();
    d.c.save_copy(&header, &dest, &mut |n, t| last = (n, t), &|| false)
        .unwrap();
    assert!(last.0 > 0 && last.0 == last.1);
    assert_eq!(names_after_reopen(&dest), ["mine.txt", "shared.txt"]);
    let (_k, _l, copy) = open_vault(&dest);
    let id = copy.id_by_name("mine.txt").unwrap();
    assert_eq!(copy.read(&id).unwrap().as_slice(), b"only here");
    assert!(copy.thumbnail(&d.shared).unwrap().is_some());

    // The other version was not touched, and nothing else was left behind.
    assert!(fs::read(d.dir.join(CONTAINER_FILE)).unwrap() == d.newer);
    let mut left: Vec<_> = fs::read_dir(&d._scratch.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(left, ["other-device", "vault", "vault (my version)"]);
    // Never overwrites.
    assert!(matches!(
        save_copy(&d, &dest),
        Err(ContainerError::AlreadyExists)
    ));
}

#[test]
fn a_version_that_was_written_over_cannot_be_kept() {
    let d = two_devices();
    fs::write(d.dir.join(CONTAINER_FILE), &d.newer).unwrap();
    let dest = d._scratch.0.join("copy");
    assert_changed("copy", save_copy(&d, &dest));
    assert!(!dest.exists());
}

#[test]
fn a_cancelled_copy_leaves_nothing_behind() {
    let d = two_devices();
    let header = store::read_header(&d.dir).unwrap();
    let dest = d._scratch.0.join("copy");
    let result = d.c.save_copy(&header, &dest, &mut |_, _| {}, &|| true);
    assert!(matches!(result, Err(ContainerError::Cancelled)));
    assert_eq!(fs::read_dir(&d._scratch.0).unwrap().count(), 2);
}
