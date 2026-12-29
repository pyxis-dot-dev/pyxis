//! Copying the open vault into a folder of the other app.

use super::*;
use crate::remote::upload::Patience;
use crate::synced::SyncStatus;
use pyxis_core::vault::Layout;
use std::io::{Seek, Write};

pub(super) const PATIENCE: Patience = Patience {
    // A busy machine can take a second for one file. Only the test in which the
    // other app never answers again makes this and `stop` short.
    stuck: Duration::from_secs(60),
    pauses: [Duration::from_millis(10); 4],
    settle: Duration::from_millis(300),
    stop: Duration::from_secs(60),
};

/// How the other app makes and writes files.
#[derive(Default)]
pub(super) struct Writes {
    /// The files and folders that were made, in order.
    pub(super) made: Mutex<Vec<String>>,
    /// It hangs once it has made so many.
    pub(super) hangs_after: Mutex<Option<usize>>,
    /// So many of the next files can't be written.
    pub(super) failures: Mutex<usize>,
    /// So many of the next files are made, but it says that they are not.
    pub(super) lost_answers: Mutex<usize>,
    pub(super) is_full: AtomicBool,
    /// Files get another ending.
    pub(super) renames: AtomicBool,
    /// The files are shorter than what was written.
    loses: AtomicBool,
    /// So many of the next files have a gap when they are read, and it did not
    /// say so.
    pub(super) gaps: Mutex<usize>,
    /// So many of the next files are not all there yet when they are read.
    pub(super) late: Mutex<usize>,
    /// Deletes no folder with something in it.
    is_careful: AtomicBool,
    deletes_nothing: AtomicBool,
    /// The connection breaks when a root is read back.
    pub(super) breaks_after_root: AtomicBool,
}

fn is(flag: &AtomicBool) -> bool {
    flag.load(Ordering::SeqCst)
}

/// Counts down. False when it is at zero.
fn takes_one(count: &Mutex<usize>) -> bool {
    let mut count = guard(count);
    let left = count.checked_sub(1);
    *count = left.unwrap_or(0);
    left.is_some()
}

impl Writes {
    pub(super) fn create(
        &self,
        app: &OtherApp,
        parent: Option<&str>,
        name: &str,
        mime: &str,
    ) -> Result<(String, String), AppError> {
        let parent = parent.map_or_else(
            || format!("content://app{}", &guard(&app.chosen)["root".len()..]),
            str::to_owned,
        );
        let is_folder = mime == DIR_MIME;
        let mut got = name.to_owned();
        if is(&self.renames) && !is_folder {
            got.push_str(".bin");
        }
        while app.path(&format!("{parent}/{got}")).exists() {
            got.push_str(" (1)");
        }
        let uri = format!("{parent}/{got}");
        if is_folder {
            fs::create_dir(app.path(&uri)).unwrap();
        } else {
            File::create_new(app.path(&uri)).unwrap();
        }
        let mut made = guard(&self.made);
        made.push(got.clone());
        if *guard(&self.hangs_after) == Some(made.len()) {
            app.hangs.store(true, Ordering::SeqCst);
        }
        drop(made);
        if !is_folder && takes_one(&self.lost_answers) {
            return Err("Android couldn't create the file in that folder.".into());
        }
        Ok((uri, got))
    }

    pub(super) fn open(&self, path: &Path) -> Result<File, AppError> {
        if is(&self.is_full) {
            return File::options()
                .write(true)
                .open("/dev/full")
                .map_err(AppError::of);
        }
        if takes_one(&self.failures) {
            // Every write to it fails.
            return File::open(path).map_err(AppError::of);
        }
        File::create(path).map_err(AppError::of)
    }

    pub(super) fn breaks_now(&self, uri: &str) -> bool {
        is(&self.breaks_after_root) && uri.contains(ROOTS_DIR)
    }

    pub(super) fn read(&self, path: &Path) -> Result<File, AppError> {
        if takes_one(&self.gaps) {
            let mut bytes = fs::read(path).map_err(AppError::of)?;
            let middle = bytes.len() / 2;
            bytes[middle..][..32].fill(0);
            fs::write(path, bytes).map_err(AppError::of)?;
        }
        if takes_one(&self.late) {
            let bytes = fs::read(path).map_err(AppError::of)?;
            let mut part = tempfile::tempfile().map_err(AppError::of)?;
            part.write_all(&bytes[..bytes.len() / 2])
                .map_err(AppError::of)?;
            part.rewind().map_err(AppError::of)?;
            return Ok(part);
        }
        File::open(path).map_err(AppError::of)
    }

    pub(super) fn discard(&self, path: &Path) -> bool {
        if is(&self.deletes_nothing) {
            return false;
        }
        let deleted = if path.is_file() {
            fs::remove_file(path)
        } else if is(&self.is_careful) {
            fs::remove_dir(path)
        } else {
            fs::remove_dir_all(path)
        };
        deleted.is_ok()
    }

    pub(super) fn len_of(&self, bytes: u64) -> u64 {
        bytes.saturating_sub(u64::from(is(&self.loses)))
    }
}

const FILES: &[(&str, usize)] = &[
    ("note.txt", 5),
    ("trip/film.mp4", 3_000_000),
    ("trip/song.mp3", 70_000),
];

fn content(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i / 256 + i) as u8).collect()
}

/// For how long the phone waits until the other app has listed or deleted
/// something.
fn waits_for_answers(world: &World, patience: Duration) {
    guard(&world.phone.remote.limits).as_mut().unwrap().patience = patience;
}

/// A phone with an ordinary vault that is open, and a server without one.
fn with_open_vault() -> World {
    let world = World::empty();
    waits_for_answers(&world, Duration::from_secs(60));
    let dir = world.tmp.path().join("ordinary");
    fs::create_dir(&dir).unwrap();
    let (algorithm, password) = (Algorithm::DEFAULT, PASSWORD.as_bytes());
    let (_h, key, lock, mut c) =
        Container::create_for_tests(&dir, password, algorithm, 16 * PAGE, 64).unwrap();
    c.set_auto_grow(true);
    let session = Session::new(dir, key, lock, c);
    for (name, len) in FILES {
        add(&session, name, &content(*len));
    }
    world.phone.install_session(session, DrainOps::No);
    world
}

fn choose(world: &World, name: &str) -> Result<Option<CopyDest>, AppError> {
    (world.phone).copy_dest_from_name(name, Some("pick".into()), true)
}

fn copy(world: &World, name: &str, hide_used: bool) -> Result<(), AppError> {
    let dest = choose(world, name)?.unwrap();
    assert_eq!(dest.remote_folder.as_deref(), Some("Photos"));
    let layout = Layout::Packs { hide_used };
    (world.phone).convert_vault(dest.path, password(), layout, false)
}

/// Everything that is on the server.
fn on_server(world: &World) -> Vec<PathBuf> {
    let mut found = Vec::new();
    all_files(&world.app.server, &mut found);
    found.extend(fs::read_dir(&world.app.server).unwrap().map(|item| {
        let item = item.unwrap();
        item.path()
    }));
    found
}

fn assert_has_all(world: &World) {
    for (name, len) in FILES {
        assert!(*read(world, name).unwrap() == content(*len), "{name}");
    }
}

#[test]
fn an_ordinary_vault_is_copied_to_the_other_app_and_opens_there() {
    for hide_used in [true, false] {
        let mut world = with_open_vault();
        copy(&world, "Trip", hide_used).unwrap();
        // With this last, an unfinished copy is never a vault.
        assert_eq!(guard(&world.app.writes.made).last().unwrap(), HEADER_FILE);
        // Nothing of the files is on the phone, not even encrypted.
        let mut here = Vec::new();
        all_files(&world.tmp.path().join("phone"), &mut here);
        let bytes: u64 = here.iter().map(|f| f.metadata().unwrap().len()).sum();
        assert!(bytes < 20_000, "{here:?}");

        // The old vault stays open and as it was.
        assert_has_all(&world);
        world.restart();
        let vaults = world.phone.list_vaults().unwrap().vaults;
        assert_eq!(vaults.len(), 1);
        assert_eq!(vaults[0].name, "Trip");
        assert_eq!(vaults[0].kind, VaultPlace::Remote);
        let path = vaults[0].id.clone();
        world.phone.open_known_vault(path.clone()).unwrap();
        world.phone.unlock(password()).unwrap();
        assert_has_all(&world);
        let status = world.phone.sync_status().unwrap();
        let complete = SyncStatus::from(&pyxis_core::container::SyncState::default());
        assert_eq!(status, Some(complete));

        // Choosing its folder to open it is no second vault.
        world.phone.lock();
        *guard(&world.app.chosen) = "root/Trip".into();
        world.phone.pick_remote_vault().unwrap();
        assert_eq!(world.mirrors(), 1);
        assert_eq!(world.app.granted.load(Ordering::SeqCst), 1);
        world.phone.unlock(password()).unwrap();
        assert_has_all(&world);
        world.phone.lock();

        world.phone.forget_vault(&path).unwrap();
        assert_eq!(world.app.granted.load(Ordering::SeqCst), 0);
        // A computer opens it, too.
        let computer = AppService::new(HostProviders::default());
        let dir = world.app.server.join("Trip");
        computer.set_pending_folder(dir).unwrap();
        computer.unlock(password()).unwrap();
        world.phone = computer;
        assert_has_all(&world);
    }
}

#[test]
fn two_copies_in_one_folder_share_the_permission() {
    let world = with_open_vault();
    copy(&world, "One", false).unwrap();
    copy(&world, "Two", false).unwrap();
    world.phone.lock();
    let granted = || world.app.granted.load(Ordering::SeqCst);
    let kept = granted();
    for vault in world.phone.list_vaults().unwrap().vaults {
        assert_eq!(granted(), kept);
        world.phone.forget_vault(&vault.id).unwrap();
    }
    assert!(granted() < kept);
    assert_eq!(world.mirrors(), 0);
}

#[test]
fn a_name_that_is_taken_or_not_allowed_is_refused() {
    let world = with_open_vault();
    fs::create_dir(world.app.server.join("Trip")).unwrap();
    fs::write(world.app.server.join("Trip/mine.txt"), "mine").unwrap();
    let refused = copy(&world, "Trip", false).unwrap_err();
    assert_eq!(refused.code, "already-exists");
    assert_eq!(on_server(&world).len(), 2);
    assert_eq!(code(choose(&world, "a/b")), "invalid-input");
    assert_eq!(world.mirrors(), 0);

    // Only what was chosen last, and only once.
    let first = choose(&world, "One").unwrap().unwrap();
    let dest = choose(&world, "Two").unwrap().unwrap();
    let convert = |dest: &CopyDest, password| {
        let layout = Layout::Packs { hide_used: false };
        (world.phone).convert_vault(dest.path.clone(), password, layout, false)
    };
    let wrong = Zeroizing::new("remote-test-pasa".into());
    assert_eq!(code(convert(&dest, wrong)), "wrong-password");
    assert!(
        world
            .phone
            .remote
            .take_chosen(Path::new(&dest.path))
            .is_none()
    );
    assert!(
        world
            .phone
            .remote
            .take_chosen(Path::new(&first.path))
            .is_none()
    );
}

#[test]
fn files_that_could_not_be_written_are_written_again() {
    type Fault = fn(&Writes) -> [&Mutex<usize>; 2];
    let faults: [Fault; 2] = [|w| [&w.failures, &w.lost_answers], |w| [&w.gaps, &w.late]];
    for fault in faults {
        let world = with_open_vault();
        // The rest of a file that is late comes, however slow the machine is.
        guard(&world.phone.remote.patience).as_mut().unwrap().settle = Duration::from_secs(3);
        let counts = fault(&world.app.writes);
        *guard(counts[0]) = 3;
        *guard(counts[1]) = 2;
        copy(&world, "Trip", false).unwrap();
        assert!(counts.iter().all(|count| *guard(count) == 0));
        let names = guard(&world.app.writes.made).clone();
        assert!(names.iter().all(|name| !name.contains("(1)")), "{names:?}");
        world.phone.lock();
        let path = world.phone.list_vaults().unwrap().vaults[0].id.clone();
        world.phone.open_known_vault(path).unwrap();
        world.phone.unlock(password()).unwrap();
        assert_has_all(&world);
    }
}

#[test]
fn a_copy_that_does_not_work_leaves_nothing() {
    type Fault = fn(&Writes);
    let set = |flag: &AtomicBool| flag.store(true, Ordering::SeqCst);
    let world = with_open_vault();
    let faults: [(&str, Fault); 5] = [
        ("unreachable", |w| *guard(&w.failures) = 1000),
        ("unreachable", |w| *guard(&w.gaps) = 1000),
        #[cfg(target_os = "linux")]
        ("disk-full", |w| w.is_full.store(true, Ordering::SeqCst)),
        ("unreachable", |w| w.loses.store(true, Ordering::SeqCst)),
        ("permission-denied", |w| {
            w.renames.store(true, Ordering::SeqCst);
        }),
        #[cfg(not(target_os = "linux"))]
        ("unreachable", |w| *guard(&w.failures) = 1000),
    ];
    for is_careful in [false, true] {
        for (want, fault) in &faults {
            let writes = &world.app.writes;
            writes.is_careful.store(is_careful, Ordering::SeqCst);
            fault(writes);
            let failed = copy(&world, "Trip", false).unwrap_err();
            assert_eq!(failed.code, *want, "{failed:?}");
            assert_eq!(on_server(&world), [] as [PathBuf; 0], "{want}");
            assert_eq!(world.mirrors(), 0);
            *guard(&writes.failures) = 0;
            *guard(&writes.gaps) = 0;
            for flag in [&writes.is_full, &writes.loses, &writes.renames] {
                flag.store(false, Ordering::SeqCst);
            }
        }
    }
    assert_eq!(world.app.granted.load(Ordering::SeqCst), 0);
    assert_has_all(&world);

    // If it can't be deleted, the user is told what is left.
    set(&world.app.writes.deletes_nothing);
    set(&world.app.writes.loses);
    let failed = copy(&world, "Trip", false).unwrap_err();
    assert!(failed.hint.contains("\"Trip\""), "{failed:?}");
    assert!(!world.app.server.join("Trip").join(HEADER_FILE).exists());
}

#[test]
fn a_copy_stops_when_the_user_wants_or_the_vault_is_locked() {
    let soon = Duration::from_secs(10);
    for locks in [false, true] {
        let world = with_open_vault();
        std::thread::scope(|scope| {
            // The three folders and a pack.
            *guard(&world.app.writes.hangs_after) = Some(4);
            let copies = scope.spawn(|| copy(&world, "Trip", false));
            while !is(&world.app.hangs) {
                std::thread::yield_now();
            }
            let started = Instant::now();
            if locks {
                world.phone.lock();
            } else {
                world.phone.cancel_operation();
            }
            std::thread::sleep(Duration::from_millis(50));
            world.app.hangs.store(false, Ordering::SeqCst);
            assert_eq!(code(copies.join().unwrap()), "cancelled");
            assert!(started.elapsed() < soon);
        });
        assert_eq!(on_server(&world), [] as [PathBuf; 0]);
        assert_eq!(world.mirrors(), 0);
    }

    // It never answers again.
    let world = with_open_vault();
    let short = Duration::from_millis(700);
    waits_for_answers(&world, short);
    *guard(&world.phone.remote.patience) = Some(Patience {
        stuck: short,
        stop: short,
        ..PATIENCE
    });
    *guard(&world.app.writes.hangs_after) = Some(4);
    let failed = copy(&world, "Trip", false).unwrap_err();
    assert_eq!(failed.code, "unreachable");
    assert!(failed.hint.contains("\"Trip\""), "{failed:?}");
    assert_eq!(world.mirrors(), 0);
    world.app.hangs.store(false, Ordering::SeqCst);
}

#[test]
fn a_folder_on_the_phone_is_no_other_app() {
    let world = with_open_vault();
    let tree = |uri: &str| PickedTreeInfo {
        uri: uri.into(),
        root_id: "primary:Vaults".into(),
        name: "Vaults".into(),
    };
    let phone = "content://com.android.externalstorage.documents/tree/primary%3AVaults";
    assert!(!super::super::copy::is_in_another_app(&tree(phone)));
    let downloads = "content://com.android.providers.downloads.documents/tree/downloads";
    assert!(!super::super::copy::is_in_another_app(&tree(downloads)));
    // A copy with a single file, and pyxisOS, never ask for another app.
    let kiosk = super::phone(world.tmp.path(), &world.app, true);
    let pick = || Some("pick".into());
    assert!(kiosk.copy_dest_from_name("Trip", pick(), true).is_err());
    assert!((world.phone.copy_dest_from_name("Trip", pick(), false)).is_err());
    assert!(guard(&world.phone.remote.chosen).is_none());
}
