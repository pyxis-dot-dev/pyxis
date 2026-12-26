use super::*;
use crate::providers::{EventSink, FilePickerProvider, HostProviders};
use pyxis_core::container::Container;
use pyxis_core::store::{self, CONTAINER_FILE, HEADER_FILE};
use pyxis_core::vault::Algorithm;
use std::io::Write;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const PASSWORD: &str = "swap-test-pass";

#[derive(Default)]
struct Notices(AtomicUsize);

impl EventSink for Notices {
    fn vault_file_replaced(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct Picks(Mutex<Option<PathBuf>>);

impl FilePickerProvider for Picks {
    fn pick_folder(&self, _title: Option<&str>) -> Result<Option<PathBuf>, AppError> {
        Ok(guard(&self.0).take())
    }
}

/// An unlocked vault "Photos" with one saved file, and the version of it
/// that another device saved meanwhile, in a folder of its own.
struct Setup {
    tmp: tempfile::TempDir,
    svc: Arc<AppService>,
    notices: Arc<Notices>,
    picks: Arc<Picks>,
}

impl Setup {
    fn new() -> Setup {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("Photos");
        let other = tmp.path().join("other device");
        fs::create_dir(&dir).unwrap();
        fs::create_dir(&other).unwrap();
        let (_h, key, lock, container) =
            Container::create_for_tests(&dir, PASSWORD.as_bytes(), Algorithm::DEFAULT, 4096, 64)
                .unwrap();
        for file in [HEADER_FILE, CONTAINER_FILE] {
            fs::copy(dir.join(file), other.join(file)).unwrap();
        }
        {
            let lock = store::VaultLock::try_exclusive(&other).unwrap().unwrap();
            let mut theirs = Container::open(&other, key.duplicate(), &lock).unwrap();
            theirs.add(&lock, "theirs.txt", b"from the phone").unwrap();
        }
        let notices = Arc::new(Notices::default());
        let picks = Arc::new(Picks::default());
        let svc = AppService::new(HostProviders {
            events: notices.clone(),
            picker: picks.clone(),
            ..HostProviders::default()
        });
        svc.install_session(Session::new(dir, key, lock, container), crate::DrainOps::No);
        let s = Setup {
            tmp,
            svc,
            notices,
            picks,
        };
        s.add("mine.txt").unwrap();
        s
    }

    fn path(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    fn add(&self, name: &str) -> Result<(), AppError> {
        self.svc.with_checked_session(|session| {
            session
                .container_add_from_reader(name, 4, &mut &b"data"[..])
                .map(drop)
        })
    }

    /// What a sync app does with the other device's version.
    fn sync_arrives(&self, files: &[&str]) {
        for file in files {
            fs::rename(
                self.path("other device").join(file),
                self.path("Photos").join(file),
            )
            .unwrap();
        }
    }

    fn notices(&self) -> usize {
        self.notices.0.load(Ordering::SeqCst)
    }

    fn open_names(&self) -> Vec<String> {
        names(&self.svc)
    }
}

fn names(svc: &AppService) -> Vec<String> {
    let mut names: Vec<_> = svc
        .with_session(|s| s.container_list())
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    names.sort();
    names
}

/// The files in the vault at `dir`, opened as a user would.
fn saved_names(dir: &Path) -> Vec<String> {
    let svc = AppService::new(HostProviders::default());
    svc.set_pending_folder(dir.to_path_buf()).unwrap();
    svc.unlock(Zeroizing::new(PASSWORD.into())).unwrap();
    names(&svc)
}

#[test]
fn a_replaced_vault_is_announced_and_the_open_version_can_be_kept() {
    let s = Setup::new();
    s.sync_arrives(&[CONTAINER_FILE]);
    let arrived = fs::read(s.path("Photos").join(CONTAINER_FILE)).unwrap();

    assert_eq!(s.add("later.txt").unwrap_err().code, "vault-file-replaced");
    assert_eq!(s.notices(), 1);
    assert_eq!(s.open_names(), ["mine.txt"], "the session goes on");

    let copy = s.svc.save_open_version(false).unwrap().unwrap();
    assert_eq!(copy, s.path("Photos (my version)").display().to_string());
    assert_eq!(saved_names(Path::new(&copy)), ["mine.txt"]);
    let again = s.svc.save_open_version(false).unwrap().unwrap();
    assert_eq!(again, s.path("Photos (my version 2)").display().to_string());

    // The other device's version was not touched, and is what opens next.
    assert_eq!(
        fs::read(s.path("Photos").join(CONTAINER_FILE)).unwrap(),
        arrived
    );
    s.svc.lock();
    assert_eq!(saved_names(&s.path("Photos")), ["theirs.txt"]);
}

#[test]
fn a_new_header_is_announced_only_if_the_container_was_replaced_too() {
    // The other device changed the password: a new vault.pxh.
    let s = Setup::new();
    let header = s.path("Photos").join(HEADER_FILE);
    let mut changed = fs::read(&header).unwrap();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    fs::write(&header, &changed).unwrap();
    assert_eq!(s.add("later.txt").unwrap_err().code, "vault-changed");
    assert_eq!(s.notices(), 0, "what is open here is still on the disk");

    s.sync_arrives(&[CONTAINER_FILE]);
    assert_eq!(s.add("later.txt").unwrap_err().code, "vault-changed");
    assert_eq!(s.notices(), 1);
    // The copy gets the header it was opened with, not the new one.
    let copy = s.svc.save_open_version(false).unwrap().unwrap();
    assert_eq!(saved_names(Path::new(&copy)), ["mine.txt"]);
}

#[test]
fn a_rekey_does_not_drop_the_open_version() {
    let s = Setup::new();
    s.sync_arrives(&[CONTAINER_FILE]);
    let e = s
        .svc
        .rekey_vault(Zeroizing::new(PASSWORD.into()))
        .map(drop)
        .unwrap_err();
    assert_eq!(e.code, "vault-file-replaced");
    assert_eq!(s.notices(), 1);
    assert_eq!(s.open_names(), ["mine.txt"]);
    let copy = s.svc.save_open_version(false).unwrap().unwrap();
    assert_eq!(saved_names(Path::new(&copy)), ["mine.txt"]);
}

/// A rekey lets go of the container. If it changed nothing, the vault must
/// still be usable afterwards.
#[test]
fn the_vault_stays_open_after_a_rekey_that_did_nothing() {
    let s = Setup::new();
    let e = s
        .svc
        .rekey_vault(Zeroizing::new("not the password".into()))
        .map(drop)
        .unwrap_err();
    assert_eq!(e.code, "wrong-password");
    assert_eq!(s.open_names(), ["mine.txt"]);
    s.add("later.txt").unwrap();
    assert_eq!(s.open_names(), ["later.txt", "mine.txt"]);
}

#[test]
fn a_swap_during_a_batch_import_is_announced() {
    let s = Setup::new();
    let src = s.path("import");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("a.txt"), b"alpha").unwrap();
    let items = crate::import::plan_folder_import(&src, "").unwrap().items;
    s.sync_arrives(&[CONTAINER_FILE]);
    struct NoHooks;
    impl crate::importer::Hooks for NoHooks {}
    let session = s.svc.current_session().unwrap();
    let imported = crate::importer::import_into_session(
        &session,
        &items,
        crate::importer::After::Keep,
        &mut NoHooks,
    );
    assert_eq!(imported.added, 0);
    assert!(
        imported.errors[0].contains("replaced"),
        "{:?}",
        imported.errors
    );
    assert!(s.notices() > 0);
}

#[test]
fn an_overwritten_version_is_not_copied() {
    let s = Setup::new();
    let theirs = fs::read(s.path("other device").join(CONTAINER_FILE)).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(s.path("Photos").join(CONTAINER_FILE))
        .unwrap()
        .write_all(&theirs)
        .unwrap();
    let e = s.svc.save_open_version(false).unwrap_err();
    assert_eq!(e.code, "vault-file-replaced");
    assert!(e.message.contains("can't be copied"), "{e:?}");
    let mut left: Vec<_> = fs::read_dir(s.tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(left, ["Photos", "other device"], "nothing half-copied");
}

#[test]
fn the_copy_can_go_to_a_picked_folder() {
    let s = Setup::new();
    assert_eq!(s.svc.save_open_version(true).unwrap(), None, "cancelled");
    let place = s.path("somewhere else");
    fs::create_dir(&place).unwrap();
    *guard(&s.picks.0) = Some(place.clone());
    let copy = s.svc.save_open_version(true).unwrap().unwrap();
    assert_eq!(
        copy,
        place.join("Photos (my version)").display().to_string()
    );
    assert_eq!(saved_names(Path::new(&copy)), ["mine.txt"]);
}

#[test]
fn copy_names_fit_every_platform() {
    assert_eq!(copy_name("Photos", 1), "Photos (my version)");
    assert_eq!(copy_name("Photos", 12), "Photos (my version 12)");
    let long = copy_name(&"é".repeat(200), MAX_COPIES);
    assert_eq!(long.chars().count(), MAX_VAULT_NAME_CHARS);
    crate::platform::validate_vault_name(&long).unwrap();
}
