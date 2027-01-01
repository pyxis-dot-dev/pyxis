use super::*;
use crate::providers::{FilePickerProvider, HostProviders, PickedTreeInfo, StaticPathsProvider};
use crate::tree::{DIR_MIME, DocChild, FLAG_DIR_SUPPORTS_CREATE};
use crate::vaults::VaultPlace;
use crate::{DrainOps, media};
use pyxis_core::container::{PACKS_DIR, ROOTS_DIR};
use pyxis_core::store::{CONTAINER_FILE, HEADER_FILE, LOCK_FILE};
use pyxis_core::vault::Algorithm;
use std::fs::File;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use tempfile::TempDir;
use zeroize::Zeroizing;

mod copy;
mod save;

const PASSWORD: &str = "remote-test-pass";
const PAGE: u32 = 1024;

fn password() -> Zeroizing<String> {
    Zeroizing::new(PASSWORD.into())
}

/// An app that shows the files of a server.
struct OtherApp {
    /// The folder on the server.
    server: PathBuf,
    /// Lists nothing and opens nothing.
    is_offline: AtomicBool,
    /// Never answers.
    hangs: AtomicBool,
    /// The user has taken the permission back.
    is_forbidden: AtomicBool,
    opened: AtomicUsize,
    /// The permissions that Pyxis holds.
    granted: AtomicUsize,
    /// The id of the folder that the user chooses next.
    chosen: Mutex<String>,
    /// It says that files can be made in its folders.
    takes_files: AtomicBool,
    /// The user has allowed Pyxis to change them.
    may_change: AtomicBool,
    /// How it writes.
    writes: copy::Writes,
}

impl OtherApp {
    fn path(&self, uri: &str) -> PathBuf {
        self.server
            .join(uri.strip_prefix("content://app/").unwrap())
    }

    fn picked(&self) -> PickedTreeInfo {
        let id = guard(&self.chosen).clone();
        PickedTreeInfo {
            uri: format!("content://app/tree/{id}"),
            root_id: id,
            name: "Photos".into(),
        }
    }

    fn answer(&self) -> Result<(), AppError> {
        while self.hangs.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        if self.is_forbidden.load(Ordering::SeqCst) {
            return Err(AppError::kind(Problem::PermissionDenied));
        }
        if self.is_offline.load(Ordering::SeqCst) {
            return Err("Android couldn't list this folder.".into());
        }
        Ok(())
    }
}

impl FilePickerProvider for OtherApp {
    fn pick_remote_tree(&self) -> Result<Option<PickedTreeInfo>, AppError> {
        self.granted.fetch_add(1, Ordering::SeqCst);
        Ok(Some(self.picked()))
    }

    fn release_tree(&self, tree_uri: &str) -> Result<(), AppError> {
        assert!(tree_uri.starts_with("content://app/tree/root"));
        self.granted.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    }

    fn pick_new_vault_tree(&self) -> Result<Option<PickedTreeInfo>, AppError> {
        Ok(Some(self.picked()))
    }

    fn keep_tree(&self, tree_uri: &str) -> Result<(), AppError> {
        assert!(tree_uri.starts_with("content://app/tree/root"));
        self.granted.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn can_change_tree(&self, tree_uri: &str) -> bool {
        assert!(tree_uri.starts_with("content://app/tree/root"));
        self.may_change.load(Ordering::SeqCst)
    }

    fn create_document(
        &self,
        _tree: &str,
        parent: Option<&str>,
        name: &str,
        mime: &str,
    ) -> Result<(String, String), AppError> {
        self.answer()?;
        self.writes.create(self, parent, name, mime)
    }

    fn open_content_write(&self, uri: &str) -> Result<File, AppError> {
        self.answer()?;
        self.writes.open(&self.path(uri))
    }

    fn discard_document(&self, uri: &str) -> bool {
        self.answer().is_ok() && self.writes.discard(&self.path(uri))
    }

    fn list_tree_children(&self, _tree: &str, folder: &str) -> Result<Vec<DocChild>, AppError> {
        self.answer()?;
        let folder = folder.strip_prefix("root").unwrap();
        let dir = self.server.join(folder.trim_start_matches('/'));
        let items = fs::read_dir(dir).map_err(AppError::of)?;
        Ok(items
            .map(|item| {
                let item = item.unwrap();
                let name = item.file_name().into_string().unwrap();
                let meta = item.metadata().unwrap();
                DocChild {
                    id: format!("root{folder}/{name}"),
                    uri: format!("content://app{folder}/{name}"),
                    name,
                    mime: if meta.is_dir() { DIR_MIME } else { "" }.into(),
                    size: if meta.is_dir() {
                        0
                    } else {
                        self.writes.len_of(meta.len())
                    },
                    flags: if meta.is_dir() && self.takes_files.load(Ordering::SeqCst) {
                        FLAG_DIR_SUPPORTS_CREATE
                    } else {
                        0
                    },
                    modified: 0,
                }
            })
            .collect())
    }

    fn open_content_read(&self, uri: &str) -> Result<File, AppError> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        self.answer()?;
        if self.writes.breaks_now(uri) {
            self.is_offline.store(true, Ordering::SeqCst);
            self.answer()?;
        }
        self.writes.read(&self.path(uri))
    }
}

struct World {
    tmp: TempDir,
    app: Arc<OtherApp>,
    phone: Arc<AppService>,
}

impl World {
    /// A server with a vault that has these files.
    fn with(files: &[(&str, &[u8])]) -> World {
        let world = World::empty();
        world.on_the_computer(|session| {
            for (name, data) in files {
                add(session, name, data);
            }
        });
        world
    }

    /// A server with an empty folder.
    fn empty() -> World {
        let tmp = tempfile::tempdir().unwrap();
        let app = Arc::new(OtherApp {
            server: tmp.path().join("server"),
            is_offline: AtomicBool::new(false),
            hangs: AtomicBool::new(false),
            is_forbidden: AtomicBool::new(false),
            opened: AtomicUsize::new(0),
            granted: AtomicUsize::new(0),
            chosen: Mutex::new("root".into()),
            takes_files: AtomicBool::new(false),
            may_change: AtomicBool::new(false),
            writes: copy::Writes::default(),
        });
        fs::create_dir(&app.server).unwrap();
        fs::create_dir(tmp.path().join("phone")).unwrap();
        let phone = phone(tmp.path(), &app, false);
        World { tmp, app, phone }
    }

    /// Opens the vault where its files are, or makes it.
    fn on_the_computer(&self, f: impl FnOnce(&Session)) {
        let (dir, password) = (&self.app.server, PASSWORD.as_bytes());
        let (key, lock, container) = if dir.join(HEADER_FILE).exists() {
            let (lock, header) = store::open_exclusive(dir).unwrap();
            let key = vault::unlock(&header, password).unwrap();
            let container = Container::open(dir, key.duplicate(), &lock).unwrap();
            (key, lock, container)
        } else {
            let algorithm = Algorithm::DEFAULT;
            let (_, key, lock, container) =
                Container::create_packs_for_tests(dir, password, algorithm, PAGE, false).unwrap();
            (key, lock, container)
        };
        f(&Session::new(dir.clone(), key, lock, container));
    }

    fn unlocked(files: &[(&str, &[u8])]) -> World {
        let world = World::with(files);
        world.phone.pick_remote_vault().unwrap().unwrap();
        world.phone.unlock(password()).unwrap();
        world
    }

    fn session(&self) -> Arc<Session> {
        self.phone.current_session().unwrap()
    }

    fn mirrors(&self) -> usize {
        let root = self.tmp.path().join("phone").join(REMOTE_DIR);
        fs::read_dir(root).map_or(0, Iterator::count)
    }

    fn go_offline(&self, offline: bool) {
        self.app.is_offline.store(offline, Ordering::SeqCst);
    }

    /// As if the app was started again.
    fn restart(&mut self) {
        self.phone.lock();
        self.phone = phone(self.tmp.path(), &self.app, false);
    }
}

fn phone(tmp: &Path, app: &Arc<OtherApp>, pyxis_os: bool) -> Arc<AppService> {
    phone_with_providers(tmp, app, pyxis_os, None)
}

fn phone_with_providers(
    tmp: &Path,
    app: &Arc<OtherApp>,
    pyxis_os: bool,
    video_thumb: Option<Arc<dyn crate::providers::VideoThumbProvider>>,
) -> Arc<AppService> {
    let dir = Some(tmp.join("phone"));
    let providers = HostProviders {
        picker: app.clone(),
        paths: Arc::new(StaticPathsProvider {
            config_dir: dir.clone(),
            data_dir: dir,
        }),
        video_thumb,
        ..HostProviders::default()
    };
    let phone = AppService::new_with_pyxis_os(providers, pyxis_os, None);
    phone.load_settings();
    *guard(&phone.remote.limits) = Some(Limits {
        patience: Duration::from_millis(700),
        ..Limits::default()
    });
    *guard(&phone.remote.patience) = Some(copy::PATIENCE);
    phone
}

/// Opens a writable remote vault containing `files` with a custom
/// `VideoThumbProvider`, so pre-existing entries have `!keeps_preview(id)`.
pub(crate) fn writable_with_video_thumb(
    files: &[(&str, &[u8])],
    video_thumb: Arc<dyn crate::providers::VideoThumbProvider>,
) -> (TempDir, Arc<AppService>, Vec<(String, vault::EntryId)>) {
    let mut world = World::with(files);
    world.app.takes_files.store(true, Ordering::SeqCst);
    world.app.may_change.store(true, Ordering::SeqCst);
    world.phone = phone_with_providers(world.tmp.path(), &world.app, false, Some(video_thumb));
    world.phone.pick_remote_vault().unwrap().unwrap();
    world.phone.unlock(password()).unwrap();
    let session = world.session();
    let ids = files
        .iter()
        .map(|(name, _)| ((*name).to_owned(), id_of(&session, name)))
        .collect();
    (world.tmp, world.phone, ids)
}

fn add(session: &Session, name: &str, mut data: &[u8]) {
    let len = data.len() as u64;
    session
        .container_add_from_reader(name, len, &mut data)
        .unwrap();
}

fn id_of(session: &Session, name: &str) -> vault::EntryId {
    let list = session.container_list().unwrap();
    list.into_iter()
        .find(|entry| entry.name == name)
        .unwrap()
        .id
}

fn read(world: &World, name: &str) -> Result<Zeroizing<Vec<u8>>, AppError> {
    let session = world.session();
    session.container_read(&id_of(&session, name))
}

fn names(world: &World) -> Vec<String> {
    let list = world.phone.list_entries().unwrap();
    list.entries.into_iter().map(|entry| entry.name).collect()
}

fn noise(len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

fn code<T>(result: Result<T, AppError>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(e) => e.code,
    }
}

fn all_files(dir: &Path, found: &mut Vec<PathBuf>) {
    for item in fs::read_dir(dir).unwrap() {
        let path = item.unwrap().path();
        if path.is_dir() {
            all_files(&path, found);
        } else {
            found.push(path);
        }
    }
}

#[test]
fn it_shows_a_vault_and_fetches_only_what_is_read() {
    let (large, small) = (
        noise(600_000),
        b"SECRET-CONTENT of the small file".repeat(20),
    );
    let world = World::with(&[("large.bin", &large), ("Trip/small-name.txt", &small)]);
    let info = world.phone.pick_remote_vault().unwrap().unwrap();
    assert!(info.remote);
    assert_eq!((info.path.as_str(), info.kind), ("Photos", "vault"));
    world.phone.unlock(password()).unwrap();

    assert_eq!(names(&world), ["large.bin", "Trip/small-name.txt"]);
    assert_eq!(*read(&world, "Trip/small-name.txt").unwrap(), small);
    let on_phone = |world: &World| world.phone.remote_details().unwrap().unwrap().cached_bytes;
    let total = world.phone.vault_size().unwrap().bytes;
    assert!(total > 600_000, "{total}");
    assert!(on_phone(&world) < 100_000, "{}", on_phone(&world));

    // A part from the middle, as a player asks for it.
    let session = world.session();
    let id = id_of(&session, "large.bin");
    assert_eq!(
        *session.container_read_range(&id, 300_000, 5000).unwrap(),
        large[300_000..305_000]
    );
    assert!(on_phone(&world) < 200_000, "{}", on_phone(&world));
    assert!(session.container_read(&id).unwrap().as_slice() == large);

    // Only one copy, and nothing in it can be read without the password.
    assert_eq!(world.mirrors(), 1);
    let mut files = Vec::new();
    all_files(&world.tmp.path().join("phone"), &mut files);
    assert!(
        files
            .iter()
            .any(|f| f.parent().unwrap().ends_with(PAGES_DIR))
    );
    for file in files {
        if file.ends_with(LOCK_FILE) {
            // Windows lets nobody read it while the vault is open.
            assert_eq!(file.metadata().unwrap().len(), 0);
            continue;
        }
        let bytes = fs::read(&file).unwrap();
        for secret in [
            "SECRET-CONTENT",
            "small-name",
            "Trip",
            "large.bin",
            PASSWORD,
        ] {
            let found = bytes
                .windows(secret.len())
                .any(|part| part == secret.as_bytes());
            assert!(!found, "{secret} is in {file:?}");
        }
    }

    // What was read is still here without the server.
    world.go_offline(true);
    assert!(session.container_read(&id).unwrap().as_slice() == large);
    world.phone.clear_remote_cache().unwrap();
    assert_eq!(on_phone(&world), 0);
    assert_eq!(code(session.container_read(&id)), "unreachable");
    world.go_offline(false);
    assert!(session.container_read(&id).unwrap().as_slice() == large);
}

#[test]
fn it_can_only_be_viewed() {
    let world = World::unlocked(&[("a.txt", b"a"), ("b.txt", b"a")]);
    let before = {
        let mut files = Vec::new();
        all_files(&world.app.server, &mut files);
        files.sort();
        files
    };
    let phone = &world.phone;
    let info = phone.vault_info().unwrap();
    assert!(info.read_only && info.remote && info.warning.is_none());
    let can = info.features;
    assert!(can.export && !can.import && !can.delete && !can.rename && !can.tags && !can.rekey);
    let details = phone.vault_details().unwrap();
    assert_eq!(details.folder, "Photos");

    let session = world.session();
    let id = id_of(&session, "a.txt");
    let new = || Zeroizing::new("another-password".to_owned());
    let dest = world.tmp.path().join("copy").display().to_string();
    let single = pyxis_core::vault::Layout::SingleFile;
    for (what, refused) in [
        (
            "add",
            code(session.container_add_from_reader("c", 1, &mut &b"c"[..])),
        ),
        (
            "replace",
            code(session.container_replace_content(&id, b"x")),
        ),
        ("delete", code(session.container_delete(&id))),
        ("folder", code(session.container_mkdir("f"))),
        (
            "thumbnail",
            code(session.container_set_thumbnail(&id, b"x")),
        ),
        (
            "password",
            code(phone.change_password(password(), new(), None)),
        ),
        ("rekey", code(phone.rekey_vault(password()))),
        ("clean up", code(phone.clean_up(false))),
        ("clean up plan", code(phone.cleanup_details())),
        ("grow", code(phone.grow_container(None))),
        ("compact", code(phone.compact_container())),
        (
            "convert",
            code(phone.convert_vault(dest.clone(), password(), single, false)),
        ),
        (
            "recover",
            code(phone.recover_container(dest.clone(), new(), false)),
        ),
        (
            "check",
            code(session.container_check(&mut |_, _| {}, &|| false)),
        ),
        ("duplicates", code(phone.find_duplicates())),
        (
            "text",
            code(phone.save_text_file(&store::to_hex(&id), new())),
        ),
        (
            "recovery key",
            code(phone.generate_recovery_key(password())),
        ),
        (
            "keyfile",
            code(phone.update_vault_keyfile(password(), false)),
        ),
    ] {
        assert_eq!(refused, "view-only", "{what}");
    }
    assert!(phone.merge_copies().unwrap().is_empty());
    assert!(!Path::new(&dest).exists());

    // Not with a recovery key either: that writes the new password.
    phone.lock();
    phone
        .open_known_vault(phone.list_vaults().unwrap().vaults[0].id.clone())
        .unwrap();
    let key = pyxis_core::recovery::RecoveryKey::generate().to_formatted();
    let refused = phone.unlock_with_recovery_key(key, new(), true, false);
    assert_eq!(code(refused), "view-only");

    let mut after = Vec::new();
    all_files(&world.app.server, &mut after);
    after.sort();
    assert_eq!(after, before);
}

#[test]
fn it_does_not_open_an_old_state_when_the_server_is_away() {
    let mut world = World::unlocked(&[("a.txt", b"a")]);
    read(&world, "a.txt").unwrap();
    world.restart();
    let path = world.phone.list_vaults().unwrap().vaults[0].id.clone();
    world.go_offline(true);
    assert!(world.phone.open_known_vault(path).unwrap().remote);
    assert_eq!(code(world.phone.unlock(password())), "unreachable");
    assert!(world.phone.current_session().is_none());
    // The same if it is just slow for ever, and that ends too.
    world.go_offline(false);
    world.app.hangs.store(true, Ordering::SeqCst);
    let started = Instant::now();
    assert_eq!(code(world.phone.unlock(password())), "unreachable");
    assert!(started.elapsed() < Duration::from_secs(20));
    world.app.hangs.store(false, Ordering::SeqCst);

    world.app.is_forbidden.store(true, Ordering::SeqCst);
    let e = world.phone.unlock(password()).unwrap_err();
    assert_eq!(e.code, "unreachable");
    assert!(e.message.contains("not allowed"), "{}", e.message);
    world.app.is_forbidden.store(false, Ordering::SeqCst);

    // What was saved in the meantime is there.
    world.on_the_computer(|session| add(session, "b.txt", b"b"));
    world.phone.unlock(password()).unwrap();
    assert_eq!(names(&world), ["a.txt", "b.txt"]);
}

#[test]
fn a_wrong_password_does_not_look_again() {
    let world = World::with(&[("a.txt", b"a")]);
    world.phone.pick_remote_vault().unwrap();
    let opened = world.app.opened.load(Ordering::SeqCst);
    let wrong = Zeroizing::new("wrong-password".to_owned());
    assert_eq!(code(world.phone.unlock(wrong)), "wrong-password");
    assert_eq!(world.app.opened.load(Ordering::SeqCst), opened);
    world.phone.unlock(password()).unwrap();
    assert_eq!(names(&world), ["a.txt"]);
}

#[test]
fn it_shows_what_was_saved_since_when_asked_to() {
    let world = World::unlocked(&[("a.txt", b"old"), ("b.txt", b"b")]);
    assert_eq!(*read(&world, "a.txt").unwrap(), b"old");
    world.on_the_computer(|session| {
        session
            .container_replace_content(&id_of(session, "a.txt"), b"new")
            .unwrap();
        session.container_delete(&id_of(session, "b.txt")).unwrap();
        add(session, "c.txt", b"c");
    });
    assert_eq!(names(&world), ["a.txt", "b.txt"]);
    // If it can't be reached, the vault stays as it is.
    world.go_offline(true);
    assert_eq!(code(world.phone.refresh_remote()), "unreachable");
    assert_eq!(names(&world), ["a.txt", "b.txt"]);
    world.go_offline(false);
    world.phone.refresh_remote().unwrap();
    assert_eq!(names(&world), ["a.txt", "c.txt"]);
    assert_eq!(*read(&world, "a.txt").unwrap(), b"new");

    world.on_the_computer(|session| {
        session
            .container_change_password(PASSWORD.as_bytes(), b"another-password", None)
            .unwrap();
    });
    assert_eq!(code(world.phone.refresh_remote()), "vault-changed");
    assert_eq!(code(world.phone.list_entries()), "vault-changed");
    world.phone.lock();
    let path = world.phone.list_vaults().unwrap().vaults[0].id.clone();
    world.phone.open_known_vault(path).unwrap();
    assert_eq!(code(world.phone.unlock(password())), "wrong-password");
    world
        .phone
        .unlock(Zeroizing::new("another-password".into()))
        .unwrap();
}

#[test]
fn it_says_when_a_save_has_not_arrived_completely() {
    let world = World::with(&[("a.txt", b"a")]);
    let roots = world.app.server.join(ROOTS_DIR);
    let list = || -> Vec<PathBuf> {
        fs::read_dir(&roots)
            .unwrap()
            .map(|item| item.unwrap().path())
            .collect()
    };
    let old = list();
    world.on_the_computer(|session| add(session, "b.txt", b"b"));
    let new = list().into_iter().find(|root| !old.contains(root)).unwrap();
    let whole = fs::read(&new).unwrap();
    fs::write(&new, &whole[..1000]).unwrap();
    world.phone.pick_remote_vault().unwrap();
    world.phone.unlock(password()).unwrap();
    assert_eq!(world.phone.sync_status().unwrap().unwrap().unread, 1);
    assert_eq!(names(&world), ["a.txt"]);
    fs::write(&new, &whole).unwrap();
    world.phone.refresh_remote().unwrap();
    assert_eq!(world.phone.sync_status().unwrap().unwrap().unread, 0);
    assert_eq!(names(&world), ["a.txt", "b.txt"]);
}

#[test]
fn what_is_no_such_vault_is_refused_and_leaves_nothing_behind() {
    let world = World::empty();
    let pick = || world.phone.pick_remote_vault();
    assert_eq!(code(pick()), "not-a-vault");
    // An app that can't reach its server is not a folder without a vault.
    world.go_offline(true);
    assert_eq!(code(pick()), "unreachable");
    world.go_offline(false);

    let (dir, password) = (&world.app.server, PASSWORD.as_bytes());
    drop(Container::create_for_tests(dir, password, Algorithm::DEFAULT, 4096, 16).unwrap());
    let e = pick().unwrap_err();
    assert_eq!(e.code, "not-on-this-device");
    assert!(e.message.contains("one large file"), "{}", e.message);
    fs::remove_file(dir.join(CONTAINER_FILE)).unwrap();
    assert_eq!(code(pick()), "not-synced");
    for folder in [PACKS_DIR, ROOTS_DIR] {
        fs::create_dir(dir.join(folder)).unwrap();
    }
    // The header still says that it is one large file.
    assert_eq!(code(pick()), "not-on-this-device");
    fs::write(dir.join(HEADER_FILE), b"something else").unwrap();
    assert_eq!(code(pick()), "not-a-vault");
    fs::write(dir.join(HEADER_FILE), noise(100_000)).unwrap();
    assert_eq!(code(pick()), "not-a-vault");

    assert_eq!(world.mirrors(), 0);
    assert_eq!(world.app.granted.load(Ordering::SeqCst), 0);
    assert!(guard(&world.phone.pending).is_none());
}

#[test]
fn the_list_has_the_vaults_that_were_unlocked() {
    let mut world = World::with(&[("a.txt", b"a")]);
    world.phone.pick_remote_vault().unwrap();
    assert!(world.phone.list_vaults().unwrap().vaults.is_empty());
    world.phone.unlock(password()).unwrap();
    read(&world, "a.txt").unwrap();
    world.restart();
    let vaults = world.phone.list_vaults().unwrap().vaults;
    assert_eq!(vaults.len(), 1);
    assert_eq!(vaults[0].kind, VaultPlace::Remote);
    assert_eq!(vaults[0].name, "Photos");
    assert_eq!(
        world.phone.get_settings().last_vault.unwrap().name,
        "Photos"
    );
    // Choosing it again is no second one.
    world.phone.pick_remote_vault().unwrap();
    assert_eq!(world.mirrors(), 1);

    let path = vaults[0].id.clone();
    world.phone.unlock(password()).unwrap();
    assert!(world.phone.forget_vault(&path).is_err(), "it is open");
    assert_eq!(code(world.phone.move_vault(path.clone())), "other");
    world.phone.lock();
    assert_eq!(code(world.phone.move_vault(path.clone())), "view-only");
    world.phone.forget_vault(&path).unwrap();
    assert!(world.phone.list_vaults().unwrap().vaults.is_empty());
    assert_eq!(world.mirrors(), 0);
    assert!(world.app.server.join(HEADER_FILE).exists());
    assert!(world.phone.open_known_vault(path).is_err());
}

#[test]
fn a_vault_that_is_not_to_be_remembered_leaves_nothing_behind() {
    let world = World::with(&[("a.txt", b"a")]);
    guard(&world.phone.settings).remember_last_vault = false;
    world.phone.pick_remote_vault().unwrap();
    world.phone.unlock(password()).unwrap();
    read(&world, "a.txt").unwrap();
    // Not while it is open.
    assert!(world.phone.list_vaults().unwrap().vaults.is_empty());
    assert_eq!(*read(&world, "a.txt").unwrap(), b"a");
    world.phone.lock();
    assert!(world.phone.list_vaults().unwrap().vaults.is_empty());
    assert_eq!(world.mirrors(), 0);
    assert_eq!(world.app.granted.load(Ordering::SeqCst), 0);
}

#[test]
fn only_the_apps_own_folder_can_say_that_a_vault_is_remote() {
    let world = World::with(&[("a.txt", b"a")]);
    let planted = world.app.server.join("remote.json");
    let place = Place::new("content://evil".into(), "root".into(), "x".into());
    fs::write(planted, serde_json::to_vec(&place).unwrap()).unwrap();
    let info = world
        .phone
        .set_pending_folder(world.app.server.clone())
        .unwrap();
    assert!(!info.remote);
    world.phone.unlock(password()).unwrap();
    assert!(world.phone.remote_details().unwrap().is_none());
    assert_eq!(code(world.phone.refresh_remote()), "invalid-input");
    assert!(
        world
            .phone
            .forget_vault(&world.app.server.display().to_string())
            .is_err()
    );
    assert!(world.app.server.join(HEADER_FILE).exists());
}

#[test]
fn pyxis_os_has_none_of_it() {
    let mut world = World::unlocked(&[("a.txt", b"a")]);
    world.restart();
    let path = world.phone.list_vaults().unwrap().vaults[0].id.clone();
    let kiosk = phone(world.tmp.path(), &world.app, true);
    let opened = world.app.opened.load(Ordering::SeqCst);
    assert_eq!(code(kiosk.pick_remote_vault()), "not-on-this-device");
    assert!(kiosk.list_vaults().unwrap().vaults.is_empty());
    // Not even what an app that isn't pyxisOS has remembered there.
    assert!(kiosk.open_known_vault(path.clone()).is_err());
    let info = kiosk.set_pending_folder(PathBuf::from(&path)).unwrap();
    assert!(!info.remote);
    assert_ne!(code(kiosk.unlock(password())), "ok");
    assert!(kiosk.forget_vault(&path).is_err());
    assert_eq!(world.app.opened.load(Ordering::SeqCst), opened);
    assert_eq!(world.mirrors(), 1);
}

#[test]
fn locking_does_not_wait_for_the_server() {
    let world = World::unlocked(&[("a.bin", &noise(100_000))]);
    guard(&world.phone.remote.limits).as_mut().unwrap().patience = Duration::from_secs(60);
    world.phone.lock();
    let path = world.phone.list_vaults().unwrap().vaults[0].id.clone();
    world.phone.open_known_vault(path).unwrap();
    world.phone.unlock(password()).unwrap();
    world.phone.clear_remote_cache().unwrap();
    world.app.hangs.store(true, Ordering::SeqCst);
    let opened = world.app.opened.load(Ordering::SeqCst);
    let soon = Duration::from_secs(10);
    std::thread::scope(|scope| {
        let reads = scope.spawn(|| read(&world, "a.bin"));
        while world.app.opened.load(Ordering::SeqCst) == opened {
            std::thread::yield_now();
        }
        let started = Instant::now();
        world.phone.interrupt_remote();
        assert_eq!(code(reads.join().unwrap()), "unreachable");
        world.phone.end_current_session(DrainOps::Yes);
        assert!(started.elapsed() < soon);
    });

    // Also while it looks what is new.
    world.app.hangs.store(false, Ordering::SeqCst);
    world.phone.unlock(password()).unwrap();
    world.app.hangs.store(true, Ordering::SeqCst);
    std::thread::scope(|scope| {
        let looks = scope.spawn(|| world.phone.refresh_remote());
        std::thread::sleep(Duration::from_millis(200));
        let started = Instant::now();
        world.phone.lock();
        assert_eq!(code(looks.join().unwrap()), "cancelled");
        assert!(started.elapsed() < soon);
    });
    world.app.hangs.store(false, Ordering::SeqCst);
}

#[test]
fn a_vault_does_not_open_in_the_background() {
    let mut world = World::unlocked(&[("a.txt", b"one")]);
    world.restart();
    let phone = &world.phone;
    let path = phone.list_vaults().unwrap().vaults[0].id.clone();
    phone.open_known_vault(path).unwrap();
    world.app.hangs.store(true, Ordering::SeqCst);
    std::thread::scope(|scope| {
        let unlocks = scope.spawn(|| phone.unlock(password()));
        while !phone.remote.is_waiting.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        phone.app_left();
        assert_eq!(code(unlocks.join().unwrap()), "cancelled");
    });
    world.app.hangs.store(false, Ordering::SeqCst);
    assert!(phone.current_session().is_none());

    // When it was all but open.
    let dir = guard(&phone.pending).clone().unwrap();
    let opens = || {
        phone.open_with_password(dir, PASSWORD)?;
        assert!(phone.current_session().is_some());
        phone.app_left();
        Ok(())
    };
    assert_eq!(code(phone.unless_app_left(opens)), "cancelled");
    assert!(phone.current_session().is_none());

    phone.unlock(password()).unwrap();
    assert_eq!(names(&world), ["a.txt"]);
}

#[test]
fn it_makes_no_previews_of_large_pictures_and_says_when_it_is_offline() {
    let mut picture = Vec::new();
    image::RgbImage::from_fn(40, 40, |x, y| image::Rgb([x as u8, y as u8, 0]))
        .write_to(
            &mut std::io::Cursor::new(&mut picture),
            image::ImageFormat::Png,
        )
        .unwrap();
    let mut large = picture.clone();
    large.resize(MAX_PREVIEW_SOURCE as usize + 1, 0);
    let world = World::with(&[("small.png", &picture), ("large.png", &large)]);
    world.on_the_computer(|session| {
        add(session, "clip.mp4", &noise(5000));
        add(session, "has-one.png", &large);
        let id = id_of(session, "has-one.png");
        session.container_set_thumbnail(&id, &picture).unwrap();
    });
    world.phone.pick_remote_vault().unwrap();
    world.phone.unlock(password()).unwrap();
    let session = world.session();
    let get = |kind: &str, name: &str| {
        let id = store::to_hex(&id_of(&session, name));
        media::serve(Some(&session), &format!("/{kind}/{id}")).status
    };
    assert_eq!(get("thumb", "small.png"), 200);
    assert_eq!(get("thumb", "has-one.png"), 200);
    assert_eq!(get("thumb", "large.png"), 404);
    assert_eq!(get("thumb", "clip.mp4"), 404);
    assert!(world.phone.remote_details().unwrap().unwrap().cached_bytes < 200_000);
    assert_eq!(get("full", "large.png"), 200);
    assert!(!session.has_pending_image_thumbs());

    world.phone.clear_remote_cache().unwrap();
    session.forget_all_media();
    world.go_offline(true);
    assert_eq!(get("full", "large.png"), 504);
    assert_eq!(get("thumb", "has-one.png"), 504);
    let clip = id_of(&session, "clip.mp4");
    let error = session.container_read_range(&clip, 0, 100).unwrap_err();
    assert_eq!(crate::video::read_problem(&error), "unreachable");
}
