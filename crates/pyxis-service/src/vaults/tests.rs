use super::*;
use crate::providers::{FilePickerProvider, HostProviders, StaticPathsProvider};
use crate::{Device, Platform};
use pyxis_core::container::Container;
use pyxis_core::store::HEADER_FILE;
use pyxis_core::store::{CONTAINER_FILE, LOCK_FILE};
use pyxis_core::vault::Algorithm;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use zeroize::Zeroizing;

const PASSWORD: &str = "vaults-test-pass";

/// Chooses this next.
#[derive(Default)]
struct Picker(Mutex<Option<PathBuf>>);

impl FilePickerProvider for Picker {
    fn pick_file(&self, _: Option<&str>, _: &str, _: &[&str]) -> Result<Option<PathBuf>, AppError> {
        Ok(guard(&self.0).take())
    }

    fn pick_folder(&self, _: Option<&str>) -> Result<Option<PathBuf>, AppError> {
        Ok(guard(&self.0).take())
    }
}

struct World {
    tmp: TempDir,
    picker: Arc<Picker>,
    app: AppService,
}

impl World {
    fn new() -> World {
        let tmp = tempfile::tempdir().unwrap();
        let picker = Arc::new(Picker::default());
        let app = start(tmp.path(), &picker, Device::detect());
        World { tmp, picker, app }
    }

    /// As on a phone, where some vaults are in the app's own folder.
    fn phone() -> World {
        let mut world = World::new();
        let platform = Platform::Android;
        let device = Device {
            platform,
            ..Device::detect()
        };
        world.app = start(world.tmp.path(), &world.picker, device);
        world
    }

    fn restart(&mut self) {
        self.app.lock();
        let device = self.app.device;
        self.app = start(self.tmp.path(), &self.picker, device);
    }

    fn make(&self, name: &str) -> PathBuf {
        let dir = self.tmp.path().join(name);
        fs::create_dir_all(&dir).unwrap();
        let password = PASSWORD.as_bytes();
        drop(Container::create_for_tests(&dir, password, Algorithm::DEFAULT, 1024, 16).unwrap());
        dir
    }

    fn open(&self, dir: &Path) {
        self.app.set_pending_folder(dir.to_path_buf()).unwrap();
        self.app.unlock(Zeroizing::new(PASSWORD.into())).unwrap();
        self.app.lock();
    }

    fn add(&self, name: &str) -> String {
        let dir = self.make(name);
        self.app.add_vault_path(text(&dir)).unwrap()
    }

    fn vaults(&self) -> Vec<VaultItem> {
        self.app.list_vaults().unwrap().vaults
    }

    fn names(&self) -> Vec<String> {
        self.vaults().into_iter().map(|v| v.name).collect()
    }
}

fn start(tmp: &Path, picker: &Arc<Picker>, device: Device) -> AppService {
    let dir = Some(tmp.join("app"));
    let mut app = AppService::new_raw(HostProviders {
        picker: picker.clone(),
        paths: Arc::new(StaticPathsProvider {
            config_dir: dir.clone(),
            data_dir: dir,
        }),
        ..HostProviders::default()
    });
    app.device = device;
    app.load_settings();
    app
}

fn text(dir: &Path) -> String {
    dir.to_str().unwrap().to_owned()
}

#[test]
fn what_was_opened_or_added_is_listed_and_stays_so() {
    let mut world = World::new();
    let (one, two) = (world.make("One"), world.make("Two"));
    world.open(&one);
    world.open(&two);
    let three = world.add("Three");
    world.restart();
    // The last one that was opened, and then the newest ones.
    assert_eq!(world.names(), ["Two", "Three", "One"]);
    let vaults = world.vaults();
    assert!(vaults[0].last && !vaults[1].last);
    assert_eq!(vaults[1].id, three);
    assert_eq!(vaults[1].kind, VaultPlace::Folder);
    assert_eq!(vaults[1].place, text(world.tmp.path()));

    world.app.pin_vault(&text(&one), true).unwrap();
    world.app.set_vault_label(&three, "Family").unwrap();
    world.restart();
    assert_eq!(world.names(), ["One", "Two", "Family"]);
    assert_eq!(world.vaults()[2].folder_name, "Three");
    world.app.set_vault_label(&three, "").unwrap();
    world.app.pin_vault(&text(&one), false).unwrap();
    assert_eq!(world.names(), ["Two", "Three", "One"]);

    // It is only taken off the list.
    world.app.forget_vault(&three).unwrap();
    assert_eq!(world.names(), ["Two", "One"]);
    assert!(Path::new(&three).join(HEADER_FILE).is_file());
    assert!(world.app.forget_vault(&three).is_err());
    world.app.forget_all_vaults().unwrap();
    world.restart();
    assert!(world.vaults().is_empty());
}

#[test]
fn an_older_versions_last_vault_is_not_replaced_by_the_next_one() {
    let mut world = World::new();
    let (old, new) = (world.make("Old"), world.make("New"));
    let settings = serde_json::json!({ "version": 1, "lastVault": text(&old) });
    let app = world.tmp.path().join("app");
    fs::create_dir(&app).unwrap();
    fs::write(app.join(crate::config::CONFIG_FILE), settings.to_string()).unwrap();
    world.restart();
    world.open(&new);
    world.restart();
    assert_eq!(world.names(), ["New", "Old"]);
}

#[test]
fn a_missing_vault_is_listed_until_the_user_says_where_it_is() {
    let world = World::new();
    let id = world.add("Photos");
    world.app.set_vault_label(&id, "Mine").unwrap();
    let moved = world.tmp.path().join("elsewhere");
    fs::rename(&id, &moved).unwrap();
    assert!(world.vaults()[0].missing);
    let refused = world.app.open_known_vault(id.clone()).unwrap_err();
    assert_eq!(refused.code, "not-found");

    // Changed their mind.
    assert_eq!(world.app.locate_vault(&id).unwrap(), None);
    *guard(&world.picker.0) = Some(moved.join(HEADER_FILE));
    let new = world.app.locate_vault(&id).unwrap().unwrap();
    assert_eq!(new, text(&moved));
    let vaults = world.vaults();
    assert_eq!(vaults.len(), 1);
    assert!(!vaults[0].missing);
    assert_eq!(vaults[0].name, "Mine");
    world.app.open_known_vault(new).unwrap();
}

#[test]
fn only_a_vault_can_be_added() {
    let world = World::new();
    let add = |path: String| world.app.add_vault_path(path).unwrap_err().code;
    let folder = text(world.tmp.path());
    assert_eq!(add(folder), "not-a-vault");
    assert_eq!(add("relative".into()), "invalid-input");
    let dir = world.make("Photos");
    // The file itself was dropped, or chosen.
    let header = dir.join(HEADER_FILE);
    assert_eq!(world.app.add_vault_path(text(&header)).unwrap(), text(&dir));
    *guard(&world.picker.0) = Some(header);
    assert_eq!(world.app.add_existing_vault().unwrap(), Some(text(&dir)));
    assert_eq!(world.app.add_existing_vault().unwrap(), None);
    assert_eq!(world.vaults().len(), 1);

    guard(&world.app.settings).remember_last_vault = false;
    assert!(world.app.add_vault_path(text(&dir)).is_err());
}

#[test]
fn pyxis_os_remembers_no_vault() {
    let mut world = World::new();
    let dir = world.make("Photos");
    world.open(&dir);
    world.app.device.pyxis_os = true;
    world.restart();
    assert!(world.vaults().is_empty());
    world.open(&dir);
    assert!(world.vaults().is_empty());
    assert!(guard(&world.app.settings).list.is_empty());
    let refused = [
        world.app.add_vault_path(text(&dir)).err(),
        world.app.open_known_vault(text(&dir)).err(),
        world.app.delete_vault(&text(&dir), "Photos").err(),
        world
            .app
            .enable_list_lock(Zeroizing::new(PASSWORD.into()))
            .err(),
        world.app.reset_list().err(),
    ];
    assert!(refused.iter().all(Option::is_some), "{refused:?}");
}

#[test]
fn a_vault_is_deleted_only_if_its_name_was_typed() {
    let world = World::new();
    let id = world.add("Photos");
    world.app.set_vault_label(&id, "Mine").unwrap();
    let delete = |name: &str| world.app.delete_vault(&id, name);
    // Not what it is called in the list either.
    for wrong in ["", "photos", "Mine"] {
        assert_eq!(delete(wrong).unwrap_err().code, "invalid-input");
    }
    let dir = PathBuf::from(&id);
    // Another program has it open.
    let lock = store::VaultLock::try_exclusive(&dir).unwrap().unwrap();
    assert_eq!(delete("Photos").unwrap_err().code, "busy");
    drop(lock);
    // Something is open here.
    world.app.set_pending_folder(dir.clone()).unwrap();
    world.app.unlock(Zeroizing::new(PASSWORD.into())).unwrap();
    assert!(delete("Photos").is_err());
    world.app.lock();
    assert!(dir.join(CONTAINER_FILE).is_file());

    assert!(delete(" Photos ").unwrap());
    assert!(!dir.exists());
    assert!(world.vaults().is_empty());
    assert!(guard(&world.app.settings).list.is_empty());
    assert!(delete("Photos").is_err());
    // It has to be on the list.
    let other = text(&world.make("Other"));
    assert!(world.app.delete_vault(&other, "Other").is_err());
}

#[test]
fn a_tv_deletes_nothing() {
    let mut world = World::new();
    let id = world.add("Photos");
    world.app.device.tv = true;
    assert!(world.app.delete_vault(&id, "Photos").is_err());
    assert!(Path::new(&id).join(HEADER_FILE).is_file());
}

#[test]
fn vaults_in_the_apps_own_folder_go_by_their_name() {
    let mut world = World::phone();
    let inside = world.make("app/vaults/Photos");
    let outside = world.make("Shared");
    world.open(&outside);
    world.open(&inside);
    world.app.set_vault_label("Photos", "Mine").unwrap();
    world.restart();
    let vaults = world.vaults();
    assert_eq!(world.names(), ["Mine", "Shared"]);
    assert_eq!(
        (vaults[0].id.as_str(), vaults[0].kind),
        ("Photos", VaultPlace::App)
    );
    assert!(vaults[0].last && !vaults[0].missing);
    assert_eq!(vaults[1].kind, VaultPlace::Folder);

    world.app.open_known_vault("Photos".into()).unwrap();
    for bad in ["../vaults/Photos", "Nothing", ".."] {
        assert!(world.app.open_known_vault(bad.into()).is_err(), "{bad}");
    }
    // It would be there again at once.
    assert!(world.app.forget_vault("Photos").is_err());

    // What the user chose for it goes with it to another folder.
    let to = world.tmp.path().join("moved");
    fs::create_dir(&to).unwrap();
    *guard(&world.picker.0) = Some(to.clone());
    world.app.move_vault("Photos".into()).unwrap().unwrap();
    let vaults = world.vaults();
    assert_eq!(vaults[0].id, text(&to.join("Photos")));
    assert_eq!(vaults[0].name, "Mine");
    assert!(vaults[0].last);

    let again = world.make("app/vaults/Again");
    assert!(world.app.delete_vault("Again", "Again").unwrap());
    assert!(!again.exists() && !again.join(LOCK_FILE).exists());
}
