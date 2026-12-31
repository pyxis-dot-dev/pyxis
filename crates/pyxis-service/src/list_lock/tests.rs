use super::*;
use crate::providers::{HostProviders, KeystoreProvider, StaticPathsProvider};
use pyxis_core::container::Container;
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::TempDir;

const VAULT_PASSWORD: &str = "vault-test-pass";

pub(super) fn list_password() -> Zeroizing<String> {
    Zeroizing::new("list-test-pass".into())
}

pub(super) struct World {
    tmp: TempDir,
    keystore: Option<Arc<dyn KeystoreProvider>>,
    pub(super) app: Arc<AppService>,
}

impl World {
    /// With the vaults "One" and "Two" on the list.
    fn new() -> World {
        World::with_keystore(None)
    }

    pub(super) fn with_keystore(keystore: Option<Arc<dyn KeystoreProvider>>) -> World {
        let tmp = tempfile::tempdir().unwrap();
        let app = start(tmp.path(), keystore.clone());
        let world = World { tmp, keystore, app };
        for name in ["One", "Two"] {
            let dir = world.vault(name);
            fs::create_dir(&dir).unwrap();
            let password = VAULT_PASSWORD.as_bytes();
            let new = Container::create_for_tests(&dir, password, Algorithm::DEFAULT, 1024, 16);
            drop(new.unwrap());
            world.app.add_vault_path(world.id(name)).unwrap();
        }
        world
    }

    fn locked() -> World {
        let world = World::new();
        world.app.enable_list_lock(list_password()).unwrap();
        world.app.lock_list();
        world
    }

    pub(super) fn restart(&mut self) {
        self.app.lock();
        self.app = start(self.tmp.path(), self.keystore.clone());
    }

    fn vault(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    pub(super) fn id(&self, name: &str) -> String {
        self.vault(name).to_str().unwrap().to_owned()
    }

    pub(super) fn names(&self) -> Vec<String> {
        let vaults = self.app.list_vaults().unwrap().vaults;
        vaults.into_iter().map(|v| v.name).collect()
    }

    fn open_vault(&self, name: &str) {
        self.app.set_pending_folder(self.vault(name)).unwrap();
        self.app
            .unlock(Zeroizing::new(VAULT_PASSWORD.into()))
            .unwrap();
    }

    pub(super) fn file(&self, name: &str) -> PathBuf {
        self.tmp.path().join("app").join(name)
    }

    fn settings_text(&self) -> String {
        fs::read_to_string(self.file(config::CONFIG_FILE)).unwrap()
    }
}

fn start(tmp: &Path, keystore: Option<Arc<dyn KeystoreProvider>>) -> Arc<AppService> {
    let dir = Some(tmp.join("app"));
    let app = AppService::new(HostProviders {
        paths: Arc::new(StaticPathsProvider {
            config_dir: dir.clone(),
            data_dir: dir,
        }),
        keystore,
        ..HostProviders::default()
    });
    app.load_settings();
    app
}

#[test]
fn a_locked_list_says_nothing_until_its_password_is_typed() {
    let mut world = World::new();
    assert!(world.settings_text().contains("One"));
    world
        .app
        .set_vault_label(&world.id("One"), "Family")
        .unwrap();
    world.app.enable_list_lock(list_password()).unwrap();
    assert_eq!(world.app.list_state(), ListState::Unlocked);
    assert_eq!(world.names(), ["Two", "Family"]);

    world.restart();
    for _ in 0..2 {
        assert_eq!(world.app.list_state(), ListState::Locked);
        assert!(world.names().is_empty());
        assert!(world.app.get_settings().last_vault.is_none());
        assert_eq!(world.settings_text().matches("One").count(), 0);
        assert_eq!(world.settings_text().matches("Family").count(), 0);
        let wrong = Zeroizing::new("Another password".to_owned());
        assert_eq!(
            world.app.unlock_list(wrong).unwrap_err().code,
            "wrong-password"
        );
        world.app.unlock_list(list_password()).unwrap();
        assert_eq!(world.names(), ["Two", "Family"]);
        world.app.lock_list();
    }
}

#[test]
fn the_file_does_not_say_how_many_vaults_there_are() {
    let world = World::locked();
    let size = || fs::metadata(world.file(LIST_FILE)).unwrap().len();
    let before = size();
    assert!(before > BUCKET as u64);
    world.app.unlock_list(list_password()).unwrap();
    world.app.forget_vault(&world.id("One")).unwrap();
    world
        .app
        .set_vault_label(&world.id("Two"), &"x".repeat(60))
        .unwrap();
    assert_eq!(size(), before);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(world.file(LIST_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn nothing_is_done_to_a_locked_list() {
    let mut world = World::locked();
    let one = world.id("One");
    let app = &world.app;
    let refused = [
        app.open_known_vault(one.clone()).err(),
        app.add_vault_path(one.clone()).err(),
        app.forget_vault(&one).err(),
        app.forget_all_vaults().err(),
        app.locate_vault(&one).err(),
        app.pin_vault(&one, true).err(),
        app.set_vault_label(&one, "x").err(),
        app.move_vault(one.clone()).err(),
        app.delete_vault(&one, "One").err(),
        app.disable_list_lock().err(),
        app.change_list_password(list_password(), list_password())
            .err(),
        app.enable_list_lock(list_password()).err(),
    ];
    assert!(refused.iter().all(Option::is_some), "{refused:?}");

    // A vault can be opened, but that is not remembered anywhere.
    world.open_vault("One");
    app.lock();
    assert!(!world.settings_text().contains("One"));
    world.restart();
    world.app.unlock_list(list_password()).unwrap();
    assert_eq!(world.names(), ["Two", "One"]);
    assert!(
        world
            .app
            .list_vaults()
            .unwrap()
            .vaults
            .iter()
            .all(|v| !v.last)
    );
}

#[test]
fn what_is_opened_while_it_is_open_is_remembered() {
    let mut world = World::locked();
    world.app.unlock_list(list_password()).unwrap();
    world.open_vault("One");
    world.restart();
    world.app.unlock_list(list_password()).unwrap();
    assert_eq!(world.names(), ["One", "Two"]);
}

#[test]
fn it_is_locked_with_the_vault_if_the_user_wants_that() {
    let mut world = World::locked();
    for with_vault in [false, true] {
        world.app.set_lock_list_with_vault(with_vault).unwrap();
        world.restart();
        world.app.unlock_list(list_password()).unwrap();
        // Nothing is open, so nothing is locked.
        world.app.lock();
        assert_eq!(world.app.list_state(), ListState::Unlocked);
        world.open_vault("One");
        assert_eq!(world.app.list_state(), ListState::Unlocked);
        world.app.lock();
        let is_locked = world.app.list_state() == ListState::Locked;
        assert_eq!(is_locked, with_vault);
    }
}

#[test]
fn a_new_password_replaces_the_old_one() {
    let mut world = World::locked();
    world.app.unlock_list(list_password()).unwrap();
    let new = || Zeroizing::new("Something else".to_owned());
    let change = |old, new| world.app.change_list_password(old, new);
    assert_eq!(change(new(), new()).unwrap_err().code, "wrong-password");
    let short = Zeroizing::new("short".to_owned());
    assert_eq!(
        change(list_password(), short).unwrap_err().code,
        "invalid-input"
    );
    change(list_password(), new()).unwrap();
    world.restart();
    assert!(world.app.unlock_list(list_password()).is_err());
    world.app.unlock_list(new()).unwrap();
    assert_eq!(world.names(), ["Two", "One"]);
}

#[test]
fn without_its_password_it_is_in_the_settings_again() {
    let mut world = World::locked();
    world.app.unlock_list(list_password()).unwrap();
    world.app.disable_list_lock().unwrap();
    assert!(!world.file(LIST_FILE).exists());
    world.restart();
    assert_eq!(world.app.list_state(), ListState::Off);
    assert_eq!(world.names(), ["Two", "One"]);
}

#[test]
fn a_forgotten_password_costs_the_list_but_no_vault() {
    let mut world = World::locked();
    world.app.reset_list().unwrap();
    world.restart();
    assert_eq!(world.app.list_state(), ListState::Off);
    assert!(world.names().is_empty());
    world.app.add_vault_path(world.id("One")).unwrap();
    assert_eq!(world.names(), ["One"]);
}

#[test]
fn a_file_that_can_not_be_read_is_a_locked_list() {
    let mut world = World::locked();
    fs::write(world.file(LIST_FILE), b"damaged").unwrap();
    world.restart();
    assert_eq!(world.app.list_state(), ListState::Locked);
    assert!(world.app.unlock_list(list_password()).is_err());
    // Even if it isn't a file.
    fs::remove_file(world.file(LIST_FILE)).unwrap();
    fs::create_dir(world.file(LIST_FILE)).unwrap();
    world.restart();
    assert_eq!(world.app.list_state(), ListState::Locked);
}

#[test]
fn a_list_that_was_left_in_the_settings_is_taken_out() {
    let mut world = World::new();
    let left = world.settings_text();
    world.app.enable_list_lock(list_password()).unwrap();
    // Pyxis was stopped before it wrote the second file.
    fs::write(world.file(config::CONFIG_FILE), left).unwrap();
    world.restart();
    assert_eq!(world.app.list_state(), ListState::Locked);
    assert!(!world.settings_text().contains("One"));
    world.app.unlock_list(list_password()).unwrap();
    assert_eq!(world.names(), ["Two", "One"]);
}

#[test]
fn remembering_nothing_needs_the_list_to_be_open() {
    let mut world = World::locked();
    let forget = |app: &AppService| {
        let s = app.get_settings();
        app.save_settings(crate::panel::SettingsInput {
            auto_lock_minutes: s.auto_lock_minutes,
            lock_when_hidden: s.lock_when_hidden,
            playback_keeps_unlocked: s.playback_keeps_unlocked,
            remember_last_vault: false,
            wipe_after_import: None,
            container_grow: None,
            delete_after_import: None,
            delete_for_good: None,
            theme_mode: None,
            dark_surface: None,
            light_surface: None,
            accent_preset: None,
            custom_accent_hex: None,
            ui_density: None,
            text_scale: None,
            reduced_motion: None,
        })
    };
    assert!(forget(&world.app).is_err());
    assert!(world.app.get_settings().remember_last_vault);
    world.app.unlock_list(list_password()).unwrap();
    forget(&world.app).unwrap();
    assert!(!world.file(LIST_FILE).exists());
    world.restart();
    assert_eq!(world.app.list_state(), ListState::Off);
    assert!(world.names().is_empty());
    assert!(world.app.enable_list_lock(list_password()).is_err());
}
