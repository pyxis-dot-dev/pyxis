use super::*;
use crate::list_lock::tests::{World, list_password};
use crate::quick::keystore::fake::{Act, FakeKeystore};
use crate::quick::keystore::{Device, Keystore, KsError, Prompted, Sealed};
use pyxis_core::quick::KeyLevel;
use std::sync::{Arc, Mutex};

/// The fake one, to share between threads as the app does.
struct Shared(Mutex<FakeKeystore>);

impl Keystore for Shared {
    fn device(&self) -> Device {
        guard(&self.0).device()
    }
    fn create_key(&self, alias: &str) -> Result<KeyLevel, KsError> {
        guard(&self.0).create_key(alias)
    }
    fn seal(&self, alias: &str, aad: &[u8], secret: &[u8; 32]) -> Prompted<Sealed> {
        guard(&self.0).seal(alias, aad, secret)
    }
    fn open(
        &self,
        alias: &str,
        aad: &[u8],
        sealed: &Sealed,
        max_failures: u32,
    ) -> Prompted<Zeroizing<[u8; 32]>> {
        guard(&self.0).open(alias, aad, sealed, max_failures)
    }
    fn delete(&self, alias: &str) {
        guard(&self.0).delete(alias);
    }
    fn purge(&self, keep: &[String]) {
        guard(&self.0).purge(keep);
    }
    fn mac(&self, data: &[u8]) -> Result<[u8; 32], KsError> {
        guard(&self.0).mac(data)
    }
}

/// A locked list that a fingerprint opens.
fn world() -> (World, Arc<Shared>) {
    let ks = Arc::new(Shared(Mutex::new(FakeKeystore::new())));
    let world = World::with_keystore(Some(ks.clone()));
    let app = &world.app;
    app.enable_list_lock(list_password()).unwrap();
    app.list_quick_enable(list_password()).unwrap();
    app.lock_list();
    (world, ks)
}

fn is_on(world: &World) -> bool {
    world.app.list_quick_status().unwrap().enabled
}

#[test]
fn a_fingerprint_opens_the_list_and_nothing_else_does() {
    let (mut world, ks) = world();
    for act in [
        Act::Fail(1, KsError::Failed),
        Act::Fail(0, KsError::Cancelled),
    ] {
        guard(&ks.0).script(&[act]);
        assert!(world.app.list_quick_unlock().is_err());
        assert_eq!(world.app.list_state(), ListState::Locked);
        assert!(world.names().is_empty());
    }
    world.app.list_quick_unlock().unwrap();
    assert_eq!(world.names(), ["Two", "One"]);

    // What is changed then is written with the same key.
    world.app.forget_vault(&world.id("One")).unwrap();
    world.restart();
    assert!(world.names().is_empty());
    world.app.list_quick_unlock().unwrap();
    assert_eq!(world.names(), ["Two"]);
    world.app.lock_list();
    world.app.unlock_list(list_password()).unwrap();
    assert_eq!(world.names(), ["Two"]);
}

#[test]
fn it_needs_the_password_to_be_switched_on() {
    let (world, _ks) = world();
    let app = &world.app;
    assert!(app.list_quick_enable(list_password()).is_err(), "locked");
    app.unlock_list(list_password()).unwrap();
    app.list_quick_disable().unwrap();
    let wrong = Zeroizing::new("Another password".to_owned());
    assert_eq!(
        app.list_quick_enable(wrong).unwrap_err().code,
        "wrong-password"
    );
    assert!(!is_on(&world));
}

#[test]
fn it_goes_with_the_password() {
    type Change = fn(&AppService) -> Result<(), AppError>;
    let changes: [Change; 3] = [
        |app| app.change_list_password(list_password(), Zeroizing::new("Something else".into())),
        |app| app.disable_list_lock(),
        |app| app.reset_list(),
    ];
    for change in changes {
        let (world, _ks) = world();
        world.app.unlock_list(list_password()).unwrap();
        assert!(is_on(&world));
        change(&world.app).unwrap();
        assert!(!is_on(&world));
        world.app.lock_list();
        if world.app.list_state() == ListState::Locked {
            assert!(world.app.list_quick_unlock().is_err());
        }
    }
}

#[test]
fn other_phone_fingerprints_switch_it_off() {
    let (world, ks) = world();
    guard(&ks.0).invalidate_all();
    let error = world.app.list_quick_unlock().unwrap_err();
    assert_eq!(error.code, "quick-unlock-invalidated");
    assert_eq!(world.app.list_state(), ListState::Locked);
    assert!(!is_on(&world));
    world.app.unlock_list(list_password()).unwrap();
}

#[test]
fn quick_unlock_of_a_vault_leaves_its_key_alone() {
    let (world, ks) = world();
    for locked in [true, false] {
        if !locked {
            world.app.unlock_list(list_password()).unwrap();
        }
        let keep = world.app.quick_aliases_in_use();
        assert_eq!(keep.len(), 1);
        guard(&ks.0).purge(&keep);
        assert!(guard(&ks.0).has_key(&keep[0]));
    }
}

#[test]
fn a_list_that_opens_after_the_app_was_left_is_locked_again() {
    let (world, _ks) = world();
    let locked = world.app.list_locked_since().unwrap();
    world.app.app_is_here();
    let dir = world.file(LIST_FILE).parent().unwrap().to_owned();
    let (file, list) = open_file(&dir, &list_password()).unwrap();
    world.app.app_left();
    let error = world.app.open_list(locked, file, list).unwrap_err();
    assert_eq!(error.code, "cancelled");
    assert_eq!(world.app.list_state(), ListState::Locked);
    assert!(world.names().is_empty());
}
