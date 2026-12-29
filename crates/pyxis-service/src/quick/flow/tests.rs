//! The quick-unlock flows end to end, on a real (temporary) vault, with
//! the fake Keystore standing in for Android.

use super::*;
use crate::quick::keystore::fake::{Act, FakeKeystore};
use crate::quick::policy::{Boot, Stamp};
use pyxis_core::vault::{self, Algorithm};

const H: u64 = 3_600_000;
const PASSWORD: &[u8] = b"correct horse battery";

struct Vault {
    _tmp: tempfile::TempDir,
    dir: std::path::PathBuf,
    place: Place,
    key: VaultKey,
}

fn vault() -> Vault {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("v");
    fs::create_dir(&dir).unwrap();
    let (_header, key, _lock, _container) = pyxis_core::container::Container::create_for_tests(
        &dir,
        PASSWORD,
        Algorithm::DEFAULT,
        1024,
        8,
    )
    .unwrap();
    let place = Place::new(&tmp.path().join("app-quick"), &dir).unwrap();
    Vault {
        _tmp: tmp,
        dir,
        place,
        key,
    }
}

fn at(mono_ms: u64) -> Now {
    Now {
        at: Stamp {
            mono_ms,
            wall_s: 1_700_000_000 + mono_ms / 1000,
        },
        boot: Boot {
            boot_id: Some("boot-1".into()),
            boot_count: Some(7),
        },
    }
}

fn on(v: &Vault, ks: &FakeKeystore, policy: Policy, t: u64) {
    enable(&v.place, &v.key, ks, policy, false, &at(t), &[]).unwrap();
}

fn code(e: &AppError) -> &'static str {
    e.code
}

fn alias(v: &Vault) -> String {
    alias_in(&v.place.files).unwrap()
}

#[test]
fn enable_then_unlock_gives_the_same_master_key_and_counts() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 1000);
    assert!(
        v.place.files.join(QUICK_FILE).is_file() && v.place.files.join(QUICK_STATE_FILE).is_file()
    );
    assert!(ks.has_key(&alias(&v)));
    let key = unlock(&v.place, &ks, &at(2000), false).unwrap();
    assert!(quick::same_key(&key, &v.key));
    // The count went up and is authenticated in the state file.
    let st = state::decode(
        &fs::read(v.place.files.join(QUICK_STATE_FILE)).unwrap(),
        &ks,
    )
    .unwrap();
    assert_eq!(st.marks.quick_count, 1);
    assert_eq!(st.marks.last_used, at(2000).at);
    // Rust told Kotlin how many tries are left (3 by default).
    assert_eq!(*ks.max_failures_seen.borrow(), vec![3]);
}

#[test]
fn nothing_unlocks_without_the_keystore_releasing_the_key() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 0);
    // The prompt is "approved" but the Keystore key is gone (as after a new
    // fingerprint): a yes/no can't unlock anything.
    ks.invalidate_all();
    let e = unlock(&v.place, &ks, &at(1000), false).unwrap_err();
    assert_eq!(code(&e), "quick-unlock-invalidated");
    // Switched off completely.
    assert!(
        !v.place.files.join(QUICK_FILE).exists() && !v.place.files.join(QUICK_STATE_FILE).exists()
    );
    assert_eq!(status(&v.place, &ks, &at(2000), false), Status::off(None));
}

#[test]
fn the_policy_is_checked_before_any_prompt() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::STRICT, 0);
    // Strict: Pyxis was restarted (no password typed in this process).
    let e = unlock(&v.place, &ks, &at(1000), false).unwrap_err();
    assert_eq!(code(&e), "quick-unlock-expired");
    assert!(e.message.contains("Pyxis was closed"));
    assert_eq!(*ks.prompts_shown.borrow(), 1); // only the enable prompt
    // In the same process it works.
    unlock(&v.place, &ks, &at(1000), true).unwrap();
    assert_eq!(*ks.prompts_shown.borrow(), 2);
    // More than 1 hour since the password: refused, with the reason.
    let e = unlock(&v.place, &ks, &at(H + 1), true).unwrap_err();
    assert_eq!(
        e.message,
        "Password needed: it's been more than 1 hour since you last typed it."
    );
    assert_eq!(e.detail, "since-password");
    assert_eq!(*ks.prompts_shown.borrow(), 2);
}

#[test]
fn idle_and_lock_events() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 0);
    unlock(&v.place, &ks, &at(1000), false).unwrap();
    // Locked 3 hours later: idle counts from the lock.
    used(&v.place, &ks, &at(3 * H)).unwrap();
    unlock(&v.place, &ks, &at(4 * H - 1), false).unwrap();
    used(&v.place, &ks, &at(4 * H - 1)).unwrap();
    let e = unlock(&v.place, &ks, &at(5 * H), false).unwrap_err();
    assert_eq!(e.detail, "idle");
    let s = status(&v.place, &ks, &at(5 * H), false);
    assert!(s.enabled && !s.allowed);
    assert_eq!(s.reason, Some("idle"));
    assert_eq!(
        s.message,
        "Password needed: the vault wasn't used for more than 1 hour."
    );
    // Typing the password resets everything.
    password_typed(&v.place, &ks, &at(5 * H)).unwrap();
    assert!(status(&v.place, &ks, &at(5 * H + 1), false).allowed);
}

#[test]
fn failed_tries_add_up_and_then_the_password_is_needed() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 0);
    // Two wrong fingers, then "Use password".
    ks.script(&[Act::Fail(2, KsError::Cancelled)]);
    let e = unlock(&v.place, &ks, &at(1000), false).unwrap_err();
    assert_eq!(code(&e), "cancelled");
    // One try left: Kotlin is told so.
    ks.script(&[Act::Match(5)]);
    let e = unlock(&v.place, &ks, &at(2000), false).unwrap_err();
    assert_eq!(code(&e), "quick-unlock-failed");
    assert!(e.message.contains("3 times in a row"), "{}", e.message);
    assert_eq!(*ks.max_failures_seen.borrow(), vec![3, 1]);
    // Now no prompt at all until the password is typed.
    let e = unlock(&v.place, &ks, &at(3000), false).unwrap_err();
    assert_eq!(e.detail, "failures");
    assert_eq!(*ks.prompts_shown.borrow(), 3);
    password_typed(&v.place, &ks, &at(4000)).unwrap();
    unlock(&v.place, &ks, &at(5000), false).unwrap();
}

#[test]
fn a_success_resets_the_failure_count() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 0);
    ks.script(&[Act::Match(2), Act::Match(2)]);
    unlock(&v.place, &ks, &at(1000), false).unwrap();
    unlock(&v.place, &ks, &at(2000), false).unwrap();
}

#[test]
fn android_lockout_needs_the_password() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::RELAXED, 0);
    ks.script(&[Act::Fail(0, KsError::Lockout)]);
    let e = unlock(&v.place, &ks, &at(1000), false).unwrap_err();
    assert_eq!(code(&e), "quick-unlock-lockout");
    assert_eq!(
        status(&v.place, &ks, &at(2000), false).reason,
        Some("lockout")
    );
    password_typed(&v.place, &ks, &at(3000)).unwrap();
    assert!(status(&v.place, &ks, &at(4000), false).allowed);
}

#[test]
fn the_count_limit() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::STRICT, 0);
    for i in 0..5 {
        unlock(&v.place, &ks, &at(1000 + i), true).unwrap();
    }
    let e = unlock(&v.place, &ks, &at(2000), true).unwrap_err();
    assert_eq!(e.detail, "count");
    assert!(e.message.contains("5 times"));
}

#[test]
fn a_reboot_needs_the_password() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::RELAXED, 50_000);
    let mut after_boot = at(10_000);
    after_boot.boot.boot_id = Some("boot-2".into());
    after_boot.boot.boot_count = Some(8);
    assert_eq!(
        unlock(&v.place, &ks, &after_boot, true).unwrap_err().detail,
        "restarted"
    );
    // Even with the same ids, a boot clock behind the saved one = restart.
    assert_eq!(
        unlock(&v.place, &ks, &at(10_000), true).unwrap_err().detail,
        "restarted"
    );
}

#[test]
fn lock_and_require_password() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::RELAXED, 0);
    require_password(&v.place, &ks).unwrap();
    assert_eq!(
        unlock(&v.place, &ks, &at(1000), false).unwrap_err().detail,
        "manual"
    );
    assert_eq!(*ks.prompts_shown.borrow(), 1); // only the enable prompt
}

#[test]
fn a_tampered_state_file_switches_quick_unlock_off() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 0);
    let path = v.place.files.join(QUICK_STATE_FILE);
    let mut bytes = fs::read(&path).unwrap();
    let n = bytes.len();
    bytes[n / 2] ^= 1;
    fs::write(&path, bytes).unwrap();
    let a = alias(&v);
    let e = unlock(&v.place, &ks, &at(1000), false).unwrap_err();
    assert_eq!(code(&e), "quick-unlock-failed");
    assert!(e.message.contains("couldn't be verified"));
    assert!(!ks.has_key(&a));
    assert!(!v.place.files.join(QUICK_FILE).exists());
    assert_eq!(*ks.prompts_shown.borrow(), 1); // only the enable prompt
}

#[test]
fn a_missing_or_foreign_state_file_fails_closed() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 0);
    fs::remove_file(v.place.files.join(QUICK_STATE_FILE)).unwrap();
    assert_eq!(
        status(&v.place, &ks, &at(1), false).turned_off,
        Some(TurnedOff::Damaged.message())
    );
    // A state file from ANOTHER vault's enrollment (valid MAC, same phone).
    let w = vault();
    on(&v, &ks, Policy::BALANCED, 0);
    on(&w, &ks, Policy::RELAXED, 0);
    fs::copy(
        w.place.files.join(QUICK_STATE_FILE),
        v.place.files.join(QUICK_STATE_FILE),
    )
    .unwrap();
    assert_eq!(
        code(&unlock(&v.place, &ks, &at(1), false).unwrap_err()),
        "quick-unlock-failed"
    );
}

#[test]
fn a_blob_copied_to_another_vault_is_refused() {
    let v = vault();
    let w = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 0);
    fs::create_dir_all(&w.place.files).unwrap();
    for f in [QUICK_FILE, QUICK_STATE_FILE] {
        fs::copy(v.place.files.join(f), w.place.files.join(f)).unwrap();
    }
    let e = unlock(&w.place, &ks, &at(1), false).unwrap_err();
    assert_eq!(code(&e), "quick-unlock-invalidated");
    assert_eq!(*ks.prompts_shown.borrow(), 1); // only the enable prompt
}

#[test]
fn a_password_change_by_any_program_invalidates_it() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 0);
    // E.g. the CLI changed the password: it doesn't know
    // quick.gvq, but vault.pxh changed.
    let header = store::load_header(&v.dir).unwrap();
    let new = vault::change_password(&header, PASSWORD, b"another long password").unwrap();
    store::write_header_atomic(&v.dir, &new).unwrap();
    let s = status(&v.place, &ks, &at(1), false);
    assert!(!s.enabled);
    assert_eq!(s.turned_off, Some(TurnedOff::PasswordChanged.message()));
    assert!(!v.place.files.join(QUICK_FILE).exists());
}

#[test]
fn a_rekey_invalidates_it_too() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 0);
    pyxis_core::rekey::rekey(&v.dir, PASSWORD, &mut |_, _| {}).unwrap();
    let e = unlock(&v.place, &ks, &at(1), false).unwrap_err();
    assert_eq!(code(&e), "quick-unlock-invalidated");
}

#[test]
fn disable_removes_files_and_the_keystore_key() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 0);
    let a = alias(&v);
    disable(&v.place, &ks);
    assert!(!ks.has_key(&a));
    assert!(ks.deleted.borrow().contains(&a));
    assert!(
        !v.place.files.join(QUICK_FILE).exists() && !v.place.files.join(QUICK_STATE_FILE).exists()
    );
    assert_eq!(
        code(&unlock(&v.place, &ks, &at(1), false).unwrap_err()),
        "quick-unlock-unavailable"
    );
}

#[test]
fn enabling_again_replaces_the_old_key_and_purges_strays() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 0);
    let first = alias(&v);
    ks.create_key("pyxis-quick-00000000000000000000000000000000")
        .unwrap();
    on(&v, &ks, Policy::STRICT, 0);
    let second = alias(&v);
    assert_ne!(first, second);
    assert!(!ks.has_key(&first));
    assert!(!ks.has_key("pyxis-quick-00000000000000000000000000000000"));
    assert!(ks.has_key(&second));
}

#[test]
fn enable_fails_cleanly() {
    let v = vault();
    // No fingerprint enrolled.
    let ks = FakeKeystore::new();
    *ks.device_status.borrow_mut() = "none-enrolled".into();
    let e = enable(&v.place, &v.key, &ks, Policy::BALANCED, false, &at(0), &[]).unwrap_err();
    assert_eq!(code(&e), "quick-unlock-unavailable");
    assert!(e.message.contains("No fingerprint"));
    // Software-only Keystore: refused.
    let mut ks = FakeKeystore::new();
    ks.software_only = true;
    let e = enable(&v.place, &v.key, &ks, Policy::BALANCED, false, &at(0), &[]).unwrap_err();
    assert!(e.message.contains("secure hardware"));
    // The user cancels the confirming fingerprint: nothing left behind.
    let ks = FakeKeystore::new();
    ks.script(&[Act::Fail(0, KsError::Cancelled)]);
    let e = enable(&v.place, &v.key, &ks, Policy::BALANCED, false, &at(0), &[]).unwrap_err();
    assert_eq!(code(&e), "cancelled");
    assert!(
        !v.place.files.join(QUICK_FILE).exists() && !v.place.files.join(QUICK_STATE_FILE).exists()
    );
    assert_eq!(ks.deleted.borrow().len(), 1);
    // Invalid rules are refused.
    let bad = Policy {
        password_every_mins: 0,
        ..Policy::BALANCED
    };
    let e = enable(&v.place, &v.key, &ks, bad, false, &at(0), &[]).unwrap_err();
    assert_eq!(code(&e), "invalid-input");
}

#[test]
fn rules_can_be_tightened_freely_but_loosened_only_with_the_password() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 0);
    let c = change_policy(&v.place, &ks, Policy::STRICT, true, false, &at(1)).unwrap();
    assert!(!c.needs_password);
    let s = status(&v.place, &ks, &at(2), true);
    assert_eq!(s.preset, Some("strict"));
    assert!(s.auto_prompt);
    let c = change_policy(&v.place, &ks, Policy::RELAXED, false, false, &at(3)).unwrap();
    assert!(c.needs_password);
    assert_eq!(status(&v.place, &ks, &at(4), true).preset, Some("strict"));
    change_policy(&v.place, &ks, Policy::RELAXED, false, true, &at(5)).unwrap();
    assert_eq!(status(&v.place, &ks, &at(6), true).preset, Some("relaxed"));
}

#[test]
fn the_status_line_says_when_the_password_is_next_needed() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 0);
    let s = status(&v.place, &ks, &at(H / 2), false);
    assert!(s.allowed);
    assert_eq!(s.key_level, Some("TEE"));
    assert!(s.message.contains("in 23 h 30 min"), "{}", s.message);
    assert!(
        s.message.contains("after 30 min without use"),
        "{}",
        s.message
    );
    assert!(s.message.contains("10 more quick unlocks"), "{}", s.message);
    // The phone lost its fingerprint: not offered, with the reason.
    *ks.device_status.borrow_mut() = "none-enrolled".into();
    let s = status(&v.place, &ks, &at(H / 2), false);
    assert!(!s.allowed && s.enabled);
    assert!(s.message.starts_with("Password needed: No fingerprint"));
}

#[test]
fn no_quick_files_means_off_and_nothing_is_written() {
    let v = vault();
    let ks = FakeKeystore::new();
    assert_eq!(status(&v.place, &ks, &at(0), false), Status::off(None));
    password_typed(&v.place, &ks, &at(0)).unwrap();
    used(&v.place, &ks, &at(0)).unwrap();
    require_password(&v.place, &ks).unwrap();
    assert!(!v.place.files.join(QUICK_STATE_FILE).exists());
    assert!(!v.place.files.join(QUICK_FILE).exists());
}

#[test]
fn the_files_live_in_app_storage_not_in_the_vault_folder() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 0);
    assert!(v.place.files.join(QUICK_FILE).is_file());
    assert!(v.place.files.join(QUICK_STATE_FILE).is_file());
    assert!(!v.dir.join(QUICK_FILE).exists() && !v.dir.join(QUICK_STATE_FILE).exists());
    assert!(!v.place.files.starts_with(&v.dir));
    disable(&v.place, &ks);
    assert!(!v.place.files.exists());
}

#[test]
fn old_files_in_the_vault_folder_are_removed_and_need_a_new_setup() {
    let v = vault();
    let ks = FakeKeystore::new();
    // Set up the old way: files beside vault.pxh.
    let old = Place {
        opens: Opens::Vault(v.dir.clone()),
        files: v.dir.clone(),
    };
    enable(&old, &v.key, &ks, Policy::BALANCED, false, &at(0), &[]).unwrap();
    let a = alias_in(&v.dir).unwrap();
    assert!(v.place.is_set_up());
    let s = status(&v.place, &ks, &at(1), false);
    assert!(!s.enabled);
    assert_eq!(s.turned_off, Some(TurnedOff::Updated.message()));
    assert!(!v.dir.join(QUICK_FILE).exists() && !v.dir.join(QUICK_STATE_FILE).exists());
    assert!(!ks.has_key(&a));
    assert!(!v.place.is_set_up());
    // Switching it on again works and writes app storage only.
    on(&v, &ks, Policy::BALANCED, 2);
    unlock(&v.place, &ks, &at(3), false).unwrap();
    assert!(!v.dir.join(QUICK_FILE).exists());
}

#[test]
fn a_moved_vault_keeps_its_quick_unlock() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 0);
    let moved = v.dir.with_file_name("moved");
    fs::rename(&v.dir, &moved).unwrap();
    let root = v.place.files.parent().unwrap();
    let p = Place::new(root, &moved).unwrap();
    assert_eq!(p.files, v.place.files);
    unlock(&p, &ks, &at(1000), false).unwrap();
}

#[test]
fn tampered_quick_blob_during_open_disables_quick_unlock() {
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 0);
    let a = alias(&v);
    let blob_path = v.place.files.join(QUICK_FILE);
    let mut bytes = fs::read(&blob_path).unwrap();
    // Flip a bit in the trailing AEAD ciphertext/tag (after Keystore unwrap).
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(&blob_path, &bytes).unwrap();
    let e = unlock(&v.place, &ks, &at(1000), false).unwrap_err();
    assert_eq!(code(&e), "quick-unlock-failed");
    assert!(!ks.has_key(&a));
    assert!(!blob_path.exists());
    assert!(!v.place.files.join(QUICK_STATE_FILE).exists());
}

#[cfg(unix)]
#[test]
fn unlock_fails_closed_when_state_cannot_be_saved() {
    use std::os::unix::fs::PermissionsExt;
    let v = vault();
    let ks = FakeKeystore::new();
    on(&v, &ks, Policy::BALANCED, 0);
    // Make app-quick vault dir read-only so reading quick.gvq/quick.gvs works
    // but persisting the incremented quick_count fails.
    fs::set_permissions(&v.place.files, fs::Permissions::from_mode(0o500)).unwrap();
    let res = unlock(&v.place, &ks, &at(1000), false);
    // Restore permissions before asserting so TempDir cleanup always succeeds.
    fs::set_permissions(&v.place.files, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        res.is_err(),
        "unlock must not succeed if counter cannot be persisted"
    );
}

#[test]
fn oversize_quick_files_are_rejected_and_removed() {
    let v = vault();
    let ks = FakeKeystore::new();

    // 1. Oversize quick.gvq in app-private storage (1 byte over QUICK_LEN).
    on(&v, &ks, Policy::BALANCED, 0);
    let blob_path = v.place.files.join(QUICK_FILE);
    fs::write(&blob_path, vec![0x41u8; quick::QUICK_LEN + 1]).unwrap();
    assert!(alias_in(&v.place.files).is_none());
    let s = status(&v.place, &ks, &at(1000), false);
    assert!(!s.enabled);
    assert_eq!(s.turned_off, Some(TurnedOff::Damaged.message()));
    assert!(!blob_path.exists());
    assert!(!v.place.files.join(QUICK_STATE_FILE).exists());

    // 2. Oversize quick.gvs in app-private storage (1 byte over MAX_STATE_LEN).
    on(&v, &ks, Policy::BALANCED, 2000);
    let state_path = v.place.files.join(QUICK_STATE_FILE);
    fs::write(&state_path, vec![0x42u8; state::MAX_STATE_LEN + 1]).unwrap();
    let s = status(&v.place, &ks, &at(3000), false);
    assert!(!s.enabled);
    assert_eq!(s.turned_off, Some(TurnedOff::Damaged.message()));
    assert!(!blob_path.exists());
    assert!(!state_path.exists());

    // 3. Oversize legacy quick.gvq planted in the shared vault folder.
    let legacy_blob = v.dir.join(QUICK_FILE);
    fs::write(&legacy_blob, vec![0x43u8; 64 * 1024]).unwrap();
    assert!(alias_in(&v.dir).is_none());
    let s = status(&v.place, &ks, &at(4000), false);
    assert!(!s.enabled);
    assert_eq!(s.turned_off, Some(TurnedOff::Updated.message()));
    assert!(!legacy_blob.exists());
}
