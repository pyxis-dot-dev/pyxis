//! Quick unlock with biometrics (Android only). See docs/BIOMETRIC.md.
//!
//! * `pyxis_core::quick`: the `quick.gvq` file (master key wrapped under a
//!   random quick-unlock key, which the Keystore wraps in turn).
//! * `policy`: WHEN quick unlock is allowed (pure functions, unit-tested).
//! * `state`: `quick.gvs`, the authenticated rules and counters.
//! * `keystore`: the Keystore as a trait (Kotlin on a phone, a fake in tests).
//! * `flow`: switching on/off, unlocking, recording events (uses the above;
//!   unit-tested with the fake Keystore).
//! * `clock`: reading the monotonic boot clock and wall clock on Linux/Android.

#![cfg_attr(not(target_os = "android"), allow(dead_code))]

#[cfg(any(target_os = "android", all(test, target_os = "linux")))]
pub mod clock;
pub mod flow;
pub mod keystore;
pub mod policy;
pub mod state;

use self::flow::{Place, PolicyChange, Status, TurnedOff};
use self::keystore::Keystore;
use self::policy::{Now, Policy};
use crate::errors::AppError;
use crate::platform::{self, Platform};
use crate::{AppService, DrainOps, guard};
use pyxis_core::problem::Problem;
use pyxis_core::store;
use pyxis_core::vault::{self, VaultError, VaultKey};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::Zeroizing;

/// Lowercase hex.
pub fn to_hex(bytes: &[u8]) -> String {
    pyxis_core::store::to_hex(bytes)
}

/// Strict lowercase-hex parser (even length, 0-9 a-f only).
pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || text.len() > 4096 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    text.as_bytes()
        .chunks(2)
        .map(|p| Some(digit(p[0])? << 4 | digit(p[1])?))
        .collect()
}

/// Memory-only quick-unlock facts of this app process.
#[derive(Default)]
pub struct QuickRuntime {
    /// Vaults whose password was typed since Pyxis started (the Strict
    /// "after Pyxis was closed" rule).
    pub(crate) password_here: Mutex<HashSet<PathBuf>>,
    /// Why Pyxis switched quick unlock off for a vault (shown once).
    pub(crate) turned_off: Mutex<HashMap<PathBuf, TurnedOff>>,
    /// One read-modify-write of a state file at a time.
    pub(crate) files: Mutex<()>,
}

pub(crate) fn read_now(ks: &dyn Keystore) -> Now {
    #[cfg(any(target_os = "android", all(test, target_os = "linux")))]
    {
        clock::now(ks.device().boot_count)
    }
    #[cfg(not(any(target_os = "android", all(test, target_os = "linux"))))]
    {
        let wall_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Now {
            at: policy::Stamp { mono_ms: 0, wall_s },
            boot: policy::Boot {
                boot_id: None,
                boot_count: ks.device().boot_count,
            },
        }
    }
}

fn check_password(dir: &Path, password: &[u8]) -> Result<VaultKey, AppError> {
    let header = store::load_header(dir).map_err(AppError::of)?;
    if Platform::CURRENT.checks_unlock_memory() {
        platform::check_unlock_memory(
            header.kdf().map_err(AppError::of)?.mem_kib,
            pyxis_core::kdf::available_memory_kib(),
        )?;
    }
    vault::unlock(&header, password).map_err(|e| match e {
        VaultError::WrongPasswordOrCorrupted => {
            AppError::with(Problem::WrongPassword, "The password is wrong.")
        }
        other => AppError::of(other),
    })
}

pub fn resolve_policy(preset: Option<&str>, custom: Option<Policy>) -> Result<Policy, AppError> {
    let policy = match (preset, custom) {
        (Some("custom"), Some(p)) => p,
        (Some(name), _) => Policy::preset(name).ok_or("Unknown quick-unlock preset.")?,
        (None, Some(p)) => p,
        (None, None) => Policy::DEFAULT,
    };
    if !policy.is_valid() {
        return Err(AppError::with(
            Problem::InvalidInput,
            "Those quick-unlock rules aren't allowed.",
        ));
    }
    Ok(policy)
}

impl AppService {
    pub(crate) fn quick_root(&self) -> Result<PathBuf, AppError> {
        Ok(self.providers.paths.app_data_dir()?.join("quick"))
    }

    fn quick_place(&self, dir: &Path) -> Result<Place, AppError> {
        Place::new(&self.quick_root()?, dir)
    }

    pub(crate) fn quick_password_here(&self, dir: &Path) -> bool {
        guard(&self.quick.password_here).contains(dir)
    }

    fn quick_current_dir(&self) -> Option<PathBuf> {
        if let Some(s) = self.current_session() {
            return Some(s.dir.clone());
        }
        guard(&self.pending).clone()
    }

    /// Whether the vault in `dir` can be unlocked with the fingerprint, or could
    /// if its rules didn't ask for the password now.
    pub(crate) fn has_quick_unlock(&self, dir: &Path) -> bool {
        self.providers.keystore.is_some()
            && self.quick_place(dir).is_ok_and(|place| place.is_set_up())
    }

    pub(crate) fn quick_aliases_in_use(&self) -> Vec<String> {
        // Which vaults there are is not known, so none is given up.
        if guard(&self.settings).list.closed {
            let root = self.quick_root().ok();
            let all = root.and_then(|root| std::fs::read_dir(root).ok());
            return (all.into_iter().flatten().flatten())
                .filter_map(|item| flow::alias_in(&item.path()))
                .collect();
        }
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Ok(Some(root)) = self.vaults_root() {
            dirs.extend(
                std::fs::read_dir(root)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|e| e.path()),
            );
        }
        {
            let s = guard(&self.settings);
            dirs.extend(s.list.known_vaults.iter().map(PathBuf::from));
            dirs.extend(s.list.last_vault_path());
        }
        let Ok(root) = self.quick_root() else {
            return Vec::new();
        };
        dirs.iter()
            .filter_map(|d| Place::new(&root, d).ok())
            .map(|p| p.files)
            .chain([Place::of_list(&root, Path::new("")).files])
            .filter_map(|files| flow::alias_in(&files))
            .collect()
    }

    /// Comes first. On a TV there is no quick unlock, and checking a password
    /// for it would lock the vault, which leaves a file next to it.
    pub(crate) fn require_keystore(&self) -> Result<&dyn Keystore, AppError> {
        if self.device.tv {
            return Err(AppError::kind(Problem::NotOnThisDevice));
        }
        self.providers
            .keystore
            .as_deref()
            .map(|k| k as &dyn Keystore)
            .ok_or_else(|| {
                AppError::with(
                    Problem::QuickUnlockUnavailable,
                    "Pyxis's Android part isn't loaded.",
                )
            })
    }

    /// What to show: on the unlock screen (the picked vault) and in Settings
    /// (the open vault).
    pub fn quick_status(&self) -> Result<Status, AppError> {
        let Some(dir) = self.quick_current_dir() else {
            return Ok(Status::off(None));
        };
        let ks = self.require_keystore()?;
        let _files = guard(&self.quick.files);
        let Ok(place) = self.quick_place(&dir) else {
            return Ok(Status::off(None));
        };
        let mut status = flow::status(&place, ks, &read_now(ks), self.quick_password_here(&dir));
        let note = if status.enabled {
            None
        } else if let Some(t) = status.turned_off {
            Some(t)
        } else {
            guard(&self.quick.turned_off).get(&dir).map(|t| t.message())
        };
        if let Some(t) = note {
            status.turned_off = Some(t);
            status.message = t.to_owned();
        }
        Ok(status)
    }

    /// Unlocks the picked vault with the fingerprint (if the rules allow it).
    pub fn quick_unlock(&self) -> Result<(), AppError> {
        let dir = guard(&self.pending).clone().ok_or("Pick a vault first.")?;
        self.check_vault_location(&dir)?;
        self.ensure_not_rekeying()?;
        let ks = self.require_keystore()?;
        self.release_if_already_open(&dir);
        let _operation = self.begin_opening(&dir)?;
        self.update_if_remote(&dir)?;
        let (lock, _header) = store::open_exclusive(&dir).map_err(AppError::of)?;
        let place = self.quick_place(&dir)?;
        let key = {
            let _files = guard(&self.quick.files);
            flow::unlock(&place, ks, &read_now(ks), self.quick_password_here(&dir))
        };
        let key = key.inspect_err(|e| {
            let why = [
                TurnedOff::Invalidated,
                TurnedOff::Damaged,
                TurnedOff::PasswordChanged,
                TurnedOff::Updated,
            ]
            .into_iter()
            .find(|t| e.message == t.message());
            if let Some(why) = why {
                guard(&self.quick.turned_off).insert(dir.clone(), why);
            }
        })?;
        self.remember_vault(&dir);
        // Not before: the prompt itself may take the app to the background.
        self.unless_app_left(|| self.start_session(dir, key, lock, DrainOps::Yes))
    }

    /// Switches quick unlock on for the open vault.
    pub fn quick_enable(
        &self,
        password: Zeroizing<String>,
        preset: Option<String>,
        policy: Option<Policy>,
        auto_prompt: bool,
    ) -> Result<(), AppError> {
        self.ensure_not_rekeying()?;
        let ks = self.require_keystore()?;
        let policy = resolve_policy(preset.as_deref(), policy)?;
        let session = self.current_session().ok_or_else(AppError::locked)?;
        session.check_on_disk()?;
        let key = check_password(&session.dir, password.as_bytes())?;
        drop(password);
        let keep = self.quick_aliases_in_use();
        let place = self.quick_place(&session.dir)?;
        let now = read_now(ks);
        let _ticket = self.picker.begin();
        {
            let _files = guard(&self.quick.files);
            flow::enable(&place, &key, ks, policy, auto_prompt, &now, &keep)?;
        }
        guard(&self.quick.password_here).insert(session.dir.clone());
        guard(&self.quick.turned_off).remove(&session.dir);
        Ok(())
    }

    /// New rules for the open vault.
    pub fn quick_set_policy(
        &self,
        preset: Option<String>,
        policy: Option<Policy>,
        auto_prompt: bool,
        password: Option<Zeroizing<String>>,
    ) -> Result<PolicyChange, AppError> {
        self.ensure_not_rekeying()?;
        let ks = self.require_keystore()?;
        let policy = resolve_policy(preset.as_deref(), policy)?;
        let session = self.current_session().ok_or_else(AppError::locked)?;
        session.check_on_disk()?;
        let checked = match &password {
            Some(p) if !p.is_empty() => {
                check_password(&session.dir, p.as_bytes())?;
                guard(&self.quick.password_here).insert(session.dir.clone());
                true
            }
            _ => false,
        };
        let place = self.quick_place(&session.dir)?;
        let _files = guard(&self.quick.files);
        flow::change_policy(&place, ks, policy, auto_prompt, checked, &read_now(ks))
    }

    /// Switches quick unlock off for the open vault.
    pub fn quick_disable(&self) -> Result<(), AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        let place = self.quick_place(&session.dir)?;
        let ks = self.require_keystore()?;
        let _files = guard(&self.quick.files);
        flow::disable(&place, ks);
        Ok(())
    }

    /// Hook: the vault in `dir` is taken off this device.
    pub(crate) fn quick_forget(&self, dir: &Path) {
        guard(&self.quick.password_here).remove(dir);
        guard(&self.quick.turned_off).remove(dir);
        let Some(ks) = self.providers.keystore.as_deref() else {
            return;
        };
        if let Ok(place) = self.quick_place(dir)
            && place.is_set_up()
        {
            let _files = guard(&self.quick.files);
            flow::disable(&place, ks);
        }
    }

    /// Marks "require password" for the open vault (caller then locks).
    pub fn quick_mark_require_password(&self) -> Result<(), AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        let place = self.quick_place(&session.dir)?;
        let ks = self.require_keystore()?;
        let _files = guard(&self.quick.files);
        flow::require_password(&place, ks)
    }

    /// Hook: after a successful password unlock.
    pub(crate) fn quick_on_password_typed(&self, dir: &Path) {
        if self.providers.keystore.is_none() {
            return;
        }
        guard(&self.quick.password_here).insert(dir.to_path_buf());
        guard(&self.quick.turned_off).remove(dir);
        let Ok(place) = self.quick_place(dir) else {
            return;
        };
        if !place.is_set_up() {
            return;
        }
        if let Ok(ks) = self.require_keystore() {
            let _files = guard(&self.quick.files);
            let _ = flow::password_typed(&place, ks, &read_now(ks));
        }
    }

    /// Hook: on lock, record idle start off the calling thread.
    pub(crate) fn quick_on_lock(&self, dir: &Path) {
        let Some(ks) = self.providers.keystore.clone() else {
            return;
        };
        let Ok(place) = self.quick_place(dir) else {
            return;
        };
        if !place.is_set_up() {
            return;
        }
        let quick = self.quick.clone();
        std::thread::spawn(move || {
            let _files = guard(&quick.files);
            let _ = flow::used(&place, ks.as_ref(), &read_now(ks.as_ref()));
        });
    }

    /// Hook: after a password change or rekey, turn quick unlock off.
    pub(crate) fn quick_on_password_changed(&self, dir: &Path) {
        let Some(ks) = self.providers.keystore.as_deref() else {
            return;
        };
        let Ok(place) = self.quick_place(dir) else {
            return;
        };
        if !place.is_set_up() {
            return;
        }
        {
            let _files = guard(&self.quick.files);
            flow::disable(&place, ks);
        }
        guard(&self.quick.turned_off).insert(dir.to_path_buf(), TurnedOff::PasswordChanged);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn hex_round_trip_and_strictness() {
        let bytes = [0u8, 1, 0xab, 0xff];
        assert_eq!(super::from_hex(&super::to_hex(&bytes)).unwrap(), bytes);
        for bad in ["a", "AB", "0g", "zz", "0 "] {
            assert!(super::from_hex(bad).is_none(), "{bad}");
        }
        assert_eq!(super::from_hex("").unwrap(), Vec::<u8>::new());
    }
}
