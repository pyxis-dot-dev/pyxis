//! The Tauri commands for quick unlock (Android only) and the hooks the
//! rest of the app calls (password unlock, lock, password change, rekey).
//!
//! Every decision is made in Rust (`flow`, `policy`) on each call; the page
//! only shows what `quick_status` says, and any command it sends is
//! checked again here. All of it runs on worker threads: Kotlin's prompt
//! needs the main thread free.

use super::android::AndroidKeystore;
use super::flow::{self, Place, PolicyChange, Status, TurnedOff};
use super::keystore::Keystore;
use super::policy::{Now, Policy};
use crate::panel::{ensure_not_rekeying, remember_vault};
use crate::platform::{self, Platform};
use crate::{
    AppError, AppState, DrainOps, blocking, check_vault_location, current_session, guard,
    release_if_already_open, start_session, vaults_root,
};
use pyxis_core::problem::Problem;
use pyxis_core::store;
use pyxis_core::vault::{self, VaultError, VaultKey};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

pub(crate) use super::android::plugin;

/// Memory-only quick-unlock facts of this app process.
#[derive(Default)]
pub(crate) struct QuickRuntime {
    /// Vaults whose password was typed since Pyxis started (the Strict
    /// "after Pyxis was closed" rule).
    password_here: Mutex<HashSet<PathBuf>>,
    /// Why Pyxis switched quick unlock off for a vault (shown once).
    turned_off: Mutex<HashMap<PathBuf, TurnedOff>>,
    /// One read-modify-write of a state file at a time.
    files: Mutex<()>,
}

fn runtime(app: &AppHandle) -> &QuickRuntime {
    app.state::<QuickRuntime>().inner()
}

fn now(ks: &dyn Keystore) -> Now {
    super::clock::now(ks.device().boot_count)
}

fn password_here(app: &AppHandle, dir: &Path) -> bool {
    guard(&runtime(app).password_here).contains(dir)
}

/// The vault this is about: the open one, else the one picked for unlocking.
fn current_dir(app: &AppHandle) -> Option<PathBuf> {
    if let Some(s) = current_session(app) {
        return Some(s.dir.clone());
    }
    guard(&app.state::<AppState>().pending).clone()
}

/// App-private folder for quick unlock's files (`<app data>/quick`), one
/// subfolder per vault id. Never inside a vault folder: see `flow::Place`.
fn quick_root(app: &AppHandle) -> Result<PathBuf, AppError> {
    let data = app
        .path()
        .app_data_dir()
        .map_err(|e| AppError::from(e.to_string()))?;
    Ok(data.join("quick"))
}

/// Where this vault's quick-unlock files live.
fn place(app: &AppHandle, dir: &Path) -> Result<Place, AppError> {
    Place::new(&quick_root(app)?, dir)
}

/// Every alias still in use by a vault in the app's storage or (sideload
/// build) a remembered vault folder elsewhere. A vault elsewhere that is
/// NOT remembered (remembering off, card removed) can lose its key here;
/// quick unlock then just asks for the password again.
fn aliases_in_use(app: &AppHandle) -> Vec<String> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(Some(root)) = vaults_root(app) {
        dirs.extend(
            std::fs::read_dir(root)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path()),
        );
    }
    {
        let state = app.state::<AppState>();
        let s = guard(&state.settings);
        dirs.extend(s.known_vaults.iter().map(PathBuf::from));
        dirs.extend(s.last_vault_path());
    }
    let Ok(root) = quick_root(app) else {
        return Vec::new();
    };
    dirs.iter()
        .filter_map(|d| Place::new(&root, d).ok())
        .filter_map(|p| flow::alias_in(&p.files))
        .collect()
}

/// Runs Argon2 on the password (the same checks as `unlock`).
fn check_password(dir: &Path, password: &[u8]) -> Result<VaultKey, AppError> {
    let header = store::load_header(dir).map_err(AppError::of)?;
    if Platform::CURRENT.checks_unlock_memory() {
        platform::check_unlock_memory(
            header.kdf().mem_kib,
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

fn resolve_policy(preset: Option<&str>, custom: Option<Policy>) -> Result<Policy, AppError> {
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

// ---- Commands ---------------------------------------------------------------

/// What to show: on the unlock screen (the picked vault) and in Settings
/// (the open vault).
#[tauri::command]
pub(crate) async fn quick_status(app: AppHandle) -> Result<Status, AppError> {
    let Some(dir) = current_dir(&app) else {
        return Ok(Status::off(None));
    };
    blocking(move || {
        let ks = AndroidKeystore { app: &app };
        let _files = guard(&runtime(&app).files);
        let Ok(place) = place(&app, &dir) else {
            return Ok(Status::off(None));
        };
        let mut status = flow::status(&place, &ks, &now(&ks), password_here(&app, &dir));
        let note = if status.enabled {
            None
        } else if let Some(t) = status.turned_off {
            Some(t)
        } else {
            guard(&runtime(&app).turned_off)
                .get(&dir)
                .map(|t| t.message())
        };
        if let Some(t) = note {
            status.turned_off = Some(t);
            status.message = t.to_owned();
        }
        Ok(status)
    })
    .await
}

/// Unlocks the picked vault with the fingerprint (if the rules allow it).
/// "Use password" / Back answers with the code "cancelled".
#[tauri::command]
pub(crate) async fn quick_unlock(app: AppHandle) -> Result<(), AppError> {
    blocking(move || {
        let dir = guard(&app.state::<AppState>().pending)
            .clone()
            .ok_or("Pick a vault first.")?;
        check_vault_location(&app, &dir)?;
        crate::panel::ensure_not_rekeying(&app)?;
        // Finishes or undoes an interrupted rekey first, like `unlock`,
        // but refuses if another program holds the vault lock. Keep the
        // lock for the new session.
        release_if_already_open(&app, &dir);
        let (lock, _header) = store::open_exclusive(&dir).map_err(AppError::of)?;
        let ks = AndroidKeystore { app: &app };
        let place = place(&app, &dir)?;
        let key = {
            let _files = guard(&runtime(&app).files);
            flow::unlock(&place, &ks, &now(&ks), password_here(&app, &dir))
        };
        let key = key.inspect_err(|e| {
            // Switched off just now: say why on the next status too.
            let why = [
                TurnedOff::Invalidated,
                TurnedOff::Damaged,
                TurnedOff::PasswordChanged,
                TurnedOff::Updated,
            ]
            .into_iter()
            .find(|t| e.message == t.message());
            if let Some(why) = why {
                guard(&runtime(&app).turned_off).insert(dir.clone(), why);
            }
        })?;
        remember_vault(&app, &dir);
        start_session(&app, dir, key, lock, DrainOps::Yes)?;
        Ok(())
    })
    .await
}

/// Switches quick unlock on for the open vault. Needs the password (Argon2
/// runs again) and then a fingerprint to seal the key.
#[tauri::command]
pub(crate) async fn quick_enable(
    app: AppHandle,
    password: String,
    preset: Option<String>,
    policy: Option<Policy>,
    auto_prompt: bool,
) -> Result<(), AppError> {
    let password = Zeroizing::new(password);
    ensure_not_rekeying(&app)?;
    let policy = resolve_policy(preset.as_deref(), policy)?;
    let session = current_session(&app).ok_or_else(AppError::locked)?;
    blocking(move || {
        session.check_on_disk()?;
        let key = check_password(&session.dir, password.as_bytes())?;
        drop(password);
        let keep = aliases_in_use(&app);
        let place = place(&app, &session.dir)?;
        let ks = AndroidKeystore { app: &app };
        let now = now(&ks);
        // The fingerprint prompt may pause the Activity: like a picker, it
        // must not lock the vault in the middle (picker.rs).
        let _ticket = app.state::<AppState>().picker.begin();
        {
            let _files = guard(&runtime(&app).files);
            flow::enable(&place, &key, &ks, policy, auto_prompt, &now, &keep)?;
        }
        guard(&runtime(&app).password_here).insert(session.dir.clone());
        guard(&runtime(&app).turned_off).remove(&session.dir);
        Ok(())
    })
    .await
}

/// New rules for the open vault. Looser rules answer `needsPassword` until
/// they come with the right password.
#[tauri::command]
pub(crate) async fn quick_set_policy(
    app: AppHandle,
    preset: Option<String>,
    policy: Option<Policy>,
    auto_prompt: bool,
    password: Option<String>,
) -> Result<PolicyChange, AppError> {
    let password = password.map(Zeroizing::new);
    ensure_not_rekeying(&app)?;
    let policy = resolve_policy(preset.as_deref(), policy)?;
    let session = current_session(&app).ok_or_else(AppError::locked)?;
    blocking(move || {
        session.check_on_disk()?;
        let checked = match &password {
            Some(p) if !p.is_empty() => {
                check_password(&session.dir, p.as_bytes())?;
                guard(&runtime(&app).password_here).insert(session.dir.clone());
                true
            }
            _ => false,
        };
        let place = place(&app, &session.dir)?;
        let ks = AndroidKeystore { app: &app };
        let _files = guard(&runtime(&app).files);
        flow::change_policy(&place, &ks, policy, auto_prompt, checked, &now(&ks))
    })
    .await
}

/// Switches quick unlock off for the open vault (files and Keystore key).
#[tauri::command]
pub(crate) async fn quick_disable(app: AppHandle) -> Result<(), AppError> {
    let session = current_session(&app).ok_or_else(AppError::locked)?;
    blocking(move || {
        let place = place(&app, &session.dir)?;
        let ks = AndroidKeystore { app: &app };
        let _files = guard(&runtime(&app).files);
        flow::disable(&place, &ks);
        Ok(())
    })
    .await
}

/// "Lock and require password": the next unlock of this vault needs the
/// password, whatever the rules say.
#[tauri::command]
pub(crate) async fn quick_lock_require_password(app: AppHandle) -> Result<(), AppError> {
    let session = current_session(&app).ok_or_else(AppError::locked)?;
    let app2 = app.clone();
    let result = blocking(move || {
        let place = place(&app2, &session.dir)?;
        let ks = AndroidKeystore { app: &app2 };
        let _files = guard(&runtime(&app2).files);
        flow::require_password(&place, &ks)
    })
    .await;
    // Lock in any case (fail closed: a failed mark still locks).
    // Must `.await`: `lock` is async, and dropping the future would skip
    // cancel/close/drain entirely.
    crate::lock(app).await;
    result
}

// ---- Hooks ------------------------------------------------------------------

/// After a successful PASSWORD unlock (on a worker thread).
pub(crate) fn password_typed(app: &AppHandle, dir: &Path) {
    guard(&runtime(app).password_here).insert(dir.to_path_buf());
    guard(&runtime(app).turned_off).remove(dir);
    let Ok(place) = place(app, dir) else {
        return;
    };
    if !place.is_set_up() {
        return;
    }
    let ks = AndroidKeystore { app };
    let _files = guard(&runtime(app).files);
    let _ = flow::password_typed(&place, &ks, &now(&ks));
}

/// On lock: the idle time starts now. Called from `begin_end_session`,
/// which may run on the main thread (Android `Suspended`), so the
/// Keystore call goes to a short-lived thread.
pub(crate) fn on_lock(app: &AppHandle, dir: &Path) {
    let app = app.clone();
    let dir = dir.to_path_buf();
    std::thread::spawn(move || {
        let Ok(place) = place(&app, &dir) else {
            return;
        };
        if !place.is_set_up() {
            return;
        }
        let ks = AndroidKeystore { app: &app };
        let _files = guard(&runtime(&app).files);
        let _ = flow::used(&place, &ks, &now(&ks));
    });
}

/// After a password change or a rekey of `dir`: quick unlock is switched
/// off (it would hold the old key file's binding anyway).
pub(crate) fn password_changed(app: &AppHandle, dir: &Path) {
    let Ok(place) = place(app, dir) else {
        return;
    };
    if !place.is_set_up() {
        return;
    }
    let ks = AndroidKeystore { app };
    {
        let _files = guard(&runtime(app).files);
        flow::disable(&place, &ks);
    }
    guard(&runtime(app).turned_off).insert(dir.to_path_buf(), TurnedOff::PasswordChanged);
}
