//! Everything behind the Settings panel (gear button), plus drag and drop:
//!
//! * settings: read / change / "forget the remembered folder" (config.rs);
//! * "About / Security notes": app version, license, and facts about the
//!   open vault (algorithm, Argon2 settings, index);
//! * change password (pyxis-core's `change_password`);
//! * rekey (pyxis-core's `rekey`), with progress and the cancel rule;
//! * drag and drop onto the window.
//!
//! These are ordinary `#[tauri::command]`s like the ones in lib.rs; they
//! live in their own file only to keep lib.rs readable. A child module may
//! use the private items of lib.rs (`AppState`, `guard`, ...), which is
//! why nothing here had to be made public.

use crate::AppError;
use crate::{
    AddResult, AppState, DROP_VALID_FOR, DrainOps, FolderInfo, Progress, blocking, classify,
    config, current_session, end_current_session, guard, import, reset_cancel, rw_write,
    start_session, stop_video_server, with_checked_session, with_session,
};
use pyxis_core::rekey::{self, RekeyError, RekeyObserver};
use pyxis_core::store;
use pyxis_core::vault::VaultError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use tauri::{AppHandle, DragDropEvent, Emitter, Manager};
use zeroize::Zeroizing;

// ---- Small shared helpers -------------------------------------------------

/// Refuses while a rekey is running. Reading entries during a rekey could
/// meet a file that was just switched to the new key (and look "damaged"),
/// and writing one would create a file under the OLD key after the switch.
pub(crate) fn ensure_not_rekeying(app: &AppHandle) -> Result<(), AppError> {
    if app.state::<AppState>().rekeying.load(Ordering::SeqCst) {
        Err(AppError::with(
            pyxis_core::problem::Problem::Busy,
            "A rekey is running.",
        ))
    } else {
        Ok(())
    }
}

/// After a successful unlock/create: remember the folder (if that setting
/// is on) and save the settings file. Failing to save is not worth
/// bothering the user about; the reason goes to the log (no path in it).
pub(crate) fn remember_vault(app: &AppHandle, dir: &Path) {
    let state = app.state::<AppState>();
    // Android (sideload build): also list it on the start screen, unless
    // it is inside the app (those are listed anyway).
    let list_it = crate::Platform::CURRENT == crate::Platform::Android
        && crate::Platform::CURRENT.vaults_anywhere()
        && crate::vaults_root(app)
            .ok()
            .flatten()
            .is_none_or(|root| dir.parent() != Some(root.as_path()));
    let changed = {
        let mut s = guard(&state.settings);
        let last = s.remember(dir);
        let known = list_it && s.remember_known(dir);
        last || known
    };
    if changed {
        save_settings_file(app);
    }
}

/// Saves the settings file now (after a change made elsewhere).
pub(crate) fn save_settings_now(app: &AppHandle) {
    save_settings_file(app);
}

/// Writes the current settings to settings.json (if we have a folder).
fn save_settings_file(app: &AppHandle) -> Option<String> {
    let state = app.state::<AppState>();
    let dir = guard(&state.config_dir).clone()?;
    let settings = guard(&state.settings).clone();
    match config::save(&dir, &settings) {
        Ok(()) => None,
        Err(e) => {
            eprintln!("pyxis: couldn't save the settings: {}", e.kind());
            Some("Couldn't save the settings file; they apply until you quit.".into())
        }
    }
}

/// Loads the settings at start-up. Called from `run()`'s setup hook.
pub(crate) fn load_settings(app: &AppHandle) {
    let state = app.state::<AppState>();
    // `app_config_dir` is the per-user, per-app folder the OS recommends
    // (it uses the "identifier" from tauri.conf.json: dev.pyxis.app).
    let Ok(dir) = app.path().app_config_dir() else {
        *guard(&state.settings_note) = config::LoadNote::Unreadable;
        return;
    };
    let (settings, note) = config::load(&dir);
    if matches!(
        note,
        config::LoadNote::Unreadable | config::LoadNote::NewerVersion
    ) {
        eprintln!("pyxis: settings file not usable ({note:?}); using defaults");
    }
    *guard(&state.settings) = settings;
    *guard(&state.settings_note) = note;
    *guard(&state.config_dir) = Some(dir);
}

// ---- Settings ----------------------------------------------------------------

/// The remembered vault, as the start screen shows it.
#[derive(Serialize)]
pub(crate) struct LastVault {
    /// The full folder path (shown small, so you can see WHICH vault).
    path: String,
    /// Just the folder's own name, for the "Unlock <name>" button.
    name: String,
}

/// What the page gets from `get_settings`. Same as the file, plus a few
/// facts the page needs to draw the panel. No secrets anywhere.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SettingsView {
    auto_lock_minutes: u32,
    lock_when_hidden: bool,
    playback_keeps_unlocked: bool,
    remember_last_vault: bool,
    last_vault: Option<LastVault>,
    /// Pre-tick "Delete originals after import" (off by default).
    wipe_after_import: bool,
    /// "ask" (default) or "auto": what to do when a container write needs
    /// more reserved space.
    container_grow: config::ContainerGrow,
    /// Android: the plain delete (off by default). Left out while off, so a
    /// computer's page sees the same settings as before.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    delete_after_import: bool,
    /// The choices for the auto-lock menu (minutes, 0 = off).
    auto_lock_choices: Vec<u32>,
    /// A calm note if the settings file couldn't be used or saved.
    notice: Option<String>,
}

fn settings_view(app: &AppHandle, notice: Option<String>) -> SettingsView {
    let state = app.state::<AppState>();
    let s = guard(&state.settings).clone();
    let notice = notice.or_else(|| match *guard(&state.settings_note) {
        config::LoadNote::Unreadable => Some(
            "The settings file couldn't be read, so the defaults are used. \
             It is replaced when you change a setting."
                .into(),
        ),
        config::LoadNote::NewerVersion => Some(
            "The settings file was written by a newer Pyxis; this version uses \
             its defaults."
                .into(),
        ),
        _ => None,
    });
    SettingsView {
        auto_lock_minutes: s.auto_lock_minutes,
        lock_when_hidden: s.lock_when_hidden,
        playback_keeps_unlocked: s.playback_keeps_unlocked,
        remember_last_vault: s.remember_last_vault,
        wipe_after_import: s.wipe_after_import,
        container_grow: s.container_grow,
        delete_after_import: s.delete_after_import
            && crate::Platform::CURRENT.allows(crate::Feature::DeleteOriginals),
        last_vault: s.last_vault_path().map(|p| LastVault {
            name: p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| p.display().to_string()),
            path: p.display().to_string(),
        }),
        auto_lock_choices: config::AUTO_LOCK_CHOICES.to_vec(),
        notice,
    }
}

#[tauri::command]
pub(crate) fn get_settings(app: AppHandle) -> SettingsView {
    settings_view(&app, None)
}

/// The settings the page may change. `Deserialize` is serde's "read from
/// JSON" half; unknown fields are refused, so a typo in the page shows up
/// as an error instead of being silently ignored.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SettingsInput {
    auto_lock_minutes: u32,
    lock_when_hidden: bool,
    playback_keeps_unlocked: bool,
    remember_last_vault: bool,
    /// Optional so an older page (or a test that doesn't know about it)
    /// can still save the other settings.
    #[serde(default)]
    wipe_after_import: Option<bool>,
    /// "ask" or "auto". Optional so an older page can still save.
    #[serde(default)]
    container_grow: Option<String>,
    /// Android: the plain delete. Optional, like the two above.
    #[serde(default)]
    delete_after_import: Option<bool>,
}

/// Saves new settings. Switching "remember" off also forgets the folder.
#[tauri::command]
pub(crate) async fn save_settings(
    app: AppHandle,
    settings: SettingsInput,
) -> Result<SettingsView, AppError> {
    crate::blocking(move || {
        if !config::Settings::valid_auto_lock(settings.auto_lock_minutes) {
            return Err("That auto-lock time isn't one of the choices.".into());
        }
        // The plain delete can only be switched ON where it exists (Android).
        if settings.delete_after_import == Some(true) {
            crate::Platform::CURRENT.check(crate::Feature::DeleteOriginals)?;
        }
        {
            let state = app.state::<AppState>();
            let mut s = guard(&state.settings);
            s.auto_lock_minutes = settings.auto_lock_minutes;
            s.lock_when_hidden = settings.lock_when_hidden;
            s.playback_keeps_unlocked = settings.playback_keeps_unlocked;
            s.remember_last_vault = settings.remember_last_vault;
            if let Some(wipe) = settings.wipe_after_import {
                // Always off on Android (platform.rs).
                s.wipe_after_import = crate::Platform::CURRENT.effective_wipe(wipe);
            }
            if let Some(text) = settings.container_grow.as_deref() {
                s.container_grow = config::ContainerGrow::parse(text)
                    .ok_or("That container growth setting isn't one of the choices.")?;
            }
            if let Some(delete) = settings.delete_after_import {
                s.delete_after_import = delete;
            }
            if !s.remember_last_vault {
                s.last_vault = None;
                s.known_vaults.clear();
            }
            let auto = s.container_grow == config::ContainerGrow::Auto;
            // The mutex guard `s` is dropped at this brace, BEFORE we save
            // (save_settings_file locks the same mutex again).
            drop(s);
            crate::apply_container_grow_setting(&app, auto);
        }
        let notice = save_settings_file(&app);
        Ok(settings_view(&app, notice))
    })
    .await
}

/// The "Forget" link: drop the remembered folder (remembering stays on, so
/// the next vault you unlock is remembered again).
#[tauri::command(async)]
pub(crate) fn forget_last_vault(app: AppHandle) -> SettingsView {
    guard(&app.state::<AppState>().settings).last_vault = None;
    let notice = save_settings_file(&app);
    settings_view(&app, notice)
}

/// "Unlock <folder>" on the start screen: like picking that folder in the
/// folder dialog. The path comes from OUR settings file, not from the page.
#[tauri::command(async)]
pub(crate) fn open_last_vault(app: AppHandle) -> Result<FolderInfo, AppError> {
    let state = app.state::<AppState>();
    let mut path = guard(&state.settings)
        .last_vault_path()
        .ok_or("No vault is remembered.")?;
    // The vault's folder is remembered; a header file path works too.
    if path.is_file() {
        path = crate::vault_dir_of_header(&path)?;
    }
    if !path.is_dir() {
        return Err(
            "The remembered vault isn't there (moved, renamed, or on a drive that \
             isn't connected). Open it again with \"Open vault…\"."
                .into(),
        );
    }
    crate::check_vault_location(&app, &path)?;
    let kind = classify(&path)?;
    if kind != "vault" {
        return Err("The remembered folder is no longer a vault.".into());
    }
    *guard(&state.pending) = Some(path.clone());
    Ok(FolderInfo {
        path: path.display().to_string(),
        kind,
    })
}

// ---- About / security notes --------------------------------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AppInfo {
    version: &'static str,
    /// Short git commit, from build.rs (`PYXIS_GIT_SHA`).
    git: &'static str,
    license: &'static str,
    /// The shared minimum (pyxis_core::MIN_PASSWORD_CHARS), so the page's
    /// hints say the same number Rust enforces.
    min_password_chars: usize,
    /// Where settings.json is (shown in About, for transparency).
    config_file: Option<String>,
}

/// Facts about the app. `env!` reads values Cargo sets at compile time
/// from Cargo.toml (version, license) and build.rs (git commit).
#[tauri::command]
pub(crate) fn app_info(app: AppHandle) -> AppInfo {
    let dir = guard(&app.state::<AppState>().config_dir).clone();
    AppInfo {
        version: env!("CARGO_PKG_VERSION"),
        git: env!("PYXIS_GIT_SHA"),
        license: env!("CARGO_PKG_LICENSE"),
        min_password_chars: pyxis_core::MIN_PASSWORD_CHARS,
        config_file: dir.map(|d| d.join(config::CONFIG_FILE).display().to_string()),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VaultDetails {
    folder: String,
    algorithm: &'static str,
    kdf_memory_kib: u32,
    kdf_iterations: u32,
    kdf_parallelism: u32,
    /// "Low", "Balanced", "High", "Paranoid", or None for other numbers.
    strength: Option<&'static str>,
    reserved_bytes: Option<u64>,
    page_count: Option<u32>,
    free_pages: Option<u32>,
    page_size: Option<u32>,
    next_page_count: Option<u32>,
    next_reserved_bytes: Option<u64>,
}

/// Facts about the OPEN vault for "About / Security notes". All of them are
/// readable in the header without the password anyway.
#[tauri::command]
pub(crate) async fn vault_details(app: AppHandle) -> Result<VaultDetails, AppError> {
    crate::blocking(move || {
        ensure_not_rekeying(&app)?;
        with_session(&app, |session| {
            // The session already holds the lock; do not recover or try to
            // take it again (that would be Busy). Header bytes are public.
            let header = store::read_header(&session.dir).map_err(AppError::of)?;
            let cap = session.capacity_status();
            Ok(VaultDetails {
                folder: session.dir.display().to_string(),
                algorithm: session.key.algorithm().display_name(),
                kdf_memory_kib: header.kdf().mem_kib,
                kdf_iterations: header.kdf().iterations,
                kdf_parallelism: header.kdf().parallelism,
                strength: pyxis_core::kdf::Strength::of(&header.kdf()).map(|s| s.label()),
                reserved_bytes: cap.as_ref().map(|c| c.reserved_bytes),
                page_count: cap.as_ref().map(|c| c.page_count),
                free_pages: cap.as_ref().map(|c| c.free_pages),
                page_size: cap.as_ref().map(|c| c.page_size),
                next_page_count: cap.as_ref().and_then(|c| c.next_page_count),
                next_reserved_bytes: cap.as_ref().and_then(|c| c.next_reserved_bytes),
            })
        })
    })
    .await
}

/// Grows the container to `page_count` (snapped up to a size step), or to
/// the next step when omitted. Refused when locked or when the container is
/// open read-only (degraded).
#[tauri::command]
pub(crate) async fn grow_container(
    app: AppHandle,
    page_count: Option<u32>,
) -> Result<crate::contain::CapacityStatus, AppError> {
    crate::blocking(move || {
        ensure_not_rekeying(&app)?;
        with_session(&app, |session| session.container_grow(page_count))
    })
    .await
}

/// Describe what a compaction would achieve, or `None` if the container is
/// already at its minimum bucket.
#[tauri::command]
pub(crate) async fn container_compaction_plan(
    app: AppHandle,
) -> Result<Option<crate::contain::CompactionPlanDto>, AppError> {
    crate::blocking(move || {
        ensure_not_rekeying(&app)?;
        with_session(&app, |session| session.container_compaction_plan())
    })
    .await
}

/// Compacts the container, rewriting live pages toward the front and
/// truncating to the smallest bucket that fits. Refused when locked or when
/// degraded.
#[tauri::command]
pub(crate) async fn compact_container(
    app: AppHandle,
) -> Result<Option<crate::contain::CompactionPlanDto>, AppError> {
    crate::blocking(move || {
        ensure_not_rekeying(&app)?;
        with_session(&app, |session| session.container_compact())
    })
    .await
}

// ---- Vault size and free space (for the rekey hints) ---------------------------

/// How big the vault is and how much room the disk has. A rekey writes a
/// new copy of every file before it removes the old one, so it needs about
/// `bytes` of free space.
#[derive(Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VaultSize {
    /// The container's reserved size.
    bytes: u64,
    /// How many entries it holds.
    files: usize,
    /// Free space for this user on the vault's disk, if the OS tells us
    /// (Unix only; `None` on Windows or on error).
    free_bytes: Option<u64>,
}

/// Free space on the disk that holds `dir`, for this user (what `df` shows
/// as "Avail"). `statvfs` is the standard Unix call for that.
#[cfg(unix)]
pub(crate) fn free_space(dir: &Path) -> Option<u64> {
    let stats = rustix::fs::statvfs(dir).ok()?;
    stats.f_bavail.checked_mul(stats.f_frsize)
}

#[cfg(not(unix))]
pub(crate) fn free_space(_dir: &Path) -> Option<u64> {
    None // not worth an extra dependency; the page then shows only the size
}

/// Size of the open vault (and free disk space), for the rekey hints in the
/// change-password and rekey dialogs.
#[tauri::command]
pub(crate) async fn vault_size(app: AppHandle) -> Result<VaultSize, AppError> {
    crate::blocking(move || {
        ensure_not_rekeying(&app)?;
        with_session(&app, |session| {
            let cap = session.capacity_status().ok_or_else(|| {
                AppError::from("Couldn't read this container's reserved capacity.")
            })?;
            let files = session.container_list()?.len();
            Ok(VaultSize {
                bytes: cap.reserved_bytes,
                files,
                free_bytes: free_space(&session.dir),
            })
        })
    })
    .await
}

// ---- Change password -----------------------------------------------------------

/// Changes the open vault's password: unlock the header with the current
/// password, wrap the SAME master key with the new one, replace vault.pxh
/// atomically. Entries and the index don't change (that's why it's fast,
/// and why an old copy of vault.pxh still opens with the old password; the
/// page then points to Rekey).
#[tauri::command]
pub(crate) async fn change_password(
    app: AppHandle,
    current_password: String,
    new_password: String,
    strength: Option<String>,
) -> Result<(), AppError> {
    // Also change the Argon2 strength? (`None` = keep it.) It only protects
    // the wrapped key in vault.pxh, which this rewrites anyway.
    let strength = match strength {
        Some(name) => Some(crate::strength::parse_strength(Some(&name))?),
        None => None,
    };
    let current = Zeroizing::new(current_password);
    let new = Zeroizing::new(new_password);
    ensure_not_rekeying(&app)?;
    // Same rule and message as everywhere (pyxis-core's own check runs too).
    if !pyxis_core::new_password_ok(new.as_bytes()) {
        return Err(AppError::of(VaultError::PasswordTooShort));
    }
    if *current == *new {
        return Err("The new password is the same as the current one.".into());
    }
    blocking(move || {
        with_checked_session(&app, |session| {
            // Session already holds `.pyxis.lock`. A nested exclusive
            // acquire would be Busy (or, on a stack that allowed it,
            // dropping the inner lock could release the session's).
            // Refused when the container is degraded (read-only).
            let new_header = session
                .container_change_password(
                    current.as_bytes(),
                    new.as_bytes(),
                    strength.map(|s| s.params()),
                )
                .map_err(|e| {
                    if e.code == "wrong-password" || e.code == "auth-failed" {
                        AppError::with(
                            pyxis_core::problem::Problem::WrongPassword,
                            "The current password is wrong.",
                        )
                    } else {
                        e
                    }
                })?;
            // Our own change: not "changed by another program".
            session.header_rewritten(new_header.to_bytes());
            // Android quick unlock is switched off (it was bound to the old
            // vault.pxh; the password must be typed again anyway).
            #[cfg(target_os = "android")]
            crate::quick::cmds::password_changed(&app, &session.dir);
            Ok(())
        })
    })
    .await
}

// ---- Rekey ------------------------------------------------------------------------

/// What the page gets back from `rekey_vault`.
#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RekeyResult {
    reencrypted: usize,
    /// Cancel was pressed before the commit: nothing changed.
    cancelled: bool,
    /// The vault was locked while the rekey ran (it still finished or
    /// rolled back safely; there's just no session to reopen).
    locked: bool,
}

/// Lowers the "rekey running" flag when the rekey ends, however it ends
/// (success, error, or even a panic). This is the "RAII guard" pattern:
/// Rust runs `drop` automatically when the value goes out of scope.
struct RekeyRunning(AppHandle);

impl Drop for RekeyRunning {
    fn drop(&mut self) {
        let state = self.0.state::<AppState>();
        state.rekeying.store(false, Ordering::SeqCst);
        // The app was sent to the background during the rekey: lock now.
        // (Only phones lock in the background; elsewhere it's never set.)
        if state.lock_after_rekey.swap(false, Ordering::SeqCst) {
            #[cfg(mobile)]
            crate::lock_now_in_background(&self.0);
        }
    }
}

/// Connects pyxis-core's rekey to the window: progress events (the same
/// "progress" event imports and indexing use), Cancel, and the moment the
/// rekey can no longer be cancelled.
struct WindowObserver<'a> {
    app: &'a AppHandle,
    cancel: &'a AtomicBool,
    /// The session's "closed" flag: Lock (before the commit) also cancels.
    closed: &'a AtomicBool,
    committed: bool,
    last_sent: u64,
}

impl WindowObserver<'_> {
    fn send(&self, label: &str, done: u64, total: u64) {
        let _ = self.app.emit(
            "progress",
            Progress {
                label: label.into(),
                done,
                total,
                cancellable: !self.committed,
            },
        );
    }
}

impl RekeyObserver for WindowObserver<'_> {
    fn progress(&mut self, done: u64, total: u64) {
        // Like `Tracked`: at most one event per 256 KiB (and the last one).
        if done == 0 || done >= total || done - self.last_sent >= 256 * 1024 {
            self.last_sent = done;
            self.send(
                "Rekey: re-encrypting every file with the new key…",
                done,
                total,
            );
        }
    }

    fn should_stop(&self) -> bool {
        self.cancel.load(Ordering::SeqCst) || self.closed.load(Ordering::SeqCst)
    }

    fn committed(&mut self) {
        self.committed = true;
        self.send(
            "Rekey: finishing (the new key is in place; this can't be cancelled now)…",
            1,
            1,
        );
    }
}

/// Gives the vault a new master key and re-encrypts everything (pyxis-core
/// `rekey`, crash-safe; see docs/FORMAT.md §7.1). Needs the password again.
///
/// Step by step:
/// 1. Refuse if locked or if a rekey already runs; raise the "rekeying"
///    flag so other commands wait (see `ensure_not_rekeying`).
/// 2. Save pending index changes (old key) and forget the in-memory index,
///    so nothing encrypted with the OLD key is written after the switch.
/// 3. Run the rekey on a worker thread. Cancel/Lock before the commit roll
///    everything back; after the commit it always finishes.
/// 4. Unlock again with the same password: the session gets the NEW key.
#[tauri::command]
pub(crate) async fn rekey_vault(app: AppHandle, password: String) -> Result<RekeyResult, AppError> {
    let password = Zeroizing::new(password);
    let session = current_session(&app).ok_or_else(AppError::locked)?;
    session.require_mutable()?;
    if app
        .state::<AppState>()
        .rekeying
        .swap(true, Ordering::SeqCst)
    {
        return Err("A rekey is already running.".into());
    }
    let running = RekeyRunning(app.clone());
    let cancel = reset_cancel(&app);
    blocking(move || {
        let _running = running; // lowered when this closure ends
        // Wait for in-flight writers (they hold session_ops as a read lock).
        let state = app.state::<AppState>();
        let _writers_done = rw_write(&state.session_ops);
        guard(&session.thumbs).clear();
        // Stop the Linux loopback server so it cannot serve chunks with
        // the old key after the commit. The next play starts a new one.
        stop_video_server(&app);

        // Move the OS lock out of the session for the duration of the
        // rekey. Putting it back on cancel / wrong-password keeps the
        // unlocked session exclusive. On success it is handed to reopen.
        let vault_lock = session.take_lock().ok_or_else(|| {
            AppError::with(
                pyxis_core::problem::Problem::Busy,
                "This vault's lock was already released.",
            )
        })?;
        // Close the container file before the swap: Windows cannot rename
        // a file that still has an open handle.
        session.release_container();

        let mut observer = WindowObserver {
            app: &app,
            cancel: &cancel,
            closed: &session.closed,
            committed: false,
            last_sent: 0,
        };
        observer.send("Rekey: checking the password…", 0, 1);
        let outcome = rekey::rekey_with_held_options(
            &vault_lock,
            &session.dir,
            password.as_bytes(),
            &rekey::RekeyOptions::default(),
            &mut observer,
        );
        let locked = session.closed.load(Ordering::SeqCst);
        match outcome {
            // Nothing was written before the password was checked.
            Err(e @ RekeyError::Vault(VaultError::WrongPasswordOrCorrupted)) => {
                *guard(&session.lock) = Some(vault_lock);
                let mut err = AppError::of(e);
                err.hint = format!("{} Nothing was changed.", err.hint);
                Err(err)
            }
            Err(RekeyError::Cancelled) => {
                *guard(&session.lock) = Some(vault_lock);
                Ok(RekeyResult {
                    cancelled: true,
                    locked,
                    ..RekeyResult::default()
                })
            }
            other => {
                // Android quick unlock held the OLD master key: off.
                #[cfg(target_os = "android")]
                crate::quick::cmds::password_changed(&app, &session.dir);
                // Success, or an error part-way (disk full...). Either way
                // the header on disk is the truth now: reopen with it.
                // (rekey_with_held_options already ran recovery under the held lock.)
                if locked {
                    // User pressed Lock: tear down now while we still
                    // hold the OS lock, then drop it.
                    end_current_session(&app, DrainOps::No);
                    drop(vault_lock);
                } else {
                    match reopen_key(&session.dir, password.as_bytes()) {
                        Ok(key) => {
                            start_session(&app, session.dir.clone(), key, vault_lock, DrainOps::No)?
                        }
                        Err(e) => {
                            *guard(&session.lock) = Some(vault_lock);
                            return Err(e);
                        }
                    }
                }
                match other {
                    Ok(report) => Ok(RekeyResult {
                        reencrypted: report.reencrypted,
                        cancelled: false,
                        locked,
                    }),
                    // Keep the cause's code (disk full, permission...) and
                    // its advice, and say that the vault is safe.
                    Err(e) => {
                        let mut err = AppError::of(e);
                        err.message = format!(
                            "The rekey stopped. The vault is safe: it is either unchanged or \
                             fully switched to the new key. Cause: {}",
                            err.message
                        );
                        Err(err)
                    }
                }
            }
        }
    })
    .await
}

/// Reads the (possibly new) header and unlocks it. Does not take the
/// vault lock: the caller already holds it.
fn reopen_key(dir: &Path, password: &[u8]) -> Result<pyxis_core::vault::VaultKey, AppError> {
    let header = store::read_header(dir).map_err(AppError::of)?;
    pyxis_core::vault::unlock(&header, password).map_err(|_| {
        AppError::with(
            pyxis_core::problem::Problem::VaultChanged,
            "Couldn't reopen the vault after the rekey.",
        )
    })
}

// ---- Drag and drop -------------------------------------------------------------

/// Sent to the page as the "file-drop" event. Counts only, never paths.
#[derive(Serialize, Clone)]
struct DropNotice {
    /// "enter" (show the overlay), "leave" (hide it) or "drop".
    phase: &'static str,
    /// How many items are being dragged/were dropped.
    count: usize,
    /// False when locked (or rekeying): the drop is ignored.
    accepted: bool,
}

/// Called by `run()` for every drag-and-drop event on the window.
///
/// The OS hands the dropped paths to Rust. We keep them in `AppState` and
/// tell the page only "N items were dropped". The page then calls
/// `import_dropped(prefix)`; it can't add or change a path.
///
/// (Tauri itself also sends the paths to the page as `tauri://drag-drop`.
/// That's harmless here: they're paths of files YOU just dragged, and the
/// page has no command that would accept a path.)
pub(crate) fn on_drag_drop(app: &AppHandle, event: &DragDropEvent) {
    let state = app.state::<AppState>();
    let accepted = current_session(app).is_some() && !state.rekeying.load(Ordering::SeqCst);
    let (phase, count) = match event {
        // No paths = not files from the OS. That's what an INTERNAL drag
        // (moving a file onto a folder inside the browser) can look like on
        // some platforms: it must never start an import, so it's ignored
        // here, and the page handles it itself (browser.js).
        DragDropEvent::Enter { paths, .. } | DragDropEvent::Drop { paths, .. }
            if paths.is_empty() =>
        {
            return;
        }
        DragDropEvent::Enter { paths, .. } => ("enter", paths.len()),
        DragDropEvent::Drop { paths, .. } => {
            // Keep the paths only if we can actually import them now.
            *guard(&state.dropped) = accepted.then(|| (Instant::now(), paths.clone()));
            ("drop", paths.len())
        }
        DragDropEvent::Leave => ("leave", 0),
        // "Over" fires on every mouse move: nothing to tell the page. The
        // enum is `#[non_exhaustive]`, so `_` also covers future kinds.
        _ => return,
    };
    let _ = app.emit(
        "file-drop",
        DropNotice {
            phase,
            count,
            accepted,
        },
    );
}

/// Imports what was just dropped into the vault folder `prefix`, through
/// the same pipeline (progress, Cancel, index update, and the optional
/// "delete originals" confirmation) as "Add files…".
#[tauri::command]
pub(crate) async fn import_dropped(
    app: AppHandle,
    prefix: String,
    wipe: Option<bool>,
    delete: Option<bool>,
) -> Result<AddResult, AppError> {
    crate::Platform::CURRENT.check(crate::Feature::DropImport)?;
    import::check_prefix(&prefix)?;
    ensure_not_rekeying(&app)?;
    if current_session(&app).is_none() {
        return Err(AppError::locked());
    }
    // `take` empties the slot: each drop is imported at most once.
    let dropped = guard(&app.state::<AppState>().dropped).take();
    let paths: Vec<PathBuf> = match dropped {
        Some((when, paths)) if when.elapsed() < DROP_VALID_FOR => paths,
        _ => return Err("Nothing to import (drop the files again).".into()),
    };
    // Walking dropped folders can take a moment: worker thread.
    let plan = blocking(move || Ok(import::plan_dropped(&paths, &prefix)?)).await?;
    crate::start_import(app, plan, wipe.unwrap_or(false), delete.unwrap_or(false)).await
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn free_space_is_reported_on_unix() {
        let dir = tempfile::tempdir().unwrap();
        assert!(free_space(dir.path()).is_some_and(|free| free > 0));
    }
}
