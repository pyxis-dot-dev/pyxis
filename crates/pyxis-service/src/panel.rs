//! Everything behind the Settings panel (gear button), plus drag and drop:
//!
//! * settings: read / change / "forget the remembered folder" (config.rs);
//! * "About / Security notes": app version, license, and facts about the
//!   open vault (algorithm, Argon2 settings, index);
//! * change password (pyxis-core's `change_password`);
//! * rekey (pyxis-core's `rekey`), with progress and the cancel rule;
//! * drag and drop onto the window.

use crate::AppError;
use crate::list_lock::{self, ListState};
use crate::providers::EventSink;
use crate::vault_list::VaultList;
use crate::{
    AddResult, AppService, DROP_VALID_FOR, DrainOps, Progress, config, guard, import, rw_write,
};
use pyxis_core::rekey::{self, RekeyError, RekeyObserver};
use pyxis_core::store;
use pyxis_core::vault::VaultError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use zeroize::Zeroizing;

// ---- Settings ----------------------------------------------------------------

/// The remembered vault, as the start screen shows it.
#[derive(Serialize)]
pub struct LastVault {
    /// The full folder path (shown small, so you can see WHICH vault).
    pub path: String,
    /// Just the folder's own name, for the "Unlock <name>" button.
    pub name: String,
}

/// What the UI gets from `get_settings`. Same as the file, plus a few
/// facts the UI needs to draw the panel. No secrets anywhere.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsView {
    pub auto_lock_minutes: u32,
    pub lock_when_hidden: bool,
    /// On by default on a TV, off elsewhere.
    pub playback_keeps_unlocked: bool,
    /// See `AppService::set_remote_cache_limit`, which changes it.
    pub remote_cache_limit: Option<u64>,
    pub remember_last_vault: bool,
    pub last_vault: Option<LastVault>,
    /// Pre-tick "Delete originals after import" (off by default).
    pub wipe_after_import: bool,
    /// "ask" (default) or "auto": what to do when a container write needs
    /// more reserved space.
    pub container_grow: config::ContainerGrow,
    /// Android: the plain delete (off by default). Left out while off, so a
    /// computer's UI sees the same settings as before.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub delete_after_import: bool,
    /// "Delete" skips the trash (off by default).
    pub delete_for_good: bool,
    /// The choices for the auto-lock menu (minutes, 0 = off).
    pub auto_lock_choices: Vec<u32>,
    /// Appearance: follow OS brightness, or pin dark/light.
    pub theme_mode: config::ThemeModePref,
    /// Appearance: the dark surface palette.
    pub dark_surface: config::DarkSurface,
    /// Appearance: the light surface palette.
    pub light_surface: config::LightSurface,
    /// Appearance: the curated accent preset.
    pub accent_preset: config::AccentPreset,
    /// Appearance: a validated `#RRGGBB` overriding the preset, if any.
    pub custom_accent_hex: Option<String>,
    /// Appearance: UI spacing density.
    pub ui_density: config::UiDensity,
    /// Appearance: text scaling preference.
    pub text_scale: config::TextScale,
    /// Appearance: minimize route/Hero/fade transitions.
    pub reduced_motion: bool,
    /// A calm note if the settings file couldn't be used or saved.
    pub notice: Option<String>,
}

/// The settings the UI may change. Unknown fields are refused.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettingsInput {
    pub auto_lock_minutes: u32,
    pub lock_when_hidden: bool,
    pub playback_keeps_unlocked: bool,
    pub remember_last_vault: bool,
    /// Optional so an older caller can still save the other settings.
    #[serde(default)]
    pub wipe_after_import: Option<bool>,
    /// "ask" or "auto". Optional so an older caller can still save.
    #[serde(default)]
    pub container_grow: Option<String>,
    /// Android: the plain delete. Optional, like the two above.
    #[serde(default)]
    pub delete_after_import: Option<bool>,
    #[serde(default)]
    pub delete_for_good: Option<bool>,
    /// Appearance fields. All optional so older callers keep working; a
    /// missing field leaves the stored value untouched.
    #[serde(default)]
    pub theme_mode: Option<String>,
    #[serde(default)]
    pub dark_surface: Option<String>,
    #[serde(default)]
    pub light_surface: Option<String>,
    #[serde(default)]
    pub accent_preset: Option<String>,
    /// Special: `None` leaves the stored value untouched, `Some("")` clears
    /// it back to the preset, and `Some("#RRGGBB")` sets a custom color.
    #[serde(default)]
    pub custom_accent_hex: Option<String>,
    #[serde(default)]
    pub ui_density: Option<String>,
    #[serde(default)]
    pub text_scale: Option<String>,
    #[serde(default)]
    pub reduced_motion: Option<bool>,
}

// ---- About / security notes --------------------------------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub version: &'static str,
    /// Short git commit, from build.rs (`PYXIS_GIT_SHA`).
    pub git: &'static str,
    pub license: &'static str,
    /// The shared minimum (pyxis_core::MIN_PASSWORD_CHARS), so the UI's
    /// hints say the same number Rust enforces.
    pub min_password_chars: usize,
    /// Where settings.json is (shown in About, for transparency).
    pub config_file: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultDetails {
    pub folder: String,
    pub algorithm: &'static str,
    pub kdf_memory_kib: u32,
    pub kdf_iterations: u32,
    pub kdf_parallelism: u32,
    /// "Low", "Balanced", "High", "Paranoid", or None for other numbers.
    pub strength: Option<&'static str>,
    pub reserved_bytes: Option<u64>,
    pub page_count: Option<u32>,
    pub free_pages: Option<u32>,
    pub page_size: Option<u32>,
    pub next_page_count: Option<u32>,
    pub next_reserved_bytes: Option<u64>,
    /// Of a vault for a synced folder, which has no reserved size.
    pub synced: Option<crate::synced::SyncedDetails>,
    pub has_recovery_key: bool,
    pub requires_keyfile: bool,
    pub master_key_locked: bool,
    /// Missing if this vault can't have repair data.
    pub protection: Option<crate::protect::ProtectionView>,
}

// ---- Vault size and free space (for the rekey hints) ---------------------------

#[derive(Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VaultSize {
    /// The container's reserved size, or of all files of a vault for a
    /// synced folder.
    pub bytes: u64,
    /// How many entries it holds.
    pub files: usize,
    /// Free space for this user on the vault's disk, if the OS tells us
    /// (Unix only; `None` on Windows or on error).
    pub free_bytes: Option<u64>,
}

/// Free space on the disk that holds `dir`, for this user (what `df` shows
/// as "Avail"). `statvfs` is the standard Unix call for that.
#[cfg(unix)]
pub fn free_space(dir: &Path) -> Option<u64> {
    let stats = rustix::fs::statvfs(dir).ok()?;
    stats.f_bavail.checked_mul(stats.f_frsize)
}

#[cfg(not(unix))]
pub fn free_space(_dir: &Path) -> Option<u64> {
    None
}

// ---- Rekey ------------------------------------------------------------------------

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RekeyResult {
    pub reencrypted: usize,
    /// Cancel was pressed before the commit: nothing changed.
    pub cancelled: bool,
    /// The vault was locked while the rekey ran (it still finished or
    /// rolled back safely; there's just no session to reopen).
    pub locked: bool,
}

/// Lowers the "rekey running" flag when the rekey ends, however it ends
/// (success, error, or even a panic).
struct RekeyRunning<'a>(&'a AppService);

impl Drop for RekeyRunning<'_> {
    fn drop(&mut self) {
        self.0.rekeying.store(false, Ordering::SeqCst);
        // The app was sent to the background during the rekey: lock now.
        if self.0.lock_after_rekey.swap(false, Ordering::SeqCst) {
            #[cfg(any(target_os = "android", target_os = "ios"))]
            self.0.lock_now_in_background();
        }
    }
}

struct SinkObserver<'a> {
    events: &'a dyn EventSink,
    cancel: &'a AtomicBool,
    closed: &'a AtomicBool,
    committed: bool,
    last_sent: u64,
}

impl SinkObserver<'_> {
    fn send(&self, label: &str, done: u64, total: u64) {
        self.events.progress(Progress {
            label: label.into(),
            done,
            total,
            cancellable: !self.committed,
            unit: crate::ProgressUnit::Bytes,
        });
    }
}

impl RekeyObserver for SinkObserver<'_> {
    fn progress(&mut self, done: u64, total: u64) {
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

/// Reads the (possibly new) header and unlocks it. Does not take the
/// vault lock: the caller already holds it.
fn reopen_key(
    dir: &Path,
    password: &[u8],
    keyfile_digest: Option<&[u8; 32]>,
) -> Result<pyxis_core::vault::VaultKey, AppError> {
    let header = store::read_header(dir).map_err(AppError::of)?;
    pyxis_core::vault::unlock_with_keyfile(&header, password, keyfile_digest).map_err(|_| {
        AppError::with(
            pyxis_core::problem::Problem::VaultChanged,
            "Couldn't reopen the vault after the rekey.",
        )
    })
}

// ---- Drag and drop -------------------------------------------------------------

/// Shell-agnostic drag-and-drop event.
pub enum DragDropKind {
    Enter(Vec<PathBuf>),
    Drop(Vec<PathBuf>),
    Leave,
}

/// Sent to the UI as the "file-drop" event. Counts only, never paths.
#[derive(Serialize, Clone, Debug)]
pub struct DropNotice {
    /// "enter" (show the overlay), "leave" (hide it) or "drop".
    pub phase: &'static str,
    /// How many items are being dragged/were dropped.
    pub count: usize,
    /// False when locked (or rekeying): the drop is ignored.
    pub accepted: bool,
}

impl AppService {
    /// Refuses while a rekey is running.
    pub fn ensure_not_rekeying(&self) -> Result<(), AppError> {
        if self.rekeying.load(Ordering::SeqCst) {
            Err(AppError::with(
                pyxis_core::problem::Problem::Busy,
                "A rekey is running.",
            ))
        } else {
            Ok(())
        }
    }

    /// After a successful unlock/create: remember the folder (if that setting
    /// is on) and save the settings file.
    pub fn remember_vault(&self, dir: &Path) {
        let changed = {
            let list_it = self.belongs_on_the_list(dir);
            let mut s = guard(&self.settings);
            let last = s.remember(dir);
            let known = list_it && s.remember_known(dir);
            last || known
        };
        if changed {
            self.save_settings_file();
        }
    }

    /// Saves the settings file now (after a change made elsewhere).
    pub fn save_settings_now(&self) {
        self.save_settings_file();
    }

    /// Writes the current settings to settings.json (if we have a folder).
    fn save_settings_file(&self) -> Option<String> {
        match self.write_settings() {
            Ok(()) => None,
            Err(e) => {
                eprintln!("pyxis: couldn't save the settings: {}", e.kind());
                Some("Couldn't save the settings file; they apply until you quit.".into())
            }
        }
    }

    /// Loads the settings at start-up from `PlatformPathsProvider::app_config_dir`.
    pub fn load_settings(&self) {
        let Ok(dir) = self.providers.paths.app_config_dir() else {
            *guard(&self.settings_note) = config::LoadNote::Unreadable;
            return;
        };
        let (mut settings, note) = config::load(&dir);
        if matches!(
            note,
            config::LoadNote::Unreadable | config::LoadNote::NewerVersion
        ) {
            eprintln!("pyxis: settings file not usable ({note:?}); using defaults");
        }
        self.load_list(&dir, &mut settings);
        // Older versions had only the last vault on a computer. The next one
        // that is opened must not take its place.
        if let Some(last) = settings.list.last_vault_path()
            && !settings
                .list
                .known_vaults
                .iter()
                .any(|p| Path::new(p) == last)
            && self.belongs_on_the_list(&last)
        {
            settings.remember_known(&last);
        }
        *guard(&self.settings) = settings;
        *guard(&self.settings_note) = note;
        *guard(&self.config_dir) = Some(dir);
    }

    fn settings_view(&self, notice: Option<String>) -> SettingsView {
        let s = guard(&self.settings).clone();
        let notice = notice.or_else(|| match *guard(&self.settings_note) {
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
            playback_keeps_unlocked: if self.device.tv {
                !s.lock_while_playing
            } else {
                s.playback_keeps_unlocked
            },
            remote_cache_limit: s.remote_cache_limit,
            remember_last_vault: s.remember_last_vault,
            wipe_after_import: s.wipe_after_import,
            container_grow: s.container_grow,
            delete_after_import: s.delete_after_import
                && self.device.allows(crate::Feature::DeleteOriginals),
            delete_for_good: s.delete_for_good,
            last_vault: s.list.last_vault_path().map(|p| LastVault {
                name: self
                    .remote_name(&p)
                    .or_else(|| Some(p.file_name()?.to_string_lossy().into_owned()))
                    .unwrap_or_else(|| p.display().to_string()),
                path: p.display().to_string(),
            }),
            auto_lock_choices: config::AUTO_LOCK_CHOICES.to_vec(),
            theme_mode: s.theme_mode,
            dark_surface: s.dark_surface,
            light_surface: s.light_surface,
            accent_preset: s.accent_preset,
            custom_accent_hex: s.custom_accent_hex,
            ui_density: s.ui_density,
            text_scale: s.text_scale,
            reduced_motion: s.reduced_motion,
            notice,
        }
    }

    pub fn get_settings(&self) -> SettingsView {
        self.settings_view(None)
    }

    /// Saves new settings. Switching "remember" off also forgets the folder.
    ///
    /// Every optional field is parsed and validated BEFORE the stored
    /// settings are touched: a bad value must fail the whole call without
    /// leaving a half-applied in-memory state behind.
    pub fn save_settings(&self, settings: SettingsInput) -> Result<SettingsView, AppError> {
        if !config::Settings::valid_auto_lock(settings.auto_lock_minutes) {
            return Err("That auto-lock time isn't one of the choices.".into());
        }
        if !settings.remember_last_vault && self.list_state() == ListState::Locked {
            return Err(list_lock::list_is_locked());
        }
        if settings.delete_after_import == Some(true) {
            self.check_feature(crate::Feature::DeleteOriginals)?;
        }
        let wipe = settings
            .wipe_after_import
            .map(|wipe| self.device.effective_wipe(wipe));
        let container_grow = match settings.container_grow.as_deref() {
            Some(text) => Some(
                config::ContainerGrow::parse(text)
                    .ok_or("That container growth setting isn't one of the choices.")?,
            ),
            None => None,
        };
        let theme_mode = match settings.theme_mode.as_deref() {
            Some(text) => Some(
                config::ThemeModePref::parse(text)
                    .ok_or("That theme mode isn't one of the choices.")?,
            ),
            None => None,
        };
        let dark_surface = match settings.dark_surface.as_deref() {
            Some(text) => Some(
                config::DarkSurface::parse(text)
                    .ok_or("That dark surface isn't one of the choices.")?,
            ),
            None => None,
        };
        let light_surface = match settings.light_surface.as_deref() {
            Some(text) => Some(
                config::LightSurface::parse(text)
                    .ok_or("That light surface isn't one of the choices.")?,
            ),
            None => None,
        };
        let accent_preset = match settings.accent_preset.as_deref() {
            Some(text) => Some(
                config::AccentPreset::parse(text)
                    .ok_or("That accent preset isn't one of the choices.")?,
            ),
            None => None,
        };
        // `None` leaves it alone; an empty string clears it; anything else
        // must be a valid #RRGGBB.
        let custom_accent_hex = match settings.custom_accent_hex.as_deref() {
            Some("") => Some(None),
            Some(text) => Some(Some(
                config::sanitize_hex_color(text)
                    .ok_or("That custom accent isn't a #RRGGBB color.")?,
            )),
            None => None,
        };
        let ui_density = match settings.ui_density.as_deref() {
            Some(text) => Some(
                config::UiDensity::parse(text)
                    .ok_or("That UI density isn't one of the choices.")?,
            ),
            None => None,
        };
        let text_scale = match settings.text_scale.as_deref() {
            Some(text) => Some(
                config::TextScale::parse(text).ok_or("That text size isn't one of the choices.")?,
            ),
            None => None,
        };
        {
            let mut s = guard(&self.settings);
            s.auto_lock_minutes = settings.auto_lock_minutes;
            s.lock_when_hidden = settings.lock_when_hidden;
            if self.device.tv {
                s.lock_while_playing = !settings.playback_keeps_unlocked;
            } else {
                s.playback_keeps_unlocked = settings.playback_keeps_unlocked;
            }
            s.remember_last_vault = settings.remember_last_vault;
            if let Some(wipe) = wipe {
                s.wipe_after_import = wipe;
            }
            if let Some(grow) = container_grow {
                s.container_grow = grow;
            }
            if let Some(delete) = settings.delete_after_import {
                s.delete_after_import = delete;
            }
            if let Some(for_good) = settings.delete_for_good {
                s.delete_for_good = for_good;
            }
            if let Some(mode) = theme_mode {
                s.theme_mode = mode;
            }
            if let Some(surface) = dark_surface {
                s.dark_surface = surface;
            }
            if let Some(surface) = light_surface {
                s.light_surface = surface;
            }
            if let Some(preset) = accent_preset {
                s.accent_preset = preset;
            }
            if let Some(hex) = custom_accent_hex {
                s.custom_accent_hex = hex;
            }
            if let Some(density) = ui_density {
                s.ui_density = density;
            }
            if let Some(scale) = text_scale {
                s.text_scale = scale;
            }
            if let Some(reduced) = settings.reduced_motion {
                s.reduced_motion = reduced;
            }
            if !s.remember_last_vault && !s.list.closed {
                s.list = VaultList::default();
            }
            let auto = s.container_grow == config::ContainerGrow::Auto;
            drop(s);
            self.apply_container_grow_setting(auto);
        }
        let mut notice = self.save_settings_file();
        // Nothing is remembered, so there is nothing to lock.
        if !settings.remember_last_vault && self.list_state() == ListState::Unlocked {
            self.disable_list_lock()?;
            notice = None;
        }
        Ok(self.settings_view(notice))
    }

    /// Facts about the app.
    pub fn app_info(
        &self,
        version: &'static str,
        git: &'static str,
        license: &'static str,
    ) -> AppInfo {
        let dir = guard(&self.config_dir).clone();
        AppInfo {
            version,
            git,
            license,
            min_password_chars: pyxis_core::MIN_PASSWORD_CHARS,
            config_file: dir.map(|d| d.join(config::CONFIG_FILE).display().to_string()),
        }
    }

    /// Facts about the open vault for "About / Security notes".
    pub fn vault_details(&self) -> Result<VaultDetails, AppError> {
        self.ensure_not_rekeying()?;
        self.with_session(|session| {
            let header = store::read_header(&session.dir).map_err(AppError::of)?;
            let kdf = header.kdf().map_err(AppError::of)?;
            let cap = session.capacity_status();
            let (algorithm, master_key_locked) =
                session.with_key(|k| Ok((k.algorithm().display_name(), k.is_memory_locked())))?;
            Ok(VaultDetails {
                folder: match &session.remote {
                    Some(remote) => remote.name().to_owned(),
                    None => session.dir.display().to_string(),
                },
                algorithm,
                kdf_memory_kib: kdf.mem_kib,
                kdf_iterations: kdf.iterations,
                kdf_parallelism: kdf.parallelism,
                strength: pyxis_core::kdf::Strength::of(&kdf).map(|s| s.label()),
                reserved_bytes: cap.as_ref().map(|c| c.reserved_bytes),
                page_count: cap.as_ref().map(|c| c.page_count),
                free_pages: cap.as_ref().map(|c| c.free_pages),
                page_size: cap.as_ref().map(|c| c.page_size),
                next_page_count: cap.as_ref().and_then(|c| c.next_page_count),
                next_reserved_bytes: cap.as_ref().and_then(|c| c.next_reserved_bytes),
                synced: session.synced_details()?,
                has_recovery_key: header.has_recovery_key(),
                requires_keyfile: header.requires_keyfile(),
                master_key_locked,
                protection: session.protection_view(),
            })
        })
    }

    pub fn grow_container(
        &self,
        page_count: Option<u32>,
    ) -> Result<crate::contain::CapacityStatus, AppError> {
        self.ensure_not_rekeying()?;
        self.with_session(|session| session.container_grow(page_count))
    }

    pub fn container_compaction_plan(
        &self,
    ) -> Result<Option<crate::contain::CompactionPlanDto>, AppError> {
        self.ensure_not_rekeying()?;
        self.with_session(|session| session.container_compaction_plan())
    }

    pub fn compact_container(&self) -> Result<Option<crate::contain::CompactionPlanDto>, AppError> {
        self.ensure_not_rekeying()?;
        self.with_session(|session| session.container_compact())
    }

    pub fn vault_size(&self) -> Result<VaultSize, AppError> {
        self.ensure_not_rekeying()?;
        self.with_session(|session| {
            let bytes = match session.synced_details()? {
                Some(synced) => synced.total_bytes,
                None => {
                    let cap = session.capacity_status().ok_or_else(|| {
                        AppError::from("Couldn't read this container's reserved capacity.")
                    })?;
                    cap.reserved_bytes
                }
            };
            let files = session.container_list()?.len();
            Ok(VaultSize {
                bytes,
                files,
                free_bytes: free_space(&session.dir),
            })
        })
    }

    /// Changes the open vault's password.
    pub fn change_password(
        &self,
        current_password: Zeroizing<String>,
        new_password: Zeroizing<String>,
        strength: Option<String>,
    ) -> Result<(), AppError> {
        let strength = match strength {
            Some(name) => Some(crate::strength::parse_strength(Some(&name))?),
            None => None,
        };
        self.ensure_not_rekeying()?;
        if !pyxis_core::new_password_ok(new_password.as_bytes()) {
            return Err(AppError::of(VaultError::PasswordTooShort));
        }
        if *current_password == *new_password {
            return Err("The new password is the same as the current one.".into());
        }
        self.with_checked_session(|session| {
            let new_header = session
                .container_change_password(
                    current_password.as_bytes(),
                    new_password.as_bytes(),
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
            session.header_rewritten(new_header.to_bytes());
            self.quick_on_password_changed(&session.dir);
            Ok(())
        })
    }

    /// Gives the vault a new master key and re-encrypts everything.
    pub fn rekey_vault(&self, password: Zeroizing<String>) -> Result<RekeyResult, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        session.require_mutable()?;
        if session.is_synced() {
            return Err(AppError::with(
                pyxis_core::problem::Problem::InvalidInput,
                "A vault for a synced folder can't get a new master key yet.",
            ));
        }
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        self.rekeying.store(true, Ordering::SeqCst);
        let _running = RekeyRunning(self);
        let _writers_done = rw_write(&self.session_ops);
        // Letting go of the container below would lose the version open here
        // if a sync app has replaced the file.
        session.check_container_file()?;
        guard(&session.thumbs).clear();

        let vault_lock = session.take_lock().ok_or_else(|| {
            AppError::with(
                pyxis_core::problem::Problem::Busy,
                "This vault's lock was already released.",
            )
        })?;
        session.release_container();

        let mut observer = SinkObserver {
            events: self.providers.events.as_ref(),
            cancel: &cancel,
            closed: &session.closed,
            committed: false,
            last_sent: 0,
        };
        observer.send("Rekey: checking the password…", 0, 1);
        let active_kf = session.current_keyfile_digest();
        let rekey_opts = rekey::RekeyOptions {
            keyfile_digest: active_kf.clone(),
            ..rekey::RekeyOptions::default()
        };
        let outcome = rekey::rekey_with_held_options(
            &vault_lock,
            &session.dir,
            password.as_bytes(),
            &rekey_opts,
            &mut observer,
        );
        let locked = session.closed.load(Ordering::SeqCst);
        match outcome {
            Err(e @ RekeyError::Vault(VaultError::WrongPasswordOrCorrupted)) => {
                self.resume_session(&session, vault_lock)?;
                let mut err = AppError::of(e);
                err.hint = format!("{} Nothing was changed.", err.hint);
                Err(err)
            }
            Err(RekeyError::Cancelled) => {
                self.resume_session(&session, vault_lock)?;
                Ok(RekeyResult {
                    cancelled: true,
                    locked,
                    ..RekeyResult::default()
                })
            }
            other => {
                self.quick_on_password_changed(&session.dir);
                if locked {
                    self.end_current_session(DrainOps::No);
                    drop(vault_lock);
                } else {
                    match reopen_key(&session.dir, password.as_bytes(), active_kf.as_deref()) {
                        Ok(key) => self.start_session_with_keyfile(
                            session.dir.clone(),
                            key,
                            active_kf,
                            vault_lock,
                            DrainOps::No,
                        )?,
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
                    Err(e @ RekeyError::ChangedOnDisk) => {
                        let mut err = AppError::of(e);
                        err.hint = "The version that replaced it is open now. Your sync app may \
                                    have kept the other one as a conflict copy."
                            .into();
                        Err(err)
                    }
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
    }

    /// Carries on with `session` after a rekey that changed nothing. Does
    /// nothing more than give the lock back if the vault was locked meanwhile.
    fn resume_session(
        &self,
        session: &crate::Session,
        lock: store::VaultLock,
    ) -> Result<(), AppError> {
        let opened = if session.closed.load(Ordering::SeqCst) {
            Ok(())
        } else {
            session.reopen_container(&lock)
        };
        *guard(&session.lock) = Some(lock);
        opened?;
        self.configure_container(session);
        Ok(())
    }

    /// Handles an OS drag-and-drop event from the shell.
    pub fn on_drag_drop(&self, event: DragDropKind) {
        let accepted = self.current_session().is_some() && !self.rekeying.load(Ordering::SeqCst);
        let (phase, count) = match event {
            DragDropKind::Enter(paths) | DragDropKind::Drop(paths) if paths.is_empty() => return,
            DragDropKind::Enter(paths) => ("enter", paths.len()),
            DragDropKind::Drop(paths) => {
                *guard(&self.dropped) = accepted.then(|| (Instant::now(), paths.clone()));
                ("drop", paths.len())
            }
            DragDropKind::Leave => ("leave", 0),
        };
        self.providers.events.file_drop(DropNotice {
            phase,
            count,
            accepted,
        });
    }

    /// Imports what was just dropped into `prefix`.
    pub fn import_dropped(
        &self,
        prefix: String,
        wipe: Option<bool>,
        delete: Option<bool>,
    ) -> Result<AddResult, AppError> {
        self.check_feature(crate::Feature::DropImport)?;
        import::check_prefix(&prefix)?;
        self.ensure_not_rekeying()?;
        self.session_to_change()?;
        // Before the files are taken, so that they can be dropped again.
        let _operation = self.begin_operation()?;
        let dropped = guard(&self.dropped).take();
        let paths: Vec<PathBuf> = match dropped {
            Some((when, paths)) if when.elapsed() < DROP_VALID_FOR => paths,
            _ => return Err("Nothing to import (drop the files again).".into()),
        };
        let plan = import::plan_dropped(&paths, &prefix)?;
        self.start_import(plan, wipe.unwrap_or(false), delete.unwrap_or(false))
    }

    /// Measures Balanced once (cached for this run) and returns preset estimates.
    pub fn kdf_benchmark(&self) -> Result<Vec<crate::strength::Estimate>, AppError> {
        let cached = *guard(&self.benchmark);
        let measured = match cached {
            Some(d) => d,
            None => {
                let d = crate::strength::measure_balanced()?;
                *guard(&self.benchmark) = Some(d);
                d
            }
        };
        Ok(crate::strength::estimates(measured))
    }

    /// Helper: returns an `Arc` to the event sink.
    pub fn events(&self) -> Arc<dyn EventSink> {
        self.providers.events.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::{HostProviders, StaticPathsProvider};
    use pyxis_core::container::Container;
    use pyxis_core::vault::Algorithm;

    fn unlocked_panel_service() -> (tempfile::TempDir, Arc<AppService>) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("cfg");
        let vault_dir = dir.path().join("vault");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::create_dir_all(&vault_dir).unwrap();
        let (_h, key, lock, container) = Container::create_for_tests(
            &vault_dir,
            b"current-pass-123",
            Algorithm::DEFAULT,
            1024,
            16,
        )
        .unwrap();
        let providers = HostProviders {
            paths: Arc::new(StaticPathsProvider {
                config_dir: Some(cfg.clone()),
                data_dir: Some(cfg),
            }),
            ..HostProviders::default()
        };
        let svc = AppService::new(providers);
        let session = Arc::new(crate::Session::new(vault_dir, key, lock, container));
        *crate::guard(&svc.session) = Some(session);
        (dir, svc)
    }

    #[cfg(unix)]
    #[test]
    fn free_space_is_reported_on_unix() {
        let dir = tempfile::tempdir().unwrap();
        assert!(free_space(dir.path()).is_some_and(|free| free > 0));
    }

    #[test]
    fn change_password_enforces_length_distinctness_and_current_password() {
        let (_dir, svc) = unlocked_panel_service();
        let short = svc
            .change_password(
                Zeroizing::new("current-pass-123".into()),
                Zeroizing::new("short".into()),
                None,
            )
            .unwrap_err();
        assert_eq!(short.code, "invalid-input");
        let same = svc
            .change_password(
                Zeroizing::new("current-pass-123".into()),
                Zeroizing::new("current-pass-123".into()),
                None,
            )
            .unwrap_err();
        assert!(same.message.contains("same"), "{}", same.message);
        let wrong = svc
            .change_password(
                Zeroizing::new("wrong-pass-123".into()),
                Zeroizing::new("new-valid-pass-123".into()),
                None,
            )
            .unwrap_err();
        assert_eq!(wrong.code, "wrong-password");
    }

    #[test]
    fn a_film_keeps_a_tv_unlocked_unless_the_user_says_otherwise() {
        let dir = tempfile::tempdir().unwrap();
        let start = |tv| {
            let providers = HostProviders {
                paths: Arc::new(StaticPathsProvider {
                    config_dir: Some(dir.path().to_path_buf()),
                    data_dir: Some(dir.path().to_path_buf()),
                }),
                ..HostProviders::default()
            };
            let svc = AppService::new_restricted(providers, false, tv);
            svc.load_settings();
            svc
        };
        let save = |svc: &AppService, keeps| {
            let input = serde_json::json!({
                "autoLockMinutes": 15,
                "lockWhenHidden": false,
                "playbackKeepsUnlocked": keeps,
                "rememberLastVault": true,
            });
            svc.save_settings(serde_json::from_value(input).unwrap())
                .unwrap();
        };
        assert!(!start(false).get_settings().playback_keeps_unlocked);
        assert!(start(true).get_settings().playback_keeps_unlocked);

        // What an older version wrote on a TV was nobody's choice.
        let old = r#"{"version": 1, "playbackKeepsUnlocked": false}"#;
        std::fs::write(dir.path().join("settings.json"), old).unwrap();
        assert!(start(true).get_settings().playback_keeps_unlocked);

        save(&start(true), false);
        assert!(!start(true).get_settings().playback_keeps_unlocked);
        save(&start(true), true);
        assert!(start(true).get_settings().playback_keeps_unlocked);
        // The same file on a computer still says what it said.
        assert!(!start(false).get_settings().playback_keeps_unlocked);
    }

    #[test]
    fn save_settings_rejects_invalid_auto_lock_and_android_only_delete_on_desktop() {
        let (_dir, svc) = unlocked_panel_service();
        let bad_lock = SettingsInput {
            auto_lock_minutes: 999,
            lock_when_hidden: false,
            playback_keeps_unlocked: true,
            remember_last_vault: false,
            wipe_after_import: None,
            delete_after_import: None,
            delete_for_good: None,
            container_grow: None,
            theme_mode: None,
            dark_surface: None,
            light_surface: None,
            accent_preset: None,
            custom_accent_hex: None,
            ui_density: None,
            text_scale: None,
            reduced_motion: None,
        };
        assert!(svc.save_settings(bad_lock).is_err());

        #[cfg(not(target_os = "android"))]
        {
            let android_only = SettingsInput {
                auto_lock_minutes: 5,
                lock_when_hidden: false,
                playback_keeps_unlocked: true,
                remember_last_vault: false,
                wipe_after_import: None,
                delete_after_import: Some(true),
                delete_for_good: None,
                container_grow: None,
                theme_mode: None,
                dark_surface: None,
                light_surface: None,
                accent_preset: None,
                custom_accent_hex: None,
                ui_density: None,
                text_scale: None,
                reduced_motion: None,
            };
            let err = svc
                .save_settings(android_only)
                .err()
                .expect("desktop must refuse Android-only delete_after_import");
            assert_eq!(err.code, "not-on-this-device");
        }
    }

    #[test]
    fn save_settings_persists_appearance_and_special_custom_hex_semantics() {
        let (_dir, svc) = unlocked_panel_service();
        let input =
            |custom: Option<&str>, theme: Option<&str>, accent: Option<&str>| SettingsInput {
                auto_lock_minutes: 5,
                lock_when_hidden: false,
                playback_keeps_unlocked: true,
                remember_last_vault: false,
                wipe_after_import: None,
                delete_after_import: None,
                delete_for_good: None,
                container_grow: None,
                theme_mode: theme.map(str::to_owned),
                dark_surface: Some("graphite".into()),
                light_surface: Some("paper".into()),
                accent_preset: accent.map(str::to_owned),
                custom_accent_hex: custom.map(str::to_owned),
                ui_density: Some("compact".into()),
                text_scale: Some("large".into()),
                reduced_motion: Some(true),
            };

        let view = svc
            .save_settings(input(Some("#00ff00"), Some("system"), Some("teal")))
            .unwrap();
        assert_eq!(view.theme_mode, config::ThemeModePref::System);
        assert_eq!(view.dark_surface, config::DarkSurface::Graphite);
        assert_eq!(view.light_surface, config::LightSurface::Paper);
        assert_eq!(view.accent_preset, config::AccentPreset::Teal);
        assert_eq!(view.custom_accent_hex.as_deref(), Some("#00FF00"));
        assert_eq!(view.ui_density, config::UiDensity::Compact);
        assert_eq!(view.text_scale, config::TextScale::Large);
        assert!(view.reduced_motion);

        // A bad value fails the WHOLE call: nothing is half-applied. (The
        // input also carries a valid different theme mode and accent preset;
        // before the validate-then-mutate rework those were already applied
        // when the custom hex failed.)
        assert!(
            svc.save_settings(input(Some("red"), Some("dark"), Some("rose")))
                .is_err()
        );
        let unchanged = svc.get_settings();
        assert_eq!(unchanged.theme_mode, config::ThemeModePref::System);
        assert_eq!(unchanged.dark_surface, config::DarkSurface::Graphite);
        assert_eq!(unchanged.accent_preset, config::AccentPreset::Teal);
        assert_eq!(unchanged.custom_accent_hex.as_deref(), Some("#00FF00"));
        assert_eq!(unchanged.ui_density, config::UiDensity::Compact);

        // `None` leaves the custom color untouched...
        let view = svc.save_settings(input(None, None, None)).unwrap();
        assert_eq!(view.custom_accent_hex.as_deref(), Some("#00FF00"));
        assert_eq!(view.theme_mode, config::ThemeModePref::System);
        assert_eq!(view.accent_preset, config::AccentPreset::Teal);

        // ...and an empty string clears it back to the preset.
        let view = svc.save_settings(input(Some(""), None, None)).unwrap();
        assert_eq!(view.custom_accent_hex, None);

        // Bad values are refused cleanly.
        assert!(svc.save_settings(input(Some("red"), None, None)).is_err());
        assert!(svc.save_settings(input(None, Some("sepia"), None)).is_err());
        assert!(
            svc.save_settings(input(None, None, Some("chartreuse")))
                .is_err()
        );
    }

    #[test]
    fn import_dropped_is_single_use_and_rejects_second_call() {
        let (dir, svc) = unlocked_panel_service();
        let sample = dir.path().join("hello.txt");
        std::fs::write(&sample, b"hello world").unwrap();
        svc.on_drag_drop(DragDropKind::Drop(vec![sample]));
        let first = svc
            .import_dropped(String::new(), Some(false), Some(false))
            .unwrap();
        assert_eq!(first.added, 1);
        // The dropped slot was consumed via `.take()`; a replay must be refused.
        let second = svc
            .import_dropped(String::new(), Some(false), Some(false))
            .err()
            .expect("second import_dropped must fail");
        assert!(
            second.message.contains("Nothing to import"),
            "{}",
            second.message
        );
    }
}
