//! Public `flutter_rust_bridge` v2 API surface for Pyxis.
//!
//! Security invariants:
//! - Master keys, file keys, `Session`, and `Container` handles stay strictly
//!   inside the opaque [`PyxisHandle`]; keys NEVER cross into Dart.
//! - Images and thumbnails are returned as raw in-memory bytes ([`MediaBytes`])
//!   with zero plaintext temporary files written to disk.
//! - Every potentially slow operation runs off the Dart UI isolate via
//!   `flutter_rust_bridge`'s worker pool.
//! - `flutter_rust_bridge` delivers user-entered secrets (`password`,
//!   `recovery_key`) as plain `String`/`Option<String>`; every entry point
//!   here wraps them in `Zeroizing` immediately before calling `AppService`.

use crate::dto::{
    FfiAddResult, FfiAppInfo, FfiArchiveInspection, FfiCapacityStatus, FfiCheckResult,
    FfiCheckView, FfiCleanupDetails, FfiCompactionPlan, FfiCopyDest, FfiCreateArchiveRequest,
    FfiCreateArchiveResult, FfiDeleteResult, FfiDirectProfile, FfiDirectTestResult,
    FfiDiscExtractRequest, FfiDiscExtractResult, FfiDiscFolder, FfiDiscInfo, FfiEntryInfo,
    FfiEntryList, FfiError, FfiEstimate, FfiExportResult, FfiExtractRequest, FfiExtractResult,
    FfiFolderInfo, FfiFoundDates, FfiItemRef, FfiMainThreadLag, FfiMergeCopy, FfiMergeDecision,
    FfiMergePreview, FfiMoveResult, FfiOpRequest, FfiOpResult, FfiPdfOpenResult, FfiPdfSearchHit,
    FfiPlatformInfo, FfiQuickPolicy, FfiQuickPolicyChange, FfiQuickStatus, FfiRekeyResult,
    FfiRemoteDetails, FfiSalvageView, FfiSaveResult, FfiSettingsInput, FfiSettingsView,
    FfiStrengthChoices, FfiSyncStatus, FfiTagChange, FfiTrashItem, FfiTrashResult, FfiUndoItem,
    FfiVaultDetails, FfiVaultInfo, FfiVaultList, FfiVaultSize, MediaBytes, PyxisEvent,
};
use crate::frb_generated::StreamSink;
use crate::mpv_stream;
use crate::providers::{FfiEventSink, build_providers};
use flutter_rust_bridge::frb;
use pyxis_core::problem::Problem;
use pyxis_core::vault::Layout;
use pyxis_service::panel::DragDropKind;
use pyxis_service::{AppError, AppService, DrainOps};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
#[cfg(any(target_os = "android", target_os = "ios"))]
use std::time::Instant;
use zeroize::Zeroizing;

/// Opaque Rust handle owning the [`AppService`] and all secret session state.
#[frb(opaque)]
pub struct PyxisHandle {
    service: Arc<AppService>,
    events: Arc<FfiEventSink>,
    mpv_reg_id: u64,
}

impl Drop for PyxisHandle {
    fn drop(&mut self) {
        mpv_stream::unregister_service(self.mpv_reg_id);
    }
}

/// Initializes the Rust backend, loads settings, and returns an opaque handle.
///
/// On Android, pass the app-private files directory for both `config_dir` and
/// `data_dir` (e.g. `context.filesDir`). On desktop, pass `None` to use the
/// standard OS config/data folders (`dev.pyxis.app`).
#[frb(sync)]
pub fn create_app(config_dir: Option<String>, data_dir: Option<String>) -> PyxisHandle {
    let events = Arc::new(FfiEventSink::default());
    let providers = build_providers(
        events.clone(),
        config_dir.map(PathBuf::from),
        data_dir.map(PathBuf::from),
    );
    let service = AppService::new(providers);
    service.load_settings();
    let mpv_reg_id = mpv_stream::register_service(&service);
    PyxisHandle {
        service,
        events,
        mpv_reg_id,
    }
}

/// Returns the Argon2 strength presets without running any benchmark.
#[frb(sync)]
pub fn kdf_presets() -> FfiStrengthChoices {
    pyxis_service::strength::kdf_presets().into()
}

impl PyxisHandle {
    /// Subscribes Flutter to outbound Rust events (progress, background lock,
    /// drag-and-drop notices, Android share-sheet notifications).
    pub fn subscribe_events(&self, sink: StreamSink<PyxisEvent>) {
        self.events.set_sink(sink);
    }

    // ---- Lifecycle & diagnostics -------------------------------------------

    /// Called by Flutter when the app enters background / paused state.
    pub fn on_app_paused(&self) {
        self.service.watchdog.event("app paused".into());
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let started = Instant::now();
            self.service.lock_in_background();
            self.service.watchdog.event(format!(
                "background lock took {}ms",
                started.elapsed().as_millis()
            ));
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            self.events.emit(PyxisEvent::WindowHidden);
        }
    }

    /// Called by Flutter when the app returns to foreground.
    pub fn on_app_resumed(&self) -> u64 {
        self.service.watchdog.event("app resumed".into());
        self.service.resume_remote();
        let waiting = self.service.pull_shared();
        if waiting > 0 {
            self.events.emit(PyxisEvent::SharedWaiting {
                count: waiting as u64,
            });
        }
        waiting as u64
    }

    /// Called by desktop shell when the window is minimized/hidden.
    #[frb(sync)]
    pub fn on_window_hidden(&self) {
        self.events.emit(PyxisEvent::WindowHidden);
    }

    /// Feeds OS drag-and-drop events (`"enter"`, `"drop"`, `"leave"`).
    #[frb(sync)]
    pub fn on_drag_drop(&self, kind: String, paths: Vec<String>) {
        let paths: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
        let event = match kind.as_str() {
            "enter" => DragDropKind::Enter(paths),
            "drop" => DragDropKind::Drop(paths),
            "leave" => DragDropKind::Leave,
            _ => return,
        };
        self.service.on_drag_drop(event);
    }

    /// Records a UI main-thread watchdog measurement (in milliseconds).
    #[frb(sync)]
    pub fn record_watchdog_probe(&self, delay_ms: u64) {
        self.service
            .watchdog
            .finished(Duration::from_millis(delay_ms));
    }

    /// Returns and resets accumulated main-thread lag & lifecycle events.
    pub fn diag_ping(&self) -> FfiMainThreadLag {
        self.service.diag_ping().into()
    }

    /// Cleanly locks the vault, stops the loopback video server, and drops the event sink.
    pub fn shutdown(&self) {
        mpv_stream::unregister_service(self.mpv_reg_id);
        let ending = self.service.begin_end_session();
        self.service.forget_picked_folder();
        ending.finish(&self.service, DrainOps::Yes);
        self.service.stop_video_server();
        self.events.clear_sink();
    }

    #[cfg(test)]
    pub(crate) fn mpv_registry_id(&self) -> u64 {
        self.mpv_reg_id
    }

    #[cfg(test)]
    pub(crate) fn open_test_vault(&self, dir: &std::path::Path, page_size: u32, pages: u32) {
        let (_h, _key, lock, container) = pyxis_core::container::Container::create_for_tests(
            dir,
            b"ffi-test-pass-123",
            pyxis_core::vault::Algorithm::DEFAULT,
            page_size,
            pages,
        )
        .unwrap();
        drop(container);
        drop(lock);
        self.select_folder_path(dir.to_string_lossy().into_owned())
            .unwrap();
        self.unlock("ffi-test-pass-123".into()).unwrap();
    }

    /// Registers the in-memory `pyxis://` custom stream protocol on a `libmpv`
    /// instance (`mpv_stream_cb_add_ro`). Decrypted chunks flow straight from
    /// `pyxis-core` into `libmpv` RAM with zero temp files and zero sockets.
    #[frb(sync)]
    pub fn attach_mpv_stream_protocol(
        &self,
        mpv_handle_addr: u64,
        add_ro_fn_addr: u64,
    ) -> Result<(), FfiError> {
        mpv_stream::attach_protocol(self.mpv_reg_id, mpv_handle_addr, add_ro_fn_addr)
    }

    // ---- Platform, folders & vaults ----------------------------------------

    #[frb(sync)]
    pub fn platform_info(&self) -> FfiPlatformInfo {
        self.service.platform_info().into()
    }

    pub fn pick_folder(&self) -> Result<Option<FfiFolderInfo>, FfiError> {
        self.service
            .pick_folder()
            .map(|o| o.map(Into::into))
            .map_err(Into::into)
    }

    pub fn pick_vault(&self) -> Result<Option<FfiFolderInfo>, FfiError> {
        self.service
            .pick_vault()
            .map(|o| o.map(Into::into))
            .map_err(Into::into)
    }

    /// Selects a vault directory directly by path (for tests, CLI args, or custom pickers).
    pub fn select_folder_path(&self, path: String) -> Result<FfiFolderInfo, FfiError> {
        self.service
            .set_pending_folder(PathBuf::from(path))
            .map(Into::into)
            .map_err(Into::into)
    }

    /// The start screen's list of vaults. It never says why a vault can't be
    /// reached, only that it is missing now.
    pub fn list_vaults(&self) -> Result<FfiVaultList, FfiError> {
        self.service
            .list_vaults()
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Picks a vault on the list, to be unlocked next. Like everywhere here,
    /// `id` is what `list_vaults` says.
    pub fn open_known_vault(&self, id: String) -> Result<FfiFolderInfo, FfiError> {
        self.service
            .open_known_vault(id)
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Lets the user choose a vault, and puts it on the list. Returns its id,
    /// or `None` if none was chosen.
    pub fn add_existing_vault(&self) -> Result<Option<String>, FfiError> {
        self.service.add_existing_vault().map_err(Into::into)
    }

    /// The same with what was dropped on the window. Only on a computer.
    pub fn add_vault_path(&self, path: String) -> Result<String, FfiError> {
        self.service.add_vault_path(path).map_err(Into::into)
    }

    /// Takes a vault off the list. For one in another app, this also deletes
    /// what is on this device of it.
    pub fn forget_vault(&self, id: String) -> Result<(), FfiError> {
        self.service.forget_vault(&id).map_err(Into::into)
    }

    pub fn forget_all_vaults(&self) -> Result<(), FfiError> {
        self.service.forget_all_vaults().map_err(Into::into)
    }

    /// Lets the user say where a missing vault is now. Returns its new id.
    pub fn locate_vault(&self, id: String) -> Result<Option<String>, FfiError> {
        self.service.locate_vault(&id).map_err(Into::into)
    }

    pub fn pin_vault(&self, id: String, pinned: bool) -> Result<(), FfiError> {
        self.service.pin_vault(&id, pinned).map_err(Into::into)
    }

    /// What the list calls a vault. Empty: the name of its folder again.
    pub fn set_vault_label(&self, id: String, label: String) -> Result<(), FfiError> {
        self.service
            .set_vault_label(&id, &label)
            .map_err(Into::into)
    }

    /// Deletes a vault for good. `folder_name` is what the user typed to
    /// confirm it. Returns whether its folder is gone too.
    pub fn delete_vault(&self, id: String, folder_name: String) -> Result<bool, FfiError> {
        self.service
            .delete_vault(&id, &folder_name)
            .map_err(Into::into)
    }

    /// Gives the list of vaults a password. It stays open for now.
    pub fn list_lock_enable(&self, password: String) -> Result<(), FfiError> {
        self.service
            .enable_list_lock(Zeroizing::new(password))
            .map_err(Into::into)
    }

    pub fn list_lock_unlock(&self, password: String) -> Result<(), FfiError> {
        self.service
            .unlock_list(Zeroizing::new(password))
            .map_err(Into::into)
    }

    /// Locks the list, if it has a password.
    pub fn list_lock_now(&self) {
        self.service.lock_list();
    }

    pub fn list_lock_change_password(&self, old: String, new: String) -> Result<(), FfiError> {
        self.service
            .change_list_password(Zeroizing::new(old), Zeroizing::new(new))
            .map_err(Into::into)
    }

    pub fn list_lock_disable(&self) -> Result<(), FfiError> {
        self.service.disable_list_lock().map_err(Into::into)
    }

    /// For a forgotten password: an empty list without one.
    pub fn list_lock_reset(&self) -> Result<(), FfiError> {
        self.service.reset_list().map_err(Into::into)
    }

    /// Quick unlock for the list of vaults.
    pub fn list_quick_status(&self) -> Result<FfiQuickStatus, FfiError> {
        self.service
            .list_quick_status()
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Android: a fingerprint opens the locked list from now on.
    pub fn list_quick_enable(&self, password: String) -> Result<(), FfiError> {
        self.service
            .list_quick_enable(Zeroizing::new(password))
            .map_err(Into::into)
    }

    pub fn list_quick_unlock(&self) -> Result<(), FfiError> {
        self.service.list_quick_unlock().map_err(Into::into)
    }

    pub fn list_quick_disable(&self) -> Result<(), FfiError> {
        self.service.list_quick_disable().map_err(Into::into)
    }

    /// Whether locking a vault also locks the list.
    pub fn list_lock_set_with_vault(&self, enabled: bool) -> Result<(), FfiError> {
        self.service
            .set_lock_list_with_vault(enabled)
            .map_err(Into::into)
    }

    /// Android: lets the user choose a vault for a synced folder that another
    /// app has, such as one for a server. It can be changed if that app lets
    /// Pyxis make files there.
    pub fn pick_remote_vault(&self) -> Result<Option<FfiFolderInfo>, FfiError> {
        self.service
            .pick_remote_vault()
            .map(|o| o.map(Into::into))
            .map_err(Into::into)
    }

    /// Looks what other devices have saved in the open vault since then.
    pub fn refresh_remote(&self) -> Result<(), FfiError> {
        self.service.refresh_remote().map_err(Into::into)
    }

    /// `None` if the open vault is not in another app.
    pub fn remote_details(&self) -> Result<Option<FfiRemoteDetails>, FfiError> {
        self.service
            .remote_details()
            .map(|o| o.map(Into::into))
            .map_err(Into::into)
    }

    /// Deletes what is on this device of the open vault.
    pub fn clear_remote_cache(&self) -> Result<(), FfiError> {
        self.service.clear_remote_cache().map_err(Into::into)
    }

    /// How much of each vault on a server is kept on this device, encrypted, in
    /// bytes (`Some(0)` = nothing). It is saved, and what is over it is deleted.
    pub fn set_remote_cache_limit(&self, limit_bytes: Option<u64>) -> Result<(), FfiError> {
        self.service
            .set_remote_cache_limit(limit_bytes)
            .map_err(Into::into)
    }

    /// What is on this device of all vaults on servers, encrypted.
    pub fn remote_cached_bytes(&self) -> Result<u64, FfiError> {
        self.service.remote_cached_bytes().map_err(Into::into)
    }

    /// Deletes that. No vault has to be open.
    pub fn clear_all_remote_caches(&self) -> Result<(), FfiError> {
        self.service.clear_all_remote_caches().map_err(Into::into)
    }

    /// Lists saved direct remote vault profiles (Android TV).
    pub fn direct_remote_list(&self) -> Result<Vec<FfiDirectProfile>, FfiError> {
        self.service
            .direct_remote_list()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    /// Tests connectivity, host key pinning, and vault presence for a direct remote profile.
    pub fn direct_remote_test(
        &self,
        profile: FfiDirectProfile,
        credential: Option<String>,
    ) -> Result<FfiDirectTestResult, FfiError> {
        let credential = credential.map(Zeroizing::new);
        let profile = profile.try_into()?;
        self.service
            .direct_remote_test(profile, credential)
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Saves a direct remote vault profile (and optionally wraps its transport credential).
    pub fn direct_remote_save(
        &self,
        profile: FfiDirectProfile,
        credential: Option<String>,
    ) -> Result<FfiDirectProfile, FfiError> {
        let credential = credential.map(Zeroizing::new);
        let profile = profile.try_into()?;
        self.service
            .direct_remote_save(profile, credential)
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Deletes a saved direct remote vault profile, its mirror/cache, and any Keystore alias.
    pub fn direct_remote_delete(&self, profile_id: String) -> Result<(), FfiError> {
        self.service
            .direct_remote_delete(&profile_id)
            .map_err(Into::into)
    }

    /// Switches a saved profile between `saved_keystore` and `ask_every_time`.
    pub fn direct_remote_set_credential_mode(
        &self,
        profile_id: String,
        mode: String,
        credential: Option<String>,
    ) -> Result<FfiDirectProfile, FfiError> {
        let credential = credential.map(Zeroizing::new);
        let mode = crate::dto::parse_direct_credential_mode(&mode)?;
        self.service
            .direct_remote_set_credential_mode(&profile_id, mode, credential)
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Whether a saved profile comes first in the list.
    pub fn direct_remote_set_pinned(
        &self,
        profile_id: String,
        pinned: bool,
    ) -> Result<FfiDirectProfile, FfiError> {
        self.service
            .direct_remote_set_pinned(&profile_id, pinned)
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Syncs a direct remote vault mirror and selects it as the pending vault for `unlock`.
    pub fn direct_remote_select(
        &self,
        profile_id: String,
        server_credential: Option<String>,
    ) -> Result<FfiFolderInfo, FfiError> {
        let server_credential = server_credential.map(Zeroizing::new);
        self.service
            .direct_remote_select(&profile_id, server_credential)
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Generates an Ed25519 SSH keypair inside Rust, stages the private key in
    /// RAM for `profile_id`, and returns ONLY the OpenSSH public key line.
    pub fn direct_remote_generate_ssh_key(&self, profile_id: String) -> Result<String, FfiError> {
        self.service
            .direct_remote_generate_ssh_key(&profile_id)
            .map_err(Into::into)
    }

    /// Loads an OpenSSH/PEM private key from a local (e.g. USB) path in Rust,
    /// stages it in RAM for `profile_id`, and returns a non-secret summary.
    pub fn direct_remote_stage_ssh_key_file(
        &self,
        profile_id: String,
        path: String,
        passphrase: Option<String>,
    ) -> Result<String, FfiError> {
        let passphrase = passphrase.map(Zeroizing::new);
        self.service
            .direct_remote_stage_ssh_key_file(&profile_id, std::path::Path::new(&path), passphrase)
            .map_err(Into::into)
    }

    /// Discards any unsaved RAM-staged SSH key or credential for `profile_id`.
    #[frb(sync)]
    pub fn direct_remote_discard_staged_credential(&self, profile_id: String) {
        self.service
            .direct_remote_discard_staged_credential(&profile_id);
    }

    /// Everything that waits for the other app fails now. Called before
    /// `lock` and `on_app_paused`, which else would have to wait for a free
    /// worker thread.
    #[frb(sync)]
    pub fn interrupt_remote(&self) {
        self.service.interrupt_remote();
    }

    /// Lets the user choose a folder, and moves a vault on the list there.
    pub fn move_vault(&self, id: String) -> Result<Option<FfiMoveResult>, FfiError> {
        self.service
            .move_vault(id)
            .map(|o| o.map(Into::into))
            .map_err(Into::into)
    }

    pub fn mobile_choose_vault(
        &self,
        name: String,
        create: bool,
        place: Option<String>,
    ) -> Result<FfiFolderInfo, FfiError> {
        self.service
            .mobile_choose_vault(name, create, place)
            .map(Into::into)
            .map_err(Into::into)
    }

    // ---- Auth & session ----------------------------------------------------

    pub fn create_vault(
        &self,
        password: String,
        algorithm: Option<String>,
        strength: Option<String>,
        page_size: Option<u32>,
        page_count: Option<u32>,
    ) -> Result<(), FfiError> {
        let password = Zeroizing::new(password);
        self.service
            .create_vault(password, algorithm, strength, page_size, page_count)
            .map_err(Into::into)
    }

    /// Makes a vault for a synced folder: many files that never change. With
    /// `hide_used` its size does not say how much is in it. With `large` it
    /// can have 4 TiB instead of 1, but every save writes 4 MiB or more.
    pub fn create_synced_vault(
        &self,
        password: String,
        algorithm: Option<String>,
        strength: Option<String>,
        hide_used: bool,
        large: bool,
    ) -> Result<(), FfiError> {
        let password = Zeroizing::new(password);
        self.service
            .create_synced_vault(password, algorithm, strength, hide_used, large)
            .map_err(Into::into)
    }

    pub fn unlock(&self, password: String) -> Result<(), FfiError> {
        let password = Zeroizing::new(password);
        self.service.unlock(password).map_err(Into::into)
    }

    /// Opens the pending local vault (e.g. USB drive on Android TV) strictly
    /// read-only without creating `.pyxis.lock` or writing to the volume.
    pub fn unlock_readonly(&self, password: String) -> Result<(), FfiError> {
        let password = Zeroizing::new(password);
        self.service.unlock_readonly(password).map_err(Into::into)
    }

    /// pyxisOS (F9): check the password against the read-only vault folder
    /// picked with `select_folder_path`; nothing is written there.
    pub fn verify_password_readonly(&self, password: String) -> Result<(), FfiError> {
        let password = Zeroizing::new(password);
        self.service
            .verify_password_readonly(password)
            .map_err(Into::into)
    }

    /// pyxisOS (F9): open the writable exposure of the vault just verified.
    pub fn unlock_verified(&self, writable_path: String) -> Result<(), FfiError> {
        self.service
            .unlock_verified(PathBuf::from(writable_path))
            .map_err(Into::into)
    }

    /// pyxisOS (F9): drop a verified key that will not be used.
    #[frb(sync)]
    pub fn forget_verified(&self) {
        self.service.forget_verified();
    }

    pub fn lock(&self) {
        let ending = self.service.begin_end_session();
        self.service.forget_picked_folder();
        ending.finish(&self.service, DrainOps::Yes);
    }

    #[frb(sync)]
    pub fn cancel_operation(&self) {
        self.service.cancel_operation();
    }

    /// Whether a long operation goes on, which the progress bar is for.
    #[frb(sync)]
    pub fn is_operation_running(&self) -> bool {
        self.service.is_operation_running()
    }

    pub fn vault_info(&self) -> Result<FfiVaultInfo, FfiError> {
        self.service
            .vault_info()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn list_entries(&self) -> Result<FfiEntryList, FfiError> {
        self.service
            .list_entries()
            .map(Into::into)
            .map_err(Into::into)
    }

    // ---- Media (raw bytes in RAM; zero temp files) & video -----------------

    /// Decrypts (or retrieves from bounded RAM cache) a thumbnail as raw bytes.
    pub fn get_thumbnail(&self, id: String) -> Result<MediaBytes, FfiError> {
        let reply = self.service.answer_protocol(&format!("/thumb/{id}"), None);
        media_reply_to_bytes(reply)
    }

    /// Decrypts a full image as raw bytes for Flutter `MemoryImage`.
    pub fn get_image(&self, id: String) -> Result<MediaBytes, FfiError> {
        let reply = self.service.answer_protocol(&format!("/full/{id}"), None);
        media_reply_to_bytes(reply)
    }

    /// Returns the authenticated loopback base URL (`http://127.0.0.1:<port>/v/<token>`)
    /// for `media_kit` video playback (Phase 3 Step 3a parity; superseded by
    /// `mpv_stream_cb_add_ro` in Step 3b).
    pub fn video_source(&self) -> Result<Option<String>, FfiError> {
        self.service
            .loopback_video_base_url()
            .map(Some)
            .map_err(Into::into)
    }

    pub fn video_problem(&self, id: String) -> Result<Option<String>, FfiError> {
        self.service
            .video_problem(&id)
            .map(|o| o.map(str::to_owned))
            .map_err(Into::into)
    }

    pub fn save_video_thumb(&self, id: String, bytes: Vec<u8>) -> Result<(), FfiError> {
        self.service
            .save_video_thumb(&id, bytes)
            .map_err(Into::into)
    }

    pub fn save_picture_thumb(&self, id: String, bytes: Vec<u8>) -> Result<(), FfiError> {
        self.service
            .save_picture_thumb(&id, bytes)
            .map_err(Into::into)
    }

    pub fn generate_video_thumb(&self, id: String) -> Result<bool, FfiError> {
        self.service.generate_video_thumb(&id).map_err(Into::into)
    }

    // ---- Import, share inbox & export --------------------------------------

    pub fn add_files(
        &self,
        prefix: String,
        wipe: Option<bool>,
        delete: Option<bool>,
    ) -> Result<FfiAddResult, FfiError> {
        self.service
            .add_files(prefix, wipe, delete)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn add_folder(
        &self,
        prefix: String,
        wipe: Option<bool>,
        delete: Option<bool>,
    ) -> Result<FfiAddResult, FfiError> {
        self.service
            .add_folder(prefix, wipe, delete)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn import_dropped(
        &self,
        prefix: String,
        wipe: Option<bool>,
        delete: Option<bool>,
    ) -> Result<FfiAddResult, FfiError> {
        self.service
            .import_dropped(prefix, wipe, delete)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn confirm_container_grow(&self, token: String) -> Result<FfiAddResult, FfiError> {
        self.service
            .confirm_container_grow(token)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn empty_trash_and_import(&self, token: String) -> Result<FfiAddResult, FfiError> {
        self.service
            .empty_trash_and_import(token)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn confirm_import(
        &self,
        token: String,
        wipe: bool,
        delete: Option<bool>,
    ) -> Result<FfiAddResult, FfiError> {
        self.service
            .confirm_import(token, wipe, delete)
            .map(Into::into)
            .map_err(Into::into)
    }

    #[frb(sync)]
    pub fn discard_import(&self, token: String) {
        self.service.discard_import(&token);
    }

    pub fn shared_waiting(&self) -> u64 {
        self.service.shared_waiting() as u64
    }

    pub fn import_shared(
        &self,
        prefix: String,
        delete: Option<bool>,
    ) -> Result<FfiAddResult, FfiError> {
        self.service
            .import_shared(prefix, delete)
            .map(Into::into)
            .map_err(Into::into)
    }

    #[frb(sync)]
    pub fn discard_shared(&self) {
        self.service.discard_shared();
    }

    pub fn export_entry(&self, id: String) -> Result<Option<String>, FfiError> {
        self.service.export_entry(&id).map_err(Into::into)
    }

    pub fn save_to_device(
        &self,
        items: Vec<FfiItemRef>,
    ) -> Result<Option<FfiSaveResult>, FfiError> {
        self.service
            .save_to_device(items.into_iter().map(Into::into).collect())
            .map(|o| o.map(Into::into))
            .map_err(Into::into)
    }

    // ---- File manager & tags -----------------------------------------------

    pub fn fm_check(&self, request: FfiOpRequest) -> Result<FfiCheckResult, FfiError> {
        self.service
            .fm_check(request.into())
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn fm_apply(
        &self,
        request: FfiOpRequest,
        decisions: Option<HashMap<String, String>>,
    ) -> Result<FfiOpResult, FfiError> {
        self.service
            .fm_apply(request.into(), decisions)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn fm_undo(&self, items: Vec<FfiUndoItem>) -> Result<FfiOpResult, FfiError> {
        self.service
            .fm_undo(items.into_iter().map(Into::into).collect())
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn fm_mkdir(&self, path: String) -> Result<String, FfiError> {
        self.service.fm_mkdir(path).map_err(Into::into)
    }

    pub fn fm_delete(&self, items: Vec<FfiItemRef>) -> Result<FfiDeleteResult, FfiError> {
        self.service
            .fm_delete(items.into_iter().map(Into::into).collect())
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn fm_trash(&self, items: Vec<FfiItemRef>) -> Result<FfiTrashResult, FfiError> {
        self.service
            .fm_trash(items.into_iter().map(Into::into).collect())
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn trash_list(&self) -> Result<Vec<FfiTrashItem>, FfiError> {
        let items = self.service.trash_list()?;
        Ok(items.into_iter().map(Into::into).collect())
    }

    /// Says how many files are back.
    pub fn trash_restore(&self, ids: Vec<String>) -> Result<u64, FfiError> {
        Ok(self.service.trash_restore(ids)? as u64)
    }

    pub fn trash_delete(&self, ids: Vec<String>) -> Result<(), FfiError> {
        self.service.trash_delete(ids).map_err(Into::into)
    }

    pub fn fm_export(&self, items: Vec<FfiItemRef>) -> Result<Option<FfiExportResult>, FfiError> {
        self.service
            .fm_export(items.into_iter().map(Into::into).collect())
            .map(|o| o.map(Into::into))
            .map_err(Into::into)
    }

    // ---- In-vault archives (ZIP / 7z / RAR) --------------------------------

    pub fn inspect_archive(
        &self,
        entry_id: String,
        password: Option<String>,
    ) -> Result<FfiArchiveInspection, FfiError> {
        self.service
            .inspect_archive(entry_id, password.map(zeroize::Zeroizing::new))
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn extract_archive(
        &self,
        request: FfiExtractRequest,
    ) -> Result<FfiExtractResult, FfiError> {
        self.service
            .extract_archive(request.into())
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn create_archive(
        &self,
        request: FfiCreateArchiveRequest,
    ) -> Result<FfiCreateArchiveResult, FfiError> {
        self.service
            .create_archive(request.into())
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn tags_add(&self, items: Vec<FfiItemRef>, tag: String) -> Result<FfiTagChange, FfiError> {
        self.service
            .tags_add(items.into_iter().map(Into::into).collect(), tag)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn tags_remove(
        &self,
        items: Vec<FfiItemRef>,
        tag: String,
    ) -> Result<FfiTagChange, FfiError> {
        self.service
            .tags_remove(items.into_iter().map(Into::into).collect(), tag)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn tags_rename(&self, from: String, to: String) -> Result<FfiTagChange, FfiError> {
        self.service
            .tags_rename(from, to)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn tags_delete(&self, tag: String) -> Result<FfiTagChange, FfiError> {
        self.service
            .tags_delete(tag)
            .map(Into::into)
            .map_err(Into::into)
    }

    // ---- Settings, container maintenance & security ------------------------

    #[frb(sync)]
    pub fn get_settings(&self) -> FfiSettingsView {
        self.service.get_settings().into()
    }

    pub fn save_settings(&self, settings: FfiSettingsInput) -> Result<FfiSettingsView, FfiError> {
        self.service
            .save_settings(settings.into())
            .map(Into::into)
            .map_err(Into::into)
    }

    #[frb(sync)]
    pub fn app_info(&self) -> FfiAppInfo {
        self.service
            .app_info(
                env!("CARGO_PKG_VERSION"),
                env!("PYXIS_GIT_SHA"),
                env!("CARGO_PKG_LICENSE"),
            )
            .into()
    }

    pub fn vault_size(&self) -> Result<FfiVaultSize, FfiError> {
        self.service
            .vault_size()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn vault_details(&self) -> Result<FfiVaultDetails, FfiError> {
        self.service
            .vault_details()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn grow_container(&self, page_count: Option<u32>) -> Result<FfiCapacityStatus, FfiError> {
        self.service
            .grow_container(page_count)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn container_compaction_plan(&self) -> Result<Option<FfiCompactionPlan>, FfiError> {
        self.service
            .container_compaction_plan()
            .map(|o| o.map(Into::into))
            .map_err(Into::into)
    }

    pub fn compact_container(&self) -> Result<Option<FfiCompactionPlan>, FfiError> {
        self.service
            .compact_container()
            .map(|o| o.map(Into::into))
            .map_err(Into::into)
    }

    pub fn check_container(&self) -> Result<FfiCheckView, FfiError> {
        self.service
            .check_container()
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Keeps the version of the vault that is open here as a new vault next
    /// to this one (or in a picked folder: `choose_place`, computers only),
    /// after another program replaced the vault's files. Returns the new
    /// folder, `None` when the folder picker was cancelled.
    pub fn save_open_version(&self, choose_place: bool) -> Result<Option<String>, FfiError> {
        self.service
            .save_open_version(choose_place)
            .map_err(Into::into)
    }

    /// Copies everything in the open vault into a new one at `dest`: for a
    /// synced folder (`hide_used`: padded, `large`: for up to 4 TiB), or with
    /// a single file. Same password and keyfile, a new master key, no recovery
    /// key. The open vault is not changed. `dest` is a folder, or the path that
    /// `copy_dest_from_name` gave.
    pub fn convert_vault(
        &self,
        dest: String,
        password: String,
        to_synced: bool,
        hide_used: bool,
        large: bool,
    ) -> Result<(), FfiError> {
        let password = Zeroizing::new(password);
        let layout = if to_synced {
            Layout::Packs { hide_used }
        } else {
            Layout::SingleFile
        };
        self.service
            .convert_vault(dest, password, layout, large)
            .map_err(Into::into)
    }

    /// What a sync app still has to bring to the open vault. `None` if it is
    /// not one for a synced folder.
    pub fn sync_status(&self) -> Result<Option<FfiSyncStatus>, FfiError> {
        let status = self.service.sync_status()?;
        Ok(status.map(Into::into))
    }

    /// What `clean_up` would do. `None` if there is nothing to gain, or if the
    /// vault is not one for a synced folder.
    pub fn cleanup_details(&self) -> Result<Option<FfiCleanupDetails>, FfiError> {
        let details = self.service.cleanup_details()?;
        Ok(details.map(Into::into))
    }

    /// Makes the open vault as small as it can be, and deletes everything it
    /// does not need. All devices should have synced before. Saved changes that
    /// could not be read for a month are only deleted with `drop_unread`.
    pub fn clean_up(&self, drop_unread: bool) -> Result<(), FfiError> {
        self.service.clean_up(drop_unread).map_err(Into::into)
    }

    // ---- Merging another copy of the vault ---------------------------------

    /// The copies of the open vault next to it: conflict copies a sync app
    /// left in its folder, and vault folders with the same key.
    pub fn merge_copies(&self) -> Result<Vec<FfiMergeCopy>, FfiError> {
        let copies = self.service.merge_copies()?;
        Ok(copies.into_iter().map(Into::into).collect())
    }

    /// Lets the user pick another vault folder to merge (computers only).
    /// `None` when the picker was cancelled.
    pub fn pick_merge_folder(&self) -> Result<Option<FfiMergeCopy>, FfiError> {
        let picked = self.service.pick_merge_folder()?;
        Ok(picked.map(Into::into))
    }

    /// Lets the user choose the keyfile of the other vault. Returns its name,
    /// or `None` when the picker was cancelled.
    pub fn pick_merge_keyfile(&self) -> Result<Option<String>, FfiError> {
        self.service.pick_merge_keyfile().map_err(Into::into)
    }

    /// Opens a copy read-only and says what merging it would do.
    pub fn open_merge(
        &self,
        path: String,
        password: Option<String>,
    ) -> Result<FfiMergePreview, FfiError> {
        let password = password.map(Zeroizing::new);
        self.service
            .open_merge(&path, password)
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Does what the last `open_merge` said, in one save. `grow`: the vault
    /// may grow for it (else the error is `container-needs-growth`).
    pub fn run_merge(&self, decision: FfiMergeDecision, grow: bool) -> Result<(), FfiError> {
        self.service
            .run_merge(&decision.into(), grow)
            .map_err(Into::into)
    }

    /// Lets go of the other copy and its key.
    pub fn close_merge(&self) {
        self.service.close_merge();
    }

    pub fn pick_recover_dest(&self) -> Result<Option<String>, FfiError> {
        self.service.pick_recover_dest().map_err(Into::into)
    }

    /// Android: the path for a recovered vault called `name`, kept where
    /// `place` says (`app`, `default`, or `pick`, as for a new vault).
    /// `None` when the folder picker was cancelled.
    pub fn recover_dest_from_name(
        &self,
        name: String,
        place: Option<String>,
    ) -> Result<Option<String>, FfiError> {
        self.service
            .recover_dest_from_name(&name, place)
            .map_err(Into::into)
    }

    /// Android: where a copy of the open vault goes that is called `name`,
    /// kept where `place` says (`app`, `default`, or `pick`). One for a synced
    /// folder can also go to a folder of another app. `None` when the folder
    /// picker was cancelled.
    pub fn copy_dest_from_name(
        &self,
        name: String,
        place: Option<String>,
        to_synced: bool,
    ) -> Result<Option<FfiCopyDest>, FfiError> {
        let dest = (self.service).copy_dest_from_name(&name, place, to_synced)?;
        Ok(dest.map(Into::into))
    }

    pub fn recover_container(
        &self,
        dest: String,
        password: String,
        include_partial: bool,
    ) -> Result<FfiSalvageView, FfiError> {
        let password = Zeroizing::new(password);
        self.service
            .recover_container(dest, password, include_partial)
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Recovers a (possibly read-only) container vault at `source` into an
    /// existing, empty directory `dest` without writing outside `dest` or
    /// taking `.pyxis.lock` on `source`. Does not carry over keyfile 2FA,
    /// recovery key slots, or `pyxisos-phrase/`.
    pub fn recover_container_into_dir(
        &self,
        source: String,
        dest: String,
        source_password: String,
        dest_password: String,
        include_partial: bool,
    ) -> Result<FfiSalvageView, FfiError> {
        let source_password = Zeroizing::new(source_password);
        let dest_password = Zeroizing::new(dest_password);
        self.service
            .recover_container_into_dir(
                source,
                dest,
                source_password,
                dest_password,
                include_partial,
            )
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn change_password(
        &self,
        current_password: String,
        new_password: String,
        strength: Option<String>,
    ) -> Result<(), FfiError> {
        let current_password = Zeroizing::new(current_password);
        let new_password = Zeroizing::new(new_password);
        self.service
            .change_password(current_password, new_password, strength)
            .map_err(Into::into)
    }

    pub fn rekey_vault(&self, password: String) -> Result<FfiRekeyResult, FfiError> {
        let password = Zeroizing::new(password);
        self.service
            .rekey_vault(password)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn kdf_benchmark(&self) -> Result<Vec<FfiEstimate>, FfiError> {
        self.service
            .kdf_benchmark()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    // ---- Android biometric quick unlock ------------------------------------

    pub fn quick_status(&self) -> Result<FfiQuickStatus, FfiError> {
        self.service
            .quick_status()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn quick_unlock(&self) -> Result<(), FfiError> {
        self.service.quick_unlock().map_err(Into::into)
    }

    pub fn quick_enable(
        &self,
        password: String,
        preset: Option<String>,
        policy: Option<FfiQuickPolicy>,
        auto_prompt: bool,
    ) -> Result<(), FfiError> {
        let password = Zeroizing::new(password);
        self.service
            .quick_enable(password, preset, policy.map(Into::into), auto_prompt)
            .map_err(Into::into)
    }

    pub fn quick_set_policy(
        &self,
        preset: Option<String>,
        policy: Option<FfiQuickPolicy>,
        auto_prompt: bool,
        password: Option<String>,
    ) -> Result<FfiQuickPolicyChange, FfiError> {
        let password = password.map(Zeroizing::new);
        self.service
            .quick_set_policy(preset, policy.map(Into::into), auto_prompt, password)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn quick_disable(&self) -> Result<(), FfiError> {
        self.service.quick_disable().map_err(Into::into)
    }

    pub fn quick_lock_require_password(&self) -> Result<(), FfiError> {
        let result = self.service.quick_mark_require_password();
        // Fail closed: always lock even if marking fails.
        self.lock();
        result.map_err(Into::into)
    }

    // ---- In-vault PDF viewer -----------------------------------------------

    pub fn open_pdf(
        &self,
        entry_id: String,
        password: Option<String>,
    ) -> Result<FfiPdfOpenResult, FfiError> {
        self.service
            .open_pdf(&entry_id, password.map(zeroize::Zeroizing::new))
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn render_pdf_page(
        &self,
        doc_token: String,
        page_index: u32,
        target_width_px: u32,
    ) -> Result<MediaBytes, FfiError> {
        let page = self
            .service
            .render_pdf_page(&doc_token, page_index, target_width_px)?;
        Ok(MediaBytes {
            bytes: page.bytes.to_vec(),
            mime: page.mime.to_owned(),
        })
    }

    pub fn search_pdf(
        &self,
        doc_token: String,
        query: String,
    ) -> Result<Vec<FfiPdfSearchHit>, FfiError> {
        self.service
            .search_pdf(&doc_token, &query)
            .map(|hits| hits.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn close_pdf(&self, doc_token: Option<String>) {
        self.service.close_pdf(doc_token.as_deref());
    }

    // ---- Disc images (.iso) in the vault (read-only browsing) -------------

    /// Opens a vault `.iso` for browsing (replaces the disc open before).
    pub fn inspect_disc(&self, entry_id: String) -> Result<FfiDiscInfo, FfiError> {
        self.service
            .inspect_disc(entry_id)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn list_disc_folder(&self, token: String, index: u32) -> Result<FfiDiscFolder, FfiError> {
        self.service
            .list_disc_folder(&token, index as usize)
            .map(Into::into)
            .map_err(Into::into)
    }

    /// A picture on the open disc, decrypted into RAM (never extracted).
    pub fn get_disc_image(&self, token: String, index: u32) -> Result<MediaBytes, FfiError> {
        let (mut bytes, mime) = self.service.read_disc_image(&token, index as usize)?;
        // Ownership moves into the bridge's Vec (mem::take: no second copy).
        Ok(MediaBytes {
            bytes: std::mem::take(&mut *bytes),
            mime: mime.to_owned(),
        })
    }

    /// A text file on the open disc, for the read-only viewer.
    pub fn read_disc_text(&self, token: String, index: u32) -> Result<String, FfiError> {
        self.service
            .read_disc_text(&token, index as usize)
            .map(|mut s| std::mem::take(&mut *s))
            .map_err(Into::into)
    }

    /// Opens a PDF on the open disc in the PDF viewer session.
    pub fn open_disc_pdf(
        &self,
        token: String,
        index: u32,
        password: Option<String>,
    ) -> Result<FfiPdfOpenResult, FfiError> {
        self.service
            .open_disc_pdf(&token, index as usize, password.map(Zeroizing::new))
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Copies files from the open disc into the vault (ciphertext only).
    pub fn extract_disc(
        &self,
        request: FfiDiscExtractRequest,
    ) -> Result<FfiDiscExtractResult, FfiError> {
        self.service
            .extract_disc(request.into())
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn close_disc(&self, token: Option<String>) {
        self.service.close_disc(token.as_deref());
    }

    // ---- In-vault text & Markdown editor -----------------------------------

    pub fn read_text_file(&self, entry_id: String) -> Result<String, FfiError> {
        // The service holds the text in a Zeroizing; at this FFI boundary
        // ownership must move into the plain String the bridge serializes
        // (mem::take, not clone: no second unwiped copy).
        self.service
            .read_text_file(&entry_id)
            .map(|mut s| std::mem::take(&mut *s))
            .map_err(Into::into)
    }

    pub fn save_text_file(
        &self,
        entry_id: String,
        content: String,
    ) -> Result<FfiEntryInfo, FfiError> {
        // Secret content enters Rust here: wrap it immediately.
        self.service
            .save_text_file(&entry_id, Zeroizing::new(content))
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn create_text_file(
        &self,
        folder: String,
        file_name: String,
        content: String,
    ) -> Result<FfiEntryInfo, FfiError> {
        self.service
            .create_text_file(folder, file_name, Zeroizing::new(content))
            .map(Into::into)
            .map_err(Into::into)
    }

    // ---- Phase 2: Full-text search, EXIF scrubber, duplicate finder --------

    pub fn search_text_files(&self, query: String) -> Result<String, FfiError> {
        let hits = self.service.search_text_files(&query)?;
        serde_json::to_string(&hits).map_err(|e| FfiError {
            code: "other".into(),
            message: format!("Could not serialize search results: {e}"),
            hint: String::new(),
            detail: String::new(),
        })
    }

    pub fn strip_image_metadata(&self, entry_id: String) -> Result<String, FfiError> {
        let res = self.service.strip_image_metadata(&entry_id)?;
        serde_json::to_string(&res).map_err(|e| FfiError {
            code: "other".into(),
            message: format!("Could not serialize strip result: {e}"),
            hint: String::new(),
            detail: String::new(),
        })
    }

    pub fn find_dates(&self) -> Result<FfiFoundDates, FfiError> {
        let found = self.service.find_dates()?;
        Ok(FfiFoundDates {
            looked_at: found.looked_at,
            found: found.found,
        })
    }

    pub fn find_duplicates(&self) -> Result<String, FfiError> {
        let res = self.service.find_duplicates()?;
        serde_json::to_string(&res).map_err(|e| FfiError {
            code: "other".into(),
            message: format!("Could not serialize duplicate scan: {e}"),
            hint: String::new(),
            detail: String::new(),
        })
    }

    // ---- Phase 3: Keyfile 2FA & Printable Recovery Key (Header v3 Slot 2) --

    pub fn pick_keyfile(&self) -> Result<Option<String>, FfiError> {
        self.service.pick_keyfile().map_err(Into::into)
    }

    /// Takes a file of a USB drive as the keyfile, and returns the name to
    /// show. A TV has no file picker, so the app lists the files itself.
    pub fn use_keyfile(&self, path: String) -> Result<String, FfiError> {
        self.service
            .set_pending_keyfile_path(path.into())
            .map_err(Into::into)
    }

    pub fn generate_keyfile(&self) -> Result<Option<String>, FfiError> {
        self.service.generate_keyfile().map_err(Into::into)
    }

    pub fn clear_pending_keyfile(&self) {
        self.service.clear_pending_keyfile();
    }

    pub fn generate_recovery_key(&self, current_password: String) -> Result<String, FfiError> {
        let current_password = Zeroizing::new(current_password);
        // The 256-bit recovery key moves out of its Zeroizing here (the one
        // place ownership must cross the bridge) instead of being cloned
        // into a second, unwiped Rust-heap copy.
        self.service
            .generate_recovery_key(current_password)
            .map(|mut s| std::mem::take(&mut *s))
            .map_err(Into::into)
    }

    pub fn remove_recovery_key(&self, current_password: String) -> Result<(), FfiError> {
        let current_password = Zeroizing::new(current_password);
        self.service
            .remove_recovery_key(current_password)
            .map_err(Into::into)
    }

    pub fn unlock_with_recovery_key(
        &self,
        recovery_key: String,
        new_password: String,
        keep_recovery: bool,
        use_pending_keyfile: bool,
    ) -> Result<(), FfiError> {
        let recovery_key = Zeroizing::new(recovery_key);
        let new_password = Zeroizing::new(new_password);
        self.service
            .unlock_with_recovery_key(
                recovery_key,
                new_password,
                keep_recovery,
                use_pending_keyfile,
            )
            .map_err(Into::into)
    }

    pub fn set_keyfile(
        &self,
        current_password: String,
        attach_pending: bool,
    ) -> Result<(), FfiError> {
        let current_password = Zeroizing::new(current_password);
        self.service
            .update_vault_keyfile(current_password, attach_pending)
            .map_err(Into::into)
    }
}

fn media_reply_to_bytes(mut reply: pyxis_service::media::Reply) -> Result<MediaBytes, FfiError> {
    if reply.status == 200 {
        // Ownership of the decrypted bytes crosses the bridge here; every
        // Rust-side carrier up to this point was `Zeroizing`.
        return Ok(MediaBytes {
            bytes: std::mem::take(&mut *reply.body),
            mime: reply.content_type.to_owned(),
        });
    }
    if reply.status == 504 {
        return Err(AppError::kind(Problem::Unreachable).into());
    }
    let code = match reply.status {
        400 => "invalid-input",
        401 | 423 => "locked",
        403 => "permission-denied",
        404 => "not-found",
        413 => "too-large",
        415 => "unsupported-media",
        422 => "tampered",
        503 => "busy",
        _ => "other",
    };
    // Error bodies are short static strings; read them without moving the
    // buffer out of its wipe-on-drop wrapper.
    let message = std::str::from_utf8(&reply.body)
        .ok()
        .map(str::to_owned)
        .unwrap_or_else(|| "Media request failed.".into());
    Err(FfiError {
        code: code.into(),
        message,
        hint: String::new(),
        detail: String::new(),
    })
}

#[cfg(test)]
mod calls;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn round_trip_vault_lifecycle_media_and_lock() {
        let cfg = tempfile::tempdir().unwrap();
        let vault = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();

        let app = create_app(
            Some(cfg.path().to_string_lossy().into_owned()),
            Some(cfg.path().to_string_lossy().into_owned()),
        );

        let info = app
            .select_folder_path(vault.path().to_string_lossy().into_owned())
            .unwrap();
        assert_eq!(info.kind, "empty");

        app.create_vault(
            "test-passphrase-123".into(),
            None,
            Some("low".into()),
            Some(4096),
            Some(64),
        )
        .unwrap();

        let vi = app.vault_info().unwrap();
        assert!(!vi.read_only);
        assert!(vi.features.import);

        // Write a tiny valid 1x1 PNG to import via drag-and-drop.
        let png: &[u8] = &[
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
            0x00, 0x90, 0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08,
            0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D,
            0xB0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
        ];
        let img_path = src.path().join("pixel.png");
        fs::write(&img_path, png).unwrap();

        app.on_drag_drop("drop".into(), vec![img_path.to_string_lossy().into_owned()]);
        let added = app
            .import_dropped(String::new(), Some(false), None)
            .unwrap();
        assert_eq!(added.added, 1);

        let listed = app.list_entries().unwrap();
        assert_eq!(listed.entries.len(), 1);
        let entry = &listed.entries[0];
        assert_eq!(entry.name, "pixel.png");
        assert_eq!(entry.kind, "image");

        // Raw-byte image & thumbnail retrieval (zero temp files).
        let full = app.get_image(entry.id.clone()).unwrap();
        assert_eq!(full.mime, "image/png");
        assert_eq!(full.bytes, png);

        let thumb = app.get_thumbnail(entry.id.clone()).unwrap();
        assert!(!thumb.bytes.is_empty());

        // Loopback video source starts cleanly while unlocked.
        let video_url = app.video_source().unwrap();
        assert!(
            video_url
                .as_deref()
                .is_some_and(|u| u.starts_with("http://127.0.0.1:"))
        );

        // Lock clears session and refuses media access immediately.
        app.lock();
        let locked_err = app.get_image(entry.id.clone()).unwrap_err();
        assert_eq!(locked_err.code, "locked");

        // Re-unlock with the same password works cleanly.
        app.select_folder_path(vault.path().to_string_lossy().into_owned())
            .unwrap();
        app.unlock("test-passphrase-123".into()).unwrap();
        assert_eq!(app.list_entries().unwrap().entries.len(), 1);

        // Archive round-trip over FFI (7z with encrypted headers).
        let packed = app
            .create_archive(FfiCreateArchiveRequest {
                items: vec![FfiItemRef::Entry {
                    id: entry.id.clone(),
                }],
                dest_folder: String::new(),
                archive_name: "ffi_pack".into(),
                format: crate::dto::FfiArchiveFormat::SevenZ,
                level: crate::dto::FfiCompressionLevel::Fast,
                password: Some("ffi-arch-pw".into()),
                encrypt_headers: true,
                delete_originals: false,
            })
            .unwrap();
        assert_eq!(packed.files_archived, 1);
        assert_eq!(packed.name, "ffi_pack.7z");

        let insp = app.inspect_archive(packed.entry_id.clone(), None).unwrap();
        assert!(insp.encrypted);
        assert!(insp.header_encrypted);

        let ext = app
            .extract_archive(FfiExtractRequest {
                entry_id: packed.entry_id,
                dest_folder: "Restored".into(),
                create_subfolder: true,
                password: Some("ffi-arch-pw".into()),
                conflict_mode: crate::dto::FfiConflictMode::KeepBoth,
                delete_archive: false,
            })
            .unwrap();
        assert_eq!(ext.extracted_files, 1);

        // Minimal valid single-page PDF round-trip over FFI.
        let minimal_pdf = concat!(
            "%PDF-1.4\n",
            "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
            "2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
            "3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n",
            "4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
            "5 0 obj << /Length 44 >> stream\nBT /F1 18 Tf 20 100 Td (Pyxis PDF Test) Tj ET\nendstream endobj\n",
            "xref\n0 6\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \n0000000246 00000 n \n0000000314 00000 n \n",
            "trailer << /Size 6 /Root 1 0 R >>\nstartxref\n410\n%%EOF\n"
        );
        let pdf_path = src.path().join("guide.pdf");
        fs::write(&pdf_path, minimal_pdf.as_bytes()).unwrap();
        app.on_drag_drop("drop".into(), vec![pdf_path.to_string_lossy().into_owned()]);
        let pdf_added = app
            .import_dropped(String::new(), Some(false), None)
            .unwrap();
        assert_eq!(pdf_added.added, 1);
        let pdf_entry = app
            .list_entries()
            .unwrap()
            .entries
            .into_iter()
            .find(|e| e.name == "guide.pdf")
            .unwrap();
        assert_eq!(pdf_entry.kind, "pdf");

        let opened = app.open_pdf(pdf_entry.id.clone(), None).unwrap();
        assert!(!opened.password_required);
        assert_eq!(opened.page_count, 1);
        let tok = opened.doc_token.unwrap();
        let page_png = app.render_pdf_page(tok.clone(), 0, 300).unwrap();
        assert_eq!(page_png.mime, "image/png");
        assert!(page_png.bytes.starts_with(&[0x89, b'P', b'N', b'G']));
        let hits = app.search_pdf(tok.clone(), "pyxis".into()).unwrap();
        assert_eq!(hits.len(), 1);
        app.close_pdf(Some(tok));

        // In-vault text & Markdown editor round-trip over FFI.
        let note = app
            .create_text_file("Notes".into(), "plan.md".into(), "# Hello\nDraft".into())
            .unwrap();
        assert_eq!(note.name, "Notes/plan.md");
        assert_eq!(note.kind, "text");
        assert_eq!(
            app.read_text_file(note.id.clone()).unwrap(),
            "# Hello\nDraft"
        );
        let saved_note = app
            .save_text_file(note.id.clone(), "# Hello\nFinal".into())
            .unwrap();
        assert_eq!(saved_note.id, note.id);
        assert_eq!(app.read_text_file(note.id).unwrap(), "# Hello\nFinal");

        // Phase 3: Recovery key generation, emergency reset, and removal over FFI.
        let rec = app
            .generate_recovery_key("test-passphrase-123".into())
            .unwrap();
        assert!(rec.starts_with("PYXIS-"));
        let details = app.vault_details().unwrap();
        assert!(details.has_recovery_key);
        assert!(!details.requires_keyfile);

        app.lock();
        let folder_info = app
            .select_folder_path(vault.path().to_string_lossy().into_owned())
            .unwrap();
        assert!(folder_info.has_recovery_key);
        assert!(!folder_info.requires_keyfile);

        app.unlock_with_recovery_key(rec, "new-emergency-pass".into(), true, false)
            .unwrap();
        assert!(app.vault_details().unwrap().has_recovery_key);
        app.remove_recovery_key("new-emergency-pass".into())
            .unwrap();
        assert!(!app.vault_details().unwrap().has_recovery_key);

        app.shutdown();
    }

    #[test]
    fn quick_lock_require_password_locks_fail_closed_and_drop_unregisters_mpv() {
        let cfg = tempfile::tempdir().unwrap();
        let vault = tempfile::tempdir().unwrap();
        let app = create_app(
            Some(cfg.path().to_string_lossy().into_owned()),
            Some(cfg.path().to_string_lossy().into_owned()),
        );
        app.open_test_vault(vault.path(), 4096, 16);
        assert!(app.vault_info().is_ok());

        // Even if quick_mark_require_password returns Ok/Err (e.g. desktop / not enabled),
        // the vault MUST be locked afterwards (fail closed).
        let _ = app.quick_lock_require_password();
        assert!(app.vault_info().is_err());

        // Dropping PyxisHandle must unregister its mpv stream registry entry.
        let reg_id = app.mpv_registry_id();
        assert!(mpv_stream::is_registered(reg_id));
        drop(app);
        assert!(!mpv_stream::is_registered(reg_id));
    }

    #[test]
    fn media_reply_to_bytes_maps_all_status_codes() {
        use pyxis_service::media::Reply;
        use zeroize::Zeroizing;
        let ok = media_reply_to_bytes(Reply {
            status: 200,
            content_type: "image/png",
            body: Zeroizing::new(vec![1, 2, 3]),
            headers: Vec::new(),
        })
        .unwrap();
        assert_eq!(ok.mime, "image/png");
        assert_eq!(ok.bytes, vec![1, 2, 3]);

        for (status, expected_code) in [
            (400, "invalid-input"),
            (401, "locked"),
            (403, "permission-denied"),
            (404, "not-found"),
            (413, "too-large"),
            (415, "unsupported-media"),
            (422, "tampered"),
            (423, "locked"),
            (503, "busy"),
            (504, "unreachable"),
            (500, "other"),
        ] {
            let err = media_reply_to_bytes(Reply {
                status,
                content_type: "text/plain",
                body: Zeroizing::new(b"err".to_vec()),
                headers: Vec::new(),
            })
            .unwrap_err();
            assert_eq!(err.code, expected_code, "status {status}");
        }
    }

    /// `MediaBytes`'s `Debug` shows only the length and MIME type: never
    /// the plaintext bytes.
    #[test]
    fn media_bytes_debug_never_prints_bytes() {
        let m = MediaBytes {
            bytes: vec![0xAB, 0xCD],
            mime: "image/png".into(),
        };
        let dbg = format!("{m:?}");
        assert!(dbg.contains("MediaBytes"));
        assert!(dbg.contains("bytes_len"));
        assert!(dbg.contains("image/png"));
        assert!(!dbg.contains("171"), "must not print raw bytes");
        assert!(!dbg.contains("ab"), "must not print raw bytes");
    }
}
