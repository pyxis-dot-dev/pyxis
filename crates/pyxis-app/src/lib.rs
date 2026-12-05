//! The Pyxis Tauri shell: a thin IPC adapter over `pyxis-service`.
//!
//! All vault/session state, container operations, import/export/wipe logic,
//! media/video serving, quick unlock rules, and settings live in
//! `pyxis-service`. This crate only registers Tauri commands, the `pyxis://`
//! URI scheme handler, and OS window/plugin events.

use pyxis_service::contain::{CheckView, SalvageView};
use pyxis_service::devicesave::SaveResult;
use pyxis_service::errors::AppError;
use pyxis_service::files::{
    CheckResult, DeleteResult, ExportResult, ItemRef, OpRequest, OpResult, UndoItem,
};
use pyxis_service::loopback;
use pyxis_service::media;
use pyxis_service::platform::PlatformInfo;
use pyxis_service::strength::{Estimate, StrengthChoices};
use pyxis_service::tagcmds::TagChange;
use pyxis_service::{
    AddResult, AppService, DrainOps, EntryList, FolderInfo, MoveResult, VaultEntry, VaultInfo,
    protocol_host_ok,
};
use std::collections::HashMap;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager};

#[cfg(mobile)]
mod mobile;
mod panel;
mod providers;
#[cfg(target_os = "android")]
mod quick;
mod watchdog;

/// Managed Tauri state holding the shared [`AppService`].
struct ServiceHandle(Arc<AppService>);

pub(crate) fn service(app: &AppHandle) -> Arc<AppService> {
    app.state::<ServiceHandle>().0.clone()
}

/// Runs slow work (Argon2, encrypting big files) on a separate thread so the
/// window stays responsive.
pub(crate) async fn blocking<T, F>(f: F) -> Result<T, AppError>
where
    F: FnOnce() -> Result<T, AppError> + Send + 'static,
    T: Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(AppError::of)?
}

// ---- Thin Tauri commands ---------------------------------------------------

#[tauri::command]
async fn pick_folder(app: AppHandle) -> Result<Option<FolderInfo>, AppError> {
    let svc = service(&app);
    blocking(move || svc.pick_folder()).await
}

#[tauri::command]
async fn pick_vault(app: AppHandle) -> Result<Option<FolderInfo>, AppError> {
    let svc = service(&app);
    blocking(move || svc.pick_vault()).await
}

#[tauri::command]
fn platform_info(app: AppHandle) -> PlatformInfo {
    service(&app).platform_info()
}

#[tauri::command]
async fn mobile_vaults(app: AppHandle) -> Result<Vec<VaultEntry>, AppError> {
    let svc = service(&app);
    blocking(move || svc.mobile_vaults()).await
}

#[tauri::command]
async fn open_known_vault(app: AppHandle, path: String) -> Result<FolderInfo, AppError> {
    let svc = service(&app);
    blocking(move || svc.open_known_vault(path)).await
}

#[tauri::command]
async fn move_vault(app: AppHandle, vault: String) -> Result<Option<MoveResult>, AppError> {
    let svc = service(&app);
    blocking(move || svc.move_vault(vault)).await
}

#[tauri::command]
async fn mobile_choose_vault(
    app: AppHandle,
    name: String,
    create: bool,
    place: Option<String>,
) -> Result<FolderInfo, AppError> {
    let svc = service(&app);
    blocking(move || svc.mobile_choose_vault(name, create, place)).await
}

#[tauri::command]
async fn create_vault(
    app: AppHandle,
    password: String,
    algorithm: Option<String>,
    strength: Option<String>,
    page_size: Option<u32>,
    page_count: Option<u32>,
) -> Result<(), AppError> {
    let svc = service(&app);
    blocking(move || svc.create_vault(password, algorithm, strength, page_size, page_count)).await
}

#[tauri::command]
async fn unlock(app: AppHandle, password: String) -> Result<(), AppError> {
    let svc = service(&app);
    blocking(move || svc.unlock(password)).await
}

#[tauri::command]
async fn lock(app: AppHandle) {
    let svc = service(&app);
    let ending = svc.begin_end_session();
    svc.forget_picked_folder();
    let _ = blocking(move || {
        ending.finish(&svc, DrainOps::Yes);
        Ok(())
    })
    .await;
}

#[tauri::command(async)]
fn video_source(app: AppHandle) -> Result<Option<String>, AppError> {
    service(&app).video_source()
}

#[tauri::command(async)]
fn video_problem(app: AppHandle, id: String) -> Result<Option<&'static str>, AppError> {
    service(&app).video_problem(&id)
}

#[tauri::command]
async fn save_video_thumb(app: AppHandle, id: String, bytes: Vec<u8>) -> Result<(), AppError> {
    let svc = service(&app);
    blocking(move || svc.save_video_thumb(&id, bytes)).await
}

#[tauri::command]
async fn generate_video_thumb(app: AppHandle, id: String) -> Result<bool, AppError> {
    let svc = service(&app);
    blocking(move || svc.generate_video_thumb(&id)).await
}

#[tauri::command]
fn cancel_operation(app: AppHandle) {
    service(&app).cancel_operation();
}

#[tauri::command]
async fn vault_info(app: AppHandle) -> Result<VaultInfo, AppError> {
    let svc = service(&app);
    blocking(move || svc.vault_info()).await
}

#[tauri::command]
async fn list_entries(app: AppHandle) -> Result<EntryList, AppError> {
    let svc = service(&app);
    blocking(move || svc.list_entries()).await
}

#[tauri::command]
async fn add_files(
    app: AppHandle,
    prefix: String,
    wipe: Option<bool>,
    delete: Option<bool>,
) -> Result<AddResult, AppError> {
    let svc = service(&app);
    blocking(move || svc.add_files(prefix, wipe, delete)).await
}

#[tauri::command]
async fn add_folder(
    app: AppHandle,
    prefix: String,
    wipe: Option<bool>,
    delete: Option<bool>,
) -> Result<AddResult, AppError> {
    let svc = service(&app);
    blocking(move || svc.add_folder(prefix, wipe, delete)).await
}

#[tauri::command]
async fn shared_waiting(app: AppHandle) -> usize {
    let svc = service(&app);
    blocking(move || Ok(svc.shared_waiting()))
        .await
        .unwrap_or(0)
}

#[tauri::command]
async fn import_shared(
    app: AppHandle,
    prefix: String,
    delete: Option<bool>,
) -> Result<AddResult, AppError> {
    let svc = service(&app);
    blocking(move || svc.import_shared(prefix, delete)).await
}

#[tauri::command]
fn discard_shared(app: AppHandle) {
    service(&app).discard_shared();
}

#[tauri::command]
async fn confirm_container_grow(app: AppHandle, token: String) -> Result<AddResult, AppError> {
    let svc = service(&app);
    blocking(move || svc.confirm_container_grow(token)).await
}

#[tauri::command]
async fn confirm_import(
    app: AppHandle,
    token: String,
    wipe: bool,
    delete: Option<bool>,
) -> Result<AddResult, AppError> {
    let svc = service(&app);
    blocking(move || svc.confirm_import(token, wipe, delete)).await
}

#[tauri::command]
fn discard_import(app: AppHandle, token: String) {
    service(&app).discard_import(&token);
}

#[tauri::command]
async fn export_entry(app: AppHandle, id: String) -> Result<Option<String>, AppError> {
    let svc = service(&app);
    blocking(move || svc.export_entry(&id)).await
}

#[tauri::command]
async fn check_container(app: AppHandle) -> Result<CheckView, AppError> {
    let svc = service(&app);
    blocking(move || svc.check_container()).await
}

#[tauri::command]
async fn pick_recover_dest(app: AppHandle) -> Result<Option<String>, AppError> {
    let svc = service(&app);
    blocking(move || svc.pick_recover_dest()).await
}

#[tauri::command]
fn recover_dest_from_name(app: AppHandle, name: String) -> Result<String, AppError> {
    service(&app).recover_dest_from_name(&name)
}

#[tauri::command]
async fn recover_container(
    app: AppHandle,
    dest: String,
    password: String,
    include_partial: bool,
) -> Result<SalvageView, AppError> {
    let svc = service(&app);
    blocking(move || svc.recover_container(dest, password, include_partial)).await
}

#[tauri::command]
async fn fm_check(app: AppHandle, request: OpRequest) -> Result<CheckResult, AppError> {
    let svc = service(&app);
    blocking(move || svc.fm_check(request)).await
}

#[tauri::command]
async fn fm_apply(
    app: AppHandle,
    request: OpRequest,
    decisions: Option<HashMap<String, String>>,
) -> Result<OpResult, AppError> {
    let svc = service(&app);
    blocking(move || svc.fm_apply(request, decisions)).await
}

#[tauri::command]
async fn fm_undo(app: AppHandle, items: Vec<UndoItem>) -> Result<OpResult, AppError> {
    let svc = service(&app);
    blocking(move || svc.fm_undo(items)).await
}

#[tauri::command]
async fn fm_mkdir(app: AppHandle, path: String) -> Result<String, AppError> {
    let svc = service(&app);
    blocking(move || svc.fm_mkdir(path)).await
}

#[tauri::command]
async fn fm_delete(app: AppHandle, items: Vec<ItemRef>) -> Result<DeleteResult, AppError> {
    let svc = service(&app);
    blocking(move || svc.fm_delete(items)).await
}

#[tauri::command]
async fn fm_export(app: AppHandle, items: Vec<ItemRef>) -> Result<Option<ExportResult>, AppError> {
    let svc = service(&app);
    blocking(move || svc.fm_export(items)).await
}

#[tauri::command]
async fn save_to_device(
    app: AppHandle,
    items: Vec<ItemRef>,
) -> Result<Option<SaveResult>, AppError> {
    let svc = service(&app);
    blocking(move || svc.save_to_device(items)).await
}

#[tauri::command]
async fn tags_add(app: AppHandle, items: Vec<ItemRef>, tag: String) -> Result<TagChange, AppError> {
    let svc = service(&app);
    blocking(move || svc.tags_add(items, tag)).await
}

#[tauri::command]
async fn tags_remove(
    app: AppHandle,
    items: Vec<ItemRef>,
    tag: String,
) -> Result<TagChange, AppError> {
    let svc = service(&app);
    blocking(move || svc.tags_remove(items, tag)).await
}

#[tauri::command]
async fn tags_rename(app: AppHandle, from: String, to: String) -> Result<TagChange, AppError> {
    let svc = service(&app);
    blocking(move || svc.tags_rename(from, to)).await
}

#[tauri::command]
async fn tags_delete(app: AppHandle, tag: String) -> Result<TagChange, AppError> {
    let svc = service(&app);
    blocking(move || svc.tags_delete(tag)).await
}

#[tauri::command]
fn kdf_presets() -> StrengthChoices {
    pyxis_service::strength::kdf_presets()
}

#[tauri::command]
async fn kdf_benchmark(app: AppHandle) -> Result<Vec<Estimate>, AppError> {
    let svc = service(&app);
    blocking(move || svc.kdf_benchmark()).await
}

/// Turns a `media::Reply` into the HTTP response the webview expects.
fn to_http(reply: media::Reply) -> tauri::http::Response<Vec<u8>> {
    let mut builder = tauri::http::Response::builder()
        .status(reply.status)
        .header("Content-Type", reply.content_type)
        .header("Cache-Control", "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .header("Content-Length", reply.body.len().to_string());
    for (name, value) in reply.headers {
        builder = builder.header(name, value);
    }
    builder
        .body(reply.body)
        .unwrap_or_else(|_| tauri::http::Response::new(Vec::new()))
}

// ---- Start-up --------------------------------------------------------------

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default().plugin(tauri_plugin_dialog::init());
    #[cfg(target_os = "android")]
    let builder = builder.plugin(mobile::plugin());
    #[cfg(target_os = "android")]
    let builder = builder.plugin(quick::cmds::plugin());
    #[cfg(mobile)]
    let builder = builder.plugin(tauri_plugin_fs::init());
    builder
        .register_asynchronous_uri_scheme_protocol("pyxis", |ctx, request, responder| {
            let svc = service(ctx.app_handle());
            let path = request.uri().path().to_owned();
            let host_ok = protocol_host_ok(request.uri().host());
            let method = request.method().clone();
            let origin = request
                .headers()
                .get("origin")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let range = request
                .headers()
                .get("range")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            tauri::async_runtime::spawn_blocking(move || {
                let origin = origin.as_deref();
                let reply = if !host_ok {
                    media::Reply::error(421, "misdirected request")
                } else if origin.is_some() && loopback::cors_allow_origin(origin).is_none() {
                    media::Reply::error(403, "forbidden")
                } else if method == tauri::http::Method::OPTIONS {
                    loopback::cors_preflight(origin)
                } else if method == tauri::http::Method::GET {
                    loopback::apply_cors(svc.answer_protocol(&path, range.as_deref()), origin)
                } else {
                    loopback::apply_cors(
                        media::Reply::error(405, "only GET is supported")
                            .with_header("Allow", "GET, OPTIONS".into()),
                        origin,
                    )
                };
                responder.respond(to_http(reply));
            });
        })
        .setup(|app| {
            let handle = app.handle().clone();
            let svc = AppService::new(providers::tauri_providers(handle.clone()));
            svc.load_settings();
            app.manage(ServiceHandle(svc));
            watchdog::start(&handle);
            Ok(())
        })
        .on_window_event(|window, event| match event {
            tauri::WindowEvent::DragDrop(drop) => panel::on_drag_drop(window.app_handle(), drop),
            tauri::WindowEvent::Resized(_) if window.is_minimized().unwrap_or(false) => {
                let _ = window.app_handle().emit("window-hidden", ());
            }
            #[cfg(mobile)]
            tauri::WindowEvent::Suspended => {
                let app = window.app_handle();
                watchdog::event(app, "app paused".into());
                let started = std::time::Instant::now();
                service(app).lock_in_background();
                watchdog::event(
                    app,
                    format!("background lock took {}ms", started.elapsed().as_millis()),
                );
            }
            #[cfg(target_os = "android")]
            tauri::WindowEvent::Resumed => {
                watchdog::event(window.app_handle(), "app resumed".into());
                let app = window.app_handle().clone();
                std::thread::spawn(move || {
                    let waiting = service(&app).pull_shared();
                    if waiting > 0 {
                        let _ = app.emit("shared-waiting", waiting);
                    }
                });
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            watchdog::diag_ping,
            pick_folder,
            pick_vault,
            platform_info,
            mobile_vaults,
            mobile_choose_vault,
            create_vault,
            unlock,
            lock,
            vault_info,
            list_entries,
            add_files,
            add_folder,
            cancel_operation,
            export_entry,
            video_problem,
            video_source,
            save_video_thumb,
            generate_video_thumb,
            panel::get_settings,
            panel::save_settings,
            panel::forget_last_vault,
            open_known_vault,
            move_vault,
            panel::open_last_vault,
            panel::app_info,
            panel::vault_size,
            panel::vault_details,
            panel::grow_container,
            panel::container_compaction_plan,
            panel::compact_container,
            check_container,
            pick_recover_dest,
            recover_dest_from_name,
            recover_container,
            panel::change_password,
            panel::rekey_vault,
            panel::import_dropped,
            confirm_import,
            confirm_container_grow,
            discard_import,
            shared_waiting,
            import_shared,
            discard_shared,
            fm_check,
            fm_apply,
            fm_undo,
            fm_mkdir,
            fm_delete,
            fm_export,
            save_to_device,
            tags_add,
            tags_remove,
            tags_rename,
            tags_delete,
            kdf_presets,
            kdf_benchmark,
            #[cfg(target_os = "android")]
            quick::cmds::quick_status,
            #[cfg(target_os = "android")]
            quick::cmds::quick_unlock,
            #[cfg(target_os = "android")]
            quick::cmds::quick_enable,
            #[cfg(target_os = "android")]
            quick::cmds::quick_set_policy,
            #[cfg(target_os = "android")]
            quick::cmds::quick_disable,
            #[cfg(target_os = "android")]
            quick::cmds::quick_lock_require_password,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Pyxis")
        .run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                service(app).stop_video_server();
            }
        });
}

#[cfg(test)]
mod tests {
    /// Tauri runs a plain (non-async) command on the main thread, which on
    /// Android is the UI thread. Every command that waits for the vault or
    /// writes to disk must stay off the main thread.
    #[test]
    fn commands_that_wait_on_the_vault_are_not_on_the_main_thread() {
        let sources = [
            include_str!("lib.rs"),
            include_str!("panel.rs"),
            include_str!("watchdog.rs"),
        ];
        let off_main = |name: &str| {
            sources.iter().any(|src| {
                src.contains(&format!("async fn {name}("))
                    || src.contains(&format!("#[tauri::command(async)]\nfn {name}("))
                    || src.contains(&format!("#[tauri::command(async)]\npub(crate) fn {name}("))
            })
        };
        for name in [
            "vault_details",
            "grow_container",
            "container_compaction_plan",
            "compact_container",
            "vault_size",
            "save_settings",
            "forget_last_vault",
            "open_last_vault",
            "save_video_thumb",
            "vault_info",
            "video_problem",
            "video_source",
            "diag_ping",
        ] {
            assert!(
                off_main(name),
                "{name} must be async or #[tauri::command(async)]"
            );
        }
    }

    #[test]
    fn the_page_never_relies_on_window_confirm_or_alert() {
        let ui = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
        let mut checked = 0;
        for entry in std::fs::read_dir(ui).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("js") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for (n, line) in text.lines().enumerate() {
                let code = line.trim_start();
                if code.starts_with("//") || code.starts_with('*') {
                    continue;
                }
                assert!(
                    !code.contains("window.confirm(") && !code.contains("window.alert("),
                    "{}:{}: {line}",
                    path.display(),
                    n + 1
                );
            }
            checked += 1;
        }
        assert!(checked > 10, "no ui/*.js found");
    }
}
