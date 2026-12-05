//! Thin Tauri command wrappers for Settings, About, Container management,
//! Password change, Rekey, and Drag & Drop — delegating to `pyxis-service`.

use crate::{blocking, service};
use pyxis_service::contain::{CapacityStatus, CompactionPlanDto};
use pyxis_service::errors::AppError;
use pyxis_service::panel::{
    AppInfo, DragDropKind, RekeyResult, SettingsInput, SettingsView, VaultDetails, VaultSize,
};
use pyxis_service::{AddResult, FolderInfo};
use tauri::{AppHandle, DragDropEvent};

#[tauri::command]
pub(crate) fn get_settings(app: AppHandle) -> SettingsView {
    service(&app).get_settings()
}

#[tauri::command]
pub(crate) async fn save_settings(
    app: AppHandle,
    settings: SettingsInput,
) -> Result<SettingsView, AppError> {
    let svc = service(&app);
    blocking(move || svc.save_settings(settings)).await
}

#[tauri::command(async)]
pub(crate) fn forget_last_vault(app: AppHandle) -> SettingsView {
    service(&app).forget_last_vault()
}

#[tauri::command(async)]
pub(crate) fn open_last_vault(app: AppHandle) -> Result<FolderInfo, AppError> {
    service(&app).open_last_vault()
}

#[tauri::command]
pub(crate) fn app_info(app: AppHandle) -> AppInfo {
    service(&app).app_info(
        env!("CARGO_PKG_VERSION"),
        env!("PYXIS_GIT_SHA"),
        env!("CARGO_PKG_LICENSE"),
    )
}

#[tauri::command]
pub(crate) async fn vault_details(app: AppHandle) -> Result<VaultDetails, AppError> {
    let svc = service(&app);
    blocking(move || svc.vault_details()).await
}

#[tauri::command]
pub(crate) async fn grow_container(
    app: AppHandle,
    page_count: Option<u32>,
) -> Result<CapacityStatus, AppError> {
    let svc = service(&app);
    blocking(move || svc.grow_container(page_count)).await
}

#[tauri::command]
pub(crate) async fn container_compaction_plan(
    app: AppHandle,
) -> Result<Option<CompactionPlanDto>, AppError> {
    let svc = service(&app);
    blocking(move || svc.container_compaction_plan()).await
}

#[tauri::command]
pub(crate) async fn compact_container(
    app: AppHandle,
) -> Result<Option<CompactionPlanDto>, AppError> {
    let svc = service(&app);
    blocking(move || svc.compact_container()).await
}

#[tauri::command]
pub(crate) async fn vault_size(app: AppHandle) -> Result<VaultSize, AppError> {
    let svc = service(&app);
    blocking(move || svc.vault_size()).await
}

#[tauri::command]
pub(crate) async fn change_password(
    app: AppHandle,
    current_password: String,
    new_password: String,
    strength: Option<String>,
) -> Result<(), AppError> {
    let svc = service(&app);
    blocking(move || svc.change_password(current_password, new_password, strength)).await
}

#[tauri::command]
pub(crate) async fn rekey_vault(app: AppHandle, password: String) -> Result<RekeyResult, AppError> {
    let svc = service(&app);
    blocking(move || svc.rekey_vault(password)).await
}

pub(crate) fn on_drag_drop(app: &AppHandle, event: &DragDropEvent) {
    let kind = match event {
        DragDropEvent::Enter { paths, .. } => DragDropKind::Enter(paths.clone()),
        DragDropEvent::Drop { paths, .. } => DragDropKind::Drop(paths.clone()),
        DragDropEvent::Leave => DragDropKind::Leave,
        _ => return,
    };
    service(app).on_drag_drop(kind);
}

#[tauri::command]
pub(crate) async fn import_dropped(
    app: AppHandle,
    prefix: String,
    wipe: Option<bool>,
    delete: Option<bool>,
) -> Result<AddResult, AppError> {
    let svc = service(&app);
    blocking(move || svc.import_dropped(prefix, wipe, delete)).await
}
