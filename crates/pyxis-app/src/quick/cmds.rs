//! Thin Tauri command wrappers for Android quick unlock, delegating to `pyxis-service`.

use crate::{blocking, service};
use pyxis_service::errors::AppError;
use pyxis_service::quick::flow::{PolicyChange, Status};
use pyxis_service::quick::policy::Policy;
use tauri::AppHandle;

pub(crate) use super::android::plugin;

#[tauri::command]
pub(crate) async fn quick_status(app: AppHandle) -> Result<Status, AppError> {
    let svc = service(&app);
    blocking(move || svc.quick_status()).await
}

#[tauri::command]
pub(crate) async fn quick_unlock(app: AppHandle) -> Result<(), AppError> {
    let svc = service(&app);
    blocking(move || svc.quick_unlock()).await
}

#[tauri::command]
pub(crate) async fn quick_enable(
    app: AppHandle,
    password: String,
    preset: Option<String>,
    policy: Option<Policy>,
    auto_prompt: bool,
) -> Result<(), AppError> {
    let svc = service(&app);
    blocking(move || svc.quick_enable(password, preset, policy, auto_prompt)).await
}

#[tauri::command]
pub(crate) async fn quick_set_policy(
    app: AppHandle,
    preset: Option<String>,
    policy: Option<Policy>,
    auto_prompt: bool,
    password: Option<String>,
) -> Result<PolicyChange, AppError> {
    let svc = service(&app);
    blocking(move || svc.quick_set_policy(preset, policy, auto_prompt, password)).await
}

#[tauri::command]
pub(crate) async fn quick_disable(app: AppHandle) -> Result<(), AppError> {
    let svc = service(&app);
    blocking(move || svc.quick_disable()).await
}

#[tauri::command]
pub(crate) async fn quick_lock_require_password(app: AppHandle) -> Result<(), AppError> {
    let svc = service(&app);
    let result = blocking(move || svc.quick_mark_require_password()).await;
    // Lock in any case (fail closed: a failed mark still locks).
    crate::lock(app).await;
    result
}
