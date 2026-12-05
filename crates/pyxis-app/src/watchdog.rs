//! Tauri main-thread watchdog adapter over `pyxis_service::watchdog`.

use std::sync::mpsc;
use std::time::Instant;

use pyxis_service::watchdog::{MainThreadLag, PROBE_EVERY};
use tauri::AppHandle;

/// Notes a lifecycle step (e.g. "app paused") for the Diagnostics log.
#[cfg(any(mobile, target_os = "android"))]
pub(crate) fn event(app: &AppHandle, text: String) {
    crate::service(app).watchdog.event(text);
}

/// Starts the probe thread (once, at setup).
pub(crate) fn start(app: &AppHandle) {
    let app = app.clone();
    let _ = std::thread::Builder::new()
        .name("pyxis-watchdog".into())
        .spawn(move || {
            let dog = crate::service(&app).watchdog.clone();
            loop {
                std::thread::sleep(PROBE_EVERY);
                let (tx, rx) = mpsc::channel::<()>();
                let asked = Instant::now();
                if app
                    .run_on_main_thread(move || {
                        let _ = tx.send(());
                    })
                    .is_err()
                {
                    return;
                }
                loop {
                    match rx.recv_timeout(PROBE_EVERY) {
                        Ok(()) => {
                            dog.finished(asked.elapsed());
                            break;
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            dog.set_waiting(asked.elapsed());
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => return,
                    }
                }
            }
        });
}

/// The worst main-thread delay since the last call, and the current wait.
#[tauri::command]
pub(crate) async fn diag_ping(app: AppHandle) -> MainThreadLag {
    crate::service(&app).diag_ping()
}
