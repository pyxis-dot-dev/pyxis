//! Main-thread watchdog, for the diagnostics log (ui/diag.js).
//!
//! On Android the main thread draws the app and delivers every touch. If
//! something blocks it, the app looks frozen even though the page's own
//! thread is fine. Every half second a worker thread asks the main thread
//! to run an empty task and measures how long that took. The page asks for
//! the worst delay since it last asked (`diag_ping`) and logs big ones.
//! Only timings; nothing about the vault.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::{AppHandle, Manager};

/// How often the main thread is probed.
const PROBE_EVERY: Duration = Duration::from_millis(500);

#[derive(Default)]
pub(crate) struct Watchdog {
    /// Worst main-thread delay (ms) since the page last asked.
    worst_ms: AtomicU64,
    /// How long the probe now waiting has waited (ms), 0 if none waits.
    waiting_ms: AtomicU64,
    /// Lifecycle steps (Suspended / Resumed) not yet handed to the page.
    events: Mutex<Vec<String>>,
}

/// At most this many lifecycle steps wait for the page.
#[cfg(any(mobile, target_os = "android", test))]
const MAX_EVENTS: usize = 8;

impl Watchdog {
    /// Records one finished probe.
    pub(crate) fn finished(&self, delay: Duration) {
        let ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        self.worst_ms.fetch_max(ms, Ordering::Relaxed);
        self.waiting_ms.store(0, Ordering::Relaxed);
    }

    /// Remembers one lifecycle step for the page's log (oldest dropped).
    #[cfg(any(mobile, target_os = "android", test))]
    pub(crate) fn event(&self, text: String) {
        let mut events = self.events.lock().unwrap_or_else(|e| e.into_inner());
        if events.len() >= MAX_EVENTS {
            events.remove(0);
        }
        events.push(text);
    }

    /// Takes the worst delay (and resets it), the current wait, and the
    /// lifecycle steps since the last call.
    pub(crate) fn take(&self) -> MainThreadLag {
        let events = std::mem::take(&mut *self.events.lock().unwrap_or_else(|e| e.into_inner()));
        MainThreadLag {
            worst_ms: self.worst_ms.swap(0, Ordering::Relaxed),
            waiting_ms: self.waiting_ms.load(Ordering::Relaxed),
            events,
        }
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MainThreadLag {
    worst_ms: u64,
    waiting_ms: u64,
    events: Vec<String>,
}

/// Notes a lifecycle step (e.g. "app paused") for the Diagnostics log.
#[cfg(any(mobile, target_os = "android"))]
pub(crate) fn event(app: &AppHandle, text: String) {
    if let Some(dog) = app.try_state::<Watchdog>() {
        dog.event(text);
    }
}

/// Starts the probe thread (once, at setup).
pub(crate) fn start(app: &AppHandle) {
    app.manage(Watchdog::default());
    let app = app.clone();
    let _ = std::thread::Builder::new()
        .name("pyxis-watchdog".into())
        .spawn(move || {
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
                    return; // the app is closing
                }
                let dog = app.state::<Watchdog>();
                loop {
                    match rx.recv_timeout(PROBE_EVERY) {
                        Ok(()) => {
                            dog.finished(asked.elapsed());
                            break;
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            let ms = u64::try_from(asked.elapsed().as_millis()).unwrap_or(u64::MAX);
                            dog.waiting_ms.store(ms, Ordering::Relaxed);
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
    app.try_state::<Watchdog>()
        .map(|d| d.take())
        .unwrap_or(MainThreadLag {
            worst_ms: 0,
            waiting_ms: 0,
            events: Vec::new(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_the_worst_delay_once_then_resets() {
        let dog = Watchdog::default();
        dog.finished(Duration::from_millis(40));
        dog.finished(Duration::from_millis(2500));
        dog.finished(Duration::from_millis(10));
        assert_eq!(
            dog.take(),
            MainThreadLag {
                worst_ms: 2500,
                waiting_ms: 0,
                events: Vec::new(),
            }
        );
        assert_eq!(
            dog.take(),
            MainThreadLag {
                worst_ms: 0,
                waiting_ms: 0,
                events: Vec::new(),
            }
        );
        dog.waiting_ms.store(3000, Ordering::Relaxed);
        assert_eq!(dog.take().waiting_ms, 3000);
    }

    #[test]
    fn lifecycle_steps_are_handed_over_once_and_capped() {
        let dog = Watchdog::default();
        for i in 0..10 {
            dog.event(format!("step {i}"));
        }
        let events = dog.take().events;
        assert_eq!(events.len(), MAX_EVENTS);
        assert_eq!(events[0], "step 2");
        assert!(dog.take().events.is_empty());
    }
}
