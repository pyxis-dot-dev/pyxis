//! Main-thread watchdog state, for the diagnostics log.
//!
//! On Android the main thread draws the app and delivers every touch. If
//! something blocks it, the app looks frozen even though the UI thread or
//! worker threads are fine. Every half second a worker thread asks the host's
//! main thread to run an empty task and measures how long that took. The UI
//! asks for the worst delay since it last asked (`diag_ping`) and logs big
//! ones. Only timings; nothing about the vault.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::Serialize;

/// How often the main thread is probed.
pub const PROBE_EVERY: Duration = Duration::from_millis(500);

/// At most this many lifecycle steps wait for the UI.
pub const MAX_EVENTS: usize = 8;

#[derive(Default)]
pub struct Watchdog {
    /// Worst main-thread delay (ms) since the UI last asked.
    worst_ms: AtomicU64,
    /// How long the probe now waiting has waited (ms), 0 if none waits.
    waiting_ms: AtomicU64,
    /// Lifecycle steps (Suspended / Resumed) not yet handed to the UI.
    events: Mutex<Vec<String>>,
}

impl Watchdog {
    /// Records one finished probe.
    pub fn finished(&self, delay: Duration) {
        let ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        self.worst_ms.fetch_max(ms, Ordering::Relaxed);
        self.waiting_ms.store(0, Ordering::Relaxed);
    }

    /// Updates how long the currently pending probe has been waiting.
    pub fn set_waiting(&self, elapsed: Duration) {
        let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        self.waiting_ms.store(ms, Ordering::Relaxed);
    }

    /// Remembers one lifecycle step for the Diagnostics log (oldest dropped).
    pub fn event(&self, text: String) {
        let mut events = self.events.lock().unwrap_or_else(|e| e.into_inner());
        if events.len() >= MAX_EVENTS {
            events.remove(0);
        }
        events.push(text);
    }

    /// Takes the worst delay (and resets it), the current wait, and the
    /// lifecycle steps since the last call.
    pub fn take(&self) -> MainThreadLag {
        let events = std::mem::take(&mut *self.events.lock().unwrap_or_else(|e| e.into_inner()));
        MainThreadLag {
            worst_ms: self.worst_ms.swap(0, Ordering::Relaxed),
            waiting_ms: self.waiting_ms.load(Ordering::Relaxed),
            events,
        }
    }
}

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MainThreadLag {
    pub worst_ms: u64,
    pub waiting_ms: u64,
    pub events: Vec<String>,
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
        dog.set_waiting(Duration::from_millis(3000));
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
