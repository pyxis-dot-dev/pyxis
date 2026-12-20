//! Byte progress for archive extraction and creation.
//!
//! Progress used to count members, so one large member sat at "0/x" for its
//! whole length, and the UI (which shows sizes and speed) read the counts as
//! bytes ("2 B of 3 B · 1 B/s"). Here progress is the bytes read from the
//! vault: the archive itself when extracting, the source files when creating.
//! [`super::reader::VaultEntryReader`] ticks it after every read-ahead refill,
//! so the bar moves inside a member too. The label still names the members.

use crate::providers::EventSink;
use crate::{Progress, ProgressUnit, guard};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Least time between two throttled updates.
const MIN_INTERVAL: Duration = Duration::from_millis(100);

pub struct ByteProgress {
    events: Arc<dyn EventSink>,
    label: Mutex<String>,
    /// Bytes read so far: the counter the vault readers add to.
    read: Arc<AtomicU64>,
    total: u64,
    start: Instant,
    /// Milliseconds after `start` of the last update sent.
    last_ms: AtomicU64,
    /// Set when the operation ends, so a late tick cannot bring back a bar
    /// that the final 0/0 update has hidden.
    finished: AtomicBool,
}

impl ByteProgress {
    /// `read` is the counter the operation's vault readers add to; `total`
    /// is how many bytes they will read in all.
    pub fn new(
        events: Arc<dyn EventSink>,
        label: String,
        read: Arc<AtomicU64>,
        total: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            events,
            label: Mutex::new(label),
            read,
            total,
            start: Instant::now(),
            last_ms: AtomicU64::new(0),
            finished: AtomicBool::new(false),
        })
    }

    /// The counter to hand to the vault readers.
    pub fn counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.read)
    }

    /// Changes the label and sends an update now.
    pub fn set_label(&self, label: String) {
        *guard(&self.label) = label;
        self.send();
    }

    /// Changes the label; it shows with the next update.
    pub fn set_label_quietly(&self, label: String) {
        *guard(&self.label) = label;
    }

    /// Sends an update unless one went out less than [`MIN_INTERVAL`] ago.
    pub fn tick(&self) {
        let now = self.elapsed_ms();
        let last = self.last_ms.load(Ordering::Relaxed);
        if now.saturating_sub(last) < MIN_INTERVAL.as_millis() as u64 {
            return;
        }
        if self
            .last_ms
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            self.send_unthrottled();
        }
    }

    /// No more updates from this operation.
    pub fn finish(&self) {
        self.finished.store(true, Ordering::SeqCst);
    }

    fn send(&self) {
        self.last_ms.store(self.elapsed_ms(), Ordering::Relaxed);
        self.send_unthrottled();
    }

    fn send_unthrottled(&self) {
        if self.finished.load(Ordering::SeqCst) {
            return;
        }
        // A reader can re-read (seeks back, headers at the end), so the
        // count may pass the total: never show more than 100%.
        let done = self.read.load(Ordering::Relaxed).min(self.total);
        let label = guard(&self.label).clone();
        self.events.progress(Progress {
            label,
            done,
            total: self.total,
            cancellable: true,
            unit: ProgressUnit::Bytes,
        });
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Recorder(Mutex<Vec<Progress>>);

    impl EventSink for Recorder {
        fn progress(&self, progress: Progress) {
            self.0.lock().unwrap().push(progress);
        }
    }

    #[test]
    fn sends_bytes_capped_at_the_total_and_throttles_ticks() {
        let rec = Arc::new(Recorder::default());
        let read = Arc::new(AtomicU64::new(0));
        let p = ByteProgress::new(rec.clone(), "Extracting (0/2)…".into(), read.clone(), 1000);
        p.set_label("Extracting (0/2)…".into());
        read.fetch_add(400, Ordering::Relaxed);
        // Right after an update: throttled.
        p.tick();
        assert_eq!(rec.0.lock().unwrap().len(), 1);
        std::thread::sleep(MIN_INTERVAL + Duration::from_millis(20));
        p.set_label_quietly("Extracting (1/2)…".into());
        p.tick();
        read.fetch_add(5000, Ordering::Relaxed);
        p.set_label("Extracting (2/2)…".into());
        let sent = rec.0.lock().unwrap().clone();
        assert_eq!(sent.len(), 3);
        assert!(
            sent.iter()
                .all(|e| e.unit == ProgressUnit::Bytes && e.total == 1000)
        );
        assert_eq!(
            (sent[1].label.as_str(), sent[1].done),
            ("Extracting (1/2)…", 400)
        );
        assert_eq!(sent[2].done, 1000, "re-reads must not go past 100%");
    }

    #[test]
    fn nothing_is_sent_after_finish() {
        let rec = Arc::new(Recorder::default());
        let p = ByteProgress::new(rec.clone(), "x".into(), Arc::new(AtomicU64::new(0)), 10);
        p.finish();
        p.set_label("y".into());
        std::thread::sleep(MIN_INTERVAL + Duration::from_millis(20));
        p.tick();
        assert!(rec.0.lock().unwrap().is_empty());
    }
}
