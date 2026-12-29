//! One long operation at a time, each with its own Cancel.
//!
//! The app shows one progress bar with one Cancel button. If two operations
//! ran at once, neither could say which one it means: a "Check" that was
//! started during an import used to take over Cancel, and the import could no
//! longer be stopped. So a second operation is refused while one is running.

use crate::{AppError, guard};
use pyxis_core::problem::Problem;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

/// How long a new operation waits for one that was cancelled and has not
/// stopped yet, for example because it is still writing a large page.
const STOPS_WITHIN: Duration = Duration::from_secs(10);

/// The operation that is running, if there is one.
#[derive(Default)]
pub(crate) struct Operations {
    running: Mutex<Option<Running>>,
    ended: Condvar,
    /// How many there have been, for tests.
    begun: AtomicUsize,
}

struct Running {
    cancelled: Arc<AtomicBool>,
    thread: ThreadId,
    /// How many [`Operation`]s it consists of.
    parts: usize,
}

/// Ends when it is dropped. Stays on its thread, which is how
/// [`Operations::begin`] knows the parts of an operation.
#[must_use = "the operation ends when this is dropped"]
pub(crate) struct Operation<'a> {
    all: &'a Operations,
    cancelled: Arc<AtomicBool>,
    not_send: PhantomData<*const ()>,
}

impl Operations {
    /// Starts an operation. Refused while another one is running. If that one
    /// was cancelled, it gets a moment to stop.
    ///
    /// What starts within an operation, on the same thread, is a part of it:
    /// it has the same Cancel, also if that was pressed before the part began.
    pub(crate) fn begin(&self) -> Result<Operation<'_>, AppError> {
        self.begin_within(STOPS_WITHIN)
    }

    fn begin_within(&self, patience: Duration) -> Result<Operation<'_>, AppError> {
        let started = Instant::now();
        let mut running = guard(&self.running);
        let cancelled = loop {
            let Some(other) = &mut *running else {
                let cancelled = Arc::default();
                *running = Some(Running {
                    cancelled: Arc::clone(&cancelled),
                    thread: thread::current().id(),
                    parts: 1,
                });
                self.begun.fetch_add(1, Ordering::Relaxed);
                break cancelled;
            };
            if other.thread == thread::current().id() {
                other.parts += 1;
                break other.cancelled.clone();
            }
            let left = patience.saturating_sub(started.elapsed());
            if !other.cancelled.load(Ordering::SeqCst) || left.is_zero() {
                return Err(AppError::kind(Problem::Busy));
            }
            running = (self.ended.wait_timeout(running, left))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        };
        Ok(Operation {
            all: self,
            cancelled,
            not_send: PhantomData,
        })
    }

    /// For what asks the user something first, and begins only after that:
    /// better to say it now than after the answer.
    pub(crate) fn check_free(&self) -> Result<(), AppError> {
        self.begin().map(drop)
    }

    pub(crate) fn is_running(&self) -> bool {
        guard(&self.running).is_some()
    }

    /// Whether this thread runs the operation.
    pub(crate) fn is_running_here(&self) -> bool {
        self.of_this_thread().is_some()
    }

    /// Whether this thread runs an operation that was cancelled.
    pub(crate) fn is_cancelled_here(&self) -> bool {
        (self.of_this_thread()).is_some_and(|cancelled| cancelled.load(Ordering::SeqCst))
    }

    fn of_this_thread(&self) -> Option<Arc<AtomicBool>> {
        (guard(&self.running).as_ref())
            .filter(|running| running.thread == thread::current().id())
            .map(|running| running.cancelled.clone())
    }

    pub(crate) fn begun(&self) -> usize {
        self.begun.load(Ordering::Relaxed)
    }

    /// Asks the running operation to stop. It does so by itself, soon.
    pub(crate) fn cancel(&self) {
        if let Some(running) = &*guard(&self.running) {
            running.cancelled.store(true, Ordering::SeqCst);
        }
    }
}

impl Operation<'_> {
    /// Is set when the user presses Cancel, or locks the vault.
    pub(crate) fn cancel_flag(&self) -> Arc<AtomicBool> {
        self.cancelled.clone()
    }
}

impl Drop for Operation<'_> {
    fn drop(&mut self) {
        let mut running = guard(&self.all.running);
        if let Some(this) = &mut *running {
            this.parts -= 1;
            if this.parts == 0 {
                *running = None;
                self.all.ended.notify_all();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panel::DragDropKind;
    use crate::providers::{EventSink, HostProviders};
    use crate::{AppService, DrainOps, Progress, Session};
    use pyxis_core::container::Container;
    use pyxis_core::vault::Algorithm;
    use std::fs;

    fn is_cancelled(operation: &Operation<'_>) -> bool {
        operation.cancel_flag().load(Ordering::SeqCst)
    }

    fn on_another_thread<T: Send>(f: impl FnOnce() -> T + Send) -> T {
        thread::scope(|scope| scope.spawn(f).join().unwrap())
    }

    #[test]
    fn a_second_operation_is_refused_and_leaves_the_first_its_cancel() {
        let all = Operations::default();
        assert!(!all.is_running());
        let first = all.begin().unwrap();
        assert!(all.is_running());
        on_another_thread(|| {
            assert_eq!(all.begin().err().unwrap().code, "busy");
            assert_eq!(all.check_free().unwrap_err().code, "busy");
        });
        assert!(!is_cancelled(&first));
        on_another_thread(|| all.cancel());
        assert!(is_cancelled(&first));

        drop(first);
        assert!(!all.is_running());
        all.cancel(); // Nothing is running, so this is not for the next one.
        assert!(!is_cancelled(&all.begin().unwrap()));
    }

    #[test]
    fn a_part_of_an_operation_has_the_same_cancel() {
        let all = Operations::default();
        let whole = all.begin().unwrap();
        drop(all.begin().unwrap());
        assert!(all.is_running(), "only the part has ended");
        on_another_thread(|| assert!(all.check_free().is_err()));
        // Between two parts.
        all.cancel();
        assert!(is_cancelled(&all.begin().unwrap()));
        drop(whole);
        assert!(!all.is_running());
    }

    #[test]
    fn a_new_operation_waits_for_a_cancelled_one() {
        let all = Operations::default();
        let slow = all.begin().unwrap();
        all.cancel();
        let short = Duration::from_millis(20);
        on_another_thread(|| assert!(all.begin_within(short).is_err()));
        thread::scope(|scope| {
            let next = scope.spawn(|| is_cancelled(&all.begin().unwrap()));
            thread::sleep(short);
            drop(slow);
            assert!(!next.join().unwrap());
        });
    }

    /// Runs `during` once, as soon as an import says how far it is.
    #[derive(Default)]
    struct DuringImport(Mutex<Option<Box<dyn FnOnce() + Send>>>);

    impl EventSink for DuringImport {
        fn progress(&self, progress: Progress) {
            if progress.label.starts_with("Encrypting")
                && let Some(act) = guard(&self.0).take()
            {
                act();
            }
        }
    }

    #[test]
    fn a_check_during_an_import_is_refused_and_leaves_the_import_its_cancel() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path().join("vault");
        fs::create_dir(&vault).unwrap();
        let (_header, key, lock, container) =
            Container::create_for_tests(&vault, b"testpass1", Algorithm::DEFAULT, 1024, 64)
                .unwrap();
        let events = Arc::new(DuringImport::default());
        let providers = HostProviders {
            events: events.clone(),
            ..HostProviders::default()
        };
        let svc = AppService::new_with_pyxis_os(providers, false, None);
        svc.install_session(Session::new(vault, key, lock, container), DrainOps::No);
        let files: Vec<_> = (0..3)
            .map(|n| tmp.path().join(format!("{n}.txt")))
            .collect();
        for file in &files {
            fs::write(file, b"hello").unwrap();
        }
        let import = || {
            svc.on_drag_drop(DragDropKind::Drop(files.clone()));
            svc.import_dropped(String::new(), Some(false), Some(false))
        };

        let refusals = Arc::new(Mutex::new(Vec::new()));
        *guard(&events.0) = Some({
            let (svc, refusals) = (svc.clone(), refusals.clone());
            Box::new(move || {
                on_another_thread(|| {
                    guard(&refusals).extend([
                        svc.check_container().err().unwrap().code,
                        svc.clean_up(false).err().unwrap().code,
                    ]);
                    assert!(svc.is_operation_running());
                    svc.cancel_operation();
                });
            })
        });
        let result = import().unwrap();
        assert_eq!(*guard(&refusals), ["busy", "busy"]);
        assert!(result.cancelled, "Cancel stops the import, not the check");
        assert!(result.added < files.len());

        assert!(!svc.is_operation_running());
        svc.check_container().unwrap();
        assert!(!import().unwrap().cancelled, "that Cancel is used up");
    }

    #[test]
    fn an_operation_that_panics_is_over() {
        let all = Operations::default();
        let result = thread::scope(|scope| {
            let panics = scope.spawn(|| {
                let _operation = all.begin().unwrap();
                panic!("on purpose");
            });
            panics.join()
        });
        assert!(result.is_err());
        assert!(!all.is_running());
    }
}
