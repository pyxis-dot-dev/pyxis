//! "A system picker is open": the exception to "lock when the app goes to
//! the background" (Android).
//!
//! On Android the file picker is ANOTHER app's screen (an Activity). Opening
//! it sends Pyxis to the background, so Android sends `Suspended`, and the
//! normal rule (lock at once) would lock the vault in the middle of "Add
//! files…": the import that follows then fails. So:
//!
//! * Right before the picker opens, the command takes a [`PickerTicket`]
//!   ([`PickerGuard::begin`]). It is a RAII guard: when the command's call
//!   to the picker returns, however it returns (files picked, cancelled, an
//!   error, a panic), the ticket is dropped and the guard is clear again. It
//!   can't stay stuck.
//! * While a ticket is held, `Suspended` does NOT lock
//!   ([`PickerGuard::on_suspend`] answers [`OnSuspend::Skip`]), but only for
//!   [`PICKER_GRACE`] after the picker opened. After that it locks as usual,
//!   and a lock that was skipped is done when the time runs out
//!   ([`PickerGuard::expired`], called by a timer the caller starts).
//! * Once the picker has returned, `Suspended` locks again, as before. A
//!   lock skipped because of the picker is simply not done (the user came
//!   back from the picker); a later `Resumed` changes nothing.
//!
//! Plain logic with the time passed in, so it is unit-tested on any
//! computer. Several pickers at once (two commands) nest: the guard is
//! clear when the last one returns, and the grace time runs from the FIRST
//! one, so nesting can't stretch it.

// Only Android/iOS consult the guard (computers have no Suspended event).
#![cfg_attr(not(mobile), allow(dead_code))]

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How long a picker may keep the vault unlocked in the background. Long
/// enough to browse for a photo, short enough that a phone left with the
/// picker open still locks.
pub(crate) const PICKER_GRACE: Duration = Duration::from_secs(5 * 60);

/// What to do with a `Suspended` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OnSuspend {
    /// Lock now (no picker open, or it has been open too long).
    Lock,
    /// A picker is open: don't lock now. If the picker hasn't returned by
    /// `deadline`, call [`PickerGuard::expired`] with `generation` then.
    Skip { deadline: Instant, generation: u64 },
}

#[derive(Debug, Default)]
struct State {
    /// Pickers open right now (normally 0 or 1).
    open: u32,
    /// When the first of them opened.
    since: Option<Instant>,
    /// Counts picker sessions (0 -> 1 open), so a timer from an old session
    /// can't act on a new one.
    generation: u64,
    /// A `Suspended` was skipped during this session (a lock is owed if the
    /// picker doesn't come back in time).
    skipped: bool,
}

/// Shared by the commands that open a picker and the window-event handler.
#[derive(Debug, Default, Clone)]
pub(crate) struct PickerGuard(Arc<Mutex<State>>);

/// Held while one picker is open; dropping it ends that picker's guard.
#[derive(Debug)]
#[must_use = "the guard ends as soon as the ticket is dropped"]
pub(crate) struct PickerTicket(Arc<Mutex<State>>);

impl PickerGuard {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A picker is about to open.
    pub(crate) fn begin(&self) -> PickerTicket {
        self.begin_at(Instant::now())
    }

    pub(crate) fn begin_at(&self, now: Instant) -> PickerTicket {
        let mut s = self.state();
        if s.open == 0 {
            s.since = Some(now);
            s.generation += 1;
            s.skipped = false;
        }
        s.open += 1;
        PickerTicket(Arc::clone(&self.0))
    }

    /// Is a picker open (and still within its grace time) at `now`?
    #[cfg(test)]
    pub(crate) fn active_at(&self, now: Instant) -> bool {
        let s = self.state();
        within_grace(&s, now)
    }

    /// The app went to the background at `now`.
    pub(crate) fn on_suspend(&self, now: Instant) -> OnSuspend {
        let mut s = self.state();
        if !within_grace(&s, now) {
            return OnSuspend::Lock;
        }
        s.skipped = true;
        OnSuspend::Skip {
            deadline: s.since.map_or(now, |t| t + PICKER_GRACE),
            generation: s.generation,
        }
    }

    /// The timer from [`OnSuspend::Skip`] ran out at `now`: true if the
    /// skipped lock must be done now (the same picker is still open, a
    /// `Suspended` was skipped, and its grace time is over).
    pub(crate) fn expired(&self, now: Instant, generation: u64) -> bool {
        let s = self.state();
        s.open > 0 && s.generation == generation && s.skipped && !within_grace(&s, now)
    }
}

fn within_grace(s: &State, now: Instant) -> bool {
    s.open > 0
        && s.since
            .is_some_and(|t| now.saturating_duration_since(t) < PICKER_GRACE)
}

impl Drop for PickerTicket {
    fn drop(&mut self) {
        let mut s = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        s.open = s.open.saturating_sub(1);
        if s.open == 0 {
            s.since = None;
            s.skipped = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Duration = Duration::from_secs(60);

    #[test]
    fn no_picker_means_lock() {
        let g = PickerGuard::default();
        let t0 = Instant::now();
        assert_eq!(g.on_suspend(t0), OnSuspend::Lock);
        assert!(!g.active_at(t0));
    }

    #[test]
    fn picker_open_skips_the_lock_then_returning_clears_it() {
        let g = PickerGuard::default();
        let t0 = Instant::now();
        let ticket = g.begin_at(t0);
        assert!(g.active_at(t0));
        let OnSuspend::Skip {
            deadline,
            generation,
        } = g.on_suspend(t0 + MIN)
        else {
            panic!("a picker is open: no lock");
        };
        assert_eq!(deadline, t0 + PICKER_GRACE);
        drop(ticket); // the picker returned (picked or cancelled)
        assert!(!g.active_at(t0 + MIN));
        // Backgrounded AFTER the picker returned: locks as before.
        assert_eq!(g.on_suspend(t0 + 2 * MIN), OnSuspend::Lock);
        // The old timer finds nothing to do.
        assert!(!g.expired(t0 + PICKER_GRACE, generation));
    }

    #[test]
    fn the_grace_time_runs_out() {
        let g = PickerGuard::default();
        let t0 = Instant::now();
        let _ticket = g.begin_at(t0);
        let just_before = t0 + PICKER_GRACE - Duration::from_millis(1);
        assert!(matches!(g.on_suspend(just_before), OnSuspend::Skip { .. }));
        // Picker still open after 5 minutes: Suspended locks again.
        assert_eq!(g.on_suspend(t0 + PICKER_GRACE), OnSuspend::Lock);
        assert!(!g.active_at(t0 + PICKER_GRACE));
    }

    #[test]
    fn a_skipped_lock_is_done_when_the_guard_expires() {
        let g = PickerGuard::default();
        let t0 = Instant::now();
        let _ticket = g.begin_at(t0);
        let OnSuspend::Skip {
            deadline,
            generation,
        } = g.on_suspend(t0 + MIN)
        else {
            panic!("skip expected");
        };
        assert!(
            !g.expired(deadline - Duration::from_millis(1), generation),
            "not yet"
        );
        assert!(g.expired(deadline, generation), "time is up: lock");
        assert!(
            g.expired(deadline + MIN, generation),
            "a late timer still locks"
        );
    }

    #[test]
    fn nothing_to_expire_without_a_skipped_suspend() {
        let g = PickerGuard::default();
        let t0 = Instant::now();
        let _ticket = g.begin_at(t0);
        // The guard has a generation but nothing was skipped.
        assert!(!g.expired(t0 + PICKER_GRACE, 1));
    }

    #[test]
    fn dropping_the_ticket_any_way_clears_the_guard() {
        let g = PickerGuard::default();
        let t0 = Instant::now();
        // An error or a panic inside the picker call unwinds and drops it.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ticket = g.begin_at(t0);
            panic!("picker failed");
        }));
        assert!(result.is_err());
        assert!(!g.active_at(t0));
        assert_eq!(g.on_suspend(t0), OnSuspend::Lock);
        // Early return with `?` is the same: the ticket goes out of scope.
        let failing = |g: &PickerGuard| -> Result<(), ()> {
            let _ticket = g.begin_at(t0);
            Err::<(), ()>(())?;
            Ok(())
        };
        assert!(failing(&g).is_err());
        assert!(!g.active_at(t0));
    }

    #[test]
    fn nested_pickers_clear_on_the_last_and_keep_the_first_deadline() {
        let g = PickerGuard::default();
        let t0 = Instant::now();
        let first = g.begin_at(t0);
        let second = g.begin_at(t0 + 3 * MIN);
        let OnSuspend::Skip {
            deadline,
            generation,
        } = g.on_suspend(t0 + 4 * MIN)
        else {
            panic!("skip expected");
        };
        assert_eq!(
            deadline,
            t0 + PICKER_GRACE,
            "nesting doesn't extend the grace"
        );
        drop(first);
        assert!(g.active_at(t0 + 4 * MIN), "one picker still open");
        assert!(g.expired(t0 + PICKER_GRACE, generation));
        drop(second);
        assert!(!g.active_at(t0 + 4 * MIN));
        assert!(!g.expired(t0 + PICKER_GRACE, generation));
    }

    #[test]
    fn a_timer_from_an_old_picker_ignores_a_new_one() {
        let g = PickerGuard::default();
        let t0 = Instant::now();
        let old = g.begin_at(t0);
        let OnSuspend::Skip { generation, .. } = g.on_suspend(t0) else {
            panic!("skip expected");
        };
        drop(old);
        let _new = g.begin_at(t0 + 4 * MIN);
        assert!(matches!(g.on_suspend(t0 + 4 * MIN), OnSuspend::Skip { .. }));
        assert!(!g.expired(t0 + PICKER_GRACE, generation), "old generation");
    }

    #[test]
    fn resumed_after_the_picker_returned_changes_nothing() {
        // Suspended (skipped) -> picker returns -> Resumed: there is no
        // Resumed hook at all; the guard is simply clear and nothing locks.
        let g = PickerGuard::default();
        let t0 = Instant::now();
        let ticket = g.begin_at(t0);
        assert!(matches!(g.on_suspend(t0), OnSuspend::Skip { .. }));
        drop(ticket);
        assert!(!g.active_at(t0 + MIN));
        assert!(!g.expired(t0 + PICKER_GRACE, 1));
    }
}
