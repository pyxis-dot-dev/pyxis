use tokio::sync::watch;

/// Session state as asserted by the UI (`SessionUnlock`/`SessionLock`).
///
/// No secret is held here: since Wi-Fi was removed, no request carries a
/// credential into pyxis-sysd (LAW-01.2: vault keys never cross either).
/// The vault write exposure (F1, LAW-03.4) requires an unlocked session, and
/// locking ends every exposure. The UI asserts the state; binding it to the
/// real UI process is H2.
pub(crate) struct Session {
    unlocked: bool,
    /// Bumped on every lock and unlock, so an operation that checked
    /// "unlocked" before a slow step can tell a lock-then-unlock in between
    /// from a session that stayed unlocked.
    generation: u64,
    /// Lock-free view of `unlocked_generation()`, so an in-flight exposure
    /// can re-check session state without contending on the session mutex.
    watch: watch::Sender<Option<u64>>,
}

impl Session {
    pub(crate) fn new() -> Self {
        let (watch, _) = watch::channel(None);
        Self {
            unlocked: false,
            generation: 0,
            watch,
        }
    }

    pub(crate) fn unlocked(&self) -> bool {
        self.unlocked
    }

    /// The unlocked session's generation, or `None` while locked.
    pub(crate) fn unlocked_generation(&self) -> Option<u64> {
        self.unlocked.then_some(self.generation)
    }

    /// Subscribe to live updates of `unlocked_generation()`.
    pub(crate) fn subscribe(&self) -> watch::Receiver<Option<u64>> {
        self.watch.subscribe()
    }

    pub(crate) fn unlock(&mut self) {
        self.unlocked = true;
        self.generation = self.generation.wrapping_add(1);
        self.watch.send_replace(self.unlocked_generation());
    }

    pub(crate) fn lock(&mut self) {
        self.unlocked = false;
        self.generation = self.generation.wrapping_add(1);
        self.watch.send_replace(self.unlocked_generation());
    }
}

#[cfg(test)]
mod tests {
    use super::Session;

    #[test]
    fn generation_changes_on_lock_then_unlock() {
        let mut session = Session::new();
        let watch = session.subscribe();
        assert_eq!(session.unlocked_generation(), None);
        assert_eq!(*watch.borrow(), None);

        session.unlock();
        let first = session.unlocked_generation();
        assert!(first.is_some());
        assert_eq!(*watch.borrow(), first);

        session.lock();
        assert_eq!(session.unlocked_generation(), None);
        assert_eq!(*watch.borrow(), None);

        session.unlock();
        assert!(session.unlocked_generation().is_some());
        assert_ne!(session.unlocked_generation(), first);
        assert_eq!(*watch.borrow(), session.unlocked_generation());
    }
}
