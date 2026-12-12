/// Session state as asserted by the UI (`SessionUnlock`/`SessionLock`).
///
/// No secret is held here: since Wi-Fi was removed, no request carries a
/// credential into pyxis-sysd (LAW-01.2: vault keys never cross either).
/// The vault write exposure (F1, LAW-03.4) requires an unlocked session, and
/// locking ends every exposure. The UI asserts the state; binding it to the
/// real UI process is H2.
pub(crate) struct Session {
    unlocked: bool,
}

impl Session {
    pub(crate) fn new() -> Self {
        Self { unlocked: false }
    }

    pub(crate) fn unlocked(&self) -> bool {
        self.unlocked
    }

    pub(crate) fn unlock(&mut self) {
        self.unlocked = true;
    }

    pub(crate) fn lock(&mut self) {
        self.unlocked = false;
    }
}
