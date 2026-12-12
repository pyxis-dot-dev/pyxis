/// Session state as asserted by the UI (`SessionUnlock`/`SessionLock`).
///
/// No secret is held here: since Wi-Fi was removed, no request carries a
/// credential into pyxis-sysd (LAW-01.2: vault keys never cross either).
/// Nothing reads the state yet: gating mounts on it is H1, and the vault
/// write exposure (F1, LAW-03.4) will require an unlocked session.
pub(crate) struct Session {
    unlocked: bool,
}

impl Session {
    pub(crate) fn new() -> Self {
        Self { unlocked: false }
    }

    #[cfg(test)]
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
