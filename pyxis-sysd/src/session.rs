use std::sync::Arc;

use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub(crate) type SharedSecret = Arc<Mutex<Option<Zeroizing<String>>>>;

/// Session state and every credential buffer currently lent to an operation.
pub(crate) struct Session {
    unlocked: bool,
    active_buffers: Vec<SharedSecret>,
}

impl Session {
    pub(crate) fn new() -> Self {
        Self {
            unlocked: false,
            active_buffers: Vec::new(),
        }
    }

    pub(crate) fn unlocked(&self) -> bool {
        self.unlocked
    }

    pub(crate) fn unlock(&mut self) {
        self.unlocked = true;
    }

    pub(crate) fn require_unlocked(&self) -> Result<()> {
        if self.unlocked() {
            Ok(())
        } else {
            Err(Error::locked())
        }
    }

    pub(crate) fn register_active_buffer(&mut self, buffer: SharedSecret) -> Result<()> {
        self.require_unlocked()?;
        self.active_buffers.push(buffer);
        Ok(())
    }

    pub(crate) fn unregister_active_buffer(&mut self, buffer: &SharedSecret) {
        self.active_buffers
            .retain(|candidate| !Arc::ptr_eq(candidate, buffer));
    }

    /// Lock first, then synchronously take and zeroize every registered secret.
    pub(crate) async fn lock(&mut self) {
        self.unlocked = false;
        let active_buffers = std::mem::take(&mut self.active_buffers);
        for buffer in active_buffers {
            let mut slot = buffer.lock().await;
            if let Some(mut secret) = slot.take() {
                zeroize::Zeroize::zeroize(&mut secret);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::sync::Mutex;
    use zeroize::Zeroizing;

    use super::Session;

    #[tokio::test]
    async fn lock_clears_active_credentials() -> Result<(), crate::Error> {
        let mut session = Session::new();
        session.unlock();
        let secret = Arc::new(Mutex::new(Some(Zeroizing::new("secret".to_owned()))));
        session.register_active_buffer(secret.clone())?;

        session.lock().await;

        assert!(!session.unlocked());
        assert!(secret.lock().await.is_none());
        Ok(())
    }
}
