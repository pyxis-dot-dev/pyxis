//! `rekey`: give a vault a brand-new master key and re-encrypt every page.
//!
//! `passwd` only re-wraps the SAME master key under a new password. So a
//! copy of the old `vault.pxh` (in a backup, a sync service, a stolen USB
//! stick) plus the old password still unlocks that master key, and with it
//! the whole container, including files added later. `rekey` cuts that
//! link: the container is rewritten under a new random master key that no
//! old header can unwrap. See `container/rekey.rs` for the crash-safe
//! sequence and docs/THREAT_MODEL.md for what it can't undo.

use crate::store::{self, StoreError};
use crate::vault::VaultError;
use std::fmt;
use std::io::{self, ErrorKind};
use std::path::Path;

pub use crate::container::PENDING_HEADER;

#[derive(Debug)]
pub enum RekeyError {
    Io(io::Error),
    Vault(VaultError),
    /// The caller asked to stop (`RekeyObserver::should_stop`) BEFORE the
    /// commit. Everything was rolled back: the vault is exactly as before,
    /// still under the old key.
    Cancelled,
    /// Another program (or this one) already holds the vault's
    /// `.pyxis.lock`. Nothing was changed.
    Busy,
    /// Not enough free disk space for the temporary copy a container
    /// rekey needs (about as much as the reserved file). The original
    /// vault was not changed.
    NoDiskSpace,
    /// A degraded container is read-only; rekey is refused until it is
    /// recovered.
    UncertainState,
    /// Another program replaced `vault.pxc` while it was being re-encrypted
    /// (see `container/guard.rs`). Its version was left in place; nothing
    /// was rekeyed.
    ChangedOnDisk,
    /// A vault for a synced folder gets a new key as a copy
    /// ([`Container::convert`](crate::container::Container::convert)).
    SyncedVault,
    /// Only from tests: "the power went out here" (no cleanup runs).
    #[cfg(test)]
    SimulatedCrash,
}

impl fmt::Display for RekeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RekeyError::Io(e) => write!(f, "{e}"),
            RekeyError::Vault(e) => write!(f, "{e}"),
            RekeyError::Cancelled => write!(f, "rekey cancelled; nothing was changed"),
            RekeyError::Busy => write!(f, "this vault is already open in another program"),
            RekeyError::NoDiskSpace => write!(
                f,
                "there is not enough free disk space to rekey this container; the original vault was not changed"
            ),
            RekeyError::UncertainState => write!(
                f,
                "this container's two superblock copies do not both check out; changing it is refused until the vault is recovered"
            ),
            RekeyError::ChangedOnDisk => write!(
                f,
                "another program replaced the vault's files during the rekey; the vault was not rekeyed"
            ),
            RekeyError::SyncedVault => write!(
                f,
                "a vault for a synced folder cannot get a new encryption key in place; copy it into a new vault instead, the copy has a new key"
            ),
            #[cfg(test)]
            RekeyError::SimulatedCrash => write!(f, "simulated crash"),
        }
    }
}

impl std::error::Error for RekeyError {}

impl From<io::Error> for RekeyError {
    fn from(e: io::Error) -> Self {
        RekeyError::Io(e)
    }
}

impl From<StoreError> for RekeyError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Io(e) => RekeyError::Io(e),
            StoreError::Vault(e) => RekeyError::Vault(e),
            StoreError::Busy => RekeyError::Busy,
            StoreError::HeaderChanged => RekeyError::ChangedOnDisk,
        }
    }
}

/// What `rekey` did.
#[derive(Debug, Default)]
pub struct RekeyReport {
    /// Files re-encrypted under the new key.
    pub reencrypted: usize,
}

/// What `recover` found and did.
#[derive(Debug, PartialEq, Eq)]
pub enum Recovery {
    Nothing,
    /// An unfinished rekey was undone (this many `.rekey` files removed).
    RolledBack(usize),
    /// A committed rekey was finished (this many entries renamed into place).
    Finished(usize),
}

/// Optional algorithm or Argon2 change for a rekey. `None` keeps the
/// current value. New KDF settings
/// must pass the floors in [`crate::kdf::acceptable_for_new`].
#[derive(Default, Clone)]
pub struct RekeyOptions {
    pub algorithm: Option<crate::vault::Algorithm>,
    pub kdf: Option<crate::KdfParams>,
    /// Required when rekeying a Keyfile 2FA vault: SHA-256 digest of the
    /// keyfile, kept in `Zeroizing` memory.
    pub keyfile_digest: Option<zeroize::Zeroizing<[u8; 32]>>,
}

impl std::fmt::Debug for RekeyOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RekeyOptions")
            .field("algorithm", &self.algorithm)
            .field("kdf", &self.kdf)
            .field(
                "keyfile_digest",
                &self.keyfile_digest.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Someone watching a rekey: a progress bar, a Cancel button, a "you can't
/// cancel any more" switch. All three methods have a default ("do nothing",
/// "never stop"), so an observer only writes the ones it cares about.
///
/// Why a trait and not three closures? A trait groups the three hooks under
/// one name, and the desktop app can implement it on one small struct that
/// holds what it needs (the window handle, the Cancel flag).
pub trait RekeyObserver {
    /// `done` of `total` bytes of entry files have been re-encrypted.
    fn progress(&mut self, _done: u64, _total: u64) {}
    /// Asked often BEFORE the commit (between entries and between chunks).
    /// Returning true rolls everything back and ends with
    /// `RekeyError::Cancelled`. After the commit it is never asked again:
    /// from then on finishing is the only safe direction.
    fn should_stop(&self) -> bool {
        false
    }
    /// Called once, right after the commit point (the header rename). A UI
    /// should disable its Cancel button now.
    fn committed(&mut self) {}
}

/// The observer behind the simple `rekey()` (the CLI): progress only.
struct ProgressOnly<'a>(&'a mut dyn FnMut(u64, u64));

impl RekeyObserver for ProgressOnly<'_> {
    fn progress(&mut self, done: u64, total: u64) {
        (self.0)(done, total)
    }
}

/// Re-encrypts the whole vault under a new master key.
///
/// `progress(done, total)` counts bytes processed.
pub fn rekey(
    dir: &Path,
    password: &[u8],
    progress: &mut dyn FnMut(u64, u64),
) -> Result<RekeyReport, RekeyError> {
    let lock = store::VaultLock::try_exclusive(dir)?.ok_or(RekeyError::Busy)?;
    rekey_with_held_options(
        &lock,
        dir,
        password,
        &RekeyOptions::default(),
        &mut ProgressOnly(progress),
    )
}

/// Like [`rekey`], with an optional algorithm or Argon2 change, an
/// observer that can cancel (before the commit) and is told when the
/// commit happened, and a lock the caller already holds.
pub fn rekey_with_held_options(
    lock: &store::VaultLock,
    dir: &Path,
    password: &[u8],
    options: &RekeyOptions,
    observer: &mut dyn RekeyObserver,
) -> Result<RekeyReport, RekeyError> {
    if lock.dir() != dir {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "vault lock is for a different folder",
        )
        .into());
    }
    // A previous crashed attempt is cleaned up first.
    recover(dir, lock)?;
    crate::container::rekey::rekey_container(dir, password, options, observer, None, lock)
}

/// Finishes or undoes an interrupted rekey. Needs no password. The caller
/// must already hold an exclusive [`store::VaultLock`] for this vault so a
/// live rekey is not mistaken for a crash.
pub fn recover(dir: &Path, held: &store::VaultLock) -> io::Result<Recovery> {
    if held.dir() != dir {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "vault lock is for a different folder",
        ));
    }
    if crate::container::needs_recover(dir) {
        return crate::container::rekey::recover(dir, held);
    }
    Ok(Recovery::Nothing)
}

#[cfg(test)]
mod tests {
    use super::RekeyOptions;
    use zeroize::Zeroizing;

    #[test]
    fn rekey_options_debug_redacts_keyfile_digest() {
        let opts = RekeyOptions {
            keyfile_digest: Some(Zeroizing::new([0xAB; 32])),
            ..Default::default()
        };
        let rendered = format!("{opts:?}");
        assert!(rendered.contains("[REDACTED]"), "{rendered}");
        assert!(!rendered.contains("171"), "{rendered}");
    }
}
