//! pyxisOS (F9, `LAW-03.4`): unlock in two steps, so a vault folder becomes
//! writable only after its password is known to be right.
//!
//! 1. [`AppService::verify_password_readonly`] checks the password against
//!    the vault on the read-only mount. Nothing is written: no lock file, no
//!    crash recovery. The derived key waits in memory.
//! 2. The app then asks `pyxis-sysd` to expose the folder read-write, and
//!    [`AppService::unlock_verified`] opens that writable copy with the waiting
//!    key, after checking its header is byte-for-byte the one just verified.
//!
//! The waiting key is dropped (zeroized) on lock, on a new folder, and when
//! step 2 runs or fails. It never leaves this process.

use std::path::PathBuf;

use pyxis_core::{
    store,
    vault::{self, VaultKey},
};
use zeroize::Zeroizing;

use crate::{AppError, AppService, DrainOps, guard};

/// A key checked against the read-only copy of a vault. No `Debug`: it holds
/// the vault key.
pub(crate) struct VerifiedKey {
    /// The read-only folder the password was checked against.
    source: PathBuf,
    /// Its `vault.pxh`, exactly as verified (ciphertext; not secret).
    header: Vec<u8>,
    key: VaultKey,
    keyfile_digest: Option<Zeroizing<[u8; 32]>>,
}

impl AppService {
    /// Step 1: check `password` (and a staged keyfile) against the picked
    /// folder without writing anything to it.
    pub fn verify_password_readonly(&self, password: Zeroizing<String>) -> Result<(), AppError> {
        self.ensure_not_rekeying()?;
        *guard(&self.verified) = None;
        let dir = guard(&self.pending).clone().ok_or("Pick a folder first.")?;
        self.check_vault_location(&dir)?;
        let bytes =
            store::read_header_bytes(&dir.join(store::HEADER_FILE)).map_err(AppError::of)?;
        let header = vault::Header::from_bytes(&bytes).map_err(AppError::of)?;
        self.check_layout(&header)?;
        if crate::Platform::CURRENT.checks_unlock_memory() {
            crate::platform::check_unlock_memory(
                header.kdf().map_err(AppError::of)?.mem_kib,
                pyxis_core::kdf::available_memory_kib(),
            )?;
        }
        let pending_kf = guard(&self.pending_keyfile)
            .clone()
            .map(|(_, d)| d)
            .or_else(|| {
                self.current_session()
                    .and_then(|s| s.current_keyfile_digest())
            });
        let key = vault::unlock_with_keyfile(&header, password.as_bytes(), pending_kf.as_deref())
            .map_err(AppError::of)?;
        let keyfile_digest = if header.requires_keyfile() {
            pending_kf
        } else {
            None
        };
        *guard(&self.verified) = Some(VerifiedKey {
            source: dir,
            header: bytes,
            key,
            keyfile_digest,
        });
        Ok(())
    }

    /// Step 2: open the writable exposure `writable` of the vault verified in
    /// step 1. Takes the vault lock (and runs crash recovery) there, then
    /// refuses unless the header is unchanged, so the key is only ever used
    /// with the exact header it was derived from.
    pub fn unlock_verified(&self, writable: PathBuf) -> Result<(), AppError> {
        self.check_feature(crate::Feature::SaveVaults)?;
        self.ensure_not_rekeying()?;
        let verified = guard(&self.verified)
            .take()
            .ok_or("Type the password again.")?;
        self.check_vault_location(&writable)?;
        self.release_if_already_open(&writable);
        let (lock, _) = store::open_exclusive(&writable).map_err(AppError::of)?;
        let bytes =
            store::read_header_bytes(&writable.join(store::HEADER_FILE)).map_err(AppError::of)?;
        if bytes != verified.header {
            return Err(AppError::from(
                "The vault changed while it was being opened. Unlock it again.",
            ));
        }
        self.clear_pending_keyfile();
        *guard(&self.pending) = None;
        self.start_session_with_keyfile(
            writable,
            verified.key,
            verified.keyfile_digest,
            lock,
            DrainOps::Yes,
        )
    }

    /// The read-only folder of the key waiting for step 2, if any.
    pub fn verified_source(&self) -> Option<PathBuf> {
        guard(&self.verified).as_ref().map(|v| v.source.clone())
    }

    /// Drop a key waiting for step 2 (the exposure failed or was cancelled).
    pub fn forget_verified(&self) {
        *guard(&self.verified) = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn readonly_check_then_writable_open() {
        let tmp = TempDir::new().unwrap();
        let ro = tmp.path().join("ro");
        let rw = tmp.path().join("rw");
        fs::create_dir(&rw).unwrap();
        let svc = AppService::new(crate::HostProviders::default());
        svc.set_pending_folder(rw.clone()).unwrap();
        svc.create_vault(
            Zeroizing::new("correct horse battery".into()),
            None,
            Some("low".into()),
            Some(64 * 1024),
            Some(16),
        )
        .unwrap();
        svc.lock();
        fs::create_dir(&ro).unwrap();
        for name in [store::HEADER_FILE, store::CONTAINER_FILE] {
            fs::copy(rw.join(name), ro.join(name)).unwrap();
        }

        svc.set_pending_folder(ro.clone()).unwrap();
        assert!(
            svc.verify_password_readonly(Zeroizing::new("wrong password!".into()))
                .is_err()
        );
        assert!(svc.verified_source().is_none());
        svc.verify_password_readonly(Zeroizing::new("correct horse battery".into()))
            .unwrap();
        assert!(!ro.join(store::LOCK_FILE).exists(), "step 1 wrote nothing");
        assert_eq!(svc.verified_source(), Some(ro.clone()));
        svc.unlock_verified(rw.clone()).unwrap();
        assert!(svc.current_session().is_some());
        assert!(svc.verified_source().is_none());
        svc.lock();

        // A header that differs from the verified one is refused.
        svc.set_pending_folder(ro).unwrap();
        svc.verify_password_readonly(Zeroizing::new("correct horse battery".into()))
            .unwrap();
        let mut header = fs::read(rw.join(store::HEADER_FILE)).unwrap();
        let last = header.len() - 1;
        header[last] ^= 1;
        fs::write(rw.join(store::HEADER_FILE), header).unwrap();
        assert!(svc.unlock_verified(rw).is_err());
        assert!(svc.current_session().is_none());

        // Lock drops a waiting key.
        svc.verify_password_readonly(Zeroizing::new("correct horse battery".into()))
            .ok();
        svc.lock();
        assert!(svc.verified_source().is_none());
    }

    #[test]
    fn verify_password_readonly_while_degraded_session_open_leaves_session_intact() {
        use pyxis_core::container::{Container, SuperblockHealth};
        use pyxis_core::vault::Algorithm;

        let tmp = TempDir::new().unwrap();
        let rw = tmp.path().join("rw");
        let ro = tmp.path().join("ro");
        fs::create_dir(&rw).unwrap();
        fs::create_dir(&ro).unwrap();

        let pw = "correct horse battery";
        {
            let (_h, _k, lock, mut c) =
                Container::create_for_tests(&rw, pw.as_bytes(), Algorithm::DEFAULT, 1024, 16)
                    .unwrap();
            c.add(&lock, "kept.txt", b"safe-bytes").unwrap();
        }
        // Corrupt superblock slot 0 so opening `rw` yields a Degraded read-only session.
        let ctr_path = rw.join(store::CONTAINER_FILE);
        let mut ctr = fs::read(&ctr_path).unwrap();
        ctr[40] ^= 0xff;
        fs::write(&ctr_path, ctr).unwrap();
        for name in [store::HEADER_FILE, store::CONTAINER_FILE] {
            fs::copy(rw.join(name), ro.join(name)).unwrap();
        }

        let svc = AppService::new(crate::HostProviders::default());
        svc.set_pending_folder(ro.clone()).unwrap();
        svc.verify_password_readonly(Zeroizing::new(pw.into()))
            .unwrap();
        svc.unlock_verified(rw.clone()).unwrap();
        let session = svc.current_session().expect("degraded session open");
        assert_eq!(session.container_health(), Some(SuperblockHealth::Degraded));
        assert!(session.is_read_only());

        // Wrong password check against the read-only copy must fail without
        // disturbing the open degraded session.
        svc.set_pending_folder(ro.clone()).unwrap();
        assert!(
            svc.verify_password_readonly(Zeroizing::new("wrong password!".into()))
                .is_err()
        );
        svc.forget_verified();
        let still_open = svc.current_session().expect("session still open");
        assert!(still_open.is_read_only());
        assert_eq!(still_open.entry_list().unwrap().entries.len(), 1);
        assert_eq!(svc.verified_source(), None);

        // Right password check + forget_verified also leaves the open session intact.
        svc.set_pending_folder(ro).unwrap();
        svc.verify_password_readonly(Zeroizing::new(pw.into()))
            .unwrap();
        svc.forget_verified();
        assert!(svc.verified_source().is_none());
        let still_open = svc.current_session().expect("session still open");
        assert_eq!(still_open.entry_list().unwrap().entries[0].name, "kept.txt");
        svc.lock();
    }
}
