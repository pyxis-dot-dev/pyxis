//! Phase 3 cryptographic security flows:
//! - Optional Keyfile 2FA (pick existing file or generate a 64-byte random
//!   keyfile, stream SHA-256 in Rust RAM without exposing paths or raw bytes
//!   to Dart, attach/replace/remove on unlocked vaults).
//! - Printable 256-bit Recovery Key (Header v3 Key Slot Type 2): strictly
//!   opt-in generation/rotation, removal, and emergency unlock + password reset.

use crate::errors::AppError;
use crate::providers::PickedEntry;
use crate::{AppService, DrainOps, Feature, Platform, guard};
use pyxis_core::problem::Problem;
use pyxis_core::recovery::{self, RecoveryKey, RecoveryKeyError};
use pyxis_core::store;
use pyxis_core::vault::{self, VaultError};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

fn display_name_for_path(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| "keyfile".to_owned())
}

fn display_name_for_uri(uri: &str) -> String {
    // Extract a clean tail without leaking raw `content://` authority/tree paths.
    let tail = uri.rsplit(['/', '%']).next().unwrap_or("keyfile").trim();
    if tail.is_empty() || tail.starts_with("content:") {
        "keyfile".to_owned()
    } else {
        tail.chars().take(64).collect()
    }
}

fn map_recovery_parse_err(e: RecoveryKeyError) -> AppError {
    AppError::with(Problem::InvalidRecoveryKey, e.to_string())
}

/// A keyfile's display filename and digest.
pub(crate) type Keyfile = (String, Zeroizing<[u8; 32]>);

fn map_keyfile_err(e: std::io::Error) -> AppError {
    if e.kind() == std::io::ErrorKind::InvalidInput {
        AppError::with(Problem::InvalidInput, e.to_string())
    } else {
        AppError::of(e)
    }
}

fn read_keyfile(path: &Path) -> Result<Keyfile, AppError> {
    let digest = recovery::keyfile_digest_path(path).map_err(map_keyfile_err)?;
    Ok((display_name_for_path(path), digest))
}

impl AppService {
    /// Reads and hashes a local keyfile path into `pending_keyfile` (used by
    /// desktop pickers, CLI/headless callers, and tests). Returns a safe display
    /// filename — never the full path or raw bytes.
    pub fn set_pending_keyfile_path(&self, path: PathBuf) -> Result<String, AppError> {
        let (name, digest) = read_keyfile(&path)?;
        *guard(&self.pending_keyfile) = Some((name.clone(), digest));
        Ok(name)
    }

    /// Clears any staged keyfile digest from RAM immediately.
    pub fn clear_pending_keyfile(&self) {
        *guard(&self.pending_keyfile) = None;
    }

    /// Opens the OS file picker to select a keyfile, streams its SHA-256 digest
    /// into Rust RAM (`pending_keyfile`), and returns a safe display filename.
    /// Returns `Ok(None)` if the user cancelled the picker.
    pub fn pick_keyfile(&self) -> Result<Option<String>, AppError> {
        let Some((name, digest)) = self.choose_keyfile()? else {
            return Ok(None);
        };
        *guard(&self.pending_keyfile) = Some((name.clone(), digest));
        Ok(Some(name))
    }

    /// Lets the user choose a keyfile. Returns its display filename and digest.
    pub(crate) fn choose_keyfile(&self) -> Result<Option<Keyfile>, AppError> {
        let _ticket = self.picker.begin();
        if Platform::CURRENT == Platform::Android {
            let Some(entries) = self.providers.picker.pick_files()? else {
                return Ok(None);
            };
            let Some(first) = entries.into_iter().next() else {
                return Ok(None);
            };
            return match first {
                PickedEntry::Path(path) => read_keyfile(&path).map(Some),
                PickedEntry::ContentUri(uri) => {
                    let mut file = self.providers.picker.open_content_read(&uri)?;
                    let digest = recovery::keyfile_digest(&mut file).map_err(map_keyfile_err)?;
                    Ok(Some((display_name_for_uri(&uri), digest)))
                }
            };
        }

        let Some(path) =
            self.providers
                .picker
                .pick_file(Some("Choose keyfile"), "All files", &[])?
        else {
            return Ok(None);
        };
        read_keyfile(&path).map(Some)
    }

    /// Generates a fresh 64-byte CSPRNG keyfile, saves it to a user-chosen
    /// location via the OS save dialog, stages its SHA-256 digest in
    /// `pending_keyfile`, and returns the display filename.
    pub fn generate_keyfile(&self) -> Result<Option<String>, AppError> {
        // It is for a new vault, or a new password.
        self.check_feature(Feature::SaveVaults)?;
        let _ticket = self.picker.begin();
        let raw = recovery::generate_keyfile_bytes();
        let digest = recovery::keyfile_digest(&mut &raw[..]).map_err(AppError::of)?;

        if Platform::CURRENT == Platform::Android {
            let Some((uri, name)) = self
                .providers
                .picker
                .pick_save_document("pyxis.keyfile", "application/octet-stream")?
            else {
                return Ok(None);
            };
            let mut file = self.providers.picker.open_content_write(&uri)?;
            if let Err(e) = file.write_all(&*raw).and_then(|()| file.sync_all()) {
                let _ = self.providers.picker.discard_document(&uri);
                return Err(AppError::of(e));
            }
            let display = if name.trim().is_empty() {
                "pyxis.keyfile".to_owned()
            } else {
                name
            };
            *guard(&self.pending_keyfile) = Some((display.clone(), digest));
            return Ok(Some(display));
        }

        let Some(dest) = self.providers.picker.save_file("pyxis.keyfile")? else {
            return Ok(None);
        };
        let parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let display = display_name_for_path(&dest);
        store::write_file_atomic(parent, &display, &*raw).map_err(AppError::of)?;
        *guard(&self.pending_keyfile) = Some((display.clone(), digest));
        Ok(Some(display))
    }

    /// Generates (or rotates) a 256-bit Printable Recovery Key (Header v3
    /// Key Slot Type 2) for the currently unlocked writable vault.
    ///
    /// Requires the user's current password (and uses the session's active
    /// keyfile digest if the vault has Keyfile 2FA enabled). Returns the
    /// formatted `PYXIS-XXXX-...` string ONCE; Pyxis never persists it in
    /// plaintext.
    pub fn generate_recovery_key(
        &self,
        current_password: Zeroizing<String>,
    ) -> Result<Zeroizing<String>, AppError> {
        self.ensure_not_rekeying()?;
        self.with_checked_session(|session| {
            session.require_new_header()?;
            let header = store::read_header(&session.dir).map_err(AppError::of)?;
            let active_kf = session.current_keyfile_digest();
            vault::unlock_with_keyfile(&header, current_password.as_bytes(), active_kf.as_deref())
                .map_err(|e| match e {
                    VaultError::WrongPasswordOrCorrupted => {
                        AppError::with(Problem::WrongPassword, "The current password is wrong.")
                    }
                    other => AppError::of(other),
                })?;
            let (new_header, rec_key) =
                session.with_key(|k| vault::add_recovery_slot(&header, k).map_err(AppError::of))?;
            session.container_write_updated_header(&header, &new_header)?;
            session.header_rewritten(new_header.to_bytes());
            self.quick_on_password_changed(&session.dir);
            Ok(rec_key.to_formatted())
        })
    }

    /// Removes the Recovery Key slot (Key Slot Type 2) from the unlocked vault.
    pub fn remove_recovery_key(&self, current_password: Zeroizing<String>) -> Result<(), AppError> {
        self.ensure_not_rekeying()?;
        self.with_checked_session(|session| {
            session.require_new_header()?;
            let header = store::read_header(&session.dir).map_err(AppError::of)?;
            let active_kf = session.current_keyfile_digest();
            vault::unlock_with_keyfile(&header, current_password.as_bytes(), active_kf.as_deref())
                .map_err(|e| match e {
                    VaultError::WrongPasswordOrCorrupted => {
                        AppError::with(Problem::WrongPassword, "The current password is wrong.")
                    }
                    other => AppError::of(other),
                })?;
            let new_header = session
                .with_key(|k| vault::remove_recovery_slot(&header, k).map_err(AppError::of))?;
            session.container_write_updated_header(&header, &new_header)?;
            session.header_rewritten(new_header.to_bytes());
            self.quick_on_password_changed(&session.dir);
            Ok(())
        })
    }

    /// Emergency unlock using a Recovery Key: verifies Slot 2, atomically
    /// resets the vault password (and optionally attaches a newly picked
    /// keyfile or clears Keyfile 2FA), optionally revokes the recovery key
    /// (`!keep_recovery`), and opens the unlocked session.
    pub fn unlock_with_recovery_key(
        &self,
        recovery_key: Zeroizing<String>,
        new_password: Zeroizing<String>,
        keep_recovery: bool,
        use_pending_keyfile: bool,
    ) -> Result<(), AppError> {
        // It sets a new password.
        self.check_feature(Feature::SaveVaults)?;
        self.ensure_not_rekeying()?;
        let rec = RecoveryKey::parse(&recovery_key).map_err(map_recovery_parse_err)?;
        if !pyxis_core::new_password_ok(new_password.as_bytes()) {
            return Err(AppError::of(VaultError::PasswordTooShort));
        }

        let new_kf = if use_pending_keyfile {
            let staged = guard(&self.pending_keyfile).clone().map(|(_, d)| d);
            if staged.is_none() {
                return Err(AppError::with(
                    Problem::KeyfileRequired,
                    "Pick or generate a keyfile first, or turn off keyfile 2FA.",
                ));
            }
            staged
        } else {
            None
        };

        let dir = guard(&self.pending).clone().ok_or("Pick a folder first.")?;
        self.check_vault_location(&dir)?;
        if self.is_remote(&dir) {
            // It would have to write the new password to the vault.
            return Err(crate::remote::view_only());
        }
        self.release_if_already_open(&dir);
        let (lock, header) = store::open_exclusive(&dir).map_err(AppError::of)?;
        self.check_layout(&header)?;
        let (new_header, key) = vault::reset_password_with_recovery_key(
            &header,
            &rec,
            new_password.as_bytes(),
            new_kf.as_deref(),
            None,
            keep_recovery,
        )
        .map_err(AppError::of)?;
        store::replace_header(&dir, &header, &new_header).map_err(AppError::of)?;
        self.quick_on_password_changed(&dir);
        self.remember_vault(&dir);
        self.clear_pending_keyfile();
        self.start_session_with_keyfile(dir, key, new_kf, lock, DrainOps::Yes)?;
        Ok(())
    }

    /// Attaches/replaces (when `attach_pending == true`) or removes (when
    /// `attach_pending == false`) Keyfile 2FA on the currently unlocked
    /// writable vault. Keeps the current password and master key.
    pub fn update_vault_keyfile(
        &self,
        current_password: Zeroizing<String>,
        attach_pending: bool,
    ) -> Result<(), AppError> {
        self.ensure_not_rekeying()?;
        let next_kf = if attach_pending {
            let staged = guard(&self.pending_keyfile).clone().map(|(_, d)| d);
            if staged.is_none() {
                return Err(AppError::with(
                    Problem::KeyfileRequired,
                    "Pick or generate a keyfile first.",
                ));
            }
            staged
        } else {
            None
        };

        self.with_checked_session(|session| {
            session.require_new_header()?;
            let old_kf = session.current_keyfile_digest();
            let new_header = session
                .container_change_password_with_keyfile(
                    current_password.as_bytes(),
                    old_kf.as_deref(),
                    current_password.as_bytes(),
                    next_kf.as_deref(),
                    None,
                )
                .map_err(|e| {
                    if e.code == "wrong-password" || e.code == "auth-failed" {
                        AppError::with(Problem::WrongPassword, "The current password is wrong.")
                    } else {
                        e
                    }
                })?;
            session.set_keyfile_digest(next_kf);
            session.header_rewritten(new_header.to_bytes());
            self.quick_on_password_changed(&session.dir);
            Ok(())
        })?;
        self.clear_pending_keyfile();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn test_service() -> std::sync::Arc<AppService> {
        AppService::new(crate::HostProviders::default())
    }

    /// Desktop "Generate keyfile": the saved keyfile must be owner-only
    /// (0o600) from the moment its inode appears — it is a 2FA secret.
    #[cfg(unix)]
    #[test]
    fn generated_keyfile_is_owner_only() {
        use crate::providers::{FilePickerProvider, HostProviders};
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;

        struct SaveTo(PathBuf);
        impl FilePickerProvider for SaveTo {
            fn save_file(&self, _suggested_name: &str) -> Result<Option<PathBuf>, AppError> {
                Ok(Some(self.0.clone()))
            }
        }

        let tmp = tempfile::TempDir::new().unwrap();
        let dest = tmp.path().join("pyxis.keyfile");
        let providers = HostProviders {
            picker: std::sync::Arc::new(SaveTo(dest.clone())),
            ..HostProviders::default()
        };
        let svc = AppService::new(providers);
        let name = svc.generate_keyfile().unwrap().expect("keyfile saved");
        assert_eq!(name, "pyxis.keyfile");
        assert_eq!(fs::metadata(&dest).unwrap().len(), 64);
        let mode = fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "generated keyfile must be owner-only");
    }

    #[test]
    fn keyfile_2fa_and_recovery_key_end_to_end() {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");
        fs::create_dir(&vault_dir).unwrap();
        let kf_path = tmp.path().join("usb.key");
        fs::write(&kf_path, b"secret-usb-keyfile-material-12345").unwrap();
        let wrong_kf = tmp.path().join("wrong.key");
        fs::write(&wrong_kf, b"different-keyfile-material").unwrap();

        let svc = test_service();
        let info = svc.set_pending_folder(vault_dir.clone()).unwrap();
        assert_eq!(info.kind, "empty");
        assert!(!info.requires_keyfile);

        // Stage keyfile and create vault with 2FA enabled.
        let kf_name = svc.set_pending_keyfile_path(kf_path.clone()).unwrap();
        assert_eq!(kf_name, "usb.key");
        svc.create_vault(
            Zeroizing::new("correct horse battery".into()),
            None,
            Some("low".into()),
            Some(64 * 1024),
            Some(16),
        )
        .unwrap();

        let details = svc.vault_details().unwrap();
        assert!(details.requires_keyfile);
        assert!(!details.has_recovery_key);

        // Generate Recovery Key while unlocked.
        let rec_formatted = svc
            .generate_recovery_key(Zeroizing::new("correct horse battery".into()))
            .unwrap();
        assert!(rec_formatted.starts_with("PYXIS-"));
        assert!(svc.vault_details().unwrap().has_recovery_key);

        // Lock and inspect folder metadata: both flags visible from header.
        svc.lock();
        let reopened_info = svc.set_pending_folder(vault_dir.clone()).unwrap();
        assert!(reopened_info.requires_keyfile);
        assert!(reopened_info.has_recovery_key);

        // Unlock without keyfile fails with keyfile-required.
        let err = svc
            .unlock(Zeroizing::new("correct horse battery".into()))
            .unwrap_err();
        assert_eq!(err.code, "keyfile-required");

        // Unlock with wrong keyfile fails closed.
        svc.set_pending_keyfile_path(wrong_kf).unwrap();
        assert!(
            svc.unlock(Zeroizing::new("correct horse battery".into()))
                .is_err()
        );

        // Unlock with right keyfile succeeds.
        svc.set_pending_keyfile_path(kf_path).unwrap();
        svc.unlock(Zeroizing::new("correct horse battery".into()))
            .unwrap();

        // Change password while unlocked works seamlessly (uses session's keyfile digest).
        svc.change_password(
            Zeroizing::new("correct horse battery".into()),
            Zeroizing::new("new strong passphrase".into()),
            None,
        )
        .unwrap();
        assert!(svc.vault_details().unwrap().requires_keyfile);

        // Rekey preserves keyfile 2FA and revokes the recovery key slot.
        let rk = svc
            .rekey_vault(Zeroizing::new("new strong passphrase".into()))
            .unwrap();
        assert!(!rk.cancelled);
        let after_rk = svc.vault_details().unwrap();
        assert!(after_rk.requires_keyfile);
        assert!(!after_rk.has_recovery_key);

        // Re-create recovery key, lock, and perform emergency recovery (bypassing password + keyfile).
        let rec2 = svc
            .generate_recovery_key(Zeroizing::new("new strong passphrase".into()))
            .unwrap();
        svc.lock();
        svc.set_pending_folder(vault_dir).unwrap();

        // Old revoked recovery key must fail.
        assert!(
            svc.unlock_with_recovery_key(
                rec_formatted,
                Zeroizing::new("emergency reset pw".into()),
                false,
                false,
            )
            .is_err()
        );

        // Active recovery key unlocks, sets new password, clears keyfile & recovery slot.
        svc.unlock_with_recovery_key(
            rec2,
            Zeroizing::new("emergency reset pw".into()),
            false,
            false,
        )
        .unwrap();
        let after_reset = svc.vault_details().unwrap();
        assert!(!after_reset.requires_keyfile);
        assert!(!after_reset.has_recovery_key);
    }
}
