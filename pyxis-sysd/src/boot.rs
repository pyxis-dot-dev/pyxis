//! Boot trust state for the UI's "this PC did not verify pyxisOS" notice
//! (LAW-04.5, C2).
//!
//! Only the firmware's `SecureBoot` and `SetupMode` variables are read. With
//! Secure Boot on, the firmware verified shim against Microsoft's keys and
//! shim verified the UKI against the enrolled pyxisOS certificate, so the
//! system that is running is the one that was signed. With it off, nothing
//! was checked before the kernel started.

use std::{fs, io::ErrorKind, path::Path};

use serde::Serialize;

/// EFI global variable namespace (`EFI_GLOBAL_VARIABLE`).
const EFI_GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const EFIVARS: &str = "/sys/firmware/efi/efivars";
const EFI_DIR: &str = "/sys/firmware/efi";

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SecureBootState {
    /// Secure Boot enforced: the boot chain was verified.
    Enabled,
    /// Secure Boot off (or not supported by this firmware).
    Disabled,
    /// No platform key: the firmware accepts anything and lets software
    /// enroll keys. Not verified.
    SetupMode,
    /// The variables could not be read. Treated as not verified.
    Unknown,
}

impl SecureBootState {
    pub fn verified(self) -> bool {
        self == Self::Enabled
    }
}

/// The value byte of a boolean EFI variable: efivarfs files start with the
/// 4-byte attribute word, followed by the data.
fn parse_bool_var(raw: &[u8]) -> Option<bool> {
    match raw {
        [_, _, _, _, 0] => Some(false),
        [_, _, _, _, 1] => Some(true),
        _ => None,
    }
}

enum VarRead {
    Value(bool),
    Missing,
    Unreadable,
}

fn read_bool_var(efivars: &Path, name: &str) -> VarRead {
    match fs::read(efivars.join(format!("{name}-{EFI_GLOBAL}"))) {
        Ok(raw) => parse_bool_var(&raw).map_or(VarRead::Unreadable, VarRead::Value),
        Err(error) if error.kind() == ErrorKind::NotFound => VarRead::Missing,
        Err(_) => VarRead::Unreadable,
    }
}

fn state_from(efi_dir: &Path, efivars: &Path) -> SecureBootState {
    if !efi_dir.is_dir() {
        // Not booted through UEFI at all (LAW-04.5: unsupported, unverified).
        return SecureBootState::Disabled;
    }
    match read_bool_var(efivars, "SecureBoot") {
        // Firmware without Secure Boot support has no SecureBoot variable.
        VarRead::Missing | VarRead::Value(false) => SecureBootState::Disabled,
        VarRead::Unreadable => SecureBootState::Unknown,
        VarRead::Value(true) => match read_bool_var(efivars, "SetupMode") {
            VarRead::Value(false) => SecureBootState::Enabled,
            VarRead::Value(true) => SecureBootState::SetupMode,
            VarRead::Missing | VarRead::Unreadable => SecureBootState::Unknown,
        },
    }
}

pub fn secure_boot_state() -> SecureBootState {
    state_from(Path::new(EFI_DIR), Path::new(EFIVARS))
}

#[cfg(test)]
mod tests {
    use super::{SecureBootState, state_from};
    use std::{fs, path::PathBuf};

    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new(name: &str) -> std::io::Result<Self> {
            let root =
                std::env::temp_dir().join(format!("pyxis-sysd-boot-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("efi/efivars"))?;
            Ok(Self { root })
        }

        fn var(&self, name: &str, raw: &[u8]) -> std::io::Result<()> {
            fs::write(
                self.root
                    .join("efi/efivars")
                    .join(format!("{name}-8be4df61-93ca-11d2-aa0d-00e098032b8c")),
                raw,
            )
        }

        fn state(&self) -> SecureBootState {
            state_from(&self.root.join("efi"), &self.root.join("efi/efivars"))
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn enforced_secure_boot_is_verified() -> std::io::Result<()> {
        let fx = Fixture::new("enforced")?;
        fx.var("SecureBoot", &[6, 0, 0, 0, 1])?;
        fx.var("SetupMode", &[6, 0, 0, 0, 0])?;
        assert!(fx.state() == SecureBootState::Enabled);
        assert!(fx.state().verified());
        Ok(())
    }

    #[test]
    fn everything_else_is_not_verified() -> std::io::Result<()> {
        let fx = Fixture::new("off")?;
        assert!(fx.state() == SecureBootState::Disabled);
        fx.var("SecureBoot", &[6, 0, 0, 0, 0])?;
        assert!(fx.state() == SecureBootState::Disabled);
        fx.var("SecureBoot", &[6, 0, 0, 0, 1])?;
        fx.var("SetupMode", &[6, 0, 0, 0, 1])?;
        assert!(fx.state() == SecureBootState::SetupMode);
        fx.var("SetupMode", &[6, 0, 0])?;
        assert!(fx.state() == SecureBootState::Unknown);
        fx.var("SecureBoot", &[6, 0, 0, 0, 7])?;
        assert!(fx.state() == SecureBootState::Unknown);
        for state in [
            SecureBootState::Disabled,
            SecureBootState::SetupMode,
            SecureBootState::Unknown,
        ] {
            assert!(!state.verified());
        }
        Ok(())
    }

    #[test]
    fn no_uefi_is_not_verified() {
        let missing = std::env::temp_dir().join("pyxis-sysd-boot-no-such-dir");
        assert!(state_from(&missing, &missing.join("efivars")) == SecureBootState::Disabled);
    }
}
