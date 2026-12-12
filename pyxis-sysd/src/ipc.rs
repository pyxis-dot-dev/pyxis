use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{
    boot::SecureBootState,
    error::{Error, ErrorCode},
    phrase::{Phrase, PhraseState},
    usb::UsbStorageDevice,
};

/// Requests accepted on `/run/pyxis/sysd.sock`.
///
/// No request carries a secret (Wi-Fi, the only one that did, was removed).
/// The manual `Debug` below stays so a future secret field is redacted by
/// default (LAW-07.1).
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    SessionUnlock,
    SessionLock,
    /// USB storage devices as usbguard sees them (all blocked by default).
    UsbStorageList,
    /// Authorize this one storage-only USB device (LAW-03.7).
    UsbStorageAllow {
        id: u32,
    },
    DevicesList,
    DeviceMount {
        device: String,
    },
    PanicLock,
    BootStatus,
    /// LAW-04.6: unseal the phrase stored with the vault directory
    /// `directory` on the read-only mount `/run/pyxis/mounts/<uuid>`.
    PhraseShow {
        uuid: String,
        directory: String,
    },
    /// LAW-00.5: seal `phrase` to this PC's TPM and save it in the live
    /// exposure of the volume `uuid`, replacing this PC's earlier phrase.
    /// Only while the session is unlocked.
    PhraseSave {
        uuid: String,
        phrase: Phrase,
    },
    /// LAW-03.4: expose `directory` of the volume on `device` read-write at
    /// `/run/pyxis/vaults/<uuid>`. Only while the session is unlocked. With
    /// `create`, sysd makes the new, empty directory itself; without it, the
    /// directory must already hold a vault.
    VaultExpose {
        device: String,
        directory: String,
        #[serde(default)]
        create: bool,
    },
    /// End the exposure of the volume `uuid` (the volume is left unmounted).
    VaultRelease {
        uuid: String,
    },
}

impl fmt::Debug for Request {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SessionUnlock => formatter.write_str("SessionUnlock"),
            Self::SessionLock => formatter.write_str("SessionLock"),
            Self::UsbStorageList => formatter.write_str("UsbStorageList"),
            Self::UsbStorageAllow { id } => formatter
                .debug_struct("UsbStorageAllow")
                .field("id", id)
                .finish(),
            Self::DevicesList => formatter.write_str("DevicesList"),
            Self::DeviceMount { device } => formatter
                .debug_struct("DeviceMount")
                .field("device", device)
                .finish(),
            Self::PanicLock => formatter.write_str("PanicLock"),
            Self::BootStatus => formatter.write_str("BootStatus"),
            Self::PhraseShow { uuid, directory } => formatter
                .debug_struct("PhraseShow")
                .field("uuid", uuid)
                .field("directory", directory)
                .finish(),
            Self::PhraseSave { uuid, phrase: _ } => formatter
                .debug_struct("PhraseSave")
                .field("uuid", uuid)
                .field("phrase", &"[REDACTED]")
                .finish(),
            Self::VaultExpose {
                device,
                directory,
                create,
            } => formatter
                .debug_struct("VaultExpose")
                .field("device", device)
                .field("directory", directory)
                .field("create", create)
                .finish(),
            Self::VaultRelease { uuid } => formatter
                .debug_struct("VaultRelease")
                .field("uuid", uuid)
                .finish(),
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Response {
    Ok,
    Session {
        unlocked: bool,
    },
    UsbStorage {
        devices: Vec<UsbStorageDevice>,
    },
    Devices {
        devices: Vec<RemovableDevice>,
    },
    Mounted(MountInfo),
    VaultExposed(VaultExposure),
    /// LAW-00.5: the phrase is saved; `replaced` older files of this PC went.
    PhraseSaved {
        replaced: usize,
    },
    PanicLocked {
        failures: Vec<PanicFailure>,
    },
    /// LAW-04.5: the UI shows a notice before unlock unless `verified`.
    BootStatus {
        secure_boot: SecureBootState,
        verified: bool,
    },
    /// LAW-04.6: `phrase` is present only when `state` is `shown`.
    Phrase {
        state: PhraseState,
        #[serde(skip_serializing_if = "Option::is_none")]
        phrase: Option<Phrase>,
    },
    Error {
        code: ErrorCode,
        message: &'static str,
    },
}

impl From<Error> for Response {
    fn from(error: Error) -> Self {
        Self::Error {
            code: error.code,
            message: error.message,
        }
    }
}

#[derive(Serialize)]
pub struct RemovableDevice {
    pub device: String,
    pub uuid: Option<String>,
    pub filesystem: Option<String>,
}

#[derive(Serialize)]
pub struct MountInfo {
    pub device: String,
    pub uuid: String,
    pub mount_point: String,
    pub filesystem: Option<String>,
}

/// A `LAW-03.4` vault directory exposure.
#[derive(Serialize)]
pub struct VaultExposure {
    pub device: String,
    pub uuid: String,
    pub directory: String,
    /// `/run/pyxis/vaults/<uuid>`, the only writable path on the volume.
    pub mount_point: String,
}

#[derive(Serialize)]
pub struct PanicFailure {
    pub step: &'static str,
    pub message: &'static str,
}

#[cfg(test)]
mod tests {
    use super::Request;

    /// Wi-Fi is not part of pyxisOS: its requests are unknown operations.
    #[test]
    fn wifi_requests_are_refused() {
        for op in ["wifi_scan", "wifi_connect", "wifi_disconnect"] {
            let json = format!(r#"{{"op":"{op}"}}"#);
            assert!(serde_json::from_str::<Request>(&json).is_err(), "{op}");
        }
    }

    /// The phrase never shows up in logs of a request.
    #[test]
    fn phrase_save_debug_is_redacted() {
        let request = serde_json::from_str::<Request>(
            r#"{"op":"phrase_save","uuid":"1234-ABCD","phrase":"secret heron"}"#,
        );
        let shown = format!("{:?}", request.as_ref().ok());
        assert!(
            shown.starts_with("Some(PhraseSave") && shown.contains("1234-ABCD"),
            "{shown}"
        );
        assert!(!shown.contains("heron"));
    }
}
