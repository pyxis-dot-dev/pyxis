use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    boot::SecureBootState,
    error::{Error, ErrorCode},
};

/// Requests accepted on `/run/pyxis/sysd.sock`.
///
/// This type deliberately has no derived `Debug`: Wi-Fi credentials are wrapped
/// in `Zeroizing` and the manual implementation below redacts them.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    SessionUnlock,
    SessionLock,
    WifiScan,
    WifiConnect {
        interface: String,
        ssid: String,
        #[serde(default)]
        passphrase: Option<Zeroizing<String>>,
    },
    WifiDisconnect {
        interface: String,
    },
    DevicesList,
    DeviceMount {
        device: String,
    },
    PanicLock,
    BootStatus,
}

impl fmt::Debug for Request {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SessionUnlock => formatter.write_str("SessionUnlock"),
            Self::SessionLock => formatter.write_str("SessionLock"),
            Self::WifiScan => formatter.write_str("WifiScan"),
            Self::WifiConnect {
                interface,
                ssid: _,
                passphrase,
            } => formatter
                .debug_struct("WifiConnect")
                .field("interface", interface)
                .field("ssid", &"[REDACTED]")
                .field("passphrase", &passphrase.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::WifiDisconnect { interface } => formatter
                .debug_struct("WifiDisconnect")
                .field("interface", interface)
                .finish(),
            Self::DevicesList => formatter.write_str("DevicesList"),
            Self::DeviceMount { device } => formatter
                .debug_struct("DeviceMount")
                .field("device", device)
                .finish(),
            Self::PanicLock => formatter.write_str("PanicLock"),
            Self::BootStatus => formatter.write_str("BootStatus"),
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
    WifiNetworks {
        networks: Vec<WifiNetwork>,
    },
    Devices {
        devices: Vec<RemovableDevice>,
    },
    Mounted(MountInfo),
    PanicLocked {
        failures: Vec<PanicFailure>,
    },
    /// LAW-04.5: the UI shows a notice before unlock unless `verified`.
    BootStatus {
        secure_boot: SecureBootState,
        verified: bool,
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
pub struct WifiNetwork {
    pub interface: String,
    pub ssid: String,
    pub security: String,
    pub connected: bool,
    pub signal_strength: Option<i16>,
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

#[derive(Serialize)]
pub struct PanicFailure {
    pub step: &'static str,
    pub message: &'static str,
}

#[cfg(test)]
mod tests {
    use super::Request;

    #[test]
    fn wifi_debug_redacts_credentials() -> Result<(), serde_json::Error> {
        let request: Request = serde_json::from_str(
            r#"{"op":"wifi_connect","interface":"wlan0","ssid":"private-network","passphrase":"correct horse battery staple"}"#,
        )?;
        let rendered = format!("{request:?}");

        assert!(!rendered.contains("private-network"));
        assert!(!rendered.contains("correct horse battery staple"));
        assert!(rendered.contains("[REDACTED]"));
        Ok(())
    }
}
