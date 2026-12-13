use std::fmt;

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, MapAccess, Visitor},
};

use crate::{
    boot::SecureBootState,
    error::{Error, ErrorCode},
    phrase::{Phrase, PhraseState},
    usb::UsbStorageDevice,
};

/// Requests accepted on `/run/pyxis/sysd.sock`.
///
/// `Deserialize` is implemented manually via `MapAccess` (rather than serde's
/// internally tagged enum `#[serde(tag = "op")]`) so `phrase_save`'s `phrase`
/// field is never buffered in serde's non-zeroizing `Content` representation
/// before `Phrase` wraps it (M5). The manual `Debug` below redacts `phrase`
/// and any future secret field by default (LAW-07.1).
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
    /// M8: safely unmount a read-only removable volume (refusing if a
    /// `LAW-03.4` vault exposure is active) and revoke its usbguard grant.
    DeviceEject {
        uuid: String,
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
    /// directory must already hold a vault. `uuid` is the volume the caller
    /// chose: sysd refuses if the device now holds another one (a stick
    /// swapped between listing and exposing), before anything is written.
    VaultExpose {
        device: String,
        uuid: String,
        directory: String,
        create: bool,
    },
    /// End the exposure of the volume `uuid` (the volume is left unmounted).
    VaultRelease {
        uuid: String,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum RequestOp {
    SessionUnlock,
    SessionLock,
    UsbStorageList,
    UsbStorageAllow,
    DevicesList,
    DeviceMount,
    DeviceEject,
    PanicLock,
    BootStatus,
    PhraseShow,
    PhraseSave,
    VaultExpose,
    VaultRelease,
}

impl Request {
    /// The IPC `op` name, for the audit line. Never a field value.
    pub(crate) const fn op_name(&self) -> &'static str {
        match self {
            Self::SessionUnlock => "session_unlock",
            Self::SessionLock => "session_lock",
            Self::UsbStorageList => "usb_storage_list",
            Self::UsbStorageAllow { .. } => "usb_storage_allow",
            Self::DevicesList => "devices_list",
            Self::DeviceMount { .. } => "device_mount",
            Self::DeviceEject { .. } => "device_eject",
            Self::PanicLock => "panic_lock",
            Self::BootStatus => "boot_status",
            Self::PhraseShow { .. } => "phrase_show",
            Self::PhraseSave { .. } => "phrase_save",
            Self::VaultExpose { .. } => "vault_expose",
            Self::VaultRelease { .. } => "vault_release",
        }
    }

    /// Read-only queries the UI polls (`devices_list` while a stick's
    /// volumes appear, `boot_status` at start); not worth an audit line each.
    /// `usb_storage_list` is logged: the UI asks once per start screen.
    pub(crate) const fn is_query(&self) -> bool {
        matches!(self, Self::DevicesList | Self::BootStatus)
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum RequestField {
    Op,
    Id,
    Device,
    Uuid,
    Directory,
    Phrase,
    Create,
}

fn next_once<'de, A, T>(
    slot: &mut Option<T>,
    name: &'static str,
    map: &mut A,
) -> Result<(), A::Error>
where
    A: MapAccess<'de>,
    T: Deserialize<'de>,
{
    if slot.is_some() {
        return Err(de::Error::duplicate_field(name));
    }
    *slot = Some(map.next_value()?);
    Ok(())
}

impl<'de> Deserialize<'de> for Request {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RequestVisitor;

        impl<'de> Visitor<'de> for RequestVisitor {
            type Value = Request;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a pyxis-sysd IPC request object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut op: Option<RequestOp> = None;
                let mut id: Option<u32> = None;
                let mut device: Option<String> = None;
                let mut uuid: Option<String> = None;
                let mut directory: Option<String> = None;
                let mut phrase: Option<Phrase> = None;
                let mut create: Option<bool> = None;

                while let Some(field) = map.next_key::<RequestField>()? {
                    match field {
                        RequestField::Op => next_once(&mut op, "op", &mut map)?,
                        RequestField::Id => next_once(&mut id, "id", &mut map)?,
                        RequestField::Device => next_once(&mut device, "device", &mut map)?,
                        RequestField::Uuid => next_once(&mut uuid, "uuid", &mut map)?,
                        RequestField::Directory => {
                            next_once(&mut directory, "directory", &mut map)?;
                        }
                        RequestField::Phrase => next_once(&mut phrase, "phrase", &mut map)?,
                        RequestField::Create => next_once(&mut create, "create", &mut map)?,
                    }
                }

                let op = op.ok_or_else(|| de::Error::missing_field("op"))?;
                let request = match op {
                    RequestOp::SessionUnlock => Request::SessionUnlock,
                    RequestOp::SessionLock => Request::SessionLock,
                    RequestOp::UsbStorageList => Request::UsbStorageList,
                    RequestOp::UsbStorageAllow => Request::UsbStorageAllow {
                        id: id.take().ok_or_else(|| de::Error::missing_field("id"))?,
                    },
                    RequestOp::DevicesList => Request::DevicesList,
                    RequestOp::DeviceMount => Request::DeviceMount {
                        device: device
                            .take()
                            .ok_or_else(|| de::Error::missing_field("device"))?,
                    },
                    RequestOp::DeviceEject => Request::DeviceEject {
                        uuid: uuid
                            .take()
                            .ok_or_else(|| de::Error::missing_field("uuid"))?,
                    },
                    RequestOp::PanicLock => Request::PanicLock,
                    RequestOp::BootStatus => Request::BootStatus,
                    RequestOp::PhraseShow => Request::PhraseShow {
                        uuid: uuid
                            .take()
                            .ok_or_else(|| de::Error::missing_field("uuid"))?,
                        directory: directory
                            .take()
                            .ok_or_else(|| de::Error::missing_field("directory"))?,
                    },
                    RequestOp::PhraseSave => Request::PhraseSave {
                        uuid: uuid
                            .take()
                            .ok_or_else(|| de::Error::missing_field("uuid"))?,
                        phrase: phrase
                            .take()
                            .ok_or_else(|| de::Error::missing_field("phrase"))?,
                    },
                    RequestOp::VaultExpose => Request::VaultExpose {
                        device: device
                            .take()
                            .ok_or_else(|| de::Error::missing_field("device"))?,
                        uuid: uuid
                            .take()
                            .ok_or_else(|| de::Error::missing_field("uuid"))?,
                        directory: directory
                            .take()
                            .ok_or_else(|| de::Error::missing_field("directory"))?,
                        create: create.take().unwrap_or(false),
                    },
                    RequestOp::VaultRelease => Request::VaultRelease {
                        uuid: uuid
                            .take()
                            .ok_or_else(|| de::Error::missing_field("uuid"))?,
                    },
                };

                // Reject any known field that does not belong to the chosen `op`
                // (equivalent to `#[serde(deny_unknown_fields)]`).
                if let Some(extra) = [
                    id.is_some().then_some("id"),
                    device.is_some().then_some("device"),
                    uuid.is_some().then_some("uuid"),
                    directory.is_some().then_some("directory"),
                    phrase.is_some().then_some("phrase"),
                    create.is_some().then_some("create"),
                ]
                .into_iter()
                .flatten()
                .next()
                {
                    return Err(de::Error::unknown_field(extra, &[]));
                }

                Ok(request)
            }
        }

        deserializer.deserialize_map(RequestVisitor)
    }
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
            Self::DeviceEject { uuid } => formatter
                .debug_struct("DeviceEject")
                .field("uuid", uuid)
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
                uuid,
                directory,
                create,
            } => formatter
                .debug_struct("VaultExpose")
                .field("device", device)
                .field("uuid", uuid)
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
    /// M8: the volume is unmounted and (when safe) its USB storage grant is
    /// revoked. Both fields are `false` when already unmounted with no grant.
    Ejected {
        unmounted: bool,
        usb_blocked: bool,
    },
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
    use crate::{error::ErrorCode, phrase::PhraseState, usb::UsbStorageDevice};

    /// The audit line names each op exactly as the client sent it, and only
    /// the polled read-only queries are left out.
    #[test]
    fn op_names_match_the_wire_and_queries_are_marked() {
        let cases = [
            (r#"{"op":"session_unlock"}"#, false),
            (r#"{"op":"session_lock"}"#, false),
            (r#"{"op":"usb_storage_list"}"#, false),
            (r#"{"op":"usb_storage_allow","id":3}"#, false),
            (r#"{"op":"devices_list"}"#, true),
            (r#"{"op":"device_mount","device":"/dev/sdb1"}"#, false),
            (r#"{"op":"device_eject","uuid":"1234-ABCD"}"#, false),
            (r#"{"op":"panic_lock"}"#, false),
            (r#"{"op":"boot_status"}"#, true),
            (
                r#"{"op":"phrase_show","uuid":"1234-ABCD","directory":"V"}"#,
                false,
            ),
            (
                r#"{"op":"phrase_save","uuid":"1234-ABCD","phrase":"blue heron"}"#,
                false,
            ),
            (
                r#"{"op":"vault_expose","device":"/dev/sdb1","uuid":"1234-ABCD","directory":"V","create":false}"#,
                false,
            ),
            (r#"{"op":"vault_release","uuid":"1234-ABCD"}"#, false),
        ];
        for (json, query) in cases {
            let parsed = serde_json::from_str::<Request>(json);
            assert!(parsed.is_ok(), "does not parse: {json}");
            let Ok(request) = parsed else { continue };
            let wire = json.split('"').nth(3).unwrap_or_default();
            assert_eq!(request.op_name(), wire);
            assert_eq!(request.is_query(), query, "{wire}");
        }
    }

    #[test]
    fn audit_codes_match_serde() {
        for code in [
            ErrorCode::InvalidRequest,
            ErrorCode::Locked,
            ErrorCode::NotFound,
            ErrorCode::Unsupported,
            ErrorCode::Conflict,
            ErrorCode::Io,
            ErrorCode::Dbus,
            ErrorCode::Mount,
            ErrorCode::Timeout,
            ErrorCode::Forbidden,
            ErrorCode::Busy,
        ] {
            assert_eq!(
                serde_json::to_string(&code).ok(),
                Some(format!("\"{}\"", code.as_str()))
            );
        }
        for state in [
            PhraseState::Shown,
            PhraseState::NoneSaved,
            PhraseState::NotUnsealed,
            PhraseState::NoTpm,
        ] {
            assert_eq!(
                serde_json::to_string(&state).ok(),
                Some(format!("\"{}\"", state.as_str()))
            );
        }
    }

    /// Wi-Fi is not part of pyxisOS: its requests are unknown operations.
    #[test]
    fn wifi_requests_are_refused() {
        for op in ["wifi_scan", "wifi_connect", "wifi_disconnect"] {
            let json = format!(r#"{{"op":"{op}"}}"#);
            assert!(serde_json::from_str::<Request>(&json).is_err(), "{op}");
        }
    }

    /// `phrase_save` parses with the right uuid and phrase regardless of JSON
    /// field order, including escaped characters.
    #[test]
    fn phrase_save_parses_in_any_field_order() {
        let standard = serde_json::from_str::<Request>(
            r#"{"op":"phrase_save","uuid":"1234-ABCD","phrase":"blue heron at dawn"}"#,
        );
        assert!(matches!(
            &standard,
            Ok(Request::PhraseSave { uuid, phrase })
                if uuid == "1234-ABCD" && phrase.as_str() == "blue heron at dawn"
        ));

        let phrase_first = serde_json::from_str::<Request>(
            r#"{"phrase":"heron \"quoted\" \u00e9","uuid":"5678-EF01","op":"phrase_save"}"#,
        );
        assert!(matches!(
            &phrase_first,
            Ok(Request::PhraseSave { uuid, phrase })
                if uuid == "5678-EF01" && phrase.as_str() == "heron \"quoted\" é"
        ));
    }

    /// Malformed `phrase_save` payloads are rejected cleanly.
    #[test]
    fn malformed_phrase_save_is_rejected() {
        let bad_cases = [
            // Missing required fields.
            r#"{"op":"phrase_save","uuid":"1234-ABCD"}"#,
            r#"{"op":"phrase_save","phrase":"blue heron"}"#,
            r#"{"uuid":"1234-ABCD","phrase":"blue heron"}"#,
            // Wrong field types.
            r#"{"op":"phrase_save","uuid":"1234-ABCD","phrase":123}"#,
            r#"{"op":"phrase_save","uuid":"1234-ABCD","phrase":null}"#,
            r#"{"op":"phrase_save","uuid":"1234-ABCD","phrase":["blue"]}"#,
            r#"{"op":"phrase_save","uuid":42,"phrase":"blue heron"}"#,
            // Unknown or cross-op fields.
            r#"{"op":"phrase_save","uuid":"1234-ABCD","phrase":"blue heron","extra":true}"#,
            r#"{"op":"phrase_save","uuid":"1234-ABCD","phrase":"blue heron","directory":"Vault"}"#,
            r#"{"op":"phrase_save","uuid":"1234-ABCD","phrase":"blue heron","create":false}"#,
            // Duplicate fields.
            r#"{"op":"phrase_save","uuid":"1234-ABCD","phrase":"a","phrase":"b"}"#,
            r#"{"op":"phrase_save","op":"phrase_save","uuid":"1234-ABCD","phrase":"a"}"#,
            // Non-object JSON.
            r#"["phrase_save","1234-ABCD","blue heron"]"#,
            r#""phrase_save""#,
        ];
        for json in bad_cases {
            assert!(serde_json::from_str::<Request>(json).is_err(), "{json}");
        }
    }

    /// Every other op still parses with the exact same wire format and rejects
    /// unexpected fields.
    #[test]
    fn all_other_ops_parse_and_reject_unexpected_fields() {
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"op":"session_unlock"}"#),
            Ok(Request::SessionUnlock)
        ));
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"op":"session_lock"}"#),
            Ok(Request::SessionLock)
        ));
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"op":"usb_storage_list"}"#),
            Ok(Request::UsbStorageList)
        ));
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"op":"usb_storage_allow","id":7}"#),
            Ok(Request::UsbStorageAllow { id: 7 })
        ));
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"op":"devices_list"}"#),
            Ok(Request::DevicesList)
        ));
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"op":"device_mount","device":"/dev/sda1"}"#),
            Ok(Request::DeviceMount { device }) if device == "/dev/sda1"
        ));
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"op":"device_eject","uuid":"1234-ABCD"}"#),
            Ok(Request::DeviceEject { uuid }) if uuid == "1234-ABCD"
        ));
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"uuid":"5678-EF01","op":"device_eject"}"#),
            Ok(Request::DeviceEject { uuid }) if uuid == "5678-EF01"
        ));
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"op":"panic_lock"}"#),
            Ok(Request::PanicLock)
        ));
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"op":"boot_status"}"#),
            Ok(Request::BootStatus)
        ));
        assert!(matches!(
            serde_json::from_str::<Request>(
                r#"{"op":"phrase_show","uuid":"1234-ABCD","directory":"Vault"}"#
            ),
            Ok(Request::PhraseShow { uuid, directory })
                if uuid == "1234-ABCD" && directory == "Vault"
        ));
        assert!(matches!(
            serde_json::from_str::<Request>(
                r#"{"op":"vault_expose","device":"/dev/sda1","uuid":"1234-ABCD","directory":"Vault"}"#
            ),
            Ok(Request::VaultExpose {
                device,
                uuid,
                directory,
                create: false,
            }) if device == "/dev/sda1" && uuid == "1234-ABCD" && directory == "Vault"
        ));
        assert!(matches!(
            serde_json::from_str::<Request>(
                r#"{"op":"vault_expose","device":"/dev/sda1","uuid":"1234-ABCD","directory":"Vault","create":true}"#
            ),
            Ok(Request::VaultExpose {
                device,
                uuid,
                directory,
                create: true,
            }) if device == "/dev/sda1" && uuid == "1234-ABCD" && directory == "Vault"
        ));
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"op":"vault_release","uuid":"1234-ABCD"}"#),
            Ok(Request::VaultRelease { uuid }) if uuid == "1234-ABCD"
        ));

        for bad in [
            r#"{"op":"boot_status","uuid":"1234-ABCD"}"#,
            r#"{"op":"boot_status","phrase":"blue heron"}"#,
            r#"{"op":"vault_expose","device":"/dev/sda1","uuid":"1234-ABCD","directory":"Vault","create":null}"#,
            // The volume must be named (a swapped stick is refused by uuid).
            r#"{"op":"vault_expose","device":"/dev/sda1","directory":"Vault","create":true}"#,
            r#"{"op":"usb_storage_allow"}"#,
            r#"{"op":"vault_release","device":"/dev/sda1"}"#,
            r#"{"op":"device_eject"}"#,
            r#"{"op":"device_eject","device":"/dev/sda1"}"#,
            r#"{"op":"device_eject","uuid":42}"#,
            r#"{"op":"device_eject","uuid":"1234-ABCD","directory":"Vault"}"#,
            r#"{"op":"device_eject","uuid":"1234-ABCD","extra":true}"#,
            r#"{"op":"device_eject","uuid":"1234-ABCD","uuid":"5678-EF01"}"#,
        ] {
            assert!(serde_json::from_str::<Request>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn device_eject_debug_and_response_format() {
        let request = Request::DeviceEject {
            uuid: "1234-ABCD".to_owned(),
        };
        let shown = format!("{request:?}");
        assert!(shown.contains("DeviceEject") && shown.contains("1234-ABCD"));

        let response = super::Response::Ejected {
            unmounted: true,
            usb_blocked: true,
        };
        let encoded = serde_json::to_string(&response).unwrap_or_default();
        assert_eq!(
            encoded,
            r#"{"result":"ejected","unmounted":true,"usb_blocked":true}"#
        );
    }

    /// The phrase never shows up in logs of a request.
    #[test]
    fn phrase_save_debug_is_redacted() {
        let request = serde_json::from_str::<Request>(
            r#"{"op":"phrase_save","uuid":"1234-ABCD","phrase":"quiet heron"}"#,
        );
        let shown = format!("{:?}", request.as_ref().ok());
        assert!(
            shown.starts_with("Some(PhraseSave")
                && shown.contains("1234-ABCD")
                && shown.contains("[REDACTED]"),
            "{shown}"
        );
        assert!(!shown.contains("heron"));
        assert!(!shown.contains("quiet"));
    }

    #[test]
    fn usb_storage_response_includes_boot_medium_field() {
        let response = super::Response::UsbStorage {
            devices: vec![
                UsbStorageDevice {
                    id: 1,
                    allowed: false,
                    storage_only: true,
                    boot_medium: true,
                    usb_id: "46f4:0001".to_owned(),
                    name: "QEMU USB HARDDRIVE".to_owned(),
                    serial: "pxvboot".to_owned(),
                    port: "1-1".to_owned(),
                },
                UsbStorageDevice {
                    id: 2,
                    allowed: false,
                    storage_only: true,
                    boot_medium: false,
                    usb_id: "46f4:0001".to_owned(),
                    name: "Vault Stick".to_owned(),
                    serial: "pxvphrase".to_owned(),
                    port: "1-2".to_owned(),
                },
            ],
        };
        let encoded = serde_json::to_string(&response).unwrap_or_default();
        assert_eq!(
            encoded,
            r#"{"result":"usb_storage","devices":[{"id":1,"allowed":false,"storage_only":true,"boot_medium":true,"usb_id":"46f4:0001","name":"QEMU USB HARDDRIVE","serial":"pxvboot","port":"1-1"},{"id":2,"allowed":false,"storage_only":true,"boot_medium":false,"usb_id":"46f4:0001","name":"Vault Stick","serial":"pxvphrase","port":"1-2"}]}"#
        );
    }
}
