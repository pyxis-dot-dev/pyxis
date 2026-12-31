//! USB storage authorization through usbguard's D-Bus API (C3, LAW-03.7).
//!
//! usbguard blocks every USB mass-storage device (`rules.conf`), the pyxisOS
//! boot stick included: after `toram` nothing reads it again (LAW-04.4). A
//! storage device becomes usable only when the user asks for that one device.
//! `pyxis-sysd` then authorizes it with `applyDevicePolicy` on
//! `org.usbguard1` (never the `usbguard` CLI, LAW-01.4), and only when every
//! interface of the device is mass storage, so a "stick" that is also a
//! keyboard or a network adapter is never let in. Panic lock blocks every
//! authorized storage device again (LAW-05.3).
//!
//! The device rules usbguard reports contain strings chosen by the device
//! (name, serial). They are parsed with quoting and escapes honoured, so text
//! inside a name can never pose as a rule keyword, and they reach the UI only
//! as short printable display strings.

use std::collections::HashSet;

use serde::Serialize;
use zbus::{Connection, Proxy};

use crate::{
    devices::UsbIdentity,
    error::{Error, ErrorCode, Result},
};

const USBGUARD_SERVICE: &str = "org.usbguard1";
const DEVICES_PATH: &str = "/org/usbguard1/Devices";
const DEVICES_INTERFACE: &str = "org.usbguard.Devices1";
/// `listDevices` query matching every device.
const MATCH_ALL: &str = "match";
/// `applyDevicePolicy` targets.
const TARGET_ALLOW: u32 = 0;
const TARGET_BLOCK: u32 = 1;
/// USB interface class of mass storage.
const MASS_STORAGE_CLASS: &str = "08";
/// Longest display string handed to the UI.
const MAX_DISPLAY_CHARS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    Allow,
    Block,
    Reject,
}

/// A USB device as usbguard reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct UsbDevice {
    id: u32,
    target: Target,
    usb_id: String,
    name: String,
    serial: String,
    port: String,
    /// Interface types as `CC:SS:PP` (class, subclass, protocol).
    interfaces: Vec<String>,
}

impl UsbDevice {
    fn is_mass_storage_interface(interface: &str) -> bool {
        interface.split(':').next() == Some(MASS_STORAGE_CLASS)
    }

    fn has_storage(&self) -> bool {
        self.interfaces
            .iter()
            .any(|interface| Self::is_mass_storage_interface(interface))
    }

    /// Every interface is mass storage (and there is at least one).
    fn is_storage_only(&self) -> bool {
        !self.interfaces.is_empty()
            && self
                .interfaces
                .iter()
                .all(|interface| Self::is_mass_storage_interface(interface))
    }

    /// True if this usbguard device matches a physical USB identity read from
    /// sysfs (`via-port`, case-insensitive `vvvv:pppp` id, and `serial`).
    fn matches_identity(&self, identity: &UsbIdentity) -> bool {
        !identity.port.is_empty()
            && !identity.usb_id.is_empty()
            && self.port == identity.port
            && self.usb_id.eq_ignore_ascii_case(&identity.usb_id)
            && self.serial == identity.serial
    }
}

/// What the UI sees of a USB storage device.
#[derive(Serialize)]
pub struct UsbStorageDevice {
    /// usbguard's device id: new for every plug-in, so a swapped device never
    /// inherits an earlier grant.
    pub id: u32,
    pub allowed: bool,
    /// Devices that are not storage-only are listed but cannot be allowed.
    pub storage_only: bool,
    /// True when this device matches a boot-only pyxisOS medium remembered at
    /// daemon startup (F9). The UI skips offering a "Use ..." button for it;
    /// `usb_storage_allow` still allows it if asked explicitly.
    pub boot_medium: bool,
    pub usb_id: String,
    pub name: String,
    pub serial: String,
    pub port: String,
}

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    Quoted(String),
    Open,
    Close,
}

/// Split a usbguard rule into words, quoted strings (`\"`, `\\` and `\xNN`
/// escapes decoded) and set braces.
fn tokenize(rule: &str) -> Option<Vec<Token>> {
    let mut tokens = Vec::new();
    let mut chars = rule.chars().peekable();
    while let Some(&next) = chars.peek() {
        if next.is_whitespace() {
            chars.next();
        } else if next == '{' {
            chars.next();
            tokens.push(Token::Open);
        } else if next == '}' {
            chars.next();
            tokens.push(Token::Close);
        } else if next == '"' {
            chars.next();
            let mut text = String::new();
            loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => match chars.next()? {
                        'x' => {
                            let high = chars.next()?.to_digit(16)?;
                            let low = chars.next()?.to_digit(16)?;
                            text.push(char::from_u32(high * 16 + low)?);
                        }
                        other => text.push(other),
                    },
                    other => text.push(other),
                }
            }
            tokens.push(Token::Quoted(text));
        } else {
            let mut word = String::new();
            while let Some(&character) = chars.peek() {
                if character.is_whitespace() || matches!(character, '{' | '}' | '"') {
                    break;
                }
                word.push(character);
                chars.next();
            }
            tokens.push(Token::Word(word));
        }
    }
    Some(tokens)
}

/// One attribute value: a single word or string, or a `{ ... }` set,
/// optionally after a set operator such as `one-of`.
fn attribute_values(tokens: &[Token], index: &mut usize) -> Option<Vec<String>> {
    let single = |token: &Token| match token {
        Token::Word(text) | Token::Quoted(text) => Some(text.clone()),
        Token::Open | Token::Close => None,
    };
    if let Some(Token::Word(operator)) = tokens.get(*index)
        && matches!(
            operator.as_str(),
            "all-of" | "one-of" | "none-of" | "equals" | "equals-ordered" | "match-all"
        )
        && tokens.get(*index + 1) == Some(&Token::Open)
    {
        *index += 1;
    }
    if tokens.get(*index) == Some(&Token::Open) {
        *index += 1;
        let mut values = Vec::new();
        loop {
            match tokens.get(*index)? {
                Token::Close => {
                    *index += 1;
                    return Some(values);
                }
                token => {
                    values.push(single(token)?);
                    *index += 1;
                }
            }
        }
    }
    let value = single(tokens.get(*index)?)?;
    *index += 1;
    Some(vec![value])
}

fn parse_device(id: u32, rule: &str) -> Option<UsbDevice> {
    let tokens = tokenize(rule)?;
    let target = match tokens.first()? {
        Token::Word(word) if word == "allow" => Target::Allow,
        Token::Word(word) if word == "block" => Target::Block,
        Token::Word(word) if word == "reject" => Target::Reject,
        _ => return None,
    };
    let mut device = UsbDevice {
        id,
        target,
        usb_id: String::new(),
        name: String::new(),
        serial: String::new(),
        port: String::new(),
        interfaces: Vec::new(),
    };
    let mut index = 1;
    while index < tokens.len() {
        let Token::Word(key) = &tokens[index] else {
            return None;
        };
        let key = key.clone();
        index += 1;
        let values = attribute_values(&tokens, &mut index)?;
        let first = values.first().cloned().unwrap_or_default();
        match key.as_str() {
            "id" => device.usb_id = first,
            "name" => device.name = first,
            "serial" => device.serial = first,
            "via-port" => device.port = first,
            "with-interface" => device.interfaces = values,
            _ => {}
        }
    }
    Some(device)
}

/// Printable characters only (no control, BiDi-override, or zero-width
/// characters), at most `MAX_DISPLAY_CHARS` of them.
fn display(text: &str) -> String {
    text.chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(c, '\u{061c}' | '\u{180e}' | '\u{feff}')
                && !('\u{200b}'..='\u{200f}').contains(&c)
                && !('\u{202a}'..='\u{202e}').contains(&c)
                && !('\u{2060}'..='\u{2069}').contains(&c)
        })
        .take(MAX_DISPLAY_CHARS)
        .collect()
}

/// Writes the D-Bus error to the journal and returns the generic IPC error.
/// usbguard and polkit errors name a device id at most, never a secret.
fn logged(error: &zbus::Error, message: &'static str) -> Error {
    eprintln!("pyxis-sysd: {message}: {error}");
    Error::dbus(message)
}

struct Usbguard {
    connection: Connection,
}

impl Usbguard {
    async fn connect() -> Result<Self> {
        let connection = Connection::system()
            .await
            .map_err(|_| Error::dbus("cannot connect to the system bus"))?;
        Ok(Self { connection })
    }

    async fn devices_proxy(&self) -> Result<Proxy<'_>> {
        Proxy::new(
            &self.connection,
            USBGUARD_SERVICE,
            DEVICES_PATH,
            DEVICES_INTERFACE,
        )
        .await
        .map_err(|_| Error::dbus("cannot create usbguard devices proxy"))
    }

    async fn devices(&self) -> Result<Vec<UsbDevice>> {
        let devices: Vec<(u32, String)> = self
            .devices_proxy()
            .await?
            .call("listDevices", &(MATCH_ALL,))
            .await
            .map_err(|error| logged(&error, "usbguard listDevices failed"))?;
        // A rule that does not parse is left out rather than guessed at.
        Ok(devices
            .iter()
            .filter_map(|(id, rule)| parse_device(*id, rule))
            .collect())
    }

    async fn apply(&self, id: u32, target: u32) -> Result<()> {
        let _rule: u32 = self
            .devices_proxy()
            .await?
            .call("applyDevicePolicy", &(id, target, false))
            .await
            .map_err(|error| logged(&error, "usbguard applyDevicePolicy failed"))?;
        Ok(())
    }
}

fn storage_devices_from_list(
    devices: &[UsbDevice],
    boot_media: &HashSet<UsbIdentity>,
) -> Vec<UsbStorageDevice> {
    devices
        .iter()
        .filter(|device| device.has_storage())
        .map(|device| UsbStorageDevice {
            id: device.id,
            allowed: device.target == Target::Allow,
            storage_only: device.is_storage_only(),
            boot_medium: boot_media
                .iter()
                .any(|identity| device.matches_identity(identity)),
            usb_id: display(&device.usb_id),
            name: display(&device.name),
            serial: display(&device.serial),
            port: display(&device.port),
        })
        .collect()
}

/// Every USB device with a mass-storage interface.
pub(crate) async fn list_storage(
    boot_media: &HashSet<UsbIdentity>,
) -> Result<Vec<UsbStorageDevice>> {
    let devices = Usbguard::connect().await?.devices().await?;
    Ok(storage_devices_from_list(&devices, boot_media))
}

/// Authorize exactly one storage-only device, on an explicit user request.
pub(crate) async fn allow_storage(id: u32) -> Result<()> {
    let usbguard = Usbguard::connect().await?;
    let devices = usbguard.devices().await?;
    let device = devices
        .iter()
        .find(|device| device.id == id)
        .ok_or(Error::new(ErrorCode::NotFound, "no such USB device"))?;
    if !device.is_storage_only() {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "only plain USB storage devices can be allowed",
        ));
    }
    if device.target == Target::Allow {
        return Ok(());
    }
    usbguard.apply(id, TARGET_ALLOW).await
}

/// Find the unique storage-bearing USB device at `port` with `usb_id`.
///
/// Returns `None` if no storage device matches or if more than one does
/// (never guesses).
fn find_matching_storage_id(devices: &[UsbDevice], port: &str, usb_id: &str) -> Option<u32> {
    if port.is_empty() || usb_id.is_empty() {
        return None;
    }
    let mut matches = devices.iter().filter(|device| {
        device.has_storage() && device.port == port && device.usb_id.eq_ignore_ascii_case(usb_id)
    });
    let first = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(first.id)
}

/// Look up usbguard's per-plug-in device id for the storage device at `port`
/// with `usb_id` (`vvvv:pppp`).
pub(crate) async fn find_storage_device_id(port: &str, usb_id: &str) -> Result<Option<u32>> {
    let devices = Usbguard::connect().await?.devices().await?;
    Ok(find_matching_storage_id(&devices, port, usb_id))
}

/// Revoke the authorization of one USB storage device by its per-plug-in
/// usbguard id (M8, LAW-03.7).
///
/// Returns `Ok(true)` if the device was allowed and is now blocked, or
/// `Ok(false)` if the device is already gone or already blocked/rejected.
pub(crate) async fn block_storage_by_id(id: u32) -> Result<bool> {
    let usbguard = Usbguard::connect().await?;
    let devices = usbguard.devices().await?;
    let Some(device) = devices.iter().find(|device| device.id == id) else {
        return Ok(false);
    };
    if !device.has_storage() {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "USB device is not mass storage",
        ));
    }
    if device.target != Target::Allow {
        return Ok(false);
    }
    usbguard.apply(id, TARGET_BLOCK).await?;
    Ok(true)
}

/// Panic lock: block every storage device that is allowed. Returns how many
/// could not be blocked.
pub(crate) async fn block_all_storage() -> Result<usize> {
    let usbguard = Usbguard::connect().await?;
    let mut failed = 0;
    for device in usbguard.devices().await? {
        if device.has_storage()
            && device.target == Target::Allow
            && usbguard.apply(device.id, TARGET_BLOCK).await.is_err()
        {
            failed += 1;
        }
    }
    Ok(failed)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use crate::devices::UsbIdentity;

    use super::{
        Target, display, find_matching_storage_id, parse_device, storage_devices_from_list,
    };

    type TestResult = Result<(), &'static str>;
    const UNPARSED: &str = "rule does not parse";

    const STICK: &str = r#"block id 46f4:0001 serial "pxvstick" name "QEMU USB HARDDRIVE" hash "abc=" parent-hash "def=" via-port "1-1" with-interface 08:06:50 with-connect-type "hotplug""#;

    #[test]
    fn parses_a_blocked_stick() -> TestResult {
        let device = parse_device(7, STICK).ok_or(UNPARSED)?;
        assert_eq!(device.id, 7);
        assert_eq!(device.target, Target::Block);
        assert_eq!(device.usb_id, "46f4:0001");
        assert_eq!(device.name, "QEMU USB HARDDRIVE");
        assert_eq!(device.serial, "pxvstick");
        assert_eq!(device.port, "1-1");
        assert!(device.has_storage());
        assert!(device.is_storage_only());
        Ok(())
    }

    #[test]
    fn a_storage_and_keyboard_device_is_not_storage_only() -> TestResult {
        let rule = r#"block id 1234:5678 name "stick" with-interface { 08:06:50 03:01:01 }"#;
        let device = parse_device(1, rule).ok_or(UNPARSED)?;
        assert_eq!(device.interfaces, ["08:06:50", "03:01:01"]);
        assert!(device.has_storage());
        assert!(!device.is_storage_only());
        Ok(())
    }

    #[test]
    fn text_inside_a_name_is_not_a_keyword() -> TestResult {
        // A hostile name that spells out a storage-only rule.
        let rule =
            r#"block id 1234:5678 name "x\" with-interface 08:06:50 \"" with-interface 03:01:01"#;
        let device = parse_device(2, rule).ok_or(UNPARSED)?;
        assert_eq!(device.name, r#"x" with-interface 08:06:50 ""#);
        assert_eq!(device.interfaces, ["03:01:01"]);
        assert!(!device.has_storage());
        Ok(())
    }

    #[test]
    fn hex_escapes_and_control_characters() -> TestResult {
        let rule = r#"allow id 1:2 name "a\x0ab\x1b[31m" with-interface 08:06:50"#;
        let device = parse_device(3, rule).ok_or(UNPARSED)?;
        assert_eq!(device.target, Target::Allow);
        assert_eq!(display(&device.name), "ab[31m");
        assert_eq!(display(&"n".repeat(200)).len(), 64);
        Ok(())
    }

    #[test]
    fn malformed_rules_are_refused() -> TestResult {
        for rule in [
            "",
            "permit id 1:2",
            r#"block name "unterminated"#,
            "block with-interface { 08:06:50",
            r#"block name "\x4""#,
        ] {
            assert!(parse_device(1, rule).is_none(), "{rule}");
        }
        Ok(())
    }

    #[test]
    fn a_device_without_interfaces_is_not_storage_only() -> TestResult {
        let device = parse_device(4, "block id 1:2").ok_or(UNPARSED)?;
        assert!(!device.is_storage_only());
        Ok(())
    }

    #[test]
    fn matching_storage_id_requires_unique_port_id_and_storage() -> TestResult {
        let storage = parse_device(
            7,
            r#"allow id 46f4:0001 serial "s1" name "Stick" via-port "1-1" with-interface 08:06:50"#,
        )
        .ok_or(UNPARSED)?;
        let other_stick = parse_device(
            8,
            r#"allow id 46f4:0001 serial "s2" name "Stick 2" via-port "1-2" with-interface 08:06:50"#,
        )
        .ok_or(UNPARSED)?;
        let keyboard = parse_device(
            9,
            r#"allow id 46f4:0001 name "Keyboard" via-port "1-3" with-interface 03:01:01"#,
        )
        .ok_or(UNPARSED)?;

        let devices = vec![storage.clone(), other_stick, keyboard];
        assert_eq!(
            find_matching_storage_id(&devices, "1-1", "46f4:0001"),
            Some(7)
        );
        assert_eq!(
            find_matching_storage_id(&devices, "1-1", "46F4:0001"),
            Some(7)
        );
        assert_eq!(
            find_matching_storage_id(&devices, "1-2", "46f4:0001"),
            Some(8)
        );
        // Keyboard on port 1-3 is never matched even with same usb_id.
        assert_eq!(find_matching_storage_id(&devices, "1-3", "46f4:0001"), None);
        // Wrong port or wrong usb_id never matches.
        assert_eq!(find_matching_storage_id(&devices, "1-4", "46f4:0001"), None);
        assert_eq!(find_matching_storage_id(&devices, "1-1", "1234:5678"), None);
        assert_eq!(find_matching_storage_id(&devices, "", "46f4:0001"), None);
        assert_eq!(find_matching_storage_id(&devices, "1-1", ""), None);
        // Ambiguous duplicate port+id returns None rather than guessing.
        let duplicate = vec![storage.clone(), storage];
        assert_eq!(
            find_matching_storage_id(&duplicate, "1-1", "46f4:0001"),
            None
        );
        Ok(())
    }

    #[test]
    fn boot_medium_matching_checks_port_usb_id_and_serial() -> TestResult {
        let boot_stick = parse_device(
            1,
            r#"block id 46F4:0001 serial "pxvboot" name "QEMU USB HARDDRIVE" via-port "1-1" with-interface 08:06:50"#,
        )
        .ok_or(UNPARSED)?;
        let different_port = parse_device(
            2,
            r#"block id 46f4:0001 serial "pxvboot" name "QEMU USB HARDDRIVE" via-port "1-2" with-interface 08:06:50"#,
        )
        .ok_or(UNPARSED)?;
        let different_serial_same_port = parse_device(
            3,
            r#"block id 46f4:0001 serial "pxvphrase" name "QEMU USB HARDDRIVE" via-port "1-1" with-interface 08:06:50"#,
        )
        .ok_or(UNPARSED)?;
        let different_vendor_same_port = parse_device(
            4,
            r#"block id 1234:5678 serial "pxvboot" name "Other Stick" via-port "1-1" with-interface 08:06:50"#,
        )
        .ok_or(UNPARSED)?;
        let empty_serial_same_port = parse_device(
            5,
            r#"block id 46f4:0001 serial "" name "No Serial Stick" via-port "1-1" with-interface 08:06:50"#,
        )
        .ok_or(UNPARSED)?;

        let mut boot_media = HashSet::new();
        boot_media.insert(UsbIdentity {
            port: "1-1".to_owned(),
            usb_id: "46f4:0001".to_owned(),
            serial: "pxvboot".to_owned(),
        });

        let listed = storage_devices_from_list(
            &[
                boot_stick,
                different_port,
                different_serial_same_port,
                different_vendor_same_port,
                empty_serial_same_port,
            ],
            &boot_media,
        );
        assert_eq!(listed.len(), 5);
        assert!(listed[0].boot_medium);
        assert!(!listed[1].boot_medium);
        assert!(!listed[2].boot_medium);
        assert!(!listed[3].boot_medium);
        assert!(!listed[4].boot_medium);

        // Fail safe after an M6 restart (empty remembered set): mark nothing.
        let empty = HashSet::new();
        let listed_after_restart = storage_devices_from_list(
            &[parse_device(
                1,
                r#"block id 46f4:0001 serial "pxvboot" name "QEMU USB HARDDRIVE" via-port "1-1" with-interface 08:06:50"#,
            )
            .ok_or(UNPARSED)?],
            &empty,
        );
        assert_eq!(listed_after_restart.len(), 1);
        assert!(!listed_after_restart[0].boot_medium);

        // A malformed remembered identity with empty port or usb_id never matches.
        let mut incomplete = HashSet::new();
        incomplete.insert(UsbIdentity {
            port: String::new(),
            usb_id: "46f4:0001".to_owned(),
            serial: "pxvboot".to_owned(),
        });
        incomplete.insert(UsbIdentity {
            port: "1-1".to_owned(),
            usb_id: String::new(),
            serial: "pxvboot".to_owned(),
        });
        let listed_incomplete = storage_devices_from_list(
            &[parse_device(
                1,
                r#"block id 46f4:0001 serial "pxvboot" name "QEMU USB HARDDRIVE" via-port "1-1" with-interface 08:06:50"#,
            )
            .ok_or(UNPARSED)?],
            &incomplete,
        );
        assert!(!listed_incomplete[0].boot_medium);
        Ok(())
    }

    #[test]
    fn display_strips_bidi_and_zero_width_characters() {
        let hostile = "Safe\u{202E}txt\u{200B}\u{FEFF}\u{2066}Drive\x07";
        assert_eq!(display(hostile), "SafetxtDrive");
    }

    #[test]
    fn storage_interface_requires_exact_class_08() -> Result<(), &'static str> {
        let fake_class = parse_device(
            1,
            r#"block id 1234:5678 serial "s" name "Fake" via-port "1-1" with-interface 080:06:50"#,
        )
        .ok_or(UNPARSED)?;
        assert!(!fake_class.has_storage());
        assert!(!fake_class.is_storage_only());
        Ok(())
    }
}
