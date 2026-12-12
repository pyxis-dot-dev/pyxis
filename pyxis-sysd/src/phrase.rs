//! C4 / LAW-04.6: show the user's anti-evil-maid phrase before unlock.
//!
//! The phrase is sealed per PC with `systemd-creds` (signed PCR 11 policy plus
//! literal PCR 7, no host key; LAW-00.5) and kept on the vault medium in
//! `<vault directory>/pyxisos-phrase/<16 hex>.cred`. sysd reads those files
//! from the read-only mount and asks systemd's varlink Credentials service to
//! unseal them: no `systemd-creds` process is spawned (AGENTS rule 3). Only
//! the genuine pyxisOS boot on the PC that sealed a file can unseal it.

use std::{
    fmt,
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::{fs::OpenOptionsExt, net::UnixStream},
    path::{Path, PathBuf},
    time::Duration,
};

use nix::fcntl::OFlag;
use serde::{Serialize, Serializer};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    devices::valid_component,
    error::{Error, ErrorCode, Result},
};

const CREDENTIALS_SOCKET: &str = "/run/systemd/io.systemd.Credentials";
const MOUNT_ROOT: &str = "/run/pyxis/mounts";
const TPM_SYSFS: &str = "/sys/class/tpm/tpm0";
/// Directory inside the vault directory, and the name sealed into each file.
pub(crate) const PHRASE_DIRECTORY: &str = "pyxisos-phrase";
const CREDENTIAL_NAME: &str = "pyxisos-phrase";
/// One file per PC; more than this is not a vault medium sysd will parse.
const MAX_FILES: usize = 32;
const MAX_FILE_BYTES: u64 = 16 * 1024;
const MAX_PHRASE_CHARS: usize = 128;
/// Unsealing takes a few TPM round trips; a stuck TPM must not hang sysd.
const VARLINK_TIMEOUT: Duration = Duration::from_secs(30);

/// The unsealed phrase. Zeroized on drop; never printed.
pub struct Phrase(Zeroizing<String>);

impl fmt::Debug for Phrase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Phrase([REDACTED])")
    }
}

impl Serialize for Phrase {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// What the UI shows before the unlock screen (LAW-04.6).
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PhraseState {
    /// A phrase unsealed: the stick and this PC's boot are genuine.
    Shown,
    /// No phrase file on this vault medium.
    NoneSaved,
    /// Phrase files exist, none unseals here: a new PC, or not the genuine
    /// boot. On a PC that showed the phrase before: do not unlock.
    NotUnsealed,
    /// This PC has no TPM, so no phrase can be shown.
    NoTpm,
}

/// No control, BiDi-override or zero-width characters (Vault Law 11).
fn visible_text(text: &str) -> bool {
    text.chars().all(|c| {
        !c.is_control()
            && !matches!(c, '\u{061c}' | '\u{180e}' | '\u{feff}')
            && !('\u{200b}'..='\u{200f}').contains(&c)
            && !('\u{202a}'..='\u{202e}').contains(&c)
            && !('\u{2060}'..='\u{2069}').contains(&c)
    })
}

/// A vault directory name, as Vault Law 11 restricts names: one component,
/// no `.`/`..`, separators, NUL, control, BiDi or zero-width characters.
pub(crate) fn valid_vault_directory(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\'])
        && visible_text(name)
}

fn is_sealed_file_name(name: &str) -> bool {
    name.strip_suffix(".cred").is_some_and(|stem| {
        stem.len() == 16
            && stem
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn valid_phrase(text: &str) -> bool {
    let count = text.chars().count();
    (1..=MAX_PHRASE_CHARS).contains(&count) && text == text.trim() && visible_text(text)
}

/// A real directory, not a symlink.
fn is_real_directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_dir())
}

/// The sealed files of one vault directory on a read-only mount.
fn sealed_files(uuid: &str, directory: &str) -> Result<Vec<PathBuf>> {
    let vault = Path::new(MOUNT_ROOT).join(uuid).join(directory);
    if !is_real_directory(&Path::new(MOUNT_ROOT).join(uuid)) || !is_real_directory(&vault) {
        return Err(Error::new(ErrorCode::NotFound, "vault directory not found"));
    }
    let phrases = vault.join(PHRASE_DIRECTORY);
    match fs::symlink_metadata(&phrases) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(Error::io("cannot inspect the phrase directory")),
        Ok(metadata) if !metadata.file_type().is_dir() => {
            return Err(Error::invalid("phrase directory is not a directory"));
        }
        Ok(_) => {}
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(&phrases).map_err(|_| Error::io("cannot list phrase files"))? {
        let entry = entry.map_err(|_| Error::io("cannot list phrase files"))?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !is_sealed_file_name(&name) {
            continue;
        }
        let path = entry.path();
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file()) {
            files.push(path);
        }
    }
    if files.len() > MAX_FILES {
        return Err(Error::invalid("too many phrase files"));
    }
    files.sort();
    Ok(files)
}

fn read_sealed_file(path: &Path) -> Result<String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(OFlag::O_NOFOLLOW.bits())
        .open(path)
        .map_err(|_| Error::io("cannot open a phrase file"))?;
    let metadata = file
        .metadata()
        .map_err(|_| Error::io("cannot inspect a phrase file"))?;
    if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
        return Err(Error::invalid("phrase file is not a small regular file"));
    }
    let mut blob = String::new();
    file.read_to_string(&mut blob)
        .map_err(|_| Error::invalid("phrase file is not text"))?;
    let blob = blob.trim().to_owned();
    if blob.is_empty() || !blob.bytes().all(is_base64_byte) {
        return Err(Error::invalid("phrase file is not a sealed credential"));
    }
    Ok(blob)
}

fn is_base64_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')
}

/// Standard Base64 with padding, as systemd's varlink API returns it.
fn decode_base64(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    fn value(byte: u8) -> Option<u32> {
        Some(match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    }
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len() / 4 * 3));
    for (index, chunk) in bytes.chunks(4).enumerate() {
        let last = index == bytes.len() / 4 - 1;
        let padding = chunk.iter().rev().take_while(|&&b| b == b'=').count();
        if padding > 2 || (padding > 0 && !last) {
            return None;
        }
        let mut group = 0u32;
        for &byte in &chunk[..4 - padding] {
            group = (group << 6) | value(byte)?;
        }
        group <<= 6 * padding as u32;
        let decoded = [(group >> 16) as u8, (group >> 8) as u8, group as u8];
        out.extend_from_slice(&decoded[..3 - padding]);
    }
    Some(out)
}

/// One varlink call on systemd's Credentials socket. `Err` carries the
/// varlink error name (for the journal; it names no secret).
fn varlink_decrypt(blob: &str) -> std::result::Result<Zeroizing<String>, String> {
    let mut stream =
        UnixStream::connect(CREDENTIALS_SOCKET).map_err(|_| "connect failed".to_owned())?;
    stream
        .set_read_timeout(Some(VARLINK_TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(VARLINK_TIMEOUT)))
        .map_err(|_| "socket setup failed".to_owned())?;
    let request = json!({
        "method": "io.systemd.Credentials.Decrypt",
        "parameters": {
            "name": CREDENTIAL_NAME,
            "blob": blob,
            "scope": "system",
            "allowNull": false,
        },
    });
    let mut message = serde_json::to_vec(&request).map_err(|_| "encode failed".to_owned())?;
    message.push(0);
    stream
        .write_all(&message)
        .map_err(|_| "write failed".to_owned())?;
    // The reply holds the phrase in Base64: keep every copy zeroizing.
    let mut reply = Zeroizing::new(Vec::new());
    let mut byte = [0u8; 1];
    loop {
        stream
            .read_exact(&mut byte)
            .map_err(|_| "read failed".to_owned())?;
        if byte[0] == 0 {
            break;
        }
        if reply.len() >= 64 * 1024 {
            return Err("reply too large".to_owned());
        }
        reply.push(byte[0]);
    }
    let reply: Value = serde_json::from_slice(&reply).map_err(|_| "bad reply".to_owned())?;
    if let Some(error) = reply.get("error").and_then(Value::as_str) {
        return Err(error.chars().take(96).collect());
    }
    let data = reply
        .get("parameters")
        .and_then(|parameters| parameters.get("data"))
        .and_then(Value::as_str)
        .ok_or_else(|| "reply without data".to_owned())?;
    let bytes = decode_base64(data).ok_or_else(|| "bad Base64".to_owned())?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "phrase is not UTF-8".to_owned())?;
    Ok(Zeroizing::new(text.to_owned()))
}

fn show_blocking(uuid: &str, directory: &str) -> Result<(PhraseState, Option<Phrase>)> {
    if !valid_component(uuid, 64) || !valid_vault_directory(directory) {
        return Err(Error::invalid("invalid vault location"));
    }
    let files = sealed_files(uuid, directory)?;
    if files.is_empty() {
        return Ok((PhraseState::NoneSaved, None));
    }
    if !Path::new(TPM_SYSFS).exists() {
        return Ok((PhraseState::NoTpm, None));
    }
    for path in files {
        let Ok(blob) = read_sealed_file(&path) else {
            continue;
        };
        match varlink_decrypt(&blob) {
            Ok(text) if valid_phrase(&text) => {
                return Ok((PhraseState::Shown, Some(Phrase(text))));
            }
            Ok(_) => eprintln!("pyxis-sysd: phrase: unsealed text is not a valid phrase"),
            Err(reason) => eprintln!("pyxis-sysd: phrase: not unsealed: {reason}"),
        }
    }
    Ok((PhraseState::NotUnsealed, None))
}

/// LAW-04.6: the phrase of the vault directory `directory` on the read-only
/// mount `/run/pyxis/mounts/<uuid>`, if this PC's genuine boot can unseal it.
pub(crate) async fn show(uuid: String, directory: String) -> Result<(PhraseState, Option<Phrase>)> {
    tokio::task::spawn_blocking(move || show_blocking(&uuid, &directory))
        .await
        .map_err(|_| Error::io("phrase task failed"))?
}

#[cfg(test)]
mod tests {
    use super::{decode_base64, is_sealed_file_name, valid_phrase, valid_vault_directory};

    #[test]
    fn base64_round_trips_known_vectors() {
        for (encoded, plain) in [
            ("", ""),
            ("Zg==", "f"),
            ("Zm8=", "fo"),
            ("Zm9v", "foo"),
            ("Zm9vYmFy", "foobar"),
            ("cHl4aXMgcGhyYXNl", "pyxis phrase"),
        ] {
            let decoded = decode_base64(encoded).map(|bytes| bytes.to_vec());
            assert_eq!(decoded.as_deref(), Some(plain.as_bytes()), "{encoded}");
        }
        for bad in ["Zg=", "Z===", "Zg==Zg==", "Zm9v!A==", "@@@@"] {
            assert!(decode_base64(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn only_hex_credential_names_are_read() {
        assert!(is_sealed_file_name("0123456789abcdef.cred"));
        assert!(!is_sealed_file_name("0123456789ABCDEF.cred"));
        assert!(!is_sealed_file_name("0123456789abcde.cred"));
        assert!(!is_sealed_file_name("../0123456789abcdef.cred"));
        assert!(!is_sealed_file_name("0123456789abcdef.cred.tmp"));
    }

    #[test]
    fn vault_directory_names_follow_vault_law_11() {
        assert!(valid_vault_directory("My Vault"));
        assert!(valid_vault_directory("Tresor-2026_ü"));
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "a\0b",
            "a\nb",
            "a\u{202e}b",
            "a\u{200b}b",
        ] {
            assert!(!valid_vault_directory(bad), "{bad:?}");
        }
    }

    #[test]
    fn phrases_are_short_printable_text() {
        assert!(valid_phrase("blue heron at dawn"));
        assert!(!valid_phrase(""));
        assert!(!valid_phrase(" padded"));
        assert!(!valid_phrase("line\nbreak"));
        assert!(!valid_phrase("hidden\u{202e}text"));
        assert!(!valid_phrase(&"x".repeat(129)));
    }
}
