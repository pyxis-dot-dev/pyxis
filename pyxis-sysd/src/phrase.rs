//! C4 / LAW-04.6: show the user's anti-evil-maid phrase before unlock.
//!
//! The phrase is sealed per PC with `systemd-creds` (signed PCR 11 policy plus
//! literal PCR 7, no host key; LAW-00.5) and kept on the vault medium in
//! `<vault directory>/pyxisos-phrase/<16 hex>.cred`. sysd reads those files
//! from the read-only mount and asks systemd's varlink Credentials service to
//! unseal them: no `systemd-creds` process is spawned (AGENTS rule 3). Only
//! the genuine pyxisOS boot on the PC that sealed a file can unseal it.
//!
//! Saving (LAW-00.5) seals through varlink `Encrypt` and writes the file only
//! into a live `LAW-03.4` exposure, `/run/pyxis/vaults/<uuid>/pyxisos-phrase`.
//! "This PC's file" is whichever file unseals here: saving replaces those, so
//! no PC identifier is ever written to the stick.

use std::{
    fmt,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    time::Duration,
};

use nix::fcntl::OFlag;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::{
    devices::{is_mount_point, valid_component},
    error::{Error, ErrorCode, Result},
    exposure::VAULT_ROOT,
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
/// Varlink buffers are allocated once at this size and never grow.
const MAX_REPLY_BYTES: usize = 64 * 1024;
const MAX_REQUEST_BYTES: usize = 32 * 1024;
/// Unsealing takes a few TPM round trips; a stuck TPM must not hang sysd.
const VARLINK_TIMEOUT: Duration = Duration::from_secs(30);

/// A phrase: unsealed for the UI, or sent by the UI to be sealed. Zeroized
/// on drop; never printed.
pub struct Phrase(Zeroizing<String>);

impl Phrase {
    #[cfg(test)]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for Phrase {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct PhraseVisitor;

        impl serde::de::Visitor<'_> for PhraseVisitor {
            type Value = Phrase;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a phrase string")
            }

            fn visit_str<E: serde::de::Error>(
                self,
                value: &str,
            ) -> std::result::Result<Self::Value, E> {
                let mut text = Zeroizing::new(String::with_capacity(value.len()));
                text.push_str(value);
                Ok(Phrase(text))
            }

            fn visit_string<E: serde::de::Error>(
                self,
                value: String,
            ) -> std::result::Result<Self::Value, E> {
                Ok(Phrase(Zeroizing::new(value)))
            }
        }

        deserializer.deserialize_str(PhraseVisitor)
    }
}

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

impl PhraseState {
    /// The wire name (`snake_case`), for the audit line. Never the phrase.
    pub(crate) const fn as_str(&self) -> &'static str {
        match self {
            Self::Shown => "shown",
            Self::NoneSaved => "none_saved",
            Self::NotUnsealed => "not_unsealed",
            Self::NoTpm => "no_tpm",
        }
    }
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
    list_sealed(&vault.join(PHRASE_DIRECTORY))
}

/// The `<16 hex>.cred` regular files in `phrases`; none if it does not exist.
fn list_sealed(phrases: &Path) -> Result<Vec<PathBuf>> {
    match fs::symlink_metadata(phrases) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(Error::io("cannot inspect the phrase directory")),
        Ok(metadata) if !metadata.file_type().is_dir() => {
            return Err(Error::invalid("phrase directory is not a directory"));
        }
        Ok(_) => {}
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(phrases).map_err(|_| Error::io("cannot list phrase files"))? {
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
    let file = OpenOptions::new()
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
    // The size above is what the medium claims. A device that lies about it
    // must not fill the RAM, so the read has its own limit.
    let mut blob = String::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut blob)
        .map_err(|_| Error::invalid("phrase file is not text"))?;
    if blob.len() as u64 > MAX_FILE_BYTES {
        return Err(Error::invalid("phrase file is not a small regular file"));
    }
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

/// One varlink call on systemd's Credentials socket. `request` is the
/// encoded call (it may hold the phrase); the reply comes back in a
/// zeroizing buffer. `Err` carries a reason for the journal, never a secret.
fn varlink_call(request: &[u8]) -> std::result::Result<Zeroizing<Vec<u8>>, String> {
    let mut stream =
        UnixStream::connect(CREDENTIALS_SOCKET).map_err(|_| "connect failed".to_owned())?;
    stream
        .set_read_timeout(Some(VARLINK_TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(VARLINK_TIMEOUT)))
        .map_err(|_| "socket setup failed".to_owned())?;
    stream
        .write_all(request)
        .and_then(|()| stream.write_all(&[0]))
        .map_err(|_| "write failed".to_owned())?;
    // Fixed capacity: the reply never reallocates, so no copy escapes.
    let mut reply = Zeroizing::new(Vec::with_capacity(MAX_REPLY_BYTES));
    let mut byte = [0u8; 1];
    loop {
        stream
            .read_exact(&mut byte)
            .map_err(|_| "read failed".to_owned())?;
        if byte[0] == 0 {
            return Ok(reply);
        }
        if reply.len() >= MAX_REPLY_BYTES {
            return Err("reply too large".to_owned());
        }
        reply.push(byte[0]);
    }
}

/// A varlink reply. Fields borrow from the zeroizing reply buffer, so the
/// unsealed phrase is never copied into an ordinary `String`.
#[derive(Deserialize)]
struct VarlinkReply<'a> {
    #[serde(borrow, default)]
    error: Option<&'a str>,
    #[serde(borrow, default)]
    parameters: Option<VarlinkParameters<'a>>,
}

#[derive(Deserialize)]
struct VarlinkParameters<'a> {
    #[serde(borrow, default)]
    data: Option<&'a str>,
    #[serde(borrow, default)]
    blob: Option<&'a str>,
}

fn parse_reply(reply: &[u8]) -> std::result::Result<VarlinkParameters<'_>, String> {
    let reply: VarlinkReply<'_> =
        serde_json::from_slice(reply).map_err(|_| "bad reply".to_owned())?;
    if let Some(error) = reply.error {
        return Err(error.chars().take(96).collect());
    }
    reply
        .parameters
        .ok_or_else(|| "reply without parameters".to_owned())
}

#[derive(Serialize)]
struct VarlinkRequest<P: Serialize> {
    method: &'static str,
    parameters: P,
}

fn encode_request<P: Serialize>(
    method: &'static str,
    parameters: P,
) -> std::result::Result<Zeroizing<Vec<u8>>, String> {
    // Fixed capacity, as above: the request may hold the phrase.
    let mut request = Zeroizing::new(Vec::with_capacity(MAX_REQUEST_BYTES));
    let call = VarlinkRequest { method, parameters };
    serde_json::to_writer(&mut *request, &call).map_err(|_| "encode failed".to_owned())?;
    if request.len() > MAX_REQUEST_BYTES {
        return Err("request too large".to_owned());
    }
    Ok(request)
}

fn varlink_decrypt(blob: &str) -> std::result::Result<Zeroizing<String>, String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Decrypt<'a> {
        name: &'static str,
        blob: &'a str,
        scope: &'static str,
        allow_null: bool,
    }
    let request = encode_request(
        "io.systemd.Credentials.Decrypt",
        Decrypt {
            name: CREDENTIAL_NAME,
            blob,
            scope: "system",
            allow_null: false,
        },
    )?;
    let reply = varlink_call(&request)?;
    let data = parse_reply(&reply)?
        .data
        .ok_or_else(|| "reply without data".to_owned())?;
    let bytes = decode_base64(data).ok_or_else(|| "bad Base64".to_owned())?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "phrase is not UTF-8".to_owned())?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// Seal `text` to this PC's TPM: the signed PCR 11 policy from the UKI's
/// `.pcrpkey`, plus PCR 7 from the `systemd-creds@` drop-in, no host key.
fn varlink_encrypt(text: &str) -> std::result::Result<String, String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Encrypt<'a> {
        name: &'static str,
        text: &'a str,
        scope: &'static str,
        with_key: &'static str,
    }
    let request = encode_request(
        "io.systemd.Credentials.Encrypt",
        Encrypt {
            name: CREDENTIAL_NAME,
            text,
            scope: "system",
            with_key: "tpm2_with_public_key",
        },
    )?;
    let reply = varlink_call(&request)?;
    let blob = parse_reply(&reply)?
        .blob
        .ok_or_else(|| "reply without blob".to_owned())?;
    if blob.is_empty() || blob.len() as u64 >= MAX_FILE_BYTES || !blob.bytes().all(is_base64_byte) {
        return Err("sealed blob is not Base64 of a sane size".to_owned());
    }
    Ok(blob.to_owned())
}

/// The phrase sealed in `path`, if this PC's genuine boot can unseal it.
/// `Err` only says why not, for the journal.
fn unseal_file(path: &Path) -> std::result::Result<Zeroizing<String>, String> {
    let blob = read_sealed_file(path).map_err(|error| error.message.to_owned())?;
    varlink_decrypt(&blob)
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
        match unseal_file(&path) {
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

/// A sealed phrase ready to be written into an exposure. Holds no secret.
pub(crate) struct SealedPhrase {
    phrases: PathBuf,
    blob: String,
    /// Files that unseal on this PC: replaced by the new one.
    replace: Vec<PathBuf>,
}

/// The slow half of saving: no file is written. Seals `phrase` and finds the
/// files of this PC in the exposure `/run/pyxis/vaults/<uuid>`.
fn seal_blocking(uuid: &str, phrase: &Phrase) -> Result<SealedPhrase> {
    if !valid_component(uuid, 64) {
        return Err(Error::invalid("invalid vault location"));
    }
    if !valid_phrase(&phrase.0) {
        return Err(Error::invalid(
            "the phrase must be 1 to 128 visible characters, without leading or trailing spaces",
        ));
    }
    if !Path::new(TPM_SYSFS).exists() {
        return Err(Error::new(ErrorCode::Unsupported, "this PC has no TPM"));
    }
    let vault = Path::new(VAULT_ROOT).join(uuid);
    if !is_real_directory(&vault) {
        return Err(Error::new(
            ErrorCode::NotFound,
            "no vault exposure for this volume",
        ));
    }
    let phrases = vault.join(PHRASE_DIRECTORY);
    let existing = list_sealed(&phrases)?;
    let replace: Vec<PathBuf> = existing
        .iter()
        .filter(|path| unseal_file(path).is_ok())
        .cloned()
        .collect();
    if existing.len() - replace.len() >= MAX_FILES {
        return Err(Error::new(
            ErrorCode::Conflict,
            "this vault already holds phrases for too many PCs",
        ));
    }
    let blob = varlink_encrypt(&phrase.0).map_err(|reason| {
        eprintln!("pyxis-sysd: phrase: not sealed: {reason}");
        Error::io("the TPM could not seal the phrase")
    })?;
    Ok(SealedPhrase {
        phrases,
        blob,
        replace,
    })
}

pub(crate) async fn seal(uuid: String, phrase: Phrase) -> Result<SealedPhrase> {
    tokio::task::spawn_blocking(move || seal_blocking(&uuid, &phrase))
        .await
        .map_err(|_| Error::io("phrase task failed"))?
}

fn random_file_stem() -> Result<String> {
    let mut bytes = [0u8; 8];
    File::open("/dev/urandom")
        .and_then(|mut random| random.read_exact(&mut bytes))
        .map_err(|_| Error::io("no randomness for a phrase file name"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| Error::io("cannot flush the phrase directory"))
}

/// The vault directory is still the exposed medium. When a lock or a pulled
/// stick ended the exposure, the same path is a plain directory in RAM.
fn is_exposed(vault: &Path) -> bool {
    fs::symlink_metadata(vault)
        .is_ok_and(|metadata| metadata.file_type().is_dir() && is_mount_point(vault, &metadata))
}

fn not_exposed() -> Error {
    Error::new(
        ErrorCode::NotFound,
        "the vault exposure ended before the phrase was saved",
    )
}

/// The fast half: write the new file (temporary name, flushed, renamed),
/// then remove this PC's old ones. A crash in between leaves two files that
/// unseal here; the next save replaces both.
///
/// A lock may end the exposure at any moment and never waits for this, so
/// `exposed` is asked before the first write and again after the new file is
/// in place: what went to the empty mount point is removed, not reported as
/// saved.
fn write_blocking(sealed: &SealedPhrase, exposed: impl Fn(&Path) -> bool) -> Result<usize> {
    let vault = sealed.phrases.parent().ok_or_else(not_exposed)?;
    if !exposed(vault) {
        return Err(not_exposed());
    }
    match fs::symlink_metadata(&sealed.phrases) {
        Ok(metadata) if metadata.file_type().is_dir() => {}
        Ok(_) => return Err(Error::invalid("phrase directory is not a directory")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            DirBuilder::new()
                .mode(0o770)
                .create(&sealed.phrases)
                .map_err(|_| Error::io("cannot create the phrase directory"))?;
        }
        Err(_) => return Err(Error::io("cannot inspect the phrase directory")),
    }
    // Leftovers of an interrupted save: never read, so remove them.
    if let Ok(entries) = fs::read_dir(&sealed.phrases) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let stale = name
                .to_str()
                .and_then(|name| name.strip_suffix(".tmp"))
                .is_some_and(is_sealed_file_name);
            if stale && entry.file_type().is_ok_and(|kind| kind.is_file()) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    let stem = random_file_stem()?;
    let target = sealed.phrases.join(format!("{stem}.cred"));
    let temporary = sealed.phrases.join(format!("{stem}.cred.tmp"));
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o660)
        .custom_flags(OFlag::O_NOFOLLOW.bits())
        .open(&temporary)
        .and_then(|mut file| {
            file.write_all(sealed.blob.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()
        });
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
        return Err(Error::io("cannot write the phrase file"));
    }
    if fs::rename(&temporary, &target).is_err() {
        let _ = fs::remove_file(&temporary);
        return Err(Error::io("cannot write the phrase file"));
    }
    if !exposed(vault) {
        let _ = fs::remove_file(&target);
        let _ = fs::remove_dir(&sealed.phrases);
        return Err(not_exposed());
    }
    sync_directory(&sealed.phrases)?;
    let mut replaced = 0;
    for old in &sealed.replace {
        match fs::remove_file(old) {
            Ok(()) => replaced += 1,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::io("cannot remove this PC's old phrase file")),
        }
    }
    sync_directory(&sealed.phrases)?;
    Ok(replaced)
}

/// LAW-00.5: write a sealed phrase. The caller checks, right before, that the
/// session is unlocked and the exposure is live.
pub(crate) async fn write(sealed: SealedPhrase) -> Result<usize> {
    tokio::task::spawn_blocking(move || write_blocking(&sealed, is_exposed))
        .await
        .map_err(|_| Error::io("phrase task failed"))?
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, fs, path::PathBuf};

    use super::{
        MAX_FILE_BYTES, PHRASE_DIRECTORY, SealedPhrase, decode_base64, encode_request, is_exposed,
        is_sealed_file_name, parse_reply, read_sealed_file, valid_phrase, valid_vault_directory,
        write_blocking,
    };

    /// A folder of its own, removed when the test ends.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> std::io::Result<Self> {
            let path =
                std::env::temp_dir().join(format!("pyxis-sysd-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path)?;
            Ok(Self(path))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_phrase_is_written_only_while_the_vault_is_exposed() -> std::io::Result<()> {
        let vault = TempDir::new("phrase-exposed")?;
        let phrases = vault.0.join(PHRASE_DIRECTORY);
        let sealed = SealedPhrase {
            phrases: phrases.clone(),
            blob: "YWJj".to_owned(),
            replace: Vec::new(),
        };

        // A plain folder in RAM is what a released exposure leaves behind.
        assert!(!is_exposed(&vault.0));
        assert!(!is_exposed(&vault.0.join("missing")));
        assert!(is_exposed(std::path::Path::new("/proc")), "a real mount");
        assert!(write_blocking(&sealed, is_exposed).is_err());
        assert!(!phrases.exists(), "nothing is written there");

        // The exposure ends while the file is written.
        let asked = Cell::new(0);
        let ends = write_blocking(&sealed, |_| {
            asked.set(asked.get() + 1);
            asked.get() == 1
        });
        assert!(ends.is_err(), "not reported as saved");
        assert!(!phrases.exists(), "nothing stays behind");

        assert_eq!(write_blocking(&sealed, |_| true).ok(), Some(0));
        assert_eq!(fs::read_dir(&phrases)?.count(), 1);
        Ok(())
    }

    #[test]
    fn a_sealed_file_is_read_up_to_its_limit() -> std::io::Result<()> {
        let folder = TempDir::new("phrase-limit")?;
        let file = folder.0.join("0123456789abcdef.cred");
        fs::write(&file, "YWJj\n")?;
        assert_eq!(read_sealed_file(&file).ok().as_deref(), Some("YWJj"));
        let limit = MAX_FILE_BYTES as usize;
        fs::write(&file, "A".repeat(limit))?;
        assert!(read_sealed_file(&file).is_ok());
        fs::write(&file, "A".repeat(limit + 1))?;
        assert!(read_sealed_file(&file).is_err());
        Ok(())
    }

    #[test]
    fn varlink_requests_and_replies() {
        #[derive(serde::Serialize)]
        struct Parameters<'a> {
            text: &'a str,
        }
        let request = encode_request(
            "io.systemd.Credentials.Encrypt",
            Parameters { text: "a \"q\"" },
        );
        let value = request
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
        assert_eq!(
            value,
            Some(serde_json::json!({
                "method": "io.systemd.Credentials.Encrypt",
                "parameters": {"text": "a \"q\""},
            }))
        );

        let reply = br#"{"parameters":{"data":"Zm9v"}}"#;
        assert_eq!(parse_reply(reply).ok().and_then(|p| p.data), Some("Zm9v"));
        let reply = br#"{"parameters":{"blob":"YWJj"}}"#;
        assert_eq!(parse_reply(reply).ok().and_then(|p| p.blob), Some("YWJj"));
        let reply = br#"{"error":"io.systemd.Credentials.BadFormat","parameters":{}}"#;
        assert_eq!(
            parse_reply(reply).err().as_deref(),
            Some("io.systemd.Credentials.BadFormat")
        );
        assert!(parse_reply(b"{}").is_err());
        assert!(parse_reply(b"not json").is_err());
    }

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
