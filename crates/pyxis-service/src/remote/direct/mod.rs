//! Direct remote pack-vault support (SFTP, WebDAV HTTPS, S3-compatible).
//!
//! The public profile and challenge types always compile so callers (such as
//! `pyxis-ffi`) can share a single API surface across builds. The network
//! transports (`sftp`, `webdav`, `s3`) and `DirectFetcher` compile strictly
//! behind `#[cfg(feature = "remote-direct")]`; without that feature every
//! `AppService::direct_remote_*` method fails closed with
//! `Problem::NotOnThisDevice` and zero network crates are linked.

#[cfg(feature = "remote-direct")]
mod fetcher;
#[cfg(all(test, feature = "remote-direct"))]
mod laws;
#[cfg(feature = "remote-direct")]
mod s3;
#[cfg(feature = "remote-direct")]
mod sftp;
#[cfg(feature = "remote-direct")]
mod util;
#[cfg(feature = "remote-direct")]
mod webdav;

#[cfg(all(test, feature = "remote-direct"))]
mod tests;

#[cfg(feature = "remote-direct")]
pub(super) use fetcher::{DirectClient, DirectFetcher};

use crate::errors::AppError;
use crate::{AppService, FolderInfo};
use pyxis_core::problem::Problem;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

#[cfg(feature = "remote-direct")]
use super::{FRESH_FOR, LOOK_LABEL, PAGES_DIR, Remote, Waiting, cache::PageCache, mirror};
#[cfg(feature = "remote-direct")]
use crate::guard;
#[cfg(feature = "remote-direct")]
use pyxis_core::container::{Container, PACKS_DIR, ROOT_LEN, ROOTS_DIR, is_root_name, pack_id};
#[cfg(feature = "remote-direct")]
use pyxis_core::store::{self, CONTAINER_FILE, HEADER_FILE, VaultLock};
#[cfg(feature = "remote-direct")]
use pyxis_core::vault::{self, Header, Layout, MAX_HEADER_LEN, VaultKey};
#[cfg(feature = "remote-direct")]
use std::collections::{HashMap, HashSet};
#[cfg(feature = "remote-direct")]
use std::fs;
#[cfg(feature = "remote-direct")]
use std::path::{Path, PathBuf};
#[cfg(feature = "remote-direct")]
use std::sync::Arc;
#[cfg(feature = "remote-direct")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "remote-direct")]
use std::time::{Duration, Instant};

/// Supported direct remote vault protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DirectProtocol {
    Sftp,
    WebDav,
    S3,
}

impl DirectProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            DirectProtocol::Sftp => "sftp",
            DirectProtocol::WebDav => "webdav",
            DirectProtocol::S3 => "s3",
        }
    }

    pub const fn default_port(self) -> u16 {
        match self {
            DirectProtocol::Sftp => 22,
            DirectProtocol::WebDav | DirectProtocol::S3 => 443,
        }
    }
}

/// How a direct remote profile's transport credentials are handled.
/// The vault password itself is NEVER saved in either mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectCredentialMode {
    /// Sealed with Android Keystore AES-256-GCM into `cred.pxrc`.
    SavedKeystore,
    /// Held strictly in `Zeroizing` RAM during the active connection and wiped on Lock.
    AskEveryTime,
}

/// Non-secret metadata for a saved direct remote vault profile.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectProfile {
    /// 32 lowercase hex characters identifying the profile and its mirror dir.
    pub id: String,
    pub label: String,
    pub protocol: DirectProtocol,
    /// Hostname/IP for SFTP; `https://...` URL for WebDAV / S3.
    pub host: String,
    pub port: Option<u16>,
    /// Username for SFTP/WebDAV; access key ID for S3.
    pub username: String,
    /// Directory path for SFTP/WebDAV; key prefix for S3.
    pub remote_path: String,
    /// Bucket name (S3 only).
    pub bucket: Option<String>,
    /// Region name (S3 only; defaults to `"us-east-1"`).
    pub region: Option<String>,
    /// Use path-style S3 URLs (`https://endpoint/bucket/key`) instead of virtual-hosted.
    #[serde(default)]
    pub path_style: bool,
    /// Pinned SFTP server host-key fingerprint (`SHA256:...`).
    pub pinned_host_key_sha256: Option<String>,
    pub credential_mode: DirectCredentialMode,
}

/// Redacting `Debug` implementation (`LAW-07.1` / `LAW-07.2`): never prints
/// endpoints, usernames, remote paths, or credentials.
impl fmt::Debug for DirectProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectProfile")
            .field("id", &self.id)
            .field("protocol", &self.protocol)
            .field("port", &self.port)
            .field("path_style", &self.path_style)
            .field(
                "has_pinned_host_key",
                &self.pinned_host_key_sha256.is_some(),
            )
            .field("credential_mode", &self.credential_mode)
            .finish_non_exhaustive()
    }
}

/// SFTP host-key challenge returned when connecting to an unpinned server or
/// when a server's presented key differs from the pinned fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectHostKeyChallenge {
    pub host: String,
    pub port: u16,
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub is_mismatch: bool,
}

/// Result of [`AppService::direct_remote_test`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectTestResult {
    pub ok: bool,
    pub message: String,
    pub host_key_challenge: Option<DirectHostKeyChallenge>,
}

// ---- Stubs when `remote-direct` is NOT compiled in -------------------------

#[cfg(not(feature = "remote-direct"))]
impl AppService {
    pub fn direct_remote_list(&self) -> Result<Vec<DirectProfile>, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    pub fn direct_remote_test(
        &self,
        _profile: DirectProfile,
        _secret: Option<Zeroizing<String>>,
    ) -> Result<DirectTestResult, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    pub fn direct_remote_save(
        &self,
        _profile: DirectProfile,
        _secret: Option<Zeroizing<String>>,
    ) -> Result<DirectProfile, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    pub fn direct_remote_delete(&self, _profile_id: &str) -> Result<(), AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    pub fn direct_remote_set_credential_mode(
        &self,
        _profile_id: &str,
        _mode: DirectCredentialMode,
        _secret: Option<Zeroizing<String>>,
    ) -> Result<DirectProfile, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    pub fn direct_remote_select(
        &self,
        _profile_id: &str,
        _server_secret: Option<Zeroizing<String>>,
    ) -> Result<FolderInfo, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    pub fn direct_remote_generate_ssh_key(&self, _profile_id: &str) -> Result<String, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    pub fn direct_remote_stage_ssh_key_file(
        &self,
        _profile_id: &str,
        _path: &std::path::Path,
        _passphrase: Option<Zeroizing<String>>,
    ) -> Result<String, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    pub fn direct_remote_discard_staged_credential(&self, _profile_id: &str) {}
}

// ---- Full implementation when `--features remote-direct` is enabled --------

#[cfg(feature = "remote-direct")]
const DIRECT_FILE: &str = "direct.json";
#[cfg(feature = "remote-direct")]
const CRED_FILE: &str = "cred.pxrc";
#[cfg(feature = "remote-direct")]
const CRED_VERSION: u32 = 1;
#[cfg(feature = "remote-direct")]
const MAX_CRED_SECRET_BYTES: usize = 64 * 1024;
#[cfg(feature = "remote-direct")]
const MAX_LABEL_CHARS: usize = 128;
#[cfg(feature = "remote-direct")]
const ROOT_FETCH_CONCURRENCY: usize = 4;

#[cfg(feature = "remote-direct")]
#[derive(Serialize, Deserialize)]
struct CredEnvelope {
    v: u32,
    iv: String,
    sealed: String,
    level: String,
}

#[cfg(feature = "remote-direct")]
pub(super) struct FoundDirect {
    pub(super) dir: PathBuf,
    pub(super) at: Instant,
    pub(super) packs: HashMap<[u8; 16], u64>,
    pub(super) client: Arc<DirectClient>,
}

#[cfg(feature = "remote-direct")]
fn is_valid_profile_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(feature = "remote-direct")]
fn cred_alias(profile_id: &str) -> String {
    format!("pyxis-remote-cred-{profile_id}")
}

#[cfg(feature = "remote-direct")]
fn cred_aad(profile_id: &str, protocol: DirectProtocol) -> Vec<u8> {
    format!("pyxis/v1/remote-cred|{profile_id}|{}", protocol.as_str()).into_bytes()
}

#[cfg(feature = "remote-direct")]
fn validate_and_normalize_profile(mut profile: DirectProfile) -> Result<DirectProfile, AppError> {
    if profile.id.is_empty() {
        profile.id = store::to_hex(&vault::new_entry_id());
    } else if !is_valid_profile_id(&profile.id) {
        return Err(AppError::with(
            Problem::InvalidInput,
            "Invalid remote profile id.",
        ));
    }
    let label = profile.label.trim().to_owned();
    if label.is_empty()
        || label.chars().count() > MAX_LABEL_CHARS
        || label.chars().any(char::is_control)
    {
        return Err(AppError::with(
            Problem::InvalidInput,
            "Enter a valid name for this remote vault.",
        ));
    }
    profile.label = label;
    if profile.username.chars().any(char::is_control) {
        return Err(AppError::with(
            Problem::InvalidInput,
            "Username contains invalid characters.",
        ));
    }
    match profile.protocol {
        DirectProtocol::Sftp => {
            profile.host = sftp::validate_sftp_host(&profile.host)?;
            profile.remote_path = sftp::validate_sftp_path(&profile.remote_path)?;
            if profile.username.trim().is_empty() {
                return Err(AppError::with(
                    Problem::InvalidInput,
                    "Enter an SFTP username.",
                ));
            }
            profile.username = profile.username.trim().to_owned();
        }
        DirectProtocol::WebDav => {
            let _ = util::validate_https_endpoint(&profile.host, profile.port)?;
            profile.remote_path = util::normalize_rel_segments(&profile.remote_path)?;
            profile.host = profile.host.trim().to_owned();
        }
        DirectProtocol::S3 => {
            let _ = util::validate_https_endpoint(&profile.host, profile.port)?;
            profile.remote_path = util::normalize_rel_segments(&profile.remote_path)?;
            profile.host = profile.host.trim().to_owned();
            let bucket = profile
                .bucket
                .as_deref()
                .map(str::trim)
                .filter(|b| !b.is_empty())
                .ok_or_else(|| AppError::with(Problem::InvalidInput, "Enter an S3 bucket name."))?
                .to_owned();
            if bucket.contains('/')
                || bucket.contains('\\')
                || bucket.contains("..")
                || bucket.chars().any(char::is_control)
            {
                return Err(AppError::with(
                    Problem::InvalidInput,
                    "Invalid S3 bucket name.",
                ));
            }
            profile.bucket = Some(bucket);
            if profile
                .region
                .as_deref()
                .is_none_or(|r| r.trim().is_empty())
            {
                profile.region = Some("us-east-1".to_owned());
            } else {
                profile.region = profile.region.map(|r| r.trim().to_owned());
            }
        }
    }
    Ok(profile)
}

#[cfg(feature = "remote-direct")]
pub(super) fn profile_of(dir: &Path) -> Option<DirectProfile> {
    let bytes = fs::read(dir.join(DIRECT_FILE)).ok()?;
    let profile: DirectProfile = serde_json::from_slice(&bytes).ok()?;
    is_valid_profile_id(&profile.id).then_some(profile)
}

#[cfg(feature = "remote-direct")]
fn all_profiles_in(parent: &Path) -> Vec<(PathBuf, DirectProfile)> {
    let items = fs::read_dir(parent).into_iter().flatten().flatten();
    let mut found: Vec<_> = items
        .filter_map(|item| {
            let path = item.path();
            let p = profile_of(&path)?;
            Some((path, p))
        })
        .collect();
    found.sort_by(|(_, a), (_, b)| crate::cmp_ignore_case(&a.label, &b.label));
    found
}

#[cfg(feature = "remote-direct")]
fn save_profile_file(dir: &Path, profile: &DirectProfile) -> Result<(), AppError> {
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent).map_err(AppError::of)?;
    }
    if !dir.exists() {
        store::create_private_dir(dir).map_err(AppError::of)?;
    }
    let json = serde_json::to_vec(profile).map_err(AppError::of)?;
    store::write_file_atomic(dir, DIRECT_FILE, &json).map_err(AppError::of)
}

#[cfg(feature = "remote-direct")]
fn remove_file_if_present(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(feature = "remote-direct")]
fn delete_profile_dir(dir: &Path) -> std::io::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for item in fs::read_dir(dir)? {
        let item = item?;
        if item.file_type()?.is_dir() {
            fs::remove_dir_all(item.path())?;
        } else if item.file_name() != DIRECT_FILE {
            fs::remove_file(item.path())?;
        }
    }
    remove_file_if_present(&dir.join(DIRECT_FILE))?;
    fs::remove_dir(dir)
}

#[cfg(feature = "remote-direct")]
impl AppService {
    pub(super) fn direct_profile_of(&self, dir: &Path) -> Option<DirectProfile> {
        if self.device.pyxis_os || dir.parent() != self.remote_root().ok().as_deref() {
            return None;
        }
        profile_of(dir)
    }

    fn direct_profile_dir(&self, profile_id: &str) -> Result<PathBuf, AppError> {
        if !is_valid_profile_id(profile_id) {
            return Err(AppError::with(
                Problem::InvalidInput,
                "Invalid remote profile id.",
            ));
        }
        Ok(self.remote_root()?.join(profile_id))
    }

    fn seal_direct_cred(
        &self,
        dir: &Path,
        profile: &DirectProfile,
        secret: &Zeroizing<String>,
    ) -> Result<(), AppError> {
        if secret.is_empty() {
            return Err(AppError::with(
                Problem::InvalidInput,
                "Enter the server credentials to save them on this device.",
            ));
        }
        if secret.len() > MAX_CRED_SECRET_BYTES {
            return Err(AppError::with(
                Problem::InvalidInput,
                "The credential is too large to save in hardware Keystore.",
            ));
        }
        let creds = self.providers.remote_creds.as_ref().ok_or_else(|| {
            AppError::with(
                Problem::NotOnThisDevice,
                "Hardware Keystore credential storage is not available on this device.",
            )
        })?;
        let alias = cred_alias(&profile.id);
        let aad = cred_aad(&profile.id, profile.protocol);
        let sealed = creds.seal(&alias, secret.as_bytes(), &aad)?;
        let env = CredEnvelope {
            v: CRED_VERSION,
            iv: util::hex_encode(&sealed.iv),
            sealed: util::hex_encode(&sealed.sealed),
            level: sealed.level,
        };
        let bytes = serde_json::to_vec(&env).map_err(AppError::of)?;
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent).map_err(AppError::of)?;
        }
        if !dir.exists() {
            store::create_private_dir(dir).map_err(AppError::of)?;
        }
        store::write_file_atomic(dir, CRED_FILE, &bytes).map_err(AppError::of)
    }

    fn open_direct_cred(
        &self,
        dir: &Path,
        profile: &DirectProfile,
    ) -> Result<Zeroizing<String>, AppError> {
        let creds = self.providers.remote_creds.as_ref().ok_or_else(|| {
            AppError::with(
                Problem::NotOnThisDevice,
                "Hardware Keystore credential storage is not available on this device.",
            )
        })?;
        let raw = fs::read(dir.join(CRED_FILE)).map_err(|_| {
            AppError::with(
                Problem::RemoteAuthFailed,
                "Saved credentials for this remote vault are missing.",
            )
        })?;
        let env: CredEnvelope = serde_json::from_slice(&raw).map_err(|_| {
            AppError::with(
                Problem::Damaged,
                "Saved credentials for this remote vault are unreadable.",
            )
        })?;
        if env.v != CRED_VERSION {
            return Err(AppError::kind(Problem::UnsupportedVersion));
        }
        let iv = util::hex_decode(&env.iv, 64).ok_or_else(|| AppError::kind(Problem::Damaged))?;
        let sealed = util::hex_decode(&env.sealed, MAX_CRED_SECRET_BYTES + 64)
            .ok_or_else(|| AppError::kind(Problem::Damaged))?;
        let alias = cred_alias(&profile.id);
        let aad = cred_aad(&profile.id, profile.protocol);
        let plain = creds.open(&alias, &iv, &sealed, &aad)?;
        let text =
            String::from_utf8(plain.to_vec()).map_err(|_| AppError::kind(Problem::Damaged))?;
        Ok(Zeroizing::new(text))
    }

    fn delete_direct_cred(&self, dir: &Path, profile_id: &str) {
        let _ = remove_file_if_present(&dir.join(CRED_FILE));
        if let Some(creds) = &self.providers.remote_creds {
            let _ = creds.delete(&cred_alias(profile_id));
        }
    }

    fn resolve_direct_secret(
        &self,
        dir: &Path,
        profile: &DirectProfile,
        supplied: Option<Zeroizing<String>>,
    ) -> Result<Zeroizing<String>, AppError> {
        if let Some(s) = supplied {
            return Ok(s);
        }
        match profile.credential_mode {
            DirectCredentialMode::SavedKeystore => self.open_direct_cred(dir, profile),
            DirectCredentialMode::AskEveryTime => guard(&self.remote.direct_session_secrets)
                .get(&profile.id)
                .cloned()
                .ok_or_else(|| {
                    AppError::with(
                        Problem::RemoteAuthFailed,
                        "Enter the server credentials to connect.",
                    )
                }),
        }
    }

    /// Lists all saved direct remote vault profiles.
    pub fn direct_remote_list(&self) -> Result<Vec<DirectProfile>, AppError> {
        if self.device.pyxis_os {
            return Err(AppError::kind(Problem::NotOnThisDevice));
        }
        let root = self.remote_root()?;
        Ok(all_profiles_in(&root).into_iter().map(|(_, p)| p).collect())
    }

    /// Generates a fresh Ed25519 SSH keypair in Rust, stages the private key
    /// in RAM (`Zeroizing`) for `profile_id`, and returns ONLY the OpenSSH
    /// public key line (`ssh-ed25519 ... pyxis-tv`) for display.
    pub fn direct_remote_generate_ssh_key(&self, profile_id: &str) -> Result<String, AppError> {
        if self.device.pyxis_os {
            return Err(AppError::kind(Problem::NotOnThisDevice));
        }
        if !is_valid_profile_id(profile_id) {
            return Err(AppError::with(
                Problem::InvalidInput,
                "Invalid remote profile id.",
            ));
        }
        let (pem, public_line) = sftp::generate_ed25519_keypair()?;
        guard(&self.remote.direct_session_secrets).insert(profile_id.to_owned(), pem);
        Ok(public_line)
    }

    /// Reads an OpenSSH/PEM private key directly from a local (e.g. USB) file
    /// in Rust, validates it (with optional passphrase), stages it in RAM
    /// (`Zeroizing`) for `profile_id`, and returns a non-secret algorithm +
    /// SHA-256 fingerprint summary. The private key never crosses into Dart.
    pub fn direct_remote_stage_ssh_key_file(
        &self,
        profile_id: &str,
        path: &Path,
        passphrase: Option<Zeroizing<String>>,
    ) -> Result<String, AppError> {
        if self.device.pyxis_os {
            return Err(AppError::kind(Problem::NotOnThisDevice));
        }
        if !is_valid_profile_id(profile_id) {
            return Err(AppError::with(
                Problem::InvalidInput,
                "Invalid remote profile id.",
            ));
        }
        let meta = fs::symlink_metadata(path).map_err(|_| {
            AppError::with(
                Problem::NotFound,
                "Could not open the selected SSH key file.",
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(AppError::with(
                Problem::InvalidInput,
                "SSH key must be a regular file (symlinks are not allowed).",
            ));
        }
        if meta.len() == 0 || meta.len() > MAX_CRED_SECRET_BYTES as u64 {
            return Err(AppError::with(
                Problem::InvalidInput,
                "SSH key file is empty or too large (max 64 KiB).",
            ));
        }
        let raw = Zeroizing::new(fs::read(path).map_err(|_| {
            AppError::with(
                Problem::NotFound,
                "Could not read the selected SSH key file.",
            )
        })?);
        let text = Zeroizing::new(String::from_utf8(raw.to_vec()).map_err(|_| {
            AppError::with(
                Problem::InvalidInput,
                "SSH key file must be UTF-8 PEM or OpenSSH text.",
            )
        })?);
        let pass_ref = passphrase
            .as_deref()
            .map(String::as_str)
            .filter(|p| !p.is_empty());
        let summary = sftp::validate_ssh_private_key(&text, pass_ref)?;
        let staged = match pass_ref {
            Some(pass) => Zeroizing::new(format!("{}\0{pass}", text.trim())),
            None => Zeroizing::new(text.trim().to_owned()),
        };
        guard(&self.remote.direct_session_secrets).insert(profile_id.to_owned(), staged);
        Ok(summary)
    }

    /// Discards any unsaved RAM-staged SSH key or credential for `profile_id`.
    pub fn direct_remote_discard_staged_credential(&self, profile_id: &str) {
        guard(&self.remote.direct_session_secrets).remove(profile_id);
    }

    /// Tests connectivity, SFTP host key pinning, authentication, and pack-vault
    /// structure for `profile` without modifying any saved state.
    pub fn direct_remote_test(
        &self,
        profile: DirectProfile,
        secret: Option<Zeroizing<String>>,
    ) -> Result<DirectTestResult, AppError> {
        if self.device.pyxis_os {
            return Err(AppError::kind(Problem::NotOnThisDevice));
        }
        let existing_id = is_valid_profile_id(&profile.id);
        let profile = validate_and_normalize_profile(profile)?;
        let resolved_secret = if let Some(s) = secret.filter(|s| !s.is_empty()) {
            s
        } else if let Some(staged) = guard(&self.remote.direct_session_secrets)
            .get(&profile.id)
            .cloned()
        {
            staged
        } else if existing_id {
            let dir = self.direct_profile_dir(&profile.id)?;
            match self.resolve_direct_secret(&dir, &profile, None) {
                Ok(s) => s,
                Err(_) if profile.protocol == DirectProtocol::Sftp => {
                    // Allow SFTP host-key discovery even before credentials are entered.
                    Zeroizing::new(String::new())
                }
                Err(e) => return Err(e),
            }
        } else {
            Zeroizing::new(String::new())
        };

        let operation = self.begin_operation()?;
        let _waiting = Waiting::new(&self.remote.is_waiting);
        let client = DirectClient::build(&profile, resolved_secret)?;
        let result = run_cancellable(&operation.cancel_flag(), async {
            if let Some(challenge) = client.check_host_key_if_sftp().await? {
                let message = if challenge.is_mismatch {
                    Problem::HostKeyChanged.message().to_owned()
                } else {
                    Problem::HostKeyUnknown.message().to_owned()
                };
                return Ok(DirectTestResult {
                    ok: false,
                    message,
                    host_key_challenge: Some(challenge),
                });
            }
            let top = client.list_dir(None).await?;
            validate_remote_top_entries(&top)?;
            let header_bytes = client.read_small(HEADER_FILE, MAX_HEADER_LEN).await?;
            let header = Header::from_bytes(&header_bytes).map_err(AppError::of)?;
            if header.container().layout == Layout::SingleFile {
                return Err(mirror::single_file());
            }
            Ok(DirectTestResult {
                ok: true,
                message: "Connected to pack vault.".to_owned(),
                host_key_challenge: None,
            })
        });
        // Only a goodbye. A server that does not answer is not waited for.
        let _ = util::runtime()
            .block_on(async { tokio::time::timeout(Duration::from_secs(1), client.close()).await });
        result
    }

    /// Creates or updates a direct remote profile on disk.
    pub fn direct_remote_save(
        &self,
        profile: DirectProfile,
        secret: Option<Zeroizing<String>>,
    ) -> Result<DirectProfile, AppError> {
        if self.device.pyxis_os {
            return Err(AppError::kind(Problem::NotOnThisDevice));
        }
        let profile = validate_and_normalize_profile(profile)?;
        let _files = guard(&self.remote.files);
        let dir = self.direct_profile_dir(&profile.id)?;
        let existing = profile_of(&dir);

        match profile.credential_mode {
            DirectCredentialMode::SavedKeystore => {
                let to_seal = secret.filter(|s| !s.is_empty()).or_else(|| {
                    guard(&self.remote.direct_session_secrets)
                        .get(&profile.id)
                        .cloned()
                });
                if let Some(s) = to_seal {
                    self.seal_direct_cred(&dir, &profile, &s)?;
                } else {
                    let has_existing_compatible = existing
                        .as_ref()
                        .is_some_and(|e| e.protocol == profile.protocol)
                        && dir.join(CRED_FILE).is_file();
                    if !has_existing_compatible {
                        return Err(AppError::with(
                            Problem::InvalidInput,
                            "Enter the server credentials to save this profile.",
                        ));
                    }
                }
                guard(&self.remote.direct_session_secrets).remove(&profile.id);
            }
            DirectCredentialMode::AskEveryTime => {
                self.delete_direct_cred(&dir, &profile.id);
                guard(&self.remote.direct_session_secrets).remove(&profile.id);
            }
        }

        save_profile_file(&dir, &profile)?;
        Ok(profile)
    }

    /// Permanently deletes a saved direct remote profile, its Keystore key,
    /// `cred.pxrc`, any staged RAM secret, and its local encrypted mirror/cache.
    pub fn direct_remote_delete(&self, profile_id: &str) -> Result<(), AppError> {
        if self.device.pyxis_os {
            return Err(AppError::kind(Problem::NotOnThisDevice));
        }
        let dir = self.direct_profile_dir(profile_id)?;
        if self.current_session().is_some_and(|s| s.dir == dir) {
            return Err("Lock the vault first.".into());
        }
        let _files = guard(&self.remote.files);
        if profile_of(&dir).is_none() {
            return Err("That remote vault profile was not found.".into());
        }
        guard(&self.remote.direct_session_secrets).remove(profile_id);
        {
            let mut found = guard(&self.remote.found_direct);
            if found.as_ref().is_some_and(|f| f.dir == dir) {
                *found = None;
            }
        }
        {
            let mut pending = guard(&self.pending);
            if pending.as_deref() == Some(dir.as_path()) {
                *pending = None;
            }
        }
        guard(&self.settings).forget(&dir);
        self.save_settings_now();
        self.quick_forget(&dir);
        self.delete_direct_cred(&dir, profile_id);
        let _ = delete_profile_dir(&dir);
        Ok(())
    }

    /// Switches a saved direct remote profile between `SavedKeystore` and
    /// `AskEveryTime`. Switching to `AskEveryTime` immediately deletes
    /// `cred.pxrc` and removes the Android Keystore alias.
    pub fn direct_remote_set_credential_mode(
        &self,
        profile_id: &str,
        mode: DirectCredentialMode,
        secret: Option<Zeroizing<String>>,
    ) -> Result<DirectProfile, AppError> {
        if self.device.pyxis_os {
            return Err(AppError::kind(Problem::NotOnThisDevice));
        }
        let _files = guard(&self.remote.files);
        let dir = self.direct_profile_dir(profile_id)?;
        let mut profile = profile_of(&dir)
            .ok_or_else(|| AppError::with(Problem::NotFound, "Remote vault profile not found."))?;
        profile.credential_mode = mode;

        match mode {
            DirectCredentialMode::AskEveryTime => {
                self.delete_direct_cred(&dir, &profile.id);
            }
            DirectCredentialMode::SavedKeystore => {
                let to_seal = secret
                    .or_else(|| {
                        guard(&self.remote.direct_session_secrets)
                            .get(&profile.id)
                            .cloned()
                    })
                    .ok_or_else(|| {
                        AppError::with(
                            Problem::InvalidInput,
                            "Enter the server credentials to save them on this device.",
                        )
                    })?;
                self.seal_direct_cred(&dir, &profile, &to_seal)?;
                guard(&self.remote.direct_session_secrets).remove(&profile.id);
            }
        }

        save_profile_file(&dir, &profile)?;
        Ok(profile)
    }

    /// Selects a saved direct remote profile, syncs its encrypted mirror
    /// (`vault.pxh` + `roots/`), and sets it as the pending vault folder so
    /// [`AppService::unlock`] opens it seamlessly.
    pub fn direct_remote_select(
        &self,
        profile_id: &str,
        server_secret: Option<Zeroizing<String>>,
    ) -> Result<FolderInfo, AppError> {
        if self.device.pyxis_os {
            return Err(AppError::kind(Problem::NotOnThisDevice));
        }
        let _operation = self.begin_operation()?;
        let _files = guard(&self.remote.files);
        let dir = self.direct_profile_dir(profile_id)?;
        let profile = profile_of(&dir)
            .ok_or_else(|| AppError::with(Problem::NotFound, "Remote vault profile not found."))?;

        if profile.credential_mode == DirectCredentialMode::AskEveryTime
            && let Some(ref s) = server_secret
        {
            guard(&self.remote.direct_session_secrets).insert(profile.id.clone(), s.clone());
        }

        let resolved = self.resolve_direct_secret(&dir, &profile, server_secret)?;
        let client = Arc::new(DirectClient::build(&profile, resolved)?);
        self.look_at_direct_remote(&dir, &profile, Some(client))?;

        *guard(&self.pending) = Some(dir.clone());
        self.clear_pending_keyfile();
        Ok(self.folder_info(&dir))
    }

    /// Syncs the local mirror for a direct remote profile (`vault.pxh`, `roots/`,
    /// and pack table). Caller holds `self.remote.files`.
    pub(super) fn look_at_direct_remote(
        &self,
        dir: &Path,
        profile: &DirectProfile,
        existing_client: Option<Arc<DirectClient>>,
    ) -> Result<(), AppError> {
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        *guard(&self.remote.found_direct) = None;
        let client = match existing_client {
            Some(c) => c,
            None => {
                let secret = self.resolve_direct_secret(dir, profile, None)?;
                Arc::new(DirectClient::build(profile, secret)?)
            }
        };
        let _waiting = Waiting::new(&self.remote.is_waiting);
        self.emit_progress_items(LOOK_LABEL.into(), 0, 0);
        let result = sync_direct_mirror(dir, &client, &cancel, &mut |done, total| {
            self.emit_progress_items(LOOK_LABEL.into(), done, total);
        });
        self.emit_progress(String::new(), 0, 0);
        let packs = result?;
        *guard(&self.remote.found_direct) = Some(FoundDirect {
            dir: dir.to_owned(),
            at: Instant::now(),
            packs,
            client,
        });
        Ok(())
    }

    /// Refreshes a direct mirror before unlock if not checked within `FRESH_FOR`.
    pub(super) fn update_if_direct_remote(&self, dir: &Path) -> Result<bool, AppError> {
        let Some(profile) = self.direct_profile_of(dir) else {
            return Ok(false);
        };
        let _operation = self.begin_operation()?;
        let _files = guard(&self.remote.files);
        let is_fresh = guard(&self.remote.found_direct)
            .as_ref()
            .is_some_and(|found| found.dir == dir && found.at.elapsed() < FRESH_FOR);
        if is_fresh {
            return Ok(true);
        }
        self.look_at_direct_remote(dir, &profile, None)?;
        Ok(true)
    }

    /// Opens a direct remote vault into a `Container` + `Remote::Direct`.
    pub(super) fn open_direct_remote(
        &self,
        dir: &Path,
        key: &VaultKey,
        lock: &VaultLock,
    ) -> Result<Option<(Container, Remote)>, AppError> {
        let Some(profile) = self.direct_profile_of(dir) else {
            return Ok(None);
        };
        self.update_if_direct_remote(dir)?;
        if !self.may_open.load(Ordering::SeqCst) {
            return Err(AppError::kind(Problem::Cancelled));
        }
        let found = guard(&self.remote.found_direct)
            .take()
            .filter(|found| found.dir == dir)
            .ok_or_else(mirror::unreachable)?;
        let header = store::read_header(dir).map_err(AppError::of)?;
        let page_size = header.container().page_size;
        let limit = self.cache_limit_for(dir);
        let cache = if limit == 0 {
            None
        } else {
            let pages = dir.join(PAGES_DIR);
            Some(PageCache::open(pages, page_size, limit).map_err(AppError::of)?)
        };
        let fetcher = Arc::new(DirectFetcher::new(
            found.client,
            page_size,
            cache,
            found.packs,
        ));
        let container = self.cancellable(|| {
            Container::open_from(dir, key.duplicate(), lock, fetcher.clone()).map_err(AppError::of)
        })?;
        Ok(Some((container, Remote::direct(profile, fetcher))))
    }
}

#[cfg(feature = "remote-direct")]
fn validate_remote_top_entries(top: &[util::RemoteEntry]) -> Result<(), AppError> {
    let has_header = top.iter().any(|e| !e.is_dir && e.name == HEADER_FILE);
    if !has_header {
        let mut e = AppError::with(Problem::NotAVault, "There is no vault in this folder.");
        e.hint = format!("Choose the vault's own folder, the one with {HEADER_FILE} in it.");
        return Err(e);
    }
    let has_roots = top.iter().any(|e| e.is_dir && e.name == ROOTS_DIR);
    let has_packs = top.iter().any(|e| e.is_dir && e.name == PACKS_DIR);
    if !has_roots || !has_packs {
        let has_single = top.iter().any(|e| !e.is_dir && e.name == CONTAINER_FILE);
        return Err(if has_single {
            mirror::single_file()
        } else {
            AppError::kind(Problem::NotSynced)
        });
    }
    Ok(())
}

#[cfg(feature = "remote-direct")]
fn run_cancellable<T, F>(cancel: &Arc<AtomicBool>, fut: F) -> Result<T, AppError>
where
    F: std::future::Future<Output = Result<T, AppError>>,
{
    util::runtime().block_on(async {
        if cancel.load(Ordering::SeqCst) {
            return Err(AppError::kind(Problem::Cancelled));
        }
        tokio::pin!(fut);
        loop {
            tokio::select! {
                biased;
                res = &mut fut => return res,
                _ = tokio::time::sleep(Duration::from_millis(50)) => {
                    if cancel.load(Ordering::SeqCst) {
                        return Err(AppError::kind(Problem::Cancelled));
                    }
                }
            }
        }
    })
}

/// Syncs `vault.pxh`, `roots/*.pxr`, and pack inventory from a `DirectClient`
/// into `dir` using the exact same mirror semantics as `mirror::update`.
#[cfg(feature = "remote-direct")]
fn sync_direct_mirror(
    dir: &Path,
    client: &Arc<DirectClient>,
    cancel: &Arc<AtomicBool>,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<HashMap<[u8; 16], u64>, AppError> {
    // 1. List top-level entries & validate pack-vault layout.
    let top = run_cancellable(cancel, client.list_dir(None))?;
    validate_remote_top_entries(&top)?;

    // 2. Read vault.pxh and list roots/ BEFORE listing packs/ (a save writes
    //    packs first, so every pack referenced by a listed root is visible in
    //    the subsequent packs/ listing).
    let (header_bytes, root_entries) = run_cancellable(cancel, async {
        let header = client.read_small(HEADER_FILE, MAX_HEADER_LEN).await?;
        let roots = client.list_dir(Some(ROOTS_DIR)).await?;
        Ok((header, roots))
    })?;
    let pack_entries = run_cancellable(cancel, client.list_dir(Some(PACKS_DIR)))?;

    let header = Header::from_bytes(&header_bytes).map_err(AppError::of)?;
    if header.container().layout == Layout::SingleFile {
        return Err(mirror::single_file());
    }

    let roots_dir = dir.join(ROOTS_DIR);
    fs::create_dir_all(&roots_dir).map_err(AppError::of)?;
    let mut here = local_roots_in(&roots_dir).map_err(AppError::of)?;

    let mut to_fetch = Vec::new();
    let mut names = HashSet::new();
    for entry in root_entries
        .into_iter()
        .filter(|e| !e.is_dir && is_root_name(&e.name))
    {
        names.insert(entry.name.clone());
        if here.get(&entry.name) == Some(&u64::from(ROOT_LEN)) {
            continue;
        }
        if entry.size == u64::from(ROOT_LEN) {
            to_fetch.push(entry.name);
        } else {
            // Partial upload marker, matching mirror::update semantics.
            fs::write(roots_dir.join(&entry.name), []).map_err(AppError::of)?;
        }
    }

    let total = to_fetch.len() as u64;
    let mut done = 0u64;
    progress(done, total);

    // Fetch missing roots concurrently in bounded batches.
    for batch in to_fetch.chunks(ROOT_FETCH_CONCURRENCY) {
        let fetched: Vec<(String, Vec<u8>)> = run_cancellable(cancel, async {
            let mut set = tokio::task::JoinSet::new();
            for name in batch {
                let c = Arc::clone(client);
                let n = name.clone();
                set.spawn(async move {
                    let rel = format!("{ROOTS_DIR}/{n}");
                    let bytes = c.read_small(&rel, ROOT_LEN as usize).await?;
                    if bytes.len() != ROOT_LEN as usize {
                        return Err(mirror::unreachable());
                    }
                    Ok::<_, AppError>((n, bytes))
                });
            }
            let mut out = Vec::with_capacity(batch.len());
            while let Some(joined) = set.join_next().await {
                let pair = joined.map_err(|_| mirror::unreachable())??;
                out.push(pair);
            }
            Ok(out)
        })?;
        for (name, bytes) in fetched {
            store::write_file_atomic(&roots_dir, &name, &bytes).map_err(AppError::of)?;
            done += 1;
            progress(done, total);
        }
    }

    // Remove obsolete local roots only after all replacement roots are written.
    here.retain(|name, _| !names.contains(name));
    for name in here.keys() {
        remove_file_if_present(&roots_dir.join(name)).map_err(AppError::of)?;
    }

    if fs::read(dir.join(HEADER_FILE)).ok().as_ref() != Some(&header_bytes) {
        store::write_file_atomic(dir, HEADER_FILE, &header_bytes).map_err(AppError::of)?;
    }

    let packs: HashMap<[u8; 16], u64> = pack_entries
        .into_iter()
        .filter(|e| !e.is_dir)
        .filter_map(|e| Some((pack_id(&e.name)?, e.size)))
        .collect();
    Ok(packs)
}

#[cfg(feature = "remote-direct")]
fn local_roots_in(dir: &Path) -> std::io::Result<HashMap<String, u64>> {
    let mut found = HashMap::new();
    for item in fs::read_dir(dir)? {
        let item = item?;
        if let Ok(name) = item.file_name().into_string()
            && is_root_name(&name)
        {
            found.insert(name, item.metadata()?.len());
        }
    }
    Ok(found)
}
