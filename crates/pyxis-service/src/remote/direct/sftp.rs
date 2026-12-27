//! Direct SFTP remote vault client (`russh` + `russh-sftp`).
//!
//! Enforces mandatory SSH host-key pinning (no silent TOFU — returns
//! `HostKeyUnknown` / `HostKeyChanged` before authentication), supports
//! password and PEM private-key authentication, reconnects transparently on
//! idle drops, and pipelines 64 KiB SFTP `READ` requests (up to 12 in flight)
//! over a single handle so WAN RTT does not stall video streaming.

use super::util::{CONNECT_TIMEOUT, READ_TIMEOUT, RemoteEntry};
use super::{DirectHostKeyChallenge, DirectProfile};
use crate::errors::AppError;
use crate::guard;
use pyxis_core::problem::Problem;
use russh::client::{self, Config, Handle, Handler};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::client::rawsession::Limits as SftpLimits;
use russh_sftp::client::{Config as SftpConfig, RawSftpSession};
use russh_sftp::extensions;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

/// Size of each pipelined SFTP `READ` packet (64 KiB).
const SFTP_CHUNK_LEN: usize = 64 * 1024;
/// Maximum concurrent in-flight SFTP `READ` packets per range request.
const MAX_INFLIGHT_READS: usize = 12;
/// Hard cap on entries collected from a single SFTP directory listing.
const MAX_DIR_ENTRIES: usize = 100_000;

struct SftpHandler {
    host: String,
    port: u16,
    pinned_sha256: Option<String>,
    challenge: Arc<Mutex<Option<DirectHostKeyChallenge>>>,
}

impl Handler for SftpHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pk = server_public_key.public_key();
        let fingerprint = pk.fingerprint(HashAlg::Sha256).to_string();
        let key_type = pk.algorithm().to_string();
        let verdict = evaluate_host_key(
            &self.host,
            self.port,
            self.pinned_sha256.as_deref(),
            &key_type,
            &fingerprint,
        );
        match verdict {
            HostKeyVerdict::Trusted => Ok(true),
            HostKeyVerdict::Challenge(challenge) => {
                *guard(&self.challenge) = Some(challenge);
                Ok(false)
            }
        }
    }
}

pub(super) enum HostKeyVerdict {
    Trusted,
    Challenge(DirectHostKeyChallenge),
}

/// Evaluates a server's SSH host-key SHA-256 fingerprint against the profile's
/// pinned fingerprint using constant-time comparison. Never silently trusts an
/// unknown key.
pub(super) fn evaluate_host_key(
    host: &str,
    port: u16,
    pinned_sha256: Option<&str>,
    key_type: &str,
    presented_sha256: &str,
) -> HostKeyVerdict {
    match pinned_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        None => HostKeyVerdict::Challenge(DirectHostKeyChallenge {
            host: host.to_owned(),
            port,
            key_type: key_type.to_owned(),
            fingerprint_sha256: presented_sha256.to_owned(),
            is_mismatch: false,
        }),
        Some(pinned) => {
            if bool::from(pinned.as_bytes().ct_eq(presented_sha256.as_bytes())) {
                HostKeyVerdict::Trusted
            } else {
                HostKeyVerdict::Challenge(DirectHostKeyChallenge {
                    host: host.to_owned(),
                    port,
                    key_type: key_type.to_owned(),
                    fingerprint_sha256: presented_sha256.to_owned(),
                    is_mismatch: true,
                })
            }
        }
    }
}

struct ActiveSftp {
    _ssh: Handle<SftpHandler>,
    sftp: Arc<RawSftpSession>,
    max_read_len: usize,
}

pub(super) struct SftpClient {
    host: String,
    port: u16,
    username: String,
    /// Validated SFTP base path (either `/` or `/a/b` or relative `a/b`, never `..`).
    remote_path: String,
    pinned_host_key_sha256: Option<String>,
    secret: Mutex<Option<Zeroizing<String>>>,
    conn: tokio::sync::Mutex<Option<ActiveSftp>>,
}

impl SftpClient {
    pub(super) fn new(
        profile: &DirectProfile,
        secret: Zeroizing<String>,
    ) -> Result<Self, AppError> {
        let host = validate_sftp_host(&profile.host)?;
        let port = profile.port.unwrap_or(22);
        let remote_path = validate_sftp_path(&profile.remote_path)?;
        if profile.username.trim().is_empty() || profile.username.chars().any(char::is_control) {
            return Err(AppError::with(
                Problem::InvalidInput,
                "Enter an SFTP username.",
            ));
        }
        Ok(Self {
            host,
            port,
            username: profile.username.trim().to_owned(),
            remote_path,
            pinned_host_key_sha256: profile
                .pinned_host_key_sha256
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            secret: Mutex::new(Some(secret)),
            conn: tokio::sync::Mutex::new(None),
        })
    }

    pub(super) async fn close(&self) {
        let _ = guard(&self.secret).take();
        if let Some(active) = self.conn.lock().await.take() {
            let _ = active.sftp.close_session();
            let _ = active
                ._ssh
                .disconnect(russh::Disconnect::ByApplication, "", "en")
                .await;
        }
    }

    fn join_path(&self, rel: &str) -> String {
        let rel = rel.trim_start_matches('/');
        if rel.is_empty() {
            if self.remote_path.is_empty() {
                ".".to_owned()
            } else {
                self.remote_path.clone()
            }
        } else if self.remote_path.is_empty() {
            rel.to_owned()
        } else if self.remote_path == "/" {
            format!("/{rel}")
        } else {
            format!("{}/{rel}", self.remote_path.trim_end_matches('/'))
        }
    }

    /// Connects and authenticates, returning either an active SFTP session or
    /// a structured host-key challenge (when host key is unknown or changed).
    pub(super) async fn connect_or_challenge(
        &self,
    ) -> Result<Result<(Arc<RawSftpSession>, usize), DirectHostKeyChallenge>, AppError> {
        let mut slot = self.conn.lock().await;
        if let Some(active) = slot.as_ref() {
            return Ok(Ok((active.sftp.clone(), active.max_read_len)));
        }
        let secret = guard(&self.secret)
            .clone()
            .ok_or_else(|| AppError::kind(Problem::Unreachable))?;

        let mut cfg = Config::default();
        cfg.inactivity_timeout = Some(Duration::from_secs(120));
        cfg.keepalive_interval = Some(Duration::from_secs(20));
        cfg.keepalive_max = 3;
        let cfg = Arc::new(cfg);

        let challenge = Arc::new(Mutex::new(None));
        let handler = SftpHandler {
            host: self.host.clone(),
            port: self.port,
            pinned_sha256: self.pinned_host_key_sha256.clone(),
            challenge: challenge.clone(),
        };

        let connect_res = tokio::time::timeout(
            CONNECT_TIMEOUT,
            client::connect(cfg, (self.host.as_str(), self.port), handler),
        )
        .await;

        let mut ssh = match connect_res {
            Ok(Ok(handle)) => handle,
            Ok(Err(_)) => {
                if let Some(ch) = guard(&challenge).take() {
                    return Ok(Err(ch));
                }
                return Err(AppError::kind(Problem::Unreachable));
            }
            Err(_) => {
                if let Some(ch) = guard(&challenge).take() {
                    return Ok(Err(ch));
                }
                return Err(AppError::kind(Problem::Unreachable));
            }
        };

        // Authenticate with PEM private key (optional NUL-separated passphrase) or password.
        let trimmed = secret.trim();
        let auth_res = if trimmed.starts_with("-----BEGIN ") {
            let (pem, pass) = match trimmed.split_once('\0') {
                Some((k, p)) => (k, Some(p)),
                None => (trimmed, None),
            };
            let key = decode_secret_key(pem, pass)
                .map_err(|_| AppError::kind(Problem::RemoteAuthFailed))?;
            let rsa_hash = if key.algorithm().is_rsa() {
                ssh.best_supported_rsa_hash().await.ok().flatten().flatten()
            } else {
                None
            };
            tokio::time::timeout(
                CONNECT_TIMEOUT,
                ssh.authenticate_publickey(
                    &self.username,
                    PrivateKeyWithHashAlg::new(Arc::new(key), rsa_hash),
                ),
            )
            .await
            .map_err(|_| AppError::kind(Problem::Unreachable))?
            .map_err(|_| AppError::kind(Problem::RemoteAuthFailed))?
        } else {
            tokio::time::timeout(
                CONNECT_TIMEOUT,
                ssh.authenticate_password(&self.username, secret.as_str()),
            )
            .await
            .map_err(|_| AppError::kind(Problem::Unreachable))?
            .map_err(|_| AppError::kind(Problem::RemoteAuthFailed))?
        };

        if !auth_res.success() {
            let _ = ssh
                .disconnect(russh::Disconnect::ByApplication, "", "en")
                .await;
            return Err(AppError::kind(Problem::RemoteAuthFailed));
        }

        let channel = tokio::time::timeout(CONNECT_TIMEOUT, ssh.channel_open_session())
            .await
            .map_err(|_| AppError::kind(Problem::Unreachable))?
            .map_err(|_| AppError::kind(Problem::Unreachable))?;
        tokio::time::timeout(CONNECT_TIMEOUT, channel.request_subsystem(true, "sftp"))
            .await
            .map_err(|_| AppError::kind(Problem::Unreachable))?
            .map_err(|_| AppError::kind(Problem::Unreachable))?;

        let sftp_cfg = SftpConfig {
            max_packet_len: 256 * 1024,
            max_concurrent_reads: MAX_INFLIGHT_READS,
            request_timeout_secs: READ_TIMEOUT.as_secs(),
            ..SftpConfig::default()
        };
        let mut raw = RawSftpSession::new_with_config(channel.into_stream(), sftp_cfg);
        let version = raw
            .init()
            .await
            .map_err(|_| AppError::kind(Problem::Unreachable))?;
        let mut max_read_len = SFTP_CHUNK_LEN;
        if version
            .extensions
            .get(extensions::LIMITS)
            .is_some_and(|v| v == "1")
            && let Ok(ext) = raw.limits().await
        {
            let limits = SftpLimits::from(ext);
            if let Some(rlen) = limits.read_len {
                let capped = (rlen as usize).clamp(4096, SFTP_CHUNK_LEN);
                max_read_len = capped;
            }
            raw.set_limits(limits);
        }
        raw.set_timeout(READ_TIMEOUT.as_secs());
        let sftp = Arc::new(raw);
        *slot = Some(ActiveSftp {
            _ssh: ssh,
            sftp: sftp.clone(),
            max_read_len,
        });
        Ok(Ok((sftp, max_read_len)))
    }

    async fn session(&self) -> Result<(Arc<RawSftpSession>, usize), AppError> {
        match self.connect_or_challenge().await? {
            Ok(s) => Ok(s),
            Err(ch) if ch.is_mismatch => Err(AppError::kind(Problem::HostKeyChanged)),
            Err(_) => Err(AppError::kind(Problem::HostKeyUnknown)),
        }
    }

    async fn drop_if_same(&self, failed: &Arc<RawSftpSession>) {
        let mut slot = self.conn.lock().await;
        if slot.as_ref().is_some_and(|a| Arc::ptr_eq(&a.sftp, failed))
            && let Some(active) = slot.take()
        {
            let _ = active.sftp.close_session();
        }
    }

    pub(super) async fn list_dir(
        &self,
        subdir: Option<&str>,
    ) -> Result<Vec<RemoteEntry>, AppError> {
        let path = self.join_path(subdir.unwrap_or(""));
        for attempt in 0..2 {
            let (sftp, _) = self.session().await?;
            match list_dir_once(&sftp, &path).await {
                Ok(entries) => return Ok(entries),
                Err(SftpOpError::NotFound) => return Err(AppError::kind(Problem::NotFound)),
                Err(SftpOpError::Permission) => {
                    return Err(AppError::kind(Problem::RemoteAuthFailed));
                }
                Err(SftpOpError::Transport) if attempt == 0 => {
                    self.drop_if_same(&sftp).await;
                }
                Err(SftpOpError::Transport) => return Err(AppError::kind(Problem::Unreachable)),
            }
        }
        Err(AppError::kind(Problem::Unreachable))
    }

    pub(super) async fn read_small(
        &self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, AppError> {
        let path = self.join_path(rel_path);
        for attempt in 0..2 {
            let (sftp, max_read_len) = self.session().await?;
            match read_small_once(&sftp, &path, max_bytes, max_read_len).await {
                Ok(bytes) => return Ok(bytes),
                Err(SftpOpError::NotFound) => return Err(AppError::kind(Problem::NotFound)),
                Err(SftpOpError::Permission) => {
                    return Err(AppError::kind(Problem::RemoteAuthFailed));
                }
                Err(SftpOpError::Transport) if attempt == 0 => {
                    self.drop_if_same(&sftp).await;
                }
                Err(SftpOpError::Transport) => return Err(AppError::kind(Problem::Unreachable)),
            }
        }
        Err(AppError::kind(Problem::Unreachable))
    }

    pub(super) async fn read_pack_range(
        &self,
        pack_name: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, AppError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let path = self.join_path(&format!("packs/{pack_name}"));
        for attempt in 0..2 {
            let (sftp, max_read_len) = self.session().await?;
            match read_range_pipelined(&sftp, &path, offset, len, max_read_len).await {
                Ok(bytes) => return Ok(bytes),
                Err(SftpOpError::NotFound) => return Err(AppError::kind(Problem::NotFound)),
                Err(SftpOpError::Permission) => {
                    return Err(AppError::kind(Problem::RemoteAuthFailed));
                }
                Err(SftpOpError::Transport) if attempt == 0 => {
                    self.drop_if_same(&sftp).await;
                }
                Err(SftpOpError::Transport) => return Err(AppError::kind(Problem::Unreachable)),
            }
        }
        Err(AppError::kind(Problem::Unreachable))
    }
}

enum SftpOpError {
    NotFound,
    Permission,
    Transport,
}

fn classify_sftp_err(err: &SftpError) -> SftpOpError {
    match err {
        SftpError::Status(status) => match status.status_code {
            StatusCode::NoSuchFile => SftpOpError::NotFound,
            StatusCode::PermissionDenied => SftpOpError::Permission,
            _ => SftpOpError::Transport,
        },
        _ => SftpOpError::Transport,
    }
}

async fn list_dir_once(sftp: &RawSftpSession, path: &str) -> Result<Vec<RemoteEntry>, SftpOpError> {
    let dir_handle = sftp
        .opendir(path)
        .await
        .map_err(|e| classify_sftp_err(&e))?
        .handle;
    let mut entries = Vec::new();
    let result = loop {
        match sftp.readdir(dir_handle.clone()).await {
            Ok(name_pkt) => {
                if name_pkt.files.is_empty() {
                    break Ok(());
                }
                for file in name_pkt.files {
                    if entries.len() >= MAX_DIR_ENTRIES {
                        break;
                    }
                    let Ok(name) = std::str::from_utf8(file.filename.as_bytes()) else {
                        continue;
                    };
                    if name.is_empty()
                        || matches!(name, "." | "..")
                        || name.contains('/')
                        || name.contains('\\')
                        || name.contains('\0')
                    {
                        continue;
                    }
                    let is_dir = file.attrs.file_type().is_dir();
                    let size = file.attrs.size.unwrap_or(0);
                    entries.push(RemoteEntry {
                        name: name.to_owned(),
                        size,
                        is_dir,
                    });
                }
            }
            Err(SftpError::Status(status)) if status.status_code == StatusCode::Eof => {
                break Ok(());
            }
            Err(e) => break Err(classify_sftp_err(&e)),
        }
    };
    let _ = sftp.close(dir_handle).await;
    result.map(|()| entries)
}

async fn read_small_once(
    sftp: &RawSftpSession,
    path: &str,
    max_bytes: usize,
    chunk_size: usize,
) -> Result<Vec<u8>, SftpOpError> {
    let handle = sftp
        .open(path, OpenFlags::READ, FileAttributes::empty())
        .await
        .map_err(|e| classify_sftp_err(&e))?
        .handle;
    let mut out = Vec::new();
    let mut offset = 0u64;
    let result = loop {
        let want = chunk_size.min(max_bytes.saturating_sub(out.len()) + 1);
        match sftp.read(handle.clone(), offset, want as u32).await {
            Ok(data) => {
                if data.data.is_empty() {
                    break Ok(());
                }
                if out.len().saturating_add(data.data.len()) > max_bytes {
                    break Err(SftpOpError::Transport);
                }
                offset = offset.saturating_add(data.data.len() as u64);
                out.extend_from_slice(&data.data);
            }
            Err(SftpError::Status(status)) if status.status_code == StatusCode::Eof => {
                break Ok(());
            }
            Err(e) => break Err(classify_sftp_err(&e)),
        }
    };
    let _ = sftp.close(handle).await;
    result.map(|()| out)
}

/// Reads `offset..offset+len` from an SFTP file using up to `MAX_INFLIGHT_READS`
/// concurrent `READ` requests over a single open handle, cleanly handling short
/// server replies.
async fn read_range_pipelined(
    sftp: &Arc<RawSftpSession>,
    path: &str,
    offset: u64,
    len: usize,
    chunk_size: usize,
) -> Result<Vec<u8>, SftpOpError> {
    let handle = sftp
        .open(path, OpenFlags::READ, FileAttributes::empty())
        .await
        .map_err(|e| classify_sftp_err(&e))?
        .handle;

    let mut out = vec![0u8; len];
    let step = chunk_size.clamp(4096, SFTP_CHUNK_LEN);
    let mut pending: std::collections::VecDeque<(usize, usize)> = std::collections::VecDeque::new();
    let mut rel = 0usize;
    while rel < len {
        let want = step.min(len - rel);
        pending.push_back((rel, want));
        rel += want;
    }

    let mut inflight: JoinSet<(usize, usize, Result<Vec<u8>, SftpError>)> = JoinSet::new();
    let mut outcome: Result<(), SftpOpError> = Ok(());

    while !pending.is_empty() || !inflight.is_empty() {
        while inflight.len() < MAX_INFLIGHT_READS
            && let Some((chunk_rel, chunk_len)) = pending.pop_front()
        {
            let sftp = Arc::clone(sftp);
            let h = handle.clone();
            let file_off = offset + chunk_rel as u64;
            inflight.spawn(async move {
                let res = sftp
                    .read(h, file_off, chunk_len as u32)
                    .await
                    .map(|d| d.data);
                (chunk_rel, chunk_len, res)
            });
        }

        let Some(joined) = inflight.join_next().await else {
            break;
        };
        let Ok((chunk_rel, chunk_len, res)) = joined else {
            outcome = Err(SftpOpError::Transport);
            break;
        };
        match res {
            Ok(bytes) => {
                if bytes.is_empty() || bytes.len() > chunk_len {
                    // Unexpected EOF before requested range end, or oversized server reply.
                    outcome = Err(SftpOpError::NotFound);
                    break;
                }
                out[chunk_rel..chunk_rel + bytes.len()].copy_from_slice(&bytes);
                if bytes.len() < chunk_len {
                    // Short SFTP read: queue the remainder of this slice.
                    pending.push_front((chunk_rel + bytes.len(), chunk_len - bytes.len()));
                }
            }
            Err(SftpError::Status(status)) if status.status_code == StatusCode::Eof => {
                outcome = Err(SftpOpError::NotFound);
                break;
            }
            Err(e) => {
                outcome = Err(classify_sftp_err(&e));
                break;
            }
        }
    }

    inflight.abort_all();
    let _ = sftp.close(handle).await;
    outcome.map(|()| out)
}

pub(super) fn validate_sftp_host(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AppError::with(
            Problem::InvalidInput,
            "Enter a valid SFTP hostname or IP address.",
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates an SFTP directory path, rejecting `..`, NUL, backslashes, and
/// control characters.
pub(super) fn validate_sftp_path(path: &str) -> Result<String, AppError> {
    let trimmed = path.trim();
    if trimmed
        .chars()
        .any(|c| c == '\0' || c.is_control() || c == '\\')
    {
        return Err(AppError::with(
            Problem::InvalidInput,
            "SFTP path contains invalid characters.",
        ));
    }
    let absolute = trimmed.starts_with('/');
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(AppError::with(
                Problem::InvalidInput,
                "SFTP path cannot contain '..'.",
            ));
        }
        parts.push(seg);
    }
    if absolute {
        if parts.is_empty() {
            Ok("/".to_owned())
        } else {
            Ok(format!("/{}", parts.join("/")))
        }
    } else {
        Ok(parts.join("/"))
    }
}

/// Generates a fresh Ed25519 SSH keypair in RAM.
///
/// Returns `(openssh_private_key_pem, openssh_public_key_line)`. The private
/// key stays wrapped in `Zeroizing<String>` inside Rust and never crosses FFI.
pub(super) fn generate_ed25519_keypair() -> Result<(Zeroizing<String>, String), AppError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|_| AppError::kind(Problem::Other))?;
    let keypair = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed);
    let mut private_key = russh::keys::PrivateKey::from(keypair);
    private_key.set_comment("pyxis-tv");
    let pem = private_key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .map_err(|_| AppError::kind(Problem::Other))?;
    let mut public_key = private_key.public_key().clone();
    public_key.set_comment("pyxis-tv");
    let public_line = public_key
        .to_openssh()
        .map_err(|_| AppError::kind(Problem::Other))?;
    Ok((pem, public_line))
}

/// Validates an OpenSSH/PEM private key (with optional passphrase) and returns
/// a non-secret display summary (`"<algorithm> <SHA256:...>"`).
pub(super) fn validate_ssh_private_key(
    pem: &str,
    passphrase: Option<&str>,
) -> Result<String, AppError> {
    let trimmed = pem.trim();
    if !trimmed.starts_with("-----BEGIN ") {
        return Err(AppError::with(
            Problem::InvalidInput,
            "Selected file is not a valid PEM or OpenSSH private key.",
        ));
    }
    let key = decode_secret_key(trimmed, passphrase).map_err(|_| {
        AppError::with(
            Problem::RemoteAuthFailed,
            "Could not unlock SSH private key. Check the key file and passphrase.",
        )
    })?;
    Ok(format!(
        "{} {}",
        key.algorithm(),
        key.fingerprint(HashAlg::Sha256)
    ))
}
