//! Direct SFTP remote vault client (`russh` + `russh-sftp`).
//!
//! Enforces mandatory SSH host-key pinning (no silent TOFU — returns
//! `HostKeyUnknown` / `HostKeyChanged` before authentication), supports
//! password and PEM private-key authentication, reconnects transparently on
//! idle drops, and pipelines 64 KiB SFTP `READ` requests (up to 12 in flight)
//! over a single handle so WAN RTT does not stall video streaming. The pack
//! that was read last stays open: a video is read in many pieces, and opening
//! and closing the file for each would cost two more round trips.

use super::util::{
    CONNECT_TIMEOUT, MAX_ENTRIES, READ_TIMEOUT, RemoteEntry, is_single_name, listing_too_long,
};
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
use russh_sftp::protocol::{FileAttributes, OpenFlags, SftpHandle, StatusCode};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

/// Size of each pipelined SFTP `READ` packet (64 KiB).
const SFTP_CHUNK_LEN: usize = 64 * 1024;
/// Maximum concurrent in-flight SFTP `READ` packets per range request.
const MAX_INFLIGHT_READS: usize = 12;

/// `secret` as a private key and its passphrase, which comes after a NUL. Else
/// it is a password. The space around a key does not matter, but it does in a
/// passphrase.
pub(super) fn as_private_key(secret: &str) -> Option<(&str, Option<&str>)> {
    let (pem, passphrase) = match secret.split_once('\0') {
        Some((pem, passphrase)) => (pem, Some(passphrase)),
        None => (secret, None),
    };
    let pem = pem.trim();
    (pem.starts_with("-----BEGIN ")).then_some((pem, passphrase))
}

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

/// The path and handle of the file that was read last, still open. Whoever
/// reads takes it out and puts it back, so two reads never share one.
type SpareFile = Arc<Mutex<Option<(String, SftpHandle)>>>;

struct ActiveSftp {
    _ssh: Handle<SftpHandler>,
    sftp: Arc<RawSftpSession>,
    max_read_len: usize,
    /// Its handle is worth nothing in another session.
    spare: SpareFile,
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
        let auth_res = if let Some((pem, pass)) = as_private_key(&secret) {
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
            spare: SpareFile::default(),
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

    /// The spare file of the session that `sftp` belongs to.
    async fn spare_of(&self, sftp: &Arc<RawSftpSession>) -> SpareFile {
        let slot = self.conn.lock().await;
        slot.as_ref()
            .filter(|active| Arc::ptr_eq(&active.sftp, sftp))
            .map(|active| active.spare.clone())
            .unwrap_or_default()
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
                Err(SftpOpError::Transport) if attempt == 0 => {
                    self.drop_if_same(&sftp).await;
                }
                Err(e) => return Err(e.into()),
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
                Err(SftpOpError::Transport) if attempt == 0 => {
                    self.drop_if_same(&sftp).await;
                }
                Err(e) => return Err(e.into()),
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
            let spare = self.spare_of(&sftp).await;
            match read_range(&sftp, &spare, &path, offset, len, max_read_len).await {
                Ok(bytes) => return Ok(bytes),
                Err(SftpOpError::Transport) if attempt == 0 => {
                    self.drop_if_same(&sftp).await;
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(AppError::kind(Problem::Unreachable))
    }
}

enum SftpOpError {
    NotFound,
    Permission,
    TooLong,
    Transport,
}

impl From<SftpOpError> for AppError {
    fn from(err: SftpOpError) -> Self {
        match err {
            SftpOpError::NotFound => AppError::kind(Problem::NotFound),
            SftpOpError::Permission => AppError::kind(Problem::RemoteAuthFailed),
            SftpOpError::TooLong => listing_too_long(),
            SftpOpError::Transport => AppError::kind(Problem::Unreachable),
        }
    }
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
    // Counts every name, also those that are skipped: a server that never says
    // that the listing is complete must not keep this going.
    let mut seen = 0usize;
    let result = loop {
        match sftp.readdir(dir_handle.clone()).await {
            Ok(name_pkt) => {
                if name_pkt.files.is_empty() {
                    break Ok(());
                }
                seen = seen.saturating_add(name_pkt.files.len());
                if seen > MAX_ENTRIES {
                    break Err(SftpOpError::TooLong);
                }
                for file in name_pkt.files {
                    let Ok(name) = std::str::from_utf8(file.filename.as_bytes()) else {
                        continue;
                    };
                    if !is_single_name(name) {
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

/// Reads `offset..offset+len` of the file at `path`, over the handle in `spare`
/// if it is of this file. The handle is there for the next read afterwards.
async fn read_range(
    sftp: &Arc<RawSftpSession>,
    spare: &SpareFile,
    path: &str,
    offset: u64,
    len: usize,
    chunk_size: usize,
) -> Result<Vec<u8>, SftpOpError> {
    let last = guard(spare).take();
    if let Some((last_path, handle)) = last {
        if last_path == path {
            match read_range_pipelined(sftp, &handle, offset, len, chunk_size).await {
                Ok(bytes) => {
                    keep_open(sftp, spare, path, handle).await;
                    return Ok(bytes);
                }
                // The server may have closed it in the meantime. The file
                // itself says below what is wrong.
                Err(_) => close_file(sftp, handle).await,
            }
        } else {
            close_file(sftp, handle).await;
        }
    }

    let handle = sftp
        .open(path, OpenFlags::READ, FileAttributes::empty())
        .await
        .map_err(|e| classify_sftp_err(&e))?
        .handle;
    let read = read_range_pipelined(sftp, &handle, offset, len, chunk_size).await;
    if read.is_ok() {
        keep_open(sftp, spare, path, handle).await;
    } else {
        close_file(sftp, handle).await;
    }
    read
}

/// Puts `handle` into `spare`. What another read left there is closed.
async fn keep_open(sftp: &RawSftpSession, spare: &SpareFile, path: &str, handle: SftpHandle) {
    let displaced = guard(spare).replace((path.to_owned(), handle));
    if let Some((_, old)) = displaced {
        close_file(sftp, old).await;
    }
}

/// If it fails, the server closes the file when the session ends.
async fn close_file(sftp: &RawSftpSession, handle: SftpHandle) {
    let _ = sftp.close(handle).await;
}

/// Reads `offset..offset+len` from an open SFTP file using up to
/// `MAX_INFLIGHT_READS` concurrent `READ` requests, cleanly handling short
/// server replies.
async fn read_range_pipelined(
    sftp: &Arc<RawSftpSession>,
    handle: &SftpHandle,
    offset: u64,
    len: usize,
    chunk_size: usize,
) -> Result<Vec<u8>, SftpOpError> {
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

/// Generates a fresh ECDSA P-384 SSH keypair in RAM.
///
/// Returns `(openssh_private_key_pem, openssh_public_key_line)`. The private
/// key stays wrapped in `Zeroizing<String>` inside Rust and never crosses FFI.
pub(super) fn generate_ecdsa_p384_keypair() -> Result<(Zeroizing<String>, String), AppError> {
    use russh::keys::ssh_key::{EcdsaCurve, LineEnding, private::EcdsaKeypair, rand_core};
    use std::convert::Infallible;

    // Fail closed before calling infallible `EcdsaKeypair::random` if OS entropy is unavailable.
    let mut probe = [0u8; 1];
    getrandom::fill(&mut probe).map_err(|_| AppError::kind(Problem::Other))?;

    struct OsRng;
    impl rand_core::TryRng for OsRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            let mut buf = [0u8; 4];
            self.try_fill_bytes(&mut buf)?;
            Ok(u32::from_le_bytes(buf))
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            let mut buf = [0u8; 8];
            self.try_fill_bytes(&mut buf)?;
            Ok(u64::from_le_bytes(buf))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            getrandom::fill(dst).expect("OS CSPRNG failed");
            Ok(())
        }
    }
    impl rand_core::TryCryptoRng for OsRng {}

    let keypair = EcdsaKeypair::random(&mut OsRng, EcdsaCurve::NistP384)
        .map_err(|_| AppError::kind(Problem::Other))?;
    let mut private_key = russh::keys::PrivateKey::from(keypair);
    private_key.set_comment("pyxis-tv");
    let pem = private_key
        .to_openssh(LineEnding::LF)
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

#[cfg(test)]
mod tests {
    use super::*;
    use russh_sftp::protocol::{Data, Handle, SftpString, Status, Version};
    use russh_sftp::server::{self, StatusReply};
    use std::collections::{HashMap, HashSet};

    const FILE_LEN: usize = 300_000;

    fn byte_at(file: &str, offset: usize) -> u8 {
        (offset % 251) as u8 ^ file.len() as u8
    }

    /// What the server was asked for.
    #[derive(Default)]
    struct Seen {
        opened: Vec<String>,
        open: HashSet<String>,
        /// Forget every open file, as a server does after an idle time.
        forget: bool,
    }

    struct TestServer {
        seen: Arc<Mutex<Seen>>,
        files: HashMap<String, String>,
    }

    fn status(id: u32, status_code: StatusCode) -> Status {
        Status {
            id,
            status_code,
            error_message: String::new(),
            language_tag: String::new(),
        }
    }

    impl server::Handler for TestServer {
        type Error = StatusReply;

        fn unimplemented(&self) -> Self::Error {
            StatusCode::OpUnsupported.into()
        }

        async fn init(
            &mut self,
            _version: u32,
            _extensions: HashMap<String, String>,
        ) -> Result<Version, Self::Error> {
            Ok(Version::new())
        }

        async fn open(
            &mut self,
            id: u32,
            filename: SftpString,
            _flags: OpenFlags,
            _attrs: FileAttributes,
        ) -> Result<Handle, Self::Error> {
            let name = String::from_utf8_lossy(filename.as_bytes()).into_owned();
            let mut seen = guard(&self.seen);
            seen.opened.push(name.clone());
            let handle = format!("h{}", seen.opened.len());
            seen.open.insert(handle.clone());
            self.files.insert(handle.clone(), name);
            Ok(Handle {
                id,
                handle: handle.into(),
            })
        }

        async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
            let handle = String::from_utf8_lossy(handle.as_bytes()).into_owned();
            guard(&self.seen).open.remove(&handle);
            Ok(status(id, StatusCode::Ok))
        }

        async fn read(
            &mut self,
            id: u32,
            handle: SftpHandle,
            offset: u64,
            len: u32,
        ) -> Result<Data, Self::Error> {
            let handle = String::from_utf8_lossy(handle.as_bytes()).into_owned();
            let mut seen = guard(&self.seen);
            if std::mem::take(&mut seen.forget) {
                seen.open.clear();
            }
            if !seen.open.contains(&handle) {
                return Err(StatusCode::Failure.into());
            }
            let start = offset as usize;
            if start >= FILE_LEN {
                return Err(StatusCode::Eof.into());
            }
            let end = FILE_LEN.min(start + len as usize);
            let file = &self.files[&handle];
            let data = (start..end).map(|at| byte_at(file, at)).collect();
            Ok(Data { id, data })
        }
    }

    #[tokio::test]
    async fn a_file_that_is_read_in_pieces_is_opened_once() {
        let seen = Arc::new(Mutex::new(Seen::default()));
        let (ours, theirs) = tokio::io::duplex(1 << 20);
        server::run(
            theirs,
            TestServer {
                seen: seen.clone(),
                files: HashMap::new(),
            },
        )
        .await;
        let sftp = RawSftpSession::new(ours);
        sftp.init().await.expect("a session");
        let sftp = Arc::new(sftp);
        let spare = SpareFile::default();
        let read = async |path: &str, offset: usize, len: usize| {
            let got = read_range(&sftp, &spare, path, offset as u64, len, SFTP_CHUNK_LEN).await;
            got.map(|bytes| {
                let wanted: Vec<u8> = (offset..offset + len).map(|at| byte_at(path, at)).collect();
                assert!(bytes == wanted, "{path} from {offset}");
            })
        };

        for piece in 0..3 {
            assert!(read("a", piece * 100_000, 100_000).await.is_ok());
        }
        assert_eq!(guard(&seen).opened, ["a"]);

        // Another file: the first one is closed.
        assert!(read("bb", 0, 1000).await.is_ok());
        assert_eq!(guard(&seen).opened, ["a", "bb"]);
        assert_eq!(guard(&seen).open.len(), 1);

        // The server has closed it on its own.
        guard(&seen).forget = true;
        assert!(read("bb", 1000, 1000).await.is_ok());
        assert_eq!(guard(&seen).opened, ["a", "bb", "bb"]);

        // Past the end is an error, and leaves nothing open.
        assert!(read("bb", FILE_LEN, 10).await.is_err());
        assert!(guard(&seen).open.is_empty());
        assert!(read("a", 0, 10).await.is_ok());
        assert_eq!(guard(&seen).open.len(), 1);
    }
}
