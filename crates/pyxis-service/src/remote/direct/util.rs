//! Shared pure-Rust utilities for direct remote backends (Base64, hex, URL
//! parsing/validation, XML extraction, UTC timestamps, bounded HTTP reads,
//! and shared Tokio runtime).

use crate::errors::AppError;
use pyxis_core::problem::Problem;
use std::sync::OnceLock;
use std::time::Duration;

/// Connect timeout for direct remote transports (10 s).
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Per-request read timeout for direct remote transports (30 s).
pub(super) const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Hard cap on XML directory/bucket listing responses (4 MiB).
pub(super) const MAX_LISTING_BYTES: usize = 4 * 1024 * 1024;

/// Most entries taken from one folder, so that a server can't fill the memory.
pub(super) const MAX_ENTRIES: usize = 100_000;

/// One entry returned by a remote directory or prefix listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RemoteEntry {
    pub(super) name: String,
    pub(super) size: u64,
    pub(super) is_dir: bool,
}

/// True if `name`, as a server sent it, is one plain name: not a path, and not
/// a way out of the folder that was listed.
pub(super) fn is_single_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && !name.contains(['/', '\\', '\0'])
}

/// The error for a folder with more than [`MAX_ENTRIES`] entries.
pub(super) fn listing_too_long() -> AppError {
    AppError::with(
        Problem::Unreachable,
        "The server's folder listing is too long.",
    )
}

/// Shared multi-threaded Tokio runtime for direct SFTP / WebDAV / S3 I/O.
pub(super) fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("pyxis-direct")
            .enable_all()
            .build()
            .expect("pyxis-direct tokio runtime")
    })
}

/// Pure-Rust standard Base64 encoder (RFC 4648 with `=` padding).
pub(super) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Lowercase hex encoder.
pub(super) fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Lowercase/uppercase hex decoder with an upper byte bound.
pub(super) fn hex_decode(text: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let raw = text.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let len = raw.len() / 2;
    if len > max_bytes {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    for pair in raw.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// AWS SigV4 URI percent-encoder (RFC 3986 unreserved chars stay unencoded).
pub(super) fn percent_encode_aws(input: &str, encode_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Percent-decodes a URL path segment (invalid `%XX` sequences stay literal).
pub(super) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parsed HTTPS endpoint (never logged).
#[derive(Clone)]
pub(super) struct ParsedEndpoint {
    pub(super) scheme: &'static str,
    pub(super) host: String,
    pub(super) port: Option<u16>,
    /// Normalized base path with no trailing slash (empty if root `/`).
    pub(super) base_path: String,
}

impl ParsedEndpoint {
    /// Host header value (`host` or `host:port` for non-default ports).
    pub(super) fn host_header(&self, bucket_prefix: Option<&str>) -> String {
        let host = match bucket_prefix {
            Some(bucket) => format!("{bucket}.{}", self.host),
            None => self.host.clone(),
        };
        let default_port = if self.scheme == "https" { 443 } else { 80 };
        match self.port {
            Some(p) if p != default_port => format!("{host}:{p}"),
            _ => host,
        }
    }

    /// Origin string (`https://host` or `https://host:port`).
    pub(super) fn origin(&self, bucket_prefix: Option<&str>) -> String {
        format!("{}://{}", self.scheme, self.host_header(bucket_prefix))
    }
}

/// Validates that `raw_url` uses strict `https://` (refusing `http://` with
/// `Problem::TlsError`, except loopback `http://127.0.0.1` / `http://[::1]`
/// strictly under `#[cfg(test)]`).
pub(super) fn validate_https_endpoint(
    raw_url: &str,
    explicit_port: Option<u16>,
) -> Result<ParsedEndpoint, AppError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(AppError::with(
            Problem::TlsError,
            "Enter a valid HTTPS server URL.",
        ));
    }

    let (scheme, rest) = if let Some(r) = trimmed
        .strip_prefix("https://")
        .or_else(|| strip_prefix_ignore_ascii_case(trimmed, "https://"))
    {
        ("https", r)
    } else if let Some(r) = strip_prefix_ignore_ascii_case(trimmed, "http://") {
        #[cfg(test)]
        {
            if is_loopback_authority(r) {
                ("http", r)
            } else {
                return Err(AppError::with(
                    Problem::TlsError,
                    "Only HTTPS URLs are allowed; plain HTTP is refused.",
                ));
            }
        }
        #[cfg(not(test))]
        {
            let _ = r;
            return Err(AppError::with(
                Problem::TlsError,
                "Only HTTPS URLs are allowed; plain HTTP is refused.",
            ));
        }
    } else {
        return Err(AppError::with(
            Problem::TlsError,
            "Server URL must start with https://.",
        ));
    };

    // Strip query / fragment if any (not allowed in endpoint URL).
    if rest.contains('?') || rest.contains('#') {
        return Err(AppError::with(
            Problem::InvalidInput,
            "Server URL must not contain a query string or fragment.",
        ));
    }

    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    // Refuse userinfo (`user:pass@host`) embedded in URLs.
    if authority.contains('@') || authority.is_empty() {
        return Err(AppError::with(
            Problem::InvalidInput,
            "Enter only the server address without embedded credentials.",
        ));
    }

    let (host, url_port) = parse_host_port(authority)?;
    let port = explicit_port.or(url_port);
    let base_path = normalize_rel_segments(path_part)?;

    Ok(ParsedEndpoint {
        scheme,
        host,
        port,
        base_path,
    })
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

#[cfg(test)]
fn is_loopback_authority(rest: &str) -> bool {
    let authority = rest.split('/').next().unwrap_or("");
    authority == "127.0.0.1"
        || authority.starts_with("127.0.0.1:")
        || authority == "[::1]"
        || authority.starts_with("[::1]:")
}

fn parse_host_port(authority: &str) -> Result<(String, Option<u16>), AppError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(AppError::with(Problem::InvalidInput, "Invalid IPv6 host."));
        };
        let host = format!("[{}]", &rest[..end]);
        let tail = &rest[end + 1..];
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(
                p.parse::<u16>()
                    .map_err(|_| AppError::with(Problem::InvalidInput, "Invalid server port."))?,
            )
        } else {
            return Err(AppError::with(Problem::InvalidInput, "Invalid server URL."));
        };
        return Ok((host, port));
    }

    match authority.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && !p.is_empty() => {
            let port = p
                .parse::<u16>()
                .map_err(|_| AppError::with(Problem::InvalidInput, "Invalid server port."))?;
            validate_hostname_chars(h)?;
            Ok((h.to_owned(), Some(port)))
        }
        Some(_) => Err(AppError::with(Problem::InvalidInput, "Invalid server URL.")),
        None => {
            validate_hostname_chars(authority)?;
            Ok((authority.to_owned(), None))
        }
    }
}

fn validate_hostname_chars(host: &str) -> Result<(), AppError> {
    if host.is_empty()
        || host
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
    {
        return Err(AppError::with(
            Problem::InvalidInput,
            "Invalid server hostname.",
        ));
    }
    Ok(())
}

/// Normalizes a slash-separated path into clean relative segments, rejecting
/// `..`, NUL, and control characters.
pub(super) fn normalize_rel_segments(path: &str) -> Result<String, AppError> {
    if path
        .chars()
        .any(|c| c == '\0' || c.is_control() || c == '\\')
    {
        return Err(AppError::with(
            Problem::InvalidInput,
            "Remote path contains invalid characters.",
        ));
    }
    let mut parts = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(AppError::with(
                Problem::InvalidInput,
                "Remote path cannot contain '..'.",
            ));
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

/// Formats UTC timestamps for AWS SigV4: `(YYYYMMDDTHHMMSSZ, YYYYMMDD)`.
pub(super) fn utc_amz_timestamps(unix_secs: u64) -> (String, String) {
    let days = unix_secs / 86_400;
    let secs = unix_secs % 86_400;
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let date = format!("{year:04}{month:02}{day:02}");
    let amz = format!(
        "{date}T{:02}{:02}{:02}Z",
        secs / 3_600,
        (secs / 60) % 60,
        secs % 60
    );
    (amz, date)
}

/// Installs `aws-lc-rs` (with `X25519MLKEM768` preferred first) as the
/// process-wide `rustls` crypto provider. Safe to call repeatedly.
pub(super) fn ensure_tls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Builds a hardened `reqwest::Client` with zero redirects and strict timeouts.
pub(super) fn build_http_client() -> Result<reqwest::Client, AppError> {
    ensure_tls_provider();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(READ_TIMEOUT)
        .build()
        .map_err(|_| AppError::kind(Problem::TlsError))
}

/// Maps a `reqwest::Error` to an `AppError` without leaking URLs or credentials.
pub(super) fn map_reqwest_error(err: &reqwest::Error) -> AppError {
    if err.is_timeout() || err.is_connect() {
        // Distinguish TLS handshake failures from plain network unreachability.
        let msg = err.to_string().to_ascii_lowercase();
        if msg.contains("tls")
            || msg.contains("certificate")
            || msg.contains("handshake")
            || msg.contains("rustls")
        {
            return AppError::kind(Problem::TlsError);
        }
        return AppError::kind(Problem::Unreachable);
    }
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("tls")
        || msg.contains("certificate")
        || msg.contains("handshake")
        || msg.contains("rustls")
    {
        AppError::kind(Problem::TlsError)
    } else {
        AppError::kind(Problem::Unreachable)
    }
}

/// Streams a `reqwest::Response` body up to `max_bytes`, failing before
/// allocating more than `max_bytes`.
pub(super) async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, AppError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(AppError::with(
            Problem::Unreachable,
            "The server response exceeded the allowed size limit.",
        ));
    }
    let cap = resp
        .content_length()
        .map(|n| (n as usize).min(max_bytes))
        .unwrap_or(0);
    let mut out = Vec::with_capacity(cap);
    while let Some(chunk) = resp.chunk().await.map_err(|e| map_reqwest_error(&e))? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AppError::with(
                Problem::Unreachable,
                "The server response exceeded the allowed size limit.",
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

// ---- Pure-Rust namespace-tolerant XML extraction helpers -------------------

/// Returns the inner slice of every `<[prefix:]local_tag ...>...</[prefix:]local_tag>`
/// block found in `xml` (ASCII case-insensitive on the local tag name). A block
/// inside another one is part of that one; a tag that is never closed is ignored.
///
/// Reads `xml` once from start to end, whatever a server put in it (Vault Law 19).
pub(super) fn extract_xml_blocks<'a>(xml: &'a str, local_tag: &str) -> Vec<&'a str> {
    // Where the content of each tag that is still open starts.
    let mut open: Vec<usize> = Vec::new();
    let mut found: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0;
    while let Some(rel_lt) = xml[cursor..].find('<') {
        let lt = cursor + rel_lt;
        let Some(rel_gt) = xml[lt..].find('>') else {
            break;
        };
        let gt = lt + rel_gt;
        cursor = gt + 1;
        let body = xml[lt + 1..gt].trim();
        let (closes, name) = match body.strip_prefix('/') {
            Some(rest) => (true, rest),
            None => (false, body),
        };
        if !closes && (name.starts_with(['?', '!']) || name.ends_with('/')) {
            continue;
        }
        let name = name
            .split(|c: char| c.is_ascii_whitespace())
            .next()
            .unwrap_or("");
        if !xml_local_name(name).eq_ignore_ascii_case(local_tag) {
            continue;
        }
        if !closes {
            open.push(cursor);
        } else if let Some(start) = open.pop() {
            while found.last().is_some_and(|&(inner, _)| inner > start) {
                found.pop();
            }
            found.push((start, lt));
        }
    }
    found.into_iter().map(|(from, to)| &xml[from..to]).collect()
}

/// Extracts the unescaped text of the first `<[prefix:]local_tag>` element.
pub(super) fn extract_xml_text(xml: &str, local_tag: &str) -> Option<String> {
    extract_xml_blocks(xml, local_tag)
        .into_iter()
        .next()
        .map(xml_unescape)
}

/// Returns true if `xml` contains an opening or self-closing `<[prefix:]local_tag>`.
pub(super) fn xml_has_tag(xml: &str, local_tag: &str) -> bool {
    let mut cursor = 0;
    while cursor < xml.len() {
        let Some(rel_lt) = xml[cursor..].find('<') else {
            break;
        };
        let start = cursor + rel_lt;
        let Some(rel_gt) = xml[start..].find('>') else {
            break;
        };
        let end = start + rel_gt;
        let body = xml[start + 1..end].trim();
        if !body.starts_with('/') && !body.starts_with('?') && !body.starts_with('!') {
            let name = body
                .trim_end_matches('/')
                .split(|c: char| c.is_ascii_whitespace())
                .next()
                .unwrap_or("");
            if xml_local_name(name).eq_ignore_ascii_case(local_tag) {
                return true;
            }
        }
        cursor = end + 1;
    }
    false
}

fn xml_local_name(qualified: &str) -> &str {
    qualified.rsplit(':').next().unwrap_or(qualified)
}

/// Longest entity that is read, without its `&`: `#x10FFFF;` and some zeros.
const MAX_ENTITY_LEN: usize = 16;

/// Unescapes standard XML entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`,
/// decimal `&#N;`, and hex `&#xN;`).
pub(super) fn xml_unescape(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        // Only looks as far as an entity can reach: with many `&` and no `;`,
        // each would otherwise search the whole rest.
        let semi = after.bytes().take(MAX_ENTITY_LEN).position(|b| b == b';');
        if let Some(semi) = semi {
            let entity = &after[..semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}
