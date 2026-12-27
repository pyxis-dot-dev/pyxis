//! Direct WebDAV (HTTPS) remote vault client.
//!
//! Enforces strict HTTPS (refusing `http://` with `Problem::TlsError`), disables
//! HTTP redirects (`Policy::none()`), uses pure-Rust Basic or Bearer auth,
//! lists directories with `PROPFIND` (Depth: 1, 4 MiB cap), and fetches pack
//! ranges with `GET` + `Range: bytes=start-end`.

use super::DirectProfile;
use super::util::{
    MAX_LISTING_BYTES, ParsedEndpoint, RemoteEntry, base64_encode, build_http_client,
    extract_xml_blocks, extract_xml_text, map_reqwest_error, normalize_rel_segments,
    percent_decode, percent_encode_aws, read_bounded_body, validate_https_endpoint, xml_has_tag,
};
use crate::errors::AppError;
use crate::guard;
use pyxis_core::problem::Problem;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue, RANGE};
use reqwest::{Method, StatusCode};
use std::sync::Mutex;
use zeroize::Zeroizing;

const PROPFIND_BODY: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<D:propfind xmlns:D=\"DAV:\">\
  <D:prop>\
    <D:resourcetype/>\
    <D:getcontentlength/>\
  </D:prop>\
</D:propfind>";

pub(super) struct WebDavClient {
    http: reqwest::Client,
    endpoint: ParsedEndpoint,
    /// Normalized relative directory under `endpoint.base_path` (may be empty).
    remote_path: String,
    username: String,
    secret: Mutex<Option<Zeroizing<String>>>,
}

impl WebDavClient {
    pub(super) fn new(
        profile: &DirectProfile,
        secret: Zeroizing<String>,
    ) -> Result<Self, AppError> {
        let endpoint = validate_https_endpoint(&profile.host, profile.port)?;
        let remote_path = normalize_rel_segments(&profile.remote_path)?;
        let http = build_http_client()?;
        Ok(Self {
            http,
            endpoint,
            remote_path,
            username: profile.username.clone(),
            secret: Mutex::new(Some(secret)),
        })
    }

    pub(super) fn close(&self) {
        let _ = guard(&self.secret).take();
    }

    fn auth_header(&self) -> Result<Option<Zeroizing<String>>, AppError> {
        let secret = guard(&self.secret)
            .clone()
            .ok_or_else(|| AppError::kind(Problem::Unreachable))?;
        if !self.username.is_empty() {
            let pair = Zeroizing::new(format!("{}:{}", self.username, secret.as_str()));
            let encoded = Zeroizing::new(base64_encode(pair.as_bytes()));
            Ok(Some(Zeroizing::new(format!("Basic {}", encoded.as_str()))))
        } else if !secret.is_empty() {
            Ok(Some(Zeroizing::new(format!("Bearer {}", secret.as_str()))))
        } else {
            Ok(None)
        }
    }

    fn url_for(&self, rel_path: &str, trailing_slash: bool) -> (String, String) {
        let mut segments = Vec::new();
        for base in [&self.endpoint.base_path, &self.remote_path, rel_path] {
            for seg in base.split('/').filter(|s| !s.is_empty()) {
                segments.push(percent_encode_aws(seg, true));
            }
        }
        let mut path = format!("/{}", segments.join("/"));
        if trailing_slash && !path.ends_with('/') {
            path.push('/');
        }
        let url = format!("{}{}", self.endpoint.origin(None), path);
        (url, path)
    }

    fn apply_auth(
        &self,
        mut req: reqwest::RequestBuilder,
    ) -> Result<reqwest::RequestBuilder, AppError> {
        if let Some(auth) = self.auth_header()? {
            let val = HeaderValue::from_str(auth.as_str()).map_err(|_| {
                AppError::with(Problem::InvalidInput, "Invalid credential characters.")
            })?;
            req = req.header(AUTHORIZATION, val);
        }
        Ok(req)
    }

    pub(super) async fn list_dir(
        &self,
        subdir: Option<&str>,
    ) -> Result<Vec<RemoteEntry>, AppError> {
        let (url, req_path) = self.url_for(subdir.unwrap_or(""), true);
        let method = Method::from_bytes(b"PROPFIND").map_err(|_| AppError::kind(Problem::Other))?;
        let depth = HeaderName::from_static("depth");
        let req = self
            .http
            .request(method, &url)
            .header(depth, "1")
            .header(CONTENT_TYPE, "application/xml; charset=utf-8")
            .body(PROPFIND_BODY);
        let resp = self
            .apply_auth(req)?
            .send()
            .await
            .map_err(|e| map_reqwest_error(&e))?;
        check_status(resp.status())?;
        let bytes = read_bounded_body(resp, MAX_LISTING_BYTES).await?;
        let xml = String::from_utf8(bytes).map_err(|_| {
            AppError::with(
                Problem::Unreachable,
                "The WebDAV server returned an unreadable directory listing.",
            )
        })?;
        Ok(parse_propfind_xml(&xml, &req_path))
    }

    pub(super) async fn read_small(
        &self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, AppError> {
        let (url, _) = self.url_for(rel_path, false);
        let req = self.http.get(&url);
        let resp = self
            .apply_auth(req)?
            .send()
            .await
            .map_err(|e| map_reqwest_error(&e))?;
        check_status(resp.status())?;
        read_bounded_body(resp, max_bytes).await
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
        let end = offset
            .checked_add(len as u64 - 1)
            .ok_or_else(|| AppError::kind(Problem::InvalidInput))?;
        let rel = format!("packs/{pack_name}");
        let (url, _) = self.url_for(&rel, false);
        let range = format!("bytes={offset}-{end}");
        let req = self.http.get(&url).header(RANGE, range);
        let resp = self
            .apply_auth(req)?
            .send()
            .await
            .map_err(|e| map_reqwest_error(&e))?;
        let status = resp.status();
        match status {
            StatusCode::PARTIAL_CONTENT => {}
            StatusCode::OK if offset == 0 => {
                // Only accept 200 if the server's file is exactly the requested length.
                if let Some(cl) = resp.content_length()
                    && cl != len as u64
                {
                    return Err(AppError::with(
                        Problem::Unreachable,
                        "The WebDAV server does not support HTTP byte-range requests.",
                    ));
                }
            }
            _ => {
                check_status(status)?;
                return Err(AppError::with(
                    Problem::Unreachable,
                    "The WebDAV server returned an unexpected response for a byte-range read.",
                ));
            }
        }
        let body = read_bounded_body(resp, len).await?;
        if body.len() != len {
            return Err(AppError::kind(Problem::NotFound));
        }
        Ok(body)
    }
}

fn check_status(status: StatusCode) -> Result<(), AppError> {
    if status.is_success() || status == StatusCode::MULTI_STATUS {
        return Ok(());
    }
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            Err(AppError::kind(Problem::RemoteAuthFailed))
        }
        StatusCode::NOT_FOUND => Err(AppError::kind(Problem::NotFound)),
        s if s.is_redirection() => Err(AppError::with(
            Problem::Unreachable,
            "The server redirected the request; redirects are refused to protect credentials.",
        )),
        _ => Err(AppError::kind(Problem::Unreachable)),
    }
}

/// Pure-Rust WebDAV `PROPFIND` (Depth: 1) XML parser.
///
/// Tolerates arbitrary namespace prefixes (`d:`, `D:`, `DAV:`, `lp1:`, or none)
/// and skips the queried directory's own `<response>` entry.
pub(super) fn parse_propfind_xml(xml: &str, request_path: &str) -> Vec<RemoteEntry> {
    let req_norm = normalize_href_path(request_path);
    let mut entries = Vec::new();
    for block in extract_xml_blocks(xml, "response") {
        let Some(href_raw) = extract_xml_text(block, "href") else {
            continue;
        };
        let href_path = strip_href_origin(&href_raw);
        let is_trailing_dir = href_path.ends_with('/');
        let norm = normalize_href_path(href_path);
        if norm == req_norm {
            continue;
        }
        // Must be a direct child of `req_norm`, or if `req_norm` is empty, a top-level segment.
        let child_part = if req_norm.is_empty() {
            norm.as_str()
        } else if let Some(rest) = norm.strip_prefix(&req_norm) {
            match rest.strip_prefix('/') {
                Some(r) => r,
                None => continue,
            }
        } else {
            // Some WebDAV servers rewrite prefixes/mounts; fall back to last segment
            // if the decoded path has at least one segment.
            norm.rsplit('/').next().unwrap_or("")
        };
        if child_part.is_empty() || child_part.contains('/') {
            continue;
        }
        if matches!(child_part, "." | "..")
            || child_part.contains('\\')
            || child_part.contains('\0')
        {
            continue;
        }
        let is_dir = is_trailing_dir
            || extract_xml_blocks(block, "resourcetype")
                .into_iter()
                .any(|rt| xml_has_tag(rt, "collection"));
        let size = extract_xml_text(block, "getcontentlength")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        entries.push(RemoteEntry {
            name: child_part.to_owned(),
            size,
            is_dir,
        });
    }
    entries
}

fn strip_href_origin(href: &str) -> &str {
    let trimmed = href.trim();
    if let Some(idx) = trimmed.find("://") {
        let after = &trimmed[idx + 3..];
        match after.find('/') {
            Some(slash) => &after[slash..],
            None => "/",
        }
    } else {
        trimmed
    }
}

fn normalize_href_path(raw: &str) -> String {
    let without_query = raw.split(['?', '#']).next().unwrap_or(raw);
    let decoded = percent_decode(without_query);
    decoded
        .split('/')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}
