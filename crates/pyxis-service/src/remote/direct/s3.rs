//! Direct S3-compatible remote vault client with pure-Rust AWS SigV4 signing.
//!
//! Enforces strict HTTPS (refusing `http://` with `Problem::TlsError`), disables
//! HTTP redirects (`Policy::none()`), supports both path-style and
//! virtual-hosted-style endpoints, paginates `ListObjectsV2` (4 MiB/page, max
//! 100 pages), and fetches pack ranges with `GET` + `Range: bytes=start-end`.

use super::DirectProfile;
use super::util::{
    MAX_ENTRIES, MAX_LISTING_BYTES, ParsedEndpoint, RemoteEntry, build_http_client,
    extract_xml_blocks, extract_xml_text, hex_encode, is_single_name, listing_too_long,
    map_reqwest_error, normalize_rel_segments, percent_encode_aws, read_bounded_body,
    utc_amz_timestamps, validate_https_endpoint,
};
use crate::errors::AppError;
use crate::guard;
use hmac::{Hmac, Mac};
use pyxis_core::problem::Problem;
use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, HeaderName, HeaderValue, RANGE};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub(super) const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const MAX_LIST_PAGES: usize = 100;
const DEFAULT_REGION: &str = "us-east-1";

pub(super) struct S3Client {
    http: reqwest::Client,
    endpoint: ParsedEndpoint,
    bucket: String,
    region: String,
    path_style: bool,
    /// Normalized key prefix with no leading/trailing slash (empty if bucket root).
    prefix: String,
    access_key_id: String,
    secret_access_key: Mutex<Option<Zeroizing<String>>>,
}

/// Validates an S3 bucket name so it cannot smuggle URL authority, query,
/// fragment, or path characters into virtual-hosted (`https://{bucket}.{host}`)
/// or path-style requests.
pub(super) fn validate_s3_bucket(raw: Option<&str>) -> Result<String, AppError> {
    let bucket = raw
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .ok_or_else(|| AppError::with(Problem::InvalidInput, "Enter an S3 bucket name."))?;
    let valid_chars = bucket
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    let bad_edges = bucket.starts_with(['.', '-'])
        || bucket.ends_with(['.', '-'])
        || bucket.contains("..")
        || bucket.contains(".-")
        || bucket.contains("-.");
    if bucket.len() > 63 || !valid_chars || bad_edges {
        return Err(AppError::with(
            Problem::InvalidInput,
            "Invalid S3 bucket name.",
        ));
    }
    Ok(bucket.to_owned())
}

/// Validates an S3 region name before placing it into the SigV4 credential scope.
pub(super) fn validate_s3_region(raw: Option<&str>) -> Result<String, AppError> {
    let Some(region) = raw.map(str::trim).filter(|r| !r.is_empty()) else {
        return Ok(DEFAULT_REGION.to_owned());
    };
    let valid_chars = region
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if region.len() > 64 || !valid_chars || region.starts_with('-') || region.ends_with('-') {
        return Err(AppError::with(
            Problem::InvalidInput,
            "Invalid S3 region name.",
        ));
    }
    Ok(region.to_owned())
}

impl S3Client {
    pub(super) fn new(
        profile: &DirectProfile,
        secret: Zeroizing<String>,
    ) -> Result<Self, AppError> {
        let endpoint = validate_https_endpoint(&profile.host, profile.port)?;
        let bucket = validate_s3_bucket(profile.bucket.as_deref())?;
        let region = validate_s3_region(profile.region.as_deref())?;
        let prefix = normalize_rel_segments(&profile.remote_path)?;
        let http = build_http_client()?;
        Ok(Self {
            http,
            endpoint,
            bucket,
            region,
            path_style: profile.path_style,
            prefix,
            access_key_id: profile.username.clone(),
            secret_access_key: Mutex::new(Some(secret)),
        })
    }

    pub(super) fn close(&self) {
        let _ = guard(&self.secret_access_key).take();
    }

    fn key_for(&self, rel_path: &str) -> String {
        match (self.prefix.is_empty(), rel_path.is_empty()) {
            (true, true) => String::new(),
            (true, false) => rel_path.to_owned(),
            (false, true) => self.prefix.clone(),
            (false, false) => format!("{}/{}", self.prefix, rel_path),
        }
    }

    /// Returns `(full_url, canonical_uri, host_header)` for an S3 object key or bucket root.
    fn target_for(&self, key: &str) -> (String, String, String) {
        let mut parts = Vec::new();
        if !self.endpoint.base_path.is_empty() {
            for seg in self.endpoint.base_path.split('/').filter(|s| !s.is_empty()) {
                parts.push(percent_encode_aws(seg, true));
            }
        }
        let bucket_host = if self.path_style {
            parts.push(percent_encode_aws(&self.bucket, true));
            None
        } else {
            Some(self.bucket.as_str())
        };
        if !key.is_empty() {
            for seg in key.split('/').filter(|s| !s.is_empty()) {
                parts.push(percent_encode_aws(seg, true));
            }
        }
        let canonical_uri = if parts.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", parts.join("/"))
        };
        let host_header = self.endpoint.host_header(bucket_host);
        let url = format!("{}{}", self.endpoint.origin(bucket_host), canonical_uri);
        (url, canonical_uri, host_header)
    }

    async fn signed_get(
        &self,
        key: &str,
        query: &[(&str, &str)],
        range: Option<&str>,
    ) -> Result<reqwest::Response, AppError> {
        let secret = guard(&self.secret_access_key)
            .clone()
            .ok_or_else(|| AppError::kind(Problem::Unreachable))?;
        let (mut url, canonical_uri, host_header) = self.target_for(key);
        let canonical_query = build_canonical_query(query);
        if !canonical_query.is_empty() {
            url.push('?');
            url.push_str(&canonical_query);
        }

        let unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let (amz_date, date_stamp) = utc_amz_timestamps(unix_secs);

        let mut extra_headers: Vec<(&str, &str)> = Vec::new();
        if let Some(r) = range {
            extra_headers.push(("range", r));
        }

        let auth = sigv4_sign_request(
            "GET",
            &canonical_uri,
            &canonical_query,
            &host_header,
            &amz_date,
            &date_stamp,
            &self.region,
            "s3",
            &self.access_key_id,
            secret.as_str(),
            EMPTY_PAYLOAD_SHA256,
            &extra_headers,
        );

        let x_amz_date = HeaderName::from_static("x-amz-date");
        let x_amz_sha = HeaderName::from_static("x-amz-content-sha256");
        let mut req = self
            .http
            .get(&url)
            .header(x_amz_date, &amz_date)
            .header(x_amz_sha, EMPTY_PAYLOAD_SHA256)
            .header(
                AUTHORIZATION,
                HeaderValue::from_str(auth.as_str()).map_err(|_| {
                    AppError::with(Problem::InvalidInput, "Invalid S3 credential characters.")
                })?,
            );
        if let Some(r) = range {
            req = req.header(RANGE, r);
        }
        req.send().await.map_err(|e| map_reqwest_error(&e))
    }

    pub(super) async fn list_dir(
        &self,
        subdir: Option<&str>,
    ) -> Result<Vec<RemoteEntry>, AppError> {
        let base_key = match subdir {
            Some(sub) => self.key_for(sub),
            None => self.key_for(""),
        };
        let list_prefix = if base_key.is_empty() {
            String::new()
        } else {
            format!("{base_key}/")
        };

        let mut all_entries = Vec::new();
        let mut continuation: Option<String> = None;

        for _ in 0..MAX_LIST_PAGES {
            let mut query: Vec<(&str, &str)> = vec![("delimiter", "/"), ("list-type", "2")];
            if !list_prefix.is_empty() {
                query.push(("prefix", &list_prefix));
            }
            if let Some(ref token) = continuation {
                query.push(("continuation-token", token.as_str()));
            }
            let resp = self.signed_get("", &query, None).await?;
            check_s3_status(resp.status())?;
            let body = read_bounded_body(resp, MAX_LISTING_BYTES).await?;
            let xml = String::from_utf8(body).map_err(|_| {
                AppError::with(
                    Problem::Unreachable,
                    "The S3 server returned an unreadable object listing.",
                )
            })?;
            let page = parse_list_objects_v2_xml(&xml, &list_prefix);
            all_entries.extend(page.entries);
            if all_entries.len() > MAX_ENTRIES {
                return Err(listing_too_long());
            }
            if page.is_truncated
                && let Some(next) = page.next_continuation_token
                && !next.is_empty()
            {
                continuation = Some(next);
                continue;
            }
            return Ok(all_entries);
        }

        Err(listing_too_long())
    }

    pub(super) async fn read_small(
        &self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, AppError> {
        let key = self.key_for(rel_path);
        let resp = self.signed_get(&key, &[], None).await?;
        check_s3_status(resp.status())?;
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
        let key = self.key_for(&format!("packs/{pack_name}"));
        let range = format!("bytes={offset}-{end}");
        let resp = self.signed_get(&key, &[], Some(&range)).await?;
        let status = resp.status();
        match status {
            StatusCode::PARTIAL_CONTENT => {}
            StatusCode::OK if offset == 0 => {
                if let Some(cl) = resp.content_length()
                    && cl != len as u64
                {
                    return Err(AppError::with(
                        Problem::Unreachable,
                        "The S3 server did not honor the byte-range request.",
                    ));
                }
            }
            _ => {
                check_s3_status(status)?;
                return Err(AppError::with(
                    Problem::Unreachable,
                    "The S3 server returned an unexpected status for a range read.",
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

fn check_s3_status(status: StatusCode) -> Result<(), AppError> {
    if status.is_success() {
        return Ok(());
    }
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            Err(AppError::kind(Problem::RemoteAuthFailed))
        }
        StatusCode::NOT_FOUND => Err(AppError::kind(Problem::NotFound)),
        s if s.is_redirection() => Err(AppError::with(
            Problem::Unreachable,
            "The S3 endpoint redirected the request; check the region or endpoint URL.",
        )),
        _ => Err(AppError::kind(Problem::Unreachable)),
    }
}

/// Builds the AWS SigV4 canonical query string (sorted by encoded name, then value).
pub(super) fn build_canonical_query(params: &[(&str, &str)]) -> String {
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (percent_encode_aws(k, true), percent_encode_aws(v, true)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Pure-Rust AWS Signature Version 4 (`AWS4-HMAC-SHA256`) `Authorization` header signer.
#[allow(clippy::too_many_arguments)]
pub(super) fn sigv4_sign_request(
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    host: &str,
    amz_date: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
    access_key_id: &str,
    secret_access_key: &str,
    payload_sha256: &str,
    extra_headers: &[(&str, &str)],
) -> Zeroizing<String> {
    let mut headers: Vec<(String, String)> = vec![
        ("host".to_owned(), host.trim().to_owned()),
        (
            "x-amz-content-sha256".to_owned(),
            payload_sha256.trim().to_owned(),
        ),
        ("x-amz-date".to_owned(), amz_date.trim().to_owned()),
    ];
    for (k, v) in extra_headers {
        headers.push((k.to_ascii_lowercase(), v.trim().to_owned()));
    }
    headers.sort_by(|a, b| a.0.cmp(&b.0));

    let mut canonical_headers = String::new();
    let mut signed_headers = String::new();
    for (i, (k, v)) in headers.iter().enumerate() {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        if i > 0 {
            signed_headers.push(';');
        }
        signed_headers.push_str(k);
    }

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
    );
    let canonical_hash = hex_encode(&Sha256::digest(canonical_request.as_bytes()));
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_hash}");

    let k_secret = Zeroizing::new(format!("AWS4{secret_access_key}"));
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(k_date.as_slice(), region.as_bytes());
    let k_service = hmac_sha256(k_region.as_slice(), service.as_bytes());
    let k_signing = hmac_sha256(k_service.as_slice(), b"aws4_request");
    let sig = hmac_sha256(k_signing.as_slice(), string_to_sign.as_bytes());
    let sig_hex = hex_encode(sig.as_slice());

    Zeroizing::new(format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={sig_hex}"
    ))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let bytes: [u8; 32] = mac.finalize().into_bytes().into();
    Zeroizing::new(bytes)
}

pub(super) struct ListObjectsPage {
    pub(super) entries: Vec<RemoteEntry>,
    pub(super) is_truncated: bool,
    pub(super) next_continuation_token: Option<String>,
}

/// Pure-Rust S3 `ListObjectsV2` XML response parser.
pub(super) fn parse_list_objects_v2_xml(xml: &str, list_prefix: &str) -> ListObjectsPage {
    let mut entries = Vec::new();
    let mut folders = HashSet::new();

    for block in extract_xml_blocks(xml, "CommonPrefixes") {
        let Some(pref) = extract_xml_text(block, "Prefix") else {
            continue;
        };
        let stripped = pref.strip_prefix(list_prefix).unwrap_or(&pref);
        folders.insert(stripped.trim_end_matches('/').to_owned());
    }

    for block in extract_xml_blocks(xml, "Contents") {
        let Some(key) = extract_xml_text(block, "Key") else {
            continue;
        };
        let stripped = key.strip_prefix(list_prefix).unwrap_or(&key);
        // Some tools store a folder as an empty object with a `/` at the end.
        if stripped.ends_with('/') {
            folders.insert(stripped.trim_end_matches('/').to_owned());
            continue;
        }
        if !is_single_name(stripped) {
            continue;
        }
        let size = extract_xml_text(block, "Size")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        entries.push(RemoteEntry {
            name: stripped.to_owned(),
            size,
            is_dir: false,
        });
    }

    entries.extend(
        folders
            .into_iter()
            .filter(|name| is_single_name(name))
            .map(|name| RemoteEntry {
                name,
                size: 0,
                is_dir: true,
            }),
    );

    let is_truncated =
        extract_xml_text(xml, "IsTruncated").is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let next_continuation_token = extract_xml_text(xml, "NextContinuationToken");

    ListObjectsPage {
        entries,
        is_truncated,
        next_continuation_token,
    }
}
