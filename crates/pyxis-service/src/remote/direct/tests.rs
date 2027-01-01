use super::s3::{EMPTY_PAYLOAD_SHA256, parse_list_objects_v2_xml, sigv4_sign_request};
use super::sftp::{HostKeyVerdict, as_private_key, evaluate_host_key, validate_sftp_path};
use super::util::validate_https_endpoint;
use super::webdav::parse_propfind_xml;
use super::*;
use crate::providers::{HostProviders, RemoteCredsProvider, SealedRemoteCred, StaticPathsProvider};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use pyxis_core::container::{Ahead, Container, PackPage, PackSource, SourceError};
use pyxis_core::vault::Algorithm;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

const VAULT_PASS: &str = "direct-remote-vault-pass";
const PAGE_SIZE: u32 = 4096;

/// In-memory fake Android Keystore (`RemoteCredsProvider`) using XChaCha20-Poly1305
/// so tests verify real AEAD sealing, AAD binding, deletion, and zero plaintext on disk.
#[derive(Default)]
struct FakeRemoteCreds {
    keys: Mutex<HashMap<String, [u8; 32]>>,
    deleted: Mutex<Vec<String>>,
}

impl FakeRemoteCreds {
    fn has_key(&self, alias: &str) -> bool {
        guard(&self.keys).contains_key(alias)
    }

    fn deleted_aliases(&self) -> Vec<String> {
        guard(&self.deleted).clone()
    }
}

impl RemoteCredsProvider for FakeRemoteCreds {
    fn seal(&self, alias: &str, secret: &[u8], aad: &[u8]) -> Result<SealedRemoteCred, AppError> {
        let mut keys = guard(&self.keys);
        let key = *keys.entry(alias.to_owned()).or_insert_with(|| {
            let mut k = [0u8; 32];
            getrandom::fill(&mut k).unwrap();
            k
        });
        let mut iv = [0u8; 24];
        getrandom::fill(&mut iv).unwrap();
        let cipher = XChaCha20Poly1305::new((&key).into());
        let sealed = cipher
            .encrypt(XNonce::from_slice(&iv), Payload { msg: secret, aad })
            .map_err(|_| AppError::from("fake seal failed"))?;
        Ok(SealedRemoteCred {
            iv: iv.to_vec(),
            sealed,
            level: "tee".to_owned(),
        })
    }

    fn open(
        &self,
        alias: &str,
        iv: &[u8],
        sealed: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, AppError> {
        let keys = guard(&self.keys);
        let key = keys
            .get(alias)
            .ok_or_else(|| AppError::kind(Problem::RemoteAuthFailed))?;
        let cipher = XChaCha20Poly1305::new(key.into());
        let plain = cipher
            .decrypt(XNonce::from_slice(iv), Payload { msg: sealed, aad })
            .map_err(|_| AppError::kind(Problem::Damaged))?;
        Ok(Zeroizing::new(plain))
    }

    fn delete(&self, alias: &str) -> Result<(), AppError> {
        guard(&self.keys).remove(alias);
        guard(&self.deleted).push(alias.to_owned());
        Ok(())
    }

    fn purge(&self, keep_aliases: &[String]) -> Result<(), AppError> {
        let keep: HashSet<&str> = keep_aliases.iter().map(String::as_str).collect();
        guard(&self.keys).retain(|k, _| keep.contains(k.as_str()));
        Ok(())
    }
}

fn make_service(data_dir: &Path, creds: Option<Arc<dyn RemoteCredsProvider>>) -> Arc<AppService> {
    let providers = HostProviders {
        paths: Arc::new(StaticPathsProvider {
            config_dir: Some(data_dir.to_path_buf()),
            data_dir: Some(data_dir.to_path_buf()),
        }),
        remote_creds: creds,
        ..HostProviders::default()
    };
    AppService::new_with_pyxis_os(providers, false, None)
}

fn create_test_pack_vault(dir: &Path, files: &[(&str, &[u8])]) {
    let (_hdr, _key, lock, mut container) = Container::create_packs_for_tests(
        dir,
        VAULT_PASS.as_bytes(),
        Algorithm::XChaCha20Poly1305,
        PAGE_SIZE,
        false,
    )
    .unwrap();
    for (name, data) in files {
        let mut reader = std::io::Cursor::new(*data);
        container
            .add_from_reader(&lock, name, data.len() as u64, &mut reader)
            .unwrap();
    }
    drop(container);
    drop(lock);
}

fn add_file_to_pack_vault(dir: &Path, name: &str, data: &[u8]) {
    let (lock, header) = store::open_exclusive(dir).unwrap();
    let key = vault::unlock(&header, VAULT_PASS.as_bytes()).unwrap();
    let mut container = Container::open(dir, key, &lock).unwrap();
    let mut reader = std::io::Cursor::new(data);
    container
        .add_from_reader(&lock, name, data.len() as u64, &mut reader)
        .unwrap();
}

// ---- Minimal loopback WebDAV + S3 HTTP server for integration tests --------

#[derive(Clone, Copy)]
enum ServerMode {
    WebDav,
    S3PathStyle,
}

struct LoopbackServer {
    port: u16,
    stop: Arc<AtomicBool>,
    range_requests: Arc<AtomicUsize>,
    saw_sigv4: Arc<AtomicBool>,
    delay_range: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl LoopbackServer {
    fn start(
        root: PathBuf,
        mode: ServerMode,
        expected_auth: Option<String>,
        bucket_prefix: String,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let range_requests = Arc::new(AtomicUsize::new(0));
        let saw_sigv4 = Arc::new(AtomicBool::new(false));
        let delay_range = Arc::new(AtomicBool::new(false));

        let stop_bg = stop.clone();
        let range_bg = range_requests.clone();
        let sig_bg = saw_sigv4.clone();
        let delay_bg = delay_range.clone();

        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let root = root.clone();
                        let auth = expected_auth.clone();
                        let bp = bucket_prefix.clone();
                        let range_c = range_bg.clone();
                        let sig_c = sig_bg.clone();
                        let delay_c = delay_bg.clone();
                        std::thread::spawn(move || {
                            handle_http_conn(
                                stream,
                                &root,
                                mode,
                                auth.as_deref(),
                                &bp,
                                &range_c,
                                &sig_c,
                                &delay_c,
                            );
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            port,
            stop,
            range_requests,
            saw_sigv4,
            delay_range,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_http_conn(
    mut stream: TcpStream,
    root: &Path,
    mode: ServerMode,
    expected_auth: Option<&str>,
    bucket_prefix: &str,
    range_requests: &AtomicUsize,
    saw_sigv4: &AtomicBool,
    delay_range: &AtomicBool,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut buf = vec![0u8; 64 * 1024];
    let mut filled = 0usize;
    let header_end = loop {
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return,
            Ok(n) => {
                filled += n;
                if let Some(pos) = buf[..filled].windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if filled == buf.len() {
                    return;
                }
            }
            Err(_) => return,
        }
    };

    let Ok(head) = std::str::from_utf8(&buf[..header_end]) else {
        return;
    };
    let mut lines = head.split("\r\n");
    let mut request = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(raw_target)) = (request.next(), request.next()) else {
        return;
    };

    let mut auth_val: Option<String> = None;
    let mut range_val: Option<String> = None;
    let mut content_len: usize = 0;
    for (name, val) in lines.filter_map(|line| line.split_once(':')) {
        let name = name.to_ascii_lowercase();
        let val = val.trim().to_owned();
        if name == "authorization" {
            auth_val = Some(val);
        } else if name == "range" {
            range_val = Some(val);
        } else if name == "content-length" {
            content_len = val.trim().parse().unwrap_or(0);
        }
    }

    // Drain any small request body (e.g. PROPFIND XML).
    let already = filled - header_end;
    if content_len > already {
        let mut rem = content_len - already;
        let mut sink = [0u8; 1024];
        while rem > 0 {
            let want = rem.min(sink.len());
            match stream.read(&mut sink[..want]) {
                Ok(0) | Err(_) => break,
                Ok(n) => rem -= n,
            }
        }
    }

    if let Some(exp) = expected_auth
        && auth_val.as_deref() != Some(exp)
    {
        write_http(
            &mut stream,
            "401 Unauthorized",
            "text/plain",
            b"unauthorized",
            None,
        );
        return;
    }
    if let Some(ref a) = auth_val
        && a.starts_with("AWS4-HMAC-SHA256 ")
    {
        saw_sigv4.store(true, Ordering::SeqCst);
    }

    let (path_part, query_part) = match raw_target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_target, ""),
    };

    match mode {
        ServerMode::WebDav => {
            let rel = path_part
                .strip_prefix(bucket_prefix)
                .unwrap_or(path_part)
                .trim_matches('/');
            let fs_path = if rel.is_empty() {
                root.to_path_buf()
            } else {
                root.join(rel)
            };
            if method == "PROPFIND" {
                if !fs_path.is_dir() {
                    write_http(
                        &mut stream,
                        "404 Not Found",
                        "text/plain",
                        b"not found",
                        None,
                    );
                    return;
                }
                let base_href = if path_part.ends_with('/') {
                    path_part.to_owned()
                } else {
                    format!("{path_part}/")
                };
                let mut xml = String::from(
                    "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">",
                );
                xml.push_str(&format!(
                    "<D:response><D:href>{base_href}</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
                ));
                for entry in fs::read_dir(&fs_path).unwrap().flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let meta = entry.metadata().unwrap();
                    if meta.is_dir() {
                        xml.push_str(&format!(
                            "<D:response><D:href>{base_href}{name}/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
                        ));
                    } else {
                        xml.push_str(&format!(
                            "<D:response><D:href>{base_href}{name}</D:href><D:propstat><D:prop><D:resourcetype/><D:getcontentlength>{}</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
                            meta.len()
                        ));
                    }
                }
                xml.push_str("</D:multistatus>");
                write_http(
                    &mut stream,
                    "207 Multi-Status",
                    "application/xml",
                    xml.as_bytes(),
                    None,
                );
            } else if method == "GET" {
                serve_file_get(
                    &mut stream,
                    &fs_path,
                    range_val.as_deref(),
                    range_requests,
                    delay_range,
                );
            } else {
                write_http(
                    &mut stream,
                    "405 Method Not Allowed",
                    "text/plain",
                    b"",
                    None,
                );
            }
        }
        ServerMode::S3PathStyle => {
            let trimmed = path_part.trim_start_matches('/');
            let after_bucket = trimmed
                .strip_prefix(bucket_prefix.trim_matches('/'))
                .unwrap_or(trimmed)
                .trim_start_matches('/');
            if after_bucket.is_empty() && query_part.contains("list-type=2") {
                let mut prefix = String::new();
                for pair in query_part.split('&') {
                    if let Some((k, v)) = pair.split_once('=')
                        && k == "prefix"
                    {
                        prefix = util::percent_decode(v);
                    }
                }
                let subdir = prefix.trim_matches('/');
                let fs_dir = if subdir.is_empty() {
                    root.to_path_buf()
                } else {
                    root.join(subdir)
                };
                if !fs_dir.is_dir() {
                    write_http(&mut stream, "404 Not Found", "application/xml", b"", None);
                    return;
                }
                let mut xml = String::from(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>",
                );
                for entry in fs::read_dir(&fs_dir).unwrap().flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let meta = entry.metadata().unwrap();
                    if meta.is_dir() {
                        xml.push_str(&format!(
                            "<CommonPrefixes><Prefix>{prefix}{name}/</Prefix></CommonPrefixes>"
                        ));
                    } else {
                        xml.push_str(&format!(
                            "<Contents><Key>{prefix}{name}</Key><Size>{}</Size></Contents>",
                            meta.len()
                        ));
                    }
                }
                xml.push_str("</ListBucketResult>");
                write_http(
                    &mut stream,
                    "200 OK",
                    "application/xml",
                    xml.as_bytes(),
                    None,
                );
            } else {
                let fs_path = root.join(after_bucket);
                serve_file_get(
                    &mut stream,
                    &fs_path,
                    range_val.as_deref(),
                    range_requests,
                    delay_range,
                );
            }
        }
    }
}

fn serve_file_get(
    stream: &mut TcpStream,
    fs_path: &Path,
    range: Option<&str>,
    range_requests: &AtomicUsize,
    delay_range: &AtomicBool,
) {
    let Ok(bytes) = fs::read(fs_path) else {
        write_http(stream, "404 Not Found", "text/plain", b"not found", None);
        return;
    };
    if let Some(r) = range {
        range_requests.fetch_add(1, Ordering::SeqCst);
        if delay_range.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_secs(3));
        }
        if let Some(spec) = r.strip_prefix("bytes=")
            && let Some((s, e)) = spec.split_once('-')
            && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
            && start <= end
            && end < bytes.len()
        {
            let slice = &bytes[start..=end];
            let cr = format!("bytes {start}-{end}/{}", bytes.len());
            write_http(
                stream,
                "206 Partial Content",
                "application/octet-stream",
                slice,
                Some(&cr),
            );
            return;
        }
        write_http(stream, "416 Range Not Satisfiable", "text/plain", b"", None);
        return;
    }
    write_http(stream, "200 OK", "application/octet-stream", &bytes, None);
}

fn write_http(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    content_range: Option<&str>,
) {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(cr) = content_range {
        head.push_str(&format!("Content-Range: {cr}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

// ---- Unit tests ------------------------------------------------------------

#[test]
fn direct_profile_debug_redacts_host_username_and_path() {
    let profile = DirectProfile {
        id: "0123456789abcdef0123456789abcdef".into(),
        label: "Living Room NAS".into(),
        protocol: DirectProtocol::Sftp,
        host: "secret-nas.internal.example".into(),
        port: Some(2222),
        username: "secret-user".into(),
        remote_path: "/mnt/private/vault".into(),
        bucket: Some("secret-bucket".into()),
        region: Some("eu-central-1".into()),
        path_style: true,
        pinned_host_key_sha256: Some("SHA256:abcdef".into()),
        credential_mode: DirectCredentialMode::SavedKeystore,
        pinned: false,
    };
    let dbg = format!("{profile:?}");
    assert!(!dbg.contains("secret-nas.internal.example"));
    assert!(!dbg.contains("secret-user"));
    assert!(!dbg.contains("/mnt/private/vault"));
    assert!(!dbg.contains("secret-bucket"));
    assert!(!dbg.contains("SHA256:abcdef"));
    assert!(dbg.contains("has_pinned_host_key: true"));
}

#[test]
fn profile_save_list_switch_credential_mode_and_delete() {
    let app_dir = TempDir::new().unwrap();
    let creds = Arc::new(FakeRemoteCreds::default());
    let svc = make_service(app_dir.path(), Some(creds.clone()));

    let draft = DirectProfile {
        id: String::new(),
        label: "My WebDAV".into(),
        protocol: DirectProtocol::WebDav,
        host: "https://dav.example.com".into(),
        port: None,
        username: "alice".into(),
        remote_path: "/vaults/home".into(),
        bucket: None,
        region: None,
        path_style: false,
        pinned_host_key_sha256: None,
        credential_mode: DirectCredentialMode::SavedKeystore,
        pinned: false,
    };

    let secret = Zeroizing::new("super-secret-dav-password".to_owned());
    let saved = svc.direct_remote_save(draft, Some(secret.clone())).unwrap();
    assert_eq!(saved.id.len(), 32);
    assert_eq!(svc.direct_remote_list().unwrap(), vec![saved.clone()]);

    // cred.pxrc exists and contains ONLY ciphertext, NEVER the plaintext secret.
    let profile_dir = app_dir.path().join("remote").join(&saved.id);
    let cred_bytes = fs::read(profile_dir.join("cred.pxrc")).unwrap();
    let cred_text = String::from_utf8_lossy(&cred_bytes);
    assert!(!cred_text.contains("super-secret-dav-password"));
    let alias = format!("pyxis-remote-cred-{}", saved.id);
    assert!(creds.has_key(&alias));

    // direct.json also never contains the secret.
    let direct_text = fs::read_to_string(profile_dir.join("direct.json")).unwrap();
    assert!(!direct_text.contains("super-secret-dav-password"));

    // Switching to AskEveryTime removes cred.pxrc AND deletes the Keystore alias.
    let switched = svc
        .direct_remote_set_credential_mode(&saved.id, DirectCredentialMode::AskEveryTime, None)
        .unwrap();
    assert_eq!(switched.credential_mode, DirectCredentialMode::AskEveryTime);
    assert!(!profile_dir.join("cred.pxrc").exists());
    assert!(!creds.has_key(&alias));
    assert!(creds.deleted_aliases().contains(&alias));

    // Switching back to SavedKeystore requires a secret and re-seals it.
    let err = svc
        .direct_remote_set_credential_mode(&saved.id, DirectCredentialMode::SavedKeystore, None)
        .unwrap_err();
    assert_eq!(err.code, "invalid-input");
    let resaved = svc
        .direct_remote_set_credential_mode(
            &saved.id,
            DirectCredentialMode::SavedKeystore,
            Some(secret),
        )
        .unwrap();
    assert_eq!(resaved.credential_mode, DirectCredentialMode::SavedKeystore);
    assert!(profile_dir.join("cred.pxrc").exists());
    assert!(creds.has_key(&alias));

    // Deleting the profile deletes direct.json, cred.pxrc, dir, and Keystore key.
    svc.direct_remote_delete(&saved.id).unwrap();
    assert!(!profile_dir.exists());
    assert!(!creds.has_key(&alias));
    assert!(svc.direct_remote_list().unwrap().is_empty());
}

#[test]
fn saved_keystore_fails_closed_without_provider() {
    let app_dir = TempDir::new().unwrap();
    let svc = make_service(app_dir.path(), None);

    let draft = DirectProfile {
        id: String::new(),
        label: "No Keystore".into(),
        protocol: DirectProtocol::WebDav,
        host: "https://dav.example.com".into(),
        port: None,
        username: "alice".into(),
        remote_path: "/vault".into(),
        bucket: None,
        region: None,
        path_style: false,
        pinned_host_key_sha256: None,
        credential_mode: DirectCredentialMode::SavedKeystore,
        pinned: false,
    };

    let err = svc
        .direct_remote_save(draft, Some(Zeroizing::new("secret".into())))
        .unwrap_err();
    assert_eq!(err.code, "not-on-this-device");
    // Must not leave a profile or plaintext secret on disk.
    assert!(svc.direct_remote_list().unwrap().is_empty());
}

#[test]
fn webdav_propfind_xml_parser_handles_namespaces_and_filtering() {
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:" xmlns:lp1="DAV:">
  <d:response>
    <d:href>/dav/my%20vault/</d:href>
    <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat>
  </d:response>
  <d:response>
    <D:href>/dav/my%20vault/vault.pxh</D:href>
    <D:propstat><D:prop><lp1:getcontentlength>1024</lp1:getcontentlength><D:resourcetype/></D:prop></D:propstat>
  </d:response>
  <d:response>
    <d:href>/dav/my%20vault/roots/</d:href>
    <d:propstat><d:prop><d:resourcetype><d:collection /></d:resourcetype></d:prop></d:propstat>
  </d:response>
  <d:response>
    <d:href>/dav/my%20vault/packs</d:href>
    <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat>
  </d:response>
  <d:response>
    <d:href>/dav/my%20vault/..</d:href>
    <d:propstat><d:prop><d:resourcetype/></d:prop></d:propstat>
  </d:response>
</d:multistatus>"#;

    let entries = parse_propfind_xml(xml, "/dav/my%20vault/");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].name, "vault.pxh");
    assert_eq!(entries[0].size, 1024);
    assert!(!entries[0].is_dir);
    assert_eq!(entries[1].name, "roots");
    assert!(entries[1].is_dir);
    assert_eq!(entries[2].name, "packs");
    assert!(entries[2].is_dir);
}

#[test]
fn s3_list_objects_v2_xml_parser_and_sigv4_test_vector() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>my-bucket</Name>
  <Prefix>archive/</Prefix>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>tok-2&amp;more</NextContinuationToken>
  <Contents>
    <Key>archive/vault.pxh</Key>
    <Size>512</Size>
  </Contents>
  <CommonPrefixes>
    <Prefix>archive/roots/</Prefix>
  </CommonPrefixes>
  <CommonPrefixes>
    <Prefix>archive/packs/</Prefix>
  </CommonPrefixes>
</ListBucketResult>"#;

    let page = parse_list_objects_v2_xml(xml, "archive/");
    assert!(page.is_truncated);
    assert_eq!(page.next_continuation_token.as_deref(), Some("tok-2&more"));
    assert_eq!(page.entries.len(), 3);
    assert!(page.entries.iter().any(|e| e.name == "roots" && e.is_dir));
    assert!(page.entries.iter().any(|e| e.name == "packs" && e.is_dir));
    assert!(
        page.entries
            .iter()
            .any(|e| e.name == "vault.pxh" && !e.is_dir && e.size == 512)
    );

    // Official AWS S3 SigV4 GET Object test vector:
    // https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
    let auth = sigv4_sign_request(
        "GET",
        "/test.txt",
        "",
        "examplebucket.s3.amazonaws.com",
        "20130524T000000Z",
        "20130524",
        "us-east-1",
        "s3",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        EMPTY_PAYLOAD_SHA256,
        &[("range", "bytes=0-9")],
    );
    assert_eq!(
        auth.as_str(),
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    );
}

#[test]
fn strict_https_sftp_path_traversal_and_host_key_policy() {
    // Plain HTTP on non-loopback is strictly refused with Problem::TlsError.
    let err = validate_https_endpoint("http://example.com/dav", None)
        .err()
        .unwrap();
    assert_eq!(err.code, "tls-error");
    let err = validate_https_endpoint("ftp://example.com/dav", None)
        .err()
        .unwrap();
    assert_eq!(err.code, "tls-error");
    assert!(validate_https_endpoint("https://example.com:8443/dav", None).is_ok());

    // SFTP path traversal and control characters refused.
    for bad in [
        "/vault/../etc/passwd",
        "../secret",
        "vault\0name",
        "vault\nline",
        "vault\\win",
    ] {
        let err = validate_sftp_path(bad).unwrap_err();
        assert_eq!(err.code, "invalid-input", "should reject {bad:?}");
    }
    assert_eq!(validate_sftp_path("/srv/vault/").unwrap(), "/srv/vault");

    // SFTP host-key evaluation: unknown -> is_mismatch=false; wrong -> is_mismatch=true; match -> Trusted.
    match evaluate_host_key("nas.local", 22, None, "ssh-ed25519", "SHA256:AAAA") {
        HostKeyVerdict::Challenge(ch) => {
            assert!(!ch.is_mismatch);
            assert_eq!(ch.fingerprint_sha256, "SHA256:AAAA");
        }
        HostKeyVerdict::Trusted => panic!("unknown key must never be silently trusted"),
    }
    match evaluate_host_key(
        "nas.local",
        22,
        Some("SHA256:BBBB"),
        "ssh-ed25519",
        "SHA256:AAAA",
    ) {
        HostKeyVerdict::Challenge(ch) => {
            assert!(ch.is_mismatch);
            assert_eq!(ch.fingerprint_sha256, "SHA256:AAAA");
        }
        HostKeyVerdict::Trusted => panic!("mismatched key must be refused"),
    }
    assert!(matches!(
        evaluate_host_key(
            "nas.local",
            22,
            Some("SHA256:AAAA"),
            "ssh-ed25519",
            "SHA256:AAAA"
        ),
        HostKeyVerdict::Trusted
    ));
}

// ---- Loopback integration tests: WebDAV, S3, coalescing, cache, cancel -----

#[test]
fn loopback_webdav_end_to_end_and_ask_every_time_wipe() {
    let vault_dir = TempDir::new().unwrap();
    let app_dir = TempDir::new().unwrap();
    let payload: Vec<u8> = (0..(PAGE_SIZE as usize * 10))
        .map(|i| (i % 251) as u8)
        .collect();
    create_test_pack_vault(vault_dir.path(), &[("movies/clip.bin", &payload)]);

    let expected_auth = format!("Basic {}", util::base64_encode(b"tvuser:tv-dav-secret"));
    let server = LoopbackServer::start(
        vault_dir.path().to_path_buf(),
        ServerMode::WebDav,
        Some(expected_auth),
        "/dav/vault".into(),
    );

    let svc = make_service(app_dir.path(), None);
    let draft = DirectProfile {
        id: String::new(),
        label: "NAS WebDAV".into(),
        protocol: DirectProtocol::WebDav,
        host: server.base_url(),
        port: None,
        username: "tvuser".into(),
        remote_path: "/dav/vault".into(),
        bucket: None,
        region: None,
        path_style: false,
        pinned_host_key_sha256: None,
        credential_mode: DirectCredentialMode::AskEveryTime,
        pinned: false,
    };

    // Wrong password fails with RemoteAuthFailed.
    let err = svc
        .direct_remote_test(draft.clone(), Some(Zeroizing::new("wrong".into())))
        .unwrap_err();
    assert_eq!(err.code, "remote-auth-failed");

    // Right password succeeds.
    let res = svc
        .direct_remote_test(draft.clone(), Some(Zeroizing::new("tv-dav-secret".into())))
        .unwrap();
    assert!(res.ok);
    assert!(res.host_key_challenge.is_none());

    // Save profile in AskEveryTime mode -> zero cred.pxrc written.
    let saved = svc.direct_remote_save(draft, None).unwrap();
    assert!(
        !app_dir
            .path()
            .join("remote")
            .join(&saved.id)
            .join("cred.pxrc")
            .exists()
    );

    // Select without secret fails cleanly.
    let err = svc.direct_remote_select(&saved.id, None).unwrap_err();
    assert_eq!(err.code, "remote-auth-failed");

    // Select with secret syncs mirror & sets pending folder.
    let folder = svc
        .direct_remote_select(&saved.id, Some(Zeroizing::new("tv-dav-secret".into())))
        .unwrap();
    assert!(folder.remote);
    assert_eq!(folder.kind, "vault");

    // Unlock and read full file + byte range.
    svc.unlock(Zeroizing::new(VAULT_PASS.into())).unwrap();
    let vinfo = svc.vault_info().unwrap();
    assert!(vinfo.read_only);
    assert!(vinfo.remote);

    let list = svc.list_entries().unwrap();
    assert_eq!(list.entries.len(), 1);
    let id = crate::parse_id(&list.entries[0].id).unwrap();

    let session = svc.current_session().unwrap();
    let full = session.container_read(&id).unwrap();
    assert_eq!(full.as_slice(), payload.as_slice());

    let slice = session.container_read_range(&id, 5000, 1234).unwrap();
    assert_eq!(slice.as_slice(), &payload[5000..6234]);

    // Mutations must be refused with ViewOnly.
    let err = session.container_mkdir("nope").unwrap_err();
    assert_eq!(err.code, "view-only");

    // PageCache populated; clear_remote_cache empties it.
    let details = svc.remote_details().unwrap().unwrap();
    assert_eq!(details.name, "NAS WebDAV");
    assert!(details.cached_bytes > 0);
    svc.clear_remote_cache().unwrap();
    assert_eq!(svc.remote_details().unwrap().unwrap().cached_bytes, 0);

    // Add a second file on the server, then refresh_remote -> visible immediately!
    let extra = b"second file synced remotely";
    add_file_to_pack_vault(vault_dir.path(), "notes/readme.txt", extra);
    svc.refresh_remote().unwrap();
    let list2 = svc.list_entries().unwrap();
    assert_eq!(list2.entries.len(), 2);
    let extra_entry = list2
        .entries
        .iter()
        .find(|e| e.name == "notes/readme.txt")
        .unwrap();
    let extra_id = crate::parse_id(&extra_entry.id).unwrap();
    assert_eq!(
        svc.current_session()
            .unwrap()
            .container_read(&extra_id)
            .unwrap()
            .as_slice(),
        extra
    );

    // Lock wipes AskEveryTime RAM secret so re-selecting without secret fails!
    svc.lock();
    assert!(guard(&svc.remote.direct_session_secrets).is_empty());
    let err = svc.direct_remote_select(&saved.id, None).unwrap_err();
    assert_eq!(err.code, "remote-auth-failed");
}

#[test]
fn loopback_s3_end_to_end_and_ram_only_cache_limit() {
    let vault_dir = TempDir::new().unwrap();
    let app_dir = TempDir::new().unwrap();
    let payload: Vec<u8> = (0..(PAGE_SIZE as usize * 6))
        .map(|i| (i % 199) as u8)
        .collect();
    create_test_pack_vault(vault_dir.path(), &[("photos/img.bin", &payload)]);

    let server = LoopbackServer::start(
        vault_dir.path().to_path_buf(),
        ServerMode::S3PathStyle,
        None,
        "my-vault-bucket".into(),
    );

    let creds = Arc::new(FakeRemoteCreds::default());
    let svc = make_service(app_dir.path(), Some(creds));
    // Set cache limit to 0 -> strictly RAM-only (no disk PageCache writes).
    svc.set_remote_cache_limit(Some(0)).unwrap();

    let draft = DirectProfile {
        id: String::new(),
        label: "MinIO S3".into(),
        protocol: DirectProtocol::S3,
        host: server.base_url(),
        port: None,
        username: "AKIAEXAMPLE".into(),
        remote_path: String::new(),
        bucket: Some("my-vault-bucket".into()),
        region: Some("us-east-1".into()),
        path_style: true,
        pinned_host_key_sha256: None,
        credential_mode: DirectCredentialMode::SavedKeystore,
        pinned: false,
    };

    let saved = svc
        .direct_remote_save(draft, Some(Zeroizing::new("s3-secret-key".into())))
        .unwrap();

    // Select without passing secret -> unwraps from SavedKeystore!
    let folder = svc.direct_remote_select(&saved.id, None).unwrap();
    assert!(folder.remote);
    assert!(server.saw_sigv4.load(Ordering::SeqCst));

    svc.unlock(Zeroizing::new(VAULT_PASS.into())).unwrap();
    let list = svc.list_entries().unwrap();
    assert_eq!(list.entries.len(), 1);
    let id = crate::parse_id(&list.entries[0].id).unwrap();
    let read = svc.current_session().unwrap().container_read(&id).unwrap();
    assert_eq!(read.as_slice(), payload.as_slice());

    // RAM-only mode: zero disk cache bytes and no pages/ dir created.
    assert_eq!(svc.remote_details().unwrap().unwrap().cached_bytes, 0);
    assert!(
        !app_dir
            .path()
            .join("remote")
            .join(&saved.id)
            .join("pages")
            .exists()
    );

    // Refresh picks up new remote file.
    add_file_to_pack_vault(vault_dir.path(), "photos/two.bin", b"two");
    svc.refresh_remote().unwrap();
    assert_eq!(svc.list_entries().unwrap().entries.len(), 2);

    svc.lock();
}

#[test]
fn the_cache_limit_is_kept_and_holds_at_once() {
    let vault_dir = TempDir::new().unwrap();
    let app_dir = TempDir::new().unwrap();
    let payload: Vec<u8> = (0..(PAGE_SIZE as usize * 6))
        .map(|i| (i % 199) as u8)
        .collect();
    create_test_pack_vault(vault_dir.path(), &[("a.bin", &payload)]);
    let server = LoopbackServer::start(
        vault_dir.path().to_path_buf(),
        ServerMode::WebDav,
        None,
        "/vault".into(),
    );
    let creds = Arc::new(FakeRemoteCreds::default());
    let start = || {
        let svc = make_service(app_dir.path(), Some(creds.clone()));
        svc.load_settings();
        svc
    };
    let svc = start();
    assert_eq!(svc.get_settings().remote_cache_limit, None);
    assert_eq!(svc.remote_cached_bytes().unwrap(), 0);
    svc.clear_all_remote_caches().unwrap();

    let saved = svc
        .direct_remote_save(
            profile(DirectProtocol::WebDav, &server.base_url()),
            secret("p"),
        )
        .unwrap();
    let pages = app_dir
        .path()
        .join("remote")
        .join(&saved.id)
        .join(PAGES_DIR);
    let files = || fs::read_dir(&pages).map_or(0, Iterator::count);
    let read_it = |svc: &AppService| {
        let id = crate::parse_id(&svc.list_entries().unwrap().entries[0].id).unwrap();
        let session = svc.current_session().unwrap();
        assert_eq!(session.container_read(&id).unwrap().as_slice(), payload);
    };
    let open = |svc: &AppService| {
        svc.direct_remote_select(&saved.id, None).unwrap();
        svc.unlock(Zeroizing::new(VAULT_PASS.into())).unwrap();
        read_it(svc);
    };
    open(&svc);
    assert!(files() > 0 && svc.remote_cached_bytes().unwrap() > 0);

    // Off: what was kept is gone although the vault is open, and nothing new
    // is kept, but it can still be read.
    svc.set_remote_cache_limit(Some(0)).unwrap();
    assert!(!pages.exists());
    svc.refresh_remote().unwrap();
    read_it(&svc);
    assert!(!pages.exists());
    assert_eq!(svc.remote_details().unwrap().unwrap().cached_bytes, 0);

    // On again, with the vault still open.
    svc.set_remote_cache_limit(Some(1 << 28)).unwrap();
    svc.clear_remote_cache().unwrap();
    read_it(&svc);
    assert!(files() > 0);
    svc.lock();

    // It still holds the next time, and without an open vault.
    let svc = start();
    assert_eq!(svc.get_settings().remote_cache_limit, Some(1 << 28));
    assert!(svc.remote_cached_bytes().unwrap() > 0);
    svc.clear_all_remote_caches().unwrap();
    assert!(!pages.exists());
    assert_eq!(svc.remote_cached_bytes().unwrap(), 0);

    // A lower limit deletes what is over it.
    open(&svc);
    svc.lock();
    assert!(files() > 0);
    svc.set_remote_cache_limit(Some(1)).unwrap();
    assert_eq!(files(), 0);
}

#[test]
fn direct_fetcher_coalesces_range_reads_hits_page_cache_and_honors_cancel() {
    let vault_dir = TempDir::new().unwrap();
    let cache_dir = TempDir::new().unwrap();
    // Create a multi-page file (12 pages) inside one pack so reads coalesce!
    let payload: Vec<u8> = (0..(PAGE_SIZE as usize * 12))
        .map(|i| (i % 233) as u8)
        .collect();
    create_test_pack_vault(vault_dir.path(), &[("big.bin", &payload)]);

    let server = LoopbackServer::start(
        vault_dir.path().to_path_buf(),
        ServerMode::WebDav,
        None,
        "/".into(),
    );

    let profile = DirectProfile {
        id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        label: "Coalesce Test".into(),
        protocol: DirectProtocol::WebDav,
        host: server.base_url(),
        port: None,
        username: String::new(),
        remote_path: String::new(),
        bucket: None,
        region: None,
        path_style: false,
        pinned_host_key_sha256: None,
        credential_mode: DirectCredentialMode::AskEveryTime,
        pinned: false,
    };

    // Every pack that is there, as a listing would give them. A new vault has
    // more than one, and which one a directory lists first is up to the disk.
    let packs: HashMap<[u8; 16], u64> = fs::read_dir(vault_dir.path().join("packs"))
        .unwrap()
        .flatten()
        .map(|e| {
            let name = e.file_name().into_string().unwrap();
            (pack_id(&name).unwrap(), e.metadata().unwrap().len())
        })
        .collect();
    let any_pack = *packs.keys().next().unwrap();

    let pages_dir = cache_dir.path().join("pages");
    let client = Arc::new(DirectClient::build(&profile, Zeroizing::new(String::new())).unwrap());
    let cache = PageCache::open(pages_dir.clone(), PAGE_SIZE, 16 * 1024 * 1024).unwrap();
    let fetcher = DirectFetcher::new(client, PAGE_SIZE, Some(cache), packs.clone());

    // Open container via DirectFetcher and read the 12-page file -> Container passes Ahead<'_>
    // so DirectFetcher coalesces all contiguous pages of the file into 1-2 range requests (not 12+!).
    let mirror_dir = TempDir::new().unwrap();
    fs::copy(
        vault_dir.path().join("vault.pxh"),
        mirror_dir.path().join("vault.pxh"),
    )
    .unwrap();
    fs::create_dir_all(mirror_dir.path().join("roots")).unwrap();
    for r in fs::read_dir(vault_dir.path().join("roots"))
        .unwrap()
        .flatten()
    {
        fs::copy(
            r.path(),
            mirror_dir.path().join("roots").join(r.file_name()),
        )
        .unwrap();
    }
    let (lock, header) = store::open_exclusive(mirror_dir.path()).unwrap();
    let key = vault::unlock(&header, VAULT_PASS.as_bytes()).unwrap();
    let fetcher = Arc::new(fetcher);
    let container =
        Container::open_from(mirror_dir.path(), key.duplicate(), &lock, fetcher.clone()).unwrap();
    let before_file = server.range_requests.load(Ordering::SeqCst);
    let entries = container.list();
    let decrypted = container.read(&entries[0].id).unwrap();
    assert_eq!(decrypted.as_slice(), payload.as_slice());
    let range_calls_for_12_pages = server.range_requests.load(Ordering::SeqCst) - before_file;
    assert!(
        range_calls_for_12_pages <= 2,
        "expected coalesced range read (<= 2 requests for 12 contiguous pages), got {range_calls_for_12_pages}"
    );
    assert!(fetcher.cached_bytes() > 0);
    drop(container);

    // Second DirectFetcher opening the SAME PageCache reads every page with ZERO network requests!
    let client2 = Arc::new(DirectClient::build(&profile, Zeroizing::new(String::new())).unwrap());
    let cache2 = PageCache::open(pages_dir, PAGE_SIZE, 16 * 1024 * 1024).unwrap();
    let fetcher2 = Arc::new(DirectFetcher::new(
        client2,
        PAGE_SIZE,
        Some(cache2),
        packs.clone(),
    ));
    let before_cached = server.range_requests.load(Ordering::SeqCst);
    let container2 = Container::open_from(mirror_dir.path(), key, &lock, fetcher2).unwrap();
    let decrypted2 = container2.read(&entries[0].id).unwrap();
    assert_eq!(decrypted2.as_slice(), payload.as_slice());
    assert_eq!(
        server.range_requests.load(Ordering::SeqCst),
        before_cached,
        "PageCache hit must issue zero network requests"
    );
    drop(container2);

    // Cancellation test: delay server Range replies by 3 s, raise cancel flag after 50 ms,
    // verify DirectFetcher aborts promptly (< 500 ms) with SourceError::Unreachable!
    server.delay_range.store(true, Ordering::SeqCst);
    let client3 = Arc::new(DirectClient::build(&profile, Zeroizing::new(String::new())).unwrap());
    let fetcher3 = DirectFetcher::new(client3, PAGE_SIZE, None, packs);
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_bg = cancel.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        cancel_bg.store(true, Ordering::SeqCst);
    });
    let started = Instant::now();
    let err = crate::remote::with_cancel(&cancel, || {
        fetcher3.read(
            PackPage {
                pack: any_pack,
                index: 0,
            },
            Ahead::NOTHING,
        )
    })
    .unwrap_err();
    assert_eq!(err, SourceError::Unreachable);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "with_cancel should abort promptly, took {:?}",
        started.elapsed()
    );
    assert!(fetcher3.failures() >= 1);
}

#[test]
fn generate_and_stage_ssh_key_stays_in_rust_and_seals_to_keystore() {
    let app_dir = TempDir::new().unwrap();
    let usb_dir = TempDir::new().unwrap();
    let creds = Arc::new(FakeRemoteCreds::default());
    let svc = make_service(app_dir.path(), Some(creds.clone()));

    let profile_id = "abcdef0123456789abcdef0123456789";

    // 1. Generate ECDSA P-384 keypair: returns ONLY the OpenSSH public key line.
    let pub_key = svc.direct_remote_generate_ssh_key(profile_id).unwrap();
    assert!(pub_key.starts_with("ecdsa-sha2-nistp384 "));
    assert!(pub_key.contains("pyxis-tv"));
    assert!(!pub_key.contains("PRIVATE KEY"));

    // Saving the profile with `secret = None` seals the staged private key into Keystore.
    let draft = DirectProfile {
        id: profile_id.to_owned(),
        label: "InterServer VPS".into(),
        protocol: DirectProtocol::Sftp,
        host: "vps.example.com".into(),
        port: Some(22),
        username: "pyxis-ro".into(),
        remote_path: "/srv/vault".into(),
        bucket: None,
        region: None,
        path_style: false,
        pinned_host_key_sha256: Some("SHA256:testpinned".into()),
        credential_mode: DirectCredentialMode::SavedKeystore,
        pinned: false,
    };
    let saved = svc.direct_remote_save(draft, None).unwrap();
    assert_eq!(saved.id, profile_id);
    let profile_dir = app_dir.path().join("remote").join(profile_id);
    assert!(profile_dir.join("cred.pxrc").is_file());
    let opened = svc.open_direct_cred(&profile_dir, &saved).unwrap();
    assert!(opened.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    assert!(
        sftp::validate_ssh_private_key(&opened, None)
            .unwrap()
            .starts_with("ecdsa-sha2-nistp384 SHA256:")
    );
    // And the RAM staged copy was cleared after sealing.
    assert!(
        !guard(&svc.remote.direct_session_secrets).contains_key(profile_id),
        "staged secret must be removed from RAM after sealing"
    );

    // 2. Stage an SSH key file from a local USB directory.
    let (pem, _) = sftp::generate_ecdsa_p384_keypair().unwrap();
    let key_path = usb_dir.path().join("id_ecdsa");
    fs::write(&key_path, pem.as_bytes()).unwrap();
    let profile_id_2 = "0123456789abcdef0123456789abcdef";
    let summary = svc
        .direct_remote_stage_ssh_key_file(profile_id_2, &key_path, None)
        .unwrap();
    assert!(summary.contains("ecdsa-sha2-nistp384"));
    assert!(summary.contains("SHA256:"));
    assert!(!summary.contains("PRIVATE KEY"));

    // Discard removes staged key from RAM.
    svc.direct_remote_discard_staged_credential(profile_id_2);
    assert!(!guard(&svc.remote.direct_session_secrets).contains_key(profile_id_2));

    // Reject non-PEM files, oversize files, and symlinks.
    let bogus = usb_dir.path().join("not_a_key.txt");
    fs::write(&bogus, b"just a text file").unwrap();
    assert_eq!(
        svc.direct_remote_stage_ssh_key_file(profile_id_2, &bogus, None)
            .unwrap_err()
            .code,
        "invalid-input"
    );
    let huge = usb_dir.path().join("huge.key");
    fs::write(&huge, vec![b'A'; MAX_CRED_SECRET_BYTES + 1]).unwrap();
    assert_eq!(
        svc.direct_remote_stage_ssh_key_file(profile_id_2, &huge, None)
            .unwrap_err()
            .code,
        "invalid-input"
    );
    #[cfg(unix)]
    {
        let link = usb_dir.path().join("link_key");
        std::os::unix::fs::symlink(&key_path, &link).unwrap();
        assert_eq!(
            svc.direct_remote_stage_ssh_key_file(profile_id_2, &link, None)
                .unwrap_err()
                .code,
            "invalid-input"
        );
    }
}

// ---- Changing a saved profile -----------------------------------------------

const SECRET: &str = "saved-server-secret";

fn secret(text: &str) -> Option<Zeroizing<String>> {
    Some(Zeroizing::new(text.to_owned()))
}

fn profile(protocol: DirectProtocol, host: &str) -> DirectProfile {
    DirectProfile {
        id: "ab".repeat(16),
        label: "Vault".into(),
        protocol,
        host: host.into(),
        port: None,
        username: "tv".into(),
        remote_path: "/vault".into(),
        bucket: (protocol == DirectProtocol::S3).then(|| "bucket".into()),
        region: None,
        path_style: true,
        pinned_host_key_sha256: None,
        credential_mode: DirectCredentialMode::SavedKeystore,
        pinned: false,
    }
}

/// The files of a profile, by name.
fn files_of(svc: &AppService, profile: &DirectProfile) -> HashMap<String, Vec<u8>> {
    fs::read_dir(svc.direct_profile_dir(&profile.id).unwrap())
        .unwrap()
        .flatten()
        .map(|item| {
            let name = item.file_name().into_string().unwrap();
            (name, fs::read(item.path()).unwrap_or_default())
        })
        .collect()
}

fn asks_again(e: &AppError) -> bool {
    e.message.starts_with("Enter the server credentials again")
}

#[test]
fn a_saved_login_stays_if_the_server_and_the_user_do() {
    let app_dir = TempDir::new().unwrap();
    let svc = make_service(app_dir.path(), Some(Arc::new(FakeRemoteCreds::default())));
    let draft = profile(DirectProtocol::WebDav, "https://dav.example.com");
    let saved = svc.direct_remote_save(draft, secret(SECRET)).unwrap();
    let cred = files_of(&svc, &saved)[CRED_FILE].clone();

    let edits: [fn(&mut DirectProfile); 5] = [
        |p| p.label = "Another name".into(),
        |p| p.remote_path = "/other".into(),
        |p| p.host = "https://DAV.example.com:443/base".into(),
        |p| p.port = Some(443),
        |p| p.pinned = true,
    ];
    for edit in edits {
        let mut edited = saved.clone();
        edit(&mut edited);
        svc.direct_remote_save(edited, None).unwrap();
        assert_eq!(files_of(&svc, &saved)[CRED_FILE], cred);
    }
}

#[test]
fn a_saved_login_never_goes_to_another_server_or_user() {
    // Whoever connects here would get the login.
    let evil = TcpListener::bind("127.0.0.1:0").unwrap();
    evil.set_nonblocking(true).unwrap();
    let evil_port = evil.local_addr().unwrap().port();
    let evil_url = format!("http://127.0.0.1:{evil_port}");

    type Edit = fn(&mut DirectProfile, &str, u16);
    let edits: [(DirectProtocol, Edit); 8] = [
        (DirectProtocol::WebDav, |p, url, _| p.host = url.into()),
        (DirectProtocol::WebDav, |p, _, port| p.port = Some(port)),
        (DirectProtocol::WebDav, |p, _, _| p.username = "root".into()),
        (DirectProtocol::WebDav, |p, url, _| {
            p.protocol = DirectProtocol::S3;
            p.bucket = Some("bucket".into());
            p.host = url.into();
        }),
        (DirectProtocol::S3, |p, _, _| {
            p.bucket = Some("other".into());
        }),
        (DirectProtocol::Sftp, |p, _, port| {
            p.host = "127.0.0.1".into();
            p.port = Some(port);
        }),
        (DirectProtocol::Sftp, |p, _, port| p.port = Some(port)),
        (DirectProtocol::Sftp, |p, _, _| p.username = "root".into()),
    ];
    for (i, (protocol, edit)) in edits.into_iter().enumerate() {
        let app_dir = TempDir::new().unwrap();
        let svc = make_service(app_dir.path(), Some(Arc::new(FakeRemoteCreds::default())));
        let host = match protocol {
            DirectProtocol::Sftp => "127.0.0.1",
            _ => "http://127.0.0.1",
        };
        let draft = profile(protocol, host);
        let saved = svc.direct_remote_save(draft, secret(SECRET)).unwrap();
        let before = files_of(&svc, &saved);
        let mut edited = saved.clone();
        edit(&mut edited, &evil_url, evil_port);

        let e = svc.direct_remote_save(edited.clone(), None).unwrap_err();
        assert!(asks_again(&e), "edit {i}: {}", e.message);
        let e = svc
            .direct_remote_save(edited.clone(), secret(""))
            .unwrap_err();
        assert!(asks_again(&e), "edit {i}: {}", e.message);
        assert_eq!(files_of(&svc, &saved), before, "edit {i}");

        let dir = svc.direct_profile_dir(&saved.id).unwrap();
        let e = svc
            .known_direct_secret(&dir, Some(&saved), &edited)
            .unwrap_err();
        assert!(asks_again(&e), "edit {i}: {}", e.message);
        if edited.protocol != DirectProtocol::Sftp {
            let e = svc.direct_remote_test(edited.clone(), None).unwrap_err();
            assert!(asks_again(&e), "edit {i}: {}", e.message);
            assert!(evil.accept().is_err(), "edit {i} connected");
        }

        // With a new login it is saved, and the old one is gone.
        let edited = svc.direct_remote_save(edited, secret("new")).unwrap();
        let login = svc.open_direct_cred(&dir, &edited).unwrap();
        assert_eq!(login.as_str(), "new", "edit {i}");
    }
}

#[test]
fn a_login_typed_for_one_server_is_not_saved_or_tried_for_another() {
    let app_dir = TempDir::new().unwrap();
    let svc = make_service(app_dir.path(), Some(Arc::new(FakeRemoteCreds::default())));
    let mut draft = profile(DirectProtocol::WebDav, "https://dav.example.com");
    draft.credential_mode = DirectCredentialMode::AskEveryTime;
    let saved = svc.direct_remote_save(draft, None).unwrap();
    // As `direct_remote_select` keeps it.
    guard(&svc.remote.direct_session_secrets)
        .insert(saved.id.clone(), Zeroizing::new(SECRET.into()));

    let mut edited = saved.clone();
    edited.host = "https://evil.example.com".into();
    let e = svc.direct_remote_test(edited.clone(), None).unwrap_err();
    assert!(asks_again(&e), "{}", e.message);
    edited.credential_mode = DirectCredentialMode::SavedKeystore;
    let e = svc.direct_remote_save(edited.clone(), None).unwrap_err();
    assert_eq!(e.code, "invalid-input");

    // A key that was made for the form is for whatever the form says.
    svc.direct_remote_generate_ssh_key(&saved.id).unwrap();
    svc.direct_remote_save(edited.clone(), None).unwrap();
    let dir = svc.direct_profile_dir(&saved.id).unwrap();
    let login = svc.open_direct_cred(&dir, &edited).unwrap();
    assert!(login.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    assert!(guard(&svc.remote.direct_session_secrets).is_empty());
}

#[test]
fn a_host_key_is_pinned_for_one_address() {
    let app_dir = TempDir::new().unwrap();
    let svc = make_service(app_dir.path(), Some(Arc::new(FakeRemoteCreds::default())));
    let mut draft = profile(DirectProtocol::Sftp, "nas.local");
    draft.pinned_host_key_sha256 = Some("SHA256:old".into());
    let saved = svc.direct_remote_save(draft, secret(SECRET)).unwrap();

    let save = |edit: fn(&mut DirectProfile)| {
        let mut edited = saved.clone();
        edit(&mut edited);
        let edited = svc.direct_remote_save(edited, secret(SECRET)).unwrap();
        svc.direct_remote_save(saved.clone(), secret(SECRET))
            .unwrap();
        edited.pinned_host_key_sha256
    };
    let old = Some("SHA256:old".to_owned());
    assert_eq!(save(|p| p.label = "New name".into()), old);
    assert_eq!(save(|p| p.port = Some(22)), old);
    assert_eq!(save(|p| p.host = "vps.example.com".into()), None);
    assert_eq!(save(|p| p.port = Some(2222)), None);
    assert_eq!(
        save(|p| {
            p.port = Some(2222);
            p.pinned_host_key_sha256 = Some("SHA256:new".into());
        }),
        Some("SHA256:new".into())
    );

    // The same server under another name, once the user was asked about it.
    guard(&svc.remote.direct_session_secrets).insert(
        shown_host_key(&saved.id),
        host_key_line("vps.example.com", 22, "SHA256:old"),
    );
    assert_eq!(save(|p| p.host = "vps.example.com".into()), old);
}

#[test]
fn another_vault_shows_nothing_of_the_one_before() {
    let root = TempDir::new().unwrap();
    let app_dir = TempDir::new().unwrap();
    for (name, file) in [("one", "first.bin"), ("two", "second.bin")] {
        create_test_pack_vault(&root.path().join(name), &[(file, &[7; 20_000])]);
    }
    let server = LoopbackServer::start(
        root.path().to_path_buf(),
        ServerMode::WebDav,
        None,
        "/dav".into(),
    );
    let svc = make_service(app_dir.path(), Some(Arc::new(FakeRemoteCreds::default())));
    let mut draft = profile(DirectProtocol::WebDav, &server.base_url());
    draft.remote_path = "/dav/one".into();
    let saved = svc.direct_remote_save(draft, secret(SECRET)).unwrap();

    let names = || {
        svc.unlock(Zeroizing::new(VAULT_PASS.into())).unwrap();
        let entries = svc.list_entries().unwrap().entries;
        let session = svc.current_session().unwrap();
        for entry in &entries {
            let id = crate::parse_id(&entry.id).unwrap();
            session.container_read(&id).unwrap();
        }
        entries.into_iter().map(|e| e.name).collect::<Vec<_>>()
    };
    svc.direct_remote_select(&saved.id, None).unwrap();
    assert_eq!(names(), ["first.bin"]);

    let mut edited = saved.clone();
    edited.remote_path = "/dav/two".into();
    let e = svc.direct_remote_save(edited.clone(), None).unwrap_err();
    assert_eq!(e.message, "Lock the vault first.");
    svc.lock();
    let dir = svc.direct_profile_dir(&saved.id).unwrap();
    assert!(dir.join(HEADER_FILE).exists() && dir.join(PAGES_DIR).exists());

    // Chosen and just looked at, so that unlocking it would not look again.
    svc.direct_remote_select(&saved.id, None).unwrap();
    svc.direct_remote_save(edited.clone(), None).unwrap();
    let mut left: Vec<_> = files_of(&svc, &saved).into_keys().collect();
    left.sort();
    assert_eq!(left, [CRED_FILE, DIRECT_FILE]);
    assert!(guard(&svc.pending).is_none());
    assert!(guard(&svc.remote.found_direct).is_none());

    svc.direct_remote_select(&saved.id, None).unwrap();
    assert_eq!(names(), ["second.bin"]);
    svc.lock();

    // There is no vault, and none is shown.
    edited.remote_path = "/dav/three".into();
    svc.direct_remote_save(edited, None).unwrap();
    assert!(svc.direct_remote_select(&saved.id, None).is_err());
    assert!(!dir.join(HEADER_FILE).exists());
}

#[test]
fn pinned_profiles_come_first_and_keep_their_login() {
    let app_dir = TempDir::new().unwrap();
    let creds = Arc::new(FakeRemoteCreds::default());
    let svc = make_service(app_dir.path(), Some(creds.clone()));
    for (i, label) in ["beta", "Alpha", "gamma"].into_iter().enumerate() {
        let mut draft = profile(DirectProtocol::WebDav, "https://dav.example.com");
        draft.id = format!("{i}").repeat(32);
        draft.label = label.into();
        svc.direct_remote_save(draft, secret(SECRET)).unwrap();
    }
    let labels = || -> Vec<String> {
        let list = svc.direct_remote_list().unwrap();
        list.into_iter().map(|p| p.label).collect()
    };
    assert_eq!(labels(), ["Alpha", "beta", "gamma"]);

    let gamma = svc.direct_remote_list().unwrap().remove(2);
    let before = files_of(&svc, &gamma);
    let text = String::from_utf8(before[DIRECT_FILE].clone()).unwrap();
    assert!(!text.contains("\"pinned\""), "{text}");

    assert!(
        svc.direct_remote_set_pinned(&gamma.id, true)
            .unwrap()
            .pinned
    );
    assert_eq!(labels(), ["gamma", "Alpha", "beta"]);
    assert_eq!(files_of(&svc, &gamma)[CRED_FILE], before[CRED_FILE]);
    svc.direct_remote_set_pinned(&gamma.id, false).unwrap();
    assert_eq!(files_of(&svc, &gamma), before);
    assert!(creds.deleted_aliases().is_empty());

    let e = svc
        .direct_remote_set_pinned(&"f".repeat(32), true)
        .unwrap_err();
    assert_eq!(e.code, "not-found");
}

#[test]
fn a_key_passphrase_keeps_its_spaces() {
    let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc";
    let secret = format!("\n {pem}\n\0 two words ");
    assert_eq!(as_private_key(&secret), Some((pem, Some(" two words "))));
    assert_eq!(as_private_key(&format!("{pem}\n")), Some((pem, None)));
    assert_eq!(as_private_key(" a password "), None);
}

#[test]
fn a_login_that_did_not_work_is_not_kept() {
    let app_dir = TempDir::new().unwrap();
    let svc = make_service(app_dir.path(), None);
    let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr();
    let host = format!("http://127.0.0.1:{}", closed.unwrap().port());
    let mut draft = profile(DirectProtocol::WebDav, &host);
    draft.credential_mode = DirectCredentialMode::AskEveryTime;
    let saved = svc.direct_remote_save(draft, None).unwrap();
    assert!(svc.direct_remote_select(&saved.id, secret(SECRET)).is_err());
    assert!(!svc.remote.has_direct_secrets());
}

#[test]
fn s3_bucket_and_region_reject_url_and_scope_injection() {
    for bad_bucket in [
        "attacker.example?",
        "attacker.example#",
        "user@evil.example",
        "bucket:8443",
        "bad bucket",
        "-leading-dash",
        "trailing-dot.",
        "double..dot",
        "a/b",
        "a\\b",
        &"a".repeat(64),
    ] {
        assert!(
            s3::validate_s3_bucket(Some(bad_bucket)).is_err(),
            "should reject bucket {bad_bucket:?}"
        );
    }
    for ok_bucket in ["my-vault-bucket", "bucket.v1", "Bucket123", "a"] {
        assert!(
            s3::validate_s3_bucket(Some(ok_bucket)).is_ok(),
            "should accept bucket {ok_bucket:?}"
        );
    }

    for bad_region in [
        "us-east-1/evil",
        "us-east-1,extra",
        "us east 1",
        "-us-east-1",
        "us-east-1-",
        "us_east_1",
        &"a".repeat(65),
    ] {
        assert!(
            s3::validate_s3_region(Some(bad_region)).is_err(),
            "should reject region {bad_region:?}"
        );
    }
    assert_eq!(s3::validate_s3_region(None).unwrap(), "us-east-1");
    assert_eq!(
        s3::validate_s3_region(Some(" eu-central-1 ")).unwrap(),
        "eu-central-1"
    );
}

#[test]
fn post_quantum_hybrid_kex_and_mldsa_key_support() {
    // SFTP prefers hybrid ML-KEM-768 + X25519 key exchange first.
    let sftp_pref = russh::Preferred::default();
    assert_eq!(
        sftp_pref.kex.first(),
        Some(&russh::kex::MLKEM768X25519_SHA256),
        "SFTP must prefer mlkem768x25519-sha256 first"
    );

    // HTTPS/TLS installs aws-lc-rs and prefers X25519MLKEM768 first.
    assert!(util::build_http_client().is_ok());
    let provider = rustls::crypto::CryptoProvider::get_default()
        .expect("build_http_client must install a rustls CryptoProvider");
    assert_eq!(
        provider.kx_groups.first().map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "TLS must prefer X25519MLKEM768 first"
    );

    // OpenSSH 10.6+ hybrid ML-DSA private keys are accepted for SFTP import.
    use russh::keys::{Algorithm, PrivateKey, ssh_key::LineEnding, ssh_key::rand_core};
    use std::convert::Infallible;

    struct TestRng;
    impl rand_core::TryRng for TestRng {
        type Error = Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            let mut b = [0u8; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            let mut b = [0u8; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            getrandom::fill(dst).expect("OS CSPRNG");
            Ok(())
        }
    }
    impl rand_core::TryCryptoRng for TestRng {}

    let mldsa = PrivateKey::random(&mut TestRng, Algorithm::MlDsa44Ed25519).unwrap();
    let pem = mldsa.to_openssh(LineEnding::LF).unwrap();
    let summary = sftp::validate_ssh_private_key(&pem, None).unwrap();
    assert!(
        summary.starts_with("ssh-mldsa44-ed25519 SHA256:"),
        "unexpected ML-DSA summary: {summary}"
    );
}
