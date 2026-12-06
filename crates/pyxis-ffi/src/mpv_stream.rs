//! Direct in-memory video streaming into `libmpv` via `mpv_stream_cb_add_ro`.
//!
//! Security properties (Phase 3 Step 3b hardening):
//! - Zero plaintext temporary files on disk.
//! - Zero localhost TCP sockets, HTTP servers, or bearer tokens.
//! - Decrypted chunks (`<= 256 KiB`) are authenticated by `pyxis-core` before a
//!   single byte is copied to `libmpv`, and scratch buffers are `Zeroizing`.
//! - Locking the vault immediately cuts active streams (`session.closed`) on
//!   the very next `read_fn` / `seek_fn` / `open_fn` call.
//! - Uses a monotonic integer key + `Weak<AppService>` in a global registry so
//!   even if `PyxisHandle` drops before `mpv_terminate_destroy()`, callbacks
//!   safely return `MPV_ERROR_LOADING_FAILED` with zero use-after-free.

use crate::dto::FfiError;
use pyxis_core::store;
use pyxis_core::vault::EntryId;
use pyxis_service::{AppService, Session, guard, video};
use std::collections::HashMap;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock, Weak};
use zeroize::Zeroizing;

const MPV_ERROR_SUCCESS: c_int = 0;
const MPV_ERROR_INVALID_PARAMETER: c_int = -4;
const MPV_ERROR_LOADING_FAILED: c_int = -13;
const MPV_ERROR_GENERIC: c_int = -20;

/// Maximum plaintext bytes decrypted in a single `read_fn` callback (256 KiB).
const MAX_STREAM_READ: u64 = 256 * 1024;

type MpvStreamCbReadFn = Option<unsafe extern "C" fn(*mut c_void, *mut c_char, u64) -> i64>;
type MpvStreamCbSeekFn = Option<unsafe extern "C" fn(*mut c_void, i64) -> i64>;
type MpvStreamCbSizeFn = Option<unsafe extern "C" fn(*mut c_void) -> i64>;
type MpvStreamCbCloseFn = Option<unsafe extern "C" fn(*mut c_void)>;
type MpvStreamCbCancelFn = Option<unsafe extern "C" fn(*mut c_void)>;
type MpvStreamCbOpenRoFn =
    unsafe extern "C" fn(*mut c_void, *mut c_char, *mut MpvStreamCbInfo) -> c_int;

type MpvStreamCbAddRoFn =
    unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_void, MpvStreamCbOpenRoFn) -> c_int;

#[repr(C)]
pub(crate) struct MpvStreamCbInfo {
    pub(crate) cookie: *mut c_void,
    pub(crate) read_fn: MpvStreamCbReadFn,
    pub(crate) seek_fn: MpvStreamCbSeekFn,
    pub(crate) size_fn: MpvStreamCbSizeFn,
    pub(crate) close_fn: MpvStreamCbCloseFn,
    pub(crate) cancel_fn: MpvStreamCbCancelFn,
}

struct MpvStreamCookie {
    session: Arc<Session>,
    id: EntryId,
    pos: AtomicU64,
    size: u64,
    cancelled: AtomicBool,
}

static NEXT_REG_ID: AtomicU64 = AtomicU64::new(1);
static REGISTRY: OnceLock<RwLock<HashMap<u64, Weak<AppService>>>> = OnceLock::new();

fn registry() -> &'static RwLock<HashMap<u64, Weak<AppService>>> {
    REGISTRY.get_or_init(|| RwLock::new(HashMap::new()))
}

pub(crate) fn register_service(service: &Arc<AppService>) -> u64 {
    let id = NEXT_REG_ID.fetch_add(1, Ordering::Relaxed);
    let mut map = registry().write().unwrap_or_else(|e| e.into_inner());
    map.insert(id, Arc::downgrade(service));
    id
}

pub(crate) fn unregister_service(reg_id: u64) {
    let mut map = registry().write().unwrap_or_else(|e| e.into_inner());
    map.remove(&reg_id);
}

fn lookup_service(reg_id: u64) -> Option<Arc<AppService>> {
    let map = registry().read().unwrap_or_else(|e| e.into_inner());
    map.get(&reg_id).and_then(Weak::upgrade)
}

/// Strictly parses `pyxis://<32-lowercase-hex>` (stripping optional `?query` or `#frag`).
pub(crate) fn parse_pyxis_video_uri(uri: &str) -> Option<EntryId> {
    let rest = uri.strip_prefix("pyxis://")?;
    let rest = rest.split_once('?').map_or(rest, |(p, _)| p);
    let rest = rest.split_once('#').map_or(rest, |(p, _)| p);
    let id_text = rest.strip_suffix('/').unwrap_or(rest);
    if id_text.contains('/') || id_text.contains('\\') {
        return None;
    }
    store::from_hex(id_text)
}

fn note_video_problem(session: &Session, id: &EntryId, code: &'static str) {
    guard(&session.video_problems).insert(*id, code);
}

/// Registers the custom `pyxis://` in-memory protocol on a `libmpv` instance.
///
/// `mpv_handle_addr` is `NativePlayer.handle` from `media_kit`, and
/// `add_ro_fn_addr` is the address of `mpv_stream_cb_add_ro` resolved from
/// `media_kit`'s already-loaded `libmpv` shared library.
pub(crate) fn attach_protocol(
    reg_id: u64,
    mpv_handle_addr: u64,
    add_ro_fn_addr: u64,
) -> Result<(), FfiError> {
    if mpv_handle_addr == 0 || add_ro_fn_addr == 0 {
        return Err(FfiError {
            code: "invalid-input".into(),
            message: "Invalid libmpv handle or callback symbol address.".into(),
            hint: String::new(),
            detail: String::new(),
        });
    }
    let mpv_handle = mpv_handle_addr as usize as *mut c_void;
    let user_data = reg_id as usize as *mut c_void;
    // SAFETY: Caller passes the live `mpv_handle*` from `media_kit` and the
    // `mpv_stream_cb_add_ro` function symbol from the same `libmpv` library.
    // `user_data` is an integer registry key (never dereferenced directly).
    let add_ro: MpvStreamCbAddRoFn =
        unsafe { std::mem::transmute::<usize, MpvStreamCbAddRoFn>(add_ro_fn_addr as usize) };
    let rc = unsafe { add_ro(mpv_handle, c"pyxis".as_ptr(), user_data, pyxis_open_fn) };
    if rc == MPV_ERROR_SUCCESS || rc == MPV_ERROR_INVALID_PARAMETER {
        // INVALID_PARAMETER means "pyxis" is already registered on this mpv instance.
        Ok(())
    } else {
        Err(FfiError {
            code: "other".into(),
            message: format!("Failed to register libmpv stream protocol (code {rc})."),
            hint: String::new(),
            detail: String::new(),
        })
    }
}

unsafe extern "C" fn pyxis_open_fn(
    user_data: *mut c_void,
    uri: *mut c_char,
    info: *mut MpvStreamCbInfo,
) -> c_int {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if uri.is_null() || info.is_null() {
            return MPV_ERROR_LOADING_FAILED;
        }
        let reg_id = user_data as usize as u64;
        let Some(service) = lookup_service(reg_id) else {
            return MPV_ERROR_LOADING_FAILED;
        };
        let Some(session) = service.current_session() else {
            return MPV_ERROR_LOADING_FAILED;
        };
        if session.closed.load(Ordering::SeqCst) {
            return MPV_ERROR_LOADING_FAILED;
        }
        // SAFETY: `uri` is a valid NUL-terminated C string provided by libmpv.
        let Ok(uri_str) = unsafe { CStr::from_ptr(uri) }.to_str() else {
            return MPV_ERROR_LOADING_FAILED;
        };
        let Some(id) = parse_pyxis_video_uri(uri_str) else {
            return MPV_ERROR_LOADING_FAILED;
        };
        let (name, size) = match session.container_meta(&id) {
            Ok(meta) => meta,
            Err(_) => {
                if !session.closed.load(Ordering::SeqCst) {
                    note_video_problem(&session, &id, "damaged");
                }
                return MPV_ERROR_LOADING_FAILED;
            }
        };
        if video::video_mime(&name).is_none() {
            note_video_problem(&session, &id, "unsupported");
            return MPV_ERROR_LOADING_FAILED;
        }
        if let Err(problem) = video::validate_video_container(&session, &id, &name, size) {
            if !session.closed.load(Ordering::SeqCst) {
                note_video_problem(&session, &id, problem);
            }
            return MPV_ERROR_LOADING_FAILED;
        }

        let cookie = Box::new(MpvStreamCookie {
            session,
            id,
            pos: AtomicU64::new(0),
            size,
            cancelled: AtomicBool::new(false),
        });
        // SAFETY: `info` is a valid writable `mpv_stream_cb_info*` from libmpv.
        let out = unsafe { &mut *info };
        out.cookie = Box::into_raw(cookie) as *mut c_void;
        out.read_fn = Some(pyxis_read_fn);
        out.seek_fn = Some(pyxis_seek_fn);
        out.size_fn = Some(pyxis_size_fn);
        out.close_fn = Some(pyxis_close_fn);
        out.cancel_fn = Some(pyxis_cancel_fn);
        MPV_ERROR_SUCCESS
    }));
    result.unwrap_or(MPV_ERROR_LOADING_FAILED)
}

unsafe extern "C" fn pyxis_read_fn(cookie: *mut c_void, buf: *mut c_char, nbytes: u64) -> i64 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if cookie.is_null() || buf.is_null() {
            return -1;
        }
        // SAFETY: `cookie` was allocated via `Box::into_raw` in `pyxis_open_fn`
        // and stays alive until `pyxis_close_fn`. Using a shared reference avoids
        // `&mut` aliasing UB when libmpv calls `pyxis_cancel_fn` from another thread.
        let state = unsafe { &*(cookie as *const MpvStreamCookie) };
        if state.cancelled.load(Ordering::SeqCst) || state.session.closed.load(Ordering::SeqCst) {
            return -1;
        }
        let pos = state.pos.load(Ordering::SeqCst);
        if pos >= state.size || nbytes == 0 {
            return 0;
        }
        let remaining = state.size - pos;
        let to_read = nbytes.min(remaining).min(MAX_STREAM_READ);
        let decrypted = match state.session.container_read_range(&state.id, pos, to_read) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(_) => {
                if !state.session.closed.load(Ordering::SeqCst) {
                    note_video_problem(&state.session, &state.id, "damaged");
                }
                return -1;
            }
        };
        if state.cancelled.load(Ordering::SeqCst) || state.session.closed.load(Ordering::SeqCst) {
            return -1;
        }
        let got = decrypted.len().min(to_read as usize);
        // SAFETY: `buf` has capacity at least `nbytes >= got`.
        unsafe {
            std::ptr::copy_nonoverlapping(decrypted.as_ptr(), buf.cast::<u8>(), got);
        }
        state
            .pos
            .store(pos.saturating_add(got as u64), Ordering::SeqCst);
        got as i64
    }));
    result.unwrap_or(-1)
}

unsafe extern "C" fn pyxis_seek_fn(cookie: *mut c_void, offset: i64) -> i64 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if cookie.is_null() || offset < 0 {
            return i64::from(MPV_ERROR_GENERIC);
        }
        // SAFETY: Valid `MpvStreamCookie` owned until `pyxis_close_fn`; shared
        // reference avoids `&mut` aliasing UB with concurrent `pyxis_cancel_fn`.
        let state = unsafe { &*(cookie as *const MpvStreamCookie) };
        if state.cancelled.load(Ordering::SeqCst) || state.session.closed.load(Ordering::SeqCst) {
            return i64::from(MPV_ERROR_GENERIC);
        }
        let target = offset as u64;
        if target > state.size {
            return i64::from(MPV_ERROR_GENERIC);
        }
        state.pos.store(target, Ordering::SeqCst);
        offset
    }));
    result.unwrap_or(i64::from(MPV_ERROR_GENERIC))
}

unsafe extern "C" fn pyxis_size_fn(cookie: *mut c_void) -> i64 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if cookie.is_null() {
            return i64::from(MPV_ERROR_GENERIC);
        }
        // SAFETY: Valid `MpvStreamCookie` owned until `pyxis_close_fn`.
        let state = unsafe { &*(cookie as *const MpvStreamCookie) };
        if state.cancelled.load(Ordering::SeqCst) || state.session.closed.load(Ordering::SeqCst) {
            return i64::from(MPV_ERROR_GENERIC);
        }
        i64::try_from(state.size).unwrap_or(i64::from(MPV_ERROR_GENERIC))
    }));
    result.unwrap_or(i64::from(MPV_ERROR_GENERIC))
}

unsafe extern "C" fn pyxis_cancel_fn(cookie: *mut c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if cookie.is_null() {
            return;
        }
        // SAFETY: `cancelled` is an `AtomicBool`, safe to store from another thread.
        let state = unsafe { &*(cookie as *const MpvStreamCookie) };
        state.cancelled.store(true, Ordering::SeqCst);
    }));
}

unsafe extern "C" fn pyxis_close_fn(cookie: *mut c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if cookie.is_null() {
            return;
        }
        // SAFETY: Takes ownership back from `Box::into_raw` exactly once.
        let _ = unsafe { Box::from_raw(cookie as *mut MpvStreamCookie) };
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::create_app;
    use std::ffi::CString;
    use std::fs;

    #[test]
    fn uri_parser_is_strict() {
        let hex = "0123456789abcdef0123456789abcdef";
        assert!(parse_pyxis_video_uri(&format!("pyxis://{hex}")).is_some());
        assert!(parse_pyxis_video_uri(&format!("pyxis://{hex}?t=1")).is_some());
        assert!(parse_pyxis_video_uri(&format!("http://{hex}")).is_none());
        assert!(parse_pyxis_video_uri(&format!("pyxis://{hex}/extra")).is_none());
        assert!(parse_pyxis_video_uri("pyxis://../etc/passwd").is_none());
        assert!(parse_pyxis_video_uri(&format!("pyxis://{}", hex.to_uppercase())).is_none());
    }

    #[test]
    fn stream_callbacks_decrypt_seek_cancel_and_stop_on_lock() {
        let cfg = tempfile::tempdir().unwrap();
        let vault = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();

        let app = create_app(
            Some(cfg.path().to_string_lossy().into_owned()),
            Some(cfg.path().to_string_lossy().into_owned()),
        );
        app.select_folder_path(vault.path().to_string_lossy().into_owned())
            .unwrap();
        app.create_vault(
            "mpv-stream-test-pass".into(),
            None,
            Some("low".into()),
            Some(4096),
            Some(64),
        )
        .unwrap();

        // Create a deterministic 32 KiB fake MP4 file (crosses multiple container pages).
        let payload: Vec<u8> = (0..(32 * 1024)).map(|i| ((i * 31) % 251) as u8).collect();
        let mp4_path = src.path().join("clip.mp4");
        fs::write(&mp4_path, &payload).unwrap();

        app.on_drag_drop("drop".into(), vec![mp4_path.to_string_lossy().into_owned()]);
        let added = app
            .import_dropped(String::new(), Some(false), None)
            .unwrap();
        assert_eq!(added.added, 1);

        let entry_id = app.list_entries().unwrap().entries[0].id.clone();
        let uri = CString::new(format!("pyxis://{entry_id}")).unwrap();

        let mut info = MpvStreamCbInfo {
            cookie: std::ptr::null_mut(),
            read_fn: None,
            seek_fn: None,
            size_fn: None,
            close_fn: None,
            cancel_fn: None,
        };
        let reg_ptr = app.mpv_registry_id() as usize as *mut c_void;

        // SAFETY: Exercising our own C ABI callbacks with valid pointers.
        unsafe {
            assert_eq!(
                pyxis_open_fn(reg_ptr, uri.as_ptr() as *mut c_char, &mut info),
                MPV_ERROR_SUCCESS
            );
            assert!(!info.cookie.is_null());

            let size_fn = info.size_fn.unwrap();
            let seek_fn = info.seek_fn.unwrap();
            let read_fn = info.read_fn.unwrap();
            let cancel_fn = info.cancel_fn.unwrap();
            let close_fn = info.close_fn.unwrap();

            assert_eq!(size_fn(info.cookie), payload.len() as i64);
            assert_eq!(seek_fn(info.cookie, 0), 0);

            // Read first 5000 bytes (spans multiple 4 KiB pages).
            let mut buf = vec![0u8; 5000];
            let n = read_fn(
                info.cookie,
                buf.as_mut_ptr() as *mut c_char,
                buf.len() as u64,
            );
            assert_eq!(n, 5000);
            assert_eq!(&buf[..], &payload[..5000]);

            // Random-access seek to middle and verify exact plaintext slice.
            assert_eq!(seek_fn(info.cookie, 12345), 12345);
            let mut mid = vec![0u8; 4096];
            let n2 = read_fn(
                info.cookie,
                mid.as_mut_ptr() as *mut c_char,
                mid.len() as u64,
            );
            assert_eq!(n2, 4096);
            assert_eq!(&mid[..], &payload[12345..12345 + 4096]);

            // Seek to end returns 0 (EOF).
            assert_eq!(
                seek_fn(info.cookie, payload.len() as i64),
                payload.len() as i64
            );
            assert_eq!(read_fn(info.cookie, mid.as_mut_ptr() as *mut c_char, 16), 0);

            // Seek back, then lock the vault -> read MUST fail immediately!
            assert_eq!(seek_fn(info.cookie, 100), 100);
            app.lock();
            assert_eq!(
                read_fn(info.cookie, mid.as_mut_ptr() as *mut c_char, 16),
                -1
            );
            assert!(seek_fn(info.cookie, 0) < 0);

            cancel_fn(info.cookie);
            close_fn(info.cookie);

            // Opening while locked MUST fail.
            let mut locked_info = MpvStreamCbInfo {
                cookie: std::ptr::null_mut(),
                read_fn: None,
                seek_fn: None,
                size_fn: None,
                close_fn: None,
                cancel_fn: None,
            };
            assert_eq!(
                pyxis_open_fn(reg_ptr, uri.as_ptr() as *mut c_char, &mut locked_info),
                MPV_ERROR_LOADING_FAILED
            );
        }

        app.shutdown();
    }

    #[test]
    fn non_video_entry_is_refused() {
        let cfg = tempfile::tempdir().unwrap();
        let vault = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();

        let app = create_app(
            Some(cfg.path().to_string_lossy().into_owned()),
            Some(cfg.path().to_string_lossy().into_owned()),
        );
        app.select_folder_path(vault.path().to_string_lossy().into_owned())
            .unwrap();
        app.create_vault(
            "mpv-stream-test-pass".into(),
            None,
            Some("low".into()),
            Some(4096),
            Some(64),
        )
        .unwrap();

        let txt_path = src.path().join("notes.txt");
        fs::write(&txt_path, b"not a video").unwrap();
        app.on_drag_drop("drop".into(), vec![txt_path.to_string_lossy().into_owned()]);
        app.import_dropped(String::new(), Some(false), None)
            .unwrap();

        let entry_id = app.list_entries().unwrap().entries[0].id.clone();
        let uri = CString::new(format!("pyxis://{entry_id}")).unwrap();
        let mut info = MpvStreamCbInfo {
            cookie: std::ptr::null_mut(),
            read_fn: None,
            seek_fn: None,
            size_fn: None,
            close_fn: None,
            cancel_fn: None,
        };
        let reg_ptr = app.mpv_registry_id() as usize as *mut c_void;

        // SAFETY: Valid pointers for open callback test.
        let rc = unsafe { pyxis_open_fn(reg_ptr, uri.as_ptr() as *mut c_char, &mut info) };
        assert_eq!(rc, MPV_ERROR_LOADING_FAILED);
        assert!(info.cookie.is_null());
        assert_eq!(
            app.video_problem(entry_id).unwrap().as_deref(),
            Some("unsupported")
        );

        app.shutdown();
    }

    fn minimal_valid_avi(tail_len: usize) -> Vec<u8> {
        let mut avih = vec![0u8; 56];
        avih[24..28].copy_from_slice(&2u32.to_le_bytes()); // streams
        avih[32..36].copy_from_slice(&1280u32.to_le_bytes()); // width
        avih[36..40].copy_from_slice(&720u32.to_le_bytes()); // height

        let mut hdrl = Vec::new();
        hdrl.extend_from_slice(b"hdrl");
        hdrl.extend_from_slice(b"avih");
        hdrl.extend_from_slice(&(avih.len() as u32).to_le_bytes());
        hdrl.extend_from_slice(&avih);

        let mut body = Vec::new();
        body.extend_from_slice(b"AVI ");
        body.extend_from_slice(b"LIST");
        body.extend_from_slice(&(hdrl.len() as u32).to_le_bytes());
        body.extend_from_slice(&hdrl);
        if tail_len > 0 {
            let tail: Vec<u8> = (0..tail_len).map(|i| ((i * 29 + 7) % 251) as u8).collect();
            body.extend_from_slice(b"JUNK");
            body.extend_from_slice(&(tail.len() as u32).to_le_bytes());
            body.extend_from_slice(&tail);
            if tail.len() % 2 == 1 {
                body.push(0);
            }
        }

        let mut out = Vec::with_capacity(8 + body.len());
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn valid_avi_opens_seeks_and_reads_via_stream_callbacks() {
        let cfg = tempfile::tempdir().unwrap();
        let vault = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();

        let app = create_app(
            Some(cfg.path().to_string_lossy().into_owned()),
            Some(cfg.path().to_string_lossy().into_owned()),
        );
        app.select_folder_path(vault.path().to_string_lossy().into_owned())
            .unwrap();
        app.create_vault(
            "mpv-stream-test-pass".into(),
            None,
            Some("low".into()),
            Some(4096),
            Some(64),
        )
        .unwrap();

        let payload = minimal_valid_avi(24 * 1024);
        let avi_path = src.path().join("retro.avi");
        fs::write(&avi_path, &payload).unwrap();
        app.on_drag_drop("drop".into(), vec![avi_path.to_string_lossy().into_owned()]);
        app.import_dropped(String::new(), Some(false), None)
            .unwrap();

        let entry_id = app.list_entries().unwrap().entries[0].id.clone();
        let uri = CString::new(format!("pyxis://{entry_id}")).unwrap();
        let mut info = MpvStreamCbInfo {
            cookie: std::ptr::null_mut(),
            read_fn: None,
            seek_fn: None,
            size_fn: None,
            close_fn: None,
            cancel_fn: None,
        };
        let reg_ptr = app.mpv_registry_id() as usize as *mut c_void;

        // SAFETY: Exercising our own C ABI callbacks with valid pointers.
        unsafe {
            assert_eq!(
                pyxis_open_fn(reg_ptr, uri.as_ptr() as *mut c_char, &mut info),
                MPV_ERROR_SUCCESS
            );
            assert!(!info.cookie.is_null());

            let size_fn = info.size_fn.unwrap();
            let seek_fn = info.seek_fn.unwrap();
            let read_fn = info.read_fn.unwrap();
            let close_fn = info.close_fn.unwrap();

            assert_eq!(size_fn(info.cookie), payload.len() as i64);

            // Simulate AVI demuxer seeking to tail (idx1 lookup) and reading back.
            let tail_off = payload.len() - 512;
            assert_eq!(seek_fn(info.cookie, tail_off as i64), tail_off as i64);
            let mut tail_buf = vec![0u8; 512];
            assert_eq!(
                read_fn(
                    info.cookie,
                    tail_buf.as_mut_ptr() as *mut c_char,
                    tail_buf.len() as u64
                ),
                512
            );
            assert_eq!(&tail_buf[..], &payload[tail_off..]);

            // Seek back to start and verify RIFF/AVI magic.
            assert_eq!(seek_fn(info.cookie, 0), 0);
            let mut head = vec![0u8; 12];
            assert_eq!(
                read_fn(
                    info.cookie,
                    head.as_mut_ptr() as *mut c_char,
                    head.len() as u64
                ),
                12
            );
            assert_eq!(&head[0..4], b"RIFF");
            assert_eq!(&head[8..12], b"AVI ");

            close_fn(info.cookie);
        }

        assert_eq!(app.video_problem(entry_id).unwrap(), None);
        app.shutdown();
    }

    #[test]
    fn spoofed_avi_is_refused_with_invalid_avi_problem() {
        let cfg = tempfile::tempdir().unwrap();
        let vault = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();

        let app = create_app(
            Some(cfg.path().to_string_lossy().into_owned()),
            Some(cfg.path().to_string_lossy().into_owned()),
        );
        app.select_folder_path(vault.path().to_string_lossy().into_owned())
            .unwrap();
        app.create_vault(
            "mpv-stream-test-pass".into(),
            None,
            Some("low".into()),
            Some(4096),
            Some(64),
        )
        .unwrap();

        // A fake `.avi` carrying an M3U8 playlist / HTML payload must be rejected
        // before libmpv receives any bytes.
        let fake_path = src.path().join("spoofed.avi");
        fs::write(
            &fake_path,
            b"#EXTM3U\n#EXTINF:10,\nhttps://evil.example/exfil\n".repeat(4),
        )
        .unwrap();
        app.on_drag_drop(
            "drop".into(),
            vec![fake_path.to_string_lossy().into_owned()],
        );
        app.import_dropped(String::new(), Some(false), None)
            .unwrap();

        let entry_id = app.list_entries().unwrap().entries[0].id.clone();
        let uri = CString::new(format!("pyxis://{entry_id}")).unwrap();
        let mut info = MpvStreamCbInfo {
            cookie: std::ptr::null_mut(),
            read_fn: None,
            seek_fn: None,
            size_fn: None,
            close_fn: None,
            cancel_fn: None,
        };
        let reg_ptr = app.mpv_registry_id() as usize as *mut c_void;

        // SAFETY: Valid pointers for open callback test.
        let rc = unsafe { pyxis_open_fn(reg_ptr, uri.as_ptr() as *mut c_char, &mut info) };
        assert_eq!(rc, MPV_ERROR_LOADING_FAILED);
        assert!(info.cookie.is_null());
        assert_eq!(
            app.video_problem(entry_id).unwrap().as_deref(),
            Some("invalid-avi")
        );

        app.shutdown();
    }
}
