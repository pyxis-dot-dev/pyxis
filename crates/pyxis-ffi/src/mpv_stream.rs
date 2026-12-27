//! Direct in-memory video streaming into `libmpv` via `mpv_stream_cb_add_ro`.
//!
//! Security properties (Phase 3 Step 3b hardening):
//! - Zero plaintext temporary files on disk.
//! - Zero localhost TCP sockets, HTTP servers, or bearer tokens.
//! - Decrypted chunks (`<= 256 KiB`) are authenticated by `pyxis-core` before a
//!   single byte is copied to `libmpv`, and scratch buffers are `Zeroizing`.
//! - Locking the vault immediately cuts active streams (`session.closed`) on
//!   the very next `read_fn` / `seek_fn` / `open_fn` call.
//! - A video on an open disc image streams the same way
//!   (`pyxis://disc/<disc token>/<item>`), straight out of the `.iso` entry.
//! - Uses a monotonic integer key + `Weak<AppService>` in a global registry so
//!   even if `PyxisHandle` drops before `mpv_terminate_destroy()`, callbacks
//!   safely return `MPV_ERROR_LOADING_FAILED` with zero use-after-free.

use crate::dto::FfiError;
use pyxis_core::store;
use pyxis_core::vault::EntryId;
use pyxis_service::disc::{DiscMemberReader, DiscVideoItem, io_error};
use pyxis_service::remote::with_cancel;
use pyxis_service::{AppError, AppService, Session, guard, video};
use std::collections::HashMap;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::io::{Read, Seek, SeekFrom};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use zeroize::Zeroizing;

const MPV_ERROR_SUCCESS: c_int = 0;
const MPV_ERROR_INVALID_PARAMETER: c_int = -4;
const MPV_ERROR_LOADING_FAILED: c_int = -13;
const MPV_ERROR_GENERIC: c_int = -20;

/// Maximum plaintext bytes decrypted in a single `read_fn` callback (256 KiB).
const MAX_STREAM_READ: u64 = 256 * 1024;

/// Maximum decrypted container pages cached per active stream (2 slots = ~2 MiB
/// for default 1 MiB container pages). Prevents 32x-256x re-decryption when
/// libmpv reads 4-32 KiB packets sequentially or interleaves audio/video tracks.
const MAX_CACHED_PAGES: usize = 2;

/// Maximum plaintext bytes copied out of a disc image in one `read_fn`
/// callback (what the disc reader hands out at once).
const DISC_READ: usize = 64 * 1024;

struct StreamPageCache {
    /// Most-recently-used at the back; all buffers are zeroized on eviction/drop.
    slots: Vec<(u64, Zeroizing<Vec<u8>>)>,
}

impl StreamPageCache {
    fn new() -> Self {
        Self {
            slots: Vec::with_capacity(MAX_CACHED_PAGES),
        }
    }

    fn get(&mut self, page_idx: u64) -> Option<&[u8]> {
        let pos = self.slots.iter().position(|(idx, _)| *idx == page_idx)?;
        let last = self.slots.len() - 1;
        if pos != last {
            let entry = self.slots.remove(pos);
            self.slots.push(entry);
        }
        Some(self.slots[last].1.as_slice())
    }

    fn insert(&mut self, page_idx: u64, data: Zeroizing<Vec<u8>>) {
        if let Some(pos) = self.slots.iter().position(|(idx, _)| *idx == page_idx) {
            self.slots.remove(pos);
        } else if self.slots.len() >= MAX_CACHED_PAGES {
            // Evicts and zeroizes the least-recently-used page.
            self.slots.remove(0);
        }
        self.slots.push((page_idx, data));
    }

    fn clear(&mut self) {
        self.slots.clear();
    }
}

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

/// Where a stream's bytes come from.
enum StreamSource {
    /// A vault entry, read page by page through the cache.
    Entry {
        /// Container payload bytes per page (used for page-aligned caching).
        page_room: u64,
        cache: Mutex<StreamPageCache>,
    },
    /// A file or DVD title inside a disc image. The reader holds one
    /// decrypted page; it is dropped (and wiped) on Lock and Cancel.
    Disc(Mutex<Option<Box<DiscMemberReader>>>),
}

impl StreamSource {
    /// Wipes decrypted bytes unless a read is using them right now;
    /// `close_fn` wipes whatever is left.
    fn try_wipe(&self) {
        match self {
            Self::Entry { cache, .. } => {
                if let Ok(mut c) = cache.try_lock() {
                    c.clear();
                }
            }
            Self::Disc(reader) => {
                if let Ok(mut r) = reader.try_lock() {
                    drop(r.take());
                }
            }
        }
    }
}

struct MpvStreamCookie {
    session: Arc<Session>,
    /// The vault entry read from (for a disc stream, the `.iso`).
    id: EntryId,
    pos: AtomicU64,
    size: u64,
    /// Also ends a read that waits for another app (`remote::with_cancel`).
    cancelled: Arc<AtomicBool>,
    source: StreamSource,
}

impl MpvStreamCookie {
    fn stopped(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst) || self.session.closed.load(Ordering::SeqCst)
    }

    /// Remembers why a read failed, unless that was because the stream ended.
    fn note_failed(&self, e: &AppError) {
        if !self.stopped() {
            note_video_problem(&self.session, &self.id, video::read_problem(e));
        }
    }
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

#[cfg(test)]
pub(crate) fn is_registered(reg_id: u64) -> bool {
    lookup_service(reg_id).is_some()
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

/// Strictly parses `pyxis://disc/<32-lowercase-hex token>/<item>`, where the
/// item is a member index (`12`) or a DVD title position (`t0`).
fn parse_disc_video_uri(uri: &str) -> Option<(&str, DiscVideoItem)> {
    let (token, item) = uri.strip_prefix("pyxis://disc/")?.split_once('/')?;
    store::from_hex(token)?;
    let number = |text: &str| -> Option<usize> {
        let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| text.parse().ok())?
    };
    let item = match item.strip_prefix('t') {
        Some(title) => DiscVideoItem::Title(number(title)?),
        None => DiscVideoItem::Member(number(item)?),
    };
    Some((token, item))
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

/// Opens a video or audio entry of the vault.
fn open_entry_stream(service: &AppService, uri: &str) -> Option<MpvStreamCookie> {
    let session = service.current_session()?;
    if session.closed.load(Ordering::SeqCst) {
        return None;
    }
    let id = parse_pyxis_video_uri(uri)?;
    let refuse = |problem| {
        if !session.closed.load(Ordering::SeqCst) {
            note_video_problem(&session, &id, problem);
        }
        None
    };
    let (name, size) = match session.container_meta(&id) {
        Ok(meta) => meta,
        Err(e) => return refuse(video::read_problem(&e)),
    };
    if video::playable_mime(&name).is_none() {
        return refuse("unsupported");
    }
    if let Err(problem) = video::validate_video_container(&session, &id, &name, size) {
        return refuse(problem);
    }
    let page_room = session
        .payload_per_page()
        .map(u64::from)
        .filter(|&n| n > 0)
        .unwrap_or(MAX_STREAM_READ);
    Some(MpvStreamCookie {
        session,
        id,
        pos: AtomicU64::new(0),
        size,
        cancelled: Arc::default(),
        source: StreamSource::Entry {
            page_room,
            cache: Mutex::new(StreamPageCache::new()),
        },
    })
}

/// Opens a video of the disc image open in this session. The service notes
/// why it failed on the image's entry.
fn open_disc_stream(
    service: &AppService,
    token: &str,
    item: DiscVideoItem,
) -> Option<MpvStreamCookie> {
    let stream = service.open_disc_video(token, item).ok()?;
    Some(MpvStreamCookie {
        session: stream.session,
        id: stream.disc_id,
        pos: AtomicU64::new(0),
        size: stream.reader.len(),
        cancelled: Arc::default(),
        source: StreamSource::Disc(Mutex::new(Some(Box::new(stream.reader)))),
    })
}

/// Reads up to `out.len()` bytes of a disc stream at `pos`; `None` on error.
fn read_disc(
    state: &MpvStreamCookie,
    reader: &Mutex<Option<Box<DiscMemberReader>>>,
    pos: u64,
    out: &mut [u8],
) -> Option<usize> {
    let mut slot = reader.lock().unwrap_or_else(|e| e.into_inner());
    let r = slot.as_mut()?;
    let got = with_cancel(&state.cancelled, || {
        r.seek(SeekFrom::Start(pos)).and_then(|_| r.read(out))
    });
    if state.stopped() {
        drop(slot.take());
        return None;
    }
    match got {
        Ok(n) => Some(n),
        Err(e) => {
            state.note_failed(&io_error(&e));
            None
        }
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
        // SAFETY: `uri` is a valid NUL-terminated C string provided by libmpv.
        let Ok(uri_str) = unsafe { CStr::from_ptr(uri) }.to_str() else {
            return MPV_ERROR_LOADING_FAILED;
        };
        let opened = match parse_disc_video_uri(uri_str) {
            Some((token, item)) => open_disc_stream(&service, token, item),
            None => open_entry_stream(&service, uri_str),
        };
        let Some(cookie) = opened.map(Box::new) else {
            return MPV_ERROR_LOADING_FAILED;
        };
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
        if state.stopped() {
            return -1;
        }
        let start_pos = state.pos.load(Ordering::SeqCst);
        if start_pos >= state.size || nbytes == 0 {
            return 0;
        }
        let remaining = state.size - start_pos;
        let to_read = nbytes.min(remaining).min(MAX_STREAM_READ) as usize;
        let (page_room, cache) = match &state.source {
            StreamSource::Entry { page_room, cache } => (*page_room, cache),
            StreamSource::Disc(reader) => {
                let mut chunk = Zeroizing::new(vec![0u8; to_read.min(DISC_READ)]);
                let Some(n) = read_disc(state, reader, start_pos, &mut chunk) else {
                    return -1;
                };
                // SAFETY: `buf` has capacity `nbytes >= chunk.len() >= n`.
                unsafe {
                    std::ptr::copy_nonoverlapping(chunk.as_ptr(), buf.cast::<u8>(), n);
                }
                state.pos.store(start_pos + n as u64, Ordering::SeqCst);
                return n as i64;
            }
        };
        let mut copied: usize = 0;
        let mut cur_pos = start_pos;

        while copied < to_read {
            if state.stopped() {
                state.source.try_wipe();
                return -1;
            }
            let page_idx = cur_pos / page_room;
            let in_page_off = (cur_pos % page_room) as usize;
            let want = to_read - copied;

            // Fast path: serve directly from the 2-page Zeroizing LRU cache
            // without disk I/O, AEAD decryption, or acquiring the container lock.
            let mut hit_bytes = 0usize;
            {
                let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(page) = cache.get(page_idx)
                    && in_page_off < page.len()
                {
                    let take = want.min(page.len() - in_page_off);
                    // SAFETY: `buf` has capacity at least `nbytes >= copied + take`.
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            page.as_ptr().add(in_page_off),
                            buf.cast::<u8>().add(copied),
                            take,
                        );
                    }
                    hit_bytes = take;
                }
            }
            if hit_bytes > 0 {
                copied += hit_bytes;
                cur_pos = cur_pos.saturating_add(hit_bytes as u64);
                continue;
            }

            // Cache miss: decrypt the entire aligned container page once so
            // subsequent 4-32 KiB reads from libmpv hit RAM directly.
            let page_start = page_idx.saturating_mul(page_room);
            let page_len = state.size.saturating_sub(page_start).min(page_room);
            if page_len == 0 {
                break;
            }
            let read = with_cancel(&state.cancelled, || {
                (state.session).container_read_range(&state.id, page_start, page_len)
            });
            let decrypted = match read {
                Ok(bytes) => bytes,
                Err(e) => {
                    state.note_failed(&e);
                    return -1;
                }
            };
            if state.stopped() {
                return -1;
            }
            if in_page_off >= decrypted.len() {
                break;
            }
            let take = want.min(decrypted.len() - in_page_off);
            // SAFETY: `buf` has capacity at least `nbytes >= copied + take`.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    decrypted.as_ptr().add(in_page_off),
                    buf.cast::<u8>().add(copied),
                    take,
                );
            }
            {
                let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.insert(page_idx, decrypted);
            }
            copied += take;
            cur_pos = cur_pos.saturating_add(take as u64);
        }

        state.pos.store(cur_pos, Ordering::SeqCst);
        copied as i64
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
        if state.stopped() {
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
        if state.stopped() {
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
        // Best-effort non-blocking wipe of cached plaintext pages; `close_fn`
        // guarantees full zeroization when the stream drops.
        state.source.try_wipe();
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
    use crate::api::{PyxisHandle, create_app};
    use pyxis_disc::testkit::{DvdCell, IsoBuilder, dvd_title_set};
    use std::ffi::CString;
    use std::fs;

    fn unlocked_test_app(
        page_size: u32,
        pages: u32,
    ) -> (
        tempfile::TempDir,
        tempfile::TempDir,
        tempfile::TempDir,
        PyxisHandle,
    ) {
        let cfg = tempfile::tempdir().unwrap();
        let vault = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();
        let app = create_app(
            Some(cfg.path().to_string_lossy().into_owned()),
            Some(cfg.path().to_string_lossy().into_owned()),
        );
        app.open_test_vault(vault.path(), page_size, pages);
        (cfg, vault, src, app)
    }

    fn import_file(app: &PyxisHandle, dir: &std::path::Path, name: &str, bytes: &[u8]) -> String {
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        app.on_drag_drop("drop".into(), vec![path.to_string_lossy().into_owned()]);
        let added = app
            .import_dropped(String::new(), Some(false), None)
            .unwrap();
        assert_eq!(added.added, 1);
        app.list_entries()
            .unwrap()
            .entries
            .into_iter()
            .find(|e| e.name == name)
            .unwrap()
            .id
    }

    fn empty_info() -> MpvStreamCbInfo {
        MpvStreamCbInfo {
            cookie: std::ptr::null_mut(),
            read_fn: None,
            seek_fn: None,
            size_fn: None,
            close_fn: None,
            cancel_fn: None,
        }
    }

    #[test]
    fn uri_parser_is_strict() {
        let hex = "0123456789abcdef0123456789abcdef";
        assert!(parse_pyxis_video_uri(&format!("pyxis://{hex}")).is_some());
        assert!(parse_pyxis_video_uri(&format!("pyxis://{hex}?t=1")).is_some());
        assert!(parse_pyxis_video_uri(&format!("http://{hex}")).is_none());
        assert!(parse_pyxis_video_uri(&format!("pyxis://{hex}/extra")).is_none());
        assert!(parse_pyxis_video_uri("pyxis://../etc/passwd").is_none());
        assert!(parse_pyxis_video_uri(&format!("pyxis://{}", hex.to_uppercase())).is_none());

        let disc = |tail: &str| parse_disc_video_uri(&format!("pyxis://disc/{tail}")).map(|d| d.1);
        assert_eq!(disc(&format!("{hex}/12")), Some(DiscVideoItem::Member(12)));
        assert_eq!(disc(&format!("{hex}/t0")), Some(DiscVideoItem::Title(0)));
        for bad in [
            hex.to_owned(),
            format!("{hex}/"),
            format!("{hex}/t"),
            format!("{hex}/-1"),
            format!("{hex}/+1"),
            format!("{hex}/1/2"),
            format!("{hex}/99999999999999999999999"),
            format!("{}/1", hex.to_uppercase()),
            format!("{}/1", &hex[1..]),
            "/1".to_owned(),
        ] {
            assert_eq!(disc(&bad), None, "{bad}");
        }
        assert!(parse_disc_video_uri(&format!("pyxis://{hex}/1")).is_none());
        assert!(parse_pyxis_video_uri(&format!("pyxis://disc/{hex}/1")).is_none());
    }

    /// Reads a whole stream through the callbacks, in `step`-byte reads.
    ///
    /// # Safety
    /// `info` must come from a successful `pyxis_open_fn` and not be closed.
    unsafe fn read_stream(info: &MpvStreamCbInfo, step: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; step];
        loop {
            // SAFETY: the caller vouches for `info`; `buf` holds `step` bytes.
            let n = unsafe {
                (info.read_fn.unwrap())(info.cookie, buf.as_mut_ptr() as *mut c_char, step as u64)
            };
            assert!(n >= 0, "read failed");
            if n == 0 {
                return out;
            }
            out.extend_from_slice(&buf[..n as usize]);
        }
    }

    #[test]
    fn disc_videos_stream_from_inside_the_iso_and_stop_on_lock() {
        let (_cfg, _vault, src, app) = unlocked_test_app(4096, 512);
        let clip: Vec<u8> = (0..100_000).map(|i| ((i * 31) % 251) as u8).collect();
        let cells = vec![DvdCell {
            start: 90_000,
            units: 12,
            angles: 1,
        }];
        let (ifo, vob) = dvd_title_set(&[cells], false);
        let mut iso = IsoBuilder::new("FILM");
        iso.file("CLIP.MP4", &clip);
        iso.file("NOTES.TXT", b"not a video");
        iso.file("VIDEO_TS/VTS_01_0.IFO", &ifo);
        iso.file("VIDEO_TS/VTS_01_1.VOB", &vob);
        let entry_id = import_file(&app, src.path(), "film.iso", &iso.build().bytes);
        let info = app.inspect_disc(entry_id.clone()).unwrap();
        let dvd = info.dvd.expect("a DVD-Video disc");
        assert_eq!((dvd.titles.len(), dvd.copy_protected), (1, false));
        assert_eq!((dvd.titles[0].seconds, dvd.titles[0].chapters), (6, 1));
        let member = |name: &str| {
            let found = info.root.children.iter().find(|m| m.name == name);
            found.unwrap().index
        };

        let reg_ptr = app.mpv_registry_id() as usize as *mut c_void;
        let open = |item: String| {
            let uri = CString::new(format!("pyxis://disc/{}/{item}", info.token)).unwrap();
            let mut info = empty_info();
            // SAFETY: valid pointers for the open callback.
            let rc = unsafe { pyxis_open_fn(reg_ptr, uri.as_ptr() as *mut c_char, &mut info) };
            (rc, info)
        };

        // SAFETY: exercising our own C ABI callbacks with valid pointers.
        unsafe {
            for (item, want) in [
                (member("CLIP.MP4").to_string(), &clip),
                ("t0".to_owned(), &vob),
            ] {
                let (rc, stream) = open(item);
                assert_eq!(rc, MPV_ERROR_SUCCESS);
                let cookie = stream.cookie;
                assert_eq!((stream.size_fn.unwrap())(cookie), want.len() as i64);
                assert!(read_stream(&stream, 5000) == **want);
                assert_eq!((stream.seek_fn.unwrap())(cookie, 12_345), 12_345);
                assert!(read_stream(&stream, 300_000) == want[12_345..]);
                (stream.close_fn.unwrap())(cookie);
            }

            // Anything that is not a video of this disc is refused.
            for item in [member("NOTES.TXT").to_string(), "t1".into(), "9999".into()] {
                assert_eq!(open(item).0, MPV_ERROR_LOADING_FAILED);
                assert_eq!(
                    app.video_problem(entry_id.clone()).unwrap().as_deref(),
                    Some("unsupported")
                );
            }

            // Lock cuts an open stream and drops the disc.
            let (rc, stream) = open("t0".into());
            assert_eq!(rc, MPV_ERROR_SUCCESS);
            assert_eq!(app.video_problem(entry_id.clone()).unwrap(), None);
            let mut buf = [0u8; 64];
            let read = stream.read_fn.unwrap();
            assert_eq!(read(stream.cookie, buf.as_mut_ptr() as *mut c_char, 64), 64);
            app.lock();
            assert_eq!(read(stream.cookie, buf.as_mut_ptr() as *mut c_char, 64), -1);
            (stream.cancel_fn.unwrap())(stream.cookie);
            (stream.close_fn.unwrap())(stream.cookie);
            assert_eq!(open("t0".into()).0, MPV_ERROR_LOADING_FAILED);
        }
        app.shutdown();
    }

    #[test]
    fn stream_callbacks_decrypt_seek_cancel_and_stop_on_lock() {
        let (_cfg, _vault, src, app) = unlocked_test_app(4096, 64);

        // Create a deterministic 32 KiB fake MP4 file (crosses multiple container pages).
        let payload: Vec<u8> = (0..(32 * 1024)).map(|i| ((i * 31) % 251) as u8).collect();
        let entry_id = import_file(&app, src.path(), "clip.mp4", &payload);
        let uri = CString::new(format!("pyxis://{entry_id}")).unwrap();

        let mut info = empty_info();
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

            // Negative & out-of-bounds seeks are refused without moving position.
            assert_eq!(seek_fn(info.cookie, -1), i64::from(MPV_ERROR_GENERIC));
            assert_eq!(seek_fn(info.cookie, i64::MIN), i64::from(MPV_ERROR_GENERIC));
            assert_eq!(
                seek_fn(info.cookie, payload.len() as i64 + 1),
                i64::from(MPV_ERROR_GENERIC)
            );

            // Seek to end returns 0 (EOF).
            assert_eq!(
                seek_fn(info.cookie, payload.len() as i64),
                payload.len() as i64
            );
            assert_eq!(read_fn(info.cookie, mid.as_mut_ptr() as *mut c_char, 16), 0);

            // Seek back, then lock the vault -> read/seek/size MUST fail immediately!
            assert_eq!(seek_fn(info.cookie, 100), 100);
            app.lock();
            assert_eq!(
                read_fn(info.cookie, mid.as_mut_ptr() as *mut c_char, 16),
                -1
            );
            assert!(seek_fn(info.cookie, 0) < 0);
            assert!(size_fn(info.cookie) < 0);

            cancel_fn(info.cookie);
            close_fn(info.cookie);

            // Opening while locked MUST fail.
            let mut locked_info = empty_info();
            assert_eq!(
                pyxis_open_fn(reg_ptr, uri.as_ptr() as *mut c_char, &mut locked_info),
                MPV_ERROR_LOADING_FAILED
            );
        }

        app.shutdown();
    }

    #[test]
    fn non_video_entry_is_refused() {
        let (_cfg, _vault, src, app) = unlocked_test_app(4096, 16);
        let entry_id = import_file(&app, src.path(), "notes.txt", b"not a video");
        let uri = CString::new(format!("pyxis://{entry_id}")).unwrap();
        let mut info = empty_info();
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
        let (_cfg, _vault, src, app) = unlocked_test_app(4096, 64);

        let payload = minimal_valid_avi(24 * 1024);
        let entry_id = import_file(&app, src.path(), "retro.avi", &payload);
        let uri = CString::new(format!("pyxis://{entry_id}")).unwrap();
        let mut info = empty_info();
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
    fn a_playlist_with_a_media_name_is_refused() {
        let (_cfg, _vault, src, app) = unlocked_test_app(4096, 32);

        // libmpv would open what the playlist names, so it gets nothing of it.
        let fake = b"#EXTM3U\n#EXTINF:10,\nhttps://evil.example/exfil\n".repeat(4);
        for (name, problem) in [
            ("spoofed.avi", "invalid-avi"),
            ("spoofed.mp4", "not-media"),
            ("spoofed.mkv", "not-media"),
            ("spoofed.mp3", "not-media"),
        ] {
            let entry_id = import_file(&app, src.path(), name, &fake);
            let uri = CString::new(format!("pyxis://{entry_id}")).unwrap();
            let mut info = empty_info();
            let reg_ptr = app.mpv_registry_id() as usize as *mut c_void;

            // SAFETY: Valid pointers for open callback test.
            let rc = unsafe { pyxis_open_fn(reg_ptr, uri.as_ptr() as *mut c_char, &mut info) };
            assert_eq!(rc, MPV_ERROR_LOADING_FAILED, "{name}");
            assert!(info.cookie.is_null(), "{name}");
            let noted = app.video_problem(entry_id).unwrap();
            assert_eq!(noted.as_deref(), Some(problem), "{name}");
        }

        app.shutdown();
    }

    #[test]
    fn c_abi_null_pointers_non_utf8_and_attach_protocol_guards() {
        // attach_protocol rejects zero handle / zero fn pointer.
        assert_eq!(
            attach_protocol(1, 0, 1234).unwrap_err().code,
            "invalid-input"
        );
        assert_eq!(
            attach_protocol(1, 1234, 0).unwrap_err().code,
            "invalid-input"
        );

        // Stub C callbacks for attach_protocol return codes.
        unsafe extern "C" fn stub_ok(
            _h: *mut c_void,
            _proto: *const c_char,
            _ud: *mut c_void,
            _open: MpvStreamCbOpenRoFn,
        ) -> c_int {
            MPV_ERROR_SUCCESS
        }
        unsafe extern "C" fn stub_already(
            _h: *mut c_void,
            _proto: *const c_char,
            _ud: *mut c_void,
            _open: MpvStreamCbOpenRoFn,
        ) -> c_int {
            MPV_ERROR_INVALID_PARAMETER
        }
        unsafe extern "C" fn stub_fail(
            _h: *mut c_void,
            _proto: *const c_char,
            _ud: *mut c_void,
            _open: MpvStreamCbOpenRoFn,
        ) -> c_int {
            MPV_ERROR_GENERIC
        }
        assert!(attach_protocol(1, 1, stub_ok as *const () as usize as u64).is_ok());
        assert!(attach_protocol(1, 1, stub_already as *const () as usize as u64).is_ok());
        assert_eq!(
            attach_protocol(1, 1, stub_fail as *const () as usize as u64)
                .unwrap_err()
                .code,
            "other"
        );

        // Null pointer guards across all 6 C callbacks must never crash or UB.
        let mut info = empty_info();
        let mut byte = 0i8;
        unsafe {
            assert_eq!(
                pyxis_open_fn(std::ptr::null_mut(), std::ptr::null_mut(), &mut info),
                MPV_ERROR_LOADING_FAILED
            );
            let uri = CString::new("pyxis://0123456789abcdef0123456789abcdef").unwrap();
            assert_eq!(
                pyxis_open_fn(
                    std::ptr::null_mut(),
                    uri.as_ptr() as *mut c_char,
                    std::ptr::null_mut()
                ),
                MPV_ERROR_LOADING_FAILED
            );
            // Non-UTF-8 URI bytes.
            let bad_utf8: [c_char; 3] = [0xFFu8 as c_char, 0xFEu8 as c_char, 0];
            assert_eq!(
                pyxis_open_fn(
                    std::ptr::dangling_mut::<c_void>(),
                    bad_utf8.as_ptr() as *mut c_char,
                    &mut info
                ),
                MPV_ERROR_LOADING_FAILED
            );
            assert_eq!(pyxis_read_fn(std::ptr::null_mut(), &mut byte, 1), -1);
            assert_eq!(
                pyxis_read_fn(std::ptr::dangling_mut::<c_void>(), std::ptr::null_mut(), 1),
                -1
            );
            assert_eq!(
                pyxis_seek_fn(std::ptr::null_mut(), 0),
                i64::from(MPV_ERROR_GENERIC)
            );
            assert_eq!(
                pyxis_size_fn(std::ptr::null_mut()),
                i64::from(MPV_ERROR_GENERIC)
            );
            pyxis_cancel_fn(std::ptr::null_mut());
            pyxis_close_fn(std::ptr::null_mut());
        }
    }

    #[test]
    fn cancel_read_clamping_tamper_and_use_after_drop_are_safe() {
        let (_cfg, vault, src, app) = unlocked_test_app(4096, 128);
        // 300 KiB > MAX_STREAM_READ (256 KiB) to verify per-call read clamping.
        let payload: Vec<u8> = (0..(300 * 1024))
            .map(|i| ((i * 17 + 3) % 251) as u8)
            .collect();
        let entry_id = import_file(&app, src.path(), "big.mp4", &payload);
        let uri = CString::new(format!("pyxis://{entry_id}")).unwrap();
        let reg_id = app.mpv_registry_id();
        let reg_ptr = reg_id as usize as *mut c_void;

        let mut info = empty_info();
        unsafe {
            assert_eq!(
                pyxis_open_fn(reg_ptr, uri.as_ptr() as *mut c_char, &mut info),
                MPV_ERROR_SUCCESS
            );
            let read_fn = info.read_fn.unwrap();
            let seek_fn = info.seek_fn.unwrap();
            let size_fn = info.size_fn.unwrap();
            let cancel_fn = info.cancel_fn.unwrap();
            let close_fn = info.close_fn.unwrap();

            // Requesting 300 KiB must be clamped to MAX_STREAM_READ (256 KiB).
            let mut big_buf = vec![0u8; 300 * 1024];
            let got = read_fn(
                info.cookie,
                big_buf.as_mut_ptr() as *mut c_char,
                big_buf.len() as u64,
            );
            assert_eq!(got, MAX_STREAM_READ as i64);
            assert_eq!(
                &big_buf[..MAX_STREAM_READ as usize],
                &payload[..MAX_STREAM_READ as usize]
            );

            // Active cancel cuts off read, seek, and size immediately.
            cancel_fn(info.cookie);
            assert_eq!(
                read_fn(info.cookie, big_buf.as_mut_ptr() as *mut c_char, 16),
                -1
            );
            assert!(seek_fn(info.cookie, 0) < 0);
            assert!(size_fn(info.cookie) < 0);
            close_fn(info.cookie);

            // Open a fresh stream, tamper with vault.pxc data region on disk, and verify
            // read_fn fails with -1 and records video_problem == Some("damaged").
            let mut info2 = empty_info();
            assert_eq!(
                pyxis_open_fn(reg_ptr, uri.as_ptr() as *mut c_char, &mut info2),
                MPV_ERROR_SUCCESS
            );
            let pxc_path = vault.path().join(store::CONTAINER_FILE);
            let mut pxc = fs::read(&pxc_path).unwrap();
            // Flip bits across data pages (past the 2 superblocks at 0..8192).
            for b in pxc.iter_mut().skip(8192).step_by(4096) {
                *b ^= 0xFF;
            }
            fs::write(&pxc_path, &pxc).unwrap();

            let mut buf = vec![0u8; 4096];
            let rc = (info2.read_fn.unwrap())(
                info2.cookie,
                buf.as_mut_ptr() as *mut c_char,
                buf.len() as u64,
            );
            assert_eq!(rc, -1);
            assert_eq!(
                app.video_problem(entry_id).unwrap().as_deref(),
                Some("damaged")
            );
            (info2.close_fn.unwrap())(info2.cookie);
        }

        // Drop PyxisHandle -> subsequent pyxis_open_fn with stale reg_ptr must fail safely.
        drop(app);
        let mut after_drop = empty_info();
        unsafe {
            assert_eq!(
                pyxis_open_fn(reg_ptr, uri.as_ptr() as *mut c_char, &mut after_drop),
                MPV_ERROR_LOADING_FAILED
            );
            assert!(after_drop.cookie.is_null());
        }
    }

    #[test]
    fn page_cache_serves_small_reads_and_evicts_lru() {
        let mut cache = StreamPageCache::new();
        cache.insert(0, Zeroizing::new(vec![10, 11]));
        cache.insert(1, Zeroizing::new(vec![20, 21]));
        // Touch page 0 so page 1 becomes LRU.
        assert_eq!(cache.get(0), Some(&[10, 11][..]));
        // Inserting page 2 must evict page 1 (LRU), keeping pages 0 and 2.
        cache.insert(2, Zeroizing::new(vec![30, 31]));
        assert_eq!(cache.get(1), None);
        assert_eq!(cache.get(0), Some(&[10, 11][..]));
        assert_eq!(cache.get(2), Some(&[30, 31][..]));
        cache.clear();
        assert_eq!(cache.get(0), None);
        assert_eq!(cache.get(2), None);
    }

    #[test]
    fn audio_entry_streams_through_pyxis_protocol_and_stops_on_lock() {
        let (_cfg, _vault, src, app) = unlocked_test_app(4096, 16);
        let payload: Vec<u8> = (0..12_000usize).map(|i| (i * 13 % 251) as u8).collect();
        let entry_id = import_file(&app, src.path(), "track.flac", &payload);
        let uri = CString::new(format!("pyxis://{entry_id}")).unwrap();
        let mut info = empty_info();
        let reg_ptr = app.mpv_registry_id() as usize as *mut c_void;

        // SAFETY: Valid C ABI pointers for our own stream callback test.
        unsafe {
            assert_eq!(
                pyxis_open_fn(reg_ptr, uri.as_ptr() as *mut c_char, &mut info),
                MPV_ERROR_SUCCESS
            );
            assert!(!info.cookie.is_null());
            assert_eq!((info.size_fn.unwrap())(info.cookie), payload.len() as i64);

            let mut buf = vec![0u8; 2048];
            let n = (info.read_fn.unwrap())(
                info.cookie,
                buf.as_mut_ptr() as *mut c_char,
                buf.len() as u64,
            );
            assert_eq!(n, 2048);
            assert_eq!(&buf[..], &payload[..2048]);

            app.lock();
            let after_lock =
                (info.read_fn.unwrap())(info.cookie, buf.as_mut_ptr() as *mut c_char, 64);
            assert_eq!(after_lock, -1);
            (info.close_fn.unwrap())(info.cookie);
        }
        app.shutdown();
    }
}
