//! Showing pictures from the vault without ever writing them to disk.
//!
//! The web page can't read our encrypted files, and we don't want to decrypt
//! into a temporary file (temp files survive crashes, get backed up, indexed,
//! and are hard to wipe). Instead we register a small private "web server"
//! inside the app: a **custom URI scheme** called `pyxis`. When the page shows
//! `<img src="pyxis://localhost/thumb/3fa9...">`, the webview asks *us* for that
//! URL, we decrypt the entry in memory and hand back the bytes.
//!
//! URLs we answer:
//! ```text
//! /full/<id>    the original image file, decrypted in memory
//! /thumb/<id>   a small JPEG/PNG preview (max 256x256), cached in RAM;
//!               image previews are also stored in the entry's thumbnail
//!               pages after the first generation; for videos, the sealed
//!               preview lives in those same container pages
//! ```
//!
//! This module has no Tauri code in it, so it can be unit-tested directly:
//! `serve()` takes a session and a path and returns a plain `Reply`.
//! `lib.rs` turns that into a real HTTP response.
//!
//! Security choices (each one is called out again where it happens):
//! * ids go through the strict hex parser, so `/full/../../x` is just a 400;
//! * nothing is served while the vault is locked (401);
//! * only a whitelist of raster image types is served, and **never SVG**:
//!   an SVG file is really an XML document that can contain `<script>`;
//! * size caps: a 100 MiB limit on files we decrypt into memory, and decoder
//!   limits against "decompression bombs" (a tiny file that claims to be a
//!   60000x60000 image would otherwise need ~14 GB of RAM to decode);
//! * `Cache-Control: no-store` asks the webview not to keep a copy on disk.

use crate::{AppError, Session};
use image::{DynamicImage, ImageDecoder, ImageReader, Limits, codecs::jpeg::JpegEncoder};
use pyxis_core::problem::Problem;
use pyxis_core::store;
use pyxis_core::vault::EntryId;
use std::collections::{HashMap, VecDeque};
use std::io::Cursor;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use zeroize::Zeroizing;

/// Biggest file we are willing to decrypt into memory for viewing.
pub const MAX_FULL_BYTES: u64 = 100 * 1024 * 1024;
/// Thumbnails fit inside this box (aspect ratio is kept).
pub const THUMB_SIZE: u32 = 256;
/// Decoder limits against decompression bombs.
const MAX_DIMENSION: u32 = 20_000;
const MAX_DECODE_ALLOC: u64 = 512 * 1024 * 1024;
/// The device decodes a picture in full, whatever size is shown, and an app
/// that runs out of memory is gone. This many need 512 MiB.
const MAX_DEVICE_PIXELS: u64 = 128 * 1024 * 1024;
/// A picture with more pixels than this waits for its turn (about 72 MiB when
/// it is decoded).
const LARGE_IMAGE_PIXELS: u64 = 24_000_000;

/// Held while something large is decoded for a preview: one at a time, so
/// that a folder of huge photos or PDFs does not take the memory of a phone.
pub(crate) fn large_decode() -> std::sync::MutexGuard<'static, ()> {
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    crate::guard(&TURN)
}
/// How much RAM the thumbnail cache may use before it forgets old entries.
pub const THUMB_CACHE_BYTES: usize = 48 * 1024 * 1024;

// ---- What kind of file is this? --------------------------------------------

/// The lowercase extension of the *last* path part ("Trip/IMG.JPG" -> "jpg").
/// Shared with `video.rs`, so images and videos are recognised the same way.
pub fn extension(name: &str) -> Option<String> {
    let last = name.rsplit('/').next()?;
    let (stem, ext) = last.rsplit_once('.')?;
    // ".jpg" alone is a hidden file called ".jpg", not a JPEG without a name.
    if stem.is_empty() {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

/// The image types we serve, with their MIME type. This list is the *only*
/// way something gets served as an image. Note what's missing: `svg`.
pub fn image_mime(name: &str) -> Option<&'static str> {
    Some(match extension(name)?.as_str() {
        "jpg" | "jpeg" | "jfif" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        // See `is_for_the_device`.
        "avif" => "image/avif",
        "heic" => "image/heic",
        "heif" => "image/heif",
        _ => return None,
    })
}

/// Whether this device decodes HEIC pictures with the `ffmpeg` of the system.
/// On Android, the OS `ImageDecoder` handles them natively.
const HEIC_WITH_FFMPEG: bool = cfg!(not(any(target_os = "android", target_os = "ios")));

/// Whether Pyxis has no decoder for this type, and hands it to the one of the
/// device: Android has one for HEIC since version 9 and for AVIF since 12.
/// The app makes the previews then, with `AppService::save_picture_thumb`. On a
/// computer `ffmpeg` decodes HEIC, and nothing does AVIF.
fn is_for_the_device(mime: &str) -> bool {
    match mime {
        "image/avif" => true,
        "image/heic" | "image/heif" => !HEIC_WITH_FFMPEG,
        _ => false,
    }
}

/// "image", "video", "audio", "archive", "disc", "pdf", "text" or "other". Rust decides
/// this so the UI and backend never disagree about how a file should be opened.
pub fn kind_of(name: &str) -> &'static str {
    if image_mime(name).is_some() {
        return "image";
    }
    match extension(name).as_deref() {
        Some(
            "mp4" | "m4v" | "webm" | "mov" | "mkv" | "avi" | "ogv" | "vob" | "vro" | "mpg" | "mpeg"
            | "m2v" | "m2ts" | "mts" | "wmv" | "asf",
        ) => "video",
        Some("mp3" | "flac" | "ogg" | "opus" | "wav" | "m4a" | "aac" | "wma") => "audio",
        Some("zip" | "7z" | "rar") => "archive",
        Some("iso") => "disc",
        Some("pdf") => "pdf",
        Some(
            "txt" | "md" | "markdown" | "json" | "yaml" | "yml" | "toml" | "csv" | "tsv" | "ini"
            | "cfg" | "conf" | "log" | "xml" | "html" | "htm" | "css" | "js" | "ts" | "jsx" | "tsx"
            | "dart" | "rs" | "py" | "sh" | "bash" | "zsh" | "c" | "h" | "cpp" | "hpp" | "java"
            | "kt" | "go" | "sql" | "env" | "gitignore",
        ) => "text",
        _ => "other",
    }
}

// ---- Thumbnails --------------------------------------------------------------

/// A finished thumbnail (already encoded as JPEG or PNG).
#[derive(Clone)]
pub struct Thumb {
    pub bytes: Arc<Zeroizing<Vec<u8>>>,
    pub mime: &'static str,
}

impl Thumb {
    pub fn new(bytes: Vec<u8>, mime: &'static str) -> Self {
        Self {
            bytes: Arc::new(Zeroizing::new(bytes)),
            mime,
        }
    }

    pub fn from_zeroizing(bytes: Zeroizing<Vec<u8>>, mime: &'static str) -> Self {
        Self {
            bytes: Arc::new(bytes),
            mime,
        }
    }
}

/// Decodes an image (in memory) and makes a small preview of it. `stop` cancels
/// desktop HEIC decoding early (e.g. on Lock).
///
/// Returns an error string if the format isn't supported (e.g. AVIF), the file
/// is damaged, or the image breaks our size limits.
pub fn make_thumbnail(data: &[u8], stop: &dyn Fn() -> bool) -> Result<Thumb, String> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if crate::heic::is_heic(data) {
        if crate::platform::detect_pyxis_os() {
            return Err("not on pyxisOS".into());
        }
        let ffmpeg = crate::vidthumb::find_ffmpeg().ok_or("there is no ffmpeg")?;
        let rgb = crate::heic::decode(&ffmpeg, data, THUMB_SIZE, stop)?;
        let mut bytes = Zeroizing::new(Vec::new());
        JpegEncoder::new_with_quality(&mut *bytes, 85)
            .encode_image(&rgb)
            .map_err(|e| e.to_string())?;
        return Ok(Thumb::from_zeroizing(bytes, "image/jpeg"));
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let _ = stop;

    // Look at the first bytes to find the real format; the extension was
    // already checked against our whitelist before we got here.
    let mut reader = ImageReader::new(Cursor::new(data))
        .with_guessed_format()
        .map_err(|e| e.to_string())?;

    // `Limits` is marked `#[non_exhaustive]`, so we can't build it with
    // `Limits { .. }`; we start from the defaults and change fields instead.
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_DIMENSION);
    limits.max_image_height = Some(MAX_DIMENSION);
    limits.max_alloc = Some(MAX_DECODE_ALLOC);
    reader.limits(limits);

    let mut decoder = reader.into_decoder().map_err(|e| e.to_string())?;
    // Phones store photos sideways plus an EXIF "rotate me" tag. Browsers
    // honour the tag when showing the full image, so our thumbnail must too,
    // or the preview and the real picture would point different ways.
    let orientation = decoder
        .orientation()
        .unwrap_or(image::metadata::Orientation::NoTransforms);
    let (width, height) = decoder.dimensions();
    let is_large = u64::from(width) * u64::from(height) > LARGE_IMAGE_PIXELS;
    let turn = is_large.then(large_decode);
    let img = DynamicImage::from_decoder(decoder).map_err(|e| e.to_string())?;

    // Downscale BEFORE applying orientation so rotating/flipping runs over the
    // small <= 256px thumbnail instead of copying/rotating the full-res buffer.
    // `thumbnail` preserves aspect ratio symmetrically within THUMB_SIZE x THUMB_SIZE.
    let mut small = if img.width() <= THUMB_SIZE && img.height() <= THUMB_SIZE {
        img
    } else {
        img.thumbnail(THUMB_SIZE, THUMB_SIZE)
        // the big decoded `img` is dropped (freed) right here
    };
    drop(turn);
    small.apply_orientation(orientation);

    let mut bytes = Zeroizing::new(Vec::new());
    if small.color().has_alpha() {
        // PNG keeps transparency; JPEG can't.
        small
            .write_to(&mut Cursor::new(&mut *bytes), image::ImageFormat::Png)
            .map_err(|e| e.to_string())?;
        Ok(Thumb::from_zeroizing(bytes, "image/png"))
    } else {
        match &small {
            DynamicImage::ImageRgb8(rgb) => {
                JpegEncoder::new_with_quality(&mut *bytes, 85)
                    .encode_image(rgb)
                    .map_err(|e| e.to_string())?;
            }
            _ => {
                let rgb = small.to_rgb8();
                JpegEncoder::new_with_quality(&mut *bytes, 85)
                    .encode_image(&rgb)
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(Thumb::from_zeroizing(bytes, "image/jpeg"))
    }
}

/// Ensures a submitted video frame or picture preview fits within `pyxis_core`'s
/// sealed thumbnail constraints (`<= THUMB_MAX_IMAGE` bytes, JPEG or WebP).
///
/// Small valid JPEG/WebP thumbnails pass straight through untouched. Full-res
/// screenshots (e.g. 1080p/4K captures from `libmpv`) are decoded under bomb
/// limits and downscaled in memory to a compact JPEG (max 320 px longest edge).
pub fn fit_video_thumbnail(bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    if pyxis_core::thumbs::classify_image(&bytes).is_ok() {
        return Ok(bytes);
    }
    if bytes.is_empty() {
        return Err("thumbnail refused (empty image)".into());
    }
    if (bytes.len() as u64) > MAX_FULL_BYTES {
        return Err("thumbnail refused (image too large)".into());
    }
    let mut reader = ImageReader::new(Cursor::new(&bytes))
        .with_guessed_format()
        .map_err(|e| format!("thumbnail refused ({e})"))?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_DIMENSION);
    limits.max_image_height = Some(MAX_DIMENSION);
    limits.max_alloc = Some(MAX_DECODE_ALLOC);
    reader.limits(limits);
    let img = reader
        .decode()
        .map_err(|e| format!("thumbnail refused ({e})"))?;

    small_jpeg(&if img.width() <= 320 && img.height() <= 320 {
        img.to_rgb8()
    } else {
        img.thumbnail(320, 320).to_rgb8()
    })
}

/// Decodes a fitted thumbnail under bomb limits and returns `true` only if it
/// is a valid, non-empty, non-black image.
pub(crate) fn is_valid_non_blank_thumb(bytes: &[u8]) -> bool {
    if pyxis_core::thumbs::classify_image(bytes).is_err() {
        return false;
    }
    let Ok(mut reader) = ImageReader::new(Cursor::new(bytes)).with_guessed_format() else {
        return false;
    };
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_DIMENSION);
    limits.max_image_height = Some(MAX_DIMENSION);
    limits.max_alloc = Some(MAX_DECODE_ALLOC);
    reader.limits(limits);
    let Ok(img) = reader.decode() else {
        return false;
    };
    let rgb = img.to_rgb8();
    rgb.width() > 0 && rgb.height() > 0 && !crate::video::is_nearly_black(rgb.as_raw(), 3)
}

/// A JPEG of `picture`, which has at most 320 x 320 pixels, that is short enough
/// to be a preview.
pub(crate) fn small_jpeg(picture: &image::RgbImage) -> Result<Vec<u8>, String> {
    for (max_side, quality) in [(320u32, 82u8), (320, 68), (256, 65), (192, 55)] {
        let smaller = (picture.width().max(picture.height()) > max_side).then(|| {
            DynamicImage::from(picture.clone())
                .thumbnail(max_side, max_side)
                .to_rgb8()
        });
        let mut out = Vec::new();
        JpegEncoder::new_with_quality(&mut out, quality)
            .encode_image(smaller.as_ref().unwrap_or(picture))
            .map_err(|e| format!("thumbnail refused ({e})"))?;
        if pyxis_core::thumbs::classify_image(&out).is_ok() {
            return Ok(out);
        }
    }
    Err("thumbnail refused (image too large)".into())
}

struct CacheSlot {
    thumb: Thumb,
    stamp: u64,
}

/// A tiny in-memory cache of thumbnails with a byte budget.
///
/// "LRU" = least recently used: when it's full, the thumbnail nobody has
/// looked at for the longest time is dropped first. It lives inside the
/// `Session`, so locking the vault drops the whole cache, and `Zeroizing`
/// overwrites each thumbnail's bytes when it's dropped.
pub struct ThumbCache {
    items: HashMap<EntryId, CacheSlot>,
    /// `(id, stamp)` queue, oldest first. Stale entries whose `stamp` no longer
    /// matches `items[&id].stamp` are skipped lazily on eviction (`O(1)` touch/remove).
    order: VecDeque<(EntryId, u64)>,
    clock: u64,
    bytes: usize,
    budget: usize,
}

impl ThumbCache {
    pub fn new(budget: usize) -> Self {
        ThumbCache {
            items: HashMap::new(),
            order: VecDeque::new(),
            clock: 0,
            bytes: 0,
            budget,
        }
    }

    /// Returns a (wiped-on-drop) copy of the cached thumbnail and marks it
    /// as recently used.
    pub fn get(&mut self, id: &EntryId) -> Option<(Zeroizing<Vec<u8>>, &'static str)> {
        let slot = self.items.get_mut(id)?;
        self.clock = self.clock.wrapping_add(1);
        slot.stamp = self.clock;
        let stamp = slot.stamp;
        let out = (
            Zeroizing::new(slot.thumb.bytes.as_slice().to_vec()),
            slot.thumb.mime,
        );
        self.order.push_back((*id, stamp));
        self.maybe_compact_order();
        Some(out)
    }

    pub fn insert(&mut self, id: EntryId, thumb: Thumb) {
        let size = thumb.bytes.len();
        if size > self.budget {
            return; // would never fit
        }
        self.remove(&id);
        while self.bytes + size > self.budget {
            let Some((oldest, stamp)) = self.order.pop_front() else {
                break;
            };
            if let Some(current) = self.items.get(&oldest)
                && current.stamp == stamp
                && let Some(removed) = self.items.remove(&oldest)
            {
                self.bytes -= removed.thumb.bytes.len();
            }
        }
        self.clock = self.clock.wrapping_add(1);
        let stamp = self.clock;
        self.bytes += size;
        self.items.insert(id, CacheSlot { thumb, stamp });
        self.order.push_back((id, stamp));
        self.maybe_compact_order();
    }

    pub fn remove(&mut self, id: &EntryId) {
        if let Some(old) = self.items.remove(id) {
            self.bytes -= old.thumb.bytes.len();
        }
    }

    pub fn clear(&mut self) {
        self.items.clear();
        self.order.clear();
        self.clock = 0;
        self.bytes = 0;
    }

    fn maybe_compact_order(&mut self) {
        if self.order.len() <= self.items.len().saturating_mul(4).max(64) {
            return;
        }
        self.order
            .retain(|(id, stamp)| self.items.get(id).is_some_and(|slot| slot.stamp == *stamp));
    }

    #[cfg(test)]
    pub fn used_bytes(&self) -> usize {
        self.bytes
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

// ---- Limiting parallel work ------------------------------------------------

/// A counting semaphore: at most `n` holders at once, others wait their turn.
///
/// A grid of 200 thumbnails fires 200 requests at once. Without a limit we'd
/// decrypt and decode 200 images in parallel and memory would spike. With 3
/// "slots", only 3 images are in memory being decoded at any moment.
pub struct Semaphore {
    free: Mutex<usize>,
    wake: Condvar,
}

/// Holding one of these means you have a slot. Dropping it gives it back,
/// even if the code holding it returns early or panics.
pub struct Permit<'a>(&'a Semaphore);

impl Semaphore {
    pub fn new(slots: usize) -> Self {
        Semaphore {
            free: Mutex::new(slots),
            wake: Condvar::new(),
        }
    }

    pub fn acquire(&self) -> Permit<'_> {
        let mut free = self.free.lock().unwrap_or_else(|p| p.into_inner());
        // `wait` releases the lock while sleeping and re-takes it on wake-up.
        // We loop because a thread can wake up without a slot being free.
        while *free == 0 {
            free = self.wake.wait(free).unwrap_or_else(|p| p.into_inner());
        }
        *free -= 1;
        Permit(self)
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut free = self.0.free.lock().unwrap_or_else(|p| p.into_inner());
        *free += 1;
        self.0.wake.notify_one();
    }
}

// ---- Answering a request -----------------------------------------------------

/// A protocol answer, independent of Tauri's HTTP types.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub content_type: &'static str,
    /// The served bytes, wiped when the reply is dropped (`Zeroizing`):
    /// a full-resolution image can be up to 100 MiB of plaintext.
    pub body: Zeroizing<Vec<u8>>,
    /// Extra headers. Images don't need any; videos add `Content-Range` and
    /// `Accept-Ranges` (see `video.rs`). `Content-Type`, `Cache-Control` and
    /// `X-Content-Type-Options` are always added by `lib.rs`.
    pub headers: Vec<(&'static str, String)>,
}

impl Reply {
    pub fn ok(content_type: &'static str, body: Zeroizing<Vec<u8>>) -> Self {
        Reply {
            status: 200,
            content_type,
            body,
            headers: Vec::new(),
        }
    }

    /// Errors are short plain text. They never include file names or paths.
    pub fn error(status: u16, message: &str) -> Self {
        Reply {
            status,
            content_type: "text/plain; charset=utf-8",
            body: Zeroizing::new(message.as_bytes().to_vec()),
            headers: Vec::new(),
        }
    }

    /// Adds a header (builder style: `Reply::ok(..).with_header(..)`).
    pub fn with_header(mut self, name: &'static str, value: String) -> Self {
        self.headers.push((name, value));
        self
    }

    pub fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }
}

/// Which variant of an image the page asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Variant {
    Full,
    Thumb,
}

/// "/full/<id>" -> (Full, id). Anything else is `None`.
fn parse_path(path: &str) -> Option<(Variant, EntryId)> {
    let path = path.strip_prefix('/').unwrap_or(path);
    // The page cache-busts a just-saved video thumb with `?t=<ms>`.
    // `uri().path()` should already omit the query; strip it anyway so a
    // custom-scheme quirk cannot turn a good preview into a 400.
    let path = path.split_once('?').map_or(path, |(p, _)| p);
    let path = path.split_once('#').map_or(path, |(p, _)| p);
    let (variant, id_text) = path.split_once('/')?;
    let variant = match variant {
        "full" => Variant::Full,
        "thumb" => Variant::Thumb,
        _ => return None,
    };
    // The strict hex parser: exactly 32 lowercase hex digits, nothing else.
    Some((variant, store::from_hex(id_text)?))
}

/// Why a file could not be read. Only a file that is really damaged is called
/// that.
pub(crate) fn read_failed(session: &Session, e: &AppError) -> Reply {
    if session.closed.load(Ordering::SeqCst) {
        Reply::error(401, "the vault is locked")
    } else if e.code == Problem::Unreachable.code() {
        Reply::error(504, "the vault can't be reached")
    } else {
        Reply::error(422, "the file failed its integrity check")
    }
}

/// Handles one `pyxis://` request. `session` is `None` while the vault is locked.
pub fn serve(session: Option<&Session>, path: &str) -> Reply {
    let Some((variant, id)) = parse_path(path) else {
        return Reply::error(400, "bad request");
    };
    let Some(session) = session else {
        return Reply::error(401, "the vault is locked");
    };
    // A request that cloned the session before Lock was pressed still
    // holds this Arc. Don't decrypt (or hand out a cached preview) after
    // the vault is locked.
    if session.closed.load(Ordering::SeqCst) {
        return Reply::error(401, "the vault is locked");
    }

    // Cached thumbnails skip decryption entirely.
    if variant == Variant::Thumb {
        let cached = crate::guard(&session.thumbs).get(&id);
        if let Some((bytes, mime)) = cached {
            if session.closed.load(Ordering::SeqCst) {
                return Reply::error(401, "the vault is locked");
            }
            return Reply::ok(mime, bytes);
        }
    }

    serve_container(session, variant, &id)
}

fn serve_container(session: &Session, variant: Variant, id: &EntryId) -> Reply {
    let (name, size) = match session.container_meta(id) {
        Ok(meta) => meta,
        Err(e) if e.code == "not-found" => return Reply::error(404, "not found"),
        Err(e) => return read_failed(session, &e),
    };
    if variant == Variant::Thumb && kind_of(&name) == "video" {
        return serve_container_video_thumb(session, id);
    }
    if variant == Variant::Thumb && kind_of(&name) == "pdf" {
        return serve_container_pdf_thumb(session, id, size);
    }
    let Some(mime) = image_mime(&name) else {
        return Reply::error(415, "not a supported image type");
    };
    if size > MAX_FULL_BYTES {
        return Reply::error(413, "image is too large to show (over 100 MiB)");
    }
    if variant == Variant::Thumb
        && let Some(reply) = serve_stored_container_thumb(session, id)
    {
        return reply;
    }
    if variant == Variant::Thumb && size > session.max_preview_source(id) {
        return Reply::error(404, "no preview yet");
    }
    if variant == Variant::Thumb && is_for_the_device(mime) {
        return Reply::error(415, "the device has to make a preview of this image");
    }
    let data = match session.container_read(id) {
        Ok(data) => data,
        Err(e) => return read_failed(session, &e),
    };
    if session.closed.load(Ordering::SeqCst) {
        return Reply::error(401, "the vault is locked");
    }
    if is_for_the_device(mime) && crate::taken::heif_pixels(&data) > MAX_DEVICE_PIXELS {
        return Reply::error(413, "image has too many pixels to show");
    }
    match variant {
        // The 100 MiB full image passes straight through: zero extra
        // copies, wiped when the reply is dropped. On desktops, HEIC is decoded
        // via `ffmpeg` to a lossless BMP since Flutter has no desktop HEIC codec.
        Variant::Full => {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            if !is_for_the_device(mime) && crate::heic::is_heic(&data) {
                let bmp = match crate::heic::decode_for_viewer(&data, &|| {
                    session.closed.load(Ordering::SeqCst)
                }) {
                    Ok(bmp) => bmp,
                    Err(_) if session.closed.load(Ordering::SeqCst) => {
                        return Reply::error(401, "the vault is locked");
                    }
                    Err(_) => return Reply::error(415, "can't show this HEIC image"),
                };
                if session.closed.load(Ordering::SeqCst) {
                    return Reply::error(401, "the vault is locked");
                }
                return Reply::ok("image/bmp", bmp);
            }
            Reply::ok(mime, data)
        }
        Variant::Thumb => match make_thumbnail(&data, &|| session.closed.load(Ordering::SeqCst)) {
            Ok(thumb) => {
                let mut thumbs = crate::guard(&session.thumbs);
                if session.closed.load(Ordering::SeqCst) {
                    return Reply::error(401, "the vault is locked");
                }
                let reply = Reply::ok(thumb.mime, Zeroizing::new(thumb.bytes.as_slice().to_vec()));
                session.queue_container_image_thumb(*id, thumb.bytes.clone());
                thumbs.insert(*id, thumb);
                // `data` (the full-resolution source, up to 100 MiB) drops
                // here: wiped.
                reply
            }
            Err(_) => Reply::error(415, "can't make a preview of this image"),
        },
    }
}

/// Serve a thumbnail already stored on the entry, or `None` if we should
/// make one from the full image (missing or unreadable stored bytes).
fn serve_stored_container_thumb(session: &Session, id: &EntryId) -> Option<Reply> {
    match session.container_thumbnail(id) {
        Ok(Some(bytes)) => {
            let mime = stored_thumb_mime(&bytes);
            let thumb = Thumb::from_zeroizing(bytes, mime);
            let mut thumbs = crate::guard(&session.thumbs);
            if session.closed.load(Ordering::SeqCst) {
                return Some(Reply::error(401, "the vault is locked"));
            }
            let reply = Reply::ok(thumb.mime, Zeroizing::new(thumb.bytes.as_slice().to_vec()));
            thumbs.insert(*id, thumb);
            Some(reply)
        }
        Ok(None) => None,
        Err(e)
            if session.closed.load(Ordering::SeqCst) || e.code == Problem::Unreachable.code() =>
        {
            Some(read_failed(session, &e))
        }
        // Damaged pages: fall back to generating from the full image so
        // this session can still show a preview. The stored pages are
        // left alone (this path does not overwrite an existing thumbnail).
        Err(_) => None,
    }
}

/// MIME type for bytes already stored as a container thumbnail. Image
/// previews may be JPEG or PNG; video previews may be JPEG or WebP.
fn stored_thumb_mime(bytes: &[u8]) -> &'static str {
    match pyxis_core::thumbs::classify_image(bytes) {
        Ok(mime) => mime,
        Err(_) if is_png(bytes) => "image/png",
        Err(_) => "image/jpeg",
    }
}

fn is_png(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A])
}

fn serve_container_video_thumb(session: &Session, id: &EntryId) -> Reply {
    match session.container_thumbnail(id) {
        Ok(Some(bytes)) => {
            let mime = stored_thumb_mime(&bytes);
            let thumb = Thumb::from_zeroizing(bytes, mime);
            let mut thumbs = crate::guard(&session.thumbs);
            if session.closed.load(Ordering::SeqCst) {
                return Reply::error(401, "the vault is locked");
            }
            let reply = Reply::ok(thumb.mime, Zeroizing::new(thumb.bytes.as_slice().to_vec()));
            thumbs.insert(*id, thumb);
            reply
        }
        Ok(None) => Reply::error(404, "no video thumbnail yet"),
        Err(e)
            if session.closed.load(Ordering::SeqCst) || e.code == Problem::Unreachable.code() =>
        {
            read_failed(session, &e)
        }
        Err(_) => Reply::error(404, "no video thumbnail yet"),
    }
}

fn serve_container_pdf_thumb(session: &Session, id: &EntryId, size: u64) -> Reply {
    if let Some(reply) = serve_stored_container_thumb(session, id) {
        return reply;
    }
    if size > crate::pdf::max_pdf_thumb_bytes() {
        return Reply::error(413, "PDF is too large for a thumbnail");
    }
    if size > session.max_preview_source(id) {
        return Reply::error(404, "no preview yet");
    }
    let data = match session.container_read(id) {
        Ok(data) => data,
        Err(e) => return read_failed(session, &e),
    };
    if session.closed.load(Ordering::SeqCst) {
        return Reply::error(401, "the vault is locked");
    }
    match crate::pdf::make_pdf_thumbnail(&data) {
        Ok(thumb) => {
            let mut thumbs = crate::guard(&session.thumbs);
            if session.closed.load(Ordering::SeqCst) {
                return Reply::error(401, "the vault is locked");
            }
            let reply = Reply::ok(thumb.mime, Zeroizing::new(thumb.bytes.as_slice().to_vec()));
            session.queue_container_image_thumb(*id, thumb.bytes.clone());
            thumbs.insert(*id, thumb);
            reply
        }
        Err(_) => Reply::error(404, "no PDF thumbnail available"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageEncoder, Rgb, RgbImage, Rgba, RgbaImage};
    use pyxis_core::vault::Algorithm;
    use std::fs;
    use std::path::Path;

    /// A vault with room for a few test images, created in a temp dir.
    fn test_session(dir: &Path) -> Session {
        test_session_with(dir, Algorithm::DEFAULT)
    }

    /// The same for a vault that uses `alg`.
    fn test_session_with(dir: &Path, alg: Algorithm) -> Session {
        let (_header, key, lock, container) =
            pyxis_core::container::Container::create_for_tests(dir, b"testpass1", alg, 4096, 128)
                .unwrap();
        Session::new(dir.to_path_buf(), key, lock, container)
    }

    /// Encrypts `data` into the vault under `name`, returns the id as hex.
    fn add(session: &Session, name: &str, data: &[u8]) -> String {
        store::to_hex(&add_container_image(session, name, data))
    }

    fn png(w: u32, h: u32) -> Vec<u8> {
        let img = RgbImage::from_fn(w, h, |x, y| Rgb([(x % 256) as u8, (y % 256) as u8, 128]));
        let mut out = Vec::new();
        DynamicImage::ImageRgb8(img)
            .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    }

    fn decoded_size(bytes: &[u8]) -> (u32, u32) {
        let img = image::load_from_memory(bytes).unwrap();
        (img.width(), img.height())
    }

    #[test]
    fn kinds_and_mime_whitelist() {
        assert_eq!(kind_of("Trip/IMG_001.JPG"), "image");
        assert_eq!(kind_of("a.jfif"), "image");
        assert_eq!(kind_of("clip.mp4"), "video");
        assert_eq!(kind_of("VIDEO_TS/VTS_01_1.VOB"), "video");
        assert_eq!(kind_of("00001.m2ts"), "video");
        assert_eq!(kind_of("Camcorder.WMV"), "video");
        assert_eq!(kind_of("stream.asf"), "video");
        assert_eq!(kind_of("app.ts"), "text"); // TypeScript, not a transport stream
        assert_eq!(kind_of("track.mp3"), "audio");
        assert_eq!(kind_of("album/song.FLAC"), "audio");
        assert_eq!(kind_of("voice.opus"), "audio");
        assert_eq!(kind_of("notes.txt"), "text");
        assert_eq!(kind_of("Journal/readme.md"), "text");
        assert_eq!(kind_of("payload.bin"), "other");
        assert_eq!(kind_of("Backups/Holiday.ISO"), "disc");
        assert_eq!(kind_of("logo.svg"), "other"); // SVG can contain script
        assert_eq!(kind_of(".png"), "other"); // a hidden file, not a PNG
        assert_eq!(kind_of("folder.png/file"), "other"); // only the last part counts
        assert_eq!(image_mime("x.webp"), Some("image/webp"));
        assert_eq!(image_mime("x.svg"), None);
    }

    #[test]
    fn parse_path_is_strict() {
        let hex = "ab".repeat(16);
        assert_eq!(
            parse_path(&format!("/full/{hex}")).map(|p| p.0),
            Some(Variant::Full)
        );
        assert!(parse_path(&format!("thumb/{hex}")).is_some());
        assert!(parse_path("/full/../../etc/passwd").is_none());
        assert!(parse_path(&format!("/full/{hex}/extra")).is_none());
        assert!(parse_path(&format!("/other/{hex}")).is_none());
        assert!(parse_path(&format!("/full/{}", "AB".repeat(16))).is_none());
        // After save_video_thumb the page reloads with a cache-bust query.
        assert_eq!(
            parse_path(&format!("/thumb/{hex}?t=1730000000000")).map(|p| p.0),
            Some(Variant::Thumb)
        );
        assert_eq!(
            parse_path(&format!("/thumb/{hex}#frag")).map(|p| p.0),
            Some(Variant::Thumb)
        );
    }

    #[test]
    fn serves_full_image_and_thumbnail_end_to_end() {
        // Same checks for both vault algorithms (the reader dispatches on it).
        for alg in Algorithm::ALL {
            let tmp = tempfile::tempdir().unwrap();
            let session = test_session_with(tmp.path(), alg);
            let original = png(800, 400);
            let id = add(&session, "Trip/day1/wide.png", &original);

            // Full image: exactly the original bytes, right content type.
            let full = serve(Some(&session), &format!("/full/{id}"));
            assert_eq!(full.status, 200);
            assert_eq!(full.content_type, "image/png");
            assert_eq!(*full.body, original);

            // Thumbnail: fits in 256x256 with the aspect ratio kept (2:1).
            let thumb = serve(Some(&session), &format!("/thumb/{id}"));
            assert_eq!(thumb.status, 200);
            assert_eq!(thumb.content_type, "image/jpeg"); // no alpha -> JPEG
            assert_eq!(decoded_size(&thumb.body), (256, 128));

            // Second request comes from the cache, same bytes.
            assert_eq!(crate::guard(&session.thumbs).len(), 1);
            let again = serve(Some(&session), &format!("/thumb/{id}"));
            assert_eq!(again.body, thumb.body);
        }
    }

    #[test]
    fn small_images_are_not_enlarged_and_jpeg_works() {
        let img = RgbImage::from_pixel(40, 30, Rgb([10, 200, 30]));
        let mut jpg = Vec::new();
        JpegEncoder::new_with_quality(&mut jpg, 90)
            .write_image(img.as_raw(), 40, 30, image::ExtendedColorType::Rgb8)
            .unwrap();
        let thumb = make_thumbnail(&jpg, &|| false).unwrap();
        assert_eq!(decoded_size(&thumb.bytes), (40, 30));
    }

    /// Builds a JPEG with an EXIF block saying "rotate 90° clockwise"
    /// (orientation 6), the way phones store portrait photos.
    fn jpeg_with_orientation_6(w: u32, h: u32) -> Vec<u8> {
        let img = RgbImage::from_pixel(w, h, Rgb([50, 100, 150]));
        let mut jpg = Vec::new();
        JpegEncoder::new_with_quality(&mut jpg, 90)
            .write_image(img.as_raw(), w, h, image::ExtendedColorType::Rgb8)
            .unwrap();
        // Minimal little-endian TIFF/EXIF: one IFD entry, tag 0x0112 = 6.
        let mut exif = b"Exif\0\0II*\0\x08\0\0\0".to_vec();
        exif.extend_from_slice(&1u16.to_le_bytes()); // one entry
        exif.extend_from_slice(&0x0112u16.to_le_bytes()); // Orientation tag
        exif.extend_from_slice(&3u16.to_le_bytes()); // type SHORT
        exif.extend_from_slice(&1u32.to_le_bytes()); // count
        exif.extend_from_slice(&6u16.to_le_bytes()); // value: rotate 90° CW
        exif.extend_from_slice(&[0, 0]); // padding
        exif.extend_from_slice(&0u32.to_le_bytes()); // no next IFD
        // Insert an APP1 segment right after the SOI marker (FF D8).
        let mut app1 = vec![0xFF, 0xE1];
        app1.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
        app1.extend_from_slice(&exif);
        let mut out = jpg[..2].to_vec();
        out.extend_from_slice(&app1);
        out.extend_from_slice(&jpg[2..]);
        out
    }

    #[test]
    fn exif_orientation_is_applied_to_thumbnails() {
        // Stored 400 wide x 200 tall, but EXIF says "turn it 90°", so the
        // preview must come out portrait: 128 wide x 256 tall.
        let jpg = jpeg_with_orientation_6(400, 200);
        let thumb = make_thumbnail(&jpg, &|| false).unwrap();
        assert_eq!(decoded_size(&thumb.bytes), (128, 256));
    }

    #[test]
    fn locked_bad_ids_and_missing_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let session = test_session(tmp.path());
        let id = add(&session, "a.png", &png(10, 10));

        assert_eq!(serve(None, &format!("/full/{id}")).status, 401);
        assert_eq!(serve(Some(&session), "/full/not-an-id").status, 400);
        assert_eq!(serve(Some(&session), "/full/../../etc/passwd").status, 400);
        assert_eq!(serve(Some(&session), "/").status, 400);
        let missing = "0".repeat(32);
        assert_eq!(
            serve(Some(&session), &format!("/full/{missing}")).status,
            404
        );
    }

    #[test]
    fn svg_and_unknown_types_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let session = test_session(tmp.path());
        let svg = add(
            &session,
            "evil.svg",
            b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>",
        );
        let txt = add(&session, "notes.txt", b"hello");
        for id in [svg, txt] {
            assert_eq!(serve(Some(&session), &format!("/full/{id}")).status, 415);
            assert_eq!(serve(Some(&session), &format!("/thumb/{id}")).status, 415);
        }
    }

    #[test]
    fn undecodable_image_gives_415_thumbnail_but_full_still_served() {
        let tmp = tempfile::tempdir().unwrap();
        let session = test_session(tmp.path());
        // Not really an AVIF, but we can't decode AVIF anyway.
        let id = add(&session, "photo.avif", b"\0\0\0\x20ftypavif not really");
        assert_eq!(serve(Some(&session), &format!("/thumb/{id}")).status, 415);
        let full = serve(Some(&session), &format!("/full/{id}"));
        assert_eq!((full.status, full.content_type), (200, "image/avif"));
    }

    #[test]
    fn a_picture_that_only_the_device_can_decode_gets_its_preview_from_there() {
        let (_dir, app) = crate::exif::tests::setup_service();
        let session = app.current_session().unwrap();
        let add = |name: &str, data: &[u8]| {
            let mut read = std::io::Cursor::new(data);
            let len = data.len() as u64;
            session
                .container_add_from_reader(name, len, &mut read)
                .unwrap()
        };
        let mut small = crate::taken::tests::heif_of(4032, 3024);
        // Make the ftyp brand AVIF so it stays device-only on desktops too.
        small[8..12].copy_from_slice(b"avif");
        small[20..24].copy_from_slice(b"avif");
        let photo = add("photo.AVIF", &small);
        let hex = store::to_hex(&photo);
        let answer = |what: &str, id: &str| serve(Some(&session), &format!("/{what}/{id}"));
        assert_eq!(answer("thumb", &hex).status, 415);
        let full = answer("full", &hex);
        assert_eq!((full.status, full.content_type), (200, "image/avif"));
        assert_eq!(*full.body, small);

        // Whatever the app made is made small, and kept as for other photos.
        app.save_picture_thumb(&hex, png(400, 300)).unwrap();
        let preview = answer("thumb", &hex);
        assert_eq!((preview.status, preview.content_type), (200, "image/jpeg"));
        assert!(session.has_pending_image_thumbs());
        assert!(app.save_picture_thumb(&hex, b"no image".to_vec()).is_err());
        let text = store::to_hex(&add("a.txt", b"text"));
        assert!(app.save_picture_thumb(&text, png(4, 3)).is_err());

        // The decoder of the device would need gigabytes for this one.
        let bomb = add("bomb.avif", &crate::taken::tests::heif_of(60_000, 60_000));
        assert_eq!(answer("full", &store::to_hex(&bomb)).status, 413);
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn a_heic_photo_gets_a_preview_and_full_image_on_a_computer() {
        // CI has `ffmpeg` where this runs.
        if crate::vidthumb::find_ffmpeg().is_none() {
            assert!(std::env::var_os("PYXIS_NEEDS_FFMPEG").is_none());
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let session = test_session(tmp.path());
        let photo = crate::heic::tests::SAMPLE_IPHONE;
        // Some phones and programs give them the wrong name.
        for name in ["IMG_0001.HEIC", "IMG_0002.jpg"] {
            let id = add(&session, name, photo);
            let preview = serve(Some(&session), &format!("/thumb/{id}"));
            assert_eq!((preview.status, preview.content_type), (200, "image/jpeg"));
            let size = image::load_from_memory(&preview.body).unwrap();
            assert_eq!((size.width(), size.height()), (256, 230));

            let full = serve(Some(&session), &format!("/full/{id}"));
            assert_eq!((full.status, full.content_type), (200, "image/bmp"));
            let full_img = image::load_from_memory(&full.body).unwrap();
            assert_eq!((full_img.width(), full_img.height()), (1000, 900));
        }
    }

    #[test]
    fn decompression_bomb_is_refused() {
        // A real, valid PNG header that *claims* 30000 x 30000 pixels.
        let mut bomb = Vec::new();
        image::codecs::png::PngEncoder::new(&mut bomb)
            .write_image(&[0u8; 3], 1, 1, image::ExtendedColorType::Rgb8)
            .unwrap();
        // Patch width/height in the IHDR chunk (bytes 16..24), then fix the
        // chunk's checksum so the file is otherwise perfectly valid.
        bomb[16..20].copy_from_slice(&30_000u32.to_be_bytes());
        bomb[20..24].copy_from_slice(&30_000u32.to_be_bytes());
        let crc = crc32(&bomb[12..29]); // chunk type + 13 data bytes
        bomb[29..33].copy_from_slice(&crc.to_be_bytes());
        // Decoding would need 30000*30000*3 bytes = 2.7 GB. The limits must
        // stop it straight away instead of trying.
        let started = std::time::Instant::now();
        let err = make_thumbnail(&bomb, &|| false)
            .err()
            .expect("bomb must be refused");
        assert!(started.elapsed().as_secs() < 2, "took too long: {err}");
        assert!(err.to_lowercase().contains("limit"), "{err}");
    }

    /// Plain CRC-32 (the checksum PNG uses), only needed by the test above.
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    #[test]
    fn cache_respects_its_budget_and_evicts_oldest() {
        let mut cache = ThumbCache::new(100);
        let thumb = |n: usize| Thumb::new(vec![0u8; n], "image/jpeg");
        cache.insert([1; 16], thumb(40));
        cache.insert([2; 16], thumb(40));
        cache.get(&[1; 16]); // 1 is now the most recently used
        cache.insert([3; 16], thumb(40)); // must evict 2, the oldest
        assert!(cache.get(&[2; 16]).is_none());
        assert!(cache.get(&[1; 16]).is_some());
        assert!(cache.get(&[3; 16]).is_some());
        assert_eq!(cache.used_bytes(), 80);
        cache.insert([4; 16], thumb(500)); // bigger than the budget: ignored
        assert_eq!(cache.len(), 2);
        cache.clear();
        assert_eq!((cache.len(), cache.used_bytes()), (0, 0));
    }

    #[test]
    fn semaphore_limits_concurrency() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Barrier};
        let sem = Arc::new(Semaphore::new(3));
        // Three holders take every slot and meet at the barrier: they really
        // run at the same time.
        let all_in = Arc::new(Barrier::new(4));
        let release = Arc::new(Barrier::new(4));
        let holders: Vec<_> = (0..3)
            .map(|_| {
                let (sem, all_in, release) = (sem.clone(), all_in.clone(), release.clone());
                std::thread::spawn(move || {
                    let _permit = sem.acquire();
                    all_in.wait();
                    release.wait();
                })
            })
            .collect();
        all_in.wait();
        // A fourth caller must wait while all three slots are taken.
        let got_in = Arc::new(AtomicBool::new(false));
        let fourth = {
            let (sem, got_in) = (sem.clone(), got_in.clone());
            std::thread::spawn(move || {
                let _permit = sem.acquire();
                got_in.store(true, Ordering::SeqCst);
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(
            !got_in.load(Ordering::SeqCst),
            "a 4th permit was handed out"
        );
        release.wait();
        for t in holders {
            t.join().unwrap();
        }
        fourth.join().unwrap();
        assert!(got_in.load(Ordering::SeqCst));
    }

    #[test]
    fn a_closed_session_does_not_serve_or_repopulate_the_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let session = test_session(tmp.path());
        let id = add(&session, "a.png", &png(20, 20));
        let thumb = serve(Some(&session), &format!("/thumb/{id}"));
        assert_eq!(thumb.status, 200);
        assert_eq!(crate::guard(&session.thumbs).len(), 1);
        session.close();
        assert_eq!(crate::guard(&session.thumbs).len(), 0);
        assert_eq!(serve(Some(&session), &format!("/thumb/{id}")).status, 401);
        assert_eq!(serve(Some(&session), &format!("/full/{id}")).status, 401);
        assert_eq!(
            crate::guard(&session.thumbs).len(),
            0,
            "lock must not refill the thumbnail cache"
        );
    }

    fn tiny_jpeg() -> Vec<u8> {
        let mut v = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        v.extend_from_slice(b"JFIF");
        v.extend_from_slice(&[0u8; 8]);
        v.extend_from_slice(&[0xFF, 0xD9]);
        v
    }

    /// The session-long `.pyxis.lock` must not stop a video thumbnail being
    /// sealed and then served.
    #[test]
    fn container_video_thumb_saves_and_serves() {
        use pyxis_core::container::Container;
        for alg in [Algorithm::XChaCha20Poly1305, Algorithm::Aes256Gcm] {
            let dir = tempfile::tempdir().unwrap();
            let (_header, key, lock, container) =
                Container::create_for_tests(dir.path(), b"testpass1", alg, 1024, 16).unwrap();
            let session = Session::new(dir.path().to_path_buf(), key, lock, container);
            let data = b"not a real mp4, just a named video entry";
            let id = session
                .container_add_from_reader(
                    "clip.mp4",
                    data.len() as u64,
                    &mut Cursor::new(&data[..]),
                )
                .unwrap();
            let hex = store::to_hex(&id);
            let missing = serve(Some(&session), &format!("/thumb/{hex}"));
            assert_eq!(missing.status, 404, "no sealed preview yet");

            session.container_set_thumbnail(&id, &tiny_jpeg()).unwrap();
            // save_video_thumb forgets the RAM cache then inserts; serve
            // must still work from the container after a cache miss.
            session.forget_media(&id);
            let saved = serve(Some(&session), &format!("/thumb/{hex}"));
            assert_eq!((saved.status, saved.content_type), (200, "image/jpeg"));
            assert!(!saved.body.is_empty());
            let bust = serve(Some(&session), &format!("/thumb/{hex}?t=1730000000000"));
            assert_eq!((bust.status, bust.content_type), (200, "image/jpeg"));
            assert_eq!(bust.body, saved.body);
        }
    }

    fn container_session(dir: &Path, alg: Algorithm) -> Session {
        let (_header, key, lock, container) =
            pyxis_core::container::Container::create_for_tests(dir, b"testpass1", alg, 1024, 16)
                .unwrap();
        Session::new(dir.to_path_buf(), key, lock, container)
    }

    fn add_container_image(session: &Session, name: &str, data: &[u8]) -> EntryId {
        session
            .container_add_from_reader(name, data.len() as u64, &mut Cursor::new(data.to_vec()))
            .unwrap()
    }

    fn rgba_png(w: u32, h: u32) -> Vec<u8> {
        let img = RgbaImage::from_pixel(w, h, Rgba([10, 20, 30, 80]));
        let mut out = Vec::new();
        DynamicImage::ImageRgba8(img)
            .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    }

    #[test]
    fn container_image_thumbs_persist_in_one_flush_and_serve_later() {
        for alg in [Algorithm::XChaCha20Poly1305, Algorithm::Aes256Gcm] {
            let dir = tempfile::tempdir().unwrap();
            let session = container_session(dir.path(), alg);
            let one = add_container_image(&session, "a.png", &png(40, 40));
            let two = add_container_image(&session, "b.png", &png(50, 30));
            let hex1 = store::to_hex(&one);
            let hex2 = store::to_hex(&two);

            let first = serve(Some(&session), &format!("/thumb/{hex1}"));
            let second = serve(Some(&session), &format!("/thumb/{hex2}"));
            assert_eq!(first.status, 200);
            assert_eq!(second.status, 200);
            assert!(session.has_pending_image_thumbs());
            assert!(
                !session
                    .container_list()
                    .unwrap()
                    .iter()
                    .any(|e| e.has_thumbnail)
            );

            session.persist_queued_image_thumbs();
            assert!(!session.has_pending_image_thumbs());
            let listed = session.container_list().unwrap();
            assert!(listed.iter().all(|e| e.has_thumbnail), "{listed:?}");

            session.forget_media(&one);
            session.forget_media(&two);
            assert_eq!(crate::guard(&session.thumbs).len(), 0);
            let again1 = serve(Some(&session), &format!("/thumb/{hex1}"));
            let again2 = serve(Some(&session), &format!("/thumb/{hex2}"));
            assert_eq!(
                (again1.status, again1.content_type),
                (200, first.content_type)
            );
            assert_eq!(again1.body, first.body);
            assert_eq!(again2.body, second.body);
            assert!(
                !session.has_pending_image_thumbs(),
                "a stored preview must not be queued again"
            );
        }
    }

    #[test]
    fn container_png_thumb_keeps_transparency() {
        let dir = tempfile::tempdir().unwrap();
        let session = container_session(dir.path(), Algorithm::DEFAULT);
        // Larger than a thumbnail, so it is also scaled down to 256x256.
        let id = add_container_image(&session, "logo.png", &rgba_png(300, 300));
        let hex = store::to_hex(&id);
        let thumb = serve(Some(&session), &format!("/thumb/{hex}"));
        assert_eq!((thumb.status, thumb.content_type), (200, "image/png"));
        assert_eq!(decoded_size(&thumb.body), (256, 256));
        session.persist_queued_image_thumbs();
        session.forget_media(&id);
        let again = serve(Some(&session), &format!("/thumb/{hex}"));
        assert_eq!((again.status, again.content_type), (200, "image/png"));
        assert_eq!(again.body, thumb.body);
        assert!(is_png(&again.body));
    }

    #[test]
    fn container_image_thumbs_skip_persist_without_lock_or_when_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let session = container_session(dir.path(), Algorithm::DEFAULT);
        let id = add_container_image(&session, "a.png", &png(24, 24));
        let hex = store::to_hex(&id);
        let _lock = session.take_lock();
        let reply = serve(Some(&session), &format!("/thumb/{hex}"));
        assert_eq!(reply.status, 200);
        assert!(
            !session.has_pending_image_thumbs(),
            "no write lock: do not queue a persist"
        );
        session.persist_queued_image_thumbs();
        assert!(session.container_thumbnail(&id).unwrap().is_none());

        let dir = tempfile::tempdir().unwrap();
        let session = container_session(dir.path(), Algorithm::DEFAULT);
        let id = add_container_image(&session, "a.png", &png(24, 24));
        drop(session);
        let path = dir.path().join(pyxis_core::store::CONTAINER_FILE);
        let mut bytes = fs::read(&path).unwrap();
        bytes[40] ^= 0xff;
        fs::write(&path, bytes).unwrap();
        let header = pyxis_core::store::read_header(dir.path()).unwrap();
        let key = pyxis_core::vault::unlock(&header, b"testpass1").unwrap();
        let lock = pyxis_core::store::VaultLock::try_exclusive(dir.path())
            .unwrap()
            .unwrap();
        let opened =
            pyxis_core::container::Container::open(dir.path(), key.duplicate(), &lock).unwrap();
        let session = Session::new(dir.path().to_path_buf(), key, lock, opened);
        assert!(session.is_read_only());
        let hex = store::to_hex(&id);
        let reply = serve(Some(&session), &format!("/thumb/{hex}"));
        assert_eq!(
            reply.status, 200,
            "read-only still serves a generated preview"
        );
        assert!(!session.has_pending_image_thumbs());
        session.persist_queued_image_thumbs();
        assert!(session.container_thumbnail(&id).unwrap().is_none());
    }

    #[test]
    fn replacing_a_container_image_does_not_keep_the_old_thumbnail() {
        let dir = tempfile::tempdir().unwrap();
        let session = container_session(dir.path(), Algorithm::DEFAULT);
        let first = png(40, 20);
        let second = png(20, 40);
        let old = add_container_image(&session, "shot.png", &first);
        let hex_old = store::to_hex(&old);
        let old_thumb = serve(Some(&session), &format!("/thumb/{hex_old}"));
        session.persist_queued_image_thumbs();
        session.container_delete(&old).unwrap();
        assert!(session.container_thumbnail(&old).is_err());
        let new_id = add_container_image(&session, "shot.png", &second);
        assert_ne!(new_id, old);
        assert!(session.container_thumbnail(&new_id).unwrap().is_none());
        let hex_new = store::to_hex(&new_id);
        let new_thumb = serve(Some(&session), &format!("/thumb/{hex_new}"));
        assert_eq!(new_thumb.status, 200);
        assert_ne!(new_thumb.body, old_thumb.body);
        session.persist_queued_image_thumbs();
        session.forget_media(&new_id);
        let again = serve(Some(&session), &format!("/thumb/{hex_new}"));
        assert_eq!(again.body, new_thumb.body);
        assert_ne!(again.body, old_thumb.body);
    }

    #[test]
    fn fit_video_thumbnail_downscales_full_hd_screenshots_to_fit_limit() {
        // Synthesize a high-entropy 1280x720 JPEG whose raw encoded size exceeds THUMB_MAX_IMAGE.
        let mut img = image::RgbImage::new(1280, 720);
        for (x, y, px) in img.enumerate_pixels_mut() {
            let v = ((x.wrapping_mul(37) ^ y.wrapping_mul(91) ^ (x * y)) & 0xff) as u8;
            *px = image::Rgb([v, v.wrapping_add(73), v.wrapping_mul(3)]);
        }
        let mut raw_jpeg = Vec::new();
        JpegEncoder::new_with_quality(&mut raw_jpeg, 95)
            .encode_image(&img)
            .unwrap();
        assert!(
            raw_jpeg.len() > pyxis_core::thumbs::THUMB_MAX_IMAGE,
            "fixture must exceed THUMB_MAX_IMAGE: {}",
            raw_jpeg.len()
        );

        let fitted = fit_video_thumbnail(raw_jpeg).unwrap();
        assert_eq!(
            pyxis_core::thumbs::classify_image(&fitted),
            Ok("image/jpeg")
        );
        assert!(fitted.len() <= pyxis_core::thumbs::THUMB_MAX_IMAGE);

        // PNG frames are also converted into a valid compact JPEG.
        let png_bytes = png(400, 300);
        let fitted_png = fit_video_thumbnail(png_bytes).unwrap();
        assert_eq!(
            pyxis_core::thumbs::classify_image(&fitted_png),
            Ok("image/jpeg")
        );

        // Already-small JPEGs pass through unchanged.
        let small = fitted.clone();
        assert_eq!(fit_video_thumbnail(small.clone()).unwrap(), small);

        // Garbage and empty inputs are refused.
        assert!(fit_video_thumbnail(Vec::new()).is_err());
        assert!(fit_video_thumbnail(b"not an image".to_vec()).is_err());
    }
}
