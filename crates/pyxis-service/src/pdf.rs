//! Secure, offline, pure-Rust in-vault PDF viewer backend.
//!
//! Security invariants:
//! * 100% pure Rust (`#![forbid(unsafe_code)]` via workspace lints) using
//!   `hayro` (`hayro-syntax`, `hayro-interpret`, `vello_cpu`).
//! * Zero plaintext ever touches disk and raw PDF bytes never cross FFI into
//!   Dart: decrypted PDFs live exclusively in `Zeroizing<Vec<u8>>` inside the
//!   active unlocked [`Session`], wiped immediately on `close_pdf`, opening
//!   another PDF, or vault Lock (`Session::close`).
//! * Zero JavaScript, zero XFA, zero external URI/Launch/GoToR/SMB execution.
//! * Strict pre-parse size caps (512 MiB on desktops and Android phones, 64 MiB
//!   on Android TV, bounded by available system RAM when known; cover
//!   thumbnails capped at 100 MiB desktop / 64 MiB Android), `%PDF-` magic
//!   verification, page count cap (5,000), per-page rendered pixel caps
//!   (`4096 px` max edge, `12M px` max area), and `catch_unwind` isolation.
//!   What a stream may unpack to and how large a picture may be is limited in
//!   our copy of the parser (`third_party/hayro-syntax`).
//! * One PDF in RAM at a time, also while one is still being decrypted: a new
//!   open stops the one before it ([`PdfOpening`]), and Lock or closing the
//!   viewer stops it within [`PDF_READ_CHUNK_BYTES`].

use crate::errors::AppError;
use crate::media::{THUMB_SIZE, Thumb};
use crate::{AppService, Platform, Session};
use hayro::hayro_interpret::hayro_cmap::{BfString, WritingMode};
use hayro::hayro_interpret::{
    BlendMode, ClipPath, Context, Device, DrawMode, DrawProps, Image, ImageDrawProps,
    InterpreterCache, InterpreterSettings, SoftMask,
    font::{Glyph, GlyphRun},
    interpret_page,
};
use hayro::hayro_syntax::{DecryptionError, LoadPdfError, Pdf, PdfData};
use hayro::kurbo::{Affine, BezPath, Point, Rect, Vec2};
use hayro::vello_cpu::color::palette::css::WHITE;
use hayro::{PixmapSettings, RenderCache, RenderSettings, render};
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::{CompressionType, FilterType, PngEncoder};
use image::{ImageEncoder, RgbImage};
use pyxis_core::problem::Problem;
use pyxis_core::store;
use pyxis_core::vault::EntryId;
use serde::Serialize;
use std::fmt;
use std::io::Cursor;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Maximum decrypted PDF size kept in RAM when opened in the viewer on desktop (512 MiB).
pub const MAX_PDF_BYTES_DESKTOP: u64 = 512 * 1024 * 1024;
/// Maximum decrypted PDF size kept in RAM when opened in the viewer on an
/// Android phone or tablet (512 MiB). Those builds are 64-bit only.
pub const MAX_PDF_BYTES_ANDROID: u64 = 512 * 1024 * 1024;
/// The same in the Android TV app (64 MiB): it also runs as a 32-bit program,
/// which may not have room for one large buffer, on devices with little RAM.
pub const MAX_PDF_BYTES_ANDROID_TV: u64 = 64 * 1024 * 1024;
/// Maximum PDF size decrypted in the background for a grid cover thumbnail on desktop (100 MiB).
pub const MAX_PDF_THUMB_BYTES_DESKTOP: u64 = 100 * 1024 * 1024;
/// The same on Android (64 MiB).
pub const MAX_PDF_THUMB_BYTES_ANDROID: u64 = 64 * 1024 * 1024;
/// A PDF larger than this is closed when the device runs out of memory while
/// it is open ([`check_open_pdf_memory`]). Closing a smaller one frees little.
const PDF_CLOSE_WHEN_LOW_BYTES: u64 = 64 * 1024 * 1024;
/// How much of a PDF is decrypted between two looks at whether it is still
/// wanted. Lock waits for the read of one such part at most.
const PDF_READ_CHUNK_BYTES: u64 = 16 * 1024 * 1024;
/// Minimum extra free RAM required on top of `2 × PDF size` before decrypting a
/// PDF into memory when `/proc/meminfo` `MemAvailable` is available (128 MiB).
const PDF_MEMORY_HEADROOM_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum pages accepted in one PDF document.
pub const MAX_PDF_PAGES: usize = 5_000;
/// Maximum rendered pixel width or height for a single PDF page.
pub const MAX_RENDER_DIM: u16 = 4096;
/// Minimum rendered pixel dimension for a single PDF page.
pub const MIN_RENDER_DIM: u16 = 32;
/// Maximum pixel area per rendered page (~48 MiB RGBA).
pub const MAX_RENDER_PIXELS: u64 = 12_000_000;
/// PDF 1.7 spec allows `%PDF-` within the first 1,024 bytes.
const PDF_HEADER_SCAN_LEN: usize = 1024;
/// Maximum text extracted per page during in-vault search (anti-DoS cap).
const MAX_PAGE_TEXT_BYTES: usize = 256 * 1024;
/// Maximum search hits returned for a single query.
pub const MAX_SEARCH_HITS: usize = 500;
/// Maximum query length in bytes for in-vault text search.
const MAX_SEARCH_QUERY_BYTES: usize = 200;
/// Maximum time `close_pdf` / `Session::close` waits for an in-flight
/// `hayro::render` or `search_pdf` call to drop its `Arc<ActivePdfSession>`
/// (and thus zeroize the decrypted PDF bytes) before returning. Bounded so
/// closing or locking never stalls the UI thread indefinitely (F12).
pub const PDF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

/// Platform-appropriate byte limit for opening a PDF in the in-memory viewer.
pub const fn max_pdf_bytes() -> u64 {
    max_pdf_bytes_on(Platform::CURRENT, crate::platform::ANDROID_TV)
}

const fn max_pdf_bytes_on(platform: Platform, tv: bool) -> u64 {
    match platform {
        Platform::Desktop => MAX_PDF_BYTES_DESKTOP,
        Platform::Android if tv => MAX_PDF_BYTES_ANDROID_TV,
        Platform::Android => MAX_PDF_BYTES_ANDROID,
    }
}

/// Platform-appropriate byte limit for background Page-1 cover thumbnails.
/// Kept smaller than [`max_pdf_bytes`] so scrolling a folder full of large
/// PDFs never causes parallel RAM spikes.
pub const fn max_pdf_thumb_bytes() -> u64 {
    match Platform::CURRENT {
        Platform::Desktop => MAX_PDF_THUMB_BYTES_DESKTOP,
        Platform::Android => MAX_PDF_THUMB_BYTES_ANDROID,
    }
}

fn check_pdf_size(size: u64) -> Result<(), AppError> {
    let limit = max_pdf_bytes();
    if size > limit {
        return Err(AppError::with(
            Problem::InvalidInput,
            format!(
                "PDF is too large to open safely in memory (limit {} MiB).",
                limit / (1024 * 1024)
            ),
        ));
    }
    Ok(())
}

/// Checks whether the host has enough available RAM (`>= 2 × size + 128 MiB`)
/// to decrypt and parse a PDF of `size_bytes` without risking an OOM kill.
/// When `available_kib` is `None` (platforms without `/proc/meminfo`), the
/// static [`max_pdf_bytes`] ceiling still applies.
pub fn check_pdf_memory_budget(
    size_bytes: u64,
    available_kib: Option<u64>,
) -> Result<(), AppError> {
    let Some(avail_kib) = available_kib else {
        return Ok(());
    };
    let avail_bytes = avail_kib.saturating_mul(1024);
    let needed_bytes = size_bytes
        .saturating_mul(2)
        .saturating_add(PDF_MEMORY_HEADROOM_BYTES);
    if avail_bytes < needed_bytes {
        return Err(AppError::with(
            Problem::NotEnoughMemory,
            format!(
                "Not enough free memory to open this {} MiB PDF safely ({} MiB available).",
                size_bytes.div_ceil(1024 * 1024),
                avail_bytes / (1024 * 1024),
            ),
        ));
    }
    Ok(())
}

/// Whether a PDF of `size_bytes` may stay open while the device has this much
/// free memory. Looked at before every page and search, because Android 14 to
/// 17 (API 34 to 37) do not warn an app in the foreground before they end it.
fn check_open_pdf_memory(size_bytes: u64, available_kib: Option<u64>) -> Result<(), AppError> {
    let is_low = available_kib
        .is_some_and(|available| available.saturating_mul(1024) < PDF_MEMORY_HEADROOM_BYTES);
    if is_low && size_bytes > PDF_CLOSE_WHEN_LOW_BYTES {
        return Err(AppError::with(
            Problem::NotEnoughMemory,
            "This PDF was closed because the device is running out of memory.",
        ));
    }
    Ok(())
}

/// An empty buffer with room for `size` bytes, so that decrypting into it
/// never moves (and leaves behind) what is already there. An error, not an
/// abort, if there is no room for it.
pub(crate) fn whole_file_buffer(size: u64) -> Result<Zeroizing<Vec<u8>>, AppError> {
    let mut out = Zeroizing::new(Vec::new());
    usize::try_from(size)
        .ok()
        .and_then(|len| out.try_reserve_exact(len).ok())
        .ok_or_else(|| AppError::kind(Problem::NotEnoughMemory))?;
    Ok(out)
}

/// The PDF that is being opened, so that it can be stopped. Only the newest
/// is wanted, and it waits until the one before it has let go of its memory.
#[derive(Default)]
pub(crate) struct PdfOpening {
    /// Raised to stop the newest open.
    newest: Mutex<Arc<AtomicBool>>,
    /// Held while a PDF is decrypted and parsed.
    turn: Mutex<()>,
}

impl PdfOpening {
    /// Stops the PDF that is being opened, if there is one.
    pub(crate) fn stop(&self) {
        crate::guard(&self.newest).store(true, Ordering::SeqCst);
    }

    /// Stops the PDF that is being opened, and runs `open` when it is gone.
    /// `open` gets the flag that tells it to stop.
    fn run<T>(
        &self,
        open: impl FnOnce(&Arc<AtomicBool>) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let stopped = Arc::new(AtomicBool::new(false));
        std::mem::replace(&mut *crate::guard(&self.newest), Arc::clone(&stopped))
            .store(true, Ordering::SeqCst);
        let _turn = crate::guard(&self.turn);
        let result = check_not_stopped(&stopped)
            .and_then(|()| crate::remote::with_cancel(&stopped, || open(&stopped)));
        match result {
            // What a read says that was cut off is not what went wrong.
            Err(_) if stopped.load(Ordering::SeqCst) => Err(AppError::kind(Problem::Cancelled)),
            result => result,
        }
    }
}

/// Lock stops an open as well, but the reason is the lock.
fn locked_or<T>(session: &Session, result: Result<T, AppError>) -> Result<T, AppError> {
    result.map_err(|e| {
        if session.closed.load(Ordering::SeqCst) {
            AppError::locked()
        } else {
            e
        }
    })
}

fn check_not_stopped(stopped: &AtomicBool) -> Result<(), AppError> {
    if stopped.load(Ordering::SeqCst) {
        return Err(AppError::kind(Problem::Cancelled));
    }
    Ok(())
}

/// Newtype so `Zeroizing<Vec<u8>>` can back `hayro_syntax::PdfData` directly
/// and wipe the plaintext PDF bytes automatically when dropped.
struct ZeroizingPdfBytes(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for ZeroizingPdfBytes {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// Dimensions of one PDF page in points (1/72 inch), after page rotation.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfPageSize {
    pub width_pt: f32,
    pub height_pt: f32,
}

/// Result of opening a PDF entry inside the vault.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfOpenResult {
    /// Ephemeral random token identifying the open in-RAM PDF session.
    /// `None` when `password_required` is `true`.
    pub doc_token: Option<String>,
    pub page_count: u32,
    pub pages: Vec<PdfPageSize>,
    pub encrypted: bool,
    pub password_required: bool,
}

impl fmt::Debug for PdfOpenResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PdfOpenResult")
            .field("page_count", &self.page_count)
            .field("pages", &self.pages)
            .field("encrypted", &self.encrypted)
            .field("password_required", &self.password_required)
            .finish_non_exhaustive()
    }
}

/// One rendered PDF page encoded as PNG bytes ready for display.
#[derive(Debug)]
pub struct PdfRenderedPage {
    pub bytes: Zeroizing<Vec<u8>>,
    pub mime: &'static str,
    pub width: u32,
    pub height: u32,
}

/// One in-vault PDF text search match.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfSearchHit {
    /// Zero-based page index containing a match.
    pub page_index: u32,
    /// Number of matches found on this page.
    pub match_count: u32,
    /// Short surrounding text snippet around the first match on this page.
    pub snippet: String,
}

/// Active decrypted PDF held inside [`Session`]. Dropped and zeroized on
/// `close_pdf`, opening a different PDF, or vault Lock.
pub struct ActivePdfSession {
    pub doc_token: Zeroizing<String>,
    pub entry_id: EntryId,
    /// Bytes of the decrypted PDF in memory.
    size: u64,
    pdf: Pdf,
    pages: Vec<PdfPageSize>,
    cancel: Arc<AtomicBool>,
    /// Count of in-flight `render_pdf_page` / `search_pdf` operations holding
    /// an `Arc<ActivePdfSession>`, paired with a condvar so `cancel_and_drain`
    /// can wait briefly for them to finish and release the decrypted PDF bytes.
    in_flight: Mutex<usize>,
    in_flight_done: Condvar,
    /// Counts the searches. A new one stops the one before it.
    searches: AtomicU64,
}

/// RAII guard decrementing [`ActivePdfSession::in_flight`] on drop (including
/// panic unwinds) and waking any thread waiting in `cancel_and_drain`.
struct InFlightPdfOp<'a> {
    active: &'a ActivePdfSession,
}

impl Drop for InFlightPdfOp<'_> {
    fn drop(&mut self) {
        let mut count = crate::guard(&self.active.in_flight);
        *count = count.saturating_sub(1);
        if *count == 0 {
            self.active.in_flight_done.notify_all();
        }
    }
}

impl ActivePdfSession {
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    /// Registers an in-flight render/search op, failing closed if already cancelled.
    fn enter_op(&self) -> Result<InFlightPdfOp<'_>, AppError> {
        let mut count = crate::guard(&self.in_flight);
        if self.cancel.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        *count += 1;
        Ok(InFlightPdfOp { active: self })
    }

    /// Signals cancellation and waits up to [`PDF_CLOSE_DRAIN_TIMEOUT`] for
    /// in-flight renders/searches to drop their `Arc<ActivePdfSession>`.
    pub fn cancel_and_drain(&self) {
        self.cancel_and_drain_for(PDF_CLOSE_DRAIN_TIMEOUT);
    }

    fn cancel_and_drain_for(&self, timeout: Duration) {
        self.cancel();
        let deadline = Instant::now() + timeout;
        let mut count = crate::guard(&self.in_flight);
        while *count > 0 {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (guard, wait_res) = self
                .in_flight_done
                .wait_timeout(count, remaining)
                .unwrap_or_else(|e| e.into_inner());
            count = guard;
            if wait_res.timed_out() {
                break;
            }
        }
    }
}

/// Verifies a `%PDF-` signature appears within the first 1,024 bytes.
pub fn has_pdf_header(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(PDF_HEADER_SCAN_LEN)];
    head.windows(5).any(|w| w == b"%PDF-")
}

/// Normalizes potentially malformed/hostile page dimensions in points.
fn sanitize_page_points(raw: (f32, f32)) -> PdfPageSize {
    let (w, h) = raw;
    let valid_w = w.is_finite() && w > 1.0 && w <= 100_000.0;
    let valid_h = h.is_finite() && h > 1.0 && h <= 100_000.0;
    PdfPageSize {
        width_pt: if valid_w { w } else { 612.0 },
        height_pt: if valid_h { h } else { 792.0 },
    }
}

/// Computes bounded output pixel dimensions `(width, height)` and `(x_scale, y_scale)`
/// that never exceed `MAX_RENDER_DIM` or `MAX_RENDER_PIXELS`, even for hostile
/// `/MediaBox` sizes.
pub fn compute_render_size(
    raw_pt: (f32, f32),
    target_width_px: u32,
    max_edge: u16,
) -> (u16, u16, f32, f32) {
    let pt = sanitize_page_points(raw_pt);
    let max_edge = max_edge.clamp(MIN_RENDER_DIM, MAX_RENDER_DIM);
    let desired_w = target_width_px.clamp(u32::from(MIN_RENDER_DIM), u32::from(max_edge)) as f64;
    let aspect = f64::from(pt.height_pt) / f64::from(pt.width_pt);

    let mut out_w = desired_w;
    let mut out_h = (desired_w * aspect).max(1.0);

    // Enforce max edge on both axes while preserving aspect ratio.
    let edge_cap = f64::from(max_edge);
    if out_w > edge_cap {
        let f = edge_cap / out_w;
        out_w *= f;
        out_h *= f;
    }
    if out_h > edge_cap {
        let f = edge_cap / out_h;
        out_w *= f;
        out_h *= f;
    }

    // Enforce total pixel area cap.
    let area = out_w * out_h;
    if area > MAX_RENDER_PIXELS as f64 {
        let f = (MAX_RENDER_PIXELS as f64 / area).sqrt();
        out_w *= f;
        out_h *= f;
    }

    let w = (out_w.floor() as u32).clamp(1, u32::from(max_edge)) as u16;
    let h = (out_h.floor() as u32).clamp(1, u32::from(max_edge)) as u16;
    let raw_w = if raw_pt.0.is_finite() && raw_pt.0 >= 1.0 && (f32::from(w) / raw_pt.0) > 0.0 {
        raw_pt.0
    } else {
        pt.width_pt
    };
    let raw_h = if raw_pt.1.is_finite() && raw_pt.1 >= 1.0 && (f32::from(h) / raw_pt.1) > 0.0 {
        raw_pt.1
    } else {
        pt.height_pt
    };
    let x_scale = f32::from(w) / raw_w;
    let y_scale = f32::from(h) / raw_h;
    (w, h, x_scale, y_scale)
}

fn random_doc_token() -> Result<String, AppError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| AppError::with(Problem::Other, "could not generate PDF token"))?;
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Converts an opaque white-background `hayro` `Pixmap` into a compact `RgbImage`.
/// `Err` only if the renderer produced a buffer that does not match its own
/// dimensions (a renderer bug or OOM corruption, never user data).
fn pixmap_to_rgb(pixmap: &hayro::vello_cpu::Pixmap) -> Result<RgbImage, &'static str> {
    let w = u32::from(pixmap.width());
    let h = u32::from(pixmap.height());
    let mut rgb = Vec::with_capacity((w as usize) * (h as usize) * 3);
    for px in pixmap.data() {
        rgb.push(px.r);
        rgb.push(px.g);
        rgb.push(px.b);
    }
    RgbImage::from_raw(w, h, rgb).ok_or("rendered PDF page has unexpected dimensions")
}

/// Renders Page 1 of an unencrypted PDF into a `<= 256×256` JPEG thumbnail
/// suitable for Pyxis's sealed container thumbnail store.
pub fn make_pdf_thumbnail(data: &[u8]) -> Result<Thumb, String> {
    if (data.len() as u64) > max_pdf_thumb_bytes() {
        return Err("PDF is too large for a thumbnail".into());
    }
    if !has_pdf_header(data) {
        return Err("not a PDF header".into());
    }
    let _turn = crate::media::large_decode();
    let pdf_data = PdfData::from(Arc::new(ZeroizingPdfBytes(Zeroizing::new(data.to_vec()))));
    let parsed = catch_unwind(AssertUnwindSafe(|| Pdf::new(pdf_data)))
        .map_err(|_| "PDF parser panicked".to_string())?;
    let pdf = parsed.map_err(|e| format!("cannot open PDF for thumbnail: {e:?}"))?;
    let pages = pdf.pages();
    let Some(first) = pages.first() else {
        return Err("PDF has no pages".into());
    };
    let raw_dims = first.render_dimensions();
    let (w, h, x_scale, y_scale) = compute_render_size(raw_dims, THUMB_SIZE, THUMB_SIZE as u16);

    let pixmap = catch_unwind(AssertUnwindSafe(|| {
        let cache = RenderCache::new();
        let interp = InterpreterSettings::default();
        let render_cfg = RenderSettings::default();
        render(
            first,
            &cache,
            &interp,
            &render_cfg,
            &PixmapSettings {
                x_scale,
                y_scale,
                bg_color: WHITE,
            },
        )
    }))
    .map_err(|_| "PDF thumbnail renderer panicked".to_string())?;

    if pixmap.width() == 0 || pixmap.height() == 0 {
        return Err(format!("empty PDF thumbnail ({w}x{h})"));
    }
    let rgb = pixmap_to_rgb(&pixmap)?;
    let mut out = Zeroizing::new(Vec::new());
    JpegEncoder::new_with_quality(&mut *out, 85)
        .encode_image(&rgb)
        .map_err(|e| e.to_string())?;
    Ok(Thumb::from_zeroizing(out, "image/jpeg"))
}

/// A gap this wide between two letters is a space, in parts of the font size.
/// Many PDFs have no letter for it. The space of most fonts is a quarter to a
/// third, and kerning moves letters by less than a tenth.
const WORD_GAP: f64 = 1.0 / 6.0;
/// The next letter is on another line, or in another place on the page, if it
/// is this far off the line, or this far back.
const LINE_GAP: f64 = 0.5;
/// The unit of the glyph widths in a PDF.
const UNITS_PER_EM: f64 = 1000.0;

/// Where the last letter ended.
#[derive(Clone, Copy)]
struct TextEnd {
    at: Point,
    /// Along the line, as long as the font is large.
    em: Vec2,
}

impl TextEnd {
    /// Whether there is a gap between this and a letter that starts at `next`.
    fn is_apart_from(self, next: Point) -> bool {
        let size = self.em.hypot();
        if !size.is_finite() || size <= 0.0 {
            return false;
        }
        let gap = next - self.at;
        let along = gap.dot(self.em) / (size * size);
        let across = gap.cross(self.em) / (size * size);
        across.abs() > LINE_GAP || !(-LINE_GAP..=WORD_GAP).contains(&along)
    }
}

/// Read-only text collector device used exclusively for in-vault PDF search.
struct TextCollectorDevice {
    out: String,
    last: Option<TextEnd>,
    /// Where the last run started, and its number of letters.
    last_run: Option<(Affine, usize)>,
    truncated: bool,
}

impl TextCollectorDevice {
    fn new() -> Self {
        Self {
            out: String::new(),
            last: None,
            last_run: None,
            truncated: false,
        }
    }

    /// One space for any number of them, and none at the start.
    fn push(&mut self, c: char) {
        if c == ' ' || c == '\t' || c == '\n' {
            if !self.out.is_empty() && !self.out.ends_with(' ') {
                self.out.push(' ');
            }
        } else if !c.is_control() {
            self.out.push(c);
        }
    }
}

impl<'a> Device<'a> for TextCollectorDevice {
    fn draw_path(&mut self, _: &BezPath, _: DrawProps<'a>, _: &DrawMode) {}
    fn push_clip_path(&mut self, _: &ClipPath) {}
    fn push_transparency_group(
        &mut self,
        _: f32,
        _: Option<SoftMask<'a>>,
        _: BlendMode,
        _isolated: bool,
        _knockout: bool,
    ) {
    }
    fn draw_image(&mut self, _: Image<'a, '_>, _: ImageDrawProps<'a>) {}
    fn pop_clip(&mut self) {}
    fn pop_transparency_group(&mut self) {}

    fn draw_glyph_run(&mut self, glyph_run: &GlyphRun<'_, 'a>, props: DrawProps<'a>, _: &DrawMode) {
        if self.truncated {
            return;
        }
        let glyphs = glyph_run.glyphs();
        let Some(first) = glyphs.first() else {
            return;
        };
        // Text that is filled and outlined is drawn twice in one place.
        let run = Some((props.transform * first.transform(), glyphs.len()));
        if run == self.last_run {
            return;
        }
        self.last_run = run;
        // Letters of vertical text are below each other: only look at whether
        // the next run is somewhere else.
        let horizontal = matches!(glyph_run.writing_mode(), WritingMode::Horizontal);

        for (i, pg) in glyphs.iter().enumerate() {
            if self.out.len() >= MAX_PAGE_TEXT_BYTES {
                self.truncated = true;
                return;
            }
            let place = props.transform * pg.transform();
            let origin = place * Point::ZERO;
            if (horizontal || i == 0) && self.last.is_some_and(|last| last.is_apart_from(origin)) {
                self.push(' ');
            }
            match pg.as_unicode() {
                Some(BfString::Char(c)) => self.push(c),
                Some(BfString::String(s)) => s.chars().for_each(|c| self.push(c)),
                None => {}
            }
            let width = match &**pg {
                Glyph::Outline(glyph) => glyph.advance_width(),
                Glyph::Type3(glyph) => glyph.advance_width(),
            };
            self.last = Some(TextEnd {
                at: place * Point::new(f64::from(width.unwrap_or(0.0)), 0.0),
                em: place * Point::new(UNITS_PER_EM, 0.0) - origin,
            });
        }
    }
}

fn build_snippet(haystack: &str, match_byte_idx: usize, match_byte_len: usize) -> String {
    let mut start = match_byte_idx.saturating_sub(40);
    while start > 0 && !haystack.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (match_byte_idx + match_byte_len + 60).min(haystack.len());
    while end < haystack.len() && !haystack.is_char_boundary(end) {
        end += 1;
    }
    let slice = haystack[start..end].trim();
    let mut snippet = String::with_capacity(slice.len() + 6);
    if start > 0 {
        snippet.push('…');
    }
    // Collapse runs of whitespace for clean single-line display.
    let mut prev_ws = false;
    for ch in slice.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                snippet.push(' ');
                prev_ws = true;
            }
        } else {
            snippet.push(ch);
            prev_ws = false;
        }
    }
    if end < haystack.len() {
        snippet.push('…');
    }
    snippet
}

impl AppService {
    /// Opens a `.pdf` vault entry into an ephemeral, in-RAM `Zeroizing` session.
    ///
    /// If the PDF requires a user password and none was supplied, returns
    /// `PdfOpenResult { password_required: true, .. }` without retaining bytes.
    pub fn open_pdf(
        &self,
        entry_id_hex: &str,
        password: Option<Zeroizing<String>>,
    ) -> Result<PdfOpenResult, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        let id = store::from_hex(entry_id_hex)
            .ok_or_else(|| AppError::with(Problem::InvalidInput, "Invalid entry id."))?;
        let (name, size) = session.container_meta(&id)?;
        if crate::media::kind_of(&name) != "pdf" {
            return Err(AppError::with(
                Problem::InvalidInput,
                "This file is not a PDF document.",
            ));
        }
        check_pdf_size(size)?;
        let opened = session.pdf_opening.run(|stopped| {
            Self::make_room_for_pdf(&session, size)?;
            let raw = read_whole_pdf(&session, &id, size, PDF_READ_CHUNK_BYTES, stopped)?;
            Self::open_pdf_bytes(&session, id, raw, password, stopped)
        });
        locked_or(&session, opened)
    }

    /// Closes the PDF that is open, so that switching between large PDFs never
    /// holds two in memory, and checks that there is enough for the next one.
    fn make_room_for_pdf(session: &Session, size: u64) -> Result<(), AppError> {
        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        let prev = crate::guard(&session.active_pdf).take();
        if let Some(prev) = prev {
            prev.cancel_and_drain();
        }
        check_pdf_memory_budget(size, pyxis_core::kdf::available_memory_kib())
    }

    /// Opens a `.pdf` file of the open disc image (`disc::inspect_disc`)
    /// the same way: decrypted straight from the image's vault pages into
    /// `Zeroizing` RAM, never extracted.
    pub fn open_disc_pdf(
        &self,
        disc_token: &str,
        index: usize,
        password: Option<Zeroizing<String>>,
    ) -> Result<PdfOpenResult, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        let disc = crate::disc::get_active_disc(&session, disc_token)?;
        let Some(member) = disc.image.entries.get(index) else {
            return Err(AppError::with(
                Problem::NotFound,
                "No such file on this disc.",
            ));
        };
        if crate::media::kind_of(&member.name) != "pdf" {
            return Err(AppError::with(
                Problem::InvalidInput,
                "This file is not a PDF document.",
            ));
        }
        let size = member.size;
        check_pdf_size(size)?;
        let entry_id = disc.entry_id;
        drop(disc);
        let opened = session.pdf_opening.run(|stopped| {
            Self::make_room_for_pdf(&session, size)?;
            let raw = self.read_disc_member_until(disc_token, index, max_pdf_bytes(), stopped)?;
            Self::open_pdf_bytes(&session, entry_id, raw, password, stopped)
        });
        locked_or(&session, opened)
    }

    /// The shared tail of [`AppService::open_pdf`] and
    /// [`AppService::open_disc_pdf`]: parses decrypted PDF bytes and makes
    /// them the session's one open PDF. `id` is the vault entry the bytes
    /// came from.
    fn open_pdf_bytes(
        session: &Session,
        id: EntryId,
        raw: Zeroizing<Vec<u8>>,
        password: Option<Zeroizing<String>>,
        stopped: &AtomicBool,
    ) -> Result<PdfOpenResult, AppError> {
        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        if !has_pdf_header(&raw) {
            return Err(AppError::with(
                Problem::InvalidInput,
                "This file does not have a valid PDF header.",
            ));
        }

        let size = raw.len() as u64;
        let pdf_data = PdfData::from(Arc::new(ZeroizingPdfBytes(raw)));
        let supplied_pw = password.as_ref().map(|p| p.as_str()).unwrap_or("");
        let has_user_pw = password.as_ref().is_some_and(|p| !p.is_empty());

        let parsed = catch_unwind(AssertUnwindSafe(|| {
            Pdf::new_with_password(pdf_data, supplied_pw)
        }))
        .map_err(|_| AppError::with(Problem::Other, "This PDF could not be parsed safely."))?;

        let pdf = match parsed {
            Ok(pdf) => pdf,
            Err(LoadPdfError::Decryption(DecryptionError::PasswordProtected)) => {
                if !has_user_pw {
                    return Ok(PdfOpenResult {
                        doc_token: None,
                        page_count: 0,
                        pages: Vec::new(),
                        encrypted: true,
                        password_required: true,
                    });
                }
                return Err(AppError::with(Problem::Other, "Wrong PDF password."));
            }
            Err(LoadPdfError::Decryption(DecryptionError::UnsupportedAlgorithm)) => {
                return Err(AppError::with(
                    Problem::Other,
                    "This PDF uses an unsupported encryption method.",
                ));
            }
            Err(LoadPdfError::Decryption(_)) => {
                return Err(AppError::with(
                    Problem::Other,
                    "This PDF has damaged or invalid encryption metadata.",
                ));
            }
            Err(LoadPdfError::Invalid) => {
                return Err(AppError::with(
                    Problem::Other,
                    "This PDF is damaged or unsupported.",
                ));
            }
        };

        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }

        let page_list = pdf.pages();
        if page_list.is_empty() {
            return Err(AppError::with(
                Problem::Other,
                "This PDF contains no pages.",
            ));
        }
        if page_list.len() > MAX_PDF_PAGES {
            return Err(AppError::with(
                Problem::InvalidInput,
                format!("PDF has too many pages to open safely (limit {MAX_PDF_PAGES})."),
            ));
        }

        let pages: Vec<PdfPageSize> = page_list
            .iter()
            .map(|p| sanitize_page_points(p.render_dimensions()))
            .collect();
        let page_count = pages.len() as u32;
        let doc_token = random_doc_token()?;
        let encrypted = has_user_pw;

        let active = Arc::new(ActivePdfSession {
            doc_token: Zeroizing::new(doc_token.clone()),
            entry_id: id,
            size,
            pdf,
            pages: pages.clone(),
            cancel: Arc::new(AtomicBool::new(false)),
            in_flight: Mutex::new(0),
            in_flight_done: Condvar::new(),
            searches: AtomicU64::new(0),
        });

        let prev = {
            let mut slot = crate::guard(&session.active_pdf);
            if session.closed.load(Ordering::SeqCst) {
                return Err(AppError::locked());
            }
            // `close_pdf` raises this before it looks into the slot.
            check_not_stopped(stopped)?;
            slot.replace(active)
        };
        if let Some(prev) = prev {
            prev.cancel_and_drain();
        }

        Ok(PdfOpenResult {
            doc_token: Some(doc_token),
            page_count,
            pages,
            encrypted,
            password_required: false,
        })
    }

    /// Renders a single PDF page to PNG bytes strictly inside Rust memory.
    pub fn render_pdf_page(
        &self,
        doc_token: &str,
        page_index: u32,
        target_width_px: u32,
    ) -> Result<PdfRenderedPage, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        let active = get_active_pdf(&session, doc_token)?;
        self.close_pdf_if_memory_is_low(&active, pyxis_core::kdf::available_memory_kib())?;

        let idx = page_index as usize;
        if idx >= active.pages.len() {
            return Err(AppError::with(
                Problem::InvalidInput,
                "PDF page index out of range.",
            ));
        }

        // Render inside an explicit scope so `in_flight` and `active` (holding
        // the decrypted PDF bytes) are dropped immediately once rasterization
        // finishes or cancels — before RGB conversion and PNG encoding (F12).
        let (pixmap, w, h) = {
            let _in_flight = active.enter_op()?;
            if session.closed.load(Ordering::SeqCst) || active.cancel.load(Ordering::SeqCst) {
                return Err(AppError::locked());
            }

            let page = active.pdf.pages().get(idx).ok_or_else(|| {
                AppError::with(Problem::InvalidInput, "PDF page index out of range.")
            })?;
            let raw_dims = page.render_dimensions();
            let (w, h, x_scale, y_scale) =
                compute_render_size(raw_dims, target_width_px, MAX_RENDER_DIM);

            let pixmap = catch_unwind(AssertUnwindSafe(|| {
                let cache = RenderCache::new();
                let interp = InterpreterSettings::default();
                let render_cfg = RenderSettings::default();
                render(
                    page,
                    &cache,
                    &interp,
                    &render_cfg,
                    &PixmapSettings {
                        x_scale,
                        y_scale,
                        bg_color: WHITE,
                    },
                )
            }))
            .map_err(|_| {
                AppError::with(
                    Problem::Other,
                    "This PDF page could not be rendered safely.",
                )
            })?;

            if session.closed.load(Ordering::SeqCst) || active.cancel.load(Ordering::SeqCst) {
                return Err(AppError::locked());
            }
            (pixmap, w, h)
        };
        drop(active);

        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }

        let rgb = pixmap_to_rgb(&pixmap)?;
        let mut png_bytes = Zeroizing::new(Vec::new());
        let encoder = PngEncoder::new_with_quality(
            Cursor::new(&mut *png_bytes),
            CompressionType::Fast,
            FilterType::Sub,
        );
        encoder
            .write_image(
                rgb.as_raw(),
                rgb.width(),
                rgb.height(),
                image::ExtendedColorType::Rgb8,
            )
            .map_err(|e| {
                AppError::with(Problem::Other, format!("Failed to encode PDF page: {e}"))
            })?;

        Ok(PdfRenderedPage {
            bytes: png_bytes,
            mime: "image/png",
            width: u32::from(w),
            height: u32::from(h),
        })
    }

    /// Searches text across all pages of the currently open PDF strictly in
    /// Rust memory (never touching disk or the system clipboard).
    pub fn search_pdf(&self, doc_token: &str, query: &str) -> Result<Vec<PdfSearchHit>, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        let active = get_active_pdf(&session, doc_token)?;
        self.close_pdf_if_memory_is_low(&active, pyxis_core::kdf::available_memory_kib())?;
        let _in_flight = active.enter_op()?;

        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        if trimmed.len() > MAX_SEARCH_QUERY_BYTES {
            return Err(AppError::with(
                Problem::InvalidInput,
                "Search query is too long.",
            ));
        }
        // The text of a page has one space where there are several.
        let words: Vec<_> = trimmed.split_whitespace().collect();
        let needle = words.join(" ").to_lowercase();
        let turn = active.searches.fetch_add(1, Ordering::SeqCst) + 1;
        let mut hits = Vec::new();
        let interp_settings = InterpreterSettings::default();

        for (idx, page) in active.pdf.pages().iter().enumerate() {
            if session.closed.load(Ordering::SeqCst) || active.cancel.load(Ordering::SeqCst) {
                return Err(AppError::locked());
            }
            if active.searches.load(Ordering::SeqCst) != turn {
                return Err(AppError::kind(Problem::Cancelled));
            }
            if hits.len() >= MAX_SEARCH_HITS {
                break;
            }

            let extracted = catch_unwind(AssertUnwindSafe(|| {
                let cache = InterpreterCache::new();
                let (pw, ph) = page.render_dimensions();
                let target = Rect::new(0.0, 0.0, f64::from(pw.max(1.0)), f64::from(ph.max(1.0)));
                let transform = hayro::hayro_interpret::util::TransformExt::to_kurbo(
                    &page.initial_transform(true),
                );
                let mut state = Context::new(
                    transform,
                    target,
                    &cache,
                    page.xref(),
                    interp_settings.clone(),
                );
                let mut collector = TextCollectorDevice::new();
                interpret_page(page, &mut state, &mut collector);
                collector.out
            }));

            let Ok(text) = extracted else {
                continue;
            };
            if text.is_empty() {
                continue;
            }
            let lowered = text.to_lowercase();
            let count = lowered.matches(&needle).count();
            if count > 0
                && let Some(pos) = lowered.find(&needle)
            {
                let start = crate::text::unlowered_index(&text, pos);
                let end = crate::text::unlowered_index(&text, pos + needle.len());
                let snippet = build_snippet(&text, start, end - start);
                hits.push(PdfSearchHit {
                    page_index: idx as u32,
                    match_count: count.min(u32::MAX as usize) as u32,
                    snippet,
                });
            }
        }

        Ok(hits)
    }

    /// A large PDF is closed before the system ends the whole app for it.
    fn close_pdf_if_memory_is_low(
        &self,
        active: &ActivePdfSession,
        available_kib: Option<u64>,
    ) -> Result<(), AppError> {
        check_open_pdf_memory(active.size, available_kib)
            .inspect_err(|_| self.close_pdf(Some(&active.doc_token)))
    }

    /// Closes the active PDF session, cancelling any in-flight work and
    /// waiting briefly (up to [`PDF_CLOSE_DRAIN_TIMEOUT`]) for in-flight
    /// renders/searches to drop their references and zeroize the PDF buffer.
    /// Without a token, a PDF that is still being opened is stopped as well.
    pub fn close_pdf(&self, doc_token: Option<&str>) {
        let Some(session) = self.current_session() else {
            return;
        };
        if doc_token.is_none() {
            session.pdf_opening.stop();
        }
        let prev = {
            let mut slot = crate::guard(&session.active_pdf);
            let should_clear = match (slot.as_ref(), doc_token) {
                (Some(active), Some(tok)) => {
                    bool::from(active.doc_token.as_bytes().ct_eq(tok.as_bytes()))
                }
                (Some(_), None) => true,
                (None, _) => false,
            };
            if should_clear { slot.take() } else { None }
        };
        if let Some(prev) = prev {
            prev.cancel_and_drain();
        }
    }
}

/// All of a PDF in the vault, decrypted part by part, so that Lock and the
/// viewer's Back don't wait for the rest of it.
fn read_whole_pdf(
    session: &Session,
    id: &EntryId,
    size: u64,
    part: u64,
    stopped: &AtomicBool,
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    // Whole vault pages: a page that two parts share is decrypted twice.
    let page = session.payload_per_page().map_or(1, u64::from).max(1);
    let part = page * (part / page).max(1);
    let mut out = whole_file_buffer(size)?;
    let mut pos = 0;
    while pos < size {
        check_not_stopped(stopped)?;
        let want = part.min(size - pos);
        let bytes = session.container_read_range(id, pos, want)?;
        if bytes.len() as u64 != want {
            return Err(AppError::kind(Problem::Damaged));
        }
        out.extend_from_slice(&bytes);
        pos += want;
    }
    Ok(out)
}

fn get_active_pdf(session: &Session, doc_token: &str) -> Result<Arc<ActivePdfSession>, AppError> {
    if session.closed.load(Ordering::SeqCst) {
        return Err(AppError::locked());
    }
    let slot = crate::guard(&session.active_pdf);
    match slot.as_ref() {
        Some(active) if bool::from(active.doc_token.as_bytes().ct_eq(doc_token.as_bytes())) => {
            Ok(Arc::clone(active))
        }
        _ => Err(AppError::with(
            Problem::NotFound,
            "The PDF document is no longer open.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::HostProviders;
    use lopdf::content::{Content, Operation};
    use lopdf::{
        Dictionary, Document, EncryptionState, EncryptionVersion, Object, Permissions, Stream,
    };
    use pyxis_core::container::Container;
    use pyxis_core::vault::Algorithm;

    fn make_sample_pdf(page_texts: &[&str], media_box: [i64; 4]) -> Vec<u8> {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let font_id = doc.add_object(Dictionary::from_iter(vec![
            ("Type", Object::Name(b"Font".to_vec())),
            ("Subtype", Object::Name(b"Type1".to_vec())),
            ("BaseFont", Object::Name(b"Helvetica".to_vec())),
        ]));
        let resources_id = doc.add_object(Dictionary::from_iter(vec![(
            "Font",
            Object::Dictionary(Dictionary::from_iter(vec![(
                "F1",
                Object::Reference(font_id),
            )])),
        )]));

        let mut kids = Vec::new();
        for text in page_texts {
            let content = Content {
                operations: vec![
                    Operation::new("BT", vec![]),
                    Operation::new(
                        "Tf",
                        vec![Object::Name(b"F1".to_vec()), Object::Integer(24)],
                    ),
                    Operation::new("Td", vec![Object::Integer(72), Object::Integer(700)]),
                    Operation::new("Tj", vec![Object::string_literal(*text)]),
                    Operation::new("ET", vec![]),
                ],
            };
            let content_id =
                doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
            let page_id = doc.add_object(Dictionary::from_iter(vec![
                ("Type", Object::Name(b"Page".to_vec())),
                ("Parent", Object::Reference(pages_id)),
                ("Contents", Object::Reference(content_id)),
                ("Resources", Object::Reference(resources_id)),
            ]));
            kids.push(Object::Reference(page_id));
        }

        doc.objects.insert(
            pages_id,
            Object::Dictionary(Dictionary::from_iter(vec![
                ("Type", Object::Name(b"Pages".to_vec())),
                ("Kids", Object::Array(kids)),
                ("Count", Object::Integer(page_texts.len() as i64)),
                (
                    "MediaBox",
                    Object::Array(media_box.iter().copied().map(Object::Integer).collect()),
                ),
            ])),
        );

        let catalog_id = doc.add_object(Dictionary::from_iter(vec![
            ("Type", Object::Name(b"Catalog".to_vec())),
            ("Pages", Object::Reference(pages_id)),
        ]));
        doc.trailer.set("Root", Object::Reference(catalog_id));
        doc.trailer.set(
            "ID",
            Object::Array(vec![
                Object::string_literal("0123456789abcdef"),
                Object::string_literal("0123456789abcdef"),
            ]),
        );

        let mut buf = Vec::new();
        doc.save_to(&mut buf).unwrap();
        buf
    }

    fn make_encrypted_pdf(text: &str, user_pw: &str) -> Vec<u8> {
        let plain = make_sample_pdf(&[text], [0, 0, 612, 792]);
        let mut doc = Document::load_mem(&plain).unwrap();
        let state = EncryptionState::try_from(EncryptionVersion::V2 {
            document: &doc,
            owner_password: "owner-secret-password",
            user_password: user_pw,
            key_length: 16,
            permissions: Permissions::PRINTABLE,
        })
        .unwrap();
        doc.encrypt(&state).unwrap();
        let mut buf = Vec::new();
        doc.save_to(&mut buf).unwrap();
        buf
    }

    fn setup_service() -> (tempfile::TempDir, Arc<AppService>) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("cfg");
        let data = dir.path().join("data");
        let vault_dir = dir.path().join("vault");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&vault_dir).unwrap();
        let (_h, key, lock, container) = Container::create_for_tests(
            &vault_dir,
            b"vault-pass-123",
            Algorithm::DEFAULT,
            4096,
            32,
        )
        .unwrap();
        let providers = HostProviders {
            paths: Arc::new(crate::providers::StaticPathsProvider {
                config_dir: Some(cfg),
                data_dir: Some(data),
            }),
            ..HostProviders::default()
        };
        let service = AppService::new(providers);
        let session = Arc::new(Session::new(vault_dir, key, lock, container));
        *crate::guard(&service.session) = Some(session);
        (dir, service)
    }

    #[test]
    fn pdf_inside_a_disc_image_opens_without_extracting() {
        let (_dir, svc) = setup_service();
        let pdf_bytes = make_sample_pdf(&["Disc page one"], [0, 0, 612, 792]);
        let mut b = pyxis_disc::testkit::IsoBuilder::new("docs");
        b.joliet = true;
        b.file("Manuals/guide.pdf", &pdf_bytes);
        b.file("notes.txt", b"not a pdf");
        let iso = b.build().bytes;
        let session = svc.current_session().unwrap();
        session.set_auto_grow(true);
        let id = session
            .container_add_from_reader("docs.iso", iso.len() as u64, &mut Cursor::new(&iso))
            .unwrap();
        let disc = svc.inspect_disc(store::to_hex(&id)).unwrap();
        let manuals = disc
            .root
            .children
            .iter()
            .find(|m| m.name == "Manuals")
            .unwrap();
        let folder = svc.list_disc_folder(&disc.token, manuals.index).unwrap();
        let guide = folder.children[0].index;
        let opened = svc.open_disc_pdf(&disc.token, guide, None).unwrap();
        assert_eq!(opened.page_count, 1);
        let tok = opened.doc_token.unwrap();
        let page = svc.render_pdf_page(&tok, 0, 300).unwrap();
        assert!(page.bytes.starts_with(&[0x89, b'P', b'N', b'G']));

        let notes = disc
            .root
            .children
            .iter()
            .find(|m| m.name == "notes.txt")
            .unwrap();
        assert!(svc.open_disc_pdf(&disc.token, notes.index, None).is_err());
        assert!(
            svc.open_disc_pdf("0123456789abcdef0123456789abcdef", guide, None)
                .is_err()
        );
        // Nothing was added to the vault but the image itself.
        assert_eq!(session.container_list().unwrap().len(), 1);
    }

    #[test]
    fn open_render_search_thumbnail_and_lock_cutoff() {
        let (_dir, svc) = setup_service();
        let pdf_bytes = make_sample_pdf(
            &["Hello Pyxis Vault", "Second Page Quantum Secret"],
            [0, 0, 612, 792],
        );
        let session = svc.current_session().unwrap();
        let id = session
            .container_add_from_reader(
                "docs/report.pdf",
                pdf_bytes.len() as u64,
                &mut Cursor::new(&pdf_bytes),
            )
            .unwrap();
        let hex = store::to_hex(&id);

        // Open plain PDF
        let opened = svc.open_pdf(&hex, None).unwrap();
        assert!(!opened.password_required);
        assert_eq!(opened.page_count, 2);
        let tok = opened.doc_token.expect("token");

        // Render page 0 -> valid PNG
        let rendered = svc.render_pdf_page(&tok, 0, 600).unwrap();
        assert_eq!(rendered.mime, "image/png");
        assert!(rendered.bytes.starts_with(&[0x89, b'P', b'N', b'G']));
        assert_eq!(rendered.width, 600);
        assert!(rendered.height > 700 && rendered.height < 850);

        // In-vault text search finds page 1 cleanly
        let hits = svc.search_pdf(&tok, "quantum").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].page_index, 1);
        assert_eq!(hits[0].match_count, 1);
        assert!(hits[0].snippet.contains("Quantum"));

        // Page-1 thumbnail generation produces valid JPEG within 256x256
        let thumb = make_pdf_thumbnail(&pdf_bytes).unwrap();
        assert_eq!(thumb.mime, "image/jpeg");
        assert!(pyxis_core::thumbs::classify_image(&thumb.bytes).is_ok());

        // Sealed gallery thumbnail via media::serve
        let reply = crate::media::serve(svc.current_session().as_deref(), &format!("/thumb/{hex}"));
        assert_eq!(reply.status, 200);
        assert_eq!(reply.content_type, "image/jpeg");

        // Lock cuts off rendering immediately
        svc.lock();
        let err = svc.render_pdf_page(&tok, 0, 400).unwrap_err();
        assert_eq!(err.code, "vault-locked");
    }

    #[test]
    fn password_protected_pdf_prompts_rejects_wrong_and_opens_with_correct_password() {
        let (_dir, svc) = setup_service();
        let enc_bytes = make_encrypted_pdf("Top Secret Balance Sheet", "bank-2026!");
        let session = svc.current_session().unwrap();
        let id = session
            .container_add_from_reader(
                "statement.pdf",
                enc_bytes.len() as u64,
                &mut Cursor::new(&enc_bytes),
            )
            .unwrap();
        let hex = store::to_hex(&id);

        // Without password -> password_required = true
        let prompt = svc.open_pdf(&hex, None).unwrap();
        assert!(prompt.password_required);
        assert!(prompt.doc_token.is_none());
        assert!(prompt.encrypted);

        // Wrong password -> clean error
        let bad = svc
            .open_pdf(&hex, Some(Zeroizing::new("wrong-pw".into())))
            .unwrap_err();
        assert!(bad.message.contains("Wrong PDF password"));

        // Correct password -> opens, renders, and searches cleanly
        let opened = svc
            .open_pdf(&hex, Some(Zeroizing::new("bank-2026!".into())))
            .unwrap();
        assert!(!opened.password_required);
        assert!(opened.encrypted);
        assert_eq!(opened.page_count, 1);
        let tok = opened.doc_token.unwrap();
        let rendered = svc.render_pdf_page(&tok, 0, 500).unwrap();
        assert!(rendered.bytes.starts_with(&[0x89, b'P', b'N', b'G']));
        let hits = svc.search_pdf(&tok, "balance").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].page_index, 0);

        // Explicit close wipes active session
        svc.close_pdf(Some(&tok));
        assert!(svc.render_pdf_page(&tok, 0, 500).is_err());
    }

    #[test]
    fn spoofed_pdf_and_giant_media_box_are_safely_handled() {
        let (_dir, svc) = setup_service();
        let session = svc.current_session().unwrap();

        // Spoofed non-PDF bytes with .pdf extension
        let fake = b"<html><script>alert(1)</script></html>";
        let fake_id = session
            .container_add_from_reader("evil.pdf", fake.len() as u64, &mut Cursor::new(fake))
            .unwrap();
        let err = svc.open_pdf(&store::to_hex(&fake_id), None).unwrap_err();
        assert!(err.message.contains("valid PDF header"));

        // Giant MediaBox bomb (500,000 x 500,000 pt) is clamped safely
        let (w, h, _, _) = compute_render_size((500_000.0, 500_000.0), 10_000, MAX_RENDER_DIM);
        assert!(w <= MAX_RENDER_DIM && h <= MAX_RENDER_DIM);
        assert!(u64::from(w) * u64::from(h) <= MAX_RENDER_PIXELS);

        // Extreme tall banner aspect ratio is also clamped safely
        let (bw, bh, _, _) = compute_render_size((10.0, 100_000.0), 2000, MAX_RENDER_DIM);
        assert!(bw <= MAX_RENDER_DIM && bh <= MAX_RENDER_DIM);
        assert!(u64::from(bw) * u64::from(bh) <= MAX_RENDER_PIXELS);
    }

    fn add(svc: &AppService, name: &str, bytes: &[u8]) -> String {
        let session = svc.current_session().unwrap();
        let id = session
            .container_add_from_reader(name, bytes.len() as u64, &mut Cursor::new(bytes))
            .unwrap();
        store::to_hex(&id)
    }

    #[test]
    fn tokens_page_bounds_queries_and_lock_are_enforced() {
        let (_dir, svc) = setup_service();
        let one = add(
            &svc,
            "one.pdf",
            &make_sample_pdf(&["First"], [0, 0, 612, 792]),
        );
        let two = add(
            &svc,
            "two.pdf",
            &make_sample_pdf(&["Second"], [0, 0, 612, 792]),
        );

        let tok1 = svc.open_pdf(&one, None).unwrap().doc_token.unwrap();
        assert_eq!(tok1.len(), 32);
        // Out-of-range page and a guessed token are refused.
        let err = svc.render_pdf_page(&tok1, 1, 400).unwrap_err();
        assert_eq!(err.code, "invalid-input");
        let err = svc.render_pdf_page(&"0".repeat(32), 0, 400).unwrap_err();
        assert_eq!(err.code, "not-found");

        // Opening another PDF replaces (and wipes) the first one.
        let tok2 = svc.open_pdf(&two, None).unwrap().doc_token.unwrap();
        assert_ne!(tok1, tok2);
        assert_eq!(
            svc.render_pdf_page(&tok1, 0, 400).unwrap_err().code,
            "not-found"
        );
        // close_pdf with a stale token leaves the current one open.
        svc.close_pdf(Some(&tok1));
        assert!(svc.render_pdf_page(&tok2, 0, 400).is_ok());

        // Search: empty is a no-op, too long is refused.
        assert!(svc.search_pdf(&tok2, "   ").unwrap().is_empty());
        let long = "x".repeat(MAX_SEARCH_QUERY_BYTES + 1);
        assert_eq!(
            svc.search_pdf(&tok2, &long).unwrap_err().code,
            "invalid-input"
        );
        assert_eq!(svc.search_pdf(&tok2, "SECOND").unwrap().len(), 1);

        // Lock cuts off search and open as well as rendering.
        svc.lock();
        assert_eq!(
            svc.search_pdf(&tok2, "second").unwrap_err().code,
            "vault-locked"
        );
        assert_eq!(svc.open_pdf(&one, None).unwrap_err().code, "vault-locked");
    }

    #[test]
    fn non_pdfs_and_damaged_pdfs_are_refused_cleanly() {
        let (_dir, svc) = setup_service();
        // Wrong extension: refused before any byte is decrypted.
        let txt = add(
            &svc,
            "notes.txt",
            &make_sample_pdf(&["x"], [0, 0, 612, 792]),
        );
        assert_eq!(svc.open_pdf(&txt, None).unwrap_err().code, "invalid-input");
        assert_eq!(
            svc.open_pdf("not-an-id", None).unwrap_err().code,
            "invalid-input"
        );
        // A PDF header followed by garbage, and a truncated real PDF.
        let garbage = add(&svc, "garbage.pdf", b"%PDF-1.7\n\x00\xff garbage garbage");
        assert!(svc.open_pdf(&garbage, None).is_err());
        let real = make_sample_pdf(&["Cut short"], [0, 0, 612, 792]);
        let cut = add(&svc, "cut.pdf", &real[..real.len() / 3]);
        if let Ok(opened) = svc.open_pdf(&cut, None) {
            // A lenient parser may recover pages; rendering must still be safe.
            let tok = opened.doc_token.unwrap();
            let _ = svc.render_pdf_page(&tok, 0, 300);
        }
        assert!(make_pdf_thumbnail(b"%PDF-1.7\n garbage").is_err());
        assert!(make_pdf_thumbnail(b"<html>").is_err());
    }

    #[test]
    fn active_content_is_inert() {
        // /OpenAction JavaScript and a /URI link annotation: the document
        // opens and renders, and nothing is executed or fetched (hayro has
        // no JavaScript engine and Pyxis never follows actions).
        let plain = make_sample_pdf(&["Click me"], [0, 0, 612, 792]);
        let mut doc = Document::load_mem(&plain).unwrap();
        let js = doc.add_object(Dictionary::from_iter(vec![
            ("S", Object::Name(b"JavaScript".to_vec())),
            (
                "JS",
                Object::string_literal("app.launchURL('https://evil.invalid')"),
            ),
        ]));
        let uri = doc.add_object(Dictionary::from_iter(vec![
            ("Type", Object::Name(b"Annot".to_vec())),
            ("Subtype", Object::Name(b"Link".to_vec())),
            (
                "Rect",
                Object::Array(vec![0.into(), 0.into(), 100.into(), 100.into()]),
            ),
            (
                "A",
                Object::Dictionary(Dictionary::from_iter(vec![
                    ("S", Object::Name(b"URI".to_vec())),
                    ("URI", Object::string_literal("https://evil.invalid")),
                ])),
            ),
        ]));
        let root = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
        doc.get_object_mut(root)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set("OpenAction", Object::Reference(js));
        let first_page = *doc.get_pages().values().next().unwrap();
        doc.get_object_mut(first_page)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set("Annots", Object::Array(vec![Object::Reference(uri)]));
        let mut bytes = Vec::new();
        doc.save_to(&mut bytes).unwrap();

        let (_dir, svc) = setup_service();
        let id = add(&svc, "active.pdf", &bytes);
        let tok = svc.open_pdf(&id, None).unwrap().doc_token.unwrap();
        let page = svc.render_pdf_page(&tok, 0, 300).unwrap();
        assert!(page.bytes.starts_with(&[0x89, b'P', b'N', b'G']));
        assert!(make_pdf_thumbnail(&bytes).is_ok());
    }

    #[test]
    fn hostile_page_sizes_and_header_scan_window() {
        for raw in [
            (f32::NAN, f32::NAN),
            (-10.0, -10.0),
            (0.0, 0.0),
            (0.5, 0.5),
            (f32::INFINITY, 1e9),
        ] {
            let pt = sanitize_page_points(raw);
            assert_eq!((pt.width_pt, pt.height_pt), (612.0, 792.0), "{raw:?}");
        }
        let ok = sanitize_page_points((595.0, 842.0));
        assert_eq!((ok.width_pt, ok.height_pt), (595.0, 842.0));

        // `%PDF-` must start within the first 1024 bytes.
        let mut at_edge = vec![b' '; PDF_HEADER_SCAN_LEN - 5];
        at_edge.extend_from_slice(b"%PDF-1.7");
        assert!(has_pdf_header(&at_edge));
        let mut too_late = vec![b' '; PDF_HEADER_SCAN_LEN - 4];
        too_late.extend_from_slice(b"%PDF-1.7");
        assert!(!has_pdf_header(&too_late));
        assert!(!has_pdf_header(b""));
    }

    #[test]
    fn pdf_memory_budget_allows_headroom_and_refuses_low_ram() {
        assert_eq!(MAX_PDF_BYTES_DESKTOP, 512 * 1024 * 1024);
        assert_eq!(MAX_PDF_THUMB_BYTES_DESKTOP, 100 * 1024 * 1024);

        // Unknown free RAM (Windows/macOS) falls back to the static ceiling.
        assert!(check_pdf_memory_budget(400 * 1024 * 1024, None).is_ok());

        // 400 MiB PDF needs 2*400 + 128 = 928 MiB free.
        assert!(check_pdf_memory_budget(400 * 1024 * 1024, Some(928 * 1024)).is_ok());
        let err = check_pdf_memory_budget(400 * 1024 * 1024, Some(512 * 1024)).unwrap_err();
        assert_eq!(err.code, "not-enough-memory");
    }

    #[test]
    fn a_phone_opens_as_much_as_a_desktop_and_a_tv_does_not() {
        const MIB: u64 = 1024 * 1024;
        assert_eq!(max_pdf_bytes_on(Platform::Desktop, false), 512 * MIB);
        assert_eq!(max_pdf_bytes_on(Platform::Android, false), 512 * MIB);
        assert_eq!(max_pdf_bytes_on(Platform::Android, true), 64 * MIB);
        // Covers are made while browsing: they did not grow with the viewer.
        assert_eq!(MAX_PDF_THUMB_BYTES_ANDROID, 64 * MIB);
    }

    #[test]
    fn a_pdf_is_read_in_parts_until_it_is_stopped_or_locked() {
        let (_dir, svc) = setup_service();
        let session = svc.current_session().unwrap();
        let data: Vec<u8> = (0..30_000u32).map(|i| (i % 251) as u8).collect();
        let size = data.len() as u64;
        let id = store::from_hex(&add(&svc, "parts.pdf", &data)).unwrap();
        let go = AtomicBool::new(false);
        let page = u64::from(session.payload_per_page().unwrap());
        // Smaller than a page, not a multiple of one, one page, all at once.
        for part in [1, page + 7, page, 2 * page, size * 2] {
            let read = read_whole_pdf(&session, &id, size, part, &go).unwrap();
            assert_eq!(*read, data, "in parts of {part}");
        }
        // The file is not as long as it was said to be.
        assert!(read_whole_pdf(&session, &id, size + 1, page, &go).is_err());

        let stopped = AtomicBool::new(true);
        let err = read_whole_pdf(&session, &id, size, page, &stopped).unwrap_err();
        assert_eq!(err.code, "cancelled");
        svc.lock();
        let err = read_whole_pdf(&session, &id, size, page, &go).unwrap_err();
        assert_eq!(err.code, "vault-locked");
    }

    #[test]
    fn a_buffer_there_is_no_room_for_is_an_error() {
        assert_eq!(whole_file_buffer(100).unwrap().capacity(), 100);
        let err = whole_file_buffer(u64::MAX).unwrap_err();
        assert_eq!(err.code, "not-enough-memory");
    }

    /// Runs `open` on another thread until it is told to stop, and calls
    /// `meanwhile` when it runs.
    fn while_opening(opening: &PdfOpening, meanwhile: impl FnOnce(&AtomicBool)) {
        let is_open = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                opening.run(|stopped| {
                    is_open.store(true, Ordering::SeqCst);
                    let deadline = Instant::now() + Duration::from_secs(20);
                    while !stopped.load(Ordering::SeqCst) {
                        assert!(Instant::now() < deadline, "nobody stopped it");
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    is_open.store(false, Ordering::SeqCst);
                    Ok(())
                })
            });
            while !is_open.load(Ordering::SeqCst) && !first.is_finished() {
                std::thread::yield_now();
            }
            meanwhile(&is_open);
            assert!(first.join().unwrap().is_ok());
        });
    }

    #[test]
    fn the_next_pdf_stops_the_one_being_opened_and_waits_until_it_is_gone() {
        let opening = PdfOpening::default();
        while_opening(&opening, |is_open| {
            let was_open = opening.run(|_| Ok(is_open.load(Ordering::SeqCst)));
            assert!(!was_open.unwrap(), "two PDFs in memory");
        });
        // An error of a read that was cut off is reported as what it is.
        let err = opening
            .run(|stopped| {
                stopped.store(true, Ordering::SeqCst);
                Err::<(), _>(AppError::kind(Problem::Unreachable))
            })
            .unwrap_err();
        assert_eq!(err.code, "cancelled");
    }

    #[test]
    fn closing_without_a_token_stops_a_pdf_that_is_being_opened() {
        let (_dir, svc) = setup_service();
        let session = svc.current_session().unwrap();
        while_opening(&session.pdf_opening, |_| {
            // The viewer of another PDF does not stop this one.
            svc.close_pdf(Some("0123456789abcdef0123456789abcdef"));
            assert!(!crate::guard(&session.pdf_opening.newest).load(Ordering::SeqCst));
            svc.close_pdf(None);
        });
        // And the next one opens as always.
        let pdf = add(&svc, "a.pdf", &make_sample_pdf(&["A"], [0, 0, 612, 792]));
        assert!(svc.open_pdf(&pdf, None).unwrap().doc_token.is_some());
    }

    #[test]
    fn a_large_pdf_is_closed_when_memory_runs_out_and_a_small_one_is_not() {
        let low = Some(PDF_MEMORY_HEADROOM_BYTES / 1024 - 1);
        let enough = Some(PDF_MEMORY_HEADROOM_BYTES / 1024);
        let (_dir, svc) = setup_service();
        let session = svc.current_session().unwrap();
        let pdf = add(&svc, "a.pdf", &make_sample_pdf(&["A"], [0, 0, 612, 792]));
        let token = svc.open_pdf(&pdf, None).unwrap().doc_token.unwrap();

        let active = get_active_pdf(&session, &token).unwrap();
        assert!(svc.close_pdf_if_memory_is_low(&active, low).is_ok());
        assert!(svc.render_pdf_page(&token, 0, 100).is_ok());
        drop(active);

        // The same PDF, as if it were large.
        let mut active = crate::guard(&session.active_pdf).take().unwrap();
        Arc::get_mut(&mut active).unwrap().size = PDF_CLOSE_WHEN_LOW_BYTES + 1;
        *crate::guard(&session.active_pdf) = Some(Arc::clone(&active));
        for fine in [enough, None] {
            assert!(svc.close_pdf_if_memory_is_low(&active, fine).is_ok());
        }
        let err = svc.close_pdf_if_memory_is_low(&active, low).unwrap_err();
        assert_eq!(err.code, "not-enough-memory");
        assert!(crate::guard(&session.active_pdf).is_none());
    }

    #[test]
    fn pdf_open_result_debug_never_prints_doc_token() {
        let secret = "svc-pdf-token-secret-777";
        let res = PdfOpenResult {
            doc_token: Some(secret.into()),
            page_count: 5,
            pages: vec![PdfPageSize {
                width_pt: 595.0,
                height_pt: 842.0,
            }],
            encrypted: true,
            password_required: false,
        };
        let shown = format!("{res:?}");
        assert!(!shown.contains(secret), "doc_token leaked: {shown}");
        assert!(shown.contains("page_count: 5"));
        assert!(shown.contains("encrypted: true"));
        assert!(shown.contains(".."));
    }

    #[test]
    fn close_pdf_drains_in_flight_op_and_respects_timeout_bound() {
        let (_dir, svc) = setup_service();
        let pdf_bytes = make_sample_pdf(&["Drain Test"], [0, 0, 612, 792]);
        let session = svc.current_session().unwrap();
        let id = session
            .container_add_from_reader(
                "docs/drain.pdf",
                pdf_bytes.len() as u64,
                &mut Cursor::new(pdf_bytes),
            )
            .unwrap();
        let id_hex = store::to_hex(&id);

        let opened = svc.open_pdf(&id_hex, None).unwrap();
        let token = opened.doc_token.unwrap();
        let active = get_active_pdf(&session, &token).unwrap();
        let weak = Arc::downgrade(&active);

        // 1. Short in-flight render: close_pdf waits for it to finish and drop
        // its Arc<ActivePdfSession> before returning.
        let entered = Arc::new(AtomicBool::new(false));
        let entered_w = Arc::clone(&entered);
        let worker_active = Arc::clone(&active);
        let worker = std::thread::spawn(move || {
            let _guard = worker_active.enter_op().unwrap();
            entered_w.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(40));
            drop(_guard);
            drop(worker_active);
        });
        drop(active);

        while !entered.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        svc.close_pdf(Some(&token));
        worker.join().unwrap();
        assert!(
            weak.upgrade().is_none(),
            "ActivePdfSession must be dropped once in-flight op drains"
        );

        // 2. Slow in-flight op exceeding the bound: cancel_and_drain_for
        // returns promptly instead of blocking indefinitely.
        let opened2 = svc.open_pdf(&id_hex, None).unwrap();
        let token2 = opened2.doc_token.unwrap();
        let active2 = get_active_pdf(&session, &token2).unwrap();
        let weak2 = Arc::downgrade(&active2);
        let release = Arc::new(AtomicBool::new(false));
        let release_w = Arc::clone(&release);
        let entered2 = Arc::new(AtomicBool::new(false));
        let entered2_w = Arc::clone(&entered2);
        let worker_active2 = Arc::clone(&active2);
        let worker2 = std::thread::spawn(move || {
            let _guard = worker_active2.enter_op().unwrap();
            entered2_w.store(true, Ordering::SeqCst);
            while !release_w.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            drop(_guard);
            drop(worker_active2);
        });

        while !entered2.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        let start = Instant::now();
        active2.cancel_and_drain_for(Duration::from_millis(30));
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "bounded drain took too long: {elapsed:?}"
        );
        assert!(
            active2.enter_op().is_err(),
            "cancelled session must refuse new ops"
        );

        // Release worker and drop remaining strong refs -> weak2 expires.
        release.store(true, Ordering::SeqCst);
        worker2.join().unwrap();
        drop(active2);
        svc.close_pdf(Some(&token2));
        assert!(weak2.upgrade().is_none());
    }

    /// A PDF of one page with this content, and this picture as `Im1`.
    fn pdf_with(content: &[u8], picture: Option<Stream>) -> Vec<u8> {
        let mut doc = Document::load_mem(&make_sample_pdf(&["x"], [0, 0, 612, 792])).unwrap();
        let page = *doc.get_pages().get(&1).unwrap();
        if let Some(picture) = picture {
            let id = doc.add_object(picture);
            doc.add_xobject(page, b"Im1".to_vec(), id).unwrap();
        }
        doc.change_page_content(page, content.to_vec()).unwrap();
        let mut buf = Vec::new();
        doc.save_to(&mut buf).unwrap();
        buf
    }

    fn search(svc: &AppService, token: &str, query: &str) -> Vec<PdfSearchHit> {
        svc.search_pdf(token, query).unwrap()
    }

    #[test]
    fn words_are_found_whatever_is_between_them() {
        let (_dir, svc) = setup_service();
        let content = b"BT /F1 24 Tf 72 700 Td \
            [(An) 20 (nual) -300 (Re) -40 (port)] TJ \
            200 0 Td (Total) Tj 0 -30 Td (Income) Tj \
            0 -30 Td [(two  ) -500 (spaces)] TJ ET \
            BT /F1 24 Tf 2 Tr 72 500 Td (Outlined) Tj ET";
        let pdf = add(&svc, "a.pdf", &pdf_with(content, None));
        let token = svc.open_pdf(&pdf, None).unwrap().doc_token.unwrap();
        for query in [
            "annual report",
            "Annual  Report",
            "report total income",
            "income two spaces",
        ] {
            let hits = search(&svc, &token, query);
            assert_eq!(hits.len(), 1, "{query}");
            assert!(hits[0].snippet.contains("Annual Report Total"), "{hits:?}");
        }
        assert!(search(&svc, &token, "annualreport").is_empty());
        assert!(search(&svc, &token, "an nual").is_empty());
        // Filled and outlined is one word, not two.
        assert_eq!(search(&svc, &token, "outlined")[0].match_count, 1);
    }

    #[test]
    fn lock_stops_a_pdf_that_is_being_opened_or_waits_for_it() {
        let (_dir, svc) = setup_service();
        let session = svc.current_session().unwrap();
        while_opening(&session.pdf_opening, |_| svc.lock());
        let size = 1024 * 1024;
        let err = AppService::make_room_for_pdf(&session, size).unwrap_err();
        assert_eq!(err.code, "vault-locked");
        let err = locked_or(&session, Err::<(), _>(AppError::kind(Problem::Cancelled)));
        assert_eq!(err.unwrap_err().code, "vault-locked");
    }

    /// `len` zeros, packed twice.
    fn packed_twice(len: u64) -> Vec<u8> {
        fn deflated(data: &mut dyn std::io::Read) -> Vec<u8> {
            use std::io::Write;
            let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zip.start_file("x", options).unwrap();
            std::io::copy(data, &mut zip).unwrap();
            zip.flush().unwrap();
            let mut zip = zip::ZipArchive::new(zip.finish().unwrap()).unwrap();
            let mut raw = Vec::new();
            std::io::copy(&mut zip.by_index_raw(0).unwrap(), &mut raw).unwrap();
            raw
        }
        let once = deflated(&mut std::io::Read::take(std::io::repeat(0), len));
        deflated(&mut once.as_slice())
    }

    #[test]
    fn a_small_pdf_cannot_take_much_memory() {
        use hayro::hayro_syntax::object::Object as Parsed;
        use hayro::hayro_syntax::object::stream::ImageDecodeParams;

        let flate = || Object::Name(b"FlateDecode".to_vec());
        let picture = |len: u64, side: i64| {
            let dict = Dictionary::from_iter(vec![
                ("Type", Object::Name(b"XObject".to_vec())),
                ("Subtype", Object::Name(b"Image".to_vec())),
                ("Width", Object::Integer(side)),
                ("Height", Object::Integer(side)),
                ("BitsPerComponent", Object::Integer(8)),
                ("ColorSpace", Object::Name(b"DeviceGray".to_vec())),
                ("Filter", Object::Array(vec![flate(), flate()])),
            ]);
            pdf_with(
                b"q 600 0 0 700 0 0 cm /Im1 Do Q",
                Some(Stream::new(dict, packed_twice(len))),
            )
        };
        let unpacked = |bytes: &[u8], side: u32| {
            let pdf = Pdf::new(PdfData::from(Arc::new(bytes.to_vec()))).unwrap();
            let params = ImageDecodeParams {
                width: side,
                height: side,
                ..ImageDecodeParams::default()
            };
            let lengths: Vec<_> = (pdf.objects().into_iter())
                .filter_map(|object| match object {
                    Parsed::Stream(stream) if stream.filters().len() == 2 => {
                        Some(stream.decoded_image(&params).ok().map(|d| d.data.len()))
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(lengths.len(), 1);
            lengths[0]
        };

        // An ordinary picture is as it was.
        assert_eq!(unpacked(&picture(1_000_000, 1000), 1000), Some(1_000_000));
        // Too much data, whatever size the picture says it has.
        let bomb = picture(300 << 20, 1000);
        assert!(bomb.len() < 10_000, "{}", bomb.len());
        assert_eq!(unpacked(&bomb, 1000), Some(0));
        assert!(make_pdf_thumbnail(&bomb).is_ok());
        // Little data, but a picture of 400 million pixels.
        let huge = picture(1000, 20_000);
        assert_eq!(unpacked(&huge, 20_000), None);
        assert!(make_pdf_thumbnail(&huge).is_ok());
    }
}
