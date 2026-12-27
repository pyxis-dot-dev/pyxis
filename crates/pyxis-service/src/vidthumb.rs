//! Desktop video thumbnails, made with the system `ffmpeg`.
//!
//! WebKitGTK often hands the page a black frame (even after waiting for a
//! painted picture), so on Linux and Windows we do what file managers do:
//! ask `ffmpeg` (found on `PATH`) for one small JPEG. Android still grabs
//! a frame in the webview, where that path works.
//!
//! # No plaintext on disk
//!
//! The decrypted video is never written to a temp file. `ffmpeg` reads it
//! over the existing authenticated loopback HTTP server (`loopback.rs`),
//! which already supports HTTP Range requests. That is what makes MP4s
//! with the `moov` atom at the end (not "faststart") work: `ffmpeg` can
//! seek to the end to read the index, then jump to the frame it wants.
//! Piping the bytes on stdin cannot seek backwards, so it is a poor fit
//! for those files. The URL carries the same secret session token the
//! page already uses; `ffmpeg` sends no `Origin` header, which the
//! server already allows (the token is the real gate).
//!
//! The JPEG comes back on stdout. All-black frames are refused; we try a
//! couple of later timestamps, then give up and leave the ▶ tile. The
//! bytes are sealed through the same path as `save_video_thumb`.

#![cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]

use std::collections::HashMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, Once, OnceLock, mpsc};
use std::time::{Duration, Instant};

/// Longest edge of the JPEG we ask `ffmpeg` for (same as the page's cap).
pub const MAX_SIDE: u32 = 320;
/// Cap on the raw JPEG frame read from `ffmpeg` stdout before fitting into
/// `pyxis_core::thumbs::THUMB_MAX_IMAGE` (64 KiB - 1).
pub const MAX_RAW_FRAME_BYTES: usize = 512 * 1024;
/// `ffmpeg -q:v` (2–5 is typical for a 320 px JPEG; lower is better).
pub const JPEG_Q: &str = "3";
/// Give up and kill `ffmpeg` after this long.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);
/// At most this many `ffmpeg`/`ffprobe` runs at once (the page already
/// queues one by one; this is a backstop).
pub const MAX_CONCURRENT: usize = 1;
/// First seek is ~10% of the duration, never past this many seconds.
pub const MAX_SEEK_SEC: f64 = 30.0;
/// A decoded "no picture yet" frame is typically solid 0. A dark scene
/// almost always has some pixels brighter than this.
pub const BLACK_MAX_CHANNEL: u8 = 8;
/// If fewer than this fraction of pixels are brighter, the frame is unused.
pub const BLACK_MIN_BRIGHT_FRACTION: f64 = 0.005;

/// Why a grab failed. The command turns every one of these into a quiet
/// `Ok(false)` (the ▶ tile) except when the vault is locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrabError {
    /// `ffmpeg` was not on `PATH`.
    Missing,
    /// The process ran longer than the timeout and was killed.
    Timeout,
    /// Lock / Cancel was raised while we were running.
    Cancelled,
    /// `ffmpeg` wrote more than `THUMB_MAX_IMAGE` (the sealed-thumb cap).
    TooLarge,
    /// The JPEG decoded but every attempt was (near-)all black.
    Black,
    /// `ffmpeg` failed, or the output was not a usable JPEG.
    Failed,
}

/// `ffmpeg` arguments to grab one JPEG from `url` at `seek_secs`.
///
/// `-ss` is *before* `-i` so `ffmpeg` can HTTP-Range to the right place
/// instead of decoding from the start. Output is stdout (`image2pipe`);
/// there is no output path. Protocols are locked down to http/tcp/pipe
/// so a mistaken path cannot become a file read or write.
pub fn grab_args(url: &str, seek_secs: f64) -> Vec<String> {
    grab_args_with_format(url, seek_secs, None)
}

/// Same as [`grab_args`], optionally pinning FFmpeg's input demuxer (`-f <fmt>`,
/// e.g. `Some("avi")` for `.avi` entries so FFmpeg cannot auto-probe another demuxer).
pub fn grab_args_with_format(
    url: &str,
    seek_secs: f64,
    forced_format: Option<&str>,
) -> Vec<String> {
    let seek = if seek_secs.is_finite() && seek_secs > 0.0 {
        format!("{seek_secs:.3}")
    } else {
        "0".to_string()
    };
    // Cap both width and height at MAX_SIDE while preserving aspect ratio and
    // keeping both dimensions even for the mjpeg encoder (so tall portrait
    // videos do not exceed MAX_SIDE in height or blow past the thumbnail cap).
    let vf = format!(
        "scale={MAX_SIDE}:{MAX_SIDE}:force_original_aspect_ratio=decrease:force_divisible_by=2"
    );
    let mut args = vec![
        "-hide_banner".into(),
        "-loglevel".into(),
        "error".into(),
        "-nostdin".into(),
        "-protocol_whitelist".into(),
        "http,tcp,pipe".into(),
        "-ss".into(),
        seek,
    ];
    if let Some(fmt) = forced_format {
        args.push("-f".into());
        args.push(fmt.to_string());
    }
    args.extend([
        "-i".into(),
        url.to_string(),
        "-an".into(),
        "-frames:v".into(),
        "1".into(),
        "-vf".into(),
        vf,
        "-q:v".into(),
        JPEG_Q.into(),
        "-f".into(),
        "image2pipe".into(),
        "-c:v".into(),
        "mjpeg".into(),
        "-".into(),
    ]);
    args
}

/// `ffprobe` arguments to read the duration of the same URL.
pub fn probe_args(url: &str) -> Vec<String> {
    probe_args_with_format(url, None)
}

/// Same as [`probe_args`], optionally pinning FFprobe's input demuxer (`-f <fmt>`).
pub fn probe_args_with_format(url: &str, forced_format: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "-hide_banner".into(),
        "-loglevel".into(),
        "error".into(),
        "-protocol_whitelist".into(),
        "http,tcp,pipe".into(),
    ];
    if let Some(fmt) = forced_format {
        args.push("-f".into());
        args.push(fmt.to_string());
    }
    args.extend([
        "-show_entries".into(),
        "format=duration".into(),
        "-of".into(),
        "default=nokey=1:noprint_wrappers=1".into(),
        url.to_string(),
    ]);
    args
}

/// Seek points: ~10% (capped), then 25% and 50% if those are later.
/// `None` (probe failed) falls back to 3 s then the first frame.
pub fn seek_times(duration: Option<f64>) -> Vec<f64> {
    let Some(duration) = duration.filter(|d| *d > 0.0 && d.is_finite()) else {
        return vec![3.0, 0.0];
    };
    if duration < 0.25 {
        return vec![0.0];
    }
    let tenth = duration * 0.1;
    let end = (duration - 0.05).max(0.0);
    let first = tenth.min(MAX_SEEK_SEC).min(end);
    let later = [duration * 0.25, duration * 0.5]
        .into_iter()
        .map(|t| t.min(end))
        .filter(|t| *t > first + 0.05);
    let mut out = vec![first];
    out.extend(later);
    out
}

/// True when `samples` (`channels` bytes/pixel, no padding) is a solid
/// unused frame, not a dark scene.
pub fn is_nearly_black(samples: &[u8], channels: usize) -> bool {
    if channels == 0 {
        return true;
    }
    let pixels = samples.len() / channels;
    if pixels == 0 {
        return true;
    }
    let used = channels.min(3);
    let mut bright = 0usize;
    for pixel in samples.chunks(channels).take(pixels) {
        if pixel.iter().take(used).any(|c| *c > BLACK_MAX_CHANNEL) {
            bright += 1;
        }
    }
    (bright as f64) / (pixels as f64) < BLACK_MIN_BRIGHT_FRACTION
}

/// Decode a JPEG and report whether it is (near-)all black. Invalid
/// JPEGs are `Failed`, not `Black`.
pub fn jpeg_is_nearly_black(bytes: &[u8]) -> Result<bool, GrabError> {
    // ffmpeg was asked for at most MAX_SIDE pixels a side; refuse anything
    // much bigger before allocating for it.
    let mut reader = image::ImageReader::new(io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| GrabError::Failed)?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_SIDE * 2);
    limits.max_image_height = Some(MAX_SIDE * 2);
    limits.max_alloc = Some(16 * 1024 * 1024);
    reader.limits(limits);
    let img = reader.decode().map_err(|_| GrabError::Failed)?;
    let rgb = img.to_rgb8();
    Ok(is_nearly_black(rgb.as_raw(), 3))
}

/// Look up `ffmpeg` on `PATH` (and `ffmpeg.exe` on Windows). The result
/// is cached for the process.
pub fn find_ffmpeg() -> Option<PathBuf> {
    static FOUND: OnceLock<Option<PathBuf>> = OnceLock::new();
    FOUND.get_or_init(|| find_on_path("ffmpeg")).clone()
}

/// Look up `ffprobe` next to `ffmpeg`, or on `PATH`. A found path is cached
/// per `ffmpeg` path; a miss is not, so installing ffprobe while the app
/// runs is picked up (a miss only costs a few file checks).
pub fn find_ffprobe(ffmpeg: &Path) -> Option<PathBuf> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, PathBuf>>> = OnceLock::new();
    let map = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = map.lock()
        && let Some(cached) = guard.get(ffmpeg)
    {
        return Some(cached.clone());
    }
    let resolved = resolve_ffprobe(ffmpeg)?;
    if let Ok(mut guard) = map.lock() {
        guard.insert(ffmpeg.to_path_buf(), resolved.clone());
    }
    Some(resolved)
}

fn resolve_ffprobe(ffmpeg: &Path) -> Option<PathBuf> {
    if let Some(dir) = ffmpeg.parent() {
        let sibling = dir.join(ffprobe_name());
        if is_runnable(&sibling) {
            return Some(sibling);
        }
    }
    find_on_path("ffprobe")
}

fn ffprobe_name() -> &'static str {
    if cfg!(windows) {
        "ffprobe.exe"
    } else {
        "ffprobe"
    }
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(name);
        if is_runnable(&cand) {
            return Some(cand);
        }
        if cfg!(windows) && !name.ends_with(".exe") {
            let exe = dir.join(format!("{name}.exe"));
            if is_runnable(&exe) {
                return Some(exe);
            }
        }
    }
    None
}

#[cfg(unix)]
fn is_runnable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.is_file()
        && path
            .metadata()
            .is_ok_and(|meta| meta.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_runnable(path: &Path) -> bool {
    path.is_file()
}

/// Log once (to stderr, no URL, no token) that `ffmpeg` is missing.
pub fn log_missing_once() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        eprintln!(
            "pyxis: ffmpeg was not found on PATH; desktop video thumbnails will show the play icon. Install ffmpeg to enable them (Arch: pacman -S ffmpeg; Windows: place ffmpeg on PATH)."
        );
    });
}

/// Process-wide cap so two UI pages cannot spawn a pile of decoders.
fn slots() -> &'static (Mutex<usize>, Condvar) {
    static SLOTS: OnceLock<(Mutex<usize>, Condvar)> = OnceLock::new();
    SLOTS.get_or_init(|| (Mutex::new(0), Condvar::new()))
}

struct Permit;

impl Drop for Permit {
    fn drop(&mut self) {
        let (lock, cv) = slots();
        let mut used = lock.lock().unwrap_or_else(|p| p.into_inner());
        *used = used.saturating_sub(1);
        cv.notify_one();
    }
}

fn acquire_slot(cancel: &AtomicBool, closed: &AtomicBool) -> Result<Permit, GrabError> {
    let (lock, cv) = slots();
    let mut used = lock.lock().unwrap_or_else(|p| p.into_inner());
    loop {
        if stopped(cancel, closed) {
            return Err(GrabError::Cancelled);
        }
        if *used < MAX_CONCURRENT {
            *used += 1;
            return Ok(Permit);
        }
        // Wait up to 100 ms per slice so external Cancel/Lock wakes promptly
        // without polling when slots free immediately via Condvar. Each active
        // holder is bounded by its own subprocess timeout + stop flags.
        let (next, _) = cv
            .wait_timeout(used, Duration::from_millis(100))
            .unwrap_or_else(|p| p.into_inner());
        used = next;
    }
}

fn stopped(cancel: &AtomicBool, closed: &AtomicBool) -> bool {
    cancel.load(Ordering::SeqCst) || closed.load(Ordering::SeqCst)
}

/// Grab one non-black JPEG from the loopback URL, trying later timestamps
/// if the first frame is unused. Takes a slot for the duration.
pub fn grab_from_url(
    ffmpeg: &Path,
    url: &str,
    timeout: Duration,
    cancel: &AtomicBool,
    closed: &AtomicBool,
) -> Result<Vec<u8>, GrabError> {
    grab_from_url_with_format(ffmpeg, url, None, timeout, cancel, closed)
}

/// Grab one non-black JPEG from the loopback URL, optionally pinning FFmpeg's
/// input demuxer (`forced_format`, e.g. `Some("avi")`).
pub fn grab_from_url_with_format(
    ffmpeg: &Path,
    url: &str,
    forced_format: Option<&str>,
    timeout: Duration,
    cancel: &AtomicBool,
    closed: &AtomicBool,
) -> Result<Vec<u8>, GrabError> {
    let _permit = acquire_slot(cancel, closed)?;
    if stopped(cancel, closed) {
        return Err(GrabError::Cancelled);
    }
    let duration = probe_duration(ffmpeg, url, forced_format, timeout, cancel, closed);
    let mut seeks = seek_times(duration);
    let mut tried_zero = seeks.contains(&0.0);
    let mut saw_black = false;
    let mut saw_too_large = false;
    let mut i = 0;
    while i < seeks.len() {
        let seek = seeks[i];
        i += 1;
        if stopped(cancel, closed) {
            return Err(GrabError::Cancelled);
        }
        match run_capped(RunConfig {
            program: ffmpeg,
            args: &grab_args_with_format(url, seek, forced_format),
            timeout,
            max_stdout: MAX_RAW_FRAME_BYTES,
            cancel,
            closed,
        }) {
            Ok(bytes) => match jpeg_is_nearly_black(&bytes) {
                Ok(true) => saw_black = true,
                Ok(false) => match crate::media::fit_video_thumbnail(bytes) {
                    Ok(fitted) => return Ok(fitted),
                    Err(_) => saw_too_large = true,
                },
                Err(_) => {}
            },
            Err(GrabError::Cancelled) => return Err(GrabError::Cancelled),
            Err(GrabError::Missing) => return Err(GrabError::Missing),
            Err(GrabError::TooLarge) => saw_too_large = true,
            Err(_) => {}
        }
        // If every non-zero seek failed to produce even a black frame (e.g. a
        // stream with a broken seek index where `-ss` before `-i` overshoots),
        // fall back once to frame 0 before giving up.
        if i == seeks.len() && !tried_zero && !saw_black && !saw_too_large {
            tried_zero = true;
            seeks.push(0.0);
        }
    }
    Err(if saw_black {
        GrabError::Black
    } else if saw_too_large {
        GrabError::TooLarge
    } else {
        GrabError::Failed
    })
}

fn probe_duration(
    ffmpeg: &Path,
    url: &str,
    forced_format: Option<&str>,
    timeout: Duration,
    cancel: &AtomicBool,
    closed: &AtomicBool,
) -> Option<f64> {
    let probe = find_ffprobe(ffmpeg)?;
    let bytes = run_capped(RunConfig {
        program: &probe,
        args: &probe_args_with_format(url, forced_format),
        timeout: timeout.min(Duration::from_secs(10)),
        max_stdout: 4096,
        cancel,
        closed,
    })
    .ok()?;
    let text = std::str::from_utf8(&bytes).ok()?.trim();
    let value: f64 = text.parse().ok()?;
    if value.is_finite() && value > 0.0 {
        Some(value)
    } else {
        None
    }
}

/// How to spawn a child and read a capped, timed stdout (used by tests
/// with a fake program too).
pub struct RunConfig<'a> {
    pub program: &'a Path,
    pub args: &'a [String],
    pub timeout: Duration,
    pub max_stdout: usize,
    pub cancel: &'a AtomicBool,
    pub closed: &'a AtomicBool,
}

/// Spawn `program` with `args`, collect stdout up to `max_stdout`, kill
/// on timeout or cancel. Never logs the arguments (they may contain a
/// loopback URL with the secret token).
pub fn run_capped(cfg: RunConfig<'_>) -> Result<Vec<u8>, GrabError> {
    if stopped(cfg.cancel, cfg.closed) {
        return Err(GrabError::Cancelled);
    }
    let mut cmd = Command::new(cfg.program);
    cmd.args(cfg.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = match cmd.spawn() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(GrabError::Missing),
        Err(_) => return Err(GrabError::Failed),
        Ok(child) => child,
    };
    let stdout = child.stdout.take().ok_or(GrabError::Failed)?;
    let stderr = child.stderr.take();
    // Drain stderr so a chatty process cannot fill the pipe and stall.
    // The bytes are discarded: ffmpeg may echo the input URL (and token).
    std::thread::spawn(move || {
        if let Some(mut err) = stderr {
            let mut sink = Vec::new();
            let _ = (&mut err).take(32 * 1024).read_to_end(&mut sink);
        }
    });

    let cap = cfg.max_stdout;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 8192];
        let mut src = stdout;
        let result = loop {
            match src.read(&mut tmp) {
                Ok(0) => break Ok(buf),
                Ok(n) => {
                    if buf.len().saturating_add(n) > cap {
                        break Err(GrabError::TooLarge);
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break Err(GrabError::Failed),
            }
        };
        let _ = tx.send(result);
    });

    let deadline = Instant::now() + cfg.timeout;
    loop {
        if stopped(cfg.cancel, cfg.closed) {
            kill_child(&mut child);
            return Err(GrabError::Cancelled);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            kill_child(&mut child);
            return Err(GrabError::Timeout);
        }
        match rx.recv_timeout(left.min(Duration::from_millis(50))) {
            Ok(Ok(buf)) => {
                // Output is complete; the process must still exit before
                // the same deadline (a stuck one is killed).
                let ok = loop {
                    match child.try_wait() {
                        Ok(Some(status)) => break status.success(),
                        Ok(None)
                            if Instant::now() < deadline && !stopped(cfg.cancel, cfg.closed) =>
                        {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        _ => {
                            kill_child(&mut child);
                            break false;
                        }
                    }
                };
                if ok && !buf.is_empty() {
                    return Ok(buf);
                }
                return Err(GrabError::Failed);
            }
            Ok(Err(e)) => {
                kill_child(&mut child);
                return Err(e);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                kill_child(&mut child);
                return Err(GrabError::Failed);
            }
        }
    }
}

fn kill_child(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pid = child.id();
        // Same process group we set with process_group(0).
        let _ = Command::new("kill")
            .args(["-KILL", &format!("-{pid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Session;
    use crate::loopback::{Limits, LoopbackServer};
    use pyxis_core::store;
    use pyxis_core::thumbs::THUMB_MAX_IMAGE;
    use pyxis_core::vault::Algorithm;
    use std::fs;
    use std::io::Cursor;
    use std::sync::Arc;

    fn none_flags() -> (AtomicBool, AtomicBool) {
        (AtomicBool::new(false), AtomicBool::new(false))
    }

    #[test]
    fn grab_args_seek_before_input_and_write_to_stdout() {
        let args = grab_args("http://127.0.0.1:9/v/token/video/ab", 1.25);
        let ss = args.iter().position(|a| a == "-ss").expect("-ss");
        let i = args.iter().position(|a| a == "-i").expect("-i");
        assert!(ss < i, "fast HTTP seek wants -ss before -i: {args:?}");
        assert_eq!(args[ss + 1], "1.250");
        assert_eq!(args[i + 1], "http://127.0.0.1:9/v/token/video/ab");
        assert_eq!(args.last().unwrap(), "-");
        assert!(args.iter().any(|a| a == "image2pipe"));
        assert!(args.iter().any(|a| a == "http,tcp,pipe"));
        assert!(args.contains(&"-nostdin".to_string()));
        assert!(args.contains(&"-an".to_string()));
        assert!(args.contains(&"-frames:v".to_string()));
        let vf = args.iter().position(|a| a == "-vf").expect("-vf");
        assert_eq!(
            args[vf + 1],
            format!(
                "scale={MAX_SIDE}:{MAX_SIDE}:force_original_aspect_ratio=decrease:force_divisible_by=2"
            )
        );
        // No filesystem output path (the only "-" is stdout).
        let paths = args
            .iter()
            .filter(|a| a.ends_with(".jpg") || a.ends_with(".jpeg") || a.starts_with('/'))
            .count();
        assert_eq!(paths, 0, "{args:?}");
        let probe = probe_args("http://127.0.0.1:9/v/token/video/ab");
        assert!(probe.contains(&"format=duration".to_string()));
        assert_eq!(probe.last().unwrap(), "http://127.0.0.1:9/v/token/video/ab");

        let avi_grab =
            grab_args_with_format("http://127.0.0.1:9/v/token/video/ab", 1.0, Some("avi"));
        let f_pos = avi_grab.iter().position(|a| a == "-f").expect("-f");
        let i_pos = avi_grab.iter().position(|a| a == "-i").expect("-i");
        assert!(
            f_pos < i_pos && avi_grab[f_pos + 1] == "avi",
            "{avi_grab:?}"
        );
        let avi_probe = probe_args_with_format("http://127.0.0.1:9/v/token/video/ab", Some("avi"));
        let pf_pos = avi_probe.iter().position(|a| a == "-f").expect("-f");
        assert_eq!(avi_probe[pf_pos + 1], "avi");
    }

    #[test]
    fn seek_times_match_the_page_and_fall_back_without_duration() {
        assert_eq!(seek_times(None), vec![3.0, 0.0]);
        assert_eq!(seek_times(Some(0.0)), vec![3.0, 0.0]);
        assert_eq!(seek_times(Some(0.1)), vec![0.0]);
        assert_eq!(seek_times(Some(10.0)), vec![1.0, 2.5, 5.0]);
        assert_eq!(seek_times(Some(400.0)), vec![30.0, 100.0, 200.0]);
        let mid = seek_times(Some(0.5));
        assert!(mid[0] > 0.0 && mid[0] < 0.5);
        for t in &mid[1..] {
            assert!(*t > mid[0] && *t < 0.5);
        }
    }

    fn solid_jpeg(r: u8, g: u8, b: u8) -> Vec<u8> {
        let img = image::RgbImage::from_pixel(48, 48, image::Rgb([r, g, b]));
        let mut buf = Cursor::new(Vec::new());
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut buf, image::ImageFormat::Jpeg)
            .unwrap();
        buf.into_inner()
    }

    #[test]
    fn an_oversized_frame_is_not_decoded() {
        let img = image::RgbImage::from_pixel(MAX_SIDE * 2 + 1, 8, image::Rgb([0, 0, 0]));
        let mut buf = Cursor::new(Vec::new());
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut buf, image::ImageFormat::Jpeg)
            .unwrap();
        assert_eq!(
            jpeg_is_nearly_black(&buf.into_inner()),
            Err(GrabError::Failed)
        );
    }

    #[test]
    fn jpeg_black_detection_keeps_a_coloured_frame() {
        assert!(jpeg_is_nearly_black(&solid_jpeg(0, 0, 0)).unwrap());
        assert!(jpeg_is_nearly_black(&solid_jpeg(8, 8, 8)).unwrap());
        assert!(!jpeg_is_nearly_black(&solid_jpeg(200, 10, 10)).unwrap());
        assert!(!jpeg_is_nearly_black(&solid_jpeg(16, 16, 16)).unwrap());
        assert_eq!(jpeg_is_nearly_black(b"not a jpeg"), Err(GrabError::Failed));
        // Raw samples: one bright pixel in a small frame is a picture.
        let mut tiny = vec![0u8; 16 * 3];
        tiny[0] = 9;
        assert!(!is_nearly_black(&tiny, 3));
        assert!(is_nearly_black(&[0, 0, 0, 0, 0, 0], 3));
    }

    #[test]
    fn missing_program_is_a_quiet_fallback() {
        let (cancel, closed) = none_flags();
        let err = run_capped(RunConfig {
            program: Path::new("pyxis-definitely-no-such-ffmpeg"),
            args: &["-version".into()],
            timeout: Duration::from_secs(1),
            max_stdout: 1024,
            cancel: &cancel,
            closed: &closed,
        });
        assert_eq!(err, Err(GrabError::Missing));
    }

    #[cfg(unix)]
    #[test]
    fn timeout_kills_a_hung_process() {
        let (cancel, closed) = none_flags();
        let started = Instant::now();
        let err = run_capped(RunConfig {
            program: Path::new("sleep"),
            args: &["10".into()],
            timeout: Duration::from_millis(200),
            max_stdout: 1024,
            cancel: &cancel,
            closed: &closed,
        });
        assert_eq!(err, Err(GrabError::Timeout));
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "process was not killed promptly: {:?}",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn cancel_stops_a_running_process() {
        let cancel = AtomicBool::new(false);
        let closed = AtomicBool::new(false);
        let started = Instant::now();
        // Flip Cancel shortly after spawn so we exercise the wait loop.
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                cancel.store(true, Ordering::SeqCst);
            });
            let err = run_capped(RunConfig {
                program: Path::new("sleep"),
                args: &["10".into()],
                timeout: Duration::from_secs(5),
                max_stdout: 1024,
                cancel: &cancel,
                closed: &closed,
            });
            assert_eq!(err, Err(GrabError::Cancelled));
        });
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[cfg(unix)]
    #[test]
    fn too_much_stdout_is_refused() {
        let (cancel, closed) = none_flags();
        // `yes` writes forever; the cap should trip first.
        let err = run_capped(RunConfig {
            program: Path::new("yes"),
            args: &[],
            timeout: Duration::from_secs(2),
            max_stdout: 64,
            cancel: &cancel,
            closed: &closed,
        });
        assert_eq!(err, Err(GrabError::TooLarge));
    }

    #[test]
    fn acquire_slot_waits_for_busy_slot_and_honors_cancel() {
        let (cancel, closed) = none_flags();
        let permit = acquire_slot(&cancel, &closed).expect("initial slot");

        // A cancelled waiter wakes promptly instead of hanging.
        let waiter_cancel = AtomicBool::new(false);
        let waiter_closed = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                waiter_cancel.store(true, Ordering::SeqCst);
            });
            assert_eq!(
                acquire_slot(&waiter_cancel, &waiter_closed).err(),
                Some(GrabError::Cancelled)
            );
        });

        // A normal waiter acquires the slot once the holder finishes.
        std::thread::scope(|s| {
            let holder = s.spawn(move || {
                std::thread::sleep(Duration::from_millis(60));
                drop(permit);
            });
            let next = acquire_slot(&cancel, &closed).expect("slot after release");
            drop(next);
            holder.join().unwrap();
        });
    }

    fn session(dir: &Path) -> Arc<Session> {
        let (_header, key, lock, container) = pyxis_core::container::Container::create_for_tests(
            dir,
            b"testpass1",
            Algorithm::DEFAULT,
            4096,
            4096,
        )
        .unwrap();
        Arc::new(Session::new(dir.to_path_buf(), key, lock, container))
    }

    fn add(session: &Session, name: &str, data: &[u8]) -> String {
        let id = session
            .container_add_from_reader(name, data.len() as u64, &mut Cursor::new(data.to_vec()))
            .unwrap();
        store::to_hex(&id)
    }

    fn quick() -> Limits {
        Limits {
            read_timeout: Duration::from_secs(5),
            head_deadline: Duration::from_secs(10),
            write_timeout: Duration::from_secs(20),
        }
    }

    fn make_test_video_sized(ffmpeg: &Path, out: &Path, size: &str, extra: &[&str]) {
        let mut cmd = Command::new(ffmpeg);
        cmd.arg("-y")
            .args([
                "-f",
                "lavfi",
                "-i",
                &format!("testsrc=duration=5:size={size}:rate=15"),
                "-an",
            ])
            .args(extra)
            .arg(out);
        let status = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .status()
            .expect("spawn ffmpeg to make a fixture");
        assert!(
            status.success(),
            "ffmpeg failed to make {}: {status}",
            out.display()
        );
    }

    fn make_test_video(ffmpeg: &Path, out: &Path, extra: &[&str]) {
        make_test_video_sized(ffmpeg, out, "320x240", extra);
    }

    /// Walk ISO-BMFF boxes and report whether `moov` starts after `mdat`.
    fn moov_after_mdat(mp4: &[u8]) -> bool {
        let mut off = 0usize;
        let mut moov = None;
        let mut mdat = None;
        while off + 8 <= mp4.len() {
            let mut size = u32::from_be_bytes(mp4[off..off + 4].try_into().unwrap()) as usize;
            let typ = &mp4[off + 4..off + 8];
            if typ == b"moov" {
                moov = Some(off);
            }
            if typ == b"mdat" {
                mdat = Some(off);
            }
            if size == 1 && off + 16 <= mp4.len() {
                size = u64::from_be_bytes(mp4[off + 8..off + 16].try_into().unwrap()) as usize;
            }
            if size < 8 {
                break;
            }
            off = off.saturating_add(size);
        }
        matches!((mdat, moov), (Some(d), Some(v)) if v > d)
    }

    /// Real `ffmpeg` over the loopback server: H.264 MP4 with `moov` at
    /// the end, H.264 with faststart, and VP8 WebM. Each JPEG must be a
    /// non-black picture. Run with `--ignored` (needs `ffmpeg` on PATH).
    #[test]
    #[ignore = "needs system ffmpeg; run explicitly to verify real JPEGs"]
    fn ffmpeg_grabs_a_non_black_jpeg_from_real_videos() {
        let ffmpeg = find_ffmpeg().expect("ffmpeg must be on PATH for this test");
        let tmp = tempfile::tempdir().unwrap();

        let not_faststart = tmp.path().join("moov-at-end.mp4");
        make_test_video(
            &ffmpeg,
            &not_faststart,
            &[
                "-c:v", "libx264", "-pix_fmt", "yuv420p", "-preset", "veryfast",
            ],
        );
        let faststart = tmp.path().join("faststart.mp4");
        make_test_video(
            &ffmpeg,
            &faststart,
            &[
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-preset",
                "veryfast",
                "-movflags",
                "+faststart",
            ],
        );
        let webm = tmp.path().join("clip.webm");
        make_test_video(
            &ffmpeg,
            &webm,
            &["-c:v", "libvpx", "-b:v", "200k", "-deadline", "realtime"],
        );
        let portrait = tmp.path().join("portrait.mp4");
        make_test_video_sized(
            &ffmpeg,
            &portrait,
            "360x840",
            &[
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-preset",
                "veryfast",
                "-movflags",
                "+faststart",
            ],
        );

        let moov_end_bytes = fs::read(&not_faststart).unwrap();
        assert!(
            moov_after_mdat(&moov_end_bytes),
            "fixture moov-at-end.mp4 should have moov after mdat"
        );
        let fast_bytes = fs::read(&faststart).unwrap();
        assert!(
            !moov_after_mdat(&fast_bytes),
            "fixture faststart.mp4 should have moov before mdat"
        );

        let vault_dir = tmp.path().join("vault");
        fs::create_dir(&vault_dir).unwrap();
        let s = session(&vault_dir);
        let webm_bytes = fs::read(&webm).unwrap();
        let portrait_bytes = fs::read(&portrait).unwrap();
        let cases = [
            ("moov-end.mp4", moov_end_bytes.as_slice()),
            ("faststart.mp4", fast_bytes.as_slice()),
            ("clip.webm", webm_bytes.as_slice()),
            ("portrait.mp4", portrait_bytes.as_slice()),
        ];

        let server = LoopbackServer::start(Arc::downgrade(&s), quick()).unwrap();
        let (cancel, closed) = none_flags();
        for (name, data) in cases {
            let id = add(&s, name, data);
            let url = format!("{}video/{id}", server.base_url());
            let jpeg = grab_from_url(&ffmpeg, &url, Duration::from_secs(20), &cancel, &closed)
                .unwrap_or_else(|e| panic!("{name}: grab failed: {e:?}"));
            assert!(
                jpeg.starts_with(&[0xFF, 0xD8, 0xFF]),
                "{name}: not a JPEG ({} bytes)",
                jpeg.len()
            );
            assert!(
                jpeg.len() <= THUMB_MAX_IMAGE,
                "{name}: jpeg {} exceeds thumb cap",
                jpeg.len()
            );
            assert!(
                !jpeg_is_nearly_black(&jpeg).unwrap(),
                "{name}: grabbed JPEG was (near-)all black ({} bytes)",
                jpeg.len()
            );
            let img = image::load_from_memory(&jpeg).unwrap();
            assert!(
                img.width() >= 2 && img.height() >= 2,
                "{name}: tiny frame {}x{}",
                img.width(),
                img.height()
            );
            assert!(
                img.width() <= MAX_SIDE && img.height() <= MAX_SIDE,
                "{name}: frame {}x{} exceeds {MAX_SIDE}x{MAX_SIDE}",
                img.width(),
                img.height()
            );
            eprintln!(
                "pyxis-test: {name} -> {}x{} JPEG, {} bytes, not black",
                img.width(),
                img.height(),
                jpeg.len()
            );
        }
    }
}
