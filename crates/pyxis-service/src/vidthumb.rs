//! Previews of videos on a computer, made with the `ffmpeg` of the system.
//!
//! The decrypted video is never in a file, and no other program can get at it:
//! `ffmpeg` reads it from a pipe, one piece after the other ([`feed`]), and
//! gives small raw pictures back through another one. A pipe can't go back or
//! jump ahead, so the preview comes from the first minute of a video, and is
//! the picture with the most in it, so that it isn't a fade-in or a title.
//!
//! On Android the player makes the previews, and the app saves them.

#![cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]

pub mod feed;

use image::RgbImage;
use std::io::{self, BufRead, BufReader, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, Once, OnceLock, mpsc};
use std::time::{Duration, Instant};

/// Longest side of the pictures that we ask `ffmpeg` for.
pub const MAX_SIDE: u32 = 320;
/// How many pictures of a video are looked at, with [`SECONDS_BETWEEN`].
const MAX_FRAMES: usize = 12;
const SECONDS_BETWEEN: f64 = 2.0;
/// `ffmpeg` is killed after this long, and what it has found is used.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);
/// At most this many videos at once (the app already queues them one by one).
pub const MAX_CONCURRENT: usize = 1;
/// A decoded "no picture yet" frame is typically solid 0. A dark scene
/// almost always has some pixels brighter than this.
pub const BLACK_MAX_CHANNEL: u8 = 8;
/// If fewer than this fraction of pixels are brighter, the frame is unused.
pub const BLACK_MIN_BRIGHT_FRACTION: f64 = 0.005;

/// Why there is no preview. The caller shows the play icon for all of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrabError {
    /// `ffmpeg` was not on `PATH`.
    Missing,
    /// Lock, or a change of the password.
    Cancelled,
    /// Every picture was (near-)all black.
    Black,
    /// `ffmpeg` found no picture in time, or it can't read the video.
    Failed,
}

/// Which pictures `ffmpeg` should look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Look {
    /// Only those that can be decoded without others. This is fast.
    AtKeyFrames,
    /// All. For short videos, which can have only one key frame, a black one.
    AtAll,
}

/// The arguments of `ffmpeg`: a video from stdin, small raw pictures to stdout.
/// `format` is that of the video if its name says so, so that `ffmpeg` doesn't
/// take it for another one. It can open pipes only, no files and no network.
fn ffmpeg_args(format: Option<&str>, look: Look) -> Vec<String> {
    let mut args: Vec<String> = ["-hide_banner", "-loglevel", "error", "-nostdin"]
        .map(String::from)
        .into();
    let mut add = |more: &[&str]| args.extend(more.iter().map(|arg| arg.to_string()));
    add(&["-protocol_whitelist", "pipe", "-threads", "2"]);
    let between = match look {
        Look::AtKeyFrames => {
            add(&["-skip_frame", "nokey", "-t", "60"]);
            SECONDS_BETWEEN
        }
        Look::AtAll => {
            add(&["-t", "10"]);
            1.0
        }
    };
    if let Some(format) = format {
        add(&["-f", format]);
    }
    let filter = format!(
        "select='isnan(prev_selected_t)+gte(t-prev_selected_t,{between})',\
         scale={MAX_SIDE}:{MAX_SIDE}:force_original_aspect_ratio=decrease,setpts=N/25/TB"
    );
    // `setpts` and `-r` agree, so that no picture is doubled to fill a gap.
    add(&[
        "-i", "pipe:0", "-an", "-sn", "-dn", "-vf", &filter, "-r", "25",
    ]);
    add(&["-frames:v", &MAX_FRAMES.to_string()]);
    add(&[
        "-pix_fmt",
        "rgb24",
        "-c:v",
        "ppm",
        "-f",
        "image2pipe",
        "pipe:1",
    ]);
    args
}

/// The next picture from `ffmpeg`, or `None` at the end. PPM is a line with the
/// format, one with the size and one with 255, and then the pixels. `fits` says
/// whether it may have this width and height.
pub(crate) fn next_picture(
    from: &mut impl BufRead,
    fits: impl Fn(u32, u32) -> bool,
) -> io::Result<Option<RgbImage>> {
    let bad = || io::Error::from(io::ErrorKind::InvalidData);
    let mut head = Vec::new();
    for _ in 0..3 {
        from.by_ref().take(32).read_until(b'\n', &mut head)?;
    }
    if head.is_empty() {
        return Ok(None);
    }
    let head = std::str::from_utf8(&head).map_err(|_| bad())?;
    let mut words = head.split_ascii_whitespace();
    let mut number = |before: &str| {
        if !before.is_empty() && words.next() != Some(before) {
            return None;
        }
        words.next()?.parse::<u32>().ok()
    };
    let width = number("P6").ok_or_else(bad)?;
    let height = number("").ok_or_else(bad)?;
    if !fits(width, height) || number("") != Some(255) {
        return Err(bad());
    }
    let mut pixels = vec![0; width as usize * height as usize * 3];
    from.read_exact(&mut pixels)?;
    Ok(RgbImage::from_raw(width, height, pixels))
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

/// Look up `ffmpeg` on `PATH` (and `ffmpeg.exe` on Windows). The result
/// is cached for the process.
pub fn find_ffmpeg() -> Option<PathBuf> {
    static FOUND: OnceLock<Option<PathBuf>> = OnceLock::new();
    FOUND.get_or_init(|| find_on_path("ffmpeg")).clone()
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

/// Log once (to stderr, nothing about the video) that `ffmpeg` is missing.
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

/// A JPEG of the picture with the most in it from the start of `video`.
pub fn grab<R: Read + Seek + Send>(
    ffmpeg: &Path,
    mut video: R,
    format: Option<&str>,
    timeout: Duration,
    cancel: &AtomicBool,
    closed: &AtomicBool,
) -> Result<Vec<u8>, GrabError> {
    let _permit = acquire_slot(cancel, closed)?;
    let deadline = Instant::now() + timeout;
    let mut result = Err(GrabError::Failed);
    for look in [Look::AtKeyFrames, Look::AtAll] {
        let mut command = Command::new(ffmpeg);
        command.args(ffmpeg_args(format, look));
        let feed = feed::Feed::new(&mut video).map_err(|_| GrabError::Failed)?;
        let pictures = pictures_from(command, feed, deadline, cancel, closed)?;
        // A JPEG gets longer with every detail.
        let best = pictures
            .iter()
            .filter(|picture| !is_nearly_black(picture.as_raw(), 3))
            .filter_map(|picture| crate::media::small_jpeg(picture).ok())
            .max_by_key(Vec::len);
        match best {
            Some(jpeg) => return Ok(jpeg),
            None if !pictures.is_empty() => result = Err(GrabError::Black),
            None => {}
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    result
}

/// Runs `command` with `input` piped to its stdin and parses PPM frames from
/// stdout until `on_picture` returns `false`, stdout closes, or `deadline`
/// passes. The child process is always killed and reaped before returning.
pub(crate) fn pipe_pictures(
    mut command: Command,
    mut input: impl Read + Send,
    deadline: Instant,
    fits: impl Fn(u32, u32) -> bool + Send,
    mut on_picture: impl FnMut(Option<RgbImage>) -> bool,
) -> io::Result<()> {
    // What it says could have something about the media in it.
    command.stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.env_clear();
        command.process_group(0);
    }
    let (mut child, mut to_child) = spawn_with_input(command)?;
    let Some(output) = child.stdout.take() else {
        kill_child(&mut child);
        return Err(io::ErrorKind::BrokenPipe.into());
    };

    std::thread::scope(|scope| {
        scope.spawn(move || {
            let mut piece = zeroize::Zeroizing::new(vec![0; 64 * 1024]);
            // Ends with the input, or when nobody wants more of it. That is not
            // a problem: the pictures say whether it was enough.
            while let Ok(n @ 1..) = input.read(&mut piece) {
                if to_child.write_all(&piece[..n]).is_err() {
                    break;
                }
            }
        });
        let (tx, rx) = mpsc::channel();
        scope.spawn(move || {
            let mut output = BufReader::new(output);
            while let Ok(Some(picture)) = next_picture(&mut output, &fits) {
                if tx.send(picture).is_err() {
                    break;
                }
            }
        });

        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let found = match rx.recv_timeout(left.min(Duration::from_millis(50))) {
                Ok(picture) => Some(picture),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            };
            if !on_picture(found) {
                break;
            }
        }
        // Both threads end with it: their pipes have no other end any more.
        kill_child(&mut child);
    });
    Ok(())
}

/// What `command` makes of `video`, up to [`MAX_FRAMES`]. After `deadline`,
/// what there is by then.
fn pictures_from(
    command: Command,
    video: impl Read + Send,
    deadline: Instant,
    cancel: &AtomicBool,
    closed: &AtomicBool,
) -> Result<Vec<RgbImage>, GrabError> {
    let mut pictures = Vec::new();
    let mut cancelled = false;
    pipe_pictures(
        command,
        video,
        deadline,
        |width, height| (1..=MAX_SIDE).contains(&width) && (1..=MAX_SIDE).contains(&height),
        |picture| {
            if stopped(cancel, closed) {
                cancelled = true;
                return false;
            }
            if let Some(picture) = picture {
                pictures.push(picture);
            }
            pictures.len() < MAX_FRAMES
        },
    )
    .map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => GrabError::Missing,
        _ => GrabError::Failed,
    })?;
    if cancelled || stopped(cancel, closed) {
        Err(GrabError::Cancelled)
    } else {
        Ok(pictures)
    }
}

/// Starts `command` with something to write its input to.
#[cfg(not(unix))]
fn spawn_with_input(mut command: Command) -> io::Result<(Child, impl Write + Send)> {
    let mut child = command.stdin(Stdio::piped()).spawn()?;
    let input = child.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?;
    Ok((child, input))
}

/// Starts `command` with something to write its input to. This is a socket of
/// the two, because writing to a pipe whose reader is gone would end the app
/// with SIGPIPE.
#[cfg(unix)]
fn spawn_with_input(mut command: Command) -> io::Result<(Child, impl Write + Send)> {
    use std::os::{fd::OwnedFd, unix::net::UnixStream};

    struct Input(UnixStream);

    impl Write for Input {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(rustix::net::send(
                &self.0,
                bytes,
                rustix::net::SendFlags::NOSIGNAL,
            )?)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let (ours, theirs) = UnixStream::pair()?;
    let child = command.stdin(OwnedFd::from(theirs)).spawn()?;
    // `command` still holds the other end, and goes away here.
    Ok((child, Input(ours)))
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
    use std::io::Cursor;

    fn none_flags() -> (AtomicBool, AtomicBool) {
        (AtomicBool::new(false), AtomicBool::new(false))
    }

    #[test]
    fn ffmpeg_can_open_nothing_but_pipes() {
        for look in [Look::AtKeyFrames, Look::AtAll] {
            for format in [None, Some("avi")] {
                let args = ffmpeg_args(format, look);
                let after = |name: &str| {
                    let at = args.iter().position(|arg| arg == name)?;
                    Some((at, args[at + 1].as_str()))
                };
                let input = after("-i").unwrap();
                assert_eq!(input.1, "pipe:0");
                assert_eq!(args.last().unwrap(), "pipe:1");
                assert_eq!(after("-protocol_whitelist").unwrap().1, "pipe");
                assert!(after("-protocol_whitelist").unwrap().0 < input.0);
                assert!(args.contains(&"-nostdin".into()));
                let first = after("-f").unwrap();
                match format {
                    Some(format) => assert!(first.1 == format && first.0 < input.0),
                    None => assert!(first.0 > input.0),
                }
            }
        }
    }

    #[test]
    fn black_frames_are_found() {
        // One bright pixel in a small frame is a picture.
        let mut tiny = vec![0u8; 16 * 3];
        tiny[0] = 9;
        assert!(!is_nearly_black(&tiny, 3));
        assert!(is_nearly_black(&[0; 6], 3));
        assert!(is_nearly_black(&[8; 300], 3));
        assert!(!is_nearly_black(&[16; 300], 3));
        assert!(is_nearly_black(&[], 3));
    }

    #[test]
    fn pictures_are_read_and_wrong_ones_refused() {
        let fits =
            |width, height| (1..=MAX_SIDE).contains(&width) && (1..=MAX_SIDE).contains(&height);
        let mut from = Cursor::new(b"P6\n2 1\n255\nabcdefP6\n1 1\n255\nxyz".to_vec());
        let first = next_picture(&mut from, fits).unwrap().unwrap();
        assert_eq!(
            (first.dimensions(), first.as_raw().as_slice()),
            ((2, 1), &b"abcdef"[..])
        );
        assert_eq!(
            next_picture(&mut from, fits).unwrap().unwrap().as_raw(),
            b"xyz"
        );
        assert!(next_picture(&mut from, fits).unwrap().is_none());

        for bad in [
            &b"P6\n2 1\n255\nabc"[..],
            b"P5\n2 1\n255\nabcdef",
            b"P6\n321 1\n255\n",
            b"P6\n1 0\n255\n",
            b"P6\n4294967295 4294967295\n255\n",
            b"P6\n1 1\n65535\nabcdef",
            b"P6",
            &[0xFF; 100],
        ] {
            assert!(
                next_picture(&mut Cursor::new(bad), fits).is_err(),
                "{bad:?}"
            );
        }
    }

    fn pictures(program: &str, args: &[&str], timeout: Duration) -> Result<usize, GrabError> {
        let (cancel, closed) = none_flags();
        let mut command = Command::new(program);
        command.args(args);
        let deadline = Instant::now() + timeout;
        pictures_from(command, io::repeat(7), deadline, &cancel, &closed).map(|p| p.len())
    }

    #[test]
    fn a_missing_program_is_noticed() {
        assert_eq!(
            pictures(
                "pyxis-definitely-no-such-ffmpeg",
                &[],
                Duration::from_secs(1)
            ),
            Err(GrabError::Missing)
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_program_that_hangs_ends_too_early_or_talks_nonsense_is_no_problem() {
        let started = Instant::now();
        // It never reads its input, and gives nothing.
        assert_eq!(
            pictures("sleep", &["10"], Duration::from_millis(200)),
            Ok(0)
        );
        // Its input has no reader any more.
        assert_eq!(pictures("true", &[], Duration::from_secs(5)), Ok(0));
        // It writes without end.
        assert_eq!(pictures("yes", &[], Duration::from_secs(5)), Ok(0));
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    #[cfg(unix)]
    #[test]
    fn cancel_stops_a_running_process() {
        let (cancel, closed) = none_flags();
        let started = Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                closed.store(true, Ordering::SeqCst);
            });
            let mut command = Command::new("sleep");
            command.arg("10");
            let deadline = started + Duration::from_secs(8);
            let result = pictures_from(command, io::repeat(7), deadline, &cancel, &closed);
            assert_eq!(result.err(), Some(GrabError::Cancelled));
        });
        assert!(started.elapsed() < Duration::from_secs(3));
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

    /// Real videos in the containers that people have, in particular an MP4
    /// with its index at the end, and one that starts black.
    #[test]
    fn real_videos_get_a_preview() {
        let Some(ffmpeg) = find_ffmpeg() else {
            eprintln!("skipped: no ffmpeg");
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let x264: &[&str] = &[
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-pix_fmt",
            "yuv420p",
        ];
        let fast: &[&str] = &["-movflags", "+faststart"];
        let fade: &[&str] = &["-vf", "fade=in:0:30"];
        let cases: [(&str, &str, Vec<&str>, Option<&str>); 7] = [
            ("end.mp4", "320x240", x264.to_vec(), None),
            ("start.mov", "320x240", [x264, fast].concat(), None),
            ("portrait.mkv", "360x840", x264.to_vec(), None),
            // The only key frame is black.
            ("fade.mp4", "320x240", [x264, fade].concat(), None),
            ("old.avi", "320x240", vec!["-c:v", "mpeg4"], Some("avi")),
            (
                "dvd.vob",
                "720x576",
                vec!["-c:v", "mpeg2video", "-f", "vob"],
                Some("mpeg"),
            ),
            (
                "camera.mts",
                "320x240",
                [x264, &["-f", "mpegts"]].concat(),
                Some("mpegts"),
            ),
        ];
        std::thread::scope(|scope| {
            for (name, size, args, format) in &cases {
                let (ffmpeg, path) = (&ffmpeg, tmp.path().join(name));
                scope.spawn(move || {
                    let made = Command::new(ffmpeg)
                        .args(["-loglevel", "error", "-f", "lavfi", "-i"])
                        .arg(format!("testsrc=duration=4:size={size}:rate=15"))
                        .args(args)
                        .arg(&path)
                        .stdin(Stdio::null())
                        .status()
                        .unwrap();
                    assert!(made.success(), "couldn't make {name}");
                    let video = std::fs::File::open(&path).unwrap();
                    let (cancel, closed) = none_flags();
                    let jpeg = grab(ffmpeg, video, *format, DEFAULT_TIMEOUT, &cancel, &closed)
                        .unwrap_or_else(|e| panic!("{name}: {e:?}"));
                    assert!(jpeg.len() <= pyxis_core::thumbs::THUMB_MAX_IMAGE);
                    let picture = image::load_from_memory(&jpeg).unwrap().to_rgb8();
                    assert!(!is_nearly_black(picture.as_raw(), 3), "{name}");
                    assert_eq!(picture.width().max(picture.height()), MAX_SIDE, "{name}");
                });
            }
        });
    }
}
