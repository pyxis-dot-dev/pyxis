//! Streaming videos out of the vault, decrypting only what is being watched.
//!
//! # The problem
//!
//! A photo is small enough to decrypt completely and hand to the webview in
//! one go (that's `/full/<id>` in `media.rs`). A video can be gigabytes. We
//! must not decrypt it into a temporary file (decrypted data on disk is
//! exactly what a vault is supposed to prevent), and we don't want gigabytes
//! of plaintext in RAM either.
//!
//! # The solution: HTTP Range requests over our private `pyxis://` protocol
//!
//! A `<video>` element never downloads a whole file first. It asks for
//! pieces, using a standard HTTP header:
//!
//! ```text
//! request:   GET pyxis://localhost/video/3fa9...   Range: bytes=1048576-
//! response:  206 Partial Content
//!            Content-Range: bytes 1048576-3145727/734003200
//!            Accept-Ranges: bytes
//!            <2 MiB of decrypted video>
//! ```
//!
//! "206" means "here is *part* of the file", and `Content-Range` says which
//! part and how big the whole file is. When you drag the seek bar to the
//! middle, the player just asks for a range starting in the middle. Our file
//! format was built for this: it is split into 64 KiB chunks, each encrypted
//! and authenticated on its own (`pyxis_core::chunked`), so we can decrypt
//! chunks 5000..5032 without touching chunks 0..4999.
//!
//! # Safety rules this module follows (each is repeated where it happens)
//!
//! * **No temp files.** Everything is decrypted into memory and handed to the
//!   webview in the response body. Nothing is ever written to disk.
//! * **Bounded memory.** At most `MAX_RESPONSE_BYTES` (2 MiB) of decrypted
//!   video is in one piece of memory per request. For `pyxis://` that is the
//!   whole answer (the player asks again for the rest). The Linux loopback
//!   server (`loopback.rs`) must send everything that was asked for, because
//!   WebKitGTK treats a short answer as the end of the video; it does so in
//!   2 MiB pieces written straight to the socket (`plan` + `read_source`).
//!   `lib.rs` lets at most `VIDEO_SLOTS` `pyxis://` requests work at the
//!   same time.
//! * **Authentication is never skipped.** Every chunk is checked (Poly1305
//!   tag, chunk number in the nonce, entry id and "last chunk" flag in the
//!   AAD) before a single byte of it is used. If *any* chunk in a piece
//!   fails, that piece becomes an error. Each piece is built completely
//!   before it is sent, so the player can never receive "the first half was
//!   fine, the rest is garbage" and play tampered data as if it were real
//!   (the loopback server closes the connection instead of sending a bad
//!   piece). (Honest limit: a tampered chunk near the END of a film is only
//!   found when the player gets there; the part before it has already played.
//!   That part was genuine, though, because it passed its own checks.)
//! * **Whitelisted types.** Only known video extensions are served, with a
//!   fixed `Content-Type`; together with `X-Content-Type-Options: nosniff`
//!   (set in `lib.rs`) the webview can't be tricked into treating a "video"
//!   as HTML or script.
//! * **Locked means locked.** Every request checks the session, and a request
//!   that is half-way through when you press Lock notices it (`Session::closed`)
//!   between two chunks and fails instead of finishing.
//! * **`Cache-Control: no-store`** (set in `lib.rs` for every `pyxis://` reply)
//!   asks the webview not to put the decrypted bytes into its disk cache.
//!
//! Like `media.rs`, this file has no Tauri code in it: `serve()` takes the
//! session, the id and the `Range` header text and returns a plain `Reply`,
//! which the unit tests at the bottom check directly.

use crate::avi;
use crate::media::{Reply, extension, read_failed};
use crate::playlist;
use crate::{AppError, Session};
use pyxis_core::problem::Problem;
use pyxis_core::vault::EntryId;
use std::sync::atomic::Ordering;
use zeroize::Zeroizing;

/// The most decrypted bytes we put into one response. The player asks again
/// for whatever it still needs, so this only limits memory per request, not
/// what can be played. 2 MiB is about 5 seconds of a typical 1080p video.
pub const MAX_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;

// ---- What may be played ------------------------------------------------------

/// The video types we serve, with the `Content-Type` we send.
///
/// This list is the ONLY way something is served as a video. Whether the
/// webview can actually decode it is a different question (see ROADMAP.md,
/// "codecs"): WebKitGTK on Linux plays whatever GStreamer plugins you have
/// installed, WebView2 on Windows plays roughly what Edge plays.
pub fn video_mime(name: &str) -> Option<&'static str> {
    Some(match extension(name)?.as_str() {
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "ogv" => "video/ogg",
        "mov" => "video/quicktime",
        "mkv" => "video/x-matroska",
        "avi" => "video/x-msvideo",
        "vob" | "vro" | "mpg" | "mpeg" | "m2v" => "video/mpeg",
        "m2ts" | "mts" => "video/mp2t",
        "wmv" => "video/x-ms-wmv",
        "asf" => "video/x-ms-asf",
        _ => return None,
    })
}

/// The FFmpeg demuxer to pin for `name`, for formats whose extension names
/// exactly one container; `None` lets FFmpeg look at the bytes. Mirrored by
/// `PyxisVideoController.demuxerFormatForName` in the app.
pub fn forced_demuxer(name: &str) -> Option<&'static str> {
    Some(match extension(name)?.as_str() {
        "avi" => "avi",
        "vob" | "vro" => "mpeg",
        "m2ts" | "mts" => "mpegts",
        "wmv" | "asf" => "asf",
        _ => return None,
    })
}

/// The audio types we stream directly from the encrypted container in RAM.
pub fn audio_mime(name: &str) -> Option<&'static str> {
    Some(match extension(name)?.as_str() {
        "mp3" => "audio/mpeg",
        "flac" => "audio/flac",
        "ogg" => "audio/ogg",
        "opus" => "audio/opus",
        "wav" => "audio/wav",
        "m4a" => "audio/mp4",
        "aac" => "audio/aac",
        "wma" => "audio/x-ms-wma",
        _ => return None,
    })
}

/// Any streamable video or audio MIME type served over `pyxis://` / loopback.
pub fn playable_mime(name: &str) -> Option<&'static str> {
    video_mime(name).or_else(|| audio_mime(name))
}

/// The problem code of a file that is text and not a video or a sound.
pub const NOT_MEDIA: &str = "not-media";

/// How much of a `.vob` is checked for copy protection in each place.
const VOB_PEEK_BYTES: u64 = 128 * 1024;

/// Checks the start of a file before any of it reaches `libmpv` or `ffmpeg`.
///
/// * A file that starts with text is refused with [`NOT_MEDIA`]: it may be a
///   playlist, and the player would open what that names (`playlist.rs`).
/// * For `.avi` entries, reads the authenticated initial header window (up to
///   `AVI_HEADER_PEEK_BYTES`) and verifies RIFF/`AVI `/`LIST hdrl`/`avih`
///   bounds.
/// * A `.vob` that is CSS-scrambled is refused with `"copy-protected"`: it
///   would only play as noise, and Pyxis does not descramble discs.
pub fn validate_video_container(
    session: &Session,
    id: &EntryId,
    name: &str,
    total: u64,
) -> Result<(), &'static str> {
    validate_container(name, total, |start, len| {
        session
            .container_read_range(id, start, len)
            .map_err(|e| read_problem(&e))
    })
}

/// [`validate_video_container`] for bytes from anywhere: `peek(start, len)`
/// returns that range of the file.
pub fn validate_container(
    name: &str,
    total: u64,
    mut peek: impl FnMut(u64, u64) -> Result<Zeroizing<Vec<u8>>, &'static str>,
) -> Result<(), &'static str> {
    match extension(name).as_deref() {
        Some("avi") => {
            if total < avi::MIN_AVI_BYTES {
                return Err("invalid-avi");
            }
            let head = peek(0, total.min(avi::AVI_HEADER_PEEK_BYTES))?;
            avi::validate_avi_header(&head, total)
                .map(|_| ())
                .map_err(|_| "invalid-avi")
        }
        Some("vob") => {
            refuse_text(total, &mut peek)?;
            // The first scene is often clear, so look in the middle as well.
            let sector = pyxis_disc::SECTOR_SIZE as u64;
            let middle = total / 2 / sector * sector;
            for start in [0, middle] {
                let part = peek(start, VOB_PEEK_BYTES.min(total - start))?;
                if pyxis_disc::is_scrambled(&part) {
                    return Err("copy-protected");
                }
            }
            Ok(())
        }
        _ => refuse_text(total, peek),
    }
}

/// Refuses a file that starts with text, whatever it is called. An empty one
/// is left to the player.
pub fn refuse_text(
    total: u64,
    mut peek: impl FnMut(u64, u64) -> Result<Zeroizing<Vec<u8>>, &'static str>,
) -> Result<(), &'static str> {
    let len = total.min(playlist::PEEK_BYTES);
    if len > 0 && playlist::starts_with_text(&peek(0, len)?) {
        return Err(NOT_MEDIA);
    }
    Ok(())
}

// ---- Parsing the Range header ---------------------------------------------------

/// What the player asked for, after checking it against the file size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wanted {
    /// No usable `Range` header: the player wants the file from the start.
    Whole,
    /// Bytes `start..=end` (BOTH ends included, the way HTTP counts them).
    Part { start: u64, end: u64 },
    /// A range that lies completely outside the file: answer 416.
    Unsatisfiable,
}

/// Parses a `Range` header such as `bytes=0-1023` for a file of `total` bytes.
///
/// The three forms HTTP allows (RFC 9110, section 14.1.2):
///
/// ```text
/// bytes=500-999   bytes 500 up to and including 999 (500 bytes)
/// bytes=500-      byte 500 to the end of the file
/// bytes=-500      the LAST 500 bytes (a "suffix" range)
/// ```
///
/// PITFALL, off-by-one: HTTP ranges include the end byte. `bytes=0-0` is one
/// byte, and the last byte of a 1000-byte file is 999, not 1000. Rust's
/// `start..end` excludes the end, so we convert carefully (`end + 1`) wherever
/// we slice. Every edge case here has a test below.
///
/// What we do with odd input (also what the RFC recommends):
/// * missing or malformed header, or a unit other than `bytes`: ignore it and
///   treat the request as "the whole file" (`Whole`);
/// * several ranges (`bytes=0-1,5-6`): players never send those, so we also
///   ignore the header rather than build a multi-part answer;
/// * an end past the file's end: shortened to the last byte;
/// * a start at or past the end of the file: `Unsatisfiable` (416).
pub fn parse_range(header: Option<&str>, total: u64) -> Wanted {
    let Some(header) = header else {
        return Wanted::Whole;
    };
    let Some(spec) = header.trim().strip_prefix("bytes=") else {
        return Wanted::Whole;
    };
    if spec.contains(',') {
        return Wanted::Whole;
    }
    let Some((first, last)) = spec.split_once('-') else {
        return Wanted::Whole;
    };
    let (first, last) = (first.trim(), last.trim());
    // Only plain digits. (`u64::from_str` would also accept a leading "+".)
    let number = |text: &str| -> Option<u64> {
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        text.parse().ok() // None if it doesn't fit in a u64
    };

    if first.is_empty() {
        // Suffix form "bytes=-N": the last N bytes.
        let Some(n) = number(last) else {
            return Wanted::Whole;
        };
        if n == 0 || total == 0 {
            return Wanted::Unsatisfiable; // "the last 0 bytes" is nothing at all
        }
        // Asking for more than the file has just means "all of it".
        let start = total.saturating_sub(n);
        return Wanted::Part {
            start,
            end: total - 1,
        };
    }

    let Some(start) = number(first) else {
        return Wanted::Whole;
    };
    let end = if last.is_empty() {
        None // "bytes=500-": to the end
    } else {
        match number(last) {
            Some(end) if end >= start => Some(end),
            _ => return Wanted::Whole, // "bytes=9-5" is malformed: ignore it
        }
    };
    if start >= total {
        return Wanted::Unsatisfiable;
    }
    let last_byte = total - 1;
    Wanted::Part {
        start,
        end: end.map_or(last_byte, |e| e.min(last_byte)),
    }
}

// ---- Answering a /video/<id> request ----------------------------------------------

/// What [`note_problem`] says about a file that could not be read.
pub fn read_problem(e: &AppError) -> &'static str {
    if e.code == Problem::Unreachable.code() {
        "unreachable"
    } else {
        "damaged"
    }
}

/// Remembers why a video failed, so the page can show the right message.
/// (A `<video>` element's error event doesn't tell the page the HTTP status.)
fn note_problem(session: &Session, id: &EntryId, problem: &'static str) {
    if session.closed.load(Ordering::SeqCst) {
        return;
    }
    let mut problems = crate::guard(&session.video_problems);
    // Keep the map small; it's only a hint for the error message.
    if problems.len() >= 256 {
        problems.clear();
    }
    problems.insert(*id, problem);
}

/// What one request will get, worked out BEFORE any video byte is decrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    pub mime: &'static str,
    /// Size of the whole original file.
    pub total: u64,
    /// First byte to send (counted from the start of the original file).
    pub start: u64,
    /// How many bytes to send (0 for an empty file).
    pub len: u64,
    /// `true` = "206 Partial Content" with a `Content-Range` header.
    pub partial: bool,
}

impl Plan {
    /// The status code and range headers for this answer.
    pub fn headers(&self) -> (u16, Vec<(&'static str, String)>) {
        let mut headers = vec![("Accept-Ranges", "bytes".to_owned())];
        if !self.partial {
            return (200, headers);
        }
        // `end` is inclusive, hence the `- 1`.
        let end = self.start + self.len.saturating_sub(1);
        headers.push((
            "Content-Range",
            format!("bytes {}-{end}/{}", self.start, self.total),
        ));
        (206, headers)
    }
}

/// Opens the entry and decides what to send for `range`.
///
/// `cap` limits how many bytes ONE answer may contain:
/// * `pyxis://` (Windows/macOS) passes `Some(MAX_RESPONSE_BYTES)`: Tauri needs
///   the whole body in memory, so a big request gets its first 2 MiB and the
///   player asks again for the rest;
/// * the Linux loopback server passes `None`: it sends the bytes in pieces
///   of at most `MAX_RESPONSE_BYTES` (see `read_piece`) straight into the
///   socket, so memory stays bounded anyway. (It has to: WebKitGTK's player
///   treats a short answer as "the video ends here" - tested in the real
///   window: a 10-minute video stopped after 2 MiB.)
///
/// Errors come back as ready-made replies (401/404/415/416/422/500).
pub fn plan(
    session: Option<&Session>,
    id: &EntryId,
    range: Option<&str>,
    cap: Option<u64>,
) -> Result<Plan, Reply> {
    let Some(session) = session else {
        return Err(Reply::error(401, "the vault is locked"));
    };
    if session.closed.load(Ordering::SeqCst) {
        return Err(Reply::error(401, "the vault is locked"));
    }

    let (name, total) = match session.container_meta(id) {
        Ok(meta) => meta,
        Err(e) if e.code == "not-found" => return Err(Reply::error(404, "not found")),
        Err(e) => {
            note_problem(session, id, read_problem(&e));
            return Err(read_failed(session, &e));
        }
    };
    let Some(mime) = playable_mime(&name) else {
        note_problem(session, id, "unsupported");
        return Err(Reply::error(415, "not a supported media type"));
    };
    if let Err(problem) = validate_video_container(session, id, &name, total) {
        if session.closed.load(Ordering::SeqCst) {
            return Err(Reply::error(401, "the vault is locked"));
        }
        note_problem(session, id, problem);
        return Err(match problem {
            "damaged" => Reply::error(422, "the file failed its integrity check"),
            "unreachable" => Reply::error(504, "the vault can't be reached"),
            "copy-protected" => Reply::error(415, "the video is copy-protected"),
            NOT_MEDIA => Reply::error(415, "the file is text, not media"),
            _ => Reply::error(415, "not a valid AVI video"),
        });
    }
    finish_plan(mime, total, range, cap)
}

fn finish_plan(
    mime: &'static str,
    total: u64,
    range: Option<&str>,
    cap: Option<u64>,
) -> Result<Plan, Reply> {
    let (start, end, partial) = match parse_range(range, total) {
        Wanted::Unsatisfiable => {
            return Err(Reply::error(416, "range not satisfiable")
                .with_header("Content-Range", format!("bytes */{total}"))
                .with_header("Accept-Ranges", "bytes".into()));
        }
        Wanted::Part { start, end } => (start, end, true),
        Wanted::Whole if cap.is_none_or(|cap| total <= cap) => (0, total.saturating_sub(1), false),
        Wanted::Whole => (0, total - 1, true),
    };
    let len = if total == 0 {
        0
    } else {
        let len = end - start + 1;
        cap.map_or(len, |cap| len.min(cap))
    };
    Ok(Plan {
        mime,
        total,
        start,
        len,
        partial,
    })
}

/// Decrypts file bytes `start..start + len` (at most `MAX_RESPONSE_BYTES`),
/// every page authenticated. Errors come back as ready-made replies. The
/// decrypted bytes are wiped when the caller is done (`Zeroizing`).
pub fn read_source(
    session: &Session,
    id: &EntryId,
    start: u64,
    len: u64,
) -> Result<Zeroizing<Vec<u8>>, Reply> {
    let len = len.min(MAX_RESPONSE_BYTES);
    let body = match session.container_read_range(id, start, len) {
        Ok(body) => body,
        Err(e) if e.code == "not-found" => return Err(Reply::error(404, "not found")),
        Err(e) => {
            note_problem(session, id, read_problem(&e));
            return Err(read_failed(session, &e));
        }
    };
    // One last check: if Lock was pressed while we decrypted, don't hand out
    // what we've got.
    if session.closed.load(Ordering::SeqCst) {
        return Err(Reply::error(401, "the vault is locked"));
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyxis_core::vault::Algorithm;
    use pyxis_disc::testkit::{DvdCell, dvd_title_set};
    use std::io::Cursor;
    use std::path::Path;

    // ---- Range parsing -----------------------------------------------------

    #[test]
    fn range_forms() {
        let p = |h: &str| parse_range(Some(h), 1000);
        assert_eq!(parse_range(None, 1000), Wanted::Whole);
        assert_eq!(p("bytes=0-0"), Wanted::Part { start: 0, end: 0 }); // ONE byte
        assert_eq!(p("bytes=0-999"), Wanted::Part { start: 0, end: 999 });
        assert_eq!(
            p("bytes=100-199"),
            Wanted::Part {
                start: 100,
                end: 199
            }
        );
        assert_eq!(
            p("bytes=500-"),
            Wanted::Part {
                start: 500,
                end: 999
            }
        );
        assert_eq!(
            p("bytes=999-"),
            Wanted::Part {
                start: 999,
                end: 999
            }
        );
        assert_eq!(
            p("bytes=-1"),
            Wanted::Part {
                start: 999,
                end: 999
            }
        );
        assert_eq!(
            p("bytes=-100"),
            Wanted::Part {
                start: 900,
                end: 999
            }
        );
        assert_eq!(p(" bytes=5-9 "), Wanted::Part { start: 5, end: 9 });
    }

    #[test]
    fn range_edges_are_clamped_or_refused() {
        let p = |h: &str| parse_range(Some(h), 1000);
        // End past the file: shortened to the last byte (999).
        assert_eq!(p("bytes=0-5000"), Wanted::Part { start: 0, end: 999 });
        // Suffix bigger than the file: the whole file.
        assert_eq!(p("bytes=-5000"), Wanted::Part { start: 0, end: 999 });
        // Start at or past the end: 416.
        assert_eq!(p("bytes=1000-"), Wanted::Unsatisfiable);
        assert_eq!(p("bytes=1000-2000"), Wanted::Unsatisfiable);
        assert_eq!(p("bytes=-0"), Wanted::Unsatisfiable);
        // An empty file has no bytes to give.
        assert_eq!(parse_range(Some("bytes=0-"), 0), Wanted::Unsatisfiable);
        assert_eq!(parse_range(Some("bytes=-5"), 0), Wanted::Unsatisfiable);
    }

    #[test]
    fn malformed_ranges_are_ignored() {
        for bad in [
            "",
            "bytes=",
            "bytes=-",
            "bytes=abc-",
            "bytes=5-3", // end before start
            "bytes=+5-9",
            "bytes=0-1,5-6", // multiple ranges
            "items=0-5",
            "0-5",
            "bytes=99999999999999999999999-", // doesn't fit in u64
        ] {
            assert_eq!(parse_range(Some(bad), 1000), Wanted::Whole, "{bad:?}");
        }
    }

    // ---- Serving real encrypted videos -----------------------------------------

    /// Tiny chunks so a few hundred bytes cross many chunk boundaries.
    const CS: u32 = 16;

    fn session(dir: &Path) -> Session {
        session_with(dir, Algorithm::DEFAULT)
    }

    /// A session for a vault that uses `alg` (XChaCha20-Poly1305 or AES-256-GCM).
    fn session_with(dir: &Path, alg: Algorithm) -> Session {
        let (_header, key, lock, container) =
            pyxis_core::container::Container::create_for_tests(dir, b"testpass1", alg, 4096, 32)
                .unwrap();
        Session::new(dir.to_path_buf(), key, lock, container)
    }

    fn plan_and_read(session: Option<&Session>, id: &EntryId, range: Option<&str>) -> Reply {
        let planned = match plan(session, id, range, None) {
            Ok(p) => p,
            Err(reply) => return reply,
        };
        let Some(session) = session else {
            return Reply::error(401, "the vault is locked");
        };
        let body = match read_source(session, id, planned.start, planned.len) {
            Ok(b) => b,
            Err(reply) => return reply,
        };
        let (status, headers) = planned.headers();
        let mut reply = Reply::ok(planned.mime, body).with_status(status);
        for (name, value) in headers {
            reply = reply.with_header(name, value);
        }
        reply
    }

    fn add(session: &Session, name: &str, data: &[u8], _chunk_size: u32) -> EntryId {
        session
            .container_add_from_reader(name, data.len() as u64, &mut Cursor::new(data.to_vec()))
            .unwrap()
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 % 251) as u8).collect()
    }

    fn header<'a>(reply: &'a Reply, name: &str) -> Option<&'a str> {
        reply
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn range_slices_equal_the_plaintext_everywhere() {
        for alg in Algorithm::ALL {
            let tmp = tempfile::tempdir().unwrap();
            let s = session_with(tmp.path(), alg);
            let data = pattern(300);
            let id = add(&s, "a/clip.mp4", &data, CS);
            for (start, end) in [
                (0, 0),
                (0, 5),
                (3, 4),
                (5, 6),
                (6, 21),
                (6, 37),
                (100, 250),
                (290, 299),
                (299, 299),
                (0, 299),
            ] {
                let reply = plan_and_read(Some(&s), &id, Some(&format!("bytes={start}-{end}")));
                assert_eq!(reply.status, 206, "{start}-{end}");
                assert_eq!(*reply.body, &data[start..=end], "{start}-{end}");
                assert_eq!(
                    header(&reply, "Content-Range"),
                    Some(format!("bytes {start}-{end}/300").as_str())
                );
                assert_eq!(header(&reply, "Accept-Ranges"), Some("bytes"));
                assert_eq!(reply.content_type, "video/mp4");
            }
            // Suffix and open-ended forms.
            let tail = plan_and_read(Some(&s), &id, Some("bytes=-7"));
            assert_eq!(*tail.body, &data[293..]);
            let from = plan_and_read(Some(&s), &id, Some("bytes=250-"));
            assert_eq!(*from.body, &data[250..]);
        }
    }

    #[test]
    fn whole_small_file_without_range_is_200() {
        for alg in Algorithm::ALL {
            let tmp = tempfile::tempdir().unwrap();
            let s = session_with(tmp.path(), alg);
            let data = pattern(1000);
            let id = add(&s, "small.webm", &data, CS);
            let reply = plan_and_read(Some(&s), &id, None);
            assert_eq!(reply.status, 200);
            assert_eq!(*reply.body, data);
            assert_eq!(reply.content_type, "video/webm");
            assert_eq!(header(&reply, "Content-Range"), None);
        }
    }

    #[test]
    fn unsatisfiable_range_is_416_with_the_size() {
        let tmp = tempfile::tempdir().unwrap();
        let s = session(tmp.path());
        let id = add(&s, "clip.mp4", &pattern(50), CS);
        let reply = plan_and_read(Some(&s), &id, Some("bytes=50-"));
        assert_eq!(reply.status, 416);
        assert_eq!(header(&reply, "Content-Range"), Some("bytes */50"));
    }

    #[test]
    fn empty_video_is_an_empty_200() {
        let tmp = tempfile::tempdir().unwrap();
        let s = session(tmp.path());
        let id = add(&s, "empty.mp4", b"", CS);
        let reply = plan_and_read(Some(&s), &id, None);
        assert_eq!((reply.status, reply.body.len()), (200, 0));
    }

    #[test]
    fn a_playlist_is_not_played_whatever_it_is_called() {
        let tmp = tempfile::tempdir().unwrap();
        let s = session(tmp.path());
        let list = b"#EXTM3U\nhttps://evil.example/seen\n";
        for (name, problem) in [
            ("a.mp4", "not-media"),
            ("a.webm", "not-media"),
            ("a.vob", "not-media"),
            ("a.m2ts", "not-media"),
            ("a.wmv", "not-media"),
            ("a.asf", "not-media"),
            ("a.mp3", "not-media"),
            ("a.avi", "invalid-avi"),
        ] {
            let id = add(&s, name, list, CS);
            assert_eq!(plan_and_read(Some(&s), &id, None).status, 415, "{name}");
            let noted = crate::guard(&s.video_problems).get(&id).copied();
            assert_eq!(noted, Some(problem), "{name}");
        }
    }

    #[test]
    fn locked_vault_refuses_and_lock_stops_requests() {
        let tmp = tempfile::tempdir().unwrap();
        let s = session(tmp.path());
        let id = add(&s, "clip.mp4", &pattern(100), CS);
        assert_eq!(plan_and_read(None, &id, None).status, 401);
        s.closed.store(true, Ordering::SeqCst);
        assert_eq!(plan_and_read(Some(&s), &id, Some("bytes=0-")).status, 401);
        s.close();
        assert_eq!(plan_and_read(Some(&s), &id, Some("bytes=0-")).status, 401);
    }

    #[test]
    fn formats_with_one_container_are_pinned() {
        for (name, demuxer) in [
            ("clip.avi", Some("avi")),
            ("VTS_01_1.VOB", Some("mpeg")),
            ("00001.m2ts", Some("mpegts")),
            ("Camcorder.WMV", Some("asf")),
            ("stream.asf", Some("asf")),
            ("clip.mp4", None),
            ("clip.mkv", None),
        ] {
            assert_eq!(forced_demuxer(name), demuxer, "{name}");
        }
    }

    #[test]
    fn only_whitelisted_types_are_served() {
        let tmp = tempfile::tempdir().unwrap();
        let s = session(tmp.path());
        for (name, mime) in [
            ("a.mp4", "video/mp4"),
            ("a.M4V", "video/mp4"),
            ("a.webm", "video/webm"),
            ("a.ogv", "video/ogg"),
            ("a.mov", "video/quicktime"),
            ("a.mkv", "video/x-matroska"),
            ("VTS_01_1.VOB", "video/mpeg"),
            ("a.mpg", "video/mpeg"),
            ("00001.m2ts", "video/mp2t"),
            ("a.WMV", "video/x-ms-wmv"),
            ("a.asf", "video/x-ms-asf"),
            ("song.mp3", "audio/mpeg"),
            ("lossless.FLAC", "audio/flac"),
            ("voice.opus", "audio/opus"),
            ("memo.m4a", "audio/mp4"),
            ("clip.wav", "audio/wav"),
        ] {
            let id = add(&s, name, b"\x00123456789", CS);
            assert_eq!(
                plan_and_read(Some(&s), &id, None).content_type,
                mime,
                "{name}"
            );
        }
        // Valid RIFF/AVI header is accepted with video/x-msvideo.
        let valid_avi = avi::minimal_avi_bytes(1280, 720, 2);
        let avi_id = add(&s, "clip.avi", &valid_avi, CS);
        let avi_reply = plan_and_read(Some(&s), &avi_id, None);
        assert_eq!(avi_reply.status, 200);
        assert_eq!(avi_reply.content_type, "video/x-msvideo");
        assert_eq!(*avi_reply.body, valid_avi);

        // A copy-protected .vob is refused instead of playing as noise.
        let one_cell = [vec![DvdCell {
            start: 0,
            units: 4,
            angles: 1,
        }]];
        let (_, scrambled) = dvd_title_set(&one_cell, true);
        let vob = add(&s, "locked.vob", &scrambled, CS);
        assert_eq!(plan_and_read(Some(&s), &vob, None).status, 415);
        assert_eq!(
            crate::guard(&s.video_problems).get(&vob).copied(),
            Some("copy-protected")
        );

        // Spoofed/non-RIFF .avi and non-video extensions are refused with 415.
        for name in [
            "spoofed.avi",
            "page.html",
            "x.svg",
            "notes.txt",
            "photo.jpg",
        ] {
            let id = add(&s, name, b"<html><script>alert(1)</script>", CS);
            assert_eq!(plan_and_read(Some(&s), &id, None).status, 415, "{name}");
        }
        let missing = [0u8; 16];
        assert_eq!(plan_and_read(Some(&s), &missing, None).status, 404);
    }
}
