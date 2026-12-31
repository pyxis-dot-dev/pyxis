//! Which videos and songs are played, and what is checked before.
//!
//! `libmpv` gets them piece by piece in memory (`mpv_stream.rs` in `pyxis-ffi`),
//! and `ffmpeg` through a pipe (`vidthumb.rs`). Nothing is written to a file.
//!
//! * **Only known types.** A name with another ending is not played.
//! * **No playlists.** The player would open what a playlist names, so a file
//!   that starts with text is refused, whatever it is called.
//! * **One format for one name** where that is possible ([`forced_demuxer`]), so
//!   that a file can't pass for another format than the one that was checked.

use crate::avi;
use crate::media::extension;
use crate::playlist;
use crate::{AppError, Session};
use pyxis_core::problem::Problem;
use pyxis_core::vault::EntryId;
use zeroize::Zeroizing;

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

/// Any streamable video or audio MIME type that is played.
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

/// What the app is told about a file that could not be read.
pub fn read_problem(e: &AppError) -> &'static str {
    if e.code == Problem::Unreachable.code() {
        "unreachable"
    } else {
        "damaged"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyxis_core::vault::Algorithm;
    use pyxis_disc::testkit::{DvdCell, dvd_title_set};
    use std::io::Cursor;

    /// What the player is told about a file with this name and content.
    fn check(name: &str, data: &[u8]) -> Result<(), &'static str> {
        let tmp = tempfile::tempdir().unwrap();
        let (_header, key, lock, container) = pyxis_core::container::Container::create_for_tests(
            tmp.path(),
            b"testpass1",
            Algorithm::DEFAULT,
            4096,
            32,
        )
        .unwrap();
        let session = Session::new(tmp.path().to_path_buf(), key, lock, container);
        let size = data.len() as u64;
        let id = session
            .container_add_from_reader(name, size, &mut Cursor::new(data.to_vec()))
            .unwrap();
        validate_video_container(&session, &id, name, size)
    }

    #[test]
    fn a_playlist_is_not_played_whatever_it_is_called() {
        let list = b"#EXTM3U\nhttps://evil.example/seen\n";
        for name in [
            "a.mp4", "a.webm", "a.vob", "a.m2ts", "a.wmv", "a.asf", "a.mp3",
        ] {
            assert_eq!(check(name, list), Err("not-media"), "{name}");
        }
        assert_eq!(check("a.avi", list), Err("invalid-avi"));
    }

    #[test]
    fn videos_are_checked_before_they_are_played() {
        assert_eq!(check("a.mp4", b"\x00123456789"), Ok(()));
        assert_eq!(
            check("a.avi", &avi::minimal_avi_bytes(1280, 720, 2)),
            Ok(())
        );
        let one_cell = [vec![DvdCell {
            start: 0,
            units: 4,
            angles: 1,
        }]];
        let (_, scrambled) = dvd_title_set(&one_cell, true);
        assert_eq!(check("locked.vob", &scrambled), Err("copy-protected"));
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
    fn only_known_types_are_played() {
        for (name, mime) in [
            ("a.mp4", "video/mp4"),
            ("a.M4V", "video/mp4"),
            ("a.webm", "video/webm"),
            ("a.ogv", "video/ogg"),
            ("a.mov", "video/quicktime"),
            ("a.mkv", "video/x-matroska"),
            ("a.avi", "video/x-msvideo"),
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
            assert_eq!(playable_mime(name), Some(mime), "{name}");
        }
        for name in ["page.html", "x.svg", "notes.txt", "photo.jpg", "list.m3u8"] {
            assert_eq!(playable_mime(name), None, "{name}");
        }
    }
}
