//! Keeps text away from the media player.
//!
//! libmpv and FFmpeg look at the first bytes of a file, not at its name, to
//! find out what it is. If those are a playlist, they open what the playlist
//! names, also when that is on the internet. So a `holiday.mp4` that somebody
//! prepared could tell its sender when and from where it is watched. The app
//! switches this off in libmpv (`access-references=no`); this is the second
//! lock, and it also covers the FFmpeg that makes the thumbnails, which runs
//! without a click.
//!
//! All these formats (M3U and HLS, PLS, ASX, DASH, EDL, CUE, ffconcat, SDP,
//! `.url` files) are text, and the players know them by their first line. A
//! video or a sound is never text. So instead of a list of formats, which
//! would have to be complete, there is one rule: a file whose first line is
//! text is not played.

/// How much of the file [`starts_with_text`] needs.
pub const PEEK_BYTES: u64 = 4096;

/// Files whose first bytes are letters, and after which a random byte (part
/// of a length) may look like the end of a line.
const NAMED_LIKE_TEXT: [&[u8]; 3] = [b"RIFF", b"RF64", b"FORM"];

/// Whether the first line that is not blank is text. `head` is the start of a
/// file, `PEEK_BYTES` long if the file is.
pub fn starts_with_text(head: &[u8]) -> bool {
    if NAMED_LIKE_TEXT.iter().any(|name| head.starts_with(name)) || head.get(4..8) == Some(b"mdat")
    {
        return false;
    }
    match head {
        [0xFF, 0xFE, rest @ ..] => first_line_is_text(&from_utf16(rest, u16::from_le_bytes)),
        [0xFE, 0xFF, rest @ ..] => first_line_is_text(&from_utf16(rest, u16::from_be_bytes)),
        _ => first_line_is_text(head),
    }
}

/// UTF-16 as UTF-8, with a replacement character for what is wrong in it.
fn from_utf16(bytes: &[u8], unit: fn([u8; 2]) -> u16) -> Vec<u8> {
    let (units, _) = bytes.as_chunks::<2>();
    let text: String = char::decode_utf16(units.iter().map(|pair| unit(*pair)))
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    text.into_bytes()
}

fn first_line_is_text(mut head: &[u8]) -> bool {
    // Players skip blank lines, and some of them a byte order mark as well.
    loop {
        let before = head.len();
        head = skip_space(head);
        head = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head);
        if head.len() == before {
            break;
        }
    }
    let end = head.iter().position(|b| matches!(b, b'\n' | b'\r'));
    let line = &head[..end.unwrap_or(head.len())];
    // Players also drop a vertical tab or a form feed at the end of a line.
    if line.iter().any(|b| b.is_ascii_control() && !is_space(*b)) {
        return false;
    }
    match std::str::from_utf8(line) {
        Ok(_) => true,
        // Cut off in the middle of a character.
        Err(e) => end.is_none() && e.error_len().is_none(),
    }
}

fn skip_space(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|b| !is_space(*b));
    &bytes[start.unwrap_or(bytes.len())..]
}

/// What C calls a space, which has the vertical tab that Rust leaves out.
fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t'..=b'\r')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn playlists_are_text_in_every_disguise() {
        for list in [
            "#EXTM3U\n#EXTINF:1,x\nhttp://evil.example/a\n",
            "#extm3u\r\nhttp://evil.example/a\r\n",
            "[playlist]\nFile1=http://evil.example/a\n",
            "[Reference]\nRef1=http://evil.example/a\n",
            "[InternetShortcut]\nURL=http://evil.example/a\n",
            "# mpv EDL v0\nhttp://evil.example/a\n",
            "ffconcat version 1.0\nfile 'http://evil.example/a'\n",
            "<asx version=\"3.0\"><entry><ref href=\"http://evil.example/a\"/></entry></asx>",
            "<?xml version=\"1.0\"?><MPD></MPD>",
            "FILE \"http://evil.example/a\" WAVE\n",
            "v=0\nc=IN IP4 192.0.2.1\n",
            "RTSPtext\n",
            "http://evil.example/a",
        ] {
            let utf16 = |unit: fn(u16) -> [u8; 2], bom: [u8; 2]| {
                let mut out = bom.to_vec();
                out.extend(list.encode_utf16().flat_map(unit));
                out
            };
            let blank = format!(" \n\t\r\n\u{b}\u{c}{list}");
            let trailing = list.replacen('\n', "\u{b} \u{c}\n", 1);
            for file in [
                list.as_bytes().to_vec(),
                blank.into_bytes(),
                trailing.into_bytes(),
                format!("\u{FEFF}{list}").into_bytes(),
                format!("\n\u{FEFF}\n{list}").into_bytes(),
                // The rest does not have to be text.
                [list.as_bytes(), b"\n\x00\x01\xFF"].concat(),
                utf16(u16::to_le_bytes, [0xFF, 0xFE]),
                utf16(u16::to_be_bytes, [0xFE, 0xFF]),
            ] {
                assert!(starts_with_text(&file), "{file:?}");
            }
            assert!(starts_with_text(list.as_bytes()));
        }
        // Longer than what is looked at, and cut off inside a character.
        let long = "ä".repeat(PEEK_BYTES as usize);
        assert!(starts_with_text(
            &long.as_bytes()[..PEEK_BYTES as usize - 1]
        ));
        assert!(starts_with_text(b" \n "));
    }

    #[test]
    fn media_files_are_not_text() {
        let ts: Vec<u8> = b"G@\x00\x10\x00\x00\xB0\x0D".to_vec();
        for (name, head) in [
            ("mp4", b"\x00\x00\x00\x20ftypisom\x00\x00\x02\x00".to_vec()),
            // Samples first: 0x41424344 bytes, which are the letters ABCD.
            ("mov", b"ABCDmdat\n".to_vec()),
            ("mkv", b"\x1A\x45\xDF\xA3\x01\x00\x00\x00".to_vec()),
            ("ogg", b"OggS\x00\x02\x00\x00".to_vec()),
            ("flac", b"fLaC\x00\x00\x00\x22".to_vec()),
            (
                "mp3 with a tag",
                b"ID3\x04\x00\x00\x00\x00\x00\x0A".to_vec(),
            ),
            ("mp3", b"\xFF\xFB\x90\x64".to_vec()),
            ("mp3 after zeros", b"\x00\x00\x00\xFF\xFB\x90\x64".to_vec()),
            ("aac", b"\xFF\xF1\x50\x80".to_vec()),
            ("aac in LOAS", b"V\xE0\x00\x20".to_vec()),
            ("wma and wmv", b"0&\xB2\x75\x8E\x66\xCF\x11".to_vec()),
            ("mpg", b"\x00\x00\x01\xBA\x44".to_vec()),
            ("flv", b"FLV\x01\x05\x00\x00\x00\x09".to_vec()),
            ("ts", ts.clone()),
            ("m2ts", [b"\x23\x45\x58\x54", &ts[..]].concat()),
            // Sizes with a byte that is a line feed.
            ("wav", b"RIFF\x0A\x20\x20\x20WAVEfmt ".to_vec()),
            ("large wav", b"RF64\xFF\xFF\xFF\xFFWAVE".to_vec()),
            ("aiff", b"FORM\x0A\x20\x20\x20AIFF".to_vec()),
        ] {
            assert!(!starts_with_text(&head), "{name}");
        }
    }
}
