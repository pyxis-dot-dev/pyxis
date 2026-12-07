//! Pure-Rust RIFF/AVI container header pre-validator (`unsafe_code = "forbid"`).
//!
//! `.avi` is a legacy RIFF container format historically abused for polyglots,
//! extension spoofing (e.g. playlists/HTML renamed to `.avi`), and parser
//! resource exhaustion in C/C++ demuxers (`libavformat` / `ffmpeg`).
//!
//! Before a single decrypted byte of an `.avi` entry is handed to `libmpv` or
//! desktop `ffmpeg`, Pyxis decrypts and authenticates the initial header window
//! through `pyxis-core` and verifies:
//! 1. Exact `RIFF` + `AVI ` magic bytes (rejecting HTML, SVG, M3U8, WAV, WebP,
//!    and FFmpeg `concat:` scripts renamed to `.avi`).
//! 2. Valid non-overflowing RIFF chunk framing within the header window.
//! 3. Presence of `LIST hdrl` containing a 56-byte `avih` (`AVIMAINHEADER`)
//!    with bounded stream count (`1..=32`) and dimensions (`1..=16384`).

/// Maximum header bytes decrypted for RIFF/AVI structural validation (16 KiB,
/// fitting inside a single 64 KiB authenticated vault chunk).
pub const AVI_HEADER_PEEK_BYTES: u64 = 16 * 1024;

/// Minimum size of a structurally valid RIFF + `AVI ` + `LIST hdrl` + `avih`.
pub const MIN_AVI_BYTES: u64 = 88;

/// Maximum stream count accepted in `avih.dwStreams`.
pub const MAX_AVI_STREAMS: u32 = 32;

/// Maximum frame width or height accepted in `avih.dwWidth` / `dwHeight`.
pub const MAX_AVI_DIMENSION: u32 = 16_384;

const MAX_CHUNKS_SCANNED: usize = 32;
const AVIH_MIN_SIZE: usize = 56;

/// Summary extracted from a validated `avih` main AVI header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AviHeaderSummary {
    pub width: u32,
    pub height: u32,
    pub streams: u32,
}

/// Why an `.avi` header was refused before reaching `libmpv` or `ffmpeg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AviReject {
    TooSmall,
    BadMagic,
    BadRiffSize,
    MissingHdrl,
    MissingAvih,
    BadStreams,
    BadDimensions,
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn pad_even(size: u64) -> Option<u64> {
    size.checked_add(size & 1)
}

/// Validates an authenticated `.avi` file header prefix (`head`) and its
/// known plaintext length (`total_size`).
pub fn validate_avi_header(head: &[u8], total_size: u64) -> Result<AviHeaderSummary, AviReject> {
    if total_size < MIN_AVI_BYTES || head.len() < MIN_AVI_BYTES as usize {
        return Err(AviReject::TooSmall);
    }
    if head.get(0..4) != Some(b"RIFF") || head.get(8..12) != Some(b"AVI ") {
        return Err(AviReject::BadMagic);
    }
    let riff_size = u64::from(read_u32_le(head, 4).ok_or(AviReject::TooSmall)?);
    // RIFF size covers the 4-byte "AVI " form type plus sub-chunks.
    // OpenDML AVI 2.0 (>2 GiB) may follow the first RIFF chunk with AVIX RIFF
    // chunks, so `riff_size + 8` may be smaller than `total_size`, but must be
    // large enough to hold `AVI ` + `LIST hdrl` + `avih`.
    if riff_size < MIN_AVI_BYTES - 8 {
        return Err(AviReject::BadRiffSize);
    }
    let riff_end = riff_size.checked_add(8).ok_or(AviReject::BadRiffSize)?;
    let top_limit = (head.len() as u64).min(riff_end) as usize;

    let mut pos: usize = 12;
    let mut hdrl_bounds: Option<(usize, usize)> = None;
    for _ in 0..MAX_CHUNKS_SCANNED {
        if pos.saturating_add(8) > top_limit {
            break;
        }
        let id = &head[pos..pos + 4];
        let size = u64::from(read_u32_le(head, pos + 4).ok_or(AviReject::MissingHdrl)?);
        let payload_start = pos + 8;
        if id == b"LIST" && size >= 4 {
            if payload_start.saturating_add(4) > top_limit {
                break;
            }
            let list_type = &head[payload_start..payload_start + 4];
            if list_type == b"hdrl" {
                let list_end_u64 = (payload_start as u64)
                    .checked_add(size)
                    .ok_or(AviReject::BadRiffSize)?;
                let list_end = list_end_u64.min(top_limit as u64) as usize;
                hdrl_bounds = Some((payload_start + 4, list_end));
                break;
            }
        }
        let step = pad_even(size).ok_or(AviReject::BadRiffSize)?;
        let next = (payload_start as u64)
            .checked_add(step)
            .ok_or(AviReject::BadRiffSize)?;
        if next > top_limit as u64 {
            break;
        }
        pos = next as usize;
    }

    let (mut hpos, hend) = hdrl_bounds.ok_or(AviReject::MissingHdrl)?;
    for _ in 0..MAX_CHUNKS_SCANNED {
        if hpos.saturating_add(8) > hend {
            break;
        }
        let id = &head[hpos..hpos + 4];
        let size = u64::from(read_u32_le(head, hpos + 4).ok_or(AviReject::MissingAvih)?);
        let payload_start = hpos + 8;
        if id == b"avih" {
            if size < AVIH_MIN_SIZE as u64 || payload_start.saturating_add(AVIH_MIN_SIZE) > hend {
                return Err(AviReject::MissingAvih);
            }
            let avih = &head[payload_start..payload_start + AVIH_MIN_SIZE];
            let streams = read_u32_le(avih, 24).ok_or(AviReject::MissingAvih)?;
            let width = read_u32_le(avih, 32).ok_or(AviReject::MissingAvih)?;
            let height = read_u32_le(avih, 36).ok_or(AviReject::MissingAvih)?;
            if streams == 0 || streams > MAX_AVI_STREAMS {
                return Err(AviReject::BadStreams);
            }
            if width == 0 || width > MAX_AVI_DIMENSION || height == 0 || height > MAX_AVI_DIMENSION
            {
                return Err(AviReject::BadDimensions);
            }
            return Ok(AviHeaderSummary {
                width,
                height,
                streams,
            });
        }
        let step = pad_even(size).ok_or(AviReject::BadRiffSize)?;
        let next = (payload_start as u64)
            .checked_add(step)
            .ok_or(AviReject::BadRiffSize)?;
        if next > hend as u64 {
            break;
        }
        hpos = next as usize;
    }

    Err(AviReject::MissingAvih)
}

#[cfg(test)]
pub(crate) fn minimal_avi_bytes(width: u32, height: u32, streams: u32) -> Vec<u8> {
    let mut avih = vec![0u8; 56];
    avih[24..28].copy_from_slice(&streams.to_le_bytes());
    avih[32..36].copy_from_slice(&width.to_le_bytes());
    avih[36..40].copy_from_slice(&height.to_le_bytes());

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

    let mut out = Vec::new();
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_avi_header_and_opendml_with_leading_junk() {
        let valid = minimal_avi_bytes(1920, 1080, 2);
        assert_eq!(
            validate_avi_header(&valid, valid.len() as u64),
            Ok(AviHeaderSummary {
                width: 1920,
                height: 1080,
                streams: 2,
            })
        );

        // OpenDML AVI 2.0: total_size can be larger than the first RIFF chunk,
        // and a JUNK padding chunk may precede LIST hdrl.
        let mut with_junk = Vec::new();
        let mut avih = vec![0u8; 56];
        avih[24..28].copy_from_slice(&1u32.to_le_bytes());
        avih[32..36].copy_from_slice(&640u32.to_le_bytes());
        avih[36..40].copy_from_slice(&480u32.to_le_bytes());
        let mut body = Vec::new();
        body.extend_from_slice(b"AVI ");
        body.extend_from_slice(b"JUNK");
        body.extend_from_slice(&11u32.to_le_bytes()); // odd size tests even padding
        body.extend_from_slice(&[0u8; 12]);
        let mut hdrl = Vec::new();
        hdrl.extend_from_slice(b"hdrl");
        hdrl.extend_from_slice(b"avih");
        hdrl.extend_from_slice(&56u32.to_le_bytes());
        hdrl.extend_from_slice(&avih);
        body.extend_from_slice(b"LIST");
        body.extend_from_slice(&(hdrl.len() as u32).to_le_bytes());
        body.extend_from_slice(&hdrl);
        with_junk.extend_from_slice(b"RIFF");
        with_junk.extend_from_slice(&(body.len() as u32).to_le_bytes());
        with_junk.extend_from_slice(&body);

        assert_eq!(
            validate_avi_header(&with_junk, 3 * 1024 * 1024 * 1024),
            Ok(AviHeaderSummary {
                width: 640,
                height: 480,
                streams: 1,
            })
        );
    }

    #[test]
    fn rejects_spoofed_polyglot_and_truncated_files() {
        for bad in [
            b"<html><script>alert(1)</script>".to_vec(),
            b"#EXTM3U\n#EXTINF:10,\nfile:///etc/passwd\n".repeat(4),
            [b"RIFF\x80\x00\x00\x00WEBP".as_slice(), &[0u8; 100]].concat(),
            [b"RIFF\x80\x00\x00\x00WAVE".as_slice(), &[0u8; 100]].concat(),
        ] {
            let err = validate_avi_header(&bad, bad.len() as u64).unwrap_err();
            assert!(
                matches!(err, AviReject::TooSmall | AviReject::BadMagic),
                "unexpected {err:?}"
            );
        }

        let short = minimal_avi_bytes(640, 480, 1);
        assert_eq!(
            validate_avi_header(&short[..40], 40),
            Err(AviReject::TooSmall)
        );
    }

    #[test]
    fn rejects_malformed_dimensions_streams_and_chunk_overflow() {
        let zero_streams = minimal_avi_bytes(640, 480, 0);
        assert_eq!(
            validate_avi_header(&zero_streams, zero_streams.len() as u64),
            Err(AviReject::BadStreams)
        );
        let too_many_streams = minimal_avi_bytes(640, 480, MAX_AVI_STREAMS + 1);
        assert_eq!(
            validate_avi_header(&too_many_streams, too_many_streams.len() as u64),
            Err(AviReject::BadStreams)
        );
        let bomb_dims = minimal_avi_bytes(MAX_AVI_DIMENSION + 1, 1080, 1);
        assert_eq!(
            validate_avi_header(&bomb_dims, bomb_dims.len() as u64),
            Err(AviReject::BadDimensions)
        );
        let zero_dims = minimal_avi_bytes(640, 0, 1);
        assert_eq!(
            validate_avi_header(&zero_dims, zero_dims.len() as u64),
            Err(AviReject::BadDimensions)
        );

        // Bogus u32::MAX RIFF chunk size with missing hdrl must fail cleanly without panicking.
        let mut crafted = vec![0u8; 128];
        crafted[0..4].copy_from_slice(b"RIFF");
        crafted[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        crafted[8..12].copy_from_slice(b"AVI ");
        crafted[12..16].copy_from_slice(b"JUNK");
        crafted[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            validate_avi_header(&crafted, crafted.len() as u64),
            Err(AviReject::MissingHdrl)
        );
    }

    #[test]
    fn rejects_bad_riff_size_truncated_avih_and_endless_chunk_chains() {
        // RIFF size too small to hold AVI + LIST hdrl + avih.
        let mut small_riff = minimal_avi_bytes(640, 480, 1);
        small_riff[4..8].copy_from_slice(&10u32.to_le_bytes());
        assert_eq!(
            validate_avi_header(&small_riff, small_riff.len() as u64),
            Err(AviReject::BadRiffSize)
        );

        // avih chunk that claims fewer than 56 bytes.
        let mut short_avih = minimal_avi_bytes(640, 480, 1);
        // RIFF(4) size(4) AVI(4) LIST(4) size(4) hdrl(4) avih(4) -> size at 28.
        short_avih[28..32].copy_from_slice(&40u32.to_le_bytes());
        assert_eq!(
            validate_avi_header(&short_avih, short_avih.len() as u64),
            Err(AviReject::MissingAvih)
        );

        // The decrypted header window is shorter than a minimal AVI (the
        // file itself is bigger): refused, never read out of bounds.
        let full = minimal_avi_bytes(640, 480, 1);
        let err = validate_avi_header(&full[..MIN_AVI_BYTES as usize - 1], 1 << 20);
        assert_eq!(err, Err(AviReject::TooSmall));

        // A long chain of JUNK chunks before hdrl: the scanner gives up after
        // MAX_CHUNKS_SCANNED instead of walking the whole (attacker-sized)
        // header.
        let mut body = b"AVI ".to_vec();
        for _ in 0..MAX_CHUNKS_SCANNED + 1 {
            body.extend_from_slice(b"JUNK");
            body.extend_from_slice(&0u32.to_le_bytes());
        }
        let real = minimal_avi_bytes(640, 480, 1);
        body.extend_from_slice(&real[12..]); // the real LIST hdrl
        let mut chained = b"RIFF".to_vec();
        chained.extend_from_slice(&(body.len() as u32).to_le_bytes());
        chained.extend_from_slice(&body);
        assert_eq!(
            validate_avi_header(&chained, chained.len() as u64),
            Err(AviReject::MissingHdrl)
        );

        // Exactly at the limits is accepted.
        let edge = minimal_avi_bytes(MAX_AVI_DIMENSION, MAX_AVI_DIMENSION, MAX_AVI_STREAMS);
        assert!(validate_avi_header(&edge, edge.len() as u64).is_ok());
        let tall = minimal_avi_bytes(640, MAX_AVI_DIMENSION + 1, 1);
        assert_eq!(
            validate_avi_header(&tall, tall.len() as u64),
            Err(AviReject::BadDimensions)
        );
        let zero_w = minimal_avi_bytes(0, 480, 1);
        assert_eq!(
            validate_avi_header(&zero_w, zero_w.len() as u64),
            Err(AviReject::BadDimensions)
        );
    }
}
