//! Pure-Rust EXIF / GPS / XMP / IPTC / PNG / WebP privacy metadata scrubber.
//!
//! Security & privacy invariants:
//! * Pure safe Rust (`#![forbid(unsafe_code)]` via workspace lints), zero temp files.
//! * Decrypts into `Zeroizing` RAM buffers and atomically replaces entry content
//!   inside `vault.pxc` via `Container::replace_content` (preserving EntryId,
//!   path, and tags).
//! * Lossless stripping for JPEG (orientation == 1), PNG, and WebP, by
//!   allowlist: only what is needed to show the picture is kept. What is
//!   unknown goes, and so does everything after the end of the picture (the
//!   second pictures of an MPF file, the video of a Motion Photo). A file with
//!   a structure that is not understood is refused, never called clean.
//! * When a JPEG carries a non-identity EXIF Orientation tag (2..=8), pixels are
//!   decoded under decompression-bomb limits, rotated/flipped upright, and
//!   re-encoded cleanly so removing EXIF never leaves portrait photos sideways.

use crate::AppService;
use crate::errors::AppError;
use crate::media::{MAX_FULL_BYTES, image_mime};
use image::{
    DynamicImage, ImageDecoder, ImageEncoder, ImageReader, Limits, codecs::jpeg::JpegEncoder,
};
use pyxis_core::problem::Problem;
use pyxis_core::store;
use serde::Serialize;
use std::io::Cursor;
use std::sync::atomic::Ordering;
use zeroize::Zeroizing;

const MAX_DIMENSION: u32 = 20_000;
const MAX_DECODE_ALLOC: u64 = 512 * 1024 * 1024;
const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Result of stripping metadata from an image entry in the vault.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StripMetadataResult {
    pub entry_id: String,
    pub had_metadata: bool,
    pub old_size: u64,
    pub new_size: u64,
}

/// Pure-Rust metadata scrubber operating directly on in-memory image bytes.
///
/// Returns `(cleaned_bytes, had_metadata)`.
pub fn strip_image_metadata_bytes(
    data: &[u8],
    mime: &str,
) -> Result<(Zeroizing<Vec<u8>>, bool), AppError> {
    match mime {
        "image/jpeg" => strip_jpeg(data),
        "image/png" => strip_png(data),
        "image/webp" => strip_webp(data),
        _ => Err(AppError::with(
            Problem::InvalidInput,
            "Metadata stripping is supported for JPEG, PNG, and WebP images.",
        )),
    }
}

fn strip_jpeg(data: &[u8]) -> Result<(Zeroizing<Vec<u8>>, bool), AppError> {
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return Err(AppError::with(
            Problem::InvalidInput,
            "This file is not a valid JPEG image.",
        ));
    }

    // Check EXIF orientation first. If the photo relies on an EXIF rotation/flip
    // tag (2..=8), simply deleting APP1 would display it sideways. Re-encode
    // upright pixels cleanly without any metadata segments instead.
    let orientation = read_orientation_safe(data);
    if orientation != image::metadata::Orientation::NoTransforms {
        let mut reader = ImageReader::new(Cursor::new(data))
            .with_guessed_format()
            .map_err(|_| AppError::with(Problem::InvalidInput, "Could not decode JPEG image."))?;
        let mut limits = Limits::default();
        limits.max_image_width = Some(MAX_DIMENSION);
        limits.max_image_height = Some(MAX_DIMENSION);
        limits.max_alloc = Some(MAX_DECODE_ALLOC);
        reader.limits(limits);

        let mut decoder = reader
            .into_decoder()
            .map_err(|_| AppError::with(Problem::InvalidInput, "Could not decode JPEG image."))?;
        // Without its profile a wide-gamut photo would change colour. Bytes 16
        // to 20 name the colour space: the pixels written below are RGB.
        let profile = (decoder.icc_profile().ok().flatten())
            .filter(|icc| icc.get(16..20) == Some(b"RGB ".as_slice()));
        let mut img = DynamicImage::from_decoder(decoder)
            .map_err(|_| AppError::with(Problem::InvalidInput, "Could not decode JPEG image."))?;
        img.apply_orientation(orientation);
        let rgb = img.to_rgb8();
        let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
        let mut encoder = JpegEncoder::new_with_quality(&mut *out, 92);
        if let Some(profile) = profile {
            // An encoder that takes no profile still writes the picture.
            let _ = encoder.set_icc_profile(profile);
        }
        encoder.encode_image(&rgb).map_err(|_| {
            AppError::with(Problem::InvalidInput, "Could not re-encode JPEG image.")
        })?;
        return Ok((out, true));
    }

    // Orientation is normal (or absent): perform lossless marker filtering.
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut i = 2usize;
    let mut stripped = false;
    let mut saw_scan = false;
    let mut saw_end = false;

    while i < data.len() {
        // JPEG allows 0xFF fill bytes before any marker.
        if data[i] != 0xFF {
            return Err(odd_jpeg());
        }
        while i < data.len() && data[i] == 0xFF {
            i += 1;
        }
        if i >= data.len() {
            break;
        }
        let marker = data[i];
        i += 1;

        // End of Image. Whatever follows is not part of this picture.
        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, 0xD9]);
            saw_end = true;
            stripped |= i < data.len();
            break;
        }
        // Standalone markers with no length field (TEM, RST0..RST7).
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            out.extend_from_slice(&[0xFF, marker]);
            continue;
        }

        if i + 2 > data.len() {
            return Err(AppError::with(
                Problem::InvalidInput,
                "This JPEG appears to be truncated.",
            ));
        }
        let seg_len = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > data.len() {
            return Err(AppError::with(
                Problem::InvalidInput,
                "This JPEG contains an invalid segment length.",
            ));
        }
        let seg_end = i + seg_len;
        let payload = &data[i + 2..seg_end];
        match jpeg_segment(marker, payload).ok_or_else(odd_jpeg)? {
            JpegSegment::Keep => {
                out.extend_from_slice(&[0xFF, marker]);
                out.extend_from_slice(&data[i..seg_end]);
            }
            JpegSegment::KeepWithoutThumbnail => {
                stripped = true;
                out.extend_from_slice(&[0xFF, marker, 0, 16]);
                out.extend_from_slice(&payload[..JFIF_LEN - 2]);
                out.extend_from_slice(&[0, 0]);
            }
            JpegSegment::Drop => stripped = true,
        }
        i = seg_end;

        if marker == 0xDA {
            saw_scan = true;
            let scan_end = i + scan_len(&data[i..]);
            out.extend_from_slice(&data[i..scan_end]);
            i = scan_end;
        }
    }

    // A picture that was cut off in its last scan can still be shown.
    if !saw_scan && !saw_end {
        return Err(AppError::with(
            Problem::InvalidInput,
            "This JPEG is incomplete and cannot be stripped safely.",
        ));
    }

    Ok((out, stripped))
}

fn odd_jpeg() -> AppError {
    AppError::with(
        Problem::InvalidInput,
        "This JPEG has an unexpected marker structure.",
    )
}

/// The length of an APP0 `JFIF` payload that has no thumbnail.
const JFIF_LEN: usize = 14;

enum JpegSegment {
    Keep,
    /// A JFIF header with a small copy of the picture in it.
    KeepWithoutThumbnail,
    Drop,
}

/// What happens to a segment. Only what is needed to show the picture stays:
/// its tables, frames and scans, the JFIF header, the ICC colour profile and
/// Adobe's note on how the colours are stored. `None`: not a marker of a JPEG
/// that this app can show.
fn jpeg_segment(marker: u8, payload: &[u8]) -> Option<JpegSegment> {
    let keep = match marker {
        // SOF0..SOF15 with DHT (C4) and DAC (CC) between them; C8 is reserved.
        0xC0..=0xC7 | 0xC9..=0xCF => true,
        // SOS, DQT, DNL, DRI, DHP, EXP.
        0xDA..=0xDF => true,
        0xE0 if payload.starts_with(b"JFIF\0") && payload.len() >= JFIF_LEN => {
            if payload.len() > JFIF_LEN || payload[JFIF_LEN - 2..] != [0, 0] {
                return Some(JpegSegment::KeepWithoutThumbnail);
            }
            true
        }
        0xE2 => payload.starts_with(b"ICC_PROFILE\0"),
        0xEE => payload.starts_with(b"Adobe"),
        // Every other APPn (EXIF, XMP, MPF, IPTC, C2PA, makers' own) and COM.
        0xE0..=0xEF | 0xFE => false,
        _ => return None,
    };
    Some(if keep {
        JpegSegment::Keep
    } else {
        JpegSegment::Drop
    })
}

/// How many bytes of `data` belong to the scan it starts with: all up to the
/// next marker. A 0xFF in the picture data is followed by a 0, and the
/// restart markers are part of the scan.
fn scan_len(data: &[u8]) -> usize {
    let mut i = 0;
    while let Some(ff) = data[i..].iter().position(|&b| b == 0xFF) {
        i += ff;
        match data.get(i + 1) {
            Some(0x00 | 0xD0..=0xD7) => i += 2,
            // A fill byte: the next 0xFF may start a marker.
            Some(0xFF) => i += 1,
            Some(_) => return i,
            None => break,
        }
    }
    data.len()
}

fn read_orientation_safe(data: &[u8]) -> image::metadata::Orientation {
    let Ok(mut reader) = ImageReader::new(Cursor::new(data)).with_guessed_format() else {
        return image::metadata::Orientation::NoTransforms;
    };
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_DIMENSION);
    limits.max_image_height = Some(MAX_DIMENSION);
    limits.max_alloc = Some(MAX_DECODE_ALLOC);
    reader.limits(limits);
    let Ok(mut decoder) = reader.into_decoder() else {
        return image::metadata::Orientation::NoTransforms;
    };
    decoder
        .orientation()
        .unwrap_or(image::metadata::Orientation::NoTransforms)
}

/// The chunks of a PNG that stay: the picture, its colours and size, and the
/// frames of an animation. Everything else is only information.
const PNG_KEEP: &[&[u8; 4]] = &[
    b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"cICP",
    b"mDCV", b"cLLI", b"sBIT", b"bKGD", b"hIST", b"pHYs", b"acTL", b"fcTL", b"fdAT",
];

fn strip_png(data: &[u8]) -> Result<(Zeroizing<Vec<u8>>, bool), AppError> {
    if data.len() < PNG_SIG.len() || &data[..8] != PNG_SIG {
        return Err(AppError::with(
            Problem::InvalidInput,
            "This file is not a valid PNG image.",
        ));
    }

    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    out.extend_from_slice(PNG_SIG);
    let mut i = 8usize;
    let mut stripped = false;
    let mut saw_iend = false;

    while i + 12 <= data.len() {
        let chunk_len =
            u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) as usize;
        let chunk_type = &data[i + 4..i + 8];
        let Some(total_chunk) = chunk_len.checked_add(12) else {
            return Err(AppError::with(
                Problem::InvalidInput,
                "This PNG contains an invalid chunk length.",
            ));
        };
        let Some(chunk_end) = i.checked_add(total_chunk) else {
            return Err(AppError::with(
                Problem::InvalidInput,
                "This PNG contains an invalid chunk length.",
            ));
        };
        if chunk_end > data.len() {
            return Err(AppError::with(
                Problem::InvalidInput,
                "This PNG appears to be truncated.",
            ));
        }

        if PNG_KEEP.iter().any(|keep| chunk_type == *keep) {
            out.extend_from_slice(&data[i..chunk_end]);
        } else if chunk_type[0].is_ascii_uppercase() {
            // A chunk without which the picture can't be shown as it should.
            return Err(AppError::with(
                Problem::InvalidInput,
                "This PNG has a part that Pyxis doesn't know, so it can't be stripped safely.",
            ));
        } else {
            stripped = true;
        }

        i = chunk_end;
        if chunk_type == b"IEND" {
            saw_iend = true;
            // Whatever follows is not part of this picture.
            stripped |= i < data.len();
            break;
        }
    }

    if !saw_iend {
        return Err(AppError::with(
            Problem::InvalidInput,
            "This PNG is missing its end marker.",
        ));
    }

    Ok((out, stripped))
}

fn strip_webp(data: &[u8]) -> Result<(Zeroizing<Vec<u8>>, bool), AppError> {
    if data.len() < 12 || &data[0..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return Err(AppError::with(
            Problem::InvalidInput,
            "This file is not a valid WebP image.",
        ));
    }

    // The length in the header says where the picture ends.
    let riff_len = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let end = riff_len.saturating_add(8).min(data.len());
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    out.extend_from_slice(&data[0..12]);
    let body = data.get(12..end).unwrap_or_default();
    let found = copy_webp_chunks(body, WEBP_KEEP, &mut out)?;
    if !found.picture {
        return Err(AppError::with(
            Problem::InvalidInput,
            "This WebP is incomplete and cannot be stripped safely.",
        ));
    }

    // A single 0 may fill up a file of an odd length.
    let rest = &data[end..];
    let stripped = found.stripped || !(rest.is_empty() || rest == [0]);
    if stripped {
        if let Some(flags) = found.vp8x_flags {
            // Bit 3 = EXIF, bit 2 = XMP.
            out[flags] &= !(0x08 | 0x04);
        }
        let riff_payload = u32::try_from(out.len().saturating_sub(8)).map_err(|_| {
            AppError::with(Problem::InvalidInput, "WebP image is too large to rewrite.")
        })?;
        out[4..8].copy_from_slice(&riff_payload.to_le_bytes());
    }

    Ok((out, stripped))
}

/// The chunks of a WebP that stay: the picture, its transparency and colour
/// profile, and the frames of an animation.
const WEBP_KEEP: &[&[u8; 4]] = &[
    b"VP8 ", b"VP8L", b"VP8X", b"ALPH", b"ANIM", b"ANMF", b"ICCP",
];
/// The same inside one frame of an animation.
const WEBP_FRAME_KEEP: &[&[u8; 4]] = &[b"VP8 ", b"VP8L", b"ALPH"];
/// Position, size, duration and flags at the start of an `ANMF` chunk.
const WEBP_FRAME_HEAD: usize = 16;

#[derive(Default)]
struct WebpChunks {
    stripped: bool,
    picture: bool,
    /// Where the feature flags of `VP8X` are in the output.
    vp8x_flags: Option<usize>,
}

/// Copies the chunks of `data` that are in `keep` to `out`.
fn copy_webp_chunks(
    data: &[u8],
    keep: &[&[u8; 4]],
    out: &mut Vec<u8>,
) -> Result<WebpChunks, AppError> {
    let mut found = WebpChunks::default();
    let mut i = 0usize;
    while i + 8 <= data.len() {
        let fourcc = &data[i..i + 4];
        let chunk_size =
            u32::from_le_bytes([data[i + 4], data[i + 5], data[i + 6], data[i + 7]]) as usize;
        let start = i + 8;
        let Some(chunk_end) = start.checked_add(chunk_size) else {
            return Err(AppError::with(
                Problem::InvalidInput,
                "This WebP contains an invalid chunk size.",
            ));
        };
        if chunk_end > data.len() {
            return Err(AppError::with(
                Problem::InvalidInput,
                "This WebP appears to be truncated.",
            ));
        }
        let payload = &data[start..chunk_end];
        // A chunk of an odd length is followed by one 0.
        i = (chunk_end + (chunk_size & 1)).min(data.len());

        if !keep.iter().any(|k| fourcc == *k) {
            found.stripped = true;
            continue;
        }
        let at = out.len();
        out.extend_from_slice(fourcc);
        out.extend_from_slice(&[0; 4]); // the length, below
        if fourcc == b"ANMF" {
            let Some((head, frame)) = payload.split_at_checked(WEBP_FRAME_HEAD) else {
                return Err(AppError::with(
                    Problem::InvalidInput,
                    "This WebP contains an invalid chunk size.",
                ));
            };
            out.extend_from_slice(head);
            let inner = copy_webp_chunks(frame, WEBP_FRAME_KEEP, out)?;
            found.stripped |= inner.stripped;
            found.picture |= inner.picture;
        } else {
            out.extend_from_slice(payload);
        }
        found.picture |= matches!(fourcc, b"VP8 " | b"VP8L");
        if fourcc == b"VP8X" && !payload.is_empty() {
            found.vp8x_flags = Some(at + 8);
        }
        // It came from a chunk that was at least as long, so it fits.
        let len = (out.len() - at - 8) as u32;
        out[at + 4..at + 8].copy_from_slice(&len.to_le_bytes());
        if len & 1 == 1 {
            out.push(0);
        }
    }
    found.stripped |= i < data.len();
    Ok(found)
}

impl AppService {
    /// Strips EXIF / GPS / XMP / IPTC / text metadata from an image entry in-place
    /// inside `vault.pxc` via `Container::replace_content`, preserving its ID,
    /// path, and tags.
    pub fn strip_image_metadata(
        &self,
        entry_id_hex: &str,
    ) -> Result<StripMetadataResult, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        session.require_mutable()?;
        let id = store::from_hex(entry_id_hex)
            .ok_or_else(|| AppError::with(Problem::InvalidInput, "Invalid entry id."))?;
        let (name, size) = session.container_meta(&id)?;
        let Some(mime) = image_mime(&name) else {
            return Err(AppError::with(
                Problem::InvalidInput,
                "Metadata stripping only applies to image files.",
            ));
        };
        if size > MAX_FULL_BYTES {
            return Err(AppError::with(
                Problem::InvalidInput,
                "Image is too large to process in memory (limit 100 MiB).",
            ));
        }

        let raw = session.container_read(&id)?;
        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        let old_size = raw.len() as u64;
        let (cleaned, had_metadata) = strip_image_metadata_bytes(&raw, mime)?;
        if !had_metadata {
            return Ok(StripMetadataResult {
                entry_id: entry_id_hex.to_owned(),
                had_metadata: false,
                old_size,
                new_size: old_size,
            });
        }

        let new_size = cleaned.len() as u64;
        session.container_replace_content(&id, &cleaned)?;
        session.forget_media(&id);
        Ok(StripMetadataResult {
            entry_id: entry_id_hex.to_owned(),
            had_metadata: true,
            old_size,
            new_size,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::Session;
    use crate::providers::HostProviders;
    use image::{Rgb, RgbImage};
    use pyxis_core::container::Container;
    use pyxis_core::vault::Algorithm;
    use std::sync::Arc;
    use tempfile::TempDir;

    pub(crate) fn setup_service() -> (TempDir, Arc<AppService>) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("cfg");
        let data = dir.path().join("data");
        let vault_dir = dir.path().join("vault");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&vault_dir).unwrap();
        let (_h, key, lock, container) = Container::create_for_tests(
            &vault_dir,
            b"exif-scrubber-test-pw",
            Algorithm::DEFAULT,
            4096,
            64,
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

    fn clean_jpeg(w: u32, h: u32) -> Vec<u8> {
        let img = RgbImage::from_pixel(w, h, Rgb([40, 120, 200]));
        let mut out = Vec::new();
        JpegEncoder::new_with_quality(&mut out, 90)
            .write_image(img.as_raw(), w, h, image::ExtendedColorType::Rgb8)
            .unwrap();
        out
    }

    fn inject_jpeg_segment(jpg: &[u8], marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = jpg[..2].to_vec();
        out.push(0xFF);
        out.push(marker);
        out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out.extend_from_slice(&jpg[2..]);
        out
    }

    fn clean_png(w: u32, h: u32) -> Vec<u8> {
        let img = RgbImage::from_pixel(w, h, Rgb([20, 180, 90]));
        let mut out = Vec::new();
        DynamicImage::ImageRgb8(img)
            .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    }

    fn inject_png_text_chunk(png: &[u8], chunk_type: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        // Insert immediately before the 12-byte IEND chunk at the end.
        let iend_start = png.len() - 12;
        let mut out = png[..iend_start].to_vec();
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(chunk_type);
        out.extend_from_slice(payload);
        out.extend_from_slice(&[0u8; 4]); // placeholder CRC (chunk is stripped)
        out.extend_from_slice(&png[iend_start..]);
        out
    }

    #[test]
    fn strips_jpeg_exif_and_comments_losslessly() {
        let base = clean_jpeg(64, 48);
        let with_gps = inject_jpeg_segment(
            &base,
            0xE1,
            b"Exif\0\0FAKE-GPS-37.7749N-122.4194W-SECRET-CAMERA",
        );
        let with_com = inject_jpeg_segment(&with_gps, 0xFE, b"Secret JPEG comment");

        let (cleaned, had_meta) = strip_image_metadata_bytes(&with_com, "image/jpeg").unwrap();
        assert!(had_meta);
        assert_eq!(cleaned.as_slice(), base.as_slice());
        assert!(!cleaned.windows(8).any(|w| w == b"FAKE-GPS"));
        assert!(!cleaned.windows(6).any(|w| w == b"Secret"));

        // Running again reports no metadata.
        let (again, had_again) = strip_image_metadata_bytes(&cleaned, "image/jpeg").unwrap();
        assert!(!had_again);
        assert_eq!(again.as_slice(), cleaned.as_slice());
    }

    #[test]
    fn rotated_jpeg_is_baked_upright_without_exif() {
        let base = clean_jpeg(80, 40);
        // EXIF IFD with Orientation = 6 (90° CW).
        let mut exif = b"Exif\0\0II*\0\x08\0\0\0".to_vec();
        exif.extend_from_slice(&1u16.to_le_bytes());
        exif.extend_from_slice(&0x0112u16.to_le_bytes());
        exif.extend_from_slice(&3u16.to_le_bytes());
        exif.extend_from_slice(&1u32.to_le_bytes());
        exif.extend_from_slice(&6u16.to_le_bytes());
        exif.extend_from_slice(&[0, 0]);
        exif.extend_from_slice(&0u32.to_le_bytes());
        let rotated = inject_jpeg_segment(&base, 0xE1, &exif);

        let (cleaned, had_meta) = strip_image_metadata_bytes(&rotated, "image/jpeg").unwrap();
        assert!(had_meta);
        // Decoded pixels must now be 40x80 (portrait) with NO EXIF orientation tag.
        let decoded = image::load_from_memory(&cleaned).unwrap();
        assert_eq!((decoded.width(), decoded.height()), (40, 80));
        assert_eq!(
            read_orientation_safe(&cleaned),
            image::metadata::Orientation::NoTransforms
        );
    }

    #[test]
    fn strips_png_text_and_exif_chunks_losslessly() {
        let base = clean_png(32, 32);
        let with_text = inject_png_text_chunk(&base, b"tEXt", b"Author\0Alice");
        let with_exif = inject_png_text_chunk(&with_text, b"eXIf", b"GPS-DATA");

        let (cleaned, had_meta) = strip_image_metadata_bytes(&with_exif, "image/png").unwrap();
        assert!(had_meta);
        assert_eq!(cleaned.as_slice(), base.as_slice());
        assert_eq!(image::load_from_memory(&cleaned).unwrap().width(), 32);
    }

    #[test]
    fn strips_webp_exif_and_xmp_and_clears_vp8x_flags() {
        // Minimal extended WebP with VP8X (flags = EXIF|XMP = 0x0C), VP8 , EXIF, XMP .
        let mut webp = Vec::new();
        webp.extend_from_slice(b"RIFF");
        webp.extend_from_slice(&0u32.to_le_bytes()); // patched below
        webp.extend_from_slice(b"WEBP");
        // VP8X chunk (10 bytes payload)
        webp.extend_from_slice(b"VP8X");
        webp.extend_from_slice(&10u32.to_le_bytes());
        webp.extend_from_slice(&[0x0C, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // Dummy VP8 chunk (4 bytes)
        webp.extend_from_slice(b"VP8 ");
        webp.extend_from_slice(&4u32.to_le_bytes());
        webp.extend_from_slice(&[1, 2, 3, 4]);
        // EXIF chunk (5 bytes -> padded to 6)
        webp.extend_from_slice(b"EXIF");
        webp.extend_from_slice(&5u32.to_le_bytes());
        webp.extend_from_slice(b"HELLO\0");
        // XMP chunk (4 bytes)
        webp.extend_from_slice(b"XMP ");
        webp.extend_from_slice(&4u32.to_le_bytes());
        webp.extend_from_slice(b"<x/>");
        let len = (webp.len() - 8) as u32;
        webp[4..8].copy_from_slice(&len.to_le_bytes());

        let (cleaned, had_meta) = strip_image_metadata_bytes(&webp, "image/webp").unwrap();
        assert!(had_meta);
        assert!(!cleaned.windows(4).any(|w| w == b"EXIF" || w == b"XMP "));
        assert_eq!(cleaned[20] & 0x0C, 0); // EXIF & XMP flags cleared in VP8X
        let new_riff_len = u32::from_le_bytes([cleaned[4], cleaned[5], cleaned[6], cleaned[7]]);
        assert_eq!(new_riff_len as usize, cleaned.len() - 8);
    }

    fn has(data: &[u8], needle: &[u8]) -> bool {
        data.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn jpeg_loses_what_is_after_the_picture() {
        let base = clean_jpeg(64, 48);
        // The second picture of an MPF file, with its own EXIF, and the video
        // of a Motion Photo.
        let second = inject_jpeg_segment(&clean_jpeg(16, 16), 0xE1, b"Exif\0\0SECOND-GPS");
        let mut photo = inject_jpeg_segment(&base, 0xE2, b"MPF\0II*\0index");
        photo.extend_from_slice(&second);
        photo.extend_from_slice(b"\0\0\0\x18ftypmp42 \xA9xyz+52.5200+013.4050/");

        let (cleaned, had_meta) = strip_image_metadata_bytes(&photo, "image/jpeg").unwrap();
        assert!(had_meta);
        assert_eq!(cleaned.as_slice(), base.as_slice());

        // Also if the trailer is all there is to remove.
        let mut trailer_only = base.clone();
        trailer_only.extend_from_slice(b"ftypmp42 GPS");
        let (cleaned, had_meta) = strip_image_metadata_bytes(&trailer_only, "image/jpeg").unwrap();
        assert!(had_meta);
        assert_eq!(cleaned.as_slice(), base.as_slice());
    }

    #[test]
    fn jpeg_keeps_only_segments_that_the_picture_needs() {
        let base = clean_jpeg(64, 48);
        let icc = inject_jpeg_segment(&base, 0xE2, b"ICC_PROFILE\0\x01\x01profile");
        let wanted = inject_jpeg_segment(&icc, 0xEE, b"Adobe\0d\0\0\0\0\x01");
        let mut photo = wanted.clone();
        for marker in [0xE1, 0xE3, 0xE5, 0xEB, 0xEC, 0xED, 0xEF, 0xFE] {
            photo = inject_jpeg_segment(&photo, marker, b"JP\0\x01c2pa signed by SECRET");
        }
        // Not Adobe's and not a colour profile, whatever the marker says.
        photo = inject_jpeg_segment(&photo, 0xEE, b"SECRET");
        photo = inject_jpeg_segment(&photo, 0xE2, b"SECRET");

        let (cleaned, had_meta) = strip_image_metadata_bytes(&photo, "image/jpeg").unwrap();
        assert!(had_meta);
        assert_eq!(cleaned.as_slice(), wanted.as_slice());
        let (_, again) = strip_image_metadata_bytes(&cleaned, "image/jpeg").unwrap();
        assert!(!again);
    }

    #[test]
    fn jpeg_loses_the_thumbnail_in_its_jfif_header() {
        let base = clean_jpeg(64, 48);
        assert_eq!(&base[2..4], &[0xFF, 0xE0]);
        let head_end = 4 + u16::from_be_bytes([base[4], base[5]]) as usize;
        let mut jfif = base[6..head_end].to_vec();
        assert_eq!(jfif.len(), JFIF_LEN);
        jfif[12..14].copy_from_slice(&[1, 2]);
        jfif.extend_from_slice(b"SECRET");
        let mut photo = base[..2].to_vec();
        photo.extend_from_slice(&base[head_end..]);
        let photo = inject_jpeg_segment(&photo, 0xE0, &jfif);

        let (cleaned, had_meta) = strip_image_metadata_bytes(&photo, "image/jpeg").unwrap();
        assert!(had_meta);
        assert_eq!(cleaned.as_slice(), base.as_slice());
    }

    /// A picture in several scans, with tables, a comment and restart markers
    /// between them, as in a progressive JPEG.
    #[test]
    fn jpeg_is_cleaned_between_its_scans() {
        let mut photo = vec![0xFF, 0xD8, 0xFF, 0xC2, 0, 4, 1, 2];
        photo.extend_from_slice(&[0xFF, 0xDA, 0, 3, 9, 0x11, 0xFF, 0x00, 0xFF, 0xD3, 0x22]);
        let comment = [0xFF, 0xFE, 0, 8, b'S', b'E', b'C', b'R', b'E', b'T'];
        let rest = [
            0xFF, 0xC4, 0, 3, 7, 0xFF, 0xDA, 0, 3, 8, 0x33, 0xFF, 0xFF, 0xD9,
        ];
        let mut wanted = photo.clone();
        photo.extend_from_slice(&comment);
        photo.extend_from_slice(&rest);
        wanted.extend_from_slice(&rest);

        let (cleaned, had_meta) = strip_jpeg(&photo).unwrap();
        assert!(had_meta);
        assert_eq!(cleaned.as_slice(), wanted.as_slice());
    }

    #[test]
    fn a_file_that_is_not_understood_is_refused_not_called_clean() {
        let odd = inject_jpeg_segment(&clean_jpeg(8, 8), 0xF7, b"GPS");
        assert!(strip_image_metadata_bytes(&odd, "image/jpeg").is_err());
        let odd = inject_png_text_chunk(&clean_png(8, 8), b"XxXx", b"GPS");
        assert!(strip_image_metadata_bytes(&odd, "image/png").is_err());
    }

    #[test]
    fn png_loses_unknown_chunks_and_what_is_after_the_picture() {
        let base = clean_png(32, 32);
        let mut png = inject_png_text_chunk(&base, b"caBX", b"c2pa signed by SECRET");
        png.extend_from_slice(b"left over from a larger picture");
        let (cleaned, had_meta) = strip_image_metadata_bytes(&png, "image/png").unwrap();
        assert!(had_meta);
        assert_eq!(cleaned.as_slice(), base.as_slice());

        let mut trailer_only = base.clone();
        trailer_only.extend_from_slice(b"GPS");
        let (cleaned, had_meta) = strip_image_metadata_bytes(&trailer_only, "image/png").unwrap();
        assert!(had_meta);
        assert_eq!(cleaned.as_slice(), base.as_slice());
    }

    fn webp(chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let mut out = b"RIFF\0\0\0\0WEBP".to_vec();
        for (fourcc, payload) in chunks {
            out.extend_from_slice(*fourcc);
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(payload);
            out.resize(out.len() + (payload.len() & 1), 0);
        }
        let len = (out.len() - 8) as u32;
        out[4..8].copy_from_slice(&len.to_le_bytes());
        out
    }

    #[test]
    fn webp_loses_unknown_chunks_also_in_frames_and_what_is_after_the_picture() {
        let frame = |extra: &[(&[u8; 4], &[u8])]| {
            let mut chunks: Vec<(&[u8; 4], &[u8])> = vec![(b"VP8L", b"odd")];
            chunks.extend_from_slice(extra);
            let mut out = vec![5u8; WEBP_FRAME_HEAD];
            out.extend_from_slice(&webp(&chunks)[12..]);
            out
        };
        let flags = |bits: u8| [bits, 0, 0, 0, 7, 0, 0, 7, 0, 0];
        let wanted = webp(&[
            (b"VP8X", &flags(0x02)),
            (b"ANIM", &[0; 6]),
            (b"ANMF", &frame(&[])),
        ]);
        let mut picture = webp(&[
            (b"VP8X", &flags(0x02 | 0x08)),
            (b"ANIM", &[0; 6]),
            (b"C2PA", b"SECRET"),
            (b"ANMF", &frame(&[(b"GPS ", b"SECRET")])),
            (b"EXIF", b"SECRET"),
        ]);
        picture.extend_from_slice(b"SECRET");
        let (cleaned, had_meta) = strip_image_metadata_bytes(&picture, "image/webp").unwrap();
        assert!(had_meta);
        assert!(!has(&cleaned, b"SECRET"));
        assert_eq!(cleaned.as_slice(), wanted.as_slice());
        let (_, again) = strip_image_metadata_bytes(&cleaned, "image/webp").unwrap();
        assert!(!again);

        assert!(strip_image_metadata_bytes(&webp(&[(b"EXIF", b"x")]), "image/webp").is_err());
    }

    #[test]
    fn service_strips_in_place_preserving_id_and_tags_and_refuses_non_images() {
        let (_dir, svc) = setup_service();
        let session = svc.current_session().unwrap();
        let base = clean_jpeg(40, 30);
        let dirty = inject_jpeg_segment(&base, 0xE1, b"Exif\0\0GPS-SECRET-LOCATION");
        let id = session
            .container_add_from_reader(
                "Trips/photo.jpg",
                dirty.len() as u64,
                &mut Cursor::new(&dirty),
            )
            .unwrap();
        let id_hex = store::to_hex(&id);
        svc.tags_add(
            vec![crate::files::ItemRef::Entry { id: id_hex.clone() }],
            "holiday".into(),
        )
        .unwrap();

        let res = svc.strip_image_metadata(&id_hex).unwrap();
        assert!(res.had_metadata);
        assert_eq!(res.entry_id, id_hex);
        assert_eq!(res.old_size, dirty.len() as u64);
        assert_eq!(res.new_size, base.len() as u64);

        let info = session.container_entry_info(&id).unwrap();
        assert_eq!(info.id, id_hex);
        assert_eq!(info.name, "Trips/photo.jpg");
        assert_eq!(info.tags, vec!["holiday".to_string()]);
        assert_eq!(*session.container_read(&id).unwrap(), base);

        // Second strip is a no-op.
        let res2 = svc.strip_image_metadata(&id_hex).unwrap();
        assert!(!res2.had_metadata);

        // Refuses non-image files cleanly.
        let note = svc
            .create_text_file(
                String::new(),
                "note.md".into(),
                Zeroizing::new("hello".into()),
            )
            .unwrap();
        let err = svc.strip_image_metadata(&note.id).unwrap_err();
        assert_eq!(err.code, "invalid-input");
    }
}
