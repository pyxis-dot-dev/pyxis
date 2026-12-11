//! Pure-Rust EXIF / GPS / XMP / IPTC / PNG / WebP privacy metadata scrubber.
//!
//! Security & privacy invariants:
//! * Pure safe Rust (`#![forbid(unsafe_code)]` via workspace lints), zero temp files.
//! * Decrypts into `Zeroizing` RAM buffers and atomically replaces entry content
//!   inside `vault.pxc` via `Container::replace_content` (preserving EntryId,
//!   path, and tags).
//! * Lossless byte-preserving stripping for JPEG (orientation == 1), PNG, and WebP.
//!   When a JPEG carries a non-identity EXIF Orientation tag (2..=8), pixels are
//!   decoded under decompression-bomb limits, rotated/flipped upright, and
//!   re-encoded cleanly so removing EXIF never leaves portrait photos sideways.

use crate::AppService;
use crate::errors::AppError;
use crate::media::{MAX_FULL_BYTES, image_mime};
use image::{DynamicImage, ImageDecoder, ImageReader, Limits, codecs::jpeg::JpegEncoder};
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

        let decoder = reader
            .into_decoder()
            .map_err(|_| AppError::with(Problem::InvalidInput, "Could not decode JPEG image."))?;
        let mut img = DynamicImage::from_decoder(decoder)
            .map_err(|_| AppError::with(Problem::InvalidInput, "Could not decode JPEG image."))?;
        img.apply_orientation(orientation);
        let rgb = img.to_rgb8();
        let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
        JpegEncoder::new_with_quality(&mut *out, 92)
            .encode_image(&rgb)
            .map_err(|_| {
                AppError::with(Problem::InvalidInput, "Could not re-encode JPEG image.")
            })?;
        return Ok((out, true));
    }

    // Orientation is normal (or absent): perform lossless marker filtering.
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut i = 2usize;
    let mut stripped = false;
    let mut saw_sos_or_eoi = false;

    while i < data.len() {
        // JPEG allows 0xFF fill bytes before any marker.
        if data[i] != 0xFF {
            return Err(AppError::with(
                Problem::InvalidInput,
                "This JPEG has an unexpected marker structure.",
            ));
        }
        while i < data.len() && data[i] == 0xFF {
            i += 1;
        }
        if i >= data.len() {
            break;
        }
        let marker = data[i];
        i += 1;

        // End of Image
        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, 0xD9]);
            saw_sos_or_eoi = true;
            break;
        }
        // Start of Scan: copy SOS marker + remaining entropy-coded scan verbatim.
        if marker == 0xDA {
            out.extend_from_slice(&[0xFF, 0xDA]);
            out.extend_from_slice(&data[i..]);
            saw_sos_or_eoi = true;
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
        // Strip APP1 (EXIF / GPS / XMP), APP12 (Picture Info), APP13 (IPTC /
        // Photoshop), and COM (comments). Keep APP0 (JFIF) and APP2 (ICC).
        let is_privacy_segment = matches!(marker, 0xE1 | 0xEC | 0xED | 0xFE);
        if is_privacy_segment {
            stripped = true;
        } else {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&data[i..seg_end]);
        }
        i = seg_end;
    }

    if !saw_sos_or_eoi {
        return Err(AppError::with(
            Problem::InvalidInput,
            "This JPEG is incomplete and cannot be stripped safely.",
        ));
    }

    Ok((out, stripped))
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

        let is_metadata_chunk =
            matches!(chunk_type, b"eXIf" | b"tEXt" | b"zTXt" | b"iTXt" | b"tIME");
        if is_metadata_chunk {
            stripped = true;
        } else {
            out.extend_from_slice(&data[i..chunk_end]);
        }

        i = chunk_end;
        if chunk_type == b"IEND" {
            saw_iend = true;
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

    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    out.extend_from_slice(&data[0..12]);

    let mut i = 12usize;
    let mut stripped_exif = false;
    let mut stripped_xmp = false;
    let mut vp8x_flags_offset: Option<usize> = None;

    while i + 8 <= data.len() {
        let fourcc = &data[i..i + 4];
        let chunk_size =
            u32::from_le_bytes([data[i + 4], data[i + 5], data[i + 6], data[i + 7]]) as usize;
        let padded_size = chunk_size.saturating_add(chunk_size & 1);
        let Some(chunk_end) = i.checked_add(8).and_then(|v| v.checked_add(padded_size)) else {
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

        if fourcc == b"EXIF" {
            stripped_exif = true;
        } else if fourcc == b"XMP " {
            stripped_xmp = true;
        } else {
            if fourcc == b"VP8X" && chunk_size >= 10 {
                // Byte 0 of VP8X payload holds feature flags (bit 3 = EXIF, bit 2 = XMP).
                vp8x_flags_offset = Some(out.len() + 8);
            }
            out.extend_from_slice(&data[i..chunk_end]);
        }

        i = chunk_end;
    }

    let stripped = stripped_exif || stripped_xmp;
    if stripped {
        if let Some(flags_off) = vp8x_flags_offset
            && flags_off < out.len()
        {
            if stripped_exif {
                out[flags_off] &= !0x08;
            }
            if stripped_xmp {
                out[flags_off] &= !0x04;
            }
        }
        let riff_payload = u32::try_from(out.len().saturating_sub(8)).map_err(|_| {
            AppError::with(Problem::InvalidInput, "WebP image is too large to rewrite.")
        })?;
        out[4..8].copy_from_slice(&riff_payload.to_le_bytes());
    }

    Ok((out, stripped))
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
mod tests {
    use super::*;
    use crate::Session;
    use crate::providers::HostProviders;
    use image::{ImageEncoder, Rgb, RgbImage};
    use pyxis_core::container::Container;
    use pyxis_core::vault::Algorithm;
    use std::sync::Arc;
    use tempfile::TempDir;

    fn setup_service() -> (TempDir, Arc<AppService>) {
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
