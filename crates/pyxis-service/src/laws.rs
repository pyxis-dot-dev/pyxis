//! Service-layer laws from `LAWS.md` (Laws 11, 14 and 19), checked as property
//! tests (`proptest`). The core laws (1-13) live in `pyxis-core/src/laws.rs`;
//! these cover the boundaries only the service owns: archive and disc member
//! paths, exported file names, the AVI / PDF pre-parsers, the disc image
//! parsers (`pyxis-disc`), the encrypted archive scratch spill file, and the
//! check that keeps playlists from the media player.
//!
//! Every test is named `lawNN_...` after its law in `LAWS.md`. Set
//! `PYXIS_LAWS_CASES=<n>` to run every law with `n` cases (a longer soak).
//!
//! A failing law is a real bug: fix the code, never weaken the law.

use crate::archive::guard::{MAX_ARCHIVE_DEPTH, clean_archive_filename, sanitize_member_path};
use crate::archive::scratch::ArchiveScratch;
use crate::avi::{
    AviReject, MAX_AVI_DIMENSION, MAX_AVI_STREAMS, minimal_avi_bytes, validate_avi_header,
};
use crate::disc::member_path;
use crate::pdf::{MAX_RENDER_DIM, MAX_RENDER_PIXELS, MIN_RENDER_DIM, compute_render_size};
use crate::playlist::{PEEK_BYTES, starts_with_text};
use crate::taken::{tests::camera_like, when_taken};
use proptest::prelude::*;
use proptest::test_runner::Config;
use pyxis_core::ops::FOLDER_MARKER;
use pyxis_core::vault::clean_entry_path;
use pyxis_disc::testkit::{DvdCell, IsoBuilder, ROOT, dvd_title_set};
use pyxis_disc::{
    DiscError, DiscLimits, EntryKind, MAX_CLAIM_RATIO, MAX_DISC_DEPTH, MAX_DVD_TITLES, MemSource,
    MemberReader, SECTOR_SIZE, dvd_video, inspect, open_title,
};
use std::fs;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};

/// `default` cases, or `PYXIS_LAWS_CASES` when set.
fn config(default: u32) -> Config {
    let cases = std::env::var("PYXIS_LAWS_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default);
    Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    }
}

/// Characters that must never survive into a vault path or archive name:
/// controls, BiDi overrides/isolates, zero-width characters, BOM.
fn is_hostile(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
        )
}

/// One path piece, biased towards the tricks attackers use.
fn hostile_piece() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        Just(".".to_owned()),
        Just("..".to_owned()),
        Just("/".to_owned()),
        Just("\\".to_owned()),
        Just("//".to_owned()),
        Just("C:".to_owned()),
        Just("c:\\".to_owned()),
        Just("\\\\server\\share".to_owned()),
        Just(FOLDER_MARKER.to_owned()),
        Just("\u{202E}gpj.exe".to_owned()),
        Just("\u{200B}".to_owned()),
        Just("\u{FEFF}".to_owned()),
        Just("\u{2066}".to_owned()),
        Just("\0".to_owned()),
        Just("\n".to_owned()),
        Just("\u{7F}".to_owned()),
        Just("CON".to_owned()),
        Just("nul.txt".to_owned()),
        Just("COM1".to_owned()),
        Just("lpt9.log".to_owned()),
        Just(" ".to_owned()),
        Just(".hidden".to_owned()),
        Just("x".repeat(256)),
        "[a-zA-Z0-9 _.()-]{1,12}",
        "\\PC{1,6}",
    ]
}

fn hostile_path() -> impl Strategy<Value = String> {
    proptest::collection::vec(hostile_piece(), 0..8).prop_map(|parts| parts.concat())
}

/// A safe, nested relative path of `depth` plain segments.
fn safe_path() -> impl Strategy<Value = Vec<String>> {
    proptest::collection::vec("[a-zA-Z0-9_][a-zA-Z0-9 _()-]{0,10}", 1..6)
}

fn windows_reserved(stem: &str) -> bool {
    let s = stem.to_ascii_uppercase();
    matches!(s.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((s.starts_with("COM") || s.starts_with("LPT"))
            && s.len() == 4
            && s.as_bytes()[3].is_ascii_digit())
}

// ---- Law 11: path confinement & hostile names ---------------------------------

proptest! {
    #![proptest_config(config(512))]

    /// Archive member paths, archive names and exported file names never
    /// escape their root, never carry hostile characters, and never panic.
    #[test]
    fn law11_archive_and_export_paths_never_escape(
        raw in hostile_path(),
        safe in safe_path(),
        sep_backslash in any::<bool>(),
        trailing_slash in any::<bool>(),
        ext in proptest::sample::select(vec!["zip", "7z", "rar"]),
    ) {
        // 1. Archive member paths (zip-slip): anything accepted is a clean,
        //    relative vault path within the depth cap.
        if let Ok(p) = sanitize_member_path(&raw, MAX_ARCHIVE_DEPTH) {
            prop_assert!(!p.is_empty());
            prop_assert!(!p.starts_with('/') && !p.ends_with('/'), "{:?} -> {:?}", raw, p);
            prop_assert!(!p.contains('\\'), "{:?} -> {:?}", raw, p);
            let has_hostile = p.chars().any(is_hostile);
            prop_assert!(!has_hostile, "{:?} -> {:?}", raw, p);
            prop_assert!(!(p.len() >= 2 && p.as_bytes()[1] == b':'), "{:?} -> {:?}", raw, p);
            let segments: Vec<&str> = p.split('/').collect();
            prop_assert!(segments.len() <= MAX_ARCHIVE_DEPTH);
            for seg in &segments {
                prop_assert!(!seg.is_empty() && *seg != "." && *seg != "..", "{:?}", p);
                prop_assert!(*seg != FOLDER_MARKER, "{:?}", p);
                prop_assert!(seg.len() <= 255);
            }
            let recleaned = clean_entry_path(&p);
            prop_assert_eq!(recleaned.as_deref(), Some(p.as_str()));
        }

        // A plain nested path is accepted and normalized, whatever the
        // separator style (backslashes from Windows archivers) or a
        // trailing slash (directory members).
        let sep = if sep_backslash { "\\" } else { "/" };
        let mut joined = safe.join(sep);
        if trailing_slash {
            joined.push_str(sep);
        }
        let normalized = sanitize_member_path(&joined, MAX_ARCHIVE_DEPTH);
        let want = safe.join("/");
        prop_assert_eq!(normalized.as_deref(), Ok(want.as_str()));

        // Too deep is always refused.
        let deep = vec!["d"; MAX_ARCHIVE_DEPTH + 1].join("/");
        prop_assert!(sanitize_member_path(&deep, MAX_ARCHIVE_DEPTH).is_err());

        // 2. User-typed archive names: one clean leaf ending in the format's
        //    extension.
        if let Ok(name) = clean_archive_filename(&raw, ext) {
            prop_assert!(!name.contains('/') && !name.contains('\\'), "{:?} -> {:?}", raw, name);
            let has_hostile = name.chars().any(is_hostile);
            prop_assert!(!has_hostile, "{:?} -> {:?}", raw, name);
            let suffix = format!(".{ext}");
            prop_assert!(name.to_ascii_lowercase().ends_with(&suffix), "{:?}", name);
            prop_assert!(name != suffix && name != FOLDER_MARKER);
            prop_assert!(name.len() <= 255);
            let recleaned = clean_entry_path(&name);
            prop_assert_eq!(recleaned.as_deref(), Some(name.as_str()));
        }

        // 3. Exported file names (desktop Export / Android Save to device):
        //    always exactly one leaf, never a traversal, on both platforms.
        for windows in [false, true] {
            let out = pyxis_core::ops::safe_file_name_for(&raw, windows);
            prop_assert!(!out.is_empty(), "{:?}", raw);
            prop_assert!(!out.contains('/') && !out.contains('\\'), "{:?} -> {:?}", raw, out);
            prop_assert!(out != "." && out != "..", "{:?} -> {:?}", raw, out);
            if windows {
                let bad_char = out
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'));
                prop_assert!(!bad_char, "{:?} -> {:?}", raw, out);
                prop_assert!(!out.ends_with('.') && !out.ends_with(' '), "{:?} -> {:?}", raw, out);
                let stem = out.split('.').next().unwrap_or("").trim_end();
                prop_assert!(!windows_reserved(stem), "{:?} -> {:?}", raw, out);
            }
        }
    }
}

proptest! {
    #![proptest_config(config(128))]

    /// Names from a disc image (raw ISO 9660 bytes, Joliet UCS-2, Rock
    /// Ridge `NM`, also through `CE` continuation areas) become vault paths
    /// only through `disc::member_path`: never escaping, never hostile, and
    /// never a folder level deeper than the disc itself.
    #[test]
    fn law11_disc_member_names_never_escape(
        names in proptest::collection::vec(hostile_path(), 1..6),
        safe in safe_path(),
        joliet in any::<bool>(),
        rock_ridge in any::<bool>(),
        in_ce in any::<bool>(),
    ) {
        let mut b = IsoBuilder::new("law11");
        b.joliet = joliet;
        b.rock_ridge = rock_ridge;
        b.rr_in_continuation = in_ce;
        let nest = b.dir("nest");
        for (i, name) in names.iter().enumerate() {
            b.add_file(ROOT, name, b"x");
            let d = b.add_dir(nest, name);
            b.add_file(d, &format!("f{i}"), b"y");
        }
        let safe_dir = b.dir(&safe.join("/"));
        b.add_file(safe_dir, "Leaf.txt", b"z");
        let iso = b.build();
        let img = inspect(&mut MemSource(&iso.bytes[..]), &DiscLimits::default());
        prop_assert!(img.is_ok(), "a well-formed synthetic disc failed to parse");
        let img = img.unwrap();

        for i in 1..img.entries.len() {
            let Ok(p) = member_path(&img, i) else { continue };
            prop_assert!(!p.is_empty() && !p.starts_with('/') && !p.ends_with('/'), "{:?}", p);
            prop_assert!(!p.contains('\\'), "{:?}", p);
            let has_hostile = p.chars().any(is_hostile);
            prop_assert!(!has_hostile, "{:?}", p);
            prop_assert!(!(p.len() >= 2 && p.as_bytes()[1] == b':'), "{:?}", p);
            let segments: Vec<&str> = p.split('/').collect();
            // One disc name is one folder level, never more.
            prop_assert_eq!(segments.len(), img.entries[i].depth, "{:?}", p);
            prop_assert!(segments.len() <= MAX_ARCHIVE_DEPTH);
            for seg in &segments {
                prop_assert!(!seg.is_empty() && *seg != "." && *seg != "..", "{:?}", p);
                prop_assert!(*seg != FOLDER_MARKER, "{:?}", p);
                prop_assert!(seg.len() <= 255);
            }
            let recleaned = clean_entry_path(&p);
            prop_assert_eq!(recleaned.as_deref(), Some(p.as_str()));
        }

        // Joliet and Rock Ridge keep names exactly, so a plain nested path
        // comes out unchanged.
        if joliet || rock_ridge {
            let want = format!("{}/Leaf.txt", safe.join("/"));
            let found = (1..img.entries.len())
                .any(|i| member_path(&img, i).as_deref() == Ok(want.as_str()));
            prop_assert!(found, "{:?} missing", want);
        }
    }
}

// ---- Law 14: untrusted media, archive & scratch safety ------------------------

/// Bytes that look like an AVI to a casual check: a real minimal header with
/// random damage, a `RIFF....AVI ` prefix with random chunks, or pure noise.
fn avi_like() -> impl Strategy<Value = Vec<u8>> {
    let mutated = (
        1u32..=20_000,
        1u32..=20_000,
        0u32..=40,
        proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..8),
        proptest::collection::vec(any::<u8>(), 0..64),
    )
        .prop_map(|(w, h, streams, flips, tail)| {
            let mut v = minimal_avi_bytes(w, h, streams);
            for (at, byte) in flips {
                let i = at.index(v.len());
                v[i] = byte;
            }
            v.extend_from_slice(&tail);
            v
        });
    let riff_prefix = (
        any::<u32>(),
        proptest::collection::vec(
            (
                proptest::sample::select(vec![*b"LIST", *b"JUNK", *b"avih", *b"hdrl", *b"strl"]),
                any::<u32>(),
                proptest::collection::vec(any::<u8>(), 0..80),
            ),
            0..40,
        ),
    )
        .prop_map(|(riff_size, chunks)| {
            let mut v = Vec::new();
            v.extend_from_slice(b"RIFF");
            v.extend_from_slice(&riff_size.to_le_bytes());
            v.extend_from_slice(b"AVI ");
            for (id, size, body) in chunks {
                v.extend_from_slice(&id);
                v.extend_from_slice(&size.to_le_bytes());
                v.extend_from_slice(&body);
            }
            v
        });
    prop_oneof![
        mutated,
        riff_prefix,
        proptest::collection::vec(any::<u8>(), 0..512),
    ]
}

/// Bytes that start like a PDF (the header check passes) followed by noise
/// or a damaged minimal document.
fn pdf_like() -> impl Strategy<Value = Vec<u8>> {
    const MINIMAL: &[u8] =
        b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R/OpenAction 4 0 R>>endobj\n\
2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1/MediaBox[0 0 612 792]>>endobj\n\
3 0 obj<</Type/Page/Parent 2 0 R/Contents 5 0 R>>endobj\n\
4 0 obj<</S/JavaScript/JS(app.alert(1))>>endobj\n\
5 0 obj<</Length 20>>stream\n0 0 m 100 100 l S\nendstream endobj\n\
trailer<</Root 1 0 R>>\n%%EOF\n";
    let damaged = proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..12)
        .prop_map(|flips| {
            let mut v = MINIMAL.to_vec();
            for (at, byte) in flips {
                // Keep the magic so the parser, not the header check, is tested.
                let i = 8 + at.index(v.len() - 8);
                v[i] = byte;
            }
            v
        });
    let noise = proptest::collection::vec(any::<u8>(), 0..1024).prop_map(|tail| {
        let mut v = b"%PDF-1.7\n".to_vec();
        v.extend_from_slice(&tail);
        v
    });
    prop_oneof![damaged, noise]
}

fn any_f32() -> impl Strategy<Value = f32> {
    prop_oneof![
        Just(f32::NAN),
        Just(f32::INFINITY),
        Just(f32::NEG_INFINITY),
        Just(0.0f32),
        Just(-0.0f32),
        Just(f32::MIN_POSITIVE),
        Just(1e-30f32),
        Just(f32::MAX),
        -1e6f32..1e6f32,
        any::<f32>(),
    ]
}

proptest! {
    #![proptest_config(config(256))]

    /// The AVI validator and the PDF sizing/opening paths never panic and
    /// always enforce their hard bounds, whatever bytes they are fed.
    #[test]
    fn law14_avi_and_pdf_parsers_never_panic(
        avi in avi_like(),
        total in prop_oneof![Just(None), any::<u64>().prop_map(Some)],
        pt_w in any_f32(),
        pt_h in any_f32(),
        target in any::<u32>(),
        edge in any::<u16>(),
    ) {
        // AVI: anything accepted is within the documented limits.
        let total = total.unwrap_or(avi.len() as u64);
        match validate_avi_header(&avi, total) {
            Ok(summary) => {
                prop_assert!(&avi[0..4] == b"RIFF" && &avi[8..12] == b"AVI ");
                prop_assert!((1..=MAX_AVI_STREAMS).contains(&summary.streams));
                prop_assert!((1..=MAX_AVI_DIMENSION).contains(&summary.width));
                prop_assert!((1..=MAX_AVI_DIMENSION).contains(&summary.height));
            }
            Err(AviReject::TooSmall) | Err(AviReject::BadMagic) | Err(AviReject::BadRiffSize)
            | Err(AviReject::MissingHdrl) | Err(AviReject::MissingAvih)
            | Err(AviReject::BadStreams) | Err(AviReject::BadDimensions) => {}
        }

        // PDF render sizing: hostile /MediaBox values (NaN, inf, negative,
        // subnormal, huge) always give a bounded, finite render.
        let (w, h, xs, ys) = compute_render_size((pt_w, pt_h), target, edge);
        let cap = edge.clamp(MIN_RENDER_DIM, MAX_RENDER_DIM);
        prop_assert!(w >= 1 && w <= cap && h >= 1 && h <= cap, "{}x{} cap {}", w, h, cap);
        prop_assert!(u64::from(w) * u64::from(h) <= MAX_RENDER_PIXELS);
        prop_assert!(xs.is_finite() && xs > 0.0, "x_scale {} for {:?}", xs, (pt_w, pt_h));
        prop_assert!(ys.is_finite() && ys > 0.0, "y_scale {} for {:?}", ys, (pt_w, pt_h));
    }
}

proptest! {
    #![proptest_config(config(64))]

    /// The notes of a camera in a file from anywhere: whatever they claim,
    /// looking for a date ends, and only finds one that exists.
    #[test]
    fn law14_camera_notes_never_panic(file in camera_like()) {
        if let Some(taken) = when_taken(&mut Cursor::new(&file)) {
            prop_assert!(taken.offset_minutes.is_none_or(|m| m.abs() <= 19 * 60));
        }
    }

    /// Damaged or hostile PDFs (including active content such as
    /// `/OpenAction` JavaScript) never crash the thumbnailer: it answers a
    /// bounded JPEG or a clean error.
    #[test]
    fn law14_pdf_thumbnailer_never_panics(pdf in pdf_like()) {
        if let Ok(thumb) = crate::pdf::make_pdf_thumbnail(&pdf) {
            prop_assert_eq!(thumb.mime, "image/jpeg");
            let dims = pyxis_core::thumbs::classify_image(&thumb.bytes);
            prop_assert!(dims.is_ok());
        }
    }
}

const SCRATCH_PAGE_PLAIN: usize = 64 * 1024;
const SCRATCH_PAGE_DISK: usize = 24 + SCRATCH_PAGE_PLAIN + 16;

#[derive(Debug, Clone)]
enum ScratchDamage {
    /// Flip one bit at this offset inside a page.
    Flip(usize, u8),
    /// Swap two whole pages.
    Swap(usize, usize),
}

proptest! {
    #![proptest_config(config(32))]

    /// Spilled archive scratch never shows plaintext on disk, round-trips
    /// exactly (including header patches after the spill), detects any bit
    /// flip or page swap, and deletes itself when dropped.
    #[test]
    fn law14_archive_scratch_hides_plaintext_and_detects_tamper(
        // 33-byte blocks: 132 KiB .. 198 KiB, i.e. three or four 64 KiB pages.
        blocks in 4000usize..6000,
        patch_at in any::<prop::sample::Index>(),
        damage in prop_oneof![
            (any::<prop::sample::Index>(), 0u8..8).prop_map(|(i, b)| (true, i, i, b)),
            (any::<prop::sample::Index>(), any::<prop::sample::Index>())
                .prop_map(|(i, j)| (false, i, j, 0)),
        ],
    ) {
        const MARKER: &[u8] = b"PYXIS-LAW14-PLAINTEXT-MARKER-";
        let tmp = tempfile::tempdir().unwrap();
        let spill_path;
        {
            let mut s = ArchiveScratch::with_threshold(tmp.path().to_path_buf(), 8 << 20, 4096);
            let mut expected = Vec::new();
            for i in 0..blocks as u32 {
                let mut block = MARKER.to_vec();
                block.extend_from_slice(&i.to_le_bytes());
                s.write_all(&block).unwrap();
                expected.extend_from_slice(&block);
            }
            prop_assert!(s.is_spilled());
            // Patch somewhere after the spill (like a ZIP/7z header fixup).
            let at = patch_at.index(expected.len() - 8);
            s.seek(SeekFrom::Start(at as u64)).unwrap();
            s.write_all(b"PATCHED!").unwrap();
            expected[at..at + 8].copy_from_slice(b"PATCHED!");
            s.flush().unwrap();

            spill_path = s.spill_path().unwrap().to_path_buf();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&spill_path).unwrap().permissions().mode() & 0o777;
                prop_assert_eq!(mode, 0o600);
            }
            let on_disk = fs::read(&spill_path).unwrap();
            let pages = expected.len().div_ceil(SCRATCH_PAGE_PLAIN);
            prop_assert_eq!(on_disk.len(), pages * SCRATCH_PAGE_DISK);
            let leaked = on_disk.windows(MARKER.len()).any(|w| w == MARKER)
                || on_disk.windows(8).any(|w| w == b"PATCHED!");
            prop_assert!(!leaked, "plaintext reached the scratch file");

            // Round trip. Reading to the end leaves the LAST page cached in
            // RAM, so every other page is re-read (and re-authenticated) from
            // disk on the next pass.
            s.rewind_for_read().unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).unwrap();
            prop_assert!(got == expected, "scratch round trip mismatch");

            // Damage one or two pages other than the cached last one
            // (`blocks` guarantees at least three pages).
            prop_assert!(pages >= 3);
            let mut file = on_disk;
            let (flip, i, j, bit) = damage;
            let candidates = pages - 1;
            let damage = if flip {
                ScratchDamage::Flip(i.index(candidates * SCRATCH_PAGE_DISK), bit)
            } else {
                let a = i.index(candidates);
                ScratchDamage::Swap(a, (a + 1 + j.index(candidates - 1)) % candidates)
            };
            match damage {
                ScratchDamage::Flip(off, bit) => file[off] ^= 1 << bit,
                ScratchDamage::Swap(a, b) => {
                    let (lo, hi) = (a.min(b), a.max(b));
                    let (head, tail) = file.split_at_mut(hi * SCRATCH_PAGE_DISK);
                    head[lo * SCRATCH_PAGE_DISK..(lo + 1) * SCRATCH_PAGE_DISK]
                        .swap_with_slice(&mut tail[..SCRATCH_PAGE_DISK]);
                }
            }
            fs::write(&spill_path, &file).unwrap();
            s.seek(SeekFrom::Start(0)).unwrap();
            let mut again = Vec::new();
            prop_assert!(
                s.read_to_end(&mut again).is_err(),
                "damaged scratch page was accepted"
            );
        }
        prop_assert!(!spill_path.exists(), "scratch file outlived its owner");
    }
}

// ---- Law 14: disc images ------------------------------------------------------

/// A value written over a directory record field.
#[derive(Debug, Clone)]
enum DiscValue {
    Zero,
    One,
    AllOnes,
    /// The first sector of one of the image's directories (makes loops).
    Dir(prop::sample::Index),
    /// The first sector past the end of the image.
    PastEnd,
    Any(u32),
}

#[derive(Debug, Clone)]
enum DiscDamage {
    /// Overwrite a 32-bit field (2 = extent, 10 = data length) of a record.
    Field(prop::sample::Index, usize, DiscValue),
    /// Overwrite a 1-byte field (0 = record length, 1 = extended attribute
    /// length, 25 = flags, 32 = identifier length) of a record.
    Byte(prop::sample::Index, usize, u8),
    /// Overwrite any byte of the image.
    Anywhere(prop::sample::Index, u8),
    /// Cut the image short.
    Truncate(prop::sample::Index),
}

fn disc_value() -> impl Strategy<Value = DiscValue> {
    prop_oneof![
        Just(DiscValue::Zero),
        Just(DiscValue::One),
        Just(DiscValue::AllOnes),
        any::<prop::sample::Index>().prop_map(DiscValue::Dir),
        Just(DiscValue::PastEnd),
        any::<u32>().prop_map(DiscValue::Any),
    ]
}

fn disc_damage() -> impl Strategy<Value = DiscDamage> {
    prop_oneof![
        4 => (any::<prop::sample::Index>(), proptest::sample::select(vec![2usize, 10]), disc_value())
            .prop_map(|(r, f, v)| DiscDamage::Field(r, f, v)),
        2 => (any::<prop::sample::Index>(), proptest::sample::select(vec![0usize, 1, 25, 32]), any::<u8>())
            .prop_map(|(r, f, v)| DiscDamage::Byte(r, f, v)),
        3 => (any::<prop::sample::Index>(), any::<u8>()).prop_map(|(i, v)| DiscDamage::Anywhere(i, v)),
        1 => any::<prop::sample::Index>().prop_map(DiscDamage::Truncate),
    ]
}

/// A small but complete synthetic disc (every flavor the parser knows),
/// then damaged; or noise, sometimes with a valid-looking descriptor.
fn disc_like() -> impl Strategy<Value = Vec<u8>> {
    let built = (
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        proptest::collection::vec(disc_damage(), 0..6),
    )
        .prop_map(|(joliet, rock_ridge, in_ce, el_torito, damage)| {
            let mut b = IsoBuilder::new("law14");
            b.joliet = joliet;
            b.rock_ridge = rock_ridge;
            b.rr_in_continuation = in_ce;
            b.el_torito = el_torito;
            b.extent_chunk = Some(SECTOR_SIZE);
            b.file("README.TXT", b"law 14");
            b.file("Media/clip.bin", &[0x5A; 3 * SECTOR_SIZE + 100]);
            let deep = b.dir("a/b/c/d/e/f/g/h/i");
            b.file("a/b/c/d/e/f/g/h/i/j/leaf.txt", b"leaf");
            b.relocate(deep);
            b.add_symlink(ROOT, "link", "../../etc/passwd");
            b.add_device(ROOT, "sda");
            let iso = b.build();
            let mut bytes = iso.bytes;
            let past_end = (bytes.len() / SECTOR_SIZE) as u32;
            for d in damage {
                match d {
                    DiscDamage::Field(r, field, value) => {
                        let at = iso.records[r.index(iso.records.len())] + field;
                        let v = match value {
                            DiscValue::Zero => 0,
                            DiscValue::One => 1,
                            DiscValue::AllOnes => u32::MAX,
                            DiscValue::Dir(i) => iso.dir_lbas[i.index(iso.dir_lbas.len())],
                            DiscValue::PastEnd => past_end,
                            DiscValue::Any(v) => v,
                        };
                        if let Some(dst) = bytes.get_mut(at..at + 4) {
                            dst.copy_from_slice(&v.to_le_bytes());
                        }
                    }
                    DiscDamage::Byte(r, field, v) => {
                        let at = iso.records[r.index(iso.records.len())] + field;
                        if let Some(dst) = bytes.get_mut(at) {
                            *dst = v;
                        }
                    }
                    DiscDamage::Anywhere(i, v) => {
                        let at = i.index(bytes.len());
                        bytes[at] = v;
                    }
                    DiscDamage::Truncate(i) => {
                        let len = i.index(bytes.len());
                        bytes.truncate(len);
                    }
                }
            }
            bytes
        });
    let noise = (
        proptest::collection::vec(any::<u8>(), 0..24 * SECTOR_SIZE),
        any::<bool>(),
    )
        .prop_map(|(mut v, stamp)| {
            let pvd = 16 * SECTOR_SIZE;
            if stamp && v.len() >= pvd + SECTOR_SIZE {
                v[pvd] = 1;
                v[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
                v[pvd + 128..pvd + 130].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
            }
            v
        });
    prop_oneof![3 => built, 1 => noise]
}

proptest! {
    #![proptest_config(config(256))]

    /// The disc parsers (`pyxis_disc::inspect`, `MemberReader`) never panic
    /// on garbage, lying lengths, directory loops or out-of-range extents,
    /// and anything they accept stays inside the image and the limits:
    /// every extent is in range, every file reads back exactly its size,
    /// and the total claimed size is bounded (no extraction bomb).
    #[test]
    fn law14_disc_parsers_never_panic(image in disc_like()) {
        let limits = DiscLimits {
            max_entries: 2_000,
            max_metadata_bytes: 8 << 20,
            claim_slack_bytes: 1 << 20,
            ..DiscLimits::default()
        };
        let sectors = (image.len() / SECTOR_SIZE) as u64;
        match inspect(&mut MemSource(&image[..]), &limits) {
            Ok(img) => {
                prop_assert!(img.entries.len() <= limits.max_entries);
                let bound = image.len() as u64 * MAX_CLAIM_RATIO + limits.claim_slack_bytes;
                prop_assert!(img.claimed_bytes <= bound);
                for (i, e) in img.entries.iter().enumerate() {
                    prop_assert!(e.depth <= MAX_DISC_DEPTH);
                    prop_assert!(i == 0 || e.parent < i, "parent after child");
                    let _ = member_path(&img, i);
                    let mut sum = 0u64;
                    for x in &e.extents {
                        prop_assert!(x.len > 0);
                        prop_assert!(x.lba + x.len.div_ceil(SECTOR_SIZE as u64) <= sectors);
                        sum += x.len;
                    }
                    prop_assert_eq!(sum, e.size);
                    if e.kind == EntryKind::File && !e.zisofs {
                        let mut r = MemberReader::new(MemSource(&image[..]), e).unwrap();
                        let mut data = Vec::new();
                        r.read_to_end(&mut data).unwrap();
                        prop_assert_eq!(data.len() as u64, e.size);
                    }
                }
            }
            // The parser itself never reads past the image.
            Err(DiscError::Io(e)) => prop_assert!(false, "read outside the image: {}", e),
            Err(_) => {}
        }
    }
}

/// A synthetic DVD title set with 32-bit fields and bytes of its tables
/// (`true`) or its video data (`false`) overwritten.
fn dvd_like() -> impl Strategy<Value = Vec<u8>> {
    let cell = (0u32..10_000_000, 1u32..6, 1u32..4).prop_map(|(start, units, angles)| DvdCell {
        start,
        units,
        angles,
    });
    let title = proptest::collection::vec(cell, 1..5);
    let damage = (
        any::<bool>(),
        any::<prop::sample::Index>(),
        prop_oneof![
            (0u32..64).prop_map(|v| v.to_be_bytes().to_vec()),
            any::<u32>().prop_map(|v| v.to_be_bytes().to_vec()),
            any::<u8>().prop_map(|v| vec![v]),
        ],
    );
    (
        proptest::collection::vec(title, 1..4),
        proptest::collection::vec(damage, 0..8),
        any::<bool>(),
    )
        .prop_map(|(titles, damage, scrambled)| {
            let (mut ifo, mut vob) = dvd_title_set(&titles, scrambled);
            for (in_tables, at, value) in damage {
                let target = if in_tables { &mut ifo } else { &mut vob };
                // Most of a table sector is padding: aim at its first bytes.
                let at = at.index(target.len());
                let at = if in_tables {
                    at - at % SECTOR_SIZE + at % 512
                } else {
                    at
                };
                for (dst, v) in target[at..].iter_mut().zip(value) {
                    *dst = v;
                }
            }
            let mut b = IsoBuilder::new("law14dvd");
            b.file("VIDEO_TS/VTS_01_0.IFO", &ifo);
            for (i, part) in vob.chunks(20 * SECTOR_SIZE).enumerate().take(9) {
                b.file(&format!("VIDEO_TS/VTS_01_{}.VOB", i + 1), part);
            }
            b.build().bytes
        })
}

proptest! {
    #![proptest_config(config(256))]

    /// The DVD title tables (`pyxis_disc::dvd_video`, `open_title`) never
    /// panic on lying offsets, counts, sector ranges or angle links. A title
    /// they accept reads back in full from inside the image, never longer
    /// than it said, and its claimed size is bounded.
    #[test]
    fn law14_dvd_tables_never_panic(image in dvd_like()) {
        let img = inspect(&mut MemSource(&image[..]), &DiscLimits::default()).unwrap();
        // `MemSource` fails any read outside the image, so `Err` is a bug.
        let Some(dvd) = dvd_video(&mut MemSource(&image[..]), &img).unwrap() else {
            return Ok(());
        };
        prop_assert!(!dvd.titles.is_empty() && dvd.titles.len() <= MAX_DVD_TITLES);
        for title in &dvd.titles {
            prop_assert!(title.bytes <= image.len() as u64 * MAX_CLAIM_RATIO);
            let mut r = open_title(MemSource(&image[..]), title).unwrap();
            prop_assert!(!r.is_empty() && r.len() <= title.bytes);
            let mut data = Vec::new();
            r.read_to_end(&mut data).unwrap();
            prop_assert_eq!(data.len() as u64, r.len());
        }
    }
}

/// The start of a playlist, changed in the ways in which libmpv still knows it
/// (tried with libmpv itself).
fn playlist_like() -> impl Strategy<Value = Vec<u8>> {
    let first_line = prop::sample::select(vec![
        "#EXTM3U",
        "[playlist]",
        "[Reference]",
        "[InternetShortcut]",
        "# mpv EDL v0",
        "ffconcat version 1.0",
        "<?xml version=\"1.0\"?><MPD>",
        "<asx version=\"3.0\">",
        "REM GENRE Pop",
        "RTSPtext",
        "v=0",
        "http://evil.example/a",
    ]);
    let blank = "[ \t\n\r\u{b}\u{c}]{0,40}";
    let upper = proptest::collection::vec(any::<bool>(), 32);
    let rest = proptest::collection::vec(any::<u8>(), 0..64);
    (blank, any::<bool>(), first_line, upper, blank, rest, 0u8..3).prop_map(
        |(before, mark, line, upper, after, rest, encoding)| {
            let line: String = line
                .chars()
                .zip(upper.into_iter().chain(std::iter::repeat(false)))
                .map(|(c, up)| if up { c.to_ascii_uppercase() } else { c })
                .collect();
            let mark = if mark { "\u{FEFF}" } else { "" };
            let text = format!("{before}{mark}{line}{after}\n");
            let units = || text.encode_utf16();
            let mut file = match encoding {
                0 => text.into_bytes(),
                1 => [
                    vec![0xFF, 0xFE],
                    units().flat_map(u16::to_le_bytes).collect(),
                ]
                .concat(),
                _ => [
                    vec![0xFE, 0xFF],
                    units().flat_map(u16::to_be_bytes).collect(),
                ]
                .concat(),
            };
            // What follows does not have to be text.
            file.extend(rest);
            file
        },
    )
}

proptest! {
    #![proptest_config(config(512))]

    /// Law 19: a playlist is never handed to the media player, however it is
    /// disguised, because the player would open the links in it.
    #[test]
    fn law19_playlists_never_reach_the_player(file in playlist_like()) {
        let head = &file[..file.len().min(PEEK_BYTES as usize)];
        prop_assert!(starts_with_text(head));
    }

    /// Law 19: and no bytes make that check panic, also cut off anywhere.
    #[test]
    fn law19_the_playlist_check_never_panics(
        head in proptest::collection::vec(any::<u8>(), 0..64),
        list in playlist_like(),
        cut in any::<prop::sample::Index>(),
    ) {
        starts_with_text(&head);
        starts_with_text(&list[..cut.index(list.len())]);
    }
}
