//! Security guards against zip-slip, symlinks, decompression bombs, and hostile names.

use pyxis_core::container::TRASH_FOLDER;
use pyxis_core::ops::FOLDER_MARKER;
use pyxis_core::vault::clean_entry_path;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use zeroize::Zeroizing;

/// Hard entry count ceiling per archive extraction or inspection.
pub const MAX_ARCHIVE_ENTRIES: usize = 10_000;
/// Maximum nested folder depth allowed for archive members.
pub const MAX_ARCHIVE_DEPTH: usize = 32;
/// Maximum decompressed-to-compressed ratio once total extracted exceeds `RATIO_CHECK_MIN_BYTES`.
pub const MAX_EXPANSION_RATIO: u64 = 100;
/// Grace floor before enforcing expansion ratio (avoids false positives on small text/zeros).
pub const RATIO_CHECK_MIN_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum archive header bytes parsed by RAR / 7z readers.
pub const MAX_HEADER_BYTES: u64 = 16 * 1024 * 1024;

/// Largest single extracted file (16 GiB Android / 64 GiB desktop).
///
/// Members stream straight into vault pages (`sink::VaultEntryWriter`), so
/// RAM and scratch use do not grow with this. It and
/// [`MAX_TOTAL_EXTRACT_BYTES`] only bound how much vault space one untrusted
/// archive can claim, together with [`MAX_EXPANSION_RATIO`]; growing the
/// vault still checks free disk space first.
#[cfg(any(target_os = "android", target_os = "ios"))]
pub const MAX_MEMBER_BYTES: u64 = 16 * 1024 * 1024 * 1024;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const MAX_MEMBER_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// Most bytes one extraction may write (32 GiB Android, like one import
/// there / 128 GiB desktop).
#[cfg(any(target_os = "android", target_os = "ios"))]
pub const MAX_TOTAL_EXTRACT_BYTES: u64 = 32 * 1024 * 1024 * 1024;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const MAX_TOTAL_EXTRACT_BYTES: u64 = 128 * 1024 * 1024 * 1024;

#[cfg(any(target_os = "android", target_os = "ios"))]
pub const MAX_CREATE_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const MAX_CREATE_ARCHIVE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// RAR5 decoder dictionary cap in KiB (64 MiB Android / 256 MiB desktop).
/// The RAR decoder itself may use about twice this plus headroom (see
/// `rar_codec`).
#[cfg(any(target_os = "android", target_os = "ios"))]
pub const MAX_DECODER_MEM_KIB: usize = 64 * 1024;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const MAX_DECODER_MEM_KIB: usize = 256 * 1024;

/// 7z LZMA/LZMA2 decoder dictionary cap in KiB (256 MiB, further bounded by
/// available system RAM via `/proc/meminfo` when readable; see `sevenz_codec`).
/// Single-threaded 7z decoding allocates lazily up to 1× the dictionary plus
/// ~104 KiB of decoder state, so even 7-Zip Ultra (64 MiB) and 128–256 MiB
/// dictionaries extract cleanly on Android devices with enough free RAM.
pub const MAX_SEVENZ_DECODER_MEM_KIB: usize = 256 * 1024;

/// Configurable resource limits so unit tests can exercise bomb defenses with small payloads.
#[derive(Debug, Clone, Copy)]
pub struct ArchiveLimits {
    pub max_entries: usize,
    pub max_depth: usize,
    pub max_member_bytes: u64,
    pub max_total_extract_bytes: u64,
    pub max_create_bytes: u64,
    pub max_expansion_ratio: u64,
    pub ratio_check_min_bytes: u64,
    pub max_decoder_mem_kib: usize,
    pub max_sevenz_decoder_mem_kib: usize,
    pub spill_threshold_bytes: u64,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_entries: MAX_ARCHIVE_ENTRIES,
            max_depth: MAX_ARCHIVE_DEPTH,
            max_member_bytes: MAX_MEMBER_BYTES,
            max_total_extract_bytes: MAX_TOTAL_EXTRACT_BYTES,
            max_create_bytes: MAX_CREATE_ARCHIVE_BYTES,
            max_expansion_ratio: MAX_EXPANSION_RATIO,
            ratio_check_min_bytes: RATIO_CHECK_MIN_BYTES,
            max_decoder_mem_kib: MAX_DECODER_MEM_KIB,
            max_sevenz_decoder_mem_kib: MAX_SEVENZ_DECODER_MEM_KIB,
            spill_threshold_bytes: super::scratch::DEFAULT_SPILL_THRESHOLD,
        }
    }
}

/// Cumulative byte accounting across an entire extraction run.
pub struct ExtractBudget {
    pub limits: ArchiveLimits,
    pub total_extracted: u64,
    pub compressed_read: Arc<AtomicU64>,
    pub cancel: Arc<AtomicBool>,
    pub closed: Arc<AtomicBool>,
}

/// Why a bounded copy aborted early.
#[derive(Debug)]
pub enum CopyAbort {
    Locked,
    Cancelled,
    MemberTooLarge,
    TotalTooLarge,
    CompressionBomb,
    Io(io::Error),
}

impl CopyAbort {
    pub fn message(&self) -> String {
        match self {
            Self::Locked => "Vault was locked.".into(),
            Self::Cancelled => "Cancelled.".into(),
            Self::MemberTooLarge => {
                "A file inside this archive exceeds the maximum safe size.".into()
            }
            Self::TotalTooLarge => {
                "Extracting this archive would exceed the maximum safe total size.".into()
            }
            Self::CompressionBomb => {
                "Stopped extracting: suspicious compression ratio (possible archive bomb).".into()
            }
            Self::Io(e) => e.to_string(),
        }
    }
}

/// Copies from a decompressor stream into `writer` while enforcing actual
/// decompressed byte budgets, expansion ratio, vault lock, and cancellation.
pub fn copy_bounded<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    budget: &mut ExtractBudget,
) -> Result<u64, CopyAbort> {
    let mut chunk = Zeroizing::new(vec![0u8; 64 * 1024]);
    let mut member_written: u64 = 0;

    loop {
        if budget.closed.load(Ordering::SeqCst) {
            return Err(CopyAbort::Locked);
        }
        if budget.cancel.load(Ordering::SeqCst) {
            return Err(CopyAbort::Cancelled);
        }

        let n = reader.read(&mut chunk).map_err(|e| {
            if budget.closed.load(Ordering::SeqCst) {
                CopyAbort::Locked
            } else if budget.cancel.load(Ordering::SeqCst) {
                CopyAbort::Cancelled
            } else {
                CopyAbort::Io(e)
            }
        })?;
        if n == 0 {
            break;
        }

        let n64 = n as u64;
        member_written = member_written
            .checked_add(n64)
            .ok_or(CopyAbort::MemberTooLarge)?;
        if member_written > budget.limits.max_member_bytes {
            return Err(CopyAbort::MemberTooLarge);
        }

        budget.total_extracted = budget
            .total_extracted
            .checked_add(n64)
            .ok_or(CopyAbort::TotalTooLarge)?;
        if budget.total_extracted > budget.limits.max_total_extract_bytes {
            return Err(CopyAbort::TotalTooLarge);
        }

        if budget.total_extracted >= budget.limits.ratio_check_min_bytes {
            let compressed = budget.compressed_read.load(Ordering::Relaxed).max(1);
            let allowed = compressed.saturating_mul(budget.limits.max_expansion_ratio);
            if budget.total_extracted > allowed {
                return Err(CopyAbort::CompressionBomb);
            }
        }

        writer.write_all(&chunk[..n]).map_err(CopyAbort::Io)?;
    }

    Ok(member_written)
}

/// A byte count for a user-facing message: `512 KiB`, `300 MiB`, `2.0 GiB`.
pub fn fmt_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} bytes");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if value < 10.0 && value.fract() != 0.0 {
        format!("{value:.1} {}", UNITS[unit])
    } else {
        format!("{value:.0} {}", UNITS[unit])
    }
}

/// True if a Unix `st_mode` bitfield marks a symbolic link.
pub fn is_unix_symlink(mode: u32) -> bool {
    (mode & 0o170000) == 0o120000
}

/// True if a Unix `st_mode` bitfield marks a FIFO, device, or socket.
pub fn is_unix_special(mode: u32) -> bool {
    matches!(mode & 0o170000, 0o010000 | 0o020000 | 0o060000 | 0o140000)
}

/// True if a character is a control char or Unicode bidi/invisible override.
fn is_hostile_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// A name made safe to display: control and invisible/BiDi characters
/// become U+FFFD. For showing untrusted names, never for building paths.
pub fn display_name(raw: &str) -> String {
    raw.chars()
        .map(|c| if is_hostile_char(c) { '\u{FFFD}' } else { c })
        .collect()
}

/// Strictly validates an archive member path against zip-slip, drive prefixes,
/// traversal segments, invisible/control characters, depth limits, and
/// `pyxis-core`'s own `clean_entry_path`.
///
/// Returns `Ok(normalized_relative_path)` (forward slashes, no leading/trailing
/// slash) or `Err(reason)` explaining why the member must be skipped.
pub fn sanitize_member_path(raw: &str, max_depth: usize) -> Result<String, &'static str> {
    if raw.is_empty() {
        return Err("empty name");
    }
    if raw.chars().any(is_hostile_char) {
        return Err("control or invisible characters in name");
    }

    let normalized = raw.replace('\\', "/");
    // Reject absolute paths and Windows drive prefixes ("C:/...", "//server/...").
    if normalized.starts_with('/') {
        return Err("absolute path");
    }
    if normalized.len() >= 2 && normalized.as_bytes()[1] == b':' {
        return Err("drive-letter path");
    }

    let trimmed = normalized.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("empty name");
    }

    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err("path traversal or empty segment");
        }
        if seg == FOLDER_MARKER {
            return Err("reserved vault folder marker name");
        }
        if seg == TRASH_FOLDER {
            return Err("reserved name of the vault's trash");
        }
        if seg.len() > 255 {
            return Err("name segment too long");
        }
        parts.push(seg);
    }

    if parts.len() > max_depth {
        return Err("folder nesting exceeds safe limit");
    }

    let joined = parts.join("/");
    clean_entry_path(&joined).ok_or("unsafe vault entry path")
}

/// Validates a user-provided archive filename (one leaf, no path separators)
/// and ensures it ends with the expected format extension.
pub fn clean_archive_filename(raw: &str, ext: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Archive name cannot be empty.");
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.chars().any(is_hostile_char) {
        return Err("Archive name cannot contain slashes or control characters.");
    }
    let suffix = format!(".{ext}");
    let with_ext = if trimmed.to_ascii_lowercase().ends_with(&suffix) {
        trimmed.to_string()
    } else {
        format!("{trimmed}{suffix}")
    };
    if with_ext == suffix || with_ext == "." || with_ext == ".." || with_ext == FOLDER_MARKER {
        return Err("Invalid archive name.");
    }
    if with_ext.len() > 255 {
        return Err("Archive name is too long.");
    }
    clean_entry_path(&with_ext).ok_or("Invalid archive name.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn sanitize_member_path_rejects_zip_slip_and_hostile_names() {
        assert_eq!(
            sanitize_member_path("docs\\2026/photo.jpg", 32).unwrap(),
            "docs/2026/photo.jpg"
        );
        assert_eq!(sanitize_member_path("folder/", 32).unwrap(), "folder");

        for bad in [
            "",
            "/etc/passwd",
            "\\Windows\\System32\\cmd.exe",
            "C:\\evil.exe",
            "../escape.txt",
            "a/../../escape.txt",
            "a/./b.txt",
            "a//b.txt",
            "dir/.pyxis-folder",
            "bad\0name.txt",
            "bidi\u{202E}gpj.exe",
        ] {
            assert!(
                sanitize_member_path(bad, 32).is_err(),
                "expected rejection for {bad:?}"
            );
        }

        let deep = (0..33)
            .map(|i| format!("d{i}"))
            .collect::<Vec<_>>()
            .join("/");
        assert!(sanitize_member_path(&deep, 32).is_err());
    }

    #[test]
    fn fmt_size_is_readable() {
        assert_eq!(fmt_size(512), "512 bytes");
        assert_eq!(fmt_size(600 * 1024), "600 KiB");
        assert_eq!(fmt_size(256 * 1024 * 1024), "256 MiB");
        assert_eq!(fmt_size(3 * 1024 * 1024 / 2), "1.5 MiB");
        assert_eq!(fmt_size(2 * 1024 * 1024 * 1024), "2 GiB");
    }

    #[test]
    fn copy_bounded_stops_compression_bombs_and_oversized_members() {
        let compressed = Arc::new(AtomicU64::new(100)); // 100 compressed bytes
        let cancel = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(AtomicBool::new(false));
        let limits = ArchiveLimits {
            max_member_bytes: 512 * 1024,
            max_total_extract_bytes: 1024 * 1024,
            max_expansion_ratio: 100,
            ratio_check_min_bytes: 32 * 1024,
            ..ArchiveLimits::default()
        };
        let mut budget = ExtractBudget {
            limits,
            total_extracted: 0,
            compressed_read: compressed,
            cancel,
            closed,
        };
        let payload = vec![0u8; 256 * 1024]; // 256 KiB from 100 bytes => 2560x ratio!
        let mut out = Vec::new();
        let err = copy_bounded(&mut Cursor::new(payload), &mut out, &mut budget).unwrap_err();
        assert!(matches!(err, CopyAbort::CompressionBomb));
    }

    fn budget(limits: ArchiveLimits, compressed: u64) -> ExtractBudget {
        ExtractBudget {
            limits,
            total_extracted: 0,
            compressed_read: Arc::new(AtomicU64::new(compressed)),
            cancel: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
        }
    }

    #[test]
    fn copy_bounded_enforces_member_and_total_caps_and_lock_and_cancel() {
        // No ratio check in these cases: compressed size == plaintext size.
        let limits = ArchiveLimits {
            max_member_bytes: 1000,
            max_total_extract_bytes: 1500,
            ..ArchiveLimits::default()
        };

        // Exactly at the member cap is fine; one byte more is refused.
        let mut b = budget(limits, u64::MAX / 1000);
        let mut out = Vec::new();
        assert_eq!(
            copy_bounded(&mut Cursor::new(vec![1u8; 1000]), &mut out, &mut b).unwrap(),
            1000
        );
        let mut b = budget(limits, u64::MAX / 1000);
        let err = copy_bounded(&mut Cursor::new(vec![1u8; 1001]), &mut Vec::new(), &mut b);
        assert!(matches!(err, Err(CopyAbort::MemberTooLarge)));

        // Two members that each fit, but not together.
        let mut b = budget(limits, u64::MAX / 1000);
        copy_bounded(&mut Cursor::new(vec![1u8; 900]), &mut Vec::new(), &mut b).unwrap();
        let err = copy_bounded(&mut Cursor::new(vec![1u8; 900]), &mut Vec::new(), &mut b);
        assert!(matches!(err, Err(CopyAbort::TotalTooLarge)));

        // Lock wins over Cancel, and both stop before a byte is written.
        let mut b = budget(limits, u64::MAX / 1000);
        b.cancel.store(true, Ordering::SeqCst);
        let mut out = Vec::new();
        let err = copy_bounded(&mut Cursor::new(vec![1u8; 10]), &mut out, &mut b);
        assert!(matches!(err, Err(CopyAbort::Cancelled)));
        b.closed.store(true, Ordering::SeqCst);
        let err = copy_bounded(&mut Cursor::new(vec![1u8; 10]), &mut out, &mut b);
        assert!(matches!(err, Err(CopyAbort::Locked)));
        assert!(out.is_empty());

        // Every abort has a plain message for the page.
        for abort in [
            CopyAbort::Locked,
            CopyAbort::Cancelled,
            CopyAbort::MemberTooLarge,
            CopyAbort::TotalTooLarge,
            CopyAbort::CompressionBomb,
        ] {
            assert!(!abort.message().is_empty());
        }
    }

    #[test]
    fn unix_mode_bits_flag_links_and_special_nodes_only() {
        assert!(is_unix_symlink(0o120777));
        for special in [0o010644, 0o020644, 0o060644, 0o140755] {
            assert!(is_unix_special(special), "{special:o}");
            assert!(!is_unix_symlink(special), "{special:o}");
        }
        for normal in [0o100644, 0o040755, 0] {
            assert!(
                !is_unix_special(normal) && !is_unix_symlink(normal),
                "{normal:o}"
            );
        }
    }

    #[test]
    fn archive_names_get_one_clean_leaf_with_the_extension() {
        assert_eq!(clean_archive_filename(" Trip ", "zip").unwrap(), "Trip.zip");
        assert_eq!(
            clean_archive_filename("Trip.ZIP", "zip").unwrap(),
            "Trip.ZIP"
        );
        assert_eq!(clean_archive_filename("a.b", "7z").unwrap(), "a.b.7z");
        for bad in [
            "",
            "   ",
            "a/b",
            "..\\up",
            "bad\0name",
            "evil\u{202E}piz.exe",
            "zero\u{200B}width",
            ".zip",
        ] {
            assert!(clean_archive_filename(bad, "zip").is_err(), "{bad:?}");
        }
        assert!(clean_archive_filename(&"x".repeat(252), "zip").is_err());
        assert!(clean_archive_filename(&"x".repeat(251), "zip").is_ok());
    }
}
