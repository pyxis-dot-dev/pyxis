//! Pure-Rust 7z codec (`sevenz-rust2`: LZMA2 + AES-256 with encrypted headers).

use super::guard::{ArchiveLimits, fmt_size, is_unix_special, is_unix_symlink};
use super::progress::ByteProgress;
use super::reader::VaultEntryReader;
use super::scratch::ArchiveScratch;
use super::{
    ArchiveFormat, ArchiveInspection, CompressionLevel, ExtractContext, SAMPLE_NAME_LIMIT,
    SourceItem,
};
use crate::{AppError, Session};
use pyxis_core::problem::Problem;
use sevenz_rust2::encoder_options::{AesEncoderOptions, Lzma2Options};
use sevenz_rust2::{
    ArchiveEntry, ArchiveReader, ArchiveWriter, EncoderConfiguration, EncoderMethod, EntryDecision,
    Error as SzError, Password,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

/// Fixed decoder-state headroom added on top of the 7z dictionary cap when
/// calling `sevenz-rust2` (512 KiB).
///
/// `sevenz-rust2` checks `lzma2_get_memory_usage(dict_size)` = `dict_kib + 104`
/// KiB (40 KiB state + 64 KiB range-decoder buffer) and
/// `lzma_get_memory_usage_by_props` = `dict_kib + 10 + prob_model_kib` (22 KiB
/// for default `lc=3, lp=0`; <= 394 KiB for `lc+lp <= 8`). Without this
/// headroom, even a dictionary right at the cap (such as 7-Zip Ultra's 64 MiB
/// dictionary against a 64 MiB cap, or 256 MiB against 256 MiB) trips
/// `MaxMemLimited` by 104 KiB.
const SEVENZ_DECODER_HEADROOM_KIB: usize = 512;

/// Minimum free RAM left untouched for the OS/UI when sizing the 7z decoder
/// budget against `/proc/meminfo` `MemAvailable` (128 MiB, matching `pdf.rs`).
const SEVENZ_FREE_RAM_HEADROOM_KIB: u64 = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SevenzMemBudget {
    /// Configured static dictionary cap from `ArchiveLimits` (KiB).
    configured_dict_cap_kib: usize,
    /// Memory limit passed to `ArchiveReader::new_with_memory_limit` (KiB),
    /// including decoder-state headroom.
    reader_limit_kib: usize,
    /// `Some(avail_kib)` when `/proc/meminfo` tightened the effective budget
    /// below `configured_dict_cap_kib`.
    ram_limited_avail_kib: Option<u64>,
}

/// Computes the effective `sevenz-rust2` memory limit in KiB from the
/// configured dictionary cap and optional `/proc/meminfo` `MemAvailable`.
fn sevenz_mem_budget(
    configured_dict_cap_kib: usize,
    available_kib: Option<u64>,
) -> SevenzMemBudget {
    let (effective_dict_cap_kib, ram_limited_avail_kib) = match available_kib {
        Some(avail) => {
            // Leave 128 MiB free when >= 256 MiB is available; on very tight
            // devices fall back to at most half of available RAM so smaller
            // dictionaries (e.g. 16-64 MiB) can still extract safely.
            let safe_from_ram_kib = avail
                .saturating_sub(SEVENZ_FREE_RAM_HEADROOM_KIB)
                .max(avail / 2);
            let safe_usize = usize::try_from(safe_from_ram_kib).unwrap_or(usize::MAX);
            if safe_usize < configured_dict_cap_kib {
                (safe_usize, Some(avail))
            } else {
                (configured_dict_cap_kib, None)
            }
        }
        None => (configured_dict_cap_kib, None),
    };

    let with_headroom = effective_dict_cap_kib.saturating_add(SEVENZ_DECODER_HEADROOM_KIB);
    let reader_limit_kib = match available_kib {
        Some(avail) => with_headroom.min(usize::try_from(avail).unwrap_or(usize::MAX)),
        None => with_headroom,
    };

    SevenzMemBudget {
        configured_dict_cap_kib,
        reader_limit_kib,
        ram_limited_avail_kib,
    }
}

fn is_password_error(err: &SzError) -> bool {
    matches!(
        err,
        SzError::PasswordRequired
            | SzError::MaybeBadPassword(_)
            | SzError::BadTerminatedStreamsInfo(_)
    ) || {
        let msg = err.to_string().to_ascii_lowercase();
        msg.contains("password") || msg.contains("decrypt") || msg.contains("aes")
    }
}

fn map_sz_error(err: SzError, had_password: bool, budget: Option<SevenzMemBudget>) -> AppError {
    if matches!(err, SzError::PasswordRequired) {
        return AppError::from("This archive is password-protected.");
    }
    if let SzError::MaxMemLimited { max_kb, actaul_kb } = err {
        let needed_bytes = (actaul_kb as u64).saturating_mul(1024);
        if let Some(b) = budget {
            let static_limit_kib = b
                .configured_dict_cap_kib
                .saturating_add(SEVENZ_DECODER_HEADROOM_KIB);
            if let Some(avail_kib) = b.ram_limited_avail_kib
                && actaul_kb <= static_limit_kib
            {
                return AppError::with(
                    Problem::NotEnoughMemory,
                    format!(
                        "Not enough free memory to extract this 7z archive safely \
                         (needs {}, {} available).",
                        fmt_size(needed_bytes),
                        fmt_size(avail_kib.saturating_mul(1024)),
                    ),
                );
            }
            let cap_bytes = (b.configured_dict_cap_kib as u64).saturating_mul(1024);
            return AppError::from(format!(
                "This 7z archive needs {} of decoder memory (likely a large compression \
                 dictionary); this device can unpack up to {}. Re-pack it with a smaller \
                 dictionary to extract it here.",
                fmt_size(needed_bytes),
                fmt_size(cap_bytes),
            ));
        }
        return AppError::from(format!(
            "This 7z archive needs {} of decoder memory, more than the {} limit on this device.",
            fmt_size(needed_bytes),
            fmt_size((max_kb as u64).saturating_mul(1024)),
        ));
    }
    if is_password_error(&err) {
        if had_password {
            return AppError::from("Wrong archive password.");
        }
        return AppError::from("This archive is password-protected.");
    }
    let text = err.to_string();
    if text.contains("Vault was locked") {
        return AppError::locked();
    }
    if text.contains("Cancelled.") {
        return AppError::from("Cancelled.");
    }
    AppError::from(format!("7z error: {text}"))
}

pub fn inspect(
    reader: VaultEntryReader,
    password: Option<&str>,
    limits: ArchiveLimits,
) -> Result<ArchiveInspection, AppError> {
    // Residual (F10): `sevenz-rust2` 0.27.0 `Password` stores an owned private
    // `Vec<u8>` (UTF-16LE) with no zeroize-on-drop, borrowing, or extraction
    // API, and `ArchiveReader::new_with_memory_limit` takes it by value.
    // Our caller keeps the source password in `Zeroizing<String>`; the crate's
    // internal copy is documented in `docs/THREAT_MODEL.md`.
    let pw = match password {
        Some(s) if !s.is_empty() => Password::from(s),
        _ => Password::empty(),
    };
    let had_password = password.is_some_and(|s| !s.is_empty());
    let budget = sevenz_mem_budget(
        limits.max_sevenz_decoder_mem_kib,
        pyxis_core::kdf::available_memory_kib(),
    );

    let sz = match ArchiveReader::new_with_memory_limit(reader, pw, budget.reader_limit_kib) {
        Ok(r) => r,
        Err(err) if !had_password && is_password_error(&err) => {
            // Header-encrypted 7z archive: report clearly so the UI prompts for password.
            return Ok(ArchiveInspection {
                format: ArchiveFormat::SevenZ,
                encrypted: true,
                header_encrypted: true,
                entry_count: 0,
                total_uncompressed_bytes: 0,
                sample_names: Vec::new(),
                truncated_sample: false,
            });
        }
        Err(err) => return Err(map_sz_error(err, had_password, Some(budget))),
    };

    let archive = sz.archive();
    let count = archive.files.len();
    if count > limits.max_entries {
        return Err(AppError::from(format!(
            "Archive has too many entries ({count}; maximum is {}).",
            limits.max_entries
        )));
    }

    let encrypted = had_password
        || archive.blocks.iter().any(|b| {
            b.coders
                .iter()
                .any(|c| c.encoder_method_id() == EncoderMethod::AES256_SHA256.id())
        });

    let mut total_uncompressed: u64 = 0;
    let mut sample_names = Vec::new();
    let mut truncated_sample = false;

    for entry in &archive.files {
        total_uncompressed = total_uncompressed.saturating_add(entry.size);
        if sample_names.len() < SAMPLE_NAME_LIMIT {
            sample_names.push(entry.name.clone());
        } else {
            truncated_sample = true;
        }
    }

    Ok(ArchiveInspection {
        format: ArchiveFormat::SevenZ,
        encrypted,
        header_encrypted: false,
        entry_count: count,
        total_uncompressed_bytes: total_uncompressed,
        sample_names,
        truncated_sample,
    })
}

pub fn extract(
    reader: VaultEntryReader,
    password: Option<&str>,
    ctx: &mut ExtractContext,
) -> Result<(), AppError> {
    let had_password = password.is_some_and(|s| !s.is_empty());
    // Residual (F10): `sevenz-rust2` 0.27.0 `Password` stores an owned private
    // `Vec<u8>` without zeroize-on-drop; see `docs/THREAT_MODEL.md`.
    let pw = match password {
        Some(s) if !s.is_empty() => Password::from(s),
        _ => Password::empty(),
    };
    let budget = sevenz_mem_budget(
        ctx.limits().max_sevenz_decoder_mem_kib,
        pyxis_core::kdf::available_memory_kib(),
    );

    let mut sz = ArchiveReader::new_with_memory_limit(reader, pw, budget.reader_limit_kib)
        .map_err(|e| map_sz_error(e, had_password, Some(budget)))?;
    // Decode single-threaded so `Lzma2Reader` streams directly into
    // `copy_bounded` with 1× lazy dictionary RAM (instead of `Lzma2ReaderMt`
    // spawning per-core workers that each allocate a dictionary and buffer full
    // decompressed chunks in memory).
    sz.set_thread_count(1);

    let count = sz.archive().files.len();
    if count > ctx.limits().max_entries {
        return Err(AppError::from(format!(
            "Archive has too many entries ({count}; maximum is {}).",
            ctx.limits().max_entries
        )));
    }
    ctx.set_total_items(count);

    let mut fatal: Option<AppError> = None;
    let iter_res = sz.for_each_entries_with_decision(|entry, entry_reader| {
        if let Err(err) = ctx.check_active() {
            fatal = Some(err);
            return Ok(EntryDecision::Stop);
        }

        // Check POSIX mode bits stored in upper 16 bits of `windows_attributes` (7-Zip convention).
        if entry.has_windows_attributes {
            let unix_mode = entry.windows_attributes >> 16;
            if is_unix_symlink(unix_mode) {
                ctx.note_skipped(&entry.name, "symbolic link skipped for safety");
                ctx.advance_progress();
                return Ok(EntryDecision::Continue);
            }
            if is_unix_special(unix_mode) {
                ctx.note_skipped(&entry.name, "special filesystem node skipped");
                ctx.advance_progress();
                return Ok(EntryDecision::Continue);
            }
        }

        let res = if entry.is_directory {
            ctx.commit_dir(&entry.name)
        } else {
            ctx.commit_reader(&entry.name, entry_reader)
        };
        ctx.advance_progress();

        match res {
            Ok(()) => Ok(EntryDecision::Continue),
            Err(err) => {
                fatal = Some(err);
                Ok(EntryDecision::Stop)
            }
        }
    });

    if let Some(err) = fatal {
        return Err(err);
    }
    iter_res.map_err(|e| map_sz_error(e, had_password, Some(budget)))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn create(
    session: &Arc<Session>,
    sources: &[SourceItem],
    level: CompressionLevel,
    password: Option<&Zeroizing<String>>,
    encrypt_headers: bool,
    cancel: &Arc<AtomicBool>,
    out: &mut ArchiveScratch,
    progress: &Arc<ByteProgress>,
) -> Result<(), AppError> {
    if session.closed.load(Ordering::SeqCst) {
        return Err(AppError::locked());
    }
    if cancel.load(Ordering::SeqCst) {
        return Err(AppError::from("Cancelled."));
    }

    let mut writer = ArchiveWriter::new(out).map_err(|e| map_sz_error(e, false, None))?;

    let mut methods: Vec<EncoderConfiguration> = Vec::new();
    let has_pw = password.is_some_and(|p| !p.is_empty());
    if let Some(pw) = password.filter(|p| !p.is_empty()) {
        // Residual (F10): `sevenz-rust2` 0.27.0 `AesEncoderOptions::new` takes
        // `Password` (owned `Vec<u8>`, no zeroize-on-drop) by value. Our source
        // buffer stays in `Zeroizing<String>`; see `docs/THREAT_MODEL.md`.
        methods.push(AesEncoderOptions::new(Password::from(pw.as_str())).into());
    }

    match level {
        CompressionLevel::Store => {
            methods.push(EncoderConfiguration::new(EncoderMethod::COPY));
        }
        CompressionLevel::Fast => {
            let mut lzma = Lzma2Options::from_level(1);
            // Keep dictionary modest on mobile so creating archives stays responsive.
            lzma.set_dictionary_size(2 * 1024 * 1024);
            methods.push(lzma.into());
        }
        CompressionLevel::Normal => {
            #[allow(unused_mut)]
            let mut lzma = Lzma2Options::from_level(5);
            #[cfg(any(target_os = "android", target_os = "ios"))]
            lzma.set_dictionary_size(8 * 1024 * 1024);
            methods.push(lzma.into());
        }
        CompressionLevel::Max => {
            #[allow(unused_mut)]
            let mut lzma = Lzma2Options::from_level(7);
            #[cfg(any(target_os = "android", target_os = "ios"))]
            lzma.set_dictionary_size(16 * 1024 * 1024);
            methods.push(lzma.into());
        }
    }

    writer.set_content_methods(methods);
    writer.set_encrypt_header(has_pw && encrypt_headers);

    let bytes_read = progress.counter();

    for item in sources {
        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        if cancel.load(Ordering::SeqCst) {
            return Err(AppError::from("Cancelled."));
        }

        match item.entry {
            None => {
                let entry = ArchiveEntry::new_directory(&item.archive_path);
                writer
                    .push_archive_entry::<std::io::Empty>(entry, None)
                    .map_err(|e| map_sz_error(e, has_pw, None))?;
            }
            Some((id, size)) => {
                let entry = ArchiveEntry::new_file(&item.archive_path);
                let reader = VaultEntryReader::new(
                    Arc::clone(session),
                    id,
                    size,
                    Arc::clone(cancel),
                    Arc::clone(&bytes_read),
                )
                .with_progress(Arc::clone(progress));
                writer
                    .push_archive_entry(entry, Some(reader))
                    .map_err(|e| map_sz_error(e, has_pw, None))?;
            }
        }
    }

    writer.finish().map_err(|e| AppError::from(e.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::guard::MAX_SEVENZ_DECODER_MEM_KIB;

    #[test]
    fn sevenz_mem_budget_adds_decoder_headroom_and_respects_free_ram() {
        // Without /proc/meminfo, the configured cap gets decoder-state headroom
        // so dictionaries right at 64 MiB or 256 MiB fit (`dict_kib + 104 KiB`).
        let b = sevenz_mem_budget(MAX_SEVENZ_DECODER_MEM_KIB, None);
        assert_eq!(b.configured_dict_cap_kib, 256 * 1024);
        assert_eq!(b.reader_limit_kib, 256 * 1024 + SEVENZ_DECODER_HEADROOM_KIB);
        assert_eq!(b.ram_limited_avail_kib, None);
        assert!(256 * 1024 + 104 <= b.reader_limit_kib);

        // Plenty of free RAM (2 GiB): full 256 MiB dictionary cap applies.
        let ample = sevenz_mem_budget(MAX_SEVENZ_DECODER_MEM_KIB, Some(2 * 1024 * 1024));
        assert_eq!(
            ample.reader_limit_kib,
            256 * 1024 + SEVENZ_DECODER_HEADROOM_KIB
        );
        assert_eq!(ample.ram_limited_avail_kib, None);

        // Tight RAM (192 MiB): tightened to half (96 MiB) + headroom so 64 MiB
        // 7-Zip Ultra still fits while 128/256 MiB are cleanly refused.
        let tight = sevenz_mem_budget(MAX_SEVENZ_DECODER_MEM_KIB, Some(192 * 1024));
        assert_eq!(
            tight.reader_limit_kib,
            96 * 1024 + SEVENZ_DECODER_HEADROOM_KIB
        );
        assert_eq!(tight.ram_limited_avail_kib, Some(192 * 1024));
        assert!(64 * 1024 + 104 <= tight.reader_limit_kib);
        assert!(128 * 1024 + 104 > tight.reader_limit_kib);

        // Zero available RAM never overflows or adds headroom past `avail`.
        let empty = sevenz_mem_budget(MAX_SEVENZ_DECODER_MEM_KIB, Some(0));
        assert_eq!(empty.reader_limit_kib, 0);
        assert_eq!(empty.ram_limited_avail_kib, Some(0));
    }

    #[test]
    fn max_mem_limited_formats_plain_device_and_ram_errors() {
        // Static device cap exceeded (e.g. 512 MiB dict vs 256 MiB cap).
        let ample = sevenz_mem_budget(256 * 1024, Some(4 * 1024 * 1024));
        let err = map_sz_error(
            SzError::MaxMemLimited {
                max_kb: ample.reader_limit_kib,
                actaul_kb: 512 * 1024 + 104,
            },
            false,
            Some(ample),
        );
        assert!(!err.message.contains("MaxMemLimited"), "{}", err.message);
        assert!(err.message.contains("512 MiB"), "{}", err.message);
        assert!(err.message.contains("256 MiB"), "{}", err.message);

        // Fits static cap (128 MiB <= 256 MiB), blocked only by current free RAM.
        let tight = sevenz_mem_budget(256 * 1024, Some(192 * 1024));
        let ram_err = map_sz_error(
            SzError::MaxMemLimited {
                max_kb: tight.reader_limit_kib,
                actaul_kb: 128 * 1024 + 104,
            },
            false,
            Some(tight),
        );
        assert_eq!(ram_err.code, "not-enough-memory");
        assert!(ram_err.message.contains("128 MiB"), "{}", ram_err.message);
        assert!(ram_err.message.contains("192 MiB"), "{}", ram_err.message);

        // Exceeds even the static cap while RAM is tight: report the static cap
        // rather than misleadingly telling the user to close other apps.
        let huge_err = map_sz_error(
            SzError::MaxMemLimited {
                max_kb: tight.reader_limit_kib,
                actaul_kb: 512 * 1024 + 104,
            },
            false,
            Some(tight),
        );
        assert_ne!(huge_err.code, "not-enough-memory");
        assert!(huge_err.message.contains("256 MiB"), "{}", huge_err.message);
    }
}
