//! Pure-Rust 7z codec (`sevenz-rust2`: LZMA2 + AES-256 with encrypted headers).

use super::guard::{ArchiveLimits, is_unix_special, is_unix_symlink};
use super::reader::VaultEntryReader;
use super::scratch::ArchiveScratch;
use super::{
    ArchiveFormat, ArchiveInspection, CompressionLevel, ExtractContext, SAMPLE_NAME_LIMIT,
    SourceItem,
};
use crate::{AppError, Session};
use sevenz_rust2::encoder_options::{AesEncoderOptions, Lzma2Options};
use sevenz_rust2::{
    ArchiveEntry, ArchiveReader, ArchiveWriter, EncoderConfiguration, EncoderMethod, EntryDecision,
    Error as SzError, Password,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use zeroize::Zeroizing;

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

fn map_sz_error(err: SzError, had_password: bool) -> AppError {
    if matches!(err, SzError::PasswordRequired) {
        return AppError::from("This archive is password-protected.");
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

    let sz = match ArchiveReader::new_with_memory_limit(reader, pw, limits.max_decoder_mem_kib) {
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
        Err(err) => return Err(map_sz_error(err, had_password)),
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
    ctx: &mut ExtractContext<'_>,
) -> Result<(), AppError> {
    let had_password = password.is_some_and(|s| !s.is_empty());
    // Residual (F10): `sevenz-rust2` 0.27.0 `Password` stores an owned private
    // `Vec<u8>` without zeroize-on-drop; see `docs/THREAT_MODEL.md`.
    let pw = match password {
        Some(s) if !s.is_empty() => Password::from(s),
        _ => Password::empty(),
    };

    let mut sz = ArchiveReader::new_with_memory_limit(reader, pw, ctx.limits().max_decoder_mem_kib)
        .map_err(|e| map_sz_error(e, had_password))?;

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
    iter_res.map_err(|e| map_sz_error(e, had_password))?;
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
    on_progress: &mut dyn FnMut(usize, usize),
) -> Result<(), AppError> {
    if session.closed.load(Ordering::SeqCst) {
        return Err(AppError::locked());
    }
    if cancel.load(Ordering::SeqCst) {
        return Err(AppError::from("Cancelled."));
    }

    let mut writer = ArchiveWriter::new(out).map_err(|e| map_sz_error(e, false))?;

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

    let total = sources.len();
    let bytes_read = Arc::new(AtomicU64::new(0));

    for (idx, item) in sources.iter().enumerate() {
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
                    .map_err(|e| map_sz_error(e, has_pw))?;
            }
            Some((id, size)) => {
                let entry = ArchiveEntry::new_file(&item.archive_path);
                let reader = VaultEntryReader::new(
                    Arc::clone(session),
                    id,
                    size,
                    Arc::clone(cancel),
                    Arc::clone(&bytes_read),
                );
                writer
                    .push_archive_entry(entry, Some(reader))
                    .map_err(|e| map_sz_error(e, has_pw))?;
            }
        }
        on_progress(idx + 1, total);
    }

    writer.finish().map_err(|e| AppError::from(e.to_string()))?;
    Ok(())
}
