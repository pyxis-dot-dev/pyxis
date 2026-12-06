//! Pure-Rust ZIP codec (WinZip AES-256 creation; AES-256 + legacy ZipCrypto extraction).

use super::guard::{ArchiveLimits, is_unix_special, is_unix_symlink};
use super::reader::VaultEntryReader;
use super::scratch::ArchiveScratch;
use super::{
    ArchiveFormat, ArchiveInspection, CompressionLevel, ExtractContext, SAMPLE_NAME_LIMIT,
    SourceItem,
};
use crate::AppError;
use crate::Session;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use zeroize::Zeroizing;
use zip::result::ZipError;
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipArchive, ZipWriter};

fn map_zip_error(err: ZipError) -> AppError {
    match err {
        ZipError::InvalidPassword => AppError::from("Wrong archive password."),
        ZipError::InvalidArchive(msg) => AppError::from(format!("Invalid ZIP archive: {msg}")),
        ZipError::UnsupportedArchive(msg) => {
            AppError::from(format!("Unsupported ZIP archive: {msg}"))
        }
        ZipError::Io(e) => AppError::from(e.to_string()),
        other => AppError::from(format!("ZIP error: {other}")),
    }
}

pub fn inspect(
    reader: VaultEntryReader,
    limits: ArchiveLimits,
) -> Result<ArchiveInspection, AppError> {
    let archive = ZipArchive::new(reader).map_err(map_zip_error)?;
    let count = archive.len();
    if count > limits.max_entries {
        return Err(AppError::from(format!(
            "Archive has too many entries ({count}; maximum is {}).",
            limits.max_entries
        )));
    }

    let mut encrypted = false;
    let mut total_uncompressed: u64 = 0;
    let mut sample_names = Vec::new();
    let mut truncated_sample = false;

    for i in 0..count {
        let entry = archive.by_index_data(i).map_err(map_zip_error)?;
        if entry.encrypted() {
            encrypted = true;
        }
        total_uncompressed = total_uncompressed.saturating_add(entry.size());
        if sample_names.len() < SAMPLE_NAME_LIMIT {
            sample_names.push(entry.name().map_err(map_zip_error)?.into_owned());
        } else {
            truncated_sample = true;
        }
    }

    Ok(ArchiveInspection {
        format: ArchiveFormat::Zip,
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
    password: Option<&[u8]>,
    ctx: &mut ExtractContext<'_>,
) -> Result<(), AppError> {
    let mut archive = ZipArchive::new(reader).map_err(map_zip_error)?;
    let count = archive.len();
    if count > ctx.limits().max_entries {
        return Err(AppError::from(format!(
            "Archive has too many entries ({count}; maximum is {}).",
            ctx.limits().max_entries
        )));
    }

    ctx.set_total_items(count);

    for i in 0..count {
        ctx.check_active()?;

        let (raw_name, is_dir, is_symlink, is_encrypted, unix_mode) = {
            let meta = archive.by_index_data(i).map_err(map_zip_error)?;
            (
                meta.name().map_err(map_zip_error)?.into_owned(),
                meta.is_dir(),
                meta.is_symlink(),
                meta.encrypted(),
                meta.unix_mode(),
            )
        };

        if is_symlink || unix_mode.is_some_and(is_unix_symlink) {
            ctx.note_skipped(&raw_name, "symbolic link skipped for safety");
            ctx.advance_progress();
            continue;
        }
        if unix_mode.is_some_and(is_unix_special) {
            ctx.note_skipped(&raw_name, "special filesystem node skipped");
            ctx.advance_progress();
            continue;
        }

        if is_dir {
            ctx.commit_dir(&raw_name)?;
            ctx.advance_progress();
            continue;
        }

        if is_encrypted && password.is_none() {
            return Err(AppError::from("This archive is password-protected."));
        }

        let mut file = match password {
            Some(pw) if is_encrypted => archive.by_index_decrypt(i, pw).map_err(map_zip_error)?,
            _ => archive.by_index(i).map_err(map_zip_error)?,
        };

        ctx.commit_reader(&raw_name, &mut file)?;
        ctx.advance_progress();
    }

    Ok(())
}

pub fn create(
    session: &Arc<Session>,
    sources: &[SourceItem],
    level: CompressionLevel,
    password: Option<&Zeroizing<String>>,
    cancel: &Arc<AtomicBool>,
    out: &mut ArchiveScratch,
    on_progress: &mut dyn FnMut(usize, usize),
) -> Result<(), AppError> {
    let mut writer = ZipWriter::new(out);
    let (method, zip_level) = match level {
        CompressionLevel::Store => (CompressionMethod::Stored, None),
        CompressionLevel::Fast => (CompressionMethod::Deflated, Some(1)),
        CompressionLevel::Normal => (CompressionMethod::Deflated, Some(6)),
        CompressionLevel::Max => (CompressionMethod::Deflated, Some(9)),
    };

    let pw_bytes = password.filter(|p| !p.is_empty()).map(|p| p.as_bytes());
    let total = sources.len();
    let bytes_read = Arc::new(AtomicU64::new(0));
    let mut chunk = Zeroizing::new(vec![0u8; 64 * 1024]);

    for (idx, item) in sources.iter().enumerate() {
        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        if cancel.load(Ordering::SeqCst) {
            return Err(AppError::from("Cancelled."));
        }

        let mut opts = SimpleFileOptions::default()
            .compression_method(method)
            .compression_level(zip_level)
            .large_file(item.entry.is_some_and(|(_, sz)| sz >= 0xFFFF_FFFF));

        if let Some(pw) = pw_bytes {
            // Always use WinZip AES-256 (never legacy ZipCrypto).
            opts = opts.with_aes_encryption_bytes(AesMode::Aes256, pw);
        }

        match item.entry {
            None => {
                let dir_name = if item.archive_path.ends_with('/') {
                    item.archive_path.clone()
                } else {
                    format!("{}/", item.archive_path)
                };
                writer
                    .add_directory(dir_name, SimpleFileOptions::default())
                    .map_err(map_zip_error)?;
            }
            Some((id, size)) => {
                writer
                    .start_file(&item.archive_path, opts)
                    .map_err(map_zip_error)?;
                let mut reader = VaultEntryReader::new(
                    Arc::clone(session),
                    id,
                    size,
                    Arc::clone(cancel),
                    Arc::clone(&bytes_read),
                );
                loop {
                    let n = reader.read(&mut chunk).map_err(map_io_err)?;
                    if n == 0 {
                        break;
                    }
                    writer.write_all(&chunk[..n]).map_err(map_io_err)?;
                }
            }
        }

        on_progress(idx + 1, total);
    }

    writer.finish().map_err(map_zip_error)?;
    Ok(())
}

fn map_io_err(e: io::Error) -> AppError {
    if e.kind() == io::ErrorKind::PermissionDenied {
        AppError::locked()
    } else if e.kind() == io::ErrorKind::Interrupted {
        AppError::from("Cancelled.")
    } else {
        AppError::from(e.to_string())
    }
}
