//! Pure-Rust RAR codec (`rars`: RAR5 AES-256 creation + RAR1.3/4/5/7 extraction).

use super::guard::{
    ArchiveLimits, CopyAbort, MAX_HEADER_BYTES, fmt_size, is_unix_special, is_unix_symlink,
};
use super::progress::ByteProgress;
use super::reader::VaultEntryReader;
use super::scratch::ArchiveScratch;
use super::{
    ArchiveFormat, ArchiveInspection, CompressionLevel, ExtractContext, MemberSink,
    SAMPLE_NAME_LIMIT, SourceItem,
};
use crate::{AppError, Session};
use rars::{
    ArchiveReadOptions, ArchiveReader, ArchiveVersion, Builder, EntryReader, EntrySource,
    Error as RarError, ErrorKind as RarErrorKind, ExtractionDecision, ReadCancellation,
    WriteCancellation, WriterResources,
};
use std::cell::RefCell;
use std::io::{self, Write};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use zeroize::Zeroizing;

fn map_rar_error(err: RarError, had_password: bool) -> AppError {
    match err.kind() {
        RarErrorKind::PasswordRequired => AppError::from("This archive is password-protected."),
        RarErrorKind::BadPassword => {
            if had_password {
                AppError::from("Wrong archive password.")
            } else {
                AppError::from("This archive is password-protected.")
            }
        }
        RarErrorKind::Cancelled => AppError::from("Cancelled."),
        RarErrorKind::ResourceLimit => resource_limit_error(&err),
        _ => {
            let msg = err.to_string();
            if msg.contains("Vault was locked") {
                AppError::locked()
            } else if msg.contains("Cancelled.") {
                AppError::from("Cancelled.")
            } else {
                AppError::from(format!("RAR error: {msg}"))
            }
        }
    }
}

/// A `rars` resource limit is almost always an honest archive that is just
/// too big for this device (a large video, a big RAR5 dictionary), not a
/// bomb: say which limit, with sizes, instead of crying "archive bomb".
fn resource_limit_error(err: &RarError) -> AppError {
    let member = err
        .entry_context()
        .map(|(name, _)| String::from_utf8_lossy(name).into_owned())
        .filter(|n| !n.is_empty());
    let file = member.as_deref().map_or_else(
        || "A file inside this archive".to_owned(),
        |n| format!("\"{n}\""),
    );
    match err.root_cause() {
        RarError::MemberOutputLimitExceeded { limit, required } => AppError::from(format!(
            "{file} is {}, larger than the {} limit for one extracted file on this device.",
            fmt_size(*required),
            fmt_size(*limit)
        )),
        RarError::TotalOutputLimitExceeded {
            limit, required, ..
        } => AppError::from(format!(
            "Extracting this archive needs at least {}, more than the {} limit for one extraction on this device.",
            fmt_size(*required),
            fmt_size(*limit)
        )),
        RarError::Rar50DictionaryLimitExceeded { limit, required } => AppError::from(format!(
            "This archive was packed with a {} dictionary; this device can unpack at most {}. \
             Re-pack it with a smaller dictionary to extract it here.",
            fmt_size(*required),
            fmt_size(*limit)
        )),
        RarError::SolidSkipBudgetExceeded { limit, required } => AppError::from(format!(
            "Skipping unsafe files in this solid archive needs decoding {}, more than the {} limit.",
            fmt_size(*required),
            fmt_size(*limit)
        )),
        RarError::HeaderCountLimitExceeded { .. } | RarError::HeaderBytesLimitExceeded { .. } => {
            AppError::from("This archive's file list is too large to read safely.")
        }
        _ => AppError::from(format!(
            "This archive needs more memory or space than Pyxis allows on this device ({}).",
            err.root_cause()
        )),
    }
}

/// The largest RAR5 dictionary this device unpacks.
fn rar_dictionary_bytes(limits: ArchiveLimits) -> u64 {
    (limits.max_decoder_mem_kib as u64).saturating_mul(1024)
}

/// Decoder memory beyond the two dictionary windows: Huffman tables, filter
/// buffers and the like.
const RAR_WORKSPACE_HEADROOM: u64 = 32 * 1024 * 1024;

/// The RAR decoder's memory cap. It keeps a member's dictionary window for
/// the next one and, when the window grows, admits the new window before it
/// frees the old one, so an archive that uses its whole dictionary peaks at
/// just over twice the dictionary (measured with rars 0.13: a 32 MiB
/// dictionary needs 64.1 MiB, a 64 MiB one 128.1 MiB). Capping the decoder at
/// the dictionary size itself refused WinRAR's default 32 MiB dictionary on
/// Android with "codec workspace limit exceeded".
fn rar_workspace_bytes(limits: ArchiveLimits) -> u64 {
    rar_dictionary_bytes(limits)
        .saturating_mul(2)
        .saturating_add(RAR_WORKSPACE_HEADROOM)
}

fn build_read_options<'a>(
    password: Option<&'a [u8]>,
    cancel_token: &'a ReadCancellation,
    limits: ArchiveLimits,
) -> ArchiveReadOptions<'a> {
    let mut opts = ArchiveReadOptions::with_optional_password(password)
        .with_cancellation(cancel_token)
        .with_max_header_count((limits.max_entries as u64).saturating_add(64))
        .with_max_header_bytes(MAX_HEADER_BYTES)
        .with_max_reader_workspace_bytes(rar_workspace_bytes(limits));
    opts.rar50_dictionary_size_limit = Some(rar_dictionary_bytes(limits));
    opts.max_member_output_bytes = Some(limits.max_member_bytes);
    opts.max_total_output_bytes = Some(limits.max_total_extract_bytes);
    // Keep RAR3 arbitrary VM programs disabled (defense in depth).
    opts.allow_rar3_vm_programs = false;
    opts.threads = Some(1);
    opts
}

pub fn inspect(
    reader: VaultEntryReader,
    password: Option<&[u8]>,
    limits: ArchiveLimits,
) -> Result<ArchiveInspection, AppError> {
    let cancel_token = ReadCancellation::new();
    let had_password = password.is_some_and(|p| !p.is_empty());
    let opts = build_read_options(password.filter(|p| !p.is_empty()), &cancel_token, limits);

    let archive = match ArchiveReader::read_reader_with_options(reader, opts) {
        Ok(a) => a,
        Err(err) if !had_password && err.kind() == RarErrorKind::PasswordRequired => {
            return Ok(ArchiveInspection {
                format: ArchiveFormat::Rar,
                encrypted: true,
                header_encrypted: true,
                entry_count: 0,
                total_uncompressed_bytes: 0,
                sample_names: Vec::new(),
                truncated_sample: false,
            });
        }
        Err(err) => return Err(map_rar_error(err, had_password)),
    };

    let mut count = 0usize;
    let mut encrypted = false;
    let mut total_uncompressed: u64 = 0;
    let mut sample_names = Vec::new();
    let mut truncated_sample = false;

    for member in archive.members() {
        count += 1;
        if count > limits.max_entries {
            return Err(AppError::from(format!(
                "Archive has too many entries (more than {}).",
                limits.max_entries
            )));
        }
        if member.meta.is_encrypted {
            encrypted = true;
        }
        total_uncompressed = total_uncompressed.saturating_add(member.meta.unpacked_size);
        if sample_names.len() < SAMPLE_NAME_LIMIT {
            sample_names.push(member.meta.name_lossy());
        } else {
            truncated_sample = true;
        }
    }

    Ok(ArchiveInspection {
        format: ArchiveFormat::Rar,
        encrypted,
        header_encrypted: false,
        entry_count: count,
        total_uncompressed_bytes: total_uncompressed,
        sample_names,
        truncated_sample,
    })
}

/// Streams one RAR member straight into a pending vault entry while
/// enforcing Pyxis's expansion-ratio, size, lock, and cancel budgets. The
/// entry is committed only once `rars` calls `flush()` after checksum
/// verification succeeds; a member that fails verification is dropped
/// unflushed, which discards it.
struct VerifiedRarMemberWriter {
    sink: Option<MemberSink>,
    member_written: u64,
    total_extracted: Arc<AtomicU64>,
    compressed_read: Arc<AtomicU64>,
    limits: ArchiveLimits,
    cancel: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    ready_slot: Rc<RefCell<Option<MemberSink>>>,
    /// A vault error (full, locked, …) behind a failed write, so it is
    /// reported as itself rather than as a RAR error.
    vault_error: Rc<RefCell<Option<AppError>>>,
}

impl Write for VerifiedRarMemberWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Vault was locked.",
            ));
        }
        if self.cancel.load(Ordering::SeqCst) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Cancelled."));
        }
        let n = buf.len() as u64;
        self.member_written = self
            .member_written
            .checked_add(n)
            .ok_or_else(|| io::Error::other(CopyAbort::MemberTooLarge.message()))?;
        if self.member_written > self.limits.max_member_bytes {
            return Err(io::Error::other(CopyAbort::MemberTooLarge.message()));
        }

        let new_total = self
            .total_extracted
            .fetch_add(n, Ordering::Relaxed)
            .saturating_add(n);
        if new_total > self.limits.max_total_extract_bytes {
            return Err(io::Error::other(CopyAbort::TotalTooLarge.message()));
        }
        if new_total >= self.limits.ratio_check_min_bytes {
            let compressed = self.compressed_read.load(Ordering::Relaxed).max(1);
            let allowed = compressed.saturating_mul(self.limits.max_expansion_ratio);
            if new_total > allowed {
                return Err(io::Error::other(CopyAbort::CompressionBomb.message()));
            }
        }

        let sink = self
            .sink
            .as_mut()
            .ok_or_else(|| io::Error::other("This file was already closed."))?;
        if let Err(e) = sink.writer.write_all(buf) {
            if let Some(err) = sink.writer.take_error() {
                *self.vault_error.borrow_mut() = Some(err);
            }
            return Err(e);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(sink) = self.sink.take() {
            *self.ready_slot.borrow_mut() = Some(sink);
        }
        Ok(())
    }
}

pub fn extract(
    reader: VaultEntryReader,
    password: Option<&[u8]>,
    ctx: &mut ExtractContext,
) -> Result<(), AppError> {
    let cancel_token = ReadCancellation::new();
    let had_password = password.is_some_and(|p| !p.is_empty());
    let limits = ctx.limits();
    let opts = build_read_options(password.filter(|p| !p.is_empty()), &cancel_token, limits);

    let archive = ArchiveReader::read_reader_with_options(reader, opts)
        .map_err(|e| map_rar_error(e, had_password))?;

    let count = archive.members().count();
    if count > limits.max_entries {
        return Err(AppError::from(format!(
            "Archive has too many entries ({count}; maximum is {}).",
            limits.max_entries
        )));
    }
    ctx.set_total_items(count);

    let ready_slot: Rc<RefCell<Option<MemberSink>>> = Rc::new(RefCell::new(None));
    let vault_error: Rc<RefCell<Option<AppError>>> = Rc::new(RefCell::new(None));
    let total_extracted = Arc::new(AtomicU64::new(0));
    let compressed_read = ctx.compressed_read();
    let cancel = ctx.cancel_flag();
    let closed = ctx.closed_flag();

    let mut extract_opts =
        build_read_options(password.filter(|p| !p.is_empty()), &cancel_token, limits);
    // Allow skipping unsafe/symlink members in solid archives safely within our byte cap.
    extract_opts.solid_skip_budget = Some(limits.max_total_extract_bytes);

    let mut fatal: Option<AppError> = None;

    let flush_pending = |ctx: &mut ExtractContext,
                         slot: &Rc<RefCell<Option<MemberSink>>>|
     -> Result<(), AppError> {
        let ready = slot.borrow_mut().take();
        if let Some(sink) = ready {
            ctx.finish_file(sink)?;
            ctx.advance_progress();
        }
        Ok(())
    };

    let outcome = archive.extract_with_control(extract_opts, |member| {
        if let Err(err) = flush_pending(ctx, &ready_slot) {
            fatal = Some(err);
            return Ok(ExtractionDecision::Stop);
        }
        if let Err(err) = ctx.check_active() {
            cancel_token.cancel();
            fatal = Some(err);
            return Ok(ExtractionDecision::Stop);
        }

        let raw_name = member.meta.name_lossy();
        if member.meta.is_redirection {
            ctx.note_skipped(&raw_name, "link or redirection skipped for safety");
            ctx.advance_progress();
            return Ok(ExtractionDecision::Skip);
        }
        if member.meta.host_os == Some(1) || member.meta.host_os == Some(3) {
            let mode = member.meta.file_attr as u32;
            if is_unix_symlink(mode) {
                ctx.note_skipped(&raw_name, "symbolic link skipped for safety");
                ctx.advance_progress();
                return Ok(ExtractionDecision::Skip);
            }
            if is_unix_special(mode) {
                ctx.note_skipped(&raw_name, "special filesystem node skipped");
                ctx.advance_progress();
                return Ok(ExtractionDecision::Skip);
            }
        }

        if member.meta.is_directory {
            if let Err(err) = ctx.commit_dir(&raw_name) {
                fatal = Some(err);
                return Ok(ExtractionDecision::Stop);
            }
            ctx.advance_progress();
            return Ok(ExtractionDecision::Skip);
        }

        if member.meta.is_encrypted && !had_password {
            fatal = Some(AppError::from("This archive is password-protected."));
            return Ok(ExtractionDecision::Stop);
        }

        let sink = match ctx.begin_file(&raw_name) {
            Ok(Some(sink)) => sink,
            Ok(None) => {
                ctx.advance_progress();
                return Ok(ExtractionDecision::Skip);
            }
            Err(err) => {
                fatal = Some(err);
                return Ok(ExtractionDecision::Stop);
            }
        };
        let writer = VerifiedRarMemberWriter {
            sink: Some(sink),
            member_written: 0,
            total_extracted: Arc::clone(&total_extracted),
            compressed_read: Arc::clone(&compressed_read),
            limits,
            cancel: Arc::clone(&cancel),
            closed: Arc::clone(&closed),
            ready_slot: Rc::clone(&ready_slot),
            vault_error: Rc::clone(&vault_error),
        };
        Ok(ExtractionDecision::Extract(Box::new(writer)))
    });

    if let Some(err) = fatal {
        return Err(err);
    }
    if let Some(err) = vault_error.borrow_mut().take() {
        return Err(err);
    }
    outcome.map_err(|e| map_rar_error(e, had_password))?;
    flush_pending(ctx, &ready_slot)?;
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
    let non_empty_pw = password.filter(|p| !p.is_empty());
    let has_pw = non_empty_pw.is_some();

    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .solid(false)
        .header_encryption(has_pw && encrypt_headers);

    match level {
        CompressionLevel::Store => {
            builder = builder.store(true);
        }
        CompressionLevel::Fast => {
            builder = builder
                .compression_level(Some(1))
                .dictionary_size(Some(1024 * 1024));
        }
        CompressionLevel::Normal => {
            builder = builder
                .compression_level(Some(3))
                .dictionary_size(Some(4 * 1024 * 1024));
        }
        CompressionLevel::Max => {
            builder = builder
                .compression_level(Some(5))
                .dictionary_size(Some(8 * 1024 * 1024));
        }
    }

    let bytes_read = progress.counter();

    for item in sources {
        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        if cancel.load(Ordering::SeqCst) {
            return Err(AppError::from("Cancelled."));
        }

        let name_bytes = item.archive_path.as_bytes().to_vec();
        match item.entry {
            None => {
                builder
                    .add_directory(name_bytes, None, None)
                    .map_err(|e| map_rar_error(e, has_pw))?;
            }
            Some((id, size)) => {
                let s = Arc::clone(session);
                let c = Arc::clone(cancel);
                let br = Arc::clone(&bytes_read);
                let p = Arc::clone(progress);
                let source = EntrySource::from_opener(size, move || {
                    let reader: Box<dyn EntryReader> = Box::new(
                        VaultEntryReader::new(
                            Arc::clone(&s),
                            id,
                            size,
                            Arc::clone(&c),
                            Arc::clone(&br),
                        )
                        .with_progress(Arc::clone(&p)),
                    );
                    Ok(reader)
                });
                builder
                    .add_source(name_bytes, source, None, None)
                    .map_err(|e| map_rar_error(e, has_pw))?;
            }
        }
    }

    if session.closed.load(Ordering::SeqCst) {
        return Err(AppError::locked());
    }
    if cancel.load(Ordering::SeqCst) {
        return Err(AppError::from("Cancelled."));
    }

    // Residual (F10): `rars` 0.13.2 `Builder::password` takes an owned
    // `Option<Vec<u8>>` into a private field with no zeroize-on-drop or
    // borrowing/extraction API. Defer handing the copy to `rars` until right
    // before `write_to` so early lock/cancel/source errors never allocate an
    // unwiped copy. Documented in `docs/THREAT_MODEL.md`.
    if let Some(pw) = non_empty_pw {
        builder = builder.password(Some(pw.as_bytes().to_vec()));
    }

    let write_cancel = WriteCancellation::new();
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let mem_budget: u64 = 64 * 1024 * 1024;
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let mem_budget: u64 = 128 * 1024 * 1024;
    let resources = WriterResources::new(mem_budget).with_cancellation(write_cancel);
    builder
        .write_to(out, &resources, None)
        .map_err(|e| map_rar_error(e, has_pw))?;

    Ok(())
}
