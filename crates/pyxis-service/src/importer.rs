//! The import loop, plus the optional "delete originals" (wipe) phase.
//!
//! This lives apart from the Tauri commands (`lib.rs`, `panel.rs`) so the
//! ORDER of the safety steps can be unit-tested with plain temp folders.
//! Tauri-specific bits (progress events, the Cancel flag, the index) come in
//! through the small `Hooks` trait; the tests use a fake one.
//!
//! The order, for each file, when wiping was asked for:
//!
//! 1. Open the original and take its `FileStamp` (size, time, identity).
//! 2. Encrypt it into a new entry, hashing (SHA-256) every byte read.
//! 3. fsync the new container entry (it survives a power cut).
//! 4. Re-open the entry, decrypt ALL of it and compare name, length and
//!    hash with what was read. A mismatch removes the bad entry and keeps
//!    the original.
//! 5. Only once every file is imported (and the index saved, by the caller)
//!    does the wipe phase start. Cancel during the import means NOTHING is
//!    wiped; Cancel during the wipe phase stops between two files.
//! 6. `wipe_file` refuses anything that changed since step 1 (size, time,
//!    a different file under the same name, or different bytes: it hashes
//!    the original once more through the handle it then overwrites),
//!    symlinks, non-regular files and files with other hard links.
//!
//! Before each original goes (Android: once, before the one request), the
//! `vault.pxc` on the disk must still be the version the imports went into.
//! If a sync app has replaced it, the vault that is really there may not
//! have the file, so the original is kept.
//!
//! Only files from the import list are ever touched: the list Rust built
//! from the picker / drop / folder walk, never anything the page sends.
//!
//! Android has no wipe (overwriting means nothing on flash, and a
//! `content://` file has no path to overwrite). It has a separately named
//! PLAIN delete instead ([`After::Delete`], [`delete_originals`]): steps 1-5
//! are the same (fsync, decrypt-and-compare, nothing before the whole
//! import is done, nothing after Cancel); then each original is read once
//! more and must still hash to what went into the vault, and only the ones
//! that do are deleted, in ONE request (so a gallery shows one system
//! prompt). A refusal (read-only provider, no permission, the user said no)
//! is reported per file and changes nothing else.

use crate::Session;
use crate::errors::AppError;
use crate::import::ImportItem;
use crate::taken::when_taken;
use pyxis_core::container::{BatchAddSource, BatchAddStatus, EntryDates};
use pyxis_core::problem::Problem;
use pyxis_core::vault::EntryId;
use pyxis_core::wipe::{self, FileStamp, HashingReader, HashingWriter, WipeOptions, WipeOutcome};
use serde::Serialize;
use std::fs::{self, File};
use std::io;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};

/// What happens to the originals after an import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum After {
    /// Nothing (the normal case).
    Keep,
    /// Computers: overwrite, then delete ("best-effort wipe").
    Wipe,
    /// Android: a plain delete through the app that holds the file. NOT a
    /// secure erase.
    Delete,
}

/// What the import loop needs from its surroundings.
pub trait Hooks {
    /// Wraps the source reader (the app adds progress + Cancel here).
    /// `saving_label` is for once the file is read and is being saved.
    fn wrap<'a>(
        &mut self,
        input: Box<dyn Read + 'a>,
        _label: &str,
        _saving_label: &str,
        _base: u64,
        _total: u64,
    ) -> Box<dyn Read + 'a> {
        input
    }
    /// Wraps the writer that the check before a wipe or delete decrypts the
    /// new entry into (the app adds progress here).
    fn check<'a>(
        &mut self,
        output: Box<dyn Write + 'a>,
        _label: &str,
        _size: u64,
    ) -> Box<dyn Write + 'a> {
        output
    }
    /// Cancel pressed (or the vault locked)?
    fn stopped(&self) -> bool {
        false
    }
    /// A new entry was committed (called BEFORE it is verified). Only the
    /// tests use this: it lets them damage the entry.
    #[cfg(test)]
    fn written(&mut self, _session: &Session, _id: &EntryId) {}
    /// A new entry passed every check.
    #[cfg(test)]
    fn added(&mut self, _id: &EntryId) {}
    /// Progress of the wipe phase.
    fn wiping(&mut self, _label: &str, _done: u64, _total: u64) {}
    /// Android: opens a file by its `content://` address
    /// (`ImportItem::origin`). Computers have none.
    fn open_origin(&mut self, _uri: &str) -> Result<File, String> {
        Err("can't be opened on this device".into())
    }
}

/// A file that was imported and verified, and may be wiped.
pub struct Candidate {
    /// Its entry in the vault.
    pub id: EntryId,
    pub item: ImportItem,
    /// What the original looked like when it was opened for the import.
    pub stamp: FileStamp,
    /// SHA-256 of exactly what was encrypted; the wipe re-checks it.
    pub hash: [u8; 32],
}

/// What the import loop did.
#[derive(Default)]
pub struct Imported {
    pub added: usize,
    pub errors: Vec<String>,
    pub cancelled: bool,
    /// Stopped because the container must grow first ("ask first" mode).
    pub needs_growth: bool,
    /// Verified imports whose originals may be wiped (only when asked).
    pub candidates: Vec<Candidate>,
}

/// What the wipe phase did. Sent to the page inside `AddResult`.
#[derive(Serialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct WipeReport {
    /// Originals overwritten and deleted.
    pub wiped: usize,
    /// Originals NOT deleted (import failed, check failed, changed, Cancel...).
    pub kept: usize,
    /// One line per kept file (shortened by the caller): "name: reason".
    pub reasons: Vec<String>,
    /// Wiped, but a later step only partly worked: "name: what".
    pub notes: Vec<String>,
    /// Now-empty folders removed after a folder import.
    pub folders_removed: usize,
}

const IMPORT_BATCH_MAX_FILES: usize = 32;
const IMPORT_BATCH_MAX_BYTES: u64 = 16 * 1024 * 1024;

fn push_needs_growth(out: &mut Imported, first_line: String, left: usize) {
    out.errors.push(first_line);
    out.errors.push(format!(
        "Import stopped: the container needs to grow first ({left} file{} not imported). \
         Add them again to be asked, or choose \u{201c}Grow automatically\u{201d} in Settings.",
        if left == 1 { "" } else { "s" }
    ));
    out.needs_growth = true;
}

/// Imports `items` into the session's container. Unless `after` is `Keep`
/// (= the user asked to delete the originals), every entry is also
/// re-checked, and the verified ones come back as `candidates` for the wipe
/// or the plain delete.
pub fn import_into_session(
    session: &Session,
    items: &[ImportItem],
    after: After,
    hooks: &mut dyn Hooks,
) -> Imported {
    let total = items.iter().map(|i| i.size).sum::<u64>().max(1);
    if after == After::Keep && items.len() > 1 {
        return import_keep_batched(session, items, total, hooks);
    }
    let mut base = 0;
    let mut out = Imported::default();
    for (n, item) in items.iter().enumerate() {
        // Check between files, too: cheap, and it stops before opening the next one.
        if hooks.stopped() {
            out.cancelled = true;
            break;
        }
        let labels = FileLabels::new(n, items.len(), &item.name);
        match import_one(session, item, &labels, base, total, after, hooks) {
            Ok((id, checked)) => {
                out.added += 1;
                #[cfg(test)]
                hooks.added(&id);
                if let Some((stamp, hash)) = checked {
                    out.candidates.push(Candidate {
                        id,
                        item: item.clone(),
                        stamp,
                        hash,
                    });
                }
            }
            Err(_) if hooks.stopped() => {
                out.cancelled = true;
                break;
            }
            // The container is full and may not grow without asking: the
            // remaining files would fail the same way, so stop and say so.
            Err(e) if e.needs_growth => {
                push_needs_growth(&mut out, e.message, items.len() - n);
                break;
            }
            Err(e) => out.errors.push(e.message),
        }
        base += item.size;
    }
    out
}

struct ChunkItem<'a> {
    index: usize,
    item: &'a ImportItem,
    base: u64,
    labels: FileLabels,
}

/// What the progress bar says for one file of an import.
struct FileLabels {
    /// While it is read and encrypted.
    encrypting: String,
    /// Once it is read, while it is written to disk and committed.
    saving: String,
    /// While the new entry is decrypted and compared (wipe / delete only).
    checking: String,
}

impl FileLabels {
    fn new(n: usize, of: usize, name: &str) -> FileLabels {
        let n = n + 1;
        FileLabels {
            encrypting: format!("Encrypting [{n}/{of}] {name}"),
            saving: format!("Writing [{n}/{of}] {name} to disk\u{2026}"),
            checking: format!("Checking [{n}/{of}] {name}"),
        }
    }
}

struct KeepBatchSource<'a, 'h> {
    chunk: &'a [ChunkItem<'a>],
    total: u64,
    hooks: &'h mut dyn Hooks,
    /// The file that was opened for its dates, and is read next.
    opened: Option<(usize, Result<File, String>)>,
}

impl BatchAddSource for KeepBatchSource<'_, '_> {
    fn len(&self) -> usize {
        self.chunk.len()
    }

    fn name(&self, i: usize) -> &str {
        &self.chunk[i].item.name
    }

    fn size(&self, i: usize) -> u64 {
        self.chunk[i].item.size
    }

    fn stopped(&self) -> bool {
        self.hooks.stopped()
    }

    fn dates(&mut self, i: usize) -> EntryDates {
        let item = self.chunk[i].item;
        let mut dates = EntryDates::default();
        let opened = open_import_file(item, self.hooks).and_then(|mut file| {
            dates = dates_of(item, &mut file)?;
            Ok(file)
        });
        self.opened = Some((i, opened));
        dates
    }

    fn open_reader(&mut self, i: usize) -> Result<Box<dyn Read + '_>, String> {
        let entry = &self.chunk[i];
        let file = match self.opened.take() {
            Some((at, opened)) if at == i => opened?,
            _ => open_import_file(entry.item, self.hooks)?,
        };
        Ok(self.hooks.wrap(
            Box::new(file),
            &entry.labels.encrypting,
            &entry.labels.saving,
            entry.base,
            self.total,
        ))
    }
}

fn flush_keep_chunk(
    session: &Session,
    items: &[ImportItem],
    chunk: &[ChunkItem<'_>],
    total: u64,
    hooks: &mut dyn Hooks,
    out: &mut Imported,
) -> bool {
    let mut source = KeepBatchSource {
        chunk,
        total,
        hooks,
        opened: None,
    };
    let outcome = match session.container_add_batch(&mut source) {
        Ok(outcome) => outcome,
        Err(e) => {
            if hooks.stopped() {
                out.cancelled = true;
                return true;
            }
            if e.growth.is_some() {
                push_needs_growth(
                    out,
                    format!("{}: {e}", chunk[0].item.name),
                    items.len() - chunk[0].index,
                );
                return true;
            }
            out.errors.push(e.message);
            return true;
        }
    };
    // Count every committed item first: an error or cancel further down the
    // batch must not hide files that are already safely in the vault.
    let cancelled = outcome.stopped || hooks.stopped();
    let mut growth: Option<(String, usize)> = None;
    let mut first_not_run: Option<usize> = None;
    for (i, status) in outcome.statuses.into_iter().enumerate() {
        match status {
            BatchAddStatus::Added(id) => {
                out.added += 1;
                #[cfg(test)]
                hooks.added(&id);
                #[cfg(not(test))]
                let _ = id;
            }
            // After Cancel, a failure is just the cancelled read.
            BatchAddStatus::OpenFailed(_) | BatchAddStatus::Failed(_) if cancelled => {}
            BatchAddStatus::OpenFailed(msg) => out.errors.push(msg),
            BatchAddStatus::Failed(err) => {
                let app_err = session.container_error(err);
                if app_err.growth.is_some() {
                    growth.get_or_insert((
                        format!("{}: {app_err}", chunk[i].item.name),
                        items.len() - chunk[i].index,
                    ));
                } else {
                    out.errors
                        .push(format!("{}: {app_err}", chunk[i].item.name));
                }
            }
            BatchAddStatus::NotRun => {
                first_not_run.get_or_insert(i);
            }
        }
    }
    if cancelled {
        out.cancelled = true;
        return true;
    }
    if let Some((line, left)) = growth {
        push_needs_growth(out, line, left);
        return true;
    }
    if let Some(e) = outcome.error {
        let e = session.container_error(e);
        // Where the batch stopped: everything from there on is not imported.
        let at = first_not_run.unwrap_or(chunk.len().saturating_sub(1));
        if e.growth.is_some() {
            push_needs_growth(
                out,
                format!("{}: {e}", chunk[at].item.name),
                items.len() - chunk[at].index,
            );
        } else {
            let left = items.len() - chunk[at].index;
            out.errors.push(format!(
                "Import stopped: {e} ({left} file{} not imported).",
                if left == 1 { "" } else { "s" }
            ));
        }
        return true;
    }
    false
}

fn import_keep_batched(
    session: &Session,
    items: &[ImportItem],
    total: u64,
    hooks: &mut dyn Hooks,
) -> Imported {
    let mut out = Imported::default();
    let mut base = 0;
    let mut chunk: Vec<ChunkItem<'_>> = Vec::with_capacity(IMPORT_BATCH_MAX_FILES);
    let mut chunk_bytes = 0u64;

    for (n, item) in items.iter().enumerate() {
        if !item.size_known {
            if !chunk.is_empty() && flush_keep_chunk(session, items, &chunk, total, hooks, &mut out)
            {
                return out;
            }
            chunk.clear();
            chunk_bytes = 0;
            if hooks.stopped() {
                out.cancelled = true;
                return out;
            }
            out.errors.push(format!(
                "{}: its size isn't known in advance, so it can't be imported. Save it first, then add that file.",
                item.name
            ));
            base += item.size;
            continue;
        }
        if chunk.len() >= IMPORT_BATCH_MAX_FILES
            || (!chunk.is_empty() && chunk_bytes.saturating_add(item.size) > IMPORT_BATCH_MAX_BYTES)
        {
            let stopped = flush_keep_chunk(session, items, &chunk, total, hooks, &mut out);
            chunk.clear();
            chunk_bytes = 0;
            if stopped {
                return out;
            }
        }
        if chunk.is_empty() && hooks.stopped() {
            out.cancelled = true;
            return out;
        }
        chunk.push(ChunkItem {
            index: n,
            item,
            base,
            labels: FileLabels::new(n, items.len(), &item.name),
        });
        chunk_bytes = chunk_bytes.saturating_add(item.size);
        base += item.size;
    }

    if !chunk.is_empty() {
        flush_keep_chunk(session, items, &chunk, total, hooks, &mut out);
    }
    out
}

/// Why one file wasn't imported.
struct Failed {
    message: String,
    /// The container must grow first (auto-grow is off).
    needs_growth: bool,
}

impl From<String> for Failed {
    fn from(message: String) -> Failed {
        Failed {
            message,
            needs_growth: false,
        }
    }
}

fn open_import_file(item: &ImportItem, hooks: &mut dyn Hooks) -> Result<File, String> {
    let name = item.name.as_str();
    match (item.opened.as_ref(), item.origin.as_deref()) {
        (Some(opened), _) => opened
            .take()
            .ok_or_else(|| format!("{name}: was already imported once; pick it again")),
        (None, Some(uri)) => hooks
            .open_origin(uri)
            .map_err(|e| format!("{name}: couldn't open it ({e})")),
        (None, None) => File::open(&item.source).map_err(|e| format!("{name}: {e}")),
    }
}

/// What the file says about its age. It is read from its start afterwards.
/// What comes through a pipe (an app that gets it from a server) can be read
/// only once, so nothing is looked up in it.
fn dates_of(item: &ImportItem, file: &mut File) -> Result<EntryDates, String> {
    let meta = file.metadata().ok().filter(|meta| meta.is_file());
    let is_file = meta.is_some();
    let on_disk = meta.and_then(|meta| meta.modified().ok());
    let mut dates = on_disk.map(EntryDates::changed_at).unwrap_or_default();
    dates.modified = item.modified.or(dates.modified);
    if is_file {
        dates.taken = when_taken(file);
        file.rewind().map_err(|e| format!("{}: {e}", item.name))?;
    }
    Ok(dates)
}

/// A verified import: the original's stamp and the SHA-256 of what was
/// encrypted (both re-checked by the wipe).
type Checked = (FileStamp, [u8; 32]);

/// Encrypts one file into the vault, streaming it chunk by chunk. With
/// `verify`, also returns the original's stamp and content hash once the
/// entry is committed and checked (see the module docs, steps 1-4).
fn import_one(
    session: &Session,
    item: &ImportItem,
    labels: &FileLabels,
    base: u64,
    total: u64,
    after: After,
    hooks: &mut dyn Hooks,
) -> Result<(EntryId, Option<Checked>), Failed> {
    let dir = &session.dir;
    let name = item.name.as_str();
    let verify = after != After::Keep;
    let on_device = item.opened.is_some() || item.origin.is_some();
    if !item.size_known {
        return Err(format!(
            "{name}: its size isn't known in advance, so it can't be imported. Save it first, then add that file."
        ).into());
    }
    if after == After::Wipe && inside_vault(dir, &item.source) {
        // E.g. the vault folder itself, or a folder holding it, was picked:
        // wiping would destroy the vault's own files (vault.pxh, container).
        return Err(format!(
            "{name}: is inside this vault's folder; not imported, nothing deleted"
        )
        .into());
    }
    // A handle opened by the Android picker can't be wiped (no path to
    // overwrite, and it is usually read-only); platform.rs never asks.
    if after == After::Wipe && on_device {
        return Err(
            format!("{name}: can't delete the original of a picked file; not imported").into(),
        );
    }
    // The plain delete only knows `content://` originals (Android).
    if after == After::Delete && item.origin.is_none() {
        return Err(
            format!("{name}: its original can't be deleted on this device; not imported").into(),
        );
    }
    let mut file = open_import_file(item, hooks)?;
    // Step 1: the stamp from the OPEN handle, i.e. of the very file we read.
    let stamp = if verify {
        Some(FileStamp::of(
            &file.metadata().map_err(|e| format!("{name}: {e}"))?,
        ))
    } else {
        None
    };

    let dates = dates_of(item, &mut file)?;

    // Step 2: everything that goes into the entry passes the hasher first
    // (only when wiping: no need to spend the time otherwise). The file is
    // streamed into vault.pxc; a failed add is not committed.
    let mut source = if verify {
        Source::Hashed(HashingReader::new(file))
    } else {
        Source::Plain(file)
    };
    let id = {
        let mut reader = hooks.wrap(
            Box::new(&mut source),
            &labels.encrypting,
            &labels.saving,
            base,
            total,
        );
        session
            .container_add_with_dates(name, item.size, dates, &mut reader)
            .map_err(|e| {
                let needs_growth = e.growth.is_some();
                Failed {
                    message: format!("{name}: {e}"),
                    needs_growth,
                }
            })?
    };
    let (Some(stamp), Source::Hashed(hashing)) = (stamp, source) else {
        return Ok((id, None));
    };

    // Steps 3 and 4. Any failure: remove OUR new entry (it may be wrong)
    // and keep the original; the user just imports it again.
    let (len, hash) = hashing.finish();
    #[cfg(test)]
    hooks.written(session, &id);
    let mut hasher = HashingWriter::new();
    let exported = {
        let mut out = hooks.check(Box::new(&mut hasher), &labels.checking, len);
        session.container_export(&id, &mut out)
    };
    let checked = exported.map_err(|e| format!("{e}")).and_then(|_| {
        let (got_len, got_hash) = hasher.finish();
        if got_len == len && got_hash == hash {
            Ok(())
        } else {
            Err("the decrypted copy did not match what was read".to_string())
        }
    });
    if let Err(e) = checked {
        let _ = session.container_delete(&id);
        return Err(format!(
            "{name}: the check after encrypting failed ({e}); not imported, original kept"
        )
        .into());
    }
    Ok((id, Some((stamp, hash))))
}

/// The original, read plainly or through the hasher.
enum Source {
    Plain(File),
    Hashed(HashingReader<File>),
}

impl Read for Source {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Source::Plain(file) => file.read(buf),
            Source::Hashed(hashing) => hashing.read(buf),
        }
    }
}

/// Is `source` inside the vault folder `dir`? Compared on the real
/// (canonical) folders, so "..", symlinked parents or another spelling of
/// the same path don't hide it. If we can't tell, we say yes (= refuse).
fn inside_vault(dir: &Path, source: &Path) -> bool {
    let (Ok(vault), Some(parent)) = (fs::canonicalize(dir), source.parent()) else {
        return true;
    };
    match fs::canonicalize(if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    }) {
        Ok(parent) => parent.starts_with(&vault),
        Err(_) => true,
    }
}

/// The wipe phase: overwrites and deletes the originals of verified
/// imports. `items_total` = how many files the user chose (for "kept").
/// `import_cancelled`: Cancel was pressed during the import, so nothing
/// is wiped at all (the user stopped the operation; deleting part of
/// their originals would be a surprise).
pub fn wipe_originals(
    session: &Session,
    candidates: &[Candidate],
    roots: &[PathBuf],
    items_total: usize,
    import_cancelled: bool,
    hooks: &mut dyn Hooks,
) -> WipeReport {
    let mut report = WipeReport::default();
    // Files that never became candidates (not imported, or the check failed)
    // were kept; their reasons are in the import errors already.
    let not_imported = items_total.saturating_sub(candidates.len());
    if not_imported > 0 {
        let (files, were, they) = if not_imported == 1 {
            ("file", "wasn't", "it was")
        } else {
            ("files", "weren't", "they were")
        };
        report.reasons.push(format!(
            "{not_imported} {files} {were} imported (see above), so {they} kept"
        ));
    }
    if import_cancelled {
        report.kept = items_total;
        if !candidates.is_empty() {
            report.reasons.push(format!(
                "{} kept: the import was cancelled, so nothing was deleted",
                count_files(candidates.len(), "imported file")
            ));
        }
        return report;
    }

    let total = candidates.iter().map(|c| c.stamp.len).sum::<u64>().max(1);
    let mut done = 0u64;
    let mut wiped_paths = Vec::new();
    for (n, candidate) in candidates.iter().enumerate() {
        if hooks.stopped() {
            let left = candidates.len() - n;
            let they = if left == 1 { "it was" } else { "they were" };
            report.reasons.push(format!(
                "{} kept: cancelled before {they} deleted",
                count_files(left, "file")
            ));
            break;
        }
        if let Err(e) = session.check_saved(&candidate.id) {
            let left = candidates.len() - n;
            report.reasons.push(format!(
                "{} kept. {}",
                count_files(left, "file"),
                not_safe_to_delete(e).message
            ));
            break;
        }
        let name = &candidate.item.name;
        let label = format!(
            "Deleting originals [{}/{}] {}",
            n + 1,
            candidates.len(),
            name
        );
        hooks.wiping(&label, done, total);
        let options = WipeOptions {
            expected: Some(candidate.stamp),
            // Never: the other names are files the user didn't choose.
            allow_hard_links: false,
            // Re-read the original and compare with what went into the
            // vault, right before destroying it.
            expected_hash: Some(candidate.hash),
        };
        // `bytes` counts up from 0 to the file's size.
        let outcome = wipe::wipe_file(&candidate.item.source, &options, &mut |bytes| {
            hooks.wiping(&label, done + bytes, total);
        });
        match outcome {
            WipeOutcome::Wiped => {
                report.wiped += 1;
                wiped_paths.push(candidate.item.source.clone());
            }
            WipeOutcome::WipedBestEffort(notes) => {
                report.wiped += 1;
                wiped_paths.push(candidate.item.source.clone());
                report
                    .notes
                    .extend(notes.into_iter().map(|note| format!("{name}: {note}")));
            }
            WipeOutcome::Failed(why) => report.reasons.push(format!("{name}: kept, {why}")),
        }
        done += candidate.stamp.len;
    }
    report.kept = items_total - report.wiped;
    for root in roots {
        report.folders_removed += wipe::remove_empty_dirs(root, &wiped_paths);
    }
    report
}

/// What the plain delete (Android) did. Sent to the page inside `AddResult`.
#[derive(Serialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DeleteReport {
    /// Originals deleted (plain delete, not a wipe).
    pub deleted: usize,
    /// Originals NOT deleted, for any reason (import failed, check failed,
    /// refused by the app holding it, Cancel).
    pub kept: usize,
    /// The vault names of the files whose originals were deleted.
    pub deleted_files: Vec<String>,
    /// One explained problem per imported file whose original was kept.
    pub not_deleted: Vec<crate::import::FileProblem>,
    /// Files that were not imported, so their originals were kept (their
    /// reasons are in the import's own errors).
    pub not_imported: usize,
}

/// The app holding the originals (Android: ContentResolver through
/// Kotlin). A fake in the tests.
pub trait Originals {
    /// Opens the original again, to check it before deleting it.
    fn reopen(&mut self, item: &ImportItem) -> Result<Box<dyn Read>, AppError>;
    /// Asks for all of them to be deleted at once. One result per item,
    /// in order.
    fn delete_all(&mut self, items: &[&ImportItem]) -> Vec<Result<(), AppError>>;
}

/// Android's plain delete of verified imports (see the module docs).
/// `items_total` = how many files the user chose. `import_cancelled`:
/// Cancel during the import means NOTHING is deleted.
pub fn delete_originals(
    session: &Session,
    candidates: &[Candidate],
    items_total: usize,
    import_cancelled: bool,
    originals: &mut dyn Originals,
    hooks: &mut dyn Hooks,
) -> DeleteReport {
    let mut report = DeleteReport {
        not_imported: items_total.saturating_sub(candidates.len()),
        ..DeleteReport::default()
    };
    let keep = |report: &mut DeleteReport, item: &ImportItem, error: AppError| {
        report.not_deleted.push(crate::import::FileProblem {
            file: item.name.clone(),
            error,
        });
    };
    if import_cancelled {
        for c in candidates {
            keep(
                &mut report,
                &c.item,
                AppError::with(
                    Problem::Cancelled,
                    "The import was cancelled, so no original was deleted.",
                ),
            );
        }
        report.kept = items_total;
        return report;
    }
    let total = candidates.iter().map(|c| c.stamp.len).sum::<u64>().max(1);
    let mut done = 0u64;
    // 1. Check every original; only the unchanged ones are deleted.
    let mut checked: Vec<(&EntryId, &ImportItem)> = Vec::new();
    for (n, candidate) in candidates.iter().enumerate() {
        let item = &candidate.item;
        if hooks.stopped() {
            for c in &candidates[n..] {
                keep(
                    &mut report,
                    &c.item,
                    AppError::with(Problem::Cancelled, "Cancelled before it was deleted."),
                );
            }
            break;
        }
        let label = format!(
            "Checking originals [{}/{}] {}",
            n + 1,
            candidates.len(),
            item.name
        );
        hooks.wiping(&label, done, total);
        // Read it once more: it must still be exactly what went into the
        // vault (the address could now point at something else).
        let same = originals.reopen(item).and_then(|reader| {
            let mut hashing = HashingReader::new(reader);
            io::copy(&mut hashing, &mut io::sink()).map_err(AppError::of)?;
            Ok(hashing.finish() == (candidate.stamp.len, candidate.hash))
        });
        match same {
            Ok(true) => checked.push((&candidate.id, item)),
            Ok(false) => keep(&mut report, item, AppError::kind(Problem::OriginalChanged)),
            Err(e) => keep(&mut report, item, e),
        }
        done += candidate.stamp.len;
        hooks.wiping(&label, done, total);
    }
    // 2. One request for all of them (one system prompt for a gallery).
    let saved = checked
        .iter()
        .try_for_each(|(id, _)| session.check_saved(id));
    let mut checked: Vec<&ImportItem> = checked.into_iter().map(|(_, item)| item).collect();
    if let Err(e) = saved {
        let e = not_safe_to_delete(e);
        for item in checked.drain(..) {
            keep(&mut report, item, e.clone());
        }
    }
    if !checked.is_empty() {
        hooks.wiping("Deleting originals…", total, total);
        let mut results = originals.delete_all(&checked).into_iter();
        for item in checked {
            match results
                .next()
                .unwrap_or_else(|| Err(AppError::kind(Problem::DeleteNotAllowed)))
            {
                Ok(()) => {
                    report.deleted += 1;
                    report.deleted_files.push(item.name.clone());
                }
                Err(e) => keep(&mut report, item, e),
            }
        }
    }
    report.kept = items_total - report.deleted;
    report
}

/// Why the originals stay when the vault's files could not be confirmed.
fn not_safe_to_delete(e: AppError) -> AppError {
    let what = if e.code == Problem::VaultFileReplaced.code() {
        "replaced the vault's file"
    } else if e.code == Problem::NotSynced.code() {
        "removed a file of the vault"
    } else {
        return e;
    };
    AppError::with(
        Problem::VaultFileReplaced,
        format!(
            "Another program {what}, so the import may not be in the vault. The original was not \
             deleted."
        ),
    )
}

/// "1 file" / "3 files" (or "1 imported file" / "2 imported files") for the
/// messages the app shows after an import. A proper plural reads better
/// than "file(s)"; the page does the same for its own sentences
/// (ui/messages.js).
fn count_files(n: usize, word: &str) -> String {
    if n == 1 {
        format!("1 {word}")
    } else {
        format!("{n} {word}s")
    }
}

#[cfg(test)]
mod tests;
