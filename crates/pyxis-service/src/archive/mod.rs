//! Secure in-vault archive compression and extraction (`.zip`, `.7z`, `.rar`)
//! with password support.
//!
//! Security invariants:
//! - Pure Rust (`unsafe_code = "forbid"`).
//! - Zero plaintext temporary files on disk: vault entries stream directly via
//!   [`VaultEntryReader`]; extracted members stream straight into new vault
//!   entries via [`VaultEntryWriter`] (no staging copy, committed only once
//!   complete); archive output being created uses [`ArchiveScratch`]
//!   (`Zeroizing` RAM <= 32 MiB, ephemeral-key XChaCha20-Poly1305 encrypted
//!   scratch pages > 32 MiB).
//! - Passwords are held in `Zeroizing<String>`, never logged or stored.
//! - Hostile archive defenses: zip-slip / traversal rejection, symlink &
//!   special-node skipping, entry-count/depth/size/ratio/decoder-memory caps,
//!   and immediate cancellation on Cancel or vault Lock.

pub mod guard;
pub mod progress;
pub mod rar_codec;
pub mod reader;
pub mod scratch;
pub mod sevenz_codec;
pub mod sink;
pub mod zip_codec;

use self::guard::{
    ArchiveLimits, CopyAbort, ExtractBudget, clean_archive_filename, copy_bounded,
    sanitize_member_path,
};
use self::progress::ByteProgress;
use self::reader::VaultEntryReader;
use self::scratch::ArchiveScratch;
use self::sink::VaultEntryWriter;
use crate::errors::AppError;
use crate::files::{ItemRef, sources};
use crate::{AppService, Session, import, media, parse_id};
use pyxis_core::container::{EntryKind, ListedEntry};
use pyxis_core::ops::{self, Source};
use pyxis_core::store;
use pyxis_core::vault::{EntryId, clean_entry_path};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use zeroize::Zeroizing;

/// Maximum number of preview entry names returned by [`AppService::inspect_archive`].
pub const SAMPLE_NAME_LIMIT: usize = 200;

/// Supported archive formats inside the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArchiveFormat {
    Zip,
    #[serde(rename = "7z")]
    SevenZ,
    Rar,
}

impl ArchiveFormat {
    pub fn ext(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::SevenZ => "7z",
            Self::Rar => "rar",
        }
    }

    pub fn from_ext(ext: &str) -> Option<Self> {
        match ext.to_ascii_lowercase().as_str() {
            "zip" => Some(Self::Zip),
            "7z" => Some(Self::SevenZ),
            "rar" => Some(Self::Rar),
            _ => None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        let ext = media::extension(name)?;
        Self::from_ext(&ext)
    }

    /// Sniffs the format from the archive's leading magic bytes.
    pub fn from_magic(head: &[u8]) -> Option<Self> {
        if head.len() >= 4
            && (&head[..4] == b"PK\x03\x04"
                || &head[..4] == b"PK\x05\x06"
                || &head[..4] == b"PK\x07\x08")
        {
            return Some(Self::Zip);
        }
        if head.len() >= 6 && &head[..6] == b"7z\xBC\xAF\x27\x1C" {
            return Some(Self::SevenZ);
        }
        if head.len() >= 7
            && (&head[..7] == b"Rar!\x1A\x07\x00"
                || (head.len() >= 8 && &head[..8] == b"Rar!\x1A\x07\x01\x00"))
        {
            return Some(Self::Rar);
        }
        None
    }
}

/// Compression strength for creating archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompressionLevel {
    Store,
    Fast,
    #[default]
    Normal,
    Max,
}

/// How to handle an extracted file whose destination name already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ConflictMode {
    #[default]
    KeepBoth,
    Skip,
    Replace,
}

/// Metadata preview returned by [`AppService::inspect_archive`].
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveInspection {
    pub format: ArchiveFormat,
    pub encrypted: bool,
    pub header_encrypted: bool,
    pub entry_count: usize,
    pub total_uncompressed_bytes: u64,
    pub sample_names: Vec<String>,
    pub truncated_sample: bool,
}

/// One skipped or failed member reported in [`ExtractResult`].
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveIssue {
    pub name: String,
    pub reason: String,
}

/// Parameters for [`AppService::extract_archive`].
#[derive(Debug, Clone)]
pub struct ExtractRequest {
    pub entry_id: String,
    pub dest_folder: String,
    pub create_subfolder: bool,
    pub password: Option<Zeroizing<String>>,
    pub conflict_mode: ConflictMode,
    pub delete_archive: bool,
}

/// Outcome of [`AppService::extract_archive`].
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtractResult {
    pub format: ArchiveFormat,
    pub dest_folder: String,
    pub extracted_files: usize,
    pub created_folders: usize,
    pub skipped: Vec<ArchiveIssue>,
    pub failed: Vec<ArchiveIssue>,
    pub cancelled: bool,
    pub archive_deleted: bool,
}

/// Parameters for [`AppService::create_archive`].
#[derive(Debug, Clone)]
pub struct CreateArchiveRequest {
    pub items: Vec<ItemRef>,
    pub dest_folder: String,
    pub archive_name: String,
    pub format: ArchiveFormat,
    pub level: CompressionLevel,
    pub password: Option<Zeroizing<String>>,
    pub encrypt_headers: bool,
    pub delete_originals: bool,
}

/// Outcome of [`AppService::create_archive`].
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateArchiveResult {
    pub entry_id: String,
    pub name: String,
    pub format: ArchiveFormat,
    pub size: u64,
    pub files_archived: usize,
    pub folders_archived: usize,
    pub originals_deleted: usize,
    pub cancelled: bool,
}

/// One vault file or explicit empty folder collected for archive creation.
#[derive(Debug, Clone)]
pub struct SourceItem {
    pub archive_path: String,
    pub entry: Option<(EntryId, u64)>,
}

/// Shared extraction sink used by all three codecs.
pub struct ExtractContext {
    session: Arc<Session>,
    dest_root: String,
    conflict_mode: ConflictMode,
    budget: ExtractBudget,
    existing_files: HashMap<String, EntryId>,
    existing_folders: HashSet<String>,
    created_folders_set: HashSet<String>,
    pub extracted_files: usize,
    pub created_folders: usize,
    pub skipped: Vec<ArchiveIssue>,
    pub failed: Vec<ArchiveIssue>,
    total_items: usize,
    done_items: usize,
    progress: Arc<ByteProgress>,
}

impl ExtractContext {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        session: Arc<Session>,
        dest_root: String,
        conflict_mode: ConflictMode,
        limits: ArchiveLimits,
        progress: Arc<ByteProgress>,
        cancel: Arc<AtomicBool>,
    ) -> Result<Self, AppError> {
        let listed = session.container_list()?;
        let mut existing_files = HashMap::new();
        let mut existing_folders = HashSet::new();
        for e in listed {
            if let Some(folder) = folder_entry_path(&e) {
                if !folder.is_empty() {
                    record_folder_ancestors(folder, &mut existing_folders);
                }
            } else {
                let parent = ops::parent(&e.name);
                if !parent.is_empty() {
                    record_folder_ancestors(parent, &mut existing_folders);
                }
                existing_files.insert(e.name, e.id);
            }
        }
        let closed = Arc::clone(&session.closed);
        Ok(Self {
            session,
            dest_root,
            conflict_mode,
            budget: ExtractBudget {
                limits,
                total_extracted: 0,
                compressed_read: progress.counter(),
                cancel,
                closed,
            },
            existing_files,
            existing_folders,
            created_folders_set: HashSet::new(),
            extracted_files: 0,
            created_folders: 0,
            skipped: Vec::new(),
            failed: Vec::new(),
            total_items: 0,
            done_items: 0,
            progress,
        })
    }

    pub fn limits(&self) -> ArchiveLimits {
        self.budget.limits
    }

    pub fn compressed_read(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.budget.compressed_read)
    }

    pub fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.budget.cancel)
    }

    pub fn closed_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.budget.closed)
    }

    /// Progress itself is the archive bytes read (see [`ByteProgress`]);
    /// the label counts members.
    pub fn set_total_items(&mut self, total: usize) {
        self.total_items = total;
        self.progress.set_label(format!("Extracting (0/{total})…"));
    }

    pub fn advance_progress(&mut self) {
        self.done_items += 1;
        let total = self.total_items.max(self.done_items);
        self.progress
            .set_label_quietly(format!("Extracting ({}/{total})…", self.done_items));
        self.progress.tick();
    }

    pub fn check_active(&self) -> Result<(), AppError> {
        if self.budget.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        if self.budget.cancel.load(Ordering::SeqCst) {
            return Err(AppError::from("Cancelled."));
        }
        Ok(())
    }

    pub fn note_skipped(&mut self, raw_name: &str, reason: &str) {
        self.skipped.push(ArchiveIssue {
            name: raw_name.to_string(),
            reason: reason.to_string(),
        });
    }

    pub fn commit_dir(&mut self, raw_name: &str) -> Result<(), AppError> {
        self.check_active()?;
        let rel = match sanitize_member_path(raw_name, self.budget.limits.max_depth) {
            Ok(p) => p,
            Err(reason) => {
                self.note_skipped(raw_name, reason);
                return Ok(());
            }
        };
        let target = ops::join(&self.dest_root, &rel);
        if self.existing_files.contains_key(&target) {
            self.note_skipped(raw_name, "a file with that name already exists");
            return Ok(());
        }
        if self.existing_folders.contains(&target) || self.created_folders_set.contains(&target) {
            return Ok(());
        }
        let clean =
            clean_entry_path(&target).ok_or_else(|| AppError::from("Unsafe folder path."))?;
        match self.session.container_mkdir(&clean) {
            Ok(_) => {
                record_folder_ancestors(&clean, &mut self.existing_folders);
                self.created_folders_set.insert(clean);
                self.created_folders += 1;
                Ok(())
            }
            Err(err) => {
                if err.code == "vault-full" || err.code == "locked" {
                    return Err(err);
                }
                self.failed.push(ArchiveIssue {
                    name: raw_name.to_string(),
                    reason: err.message,
                });
                Ok(())
            }
        }
    }

    pub fn commit_reader(&mut self, raw_name: &str, reader: &mut dyn Read) -> Result<(), AppError> {
        let Some(mut sink) = self.begin_file(raw_name)? else {
            return Ok(());
        };
        let copied = copy_bounded(reader, &mut sink.writer, &mut self.budget);
        // A vault error while writing (full, locked, …) wins over how the
        // copy saw the failed write.
        if let Some(err) = sink.writer.take_error() {
            return Err(err);
        }
        match copied {
            Ok(_) => {}
            Err(CopyAbort::Locked) => return Err(AppError::locked()),
            Err(CopyAbort::Cancelled) => return Err(AppError::from("Cancelled.")),
            Err(
                abort @ (CopyAbort::MemberTooLarge
                | CopyAbort::TotalTooLarge
                | CopyAbort::CompressionBomb),
            ) => return Err(AppError::from(abort.message())),
            Err(CopyAbort::Io(e)) => {
                let msg = e.to_string();
                let lower = msg.to_ascii_lowercase();
                if lower.contains("password")
                    || lower.contains("decrypt")
                    || lower.contains("authentication")
                {
                    return Err(AppError::from("Wrong archive password."));
                }
                return Err(AppError::from(format!("Archive read failed: {msg}")));
            }
        }
        self.finish_file(sink)
    }

    /// Decides where a member goes and opens a pending vault entry for it.
    /// `None` when the member is skipped (unsafe path, name conflict): the
    /// reason is recorded. Nothing is visible in the vault until
    /// [`finish_file`](Self::finish_file); dropping the sink discards it.
    pub fn begin_file(&mut self, raw_name: &str) -> Result<Option<MemberSink>, AppError> {
        self.check_active()?;
        let rel = match sanitize_member_path(raw_name, self.budget.limits.max_depth) {
            Ok(p) => p,
            Err(reason) => {
                self.note_skipped(raw_name, reason);
                return Ok(None);
            }
        };
        let Some(target) = self.plan_file(raw_name, &rel)? else {
            return Ok(None);
        };
        match VaultEntryWriter::begin(
            Arc::clone(&self.session),
            &target.name,
            target.replace.as_ref(),
        ) {
            Ok(writer) => Ok(Some(MemberSink {
                raw_name: raw_name.to_string(),
                target,
                writer,
            })),
            Err(err) => self.soft_fail(raw_name, err).map(|()| None),
        }
    }

    /// Commits a member written through [`begin_file`](Self::begin_file).
    pub fn finish_file(&mut self, sink: MemberSink) -> Result<(), AppError> {
        self.check_active()?;
        let MemberSink {
            raw_name,
            target,
            writer,
        } = sink;
        let new_id = match writer.finish() {
            Ok(id) => id,
            Err(err) => return self.soft_fail(&raw_name, err),
        };
        let parent = ops::parent(&target.name);
        if !parent.is_empty() {
            record_folder_ancestors(parent, &mut self.existing_folders);
        }
        self.existing_files.insert(target.name, new_id);
        self.extracted_files += 1;
        Ok(())
    }

    /// A name taken by another write since the plan was made fails only
    /// this member; any other vault error stops the extraction.
    fn soft_fail(&mut self, raw_name: &str, err: AppError) -> Result<(), AppError> {
        if err.code == "already-exists" {
            self.failed.push(ArchiveIssue {
                name: raw_name.to_string(),
                reason: err.message,
            });
            Ok(())
        } else {
            Err(err)
        }
    }

    /// The vault name for member `rel_path` under the conflict mode, or
    /// `None` (recorded as skipped). "Replace" removes the old file only in
    /// the commit that adds the new one, so a failed member never loses it.
    fn plan_file(
        &mut self,
        raw_name: &str,
        rel_path: &str,
    ) -> Result<Option<FileTarget>, AppError> {
        let desired = ops::join(&self.dest_root, rel_path);
        let desired =
            clean_entry_path(&desired).ok_or_else(|| AppError::from("Unsafe file path."))?;

        // Refuse if a folder sits at the exact file path or a file blocks a parent folder.
        if self.existing_folders.contains(&desired) {
            self.note_skipped(raw_name, "a folder with that name already exists");
            return Ok(None);
        }
        let parent = ops::parent(&desired);
        if !parent.is_empty() && self.existing_files.contains_key(parent) {
            self.note_skipped(raw_name, "a file blocks this folder path");
            return Ok(None);
        }

        let Some(&existing_id) = self.existing_files.get(&desired) else {
            return Ok(Some(FileTarget {
                name: desired,
                replace: None,
            }));
        };
        Ok(match self.conflict_mode {
            ConflictMode::Skip => {
                self.note_skipped(raw_name, "already exists");
                None
            }
            ConflictMode::Replace => Some(FileTarget {
                name: desired,
                replace: Some(existing_id),
            }),
            ConflictMode::KeepBoth => Some(FileTarget {
                name: find_free_entry_name(&desired, &self.existing_files, &self.existing_folders),
                replace: None,
            }),
        })
    }
}

fn plural_files(n: usize) -> String {
    if n == 1 {
        "1 file".to_owned()
    } else {
        format!("{n} files")
    }
}

/// Where an extracted file goes, decided before any byte is written.
struct FileTarget {
    name: String,
    replace: Option<EntryId>,
}

/// One member being streamed into the vault. Dropping it unfinished
/// discards the member.
pub struct MemberSink {
    raw_name: String,
    target: FileTarget,
    pub writer: VaultEntryWriter,
}

pub(crate) fn folder_entry_path(e: &ListedEntry) -> Option<&str> {
    if e.kind == EntryKind::Folder {
        Some(e.name.as_str())
    } else if ops::is_folder_marker(&e.name) {
        Some(ops::parent(&e.name))
    } else {
        None
    }
}

pub(crate) fn record_folder_ancestors(folder: &str, set: &mut HashSet<String>) {
    let mut cur = folder;
    while !cur.is_empty() {
        set.insert(cur.to_string());
        cur = ops::parent(cur);
    }
}

fn find_free_entry_name(
    desired: &str,
    files: &HashMap<String, EntryId>,
    folders: &HashSet<String>,
) -> String {
    let parent = ops::parent(desired);
    let leaf = ops::leaf(desired);
    for n in 2..=100_000u32 {
        let candidate = ops::join(parent, &ops::with_number(leaf, n));
        if !files.contains_key(&candidate) && !folders.contains(&candidate) {
            return candidate;
        }
    }
    desired.to_string()
}

pub(crate) fn find_free_folder_name(
    parent: &str,
    stem: &str,
    files: &HashSet<String>,
    folders: &HashSet<String>,
) -> String {
    let base = ops::join(parent, stem);
    if !files.contains(&base) && !folders.contains(&base) {
        return base;
    }
    for n in 2..=100_000u32 {
        let candidate = ops::join(parent, &format!("{stem} ({n})"));
        if !files.contains(&candidate) && !folders.contains(&candidate) {
            return candidate;
        }
    }
    base
}

pub(crate) fn archive_stem(name: &str) -> String {
    let leaf = ops::leaf(name);
    let stem = match leaf.rfind('.') {
        Some(dot) if dot > 0 => &leaf[..dot],
        _ => leaf,
    };
    let clean = stem.trim();
    if clean.is_empty() || clean == "." || clean == ".." {
        "Extracted".to_string()
    } else {
        clean.to_string()
    }
}

fn detect_entry_format(
    session: &Session,
    id: &EntryId,
    name: &str,
) -> Result<ArchiveFormat, AppError> {
    let head = session.container_read_range(id, 0, 16)?;
    let by_magic = ArchiveFormat::from_magic(&head);
    let by_ext = ArchiveFormat::from_name(name);

    match (by_magic, by_ext) {
        (Some(m), Some(e)) if m == e => Ok(m),
        (Some(m), None) => Ok(m),
        (Some(m), Some(_)) => Ok(m),
        (None, Some(_)) => Err(AppError::from(
            "This file does not have a valid ZIP, 7z, or RAR archive header.",
        )),
        (None, None) => Err(AppError::from(
            "Unsupported archive format. Supported formats are ZIP, 7z, and RAR.",
        )),
    }
}

/// Collects vault files and explicit empty folders for archiving, stripping the
/// common parent prefix so archive member paths stay clean and relative.
fn collect_archive_sources(
    session: &Session,
    srcs: &[Source],
    max_entries: usize,
) -> Result<(Vec<SourceItem>, usize, usize), AppError> {
    let listed = session.container_list()?;
    let by_id: HashMap<EntryId, (String, u64, bool)> = listed
        .iter()
        .map(|e| {
            (
                e.id,
                (e.name.clone(), e.size, folder_entry_path(e).is_some()),
            )
        })
        .collect();

    let mut out = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut files_count = 0usize;
    let mut folders_count = 0usize;

    for src in srcs {
        match src {
            Source::Entry(id) => {
                let Some((name, size, is_folder)) = by_id.get(id) else {
                    return Err(AppError::from("Selected file no longer exists."));
                };
                if *is_folder {
                    continue;
                }
                let leaf = ops::leaf(name).to_string();
                let mut rel = leaf.clone();
                if seen_paths.contains(&rel) {
                    for n in 2..=100_000u32 {
                        let cand = ops::with_number(&leaf, n);
                        if !seen_paths.contains(&cand) {
                            rel = cand;
                            break;
                        }
                    }
                }
                seen_paths.insert(rel.clone());
                out.push(SourceItem {
                    archive_path: rel,
                    entry: Some((*id, *size)),
                });
                files_count += 1;
            }
            Source::Folder(folder_path) => {
                let prefix = format!("{folder_path}/");
                let root_leaf = ops::leaf(folder_path);
                let mut had_any_file = false;
                let mut explicit_empty_dirs: Vec<String> = Vec::new();

                for e in &listed {
                    if let Some(dir_path) = folder_entry_path(e) {
                        if let Some(sub) = dir_path.strip_prefix(&prefix) {
                            let rel = if sub.is_empty() {
                                root_leaf.to_string()
                            } else {
                                format!("{root_leaf}/{sub}")
                            };
                            explicit_empty_dirs.push(rel);
                        }
                        continue;
                    }
                    let Some(rest) = e.name.strip_prefix(&prefix) else {
                        continue;
                    };
                    had_any_file = true;
                    let rel = format!("{root_leaf}/{rest}");
                    if seen_paths.insert(rel.clone()) {
                        out.push(SourceItem {
                            archive_path: rel,
                            entry: Some((e.id, e.size)),
                        });
                        files_count += 1;
                    }
                    if out.len() > max_entries {
                        return Err(AppError::from(format!(
                            "Selection has too many items (maximum is {max_entries})."
                        )));
                    }
                }

                for dir_rel in explicit_empty_dirs {
                    let dir_prefix = format!("{dir_rel}/");
                    let has_child = seen_paths.iter().any(|p| p.starts_with(&dir_prefix));
                    if !has_child && seen_paths.insert(dir_rel.clone()) {
                        out.push(SourceItem {
                            archive_path: dir_rel,
                            entry: None,
                        });
                        folders_count += 1;
                    }
                }
                if !had_any_file && seen_paths.insert(root_leaf.to_string()) {
                    out.push(SourceItem {
                        archive_path: root_leaf.to_string(),
                        entry: None,
                    });
                    folders_count += 1;
                }
            }
        }
        if out.len() > max_entries {
            return Err(AppError::from(format!(
                "Selection has too many items (maximum is {max_entries})."
            )));
        }
    }

    if out.is_empty() {
        return Err(AppError::from("Nothing selected to compress."));
    }
    Ok((out, files_count, folders_count))
}

impl AppService {
    /// Directory where ephemeral encrypted archive scratch files spill if > 32 MiB.
    ///
    /// Routes through [`AppService::scratch_dir`] so pyxisOS strictly uses
    /// `/run/pyxis/scratch` with no fallback (`LAW-02.3`).
    pub(crate) fn archive_scratch_dir(&self) -> Result<PathBuf, AppError> {
        self.scratch_dir()
    }

    /// Inspects a vault archive (`.zip`, `.7z`, or `.rar`) without extracting it.
    pub fn inspect_archive(
        &self,
        entry_id: String,
        password: Option<Zeroizing<String>>,
    ) -> Result<ArchiveInspection, AppError> {
        self.inspect_archive_with_limits(entry_id, password, ArchiveLimits::default())
    }

    pub(crate) fn inspect_archive_with_limits(
        &self,
        entry_id: String,
        password: Option<Zeroizing<String>>,
        limits: ArchiveLimits,
    ) -> Result<ArchiveInspection, AppError> {
        let id = parse_id(&entry_id)?;
        let session = self.current_session().ok_or_else(AppError::locked)?;
        let (name, size) = session.container_meta(&id)?;
        let format = detect_entry_format(&session, &id, &name)?;

        let cancel = Arc::new(AtomicBool::new(false));
        let bytes_read = Arc::new(AtomicU64::new(0));
        let reader = VaultEntryReader::new(session.clone(), id, size, cancel, bytes_read);

        let inspect = AssertUnwindSafe(move || match format {
            ArchiveFormat::Zip => zip_codec::inspect(reader, limits),
            ArchiveFormat::SevenZ => {
                sevenz_codec::inspect(reader, password.as_deref().map(String::as_str), limits)
            }
            ArchiveFormat::Rar => {
                rar_codec::inspect(reader, password.as_deref().map(String::as_bytes), limits)
            }
        });
        session.or_unreachable(|| match catch_unwind(inspect) {
            Ok(inner) => inner,
            Err(_) => Err(AppError::from(
                "This archive appears damaged and could not be inspected safely.",
            )),
        })
    }

    /// Extracts a vault archive directly into the unlocked vault (zero plaintext on disk).
    pub fn extract_archive(&self, req: ExtractRequest) -> Result<ExtractResult, AppError> {
        self.extract_archive_with_limits(req, ArchiveLimits::default())
    }

    pub(crate) fn extract_archive_with_limits(
        &self,
        req: ExtractRequest,
        limits: ArchiveLimits,
    ) -> Result<ExtractResult, AppError> {
        self.ensure_not_rekeying()?;
        if !req.dest_folder.is_empty() {
            import::check_prefix(&req.dest_folder)?;
        }
        let id = parse_id(&req.entry_id)?;
        let session = self.current_session().ok_or_else(AppError::locked)?;
        session.require_mutable()?;
        let (name, size) = session.container_meta(&id)?;
        let format = detect_entry_format(&session, &id, &name)?;

        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let progress = ByteProgress::new(
            Arc::clone(&self.providers.events),
            "Extracting…".into(),
            Arc::new(AtomicU64::new(0)),
            size,
        );

        // Compute extraction root folder (optionally creating an auto-numbered subfolder).
        let dest_root = if req.create_subfolder {
            let listed = session.container_list()?;
            let mut files = HashSet::new();
            let mut folders = HashSet::new();
            for e in listed {
                if let Some(folder) = folder_entry_path(&e) {
                    record_folder_ancestors(folder, &mut folders);
                } else {
                    files.insert(e.name.clone());
                    record_folder_ancestors(ops::parent(&e.name), &mut folders);
                }
            }
            let stem = archive_stem(&name);
            let folder = find_free_folder_name(&req.dest_folder, &stem, &files, &folders);
            session.container_mkdir(&folder)?;
            folder
        } else {
            req.dest_folder.clone()
        };

        let reader = VaultEntryReader::new(
            Arc::clone(&session),
            id,
            size,
            Arc::clone(&cancel),
            progress.counter(),
        )
        .with_progress(Arc::clone(&progress));

        let mut ctx = ExtractContext::new(
            Arc::clone(&session),
            dest_root.clone(),
            req.conflict_mode,
            limits,
            Arc::clone(&progress),
            Arc::clone(&cancel),
        )?;

        let pw = req.password;
        let run = catch_unwind(AssertUnwindSafe(|| match format {
            ArchiveFormat::Zip => {
                zip_codec::extract(reader, pw.as_deref().map(String::as_bytes), &mut ctx)
            }
            ArchiveFormat::SevenZ => {
                sevenz_codec::extract(reader, pw.as_deref().map(String::as_str), &mut ctx)
            }
            ArchiveFormat::Rar => {
                rar_codec::extract(reader, pw.as_deref().map(String::as_bytes), &mut ctx)
            }
        }));

        // Clear progress bar on finish/cancel/error.
        progress.finish();
        self.emit_progress(String::new(), 0, 0);

        let outcome = match run {
            Ok(res) => res,
            Err(_) => Err(AppError::from(
                "This archive appears damaged and could not be extracted safely.",
            )),
        };

        let cancelled = match outcome {
            Ok(()) => false,
            Err(err) if err.message == "Cancelled." => true,
            Err(err) => return Err(err),
        };

        let mut archive_deleted = false;
        if req.delete_archive
            && !cancelled
            && ctx.failed.is_empty()
            && (ctx.extracted_files > 0 || ctx.created_folders > 0)
            && !session.closed.load(Ordering::SeqCst)
            && session.container_delete(&id).is_ok()
        {
            archive_deleted = true;
        }

        Ok(ExtractResult {
            format,
            dest_folder: dest_root,
            extracted_files: ctx.extracted_files,
            created_folders: ctx.created_folders,
            skipped: ctx.skipped,
            failed: ctx.failed,
            cancelled,
            archive_deleted,
        })
    }

    /// Creates a new `.zip`, `.7z`, or `.rar` archive directly inside the vault.
    pub fn create_archive(
        &self,
        req: CreateArchiveRequest,
    ) -> Result<CreateArchiveResult, AppError> {
        self.create_archive_with_limits(req, ArchiveLimits::default())
    }

    pub(crate) fn create_archive_with_limits(
        &self,
        req: CreateArchiveRequest,
        limits: ArchiveLimits,
    ) -> Result<CreateArchiveResult, AppError> {
        self.ensure_not_rekeying()?;
        if !req.dest_folder.is_empty() {
            import::check_prefix(&req.dest_folder)?;
        }
        let leaf_name =
            clean_archive_filename(&req.archive_name, req.format.ext()).map_err(AppError::from)?;
        let srcs = sources(&req.items)?;
        let session = self.current_session().ok_or_else(AppError::locked)?;
        session.require_mutable()?;

        let (source_items, files_archived, folders_archived) =
            collect_archive_sources(&session, &srcs, limits.max_entries)?;

        // Pick a non-clashing destination entry name inside `dest_folder`.
        let listed = session.container_list()?;
        let mut existing_files = HashMap::new();
        let mut existing_folders = HashSet::new();
        for e in listed {
            if let Some(folder) = folder_entry_path(&e) {
                record_folder_ancestors(folder, &mut existing_folders);
            } else {
                record_folder_ancestors(ops::parent(&e.name), &mut existing_folders);
                existing_files.insert(e.name, e.id);
            }
        }
        let desired = ops::join(&req.dest_folder, &leaf_name);
        let final_name =
            if existing_files.contains_key(&desired) || existing_folders.contains(&desired) {
                find_free_entry_name(&desired, &existing_files, &existing_folders)
            } else {
                desired
            };

        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let spill_dir = self.archive_scratch_dir()?;
        let mut scratch = ArchiveScratch::with_threshold(
            spill_dir,
            limits.max_create_bytes,
            limits.spill_threshold_bytes,
        )
        .with_create_dir(!self.is_pyxis_os());

        // Progress is the bytes read from the files being compressed (the
        // RAR writer reads them only after every file is listed, so a file
        // count would be full before any work is done).
        let source_bytes = source_items
            .iter()
            .filter_map(|item| item.entry.map(|(_, size)| size))
            .fold(0u64, u64::saturating_add);
        let label = format!("Compressing {}…", plural_files(source_items.len()));
        let progress = ByteProgress::new(
            Arc::clone(&self.providers.events),
            label.clone(),
            Arc::new(AtomicU64::new(0)),
            source_bytes,
        );
        progress.set_label(label);

        let pw = req.password;
        let run = catch_unwind(AssertUnwindSafe(|| match req.format {
            ArchiveFormat::Zip => zip_codec::create(
                &session,
                &source_items,
                req.level,
                pw.as_ref(),
                &cancel,
                &mut scratch,
                &progress,
            ),
            ArchiveFormat::SevenZ => sevenz_codec::create(
                &session,
                &source_items,
                req.level,
                pw.as_ref(),
                req.encrypt_headers,
                &cancel,
                &mut scratch,
                &progress,
            ),
            ArchiveFormat::Rar => rar_codec::create(
                &session,
                &source_items,
                req.level,
                pw.as_ref(),
                req.encrypt_headers,
                &cancel,
                &mut scratch,
                &progress,
            ),
        }));
        progress.finish();

        let outcome = match run {
            Ok(res) => res,
            Err(_) => {
                self.emit_progress(String::new(), 0, 0);
                return Err(AppError::from("Archive compression failed unexpectedly."));
            }
        };

        match outcome {
            Ok(()) => {}
            Err(err) if err.message == "Cancelled." => {
                self.emit_progress(String::new(), 0, 0);
                return Ok(CreateArchiveResult {
                    entry_id: String::new(),
                    name: final_name,
                    format: req.format,
                    size: 0,
                    files_archived: 0,
                    folders_archived: 0,
                    originals_deleted: 0,
                    cancelled: true,
                });
            }
            Err(err) => {
                self.emit_progress(String::new(), 0, 0);
                return Err(err);
            }
        }

        if session.closed.load(Ordering::SeqCst) {
            self.emit_progress(String::new(), 0, 0);
            return Err(AppError::locked());
        }
        if cancel.load(Ordering::SeqCst) {
            self.emit_progress(String::new(), 0, 0);
            return Ok(CreateArchiveResult {
                entry_id: String::new(),
                name: final_name,
                format: req.format,
                size: 0,
                files_archived: 0,
                folders_archived: 0,
                originals_deleted: 0,
                cancelled: true,
            });
        }

        // No byte count for this step: an open (moving) bar.
        self.emit_progress("Saving archive to vault…".into(), 0, 0);
        let archive_size = scratch.len();
        scratch
            .rewind_for_read()
            .map_err(|e| AppError::from(e.to_string()))?;
        let new_id = session.container_add_from_reader(&final_name, archive_size, &mut scratch)?;
        drop(scratch);

        // Only delete originals inside the vault AFTER the new archive is durably committed.
        let mut originals_deleted = 0usize;
        if req.delete_originals
            && !session.closed.load(Ordering::SeqCst)
            && let Ok(del) = self.fm_delete(req.items)
        {
            originals_deleted = del.deleted;
        }

        self.emit_progress(String::new(), 0, 0);

        Ok(CreateArchiveResult {
            entry_id: store::to_hex(&new_id),
            name: final_name,
            format: req.format,
            size: archive_size,
            files_archived,
            folders_archived,
            originals_deleted,
            cancelled: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::{HostProviders, StaticPathsProvider};
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    /// An unlocked service on a small container made with the cheap test
    /// KDF (no 19 MiB Argon2 run per test). The vault grows on demand.
    fn unlocked_service() -> (tempfile::TempDir, tempfile::TempDir, Arc<AppService>) {
        let cfg = tempfile::tempdir().unwrap();
        let vault = tempfile::tempdir().unwrap();
        let providers = HostProviders {
            paths: Arc::new(StaticPathsProvider {
                config_dir: Some(cfg.path().to_path_buf()),
                data_dir: Some(cfg.path().to_path_buf()),
            }),
            ..HostProviders::default()
        };
        let svc = AppService::new(providers);
        let (_h, key, lock, container) = pyxis_core::container::Container::create_for_tests(
            vault.path(),
            b"archive-test-pass",
            pyxis_core::vault::Algorithm::DEFAULT,
            4096,
            64,
        )
        .unwrap();
        let session = Arc::new(Session::new(
            vault.path().to_path_buf(),
            key,
            lock,
            container,
        ));
        *crate::guard(&svc.session) = Some(session);
        (cfg, vault, svc)
    }

    fn extract(svc: &AppService, entry_id: String, dest: &str) -> Result<ExtractResult, AppError> {
        svc.extract_archive(ExtractRequest {
            entry_id,
            dest_folder: dest.into(),
            create_subfolder: true,
            password: None,
            conflict_mode: ConflictMode::KeepBoth,
            delete_archive: true,
        })
    }

    fn tight_limits() -> ArchiveLimits {
        ArchiveLimits {
            ratio_check_min_bytes: 32 * 1024,
            max_expansion_ratio: 50,
            ..ArchiveLimits::default()
        }
    }

    fn sevenz_bytes(members: Vec<(sevenz_rust2::ArchiveEntry, Vec<u8>)>) -> Vec<u8> {
        let mut w = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        for (entry, data) in members {
            w.push_archive_entry(entry, Some(Cursor::new(data)))
                .unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn rar_bytes(members: Vec<(&str, Vec<u8>, Option<u32>)>) -> Vec<u8> {
        let mut b = rars::Builder::new(rars::ArchiveVersion::Rar50);
        for (name, data, mode) in members {
            b.add_bytes(name.as_bytes().to_vec(), data, None, mode)
                .unwrap();
        }
        let mut out = Cursor::new(Vec::new());
        b.write_to(&mut out, &rars::WriterResources::new(256 << 20), None)
            .unwrap();
        out.into_inner()
    }

    #[derive(Default)]
    struct RecordProgress(std::sync::Mutex<Vec<crate::Progress>>);

    impl crate::providers::EventSink for RecordProgress {
        fn progress(&self, progress: crate::Progress) {
            self.0.lock().unwrap().push(progress);
        }
    }

    /// Extraction progress counts bytes of the archive read, never members:
    /// the UI shows sizes and a speed for it ("2 B of 3 B · 1 B/s" when it
    /// counted members).
    #[test]
    fn extraction_progress_is_archive_bytes() {
        let cfg = tempfile::tempdir().unwrap();
        let vault = tempfile::tempdir().unwrap();
        let events = Arc::new(RecordProgress::default());
        let providers = HostProviders {
            paths: Arc::new(StaticPathsProvider {
                config_dir: Some(cfg.path().to_path_buf()),
                data_dir: Some(cfg.path().to_path_buf()),
            }),
            events: events.clone(),
            ..HostProviders::default()
        };
        let svc = AppService::new(providers);
        let (_h, key, lock, container) = pyxis_core::container::Container::create_for_tests(
            vault.path(),
            b"archive-test-pass",
            pyxis_core::vault::Algorithm::DEFAULT,
            4096,
            64,
        )
        .unwrap();
        let session = Arc::new(Session::new(
            vault.path().to_path_buf(),
            key,
            lock,
            container,
        ));
        session.set_auto_grow(true);
        *crate::guard(&svc.session) = Some(session);
        let zip = zip_bytes(&[
            ("a.bin", &patterned(200 * 1024, 1)),
            ("b.bin", &patterned(200 * 1024, 2)),
        ]);
        let archive_len = zip.len() as u64;
        let id = add_bytes(&svc, "two.zip", &zip);
        events.0.lock().unwrap().clear();

        let res = extract(&svc, id, "Out").unwrap();
        assert_eq!(res.extracted_files, 2);

        let sent = events.0.lock().unwrap().clone();
        let (last, updates) = sent.split_last().expect("progress was reported");
        assert!(
            last.label.is_empty() && last.total == 0,
            "ends by hiding the bar"
        );
        assert!(!updates.is_empty());
        let mut saw_counted = false;
        for p in updates {
            assert_eq!(p.unit, crate::ProgressUnit::Bytes, "{}", p.label);
            assert_eq!(p.total, archive_len, "{}", p.label);
            assert!(p.done <= p.total);
            if p.label.starts_with("Extracting (") {
                saw_counted = true;
            } else {
                // Before the codec finishes scanning the central directory, a
                // slow reader tick can report the initial "Extracting…" label.
                assert!(!saw_counted && p.label == "Extracting…", "{}", p.label);
            }
        }
        assert!(saw_counted, "expected counted extraction progress updates");
    }

    /// A solid RAR5 that uses its whole dictionary needs the decoder to
    /// hold about two windows at once. With the decoder capped at the
    /// dictionary limit itself, WinRAR's default 32 MiB dictionary failed on
    /// Android ("codec workspace limit exceeded"); a dictionary up to the
    /// limit must extract.
    #[test]
    fn rar_with_a_dictionary_at_the_limit_extracts() {
        let (_cfg, _vault, svc) = unlocked_service();
        svc.current_session().unwrap().set_auto_grow(true);
        let dict: u64 = 8 * 1024 * 1024;
        let mut seed: u64 = 11;
        let member: Vec<u8> = (0..(dict as usize) * 5 / 4)
            .map(|i| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                if i % 1024 < 256 {
                    (seed >> 56) as u8
                } else {
                    b'a' + ((i / 1024) % 7) as u8
                }
            })
            .collect();
        let mut b = rars::Builder::new(rars::ArchiveVersion::Rar50)
            .dictionary_size(Some(dict))
            .solid(true)
            .compression_level(Some(1));
        for name in ["one.bin", "two.bin"] {
            b.add_bytes(name.as_bytes().to_vec(), member.clone(), None, None)
                .unwrap();
        }
        let mut out = Cursor::new(Vec::new());
        b.write_to(&mut out, &rars::WriterResources::new(256 << 20), None)
            .unwrap();
        let archive = add_bytes(&svc, "solid.rar", &out.into_inner());
        let limits = ArchiveLimits {
            max_decoder_mem_kib: (dict / 1024) as usize,
            ..ArchiveLimits::default()
        };
        let res = svc
            .extract_archive_with_limits(
                ExtractRequest {
                    entry_id: archive,
                    dest_folder: "Out".into(),
                    create_subfolder: false,
                    password: None,
                    conflict_mode: ConflictMode::KeepBoth,
                    delete_archive: false,
                },
                limits,
            )
            .unwrap();
        assert_eq!(res.extracted_files, 2);
        assert_eq!(read_by_name(&svc, "Out/two.bin"), member);
    }

    /// A 7z archive with an LZMA2 dictionary right at the configured cap must
    /// extract (previously `lzma2_get_memory_usage` added 104 KiB of decoder
    /// overhead and tripped `MaxMemLimited`, breaking 7-Zip Ultra's 64 MiB
    /// dictionary on Android and 256 MiB on desktop), and a dictionary above
    /// the cap must return a plain-language error instead of raw `MaxMemLimited`.
    #[test]
    fn sevenz_with_a_dictionary_at_the_limit_extracts_and_over_limit_is_plain() {
        let (_cfg, _vault, svc) = unlocked_service();
        svc.current_session().unwrap().set_auto_grow(true);
        let dict: u32 = 4 * 1024 * 1024;
        let payload = b"sevenz dictionary boundary payload 0123456789".repeat(256);

        let mut w = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        let mut lzma = sevenz_rust2::encoder_options::Lzma2Options::from_level(1);
        lzma.set_dictionary_size(dict);
        w.set_content_methods(vec![lzma.into()]);
        w.push_archive_entry(
            sevenz_rust2::ArchiveEntry::new_file("data.bin"),
            Some(Cursor::new(payload.clone())),
        )
        .unwrap();
        let raw = w.finish().unwrap().into_inner();
        let archive = add_bytes(&svc, "dict4m.7z", &raw);

        // Exactly at the dictionary cap: extracts cleanly.
        let at_limit = ArchiveLimits {
            max_sevenz_decoder_mem_kib: (dict / 1024) as usize,
            ..ArchiveLimits::default()
        };
        let res = svc
            .extract_archive_with_limits(
                ExtractRequest {
                    entry_id: archive.clone(),
                    dest_folder: "Out".into(),
                    create_subfolder: false,
                    password: None,
                    conflict_mode: ConflictMode::KeepBoth,
                    delete_archive: false,
                },
                at_limit,
            )
            .unwrap();
        assert_eq!(res.extracted_files, 1);
        assert_eq!(read_by_name(&svc, "Out/data.bin"), payload);

        // Above the dictionary cap: refused cleanly with sizes, never raw `MaxMemLimited`.
        let too_tight = ArchiveLimits {
            max_sevenz_decoder_mem_kib: 1024,
            ..ArchiveLimits::default()
        };
        let err = svc
            .extract_archive_with_limits(
                ExtractRequest {
                    entry_id: archive,
                    dest_folder: "Out2".into(),
                    create_subfolder: false,
                    password: None,
                    conflict_mode: ConflictMode::KeepBoth,
                    delete_archive: false,
                },
                too_tight,
            )
            .unwrap_err();
        assert!(!err.message.contains("MaxMemLimited"), "{}", err.message);
        assert!(
            err.message.contains("4.1 MiB") || err.message.contains("4 MiB"),
            "{}",
            err.message
        );
        assert!(err.message.contains("1 MiB"), "{}", err.message);
    }

    fn add_bytes(svc: &AppService, name: &str, data: &[u8]) -> String {
        let s = svc.current_session().unwrap();
        let mut cursor = Cursor::new(data);
        let id = s
            .container_add_from_reader(name, data.len() as u64, &mut cursor)
            .unwrap();
        store::to_hex(&id)
    }

    fn read_by_name(svc: &AppService, name: &str) -> Vec<u8> {
        let s = svc.current_session().unwrap();
        let entry = s
            .container_list()
            .unwrap()
            .into_iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("missing vault entry {name}"));
        // Move the decrypted Vec out of its wipe-on-drop wrapper; the
        // (then empty) wrapper is wiped on drop.
        let mut wrapped = s.container_read(&entry.id).unwrap();
        std::mem::take(&mut *wrapped)
    }

    #[test]
    fn round_trip_zip_7z_and_rar_plain_and_password_encrypted() {
        let (_cfg, _vault, svc) = unlocked_service();
        let hello = b"Hello from Pyxis encrypted vault! \xF0\x9F\x94\x90".repeat(200);
        let nested = b"Nested subfolder payload bytes 0123456789".repeat(120);
        let empty = b"";

        let id1 = add_bytes(&svc, "notes.txt", &hello);
        let _id2 = add_bytes(&svc, "Trip/day1/journal.txt", &nested);
        let id3 = add_bytes(&svc, "empty.bin", empty);

        let items = vec![
            ItemRef::Entry { id: id1 },
            ItemRef::Folder {
                path: "Trip".into(),
            },
            ItemRef::Entry { id: id3 },
        ];

        for (format, pw) in [
            (ArchiveFormat::Zip, None),
            (ArchiveFormat::Zip, Some("zip-secret-pass!")),
            (ArchiveFormat::SevenZ, None),
            (ArchiveFormat::SevenZ, Some("7z-secret-pass!")),
            (ArchiveFormat::Rar, None),
            (ArchiveFormat::Rar, Some("rar-secret-pass!")),
        ] {
            let label = format!(
                "bundle_{}_{}",
                format.ext(),
                if pw.is_some() { "enc" } else { "plain" }
            );
            let created = svc
                .create_archive(CreateArchiveRequest {
                    items: items.clone(),
                    dest_folder: String::new(),
                    archive_name: label.clone(),
                    format,
                    level: CompressionLevel::Fast,
                    password: pw.map(|p| Zeroizing::new(p.to_string())),
                    encrypt_headers: true,
                    delete_originals: false,
                })
                .unwrap();

            assert!(!created.cancelled);
            assert_eq!(created.format, format);
            assert_eq!(created.files_archived, 3);
            assert!(created.size > 0);
            assert!(created.name.ends_with(&format!(".{}", format.ext())));

            // Inspect without password first.
            let insp = svc.inspect_archive(created.entry_id.clone(), None).unwrap();
            assert_eq!(insp.format, format);
            if pw.is_some() {
                assert!(insp.encrypted, "{label} should report encrypted");
                if format != ArchiveFormat::Zip {
                    assert!(
                        insp.header_encrypted,
                        "{label} should encrypt headers for {:?}",
                        format
                    );
                }
                // Wrong password must fail cleanly.
                let wrong = svc.extract_archive(ExtractRequest {
                    entry_id: created.entry_id.clone(),
                    dest_folder: "WrongOut".into(),
                    create_subfolder: true,
                    password: Some(Zeroizing::new("definitely-wrong-pw".into())),
                    conflict_mode: ConflictMode::KeepBoth,
                    delete_archive: false,
                });
                assert!(wrong.is_err(), "{label} accepted wrong password!");
            } else {
                assert!(!insp.encrypted);
                assert_eq!(insp.entry_count, 3);
            }

            // Extract with the right password into a clean folder.
            let out_parent = format!("Out_{label}");
            let extracted = svc
                .extract_archive(ExtractRequest {
                    entry_id: created.entry_id.clone(),
                    dest_folder: out_parent.clone(),
                    create_subfolder: true,
                    password: pw.map(|p| Zeroizing::new(p.to_string())),
                    conflict_mode: ConflictMode::KeepBoth,
                    delete_archive: false,
                })
                .unwrap();

            assert!(!extracted.cancelled);
            assert!(
                extracted.skipped.is_empty(),
                "{label} skipped: {:?}",
                extracted.skipped
            );
            assert!(
                extracted.failed.is_empty(),
                "{label} failed: {:?}",
                extracted.failed
            );
            assert_eq!(extracted.extracted_files, 3, "{label}");

            let root = &extracted.dest_folder;
            assert_eq!(read_by_name(&svc, &format!("{root}/notes.txt")), hello);
            assert_eq!(
                read_by_name(&svc, &format!("{root}/Trip/day1/journal.txt")),
                nested
            );
            assert_eq!(read_by_name(&svc, &format!("{root}/empty.bin")), empty);
        }
    }

    #[test]
    fn zip_slip_symlink_and_bomb_are_blocked() {
        let (_cfg, _vault, svc) = unlocked_service();

        // Craft a malicious ZIP with traversal, symlink, and one valid file.
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zw.start_file("../escape.txt", opts).unwrap();
            zw.write_all(b"evil").unwrap();
            zw.start_file("C:\\Windows\\evil.dll", opts).unwrap();
            zw.write_all(b"evil2").unwrap();
            zw.add_symlink("link.txt", "/etc/passwd", opts).unwrap();
            zw.start_file("safe/good.txt", opts).unwrap();
            zw.write_all(b"harmless").unwrap();
            zw.finish().unwrap();
        }
        let zip_id = add_bytes(&svc, "hostile.zip", buf.get_ref());
        let res = svc
            .extract_archive(ExtractRequest {
                entry_id: zip_id,
                dest_folder: "Quarantine".into(),
                create_subfolder: true,
                password: None,
                conflict_mode: ConflictMode::KeepBoth,
                delete_archive: false,
            })
            .unwrap();
        assert_eq!(res.extracted_files, 1);
        assert_eq!(res.skipped.len(), 3);
        assert_eq!(
            read_by_name(&svc, &format!("{}/safe/good.txt", res.dest_folder)),
            b"harmless"
        );

        // Craft a tiny high-ratio zero-filled ZIP bomb (256 KiB of zeros -> ~300 bytes).
        let mut bomb = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut bomb);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("bomb.bin", opts).unwrap();
            zw.write_all(&vec![0u8; 512 * 1024]).unwrap();
            zw.finish().unwrap();
        }
        let bomb_id = add_bytes(&svc, "bomb.zip", bomb.get_ref());
        let tight = ArchiveLimits {
            ratio_check_min_bytes: 32 * 1024,
            max_expansion_ratio: 50,
            ..ArchiveLimits::default()
        };
        let err = svc
            .extract_archive_with_limits(
                ExtractRequest {
                    entry_id: bomb_id,
                    dest_folder: "BombOut".into(),
                    create_subfolder: true,
                    password: None,
                    conflict_mode: ConflictMode::KeepBoth,
                    delete_archive: false,
                },
                tight,
            )
            .unwrap_err();
        assert!(
            err.message.to_ascii_lowercase().contains("bomb")
                || err.message.to_ascii_lowercase().contains("ratio"),
            "unexpected error: {}",
            err.message
        );
    }

    #[test]
    fn delete_originals_and_delete_archive_work_only_after_commit() {
        let (_cfg, _vault, svc) = unlocked_service();
        let id = add_bytes(&svc, "secret.txt", b"delete-after-pack-me");

        let created = svc
            .create_archive(CreateArchiveRequest {
                items: vec![ItemRef::Entry { id }],
                dest_folder: String::new(),
                archive_name: "packed".into(),
                format: ArchiveFormat::SevenZ,
                level: CompressionLevel::Fast,
                password: Some(Zeroizing::new("pw123456".into())),
                encrypt_headers: true,
                delete_originals: true,
            })
            .unwrap();
        assert_eq!(created.originals_deleted, 1);

        let s = svc.current_session().unwrap();
        assert!(
            s.container_list()
                .unwrap()
                .iter()
                .all(|e| e.name != "secret.txt")
        );

        let extracted = svc
            .extract_archive(ExtractRequest {
                entry_id: created.entry_id,
                dest_folder: String::new(),
                create_subfolder: false,
                password: Some(Zeroizing::new("pw123456".into())),
                conflict_mode: ConflictMode::KeepBoth,
                delete_archive: true,
            })
            .unwrap();
        assert!(extracted.archive_deleted);
        assert_eq!(read_by_name(&svc, "secret.txt"), b"delete-after-pack-me");
        assert!(
            s.container_list()
                .unwrap()
                .iter()
                .all(|e| e.name != "packed.7z")
        );
    }

    #[test]
    fn hostile_7z_members_are_skipped_and_bombs_and_entry_caps_stop() {
        let (_cfg, _vault, svc) = unlocked_service();
        let mut link = sevenz_rust2::ArchiveEntry::new_file("link.txt");
        link.has_windows_attributes = true;
        link.windows_attributes = 0x8000 | (0o120777 << 16);
        let mut fifo = sevenz_rust2::ArchiveEntry::new_file("pipe");
        fifo.has_windows_attributes = true;
        fifo.windows_attributes = 0x8000 | (0o010644 << 16);
        let hostile = sevenz_bytes(vec![
            (
                sevenz_rust2::ArchiveEntry::new_file("../escape.txt"),
                b"evil".to_vec(),
            ),
            (
                sevenz_rust2::ArchiveEntry::new_file("a\\..\\..\\up.txt"),
                b"evil".to_vec(),
            ),
            (
                sevenz_rust2::ArchiveEntry::new_file("bidi\u{202E}gpj.exe"),
                b"evil".to_vec(),
            ),
            (link, b"/etc/passwd".to_vec()),
            (fifo, Vec::new()),
            (
                sevenz_rust2::ArchiveEntry::new_file("safe/good.txt"),
                b"harmless".to_vec(),
            ),
        ]);
        let id = add_bytes(&svc, "hostile.7z", &hostile);
        let res = extract(&svc, id.clone(), "Quarantine").unwrap();
        assert_eq!(res.extracted_files, 1, "{res:?}");
        assert_eq!(res.skipped.len(), 5, "{:?}", res.skipped);
        assert_eq!(
            read_by_name(&svc, &format!("{}/safe/good.txt", res.dest_folder)),
            b"harmless"
        );
        // Nothing landed outside the extraction folder.
        let names: Vec<String> = svc
            .current_session()
            .unwrap()
            .container_list()
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(
            names
                .iter()
                .all(|n| n == "hostile.7z" || n.starts_with(&res.dest_folder)),
            "{names:?}"
        );

        // Entry-count cap.
        let three = sevenz_bytes(
            (0..3)
                .map(|i| {
                    (
                        sevenz_rust2::ArchiveEntry::new_file(&format!("f{i}")),
                        vec![1u8],
                    )
                })
                .collect(),
        );
        let id = add_bytes(&svc, "three.7z", &three);
        let few = ArchiveLimits {
            max_entries: 2,
            ..ArchiveLimits::default()
        };
        let err = svc
            .extract_archive_with_limits(
                ExtractRequest {
                    entry_id: id.clone(),
                    dest_folder: "Few".into(),
                    create_subfolder: true,
                    password: None,
                    conflict_mode: ConflictMode::KeepBoth,
                    delete_archive: true,
                },
                few,
            )
            .unwrap_err();
        assert!(err.message.contains("too many entries"), "{}", err.message);
        assert!(svc.inspect_archive_with_limits(id, None, few).is_err());

        // A high-ratio LZMA2 bomb.
        let bomb = sevenz_bytes(vec![(
            sevenz_rust2::ArchiveEntry::new_file("bomb.bin"),
            vec![0u8; 512 * 1024],
        )]);
        let id = add_bytes(&svc, "bomb.7z", &bomb);
        let err = svc
            .extract_archive_with_limits(
                ExtractRequest {
                    entry_id: id.clone(),
                    dest_folder: "BombOut".into(),
                    create_subfolder: true,
                    password: None,
                    conflict_mode: ConflictMode::KeepBoth,
                    delete_archive: true,
                },
                tight_limits(),
            )
            .unwrap_err();
        assert!(err.message.contains("bomb"), "{}", err.message);
        // The archive is never deleted after a failed extraction.
        let s = svc.current_session().unwrap();
        assert!(
            s.container_list()
                .unwrap()
                .iter()
                .any(|e| e.name == "bomb.7z")
        );
    }

    #[test]
    fn hostile_rar_members_are_skipped_and_bombs_stop() {
        let (_cfg, _vault, svc) = unlocked_service();
        // `rars` refuses to WRITE traversal names, so traversal is covered by
        // `sanitize_member_path` (shared by all codecs) and the 7z/ZIP tests;
        // here: Unix symlink and FIFO members next to a normal file.
        let hostile = rar_bytes(vec![
            ("link.txt", b"/etc/passwd".to_vec(), Some(0o120777)),
            ("pipe", Vec::new(), Some(0o010644)),
            ("safe/good.txt", b"harmless".to_vec(), Some(0o100644)),
        ]);
        let id = add_bytes(&svc, "hostile.rar", &hostile);
        let res = extract(&svc, id, "Quarantine").unwrap();
        assert_eq!(res.extracted_files, 1, "{res:?}");
        assert_eq!(res.skipped.len(), 2, "{:?}", res.skipped);
        assert_eq!(
            read_by_name(&svc, &format!("{}/safe/good.txt", res.dest_folder)),
            b"harmless"
        );

        let bomb = rar_bytes(vec![("bomb.bin", vec![0u8; 512 * 1024], None)]);
        let id = add_bytes(&svc, "bomb.rar", &bomb);
        let err = svc
            .extract_archive_with_limits(
                ExtractRequest {
                    entry_id: id,
                    dest_folder: "BombOut".into(),
                    create_subfolder: true,
                    password: None,
                    conflict_mode: ConflictMode::KeepBoth,
                    delete_archive: true,
                },
                tight_limits(),
            )
            .unwrap_err();
        let lower = err.message.to_ascii_lowercase();
        assert!(
            lower.contains("bomb") || lower.contains("ratio"),
            "{}",
            err.message
        );
        let s = svc.current_session().unwrap();
        assert!(
            s.container_list()
                .unwrap()
                .iter()
                .all(|e| e.name != "bomb.bin")
        );
    }

    #[test]
    fn oversized_rar_member_is_reported_with_sizes_not_as_a_bomb() {
        let (_cfg, _vault, svc) = unlocked_service();
        // Incompressible bytes: an honest big file, not a bomb.
        let mut data = vec![0u8; 150 * 1024];
        let mut x: u32 = 0x1234_5678;
        for b in data.iter_mut() {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = x as u8;
        }
        let big = rar_bytes(vec![("movie.mp4", data, None)]);
        let id = add_bytes(&svc, "big.rar", &big);
        let limits = ArchiveLimits {
            max_member_bytes: 64 * 1024,
            ..ArchiveLimits::default()
        };
        let err = svc
            .extract_archive_with_limits(
                ExtractRequest {
                    entry_id: id,
                    dest_folder: "Out".into(),
                    create_subfolder: true,
                    password: None,
                    conflict_mode: ConflictMode::KeepBoth,
                    delete_archive: false,
                },
                limits,
            )
            .unwrap_err();
        let lower = err.message.to_ascii_lowercase();
        assert!(!lower.contains("bomb"), "{}", err.message);
        assert!(err.message.contains("150 KiB"), "{}", err.message);
        assert!(err.message.contains("64 KiB"), "{}", err.message);
    }

    #[test]
    fn spoofed_headers_read_only_vaults_and_nothing_extracted_keep_the_archive() {
        let (_cfg, _vault, svc) = unlocked_service();
        // Not an archive at all, whatever the name says.
        let fake = add_bytes(&svc, "fake.zip", b"<html><script>alert(1)</script></html>");
        let err = extract(&svc, fake.clone(), "Out").unwrap_err();
        assert!(
            err.message.contains("valid ZIP, 7z, or RAR"),
            "{}",
            err.message
        );
        assert!(svc.inspect_archive(fake, None).is_err());
        let unknown = add_bytes(&svc, "notes.txt", b"plain text");
        assert!(extract(&svc, unknown, "Out").is_err());

        // A real 7z renamed .zip is opened by its magic bytes, not its name.
        let real = sevenz_bytes(vec![(
            sevenz_rust2::ArchiveEntry::new_file("inside.txt"),
            b"ok".to_vec(),
        )]);
        let renamed = add_bytes(&svc, "renamed.zip", &real);
        assert_eq!(
            svc.inspect_archive(renamed, None).unwrap().format,
            ArchiveFormat::SevenZ
        );

        // Only hostile members: nothing extracted, so delete_archive keeps it.
        let only_bad = sevenz_bytes(vec![(
            sevenz_rust2::ArchiveEntry::new_file("../escape.txt"),
            b"evil".to_vec(),
        )]);
        let id = add_bytes(&svc, "only_bad.7z", &only_bad);
        let res = extract(&svc, id, "Nothing").unwrap();
        assert_eq!(res.extracted_files, 0);
        assert!(!res.archive_deleted);

        // Bad destination folders are refused before anything happens.
        let id = add_bytes(&svc, "again.7z", &real);
        for bad in ["../up", "/abs", "a//b"] {
            assert!(extract(&svc, id.clone(), bad).is_err(), "{bad}");
        }

        // Locked: everything refused.
        svc.lock();
        assert_eq!(extract(&svc, id, "Out").unwrap_err().code, "vault-locked");
    }

    #[test]
    fn pyxis_os_archive_uses_pyxis_scratch_and_fails_closed_when_missing() {
        let cfg = tempfile::tempdir().unwrap();
        let vault = tempfile::tempdir().unwrap();
        let providers = HostProviders {
            paths: Arc::new(StaticPathsProvider {
                config_dir: Some(cfg.path().to_path_buf()),
                data_dir: Some(cfg.path().to_path_buf()),
            }),
            ..HostProviders::default()
        };

        // Default pyxisOS scratch path without override resolves to /run/pyxis/scratch.
        let default_pyxis_svc = AppService::new_with_pyxis_os(providers.clone(), true, None);
        if std::fs::symlink_metadata(crate::platform::PYXIS_OS_SCRATCH_DIR).is_err() {
            let err = default_pyxis_svc.scratch_dir().unwrap_err();
            assert!(
                err.message.contains(crate::platform::PYXIS_OS_SCRATCH_DIR),
                "unexpected error: {}",
                err.message
            );
        } else {
            assert_eq!(
                default_pyxis_svc.scratch_dir().unwrap(),
                PathBuf::from(crate::platform::PYXIS_OS_SCRATCH_DIR)
            );
        }

        // Missing pyxisOS scratch dir: archive creation fails closed without falling back
        // to app_data_dir()/scratch.
        let missing = cfg.path().join("missing-pyxis-scratch");
        let svc_missing = AppService::new_with_pyxis_os(providers.clone(), true, Some(missing));
        let (_h, key, lock, container) = pyxis_core::container::Container::create_for_tests(
            vault.path(),
            b"archive-pyxisos-pass",
            pyxis_core::vault::Algorithm::DEFAULT,
            4096,
            64,
        )
        .unwrap();
        let session = Arc::new(Session::new(
            vault.path().to_path_buf(),
            key,
            lock,
            container,
        ));
        *crate::guard(&svc_missing.session) = Some(Arc::clone(&session));
        let file_id = add_bytes(&svc_missing, "note.txt", &[b'X'; 512]);
        let req = CreateArchiveRequest {
            items: vec![ItemRef::Entry {
                id: file_id.clone(),
            }],
            dest_folder: String::new(),
            archive_name: "pack".into(),
            format: ArchiveFormat::Zip,
            level: CompressionLevel::Normal,
            password: None,
            encrypt_headers: false,
            delete_originals: false,
        };
        assert!(svc_missing.create_archive(req).is_err());
        assert!(
            !cfg.path().join("scratch").exists(),
            "pyxisOS must never fall back to app_data_dir/scratch"
        );

        // Present pyxisOS scratch dir: spilling succeeds inside that directory and never
        // touches app_data_dir/scratch.
        let real_scratch = tempfile::tempdir().unwrap();
        let svc_ok =
            AppService::new_with_pyxis_os(providers, true, Some(real_scratch.path().to_path_buf()));
        *crate::guard(&svc_ok.session) = Some(session);
        assert_eq!(svc_ok.scratch_dir().unwrap(), real_scratch.path());
        let limits = ArchiveLimits {
            spill_threshold_bytes: 64,
            ..ArchiveLimits::default()
        };
        let created = svc_ok
            .create_archive_with_limits(
                CreateArchiveRequest {
                    items: vec![ItemRef::Entry { id: file_id }],
                    dest_folder: String::new(),
                    archive_name: "pack".into(),
                    format: ArchiveFormat::Zip,
                    level: CompressionLevel::Store,
                    password: None,
                    encrypt_headers: false,
                    delete_originals: false,
                },
                limits,
            )
            .unwrap();
        assert_eq!(created.files_archived, 1);
        assert!(
            !cfg.path().join("scratch").exists(),
            "pyxisOS must never create app_data_dir/scratch"
        );
        // Spill file was cleaned up on drop.
        assert_eq!(std::fs::read_dir(real_scratch.path()).unwrap().count(), 0);

        // With create_dir = false, ArchiveScratch refuses to create a missing dir on spill.
        let vanished = cfg.path().join("vanished-scratch");
        let mut scratch = ArchiveScratch::with_threshold(vanished.clone(), 1024 * 1024, 32)
            .with_create_dir(false);
        assert!(scratch.write_all(&[0xAB; 128]).is_err());
        assert!(!vanished.exists());
    }

    fn zip_bytes(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            for (name, data) in members {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        buf.into_inner()
    }

    fn archive_of(format: ArchiveFormat, name: &str, data: &[u8]) -> Vec<u8> {
        match format {
            ArchiveFormat::Zip => zip_bytes(&[(name, data)]),
            ArchiveFormat::SevenZ => sevenz_bytes(vec![(
                sevenz_rust2::ArchiveEntry::new_file(name),
                data.to_vec(),
            )]),
            ArchiveFormat::Rar => rar_bytes(vec![(name, data.to_vec(), None)]),
        }
    }

    fn patterned(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed) ^ (i >> 9) as u8)
            .collect()
    }

    fn names(svc: &AppService) -> Vec<String> {
        let s = svc.current_session().unwrap();
        let mut v: Vec<String> = s
            .container_list()
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        v.sort();
        v
    }

    fn extract_into(
        svc: &AppService,
        entry_id: &str,
        dest: &str,
        mode: ConflictMode,
        limits: ArchiveLimits,
    ) -> Result<ExtractResult, AppError> {
        svc.extract_archive_with_limits(
            ExtractRequest {
                entry_id: entry_id.to_string(),
                dest_folder: dest.into(),
                create_subfolder: false,
                password: None,
                conflict_mode: mode,
                delete_archive: false,
            },
            limits,
        )
    }

    /// Members many pages long stream into the vault (4 KiB pages here)
    /// and "Replace" swaps the old file only when the new one is complete:
    /// a member that fails part-way leaves the old file, no partial entry,
    /// no open stream and no held pages.
    #[test]
    fn members_stream_into_the_vault_and_replace_is_all_or_nothing() {
        for format in [
            ArchiveFormat::Zip,
            ArchiveFormat::SevenZ,
            ArchiveFormat::Rar,
        ] {
            let (_cfg, _vault, svc) = unlocked_service();
            let session = svc.current_session().unwrap();
            session.set_auto_grow(true);
            let new_data = patterned(300 * 1024 + 17, 3);
            let old_data = b"old contents".to_vec();
            add_bytes(&svc, "Dest/doc.txt", &old_data);
            let archive = add_bytes(&svc, "a.arc", &archive_of(format, "doc.txt", &new_data));
            let before = names(&svc);

            // Too large for the member cap: fails mid-member.
            let small = ArchiveLimits {
                max_member_bytes: 64 * 1024,
                ..ArchiveLimits::default()
            };
            let used_before = session.container_used_pages();
            let err = extract_into(&svc, &archive, "Dest", ConflictMode::Replace, small)
                .expect_err("member over the cap must fail");
            assert!(
                err.message.contains("limit") || err.message.contains("size"),
                "{format:?}: {}",
                err.message
            );
            assert_eq!(names(&svc), before, "{format:?}: a partial entry was kept");
            assert_eq!(read_by_name(&svc, "Dest/doc.txt"), old_data, "{format:?}");
            assert!(!session.container_has_open_streams(), "{format:?}");
            assert_eq!(session.container_used_pages(), used_before, "{format:?}");

            // Within the cap: replaced in one commit.
            let res = extract_into(
                &svc,
                &archive,
                "Dest",
                ConflictMode::Replace,
                ArchiveLimits::default(),
            )
            .unwrap();
            assert_eq!(res.extracted_files, 1, "{format:?}");
            assert!(
                res.failed.is_empty() && res.skipped.is_empty(),
                "{format:?}"
            );
            assert_eq!(
                names(&svc),
                before,
                "{format:?}: replace must not add a name"
            );
            assert_eq!(read_by_name(&svc, "Dest/doc.txt"), new_data, "{format:?}");

            // Keep both: a numbered copy next to it.
            let res = extract_into(
                &svc,
                &archive,
                "Dest",
                ConflictMode::KeepBoth,
                ArchiveLimits::default(),
            )
            .unwrap();
            assert_eq!(res.extracted_files, 1, "{format:?}");
            assert_eq!(names(&svc).len(), before.len() + 1, "{format:?}");
            assert!(!session.container_has_open_streams(), "{format:?}");
        }
    }

    /// A full vault that may not grow stops the extraction with the
    /// growth prompt's error, not as an "archive read" failure, and keeps
    /// nothing of the member it was writing.
    #[test]
    fn a_full_vault_stops_extraction_with_its_own_error() {
        for format in [
            ArchiveFormat::Zip,
            ArchiveFormat::SevenZ,
            ArchiveFormat::Rar,
        ] {
            let (_cfg, _vault, svc) = unlocked_service();
            let session = svc.current_session().unwrap();
            session.set_auto_grow(true);
            let data = patterned(512 * 1024, 5);
            let archive = add_bytes(&svc, "big.arc", &archive_of(format, "big.bin", &data));
            session.disable_auto_grow();
            let before = names(&svc);
            let used_before = session.container_used_pages();
            let err = extract_into(
                &svc,
                &archive,
                "",
                ConflictMode::KeepBoth,
                ArchiveLimits::default(),
            )
            .expect_err("the member does not fit");
            assert_eq!(err.code, "container-needs-growth", "{format:?}: {err:?}");
            assert_eq!(names(&svc), before, "{format:?}");
            assert!(!session.container_has_open_streams(), "{format:?}");
            assert_eq!(session.container_used_pages(), used_before, "{format:?}");
        }
    }

    /// Extraction no longer stages members in scratch: on pyxisOS it works
    /// with no scratch directory at all and never creates one.
    #[test]
    fn extraction_needs_no_scratch_even_on_pyxis_os() {
        let cfg = tempfile::tempdir().unwrap();
        let vault = tempfile::tempdir().unwrap();
        let providers = HostProviders {
            paths: Arc::new(StaticPathsProvider {
                config_dir: Some(cfg.path().to_path_buf()),
                data_dir: Some(cfg.path().to_path_buf()),
            }),
            ..HostProviders::default()
        };
        let missing = cfg.path().join("missing-pyxis-scratch");
        let svc = AppService::new_with_pyxis_os(providers, true, Some(missing.clone()));
        let (_h, key, lock, container) = pyxis_core::container::Container::create_for_tests(
            vault.path(),
            b"archive-pyxisos-pass",
            pyxis_core::vault::Algorithm::DEFAULT,
            4096,
            64,
        )
        .unwrap();
        let session = Arc::new(Session::new(
            vault.path().to_path_buf(),
            key,
            lock,
            container,
        ));
        session.set_auto_grow(true);
        *crate::guard(&svc.session) = Some(session);
        let data = patterned(200 * 1024, 7);
        for format in [
            ArchiveFormat::Zip,
            ArchiveFormat::SevenZ,
            ArchiveFormat::Rar,
        ] {
            let archive = add_bytes(
                &svc,
                &format!("a.{}", format.ext()),
                &archive_of(format, "member.bin", &data),
            );
            let limits = ArchiveLimits {
                spill_threshold_bytes: 64,
                ..ArchiveLimits::default()
            };
            let dest = format!("Out{}", format.ext());
            let res = extract_into(&svc, &archive, &dest, ConflictMode::KeepBoth, limits).unwrap();
            assert_eq!(res.extracted_files, 1, "{format:?}");
            assert_eq!(read_by_name(&svc, &format!("{dest}/member.bin")), data);
        }
        assert!(!missing.exists());
        assert!(!cfg.path().join("scratch").exists());
    }
}
