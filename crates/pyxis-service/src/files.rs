//! The file manager's commands: new folder, rename, move, copy, delete,
//! undo, export to a folder. The rules (names, conflicts, crash safety)
//! live in pyxis-core's container module; this file only connects them to
//! the window.
//!
//! Security, step by step:
//! 1. The page sends entry IDS (32 hex digits, checked by `parse_id`) and
//!    vault NAMES ("Trip/day1"), never a filesystem path. Names are checked
//!    by pyxis-core (`clean_entry_path`) and are never "fixed" silently: a
//!    bad name is refused with a message.
//! 2. Every command refuses while the vault is locked (`with_session`) or
//!    a rekey runs (`ensure_not_rekeying`).
//! 3. Export reports progress and stops on Cancel or Lock. Decrypted
//!    bytes only pass through memory; nothing plaintext is written to disk
//!    except the exported files themselves.

use crate::AppError;
use crate::{AppService, Session, guard, parse_id};
use pyxis_core::container::{ContainerChanges, ContainerError, EntryDates, EntryKind, ListedEntry};
use pyxis_core::ops::{self, Decision, Source};
use pyxis_core::store;
use pyxis_core::vault::{EntryId, clean_entry_path};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;

/// One selected item, as the page names it.
#[derive(Deserialize, Debug, Clone)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
pub enum ItemRef {
    /// A file, by its entry id.
    Entry { id: String },
    /// A folder, by its vault path ("Trip/day1").
    Folder { path: String },
}

/// What the page wants done.
#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum OpKind {
    Move,
    Copy,
    Rename,
}

#[derive(Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpRequest {
    pub op: OpKind,
    pub items: Vec<ItemRef>,
    /// Move/copy: the destination folder ("" = top level).
    #[serde(default)]
    pub dest: Option<String>,
    /// Rename: the new name (one part, no "/").
    #[serde(default)]
    pub new_name: Option<String>,
}

/// Turns the page's items into core `Source`s, checking every one.
pub fn sources(items: &[ItemRef]) -> Result<Vec<Source>, AppError> {
    if items.is_empty() {
        return Err("Nothing is selected.".into());
    }
    items
        .iter()
        .map(|item| match item {
            ItemRef::Entry { id } => Ok(Source::Entry(parse_id(id)?)),
            ItemRef::Folder { path } => {
                // An empty path would mean "the whole vault".
                if path.is_empty() {
                    return Err(AppError::from("Pick a folder."));
                }
                crate::import::check_prefix(path)?;
                Ok(Source::Folder(path.clone()))
            }
        })
        .collect()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictInfo {
    /// The item's current name (the page answers per item by this).
    pub from: String,
    /// The name it would get.
    pub target: String,
    /// "exists", "sameTarget", "folderInTheWay" or "fileInTheWay".
    pub kind: &'static str,
    /// Only a file can replace a file.
    pub can_replace: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseTwin {
    pub name: String,
    pub twin: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckResult {
    /// How many entries would change (a folder counts all its files).
    pub count: usize,
    pub conflicts: Vec<ConflictInfo>,
    /// Names that differ from an existing one only in upper/lower case.
    pub case_twins: Vec<CaseTwin>,
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ItemDone {
    pub from: String,
    pub to: String,
    /// The entry's id afterwards (new for copies and re-encrypted moves).
    pub id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemProblem {
    pub from: String,
    pub reason: String,
}

/// One id and the name it had before, for "Undo".
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UndoItem {
    pub id: String,
    pub name: String,
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct OpResult {
    pub done: Vec<ItemDone>,
    pub skipped: Vec<ItemProblem>,
    pub failed: Vec<ItemProblem>,
    /// Existing files deleted because the user chose "Replace".
    pub replaced: usize,
    pub cancelled: bool,
    /// For a move/rename: how to put every name back. None for copies.
    pub undo: Option<Vec<UndoItem>>,
    /// "instant" for a move/rename, "reencrypt" for a copy.
    pub mode: &'static str,
}

fn parse_decision(text: &str) -> Option<Decision> {
    match text {
        "replace" => Some(Decision::Replace),
        "keepBoth" => Some(Decision::KeepBoth),
        "skip" => Some(Decision::Skip),
        _ => None,
    }
}

/// Forgets cached thumbnails and video notes of entries that are gone.
pub(crate) fn forget_cached(session: &Session, ids: &[EntryId]) {
    let mut thumbs = guard(&session.thumbs);
    let mut problems = guard(&session.video_problems);
    for id in ids {
        thumbs.remove(id);
        problems.remove(id);
    }
    drop((thumbs, problems));
    // A preview still queued for a batched write goes too (as forget_media
    // does), so a deleted file's plaintext preview doesn't wait in RAM.
    let mut pending = guard(&session.pending_image_thumbs);
    for id in ids {
        pending.remove(id);
    }
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DeleteResult {
    /// Entry files removed (a folder counts every file in it).
    pub deleted: usize,
    pub errors: Vec<String>,
}

impl AppService {
    /// Step 1 of every move/copy/rename: what would happen, and which names
    /// clash. Changes nothing.
    pub fn fm_check(&self, request: OpRequest) -> Result<CheckResult, AppError> {
        self.ensure_not_rekeying()?;
        self.with_checked_session(|session| container_check(session, &request))
    }

    /// Step 2: does it. `decisions` answers each conflict by the item's current
    /// name ("replace", "keepBoth", "skip"); unanswered conflicts are skipped.
    pub fn fm_apply(
        &self,
        request: OpRequest,
        decisions: Option<HashMap<String, String>>,
    ) -> Result<OpResult, AppError> {
        self.ensure_not_rekeying()?;
        let mut answers = HashMap::new();
        for (from, text) in decisions.unwrap_or_default() {
            let d = parse_decision(&text).ok_or("Unknown conflict choice.")?;
            answers.insert(from, d);
        }
        self.with_checked_session(|session| container_apply(session, &request, &answers))
    }

    /// "Undo" of the last instant move/rename: gives each id back its old name.
    /// Refused (nothing changes) if one of those names was taken meanwhile.
    pub fn fm_undo(&self, items: Vec<UndoItem>) -> Result<OpResult, AppError> {
        self.ensure_not_rekeying()?;
        let mut wanted = Vec::with_capacity(items.len());
        for item in &items {
            wanted.push((parse_id(&item.id)?, item.name.clone()));
        }
        self.with_checked_session(|session| container_undo(session, &wanted))
    }

    /// "New folder": creates `path` (a full vault path) as an empty folder.
    pub fn fm_mkdir(&self, path: String) -> Result<String, AppError> {
        self.ensure_not_rekeying()?;
        self.with_checked_session(|session| {
            session.container_mkdir(&path)?;
            Ok(path.clone())
        })
    }

    /// Deletes the selected files and folders. A folder and everything in it go
    /// in one container commit.
    pub fn fm_delete(&self, items: Vec<ItemRef>) -> Result<DeleteResult, AppError> {
        self.ensure_not_rekeying()?;
        let srcs = sources(&items)?;
        self.with_checked_session(|session| delete_items(session, &srcs))
    }

    /// Exports folders and/or several files into a folder chosen via the native
    /// folder dialog. Returns `None` if the user closed the dialog.
    pub fn fm_export(&self, items: Vec<ItemRef>) -> Result<Option<ExportResult>, AppError> {
        self.check_feature(crate::Feature::Export)?;
        self.ensure_not_rekeying()?;
        let srcs = sources(&items)?;
        let expected = self.current_session().ok_or_else(AppError::locked)?;
        export_container_entries(self, expected, srcs)
    }
}

/// The entries that a selection stands for: a folder is its record and
/// everything in it. What is not there is an error.
pub(crate) fn selected_ids(
    listed: &[ListedEntry],
    srcs: &[Source],
    errors: &mut Vec<String>,
) -> Vec<EntryId> {
    let existing: HashSet<EntryId> = listed.iter().map(|e| e.id).collect();
    let mut ids = Vec::new();
    let mut seen = HashSet::new();
    for source in srcs {
        match source {
            Source::Entry(id) => {
                if existing.contains(id) {
                    if seen.insert(*id) {
                        ids.push(*id);
                    }
                } else {
                    errors.push(AppError::of(ContainerError::NotFound).message);
                }
            }
            Source::Folder(path) => {
                let prefix = format!("{path}/");
                let mut matched = false;
                for entry in listed {
                    if entry.name == *path || entry.name.starts_with(&prefix) {
                        matched = true;
                        if seen.insert(entry.id) {
                            ids.push(entry.id);
                        }
                    }
                }
                if !matched {
                    errors.push(format!("{path}: that folder is not in this vault"));
                }
            }
        }
    }
    ids
}

pub(crate) fn delete_items(session: &Session, srcs: &[Source]) -> Result<DeleteResult, AppError> {
    session.require_mutable()?;
    let listed = session.container_list()?;
    let mut result = DeleteResult::default();
    let deletes = selected_ids(&listed, srcs, &mut result.errors);
    if deletes.is_empty() {
        return Ok(result);
    }
    let changes = ContainerChanges {
        deletes: deletes.clone(),
        ..Default::default()
    };
    match session.container_apply(changes) {
        Ok(_) => {
            result.deleted = deletes.len();
            forget_cached(session, &deletes);
        }
        Err(e) => result.errors.push(e.message),
    }
    Ok(result)
}
// ---- Export to a folder -------------------------------------------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportRenamed {
    pub from: String,
    pub to: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportResult {
    /// The folder the user picked (to show "Exported to …").
    pub dest: String,
    pub files: usize,
    pub folders: usize,
    pub bytes: u64,
    pub skipped: Vec<ItemProblem>,
    /// Items saved under a different name (cleaned, or " (2)").
    pub renamed: Vec<ExportRenamed>,
    pub cancelled: bool,
}

/// One entry to decrypt or create out of the vault, found by [`export_jobs`].
#[derive(Debug, Clone)]
pub struct ExportJob {
    pub id: EntryId,
    /// Its full name in the vault ("Trip/day1/a.jpg").
    pub name: String,
    pub kind: EntryKind,
    pub size: u64,
    pub dates: EntryDates,
    /// The selected folder it was found in ("Trip"); `None` when the entry
    /// itself was selected.
    pub root: Option<String>,
}

/// The vault's folder walk for Export (and Android's Save to device): each
/// selected file, and every entry inside each selected folder, in order.
/// A folder that isn't in the vault is an error.
pub fn export_jobs(session: &Session, srcs: &[Source]) -> Result<Vec<ExportJob>, AppError> {
    if session.closed.load(Ordering::SeqCst) {
        return Err(AppError::locked());
    }
    let listed = session.container_list()?;
    let mut jobs = Vec::new();
    for source in srcs {
        match source {
            Source::Entry(id) => {
                let entry = listed
                    .iter()
                    .find(|e| e.id == *id)
                    .ok_or_else(|| AppError::of(ContainerError::NotFound))?;
                jobs.push(ExportJob {
                    id: entry.id,
                    name: entry.name.clone(),
                    kind: entry.kind,
                    size: entry.size,
                    dates: entry.dates,
                    root: None,
                });
            }
            Source::Folder(path) => {
                let prefix = format!("{path}/");
                let members: Vec<_> = listed
                    .iter()
                    .filter(|e| e.name == *path || e.name.starts_with(&prefix))
                    .collect();
                if members.is_empty() {
                    return Err(AppError::from(format!(
                        "{path}: that folder is not in this vault"
                    )));
                }
                for entry in members {
                    jobs.push(ExportJob {
                        id: entry.id,
                        name: entry.name.clone(),
                        kind: entry.kind,
                        size: entry.size,
                        dates: entry.dates,
                        root: Some(path.clone()),
                    });
                }
            }
        }
    }
    Ok(jobs)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DesktopExportItem {
    id: EntryId,
    vault_name: String,
    expected_rel: String,
    dirs: Vec<String>,
    file: Option<String>,
    size: u64,
    dates: EntryDates,
}

fn is_safe_path_segment(seg: &str) -> bool {
    if seg.is_empty() || seg == "." || seg == ".." || seg.contains('/') || seg.contains('\\') {
        return false;
    }
    let mut comps = Path::new(seg).components();
    matches!(
        (comps.next(), comps.next()),
        (Some(Component::Normal(_)), None)
    )
}

fn plan_desktop_item(job: &ExportJob, windows: bool) -> Result<DesktopExportItem, String> {
    if clean_entry_path(&job.name).is_none() {
        return Err("that path is not safe to export".into());
    }
    if let Some(root) = &job.root
        && clean_entry_path(root).is_none()
    {
        return Err("that folder path is not safe to export".into());
    }

    let is_marker = ops::is_folder_marker(&job.name);
    let is_folder = job.kind == EntryKind::Folder || is_marker;
    let logical_path = if is_marker {
        ops::parent(&job.name)
    } else {
        job.name.as_str()
    };
    if logical_path.is_empty() {
        return Err("that path is not safe to export".into());
    }

    let raw_parts: Vec<&str> = match &job.root {
        None => vec![ops::leaf(logical_path)],
        Some(root) => {
            if logical_path == root {
                vec![ops::leaf(root)]
            } else if let Some(rest) = logical_path
                .strip_prefix(root.as_str())
                .and_then(|r| r.strip_prefix('/'))
            {
                std::iter::once(ops::leaf(root))
                    .chain(rest.split('/'))
                    .collect()
            } else {
                return Err("entry path does not match selected folder".into());
            }
        }
    };

    let expected_rel = raw_parts.join("/");
    let mut clean_parts = Vec::with_capacity(raw_parts.len());
    for seg in &raw_parts {
        let clean = ops::safe_file_name_for(seg, windows);
        if !is_safe_path_segment(&clean) {
            return Err("that path is not safe to export".into());
        }
        clean_parts.push(clean);
    }

    let (dirs, file, size) = if is_folder {
        (clean_parts, None, 0)
    } else {
        let leaf = clean_parts.pop();
        (clean_parts, leaf, job.size)
    };

    Ok(DesktopExportItem {
        id: job.id,
        vault_name: job.name.clone(),
        expected_rel,
        dirs,
        file,
        size,
        dates: job.dates,
    })
}

/// Ensures every sanitized directory segment in `dirs` exists under `dest` as
/// a real directory (never following a symlink inside `dest`).
fn ensure_export_dirs(
    dest: &Path,
    dirs: &[String],
    created_dirs: &mut HashSet<PathBuf>,
) -> Result<PathBuf, AppError> {
    let mut cur = dest.to_path_buf();
    for seg in dirs {
        if !is_safe_path_segment(seg) {
            return Err(AppError::from("Unsafe export folder name."));
        }
        cur.push(seg);
        if !cur.starts_with(dest) {
            return Err(AppError::from("Export path escaped destination folder."));
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(AppError::from(
                        "Refusing to follow a symbolic link in the export folder.",
                    ));
                }
                if !meta.is_dir() {
                    return Err(AppError::from(
                        "A file already exists where this folder needs to be created.",
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::create_dir(&cur) {
                Ok(()) => {
                    created_dirs.insert(cur.clone());
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&cur).map_err(AppError::of)?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(AppError::from(
                            "Cannot create export folder at that location.",
                        ));
                    }
                }
                Err(e) => return Err(AppError::of(e)),
            },
            Err(e) => return Err(AppError::of(e)),
        }
    }
    Ok(cur)
}

/// Atomically publishes a staged `.gvtmp` file under `parent_dir` using
/// `leaf_name` (or `name (2).ext`, `name (3).ext`, ... on collision) without
/// overwriting any existing file or following symlinks.
fn publish_temp_file(
    tmp: &Path,
    parent_dir: &Path,
    leaf_name: &str,
) -> Result<(PathBuf, String), AppError> {
    for attempt in 1..10_000u32 {
        let name = if attempt == 1 {
            leaf_name.to_owned()
        } else {
            ops::with_number(leaf_name, attempt)
        };
        if !is_safe_path_segment(&name) {
            return Err(AppError::from("Unsafe export file name."));
        }
        let candidate = parent_dir.join(&name);
        if fs::symlink_metadata(&candidate).is_ok() {
            continue;
        }
        #[cfg(unix)]
        {
            match fs::hard_link(tmp, &candidate) {
                Ok(()) => {
                    let _ = fs::remove_file(tmp);
                    return Ok((candidate, name));
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(_) => {
                    // Filesystems without hard-link support (e.g. FAT32/exFAT):
                    // re-check existence and rename atomically.
                    if fs::symlink_metadata(&candidate).is_ok() {
                        continue;
                    }
                    fs::rename(tmp, &candidate).map_err(AppError::of)?;
                    return Ok((candidate, name));
                }
            }
        }
        #[cfg(not(unix))]
        {
            fs::rename(tmp, &candidate).map_err(AppError::of)?;
            return Ok((candidate, name));
        }
    }
    Err(AppError::from(
        "Could not find a free file name in the export folder.",
    ))
}

fn export_container_entries(
    service: &AppService,
    expected: std::sync::Arc<Session>,
    srcs: Vec<Source>,
) -> Result<Option<ExportResult>, AppError> {
    let raw_jobs = export_jobs(&expected, &srcs)?;
    service.operations.check_free()?;

    let Some(dest) = service
        .providers
        .picker
        .pick_folder(Some("Export to folder"))?
    else {
        return Ok(None);
    };
    service.same_open_session(&expected)?;
    let operation = service.begin_operation()?;
    let cancel = operation.cancel_flag();
    let shown = dest.display().to_string();
    let session = service.same_open_session(&expected)?;

    let mut seen = HashSet::new();
    let mut planned = Vec::with_capacity(raw_jobs.len());
    let mut skipped = Vec::new();
    for job in raw_jobs {
        if !seen.insert(job.id) {
            continue;
        }
        match plan_desktop_item(&job, cfg!(windows)) {
            Ok(item) => planned.push(item),
            Err(reason) => skipped.push(ItemProblem {
                from: job.name,
                reason,
            }),
        }
    }

    let total_bytes: u64 = planned
        .iter()
        .filter(|item| item.file.is_some())
        .map(|item| item.size)
        .sum();

    let mut created_dirs = HashSet::new();
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut renamed = Vec::new();
    let mut cancelled = false;

    for item in planned {
        if cancel.load(Ordering::SeqCst) || session.closed.load(Ordering::SeqCst) {
            cancelled = true;
            break;
        }
        let parent_dir = match ensure_export_dirs(&dest, &item.dirs, &mut created_dirs) {
            Ok(dir) => dir,
            Err(e) => {
                skipped.push(ItemProblem {
                    from: item.vault_name,
                    reason: e.message,
                });
                continue;
            }
        };
        let Some(leaf_name) = item.file else {
            // Folder entry (`EntryKind::Folder` or legacy `.pyxis-folder` marker):
            // directory was created cleanly above.
            continue;
        };

        // Stage into an unpredictable 0o600 `.gvtmp` created with O_EXCL in
        // `parent_dir`, then publish atomically without overwriting existing
        // files. Any failure, cancel, lock, or panic unwind unlinks the temp.
        let tmp_path = crate::export_temp_path(&parent_dir.join(".pyxis"));
        let tmp_file = match store::create_new_file(&tmp_path) {
            Ok(f) => f,
            Err(e) => {
                skipped.push(ItemProblem {
                    from: item.vault_name,
                    reason: AppError::of(e).message,
                });
                continue;
            }
        };
        let mut guard = store::UnlinkOnDrop::new(&tmp_path);
        let write_result = (|| {
            let mut out = crate::Tracked::new(
                BufWriter::new(tmp_file),
                service.providers.events.clone(),
                "Decrypting…",
                bytes,
                total_bytes,
                cancel.clone(),
                Some(&session),
            );
            let (_, written) = session.container_export(&item.id, &mut out)?;
            out.flush().map_err(AppError::of)?;
            let file = out.get_ref().get_ref();
            // Some disks take no dates. The file is what matters.
            let _ = item.dates.set_on(file);
            file.sync_all().map_err(AppError::of)?;
            drop(out);
            Ok::<u64, AppError>(written)
        })();
        match write_result {
            Err(e) => {
                drop(guard);
                if cancel.load(Ordering::SeqCst) || session.closed.load(Ordering::SeqCst) {
                    cancelled = true;
                    break;
                }
                skipped.push(ItemProblem {
                    from: item.vault_name,
                    reason: e.message,
                });
            }
            Ok(written) => {
                if cancel.load(Ordering::SeqCst) || session.closed.load(Ordering::SeqCst) {
                    drop(guard);
                    cancelled = true;
                    break;
                }
                match publish_temp_file(&tmp_path, &parent_dir, &leaf_name) {
                    Ok((_final_path, final_name)) => {
                        guard.disarm();
                        let actual_rel = if item.dirs.is_empty() {
                            final_name
                        } else {
                            format!("{}/{final_name}", item.dirs.join("/"))
                        };
                        if actual_rel != item.expected_rel {
                            renamed.push(ExportRenamed {
                                from: item.vault_name,
                                to: actual_rel,
                            });
                        }
                        files += 1;
                        bytes = bytes.saturating_add(written);
                    }
                    Err(e) => {
                        drop(guard);
                        skipped.push(ItemProblem {
                            from: item.vault_name,
                            reason: e.message,
                        });
                    }
                }
            }
        }
    }

    service.emit_progress(String::new(), 0, 0);

    Ok(Some(ExportResult {
        dest: shown,
        files,
        folders: created_dirs.len(),
        bytes,
        skipped,
        renamed,
        cancelled,
    }))
}

fn container_entries(
    session: &Session,
) -> Result<Vec<pyxis_core::container::ListedEntry>, AppError> {
    session.container_list()
}

fn container_plan(
    entries: &[pyxis_core::container::ListedEntry],
    req: &OpRequest,
) -> Result<(Vec<pyxis_core::container::Planned>, bool), AppError> {
    let srcs = sources(&req.items)?;
    let copy = req.op == OpKind::Copy;
    let container_srcs: Vec<_> = srcs
        .into_iter()
        .map(|s| match s {
            Source::Entry(id) => pyxis_core::container::ContainerSource::Entry(id),
            Source::Folder(path) => pyxis_core::container::ContainerSource::Prefix(path),
        })
        .collect();
    let planned = match req.op {
        OpKind::Move | OpKind::Copy => {
            let dest = req.dest.as_deref().unwrap_or("");
            pyxis_core::container::plan_into(entries, &container_srcs, dest, copy)
        }
        OpKind::Rename => {
            let [source] = container_srcs.as_slice() else {
                return Err("Rename works on one item at a time.".into());
            };
            let new_name = req.new_name.as_deref().unwrap_or("");
            pyxis_core::container::plan_rename(entries, source, new_name)
        }
    }
    .map_err(AppError::of)?;
    Ok((planned, copy))
}

fn container_conflict_kind(kind: pyxis_core::container::ContainerConflictKind) -> &'static str {
    use pyxis_core::container::ContainerConflictKind::*;
    match kind {
        Exists => "exists",
        SameTarget => "sameTarget",
        FolderInTheWay => "folderInTheWay",
        FileInTheWay => "fileInTheWay",
    }
}

fn container_check(session: &Session, request: &OpRequest) -> Result<CheckResult, AppError> {
    session.require_mutable()?;
    let entries = container_entries(session)?;
    let (planned, copy) = container_plan(&entries, request)?;
    let conflicts = pyxis_core::container::find_conflicts(&entries, &planned, copy);
    Ok(CheckResult {
        count: planned.len(),
        conflicts: conflicts
            .into_iter()
            .map(|c| ConflictInfo {
                can_replace: c.kind == pyxis_core::container::ContainerConflictKind::Exists,
                from: c.from,
                target: c.target,
                kind: container_conflict_kind(c.kind),
            })
            .collect(),
        case_twins: Vec::new(),
    })
}

struct ResolvedPlan {
    planned: Vec<pyxis_core::container::Planned>,
    deletes: Vec<EntryId>,
    replaced: usize,
    skipped: Vec<ItemProblem>,
}

fn resolve_container_plan(
    entries: &[pyxis_core::container::ListedEntry],
    mut planned: Vec<pyxis_core::container::Planned>,
    copy: bool,
    answers: &HashMap<String, Decision>,
) -> ResolvedPlan {
    let conflicts = pyxis_core::container::find_conflicts(entries, &planned, copy);
    let mut skipped = Vec::new();
    let mut deletes = Vec::new();
    if !conflicts.is_empty() {
        let mut taken = pyxis_core::container::taken_names(entries, &[], copy);
        if !copy {
            let vacating: std::collections::BTreeSet<_> =
                planned.iter().map(|p| p.from.clone()).collect();
            taken.retain(|n| !vacating.contains(n));
        }
        let mut drop_from = std::collections::BTreeSet::new();
        for cfl in &conflicts {
            let decision = answers.get(&cfl.from).copied().unwrap_or(Decision::Skip);
            match decision {
                Decision::Skip => {
                    drop_from.insert(cfl.from.clone());
                    skipped.push(ItemProblem {
                        from: cfl.from.clone(),
                        reason: "Name already taken.".into(),
                    });
                }
                Decision::Replace => {
                    if cfl.kind != pyxis_core::container::ContainerConflictKind::Exists
                        || cfl.existing.is_none()
                    {
                        drop_from.insert(cfl.from.clone());
                        skipped.push(ItemProblem {
                            from: cfl.from.clone(),
                            reason: "That name cannot be replaced.".into(),
                        });
                    } else if let Some(id) = cfl.existing {
                        deletes.push(id);
                    }
                }
                Decision::KeepBoth => {
                    if let Some(p) = planned
                        .iter_mut()
                        .find(|p| p.from == cfl.from && p.to == cfl.target)
                    {
                        taken.remove(&p.to);
                        let folder = ops::parent(&p.to);
                        let new_name =
                            pyxis_core::container::available_name(&taken, folder, ops::leaf(&p.to));
                        taken.insert(new_name.clone());
                        p.to = new_name;
                    }
                }
            }
        }
        planned.retain(|p| !drop_from.contains(&p.from));
    }
    let replaced = deletes.len();
    ResolvedPlan {
        planned,
        deletes,
        replaced,
        skipped,
    }
}

fn container_apply(
    session: &Session,
    request: &OpRequest,
    answers: &HashMap<String, Decision>,
) -> Result<OpResult, AppError> {
    session.require_mutable()?;
    let entries = container_entries(session)?;
    let (planned, copy) = container_plan(&entries, request)?;
    let resolved = resolve_container_plan(&entries, planned, copy, answers);
    let (planned, deletes, replaced, skipped) = (
        resolved.planned,
        resolved.deletes,
        resolved.replaced,
        resolved.skipped,
    );
    if planned.is_empty() {
        return Ok(OpResult {
            skipped,
            replaced,
            mode: if copy { "reencrypt" } else { "instant" },
            ..OpResult::default()
        });
    }
    let undo = if !copy {
        Some(
            planned
                .iter()
                .map(|p| UndoItem {
                    id: store::to_hex(&p.id),
                    name: p.from.clone(),
                })
                .collect(),
        )
    } else {
        None
    };
    let done_desc: Vec<(EntryId, String, String)> = planned
        .iter()
        .map(|p| (p.id, p.from.clone(), p.to.clone()))
        .collect();
    let replaced_ids = deletes.clone();
    let mut changes = pyxis_core::container::ContainerChanges {
        deletes,
        ..Default::default()
    };
    if copy {
        changes.copies = planned.iter().map(|p| (p.id, p.to.clone())).collect();
    } else {
        changes.renames = planned.iter().map(|p| (p.id, p.to.clone())).collect();
    }
    let outcome = session.container_apply(changes)?;
    if !copy {
        for (id, ..) in &done_desc {
            session.forget_media(id);
        }
    }
    for id in &replaced_ids {
        session.forget_media(id);
    }
    let done = if copy {
        outcome
            .copied
            .into_iter()
            .map(|(src, new_id, to)| {
                let from = done_desc
                    .iter()
                    .find(|(id, _, dest)| *id == src && dest == &to)
                    .map(|(_, from, _)| from.clone())
                    .unwrap_or_else(|| to.clone());
                ItemDone {
                    from,
                    to,
                    id: store::to_hex(&new_id),
                }
            })
            .collect()
    } else {
        done_desc
            .into_iter()
            .map(|(id, from, to)| ItemDone {
                from,
                to,
                id: store::to_hex(&id),
            })
            .collect()
    };
    Ok(OpResult {
        done,
        skipped,
        replaced,
        undo,
        mode: if copy { "reencrypt" } else { "instant" },
        ..OpResult::default()
    })
}

pub(crate) fn container_undo(
    session: &Session,
    wanted: &[(EntryId, String)],
) -> Result<OpResult, AppError> {
    session.require_mutable()?;
    let changes = pyxis_core::container::ContainerChanges {
        renames: wanted
            .iter()
            .map(|(id, name)| (*id, name.clone()))
            .collect(),
        ..Default::default()
    };
    session.container_apply(changes).map_err(|e| {
        if e.code == "already-exists" {
            AppError::from("Can't undo: one of the old names is in use now. Nothing was changed.")
        } else {
            e
        }
    })?;
    let mut done = Vec::new();
    for (id, name) in wanted {
        session.forget_media(id);
        let from = session
            .container_meta(id)
            .map(|(n, _)| n)
            .unwrap_or_else(|_| name.clone());
        // After a successful rename back, meta() already shows the restored name.
        // The "from" in undo output is the name before undo, which we no longer
        // have. The UI only needs that undo succeeded; keep the restored name.
        done.push(ItemDone {
            from: name.clone(),
            to: name.clone(),
            id: store::to_hex(id),
        });
        let _ = from;
    }
    Ok(OpResult {
        done,
        mode: "instant",
        ..OpResult::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_refs_and_decisions_are_validated_strictly() {
        let good = vec![
            ItemRef::Entry {
                id: "00112233445566778899aabbccddeeff".into(),
            },
            ItemRef::Folder {
                path: "Trip".into(),
            },
        ];
        assert_eq!(sources(&good).unwrap().len(), 2);

        // Bad ids and folder names never become Sources.
        for bad in [
            vec![ItemRef::Entry {
                id: "../../etc/passwd".into(),
            }],
            vec![ItemRef::Folder {
                path: "../up".into(),
            }],
            vec![ItemRef::Folder {
                path: String::new(),
            }],
            vec![ItemRef::Folder {
                path: "/abs".into(),
            }],
            vec![],
        ] {
            assert!(sources(&bad).is_err(), "{bad:?}");
        }
        assert_eq!(parse_decision("keepBoth"), Some(Decision::KeepBoth));
        assert_eq!(parse_decision("delete everything"), None);
    }

    #[test]
    fn fm_delete_batches_mixed_files_and_folders_in_one_commit() {
        use pyxis_core::container::Container;
        use pyxis_core::vault::Algorithm;

        let tmp = tempfile::tempdir().unwrap();
        let (_h, key, lock, container) =
            Container::create_for_tests(tmp.path(), b"testpass1", Algorithm::DEFAULT, 1024, 64)
                .unwrap();
        let session = Session::new(tmp.path().to_path_buf(), key, lock, container);

        let a_id = session
            .container_add_from_reader("a.txt", 1, &mut std::io::Cursor::new(b"a"))
            .unwrap();
        let f1_id = session
            .container_add_from_reader("folder/one.txt", 1, &mut std::io::Cursor::new(b"1"))
            .unwrap();
        let f2_id = session
            .container_add_from_reader("folder/sub/two.txt", 1, &mut std::io::Cursor::new(b"2"))
            .unwrap();
        let keep_id = session
            .container_add_from_reader("keep.txt", 4, &mut std::io::Cursor::new(b"keep"))
            .unwrap();

        {
            let mut thumbs = crate::guard(&session.thumbs);
            thumbs.insert(a_id, crate::media::Thumb::new(vec![1], "image/jpeg"));
            thumbs.insert(f1_id, crate::media::Thumb::new(vec![2], "image/jpeg"));
            thumbs.insert(keep_id, crate::media::Thumb::new(vec![3], "image/jpeg"));
            // Previews still waiting for a batched write.
            let mut pending = crate::guard(&session.pending_image_thumbs);
            let preview = || std::sync::Arc::new(zeroize::Zeroizing::new(vec![4u8]));
            pending.insert(f2_id, preview());
            pending.insert(keep_id, preview());
        }

        let gen_before = session.container_generation();
        let fake_id = [0x99u8; 16];
        let res = delete_items(
            &session,
            &[
                Source::Entry(a_id),
                Source::Folder("folder".into()),
                Source::Entry(f1_id),
                Source::Folder("missing".into()),
                Source::Entry(fake_id),
            ],
        )
        .unwrap();

        assert_eq!(res.deleted, 3);
        assert_eq!(res.errors.len(), 2, "{:?}", res.errors);
        assert_eq!(session.container_generation(), gen_before + 1);
        let remaining: Vec<_> = session
            .container_list()
            .unwrap()
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(remaining, vec![keep_id]);

        let mut thumbs = crate::guard(&session.thumbs);
        assert!(thumbs.get(&a_id).is_none());
        assert!(thumbs.get(&f1_id).is_none());
        assert!(thumbs.get(&f2_id).is_none());
        assert!(thumbs.get(&keep_id).is_some());
        drop(thumbs);
        let pending = crate::guard(&session.pending_image_thumbs);
        assert!(
            !pending.contains_key(&f2_id),
            "a deleted file's queued preview is dropped"
        );
        assert!(pending.contains_key(&keep_id));
    }

    /// An AppService whose folder picker always returns `dest`, with the
    /// given session installed as current.
    fn export_service(
        session: std::sync::Arc<Session>,
        dest: std::path::PathBuf,
    ) -> std::sync::Arc<AppService> {
        use crate::providers::{FilePickerProvider, HostProviders};
        struct PickFolder(std::path::PathBuf);
        impl FilePickerProvider for PickFolder {
            fn pick_folder(
                &self,
                _title: Option<&str>,
            ) -> Result<Option<std::path::PathBuf>, AppError> {
                Ok(Some(self.0.clone()))
            }
        }
        let providers = HostProviders {
            picker: std::sync::Arc::new(PickFolder(dest)),
            ..HostProviders::default()
        };
        let svc = AppService::new(providers);
        *crate::guard(&svc.session) = Some(session);
        svc
    }

    fn id_text(id: EntryId) -> String {
        store::to_hex(&id)
    }

    /// Folder export preserves subfolders, creates empty folders cleanly,
    /// disambiguates collisions without overwriting (including dangling
    /// symlinks), creates owner-only files, and leaves no `.gvtmp` behind.
    #[test]
    fn folder_export_preserves_structure_and_disambiguates_collisions() {
        use pyxis_core::container::Container;
        use pyxis_core::vault::Algorithm;

        let tmp = tempfile::tempdir().unwrap();
        let (_h, _key, _lock, _container) =
            Container::create_for_tests(tmp.path(), b"testpass1", Algorithm::DEFAULT, 1024, 64)
                .unwrap();
        let session = std::sync::Arc::new(Session::new(
            tmp.path().to_path_buf(),
            _key,
            _lock,
            _container,
        ));
        let last_year = EntryDates {
            modified: Some(1_700_000_000),
            taken: None,
        };
        let good = session
            .container_add_with_dates("good.txt", 3, last_year, &mut std::io::Cursor::new(b"AAA"))
            .unwrap();
        let taken = session
            .container_add_from_reader("taken.txt", 3, &mut std::io::Cursor::new(b"new"))
            .unwrap();
        let gone = session
            .container_add_from_reader("gone.txt", 3, &mut std::io::Cursor::new(b"sym"))
            .unwrap();
        let _sub = session.container_mkdir("sub").unwrap();
        let _inner = session
            .container_add_from_reader("sub/inner.txt", 3, &mut std::io::Cursor::new(b"BBB"))
            .unwrap();

        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        // A real file and a dangling symlink both count as taken and must not
        // be overwritten or followed.
        std::fs::write(dest.join("taken.txt"), b"keep me").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dest.join("nowhere"), dest.join("gone.txt")).unwrap();

        let svc = export_service(session, dest.clone());
        let items = vec![
            ItemRef::Entry { id: id_text(good) },
            ItemRef::Entry { id: id_text(taken) },
            ItemRef::Entry { id: id_text(gone) },
            ItemRef::Folder { path: "sub".into() },
        ];
        let result = svc.fm_export(items).unwrap().unwrap();

        assert_eq!(result.files, 4);
        assert_eq!(result.folders, 1);
        assert!(
            result.skipped.is_empty(),
            "unexpected skipped: {}",
            result.skipped.len()
        );
        assert!(!result.cancelled);

        assert_eq!(std::fs::read(dest.join("good.txt")).unwrap(), b"AAA");
        let good = std::fs::metadata(dest.join("good.txt")).unwrap();
        let time = EntryDates::changed_at(good.modified().unwrap());
        assert_eq!(time, last_year);
        assert_eq!(std::fs::read(dest.join("taken.txt")).unwrap(), b"keep me");
        assert_eq!(std::fs::read(dest.join("taken (2).txt")).unwrap(), b"new");
        assert_eq!(
            std::fs::read(dest.join("sub").join("inner.txt")).unwrap(),
            b"BBB"
        );
        #[cfg(unix)]
        {
            assert!(
                std::fs::symlink_metadata(dest.join("gone.txt"))
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(std::fs::read(dest.join("gone (2).txt")).unwrap(), b"sym");
            assert_eq!(result.renamed.len(), 2);
        }
        #[cfg(not(unix))]
        {
            assert_eq!(std::fs::read(dest.join("gone.txt")).unwrap(), b"sym");
            assert_eq!(result.renamed.len(), 1);
        }

        // No `.gvtmp` leftovers anywhere under dest.
        for dir in [&dest, &dest.join("sub")] {
            for entry in std::fs::read_dir(dir).unwrap() {
                let name = entry.unwrap().file_name().to_string_lossy().into_owned();
                assert!(!name.ends_with(".gvtmp"), "stray temp file: {name}");
            }
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode_of =
                |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode_of(&dest.join("good.txt")), 0o600);
            assert_eq!(mode_of(&dest.join("taken (2).txt")), 0o600);
            assert_eq!(mode_of(&dest.join("sub").join("inner.txt")), 0o600);
        }
    }

    #[test]
    fn nested_folder_export_keeps_subfolders_and_duplicate_leaf_names() {
        use pyxis_core::container::Container;
        use pyxis_core::vault::Algorithm;

        let tmp = tempfile::tempdir().unwrap();
        let (_h, key, lock, container) =
            Container::create_for_tests(tmp.path(), b"testpass1", Algorithm::DEFAULT, 1024, 64)
                .unwrap();
        let session =
            std::sync::Arc::new(Session::new(tmp.path().to_path_buf(), key, lock, container));

        session
            .container_add_from_reader(
                "Trip/day1/IMG_001.jpg",
                4,
                &mut std::io::Cursor::new(b"DAY1"),
            )
            .unwrap();
        session
            .container_add_from_reader(
                "Trip/day2/IMG_001.jpg",
                4,
                &mut std::io::Cursor::new(b"DAY2"),
            )
            .unwrap();
        session.container_mkdir("Trip/empty_v2").unwrap();
        session
            .container_add_from_reader(
                "Trip/empty_legacy/.pyxis-folder",
                0,
                &mut std::io::Cursor::new(b""),
            )
            .unwrap();

        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();

        // Capture progress events to verify Tracked byte progress + final clear.
        let events_log = std::sync::Arc::new(std::sync::Mutex::new(Vec::<crate::Progress>::new()));
        struct LogEvents(std::sync::Arc<std::sync::Mutex<Vec<crate::Progress>>>);
        impl crate::EventSink for LogEvents {
            fn progress(&self, p: crate::Progress) {
                self.0.lock().unwrap().push(p);
            }
        }
        struct PickFolder(std::path::PathBuf);
        impl crate::providers::FilePickerProvider for PickFolder {
            fn pick_folder(
                &self,
                _title: Option<&str>,
            ) -> Result<Option<std::path::PathBuf>, AppError> {
                Ok(Some(self.0.clone()))
            }
        }
        let svc = AppService::new(crate::providers::HostProviders {
            picker: std::sync::Arc::new(PickFolder(dest.clone())),
            events: std::sync::Arc::new(LogEvents(events_log.clone())),
            ..crate::providers::HostProviders::default()
        });
        *crate::guard(&svc.session) = Some(session);

        let result = svc
            .fm_export(vec![ItemRef::Folder {
                path: "Trip".into(),
            }])
            .unwrap()
            .unwrap();

        assert_eq!(result.files, 2);
        assert_eq!(result.bytes, 8);
        assert_eq!(result.folders, 5); // Trip, Trip/day1, Trip/day2, Trip/empty_v2, Trip/empty_legacy
        assert!(
            result.skipped.is_empty(),
            "unexpected skipped: {}",
            result.skipped.len()
        );
        assert!(result.renamed.is_empty());
        assert!(!result.cancelled);

        assert_eq!(
            std::fs::read(dest.join("Trip/day1/IMG_001.jpg")).unwrap(),
            b"DAY1"
        );
        assert_eq!(
            std::fs::read(dest.join("Trip/day2/IMG_001.jpg")).unwrap(),
            b"DAY2"
        );
        assert!(dest.join("Trip/empty_v2").is_dir());
        assert!(dest.join("Trip/empty_legacy").is_dir());
        assert!(
            !dest.join("Trip/empty_legacy/.pyxis-folder").exists(),
            "folder markers must create directories, never files"
        );

        let logged = events_log.lock().unwrap();
        assert!(
            logged.iter().any(|p| p.total == 8 && p.done == 8),
            "expected byte progress reaching 8/8, got {logged:?}"
        );
        let last = logged.last().expect("expected final progress clear");
        assert_eq!((last.label.as_str(), last.done, last.total), ("", 0, 0));
    }

    #[test]
    fn reexport_disambiguates_without_double_suffixing() {
        use pyxis_core::container::Container;
        use pyxis_core::vault::Algorithm;

        let tmp = tempfile::tempdir().unwrap();
        let (_h, key, lock, container) =
            Container::create_for_tests(tmp.path(), b"testpass1", Algorithm::DEFAULT, 1024, 64)
                .unwrap();
        let session =
            std::sync::Arc::new(Session::new(tmp.path().to_path_buf(), key, lock, container));

        let photo = session
            .container_add_from_reader("photo.jpg", 2, &mut std::io::Cursor::new(b"V1"))
            .unwrap();
        let numbered = session
            .container_add_from_reader("photo (2).jpg", 2, &mut std::io::Cursor::new(b"V2"))
            .unwrap();
        let no_ext = session
            .container_add_from_reader("README", 2, &mut std::io::Cursor::new(b"RM"))
            .unwrap();

        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(dest.join("photo.jpg"), b"OLD").unwrap();
        std::fs::write(dest.join("photo (2).jpg"), b"OLD2").unwrap();
        std::fs::write(dest.join("README"), b"OLDRM").unwrap();

        let svc = export_service(session, dest.clone());
        let result = svc
            .fm_export(vec![
                ItemRef::Entry { id: id_text(photo) },
                ItemRef::Entry {
                    id: id_text(numbered),
                },
                ItemRef::Entry {
                    id: id_text(no_ext),
                },
            ])
            .unwrap()
            .unwrap();

        assert_eq!(result.files, 3);
        assert!(
            result.skipped.is_empty(),
            "unexpected skipped: {}",
            result.skipped.len()
        );
        assert_eq!(std::fs::read(dest.join("photo.jpg")).unwrap(), b"OLD");
        assert_eq!(std::fs::read(dest.join("photo (2).jpg")).unwrap(), b"OLD2");
        assert_eq!(std::fs::read(dest.join("photo (3).jpg")).unwrap(), b"V1");
        assert_eq!(std::fs::read(dest.join("photo (4).jpg")).unwrap(), b"V2");
        assert!(!dest.join("photo (2) (2).jpg").exists());
        assert_eq!(std::fs::read(dest.join("README")).unwrap(), b"OLDRM");
        assert_eq!(std::fs::read(dest.join("README (2)")).unwrap(), b"RM");
        assert_eq!(result.renamed.len(), 3);
    }

    #[test]
    fn desktop_export_path_confinement_refuses_traversal_and_symlinks() {
        // Hostile vault paths must never plan to anything escaping dest.
        for bad in [
            "../escape.txt",
            "Trip/../../escape.txt",
            "/etc/passwd",
            "Trip\\..\\escape.txt",
            "Trip/\u{202E}gpj.exe",
            "Trip/\0null.txt",
            ".",
            "..",
            ".pyxis-folder",
        ] {
            let job = ExportJob {
                id: [1u8; 16],
                name: bad.into(),
                kind: EntryKind::File,
                size: 1,
                dates: EntryDates::default(),
                root: None,
            };
            assert!(
                plan_desktop_item(&job, false).is_err() && plan_desktop_item(&job, true).is_err(),
                "hostile name must be rejected: {bad:?}"
            );
        }

        // Windows mode sanitizes reserved device names and disallowed chars
        // in both folder segments and leaf names.
        let win_job = ExportJob {
            id: [2u8; 16],
            name: "Trip/CON/aux:1?.txt".into(),
            kind: EntryKind::File,
            size: 10,
            dates: EntryDates::default(),
            root: Some("Trip".into()),
        };
        let planned = plan_desktop_item(&win_job, true).unwrap();
        assert_eq!(planned.dirs, vec!["Trip", "_CON"]);
        assert_eq!(planned.file.as_deref(), Some("aux_1_.txt"));

        // Pre-existing symlink directory inside dest is refused (never followed).
        #[cfg(unix)]
        {
            let tmp = tempfile::tempdir().unwrap();
            let outside = tmp.path().join("outside");
            let dest = tmp.path().join("dest");
            std::fs::create_dir_all(&outside).unwrap();
            std::fs::create_dir_all(&dest).unwrap();
            std::os::unix::fs::symlink(&outside, dest.join("Trip")).unwrap();

            let mut created = HashSet::new();
            let err = ensure_export_dirs(&dest, &["Trip".into(), "day1".into()], &mut created)
                .unwrap_err();
            assert!(
                err.message.to_lowercase().contains("symbolic link"),
                "{}",
                err.message
            );
            assert!(std::fs::read_dir(&outside).unwrap().next().is_none());
        }
    }

    /// Locking the vault before the export runs writes nothing at all.
    #[test]
    fn folder_export_after_lock_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let (_h, key, lock, container) = pyxis_core::container::Container::create_for_tests(
            tmp.path(),
            b"testpass1",
            pyxis_core::vault::Algorithm::DEFAULT,
            1024,
            64,
        )
        .unwrap();
        let session =
            std::sync::Arc::new(Session::new(tmp.path().to_path_buf(), key, lock, container));
        let a = session
            .container_add_from_reader("a.txt", 1, &mut std::io::Cursor::new(b"a"))
            .unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let svc = export_service(session.clone(), dest.clone());
        session
            .closed
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let err = match svc.fm_export(vec![ItemRef::Entry { id: id_text(a) }]) {
            Err(e) => e,
            Ok(_) => panic!("a locked vault must not export"),
        };
        assert_eq!(err.code, "vault-locked");
        assert!(
            std::fs::read_dir(&dest).unwrap().next().is_none(),
            "nothing may be written to the destination"
        );
    }
}
