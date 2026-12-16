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
use pyxis_core::container::{ContainerChanges, ContainerError};
use pyxis_core::ops::{self, Decision, Source};
use pyxis_core::store;
use pyxis_core::vault::EntryId;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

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
fn forget_cached(session: &Session, ids: &[EntryId]) {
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

fn delete_items(session: &Session, srcs: &[Source]) -> Result<DeleteResult, AppError> {
    session.require_mutable()?;
    let listed = session.container_list()?;
    let existing: HashSet<EntryId> = listed.iter().map(|e| e.id).collect();
    let mut result = DeleteResult::default();
    let mut deletes = Vec::new();
    let mut seen = HashSet::new();
    for source in srcs {
        match source {
            Source::Entry(id) => {
                if existing.contains(id) {
                    if seen.insert(*id) {
                        deletes.push(*id);
                    }
                } else {
                    result
                        .errors
                        .push(AppError::of(ContainerError::NotFound).message);
                }
            }
            Source::Folder(path) => {
                let prefix = format!("{path}/");
                let mut matched = false;
                for entry in &listed {
                    if entry.name == *path || entry.name.starts_with(&prefix) {
                        matched = true;
                        if seen.insert(entry.id) {
                            deletes.push(entry.id);
                        }
                    }
                }
                if !matched {
                    result
                        .errors
                        .push(format!("{path}: that folder is not in this vault"));
                }
            }
        }
    }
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

/// One file to decrypt out of the vault, found by [`export_jobs`].
#[derive(Debug, Clone)]
pub struct ExportJob {
    pub id: EntryId,
    /// Its full name in the vault ("Trip/day1/a.jpg").
    pub name: String,
    pub size: u64,
    /// The selected folder it was found in ("Trip"); `None` when the file
    /// itself was selected.
    pub root: Option<String>,
}

/// The vault's folder walk for Export (and Android's Save to device): each
/// selected file, and every entry inside each selected folder, in order.
/// A folder that isn't in the vault is an error.
pub fn export_jobs(session: &Session, srcs: &[Source]) -> Result<Vec<ExportJob>, AppError> {
    if session.closed.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(AppError::locked());
    }
    let mut jobs = Vec::new();
    for source in srcs {
        match source {
            Source::Entry(id) => {
                let (name, size) = session.container_meta(id)?;
                jobs.push(ExportJob {
                    id: *id,
                    name,
                    size,
                    root: None,
                });
            }
            Source::Folder(path) => {
                let listed = session.container_list()?;
                let members: Vec<_> = listed
                    .into_iter()
                    .filter(|e| e.name == *path || e.name.starts_with(&format!("{path}/")))
                    .collect();
                if members.is_empty() {
                    return Err(AppError::from(format!(
                        "{path}: that folder is not in this vault"
                    )));
                }
                for entry in members {
                    jobs.push(ExportJob {
                        id: entry.id,
                        name: entry.name,
                        size: entry.size,
                        root: Some(path.clone()),
                    });
                }
            }
        }
    }
    Ok(jobs)
}

fn export_container_entries(
    service: &AppService,
    expected: std::sync::Arc<Session>,
    srcs: Vec<Source>,
) -> Result<Option<ExportResult>, AppError> {
    use std::io::Write;
    let jobs: Vec<_> = export_jobs(&expected, &srcs)?
        .into_iter()
        .map(|j| (j.id, j.name, j.size))
        .collect();

    let Some(dest) = service
        .providers
        .picker
        .pick_folder(Some("Export to folder"))?
    else {
        return Ok(None);
    };
    service.same_open_session(&expected)?;
    let cancel = service.reset_cancel();
    let shown = dest.display().to_string();
    let session = service.same_open_session(&expected)?;
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut skipped = Vec::new();
    let mut cancelled = false;
    for (id, name, size) in jobs {
        if cancel.load(std::sync::atomic::Ordering::SeqCst)
            || session.closed.load(std::sync::atomic::Ordering::SeqCst)
        {
            cancelled = true;
            break;
        }
        let dest_file = dest.join(crate::safe_file_name(&name));
        // O_EXCL directly under the user-chosen name: the file comes into
        // existence atomically or not at all — no `.gvtmp` staging, no
        // rename race. An existing file counts as taken, and O_EXCL never
        // follows symlinks, so a dangling symlink counts as taken too.
        let file = match store::create_new_file(&dest_file) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                skipped.push(ItemProblem {
                    from: name,
                    reason: "a file with that name already exists".into(),
                });
                continue;
            }
            Err(e) => {
                skipped.push(ItemProblem {
                    from: name,
                    reason: AppError::of(e).message,
                });
                continue;
            }
        };
        // From here the file is plaintext on disk: if anything fails (an
        // error, a cancel, a lock, a panic unwind) the guard unlinks the
        // partial output.
        let mut guard = store::UnlinkOnDrop::new(&dest_file);
        let result = (|| {
            let mut out = std::io::BufWriter::new(file);
            session.container_export(&id, &mut out)?;
            out.flush().map_err(AppError::of)?;
            out.get_ref().sync_all().map_err(AppError::of)?;
            drop(out);
            Ok::<(), AppError>(())
        })();
        match result {
            Err(e) => {
                drop(guard);
                skipped.push(ItemProblem {
                    from: name,
                    reason: e.message,
                });
                continue;
            }
            Ok(()) => guard.disarm(),
        }
        files += 1;
        bytes = bytes.saturating_add(size);
    }
    Ok(Some(ExportResult {
        dest: shown,
        files,
        folders: 0,
        bytes,
        skipped,
        renamed: Vec::new(),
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

fn container_undo(session: &Session, wanted: &[(EntryId, String)]) -> Result<OpResult, AppError> {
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

    /// Folder export: files are written DIRECTLY under the user-chosen
    /// names (never a `.gvtmp`), owner-only, taken names are skipped
    /// atomically (including dangling symlinks), and a job that fails
    /// mid-stream leaves nothing behind.
    #[test]
    fn folder_export_writes_directly_and_cleans_up_failures() {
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
        let good = session
            .container_add_from_reader("good.txt", 3, &mut std::io::Cursor::new(b"AAA"))
            .unwrap();
        let taken = session
            .container_add_from_reader("taken.txt", 3, &mut std::io::Cursor::new(b"new"))
            .unwrap();
        let gone = session
            .container_add_from_reader("gone.txt", 3, &mut std::io::Cursor::new(b"new"))
            .unwrap();
        let _sub = session.container_mkdir("sub").unwrap();
        let _inner = session
            .container_add_from_reader("sub/inner.txt", 3, &mut std::io::Cursor::new(b"BBB"))
            .unwrap();

        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        // A real file and a dangling symlink both count as taken.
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

        // good.txt and inner.txt were written (plus gone.txt on non-Unix where
        // no dangling symlink was pre-created); taken.txt (existing file),
        // gone.txt (dangling symlink, Unix) and the folder entry "sub"
        // (not a file: fails mid-stream) were skipped.
        #[cfg(unix)]
        let (expected_files, expected_skips) = (2, 3);
        #[cfg(not(unix))]
        let (expected_files, expected_skips) = (3, 2);
        assert_eq!(result.files, expected_files);
        assert_eq!(result.skipped.len(), expected_skips);
        assert!(!result.cancelled);

        assert_eq!(std::fs::read(dest.join("good.txt")).unwrap(), b"AAA");
        assert_eq!(std::fs::read(dest.join("inner.txt")).unwrap(), b"BBB");
        #[cfg(not(unix))]
        assert_eq!(std::fs::read(dest.join("gone.txt")).unwrap(), b"new");
        // The taken file was never touched.
        assert_eq!(std::fs::read(dest.join("taken.txt")).unwrap(), b"keep me");
        // The failed folder job left no partial file.
        assert!(!dest.join("sub").exists(), "failed job must be unlinked");
        // And nothing else: no .gvtmp, no leftovers.
        let mut names: Vec<String> = std::fs::read_dir(&dest)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        let mut expected = vec!["gone.txt", "good.txt", "inner.txt", "taken.txt"];
        expected.sort_unstable();
        assert_eq!(
            names,
            expected.into_iter().map(String::from).collect::<Vec<_>>(),
            "no .gvtmp or partial files may exist"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode_of =
                |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode_of(&dest.join("good.txt")), 0o600);
            assert_eq!(mode_of(&dest.join("inner.txt")), 0o600);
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
