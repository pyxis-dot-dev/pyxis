//! Merging another copy of the vault into the open one.
//!
//! The page first asks which copies there are ([`AppService::merge_copies`]),
//! or lets the user pick a folder. [`AppService::open_merge`] opens one of
//! them read-only, compares it and says what a merge would do. After the user
//! decided the open questions, [`AppService::run_merge`] does it in one save.
//! What stays is decided in pyxis-core (`container/merge/rule.rs`).
//!
//! The other copy is never changed or deleted.

use crate::errors::AppError;
use crate::platform::Feature;
use crate::{AppService, Session, classify, guard, parse_id};
use pyxis_core::container::{
    self, MergeChoices, MergePlan, MergeReport, MergeVersion, OtherCopy, OtherState,
};
use pyxis_core::problem::Problem;
use pyxis_core::store::{self, to_hex};
use pyxis_core::vault::{self, Header};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::UNIX_EPOCH;
use zeroize::Zeroizing;

const COMPARE_LABEL: &str = "Comparing the two copies…";
const MERGE_LABEL: &str = "Merging…";

/// Folders next to the vault that are looked at for copies of it.
const MAX_SIBLINGS: usize = 1000;

/// Another copy that can be merged into the open vault.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MergeCopy {
    /// What [`AppService::open_merge`] takes.
    pub path: String,
    pub name: String,
    /// A vault folder of its own, and not a file in the open vault's folder.
    pub is_folder: bool,
    /// What another device saved in the same synced folder at the same time.
    /// It has no name.
    pub is_other_device: bool,
    /// When the copy was last written, in seconds since 1970.
    pub modified: Option<i64>,
    pub needs_password: bool,
    pub needs_keyfile: bool,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MergeSide {
    /// The name it gets if both versions are kept.
    pub name: String,
    pub size: u64,
    /// In seconds since 1970, by the clock of the device that saved it.
    pub saved_at: Option<i64>,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MergeConflictItem {
    pub id: String,
    pub ours: MergeSide,
    pub theirs: MergeSide,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MergeUnsureItem {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub is_ours: bool,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MergeRename {
    pub from: String,
    pub to: String,
}

/// What a merge would do.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MergePreview {
    /// If not, the files of the other vault are only added.
    pub same_vault: bool,
    /// If not, the last change of the other copy may be missing.
    pub complete: bool,
    pub nothing_new: bool,
    pub added: Vec<String>,
    pub updated: Vec<String>,
    pub deleted: Vec<String>,
    pub renamed: Vec<MergeRename>,
    /// How many files change in the trash only.
    pub in_trash: u64,
    pub retagged: u64,
    pub conflicts: Vec<MergeConflictItem>,
    pub unsure: Vec<MergeUnsureItem>,
    pub skipped: u64,
    pub tags_left_out: u64,
    pub bytes: u64,
}

impl From<&MergeVersion> for MergeSide {
    fn from(v: &MergeVersion) -> MergeSide {
        MergeSide {
            name: v.name.clone(),
            size: v.size,
            saved_at: v.saved_at,
        }
    }
}

impl From<&MergeReport> for MergePreview {
    fn from(r: &MergeReport) -> MergePreview {
        MergePreview {
            same_vault: r.same_vault,
            complete: r.complete,
            nothing_new: r.is_nothing_new(),
            added: r.added.clone(),
            updated: r.updated.clone(),
            deleted: r.deleted.clone(),
            renamed: (r.renamed.iter().cloned())
                .map(|(from, to)| MergeRename { from, to })
                .collect(),
            in_trash: r.in_trash as u64,
            retagged: r.retagged as u64,
            conflicts: (r.conflicts.iter())
                .map(|c| MergeConflictItem {
                    id: to_hex(&c.id),
                    ours: (&c.ours).into(),
                    theirs: (&c.theirs).into(),
                })
                .collect(),
            unsure: (r.unsure.iter())
                .map(|u| MergeUnsureItem {
                    id: to_hex(&u.id),
                    name: u.name.clone(),
                    size: u.size,
                    is_ours: u.is_ours,
                })
                .collect(),
            skipped: r.skipped as u64,
            tags_left_out: r.tags_left_out as u64,
            bytes: r.bytes,
        }
    }
}

/// What the user decided. Nothing means: keep it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MergeDecision {
    /// Conflicts of which only this vault's version is kept.
    pub keep_ours: Vec<String>,
    /// Conflicts of which only the other copy's version is kept.
    pub keep_theirs: Vec<String>,
    /// Unsure files to delete.
    pub delete: Vec<String>,
}

impl MergeDecision {
    fn to_choices(&self) -> Result<MergeChoices, AppError> {
        let mut choices = MergeChoices::default();
        for (ids, ours) in [(&self.keep_ours, true), (&self.keep_theirs, false)] {
            for id in ids {
                choices.keep_only.insert(parse_id(id)?, ours);
            }
        }
        for id in &self.delete {
            choices.delete.insert(parse_id(id)?);
        }
        Ok(choices)
    }
}

/// The merge that is on the screen. Holds the other copy's key, so it goes
/// with the session.
#[derive(Default)]
pub(crate) struct MergeState {
    /// The folder the user picked.
    picked: Option<PathBuf>,
    /// The digest of the keyfile the user chose for the other vault.
    keyfile: Option<Zeroizing<[u8; 32]>>,
    open: Option<Arc<(OtherCopy, MergePlan)>>,
    /// Goes up when the page goes to another copy, or closes. A comparison
    /// that is still running for the last one then stops.
    turn: u64,
}

impl MergeState {
    fn start_over(&mut self) {
        *self = MergeState {
            turn: self.turn + 1,
            ..MergeState::default()
        };
    }
}

fn modified(path: &Path) -> Option<i64> {
    let time = fs::metadata(path).and_then(|m| m.modified()).ok()?;
    let secs = time.duration_since(UNIX_EPOCH).ok()?.as_secs();
    i64::try_from(secs).ok()
}

fn name_of(path: &Path) -> String {
    path.file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
}

impl Session {
    fn has_key_of(&self, header: &Header) -> Result<bool, AppError> {
        self.with_key(|key| {
            Ok(header.algorithm == key.algorithm() && header.verify_mac(key).is_ok())
        })
    }

    fn copy_in_folder(&self, dir: &Path, header: &Header) -> Result<MergeCopy, AppError> {
        let same_key = self.has_key_of(header)?;
        Ok(MergeCopy {
            path: dir.display().to_string(),
            name: name_of(dir),
            is_folder: true,
            is_other_device: false,
            modified: if crate::synced::is_synced(header) {
                (container::pack_files(dir).map_err(AppError::of)?.iter())
                    .filter_map(|file| modified(&dir.join(&file.path)))
                    .max()
            } else {
                modified(&dir.join(store::CONTAINER_FILE))
            },
            needs_password: !same_key,
            needs_keyfile: !same_key && header.requires_keyfile(),
        })
    }

    /// What other devices saved at the same time, also what has arrived
    /// since the vault was unlocked.
    fn other_states(&self) -> Result<Vec<OtherState>, AppError> {
        self.with_container_mut_res(|c| {
            c.look_for_states()?;
            Ok(c.other_states())
        })
    }

    /// Conflict copies in the vault's folder, then the folders next to it
    /// with a copy of this vault, such as "Photos (my version)".
    fn find_copies(&self) -> Result<Vec<MergeCopy>, AppError> {
        if self.remote.is_some() {
            return Ok(Vec::new());
        }
        let files = container::find_copies(&self.dir).map_err(AppError::of)?;
        let copy = |path: &Path, name, modified| MergeCopy {
            path: path.display().to_string(),
            name,
            is_folder: false,
            is_other_device: false,
            modified,
            needs_password: false,
            needs_keyfile: false,
        };
        let mut copies: Vec<MergeCopy> = (self.other_states()?.iter())
            .map(|state| MergeCopy {
                is_other_device: true,
                ..copy(&state.file, String::new(), Some(state.saved_at))
            })
            .collect();
        copies.extend(
            files
                .iter()
                .map(|path| copy(path, name_of(path), modified(path))),
        );
        // Not being allowed to list the parent folder is no reason to hide
        // the copies in the vault's own.
        let siblings = self.dir.parent().and_then(|dir| fs::read_dir(dir).ok());
        let siblings = (siblings.into_iter().flatten().flatten())
            .filter(|entry| entry.file_type().is_ok_and(|t| t.is_dir()));
        let own = fs::canonicalize(&self.dir).ok();
        let mut folders = Vec::new();
        for entry in siblings.take(MAX_SIBLINGS) {
            let dir = entry.path();
            if fs::canonicalize(&dir).ok() != own
                && dir.join(store::HEADER_FILE).is_file()
                && let Ok(header) = store::read_header(&dir)
                && self.has_key_of(&header)?
            {
                folders.push(self.copy_in_folder(&dir, &header)?);
            }
        }
        folders.sort_by(|a, b| a.name.cmp(&b.name));
        copies.extend(folders);
        Ok(copies)
    }
}

impl AppService {
    /// The copies of the open vault that are next to it.
    pub fn merge_copies(&self) -> Result<Vec<MergeCopy>, AppError> {
        self.ensure_not_rekeying()?;
        self.with_session(|session| session.find_copies())
    }

    /// Lets the user choose another vault folder to merge (computers only).
    /// `None` when the picker was cancelled.
    pub fn pick_merge_folder(&self) -> Result<Option<MergeCopy>, AppError> {
        self.check_feature(Feature::FolderPicker)?;
        let session = self.current_session().ok_or_else(AppError::locked)?;
        let ticket = self.picker.begin();
        let title = Some("Choose the vault folder to merge");
        let picked = self.providers.picker.pick_folder(title)?;
        drop(ticket);
        let Some(dir) = picked else {
            return Ok(None);
        };
        self.same_open_session(&session)?;
        let refuse = |why| Err(AppError::with(Problem::InvalidInput, why));
        if classify(&dir)? != "vault" {
            return refuse("That folder isn't a vault.");
        }
        if fs::canonicalize(&dir).ok() == fs::canonicalize(&session.dir).ok() {
            return refuse("That is the vault that is open here.");
        }
        let header = store::read_header(&dir).map_err(AppError::of)?;
        self.check_layout(&header)?;
        let copy = session.copy_in_folder(&dir, &header)?;
        let mut state = guard(&session.merge);
        state.start_over();
        state.picked = Some(dir);
        Ok(Some(copy))
    }

    /// Lets the user choose the keyfile of the other vault. Returns its name.
    pub fn pick_merge_keyfile(&self) -> Result<Option<String>, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        let Some((name, digest)) = self.choose_keyfile()? else {
            return Ok(None);
        };
        self.same_open_session(&session)?;
        guard(&session.merge).keyfile = Some(digest);
        Ok(Some(name))
    }

    /// Opens a copy that [`Self::merge_copies`] or [`Self::pick_merge_folder`]
    /// named, read-only, and says what merging it would do.
    pub fn open_merge(
        &self,
        path: &str,
        password: Option<Zeroizing<String>>,
    ) -> Result<MergePreview, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        self.ensure_not_rekeying()?;
        session.require_mutable()?;
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let path = PathBuf::from(path);
        let (turn, picked) = {
            let mut state = guard(&session.merge);
            state.open = None;
            state.turn += 1;
            (state.turn, state.picked.as_ref() == Some(&path))
        };
        if !picked && !(session.find_copies()?.iter()).any(|c| Path::new(&c.path) == path) {
            return Err(AppError::with(
                Problem::NotFound,
                "That copy is not there any more.",
            ));
        }
        self.emit_progress(COMPARE_LABEL.into(), 0, 0);
        // Unlocking the other vault can take long. Locking this one must not
        // wait for it.
        let other = self.open_other_copy(&session, &path, password);
        let result = other.and_then(|other| {
            self.with_checked_session(|current| {
                self.same_open_session(&session)?;
                let stop = || {
                    cancel.load(Ordering::SeqCst)
                        || current.closed.load(Ordering::SeqCst)
                        || guard(&current.merge).turn != turn
                };
                let plan = current.with_container_res(|c| c.plan_merge(&other, &stop))?;
                let preview = plan.report().into();
                let mut state = guard(&current.merge);
                if current.closed.load(Ordering::SeqCst) {
                    return Err(AppError::locked());
                }
                if state.turn != turn {
                    return Err(AppError::kind(Problem::Cancelled));
                }
                state.open = Some(Arc::new((other, plan)));
                Ok(preview)
            })
        });
        // The last update must not stay up as a progress bar.
        self.emit_progress(String::new(), 0, 0);
        match result {
            Err(_) if session.closed.load(Ordering::SeqCst) => Err(AppError::locked()),
            result => result,
        }
    }

    fn open_other_copy(
        &self,
        session: &Session,
        path: &Path,
        password: Option<Zeroizing<String>>,
    ) -> Result<OtherCopy, AppError> {
        if (session.other_states()?.iter()).any(|state| state.file == path) {
            return session.with_container_res(|c| OtherCopy::open_state(c, path));
        }
        if !path.is_dir() {
            return session.with_container_res(|c| OtherCopy::open_file(c, path));
        }
        let header = store::read_header(path).map_err(AppError::of)?;
        self.check_layout(&header)?;
        if let Some(other) = session.with_container_res(|c| OtherCopy::open_folder(c, path))? {
            return Ok(other);
        }
        let password = password.ok_or_else(|| {
            AppError::with(Problem::InvalidInput, "Enter the password of that vault.")
        })?;
        let chosen = guard(&session.merge).keyfile.clone();
        let keyfile = chosen
            .or_else(|| session.current_keyfile_digest())
            .filter(|_| header.requires_keyfile());
        let key = vault::unlock_with_keyfile(&header, password.as_bytes(), keyfile.as_deref())
            .map_err(AppError::of)?;
        OtherCopy::open_vault(path, key).map_err(AppError::of)
    }

    /// Does what the last [`Self::open_merge`] said, with the user's
    /// decisions. `grow`: the vault may grow for it, whatever the settings
    /// say.
    pub fn run_merge(&self, decision: &MergeDecision, grow: bool) -> Result<(), AppError> {
        let choices = decision.to_choices()?;
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        // A merge goes on if the page is closed meanwhile.
        let result = self.with_checked_session(|session| {
            let Some(open) = guard(&session.merge).open.clone() else {
                return Err(AppError::from("Choose the copy to merge first."));
            };
            let mut progress = |done: u64, total: u64| {
                if !session.closed.load(Ordering::SeqCst) {
                    self.emit_progress(MERGE_LABEL.into(), done, total);
                }
            };
            let stop = || cancel.load(Ordering::SeqCst) || session.closed.load(Ordering::SeqCst);
            if grow {
                session.set_auto_grow(true);
            }
            let result = session.container_merge(&open.0, &open.1, &choices, &mut progress, &stop);
            self.apply_container_grow_from_settings(session);
            result?;
            let mut state = guard(&session.merge);
            if (state.open.as_ref()).is_some_and(|now| Arc::ptr_eq(now, &open)) {
                state.start_over();
            }
            Ok(())
        });
        self.emit_progress(String::new(), 0, 0);
        result
    }

    /// Lets go of the other copy and its key, and stops comparing it.
    pub fn close_merge(&self) {
        if let Some(session) = self.current_session() {
            guard(&session.merge).start_over();
        }
    }
}

#[cfg(test)]
mod tests;
