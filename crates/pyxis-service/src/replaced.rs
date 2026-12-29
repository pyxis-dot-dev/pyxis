//! What happens when another program, usually a sync app, replaces the open
//! vault's files.
//!
//! pyxis-core notices it and refuses to save ([`ContainerError::ChangedOnDisk`]).
//! The version open here then exists only through our open file handle, so the
//! page is told at once ([`crate::EventSink::vault_file_replaced`]) and offers
//! to keep it as a copy next to the vault.

use crate::errors::AppError;
use crate::platform::{Feature, MAX_VAULT_NAME_CHARS};
use crate::{AppService, Session, guard};
use pyxis_core::container::ContainerError;
use pyxis_core::problem::Problem;
use pyxis_core::vault::{EntryId, Header};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

const COPY_LABEL: &str = "Copying your version…";

/// Numbered copies tried before giving up on a free name.
const MAX_COPIES: u32 = 99;

impl Session {
    /// Is `vault.pxc` on the disk still the version that is open here?
    pub fn check_container_file(&self) -> Result<(), AppError> {
        self.with_container_res(|c| c.check_file())
    }

    /// Are the vault's files, and the ones with the data of this entry, still
    /// where they were saved?
    pub fn check_saved(&self, id: &EntryId) -> Result<(), AppError> {
        self.with_container_res(|c| c.check_saved(id))
    }

    /// An error for the page, of something that was to change the vault. One
    /// that is in another app knows more about why that did not work.
    pub(crate) fn container_error(&self, e: ContainerError) -> AppError {
        let is_unreachable = matches!(e, ContainerError::Unreachable);
        let error = self.read_error(e);
        let remote = self.remote.as_ref().filter(|_| is_unreachable);
        (remote.and_then(|remote| remote.take_save_error())).unwrap_or(error)
    }

    /// A container error for the page. A replaced file is also announced,
    /// because the change that noticed it may have been a background one.
    pub(crate) fn read_error(&self, e: ContainerError) -> AppError {
        if matches!(e, ContainerError::ChangedOnDisk) && self.remote.is_some() {
            // The copy that is open here is not the vault.
            return AppError::kind(Problem::VaultChanged);
        }
        if matches!(e, ContainerError::ChangedOnDisk) && !self.closed.load(Ordering::SeqCst) {
            let events = guard(&self.events).clone();
            if let Some(events) = events {
                events.vault_file_replaced();
            }
        }
        AppError::of(e)
    }
}

/// "Photos (my version)", then "Photos (my version 2)", and so on. A long
/// name is cut to what a vault may be called on every platform.
fn copy_name(vault: &str, n: u32) -> String {
    let suffix = match n {
        1 => " (my version)".to_owned(),
        n => format!(" (my version {n})"),
    };
    let room = MAX_VAULT_NAME_CHARS - suffix.chars().count();
    let base: String = vault.chars().take(room).collect();
    format!("{}{suffix}", base.trim_end())
}

/// The first free name for a copy of `vault` in `parent`.
fn free_copy_dir(parent: &Path, vault: &str) -> Result<PathBuf, AppError> {
    (1..=MAX_COPIES)
        .map(|n| parent.join(copy_name(vault, n)))
        .find(|dir| fs::symlink_metadata(dir).is_err())
        .ok_or_else(|| {
            AppError::with(
                Problem::AlreadyExists,
                "There are already too many copies of this vault here.",
            )
        })
}

impl AppService {
    /// Copies the version that is open here into a new vault folder next to
    /// this vault, or into a folder the user picks (`choose_place`, computers
    /// only). Same password, keyfile and recovery key. Returns the new
    /// folder; `None` when the folder picker was cancelled.
    pub fn save_open_version(&self, choose_place: bool) -> Result<Option<String>, AppError> {
        self.check_feature(Feature::SaveVaults)?;
        self.ensure_not_rekeying()?;
        let session = self.current_session().ok_or_else(AppError::locked)?;
        let picked = if choose_place {
            self.check_feature(Feature::FolderPicker)?;
            let ticket = self.picker.begin();
            let picked = self
                .providers
                .picker
                .pick_folder(Some("Choose where to keep your version"))?;
            drop(ticket);
            let Some(dir) = picked else {
                return Ok(None);
            };
            self.same_open_session(&session)?;
            Some(dir)
        } else {
            None
        };
        let parent = match &picked {
            Some(dir) => dir.as_path(),
            None => session.dir.parent().unwrap_or(&session.dir),
        };
        let vault = session
            .dir
            .file_name()
            .map_or_else(|| "Vault".into(), |n| n.to_string_lossy());
        let dest = free_copy_dir(parent, &vault)?;
        self.check_vault_location(&dest)?;
        let header = Header::from_bytes(&session.header_bytes()).map_err(AppError::of)?;

        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let mut progress = |done: u64, total: u64| {
            if !session.closed.load(Ordering::SeqCst) {
                self.emit_progress(COPY_LABEL.into(), done, total);
            }
        };
        let stop = || cancel.load(Ordering::SeqCst) || session.closed.load(Ordering::SeqCst);
        let copied =
            session.with_container_res(|c| c.save_copy(&header, &dest, &mut progress, &stop));
        // The last update must not stay up as a progress bar.
        self.emit_progress(String::new(), 0, 0);
        copied.map_err(|e| {
            if e.code != Problem::VaultFileReplaced.code() {
                return e;
            }
            let mut e = AppError::with(
                Problem::VaultFileReplaced,
                "The other program wrote its version into the same file, so the version that was \
                 open here can't be copied any more.",
            );
            e.hint = "Lock the vault and unlock it again to see what is in it now. Your sync app \
                      may still have the older version."
                .into();
            e
        })?;
        self.remember_recovered_vault(&dest);
        Ok(Some(dest.display().to_string()))
    }
}

#[cfg(test)]
mod tests;
