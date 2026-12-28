//! Quick unlock for the list of vaults (Android), with the same rules, files
//! and Keystore keys as for a vault (`crate::quick`). What the fingerprint
//! releases is the key of `vaults.pxsf`, never its password.

use super::read_file;
use super::{LIST_FILE, ListState, from_plain, list_error, list_is_locked, no_folder, open_file};
use crate::errors::AppError;
use crate::quick::flow::{self, Place, Status};
use crate::quick::policy::Policy;
use crate::quick::read_now;
use crate::{AppService, guard};
use pyxis_core::problem::Problem;
use pyxis_core::single_file::{SealedFile, SingleFileError};
use std::path::PathBuf;
use zeroize::Zeroizing;

impl AppService {
    /// Its place, and the file it opens.
    fn list_quick_place(&self) -> Result<(Place, PathBuf), AppError> {
        let dir = guard(&self.config_dir).clone().ok_or_else(no_folder)?;
        let file = dir.join(LIST_FILE);
        Ok((Place::of_list(&self.quick_root()?, &file), file))
    }

    pub fn list_quick_status(&self) -> Result<Status, AppError> {
        let ks = self.require_keystore()?;
        if self.list_state() == ListState::Off {
            return Ok(Status::off(None));
        }
        let (place, file) = self.list_quick_place()?;
        let _files = guard(&self.quick.files);
        let here = self.quick_password_here(&file);
        Ok(flow::status(&place, ks, &read_now(ks), here))
    }

    /// Switches it on for the open list. The password has to be typed for it.
    pub fn list_quick_enable(&self, password: Zeroizing<String>) -> Result<(), AppError> {
        let ks = self.require_keystore()?;
        if self.list_state() != ListState::Unlocked {
            return Err(list_is_locked());
        }
        let dir = guard(&self.config_dir).clone().ok_or_else(no_folder)?;
        let (sealed, _) = open_file(&dir, &password)?;
        drop(password);
        let (place, file) = self.list_quick_place()?;
        let keep = self.quick_aliases_in_use();
        let now = read_now(ks);
        let _ticket = self.picker.begin();
        {
            let _files = guard(&self.quick.files);
            // No prompt by itself: locking the list would ask for the finger at once.
            flow::enable(
                &place,
                sealed.key(),
                ks,
                Policy::DEFAULT,
                false,
                &now,
                &keep,
            )?;
        }
        guard(&self.quick.password_here).insert(file);
        Ok(())
    }

    pub fn list_quick_unlock(&self) -> Result<(), AppError> {
        let ks = self.require_keystore()?;
        let Some(locked) = self.list_locked_since() else {
            return Ok(());
        };
        let dir = guard(&self.config_dir).clone().ok_or_else(no_folder)?;
        let (place, file) = self.list_quick_place()?;
        let here = self.quick_password_here(&file);
        let key = {
            let _files = guard(&self.quick.files);
            flow::unlock(&place, ks, &read_now(ks), here)?
        };
        // Not before: the prompt itself may take the app to the background.
        self.app_is_here();
        let sealed = read_file(&dir).map_err(AppError::of)?;
        let opened = SealedFile::open_with(key, &sealed);
        let (sealed, plain) = opened.map_err(|e| match e {
            // The fingerprint was right, so it is not the password.
            SingleFileError::WrongPasswordOrCorrupted => AppError::kind(Problem::Damaged),
            other => list_error(other),
        })?;
        self.open_list(locked, sealed, from_plain(&plain)?)
    }

    pub fn list_quick_disable(&self) -> Result<(), AppError> {
        self.require_keystore()?;
        self.forget_list_quick();
        Ok(())
    }

    /// The list has another password now, or none.
    pub(super) fn forget_list_quick(&self) {
        let (Some(ks), Ok((place, file))) =
            (self.providers.keystore.as_deref(), self.list_quick_place())
        else {
            return;
        };
        guard(&self.quick.password_here).remove(&file);
        if place.is_set_up() {
            let _files = guard(&self.quick.files);
            flow::disable(&place, ks);
        }
    }

    /// After the list's password was typed.
    pub(super) fn list_password_typed(&self) {
        let (Some(ks), Ok((place, file))) =
            (self.providers.keystore.as_deref(), self.list_quick_place())
        else {
            return;
        };
        guard(&self.quick.password_here).insert(file);
        if place.is_set_up() {
            let _files = guard(&self.quick.files);
            // It then asks for the password earlier than it has to.
            if let Err(e) = flow::password_typed(&place, ks, &read_now(ks)) {
                eprintln!("pyxis: quick unlock's state isn't saved: {}", e.code);
            }
        }
    }
}

#[cfg(test)]
mod tests;
