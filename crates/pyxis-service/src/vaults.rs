//! The start screen's list of vaults, and what can be done with one there
//! without opening it. What the list holds is in vault_list.rs, and its
//! password in list_lock.rs.

use crate::errors::AppError;
use crate::list_lock::{ListState, list_is_locked};
use crate::platform::{self, Feature};
use crate::vault_list::{MAX_LABEL_CHARS, MAX_PINNED_VAULTS, VaultList};
use crate::{
    AppService, FolderInfo, MoveResult, classify, guard, panel, relocate, remote, synced,
    vault_dir_of_header,
};
use pyxis_core::problem::Problem;
use pyxis_core::store::{self, HEADER_FILE};
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// A folder on a network drive that is gone can take minutes to say so. A vault
/// that doesn't answer in this time is shown as missing.
const PATIENCE: Duration = Duration::from_secs(2);

/// Where a vault on the list is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum VaultPlace {
    /// A folder on this device, or on a drive.
    Folder,
    /// In the app's own folder (Android). It goes with the app.
    App,
    /// In another app or on a server. It can only be viewed.
    Remote,
}

impl VaultPlace {
    pub fn as_str(self) -> &'static str {
        match self {
            VaultPlace::Folder => "folder",
            VaultPlace::App => "app",
            VaultPlace::Remote => "remote",
        }
    }
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct VaultItem {
    /// What every call about this vault wants: see vault_list.rs.
    pub id: String,
    /// What to call it: the name the user gave it, or that of its folder.
    pub name: String,
    pub folder_name: String,
    /// The folder it is in, shortly. Empty if that says nothing.
    pub place: String,
    pub kind: VaultPlace,
    /// It isn't there now: moved, deleted, or on a drive that isn't connected.
    pub missing: bool,
    pub pinned: bool,
    /// The last one that was opened.
    pub last: bool,
    /// Made for a synced folder.
    pub synced: bool,
    pub requires_keyfile: bool,
    /// Can be opened with a fingerprint.
    pub quick_unlock: bool,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct VaultListView {
    pub state: ListState,
    pub lock_with_vault: bool,
    /// Empty while the list is locked.
    pub vaults: Vec<VaultItem>,
}

/// What one look at a vault's folder says.
#[derive(Clone, Copy, Default)]
struct Look {
    is_there: bool,
    synced: bool,
    requires_keyfile: bool,
}

fn look_at(dir: &Path) -> Look {
    if !dir.join(HEADER_FILE).is_file() {
        return Look::default();
    }
    let header = store::read_header(dir).ok();
    Look {
        is_there: true,
        synced: header.as_ref().is_some_and(synced::is_synced),
        requires_keyfile: header.is_some_and(|header| header.requires_keyfile()),
    }
}

/// Looks at all of them at once, and waits [`PATIENCE`] for all together.
fn look_at_all(dirs: Vec<PathBuf>) -> HashMap<PathBuf, Look> {
    let (sender, looks) = mpsc::channel();
    for dir in dirs {
        let sender = sender.clone();
        // If there are no threads any more, the vault is shown as missing.
        let _ = std::thread::Builder::new()
            .name("pyxis-look".into())
            .spawn(move || {
                let look = look_at(&dir);
                // Nobody may be waiting any more.
                let _ = sender.send((dir, look));
            });
    }
    drop(sender);
    let end = Instant::now() + PATIENCE;
    let mut found = HashMap::new();
    while let Ok((dir, look)) = looks.recv_timeout(end.saturating_duration_since(Instant::now())) {
        found.insert(dir, look);
    }
    found
}

fn name_of(dir: &Path) -> Option<String> {
    Some(dir.file_name()?.to_string_lossy().into_owned())
}

fn not_listed() -> AppError {
    "That vault isn't on the list any more.".into()
}

fn not_there() -> AppError {
    AppError::with(Problem::NotFound, "That vault isn't there any more.")
}

impl AppService {
    /// Whether `dir` is right in the app's own vaults folder.
    fn is_in_app_folder(&self, dir: &Path) -> bool {
        (self.vaults_root().ok().flatten()).is_some_and(|root| dir.parent() == Some(root.as_path()))
    }

    /// Those in the app's own folder are listed anyway.
    pub(crate) fn belongs_on_the_list(&self, dir: &Path) -> bool {
        !self.is_in_app_folder(dir)
    }

    /// The id of the vault in `dir`.
    fn vault_id(&self, dir: &Path) -> Option<String> {
        if self.is_in_app_folder(dir) {
            return name_of(dir);
        }
        dir.to_str().map(str::to_owned)
    }

    /// The folder of a vault on the list.
    fn listed_vault(&self, id: &str) -> Result<PathBuf, AppError> {
        self.check_list_is_open()?;
        let dir = PathBuf::from(id);
        if dir.is_absolute() {
            if !guard(&self.settings).list.is_known(&dir) {
                return Err(not_listed());
            }
            return Ok(dir);
        }
        let root = self.vaults_root()?.ok_or_else(not_listed)?;
        platform::vault_dir(&root, id)
    }

    fn check_list_is_open(&self) -> Result<(), AppError> {
        match self.list_state() {
            ListState::Locked => Err(list_is_locked()),
            _ => Ok(()),
        }
    }

    /// What the user did with the list must not get lost quietly.
    fn save_list(&self) -> Result<(), AppError> {
        self.write_settings().map_err(AppError::of)
    }

    /// Changes the list, and saves it.
    fn change_list<T>(
        &self,
        f: impl FnOnce(&mut VaultList) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        self.check_list_is_open()?;
        let done = f(&mut guard(&self.settings).list)?;
        self.save_list()?;
        Ok(done)
    }

    pub fn list_vaults(&self) -> Result<VaultListView, AppError> {
        // The mirrors of vaults that aren't on the list go, if that is known.
        self.purge_mirrors();
        let state = self.list_state();
        let settings = guard(&self.settings).clone();
        let mut vaults = Vec::new();
        if state != ListState::Locked && !self.device.pyxis_os {
            vaults = self.listed(&settings.list)?;
        }
        Ok(VaultListView {
            state,
            lock_with_vault: settings.lock_list_with_vault,
            vaults,
        })
    }

    fn listed(&self, list: &VaultList) -> Result<Vec<VaultItem>, AppError> {
        let mut dirs: Vec<PathBuf> = Vec::new();
        let known = list.known_vaults.iter().map(PathBuf::from);
        for dir in list.last_vault_path().into_iter().chain(known) {
            if !dirs.contains(&dir) && !self.is_in_app_folder(&dir) {
                dirs.push(dir);
            }
        }
        dirs.extend(self.app_vaults()?);
        let looks = look_at_all(dirs.clone());
        let mut vaults: Vec<VaultItem> = (dirs.iter())
            .filter_map(|dir| {
                let look = looks.get(dir).copied().unwrap_or_default();
                self.vault_item(list, dir, look)
            })
            .collect();
        // Stable: the others stay as they are, the last one first.
        vaults.sort_by_key(|vault| {
            let pinned = list.pinned_vaults.iter().position(|id| *id == vault.id);
            (pinned.unwrap_or(usize::MAX), !vault.last)
        });
        Ok(vaults)
    }

    /// The vaults in the app's own folder, by name.
    fn app_vaults(&self) -> Result<Vec<PathBuf>, AppError> {
        let Some(root) = self.vaults_root()? else {
            return Ok(Vec::new());
        };
        let listing = match fs::read_dir(&root) {
            Ok(listing) => listing,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(AppError::of(e)),
        };
        let mut dirs: Vec<PathBuf> = (listing.flatten())
            .map(|item| item.path())
            .filter(|dir| {
                platform::check_android_location(false, Some(&root), dir).is_ok()
                    && dir.join(HEADER_FILE).is_file()
            })
            .collect();
        dirs.sort();
        Ok(dirs)
    }

    fn vault_item(&self, list: &VaultList, dir: &Path, look: Look) -> Option<VaultItem> {
        let id = self.vault_id(dir)?;
        let remote_name = self.remote_name(dir);
        let kind = match &remote_name {
            Some(_) => VaultPlace::Remote,
            None if self.is_in_app_folder(dir) => VaultPlace::App,
            None => VaultPlace::Folder,
        };
        let folder_name = remote_name
            .or_else(|| name_of(dir))
            .unwrap_or_else(|| dir.display().to_string());
        Some(VaultItem {
            name: list.label(&id).unwrap_or(&folder_name).to_owned(),
            folder_name,
            place: match kind {
                VaultPlace::Folder => relocate::short_place(dir),
                VaultPlace::App | VaultPlace::Remote => String::new(),
            },
            kind,
            missing: !look.is_there,
            pinned: list.is_pinned(&id),
            last: list.last_vault_path().as_deref() == Some(dir),
            synced: look.synced,
            requires_keyfile: look.requires_keyfile,
            quick_unlock: look.is_there && self.has_quick_unlock(dir),
            id,
        })
    }

    /// Picks a vault on the list, to be unlocked next.
    pub fn open_known_vault(&self, id: String) -> Result<FolderInfo, AppError> {
        let mut dir = self.listed_vault(&id)?;
        // Old settings can have the file.
        if dir.is_file() {
            dir = vault_dir_of_header(&dir)?;
        }
        self.check_vault_location(&dir)?;
        if classify(&dir).ok() != Some("vault") {
            return Err(not_there());
        }
        *guard(&self.pending) = Some(dir.clone());
        self.clear_pending_keyfile();
        Ok(self.folder_info(&dir))
    }

    /// Puts a vault on the list without opening it. `None` if the user chose
    /// none.
    pub fn add_existing_vault(&self) -> Result<Option<String>, AppError> {
        self.check_can_remember()?;
        let Some(dir) = self.pick_vault_dir()? else {
            return Ok(None);
        };
        self.add_vault_dir(&dir).map(Some)
    }

    /// The same with a folder, or the `vault.pxh` in it, that was dropped on
    /// the window.
    pub fn add_vault_path(&self, path: String) -> Result<String, AppError> {
        self.check_feature(Feature::FolderPicker)?;
        self.check_can_remember()?;
        let mut dir = PathBuf::from(path);
        if dir.is_file() {
            dir = vault_dir_of_header(&dir)?;
        }
        if !dir.is_absolute() {
            return Err(AppError::with(
                Problem::InvalidInput,
                "Pyxis can't use that folder.",
            ));
        }
        self.add_vault_dir(&dir)
    }

    fn check_can_remember(&self) -> Result<(), AppError> {
        if self.device.pyxis_os || self.device.tv {
            return Err(AppError::kind(Problem::NotOnThisDevice));
        }
        self.check_list_is_open()?;
        if !guard(&self.settings).remember_last_vault {
            return Err("Pyxis is set to remember no vaults (Settings).".into());
        }
        Ok(())
    }

    fn add_vault_dir(&self, dir: &Path) -> Result<String, AppError> {
        self.check_vault_location(dir)?;
        if classify(dir)? != "vault" {
            return Err(AppError::with(
                Problem::NotAVault,
                "That folder isn't a vault.",
            ));
        }
        let id = self.vault_id(dir).ok_or_else(|| {
            AppError::with(
                Problem::InvalidInput,
                "Pyxis can't remember a folder with that name.",
            )
        })?;
        if self.is_in_app_folder(dir) {
            return Ok(id);
        }
        self.change_list(|list| {
            list.remember_known(dir);
            if !list.is_known(dir) {
                return Err(AppError::with(
                    Problem::InvalidInput,
                    "Pyxis can't remember a folder with that name.",
                ));
            }
            Ok(id)
        })
    }

    /// Lets the user choose a vault. Not one in another app.
    pub(crate) fn pick_vault_dir(&self) -> Result<Option<PathBuf>, AppError> {
        let _ticket = self.picker.begin();
        #[cfg(target_os = "android")]
        if crate::Platform::CURRENT.vaults_anywhere() {
            let Some(dir) = self.providers.picker.pick_real_folder()? else {
                return Ok(None);
            };
            self.check_vault_location(&dir)?;
            if classify(&dir)? != "vault" {
                return Err(AppError::with(
                    Problem::InvalidInput,
                    "That folder isn't a vault.",
                ));
            }
            return Ok(Some(dir));
        }
        self.check_feature(Feature::FolderPicker)?;
        let picked = self.providers.picker.pick_file(
            Some("Open vault"),
            "Pyxis vault",
            &[crate::HEADER_EXT],
        )?;
        picked.map(|file| vault_dir_of_header(&file)).transpose()
    }

    /// Takes a vault off the list. The vault itself stays as it is; what this
    /// device has for it (quick unlock, the copy of one in another app) goes.
    pub fn forget_vault(&self, id: &str) -> Result<(), AppError> {
        let dir = self.listed_vault(id)?;
        if self.is_in_app_folder(&dir) {
            return Err(AppError::with(
                Problem::InvalidInput,
                "This vault is kept inside Pyxis, so it is always on the list. Move it to a \
                 folder of yours first, or delete it.",
            ));
        }
        if self.current_session().is_some_and(|s| s.dir == dir) {
            return Err("Lock the vault first.".into());
        }
        if self.is_remote(&dir) {
            self.change_list(|list| {
                list.forget(&dir);
                Ok(())
            })?;
            self.unpick(&dir);
            // Quick unlock goes with the mirror.
            self.purge_mirrors();
            return Ok(());
        }
        self.quick_forget(&dir);
        self.change_list(|list| {
            list.forget(&dir);
            Ok(())
        })?;
        self.unpick(&dir);
        Ok(())
    }

    /// It is not the picked vault any more.
    fn unpick(&self, dir: &Path) {
        if guard(&self.pending).as_deref() == Some(dir) {
            self.forget_picked_folder();
        }
    }

    /// Empties the list. Those in the app's own folder stay on it.
    pub fn forget_all_vaults(&self) -> Result<(), AppError> {
        if self.current_session().is_some() {
            return Err("Lock the vault first.".into());
        }
        self.change_list(|list| {
            *list = VaultList::default();
            Ok(())
        })?;
        self.forget_picked_folder();
        self.purge_mirrors();
        Ok(())
    }

    /// Says where a missing vault is now. `None` if the user chose nothing.
    pub fn locate_vault(&self, id: &str) -> Result<Option<String>, AppError> {
        let old = self.listed_vault(id)?;
        if self.is_in_app_folder(&old) || self.is_remote(&old) {
            return Err(AppError::kind(Problem::NotOnThisDevice));
        }
        let Some(dir) = self.pick_vault_dir()? else {
            return Ok(None);
        };
        self.check_vault_location(&dir)?;
        let to = self.vault_id(&dir).ok_or_else(not_there)?;
        self.change_list(|list| {
            if !list.is_known(&old) {
                return Err(not_listed());
            }
            list.vault_moved(&old, &dir);
            Ok(Some(to))
        })
    }

    /// Keeps a vault at the top of the list, or no longer.
    pub fn pin_vault(&self, id: &str, pinned: bool) -> Result<(), AppError> {
        self.listed_vault(id)?;
        self.change_list(|list| {
            if !list.pin(id, pinned) {
                return Err(AppError::with(
                    Problem::InvalidInput,
                    format!("At most {MAX_PINNED_VAULTS} vaults can be pinned."),
                ));
            }
            Ok(())
        })
    }

    /// Gives a vault a name on this device. Its folder keeps its own. An empty
    /// one takes the name away.
    pub fn set_vault_label(&self, id: &str, label: &str) -> Result<(), AppError> {
        self.listed_vault(id)?;
        self.change_list(|list| {
            if !list.set_label(id, label) {
                return Err(AppError::with(
                    Problem::InvalidInput,
                    format!(
                        "A name can have at most {MAX_LABEL_CHARS} characters, and no invisible \
                         ones."
                    ),
                ));
            }
            Ok(())
        })
    }

    pub fn move_vault(&self, id: String) -> Result<Option<MoveResult>, AppError> {
        self.check_feature(Feature::SaveVaults)?;
        if !crate::Platform::CURRENT.vaults_anywhere() {
            return Err(AppError::with(
                Problem::NotOnThisDevice,
                "Moving vaults isn't available in this version.",
            ));
        }
        if self.current_session().is_some() {
            return Err("Lock the vault first.".into());
        }
        let src = self.listed_vault(&id)?;
        self.check_vault_location(&src)?;
        if self.is_remote(&src) {
            return Err(remote::view_only());
        }
        let ticket = self.picker.begin();
        #[cfg(target_os = "android")]
        let parent = self.providers.picker.pick_real_folder();
        #[cfg(not(target_os = "android"))]
        let parent = self.providers.picker.pick_folder(Some("Move vault to"));
        drop(ticket);
        let Some(parent) = parent? else {
            return Ok(None);
        };
        if self.current_session().is_some() {
            return Err("Lock the vault first.".into());
        }
        let label = "Moving the vault…".to_owned();
        let moved = relocate::move_vault(&src, &parent, &panel::free_space, &mut |done, total| {
            self.emit_progress(label.clone(), done, total);
        })?;
        {
            let mut settings = guard(&self.settings);
            settings.list.vault_moved(&src, &moved.dest);
            if let Some(to) = moved.dest.to_str() {
                settings.list.id_changed(&id, to);
            }
            settings.remember_known(&moved.dest);
        }
        self.save_settings_now();
        Ok(Some(MoveResult {
            path: moved.dest.display().to_string(),
            place: relocate::short_place(&moved.dest),
            old_left: moved.old_left,
        }))
    }

    /// Deletes the files of a vault for good, and takes it off the list.
    /// `folder_name` is what the user typed to confirm it. Returns whether the
    /// folder is gone too: it stays if something else is in it.
    ///
    /// Only for a vault that this device could change: not for one that can
    /// only be viewed, which another device has (Vault Law 20).
    pub fn delete_vault(&self, id: &str, folder_name: &str) -> Result<bool, AppError> {
        self.check_feature(Feature::SaveVaults)?;
        if self.device.pyxis_os {
            return Err(AppError::kind(Problem::NotOnThisDevice));
        }
        if self.current_session().is_some() {
            return Err("Lock the vault first.".into());
        }
        // Nothing else may read or fill the vault meanwhile.
        let _operation = self.operations.begin()?;
        let dir = self.listed_vault(id)?;
        self.check_vault_location(&dir)?;
        if self.is_remote(&dir) {
            return Err(remote::view_only());
        }
        let name = dir.file_name().and_then(|name| name.to_str());
        if name.is_none_or(|name| name != folder_name.trim()) {
            return Err(AppError::with(
                Problem::InvalidInput,
                "That isn't the name of the vault's folder. Nothing was deleted.",
            ));
        }
        if !dir.join(HEADER_FILE).is_file() {
            return Err(not_there());
        }
        // Needs the vault's header to know which files are its own.
        self.quick_forget(&dir);
        self.unpick(&dir);
        let folder_gone = relocate::delete_vault(&dir)?;
        {
            let mut settings = guard(&self.settings);
            settings.list.forget(&dir);
            settings.list.forget_id(id);
        }
        self.save_list()?;
        Ok(folder_gone)
    }
}

#[cfg(test)]
mod tests;
