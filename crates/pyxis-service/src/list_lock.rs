//! Locking the list of vaults: a password of its own for WHICH vaults there
//! are, where they are and what they are called.
//!
//! The list ([`VaultList`]) then is not in settings.json but in
//! `vaults.pxsf` next to it: a normal password protected file (`PXSF`,
//! `pyxis_core::single_file`) with JSON in it, filled up with spaces so that
//! its size says little about how many vaults there are.
//!
//! That the file is there is what says that the list has a password. No
//! setting says it, which could be changed without the password, or be lost
//! with a damaged settings file. So the order of writing matters:
//!
//! * switched on: first `vaults.pxsf`, then settings.json without the list;
//! * switched off: first settings.json with the list, then the file goes.
//!
//! If Pyxis is stopped in between, both have the list. `vaults.pxsf` wins, and
//! the one in settings.json is taken out at the next start.
//!
//! What it does NOT do: it protects no vault (each has its own password) and
//! hides none from somebody who searches the disk. See docs/THREAT_MODEL.md,
//! "Metadata the app stores".

use crate::errors::AppError;
use crate::platform::{self, Platform};
use crate::vault_list::VaultList;
use crate::{AppService, config, guard};
use pyxis_core::MIN_PASSWORD_CHARS;
use pyxis_core::kdf::{Strength, available_memory_kib};
use pyxis_core::problem::{Explained, Problem};
use pyxis_core::single_file::{SealedFile, SingleFileError};
use pyxis_core::store;
use pyxis_core::vault::Algorithm;
use serde::Serialize;
use serde_json::Value;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::path::Path;
use zeroize::Zeroizing;

/// Next to settings.json.
pub const LIST_FILE: &str = "vaults.pxsf";
const LIST_VERSION: u32 = 1;
/// What is in the file is this long, or a multiple of it.
const BUCKET: usize = 16 * 1024;
/// 32 long paths fit many times. Anything much bigger is not ours.
const MAX_LIST_BYTES: u64 = 1024 * 1024;

/// Whether the list of vaults has a password, and is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ListState {
    /// It has none.
    Off,
    Locked,
    Unlocked,
}

impl ListState {
    pub fn as_str(self) -> &'static str {
        match self {
            ListState::Off => "off",
            ListState::Locked => "locked",
            ListState::Unlocked => "unlocked",
        }
    }
}

/// Held while settings.json or [`LIST_FILE`] is written, so that they always
/// fit each other. Taken before `AppService::settings`.
#[derive(Default)]
pub(crate) struct ListLock {
    file: Lock,
    /// Goes up whenever the list is locked, so that a password that was still
    /// being checked then doesn't open it again.
    locked: u64,
}

#[derive(Default)]
enum Lock {
    #[default]
    Off,
    Locked,
    Unlocked(SealedFile),
}

impl ListLock {
    fn state(&self) -> ListState {
        match self.file {
            Lock::Off => ListState::Off,
            Lock::Locked => ListState::Locked,
            Lock::Unlocked(_) => ListState::Unlocked,
        }
    }
}

#[derive(Serialize)]
struct InFile<'a> {
    version: u32,
    #[serde(flatten)]
    list: &'a VaultList,
}

fn to_plain(list: &VaultList) -> io::Result<Zeroizing<Vec<u8>>> {
    let version = LIST_VERSION;
    // Long enough at once: a buffer that grows leaves copies behind.
    let mut plain = Zeroizing::new(Vec::with_capacity(MAX_LIST_BYTES as usize));
    serde_json::to_writer(&mut *plain, &InFile { version, list }).map_err(io::Error::other)?;
    let len = plain.len().next_multiple_of(BUCKET);
    plain.resize(len, b' ');
    Ok(plain)
}

fn from_plain(plain: &[u8]) -> Result<VaultList, AppError> {
    let Ok(Value::Object(map)) = serde_json::from_slice(plain) else {
        return Err(AppError::kind(Problem::Damaged));
    };
    let version = map.get("version").and_then(Value::as_u64);
    if version.is_none_or(|version| version > u64::from(LIST_VERSION)) {
        return Err(AppError::kind(Problem::UnsupportedVersion));
    }
    Ok(VaultList::read(&map))
}

fn write_file(dir: &Path, file: &SealedFile, list: &VaultList) -> io::Result<()> {
    let sealed = (file.seal(&to_plain(list)?)).map_err(io::Error::other)?;
    if sealed.len() as u64 > MAX_LIST_BYTES {
        return Err(io::Error::other("the list of vaults is too long"));
    }
    fs::create_dir_all(dir)?;
    store::write_file_atomic(dir, LIST_FILE, &sealed)
}

fn read_file(dir: &Path) -> io::Result<Vec<u8>> {
    let mut sealed = Vec::new();
    let file = File::open(dir.join(LIST_FILE))?;
    file.take(MAX_LIST_BYTES + 1).read_to_end(&mut sealed)?;
    if sealed.len() as u64 > MAX_LIST_BYTES {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(sealed)
}

/// Whatever is there and why it can't be read: only if it surely isn't there,
/// the list has no password.
fn has_file(dir: &Path) -> bool {
    !matches!(fs::symlink_metadata(dir.join(LIST_FILE)), Err(e) if e.kind() == ErrorKind::NotFound)
}

fn delete_file(dir: &Path) -> io::Result<()> {
    match fs::remove_file(dir.join(LIST_FILE)) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn list_error(e: SingleFileError) -> AppError {
    match e {
        SingleFileError::Io(e) => AppError::of(e),
        SingleFileError::PasswordTooShort => AppError::with(
            Problem::InvalidInput,
            format!("Use at least {MIN_PASSWORD_CHARS} characters."),
        ),
        SingleFileError::WrongPasswordOrCorrupted => AppError::from(Explained {
            problem: Problem::WrongPassword,
            message: "Wrong password for the list of vaults, or the file with it is damaged."
                .into(),
            hint: "Check Caps Lock and the keyboard layout, then try again. If you forgot it, \
                   reset the list and add your vaults again: they stay as they are."
                .into(),
            detail: String::new(),
        }),
        other => AppError::from(other.to_string()),
    }
}

pub(crate) fn list_is_locked() -> AppError {
    "Unlock the list of vaults first.".into()
}

fn no_folder() -> AppError {
    "Pyxis can't save settings on this device.".into()
}

/// Runs Argon2 for a new file.
fn new_file(password: &str) -> Result<SealedFile, AppError> {
    let kdf = Strength::Balanced.params();
    check_memory(kdf.mem_kib)?;
    SealedFile::create(password.as_bytes(), Algorithm::DEFAULT, kdf).map_err(list_error)
}

/// Runs Argon2 to open what is in `dir`.
fn open_file(dir: &Path, password: &str) -> Result<(SealedFile, VaultList), AppError> {
    let sealed = read_file(dir).map_err(AppError::of)?;
    if let Some(kdf) = SealedFile::kdf_of(&sealed) {
        check_memory(kdf.mem_kib)?;
    }
    let (file, plain) = SealedFile::open(password.as_bytes(), &sealed).map_err(list_error)?;
    Ok((file, from_plain(&plain)?))
}

fn check_memory(needed_kib: u32) -> Result<(), AppError> {
    if Platform::CURRENT.checks_unlock_memory() {
        platform::check_unlock_memory(needed_kib, available_memory_kib())?;
    }
    Ok(())
}

impl AppService {
    /// pyxisOS keeps no list (`LAW-03.6`), and a TV has its own one, of
    /// servers.
    fn check_has_list(&self) -> Result<(), AppError> {
        if self.device.pyxis_os || self.device.tv {
            return Err(AppError::kind(Problem::NotOnThisDevice));
        }
        Ok(())
    }

    pub fn list_state(&self) -> ListState {
        guard(&self.list_lock).state()
    }

    /// Reads the settings of `dir` at start-up. A list with a password is
    /// locked then, always.
    pub(crate) fn load_list(&self, dir: &Path, settings: &mut config::Settings) {
        let mut lock = guard(&self.list_lock);
        if self.device.pyxis_os {
            settings.list = VaultList::closed();
        } else if has_file(dir) {
            lock.file = Lock::Locked;
            let left_behind = !settings.list.is_empty();
            settings.list = VaultList::closed();
            if left_behind && let Err(e) = config::save(dir, settings) {
                eprintln!("pyxis: couldn't save the settings: {}", e.kind());
            }
        }
    }

    /// Writes the settings, and the list to where it belongs.
    pub(crate) fn write_settings(&self) -> io::Result<()> {
        let Some(dir) = guard(&self.config_dir).clone() else {
            return Ok(());
        };
        let lock = guard(&self.list_lock);
        let settings = guard(&self.settings).clone();
        if let Lock::Off = lock.file {
            return config::save(&dir, &settings);
        }
        if let Lock::Unlocked(file) = &lock.file {
            write_file(&dir, file, &settings.list)?;
        }
        config::save(&dir, &settings.without_list())
    }

    /// Gives the list a password. It stays open for now.
    pub fn enable_list_lock(&self, password: Zeroizing<String>) -> Result<(), AppError> {
        self.check_has_list()?;
        let dir = guard(&self.config_dir).clone().ok_or_else(no_folder)?;
        if self.list_state() != ListState::Off {
            return Err("The list of vaults already has a password.".into());
        }
        if !guard(&self.settings).remember_last_vault {
            return Err("Pyxis remembers no vaults now, so there is no list to lock.".into());
        }
        let file = new_file(&password)?;
        let mut lock = guard(&self.list_lock);
        let settings = guard(&self.settings).clone();
        if lock.state() != ListState::Off || !settings.remember_last_vault {
            return Err("The list of vaults was changed meanwhile.".into());
        }
        write_file(&dir, &file, &settings.list).map_err(AppError::of)?;
        if let Err(e) = config::save(&dir, &settings.without_list()) {
            // The list is still in there for everybody to read.
            delete_file(&dir).map_err(AppError::of)?;
            return Err(AppError::of(e));
        }
        lock.file = Lock::Unlocked(file);
        Ok(())
    }

    pub fn unlock_list(&self, password: Zeroizing<String>) -> Result<(), AppError> {
        let dir = guard(&self.config_dir).clone().ok_or_else(no_folder)?;
        let Some(locked) = self.list_locked_since() else {
            return Ok(());
        };
        self.app_is_here();
        let (file, list) = open_file(&dir, &password)?;
        self.open_list(locked, file, list)?;
        self.list_password_typed();
        Ok(())
    }

    /// What `ListLock::locked` says, for [`Self::open_list`]. `None` if the
    /// list isn't locked.
    fn list_locked_since(&self) -> Option<u64> {
        let lock = guard(&self.list_lock);
        (lock.state() == ListState::Locked).then_some(lock.locked)
    }

    fn open_list(&self, locked: u64, file: SealedFile, list: VaultList) -> Result<(), AppError> {
        {
            let mut lock = guard(&self.list_lock);
            // Locked again, or reset.
            if lock.locked != locked || lock.state() != ListState::Locked {
                return Err(AppError::kind(Problem::Cancelled));
            }
            guard(&self.settings).list = list;
            lock.file = Lock::Unlocked(file);
        }
        // The app went to the background meanwhile, which found nothing open.
        if self.app_was_left() {
            self.lock_list();
            return Err(AppError::kind(Problem::Cancelled));
        }
        Ok(())
    }

    /// Locks the list, if it has a password. The vault that is open stays open,
    /// and one that was picked stays picked.
    pub fn lock_list(&self) {
        let mut lock = guard(&self.list_lock);
        lock.locked += 1;
        if lock.state() == ListState::Unlocked {
            lock.file = Lock::Locked;
            guard(&self.settings).list = VaultList::closed();
        }
    }

    pub fn change_list_password(
        &self,
        old: Zeroizing<String>,
        new: Zeroizing<String>,
    ) -> Result<(), AppError> {
        let dir = guard(&self.config_dir).clone().ok_or_else(no_folder)?;
        if self.list_state() != ListState::Unlocked {
            return Err(list_is_locked());
        }
        open_file(&dir, &old)?;
        let file = new_file(&new)?;
        let mut lock = guard(&self.list_lock);
        if lock.state() != ListState::Unlocked {
            return Err(AppError::kind(Problem::Cancelled));
        }
        let list = guard(&self.settings).list.clone();
        write_file(&dir, &file, &list).map_err(AppError::of)?;
        lock.file = Lock::Unlocked(file);
        drop(lock);
        self.forget_list_quick();
        Ok(())
    }

    /// Takes the password off. The list has to be open.
    pub fn disable_list_lock(&self) -> Result<(), AppError> {
        let dir = guard(&self.config_dir).clone().ok_or_else(no_folder)?;
        let mut lock = guard(&self.list_lock);
        match lock.state() {
            ListState::Off => return Ok(()),
            ListState::Locked => return Err(list_is_locked()),
            ListState::Unlocked => {}
        }
        let settings = guard(&self.settings).clone();
        config::save(&dir, &settings).map_err(AppError::of)?;
        if let Err(e) = delete_file(&dir) {
            // It still counts, so the list must not be in the other file.
            config::save(&dir, &settings.without_list()).map_err(AppError::of)?;
            return Err(AppError::of(e));
        }
        lock.file = Lock::Off;
        drop(lock);
        self.forget_list_quick();
        Ok(())
    }

    /// For a forgotten password: an empty list without one. No vault is
    /// touched, but each has to be added again.
    pub fn reset_list(&self) -> Result<(), AppError> {
        self.check_has_list()?;
        let dir = guard(&self.config_dir).clone().ok_or_else(no_folder)?;
        let mut lock = guard(&self.list_lock);
        delete_file(&dir).map_err(AppError::of)?;
        lock.locked += 1;
        lock.file = Lock::Off;
        let mut settings = guard(&self.settings);
        settings.list = VaultList::default();
        let left = settings.clone();
        drop(settings);
        let saved = config::save(&dir, &left).map_err(AppError::of);
        drop(lock);
        self.forget_list_quick();
        saved
    }

    /// Whether locking a vault also locks the list.
    pub fn set_lock_list_with_vault(&self, on: bool) -> Result<(), AppError> {
        self.check_has_list()?;
        guard(&self.settings).lock_list_with_vault = on;
        self.write_settings().map_err(AppError::of)
    }
}

mod quick;
#[cfg(test)]
mod tests;
