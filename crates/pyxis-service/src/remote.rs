//! Vaults that another app has, such as one that shows the files of a server.
//!
//! Android lets the user choose a folder of such an app, and Pyxis then reads
//! the vault in it through that app. Pyxis itself never goes to the network.
//! Only vaults for a synced folder work, because their files never change and
//! can be read a page at a time. They can be viewed and not changed. But the
//! open vault can be copied into a new one there ([`copy`]).
//!
//! What was read is kept in the app's own folder, `<app data>/remote/<id>`, as
//! it came: encrypted ([`mirror`], [`cache`]). Before the vault is unlocked,
//! and when the user asks for it, [`mirror::update`] looks what is new. If the
//! server can't be reached then, the vault does not open: what is here may be
//! an old state of it, and nothing would say so.

mod cache;
mod copy;
pub mod direct;
mod fetch;
mod mirror;
mod upload;

pub use copy::CopyDest;
pub(crate) use copy::NewSynced;
pub use direct::{
    DirectCredentialMode, DirectHostKeyChallenge, DirectProfile, DirectProtocol, DirectTestResult,
};
pub use fetch::with_cancel;

use crate::errors::AppError;
use crate::{AppService, FolderInfo, Session, VaultEntry, guard, panel};
use cache::PageCache;
use fetch::{Fetcher, Limits, RemotePack};
use mirror::{Place, Reach};
use pyxis_core::container::{Container, PackSource};
use pyxis_core::problem::Problem;
use pyxis_core::store::{self, HEADER_FILE, VaultLock};
use pyxis_core::vault::{self, VaultKey};
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};

const REMOTE_DIR: &str = "remote";
const PAGES_DIR: &str = "pages";

/// What was found is not looked for again for this long: after the vault was
/// chosen, or after a wrong password.
const FRESH_FOR: Duration = Duration::from_secs(60);

/// Encrypted pages kept on the device: at most this much, and at most this
/// part of the free space.
const MAX_CACHE: u64 = 1 << 30;
const CACHE_PART: u64 = 4;

const MAX_PREVIEW_SOURCE: u64 = 1 << 20;

const LOOK_LABEL: &str = "Checking what is new in the vault…";

/// What the app knows about vaults in other apps while it runs.
#[derive(Default)]
pub(crate) struct RemoteState {
    /// Held while a mirror is made, changed or deleted.
    files: Mutex<()>,
    /// The last vault that was looked at (SAF).
    found: Mutex<Option<Found>>,
    /// The last direct remote vault that was looked at.
    #[cfg(feature = "remote-direct")]
    found_direct: Mutex<Option<direct::FoundDirect>>,
    /// Optional disk `PageCache` cap override in bytes (`Some(0)` = RAM-only).
    cache_limit_override: Mutex<Option<u64>>,
    /// Session-only transport secrets for `AskEveryTime` direct profiles.
    /// Held strictly in `Zeroizing` RAM and wiped on Lock, deletion, or drop.
    #[cfg(feature = "remote-direct")]
    direct_session_secrets: Mutex<HashMap<String, zeroize::Zeroizing<String>>>,
    /// Something waits for the other app that `cancel` ends.
    is_waiting: AtomicBool,
    /// Where the next copy goes.
    chosen: Mutex<Option<copy::Chosen>>,
    /// Tests can't wait for half a minute.
    #[cfg(test)]
    limits: Mutex<Option<Limits>>,
    #[cfg(test)]
    patience: Mutex<Option<upload::Patience>>,
}

impl RemoteState {
    /// Wipes any RAM-only transport secrets staged for `AskEveryTime` direct profiles.
    pub(crate) fn clear_direct_secrets(&self) {
        #[cfg(feature = "remote-direct")]
        {
            guard(&self.direct_session_secrets).clear();
            *guard(&self.found_direct) = None;
        }
    }
}

struct Found {
    dir: PathBuf,
    at: Instant,
    packs: HashMap<[u8; 16], RemotePack>,
}

struct Waiting<'a>(&'a AtomicBool);

impl Waiting<'_> {
    fn new(is_waiting: &AtomicBool) -> Waiting<'_> {
        is_waiting.store(true, Ordering::SeqCst);
        Waiting(is_waiting)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// The open vault's connection to another app (SAF) or direct remote server.
pub(crate) struct Remote(RemoteKind);

enum RemoteKind {
    Saf {
        place: Place,
        packs: Arc<Fetcher>,
    },
    #[cfg(feature = "remote-direct")]
    Direct {
        profile: DirectProfile,
        packs: Arc<direct::DirectFetcher>,
    },
}

impl Remote {
    fn saf(place: Place, packs: Arc<Fetcher>) -> Self {
        Self(RemoteKind::Saf { place, packs })
    }

    #[cfg(feature = "remote-direct")]
    fn direct(profile: DirectProfile, packs: Arc<direct::DirectFetcher>) -> Self {
        Self(RemoteKind::Direct { profile, packs })
    }

    pub(crate) fn close(&self) {
        match &self.0 {
            RemoteKind::Saf { packs, .. } => packs.close(),
            #[cfg(feature = "remote-direct")]
            RemoteKind::Direct { packs, .. } => packs.close(),
        }
    }

    /// What the other app or direct profile calls the vault.
    pub(crate) fn name(&self) -> &str {
        match &self.0 {
            RemoteKind::Saf { place, .. } => &place.name,
            #[cfg(feature = "remote-direct")]
            RemoteKind::Direct { profile, .. } => &profile.label,
        }
    }

    /// The size of all packs.
    pub(crate) fn total_bytes(&self) -> u64 {
        match &self.0 {
            RemoteKind::Saf { packs, .. } => packs.packs().iter().map(|(_, bytes)| bytes).sum(),
            #[cfg(feature = "remote-direct")]
            RemoteKind::Direct { packs, .. } => packs.packs().iter().map(|(_, bytes)| bytes).sum(),
        }
    }

    pub(crate) fn failures(&self) -> u64 {
        match &self.0 {
            RemoteKind::Saf { packs, .. } => packs.failures(),
            #[cfg(feature = "remote-direct")]
            RemoteKind::Direct { packs, .. } => packs.failures(),
        }
    }

    pub(crate) fn cached_bytes(&self) -> u64 {
        match &self.0 {
            RemoteKind::Saf { packs, .. } => packs.cached_bytes(),
            #[cfg(feature = "remote-direct")]
            RemoteKind::Direct { packs, .. } => packs.cached_bytes(),
        }
    }

    pub(crate) fn forget_all(&self) {
        match &self.0 {
            RemoteKind::Saf { packs, .. } => packs.forget_all(),
            #[cfg(feature = "remote-direct")]
            RemoteKind::Direct { packs, .. } => packs.forget_all(),
        }
    }

    pub(crate) fn interrupt(&self) {
        match &self.0 {
            RemoteKind::Saf { packs, .. } => packs.interrupt(),
            #[cfg(feature = "remote-direct")]
            RemoteKind::Direct { packs, .. } => packs.interrupt(),
        }
    }

    pub(crate) fn pack_source(&self) -> Arc<dyn PackSource> {
        match &self.0 {
            RemoteKind::Saf { packs, .. } => packs.clone(),
            #[cfg(feature = "remote-direct")]
            RemoteKind::Direct { packs, .. } => packs.clone(),
        }
    }
}

/// The open vault, if it is in another app.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RemoteDetails {
    pub name: String,
    /// What is on this device of it, encrypted.
    pub cached_bytes: u64,
}

pub(crate) fn view_only() -> AppError {
    AppError::kind(Problem::ViewOnly)
}

impl Session {
    /// The largest file that is read only to make a preview of it. From another
    /// app, showing a folder must not download everything in it.
    pub(crate) fn max_preview_source(&self) -> u64 {
        match self.remote {
            None => u64::MAX,
            Some(_) => MAX_PREVIEW_SOURCE,
        }
    }

    /// Runs `f`, which reads the vault through something that takes a failed
    /// read for a damaged file.
    pub(crate) fn or_unreachable<T>(
        &self,
        f: impl FnOnce() -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let failures = || self.remote.as_ref().map(|remote| remote.failures());
        let before = failures();
        f().map_err(|e| {
            if self.closed.load(Ordering::SeqCst) || failures() == before {
                e
            } else {
                mirror::unreachable()
            }
        })
    }

    /// For what makes no sense, or takes far too long, with a vault in
    /// another app.
    pub(crate) fn require_local(&self) -> Result<(), AppError> {
        match self.remote {
            None => Ok(()),
            Some(_) => Err(view_only()),
        }
    }
}

impl AppService {
    /// Sets the encrypted ciphertext `PageCache` disk limit for remote vaults.
    /// `None` restores the default (`min(1 GiB, free / 4)`); `Some(0)` runs
    /// strictly RAM-only without writing to `PageCache`.
    pub fn set_remote_cache_limit(&self, limit_bytes: Option<u64>) {
        *guard(&self.remote.cache_limit_override) = limit_bytes;
    }

    pub(super) fn cache_limit_for(&self, dir: &Path) -> u64 {
        match *guard(&self.remote.cache_limit_override) {
            Some(0) => 0,
            Some(limit) => limit.min(cache_limit(dir)),
            None => cache_limit(dir),
        }
    }

    fn remote_root(&self) -> Result<PathBuf, AppError> {
        Ok(self.providers.paths.app_data_dir()?.join(REMOTE_DIR))
    }

    /// Where the vault is of which `dir` has a copy. `None` if `dir` is a
    /// vault folder like any other. The file that says so is only believed in
    /// the app's own folder.
    fn remote_place(&self, dir: &Path) -> Option<Place> {
        if self.device.pyxis_os || dir.parent() != self.remote_root().ok().as_deref() {
            return None;
        }
        Place::of(dir)
    }

    pub(crate) fn is_remote(&self, dir: &Path) -> bool {
        #[cfg(feature = "remote-direct")]
        {
            self.remote_place(dir).is_some() || self.direct_profile_of(dir).is_some()
        }
        #[cfg(not(feature = "remote-direct"))]
        {
            self.remote_place(dir).is_some()
        }
    }

    /// What the other app or direct profile calls the folder with this vault.
    pub(crate) fn remote_name(&self, dir: &Path) -> Option<String> {
        if let Some(place) = self.remote_place(dir) {
            return Some(place.name);
        }
        #[cfg(feature = "remote-direct")]
        if let Some(profile) = self.direct_profile_of(dir) {
            return Some(profile.label);
        }
        None
    }

    fn remote_limits(&self) -> Limits {
        #[cfg(test)]
        if let Some(limits) = *guard(&self.remote.limits) {
            return limits;
        }
        Limits::default()
    }

    fn reach(&self) -> Reach {
        Reach {
            picker: self.providers.picker.clone(),
            patience: self.remote_limits().patience,
        }
    }

    /// Lets the user choose a vault in another app. `None` if they did not.
    pub fn pick_remote_vault(&self) -> Result<Option<FolderInfo>, AppError> {
        if self.device.pyxis_os {
            return Err(AppError::kind(Problem::NotOnThisDevice));
        }
        self.operations.check_free()?;
        let ticket = self.picker.begin();
        let picked = self.providers.picker.pick_remote_tree();
        drop(ticket);
        let Some(picked) = picked? else {
            return Ok(None);
        };
        let place = Place::new(picked.uri, picked.root_id, picked.name);
        let _operation = self.begin_operation()?;
        let _files = guard(&self.remote.files);
        let root = self.remote_root()?;
        let known = mirror::all_in(&root)
            .into_iter()
            .find(|(_, p)| p.is_same_folder(&place));
        let is_new = known.is_none();
        let dir = match known {
            Some((dir, old)) => {
                if old != place {
                    // The permission for the old address may be gone.
                    place.update(&dir).map_err(AppError::of)?;
                    self.release_unused_tree(&root, &old.uri);
                }
                dir
            }
            None => {
                let dir = root.join(store::to_hex(&vault::new_entry_id()));
                place.save(&dir).map_err(AppError::of)?;
                dir
            }
        };
        if let Err(e) = self.look_at_remote(&dir, &place) {
            if is_new {
                self.delete_mirror(&dir, &place);
            }
            return Err(e);
        }
        *guard(&self.pending) = Some(dir.clone());
        self.clear_pending_keyfile();
        Ok(Some(self.folder_info(&dir)))
    }

    /// What the page is told about a vault that was chosen.
    pub(crate) fn folder_info(&self, dir: &Path) -> FolderInfo {
        if let Some(name) = self.remote_name(dir) {
            return FolderInfo {
                remote: true,
                ..FolderInfo::for_dir(dir, name, "vault")
            };
        }
        FolderInfo::for_dir(dir, dir.display().to_string(), "vault")
    }

    /// Brings the copy in `dir` up to date. The caller holds `remote.files`.
    fn look_at_remote(&self, dir: &Path, place: &Place) -> Result<(), AppError> {
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        *guard(&self.remote.found) = None;
        let _waiting = Waiting::new(&self.remote.is_waiting);
        self.emit_progress_items(LOOK_LABEL.into(), 0, 0);
        let result = mirror::update(
            dir,
            place,
            &self.reach(),
            &|| cancel.load(Ordering::SeqCst),
            &mut |done, total| self.emit_progress_items(LOOK_LABEL.into(), done, total),
        );
        // The last update must not stay up as a progress bar.
        self.emit_progress(String::new(), 0, 0);
        let packs = result?;
        *guard(&self.remote.found) = Some(Found {
            dir: dir.to_owned(),
            at: Instant::now(),
            packs,
        });
        Ok(())
    }

    /// Runs `f`, which reads packs, until the user cancels it.
    fn cancellable<T>(&self, f: impl FnOnce() -> Result<T, AppError>) -> Result<T, AppError> {
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let _waiting = Waiting::new(&self.remote.is_waiting);
        with_cancel(&cancel, f).map_err(|e| {
            if cancel.load(Ordering::SeqCst) {
                AppError::kind(Problem::Cancelled)
            } else {
                e
            }
        })
    }

    /// The app went to the background. A vault that is being opened must not
    /// open there.
    pub(crate) fn stop_waiting_for_remote(&self) {
        if self.remote.is_waiting.load(Ordering::SeqCst) {
            self.operations.cancel();
        }
    }

    /// Looks what is new, if the vault in `dir` is remote and that was
    /// not done just now. Comes before anything in `dir` is read.
    pub(crate) fn update_if_remote(&self, dir: &Path) -> Result<(), AppError> {
        #[cfg(feature = "remote-direct")]
        if self.update_if_direct_remote(dir)? {
            return Ok(());
        }
        let Some(place) = self.remote_place(dir) else {
            return Ok(());
        };
        // Before the lock, which whoever runs now may hold for long.
        let _operation = self.begin_operation()?;
        let _files = guard(&self.remote.files);
        let is_fresh = (guard(&self.remote.found).as_ref())
            .is_some_and(|found| found.dir == dir && found.at.elapsed() < FRESH_FOR);
        if is_fresh {
            return Ok(());
        }
        self.look_at_remote(dir, &place)
    }

    /// Opens the vault in `dir` through the other app or direct remote server.
    /// `None` if it is a local vault.
    pub(crate) fn open_remote(
        &self,
        dir: &Path,
        key: &VaultKey,
        lock: &VaultLock,
    ) -> Result<Option<(Container, Remote)>, AppError> {
        #[cfg(feature = "remote-direct")]
        if let Some(opened) = self.open_direct_remote(dir, key, lock)? {
            return Ok(Some(opened));
        }
        let Some(place) = self.remote_place(dir) else {
            return Ok(None);
        };
        self.update_if_remote(dir)?;
        if !self.may_open.load(Ordering::SeqCst) {
            return Err(AppError::kind(Problem::Cancelled));
        }
        let packs = (guard(&self.remote.found).take())
            .filter(|found| found.dir == dir)
            .ok_or_else(mirror::unreachable)?
            .packs;
        let header = store::read_header(dir).map_err(AppError::of)?;
        let page_size = header.container().page_size;
        let pages = dir.join(PAGES_DIR);
        let cache =
            PageCache::open(pages, page_size, self.cache_limit_for(dir)).map_err(AppError::of)?;
        let open = self.reach().opener();
        let fetcher = Arc::new(Fetcher::new(open, page_size, cache, self.remote_limits()));
        fetcher.set_packs(packs);
        let container = self.cancellable(|| {
            Container::open_from(dir, key.duplicate(), lock, fetcher.clone()).map_err(AppError::of)
        })?;
        let packs = fetcher;
        Ok(Some((container, Remote::saf(place, packs))))
    }

    /// Looks what other devices have saved in the open vault since it was
    /// unlocked, and shows that.
    pub fn refresh_remote(&self) -> Result<(), AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        let remote = session.remote.as_ref().ok_or_else(|| {
            AppError::with(Problem::InvalidInput, "This vault is on this device.")
        })?;
        let _operation = self.begin_operation()?;
        let _files = guard(&self.remote.files);
        match &remote.0 {
            RemoteKind::Saf { place, packs } => {
                self.look_at_remote(&session.dir, place)?;
                self.same_open_session(&session)?;
                // The password may be another one now.
                session.check_on_disk()?;
                let Some(found) = guard(&self.remote.found).take() else {
                    return Err(mirror::unreachable());
                };
                packs.set_packs(found.packs);
                self.cancellable(|| session.reopen_remote(remote))
            }
            #[cfg(feature = "remote-direct")]
            RemoteKind::Direct { profile, packs } => {
                self.look_at_direct_remote(&session.dir, profile, Some(packs.client()))?;
                self.same_open_session(&session)?;
                session.check_on_disk()?;
                let Some(found) = guard(&self.remote.found_direct).take() else {
                    return Err(mirror::unreachable());
                };
                packs.set_packs(found.packs);
                self.cancellable(|| session.reopen_remote(remote))
            }
        }
    }

    /// `None` if the open vault is not remote.
    pub fn remote_details(&self) -> Result<Option<RemoteDetails>, AppError> {
        self.with_session(|session| {
            Ok(session.remote.as_ref().map(|remote| RemoteDetails {
                name: remote.name().to_owned(),
                cached_bytes: remote.cached_bytes(),
            }))
        })
    }

    /// Deletes what is on this device of the open vault.
    pub fn clear_remote_cache(&self) -> Result<(), AppError> {
        self.with_session(|session| {
            if let Some(remote) = &session.remote {
                remote.forget_all();
            }
            Ok(())
        })
    }

    /// Nobody waits for the remote server any more. Comes before what must not be
    /// held up, such as locking the vault, and never takes long itself.
    pub fn interrupt_remote(&self) {
        let remote = self
            .current_session()
            .and_then(|session| session.remote.clone());
        if let Some(remote) = remote {
            remote.interrupt();
        }
    }

    /// The vaults in other apps that were opened before.
    pub(crate) fn remote_vaults(&self) -> Vec<VaultEntry> {
        self.purge_mirrors();
        let Ok(root) = self.remote_root() else {
            return Vec::new();
        };
        if self.device.pyxis_os {
            return Vec::new();
        }
        let settings = guard(&self.settings).clone();
        (mirror::all_in(&root).into_iter())
            .filter(|(dir, _)| settings.is_known(dir) && dir.join(HEADER_FILE).is_file())
            .map(|(dir, place)| VaultEntry {
                name: place.name,
                place: String::new(),
                path: Some(dir.display().to_string()),
                remote: true,
            })
            .collect()
    }

    /// Takes a vault in another app off the list, and deletes what is on this
    /// device of it. The vault itself stays as it is.
    pub fn forget_remote_vault(&self, path: &str) -> Result<(), AppError> {
        let dir = Path::new(path);
        if !self.is_remote(dir) {
            return Err("That vault isn't on the list any more.".into());
        }
        if self.current_session().is_some_and(|s| s.dir == dir) {
            return Err("Lock the vault first.".into());
        }
        guard(&self.settings).forget(dir);
        self.save_settings_now();
        let mut pending = guard(&self.pending);
        if pending.as_deref() == Some(dir) {
            *pending = None;
        }
        drop(pending);
        self.purge_mirrors();
        Ok(())
    }

    /// Deletes the copies that nobody can get to any more: the vault was taken
    /// off the list, never unlocked, or is not to be remembered.
    fn purge_mirrors(&self) {
        // Not while one is being made. The next time will do.
        let _files = match self.remote.files.try_lock() {
            Ok(files) => files,
            Err(TryLockError::Poisoned(files)) => files.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        let Ok(root) = self.remote_root() else { return };
        for (dir, place) in mirror::all_in(&root) {
            let is_used = guard(&self.settings).is_known(&dir)
                || guard(&self.pending).as_ref() == Some(&dir)
                || self.current_session().is_some_and(|s| s.dir == dir);
            if !is_used {
                self.delete_mirror(&dir, &place);
            }
        }
    }

    fn delete_mirror(&self, dir: &Path, place: &Place) {
        self.quick_forget(dir);
        // It is only a copy. If a file of it can't be deleted now, it is tried
        // again the next time.
        let _ = mirror::delete(dir);
        if let Some(root) = dir.parent() {
            self.release_unused_tree(root, &place.uri);
        }
    }
}

impl Session {
    /// Opens the state that is the newest one now.
    fn reopen_remote(&self, remote: &Remote) -> Result<(), AppError> {
        let container = self.with_held_lock(|lock| {
            let key = self.with_key(|key| Ok(key.duplicate()))?;
            Container::open_from(&self.dir, key, lock, remote.pack_source()).map_err(AppError::of)
        })?;
        {
            let mut open = crate::rw_write(&self.container);
            if self.closed.load(Ordering::SeqCst) {
                return Err(AppError::locked());
            }
            *open = Some(container);
        }
        // Contents may have changed under ids that stay the same.
        self.forget_all_media();
        Ok(())
    }
}

fn cache_limit(dir: &Path) -> u64 {
    let Some(free) = panel::free_space(dir) else {
        return MAX_CACHE;
    };
    let used = fs::read_dir(dir.join(PAGES_DIR))
        .into_iter()
        .flatten()
        .flatten();
    let used: u64 = (used.filter_map(|item| item.metadata().ok()))
        .map(|meta| cache::bytes_on_disk(&meta))
        .sum();
    ((free + used) / CACHE_PART).min(MAX_CACHE)
}

#[cfg(test)]
mod tests;
