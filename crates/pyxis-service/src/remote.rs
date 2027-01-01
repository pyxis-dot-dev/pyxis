//! Vaults that another app has, such as one that shows the files of a server.
//!
//! Android lets the user choose a folder of such an app, and Pyxis then reads
//! the vault in it through that app. Pyxis itself never goes to the network.
//! Only vaults for a synced folder work, because their files never change and
//! can be read a page at a time. They can also be changed if that app lets
//! Pyxis make files there ([`writer`]), except for what would need all of the
//! vault or a new `vault.pxh`. And the open vault can be copied into a new one
//! there ([`copy`]).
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
mod writer;

pub use copy::CopyDest;
pub(crate) use copy::NewSynced;
pub use direct::{
    DirectCredentialMode, DirectHostKeyChallenge, DirectProfile, DirectProtocol, DirectTestResult,
};
pub use fetch::with_cancel;

use crate::errors::AppError;
use crate::{AppService, FolderInfo, Session, guard, panel};
use cache::PageCache;
use fetch::{Fetcher, Limits};
use mirror::{Place, Reach, There};
use pyxis_core::container::{Container, PackSource};
use pyxis_core::problem::Problem;
use pyxis_core::store::{self, VaultLock};
use pyxis_core::vault::{self, EntryId, VaultKey};
use serde::Serialize;
#[cfg(feature = "remote-direct")]
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};
use writer::Writer;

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

/// How long previews wait until they are saved, so that one save has many.
/// Reading has to wait for a save, which takes longer in another app.
const PREVIEWS_WAIT: Duration = Duration::from_millis(200);
/// For a synced folder, which may be on a server. Every save adds files there,
/// nothing can be read meanwhile, and each makes the next unlock slower.
const SYNCED_PREVIEWS_WAIT: Duration = Duration::from_secs(2);
const REMOTE_PREVIEWS_WAIT: Duration = Duration::from_secs(5);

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

    /// Whether [`clear_direct_secrets`](Self::clear_direct_secrets) would wipe
    /// anything.
    #[cfg(any(
        target_os = "android",
        target_os = "ios",
        all(test, feature = "remote-direct")
    ))]
    pub(crate) fn has_direct_secrets(&self) -> bool {
        #[cfg(feature = "remote-direct")]
        let has =
            !guard(&self.direct_session_secrets).is_empty() || guard(&self.found_direct).is_some();
        #[cfg(not(feature = "remote-direct"))]
        let has = false;
        has
    }
}

struct Found {
    dir: PathBuf,
    at: Instant,
    there: There,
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
        /// If the vault can be changed.
        writer: Option<Arc<Writer>>,
        /// It could be, if the user allowed it.
        needs_permission: bool,
    },
    #[cfg(feature = "remote-direct")]
    Direct {
        profile: DirectProfile,
        packs: Arc<direct::DirectFetcher>,
    },
}

impl Remote {
    #[cfg(feature = "remote-direct")]
    fn direct(profile: DirectProfile, packs: Arc<direct::DirectFetcher>) -> Self {
        Self(RemoteKind::Direct { profile, packs })
    }

    pub(crate) fn close(&self) {
        match &self.0 {
            RemoteKind::Saf { packs, writer, .. } => {
                if let Some(writer) = writer {
                    writer.close();
                }
                packs.close();
            }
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

    /// The app was not left after all, or is back.
    fn resume(&self) {
        match &self.0 {
            RemoteKind::Saf { packs, .. } => packs.resume(),
            #[cfg(feature = "remote-direct")]
            RemoteKind::Direct { .. } => {}
        }
    }

    fn needs_permission(&self) -> bool {
        matches!(
            self.0,
            RemoteKind::Saf {
                needs_permission: true,
                ..
            }
        )
    }

    fn writer(&self) -> Option<&Arc<Writer>> {
        match &self.0 {
            RemoteKind::Saf { writer, .. } => writer.as_ref(),
            #[cfg(feature = "remote-direct")]
            RemoteKind::Direct { .. } => None,
        }
    }

    /// Why the last save did not work, if nobody was told yet.
    pub(crate) fn take_save_error(&self) -> Option<AppError> {
        self.writer().and_then(|writer| writer.take_error())
    }

    /// Opens the state of the vault that is the newest one, and takes in what
    /// other devices saved at the same time if it can be changed.
    fn open(
        &self,
        dir: &Path,
        key: VaultKey,
        lock: &VaultLock,
    ) -> Result<(Container, BothKept), AppError> {
        let source = match (&self.0, self.writer()) {
            (_, Some(writer)) => {
                let mut container =
                    Container::open_in(dir, key, lock, writer.clone()).map_err(AppError::of)?;
                let merged = container.merge_other_states(lock, &fetch::is_cancelled);
                // What is left is shown, and tried again the next time.
                let _ = writer.take_error();
                return Ok((container, merged.both_kept));
            }
            (RemoteKind::Saf { packs, .. }, None) => {
                Container::open_from(dir, key, lock, packs.clone())
            }
            #[cfg(feature = "remote-direct")]
            (RemoteKind::Direct { packs, .. }, None) => {
                Container::open_from(dir, key, lock, packs.clone())
            }
        };
        Ok((source.map_err(AppError::of)?, Vec::new()))
    }
}

/// The open vault, if it is in another app.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RemoteDetails {
    pub name: String,
    /// What is on this device of it, encrypted.
    pub cached_bytes: u64,
    /// It can only be viewed, because the user has not allowed Pyxis to change
    /// files in its folder. Choosing the folder again asks for that.
    pub needs_permission: bool,
}

/// The files of which both versions were kept.
type BothKept = Vec<(EntryId, EntryId)>;

pub(crate) fn view_only() -> AppError {
    AppError::kind(Problem::ViewOnly)
}

impl Session {
    /// The size up to which this file is read only to make a preview of it.
    /// From another app, showing a folder must not download everything in it.
    pub(crate) fn max_preview_source(&self, id: &EntryId) -> u64 {
        if self.keeps_preview(id) {
            u64::MAX
        } else {
            MAX_PREVIEW_SOURCE
        }
    }

    /// Whether a preview of this file is saved when there is none. Looking at
    /// a vault in another app must not upload anything, so there it is only
    /// done for what was added here.
    pub(crate) fn keeps_preview(&self, id: &EntryId) -> bool {
        self.remote.is_none() || guard(&self.added).contains(id)
    }

    pub(crate) fn was_added(&self, id: EntryId) {
        if self.remote.is_some() {
            guard(&self.added).insert(id);
        }
    }

    pub(crate) fn previews_wait(&self) -> Duration {
        match self.remote {
            None if self.is_synced() => SYNCED_PREVIEWS_WAIT,
            None => PREVIEWS_WAIT,
            Some(_) => REMOTE_PREVIEWS_WAIT,
        }
    }

    pub(crate) fn is_view_only_remote(&self) -> bool {
        (self.remote.as_ref()).is_some_and(|remote| remote.writer().is_none())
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
        if self.is_view_only_remote() {
            return Err(view_only());
        }
        if self.remote.is_none() {
            return Ok(());
        }
        let mut e = AppError::with(
            Problem::NotOnThisDevice,
            "This can't be done with a vault on a server.",
        );
        e.hint = "Open the vault on a computer for this, in its own folder.".into();
        Err(e)
    }

    /// For what writes a new `vault.pxh`. Another app may have no way to put
    /// it in the place of the old one at once, and without it a vault is lost.
    pub(crate) fn require_new_header(&self) -> Result<(), AppError> {
        self.require_mutable()?;
        self.require_local()
    }
}

impl AppService {
    /// How much of each vault on a server is kept on this device, encrypted.
    /// `None` is the default (`min(1 GiB, free / 4)`), which also holds for
    /// every other limit. `Some(0)` keeps nothing on the disk.
    ///
    /// What is over it now is deleted at once. It is a setting, so it still
    /// holds the next time the app runs.
    pub fn set_remote_cache_limit(&self, limit_bytes: Option<u64>) -> Result<(), AppError> {
        if self.device.pyxis_os {
            return Err(AppError::kind(Problem::NotOnThisDevice));
        }
        guard(&self.settings).remote_cache_limit = limit_bytes;
        let saved = self.write_settings().map_err(AppError::of);
        let open = self.apply_cache_limit_to_open()?;
        for dir in self.dirs_with_pages()? {
            if open.as_ref() == Some(&dir) {
                continue;
            }
            let limit = self.cache_limit_for(&dir);
            if limit == 0 {
                delete_pages(&dir).map_err(AppError::of)?;
            } else {
                // The size of a page does not matter to delete whole files.
                (PageCache::open(dir.join(PAGES_DIR), 1, limit).map_err(AppError::of)?).trim();
            }
        }
        saved
    }

    /// Returns the folder of the open vault, if it is on a server.
    fn apply_cache_limit_to_open(&self) -> Result<Option<PathBuf>, AppError> {
        let Some(session) = self.current_session() else {
            return Ok(None);
        };
        let Some(remote) = &session.remote else {
            return Ok(None);
        };
        match &remote.0 {
            // It holds for this one from the next time it is opened.
            RemoteKind::Saf { packs, .. } => {
                if self.cache_limit_for(&session.dir) == 0 {
                    packs.forget_all();
                }
            }
            #[cfg(feature = "remote-direct")]
            RemoteKind::Direct { packs, .. } => {
                // First, so that nothing is written to what is deleted.
                packs.set_cache(None);
                packs.set_cache(self.direct_page_cache(&session.dir, packs.page_size())?);
            }
        }
        Ok(Some(session.dir.clone()))
    }

    /// What is on this device of all vaults on servers, encrypted.
    pub fn remote_cached_bytes(&self) -> Result<u64, AppError> {
        Ok((self.dirs_with_pages()?.iter())
            .map(|dir| pages_on_disk(dir))
            .sum())
    }

    /// Deletes that. No vault has to be open.
    pub fn clear_all_remote_caches(&self) -> Result<(), AppError> {
        // The open vault knows what it has, and has to forget it too.
        let open = self.current_session().filter(|s| s.remote.is_some());
        if let Some(remote) = open.as_ref().and_then(|s| s.remote.as_ref()) {
            remote.forget_all();
        }
        for dir in self.dirs_with_pages()? {
            if open.as_ref().is_none_or(|s| s.dir != dir) {
                delete_pages(&dir).map_err(AppError::of)?;
            }
        }
        Ok(())
    }

    /// The folders of the vaults on servers that have a folder for pages.
    fn dirs_with_pages(&self) -> Result<Vec<PathBuf>, AppError> {
        let items = match fs::read_dir(self.remote_root()?) {
            Ok(items) => items,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(AppError::of(e)),
        };
        let mut dirs = Vec::new();
        for item in items {
            let dir = item.map_err(AppError::of)?.path();
            // Not one that a link leads to.
            let is_dir = |path: &Path| fs::symlink_metadata(path).is_ok_and(|m| m.is_dir());
            if is_dir(&dir) && is_dir(&dir.join(PAGES_DIR)) {
                dirs.push(dir);
            }
        }
        Ok(dirs)
    }

    pub(super) fn cache_limit_for(&self, dir: &Path) -> u64 {
        let chosen = guard(&self.settings).remote_cache_limit;
        match chosen {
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
        let there = result?;
        *guard(&self.remote.found) = Some(Found {
            dir: dir.to_owned(),
            at: Instant::now(),
            there,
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
    ) -> Result<Option<(Container, Remote, BothKept)>, AppError> {
        #[cfg(feature = "remote-direct")]
        if let Some((container, remote)) = self.open_direct_remote(dir, key, lock)? {
            return Ok(Some((container, remote, Vec::new())));
        }
        let Some(place) = self.remote_place(dir) else {
            return Ok(None);
        };
        self.update_if_remote(dir)?;
        if !self.may_open.load(Ordering::SeqCst) {
            return Err(AppError::kind(Problem::Cancelled));
        }
        let there = (guard(&self.remote.found).take())
            .filter(|found| found.dir == dir)
            .ok_or_else(mirror::unreachable)?
            .there;
        let header = store::read_header(dir).map_err(AppError::of)?;
        let page_size = header.container().page_size;
        let pages = dir.join(PAGES_DIR);
        let cache =
            PageCache::open(pages, page_size, self.cache_limit_for(dir)).map_err(AppError::of)?;
        let open = self.reach().opener();
        let fetcher = Arc::new(Fetcher::new(open, page_size, cache, self.remote_limits()));
        fetcher.set_packs(there.packs);
        // The TV app has no way to change anything (Vault Law 20).
        let could_be_changed = there.folders.take_files && !self.device.tv;
        let is_allowed = could_be_changed && self.providers.picker.can_change_tree(&place.uri);
        let writer = is_allowed.then(|| {
            Arc::new(Writer::new(
                self.reach(),
                place.clone(),
                there.folders,
                self.patience(),
                fetcher.clone(),
                self.operations.clone(),
                self.providers.events.clone(),
            ))
        });
        let remote = Remote(RemoteKind::Saf {
            place,
            packs: fetcher,
            writer,
            needs_permission: could_be_changed && !is_allowed,
        });
        let (container, both_kept) = self.cancellable(|| {
            let opened = remote.open(dir, key.duplicate(), lock)?;
            // What it merges stops then, but that is no error.
            if fetch::is_cancelled() {
                return Err(AppError::kind(Problem::Cancelled));
            }
            Ok(opened)
        })?;
        Ok(Some((container, remote, both_kept)))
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
            // Nothing can be saved meanwhile: what is found may not have it.
            RemoteKind::Saf { place, packs, .. } => session.with_held_lock(|lock| {
                self.look_at_remote(&session.dir, place)?;
                self.same_open_session(&session)?;
                // The password may be another one now.
                session.check_on_disk()?;
                let Some(found) = guard(&self.remote.found).take() else {
                    return Err(mirror::unreachable());
                };
                packs.set_packs(found.there.packs);
                self.cancellable(|| session.reopen_remote(remote, lock))
            }),
            #[cfg(feature = "remote-direct")]
            RemoteKind::Direct { profile, packs } => {
                self.look_at_direct_remote(&session.dir, profile, Some(packs.client()))?;
                self.same_open_session(&session)?;
                session.check_on_disk()?;
                let Some(found) = guard(&self.remote.found_direct).take() else {
                    return Err(mirror::unreachable());
                };
                packs.set_packs(found.packs);
                self.cancellable(|| {
                    session.with_held_lock(|lock| session.reopen_remote(remote, lock))
                })
            }
        }
    }

    /// `None` if the open vault is not remote.
    pub fn remote_details(&self) -> Result<Option<RemoteDetails>, AppError> {
        self.with_session(|session| {
            Ok(session.remote.as_ref().map(|remote| RemoteDetails {
                name: remote.name().to_owned(),
                cached_bytes: remote.cached_bytes(),
                needs_permission: remote.needs_permission(),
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

    /// The app is on the screen again, with the vault still open, for example
    /// after the user has chosen files to add.
    pub fn resume_remote(&self) {
        if let Some(remote) = self.current_session().and_then(|s| s.remote.clone()) {
            remote.resume();
        }
    }

    /// Deletes the copies that nobody can get to any more: the vault was taken
    /// off the list, never unlocked, or is not to be remembered.
    pub(crate) fn purge_mirrors(&self) {
        // While the list is locked, nobody knows which ones are on it.
        if guard(&self.settings).list.closed {
            return;
        }
        // Not while one is being made. The next time will do.
        let _files = match self.remote.files.try_lock() {
            Ok(files) => files,
            Err(TryLockError::Poisoned(files)) => files.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        let Ok(root) = self.remote_root() else { return };
        for (dir, place) in mirror::all_in(&root) {
            let is_used = guard(&self.settings).list.is_known(&dir)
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
    fn reopen_remote(&self, remote: &Remote, lock: &VaultLock) -> Result<(), AppError> {
        let key = self.with_key(|key| Ok(key.duplicate()))?;
        let (container, both_kept) = remote.open(&self.dir, key, lock)?;
        {
            let mut open = crate::rw_write(&self.container);
            if self.closed.load(Ordering::SeqCst) {
                return Err(AppError::locked());
            }
            self.notes.vault_changes();
            *open = Some(container);
        }
        *guard(&self.both_kept) = both_kept;
        // Contents may have changed under ids that stay the same.
        self.forget_all_media();
        Ok(())
    }
}

fn cache_limit(dir: &Path) -> u64 {
    let Some(free) = panel::free_space(dir) else {
        return MAX_CACHE;
    };
    ((free + pages_on_disk(dir)) / CACHE_PART).min(MAX_CACHE)
}

fn pages_on_disk(dir: &Path) -> u64 {
    let items = fs::read_dir(dir.join(PAGES_DIR))
        .into_iter()
        .flatten()
        .flatten();
    (items.filter_map(|item| item.metadata().ok()))
        .map(|meta| cache::bytes_on_disk(&meta))
        .sum()
}

fn delete_pages(dir: &Path) -> io::Result<()> {
    match fs::remove_dir_all(dir.join(PAGES_DIR)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
pub(crate) mod tests;
