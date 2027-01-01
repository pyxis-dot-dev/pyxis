//! Pyxis application service layer: Tauri-free session management, container
//! operations, import/export/wipe/delete flows, media/video serving, quick
//! unlock orchestration, and settings persistence.
//!
//! The Flutter FFI shell (`pyxis-ffi`) supplies OS capabilities through
//! [`providers::HostProviders`] and delegates all vault logic here. Master
//! keys never leave Rust memory: they live inside [`Session`] behind
//! `Zeroizing` buffers and are wiped on Lock or drop.

use pyxis_core::container::{Container, ContainerError, EntryDates, ListedEntry, PACKS_DIR};
use pyxis_core::problem::Problem;
use pyxis_core::store::{self, HEADER_FILE};
use pyxis_core::tags::{self, Tags};
use pyxis_core::vault::{self, Algorithm, VaultKey};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub mod archive;
pub mod avi;
pub mod config;
pub mod contain;
pub mod devicesave;
pub mod disc;
pub mod errors;
pub mod exif;
pub mod files;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod heic;
pub mod import;
pub mod importer;
pub mod list_lock;
pub mod media;
pub mod merge;
mod operation;
pub mod panel;
pub mod pdf;
pub mod picker;
pub mod platform;
pub mod playlist;
pub mod protect;
pub mod providers;
pub mod quick;
pub mod readonly_unlock;
pub mod relocate;
pub mod remote;
mod replaced;
pub mod security;
pub mod share;
pub mod strength;
pub mod synced;
pub mod tagcmds;
pub mod taken;
pub mod text;
pub mod trash;
pub mod tree;
pub mod vault_list;
pub mod vaults;
pub mod video;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod vidthumb;
pub mod watchdog;

#[cfg(test)]
mod laws;

pub use errors::AppError;
pub use platform::{Device, Feature, Platform};
pub use providers::{
    BiometricProvider, EventSink, FilePickerProvider, HostProviders, KeystoreProvider, PickedEntry,
    PickedTreeInfo, PlatformPathsProvider, RemoteCredsProvider, SealedRemoteCred, ShareProvider,
    VideoThumbProvider, VideoThumbSource,
};
use pyxis_core::MIN_PASSWORD_CHARS;

/// How many images may be decrypted/decoded at the same time.
pub const DECODE_SLOTS: usize = 3;

/// How many full-size pictures (the viewer) may be decrypted at the same time.
pub const FULL_SLOTS: usize = 2;

/// A drop that the UI hasn't asked to import within this time is forgotten.
pub const DROP_VALID_FOR: Duration = Duration::from_secs(120);

/// A confirmation dialog left open longer than this has to be redone.
pub const PENDING_IMPORT_VALID_FOR: Duration = Duration::from_secs(600);

/// The header file's extension, for the open dialog's filter.
pub const HEADER_EXT: &str = "pxh";

/// The UI's words for a grow step.
pub const GROW_LABEL: &str = "Growing vault…";
pub const GROW_SYNC_LABEL: &str = "Saving the larger vault…";

// ---- Shared state ----------------------------------------------------------

/// An unlocked vault: where it is, the key that opens its files, and RAM-only
/// caches of thumbnails and of recently decrypted video chunks.
pub struct Session {
    pub dir: PathBuf,
    /// The master key + the vault's algorithm. Wiped on Lock (`wipe_key`) or drop.
    key: Mutex<Option<VaultKey>>,
    pub thumbs: Mutex<media::ThumbCache>,
    /// Why a video last failed ("damaged" / "unsupported").
    pub video_problems: Mutex<HashMap<vault::EntryId, &'static str>>,
    /// Raised by Lock (and when another vault is opened).
    pub closed: Arc<AtomicBool>,
    /// The bytes of vault.pxh when this session started (or when WE last changed it).
    header: Mutex<Vec<u8>>,
    /// Exclusive OS lock on `.pyxis.lock`, held while this session is unlocked.
    pub(crate) lock: Mutex<Option<store::VaultLock>>,
    /// The open container (`vault.pxc`). `None` after `release_container`.
    pub container: RwLock<Option<Container>>,
    /// Image previews waiting to be written into a container in a batch.
    pub pending_image_thumbs: Mutex<HashMap<vault::EntryId, Arc<Zeroizing<Vec<u8>>>>>,
    /// True while a background flush of `pending_image_thumbs` is scheduled.
    pub image_thumb_persist_scheduled: AtomicBool,
    /// Currently open in-memory PDF viewing session (dropped & zeroized on Lock).
    pub(crate) active_pdf: Mutex<Option<Arc<pdf::ActivePdfSession>>>,
    /// The PDF that is still being decrypted for the viewer.
    pub(crate) pdf_opening: pdf::PdfOpening,
    /// The search in all notes, and the notes it has decrypted.
    pub(crate) notes: text::NoteSearch,
    /// The disc image (`.iso`) open in the disc browser. Dropped, and its
    /// names wiped, on Lock.
    pub(crate) active_disc: Mutex<Option<Arc<disc::ActiveDisc>>>,
    /// Active keyfile SHA-256 digest when the unlocked vault uses Keyfile 2FA
    /// (kept strictly in RAM so password changes / rekey / recovery-key setup
    /// work seamlessly while unlocked; wiped on Lock / drop).
    pub(crate) keyfile_digest: Mutex<Option<Zeroizing<[u8; 32]>>>,
    /// Told when another program replaced this vault's files (replaced.rs).
    pub(crate) events: Mutex<Option<Arc<dyn EventSink>>>,
    /// Another copy of the vault that is being merged (merge.rs).
    pub(crate) merge: Mutex<merge::MergeState>,
    /// Files of which both versions were kept when this session started, or
    /// looked for changes (synced.rs).
    pub(crate) both_kept: Mutex<Vec<(vault::EntryId, vault::EntryId)>>,
    /// The files that were added in this session, if the vault is in another
    /// app (remote.rs).
    pub(crate) added: Mutex<HashSet<vault::EntryId>>,
    /// Set if the vault is in another app (remote.rs).
    pub(crate) remote: Option<Arc<remote::Remote>>,
    /// True when opened strictly read-only (e.g. USB drive on Android TV via
    /// [`AppService::unlock_readonly`]). Takes no `.pyxis.lock` and refuses all mutations.
    pub(crate) force_read_only: bool,
    /// How the repair data is kept up to date (protect.rs).
    pub(crate) protection: protect::Protection,
}

impl Session {
    pub fn new(dir: PathBuf, key: VaultKey, lock: store::VaultLock, container: Container) -> Self {
        Self::with_optional_lock(dir, key, None, Some(lock), Some(container))
    }

    pub fn new_with_keyfile(
        dir: PathBuf,
        key: VaultKey,
        keyfile_digest: Option<Zeroizing<[u8; 32]>>,
        lock: store::VaultLock,
        container: Container,
    ) -> Self {
        Self::with_optional_lock(dir, key, keyfile_digest, Some(lock), Some(container))
    }

    fn with_optional_lock(
        dir: PathBuf,
        key: VaultKey,
        keyfile_digest: Option<Zeroizing<[u8; 32]>>,
        lock: Option<store::VaultLock>,
        container: Option<Container>,
    ) -> Self {
        Session {
            thumbs: Mutex::new(media::ThumbCache::new(media::THUMB_CACHE_BYTES)),
            video_problems: Mutex::new(HashMap::new()),
            closed: Arc::new(AtomicBool::new(false)),
            header: Mutex::new(fs::read(dir.join(HEADER_FILE)).unwrap_or_default()),
            lock: Mutex::new(lock),
            container: RwLock::new(container),
            pending_image_thumbs: Mutex::new(HashMap::new()),
            image_thumb_persist_scheduled: AtomicBool::new(false),
            active_pdf: Mutex::new(None),
            pdf_opening: pdf::PdfOpening::default(),
            notes: text::NoteSearch::default(),
            active_disc: Mutex::new(None),
            keyfile_digest: Mutex::new(keyfile_digest),
            events: Mutex::new(None),
            merge: Mutex::default(),
            both_kept: Mutex::default(),
            added: Mutex::default(),
            remote: None,
            force_read_only: false,
            protection: protect::Protection::default(),
            dir,
            key: Mutex::new(Some(key)),
        }
    }

    /// Runs `f` with the session's master key, failing closed with
    /// `AppError::locked()` if the session has been locked and wiped.
    pub fn with_key<T>(
        &self,
        f: impl FnOnce(&VaultKey) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let locked = guard(&self.key);
        let key = locked.as_ref().ok_or_else(AppError::locked)?;
        f(key)
    }

    /// Drops and zeroizes the session's master key in place so lingering
    /// `Arc<Session>` holders cannot retain key material after Lock.
    pub fn wipe_key(&self) {
        let _ = guard(&self.key).take();
    }

    /// Whether the session still holds its master key.
    pub fn has_key(&self) -> bool {
        guard(&self.key).is_some()
    }

    pub fn current_keyfile_digest(&self) -> Option<Zeroizing<[u8; 32]>> {
        guard(&self.keyfile_digest).clone()
    }

    pub fn set_keyfile_digest(&self, digest: Option<Zeroizing<[u8; 32]>>) {
        *guard(&self.keyfile_digest) = digest;
    }

    #[cfg(test)]
    pub fn new_for_tests(dir: PathBuf, key: VaultKey) -> Self {
        let lock = store::VaultLock::try_exclusive(&dir).ok().flatten();
        Self::with_optional_lock(dir, key, None, lock, None)
    }

    /// Moves the OS lock out of this session.
    pub fn take_lock(&self) -> Option<store::VaultLock> {
        guard(&self.lock).take()
    }

    /// Is the vault on disk still the one we unlocked?
    pub fn check_on_disk(&self) -> Result<(), AppError> {
        let path = self.dir.join(HEADER_FILE);
        let expected = guard(&self.header);
        if expected.len() < 4096 {
            let mut buf = [0u8; 4096];
            match fs::File::open(&path).and_then(|mut f| {
                let mut len = 0usize;
                while len <= expected.len() {
                    match f.read(&mut buf[len..expected.len() + 1]) {
                        Ok(0) => break,
                        Ok(n) => len += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                Ok(len)
            }) {
                Ok(len) if len == expected.len() && &buf[..len] == expected.as_slice() => {
                    return Ok(());
                }
                Ok(_) => {
                    return Err(AppError::with(
                        Problem::VaultChanged,
                        "The vault was changed by another program while it was open here (its \
                         password was changed or it was rekeyed).",
                    ));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(AppError::with(
                        Problem::VaultChanged,
                        "The vault's folder (or its key file, vault.pxh) is gone. It may have been \
                         moved, renamed or deleted, or its drive was disconnected.",
                    ));
                }
                Err(e) => return Err(AppError::of(e)),
            }
        }
        match fs::read(path) {
            Ok(bytes) if bytes == *expected => Ok(()),
            Ok(_) => Err(AppError::with(
                Problem::VaultChanged,
                "The vault was changed by another program while it was open here (its \
                 password was changed or it was rekeyed).",
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(AppError::with(
                Problem::VaultChanged,
                "The vault's folder (or its key file, vault.pxh) is gone. It may have been \
                 moved, renamed or deleted, or its drive was disconnected.",
            )),
            Err(e) => Err(AppError::of(e)),
        }
    }

    /// The bytes of vault.pxh that go with the container open here.
    pub(crate) fn header_bytes(&self) -> Vec<u8> {
        guard(&self.header).clone()
    }

    /// We changed vault.pxh ourselves (change password): remember the new bytes.
    pub fn header_rewritten(&self, bytes: Vec<u8>) {
        *guard(&self.header) = bytes;
    }

    /// Changes the tags with `f` and saves them in the container index.
    pub fn change_tags<T>(
        &self,
        f: impl FnOnce(&mut Tags) -> Result<T, tags::TagError>,
    ) -> Result<T, AppError> {
        self.container_update_tags(f)
    }

    /// Builds `EntryList` for the UI in one shared container read pass.
    pub fn entry_list(&self) -> Result<EntryList, AppError> {
        let read = self.with_container(|c| {
            let (listed, tags) = (c.visible(), c.tags());
            let mut entries = Vec::with_capacity(listed.len());
            let mut folders = Vec::new();
            for e in listed {
                if e.kind == pyxis_core::container::EntryKind::Folder {
                    folders.push(e.name);
                } else {
                    entries.push(EntryInfo::new(e, tags));
                }
            }
            let all_tags = c
                .visible_tags()
                .into_iter()
                .map(|(name, count)| TagCount { name, count })
                .collect::<Vec<_>>();
            (entries, folders, all_tags)
        });
        let (mut entries, folders, tags) =
            read.ok_or_else(|| AppError::from("The vault's container is not open."))?;
        entries.sort_by(|a, b| cmp_ignore_case(&a.name, &b.name));
        Ok(EntryList {
            entries,
            folders,
            tags,
            tags_read_only: self.is_read_only(),
        })
    }

    /// Ends this session: in-flight requests stop, and RAM caches are emptied.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        if let Some(remote) = &self.remote {
            remote.close();
        }
        guard(&self.thumbs).clear();
        guard(&self.video_problems).clear();
        guard(&self.pending_image_thumbs).clear();
        self.notes.close();
        // One that is still being opened has no place in `active_pdf` yet.
        self.pdf_opening.stop();
        let pdf = guard(&self.active_pdf).take();
        if let Some(pdf) = pdf {
            pdf.cancel_and_drain();
        }
        drop(guard(&self.active_disc).take());
        *guard(&self.merge) = merge::MergeState::default();
        *guard(&self.keyfile_digest) = None;
    }
}

/// Top-level application service shared across all commands (Tauri or Flutter/FFI).
pub struct AppService {
    pub(crate) providers: HostProviders,
    /// The folder the user just picked, waiting for a password.
    pub(crate) pending: Mutex<Option<PathBuf>>,
    /// Set while a vault is unlocked.
    pub(crate) session: Mutex<Option<Arc<Session>>>,
    /// The long operation that is running now, and its Cancel.
    pub(crate) operations: Arc<operation::Operations>,
    /// Limits parallel image decoding.
    pub decode_slots: media::Semaphore,
    /// Limits parallel full-size picture requests.
    pub full_slots: media::Semaphore,
    /// The 127.0.0.1 video server (loopback.rs).
    /// The app's preferences (config.rs).
    pub(crate) settings: Mutex<config::Settings>,
    /// The password of the list of vaults in them (list_lock.rs).
    pub(crate) list_lock: Mutex<list_lock::ListLock>,
    /// How loading the settings went.
    pub(crate) settings_note: Mutex<config::LoadNote>,
    /// Where settings.json lives.
    pub(crate) config_dir: Mutex<Option<PathBuf>>,
    /// True while a rekey runs.
    pub(crate) rekeying: Arc<AtomicBool>,
    /// The app went to the background during a rekey: lock when it ends.
    pub(crate) lock_after_rekey: AtomicBool,
    /// Writers take a read lock; rekey / lock drain take a write lock.
    pub(crate) session_ops: RwLock<()>,
    /// Paths from the last drag-and-drop.
    pub(crate) dropped: Mutex<Option<(std::time::Instant, Vec<PathBuf>)>>,
    /// An import waiting for container grow and/or "delete originals?" confirmation.
    pub(crate) pending_import: Mutex<Option<PendingImport>>,
    /// Cached Balanced Argon2 benchmark for this run.
    pub(crate) benchmark: Mutex<Option<Duration>>,
    /// Set while a system picker is open (Android).
    pub picker: picker::PickerGuard,
    /// Android share sheet inbox (memory only).
    pub(crate) shared: Mutex<share::SharedInbox>,
    /// Memory-only quick-unlock runtime state.
    pub(crate) quick: Arc<quick::QuickRuntime>,
    /// Main-thread lag watchdog state.
    pub watchdog: Arc<watchdog::Watchdog>,
    /// Staged keyfile display name + SHA-256 digest (memory only; cleared on
    /// unlock, create, lock, cancel, or folder switch).
    pub(crate) pending_keyfile: Mutex<Option<security::Keyfile>>,
    /// pyxisOS: a key checked against a read-only vault, waiting for its
    /// writable exposure (readonly_unlock.rs). Dropped on lock and new folder.
    pub(crate) verified: Mutex<Option<readonly_unlock::VerifiedKey>>,
    pub(crate) remote: remote::RemoteState,
    /// No longer set if the app went to the background after a vault began to
    /// open. See [`Self::unless_app_left`].
    may_open: AtomicBool,
    /// What this device allows. pyxisOS also disables the loopback HTTP media
    /// server (LAW-05.4), and pins scratch to `/run/pyxis/scratch` with no
    /// fallback (LAW-02.3).
    pub(crate) device: Device,
    /// Test-only override for the pyxisOS scratch directory so unit tests can
    /// verify present, missing, and unusable scratch paths without root.
    #[cfg(test)]
    pub(crate) pyxis_os_scratch_override: Option<PathBuf>,
}

impl Default for AppService {
    fn default() -> Self {
        Self::new_raw(HostProviders::default())
    }
}

impl AppService {
    pub fn new(providers: HostProviders) -> Arc<Self> {
        Arc::new(Self::new_raw(providers))
    }

    /// For tests: as if this device was pyxisOS or a TV. It can't be used the
    /// other way round, to allow more than this device does.
    pub fn new_restricted(providers: HostProviders, pyxis_os: bool, tv: bool) -> Arc<Self> {
        let mut svc = Self::new_raw(providers);
        svc.device.pyxis_os |= pyxis_os;
        svc.device.tv |= tv;
        Arc::new(svc)
    }

    #[cfg(test)]
    pub(crate) fn new_with_pyxis_os(
        providers: HostProviders,
        pyxis_os: bool,
        pyxis_os_scratch_override: Option<PathBuf>,
    ) -> Arc<Self> {
        let mut svc = Self::new_raw(providers);
        svc.device.pyxis_os = pyxis_os;
        svc.pyxis_os_scratch_override = pyxis_os_scratch_override;
        Arc::new(svc)
    }

    fn new_raw(providers: HostProviders) -> Self {
        AppService {
            providers,
            pending: Mutex::new(None),
            session: Mutex::new(None),
            operations: Arc::default(),
            decode_slots: media::Semaphore::new(DECODE_SLOTS),
            full_slots: media::Semaphore::new(FULL_SLOTS),
            settings: Mutex::new(config::Settings::default()),
            list_lock: Mutex::new(list_lock::ListLock::default()),
            settings_note: Mutex::new(config::LoadNote::Missing),
            config_dir: Mutex::new(None),
            rekeying: Arc::new(AtomicBool::new(false)),
            lock_after_rekey: AtomicBool::new(false),
            session_ops: RwLock::new(()),
            dropped: Mutex::new(None),
            pending_import: Mutex::new(None),
            benchmark: Mutex::new(None),
            picker: picker::PickerGuard::default(),
            shared: Mutex::new(share::SharedInbox::default()),
            quick: Arc::new(quick::QuickRuntime::default()),
            watchdog: Arc::new(watchdog::Watchdog::default()),
            pending_keyfile: Mutex::new(None),
            verified: Mutex::new(None),
            remote: remote::RemoteState::default(),
            may_open: AtomicBool::new(true),
            device: Device::detect(),
            #[cfg(test)]
            pyxis_os_scratch_override: None,
        }
    }

    pub fn is_pyxis_os(&self) -> bool {
        self.device.pyxis_os
    }

    pub(crate) fn check_feature(&self, feature: Feature) -> Result<(), AppError> {
        self.device.check(feature)
    }

    /// Single source of truth for ephemeral encrypted scratch files
    /// (`ArchiveScratch`, Vault Law 14 / `LAW-02.3`).
    pub fn scratch_dir(&self) -> Result<PathBuf, AppError> {
        #[cfg(test)]
        let pyxis_scratch = self
            .pyxis_os_scratch_override
            .as_deref()
            .unwrap_or_else(|| Path::new(platform::PYXIS_OS_SCRATCH_DIR));
        #[cfg(not(test))]
        let pyxis_scratch = Path::new(platform::PYXIS_OS_SCRATCH_DIR);

        let dir = platform::resolve_scratch_dir(
            self.device.pyxis_os,
            pyxis_scratch,
            self.providers.paths.as_ref(),
        )?;
        archive::scratch::cleanup_stale_scratch_files(&dir);
        Ok(dir)
    }

    pub fn diag_ping(&self) -> watchdog::MainThreadLag {
        self.watchdog.take()
    }
}

/// Locks a mutex, recovering from poison.
pub fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn rw_read<T>(m: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    m.read().unwrap_or_else(PoisonError::into_inner)
}

pub fn rw_write<T>(m: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    m.write().unwrap_or_else(PoisonError::into_inner)
}

// ---- Data sent to the UI ---------------------------------------------------

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct FolderInfo {
    pub path: String,
    /// "vault" (has a header), "empty" (can become a vault) or "other".
    pub kind: &'static str,
    /// Non-secret header hint: true if this vault requires a keyfile 2FA.
    pub requires_keyfile: bool,
    /// Non-secret header hint: true if this vault has a Recovery Key slot (type 2).
    pub has_recovery_key: bool,
    /// The vault is in another app or on a server.
    pub remote: bool,
}

impl FolderInfo {
    pub fn for_dir(dir: &Path, path: String, kind: &'static str) -> Self {
        let (requires_keyfile, has_recovery_key) = if kind == "vault" {
            store::read_header(dir)
                .map(|h| (h.requires_keyfile(), h.has_recovery_key()))
                .unwrap_or((false, false))
        } else {
            (false, false)
        };
        Self {
            path,
            kind,
            requires_keyfile,
            has_recovery_key,
            remote: false,
        }
    }
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct VaultInfo {
    /// e.g. "AES-256-GCM"
    pub algorithm: &'static str,
    /// 1 or 2, as stored in the header
    pub algorithm_id: u8,
    pub read_only: bool,
    /// It is in another app.
    pub remote: bool,
    pub warning: Option<String>,
    pub reserved_bytes: Option<u64>,
    pub page_size: Option<u32>,
    pub page_count: Option<u32>,
    pub free_pages: Option<u32>,
    pub payload_per_page: Option<u32>,
    pub features: contain::VaultFeatures,
}

#[derive(Serialize, Clone, Debug)]
pub struct EntryInfo {
    pub id: String,
    /// The full path inside the vault, e.g. "Trip/day1/img.jpg".
    pub name: String,
    pub size: u64,
    /// "image", "video" or "other", decided in one place: `media::kind_of`.
    pub kind: &'static str,
    /// This file's tags (display form, sorted ignoring case).
    pub tags: Vec<String>,
    #[serde(skip)]
    pub dates: EntryDates,
    /// When its content came into the vault (seconds since 1970).
    pub saved_at: Option<i64>,
}

impl EntryInfo {
    pub(crate) fn new(e: ListedEntry, tags: &Tags) -> EntryInfo {
        EntryInfo {
            id: store::to_hex(&e.id),
            kind: media::kind_of(&e.name),
            name: e.name,
            size: e.size,
            tags: tags.get(&e.id).to_vec(),
            dates: e.dates,
            saved_at: e.saved_at,
        }
    }
}

/// One tag and how many files carry it (for the tag filter list).
#[derive(Serialize, Clone, Debug)]
pub struct TagCount {
    pub name: String,
    pub count: usize,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct EntryList {
    pub entries: Vec<EntryInfo>,
    pub folders: Vec<String>,
    pub tags: Vec<TagCount>,
    pub tags_read_only: bool,
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AddResult {
    pub added: usize,
    pub errors: Vec<String>,
    pub cancelled: bool,
    pub wipe: Option<importer::WipeReport>,
    pub pending: Option<PendingView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_grow: Option<GrowPendingView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted: Option<importer::DeleteReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<import::FileProblem>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub needs_growth: bool,
}

/// What the confirmation dialog shows. Counts only, never paths.
#[derive(Serialize)]
pub struct PendingView {
    pub token: String,
    pub files: usize,
    pub bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<&'static str>,
}

/// An import waiting for the user to confirm growing the container and/or
/// "delete originals".
pub(crate) struct PendingImport {
    pub(crate) token: Zeroizing<String>,
    pub(crate) at: std::time::Instant,
    pub(crate) plan: import::ImportPlan,
    pub(crate) delete: bool,
    pub(crate) wipe: bool,
    pub(crate) grow_to: Option<u32>,
}

/// What the "this vault needs to grow" prompt shows. Sizes only, no paths.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GrowPendingView {
    pub token: String,
    pub current_pages: u32,
    pub proposed_pages: u32,
    pub current_bytes: u64,
    pub proposed_bytes: u64,
    pub extra_bytes: u64,
    pub available_bytes: Option<u64>,
}

#[derive(Serialize, Clone, Debug)]
pub struct Progress {
    pub label: String,
    pub done: u64,
    pub total: u64,
    /// Can the Cancel button stop this right now?
    pub cancellable: bool,
    /// What `done` and `total` count. Only bytes get a size and a speed
    /// in the UI; items (files, pages) show a percentage.
    pub unit: ProgressUnit,
}

/// What a [`Progress`] update counts.
#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProgressUnit {
    Bytes,
    Items,
}

/// What the UI gets after "Move vault…".
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct MoveResult {
    pub path: String,
    pub place: String,
    pub old_left: bool,
}

// ---- Progress reporting and cancelling -------------------------------------

pub fn grow_progress_event(p: pyxis_core::container::GrowProgress) -> Progress {
    if p.syncing {
        Progress {
            label: GROW_SYNC_LABEL.into(),
            done: 0,
            total: 0,
            cancellable: false,
            unit: ProgressUnit::Bytes,
        }
    } else {
        Progress {
            label: GROW_LABEL.into(),
            done: p.written.min(p.total),
            total: p.total,
            cancellable: false,
            unit: ProgressUnit::Bytes,
        }
    }
}

pub fn grow_progress_reporter(events: Arc<dyn EventSink>) -> pyxis_core::container::GrowProgressFn {
    Arc::new(move |p| {
        events.progress(grow_progress_event(p));
    })
}

fn operation_should_stop(cancel: &AtomicBool, closed: Option<&AtomicBool>) -> bool {
    cancel.load(Ordering::SeqCst) || closed.is_some_and(|c| c.load(Ordering::SeqCst))
}

fn cancelled_error() -> io::Error {
    io::Error::other("cancelled")
}

/// Wraps a reader or writer and reports progress via [`EventSink`], checking
/// cancel and session-closed flags on every read/write.
pub struct Tracked<T> {
    inner: T,
    events: Arc<dyn EventSink>,
    label: String,
    total: u64,
    done: u64,
    last_sent: u64,
    cancel: Arc<AtomicBool>,
    closed: Option<Arc<AtomicBool>>,
    /// Shown once the reader hits its end, while the caller saves what it
    /// read (e.g. an import's commit, which can take a while on a stick).
    eof_label: Option<String>,
}

impl<T> Tracked<T> {
    pub fn new(
        inner: T,
        events: Arc<dyn EventSink>,
        label: &str,
        base: u64,
        total: u64,
        cancel: Arc<AtomicBool>,
        session: Option<&Session>,
    ) -> Self {
        let tracked = Tracked {
            inner,
            events,
            label: label.to_owned(),
            total,
            done: base,
            last_sent: base,
            cancel,
            closed: session.map(|s| s.closed.clone()),
            eof_label: None,
        };
        tracked.send();
        tracked
    }

    /// When the wrapped reader ends, say `label` (no Cancel) instead of
    /// leaving the last "reading" line up while the caller finishes.
    pub fn with_eof_label(mut self, label: String) -> Self {
        self.eof_label = Some(label);
        self
    }

    fn send(&self) {
        self.events.progress(Progress {
            label: self.label.clone(),
            done: self.done,
            total: self.total,
            cancellable: true,
            unit: ProgressUnit::Bytes,
        });
    }

    fn advance(&mut self, bytes: usize) {
        // An empty read or write is no progress (and must not put the
        // reading label back over the end-of-file one).
        if bytes == 0 {
            return;
        }
        self.done += bytes as u64;
        if self.done - self.last_sent >= 256 * 1024 || self.done >= self.total {
            self.last_sent = self.done;
            self.send();
        }
    }

    fn check_cancel(&self) -> io::Result<()> {
        if operation_should_stop(self.cancel.as_ref(), self.closed.as_deref()) {
            Err(cancelled_error())
        } else {
            Ok(())
        }
    }

    /// The wrapped reader/writer, for calls the `Read`/`Write` traits
    /// can't express (like `File::sync_all` after a final flush).
    pub fn get_ref(&self) -> &T {
        &self.inner
    }
}

impl<R: Read> Read for Tracked<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.check_cancel()?;
        let n = self.inner.read(buf)?;
        self.advance(n);
        if n == 0
            && !buf.is_empty()
            && let Some(label) = self.eof_label.take()
        {
            // Everything is read: what is left (writing to disk) has no
            // size here, so show a moving bar rather than a full one that
            // looks stuck.
            let (done, total) = if self.done >= self.total {
                (0, 0)
            } else {
                (self.done, self.total)
            };
            self.events.progress(Progress {
                label,
                done,
                total,
                cancellable: false,
                unit: ProgressUnit::Bytes,
            });
        }
        Ok(n)
    }
}

impl<W: Write> Write for Tracked<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check_cancel()?;
        let n = self.inner.write(buf)?;
        self.advance(n);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

// ---- Small helpers ---------------------------------------------------------

/// What kind of folder is this?
pub fn classify(dir: &Path) -> Result<&'static str, AppError> {
    if protect::is_vault(dir) {
        return Ok("vault");
    }
    let mut entries = fs::read_dir(dir).map_err(|e| format!("couldn't read the folder: {e}"))?;
    Ok(if entries.next().is_none() {
        "empty"
    } else {
        "other"
    })
}

/// Turns the id text from the UI into a real id.
pub fn parse_id(text: &str) -> Result<vault::EntryId, AppError> {
    store::from_hex(text).ok_or_else(|| AppError::from("That isn't a valid file id."))
}

/// A decrypted file name is only used as a suggestion in the save dialog,
/// and we strip any folder parts from it first.
pub fn safe_file_name(name: &str) -> String {
    pyxis_core::ops::safe_file_name_for(name, cfg!(windows))
}

/// A temp file next to `dest` for an export, with a random part so its
/// name can't be predicted: `<dest>.<32 hex>.gvtmp`.
pub fn export_temp_path(dest: &Path) -> PathBuf {
    let mut name = dest.as_os_str().to_owned();
    name.push(format!(".{}.gvtmp", store::to_hex(&vault::new_entry_id())));
    PathBuf::from(name)
}

/// The dropdown value from the UI -> an algorithm.
pub fn parse_algorithm(name: Option<&str>) -> Result<Algorithm, AppError> {
    match name {
        None => Ok(Algorithm::DEFAULT),
        Some(name) => Algorithm::from_short_name(name)
            .ok_or_else(|| AppError::from(format!("Unknown encryption algorithm \"{name}\"."))),
    }
}

/// The vault folder for a picked header file.
pub fn vault_dir_of_header(file: &Path) -> Result<PathBuf, AppError> {
    let name = file.file_name().and_then(|n| n.to_str());
    if name != Some(HEADER_FILE) {
        return Err(AppError::with(
            Problem::NotAVault,
            format!("Choose the vault's {HEADER_FILE} file."),
        ));
    }
    let dir = file
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .ok_or_else(|| AppError::kind(Problem::NotAVault))?
        .to_path_buf();
    if !dir.join(store::CONTAINER_FILE).is_file() {
        // A vault for a synced folder has packs instead.
        let has_packs = dir.join(PACKS_DIR).is_dir();
        match store::read_header(&dir) {
            Ok(header) if synced::is_synced(&header) => return Ok(dir),
            Err(e) if has_packs => return Err(AppError::of(e)),
            _ => {}
        }
        return Err(AppError::with(
            Problem::NotAVault,
            format!(
                "{} is missing next to {HEADER_FILE}.",
                store::CONTAINER_FILE
            ),
        ));
    }
    Ok(dir)
}

pub fn is_full_picture(path: &str) -> bool {
    path.starts_with("/full/")
}

fn summarize(mut errors: Vec<String>, max: usize) -> Vec<String> {
    if errors.len() > max {
        let more = errors.len() - max;
        errors.truncate(max);
        errors.push(format!("…and {more} more"));
    }
    errors
}

pub(crate) fn cmp_ignore_case(a: &str, b: &str) -> std::cmp::Ordering {
    if a.is_ascii() && b.is_ascii() {
        return a
            .bytes()
            .map(|c| c.to_ascii_lowercase())
            .cmp(b.bytes().map(|c| c.to_ascii_lowercase()));
    }
    a.chars()
        .flat_map(char::to_lowercase)
        .cmp(b.chars().flat_map(char::to_lowercase))
}

/// Whether `end_current_session` should wait for in-flight session ops.
#[derive(Clone, Copy)]
pub enum DrainOps {
    Yes,
    No,
}

/// Handle for the drain half of ending a session.
#[must_use = "finish the lock drain (wait for writers and release the OS lock)"]
pub struct SessionEnd {
    session: Option<Arc<Session>>,
}

impl SessionEnd {
    pub fn finish(self, service: &AppService, drain: DrainOps) {
        let _ops = match drain {
            DrainOps::Yes => Some(rw_write(&service.session_ops)),
            DrainOps::No => None,
        };
        if let Some(session) = self.session {
            session.release_container();
            session.wipe_key();
            drop(session.take_lock());
        }
    }
}

/// Wait briefly so a grid of new image previews can be written in one
/// container commit, then flush the queue off the request path.
pub fn schedule_image_thumb_persist(session: Arc<Session>) {
    if !session.has_pending_image_thumbs() {
        return;
    }
    if session
        .image_thumb_persist_scheduled
        .swap(true, Ordering::SeqCst)
    {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("pyxis-thumb-flush".into())
        .spawn(move || {
            std::thread::sleep(session.previews_wait());
            session.persist_queued_image_thumbs();
            session
                .image_thumb_persist_scheduled
                .store(false, Ordering::SeqCst);
            if session.has_pending_image_thumbs() && !session.closed.load(Ordering::SeqCst) {
                schedule_image_thumb_persist(session);
            }
        });
}

/// What every new vault needs.
pub(crate) struct NewVault<'a> {
    dir: &'a Path,
    password: &'a [u8],
    keyfile_digest: Option<&'a [u8; 32]>,
    algorithm: Algorithm,
    kdf: pyxis_core::KdfParams,
}

pub(crate) type CreatedVault = (vault::Header, VaultKey, store::VaultLock, Container);

fn confirm_video_entry(session: &Session, id: &vault::EntryId) -> Result<(), AppError> {
    let (name, _) = session.container_meta(id)?;
    if media::kind_of(&name) != "video" {
        return Err(AppError::from("only videos can have a video thumbnail"));
    }
    Ok(())
}

fn seal_video_thumb(
    session: &Session,
    id: &vault::EntryId,
    bytes: Vec<u8>,
) -> Result<(), AppError> {
    if session.closed.load(Ordering::SeqCst) {
        return Err(AppError::locked());
    }
    let mime =
        pyxis_core::thumbs::classify_image(&bytes).map_err(|e| AppError::from(format!("{e}")))?;
    confirm_video_entry(session, id)?;
    session.container_set_thumbnail(id, &bytes)?;
    guard(&session.thumbs).insert(*id, media::Thumb::new(bytes, mime));
    Ok(())
}

fn queue_video_thumb(
    session: &Arc<Session>,
    id: &vault::EntryId,
    bytes: Vec<u8>,
) -> Result<(), AppError> {
    if session.closed.load(Ordering::SeqCst) {
        return Err(AppError::locked());
    }
    let mime =
        pyxis_core::thumbs::classify_image(&bytes).map_err(|e| AppError::from(format!("{e}")))?;
    confirm_video_entry(session, id)?;
    let thumb = media::Thumb::new(bytes, mime);
    {
        let mut thumbs = guard(&session.thumbs);
        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        session.queue_container_image_thumb(*id, thumb.bytes.clone());
        thumbs.insert(*id, thumb);
    }
    schedule_image_thumb_persist(Arc::clone(session));
    Ok(())
}

const VIDEO_THUMB_MAX_READ: usize = 256 * 1024;

struct VaultVideoThumbSource {
    session: Arc<Session>,
    id: vault::EntryId,
    size: u64,
    rekeying: Arc<AtomicBool>,
}

impl VideoThumbSource for VaultVideoThumbSource {
    fn size(&self) -> u64 {
        self.size
    }

    fn is_cancelled(&self) -> bool {
        self.session.closed.load(Ordering::SeqCst) || self.rekeying.load(Ordering::SeqCst)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, AppError> {
        if self.is_cancelled() {
            return Err(AppError::locked());
        }
        if buf.is_empty() || offset >= self.size {
            return Ok(0);
        }
        let avail = self.size - offset;
        let want = (buf.len().min(VIDEO_THUMB_MAX_READ) as u64).min(avail);
        if want == 0 {
            return Ok(0);
        }
        let chunk = self.session.container_read_range(&self.id, offset, want)?;
        if self.is_cancelled() {
            return Err(AppError::locked());
        }
        let n = chunk.len().min(buf.len());
        buf[..n].copy_from_slice(&chunk[..n]);
        Ok(n)
    }
}

// ---- AppService core methods -----------------------------------------------

impl AppService {
    /// A progress update whose `done` and `total` count bytes (also used
    /// for the empty 0/0 update that hides the bar).
    pub fn emit_progress(&self, label: String, done: u64, total: u64) {
        self.providers.events.progress(Progress {
            label,
            done,
            total,
            cancellable: true,
            unit: ProgressUnit::Bytes,
        });
    }

    /// A progress update that counts items (files, pages, …), not bytes.
    pub fn emit_progress_items(&self, label: String, done: u64, total: u64) {
        self.providers.events.progress(Progress {
            label,
            done,
            total,
            cancellable: true,
            unit: ProgressUnit::Items,
        });
    }

    pub fn current_session(&self) -> Option<Arc<Session>> {
        guard(&self.session).clone()
    }

    pub fn with_session<T>(
        &self,
        f: impl FnOnce(&Session) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        match self.current_session() {
            Some(s) => f(&s),
            None => Err(AppError::locked()),
        }
    }

    pub fn with_checked_session<T>(
        &self,
        f: impl FnOnce(&Session) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let _hold = rw_read(&self.session_ops);
        self.ensure_not_rekeying()?;
        self.with_session(|session| {
            if let Err(e) = session.check_on_disk() {
                // A sync app replaces both files. If vault.pxc went too, the
                // version open here is no longer on the disk: offer to keep it.
                let _ = session.check_container_file();
                return Err(e);
            }
            f(session)
        })
    }

    /// Refused while another long operation runs. See [`operation`].
    pub(crate) fn begin_operation(&self) -> Result<operation::Operation<'_>, AppError> {
        self.operations.begin()
    }

    /// Opening a vault that is in another app or on a server can take long, so
    /// it is an operation: one Cancel for looking what is new and opening it.
    pub(crate) fn begin_opening(
        &self,
        dir: &Path,
    ) -> Result<Option<operation::Operation<'_>>, AppError> {
        (self.is_remote(dir))
            .then(|| self.begin_operation())
            .transpose()
    }

    /// The open vault, if something can be saved in it. For what asks for files
    /// first, or takes them.
    pub(crate) fn session_to_change(&self) -> Result<Arc<Session>, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        session.require_mutable()?;
        Ok(session)
    }

    pub fn same_open_session(&self, expected: &Arc<Session>) -> Result<Arc<Session>, AppError> {
        match self.current_session() {
            Some(s) if Arc::ptr_eq(&s, expected) && !s.closed.load(Ordering::SeqCst) => Ok(s),
            Some(_) => Err(AppError::with(
                Problem::VaultChanged,
                "The vault was locked or switched while a file dialog was open. Nothing was changed.",
            )),
            None => Err(AppError::locked()),
        }
    }

    pub(crate) fn apply_container_grow_from_settings(&self, session: &Session) {
        let auto = guard(&self.settings).container_grow == config::ContainerGrow::Auto;
        session.set_auto_grow(auto);
    }

    pub(crate) fn apply_container_grow_setting(&self, auto: bool) {
        if let Some(session) = self.current_session() {
            session.set_auto_grow(auto);
        }
    }

    /// What the app sets on every container it opens.
    fn configure_container(&self, session: &Session) {
        self.apply_container_grow_from_settings(session);
        session.set_grow_progress(Some(grow_progress_reporter(self.providers.events.clone())));
    }

    fn open_session(
        &self,
        dir: PathBuf,
        key: VaultKey,
        lock: store::VaultLock,
    ) -> Result<Session, AppError> {
        if let Some((container, remote, both_kept)) = self.open_remote(&dir, &key, &lock)? {
            return Ok(Session {
                remote: Some(Arc::new(remote)),
                both_kept: Mutex::new(both_kept),
                ..Session::new(dir, key, lock, container)
            });
        }
        // One for a synced folder may be on a server, and take long.
        let is_synced = store::read_header(&dir).is_ok_and(|header| synced::is_synced(&header));
        let operation = is_synced.then(|| self.begin_operation()).transpose()?;
        let cancel = operation.as_ref().map(operation::Operation::cancel_flag);
        let should_stop = || (cancel.as_ref()).is_some_and(|cancel| cancel.load(Ordering::SeqCst));
        let events = &*self.providers.events;
        let (container, both_kept) = synced::with_opening(events, &should_stop, |opening| {
            let mut container = Container::open_watched(&dir, key.duplicate(), &lock, opening)
                .map_err(AppError::of)?;
            let both_kept = synced::catch_up(&mut container, &lock, &should_stop)?;
            Ok::<_, AppError>((container, both_kept))
        })?;
        Ok(Session {
            both_kept: Mutex::new(both_kept),
            ..Session::new(dir, key, lock, container)
        })
    }

    fn install_session(&self, mut session: Session, drain: DrainOps) {
        // However it was opened.
        session.force_read_only |= self.device.tv;
        self.configure_container(&session);
        *guard(&session.events) = Some(self.providers.events.clone());
        self.end_current_session(drain);
        let session = Arc::new(session);
        protect::keep_up_to_date(&session);
        *guard(&self.session) = Some(session);
    }

    pub(crate) fn start_session(
        &self,
        dir: PathBuf,
        key: VaultKey,
        lock: store::VaultLock,
        drain: DrainOps,
    ) -> Result<(), AppError> {
        self.start_session_with_keyfile(dir, key, None, lock, drain)
    }

    pub(crate) fn start_session_with_keyfile(
        &self,
        dir: PathBuf,
        key: VaultKey,
        keyfile_digest: Option<Zeroizing<[u8; 32]>>,
        lock: store::VaultLock,
        drain: DrainOps,
    ) -> Result<(), AppError> {
        let session = self.open_session(dir, key, lock)?;
        session.set_keyfile_digest(keyfile_digest);
        self.install_session(session, drain);
        Ok(())
    }

    /// Runs `open`, which opens a vault, and locks it again if the app went to
    /// the background in the meantime. That can be long, if the vault is in
    /// another app.
    pub(crate) fn unless_app_left(
        &self,
        open: impl FnOnce() -> Result<(), AppError>,
    ) -> Result<(), AppError> {
        self.app_is_here();
        open()?;
        if !self.app_was_left() {
            return Ok(());
        }
        self.end_current_session(DrainOps::Yes);
        Err(AppError::kind(Problem::Cancelled))
    }

    /// Before something is opened that must not stay open if the app is left
    /// meanwhile. See [`Self::app_was_left`].
    pub(crate) fn app_is_here(&self) {
        self.may_open.store(true, Ordering::SeqCst);
    }

    pub(crate) fn app_was_left(&self) -> bool {
        !self.may_open.load(Ordering::SeqCst)
    }

    /// The app went to the background. Comes before looking whether a vault is
    /// open, so that one can't open unnoticed in between.
    pub fn app_left(&self) {
        self.may_open.store(false, Ordering::SeqCst);
        self.stop_waiting_for_remote();
    }

    pub(crate) fn release_if_already_open(&self, dir: &Path) {
        if self.current_session().is_some_and(|s| s.dir == dir) {
            self.end_current_session(DrainOps::Yes);
        }
    }

    /// Immediately fail-closed half of Lock / vault switch.
    pub fn begin_end_session(&self) -> SessionEnd {
        self.operations.cancel();
        let session = guard(&self.session).take();
        if let Some(ref session) = session {
            guard(&self.shared).clear();
            session.close();
            self.quick_on_lock(&session.dir);
        }
        *guard(&self.dropped) = None;
        *guard(&self.pending_import) = None;
        *guard(&self.pending_keyfile) = None;
        *guard(&self.verified) = None;
        SessionEnd { session }
    }

    pub fn end_current_session(&self, drain: DrainOps) {
        self.begin_end_session().finish(self, drain);
    }

    pub fn forget_picked_folder(&self) {
        *guard(&self.pending) = None;
        *guard(&self.pending_keyfile) = None;
        *guard(&self.verified) = None;
    }

    /// Synchronous lock (fail-closed immediately, then drain writers and drop OS lock).
    pub fn lock(&self) {
        let ending = self.begin_end_session();
        self.remote.clear_direct_secrets();
        self.forget_picked_folder();
        if ending.session.is_some() && guard(&self.settings).lock_list_with_vault {
            self.lock_list();
        }
        ending.finish(self, DrainOps::Yes);
    }

    /// Something is open that must not stay so in the background.
    #[cfg(any(target_os = "android", target_os = "ios"))]
    fn has_something_open(&self) -> bool {
        self.current_session().is_some() || self.list_state() == list_lock::ListState::Unlocked
    }

    /// Android/iOS: the app went to the background.
    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub fn lock_in_background(self: &Arc<Self>) {
        self.app_left();
        if !self.has_something_open() && !self.remote.has_direct_secrets() {
            return;
        }
        if let picker::OnSuspend::Skip {
            deadline,
            generation,
        } = self.picker.on_suspend(std::time::Instant::now())
        {
            let svc = Arc::clone(self);
            std::thread::spawn(move || {
                std::thread::sleep(deadline.saturating_duration_since(std::time::Instant::now()));
                if svc.picker.expired(std::time::Instant::now(), generation) {
                    svc.lock_now_in_background();
                }
            });
            return;
        }
        self.lock_now_in_background();
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub fn lock_now_in_background(&self) {
        self.lock_list();
        // Also of a server whose vault was not unlocked yet.
        self.remote.clear_direct_secrets();
        if self.current_session().is_none() {
            return;
        }
        if self.rekeying.load(Ordering::SeqCst) {
            self.lock_after_rekey.store(true, Ordering::SeqCst);
            if self.rekeying.load(Ordering::SeqCst) {
                self.providers.events.window_hidden();
                return;
            }
            self.lock_after_rekey.store(false, Ordering::SeqCst);
        }
        let ending = self.begin_end_session();
        self.forget_picked_folder();
        self.providers.events.locked_in_background();
        // Spawn drain off the calling (UI) thread; fail-closed work already ran.
        let session = ending.session;
        std::thread::spawn(move || {
            if let Some(session) = session {
                session.release_container();
                session.wipe_key();
                drop(session.take_lock());
            }
        });
    }

    /// Android: `<app data>/vaults`. `None` on desktop.
    pub fn vaults_root(&self) -> Result<Option<PathBuf>, AppError> {
        if self.device.platform != Platform::Android {
            return Ok(None);
        }
        let data = self.providers.paths.app_data_dir()?;
        Ok(Some(data.join(platform::VAULTS_DIR)))
    }

    pub fn check_vault_location(&self, dir: &Path) -> Result<(), AppError> {
        if self.is_remote(dir) {
            return Ok(());
        }
        let root = self.vaults_root()?;
        Platform::CURRENT.check_vault_location(root.as_deref(), dir)
    }

    /// Sets the pending vault folder directly (used by headless/FFI callers and tests).
    pub fn set_pending_folder(&self, dir: PathBuf) -> Result<FolderInfo, AppError> {
        self.check_vault_location(&dir)?;
        let kind = classify(&dir)?;
        *guard(&self.pending) = Some(dir.clone());
        *guard(&self.verified) = None;
        self.clear_pending_keyfile();
        Ok(FolderInfo::for_dir(&dir, dir.display().to_string(), kind))
    }

    /// "New vault…": native folder picker.
    pub fn pick_folder(&self) -> Result<Option<FolderInfo>, AppError> {
        self.check_feature(Feature::FolderPicker)?;
        let ticket = self.picker.begin();
        let picked = self.providers.picker.pick_folder(None);
        drop(ticket);
        let Some(path) = picked? else {
            return Ok(None);
        };
        let kind = classify(&path)?;
        *guard(&self.pending) = Some(path.clone());
        self.clear_pending_keyfile();
        Ok(Some(FolderInfo::for_dir(
            &path,
            path.display().to_string(),
            kind,
        )))
    }

    /// "Open vault…": native header picker (or folder picker on Android sideload).
    pub fn pick_vault(&self) -> Result<Option<FolderInfo>, AppError> {
        let Some(dir) = self.pick_vault_dir()? else {
            return Ok(None);
        };
        *guard(&self.pending) = Some(dir.clone());
        self.clear_pending_keyfile();
        Ok(Some(FolderInfo::for_dir(
            &dir,
            dir.display().to_string(),
            "vault",
        )))
    }

    pub fn platform_info(&self) -> platform::PlatformInfo {
        platform::PlatformInfo::of(self.device)
    }

    /// Android: the folder a new vault goes in for the "Where to keep it"
    /// choice `place` (`app`/`None`, `default`, or `pick`), and whether that
    /// is the app's own vaults folder. `None` when the folder picker was
    /// cancelled. Builds without all-files access always use the app folder.
    pub(crate) fn new_vault_root(
        &self,
        app_root: PathBuf,
        place: Option<String>,
    ) -> Result<Option<(PathBuf, bool)>, AppError> {
        let place = if Platform::CURRENT.vaults_anywhere() {
            place.filter(|p| p != "app")
        } else {
            None
        };
        #[cfg(target_os = "android")]
        let root = match place.as_deref() {
            None => app_root,
            Some("default") => {
                // Android's page to allow it is another app's screen too.
                let _ticket = self.picker.begin();
                let storage = self.providers.picker.ensure_all_files()?;
                storage.join(relocate::DEFAULT_PLACE)
            }
            Some("pick") => {
                // A vault can be open here (a copy of it, or its recovery): the
                // picker must not lock it.
                let _ticket = self.picker.begin();
                match self.providers.picker.pick_real_folder()? {
                    Some(dir) => dir,
                    None => return Ok(None),
                }
            }
            Some(_) => return Err("That place isn't one of the choices.".into()),
        };
        #[cfg(not(target_os = "android"))]
        let root = {
            if place.is_some() {
                return Err("That place isn't one of the choices.".into());
            }
            app_root
        };
        Ok(Some((root, place.is_none())))
    }

    pub fn mobile_choose_vault(
        &self,
        name: String,
        create: bool,
        place: Option<String>,
    ) -> Result<FolderInfo, AppError> {
        let Some(app_root) = self.vaults_root()? else {
            return Err(AppError::with(
                Problem::NotOnThisDevice,
                "Choose the vault folder with \"Choose folder…\" on a computer.",
            ));
        };
        let place = if create { place } else { None };
        let Some((root, in_app)) = self.new_vault_root(app_root, place)? else {
            return Err("No folder chosen.".into());
        };
        let dir = platform::vault_dir(&root, &name)?;
        if create {
            fs::create_dir_all(&root).map_err(AppError::of)?;
            match fs::create_dir(&dir) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(AppError::of(e)),
            }
        }
        if in_app {
            Platform::CURRENT.check_vault_location(Some(&root), &dir)?;
        } else {
            self.check_vault_location(&dir)?;
        }
        let kind = classify(&dir)?;
        if create && kind != "empty" {
            return Err(AppError::with(
                Problem::AlreadyExists,
                format!("There is already a vault called \"{name}\"."),
            ));
        }
        *guard(&self.pending) = Some(dir.clone());
        self.clear_pending_keyfile();
        let display_path = if in_app {
            dir.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_owned()
        } else {
            dir.display().to_string()
        };
        Ok(FolderInfo::for_dir(&dir, display_path, kind))
    }

    /// Turns the picked empty folder into a new vault and unlocks it.
    pub fn create_vault(
        &self,
        password: Zeroizing<String>,
        algorithm: Option<String>,
        strength: Option<String>,
        page_size: Option<u32>,
        page_count: Option<u32>,
    ) -> Result<(), AppError> {
        let page_size = page_size.unwrap_or(pyxis_core::container::DEFAULT_PAGE_SIZE);
        let page_count = page_count.unwrap_or(64);
        self.create_vault_with(password, algorithm, strength, |new, should_stop| {
            pyxis_core::container::validate_create_params(page_size, page_count)?;
            let mut last_sent = 0u32;
            Container::create_with_keyfile(
                new.dir,
                new.password,
                new.keyfile_digest,
                new.algorithm,
                new.kdf,
                page_size,
                page_count,
                &mut |done, total| {
                    if done == total || done.saturating_sub(last_sent) >= 8 {
                        last_sent = done;
                        self.emit_progress_items(
                            format!("Allocating reserved space… {done}/{total}"),
                            u64::from(done),
                            u64::from(total),
                        );
                    }
                },
                should_stop,
            )
        })
    }

    pub(crate) fn create_vault_with(
        &self,
        password: Zeroizing<String>,
        algorithm: Option<String>,
        strength: Option<String>,
        create: impl FnOnce(NewVault<'_>, &dyn Fn() -> bool) -> Result<CreatedVault, ContainerError>,
    ) -> Result<(), AppError> {
        self.check_feature(Feature::SaveVaults)?;
        let algorithm = parse_algorithm(algorithm.as_deref())?;
        let strength = strength::parse_strength(strength.as_deref())?;
        Platform::CURRENT.check_new_vault_strength(strength)?;
        if !pyxis_core::new_password_ok(password.as_bytes()) {
            return Err(AppError::with(
                Problem::InvalidInput,
                format!(
                    "Use at least {MIN_PASSWORD_CHARS} characters. A long phrase is better than a short complicated word."
                ),
            ));
        }

        let dir = guard(&self.pending).clone().ok_or("Pick a folder first.")?;
        self.check_vault_location(&dir)?;
        // Before the look at the folder, which one that was just cancelled
        // may still be emptying.
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        if classify(&dir)? != "empty" {
            return Err(AppError::with(
                Problem::InvalidInput,
                "A new vault needs an empty folder. Choose an empty folder, or make a new one in the folder picker.",
            ));
        }

        let pending_kf = guard(&self.pending_keyfile).clone().map(|(_, d)| d);
        let new = NewVault {
            dir: &dir,
            password: password.as_bytes(),
            keyfile_digest: pending_kf.as_deref(),
            algorithm,
            kdf: strength.params(),
        };
        let (_header, key, lock, container) =
            create(new, &|| cancel.load(Ordering::SeqCst)).map_err(AppError::of)?;
        self.remember_vault(&dir);
        self.clear_pending_keyfile();
        self.install_session(
            Session::new_with_keyfile(dir, key, pending_kf, lock, container),
            DrainOps::Yes,
        );
        Ok(())
    }

    /// Unlocks the picked vault folder with the password (and staged keyfile if required).
    pub fn unlock(&self, password: Zeroizing<String>) -> Result<(), AppError> {
        self.ensure_not_rekeying()?;
        let dir = guard(&self.pending).clone().ok_or("Pick a folder first.")?;
        self.check_vault_location(&dir)?;
        self.release_if_already_open(&dir);
        if self.device.tv && !self.is_remote(&dir) {
            return self.unless_app_left(|| self.open_readonly_with_password(dir, &password));
        }
        self.unless_app_left(|| self.open_with_password(dir, &password))
    }

    /// Unlocks the pending local vault folder strictly read-only using
    /// [`Container::open_readonly`], taking no `.pyxis.lock` and writing zero
    /// bytes to the vault directory (e.g. removable USB drives on Android TV).
    /// Supports both single-file `vault.pxc` and pack layouts, KDF memory
    /// checks, and keyfile 2FA (`0x8001`).
    pub fn unlock_readonly(&self, password: Zeroizing<String>) -> Result<(), AppError> {
        self.ensure_not_rekeying()?;
        let dir = guard(&self.pending).clone().ok_or("Pick a folder first.")?;
        self.check_vault_location(&dir)?;
        self.release_if_already_open(&dir);
        if self.is_remote(&dir) {
            return self.unless_app_left(|| self.open_with_password(dir, &password));
        }
        self.unless_app_left(|| self.open_readonly_with_password(dir, &password))
    }

    fn open_readonly_with_password(&self, dir: PathBuf, password: &str) -> Result<(), AppError> {
        let header = store::read_header(&dir).map_err(AppError::of)?;
        self.check_layout(&header)?;
        if Platform::CURRENT.checks_unlock_memory() {
            platform::check_unlock_memory(
                header.kdf().map_err(AppError::of)?.mem_kib,
                pyxis_core::kdf::available_memory_kib(),
            )?;
        }
        let pending_kf = guard(&self.pending_keyfile).clone().map(|(_, d)| d);
        let key = vault::unlock_with_keyfile(&header, password.as_bytes(), pending_kf.as_deref())
            .map_err(AppError::of)?;
        let session_kf = if header.requires_keyfile() {
            pending_kf
        } else {
            None
        };
        let container = Container::open_readonly(&dir, key.duplicate()).map_err(AppError::of)?;
        self.clear_pending_keyfile();
        let mut session = Session::with_optional_lock(dir, key, session_kf, None, Some(container));
        session.force_read_only = true;
        self.install_session(session, DrainOps::Yes);
        Ok(())
    }

    fn open_with_password(&self, dir: PathBuf, password: &str) -> Result<(), AppError> {
        let _operation = self.begin_opening(&dir)?;
        self.update_if_remote(&dir)?;
        let (lock, header) = store::open_exclusive(&dir).map_err(AppError::of)?;
        self.check_layout(&header)?;
        if Platform::CURRENT.checks_unlock_memory() {
            platform::check_unlock_memory(
                header.kdf().map_err(AppError::of)?.mem_kib,
                pyxis_core::kdf::available_memory_kib(),
            )?;
        }
        let pending_kf = guard(&self.pending_keyfile).clone().map(|(_, d)| d);
        let key = vault::unlock_with_keyfile(&header, password.as_bytes(), pending_kf.as_deref())
            .map_err(AppError::of)?;
        let session_kf = if header.requires_keyfile() {
            pending_kf
        } else {
            None
        };
        self.quick_on_password_typed(&dir);
        self.remember_vault(&dir);
        self.clear_pending_keyfile();
        self.start_session_with_keyfile(dir, key, session_kf, lock, DrainOps::Yes)
    }

    pub fn video_problem(&self, id: &str) -> Result<Option<&'static str>, AppError> {
        let id = parse_id(id)?;
        self.with_session(|session| Ok(guard(&session.video_problems).get(&id).copied()))
    }

    pub fn save_video_thumb(&self, id: &str, bytes: Vec<u8>) -> Result<(), AppError> {
        let id = parse_id(id)?;
        self.ensure_not_rekeying()?;
        let fitted = media::fit_video_thumbnail(bytes).map_err(AppError::from)?;
        self.with_checked_session(|session| seal_video_thumb(session, &id, fitted))
    }

    /// Keeps the preview that the app made of a picture, because only the
    /// device can decode it. As with other photos, it is saved later together
    /// with others, and stays in memory if it can't be.
    pub fn save_picture_thumb(&self, id: &str, bytes: Vec<u8>) -> Result<(), AppError> {
        let id = parse_id(id)?;
        self.ensure_not_rekeying()?;
        let fitted = media::fit_video_thumbnail(bytes).map_err(AppError::from)?;
        self.with_checked_session(|session| {
            let (name, _) = session.container_meta(&id)?;
            if media::kind_of(&name) != "image" {
                return Err(AppError::from("only pictures can have such a preview"));
            }
            let mime = pyxis_core::thumbs::classify_image(&fitted)
                .map_err(|e| AppError::from(format!("{e}")))?;
            let thumb = media::Thumb::new(fitted, mime);
            let mut thumbs = guard(&session.thumbs);
            if session.closed.load(Ordering::SeqCst) {
                return Err(AppError::locked());
            }
            session.queue_container_image_thumb(id, thumb.bytes.clone());
            thumbs.insert(id, thumb);
            Ok(())
        })?;
        if let Some(session) = self.current_session() {
            schedule_image_thumb_persist(session);
        }
        Ok(())
    }

    pub fn generate_video_thumb(&self, id: &str) -> Result<bool, AppError> {
        if self.device.pyxis_os {
            let _ = id;
            return Ok(false);
        }
        let id = parse_id(id)?;
        self.ensure_not_rekeying()?;
        let session = self.current_session().ok_or_else(AppError::locked)?;
        if session.is_read_only() || !session.keeps_preview(&id) {
            return Ok(false);
        }
        let (entry_name, size) = self.with_checked_session(|s| {
            confirm_video_entry(s, &id)?;
            s.container_meta(&id)
        })?;
        // As before a video is played: no playlists, and no fake AVI.
        if video::validate_video_container(&session, &id, &entry_name, size).is_err() {
            return Ok(false);
        }
        let closed = session.closed.clone();
        if closed.load(Ordering::SeqCst) || self.rekeying.load(Ordering::SeqCst) {
            return Ok(false);
        }

        if let Some(provider) = self.providers.video_thumb.as_ref() {
            let Some(_permit) = video::acquire_video_thumb_slot(&self.rekeying, &closed) else {
                return Ok(false);
            };
            let source: Arc<dyn VideoThumbSource> = Arc::new(VaultVideoThumbSource {
                session: Arc::clone(&session),
                id,
                size,
                rekeying: Arc::clone(&self.rekeying),
            });
            let extracted = match provider.extract_video_thumb(source, &entry_name) {
                Ok(Some(raw)) => raw,
                Ok(None) | Err(_) => return Ok(false),
            };
            if closed.load(Ordering::SeqCst) || self.rekeying.load(Ordering::SeqCst) {
                return Ok(false);
            }
            let Ok(mut fitted) = media::fit_video_thumbnail(extracted) else {
                return Ok(false);
            };
            if !media::is_valid_non_blank_thumb(&fitted) {
                use zeroize::Zeroize;
                fitted.zeroize();
                return Ok(false);
            }
            let _hold = rw_read(&self.session_ops);
            if closed.load(Ordering::SeqCst) || self.rekeying.load(Ordering::SeqCst) {
                use zeroize::Zeroize;
                fitted.zeroize();
                return Ok(false);
            }
            if let Err(e) = session.check_on_disk() {
                let _ = session.check_container_file();
                return Err(e);
            }
            queue_video_thumb(&session, &id, fitted)?;
            return Ok(true);
        }

        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            Ok(false)
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let forced_format = video::forced_demuxer(&entry_name);
            let Some(ffmpeg) = vidthumb::find_ffmpeg() else {
                vidthumb::log_missing_once();
                return Ok(false);
            };
            // Background thumbnail generation must stop on lock or rekey, not
            // be poisoned by a previously cancelled foreground operation.
            let video = archive::reader::VaultEntryReader::new(
                Arc::clone(&session),
                id,
                size,
                Arc::default(),
                Arc::default(),
            );
            let grabbed = vidthumb::grab(
                &ffmpeg,
                video,
                forced_format,
                vidthumb::DEFAULT_TIMEOUT,
                &self.rekeying,
                &closed,
            );
            match grabbed {
                Ok(bytes) => {
                    let _hold = rw_read(&self.session_ops);
                    if closed.load(Ordering::SeqCst) || self.rekeying.load(Ordering::SeqCst) {
                        return Ok(false);
                    }
                    if let Err(e) = session.check_on_disk() {
                        let _ = session.check_container_file();
                        return Err(e);
                    }
                    queue_video_thumb(&session, &id, bytes)?;
                    Ok(true)
                }
                Err(vidthumb::GrabError::Missing) => {
                    vidthumb::log_missing_once();
                    Ok(false)
                }
                Err(vidthumb::GrabError::Cancelled) => Ok(false),
                Err(_) => Ok(false),
            }
        }
    }

    /// The user pressed Cancel.
    pub fn cancel_operation(&self) {
        self.operations.cancel();
    }

    /// Whether the progress bar belongs to something that goes on.
    pub fn is_operation_running(&self) -> bool {
        self.operations.is_running()
    }

    /// How many operations there have been. For the tests in `pyxis-ffi`.
    #[doc(hidden)]
    pub fn operations_begun(&self) -> usize {
        self.operations.begun()
    }

    pub fn vault_info(&self) -> Result<VaultInfo, AppError> {
        self.with_session(|session| {
            let algorithm = session.with_key(|k| Ok(k.algorithm()))?;
            let cap = session.capacity_status();
            let warning = if session.is_degraded() {
                Some(
                    "This container's two superblock copies do not both check out. The vault is open read-only. Check which files are still authentic, or recover them into a new container."
                        .into(),
                )
            } else {
                None
            };
            let mut features = session.features();
            if self.device.pyxis_os || self.device.tv {
                features.export = false;
            }
            Ok(VaultInfo {
                algorithm: algorithm.display_name(),
                algorithm_id: algorithm.id(),
                read_only: session.is_read_only(),
                remote: session.remote.is_some(),
                warning,
                reserved_bytes: cap.as_ref().map(|c| c.reserved_bytes),
                page_size: cap.as_ref().map(|c| c.page_size),
                page_count: cap.as_ref().map(|c| c.page_count),
                free_pages: cap.as_ref().map(|c| c.free_pages),
                payload_per_page: cap.as_ref().map(|c| c.payload_per_page),
                features,
            })
        })
    }

    pub fn list_entries(&self) -> Result<EntryList, AppError> {
        self.ensure_not_rekeying()?;
        self.with_checked_session(|session| {
            let list = session.entry_list()?;
            if session.closed.load(Ordering::SeqCst) {
                return Err(AppError::locked());
            }
            Ok(list)
        })
    }

    /// Decrypts a single image or thumbnail directly in memory for FFI/UI callers.
    pub fn answer_protocol(&self, path: &str, _range: Option<&str>) -> media::Reply {
        if self.rekeying.load(Ordering::SeqCst) {
            return media::Reply::error(503, "busy");
        }
        let _permit = if is_full_picture(path) {
            self.full_slots.acquire()
        } else {
            self.decode_slots.acquire()
        };
        let session = self.current_session();
        let reply = media::serve(session.as_deref(), path);
        if let Some(session) = session {
            schedule_image_thumb_persist(session);
        }
        reply
    }

    /// Lets the user pick files and encrypts each one into `prefix`.
    pub fn add_files(
        &self,
        prefix: String,
        wipe: Option<bool>,
        delete: Option<bool>,
    ) -> Result<AddResult, AppError> {
        import::check_prefix(&prefix)?;
        self.ensure_not_rekeying()?;
        let expected = self.session_to_change()?;
        self.operations.check_free()?;
        let ticket = self.picker.begin();
        let picked = self.providers.picker.pick_files()?;
        drop(ticket);
        let Some(picked) = picked else {
            return Ok(AddResult::default());
        };
        self.same_open_session(&expected)?;

        let _operation = self.begin_operation()?;
        let plan = self.plan_picked_entries(picked, &prefix);
        self.start_import(plan, wipe.unwrap_or(false), delete.unwrap_or(false))
    }

    fn plan_picked_entries(&self, picked: Vec<PickedEntry>, prefix: &str) -> import::ImportPlan {
        let mut uris = Vec::new();
        let mut paths = Vec::new();
        for entry in picked {
            match entry {
                PickedEntry::Path(p) => paths.push(p),
                PickedEntry::ContentUri(u) => uris.push(u),
            }
        }
        if !uris.is_empty() {
            return self.plan_opened_uris(uris, prefix, "Picked file", None);
        }
        desktop_plan_picked_paths(paths, prefix)
    }

    /// Lets the user pick a folder and imports everything inside it.
    pub fn add_folder(
        &self,
        prefix: String,
        wipe: Option<bool>,
        delete: Option<bool>,
    ) -> Result<AddResult, AppError> {
        self.check_feature(Feature::AddFolder)?;
        import::check_prefix(&prefix)?;
        self.ensure_not_rekeying()?;
        let expected = self.session_to_change()?;
        self.operations.check_free()?;
        #[cfg(target_os = "android")]
        let operation;
        #[cfg(target_os = "android")]
        let plan = {
            let ticket = self.picker.begin();
            let picked = self.providers.picker.pick_tree();
            drop(ticket);
            let Some(picked) = picked? else {
                return Ok(AddResult::default());
            };
            operation = self.begin_operation()?;
            let cancel = operation.cancel_flag();
            let mut lister = ProviderTreeLister {
                picker: self.providers.picker.as_ref(),
                tree: picked.uri,
            };
            tree::plan_tree_import(
                &picked.root_id,
                &picked.name,
                &prefix,
                &mut lister,
                tree::Limits::default(),
                &mut |n| {
                    if cancel.load(Ordering::SeqCst) {
                        return Err(AppError::kind(Problem::Cancelled));
                    }
                    if n % 50 == 1 {
                        self.emit_progress_items(
                            format!("Looking through the folder… ({n})"),
                            0,
                            0,
                        );
                    }
                    Ok(())
                },
            )?
        };
        #[cfg(not(target_os = "android"))]
        let plan = {
            let Some(root) = self.providers.picker.pick_folder(None)? else {
                return Ok(AddResult::default());
            };
            import::plan_folder_import(&root, &prefix)?
        };
        self.same_open_session(&expected)?;
        self.start_import(plan, wipe.unwrap_or(false), delete.unwrap_or(false))
    }

    pub fn pull_shared(&self) -> usize {
        let uris = self.providers.share.take_shared_uris();
        let now = std::time::Instant::now();
        let mut inbox = guard(&self.shared);
        if !uris.is_empty() {
            inbox.accept(uris, now);
        }
        inbox.count(now)
    }

    pub fn shared_waiting(&self) -> usize {
        self.pull_shared()
    }

    pub fn import_shared(
        &self,
        prefix: String,
        delete: Option<bool>,
    ) -> Result<AddResult, AppError> {
        import::check_prefix(&prefix)?;
        self.ensure_not_rekeying()?;
        self.session_to_change()?;
        // Before the files are taken: if this is refused, they go on waiting.
        let _operation = self.begin_operation()?;
        let _ = self.pull_shared();
        let uris = guard(&self.shared).take(std::time::Instant::now());
        if uris.is_empty() {
            return Err("The shared files are no longer waiting; please share them again.".into());
        }
        let accepted: Vec<String> = uris
            .into_iter()
            .filter(|u| share::check_shared_uri(u).is_ok())
            .collect();
        let plan = self.plan_opened_uris(
            accepted,
            &prefix,
            "Shared file",
            Some(share::MAX_SHARED_BYTES),
        );
        self.start_import(plan, false, delete.unwrap_or(false))
    }

    pub fn discard_shared(&self) {
        guard(&self.shared).clear();
    }

    fn plan_opened_uris(
        &self,
        uris: Vec<String>,
        prefix: &str,
        what: &str,
        max_bytes: Option<u64>,
    ) -> import::ImportPlan {
        let mut plan = import::ImportPlan::default();
        let mut bytes = 0u64;
        let total = uris.len() as u64;
        let stamp = platform::utc_stamp(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        );
        for (n, uri) in uris.into_iter().enumerate() {
            let number = n + 1;
            self.emit_progress_items("Opening picked files…".into(), n as u64, total);
            let mut file = match self.providers.picker.open_content_read(&uri) {
                Ok(file) => file,
                Err(mut error) => {
                    if error.hint.is_empty() || error.code == "other" {
                        error.hint = "Pick it again. If it is stored in another app (cloud \
                                      storage, a messenger), save it to the phone first, then \
                                      pick that copy."
                            .into();
                    }
                    error.message = platform::scrub_content_uris(&error.message);
                    error.detail = platform::scrub_content_uris(&error.detail);
                    plan.problems.push(import::FileProblem {
                        file: format!("{what} {number}"),
                        error,
                    });
                    continue;
                }
            };
            let mut head = [0u8; 16];
            let read = file.read(&mut head).unwrap_or(0);
            let ext = if file.seek(SeekFrom::Start(0)).is_ok() {
                platform::ext_from_magic(&head[..read])
            } else {
                let mut error = AppError::with(
                    Problem::NotOnThisDevice,
                    "It can only be read as a stream, so Pyxis can't import it.",
                );
                error.hint = "Save it to the phone first (for example to Downloads), then pick \
                              that copy."
                    .into();
                plan.problems.push(import::FileProblem {
                    file: format!("{what} {number}"),
                    error,
                });
                continue;
            };
            let file_name = platform::name_for_picked(&uri, number, ext, &stamp);
            let Some(name) = import::join_prefix(prefix, &file_name) else {
                plan.problems.push(import::FileProblem {
                    file: format!("{what} {number}"),
                    error: AppError::with(
                        Problem::InvalidInput,
                        format!("The name \"{file_name}\" can't be used in the vault."),
                    ),
                });
                continue;
            };
            let meta = file.metadata().ok();
            let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let size_known = meta.is_some();
            if let Some(max) = max_bytes {
                bytes = bytes.saturating_add(size);
                if bytes > max {
                    plan.problems.push(import::FileProblem {
                        file: format!("{what} {number}"),
                        error: AppError::with(
                            Problem::InvalidInput,
                            format!(
                                "Shared files are imported up to {} GiB at a time; this one was left out.",
                                max >> 30
                            ),
                        ),
                    });
                    continue;
                }
            }
            plan.items.push(import::ImportItem {
                source: PathBuf::from(format!("picked-{number}")),
                name,
                size,
                size_known,
                opened: Some(import::OpenedFile::new(file)),
                origin: Some(uri),
                modified: None,
            });
        }
        self.emit_progress_items("Opening picked files…".into(), total, total);
        plan
    }

    fn delete_wanted(&self, requested: bool) -> bool {
        let setting = guard(&self.settings).delete_after_import;
        self.device.effective_delete(requested, setting)
    }

    fn park_if_growth_needed(
        &self,
        plan: import::ImportPlan,
        wipe: bool,
        delete: bool,
    ) -> Result<Option<AddResult>, AppError> {
        if plan.items.is_empty() {
            return Ok(None);
        }
        self.with_checked_session(|session| {
            if session.auto_grow() {
                return Ok(None);
            }
            let sizes: Vec<u64> = plan.items.iter().map(|i| i.size).collect();
            let Some(g) = session.growth_for_import(&sizes)? else {
                return Ok(None);
            };
            let token = store::to_hex(&vault::new_entry_id());
            let view = GrowPendingView {
                token: token.clone(),
                current_pages: g.current_pages,
                proposed_pages: g.proposed_pages,
                current_bytes: g.current_bytes(),
                proposed_bytes: g.proposed_bytes(),
                extra_bytes: g.extra_bytes,
                available_bytes: g.available_bytes,
            };
            *guard(&self.pending_import) = Some(PendingImport {
                token: Zeroizing::new(token),
                at: std::time::Instant::now(),
                plan,
                delete,
                wipe,
                grow_to: Some(g.proposed_pages),
            });
            Ok(Some(AddResult {
                pending_grow: Some(view),
                ..AddResult::default()
            }))
        })
    }

    /// The import that waits for more room in the vault.
    pub(crate) fn take_growing_import(&self, token: &str) -> Result<PendingImport, AppError> {
        let mut slot = guard(&self.pending_import);
        match slot.take() {
            Some(p)
                if bool::from(p.token.as_bytes().ct_eq(token.as_bytes()))
                    && p.at.elapsed() < PENDING_IMPORT_VALID_FOR =>
            {
                Ok(p)
            }
            other => {
                *slot = other;
                Err("That import is no longer waiting; please choose the files again.".into())
            }
        }
    }

    pub fn confirm_container_grow(&self, token: String) -> Result<AddResult, AppError> {
        self.ensure_not_rekeying()?;
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let waiting = self.take_growing_import(&token)?;
        let Some(pages) = waiting.grow_to else {
            return Err("That import is not waiting for the container to grow.".into());
        };
        self.with_checked_session(|session| session.container_grow(Some(pages)))?;
        if waiting.wipe || waiting.delete {
            let token = store::to_hex(&vault::new_entry_id());
            let view = PendingView {
                token: token.clone(),
                files: waiting.plan.items.len(),
                bytes: waiting.plan.items.iter().map(|i| i.size).sum(),
                mode: waiting.delete.then_some("delete"),
            };
            *guard(&self.pending_import) = Some(PendingImport {
                token: Zeroizing::new(token),
                at: std::time::Instant::now(),
                plan: waiting.plan,
                delete: waiting.delete,
                wipe: waiting.wipe,
                grow_to: None,
            });
            return Ok(AddResult {
                pending: Some(view),
                ..AddResult::default()
            });
        }
        let plan = waiting.plan;
        self.with_checked_session(|session| {
            Ok(self.run_import(session, plan, importer::After::Keep, &cancel))
        })
    }

    pub fn start_import(
        &self,
        plan: import::ImportPlan,
        wipe: bool,
        delete: bool,
    ) -> Result<AddResult, AppError> {
        self.session_to_change()?;
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let wipe = self.device.effective_wipe(wipe);
        if delete {
            self.check_feature(Feature::DeleteOriginals)?;
        }
        let delete = !wipe && self.delete_wanted(delete);
        if !plan.items.is_empty() {
            self.with_checked_session(Session::delete_old_trash)?;
        }
        if let Some(result) = self.park_if_growth_needed(plan.clone(), wipe, delete)? {
            return Ok(result);
        }
        if (wipe || delete) && !plan.items.is_empty() {
            let token = store::to_hex(&vault::new_entry_id());
            let view = PendingView {
                token: token.clone(),
                files: plan.items.len(),
                bytes: plan.items.iter().map(|i| i.size).sum(),
                mode: delete.then_some("delete"),
            };
            *guard(&self.pending_import) = Some(PendingImport {
                token: Zeroizing::new(token),
                at: std::time::Instant::now(),
                plan,
                delete,
                wipe,
                grow_to: None,
            });
            return Ok(AddResult {
                pending: Some(view),
                ..AddResult::default()
            });
        }
        self.with_checked_session(|session| {
            Ok(self.run_import(session, plan, importer::After::Keep, &cancel))
        })
    }

    pub fn confirm_import(
        &self,
        token: String,
        wipe: bool,
        delete: Option<bool>,
    ) -> Result<AddResult, AppError> {
        let wipe = self.device.effective_wipe(wipe);
        self.ensure_not_rekeying()?;
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let waiting = {
            let mut slot = guard(&self.pending_import);
            match slot.take() {
                Some(p)
                    if bool::from(p.token.as_bytes().ct_eq(token.as_bytes()))
                        && p.at.elapsed() < PENDING_IMPORT_VALID_FOR
                        && p.grow_to.is_none() =>
                {
                    p
                }
                other => {
                    *slot = other;
                    return Err(
                        "That import is no longer waiting; please choose the files again.".into(),
                    );
                }
            }
        };
        let (plan, parked_for_delete, parked_for_wipe) =
            (waiting.plan, waiting.delete, waiting.wipe);
        let after = if wipe && parked_for_wipe {
            importer::After::Wipe
        } else if parked_for_delete && self.delete_wanted(delete.unwrap_or(false)) {
            importer::After::Delete
        } else {
            importer::After::Keep
        };
        self.with_checked_session(|session| Ok(self.run_import(session, plan, after, &cancel)))
    }

    pub fn discard_import(&self, token: &str) {
        let mut waiting = guard(&self.pending_import);
        if waiting
            .as_ref()
            .is_some_and(|p| bool::from(p.token.as_bytes().ct_eq(token.as_bytes())))
        {
            *waiting = None;
        }
    }

    fn run_import(
        &self,
        session: &Session,
        plan: import::ImportPlan,
        after: importer::After,
        cancel: &Arc<AtomicBool>,
    ) -> AddResult {
        let wipe = after == importer::After::Wipe;
        let mut hooks = ServiceHooks {
            service: self,
            session,
            cancel,
            last_sent: None,
        };
        let imported = importer::import_into_session(session, &plan.items, after, &mut hooks);
        let report = wipe.then(|| {
            let mut r = importer::wipe_originals(
                session,
                &imported.candidates,
                &plan.roots,
                plan.items.len(),
                imported.cancelled,
                &mut hooks,
            );
            r.reasons = summarize(std::mem::take(&mut r.reasons), 20);
            r.notes = summarize(std::mem::take(&mut r.notes), 20);
            r
        });
        let deleted = (after == importer::After::Delete).then(|| {
            let mut originals = ServiceOriginals { service: self };
            let mut r = importer::delete_originals(
                session,
                &imported.candidates,
                plan.items.len(),
                imported.cancelled,
                &mut originals,
                &mut hooks,
            );
            r.deleted_files.truncate(200);
            r.not_deleted.truncate(50);
            r
        });
        let mut errors = plan.skipped;
        errors.extend(imported.errors);
        let mut problems = plan.problems;
        problems.truncate(20);
        AddResult {
            added: imported.added,
            errors: summarize(errors, 20),
            cancelled: imported.cancelled
                || (after != importer::After::Keep && importer::Hooks::stopped(&hooks)),
            wipe: report,
            pending: None,
            pending_grow: None,
            deleted,
            problems,
            needs_growth: imported.needs_growth,
        }
    }

    /// Decrypts one file and saves it where the user chooses.
    pub fn export_entry(&self, id: &str) -> Result<Option<String>, AppError> {
        self.check_feature(Feature::Export)?;
        let id = parse_id(id)?;
        self.ensure_not_rekeying()?;
        let expected = self.current_session().ok_or_else(AppError::locked)?;

        let name = {
            if expected.closed.load(Ordering::SeqCst) {
                return Err(AppError::locked());
            }
            expected.container_meta(&id)?.0
        };

        self.operations.check_free()?;
        let Some(dest) = self.providers.picker.save_file(&safe_file_name(&name))? else {
            return Ok(None);
        };
        self.same_open_session(&expected)?;

        let shown = dest.display().to_string();
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let session = self.same_open_session(&expected)?;

        // New file (the common case): write directly under the user-chosen
        // name — O_EXCL, 0o600, no `.gvtmp` file ever exists. Confirmed
        // overwrite: stage into a 0o600 `.gvtmp` and rename over `dest`
        // only after the full write + fsync, so a failure mid-stream
        // leaves the user's pre-existing file untouched.
        let (out_file, staged) = match store::create_new_file(&dest) {
            Ok(f) => (f, None),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let tmp = export_temp_path(&dest);
                let f = store::create_new_file(&tmp).map_err(AppError::of)?;
                (f, Some(tmp))
            }
            Err(e) => return Err(AppError::of(e)),
        };
        // Whatever happens now — an error, a cancel, a lock, a panic
        // unwind — the partial output (direct or staged) is unlinked.
        let mut guard = store::UnlinkOnDrop::new(staged.as_deref().unwrap_or(&dest).to_path_buf());

        let result = {
            let entry = session.container_entry_info(&id)?;
            let mut out = Tracked::new(
                BufWriter::new(out_file),
                self.providers.events.clone(),
                "Decrypting…",
                0,
                entry.size,
                cancel,
                Some(&session),
            );
            let written = session.container_export(&id, &mut out);
            let flushed = written.and_then(|_| out.flush().map_err(AppError::of));
            // Some disks take no dates. The file is what matters.
            let _ = entry.dates.set_on(out.get_ref().get_ref());
            let synced =
                flushed.and_then(|_| out.get_ref().get_ref().sync_all().map_err(AppError::of));
            drop(out);
            synced.map(|_| ())
        };

        // Rename only after the write fully succeeded; a failure leaves the
        // staged temp for the guard to unlink and `dest` untouched.
        let outcome = match result {
            Err(e) => Err(e),
            Ok(()) => match staged {
                Some(tmp) => fs::rename(&tmp, &dest).map_err(AppError::of),
                None => Ok(()),
            },
        };
        match outcome {
            Ok(()) => {
                guard.disarm();
                Ok(Some(shown))
            }
            Err(e) => Err(e),
        }
    }
}

fn desktop_plan_picked_paths(picked: Vec<PathBuf>, prefix: &str) -> import::ImportPlan {
    let mut plan = import::ImportPlan::default();
    for path in picked {
        let file_name = path.file_name().and_then(|n| n.to_str()).map(str::to_owned);
        match file_name.and_then(|n| import::join_prefix(prefix, &n)) {
            Some(name) => {
                let meta = fs::metadata(&path).ok();
                plan.items.push(import::ImportItem {
                    source: path,
                    name,
                    size: meta.as_ref().map(|m| m.len()).unwrap_or(0),
                    size_known: meta.is_some(),
                    opened: None,
                    origin: None,
                    modified: None,
                });
            }
            None => plan
                .skipped
                .push(format!("{}: name not allowed", path.display())),
        }
    }
    plan
}

#[cfg(target_os = "android")]
struct ProviderTreeLister<'a> {
    picker: &'a dyn FilePickerProvider,
    tree: String,
}

#[cfg(target_os = "android")]
impl tree::Lister for ProviderTreeLister<'_> {
    fn children(&mut self, folder_id: &str) -> Result<Vec<tree::DocChild>, AppError> {
        self.picker.list_tree_children(&self.tree, folder_id)
    }
}

struct ServiceHooks<'s> {
    service: &'s AppService,
    session: &'s Session,
    cancel: &'s Arc<AtomicBool>,
    last_sent: Option<(String, u64)>,
}

impl importer::Hooks for ServiceHooks<'_> {
    fn wrap<'a>(
        &mut self,
        input: Box<dyn Read + 'a>,
        label: &str,
        saving_label: &str,
        base: u64,
        total: u64,
    ) -> Box<dyn Read + 'a> {
        Box::new(
            Tracked::new(
                input,
                self.service.providers.events.clone(),
                label,
                base,
                total,
                self.cancel.clone(),
                Some(self.session),
            )
            .with_eof_label(saving_label.to_owned()),
        )
    }

    fn check<'a>(
        &mut self,
        output: Box<dyn Write + 'a>,
        label: &str,
        size: u64,
    ) -> Box<dyn Write + 'a> {
        // Its own bar (0..size). Cancel is not wired in: a half-done check
        // would throw away an entry that is fine. Cancel stops the import
        // before the next file, as it does between files.
        Box::new(Tracked::new(
            output,
            self.service.providers.events.clone(),
            label,
            0,
            size.max(1),
            Arc::new(AtomicBool::new(false)),
            None,
        ))
    }

    fn stopped(&self) -> bool {
        self.cancel.load(Ordering::SeqCst) || self.session.closed.load(Ordering::SeqCst)
    }

    fn open_origin(&mut self, uri: &str) -> Result<std::fs::File, String> {
        self.service
            .providers
            .picker
            .open_content_read(uri)
            .map_err(|e| e.message)
    }

    fn wiping(&mut self, label: &str, done: u64, total: u64) {
        let fresh = match &self.last_sent {
            Some((last_label, last_done)) => {
                last_label != label || done.saturating_sub(*last_done) >= 4 * 1024 * 1024
            }
            None => true,
        };
        if fresh || done >= total {
            self.last_sent = Some((label.to_owned(), done));
            self.service.providers.events.progress(Progress {
                label: label.to_owned(),
                done,
                total,
                cancellable: true,
                unit: ProgressUnit::Bytes,
            });
        }
    }
}

struct ServiceOriginals<'a> {
    service: &'a AppService,
}

impl importer::Originals for ServiceOriginals<'_> {
    fn reopen(&mut self, item: &import::ImportItem) -> Result<Box<dyn Read>, AppError> {
        #[cfg(target_os = "android")]
        if let Some(uri) = item.origin.as_deref() {
            return Ok(Box::new(
                self.service.providers.picker.open_content_read(uri)?,
            ));
        }
        let _ = item;
        Err((self.service.device.check(Feature::DeleteOriginals))
            .err()
            .unwrap_or_else(|| AppError::kind(Problem::NotFound)))
    }

    fn delete_all(&mut self, items: &[&import::ImportItem]) -> Vec<Result<(), AppError>> {
        let refused = || {
            (self.service.device.check(Feature::DeleteOriginals))
                .err()
                .unwrap_or_else(|| AppError::kind(Problem::NotFound))
        };
        #[cfg(target_os = "android")]
        {
            let uris: Vec<&str> = items.iter().filter_map(|i| i.origin.as_deref()).collect();
            if uris.len() == items.len() {
                let _ticket = self.service.picker.begin();
                return self
                    .service
                    .providers
                    .picker
                    .delete_content_documents(&uris);
            }
        }
        items.iter().map(|_| Err(refused())).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Recorder(Mutex<Vec<Progress>>);

    impl EventSink for Recorder {
        fn progress(&self, progress: Progress) {
            self.0.lock().unwrap().push(progress);
        }
    }

    #[test]
    fn tracked_says_its_eof_label_once_when_the_reader_ends() {
        let events = Arc::new(Recorder::default());
        let mut reader = Tracked::new(
            io::Cursor::new(vec![5u8; 10]),
            events.clone(),
            "Encrypting [2/2] b.bin",
            90,
            100,
            Arc::new(AtomicBool::new(false)),
            None,
        )
        .with_eof_label("Writing [2/2] b.bin to disk\u{2026}".into());
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(reader.read(&mut [0u8; 4]).unwrap(), 0);
        let seen = events.0.lock().unwrap();
        let last = seen.last().unwrap();
        assert_eq!(
            (last.label.as_str(), last.done, last.total, last.cancellable),
            ("Writing [2/2] b.bin to disk\u{2026}", 0, 0, false)
        );
        let eof = seen
            .iter()
            .filter(|p| p.label.starts_with("Writing"))
            .count();
        assert_eq!(eof, 1, "said once: {seen:?}");
        assert!(seen[..seen.len() - 1].iter().all(|p| p.cancellable));
        drop(seen);

        // A file that is not the last one keeps the import's numbers.
        let events = Arc::new(Recorder::default());
        let mut reader = Tracked::new(
            io::Cursor::new(vec![5u8; 10]),
            events.clone(),
            "Encrypting [1/2] a.bin",
            0,
            100,
            Arc::new(AtomicBool::new(false)),
            None,
        )
        .with_eof_label("Writing [1/2] a.bin to disk\u{2026}".into());
        reader.read_to_end(&mut Vec::new()).unwrap();
        let last = events.0.lock().unwrap().last().unwrap().clone();
        assert_eq!((last.done, last.total, last.cancellable), (10, 100, false));
    }

    #[test]
    fn grow_progress_becomes_a_percent_then_an_open_bar() {
        use pyxis_core::container::GrowProgress;
        let p = grow_progress_event(GrowProgress {
            written: 42,
            total: 100,
            syncing: false,
        });
        assert_eq!((p.label.as_str(), p.done, p.total), (GROW_LABEL, 42, 100));
        assert!(!p.cancellable, "a grow is not cancelled half-way");
        let p = grow_progress_event(GrowProgress {
            written: 100,
            total: 100,
            syncing: true,
        });
        assert_eq!((p.label.as_str(), p.done, p.total), (GROW_SYNC_LABEL, 0, 0));
        let p = grow_progress_event(GrowProgress {
            written: 120,
            total: 100,
            syncing: false,
        });
        assert_eq!(p.done, 100);
    }

    #[test]
    fn full_pictures_queue_apart_from_thumbnails() {
        let id = "0123456789abcdef0123456789abcdef";
        assert!(is_full_picture(&format!("/full/{id}")));
        assert!(!is_full_picture(&format!("/thumb/{id}")));
        assert!(!is_full_picture("/fullx/0"));
        let state = AppService::default();
        let thumbs: Vec<_> = (0..DECODE_SLOTS)
            .map(|_| state.decode_slots.acquire())
            .collect();
        let full = state.full_slots.acquire();
        drop(full);
        drop(thumbs);
    }

    #[test]
    fn export_names_are_safe_on_every_system() {
        use pyxis_core::ops::safe_file_name_for as name;
        for windows in [false, true] {
            assert_eq!(name("a/b/../photo.jpg", windows), "photo.jpg");
            assert_eq!(name("..", windows), "file");
            assert_eq!(name("dir\\x.png", windows), "x.png");
        }
        assert_eq!(name("CON", false), "CON");
        assert_eq!(name("CON", true), "_CON");
        assert_eq!(name("com1.txt", true), "_com1.txt");
        assert_eq!(name("Lpt9 .log", true), "_Lpt9 .log");
        assert_eq!(name("console.txt", true), "console.txt");
        assert_eq!(name("a:b?.jpg", true), "a_b_.jpg");
        assert_eq!(name("notes. . ", true), "notes");
        assert_eq!(name("...", true), "file");
    }

    #[test]
    fn export_temp_names_are_unpredictable() {
        let dest = std::path::Path::new("/x/photo.jpg");
        let (a, b) = (super::export_temp_path(dest), super::export_temp_path(dest));
        assert_ne!(a, b);
        let a = a.to_string_lossy().into_owned();
        assert!(
            a.starts_with("/x/photo.jpg.") && a.ends_with(".gvtmp"),
            "{a}"
        );
    }

    /// An AppService whose save dialog always returns `dest`, with the
    /// given session installed as current.
    fn save_service(
        session: std::sync::Arc<Session>,
        dest: std::path::PathBuf,
    ) -> std::sync::Arc<AppService> {
        use crate::providers::{FilePickerProvider, HostProviders};
        struct SaveTo(std::path::PathBuf);
        impl FilePickerProvider for SaveTo {
            fn save_file(
                &self,
                _suggested_name: &str,
            ) -> Result<Option<std::path::PathBuf>, AppError> {
                Ok(Some(self.0.clone()))
            }
        }
        let providers = HostProviders {
            picker: std::sync::Arc::new(SaveTo(dest)),
            ..HostProviders::default()
        };
        let svc = AppService::new(providers);
        *guard(&svc.session) = Some(session);
        svc
    }

    fn unlocked_session_with(
        dir: &std::path::Path,
    ) -> (std::sync::Arc<Session>, pyxis_core::vault::EntryId) {
        let (_h, key, lock, container) = pyxis_core::container::Container::create_for_tests(
            dir,
            b"testpass1",
            Algorithm::DEFAULT,
            1024,
            64,
        )
        .unwrap();
        let session = std::sync::Arc::new(Session::new(dir.to_path_buf(), key, lock, container));
        let id = session
            .container_add_from_reader("photo.bin", 3, &mut std::io::Cursor::new(b"AAA"))
            .unwrap();
        (session, id)
    }

    fn id_text(id: pyxis_core::vault::EntryId) -> String {
        store::to_hex(&id)
    }

    fn dir_entries(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// "Save as" to a NEW name: written directly under the user-chosen
    /// name (0o600, no `.gvtmp` file ever exists).
    #[test]
    fn export_entry_writes_new_targets_directly() {
        let tmp = tempfile::tempdir().unwrap();
        let (session, id) = unlocked_session_with(tmp.path());
        let dest = tmp.path().join("save.bin");
        let svc = save_service(session, dest.clone());
        let shown = svc.export_entry(&id_text(id)).unwrap().unwrap();
        assert_eq!(shown, dest.display().to_string());
        assert_eq!(std::fs::read(&dest).unwrap(), b"AAA");
        // The temp dir holds only the vault files plus the one output.
        assert!(
            !dir_entries(tmp.path())
                .into_iter()
                .any(|n| n.contains(".gvtmp")),
            "no .gvtmp may be staged for a new target"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "exported plaintext must be owner-only");
        }
    }

    /// "Save as" onto an EXISTING file (the OS dialog confirmed replace):
    /// staged in a 0o600 `.gvtmp` and renamed over only after the full
    /// write + fsync; the old file is never written through.
    #[test]
    fn export_entry_replaces_confirmed_targets_via_staged_rename() {
        let tmp = tempfile::tempdir().unwrap();
        let (session, id) = unlocked_session_with(tmp.path());
        let dest = tmp.path().join("save.bin");
        std::fs::write(&dest, b"OLD").unwrap();
        let svc = save_service(session, dest.clone());
        svc.export_entry(&id_text(id)).unwrap().unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"AAA");
        assert!(
            !dir_entries(tmp.path())
                .into_iter()
                .any(|n| n.contains(".gvtmp")),
            "the staged temp must be renamed away, not left behind"
        );
    }

    /// A mid-stream failure on a confirmed overwrite leaves the user's
    /// pre-existing file intact and no `.gvtmp` behind. (Exporting a
    /// folder id fails deterministically inside `container_export`.)
    #[test]
    fn export_entry_failure_keeps_the_existing_target() {
        let tmp = tempfile::tempdir().unwrap();
        let (session, _file_id) = unlocked_session_with(tmp.path());
        let folder_id = session.container_mkdir("Album").unwrap();
        let dest = tmp.path().join("save.bin");
        std::fs::write(&dest, b"OLD").unwrap();
        let svc = save_service(session, dest.clone());
        assert!(svc.export_entry(&id_text(folder_id)).is_err());
        assert_eq!(
            std::fs::read(&dest).unwrap(),
            b"OLD",
            "a failed overwrite must not touch the existing file"
        );
        assert!(
            !dir_entries(tmp.path())
                .into_iter()
                .any(|n| n.contains(".gvtmp")),
            "the staged temp must be unlinked on failure"
        );
    }

    #[test]
    fn algorithm_choice_from_the_page() {
        assert_eq!(parse_algorithm(None), Ok(Algorithm::XChaCha20Poly1305));
        assert_eq!(
            parse_algorithm(Some("xchacha20poly1305")),
            Ok(Algorithm::XChaCha20Poly1305)
        );
        assert_eq!(parse_algorithm(Some("aes256gcm")), Ok(Algorithm::Aes256Gcm));
        for bad in ["", "AES", "aes-256-gcm", "rot13"] {
            assert!(parse_algorithm(Some(bad)).is_err(), "{bad}");
        }
    }

    fn session(dir: &Path, alg: Algorithm) -> Session {
        Session::new_for_tests(
            dir.to_path_buf(),
            VaultKey::new(alg, Zeroizing::new([9u8; 32])),
        )
    }

    #[test]
    fn an_open_vault_is_picked_by_its_header_file() {
        let dir = tempfile::tempdir().unwrap();
        let pxh = dir.path().join(HEADER_FILE);
        fs::write(&pxh, b"h").unwrap();
        assert!(vault_dir_of_header(&pxh).is_err(), "container file missing");
        fs::write(dir.path().join(store::CONTAINER_FILE), b"c").unwrap();
        assert_eq!(vault_dir_of_header(&pxh).unwrap(), dir.path());
        assert!(vault_dir_of_header(&dir.path().join("other.pxh")).is_err());
    }

    #[test]
    fn a_vault_changed_or_moved_away_is_noticed() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(HEADER_FILE), b"header v1").unwrap();
        let s = session(dir.path(), Algorithm::DEFAULT);
        assert_eq!(s.check_on_disk(), Ok(()));
        fs::write(dir.path().join(HEADER_FILE), b"header v2").unwrap();
        let e = s.check_on_disk().unwrap_err();
        assert_eq!(e.code, "vault-changed");
        assert!(e.message.contains("another program"), "{e:?}");
        s.header_rewritten(b"header v2".to_vec());
        assert_eq!(s.check_on_disk(), Ok(()));
        fs::remove_file(dir.path().join(HEADER_FILE)).unwrap();
        let e = s.check_on_disk().unwrap_err();
        assert_eq!(e.code, "vault-changed");
        assert!(e.message.contains("is gone"), "{e:?}");
        assert!(
            !e.message.contains(&dir.path().display().to_string()),
            "no paths"
        );
    }

    #[test]
    fn an_operation_stops_if_cancelled_or_if_the_vault_is_locked() {
        let cancel = AtomicBool::new(false);
        let closed = AtomicBool::new(false);
        assert!(!operation_should_stop(&cancel, Some(&closed)));
        cancel.store(true, Ordering::SeqCst);
        assert!(operation_should_stop(&cancel, Some(&closed)));
        cancel.store(false, Ordering::SeqCst);
        closed.store(true, Ordering::SeqCst);
        assert!(operation_should_stop(&cancel, Some(&closed)));
        assert!(
            operation_should_stop(&cancel, None) == cancel.load(Ordering::SeqCst),
            "no session means only the cancel token applies"
        );
    }

    #[test]
    fn a_session_holds_the_vault_lock_until_it_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let s = session(dir.path(), Algorithm::DEFAULT);
        assert!(
            store::VaultLock::try_exclusive(dir.path())
                .unwrap()
                .is_none(),
            "an unlocked session should hold the exclusive lock"
        );
        drop(s);
        assert!(
            store::VaultLock::try_exclusive(dir.path())
                .unwrap()
                .is_some(),
            "dropping the session should release the lock"
        );
    }

    #[test]
    fn close_marks_the_session_locked_without_releasing_the_os_lock() {
        let dir = tempfile::tempdir().unwrap();
        let s = session(dir.path(), Algorithm::DEFAULT);
        let id = vault::new_entry_id();
        guard(&s.thumbs).insert(id, media::Thumb::new(b"preview".to_vec(), "image/jpeg"));
        assert!(!s.closed.load(Ordering::SeqCst));
        s.close();
        assert!(
            s.closed.load(Ordering::SeqCst),
            "close must mark the session unusable"
        );
        assert!(
            guard(&s.thumbs).get(&id).is_none(),
            "RAM thumbnail cache must be empty after close"
        );
        assert!(
            store::VaultLock::try_exclusive(dir.path())
                .unwrap()
                .is_none(),
            "close() must not drop the OS lock; finish/take_lock does that"
        );
        drop(s.take_lock());
        assert!(
            store::VaultLock::try_exclusive(dir.path())
                .unwrap()
                .is_some(),
            "take_lock after close is what releases the vault"
        );
    }

    #[test]
    fn take_lock_hands_the_os_lock_over_without_releasing_it() {
        let dir = tempfile::tempdir().unwrap();
        let s = session(dir.path(), Algorithm::DEFAULT);
        let lock = s.take_lock().expect("first test session holds the lock");
        assert!(s.take_lock().is_none(), "lock can be taken only once");
        assert!(
            store::VaultLock::try_exclusive(dir.path())
                .unwrap()
                .is_none(),
            "the transferred lock must still be held (no gap for a second opener)"
        );
        drop(lock);
        assert!(
            store::VaultLock::try_exclusive(dir.path())
                .unwrap()
                .is_some(),
            "dropping the transferred lock releases the vault"
        );
    }

    #[test]
    fn a_second_in_process_session_does_not_steal_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let first = session(dir.path(), Algorithm::DEFAULT);
        let second = session(dir.path(), Algorithm::DEFAULT);
        assert!(
            second.take_lock().is_none(),
            "a second test session on the same folder must not take the OS lock"
        );
        assert!(
            first.take_lock().is_some(),
            "the first session should still hold it"
        );
    }

    #[test]
    fn pyxis_os_refuses_export_and_ffmpeg() {
        let tmp = tempfile::tempdir().unwrap();
        let (session, id) = unlocked_session_with(tmp.path());
        let id_str = id_text(id);

        let svc = AppService::new_with_pyxis_os(HostProviders::default(), true, None);
        *guard(&svc.session) = Some(Arc::clone(&session));

        // LAW-03.5: platformInfo and vaultInfo report export disabled.
        let pinfo = svc.platform_info();
        assert!(!pinfo.export);
        assert!(!pinfo.save_to_device);
        assert!(!pinfo.quick_unlock);
        let vinfo = svc.vault_info().unwrap();
        assert!(!vinfo.features.export);

        // LAW-03.5: every plaintext export API refuses immediately.
        let err = svc.export_entry(&id_str).unwrap_err();
        assert_eq!(err.code, "not-on-this-device");
        let Err(err) = svc.fm_export(vec![files::ItemRef::Entry { id: id_str.clone() }]) else {
            panic!("fm_export must be refused on pyxisOS");
        };
        assert_eq!(err.code, "not-on-this-device");
        let err = svc
            .save_to_device(vec![files::ItemRef::Entry { id: id_str.clone() }])
            .unwrap_err();
        assert_eq!(err.code, "not-on-this-device");

        // There is no ffmpeg on pyxisOS.
        assert!(!svc.generate_video_thumb(&id_str).unwrap());

        // Desktop mode (pyxis_os = false) keeps export working as before.
        let desktop_svc = AppService::new_with_pyxis_os(HostProviders::default(), false, None);
        *guard(&desktop_svc.session) = Some(session);
        assert!(desktop_svc.platform_info().export);
        assert!(desktop_svc.vault_info().unwrap().features.export);
    }

    #[test]
    fn lock_wipes_key_and_container_even_with_lingering_session_arc() {
        let tmp = tempfile::tempdir().unwrap();
        let (session, _id) = unlocked_session_with(tmp.path());
        let lingering = Arc::clone(&session);

        let svc = AppService::new_with_pyxis_os(HostProviders::default(), false, None);
        *guard(&svc.session) = Some(session);

        assert!(lingering.has_key(), "unlocked session must hold master key");
        assert!(
            rw_read(&lingering.container).is_some(),
            "unlocked session must hold open container"
        );

        svc.lock();

        assert!(
            !lingering.has_key(),
            "lock() must wipe session key even when another Arc<Session> is alive"
        );
        assert!(
            rw_read(&lingering.container).is_none(),
            "lock() must release container (and its key) even when another Arc<Session> is alive"
        );
        let err = lingering.with_key(|_| Ok(())).unwrap_err();
        assert_eq!(err.code, "vault-locked");
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn generate_video_thumb_ignores_prior_foreground_cancel() {
        let Some(ffmpeg) = vidthumb::find_ffmpeg() else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let mp4_path = tmp.path().join("sample.mp4");
        let status = std::process::Command::new(&ffmpeg)
            .args([
                "-y",
                "-f",
                "lavfi",
                "-i",
                "testsrc=duration=1:size=160x320:rate=10",
                "-an",
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-preset",
                "veryfast",
                "-movflags",
                "+faststart",
            ])
            .arg(&mp4_path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        if !status.success() {
            return;
        }
        let mp4 = std::fs::read(&mp4_path).unwrap();

        let vault_dir = tmp.path().join("vault");
        std::fs::create_dir(&vault_dir).unwrap();
        let (_header, key, lock, container) =
            Container::create_for_tests(&vault_dir, b"testpass1", Algorithm::DEFAULT, 4096, 4096)
                .unwrap();
        let session = Arc::new(Session::new(vault_dir, key, lock, container));
        let vid_id = session
            .container_add_from_reader("clip.mp4", mp4.len() as u64, &mut std::io::Cursor::new(mp4))
            .unwrap();
        let id_str = id_text(vid_id);

        let svc = AppService::new_with_pyxis_os(HostProviders::default(), false, None);
        *guard(&svc.session) = Some(Arc::clone(&session));

        // Cancelling an unrelated foreground operation must not poison
        // background video thumbnail generation.
        let operation = svc.begin_operation().unwrap();
        svc.cancel_operation();
        assert!(operation.cancel_flag().load(Ordering::SeqCst));

        assert!(svc.generate_video_thumb(&id_str).unwrap());
        assert!(session.has_pending_image_thumbs());
        session.persist_queued_image_thumbs();
        let stored = session.container_thumbnail(&vid_id).unwrap();
        assert!(stored.is_some());

        // FFmpeg would make a preview of this: it knows a format by its content.
        let mp4 = session.container_read(&vid_id).unwrap();
        let fake = session
            .container_add_from_reader("fake.avi", mp4.len() as u64, &mut &mp4[..])
            .unwrap();
        assert!(!svc.generate_video_thumb(&id_text(fake)).unwrap());
    }

    #[test]
    fn unlock_readonly_opens_single_file_and_pack_vaults_with_zero_lock_and_refuses_mutations() {
        let pass = Zeroizing::new("readonly-test-pass".to_owned());
        let sample = b"hello from a read-only USB vault";

        for is_packs in [false, true] {
            let layout_name = if is_packs { "packs" } else { "single" };
            let tmp = tempfile::tempdir().unwrap();
            let (_hdr, _key, lock, mut container) = if is_packs {
                Container::create_packs_for_tests(
                    tmp.path(),
                    pass.as_bytes(),
                    Algorithm::XChaCha20Poly1305,
                    4096,
                    false,
                )
                .unwrap()
            } else {
                Container::create_for_tests(
                    tmp.path(),
                    pass.as_bytes(),
                    Algorithm::XChaCha20Poly1305,
                    4096,
                    16,
                )
                .unwrap()
            };
            let mut reader = io::Cursor::new(sample);
            container
                .add_from_reader(&lock, "docs/hello.txt", sample.len() as u64, &mut reader)
                .unwrap();
            drop(container);
            drop(lock);

            // Remove .pyxis.lock left over from vault creation so we prove unlock_readonly creates ZERO lock file.
            let lock_path = tmp.path().join(store::LOCK_FILE);
            if lock_path.exists() {
                fs::remove_file(&lock_path).unwrap();
            }
            assert!(!lock_path.exists());

            let svc = AppService::new_with_pyxis_os(HostProviders::default(), false, None);
            svc.set_pending_folder(tmp.path().to_path_buf()).unwrap();
            svc.unlock_readonly(pass.clone()).unwrap();

            assert!(
                !lock_path.exists(),
                "{layout_name}: unlock_readonly must NOT create .pyxis.lock"
            );

            let info = svc.vault_info().unwrap();
            assert!(info.read_only, "{layout_name}: must report read_only=true");
            assert!(!info.remote, "{layout_name}: local USB vault is not remote");
            assert!(!info.features.import);
            assert!(!info.features.delete);
            assert!(!info.features.rename);

            let list = svc.list_entries().unwrap();
            assert_eq!(list.entries.len(), 1);
            assert!(list.tags_read_only);
            let id = parse_id(&list.entries[0].id).unwrap();

            let sess = svc.current_session().unwrap();
            assert!(sess.is_read_only());
            assert_eq!(sess.container_read(&id).unwrap().as_slice(), sample);
            assert_eq!(
                sess.container_read_range(&id, 6, 4).unwrap().as_slice(),
                b"from"
            );

            // All mutations fail closed with Problem::ViewOnly.
            assert_eq!(
                sess.container_mkdir("newdir").unwrap_err().code,
                "view-only"
            );
            assert_eq!(sess.container_delete(&id).unwrap_err().code, "view-only");
            assert_eq!(
                sess.container_replace_content(&id, b"edited")
                    .unwrap_err()
                    .code,
                "view-only"
            );

            svc.lock();
            assert!(!lock_path.exists());

            // On a TV, plain unlock() also opens local folders strictly read-only.
            let tv = AppService::new_restricted(HostProviders::default(), false, true);
            tv.set_pending_folder(tmp.path().to_path_buf()).unwrap();
            tv.unlock(pass.clone()).unwrap();
            assert!(
                !lock_path.exists(),
                "{layout_name}: TV unlock must not create .pyxis.lock"
            );
            assert!(tv.vault_info().unwrap().read_only);
            assert!(!tv.vault_info().unwrap().features.export);
            tv.lock();
        }
    }

    #[test]
    fn unlock_readonly_supports_keyfile_2fa() {
        let tmp = tempfile::tempdir().unwrap();
        let pass = Zeroizing::new("readonly-kf-pass".to_owned());
        let kf_digest = Zeroizing::new([0x42u8; 32]);
        let kdf = pyxis_core::KdfParams {
            mem_kib: 19 * 1024,
            iterations: 2,
            parallelism: 1,
        };
        let (_hdr, _key, lock, mut container) = Container::create_with_keyfile(
            tmp.path(),
            pass.as_bytes(),
            Some(&kf_digest),
            Algorithm::XChaCha20Poly1305,
            kdf,
            4096,
            16,
            &mut |_, _| {},
            &|| false,
        )
        .unwrap();
        let mut reader = io::Cursor::new(b"secret-2fa");
        container
            .add_from_reader(&lock, "secret.txt", 10, &mut reader)
            .unwrap();
        drop(container);
        drop(lock);

        let lock_path = tmp.path().join(store::LOCK_FILE);
        let _ = fs::remove_file(&lock_path);

        let svc = AppService::new_with_pyxis_os(HostProviders::default(), false, None);
        svc.set_pending_folder(tmp.path().to_path_buf()).unwrap();

        // Missing keyfile fails with keyfile-required and creates no lock file.
        let err = svc.unlock_readonly(pass.clone()).unwrap_err();
        assert_eq!(err.code, "keyfile-required");
        assert!(!lock_path.exists());

        // Staged keyfile unlocks cleanly read-only with zero lock file.
        *guard(&svc.pending_keyfile) = Some(("usb.key".into(), kf_digest));
        svc.unlock_readonly(pass).unwrap();
        assert!(!lock_path.exists());
        let list = svc.list_entries().unwrap();
        let id = parse_id(&list.entries[0].id).unwrap();
        assert_eq!(
            svc.current_session()
                .unwrap()
                .container_read(&id)
                .unwrap()
                .as_slice(),
            b"secret-2fa"
        );
        svc.lock();
    }

    fn test_color_png(width: u32, height: u32, rgb: [u8; 3]) -> Vec<u8> {
        let img = image::RgbImage::from_pixel(width, height, image::Rgb(rgb));
        let mut out = Vec::new();
        img.write_to(&mut io::Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    }

    type VideoThumbHandler = Box<
        dyn Fn(Arc<dyn VideoThumbSource>, &str) -> Result<Option<Vec<u8>>, AppError> + Send + Sync,
    >;

    struct MockVideoThumbProvider {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        handler: VideoThumbHandler,
    }

    impl VideoThumbProvider for MockVideoThumbProvider {
        fn extract_video_thumb(
            &self,
            source: Arc<dyn VideoThumbSource>,
            entry_name: &str,
        ) -> Result<Option<Vec<u8>>, AppError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            (self.handler)(source, entry_name)
        }
    }

    #[test]
    fn generate_video_thumb_batches_multiple_videos_into_one_container_commit() {
        let tmp = tempfile::tempdir().unwrap();
        let (_header, key, lock, container) =
            Container::create_for_tests(tmp.path(), b"testpass1", Algorithm::DEFAULT, 4096, 256)
                .unwrap();
        let session = Arc::new(Session::new(tmp.path().to_path_buf(), key, lock, container));
        // Prevent the background timer from racing with our assertions before we flush manually.
        session
            .image_thumb_persist_scheduled
            .store(true, Ordering::SeqCst);

        let fake_mp4 = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom";
        let id1 = session
            .container_add_from_reader("one.mp4", fake_mp4.len() as u64, &mut &fake_mp4[..])
            .unwrap();
        let id2 = session
            .container_add_from_reader("two.mp4", fake_mp4.len() as u64, &mut &fake_mp4[..])
            .unwrap();

        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let provider = Arc::new(MockVideoThumbProvider {
            calls: Arc::clone(&calls),
            handler: Box::new(|_source, name| {
                let rgb = if name == "one.mp4" {
                    [200, 40, 20]
                } else {
                    [20, 80, 220]
                };
                Ok(Some(test_color_png(640, 480, rgb)))
            }),
        });
        let svc = AppService::new_with_pyxis_os(
            HostProviders {
                video_thumb: Some(provider),
                ..HostProviders::default()
            },
            false,
            None,
        );
        *guard(&svc.session) = Some(Arc::clone(&session));

        let gen_before = session.container_generation();
        assert!(svc.generate_video_thumb(&id_text(id1)).unwrap());
        assert!(svc.generate_video_thumb(&id_text(id2)).unwrap());
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Both previews are immediately served from RAM cache and queued, not yet on disk.
        assert!(session.has_pending_image_thumbs());
        assert_eq!(session.container_generation(), gen_before);
        assert!(session.container_thumbnail(&id1).unwrap().is_none());
        assert!(session.container_thumbnail(&id2).unwrap().is_none());

        for id in [id1, id2] {
            let reply = media::serve(Some(&session), &format!("/thumb/{}", id_text(id)));
            assert_eq!((reply.status, reply.content_type), (200, "image/jpeg"));
            let decoded = image::load_from_memory(&reply.body).unwrap();
            assert!(decoded.width().max(decoded.height()) <= 320);
        }

        // One flush commits both video thumbnails in a single container generation.
        session.persist_queued_image_thumbs();
        assert!(!session.has_pending_image_thumbs());
        assert_eq!(session.container_generation(), gen_before + 1);
        assert!(session.container_thumbnail(&id1).unwrap().is_some());
        assert!(session.container_thumbnail(&id2).unwrap().is_some());
    }

    #[test]
    fn video_thumb_provider_validates_container_streams_chunks_and_honors_close_and_readonly() {
        let tmp = tempfile::tempdir().unwrap();
        let (_header, key, lock, container) =
            Container::create_for_tests(tmp.path(), b"testpass1", Algorithm::DEFAULT, 4096, 512)
                .unwrap();
        let session = Arc::new(Session::new(tmp.path().to_path_buf(), key, lock, container));
        session
            .image_thumb_persist_scheduled
            .store(true, Ordering::SeqCst);

        // 1. Playlists and invalid AVIs must be blocked before the provider is ever called.
        let playlist = b"#EXTM3U\nhttps://evil.example/track.ts\n";
        let bad_mp4 = session
            .container_add_from_reader("playlist.mp4", playlist.len() as u64, &mut &playlist[..])
            .unwrap();
        let bad_avi = session
            .container_add_from_reader("fake.avi", playlist.len() as u64, &mut &playlist[..])
            .unwrap();

        // 2. Multi-chunk valid video (> 256 KiB) to verify chunked authenticated streaming.
        let mut payload = vec![0u8; 300 * 1024];
        payload[0..12].copy_from_slice(b"\x00\x00\x00\x18ftypmp42");
        for (i, byte) in payload.iter_mut().enumerate().skip(12) {
            *byte = ((i * 31 + 7) & 0xFF) as u8;
        }
        let good_id = session
            .container_add_from_reader("clip.mp4", payload.len() as u64, &mut &payload[..])
            .unwrap();

        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let expected_payload = Arc::new(payload);
        let expected_for_cb = Arc::clone(&expected_payload);
        let close_session = Arc::clone(&session);
        let mode = Arc::new(std::sync::atomic::AtomicU8::new(0));
        let mode_for_cb = Arc::clone(&mode);

        let provider = Arc::new(MockVideoThumbProvider {
            calls: Arc::clone(&calls),
            handler: Box::new(move |source, name| {
                assert_eq!(name, "clip.mp4");
                assert_eq!(source.size(), expected_for_cb.len() as u64);
                assert!(!source.is_cancelled());

                match mode_for_cb.load(Ordering::SeqCst) {
                    0 => {
                        // Asking for > 256 KiB is capped to 256 KiB per read.
                        let mut big_buf = vec![0u8; 300 * 1024];
                        let n1 = source.read_at(0, &mut big_buf)?;
                        assert_eq!(n1, VIDEO_THUMB_MAX_READ);
                        assert_eq!(&big_buf[..n1], &expected_for_cb[..n1]);

                        // Remainder reads cleanly.
                        let n2 = source.read_at(n1 as u64, &mut big_buf)?;
                        assert_eq!(n2, expected_for_cb.len() - n1);
                        assert_eq!(&big_buf[..n2], &expected_for_cb[n1..]);

                        // EOF at offset >= size.
                        assert_eq!(
                            source.read_at(expected_for_cb.len() as u64, &mut big_buf)?,
                            0
                        );
                        Ok(Some(test_color_png(800, 600, [40, 180, 90])))
                    }
                    1 => {
                        // Blank all-black frame must be rejected.
                        Ok(Some(test_color_png(160, 120, [0, 0, 0])))
                    }
                    2 => {
                        // Invalid/corrupt JPEG header must be rejected.
                        Ok(Some(vec![0xFF, 0xD8, 0xFF, 0x00, 0x01]))
                    }
                    _ => {
                        // Flip session.closed mid-stream and verify read_at stops cleanly.
                        close_session.closed.store(true, Ordering::SeqCst);
                        assert!(source.is_cancelled());
                        let mut buf = [0u8; 64];
                        assert!(source.read_at(0, &mut buf).is_err());
                        Ok(Some(test_color_png(160, 120, [200, 100, 50])))
                    }
                }
            }),
        });

        let svc = AppService::new_with_pyxis_os(
            HostProviders {
                video_thumb: Some(provider),
                ..HostProviders::default()
            },
            false,
            None,
        );
        *guard(&svc.session) = Some(Arc::clone(&session));

        // Blocked containers never invoke the provider.
        assert!(!svc.generate_video_thumb(&id_text(bad_mp4)).unwrap());
        assert!(!svc.generate_video_thumb(&id_text(bad_avi)).unwrap());
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Blank and corrupt frames return Ok(false) without caching or queuing.
        mode.store(1, Ordering::SeqCst);
        assert!(!svc.generate_video_thumb(&id_text(good_id)).unwrap());
        assert!(!session.has_pending_image_thumbs());
        mode.store(2, Ordering::SeqCst);
        assert!(!svc.generate_video_thumb(&id_text(good_id)).unwrap());
        assert!(!session.has_pending_image_thumbs());

        // Valid extraction fits, caches in RAM immediately, and queues without immediate write.
        mode.store(0, Ordering::SeqCst);
        assert!(svc.generate_video_thumb(&id_text(good_id)).unwrap());
        assert!(session.has_pending_image_thumbs());
        assert!(session.container_thumbnail(&good_id).unwrap().is_none());
        let cached = media::serve(Some(&session), &format!("/thumb/{}", id_text(good_id)));
        assert_eq!((cached.status, cached.content_type), (200, "image/jpeg"));
        let img = image::load_from_memory(&cached.body).unwrap();
        assert_eq!(img.width().max(img.height()), 320);

        session.persist_queued_image_thumbs();
        assert!(!session.has_pending_image_thumbs());
        assert!(session.container_thumbnail(&good_id).unwrap().is_some());

        // Closing the session mid-read aborts cleanly and returns Ok(false).
        mode.store(3, Ordering::SeqCst);
        assert!(!svc.generate_video_thumb(&id_text(good_id)).unwrap());

        // 3. Read-only sessions return Ok(false) without calling the provider.
        let ro_tmp = tempfile::tempdir().unwrap();
        let ro_pass = Zeroizing::new("readonly-vidthumb".to_owned());
        let (_hdr, _k, ro_lock, mut ro_c) = Container::create_for_tests(
            ro_tmp.path(),
            ro_pass.as_bytes(),
            Algorithm::DEFAULT,
            4096,
            64,
        )
        .unwrap();
        let ro_mp4 = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00";
        let ro_id = ro_c
            .add_from_reader(&ro_lock, "ro.mp4", ro_mp4.len() as u64, &mut &ro_mp4[..])
            .unwrap();
        drop((ro_c, ro_lock));

        let ro_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ro_provider = Arc::new(MockVideoThumbProvider {
            calls: Arc::clone(&ro_calls),
            handler: Box::new(|_, _| panic!("provider must not be called when read-only")),
        });
        let ro_svc = AppService::new_with_pyxis_os(
            HostProviders {
                video_thumb: Some(ro_provider),
                ..HostProviders::default()
            },
            false,
            None,
        );
        ro_svc
            .set_pending_folder(ro_tmp.path().to_path_buf())
            .unwrap();
        ro_svc.unlock_readonly(ro_pass).unwrap();
        assert!(!ro_svc.generate_video_thumb(&id_text(ro_id)).unwrap());
        assert_eq!(ro_calls.load(Ordering::SeqCst), 0);
        ro_svc.lock();

        // 4. Non-keeps_preview sessions (pre-existing entry in a writable remote vault)
        //    return Ok(false) without calling the provider.
        let remote_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let remote_provider = Arc::new(MockVideoThumbProvider {
            calls: Arc::clone(&remote_calls),
            handler: Box::new(|_, _| panic!("provider must not be called when !keeps_preview")),
        });
        let (_remote_tmp, remote_svc, remote_ids) =
            remote::tests::writable_with_video_thumb(&[("old.mp4", ro_mp4)], remote_provider);
        let old_id = remote_ids[0].1;
        let remote_session = remote_svc.current_session().unwrap();
        assert!(!remote_session.is_read_only());
        assert!(!remote_session.keeps_preview(&old_id));
        assert!(!remote_svc.generate_video_thumb(&id_text(old_id)).unwrap());
        assert_eq!(remote_calls.load(Ordering::SeqCst), 0);
        remote_svc.lock();
    }
}
