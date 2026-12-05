//! The Pyxis desktop app: a thin shell around `pyxis-core`.
//!
//! How Tauri apps work, in one paragraph: the window shows a normal web page
//! (the files in `ui/`), and that page can call Rust functions marked
//! `#[tauri::command]` by name. All the crypto and every file operation happens
//! here in Rust. The page only ever sees names, sizes and ids.
//!
//! Security design choices:
//! * The page never supplies a file path. Paths come from native file pickers
//!   that Rust opens, so a bug (or injected script) in the page can't make us
//!   read or overwrite arbitrary files.
//! * The master key lives only in Rust memory (in a `VaultKey`, which wipes
//!   it with `Zeroizing`) and is wiped when you lock the vault. It is never
//!   sent to the page. The `VaultKey` also remembers the vault's algorithm
//!   (XChaCha20-Poly1305 or AES-256-GCM), so every read and write below picks
//!   the right cipher without the app having to think about it.
//! * Decrypted data is never written anywhere unless you pick "Export".
//!   Pictures are shown through a private `pyxis://` URL scheme that decrypts in
//!   memory (see `media.rs`), and videos are streamed through the same scheme
//!   a few chunks at a time (see `video.rs`); folder imports are planned in
//!   `import.rs`.
//! * The settings file (`config.rs`) holds preferences and, if you allow it,
//!   the last vault's folder path. Never passwords, keys or file names.
//! * Drag and drop: the operating system tells RUST which paths were
//!   dropped (`on_drag_drop`). Rust keeps them and the page can only say
//!   "import what was just dropped, into this vault folder". So even drag
//!   and drop never lets the page choose a path.

use pyxis_core::container::Container;
use pyxis_core::store::{self, HEADER_FILE};
use pyxis_core::tags::{self, Tags};
use pyxis_core::vault::{self, Algorithm, VaultKey};
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

mod config;
mod contain;
mod devicesave;
mod errors;
mod files;
mod import;
mod importer;
mod loopback;
mod media;
#[cfg(mobile)]
mod mobile;
mod panel;
mod picker;
mod platform;
mod quick;
mod relocate;
mod share;
mod strength;
mod tagcmds;
mod tree;
mod video;
#[cfg(desktop)]
mod vidthumb;
mod watchdog;

pub(crate) use errors::AppError;
use panel::{ensure_not_rekeying, remember_vault};
use platform::{Feature, Platform};

/// Shortest password the app accepts when creating a vault. It's the SAME
/// constant pyxis-core enforces (and the CLI uses), so the three can't drift
/// apart. Argon2 slows down guessing, but a short password is still the
/// weakest link.
use pyxis_core::MIN_PASSWORD_CHARS;

/// How many images may be decrypted/decoded for the page at the same time.
const DECODE_SLOTS: usize = 3;

/// How many full-size pictures (the viewer) may be decrypted at the same
/// time. They get their own slots so the picture you are looking at never
/// waits behind a grid of thumbnails being made (on a phone that wait
/// showed up as the viewer freezing for seconds at a time).
const FULL_SLOTS: usize = 2;

/// How many video range requests may be decrypted at the same time. Videos get
/// their own slots so a playing film never waits behind 200 thumbnails (and
/// thumbnails never wait behind a film). Each request holds at most
/// `video::MAX_RESPONSE_BYTES` (2 MiB), so this also bounds video memory.
const VIDEO_SLOTS: usize = 3;

// ---- Shared state ----------------------------------------------------------

/// An unlocked vault: where it is, the key that opens its files, and RAM-only
/// caches of thumbnails and of recently decrypted video chunks.
///
/// Sessions are shared through an `Arc` ("atomically reference counted"
/// pointer): every command that needs the session takes its own `Arc` copy and
/// then lets go of the mutex. That way a long import doesn't block thumbnails,
/// and "Lock" never has to wait. When the vault is locked, the state forgets
/// its `Arc`; the `Session` itself (and with it the key, wiped by `Zeroizing`,
/// and the thumbnail cache) is dropped as soon as the last running command
/// finishes. Lock also raises the cancel flag so that happens quickly.
pub(crate) struct Session {
    pub(crate) dir: PathBuf,
    /// The master key + the vault's algorithm. Wiped when dropped.
    pub(crate) key: VaultKey,
    pub(crate) thumbs: Mutex<media::ThumbCache>,
    /// Why a video last failed ("damaged" / "unsupported"), so the page can
    /// tell "this file was tampered with" apart from "your system can't
    /// decode this format". Only ids and fixed words, never names.
    pub(crate) video_problems: Mutex<HashMap<vault::EntryId, &'static str>>,
    /// Raised by Lock (and when another vault is opened). A video request
    /// that was already running when you locked still holds an `Arc` to this
    /// session; it checks this flag between chunks and gives up.
    pub(crate) closed: Arc<AtomicBool>,
    /// The bytes of vault.pxh when this session started (or when WE last
    /// changed it). If the file on disk differs later, another program
    /// changed the password or rekeyed the vault: see `check_on_disk`.
    header: Mutex<Vec<u8>>,
    /// Exclusive OS lock on `.pyxis.lock`, held while this session is
    /// the unlocked one. `take_lock` moves it out so a rekey can hand
    /// the same handle to the next session, or so ending the session
    /// releases the vault even if leftover `Arc` clones (a finishing
    /// video request) still exist.
    lock: Mutex<Option<store::VaultLock>>,
    /// The open container (`vault.pxc`). `None` after `release_container`.
    pub(crate) container: RwLock<Option<Container>>,
    /// Image previews waiting to be written into a container in a batch.
    pub(crate) pending_image_thumbs:
        Mutex<HashMap<vault::EntryId, std::sync::Arc<Zeroizing<Vec<u8>>>>>,
    /// True while a background flush of `pending_image_thumbs` is scheduled.
    pub(crate) image_thumb_persist_scheduled: AtomicBool,
}

impl Session {
    pub(crate) fn new(
        dir: PathBuf,
        key: VaultKey,
        lock: store::VaultLock,
        container: Container,
    ) -> Self {
        Self::with_optional_lock(dir, key, Some(lock), Some(container))
    }

    fn with_optional_lock(
        dir: PathBuf,
        key: VaultKey,
        lock: Option<store::VaultLock>,
        container: Option<Container>,
    ) -> Self {
        Session {
            thumbs: Mutex::new(media::ThumbCache::new(media::THUMB_CACHE_BYTES)),
            video_problems: Mutex::new(HashMap::new()),
            closed: Arc::new(AtomicBool::new(false)),
            // Empty if it can't be read: then `check_on_disk` reports it.
            header: Mutex::new(fs::read(dir.join(HEADER_FILE)).unwrap_or_default()),
            lock: Mutex::new(lock),
            container: RwLock::new(container),
            pending_image_thumbs: Mutex::new(HashMap::new()),
            image_thumb_persist_scheduled: AtomicBool::new(false),
            dir,
            key,
        }
    }

    /// Test helper: a session without an open container that takes the
    /// vault lock when the folder is free. A second `Session` on the same
    /// temp folder is created without the lock.
    #[cfg(test)]
    pub(crate) fn new_for_tests(dir: PathBuf, key: VaultKey) -> Self {
        let lock = store::VaultLock::try_exclusive(&dir).ok().flatten();
        Self::with_optional_lock(dir, key, lock, None)
    }

    /// Moves the OS lock out of this session. The caller must keep it
    /// or drop it. Used after a rekey (hand the same lock to the new
    /// session) and when ending a session so leftover `Arc` clones
    /// cannot keep another program from opening the vault.
    pub(crate) fn take_lock(&self) -> Option<store::VaultLock> {
        guard(&self.lock).take()
    }

    /// Is the vault on disk still the one we unlocked? Fails with the code
    /// "vault-changed" if the folder or its vault.pxh is gone (moved,
    /// renamed, drive unplugged) or if vault.pxh was rewritten by another
    /// program (a password change or rekey from the CLI or another window).
    ///
    /// Why refuse instead of carrying on? After a rekey elsewhere, our key
    /// is the OLD one: files we wrote now would be unreadable later. After a
    /// password change elsewhere it would be harmless, but we can't tell the
    /// two apart without the password, so we ask for a fresh unlock.
    pub(crate) fn check_on_disk(&self) -> Result<(), AppError> {
        use pyxis_core::problem::Problem;
        use std::io::Read;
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

    /// We changed vault.pxh ourselves (change password): remember the new
    /// bytes, so `check_on_disk` doesn't mistake it for another program.
    pub(crate) fn header_rewritten(&self, bytes: Vec<u8>) {
        *guard(&self.header) = bytes;
    }

    /// Changes the tags with `f` and saves them in the container index.
    pub(crate) fn change_tags<T>(
        &self,
        f: impl FnOnce(&mut Tags) -> Result<T, tags::TagError>,
    ) -> Result<T, AppError> {
        self.container_update_tags(f)
    }

    /// Builds `EntryList` for the UI in one shared container read pass:
    /// avoids cloning the entire `Tags` table, hex-decoding entry IDs, or
    /// allocating temporary lowercased sort keys.
    fn entry_list(&self) -> Result<EntryList, AppError> {
        let (mut entries, folders, tags) = self.with_list_and_tags(|listed, tags| {
            let mut entries = Vec::with_capacity(listed.len());
            let mut folders = Vec::new();
            for e in listed {
                if e.kind == pyxis_core::container::EntryKind::Folder {
                    folders.push(e.name);
                } else {
                    let kind = media::kind_of(&e.name);
                    entries.push(EntryInfo {
                        id: store::to_hex(&e.id),
                        name: e.name,
                        size: e.size,
                        kind,
                        tags: tags.get(&e.id).to_vec(),
                    });
                }
            }
            let all_tags = tags
                .all()
                .into_iter()
                .map(|(name, count)| TagCount { name, count })
                .collect::<Vec<_>>();
            (entries, folders, all_tags)
        })?;
        entries.sort_by(|a, b| cmp_ignore_case(&a.name, &b.name));
        Ok(EntryList {
            entries,
            folders,
            tags,
            tags_read_only: self.is_read_only(),
        })
    }

    /// Ends this session: in-flight requests stop, and both RAM caches are
    /// emptied right away (the key itself is wiped when the last `Arc` goes).
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        guard(&self.thumbs).clear();
        guard(&self.video_problems).clear();
        guard(&self.pending_image_thumbs).clear();
    }
}

/// State that Tauri keeps for us and hands to every command.
struct AppState {
    /// The folder the user just picked, waiting for a password.
    pending: Mutex<Option<PathBuf>>,
    /// Set while a vault is unlocked.
    session: Mutex<Option<Arc<Session>>>,
    /// The cancel token for the operation that is running now. Each
    /// operation gets a fresh `Arc<AtomicBool>` (see `reset_cancel`);
    /// Cancel and Lock raise the *current* one. An older operation keeps
    /// the token it was given, so starting a listing cannot un-cancel an
    /// export that is still writing.
    cancel: Mutex<Arc<AtomicBool>>,
    /// Limits parallel image decoding (see `media::Semaphore`).
    decode_slots: media::Semaphore,
    /// Limits parallel full-size picture requests (see `FULL_SLOTS`).
    full_slots: media::Semaphore,
    /// Limits parallel video range requests (see `VIDEO_SLOTS`).
    video_slots: media::Semaphore,
    /// The 127.0.0.1 video server (see `loopback.rs`). On Linux the webview
    /// plays through it; on every desktop it also feeds `ffmpeg` when a
    /// video thumbnail is made. Started on first use, stopped on Lock,
    /// vault switch and exit.
    video_server: Mutex<Option<loopback::LoopbackServer>>,
    /// The app's preferences (see config.rs). Loaded once at start-up,
    /// saved whenever they change. No secrets in here.
    settings: Mutex<config::Settings>,
    /// How loading the settings went (for a calm note in the Settings panel).
    settings_note: Mutex<config::LoadNote>,
    /// Where settings.json lives. `None` if the system has no config folder
    /// (then settings work for this run but aren't saved).
    config_dir: Mutex<Option<PathBuf>>,
    /// True while a rekey runs. Every command that reads or writes entries
    /// refuses meanwhile (see `ensure_not_rekeying`).
    rekeying: AtomicBool,
    /// The app went to the background (or a picker's grace ran out) while
    /// a rekey ran: lock as soon as the rekey ends (see `RekeyRunning`).
    lock_after_rekey: AtomicBool,
    /// Writers (import, move, ...) take a read lock; `rekey_vault` takes a
    /// write lock so it waits for those in-flight writers to finish before
    /// it starts switching keys.
    session_ops: RwLock<()>,
    /// Paths from the last drag-and-drop, waiting for the page to say
    /// "import them into this folder". Only kept while unlocked, and only
    /// for `DROP_VALID_FOR`.
    dropped: Mutex<Option<(std::time::Instant, Vec<PathBuf>)>>,
    /// An import waiting for "delete originals?" to be confirmed (see
    /// `PendingImport`). Cleared on Lock.
    pending_import: Mutex<Option<PendingImport>>,
    /// How long one Argon2 run with the Balanced settings took on this
    /// computer (measured once per app run, see strength.rs).
    benchmark: Mutex<Option<Duration>>,
    /// Set while a system picker is open (Android: another app's screen,
    /// which sends Pyxis to the background). See picker.rs.
    picker: picker::PickerGuard,
    /// Android share sheet: files shared to Pyxis, waiting for an unlocked
    /// vault (memory only; see share.rs).
    shared: Mutex<share::SharedInbox>,
}

/// A drop that the page hasn't asked to import within this time is
/// forgotten (it was refused, or the page was busy).
const DROP_VALID_FOR: Duration = Duration::from_secs(120);

impl Default for AppState {
    fn default() -> Self {
        AppState {
            pending: Mutex::new(None),
            session: Mutex::new(None),
            cancel: Mutex::new(Arc::new(AtomicBool::new(false))),
            decode_slots: media::Semaphore::new(DECODE_SLOTS),
            full_slots: media::Semaphore::new(FULL_SLOTS),
            video_slots: media::Semaphore::new(VIDEO_SLOTS),
            video_server: Mutex::new(None),
            settings: Mutex::new(config::Settings::default()),
            settings_note: Mutex::new(config::LoadNote::Missing),
            config_dir: Mutex::new(None),
            rekeying: AtomicBool::new(false),
            lock_after_rekey: AtomicBool::new(false),
            session_ops: RwLock::new(()),
            dropped: Mutex::new(None),
            pending_import: Mutex::new(None),
            benchmark: Mutex::new(None),
            picker: picker::PickerGuard::default(),
            shared: Mutex::new(share::SharedInbox::default()),
        }
    }
}

/// Locks a mutex. If another thread panicked while holding it, the data is
/// still fine for our simple use, so we carry on instead of crashing too.
pub(crate) fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn rw_read<T>(m: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    m.read().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn rw_write<T>(m: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    m.write().unwrap_or_else(PoisonError::into_inner)
}

/// The current session, if the vault is unlocked.
pub(crate) fn current_session(app: &AppHandle) -> Option<Arc<Session>> {
    let state = app.state::<AppState>();
    guard(&state.session).clone() // clones the Arc (cheap), not the session
}

/// Runs `f` with the unlocked session, or fails if the vault is locked.
fn with_session<T>(
    app: &AppHandle,
    f: impl FnOnce(&Session) -> Result<T, AppError>,
) -> Result<T, AppError> {
    // The mutex is released right here, before `f` runs.
    match current_session(app) {
        Some(s) => f(&s),
        None => Err(AppError::locked()),
    }
}

/// `with_session`, after checking that the vault on disk is still the one
/// we unlocked (see `Session::check_on_disk`). Used by every command that
/// lists or changes entries.
pub(crate) fn with_checked_session<T>(
    app: &AppHandle,
    f: impl FnOnce(&Session) -> Result<T, AppError>,
) -> Result<T, AppError> {
    // Hold a read lock for the whole command so `rekey_vault` (which takes
    // the matching write lock) waits until we finish.
    let state = app.state::<AppState>();
    let _hold = rw_read(&state.session_ops);
    ensure_not_rekeying(app)?;
    with_session(app, |session| {
        session.check_on_disk()?;
        f(session)
    })
}

/// Starts a fresh cancel token for a new operation and returns it.
///
/// Earlier operations keep the token they were given: this never flips a
/// token back to `false` (that would un-cancel a running export if a
/// listing started afterwards). Cancel and Lock raise whichever token is
/// current at that moment.
pub(crate) fn reset_cancel(app: &AppHandle) -> Arc<AtomicBool> {
    replace_cancel_token(&app.state::<AppState>().cancel)
}

/// The vault that was open when the user started a command that then
/// showed a native file dialog. After the dialog returns we check that
/// the same session is still open, so we never import into or export
/// from a vault they unlocked meanwhile.
pub(crate) fn same_open_session(
    app: &AppHandle,
    expected: &Arc<Session>,
) -> Result<Arc<Session>, AppError> {
    match current_session(app) {
        Some(s) if Arc::ptr_eq(&s, expected) && !s.closed.load(Ordering::SeqCst) => Ok(s),
        Some(_) => Err(AppError::with(
            pyxis_core::problem::Problem::VaultChanged,
            "The vault was locked or switched while a file dialog was open. Nothing was changed.",
        )),
        None => Err(AppError::locked()),
    }
}

fn replace_cancel_token(slot: &Mutex<Arc<AtomicBool>>) -> Arc<AtomicBool> {
    let token = Arc::new(AtomicBool::new(false));
    *guard(slot) = token.clone();
    token
}

/// True if Cancel was pressed or the session was locked. Shared by
/// `Tracked` so export/import stop even when a later command minted a
/// new cancel token.
fn operation_should_stop(cancel: &AtomicBool, closed: Option<&AtomicBool>) -> bool {
    cancel.load(Ordering::SeqCst) || closed.is_some_and(|c| c.load(Ordering::SeqCst))
}

/// Runs slow work (Argon2, encrypting big files) on a separate thread so the
/// window stays responsive.
async fn blocking<T, F>(f: F) -> Result<T, AppError>
where
    F: FnOnce() -> Result<T, AppError> + Send + 'static,
    T: Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(AppError::of)?
}

// ---- Data sent to the page -------------------------------------------------
// `Serialize` turns these into JSON that the JavaScript receives.

#[derive(Serialize)]
struct FolderInfo {
    path: String,
    /// "vault" (has a header), "empty" (can become a vault) or "other".
    kind: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultInfo {
    /// e.g. "AES-256-GCM"
    algorithm: &'static str,
    /// 1 or 2, as stored in the header
    algorithm_id: u8,
    read_only: bool,
    warning: Option<String>,
    reserved_bytes: Option<u64>,
    page_size: Option<u32>,
    page_count: Option<u32>,
    free_pages: Option<u32>,
    payload_per_page: Option<u32>,
    features: contain::VaultFeatures,
}

#[derive(Serialize, Clone)]
struct EntryInfo {
    id: String,
    /// The full path inside the vault, e.g. "Trip/day1/img.jpg".
    name: String,
    size: u64,
    /// "image", "video" or "other", decided in one place: `media::kind_of`.
    kind: &'static str,
    /// This file's tags (display form, sorted ignoring case).
    tags: Vec<String>,
}

/// One tag and how many files carry it (for the tag filter list).
#[derive(Serialize)]
struct TagCount {
    name: String,
    count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EntryList {
    /// Files only: empty-folder markers are NOT in here (see `folders`).
    entries: Vec<EntryInfo>,
    /// Folders that exist because of a marker entry
    /// (`folder/.pyxis-folder`, see pyxis-core ops.rs), so an EMPTY folder
    /// still shows. Folders with files in them show anyway.
    folders: Vec<String>,
    /// Every tag in the vault with its count, sorted ignoring case.
    tags: Vec<TagCount>,
    /// The container is open read-only, so the page disables tag editing.
    tags_read_only: bool,
}

// camelCase: the page reads `pendingGrow` and `needsGrowth`. Without it
// `pending_grow` was sent, the page never saw it, and an "ask first"
// import that needed more space did nothing at all.
#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct AddResult {
    added: usize,
    errors: Vec<String>,
    /// True if the user pressed Cancel (the file in progress was removed).
    cancelled: bool,
    /// Only when "Delete originals" was on: what the wipe phase did.
    wipe: Option<importer::WipeReport>,
    /// "Delete originals" was ticked: NOTHING was imported yet. The page
    /// must ask the user, then call `confirm_import` (or `discard_import`).
    pending: Option<PendingView>,
    /// A container import needs more reserved space. The page should ask,
    /// then call `confirm_container_grow` (or `discard_import`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pending_grow: Option<GrowPendingView>,
    /// Android, "delete originals (plain delete)": what was deleted and
    /// what wasn't. Left out of the JSON otherwise (always on a computer).
    #[serde(skip_serializing_if = "Option::is_none")]
    deleted: Option<importer::DeleteReport>,
    /// Android: files that couldn't be opened, each with a full error.
    /// Left out of the JSON when empty (always on a computer).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    problems: Vec<import::FileProblem>,
    /// The import stopped part-way because the container must grow first
    /// ("ask first"); the page shows it as an error, never just a status.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    needs_growth: bool,
}

/// What the confirmation dialog shows. Counts only, never paths.
#[derive(Serialize)]
struct PendingView {
    /// Pass back to `confirm_import`. It only says "THAT list" (a stale
    /// dialog can't confirm a newer pick); the list itself never leaves Rust.
    token: String,
    /// How many files would be imported (and then wiped).
    files: usize,
    bytes: u64,
    /// Android: "delete" = the plain delete, not the wipe. Left out on a
    /// computer (its page only knows the wipe).
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<&'static str>,
}

/// An import waiting for the user to confirm growing the container and/or
/// "delete originals". Holds the exact list of files Rust found (picker,
/// folder walk or drop); the page can't add to it or change it.
struct PendingImport {
    token: String,
    at: std::time::Instant,
    plan: import::ImportPlan,
    /// Parked for the Android plain delete (not the wipe).
    delete: bool,
    /// The computer wipe was requested; after grow, ask before importing.
    wipe: bool,
    /// Grow to this many pages before importing, if still pending.
    grow_to: Option<u32>,
}

/// What the "this vault needs to grow" prompt shows. Sizes only, no paths.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GrowPendingView {
    token: String,
    current_pages: u32,
    proposed_pages: u32,
    current_bytes: u64,
    proposed_bytes: u64,
    extra_bytes: u64,
    available_bytes: Option<u64>,
}

/// A confirmation dialog left open longer than this has to be redone (the
/// files may have changed meanwhile; picking again is cheap).
const PENDING_IMPORT_VALID_FOR: Duration = Duration::from_secs(600);

#[derive(Serialize, Clone)]
struct Progress {
    label: String,
    done: u64,
    total: u64,
    /// Can the Cancel button stop this right now? False only once a rekey
    /// has passed its commit point (from then on it must finish).
    cancellable: bool,
}

// ---- Progress reporting and cancelling -------------------------------------

/// The page's words for a grow step (see `grow_progress_reporter`).
const GROW_LABEL: &str = "Growing vault…";
const GROW_SYNC_LABEL: &str = "Saving the larger vault…";

/// A grow step as a "progress" event: bytes written of the bytes the grow
/// adds ("Growing vault… 42%"), then an open-ended bar while the new pages
/// are flushed to disk. Not cancellable: a grow is short-lived compared to
/// an import and must finish or fail on its own (crash safety is the
/// container's job; this only reports). The import's own updates take
/// the bar back afterwards.
fn grow_progress_event(p: pyxis_core::container::GrowProgress) -> Progress {
    if p.syncing {
        Progress {
            label: GROW_SYNC_LABEL.into(),
            done: 0,
            total: 0,
            cancellable: false,
        }
    } else {
        Progress {
            label: GROW_LABEL.into(),
            done: p.written.min(p.total),
            total: p.total,
            cancellable: false,
        }
    }
}

/// Sends every grow update to the page as a "progress" event. Runs on the
/// thread doing the grow; emitting never blocks on the page.
fn grow_progress_reporter(app: AppHandle) -> pyxis_core::container::GrowProgressFn {
    Arc::new(move |p| {
        let _ = app.emit("progress", grow_progress_event(p));
    })
}

/// Sends one "progress" event (Cancel works).
#[cfg_attr(not(mobile), allow(dead_code))] // used by src/mobile.rs
pub(crate) fn emit_progress(app: &AppHandle, label: String, done: u64, total: u64) {
    let _ = app.emit(
        "progress",
        Progress {
            label,
            done,
            total,
            cancellable: true,
        },
    );
}

/// Wraps a reader or writer and tells the page how many bytes have passed
/// through. Same idea as the progress bar in the CLI.
///
/// For multi-file imports, `base` is how many bytes earlier files already
/// contributed and `total` is the size of *all* files, so a single bar covers
/// the whole import.
///
/// It also checks the cancel flag on every read and write. That's what makes
/// Cancel work in the middle of a big file: the next read fails, the
/// encryption stops with an error, and `add_one` removes the partial entry.
struct Tracked<T> {
    inner: T,
    app: AppHandle,
    label: String,
    total: u64,
    done: u64,
    last_sent: u64,
    cancel: Arc<AtomicBool>,
    /// Raised by Lock. Separate from `cancel` so a later listing (which
    /// mints a new cancel token) cannot let an export keep writing after
    /// the vault was locked.
    closed: Option<Arc<AtomicBool>>,
}

/// The error we return when the user cancels.
///
/// PITFALL: it's tempting to use `io::ErrorKind::Interrupted` for this, but
/// that kind means "a signal arrived, please just try again", and well-behaved
/// read loops (including ours in `chunked::read_full`, and the standard
/// library's `read_exact` / `write_all`) silently *retry* on it. Cancel would
/// then spin forever. A custom error stops the loop for real.
fn cancelled_error() -> io::Error {
    io::Error::other("cancelled")
}

impl<T> Tracked<T> {
    fn new(
        inner: T,
        app: &AppHandle,
        label: &str,
        base: u64,
        total: u64,
        cancel: Arc<AtomicBool>,
        session: Option<&Session>,
    ) -> Self {
        let tracked = Tracked {
            inner,
            app: app.clone(),
            label: label.to_owned(),
            total,
            done: base,
            last_sent: base,
            cancel,
            closed: session.map(|s| s.closed.clone()),
        };
        tracked.send();
        tracked
    }

    fn send(&self) {
        // Failing to update a progress bar is not worth failing the operation.
        let _ = self.app.emit(
            "progress",
            Progress {
                label: self.label.clone(),
                done: self.done,
                total: self.total,
                cancellable: true,
            },
        );
    }

    fn advance(&mut self, bytes: usize) {
        self.done += bytes as u64;
        // Only send an update every 256 KiB so we don't flood the page.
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
}

impl<R: Read> Read for Tracked<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.check_cancel()?;
        let n = self.inner.read(buf)?;
        self.advance(n);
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
fn classify(dir: &Path) -> Result<&'static str, AppError> {
    if dir.join(HEADER_FILE).is_file() {
        return Ok("vault");
    }
    let mut entries = fs::read_dir(dir).map_err(|e| format!("couldn't read the folder: {e}"))?;
    Ok(if entries.next().is_none() {
        "empty"
    } else {
        "other"
    })
}

/// Turns the id text from the page into a real id. The strict parser means a
/// malicious id like "../../x" is rejected before it can become a path.
fn parse_id(text: &str) -> Result<vault::EntryId, AppError> {
    store::from_hex(text).ok_or_else(|| AppError::from("That isn't a valid file id."))
}

/// A decrypted file name is only used as a *suggestion* in the save dialog,
/// and we still strip any folder parts from it first.
pub(crate) fn safe_file_name(name: &str) -> String {
    safe_file_name_for(name, cfg!(windows))
}

/// `safe_file_name` with the Windows rules switchable, so both are tested.
/// Windows also refuses `<>:"|?*` and control characters, names ending in
/// a dot or space, and device names like `CON` or `com1.txt`.
fn safe_file_name_for(name: &str, windows: bool) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    if last.is_empty() || last == "." || last == ".." {
        return "file".to_string();
    }
    if !windows {
        return last.to_string();
    }
    let cleaned: String = last
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim_end_matches(['.', ' ']);
    if cleaned.is_empty() {
        return "file".to_string();
    }
    let stem = cleaned
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        format!("_{cleaned}")
    } else {
        cleaned.to_string()
    }
}

/// A temp file next to `dest` for an export, with a random part so its
/// name can't be predicted (and an old one is never reused):
/// `<dest>.<32 hex>.gvtmp`.
pub(crate) fn export_temp_path(dest: &Path) -> PathBuf {
    let mut name = dest.as_os_str().to_owned();
    name.push(format!(".{}.gvtmp", store::to_hex(&vault::new_entry_id())));
    PathBuf::from(name)
}

/// Shuts the Linux video server down (if it runs): its port is closed and its
/// token is forgotten. The next unlock gets a new port and a new token.
pub(crate) fn stop_video_server(app: &AppHandle) {
    let server = guard(&app.state::<AppState>().video_server).take();
    if let Some(server) = server {
        server.stop();
    }
}

/// Whether `end_current_session` should wait for in-flight session
/// operations (`session_ops` write lock). `Yes` for Lock and for
/// opening another vault. `No` when the caller already holds that write
/// lock (rekey's reopen): a standard `RwLock` is not recursive.
#[derive(Clone, Copy)]
pub(crate) enum DrainOps {
    Yes,
    No,
}

/// Opens the container for an unlocked key and builds its session.
fn session_from_key(
    dir: PathBuf,
    key: VaultKey,
    lock: store::VaultLock,
) -> Result<Session, AppError> {
    let container = Container::open(&dir, key.duplicate(), &lock).map_err(AppError::of)?;
    Ok(Session::new(dir, key, lock, container))
}

fn apply_container_grow_from_settings(app: &AppHandle, session: &Session) {
    let auto =
        guard(&app.state::<AppState>().settings).container_grow == config::ContainerGrow::Auto;
    session.set_auto_grow(auto);
}

pub(crate) fn apply_container_grow_setting(app: &AppHandle, auto: bool) {
    if let Some(session) = current_session(app) {
        session.set_auto_grow(auto);
    }
}

fn install_session(app: &AppHandle, session: Session, drain: DrainOps) {
    apply_container_grow_from_settings(app, &session);
    session.set_grow_progress(Some(grow_progress_reporter(app.clone())));
    // Switching vaults without locking first: tear down the old session
    // the same way Lock does (save the index, stop video, forget imports).
    end_current_session(app, drain);
    // The teardown above raises cancel so in-flight work on the old
    // session stops. The new session must start with cancel lowered,
    // otherwise the next listing would abort immediately.
    let _ = reset_cancel(app);
    *guard(&app.state::<AppState>().session) = Some(Arc::new(session));
}

/// Starts a session from an unlocked master key and the exclusive lock
/// already taken for this vault. `drain` is how the previous session
/// (if any) is torn down.
fn start_session(
    app: &AppHandle,
    dir: PathBuf,
    key: VaultKey,
    lock: store::VaultLock,
    drain: DrainOps,
) -> Result<(), AppError> {
    let session = session_from_key(dir, key, lock)?;
    install_session(app, session, drain);
    Ok(())
}

/// If this folder is already unlocked here, release its session (and
/// its lock) so `open_exclusive` can take `.pyxis.lock` again. A second
/// exclusive lock in the same process is rejected.
fn release_if_already_open(app: &AppHandle, dir: &Path) {
    if current_session(app).is_some_and(|s| s.dir == dir) {
        end_current_session(app, DrainOps::Yes);
    }
}

/// Handle for the drain half of ending a session. Produced by
/// [`begin_end_session`]. Must be completed so writers are waited out
/// and the OS lock is released. Dropping it without [`SessionEnd::finish`]
/// leaves the OS lock held until leftover `Arc`s go (a video request
/// could keep the vault busy), which is why it is `must_use`.
#[must_use = "finish the lock drain (wait for writers and release the OS lock)"]
struct SessionEnd {
    session: Option<Arc<Session>>,
}

impl SessionEnd {
    /// Wait for in-flight session operations if `drain` says so, then
    /// save the index and release the OS lock.
    ///
    /// `DrainOps::Yes` waits for writers after cancel was already raised
    /// in [`begin_end_session`]. Taking `session_ops` first would deadlock
    /// a writer that never sees cancel. `DrainOps::No` is for a caller
    /// that already holds that write lock (rekey's reopen).
    fn finish(self, app: &AppHandle, drain: DrainOps) {
        let state = app.state::<AppState>();
        let _ops = match drain {
            DrainOps::Yes => Some(rw_write(&state.session_ops)),
            DrainOps::No => None,
        };
        if let Some(session) = self.session {
            // Release the OS lock now. Leftover Arc clones (a video request
            // that has not dropped yet) must not keep the vault busy.
            drop(session.take_lock());
        }
    }
}

/// Immediately fail-closed: raise cancel, forget the session so new
/// commands see locked, mark it closed, clear RAM caches, forget
/// imports/shares, and stop the video server.
///
/// Does not wait for `session_ops` and does not drop the OS lock (another
/// process must not open the vault while a writer is still finishing).
/// Does not clear `pending` (the picked folder). Lock does that itself
/// so the start screen has no folder selected; unlock/create leave it.
///
/// Android may freeze the process after `Suspended` before a spawned
/// drain runs; these steps must therefore happen on the calling thread.
fn begin_end_session(app: &AppHandle) -> SessionEnd {
    let state = app.state::<AppState>();
    // Raise cancel first so in-flight writers notice and finish.
    guard(&state.cancel).store(true, Ordering::SeqCst);
    let session = guard(&state.session).take();
    if let Some(ref session) = session {
        // Shared files that arrived before this (Android) don't wait
        // across a lock or a vault switch: share them again after unlocking.
        guard(&state.shared).clear();
        // Clear the caches now, even if a running command or video
        // request still holds the session for a moment.
        session.close();
        // Android quick unlock: idle time counts from now.
        #[cfg(target_os = "android")]
        quick::cmds::on_lock(app, &session.dir);
    }
    // A drop or import waiting to be confirmed is forgotten too.
    *guard(&state.dropped) = None;
    *guard(&state.pending_import) = None;
    stop_video_server(app);
    SessionEnd { session }
}

/// Saves, cancels and forgets everything that belongs to the current
/// unlocked session. Used by Lock and by opening another vault, so a
/// switch cannot leave the previous vault's imports, video server or
/// caches running.
fn end_current_session(app: &AppHandle, drain: DrainOps) {
    begin_end_session(app).finish(app, drain);
}

/// Forgets the folder picked on the start screen. Lock (and Android
/// background lock) do this so the page has no folder selected.
fn forget_picked_folder(app: &AppHandle) {
    *guard(&app.state::<AppState>().pending) = None;
}

/// Shows "and 12 more" instead of a wall of text when many files fail.
fn summarize(mut errors: Vec<String>, max: usize) -> Vec<String> {
    if errors.len() > max {
        let more = errors.len() - max;
        errors.truncate(max);
        errors.push(format!("…and {more} more"));
    }
    errors
}

// ---- Commands the page can call --------------------------------------------

/// The native "choose a folder" dialog. Computers only: Tauri's dialog
/// plugin has no folder picker on Android/iOS. Every caller refuses on a
/// phone before it gets here (`Feature::FolderPicker`, `AddFolder`,
/// `Export`), so the phone branch only keeps the build working.
pub(crate) fn blocking_pick_folder<R: tauri::Runtime>(
    dialog: tauri_plugin_dialog::FileDialogBuilder<R>,
) -> Option<tauri_plugin_dialog::FilePath> {
    #[cfg(desktop)]
    return dialog.blocking_pick_folder();
    #[cfg(mobile)]
    {
        drop(dialog);
        None
    }
}

/// "New vault…": a native "choose folder" window for the new vault's
/// (empty) folder. Remembers the choice and tells the page what kind of
/// folder it is. Returns nothing if the user cancels. `async` so Tauri runs
/// it on a worker thread; a blocking dialog on the main thread would freeze
/// the window.
#[tauri::command]
async fn pick_folder(app: AppHandle) -> Result<Option<FolderInfo>, AppError> {
    Platform::CURRENT.check(Feature::FolderPicker)?;
    let Some(picked) = blocking_pick_folder(app.dialog().file()) else {
        return Ok(None);
    };
    let path = picked.into_path().map_err(AppError::of)?;
    let kind = classify(&path)?;

    let state = app.state::<AppState>();
    *guard(&state.pending) = Some(path.clone());
    Ok(Some(FolderInfo {
        path: path.display().to_string(),
        kind,
    }))
}

/// "Open vault…": a native file picker for the vault's header file
/// (`vault.pxh`). The vault is the folder that holds it; `vault.pxc` must
/// sit next to it.
#[tauri::command]
async fn pick_vault(app: AppHandle) -> Result<Option<FolderInfo>, AppError> {
    // Android (sideload build): pick the vault's FOLDER.
    #[cfg(target_os = "android")]
    if Platform::CURRENT.vaults_anywhere() {
        let Some(dir) = mobile::pick_real_folder(&app)? else {
            return Ok(None);
        };
        return blocking(move || {
            check_vault_location(&app, &dir)?;
            if classify(&dir)? != "vault" {
                return Err(AppError::with(
                    pyxis_core::problem::Problem::InvalidInput,
                    "That folder isn't a vault.",
                ));
            }
            *guard(&app.state::<AppState>().pending) = Some(dir.clone());
            Ok(Some(FolderInfo {
                path: dir.display().to_string(),
                kind: "vault",
            }))
        })
        .await;
    }
    Platform::CURRENT.check(Feature::FolderPicker)?;
    let dialog = app
        .dialog()
        .file()
        .set_title("Open vault")
        .add_filter("Pyxis vault", &[HEADER_EXT]);
    #[cfg(desktop)]
    let picked = dialog.blocking_pick_file();
    #[cfg(mobile)]
    let picked = {
        drop(dialog);
        None::<tauri_plugin_dialog::FilePath>
    };
    let Some(picked) = picked else {
        return Ok(None);
    };
    let file = picked.into_path().map_err(AppError::of)?;
    let dir = vault_dir_of_header(&file)?;
    let state = app.state::<AppState>();
    *guard(&state.pending) = Some(dir.clone());
    Ok(Some(FolderInfo {
        path: dir.display().to_string(),
        kind: "vault",
    }))
}

/// The header file's extension, for the open dialog's filter.
const HEADER_EXT: &str = "pxh";

/// The vault folder for a picked header file. Refuses anything that is not
/// a `vault.pxh` with its `vault.pxc` beside it.
pub(crate) fn vault_dir_of_header(file: &Path) -> Result<PathBuf, AppError> {
    use pyxis_core::problem::Problem;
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

/// What the page should show on this device (looks only: every command
/// enforces its own rule, see platform.rs).
#[tauri::command]
fn platform_info() -> platform::PlatformInfo {
    platform::PlatformInfo::of(Platform::CURRENT)
}

/// Android: the app's own folder for vaults, `<app data>/vaults` (the
/// only place in a Play Store build; the sideload build still lists and
/// opens what is there, so it can be moved out). `None` on a desktop.
fn vaults_root(app: &AppHandle) -> Result<Option<PathBuf>, AppError> {
    if Platform::CURRENT != Platform::Android {
        return Ok(None);
    }
    let data = app
        .path()
        .app_data_dir()
        .map_err(|e| AppError::from(e.to_string()))?;
    Ok(Some(data.join(platform::VAULTS_DIR)))
}

/// Refuses a vault folder this platform doesn't allow (Android: anything
/// but `<app data>/vaults/<name>`). Always Ok on a desktop.
pub(crate) fn check_vault_location(app: &AppHandle, dir: &Path) -> Result<(), AppError> {
    let root = vaults_root(app)?;
    Platform::CURRENT.check_vault_location(root.as_deref(), dir)
}

/// One vault on the Android start screen.
#[derive(Serialize)]
struct VaultEntry {
    name: String,
    /// Short location ("Documents/Pyxis", "SD card"); "" = inside Pyxis.
    place: String,
    /// The folder (sideload build); `None` = inside Pyxis, opened by name.
    path: Option<String>,
}

/// Android: the vaults inside the app (sorted by name), then (sideload
/// build) the remembered vault folders elsewhere that are still there,
/// most recent first. Empty on a desktop.
#[tauri::command]
async fn mobile_vaults(app: AppHandle) -> Result<Vec<VaultEntry>, AppError> {
    let Some(root) = vaults_root(&app)? else {
        return Ok(Vec::new());
    };
    let known = if Platform::CURRENT.vaults_anywhere() {
        guard(&app.state::<AppState>().settings)
            .known_vaults
            .clone()
    } else {
        Vec::new()
    };
    blocking(move || {
        let mut names = Vec::new();
        let listing = match fs::read_dir(&root) {
            Ok(listing) => Some(listing),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(AppError::of(e)),
        };
        for item in listing.into_iter().flatten().flatten() {
            let path = item.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if platform::check_android_location(false, Some(&root), &path).is_ok()
                && path.join(HEADER_FILE).is_file()
            {
                names.push(name.to_owned());
            }
        }
        names.sort();
        let mut out: Vec<VaultEntry> = names
            .into_iter()
            .map(|name| VaultEntry {
                name,
                place: String::new(),
                path: None,
            })
            .collect();
        for text in known {
            let dir = PathBuf::from(&text);
            if dir.parent() == Some(root.as_path()) || !dir.join(HEADER_FILE).is_file() {
                continue;
            }
            out.push(VaultEntry {
                name: dir
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                place: relocate::short_place(&dir),
                path: Some(text),
            });
        }
        Ok(out)
    })
    .await
}

/// Android (sideload build): opens a vault from the start screen's list
/// by its folder. Only a REMEMBERED folder (our settings file), never just
/// any path the page sends.
#[tauri::command]
async fn open_known_vault(app: AppHandle, path: String) -> Result<FolderInfo, AppError> {
    let dir = PathBuf::from(&path);
    if !guard(&app.state::<AppState>().settings).is_known(&dir) {
        return Err("That vault isn't on the list any more.".into());
    }
    blocking(move || {
        check_vault_location(&app, &dir)?;
        if classify(&dir).ok() != Some("vault") {
            return Err(AppError::with(
                pyxis_core::problem::Problem::NotFound,
                "That vault isn't there any more.",
            ));
        }
        *guard(&app.state::<AppState>().pending) = Some(dir.clone());
        Ok(FolderInfo {
            path: dir.display().to_string(),
            kind: "vault",
        })
    })
    .await
}

/// What the page gets after "Move vault…".
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MoveResult {
    /// The new folder (shown on a computer).
    path: String,
    /// Short location for the phone's list.
    place: String,
    /// Some old files couldn't be deleted.
    old_left: bool,
}

/// "Move vault…": copies a LOCKED vault's encrypted files to a folder the
/// user picks, checks them, then deletes the old ones (relocate.rs). The
/// vault is a remembered folder or (Android) a name inside the app; never
/// a path the page made up. `None` = the user backed out of the picker.
#[tauri::command]
async fn move_vault(app: AppHandle, vault: String) -> Result<Option<MoveResult>, AppError> {
    if !Platform::CURRENT.vaults_anywhere() {
        return Err(AppError::with(
            pyxis_core::problem::Problem::NotOnThisDevice,
            "Moving vaults isn't available in this version.",
        ));
    }
    if current_session(&app).is_some() {
        return Err("Lock the vault first.".into());
    }
    let src = if Path::new(&vault).is_absolute() {
        let dir = PathBuf::from(&vault);
        if !guard(&app.state::<AppState>().settings).is_known(&dir) {
            return Err("That vault isn't on the list any more.".into());
        }
        dir
    } else {
        let root = vaults_root(&app)?.ok_or("That vault isn't on the list any more.")?;
        platform::vault_dir(&root, &vault)?
    };
    check_vault_location(&app, &src)?;
    #[cfg(target_os = "android")]
    let parent = mobile::pick_real_folder(&app)?;
    #[cfg(not(target_os = "android"))]
    let parent = blocking_pick_folder(app.dialog().file().set_title("Move vault to"))
        .map(|p| p.into_path())
        .transpose()
        .map_err(AppError::of)?;
    let Some(parent) = parent else {
        return Ok(None);
    };
    blocking(move || {
        if current_session(&app).is_some() {
            return Err("Lock the vault first.".into());
        }
        let label = "Moving the vault…".to_owned();
        let moved = relocate::move_vault(&src, &parent, &panel::free_space, &mut |done, total| {
            emit_progress(&app, label.clone(), done, total);
        })?;
        {
            let state = app.state::<AppState>();
            let mut s = guard(&state.settings);
            s.vault_moved(&src, &moved.dest);
            if Platform::CURRENT == Platform::Android {
                s.remember_known(&moved.dest);
            }
        }
        panel::save_settings_now(&app);
        Ok(Some(MoveResult {
            path: moved.dest.display().to_string(),
            place: relocate::short_place(&moved.dest),
            old_left: moved.old_left,
        }))
    })
    .await
}

/// Android's "Create vault" / "Open vault": instead of a folder picker, a
/// NAME, which becomes `<app data>/vaults/<name>`. With `create`, the
/// folder is made (it must not exist yet). Then it is the "picked" folder,
/// exactly as `pick_folder` leaves it on a desktop.
#[tauri::command]
async fn mobile_choose_vault(
    app: AppHandle,
    name: String,
    create: bool,
    place: Option<String>,
) -> Result<FolderInfo, AppError> {
    let Some(app_root) = vaults_root(&app)? else {
        return Err(AppError::with(
            pyxis_core::problem::Problem::NotOnThisDevice,
            "Choose the vault folder with \"Choose folder…\" on a computer.",
        ));
    };
    // Where a NEW vault goes (sideload build): "default" =
    // Documents/Pyxis on the phone, "pick" = a folder the user picks.
    // Otherwise (or "app"): inside Pyxis, as before.
    let place = if create && Platform::CURRENT.vaults_anywhere() {
        place.filter(|p| p != "app")
    } else {
        None
    };
    #[cfg(target_os = "android")]
    let root = match place.as_deref() {
        None => app_root,
        Some("default") => mobile::ensure_all_files(&app)?.join(relocate::DEFAULT_PLACE),
        Some("pick") => match mobile::pick_real_folder(&app)? {
            Some(dir) => dir,
            None => return Err("No folder chosen.".into()),
        },
        Some(_) => return Err("That place isn't one of the choices.".into()),
    };
    #[cfg(not(target_os = "android"))]
    let root = {
        if place.is_some() {
            return Err("That place isn't one of the choices.".into());
        }
        app_root
    };
    let in_app = place.is_none();
    let dir = platform::vault_dir(&root, &name)?;
    blocking(move || {
        if create {
            fs::create_dir_all(&root).map_err(AppError::of)?;
            match fs::create_dir(&dir) {
                Ok(()) => {}
                // Left over from a "Create" that was abandoned at the
                // password screen: fine if still empty (checked below).
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(AppError::of(e)),
            }
        }
        if in_app {
            Platform::CURRENT.check_vault_location(Some(&root), &dir)?;
        } else {
            check_vault_location(&app, &dir)?;
        }
        let kind = classify(&dir)?;
        // A new vault never reuses a folder that has anything in it.
        if create && kind != "empty" {
            return Err(AppError::with(
                pyxis_core::problem::Problem::AlreadyExists,
                format!("There is already a vault called \"{name}\"."),
            ));
        }
        let state = app.state::<AppState>();
        *guard(&state.pending) = Some(dir.clone());
        Ok(FolderInfo {
            // Inside the app only the name: that path says nothing useful.
            path: if in_app {
                dir.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_owned()
            } else {
                dir.display().to_string()
            },
            kind,
        })
    })
    .await
}

/// Android/iOS: the app went to the background. Lock now (key wiped,
/// caches cleared) and tell the page, which then shows the start screen.
/// A rekey can't be interrupted after its commit, so during a rekey the
/// page is told instead and locks as soon as the rekey ends.
#[cfg(mobile)]
fn lock_in_background(app: &AppHandle) {
    let state = app.state::<AppState>();
    if current_session(app).is_none() {
        return;
    }
    // Add files… opened the system picker: that is what sent us to the
    // background. Don't lock, but only for a while (picker.rs).
    if let picker::OnSuspend::Skip {
        deadline,
        generation,
    } = state.picker.on_suspend(std::time::Instant::now())
    {
        let app = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(deadline.saturating_duration_since(std::time::Instant::now()));
            let state = app.state::<AppState>();
            if state.picker.expired(std::time::Instant::now(), generation) {
                lock_now_in_background(&app);
            }
        });
        return;
    }
    lock_now_in_background(app);
}

/// The lock part of `lock_in_background` (also used when a picker's grace
/// time runs out while the app is in the background).
#[cfg(mobile)]
fn lock_now_in_background(app: &AppHandle) {
    if current_session(app).is_none() {
        return;
    }
    // A rekey can't be interrupted after its commit: remember to lock
    // when it ends (Rust side, so it doesn't depend on the page) and tell
    // the page (same as a minimize). If the rekey ended in between, lock now.
    let state = app.state::<AppState>();
    if state.rekeying.load(Ordering::SeqCst) {
        state.lock_after_rekey.store(true, Ordering::SeqCst);
        if state.rekeying.load(Ordering::SeqCst) {
            let _ = app.emit("window-hidden", ());
            return;
        }
        state.lock_after_rekey.store(false, Ordering::SeqCst);
    }
    // Do not call async `lock` from this sync callback: dropping that
    // future would skip the lock entirely. Fail-closed now (this may
    // be the UI thread on Suspended, or the picker-grace std thread).
    // Android can freeze the process before the drain below runs, so
    // cancel, `Session::close`, forgetting the session, and stopping
    // video happen here. The spawned drain then waits for writers,
    // saves the index, and releases the OS lock; if the process is
    // frozen first, the OS lock stays held until thaw or process death.
    let ending = begin_end_session(app);
    forget_picked_folder(app);
    let _ = app.emit("locked-in-background", ());
    let app = app.clone();
    // Detached on purpose: only the drain half. Fail-closed work above
    // already ran. Android may pause this worker before it completes.
    drop(tauri::async_runtime::spawn_blocking(move || {
        ending.finish(&app, DrainOps::Yes);
    }));
}

/// The dropdown value from the page -> an algorithm. Missing means "the
/// default"; anything unknown is an error (never a silent fallback, or a typo
/// in the page could quietly pick a cipher the user didn't choose).
fn parse_algorithm(name: Option<&str>) -> Result<Algorithm, AppError> {
    match name {
        None => Ok(Algorithm::DEFAULT),
        Some(name) => Algorithm::from_short_name(name)
            .ok_or_else(|| AppError::from(format!("Unknown encryption algorithm \"{name}\"."))),
    }
}

/// Turns the picked empty folder into a new vault and unlocks it.
///
/// `algorithm` is the short name from the page's dropdown ("xchacha20poly1305"
/// or "aes256gcm"). It's optional so an older page still gets the default.
/// Anything else is refused: we never guess which cipher the user meant.
#[tauri::command]
async fn create_vault(
    app: AppHandle,
    password: String,
    algorithm: Option<String>,
    strength: Option<String>,
    page_size: Option<u32>,
    page_count: Option<u32>,
) -> Result<(), AppError> {
    // Wipe the password from memory once we're done with it.
    let password = Zeroizing::new(password);
    let algorithm = parse_algorithm(algorithm.as_deref())?;
    // A preset NAME from the strength picker (see strength.rs); the numbers
    // and their floors come from pyxis-core.
    let strength = strength::parse_strength(strength.as_deref())?;
    // Android: no "Paranoid" (1 GiB) for new vaults (see platform.rs).
    Platform::CURRENT.check_new_vault_strength(strength)?;
    // The same check pyxis-core makes; done here first so the user gets the
    // message before the (slow) Argon2 run starts.
    if !pyxis_core::new_password_ok(password.as_bytes()) {
        return Err(AppError::with(
            pyxis_core::problem::Problem::InvalidInput,
            format!(
                "Use at least {MIN_PASSWORD_CHARS} characters. A long phrase is better than a short complicated word."
            ),
        ));
    }

    blocking(move || {
        let dir = {
            let state = app.state::<AppState>();
            let pending = guard(&state.pending);
            pending.clone().ok_or("Pick a folder first.")?
        };
        check_vault_location(&app, &dir)?;
        if classify(&dir)? != "empty" {
            return Err(AppError::with(
                pyxis_core::problem::Problem::InvalidInput,
                "A new vault needs an empty folder. Choose an empty folder, or make a new one in the folder picker.",
            ));
        }

        let page_size = page_size.unwrap_or(pyxis_core::container::DEFAULT_PAGE_SIZE);
            let page_count = page_count.unwrap_or(64);
            pyxis_core::container::validate_create_params(page_size, page_count)
                .map_err(AppError::of)?;
            let cancel = reset_cancel(&app);
            let mut last_sent = 0u32;
            let (header, key, lock, container) = pyxis_core::container::Container::create_with(
                &dir,
                password.as_bytes(),
                algorithm,
                strength.params(),
                page_size,
                page_count,
                &mut |done, total| {
                    if done == total || done.saturating_sub(last_sent) >= 8 {
                        last_sent = done;
                        let _ = app.emit(
                            "progress",
                            Progress {
                                label: format!("Allocating reserved space… {done}/{total}"),
                                done: done as u64,
                                total: total as u64,
                                cancellable: true,
                            },
                        );
                    }
                },
                &|| cancel.load(Ordering::SeqCst),
            )
            .map_err(AppError::of)?;
            let _ = header;
            remember_vault(&app, &dir);
            install_session(&app, Session::new(dir, key, lock, container), DrainOps::Yes);
        Ok(())
    })
    .await
}

/// Unlocks the picked vault folder with the password.
#[tauri::command]
async fn unlock(app: AppHandle, password: String) -> Result<(), AppError> {
    let password = Zeroizing::new(password);
    ensure_not_rekeying(&app)?;

    blocking(move || {
        let dir = {
            let state = app.state::<AppState>();
            let pending = guard(&state.pending);
            pending.clone().ok_or("Pick a folder first.")?
        };
        check_vault_location(&app, &dir)?;
        // Same folder already unlocked: drop our lock first, otherwise
        // open_exclusive is Busy (same-process exclusive locks reject).
        release_if_already_open(&app, &dir);
        let (lock, header) = store::open_exclusive(&dir).map_err(AppError::of)?;
        // Android: refuse up front if Argon2 wouldn't fit in free memory
        // (the system might otherwise kill the app halfway).
        if Platform::CURRENT.checks_unlock_memory() {
            platform::check_unlock_memory(
                header.kdf().mem_kib,
                pyxis_core::kdf::available_memory_kib(),
            )?;
        }

        // A failed unlock is ONE error on purpose ("wrong password, or the
        // key file is damaged"): the encryption can't tell them apart, and
        // shouldn't. Problems that CAN be told apart safely (not a vault,
        // newer version, disk errors) were already reported by
        // `load_header` above, before any password was tried.
        let key = vault::unlock(&header, password.as_bytes()).map_err(AppError::of)?;
        // Android quick unlock: the password was typed (resets its timers).
        #[cfg(target_os = "android")]
        quick::cmds::password_typed(&app, &dir);

        remember_vault(&app, &dir);
        start_session(&app, dir, key, lock, DrainOps::Yes)?;
        Ok(())
    })
    .await
}

/// Forgets the key. Dropping a `Zeroizing` value overwrites it with zeros.
///
/// Any running import/export is cancelled, and the thumbnail and video chunk
/// caches go away with the session (see `Session`). From this moment the
/// `pyxis://` protocol answers 401 to every request, including video requests
/// that were half-way through.
#[tauri::command]
async fn lock(app: AppHandle) {
    // Fail-closed on this first poll (cancel, close caches, forget the
    // session), then drain on a worker: a writer that holds `session_ops`
    // as a read lock must be able to finish (and must not wait for this
    // thread). Internal Rust callers must not drop this future: use
    // `.await` from an async command, or [`begin_end_session`] plus a
    // spawned [`SessionEnd::finish`] from a sync lifecycle callback.
    let ending = begin_end_session(&app);
    forget_picked_folder(&app);
    let _ = blocking(move || {
        ending.finish(&app, DrainOps::Yes);
        Ok(())
    })
    .await;
}

/// Where the page should load videos from.
///
/// * Linux: `Some("http://127.0.0.1:<port>/v/<token>/")`. WebKitGTK can't play
///   video from `pyxis://` (its GStreamer backend only accepts http/https/blob),
///   so we start the locked-down loopback server (see `loopback.rs`) on the
///   first call and hand the page its address, secret token included.
/// * Windows / macOS: `None`, meaning "use pyxis:// as usual" (untested so far).
///
/// Fails while the vault is locked, so a locked page can never get a token.
#[tauri::command(async)]
fn video_source(app: AppHandle) -> Result<Option<String>, AppError> {
    let Some(session) = current_session(&app) else {
        return Err(AppError::locked());
    };
    if !cfg!(target_os = "linux") {
        return Ok(None);
    }
    Ok(Some(ensure_video_server(&app, &session)?))
}

/// Starts the loopback video server for this session if needed, and
/// returns its base URL (token included). Used by `video_source` (Linux
/// playback).
fn ensure_video_server(app: &AppHandle, session: &Arc<Session>) -> Result<String, AppError> {
    with_video_server(app, session, |s| Ok(s.base_url()))
}

/// How long a desktop thumbnail's one-video URL works at most (it is
/// revoked as soon as the grab ends).
#[cfg(desktop)]
const THUMB_URL_VALID_FOR: std::time::Duration = std::time::Duration::from_secs(180);

/// Runs `f` with this session's loopback server, starting it if needed.
/// Refuses once the session is closing (Lock), so nothing restarts it.
fn with_video_server<T>(
    app: &AppHandle,
    session: &Arc<Session>,
    f: impl FnOnce(&loopback::LoopbackServer) -> Result<T, AppError>,
) -> Result<T, AppError> {
    if session.closed.load(Ordering::SeqCst) {
        return Err(AppError::locked());
    }
    let state = app.state::<AppState>();
    let mut server = guard(&state.video_server);
    // A server left over from another session (shouldn't happen, since we
    // stop it on every switch) is replaced, never reused.
    if !matches!(&*server, Some(s) if s.serves(session)) {
        if let Some(old) = server.take() {
            old.stop();
        }
        let started =
            loopback::LoopbackServer::start(Arc::downgrade(session), loopback::Limits::default())
                .map_err(|e| format!("couldn't start the video server: {e}"))?;
        *server = Some(started);
    }
    // Checked again under the lock: a Lock that raced the check above
    // stops the server only after we release it.
    if session.closed.load(Ordering::SeqCst) {
        if let Some(s) = server.take() {
            s.stop();
        }
        return Err(AppError::locked());
    }
    let s = server
        .as_ref()
        .ok_or_else(|| AppError::from("the video server did not start"))?;
    f(s)
}

/// Why did a video fail to play? The `<video>` element only tells the page
/// "error", so it asks Rust what the protocol saw: `"damaged"` (a chunk failed
/// its integrity check), `"unsupported"` (not a whitelisted video type), or
/// nothing (Rust served it fine, so the webview couldn't decode the format).
#[tauri::command(async)]
fn video_problem(app: AppHandle, id: String) -> Result<Option<&'static str>, AppError> {
    let id = parse_id(&id)?;
    with_session(&app, |session| {
        Ok(guard(&session.video_problems).get(&id).copied())
    })
}

/// Saves a video thumbnail the page just grabbed (Android: a small JPEG
/// or WebP from a hidden <video> + canvas). Validated and sealed into
/// the entry's thumbnail pages in the container (see pyxis-core thumbs.rs).
/// Also puts it in the RAM thumb cache so the next `pyxis://thumb/<id>` is
/// instant. Nothing plaintext is written.
#[tauri::command]
async fn save_video_thumb(app: AppHandle, id: String, bytes: Vec<u8>) -> Result<(), AppError> {
    blocking(move || {
        let id = parse_id(&id)?;
        ensure_not_rekeying(&app)?;
        with_checked_session(&app, |session| seal_video_thumb(session, &id, bytes))
    })
    .await
}

/// Desktop: ask the system `ffmpeg` for one JPEG of this video, then seal
/// it the same way as `save_video_thumb`. The decrypted stream is served
/// to `ffmpeg` over the loopback HTTP server (Range requests, no temp
/// file). Returns `true` when a usable (non-black) thumb was saved, or
/// `false` when `ffmpeg` is missing or the grab failed (the page shows
/// the ▶ tile). Android never calls this.
#[tauri::command]
async fn generate_video_thumb(app: AppHandle, id: String) -> Result<bool, AppError> {
    #[cfg(not(desktop))]
    {
        let _ = (app, id);
        Ok(false)
    }
    #[cfg(desktop)]
    {
        generate_video_thumb_desktop(app, id).await
    }
}

#[cfg(desktop)]
async fn generate_video_thumb_desktop(app: AppHandle, id: String) -> Result<bool, AppError> {
    let id = parse_id(&id)?;
    ensure_not_rekeying(&app)?;
    let session = current_session(&app).ok_or_else(AppError::locked)?;
    with_checked_session(&app, |s| confirm_video_entry(s, &id))?;
    let Some(ffmpeg) = vidthumb::find_ffmpeg() else {
        vidthumb::log_missing_once();
        return Ok(false);
    };
    // A URL for this one video with its own short-lived token: ffmpeg's
    // arguments are visible to other local programs, so they never get
    // the session's token. Revoked when `url` is dropped.
    let url = with_video_server(&app, &session, |s| {
        s.thumb_url(&id, THUMB_URL_VALID_FOR)
            .map_err(|e| AppError::from(format!("couldn't start the video server: {e}")))
    })?;
    let cancel = guard(&app.state::<AppState>().cancel).clone();
    let closed = session.closed.clone();
    let hex = store::to_hex(&id);
    blocking(move || {
        if closed.load(Ordering::SeqCst) || cancel.load(Ordering::SeqCst) {
            return Ok(false);
        }
        let grabbed = vidthumb::grab_from_url(
            &ffmpeg,
            url.as_str(),
            vidthumb::DEFAULT_TIMEOUT,
            &cancel,
            &closed,
        );
        drop(url);
        match grabbed {
            Ok(bytes) => {
                with_checked_session(&app, |s| {
                    let id = store::from_hex(&hex)
                        .ok_or_else(|| AppError::from("That isn't a valid file id."))?;
                    seal_video_thumb(s, &id, bytes)
                })?;
                Ok(true)
            }
            Err(vidthumb::GrabError::Missing) => {
                vidthumb::log_missing_once();
                Ok(false)
            }
            Err(vidthumb::GrabError::Cancelled) => Ok(false),
            Err(_) => Ok(false),
        }
    })
    .await
}

/// Confirms the entry exists and is a video, so we never seal a thumb
/// next to something else.
fn confirm_video_entry(session: &Session, id: &vault::EntryId) -> Result<(), AppError> {
    let (name, _) = session.container_meta(id)?;
    if media::kind_of(&name) != "video" {
        return Err(AppError::from("only videos can have a video thumbnail"));
    }
    Ok(())
}

/// Validates and seals a JPEG/WebP as this video's thumbnail, then puts
/// it in the RAM cache. Shared by the Android canvas path and the
/// desktop `ffmpeg` path.
fn seal_video_thumb(
    session: &Session,
    id: &vault::EntryId,
    bytes: Vec<u8>,
) -> Result<(), AppError> {
    if session.closed.load(Ordering::SeqCst) {
        return Err(AppError::locked());
    }
    // Validate before sealing so a bad payload never touches the disk.
    let mime =
        pyxis_core::thumbs::classify_image(&bytes).map_err(|e| AppError::from(format!("{e}")))?;
    confirm_video_entry(session, id)?;
    session.container_set_thumbnail(id, &bytes)?;
    // Put the plaintext in the RAM cache so /thumb is fast.
    guard(&session.thumbs).insert(*id, media::Thumb::new(bytes, mime));
    Ok(())
}

/// The Cancel button: asks the running import/export to stop.
#[tauri::command]
fn cancel_operation(app: AppHandle) {
    guard(&app.state::<AppState>().cancel).store(true, Ordering::SeqCst);
}

/// Facts about the unlocked vault for the toolbar. Nothing secret: the
/// algorithm is stored in the clear in the vault header anyway.
#[tauri::command]
async fn vault_info(app: AppHandle) -> Result<VaultInfo, AppError> {
    blocking(move || {
        with_session(&app, |session| {
            let algorithm = session.key.algorithm();
            let cap = session.capacity_status();
            let warning = if session.is_read_only() {
                Some(
                    "This container's two superblock copies do not both check out. The vault is open read-only. Check which files are still authentic, or recover them into a new container."
                        .into(),
                )
            } else {
                None
            };
            Ok(VaultInfo {
                algorithm: algorithm.display_name(),
                algorithm_id: algorithm.id(),
                read_only: session.is_read_only(),
                warning,
                reserved_bytes: cap.as_ref().map(|c| c.reserved_bytes),
                page_size: cap.as_ref().map(|c| c.page_size),
                page_count: cap.as_ref().map(|c| c.page_count),
                free_pages: cap.as_ref().map(|c| c.free_pages),
                payload_per_page: cap.as_ref().map(|c| c.payload_per_page),
                features: session.features(),
            })
        })
    })
    .await
}

fn cmp_ignore_case(a: &str, b: &str) -> std::cmp::Ordering {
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

/// Lists every file in the vault, from the container's encrypted index.
#[tauri::command]
async fn list_entries(app: AppHandle) -> Result<EntryList, AppError> {
    ensure_not_rekeying(&app)?;
    blocking(move || {
        with_checked_session(&app, |session| {
            let list = session.entry_list()?;
            if session.closed.load(Ordering::SeqCst) {
                return Err(AppError::locked());
            }
            Ok(list)
        })
    })
    .await
}

/// Lets the user pick files and encrypts each one into the vault folder
/// `prefix` (the folder the browser is showing; "" = top level).
///
/// `wipe`: the "Delete originals after import" box. When ticked, nothing is
/// imported yet: the list is kept in Rust and the page asks the user first
/// (see `start_import`).
#[tauri::command]
async fn add_files(
    app: AppHandle,
    prefix: String,
    wipe: Option<bool>,
    delete: Option<bool>,
) -> Result<AddResult, AppError> {
    // The prefix comes from the page, so it's checked like any entry name.
    import::check_prefix(&prefix)?;
    ensure_not_rekeying(&app)?;
    // Remember which vault was open *before* the picker. If the user
    // locks (or unlocks a different vault) while the dialog is up, we
    // refuse rather than import the picked files into the wrong one.
    let expected = current_session(&app).ok_or_else(AppError::locked)?;
    // Android: the picker is another app's screen, so Pyxis goes to the
    // background while it is open. The ticket keeps that from locking the
    // vault (picker.rs) until the picker returns, whatever it returns.
    let ticket = app.state::<AppState>().picker.begin();
    // Android: Pyxis's own picker, which also asks for write access so
    // "Delete originals" can delete what was picked (mobile.rs).
    #[cfg(target_os = "android")]
    let picked = mobile::pick_files(&app)?;
    #[cfg(not(target_os = "android"))]
    let picked = app.dialog().file().blocking_pick_files();
    drop(ticket);
    let Some(picked) = picked else {
        return Ok(AddResult::default());
    };
    same_open_session(&app, &expected)?;

    // Android: the picker gives `content://` addresses, opened via the fs
    // plugin (mobile.rs). A desktop gets paths, as before.
    #[cfg(mobile)]
    let plan = mobile::plan_picked(&app, picked, &prefix);
    #[cfg(not(mobile))]
    let plan = desktop_plan_picked(picked, &prefix);
    start_import(app, plan, wipe.unwrap_or(false), delete.unwrap_or(false)).await
}

/// The import plan for files picked in a desktop file dialog (real paths).
#[cfg(not(mobile))]
fn desktop_plan_picked(
    picked: Vec<tauri_plugin_dialog::FilePath>,
    prefix: &str,
) -> import::ImportPlan {
    let mut plan = import::ImportPlan::default();
    for path in picked.into_iter().filter_map(|p| p.into_path().ok()) {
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
                });
            }
            None => plan
                .skipped
                .push(format!("{}: name not allowed", path.display())),
        }
    }
    plan
}

/// Lets the user pick a folder and imports everything inside it (all
/// sub-folders too) into `prefix/<folder name>/...`.
#[tauri::command]
async fn add_folder(
    app: AppHandle,
    prefix: String,
    wipe: Option<bool>,
    delete: Option<bool>,
) -> Result<AddResult, AppError> {
    Platform::CURRENT.check(Feature::AddFolder)?;
    import::check_prefix(&prefix)?;
    ensure_not_rekeying(&app)?;
    let expected = current_session(&app).ok_or_else(AppError::locked)?;
    // Android: the Storage Access Framework folder picker (Kotlin), then a
    // walk through Kotlin listings with the rules of tree.rs.
    #[cfg(target_os = "android")]
    let plan = {
        // The picker is another app's screen: same ticket as Add files.
        let ticket = app.state::<AppState>().picker.begin();
        let picked = mobile::pick_tree(&app);
        drop(ticket);
        let Some((tree, root, name)) = picked? else {
            return Ok(AddResult::default());
        };
        let walker = app.clone();
        blocking(move || {
            let mut lister = mobile::TreeLister { app: &walker, tree };
            tree::plan_tree_import(
                &root,
                &name,
                &prefix,
                &mut lister,
                tree::Limits::default(),
                &mut |n| {
                    if n % 50 == 1 {
                        emit_progress(&walker, format!("Looking through the folder… ({n})"), 0, 1);
                    }
                },
            )
        })
        .await?
    };
    #[cfg(not(target_os = "android"))]
    let plan = {
        let Some(picked) = blocking_pick_folder(app.dialog().file()) else {
            return Ok(AddResult::default());
        };
        let root = picked.into_path().map_err(AppError::of)?;
        // Walking a big folder can take a moment, so it happens on a worker thread.
        blocking(move || Ok(import::plan_folder_import(&root, &prefix)?)).await?
    };
    same_open_session(&app, &expected)?;
    start_import(app, plan, wipe.unwrap_or(false), delete.unwrap_or(false)).await
}

/// Android share sheet: how many shared files are waiting (also takes over
/// any that Kotlin received since the last look). Async on purpose: asking
/// Kotlin must not happen on the main thread.
#[tauri::command]
async fn shared_waiting(app: AppHandle) -> usize {
    pull_shared(&app);
    guard(&app.state::<AppState>().shared).count(std::time::Instant::now())
}

/// Imports the waiting shared files into `prefix` of the unlocked vault
/// (the user confirmed in the page). Opens them right away: Android's read
/// permission for them is temporary. With `delete`, the usual "delete
/// originals?" step follows (most apps don't let us delete shared files;
/// that is reported per file).
#[tauri::command]
async fn import_shared(
    app: AppHandle,
    prefix: String,
    delete: Option<bool>,
) -> Result<AddResult, AppError> {
    import::check_prefix(&prefix)?;
    ensure_not_rekeying(&app)?;
    if current_session(&app).is_none() {
        return Err(AppError::locked());
    }
    pull_shared(&app);
    let uris = guard(&app.state::<AppState>().shared).take(std::time::Instant::now());
    if uris.is_empty() {
        return Err("The shared files are no longer waiting; please share them again.".into());
    }
    #[cfg(mobile)]
    let plan = {
        let opener = app.clone();
        blocking(move || Ok(mobile::plan_shared(&opener, uris, &prefix))).await?
    };
    #[cfg(not(mobile))]
    let plan = {
        drop(uris);
        import::ImportPlan::default()
    };
    start_import(app, plan, false, delete.unwrap_or(false)).await
}

/// "Discard": forget the waiting shared files.
#[tauri::command]
fn discard_shared(app: AppHandle) {
    guard(&app.state::<AppState>().shared).clear();
}

/// Takes over the files Kotlin received from the share sheet (Android).
fn pull_shared(app: &AppHandle) {
    #[cfg(target_os = "android")]
    {
        let shared = mobile::take_shared(app);
        if !shared.uris.is_empty() {
            guard(&app.state::<AppState>().shared).accept(shared.uris, std::time::Instant::now());
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = app;
}

/// Is the Android plain delete on for this import (asked by the page AND
/// on in the settings AND available here)?
fn delete_wanted(app: &AppHandle, requested: bool) -> bool {
    let setting = guard(&app.state::<AppState>().settings).delete_after_import;
    Platform::CURRENT.effective_delete(requested, setting)
}

/// If a container import would not fit, park the plan and return a
/// `pendingGrow` result so the page can ask before growing.
fn park_if_growth_needed(
    app: &AppHandle,
    plan: import::ImportPlan,
    wipe: bool,
    delete: bool,
) -> Result<Option<AddResult>, AppError> {
    if plan.items.is_empty() {
        return Ok(None);
    }
    with_checked_session(app, |session| {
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
        *guard(&app.state::<AppState>().pending_import) = Some(PendingImport {
            token,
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

/// The user agreed to grow the container so a parked import can fit.
/// Grows to the planned size, then either asks about deleting originals
/// (if that was requested) or runs the import.
#[tauri::command]
async fn confirm_container_grow(app: AppHandle, token: String) -> Result<AddResult, AppError> {
    ensure_not_rekeying(&app)?;
    let waiting = {
        let state = app.state::<AppState>();
        let mut slot = guard(&state.pending_import);
        match slot.take() {
            Some(p) if p.token == token && p.at.elapsed() < PENDING_IMPORT_VALID_FOR => p,
            other => {
                *slot = other;
                return Err(
                    "That import is no longer waiting; please choose the files again.".into(),
                );
            }
        }
    };
    let Some(pages) = waiting.grow_to else {
        return Err("That import is not waiting for the container to grow.".into());
    };
    with_checked_session(&app, |session| session.container_grow(Some(pages)))?;
    // Grow is done. If the user also asked to delete originals, park again
    // for that confirmation; otherwise run the import.
    if waiting.wipe || waiting.delete {
        let token = store::to_hex(&vault::new_entry_id());
        let view = PendingView {
            token: token.clone(),
            files: waiting.plan.items.len(),
            bytes: waiting.plan.items.iter().map(|i| i.size).sum(),
            mode: waiting.delete.then_some("delete"),
        };
        *guard(&app.state::<AppState>().pending_import) = Some(PendingImport {
            token,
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
    let cancel = reset_cancel(&app);
    blocking(move || {
        with_checked_session(&app, |session| {
            Ok(run_import(
                &app,
                session,
                plan,
                importer::After::Keep,
                &cancel,
            ))
        })
    })
    .await
}

/// Runs a planned import now, or (with `wipe`) parks it until the user
/// confirms in the page's dialog.
///
/// Why two steps instead of asking before the picker? The dialog shows HOW
/// MANY files would be deleted, and only the plan knows that. Why not let
/// the page send the list back? Then the page would be choosing paths to
/// delete, which it must never do. So the list stays here, and the page only
/// answers "yes, that one" with the token.
pub(crate) async fn start_import(
    app: AppHandle,
    plan: import::ImportPlan,
    wipe: bool,
    delete: bool,
) -> Result<AddResult, AppError> {
    // Android: never the overwrite-wipe, whatever the page asked.
    let wipe = Platform::CURRENT.effective_wipe(wipe);
    // The plain delete exists only on Android; a computer refuses it.
    if delete {
        Platform::CURRENT.check(Feature::DeleteOriginals)?;
    }
    let delete = !wipe && delete_wanted(&app, delete);
    if let Some(result) = park_if_growth_needed(&app, plan.clone(), wipe, delete)? {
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
        *guard(&app.state::<AppState>().pending_import) = Some(PendingImport {
            token,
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
    let cancel = reset_cancel(&app);
    blocking(move || {
        with_checked_session(&app, |session| {
            Ok(run_import(
                &app,
                session,
                plan,
                importer::After::Keep,
                &cancel,
            ))
        })
    })
    .await
}

/// The user answered the "Delete originals?" dialog with "Import". `wipe`
/// false = "Import, keep originals". The token must match the waiting list
/// (each list is used at most once).
#[tauri::command]
async fn confirm_import(
    app: AppHandle,
    token: String,
    wipe: bool,
    delete: Option<bool>,
) -> Result<AddResult, AppError> {
    let wipe = Platform::CURRENT.effective_wipe(wipe);
    ensure_not_rekeying(&app)?;
    // Only a matching token takes the waiting list; a wrong or stale one
    // leaves it for the real dialog (like `confirm_container_grow`).
    let waiting = {
        let state = app.state::<AppState>();
        let mut slot = guard(&state.pending_import);
        match slot.take() {
            Some(p)
                if p.token == token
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
    let (plan, parked_for_delete, parked_for_wipe) = (waiting.plan, waiting.delete, waiting.wipe);
    // The wipe only for a list parked for it (the page can decline it, not
    // ask for it afterwards); the plain delete only for a list parked for
    // it, and only if the setting is still on.
    let after = if wipe && parked_for_wipe {
        importer::After::Wipe
    } else if parked_for_delete && delete_wanted(&app, delete.unwrap_or(false)) {
        importer::After::Delete
    } else {
        importer::After::Keep
    };
    let cancel = reset_cancel(&app);
    blocking(move || {
        with_checked_session(&app, |session| {
            Ok(run_import(&app, session, plan, after, &cancel))
        })
    })
    .await
}

/// The user pressed Cancel in the "Delete originals?" dialog: forget the
/// list. Nothing was imported or touched.
#[tauri::command]
fn discard_import(app: AppHandle, token: String) {
    let state = app.state::<AppState>();
    let mut waiting = guard(&state.pending_import);
    if waiting.as_ref().is_some_and(|p| p.token == token) {
        *waiting = None;
    }
}

/// The app's side of `importer::Hooks`: progress events, Cancel / Lock,
/// and the index.
struct AppHooks<'s> {
    app: &'s AppHandle,
    session: &'s Session,
    cancel: &'s Arc<AtomicBool>,
    /// Last wipe progress sent (bytes), to send one update per 4 MiB.
    last_sent: Option<(String, u64)>,
}

impl importer::Hooks for AppHooks<'_> {
    fn wrap<'a>(
        &mut self,
        input: Box<dyn Read + 'a>,
        label: &str,
        base: u64,
        total: u64,
    ) -> Box<dyn Read + 'a> {
        Box::new(Tracked::new(
            input,
            self.app,
            label,
            base,
            total,
            self.cancel.clone(),
            Some(self.session),
        ))
    }

    fn stopped(&self) -> bool {
        self.cancel.load(Ordering::SeqCst) || self.session.closed.load(Ordering::SeqCst)
    }

    #[cfg(mobile)]
    fn open_origin(&mut self, uri: &str) -> Result<std::fs::File, String> {
        mobile::open_uri(self.app, uri).map_err(|e| e.message)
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
            let _ = self.app.emit(
                "progress",
                Progress {
                    label: label.to_owned(),
                    done,
                    total,
                    // Cancel works: it stops before the next file.
                    cancellable: true,
                },
            );
        }
    }
}

/// Encrypts a planned list of files one after another, with one progress
/// bar for all of them, then (with `wipe`) deletes the verified originals.
/// Stops early (cleanly) if Cancel is pressed. See `importer.rs` for the
/// order of the safety steps.
/// The app holding the originals, for the Android plain delete.
struct AppOriginals<'a> {
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    app: &'a AppHandle,
}

impl importer::Originals for AppOriginals<'_> {
    fn reopen(&mut self, item: &import::ImportItem) -> Result<Box<dyn Read>, AppError> {
        #[cfg(target_os = "android")]
        if let Some(uri) = item.origin.as_deref() {
            return Ok(Box::new(mobile::open_uri(self.app, uri)?));
        }
        let _ = item;
        Err(Platform::CURRENT
            .check(Feature::DeleteOriginals)
            .err()
            .unwrap_or_else(|| AppError::kind(pyxis_core::problem::Problem::NotFound)))
    }

    fn delete_all(&mut self, items: &[&import::ImportItem]) -> Vec<Result<(), AppError>> {
        let refused = || {
            Platform::CURRENT
                .check(Feature::DeleteOriginals)
                .err()
                .unwrap_or_else(|| AppError::kind(pyxis_core::problem::Problem::NotFound))
        };
        #[cfg(target_os = "android")]
        {
            let uris: Vec<&str> = items.iter().filter_map(|i| i.origin.as_deref()).collect();
            if uris.len() == items.len() {
                // The system prompt for gallery items is another screen:
                // don't lock while it is up (picker.rs).
                let _ticket = self.app.state::<AppState>().picker.begin();
                return mobile::delete_documents(self.app, &uris);
            }
        }
        items.iter().map(|_| Err(refused())).collect()
    }
}

fn run_import(
    app: &AppHandle,
    session: &Session,
    plan: import::ImportPlan,
    after: importer::After,
    cancel: &Arc<AtomicBool>,
) -> AddResult {
    let wipe = after == importer::After::Wipe;
    let mut hooks = AppHooks {
        app,
        session,
        cancel,
        last_sent: None,
    };
    let imported = importer::import_into_session(session, &plan.items, after, &mut hooks);
    let report = wipe.then(|| {
        let mut r = importer::wipe_originals(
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
        let mut originals = AppOriginals { app };
        let mut r = importer::delete_originals(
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
        // Cancel during the wipe phase counts too (some originals were kept).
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

/// Decrypts one file and saves it where the user chooses. This is the only
/// place the app ever writes decrypted data to disk.
#[tauri::command]
async fn export_entry(app: AppHandle, id: String) -> Result<Option<String>, AppError> {
    Platform::CURRENT.check(Feature::Export)?;
    let id = parse_id(&id)?;
    ensure_not_rekeying(&app)?;
    let expected = current_session(&app).ok_or_else(AppError::locked)?;

    // Step 1: read the (decrypted) name, to suggest it in the save dialog.
    let session_for_name = expected.clone();
    let name = blocking(move || {
        let session = session_for_name;
        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        Ok(session.container_meta(&id)?.0)
    })
    .await?;

    // Step 2: ask where to save it. The dialog itself asks before replacing.
    let Some(dest) = app
        .dialog()
        .file()
        .set_file_name(safe_file_name(&name))
        .blocking_save_file()
    else {
        return Ok(None);
    };
    let dest = dest.into_path().map_err(AppError::of)?;
    // The dialog can stay open long enough for the user to lock this
    // vault and unlock another. Don't write plaintext for the wrong one.
    same_open_session(&app, &expected)?;

    // Step 3: decrypt into a temporary file next to the destination, then
    // rename it into place. A failure halfway leaves the old file untouched.
    let shown = dest.display().to_string();
    let cancel = reset_cancel(&app);
    blocking(move || {
        let session = same_open_session(&app, &expected)?;
        {
            let tmp = export_temp_path(&dest);

            let result = {
                let (_, size) = session.container_meta(&id)?;
                let out = store::create_new_file(&tmp).map_err(AppError::of)?;
                let mut out = Tracked::new(
                    BufWriter::new(out),
                    &app,
                    "Decrypting…",
                    0,
                    size,
                    cancel,
                    Some(&session),
                );
                let written = session.container_export(&id, &mut out);
                let flushed = written.and_then(|_| out.flush().map_err(AppError::of));
                drop(out);
                flushed.map(|_| ())
            };

            match result.and_then(|()| fs::rename(&tmp, &dest).map_err(AppError::of)) {
                Ok(()) => Ok(()),
                Err(e) => {
                    // Never leave partial plaintext behind.
                    let _ = fs::remove_file(&tmp);
                    Err(e)
                }
            }
        }
    })
    .await?;
    Ok(Some(shown))
}

/// Turns a `media::Reply` into the HTTP response the webview expects.
fn to_http(reply: media::Reply) -> tauri::http::Response<Vec<u8>> {
    let mut builder = tauri::http::Response::builder()
        .status(reply.status)
        .header("Content-Type", reply.content_type)
        // Ask the webview not to store decrypted images/video in its disk cache.
        .header("Cache-Control", "no-store")
        // Don't let the webview "guess" a different type (e.g. HTML) from
        // the bytes; use exactly the Content-Type we chose.
        .header("X-Content-Type-Options", "nosniff")
        // Range answers must state their exact length.
        .header("Content-Length", reply.body.len().to_string());
    for (name, value) in reply.headers {
        builder = builder.header(name, value);
    }
    builder
        .body(reply.body)
        .unwrap_or_else(|_| tauri::http::Response::new(Vec::new()))
}

/// True for a `/full/<id>` request (the viewer), which has its own slots.
/// Only the queue depends on this; `media::serve` still checks the path.
fn is_full_picture(path: &str) -> bool {
    path.starts_with("/full/")
}

/// `/video/<id>` -> the id. Same strict hex rule as every other id.
fn video_id(path: &str) -> Option<vault::EntryId> {
    let path = path.split_once('?').map_or(path, |(p, _)| p);
    let path = path.split_once('#').map_or(path, |(p, _)| p);
    store::from_hex(path.strip_prefix("/video/")?)
}

/// Answers one `pyxis://` request (on a worker thread).
/// The only hosts our `pyxis` protocol answers: `pyxis://localhost/...`
/// (Linux, macOS) and `http(s)://pyxis.localhost/...` (Windows, Android).
fn protocol_host_ok(host: Option<&str>) -> bool {
    matches!(host, Some(h) if h.eq_ignore_ascii_case("localhost") || h.eq_ignore_ascii_case("pyxis.localhost"))
}

fn answer_protocol(app: &AppHandle, path: &str, range: Option<&str>) -> media::Reply {
    let state = app.state::<AppState>();
    // During a rekey, files may switch keys after the commit. Serving
    // with the old session key would look like a damaged file.
    if state.rekeying.load(Ordering::SeqCst) {
        return media::Reply::error(503, "busy");
    }
    if path.starts_with("/video/") {
        let Some(id) = video_id(path) else {
            return media::Reply::error(400, "bad request");
        };
        let _permit = state.video_slots.acquire();
        // As for images: look the session up only after we got a slot.
        let session = current_session(app);
        return video::serve(session.as_deref(), &id, range);
    }
    // Wait for a slot: full pictures and thumbnails queue separately.
    let _permit = if is_full_picture(path) {
        state.full_slots.acquire()
    } else {
        state.decode_slots.acquire()
    };
    // Look the session up only after we got a slot: if the user locked the
    // vault meanwhile, this request fails.
    let session = current_session(app);
    let reply = media::serve(session.as_deref(), path);
    if let Some(session) = session {
        schedule_image_thumb_persist(session);
    }
    reply
}

/// Wait briefly so a grid of new image previews can be written in one
/// container commit, then flush the queue off the request path.
fn schedule_image_thumb_persist(session: Arc<Session>) {
    if !session.has_pending_image_thumbs() {
        return;
    }
    if session
        .image_thumb_persist_scheduled
        .swap(true, Ordering::SeqCst)
    {
        return;
    }
    tauri::async_runtime::spawn_blocking(move || {
        std::thread::sleep(Duration::from_millis(200));
        session.persist_queued_image_thumbs();
        session
            .image_thumb_persist_scheduled
            .store(false, Ordering::SeqCst);
        if session.has_pending_image_thumbs() && !session.closed.load(Ordering::SeqCst) {
            schedule_image_thumb_persist(session);
        }
    });
}

// ---- Start-up --------------------------------------------------------------

/// Builds the app: registers the dialog plugin, our state, the `pyxis://` image
/// and video protocol and our commands, then opens the window described in
/// `tauri.conf.json`.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default().plugin(tauri_plugin_dialog::init());
    // Android: Pyxis's own Kotlin part (folder picker, folder listings,
    // share sheet, plain delete); see mobile.rs and android-patches/.
    #[cfg(target_os = "android")]
    let builder = builder.plugin(mobile::plugin());
    // Android: quick unlock with biometrics (QuickUnlockPlugin.kt, the
    // Keystore and BiometricPrompt); every rule is in Rust, see quick/.
    #[cfg(target_os = "android")]
    let builder = builder
        .plugin(quick::cmds::plugin())
        .manage(quick::cmds::QuickRuntime::default());
    // Android: opening the `content://` files the picker returns (Rust side
    // only; the page gets no file-system permission). See mobile.rs.
    #[cfg(mobile)]
    let builder = builder.plugin(tauri_plugin_fs::init());
    builder
        .manage(AppState::default())
        // "Asynchronous" means we may answer later, from another thread.
        // The handler itself must return quickly, so it only copies what it
        // needs out of the request and hands the real work to a blocking
        // worker thread (decrypting and decoding take real CPU time).
        .register_asynchronous_uri_scheme_protocol("pyxis", |ctx, request, responder| {
            let app = ctx.app_handle().clone();
            let path = request.uri().path().to_owned();
            let host_ok = protocol_host_ok(request.uri().host());
            let method = request.method().clone();
            // The page origin, when the webview sends it (a `<video
            // crossOrigin>` used to grab a thumbnail does). Echoed only
            // if it is our own page; see loopback::apply_cors.
            let origin = request
                .headers()
                .get("origin")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            // The video player says which bytes it wants in a `Range` header
            // (see video.rs). Images ignore it.
            let range = request
                .headers()
                .get("range")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            tauri::async_runtime::spawn_blocking(move || {
                let origin = origin.as_deref();
                let reply = if !host_ok {
                    media::Reply::error(421, "misdirected request")
                } else if origin.is_some() && loopback::cors_allow_origin(origin).is_none() {
                    // A page that announces itself must be our own page.
                    media::Reply::error(403, "forbidden")
                } else if method == tauri::http::Method::OPTIONS {
                    // CORS preflight; never decrypts.
                    loopback::cors_preflight(origin)
                } else if method == tauri::http::Method::GET {
                    loopback::apply_cors(answer_protocol(&app, &path, range.as_deref()), origin)
                } else {
                    loopback::apply_cors(
                        media::Reply::error(405, "only GET is supported")
                            .with_header("Allow", "GET, OPTIONS".into()),
                        origin,
                    )
                };
                responder.respond(to_http(reply));
            });
        })
        // Load settings.json once, before the window shows anything.
        .setup(|app| {
            panel::load_settings(app.handle());
            watchdog::start(app.handle());
            Ok(())
        })
        // Window events Rust handles itself:
        // * drag and drop (paths stay in Rust, see panel::on_drag_drop);
        // * minimized: tell the page, which locks if "Lock when the window
        //   is minimized or hidden" is on. (The page also watches its own
        //   `visibilitychange`; whichever comes first wins.)
        .on_window_event(|window, event| match event {
            tauri::WindowEvent::DragDrop(drop) => panel::on_drag_drop(window.app_handle(), drop),
            tauri::WindowEvent::Resized(_) if window.is_minimized().unwrap_or(false) => {
                let _ = window.app_handle().emit("window-hidden", ());
            }
            // Android/iOS: the app went to the background (Activity onPause).
            // Rust locks right away, whatever the page does (its timers may
            // already be paused); see platform.rs.
            #[cfg(mobile)]
            tauri::WindowEvent::Suspended => {
                // Diagnostics: how long this (main-thread) lock took.
                let app = window.app_handle();
                watchdog::event(app, "app paused".into());
                let started = std::time::Instant::now();
                lock_in_background(app);
                watchdog::event(
                    app,
                    format!("background lock took {}ms", started.elapsed().as_millis()),
                );
            }
            // Android: back in front, maybe because something was shared to
            // Pyxis (warm start). Asking Kotlin must not block this (main)
            // thread, so a short-lived thread does it and tells the page.
            #[cfg(target_os = "android")]
            tauri::WindowEvent::Resumed => {
                watchdog::event(window.app_handle(), "app resumed".into());
                let app = window.app_handle().clone();
                std::thread::spawn(move || {
                    pull_shared(&app);
                    let waiting =
                        guard(&app.state::<AppState>().shared).count(std::time::Instant::now());
                    if waiting > 0 {
                        let _ = app.emit("shared-waiting", waiting);
                    }
                });
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            watchdog::diag_ping,
            pick_folder,
            pick_vault,
            platform_info,
            mobile_vaults,
            mobile_choose_vault,
            create_vault,
            unlock,
            lock,
            vault_info,
            list_entries,
            add_files,
            add_folder,
            cancel_operation,
            export_entry,
            video_problem,
            video_source,
            save_video_thumb,
            generate_video_thumb,
            panel::get_settings,
            panel::save_settings,
            panel::forget_last_vault,
            open_known_vault,
            move_vault,
            panel::open_last_vault,
            panel::app_info,
            panel::vault_size,
            panel::vault_details,
            panel::grow_container,
            panel::container_compaction_plan,
            panel::compact_container,
            contain::check_container,
            contain::pick_recover_dest,
            contain::recover_dest_from_name,
            contain::recover_container,
            panel::change_password,
            panel::rekey_vault,
            panel::import_dropped,
            confirm_import,
            confirm_container_grow,
            discard_import,
            shared_waiting,
            import_shared,
            discard_shared,
            files::fm_check,
            files::fm_apply,
            files::fm_undo,
            files::fm_mkdir,
            files::fm_delete,
            files::fm_export,
            devicesave::save_to_device,
            tagcmds::tags_add,
            tagcmds::tags_remove,
            tagcmds::tags_rename,
            tagcmds::tags_delete,
            strength::kdf_presets,
            strength::kdf_benchmark,
            #[cfg(target_os = "android")]
            quick::cmds::quick_status,
            #[cfg(target_os = "android")]
            quick::cmds::quick_unlock,
            #[cfg(target_os = "android")]
            quick::cmds::quick_enable,
            #[cfg(target_os = "android")]
            quick::cmds::quick_set_policy,
            #[cfg(target_os = "android")]
            quick::cmds::quick_disable,
            #[cfg(target_os = "android")]
            quick::cmds::quick_lock_require_password,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Pyxis")
        .run(|app, event| {
            // Quitting: close the video server's port right away.
            if let tauri::RunEvent::Exit = event {
                stop_video_server(app);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tauri runs a plain (non-async) command on the main thread, which on
    /// Android is the UI thread. A command that waits for the container
    /// (a grow, an import, a thumbnail save hold it) or writes to disk then
    /// freezes the whole app until it returns: that froze Settings on a
    /// phone. Every such command must stay off the main thread.
    #[test]
    fn commands_that_wait_on_the_vault_are_not_on_the_main_thread() {
        let sources = [
            include_str!("lib.rs"),
            include_str!("panel.rs"),
            include_str!("watchdog.rs"),
        ];
        let off_main = |name: &str| {
            sources.iter().any(|src| {
                src.contains(&format!("async fn {name}("))
                    || src.contains(&format!("#[tauri::command(async)]\nfn {name}("))
                    || src.contains(&format!("#[tauri::command(async)]\npub(crate) fn {name}("))
            })
        };
        for name in [
            "vault_details",
            "grow_container",
            "container_compaction_plan",
            "compact_container",
            "vault_size",
            "save_settings",
            "forget_last_vault",
            "open_last_vault",
            "save_video_thumb",
            "vault_info",
            "video_problem",
            "video_source",
            "diag_ping",
        ] {
            assert!(
                off_main(name),
                "{name} must be async or #[tauri::command(async)]"
            );
        }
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
        // Never more than all of it.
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
        assert!(!is_full_picture(&format!("/video/{id}")));
        assert!(!is_full_picture("/fullx/0"));
        // Both pools exist and are independent: holding every thumbnail
        // slot must not stop a full picture from getting one.
        let state = AppState::default();
        let thumbs: Vec<_> = (0..DECODE_SLOTS)
            .map(|_| state.decode_slots.acquire())
            .collect();
        let full = state.full_slots.acquire();
        drop(full);
        drop(thumbs);
    }

    #[test]
    fn export_names_are_safe_on_every_system() {
        use super::safe_file_name_for as name;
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

    #[test]
    fn an_import_waiting_to_grow_reaches_the_page_under_the_names_it_reads() {
        let result = super::AddResult {
            pending_grow: Some(super::GrowPendingView {
                token: "t".into(),
                current_pages: 8,
                proposed_pages: 16,
                current_bytes: 1,
                proposed_bytes: 2,
                extra_bytes: 1,
                available_bytes: Some(3),
            }),
            needs_growth: true,
            ..super::AddResult::default()
        };
        let json = serde_json::to_value(&result).unwrap();
        // ui/main.js importWith: `result.pendingGrow`, `result.needsGrowth`.
        assert_eq!(json["pendingGrow"]["proposedPages"], 16, "{json}");
        assert_eq!(json["pendingGrow"]["token"], "t");
        assert_eq!(json["needsGrowth"], true);
        assert!(json.get("pending_grow").is_none());
        let plain = serde_json::to_value(super::AddResult::default()).unwrap();
        assert!(plain.get("pendingGrow").is_none() && plain.get("needsGrowth").is_none());
    }

    #[test]
    fn the_page_never_relies_on_window_confirm_or_alert() {
        // On a computer the Tauri dialog plugin replaces window.confirm with
        // an async function (a Promise is always truthy) and the page has no
        // dialog permission: "ask first" grew without asking. Use askConfirm.
        let ui = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
        let mut checked = 0;
        for entry in std::fs::read_dir(ui).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("js") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for (n, line) in text.lines().enumerate() {
                let code = line.trim_start();
                if code.starts_with("//") || code.starts_with('*') {
                    continue;
                }
                assert!(
                    !code.contains("window.confirm(") && !code.contains("window.alert("),
                    "{}:{}: {line}",
                    path.display(),
                    n + 1
                );
            }
            checked += 1;
        }
        assert!(checked > 10, "no ui/*.js found");
    }

    #[test]
    fn the_pyxis_protocol_answers_only_its_own_hosts() {
        for ok in ["localhost", "pyxis.localhost", "PYXIS.localhost"] {
            assert!(super::protocol_host_ok(Some(ok)), "{ok}");
        }
        for bad in [
            None,
            Some(""),
            Some("evil.example"),
            Some("pyxis.localhost.evil"),
        ] {
            assert!(!super::protocol_host_ok(bad), "{bad:?}");
        }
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
        // Another program rewrote vault.pxh (CLI passwd or rekey).
        fs::write(dir.path().join(HEADER_FILE), b"header v2").unwrap();
        let e = s.check_on_disk().unwrap_err();
        assert_eq!(e.code, "vault-changed");
        assert!(e.message.contains("another program"), "{e:?}");
        // ...but our OWN change (change_password) is not a surprise.
        s.header_rewritten(b"header v2".to_vec());
        assert_eq!(s.check_on_disk(), Ok(()));
        // The folder went away (renamed, drive unplugged).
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
    fn minting_a_cancel_token_leaves_the_previous_one_cancelled() {
        let slot = Mutex::new(Arc::new(AtomicBool::new(false)));
        let first = guard(&slot).clone();
        first.store(true, Ordering::SeqCst);
        let second = replace_cancel_token(&slot);
        assert!(first.load(Ordering::SeqCst), "old token stays cancelled");
        assert!(!second.load(Ordering::SeqCst), "new token starts clear");
        assert!(
            !std::sync::Arc::ptr_eq(&first, &second),
            "a new operation must not share the old token"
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
        // Immediate half of Lock / Android background lock: caches and
        // the closed flag flip now; the OS lock stays until drain calls
        // take_lock (another process must not open while a writer finishes).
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
}
