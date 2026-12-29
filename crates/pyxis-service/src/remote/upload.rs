//! Puts files into a folder of another app: those of a new vault
//! ([`NewVault`]), and what is saved in one that is there ([`super::writer`]).
//!
//! The packs go there while they are made, a few at the same time: the other
//! app may wait for its server after every piece that it writes. What could
//! not be written is written again. Each file is read back: when an app loses
//! its connection and finds another one, a part can be missing in the middle,
//! and it does not say so. `vault.pxh` of a new vault comes last, when
//! everything else is there. So what is not finished is no vault, and it gets
//! deleted.
//!
//! Everything here is encrypted. Of what goes wrong only the kind is told, and
//! not the address of a file, which may have the name of a server in it.

use super::mirror::{Job, Place, Reach, unreachable};
use crate::devicesave::finish_file;
use crate::errors::AppError;
use crate::guard;
use crate::providers::{FilePickerProvider, PickedTreeInfo};
use crate::tree::{DIR_MIME, DocChild};
use pyxis_core::container::{ContainerError, PACKS_DIR, PackTarget, ROOTS_DIR, pack_id, pack_name};
use pyxis_core::problem::Problem;
use std::collections::{HashSet, VecDeque};
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

const FILE_MIME: &str = "application/octet-stream";
/// Files that are written at the same time.
const THREADS: usize = 3;
/// Bytes that wait to be written, or are being written. A new file is taken
/// when there are no more.
const MAX_HELD: usize = 48 << 20;
/// What is written or read at once.
const PIECE: usize = 256 << 10;
/// How often somebody who waits looks whether it was cancelled.
const LOOK_EVERY: Duration = Duration::from_millis(100);

/// For how long to try.
#[derive(Debug, Clone, Copy)]
pub(super) struct Patience {
    /// How long nothing of a file may be written.
    pub(super) stuck: Duration,
    /// The pauses before a file is written again.
    pub(super) pauses: [Duration; 4],
    /// How long the other app may take until the files are there that were
    /// written.
    pub(super) settle: Duration,
    /// How long to wait for a file that is being written, if it is not wanted
    /// any more.
    pub(super) stop: Duration,
}

impl Default for Patience {
    fn default() -> Patience {
        Patience {
            // Some apps send the whole file only when it is closed.
            stuck: Duration::from_secs(180),
            pauses: [1, 4, 15, 40].map(Duration::from_secs),
            settle: Duration::from_secs(30),
            stop: Duration::from_secs(10),
        }
    }
}

/// A folder in the other app.
#[derive(Clone)]
pub(super) struct Folder {
    pub(super) id: String,
    pub(super) uri: String,
}

/// The folder of a vault that is being made in another app.
pub(super) struct NewVault {
    reach: Reach,
    place: Place,
    top: Folder,
    packs: Folder,
    roots: Folder,
}

impl NewVault {
    /// Makes the empty folders of a vault called `name`.
    pub(super) fn make(
        reach: Reach,
        tree: &PickedTreeInfo,
        name: &str,
        should_stop: &dyn Fn() -> bool,
    ) -> Result<NewVault, AppError> {
        let tree_uri = tree.uri.clone();
        let mut place = Place::new(tree_uri, tree.root_id.clone(), name.to_owned());
        let there = list(&reach, &place, &tree.root_id, should_stop)?;
        if there.iter().any(|child| child.name == name) {
            return Err(AppError::with(
                Problem::AlreadyExists,
                format!("There is already a folder called \"{name}\" there."),
            ));
        }
        let top = make_folder(&reach, &place, &tree.root_id, None, name, should_stop)?;
        place.root.clone_from(&top.id);
        let inside = |name: &str| {
            let (id, uri) = (&top.id, Some(top.uri.clone()));
            make_folder(&reach, &place, id, uri, name, should_stop)
        };
        match inside(PACKS_DIR).and_then(|packs| Ok((packs, inside(ROOTS_DIR)?))) {
            Ok((packs, roots)) => Ok(NewVault {
                reach,
                place,
                top,
                packs,
                roots,
            }),
            Err(e) => Err(if remove(&reach, &place, &top) {
                e
            } else {
                left_behind(e, name)
            }),
        }
    }

    pub(super) fn place(&self) -> &Place {
        &self.place
    }

    /// Starts to write files there. `progress` gets the bytes that are written.
    pub(super) fn uploads(
        &self,
        patience: Patience,
        should_stop: impl Fn() -> bool + Send + Sync + 'static,
        progress: impl Fn(u64) + Send + Sync + 'static,
    ) -> Result<Arc<Uploads>, AppError> {
        Uploads::start(
            &self.reach,
            &self.place,
            self.packs.clone(),
            patience,
            Hooks {
                should_stop: Box::new(should_stop),
                progress: Box::new(move |done, _| progress(done)),
                stored: Box::new(|_, _, _| {}),
            },
        )
        .map(Arc::new)
    }

    /// Writes everything but the packs, which are there. The last one is
    /// `header`, and with it the folder is a vault.
    pub(super) fn complete(
        &self,
        uploads: &Uploads,
        roots: Vec<(String, Vec<u8>)>,
        header: (&str, Vec<u8>),
    ) -> Result<(), AppError> {
        for (name, bytes) in roots {
            uploads.put(&self.roots, name, bytes)?;
        }
        uploads.wait_for_all()?;
        self.check(uploads, &self.packs)?;
        self.check(uploads, &self.roots)?;
        uploads.put(&self.top, header.0.to_owned(), header.1)?;
        uploads.wait_for_all()?;
        self.check(uploads, &self.top)
    }

    /// Whether the other app has all files that were written to this folder.
    fn check(&self, uploads: &Uploads, folder: &Folder) -> Result<(), AppError> {
        let started = Instant::now();
        loop {
            let stop = &uploads.should_stop;
            let there = list(&self.reach, &self.place, &folder.id, stop)?;
            let there: HashSet<_> = there.iter().map(|c| (c.name.as_str(), c.size)).collect();
            let is_complete = (guard(&uploads.shared.state).written.iter())
                .filter(|written| written.folder == folder.id)
                .all(|written| there.contains(&(written.name.as_str(), written.bytes)));
            if is_complete {
                return Ok(());
            }
            let settle = uploads.shared.patience.settle;
            if started.elapsed() >= settle {
                return Err(AppError::with(
                    Problem::Unreachable,
                    "Not everything of the copy arrived in the other folder.",
                ));
            }
            std::thread::sleep(settle / 15);
        }
    }

    /// Deletes all of it. False if something may be left.
    pub(super) fn remove(&self) -> bool {
        remove(&self.reach, &self.place, &self.top)
    }
}

/// The other app may not have deleted what it has of the copy, of which `e`
/// is why it was not finished.
pub(super) fn left_behind(e: AppError, name: &str) -> AppError {
    let message = if e.code == Problem::Cancelled.code() {
        "The copy was stopped."
    } else {
        &e.message
    };
    let mut e = AppError::with(Problem::Unreachable, message);
    e.hint = format!(
        "The unfinished folder \"{name}\" could not be deleted. Delete it in the other app: it is \
         not a complete vault. This vault was not changed."
    );
    e
}

fn cannot_write() -> AppError {
    let mut e = AppError::with(
        Problem::PermissionDenied,
        "The app that has this folder does not let Pyxis make files in it.",
    );
    e.hint =
        "Choose another folder, or check in that app whether you can change files there.".into();
    e
}

pub(super) fn list(
    reach: &Reach,
    place: &Place,
    folder: &str,
    should_stop: &dyn Fn() -> bool,
) -> Result<Vec<DocChild>, AppError> {
    one(reach, reach.list(place, folder), should_stop)
}

pub(super) fn one<T: Send + 'static>(
    reach: &Reach,
    job: Job<T>,
    should_stop: &dyn Fn() -> bool,
) -> Result<T, AppError> {
    let mut result = None;
    reach.run(vec![job], should_stop, &mut |value| {
        result = Some(value);
        Ok(())
    })?;
    result.ok_or_else(unreachable)
}

/// Makes a folder in the folder with this id and address, or in the one that
/// the user chose if there is no address. Nothing is left of it if that fails.
fn make_folder(
    reach: &Reach,
    place: &Place,
    parent: &str,
    parent_uri: Option<String>,
    name: &str,
    should_stop: &dyn Fn() -> bool,
) -> Result<Folder, AppError> {
    let (picker, tree, wanted) = (reach.picker.clone(), place.uri.clone(), name.to_owned());
    let make = move || create(&*picker, &tree, parent_uri.as_deref(), &wanted, DIR_MIME);
    let uri = one(reach, Box::new(make), should_stop)?;
    // Making it does not tell its id.
    let made = list(reach, place, parent, should_stop).and_then(|children| {
        (children.into_iter())
            .find(|child| child.name == name && child.mime == DIR_MIME)
            .map(|child| Folder {
                id: child.id,
                uri: child.uri,
            })
            .ok_or_else(cannot_write)
    });
    made.map_err(|e| match discard(reach, vec![uri]) {
        Ok(true) => e,
        _ => left_behind(e, name),
    })
}

/// Makes an empty file or folder and returns its address.
fn create(
    picker: &dyn FilePickerProvider,
    tree: &str,
    parent: Option<&str>,
    name: &str,
    mime: &str,
) -> Result<String, AppError> {
    let (uri, got) = (picker.create_document(tree, parent, name, mime)).map_err(|e| {
        if e.code == Problem::PermissionDenied.code() {
            cannot_write()
        } else {
            AppError::with(
                Problem::Unreachable,
                "The app that has this folder could not make a file in it.",
            )
        }
    })?;
    if got == name {
        return Ok(uri);
    }
    // With another name, it is not a part of a vault.
    picker.discard_document(&uri);
    Err(cannot_write())
}

/// Deletes what has these addresses. False if something may be left.
pub(super) fn discard(reach: &Reach, uris: Vec<String>) -> Result<bool, AppError> {
    let jobs = uris.into_iter().map(|uri| {
        let picker = reach.picker.clone();
        Box::new(move || Ok(picker.discard_document(&uri))) as Job<bool>
    });
    let mut all = true;
    reach.run(jobs.collect(), &|| false, &mut |deleted| {
        all &= deleted;
        Ok(())
    })?;
    Ok(all)
}

/// Deletes the folder and everything in it. False if something may be left.
fn remove(reach: &Reach, place: &Place, top: &Folder) -> bool {
    let files_in = |folder: &str| -> Result<(Vec<DocChild>, Vec<String>), AppError> {
        let children = list(reach, place, folder, &|| false)?.into_iter();
        let (folders, files): (Vec<_>, _) = children.partition(|child| child.mime == DIR_MIME);
        Ok((folders, files.into_iter().map(|file| file.uri).collect()))
    };
    let one_by_one = || -> Result<bool, AppError> {
        // `vault.pxh` first: without it, the rest is no vault.
        let (folders, files) = files_in(&top.id)?;
        discard(reach, files)?;
        for folder in folders {
            discard(reach, files_in(&folder.id)?.1)?;
            discard(reach, vec![folder.uri])?;
        }
        discard(reach, vec![top.uri.clone()])
    };
    // Not every app deletes a folder that is not empty.
    let deleted = match discard(reach, vec![top.uri.clone()]) {
        Ok(false) => one_by_one(),
        deleted => deleted,
    };
    deleted.unwrap_or(false)
}

/// Files on their way to the other app.
pub(super) struct Uploads {
    shared: Arc<Shared>,
    packs: Folder,
    should_stop: Box<dyn Fn() -> bool + Send + Sync>,
    progress: Box<dyn Fn(u64, u64) + Send + Sync>,
}

pub(super) type OnStored = Box<dyn Fn(&str, &str, &[u8]) + Send + Sync>;

/// What whoever writes files has to say about it.
pub(super) struct Hooks {
    /// Asked by who waits.
    pub(super) should_stop: Box<dyn Fn() -> bool + Send + Sync>,
    /// Gets the bytes that are written (one that is not read back yet counts
    /// half) and those there are in all. Only called by who waits.
    pub(super) progress: Box<dyn Fn(u64, u64) + Send + Sync>,
    /// Gets the name, the address and the content of a file that is there.
    /// Must not take long. Not called for one that was given up before.
    pub(super) stored: OnStored,
}

/// What the threads have.
struct Shared {
    picker: Arc<dyn FilePickerProvider>,
    tree: String,
    patience: Patience,
    state: Mutex<State>,
    changed: Condvar,
    stored: OnStored,
}

#[derive(Default)]
struct State {
    waiting: VecDeque<Upload>,
    /// What each thread does.
    writing: Vec<Option<Writing>>,
    /// Bytes of all these files.
    held: usize,
    written: Vec<Written>,
    /// The names of files that are being written and are to be deleted then.
    unwanted: HashSet<String>,
    /// Why it was given up.
    failed: Option<AppError>,
    is_over: bool,
}

struct Upload {
    folder: Folder,
    name: String,
    bytes: Vec<u8>,
}

#[derive(Clone)]
struct Writing {
    name: Arc<str>,
    /// When it was started, or something was last written or read back.
    since: Instant,
    bytes: u64,
}

struct Written {
    /// The id of its folder.
    folder: String,
    name: String,
    bytes: u64,
}

impl State {
    fn bytes(&self) -> u64 {
        let written = self.written.iter().map(|file| file.bytes);
        let writing = self.writing.iter().flatten().map(|file| file.bytes);
        written.chain(writing).sum()
    }

    /// Those that are written or are to be.
    fn all_bytes(&self) -> u64 {
        let written: u64 = self.written.iter().map(|file| file.bytes).sum();
        written + self.held as u64
    }

    fn is_idle(&self) -> bool {
        self.writing.iter().all(Option::is_none)
    }

    fn give_up(&mut self, why: AppError) {
        self.failed.get_or_insert(why);
        self.is_over = true;
        self.waiting.clear();
    }
}

impl Uploads {
    /// Starts the threads that write files into folders of this place.
    pub(super) fn start(
        reach: &Reach,
        place: &Place,
        packs: Folder,
        patience: Patience,
        hooks: Hooks,
    ) -> Result<Uploads, AppError> {
        let Hooks {
            should_stop,
            progress,
            stored,
        } = hooks;
        let shared = Arc::new(Shared {
            picker: reach.picker.clone(),
            tree: place.uri.clone(),
            patience,
            state: Mutex::new(State {
                writing: vec![None; THREADS],
                ..State::default()
            }),
            changed: Condvar::new(),
            stored,
        });
        // If a thread can't be started, dropping this ends the others.
        let uploads = Uploads {
            shared: shared.clone(),
            packs,
            should_stop,
            progress,
        };
        for me in 0..THREADS {
            let shared = shared.clone();
            std::thread::Builder::new()
                .name("pyxis-upload".into())
                .spawn(move || shared.work(me))
                .map_err(AppError::of)?;
        }
        Ok(uploads)
    }

    /// Writes a pack, as [`put`](Self::put).
    pub(super) fn put_pack(&self, id: &[u8; 16], bytes: Vec<u8>) -> Result<(), AppError> {
        self.put(&self.packs, pack_name(id), bytes)
    }

    /// This file is not needed any more, if it is still on its way.
    pub(super) fn forget(&self, name: &str) {
        let mut state = guard(&self.shared.state);
        let state = &mut *state;
        if let Some(at) = state.waiting.iter().position(|upload| upload.name == name)
            && let Some(upload) = state.waiting.remove(at)
        {
            state.held -= upload.bytes.len();
        } else if state.writing.iter().flatten().any(|w| &*w.name == name) {
            state.unwanted.insert(name.to_owned());
        }
    }

    /// Writes a file. Returns before that is done, unless there is much to
    /// write already.
    pub(super) fn put(
        &self,
        folder: &Folder,
        name: String,
        bytes: Vec<u8>,
    ) -> Result<(), AppError> {
        let mut state = guard(&self.shared.state);
        if let Some(e) = &state.failed {
            return Err(e.clone());
        }
        state.held += bytes.len();
        state.waiting.push_back(Upload {
            folder: folder.clone(),
            name,
            bytes,
        });
        drop(state);
        self.shared.changed.notify_all();
        self.wait_until(|state| state.held <= MAX_HELD)
    }

    pub(super) fn wait_for_all(&self) -> Result<(), AppError> {
        self.wait_until(|state| state.waiting.is_empty() && state.is_idle())
    }

    fn wait_until(&self, is_done: impl Fn(&State) -> bool) -> Result<(), AppError> {
        let stuck = self.shared.patience.stuck;
        loop {
            let mut state = guard(&self.shared.state);
            if state.failed.is_none() {
                if (self.should_stop)() {
                    state.give_up(AppError::kind(Problem::Cancelled));
                } else if (state.writing.iter().flatten()).any(|w| w.since.elapsed() > stuck) {
                    state.give_up(cannot_save());
                }
            }
            if let Some(e) = &state.failed {
                return Err(e.clone());
            }
            let (bytes, all, is_done) = (state.bytes(), state.all_bytes(), is_done(&state));
            if !is_done {
                let waited = self.shared.changed.wait_timeout(state, LOOK_EVERY);
                drop(waited.unwrap_or_else(PoisonError::into_inner));
            }
            (self.progress)(bytes, all);
            if is_done {
                return Ok(());
            }
        }
    }

    /// Why files were not written.
    pub(super) fn error(&self) -> Option<AppError> {
        guard(&self.shared.state).failed.clone()
    }

    /// Nothing more is written after this, if it returns true. False if the
    /// other app is stuck, or `leave` said not to wait for it any longer.
    pub(super) fn stop(&self, leave: &dyn Fn() -> bool) -> bool {
        let mut state = guard(&self.shared.state);
        state.is_over = true;
        state.waiting.clear();
        self.shared.changed.notify_all();
        let give_up_at = Instant::now() + self.shared.patience.stop;
        while !state.is_idle() && Instant::now() < give_up_at && !leave() {
            let waited = self.shared.changed.wait_timeout(state, LOOK_EVERY);
            state = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
        state.is_idle()
    }
}

impl Drop for Uploads {
    /// The threads end.
    fn drop(&mut self) {
        guard(&self.shared.state).is_over = true;
        self.shared.changed.notify_all();
    }
}

impl PackTarget for Uploads {
    fn write(&self, id: [u8; 16], bytes: Vec<u8>) -> Result<(), ContainerError> {
        self.put_pack(&id, bytes).map_err(|e| failed(&e))
    }

    fn finish(&self) -> Result<(), ContainerError> {
        self.wait_for_all().map_err(|e| failed(&e))
    }
}

/// [`Uploads::error`] says more.
pub(super) fn failed(e: &AppError) -> ContainerError {
    if e.code == Problem::Cancelled.code() {
        ContainerError::Cancelled
    } else {
        ContainerError::Unreachable
    }
}

fn cannot_save() -> AppError {
    let mut e = AppError::with(
        Problem::Unreachable,
        "The copy was stopped, because the other app could not save a file.",
    );
    e.hint = "Check the internet connection, and that there is enough space on the server. Then \
              try again. This vault was not changed."
        .into();
    e
}

impl Shared {
    fn work(&self, me: usize) {
        while let Some(upload) = self.next(me) {
            let mut uri = None;
            let result = self.store(me, &upload, &mut uri);
            let mut state = guard(&self.state);
            // Nobody would know of a pack that is there after it was given up.
            // A root was given up only if nobody could wait for it any longer,
            // and all that it needs is there.
            let is_pack = pack_id(&upload.name).is_some();
            let is_unwanted = state.unwanted.remove(&upload.name) || (is_pack && state.is_over);
            if result.is_err() || is_unwanted {
                drop(state);
                if let Some(uri) = &uri {
                    // If that does not work, it is a file that no vault lists.
                    self.picker.discard_document(uri);
                }
                state = guard(&self.state);
            } else if let Some(uri) = &uri {
                (self.stored)(&upload.name, uri, &upload.bytes);
            }
            state.writing[me] = None;
            state.held -= upload.bytes.len();
            match result {
                Ok(()) => state.written.push(Written {
                    folder: upload.folder.id,
                    name: upload.name,
                    bytes: upload.bytes.len() as u64,
                }),
                Err(_) if is_unwanted => {}
                Err(e) => state.give_up(e),
            }
            drop(state);
            self.changed.notify_all();
        }
    }

    fn next(&self, me: usize) -> Option<Upload> {
        let mut state = guard(&self.state);
        loop {
            if state.is_over {
                return None;
            }
            if let Some(upload) = state.waiting.pop_front() {
                state.writing[me] = Some(Writing {
                    name: upload.name.as_str().into(),
                    since: Instant::now(),
                    bytes: 0,
                });
                return Some(upload);
            }
            state = (self.changed.wait(state)).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// This thread has written and read back so many bytes of its file, in
    /// all. Whether to go on.
    fn moved(&self, me: usize, bytes: usize) -> bool {
        let mut state = guard(&self.state);
        if let Some(writing) = &mut state.writing[me] {
            writing.since = Instant::now();
            writing.bytes = bytes as u64 / 2;
        }
        !state.is_over
    }

    /// `uri` is the address of the file, if there is one now.
    fn store(&self, me: usize, upload: &Upload, uri: &mut Option<String>) -> Result<(), AppError> {
        let mut result = self.try_to_store(me, upload, false, uri);
        for pause in self.patience.pauses {
            match &result {
                Err(e) if e.code != Problem::DiskFull.code() => {}
                _ => break,
            }
            if !self.pause(me, 0, pause) {
                break;
            }
            result = self.try_to_store(me, upload, true, uri);
        }
        result
    }

    /// False if there is no need to go on afterwards. `bytes` is as for
    /// [`moved`](Self::moved).
    fn pause(&self, me: usize, bytes: usize, pause: Duration) -> bool {
        let until = Instant::now() + pause;
        while self.moved(me, bytes) {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return true;
            }
            std::thread::sleep(left.min(LOOK_EVERY));
        }
        false
    }

    fn try_to_store(
        &self,
        me: usize,
        upload: &Upload,
        is_again: bool,
        made: &mut Option<String>,
    ) -> Result<(), AppError> {
        let picker = &*self.picker;
        // The other app may have made the file and then lost its connection.
        // Another one would get another name.
        let old = if is_again {
            (picker.list_tree_children(&self.tree, &upload.folder.id))
                .map_err(|_| cannot_save())?
                .into_iter()
                .find(|child| child.name == upload.name)
                .map(|child| child.uri)
        } else {
            None
        };
        let uri = match old {
            Some(uri) => uri,
            None => {
                let parent = Some(upload.folder.uri.as_str());
                create(picker, &self.tree, parent, &upload.name, FILE_MIME)?
            }
        };
        *made = Some(uri.clone());
        let mut file = picker.open_content_write(&uri).map_err(|_| cannot_save())?;
        let mut written = 0;
        let result = (upload.bytes.chunks(PIECE)).try_for_each(|piece| {
            if !self.moved(me, written) {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            written += piece.len();
            file.write_all(piece)
        });
        self.moved(me, written);
        result
            .and_then(|()| finish_file(file))
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded => {
                    AppError::with(
                        Problem::DiskFull,
                        "There is not enough space for the copy in that folder.",
                    )
                }
                _ => cannot_save(),
            })?;
        self.read_back(me, &uri, &upload.bytes)
    }

    /// Whether the other app has exactly these bytes.
    fn read_back(&self, me: usize, uri: &str, bytes: &[u8]) -> Result<(), AppError> {
        let settle = self.patience.settle;
        let (mut same, mut since) = (0, Instant::now());
        loop {
            let before = same;
            if !self.compare(me, uri, bytes, &mut same) {
                return Err(cannot_save());
            }
            if same == bytes.len() {
                return Ok(());
            }
            // The app may still be writing the rest, or have lost its
            // connection.
            if same > before {
                since = Instant::now();
            }
            if since.elapsed() >= settle || !self.pause(me, bytes.len() + same, settle / 15) {
                return Err(cannot_save());
            }
        }
    }

    /// Goes on reading after the first `same` bytes, as far as that works.
    /// False if it found something else than `bytes`.
    fn compare(&self, me: usize, uri: &str, bytes: &[u8], same: &mut usize) -> bool {
        let Ok(mut file) = self.picker.open_content_read(uri) else {
            return true;
        };
        if *same > 0 && file.seek(SeekFrom::Start(*same as u64)).is_err() {
            // It is a pipe, which starts at the beginning.
            *same = 0;
        }
        let mut piece = vec![0; PIECE];
        for want in bytes[*same..].chunks(PIECE) {
            let got = &mut piece[..want.len()];
            if !self.moved(me, bytes.len() + *same) || file.read_exact(got).is_err() {
                return true;
            }
            if got != want {
                return false;
            }
            *same += want.len();
        }
        true
    }
}
