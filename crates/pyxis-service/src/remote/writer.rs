//! Saves changes of the open vault in another app, where the vault is.
//!
//! pyxis-core decides what is written and when ([`PackPlace`]): new packs, and
//! when all of them are there, the root that lists them. No file that is there
//! is ever changed, so a save that is cut short leaves the vault as it was.
//! What it leaves behind is deleted if that works. If not, a computer does it
//! when it cleans up the vault.
//!
//! Whoever saves waits, but not after the vault was locked. Cancel ends it too,
//! until the root is on its way: from then on, only the other app can say
//! whether the change is saved.

use super::fetch::Fetcher;
use super::mirror::{self, Folders, Place, Reach};
use super::upload::{self, Hooks, Patience, Uploads, failed};
use crate::errors::AppError;
use crate::operation::Operations;
use crate::providers::EventSink;
use crate::tree::DocChild;
use crate::{Progress, ProgressUnit, guard};
use pyxis_core::container::{
    Ahead, ContainerError, PackPage, PackPlace, PackSource, SourceError, pack_id, pack_name,
    root_name,
};
use pyxis_core::problem::Problem;
use pyxis_core::vault::Header;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const LABEL: &str = "Saving on the server…";
/// A save that is done sooner shows nothing.
const SHOW_AFTER: Duration = Duration::from_secs(1);

pub(super) struct Writer {
    reach: Reach,
    place: Place,
    folders: Folders,
    patience: Patience,
    packs: Arc<Fetcher>,
    /// The files on their way. A new one is made after something went wrong.
    uploads: Mutex<Option<Arc<Uploads>>>,
    wait: Arc<Wait>,
    trash: Arc<Mutex<Trash>>,
    /// What went wrong with the last save, for the user.
    error: Mutex<Option<AppError>>,
}

/// Somebody waits for the other app.
struct Wait {
    operations: Arc<Operations>,
    events: Arc<dyn EventSink>,
    /// The vault was locked.
    is_closed: AtomicBool,
    /// It is too late for Cancel.
    is_final: AtomicBool,
    bar: Mutex<Bar>,
}

/// The progress bar of a save.
#[derive(Default)]
struct Bar {
    /// Since when somebody waits. Nobody does if there is none.
    since: Option<Instant>,
    /// What was written before that.
    before: Option<u64>,
    is_shown: bool,
}

/// Addresses of files that are to be deleted, which nobody waits for.
#[derive(Default)]
struct Trash {
    uris: Vec<String>,
    /// A thread is at it.
    is_busy: bool,
}

impl Wait {
    fn is_closed(&self) -> bool {
        self.is_closed.load(Ordering::SeqCst)
    }

    fn should_stop(&self) -> bool {
        let is_final = self.is_final.load(Ordering::SeqCst);
        self.is_closed() || (!is_final && self.operations.is_cancelled_here())
    }

    fn show(&self, done: u64, total: u64) {
        let mut bar = guard(&self.bar);
        let before = *bar.before.get_or_insert(done);
        let is_long = (bar.since).is_some_and(|since| since.elapsed() >= SHOW_AFTER);
        if !is_long || self.is_closed() {
            return;
        }
        bar.is_shown = true;
        self.events.progress(Progress {
            label: LABEL.into(),
            done: done.saturating_sub(before),
            total: total.saturating_sub(before),
            cancellable: !self.is_final.load(Ordering::SeqCst) && self.operations.is_running_here(),
            unit: ProgressUnit::Bytes,
        });
    }

    /// Runs `f`, which waits, with a progress bar if that takes long.
    fn with_bar<T>(&self, f: impl FnOnce() -> T) -> T {
        *guard(&self.bar) = Bar {
            since: Some(Instant::now()),
            ..Bar::default()
        };
        let result = f();
        let bar = std::mem::take(&mut *guard(&self.bar));
        // An operation goes on with its own.
        if bar.is_shown && !self.is_closed() && !self.operations.is_running() {
            self.events.progress(Progress {
                label: String::new(),
                done: 0,
                total: 0,
                cancellable: false,
                unit: ProgressUnit::Bytes,
            });
        }
        result
    }
}

impl Writer {
    pub(super) fn new(
        reach: Reach,
        place: Place,
        folders: Folders,
        patience: Patience,
        packs: Arc<Fetcher>,
        operations: Arc<Operations>,
        events: Arc<dyn EventSink>,
    ) -> Writer {
        Writer {
            reach,
            place,
            folders,
            patience,
            packs,
            uploads: Mutex::default(),
            wait: Arc::new(Wait {
                operations,
                events,
                is_closed: AtomicBool::new(false),
                is_final: AtomicBool::new(false),
                bar: Mutex::default(),
            }),
            trash: Arc::default(),
            error: Mutex::default(),
        }
    }

    /// Nobody waits any more, and nothing new is written.
    pub(super) fn close(&self) {
        self.wait.is_closed.store(true, Ordering::SeqCst);
    }

    /// Why the last save did not work, if nobody was told yet.
    pub(super) fn take_error(&self) -> Option<AppError> {
        guard(&self.error).take()
    }

    fn uploads(&self) -> Result<Arc<Uploads>, AppError> {
        let mut uploads = guard(&self.uploads);
        if let Some(uploads) = &*uploads {
            return Ok(uploads.clone());
        }
        let (stop, show, packs) = (self.wait.clone(), self.wait.clone(), self.packs.clone());
        let new = Uploads::start(
            &self.reach,
            &self.place,
            self.folders.packs.clone(),
            self.patience,
            Hooks {
                should_stop: Box::new(move || stop.should_stop()),
                progress: Box::new(move |done, total| show.show(done, total)),
                stored: Box::new(move |name, uri, bytes| {
                    if let Some(id) = pack_id(name) {
                        packs.add_pack(id, uri, bytes);
                    }
                }),
            },
        )?;
        Ok(uploads.insert(Arc::new(new)).clone())
    }

    /// Keeps for the user what went wrong.
    fn told<T>(&self, result: Result<T, AppError>) -> Result<T, ContainerError> {
        result.map_err(|e| {
            let why = failed(&e);
            if matches!(why, ContainerError::Unreachable) {
                *guard(&self.error) = Some(not_saved(&e));
            }
            why
        })
    }

    fn root_there(&self, name: &str) -> Result<Option<DocChild>, AppError> {
        let is_closed = || self.wait.is_closed();
        let there = upload::list(&self.reach, &self.place, &self.folders.roots.id, &is_closed)?;
        Ok(there.into_iter().find(|child| child.name == name))
    }

    /// Whether it is certain that this root is not there.
    fn is_root_gone(&self, name: &str) -> Result<bool, AppError> {
        let uploads = guard(&self.uploads).take();
        let is_closed = || self.wait.is_closed();
        if is_closed() || uploads.is_some_and(|uploads| !uploads.stop(&is_closed)) {
            return Ok(false);
        }
        let Some(root) = self.root_there(name)? else {
            return Ok(true);
        };
        upload::discard(&self.reach, vec![root.uri])?;
        Ok(self.root_there(name)?.is_none())
    }

    /// Deletes a file some time.
    fn throw_away(&self, uri: String) {
        let mut trash = guard(&self.trash);
        trash.uris.push(uri);
        if trash.is_busy {
            return;
        }
        let (picker, all) = (self.reach.picker.clone(), self.trash.clone());
        let thread = std::thread::Builder::new().name("pyxis-discard".into());
        let started = thread.spawn(move || {
            loop {
                let next = {
                    let mut trash = guard(&all);
                    let next = trash.uris.pop();
                    trash.is_busy = next.is_some();
                    next
                };
                let Some(uri) = next else { return };
                // If that does not work, it is a file that no vault lists.
                picker.discard_document(&uri);
            }
        });
        trash.is_busy = started.is_ok();
    }
}

impl PackSource for Writer {
    fn packs(&self) -> Vec<([u8; 16], u64)> {
        self.packs.packs()
    }

    fn read(&self, page: PackPage, ahead: Ahead<'_>) -> Result<Vec<u8>, SourceError> {
        self.packs.read(page, ahead)
    }

    fn forget(&self, page: PackPage) -> bool {
        self.packs.forget(page)
    }
}

impl PackPlace for Writer {
    fn write_pack(&self, id: [u8; 16], bytes: Vec<u8>) -> Result<(), ContainerError> {
        self.told((self.uploads()).and_then(|uploads| uploads.put_pack(&id, bytes)))
    }

    fn wait_for(&self, packs: &[[u8; 16]]) -> Result<(), ContainerError> {
        let uploads = guard(&self.uploads).clone();
        if let Some(uploads) = uploads {
            self.told(self.wait.with_bar(|| uploads.wait_for_all()))?;
        }
        // One of them may have failed before, when nobody asked.
        let there = self.packs.packs();
        let is_there = |id: &[u8; 16]| there.iter().any(|(there, _)| there == id);
        self.told(if packs.iter().all(is_there) {
            Ok(())
        } else {
            Err(mirror::unreachable())
        })
    }

    fn write_root(&self, id: [u8; 16], bytes: &[u8]) -> Result<(), ContainerError> {
        self.wait.is_final.store(true, Ordering::SeqCst);
        let result = self.uploads().and_then(|uploads| {
            self.wait.with_bar(|| {
                uploads.put(&self.folders.roots, root_name(&id), bytes.to_vec())?;
                uploads.wait_for_all()
            })
        });
        self.wait.is_final.store(false, Ordering::SeqCst);
        self.told(result)
    }

    fn delete_root(&self, id: [u8; 16]) -> bool {
        let is_gone = self.is_root_gone(&root_name(&id)).unwrap_or(false);
        if !is_gone {
            *guard(&self.error) = Some(maybe_saved());
        }
        is_gone
    }

    fn delete_pack(&self, id: [u8; 16]) {
        let mut uploads = guard(&self.uploads);
        if let Some(current) = &*uploads {
            current.forget(&pack_name(&id));
            if current.error().is_some() {
                // The next save starts over.
                *uploads = None;
            }
        }
        drop(uploads);
        if let Some(pack) = self.packs.remove_pack(&id) {
            self.throw_away(pack.uri.to_string());
        }
    }

    fn read_header(&self) -> Result<Vec<u8>, ContainerError> {
        let should_stop = || self.wait.should_stop();
        let header = mirror::read_header(&self.place, &self.reach, &should_stop);
        match header {
            Err(e) if e.code == Problem::VaultChanged.code() => Err(ContainerError::ChangedOnDisk),
            // Neither may a file be taken for one that is only there in part.
            Ok(bytes) if Header::from_bytes(&bytes).is_err() => Err(ContainerError::ChangedOnDisk),
            header => self.told(header),
        }
    }
}

/// Because of `e`, a change was not saved.
fn not_saved(e: &AppError) -> AppError {
    let (problem, hint) = if e.code == Problem::DiskFull.code() {
        (
            Problem::DiskFull,
            "There is not enough space on the server. Make room there, and try again.",
        )
    } else if e.code == Problem::PermissionDenied.code() {
        (
            Problem::PermissionDenied,
            "The app that connects to the server does not let Pyxis make files in the vault's \
             folder. Check there whether you can change files. Then open the vault from the \
             server again.",
        )
    } else {
        (
            Problem::Unreachable,
            "Check the internet connection, and that the app that connects to the server can \
             change files there. Then try again. The vault is as it was before.",
        )
    };
    let mut e = AppError::with(problem, "This could not be saved on the server.");
    e.hint = hint.into();
    e
}

/// Nobody knows whether the last change was saved.
fn maybe_saved() -> AppError {
    let mut e = AppError::with(
        Problem::Unreachable,
        "The connection broke while this was saved on the server, so it may be saved or not.",
    );
    e.hint = "Nothing else in the vault was changed. When the server can be reached again, look \
              for changes to see what is in the vault."
        .into();
    e
}
