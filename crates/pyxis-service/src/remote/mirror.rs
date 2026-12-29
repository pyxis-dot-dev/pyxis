//! What the phone has of a vault in another app: a copy of `vault.pxh` and of
//! all roots, and where they are from.
//!
//! The folder looks like a vault folder without packs, so everything that
//! looks at `vault.pxh`, locks the folder or knows a vault by its path works
//! as with any other vault. It is a copy: it can be deleted at any time.

use super::fetch::{Opener, RemotePack};
use super::upload::{self, Folder};
use crate::errors::AppError;
use crate::providers::FilePickerProvider;
use crate::tree::{DIR_MIME, DocChild, FLAG_DIR_SUPPORTS_CREATE};
use pyxis_core::container::{PACKS_DIR, ROOT_LEN, ROOTS_DIR, is_root_name, pack_id};
use pyxis_core::problem::Problem;
use pyxis_core::store::{self, CONTAINER_FILE, HEADER_FILE};
use pyxis_core::vault::{Header, Layout, MAX_HEADER_LEN};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PLACE_FILE: &str = "remote.json";
const PLACE_VERSION: u32 = 1;
/// Files that are fetched at the same time.
const THREADS: usize = 4;
const LOOK_EVERY: Duration = Duration::from_millis(100);

/// The folder in the other app.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Place {
    version: u32,
    /// Its address. It may have the name of a server in it, so it is not
    /// shown and not logged.
    pub(super) uri: String,
    /// The id of the folder in that app.
    pub(super) root: String,
    /// What the app calls it.
    pub(super) name: String,
}

/// The app that has the folder with this address.
fn app_of(uri: &str) -> Option<&str> {
    uri.strip_prefix("content://")?.split('/').next()
}

impl Place {
    pub(super) fn new(uri: String, root: String, name: String) -> Place {
        let version = PLACE_VERSION;
        #[rustfmt::skip]
        let place = Place { version, uri, root, name };
        place
    }

    /// Whether it is the same folder, maybe with another address: the user can
    /// choose it, or one that it is in.
    pub(super) fn is_same_folder(&self, other: &Place) -> bool {
        self.root == other.root && app_of(&self.uri) == app_of(&other.uri)
    }

    /// Where the vault that is mirrored in `dir` is.
    pub(super) fn of(dir: &Path) -> Option<Place> {
        let place = fs::read(dir.join(PLACE_FILE)).ok()?;
        let place: Place = serde_json::from_slice(&place).ok()?;
        (place.version == PLACE_VERSION).then_some(place)
    }

    /// Makes the folder `dir` for the copy.
    pub(super) fn save(&self, dir: &Path) -> io::Result<()> {
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent)?;
        }
        store::create_private_dir(dir)?;
        self.update(dir)
    }

    /// The copy in `dir` is of the vault in this folder.
    pub(super) fn update(&self, dir: &Path) -> io::Result<()> {
        store::write_file_atomic(dir, PLACE_FILE, &serde_json::to_vec(self)?)
    }
}

/// How to get at the files of the other app, and for how long to try.
#[derive(Clone)]
pub(super) struct Reach {
    pub(super) picker: Arc<dyn FilePickerProvider>,
    pub(super) patience: Duration,
}

pub(super) fn unreachable() -> AppError {
    AppError::kind(Problem::Unreachable)
}

pub(super) type Job<T> = Box<dyn FnOnce() -> Result<T, AppError> + Send>;

impl Reach {
    pub(super) fn opener(&self) -> Opener {
        let picker = self.picker.clone();
        Arc::new(move |uri| picker.open_content_read(uri))
    }

    /// Does the jobs on other threads, which the other app may keep for ever.
    /// `each` gets the results in any order. The first error ends it.
    pub(super) fn run<T: Send + 'static>(
        &self,
        jobs: Vec<Job<T>>,
        should_stop: &dyn Fn() -> bool,
        each: &mut dyn FnMut(T) -> Result<(), AppError>,
    ) -> Result<(), AppError> {
        let mut left = jobs.len();
        let threads = left.min(THREADS);
        let jobs = Arc::new(Mutex::new(VecDeque::from(jobs)));
        let (sender, results) = mpsc::channel();
        for _ in 0..threads {
            let (jobs, sender) = (jobs.clone(), sender.clone());
            std::thread::Builder::new()
                .name("pyxis-remote".into())
                .spawn(move || {
                    loop {
                        let job = crate::guard(&jobs).pop_front();
                        let Some(job) = job else { return };
                        if sender.send(job()).is_err() {
                            return;
                        }
                    }
                })
                .map_err(AppError::of)?;
        }
        drop(sender);
        let done = (|| {
            let mut last = Instant::now();
            while left > 0 {
                if should_stop() {
                    return Err(AppError::kind(Problem::Cancelled));
                }
                match results.recv_timeout(LOOK_EVERY) {
                    Ok(result) => {
                        each(result?)?;
                        left -= 1;
                        last = Instant::now();
                    }
                    Err(RecvTimeoutError::Timeout) if last.elapsed() < self.patience => {}
                    Err(_) => return Err(unreachable()),
                }
            }
            Ok(())
        })();
        // For the threads that are still there.
        crate::guard(&jobs).clear();
        done
    }

    pub(super) fn list(&self, place: &Place, folder: &str) -> Job<Vec<DocChild>> {
        let (picker, uri, folder) = (self.picker.clone(), place.uri.clone(), folder.to_owned());
        Box::new(move || {
            twice(|| picker.list_tree_children(&uri, &folder)).map_err(|e| match e.code {
                "permission-denied" => no_permission(),
                "not-on-this-device" => e,
                _ => unreachable(),
            })
        })
    }

    /// Reads a file of at most `max` bytes. The other app says that it has
    /// `len` bytes, or 0 if it does not know.
    fn read(&self, uri: String, len: u64, max: usize) -> Job<Vec<u8>> {
        let open = self.opener();
        Box::new(move || {
            twice(|| {
                let mut file = open(&uri)?;
                let mut bytes = Vec::new();
                let read = if len > 0 && len <= max as u64 {
                    // Not one byte more: that is an error in some apps.
                    bytes.resize(len as usize, 0);
                    file.read_exact(&mut bytes)
                } else {
                    let mut file = file.take(max as u64 + 1);
                    file.read_to_end(&mut bytes).map(drop)
                };
                read.map_err(|_| unreachable())?;
                Ok(bytes)
            })
            .map_err(|_| unreachable())
        })
    }
}

/// Once more if it fails: a connection may have been closed by the server.
fn twice<T>(f: impl Fn() -> Result<T, AppError>) -> Result<T, AppError> {
    f().or_else(|_| f())
}

/// The other app was removed, or its permission for this folder is gone.
fn no_permission() -> AppError {
    let mut e = AppError::with(
        Problem::Unreachable,
        "Pyxis is not allowed to read this vault's folder in the other app any more.",
    );
    e.hint = "Check that the app is still installed. Then take the vault off the list and open it \
              from the other app again."
        .into();
    e
}

/// Where new files of the vault go.
#[derive(Clone)]
pub(super) struct Folders {
    pub(super) packs: Folder,
    pub(super) roots: Folder,
    /// The other app says that files can be made in both.
    pub(super) take_files: bool,
}

/// What the other app has besides the files that are copied.
pub(super) struct There {
    pub(super) packs: HashMap<[u8; 16], RemotePack>,
    pub(super) folders: Folders,
}

/// The files of a vault that the other app has.
struct Found {
    folders: Folders,
    header: Vec<u8>,
    roots: Vec<DocChild>,
    packs: Vec<DocChild>,
}

fn find(place: &Place, reach: &Reach, should_stop: &dyn Fn() -> bool) -> Result<Found, AppError> {
    let mut top = Vec::new();
    let mut into = |files| {
        top = files;
        Ok(())
    };
    reach.run(vec![reach.list(place, &place.root)], should_stop, &mut into)?;
    let named = |name: &str| top.iter().find(|child| child.name == name);
    let Some(header) = named(HEADER_FILE) else {
        let mut e = AppError::with(Problem::NotAVault, "There is no vault in this folder.");
        e.hint = format!("Choose the vault's own folder, the one with {HEADER_FILE} in it.");
        return Err(e);
    };
    let folder = |name| named(name).filter(|child| child.mime == DIR_MIME);
    let (Some(roots), Some(packs)) = (folder(ROOTS_DIR), folder(PACKS_DIR)) else {
        return Err(if named(CONTAINER_FILE).is_some() {
            single_file()
        } else {
            AppError::kind(Problem::NotSynced)
        });
    };

    enum Part {
        Header(Vec<u8>),
        Roots(Vec<DocChild>),
        Packs(Vec<DocChild>),
    }
    let of = |folder: &DocChild| Folder {
        id: folder.id.clone(),
        uri: folder.uri.clone(),
    };
    let mut found = Found {
        folders: Folders {
            packs: of(packs),
            roots: of(roots),
            take_files: (packs.flags & roots.flags & FLAG_DIR_SUPPORTS_CREATE) != 0,
        },
        header: Vec::new(),
        roots: Vec::new(),
        packs: Vec::new(),
    };
    let mut take = |part| {
        match part {
            Part::Header(bytes) => found.header = bytes,
            Part::Roots(files) => found.roots = files,
            Part::Packs(files) => found.packs = files,
        }
        Ok(())
    };
    let header = reach.read(header.uri.clone(), header.size, MAX_HEADER_LEN);
    let roots = reach.list(place, &roots.id);
    let packs = reach.list(place, &packs.id);
    let jobs: Vec<Job<Part>> = vec![
        Box::new(move || header().map(Part::Header)),
        // A save writes its packs first. So the packs of each of these roots
        // are in a list that is made later, if they are there at all.
        Box::new(move || roots().map(Part::Roots)),
    ];
    reach.run(jobs, should_stop, &mut take)?;
    let jobs: Vec<Job<Part>> = vec![Box::new(move || packs().map(Part::Packs))];
    reach.run(jobs, should_stop, &mut take)?;
    Ok(found)
}

pub(super) fn single_file() -> AppError {
    let mut e = AppError::with(
        Problem::NotOnThisDevice,
        "This vault is one large file. Only a vault that was made for a synced folder can be \
         opened from another app.",
    );
    e.hint = "On a computer, open the vault and copy it into one for a synced folder. Then put \
              that one on the server."
        .into();
    e
}

/// Reads the `vault.pxh` that is there now.
pub(super) fn read_header(
    place: &Place,
    reach: &Reach,
    should_stop: &dyn Fn() -> bool,
) -> Result<Vec<u8>, AppError> {
    let top = upload::list(reach, place, &place.root, should_stop)?;
    let header = (top.into_iter())
        .find(|child| child.name == HEADER_FILE)
        .ok_or_else(|| AppError::kind(Problem::VaultChanged))?;
    let read = reach.read(header.uri, header.size, MAX_HEADER_LEN);
    upload::one(reach, read, should_stop)
}

/// Brings the copy in `dir` up to date, and returns what else there is.
/// `progress` gets how many of the new roots are here.
pub(super) fn update(
    dir: &Path,
    place: &Place,
    reach: &Reach,
    should_stop: &dyn Fn() -> bool,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<There, AppError> {
    let found = find(place, reach, should_stop)?;
    let header = Header::from_bytes(&found.header).map_err(AppError::of)?;
    if header.container().layout == Layout::SingleFile {
        return Err(single_file());
    }
    let roots_dir = dir.join(ROOTS_DIR);
    fs::create_dir_all(&roots_dir).map_err(AppError::of)?;
    let mut here = roots_in(&roots_dir).map_err(AppError::of)?;
    let mut to_read = Vec::new();
    let mut names = HashSet::new();
    for root in found
        .roots
        .into_iter()
        .filter(|root| is_root_name(&root.name))
    {
        names.insert(root.name.clone());
        if here.get(&root.name) == Some(&u64::from(ROOT_LEN)) {
            continue;
        }
        if root.size == u64::from(ROOT_LEN) {
            let read = reach.read(root.uri, root.size, ROOT_LEN as usize);
            let name = root.name;
            let job: Job<_> = Box::new(move || Ok((name, read()?)));
            to_read.push(job);
        } else {
            // It is still being uploaded. An empty file says that there is a
            // save that can't be read yet.
            fs::write(roots_dir.join(&root.name), []).map_err(AppError::of)?;
        }
    }
    let total = to_read.len() as u64;
    let mut done = 0;
    progress(done, total);
    reach.run(to_read, should_stop, &mut |(name, bytes)| {
        store::write_file_atomic(&roots_dir, &name, &bytes).map_err(AppError::of)?;
        done += 1;
        progress(done, total);
        Ok(())
    })?;
    // Only now, with everything here that they were replaced by.
    here.retain(|name, _| !names.contains(name));
    for name in here.keys() {
        remove_file(&roots_dir.join(name)).map_err(AppError::of)?;
    }
    if fs::read(dir.join(HEADER_FILE)).ok().as_ref() != Some(&found.header) {
        store::write_file_atomic(dir, HEADER_FILE, &found.header).map_err(AppError::of)?;
    }
    let packs = found.packs.into_iter().filter_map(|pack| {
        let (uri, bytes) = (pack.uri.into(), pack.size);
        Some((pack_id(&pack.name)?, RemotePack { uri, bytes }))
    });
    Ok(There {
        packs: packs.collect(),
        folders: found.folders,
    })
}

/// The roots in this folder and their lengths.
fn roots_in(dir: &Path) -> io::Result<HashMap<String, u64>> {
    let mut found = HashMap::new();
    for item in fs::read_dir(dir)? {
        let item = item?;
        if let Ok(name) = item.file_name().into_string()
            && is_root_name(&name)
        {
            found.insert(name, item.metadata()?.len());
        }
    }
    Ok(found)
}

fn remove_file(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Deletes the copy, and last of all the file that says that it is one. So if
/// this fails halfway, it can be done again.
pub(super) fn delete(dir: &Path) -> io::Result<()> {
    for item in fs::read_dir(dir)? {
        let item = item?;
        if item.file_type()?.is_dir() {
            fs::remove_dir_all(item.path())?;
        } else if item.file_name() != PLACE_FILE {
            fs::remove_file(item.path())?;
        }
    }
    remove_file(&dir.join(PLACE_FILE))?;
    fs::remove_dir(dir)
}

/// The folders in `parent` that are copies of a vault in another app.
pub(super) fn all_in(parent: &Path) -> Vec<(PathBuf, Place)> {
    let items = fs::read_dir(parent).into_iter().flatten().flatten();
    let mut found: Vec<_> = items
        .filter_map(|item| Some((item.path(), Place::of(&item.path())?)))
        .collect();
    found.sort_by(|(a, _), (b, _)| a.cmp(b));
    found
}
