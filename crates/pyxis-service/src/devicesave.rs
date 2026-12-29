//! Android: "Save to device". Decrypts vault files straight into documents
//! the user creates with Android's own pickers (Storage Access Framework):
//!
//! * One file: the "Save as" picker (ACTION_CREATE_DOCUMENT), with the
//!   file's name and type suggested.
//! * Several files, folders, or both: the folder picker
//!   (ACTION_OPEN_DOCUMENT_TREE), once. Each selected folder is recreated
//!   inside it with its sub-folders (DocumentsContract.createDocument with
//!   the folder type), then one new document per file. The vault's own
//!   folder walk finds the files (files.rs `export_jobs`, as Export). The
//!   app holding the folder picks a free name ("photo (1).jpg",
//!   "Trip (1)") if one is taken.
//!
//! Each document is opened for writing as a file descriptor from Android's
//! ContentResolver (through the fs plugin, like the import side in
//! mobile.rs), and the vault writes into it page by page: at most one
//! page of plaintext is in memory at a time (pyxis-core zeroizes it), and
//! nothing is written anywhere else (no temp copy, no cache). A file that
//! fails or is cancelled half-way is deleted again; after a cancel, the
//! folders this save created that are still empty are deleted too.
//!
//! The copies are NOT encrypted; the page says so before every save.
//! Computers keep their own Export (lib.rs `export_entry`, files.rs
//! `fm_export`), unchanged: [`crate::Feature::SaveToDevice`] is Android only.
//!
//! The loop below is plain code over a [`Target`], so the Linux test run
//! checks it with an in-memory target (Android's is in mobile.rs).

// Only Android calls the command's helpers; the tests use them everywhere.
#![cfg_attr(not(target_os = "android"), allow(dead_code))]

use crate::errors::AppError;
use crate::files::{ExportJob, ItemRef, sources};
use pyxis_core::ops;
use pyxis_core::ops::Source;
use pyxis_core::problem::Problem;
use pyxis_core::vault::EntryId;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::io::{self, Write};

/// One thing to save: a file, or (a folder's marker) just its folder.
#[derive(Debug, Clone)]
pub struct Job {
    pub id: EntryId,
    /// Folders to create under the picked one, outermost first, each a
    /// cleaned plain name ("Trip", "day1"). Empty = straight into it.
    pub dirs: Vec<String>,
    /// The file's cleaned name; `None` = only the folder (an empty one).
    pub file: Option<String>,
    pub size: u64,
}

impl Job {
    /// "Trip/day1/a.jpg", for messages.
    fn shown(&self) -> String {
        let mut parts = self.dirs.clone();
        parts.push(self.file.clone().unwrap_or_default());
        parts.join("/")
    }
}

/// The MIME type of a folder (DocumentsContract.Document.MIME_TYPE_DIR).
pub const MIME_DIR: &str = "vnd.android.document/directory";

/// A new document, opened for writing.
pub struct Created<W> {
    /// The name it got (the provider may have changed it), for the summary.
    pub shown: String,
    /// What `discard` needs to delete it again (Android: its address,
    /// memory only, never shown or logged).
    pub key: String,
    pub out: W,
}

/// Where decrypted files go. `dir` is a folder made by `make_dir`, `None`
/// = the picked folder (or the picked file).
pub trait Target {
    type Out: Write;
    /// Creates a new, empty document for `name` (a plain file name).
    fn create(
        &mut self,
        dir: Option<&str>,
        name: &str,
        mime: &str,
    ) -> Result<Created<Self::Out>, AppError>;
    /// Creates a new folder `name`; answers its key.
    fn make_dir(&mut self, dir: Option<&str>, name: &str) -> Result<String, AppError>;
    /// Makes everything written so far durable and closes the document.
    fn finish(&mut self, out: Self::Out) -> io::Result<()>;
    /// Deletes a document (a file that failed half-way, or a folder this
    /// save created that is still empty). Best effort.
    fn discard(&mut self, key: &str) -> bool;
}

/// A file (or folder, ending in "/") that wasn't saved.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveProblem {
    pub file: String,
    pub reason: String,
}

/// What the page shows afterwards.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveResult {
    /// Files saved.
    pub saved: usize,
    pub bytes: u64,
    /// Folders created (sub-folders included).
    pub folders: usize,
    /// The names they got (at most [`MAX_LISTED`]).
    pub names: Vec<String>,
    /// The picked folder's name; `None` for a single file.
    pub folder: Option<String>,
    /// Files and folders not saved, with why (at most [`MAX_LISTED`]).
    pub failed: Vec<SaveProblem>,
    /// How many failed in total (`failed` may be cut short).
    pub failed_count: usize,
    /// Cancel or Lock stopped it; the file in progress was removed.
    pub cancelled: bool,
    /// The file in progress could not be removed after a failure.
    pub left_partial: usize,
}

/// Longest lists sent to the page.
pub const MAX_LISTED: usize = 50;

/// The MIME type suggested to the picker, from the name's extension.
/// Unknown types are saved as plain bytes; the name keeps its extension.
pub fn mime_for(name: &str) -> &'static str {
    if let Some(mime) = crate::media::image_mime(name) {
        return mime;
    }
    match crate::media::extension(name).as_deref() {
        Some("mp4" | "m4v") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mov") => "video/quicktime",
        Some("mkv") => "video/x-matroska",
        Some("avi") => "video/x-msvideo",
        Some("ogv") => "video/ogg",
        Some("mpg" | "mpeg") => "video/mpeg",
        Some("wmv") => "video/x-ms-wmv",
        Some("asf") => "video/x-ms-asf",
        Some("heic") => "image/heic",
        Some("heif") => "image/heif",
        Some("tif" | "tiff") => "image/tiff",
        Some("mp3") => "audio/mpeg",
        Some("m4a") => "audio/mp4",
        Some("ogg" | "oga") => "audio/ogg",
        Some("wav") => "audio/wav",
        Some("flac") => "audio/flac",
        Some("pdf") => "application/pdf",
        Some("txt") => "text/plain",
        Some("zip") => "application/zip",
        Some("7z") => "application/x-7z-compressed",
        Some("rar") => "application/vnd.rar",
        _ => "application/octet-stream",
    }
}

/// Is this selection exactly one file (the "Save as" picker)? Anything
/// else (several items, any folder) goes into a picked folder. Also
/// checks every id and folder name (`sources`).
pub fn is_single_file(items: &[ItemRef]) -> Result<bool, AppError> {
    let srcs = sources(items)?;
    Ok(matches!(srcs.as_slice(), [Source::Entry(_)]))
}

/// Turns the vault's folder walk into what to create: a selected file
/// goes straight into the picked folder; a file found in selected folder
/// "Trip/2024" as "Trip/2024/day/a.jpg" goes to "2024/day/a.jpg". Every
/// part is cleaned on its own; a folder's marker only makes its folder.
/// A file listed twice (selected and inside a selected folder) is saved
/// once.
pub fn plan_jobs(found: Vec<ExportJob>) -> Vec<Job> {
    let mut seen = HashSet::new();
    let mut jobs = Vec::new();
    for job in found {
        if !seen.insert(job.id) {
            continue;
        }
        let mut parts: Vec<&str> = match &job.root {
            None => vec![ops::leaf(&job.name)],
            Some(root) => {
                let rest = job
                    .name
                    .strip_prefix(root.as_str())
                    .and_then(|r| r.strip_prefix('/'))
                    .unwrap_or(ops::leaf(&job.name));
                std::iter::once(ops::leaf(root))
                    .chain(rest.split('/'))
                    .collect()
            }
        };
        let leaf = parts.pop().unwrap_or_default();
        let file = (!ops::is_folder_marker(leaf)).then(|| crate::safe_file_name(leaf));
        jobs.push(Job {
            id: job.id,
            dirs: parts.into_iter().map(crate::safe_file_name).collect(),
            file,
            size: job.size,
        });
    }
    jobs
}

/// Flushes and syncs a document's file descriptor. A pipe (some cloud
/// apps hand one out) can't be synced: that is fine, closing it ends it.
pub fn finish_file(mut file: std::fs::File) -> io::Result<()> {
    file.flush()?;
    match file.sync_all() {
        Ok(()) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// The folders made so far, by their path under the picked folder (an
/// error is remembered too, so a folder that can't be made is tried once).
#[derive(Default)]
struct Dirs {
    made: HashMap<Vec<String>, Result<String, AppError>>,
    /// In the order they were made (parents first), for the cleanup.
    order: Vec<(Vec<String>, String)>,
}

impl Dirs {
    /// The key of folder `path`, making it (and its parents) if needed.
    /// `None` = the picked folder itself.
    fn ensure<T: Target>(
        &mut self,
        target: &mut T,
        path: &[String],
    ) -> Result<Option<String>, AppError> {
        let Some((name, parent_path)) = path.split_last() else {
            return Ok(None);
        };
        if let Some(known) = self.made.get(path) {
            return known.clone().map(Some);
        }
        let made = self
            .ensure(target, parent_path)
            .and_then(|parent| target.make_dir(parent.as_deref(), name));
        if let Ok(key) = &made {
            self.order.push((path.to_vec(), key.clone()));
        }
        self.made.insert(path.to_vec(), made.clone());
        made.map(Some)
    }
}

/// Saves every job into `target`, one document each, in its folder.
///
/// `write(job, out, done)` decrypts one file into `out` (`done` = bytes of
/// the earlier files, for the progress bar) and returns its length;
/// `stop()` is Cancel or Lock. Like Export to a folder, a file that fails
/// is deleted again and listed, and the others are still saved (a folder
/// that can't be made fails the files inside it). Cancel or Lock stops
/// after deleting the file in progress, then deletes the folders this
/// save made that are still empty.
pub fn save_all<T: Target>(
    target: &mut T,
    jobs: &[Job],
    mut write: impl FnMut(&Job, &mut T::Out, u64) -> Result<u64, AppError>,
    stop: impl Fn() -> bool,
) -> (SaveResult, Option<AppError>) {
    let mut result = SaveResult::default();
    let mut last_error = None;
    let mut dirs = Dirs::default();
    // Folders that hold a saved file (every level), kept after a cancel.
    let mut used: HashSet<Vec<String>> = HashSet::new();
    for job in jobs {
        if stop() {
            result.cancelled = true;
            break;
        }
        let outcome = match (dirs.ensure(target, &job.dirs), &job.file) {
            (Err(e), _) => Err((e, None)),
            // A folder's marker: making the folder was all.
            (Ok(_), None) => continue,
            (Ok(dir), Some(name)) => match target.create(dir.as_deref(), name, mime_for(name)) {
                Err(e) => Err((e, None)),
                Ok(Created {
                    shown,
                    key,
                    mut out,
                }) => {
                    let written = write(job, &mut out, result.bytes);
                    // Close the descriptor before any delete.
                    let finished = target.finish(out).map_err(AppError::of);
                    match written.and_then(|n| finished.map(|()| n)) {
                        Ok(n) if n == job.size => Ok((shown, n)),
                        Ok(_) => Err((
                            AppError::with(Problem::Damaged, "The saved length doesn't match."),
                            Some(key),
                        )),
                        Err(e) => Err((e, Some(key))),
                    }
                }
            },
        };
        match outcome {
            Ok((shown, n)) => {
                result.saved += 1;
                result.bytes = result.bytes.saturating_add(n);
                if result.names.len() < MAX_LISTED {
                    result.names.push(shown);
                }
                for depth in 1..=job.dirs.len() {
                    used.insert(job.dirs[..depth].to_vec());
                }
            }
            Err((error, key)) => {
                // Never leave a partial plaintext copy behind.
                if let Some(key) = key
                    && !target.discard(&key)
                {
                    result.left_partial += 1;
                }
                if stop() {
                    result.cancelled = true;
                    break;
                }
                result.failed_count += 1;
                if result.failed.len() < MAX_LISTED {
                    let mut file = job.shown();
                    if job.file.is_none() {
                        file.push('/');
                    }
                    result.failed.push(SaveProblem {
                        file,
                        reason: error.message.clone(),
                    });
                }
                last_error = Some(error);
            }
        }
    }
    result.folders = dirs.order.len();
    if result.cancelled {
        // Folders made for files that never came: delete the outermost
        // empty ones (with what's inside: only empty folders of ours).
        let mut removed: Vec<&[String]> = Vec::new();
        for (path, key) in &dirs.order {
            if used.contains(path) || removed.iter().any(|r| path.starts_with(r)) {
                continue;
            }
            if target.discard(key) {
                removed.push(path.as_slice());
            }
        }
        result.folders -= dirs
            .order
            .iter()
            .filter(|(p, _)| removed.iter().any(|r| p.starts_with(r)))
            .count();
    }
    (result, last_error)
}

// ---- Provider-backed Target & AppService entry point -----------------------

/// Where "Save to device" writes on Android via [`crate::providers::FilePickerProvider`].
pub struct DocTarget {
    picker: std::sync::Arc<dyn crate::providers::FilePickerProvider>,
    single: Option<(String, String)>,
    tree: Option<String>,
    folder: Option<String>,
}

impl DocTarget {
    pub fn single(
        picker: std::sync::Arc<dyn crate::providers::FilePickerProvider>,
        (uri, name): (String, String),
    ) -> Self {
        DocTarget {
            picker,
            single: Some((uri, name)),
            tree: None,
            folder: None,
        }
    }

    pub fn folder(
        picker: std::sync::Arc<dyn crate::providers::FilePickerProvider>,
        tree: String,
        name: String,
    ) -> Self {
        DocTarget {
            picker,
            single: None,
            tree: Some(tree),
            folder: Some(name),
        }
    }

    pub fn discard_unused(&mut self) {
        if let Some((uri, _)) = self.single.take() {
            self.picker.discard_document(&uri);
        }
    }

    pub fn folder_name(&self) -> Option<String> {
        self.folder.clone()
    }
}

impl Target for DocTarget {
    type Out = std::fs::File;

    fn create(
        &mut self,
        dir: Option<&str>,
        name: &str,
        mime: &str,
    ) -> Result<Created<Self::Out>, AppError> {
        let (uri, shown) = match (&self.tree, self.single.take()) {
            (_, Some((uri, shown))) => {
                let shown = if shown.is_empty() {
                    name.to_owned()
                } else {
                    shown
                };
                (uri, shown)
            }
            (Some(tree), None) => self.picker.create_document(tree, dir, name, mime)?,
            (None, None) => {
                return Err(AppError::with(
                    Problem::Other,
                    "Only one file can be saved here.",
                ));
            }
        };
        match self.picker.open_content_write(&uri) {
            Ok(out) => Ok(Created {
                shown,
                key: uri,
                out,
            }),
            Err(e) => {
                self.picker.discard_document(&uri);
                Err(e)
            }
        }
    }

    fn make_dir(&mut self, dir: Option<&str>, name: &str) -> Result<String, AppError> {
        let Some(tree) = &self.tree else {
            return Err(AppError::with(
                Problem::Other,
                "Pick a folder to save folders.",
            ));
        };
        let (uri, _shown) = self.picker.create_document(tree, dir, name, MIME_DIR)?;
        Ok(uri)
    }

    fn finish(&mut self, out: Self::Out) -> io::Result<()> {
        finish_file(out)
    }

    fn discard(&mut self, key: &str) -> bool {
        self.picker.discard_document(key)
    }
}

impl crate::AppService {
    /// Android "Save to device…": one file through the "Save as" picker; several
    /// files, folders or both into a folder the user picks. `None` = the user
    /// backed out of the picker. Android only; a computer is refused (it has
    /// Export).
    pub fn save_to_device(&self, items: Vec<ItemRef>) -> Result<Option<SaveResult>, AppError> {
        use std::sync::atomic::Ordering;
        self.check_feature(crate::Feature::SaveToDevice)?;
        let single = is_single_file(&items)?;
        self.ensure_not_rekeying()?;
        if !cfg!(target_os = "android") {
            return Err(AppError::kind(Problem::NotOnThisDevice));
        }
        let srcs = sources(&items)?;
        let expected = self.current_session().ok_or_else(AppError::locked)?;
        let jobs = plan_jobs(crate::files::export_jobs(&expected, &srcs)?);
        self.operations.check_free()?;

        let ticket = self.picker.begin();
        let picked = match (single, jobs.first().and_then(|j| j.file.as_deref())) {
            (true, Some(name)) => self
                .providers
                .picker
                .pick_save_document(name, mime_for(name))
                .map(|uri| uri.map(|uri| DocTarget::single(self.providers.picker.clone(), uri))),
            _ => self.providers.picker.pick_save_tree().map(|tree| {
                tree.map(|(tree, name)| {
                    DocTarget::folder(self.providers.picker.clone(), tree, name)
                })
            }),
        };
        drop(ticket);
        let Some(mut target) = picked? else {
            return Ok(None);
        };
        let ready = (self.same_open_session(&expected))
            .and_then(|session| Ok((session, self.begin_operation()?)));
        let (session, operation) = match ready {
            Ok(ready) => ready,
            Err(e) => {
                target.discard_unused();
                return Err(e);
            }
        };

        let cancel = operation.cancel_flag();
        let total: u64 = jobs
            .iter()
            .filter(|j| j.file.is_some())
            .map(|j| j.size)
            .sum();
        let closed = session.closed.clone();
        let events = self.providers.events.clone();
        let (mut result, last_error) = save_all(
            &mut target,
            &jobs,
            |job, out, done| {
                let mut out = crate::Tracked::new(
                    out,
                    events.clone(),
                    "Decrypting…",
                    done,
                    total,
                    cancel.clone(),
                    Some(&session),
                );
                Ok(session.container_export(&job.id, &mut out)?.1)
            },
            || cancel.load(Ordering::SeqCst) || closed.load(Ordering::SeqCst),
        );
        if single && result.saved == 0 && !result.cancelled {
            target.discard_unused();
            if let Some(e) = last_error {
                return Err(e);
            }
        }
        if result.cancelled {
            target.discard_unused();
        }
        result.folder = target.folder_name();
        Ok(Some(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Session;
    use pyxis_core::container::Container;
    use pyxis_core::vault::Algorithm;
    use std::cell::Cell;
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::Cursor;

    const PAGE: u32 = 1024;

    fn session(pages: u32) -> (tempfile::TempDir, Session) {
        let dir = tempfile::tempdir().unwrap();
        let (_header, key, lock, container) = Container::create_for_tests(
            dir.path(),
            b"testpass1",
            Algorithm::XChaCha20Poly1305,
            PAGE,
            pages,
        )
        .unwrap();
        let path = dir.path().to_path_buf();
        (dir, Session::new(path, key, lock, container))
    }

    fn add(session: &Session, name: &str, bytes: &[u8]) -> EntryId {
        session
            .container_add_from_reader(name, bytes.len() as u64, &mut Cursor::new(bytes))
            .unwrap()
    }

    /// The command's plan for `items`: the vault's folder walk, then
    /// `plan_jobs`.
    fn plan(session: &Session, items: &[ItemRef]) -> Vec<Job> {
        plan_jobs(crate::files::export_jobs(session, &sources(items).unwrap()).unwrap())
    }

    fn file(id: &EntryId) -> ItemRef {
        ItemRef::Entry {
            id: pyxis_core::store::to_hex(id),
        }
    }

    fn folder_ref(path: &str) -> ItemRef {
        ItemRef::Folder { path: path.into() }
    }

    /// A writer that remembers its largest single write.
    #[derive(Default)]
    struct Sink {
        /// The document it writes (the in-memory folder's key).
        key: String,
        bytes: Vec<u8>,
        largest: usize,
        fail_after: Option<usize>,
    }

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.fail_after.is_some_and(|n| self.bytes.len() >= n) {
                return Err(io::Error::other("disk full"));
            }
            self.largest = self.largest.max(buf.len());
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// An in-memory picked folder: documents and folders by their path
    /// ("Trip/day1/a.jpg"); a taken name gets " (1)", " (2)", … as the
    /// provider does.
    #[derive(Default)]
    struct Folder {
        docs: BTreeMap<String, Vec<u8>>,
        dirs: BTreeSet<String>,
        mimes: Vec<String>,
        /// Writing this path fails after so many bytes.
        fail_path: Option<String>,
        fail_after: Option<usize>,
        /// Creating this file name or folder path is refused.
        refuse: Option<String>,
        discarded: Vec<String>,
        largest: usize,
    }

    impl Folder {
        fn free(&self, dir: Option<&str>, name: &str) -> String {
            let at = |n: &str| dir.map_or(n.to_owned(), |d| format!("{d}/{n}"));
            let (stem, ext) = name.rsplit_once('.').map_or((name, ""), |(s, e)| (s, e));
            let mut path = at(name);
            let mut n = 1;
            while self.docs.contains_key(&path) || self.dirs.contains(&path) {
                path = at(&if ext.is_empty() {
                    format!("{stem} ({n})")
                } else {
                    format!("{stem} ({n}).{ext}")
                });
                n += 1;
            }
            path
        }

        fn files(&self) -> Vec<&str> {
            self.docs.keys().map(String::as_str).collect()
        }
    }

    impl Target for Folder {
        type Out = Sink;
        fn create(
            &mut self,
            dir: Option<&str>,
            name: &str,
            mime: &str,
        ) -> Result<Created<Self::Out>, AppError> {
            if self.refuse.as_deref() == Some(name) {
                return Err(AppError::with(Problem::PermissionDenied, "Not allowed."));
            }
            let path = self.free(dir, name);
            self.docs.insert(path.clone(), Vec::new());
            self.mimes.push(mime.to_owned());
            let fail_after = (self.fail_path.as_deref() == Some(path.as_str()))
                .then_some(self.fail_after)
                .flatten();
            Ok(Created {
                shown: ops::leaf(&path).to_owned(),
                key: path.clone(),
                out: Sink {
                    key: path,
                    fail_after,
                    ..Sink::default()
                },
            })
        }
        fn make_dir(&mut self, dir: Option<&str>, name: &str) -> Result<String, AppError> {
            let path = self.free(dir, name);
            if self.refuse.as_deref() == Some(path.as_str()) {
                return Err(AppError::with(
                    Problem::PermissionDenied,
                    "No folders here.",
                ));
            }
            self.dirs.insert(path.clone());
            Ok(path)
        }
        fn finish(&mut self, sink: Self::Out) -> io::Result<()> {
            self.largest = self.largest.max(sink.largest);
            self.docs.insert(sink.key, sink.bytes);
            Ok(())
        }
        fn discard(&mut self, key: &str) -> bool {
            self.discarded.push(key.to_owned());
            // Like deleteDocument: a folder goes with what's inside.
            let inside = format!("{key}/");
            self.docs.retain(|p, _| !p.starts_with(&inside));
            self.dirs.retain(|p| !p.starts_with(&inside));
            self.docs.remove(key).is_some() | self.dirs.remove(key)
        }
    }

    fn export_into(
        session: &Session,
    ) -> impl FnMut(&Job, &mut Sink, u64) -> Result<u64, AppError> + '_ {
        |job, out, _done| Ok(session.container_export(&job.id, &mut *out)?.1)
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    #[test]
    fn streams_page_by_page_into_any_writer() {
        let (_dir, session) = session(64);
        let big = pattern(PAGE as usize * 20 + 123, 7);
        let id = add(&session, "Trip/clip.mp4", &big);
        let jobs = plan(&session, &[file(&id)]);
        assert!(is_single_file(&[file(&id)]).unwrap());
        let mut folder = Folder::default();
        let (result, error) = save_all(&mut folder, &jobs, export_into(&session), || false);
        assert!(error.is_none());
        assert_eq!((result.saved, result.bytes), (1, big.len() as u64));
        assert_eq!(result.names, ["clip.mp4"]);
        assert_eq!(folder.docs["clip.mp4"], big);
        assert_eq!(folder.mimes, ["video/mp4"]);
        // Never more than one page of plaintext handed over at once: the
        // whole file is never in memory.
        assert!(
            folder.largest > 0 && folder.largest <= PAGE as usize,
            "{}",
            folder.largest
        );
    }

    #[test]
    fn several_files_get_free_names_and_are_all_saved() {
        let (_dir, session) = session(64);
        let a = pattern(3000, 1);
        let b = pattern(10, 2);
        let c = pattern(0, 3);
        let ids = [
            add(&session, "a/photo.jpg", &a),
            add(&session, "b/photo.jpg", &b),
            add(&session, "notes", &c),
        ];
        let items: Vec<_> = ids.iter().map(file).collect();
        assert!(!is_single_file(&items).unwrap());
        let jobs = plan(&session, &items);
        let mut folder = Folder::default();
        folder
            .docs
            .insert("notes".into(), b"already there".to_vec());
        let (result, error) = save_all(&mut folder, &jobs, export_into(&session), || false);
        assert!(error.is_none());
        assert_eq!((result.saved, result.folders), (3, 0));
        assert_eq!(result.names, ["photo.jpg", "photo (1).jpg", "notes (1)"]);
        assert_eq!(folder.docs["photo.jpg"], a);
        assert_eq!(folder.docs["photo (1).jpg"], b);
        assert_eq!(folder.docs["notes"], b"already there");
        assert_eq!(folder.docs["notes (1)"], c);
        assert_eq!(
            folder.mimes,
            ["image/jpeg", "image/jpeg", "application/octet-stream"]
        );
        assert_eq!((result.failed_count, result.cancelled), (0, false));
    }

    #[test]
    fn nested_folders_are_recreated_under_the_picked_one() {
        let (_dir, session) = session(128);
        let deep = pattern(PAGE as usize * 3 + 5, 9);
        for (name, bytes) in [
            ("Trip/beach.jpg", pattern(700, 1)),
            ("Trip/2024/day1/a.png", pattern(50, 2)),
            ("Trip/2024/day1/deep/clip.mp4", deep.clone()),
            ("Trip/2024/notes.txt", pattern(5, 3)),
            ("Other/x.jpg", pattern(5, 4)),
        ] {
            add(&session, name, &bytes);
        }
        // An empty sub-folder, kept by its marker.
        session
            .container_add_from_reader("Trip/empty/.pyxis-folder", 0, &mut Cursor::new(b""))
            .unwrap();
        let items = [folder_ref("Trip")];
        assert!(!is_single_file(&items).unwrap());
        let jobs = plan(&session, &items);
        // A folder that's already there gets a free name from the provider.
        let mut folder = Folder::default();
        folder.dirs.insert("Trip".into());
        let (result, error) = save_all(&mut folder, &jobs, export_into(&session), || false);
        assert!(error.is_none(), "{error:?}");
        assert_eq!(result.saved, 4);
        assert_eq!(
            folder.dirs.iter().map(String::as_str).collect::<Vec<_>>(),
            [
                "Trip",
                "Trip (1)",
                "Trip (1)/2024",
                "Trip (1)/2024/day1",
                "Trip (1)/2024/day1/deep",
                "Trip (1)/empty",
            ]
        );
        assert_eq!(result.folders, 5);
        assert_eq!(
            folder.files(),
            [
                "Trip (1)/2024/day1/a.png",
                "Trip (1)/2024/day1/deep/clip.mp4",
                "Trip (1)/2024/notes.txt",
                "Trip (1)/beach.jpg",
            ]
        );
        assert_eq!(folder.docs["Trip (1)/2024/day1/deep/clip.mp4"], deep);
        assert!(folder.largest <= PAGE as usize);
    }

    #[test]
    fn a_mixed_selection_saves_files_and_folders_side_by_side() {
        let (_dir, session) = session(128);
        let loose = add(&session, "cover.png", &pattern(10, 1));
        let inside = add(&session, "Album/sub/b.jpg", &pattern(20, 2));
        add(&session, "Album/a.jpg", &pattern(30, 3));
        // The same file selected on its own and inside its folder: once.
        let items = [file(&loose), folder_ref("Album"), file(&inside)];
        let jobs = plan(&session, &items);
        assert_eq!(jobs.len(), 3);
        let mut folder = Folder::default();
        let (result, error) = save_all(&mut folder, &jobs, export_into(&session), || false);
        assert!(error.is_none());
        assert_eq!((result.saved, result.folders), (3, 2));
        assert_eq!(
            folder.files(),
            ["Album/a.jpg", "Album/sub/b.jpg", "cover.png"]
        );
        // A selected sub-folder starts at its own name.
        let jobs = plan(&session, &[folder_ref("Album/sub")]);
        assert_eq!(jobs[0].dirs, ["sub"]);
        assert_eq!(jobs[0].file.as_deref(), Some("b.jpg"));
    }

    #[test]
    fn a_failure_deep_in_the_tree_deletes_that_file_only() {
        let (_dir, session) = session(128);
        add(&session, "T/a/b/c/one.png", &pattern(5000, 1));
        add(&session, "T/a/b/c/two.png", &pattern(5000, 2));
        add(&session, "T/a/b/three.png", &pattern(50, 3));
        add(&session, "T/x/y/four.png", &pattern(50, 4));
        add(&session, "T/x/y/z/five.png", &pattern(50, 5));
        let jobs = plan(&session, &[folder_ref("T")]);
        let mut folder = Folder {
            fail_path: Some("T/a/b/c/two.png".into()),
            fail_after: Some(2048),
            // A sub-folder the provider refuses: its files fail, once each.
            refuse: Some("T/x/y".into()),
            ..Folder::default()
        };
        let (result, error) = save_all(&mut folder, &jobs, export_into(&session), || false);
        assert_eq!(result.saved, 2);
        assert_eq!(result.failed_count, 3);
        let failed: Vec<_> = result.failed.iter().map(|f| f.file.as_str()).collect();
        assert_eq!(
            failed,
            ["T/a/b/c/two.png", "T/x/y/four.png", "T/x/y/z/five.png"]
        );
        assert_eq!(result.failed[1].reason, "No folders here.");
        assert_eq!(error.unwrap().message, "No folders here.");
        // The half-written one is gone; the rest is in place.
        assert_eq!(folder.discarded, ["T/a/b/c/two.png"]);
        assert_eq!(folder.files(), ["T/a/b/c/one.png", "T/a/b/three.png"]);
        assert_eq!((result.left_partial, result.cancelled), (0, false));
    }

    #[test]
    fn cancel_stops_removes_the_file_in_progress_and_empty_new_folders() {
        let (_dir, session) = session(128);
        add(&session, "T/one.jpg", &pattern(100, 1));
        add(&session, "T/sub/two.jpg", &pattern(4000, 2));
        add(&session, "T/sub/three.jpg", &pattern(100, 3));
        let jobs = plan(&session, &[folder_ref("T")]);
        let stopped = Cell::new(false);
        let mut folder = Folder::default();
        let (result, _) = save_all(
            &mut folder,
            &jobs,
            |job, out, _| {
                if job.file.as_deref() == Some("two.jpg") {
                    out.write_all(b"partial").map_err(AppError::of)?;
                    stopped.set(true);
                    return Err(AppError::kind(Problem::Cancelled));
                }
                Ok(session.container_export(&job.id, &mut *out)?.1)
            },
            || stopped.get(),
        );
        assert!(result.cancelled);
        assert_eq!((result.saved, result.failed_count), (1, 0));
        // The partial file, then the sub-folder left empty; "T" keeps one.jpg.
        assert_eq!(folder.discarded, ["T/sub/two.jpg", "T/sub"]);
        assert_eq!(folder.files(), ["T/one.jpg"]);
        assert_eq!(folder.dirs.iter().collect::<Vec<_>>(), ["T"]);
        assert_eq!(result.folders, 1);
    }

    #[test]
    fn ids_and_folder_names_are_checked() {
        let id = "0".repeat(32);
        assert!(is_single_file(&[ItemRef::Entry { id: id.clone() }]).unwrap());
        assert!(!is_single_file(&[folder_ref("Trip")]).unwrap());
        assert!(!is_single_file(&[ItemRef::Entry { id }, folder_ref("Trip")]).unwrap());
        assert!(is_single_file(&[ItemRef::Entry { id: "../x".into() }]).is_err());
        assert!(is_single_file(&[folder_ref("")]).is_err());
        assert!(is_single_file(&[folder_ref("../etc")]).is_err());
        assert!(is_single_file(&[]).is_err());
    }

    #[test]
    fn mime_types_follow_the_extension() {
        assert_eq!(mime_for("IMG.JPG"), "image/jpeg");
        assert_eq!(mime_for("clip.mov"), "video/quicktime");
        assert_eq!(mime_for("clip.wmv"), "video/x-ms-wmv");
        assert_eq!(mime_for("x.unknown"), "application/octet-stream");
        assert_eq!(mime_for(".jpg"), "application/octet-stream");
    }

    #[test]
    fn length_mismatch_discards_partial_and_failed_discard_counts_left_partial() {
        struct UnremovableTarget {
            inner: Folder,
            allow_discard: bool,
        }
        impl Target for UnremovableTarget {
            type Out = Sink;
            fn create(
                &mut self,
                dir: Option<&str>,
                name: &str,
                mime: &str,
            ) -> Result<Created<Self::Out>, AppError> {
                self.inner.create(dir, name, mime)
            }
            fn make_dir(&mut self, dir: Option<&str>, name: &str) -> Result<String, AppError> {
                self.inner.make_dir(dir, name)
            }
            fn finish(&mut self, out: Self::Out) -> io::Result<()> {
                self.inner.finish(out)
            }
            fn discard(&mut self, key: &str) -> bool {
                if self.allow_discard {
                    self.inner.discard(key)
                } else {
                    false
                }
            }
        }

        let job = Job {
            id: [1; 16],
            dirs: Vec::new(),
            file: Some("photo.jpg".into()),
            size: 100,
        };
        // Short write (decrypted length != job.size) -> Damaged + discarded.
        let mut t = UnremovableTarget {
            inner: Folder::default(),
            allow_discard: true,
        };
        let (res, err) = save_all(
            &mut t,
            std::slice::from_ref(&job),
            |_job, out, _| {
                out.write_all(&[0u8; 50]).unwrap();
                Ok(50)
            },
            || false,
        );
        assert_eq!(err.unwrap().code, "damaged");
        assert_eq!((res.saved, res.failed_count, res.left_partial), (0, 1, 0));
        assert!(t.inner.docs.is_empty());

        // When discard fails, left_partial increments so the UI can warn the user.
        let mut t = UnremovableTarget {
            inner: Folder::default(),
            allow_discard: false,
        };
        let (res, err) = save_all(
            &mut t,
            &[job],
            |_job, out, _| {
                out.write_all(&[0u8; 50]).unwrap();
                Ok(50)
            },
            || false,
        );
        assert_eq!(err.unwrap().code, "damaged");
        assert_eq!((res.saved, res.failed_count, res.left_partial), (0, 1, 1));
    }
}
