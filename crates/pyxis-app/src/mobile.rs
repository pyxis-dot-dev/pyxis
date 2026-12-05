//! Android (and in principle iOS) only: turning what the file picker, the
//! share sheet and the folder picker return into import plans, and the
//! bridge to Pyxis's own Kotlin code (android-patches/PyxisPlugin.kt):
//! the folder picker (ACTION_OPEN_DOCUMENT_TREE), folder listings, shared
//! files, the plain delete, and the documents "Save to device" writes
//! into (devicesave.rs).
//!
//! On Android the picker gives `content://` addresses, not paths. The fs
//! plugin opens one and hands us an ordinary `std::fs::File` (a file
//! descriptor from Android's ContentResolver). We open each file here,
//! once, and the importer reads that handle (`ImportItem::opened`).
//!
//! The page gets NO file-system permission from the fs plugin: it is only
//! used from Rust, and the capability file grants nothing of it.
//!
//! The `content://` address itself is never stored and never shown or
//! logged: it can reveal names of other files, and it is only valid for a
//! while (it is a permission the picker gave us, not a path).

use crate::errors::AppError;
use crate::import::{self, FileProblem, ImportItem, ImportPlan, OpenedFile};
use crate::platform;
use pyxis_core::problem::Problem;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use tauri::AppHandle;
use tauri_plugin_dialog::FilePath;
use tauri_plugin_fs::{FsExt, OpenOptions};

/// What the user sees for picked (or shared) file `number`; never the
/// address.
fn label(what: &str, number: usize) -> String {
    format!("{what} {number}")
}

/// A full error for a picked file that wouldn't open, with any
/// `content://` address taken out of the technical detail.
fn open_problem(what: &str, number: usize, e: std::io::Error) -> FileProblem {
    let mut error = AppError::of(e);
    if error.hint.is_empty() || error.code == "other" {
        error.hint = "Pick it again. If it is stored in another app (cloud storage, a \
                      messenger), save it to the phone first, then pick that copy."
            .into();
    }
    error.message = platform::scrub_content_uris(&error.message);
    error.detail = platform::scrub_content_uris(&error.detail);
    FileProblem {
        file: label(what, number),
        error,
    }
}

/// Opens every picked file and plans its import under `prefix`. Sends
/// "progress" events while it does (opening a file that lives in a cloud
/// app can take a while: Android may download it first).
pub(crate) fn plan_picked(app: &AppHandle, picked: Vec<FilePath>, prefix: &str) -> ImportPlan {
    plan_opened(app, picked, prefix, "Picked file", None)
}

/// Like `plan_picked`, for files shared to Pyxis (share sheet). The
/// addresses were checked when they arrived (share.rs); at most
/// `share::MAX_SHARED_BYTES` in total are imported.
pub(crate) fn plan_shared(app: &AppHandle, uris: Vec<String>, prefix: &str) -> ImportPlan {
    let picked = uris
        .iter()
        .filter(|u| crate::share::check_shared_uri(u).is_ok())
        .filter_map(|u| u.parse::<FilePath>().ok())
        .collect();
    plan_opened(
        app,
        picked,
        prefix,
        "Shared file",
        Some(crate::share::MAX_SHARED_BYTES),
    )
}

fn plan_opened(
    app: &AppHandle,
    picked: Vec<FilePath>,
    prefix: &str,
    what: &str,
    max_bytes: Option<u64>,
) -> ImportPlan {
    let mut plan = ImportPlan::default();
    let mut bytes = 0u64;
    let total = picked.len() as u64;
    let stamp = platform::utc_stamp(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    );
    for (n, picked) in picked.into_iter().enumerate() {
        let number = n + 1;
        crate::emit_progress(app, "Opening picked files…".into(), n as u64, total);
        let uri = picked.to_string();
        let mut options = OpenOptions::new();
        options.read(true);
        let mut file = match app.fs().open(picked, options) {
            Ok(file) => file,
            Err(e) => {
                plan.problems.push(open_problem(what, number, e));
                continue;
            }
        };
        // The first bytes tell the type when the address has no usable name.
        let mut head = [0u8; 16];
        let read = file.read(&mut head).unwrap_or(0);
        let ext = if file.seek(SeekFrom::Start(0)).is_ok() {
            platform::ext_from_magic(&head[..read])
        } else {
            // Not seekable (a pipe): we can't give the bytes back, so we
            // can't import it correctly.
            let mut error = AppError::with(
                Problem::NotOnThisDevice,
                "It can only be read as a stream, so Pyxis can't import it.",
            );
            error.hint = "Save it to the phone first (for example to Downloads), then pick \
                          that copy."
                .into();
            plan.problems.push(FileProblem {
                file: label(what, number),
                error,
            });
            continue;
        };
        let file_name = platform::name_for_picked(&uri, number, ext, &stamp);
        let Some(name) = import::join_prefix(prefix, &file_name) else {
            plan.problems.push(FileProblem {
                file: label(what, number),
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
                plan.problems.push(FileProblem {
                    file: label(what, number),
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
        plan.items.push(ImportItem {
            // Only a label (never opened as a path); see ImportItem::opened.
            source: PathBuf::from(format!("picked-{number}")),
            name,
            size,
            size_known,
            opened: Some(OpenedFile::new(file)),
            // In memory only: to re-check and delete it with "delete
            // originals (plain delete)".
            origin: Some(uri),
        });
    }
    crate::emit_progress(app, "Opening picked files…".into(), total, total);
    plan
}

/// Opens a file by its `content://` address (a picked folder's files, and
/// the originals re-read before the plain delete).
pub(crate) fn open_uri(app: &AppHandle, uri: &str) -> Result<std::fs::File, AppError> {
    if !uri.starts_with("content://") {
        return Err(AppError::with(
            Problem::InvalidInput,
            "This isn't a file Android provided.",
        ));
    }
    let Ok(path) = uri.parse::<FilePath>();
    let mut options = OpenOptions::new();
    options.read(true);
    app.fs().open(path, options).map_err(|e| {
        let mut error = AppError::of(e);
        error.message = platform::scrub_content_uris(&error.message);
        error.detail = platform::scrub_content_uris(&error.detail);
        error
    })
}

/// Opens a document Android just created for us ("Save to device") for
/// writing, as a file descriptor from the ContentResolver (mode "wt": write,
/// truncate). Nothing is read back and nothing else is opened.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn open_for_write(app: &AppHandle, uri: &str) -> Result<std::fs::File, AppError> {
    if !uri.starts_with("content://") {
        return Err(AppError::with(
            Problem::InvalidInput,
            "This isn't a file Android provided.",
        ));
    }
    let Ok(path) = uri.parse::<FilePath>();
    let mut options = OpenOptions::new();
    options.read(false).write(true).truncate(true);
    app.fs().open(path, options).map_err(|e| {
        let mut error = AppError::of(e);
        error.message = platform::scrub_content_uris(&error.message);
        error.detail = platform::scrub_content_uris(&error.detail);
        error
    })
}

/// What Kotlin's answer for one deleted original means ("" = deleted).
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn delete_outcome(reason: &str) -> Result<(), AppError> {
    let refused = |message: &str| {
        let mut e = AppError::kind(Problem::DeleteNotAllowed);
        e.message = message.into();
        e
    };
    match reason {
        "" => Ok(()),
        "not-found" => Err(AppError::with(
            Problem::NotFound,
            "The original was already gone.",
        )),
        "declined" => Err(refused("Not deleted: you didn't allow it.")),
        "old-android" => Err(refused("Deleting gallery files needs Android 11 or newer.")),
        "not-supported" => Err(refused(
            "The app that holds the original doesn't support deleting it.",
        )),
        _ => Err(AppError::kind(Problem::DeleteNotAllowed)),
    }
}

// ---- The bridge to android-patches/PyxisPlugin.kt ----------------------------

#[cfg(target_os = "android")]
pub(crate) use bridge::*;

#[cfg(target_os = "android")]
mod bridge {
    use super::*;
    use crate::tree::{DocChild, Lister};
    use serde::{Deserialize, Serialize};
    use tauri::plugin::{PluginHandle, TauriPlugin};
    use tauri::{Manager, Wry};

    /// The Kotlin side, registered at start-up.
    pub(crate) struct Bridge(PluginHandle<Wry>);

    /// Registers PyxisPlugin.kt (class `dev.pyxis.app.PyxisPlugin`, copied
    /// into gen/android by apply-android-patches.sh).
    pub(crate) fn plugin() -> TauriPlugin<Wry> {
        tauri::plugin::Builder::<Wry>::new("pyxis")
            .setup(|app, api| {
                let handle = api.register_android_plugin("dev.pyxis.app", "PyxisPlugin")?;
                app.manage(Bridge(handle));
                Ok(())
            })
            .build()
    }

    fn call<T: for<'de> Deserialize<'de>>(
        app: &AppHandle,
        command: &str,
        payload: impl Serialize,
    ) -> Result<T, AppError> {
        let bridge = app
            .try_state::<Bridge>()
            .ok_or_else(|| AppError::with(Problem::Other, "Pyxis's Android part isn't loaded."))?;
        bridge.0.run_mobile_plugin(command, payload).map_err(|e| {
            let mut error = AppError::with(Problem::Other, "Android didn't answer as expected.");
            error.detail = platform::scrub_content_uris(&e.to_string());
            error
        })
    }

    /// What the folder picker returned.
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct PickedTree {
        pub uri: Option<String>,
        pub root_id: Option<String>,
        pub name: Option<String>,
    }

    /// Opens Android's folder picker and waits. `None` = the user backed out.
    /// The caller holds a picker ticket around this (picker.rs).
    pub(crate) fn pick_tree(app: &AppHandle) -> Result<Option<(String, String, String)>, AppError> {
        let picked: PickedTree = call(app, "pickTree", ())?;
        Ok(match (picked.uri, picked.root_id) {
            (Some(uri), Some(root)) if uri.starts_with("content://") => {
                let name = picked
                    .name
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| format!("Folder {}", platform::utc_stamp(now_secs())));
                Some((uri, root, name))
            }
            _ => None,
        })
    }

    /// What Android says about "All files access" (sideload build).
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct StorageAccess {
        #[serde(default)]
        granted: bool,
        /// The manifest asks for the permission (apply-android-patches.sh
        /// without PYXIS_PLAY_STORE=1).
        #[serde(default)]
        declared: bool,
        /// The phone's own storage, e.g. /storage/emulated/0.
        #[serde(default)]
        primary: String,
    }

    /// Makes sure Pyxis may use folders outside the app ("All files
    /// access"; Android 10 and older: the storage permission). If not yet,
    /// opens the system screen to allow it and answers with an error that
    /// says so. Returns the phone's own storage folder.
    pub(crate) fn ensure_all_files(app: &AppHandle) -> Result<PathBuf, AppError> {
        let access: StorageAccess = call(app, "storageAccess", ())?;
        if !access.declared {
            return Err(AppError::with(
                Problem::NotOnThisDevice,
                "This build of Pyxis can't use folders outside the app.",
            ));
        }
        if !access.granted {
            // The system screen is another app's screen: same ticket as a picker.
            let ticket = app.state::<crate::AppState>().picker.begin();
            let asked = call::<serde_json::Value>(app, "requestAllFiles", ());
            drop(ticket);
            asked?;
            let mut e = AppError::with(
                Problem::PermissionDenied,
                "Allow \"All files access\" for Pyxis, then try again.",
            );
            e.hint = "Pyxis keeps vaults in folders you choose.".into();
            return Err(e);
        }
        let primary = PathBuf::from(access.primary);
        if !primary.is_absolute() {
            return Err(AppError::with(
                Problem::Other,
                "Android didn't answer as expected.",
            ));
        }
        Ok(primary)
    }

    /// The folder picker, for a vault's folder (sideload build): the real
    /// path of the picked folder. `None` = the user backed out.
    pub(crate) fn pick_real_folder(app: &AppHandle) -> Result<Option<PathBuf>, AppError> {
        let primary = ensure_all_files(app)?;
        let ticket = app.state::<crate::AppState>().picker.begin();
        let picked = pick_tree(app);
        drop(ticket);
        let Some((uri, root, _name)) = picked? else {
            return Ok(None);
        };
        crate::relocate::tree_path(&uri, &root, &primary).map(Some)
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    #[derive(Deserialize)]
    struct Listing {
        #[serde(default)]
        children: Vec<DocChild>,
        /// "" = fine; else why the folder couldn't be listed.
        #[serde(default)]
        error: String,
    }

    /// Lists folders of one picked tree through Kotlin.
    pub(crate) struct TreeLister<'a> {
        pub app: &'a AppHandle,
        pub tree: String,
    }

    impl Lister for TreeLister<'_> {
        fn children(&mut self, folder_id: &str) -> Result<Vec<DocChild>, AppError> {
            #[derive(Serialize)]
            struct Args<'s> {
                tree: &'s str,
                id: &'s str,
            }
            let listing: Listing = call(
                self.app,
                "listChildren",
                Args {
                    tree: &self.tree,
                    id: folder_id,
                },
            )?;
            if !listing.error.is_empty() {
                return Err(match listing.error.as_str() {
                    "not-allowed" => AppError::kind(Problem::PermissionDenied),
                    _ => AppError::with(Problem::Other, "Android couldn't list this folder."),
                });
            }
            // Only addresses Android itself made (never a file:// path).
            Ok(listing
                .children
                .into_iter()
                .filter(|c| c.uri.starts_with("content://"))
                .collect())
        }
    }

    /// Takes the files shared to Pyxis since the last call (memory only, on
    /// both sides).
    /// What was shared since the last call.
    #[derive(Deserialize, Default)]
    pub(crate) struct Shared {
        #[serde(default)]
        pub(crate) uris: Vec<String>,
    }

    pub(crate) fn take_shared(app: &AppHandle) -> Shared {
        call::<Shared>(app, "takeShared", ()).unwrap_or_default()
    }

    /// "Add files…" on Android: Pyxis's own picker (ACTION_OPEN_DOCUMENT
    /// with write access, so "Delete originals" can delete what was
    /// picked). `None` = the user backed out. The caller holds a picker
    /// ticket around this (picker.rs).
    pub(crate) fn pick_files(app: &AppHandle) -> Result<Option<Vec<FilePath>>, AppError> {
        let picked: Shared = call(app, "pickFiles", ())?;
        let files: Vec<FilePath> = picked
            .uris
            .iter()
            .filter(|u| u.starts_with("content://"))
            .filter_map(|u| u.parse::<FilePath>().ok())
            .collect();
        Ok((!files.is_empty()).then_some(files))
    }

    /// The plain delete of the checked originals, all at once (Kotlin:
    /// DocumentsContract.deleteDocument, one system prompt for gallery
    /// items, else ContentResolver.delete). One result per address, in
    /// order. The caller holds a picker ticket: the prompt is another
    /// screen.
    pub(crate) fn delete_documents(app: &AppHandle, uris: &[&str]) -> Vec<Result<(), AppError>> {
        #[derive(Serialize)]
        struct Args<'s> {
            uris: &'s [&'s str],
        }
        #[derive(Deserialize)]
        struct Answer {
            #[serde(default)]
            reasons: Vec<String>,
        }
        let answer: Answer = match call(app, "deleteDocuments", Args { uris }) {
            Ok(answer) => answer,
            Err(e) => return uris.iter().map(|_| Err(e.clone())).collect(),
        };
        (0..uris.len())
            .map(|i| delete_outcome(answer.reasons.get(i).map_or("failed", String::as_str)))
            .collect()
    }

    // ---- Save to device (devicesave.rs) ----------------------------------------

    /// A picker's answer for "Save to device".
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "camelCase")]
    struct PickedDoc {
        uri: Option<String>,
        #[serde(default)]
        name: String,
        /// "" = fine (or backed out: no `uri`); else why it failed.
        #[serde(default)]
        error: String,
    }

    fn no_picker(error: &str) -> Result<(), AppError> {
        if error.is_empty() {
            return Ok(());
        }
        Err(AppError::with(
            Problem::NotOnThisDevice,
            "Android has no app to save files with.",
        ))
    }

    /// The "Save as" picker (ACTION_CREATE_DOCUMENT) with `name` and `mime`
    /// suggested. `Some((address, shown name))` of the new, empty document;
    /// `None` = the user backed out. The caller holds a picker ticket.
    pub(crate) fn pick_save_file(
        app: &AppHandle,
        name: &str,
        mime: &str,
    ) -> Result<Option<(String, String)>, AppError> {
        #[derive(Serialize)]
        struct Args<'s> {
            name: &'s str,
            mime: &'s str,
        }
        let picked: PickedDoc = call(app, "pickSaveFile", Args { name, mime })?;
        no_picker(&picked.error)?;
        Ok(picked
            .uri
            .filter(|u| u.starts_with("content://"))
            .map(|u| (u, picked.name)))
    }

    /// The folder picker for saving several files (write access, not
    /// persisted). `Some((tree address, folder name))`; `None` = backed out.
    /// The caller holds a picker ticket.
    pub(crate) fn pick_save_folder(app: &AppHandle) -> Result<Option<(String, String)>, AppError> {
        let picked: PickedTree = call(app, "pickSaveFolder", ())?;
        Ok(match picked.uri {
            Some(uri) if uri.starts_with("content://") && picked.root_id.is_some() => {
                let name = picked.name.filter(|n| !n.is_empty()).unwrap_or_default();
                Some((uri, name))
            }
            _ => None,
        })
    }

    /// A new document `name` (a file, or a folder with
    /// `devicesave::MIME_DIR`) in the picked folder, or in `parent`, a
    /// folder made there before. The app holding the folder may change the
    /// name ("photo (1).jpg").
    fn create_document(
        app: &AppHandle,
        tree: &str,
        parent: Option<&str>,
        name: &str,
        mime: &str,
    ) -> Result<(String, String), AppError> {
        #[derive(Serialize)]
        struct Args<'s> {
            tree: &'s str,
            parent: Option<&'s str>,
            name: &'s str,
            mime: &'s str,
        }
        let made: PickedDoc = call(
            app,
            "createDocument",
            Args {
                tree,
                parent,
                name,
                mime,
            },
        )?;
        match (made.error.as_str(), made.uri) {
            ("", Some(uri)) if uri.starts_with("content://") => {
                let shown = if made.name.is_empty() {
                    name.to_owned()
                } else {
                    made.name
                };
                Ok((uri, shown))
            }
            ("not-allowed", _) => Err(AppError::kind(Problem::PermissionDenied)),
            _ if mime == crate::devicesave::MIME_DIR => Err(AppError::with(
                Problem::Other,
                "Android couldn't create the folder there.",
            )),
            _ => Err(AppError::with(
                Problem::Other,
                "Android couldn't create the file in that folder.",
            )),
        }
    }

    /// Deletes a document we created (a partial or unused copy). Best effort.
    fn discard_document(app: &AppHandle, uri: &str) -> bool {
        #[derive(Serialize)]
        struct Args<'s> {
            uri: &'s str,
        }
        #[derive(Deserialize)]
        struct Answer {
            #[serde(default)]
            deleted: bool,
        }
        call::<Answer>(app, "discardDocument", Args { uri }).is_ok_and(|a| a.deleted)
    }

    /// Where "Save to device" writes: the one picked document, or new
    /// documents and folders in the picked folder. Addresses stay in
    /// memory only.
    pub(crate) struct DocTarget {
        app: AppHandle,
        /// One file: the picked document, until `create` takes it.
        single: Option<(String, String)>,
        /// Several files: the picked folder.
        tree: Option<String>,
        folder: Option<String>,
    }

    impl DocTarget {
        pub(crate) fn single(app: &AppHandle, (uri, name): (String, String)) -> Self {
            DocTarget {
                app: app.clone(),
                single: Some((uri, name)),
                tree: None,
                folder: None,
            }
        }

        pub(crate) fn folder(app: &AppHandle, tree: String, name: String) -> Self {
            DocTarget {
                app: app.clone(),
                single: None,
                tree: Some(tree),
                folder: Some(name),
            }
        }

        /// Deletes the picked document if nothing was written to it (it is
        /// empty: the picker created it).
        pub(crate) fn discard_unused(&mut self) {
            if let Some((uri, _)) = self.single.take() {
                discard_document(&self.app, &uri);
            }
        }

        /// The folder's name, for "Saved 3 files to Download."
        pub(crate) fn folder_name(&self) -> Option<String> {
            self.folder.clone()
        }
    }

    impl crate::devicesave::Target for DocTarget {
        type Out = std::fs::File;

        fn create(
            &mut self,
            dir: Option<&str>,
            name: &str,
            mime: &str,
        ) -> Result<crate::devicesave::Created<Self::Out>, AppError> {
            let (uri, shown) = match (&self.tree, self.single.take()) {
                (_, Some((uri, shown))) => {
                    let shown = if shown.is_empty() {
                        name.to_owned()
                    } else {
                        shown
                    };
                    (uri, shown)
                }
                (Some(tree), None) => create_document(&self.app, tree, dir, name, mime)?,
                (None, None) => {
                    return Err(AppError::with(
                        Problem::Other,
                        "Only one file can be saved here.",
                    ));
                }
            };
            match open_for_write(&self.app, &uri) {
                Ok(out) => Ok(crate::devicesave::Created {
                    shown,
                    key: uri,
                    out,
                }),
                Err(e) => {
                    discard_document(&self.app, &uri);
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
            let (uri, _shown) =
                create_document(&self.app, tree, dir, name, crate::devicesave::MIME_DIR)?;
            Ok(uri)
        }

        fn finish(&mut self, out: Self::Out) -> std::io::Result<()> {
            crate::devicesave::finish_file(out)
        }

        fn discard(&mut self, key: &str) -> bool {
            discard_document(&self.app, key)
        }
    }
}
