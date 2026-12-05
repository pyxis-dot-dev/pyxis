//! Tauri Android/iOS bridge to `tauri-plugin-fs` and `PyxisPlugin.kt`.
//!
//! All business logic (planning, tree walking, device save, URI validation)
//! lives in `pyxis-service`. This module only adapts Tauri's mobile plugin APIs
//! for `providers.rs`.

use pyxis_core::problem::Problem;
use pyxis_service::errors::AppError;
use pyxis_service::platform;
use tauri::AppHandle;
use tauri_plugin_dialog::FilePath;
use tauri_plugin_fs::{FsExt, OpenOptions};

/// Opens a file by its `content://` address for reading.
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

/// Opens a document Android created for "Save to device" for writing (mode "wt").
#[cfg(target_os = "android")]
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

#[cfg(target_os = "android")]
pub(crate) use bridge::*;

#[cfg(target_os = "android")]
mod bridge {
    use super::*;
    use pyxis_service::tree::DocChild;
    use serde::{Deserialize, Serialize};
    use std::path::PathBuf;
    use tauri::plugin::{PluginHandle, TauriPlugin};
    use tauri::{Manager, Wry};

    pub(crate) struct Bridge(PluginHandle<Wry>);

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

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct PickedTree {
        pub uri: Option<String>,
        pub root_id: Option<String>,
        pub name: Option<String>,
    }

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

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct StorageAccess {
        #[serde(default)]
        granted: bool,
        #[serde(default)]
        declared: bool,
        #[serde(default)]
        primary: String,
    }

    pub(crate) fn ensure_all_files(app: &AppHandle) -> Result<PathBuf, AppError> {
        let access: StorageAccess = call(app, "storageAccess", ())?;
        if !access.declared {
            return Err(AppError::with(
                Problem::NotOnThisDevice,
                "This build of Pyxis can't use folders outside the app.",
            ));
        }
        if !access.granted {
            let ticket = crate::service(app).picker.begin();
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

    pub(crate) fn pick_real_folder(app: &AppHandle) -> Result<Option<PathBuf>, AppError> {
        let primary = ensure_all_files(app)?;
        let ticket = crate::service(app).picker.begin();
        let picked = pick_tree(app);
        drop(ticket);
        let Some((uri, root, _name)) = picked? else {
            return Ok(None);
        };
        pyxis_service::relocate::tree_path(&uri, &root, &primary).map(Some)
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
        #[serde(default)]
        error: String,
    }

    pub(crate) fn list_tree_children(
        app: &AppHandle,
        tree: &str,
        folder_id: &str,
    ) -> Result<Vec<DocChild>, AppError> {
        #[derive(Serialize)]
        struct Args<'s> {
            tree: &'s str,
            id: &'s str,
        }
        let listing: Listing = call(
            app,
            "listChildren",
            Args {
                tree,
                id: folder_id,
            },
        )?;
        if !listing.error.is_empty() {
            return Err(match listing.error.as_str() {
                "not-allowed" => AppError::kind(Problem::PermissionDenied),
                _ => AppError::with(Problem::Other, "Android couldn't list this folder."),
            });
        }
        Ok(listing
            .children
            .into_iter()
            .filter(|c| c.uri.starts_with("content://"))
            .collect())
    }

    #[derive(Deserialize, Default)]
    pub(crate) struct Shared {
        #[serde(default)]
        pub(crate) uris: Vec<String>,
    }

    pub(crate) fn take_shared(app: &AppHandle) -> Shared {
        call::<Shared>(app, "takeShared", ()).unwrap_or_default()
    }

    pub(crate) fn pick_files(app: &AppHandle) -> Result<Option<Vec<String>>, AppError> {
        let picked: Shared = call(app, "pickFiles", ())?;
        let files: Vec<String> = picked
            .uris
            .into_iter()
            .filter(|u| u.starts_with("content://"))
            .collect();
        Ok((!files.is_empty()).then_some(files))
    }

    fn delete_outcome(reason: &str) -> Result<(), AppError> {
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

    #[derive(Deserialize, Default)]
    #[serde(rename_all = "camelCase")]
    struct PickedDoc {
        uri: Option<String>,
        #[serde(default)]
        name: String,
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

    pub(crate) fn create_document(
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
            _ if mime == pyxis_service::devicesave::MIME_DIR => Err(AppError::with(
                Problem::Other,
                "Android couldn't create the folder there.",
            )),
            _ => Err(AppError::with(
                Problem::Other,
                "Android couldn't create the file in that folder.",
            )),
        }
    }

    pub(crate) fn discard_document(app: &AppHandle, uri: &str) -> bool {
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
}
