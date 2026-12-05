//! Tauri implementations of `pyxis-service`'s platform-abstraction traits.

use pyxis_service::Progress;
use pyxis_service::errors::AppError;
use pyxis_service::panel::DropNotice;
use pyxis_service::providers::{
    EventSink, FilePickerProvider, HostProviders, PickedEntry, PlatformPathsProvider, ShareProvider,
};
use std::path::PathBuf;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager};
#[cfg(desktop)]
use tauri_plugin_dialog::DialogExt;

struct TauriEventSink(AppHandle);

impl EventSink for TauriEventSink {
    fn progress(&self, progress: Progress) {
        let _ = self.0.emit("progress", progress);
    }

    fn window_hidden(&self) {
        let _ = self.0.emit("window-hidden", ());
    }

    fn locked_in_background(&self) {
        let _ = self.0.emit("locked-in-background", ());
    }

    fn file_drop(&self, notice: DropNotice) {
        let _ = self.0.emit("file-drop", notice);
    }

    fn shared_waiting(&self, count: usize) {
        let _ = self.0.emit("shared-waiting", count);
    }
}

struct TauriPathsProvider(AppHandle);

impl PlatformPathsProvider for TauriPathsProvider {
    fn app_config_dir(&self) -> Result<PathBuf, AppError> {
        self.0
            .path()
            .app_config_dir()
            .map_err(|e| AppError::from(e.to_string()))
    }

    fn app_data_dir(&self) -> Result<PathBuf, AppError> {
        self.0
            .path()
            .app_data_dir()
            .map_err(|e| AppError::from(e.to_string()))
    }
}

struct TauriFilePickerProvider(AppHandle);

impl FilePickerProvider for TauriFilePickerProvider {
    #[cfg(desktop)]
    fn pick_folder(&self, title: Option<&str>) -> Result<Option<PathBuf>, AppError> {
        let mut dialog = self.0.dialog().file();
        if let Some(t) = title {
            dialog = dialog.set_title(t);
        }
        let Some(picked) = dialog.blocking_pick_folder() else {
            return Ok(None);
        };
        picked.into_path().map(Some).map_err(AppError::of)
    }

    #[cfg(desktop)]
    fn pick_file(
        &self,
        title: Option<&str>,
        filter_name: &str,
        extensions: &[&str],
    ) -> Result<Option<PathBuf>, AppError> {
        let mut dialog = self.0.dialog().file().add_filter(filter_name, extensions);
        if let Some(t) = title {
            dialog = dialog.set_title(t);
        }
        let Some(picked) = dialog.blocking_pick_file() else {
            return Ok(None);
        };
        picked.into_path().map(Some).map_err(AppError::of)
    }

    fn pick_files(&self) -> Result<Option<Vec<PickedEntry>>, AppError> {
        #[cfg(target_os = "android")]
        {
            let Some(uris) = crate::mobile::pick_files(&self.0)? else {
                return Ok(None);
            };
            Ok(Some(
                uris.into_iter().map(PickedEntry::ContentUri).collect(),
            ))
        }
        #[cfg(not(target_os = "android"))]
        {
            #[cfg(desktop)]
            {
                let Some(picked) = self.0.dialog().file().blocking_pick_files() else {
                    return Ok(None);
                };
                Ok(Some(
                    picked
                        .into_iter()
                        .filter_map(|p| p.into_path().ok())
                        .map(PickedEntry::Path)
                        .collect(),
                ))
            }
            #[cfg(not(desktop))]
            {
                Ok(None)
            }
        }
    }

    #[cfg(desktop)]
    fn save_file(&self, suggested_name: &str) -> Result<Option<PathBuf>, AppError> {
        let Some(dest) = self
            .0
            .dialog()
            .file()
            .set_file_name(suggested_name)
            .blocking_save_file()
        else {
            return Ok(None);
        };
        dest.into_path().map(Some).map_err(AppError::of)
    }

    #[cfg(target_os = "android")]
    fn pick_tree(&self) -> Result<Option<pyxis_service::providers::PickedTreeInfo>, AppError> {
        crate::mobile::pick_tree(&self.0).map(|opt| {
            opt.map(
                |(uri, root_id, name)| pyxis_service::providers::PickedTreeInfo {
                    uri,
                    root_id,
                    name,
                },
            )
        })
    }

    #[cfg(target_os = "android")]
    fn list_tree_children(
        &self,
        tree_uri: &str,
        folder_id: &str,
    ) -> Result<Vec<pyxis_service::tree::DocChild>, AppError> {
        crate::mobile::list_tree_children(&self.0, tree_uri, folder_id)
    }

    #[cfg(target_os = "android")]
    fn ensure_all_files(&self) -> Result<PathBuf, AppError> {
        crate::mobile::ensure_all_files(&self.0)
    }

    #[cfg(target_os = "android")]
    fn pick_real_folder(&self) -> Result<Option<PathBuf>, AppError> {
        crate::mobile::pick_real_folder(&self.0)
    }

    #[cfg(mobile)]
    fn open_content_read(&self, uri: &str) -> Result<std::fs::File, AppError> {
        crate::mobile::open_uri(&self.0, uri)
    }

    #[cfg(target_os = "android")]
    fn open_content_write(&self, uri: &str) -> Result<std::fs::File, AppError> {
        crate::mobile::open_for_write(&self.0, uri)
    }

    #[cfg(target_os = "android")]
    fn delete_content_documents(&self, uris: &[&str]) -> Vec<Result<(), AppError>> {
        crate::mobile::delete_documents(&self.0, uris)
    }

    #[cfg(target_os = "android")]
    fn pick_save_document(
        &self,
        name: &str,
        mime: &str,
    ) -> Result<Option<(String, String)>, AppError> {
        crate::mobile::pick_save_file(&self.0, name, mime)
    }

    #[cfg(target_os = "android")]
    fn pick_save_tree(&self) -> Result<Option<(String, String)>, AppError> {
        crate::mobile::pick_save_folder(&self.0)
    }

    #[cfg(target_os = "android")]
    fn create_document(
        &self,
        tree: &str,
        parent: Option<&str>,
        name: &str,
        mime: &str,
    ) -> Result<(String, String), AppError> {
        crate::mobile::create_document(&self.0, tree, parent, name, mime)
    }

    #[cfg(target_os = "android")]
    fn discard_document(&self, uri: &str) -> bool {
        crate::mobile::discard_document(&self.0, uri)
    }
}

struct TauriShareProvider(#[cfg_attr(not(target_os = "android"), allow(dead_code))] AppHandle);

impl ShareProvider for TauriShareProvider {
    fn take_shared_uris(&self) -> Vec<String> {
        #[cfg(target_os = "android")]
        {
            crate::mobile::take_shared(&self.0).uris
        }
        #[cfg(not(target_os = "android"))]
        {
            Vec::new()
        }
    }
}

pub(crate) fn tauri_providers(app: AppHandle) -> HostProviders {
    #[cfg(target_os = "android")]
    let keystore: Option<Arc<dyn pyxis_service::KeystoreProvider>> =
        Some(Arc::new(crate::quick::android::AndroidKeystore {
            app: app.clone(),
        }));
    #[cfg(not(target_os = "android"))]
    let keystore = None;

    HostProviders {
        events: Arc::new(TauriEventSink(app.clone())),
        paths: Arc::new(TauriPathsProvider(app.clone())),
        picker: Arc::new(TauriFilePickerProvider(app.clone())),
        share: Arc::new(TauriShareProvider(app)),
        keystore,
    }
}
