//! Platform-abstraction traits decoupling `pyxis-service` from any UI shell
//! (Tauri today, Flutter + `flutter_rust_bridge` in Phase 2+).
//!
//! Every OS-specific dialog, content-URI handle, share inbox pull, path lookup,
//! event notification, and Android Keystore/BiometricPrompt call enters
//! `pyxis-service` through these traits.

use crate::Progress;
use crate::errors::AppError;
use crate::panel::DropNotice;
use crate::quick::keystore::Keystore;
use crate::tree::DocChild;
use pyxis_core::problem::Problem;
use std::fs::File;
use std::path::PathBuf;
use std::sync::Arc;
use zeroize::Zeroizing;

/// One item returned by a native file picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickedEntry {
    /// Desktop: a real filesystem path.
    Path(PathBuf),
    /// Android: a `content://` document URI (never stored or logged).
    ContentUri(String),
}

/// Result of Android's Storage Access Framework folder picker (`ACTION_OPEN_DOCUMENT_TREE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickedTreeInfo {
    pub uri: String,
    pub root_id: String,
    pub name: String,
}

/// Outbound events emitted by `pyxis-service` to the active UI shell.
pub trait EventSink: Send + Sync + 'static {
    fn progress(&self, _progress: Progress) {}
    fn window_hidden(&self) {}
    fn locked_in_background(&self) {}
    fn file_drop(&self, _notice: DropNotice) {}
    fn shared_waiting(&self, _count: usize) {}
    /// Another program replaced the open vault's files, so nothing more can
    /// be saved to it. May come more than once.
    fn vault_file_replaced(&self) {}
    /// Pages of the open vault were damaged. So many were repaired, and so many
    /// could not be.
    fn vault_repaired(&self, _pages: u64, _lost: u64) {}
}

/// No-op event sink for tests and headless callers.
#[derive(Default)]
pub struct NoopEventSink;

impl EventSink for NoopEventSink {}

/// OS-specific per-user config and app-private data directories.
pub trait PlatformPathsProvider: Send + Sync + 'static {
    /// Per-user config folder where `settings.json` lives.
    fn app_config_dir(&self) -> Result<PathBuf, AppError>;
    /// App-private data folder (used on Android for `<app data>/vaults` and
    /// `<app data>/quick`).
    fn app_data_dir(&self) -> Result<PathBuf, AppError>;
}

/// Native file/folder pickers and Android Storage Access Framework operations.
pub trait FilePickerProvider: Send + Sync + 'static {
    /// Desktop folder picker. `None` = cancelled.
    fn pick_folder(&self, _title: Option<&str>) -> Result<Option<PathBuf>, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    /// Desktop single-file picker with an extension filter. `None` = cancelled.
    fn pick_file(
        &self,
        _title: Option<&str>,
        _filter_name: &str,
        _extensions: &[&str],
    ) -> Result<Option<PathBuf>, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    /// Multi-file picker (desktop paths or Android `content://` URIs).
    fn pick_files(&self) -> Result<Option<Vec<PickedEntry>>, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    /// Desktop "Save as" dialog with a suggested filename.
    fn save_file(&self, _suggested_name: &str) -> Result<Option<PathBuf>, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    /// Android: SAF folder picker for importing a folder tree.
    fn pick_tree(&self) -> Result<Option<PickedTreeInfo>, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    /// Android: SAF folder picker for a vault in another app. The permission
    /// to read it, and to change it if that app allows it, is kept until
    /// [`release_tree`](Self::release_tree).
    fn pick_remote_tree(&self) -> Result<Option<PickedTreeInfo>, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    /// Android: gives back what [`pick_remote_tree`](Self::pick_remote_tree)
    /// or [`keep_tree`](Self::keep_tree) got.
    fn release_tree(&self, _tree_uri: &str) -> Result<(), AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    /// Android: SAF folder picker for a new vault, on the phone or in another
    /// app. Files can be made in it until Pyxis is closed.
    fn pick_new_vault_tree(&self) -> Result<Option<PickedTreeInfo>, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    /// Android: what [`pick_new_vault_tree`](Self::pick_new_vault_tree) gave
    /// can be read and changed until [`release_tree`](Self::release_tree).
    fn keep_tree(&self, _tree_uri: &str) -> Result<(), AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    /// Android: whether the user has allowed Pyxis to change files in a
    /// picked tree, and not only to read them.
    fn can_change_tree(&self, _tree_uri: &str) -> bool {
        false
    }

    /// Android: list children of a folder inside a picked SAF tree. Fails if
    /// the app that has the folder can't say what is in it.
    fn list_tree_children(
        &self,
        _tree_uri: &str,
        _folder_id: &str,
    ) -> Result<Vec<DocChild>, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    /// Android sideload: ensure "All files access" and return primary storage root.
    fn ensure_all_files(&self) -> Result<PathBuf, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    /// Android sideload: pick a real folder on phone/SD storage.
    fn pick_real_folder(&self) -> Result<Option<PathBuf>, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    /// Android: open a `content://` URI for reading.
    fn open_content_read(&self, _uri: &str) -> Result<File, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    /// Android: open a `content://` URI for writing (mode "wt").
    fn open_content_write(&self, _uri: &str) -> Result<File, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    /// Android: plain-delete a batch of `content://` URIs.
    fn delete_content_documents(&self, uris: &[&str]) -> Vec<Result<(), AppError>> {
        uris.iter()
            .map(|_| Err(AppError::kind(Problem::NotOnThisDevice)))
            .collect()
    }

    /// Android "Save to device": ACTION_CREATE_DOCUMENT picker.
    fn pick_save_document(
        &self,
        _name: &str,
        _mime: &str,
    ) -> Result<Option<(String, String)>, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    /// Android "Save to device": ACTION_OPEN_DOCUMENT_TREE picker (write access).
    fn pick_save_tree(&self) -> Result<Option<(String, String)>, AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    /// Android "Save to device": create a file or folder inside a picked tree.
    fn create_document(
        &self,
        _tree: &str,
        _parent: Option<&str>,
        _name: &str,
        _mime: &str,
    ) -> Result<(String, String), AppError> {
        Err(AppError::kind(Problem::NotOnThisDevice))
    }

    /// Android "Save to device": best-effort delete of a created document.
    fn discard_document(&self, _uri: &str) -> bool {
        false
    }
}

/// Android share-sheet inbox provider.
pub trait ShareProvider: Send + Sync + 'static {
    /// Takes any `content://` URIs shared to Pyxis since the last call.
    fn take_shared_uris(&self) -> Vec<String> {
        Vec::new()
    }
}

/// Thread-safe hardware Keystore + BiometricPrompt provider (Android).
pub trait KeystoreProvider: Keystore + Send + Sync + 'static {}

impl<T: Keystore + Send + Sync + 'static> KeystoreProvider for T {}

/// Alias matching the architecture specification for biometric-gated keystore ops.
pub trait BiometricProvider: KeystoreProvider {}

impl<T: KeystoreProvider> BiometricProvider for T {}

/// No-op providers useful in unit tests and desktop defaults.
#[derive(Default)]
pub struct NoopFilePicker;
impl FilePickerProvider for NoopFilePicker {}

#[derive(Default)]
pub struct NoopShareProvider;
impl ShareProvider for NoopShareProvider {}

#[derive(Default)]
pub struct StaticPathsProvider {
    pub config_dir: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
}

impl PlatformPathsProvider for StaticPathsProvider {
    fn app_config_dir(&self) -> Result<PathBuf, AppError> {
        self.config_dir
            .clone()
            .ok_or_else(|| AppError::from("No config directory available."))
    }

    fn app_data_dir(&self) -> Result<PathBuf, AppError> {
        self.data_dir
            .clone()
            .ok_or_else(|| AppError::from("No data directory available."))
    }
}

/// Sealed remote transport credential returned by Android Keystore
/// (`RemoteCredsPlugin.kt`). Never stores vault passphrases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedRemoteCred {
    pub iv: Vec<u8>,
    pub sealed: Vec<u8>,
    pub level: String,
}

/// Hardware-backed Keystore wrapper for saved direct-remote transport
/// credentials (SFTP password/key, WebDAV password/token, S3 secret key).
pub trait RemoteCredsProvider: Send + Sync + 'static {
    fn seal(&self, alias: &str, secret: &[u8], aad: &[u8]) -> Result<SealedRemoteCred, AppError>;
    fn open(
        &self,
        alias: &str,
        iv: &[u8],
        sealed: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, AppError>;
    fn delete(&self, alias: &str) -> Result<(), AppError>;
    fn purge(&self, keep_aliases: &[String]) -> Result<(), AppError>;
}

/// Authenticated in-memory random-access source for platform video thumbnail extractors.
pub trait VideoThumbSource: Send + Sync + 'static {
    fn size(&self) -> u64;
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, AppError>;
    fn is_cancelled(&self) -> bool;
}

/// Platform-native video thumbnail extractor (e.g. Android `MediaMetadataRetriever`
/// backed by an in-memory `MediaDataSource` over JNI).
pub trait VideoThumbProvider: Send + Sync + 'static {
    fn extract_video_thumb(
        &self,
        source: Arc<dyn VideoThumbSource>,
        entry_name: &str,
    ) -> Result<Option<Vec<u8>>, AppError> {
        let _ = (source, entry_name);
        Ok(None)
    }
}

/// Bundle of host platform providers injected into [`crate::AppService`].
#[derive(Clone)]
pub struct HostProviders {
    pub events: Arc<dyn EventSink>,
    pub paths: Arc<dyn PlatformPathsProvider>,
    pub picker: Arc<dyn FilePickerProvider>,
    pub share: Arc<dyn ShareProvider>,
    pub keystore: Option<Arc<dyn KeystoreProvider>>,
    pub remote_creds: Option<Arc<dyn RemoteCredsProvider>>,
    pub video_thumb: Option<Arc<dyn VideoThumbProvider>>,
}

impl Default for HostProviders {
    fn default() -> Self {
        HostProviders {
            events: Arc::new(NoopEventSink),
            paths: Arc::new(StaticPathsProvider::default()),
            picker: Arc::new(NoopFilePicker),
            share: Arc::new(NoopShareProvider),
            keystore: None,
            remote_creds: None,
            video_thumb: None,
        }
    }
}
