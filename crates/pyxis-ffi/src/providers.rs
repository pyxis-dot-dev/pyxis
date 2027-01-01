//! Host platform providers for `pyxis-ffi` (Flutter desktop + Android).

use crate::dto::PyxisEvent;
use crate::frb_generated::StreamSink;
use pyxis_service::errors::AppError;
use pyxis_service::panel::DropNotice;
use pyxis_service::providers::{EventSink, HostProviders, PlatformPathsProvider};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use pyxis_service::providers::{FilePickerProvider, NoopShareProvider, PickedEntry};
#[cfg(target_os = "ios")]
use pyxis_service::providers::{NoopFilePicker, NoopShareProvider};
use pyxis_service::{Progress, ProgressUnit};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[cfg(not(any(target_os = "android", target_os = "ios")))]
const APP_ID: &str = "dev.pyxis.app";

/// Bridges `pyxis-service` outbound events to a Dart `Stream<PyxisEvent>`.
#[derive(Default)]
pub(crate) struct FfiEventSink {
    sink: Mutex<Option<StreamSink<PyxisEvent>>>,
}

impl FfiEventSink {
    pub(crate) fn set_sink(&self, sink: StreamSink<PyxisEvent>) {
        let mut guard = self.sink.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(sink);
    }

    pub(crate) fn clear_sink(&self) {
        let mut guard = self.sink.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }

    pub(crate) fn emit(&self, event: PyxisEvent) {
        let guard = self.sink.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sink) = guard.as_ref() {
            let _ = sink.add(event);
        }
    }
}

impl EventSink for FfiEventSink {
    fn progress(&self, progress: Progress) {
        self.emit(PyxisEvent::Progress {
            label: progress.label,
            done: progress.done,
            total: progress.total,
            cancellable: progress.cancellable,
            bytes: progress.unit == ProgressUnit::Bytes,
        });
    }

    fn window_hidden(&self) {
        self.emit(PyxisEvent::WindowHidden);
    }

    fn locked_in_background(&self) {
        self.emit(PyxisEvent::LockedInBackground);
    }

    fn file_drop(&self, notice: DropNotice) {
        self.emit(PyxisEvent::FileDrop {
            phase: notice.phase.to_owned(),
            count: notice.count as u64,
            accepted: notice.accepted,
        });
    }

    fn shared_waiting(&self, count: usize) {
        self.emit(PyxisEvent::SharedWaiting {
            count: count as u64,
        });
    }

    fn vault_file_replaced(&self) {
        self.emit(PyxisEvent::VaultFileReplaced);
    }

    fn vault_repaired(&self, pages: u64, lost: u64) {
        self.emit(PyxisEvent::VaultRepaired { pages, lost });
    }
}

/// Resolves config and app-data paths matching Tauri's `dev.pyxis.app` layout
/// so existing users keep their settings and vaults seamlessly.
struct DefaultPathsProvider {
    config_dir: Option<PathBuf>,
    data_dir: Option<PathBuf>,
}

impl PlatformPathsProvider for DefaultPathsProvider {
    fn app_config_dir(&self) -> Result<PathBuf, AppError> {
        if let Some(dir) = &self.config_dir {
            return Ok(dir.clone());
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Some(base) = dirs::config_dir() {
            return Ok(base.join(APP_ID));
        }
        Err(AppError::from("No config directory available."))
    }

    fn app_data_dir(&self) -> Result<PathBuf, AppError> {
        if let Some(dir) = &self.data_dir {
            return Ok(dir.clone());
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Some(base) = dirs::data_dir() {
            return Ok(base.join(APP_ID));
        }
        Err(AppError::from("No data directory available."))
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
struct DesktopFilePicker;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl FilePickerProvider for DesktopFilePicker {
    fn pick_folder(&self, title: Option<&str>) -> Result<Option<PathBuf>, AppError> {
        let mut dialog = rfd::FileDialog::new();
        if let Some(t) = title {
            dialog = dialog.set_title(t);
        }
        Ok(dialog.pick_folder())
    }

    fn pick_file(
        &self,
        title: Option<&str>,
        filter_name: &str,
        extensions: &[&str],
    ) -> Result<Option<PathBuf>, AppError> {
        let mut dialog = rfd::FileDialog::new();
        if let Some(t) = title {
            dialog = dialog.set_title(t);
        }
        if !extensions.is_empty() {
            dialog = dialog.add_filter(filter_name, extensions);
        }
        Ok(dialog.pick_file())
    }

    fn pick_files(&self) -> Result<Option<Vec<PickedEntry>>, AppError> {
        Ok(rfd::FileDialog::new()
            .pick_files()
            .map(|paths| paths.into_iter().map(PickedEntry::Path).collect()))
    }

    fn save_file(&self, suggested_name: &str) -> Result<Option<PathBuf>, AppError> {
        Ok(rfd::FileDialog::new()
            .set_file_name(suggested_name)
            .save_file())
    }
}

pub(crate) fn build_providers(
    events: Arc<FfiEventSink>,
    config_dir: Option<PathBuf>,
    data_dir: Option<PathBuf>,
) -> HostProviders {
    let paths: Arc<dyn PlatformPathsProvider> = Arc::new(DefaultPathsProvider {
        config_dir,
        data_dir,
    });

    #[cfg(target_os = "android")]
    {
        use crate::android_jni::{
            AndroidFilePicker, AndroidKeystore, AndroidRemoteCreds, AndroidShareProvider,
            AndroidVideoThumbProvider,
        };
        HostProviders {
            events,
            paths,
            picker: Arc::new(AndroidFilePicker),
            share: Arc::new(AndroidShareProvider),
            keystore: Some(Arc::new(AndroidKeystore)),
            remote_creds: Some(Arc::new(AndroidRemoteCreds)),
            video_thumb: Some(Arc::new(AndroidVideoThumbProvider)),
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        HostProviders {
            events,
            paths,
            picker: Arc::new(DesktopFilePicker),
            share: Arc::new(NoopShareProvider),
            keystore: None,
            remote_creds: None,
            video_thumb: None,
        }
    }

    #[cfg(target_os = "ios")]
    {
        HostProviders {
            events,
            paths,
            picker: Arc::new(NoopFilePicker),
            share: Arc::new(NoopShareProvider),
            keystore: None,
            remote_creds: None,
            video_thumb: None,
        }
    }
}
