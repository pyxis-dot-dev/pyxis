use std::{
    collections::HashSet,
    fs::{self, Permissions},
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};

use nix::unistd::{Group, Uid, User, chown};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::Mutex,
};
use zeroize::Zeroizing;

use crate::{
    boot, devices,
    error::{Error, ErrorCode, Result},
    exposure,
    ipc::{PanicFailure, Request, Response},
    lockdown, peer, phrase,
    session::Session,
    usb,
};

const SOCKET_PATH: &str = "/run/pyxis/sysd.sock";
const RUNTIME_DIRECTORY: &str = "/run/pyxis";
const SOCKET_MODE: u32 = 0o660;
const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// How often each vault exposure is checked for a pulled device (F4).
const EXPOSURE_WATCH_INTERVAL: Duration = Duration::from_millis(500);

/// State shared by the request handlers and the exposure watchers.
struct Shared {
    session: Mutex<Session>,
    /// Serializes panic locks: a second request waits for the first to finish.
    panic: Arc<Mutex<()>>,
    /// UUIDs of the volumes with a live `LAW-03.4` exposure. An entry is
    /// removed before sysd itself ends the exposure, so its watcher can tell
    /// a release from a pulled device.
    exposures: Mutex<HashSet<String>>,
}

impl Shared {
    /// `LAW-05.3`: lock, forget every exposure (their units are stopped by
    /// the lockdown), then run the system steps in their own task, so a
    /// dropped connection (the UI is killed in step 2) cannot cancel them.
    async fn panic_lock(&self) -> Vec<PanicFailure> {
        self.session.lock().await.lock();
        self.exposures.lock().await.clear();
        let panic = self.panic.clone();
        let task = tokio::spawn(async move {
            let _serialized = panic.lock().await;
            lockdown::system_lockdown().await
        });
        task.await.unwrap_or_else(|_| {
            vec![PanicFailure {
                step: "lockdown",
                message: "system lockdown task failed",
            }]
        })
    }

    /// `LAW-03.4`: locking ends every exposure. Best effort; the session is
    /// locked even if an unmount fails.
    async fn lock_session(&self) {
        self.session.lock().await.lock();
        let uuids: Vec<String> = self.exposures.lock().await.drain().collect();
        for uuid in uuids {
            if exposure::release(&uuid).await.is_err() {
                eprintln!("pyxis-sysd: a vault exposure did not end on lock");
            }
        }
    }
}

/// F4 / `LAW-05.3`: the device of a live exposure disappeared (its mounts
/// went away without sysd ending them): panic lock.
async fn watch_exposure(shared: Arc<Shared>, uuid: String) {
    loop {
        tokio::time::sleep(EXPOSURE_WATCH_INTERVAL).await;
        if !shared.exposures.lock().await.contains(&uuid) {
            return;
        }
        // A D-Bus hiccup is not a removal; check again next round.
        if !matches!(exposure::is_active(&uuid).await, Ok(false)) {
            continue;
        }
        if shared.exposures.lock().await.remove(&uuid) {
            eprintln!("pyxis-sysd: a vault device was removed; panic lock");
            let failures = shared.panic_lock().await;
            if !failures.is_empty() {
                eprintln!("pyxis-sysd: panic lock after removal had failures");
            }
        }
        return;
    }
}

struct Daemon {
    shared: Arc<Shared>,
}

impl Daemon {
    fn new() -> Self {
        Self {
            shared: Arc::new(Shared {
                session: Mutex::new(Session::new()),
                panic: Arc::new(Mutex::new(())),
                exposures: Mutex::new(HashSet::new()),
            }),
        }
    }

    async fn vault_expose(
        &self,
        device: String,
        directory: String,
        create: bool,
    ) -> Result<Response> {
        let locked = || Error::new(ErrorCode::Locked, "the session is locked");
        if !self.shared.session.lock().await.unlocked() {
            return Err(locked());
        }
        let exposed = exposure::expose(device, directory, create).await?;
        // The session may have been locked while the mounts were made:
        // decide under the session lock, so a lock either sees this exposure
        // or this check sees the lock.
        let session = self.shared.session.lock().await;
        if !session.unlocked() {
            drop(session);
            let _ = exposure::release(&exposed.uuid).await;
            return Err(locked());
        }
        self.shared
            .exposures
            .lock()
            .await
            .insert(exposed.uuid.clone());
        drop(session);
        tokio::spawn(watch_exposure(self.shared.clone(), exposed.uuid.clone()));
        Ok(Response::VaultExposed(exposed))
    }

    /// The session is unlocked and `uuid` has a live exposure.
    async fn unlocked_exposure(&self, uuid: &str) -> Result<()> {
        if !self.shared.session.lock().await.unlocked() {
            return Err(Error::new(ErrorCode::Locked, "the session is locked"));
        }
        if !self.shared.exposures.lock().await.contains(uuid) {
            return Err(Error::new(
                ErrorCode::NotFound,
                "no vault exposure for this volume",
            ));
        }
        Ok(())
    }

    /// LAW-00.5: seal first (slow, TPM), holding no lock, so a panic lock is
    /// never kept waiting; then write only if the session is still unlocked
    /// and the exposure still live. A lock in the few milliseconds of the
    /// write can still race it; its unmount then ends the write.
    async fn phrase_save(&self, uuid: String, phrase: phrase::Phrase) -> Result<Response> {
        self.unlocked_exposure(&uuid).await?;
        let sealed = phrase::seal(uuid.clone(), phrase).await?;
        self.unlocked_exposure(&uuid).await?;
        let replaced = phrase::write(sealed).await?;
        Ok(Response::PhraseSaved { replaced })
    }

    async fn dispatch(&self, request: Request) -> Response {
        match self.dispatch_inner(request).await {
            Ok(response) => response,
            Err(error) => Response::from(error),
        }
    }

    async fn dispatch_inner(&self, request: Request) -> Result<Response> {
        match request {
            Request::SessionUnlock => {
                self.shared.session.lock().await.unlock();
                Ok(Response::Session { unlocked: true })
            }
            Request::SessionLock => {
                self.shared.lock_session().await;
                Ok(Response::Session { unlocked: false })
            }
            Request::BootStatus => {
                let secure_boot = boot::secure_boot_state();
                Ok(Response::BootStatus {
                    secure_boot,
                    verified: secure_boot.verified(),
                })
            }
            Request::PhraseShow { uuid, directory } => {
                let (state, phrase) = phrase::show(uuid, directory).await?;
                Ok(Response::Phrase { state, phrase })
            }
            Request::PhraseSave { uuid, phrase } => self.phrase_save(uuid, phrase).await,
            Request::UsbStorageList => Ok(Response::UsbStorage {
                devices: usb::list_storage().await?,
            }),
            Request::UsbStorageAllow { id } => {
                usb::allow_storage(id).await?;
                Ok(Response::Ok)
            }
            Request::DevicesList => Ok(Response::Devices {
                devices: devices::list().await?,
            }),
            Request::DeviceMount { device } => {
                Ok(Response::Mounted(devices::mount_device(device).await?))
            }
            Request::VaultExpose {
                device,
                directory,
                create,
            } => self.vault_expose(device, directory, create).await,
            Request::VaultRelease { uuid } => {
                if !self.shared.exposures.lock().await.remove(&uuid) {
                    return Err(Error::new(
                        ErrorCode::NotFound,
                        "no vault exposure for this volume",
                    ));
                }
                exposure::release(&uuid).await?;
                Ok(Response::Ok)
            }
            Request::PanicLock => Ok(Response::PanicLocked {
                failures: self.shared.panic_lock().await,
            }),
        }
    }
}

pub(crate) struct Server {
    listener: UnixListener,
    daemon: Arc<Daemon>,
    /// The `pyxis` user, the only non-root peer allowed (H2, `peer.rs`).
    ui_uid: u32,
}

impl Server {
    pub(crate) async fn bind() -> Result<Self> {
        prepare_socket().await?;
        let listener = UnixListener::bind(SOCKET_PATH)
            .map_err(|_| Error::io("cannot bind pyxis-sysd socket"))?;
        secure_socket()?;
        let ui_uid = User::from_name("pyxis")
            .map_err(|_| Error::io("cannot look up pyxis user"))?
            .ok_or(Error::io("pyxis user does not exist"))?
            .uid
            .as_raw();
        Ok(Self {
            listener,
            daemon: Arc::new(Daemon::new()),
            ui_uid,
        })
    }

    pub(crate) async fn serve(self) -> Result<()> {
        loop {
            let (stream, _) = self
                .listener
                .accept()
                .await
                .map_err(|_| Error::io("pyxis-sysd socket accept failed"))?;
            let daemon = self.daemon.clone();
            let ui_uid = self.ui_uid;
            tokio::spawn(async move {
                if let Err(refused) = peer::authorize(&stream, ui_uid) {
                    eprintln!("pyxis-sysd: refused a connection: {refused}");
                    let (_, mut writer) = stream.into_split();
                    let _ = write_response(&mut writer, &Response::from(refused)).await;
                    return;
                }
                if let Err(error) = handle_connection(stream, daemon).await {
                    eprintln!("pyxis-sysd connection: {error}");
                }
            });
        }
    }
}

async fn prepare_socket() -> Result<()> {
    let group = Group::from_name("pyxis")
        .map_err(|_| Error::io("cannot look up pyxis group"))?
        .ok_or(Error::io("pyxis group does not exist"))?;
    let runtime_directory = Path::new(RUNTIME_DIRECTORY);
    fs::create_dir_all(runtime_directory)
        .map_err(|_| Error::io("cannot create pyxis runtime directory"))?;
    let metadata = fs::symlink_metadata(runtime_directory)
        .map_err(|_| Error::io("cannot inspect pyxis runtime directory"))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(Error::io("invalid pyxis runtime directory"));
    }
    chown(runtime_directory, Some(Uid::from_raw(0)), Some(group.gid))
        .map_err(|_| Error::io("cannot own pyxis runtime directory"))?;
    fs::set_permissions(runtime_directory, Permissions::from_mode(0o0750))
        .map_err(|_| Error::io("cannot secure pyxis runtime directory"))?;

    match fs::symlink_metadata(SOCKET_PATH) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            fs::remove_file(SOCKET_PATH).map_err(|_| Error::io("cannot remove stale socket"))?;
        }
        Ok(_) => return Err(Error::io("refusing to replace a non-socket path")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Error::io("cannot inspect pyxis-sysd socket path")),
    }
    Ok(())
}

fn secure_socket() -> Result<()> {
    let group = Group::from_name("pyxis")
        .map_err(|_| Error::io("cannot look up pyxis group"))?
        .ok_or(Error::io("pyxis group does not exist"))?;
    chown(SOCKET_PATH, Some(Uid::from_raw(0)), Some(group.gid))
        .map_err(|_| Error::io("cannot own pyxis-sysd socket"))?;
    fs::set_permissions(SOCKET_PATH, Permissions::from_mode(SOCKET_MODE))
        .map_err(|_| Error::io("cannot secure pyxis-sysd socket"))?;

    let metadata = fs::symlink_metadata(SOCKET_PATH)
        .map_err(|_| Error::io("cannot verify pyxis-sysd socket"))?;
    if metadata.uid() != 0
        || metadata.gid() != group.gid.as_raw()
        || metadata.permissions().mode() & 0o777 != SOCKET_MODE
        || !metadata.file_type().is_socket()
    {
        return Err(Error::io("pyxis-sysd socket ownership verification failed"));
    }
    Ok(())
}

async fn write_response<W>(writer: &mut W, response: &Response) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let encoded =
        serde_json::to_vec(response).map_err(|_| Error::io("cannot encode pyxis-sysd response"))?;
    writer
        .write_all(&encoded)
        .await
        .map_err(|_| Error::io("cannot write pyxis-sysd response"))?;
    writer
        .write_all(b"\n")
        .await
        .map_err(|_| Error::io("cannot terminate pyxis-sysd response"))?;
    writer
        .flush()
        .await
        .map_err(|_| Error::io("cannot flush pyxis-sysd response"))
}

async fn handle_connection(stream: UnixStream, daemon: Arc<Daemon>) -> Result<()> {
    let (mut reader, mut writer) = stream.into_split();
    let mut pending = Zeroizing::new(Vec::with_capacity(4096));
    let mut chunk = [0_u8; 4096];

    loop {
        if let Some(newline) = pending.iter().position(|byte| *byte == b'\n') {
            let line = Zeroizing::new(pending.drain(..=newline).collect::<Vec<u8>>());
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let response = match serde_json::from_slice::<Request>(&line) {
                Ok(request) => daemon.dispatch(request).await,
                Err(_) => Response::from(Error::invalid("invalid JSON IPC request")),
            };
            write_response(&mut writer, &response).await?;
            continue;
        }

        let read = reader
            .read(&mut chunk)
            .await
            .map_err(|_| Error::io("cannot read pyxis-sysd request"))?;
        if read == 0 {
            return Ok(());
        }
        if pending.len() + read > MAX_REQUEST_BYTES {
            let response = Response::from(Error::invalid("IPC request exceeds 64 KiB"));
            write_response(&mut writer, &response).await?;
            return Ok(());
        }
        pending.extend_from_slice(&chunk[..read]);
    }
}

#[cfg(test)]
mod tests {
    use crate::ipc::{Request, Response};

    use super::Daemon;

    #[tokio::test]
    async fn session_starts_locked_and_relocks() {
        let daemon = Daemon::new();
        assert!(!daemon.shared.session.lock().await.unlocked());
        assert!(matches!(
            daemon.dispatch(Request::SessionUnlock).await,
            Response::Session { unlocked: true }
        ));
        assert!(matches!(
            daemon.dispatch(Request::SessionLock).await,
            Response::Session { unlocked: false }
        ));
        assert!(!daemon.shared.session.lock().await.unlocked());
    }

    #[tokio::test]
    async fn vault_exposure_needs_an_unlocked_session() {
        let daemon = Daemon::new();
        let response = daemon
            .dispatch(Request::VaultExpose {
                device: "/dev/sda1".to_owned(),
                directory: "Vault".to_owned(),
                create: true,
            })
            .await;
        assert!(matches!(
            response,
            Response::Error {
                code: crate::ErrorCode::Locked,
                ..
            }
        ));
        assert!(matches!(
            daemon
                .dispatch(Request::VaultRelease {
                    uuid: "1234-ABCD".to_owned()
                })
                .await,
            Response::Error {
                code: crate::ErrorCode::NotFound,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn phrase_save_needs_an_unlocked_session_and_an_exposure() {
        let daemon = Daemon::new();
        let request = || {
            serde_json::from_str::<Request>(
                r#"{"op":"phrase_save","uuid":"1234-ABCD","phrase":"blue heron"}"#,
            )
            .unwrap_or(Request::SessionLock)
        };
        assert!(matches!(
            daemon.dispatch(request()).await,
            Response::Error {
                code: crate::ErrorCode::Locked,
                ..
            }
        ));
        daemon.dispatch(Request::SessionUnlock).await;
        assert!(matches!(
            daemon.dispatch(request()).await,
            Response::Error {
                code: crate::ErrorCode::NotFound,
                ..
            }
        ));
    }
}
