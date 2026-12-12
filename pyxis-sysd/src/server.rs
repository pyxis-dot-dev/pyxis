use std::{
    fs::{self, Permissions},
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};

use nix::unistd::{Group, Uid, chown};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::Mutex,
    time::timeout,
};
use zeroize::Zeroizing;

use crate::{
    boot, devices,
    error::{Error, Result},
    ipc::{Request, Response},
    lockdown,
    session::{Session, SharedSecret},
    wifi,
};

const SOCKET_PATH: &str = "/run/pyxis/sysd.sock";
const RUNTIME_DIRECTORY: &str = "/run/pyxis";
const SOCKET_MODE: u32 = 0o660;
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const WIFI_TIMEOUT: Duration = Duration::from_secs(30);

struct Daemon {
    session: Mutex<Session>,
    /// Serializes panic locks: a second request waits for the first to finish.
    panic: Arc<Mutex<()>>,
}

impl Daemon {
    fn new() -> Self {
        Self {
            session: Mutex::new(Session::new()),
            panic: Arc::new(Mutex::new(())),
        }
    }

    async fn require_unlocked(&self) -> Result<()> {
        self.session.lock().await.require_unlocked()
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
                self.session.lock().await.unlock();
                Ok(Response::Session { unlocked: true })
            }
            Request::SessionLock => {
                self.session.lock().await.lock().await;
                Ok(Response::Session { unlocked: false })
            }
            Request::WifiScan => {
                self.require_unlocked().await?;
                let networks = timeout(WIFI_TIMEOUT, wifi::scan())
                    .await
                    .map_err(|_| Error::new(crate::ErrorCode::Timeout, "iwd scan timed out"))??;
                Ok(Response::WifiNetworks { networks })
            }
            Request::WifiDisconnect { interface } => {
                self.require_unlocked().await?;
                timeout(WIFI_TIMEOUT, wifi::disconnect(&interface))
                    .await
                    .map_err(|_| {
                        Error::new(crate::ErrorCode::Timeout, "iwd disconnect timed out")
                    })??;
                Ok(Response::Ok)
            }
            Request::WifiConnect {
                interface,
                ssid,
                passphrase,
            } => {
                let secret: SharedSecret = Arc::new(Mutex::new(passphrase));
                self.session
                    .lock()
                    .await
                    .register_active_buffer(secret.clone())?;
                let result = timeout(
                    WIFI_TIMEOUT,
                    wifi::connect(&interface, &ssid, secret.clone()),
                )
                .await;
                secret.lock().await.take();
                self.session.lock().await.unregister_active_buffer(&secret);
                match result {
                    Ok(result) => result?,
                    Err(_) => {
                        return Err(Error::new(
                            crate::ErrorCode::Timeout,
                            "iwd connection timed out",
                        ));
                    }
                }
                Ok(Response::Ok)
            }
            Request::BootStatus => {
                let secure_boot = boot::secure_boot_state();
                Ok(Response::BootStatus {
                    secure_boot,
                    verified: secure_boot.verified(),
                })
            }
            Request::DevicesList => Ok(Response::Devices {
                devices: devices::list().await?,
            }),
            Request::DeviceMount { device } => {
                Ok(Response::Mounted(devices::mount_device(device).await?))
            }
            Request::PanicLock => {
                // Lock and wipe daemon-owned buffers before any system step.
                self.session.lock().await.lock().await;
                // Step 2 kills the UI, which usually is the caller: run the
                // lockdown in its own task so the dropped connection cannot
                // cancel it halfway.
                let panic = self.panic.clone();
                let task = tokio::spawn(async move {
                    let _serialized = panic.lock().await;
                    lockdown::system_lockdown().await
                });
                let failures = task.await.unwrap_or_else(|_| {
                    vec![crate::ipc::PanicFailure {
                        step: "lockdown",
                        message: "system lockdown task failed",
                    }]
                });
                Ok(Response::PanicLocked { failures })
            }
        }
    }
}

pub(crate) struct Server {
    listener: UnixListener,
    daemon: Arc<Daemon>,
}

impl Server {
    pub(crate) async fn bind() -> Result<Self> {
        prepare_socket().await?;
        let listener = UnixListener::bind(SOCKET_PATH)
            .map_err(|_| Error::io("cannot bind pyxis-sysd socket"))?;
        secure_socket()?;
        Ok(Self {
            listener,
            daemon: Arc::new(Daemon::new()),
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
            tokio::spawn(async move {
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
    use crate::{
        error::ErrorCode,
        ipc::{Request, Response},
    };

    use super::Daemon;

    #[tokio::test]
    async fn wifi_is_rejected_while_locked() {
        let daemon = Daemon::new();
        let response = daemon.dispatch(Request::WifiScan).await;
        assert!(matches!(
            response,
            Response::Error {
                code: ErrorCode::Locked,
                ..
            }
        ));
    }
}
