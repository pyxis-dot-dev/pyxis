//! `sd_notify(READY=1)` without libsystemd or `unsafe` (M6, L6).
//!
//! `pyxis-sysd.service` is `Type=notify`: systemd counts the daemon as
//! started only once the socket is bound, permissions are set and any stale
//! mounts are gone. The UI is ordered after it, so it never races an absent
//! socket (L6) and never starts next to stale mounts (M6).

use std::{
    os::{
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixDatagram},
        },
    },
    path::Path,
};

use crate::error::{Error, Result};

const NOTIFY_SOCKET: &str = "NOTIFY_SOCKET";

/// Tell systemd the daemon is ready. A no-op outside systemd (no
/// `NOTIFY_SOCKET`), so tests and manual runs still work.
pub(crate) fn ready() -> Result<()> {
    let Some(target) = std::env::var_os(NOTIFY_SOCKET) else {
        return Ok(());
    };
    send(target.as_bytes(), b"READY=1")
}

fn send(target: &[u8], message: &[u8]) -> Result<()> {
    let socket = UnixDatagram::unbound().map_err(|_| Error::io("cannot create notify socket"))?;
    let sent = match target.strip_prefix(b"@") {
        // Abstract-namespace address (systemd's default inside containers).
        Some(name) => {
            let address = SocketAddr::from_abstract_name(name)
                .map_err(|_| Error::io("invalid NOTIFY_SOCKET"))?;
            socket.send_to_addr(message, &address)
        }
        None if target.first() == Some(&b'/') => {
            socket.send_to(message, Path::new(std::ffi::OsStr::from_bytes(target)))
        }
        None => return Err(Error::io("invalid NOTIFY_SOCKET")),
    };
    match sent {
        Ok(written) if written == message.len() => Ok(()),
        _ => Err(Error::io("cannot notify systemd")),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use super::send;

    #[test]
    fn sends_ready_to_a_path_socket() {
        let path = std::env::temp_dir().join(format!("pyxis-sysd-notify-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let receiver = UnixDatagram::bind(&path);
        assert!(receiver.is_ok());
        let Ok(receiver) = receiver else { return };
        let target = path.to_string_lossy().into_owned();
        let sent = send(target.as_bytes(), b"READY=1");
        let mut buffer = [0_u8; 16];
        let received = receiver.recv(&mut buffer);
        let _ = std::fs::remove_file(&path);
        assert!(sent.is_ok());
        assert!(matches!(received, Ok(7)));
        assert_eq!(&buffer[..7], b"READY=1");
    }

    #[test]
    fn sends_ready_to_an_abstract_socket() {
        use std::os::{linux::net::SocketAddrExt, unix::net::SocketAddr};
        let name = format!("pyxis-sysd-notify-test-{}", std::process::id());
        let address = SocketAddr::from_abstract_name(name.as_bytes());
        assert!(address.is_ok());
        let Ok(address) = address else { return };
        let receiver = UnixDatagram::bind_addr(&address);
        assert!(receiver.is_ok());
        let Ok(receiver) = receiver else { return };
        assert!(send(format!("@{name}").as_bytes(), b"READY=1").is_ok());
        let mut buffer = [0_u8; 16];
        assert!(matches!(receiver.recv(&mut buffer), Ok(7)));
    }

    #[test]
    fn rejects_a_relative_target() {
        assert!(send(b"notify", b"READY=1").is_err());
        assert!(send(b"", b"READY=1").is_err());
    }
}
