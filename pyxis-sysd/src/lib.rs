#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::dbg_macro
)]

//! Privileged broker for pyxisOS.
//!
//! The unprivileged UI sends newline-delimited JSON requests over the restricted
//! Unix socket. `SessionUnlock` is a state assertion made by the trusted UI only
//! after pyxis-core has unlocked the vault; the daemon starts locked and every
//! panic lock returns it to that state. No secret is ever included in a response
//! or logged by this crate.

mod boot;
mod devices;
mod error;
mod exposure;
mod ipc;
mod lockdown;
mod notify;
mod peer;
mod phrase;
mod server;
mod session;
mod systemd;
mod usb;

pub use error::{Error, ErrorCode};
pub use ipc::{Request, Response};

/// Bind the privileged socket and serve requests until a fatal listener error.
///
/// M6/L6 start order: bind and secure the socket, clean up after a previous
/// instance that died with mounts up, tell systemd we are ready (only then
/// may the UI start), then make sure the UI runs and serve.
pub async fn run() -> Result<(), Error> {
    let server = server::Server::bind().await?;
    for failed in lockdown::recover_after_restart().await? {
        eprintln!("pyxis-sysd: recovery {}: {}", failed.step, failed.message);
    }
    notify::ready()?;
    tokio::spawn(async {
        for failed in lockdown::ensure_ui_started().await {
            eprintln!("pyxis-sysd: UI start {}: {}", failed.step, failed.message);
        }
    });
    server.serve().await
}
