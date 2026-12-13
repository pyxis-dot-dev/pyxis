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
mod peer;
mod phrase;
mod server;
mod session;
mod systemd;
mod usb;

pub use error::{Error, ErrorCode};
pub use ipc::{Request, Response};

/// Bind the privileged socket and serve requests until a fatal listener error.
pub async fn run() -> Result<(), Error> {
    server::Server::bind().await?.serve().await
}
