#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::dbg_macro
)]

//! Privileged broker for pyxisOS (LAW-01).
//!
//! All privileged operations must flow through this daemon. The crate-level
//! attributes above are part of the security floor: no `unsafe`, and no
//! panicking/placeholder helpers in a process that runs as root.

fn main() {}
