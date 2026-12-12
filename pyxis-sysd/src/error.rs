use std::fmt;

use serde::Serialize;

/// Stable, non-sensitive error categories exposed to IPC clients.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    Locked,
    NotFound,
    Unsupported,
    Conflict,
    Io,
    Dbus,
    Mount,
    Timeout,
}

/// An error whose display text is always a static, non-secret message.
#[derive(Clone, Copy, Debug)]
pub struct Error {
    pub(crate) code: ErrorCode,
    pub(crate) message: &'static str,
}

impl Error {
    pub(crate) const fn new(code: ErrorCode, message: &'static str) -> Self {
        Self { code, message }
    }

    pub(crate) const fn invalid(message: &'static str) -> Self {
        Self::new(ErrorCode::InvalidRequest, message)
    }

    pub(crate) const fn locked() -> Self {
        Self::new(ErrorCode::Locked, "session is locked")
    }

    pub(crate) const fn io(message: &'static str) -> Self {
        Self::new(ErrorCode::Io, message)
    }

    pub(crate) const fn dbus(message: &'static str) -> Self {
        Self::new(ErrorCode::Dbus, message)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message)
    }
}

impl std::error::Error for Error {}

pub(crate) type Result<T> = std::result::Result<T, Error>;
