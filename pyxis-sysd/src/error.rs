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
    Forbidden,
    Busy,
}

/// An error whose display text is always a static, non-secret message.
#[derive(Clone, Copy, Debug)]
pub struct Error {
    pub(crate) code: ErrorCode,
    pub(crate) message: &'static str,
}

impl ErrorCode {
    /// The wire name (`snake_case`), for the audit line.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::Locked => "locked",
            Self::NotFound => "not_found",
            Self::Unsupported => "unsupported",
            Self::Conflict => "conflict",
            Self::Io => "io",
            Self::Dbus => "dbus",
            Self::Mount => "mount",
            Self::Timeout => "timeout",
            Self::Forbidden => "forbidden",
            Self::Busy => "busy",
        }
    }
}

impl Error {
    pub(crate) const fn new(code: ErrorCode, message: &'static str) -> Self {
        Self { code, message }
    }

    pub(crate) const fn invalid(message: &'static str) -> Self {
        Self::new(ErrorCode::InvalidRequest, message)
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
