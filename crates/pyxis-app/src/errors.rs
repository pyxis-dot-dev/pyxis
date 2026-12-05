//! The errors the page receives: a stable `code`, a plain-language
//! `message` and `hint`, and a technical `detail` (shown folded away).
//!
//! Before step 11c every command failed with a bare string. Strings are
//! fine to read but impossible to act on reliably: the page couldn't tell
//! "wrong password" from "disk full" without matching on English text. Now
//! each command fails with an `AppError`, which Tauri sends to the page as
//! a small JSON object:
//!
//! ```json
//! { "code": "disk-full", "message": "The disk is full.",
//!   "hint": "Free some space and try again. …", "detail": "No space left on device (os error 28)" }
//! ```
//!
//! The words and codes come from pyxis-core's `problem.rs`, so the CLI and
//! the app say the same thing. The page side is `ui/errors.js`.
//!
//! Nothing secret goes in here: no keys, no passwords, no file contents,
//! and no paths on the disk (see problem.rs for why).

use pyxis_core::container::{ContainerError, GrowthPlan};
use pyxis_core::problem::{self, Explained, Problem};
use serde::Serialize;
use std::error::Error;
use std::fmt;

/// Numbers the page needs to prompt before growing a container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GrowthNeeded {
    pub current_pages: u32,
    pub proposed_pages: u32,
    pub page_size: u32,
    pub current_bytes: u64,
    pub proposed_bytes: u64,
    pub extra_bytes: u64,
    pub available_bytes: Option<u64>,
}

impl GrowthNeeded {
    pub(crate) fn from_plan(plan: &GrowthPlan) -> GrowthNeeded {
        GrowthNeeded {
            current_pages: plan.current_pages,
            proposed_pages: plan.proposed_pages,
            page_size: plan.page_size,
            current_bytes: plan.current_bytes(),
            proposed_bytes: plan.proposed_bytes(),
            extra_bytes: plan.extra_bytes,
            available_bytes: plan.available_bytes,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct AppError {
    /// Stable machine-readable kind ("wrong-password", "disk-full", ...).
    pub code: &'static str,
    /// What happened, in a sentence or two.
    pub message: String,
    /// What to do about it ("" when there is nothing useful to say).
    pub hint: String,
    /// Technical detail for bug reports ("" if none).
    pub detail: String,
    /// When `code` is `container-needs-growth`, the sizes for the prompt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub growth: Option<Box<GrowthNeeded>>,
}

impl AppError {
    /// Explains a typed error (io, vault, ops, tags...): see problem.rs.
    /// Takes the error by value so it fits `.map_err(AppError::of)`.
    pub(crate) fn of<E: Error + 'static>(e: E) -> AppError {
        let growth = (&e as &dyn Error)
            .downcast_ref::<ContainerError>()
            .and_then(|c| match c {
                ContainerError::NeedsGrowth(plan) => Some(GrowthNeeded::from_plan(plan)),
                _ => None,
            });
        let mut app = AppError::from(problem::explain(&e));
        app.growth = growth.map(Box::new);
        app
    }

    /// The standard text of one kind of problem.
    pub(crate) fn kind(problem: Problem) -> AppError {
        AppError::from(Explained::new(problem, ""))
    }

    /// A kind with our own message (and its standard hint).
    pub(crate) fn with(problem: Problem, message: impl Into<String>) -> AppError {
        AppError::from(Explained::with_message(problem, message, ""))
    }

    /// "The vault is locked." Used by every command that needs a session.
    pub(crate) fn locked() -> AppError {
        AppError::kind(Problem::VaultLocked)
    }
}

impl From<Explained> for AppError {
    fn from(x: Explained) -> AppError {
        AppError {
            code: x.problem.code(),
            message: x.message,
            hint: x.hint,
            detail: x.detail,
            growth: None,
        }
    }
}

/// Plain text errors (most of our own checks: "Pick a folder first.") are
/// already written for people: they keep their words, code "other".
impl From<String> for AppError {
    fn from(message: String) -> AppError {
        AppError {
            code: Problem::Other.code(),
            message,
            hint: String::new(),
            detail: String::new(),
            growth: None,
        }
    }
}

impl From<&str> for AppError {
    fn from(message: &str) -> AppError {
        AppError::from(message.to_owned())
    }
}

/// So tests (and logs) can print it; the page uses the fields.
impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyxis_core::vault::VaultError;
    use std::io::{self, ErrorKind};

    #[test]
    fn typed_errors_get_their_code_and_advice() {
        let e = AppError::of(VaultError::WrongPasswordOrCorrupted);
        assert_eq!(e.code, "wrong-password");
        assert!(e.hint.contains("Caps Lock"));
        let e = AppError::of(io::Error::from(ErrorKind::StorageFull));
        assert_eq!(
            (e.code, e.message.as_str()),
            ("disk-full", "The disk is full.")
        );
        let e = AppError::of(io::Error::from(ErrorKind::PermissionDenied));
        assert_eq!(e.code, "permission-denied");
        assert_eq!(AppError::locked().code, "vault-locked");
        let e = AppError::from("Pick a folder first.");
        assert_eq!(
            (e.code, e.message.as_str()),
            ("other", "Pick a folder first.")
        );
    }

    #[test]
    fn it_serializes_as_the_page_expects() {
        let json = serde_json::to_string(&AppError::kind(Problem::VaultChanged)).unwrap();
        assert!(
            json.starts_with("{\"code\":\"vault-changed\",\"message\":"),
            "{json}"
        );
        assert!(
            json.contains("\"hint\":") && json.contains("\"detail\":\"\""),
            "{json}"
        );
    }
}
