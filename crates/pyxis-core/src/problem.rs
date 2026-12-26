//! Turning errors into messages people can act on.
//!
//! Every front end (the CLI, the desktop app) shows errors through
//! `explain`, so the same failure reads the same everywhere. Each message
//! answers three questions in plain language:
//!
//! 1. **What happened** ("The disk is full.")
//! 2. **Why**, when we know ("Pyxis needed to write ...")
//! 3. **What to do** ("Free some space and try again.")
//!
//! plus a stable machine-readable `code` (for the app's UI and for tests)
//! and a short technical `detail` (shown folded away, for bug reports).
//!
//! Rules for every message and detail:
//! * never a key, a password or file contents;
//! * never a path on the disk (the app shows its own folder name; paths can
//!   reveal user names and folder layouts in screenshots and bug reports).
//!   The details below come from our own error types and from
//!   `io::Error`'s Display, which holds the OS message ("No space left on
//!   device (os error 28)") but no path;
//! * vault names (like "Trip/a.jpg") may appear: they're the user's own.
//!
//! On "wrong password": the vault can't tell a wrong password from a
//! damaged key file. Both just fail the same integrity check, and that's on
//! purpose (see vault.rs). The message says so honestly instead of guessing.

use crate::chunked::ChunkError;
use crate::container::ContainerError;
use crate::rekey::RekeyError;
use crate::single_file::SingleFileError;
use crate::store::StoreError;
use crate::tags::TagError;
use crate::vault::VaultError;
use std::error::Error;
use std::io::{self, ErrorKind};

/// The kinds of failure we tell apart. Each has a stable `code` that the
/// app's JavaScript (and tests) match on. Never rename a code: add new ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    WrongPassword,
    NotAVault,
    UnsupportedVersion,
    Damaged,
    DiskFull,
    PermissionDenied,
    ReadOnlyDisk,
    NotFound,
    AlreadyExists,
    VaultLocked,
    VaultChanged,
    Busy,
    Cancelled,
    InvalidInput,
    /// Not possible on this kind of device (e.g. a folder picker on Android).
    NotOnThisDevice,
    /// The device doesn't have enough free memory for this (e.g. Argon2).
    NotEnoughMemory,
    /// Android "delete originals after import" (a PLAIN delete, not a
    /// wipe): the app holding the original didn't let us delete it.
    DeleteNotAllowed,
    /// The original changed after it was imported, so it wasn't deleted.
    OriginalChanged,
    Other,
    /// Quick unlock (Android biometrics) can't be used on this phone or
    /// right now (no strong biometric enrolled, no secure hardware, ...).
    QuickUnlockUnavailable,
    /// The quick-unlock rules ask for the password now (time, idle,
    /// restart, count, ...). The message says which rule.
    QuickUnlockExpired,
    /// The Keystore key is gone or invalid (new fingerprint enrolled,
    /// screen lock removed) or the vault's key file changed: quick unlock
    /// was turned off.
    QuickUnlockInvalidated,
    /// The biometric check failed or the quick-unlock data didn't verify.
    QuickUnlockFailed,
    /// Android locked biometrics after too many tries.
    QuickUnlockLockout,
    /// A container write needs more reserved space; the caller should ask
    /// before growing (auto-grow is off).
    NeedsGrowth,
    /// This vault requires a keyfile (2FA) in addition to the password.
    KeyfileRequired,
    /// The recovery key was malformed, failed its checksum, or didn't unlock the vault.
    InvalidRecoveryKey,
    /// This vault does not have a recovery key slot enabled.
    NoRecoveryKey,
    /// Another program (a sync app) replaced `vault.pxc` while it was open
    /// here. The app offers to keep the open version as a copy.
    VaultFileReplaced,
    /// Something in a vault for a synced folder has not arrived yet, or was
    /// lost.
    NotSynced,
    /// The place where the vault is stored (another app, a server) did not
    /// answer. Nothing is wrong with the vault.
    Unreachable,
    /// A vault that is stored in another app can only be viewed.
    ViewOnly,
    /// The remote server rejected the transport credentials (SFTP, WebDAV, S3).
    RemoteAuthFailed,
    /// First SFTP connection to a host whose SSH host key is not pinned yet.
    HostKeyUnknown,
    /// The SFTP server's SSH host key no longer matches the pinned fingerprint.
    HostKeyChanged,
    /// TLS handshake/certificate validation failed or a non-HTTPS endpoint was refused.
    TlsError,
}

impl Problem {
    pub const ALL: [Problem; 36] = [
        Problem::WrongPassword,
        Problem::NotAVault,
        Problem::UnsupportedVersion,
        Problem::Damaged,
        Problem::DiskFull,
        Problem::PermissionDenied,
        Problem::ReadOnlyDisk,
        Problem::NotFound,
        Problem::AlreadyExists,
        Problem::VaultLocked,
        Problem::VaultChanged,
        Problem::Busy,
        Problem::Cancelled,
        Problem::InvalidInput,
        Problem::NotOnThisDevice,
        Problem::NotEnoughMemory,
        Problem::DeleteNotAllowed,
        Problem::OriginalChanged,
        Problem::Other,
        Problem::QuickUnlockUnavailable,
        Problem::QuickUnlockExpired,
        Problem::QuickUnlockInvalidated,
        Problem::QuickUnlockFailed,
        Problem::QuickUnlockLockout,
        Problem::NeedsGrowth,
        Problem::KeyfileRequired,
        Problem::InvalidRecoveryKey,
        Problem::NoRecoveryKey,
        Problem::VaultFileReplaced,
        Problem::NotSynced,
        Problem::Unreachable,
        Problem::ViewOnly,
        Problem::RemoteAuthFailed,
        Problem::HostKeyUnknown,
        Problem::HostKeyChanged,
        Problem::TlsError,
    ];

    /// The stable code ("disk-full"). Shared with ui/errors.js.
    pub const fn code(self) -> &'static str {
        match self {
            Problem::WrongPassword => "wrong-password",
            Problem::NotAVault => "not-a-vault",
            Problem::UnsupportedVersion => "unsupported-version",
            Problem::Damaged => "damaged",
            Problem::DiskFull => "disk-full",
            Problem::PermissionDenied => "permission-denied",
            Problem::ReadOnlyDisk => "read-only",
            Problem::NotFound => "not-found",
            Problem::AlreadyExists => "already-exists",
            Problem::VaultLocked => "vault-locked",
            Problem::VaultChanged => "vault-changed",
            Problem::Busy => "busy",
            Problem::Cancelled => "cancelled",
            Problem::InvalidInput => "invalid-input",
            Problem::NotOnThisDevice => "not-on-this-device",
            Problem::NotEnoughMemory => "not-enough-memory",
            Problem::DeleteNotAllowed => "delete-not-allowed",
            Problem::OriginalChanged => "original-changed",
            Problem::Other => "other",
            Problem::QuickUnlockUnavailable => "quick-unlock-unavailable",
            Problem::QuickUnlockExpired => "quick-unlock-expired",
            Problem::QuickUnlockInvalidated => "quick-unlock-invalidated",
            Problem::QuickUnlockFailed => "quick-unlock-failed",
            Problem::QuickUnlockLockout => "quick-unlock-lockout",
            Problem::NeedsGrowth => "container-needs-growth",
            Problem::KeyfileRequired => "keyfile-required",
            Problem::InvalidRecoveryKey => "invalid-recovery-key",
            Problem::NoRecoveryKey => "no-recovery-key",
            Problem::VaultFileReplaced => "vault-file-replaced",
            Problem::NotSynced => "not-synced",
            Problem::Unreachable => "unreachable",
            Problem::ViewOnly => "view-only",
            Problem::RemoteAuthFailed => "remote-auth-failed",
            Problem::HostKeyUnknown => "host-key-unknown",
            Problem::HostKeyChanged => "host-key-changed",
            Problem::TlsError => "tls-error",
        }
    }

    /// What happened and why, when nothing more specific is known.
    pub const fn message(self) -> &'static str {
        match self {
            Problem::WrongPassword => {
                "Wrong password, or the vault's key file (vault.pxh) is damaged. The two look \
                 the same to the encryption, on purpose."
            }
            Problem::NotAVault => {
                "This isn't a Pyxis vault, or its key file (vault.pxh) is damaged."
            }
            Problem::UnsupportedVersion => {
                "This was made by a newer version of Pyxis, which uses a format this version \
                 doesn't know."
            }
            Problem::Damaged => {
                "An encrypted file failed its integrity check: it is damaged, was changed, or \
                 doesn't belong to this vault."
            }
            Problem::DiskFull => "The disk is full.",
            Problem::PermissionDenied => {
                "Pyxis isn't allowed to read or write there (permission denied)."
            }
            Problem::ReadOnlyDisk => "The disk or folder is read-only.",
            Problem::NotFound => "A file or folder Pyxis needs is missing.",
            Problem::AlreadyExists => "That name is already taken.",
            Problem::VaultLocked => "The vault is locked.",
            Problem::VaultChanged => {
                "The vault was changed by another program while it was open here."
            }
            Problem::Busy => "Another task is still running.",
            Problem::Cancelled => "Cancelled.",
            Problem::InvalidInput => "That isn't allowed.",
            Problem::NotOnThisDevice => "That isn't available on this device.",
            Problem::NotEnoughMemory => {
                "This device doesn't have enough free memory for that right now."
            }
            Problem::DeleteNotAllowed => {
                "The app that holds the original didn't let Pyxis delete it."
            }
            Problem::OriginalChanged => {
                "The original changed after it was imported, so it was not deleted."
            }
            Problem::Other => "Something went wrong.",
            Problem::QuickUnlockUnavailable => {
                "Quick unlock isn't available on this phone right now."
            }
            Problem::QuickUnlockExpired => {
                "Password needed: the quick-unlock rules ask for it now."
            }
            Problem::QuickUnlockInvalidated => {
                "Quick unlock was turned off: the phone's fingerprints or screen lock changed, \
                 or the vault's password changed."
            }
            Problem::QuickUnlockFailed => "The fingerprint check didn't unlock the vault.",
            Problem::QuickUnlockLockout => {
                "Android paused fingerprint unlock after too many tries."
            }
            Problem::NeedsGrowth => {
                "This container needs more reserved space before that write can fit."
            }
            Problem::KeyfileRequired => {
                "This vault requires a keyfile in addition to your password."
            }
            Problem::InvalidRecoveryKey => {
                "That recovery key is invalid, has a typo, or doesn't belong to this vault."
            }
            Problem::NoRecoveryKey => "This vault does not have a recovery key enabled.",
            Problem::VaultFileReplaced => {
                "Another program, probably a sync app, replaced this vault's file while it was \
                 open here. Your last change was not saved."
            }
            Problem::NotSynced => {
                "This vault is not completely in this folder yet, or part of it was lost."
            }
            Problem::Unreachable => "The place where this vault is stored can't be reached.",
            Problem::ViewOnly => {
                "This vault is opened read-only. Pyxis can show it, but not change it."
            }
            Problem::RemoteAuthFailed => "The remote server rejected the login credentials.",
            Problem::HostKeyUnknown => "This SFTP server's host key has not been verified yet.",
            Problem::HostKeyChanged => {
                "The SFTP server's host key does not match the fingerprint saved for this vault."
            }
            Problem::TlsError => {
                "Pyxis could not establish a trusted HTTPS connection to the server."
            }
        }
    }

    /// What the user can do about it ("" when there's nothing useful).
    pub const fn hint(self) -> &'static str {
        match self {
            Problem::WrongPassword => {
                "Check Caps Lock and the keyboard layout, then try again. If you're sure the \
                 password is right, restore vault.pxh from a backup."
            }
            Problem::NotAVault => {
                "Choose the vault's own folder (the one with vault.pxh in it). If it is the \
                 right folder, restore vault.pxh from a backup."
            }
            Problem::UnsupportedVersion => "Update Pyxis, then try again. Nothing was changed.",
            Problem::Damaged => {
                "Restore that file from a backup, or delete it. The rest of the vault is not \
                 affected."
            }
            Problem::DiskFull => "Free some space and try again. Nothing half-written was kept.",
            Problem::PermissionDenied => {
                "Check that you own the folder and may write to it, and that no other program \
                 has it locked."
            }
            Problem::ReadOnlyDisk => {
                "Copy the vault to a writable place, or switch off the drive's write \
                 protection. Reading still works."
            }
            Problem::NotFound => {
                "If the vault is on a removable drive or a network folder, check that it is \
                 still connected, then try again."
            }
            Problem::AlreadyExists => "Choose another name.",
            Problem::VaultLocked => "Unlock the vault and try again.",
            Problem::VaultChanged => {
                "Lock the vault and unlock it again, so Pyxis sees the current state."
            }
            Problem::Busy => "Wait for it to finish (or press Cancel), then try again.",
            Problem::Cancelled => "Nothing was changed.",
            Problem::InvalidInput => "",
            Problem::NotOnThisDevice => "Use Pyxis on a computer for this.",
            Problem::NotEnoughMemory => "Close other apps and try again. Nothing was changed.",
            Problem::DeleteNotAllowed => {
                "The copy in the vault is fine. Delete the original yourself in the app it came \
                 from (Gallery, Files, ...)."
            }
            Problem::OriginalChanged => {
                "The vault has the version that was imported. Import it again if you want the \
                 new version."
            }
            Problem::Other => {
                "If this keeps happening, include the technical details below in a bug report."
            }
            Problem::QuickUnlockUnavailable => {
                "Unlock with the password. Quick unlock needs Android 9 or newer, a strong \
                 fingerprint sensor with a fingerprint set up, and a screen lock."
            }
            Problem::QuickUnlockExpired | Problem::QuickUnlockLockout => {
                "Unlock with the password. Quick unlock works again afterwards."
            }
            Problem::QuickUnlockInvalidated => {
                "Unlock with the password, then turn quick unlock on again in Settings."
            }
            Problem::QuickUnlockFailed => "Try again, or unlock with the password.",
            Problem::NeedsGrowth => {
                "Grow the container first, or allow it to grow automatically. The larger file                  is visible without a password."
            }
            Problem::KeyfileRequired => {
                "Select the vault's keyfile and try again. If you lost the keyfile and enabled a \
                 recovery key, use Unlock with Recovery Key."
            }
            Problem::InvalidRecoveryKey => {
                "Double-check every group of 4 characters (0/O and 1/I/L are treated the same). \
                 A recovery key is invalidated whenever the vault is rekeyed."
            }
            Problem::NoRecoveryKey => {
                "Unlock the vault with your password (and keyfile, if required). Recovery keys \
                 are optional and can be enabled in Settings → Security."
            }
            Problem::VaultFileReplaced => {
                "Lock the vault and unlock it again to see the new version. To keep the version \
                 that is open now, save it as a copy first."
            }
            Problem::NotSynced => {
                "Wait until your sync app has finished, then lock the vault and unlock it \
                 again. If nothing changes, the missing files may still be on another device."
            }
            Problem::Unreachable => {
                "Check the internet connection, and that the app that connects to the storage \
                 can open the folder. Nothing is wrong with the vault itself."
            }
            Problem::ViewOnly => "To change it, open the vault on a computer.",
            Problem::RemoteAuthFailed => {
                "Check the username, password, SSH key, or access key and try again."
            }
            Problem::HostKeyUnknown => {
                "Compare the SHA-256 fingerprint with your server before trusting it."
            }
            Problem::HostKeyChanged => {
                "If you did not rebuild or change this server, do not connect. Otherwise remove \
                 the saved profile and add it again to verify the new fingerprint."
            }
            Problem::TlsError => {
                "Use an HTTPS endpoint with a valid certificate, and check the device clock."
            }
        }
    }
}

/// An error, explained. `message` + `hint` is what people read; `code` and
/// `detail` are for the UI logic and for bug reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Explained {
    pub problem: Problem,
    /// What happened (and why, when known). One or two sentences.
    pub message: String,
    /// What to do. May be empty.
    pub hint: String,
    /// Technical text (no paths, no secrets). May be empty.
    pub detail: String,
}

impl Explained {
    /// The standard text for `problem`, with a technical detail.
    pub fn new(problem: Problem, detail: impl Into<String>) -> Explained {
        Explained {
            problem,
            message: problem.message().to_owned(),
            hint: problem.hint().to_owned(),
            detail: detail.into(),
        }
    }

    /// A specific message (e.g. naming the item), with the standard hint.
    pub fn with_message(
        problem: Problem,
        message: impl Into<String>,
        detail: impl Into<String>,
    ) -> Explained {
        Explained {
            message: message.into(),
            ..Explained::new(problem, detail)
        }
    }

    pub fn code(&self) -> &'static str {
        self.problem.code()
    }

    /// Message and hint as one line ("The disk is full. Free some space...").
    pub fn sentence(&self) -> String {
        if self.hint.is_empty() {
            self.message.clone()
        } else {
            format!("{} {}", self.message, self.hint)
        }
    }
}

/// Starts a sentence with a capital letter and ends it with a full stop:
/// our error types' Display texts are lower-case fragments ("\"a\" already
/// exists") written to be embedded; as a message they need to be sentences.
pub fn as_sentence(text: &str) -> String {
    let text = text.trim();
    let mut chars = text.chars();
    let mut out: String = match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => return String::new(),
    };
    if !out.ends_with(['.', '!', '?', ')']) {
        out.push('.');
    }
    out
}

/// What an `io::Error` means for the user. Used for every I/O failure.
pub fn explain_io(e: &io::Error) -> Explained {
    let problem = match e.kind() {
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => Problem::DiskFull,
        ErrorKind::PermissionDenied => Problem::PermissionDenied,
        ErrorKind::ReadOnlyFilesystem => Problem::ReadOnlyDisk,
        ErrorKind::NotFound => Problem::NotFound,
        ErrorKind::AlreadyExists => Problem::AlreadyExists,
        ErrorKind::Interrupted => Problem::Cancelled,
        _ => {
            // Some platforms report "disk full" only as a raw OS error
            // (28 = ENOSPC on Linux/macOS, 112 = ERROR_DISK_FULL on Windows).
            match e.raw_os_error() {
                Some(28) if cfg!(unix) => Problem::DiskFull,
                Some(112) if cfg!(windows) => Problem::DiskFull,
                _ => Problem::Other,
            }
        }
    };
    let mut out = Explained::new(problem, e.to_string());
    if problem == Problem::Other {
        out.message = "Reading or writing a file failed.".to_owned();
        out.hint = "Check that the disk is connected and working, then try again.".to_owned();
    }
    out
}

fn explain_vault(e: &VaultError) -> Explained {
    let detail = e.to_string();
    match e {
        VaultError::WrongPasswordOrCorrupted => Explained::new(Problem::WrongPassword, detail),
        VaultError::BadHeader | VaultError::NotContainer => {
            Explained::new(Problem::NotAVault, detail)
        }
        VaultError::UnsupportedVersion(_)
        | VaultError::UnsupportedAlgorithm(_)
        | VaultError::NewerFeature => Explained::new(Problem::UnsupportedVersion, detail),
        VaultError::KdfOutOfRange(_) => Explained::with_message(
            Problem::NotOnThisDevice,
            "This vault's password settings need more memory or time than this device \
             allows, so it can't be opened here.",
            detail,
        ),
        VaultError::CorruptEntry => Explained::new(Problem::Damaged, detail),
        VaultError::PasswordTooShort
        | VaultError::WeakKdf
        | VaultError::NameTooLong
        | VaultError::InvalidName => {
            Explained::with_message(Problem::InvalidInput, as_sentence(&detail), detail)
        }
        VaultError::KeyDerivation => Explained::with_message(
            Problem::Other,
            "The password could not be processed (key derivation failed). This computer may \
             not have enough free memory for this vault's settings.",
            detail,
        ),
        VaultError::KeyfileRequired => Explained::new(Problem::KeyfileRequired, detail),
        VaultError::InvalidRecoveryKey => Explained::new(Problem::InvalidRecoveryKey, detail),
        VaultError::NoRecoveryKey => Explained::new(Problem::NoRecoveryKey, detail),
    }
}

fn explain_chunk(e: &ChunkError) -> Explained {
    match e {
        ChunkError::Io(io) => explain_io(io),
        ChunkError::UnsupportedVersion(_) => {
            Explained::new(Problem::UnsupportedVersion, e.to_string())
        }
        ChunkError::NameTooLong | ChunkError::InvalidName => Explained::with_message(
            Problem::InvalidInput,
            as_sentence(&e.to_string()),
            e.to_string(),
        ),
        _ => Explained::new(Problem::Damaged, e.to_string()),
    }
}

fn explain_tags(e: &TagError) -> Explained {
    let detail = e.to_string();
    match e {
        TagError::Invalid(_) => Explained {
            hint: "Your files are fine. Only the tags are affected.".into(),
            ..Explained::with_message(Problem::Damaged, "The tags file is damaged.", detail)
        },
        TagError::UnknownTag(_)
        | TagError::BadTag(_)
        | TagError::TooManyOnEntry
        | TagError::TooManyTags => {
            Explained::with_message(Problem::InvalidInput, as_sentence(&detail), detail)
        }
    }
}

/// Explains any error. Our own error types (and `io::Error`) are recognized
/// by their type; anything else (plain text errors) keeps its own text as
/// the message, with the code "other".
fn explain_container(e: &ContainerError) -> Explained {
    match e {
        ContainerError::Io(io) => explain_io(io),
        ContainerError::Vault(v) => explain_vault(v),
        ContainerError::Busy => Explained::with_message(
            Problem::Busy,
            "This vault is already open in another program.",
            e.to_string(),
        ),
        ContainerError::AlreadyExists => Explained::with_message(
            Problem::AlreadyExists,
            "A vault already exists in this folder; the container format never overwrites one.",
            e.to_string(),
        ),
        ContainerError::Damaged(_) => Explained::new(Problem::Damaged, e.to_string()),
        ContainerError::Full => Explained::with_message(
            Problem::InvalidInput,
            "This container is full (its reserved capacity is used up and cannot grow enough for this write).",
            e.to_string(),
        ),
        ContainerError::NeedsGrowth(plan) => Explained::with_message(
            Problem::NeedsGrowth,
            as_sentence(&crate::container::describe_growth(plan)),
            e.to_string(),
        ),
        ContainerError::NoDiskSpace => Explained::with_message(
            Problem::DiskFull,
            "There is not enough free disk space to grow this container.",
            e.to_string(),
        ),
        ContainerError::UncertainState => Explained::with_message(
            Problem::Damaged,
            "This container's two superblock copies do not both check out. Listing and export still work; changing the vault is refused until it is recovered into a new container.",
            e.to_string(),
        ),
        ContainerError::InvalidInput(why) => {
            Explained::with_message(Problem::InvalidInput, as_sentence(why), e.to_string())
        }
        ContainerError::WrongLock => Explained::new(Problem::InvalidInput, e.to_string()),
        ContainerError::NotFound => Explained::new(Problem::NotFound, e.to_string()),
        ContainerError::NameTaken(n) => Explained::with_message(
            Problem::AlreadyExists,
            format!("\"{n}\" already exists"),
            e.to_string(),
        ),
        ContainerError::Cancelled => Explained::new(Problem::Cancelled, e.to_string()),
        ContainerError::SimulatedCrash => Explained::new(Problem::Other, e.to_string()),
        ContainerError::Tag(t) => explain_tags(t),
        ContainerError::UnsupportedFormat(_) => {
            Explained::new(Problem::UnsupportedVersion, e.to_string())
        }
        ContainerError::ChangedOnDisk => Explained::new(Problem::VaultFileReplaced, e.to_string()),
        ContainerError::HeaderChanged => Explained::new(Problem::VaultChanged, e.to_string()),
        ContainerError::NotHere => Explained::with_message(
            Problem::NotSynced,
            "The data of this file is not in this folder: it has not been synced yet, or it was \
             lost.",
            e.to_string(),
        ),
        ContainerError::NotSynced => Explained::new(Problem::NotSynced, e.to_string()),
        ContainerError::Unreachable => Explained::new(Problem::Unreachable, e.to_string()),
        ContainerError::ViewOnly => Explained::new(Problem::ViewOnly, e.to_string()),
    }
}

pub fn explain(err: &(dyn Error + 'static)) -> Explained {
    if let Some(e) = err.downcast_ref::<io::Error>() {
        return explain_io(e);
    }
    if let Some(e) = err.downcast_ref::<VaultError>() {
        return explain_vault(e);
    }
    if let Some(e) = err.downcast_ref::<StoreError>() {
        return match e {
            StoreError::Io(io) if io.kind() == ErrorKind::NotFound => Explained::with_message(
                Problem::NotAVault,
                "There is no vault here (no vault.pxh in this folder).",
                io.to_string(),
            ),
            StoreError::Io(io) => explain_io(io),
            StoreError::Vault(v) => explain_vault(v),
            StoreError::Busy => Explained::with_message(
                Problem::Busy,
                "This vault is already open in another program.",
                e.to_string(),
            ),
            StoreError::HeaderChanged => Explained::new(Problem::VaultChanged, e.to_string()),
        };
    }
    if let Some(e) = err.downcast_ref::<ChunkError>() {
        return explain_chunk(e);
    }
    if let Some(e) = err.downcast_ref::<TagError>() {
        return explain_tags(e);
    }
    if let Some(e) = err.downcast_ref::<RekeyError>() {
        return match e {
            RekeyError::Io(io) => explain_io(io),
            RekeyError::Vault(v) => explain_vault(v),
            RekeyError::Cancelled => Explained::new(Problem::Cancelled, e.to_string()),
            RekeyError::Busy => Explained::with_message(
                Problem::Busy,
                "This vault is already open in another program.",
                e.to_string(),
            ),
            RekeyError::NoDiskSpace => Explained::with_message(
                Problem::DiskFull,
                "There is not enough free disk space to rekey this container. The original vault was not changed. Rekey needs about as much free space as the reserved container file.",
                e.to_string(),
            ),
            RekeyError::UncertainState => Explained::with_message(
                Problem::Damaged,
                "This container's two superblock copies do not both check out. Listing and export still work; changing the vault is refused until it is recovered.",
                e.to_string(),
            ),
            RekeyError::ChangedOnDisk => Explained::with_message(
                Problem::VaultFileReplaced,
                "Another program, probably a sync app, replaced this vault's file during the \
                 rekey, so the vault was not rekeyed.",
                e.to_string(),
            ),
            RekeyError::SyncedVault => Explained::with_message(
                Problem::InvalidInput,
                "A vault for a synced folder can't get a new master key in place. Copy it into a \
                 new vault instead: the copy has a new master key.",
                e.to_string(),
            ),
            #[cfg(test)]
            RekeyError::SimulatedCrash => Explained::new(Problem::Other, e.to_string()),
        };
    }
    if let Some(e) = err.downcast_ref::<SingleFileError>() {
        return match e {
            SingleFileError::Io(io) => explain_io(io),
            SingleFileError::WrongPasswordOrCorrupted => Explained::with_message(
                Problem::WrongPassword,
                "Wrong password, or the file is damaged or was changed. The two look the same \
                 to the encryption, on purpose.",
                e.to_string(),
            ),
            SingleFileError::PasswordTooShort | SingleFileError::BadSettings => {
                Explained::with_message(
                    Problem::InvalidInput,
                    as_sentence(&e.to_string()),
                    e.to_string(),
                )
            }
            SingleFileError::UnsupportedVersion(_) => {
                Explained::new(Problem::UnsupportedVersion, e.to_string())
            }
        };
    }
    if let Some(e) = err.downcast_ref::<ContainerError>() {
        return explain_container(e);
    }
    // A plain text error (our front ends build some with `format!`): its
    // text is already written for people.
    let text = err.to_string();
    Explained {
        problem: Problem::Other,
        message: as_sentence(&text),
        hint: String::new(),
        detail: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code_of(e: impl Error + 'static) -> &'static str {
        explain(&e).code()
    }

    #[test]
    fn codes_are_unique_and_stable() {
        let mut seen = std::collections::BTreeSet::new();
        for p in Problem::ALL {
            assert!(seen.insert(p.code()), "{p:?}");
            assert!(p.message().ends_with('.'), "{p:?}");
        }
        // These exact strings are matched by ui/errors.js: never rename.
        assert_eq!(Problem::WrongPassword.code(), "wrong-password");
        assert_eq!(Problem::DiskFull.code(), "disk-full");
        assert_eq!(Problem::VaultChanged.code(), "vault-changed");
        assert_eq!(Problem::NotOnThisDevice.code(), "not-on-this-device");
        assert_eq!(Problem::NotEnoughMemory.code(), "not-enough-memory");
        assert_eq!(Problem::DeleteNotAllowed.code(), "delete-not-allowed");
        assert_eq!(Problem::OriginalChanged.code(), "original-changed");
        assert_eq!(
            Problem::QuickUnlockUnavailable.code(),
            "quick-unlock-unavailable"
        );
        assert_eq!(Problem::QuickUnlockExpired.code(), "quick-unlock-expired");
        assert_eq!(
            Problem::QuickUnlockInvalidated.code(),
            "quick-unlock-invalidated"
        );
        assert_eq!(Problem::QuickUnlockFailed.code(), "quick-unlock-failed");
        assert_eq!(Problem::QuickUnlockLockout.code(), "quick-unlock-lockout");
    }

    #[test]
    fn each_important_failure_gets_the_right_kind() {
        assert_eq!(
            code_of(VaultError::WrongPasswordOrCorrupted),
            "wrong-password"
        );
        assert_eq!(code_of(VaultError::BadHeader), "not-a-vault");
        assert_eq!(
            code_of(VaultError::UnsupportedVersion(9)),
            "unsupported-version"
        );
        assert_eq!(
            code_of(VaultError::UnsupportedAlgorithm(9)),
            "unsupported-version"
        );
        assert_eq!(code_of(VaultError::CorruptEntry), "damaged");
        assert_eq!(code_of(ChunkError::Corrupt), "damaged");
        assert_eq!(
            code_of(io::Error::from(ErrorKind::StorageFull)),
            "disk-full"
        );
        assert_eq!(
            code_of(io::Error::from(ErrorKind::QuotaExceeded)),
            "disk-full"
        );
        assert_eq!(
            code_of(io::Error::from(ErrorKind::PermissionDenied)),
            "permission-denied"
        );
        assert_eq!(
            code_of(io::Error::from(ErrorKind::ReadOnlyFilesystem)),
            "read-only"
        );
        assert_eq!(code_of(io::Error::from(ErrorKind::NotFound)), "not-found");
        #[cfg(unix)]
        assert_eq!(code_of(io::Error::from_raw_os_error(28)), "disk-full");
        // Wrapped: the inner cause decides.
        assert_eq!(
            code_of(StoreError::Io(io::Error::from(ErrorKind::PermissionDenied))),
            "permission-denied"
        );
        assert_eq!(
            code_of(StoreError::Io(io::Error::from(ErrorKind::NotFound))),
            "not-a-vault"
        );
        assert_eq!(
            code_of(StoreError::Vault(VaultError::UnsupportedVersion(3))),
            "unsupported-version"
        );
        assert_eq!(
            code_of(RekeyError::Vault(VaultError::WrongPasswordOrCorrupted)),
            "wrong-password"
        );
        assert_eq!(code_of(RekeyError::Cancelled), "cancelled");
        assert_eq!(code_of(StoreError::Busy), "busy");
        assert_eq!(code_of(RekeyError::Busy), "busy");
        assert_eq!(code_of(TagError::Invalid("x")), "damaged");
        assert_eq!(code_of(VaultError::NotContainer), "not-a-vault");
        assert_eq!(code_of(VaultError::NewerFeature), "unsupported-version");
        assert_eq!(
            code_of(VaultError::KdfOutOfRange(crate::KdfParams::DEFAULT)),
            "not-on-this-device"
        );
        assert_eq!(
            code_of(ContainerError::UnsupportedFormat("index")),
            "unsupported-version"
        );
        assert_eq!(
            code_of(SingleFileError::WrongPasswordOrCorrupted),
            "wrong-password"
        );
        assert_eq!(
            code_of(SingleFileError::UnsupportedVersion(9)),
            "unsupported-version"
        );
        assert_eq!(code_of(SingleFileError::PasswordTooShort), "invalid-input");
        assert_eq!(code_of(SingleFileError::BadSettings), "invalid-input");
        assert_eq!(
            code_of(SingleFileError::Io(io::Error::from(ErrorKind::StorageFull))),
            "disk-full"
        );
        assert_eq!(code_of(VaultError::PasswordTooShort), "invalid-input");
        assert_eq!(code_of(VaultError::WeakKdf), "invalid-input");
        assert_eq!(code_of(ContainerError::Busy), "busy");
        assert_eq!(code_of(ContainerError::AlreadyExists), "already-exists");
        assert_eq!(code_of(ContainerError::Damaged("torn")), "damaged");
        assert_eq!(code_of(ContainerError::Full), "invalid-input");
        assert_eq!(
            code_of(ContainerError::NeedsGrowth(crate::container::GrowthPlan {
                current_pages: 8,
                proposed_pages: 10,
                page_size: 1024,
                extra_bytes: 2048,
                available_bytes: None,
            })),
            "container-needs-growth"
        );
        assert_eq!(code_of(ContainerError::NoDiskSpace), "disk-full");
        assert_eq!(code_of(ContainerError::NotFound), "not-found");
        assert_eq!(
            code_of(ContainerError::NameTaken("a.txt".into())),
            "already-exists"
        );
        assert_eq!(code_of(ContainerError::UncertainState), "damaged");
        assert_eq!(code_of(ContainerError::Cancelled), "cancelled");
        assert_eq!(code_of(RekeyError::NoDiskSpace), "disk-full");
        assert_eq!(code_of(RekeyError::UncertainState), "damaged");
        assert_eq!(code_of(RekeyError::SyncedVault), "invalid-input");
    }

    #[test]
    fn messages_are_sentences_with_advice_and_no_paths() {
        let e = explain(&io::Error::from(ErrorKind::StorageFull));
        assert_eq!(e.message, "The disk is full.");
        assert!(e.hint.contains("Free some space"));
        assert!(e.sentence().starts_with("The disk is full. Free"));

        let e = explain(&ContainerError::NameTaken("Trip/a.jpg".into()));
        assert_eq!(e.code(), "already-exists");

        // An I/O error built WITH a path (like fs::File::open's message on
        // some platforms) would still only show the kind's text and the
        // OS message here: paths are added by callers, never by us.
        let e = explain(&io::Error::new(ErrorKind::PermissionDenied, "denied"));
        assert!(!e.message.contains('/') && !e.hint.contains('/'));

        // Plain text errors keep their words, as a sentence.
        let text: Box<dyn Error> = "pick a folder first".into();
        let e = explain(text.as_ref());
        assert_eq!(
            (e.code(), e.message.as_str()),
            ("other", "Pick a folder first.")
        );
    }

    #[test]
    fn wrong_password_text_is_honest_about_damage() {
        let e = explain(&VaultError::WrongPasswordOrCorrupted);
        assert!(e.message.starts_with("Wrong password"));
        assert!(e.message.contains("damaged"));
        assert!(e.hint.contains("Caps Lock"));
    }

    #[test]
    fn as_sentence_rules() {
        assert_eq!(as_sentence("abc"), "Abc.");
        assert_eq!(as_sentence(" ok. "), "Ok.");
        assert_eq!(as_sentence("\u{e9}t\u{e9}"), "\u{c9}t\u{e9}.");
        assert_eq!(as_sentence(""), "");
    }
}
