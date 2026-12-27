//! What this kind of device may do: the Android rules of the experimental mobile build.
//!
//! The page hides desktop-only buttons on a phone, but hiding is only
//! cosmetic: the page is never trusted. Every rule here is ENFORCED in Rust,
//! by the command itself, so a modified page can't get around it.
//!
//! The rules are plain functions of a [`Platform`] value, with no `cfg` in
//! them, so the Linux test run checks the Android rules too
//! (`Platform::Android` is just a value there). Only [`Platform::CURRENT`]
//! depends on what we are compiled for.
//!
//! On a desktop every check here answers "allowed", so the desktop app
//! behaves exactly as before.
//!
//! Android rules (see docs/ANDROID.md and docs/THREAT_MODEL.md):
//! * Play Store builds keep vaults in the app's private storage,
//!   `<app data>/vaults/<name>`, with a checked name. Sideload builds also
//!   allow vaults anywhere ("All files access", `MANAGE_EXTERNAL_STORAGE`)
//!   and can Move a vault. A Storage Access Framework folder can't do the
//!   atomic rename / create-only writes our vault format relies on.
//! * No drag and drop, no desktop Export (it writes through paths and temp
//!   files). Instead, "Save to device" ([`Feature::SaveToDevice`],
//!   src/devicesave.rs) decrypts one file, or files and folders into one
//!   picked folder, straight into documents the user creates with
//!   Android's own pickers, after a warning that the copies are not
//!   encrypted. "Add folder…" works through Android's folder picker
//!   (Storage Access Framework, see src/tree.rs and src/mobile.rs).
//! * The desktop "delete originals" (OVERWRITE, then delete) is always off:
//!   overwriting means nothing on phone flash storage, and a `content://`
//!   file can't be overwritten in place anyway.
//! * Instead, Android has its own, separately named option: a PLAIN delete
//!   of the original after it is imported and checked
//!   ([`Feature::DeleteOriginals`], setting `deleteAfterImport`). It is not
//!   a secure erase and is never called one. Computers don't offer it (they
//!   have the wipe).
//! * Argon2 "Paranoid" (1 GiB) can't be chosen for a new vault, and before
//!   unlocking we check that the vault's Argon2 memory fits in free memory.
//!   Otherwise Android may simply kill the app halfway through.
//! * The vault locks when the app goes to the background (Rust does it on
//!   the window's `Suspended` event; the page only follows).

use crate::errors::AppError;
use pyxis_core::kdf::Strength;
use pyxis_core::problem::Problem;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// The kind of device we run on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Desktop,
    Android,
}

/// Something only some platforms may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feature {
    /// Choosing a vault folder anywhere on the disk.
    FolderPicker,
    /// "Add folder…": importing a whole folder tree.
    AddFolder,
    /// Importing files dragged onto the window.
    DropImport,
    /// Writing decrypted copies out of the vault.
    Export,
    /// "Delete originals after import (best-effort wipe)": overwrite, then
    /// delete. Computers only.
    WipeOriginals,
    /// "Delete originals after import (plain delete, not a secure wipe)":
    /// ask the app holding each original to delete it. Android only.
    DeleteOriginals,
    /// "Save to device…": decrypted copies into documents made with
    /// Android's pickers (src/devicesave.rs). Android only; computers
    /// have Export.
    SaveToDevice,
}

/// Fixed RAM-only tmpfs scratch directory on pyxisOS (LAW-02.2, LAW-02.3).
pub const PYXIS_OS_SCRATCH_DIR: &str = "/run/pyxis/scratch";

#[cfg(target_os = "linux")]
const PYXIS_OS_SYSD_SOCKET: &str = "/run/pyxis/sysd.sock";
#[cfg(target_os = "linux")]
const PYXIS_OS_SYSD_BIN: &str = "/usr/bin/pyxis-sysd";

/// Detects whether this process is running on pyxisOS.
///
/// Additive, fail-closed runtime check on Linux: returns `true` if `PYXIS_OS`
/// is `"1"` or `"true"` (case-insensitive) OR if either pyxisOS runtime marker
/// (`/run/pyxis/sysd.sock` per LAW-01.3, or `/usr/bin/pyxis-sysd` on the
/// immutable dm-verity rootfs) exists. On a real pyxisOS image, unsetting
/// `PYXIS_OS` or setting `PYXIS_OS=0` cannot disable pyxisOS enforcement.
pub fn detect_pyxis_os() -> bool {
    #[cfg(target_os = "linux")]
    {
        let env_on = std::env::var("PYXIS_OS").ok().is_some_and(|v| {
            let trimmed = v.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        });
        if env_on {
            return true;
        }
        detect_pyxis_os_markers(
            Path::new(PYXIS_OS_SYSD_SOCKET),
            Path::new(PYXIS_OS_SYSD_BIN),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn detect_pyxis_os_markers(sysd_socket: &Path, sysd_bin: &Path) -> bool {
    std::fs::symlink_metadata(sysd_socket).is_ok() || std::fs::symlink_metadata(sysd_bin).is_ok()
}

/// Resolves the scratch directory for ephemeral encrypted spill files
/// (`ArchiveScratch`, Vault Law 14).
///
/// - On pyxisOS (`LAW-02.3`): returns `pyxis_os_scratch` (always
///   `/run/pyxis/scratch` in production) after verifying it exists, is a real
///   directory (never a symlink), is not read-only, and can be read by this
///   process. Fails closed with a clear error if unavailable; never falls back
///   to `app_data_dir()`, `$HOME`, or `std::env::temp_dir()`.
/// - Elsewhere (desktop / Android): returns `<app_data_dir>/scratch`, falling
///   back to `<temp_dir>/pyxis/scratch` if `app_data_dir()` is unavailable.
pub fn resolve_scratch_dir(
    pyxis_os: bool,
    pyxis_os_scratch: &Path,
    paths: &dyn crate::providers::PlatformPathsProvider,
) -> Result<PathBuf, AppError> {
    if pyxis_os {
        let meta = std::fs::symlink_metadata(pyxis_os_scratch).map_err(|e| {
            let problem = match e.kind() {
                std::io::ErrorKind::NotFound => Problem::NotFound,
                std::io::ErrorKind::PermissionDenied => Problem::PermissionDenied,
                _ => Problem::Other,
            };
            AppError::with(
                problem,
                format!(
                    "pyxisOS scratch directory ({}) is unavailable: {e}",
                    pyxis_os_scratch.display()
                ),
            )
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(AppError::with(
                Problem::PermissionDenied,
                format!(
                    "pyxisOS scratch path ({}) is not a real directory.",
                    pyxis_os_scratch.display()
                ),
            ));
        }
        if meta.permissions().readonly() {
            return Err(AppError::with(
                Problem::ReadOnlyDisk,
                format!(
                    "pyxisOS scratch directory ({}) is read-only.",
                    pyxis_os_scratch.display()
                ),
            ));
        }
        std::fs::read_dir(pyxis_os_scratch).map_err(|e| {
            let problem = match e.kind() {
                std::io::ErrorKind::PermissionDenied => Problem::PermissionDenied,
                _ => Problem::Other,
            };
            AppError::with(
                problem,
                format!(
                    "pyxisOS scratch directory ({}) is not accessible: {e}",
                    pyxis_os_scratch.display()
                ),
            )
        })?;
        return Ok(pyxis_os_scratch.to_path_buf());
    }

    let base = paths
        .app_data_dir()
        .unwrap_or_else(|_| std::env::temp_dir().join("pyxis"));
    Ok(base.join("scratch"))
}

/// Extra free memory we want on top of Argon2's own, for the app itself
/// and the page (64 MiB). Only used on Android.
pub const UNLOCK_HEADROOM_KIB: u64 = 64 * 1024;

/// The longest vault name on Android (in characters).
pub const MAX_VAULT_NAME_CHARS: usize = 64;

/// The folder (inside the app's data folder) that holds the vaults on Android.
pub const VAULTS_DIR: &str = "vaults";

/// Android sideload build: vaults may live anywhere on the device ("All
/// files access"). Off in a Play Store build (Cargo feature `play-store`),
/// where vaults stay in the app's private storage.
pub const ANDROID_ALL_FILES: bool = !cfg!(feature = "play-store");

/// Android TV read-only form-factor build (`--features android-tv`).
pub const ANDROID_TV: bool = cfg!(feature = "android-tv");

/// Whether this build is compiled for Android TV (strictly read-only).
pub const fn is_android_tv() -> bool {
    ANDROID_TV
}

impl Platform {
    /// What this build runs on.
    pub const CURRENT: Platform = if cfg!(target_os = "android") {
        Platform::Android
    } else {
        Platform::Desktop
    };

    /// May this platform do `feature`?
    pub const fn allows(self, feature: Feature) -> bool {
        if ANDROID_TV {
            return !matches!(
                feature,
                Feature::Export
                    | Feature::SaveToDevice
                    | Feature::AddFolder
                    | Feature::DropImport
                    | Feature::WipeOriginals
                    | Feature::DeleteOriginals
                    | Feature::FolderPicker
            );
        }
        match self {
            // Everything as before; the plain delete is Android's.
            Platform::Desktop => {
                !matches!(feature, Feature::DeleteOriginals | Feature::SaveToDevice)
            }
            Platform::Android => match feature {
                Feature::AddFolder | Feature::DeleteOriginals | Feature::SaveToDevice => true,
                Feature::FolderPicker
                | Feature::DropImport
                | Feature::Export
                | Feature::WipeOriginals => false,
            },
        }
    }

    /// May this platform do `feature`, also honoring pyxisOS restrictions
    /// (`LAW-03.5`: no plaintext export or Save to device on pyxisOS)?
    pub const fn allows_with_pyxis_os(self, feature: Feature, pyxis_os: bool) -> bool {
        if pyxis_os && matches!(feature, Feature::Export | Feature::SaveToDevice) {
            return false;
        }
        self.allows(feature)
    }

    /// `Ok` if allowed, else the plain-language error the page shows, also
    /// honoring pyxisOS restrictions (`LAW-03.5`).
    pub fn check_with_pyxis_os(self, feature: Feature, pyxis_os: bool) -> Result<(), AppError> {
        if pyxis_os && matches!(feature, Feature::Export | Feature::SaveToDevice) {
            return Err(AppError::with(
                Problem::NotOnThisDevice,
                "Plaintext export is disabled on pyxisOS.",
            ));
        }
        self.check(feature)
    }

    /// `Ok` if allowed, else the plain-language error the page shows.
    pub fn check(self, feature: Feature) -> Result<(), AppError> {
        if self.allows(feature) {
            return Ok(());
        }
        if ANDROID_TV {
            return Err(AppError::with(
                Problem::NotOnThisDevice,
                "Pyxis on Android TV is read-only; this action isn't available on a TV.",
            ));
        }
        if feature == Feature::DeleteOriginals {
            // Only a computer gets here.
            let mut e = AppError::with(
                Problem::NotOnThisDevice,
                "The plain \"delete originals\" is only for Android.",
            );
            e.hint = "On a computer, use \"Delete originals after import\" \
                      in Settings."
                .into();
            return Err(e);
        }
        if feature == Feature::SaveToDevice {
            // Only a computer gets here.
            let mut e = AppError::with(
                Problem::NotOnThisDevice,
                "\"Save to device\" is only for Android.",
            );
            e.hint = "On a computer, use Export.".into();
            return Err(e);
        }
        let message = match feature {
            Feature::FolderPicker => {
                "On Android, vaults are kept inside Pyxis itself; you can't choose a folder."
            }
            Feature::AddFolder | Feature::DeleteOriginals | Feature::SaveToDevice => {
                "Adding a whole folder isn't available on Android yet. Add the files instead."
            }
            Feature::DropImport => "Dropping files isn't available on Android.",
            Feature::Export => {
                "Exporting isn't available on Android yet: it would put unencrypted copies \
                 where other apps can read them."
            }
            Feature::WipeOriginals => {
                "\"Delete originals after import\" isn't available on Android: overwriting \
                 files on phone storage doesn't reliably erase them."
            }
        };
        Err(AppError::with(Problem::NotOnThisDevice, message))
    }

    /// Whether "delete the originals" really happens for a request of
    /// `requested`. Always false on Android, whatever the page asks.
    pub const fn effective_wipe(self, requested: bool) -> bool {
        requested && self.allows(Feature::WipeOriginals)
    }

    /// Whether the plain delete (Android) really happens: the page asked
    /// for it for this import, the user's setting is on, and the platform
    /// offers it. Never on a computer, never with the setting off.
    pub const fn effective_delete(self, requested: bool, setting: bool) -> bool {
        requested && setting && self.allows(Feature::DeleteOriginals)
    }

    /// May vaults live in any folder? A computer: always. Android: unless
    /// this is a Play Store build (see [`ANDROID_ALL_FILES`]).
    pub const fn vaults_anywhere(self) -> bool {
        match self {
            Platform::Desktop => true,
            Platform::Android => ANDROID_ALL_FILES,
        }
    }

    /// Lock whenever the app goes to the background, whatever the setting?
    pub const fn always_lock_in_background(self) -> bool {
        matches!(self, Platform::Android)
    }

    /// Check the vault's Argon2 memory against free memory before unlocking?
    pub const fn checks_unlock_memory(self) -> bool {
        matches!(self, Platform::Android)
    }

    /// May a NEW vault use this strength preset?
    pub fn check_new_vault_strength(self, strength: Strength) -> Result<(), AppError> {
        if self == Platform::Android && strength == Strength::Paranoid {
            return Err(AppError::from(pyxis_core::problem::Explained {
                problem: Problem::NotOnThisDevice,
                message: "\"Paranoid\" needs 1 GiB of free memory, which a phone often \
                          doesn't have: Android may close Pyxis while it unlocks."
                    .to_owned(),
                hint: "Choose Balanced or High.".to_owned(),
                detail: String::new(),
            }));
        }
        Ok(())
    }

    /// May this platform offer `strength` in the picker at all?
    pub fn offers_strength(self, strength: Strength) -> bool {
        self.check_new_vault_strength(strength).is_ok()
    }

    /// Is `dir` an allowed vault folder? On a desktop: any folder. On
    /// Android: only `<root>/<valid name>` (no symlink), where `root` is the
    /// app's `vaults` folder, or (sideload build) also any absolute folder
    /// that isn't a symlink.
    pub fn check_vault_location(self, root: Option<&Path>, dir: &Path) -> Result<(), AppError> {
        match self {
            Platform::Desktop => Ok(()),
            Platform::Android => check_android_location(self.vaults_anywhere(), root, dir),
        }
    }
}

/// Android's rule for [`Platform::check_vault_location`]; `anywhere` is
/// the build switch, a parameter so both builds are tested.
pub fn check_android_location(
    anywhere: bool,
    root: Option<&Path>,
    dir: &Path,
) -> Result<(), AppError> {
    // A symlink planted there could point anywhere.
    let symlink = std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink());
    let in_root = root.is_some_and(|r| dir.parent() == Some(r));
    if anywhere && !in_root {
        if !dir.is_absolute() || symlink {
            return Err(AppError::with(
                Problem::InvalidInput,
                "Pyxis can't use that folder.",
            ));
        }
        return Ok(());
    }
    let outside = || {
        AppError::with(
            Problem::NotOnThisDevice,
            "On Android, Pyxis only opens vaults kept inside the app.",
        )
    };
    let (Some(root), Some(name)) = (root, dir.file_name()) else {
        return Err(outside());
    };
    if dir.parent() != Some(root) || symlink {
        return Err(outside());
    }
    let name = name.to_str().ok_or_else(outside)?;
    if validate_vault_name(name).ok() != Some(name) {
        return Err(outside());
    }
    Ok(())
}

/// Checks a vault name typed on Android and returns it trimmed.
///
/// It becomes ONE folder name under the app's `vaults` folder, so it must
/// not be able to climb out ("..", "/") or hide (".name"), and it must be
/// a normal, printable name of reasonable length.
pub fn validate_vault_name(name: &str) -> Result<&str, AppError> {
    let bad = |message: &str| Err(AppError::with(Problem::InvalidInput, message.to_owned()));
    let name = name.trim();
    if name.is_empty() {
        return bad("Type a name for the vault.");
    }
    if name.chars().count() > MAX_VAULT_NAME_CHARS {
        return bad("A vault name can have at most 64 characters.");
    }
    if name.starts_with('.') || name.ends_with('.') {
        return bad("A vault name can't start or end with a dot.");
    }
    let forbidden = |c: char| {
        c.is_control()
            || matches!(
                c,
                '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
            )
    };
    if name.chars().any(forbidden) {
        return bad("A vault name can't contain / \\ : * ? \" < > | or invisible characters.");
    }
    Ok(name)
}

/// `<app data>/vaults/<name>` for a checked name.
pub fn vault_dir(root: &Path, name: &str) -> Result<PathBuf, AppError> {
    Ok(root.join(validate_vault_name(name)?))
}

/// Before unlocking on Android: does the vault's Argon2 memory fit in free
/// memory (plus [`UNLOCK_HEADROOM_KIB`])? Unknown free memory = allowed
/// (we can't tell; the unlock may still work).
pub fn check_unlock_memory(needed_kib: u32, available_kib: Option<u64>) -> Result<(), AppError> {
    let Some(available) = available_kib else {
        return Ok(());
    };
    let needed = u64::from(needed_kib) + UNLOCK_HEADROOM_KIB;
    if needed <= available {
        return Ok(());
    }
    Err(AppError::from(pyxis_core::problem::Explained {
        problem: Problem::NotEnoughMemory,
        message: format!(
            "Unlocking this vault needs about {} MiB of free memory; this device has {} MiB \
             free right now.",
            needed / 1024,
            available / 1024
        ),
        hint: "Close other apps and try again. The vault's unlock strength was chosen when \
               it was made; a device with more memory can still open it. Nothing was changed."
            .to_owned(),
        detail: String::new(),
    }))
}

/// A file name for something picked on Android, where the picker gives a
/// `content://` address instead of a path. Such an address often has no
/// usable name (".../document/image%3A1234"), so: the last part of it
/// (percent-decoded) if that looks like a real file name with an extension
/// and passes our name rules, else `imported-<stamp>-<n>` plus an
/// extension guessed from the file's first bytes (`ext`), so the viewer
/// still knows it is an image or a video. `stamp` ([`utc_stamp`]) keeps a
/// second import from getting the same names as the first.
pub fn name_for_picked(uri: &str, index: usize, ext: Option<&str>, stamp: &str) -> String {
    let last = uri
        .rsplit('/')
        .next()
        .map(percent_decode)
        .unwrap_or_default();
    // Document ids look like "image:1234" or "primary:DCIM/a.jpg".
    let last = last
        .rsplit(['/', ':'])
        .next()
        .unwrap_or("")
        .trim()
        .to_owned();
    let has_ext = last
        .rsplit_once('.')
        .is_some_and(|(stem, e)| !stem.is_empty() && (1..=5).contains(&e.len()));
    if has_ext && validate_vault_name(&last).is_ok() {
        return last;
    }
    match ext {
        Some(e) => format!("imported-{stamp}-{index}.{e}"),
        None => format!("imported-{stamp}-{index}"),
    }
}

/// Error text with every `content://…` address replaced by "(picked
/// file)": those addresses can show other file names and are never shown
/// or logged (see src/mobile.rs). Android's errors often quote them.
pub fn scrub_content_uris(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = find_content_scheme(rest) {
        out.push_str(&rest[..at]);
        out.push_str("(picked file)");
        let tail = &rest[at..];
        let end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | ',' | ';'))
            .unwrap_or(tail.len());
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

fn find_content_scheme(s: &str) -> Option<usize> {
    const SCHEME: &[u8] = b"content://";
    let bytes = s.as_bytes();
    if bytes.len() < SCHEME.len() {
        return None;
    }
    for i in 0..=bytes.len() - SCHEME.len() {
        if bytes[i..i + SCHEME.len()].eq_ignore_ascii_case(SCHEME) && s.is_char_boundary(i) {
            return Some(i);
        }
    }
    None
}

/// "20261031-115930" (UTC) for seconds since 1970: the time part of the
/// fallback names above. UTC because the phone's time zone isn't known to
/// Rust without another dependency; it only has to be unique and sortable.
pub fn utc_stamp(unix_secs: u64) -> String {
    let days = unix_secs / 86_400;
    let secs = unix_secs % 86_400;
    // Howard Hinnant's days-to-civil algorithm (proleptic Gregorian).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}-{:02}{:02}{:02}",
        secs / 3_600,
        secs / 60 % 60,
        secs % 60
    )
}

/// A file extension from the first bytes of common photo and video formats.
pub fn ext_from_magic(head: &[u8]) -> Option<&'static str> {
    let at = |offset: usize, bytes: &[u8]| head.get(offset..offset + bytes.len()) == Some(bytes);
    if at(0, &[0xFF, 0xD8, 0xFF]) {
        Some("jpg")
    } else if at(0, b"\x89PNG\r\n\x1a\n") {
        Some("png")
    } else if at(0, b"GIF8") {
        Some("gif")
    } else if at(0, b"RIFF") && at(8, b"WEBP") {
        Some("webp")
    } else if at(0, b"RIFF") && at(8, b"AVI ") {
        Some("avi")
    } else if at(0, b"BM") {
        Some("bmp")
    } else if at(4, b"ftypheic") || at(4, b"ftypheix") || at(4, b"ftypmif1") {
        Some("heic")
    } else if at(4, b"ftypqt") {
        Some("mov")
    } else if at(4, b"ftyp") {
        Some("mp4")
    } else if at(0, &[0x1A, 0x45, 0xDF, 0xA3]) {
        Some("webm")
    } else if at(0, b"PK\x03\x04") || at(0, b"PK\x05\x06") {
        Some("zip")
    } else if at(0, b"7z\xBC\xAF\x27\x1C") {
        Some("7z")
    } else if at(0, b"Rar!\x1A\x07") {
        Some("rar")
    } else if at(0, b"%PDF-") {
        Some("pdf")
    } else {
        None
    }
}

/// "%3A" -> ":" (invalid escapes are kept as they are).
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(hex) = text.get(i + 1..i + 3)
            && let Ok(b) = u8::from_str_radix(hex, 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What the page needs to know to show the right buttons. The page uses it
/// only for LOOKS; the commands enforce the rules themselves.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformInfo {
    pub platform: Platform,
    pub folder_picker: bool,
    pub add_folder: bool,
    pub drop_import: bool,
    pub export: bool,
    pub wipe_originals: bool,
    pub delete_originals: bool,
    pub always_lock_in_background: bool,
    /// "Save to device…" (Android only). Left out of the JSON on a
    /// computer, so the desktop page is unchanged.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub save_to_device: bool,
    /// Vaults may live in any folder (Open / Where / Move are offered).
    pub vaults_anywhere: bool,
    /// Quick unlock with biometrics (Android only). Left out of the JSON
    /// on a computer, so the desktop page is unchanged.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub quick_unlock: bool,
}

impl PlatformInfo {
    pub fn of(p: Platform) -> PlatformInfo {
        Self::of_with_pyxis_os(p, false)
    }

    pub fn of_with_pyxis_os(p: Platform, pyxis_os: bool) -> PlatformInfo {
        PlatformInfo {
            platform: p,
            folder_picker: p.allows_with_pyxis_os(Feature::FolderPicker, pyxis_os),
            add_folder: p.allows_with_pyxis_os(Feature::AddFolder, pyxis_os),
            drop_import: p.allows_with_pyxis_os(Feature::DropImport, pyxis_os),
            export: p.allows_with_pyxis_os(Feature::Export, pyxis_os),
            wipe_originals: p.allows_with_pyxis_os(Feature::WipeOriginals, pyxis_os),
            delete_originals: p.allows_with_pyxis_os(Feature::DeleteOriginals, pyxis_os),
            always_lock_in_background: p.always_lock_in_background(),
            save_to_device: p.allows_with_pyxis_os(Feature::SaveToDevice, pyxis_os),
            vaults_anywhere: p.vaults_anywhere(),
            quick_unlock: !pyxis_os
                && !ANDROID_TV
                && cfg!(target_os = "android")
                && matches!(p, Platform::Android),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a computer has always been able to do.
    const DESKTOP_FEATURES: [Feature; 5] = [
        Feature::FolderPicker,
        Feature::AddFolder,
        Feature::DropImport,
        Feature::Export,
        Feature::WipeOriginals,
    ];

    #[test]
    fn the_desktop_allows_everything_as_before() {
        let d = Platform::Desktop;
        if ANDROID_TV {
            for f in DESKTOP_FEATURES {
                assert!(!d.allows(f) && d.check(f).is_err(), "{f:?}");
            }
            assert!(!d.allows(Feature::DeleteOriginals));
            assert!(!d.allows(Feature::SaveToDevice));
            assert!(!d.effective_wipe(true));
            assert!(!d.effective_delete(true, true));
            return;
        }
        for f in DESKTOP_FEATURES {
            assert!(d.allows(f) && d.check(f).is_ok(), "{f:?}");
        }
        assert!(d.effective_wipe(true) && !d.effective_wipe(false));
        // The Android plain delete never happens on a computer.
        let e = d.check(Feature::DeleteOriginals).unwrap_err();
        assert_eq!(e.code, "not-on-this-device");
        assert!(
            e.hint.contains("Delete originals after import"),
            "{}",
            e.hint
        );
        assert!(!d.effective_delete(true, true));
        // "Save to device" is Android's; a computer keeps Export.
        let e = d.check(Feature::SaveToDevice).unwrap_err();
        assert_eq!(e.code, "not-on-this-device");
        assert!(e.hint.contains("Export"), "{}", e.hint);
        assert!(d.vaults_anywhere());
        assert!(!d.always_lock_in_background() && !d.checks_unlock_memory());
        for s in Strength::ALL {
            assert!(d.check_new_vault_strength(s).is_ok() && d.offers_strength(s));
        }
        // Any folder, no root needed.
        assert!(
            d.check_vault_location(None, Path::new("/anywhere/x"))
                .is_ok()
        );
        #[cfg(not(target_os = "android"))]
        assert_eq!(Platform::CURRENT, Platform::Desktop);
    }

    #[test]
    fn android_refuses_desktop_only_features_in_plain_words() {
        let a = Platform::Android;
        for f in [
            Feature::FolderPicker,
            Feature::DropImport,
            Feature::Export,
            Feature::WipeOriginals,
        ] {
            let e = a.check(f).unwrap_err();
            assert_eq!(e.code, "not-on-this-device", "{f:?}");
            assert!(e.message.contains("Android"), "{}", e.message);
            assert!(!e.hint.is_empty());
        }
        // The page can ask for a wipe; it never happens.
        assert!(!a.effective_wipe(true) && !a.effective_wipe(false));
        // Add folder (SAF) and the plain delete are Android phone features,
        // disabled on Android TV.
        assert_eq!(a.check(Feature::AddFolder).is_ok(), !ANDROID_TV);
        assert_eq!(a.check(Feature::DeleteOriginals).is_ok(), !ANDROID_TV);
        assert_eq!(a.vaults_anywhere(), ANDROID_ALL_FILES);
        assert!(a.always_lock_in_background());
        assert!(a.checks_unlock_memory());
    }

    #[test]
    fn android_refuses_paranoid_only() {
        let a = Platform::Android;
        let e = a.check_new_vault_strength(Strength::Paranoid).unwrap_err();
        assert_eq!(e.code, "not-on-this-device");
        assert!(e.hint.contains("Balanced"));
        for s in [Strength::Low, Strength::Balanced, Strength::High] {
            assert!(a.check_new_vault_strength(s).is_ok() && a.offers_strength(s));
        }
        assert!(!a.offers_strength(Strength::Paranoid));
    }

    #[test]
    fn vault_names_cannot_escape_or_hide() {
        assert_eq!(
            validate_vault_name("  Photos 2026 ").unwrap(),
            "Photos 2026"
        );
        assert_eq!(validate_vault_name("Fotos été").unwrap(), "Fotos été");
        for bad in [
            "",
            "   ",
            ".",
            "..",
            ".hidden",
            "name.",
            "a/b",
            "a\\b",
            "../x",
            "c:",
            "a\u{0}b",
            "tab\there",
            "a\u{202E}gpj",
            "zero\u{200B}width",
            "x?",
            "pipe|",
        ] {
            let e = validate_vault_name(bad).unwrap_err();
            assert_eq!(e.code, "invalid-input", "{bad:?}");
        }
        assert!(validate_vault_name(&"x".repeat(64)).is_ok());
        assert!(validate_vault_name(&"x".repeat(65)).is_err());
        let root = Path::new("/data/app/vaults");
        assert_eq!(vault_dir(root, "Trip").unwrap(), root.join("Trip"));
        assert!(vault_dir(root, "../Trip").is_err());
    }

    #[test]
    fn android_only_opens_vaults_directly_under_its_root() {
        // The Play Store build (whatever this build is).
        let check = |root: Option<&Path>, dir: &Path| check_android_location(false, root, dir);
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("vaults");
        std::fs::create_dir_all(root.join("Trip")).unwrap();
        assert!(check(Some(&root), &root.join("Trip")).is_ok());
        for dir in [
            tmp.path().to_path_buf(),
            root.clone(),
            root.join("Trip").join("inner"),
            root.join(".."),
            root.join(".hidden"),
            PathBuf::from("/sdcard/DCIM"),
        ] {
            let e = check(Some(&root), &dir).unwrap_err();
            assert_eq!(e.code, "not-on-this-device", "{}", dir.display());
        }
        // No root known = refused, never "anything goes".
        assert!(check(None, &root.join("Trip")).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(tmp.path(), root.join("Link")).unwrap();
            assert!(check(Some(&root), &root.join("Link")).is_err());
        }
    }

    #[test]
    fn android_sideload_opens_any_real_folder_but_no_symlink() {
        let check = |root: Option<&Path>, dir: &Path| check_android_location(true, root, dir);
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("vaults");
        std::fs::create_dir_all(root.join("Trip")).unwrap();
        assert!(check(Some(&root), &root.join("Trip")).is_ok());
        let external = if cfg!(windows) {
            Path::new("C:/storage/emulated/0/Documents/Pyxis/Trip")
        } else {
            Path::new("/storage/emulated/0/Documents/Pyxis/Trip")
        };
        assert!(check(None, external).is_ok());
        assert!(check(Some(&root), tmp.path()).is_ok());
        // Inside the app's folder the name rules still apply.
        assert!(check(Some(&root), &root.join(".hidden")).is_err());
        assert!(check(None, Path::new("relative/Trip")).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(tmp.path(), tmp.path().join("Link")).unwrap();
            assert!(check(None, &tmp.path().join("Link")).is_err());
        }
    }

    #[test]
    fn unlock_memory_check_needs_argon2_plus_headroom() {
        let mib = |m: u64| m * 1024;
        // 64 MiB vault: needs 128 MiB free.
        assert!(check_unlock_memory(64 * 1024, Some(mib(128))).is_ok());
        let e = check_unlock_memory(64 * 1024, Some(mib(127))).unwrap_err();
        assert_eq!(e.code, "not-enough-memory");
        assert!(
            e.message.contains("128 MiB") && e.message.contains("127 MiB"),
            "{}",
            e.message
        );
        assert!(e.hint.contains("Nothing was changed"));
        // 1 GiB vault on a phone with 700 MiB free.
        assert!(check_unlock_memory(1024 * 1024, Some(mib(700))).is_err());
        // Unknown free memory: try anyway.
        assert!(check_unlock_memory(1024 * 1024, None).is_ok());
    }

    #[test]
    fn picked_files_get_a_usable_name() {
        assert_eq!(
            name_for_picked(
                "content://com.android.providers.downloads.documents/document/raw%3A%2Fstorage%2Femulated%2F0%2FDownload%2Fbeach.jpg",
                1,
                Some("jpg"),
                S
            ),
            "beach.jpg"
        );
        assert_eq!(
            name_for_picked(
                "content://com.android.externalstorage.documents/document/primary%3ADCIM%2FCamera%2FIMG_1.jpg",
                2,
                None,
                S
            ),
            "IMG_1.jpg"
        );
        assert_eq!(
            name_for_picked(
                "content://com.android.providers.media.documents/document/image%3A1234",
                3,
                Some("png"),
                S
            ),
            "imported-20261031-115930-3.png"
        );
        assert_eq!(
            name_for_picked("content://media/external/video/media/77", 4, Some("mp4"), S),
            "imported-20261031-115930-4.mp4"
        );
        assert_eq!(
            name_for_picked("content://x/document/%2E%2E", 5, None, S),
            "imported-20261031-115930-5"
        );
        // Names that our rules don't accept are replaced, not passed on.
        assert_eq!(
            name_for_picked("content://x/document/a%3Fb.jpg", 6, Some("jpg"), S),
            "imported-20261031-115930-6.jpg"
        );
        // Hidden tricks in the decoded name: a path, a dot name, bidi text.
        for uri in [
            "content://x/document/primary%3A..%2F..%2Fvault.pxh",
            "content://x/document/%2Ehidden.jpg",
            "content://x/document/evil%E2%80%AEgpj.exe",
        ] {
            let name = name_for_picked(uri, 7, Some("jpg"), S);
            assert!(
                name.starts_with("imported-") || name == "vault.pxh",
                "{uri} -> {name}"
            );
            assert!(
                !name.contains('/') && !name.starts_with('.'),
                "{uri} -> {name}"
            );
        }
    }

    const S: &str = "20261031-115930";

    #[test]
    fn content_addresses_are_scrubbed_from_errors() {
        assert_eq!(
            scrub_content_uris(
                "java.io.FileNotFoundException: content://a.b/document/primary%3ASecret.jpg (No such file)"
            ),
            "java.io.FileNotFoundException: (picked file) (No such file)"
        );
        assert_eq!(
            scrub_content_uris("open 'content://x/1', then content://y/2"),
            "open '(picked file)', then (picked file)"
        );
        assert_eq!(scrub_content_uris("no address"), "no address");
    }

    #[test]
    fn utc_stamps() {
        assert_eq!(utc_stamp(0), "19700101-000000");
        assert_eq!(utc_stamp(951_782_400), "20000229-000000"); // leap day
        assert_eq!(utc_stamp(1_793_447_970), "20261031-115930");
        assert_eq!(utc_stamp(4_102_444_799), "20991231-235959");
    }

    #[test]
    fn file_types_are_recognised_from_their_first_bytes() {
        assert_eq!(ext_from_magic(&[0xFF, 0xD8, 0xFF, 0xE0]), Some("jpg"));
        assert_eq!(ext_from_magic(b"\x89PNG\r\n\x1a\n...."), Some("png"));
        assert_eq!(ext_from_magic(b"GIF89a"), Some("gif"));
        assert_eq!(ext_from_magic(b"RIFF\0\0\0\0WEBPVP8 "), Some("webp"));
        assert_eq!(ext_from_magic(b"RIFF\x80\0\0\0AVI LIST"), Some("avi"));
        assert_eq!(ext_from_magic(b"\0\0\0\x18ftypmp42"), Some("mp4"));
        assert_eq!(ext_from_magic(b"\0\0\0\x18ftypheic"), Some("heic"));
        assert_eq!(ext_from_magic(b"\0\0\0\x14ftypqt  "), Some("mov"));
        assert_eq!(ext_from_magic(&[0x1A, 0x45, 0xDF, 0xA3, 0]), Some("webm"));
        assert_eq!(ext_from_magic(b"%PDF-1.7\n"), Some("pdf"));
        assert_eq!(ext_from_magic(b"hello"), None);
        assert_eq!(ext_from_magic(b""), None);
    }

    #[test]
    fn the_plain_delete_needs_the_platform_the_setting_and_the_request() {
        let a = Platform::Android;
        if ANDROID_TV {
            assert!(a.check(Feature::SaveToDevice).is_err());
            assert!(!a.effective_delete(true, true));
            assert!(!a.effective_wipe(true));
            return;
        }
        assert!(a.check(Feature::SaveToDevice).is_ok());
        assert!(a.effective_delete(true, true));
        // Setting off (the default) or not asked for this import: no delete.
        assert!(!a.effective_delete(true, false));
        assert!(!a.effective_delete(false, true));
        assert!(!a.effective_delete(false, false));
        // And it never turns the overwrite-wipe on.
        assert!(!a.effective_wipe(true));
    }

    #[test]
    fn scrub_content_uris_handles_case_and_delimiters() {
        let s = scrub_content_uris("failed reading [CONTENT://com.example/doc?id=1#frag]");
        assert_eq!(s, "failed reading [(picked file)]");
    }

    #[test]
    fn pyxis_os_marker_detection() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("sysd.sock");
        let bin = tmp.path().join("pyxis-sysd");

        assert!(!detect_pyxis_os_markers(&sock, &bin));

        std::fs::write(&bin, b"").unwrap();
        assert!(detect_pyxis_os_markers(&sock, &bin));

        std::fs::remove_file(&bin).unwrap();
        std::fs::write(&sock, b"").unwrap();
        assert!(detect_pyxis_os_markers(&sock, &bin));
    }

    #[test]
    fn pyxis_os_scratch_resolves_only_to_configured_path_without_fallback() {
        use crate::providers::StaticPathsProvider;

        let tmp = tempfile::tempdir().unwrap();
        let app_data = tmp.path().join("app_data");
        std::fs::create_dir_all(&app_data).unwrap();
        let paths = StaticPathsProvider {
            config_dir: Some(app_data.clone()),
            data_dir: Some(app_data.clone()),
        };

        // Present real directory on pyxisOS: resolves to that exact directory,
        // never app_data_dir/scratch or temp_dir.
        let scratch = tmp.path().join("pyxis-scratch");
        std::fs::create_dir(&scratch).unwrap();
        assert_eq!(
            resolve_scratch_dir(true, &scratch, &paths).unwrap(),
            scratch
        );

        // Missing directory on pyxisOS: fails closed with no fallback even when
        // app_data_dir() is valid.
        let missing = tmp.path().join("does-not-exist");
        let err = resolve_scratch_dir(true, &missing, &paths).unwrap_err();
        assert_eq!(err.code, "not-found");
        assert!(!app_data.join("scratch").exists());

        // Regular file at scratch path: refused.
        let not_a_dir = tmp.path().join("not-a-dir");
        std::fs::write(&not_a_dir, b"x").unwrap();
        let err = resolve_scratch_dir(true, &not_a_dir, &paths).unwrap_err();
        assert_eq!(err.code, "permission-denied");

        // Symlink at scratch path: refused even if target is a valid directory.
        #[cfg(unix)]
        {
            let link = tmp.path().join("symlink-scratch");
            std::os::unix::fs::symlink(&scratch, &link).unwrap();
            let err = resolve_scratch_dir(true, &link, &paths).unwrap_err();
            assert_eq!(err.code, "permission-denied");

            let ro = tmp.path().join("ro-scratch");
            std::fs::create_dir(&ro).unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o500)).unwrap();
            let err = resolve_scratch_dir(true, &ro, &paths).unwrap_err();
            assert_eq!(err.code, "read-only");
            std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        // Desktop behavior is unchanged: <app_data>/scratch, falling back to
        // <temp_dir>/pyxis/scratch when app_data_dir() is unavailable.
        assert_eq!(
            resolve_scratch_dir(false, &missing, &paths).unwrap(),
            app_data.join("scratch")
        );
        let no_paths = StaticPathsProvider {
            config_dir: None,
            data_dir: None,
        };
        assert_eq!(
            resolve_scratch_dir(false, &missing, &no_paths).unwrap(),
            std::env::temp_dir().join("pyxis").join("scratch")
        );
    }

    #[test]
    fn pyxis_os_disables_export_and_save_to_device() {
        let d = Platform::Desktop;
        assert!(!d.allows_with_pyxis_os(Feature::Export, true));
        assert!(!d.allows_with_pyxis_os(Feature::SaveToDevice, true));
        let export_err = d.check_with_pyxis_os(Feature::Export, true).unwrap_err();
        assert_eq!(export_err.code, "not-on-this-device");
        let save_err = d
            .check_with_pyxis_os(Feature::SaveToDevice, true)
            .unwrap_err();
        assert_eq!(save_err.code, "not-on-this-device");
        assert!(
            !save_err.hint.contains("Export"),
            "pyxisOS must not suggest Export: {}",
            save_err.hint
        );

        let info = PlatformInfo::of_with_pyxis_os(d, true);
        assert!(!info.export);
        assert!(!info.save_to_device);
        assert!(!info.quick_unlock);

        // Desktop stays unchanged when pyxis_os is false (unless android-tv).
        assert_eq!(d.allows_with_pyxis_os(Feature::Export, false), !ANDROID_TV);
        assert_eq!(PlatformInfo::of_with_pyxis_os(d, false).export, !ANDROID_TV);
    }

    #[test]
    fn android_tv_flag_matches_feature_and_enforces_readonly() {
        assert_eq!(is_android_tv(), cfg!(feature = "android-tv"));
        if ANDROID_TV {
            for p in [Platform::Desktop, Platform::Android] {
                for f in [
                    Feature::Export,
                    Feature::SaveToDevice,
                    Feature::AddFolder,
                    Feature::DropImport,
                    Feature::WipeOriginals,
                    Feature::DeleteOriginals,
                    Feature::FolderPicker,
                ] {
                    assert!(!p.allows(f), "{p:?} {f:?}");
                    assert!(!p.allows_with_pyxis_os(f, false), "{p:?} {f:?}");
                    assert!(!p.allows_with_pyxis_os(f, true), "{p:?} {f:?}");
                    assert_eq!(p.check(f).unwrap_err().code, "not-on-this-device");
                }
                let info = PlatformInfo::of(p);
                assert!(!info.export);
                assert!(!info.save_to_device);
                assert!(!info.add_folder);
                assert!(!info.drop_import);
                assert!(!info.wipe_originals);
                assert!(!info.delete_originals);
                assert!(!info.folder_picker);
                assert!(!info.quick_unlock);
            }
        }
    }
}
