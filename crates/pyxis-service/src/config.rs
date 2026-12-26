//! The app's settings file: a small JSON file in the operating system's
//! per-user config folder (Linux: `~/.config/dev.pyxis.app/settings.json`,
//! Windows: `%APPDATA%\dev.pyxis.app\settings.json`, macOS:
//! `~/Library/Application Support/dev.pyxis.app/settings.json`).
//!
//! # What may go in here (and what never may)
//!
//! Only PREFERENCES: auto-lock choices, how renames work, "remember the
//! last vault" and, if
//! that is switched on, the last vault's FOLDER PATH (Android sideload
//! build: also the folder paths of the vaults you opened, `knownVaults`,
//! for the start screen's list). Never a password,
//! never a key, never a file name from inside a vault, never anything
//! decrypted. The `Settings` struct below simply has no field that could
//! hold such a thing, and a test (`only_known_harmless_keys_are_written`)
//! fails if someone adds a field without thinking about it.
//!
//! Is the folder path a privacy leak? A little: someone who can read your
//! home folder learns WHERE a vault is (and its folder name). They could
//! find that anyway by looking for `vault.pxh` files, and the path reveals
//! nothing about the contents. You can switch it off in Settings, or click
//! "Forget". See docs/THREAT_MODEL.md, "Metadata the app stores".
//!
//! # Robustness rules (step by step)
//!
//! 1. A missing file means "first start": defaults, no message.
//! 2. A file that is too big, isn't JSON, or isn't a JSON object is ignored:
//!    defaults are used and the app carries on. It is NOT deleted (you might
//!    want to look at it); it's overwritten the next time a setting changes.
//! 3. Each field is read ON ITS OWN. A wrong value (say `"autoLockMinutes":
//!    "soon"`) only resets that one field to its default.
//! 4. Files from an OLDER version are read the same way (missing fields get
//!    defaults), so upgrading never loses your settings.
//! 5. A file from a NEWER version is not understood: defaults are used, and
//!    it's only replaced if you change a setting in this (older) version.
//! 6. Writing uses temp file + fsync + rename (`store::write_file_atomic`),
//!    so a crash never leaves a half-written file. On Unix the file is made
//!    readable by you only (mode 600).

use serde::Serialize;
use serde_json::{Map, Value};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// The file name inside the config folder.
pub const CONFIG_FILE: &str = "settings.json";

/// Bump when the MEANING of a field changes (adding a field doesn't need
/// it: older files just don't have it, and rule 4 gives it its default).
/// `wipeAfterImport` was added without a bump for exactly that reason: a
/// file from before it loads with the default (off), and a reader ignores
/// fields it doesn't know (including a leftover `renameMode` key).
pub const CONFIG_VERSION: u32 = 1;

/// A settings file is a few hundred bytes. Anything much bigger is not ours.
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// The auto-lock choices offered in the Settings panel, in minutes (0 = off).
pub const AUTO_LOCK_CHOICES: [u32; 5] = [0, 1, 5, 15, 30];

/// Default: lock after 15 minutes without mouse or keyboard activity.
/// Why on by default? An unlocked vault left alone shows private files to
/// whoever sits down next. 15 minutes rarely interrupts real use, and a
/// warning appears 30 seconds before.
pub const DEFAULT_AUTO_LOCK_MINUTES: u32 = 15;

/// Paths longer than this aren't remembered (no real folder is that long).
const MAX_PATH_CHARS: usize = 4096;

/// At most this many vault folders in `known_vaults` (most recent first).
pub const MAX_KNOWN_VAULTS: usize = 32;

/// Everything the settings file holds. `Serialize` (from serde) writes it as
/// JSON; `rename_all = "camelCase"` makes `auto_lock_minutes` appear as
/// `autoLockMinutes`, the usual style in JSON and JavaScript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    /// Always `CONFIG_VERSION` when written.
    pub version: u32,
    /// Lock after this many idle minutes; 0 = never. One of `AUTO_LOCK_CHOICES`.
    pub auto_lock_minutes: u32,
    /// Lock as soon as the window is minimized or hidden.
    pub lock_when_hidden: bool,
    /// Does a playing video or a running slideshow count as "activity"?
    /// Default: no (see `Default` below for why).
    pub playback_keeps_unlocked: bool,
    /// Remember the folder of the last vault you unlocked.
    pub remember_last_vault: bool,
    /// That folder (a path only), if remembering is on.
    pub last_vault: Option<String>,
    /// Pre-tick "Delete originals after import (best-effort wipe)" for each
    /// import. OFF by default: deleting the user's files must be a choice
    /// they make, and every import with it on still asks first.
    pub wipe_after_import: bool,
    /// When a container write would not fit: ask first (default) or grow
    /// automatically to the smallest size step that covers it. Not a secret.
    /// Left out of the file while it is the default, so existing settings
    /// files look the same.
    #[serde(skip_serializing_if = "ContainerGrow::is_ask")]
    pub container_grow: ContainerGrow,
    /// Android only: "Delete originals after import (plain delete, not a
    /// secure wipe)". A different setting from the wipe on purpose, so
    /// nobody mistakes one for the other. OFF by default; every import with
    /// it on still asks first. Not written while off, so a computer's
    /// settings file looks exactly as before (Rust refuses to turn it on
    /// there, see panel.rs).
    #[serde(skip_serializing_if = "is_false")]
    pub delete_after_import: bool,
    /// Android (sideload build): folders of the vaults opened on this
    /// device, most recent first, for the start screen. Paths only, kept
    /// only while "remember" is on. Not written while empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub known_vaults: Vec<String>,
    /// Whether the UI follows the OS light/dark setting or stays pinned.
    #[serde(skip_serializing_if = "ThemeModePref::is_default")]
    pub theme_mode: ThemeModePref,
    /// The surface palette used while the resolved brightness is dark.
    #[serde(skip_serializing_if = "DarkSurface::is_default")]
    pub dark_surface: DarkSurface,
    /// The surface palette used while the resolved brightness is light.
    #[serde(skip_serializing_if = "LightSurface::is_default")]
    pub light_surface: LightSurface,
    /// The curated accent color preset.
    #[serde(skip_serializing_if = "AccentPreset::is_default")]
    pub accent_preset: AccentPreset,
    /// A validated `#RRGGBB` accent overriding `accent_preset`, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_accent_hex: Option<String>,
    /// How tightly the UI is spaced.
    #[serde(skip_serializing_if = "UiDensity::is_default")]
    pub ui_density: UiDensity,
    /// The text scaling preference.
    #[serde(skip_serializing_if = "TextScale::is_default")]
    pub text_scale: TextScale,
    /// Minimizes route/Hero/fade transitions.
    #[serde(skip_serializing_if = "is_false")]
    pub reduced_motion: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Whether the app follows the operating system's light/dark setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ThemeModePref {
    /// Always use the dark surfaces.
    #[default]
    Dark,
    /// Always use the light surfaces.
    Light,
    /// Follow the OS brightness.
    System,
}

impl ThemeModePref {
    pub fn is_default(&self) -> bool {
        matches!(self, ThemeModePref::Dark)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ThemeModePref::Dark => "dark",
            ThemeModePref::Light => "light",
            ThemeModePref::System => "system",
        }
    }

    pub fn parse(text: &str) -> Option<ThemeModePref> {
        match text {
            "dark" => Some(ThemeModePref::Dark),
            "light" => Some(ThemeModePref::Light),
            "system" => Some(ThemeModePref::System),
            _ => None,
        }
    }
}

/// Curated dark surface palettes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DarkSurface {
    #[default]
    Midnight,
    Amoled,
    Nord,
    Graphite,
}

impl DarkSurface {
    pub fn is_default(&self) -> bool {
        matches!(self, DarkSurface::Midnight)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            DarkSurface::Midnight => "midnight",
            DarkSurface::Amoled => "amoled",
            DarkSurface::Nord => "nord",
            DarkSurface::Graphite => "graphite",
        }
    }

    pub fn parse(text: &str) -> Option<DarkSurface> {
        match text {
            "midnight" => Some(DarkSurface::Midnight),
            "amoled" => Some(DarkSurface::Amoled),
            "nord" => Some(DarkSurface::Nord),
            "graphite" => Some(DarkSurface::Graphite),
            _ => None,
        }
    }
}

/// Curated light surface palettes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LightSurface {
    #[default]
    Daylight,
    Paper,
}

impl LightSurface {
    pub fn is_default(&self) -> bool {
        matches!(self, LightSurface::Daylight)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            LightSurface::Daylight => "daylight",
            LightSurface::Paper => "paper",
        }
    }

    pub fn parse(text: &str) -> Option<LightSurface> {
        match text {
            "daylight" => Some(LightSurface::Daylight),
            "paper" => Some(LightSurface::Paper),
            _ => None,
        }
    }
}

/// Curated accent presets (WCAG AAA against both dark and light surfaces).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AccentPreset {
    #[default]
    Blue,
    Emerald,
    Violet,
    Amber,
    Rose,
    Teal,
    Coral,
}

impl AccentPreset {
    pub fn is_default(&self) -> bool {
        matches!(self, AccentPreset::Blue)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            AccentPreset::Blue => "blue",
            AccentPreset::Emerald => "emerald",
            AccentPreset::Violet => "violet",
            AccentPreset::Amber => "amber",
            AccentPreset::Rose => "rose",
            AccentPreset::Teal => "teal",
            AccentPreset::Coral => "coral",
        }
    }

    pub fn parse(text: &str) -> Option<AccentPreset> {
        match text {
            "blue" => Some(AccentPreset::Blue),
            "emerald" => Some(AccentPreset::Emerald),
            "violet" => Some(AccentPreset::Violet),
            "amber" => Some(AccentPreset::Amber),
            "rose" => Some(AccentPreset::Rose),
            "teal" => Some(AccentPreset::Teal),
            "coral" => Some(AccentPreset::Coral),
            _ => None,
        }
    }
}

/// How tightly the UI is spaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum UiDensity {
    Compact,
    #[default]
    Comfortable,
    Spacious,
}

impl UiDensity {
    pub fn is_default(&self) -> bool {
        matches!(self, UiDensity::Comfortable)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            UiDensity::Compact => "compact",
            UiDensity::Comfortable => "comfortable",
            UiDensity::Spacious => "spacious",
        }
    }

    pub fn parse(text: &str) -> Option<UiDensity> {
        match text {
            "compact" => Some(UiDensity::Compact),
            "comfortable" => Some(UiDensity::Comfortable),
            "spacious" => Some(UiDensity::Spacious),
            _ => None,
        }
    }
}

/// The text scaling preference (1.0 = normal).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TextScale {
    Small,
    #[default]
    Normal,
    Large,
    XLarge,
}

impl TextScale {
    pub fn is_default(&self) -> bool {
        matches!(self, TextScale::Normal)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            TextScale::Small => "small",
            TextScale::Normal => "normal",
            TextScale::Large => "large",
            TextScale::XLarge => "xlarge",
        }
    }

    /// The scale factor this preference maps to.
    pub fn factor(&self) -> f64 {
        match self {
            TextScale::Small => 0.92,
            TextScale::Normal => 1.0,
            TextScale::Large => 1.10,
            TextScale::XLarge => 1.20,
        }
    }

    pub fn parse(text: &str) -> Option<TextScale> {
        match text {
            "small" => Some(TextScale::Small),
            "normal" => Some(TextScale::Normal),
            "large" => Some(TextScale::Large),
            "xlarge" => Some(TextScale::XLarge),
            _ => None,
        }
    }
}

/// Accepts exactly `#RRGGBB` (6 ASCII hex digits), normalized to uppercase.
/// Anything else (short forms, names, `javascript:` and friends) is refused.
pub fn sanitize_hex_color(text: &str) -> Option<String> {
    let rest = text.strip_prefix('#')?;
    if rest.len() != 6 || !rest.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("#{}", rest.to_ascii_uppercase()))
}

/// What to do when a container write needs more reserved space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ContainerGrow {
    /// Prompt (or, in the CLI, fail and suggest `pyxis grow`). Default.
    #[default]
    Ask,
    /// Grow to the smallest fitting size step without asking.
    Auto,
}

impl ContainerGrow {
    pub fn is_ask(&self) -> bool {
        matches!(self, ContainerGrow::Ask)
    }

    pub fn parse(text: &str) -> Option<ContainerGrow> {
        match text {
            "ask" => Some(ContainerGrow::Ask),
            "auto" => Some(ContainerGrow::Auto),
            _ => None,
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            version: CONFIG_VERSION,
            auto_lock_minutes: DEFAULT_AUTO_LOCK_MINUTES,
            lock_when_hidden: false,
            // A slideshow can loop forever and a video can be set to loop:
            // if playback kept the vault open, "I walked away while it was
            // playing" (the main case auto-lock is for) would never lock.
            // Someone actually watching just moves the mouse when the
            // 30-second warning shows, or switches this on.
            playback_keeps_unlocked: false,
            // Convenience by default: it saves picking the folder every
            // time and reveals only a path (see the module docs).
            remember_last_vault: true,
            last_vault: None,
            wipe_after_import: false,
            container_grow: ContainerGrow::Ask,
            delete_after_import: false,
            known_vaults: Vec::new(),
            theme_mode: ThemeModePref::Dark,
            dark_surface: DarkSurface::Midnight,
            light_surface: LightSurface::Daylight,
            accent_preset: AccentPreset::Blue,
            custom_accent_hex: None,
            ui_density: UiDensity::Comfortable,
            text_scale: TextScale::Normal,
            reduced_motion: false,
        }
    }
}

/// How loading went. Only used to show a calm note, never to refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadNote {
    /// No file yet (first start).
    Missing,
    /// Read fine (possibly with some fields reset to defaults).
    Loaded,
    /// Unreadable, not JSON, too big, or not an object: defaults used.
    Unreadable,
    /// Written by a newer Pyxis: defaults used.
    NewerVersion,
}

impl Settings {
    /// Is `minutes` one of the offered choices?
    pub fn valid_auto_lock(minutes: u32) -> bool {
        AUTO_LOCK_CHOICES.contains(&minutes)
    }

    /// Remembers `dir` as the last vault (if remembering is on and the path
    /// can be stored as text). Returns true if anything changed, so the
    /// caller knows whether to save.
    pub fn remember(&mut self, dir: &Path) -> bool {
        if !self.remember_last_vault {
            return false;
        }
        // Paths that aren't valid UTF-8 can't go into JSON text without
        // changing them, so they're simply not remembered.
        let Some(text) = dir.to_str() else {
            return false;
        };
        if text.chars().count() > MAX_PATH_CHARS || !dir.is_absolute() {
            return false;
        }
        if self.last_vault.as_deref() == Some(text) {
            return false;
        }
        self.last_vault = Some(text.to_owned());
        true
    }

    /// Adds `dir` to the front of `known_vaults` (if remembering is on).
    /// Returns true if anything changed.
    pub fn remember_known(&mut self, dir: &Path) -> bool {
        if !self.remember_last_vault {
            return false;
        }
        let Some(text) = dir.to_str().filter(|t| storable_path(t)) else {
            return false;
        };
        if self.known_vaults.first().map(String::as_str) == Some(text) {
            return false;
        }
        self.known_vaults.retain(|p| p != text);
        self.known_vaults.insert(0, text.to_owned());
        self.known_vaults.truncate(MAX_KNOWN_VAULTS);
        true
    }

    /// A vault moved from `from` to `to`: every remembered path follows.
    pub fn vault_moved(&mut self, from: &Path, to: &Path) {
        let (Some(from), Some(to)) = (from.to_str(), to.to_str()) else {
            return;
        };
        if self.last_vault.as_deref() == Some(from) {
            self.last_vault = Some(to.to_owned());
        }
        if let Some(i) = self.known_vaults.iter().position(|p| p == from) {
            self.known_vaults.remove(i);
            self.known_vaults.retain(|p| p != to);
            self.known_vaults
                .insert(i.min(self.known_vaults.len()), to.to_owned());
        }
    }

    /// The vault in `dir` is gone from this device.
    pub fn forget(&mut self, dir: &Path) {
        self.known_vaults.retain(|known| Path::new(known) != dir);
        if self.last_vault_path().as_deref() == Some(dir) {
            self.last_vault = None;
        }
    }

    /// Is `dir` one of the remembered vault folders?
    pub fn is_known(&self, dir: &Path) -> bool {
        let Some(text) = dir.to_str() else {
            return false;
        };
        self.last_vault.as_deref() == Some(text) || self.known_vaults.iter().any(|p| p == text)
    }

    /// The remembered folder as a path, if any.
    pub fn last_vault_path(&self) -> Option<PathBuf> {
        self.last_vault.as_ref().map(PathBuf::from)
    }
}

/// Turns the file's text into settings, following the rules in the module
/// docs. Never fails: the worst case is "defaults".
pub fn parse(text: &str) -> (Settings, LoadNote) {
    let defaults = Settings::default();
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(text) else {
        return (defaults, LoadNote::Unreadable);
    };
    // A missing version means "written before versions existed" = 0.
    let version = map.get("version").and_then(Value::as_u64).unwrap_or(0);
    if version > u64::from(CONFIG_VERSION) {
        return (defaults, LoadNote::NewerVersion);
    }
    let settings = Settings {
        version: CONFIG_VERSION,
        auto_lock_minutes: read_u32(&map, "autoLockMinutes")
            .filter(|m| Settings::valid_auto_lock(*m))
            .unwrap_or(defaults.auto_lock_minutes),
        lock_when_hidden: read_bool(&map, "lockWhenHidden").unwrap_or(defaults.lock_when_hidden),
        playback_keeps_unlocked: read_bool(&map, "playbackKeepsUnlocked")
            .unwrap_or(defaults.playback_keeps_unlocked),
        remember_last_vault: read_bool(&map, "rememberLastVault")
            .unwrap_or(defaults.remember_last_vault),
        last_vault: map
            .get("lastVault")
            .and_then(Value::as_str)
            .filter(|p| p.chars().count() <= MAX_PATH_CHARS && Path::new(p).is_absolute())
            .map(str::to_owned),
        // Only a real `true` turns it on: a missing, broken or edited value
        // ("yes", 1, ...) falls back to OFF, the safe side.
        wipe_after_import: read_bool(&map, "wipeAfterImport").unwrap_or(defaults.wipe_after_import),
        container_grow: map
            .get("containerGrow")
            .and_then(Value::as_str)
            .and_then(ContainerGrow::parse)
            .unwrap_or(defaults.container_grow),
        // The same "only a real true" rule.
        delete_after_import: read_bool(&map, "deleteAfterImport")
            .unwrap_or(defaults.delete_after_import),
        known_vaults: read_known(&map),
        // Appearance preferences. Each is read independently: a corrupt value
        // resets only itself.
        theme_mode: read_str(&map, "themeMode")
            .and_then(ThemeModePref::parse)
            .unwrap_or(defaults.theme_mode),
        dark_surface: read_str(&map, "darkSurface")
            .and_then(DarkSurface::parse)
            .unwrap_or(defaults.dark_surface),
        light_surface: read_str(&map, "lightSurface")
            .and_then(LightSurface::parse)
            .unwrap_or(defaults.light_surface),
        accent_preset: read_str(&map, "accentPreset")
            .and_then(AccentPreset::parse)
            .unwrap_or(defaults.accent_preset),
        custom_accent_hex: read_str(&map, "customAccentHex").and_then(sanitize_hex_color),
        ui_density: read_str(&map, "uiDensity")
            .and_then(UiDensity::parse)
            .unwrap_or(defaults.ui_density),
        text_scale: read_str(&map, "textScale")
            .and_then(TextScale::parse)
            .unwrap_or(defaults.text_scale),
        reduced_motion: read_bool(&map, "reducedMotion").unwrap_or(defaults.reduced_motion),
    };
    // Remembering switched off but a path still there (edited by hand, or
    // an old bug): don't keep it.
    let remember = settings.remember_last_vault;
    let settings = Settings {
        last_vault: settings.last_vault.filter(|_| remember),
        known_vaults: if remember {
            settings.known_vaults
        } else {
            Vec::new()
        },
        ..settings
    };
    (settings, LoadNote::Loaded)
}

/// Absolute, not too long: the only paths kept.
fn storable_path(text: &str) -> bool {
    text.chars().count() <= MAX_PATH_CHARS && Path::new(text).is_absolute()
}

/// `knownVaults`: the usable paths (no duplicates, at most MAX_KNOWN_VAULTS);
/// anything else in the list is dropped on its own.
fn read_known(map: &Map<String, Value>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in map
        .get("knownVaults")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        if storable_path(p) && !out.iter().any(|q| q == p) && out.len() < MAX_KNOWN_VAULTS {
            out.push(p.to_owned());
        }
    }
    out
}

fn read_bool(map: &Map<String, Value>, key: &str) -> Option<bool> {
    map.get(key).and_then(Value::as_bool)
}

fn read_u32(map: &Map<String, Value>, key: &str) -> Option<u32> {
    map.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
}

fn read_str<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key).and_then(Value::as_str)
}

/// Reads the settings from `dir/settings.json`. Never fails (see `parse`).
pub fn load(dir: &Path) -> (Settings, LoadNote) {
    let path = dir.join(CONFIG_FILE);
    let file = match fs::File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return (Settings::default(), LoadNote::Missing);
        }
        Err(_) => return (Settings::default(), LoadNote::Unreadable),
    };
    // `take` stops reading after the limit, so even a huge (or endless,
    // like /dev/zero behind a symlink) file can't fill our memory.
    let mut text = String::new();
    let read = file.take(MAX_CONFIG_BYTES + 1).read_to_string(&mut text);
    if read.is_err() || text.len() as u64 > MAX_CONFIG_BYTES {
        return (Settings::default(), LoadNote::Unreadable);
    }
    parse(&text)
}

/// Writes the settings to `dir/settings.json` (creating `dir` if needed).
pub fn save(dir: &Path, settings: &Settings) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let mut to_write = settings.clone();
    to_write.version = CONFIG_VERSION;
    let json = serde_json::to_string_pretty(&to_write).map_err(io::Error::other)?;
    // write_file_atomic creates the file owner-only (0o600) atomically on
    // Unix — its temp file goes through `store::create_new_file` — so no
    // follow-up chmod is needed.
    pyxis_core::store::write_file_atomic(dir, CONFIG_FILE, json.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An absolute path on this OS: "/home/user/v" on Unix, "C:/home/user/v"
    /// on Windows. The settings only keep absolute paths, and on Windows a
    /// path without a drive letter isn't absolute, so "/v" alone would be
    /// (correctly) dropped there.
    fn abs(path: &str) -> String {
        if cfg!(windows) {
            format!("C:{path}")
        } else {
            path.to_owned()
        }
    }

    #[test]
    fn missing_file_gives_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let (s, note) = load(dir.path());
        assert_eq!(note, LoadNote::Missing);
        assert_eq!(s, Settings::default());
        assert_eq!(s.auto_lock_minutes, 15);
        assert!(!s.playback_keeps_unlocked);
        assert!(s.remember_last_vault);
    }

    #[test]
    fn round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let s = Settings {
            auto_lock_minutes: 5,
            lock_when_hidden: true,
            playback_keeps_unlocked: true,
            last_vault: Some(abs("/home/user/Vaults/photos")),
            wipe_after_import: true,
            ..Settings::default()
        };
        save(dir.path(), &s).unwrap();
        let (back, note) = load(dir.path());
        assert_eq!(note, LoadNote::Loaded);
        assert_eq!(back, s);
        // No temp files left behind.
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [CONFIG_FILE]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join(CONFIG_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn corrupt_files_give_defaults_and_never_panic() {
        for text in [
            "",
            "{",
            "null",
            "[1,2,3]",
            "\"settings\"",
            "{\"version\": \"one\"}",
            "\u{0}\u{1}binary",
        ] {
            let (s, note) = parse(text);
            let expect_loaded = text == "{\"version\": \"one\"}";
            assert_eq!(
                note,
                if expect_loaded {
                    LoadNote::Loaded
                } else {
                    LoadNote::Unreadable
                },
                "{text:?}"
            );
            assert_eq!(s, Settings::default(), "{text:?}");
        }
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(CONFIG_FILE), b"\xff\xfe not utf-8").unwrap();
        assert_eq!(load(dir.path()).1, LoadNote::Unreadable);
    }

    #[test]
    fn a_huge_file_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let big = format!(
            "{{\"autoLockMinutes\": 5, \"pad\": \"{}\"}}",
            "x".repeat(MAX_CONFIG_BYTES as usize)
        );
        fs::write(dir.path().join(CONFIG_FILE), big).unwrap();
        let (s, note) = load(dir.path());
        assert_eq!(note, LoadNote::Unreadable);
        assert_eq!(s.auto_lock_minutes, DEFAULT_AUTO_LOCK_MINUTES);
    }

    #[test]
    fn bad_fields_reset_only_themselves() {
        let (s, note) = parse(
            r#"{"version": 1, "autoLockMinutes": 7, "lockWhenHidden": true,
                "playbackKeepsUnlocked": "yes", "rememberLastVault": true,
                "lastVault": "relative/path"}"#,
        );
        assert_eq!(note, LoadNote::Loaded);
        assert_eq!(
            s.auto_lock_minutes, DEFAULT_AUTO_LOCK_MINUTES,
            "7 isn't a choice"
        );
        assert!(s.lock_when_hidden, "a good field survives");
        assert!(!s.playback_keeps_unlocked, "a string isn't a bool");
        assert_eq!(s.last_vault, None, "only absolute paths");
    }

    #[test]
    fn older_files_are_upgraded_and_newer_ones_are_not_guessed_at() {
        // "Version 0": written before the version field existed, and before
        // the playback setting existed.
        let (s, note) = parse(&format!(
            r#"{{"autoLockMinutes": 30, "lastVault": "{}"}}"#,
            abs("/v")
        ));
        assert_eq!(note, LoadNote::Loaded);
        assert_eq!(s.version, CONFIG_VERSION);
        assert_eq!(s.auto_lock_minutes, 30);
        assert_eq!(s.last_vault, Some(abs("/v")));
        assert!(!s.playback_keeps_unlocked);

        let (s, note) = parse(r#"{"version": 99, "autoLockMinutes": 30}"#);
        assert_eq!(note, LoadNote::NewerVersion);
        assert_eq!(s, Settings::default());
    }

    #[test]
    fn remembering_follows_the_switch() {
        let mut s = Settings::default();
        assert!(s.remember(Path::new(&abs("/home/user/v"))));
        assert!(
            !s.remember(Path::new(&abs("/home/user/v"))),
            "no change, no save"
        );
        assert!(!s.remember(Path::new("relative")), "absolute paths only");
        s.remember_last_vault = false;
        assert!(!s.remember(Path::new(&abs("/elsewhere"))));
        // A path left in a file whose switch is off is dropped on load.
        let (s, _) = parse(r#"{"rememberLastVault": false, "lastVault": "/v"}"#);
        assert_eq!(s.last_vault, None);
    }

    #[test]
    fn only_known_harmless_keys_are_written() {
        // If you add a field to Settings, this test fails on purpose: decide
        // whether it's safe to store in a plain file (no secrets, no names
        // from inside a vault), then add it to the list.
        let s = Settings {
            last_vault: Some("/v".into()),
            theme_mode: ThemeModePref::Light,
            dark_surface: DarkSurface::Nord,
            light_surface: LightSurface::Paper,
            accent_preset: AccentPreset::Teal,
            custom_accent_hex: Some("#112233".into()),
            ui_density: UiDensity::Compact,
            text_scale: TextScale::Large,
            reduced_motion: true,
            ..Settings::default()
        };
        let value = serde_json::to_value(&s).unwrap();
        let mut keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "accentPreset",
                "autoLockMinutes",
                "customAccentHex",
                "darkSurface",
                "lastVault",
                "lightSurface",
                "lockWhenHidden",
                "playbackKeepsUnlocked",
                "reducedMotion",
                "rememberLastVault",
                "textScale",
                "themeMode",
                "uiDensity",
                "version",
                "wipeAfterImport"
            ]
        );
        // The values themselves are harmless preferences too.
        assert_eq!(value["themeMode"], serde_json::json!("light"));
        assert_eq!(value["customAccentHex"], serde_json::json!("#112233"));
        // Android's list of vault folders: written only when not empty.
        let with_known = Settings {
            known_vaults: vec!["/v".into()],
            ..s.clone()
        };
        let value = serde_json::to_value(&with_known).unwrap();
        assert_eq!(value["knownVaults"], serde_json::json!(["/v"]));
        let text = serde_json::to_string(&s).unwrap().to_lowercase();
        for word in ["password", "key", "secret", "token"] {
            // "key" would also match e.g. "monkey"; there is no such field.
            assert!(!text.contains(word), "{word} in {text}");
        }
    }

    #[test]
    fn appearance_defaults_are_omitted_from_the_file() {
        let text = serde_json::to_string(&Settings::default()).unwrap();
        for key in [
            "themeMode",
            "darkSurface",
            "lightSurface",
            "accentPreset",
            "customAccentHex",
            "uiDensity",
            "textScale",
            "reducedMotion",
        ] {
            assert!(!text.contains(key), "{key} should be omitted: {text}");
        }
    }

    #[test]
    fn appearance_round_trips_and_bad_values_reset_only_themselves() {
        let s = Settings {
            theme_mode: ThemeModePref::System,
            dark_surface: DarkSurface::Graphite,
            light_surface: LightSurface::Paper,
            accent_preset: AccentPreset::Rose,
            custom_accent_hex: Some("#A1B2C3".into()),
            ui_density: UiDensity::Spacious,
            text_scale: TextScale::XLarge,
            reduced_motion: true,
            ..Settings::default()
        };
        let text = serde_json::to_string(&s).unwrap();
        assert_eq!(parse(&text).0, s);

        let (s, note) = parse(
            r##"{"version":1,"themeMode":"sepia","darkSurface":"nord",
                "lightSurface":"paper","accentPreset":"chartreuse",
                "uiDensity":"wide","textScale":"huge","reducedMotion":"yes",
                "customAccentHex":"javascript:alert(1)"}"##,
        );
        assert_eq!(note, LoadNote::Loaded);
        assert_eq!(s.theme_mode, ThemeModePref::Dark, "unknown mode -> default");
        assert_eq!(s.dark_surface, DarkSurface::Nord, "good field survives");
        assert_eq!(s.light_surface, LightSurface::Paper);
        assert_eq!(s.accent_preset, AccentPreset::Blue);
        assert_eq!(s.custom_accent_hex, None, "malformed hex dropped");
        assert_eq!(s.ui_density, UiDensity::Comfortable);
        assert_eq!(s.text_scale, TextScale::Normal);
        assert!(!s.reduced_motion, "a string isn't a bool");
    }

    #[test]
    fn custom_accent_hex_accepts_only_rrggbb() {
        assert_eq!(sanitize_hex_color("#a1b2c3").as_deref(), Some("#A1B2C3"));
        for bad in [
            "red",
            "#fff",
            "#GGGGGG",
            "javascript:alert(1)",
            "A1B2C3",
            "#A1B2C33",
            "",
        ] {
            assert_eq!(sanitize_hex_color(bad), None, "{bad}");
        }
        let (s, _) = parse(r##"{"version":1,"customAccentHex":"#00ff00"}"##);
        assert_eq!(s.custom_accent_hex.as_deref(), Some("#00FF00"));
        let (s, _) = parse(r#"{"version":1,"customAccentHex":42}"#);
        assert_eq!(s.custom_accent_hex, None);
    }

    #[test]
    fn container_grow_defaults_to_ask_and_is_omitted_until_auto() {
        let (s, _) = parse(r#"{"version":1,"autoLockMinutes":5}"#);
        assert_eq!(s.container_grow, ContainerGrow::Ask);
        let text = serde_json::to_string(&s).unwrap();
        assert!(
            !text.contains("containerGrow"),
            "default is omitted: {text}"
        );
        let (s, _) = parse(r#"{"version":1,"containerGrow":"auto"}"#);
        assert_eq!(s.container_grow, ContainerGrow::Auto);
        let text = serde_json::to_string(&s).unwrap();
        assert!(text.contains(r#""containerGrow":"auto""#), "{text}");
        let (s, _) = parse(r#"{"version":1,"containerGrow":"nope"}"#);
        assert_eq!(s.container_grow, ContainerGrow::Ask);
    }

    #[test]
    fn delete_after_import_is_off_by_default_and_separate_from_the_wipe() {
        assert!(!Settings::default().delete_after_import);
        let (s, _) = parse(r#"{"version":1,"wipeAfterImport":true}"#);
        assert!(!s.delete_after_import, "the wipe doesn't turn it on");
        let (s, _) = parse(r#"{"version":1,"deleteAfterImport":true}"#);
        assert!(s.delete_after_import && !s.wipe_after_import);
        for bad in [r#""true""#, "1", "null"] {
            let (s, _) = parse(&format!(r#"{{"version":1,"deleteAfterImport":{bad}}}"#));
            assert!(!s.delete_after_import, "{bad}");
        }
        // Off: not even written (a computer's file is unchanged).
        let text = serde_json::to_string(&Settings::default()).unwrap();
        assert!(!text.contains("deleteAfterImport"), "{text}");
        let on = Settings {
            delete_after_import: true,
            ..Settings::default()
        };
        let text = serde_json::to_string(&on).unwrap();
        assert!(text.contains(r#""deleteAfterImport":true"#), "{text}");
        assert_eq!(parse(&text).0, on);
    }

    #[test]
    fn wipe_after_import_is_off_unless_it_is_really_true() {
        let (s, _) = parse(r#"{"version":1,"autoLockMinutes":5}"#);
        assert!(!s.wipe_after_import, "older files: off");
        assert!(!Settings::default().wipe_after_import);
        let (s, _) = parse(r#"{"version":1,"wipeAfterImport":true}"#);
        assert!(s.wipe_after_import);
        for bad in [r#""true""#, "1", "null", "[]", r#"{"a":1}"#] {
            let (s, _) = parse(&format!(
                r#"{{"version":1,"autoLockMinutes":5,"wipeAfterImport":{bad}}}"#
            ));
            assert_eq!(
                (s.wipe_after_import, s.auto_lock_minutes),
                (false, 5),
                "{bad}"
            );
        }
    }

    #[test]
    fn leftover_rename_mode_key_is_ignored() {
        // Older settings files may still have this unused key.
        let (s, _) = parse(r#"{"version":1,"autoLockMinutes":5,"renameMode":"reencrypt"}"#);
        assert_eq!(s.auto_lock_minutes, 5);
        let text = serde_json::to_string(&s).unwrap();
        assert!(
            !text.contains("renameMode"),
            "the leftover key is not written back: {text}"
        );
    }

    #[test]
    fn known_vaults_follow_remember_and_moves() {
        let mut s = Settings::default();
        let (a, b) = (abs("/a"), abs("/b"));
        assert!(s.remember_known(Path::new(&a)));
        assert!(s.remember_known(Path::new(&b)));
        assert!(!s.remember_known(Path::new(&b)), "already first");
        assert!(s.remember_known(Path::new(&a)));
        assert_eq!(s.known_vaults, [a, b]);
        assert!(!s.remember_known(Path::new("relative")));
        for i in 0..40 {
            s.remember_known(&PathBuf::from(abs(&format!("/v{i}"))));
        }
        assert_eq!(s.known_vaults.len(), MAX_KNOWN_VAULTS);
        assert_eq!(s.known_vaults[0], abs("/v39"));

        let mut s = Settings::default();
        let (old, x, new, y) = (abs("/old"), abs("/x"), abs("/new"), abs("/y"));
        s.remember(Path::new(&old));
        s.remember_known(Path::new(&x));
        s.remember_known(Path::new(&old));
        s.vault_moved(Path::new(&old), Path::new(&new));
        assert_eq!(s.last_vault.as_deref(), Some(new.as_str()));
        assert_eq!(s.known_vaults, [new.as_str(), x.as_str()]);
        assert!(s.is_known(Path::new(&new)) && !s.is_known(Path::new(&old)));

        s.remember_last_vault = false;
        assert!(!s.remember_known(Path::new(&y)));
    }

    #[test]
    fn known_vaults_are_read_field_by_field() {
        let (a, b) = (abs("/a"), abs("/b"));
        let (s, _) = parse(&format!(
            r#"{{"version":1,"knownVaults":["{a}",7,"rel","{a}","{b}"]}}"#
        ));
        assert_eq!(s.known_vaults, [a.as_str(), b.as_str()]);
        let (s, _) = parse(&format!(r#"{{"version":1,"knownVaults":"{a}"}}"#));
        assert!(s.known_vaults.is_empty());
        let (s, _) = parse(&format!(
            r#"{{"version":1,"rememberLastVault":false,"knownVaults":["{a}"]}}"#
        ));
        assert!(s.known_vaults.is_empty(), "remembering off: dropped");
    }
}
