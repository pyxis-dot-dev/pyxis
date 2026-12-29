//! Name helpers and shared types for file-manager operations (new folder,
//! rename, move, copy, delete, export) on an unlocked vault.
//!
//! Names are only ever ENTRY NAMES ("Trip/day1/a.jpg"), checked with
//! `clean_entry_path` and never silently "fixed". Folders are virtual: a
//! folder exists because some entry name starts with "folder/", or because
//! the container holds an explicit folder record. Listings show an explicit
//! folder as a marker name `folder/.pyxis-folder`.

use crate::vault::EntryId;

/// Name of the marker that stands for an explicit (possibly empty) folder.
pub const FOLDER_MARKER: &str = ".pyxis-folder";

// ---- Small name helpers (pure, no I/O) -----------------------------------------

/// The last part of a name: "a/b/c.jpg" -> "c.jpg".
pub fn leaf(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

/// The folder part of a name: "a/b/c.jpg" -> "a/b", "c.jpg" -> "".
pub fn parent(name: &str) -> &str {
    name.rfind('/').map_or("", |i| &name[..i])
}

/// "folder" + "rest" -> "folder/rest" ("" = top level).
pub fn join(folder: &str, rest: &str) -> String {
    if folder.is_empty() {
        rest.to_owned()
    } else {
        format!("{folder}/{rest}")
    }
}

/// Is this the hidden marker entry of a folder?
pub fn is_folder_marker(name: &str) -> bool {
    leaf(name) == FOLDER_MARKER
}

/// "photo.jpg", 2 -> "photo (2).jpg"; "notes", 3 -> "notes (3)";
/// "photo (2).jpg", 3 -> "photo (3).jpg" (an existing " (n)" is replaced,
/// not stacked); ".hidden", 2 -> ".hidden (2)".
pub fn with_number(leaf_name: &str, n: u32) -> String {
    // The extension starts at the LAST dot, but not a leading one.
    let (stem, ext) = match leaf_name.rfind('.') {
        Some(dot) if dot > 0 => (&leaf_name[..dot], &leaf_name[dot..]),
        _ => (leaf_name, ""),
    };
    let stem = strip_number(stem);
    format!("{stem} ({n}){ext}")
}

/// The last part of a name in the vault, as a file name outside of it. Windows
/// has characters and names that a file cannot have, and drops what is at the
/// end of some.
pub fn safe_file_name_for(name: &str, windows: bool) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    if last.is_empty() || last == "." || last == ".." {
        return "file".to_string();
    }
    if !windows {
        return last.to_string();
    }
    let cleaned: String = last
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim_end_matches(['.', ' ']);
    if cleaned.is_empty() {
        return "file".to_string();
    }
    let stem = cleaned
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        format!("_{cleaned}")
    } else {
        cleaned.to_string()
    }
}

/// "photo (2)" -> "photo"; anything else unchanged.
fn strip_number(stem: &str) -> &str {
    if let Some(open) = stem.rfind(" (")
        && let Some(inner) = stem[open + 2..].strip_suffix(')')
        && !inner.is_empty()
        && inner.bytes().all(|b| b.is_ascii_digit())
    {
        return &stem[..open];
    }
    stem
}

/// Something to move, copy or rename: one entry, or a whole folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Entry(EntryId),
    /// A folder name without the trailing slash, e.g. "Trip/day1".
    Folder(String),
}

/// What to do about one conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Delete the existing file, then put this one in its place. Only for
    /// `Exists` (a file never replaces a folder, or the other way round).
    Replace,
    /// Use a free numbered name: "photo (2).jpg".
    KeepBoth,
    /// Leave this item alone.
    Skip,
}

/// An item that was not done, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub from: String,
    pub reason: String,
}

/// Watches a long operation: progress bar and Cancel button.
pub trait OpObserver {
    /// `done` of `total` bytes copied/re-encrypted so far.
    fn progress(&mut self, _done: u64, _total: u64) {}
    /// Checked between items and between chunks.
    fn should_stop(&self) -> bool {
        false
    }
}

/// An observer that never stops and shows nothing.
pub struct Quiet;
impl OpObserver for Quiet {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_helpers() {
        assert_eq!(leaf("a/b/c.jpg"), "c.jpg");
        assert_eq!(parent("a/b/c.jpg"), "a/b");
        assert_eq!(parent("c.jpg"), "");
        assert_eq!(join("", "x"), "x");
        assert_eq!(join("a", "x"), "a/x");
        assert!(is_folder_marker("a/.pyxis-folder"));
        assert!(!is_folder_marker("a/b"));
    }

    #[test]
    fn numbered_names() {
        assert_eq!(with_number("photo.jpg", 2), "photo (2).jpg");
        assert_eq!(with_number("notes", 3), "notes (3)");
        assert_eq!(with_number("photo (2).jpg", 3), "photo (3).jpg");
        assert_eq!(with_number(".hidden", 2), ".hidden (2)");
    }
}
