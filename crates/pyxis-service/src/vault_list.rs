//! The remembered vaults: which ones the start screen lists, their order and
//! the names the user gave them. Paths and names of vault FOLDERS only, never
//! anything from inside a vault.
//!
//! The list is part of the settings (config.rs) and is written with them, or,
//! if the user locked it, into a file of its own (list_lock.rs).
//!
//! A vault has an id: its absolute path, or just its name if it is in the
//! app's own folder on Android ([`crate::platform::VAULTS_DIR`]).

use crate::platform::validate_vault_name;
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

/// Paths longer than this aren't remembered (no real folder is that long).
const MAX_PATH_CHARS: usize = 4096;

/// At most this many vault folders in `known_vaults` (most recent first).
pub const MAX_KNOWN_VAULTS: usize = 32;

/// At most this many are kept at the top. Fewer than there can be, so that
/// there is always room for one that was just opened.
pub const MAX_PINNED_VAULTS: usize = 16;

/// At most this many names, some for vaults in the app's own folder.
const MAX_LABELS: usize = 128;

pub const MAX_LABEL_CHARS: usize = 64;

#[derive(Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultList {
    /// The folder of the last vault you unlocked. Always a path.
    pub last_vault: Option<String>,
    /// Folders of the vaults opened on this device, most recent first. On
    /// Android without those in the app's own folder, which are always listed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub known_vaults: Vec<String>,
    /// Ids of the vaults that come first, in this order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pinned_vaults: Vec<String>,
    /// Names the user gave vaults, by id.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub vault_labels: BTreeMap<String, String>,
    /// Nothing is remembered now, whatever the settings say: the list is
    /// locked, or this device has none (pyxisOS). It is empty then.
    #[serde(skip)]
    pub closed: bool,
}

/// How much is in it, not what: this can end up in a log.
impl fmt::Debug for VaultList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultList")
            .field("last_vault", &self.last_vault.is_some())
            .field("known_vaults", &self.known_vaults.len())
            .field("pinned_vaults", &self.pinned_vaults.len())
            .field("vault_labels", &self.vault_labels.len())
            .field("closed", &self.closed)
            .finish()
    }
}

/// A locked list must not stay in memory that was given back.
impl Drop for VaultList {
    fn drop(&mut self) {
        self.last_vault.zeroize();
        self.known_vaults.zeroize();
        self.pinned_vaults.zeroize();
        for (mut id, mut label) in std::mem::take(&mut self.vault_labels) {
            id.zeroize();
            label.zeroize();
        }
    }
}

impl VaultList {
    /// The list while it is locked, or where there is none.
    pub fn closed() -> Self {
        let mut list = Self::default();
        list.closed = true;
        list
    }

    pub fn is_empty(&self) -> bool {
        self.last_vault.is_none()
            && self.known_vaults.is_empty()
            && self.pinned_vaults.is_empty()
            && self.vault_labels.is_empty()
    }

    /// Reads every field on its own: what isn't usable is dropped.
    pub fn read(map: &Map<String, Value>) -> Self {
        let mut list = Self::default();
        let texts = |key| {
            (map.get(key).and_then(Value::as_array).into_iter())
                .flatten()
                .filter_map(Value::as_str)
        };
        list.last_vault = (map.get("lastVault").and_then(Value::as_str))
            .filter(|path| is_storable(path))
            .map(str::to_owned);
        for path in texts("knownVaults").filter(|path| is_storable(path)) {
            push_new(&mut list.known_vaults, path, MAX_KNOWN_VAULTS);
        }
        for id in texts("pinnedVaults").filter(|id| is_id(id)) {
            push_new(&mut list.pinned_vaults, id, MAX_PINNED_VAULTS);
        }
        let labels = map.get("vaultLabels").and_then(Value::as_object);
        for (id, label) in labels.into_iter().flatten() {
            if let Some(label) = label.as_str().and_then(clean_label)
                && is_id(id)
                && list.vault_labels.len() < MAX_LABELS
            {
                list.vault_labels.insert(id.clone(), label);
            }
        }
        list
    }

    /// Remembers `dir` as the last vault. Returns true if anything changed.
    pub fn remember(&mut self, dir: &Path) -> bool {
        let Some(text) = self.storable(dir) else {
            return false;
        };
        if self.last_vault.as_deref() == Some(text) {
            return false;
        }
        self.last_vault = Some(text.to_owned());
        true
    }

    /// Adds `dir` to the front of `known_vaults`. Returns true if anything
    /// changed.
    pub fn remember_known(&mut self, dir: &Path) -> bool {
        let Some(text) = self.storable(dir) else {
            return false;
        };
        if self.known_vaults.first().map(String::as_str) == Some(text) {
            return false;
        }
        self.known_vaults.retain(|p| p != text);
        self.known_vaults.insert(0, text.to_owned());
        // The one that was not opened for the longest time goes, but none that
        // the user pinned.
        while self.known_vaults.len() > MAX_KNOWN_VAULTS
            && let Some(at) = (self.known_vaults.iter()).rposition(|p| !self.is_pinned(p))
        {
            let old = self.known_vaults.remove(at);
            self.vault_labels.remove(&old);
        }
        true
    }

    /// Paths that aren't valid UTF-8 can't go into JSON text without changing
    /// them, so they're simply not remembered.
    fn storable<'a>(&self, dir: &'a Path) -> Option<&'a str> {
        dir.to_str()
            .filter(|text| !self.closed && is_storable(text))
    }

    /// A vault moved from `from` to `to`: every remembered path follows, also
    /// one that is written differently, such as with `/` on Windows.
    pub fn vault_moved(&mut self, from: &Path, to: &Path) {
        let (Some(from_id), Some(to_id)) = (from.to_str(), to.to_str()) else {
            return;
        };
        if self.last_vault_path().as_deref() == Some(from) {
            self.last_vault = Some(to_id.to_owned());
        }
        let known = &mut self.known_vaults;
        if let Some(at) = known.iter().position(|path| Path::new(path) == from) {
            known.retain(|path| Path::new(path) != from && Path::new(path) != to);
            known.insert(at.min(known.len()), to_id.to_owned());
        }
        self.id_changed(from_id, to_id);
    }

    /// What the user chose for the vault `from` is now for `to`.
    pub fn id_changed(&mut self, from: &str, to: &str) {
        replace(&mut self.pinned_vaults, from, to);
        if let Some(label) = self.vault_labels.remove(from) {
            self.vault_labels.insert(to.to_owned(), label);
        }
    }

    /// The vault in `dir` is gone from this device, or from the list.
    pub fn forget(&mut self, dir: &Path) {
        self.known_vaults.retain(|known| Path::new(known) != dir);
        if self.last_vault_path().as_deref() == Some(dir) {
            self.last_vault = None;
        }
        if let Some(id) = dir.to_str() {
            self.forget_id(id);
        }
    }

    pub fn forget_id(&mut self, id: &str) {
        self.pinned_vaults.retain(|pinned| pinned != id);
        self.vault_labels.remove(id);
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

    pub fn is_pinned(&self, id: &str) -> bool {
        self.pinned_vaults.iter().any(|pinned| pinned == id)
    }

    /// Returns false if there are too many already.
    pub fn pin(&mut self, id: &str, pinned: bool) -> bool {
        if !pinned {
            self.pinned_vaults.retain(|other| other != id);
            return true;
        }
        push_new(&mut self.pinned_vaults, id, MAX_PINNED_VAULTS);
        self.is_pinned(id)
    }

    pub fn label(&self, id: &str) -> Option<&str> {
        self.vault_labels.get(id).map(String::as_str)
    }

    /// An empty `label` gives the vault the name of its folder again. Returns
    /// false if there are too many, or if it can't be used.
    pub fn set_label(&mut self, id: &str, label: &str) -> bool {
        if label.trim().is_empty() {
            self.vault_labels.remove(id);
            return true;
        }
        let Some(label) = clean_label(label) else {
            return false;
        };
        if !self.vault_labels.contains_key(id) && self.vault_labels.len() >= MAX_LABELS {
            return false;
        }
        self.vault_labels.insert(id.to_owned(), label);
        true
    }
}

fn push_new(list: &mut Vec<String>, text: &str, max: usize) {
    if list.len() < max && !list.iter().any(|other| other == text) {
        list.push(text.to_owned());
    }
}

/// `to` takes the place of `from`, and is not in the list twice.
fn replace(list: &mut Vec<String>, from: &str, to: &str) {
    if let Some(at) = list.iter().position(|text| text == from) {
        list.remove(at);
        list.retain(|text| text != to);
        list.insert(at.min(list.len()), to.to_owned());
    }
}

/// Absolute, not too long: the only paths kept.
fn is_storable(text: &str) -> bool {
    text.chars().count() <= MAX_PATH_CHARS && Path::new(text).is_absolute()
}

fn is_id(text: &str) -> bool {
    is_storable(text) || validate_vault_name(text).is_ok_and(|name| name == text)
}

/// One line that shows what it is: no control characters, and none that turn
/// the text around or can't be seen.
fn clean_label(label: &str) -> Option<String> {
    let label = label.trim();
    let is_bad = |c: char| {
        c.is_control()
            || matches!(c, '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
    };
    let is_ok =
        !label.is_empty() && label.chars().count() <= MAX_LABEL_CHARS && !label.contains(is_bad);
    is_ok.then(|| label.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An absolute path on this OS (see the tests of config.rs).
    fn abs(path: &str) -> String {
        if cfg!(windows) {
            format!("C:{path}")
        } else {
            path.to_owned()
        }
    }

    fn read(json: Value) -> VaultList {
        VaultList::read(json.as_object().unwrap())
    }

    #[test]
    fn pins_and_names_follow_a_vault_and_go_with_it() {
        let (old, new) = (abs("/old"), abs("/new"));
        let mut list = VaultList::default();
        list.remember_known(Path::new(&old));
        assert!(list.pin(&old, true));
        assert!(list.set_label(&old, "  Family  "));
        list.vault_moved(Path::new(&old), Path::new(&new));
        assert!(list.is_pinned(&new) && !list.is_pinned(&old));
        assert_eq!((list.label(&new), list.label(&old)), (Some("Family"), None));
        // Out of the app's own folder, where the id is just the name.
        list.pin("Photos", true);
        list.id_changed("Photos", &old);
        assert_eq!(list.pinned_vaults, [new.as_str(), old.as_str()]);
        list.forget(Path::new(&new));
        list.forget(Path::new(&old));
        assert!(list.is_empty());
    }

    #[test]
    fn a_moved_vault_is_found_however_its_path_was_written() {
        let (old, new) = (abs("/vaults/old"), abs("/new"));
        let mut list = VaultList::default();
        // The same folder: `//` counts as `/`.
        let written = abs("/vaults//old");
        list.remember(Path::new(&written));
        list.remember_known(Path::new(&old));
        list.remember_known(Path::new(&written));
        list.vault_moved(Path::new(&old), Path::new(&new));
        assert_eq!(list.last_vault.as_ref(), Some(&new));
        assert_eq!(list.known_vaults, [new]);
    }

    #[test]
    fn a_pinned_vault_is_never_the_one_that_makes_room() {
        let first = abs("/first");
        let mut list = VaultList::default();
        list.remember_known(Path::new(&first));
        list.pin(&first, true);
        for i in 0..MAX_KNOWN_VAULTS + 5 {
            let path = abs(&format!("/v{i}"));
            list.remember_known(Path::new(&path));
            list.set_label(&path, "x");
        }
        assert_eq!(list.known_vaults.len(), MAX_KNOWN_VAULTS);
        assert_eq!(list.known_vaults.last(), Some(&first));
        // Their names went with those that made room.
        assert_eq!(list.vault_labels.len(), MAX_KNOWN_VAULTS - 1);
        for i in 0..MAX_PINNED_VAULTS + 5 {
            list.pin(&format!("Vault {i}"), true);
        }
        assert_eq!(list.pinned_vaults.len(), MAX_PINNED_VAULTS);
        assert!(!list.pin("One more", true));
    }

    #[test]
    fn names_are_one_visible_line() {
        let mut list = VaultList::default();
        let long = "x".repeat(MAX_LABEL_CHARS + 1);
        for bad in ["a\nb", "a\u{202E}b", "a\u{200B}b", &long] {
            assert!(!list.set_label("Photos", bad), "{bad:?}");
        }
        assert!(list.set_label("Photos", "Größe 📷"));
        assert_eq!(list.label("Photos"), Some("Größe 📷"));
        assert!(list.set_label("Photos", " "));
        assert!(list.is_empty());
    }

    #[test]
    fn what_is_not_usable_is_dropped_on_its_own() {
        let a = abs("/a");
        let list = read(serde_json::json!({
            "lastVault": "relative",
            "knownVaults": [a, 7, "relative", a],
            "pinnedVaults": ["Photos", "../up", a, "Photos", null],
            "vaultLabels": { "Photos": "Mine", "../up": "x", (a.clone()): 3 },
        }));
        assert_eq!(list.last_vault, None);
        assert_eq!(list.known_vaults, [a.as_str()]);
        assert_eq!(list.pinned_vaults, ["Photos", a.as_str()]);
        assert_eq!(list.vault_labels.len(), 1);
        assert_eq!(list.label("Photos"), Some("Mine"));
    }

    #[test]
    fn a_closed_list_stays_empty_and_debug_says_no_names() {
        let mut list = VaultList::closed();
        let path = abs("/home/secret-place");
        assert!(!list.remember(Path::new(&path)) && !list.remember_known(Path::new(&path)));
        assert!(list.is_empty() && !list.is_known(Path::new(&path)));
        list.closed = false;
        list.remember(Path::new(&path));
        list.set_label("Photos", "Holiday");
        let text = format!("{list:?}");
        assert!(
            !text.contains("secret") && !text.contains("Holiday"),
            "{text}"
        );
    }
}
