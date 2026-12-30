//! The trash: deleted files that can still be brought back.
//!
//! A file in the trash is an ordinary entry with a name like
//! `.pyxis-trash/1767225600000-0a1b2c3d/Trip/day1/a.jpg`: when it was
//! deleted (ms since 1970), the start of the id of the first file deleted
//! with it, and its old name. So this is no change of the format, an older
//! Pyxis shows a folder, and only the encrypted index says what was deleted.

use super::mutate::ContainerChanges;
use super::{Container, ContainerError, EntryKind, ListedEntry};
use crate::ops;
use crate::store::{self, VaultLock};
use crate::vault::{EntryId, MAX_NAME_LEN};
use std::collections::{BTreeSet, HashMap, HashSet};

/// The folder that stands for the trash.
pub const TRASH_FOLDER: &str = ".pyxis-trash";

/// How long a deleted file stays, at least.
pub const TRASH_DAYS: u64 = 30;

const TRASH_MS: u64 = TRASH_DAYS * 24 * 60 * 60 * 1000;
/// How many bytes of an id are in the name.
const ID_PART: usize = 4;

/// When a file was deleted and what it was called, going by its name in the
/// index. `None` for a file that is not in the trash. That includes other
/// names in the trash folder: they stay visible, and nothing deletes them.
pub(super) fn split(name: &str) -> Option<(u64, &str)> {
    let rest = name.strip_prefix(TRASH_FOLDER)?.strip_prefix('/')?;
    let (batch, old_name) = rest.split_once('/')?;
    let (at, id) = batch.split_once('-')?;
    let is_hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    let is_ours = at.bytes().all(|b| b.is_ascii_digit())
        && id.len() == 2 * ID_PART
        && id.bytes().all(is_hex)
        && !old_name.is_empty();
    is_ours.then_some((at.parse().ok()?, old_name))
}

/// Whether the entry of this name is in the trash.
pub fn is_trashed(name: &str) -> bool {
    split(name).is_some()
}

/// Whether this name would be in the folder that belongs to the trash.
/// Nothing the user adds or names may go there.
pub fn is_reserved(name: &str) -> bool {
    name.split('/').next() == Some(TRASH_FOLDER)
}

/// A file or folder record in the trash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashedEntry {
    pub id: EntryId,
    pub kind: EntryKind,
    /// The name it had.
    pub name: String,
    pub size: u64,
    /// When it was deleted, in ms since 1970.
    pub deleted_at: u64,
}

/// What [`Container::trash`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrashOutcome {
    /// What is in the trash now, with the names from before.
    pub moved: Vec<(EntryId, String)>,
    /// Names with no room for the part in front that the trash needs. These
    /// files stay where they were.
    pub too_long: Vec<String>,
    /// What had been in the trash for too long, and is gone now.
    pub removed: Vec<EntryId>,
}

impl Container {
    /// [`list`](Self::list) without the trash.
    pub fn visible(&self) -> Vec<ListedEntry> {
        let mut all = self.list();
        all.retain(|e| !is_trashed(&e.name));
        all
    }

    /// The tags of the files that are not in the trash, with their counts.
    pub fn visible_tags(&self) -> Vec<(String, usize)> {
        let mut all = self.tags().all();
        for e in self.index.entries.iter().filter(|e| is_trashed(&e.name)) {
            for tag in self.tags().get(&e.id) {
                if let Some((_, count)) = all.iter_mut().find(|(name, _)| name == tag) {
                    *count -= 1;
                }
            }
        }
        all.retain(|(_, count)| *count > 0);
        all
    }

    /// Everything in the trash, the latest first.
    pub fn trashed(&self) -> Vec<TrashedEntry> {
        let mut all: Vec<_> = (self.index.entries.iter())
            .filter_map(|e| {
                let (deleted_at, name) = split(&e.name)?;
                Some(TrashedEntry {
                    id: e.id,
                    kind: e.kind,
                    name: name.to_owned(),
                    size: e.size,
                    deleted_at,
                })
            })
            .collect();
        all.sort_by(|a, b| (b.deleted_at, &a.name).cmp(&(a.deleted_at, &b.name)));
        all
    }

    /// Moves entries to the trash in one commit, which also deletes for good
    /// what has been there for too long. `now` is in ms since 1970.
    pub fn trash(
        &mut self,
        lock: &VaultLock,
        ids: &[EntryId],
        now: u64,
    ) -> Result<TrashOutcome, ContainerError> {
        let Some(first) = ids.first() else {
            return Ok(TrashOutcome::default());
        };
        let batch = format!("{TRASH_FOLDER}/{now}-{}", store::to_hex(&first[..ID_PART]));
        let mut out = TrashOutcome {
            removed: self.old_trash(now),
            ..TrashOutcome::default()
        };
        let mut renames = Vec::new();
        for id in ids.iter().collect::<BTreeSet<_>>() {
            let name = &self.lookup(id)?.name;
            if is_trashed(name) {
                continue;
            }
            let there = ops::join(&batch, name);
            if there.len() > MAX_NAME_LEN {
                out.too_long.push(name.clone());
            } else {
                renames.push((*id, there));
                out.moved.push((*id, name.clone()));
            }
        }
        self.apply_changes(
            lock,
            ContainerChanges {
                renames,
                deletes: out.removed.clone(),
                ..ContainerChanges::default()
            },
        )?;
        Ok(out)
    }

    /// Puts entries of the trash back, in one commit. One whose name is in
    /// use now gets a number. Returns the files with the names they have now.
    pub fn restore(
        &mut self,
        lock: &VaultLock,
        ids: &[EntryId],
    ) -> Result<Vec<(EntryId, String)>, ContainerError> {
        let mut wanted = Vec::new();
        for id in ids.iter().collect::<BTreeSet<_>>() {
            let e = self.lookup(id)?;
            let (_, name) = split(&e.name).ok_or(ContainerError::NotFound)?;
            wanted.push((e.id, e.kind, name));
        }
        wanted.sort_by_key(|&(_, _, name)| name);
        let mut places = Places::of(&self.visible());
        let mut changes = ContainerChanges::default();
        let mut files = Vec::new();
        for (id, kind, name) in wanted {
            match kind {
                EntryKind::File => {
                    let place = places.file(name);
                    files.push((id, place.clone()));
                    changes.renames.push((id, place));
                }
                EntryKind::Folder => {
                    let place = places.folder(name);
                    if places.records.insert(place.clone()) {
                        changes.renames.push((id, place));
                    } else {
                        // The folder is there again.
                        changes.deletes.push(id);
                    }
                }
            }
        }
        self.apply_changes(lock, changes)?;
        Ok(files)
    }

    /// Deletes entries of the trash for good. The ids of all of them have to
    /// be in the trash.
    pub fn delete_trashed(
        &mut self,
        lock: &VaultLock,
        ids: &[EntryId],
    ) -> Result<(), ContainerError> {
        for id in ids {
            if !is_trashed(&self.lookup(id)?.name) {
                return Err(ContainerError::NotFound);
            }
        }
        let changes = ContainerChanges {
            deletes: ids.to_vec(),
            ..ContainerChanges::default()
        };
        self.apply_changes(lock, changes).map(|_| ())
    }

    /// Deletes for good what has been in the trash for too long, and says
    /// what that was. Writes nothing if there is no such file.
    pub fn delete_old_trash(
        &mut self,
        lock: &VaultLock,
        now: u64,
    ) -> Result<Vec<EntryId>, ContainerError> {
        let old = self.old_trash(now);
        if !old.is_empty() {
            self.delete_trashed(lock, &old)?;
        }
        Ok(old)
    }

    fn old_trash(&self, now: u64) -> Vec<EntryId> {
        (self.index.entries.iter())
            .filter(|e| split(&e.name).is_some_and(|(at, _)| now.saturating_sub(at) > TRASH_MS))
            .map(|e| e.id)
            .collect()
    }
}

/// The names in use while files come back from the trash.
struct Places {
    files: HashSet<String>,
    /// Every folder, with or without a record.
    folders: HashSet<String>,
    records: HashSet<String>,
    /// Where the folders of the trash are now, by the name they had.
    now: HashMap<String, String>,
}

impl Places {
    fn of(entries: &[ListedEntry]) -> Places {
        let mut places = Places {
            files: HashSet::new(),
            folders: HashSet::new(),
            records: HashSet::new(),
            now: HashMap::new(),
        };
        for e in entries {
            for (slash, _) in e.name.match_indices('/') {
                places.folders.insert(e.name[..slash].to_owned());
            }
            match e.kind {
                EntryKind::File => places.files.insert(e.name.clone()),
                EntryKind::Folder => {
                    places.folders.insert(e.name.clone());
                    places.records.insert(e.name.clone())
                }
            };
        }
        places
    }

    fn file(&mut self, name: &str) -> String {
        let folder = self.folder(ops::parent(name));
        let mut place = ops::join(&folder, ops::leaf(name));
        if self.is_used(&place) {
            place = self.with_number(&folder, ops::leaf(name));
        }
        self.files.insert(place.clone());
        place
    }

    /// A folder comes back into the one of that name. It gets a number only
    /// if there is a file of that name.
    fn folder(&mut self, name: &str) -> String {
        if name.is_empty() {
            return String::new();
        }
        if let Some(place) = self.now.get(name) {
            return place.clone();
        }
        let parent = self.folder(ops::parent(name));
        let mut place = ops::join(&parent, ops::leaf(name));
        if self.files.contains(&place) {
            place = self.with_number(&parent, ops::leaf(name));
        }
        self.folders.insert(place.clone());
        self.now.insert(name.to_owned(), place.clone());
        place
    }

    fn is_used(&self, name: &str) -> bool {
        self.files.contains(name) || self.folders.contains(name)
    }

    fn with_number(&self, folder: &str, leaf: &str) -> String {
        let mut n = 2;
        loop {
            let name = ops::join(folder, &ops::with_number(leaf, n));
            if !self.is_used(&name) {
                return name;
            }
            n += 1;
        }
    }
}
