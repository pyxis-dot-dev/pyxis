//! Rename, copy and header-only password change for container vaults.
//!
//! Rename (and a path-prefix "move") is an index-only copy-on-write
//! commit: the encrypted name lives only in the index, so there is no
//! leftover name inside a data page. Copy cannot share data pages. Each
//! data and thumbnail page is bound to its entry id in the authenticated
//! plaintext, and the index refuses a page that two entries both point
//! at. A copy therefore re-encrypts into new pages under a new id, with
//! a fresh `R` and instance on every page — the same rule as any other
//! write, so a nonce is never reused. Deleting one copy then frees only
//! that copy's pages.
//!
//! A password change re-wraps the same master key in `vault.pxh` and
//! leaves `vault.pxc` untouched. A full master-key rekey of every page
//! is in `rekey.rs`.

#[cfg(test)]
use super::INDEX_VERSION_V1;
use super::{
    About, Container, ContainerError, ContainerSource, CrashAt, EntryKind, IndexEntry, KIND_DATA,
    KIND_THUMB, LogicalIndex, NO_MOVES, Stamps, check_lock, index_version, is_reserved,
    plan_relocate,
};
use crate::KdfParams;
use crate::ops;
use crate::store::{self, VaultLock};
use crate::tags::Tags;
use crate::vault::{self, EntryId, Header, clean_entry_path};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// One batch of container mutations, applied in a single copy-on-write
/// commit (or not at all).
#[derive(Debug, Default, Clone)]
pub struct ContainerChanges {
    /// Existing entries that keep their id and pages, but get a new name.
    pub renames: Vec<(EntryId, String)>,
    /// Existing entries to duplicate. Each becomes a new id with its own
    /// re-encrypted pages, under the given name.
    pub copies: Vec<(EntryId, String)>,
    /// Entries removed as part of a "replace" conflict. Their pages are
    /// retired in the same commit as the rename or copy that takes the
    /// name, so a crash cannot leave the destination gone and the new
    /// file uncommitted.
    pub deletes: Vec<EntryId>,
}

/// What a successful [`Container::apply_changes`] did.
#[derive(Debug, Default, Clone)]
pub struct ContainerOutcome {
    /// `(source id, new id, new name)` for each copy that was committed.
    pub copied: Vec<(EntryId, EntryId, String)>,
}

impl Container {
    /// Renames one entry. The name is stored only in the encrypted index;
    /// data pages are not rewritten. A no-op (same cleaned name) does not
    /// write a new generation. Another entry already using the name is
    /// refused and nothing is changed.
    pub fn rename(
        &mut self,
        lock: &VaultLock,
        id: &EntryId,
        new_name: &str,
    ) -> Result<(), ContainerError> {
        self.rename_inner(lock, id, new_name, None)
    }

    #[cfg(test)]
    pub(crate) fn rename_crashing(
        &mut self,
        lock: &VaultLock,
        id: &EntryId,
        new_name: &str,
        crash: CrashAt,
    ) -> Result<(), ContainerError> {
        self.rename_inner(lock, id, new_name, Some(crash))
    }

    fn rename_inner(
        &mut self,
        lock: &VaultLock,
        id: &EntryId,
        new_name: &str,
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        self.apply_inner(lock, self.changes_for_one(id, new_name, false)?, crash)
            .map(|_| ())
    }

    /// Renames several entries in one commit (used to move every file
    /// under an implicit path prefix). Refused as a whole if any new
    /// name collides.
    pub fn rename_entries(
        &mut self,
        lock: &VaultLock,
        changes: &[(EntryId, String)],
    ) -> Result<(), ContainerError> {
        self.apply_changes(
            lock,
            ContainerChanges {
                renames: changes.to_vec(),
                ..ContainerChanges::default()
            },
        )
        .map(|_| ())
    }

    /// Copies one entry to `new_name` under a fresh id. Data and
    /// thumbnail pages are re-encrypted; the source is left alone.
    pub fn copy(
        &mut self,
        lock: &VaultLock,
        id: &EntryId,
        new_name: &str,
    ) -> Result<EntryId, ContainerError> {
        self.copy_inner(lock, id, new_name, None)
    }

    #[cfg(test)]
    pub(crate) fn copy_crashing(
        &mut self,
        lock: &VaultLock,
        id: &EntryId,
        new_name: &str,
        crash: CrashAt,
    ) -> Result<EntryId, ContainerError> {
        self.copy_inner(lock, id, new_name, Some(crash))
    }

    fn copy_inner(
        &mut self,
        lock: &VaultLock,
        id: &EntryId,
        new_name: &str,
        crash: Option<CrashAt>,
    ) -> Result<EntryId, ContainerError> {
        let outcome = self.apply_inner(lock, self.changes_for_one(id, new_name, true)?, crash)?;
        outcome
            .copied
            .iter()
            .find(|(src, _, _)| src == id)
            .map(|(_, new_id, _)| *new_id)
            .ok_or(ContainerError::Damaged("copy committed without a new id"))
    }

    /// Applies a batch of renames, copies and deletes in one commit.
    pub fn apply_changes(
        &mut self,
        lock: &VaultLock,
        changes: ContainerChanges,
    ) -> Result<ContainerOutcome, ContainerError> {
        self.apply_inner(lock, changes, None)
    }

    #[cfg(test)]
    pub(crate) fn apply_changes_crashing(
        &mut self,
        lock: &VaultLock,
        changes: ContainerChanges,
        crash: CrashAt,
    ) -> Result<ContainerOutcome, ContainerError> {
        self.apply_inner(lock, changes, Some(crash))
    }

    /// Re-wraps the master key in `vault.pxh` under a new password
    /// (Argon2id). The container file is not touched, so every page stays
    /// readable with the same in-memory key. The current password is
    /// required. A degraded (read-only) container is refused: this is a
    /// mutation of the vault header, and the session lock must be the one
    /// this container was opened with.
    pub fn change_password(
        &self,
        lock: &VaultLock,
        old_password: &[u8],
        new_password: &[u8],
        new_kdf: Option<KdfParams>,
    ) -> Result<Header, ContainerError> {
        self.change_password_with_keyfile(lock, old_password, None, new_password, None, new_kdf)
    }

    /// Re-wraps the master key in `vault.pxh` under a new password and optional
    /// keyfile 2FA (authenticating with `old_password` + `old_keyfile_digest`).
    pub fn change_password_with_keyfile(
        &self,
        lock: &VaultLock,
        old_password: &[u8],
        old_keyfile_digest: Option<&[u8; 32]>,
        new_password: &[u8],
        new_keyfile_digest: Option<&[u8; 32]>,
        new_kdf: Option<KdfParams>,
    ) -> Result<Header, ContainerError> {
        check_lock(lock, &self.dir)?;
        self.ensure_can_write_header()?;
        let header = store::read_header(&self.dir)?;
        let new_header = vault::change_password_with_keyfile(
            &header,
            old_password,
            old_keyfile_digest,
            new_password,
            new_keyfile_digest,
            new_kdf,
        )?;
        if new_header.container() != header.container() {
            return Err(ContainerError::Damaged(
                "password change would drop the container parameters",
            ));
        }
        // Deriving the keys took a while.
        self.check_file()?;
        store::replace_header(&self.dir, &header, &new_header)?;
        Ok(new_header)
    }

    /// Atomically replaces the `vault.pxh` that was read as `old_header`,
    /// after checking the exclusive lock, container health, matching container parameters, and header MAC against
    /// this container's unlocked master key (used for adding/removing Recovery
    /// Key slots or toggling Keyfile 2FA).
    pub fn write_updated_header(
        &self,
        lock: &VaultLock,
        old_header: &Header,
        new_header: &Header,
    ) -> Result<(), ContainerError> {
        check_lock(lock, &self.dir)?;
        self.ensure_can_write_header()?;
        if new_header.container() != old_header.container() {
            return Err(ContainerError::Damaged(
                "header update would change the container parameters",
            ));
        }
        new_header.verify_mac(&self.key)?;
        store::replace_header(&self.dir, old_header, new_header)?;
        Ok(())
    }

    /// True if some other entry already uses this exact name.
    pub fn name_taken(&self, name: &str, except: Option<&EntryId>) -> bool {
        self.index
            .entries
            .iter()
            .any(|e| e.name == name && except.is_none_or(|id| e.id != *id))
    }

    /// The id of the entry with this exact name, if any.
    pub fn id_by_name(&self, name: &str) -> Option<EntryId> {
        self.index
            .entries
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.id)
    }

    /// A rename or copy of an explicit folder record also rewrites every
    /// child's path prefix, in the same commit.
    fn changes_for_one(
        &self,
        id: &EntryId,
        new_name: &str,
        copy: bool,
    ) -> Result<ContainerChanges, ContainerError> {
        let entry = self.lookup(id)?;
        if entry.kind == EntryKind::Folder {
            let planned = plan_relocate(
                &self.list(),
                &ContainerSource::Prefix(entry.name.clone()),
                new_name,
                copy,
            )?;
            let pairs: Vec<(EntryId, String)> = planned.into_iter().map(|p| (p.id, p.to)).collect();
            return Ok(if copy {
                ContainerChanges {
                    copies: pairs,
                    ..ContainerChanges::default()
                }
            } else {
                ContainerChanges {
                    renames: pairs,
                    ..ContainerChanges::default()
                }
            });
        }
        Ok(if copy {
            ContainerChanges {
                copies: vec![(*id, new_name.to_owned())],
                ..ContainerChanges::default()
            }
        } else {
            ContainerChanges {
                renames: vec![(*id, new_name.to_owned())],
                ..ContainerChanges::default()
            }
        })
    }

    fn apply_inner(
        &mut self,
        lock: &VaultLock,
        changes: ContainerChanges,
        crash: Option<CrashAt>,
    ) -> Result<ContainerOutcome, ContainerError> {
        let applied = self.write_changes(lock, changes, crash);
        self.discard_failed(applied)
    }

    fn write_changes(
        &mut self,
        lock: &VaultLock,
        changes: ContainerChanges,
        crash: Option<CrashAt>,
    ) -> Result<ContainerOutcome, ContainerError> {
        check_lock(lock, &self.dir)?;
        self.ensure_can_commit()?;

        let deletes: BTreeSet<EntryId> = changes.deletes.iter().copied().collect();
        let mut rename_map: BTreeMap<EntryId, String> = BTreeMap::new();
        for (id, name) in &changes.renames {
            if deletes.contains(id) {
                return Err(ContainerError::InvalidInput(
                    "cannot rename a file that this change also deletes",
                ));
            }
            let cleaned = clean_name(name)?;
            if rename_map.insert(*id, cleaned).is_some() {
                return Err(ContainerError::InvalidInput(
                    "the same file was renamed twice in one change",
                ));
            }
            self.lookup(id)?;
        }

        let mut copy_jobs: Vec<(EntryId, EntryId, String, IndexEntry)> = Vec::new();
        let mut used_new_ids: BTreeSet<EntryId> = BTreeSet::new();
        for (src, name) in &changes.copies {
            if deletes.contains(src) {
                return Err(ContainerError::InvalidInput(
                    "cannot copy a file that this change also deletes",
                ));
            }
            let src_entry = self.lookup(src)?.clone();
            let cleaned = clean_name(name)?;
            let new_id = self.fresh_unused_id(&used_new_ids)?;
            used_new_ids.insert(new_id);
            copy_jobs.push((*src, new_id, cleaned, src_entry));
        }

        for id in &deletes {
            self.lookup(id)?;
        }

        // Build the resulting index in memory first, so name collisions
        // (including swaps like a→b and b→a) are judged on the final
        // set, not against a half-updated one.
        let mut new_entries: Vec<IndexEntry> = Vec::new();
        for entry in &self.index.entries {
            if deletes.contains(&entry.id) {
                continue;
            }
            let mut next = entry.clone();
            if let Some(name) = rename_map.get(&entry.id) {
                next.name = name.clone();
            }
            new_entries.push(next);
        }
        // Placeholder copy rows (real page lists filled in after we
        // write the new pages) so encode_index can size the new index.
        let placeholders: Vec<IndexEntry> = copy_jobs
            .iter()
            .map(|(_, new_id, name, src)| IndexEntry {
                id: *new_id,
                kind: src.kind,
                name: name.clone(),
                size: src.size,
                pages: src.pages.clone(),
                thumb_size: src.thumb_size,
                thumb_pages: src.thumb_pages.clone(),
                pages_id: None,
                moves: NO_MOVES,
                about: src.about.clone(),
            })
            .collect();
        let placeholders_start = new_entries.len();
        new_entries.extend(placeholders.iter().cloned());
        check_unique_names(&new_entries)?;
        let mut new_tags = self.index.tags.clone();
        let copy_pairs: Vec<_> = copy_jobs
            .iter()
            .map(|(src, new_id, name, _)| (*src, *new_id, String::new(), name.clone()))
            .collect();
        new_tags.carry_over(&copy_pairs, true);
        let live_ids: HashSet<EntryId> = new_entries.iter().map(|e| e.id).collect();
        new_tags.prune(|id| live_ids.contains(id));
        // Nothing to write: every rename was a no-op and there are no
        // copies or deletes.
        let names_changed = new_entries.iter().any(|e| {
            self.index
                .by_id
                .get(&e.id)
                .is_none_or(|&pos| self.index.entries[pos].name != e.name)
        });
        if !names_changed && copy_jobs.is_empty() && deletes.is_empty() {
            return Ok(ContainerOutcome::default());
        }

        let n_copy_pages: u32 = copy_jobs
            .iter()
            .map(|(_, _, _, src)| src.pages.len() as u32 + src.thumb_pages.len() as u32)
            .sum();
        let mut next = self.next_index(new_entries, new_tags)?;
        let n_index = self.reserve(lock, &mut next, n_copy_pages)?;

        let mut work_free = self.free.clone();
        let mut copied_out = Vec::new();
        for (idx, (src_id, new_id, name, src)) in copy_jobs.iter().enumerate() {
            let data_pages = self.take_pages(&mut work_free, src.pages.len() as u32)?;
            let mut new_pages = Vec::with_capacity(data_pages.len());
            for (page, pref) in data_pages.iter().zip(src.pages.iter()) {
                let (got_id, offset, chunk) = self.read_data_page(pref, KIND_DATA)?;
                if got_id != *src.pages_id() {
                    return Err(ContainerError::Damaged("data page belongs to another file"));
                }
                new_pages.push(self.write_data_page(KIND_DATA, *page, new_id, offset, &chunk)?);
            }
            let thumb_nums = self.take_pages(&mut work_free, src.thumb_pages.len() as u32)?;
            let mut new_thumbs = Vec::with_capacity(thumb_nums.len());
            for (page, pref) in thumb_nums.iter().zip(src.thumb_pages.iter()) {
                let (got_id, offset, chunk) = self.read_data_page(pref, KIND_THUMB)?;
                if got_id != *src.pages_id() {
                    return Err(ContainerError::Damaged(
                        "thumbnail page belongs to another file",
                    ));
                }
                new_thumbs.push(self.write_data_page(KIND_THUMB, *page, new_id, offset, &chunk)?);
            }
            let slot = &mut next.entries[placeholders_start + idx];
            slot.pages = new_pages;
            slot.thumb_pages = new_thumbs;
            copied_out.push((*src_id, *new_id, name.clone()));
        }

        let mut freed = Vec::new();
        for id in &deletes {
            freed.extend(self.lookup(id)?.all_pages());
        }
        self.commit_index(lock, next, work_free, n_index, freed, crash)?;
        Ok(ContainerOutcome { copied: copied_out })
    }

    /// Creates an empty folder record in one copy-on-write commit.
    pub fn mkdir(&mut self, lock: &VaultLock, folder: &str) -> Result<EntryId, ContainerError> {
        if is_reserved(folder) {
            return Err(ContainerError::InvalidInput(
                "the name .pyxis-trash is reserved",
            ));
        }
        let id = self.fresh_unused_id(&BTreeSet::new())?;
        self.mkdir_inner(lock, id, folder, None)?;
        Ok(id)
    }

    /// [`mkdir`](Self::mkdir) for a folder that keeps its id from another
    /// container.
    pub(super) fn mkdir_as(
        &mut self,
        lock: &VaultLock,
        id: EntryId,
        folder: &str,
    ) -> Result<(), ContainerError> {
        self.mkdir_inner(lock, id, folder, None)
    }

    #[cfg(test)]
    pub(crate) fn mkdir_crashing(
        &mut self,
        lock: &VaultLock,
        folder: &str,
        crash: CrashAt,
    ) -> Result<EntryId, ContainerError> {
        let id = self.fresh_unused_id(&BTreeSet::new())?;
        self.mkdir_inner(lock, id, folder, Some(crash))?;
        Ok(id)
    }

    fn mkdir_inner(
        &mut self,
        lock: &VaultLock,
        id: EntryId,
        folder: &str,
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        check_lock(lock, &self.dir)?;
        self.ensure_can_commit()?;
        let folder = folder.strip_suffix('/').unwrap_or(folder);
        if folder.is_empty() {
            return Err(ContainerError::InvalidInput("a folder needs a name"));
        }
        let folder = clean_name(folder)?;
        if ops::leaf(&folder) == ops::FOLDER_MARKER {
            return Err(ContainerError::InvalidInput(
                "the name .pyxis-folder is reserved",
            ));
        }
        if self.index.entries.iter().any(|e| e.name == folder) {
            return Err(ContainerError::NameTaken(folder));
        }
        let listed = self.list();
        if crate::container::is_implicit_folder(&listed, &folder) {
            return Err(ContainerError::NameTaken(folder));
        }
        let mut parent = ops::parent(&folder).to_owned();
        while !parent.is_empty() {
            if let Some(e) = self.index.entries.iter().find(|e| e.name == parent)
                && e.kind == EntryKind::File
            {
                return Err(ContainerError::NameTaken(parent));
            }
            parent = ops::parent(&parent).to_owned();
        }
        let mut new_entries = self.index.entries.clone();
        new_entries.push(IndexEntry {
            id,
            kind: EntryKind::Folder,
            name: folder,
            size: 0,
            pages: Vec::new(),
            thumb_size: 0,
            thumb_pages: Vec::new(),
            pages_id: None,
            moves: NO_MOVES,
            about: About::default(),
        });
        self.replace_index(
            lock,
            new_entries,
            self.index.tags.clone(),
            Vec::new(),
            crash,
        )
    }

    /// Deletes a folder record and every entry under it, in one commit.
    pub fn delete_tree(&mut self, lock: &VaultLock, prefix: &str) -> Result<usize, ContainerError> {
        let prefix = prefix.strip_suffix('/').unwrap_or(prefix);
        let prefix = clean_name(prefix)?;
        let child = format!("{prefix}/");
        let ids: Vec<EntryId> = self
            .index
            .entries
            .iter()
            .filter(|e| e.name == prefix || e.name.starts_with(&child))
            .map(|e| e.id)
            .collect();
        if ids.is_empty() {
            return Err(ContainerError::NotFound);
        }
        let n = ids.len();
        self.apply_changes(
            lock,
            ContainerChanges {
                deletes: ids,
                ..ContainerChanges::default()
            },
        )?;
        Ok(n)
    }

    /// Changes tags and writes them in one index commit. A no-op when
    /// nothing changed and the index is already at the current version.
    pub fn update_tags<T>(
        &mut self,
        lock: &VaultLock,
        f: impl FnOnce(&mut Tags) -> Result<T, crate::tags::TagError>,
    ) -> Result<T, ContainerError> {
        self.update_tags_inner(lock, f, None)
    }

    #[cfg(test)]
    pub(crate) fn update_tags_crashing<T>(
        &mut self,
        lock: &VaultLock,
        f: impl FnOnce(&mut Tags) -> Result<T, crate::tags::TagError>,
        crash: CrashAt,
    ) -> Result<T, ContainerError> {
        self.update_tags_inner(lock, f, Some(crash))
    }

    fn update_tags_inner<T>(
        &mut self,
        lock: &VaultLock,
        f: impl FnOnce(&mut Tags) -> Result<T, crate::tags::TagError>,
        crash: Option<CrashAt>,
    ) -> Result<T, ContainerError> {
        check_lock(lock, &self.dir)?;
        self.ensure_can_commit()?;
        let mut tags = self.index.tags.clone();
        let out = f(&mut tags)?;
        let known = &self.index.by_id;
        tags.prune(|id| known.contains_key(id));
        if crash.is_none()
            && !tags.is_dirty()
            && self.index.version == index_version(self.params.layout)
        {
            return Ok(out);
        }
        self.replace_index(lock, self.index.entries.clone(), tags, Vec::new(), crash)?;
        Ok(out)
    }

    /// Test helper: rewrite the live index like an older Pyxis (version 1: no
    /// tags table; 2: unframed records; 3: no change stamps). For version 1,
    /// tags must be empty.
    #[cfg(test)]
    pub(crate) fn rewrite_as_old_version_for_test(
        &mut self,
        lock: &VaultLock,
        version: u8,
    ) -> Result<(), ContainerError> {
        check_lock(lock, &self.dir)?;
        self.ensure_can_commit()?;
        let old_tags = if version == INDEX_VERSION_V1 {
            Tags::new()
        } else {
            self.index.tags.clone()
        };
        if version == INDEX_VERSION_V1 && !self.index.tags.all().is_empty() {
            return Err(ContainerError::InvalidInput(
                "cannot write a version-1 index while tags exist",
            ));
        }
        let mut old = LogicalIndex::new(
            version,
            self.index.entries.clone(),
            old_tags,
            self.index.stamps.clone(),
        );
        let n_index = self.reserve(lock, &mut old, 0)?;
        self.commit_index(lock, old, self.free.clone(), n_index, Vec::new(), None)
    }

    /// Which change each content is from.
    #[cfg(test)]
    pub(crate) fn content_stamps_for_test(
        &self,
    ) -> std::collections::HashMap<EntryId, super::stamps::Dot> {
        let stamps = self.index.entries.iter().zip(&self.index.stamps.entries);
        stamps.map(|(e, stamp)| (e.id, stamp.content)).collect()
    }

    /// Gives this container the history of `source`, which it is a complete
    /// copy of under the same entry ids.
    pub(super) fn adopt_stamps(
        &mut self,
        lock: &VaultLock,
        source: &LogicalIndex,
    ) -> Result<(), ContainerError> {
        self.ensure_can_commit()?;
        let stamps = self.index.entries.iter().map(|e| {
            let pos = source.by_id.get(&e.id)?;
            source.stamps.entries.get(*pos).cloned()
        });
        let stamps = Stamps {
            writers: source.stamps.writers.clone(),
            entries: stamps
                .collect::<Option<_>>()
                .ok_or(ContainerError::NotFound)?,
        };
        let entries = self.index.entries.clone();
        let mut next =
            LogicalIndex::to_save(&self.params, entries, self.index.tags.clone(), stamps)?;
        let n_index = self.reserve(lock, &mut next, 0)?;
        self.commit_index(lock, next, self.free.clone(), n_index, Vec::new(), None)
    }

    /// A change that writes no data pages. `freed` are the pages of what it
    /// removes.
    pub(super) fn replace_index(
        &mut self,
        lock: &VaultLock,
        new_entries: Vec<IndexEntry>,
        new_tags: Tags,
        freed: Vec<u32>,
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        let mut next = self.next_index(new_entries, new_tags)?;
        let n_index = self.reserve(lock, &mut next, 0)?;
        self.commit_index(lock, next, self.free.clone(), n_index, freed, crash)
    }

    fn fresh_unused_id(&self, extra: &BTreeSet<EntryId>) -> Result<EntryId, ContainerError> {
        let mut id = vault::new_entry_id();
        let mut spins = 0u32;
        while self.index.by_id.contains_key(&id) || extra.contains(&id) {
            spins += 1;
            if spins > 32 {
                return Err(ContainerError::Damaged(
                    "could not allocate a unique file id",
                ));
            }
            id = vault::new_entry_id();
        }
        Ok(id)
    }
}

fn clean_name(name: &str) -> Result<String, ContainerError> {
    clean_entry_path(name).ok_or(ContainerError::InvalidInput("that name is not a safe path"))
}

fn check_unique_names(entries: &[IndexEntry]) -> Result<(), ContainerError> {
    let mut seen = BTreeSet::new();
    for e in entries {
        if !seen.insert(&e.name) {
            return Err(ContainerError::NameTaken(e.name.clone()));
        }
    }
    Ok(())
}
