//! Compaction / shrink for container vaults.
//!
//! Rewrites any live pages that sit past the target capacity bucket into
//! free slots toward the front (copy-on-write), encodes and writes a new
//! index, commits a new superblock with the smaller page count, and truncates
//! `vault.pxc` to the bucket boundary. Never shrinks below a bucket boundary
//! (privacy: sizes stay in coarse buckets).
//!
//! Crash safety:
//! - Crash before superblock: file length and old superblock are intact; all
//!   old pages were untouched because new writes went to previously free slots.
//! - Crash after superblock before truncate: new superblock is committed; all
//!   referenced pages are `< target_pages`; the file is longer than live
//!   capacity, which `Container::open` accepts and ignores as trailing bytes.
//! - After truncate: file is exactly at the bucket size.

use super::{
    Container, ContainerError, CrashAt, KIND_DATA, KIND_THUMB, LogicalIndex, MIN_PAGE_COUNT,
    bit_get, bit_set, capacity_buckets, capacity_pages_at_least, check_lock, encode_index,
    expected_file_len, format_byte_size, free_map_len, index_room, pages_for_bytes,
};
use crate::store::VaultLock;
use crate::vault::ContainerParams;
use std::collections::{BTreeSet, VecDeque};

/// Summary of a proposed compaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionPlan {
    pub current_pages: u32,
    pub proposed_pages: u32,
    pub page_size: u32,
    pub freed_bytes: u64,
}

impl CompactionPlan {
    pub fn current_bytes(&self) -> u64 {
        expected_file_len(self.page_size, self.current_pages)
    }

    pub fn proposed_bytes(&self) -> u64 {
        expected_file_len(self.page_size, self.proposed_pages)
    }
}

pub fn describe_compaction(plan: &CompactionPlan) -> String {
    format!(
        "this container can shrink from {} to {} ({} less disk space)",
        format_byte_size(plan.current_bytes()),
        format_byte_size(plan.proposed_bytes()),
        format_byte_size(plan.freed_bytes),
    )
}

impl Container {
    /// Smallest capacity bucket on the ladder that can hold all current
    /// entries and tags plus copy-on-write index headroom. Returns `None` if
    /// the container is already at or below that bucket.
    pub fn compaction_target_pages(&self) -> Result<Option<u32>, ContainerError> {
        let page_size = self.params.page_size;
        let mut n_data = 0u32;
        let mut n_thumb = 0u32;
        for e in &self.index.entries {
            n_data = n_data.saturating_add(e.pages.len() as u32);
            n_thumb = n_thumb.saturating_add(e.thumb_pages.len() as u32);
        }
        let total_content = n_data.saturating_add(n_thumb);

        let test_params = ContainerParams {
            vault_id: self.params.vault_id,
            page_size,
            page_count: MIN_PAGE_COUNT,
        };
        let blob = encode_index(
            &test_params,
            self.generation.saturating_add(1),
            &self.index.entries,
            &self.index.tags,
        )?;
        let n_index = pages_for_bytes(index_room(page_size) as u32, blob.len() as u64)?;
        let needed = total_content.saturating_add(n_index.saturating_mul(2));
        let proposed = capacity_pages_at_least(needed)?;
        if proposed < self.params.page_count {
            Ok(Some(proposed))
        } else {
            Ok(None)
        }
    }

    /// Plan for compacting this container: current and proposed page counts
    /// and how many bytes of disk space would be freed. `None` if already compact.
    pub fn compaction_plan(&self) -> Result<Option<CompactionPlan>, ContainerError> {
        let Some(proposed) = self.compaction_target_pages()? else {
            return Ok(None);
        };
        let current_len = expected_file_len(self.params.page_size, self.params.page_count);
        let proposed_len = expected_file_len(self.params.page_size, proposed);
        Ok(Some(CompactionPlan {
            current_pages: self.params.page_count,
            proposed_pages: proposed,
            page_size: self.params.page_size,
            freed_bytes: current_len.saturating_sub(proposed_len),
        }))
    }

    /// Compact the container to the smallest bucket that fits its content
    /// plus headroom. Returns `Ok(Some(plan))` on success, or `Ok(None)` if
    /// already as compact as possible.
    pub fn compact(&mut self, lock: &VaultLock) -> Result<Option<CompactionPlan>, ContainerError> {
        let Some(plan) = self.compaction_plan()? else {
            return Ok(None);
        };
        self.compact_to_inner(lock, plan.proposed_pages, None)?;
        Ok(Some(plan))
    }

    /// Compact to a specific target page count (snapped to a capacity bucket).
    pub fn compact_to(
        &mut self,
        lock: &VaultLock,
        target_pages: u32,
    ) -> Result<(), ContainerError> {
        self.compact_to_inner(lock, target_pages, None)
    }

    #[cfg(test)]
    pub(crate) fn compact_to_crashing(
        &mut self,
        lock: &VaultLock,
        target_pages: u32,
        crash: CrashAt,
    ) -> Result<(), ContainerError> {
        self.compact_to_inner(lock, target_pages, Some(crash))
    }

    fn compact_to_inner(
        &mut self,
        lock: &VaultLock,
        target_pages: u32,
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        check_lock(lock, &self.dir)?;
        self.ensure_can_commit()?;
        // A stream's pages are in no index yet, so relocation would not
        // move them and shrinking could cut them off.
        if self.has_open_streams() {
            return Err(ContainerError::InvalidInput(
                "a file is still being written into the vault; compact when it has finished",
            ));
        }

        if !capacity_buckets().contains(&target_pages) {
            return Err(ContainerError::InvalidInput(
                "target capacity is not on the bucket ladder",
            ));
        }
        if target_pages >= self.params.page_count {
            return Err(ContainerError::InvalidInput(
                "compaction target must be smaller than current capacity",
            ));
        }
        if target_pages < MIN_PAGE_COUNT {
            return Err(ContainerError::InvalidInput(
                "target capacity is below the minimum allowed",
            ));
        }

        let new_gen = self
            .generation
            .checked_add(1)
            .ok_or(ContainerError::InvalidInput(
                "this container has used every generation number",
            ))?;
        let mut new_params = self.params.clone();
        new_params.page_count = target_pages;

        let mut new_entries = self.index.entries.clone();

        // Pages in 0..target_pages that are currently occupied by live data or thumbnails:
        let mut used_in_target = BTreeSet::new();
        for e in &new_entries {
            for p in &e.pages {
                if p.index < target_pages {
                    used_in_target.insert(p.index);
                }
            }
            for p in &e.thumb_pages {
                if p.index < target_pages {
                    used_in_target.insert(p.index);
                }
            }
        }

        // Available free slots in 0..target_pages:
        // Must be currently free in self.free, not pinned, and not already used.
        let mut available_slots: VecDeque<u32> = (0..target_pages)
            .filter(|&p| {
                !used_in_target.contains(&p) && !self.pinned.contains(&p) && bit_get(&self.free, p)
            })
            .collect();

        // Check that target_pages has enough room for all pages that must be relocated
        // plus the new index.
        let mut pages_to_relocate = 0u32;
        for e in &new_entries {
            for p in &e.pages {
                if p.index >= target_pages {
                    pages_to_relocate = pages_to_relocate.saturating_add(1);
                }
            }
            for p in &e.thumb_pages {
                if p.index >= target_pages {
                    pages_to_relocate = pages_to_relocate.saturating_add(1);
                }
            }
        }

        let preview_blob = encode_index(&new_params, new_gen, &new_entries, &self.index.tags)?;
        let n_index = pages_for_bytes(
            index_room(new_params.page_size) as u32,
            preview_blob.len() as u64,
        )?;
        if (available_slots.len() as u32) < pages_to_relocate.saturating_add(n_index) {
            return Err(ContainerError::InvalidInput(
                "not enough free room in target capacity bucket",
            ));
        }

        let mut retired = Vec::new();

        // Relocate data and thumbnail pages that sit outside target_pages:
        for entry in &mut new_entries {
            for pref in &mut entry.pages {
                if pref.index >= target_pages {
                    let new_slot = available_slots.pop_front().ok_or(ContainerError::Full)?;
                    let (id, offset, data) = self.read_data_page(pref, KIND_DATA)?;
                    if id != entry.id {
                        return Err(ContainerError::Damaged("data page entry id mismatch"));
                    }
                    let new_ref =
                        self.write_data_page(KIND_DATA, new_slot, &entry.id, offset, &data)?;
                    retired.push(pref.index);
                    *pref = new_ref;
                }
            }
            for pref in &mut entry.thumb_pages {
                if pref.index >= target_pages {
                    let new_slot = available_slots.pop_front().ok_or(ContainerError::Full)?;
                    let (id, offset, data) = self.read_data_page(pref, KIND_THUMB)?;
                    if id != entry.id {
                        return Err(ContainerError::Damaged("thumb page entry id mismatch"));
                    }
                    let new_ref =
                        self.write_data_page(KIND_THUMB, new_slot, &entry.id, offset, &data)?;
                    retired.push(pref.index);
                    *pref = new_ref;
                }
            }
        }

        // Write new index pages:
        let blob = encode_index(&new_params, new_gen, &new_entries, &self.index.tags)?;
        let actual_index_count =
            pages_for_bytes(index_room(new_params.page_size) as u32, blob.len() as u64)? as usize;
        if available_slots.len() < actual_index_count {
            return Err(ContainerError::Full);
        }
        let mut index_slots = Vec::with_capacity(actual_index_count);
        for _ in 0..actual_index_count {
            let slot = available_slots.pop_front().ok_or(ContainerError::Full)?;
            index_slots.push(slot);
        }
        let new_index_pages = self.write_index_pages(&index_slots, &blob)?;
        retired.extend(self.index_pages.iter().map(|p| p.index));

        // Construct new_free map for target_pages:
        let mut new_free = vec![0xffu8; free_map_len(target_pages)];
        for i in target_pages..((free_map_len(target_pages) as u32) * 8) {
            bit_set(&mut new_free, i, false);
        }
        for e in &new_entries {
            for p in &e.pages {
                bit_set(&mut new_free, p.index, false);
            }
            for p in &e.thumb_pages {
                bit_set(&mut new_free, p.index, false);
            }
        }
        for p in &new_index_pages {
            bit_set(&mut new_free, p.index, false);
        }

        self.file.sync_all()?;

        let old_count = self.params.page_count;
        self.params.page_count = target_pages;

        let commit_res = self.commit(
            lock,
            LogicalIndex::new(self.index.version, new_entries, self.index.tags.clone()),
            new_index_pages,
            new_free,
            retired,
            if crash == Some(CrashAt::BeforeSuperblock) {
                Some(CrashAt::BeforeSuperblock)
            } else {
                None
            },
        );
        if let Err(e) = commit_res {
            self.params.page_count = old_count;
            return Err(e);
        }

        // Retired pages behind the new end need no protection: they are cut
        // off now, and a later grow may use their numbers.
        self.pinned.retain(|&p| p < target_pages);

        if crash == Some(CrashAt::AfterSuperblockBeforeTruncate) {
            return Err(ContainerError::SimulatedCrash);
        }

        self.cut_to_page_count()
    }

    /// Drops what lies behind the last page of the committed container.
    pub(super) fn cut_to_page_count(&mut self) -> Result<(), ContainerError> {
        self.check_file()?;
        let new_len = expected_file_len(self.params.page_size, self.params.page_count);
        self.file.set_len(new_len)?;
        self.file.sync_all()?;
        Ok(())
    }
}
