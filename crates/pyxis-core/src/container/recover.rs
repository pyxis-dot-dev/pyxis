//! Integrity check and salvage for experimental container vaults.
//!
//! A check authenticates the header, both superblock slots, the encrypted
//! index and every page the index still points at, and reports each entry
//! by its decrypted name (names stay in memory; they are not written to
//! disk). Salvage writes a *new* container with every entry that still
//! authenticates fully, plus folders, tags and thumbnails that can be
//! read. The source file is never modified. If the newest superblock or
//! its index cannot be used, the older authenticated generation is used
//! when it is still readable.
//!
//! Partially readable files are listed and, if requested, copied only as
//! far as a contiguous authenticated prefix (every included page must
//! check out). Unauthenticated bytes are never returned or written.
//! Plaintext never touches the disk: the destination is a new container
//! written under a temporary folder name and renamed into place.
//!
//! If the source has an unfinished container rekey, check and salvage first
//! finish or undo that rekey under the held lock, then inspect the live pair.

use super::{
    CONTAINER_FILE, Container, ContainerError, ContainerParams, EntryKind, HEADER_FILE, IndexEntry,
    KIND_DATA, KIND_INDEX, KIND_THUMB, LogicalIndex, PageRef, SuperParsed, SuperblockHealth,
    check_lock, create_inner, data_offset, data_room, decode_index, expected_file_len, index_room,
    open_page, pages_for_bytes, read_at,
};
use crate::store::{self, VaultLock};
use crate::vault::{EntryId, VaultKey};
use crate::{KdfParams, container::capacity_buckets};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// One superblock slot as a check found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotStatus {
    pub authentic: bool,
    pub generation: Option<u64>,
    pub reason: Option<&'static str>,
}

/// An entry whose data (and, for a folder, the index record) all checked out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthyEntry {
    pub id: EntryId,
    pub name: String,
    pub kind: EntryKind,
    pub size: u64,
    pub thumbnail_ok: bool,
}

/// An entry that could not be recovered in full.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryIssue {
    pub id: Option<EntryId>,
    pub name: Option<String>,
    pub kind: Option<EntryKind>,
    pub size: Option<u64>,
    pub reason: &'static str,
}

/// A file whose first pages authenticated but a later page did not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialEntry {
    pub id: EntryId,
    pub name: String,
    pub original_size: u64,
    pub authentic_bytes: u64,
    pub authentic_pages: u32,
    pub total_pages: u32,
    pub reason: &'static str,
}

/// Result of authenticating a container without changing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReport {
    pub header_ok: bool,
    pub slots: [SlotStatus; 2],
    pub health: Option<SuperblockHealth>,
    pub generation: Option<u64>,
    /// True when the live index came from the older of two readable roots
    /// because the newer root's pages did not authenticate.
    pub used_older_generation: bool,
    pub index_ok: bool,
    pub index_reason: Option<&'static str>,
    pub healthy: Vec<HealthyEntry>,
    pub damaged: Vec<EntryIssue>,
    pub partial: Vec<PartialEntry>,
}

impl CheckReport {
    /// True when both slots, the index, and every referenced page checked out.
    pub fn is_fully_ok(&self) -> bool {
        self.header_ok
            && self.slots[0].authentic
            && self.slots[1].authentic
            && self.health == Some(SuperblockHealth::Clean)
            && self.index_ok
            && !self.used_older_generation
            && self.damaged.is_empty()
            && self.partial.is_empty()
    }
}

/// Options for writing a recovered container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SalvageOptions {
    /// Copy a damaged file's authenticated prefix into the new container.
    /// Every included page must authenticate; a hole stops the prefix.
    pub include_partial: bool,
}

/// What [`Container::salvage`] wrote (or why an entry was skipped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SalvageReport {
    pub dest: PathBuf,
    pub used_older_generation: bool,
    pub generation: Option<u64>,
    pub recovered: Vec<HealthyEntry>,
    pub partial_recovered: Vec<PartialEntry>,
    pub lost: Vec<EntryIssue>,
    pub partial_skipped: Vec<PartialEntry>,
}

/// Inspect a container that may or may not open as a session. The source
/// is never written.
pub fn check(
    dir: &Path,
    key: VaultKey,
    lock: &VaultLock,
    progress: &mut dyn FnMut(u32, u32),
    should_stop: &dyn Fn() -> bool,
) -> Result<CheckReport, ContainerError> {
    finish_pending_rekey(dir, lock)?;
    let mut inspector = Inspector::open(dir, key, lock)?;
    inspector.check(progress, should_stop)
}

/// Copy every fully authenticated entry into a new container at `dest`.
/// `dest` must not already exist as a vault. The source is never written.
/// The new container uses `password` (the same password as the source is
/// fine) and a fresh master key and vault id.
#[allow(clippy::too_many_arguments)]
pub fn salvage(
    dir: &Path,
    key: VaultKey,
    lock: &VaultLock,
    dest: &Path,
    password: &[u8],
    options: SalvageOptions,
    progress: &mut dyn FnMut(u32, u32),
    should_stop: &dyn Fn() -> bool,
) -> Result<SalvageReport, ContainerError> {
    finish_pending_rekey(dir, lock)?;
    let mut inspector = Inspector::open(dir, key, lock)?;
    inspector.salvage(dest, password, options, progress, should_stop)
}

/// If a container rekey crashed mid-way, finish or undo it under the
/// already-held lock so check/salvage inspect a consistent live pair.
fn finish_pending_rekey(dir: &Path, lock: &VaultLock) -> Result<(), ContainerError> {
    if !crate::container::needs_recover(dir) {
        return Ok(());
    }
    crate::container::rekey::recover(dir, lock)?;
    Ok(())
}

impl Container {
    /// Authenticate this open container's header, both superblock slots,
    /// index and every referenced page. Does not write.
    pub fn check(
        &mut self,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<CheckReport, ContainerError> {
        let mut inspector = Inspector::from_open(self)?;
        inspector.check(progress, should_stop)
    }

    /// Write a new container at `dest` with every fully authenticated
    /// entry from this (possibly degraded) container. The source is not
    /// modified.
    pub fn salvage(
        &mut self,
        dest: &Path,
        password: &[u8],
        options: SalvageOptions,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<SalvageReport, ContainerError> {
        let mut inspector = Inspector::from_open(self)?;
        inspector.salvage(dest, password, options, progress, should_stop)
    }
}

struct Inspector {
    file: File,
    key: VaultKey,
    /// Create-time header parameters (page_count may be smaller than live).
    header_params: ContainerParams,
    algorithm: crate::vault::Algorithm,
    kdf: KdfParams,
}

enum LoadedRoot {
    None,
    Usable {
        parsed: SuperParsed,
        index: Box<LogicalIndex>,
        used_older: bool,
        health: SuperblockHealth,
    },
}

impl Inspector {
    fn open(dir: &Path, key: VaultKey, lock: &VaultLock) -> Result<Inspector, ContainerError> {
        check_lock(lock, dir)?;
        let header = store::read_header(dir)?;
        let params = header.container().clone();
        if key.algorithm() != header.algorithm {
            return Err(ContainerError::Damaged(
                "the key does not match this vault's algorithm",
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .write(false)
            .open(dir.join(CONTAINER_FILE))?;
        let kdf = header.kdf()?;
        Ok(Inspector {
            file,
            key,
            header_params: params,
            algorithm: header.algorithm,
            kdf,
        })
    }

    fn from_open(container: &Container) -> Result<Inspector, ContainerError> {
        let header = store::read_header(&container.dir)?;
        let params = header.container().clone();
        let file = OpenOptions::new()
            .read(true)
            .write(false)
            .open(container.dir.join(CONTAINER_FILE))?;
        let kdf = header.kdf()?;
        Ok(Inspector {
            file,
            key: container.key_ref_clone(),
            header_params: params,
            algorithm: header.algorithm,
            kdf,
        })
    }

    fn live_params(&self, page_count: u32) -> ContainerParams {
        let mut p = self.header_params.clone();
        p.page_count = page_count;
        p
    }

    fn inspect_slots(&mut self) -> [Result<SuperParsed, ContainerError>; 2] {
        let p = &self.header_params;
        let s0 = Container::try_open_slot(&mut self.file, &self.key, p, 0);
        let s1 = Container::try_open_slot(&mut self.file, &self.key, p, 1);
        [s0, s1]
    }

    fn slot_status(result: &Result<SuperParsed, ContainerError>) -> SlotStatus {
        match result {
            Ok(s) => SlotStatus {
                authentic: true,
                generation: Some(s.generation),
                reason: None,
            },
            Err(ContainerError::Damaged(why)) => SlotStatus {
                authentic: false,
                generation: None,
                reason: Some(*why),
            },
            Err(_) => SlotStatus {
                authentic: false,
                generation: None,
                reason: Some("this superblock slot could not be read"),
            },
        }
    }

    fn load_root(
        &mut self,
        slots: &[Result<SuperParsed, ContainerError>; 2],
    ) -> Result<LoadedRoot, ContainerError> {
        let newer_first = ordered_roots(slots);
        if newer_first.is_empty() {
            return Ok(LoadedRoot::None);
        }
        // Try the newest authentic root first; fall back to the older one
        // when its index and pages still authenticate.
        let mut last_index_err: Option<&'static str> = None;
        for (i, root) in newer_first.iter().enumerate() {
            let live = self.live_params(root.page_count);
            if self.file.metadata()?.len() < expected_file_len(live.page_size, live.page_count) {
                last_index_err = Some("container file is shorter than the reserved capacity");
                continue;
            }
            match self.load_index(&live, root) {
                Ok(index) => {
                    let used_older = i > 0;
                    let health = if used_older || slots[0].is_err() || slots[1].is_err() {
                        SuperblockHealth::Degraded
                    } else {
                        SuperblockHealth::Clean
                    };
                    return Ok(LoadedRoot::Usable {
                        parsed: (*root).clone(),
                        index: Box::new(index),
                        used_older,
                        health,
                    });
                }
                Err(ContainerError::Damaged(why)) => last_index_err = Some(why),
                Err(e) => return Err(e),
            }
        }
        let _ = last_index_err;
        Ok(LoadedRoot::None)
    }

    fn load_index(
        &mut self,
        params: &ContainerParams,
        root: &SuperParsed,
    ) -> Result<LogicalIndex, ContainerError> {
        if root.index_pages.is_empty() {
            return Ok(super::empty_index());
        }
        let blob = self.read_index_blob(params, &root.index_pages)?;
        decode_index(params, root.generation, &blob)
    }

    fn read_index_blob(
        &mut self,
        params: &ContainerParams,
        pages: &[PageRef],
    ) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
        let mut blob = Zeroizing::new(Vec::new());
        for (want_seq, pref) in pages.iter().enumerate() {
            let env = read_at(
                &self.file,
                data_offset(params.page_size, pref.index),
                params.page_size,
            )?;
            let plain = open_page(
                &self.key,
                params,
                KIND_INDEX,
                pref.index,
                &pref.instance,
                &env,
            )?;
            if plain.len() < 9 || plain[0] != KIND_INDEX {
                return Err(ContainerError::Damaged("index page has the wrong kind"));
            }
            // The length check above pins these fields; map_err keeps any
            // (unreachable) conversion failure an error, not a panic.
            let seq = u32::from_le_bytes(
                plain[1..5]
                    .try_into()
                    .map_err(|_| ContainerError::Damaged("index page is truncated"))?,
            ) as usize;
            if seq != want_seq {
                return Err(ContainerError::Damaged("index pages are out of order"));
            }
            let n = u32::from_le_bytes(
                plain[5..9]
                    .try_into()
                    .map_err(|_| ContainerError::Damaged("index page is truncated"))?,
            ) as usize;
            if 9 + n > plain.len() {
                return Err(ContainerError::Damaged("index page length is out of range"));
            }
            blob.extend_from_slice(&plain[9..9 + n]);
            if blob.len() > super::MAX_INDEX_BYTES {
                return Err(ContainerError::Damaged("index is larger than allowed"));
            }
        }
        Ok(blob)
    }

    fn read_data_page(
        &self,
        params: &ContainerParams,
        pref: &PageRef,
        kind: u8,
    ) -> Result<(EntryId, u64, Zeroizing<Vec<u8>>), ContainerError> {
        let env = read_at(
            &self.file,
            data_offset(params.page_size, pref.index),
            params.page_size,
        )?;
        let plain = open_page(&self.key, params, kind, pref.index, &pref.instance, &env)?;
        if plain.len() < 29 || plain[0] != kind {
            return Err(ContainerError::Damaged("data page has the wrong kind"));
        }
        // The length check above pins these fields; map_err keeps any
        // (unreachable) conversion failure an error, not a panic.
        let id: EntryId = plain[1..17]
            .try_into()
            .map_err(|_| ContainerError::Damaged("data page is truncated"))?;
        let offset = u64::from_le_bytes(
            plain[17..25]
                .try_into()
                .map_err(|_| ContainerError::Damaged("data page is truncated"))?,
        );
        let n = u32::from_le_bytes(
            plain[25..29]
                .try_into()
                .map_err(|_| ContainerError::Damaged("data page is truncated"))?,
        ) as usize;
        if 29 + n > plain.len() {
            return Err(ContainerError::Damaged("data page length is out of range"));
        }
        Ok((id, offset, Zeroizing::new(plain[29..29 + n].to_vec())))
    }

    fn check(
        &mut self,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<CheckReport, ContainerError> {
        let slots = self.inspect_slots();
        let slot_status = [Self::slot_status(&slots[0]), Self::slot_status(&slots[1])];
        let mut report = CheckReport {
            header_ok: true,
            slots: slot_status,
            health: None,
            generation: None,
            used_older_generation: false,
            index_ok: false,
            index_reason: None,
            healthy: Vec::new(),
            damaged: Vec::new(),
            partial: Vec::new(),
        };
        match self.load_root(&slots)? {
            LoadedRoot::None => {
                report.index_reason = Some(if slots[0].is_err() && slots[1].is_err() {
                    "neither superblock slot authenticated"
                } else {
                    "the index pages for the readable superblock did not authenticate"
                });
                progress(1, 1);
            }
            LoadedRoot::Usable {
                parsed,
                index,
                used_older,
                health,
            } => {
                report.health = Some(health);
                report.generation = Some(parsed.generation);
                report.used_older_generation = used_older;
                report.index_ok = true;
                let live = self.live_params(parsed.page_count);
                self.classify_entries(&live, &index, &mut report, progress, should_stop)?;
            }
        }
        Ok(report)
    }

    fn classify_entries(
        &mut self,
        params: &ContainerParams,
        index: &LogicalIndex,
        report: &mut CheckReport,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(), ContainerError> {
        let total = index.entries.len() as u32;
        for (i, entry) in index.entries.iter().enumerate() {
            if should_stop() {
                return Err(ContainerError::Cancelled);
            }
            progress(i as u32, total.max(1));
            match self.classify_one(params, entry) {
                Class::Healthy(h) => report.healthy.push(h),
                Class::Partial(p) => report.partial.push(p),
                Class::Damaged(d) => report.damaged.push(d),
            }
        }
        progress(total, total.max(1));
        Ok(())
    }

    fn classify_one(&mut self, params: &ContainerParams, entry: &IndexEntry) -> Class {
        if entry.kind == EntryKind::Folder {
            if !entry.pages.is_empty() || entry.size != 0 {
                return Class::Damaged(EntryIssue {
                    id: Some(entry.id),
                    name: Some(entry.name.clone()),
                    kind: Some(EntryKind::Folder),
                    size: Some(entry.size),
                    reason: "a folder record has data pages, which the format does not allow",
                });
            }
            return Class::Healthy(HealthyEntry {
                id: entry.id,
                name: entry.name.clone(),
                kind: EntryKind::Folder,
                size: 0,
                thumbnail_ok: false,
            });
        }
        let data = self.probe_file_pages(params, entry, KIND_DATA, entry.size, &entry.pages);
        let thumbnail_ok = if entry.thumb_pages.is_empty() {
            false
        } else {
            let thumb = self.probe_file_pages(
                params,
                entry,
                KIND_THUMB,
                u64::from(entry.thumb_size),
                &entry.thumb_pages,
            );
            thumb.ok
        };
        if data.ok {
            Class::Healthy(HealthyEntry {
                id: entry.id,
                name: entry.name.clone(),
                kind: EntryKind::File,
                size: entry.size,
                thumbnail_ok,
            })
        } else if data.authentic_bytes > 0 && data.prefix_pages > 0 {
            Class::Partial(PartialEntry {
                id: entry.id,
                name: entry.name.clone(),
                original_size: entry.size,
                authentic_bytes: data.authentic_bytes,
                authentic_pages: data.prefix_pages,
                total_pages: entry.pages.len() as u32,
                reason: data.reason,
            })
        } else {
            Class::Damaged(EntryIssue {
                id: Some(entry.id),
                name: Some(entry.name.clone()),
                kind: Some(EntryKind::File),
                size: Some(entry.size),
                reason: data.reason,
            })
        }
    }

    fn probe_file_pages(
        &mut self,
        params: &ContainerParams,
        entry: &IndexEntry,
        kind: u8,
        logical_size: u64,
        pages: &[PageRef],
    ) -> PageProbe {
        let room = data_room(params.page_size) as u64;
        if logical_size == 0 && pages.is_empty() {
            return PageProbe {
                ok: true,
                prefix_pages: 0,
                authentic_bytes: 0,
                reason: "ok",
            };
        }
        if room == 0 {
            return PageProbe {
                ok: false,
                prefix_pages: 0,
                authentic_bytes: 0,
                reason: "page size is too small",
            };
        }
        let expected_pages = match pages_for_bytes(room as u32, logical_size) {
            Ok(n) => n as usize,
            Err(_) => {
                return PageProbe {
                    ok: false,
                    prefix_pages: 0,
                    authentic_bytes: 0,
                    reason: "the stored length does not fit in the page list",
                };
            }
        };
        if pages.len() != expected_pages {
            return PageProbe {
                ok: false,
                prefix_pages: 0,
                authentic_bytes: 0,
                reason: "index page list does not match the file size",
            };
        }
        let mut prefix_pages = 0u32;
        let mut prefix_bytes = 0u64;
        let mut broken = false;
        let mut reason = "a data page failed its integrity check";
        for (i, pref) in pages.iter().enumerate() {
            if broken {
                // Still try later pages so a check can mention a hole, but
                // the recoverable prefix stops at the first failure.
                let _ = self.read_data_page(params, pref, kind);
                continue;
            }
            match self.read_data_page(params, pref, kind) {
                Ok((id, offset, chunk)) => {
                    if id != entry.id {
                        broken = true;
                        reason = "a data page belongs to another file";
                        continue;
                    }
                    if offset != i as u64 * room {
                        broken = true;
                        reason = "a data page offset does not match its position";
                        continue;
                    }
                    let remain = logical_size.saturating_sub(prefix_bytes);
                    if chunk.len() as u64 > remain {
                        broken = true;
                        reason = "a data page is longer than the remaining file length";
                        continue;
                    }
                    if i + 1 < pages.len() && chunk.len() as u64 != room {
                        broken = true;
                        reason = "a data page in the middle of the file is short";
                        continue;
                    }
                    prefix_pages += 1;
                    prefix_bytes += chunk.len() as u64;
                }
                Err(_) => {
                    broken = true;
                    reason = "a data page failed its integrity check";
                }
            }
        }
        if !broken && prefix_bytes == logical_size {
            PageProbe {
                ok: true,
                prefix_pages,
                authentic_bytes: prefix_bytes,
                reason: "ok",
            }
        } else {
            if !broken && prefix_bytes != logical_size {
                reason = "authenticated pages did not add up to the stored length";
            }
            PageProbe {
                ok: false,
                prefix_pages,
                authentic_bytes: prefix_bytes,
                reason,
            }
        }
    }

    fn salvage(
        &mut self,
        dest: &Path,
        password: &[u8],
        options: SalvageOptions,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<SalvageReport, ContainerError> {
        refuse_existing_dest(dest)?;
        let mut report = self.check(&mut |_, _| {}, should_stop)?;
        if !report.index_ok {
            return Err(ContainerError::Damaged(
                report
                    .index_reason
                    .unwrap_or("the index could not be authenticated"),
            ));
        }
        let slots = self.inspect_slots();
        let LoadedRoot::Usable { parsed, index, .. } = self.load_root(&slots)? else {
            return Err(ContainerError::Damaged(
                "the index could not be authenticated",
            ));
        };
        let live = self.live_params(parsed.page_count);
        let plan = build_plan(&report, options);
        let dest_pages = dest_page_count(live.page_size, &plan, &index)?;
        let temp = temp_dest(dest)?;
        if temp.exists() {
            // A leftover from a cancelled or crashed earlier attempt.
            let _ = fs::remove_dir_all(&temp);
        }
        if should_stop() {
            return Err(ContainerError::Cancelled);
        }

        let create_progress = &mut |done: u32, total: u32| {
            // Create fills reserved pages first; map into the first half
            // of the overall bar so later copies still have room.
            progress(done, total.saturating_mul(2).max(1));
        };
        let created = create_inner(
            &temp,
            password,
            None,
            self.algorithm,
            self.kdf,
            live.page_size,
            dest_pages,
            false,
            create_progress,
            should_stop,
        );
        let (_header, _key, dest_lock, mut dest_c) = match created {
            Ok(v) => v,
            Err(e) => {
                cleanup_temp(&temp);
                return Err(e);
            }
        };
        dest_c.set_auto_grow(true);

        let copy_result = self.copy_plan(
            &live,
            &index,
            &plan,
            &mut dest_c,
            &dest_lock,
            &mut report,
            options,
            progress,
            should_stop,
        );
        // Release the destination before the rename so the lock file can
        // move with the folder. The source was opened read-only.
        drop(dest_c);
        drop(dest_lock);
        if let Err(e) = copy_result {
            cleanup_temp(&temp);
            return Err(e);
        }
        store::sync_dir(&temp);
        if should_stop() {
            cleanup_temp(&temp);
            return Err(ContainerError::Cancelled);
        }
        refuse_existing_dest(dest)?;
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(ContainerError::from)?;
        }
        if let Err(e) = fs::rename(&temp, dest) {
            // Leave the complete vault under the temporary name rather
            // than deleting a successful recovery.
            return Err(ContainerError::Io(io::Error::new(
                e.kind(),
                format!(
                    "the recovered vault was written to {} but could not be moved into place ({e})",
                    temp.display()
                ),
            )));
        }
        if let Some(parent) = dest.parent() {
            store::sync_dir(parent);
        }
        let (partial_recovered, partial_skipped) = split_partial(&report.partial, options);
        Ok(SalvageReport {
            dest: dest.to_path_buf(),
            used_older_generation: report.used_older_generation,
            generation: report.generation,
            recovered: report.healthy,
            partial_recovered,
            lost: report.damaged,
            partial_skipped,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn copy_plan(
        &mut self,
        params: &ContainerParams,
        index: &LogicalIndex,
        plan: &WorkPlan,
        dest: &mut Container,
        dest_lock: &VaultLock,
        report: &mut CheckReport,
        options: SalvageOptions,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(), ContainerError> {
        let total = (plan.folders.len() + plan.files.len() + plan.partials.len()) as u32;
        let mut done = 0u32;
        // Folders first so a later file path is not treated as creating
        // an implicit parent that then collides with mkdir.
        let mut folders = plan.folders.clone();
        folders.sort_by_key(|id| {
            index
                .entries
                .iter()
                .find(|e| e.id == *id)
                .map(|e| e.name.matches('/').count())
                .unwrap_or(0)
        });
        let mut id_map = std::collections::BTreeMap::new();
        for id in &folders {
            if should_stop() {
                return Err(ContainerError::Cancelled);
            }
            let entry = index
                .entries
                .iter()
                .find(|e| e.id == *id)
                .ok_or(ContainerError::Damaged("entry is missing from the index"))?;
            let new_id = dest.mkdir(dest_lock, &entry.name)?;
            id_map.insert(*id, new_id);
            done += 1;
            progress(done, total.max(1));
        }
        for id in &plan.files {
            if should_stop() {
                return Err(ContainerError::Cancelled);
            }
            let entry = index
                .entries
                .iter()
                .find(|e| e.id == *id)
                .ok_or(ContainerError::Damaged("entry is missing from the index"))?;
            let new_id = self.copy_file(params, entry, entry.size, dest, dest_lock)?;
            if let Some(h) = report.healthy.iter().find(|h| h.id == *id)
                && h.thumbnail_ok
                && let Ok(Some(thumb)) = self.read_thumbnail(params, entry)
            {
                let _ = dest.set_thumbnail(dest_lock, &new_id, &thumb);
            }
            id_map.insert(*id, new_id);
            done += 1;
            progress(done, total.max(1));
        }
        if options.include_partial {
            for part in &plan.partials {
                if should_stop() {
                    return Err(ContainerError::Cancelled);
                }
                let entry = index
                    .entries
                    .iter()
                    .find(|e| e.id == part.id)
                    .ok_or(ContainerError::Damaged("entry is missing from the index"))?;
                let new_id =
                    self.copy_file(params, entry, part.authentic_bytes, dest, dest_lock)?;
                id_map.insert(part.id, new_id);
                done += 1;
                progress(done, total.max(1));
            }
        }
        // Tags for recovered ids (folders and files). Unknown ids are
        // dropped by prune.
        if !id_map.is_empty() {
            let tags = index.tags.clone();
            dest.update_tags(dest_lock, |dest_tags| {
                for (old, new) in &id_map {
                    for tag in tags.get(old) {
                        let _ = dest_tags.add(&[*new], tag);
                    }
                }
                Ok(())
            })?;
        }
        progress(total, total.max(1));
        Ok(())
    }

    fn copy_file(
        &mut self,
        params: &ContainerParams,
        entry: &IndexEntry,
        size: u64,
        dest: &mut Container,
        dest_lock: &VaultLock,
    ) -> Result<EntryId, ContainerError> {
        let mut reader = PageReader {
            inspector: self,
            params: params.clone(),
            entry_id: entry.id,
            pages: entry.pages.clone(),
            kind: KIND_DATA,
            size,
            page: 0,
            buf: Zeroizing::new(Vec::new()),
            buf_off: 0,
            delivered: 0,
        };
        dest.add_from_reader(dest_lock, &entry.name, size, &mut reader)
    }

    fn read_thumbnail(
        &mut self,
        params: &ContainerParams,
        entry: &IndexEntry,
    ) -> Result<Option<Vec<u8>>, ContainerError> {
        if entry.thumb_pages.is_empty() {
            return Ok(None);
        }
        let size = u64::from(entry.thumb_size);
        let room = data_room(params.page_size) as u64;
        let mut out = Vec::with_capacity(size as usize);
        for (i, pref) in entry.thumb_pages.iter().enumerate() {
            let (id, offset, chunk) = self.read_data_page(params, pref, KIND_THUMB)?;
            if id != entry.id || offset != i as u64 * room {
                return Err(ContainerError::Damaged(
                    "thumbnail page failed its integrity check",
                ));
            }
            out.extend_from_slice(&chunk);
        }
        out.truncate(size as usize);
        Ok(Some(out))
    }
}

enum Class {
    Healthy(HealthyEntry),
    Partial(PartialEntry),
    Damaged(EntryIssue),
}

struct PageProbe {
    ok: bool,
    prefix_pages: u32,
    authentic_bytes: u64,
    reason: &'static str,
}

struct WorkPlan {
    folders: Vec<EntryId>,
    files: Vec<EntryId>,
    partials: Vec<PartialEntry>,
}

fn build_plan(report: &CheckReport, options: SalvageOptions) -> WorkPlan {
    let mut folders = Vec::new();
    let mut files = Vec::new();
    for h in &report.healthy {
        match h.kind {
            EntryKind::Folder => folders.push(h.id),
            EntryKind::File => files.push(h.id),
        }
    }
    let partials = if options.include_partial {
        report.partial.clone()
    } else {
        Vec::new()
    };
    WorkPlan {
        folders,
        files,
        partials,
    }
}

fn dest_page_count(
    page_size: u32,
    plan: &WorkPlan,
    index: &LogicalIndex,
) -> Result<u32, ContainerError> {
    let room = data_room(page_size) as u32;
    let mut data = 0u32;
    let mut names_len = 0usize;
    let add_entry = |data: &mut u32, names_len: &mut usize, size: u64, thumb: u32, name: &str| {
        *data = data.saturating_add(pages_for_bytes(room, size).unwrap_or(0));
        if thumb > 0 {
            *data = data.saturating_add(pages_for_bytes(room, u64::from(thumb)).unwrap_or(0));
        }
        *names_len = names_len.saturating_add(name.len().saturating_add(64));
        Ok::<(), ContainerError>(())
    };
    for id in plan.folders.iter().chain(plan.files.iter()) {
        if let Some(e) = index.entries.iter().find(|e| e.id == *id) {
            add_entry(&mut data, &mut names_len, e.size, e.thumb_size, &e.name)?;
        }
    }
    for p in &plan.partials {
        if let Some(e) = index.entries.iter().find(|en| en.id == p.id) {
            add_entry(&mut data, &mut names_len, p.authentic_bytes, 0, &e.name)?;
        }
    }
    let index_bytes = (names_len.saturating_add(4096)) as u64;
    let n_index = pages_for_bytes(index_room(page_size) as u32, index_bytes.max(1))?;
    let needed = data
        .saturating_add(n_index.saturating_mul(2))
        .saturating_add(2)
        .max(super::RECOMMENDED_MIN_PAGE_COUNT);
    capacity_buckets()
        .iter()
        .copied()
        .find(|&b| b >= needed)
        .ok_or(ContainerError::Full)
}

fn split_partial(
    partial: &[PartialEntry],
    options: SalvageOptions,
) -> (Vec<PartialEntry>, Vec<PartialEntry>) {
    if options.include_partial {
        (partial.to_vec(), Vec::new())
    } else {
        (Vec::new(), partial.to_vec())
    }
}

fn ordered_roots(slots: &[Result<SuperParsed, ContainerError>; 2]) -> Vec<&SuperParsed> {
    let mut roots: Vec<&SuperParsed> = slots.iter().filter_map(|s| s.as_ref().ok()).collect();
    roots.sort_by_key(|s| std::cmp::Reverse(s.generation));
    roots.dedup_by_key(|s| s.generation);
    roots
}

fn refuse_existing_dest(dest: &Path) -> Result<(), ContainerError> {
    if dest.join(HEADER_FILE).exists() || dest.join(CONTAINER_FILE).exists() {
        return Err(ContainerError::AlreadyExists);
    }
    if dest.exists() && dest.is_file() {
        return Err(ContainerError::InvalidInput(
            "the recovery destination must be a new folder, not an existing file",
        ));
    }
    if dest.exists() && dest.is_dir() {
        let empty = fs::read_dir(dest)?
            .flatten()
            .all(|item| item.file_name() == store::LOCK_FILE);
        if !empty {
            return Err(ContainerError::InvalidInput(
                "the recovery destination is not empty; a recovered container is only written to a new or empty folder and never overwrites an existing vault",
            ));
        }
    }
    Ok(())
}

fn temp_dest(dest: &Path) -> Result<PathBuf, ContainerError> {
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or(ContainerError::InvalidInput(
            "the recovery destination needs a folder name",
        ))?;
    if name.starts_with('.') && name.ends_with(".pyxis-recover-tmp") {
        return Err(ContainerError::InvalidInput(
            "that destination name is reserved for an in-progress recovery",
        ));
    }
    let parent = dest.parent().filter(|p| !p.as_os_str().is_empty());
    let tmp_name = format!(".{name}.pyxis-recover-tmp");
    Ok(match parent {
        Some(p) => p.join(tmp_name),
        None => PathBuf::from(tmp_name),
    })
}

fn cleanup_temp(dir: &Path) {
    let _ = fs::remove_dir_all(dir);
}

/// Streams authenticated page plaintext from the source container. Stops
/// at `size` bytes (the full file, or an authenticated prefix).
struct PageReader<'a> {
    inspector: &'a mut Inspector,
    params: ContainerParams,
    entry_id: EntryId,
    pages: Vec<PageRef>,
    kind: u8,
    size: u64,
    page: usize,
    buf: Zeroizing<Vec<u8>>,
    buf_off: usize,
    delivered: u64,
}

impl PageReader<'_> {
    fn fill(&mut self) -> Result<(), ContainerError> {
        self.buf.clear();
        self.buf_off = 0;
        if self.delivered >= self.size {
            return Ok(());
        }
        if self.page >= self.pages.len() {
            return Err(ContainerError::Damaged(
                "file data ended before the authenticated length",
            ));
        }
        let room = data_room(self.params.page_size) as u64;
        let (id, offset, chunk) =
            self.inspector
                .read_data_page(&self.params, &self.pages[self.page], self.kind)?;
        if id != self.entry_id {
            return Err(ContainerError::Damaged("data page belongs to another file"));
        }
        if offset != self.page as u64 * room {
            return Err(ContainerError::Damaged(
                "data page offset does not match its position",
            ));
        }
        let remain = self.size - self.delivered;
        let take = chunk.len().min(remain as usize);
        self.buf.extend_from_slice(&chunk[..take]);
        self.page += 1;
        Ok(())
    }
}

impl Read for PageReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.delivered >= self.size {
            return Ok(0);
        }
        if self.buf_off >= self.buf.len() {
            self.fill().map_err(|e| io::Error::other(e.to_string()))?;
            if self.buf.is_empty() {
                return Ok(0);
            }
        }
        let n = (self.buf.len() - self.buf_off).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.buf_off..self.buf_off + n]);
        self.buf_off += n;
        self.delivered += n as u64;
        Ok(n)
    }
}

#[cfg(test)]
impl Container {
    pub(crate) fn test_data_offsets(&self, id: &EntryId) -> Vec<u64> {
        let e = self.lookup(id).expect("entry");
        e.pages
            .iter()
            .map(|p| data_offset(self.params.page_size, p.index))
            .collect()
    }

    pub(crate) fn test_index_offsets(&self) -> Vec<u64> {
        self.index_pages
            .iter()
            .map(|p| data_offset(self.params.page_size, p.index))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::SuperblockHealth;
    use crate::store;
    use crate::store::CONTAINER_FILE;
    use crate::vault::Algorithm;
    use std::collections::HashSet;
    use std::fs::{self, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const PW: &[u8] = b"testpass";
    const PAGE: u32 = 1024;
    const PAGES: u32 = 16;

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Scratch {
            static N: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "pyxis-recover-test-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Scratch(dir)
        }
        fn vault(&self) -> PathBuf {
            self.0.join("vault")
        }
        fn dest(&self) -> PathBuf {
            self.0.join("recovered")
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn create_at(dir: &Path) -> (store::VaultLock, Container) {
        let (_h, _k, lock, c) =
            Container::create_for_tests(dir, PW, Algorithm::XChaCha20Poly1305, PAGE, PAGES)
                .unwrap();
        (lock, c)
    }

    fn reopen(dir: &Path) -> (VaultKey, store::VaultLock, Container) {
        let (lock, header) = store::open_exclusive(dir).unwrap();
        let key = crate::vault::unlock(&header, PW).unwrap();
        let c = Container::open(dir, key.duplicate(), &lock).unwrap();
        (key, lock, c)
    }

    fn patch(path: &Path, offset: u64) {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        let mut buf = [0u8; 1];
        file.read_exact(&mut buf).unwrap();
        buf[0] ^= 0xff;
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&buf).unwrap();
    }

    fn pxc_bytes(dir: &Path) -> Vec<u8> {
        fs::read(dir.join(CONTAINER_FILE)).unwrap()
    }

    fn names(list: &[impl AsRef<str>]) -> HashSet<String> {
        list.iter().map(|s| s.as_ref().to_string()).collect()
    }

    fn healthy_names(report: &CheckReport) -> HashSet<String> {
        report.healthy.iter().map(|e| e.name.clone()).collect()
    }

    #[test]
    fn check_reports_a_healthy_container_as_fully_ok() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, mut c) = create_at(&vault);
        c.add(&lock, "ok.txt", b"hello").unwrap();
        c.mkdir(&lock, "Album").unwrap();
        let report = c.check(&mut |_, _| {}, &|| false).unwrap();
        assert!(report.is_fully_ok(), "{report:?}");
        assert_eq!(healthy_names(&report), names(&["ok.txt", "Album"]));
        assert!(report.damaged.is_empty());
        assert!(report.partial.is_empty());
    }

    #[test]
    fn check_and_salvage_isolate_a_corrupt_data_page() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, mut c) = create_at(&vault);
        c.mkdir(&lock, "Album").unwrap();
        c.add(&lock, "Album/good.txt", b"keep me").unwrap();
        let bad_id = c
            .add(&lock, "Album/bad.txt", b"this page will be damaged")
            .unwrap();
        c.update_tags(&lock, |tags| {
            tags.add(&[bad_id], "keep-tag").unwrap();
            // also tag the good file after we know its id
            Ok(())
        })
        .unwrap();
        let good_id = c
            .list()
            .into_iter()
            .find(|e| e.name == "Album/good.txt")
            .unwrap()
            .id;
        c.update_tags(&lock, |tags| tags.add(&[good_id], "holiday"))
            .unwrap();
        c.set_thumbnail(&lock, &good_id, b"\xff\xd8thumb").unwrap();
        let offsets = c.test_data_offsets(&bad_id);
        drop(c);
        drop(lock);
        patch(&vault.join(CONTAINER_FILE), offsets[0] + 50);
        let before = pxc_bytes(&vault);

        let (key, lock, mut c) = reopen(&vault);
        let report = c.check(&mut |_, _| {}, &|| false).unwrap();
        assert!(!report.is_fully_ok());
        assert_eq!(healthy_names(&report), names(&["Album", "Album/good.txt"]));
        assert_eq!(report.damaged.len(), 1);
        assert_eq!(report.damaged[0].name.as_deref(), Some("Album/bad.txt"));
        assert!(
            report.damaged[0].reason.contains("integrity"),
            "{:?}",
            report.damaged[0]
        );
        let good = report
            .healthy
            .iter()
            .find(|e| e.name == "Album/good.txt")
            .unwrap();
        assert!(good.thumbnail_ok);

        let dest = tmp.dest();
        let salvaged = c
            .salvage(
                &dest,
                PW,
                SalvageOptions::default(),
                &mut |_, _| {},
                &|| false,
            )
            .unwrap();
        assert_eq!(pxc_bytes(&vault), before, "source container was modified");
        assert_eq!(
            salvaged
                .recovered
                .iter()
                .map(|e| e.name.clone())
                .collect::<HashSet<_>>(),
            names(&["Album", "Album/good.txt"])
        );
        assert_eq!(salvaged.lost.len(), 1);
        assert_eq!(salvaged.lost[0].name.as_deref(), Some("Album/bad.txt"));
        drop(c);
        drop(lock);
        drop(key);

        let (_k, dlock, dest_c) = reopen(&dest);
        let listed: HashSet<_> = dest_c.list().into_iter().map(|e| e.name).collect();
        assert_eq!(listed, names(&["Album", "Album/good.txt"]));
        let dest_good = dest_c
            .list()
            .into_iter()
            .find(|e| e.name == "Album/good.txt")
            .unwrap();
        assert_eq!(*dest_c.read(&dest_good.id).unwrap(), b"keep me");
        assert_eq!(
            dest_c
                .thumbnail(&dest_good.id)
                .unwrap()
                .as_ref()
                .map(|v| v.as_slice()),
            Some(&b"\xff\xd8thumb"[..])
        );
        assert!(dest_c.tags().has(&dest_good.id, "holiday"));
        assert!(!dest_c.list().iter().any(|e| e.name == "Album/bad.txt"));
        drop(dest_c);
        drop(dlock);
    }

    #[test]
    fn salvage_uses_the_older_root_when_the_newest_superblock_is_corrupt() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, mut c) = create_at(&vault);
        c.add(&lock, "first.txt", b"generation two").unwrap();
        c.add(&lock, "second.txt", b"generation three").unwrap();
        // After two adds the newest root is slot 0 (create wrote both as
        // gen 1; first add wrote slot 1; second add wrote slot 0).
        drop(c);
        drop(lock);
        patch(&vault.join(CONTAINER_FILE), 50);

        let (_k, lock, mut c) = reopen(&vault);
        assert_eq!(c.health(), SuperblockHealth::Degraded);
        let report = c.check(&mut |_, _| {}, &|| false).unwrap();
        assert!(!report.slots[0].authentic);
        assert!(report.slots[1].authentic);
        assert_eq!(healthy_names(&report), names(&["first.txt"]));
        assert!(report.damaged.is_empty());

        let dest = tmp.dest();
        let salvaged = c
            .salvage(
                &dest,
                PW,
                SalvageOptions::default(),
                &mut |_, _| {},
                &|| false,
            )
            .unwrap();
        assert_eq!(
            salvaged
                .recovered
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            vec!["first.txt"]
        );
        drop(c);
        drop(lock);
        let (_k, dlock, dest_c) = reopen(&dest);
        let listed: HashSet<_> = dest_c.list().into_iter().map(|e| e.name).collect();
        assert_eq!(listed, names(&["first.txt"]));
        drop(dest_c);
        drop(dlock);
    }

    #[test]
    fn a_corrupt_older_superblock_still_recovers_the_live_generation() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, mut c) = create_at(&vault);
        c.add(&lock, "first.txt", b"one").unwrap();
        c.add(&lock, "second.txt", b"two").unwrap();
        drop(c);
        drop(lock);
        // Slot 1 holds the older generation after the second add.
        patch(&vault.join(CONTAINER_FILE), u64::from(PAGE) + 50);

        let (_k, lock, mut c) = reopen(&vault);
        assert_eq!(c.health(), SuperblockHealth::Degraded);
        let report = c.check(&mut |_, _| {}, &|| false).unwrap();
        assert!(!report.slots[1].authentic);
        assert!(report.slots[0].authentic);
        assert!(!report.used_older_generation);
        assert_eq!(healthy_names(&report), names(&["first.txt", "second.txt"]));

        let dest = tmp.dest();
        c.salvage(
            &dest,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap();
        drop(c);
        drop(lock);
        let (_k, dlock, dest_c) = reopen(&dest);
        let listed: HashSet<_> = dest_c.list().into_iter().map(|e| e.name).collect();
        assert_eq!(listed, names(&["first.txt", "second.txt"]));
        drop(dest_c);
        drop(dlock);
    }

    #[test]
    fn a_corrupt_newer_index_falls_back_to_the_older_generation() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, mut c) = create_at(&vault);
        c.add(&lock, "first.txt", b"kept").unwrap();
        c.add(&lock, "second.txt", b"only in the newer index")
            .unwrap();
        let index_pages = c.test_index_offsets();
        drop(c);
        drop(lock);
        assert!(!index_pages.is_empty());
        patch(&vault.join(CONTAINER_FILE), index_pages[0] + 50);

        let (_k, lock, mut c) = reopen(&vault);
        assert_eq!(c.health(), SuperblockHealth::Degraded);
        let report = c.check(&mut |_, _| {}, &|| false).unwrap();
        assert!(report.used_older_generation);
        assert!(report.index_ok);
        assert_eq!(healthy_names(&report), names(&["first.txt"]));

        let dest = tmp.dest();
        c.salvage(
            &dest,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap();
        drop(c);
        drop(lock);
        let (_k, dlock, dest_c) = reopen(&dest);
        let listed: HashSet<_> = dest_c.list().into_iter().map(|e| e.name).collect();
        assert_eq!(listed, names(&["first.txt"]));
        drop(dest_c);
        drop(dlock);
    }

    #[test]
    fn partial_files_are_reported_and_optionally_copied_as_an_authenticated_prefix() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, mut c) = create_at(&vault);
        // Three data pages at a 1 KiB page size (payload is 963 bytes).
        let body = vec![b'x'; 2000];
        let id = c.add(&lock, "big.bin", &body).unwrap();
        let offsets = c.test_data_offsets(&id);
        assert!(
            offsets.len() >= 3,
            "need a multi-page file, got {}",
            offsets.len()
        );
        drop(c);
        drop(lock);
        // Corrupt the second page so the first page is still a valid prefix.
        patch(&vault.join(CONTAINER_FILE), offsets[1] + 50);

        let (_k, lock, mut c) = reopen(&vault);
        let report = c.check(&mut |_, _| {}, &|| false).unwrap();
        assert!(report.healthy.is_empty());
        assert_eq!(report.partial.len(), 1);
        let part = &report.partial[0];
        assert_eq!(part.name, "big.bin");
        assert_eq!(part.original_size, 2000);
        assert!(part.authentic_bytes > 0 && part.authentic_bytes < 2000);
        assert_eq!(part.authentic_pages, 1);

        let skipped = tmp.0.join("skipped");
        let skipped_report = c
            .salvage(
                &skipped,
                PW,
                SalvageOptions {
                    include_partial: false,
                },
                &mut |_, _| {},
                &|| false,
            )
            .unwrap();
        assert!(skipped_report.recovered.is_empty());
        assert_eq!(skipped_report.partial_skipped.len(), 1);
        drop(c);
        drop(lock);
        let (_k, dlock, skipped_c) = reopen(&skipped);
        assert!(skipped_c.list().is_empty());
        drop(skipped_c);
        drop(dlock);

        let (_k, lock, mut c) = reopen(&vault);
        let dest = tmp.dest();
        let included = c
            .salvage(
                &dest,
                PW,
                SalvageOptions {
                    include_partial: true,
                },
                &mut |_, _| {},
                &|| false,
            )
            .unwrap();
        assert_eq!(included.partial_recovered.len(), 1);
        drop(c);
        drop(lock);
        let (_k, dlock, dest_c) = reopen(&dest);
        let entry = dest_c.list().into_iter().next().unwrap();
        assert_eq!(entry.name, "big.bin");
        let got = dest_c.read(&entry.id).unwrap();
        assert_eq!(
            got.len() as u64,
            included.partial_recovered[0].authentic_bytes
        );
        assert_eq!(*got, body[..got.len()]);
        drop(dest_c);
        drop(dlock);
    }

    #[test]
    fn salvage_refuses_an_existing_vault_and_cancel_leaves_no_destination() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, mut c) = create_at(&vault);
        c.add(&lock, "a.txt", b"data").unwrap();
        let dest = tmp.dest();
        // A folder that already contains a vault must not be overwritten.
        let (_h, _k, _l, _c) =
            Container::create_for_tests(&dest, PW, Algorithm::XChaCha20Poly1305, PAGE, PAGES)
                .unwrap();
        let err = c
            .salvage(
                &dest,
                PW,
                SalvageOptions::default(),
                &mut |_, _| {},
                &|| false,
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                ContainerError::AlreadyExists | ContainerError::InvalidInput(_)
            ),
            "{err}"
        );

        let other = tmp.0.join("other");
        let err = c
            .salvage(
                &other,
                PW,
                SalvageOptions::default(),
                &mut |_, _| {},
                &|| true,
            )
            .unwrap_err();
        assert!(matches!(err, ContainerError::Cancelled), "{err}");
        assert!(!other.exists());
        assert!(
            !tmp.0.read_dir().unwrap().flatten().any(|e| e
                .file_name()
                .to_string_lossy()
                .contains("pyxis-recover-tmp")),
            "a cancelled recovery left a temporary folder"
        );
        drop(c);
        drop(lock);
    }

    #[test]
    fn check_reports_both_superblocks_unreadable_without_writing() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, c) = create_at(&vault);
        drop(c);
        drop(lock);
        patch(&vault.join(CONTAINER_FILE), 50);
        patch(&vault.join(CONTAINER_FILE), u64::from(PAGE) + 50);
        let (lock, header) = store::open_exclusive(&vault).unwrap();
        let key = crate::vault::unlock(&header, PW).unwrap();
        let report = check(&vault, key, &lock, &mut |_, _| {}, &|| false).unwrap();
        assert!(!report.slots[0].authentic);
        assert!(!report.slots[1].authentic);
        assert!(!report.index_ok);
        assert!(report.healthy.is_empty());
        drop(lock);
    }

    #[test]
    fn check_and_salvage_finish_an_interrupted_rekey_first() {
        use crate::container::{
            COMMIT_MARKER, OLD_CONTAINER, OLD_HEADER, PENDING_CONTAINER, PENDING_HEADER,
            needs_recover,
        };

        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (lock, mut c) = create_at(&vault);
        c.add(&lock, "keep.txt", b"payload").unwrap();
        drop(c);
        drop(lock);

        // Crash after commit, mid-install: live files already at *.old,
        // new files still at *.rekey. The password is unchanged.
        fs::copy(vault.join(HEADER_FILE), vault.join(PENDING_HEADER)).unwrap();
        fs::copy(vault.join(CONTAINER_FILE), vault.join(PENDING_CONTAINER)).unwrap();
        fs::write(vault.join(COMMIT_MARKER), b"").unwrap();
        let header_bytes = fs::read(vault.join(HEADER_FILE)).unwrap();
        fs::rename(vault.join(HEADER_FILE), vault.join(OLD_HEADER)).unwrap();
        fs::rename(vault.join(CONTAINER_FILE), vault.join(OLD_CONTAINER)).unwrap();
        assert!(needs_recover(&vault));
        assert!(!vault.join(HEADER_FILE).exists());

        // Take the lock without open_exclusive, which would recover first,
        // so check() itself has to finish the rekey.
        let lock = store::VaultLock::try_exclusive(&vault)
            .unwrap()
            .expect("lock");
        let header = crate::vault::Header::from_bytes(&header_bytes).unwrap();
        let key = crate::vault::unlock(&header, PW).unwrap();
        let report = check(&vault, key.duplicate(), &lock, &mut |_, _| {}, &|| false).unwrap();
        assert!(report.is_fully_ok(), "{report:?}");
        assert!(
            report.healthy.iter().any(|e| e.name == "keep.txt"),
            "{report:?}"
        );
        assert!(vault.join(HEADER_FILE).is_file());
        assert!(vault.join(CONTAINER_FILE).is_file());
        assert!(!needs_recover(&vault));

        let dest = tmp.dest();
        let salvaged = salvage(
            &vault,
            key,
            &lock,
            &dest,
            PW,
            SalvageOptions::default(),
            &mut |_, _| {},
            &|| false,
        )
        .unwrap();
        assert_eq!(salvaged.recovered.len(), 1);
        drop(lock);
        let (_k, dlock, dest_c) = reopen(&dest);
        let entry = dest_c
            .list()
            .into_iter()
            .find(|e| e.name == "keep.txt")
            .unwrap();
        assert_eq!(*dest_c.read(&entry.id).unwrap(), b"payload");
        drop(dest_c);
        drop(dlock);
    }

    #[test]
    fn check_and_salvage_aes_corrupt_thumb_middle_hole_and_truncated_file() {
        let tmp = Scratch::new();
        let vault = tmp.vault();
        let (_h, old_key, lock, mut c) =
            Container::create_for_tests(&vault, PW, Algorithm::Aes256Gcm, PAGE, 64).unwrap();
        let unit = crate::container::data_payload_bytes(PAGE) as usize;

        // 1) Healthy file whose thumbnail page will be corrupted.
        let thumb_id = c.add(&lock, "with_thumb.jpg", b"photo-bytes").unwrap();
        c.set_thumbnail(&lock, &thumb_id, b"\xFF\xD8\xFFthumb")
            .unwrap();

        // 2) 3-page file whose MIDDLE page (page 1 of 3) will be corrupted:
        //    salvage with include_partial must copy ONLY page 0 (never post-hole bytes).
        let multi: Vec<u8> = (0..(unit * 3)).map(|i| (i % 251) as u8).collect();
        let multi_id = c.add(&lock, "three_pages.bin", &multi).unwrap();
        let multi_offsets = c.test_data_offsets(&multi_id);
        assert_eq!(multi_offsets.len(), 3);

        // Find thumbnail page offset from container index.
        let thumb_page = c
            .index
            .entries
            .iter()
            .find(|e| e.id == thumb_id)
            .expect("thumb entry")
            .thumb_pages[0]
            .index;
        let thumb_offset = data_offset(PAGE, thumb_page);
        drop(c);
        drop(lock);

        patch(&vault.join(CONTAINER_FILE), thumb_offset + 50);
        patch(&vault.join(CONTAINER_FILE), multi_offsets[1] + 50);

        let (_k, lock, mut c) = reopen(&vault);
        let report = c.check(&mut |_, _| {}, &|| false).unwrap();
        assert!(!report.is_fully_ok());
        let thumb_entry = report
            .healthy
            .iter()
            .find(|e| e.name == "with_thumb.jpg")
            .expect("file itself is still healthy");
        assert!(!thumb_entry.thumbnail_ok);

        let partial = report
            .partial
            .iter()
            .find(|e| e.name == "three_pages.bin")
            .expect("middle-hole file reported as partial");
        assert_eq!(partial.authentic_bytes, unit as u64);

        let dest = tmp.dest();
        let salvaged = c
            .salvage(
                &dest,
                PW,
                SalvageOptions {
                    include_partial: true,
                },
                &mut |_, _| {},
                &|| false,
            )
            .unwrap();
        assert_eq!(salvaged.recovered.len(), 1);
        assert_eq!(salvaged.partial_recovered.len(), 1);
        drop(c);
        drop(lock);

        // Reopen salvaged AES vault: fresh master key (old key rejected), exact
        // healthy file without corrupt thumb, and strict authenticated prefix only.
        let (new_key, dlock, dest_c) = reopen(&dest);
        assert_eq!(new_key.algorithm(), Algorithm::Aes256Gcm);
        assert_ne!(new_key.master(), old_key.master());
        let ok_entry = dest_c
            .list()
            .into_iter()
            .find(|e| e.name == "with_thumb.jpg")
            .unwrap();
        assert_eq!(*dest_c.read(&ok_entry.id).unwrap(), b"photo-bytes");
        assert_eq!(dest_c.thumbnail(&ok_entry.id).unwrap(), None);
        let part_entry = dest_c
            .list()
            .into_iter()
            .find(|e| e.name == "three_pages.bin")
            .unwrap();
        assert_eq!(*dest_c.read(&part_entry.id).unwrap(), &multi[..unit]);
        drop(dest_c);
        assert!(Container::open(&dest, old_key, &dlock).is_err());
        drop(dlock);

        // Truncated vault.pxc is refused cleanly by check().
        let trunc_tmp = Scratch::new();
        let trunc_vault = trunc_tmp.vault();
        let (tlock, tc) = create_at(&trunc_vault);
        drop(tc);
        drop(tlock);
        let pxc = trunc_vault.join(CONTAINER_FILE);
        let f = OpenOptions::new().write(true).open(&pxc).unwrap();
        f.set_len(u64::from(PAGE) * 2).unwrap();
        drop(f);
        let (tlock, header) = store::open_exclusive(&trunc_vault).unwrap();
        let tkey = crate::vault::unlock(&header, PW).unwrap();
        let trunc_report = check(&trunc_vault, tkey, &tlock, &mut |_, _| {}, &|| false).unwrap();
        assert!(!trunc_report.is_fully_ok());
        assert!(!trunc_report.index_ok);
        assert!(trunc_report.index_reason.is_some_and(|r| !r.is_empty()));
    }
}
