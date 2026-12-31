//! Session backend for container vaults.
//!
//! This module is the app's only way to read or write that file: listing, import, export,
//! delete, image bytes, video ranges and encrypted thumbnails. Rename,
//! path-prefix move, copy, empty folders, tags, a header-only password
//! change, reserved-capacity growth, a crash-safe master-key rekey, an
//! integrity check and recovery into a new container go through the
//! container API. A degraded container is opened read-only.

use crate::errors::AppError;
use crate::synced::SyncStatus;
use crate::{AppService, Session, guard};
use hmac::{Hmac, Mac};
use pyxis_core::container::{
    self, CheckReport, CompactionPlan, Container, ContainerError, EntryDates, EntryKind,
    GrowthPlan, PartialEntry, SalvageReport, StreamId, SuperblockHealth, next_capacity_pages,
    reserved_file_len,
};
use pyxis_core::store;
use pyxis_core::vault::EntryId;
use serde::Serialize;
use sha2::Sha256;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use zeroize::Zeroizing;

/// One duplicate file entry returned by [`AppService::find_duplicates`].
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateEntry {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub kind: &'static str,
    pub tags: Vec<String>,
}

/// A set of 2+ entries in the vault with identical decrypted byte contents.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateGroup {
    pub size: u64,
    pub entries: Vec<DuplicateEntry>,
}

/// Summary of an in-vault content-hash duplicate scan.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateScanResult {
    pub groups: Vec<DuplicateGroup>,
    pub duplicate_files: u64,
    pub reclaimable_bytes: u64,
}

struct EphemeralMacWriter<'a> {
    mac: Hmac<Sha256>,
    /// Lock and Cancel.
    stop: &'a dyn Fn() -> bool,
    /// Called with how many bytes there are more.
    read: &'a mut dyn FnMut(u64),
}

impl Write for EphemeralMacWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if (self.stop)() {
            // Not `Interrupted`: `write_all` would try again, for ever.
            return Err(std::io::Error::other("stopped"));
        }
        self.mac.update(buf);
        (self.read)(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Files are compared this many bytes before the progress bar moves again.
const DUPLICATES_SHOWN_EVERY: u64 = 16 * 1024 * 1024;

/// Takes the progress bar away when it is dropped.
pub(crate) struct EndProgress<'a>(pub(crate) &'a AppService);

impl Drop for EndProgress<'_> {
    fn drop(&mut self) {
        self.0.emit_progress(String::new(), 0, 0);
    }
}

/// What the page may offer for this vault. Unsupported actions are
/// disabled in the UI and refused here if something calls them anyway.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VaultFeatures {
    pub rename: bool,
    pub move_copy: bool,
    pub folders: bool,
    pub tags: bool,
    pub rekey: bool,
    pub grow: bool,
    pub import: bool,
    pub delete: bool,
    pub export: bool,
}

impl VaultFeatures {
    /// `synced`: the vault has the layout for a synced folder. It grows by
    /// itself, and can't get a new master key yet.
    fn of(read_only: bool, synced: bool) -> VaultFeatures {
        VaultFeatures {
            rename: !read_only,
            move_copy: !read_only,
            folders: !read_only,
            tags: !read_only,
            rekey: !read_only && !synced,
            grow: !read_only && !synced,
            import: !read_only,
            delete: !read_only,
            export: true,
        }
    }
}

/// Honest reserved-capacity figures for an open container. The remaining
/// free pages are reported as a count, not as an exact number of usable
/// bytes: some must stay free so the encrypted index can be rewritten.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CapacityStatus {
    pub page_size: u32,
    pub page_count: u32,
    pub reserved_bytes: u64,
    pub payload_per_page: u32,
    pub free_pages: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_page_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_reserved_bytes: Option<u64>,
}

/// Numbers the page needs to prompt before compacting a container.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CompactionPlanDto {
    pub current_pages: u32,
    pub proposed_pages: u32,
    pub current_bytes: u64,
    pub proposed_bytes: u64,
    pub freed_bytes: u64,
}

impl From<CompactionPlan> for CompactionPlanDto {
    fn from(p: CompactionPlan) -> Self {
        CompactionPlanDto {
            current_pages: p.current_pages,
            proposed_pages: p.proposed_pages,
            current_bytes: p.current_bytes(),
            proposed_bytes: p.proposed_bytes(),
            freed_bytes: p.freed_bytes,
        }
    }
}

impl Session {
    /// Drops the open `vault.pxc` handle. Needed before a rekey install
    /// so Windows can rename the live file.
    pub fn release_container(&self) {
        let _ = crate::rw_write(&self.container).take();
    }

    /// Opens `vault.pxc` again after [`release_container`](Self::release_container).
    pub(crate) fn reopen_container(&self, lock: &store::VaultLock) -> Result<(), AppError> {
        let container = self.with_key(|key| {
            Container::open(&self.dir, key.duplicate(), lock).map_err(AppError::of)
        })?;
        let mut open = crate::rw_write(&self.container);
        self.notes.vault_changes();
        self.protection.container_opened();
        *open = Some(container);
        Ok(())
    }

    pub fn container_health(&self) -> Option<SuperblockHealth> {
        self.with_container(|c| c.health())
    }

    /// Degraded containers are opened read-only until recovered into a new container.
    pub fn is_degraded(&self) -> bool {
        self.container_health() == Some(SuperblockHealth::Degraded)
    }

    /// A vault that was opened strictly read-only is too, and one in another
    /// app, unless files can be made there.
    pub fn is_read_only(&self) -> bool {
        self.force_read_only || self.is_view_only_remote() || self.is_degraded()
    }

    pub fn features(&self) -> VaultFeatures {
        VaultFeatures::of(self.is_read_only(), self.is_synced())
    }

    /// Bytes of a file in each of its pages.
    pub fn payload_per_page(&self) -> Option<u32> {
        self.with_container(|c| container::data_payload_bytes(c.page_size()))
    }

    /// `None` for a vault for a synced folder: it reserves nothing.
    pub fn capacity_status(&self) -> Option<CapacityStatus> {
        if self.is_synced() {
            return None;
        }
        self.with_container(|c| {
            let params = c.params().clone();
            let next =
                next_capacity_pages(params.page_count, params.page_count.saturating_add(1)).ok();
            CapacityStatus {
                page_size: params.page_size,
                page_count: params.page_count,
                reserved_bytes: reserved_file_len(params.page_size, params.page_count),
                payload_per_page: container::data_payload_bytes(params.page_size),
                free_pages: c.free_pages(),
                next_page_count: next,
                next_reserved_bytes: next.map(|n| reserved_file_len(params.page_size, n)),
            }
        })
    }

    pub fn require_mutable(&self) -> Result<(), AppError> {
        if self.force_read_only || self.is_view_only_remote() {
            return Err(crate::remote::view_only());
        }
        if self.is_degraded() {
            Err(AppError::of(ContainerError::UncertainState))
        } else {
            Ok(())
        }
    }

    pub(crate) fn with_container<T>(&self, f: impl FnOnce(&Container) -> T) -> Option<T> {
        crate::rw_read(&self.container).as_ref().map(f)
    }

    pub(crate) fn with_container_res<T>(
        &self,
        f: impl FnOnce(&Container) -> Result<T, ContainerError>,
    ) -> Result<T, AppError> {
        self.with_container(f)
            .ok_or_else(|| AppError::from("The vault's container is not open."))?
            .map_err(|e| self.read_error(e))
    }

    fn with_container_mut<T>(&self, f: impl FnOnce(&mut Container) -> T) -> Option<T> {
        let mut container = crate::rw_write(&self.container);
        // While nobody can read: what a search has kept may be old after this.
        self.notes.vault_changes();
        container.as_mut().map(f)
    }

    pub(crate) fn with_container_mut_res<T>(
        &self,
        f: impl FnOnce(&mut Container) -> Result<T, ContainerError>,
    ) -> Result<T, AppError> {
        self.with_container_mut(f)
            .ok_or_else(|| AppError::from("The vault's container is not open."))?
            .map_err(|e| self.container_error(e))
    }

    pub(crate) fn with_held_lock<T>(
        &self,
        f: impl FnOnce(&store::VaultLock) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let held = crate::guard(&self.lock);
        let lock = held.as_ref().ok_or_else(AppError::locked)?;
        f(lock)
    }

    pub fn container_apply(
        &self,
        changes: container::ContainerChanges,
    ) -> Result<container::ContainerOutcome, AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| self.with_container_mut_res(|c| c.apply_changes(lock, changes)))
    }

    pub fn container_change_password(
        &self,
        old_password: &[u8],
        new_password: &[u8],
        new_kdf: Option<pyxis_core::KdfParams>,
    ) -> Result<pyxis_core::vault::Header, AppError> {
        let kf = self.current_keyfile_digest();
        self.container_change_password_with_keyfile(
            old_password,
            kf.as_deref(),
            new_password,
            kf.as_deref(),
            new_kdf,
        )
    }

    pub fn container_change_password_with_keyfile(
        &self,
        old_password: &[u8],
        old_keyfile_digest: Option<&[u8; 32]>,
        new_password: &[u8],
        new_keyfile_digest: Option<&[u8; 32]>,
        new_kdf: Option<pyxis_core::KdfParams>,
    ) -> Result<pyxis_core::vault::Header, AppError> {
        self.require_new_header()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| {
            self.with_container_mut_res(|c| {
                c.change_password_with_keyfile(
                    lock,
                    old_password,
                    old_keyfile_digest,
                    new_password,
                    new_keyfile_digest,
                    new_kdf,
                )
            })
        })
    }

    pub fn container_write_updated_header(
        &self,
        old_header: &pyxis_core::vault::Header,
        new_header: &pyxis_core::vault::Header,
    ) -> Result<(), AppError> {
        self.require_new_header()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| {
            self.with_container_res(|c| c.write_updated_header(lock, old_header, new_header))
        })
    }

    pub fn forget_media(&self, id: &EntryId) {
        guard(&self.thumbs).remove(id);
        guard(&self.video_problems).remove(id);
        guard(&self.pending_image_thumbs).remove(id);
    }

    pub(crate) fn forget_all_media(&self) {
        // `thumbs` goes first: whoever holds it may be about to add a preview
        // to the pending ones.
        guard(&self.thumbs).clear();
        guard(&self.pending_image_thumbs).clear();
        guard(&self.video_problems).clear();
    }

    /// Queue a freshly made image preview for a later batched write.
    /// Missing lock, a read-only container, or a closed session skip this.
    pub fn queue_container_image_thumb(
        &self,
        id: EntryId,
        image: std::sync::Arc<zeroize::Zeroizing<Vec<u8>>>,
    ) {
        if image.is_empty() || image.len() > pyxis_core::thumbs::THUMB_MAX_IMAGE {
            return;
        }
        if self.closed.load(Ordering::SeqCst) || self.is_read_only() || !self.keeps_preview(&id) {
            return;
        }
        if self.remote.is_none() && guard(&self.lock).is_none() {
            return;
        }
        guard(&self.pending_image_thumbs).insert(id, image);
    }

    pub fn has_pending_image_thumbs(&self) -> bool {
        !guard(&self.pending_image_thumbs).is_empty()
    }

    /// Write queued image previews in as few commits as will fit, without
    /// growing the container or prompting. Failures are skipped silently.
    pub fn persist_queued_image_thumbs(&self) {
        loop {
            if self.closed.load(Ordering::SeqCst) || self.is_read_only() {
                guard(&self.pending_image_thumbs).clear();
                return;
            }
            let batch: Vec<(EntryId, std::sync::Arc<zeroize::Zeroizing<Vec<u8>>>)> = {
                let mut queue = guard(&self.pending_image_thumbs);
                if queue.is_empty() {
                    return;
                }
                queue.drain().collect()
            };
            let slices: Vec<(EntryId, &[u8])> = batch
                .iter()
                .map(|(id, bytes)| (*id, bytes.as_slice()))
                .collect();
            let result = self.with_held_lock(|lock| {
                self.with_container_mut_res(|c| c.try_set_thumbnail_slices(lock, &slices))
            });
            if result.is_err() {
                return;
            }
        }
    }

    /// Everything in the vault but the trash.
    pub fn container_list(&self) -> Result<Vec<container::ListedEntry>, AppError> {
        self.with_container(|c| c.visible())
            .ok_or_else(|| AppError::from("The vault's container is not open."))
    }

    #[cfg(test)]
    pub(crate) fn container_generation(&self) -> u64 {
        self.with_container(|c| c.generation()).unwrap()
    }

    pub fn container_meta(&self, id: &EntryId) -> Result<(String, u64), AppError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_container_res(|c| c.meta(id))
    }

    /// The decrypted bytes, wiped when the caller is done (`Zeroizing`).
    pub fn container_read(&self, id: &EntryId) -> Result<Zeroizing<Vec<u8>>, AppError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        let bytes = self.with_container_res(|c| c.read(id))?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        Ok(bytes)
    }

    /// The decrypted byte range, wiped when the caller is done (`Zeroizing`).
    pub fn container_read_range(
        &self,
        id: &EntryId,
        start: u64,
        len: u64,
    ) -> Result<Zeroizing<Vec<u8>>, AppError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        let bytes = self.with_container_res(|c| c.read_range(id, start, len))?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        Ok(bytes)
    }

    pub fn container_export<W: Write>(
        &self,
        id: &EntryId,
        writer: &mut W,
    ) -> Result<(String, u64), AppError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        let (name, written) = self.with_container_res(|c| {
            let (name, _) = c.meta(id)?;
            let written = c.export(id, writer)?;
            Ok((name, written))
        })?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        Ok((name, written))
    }

    pub fn container_add_from_reader<R: Read>(
        &self,
        name: &str,
        size: u64,
        reader: &mut R,
    ) -> Result<EntryId, AppError> {
        self.container_add_with_dates(name, size, EntryDates::default(), reader)
    }

    pub fn container_add_with_dates<R: Read>(
        &self,
        name: &str,
        size: u64,
        dates: EntryDates,
        reader: &mut R,
    ) -> Result<EntryId, AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        let id = self.with_held_lock(|lock| {
            self.with_container_mut_res(|c| c.add_with_dates(lock, name, size, dates, reader))
        })?;
        self.was_added(id);
        Ok(id)
    }

    /// Starts streaming a new file of unknown length into the container
    /// (see [`Container::stream_begin`]). Each stream call takes the
    /// container lock only for itself, so the caller may read the container
    /// (for example the archive it is extracting) between pieces.
    pub fn container_stream_begin(
        &self,
        name: &str,
        replace: Option<&EntryId>,
    ) -> Result<StreamId, AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| {
            self.with_container_mut_res(|c| c.stream_begin(lock, name, replace))
        })
    }

    /// Appends to an open stream. On error the stream is already aborted.
    pub fn container_stream_write(&self, sid: StreamId, data: &[u8]) -> Result<(), AppError> {
        if self.closed.load(Ordering::SeqCst) {
            self.container_stream_abort(sid);
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| self.with_container_mut_res(|c| c.stream_write(lock, sid, data)))
    }

    /// Publishes an open stream as a file. On error the stream is already
    /// aborted and the vault is unchanged.
    pub fn container_stream_finish(&self, sid: StreamId) -> Result<EntryId, AppError> {
        if self.closed.load(Ordering::SeqCst) {
            self.container_stream_abort(sid);
            return Err(AppError::locked());
        }
        let id = self
            .with_held_lock(|lock| self.with_container_mut_res(|c| c.stream_finish(lock, sid)))?;
        self.was_added(id);
        Ok(id)
    }

    #[cfg(test)]
    pub(crate) fn container_has_open_streams(&self) -> bool {
        self.with_container(|c| c.has_open_streams())
            .unwrap_or(false)
    }

    #[cfg(test)]
    pub(crate) fn container_used_pages(&self) -> u32 {
        self.with_container(|c| c.page_count() - c.free_pages())
            .unwrap_or(0)
    }

    /// Drops an open stream, releasing its pages. Unknown ids, and a vault
    /// whose container is gone (locked), are a no-op.
    pub fn container_stream_abort(&self, sid: StreamId) {
        let _ = self.with_container_mut(|c| c.stream_abort(sid));
    }

    pub fn container_replace_content(&self, id: &EntryId, data: &[u8]) -> Result<(), AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| {
            self.with_container_mut_res(|c| c.replace_content(lock, id, data))
        })
    }

    /// Merges another copy into the vault ([`crate::merge`]).
    pub(crate) fn container_merge(
        &self,
        other: &container::OtherCopy,
        plan: &container::MergePlan,
        choices: &container::MergeChoices,
        progress: &mut dyn FnMut(u64, u64),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(), AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| {
            self.with_container_mut_res(|c| {
                c.merge(lock, other, plan, choices, progress, should_stop)
            })
        })?;
        // Contents changed under ids that stay the same.
        self.forget_all_media();
        Ok(())
    }

    pub fn container_entry_info(&self, id: &EntryId) -> Result<crate::EntryInfo, AppError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_container_res(|c| {
            let entry = c.entry(id)?;
            Ok(crate::EntryInfo::new(entry, c.tags()))
        })
    }

    pub fn container_add_batch(
        &self,
        source: &mut dyn pyxis_core::container::BatchAddSource,
    ) -> Result<pyxis_core::container::BatchAddOutcome, AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        let outcome =
            self.with_held_lock(|lock| self.with_container_mut_res(|c| c.add_batch(lock, source)))?;
        for status in &outcome.statuses {
            if let container::BatchAddStatus::Added(id) = status {
                self.was_added(*id);
            }
        }
        Ok(outcome)
    }

    pub fn container_delete(&self, id: &EntryId) -> Result<(), AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| self.with_container_mut_res(|c| c.delete(lock, id)))?;
        self.forget_media(id);
        Ok(())
    }

    /// The decrypted thumbnail bytes, wiped when the caller is done
    /// (`Zeroizing`).
    pub fn container_thumbnail(
        &self,
        id: &EntryId,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, AppError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        let bytes = self.with_container_res(|c| c.thumbnail(id))?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        Ok(bytes)
    }

    pub fn container_set_thumbnail(&self, id: &EntryId, image: &[u8]) -> Result<(), AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| {
            self.with_container_mut_res(|c| c.set_thumbnail(lock, id, image))
        })?;
        // The RAM cache must not keep the previous image after a successful
        // write, or after a failed write that may have left us unsure.
        self.forget_media(id);
        Ok(())
    }

    pub fn container_mkdir(&self, path: &str) -> Result<EntryId, AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| self.with_container_mut_res(|c| c.mkdir(lock, path)))
    }

    /// Grow the reserved file to `page_count` (snapped up to a bucket), or
    /// to the next bucket when `None`. The same writes work on Android
    /// (vaults live in app-private storage as regular files).
    pub fn container_grow(&self, page_count: Option<u32>) -> Result<CapacityStatus, AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| {
            self.with_container_mut_res(|c| match page_count {
                Some(n) => c.grow_to(lock, n),
                None => c.grow(lock).map(|_| ()),
            })
        })?;
        self.capacity_status()
            .ok_or_else(|| AppError::from("Couldn't read this container's reserved capacity."))
    }

    /// Plan a compaction to the smallest bucket ladder that fits current entries.
    /// Returns `None` if the container is already as compact as possible.
    pub fn container_compaction_plan(&self) -> Result<Option<CompactionPlanDto>, AppError> {
        self.with_container_res(|c| {
            let plan = c.compaction_plan()?;
            Ok(plan.map(CompactionPlanDto::from))
        })
    }

    /// Compact the container to the smallest bucket that fits its contents,
    /// rewriting live pages toward the front and truncating trailing space.
    pub fn container_compact(&self) -> Result<Option<CompactionPlanDto>, AppError> {
        self.require_local()?;
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| {
            self.with_container_mut_res(|c| {
                let plan = c.compact(lock)?;
                Ok(plan.map(CompactionPlanDto::from))
            })
        })
    }

    /// The same for a vault for a synced folder.
    pub(crate) fn container_clean_up(
        &self,
        drop_unread: bool,
        progress: &mut dyn FnMut(u64, u64),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(), AppError> {
        self.require_local()?;
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| {
            self.with_container_mut_res(|c| {
                c.compact_packs(lock, drop_unread, progress, should_stop)
            })
        })
    }

    /// Where grow progress goes (auto-grow during an import, or Grow…).
    pub fn set_grow_progress(&self, f: Option<pyxis_core::container::GrowProgressFn>) {
        let _ = self.with_container_mut(|c| c.set_grow_progress(f));
    }

    pub fn set_auto_grow(&self, enabled: bool) {
        let _ = self.with_container_mut(|c| c.set_auto_grow(enabled));
    }

    pub fn auto_grow(&self) -> bool {
        self.with_container(|c| c.auto_grow()).unwrap_or(false)
    }

    pub fn growth_for_import(&self, sizes: &[u64]) -> Result<Option<GrowthPlan>, AppError> {
        self.with_container_res(|c| c.growth_needed_for_files(sizes))
    }

    #[cfg(test)]
    pub(crate) fn disable_auto_grow(&self) {
        self.set_auto_grow(false);
    }

    pub fn container_update_tags<T>(
        &self,
        f: impl FnOnce(&mut pyxis_core::tags::Tags) -> Result<T, pyxis_core::tags::TagError>,
    ) -> Result<T, AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| self.with_container_mut_res(|c| c.update_tags(lock, f)))
    }

    pub(crate) fn container_fill_in_dates(
        &self,
        found: &[(EntryId, EntryDates)],
    ) -> Result<usize, AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| self.with_container_mut_res(|c| c.fill_in_dates(lock, found)))
    }

    /// As [`Self::container_list`], with the tags of all files.
    pub fn with_list_and_tags<T>(
        &self,
        f: impl FnOnce(Vec<container::ListedEntry>, &pyxis_core::tags::Tags) -> T,
    ) -> Result<T, AppError> {
        self.with_container(|c| f(c.visible(), c.tags()))
            .ok_or_else(|| AppError::from("The vault's container is not open."))
    }

    pub fn container_check(
        &self,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<container::CheckReport, AppError> {
        self.require_local()?;
        self.with_container_mut_res(|c| c.check(progress, should_stop))
    }

    pub fn container_salvage(
        &self,
        dest: &Path,
        password: &[u8],
        include_partial: bool,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<container::SalvageReport, AppError> {
        self.require_local()?;
        self.with_container_mut_res(|c| {
            c.salvage(
                dest,
                password,
                container::SalvageOptions {
                    include_partial,
                    ..Default::default()
                },
                progress,
                should_stop,
            )
        })
    }
}

// ---- Integrity check and salvage ------------------------------------------

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SlotView {
    pub authentic: bool,
    pub generation: Option<u64>,
    pub reason: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct HealthyView {
    pub name: String,
    pub kind: &'static str,
    pub size: u64,
    pub thumbnail_ok: bool,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct IssueView {
    pub name: Option<String>,
    pub kind: Option<&'static str>,
    pub size: Option<u64>,
    pub reason: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PartialView {
    pub name: String,
    pub original_size: u64,
    pub authentic_bytes: u64,
    pub authentic_pages: u32,
    pub total_pages: u32,
    pub reason: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CheckView {
    pub header_ok: bool,
    /// Empty for a vault for a synced folder: it has none.
    pub slots: Vec<SlotView>,
    pub health: Option<&'static str>,
    pub generation: Option<u64>,
    pub used_older_generation: bool,
    pub index_ok: bool,
    pub index_reason: Option<String>,
    pub fully_ok: bool,
    pub healthy: Vec<HealthyView>,
    pub damaged: Vec<IssueView>,
    pub partial: Vec<PartialView>,
    /// Of a vault for a synced folder.
    pub sync: Option<SyncStatus>,
    /// Damaged pages that could be read with the repair data, so nothing in
    /// them is lost.
    pub repaired_pages: usize,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SalvageView {
    pub dest: String,
    pub used_older_generation: bool,
    pub generation: Option<u64>,
    pub recovered: Vec<HealthyView>,
    pub partial_recovered: Vec<PartialView>,
    pub lost: Vec<IssueView>,
    pub partial_skipped: Vec<PartialView>,
    /// What the source did not have in one state, if it is a vault for a
    /// synced folder. The new vault has nothing of the rest.
    pub sync: Option<SyncStatus>,
    /// The source needs a keyfile. The new vault does not.
    pub dropped_keyfile: bool,
}

fn kind_name(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Folder => "folder",
    }
}

fn health_name(h: SuperblockHealth) -> &'static str {
    match h {
        SuperblockHealth::Clean => "clean",
        SuperblockHealth::Degraded => "degraded",
    }
}

fn check_view(report: CheckReport) -> CheckView {
    let fully_ok = report.is_fully_ok();
    let slots = match &report.sync {
        Some(_) => &[],
        None => &report.slots[..],
    };
    CheckView {
        header_ok: report.header_ok,
        slots: (slots.iter())
            .map(|s| SlotView {
                authentic: s.authentic,
                generation: s.generation,
                reason: s.reason.map(str::to_string),
            })
            .collect(),
        health: report.health.map(health_name),
        generation: report.generation,
        used_older_generation: report.used_older_generation,
        index_ok: report.index_ok,
        index_reason: report.index_reason.map(str::to_string),
        fully_ok,
        healthy: report
            .healthy
            .iter()
            .map(|e| HealthyView {
                name: e.name.clone(),
                kind: kind_name(e.kind),
                size: e.size,
                thumbnail_ok: e.thumbnail_ok,
            })
            .collect(),
        damaged: report
            .damaged
            .iter()
            .map(|e| IssueView {
                name: e.name.clone(),
                kind: e.kind.map(kind_name),
                size: e.size,
                reason: e.reason.to_string(),
            })
            .collect(),
        partial: report.partial.iter().map(partial_view).collect(),
        sync: report.sync.as_ref().map(SyncStatus::from),
        repaired_pages: report.repaired_pages,
    }
}

fn partial_view(e: &PartialEntry) -> PartialView {
    PartialView {
        name: e.name.clone(),
        original_size: e.original_size,
        authentic_bytes: e.authentic_bytes,
        authentic_pages: e.authentic_pages,
        total_pages: e.total_pages,
        reason: e.reason.to_string(),
    }
}

fn salvage_view(report: SalvageReport, dropped_keyfile: bool) -> SalvageView {
    SalvageView {
        dest: report.dest.display().to_string(),
        used_older_generation: report.used_older_generation,
        generation: report.generation,
        recovered: report
            .recovered
            .iter()
            .map(|e| HealthyView {
                name: e.name.clone(),
                kind: kind_name(e.kind),
                size: e.size,
                thumbnail_ok: e.thumbnail_ok,
            })
            .collect(),
        partial_recovered: report.partial_recovered.iter().map(partial_view).collect(),
        lost: report
            .lost
            .iter()
            .map(|e| IssueView {
                name: e.name.clone(),
                kind: e.kind.map(kind_name),
                size: e.size,
                reason: e.reason.to_string(),
            })
            .collect(),
        partial_skipped: report.partial_skipped.iter().map(partial_view).collect(),
        sync: report.sync.as_ref().map(SyncStatus::from),
        dropped_keyfile,
    }
}

impl AppService {
    /// Authenticate the open container's header, both superblock copies, the
    /// index and every referenced page. Changes nothing.
    pub fn check_container(&self) -> Result<CheckView, AppError> {
        self.ensure_not_rekeying()?;
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let result = self.with_session(|session| {
            let mut progress = |done: u32, total: u32| {
                if !session.closed.load(Ordering::SeqCst) {
                    self.emit_progress_items(
                        format!("Checking… {done}/{total}"),
                        u64::from(done),
                        u64::from(total.max(1)),
                    );
                }
            };
            let stop = || cancel.load(Ordering::SeqCst) || session.closed.load(Ordering::SeqCst);
            let report = session.container_check(&mut progress, &stop)?;
            if session.closed.load(Ordering::SeqCst) {
                return Err(AppError::locked());
            }
            Ok(check_view(report))
        });
        // The last "Checking… n/n" update must not stay up as a progress bar.
        self.emit_progress(String::new(), 0, 0);
        result
    }

    /// Native "choose an empty folder" for a recovered container. Does not
    /// change the folder picked on the start screen.
    pub fn pick_recover_dest(&self) -> Result<Option<String>, AppError> {
        self.check_feature(crate::Feature::FolderPicker)?;
        self.ensure_not_rekeying()?;
        let Some(path) = self.providers.picker.pick_folder(None)? else {
            return Ok(None);
        };
        let kind = crate::classify(&path)?;
        if kind != "empty" {
            return Err(AppError::from(
                "Pick an empty folder for the recovered container. An existing vault is never overwritten.",
            ));
        }
        Ok(Some(path.display().to_string()))
    }

    /// Android: turn a new vault name and a "Where to keep it" choice
    /// (`app`, `default`, or `pick`, as for a new vault) into the path of
    /// the recovered vault. Creates the parent folder so the salvage can
    /// stage next to it. `None` when the folder picker was cancelled.
    pub fn recover_dest_from_name(
        &self,
        name: &str,
        place: Option<String>,
    ) -> Result<Option<String>, AppError> {
        let Some(app_root) = self.vaults_root()? else {
            return Err(AppError::from(
                "On a computer, pick an empty folder for the recovered container.",
            ));
        };
        let Some((root, in_app)) = self.new_vault_root(app_root, place)? else {
            return Ok(None);
        };
        self.new_vault_path(&root, in_app, name).map(Some)
    }

    /// The path of a new vault called `name` in `root`, which is made if it is
    /// not there. `in_app` if that is the app's own folder for vaults.
    pub(crate) fn new_vault_path(
        &self,
        root: &std::path::Path,
        in_app: bool,
        name: &str,
    ) -> Result<String, AppError> {
        let dir = crate::platform::vault_dir(root, name)?;
        if in_app {
            crate::Platform::CURRENT.check_vault_location(Some(root), &dir)?;
        } else {
            self.check_vault_location(&dir)?;
        }
        if std::fs::symlink_metadata(&dir).is_ok() {
            return Err(AppError::with(
                pyxis_core::problem::Problem::AlreadyExists,
                format!("There is already a folder called \"{name}\" there. Choose another name."),
            ));
        }
        std::fs::create_dir_all(root).map_err(AppError::of)?;
        Ok(dir.display().to_string())
    }

    /// Copy every fully authenticated entry into a new container at `dest`.
    /// The open (source) vault is not changed.
    pub fn recover_container(
        &self,
        dest: String,
        password: Zeroizing<String>,
        include_partial: bool,
    ) -> Result<SalvageView, AppError> {
        self.check_feature(crate::Feature::SaveVaults)?;
        self.ensure_not_rekeying()?;
        if !pyxis_core::new_password_ok(password.as_bytes()) {
            return Err(AppError::of(
                pyxis_core::vault::VaultError::PasswordTooShort,
            ));
        }
        let dest = PathBuf::from(dest);
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let result = self.with_session(|session| {
            if dest == session.dir {
                return Err(AppError::from(
                    "The recovery destination must be a different folder from this vault.",
                ));
            }
            let mut progress = |done: u32, total: u32| {
                if !session.closed.load(Ordering::SeqCst) {
                    self.emit_progress_items(
                        format!("Recovering… {done}/{total}"),
                        u64::from(done),
                        u64::from(total.max(1)),
                    );
                }
            };
            let stop = || cancel.load(Ordering::SeqCst) || session.closed.load(Ordering::SeqCst);
            let header = store::read_header(&session.dir).map_err(AppError::of)?;
            let report = session.container_salvage(
                &dest,
                password.as_bytes(),
                include_partial,
                &mut progress,
                &stop,
            )?;
            if session.closed.load(Ordering::SeqCst) {
                return Err(AppError::locked());
            }
            Ok(salvage_view(report, header.requires_keyfile()))
        });
        // The last "Recovering… n/n" update must not stay up as a progress bar.
        self.emit_progress(String::new(), 0, 0);
        let view = result?;
        self.remember_recovered_vault(&dest);
        Ok(view)
    }

    /// Lists a recovered vault on the start screen, as a new vault there would
    /// be.
    pub(crate) fn remember_recovered_vault(&self, dest: &std::path::Path) {
        if self.belongs_on_the_list(dest) && guard(&self.settings).remember_known(dest) {
            self.save_settings_now();
        }
    }

    /// Copy every fully authenticated entry from a (possibly read-only) source
    /// vault directory `source` into an **existing, empty** destination
    /// directory `dest`, staging all files inside `dest` and never writing
    /// outside `dest` or inside `source`.
    ///
    /// Unlike [`Self::recover_container`], this does not require an open
    /// session, does not take `.pyxis.lock` on `source`, does not use a folder
    /// picker, and never creates sibling temporary directories next to `dest`.
    /// It is designed for pyxisOS where `source` lives on a read-only mount
    /// (`/run/pyxis/mounts/<uuid>/<dir>`) and `dest` is an exposed empty vault
    /// directory (`/run/pyxis/vaults/<uuid>`).
    ///
    /// If `source` requires keyfile 2FA, stage its digest beforehand via
    /// [`Self::set_pending_keyfile_path`] (or keep an open session carrying the
    /// keyfile digest).
    ///
    /// The recovered container uses `dest_password` with a fresh master key and
    /// fresh vault id. **Not carried over:** any keyfile 2FA requirement, any
    /// Recovery Key slot (Header v3 Key Slot Type 2), and any pyxisOS
    /// TPM-sealed phrase files (`pyxisos-phrase/`).
    pub fn recover_container_into_dir(
        &self,
        source: String,
        dest: String,
        source_password: Zeroizing<String>,
        dest_password: Zeroizing<String>,
        include_partial: bool,
    ) -> Result<SalvageView, AppError> {
        self.check_feature(crate::Feature::SaveVaults)?;
        self.ensure_not_rekeying()?;
        if !pyxis_core::new_password_ok(dest_password.as_bytes()) {
            return Err(AppError::of(
                pyxis_core::vault::VaultError::PasswordTooShort,
            ));
        }
        let source = PathBuf::from(source);
        let dest = PathBuf::from(dest);
        self.check_vault_location(&source)?;
        self.check_vault_location(&dest)?;
        if dest == source {
            return Err(AppError::from(
                "The recovery destination must be a different folder from the source vault.",
            ));
        }
        // Fail fast on an invalid/non-empty destination before running Argon2id.
        let dest_meta = match std::fs::symlink_metadata(&dest) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(AppError::of(ContainerError::InvalidInput(
                    "the recovery destination directory does not exist",
                )));
            }
            Err(e) => return Err(AppError::of(e)),
        };
        if dest_meta.file_type().is_symlink() || !dest_meta.is_dir() {
            return Err(AppError::of(ContainerError::InvalidInput(
                "the recovery destination must be an existing directory",
            )));
        }
        if std::fs::symlink_metadata(dest.join(store::HEADER_FILE)).is_ok()
            || std::fs::symlink_metadata(dest.join(store::CONTAINER_FILE)).is_ok()
        {
            return Err(AppError::of(ContainerError::AlreadyExists));
        }
        for entry in std::fs::read_dir(&dest).map_err(AppError::of)? {
            let entry = entry.map_err(AppError::of)?;
            if entry.file_name() == store::LOCK_FILE {
                let lock_meta = std::fs::symlink_metadata(entry.path()).map_err(AppError::of)?;
                if lock_meta.file_type().is_symlink() || !lock_meta.file_type().is_file() {
                    return Err(AppError::of(ContainerError::InvalidInput(
                        "the recovery destination contains an invalid .pyxis.lock entry",
                    )));
                }
                continue;
            }
            return Err(AppError::of(ContainerError::InvalidInput(
                "the recovery destination is not empty; a recovered container is only written to an empty folder and never overwrites an existing vault",
            )));
        }

        let header = store::read_header(&source).map_err(AppError::of)?;
        self.check_layout(&header)?;
        if crate::Platform::CURRENT.checks_unlock_memory() {
            crate::platform::check_unlock_memory(
                header.kdf().map_err(AppError::of)?.mem_kib,
                pyxis_core::kdf::available_memory_kib(),
            )?;
        }
        let keyfile_digest = guard(&self.pending_keyfile)
            .clone()
            .map(|(_, d)| d)
            .or_else(|| {
                self.current_session()
                    .and_then(|s| s.current_keyfile_digest())
            });
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let key = pyxis_core::vault::unlock_with_keyfile(
            &header,
            source_password.as_bytes(),
            keyfile_digest.as_deref(),
        )
        .map_err(AppError::of)?;

        let mut progress = |done: u32, total: u32| {
            self.emit_progress_items(
                format!("Recovering… {done}/{total}"),
                u64::from(done),
                u64::from(total.max(1)),
            );
        };
        let stop = || cancel.load(Ordering::SeqCst);
        let report = container::salvage_into_empty_dir(
            &source,
            key,
            &dest,
            dest_password.as_bytes(),
            container::SalvageOptions {
                include_partial,
                ..Default::default()
            },
            &mut progress,
            &stop,
        );
        self.emit_progress(String::new(), 0, 0);
        let report = report.map_err(AppError::of)?;
        Ok(salvage_view(report, header.requires_keyfile()))
    }

    /// Scans the open vault for exact byte-for-byte duplicate files using a
    /// streaming ephemeral-keyed HMAC-SHA256 digest (O(1) RAM per file, zero
    /// plaintext on disk, fresh random key per scan wiped on return).
    pub fn find_duplicates(&self) -> Result<DuplicateScanResult, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }

        session.require_local()?;
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let _progress = EndProgress(self);

        let snapshot: Vec<(EntryId, String, u64, Vec<String>)> =
            session.with_list_and_tags(|entries, tags| {
                entries
                    .into_iter()
                    .filter(|e| e.kind == EntryKind::File && e.size > 0)
                    .map(|e| {
                        let entry_tags = tags.get(&e.id).to_vec();
                        (e.id, e.name, e.size, entry_tags)
                    })
                    .collect()
            })?;

        // Fast size pre-filter: files with unique sizes can never be duplicates.
        let mut by_size: HashMap<u64, Vec<(EntryId, String, Vec<String>)>> = HashMap::new();
        for (id, name, size, tags) in snapshot {
            by_size.entry(size).or_default().push((id, name, tags));
        }
        by_size.retain(|_, same| same.len() > 1);
        let total: u64 = (by_size.iter())
            .map(|(size, same)| size.saturating_mul(same.len() as u64))
            .fold(0, u64::saturating_add);

        let mut ephemeral_key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *ephemeral_key)
            .map_err(|_| AppError::from("Could not gather randomness for duplicate scan."))?;

        let label = || "Comparing files…".to_owned();
        let (mut done, mut shown) = (0u64, 0u64);
        self.emit_progress(label(), 0, total);
        let stop = || cancel.load(Ordering::SeqCst) || session.closed.load(Ordering::SeqCst);

        let mut groups: Vec<DuplicateGroup> = Vec::new();
        for (size, candidates) in by_size {
            let mut by_digest: HashMap<[u8; 32], Vec<DuplicateEntry>> = HashMap::new();
            for (id, name, tags) in candidates {
                let end = done.saturating_add(size);
                let mac = Hmac::<Sha256>::new_from_slice(&*ephemeral_key)
                    .map_err(|_| AppError::from("Could not initialize duplicate digest."))?;
                let mut read = |bytes: u64| {
                    done = done.saturating_add(bytes);
                    if done - shown >= DUPLICATES_SHOWN_EVERY {
                        shown = done;
                        self.emit_progress(label(), done, total);
                    }
                };
                let mut writer = EphemeralMacWriter {
                    mac,
                    stop: &stop,
                    read: &mut read,
                };
                let exported = session.container_export(&id, &mut writer);
                let mac = writer.mac;
                done = end;
                if session.closed.load(Ordering::SeqCst) {
                    return Err(AppError::locked());
                }
                if cancel.load(Ordering::SeqCst) {
                    return Err(AppError::kind(pyxis_core::problem::Problem::Cancelled));
                }
                // Skip unreadable/damaged entries rather than aborting the whole scan.
                if exported.is_err() {
                    continue;
                }
                let digest: [u8; 32] = mac.finalize().into_bytes().into();
                let kind = crate::media::kind_of(&name);
                by_digest.entry(digest).or_default().push(DuplicateEntry {
                    id: store::to_hex(&id),
                    name,
                    size,
                    kind,
                    tags,
                });
            }

            for mut entries in by_digest.into_values() {
                if entries.len() < 2 {
                    continue;
                }
                entries.sort_by_key(|a| a.name.to_lowercase());
                groups.push(DuplicateGroup { size, entries });
            }
        }

        groups.sort_by(|a, b| {
            let a_reclaim = a.size.saturating_mul((a.entries.len() - 1) as u64);
            let b_reclaim = b.size.saturating_mul((b.entries.len() - 1) as u64);
            b_reclaim.cmp(&a_reclaim).then_with(|| b.size.cmp(&a.size))
        });

        let mut duplicate_files = 0u64;
        let mut reclaimable_bytes = 0u64;
        for g in &groups {
            let extras = (g.entries.len() as u64).saturating_sub(1);
            duplicate_files = duplicate_files.saturating_add(extras);
            reclaimable_bytes = reclaimable_bytes.saturating_add(g.size.saturating_mul(extras));
        }

        Ok(DuplicateScanResult {
            groups,
            duplicate_files,
            reclaimable_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::ImportItem;
    use crate::importer::{self, After, Hooks};
    use crate::media;
    use pyxis_core::container::Container;
    use pyxis_core::store::{self, HEADER_FILE};
    use pyxis_core::vault::{self, Algorithm};
    use std::fs;
    use std::io::Cursor;
    use std::path::{Path, PathBuf};

    fn session_for(alg: Algorithm) -> (tempfile::TempDir, Session) {
        session_with_pages(alg, 16)
    }

    fn session_with_pages(alg: Algorithm, pages: u32) -> (tempfile::TempDir, Session) {
        let dir = tempfile::tempdir().unwrap();
        let (_header, key, lock, container) =
            Container::create_for_tests(dir.path(), b"testpass1", alg, 1024, pages).unwrap();
        let path = dir.path().to_path_buf();
        (dir, Session::new(path, key, lock, container))
    }

    fn flip_superblock_byte(dir: &Path) {
        let path = dir.join(store::CONTAINER_FILE);
        let mut bytes = fs::read(&path).unwrap();
        bytes[40] ^= 0xff;
        fs::write(&path, bytes).unwrap();
    }

    /// A session on a container whose active superblock copy is damaged:
    /// it opens from the backup copy, degraded (read-only).
    fn degraded_session() -> (tempfile::TempDir, Session) {
        let dir = tempfile::tempdir().unwrap();
        let (_header, _key, lock, container) =
            Container::create_for_tests(dir.path(), b"testpass1", Algorithm::DEFAULT, 1024, 16)
                .unwrap();
        drop(container);
        drop(lock);
        flip_superblock_byte(dir.path());
        let header = store::read_header(dir.path()).unwrap();
        let key = vault::unlock(&header, b"testpass1").unwrap();
        let lock = store::VaultLock::try_exclusive(dir.path())
            .unwrap()
            .unwrap();
        let opened = Container::open(dir.path(), key.duplicate(), &lock).unwrap();
        assert_eq!(opened.health(), SuperblockHealth::Degraded);
        let path = dir.path().to_path_buf();
        (dir, Session::new(path, key, lock, opened))
    }

    #[test]
    fn opens_with_every_feature_both_algorithms() {
        for alg in [Algorithm::XChaCha20Poly1305, Algorithm::Aes256Gcm] {
            let (dir, session) = session_for(alg);
            assert!(!session.is_read_only());
            assert!(dir.path().join(HEADER_FILE).is_file());
            assert!(dir.path().join(store::CONTAINER_FILE).is_file());
            assert!(session.features().export);
            assert!(session.features().rename);
            assert!(session.features().move_copy);
            assert!(session.features().folders);
            assert!(session.features().tags);
            assert!(session.features().rekey);
            assert!(session.features().grow);
            session.require_mutable().unwrap();
            let cap = session.capacity_status().unwrap();
            assert_eq!(cap.page_count, 16);
            assert_eq!(cap.reserved_bytes, reserved_file_len(1024, 16));
            assert_eq!(cap.free_pages, 16);
        }
    }

    #[test]
    fn add_list_read_export_delete_and_thumbs_both_algorithms() {
        for alg in [Algorithm::XChaCha20Poly1305, Algorithm::Aes256Gcm] {
            let (_dir, session) = session_for(alg);
            let photo = [0xFFu8, 0xD8, 0xFF, 0xD9]
                .iter()
                .copied()
                .chain(std::iter::repeat_n(7u8, 200))
                .collect::<Vec<_>>();
            let id = session
                .container_add_from_reader(
                    "pics/a.jpg",
                    photo.len() as u64,
                    &mut Cursor::new(&photo),
                )
                .unwrap();
            let listed = session.container_list().unwrap();
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].name, "pics/a.jpg");
            assert_eq!(listed[0].size, photo.len() as u64);
            let (name, size) = session.container_meta(&id).unwrap();
            assert_eq!((name.as_str(), size), ("pics/a.jpg", photo.len() as u64));
            assert_eq!(*session.container_read(&id).unwrap(), photo);
            assert_eq!(
                *session.container_read_range(&id, 2, 4).unwrap(),
                &photo[2..6]
            );
            let mut exported = Vec::new();
            let (exported_name, n) = session.container_export(&id, &mut exported).unwrap();
            assert_eq!(exported_name, "pics/a.jpg");
            assert_eq!(n, photo.len() as u64);
            assert_eq!(exported, photo);

            let thumb = b"\xFF\xD8fake-jpeg-thumb-bytes-for-test............";
            session.container_set_thumbnail(&id, thumb).unwrap();
            assert_eq!(
                session
                    .container_thumbnail(&id)
                    .unwrap()
                    .as_ref()
                    .map(|v| v.as_slice()),
                Some(thumb.as_slice())
            );

            session.container_delete(&id).unwrap();
            assert!(session.container_list().unwrap().is_empty());
        }
    }

    #[test]
    fn full_add_is_transactional() {
        let (_dir, session) = session_with_pages(Algorithm::DEFAULT, 8);
        session.disable_auto_grow();
        // Fill most of an 8-page vault, then a second add must be Full and
        // must not drop the first file.
        let room = container::data_payload_bytes(1024) as usize;
        let first = vec![9u8; room * 6];
        let first_id = session
            .container_add_from_reader("one.bin", first.len() as u64, &mut Cursor::new(&first))
            .unwrap();
        let err = session
            .container_add_from_reader("two.bin", room as u64, &mut Cursor::new(vec![1u8; room]))
            .unwrap_err();
        assert_eq!(err.code, "container-needs-growth", "{err:?}");
        assert!(err.growth.is_some(), "{err:?}");
        assert_eq!(session.capacity_status().unwrap().page_count, 8);
        assert_eq!(session.container_list().unwrap().len(), 1);
        assert_eq!(*session.container_read(&first_id).unwrap(), first);
    }

    #[test]
    fn grow_updates_capacity_and_is_refused_when_degraded() {
        let (_dir, session) = session_with_pages(Algorithm::DEFAULT, 8);
        assert!(session.features().grow);
        let before = session.capacity_status().unwrap();
        assert_eq!(before.page_count, 8);
        let after = session.container_grow(None).unwrap();
        assert_eq!(after.page_count, 10);
        assert_eq!(after.reserved_bytes, reserved_file_len(1024, 10));
        assert_eq!(session.capacity_status().unwrap().page_count, 10);
        assert_eq!(after.next_page_count, Some(12));

        let (_dir, session) = degraded_session();
        assert!(!session.features().grow);
        let err = session.container_grow(None).unwrap_err();
        assert_eq!(err.code, "damaged", "{err:?}");
    }

    #[test]
    fn compact_updates_capacity_and_is_refused_when_degraded() {
        let (_dir, session) = session_with_pages(Algorithm::DEFAULT, 16);
        let id = session
            .container_add_from_reader("tiny.bin", 4, &mut Cursor::new(b"data"))
            .unwrap();

        let plan = session.container_compaction_plan().unwrap().unwrap();
        assert_eq!(plan.current_pages, 16);
        assert_eq!(plan.proposed_pages, 8);
        assert!(plan.freed_bytes > 0);

        let compacted = session.container_compact().unwrap().unwrap();
        assert_eq!(compacted.proposed_pages, 8);
        assert_eq!(session.capacity_status().unwrap().page_count, 8);
        assert_eq!(*session.container_read(&id).unwrap(), b"data");

        assert!(session.container_compaction_plan().unwrap().is_none());
        assert!(session.container_compact().unwrap().is_none());

        let (_dir, session) = degraded_session();
        let err = session.container_compact().unwrap_err();
        assert_eq!(err.code, "damaged", "{err:?}");
    }

    #[test]
    fn degraded_is_read_only() {
        let (_dir, session) = degraded_session();
        assert!(session.is_read_only());
        assert!(!session.features().import);
        assert!(!session.features().rename);
        assert!(!session.features().move_copy);
        assert!(!session.features().folders);
        assert!(!session.features().tags);
        assert!(!session.features().grow);
        assert!(!session.features().rekey);
        assert!(session.features().export);
        let err = session
            .container_add_from_reader("x.jpg", 1, &mut Cursor::new([1u8]))
            .unwrap_err();
        assert_eq!(err.code, "damaged", "{err:?}");
        assert!(
            err.message.contains("superblock")
                || err.message.contains("refused")
                || err.message.contains("read-only")
                || err.message.contains("recovered"),
            "{err:?}"
        );
    }

    #[test]
    fn unknown_length_import_is_refused() {
        let (_dir, session) = session_for(Algorithm::DEFAULT);
        struct Boom;
        impl Hooks for Boom {
            fn open_origin(&mut self, _uri: &str) -> Result<std::fs::File, String> {
                panic!("must not open a file whose length is unknown");
            }
        }
        let items = [ImportItem {
            source: PathBuf::from("link-file-1"),
            name: "clip.mp4".into(),
            size: 0,
            size_known: false,
            opened: None,
            origin: Some("pyxis-link:mp4:s:https://example.invalid/x".into()),
            modified: None,
        }];
        let imported = importer::import_into_session(&session, &items, After::Keep, &mut Boom);
        assert_eq!(imported.added, 0);
        assert_eq!(imported.errors.len(), 1, "{:?}", imported.errors);
        assert!(
            imported.errors[0].contains("isn't known")
                || imported.errors[0].contains("not known")
                || imported.errors[0].contains("container"),
            "{:?}",
            imported.errors
        );
        assert!(session.container_list().unwrap().is_empty());
    }

    #[test]
    fn mkdir_and_tags_round_trip() {
        let (_dir, session) = session_for(Algorithm::DEFAULT);
        session.container_mkdir("Album").unwrap();
        let id = session
            .container_add_from_reader("Album/a.jpg", 3, &mut Cursor::new(b"img"))
            .unwrap();
        session
            .container_update_tags(|tags| tags.add(&[id], "beach"))
            .unwrap();
        let entry_tags = session
            .with_list_and_tags(|_, tags| tags.get(&id).to_vec())
            .unwrap();
        assert_eq!(entry_tags, vec!["beach".to_string()]);
        let listed = session.container_list().unwrap();
        assert!(
            listed
                .iter()
                .any(|e| e.name == "Album" && e.kind == container::EntryKind::Folder)
        );
        assert!(listed.iter().any(|e| e.name == "Album/a.jpg"));
    }

    #[test]
    fn delete_clears_media_caches() {
        let (_dir, session) = session_for(Algorithm::DEFAULT);
        let data = vec![3u8; 64];
        let id = session
            .container_add_from_reader("clip.mp4", data.len() as u64, &mut Cursor::new(&data))
            .unwrap();
        guard(&session.thumbs).insert(id, media::Thumb::new(b"cached".to_vec(), "image/jpeg"));
        guard(&session.video_problems).insert(id, "damaged");
        session.container_delete(&id).unwrap();
        assert!(guard(&session.thumbs).get(&id).is_none());
        assert!(guard(&session.video_problems).get(&id).is_none());
    }

    #[test]
    fn rename_and_copy_and_password_change() {
        let (_dir, session) = session_for(Algorithm::DEFAULT);
        let data = b"session-copy-bytes";
        let id = session
            .container_add_from_reader("a.txt", data.len() as u64, &mut Cursor::new(data))
            .unwrap();
        session
            .container_apply(container::ContainerChanges {
                renames: vec![(id, "b.txt".into())],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(session.container_meta(&id).unwrap().0, "b.txt");
        let outcome = session
            .container_apply(container::ContainerChanges {
                copies: vec![(id, "c.txt".into())],
                ..Default::default()
            })
            .unwrap();
        let copy_id = outcome.copied[0].1;
        session.container_delete(&id).unwrap();
        assert_eq!(*session.container_read(&copy_id).unwrap(), data);
        session
            .container_change_password(b"testpass1", b"newpass1", None)
            .unwrap();
        assert_eq!(*session.container_read(&copy_id).unwrap(), data);
        assert!(session.features().rename);
        assert!(session.features().move_copy);
    }

    #[test]
    fn concurrent_reads_succeed_in_parallel() {
        let (_dir, session) = session_for(Algorithm::DEFAULT);
        session.set_auto_grow(true);
        let session = std::sync::Arc::new(session);
        let mut ids = Vec::new();
        for i in 0..4u8 {
            let payload = vec![i.wrapping_add(10); 4096];
            let id = session
                .container_add_from_reader(
                    &format!("file_{i}.bin"),
                    payload.len() as u64,
                    &mut Cursor::new(&payload),
                )
                .unwrap();
            session.container_set_thumbnail(&id, &[i; 32]).unwrap();
            ids.push((id, payload, vec![i; 32]));
        }

        std::thread::scope(|scope| {
            for (id, want_data, want_thumb) in &ids {
                let s = session.clone();
                scope.spawn(move || {
                    for _ in 0..10 {
                        assert_eq!(&*s.container_read(id).unwrap(), want_data);
                        assert_eq!(
                            *s.container_read_range(id, 100, 500).unwrap(),
                            &want_data[100..600]
                        );
                        assert_eq!(
                            s.container_thumbnail(id)
                                .unwrap()
                                .as_ref()
                                .map(|v| v.as_slice()),
                            Some(want_thumb.as_slice())
                        );
                    }
                });
            }
        });
    }

    /// Stops the scan as soon as it shows how far it is.
    #[derive(Default)]
    struct StopsTheScan {
        svc: std::sync::OnceLock<std::sync::Weak<AppService>>,
        by_lock: bool,
        shown: std::sync::Mutex<Vec<String>>,
    }

    impl crate::EventSink for StopsTheScan {
        fn progress(&self, p: crate::Progress) {
            let is_running = !p.label.is_empty();
            crate::guard(&self.shown).push(p.label);
            let svc = self.svc.get().and_then(std::sync::Weak::upgrade).unwrap();
            match svc.current_session() {
                Some(session) if is_running && self.by_lock => {
                    session.closed.store(true, Ordering::SeqCst);
                }
                Some(_) if is_running => svc.operations.cancel(),
                _ => {}
            }
        }
    }

    #[test]
    fn cancel_and_lock_stop_the_search_for_duplicates() {
        for (by_lock, code) in [(false, "cancelled"), (true, "vault-locked")] {
            let dir = tempfile::tempdir().unwrap();
            let (_h, key, lock, container) = Container::create_for_tests(
                dir.path(),
                b"dup-test-pw",
                Algorithm::DEFAULT,
                4096,
                64,
            )
            .unwrap();
            let events = std::sync::Arc::new(StopsTheScan {
                by_lock,
                ..StopsTheScan::default()
            });
            let svc = AppService::new(crate::providers::HostProviders {
                events: events.clone(),
                ..crate::providers::HostProviders::default()
            });
            events.svc.set(std::sync::Arc::downgrade(&svc)).unwrap();
            let session = Session::new(dir.path().to_path_buf(), key, lock, container);
            for name in ["a", "b"] {
                session
                    .container_add_from_reader(name, 3000, &mut Cursor::new(&[1u8; 3000]))
                    .unwrap();
            }
            *crate::guard(&svc.session) = Some(std::sync::Arc::new(session));

            assert_eq!(svc.find_duplicates().unwrap_err().code, code);
            assert_eq!(*crate::guard(&events.shown), ["Comparing files…", ""]);
            assert!(!svc.operations.is_running());
        }
    }

    #[test]
    fn find_duplicates_groups_identical_files_and_ignores_same_size_different_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("cfg");
        let data = dir.path().join("data");
        let vault_dir = dir.path().join("vault");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&vault_dir).unwrap();
        let (_h, key, lock, container) =
            Container::create_for_tests(&vault_dir, b"dup-test-pw", Algorithm::DEFAULT, 4096, 64)
                .unwrap();
        let providers = crate::providers::HostProviders {
            paths: std::sync::Arc::new(crate::providers::StaticPathsProvider {
                config_dir: Some(cfg),
                data_dir: Some(data),
            }),
            ..crate::providers::HostProviders::default()
        };
        let svc = AppService::new(providers);
        let session = std::sync::Arc::new(Session::new(vault_dir, key, lock, container));
        *crate::guard(&svc.session) = Some(session.clone());

        let payload_a = vec![0x42u8; 3000];
        let payload_b = vec![0x99u8; 3000]; // same size as A, different content
        let payload_c = vec![0x11u8; 512];
        session
            .container_add_from_reader(
                "a.bin",
                payload_a.len() as u64,
                &mut Cursor::new(&payload_a),
            )
            .unwrap();
        session
            .container_add_from_reader(
                "copy/a_copy.bin",
                payload_a.len() as u64,
                &mut Cursor::new(&payload_a),
            )
            .unwrap();
        session
            .container_add_from_reader(
                "same_size_diff.bin",
                payload_b.len() as u64,
                &mut Cursor::new(&payload_b),
            )
            .unwrap();
        session
            .container_add_from_reader(
                "c1.txt",
                payload_c.len() as u64,
                &mut Cursor::new(&payload_c),
            )
            .unwrap();
        session
            .container_add_from_reader(
                "c2.txt",
                payload_c.len() as u64,
                &mut Cursor::new(&payload_c),
            )
            .unwrap();
        session
            .container_add_from_reader(
                "c3.txt",
                payload_c.len() as u64,
                &mut Cursor::new(&payload_c),
            )
            .unwrap();
        // Empty files should never be flagged as reclaimable duplicates.
        session
            .container_add_from_reader("e1.txt", 0, &mut Cursor::new(&[]))
            .unwrap();
        session
            .container_add_from_reader("e2.txt", 0, &mut Cursor::new(&[]))
            .unwrap();

        let res = svc.find_duplicates().unwrap();
        assert_eq!(res.groups.len(), 2);
        // Sorted by reclaimable bytes descending: 3000*1 = 3000 > 512*2 = 1024.
        assert_eq!(res.groups[0].size, 3000);
        assert_eq!(res.groups[0].entries.len(), 2);
        assert_eq!(res.groups[1].size, 512);
        assert_eq!(res.groups[1].entries.len(), 3);
        assert_eq!(res.duplicate_files, 3);
        assert_eq!(res.reclaimable_bytes, 3000 + 512 * 2);

        // Lock cuts off duplicate scanning immediately.
        let ending = svc.begin_end_session();
        ending.finish(&svc, crate::DrainOps::Yes);
        assert_eq!(svc.find_duplicates().unwrap_err().code, "vault-locked");
    }

    #[test]
    fn recover_container_into_dir_works_from_readonly_source_without_session() {
        use std::io::{Read, Seek, SeekFrom, Write};

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("ro-source");
        let vaults_parent = tmp.path().join("vaults-parent");
        let dest = vaults_parent.join("exposed");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dest).unwrap();

        let src_pw = "source-secret-pw";
        let dest_pw = "recovered-secret-pw";
        {
            let (_h, _k, lock, mut c) =
                Container::create_for_tests(&src, src_pw.as_bytes(), Algorithm::DEFAULT, 1024, 16)
                    .unwrap();
            let id = c.add(&lock, "kept.txt", b"hello-from-degraded").unwrap();
            c.set_thumbnail(&lock, &id, b"\xff\xd8thumb").unwrap();
            c.add(&lock, "newer.txt", b"lost-in-slot0").unwrap();
        }
        // Remove `.pyxis.lock` and corrupt slot 1 (newest superblock after 3
        // mutations: add -> slot 1, thumb -> slot 0, add -> slot 1) so `src`
        // is degraded and falls back to slot 0 (which holds `kept.txt`).
        let _ = std::fs::remove_file(src.join(store::LOCK_FILE));
        {
            let mut f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(src.join(store::CONTAINER_FILE))
                .unwrap();
            f.seek(SeekFrom::Start(1024 + 50)).unwrap();
            let mut b = [0u8; 1];
            f.read_exact(&mut b).unwrap();
            b[0] ^= 0xff;
            f.seek(SeekFrom::Start(1024 + 50)).unwrap();
            f.write_all(&b).unwrap();
        }

        // Make `src` and `dest`'s parent read-only on Unix.
        #[cfg(unix)]
        struct Guard(Vec<(PathBuf, u32)>);
        #[cfg(unix)]
        impl Drop for Guard {
            fn drop(&mut self) {
                use std::os::unix::fs::PermissionsExt;
                for (p, m) in self.0.iter().rev() {
                    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(*m));
                }
            }
        }
        #[cfg(unix)]
        let _guard = {
            use std::os::unix::fs::PermissionsExt;
            let entries = vec![
                (src.join(store::HEADER_FILE), 0o600),
                (src.join(store::CONTAINER_FILE), 0o600),
                (src.clone(), 0o700),
                (vaults_parent.clone(), 0o700),
            ];
            std::fs::set_permissions(
                src.join(store::HEADER_FILE),
                std::fs::Permissions::from_mode(0o444),
            )
            .unwrap();
            std::fs::set_permissions(
                src.join(store::CONTAINER_FILE),
                std::fs::Permissions::from_mode(0o444),
            )
            .unwrap();
            std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o555)).unwrap();
            std::fs::set_permissions(&vaults_parent, std::fs::Permissions::from_mode(0o555))
                .unwrap();
            Guard(entries)
        };

        // No open session, no folder picker.
        let svc = AppService::new(crate::HostProviders::default());
        assert!(svc.current_session().is_none());

        // Refuses wrong source password.
        assert!(
            svc.recover_container_into_dir(
                src.display().to_string(),
                dest.display().to_string(),
                Zeroizing::new("wrong-password".into()),
                Zeroizing::new(dest_pw.into()),
                false,
            )
            .is_err()
        );
        assert!(std::fs::read_dir(&dest).unwrap().next().is_none());

        // Refuses non-empty destination without running salvage.
        let non_empty = tmp.path().join("non-empty");
        std::fs::create_dir(&non_empty).unwrap();
        std::fs::write(non_empty.join("stray.txt"), b"x").unwrap();
        assert!(
            svc.recover_container_into_dir(
                src.display().to_string(),
                non_empty.display().to_string(),
                Zeroizing::new(src_pw.into()),
                Zeroizing::new(dest_pw.into()),
                false,
            )
            .is_err()
        );

        // Succeeds into the empty directory.
        let view = svc
            .recover_container_into_dir(
                src.display().to_string(),
                dest.display().to_string(),
                Zeroizing::new(src_pw.into()),
                Zeroizing::new(dest_pw.into()),
                false,
            )
            .unwrap();
        assert_eq!(view.recovered.len(), 1);
        assert_eq!(view.recovered[0].name, "kept.txt");
        assert!(!src.join(store::LOCK_FILE).exists());

        // Open the recovered vault via AppService and verify check passes cleanly.
        svc.set_pending_folder(dest.clone()).unwrap();
        svc.unlock(Zeroizing::new(dest_pw.into())).unwrap();
        let check = svc.check_container().unwrap();
        assert!(check.fully_ok, "{check:?}");
        let list = svc.current_session().unwrap().entry_list().unwrap();
        assert_eq!(list.entries.len(), 1);
        assert_eq!(list.entries[0].name, "kept.txt");
        svc.lock();

        // Refuses reusing `dest` now that it holds a vault.
        let err = svc
            .recover_container_into_dir(
                src.display().to_string(),
                dest.display().to_string(),
                Zeroizing::new(src_pw.into()),
                Zeroizing::new(dest_pw.into()),
                false,
            )
            .unwrap_err();
        assert_eq!(err.code, "already-exists");
    }

    #[cfg(unix)]
    #[test]
    fn recover_container_into_dir_refuses_symlinked_lock_file() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dest).unwrap();

        let pw = "source-secret-pw";
        {
            let (_h, _k, lock, mut c) =
                Container::create_for_tests(&src, pw.as_bytes(), Algorithm::DEFAULT, 1024, 16)
                    .unwrap();
            c.add(&lock, "kept.txt", b"hello").unwrap();
        }
        let outside = tmp.path().join("outside-file");
        std::fs::write(&outside, b"untouched").unwrap();
        std::os::unix::fs::symlink(&outside, dest.join(store::LOCK_FILE)).unwrap();

        let svc = AppService::new(crate::HostProviders::default());
        let err = svc
            .recover_container_into_dir(
                src.display().to_string(),
                dest.display().to_string(),
                Zeroizing::new(pw.into()),
                Zeroizing::new(pw.into()),
                false,
            )
            .unwrap_err();
        assert_eq!(err.code, "invalid-input", "{err:?}");
        assert_eq!(std::fs::read(&outside).unwrap(), b"untouched");
        assert!(
            std::fs::symlink_metadata(dest.join(store::LOCK_FILE))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
}
