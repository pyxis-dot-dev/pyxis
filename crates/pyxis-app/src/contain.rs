//! Session backend for container vaults.
//!
//! This module is the app's only way to read or write that file: listing, import, export,
//! delete, image bytes, video ranges and encrypted thumbnails. Rename,
//! path-prefix move, copy, empty folders, tags, a header-only password
//! change, reserved-capacity growth, a crash-safe master-key rekey, an
//! integrity check and recovery into a new container go through the
//! container API. A degraded container is opened read-only.

use crate::errors::AppError;
use crate::{Session, guard};
use pyxis_core::container::{
    self, CheckReport, CompactionPlan, Container, ContainerError, EntryKind, GrowthPlan,
    PartialEntry, SalvageReport, SuperblockHealth, next_capacity_pages, reserved_file_len,
};
use pyxis_core::store;
use pyxis_core::vault::EntryId;
use serde::Serialize;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use tauri::AppHandle;
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

/// What the page may offer for this vault. Unsupported actions are
/// disabled in the UI and refused here if something calls them anyway.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VaultFeatures {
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
    fn of(read_only: bool) -> VaultFeatures {
        VaultFeatures {
            rename: !read_only,
            move_copy: !read_only,
            folders: !read_only,
            tags: !read_only,
            rekey: !read_only,
            grow: !read_only,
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
pub(crate) struct CapacityStatus {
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
pub(crate) struct CompactionPlanDto {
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
    pub(crate) fn release_container(&self) {
        let _ = crate::rw_write(&self.container).take();
    }

    pub(crate) fn container_health(&self) -> Option<SuperblockHealth> {
        self.with_container(|c| c.health())
    }

    /// Degraded containers are opened read-only until recovered into a new container.
    pub(crate) fn is_read_only(&self) -> bool {
        self.container_health() == Some(SuperblockHealth::Degraded)
    }

    pub(crate) fn features(&self) -> VaultFeatures {
        VaultFeatures::of(self.is_read_only())
    }

    pub(crate) fn capacity_status(&self) -> Option<CapacityStatus> {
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

    pub(crate) fn require_mutable(&self) -> Result<(), AppError> {
        if self.is_read_only() {
            Err(AppError::of(ContainerError::UncertainState))
        } else {
            Ok(())
        }
    }

    fn with_container<T>(&self, f: impl FnOnce(&Container) -> T) -> Option<T> {
        crate::rw_read(&self.container).as_ref().map(f)
    }

    fn with_container_res<T>(
        &self,
        f: impl FnOnce(&Container) -> Result<T, ContainerError>,
    ) -> Result<T, AppError> {
        self.with_container(f)
            .ok_or_else(|| AppError::from("The vault's container is not open."))?
            .map_err(AppError::of)
    }

    fn with_container_mut<T>(&self, f: impl FnOnce(&mut Container) -> T) -> Option<T> {
        crate::rw_write(&self.container).as_mut().map(f)
    }

    fn with_container_mut_res<T>(
        &self,
        f: impl FnOnce(&mut Container) -> Result<T, ContainerError>,
    ) -> Result<T, AppError> {
        self.with_container_mut(f)
            .ok_or_else(|| AppError::from("The vault's container is not open."))?
            .map_err(AppError::of)
    }

    fn with_held_lock<T>(
        &self,
        f: impl FnOnce(&store::VaultLock) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let held = crate::guard(&self.lock);
        let lock = held.as_ref().ok_or_else(AppError::locked)?;
        f(lock)
    }

    pub(crate) fn container_apply(
        &self,
        changes: container::ContainerChanges,
    ) -> Result<container::ContainerOutcome, AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| self.with_container_mut_res(|c| c.apply_changes(lock, changes)))
    }

    pub(crate) fn container_change_password(
        &self,
        old_password: &[u8],
        new_password: &[u8],
        new_kdf: Option<pyxis_core::KdfParams>,
    ) -> Result<pyxis_core::vault::Header, AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| {
            self.with_container_mut_res(|c| {
                c.change_password(lock, old_password, new_password, new_kdf)
            })
        })
    }

    pub(crate) fn forget_media(&self, id: &EntryId) {
        guard(&self.thumbs).remove(id);
        guard(&self.video_problems).remove(id);
        guard(&self.pending_image_thumbs).remove(id);
    }

    /// Queue a freshly made image preview for a later batched write.
    /// Missing lock, a read-only container, or a closed session skip this.
    pub(crate) fn queue_container_image_thumb(
        &self,
        id: EntryId,
        image: std::sync::Arc<zeroize::Zeroizing<Vec<u8>>>,
    ) {
        if image.is_empty() || image.len() > pyxis_core::thumbs::THUMB_MAX_IMAGE {
            return;
        }
        if self.closed.load(Ordering::SeqCst) || self.is_read_only() {
            return;
        }
        if guard(&self.lock).is_none() {
            return;
        }
        guard(&self.pending_image_thumbs).insert(id, image);
    }

    pub(crate) fn has_pending_image_thumbs(&self) -> bool {
        !guard(&self.pending_image_thumbs).is_empty()
    }

    /// Write queued image previews in as few commits as will fit, without
    /// growing the container or prompting. Failures are skipped silently.
    pub(crate) fn persist_queued_image_thumbs(&self) {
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

    pub(crate) fn container_list(&self) -> Result<Vec<container::ListedEntry>, AppError> {
        self.with_container(|c| c.list())
            .ok_or_else(|| AppError::from("The vault's container is not open."))
    }

    #[cfg(test)]
    pub(crate) fn container_generation(&self) -> u64 {
        self.with_container(|c| c.generation()).unwrap()
    }

    pub(crate) fn container_meta(&self, id: &EntryId) -> Result<(String, u64), AppError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_container_res(|c| c.meta(id))
    }

    pub(crate) fn container_read(&self, id: &EntryId) -> Result<Vec<u8>, AppError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        let bytes = self.with_container_res(|c| c.read(id))?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        Ok(bytes)
    }

    pub(crate) fn container_read_range(
        &self,
        id: &EntryId,
        start: u64,
        len: u64,
    ) -> Result<Vec<u8>, AppError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        let bytes = self.with_container_res(|c| c.read_range(id, start, len))?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        Ok(bytes)
    }

    pub(crate) fn container_export<W: Write>(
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

    pub(crate) fn container_add_from_reader<R: Read>(
        &self,
        name: &str,
        size: u64,
        reader: &mut R,
    ) -> Result<EntryId, AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| {
            self.with_container_mut_res(|c| c.add_from_reader(lock, name, size, reader))
        })
    }

    pub(crate) fn container_add_batch(
        &self,
        source: &mut dyn pyxis_core::container::BatchAddSource,
    ) -> Result<pyxis_core::container::BatchAddOutcome, AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| self.with_container_mut_res(|c| c.add_batch(lock, source)))
    }

    pub(crate) fn container_delete(&self, id: &EntryId) -> Result<(), AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| self.with_container_mut_res(|c| c.delete(lock, id)))?;
        self.forget_media(id);
        Ok(())
    }

    pub(crate) fn container_thumbnail(&self, id: &EntryId) -> Result<Option<Vec<u8>>, AppError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        let bytes = self.with_container_res(|c| c.thumbnail(id))?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        Ok(bytes)
    }

    pub(crate) fn container_set_thumbnail(
        &self,
        id: &EntryId,
        image: &[u8],
    ) -> Result<(), AppError> {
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

    pub(crate) fn container_mkdir(&self, path: &str) -> Result<EntryId, AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| self.with_container_mut_res(|c| c.mkdir(lock, path)))
    }

    /// Grow the reserved file to `page_count` (snapped up to a bucket), or
    /// to the next bucket when `None`. The same writes work on Android
    /// (vaults live in app-private storage as regular files).
    pub(crate) fn container_grow(
        &self,
        page_count: Option<u32>,
    ) -> Result<CapacityStatus, AppError> {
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
    pub(crate) fn container_compaction_plan(&self) -> Result<Option<CompactionPlanDto>, AppError> {
        self.with_container_res(|c| {
            let plan = c.compaction_plan()?;
            Ok(plan.map(CompactionPlanDto::from))
        })
    }

    /// Compact the container to the smallest bucket that fits its contents,
    /// rewriting live pages toward the front and truncating trailing space.
    pub(crate) fn container_compact(&self) -> Result<Option<CompactionPlanDto>, AppError> {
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

    /// Where grow progress goes (auto-grow during an import, or Grow…).
    pub(crate) fn set_grow_progress(&self, f: Option<pyxis_core::container::GrowProgressFn>) {
        let _ = self.with_container_mut(|c| c.set_grow_progress(f));
    }

    pub(crate) fn set_auto_grow(&self, enabled: bool) {
        let _ = self.with_container_mut(|c| c.set_auto_grow(enabled));
    }

    pub(crate) fn auto_grow(&self) -> bool {
        self.with_container(|c| c.auto_grow()).unwrap_or(false)
    }

    pub(crate) fn growth_for_import(&self, sizes: &[u64]) -> Result<Option<GrowthPlan>, AppError> {
        self.with_container_res(|c| c.growth_needed_for_files(sizes))
    }

    #[cfg(test)]
    pub(crate) fn disable_auto_grow(&self) {
        self.set_auto_grow(false);
    }

    pub(crate) fn container_update_tags<T>(
        &self,
        f: impl FnOnce(&mut pyxis_core::tags::Tags) -> Result<T, pyxis_core::tags::TagError>,
    ) -> Result<T, AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| self.with_container_mut_res(|c| c.update_tags(lock, f)))
    }

    pub(crate) fn with_list_and_tags<T>(
        &self,
        f: impl FnOnce(Vec<container::ListedEntry>, &pyxis_core::tags::Tags) -> T,
    ) -> Result<T, AppError> {
        self.with_container(|c| f(c.list(), c.tags()))
            .ok_or_else(|| AppError::from("The vault's container is not open."))
    }

    pub(crate) fn container_check(
        &self,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<container::CheckReport, AppError> {
        self.with_container_mut_res(|c| c.check(progress, should_stop))
    }

    pub(crate) fn container_salvage(
        &self,
        dest: &Path,
        password: &[u8],
        include_partial: bool,
        progress: &mut dyn FnMut(u32, u32),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<container::SalvageReport, AppError> {
        self.with_container_mut_res(|c| {
            c.salvage(
                dest,
                password,
                container::SalvageOptions { include_partial },
                progress,
                should_stop,
            )
        })
    }
}

// ---- Integrity check and salvage ------------------------------------------

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SlotView {
    pub authentic: bool,
    pub generation: Option<u64>,
    pub reason: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HealthyView {
    pub name: String,
    pub kind: &'static str,
    pub size: u64,
    pub thumbnail_ok: bool,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub(crate) struct IssueView {
    pub name: Option<String>,
    pub kind: Option<&'static str>,
    pub size: Option<u64>,
    pub reason: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PartialView {
    pub name: String,
    pub original_size: u64,
    pub authentic_bytes: u64,
    pub authentic_pages: u32,
    pub total_pages: u32,
    pub reason: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckView {
    pub header_ok: bool,
    pub slots: [SlotView; 2],
    pub health: Option<&'static str>,
    pub generation: Option<u64>,
    pub used_older_generation: bool,
    pub index_ok: bool,
    pub index_reason: Option<String>,
    pub fully_ok: bool,
    pub healthy: Vec<HealthyView>,
    pub damaged: Vec<IssueView>,
    pub partial: Vec<PartialView>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SalvageView {
    pub dest: String,
    pub used_older_generation: bool,
    pub generation: Option<u64>,
    pub recovered: Vec<HealthyView>,
    pub partial_recovered: Vec<PartialView>,
    pub lost: Vec<IssueView>,
    pub partial_skipped: Vec<PartialView>,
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
    CheckView {
        header_ok: report.header_ok,
        slots: report.slots.map(|s| SlotView {
            authentic: s.authentic,
            generation: s.generation,
            reason: s.reason.map(str::to_string),
        }),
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

fn salvage_view(report: SalvageReport) -> SalvageView {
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
    }
}

/// Authenticate the open container's header, both superblock copies, the
/// index and every referenced page. Changes nothing.
#[tauri::command]
pub(crate) async fn check_container(app: AppHandle) -> Result<CheckView, AppError> {
    crate::panel::ensure_not_rekeying(&app)?;
    let cancel = crate::reset_cancel(&app);
    crate::blocking(move || {
        crate::with_session(&app, |session| {
            let mut progress = |done: u32, total: u32| {
                if !session.closed.load(Ordering::SeqCst) {
                    crate::emit_progress(
                        &app,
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
        })
    })
    .await
}

/// Native "choose an empty folder" for a recovered container. Does not
/// change the folder picked on the start screen.
#[tauri::command]
pub(crate) async fn pick_recover_dest(app: AppHandle) -> Result<Option<String>, AppError> {
    crate::platform::Platform::CURRENT.check(crate::platform::Feature::FolderPicker)?;
    crate::panel::ensure_not_rekeying(&app)?;
    let Some(picked) = crate::blocking_pick_folder(app.dialog().file()) else {
        return Ok(None);
    };
    let path = picked.into_path().map_err(AppError::of)?;
    let kind = crate::classify(&path)?;
    if kind != "empty" {
        return Err(AppError::from(
            "Pick an empty folder for the recovered container. An existing vault is never overwritten.",
        ));
    }
    Ok(Some(path.display().to_string()))
}

/// Android: turn a new vault name into a path under the app's vaults folder.
#[tauri::command]
pub(crate) fn recover_dest_from_name(app: AppHandle, name: String) -> Result<String, AppError> {
    let Some(root) = crate::vaults_root(&app)? else {
        return Err(AppError::from(
            "On a computer, pick an empty folder for the recovered container.",
        ));
    };
    let dir = crate::platform::vault_dir(&root, &name)?;
    Ok(dir.display().to_string())
}

/// Copy every fully authenticated entry into a new container at `dest`.
/// The open (source) vault is not changed.
#[tauri::command]
pub(crate) async fn recover_container(
    app: AppHandle,
    dest: String,
    password: String,
    include_partial: bool,
) -> Result<SalvageView, AppError> {
    crate::panel::ensure_not_rekeying(&app)?;
    let password = Zeroizing::new(password);
    if !pyxis_core::new_password_ok(password.as_bytes()) {
        return Err(AppError::of(
            pyxis_core::vault::VaultError::PasswordTooShort,
        ));
    }
    let dest = PathBuf::from(dest);
    let cancel = crate::reset_cancel(&app);
    crate::blocking(move || {
        crate::with_session(&app, |session| {
            if dest == session.dir {
                return Err(AppError::from(
                    "The recovery destination must be a different folder from this vault.",
                ));
            }
            let mut progress = |done: u32, total: u32| {
                if !session.closed.load(Ordering::SeqCst) {
                    crate::emit_progress(
                        &app,
                        format!("Recovering… {done}/{total}"),
                        u64::from(done),
                        u64::from(total.max(1)),
                    );
                }
            };
            let stop = || cancel.load(Ordering::SeqCst) || session.closed.load(Ordering::SeqCst);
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
            Ok(salvage_view(report))
        })
    })
    .await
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
            assert_eq!(session.container_read(&id).unwrap(), photo);
            assert_eq!(
                session.container_read_range(&id, 2, 4).unwrap(),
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
                session.container_thumbnail(&id).unwrap().as_deref(),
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
        assert_eq!(session.container_read(&first_id).unwrap(), first);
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

        let dir = tempfile::tempdir().unwrap();
        let (_header, _key, lock, container) =
            Container::create_for_tests(dir.path(), b"testpass1", Algorithm::DEFAULT, 1024, 8)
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
        let session = Session::new(dir.path().to_path_buf(), key, lock, opened);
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
        assert_eq!(session.container_read(&id).unwrap(), b"data");

        assert!(session.container_compaction_plan().unwrap().is_none());
        assert!(session.container_compact().unwrap().is_none());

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
        let session = Session::new(dir.path().to_path_buf(), key, lock, opened);
        let err = session.container_compact().unwrap_err();
        assert_eq!(err.code, "damaged", "{err:?}");
    }

    #[test]
    fn degraded_is_read_only() {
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
        let session = Session::new(dir.path().to_path_buf(), key, lock, opened);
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
    fn writable_containers_allow_rekey() {
        let (_dir, session) = session_for(Algorithm::DEFAULT);
        assert!(session.features().rekey);
        session.require_mutable().unwrap();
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
        assert_eq!(session.container_read(&copy_id).unwrap(), data);
        session
            .container_change_password(b"testpass1", b"newpass1", None)
            .unwrap();
        assert_eq!(session.container_read(&copy_id).unwrap(), data);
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
                        assert_eq!(&s.container_read(id).unwrap(), want_data);
                        assert_eq!(
                            s.container_read_range(id, 100, 500).unwrap(),
                            &want_data[100..600]
                        );
                        assert_eq!(
                            s.container_thumbnail(id).unwrap().as_deref(),
                            Some(want_thumb.as_slice())
                        );
                    }
                });
            }
        });
    }
}
