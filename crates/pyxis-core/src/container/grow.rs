//! Growing the reserved capacity of a container vault.
//!
//! Live capacity is the superblock's `page_count`. The header keeps the
//! create-time count (its wrap AAD includes it, and a grow may not have
//! the password). New pages are filled with the same dummy ciphertext as
//! create, then a normal copy-on-write superblock commit publishes the
//! new count. A crash before that commit leaves the old container valid;
//! extra trailing bytes are ignored and overwritten on the next grow.

use super::{
    Container, ContainerError, CrashAt, EntryKind, GrowProgress, GrowProgressFn, IndexEntry,
    LogicalIndex, MIN_PAGE_COUNT, alloc_pages, bit_set, check_lock, count_free, data_payload_bytes,
    encode_index, encode_superblock, expected_file_len, free_map_len, index_room, pages_for_bytes,
    placeholder_pages, validate_create_params,
};
use crate::store::VaultLock;
use crate::vault::{self, ContainerParams, new_entry_id};
use std::path::Path;
use std::sync::mpsc;

/// Dummy pages sealed for one grow batch, waiting to be written.
struct SealedBatch {
    first: u32,
    n: u32,
    buf: Vec<u8>,
    rs: Vec<[u8; crate::cipher::FILE_RANDOM_LEN]>,
}

/// A grow seals and writes at most this many bytes of dummy pages at once.
const GROW_BATCH_BYTES: u64 = 16 * 1024 * 1024;

/// Fixed page-count buckets. Each octave of a power of two also includes
/// the 1.25× and 1.5× steps, so growth is about a quarter more reserved
/// space rather than a doubling, while the file size still snaps to a
/// published ladder and does not follow each write's exact need.
pub const CAPACITY_BUCKETS: &[u32] = &[
    8, 10, 12, 16, 20, 24, 32, 40, 48, 64, 80, 96, 128, 160, 192, 256, 320, 384, 512, 640, 768,
    1_024, 1_280, 1_536, 2_048, 2_560, 3_072, 4_096, 5_120, 6_144, 8_192, 10_240, 12_288, 16_384,
    20_480, 24_576, 32_768, 40_960, 49_152, 65_536, 81_920, 98_304, 131_072, 163_840, 196_608,
    262_144, 327_680, 393_216, 524_288, 655_360, 786_432, 1_048_576,
];

pub fn capacity_buckets() -> &'static [u32] {
    CAPACITY_BUCKETS
}

/// The smallest bucket strictly larger than `current` and at least
/// `needed`. Used for a manual grow, a prompted grow, and auto-grow.
pub fn next_capacity_pages(current: u32, needed: u32) -> Result<u32, ContainerError> {
    let want = needed.max(current.saturating_add(1));
    CAPACITY_BUCKETS
        .iter()
        .copied()
        .find(|&b| b >= want && b > current)
        .ok_or(ContainerError::Full)
}

/// The smallest capacity bucket that is at least `needed` (and at least
/// the format minimum). Used when sizing a new container.
pub fn capacity_pages_at_least(needed: u32) -> Result<u32, ContainerError> {
    let want = needed.max(MIN_PAGE_COUNT);
    CAPACITY_BUCKETS
        .iter()
        .copied()
        .find(|&b| b >= want)
        .ok_or(ContainerError::Full)
}

/// One file or folder used to size a new container before it is created.
#[derive(Debug, Clone)]
pub struct PlannedEntry<'a> {
    pub name: &'a str,
    pub kind: EntryKind,
    pub size: u64,
    pub thumb_size: u32,
}

/// Smallest capacity bucket that can hold these entries, including
/// copy-on-write slack so the encrypted index can be rewritten after
/// the last change. The estimate uses the real names, sizes, thumbnail
/// lengths and tags so a later create is unlikely to need an extra grow.
pub fn page_count_for_contents(
    page_size: u32,
    entries: &[PlannedEntry<'_>],
    tags: &crate::tags::Tags,
) -> Result<u32, ContainerError> {
    validate_create_params(page_size, MIN_PAGE_COUNT)?;
    let room = data_payload_bytes(page_size);
    if room == 0 {
        return Err(ContainerError::InvalidInput("page size is too small"));
    }
    let mut n_data = 0u32;
    let mut preview = Vec::with_capacity(entries.len());
    for item in entries {
        let n = pages_for_bytes(room, item.size)?;
        n_data = n_data.saturating_add(n);
        let n_thumb = if item.thumb_size > 0 {
            pages_for_bytes(room, u64::from(item.thumb_size))?
        } else {
            0
        };
        n_data = n_data.saturating_add(n_thumb);
        preview.push(IndexEntry {
            id: new_entry_id(),
            kind: item.kind,
            name: item.name.to_owned(),
            size: item.size,
            pages: placeholder_pages(n),
            thumb_size: item.thumb_size,
            thumb_pages: placeholder_pages(n_thumb),
        });
    }
    let params = ContainerParams {
        vault_id: [0u8; vault::ID_LEN],
        page_size,
        page_count: MIN_PAGE_COUNT,
    };
    let blob = encode_index(&params, 1, &preview, tags)?;
    let n_index = pages_for_bytes(index_room(page_size) as u32, blob.len() as u64)?;
    let needed = n_data.saturating_add(n_index.saturating_mul(2));
    capacity_pages_at_least(needed)
}

/// What growing would do: current and proposed reserved size, extra disk
/// space, and free space where the platform can report it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrowthPlan {
    pub current_pages: u32,
    pub proposed_pages: u32,
    pub page_size: u32,
    pub extra_bytes: u64,
    pub available_bytes: Option<u64>,
}

impl GrowthPlan {
    pub fn current_bytes(&self) -> u64 {
        expected_file_len(self.page_size, self.current_pages)
    }

    pub fn proposed_bytes(&self) -> u64 {
        expected_file_len(self.page_size, self.proposed_pages)
    }
}

/// Binary size for people (KiB / MiB / GiB / TiB), same units as the app.
pub fn format_byte_size(n: u64) -> String {
    const UNITS: [(u64, &str); 4] = [
        (1024 * 1024 * 1024 * 1024, "TiB"),
        (1024 * 1024 * 1024, "GiB"),
        (1024 * 1024, "MiB"),
        (1024, "KiB"),
    ];
    if n < 1024 {
        return format!("{n} bytes");
    }
    for (unit, name) in UNITS {
        if n >= unit {
            let whole = n / unit;
            let rem = n % unit;
            if rem == 0 || whole >= 10 {
                return format!("{whole} {name}");
            }
            let tenths = (rem * 10) / unit;
            return format!("{whole}.{tenths} {name}");
        }
    }
    format!("{n} bytes")
}

pub fn describe_growth(plan: &GrowthPlan) -> String {
    let mut text = format!(
        "this container needs to grow from {} to {} ({} more disk space) before that write can fit",
        format_byte_size(plan.current_bytes()),
        format_byte_size(plan.proposed_bytes()),
        format_byte_size(plan.extra_bytes),
    );
    if let Some(avail) = plan.available_bytes {
        text.push_str(&format!(
            "; {} is free on this disk",
            format_byte_size(avail)
        ));
    }
    text
}

/// How many free bytes this user has on the disk that holds `path`.
pub fn available_disk_bytes(path: &Path) -> Option<u64> {
    available_bytes(path)
}

/// How many free bytes this user has on the disk that holds `path`.
#[cfg(unix)]
fn available_bytes(path: &Path) -> Option<u64> {
    let stats = rustix::fs::statvfs(path).ok()?;
    stats.f_bavail.checked_mul(stats.f_frsize)
}

/// How many free bytes this user has on the disk that holds `path`.
/// `fs4` calls `GetDiskFreeSpaceExW` on Windows via `windows-sys`.
#[cfg(windows)]
fn available_bytes(path: &Path) -> Option<u64> {
    fs4::available_space(path).ok()
}

#[cfg(not(any(unix, windows)))]
fn available_bytes(_path: &Path) -> Option<u64> {
    None
}

pub(crate) fn check_disk_space(dir: &Path, extra: u64) -> Result<(), ContainerError> {
    if extra == 0 {
        return Ok(());
    }
    if let Some(avail) = available_bytes(dir)
        && avail < extra
    {
        return Err(ContainerError::NoDiskSpace);
    }
    Ok(())
}

fn plan_for(
    dir: &Path,
    page_size: u32,
    current: u32,
    proposed: u32,
    already: Option<u64>,
) -> GrowthPlan {
    let new_len = expected_file_len(page_size, proposed);
    let current_len = already.unwrap_or_else(|| expected_file_len(page_size, current));
    GrowthPlan {
        current_pages: current,
        proposed_pages: proposed,
        page_size,
        extra_bytes: new_len.saturating_sub(current_len),
        available_bytes: available_bytes(dir),
    }
}

impl Container {
    /// When true, a write that would not fit grows the container to the
    /// smallest fitting bucket first. Off by default: callers should ask
    /// first, or pass `--auto-grow` in the CLI.
    pub fn auto_grow(&self) -> bool {
        self.auto_grow
    }

    /// Reports grow progress to `f` (or stops reporting with `None`).
    /// Used for auto-grow during an import as well as an explicit grow.
    pub fn set_grow_progress(&mut self, f: Option<GrowProgressFn>) {
        self.grow_progress = f;
    }

    fn report_grow(&self, written: u64, total: u64, syncing: bool) {
        if let Some(f) = &self.grow_progress {
            f(GrowProgress {
                written,
                total,
                syncing,
            });
        }
    }

    pub fn set_auto_grow(&mut self, enabled: bool) {
        self.auto_grow = enabled;
    }

    /// Pages required so a later allocation of `n_alloc` (plus index slack)
    /// would still fit.
    fn pages_needed_for(&self, n_alloc: u32, new_index_pages: u32) -> u32 {
        let current = self.params.page_count;
        let free_now = count_free(&self.free, current);
        let allocable = free_now.saturating_sub(self.pinned_free_count());
        let mut need = current;
        if n_alloc > allocable {
            need = need.saturating_add(n_alloc - allocable);
        }
        let grown = need.saturating_sub(current);
        let after = (free_now + grown).saturating_sub(n_alloc);
        if new_index_pages > 0 && after < new_index_pages {
            need = need.saturating_add(new_index_pages - after);
        }
        need
    }

    fn growth_plan_to(&self, proposed: u32) -> GrowthPlan {
        let already = self.file.metadata().ok().map(|m| m.len());
        plan_for(
            &self.dir,
            self.params.page_size,
            self.params.page_count,
            proposed,
            already,
        )
    }

    /// If this write would exhaust copy-on-write slack, the growth that
    /// would cover it (`None` if it already fits). [`ContainerError::Full`]
    /// if no bucket is large enough.
    pub fn growth_needed(
        &self,
        n_alloc: u32,
        new_index_pages: u32,
        extra_free: u32,
    ) -> Result<Option<GrowthPlan>, ContainerError> {
        if !self.would_exhaust_slack(n_alloc, new_index_pages, extra_free) {
            return Ok(None);
        }
        let needed = self.pages_needed_for(n_alloc, new_index_pages);
        let proposed = next_capacity_pages(self.params.page_count, needed)?;
        Ok(Some(self.growth_plan_to(proposed)))
    }

    /// Growth needed so files of these sizes can be added. `None` if they
    /// already fit. Used by the app to ask before an import starts.
    ///
    /// An import commits ONE file at a time, and each commit keeps the
    /// previous index pinned (copy-on-write) while it writes a new one. So
    /// this walks the files in order, like the import will, instead of
    /// treating them as one big write (which underestimated and let an
    /// "ask first" import fail part-way without asking). Each step uses the
    /// final index size, an upper bound, so it never says "fits" wrongly.
    pub fn growth_needed_for_files(
        &self,
        sizes: &[u64],
    ) -> Result<Option<GrowthPlan>, ContainerError> {
        let room = data_payload_bytes(self.params.page_size);
        if room == 0 {
            return Err(ContainerError::InvalidInput("page size is too small"));
        }
        let mut data_pages = Vec::with_capacity(sizes.len());
        let mut preview = self.index.entries.clone();
        for &size in sizes {
            let n = pages_for_bytes(room, size)?;
            data_pages.push(i64::from(n));
            preview.push(IndexEntry {
                id: new_entry_id(),
                kind: EntryKind::File,
                name: format!(".pyxis-grow-preview-{}", preview.len()),
                size,
                pages: placeholder_pages(n),
                thumb_size: 0,
                thumb_pages: Vec::new(),
            });
        }
        let new_gen = self.generation.saturating_add(1);
        let preview_blob = encode_index(&self.params, new_gen, &preview, &self.index.tags)?;
        let n_index = i64::from(pages_for_bytes(
            index_room(self.params.page_size) as u32,
            preview_blob.len() as u64,
        )?);
        // The same two rules as `would_exhaust_slack`, per commit, with the
        // free / pinned / live-index counts carried from one to the next.
        // Returns how many more free pages the worst commit lacks.
        let shortfall = |mut free: i64, mut pinned: i64, mut live_index: i64| {
            let mut extra = 0i64;
            for &n_data in &data_pages {
                let n_alloc = n_data + n_index;
                extra = extra
                    .max(n_alloc - (free - pinned))
                    .max(n_alloc + n_index - free);
                // After the commit the old pin set is reusable, and the
                // index it replaced is the new pin set.
                free = free - n_alloc + live_index;
                pinned = live_index;
                live_index = n_index;
            }
            extra
        };
        let free_now = i64::from(count_free(&self.free, self.params.page_count));
        let live_now = self.index_pages.len() as i64;
        if shortfall(free_now, i64::from(self.pinned_free_count()), live_now) <= 0 {
            return Ok(None);
        }
        // After a grow: every new page is free, the grow wrote a fresh copy
        // of the current index (`grown_index` pages), and the index it
        // replaced is the pin set.
        let current_blob =
            encode_index(&self.params, new_gen, &self.index.entries, &self.index.tags)?;
        let grown_index = i64::from(pages_for_bytes(
            index_room(self.params.page_size) as u32,
            current_blob.len() as u64,
        )?);
        let extra = shortfall(free_now - grown_index + live_now, live_now, grown_index).max(1);
        let needed = i64::from(self.params.page_count) + extra;
        let needed = u32::try_from(needed).map_err(|_| ContainerError::Full)?;
        let proposed = next_capacity_pages(self.params.page_count, needed)?;
        Ok(Some(self.growth_plan_to(proposed)))
    }

    /// If this write would exhaust copy-on-write slack, grow to the
    /// smallest fitting bucket (when auto-grow is on) or return
    /// [`ContainerError::NeedsGrowth`] so the caller can ask first.
    /// Returns [`ContainerError::Full`] when no bucket would be enough.
    pub(crate) fn ensure_capacity(
        &mut self,
        lock: &VaultLock,
        n_alloc: u32,
        new_index_pages: u32,
        extra_free: u32,
    ) -> Result<(), ContainerError> {
        let Some(plan) = self.growth_needed(n_alloc, new_index_pages, extra_free)? else {
            return Ok(());
        };
        if !self.auto_grow {
            return Err(ContainerError::NeedsGrowth(plan));
        }
        self.grow_to(lock, plan.proposed_pages)?;
        if self.would_exhaust_slack(n_alloc, new_index_pages, extra_free) {
            return Err(ContainerError::Full);
        }
        Ok(())
    }

    /// Grow to the next capacity bucket.
    pub fn grow(&mut self, lock: &VaultLock) -> Result<u32, ContainerError> {
        let new_count = next_capacity_pages(self.params.page_count, self.params.page_count + 1)?;
        self.grow_to(lock, new_count)?;
        Ok(new_count)
    }

    /// Grow so at least `page_count` data pages are reserved, snapping up
    /// to a capacity bucket. No-op if the live count is already enough.
    pub fn grow_to(&mut self, lock: &VaultLock, page_count: u32) -> Result<(), ContainerError> {
        self.grow_to_inner(lock, page_count, None)
    }

    #[cfg(test)]
    pub(crate) fn grow_to_crashing(
        &mut self,
        lock: &VaultLock,
        page_count: u32,
        crash: CrashAt,
    ) -> Result<(), ContainerError> {
        self.grow_to_inner(lock, page_count, Some(crash))
    }

    fn grow_to_inner(
        &mut self,
        lock: &VaultLock,
        page_count: u32,
        crash: Option<CrashAt>,
    ) -> Result<(), ContainerError> {
        check_lock(lock, &self.dir)?;
        self.ensure_can_commit()?;
        if page_count < self.params.page_count {
            return Err(ContainerError::InvalidInput(
                "a container cannot shrink (compaction is not supported yet)",
            ));
        }
        if page_count == self.params.page_count {
            return Ok(());
        }
        let new_count = next_capacity_pages(self.params.page_count, page_count)?;
        crate::container::validate_params(self.params.page_size, new_count)?;

        let mut new_free = vec![0u8; free_map_len(new_count)];
        for i in 0..self.params.page_count {
            bit_set(&mut new_free, i, bit_get_free(&self.free, i));
        }
        for i in self.params.page_count..new_count {
            bit_set(&mut new_free, i, true);
        }
        // Refuse before writing pages if the larger free-map would not
        // fit in the superblock (tiny pages, huge counts).
        let mut new_params = self.params.clone();
        new_params.page_count = new_count;
        encode_superblock(
            &new_params,
            self.generation.saturating_add(1),
            self.generation,
            &self.index_pages,
            &new_free,
        )?;

        let new_len = expected_file_len(self.params.page_size, new_count);
        let already = self.file.metadata()?.len();
        let extra = new_len.saturating_sub(already);
        check_disk_space(&self.dir, extra)?;

        let old_count = self.params.page_count;
        let page_bytes = u64::from(self.params.page_size);
        let new_pages = u64::from(new_count - old_count);
        let total = new_pages * page_bytes;
        // Pages are sealed in batches on several threads and each batch is
        // one sequential write. A batch is at most GROW_BATCH_BYTES, and
        // small enough for about 200 progress updates on a small grow.
        let batch_pages = (GROW_BATCH_BYTES / page_bytes)
            .min(new_pages.div_ceil(200))
            .clamp(1, new_pages) as u32;
        self.report_grow(0, total, false);
        // Fill first, then publish. The dummy pages use the page number
        // and page_size only: bump the in-memory count only after they
        // succeed, so a failure leaves params at the committed value.
        // One thread seals the next batch while this one writes the last.
        let key = &self.key;
        let params = self.params.clone();
        let page_size = self.params.page_size;
        let file = &mut self.file;
        let (path, mark) = (&self.path, &self.mark);
        let writeback = &mut self.writeback;
        let progress = self.grow_progress.as_ref();
        #[cfg(test)]
        let written_r = &mut self.written_r;
        std::thread::scope(|s| -> Result<(), ContainerError> {
            let (tx, rx) = mpsc::sync_channel::<Result<SealedBatch, ContainerError>>(1);
            let (spare_tx, spare_rx) = mpsc::channel::<Vec<u8>>();
            s.spawn(move || {
                let mut page = old_count;
                while page < new_count {
                    let n = batch_pages.min(new_count - page);
                    let mut buf = spare_rx.try_recv().unwrap_or_default();
                    buf.resize(n as usize * params.page_size as usize, 0);
                    let sealed = super::seal_dummy_pages(key, &params, page, &mut buf).map(|rs| {
                        SealedBatch {
                            first: page,
                            n,
                            buf,
                            rs,
                        }
                    });
                    let failed = sealed.is_err();
                    // The receiver is gone when the writer stopped early.
                    if tx.send(sealed).is_err() || failed {
                        return;
                    }
                    page += n;
                }
            });
            for batch in rx {
                let SealedBatch { first, n, buf, rs } = batch?;
                // Another program's larger file may use these pages.
                super::guard::open_current(path, page_size, mark)?;
                #[cfg(test)]
                written_r.extend(rs);
                #[cfg(not(test))]
                let _ = rs;
                let offset = super::data_offset(page_size, first);
                let written = super::write_at(file, offset, &buf)
                    .and_then(|()| writeback.note(file, buf.len() as u64));
                if let Err(e) = written {
                    return Err(if is_disk_full(&e) {
                        ContainerError::NoDiskSpace
                    } else {
                        e.into()
                    });
                }
                if let Some(f) = progress {
                    f(GrowProgress {
                        written: u64::from(first + n - old_count) * page_bytes,
                        total,
                        syncing: false,
                    });
                }
                let _ = spare_tx.send(buf);
            }
            Ok(())
        })?;
        self.report_grow(total, total, true);
        if let Err(e) = self.file.sync_all() {
            return Err(if is_disk_full(&e) {
                ContainerError::NoDiskSpace
            } else {
                e.into()
            });
        }

        // The index blob carries the superblock generation, so a grow
        // must write a new copy-on-write index rather than reuse the
        // old pages (those still say the previous generation).
        self.params.page_count = new_count;
        let new_gen = self.generation.saturating_add(1);
        let blob = match encode_index(&self.params, new_gen, &self.index.entries, &self.index.tags)
        {
            Ok(b) => b,
            Err(e) => {
                self.params.page_count = old_count;
                return Err(e);
            }
        };
        let n_index =
            match pages_for_bytes(index_room(self.params.page_size) as u32, blob.len() as u64) {
                Ok(n) => n,
                Err(e) => {
                    self.params.page_count = old_count;
                    return Err(e);
                }
            };
        let mut work_free = new_free;
        let index_page_nums = match alloc_pages(&mut work_free, new_count, n_index, &self.pinned) {
            Ok(p) => p,
            Err(e) => {
                self.params.page_count = old_count;
                return Err(e);
            }
        };
        let new_index_pages = match self.write_index_pages(&index_page_nums, &blob) {
            Ok(p) => p,
            Err(e) => {
                self.params.page_count = old_count;
                return Err(e);
            }
        };
        let retired: Vec<u32> = self.index_pages.iter().map(|p| p.index).collect();
        for page in &retired {
            bit_set(&mut work_free, *page, true);
        }
        let result = self.commit(
            lock,
            LogicalIndex::new(
                self.index.version,
                self.index.entries.clone(),
                self.index.tags.clone(),
            ),
            new_index_pages,
            work_free,
            retired,
            crash,
        );
        if result.is_err() {
            // A crash or failure before the new superblock must leave
            // in-memory state matching the still-live old root.
            self.params.page_count = old_count;
        }
        result
    }
}

fn bit_get_free(map: &[u8], i: u32) -> bool {
    super::bit_get(map, i)
}

fn is_disk_full(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::StorageFull
        || e.kind() == std::io::ErrorKind::QuotaExceeded
        || e.raw_os_error() == Some(28) // Unix ENOSPC
        || e.raw_os_error() == Some(112) // Windows ERROR_DISK_FULL
        || e.raw_os_error() == Some(39) // Windows ERROR_HANDLE_DISK_FULL
}
