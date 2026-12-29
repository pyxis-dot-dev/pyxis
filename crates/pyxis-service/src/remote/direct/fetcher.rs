//! `DirectClient` + `DirectFetcher` (`PackSource` implementation for SFTP,
//! WebDAV HTTPS, and S3-compatible remote pack vaults).
//!
//! Combines a bounded 16 MiB in-RAM ciphertext ring with the shared sparse
//! encrypted `PageCache` (optional — `None` when cache limit is 0 / RAM-only),
//! coalesces contiguous same-pack pages from `Ahead<'_>` into single 2–4 MiB
//! range reads, tracks network failures for `Session::or_unreachable`, and
//! honors `remote::with_cancel` plus `close()` / `interrupt()` immediately.

use super::s3::S3Client;
use super::sftp::SftpClient;
use super::util::{RemoteEntry, runtime};
use super::webdav::WebDavClient;
use super::{DirectHostKeyChallenge, DirectProfile, DirectProtocol};
use crate::errors::AppError;
use crate::guard;
use crate::remote::cache::PageCache;
use crate::remote::fetch;
use pyxis_core::container::{Ahead, PackPage, PackSource, SourceError, pack_name};
use pyxis_core::problem::Problem;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use zeroize::Zeroizing;

/// Bounded in-RAM ciphertext ring cap (16 MiB).
const RAM_RING_CAP_BYTES: usize = 16 * 1024 * 1024;
/// Default coalesced range fetch window (2 MiB).
const DEFAULT_COALESCE_BYTES: usize = 2 * 1024 * 1024;
/// Larger coalesced range fetch window on multi-MiB sequential reads (4 MiB).
const STREAM_COALESCE_BYTES: usize = 4 * 1024 * 1024;
/// Pause duration after `interrupt()` so locking never stalls behind retries.
const INTERRUPT_PAUSE: Duration = Duration::from_secs(2);
/// Polling interval inside `tokio::select!` for thread-local `with_cancel`.
const CANCEL_POLL: Duration = Duration::from_millis(25);

/// Protocol-agnostic direct remote transport client.
pub(in crate::remote) struct DirectClient(DirectClientKind);

enum DirectClientKind {
    Sftp(SftpClient),
    WebDav(WebDavClient),
    S3(S3Client),
}

impl DirectClient {
    pub(super) fn build(
        profile: &DirectProfile,
        secret: Zeroizing<String>,
    ) -> Result<Self, AppError> {
        match profile.protocol {
            DirectProtocol::Sftp => Ok(Self(DirectClientKind::Sftp(SftpClient::new(
                profile, secret,
            )?))),
            DirectProtocol::WebDav => Ok(Self(DirectClientKind::WebDav(WebDavClient::new(
                profile, secret,
            )?))),
            DirectProtocol::S3 => Ok(Self(DirectClientKind::S3(S3Client::new(profile, secret)?))),
        }
    }

    /// For SFTP, runs the SSH handshake and returns `Some(challenge)` if the
    /// server's host key is unknown or changed (refusing auth).
    pub(super) async fn check_host_key_if_sftp(
        &self,
    ) -> Result<Option<DirectHostKeyChallenge>, AppError> {
        match &self.0 {
            DirectClientKind::Sftp(s) => match s.connect_or_challenge().await? {
                Ok(_) => Ok(None),
                Err(ch) => Ok(Some(ch)),
            },
            DirectClientKind::WebDav(_) | DirectClientKind::S3(_) => Ok(None),
        }
    }

    pub(super) async fn list_dir(
        &self,
        subdir: Option<&str>,
    ) -> Result<Vec<RemoteEntry>, AppError> {
        match &self.0 {
            DirectClientKind::Sftp(c) => c.list_dir(subdir).await,
            DirectClientKind::WebDav(c) => c.list_dir(subdir).await,
            DirectClientKind::S3(c) => c.list_dir(subdir).await,
        }
    }

    pub(super) async fn read_small(
        &self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, AppError> {
        match &self.0 {
            DirectClientKind::Sftp(c) => c.read_small(rel_path, max_bytes).await,
            DirectClientKind::WebDav(c) => c.read_small(rel_path, max_bytes).await,
            DirectClientKind::S3(c) => c.read_small(rel_path, max_bytes).await,
        }
    }

    pub(super) async fn read_pack_range(
        &self,
        pack_file: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, AppError> {
        match &self.0 {
            DirectClientKind::Sftp(c) => c.read_pack_range(pack_file, offset, len).await,
            DirectClientKind::WebDav(c) => c.read_pack_range(pack_file, offset, len).await,
            DirectClientKind::S3(c) => c.read_pack_range(pack_file, offset, len).await,
        }
    }

    pub(super) async fn close(&self) {
        match &self.0 {
            DirectClientKind::Sftp(c) => c.close().await,
            DirectClientKind::WebDav(c) => c.close(),
            DirectClientKind::S3(c) => c.close(),
        }
    }
}

/// Bounded in-RAM ciphertext page ring (FIFO/LRU eviction capped at 16 MiB).
struct RamRing {
    max_pages: usize,
    order: VecDeque<PackPage>,
    pages: HashMap<PackPage, Vec<u8>>,
}

impl RamRing {
    fn new(page_size: u32) -> Self {
        let max_pages = (RAM_RING_CAP_BYTES / (page_size.max(1) as usize)).max(1);
        Self {
            max_pages,
            order: VecDeque::with_capacity(max_pages.min(1024)),
            pages: HashMap::new(),
        }
    }

    fn get(&self, page: PackPage) -> Option<Vec<u8>> {
        self.pages.get(&page).cloned()
    }

    fn has(&self, page: PackPage) -> bool {
        self.pages.contains_key(&page)
    }

    fn insert(&mut self, page: PackPage, bytes: Vec<u8>) {
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.pages.entry(page) {
            e.insert(bytes);
            return;
        }
        while self.pages.len() >= self.max_pages {
            if let Some(oldest) = self.order.pop_front() {
                self.pages.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(page);
        self.pages.insert(page, bytes);
    }

    fn remove(&mut self, page: PackPage) {
        if self.pages.remove(&page).is_some() {
            self.order.retain(|p| *p != page);
        }
    }

    fn retain_packs(&mut self, keep: &HashSet<[u8; 16]>) {
        self.pages.retain(|p, _| keep.contains(&p.pack));
        self.order.retain(|p| keep.contains(&p.pack));
    }

    fn clear(&mut self) {
        self.pages.clear();
        self.order.clear();
    }
}

/// `PackSource` backed by a direct remote client (`Sftp` / `WebDav` / `S3`),
/// a 16 MiB in-RAM ciphertext ring, and an optional disk `PageCache`.
pub(crate) struct DirectFetcher {
    client: Arc<DirectClient>,
    page_size: u32,
    /// `None` while nothing is to be kept on the disk.
    cache: RwLock<Option<Arc<PageCache>>>,
    ram: Mutex<RamRing>,
    packs: RwLock<HashMap<[u8; 16], u64>>,
    closed: AtomicBool,
    paused_until: Mutex<Option<Instant>>,
    cancel_notify: Arc<Notify>,
    failures: AtomicU64,
}

impl DirectFetcher {
    pub(super) fn new(
        client: Arc<DirectClient>,
        page_size: u32,
        cache: Option<PageCache>,
        packs: HashMap<[u8; 16], u64>,
    ) -> Self {
        let ids: HashSet<[u8; 16]> = packs.keys().copied().collect();
        if let Some(ref c) = cache {
            c.keep_only(&ids);
        }
        Self {
            client,
            page_size,
            cache: RwLock::new(cache.map(Arc::new)),
            ram: Mutex::new(RamRing::new(page_size)),
            packs: RwLock::new(packs),
            closed: AtomicBool::new(false),
            paused_until: Mutex::new(None),
            cancel_notify: Arc::new(Notify::new()),
            failures: AtomicU64::new(0),
        }
    }

    pub(crate) fn client(&self) -> Arc<DirectClient> {
        Arc::clone(&self.client)
    }

    pub(crate) fn page_size(&self) -> u32 {
        self.page_size
    }

    fn cache(&self) -> Option<Arc<PageCache>> {
        crate::rw_read(&self.cache).clone()
    }

    /// From now on, pages are kept here. The caller deletes the files of the
    /// last one if they are not to stay.
    pub(in crate::remote) fn set_cache(&self, cache: Option<PageCache>) {
        *crate::rw_write(&self.cache) = cache.map(Arc::new);
    }

    pub(crate) fn set_packs(&self, packs: HashMap<[u8; 16], u64>) {
        let ids: HashSet<[u8; 16]> = packs.keys().copied().collect();
        if let Some(c) = self.cache() {
            c.keep_only(&ids);
        }
        guard(&self.ram).retain_packs(&ids);
        *crate::rw_write(&self.packs) = packs;
    }

    pub(crate) fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }

    pub(crate) fn cached_bytes(&self) -> u64 {
        self.cache().map_or(0, |c| c.bytes())
    }

    pub(crate) fn forget_all(&self) {
        guard(&self.ram).clear();
        if let Some(c) = self.cache() {
            c.clear();
        }
    }

    pub(crate) fn interrupt(&self) {
        *guard(&self.paused_until) = Some(Instant::now() + INTERRUPT_PAUSE);
        self.cancel_notify.notify_waiters();
    }

    pub(crate) fn close(&self) {
        let was_closed = self.closed.swap(true, Ordering::SeqCst);
        guard(&self.ram).clear();
        self.cancel_notify.notify_waiters();
        if !was_closed {
            let client = Arc::clone(&self.client);
            runtime().spawn(async move {
                client.close().await;
            });
        }
    }

    fn is_stopped(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
            || guard(&self.paused_until).is_some_and(|until| Instant::now() < until)
    }

    fn pack_len(&self, pack: &[u8; 16]) -> Option<u64> {
        crate::rw_read(&self.packs).get(pack).copied()
    }

    fn is_cached(&self, page: PackPage) -> bool {
        guard(&self.ram).has(page) || self.cache().is_some_and(|c| c.has(page))
    }

    /// Computes how many contiguous pages in `page.pack` starting at
    /// `page.index` should be fetched in one coalesced network range read.
    fn coalesce_count(&self, page: PackPage, pack_bytes: u64, ahead: Ahead<'_>) -> u32 {
        let page_size = u64::from(self.page_size);
        let window_bytes = if ahead.needed() * (self.page_size as usize) > DEFAULT_COALESCE_BYTES {
            STREAM_COALESCE_BYTES
        } else {
            DEFAULT_COALESCE_BYTES
        };
        let max_pages = (window_bytes / (self.page_size as usize)).max(1) as u32;
        let mut count = 1u32;
        for next in ahead.pages() {
            if count >= max_pages {
                break;
            }
            if next.pack != page.pack || next.index != page.index + count {
                break;
            }
            let end = u64::from(next.index + 1) * page_size;
            if end > pack_bytes {
                break;
            }
            if self.is_cached(next) {
                break;
            }
            count += 1;
        }
        count
    }

    fn fetch_coalesced(
        &self,
        page: PackPage,
        count: u32,
        caller_cancel: Option<Arc<AtomicBool>>,
    ) -> Result<Vec<u8>, SourceError> {
        let page_size = self.page_size as usize;
        let offset = u64::from(page.index) * u64::from(self.page_size);
        let total_len = (count as usize) * page_size;
        let file_name = pack_name(&page.pack);

        let client = Arc::clone(&self.client);
        let notify = Arc::clone(&self.cancel_notify);

        let result = runtime().block_on(async move {
            let fut = client.read_pack_range(&file_name, offset, total_len);
            tokio::pin!(fut);
            let notified = notify.notified();
            tokio::pin!(notified);

            if self.is_stopped()
                || caller_cancel
                    .as_ref()
                    .is_some_and(|f| f.load(Ordering::SeqCst))
            {
                return Err(SourceError::Unreachable);
            }

            loop {
                tokio::select! {
                    biased;
                    _ = &mut notified => {
                        return Err(SourceError::Unreachable);
                    }
                    res = &mut fut => {
                        return match res {
                            Ok(bytes) if bytes.len() == total_len => Ok(bytes),
                            Ok(_) => Err(SourceError::NotHere),
                            Err(e) if e.code == Problem::NotFound.code() => Err(SourceError::NotHere),
                            Err(_) => Err(SourceError::Unreachable),
                        };
                    }
                    _ = tokio::time::sleep(CANCEL_POLL) => {
                        if self.is_stopped()
                            || caller_cancel
                                .as_ref()
                                .is_some_and(|f| f.load(Ordering::SeqCst))
                        {
                            return Err(SourceError::Unreachable);
                        }
                    }
                }
            }
        })?;

        if self.is_stopped() {
            return Err(SourceError::Unreachable);
        }

        let mut requested_page = None;
        for i in 0..count {
            let start = (i as usize) * page_size;
            let slice = &result[start..start + page_size];
            let p = PackPage {
                pack: page.pack,
                index: page.index + i,
            };
            if let Some(cache) = self.cache() {
                let _ = cache.write(p, slice);
            }
            if i == 0 {
                requested_page = Some(slice.to_vec());
            }
            guard(&self.ram).insert(p, slice.to_vec());
        }

        requested_page.ok_or(SourceError::Unreachable)
    }
}

impl Drop for DirectFetcher {
    fn drop(&mut self) {
        self.close();
    }
}

impl PackSource for DirectFetcher {
    fn packs(&self) -> Vec<([u8; 16], u64)> {
        crate::rw_read(&self.packs)
            .iter()
            .map(|(id, bytes)| (*id, *bytes))
            .collect()
    }

    fn read(&self, page: PackPage, ahead: Ahead<'_>) -> Result<Vec<u8>, SourceError> {
        let Some(pack_bytes) = self.pack_len(&page.pack) else {
            return Err(SourceError::NotHere);
        };
        let end = (u64::from(page.index) + 1) * u64::from(self.page_size);
        if end > pack_bytes {
            return Err(SourceError::NotHere);
        }
        if self.is_stopped() || fetch::is_cancelled() {
            self.failures.fetch_add(1, Ordering::Relaxed);
            return Err(SourceError::Unreachable);
        }

        // 1. RAM ciphertext ring hit.
        if let Some(bytes) = guard(&self.ram).get(page) {
            return Ok(bytes);
        }

        // 2. Shared sparse encrypted disk PageCache hit (if enabled).
        if let Some(cache) = self.cache()
            && let Some(bytes) = cache.read(page)
        {
            guard(&self.ram).insert(page, bytes.clone());
            return Ok(bytes);
        }

        // 3. Cache miss -> coalesced multi-page range read.
        let count = self.coalesce_count(page, pack_bytes, ahead);
        let caller_cancel = fetch::cancel_flag();
        let res = self.fetch_coalesced(page, count, caller_cancel);
        if res == Err(SourceError::Unreachable) {
            self.failures.fetch_add(1, Ordering::Relaxed);
        }
        res
    }

    fn forget(&self, page: PackPage) -> bool {
        guard(&self.ram).remove(page);
        if let Some(cache) = self.cache() {
            cache.forget(page);
        }
        true
    }
}
