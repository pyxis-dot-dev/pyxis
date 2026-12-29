//! Fetches the pages of packs through another app.
//!
//! That app may take seconds to open a file, reads a file fast only from one
//! page to the next, and may never answer. So a few threads do the reading.
//! Whoever needs a page waits for them, but not for ever, and not after the
//! vault was locked. While a file is read from its start to its end, its next
//! pages are fetched before anybody asks for them.
//!
//! Everything here is encrypted. The threads have no key.

use super::cache::PageCache;
use crate::errors::AppError;
use crate::guard;
use pyxis_core::container::{Ahead, PackPage, PackSource, SourceError};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

type PackId = [u8; 16];

/// How much is fetched ahead of what is read now, if it will be read for sure,
/// and if it only seems so.
const SURE_AHEAD: u32 = 8 * 1024 * 1024;
const MAYBE_AHEAD: u32 = 4 * 1024 * 1024;
/// Fetched pages that stay in memory, so they do not get lost if they can't be
/// written to the cache.
const RECENT: u32 = 24 * 1024 * 1024;
/// Files that stay open while nobody reads them. Each may be a connection to
/// the server.
const MAX_IDLE: usize = 3;
/// Files that are being read from one page to the next.
const MAX_STREAKS: usize = 8;
/// For how long.
const IDLE_FOR: Duration = Duration::from_secs(60);
/// Threads that were given up because their file never answered. With more,
/// nothing is fetched until one of them comes back.
const MAX_STUCK: usize = 6;
/// How often somebody who waits looks whether the wait was cancelled.
const LOOK_EVERY: Duration = Duration::from_millis(100);

/// Opens a file of the vault for reading, by its address.
pub(super) type Opener = Arc<dyn Fn(&str) -> Result<File, AppError> + Send + Sync>;

#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    pub(super) threads: usize,
    /// How long nothing may arrive.
    pub(super) patience: Duration,
    /// How long all reads fail after [`Fetcher::interrupt`].
    pub(super) pause: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            threads: 3,
            patience: Duration::from_secs(30),
            pause: Duration::from_secs(2),
        }
    }
}

/// A pack that the server has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RemotePack {
    pub(super) uri: Arc<str>,
    pub(super) bytes: u64,
}

thread_local! {
    static CANCELLED: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}

/// Runs `f`, in which no read waits any more once `cancelled` is set.
pub fn with_cancel<T>(cancelled: &Arc<AtomicBool>, f: impl FnOnce() -> T) -> T {
    /// Also if `f` panics.
    struct Restore(Option<Arc<AtomicBool>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CANCELLED.set(self.0.take());
        }
    }
    let _restore = Restore(CANCELLED.replace(Some(cancelled.clone())));
    f()
}

pub(super) fn is_cancelled() -> bool {
    CANCELLED.with_borrow(|flag| {
        flag.as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
    })
}

#[cfg(feature = "remote-direct")]
pub(super) fn cancel_flag() -> Option<Arc<AtomicBool>> {
    CANCELLED.with_borrow(Clone::clone)
}

/// The packs of a vault in another app.
pub(super) struct Fetcher(Arc<Shared>);

struct Shared {
    open: Opener,
    page_size: u32,
    limits: Limits,
    cache: PageCache,
    state: Mutex<State>,
    /// There is a page to fetch, or an end to it all.
    work: Condvar,
    /// A page has arrived or failed.
    news: Condvar,
}

#[derive(Default)]
struct State {
    packs: HashMap<PackId, RemotePack>,
    /// The pages to fetch, by when they were asked for.
    wanted: Vec<PackPage>,
    /// Those, and the ones that are being fetched.
    pages: HashMap<PackPage, Arc<Ticket>>,
    /// The last pages that arrived.
    recent: VecDeque<(PackPage, Arc<Vec<u8>>)>,
    /// Open files that no thread is reading.
    idle: Vec<Handle>,
    streaks: VecDeque<Streak>,
    /// Each thread by its number, and what it is fetching.
    threads: HashMap<u64, Option<Job>>,
    next_thread: u64,
    stuck: usize,
    last_arrival: Option<Instant>,
    paused_until: Option<Instant>,
    is_closed: bool,
    /// Reads that failed because nothing arrived.
    failures: u64,
}

struct Job {
    page: PackPage,
    /// When it was started, or something last arrived.
    since: Instant,
}

/// What became of a page that was asked for: `None` if it could not be
/// fetched. Whoever waits for the page has a copy of the `Arc`.
#[derive(Default)]
struct Ticket(OnceLock<Option<Arc<Vec<u8>>>>);

/// Somebody reads a file from one page to the next.
struct Streak {
    last: PackPage,
    next: Option<PackPage>,
    len: u32,
}

/// An open pack.
struct Handle {
    pack: PackId,
    file: File,
    /// The page at which the file is.
    at: u32,
    /// If not, it is a pipe, which only goes forward.
    can_seek: bool,
    used: Instant,
}

impl Handle {
    /// Whether it can get to this page.
    fn fits(&self, page: PackPage) -> bool {
        self.pack == page.pack && (self.can_seek || self.at <= page.index)
    }
}

impl State {
    fn is_stopped(&self) -> bool {
        self.is_closed
            || self
                .paused_until
                .is_some_and(|until| Instant::now() < until)
    }

    /// Asks for this page, if nobody did.
    fn want(&mut self, page: PackPage) -> Arc<Ticket> {
        let ticket = self.pages.entry(page).or_insert_with(|| {
            self.wanted.push(page);
            Arc::default()
        });
        ticket.clone()
    }

    fn recent(&self, page: PackPage) -> Option<Arc<Vec<u8>>> {
        let found = self.recent.iter().find(|(p, _)| *p == page);
        found.map(|(_, bytes)| bytes.clone())
    }

    /// How many pages in a row were read before this one.
    fn streak(&mut self, page: PackPage, next: Option<PackPage>) -> u32 {
        let at = (self.streaks.iter()).position(|s| s.last == page || s.next == Some(page));
        let streak = at.and_then(|at| self.streaks.remove(at));
        let len = streak.map_or(0, |s| s.len + u32::from(s.next == Some(page)));
        let last = page;
        self.streaks.push_back(Streak { last, next, len });
        if self.streaks.len() > MAX_STREAKS {
            self.streaks.pop_front();
        }
        len
    }

    /// Whether somebody waits for this page.
    fn is_urgent(&self, page: &PackPage) -> bool {
        (self.pages.get(page)).is_some_and(|ticket| Arc::strong_count(ticket) > 1)
    }

    /// The page that a thread fetches after it has fetched `last`. Pages that
    /// follow each other are left to one thread.
    fn next_job(&mut self, last: Option<PackPage>) -> Option<PackPage> {
        let on = last.map(|last| PackPage {
            index: last.index + 1,
            ..last
        });
        let on = on.filter(|page| self.wanted.contains(page));
        let is_first = |page: &&PackPage| {
            let before = page.index.checked_sub(1);
            !before.is_some_and(|index| self.pages.contains_key(&PackPage { index, ..**page }))
        };
        let mut starts = self.wanted.iter().filter(is_first);
        let urgent = || {
            self.wanted
                .iter()
                .filter(is_first)
                .find(|page| self.is_urgent(page))
        };
        let page = match on {
            Some(page) if self.is_urgent(&page) => Some(page),
            on => urgent().copied().or(on).or_else(|| starts.next().copied()),
        }?;
        self.wanted.retain(|wanted| *wanted != page);
        Some(page)
    }

    /// The open file that is best for this page.
    fn take_idle(&mut self, page: PackPage) -> Option<Handle> {
        let (best, _) = (self.idle.iter().enumerate())
            .filter(|(_, handle)| handle.fits(page))
            .min_by_key(|(_, handle)| handle.at.abs_diff(page.index))?;
        Some(self.idle.swap_remove(best))
    }

    fn arrived(&mut self, page: PackPage, bytes: Arc<Vec<u8>>, page_size: u32) {
        if self.is_closed {
            return;
        }
        self.last_arrival = Some(Instant::now());
        self.wanted.retain(|wanted| *wanted != page);
        if let Some(ticket) = self.pages.remove(&page) {
            let _ = ticket.0.set(Some(bytes.clone()));
        }
        self.recent.push_back((page, bytes));
        if self.recent.len() > (RECENT / page_size) as usize {
            self.recent.pop_front();
        }
    }

    /// Nothing of this pack can be fetched now.
    fn failed(&mut self, pack: PackId) {
        self.wanted.retain(|page| page.pack != pack);
        for (_, ticket) in self.pages.extract_if(|page, _| page.pack == pack) {
            let _ = ticket.0.set(None);
        }
    }

    /// Since when a thread is busy with this page.
    fn fetching_since(&self, page: PackPage) -> Option<Instant> {
        let job = (self.threads.values().flatten()).find(|job| job.page == page);
        job.map(|job| job.since)
    }

    /// Gives up the threads for which nothing has arrived for so long. A
    /// connection can be dead without anybody saying so. Then the ones that
    /// are open and not in use probably are too, and are to be closed.
    fn give_up_stuck(&mut self, now: Instant, patience: Duration) -> Vec<Handle> {
        let is_stuck = |job: &Option<Job>| {
            (job.as_ref()).is_some_and(|job| now.duration_since(job.since) >= patience)
        };
        let stuck: Vec<Job> = (self.threads.extract_if(|_, job| is_stuck(job)))
            .filter_map(|(_, job)| job)
            .collect();
        if stuck.is_empty() {
            return Vec::new();
        }
        self.stuck += stuck.len();
        for job in stuck {
            if let Some(ticket) = self.pages.remove(&job.page) {
                let _ = ticket.0.set(None);
            }
        }
        std::mem::take(&mut self.idle)
    }

    /// The files that are to be closed.
    fn too_idle(&mut self) -> Vec<Handle> {
        self.idle.sort_unstable_by_key(|handle| handle.used);
        let many = self.idle.len().saturating_sub(MAX_IDLE);
        let old = (self.idle.iter()).filter(|handle| handle.used.elapsed() >= IDLE_FOR);
        let count = many.max(old.count());
        self.idle.drain(..count).collect()
    }
}

impl Fetcher {
    pub(super) fn new(open: Opener, page_size: u32, cache: PageCache, limits: Limits) -> Fetcher {
        Fetcher(Arc::new(Shared {
            open,
            page_size,
            limits,
            cache,
            state: Mutex::default(),
            work: Condvar::new(),
            news: Condvar::new(),
        }))
    }

    /// These are all the packs there are now.
    pub(super) fn set_packs(&self, packs: HashMap<PackId, RemotePack>) {
        let ids: HashSet<PackId> = packs.keys().copied().collect();
        self.0.cache.keep_only(&ids);
        guard(&self.0.state).packs = packs;
    }

    /// There is one more, with these bytes. They need not be fetched any more.
    pub(super) fn add_pack(&self, id: PackId, uri: &str, bytes: &[u8]) {
        for (index, page) in (0..).zip(bytes.chunks_exact(self.0.page_size as usize)) {
            // If that fails, they are fetched when they are needed.
            if self
                .0
                .cache
                .write(PackPage { pack: id, index }, page)
                .is_err()
            {
                break;
            }
        }
        let (uri, bytes) = (uri.into(), bytes.len() as u64);
        (guard(&self.0.state).packs).insert(id, RemotePack { uri, bytes });
    }

    /// This one is not in the vault any more. Returns it if it is there.
    pub(super) fn remove_pack(&self, id: &PackId) -> Option<RemotePack> {
        let pack = guard(&self.0.state).packs.remove(id);
        self.0.cache.remove(id);
        pack
    }

    /// How many reads have failed because nothing arrived.
    pub(super) fn failures(&self) -> u64 {
        guard(&self.0.state).failures
    }

    pub(super) fn cached_bytes(&self) -> u64 {
        self.0.cache.bytes()
    }

    /// Deletes what was fetched, and closes the files. It is fetched again when
    /// it is needed.
    pub(super) fn forget_all(&self) {
        let idle = {
            let mut state = guard(&self.0.state);
            state.recent.clear();
            std::mem::take(&mut state.idle)
        };
        close_files(idle);
        self.0.cache.clear();
    }

    /// All reads that wait now fail at once, and those of the next moment.
    /// Then nobody holds up what is about to lock the vault.
    pub(super) fn interrupt(&self) {
        guard(&self.0.state).paused_until = Some(Instant::now() + self.0.limits.pause);
        self.0.news.notify_all();
    }

    /// What [`interrupt`](Self::interrupt) was for did not happen.
    pub(super) fn resume(&self) {
        guard(&self.0.state).paused_until = None;
    }

    /// Nothing is fetched any more, and all reads fail.
    pub(super) fn close(&self) {
        let idle = {
            let mut state = guard(&self.0.state);
            state.is_closed = true;
            state.wanted.clear();
            state.pages.clear();
            state.recent.clear();
            std::mem::take(&mut state.idle)
        };
        self.0.work.notify_all();
        self.0.news.notify_all();
        close_files(idle);
    }
}

/// Closes files whose app may not answer any more. Nobody waits for that.
fn close_files(files: Vec<Handle>) {
    if files.is_empty() {
        return;
    }
    let thread = std::thread::Builder::new().name("pyxis-close".into());
    // Without a thread they are closed right here.
    let _ = thread.spawn(move || drop(files));
}

impl Drop for Fetcher {
    fn drop(&mut self) {
        self.close();
    }
}

impl PackSource for Fetcher {
    fn packs(&self) -> Vec<(PackId, u64)> {
        let state = guard(&self.0.state);
        state.packs.iter().map(|(id, p)| (*id, p.bytes)).collect()
    }

    fn read(&self, page: PackPage, ahead: Ahead<'_>) -> Result<Vec<u8>, SourceError> {
        let result = self.0.read(page, ahead);
        if result == Err(SourceError::Unreachable) {
            guard(&self.0.state).failures += 1;
        }
        result
    }

    fn forget(&self, page: PackPage) -> bool {
        guard(&self.0.state).recent.retain(|(p, _)| *p != page);
        self.0.cache.forget(page);
        true
    }
}

impl Shared {
    fn read(self: &Arc<Self>, page: PackPage, ahead: Ahead<'_>) -> Result<Vec<u8>, SourceError> {
        let mut state = guard(&self.state);
        if !self.exists(&state, page) {
            return Err(SourceError::NotHere);
        }
        if state.is_stopped() || is_cancelled() {
            return Err(SourceError::Unreachable);
        }
        let recent = state.recent(page);
        let is_cached = recent.is_some() || self.cache.has(page);
        let mut ticket = (!is_cached).then(|| state.want(page));
        self.fetch_ahead(&mut state, page, ahead);
        if let Some(bytes) = recent {
            return Ok(bytes.to_vec());
        }
        if is_cached {
            drop(state);
            if let Some(bytes) = self.cache.read(page) {
                return Ok(bytes);
            }
            state = guard(&self.state);
        }
        let ticket = ticket.take().unwrap_or_else(|| state.want(page));
        if !self.start_threads(&mut state) {
            return Err(SourceError::Unreachable);
        }
        self.work.notify_all();

        let started = Instant::now();
        loop {
            if let Some(outcome) = ticket.0.get() {
                let bytes = outcome.clone().ok_or(SourceError::Unreachable)?;
                drop(state);
                return Ok(bytes.to_vec());
            }
            let now = Instant::now();
            let dead = state.give_up_stuck(now, self.limits.patience);
            if !dead.is_empty() || state.threads.len() < self.limits.threads {
                close_files(dead);
                self.start_threads(&mut state);
                self.news.notify_all();
            }
            if ticket.0.get().is_some() {
                continue;
            }
            // As long as others get their pages, the server is just slow. And
            // the thread that fetches this page gets its time: whoever leaves
            // before it is given up leaves it to the next one who wants the
            // page, for whom it then fails at once.
            let quiet_since = [state.last_arrival, state.fetching_since(page)]
                .into_iter()
                .flatten()
                .fold(started, Instant::max);
            if state.is_stopped()
                || is_cancelled()
                || now.duration_since(quiet_since) >= self.limits.patience
                || started.elapsed() >= 4 * self.limits.patience
            {
                return Err(SourceError::Unreachable);
            }
            state = (self.news.wait_timeout(state, LOOK_EVERY))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn exists(&self, state: &State, page: PackPage) -> bool {
        let end = (u64::from(page.index) + 1) * u64::from(self.page_size);
        (state.packs.get(&page.pack)).is_some_and(|pack| end <= pack.bytes)
    }

    /// Asks for the pages that are read after this one.
    fn fetch_ahead(self: &Arc<Self>, state: &mut State, page: PackPage, ahead: Ahead<'_>) {
        let pages = |bytes: u32| (bytes / self.page_size).max(1) as usize;
        let maybe = match state.streak(page, ahead.pages().next()) {
            0 => 0,
            len => (1 << len.min(16)).min(pages(MAYBE_AHEAD)),
        };
        let sure = ahead.needed().min(pages(SURE_AHEAD));
        for page in ahead.pages().take(sure.max(maybe)) {
            let is_here = state.recent(page).is_some() || self.cache.has(page);
            if !is_here && self.exists(state, page) {
                state.want(page);
            }
        }
        if !state.wanted.is_empty() && self.start_threads(state) {
            self.work.notify_all();
        }
    }

    /// Whether there are threads now to do the work.
    fn start_threads(self: &Arc<Self>, state: &mut State) -> bool {
        while state.threads.len() < self.limits.threads && state.stuck < MAX_STUCK {
            let shared = Arc::clone(self);
            let me = state.next_thread;
            let thread = std::thread::Builder::new().name("pyxis-fetch".into());
            if thread.spawn(move || shared.work(me)).is_err() {
                break;
            }
            state.next_thread += 1;
            state.threads.insert(me, None);
        }
        !state.threads.is_empty()
    }

    /// What each thread does.
    fn work(&self, me: u64) {
        let mut handle = None;
        let mut last = None;
        while let Some((page, pack)) = self.next_job(me, &mut handle, last) {
            let bytes = self.load(me, page, &pack, &mut handle).map(Arc::new);
            if let Some(bytes) = &bytes {
                // It is not needed for this read, which has the page already.
                let _ = self.cache.write(page, bytes);
            }
            last = Some((page, bytes));
        }
    }

    /// Hands out what the thread has fetched, and waits for the next page it
    /// is to fetch. Both at once: another thread would take that page, which
    /// only this one can go on to without opening the file again. `None` if
    /// the thread is to end.
    fn next_job(
        &self,
        me: u64,
        handle: &mut Option<Handle>,
        last: Option<(PackPage, Option<Arc<Vec<u8>>>)>,
    ) -> Option<(PackPage, RemotePack)> {
        let mut state = guard(&self.state);
        let was_given_up = !state.threads.contains_key(&me);
        let after = last.and_then(|(page, bytes)| {
            match bytes {
                Some(bytes) => state.arrived(page, bytes, self.page_size),
                // Somebody else may have more luck by now.
                None if was_given_up => {}
                None => state.failed(page.pack),
            }
            self.news.notify_all();
            handle.is_some().then_some(page)
        });
        if was_given_up {
            state.stuck -= 1;
            return None;
        }
        loop {
            if state.is_closed {
                state.threads.remove(&me);
                return None;
            }
            let job = state.next_job(after);
            let since = Instant::now();
            state
                .threads
                .insert(me, job.map(|page| Job { page, since }));
            if !(handle.as_ref()).is_some_and(|handle| job.is_some_and(|page| handle.fits(page))) {
                state.idle.extend(handle.take());
                *handle = job.and_then(|page| state.take_idle(page));
            }
            let too_idle = state.too_idle();
            if let Some(page) = job {
                if !state.wanted.is_empty() {
                    self.work.notify_all();
                }
                if let Some(pack) = state.packs.get(&page.pack).cloned() {
                    drop(state);
                    drop(too_idle);
                    return Some((page, pack));
                }
                state.failed(page.pack);
                self.news.notify_all();
            } else if too_idle.is_empty() {
                state = (self.work.wait_timeout(state, IDLE_FOR))
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            } else {
                // Closing a file may take a while.
                drop(state);
                drop(too_idle);
                state = guard(&self.state);
            }
        }
    }

    /// Fetches the page, if need be from a file that is opened once more: the
    /// connection of the one that is open may be gone.
    fn load(
        &self,
        me: u64,
        page: PackPage,
        pack: &RemotePack,
        mine: &mut Option<Handle>,
    ) -> Option<Vec<u8>> {
        let mut opened = 0;
        while !guard(&self.state).is_closed {
            let mut handle = match mine.take() {
                Some(handle) => handle,
                None if opened == 2 => return None,
                None => {
                    opened += 1;
                    let Ok(mut file) = (self.open)(&pack.uri) else {
                        continue;
                    };
                    let can_seek = file.stream_position().is_ok();
                    Handle {
                        pack: page.pack,
                        file,
                        at: 0,
                        can_seek,
                        used: Instant::now(),
                    }
                }
            };
            if let Ok(bytes) = self.read_page(me, &mut handle, page) {
                *mine = Some(handle);
                return Some(bytes);
            }
        }
        None
    }

    fn read_page(&self, me: u64, handle: &mut Handle, page: PackPage) -> io::Result<Vec<u8>> {
        if handle.at != page.index && handle.can_seek {
            let start = u64::from(page.index) * u64::from(self.page_size);
            handle.file.seek(SeekFrom::Start(start))?;
            handle.at = page.index;
        }
        if handle.at < page.index {
            // What is before it comes along anyway.
            let on_the_way = handle.at..page.index;
            let is_ours = |p: &PackPage| p.pack == page.pack && on_the_way.contains(&p.index);
            guard(&self.state).wanted.retain(|page| !is_ours(page));
        }
        loop {
            let mut bytes = vec![0; self.page_size as usize];
            handle.file.read_exact(&mut bytes)?;
            let index = handle.at;
            handle.at += 1;
            handle.used = Instant::now();
            if index >= page.index {
                return Ok(bytes);
            }
            let page = PackPage { index, ..page };
            let _ = self.cache.write(page, &bytes);
            let mut state = guard(&self.state);
            if state.is_closed {
                return Err(io::ErrorKind::Interrupted.into());
            }
            state.arrived(page, Arc::new(bytes), self.page_size);
            if let Some(Some(job)) = state.threads.get_mut(&me) {
                job.since = Instant::now();
            }
            self.news.notify_all();
        }
    }
}

#[cfg(test)]
mod tests;
