//! The pages that were fetched already, as files in the app's own folder.
//!
//! They are kept as they came, encrypted, one file per pack with each page at
//! its place in it. What was not fetched is a hole in the file. A page starts
//! with 16 random bytes, so one that starts with zeros is not there. A page
//! that was only written in part (the phone ran out of power) does not pass
//! its check in pyxis-core, and is fetched again.
//!
//! A pack never changes, so a page in here is never out of date.

use crate::guard;
use pyxis_core::container::PackPage;
use pyxis_core::store;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

type PackId = [u8; 16];

/// Length of the random bytes that a page starts with.
const RANDOM_LEN: usize = 16;
/// Files that stay open.
const MAX_OPEN: usize = 16;

/// One bit for each page of a pack, of which there are at most 256.
#[derive(Clone, Copy, Default)]
struct Pages([u64; 4]);

impl Pages {
    fn has(&self, index: u32) -> bool {
        (self.0.get(index as usize / 64)).is_some_and(|bits| bits >> (index % 64) & 1 == 1)
    }

    /// Whether that is a change.
    fn set(&mut self, index: u32, there: bool) -> bool {
        let before = self.has(index);
        if let Some(bits) = self.0.get_mut(index as usize / 64) {
            let bit = 1 << (index % 64);
            *bits = if there { *bits | bit } else { *bits & !bit };
        }
        self.has(index) != before
    }
}

struct Entry {
    /// What the file takes on the disk.
    bytes: u64,
    /// The higher, the later it was used.
    used: u64,
    /// Which pages it has, once somebody asked.
    pages: Option<Pages>,
    file: Option<Arc<File>>,
}

#[derive(Default)]
struct State {
    packs: HashMap<PackId, Entry>,
    bytes: u64,
    clock: u64,
}

pub(super) struct PageCache {
    dir: PathBuf,
    page_size: u32,
    /// The packs that were not used for the longest time are deleted when
    /// there is more than this.
    limit: u64,
    state: Mutex<State>,
}

impl PageCache {
    /// `dir` is only for this, and is made if it is not there.
    pub(super) fn open(dir: PathBuf, page_size: u32, limit: u64) -> io::Result<PageCache> {
        fs::create_dir_all(&dir)?;
        let mut found = Vec::new();
        for item in fs::read_dir(&dir)?.flatten() {
            let id = item.file_name().to_str().and_then(store::from_hex);
            // Not `item.metadata()`: on Windows that is what the folder says,
            // and it says 0 bytes until everybody has closed the file.
            let (Some(id), Ok(meta)) = (id, fs::symlink_metadata(item.path())) else {
                continue;
            };
            let time = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            found.push((time, id, bytes_on_disk(&meta)));
        }
        found.sort_unstable();
        let mut state = State::default();
        for (_, id, bytes) in found {
            state.clock += 1;
            state.bytes += bytes;
            let entry = Entry {
                bytes,
                used: state.clock,
                pages: None,
                file: None,
            };
            state.packs.insert(id, entry);
        }
        Ok(PageCache {
            dir,
            page_size,
            limit,
            state: Mutex::new(state),
        })
    }

    /// Deletes what is over the limit, which may be lower than the last time.
    pub(super) fn trim(&self) {
        self.shrink(&mut guard(&self.state), None);
    }

    pub(super) fn has(&self, page: PackPage) -> bool {
        self.find(page).is_some()
    }

    /// The page, if it is here.
    pub(super) fn read(&self, page: PackPage) -> Option<Vec<u8>> {
        let file = self.find(page)?;
        let mut bytes = vec![0; self.page_size as usize];
        match read_exact_at(&file, &mut bytes, self.offset(page)) {
            Ok(()) => Some(bytes),
            // The file was cut off or deleted by somebody else.
            Err(_) => {
                self.forget(page);
                None
            }
        }
    }

    /// Keeps a page. If that fails, it is just fetched again next time.
    pub(super) fn write(&self, page: PackPage, bytes: &[u8]) -> io::Result<()> {
        let file = {
            let mut state = guard(&self.state);
            self.entry(&mut state, page.pack, true)?
        };
        let Some(file) = file else { return Ok(()) };
        write_all_at(&file, bytes, self.offset(page))?;
        let mut state = guard(&self.state);
        let state = &mut *state;
        if let Some(entry) = state.packs.get_mut(&page.pack)
            && let Some(pages) = &mut entry.pages
            && pages.set(page.index, true)
        {
            let len = u64::from(self.page_size);
            entry.bytes += len;
            state.bytes += len;
        }
        self.shrink(state, Some(page.pack));
        Ok(())
    }

    /// The page is not right. Whether it was here.
    pub(super) fn forget(&self, page: PackPage) -> bool {
        let mut state = guard(&self.state);
        let state = &mut *state;
        let Some(entry) = state.packs.get_mut(&page.pack) else {
            return false;
        };
        let was_here = (entry.pages.as_mut()).is_some_and(|pages| pages.set(page.index, false));
        if was_here {
            let len = u64::from(self.page_size);
            entry.bytes = entry.bytes.saturating_sub(len);
            state.bytes = state.bytes.saturating_sub(len);
        }
        was_here
    }

    /// Deletes all packs but these: the others are not in the vault any more.
    pub(super) fn keep_only(&self, ids: &HashSet<PackId>) {
        let mut state = guard(&self.state);
        let gone: Vec<PackId> = (state.packs.keys().filter(|id| !ids.contains(*id)))
            .copied()
            .collect();
        for id in gone {
            self.delete(&mut state, &id);
        }
    }

    /// The pack is not in the vault any more.
    pub(super) fn remove(&self, id: &PackId) {
        self.delete(&mut guard(&self.state), id);
    }

    pub(super) fn clear(&self) {
        self.keep_only(&HashSet::new());
    }

    pub(super) fn bytes(&self) -> u64 {
        guard(&self.state).bytes
    }

    fn offset(&self, page: PackPage) -> u64 {
        u64::from(page.index) * u64::from(self.page_size)
    }

    /// The file with this page, if it is there.
    fn find(&self, page: PackPage) -> Option<Arc<File>> {
        let mut state = guard(&self.state);
        let file = self.entry(&mut state, page.pack, false).ok()??;
        let pages = state.packs.get(&page.pack)?.pages?;
        pages.has(page.index).then_some(file)
    }

    /// Opens the file of a pack, or makes it, and finds out what is in it.
    /// `None` if it is not there and is not to be made.
    fn entry(&self, state: &mut State, id: PackId, make: bool) -> io::Result<Option<Arc<File>>> {
        if !make && !state.packs.contains_key(&id) {
            return Ok(None);
        }
        state.clock += 1;
        let clock = state.clock;
        let entry = state.packs.entry(id).or_insert(Entry {
            bytes: 0,
            used: clock,
            pages: None,
            file: None,
        });
        entry.used = clock;
        if let (Some(file), Some(_)) = (&entry.file, &entry.pages) {
            return Ok(Some(file.clone()));
        }
        let opened = OpenOptions::new()
            .read(true)
            .write(true)
            .create(make)
            .truncate(false)
            .open(self.dir.join(store::to_hex(&id)))
            .and_then(|file| {
                // For the order at the next start.
                file.set_modified(SystemTime::now())?;
                let pages = match entry.pages {
                    Some(pages) => pages,
                    None => self.look(&file)?,
                };
                Ok((Arc::new(file), pages))
            });
        match opened {
            Ok((file, pages)) => {
                entry.pages = Some(pages);
                entry.file = Some(file.clone());
                Self::close_oldest(state);
                Ok(Some(file))
            }
            Err(e) => {
                if let Some(entry) = state.packs.remove(&id) {
                    state.bytes = state.bytes.saturating_sub(entry.bytes);
                }
                Err(e)
            }
        }
    }

    /// Which pages the file has.
    fn look(&self, file: &File) -> io::Result<Pages> {
        let mut pages = Pages::default();
        let page_size = u64::from(self.page_size);
        let count = (file.metadata()?.len() / page_size).min(256) as u32;
        for index in 0..count {
            let mut start = [0; RANDOM_LEN];
            read_exact_at(file, &mut start, u64::from(index) * page_size)?;
            pages.set(index, start != [0; RANDOM_LEN]);
        }
        Ok(pages)
    }

    fn close_oldest(state: &mut State) {
        let open = || state.packs.iter().filter(|(_, entry)| entry.file.is_some());
        if open().count() <= MAX_OPEN {
            return;
        }
        let oldest = open()
            .min_by_key(|(_, entry)| entry.used)
            .map(|(id, _)| *id);
        if let Some(entry) = oldest.and_then(|id| state.packs.get_mut(&id)) {
            entry.file = None;
        }
    }

    fn shrink(&self, state: &mut State, keep: Option<PackId>) {
        while state.bytes > self.limit {
            let oldest = (state.packs.iter())
                .filter(|(id, _)| Some(**id) != keep)
                .min_by_key(|(_, entry)| entry.used)
                .map(|(id, _)| *id);
            let Some(id) = oldest else { return };
            self.delete(state, &id);
        }
    }

    fn delete(&self, state: &mut State, id: &PackId) {
        if let Some(entry) = state.packs.remove(id) {
            state.bytes = state.bytes.saturating_sub(entry.bytes);
        }
        // If it stays, it is found again at the next start.
        let _ = fs::remove_file(self.dir.join(store::to_hex(id)));
    }
}

/// Holes take no space.
#[cfg(unix)]
pub(super) fn bytes_on_disk(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.blocks() * 512
}

#[cfg(not(unix))]
pub(super) fn bytes_on_disk(meta: &fs::Metadata) -> u64 {
    meta.len()
}

#[cfg(unix)]
fn read_exact_at(file: &File, bytes: &mut [u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, bytes, offset)
}

#[cfg(unix)]
fn write_all_at(file: &File, bytes: &[u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(file, bytes, offset)
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut bytes: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !bytes.is_empty() {
        let n = file.seek_read(bytes, offset)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        bytes = &mut bytes[n..];
        offset += n as u64;
    }
    Ok(())
}

#[cfg(windows)]
fn write_all_at(file: &File, mut bytes: &[u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !bytes.is_empty() {
        let n = file.seek_write(bytes, offset)?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[n..];
        offset += n as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: u32 = 4096;

    fn page(pack: u8, index: u32) -> PackPage {
        PackPage {
            pack: [pack; 16],
            index,
        }
    }

    fn open(dir: &tempfile::TempDir, pages: u64) -> PageCache {
        PageCache::open(dir.path().join("pages"), PAGE, pages * u64::from(PAGE)).unwrap()
    }

    fn bytes(n: u8) -> Vec<u8> {
        vec![n; PAGE as usize]
    }

    #[test]
    fn a_page_that_was_written_is_there_also_later() {
        let dir = tempfile::tempdir().unwrap();
        let cache = open(&dir, 100);
        assert!(cache.read(page(1, 5)).is_none());
        cache.write(page(1, 5), &bytes(9)).unwrap();
        cache.write(page(1, 255), &bytes(8)).unwrap();
        for cache in [cache, open(&dir, 100)] {
            assert_eq!(cache.read(page(1, 5)), Some(bytes(9)));
            assert_eq!(cache.read(page(1, 255)), Some(bytes(8)));
            assert!(!cache.has(page(1, 4)));
            assert!(!cache.has(page(1, 256)));
            assert!(!cache.has(page(2, 5)));
        }
    }

    #[test]
    fn a_page_that_is_not_right_is_not_there_any_more() {
        let dir = tempfile::tempdir().unwrap();
        let cache = open(&dir, 100);
        cache.write(page(1, 0), &bytes(1)).unwrap();
        cache.write(page(1, 1), &bytes(1)).unwrap();
        assert!(cache.forget(page(1, 0)));
        assert!(!cache.forget(page(1, 0)));
        assert!(!cache.has(page(1, 0)) && cache.has(page(1, 1)));
        cache.write(page(1, 0), &bytes(2)).unwrap();
        assert_eq!(cache.read(page(1, 0)), Some(bytes(2)));
        // Cut off by a crash.
        let file = OpenOptions::new()
            .write(true)
            .open(dir.path().join("pages").join("01".repeat(16)))
            .unwrap();
        file.set_len(u64::from(PAGE) + 100).unwrap();
        assert!(cache.read(page(1, 1)).is_none());
        assert!(!open(&dir, 100).has(page(1, 1)));
    }

    #[test]
    fn it_deletes_what_was_not_used_for_longest() {
        let dir = tempfile::tempdir().unwrap();
        let cache = open(&dir, 4);
        for pack in 1..=4 {
            cache.write(page(pack, 0), &bytes(1)).unwrap();
        }
        assert!(cache.has(page(1, 0)));
        cache.write(page(5, 0), &bytes(1)).unwrap();
        let here = |cache: &PageCache| (1..=5).map(|n| cache.has(page(n, 0))).collect::<Vec<_>>();
        assert_eq!(here(&cache), [true, false, true, true, true]);
        assert_eq!(cache.bytes(), 4 * u64::from(PAGE));

        cache.keep_only(&HashSet::from([[3; 16]]));
        assert_eq!(here(&cache), [false, false, true, false, false]);
        cache.clear();
        assert_eq!(cache.bytes(), 0);
        assert_eq!(fs::read_dir(dir.path().join("pages")).unwrap().count(), 0);
    }

    #[test]
    fn more_packs_than_files_that_stay_open() {
        let dir = tempfile::tempdir().unwrap();
        let cache = open(&dir, 1000);
        for pack in 1..=60 {
            cache.write(page(pack, 3), &bytes(pack)).unwrap();
        }
        for pack in 1..=60 {
            assert_eq!(cache.read(page(pack, 3)), Some(bytes(pack)));
        }
        let open = |cache: &PageCache| {
            let state = guard(&cache.state);
            state.packs.values().filter(|p| p.file.is_some()).count()
        };
        assert_eq!(open(&cache), MAX_OPEN);
    }
}
