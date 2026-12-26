//! Noticing that another program replaced `vault.pxc` while it is open.
//!
//! A sync client installs a new version by renaming a file over ours, or by
//! writing into ours. After a rename our handle still points at the old,
//! unlinked file, so every write "works" and is gone when the handle closes.
//! After an in-place write our index is stale, so a save would overwrite
//! pages the other version uses.
//!
//! Every superblock write puts a fresh random `R` at the start of its slot,
//! so the two `R`s say exactly which commit a file is at. Before each change
//! the file is opened again by its path and must hold the `R`s we last read
//! or wrote. The change is then written through that new handle: if the file
//! was swapped for an identical one, the save goes into the file that is
//! really there.
//!
//! The same check runs again just before the superblock write and just after
//! it. A swap in the tiny gap after that last check is not seen until the
//! next change; the sync client then has two versions to handle, as it would
//! have if we had saved a moment earlier.

use super::{
    Container, ContainerError, Disk, WRITEBACK_KICK_BYTES, expected_file_len, read_at, slot_offset,
};
use crate::cipher::FILE_RANDOM_LEN;
use crate::store::{self, CONTAINER_FILE, HEADER_FILE};
use crate::vault::{EntryId, Header};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::time::{Duration, Instant};

type SlotRandom = [u8; FILE_RANDOM_LEN];

/// Which commit `vault.pxc` must be at: the `R` in each superblock slot.
#[derive(Clone, Default)]
pub(crate) struct DiskMark {
    slots: [SlotRandom; 2],
    /// Superblock writes that may be on disk although their commit was not
    /// confirmed (a failed sync, or a swap right after the write). Finding
    /// one in its slot is not a foreign change.
    unconfirmed: Vec<(u32, SlotRandom)>,
}

impl DiskMark {
    pub(crate) fn new(slots: [SlotRandom; 2]) -> DiskMark {
        DiskMark {
            slots,
            unconfirmed: Vec::new(),
        }
    }

    /// `r` is about to be written into `slot`.
    pub(crate) fn writing(&mut self, slot: u32, r: SlotRandom) {
        self.unconfirmed.push((slot, r));
    }

    /// The last superblock write is on disk, in the file at our path.
    pub(crate) fn confirm(&mut self) {
        if let Some((slot, r)) = self.unconfirmed.pop() {
            self.slots[slot as usize] = r;
        }
        self.unconfirmed.clear();
    }

    /// The `R` in `slot`: the name of the commit it holds.
    pub(crate) fn slot(&self, slot: u32) -> SlotRandom {
        self.slots[slot as usize]
    }

    /// No superblock was written yet: a container that is being created
    /// under a temporary name.
    fn is_blank(&self) -> bool {
        self.unconfirmed.is_empty() && self.slots == [SlotRandom::default(); 2]
    }

    fn matches(&self, on_disk: &[SlotRandom; 2]) -> bool {
        (0..2).all(|i| {
            on_disk[i] == self.slots[i]
                || self
                    .unconfirmed
                    .iter()
                    .any(|(slot, r)| *slot as usize == i && *r == on_disk[i])
        })
    }
}

/// A long write checks the file again after this much time...
const RECHECK_AFTER: Duration = if cfg!(test) {
    Duration::from_millis(20)
} else {
    Duration::from_secs(1)
};
/// ...or after this many bytes.
const RECHECK_BYTES: u64 = WRITEBACK_KICK_BYTES;

/// When a long write last checked that the file is still ours.
pub(crate) struct Recheck {
    at: Instant,
    bytes: u64,
}

impl Default for Recheck {
    fn default() -> Recheck {
        Recheck {
            at: Instant::now(),
            bytes: 0,
        }
    }
}

/// The `R` of both superblock slots. A file too short to hold them is not
/// the one we had open.
fn slot_randoms(file: &File, page_size: u32) -> Result<[SlotRandom; 2], ContainerError> {
    let mut out = [SlotRandom::default(); 2];
    for (slot, r) in out.iter_mut().enumerate() {
        let offset = slot_offset(page_size, slot as u32);
        match read_at(file, offset, FILE_RANDOM_LEN as u32) {
            Ok(bytes) => r.copy_from_slice(&bytes),
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                return Err(ContainerError::ChangedOnDisk);
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(out)
}

/// Opens the file that is at `path` now, for reading and writing, and
/// refuses unless it is at the commit in `mark`.
pub(crate) fn open_current(
    path: &Path,
    page_size: u32,
    mark: &DiskMark,
) -> Result<File, ContainerError> {
    let file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(f) => f,
        // Without its folder the vault was moved or its drive is gone, which
        // is not a new version.
        Err(e) if e.kind() == ErrorKind::NotFound && path.parent().is_some_and(Path::is_dir) => {
            return Err(ContainerError::ChangedOnDisk);
        }
        Err(e) => return Err(e.into()),
    };
    if !mark.matches(&slot_randoms(&file, page_size)?) {
        return Err(ContainerError::ChangedOnDisk);
    }
    Ok(file)
}

/// Bytes copied at a time by [`Container::save_copy`].
const COPY_CHUNK: u32 = 4 * 1024 * 1024;

impl Container {
    /// Refuses with [`ContainerError::ChangedOnDisk`] unless `vault.pxc` is
    /// still at our last commit. Every change checks this itself; callers
    /// need it before they destroy something this container is the only
    /// other copy of (wiping an imported original).
    ///
    /// In a pack vault no file is ever changed, so nothing can be replaced
    /// but `vault.pxh`.
    pub fn check_file(&self) -> Result<(), ContainerError> {
        match self.disk {
            Disk::File(_) => self.open_whole(&self.mark).map(drop),
            Disk::Packs(_) => self.check_pack_header(),
        }
    }

    /// [`check_file`](Self::check_file), and that everything is in the folder
    /// that it takes to open the vault and read this file: a sync app may
    /// have removed some of it.
    pub fn check_saved(&self, id: &EntryId) -> Result<(), ContainerError> {
        self.check_file()?;
        let Disk::Packs(packs) = &self.disk else {
            return Ok(());
        };
        packs.check_root_here()?;
        for pages in [&self.index_pages, &self.lookup(id)?.pages] {
            packs.check_here(self.params.page_size, &self.index, pages)?;
        }
        Ok(())
    }

    /// [`open_current`] for a file that must hold every page. One that is
    /// being copied into place starts with the right superblocks.
    fn open_whole(&self, mark: &DiskMark) -> Result<File, ContainerError> {
        let page_size = self.params.page_size;
        let file = open_current(&self.path, page_size, mark)?;
        if file.metadata()?.len() < expected_file_len(page_size, self.params.page_count) {
            return Err(ContainerError::ChangedOnDisk);
        }
        Ok(file)
    }

    /// Called before each page write, `next` bytes long: checks the file if
    /// the last check is too long ago.
    pub(super) fn check_file_if_due(&mut self, next: u64) -> Result<(), ContainerError> {
        self.recheck.bytes = self.recheck.bytes.saturating_add(next);
        if self.mark.is_blank()
            || (self.recheck.bytes < RECHECK_BYTES && self.recheck.at.elapsed() < RECHECK_AFTER)
        {
            return Ok(());
        }
        open_current(&self.path, self.params.page_size, &self.mark)?;
        self.recheck = Recheck::default();
        Ok(())
    }

    /// [`check_file`](Self::check_file), then writes go to the file that is
    /// at the path now. Kept off while a stream is open: its pages are in
    /// the handle we have, and in no superblock.
    pub(crate) fn check_file_and_adopt(&mut self) -> Result<(), ContainerError> {
        let file = self.open_whole(&self.mark)?;
        self.recheck = Recheck::default();
        if !self.has_open_streams() {
            self.disk = Disk::File(file);
        }
        Ok(())
    }

    /// After a superblock write was synced: is it in the file at our path?
    pub(crate) fn confirm_commit(&mut self) -> Result<(), ContainerError> {
        let mut written = self.mark.clone();
        written.confirm();
        self.open_whole(&written)?;
        self.mark = written;
        Ok(())
    }

    /// Copies the version that is open here into a new vault folder at
    /// `dest`, for when another program has replaced `vault.pxc`. The bytes
    /// are copied as they are, so the copy has the same password, keyfile
    /// and recovery key as this vault.
    ///
    /// `header` is the `vault.pxh` this container was opened with: the one
    /// on disk may be the other program's by now. If the other program wrote
    /// over the open file instead of replacing it, there is nothing left to
    /// copy and this returns [`ContainerError::ChangedOnDisk`].
    ///
    /// Of a pack vault, only what the open version uses is copied. Data that
    /// was not here is not in the copy either: see
    /// [`sync_state`](Self::sync_state).
    pub fn save_copy(
        &self,
        header: &Header,
        dest: &Path,
        progress: &mut dyn FnMut(u64, u64),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(), ContainerError> {
        header.verify_mac(&self.key)?;
        self.disk.check_local()?;
        if fs::symlink_metadata(dest).is_ok() {
            return Err(ContainerError::AlreadyExists);
        }
        let parent = match dest.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let name = dest
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(ContainerError::InvalidInput("the copy needs a folder name"))?;
        let len = match &self.disk {
            Disk::File(file) => file.metadata()?.len(),
            Disk::Packs(packs) => packs.len_to_copy(self.params.page_size, &self.index)?,
        };
        super::grow::check_disk_space(parent, len)?;

        let temp = store::temp_path_for(parent, name);
        store::create_private_dir(&temp)?;
        let copied = self
            .copy_into(header, &temp, len, progress, should_stop)
            .and_then(|()| {
                fs::rename(&temp, dest)?;
                store::sync_dir(parent);
                Ok(())
            });
        if copied.is_err() {
            // Nothing but what was copied is in this new folder.
            let _ = fs::remove_dir_all(&temp);
        }
        copied
    }

    fn copy_into(
        &self,
        header: &Header,
        temp: &Path,
        len: u64,
        progress: &mut dyn FnMut(u64, u64),
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(), ContainerError> {
        match &self.disk {
            Disk::File(file) => {
                let mut out = store::create_new_file(&temp.join(CONTAINER_FILE))?;
                let mut done = 0u64;
                while done < len {
                    if should_stop() {
                        return Err(ContainerError::Cancelled);
                    }
                    let n = (len - done).min(u64::from(COPY_CHUNK)) as u32;
                    out.write_all(&read_at(file, done, n)?)?;
                    done += u64::from(n);
                    progress(done, len);
                }
                out.sync_all()?;
            }
            Disk::Packs(packs) => {
                let mut progress = |done| progress(done, len);
                let page_size = self.params.page_size;
                packs.copy_into(page_size, &self.index, temp, &mut progress, should_stop)?;
            }
        }
        let mut out = store::create_new_file(&temp.join(HEADER_FILE))?;
        out.write_all(&header.to_bytes())?;
        out.sync_all()?;
        drop(out);

        // Checked last, so an overwrite during the copy is caught too.
        if let Disk::File(file) = &self.disk
            && !(self.mark).matches(&slot_randoms(file, self.params.page_size)?)
        {
            return Err(ContainerError::ChangedOnDisk);
        }
        let lock = store::VaultLock::try_exclusive(temp)?.ok_or(ContainerError::Busy)?;
        drop(Container::open(temp, self.key_ref_clone(), &lock)?);
        drop(lock);
        let _ = fs::remove_file(temp.join(store::LOCK_FILE));
        store::sync_dir(temp);
        Ok(())
    }
}
