//! Crash-safe master-key rekey for container vaults.
//!
//! `passwd` only re-wraps the same master key. `rekey` makes a new random
//! master key and re-encrypts every page (data, thumbnails, the index,
//! both superblocks, and dummy pages) under it, with a fresh `R` on every
//! write so a nonce is never reused. The algorithm and Argon2 settings can
//! optionally change too (through [`crate::vault::rekey_header_with`]).
//!
//! # Swap protocol
//!
//! Re-encrypting a reserved file needs about as much free disk space as
//! the file itself, because the old container stays in place until the
//! new one is complete and verified. A crash must leave exactly one live
//! container (`vault.pxh` + `vault.pxc`) that opens with the password.
//!
//! 1. **Prepare** (cancellable). After a free-space check (Unix; on
//!    Windows the platform does not report available space, so the write
//!    is best-effort) write a complete new container to
//!    [`PENDING_CONTAINER`] and its header to [`PENDING_HEADER`]. fsync
//!    both and the folder. Verify the temp pair opens and every entry
//!    authenticates. The live files are not touched. If this stops,
//!    recovery deletes the temps and the original vault is unchanged.
//! 2. **Commit.** Create [`COMMIT_MARKER`] (write a temp, fsync, rename).
//!    This single directory entry is the point of no return.
//! 3. **Install.** For `vault.pxc` then `vault.pxh`: rename the live file
//!    to `*.old` (only if that name is free), then rename `*.rekey` to
//!    the live name. Neither step overwrites an existing path, so the
//!    same code works on Windows (where `rename` cannot replace an
//!    existing file) and Unix. A crash mid-install can leave the live
//!    pair incomplete; opening always runs recovery under `.pyxis.lock`
//!    first, which finishes the install from `*.rekey` / `*.old`.
//! 4. **Clean up.** Delete the `*.old` files, then the commit marker. A
//!    crash here still leaves a valid live container; recovery removes
//!    leftovers. The marker is deleted last so a mid-clean-up crash is
//!    still recognised as "roll forward".
//!
//! Windows caveats: `std::fs::rename` does not replace an existing file,
//! and a file cannot be renamed or deleted while another handle has it
//! open. This protocol never renames over a destination, and the session
//! must drop its `vault.pxc` handle before the install. If recovery
//! cannot finish installing the new files (the `.rekey` file is gone)
//! but the previous live file is still at `*.old`, it restores `*.old`
//! so a valid container remains openable with the password.
//!
//! The process must hold `.pyxis.lock` for the whole run. A degraded
//! container is refused. Plaintext stays in memory (and is zeroized); it
//! never touches the disk.

use super::{
    CONTAINER_FILE, Container, ContainerError, EntryKind, HEADER_FILE, IndexEntry, IndexSize,
    KIND_DATA, KIND_THUMB, LogicalIndex, SuperblockHealth, bit_set, check_lock, count_free,
    data_room, empty_index, encode_index, expected_file_len, free_map_len,
};
use crate::rekey::{RekeyError, RekeyObserver, RekeyOptions, RekeyReport};
use crate::store::{self, VaultLock};
use crate::vault::{self, ContainerParams, VaultKey};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

/// Prepared new header, while a container rekey is in progress.
pub const PENDING_HEADER: &str = "vault.pxh.rekey";
/// Prepared new container file.
pub const PENDING_CONTAINER: &str = "vault.pxc.rekey";
/// Live header moved aside during the install step.
pub const OLD_HEADER: &str = "vault.pxh.old";
/// Live container moved aside during the install step.
pub const OLD_CONTAINER: &str = "vault.pxc.old";
/// Presence means the rekey committed and recovery must roll forward.
pub const COMMIT_MARKER: &str = "vault.rekey-commit";

/// True if this folder has leftover container-rekey temps, sidecar
/// `.old` files, or a commit marker. Looks at the container-specific names
/// (and only treats a pending header as ours when a container file is
/// also involved).
pub fn needs_recover(dir: &Path) -> bool {
    dir.join(COMMIT_MARKER).is_file()
        || dir.join(PENDING_CONTAINER).is_file()
        || dir.join(OLD_CONTAINER).is_file()
        || (dir.join(OLD_HEADER).is_file() && containerish(dir))
        || (dir.join(PENDING_HEADER).is_file() && containerish(dir))
}

fn containerish(dir: &Path) -> bool {
    dir.join(CONTAINER_FILE).is_file()
        || dir.join(PENDING_CONTAINER).is_file()
        || dir.join(OLD_CONTAINER).is_file()
}

/// Finishes or undoes an interrupted container rekey (see the module
/// docs). Needs no password. The caller must already hold an exclusive
/// [`VaultLock`] for this folder.
pub fn recover(dir: &Path, held: &VaultLock) -> io::Result<crate::rekey::Recovery> {
    check_lock(held, dir).map_err(io_from_container)?;
    if !needs_recover(dir) {
        return Ok(crate::rekey::Recovery::Nothing);
    }
    if dir.join(COMMIT_MARKER).is_file() {
        roll_forward(dir)?;
        return Ok(crate::rekey::Recovery::Finished(1));
    }
    // No marker: the live files (if present) are still the old,
    // consistent vault. Delete temps only. If a previous install left
    // `*.old` without a marker, the live names should already be the
    // new pair; drop the leftovers.
    let n = rollback_temps(dir)?;
    remove_if_exists(&dir.join(OLD_HEADER))?;
    remove_if_exists(&dir.join(OLD_CONTAINER))?;
    store::sync_dir(dir);
    if n == 0 {
        Ok(crate::rekey::Recovery::Nothing)
    } else {
        Ok(crate::rekey::Recovery::RolledBack(n))
    }
}

/// Deletes uncommitted container-rekey temps. Never rolls forward,
/// even if a pending header is already gone.
pub fn rollback_temps(dir: &Path) -> io::Result<usize> {
    if dir.join(COMMIT_MARKER).is_file() {
        // A commit already happened; rolling back would destroy the
        // new vault. The caller should use `recover` instead.
        return Ok(0);
    }
    let mut n = 0;
    for name in [PENDING_HEADER, PENDING_CONTAINER] {
        let path = dir.join(name);
        if path.exists() {
            remove_if_exists(&path)?;
            n += 1;
        }
    }
    store::sync_dir(dir);
    Ok(n)
}

/// Points where a test can pretend the computer died.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum Stage {
    /// The temp container file was created, but no pages were written.
    TempCreated,
    /// After this many data pages (0-based) were written to the temp.
    Pages(u32),
    /// Temps are complete and verified; the commit marker is not there.
    TempsVerified,
    /// The commit marker is on disk; no live file has been moved yet.
    CommitMarker,
    /// `vault.pxc` has been installed; the header is still the old one.
    ContainerInstalled,
    /// Both live names are the new files; `*.old` is still there.
    Installed,
    /// `*.old` has been removed; the commit marker is still there.
    OldRemoved,
}

/// Re-encrypts this container vault under a new master key (see the
/// module docs). `lock` must already be held for `dir`.
pub(crate) fn rekey_container(
    dir: &Path,
    password: &[u8],
    options: &RekeyOptions,
    observer: &mut dyn RekeyObserver,
    crash_at: Option<Stage>,
    lock: &VaultLock,
) -> Result<RekeyReport, RekeyError> {
    check_lock(lock, dir).map_err(RekeyError::from)?;
    recover(dir, lock)?;

    let header = store::read_header(dir)?;
    let keys = vault::rekey_header_with_keyfile(
        &header,
        password,
        options.keyfile_digest.as_deref(),
        options.algorithm,
        options.kdf,
    )
    .map_err(RekeyError::Vault)?;

    match prepare_and_commit(dir, &header, &keys, observer, crash_at, lock) {
        Ok(report) => {
            observer.committed();
            #[cfg(test)]
            if crash_at == Some(Stage::CommitMarker)
                || crash_at == Some(Stage::ContainerInstalled)
                || crash_at == Some(Stage::Installed)
                || crash_at == Some(Stage::OldRemoved)
            {
                return Err(RekeyError::SimulatedCrash);
            }
            recover(dir, lock)?;
            Ok(report)
        }
        #[cfg(test)]
        Err(RekeyError::SimulatedCrash) => Err(RekeyError::SimulatedCrash),
        Err(e) => {
            let _ = rollback_temps(dir);
            Err(e)
        }
    }
}

fn prepare_and_commit(
    dir: &Path,
    old_header: &vault::Header,
    keys: &vault::RekeyKeys,
    observer: &mut dyn RekeyObserver,
    crash_at: Option<Stage>,
    lock: &VaultLock,
) -> Result<RekeyReport, RekeyError> {
    let _ = crash_at;
    let mut source = Container::open(dir, keys.old.duplicate(), lock)?;
    if source.health() != SuperblockHealth::Clean {
        return Err(RekeyError::UncertainState);
    }
    if observer.should_stop() {
        return Err(RekeyError::Cancelled);
    }

    let page_size = source.page_size();
    let page_count = source.page_count();
    let new_len = expected_file_len(page_size, page_count);
    check_disk_space(dir, new_len)?;

    let pending_pxc = dir.join(PENDING_CONTAINER);
    let pending_pxh = dir.join(PENDING_HEADER);
    // A leftover from a previous attempt should already have been
    // removed by `recover`. create_new still refuses to overwrite.
    // Owner-only (0o600) at creation, like every Pyxis file.
    let file = store::create_new_rw_file(&pending_pxc)?;
    #[cfg(test)]
    if crash_at == Some(Stage::TempCreated) {
        return Err(RekeyError::SimulatedCrash);
    }

    let mut dest = writer_for(dir.to_path_buf(), file, keys.new.duplicate(), &source);
    write_rekeyed_pages(&mut source, &mut dest, observer, crash_at)?;
    if observer.should_stop() {
        drop(dest);
        drop(source);
        return Err(RekeyError::Cancelled);
    }

    // The new header last, after the container file is complete.
    let mut header_file = store::create_new_file(&pending_pxh)?;
    header_file.write_all(&keys.new_header.to_bytes())?;
    header_file.sync_all()?;
    drop(header_file);
    dest.file.sync_all()?;
    drop(dest);
    store::sync_dir(dir);

    verify_temp_pair(dir, keys.new.duplicate(), lock)?;
    let reencrypted = source
        .list()
        .iter()
        .filter(|e| e.kind == EntryKind::File)
        .count();
    observer.progress(new_len, new_len);
    if observer.should_stop() {
        return Err(RekeyError::Cancelled);
    }
    // The install below deletes the live files. If a sync client put another
    // version there while we copied, that version is not in our new files.
    source.check_file()?;
    store::check_header(dir, old_header)?;
    // Close the source before the install so Windows can rename it.
    drop(source);
    #[cfg(test)]
    if crash_at == Some(Stage::TempsVerified) {
        return Err(RekeyError::SimulatedCrash);
    }

    write_commit_marker(dir)?;
    #[cfg(test)]
    if crash_at == Some(Stage::CommitMarker) {
        return Err(RekeyError::SimulatedCrash);
    }

    install_one(dir, CONTAINER_FILE, PENDING_CONTAINER, OLD_CONTAINER)?;
    #[cfg(test)]
    if crash_at == Some(Stage::ContainerInstalled) {
        return Err(RekeyError::SimulatedCrash);
    }
    install_one(dir, HEADER_FILE, PENDING_HEADER, OLD_HEADER)?;
    store::sync_dir(dir);
    #[cfg(test)]
    if crash_at == Some(Stage::Installed) {
        return Err(RekeyError::SimulatedCrash);
    }

    remove_if_exists(&dir.join(OLD_CONTAINER))?;
    remove_if_exists(&dir.join(OLD_HEADER))?;
    store::sync_dir(dir);
    #[cfg(test)]
    if crash_at == Some(Stage::OldRemoved) {
        return Err(RekeyError::SimulatedCrash);
    }
    remove_if_exists(&dir.join(COMMIT_MARKER))?;
    store::sync_dir(dir);

    Ok(RekeyReport { reencrypted })
}

fn writer_for(dir: PathBuf, file: File, key: VaultKey, source: &Container) -> Container {
    let page_count = source.page_count();
    let mut free = vec![0xffu8; free_map_len(page_count)];
    for i in page_count..((free_map_len(page_count) as u32) * 8) {
        bit_set(&mut free, i, false);
    }
    Container {
        path: dir.join(PENDING_CONTAINER),
        dir,
        file,
        mark: Default::default(),
        key,
        params: source.params.clone(),
        generation: 1,
        slot_gen: [Some(1), Some(1)],
        health: SuperblockHealth::Clean,
        index: empty_index(),
        writer: super::stamps::Writer::new(),
        index_pages: Vec::new(),
        free,
        pinned: Default::default(),
        auto_grow: false,
        grow_progress: None,
        writeback: Default::default(),
        recheck: Default::default(),
        streams: Default::default(),
        #[cfg(test)]
        written_r: Vec::new(),
        #[cfg(test)]
        batch_crash_at_commit: None,
        #[cfg(test)]
        stream_crash_at_commit: false,
    }
}

fn write_rekeyed_pages(
    source: &mut Container,
    dest: &mut Container,
    observer: &mut dyn RekeyObserver,
    crash_at: Option<Stage>,
) -> Result<(), RekeyError> {
    let _ = crash_at;
    let page_size = source.page_size();
    let page_count = source.page_count();
    let total = expected_file_len(page_size, page_count);
    let mut written_pages: u32 = 0;
    let tick = |observer: &mut dyn RekeyObserver, n: u32| -> Result<(), RekeyError> {
        if observer.should_stop() {
            return Err(RekeyError::Cancelled);
        }
        let done = u64::from(n) * u64::from(page_size);
        observer.progress(done.min(total), total);
        Ok(())
    };
    tick(observer, 0)?;

    // Start with every data page free; mark used as we copy.
    let mut work_free = dest.free.clone();
    let mut new_entries: Vec<IndexEntry> = Vec::with_capacity(source.index.entries.len());

    for entry in source.index.entries.clone() {
        tick(observer, written_pages)?;
        let mut new_entry = entry.clone();
        new_entry.pages = copy_entry_pages(
            source,
            dest,
            &entry,
            KIND_DATA,
            &entry.pages,
            crash_at,
            &mut written_pages,
            &mut work_free,
            observer,
            total,
            page_size,
        )?;
        new_entry.thumb_pages = copy_entry_pages(
            source,
            dest,
            &entry,
            KIND_THUMB,
            &entry.thumb_pages,
            crash_at,
            &mut written_pages,
            &mut work_free,
            observer,
            total,
            page_size,
        )?;
        new_entries.push(new_entry);
    }

    let mut next = source
        .index
        .moved(&dest.params, new_entries)
        .map_err(RekeyError::from)?;
    // A vault that had files and lost them all is not a new one: the stamps
    // tell a merge that they were deleted.
    let empty = next.entries.is_empty() && next.stamps.is_empty();
    let (index_pages, generation, other_gen) = if empty {
        (Vec::new(), 1, 1)
    } else {
        let n_index = index_pages_after_rekey(&mut next, &work_free, &dest.params)
            .map_err(RekeyError::from)?;
        let blob = encode_index(&dest.params, 2, &next).map_err(RekeyError::from)?;
        // Prefer the source's index page numbers if they are still free.
        let mut allocated = Vec::new();
        for pref in &source.index_pages {
            if allocated.len() == n_index as usize {
                break;
            }
            if bit_get_free(&work_free, pref.index, page_count) {
                bit_set(&mut work_free, pref.index, false);
                allocated.push(pref.index);
            }
        }
        if allocated.len() < n_index as usize {
            let need = n_index - allocated.len() as u32;
            let extra = super::alloc_pages(&mut work_free, page_count, need, &Default::default())
                .map_err(RekeyError::from)?;
            allocated.extend(extra);
        }
        let refs = dest
            .write_index_pages(&allocated, &blob)
            .map_err(RekeyError::from)?;
        written_pages = written_pages.saturating_add(n_index);
        tick(observer, written_pages)?;
        (refs, 2, 1)
    };

    // Remaining free pages: fresh dummy ciphertext under the new key.
    for page in 0..page_count {
        #[cfg(test)]
        if crash_at == Some(Stage::Pages(page)) {
            return Err(RekeyError::SimulatedCrash);
        }
        if bit_get_free(&work_free, page, page_count) {
            dest.write_dummy(page).map_err(RekeyError::from)?;
            written_pages = written_pages.saturating_add(1);
            tick(observer, written_pages)?;
        }
    }

    dest.free = work_free;
    next.tags.mark_clean();
    next.stamps_section = None;
    dest.index = next;
    dest.index_pages = index_pages.clone();
    dest.generation = generation;
    dest.slot_gen = if generation == 1 {
        [Some(1), Some(1)]
    } else {
        [Some(1), Some(2)]
    };

    if generation == 1 {
        // Empty vault: the initial create state, both slots identical.
        let free = dest.free.clone();
        dest.write_first_super_slot(0, 1, 1, &[], &free)
            .map_err(RekeyError::from)?;
        dest.write_first_super_slot(1, 1, 1, &[], &free)
            .map_err(RekeyError::from)?;
    } else {
        // Slot 0 is a create-state ancestor (empty index, all free) so
        // the pair is consecutive and Clean. Slot 1 holds the real root.
        let mut empty_free = vec![0xffu8; free_map_len(page_count)];
        for i in page_count..((free_map_len(page_count) as u32) * 8) {
            bit_set(&mut empty_free, i, false);
        }
        dest.write_first_super_slot(0, 1, 1, &[], &empty_free)
            .map_err(RekeyError::from)?;
        let free = dest.free.clone();
        dest.write_first_super_slot(1, generation, other_gen, &index_pages, &free)
            .map_err(RekeyError::from)?;
    }
    dest.health = SuperblockHealth::Clean;
    dest.file.sync_all()?;
    Ok(())
}

/// Pages the index takes. Its stamps are left out if they would use up the
/// free pages that the next change needs: a rekey cannot grow the vault.
fn index_pages_after_rekey(
    next: &mut LogicalIndex,
    free: &[u8],
    params: &ContainerParams,
) -> Result<u32, ContainerError> {
    let size = IndexSize::of(next)?;
    let with_stamps = size.pages(params)?;
    let without = size.without_stamps();
    let enough = with_stamps.saturating_mul(2) <= count_free(free, params.page_count);
    if enough || without.pages(params)? == with_stamps {
        return Ok(with_stamps);
    }
    without.settle(next, params)
}

fn bit_get_free(map: &[u8], page: u32, page_count: u32) -> bool {
    page < page_count && super::bit_get(map, page)
}

#[allow(clippy::too_many_arguments)]
fn copy_entry_pages(
    source: &mut Container,
    dest: &mut Container,
    entry: &IndexEntry,
    kind: u8,
    pages: &[super::PageRef],
    crash_at: Option<Stage>,
    written_pages: &mut u32,
    work_free: &mut [u8],
    observer: &mut dyn RekeyObserver,
    total: u64,
    page_size: u32,
) -> Result<Vec<super::PageRef>, RekeyError> {
    let _ = crash_at;
    let mut refs = Vec::with_capacity(pages.len());
    for pref in pages {
        #[cfg(test)]
        if crash_at == Some(Stage::Pages(*written_pages)) {
            return Err(RekeyError::SimulatedCrash);
        }
        if observer.should_stop() {
            return Err(RekeyError::Cancelled);
        }
        let (id, offset, chunk) = source
            .read_data_page(pref, kind)
            .map_err(RekeyError::from)?;
        if id != entry.id {
            return Err(RekeyError::from(ContainerError::Damaged(
                "a data page's entry id does not match the index",
            )));
        }
        let new_ref = dest
            .write_data_page(kind, pref.index, &id, offset, &chunk)
            .map_err(RekeyError::from)?;
        if bit_get_free(work_free, pref.index, dest.page_count()) {
            bit_set(work_free, pref.index, false);
        }
        refs.push(new_ref);
        *written_pages = written_pages.saturating_add(1);
        let done = u64::from(*written_pages) * u64::from(page_size);
        observer.progress(done.min(total), total);
    }
    Ok(refs)
}

/// Upper bound on the per-read plaintext window during `verify_temp_pair`,
/// so verifying a large rekeyed file never allocates the full file in RAM.
const VERIFY_WINDOW_BYTES: u64 = 1024 * 1024;

fn verify_temp_pair(dir: &Path, key: VaultKey, lock: &VaultLock) -> Result<(), RekeyError> {
    let opened = Container::open_at(
        dir,
        &dir.join(PENDING_HEADER),
        &dir.join(PENDING_CONTAINER),
        key,
        lock,
    )
    .map_err(RekeyError::from)?;
    if opened.health() != SuperblockHealth::Clean {
        return Err(RekeyError::from(ContainerError::Damaged(
            "the rekeyed container did not open cleanly",
        )));
    }
    // Authenticate every data and thumbnail page in bounded, page-aligned
    // windows (whole pages, about VERIFY_WINDOW_BYTES, at least one page) so
    // large files never allocate their full size in RAM and no page is
    // decrypted twice, and check that the bytes we get back match the index.
    let room = (data_room(opened.params.page_size) as u64).max(1);
    let window = room * (VERIFY_WINDOW_BYTES / room).max(1);
    let entries = opened.list();
    for listed in &entries {
        if listed.kind == EntryKind::Folder {
            continue;
        }
        let mut verified = 0u64;
        while verified < listed.size {
            let want = window.min(listed.size - verified);
            let chunk = opened
                .read_range(&listed.id, verified, want)
                .map_err(RekeyError::from)?;
            if chunk.len() as u64 != want {
                return Err(RekeyError::from(ContainerError::Damaged(
                    "a rekeyed file's length does not match the index",
                )));
            }
            verified += chunk.len() as u64;
        }
        if verified != listed.size {
            return Err(RekeyError::from(ContainerError::Damaged(
                "a rekeyed file's length does not match the index",
            )));
        }
        if listed.has_thumbnail {
            let thumb = opened.thumbnail(&listed.id).map_err(RekeyError::from)?;
            if thumb.is_none() {
                return Err(RekeyError::from(ContainerError::Damaged(
                    "a rekeyed thumbnail could not be authenticated",
                )));
            }
        }
    }
    drop(opened);
    Ok(())
}

fn write_commit_marker(dir: &Path) -> Result<(), RekeyError> {
    let tmp = dir.join(format!("{COMMIT_MARKER}.pxtmp"));
    remove_if_exists(&tmp)?;
    let mut file = store::create_new_file(&tmp)?;
    file.write_all(b"rekey")?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, dir.join(COMMIT_MARKER))?;
    store::sync_dir(dir);
    Ok(())
}

fn roll_forward(dir: &Path) -> io::Result<()> {
    install_one(dir, CONTAINER_FILE, PENDING_CONTAINER, OLD_CONTAINER)?;
    install_one(dir, HEADER_FILE, PENDING_HEADER, OLD_HEADER)?;
    store::sync_dir(dir);
    remove_if_exists(&dir.join(OLD_CONTAINER))?;
    remove_if_exists(&dir.join(OLD_HEADER))?;
    store::sync_dir(dir);
    remove_if_exists(&dir.join(COMMIT_MARKER))?;
    store::sync_dir(dir);
    Ok(())
}

/// Installs `pending` as `live`, moving a present live file to `old`.
/// Never renames over an existing path (Windows-safe). If the pending
/// file is gone and the live file is gone too, restores `old` so a
/// valid container remains.
fn install_one(dir: &Path, live: &str, pending: &str, old: &str) -> io::Result<()> {
    let live_path = dir.join(live);
    let pending_path = dir.join(pending);
    let old_path = dir.join(old);

    if pending_path.is_file() {
        if live_path.exists() && !old_path.exists() {
            fs::rename(&live_path, &old_path)?;
        }
        if !live_path.exists() {
            fs::rename(&pending_path, &live_path)?;
        } else if pending_path.is_file() && old_path.exists() {
            // Live and old both exist: do not overwrite live. Drop the
            // leftover pending only after we know live is in place.
            remove_if_exists(&pending_path)?;
        }
        return Ok(());
    }

    if live_path.exists() {
        return Ok(());
    }
    if old_path.is_file() {
        fs::rename(&old_path, &live_path)?;
    }
    Ok(())
}

fn check_disk_space(dir: &Path, needed: u64) -> Result<(), RekeyError> {
    if needed == 0 {
        return Ok(());
    }
    // Unix: refuse up front when this user has less free space than the
    // new container file. Windows: available space is not reported, so
    // we try the write and roll back if it fails.
    if let Some(avail) = super::available_disk_bytes(dir)
        && avail < needed
    {
        return Err(RekeyError::NoDiskSpace);
    }
    Ok(())
}

fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn io_from_container(e: ContainerError) -> io::Error {
    match e {
        ContainerError::Io(io) => io,
        ContainerError::WrongLock => io::Error::new(
            ErrorKind::InvalidInput,
            "vault lock is for a different folder",
        ),
        other => io::Error::other(other.to_string()),
    }
}

impl From<ContainerError> for RekeyError {
    fn from(e: ContainerError) -> Self {
        match e {
            ContainerError::Io(io) => RekeyError::Io(io),
            ContainerError::Vault(v) => RekeyError::Vault(v),
            ContainerError::Busy => RekeyError::Busy,
            ContainerError::Cancelled => RekeyError::Cancelled,
            ContainerError::NoDiskSpace => RekeyError::NoDiskSpace,
            ContainerError::UncertainState => RekeyError::UncertainState,
            ContainerError::ChangedOnDisk | ContainerError::HeaderChanged => {
                RekeyError::ChangedOnDisk
            }
            #[cfg(test)]
            ContainerError::SimulatedCrash => RekeyError::SimulatedCrash,
            other => RekeyError::Io(io::Error::other(other.to_string())),
        }
    }
}

#[cfg(test)]
#[path = "rekey_tests.rs"]
mod tests;
