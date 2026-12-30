//! CLI commands for container vaults (`vault.pxc`).
//!
//! Create, list, add, export, delete, rename, copy, mkdir, tags, a
//! header-only password change, reserved-capacity growth, a crash-safe
//! master-key rekey, an integrity check and recovery into a new container
//! go through this backend.

use super::{
    CliResult, ConflictArg, Passwords, TagAction, TrashAction, Unlocked, check_new_password,
    confirm, create_new_file, describe_kdf, progress_bar, repair_cli, warn_about_strength,
};
use pyxis_core::container::{
    self, CheckReport, Container, ContainerChanges, ContainerConflictKind, ContainerError,
    DEFAULT_PAGE_SIZE, EntryKind, GrowthPlan, MAX_PACK_PAGE_SIZE, PACK_PAGE_SIZE, SalvageOptions,
    SalvageReport, SuperblockHealth, SyncState, TRASH_DAYS, format_byte_size,
};
use pyxis_core::kdf::Strength;
use pyxis_core::ops;
use pyxis_core::store::{self, VaultLock};
use pyxis_core::vault::{Algorithm, EntryId, Header, Layout};
use std::error::Error;
use std::fs;
use std::io::{BufWriter, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn warn_if_degraded(c: &Container) {
    if c.health() == SuperblockHealth::Degraded {
        eprintln!(
            "Warning: this container's two superblock copies do not both check out. \
The readable copy may not be the latest state. Listing and export still work; \
changing the vault is refused until it is recovered into a new container."
        );
    }
}

pub(crate) fn open_opened(
    dir: &Path,
    unlocked: Unlocked,
) -> Result<(Container, VaultLock), Box<dyn Error>> {
    let Unlocked {
        key,
        _lock: lock,
        header: _,
    } = unlocked;
    let c = Container::open(dir, key, &lock)?;
    warn_if_not_synced(&c)?;
    Ok((c, lock))
}

/// For a command that changes the vault, but deletes nothing in it.
pub(crate) fn open_to_change(
    dir: &Path,
    unlocked: Unlocked,
) -> Result<(Container, VaultLock), Box<dyn Error>> {
    let (mut c, lock) = open_to_delete(dir, unlocked)?;
    catch_up(&mut c, &lock)?;
    Ok((c, lock))
}

/// For a command that deletes or replaces files. They are the ones that the
/// user has seen with `list`. So [`catch_up`] comes after the command: what
/// another device has added or changed at the same time stays.
pub(crate) fn open_to_delete(
    dir: &Path,
    unlocked: Unlocked,
) -> Result<(Container, VaultLock), Box<dyn Error>> {
    let Unlocked {
        key,
        _lock: lock,
        header: _,
    } = unlocked;
    Ok((Container::open(dir, key, &lock)?, lock))
}

/// In a vault for a synced folder, merges what other devices saved at the
/// same time, and deletes what nobody has needed for a month.
pub(crate) fn catch_up(c: &mut Container, lock: &VaultLock) -> CliResult {
    let done = c.merge_other_states(lock, &|| false);
    if !done.merged.is_empty() {
        eprintln!("Merged what other devices saved at the same time.");
    }
    let name = |id: &EntryId| c.meta(id).ok().map(|(name, _)| name);
    for (one, other) in &done.both_kept {
        if let (Some(one), Some(other)) = (name(one), name(other)) {
            eprintln!("Changed on two devices, so both versions are there: {one}, {other}");
        }
    }
    for e in &done.left {
        eprintln!("Warning: what another device saved could not be merged: {e}");
    }
    warn_if_not_synced(c)?;
    c.delete_expired(lock)?;
    Ok(())
}

/// What a sync app still has to bring, and what is to be merged.
fn warn_if_not_synced(c: &Container) -> CliResult {
    if let Some(sync) = c.sync_state()? {
        for line in describe_sync(&sync) {
            eprintln!("Warning: {line}");
        }
    }
    Ok(())
}

fn describe_sync(sync: &SyncState) -> Vec<String> {
    let mut lines = Vec::new();
    if sync.unread > 0 {
        lines.push(format!(
            "{} saved change(s) of this vault cannot be read yet. They are still being synced, or were lost, so this may not be the latest state.",
            sync.unread
        ));
    }
    if !sync.missing.is_empty() {
        lines.push(format!(
            "the data of {} file(s) is not here. It is still being synced, or was lost.",
            sync.missing.len()
        ));
    }
    if sync.others > 0 {
        lines.push(format!(
            "devices saved changes at the same time, and {} state(s) are not in this one yet. Run `pyxis merge` with this folder to take them in.",
            sync.others
        ));
    }
    lines
}

pub(crate) fn write_err(e: ContainerError) -> Box<dyn Error> {
    match e {
        ContainerError::NeedsGrowth(plan) => needs_growth_message(&plan).into(),
        other => other.into(),
    }
}

fn needs_growth_message(plan: &GrowthPlan) -> String {
    let avail = match plan.available_bytes {
        Some(n) => format!(" ({} free on this disk)", format_byte_size(n)),
        None => String::new(),
    };
    format!(
        "This container needs to grow from {} to {} ({} more disk space){avail}. Grow first with `pyxis grow --to-pages {}`, or add `--auto-grow` to this command. The larger file is visible without a password.",
        format_byte_size(plan.current_bytes()),
        format_byte_size(plan.proposed_bytes()),
        format_byte_size(plan.extra_bytes),
        plan.proposed_pages,
    )
}

fn describe_capacity(page_size: u32, page_count: u32) -> String {
    let total = u64::from(page_size) * u64::from(page_count);
    format!("{page_count} pages × {page_size} bytes = {total} bytes reserved")
}

fn leaf(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

/// Where to save `relative` (a name in the vault) in the folder `dest`. Makes the
/// folders for it, and never goes through a link in `dest`, which could lead
/// anywhere. A taken name gets " (2)" before the extension.
fn export_path(dest: &Path, relative: &str) -> Result<PathBuf, Box<dyn Error>> {
    let relative = vault_relative(relative)?;
    let mut parts: Vec<_> = (relative.split('/'))
        .map(|part| ops::safe_file_name_for(part, cfg!(windows)))
        .collect();
    let leaf = parts.pop().unwrap_or_default();
    let mut folder = dest.to_path_buf();
    for part in parts {
        folder.push(part);
        match fs::symlink_metadata(&folder) {
            Ok(found) if found.is_dir() => {}
            Ok(_) => {
                return Err(format!(
                    "{} is a link or a file, not a folder: nothing is saved there",
                    folder.display()
                )
                .into());
            }
            Err(e) if e.kind() == ErrorKind::NotFound => fs::create_dir(&folder)?,
            Err(e) => return Err(e.into()),
        }
    }
    for n in 1..10_000u32 {
        let path = folder.join(match n {
            1 => leaf.clone(),
            n => ops::with_number(&leaf, n),
        });
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(path),
            Err(e) => return Err(e.into()),
        }
    }
    Err("could not find a free name in the destination folder".into())
}

fn vault_relative(name: &str) -> Result<String, Box<dyn Error>> {
    pyxis_core::vault::clean_entry_path(name).ok_or_else(|| "that name is not a safe path".into())
}

const SYNCED_WARNING: &str = "the layout for synced folders is new and experimental: keep a backup. \
Whoever can see the folder sees when each save was made and about how large it was.";

fn describe_layout(layout: Layout) -> &'static str {
    match layout {
        Layout::SingleFile => "single file (vault.pxc)",
        Layout::Packs { hide_used: true } => {
            "for a synced folder, padded so that its size does not show how much is in it"
        }
        Layout::Packs { hide_used: false } => {
            "for a synced folder, not padded: its size shows how much is in it"
        }
    }
}

/// The most that fits into a vault for a synced folder, if its page size is
/// one of the two that Pyxis uses.
fn print_limit(page_size: u32) {
    match page_size {
        PACK_PAGE_SIZE => println!("Limit:      1 TiB"),
        MAX_PACK_PAGE_SIZE => println!("Limit:      4 TiB"),
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn create_container(
    pw: &mut Passwords,
    dir: &Path,
    algorithm: Algorithm,
    strength: Strength,
    pages: u32,
    page_size: Option<u32>,
    layout: Layout,
) -> CliResult {
    if dir.exists() {
        return Err(format!(
            "{} already exists; `create` makes a NEW folder (pick a name that isn't taken)",
            dir.display()
        )
        .into());
    }
    let page_size = page_size.unwrap_or(match layout {
        Layout::SingleFile => DEFAULT_PAGE_SIZE,
        Layout::Packs { .. } => PACK_PAGE_SIZE,
    });
    match layout {
        Layout::SingleFile => eprintln!(
            "Reserved capacity grows in coarse size steps when a write would not fit (or when you \
run `pyxis grow`). The file size is visible without a password, so a grow reveals that capacity went up by a step."
        ),
        Layout::Packs { .. } => eprintln!("Warning: {SYNCED_WARNING}"),
    }
    warn_about_strength(strength);
    let password = pw.read_new()?;
    check_new_password(password.as_bytes())?;
    let started = std::time::Instant::now();
    let (header, _key, _lock, _c) = match layout {
        Layout::SingleFile => Container::create_with_keyfile(
            dir,
            password.as_bytes(),
            pw.keyfile_digest(),
            algorithm,
            strength.params(),
            page_size,
            pages,
            &mut |_, _| {},
            &|| false,
        ),
        Layout::Packs { hide_used } => Container::create_packs(
            dir,
            password.as_bytes(),
            pw.keyfile_digest(),
            algorithm,
            strength.params(),
            page_size,
            hide_used,
            &|| false,
        ),
    }?;
    let took = started.elapsed();
    println!("Created container vault at {} ({algorithm})", dir.display());
    match layout {
        Layout::SingleFile => println!(
            "Capacity:   {} (visible without a password; grows later in fixed size steps if you confirm)",
            describe_capacity(page_size, pages)
        ),
        Layout::Packs { .. } => {
            println!("Layout:     {}", describe_layout(layout));
            print_limit(page_size);
        }
    }
    println!(
        "Strength:   {} ({}); unlocking takes about {:.1} s on this computer",
        strength.label(),
        describe_kdf(&header.kdf()?),
        took.as_secs_f64()
    );
    Ok(())
}

pub(crate) fn show_info(
    pw: &mut Passwords,
    dir: &Path,
    header: &Header,
    check_index: bool,
) -> CliResult {
    let params = header.container();
    println!("Vault:      {}", dir.display());
    println!(
        "Format:     container (version {})",
        header.format_version()
    );
    println!("Key slots:  {}", header.slot_count());
    println!(
        "Keyfile 2FA:{}",
        if header.requires_keyfile() {
            " required"
        } else {
            " none"
        }
    );
    println!(
        "Recovery:   {}",
        if header.has_recovery_key() {
            "enabled (slot 2)"
        } else {
            "none"
        }
    );
    println!(
        "Algorithm:  {} (id {})",
        header.algorithm,
        header.algorithm.id()
    );
    let kdf = header.kdf()?;
    println!(
        "Argon2id:   {} KiB memory, {} iteration(s), {} lane(s)",
        kdf.mem_kib, kdf.iterations, kdf.parallelism
    );
    match Strength::of(&kdf) {
        Some(s) => println!("Strength:   {}", s.label()),
        None => println!("Strength:   custom"),
    }
    println!("Layout:     {}", describe_layout(params.layout));
    match params.layout {
        Layout::SingleFile => print_reserved(dir, params.page_size),
        Layout::Packs { .. } => {
            print_limit(params.page_size);
            let files = container::pack_files(dir)?;
            println!(
                "On disk:    {} bytes in {} files (visible without a password)",
                files.iter().map(|f| f.bytes).sum::<u64>(),
                files.len()
            );
        }
    }
    if pyxis_core::repair::is_protected(dir) {
        println!("Repair data: yes (see `pyxis protect`)");
    }
    for copy in container::find_copies(dir)? {
        println!("Other copy: {} (see `pyxis merge`)", copy.display());
    }
    if check_index {
        let unlocked = super::unlock_vault(pw, dir)?;
        let (c, _lock) = open_opened(dir, unlocked)?;
        warn_if_degraded(&c);
        let files = c
            .visible()
            .iter()
            .filter(|e| e.kind == EntryKind::File)
            .count();
        match params.layout {
            Layout::SingleFile => println!(
                "Live:       {} ({} of {} data pages in use, {} free)",
                describe_capacity(c.page_size(), c.page_count()),
                c.page_count().saturating_sub(c.free_pages()),
                c.page_count(),
                c.free_pages()
            ),
            Layout::Packs { .. } => println!("In use:     {} bytes", c.used_bytes()),
        }
        println!("Files:      {files}");
        if c.health() == SuperblockHealth::Degraded {
            println!("State:      degraded (mutations refused)");
        }
    } else {
        println!("Files:      (encrypted; use --check-index or `list` to see the count)");
    }
    Ok(())
}

/// Capacity comes from the file length here, and from the authenticated
/// superblock with --check-index. The header's page_count is only the
/// create-time value (it is in the key-wrap AAD, so a grow can't update it),
/// so it is never shown as capacity.
fn print_reserved(dir: &Path, page_size: u32) {
    match fs::metadata(dir.join(store::CONTAINER_FILE)) {
        Ok(meta) => {
            let pages = container::reserved_pages_for_len(page_size, meta.len());
            println!(
                "Reserved:   {} (from file size)",
                describe_capacity(page_size, pages)
            );
            println!(
                "On disk:    {} bytes (visible without a password)",
                meta.len()
            );
        }
        Err(_) => {
            println!("Reserved:   (container file missing)");
            println!("On disk:    (container file missing)");
        }
    }
}

/// Parse a size like `32M`, `128MiB`, `1024K`, or a raw byte count.
pub(crate) fn parse_byte_size(text: &str) -> Result<u64, Box<dyn Error>> {
    let text = text.trim();
    if text.is_empty() {
        return Err("a size is required (for example 32M or 128MiB)".into());
    }
    let lower = text.to_ascii_lowercase();
    let (num, mul) = if let Some(n) = lower.strip_suffix("kib") {
        (n, 1024u64)
    } else if let Some(n) = lower.strip_suffix("mib") {
        (n, 1024u64 * 1024)
    } else if let Some(n) = lower.strip_suffix("gib") {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix("kb") {
        (n, 1024u64)
    } else if let Some(n) = lower.strip_suffix("mb") {
        (n, 1024u64 * 1024)
    } else if let Some(n) = lower.strip_suffix("gb") {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix('k') {
        (n, 1024u64)
    } else if let Some(n) = lower.strip_suffix('m') {
        (n, 1024u64 * 1024)
    } else if let Some(n) = lower.strip_suffix('g') {
        (n, 1024u64 * 1024 * 1024)
    } else if lower.chars().all(|c| c.is_ascii_digit()) {
        (lower.as_str(), 1u64)
    } else {
        return Err(format!("could not parse size {text:?} (try 32M or 128MiB)").into());
    };
    let n: u64 = num
        .trim()
        .parse()
        .map_err(|_| format!("could not parse size {text:?} (try 32M or 128MiB)"))?;
    n.checked_mul(mul)
        .ok_or_else(|| "that size is too large".into())
}

fn pages_for_capacity(page_size: u32, bytes: u64) -> Result<u32, Box<dyn Error>> {
    let ps = u64::from(page_size);
    if ps == 0 {
        return Err("invalid page size".into());
    }
    let pages = bytes.div_ceil(ps);
    u32::try_from(pages).map_err(|_| "that size is too large".into())
}

/// Grow the reserved capacity of a container vault.
pub(crate) fn grow(
    pw: &mut Passwords,
    dir: &Path,
    to: Option<&str>,
    by: Option<&str>,
    to_pages: Option<u32>,
) -> CliResult {
    if to.is_none() && by.is_none() && to_pages.is_none() {
        return Err("say how far to grow: --to <size>, --by <size>, or --to-pages <n>".into());
    }
    let unlocked = super::unlock_vault(pw, dir)?;
    let (mut c, lock) = open_opened(dir, unlocked)?;
    warn_if_degraded(&c);
    let before = c.page_count();
    let page_size = c.page_size();
    let want = if let Some(n) = to_pages {
        n
    } else if let Some(text) = to {
        pages_for_capacity(page_size, parse_byte_size(text)?)?
    } else if let Some(text) = by {
        let extra = pages_for_capacity(page_size, parse_byte_size(text)?)?;
        before.saturating_add(extra)
    } else {
        unreachable!();
    };
    c.grow_to(&lock, want)?;
    let after = c.page_count();
    if after == before {
        println!(
            "Capacity is already {}.",
            describe_capacity(page_size, after)
        );
    } else {
        println!(
            "Grew reserved capacity from {} to {}.",
            describe_capacity(page_size, before),
            describe_capacity(page_size, after)
        );
    }
    Ok(())
}

/// Compact a container vault to the smallest bucket that fits
/// its contents plus headroom.
pub(crate) fn compact(pw: &mut Passwords, dir: &Path, yes: bool, drop_unread: bool) -> CliResult {
    let unlocked = super::unlock_vault(pw, dir)?;
    let (mut c, lock) = open_to_change(dir, unlocked)?;
    warn_if_degraded(&c);
    if c.params().layout != Layout::SingleFile {
        return clean_up(pw, c, &lock, yes, drop_unread);
    }
    let before = c.page_count();
    let page_size = c.page_size();
    let outcome = c.compact(&lock)?;
    match outcome {
        Some(plan) => {
            println!(
                "Compacted reserved capacity from {} to {} (freed {}).",
                describe_capacity(page_size, plan.current_pages),
                describe_capacity(page_size, plan.proposed_pages),
                pyxis_core::container::format_byte_size(plan.freed_bytes),
            );
        }
        None => {
            println!(
                "This container is already as compact as possible ({}).",
                describe_capacity(page_size, before),
            );
        }
    }
    Ok(())
}

/// The same for a vault for a synced folder.
fn clean_up(
    pw: &Passwords,
    mut c: Container,
    lock: &VaultLock,
    yes: bool,
    drop_unread: bool,
) -> CliResult {
    let Some(plan) = c.cleanup_plan()? else {
        println!("This vault is as small as it can be already.");
        return Ok(());
    };
    println!(
        "The files of this vault can shrink from {} to about {}. About {} of that is new and has to be uploaded.",
        format_byte_size(plan.current_bytes),
        format_byte_size(plan.proposed_bytes),
        format_byte_size(plan.written_bytes),
    );
    if plan.unread > 0 && !drop_unread {
        println!(
            "{} saved change(s) in this folder could not be read for a month. They stay. If no device is still uploading them, add --drop-unread to delete them for good.",
            plan.unread
        );
    }
    if !yes {
        confirm(
            pw,
            "compact",
            "Do this when every device has synced everything and no other one has the vault open. Until your sync app has uploaded the new files, this device may have the only complete copy. Deleted and replaced files cannot be recovered afterwards.",
        )?;
    }
    let bar = progress_bar(plan.written_bytes, "Compacting");
    let result = c.compact_packs(
        lock,
        drop_unread,
        &mut |done, total| {
            bar.set_length(total);
            bar.set_position(done);
        },
        &|| false,
    );
    bar.finish_and_clear();
    result?;
    let files = container::pack_files(c.dir())?;
    let bytes = files.iter().map(|file| file.bytes).sum();
    println!(
        "Compacted. The files of this vault take {} now.",
        format_byte_size(bytes)
    );
    Ok(())
}

pub(crate) fn list(dir: &Path, tag: Option<&str>, unlocked: Unlocked) -> CliResult {
    let algorithm = unlocked.header.algorithm;
    let (c, _lock) = open_opened(dir, unlocked)?;
    warn_if_degraded(&c);
    println!("Algorithm: {algorithm}");
    let wanted = tag.map(|tag| c.tags().ids_with(tag));
    let mut rows: Vec<_> = c
        .visible()
        .into_iter()
        .filter(|e| match &wanted {
            Some(ids) => e.kind == EntryKind::File && ids.contains(&e.id),
            None => true,
        })
        .map(|e| (e.name, store::to_hex(&e.id), e.size, e.kind))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let mut files = 0;
    for (name, id, size, kind) in &rows {
        match kind {
            EntryKind::Folder => {
                println!("{id}  {:>10}        {name}/", "folder");
            }
            EntryKind::File => {
                println!("{id}  {size:>10} bytes  {name}");
                files += 1;
            }
        }
    }
    println!("{files} file(s)");
    Ok(())
}

pub(crate) fn export(dir: &Path, name: &str, dest: &Path, unlocked: Unlocked) -> CliResult {
    if !dest.is_dir() {
        return Err(format!(
            "{} is not an existing folder (export writes into a folder that is already there)",
            dest.display()
        )
        .into());
    }
    let (c, _lock) = open_opened(dir, unlocked)?;
    warn_if_degraded(&c);
    let entries = matching_files(&c, name)?;
    let mut exported = 0u64;
    let mut bytes = 0u64;
    for entry in entries {
        let relative = export_relative(name, &entry.name);
        let out_path = export_path(dest, &relative)?;
        let renamed = out_path.file_name() != Path::new(&relative).file_name();
        let file = create_new_file(&out_path)?;
        // Unlink the partial plaintext on error or panic unwind; disarmed
        // once the write is fully flushed.
        let mut guard = store::UnlinkOnDrop::new(&out_path);
        let mut out = BufWriter::new(file);
        let result = c.export(&entry.id, &mut out);
        let result = result.and_then(|_| out.flush().map_err(Into::into));
        // Some disks take no dates. The file is what matters.
        let _ = entry.dates.set_on(out.get_ref());
        drop(out);
        if let Err(e) = result {
            drop(guard);
            return Err(e.into());
        }
        guard.disarm();
        if renamed {
            println!(
                "  {} -> saved as {}",
                entry.name,
                out_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("file")
            );
        }
        exported += 1;
        bytes += entry.size;
    }
    repair_cli::tell_repaired(&c);
    println!(
        "Exported {exported} file(s) ({bytes} bytes) into {}.",
        dest.display()
    );
    Ok(())
}

pub(crate) fn extract(dir: &Path, id: &EntryId, output: &Path, unlocked: Unlocked) -> CliResult {
    let (c, _lock) = open_opened(dir, unlocked)?;
    warn_if_degraded(&c);
    let entry = c
        .visible()
        .into_iter()
        .find(|e| e.id == *id)
        .ok_or(pyxis_core::container::ContainerError::NotFound)?;
    if entry.kind != EntryKind::File {
        return Err("that entry is not a file".into());
    }
    let file = create_new_file(output)?;
    // Unlink the partial plaintext on error or panic unwind; disarmed once
    // the write is fully flushed.
    let mut guard = store::UnlinkOnDrop::new(output);
    let mut out = BufWriter::new(file);
    let result = c.export(id, &mut out);
    let result = result.and_then(|_| out.flush().map_err(Into::into));
    // Some disks take no dates. The file is what matters.
    let _ = entry.dates.set_on(out.get_ref());
    drop(out);
    if let Err(e) = result {
        drop(guard);
        return Err(e.into());
    }
    guard.disarm();
    repair_cli::tell_repaired(&c);
    println!("Extracted {} -> {}", entry.name, output.display());
    Ok(())
}

pub(crate) fn remove(
    dir: &Path,
    name: &str,
    recursive: bool,
    trash: bool,
    unlocked: Unlocked,
) -> CliResult {
    let (mut c, lock) = open_to_delete(dir, unlocked)?;
    warn_if_degraded(&c);
    let same_name = c.visible().iter().filter(|e| e.name == name).count();
    delete_named(&mut c, &lock, name, recursive, trash)?;
    catch_up(&mut c, &lock)?;
    let prefix = format!("{name}/");
    if same_name > 1 && !recursive {
        eprintln!(
            "This vault had {same_name} files with that name. One was deleted: run the command again for the next."
        );
    } else if (c.visible().iter()).any(|e| e.name == name || e.name.starts_with(&prefix)) {
        eprintln!(
            "\"{name}\" is still there: another device has changed it, or added something to it."
        );
    }
    Ok(())
}

fn delete_named(
    c: &mut Container,
    lock: &VaultLock,
    name: &str,
    recursive: bool,
    trash: bool,
) -> CliResult {
    let entries = c.visible();
    let exact: Vec<_> = entries.iter().filter(|e| e.name == name).cloned().collect();
    let prefix = format!("{name}/");
    let children: Vec<_> = entries
        .iter()
        .filter(|e| e.name.starts_with(&prefix))
        .cloned()
        .collect();
    if exact.is_empty() && children.is_empty() {
        return Err(format!("\"{name}\" is not a file or folder in this vault").into());
    }
    if !children.is_empty() || exact.iter().any(|e| e.kind == EntryKind::Folder) {
        if !recursive {
            return Err(format!(
                "\"{name}\" is a folder; use `rm -r` to delete it and everything in it"
            )
            .into());
        }
        if trash {
            let ids: Vec<_> = exact.iter().chain(&children).map(|e| e.id).collect();
            return move_to_trash(c, lock, &ids);
        }
        let n = c.delete_tree(lock, name)?;
        println!(
            "Deleted the folder {name}/ ({n} entr{})",
            if n == 1 { "y" } else { "ies" }
        );
        return Ok(());
    }
    if trash {
        return move_to_trash(c, lock, &[exact[0].id]);
    }
    c.delete(lock, &exact[0].id)?;
    println!("Deleted {name}");
    Ok(())
}

fn move_to_trash(c: &mut Container, lock: &VaultLock, ids: &[EntryId]) -> CliResult {
    let out = c.trash(lock, ids, now_ms()?)?;
    for name in &out.too_long {
        eprintln!("Warning: {name}: this path is too long for the trash. It was not deleted.");
    }
    println!(
        "Moved {} item(s) to the trash. They stay there for at least {TRASH_DAYS} days.",
        out.moved.len()
    );
    if out.moved.is_empty() {
        return Err("nothing was moved to the trash".into());
    }
    Ok(())
}

pub(crate) fn now_ms() -> Result<u64, Box<dyn Error>> {
    let time = SystemTime::now().duration_since(UNIX_EPOCH);
    let time = time.map_err(|_| "the clock of this computer is wrong")?;
    Ok(u64::try_from(time.as_millis())?)
}

pub(crate) fn trash(action: TrashAction, unlocked: Unlocked) -> CliResult {
    match action {
        TrashAction::List { dir } => {
            let (c, _lock) = open_opened(&dir, unlocked)?;
            warn_if_degraded(&c);
            let now = now_ms()?;
            let mut files = 0;
            for e in c.trashed() {
                let days = now.saturating_sub(e.deleted_at) / (24 * 60 * 60 * 1000);
                if e.kind == EntryKind::Folder {
                    println!("{days:>3} days ago  {:>10}        {}/", "folder", e.name);
                } else {
                    println!("{days:>3} days ago  {:>10} bytes  {}", e.size, e.name);
                    files += 1;
                }
            }
            println!("{files} file(s) in the trash");
        }
        TrashAction::Restore { dir, name } => {
            let (mut c, lock) = open_to_change(&dir, unlocked)?;
            warn_if_degraded(&c);
            let name = name.strip_suffix('/').unwrap_or(&name);
            let prefix = format!("{name}/");
            let ids: Vec<_> = (c.trashed().into_iter())
                .filter(|e| e.name == name || e.name.starts_with(&prefix))
                .map(|e| e.id)
                .collect();
            if ids.is_empty() {
                return Err(format!("\"{name}\" is not in the trash (see `trash list`)").into());
            }
            let files = c.restore(&lock, &ids)?;
            for (_, name) in &files {
                println!("  {name}");
            }
            println!("Restored {} file(s).", files.len());
        }
        TrashAction::Empty { dir } => {
            let (mut c, lock) = open_to_delete(&dir, unlocked)?;
            warn_if_degraded(&c);
            let ids: Vec<_> = c.trashed().iter().map(|e| e.id).collect();
            c.delete_trashed(&lock, &ids)?;
            catch_up(&mut c, &lock)?;
            println!("Deleted {} item(s) for good.", ids.len());
        }
    }
    Ok(())
}

pub(crate) fn move_or_copy(
    dir: &Path,
    from: &str,
    to: &str,
    copy: bool,
    on_conflict: ConflictArg,
    auto_grow: bool,
    unlocked: Unlocked,
) -> CliResult {
    let replaces = on_conflict == ConflictArg::Replace;
    let (mut c, lock) = if replaces {
        open_to_delete(dir, unlocked)?
    } else {
        open_to_change(dir, unlocked)?
    };
    warn_if_degraded(&c);
    c.set_auto_grow(auto_grow);
    move_or_copy_in(&mut c, &lock, from, to, copy, on_conflict)?;
    if replaces {
        catch_up(&mut c, &lock)?;
    }
    Ok(())
}

fn move_or_copy_in(
    c: &mut Container,
    lock: &VaultLock,
    from: &str,
    to: &str,
    copy: bool,
    on_conflict: ConflictArg,
) -> CliResult {
    let entries = c.visible();
    let source = container::find_source(&entries, from)
        .ok_or_else(|| format!("\"{from}\" is not a file or folder in this vault (see `list`)"))?;
    let into = to.strip_suffix('/');
    let mut planned = match into {
        Some(folder) => container::plan_into(&entries, &[source], folder, copy)?,
        None if container::is_implicit_folder(&entries, to)
            && to != from.strip_suffix('/').unwrap_or(from) =>
        {
            container::plan_into(&entries, &[source], to, copy)?
        }
        None => container::plan_relocate(&entries, &source, to, copy)?,
    };
    if planned.is_empty() {
        println!("Nothing to do.");
        return Ok(());
    }
    let conflicts = container::find_conflicts(&entries, &planned, copy);
    if !conflicts.is_empty() && on_conflict == ConflictArg::Fail {
        for cfl in conflicts.iter().take(10) {
            eprintln!(
                "  conflict: {} -> {} ({})",
                cfl.from,
                cfl.target,
                container_conflict_text(cfl.kind)
            );
        }
        if conflicts.len() > 10 {
            eprintln!("  ... and {} more", conflicts.len() - 10);
        }
        return Err(format!(
            "{} name conflict(s); nothing was changed. Use --on-conflict skip, replace or keep-both.",
            conflicts.len()
        )
        .into());
    }
    let mut skipped = 0usize;
    if !conflicts.is_empty() {
        match on_conflict {
            ConflictArg::Fail => unreachable!(),
            ConflictArg::Skip => {
                let blocked: std::collections::BTreeSet<_> =
                    conflicts.iter().map(|c| c.from.as_str()).collect();
                planned.retain(|p| !blocked.contains(p.from.as_str()));
                skipped = blocked.len();
            }
            ConflictArg::Replace => {
                for cfl in &conflicts {
                    if cfl.kind != ContainerConflictKind::Exists || cfl.existing.is_none() {
                        return Err(format!(
                            "cannot replace {} ({}); nothing was changed",
                            cfl.target,
                            container_conflict_text(cfl.kind)
                        )
                        .into());
                    }
                }
            }
            ConflictArg::KeepBoth => {
                let mut taken = container::taken_names(&entries, &[], copy);
                // Vacated names (non-copy) become free; start from live names.
                if !copy {
                    let vacating: std::collections::BTreeSet<_> =
                        planned.iter().map(|p| p.from.clone()).collect();
                    taken.retain(|n| !vacating.contains(n));
                }
                let blocked: std::collections::BTreeSet<_> =
                    conflicts.iter().map(|c| c.target.clone()).collect();
                for p in planned.iter_mut() {
                    if blocked.contains(&p.to) {
                        let folder = ops::parent(&p.to);
                        let new_name = container::available_name(&taken, folder, ops::leaf(&p.to));
                        taken.insert(new_name.clone());
                        p.to = new_name;
                    } else {
                        taken.insert(p.to.clone());
                    }
                }
            }
        }
    }
    if planned.is_empty() {
        println!("Nothing to do.");
        return Ok(());
    }
    let mut changes = ContainerChanges::default();
    if copy {
        changes.copies = planned.iter().map(|p| (p.id, p.to.clone())).collect();
    } else {
        changes.renames = planned.iter().map(|p| (p.id, p.to.clone())).collect();
    }
    if on_conflict == ConflictArg::Replace {
        let conflicts = container::find_conflicts(&entries, &planned, copy);
        for cfl in conflicts {
            if let Some(id) = cfl.existing {
                changes.deletes.push(id);
            }
        }
    }
    let replaced = changes.deletes.len();
    let outcome = c.apply_changes(lock, changes).map_err(write_err)?;
    let n = if copy {
        outcome.copied.len()
    } else {
        planned.len()
    };
    let verb = if copy { "Copied" } else { "Moved" };
    println!("{verb} {n} file(s).");
    if on_conflict == ConflictArg::Replace && replaced > 0 {
        println!("Replaced {replaced} existing file(s).");
    }
    if skipped > 0 {
        println!("Skipped {skipped} conflicting item(s).");
    }
    Ok(())
}

fn container_conflict_text(kind: ContainerConflictKind) -> &'static str {
    match kind {
        ContainerConflictKind::Exists => "a file with that name exists",
        ContainerConflictKind::SameTarget => "two items would get the same name",
        ContainerConflictKind::FolderInTheWay => "a folder with that name exists",
        ContainerConflictKind::FileInTheWay => "a file with that name is in the way",
    }
}

fn matching_files(
    c: &Container,
    name: &str,
) -> Result<Vec<pyxis_core::container::ListedEntry>, Box<dyn Error>> {
    let entries = c.visible();
    let exact: Vec<_> = entries
        .iter()
        .filter(|e| e.name == name && e.kind == EntryKind::File)
        .cloned()
        .collect();
    if !exact.is_empty() {
        return Ok(exact);
    }
    let prefix = format!("{name}/");
    let children: Vec<_> = entries
        .iter()
        .filter(|e| e.name.starts_with(&prefix) && e.kind == EntryKind::File)
        .cloned()
        .collect();
    if children.is_empty() {
        return Err(
            format!("\"{name}\" is not a file or folder in this vault (see `list`)").into(),
        );
    }
    Ok(children)
}

fn export_relative(requested: &str, full: &str) -> String {
    if full == requested {
        return leaf(full).to_owned();
    }
    let prefix = format!("{requested}/");
    if let Some(rest) = full.strip_prefix(&prefix) {
        format!("{requested}/{rest}")
    } else {
        full.to_owned()
    }
}

pub(crate) fn mkdir(dir: &Path, folder: &str, auto_grow: bool, unlocked: Unlocked) -> CliResult {
    let (mut c, lock) = open_to_change(dir, unlocked)?;
    warn_if_degraded(&c);
    c.set_auto_grow(auto_grow);
    let folder = folder.strip_suffix('/').unwrap_or(folder);
    c.mkdir(&lock, folder).map_err(write_err)?;
    println!("Created folder {folder}/");
    Ok(())
}

fn container_file_ids(c: &Container, names: &[String]) -> Result<Vec<EntryId>, Box<dyn Error>> {
    let entries = c.visible();
    let mut ids = Vec::new();
    for name in names {
        let source = container::find_source(&entries, name).ok_or_else(|| {
            format!("\"{name}\" is not a file or folder in this vault (see `list`)")
        })?;
        match source {
            container::ContainerSource::Entry(id) => ids.push(id),
            container::ContainerSource::Prefix(prefix) => {
                let child = format!("{prefix}/");
                ids.extend(
                    entries
                        .iter()
                        .filter(|e| e.kind == EntryKind::File && e.name.starts_with(&child))
                        .map(|e| e.id),
                );
            }
        }
    }
    ids.sort();
    ids.dedup();
    Ok(ids)
}

pub(crate) fn tag(action: TagAction, unlocked: Unlocked) -> CliResult {
    let dir = action_dir(&action);
    let (mut c, lock) = match action {
        TagAction::List { .. } => open_opened(&dir, unlocked)?,
        _ => open_to_change(&dir, unlocked)?,
    };
    warn_if_degraded(&c);
    match action {
        TagAction::Add { tag, names, .. } => {
            let ids = container_file_ids(&c, &names)?;
            let changed = c.update_tags(&lock, |tags| tags.add(&ids, &tag))?;
            println!(
                "Tagged {changed} file(s) with \"{}\" ({} already had it).",
                pyxis_core::tags::normalize_tag(&tag).unwrap_or(tag),
                ids.len() - changed
            );
        }
        TagAction::Remove { tag, names, .. } => {
            let ids = container_file_ids(&c, &names)?;
            let changed = c.update_tags(&lock, |tags| tags.remove(&ids, &tag))?;
            println!("Removed \"{}\" from {changed} file(s).", tag.trim());
        }
        TagAction::List { name, .. } => match name {
            None => {
                let all = c.visible_tags();
                for (tag, count) in &all {
                    println!("{count:>6}  {tag}");
                }
                println!("{} tag(s)", all.len());
            }
            Some(name) => {
                let ids = container_file_ids(&c, &[name])?;
                let entries = c.visible();
                for id in ids {
                    let file = entries
                        .iter()
                        .find(|e| e.id == id)
                        .map(|e| e.name.as_str())
                        .unwrap_or("?");
                    let list = c.tags().get(&id);
                    if list.is_empty() {
                        println!("{file}: (no tags)");
                    } else {
                        println!("{file}: {}", list.join(", "));
                    }
                }
            }
        },
        TagAction::Rename { from, to, .. } => {
            let changed = c.update_tags(&lock, |tags| tags.rename(&from, &to))?;
            println!("Renamed the tag on {changed} file(s).");
        }
        TagAction::Delete { tag, .. } => {
            let changed = c.update_tags(&lock, |tags| tags.delete(&tag))?;
            println!("Deleted the tag from {changed} file(s). The files themselves are unchanged.");
        }
    }
    Ok(())
}

fn action_dir(action: &TagAction) -> PathBuf {
    match action {
        TagAction::Add { dir, .. }
        | TagAction::Remove { dir, .. }
        | TagAction::List { dir, .. }
        | TagAction::Rename { dir, .. }
        | TagAction::Delete { dir, .. } => dir.clone(),
    }
}

pub(crate) fn check(pw: &mut Passwords, dir: &Path) -> CliResult {
    let unlocked = super::unlock_vault(pw, dir)?;
    let Unlocked {
        key,
        _lock: lock,
        header: _,
    } = unlocked;
    let bar = progress_bar(1, "Checking");
    let report = container::check(
        dir,
        key,
        &lock,
        &mut |done, total| {
            bar.set_length(u64::from(total.max(1)));
            bar.set_position(u64::from(done));
        },
        &|| false,
    )?;
    bar.finish_and_clear();
    print_check(&report);
    let not_repaired = CheckReport {
        repaired_pages: 0,
        ..report.clone()
    };
    if report.is_fully_ok() {
        println!("This container checked out. Nothing was changed.");
        Ok(())
    } else if not_repaired.is_fully_ok() {
        Err(format!("{} page(s) are damaged, but nothing is lost: run `pyxis protect` to repair them (the vault was not changed)", report.repaired_pages).into())
    } else if is_only_not_synced(&report) {
        Err("this folder is not completely synced or merged yet, as said above; nothing is known to be damaged (the vault was not changed)".into())
    } else {
        eprintln!(
            "Run `pyxis recover <new-folder>` to copy every fully authenticated entry into a new container. The original is not changed."
        );
        Err("the check found problems (the vault was not changed)".into())
    }
}

/// All that is wrong is what the sync app, or a merge, may still bring.
fn is_only_not_synced(report: &CheckReport) -> bool {
    let Some(sync) = &report.sync else {
        return false;
    };
    let is_missing = |id: &EntryId| sync.missing.contains(id);
    report.index_ok
        && (report.damaged.iter()).all(|e| e.id.as_ref().is_some_and(is_missing))
        && report.partial.iter().all(|e| is_missing(&e.id))
}

pub(crate) fn recover(
    pw: &mut Passwords,
    dir: &Path,
    dest: &Path,
    include_partial: bool,
) -> CliResult {
    if dir == dest {
        return Err("the recovery destination must be a different folder from the source".into());
    }
    // Read the password once: it unlocks the source and wraps the new
    // container's master key. It can be changed afterwards with `passwd`.
    let (lock, header) = store::open_exclusive(dir)?;
    let password = pw.read("Password: ")?;
    let key =
        pyxis_core::vault::unlock_with_keyfile(&header, password.as_bytes(), pw.keyfile_digest())?;
    let bar = progress_bar(1, "Recovering");
    let report = container::salvage(
        dir,
        key,
        &lock,
        dest,
        password.as_bytes(),
        SalvageOptions {
            include_partial,
            ..SalvageOptions::default()
        },
        &mut |done, total| {
            bar.set_length(u64::from(total.max(1)));
            bar.set_position(u64::from(done));
        },
        &|| false,
    )
    .map_err(write_err)?;
    bar.finish_and_clear();
    print_salvage(&report);
    if header.requires_keyfile() {
        println!(
            "  The new vault opens with the password alone, without the keyfile. You can turn the keyfile on again in the app's settings."
        );
    }
    Ok(())
}

pub(crate) fn convert(
    pw: &mut Passwords,
    dir: &Path,
    dest: &Path,
    layout: Layout,
    large: bool,
) -> CliResult {
    // The password unlocks the vault and locks the new one.
    let (lock, header) = store::open_exclusive(dir)?;
    if header.container().layout == Layout::SingleFile && layout == Layout::SingleFile {
        return Err(
            "the vault has that layout already; for a new master key, use `pyxis rekey`".into(),
        );
    }
    if let Layout::Packs { .. } = layout {
        eprintln!("Warning: {SYNCED_WARNING}");
    }
    let password = pw.read("Password: ")?;
    let digest = pw.keyfile_digest().filter(|_| header.requires_keyfile());
    let key = pyxis_core::vault::unlock_with_keyfile(&header, password.as_bytes(), digest)?;
    let had_recovery_key = header.has_recovery_key();
    let unlocked = Unlocked {
        key,
        _lock: lock,
        header,
    };
    let (mut c, _lock) = open_opened(dir, unlocked)?;
    let bar = progress_bar(1, "Copying");
    let result = c.convert(
        dest,
        password.as_bytes(),
        digest,
        layout,
        large.then_some(MAX_PACK_PAGE_SIZE),
        &mut |done, total| {
            bar.set_length(u64::from(total.max(1)));
            bar.set_position(u64::from(done));
        },
        &|| false,
    );
    bar.finish_and_clear();
    let report = result.map_err(write_err)?;
    println!(
        "Copied {} entr{} into the new vault {}",
        report.recovered.len(),
        if report.recovered.len() == 1 {
            "y"
        } else {
            "ies"
        },
        dest.display()
    );
    println!("Layout:     {}", describe_layout(layout));
    if layout != Layout::SingleFile {
        print_limit(store::read_header(dest)?.container().page_size);
    }
    println!(
        "It opens with the same password{} and has a new master key. {} was not changed: check the new vault before you delete the old one.",
        if digest.is_some() { " and keyfile" } else { "" },
        dir.display()
    );
    if had_recovery_key {
        println!("It has no recovery key. Make a new one with `pyxis recovery create`.");
    }
    Ok(())
}

fn print_check(report: &CheckReport) {
    println!("Container check");
    println!(
        "  Header:              {}",
        if report.header_ok { "ok" } else { "failed" }
    );
    // A vault for a synced folder has no slots.
    let slots = if report.sync.is_some() {
        &[]
    } else {
        &report.slots[..]
    };
    for (i, slot) in slots.iter().enumerate() {
        let status = if slot.authentic {
            match slot.generation {
                Some(g) => format!("ok (generation {g})"),
                None => "ok".into(),
            }
        } else {
            match slot.reason {
                Some(why) => format!("failed ({why})"),
                None => "failed to authenticate".into(),
            }
        };
        println!("  Superblock slot {i}:   {status}");
    }
    let index = if report.index_ok {
        match report.generation {
            Some(g) if report.used_older_generation => {
                format!("ok (generation {g}, older copy used)")
            }
            Some(g) => format!("ok (generation {g})"),
            None => "ok".into(),
        }
    } else {
        match report.index_reason {
            Some(why) => format!("failed ({why})"),
            None => "failed".into(),
        }
    };
    println!("  Index:               {index}");
    let health = match report.health {
        Some(SuperblockHealth::Clean) => "clean",
        Some(SuperblockHealth::Degraded) => "degraded (writes are refused)",
        None => "unreadable",
    };
    println!("  Health:              {health}");
    if let Some(sync) = &report.sync {
        let lines = describe_sync(sync);
        println!(
            "  Synced:              {}",
            if lines.is_empty() {
                "completely"
            } else {
                "not completely"
            }
        );
        for line in lines {
            println!("    {line}");
        }
    }
    println!();
    if !report.healthy.is_empty() {
        println!("  Healthy ({}):", report.healthy.len());
        for e in &report.healthy {
            println!(
                "    {}",
                format_entry(&e.name, e.kind, Some(e.size), e.thumbnail_ok)
            );
        }
    }
    if !report.partial.is_empty() {
        println!("  Partial ({}):", report.partial.len());
        for e in &report.partial {
            println!(
                "    {}  {} of {} pages authenticated ({} of {})",
                e.name,
                e.authentic_pages,
                e.total_pages,
                format_byte_size(e.authentic_bytes),
                format_byte_size(e.original_size)
            );
        }
    }
    if !report.damaged.is_empty() {
        println!("  Damaged or unreadable ({}):", report.damaged.len());
        for e in &report.damaged {
            let name = e.name.as_deref().unwrap_or("(name could not be read)");
            println!("    {name}  ({})", e.reason);
        }
    }
}

/// What the source of a recovery had that is not in the new vault, because it
/// could not be read or belongs to another state.
fn print_left_behind(sync: &SyncState) {
    if sync.others > 0 {
        println!(
            "  NOT in the new vault: {} state(s) that other devices saved at the same time. Run `pyxis merge` on the old folder and recover it again, or keep that folder and merge it into the new vault.",
            sync.others
        );
    }
    if sync.unread > 0 {
        println!(
            "  NOT in the new vault: {} saved change(s) that cannot be read. They are still being synced, or were lost. Keep the old folder.",
            sync.unread
        );
    }
}

fn print_salvage(report: &SalvageReport) {
    let n = report.recovered.len() + report.partial_recovered.len();
    println!(
        "Recovered {n} entr{} into {}",
        if n == 1 { "y" } else { "ies" },
        report.dest.display()
    );
    if let Some(sync) = &report.sync {
        print_left_behind(sync);
    }
    if report.used_older_generation {
        if let Some(g) = report.generation {
            println!("  Used the older superblock (generation {g}).");
        } else {
            println!("  Used the older superblock.");
        }
    }
    if !report.partial_recovered.is_empty() {
        println!(
            "  Copied authenticated prefixes of {} damaged file(s):",
            report.partial_recovered.len()
        );
        for e in &report.partial_recovered {
            println!(
                "    {}  {} of {}",
                e.name,
                format_byte_size(e.authentic_bytes),
                format_byte_size(e.original_size)
            );
        }
    }
    if !report.lost.is_empty() {
        println!("  Lost ({}):", report.lost.len());
        for e in &report.lost {
            let name = e.name.as_deref().unwrap_or("(name could not be read)");
            println!("    {name}  ({})", e.reason);
        }
    }
    if !report.partial_skipped.is_empty() {
        println!(
            "  Partial, not copied ({}). Pass --include-partial to copy each authenticated prefix:",
            report.partial_skipped.len()
        );
        for e in &report.partial_skipped {
            println!(
                "    {}  {} of {}",
                e.name,
                format_byte_size(e.authentic_bytes),
                format_byte_size(e.original_size)
            );
        }
    }
}

fn format_entry(name: &str, kind: EntryKind, size: Option<u64>, thumbnail_ok: bool) -> String {
    let kind = match kind {
        EntryKind::Folder => "folder",
        EntryKind::File => "file",
    };
    let mut out = format!("{name}  ({kind}");
    if kind == "file" {
        if let Some(n) = size {
            out.push_str(&format!(", {}", format_byte_size(n)));
        }
        if thumbnail_ok {
            out.push_str(", thumbnail ok");
        }
    }
    out.push(')');
    out
}
