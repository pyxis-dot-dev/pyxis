//! CLI commands for container vaults (`vault.pxc`).
//!
//! Create, list, add, export, delete, rename, copy, mkdir, tags, a
//! header-only password change, reserved-capacity growth, a crash-safe
//! master-key rekey, an integrity check and recovery into a new container
//! go through this backend.

use super::{
    CliResult, ConflictArg, Passwords, TagAction, Unlocked, check_new_password, confirm_wipe,
    create_new_file, describe_kdf, inside_folder, progress_bar, warn_about_strength,
};
use pyxis_core::container::{
    self, CheckReport, Container, ContainerChanges, ContainerConflictKind, ContainerError,
    DEFAULT_PAGE_SIZE, EntryKind, GrowthPlan, SalvageOptions, SalvageReport, SuperblockHealth,
    format_byte_size,
};
use pyxis_core::kdf::Strength;
use pyxis_core::ops;
use pyxis_core::store::{self, VaultLock};
use pyxis_core::vault::{Algorithm, EntryId, Header};
use pyxis_core::wipe;
use std::error::Error;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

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
    Ok((Container::open(dir, key, &lock)?, lock))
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

/// A free path under `dest` for `relative` (vault name). Never overwrites:
/// a taken leaf gets " (2)" before the extension.
fn unique_dest(dest: &Path, relative: &str) -> Result<PathBuf, Box<dyn Error>> {
    let relative = vault_relative(relative)?;
    let candidate = dest.join(&relative);
    if !candidate.exists() {
        return Ok(candidate);
    }
    let parent = candidate.parent().unwrap_or(dest).to_path_buf();
    let file_name = candidate
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let (stem, ext) = match file_name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() && !file_name.starts_with('.') => {
            (stem, Some(ext))
        }
        _ => (file_name, None),
    };
    for n in 2..10_000u32 {
        let name = match ext {
            Some(ext) => format!("{stem} ({n}).{ext}"),
            None => format!("{stem} ({n})"),
        };
        let path = parent.join(name);
        if !path.exists() {
            return Ok(path);
        }
    }
    Err("could not find a free name in the destination folder".into())
}

fn vault_relative(name: &str) -> Result<String, Box<dyn Error>> {
    pyxis_core::vault::clean_entry_path(name).ok_or_else(|| "that name is not a safe path".into())
}

pub(crate) fn create_container(
    pw: &mut Passwords,
    dir: &Path,
    algorithm: Algorithm,
    strength: Strength,
    pages: u32,
    page_size: Option<u32>,
) -> CliResult {
    if dir.exists() {
        return Err(format!(
            "{} already exists; `create` makes a NEW folder (pick a name that isn't taken)",
            dir.display()
        )
        .into());
    }
    let page_size = page_size.unwrap_or(DEFAULT_PAGE_SIZE);
    eprintln!(
        "Warning: the container format is experimental. Reserved capacity grows in coarse \
size steps when a write would not fit (or when you run `pyxis grow`). The file size \
is visible without a password, so a grow reveals that capacity went up by a step."
    );
    warn_about_strength(strength);
    let password = pw.read_new()?;
    check_new_password(password.as_bytes())?;
    let started = std::time::Instant::now();
    let (header, _key, _lock, _c) = container::Container::create_with_keyfile(
        dir,
        password.as_bytes(),
        pw.keyfile_digest(),
        algorithm,
        strength.params(),
        page_size,
        pages,
        &mut |_, _| {},
        &|| false,
    )?;
    let took = started.elapsed();
    println!(
        "Created experimental container vault at {} ({algorithm})",
        dir.display()
    );
    println!(
        "Capacity:   {} (visible without a password; grows later in fixed size steps if you confirm)",
        describe_capacity(page_size, pages)
    );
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
    let file_len = fs::metadata(dir.join(store::CONTAINER_FILE))
        .map(|m| m.len())
        .ok();
    // Capacity comes from the file length here, and from the authenticated
    // superblock with --check-index. The header's page_count is only the
    // create-time value (it is in the key-wrap AAD, so a grow can't update
    // it), so it is never shown as capacity.
    match file_len {
        Some(n) => println!(
            "Reserved:   {} (from file size)",
            describe_capacity(
                params.page_size,
                pyxis_core::container::reserved_pages_for_len(params.page_size, n)
            )
        ),
        None => println!("Reserved:   (container file missing)"),
    }
    match file_len {
        Some(n) => println!("On disk:    {n} bytes (visible without a password)"),
        None => println!("On disk:    (container file missing)"),
    }
    for copy in container::find_copies(dir)? {
        println!("Other copy: {} (see `pyxis merge`)", copy.display());
    }
    if check_index {
        let unlocked = super::unlock_vault(pw, dir)?;
        let (c, _lock) = open_opened(dir, unlocked)?;
        warn_if_degraded(&c);
        let files = c
            .list()
            .iter()
            .filter(|e| e.kind == EntryKind::File)
            .count();
        println!(
            "Live:       {} ({} of {} data pages in use, {} free)",
            describe_capacity(c.page_size(), c.page_count()),
            c.page_count().saturating_sub(c.free_pages()),
            c.page_count(),
            c.free_pages()
        );
        println!("Files:      {files}");
        if c.health() == SuperblockHealth::Degraded {
            println!("State:      degraded (mutations refused)");
        }
    } else {
        println!("Files:      (encrypted; use --check-index or `list` to see the count)");
    }
    Ok(())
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

/// Grow the reserved capacity of an experimental container vault.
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

/// Compact an experimental container vault to the smallest bucket that fits
/// its contents plus headroom.
pub(crate) fn compact(pw: &mut Passwords, dir: &Path) -> CliResult {
    let unlocked = super::unlock_vault(pw, dir)?;
    let (mut c, lock) = open_opened(dir, unlocked)?;
    warn_if_degraded(&c);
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

pub(crate) fn add(
    pw: &mut Passwords,
    dir: &Path,
    file: &Path,
    wipe: Option<bool>,
    auto_grow: bool,
    unlocked: Unlocked,
) -> CliResult {
    let name = file
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("that path has no usable file name")?;
    if wipe.is_some() && inside_folder(dir, file) {
        return Err(
            "that file is inside the vault's folder; --wipe-originals would destroy the \
vault's own files (nothing was done)"
                .into(),
        );
    }
    // Stat BEFORE open: opening a FIFO or device would block or stream an
    // unknown length, and we refuse those rather than start a write.
    let meta = fs::metadata(file).map_err(|e| format!("couldn't read {}: {e}", file.display()))?;
    if !meta.is_file() {
        return Err(
            "the container format needs a regular file of known size before writing (named pipes, devices and other special files are refused so a full container cannot be left half-written)"
                .into(),
        );
    }
    if wipe == Some(false) {
        confirm_wipe(pw, file)?;
    }
    let input = File::open(file).map_err(|e| format!("couldn't read {}: {e}", file.display()))?;
    let total = meta.len();
    let stamp = wipe::FileStamp::of(&meta);
    let (mut c, lock) = open_opened(dir, unlocked)?;
    warn_if_degraded(&c);
    c.set_auto_grow(auto_grow);
    let bar = progress_bar(total, "Encrypting");
    let mut hashing = wipe::HashingReader::new(input);
    let result = {
        let mut wrapped = bar.wrap_read(&mut hashing);
        c.add_from_reader(&lock, name, total, &mut wrapped)
    };
    bar.finish_and_clear();
    let id = result.map_err(write_err)?;
    if wipe.is_some() {
        let (len, imported_hash) = hashing.finish();
        let mut sink = wipe::HashingWriter::new();
        let contents_ok = c.export(&id, &mut sink).map_err(|e| e.to_string());
        let contents_ok = contents_ok.and_then(|_| {
            let (got_len, got) = sink.finish();
            if got_len == len && got == imported_hash {
                Ok(())
            } else {
                Err("the stored contents differ".into())
            }
        });
        if let Err(e) = contents_ok {
            let _ = c.delete(&lock, &id);
            return Err(format!(
                "the check after encrypting failed ({e}); nothing was added and the original was kept"
            )
            .into());
        }
        println!("Added {name} as {}", store::to_hex(&id));
        // The vault must still be the one the file went into.
        if let Err(e) = c.check_file() {
            return Err(format!(
                "the original was NOT deleted, because the vault could not be confirmed: {e}"
            )
            .into());
        }
        let options = wipe::WipeOptions {
            expected: Some(stamp),
            allow_hard_links: false,
            expected_hash: Some(imported_hash),
        };
        let bar = progress_bar(total, "Wiping");
        let outcome = wipe::wipe_file(file, &options, &mut |done| bar.set_position(done));
        bar.finish_and_clear();
        return match outcome {
            wipe::WipeOutcome::Wiped => {
                println!("Wiped the original (best effort).");
                Ok(())
            }
            wipe::WipeOutcome::WipedBestEffort(notes) => {
                println!("Wiped the original (best effort), with notes:");
                for note in notes {
                    println!("  {note}");
                }
                Ok(())
            }
            wipe::WipeOutcome::Failed(why) => {
                Err(format!("{name} was added, but the original was NOT deleted: {why}").into())
            }
        };
    }
    println!("Added {name} as {}", store::to_hex(&id));
    Ok(())
}

pub(crate) fn list(dir: &Path, tag: Option<&str>, unlocked: Unlocked) -> CliResult {
    let algorithm = unlocked.header.algorithm;
    let (c, _lock) = open_opened(dir, unlocked)?;
    warn_if_degraded(&c);
    println!("Algorithm: {algorithm}");
    let wanted = tag.map(|tag| c.tags().ids_with(tag));
    let mut rows: Vec<_> = c
        .list()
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
        let out_path = unique_dest(dest, &relative)?;
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let renamed = out_path.file_name() != Path::new(&relative).file_name();
        let file = create_new_file(&out_path)?;
        // Unlink the partial plaintext on error or panic unwind; disarmed
        // once the write is fully flushed.
        let mut guard = store::UnlinkOnDrop::new(&out_path);
        let mut out = BufWriter::new(file);
        let result = c.export(&entry.id, &mut out);
        let result = result.and_then(|_| out.flush().map_err(Into::into));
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
        .list()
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
    drop(out);
    if let Err(e) = result {
        drop(guard);
        return Err(e.into());
    }
    guard.disarm();
    println!("Extracted {} -> {}", entry.name, output.display());
    Ok(())
}

pub(crate) fn remove(dir: &Path, name: &str, recursive: bool, unlocked: Unlocked) -> CliResult {
    let (mut c, lock) = open_opened(dir, unlocked)?;
    warn_if_degraded(&c);
    let entries = c.list();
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
        let n = c.delete_tree(&lock, name)?;
        println!(
            "Deleted the folder {name}/ ({n} entr{})",
            if n == 1 { "y" } else { "ies" }
        );
        return Ok(());
    }
    c.delete(&lock, &exact[0].id)?;
    println!("Deleted {name}");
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
    let (mut c, lock) = open_opened(dir, unlocked)?;
    warn_if_degraded(&c);
    c.set_auto_grow(auto_grow);
    let entries = c.list();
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
    let outcome = c.apply_changes(&lock, changes).map_err(write_err)?;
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
    let entries = c.list();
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
    let (mut c, lock) = open_opened(dir, unlocked)?;
    warn_if_degraded(&c);
    c.set_auto_grow(auto_grow);
    let folder = folder.strip_suffix('/').unwrap_or(folder);
    c.mkdir(&lock, folder).map_err(write_err)?;
    println!("Created folder {folder}/");
    Ok(())
}

fn container_file_ids(c: &Container, names: &[String]) -> Result<Vec<EntryId>, Box<dyn Error>> {
    let entries = c.list();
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
    let (mut c, lock) = open_opened(&action_dir(&action), unlocked)?;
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
                let all = c.tags().all();
                for (tag, count) in &all {
                    println!("{count:>6}  {tag}");
                }
                println!("{} tag(s)", all.len());
            }
            Some(name) => {
                let ids = container_file_ids(&c, &[name])?;
                let entries = c.list();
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
    if report.is_fully_ok() {
        println!("This container checked out. Nothing was changed.");
        Ok(())
    } else {
        eprintln!(
            "Run `pyxis recover <new-folder>` to copy every fully authenticated entry into a new container. The original is not changed."
        );
        Err("the check found problems (the vault was not changed)".into())
    }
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
        SalvageOptions { include_partial },
        &mut |done, total| {
            bar.set_length(u64::from(total.max(1)));
            bar.set_position(u64::from(done));
        },
        &|| false,
    )
    .map_err(write_err)?;
    bar.finish_and_clear();
    print_salvage(&report);
    Ok(())
}

fn print_check(report: &CheckReport) {
    println!("Container check");
    println!(
        "  Header:              {}",
        if report.header_ok { "ok" } else { "failed" }
    );
    for (i, slot) in report.slots.iter().enumerate() {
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

fn print_salvage(report: &SalvageReport) {
    let n = report.recovered.len() + report.partial_recovered.len();
    println!(
        "Recovered {n} entr{} into {}",
        if n == 1 { "y" } else { "ies" },
        report.dest.display()
    );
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
