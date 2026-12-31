//! Multi-file and recursive folder `pyxis add` backed by `Container::add_batch`.
//!
//! Single-file imports keep their exact original output and error behaviour.
//! Folder and multi-file imports unlock the vault once, walk directories
//! safely (never following symlinks or crossing into the vault folder itself),
//! resolve name conflicts before encrypting, and stream files in checkpointed
//! `Container::add_batch` chunks so pack vaults stay compact and `--wipe-originals`
//! frees disk space incrementally without needing 2× total storage.

use super::container_cli::{
    catch_up, now_ms, open_to_change, open_to_delete, warn_if_degraded, write_err,
};
use super::{
    CliResult, ConflictArg, Passwords, Unlocked, confirm, confirm_wipe, inside_folder, progress_bar,
};
use indicatif::ProgressBar;
use pyxis_core::container::{
    BatchAddSource, BatchAddStatus, Container, ContainerError, EntryDates, EntryKind,
    available_name, is_reserved, taken_names,
};
use pyxis_core::ops;
use pyxis_core::store::{self, VaultLock};
use pyxis_core::vault::{EntryId, clean_entry_path};
use pyxis_core::wipe::{self, FileStamp, HashingReader, HashingWriter, WipeOptions, WipeOutcome};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::error::Error;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Maximum folder nesting depth when walking a directory (matches `pyxis-service`).
const MAX_WALK_DEPTH: usize = 64;
/// Checkpoint batch commit every N files or M bytes so interrupted large
/// imports preserve progress and `--wipe-originals` reclaims space as it goes.
const BATCH_MAX_FILES: usize = 256;
const BATCH_MAX_BYTES: u64 = 128 * 1024 * 1024;
/// Buffer size for streaming `--on-conflict replace` writes.
const STREAM_BUF_BYTES: usize = 64 * 1024;

/// Validates the optional `--into` vault folder prefix before unlocking.
pub(crate) fn clean_into_prefix(into: Option<&str>) -> Result<String, Box<dyn Error>> {
    let Some(raw) = into else {
        return Ok(String::new());
    };
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    clean_entry_path(trimmed)
        .filter(|name| !is_reserved(name))
        .ok_or_else(|| format!("--into folder {raw:?} is not a valid vault path").into())
}

/// True if `path` is the vault folder itself or lies inside it.
pub(crate) fn path_inside_vault(dir: &Path, path: &Path) -> bool {
    if inside_folder(dir, path) {
        return true;
    }
    match (fs::canonicalize(dir), fs::canonicalize(path)) {
        (Ok(d), Ok(p)) => p.starts_with(&d),
        _ => false,
    }
}

/// Confirms `--wipe-originals` before unlocking so `--password-stdin` without
/// `--yes` fails fast without doing any work.
pub(crate) fn confirm_wipe_paths(pw: &Passwords, paths: &[PathBuf]) -> CliResult {
    if paths.len() == 1 && !paths[0].is_dir() {
        return confirm_wipe(pw, &paths[0]);
    }
    let summary = if paths.len() == 1 {
        format!("every file imported from {}", paths[0].display())
    } else {
        format!("every file imported from {} path(s)", paths.len())
    };
    let text = format!(
        "After each file is encrypted and checked, {summary} will be overwritten and deleted (best-effort wipe).\n{}",
        wipe::LIMITS_WARNING
    );
    confirm(pw, "--wipe-originals", &text)
}

struct PlannedFile {
    source: PathBuf,
    vault_name: String,
    size: u64,
}

struct ReplaceFile {
    source: PathBuf,
    vault_name: String,
    size: u64,
    existing_id: EntryId,
}

struct WalkResult {
    items: Vec<PlannedFile>,
    skipped_notes: Vec<String>,
    had_dir: bool,
}

fn join_vault_path(prefix: &str, name: &str) -> Option<String> {
    let name = if prefix.is_empty() {
        clean_entry_path(name)
    } else {
        clean_entry_path(&format!("{prefix}/{name}"))
    };
    name.filter(|name| !is_reserved(name))
}

fn walk_inputs(dir: &Path, paths: &[PathBuf], into: &str) -> Result<WalkResult, Box<dyn Error>> {
    let vault_canon = fs::canonicalize(dir).ok();
    let mut items = Vec::new();
    let mut skipped_notes = Vec::new();
    let mut had_dir = false;

    for path in paths {
        let meta =
            fs::metadata(path).map_err(|e| format!("couldn't read {}: {e}", path.display()))?;
        if meta.is_dir() {
            had_dir = true;
            if let (Some(vc), Ok(pc)) = (&vault_canon, fs::canonicalize(path))
                && pc.starts_with(vc)
            {
                return Err("cannot add the vault's own folder into itself".into());
            }
            let dir_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| format!("{} has no usable folder name", path.display()))?;
            let root_vault = join_vault_path(into, dir_name).ok_or_else(|| {
                format!("folder name {} is not allowed in a vault", path.display())
            })?;
            walk_dir(
                path,
                root_vault,
                vault_canon.as_deref(),
                &mut items,
                &mut skipped_notes,
            );
        } else if meta.is_file() {
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or("that path has no usable file name")?;
            let vault_name = join_vault_path(into, file_name)
                .ok_or_else(|| format!("file name {file_name:?} is not allowed in a vault"))?;
            items.push(PlannedFile {
                source: path.clone(),
                vault_name,
                size: meta.len(),
            });
        } else {
            return Err(
                "the container format needs a regular file of known size before writing (named pipes, devices and other special files are refused so a full container cannot be left half-written)"
                    .into(),
            );
        }
    }

    if had_dir || items.len() > 1 {
        items.sort_by(|a, b| a.vault_name.cmp(&b.vault_name));
    }
    Ok(WalkResult {
        items,
        skipped_notes,
        had_dir,
    })
}

fn walk_dir(
    root: &Path,
    root_vault: String,
    vault_canon: Option<&Path>,
    items: &mut Vec<PlannedFile>,
    skipped_notes: &mut Vec<String>,
) {
    let mut stack = vec![(root.to_path_buf(), root_vault, 0usize)];
    while let Some((cur_dir, vault_dir, depth)) = stack.pop() {
        let reader = match fs::read_dir(&cur_dir) {
            Ok(r) => r,
            Err(e) => {
                skipped_notes.push(format!("{vault_dir}: couldn't read folder ({e})"));
                continue;
            }
        };
        for entry in reader {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    skipped_notes.push(format!("{vault_dir}: {e}"));
                    continue;
                }
            };
            let Some(file_name) = entry.file_name().to_str().map(str::to_owned) else {
                skipped_notes.push(format!(
                    "{vault_dir}/{}: name isn't valid UTF-8, skipped",
                    entry.file_name().to_string_lossy()
                ));
                continue;
            };
            let shown = format!("{vault_dir}/{file_name}");
            let file_type = match entry.file_type() {
                Ok(t) => t,
                Err(e) => {
                    skipped_notes.push(format!("{shown}: {e}"));
                    continue;
                }
            };
            if file_type.is_symlink() {
                skipped_notes.push(format!(
                    "{shown}: symbolic link, skipped (links are never followed)"
                ));
                continue;
            }
            let entry_path = entry.path();
            if file_type.is_dir() {
                if let (Some(vc), Ok(ec)) = (vault_canon, fs::canonicalize(&entry_path))
                    && ec == vc
                {
                    skipped_notes.push(format!("{shown}: vault folder itself, skipped"));
                    continue;
                }
                let Some(clean) = clean_entry_path(&shown) else {
                    skipped_notes.push(format!("{shown}: name not allowed or too long, skipped"));
                    continue;
                };
                if depth + 1 > MAX_WALK_DEPTH {
                    skipped_notes.push(format!(
                        "{shown}: more than {MAX_WALK_DEPTH} folders deep, skipped"
                    ));
                } else {
                    stack.push((entry_path, clean, depth + 1));
                }
            } else if file_type.is_file() {
                let Some(clean) = clean_entry_path(&shown) else {
                    skipped_notes.push(format!("{shown}: name not allowed or too long, skipped"));
                    continue;
                };
                let size = match entry.metadata() {
                    Ok(m) => m.len(),
                    Err(e) => {
                        skipped_notes.push(format!("{shown}: couldn't read metadata ({e})"));
                        continue;
                    }
                };
                items.push(PlannedFile {
                    source: entry_path,
                    vault_name: clean,
                    size,
                });
            } else {
                skipped_notes.push(format!("{shown}: not a regular file, skipped"));
            }
        }
    }
}

fn ancestor_prefixes(name: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut cur = ops::parent(name);
    while !cur.is_empty() {
        out.push(cur);
        cur = ops::parent(cur);
    }
    out
}

enum ConflictKind {
    FileExists,
    FolderInWay,
    FileAsParent(String),
    DuplicateInBatch,
}

impl ConflictKind {
    fn text(&self) -> String {
        match self {
            ConflictKind::FileExists => "a file with that name already exists".into(),
            ConflictKind::FolderInWay => "a folder with that name already exists".into(),
            ConflictKind::FileAsParent(p) => {
                format!("a file named {p:?} is in the way of its folder")
            }
            ConflictKind::DuplicateInBatch => {
                "another input in this command has the same name".into()
            }
        }
    }
}

struct ResolvedPlan {
    to_add: Vec<PlannedFile>,
    to_replace: Vec<ReplaceFile>,
    skipped_conflicts: usize,
}

fn resolve_conflicts(
    c: &Container,
    items: Vec<PlannedFile>,
    on_conflict: ConflictArg,
) -> Result<ResolvedPlan, Box<dyn Error>> {
    let entries = c.visible();
    let mut existing_files: HashMap<String, EntryId> = HashMap::new();
    let mut existing_folders: HashSet<String> = HashSet::new();
    for e in &entries {
        match e.kind {
            EntryKind::File => {
                existing_files.insert(e.name.clone(), e.id);
                for anc in ancestor_prefixes(&e.name) {
                    existing_folders.insert(anc.to_owned());
                }
            }
            EntryKind::Folder => {
                existing_folders.insert(e.name.clone());
                for anc in ancestor_prefixes(&e.name) {
                    existing_folders.insert(anc.to_owned());
                }
            }
        }
    }

    let mut taken: BTreeSet<String> = taken_names(&entries, &[], false);
    for folder in &existing_folders {
        taken.insert(folder.clone());
    }

    let mut batch_files: HashSet<String> = HashSet::new();
    let mut batch_folders: HashSet<String> = HashSet::new();
    let mut to_add = Vec::new();
    let mut to_replace = Vec::new();
    let mut conflicts: Vec<(String, ConflictKind)> = Vec::new();
    let mut skipped_conflicts = 0usize;

    for mut item in items {
        let name = item.vault_name.clone();
        let parent_file = ancestor_prefixes(&name)
            .into_iter()
            .find(|anc| existing_files.contains_key(*anc) || batch_files.contains(*anc));
        if let Some(p) = parent_file {
            let kind = ConflictKind::FileAsParent(p.to_owned());
            match on_conflict {
                ConflictArg::Skip => {
                    skipped_conflicts += 1;
                    continue;
                }
                ConflictArg::Fail | ConflictArg::KeepBoth | ConflictArg::Replace => {
                    conflicts.push((name, kind));
                    continue;
                }
            }
        }

        let folder_in_way = existing_folders.contains(&name) || batch_folders.contains(&name);
        let batch_dup = batch_files.contains(&name);
        let existing_id = existing_files.get(&name).copied();

        if folder_in_way || batch_dup || existing_id.is_some() {
            let kind = if folder_in_way {
                ConflictKind::FolderInWay
            } else if batch_dup {
                ConflictKind::DuplicateInBatch
            } else {
                ConflictKind::FileExists
            };
            match on_conflict {
                ConflictArg::Fail => {
                    conflicts.push((name, kind));
                    continue;
                }
                ConflictArg::Skip => {
                    skipped_conflicts += 1;
                    continue;
                }
                ConflictArg::KeepBoth => {
                    let new_name = available_name(&taken, ops::parent(&name), ops::leaf(&name));
                    item.vault_name = new_name;
                }
                ConflictArg::Replace => {
                    if let (Some(id), false, false) = (existing_id, folder_in_way, batch_dup) {
                        batch_files.insert(name.clone());
                        for anc in ancestor_prefixes(&name) {
                            batch_folders.insert(anc.to_owned());
                            taken.insert(anc.to_owned());
                        }
                        taken.insert(name.clone());
                        to_replace.push(ReplaceFile {
                            source: item.source,
                            vault_name: name,
                            size: item.size,
                            existing_id: id,
                        });
                        continue;
                    }
                    conflicts.push((name, kind));
                    continue;
                }
            }
        }

        taken.insert(item.vault_name.clone());
        batch_files.insert(item.vault_name.clone());
        for anc in ancestor_prefixes(&item.vault_name) {
            batch_folders.insert(anc.to_owned());
            taken.insert(anc.to_owned());
        }
        to_add.push(item);
    }

    if !conflicts.is_empty() {
        // Keep the single-file duplicate error message identical to before.
        if conflicts.len() == 1
            && matches!(conflicts[0].1, ConflictKind::FileExists)
            && to_add.is_empty()
            && to_replace.is_empty()
        {
            return Err(ContainerError::NameTaken(conflicts[0].0.clone()).into());
        }
        for (name, kind) in conflicts.iter().take(10) {
            eprintln!("  conflict: {name} ({})", kind.text());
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

    Ok(ResolvedPlan {
        to_add,
        to_replace,
        skipped_conflicts,
    })
}

/// Entry point for `pyxis add <dir> <paths>...`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn add_paths(
    dir: &Path,
    paths: &[PathBuf],
    into: &str,
    on_conflict: ConflictArg,
    wipe_originals: bool,
    auto_grow: bool,
    unlocked: Unlocked,
) -> CliResult {
    let walk = walk_inputs(dir, paths, into)?;
    for note in &walk.skipped_notes {
        eprintln!("Note: {note}");
    }
    if walk.items.is_empty() {
        println!("Nothing to add (0 files found).");
        return Ok(());
    }

    let single_file_mode =
        paths.len() == 1 && !walk.had_dir && into.is_empty() && on_conflict == ConflictArg::Fail;

    let replaces = on_conflict == ConflictArg::Replace;
    let (mut c, lock) = if replaces {
        open_to_delete(dir, unlocked)?
    } else {
        open_to_change(dir, unlocked)?
    };
    warn_if_degraded(&c);
    c.set_auto_grow(auto_grow);
    // Makes room, if something has been in the trash for long enough.
    c.delete_old_trash(&lock, now_ms()?)?;

    let plan = resolve_conflicts(&c, walk.items, on_conflict)?;
    if plan.to_add.is_empty() && plan.to_replace.is_empty() {
        println!(
            "Nothing to add ({} skipped due to existing names).",
            plan.skipped_conflicts
        );
        return Ok(());
    }

    if single_file_mode && plan.to_add.len() == 1 && plan.to_replace.is_empty() {
        return add_single_file(&mut c, &lock, &plan.to_add[0], wipe_originals);
    }

    let total_bytes: u64 = plan
        .to_add
        .iter()
        .map(|f| f.size)
        .chain(plan.to_replace.iter().map(|f| f.size))
        .sum();
    let bar = progress_bar(total_bytes, "Encrypting");

    let mut stats = BatchStats {
        skipped_conflicts: plan.skipped_conflicts,
        ..BatchStats::default()
    };

    // Stream new files in checkpointed `Container::add_batch` chunks.
    let mut start = 0usize;
    while start < plan.to_add.len() {
        let mut end = start;
        let mut chunk_bytes = 0u64;
        while end < plan.to_add.len() {
            let next_bytes = chunk_bytes.saturating_add(plan.to_add[end].size);
            if end > start && (end - start >= BATCH_MAX_FILES || next_bytes > BATCH_MAX_BYTES) {
                break;
            }
            chunk_bytes = next_bytes;
            end += 1;
        }
        let chunk = &plan.to_add[start..end];
        if let Err(err) = run_add_chunk(&mut c, &lock, chunk, wipe_originals, &bar, &mut stats) {
            bar.finish_and_clear();
            print_partial_progress(&stats);
            return Err(err);
        }
        start = end;
    }

    // Stream replacements atomically (`stream_begin` with `Some(&existing_id)`).
    for item in &plan.to_replace {
        if let Err(err) = run_replace_one(&mut c, &lock, item, wipe_originals, &bar, &mut stats) {
            bar.finish_and_clear();
            print_partial_progress(&stats);
            return Err(err);
        }
    }

    bar.finish_and_clear();

    if replaces {
        catch_up(&mut c, &lock)?;
    }

    print_summary(&stats, wipe_originals);
    if !stats.errors.is_empty() {
        for err in stats.errors.iter().take(20) {
            eprintln!("  {err}");
        }
        if stats.errors.len() > 20 {
            eprintln!("  ... and {} more error(s)", stats.errors.len() - 20);
        }
        return Err(format!("{} file(s) had errors", stats.errors.len()).into());
    }
    Ok(())
}

#[derive(Default)]
struct BatchStats {
    added: usize,
    replaced: usize,
    skipped_conflicts: usize,
    wiped: usize,
    wipe_kept: usize,
    errors: Vec<String>,
}

fn print_partial_progress(stats: &BatchStats) {
    if stats.added > 0 || stats.replaced > 0 {
        eprintln!(
            "Saved {} added, {} replaced before stopping.",
            stats.added, stats.replaced
        );
    }
}

fn print_summary(stats: &BatchStats, wipe_originals: bool) {
    let mut parts = Vec::new();
    if stats.added > 0 {
        parts.push(format!("Added {} file(s)", stats.added));
    }
    if stats.replaced > 0 {
        parts.push(format!("Replaced {} file(s)", stats.replaced));
    }
    if stats.skipped_conflicts > 0 {
        parts.push(format!("skipped {} duplicate(s)", stats.skipped_conflicts));
    }
    if parts.is_empty() {
        println!("Added 0 file(s).");
    } else {
        println!("{}.", parts.join(", "));
    }
    if wipe_originals {
        if stats.wiped > 0 {
            println!("Wiped {} original(s) (best effort).", stats.wiped);
        }
        if stats.wipe_kept > 0 {
            eprintln!(
                "{} original(s) were NOT deleted (see errors below).",
                stats.wipe_kept
            );
        }
    }
}

/// When the file was last changed. When a photo was taken is something only
/// the app looks up.
fn dates_of(meta: &fs::Metadata) -> EntryDates {
    let time = meta.modified().ok();
    time.map(EntryDates::changed_at).unwrap_or_default()
}

/// Preserves exact single-file CLI behaviour & output messages.
fn add_single_file(
    c: &mut Container,
    lock: &VaultLock,
    item: &PlannedFile,
    wipe_originals: bool,
) -> CliResult {
    let meta = fs::metadata(&item.source)
        .map_err(|e| format!("couldn't read {}: {e}", item.source.display()))?;
    let input = File::open(&item.source)
        .map_err(|e| format!("couldn't read {}: {e}", item.source.display()))?;
    let total = meta.len();
    let stamp = FileStamp::of(&meta);

    let bar = progress_bar(total, "Encrypting");
    let mut hashing = HashingReader::new(input);
    let result = {
        let mut wrapped = bar.wrap_read(&mut hashing);
        let dates = dates_of(&meta);
        c.add_with_dates(lock, &item.vault_name, total, dates, &mut wrapped)
    };
    bar.finish_and_clear();
    let id = result.map_err(write_err)?;

    if wipe_originals {
        let (len, imported_hash) = hashing.finish();
        verify_and_wipe_one(
            c,
            lock,
            &id,
            &item.vault_name,
            &item.source,
            total,
            stamp,
            len,
            imported_hash,
            true,
        )?;
        return Ok(());
    }
    println!("Added {} as {}", item.vault_name, store::to_hex(&id));
    Ok(())
}

/// Wraps a `File` for `BatchAddSource::open_reader`, updating the progress bar
/// and recording its SHA-256 + byte length on drop when `--wipe-originals` is
/// active.
struct BatchItemReader<'a> {
    inner: Option<HashingReader<File>>,
    plain: Option<File>,
    bar: &'a ProgressBar,
    recorded: &'a mut Option<(u64, [u8; 32])>,
}

impl Read for BatchItemReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = if let Some(h) = &mut self.inner {
            h.read(buf)?
        } else if let Some(f) = &mut self.plain {
            f.read(buf)?
        } else {
            0
        };
        self.bar.inc(n as u64);
        Ok(n)
    }
}

impl Drop for BatchItemReader<'_> {
    fn drop(&mut self) {
        if let Some(h) = self.inner.take() {
            *self.recorded = Some(h.finish());
        }
    }
}

struct CliBatchSource<'a> {
    chunk: &'a [PlannedFile],
    wipe_originals: bool,
    bar: &'a ProgressBar,
    stamps: Vec<Option<FileStamp>>,
    recorded: Vec<Option<(u64, [u8; 32])>>,
}

impl<'a> CliBatchSource<'a> {
    fn new(chunk: &'a [PlannedFile], wipe_originals: bool, bar: &'a ProgressBar) -> Self {
        let n = chunk.len();
        Self {
            chunk,
            wipe_originals,
            bar,
            stamps: vec![None; n],
            recorded: vec![None; n],
        }
    }
}

impl BatchAddSource for CliBatchSource<'_> {
    fn len(&self) -> usize {
        self.chunk.len()
    }

    fn name(&self, i: usize) -> &str {
        &self.chunk[i].vault_name
    }

    fn size(&self, i: usize) -> u64 {
        self.chunk[i].size
    }

    fn dates(&mut self, i: usize) -> EntryDates {
        let meta = fs::metadata(&self.chunk[i].source).ok();
        meta.as_ref().map(dates_of).unwrap_or_default()
    }

    fn stopped(&self) -> bool {
        false
    }

    fn open_reader(&mut self, i: usize) -> Result<Box<dyn Read + '_>, String> {
        let path = &self.chunk[i].source;
        let file =
            File::open(path).map_err(|e| format!("couldn't read {}: {e}", path.display()))?;
        if self.wipe_originals {
            let meta = file
                .metadata()
                .map_err(|e| format!("couldn't read {}: {e}", path.display()))?;
            self.stamps[i] = Some(FileStamp::of(&meta));
            Ok(Box::new(BatchItemReader {
                inner: Some(HashingReader::new(file)),
                plain: None,
                bar: self.bar,
                recorded: &mut self.recorded[i],
            }))
        } else {
            Ok(Box::new(BatchItemReader {
                inner: None,
                plain: Some(file),
                bar: self.bar,
                recorded: &mut self.recorded[i],
            }))
        }
    }
}

fn run_add_chunk(
    c: &mut Container,
    lock: &VaultLock,
    chunk: &[PlannedFile],
    wipe_originals: bool,
    bar: &ProgressBar,
    stats: &mut BatchStats,
) -> CliResult {
    let mut source = CliBatchSource::new(chunk, wipe_originals, bar);
    let outcome = c.add_batch(lock, &mut source).map_err(write_err)?;

    let mut verified_wipe: Vec<(EntryId, usize)> = Vec::new();
    let mut growth_err: Option<ContainerError> = None;

    for (i, status) in outcome.statuses.into_iter().enumerate() {
        match status {
            BatchAddStatus::Added(id) => {
                stats.added += 1;
                if wipe_originals {
                    verified_wipe.push((id, i));
                }
            }
            BatchAddStatus::OpenFailed(msg) => {
                stats.errors.push(format!("{}: {msg}", chunk[i].vault_name));
            }
            BatchAddStatus::Failed(err @ ContainerError::NeedsGrowth(_)) => {
                growth_err.get_or_insert(err);
            }
            BatchAddStatus::Failed(err) => {
                stats.errors.push(format!("{}: {err}", chunk[i].vault_name));
            }
            BatchAddStatus::NotRun => {}
        }
    }

    if wipe_originals && !verified_wipe.is_empty() {
        verify_and_wipe_batch(
            c,
            lock,
            chunk,
            &verified_wipe,
            &source.stamps,
            &source.recorded,
            stats,
        );
    }

    if let Some(err) = growth_err {
        return Err(write_err(err));
    }
    if let Some(err) = outcome.error {
        return Err(write_err(err));
    }
    Ok(())
}

fn run_replace_one(
    c: &mut Container,
    lock: &VaultLock,
    item: &ReplaceFile,
    wipe_originals: bool,
    bar: &ProgressBar,
    stats: &mut BatchStats,
) -> CliResult {
    let file = match File::open(&item.source) {
        Ok(f) => f,
        Err(e) => {
            stats.errors.push(format!(
                "{}: couldn't read {}: {e}",
                item.vault_name,
                item.source.display()
            ));
            return Ok(());
        }
    };
    let dates = file.metadata().as_ref().map(dates_of).unwrap_or_default();
    let stamp = if wipe_originals {
        match file.metadata() {
            Ok(m) => Some(FileStamp::of(&m)),
            Err(e) => {
                stats.errors.push(format!(
                    "{}: couldn't read {}: {e}",
                    item.vault_name,
                    item.source.display()
                ));
                return Ok(());
            }
        }
    } else {
        None
    };

    let sid = c
        .stream_begin_with_dates(lock, &item.vault_name, dates, Some(&item.existing_id))
        .map_err(write_err)?;
    let mut hashing = HashingReader::new(file);
    let mut buf = Zeroizing::new(vec![0u8; STREAM_BUF_BYTES]);
    let write_res: Result<EntryId, ContainerError> = (|| {
        loop {
            let n = hashing.read(&mut buf)?;
            if n == 0 {
                break;
            }
            bar.inc(n as u64);
            c.stream_write(lock, sid, &buf[..n])?;
        }
        c.stream_finish(lock, sid)
    })();

    let id = match write_res {
        Ok(id) => id,
        Err(err) => {
            c.stream_abort(sid);
            return Err(write_err(err));
        }
    };
    stats.replaced += 1;

    if wipe_originals && let Some(stamp) = stamp {
        let (len, hash) = hashing.finish();
        if let Err(why) = verify_entry_hash(c, &id, len, hash) {
            stats.wipe_kept += 1;
            stats.errors.push(format!(
                "{}: check after replacing failed ({why}); original was kept",
                item.vault_name
            ));
            return Ok(());
        }
        if let Err(e) = c.check_file() {
            stats.wipe_kept += 1;
            stats.errors.push(format!(
                "{}: original was NOT deleted because the vault could not be confirmed: {e}",
                item.vault_name
            ));
            return Ok(());
        }
        wipe_verified_original(&item.vault_name, &item.source, stamp, hash, stats);
    }
    Ok(())
}

fn verify_entry_hash(
    c: &Container,
    id: &EntryId,
    expected_len: u64,
    expected_hash: [u8; 32],
) -> Result<(), String> {
    let mut sink = HashingWriter::new();
    c.export(id, &mut sink).map_err(|e| e.to_string())?;
    let (got_len, got_hash) = sink.finish();
    if got_len == expected_len && got_hash == expected_hash {
        Ok(())
    } else {
        Err("the stored contents differ".into())
    }
}

fn verify_and_wipe_batch(
    c: &mut Container,
    lock: &VaultLock,
    chunk: &[PlannedFile],
    added: &[(EntryId, usize)],
    stamps: &[Option<FileStamp>],
    recorded: &[Option<(u64, [u8; 32])>],
    stats: &mut BatchStats,
) {
    let mut ready: Vec<(usize, FileStamp, [u8; 32])> = Vec::with_capacity(added.len());
    for &(id, idx) in added {
        let Some(stamp) = stamps[idx] else {
            stats.wipe_kept += 1;
            stats.errors.push(format!(
                "{}: missing file stamp; original was kept",
                chunk[idx].vault_name
            ));
            continue;
        };
        let Some((len, hash)) = recorded[idx] else {
            stats.wipe_kept += 1;
            stats.errors.push(format!(
                "{}: missing import checksum; original was kept",
                chunk[idx].vault_name
            ));
            continue;
        };
        if let Err(why) = verify_entry_hash(c, &id, len, hash) {
            let _ = c.delete(lock, &id);
            stats.added = stats.added.saturating_sub(1);
            stats.wipe_kept += 1;
            stats.errors.push(format!(
                "{}: check after encrypting failed ({why}); entry removed and original was kept",
                chunk[idx].vault_name
            ));
            continue;
        }
        ready.push((idx, stamp, hash));
    }

    if ready.is_empty() {
        return;
    }
    if let Err(e) = c.check_file() {
        for (idx, _, _) in ready {
            stats.wipe_kept += 1;
            stats.errors.push(format!(
                "{}: original was NOT deleted because the vault could not be confirmed: {e}",
                chunk[idx].vault_name
            ));
        }
        return;
    }

    for (idx, stamp, hash) in ready {
        wipe_verified_original(
            &chunk[idx].vault_name,
            &chunk[idx].source,
            stamp,
            hash,
            stats,
        );
    }
}

fn wipe_verified_original(
    vault_name: &str,
    path: &Path,
    stamp: FileStamp,
    hash: [u8; 32],
    stats: &mut BatchStats,
) {
    let options = WipeOptions {
        expected: Some(stamp),
        allow_hard_links: false,
        expected_hash: Some(hash),
    };
    match wipe::wipe_file(path, &options, &mut |_| {}) {
        WipeOutcome::Wiped => {
            stats.wiped += 1;
        }
        WipeOutcome::WipedBestEffort(notes) => {
            stats.wiped += 1;
            for note in notes {
                eprintln!("  {vault_name}: wiped with note: {note}");
            }
        }
        WipeOutcome::Failed(why) => {
            stats.wipe_kept += 1;
            stats.errors.push(format!(
                "{vault_name}: added, but the original was NOT deleted: {why}"
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_and_wipe_one(
    c: &mut Container,
    lock: &VaultLock,
    id: &EntryId,
    name: &str,
    file: &Path,
    total: u64,
    stamp: FileStamp,
    len: u64,
    imported_hash: [u8; 32],
    print_added: bool,
) -> CliResult {
    if let Err(e) = verify_entry_hash(c, id, len, imported_hash) {
        let _ = c.delete(lock, id);
        return Err(format!(
            "the check after encrypting failed ({e}); nothing was added and the original was kept"
        )
        .into());
    }
    if print_added {
        println!("Added {name} as {}", store::to_hex(id));
    }
    if let Err(e) = c.check_file() {
        return Err(format!(
            "the original was NOT deleted, because the vault could not be confirmed: {e}"
        )
        .into());
    }
    let options = WipeOptions {
        expected: Some(stamp),
        allow_hard_links: false,
        expected_hash: Some(imported_hash),
    };
    let bar = progress_bar(total, "Wiping");
    let outcome = wipe::wipe_file(file, &options, &mut |done| bar.set_position(done));
    bar.finish_and_clear();
    match outcome {
        WipeOutcome::Wiped => {
            println!("Wiped the original (best effort).");
            Ok(())
        }
        WipeOutcome::WipedBestEffort(notes) => {
            println!("Wiped the original (best effort), with notes:");
            for note in notes {
                println!("  {note}");
            }
            Ok(())
        }
        WipeOutcome::Failed(why) => {
            Err(format!("{name} was added, but the original was NOT deleted: {why}").into())
        }
    }
}
