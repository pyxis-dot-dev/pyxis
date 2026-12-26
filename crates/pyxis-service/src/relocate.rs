//! Vaults that live anywhere: "Move vault…" and, on Android (sideload
//! build), turning the folder picker's answer into a real path.
//!
//! # Moving a vault (never decrypts)
//!
//! Only while it is locked. The ENCRYPTED files are copied, checked byte
//! for byte, and only then are the old ones deleted:
//!
//! 1. take the vault's lock (and finish any interrupted rekey);
//! 2. copy into `<destination>/.pyxis-moving-<name>/`: `vault.pxc` (or the
//!    packs and roots) first, the quick-unlock files, `vault.pxh` last; each through
//!    `<file>.pxtmp` + fsync + rename, then compared with the original;
//! 3. check the copied header parses and that nobody (a sync app) replaced
//!    an original meanwhile, rename the folder to `<name>`;
//! 4. delete the old files (header first, so a half-deleted old folder is
//!    never mistaken for a vault), then the old folder if it is empty.
//!
//! Any failure before step 4 deletes the partial copy and leaves the
//! original untouched. A left-over `.pyxis-moving-<name>` (app killed
//! mid-copy) is removed by the next move to the same place, but only if
//! it holds nothing but these files.
//!
//! The old files are deleted, not wiped: they are encrypted, and
//! overwriting flash storage doesn't reliably erase anyway.

use crate::errors::AppError;
use pyxis_core::container::{PACKS_DIR, ROOTS_DIR, pack_files};
use pyxis_core::problem::Problem;
use pyxis_core::quick::{QUICK_FILE, QUICK_STATE_FILE};
use pyxis_core::store::{self, CONTAINER_FILE, HEADER_FILE, LOCK_FILE};
use pyxis_core::wipe::FileStamp;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// Android: where a new vault goes by default, on the phone's storage.
pub const DEFAULT_PLACE: &str = "Documents/Pyxis";

/// The temporary folder a move copies into (hidden, recognisable).
pub const MOVE_TEMP_PREFIX: &str = ".pyxis-moving-";

/// What a vault folder holds, in copy order (`vault.pxh` last). A vault for
/// a synced folder has packs and roots instead of `vault.pxc`.
const VAULT_FILES: [&str; 4] = [CONTAINER_FILE, QUICK_FILE, QUICK_STATE_FILE, HEADER_FILE];
const VAULT_DIRS: [&str; 2] = [PACKS_DIR, ROOTS_DIR];

const TMP_SUFFIX: &str = ".pxtmp";

/// Room to spare on the destination beyond the vault's size.
const FREE_MARGIN: u64 = 16 * 1024 * 1024;

/// How a move went.
#[derive(Debug)]
pub struct Moved {
    pub dest: PathBuf,
    /// Some old files couldn't be deleted (the copy is complete anyway).
    pub old_left: bool,
}

fn err(problem: Problem, message: impl Into<String>) -> AppError {
    AppError::with(problem, message)
}

/// The files of the vault in `src`, in copy order.
fn vault_files(src: &Path) -> io::Result<Vec<PathBuf>> {
    let mut files: Vec<PathBuf> = pack_files(src)?.into_iter().map(|f| f.path).collect();
    files.extend((VAULT_FILES.iter().map(PathBuf::from)).filter(|f| src.join(f).is_file()));
    Ok(files)
}

/// Moves the vault folder `src` into `parent` (as `parent/<same name>`).
/// `free` tells the free bytes at a folder, if known. `progress(done,
/// total)` counts copied bytes.
pub fn move_vault(
    src: &Path,
    parent: &Path,
    free: &dyn Fn(&Path) -> Option<u64>,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<Moved, AppError> {
    let name = src
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| err(Problem::InvalidInput, "That isn't a vault folder."))?;
    crate::vault_dir_of_header(&src.join(HEADER_FILE))?;
    if !parent.is_dir() {
        return Err(err(Problem::NotFound, "That folder isn't there."));
    }
    let src_real = fs::canonicalize(src).map_err(AppError::of)?;
    let parent_real = fs::canonicalize(parent).map_err(AppError::of)?;
    if parent_real.starts_with(&src_real) {
        return Err(err(
            Problem::InvalidInput,
            "Choose a folder outside the vault.",
        ));
    }
    if src_real.parent() == Some(parent_real.as_path()) {
        return Err(err(Problem::InvalidInput, "The vault is already there."));
    }
    let dest = parent.join(name);
    if fs::symlink_metadata(&dest).is_ok() {
        return Err(err(
            Problem::AlreadyExists,
            format!("There's already a folder named \"{name}\" there."),
        ));
    }

    // Holds the lock for the whole move; also finishes an interrupted rekey.
    let (lock, _header) = store::open_exclusive(src).map_err(AppError::of)?;
    let files = vault_files(src).map_err(AppError::of)?;
    let stamps = || -> io::Result<Vec<FileStamp>> {
        files
            .iter()
            .map(|f| Ok(FileStamp::of(&fs::metadata(src.join(f))?)))
            .collect()
    };
    let before = stamps().map_err(AppError::of)?;
    let total: u64 = before.iter().map(|s| s.len).sum();
    if free(parent).is_some_and(|room| room < total.saturating_add(FREE_MARGIN)) {
        return Err(err(Problem::DiskFull, "Not enough free space there."));
    }

    let temp = parent.join(format!("{MOVE_TEMP_PREFIX}{name}"));
    remove_leftover(&temp)?;
    fs::create_dir(&temp).map_err(AppError::of)?;
    let copied = (|| {
        let mut done = 0u64;
        for f in &files {
            let dest = temp.join(f);
            if let Some(dir) = dest.parent().filter(|dir| !dir.exists()) {
                fs::create_dir(dir).map_err(AppError::of)?;
            }
            copy_checked(&src.join(f), &dest, &mut done, total, progress)?;
        }
        for dir in VAULT_DIRS {
            sync_dir(&temp.join(dir));
        }
        sync_dir(&temp);
        store::read_header(&temp).map_err(AppError::of)?;
        let is_same = vault_files(src).map_err(AppError::of)? == files;
        if !is_same || stamps().map_err(AppError::of)? != before {
            return Err(err(
                Problem::VaultChanged,
                "Another program changed the vault while it was being copied. Nothing was moved.",
            ));
        }
        fs::rename(&temp, &dest).map_err(AppError::of)?;
        sync_dir(parent);
        Ok::<(), AppError>(())
    })();
    if let Err(e) = copied {
        let _ = remove_leftover(&temp);
        return Err(e);
    }

    // The copy is complete. Header first: a half-deleted old folder must
    // never look like a vault.
    let mut old_left = false;
    for f in files.iter().rev() {
        if let Err(e) = fs::remove_file(src.join(f))
            && e.kind() != io::ErrorKind::NotFound
        {
            old_left = true;
        }
    }
    drop(lock);
    let _ = fs::remove_file(src.join(LOCK_FILE));
    // Fails (and the folder stays) if something else is in it.
    for dir in VAULT_DIRS {
        let _ = fs::remove_dir(src.join(dir));
    }
    let _ = fs::remove_dir(src);
    Ok(Moved { dest, old_left })
}

/// Copies one file through a temp name + fsync + rename, then compares it
/// with the original byte for byte.
fn copy_checked(
    src: &Path,
    dest: &Path,
    done: &mut u64,
    total: u64,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<(), AppError> {
    let mut tmp = dest.as_os_str().to_owned();
    tmp.push(TMP_SUFFIX);
    let tmp = PathBuf::from(tmp);
    let mut input = File::open(src).map_err(AppError::of)?;
    let mut out = store::create_new_file(&tmp).map_err(AppError::of)?;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(AppError::of(e)),
        };
        out.write_all(&buf[..n]).map_err(AppError::of)?;
        *done += n as u64;
        progress(*done, total);
    }
    out.sync_all().map_err(AppError::of)?;
    drop(out);
    if !same_bytes(src, &tmp).map_err(AppError::of)? {
        return Err(err(
            Problem::Other,
            "The copy didn't match the original. Nothing was moved.",
        ));
    }
    fs::rename(&tmp, dest).map_err(AppError::of)?;
    Ok(())
}

fn same_bytes(a: &Path, b: &Path) -> io::Result<bool> {
    let (mut a, mut b) = (File::open(a)?, File::open(b)?);
    if a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    let (mut x, mut y) = (vec![0u8; 1 << 20], vec![0u8; 1 << 20]);
    loop {
        let n = read_full(&mut a, &mut x)?;
        let m = read_full(&mut b, &mut y)?;
        if n != m || x[..n] != y[..m] {
            return Ok(false);
        }
        if n == 0 {
            return Ok(true);
        }
    }
}

fn read_full(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match file.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

/// Deletes a move's temp folder, but only if it holds nothing but vault
/// files (or their temp copies). Missing = fine.
fn remove_leftover(temp: &Path) -> Result<(), AppError> {
    let Ok(meta) = fs::symlink_metadata(temp) else {
        return Ok(());
    };
    let in_the_way = || {
        err(
            Problem::AlreadyExists,
            format!("Remove the folder \"{}\" first.", temp.display()),
        )
    };
    if !meta.is_dir() {
        return Err(in_the_way());
    }
    let mut found = Vec::new();
    let mut dirs = vec![temp.to_path_buf()];
    let mut at = 0;
    while let Some(dir) = dirs.get(at).cloned() {
        at += 1;
        let is_vault_dir = dir == temp;
        for item in fs::read_dir(&dir).map_err(AppError::of)? {
            let item = item.map_err(AppError::of)?;
            let kind = item.file_type().map_err(AppError::of)?;
            let name = item.file_name();
            let name = name.to_str().ok_or_else(in_the_way)?;
            let base = name.strip_suffix(TMP_SUFFIX).unwrap_or(name);
            let is_ours = if is_vault_dir {
                VAULT_FILES.contains(&base)
            } else {
                base.ends_with(".pxp") || base.ends_with(".pxr")
            };
            if kind.is_dir() && is_vault_dir && VAULT_DIRS.contains(&name) {
                dirs.push(item.path());
            } else if kind.is_file() && is_ours {
                found.push(item.path());
            } else {
                return Err(in_the_way());
            }
        }
    }
    for path in found {
        fs::remove_file(path).map_err(AppError::of)?;
    }
    for dir in dirs.iter().rev() {
        fs::remove_dir(dir).map_err(AppError::of)?;
    }
    Ok(())
}

fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Android: the real path of a folder picked with the folder picker.
/// Only the phone's own storage (`primary`, or `home` = its Documents) and
/// SD cards / USB drives (`XXXX-XXXX`) of the system's storage provider
/// have one; anything else (Downloads, Drive, other apps) is refused.
pub fn tree_path(uri: &str, doc_id: &str, primary: &Path) -> Result<PathBuf, AppError> {
    const TREE: &str = "content://com.android.externalstorage.documents/tree/";
    let refuse = || {
        err(
            Problem::NotOnThisDevice,
            "Choose a folder on the phone or its SD card.",
        )
    };
    if !uri.starts_with(TREE) {
        return Err(refuse());
    }
    let (volume, rest) = doc_id.split_once(':').ok_or_else(refuse)?;
    let mut path = match volume {
        "primary" => primary.to_path_buf(),
        "home" => primary.join("Documents"),
        v if !v.is_empty() && v.chars().all(|c| c.is_ascii_hexdigit() || c == '-') => {
            Path::new("/storage").join(v)
        }
        _ => return Err(refuse()),
    };
    for part in rest.split('/').filter(|p| !p.is_empty()) {
        if part == "." || part == ".." || part.contains('\0') {
            return Err(refuse());
        }
        path.push(part);
    }
    Ok(path)
}

/// Where a vault folder is, shortly ("Documents/Pyxis", "SD card/Vaults").
pub fn short_place(dir: &Path) -> String {
    let parent = dir.parent().unwrap_or(dir);
    let text = parent.to_string_lossy();
    let parts: Vec<&str> = text.split('/').filter(|p| !p.is_empty()).collect();
    let tail = |from: usize| parts.get(from..).map(|p| p.join("/")).unwrap_or_default();
    match parts.as_slice() {
        ["storage", "emulated", user, ..] if user.chars().all(|c| c.is_ascii_digit()) => {
            let rest = tail(3);
            if rest.is_empty() {
                "Phone".into()
            } else {
                rest
            }
        }
        ["storage", volume, ..] if *volume != "self" => {
            let rest = tail(2);
            if rest.is_empty() {
                "SD card".into()
            } else {
                format!("SD card/{rest}")
            }
        }
        _ => text.into_owned(),
    }
}

#[cfg(test)]
mod tests;
