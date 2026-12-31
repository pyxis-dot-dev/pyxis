//! Vaults that live anywhere: "Move vault…", deleting one and, on Android
//! (sideload build), turning the folder picker's answer into a real path.
//!
//! # Moving a vault (never decrypts)
//!
//! Only while it is locked. The ENCRYPTED files are copied, checked byte
//! for byte, and only then are the old ones deleted:
//!
//! 1. take the vault's lock (and finish any interrupted rekey);
//! 2. make `<destination>/<name>/` with the note `.pyxis-moving` in it, and
//!    copy there: `vault.pxc` (or the packs and roots) and the quick-unlock
//!    files, each fsynced and then compared with the original;
//! 3. check that nobody (a sync app) replaced an original meanwhile, write
//!    `vault.pxh`, which makes the folder a vault, and remove the note;
//! 4. delete the old files (header first, so a half-deleted old folder is
//!    never mistaken for a vault), then the old folder if it is empty.
//!
//! No folder is copied under another name and then renamed: a network mount
//! that uploads in the background can lose files if its folder is renamed.
//!
//! Any failure before step 4 deletes the partial copy and leaves the
//! original untouched. A left-over partial copy (app killed mid-copy) is
//! removed by the next move to the same place, but only if it has the note
//! and no `vault.pxh`, and holds nothing but these files.
//!
//! The old files are deleted, not wiped: they are encrypted, and
//! overwriting flash storage doesn't reliably erase anyway.

use crate::errors::AppError;
use pyxis_core::container::{
    COMMIT_MARKER, OLD_CONTAINER, OLD_HEADER, PACKS_DIR, PENDING_CONTAINER, PENDING_HEADER,
    ROOTS_DIR, pack_files,
};
use pyxis_core::problem::Problem;
use pyxis_core::quick::{QUICK_FILE, QUICK_STATE_FILE};
use pyxis_core::repair::REPAIR_FILE;
use pyxis_core::store::{self, CONTAINER_FILE, HEADER_FILE, LOCK_FILE};
use pyxis_core::wipe::FileStamp;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// Android: where a new vault goes by default, on the phone's storage.
pub const DEFAULT_PLACE: &str = "Documents/Pyxis";

/// In a folder that a move has not finished copying to. Without it, a folder
/// with no `vault.pxh` may be one that a sync app is still filling.
const MOVING_FILE: &str = ".pyxis-moving";

/// What a vault folder holds, in copy order (`vault.pxh` last). A vault for
/// a synced folder has packs and roots instead of `vault.pxc`.
const VAULT_FILES: [&str; 5] = [
    CONTAINER_FILE,
    QUICK_FILE,
    QUICK_STATE_FILE,
    // With a copy of the header.
    REPAIR_FILE,
    HEADER_FILE,
];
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
    if fs::symlink_metadata(&dest).is_ok() && !is_leftover(&dest) {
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

    if is_leftover(&dest) {
        remove_copy(&dest)?;
    }
    fs::create_dir(&dest).map_err(AppError::of)?;
    let copied = (|| {
        drop(store::create_new_file(&dest.join(MOVING_FILE)).map_err(AppError::of)?);
        let mut done = 0u64;
        for f in files.iter().filter(|f| *f != Path::new(HEADER_FILE)) {
            let to = dest.join(f);
            if let Some(dir) = to.parent().filter(|dir| !dir.exists()) {
                fs::create_dir(dir).map_err(AppError::of)?;
            }
            copy_checked(&src.join(f), &to, &mut done, total, progress)?;
        }
        for dir in VAULT_DIRS {
            sync_dir(&dest.join(dir));
        }
        sync_dir(&dest);
        let header = store::read_header_bytes(&src.join(HEADER_FILE)).map_err(AppError::of)?;
        progress(total, total);
        let is_same = vault_files(src).map_err(AppError::of)? == files;
        if !is_same || stamps().map_err(AppError::of)? != before {
            return Err(err(
                Problem::VaultChanged,
                "Another program changed the vault while it was being copied. Nothing was moved.",
            ));
        }
        store::write_file_atomic(&dest, HEADER_FILE, &header).map_err(AppError::of)?;
        if store::read_header_bytes(&dest.join(HEADER_FILE)).map_err(AppError::of)? != header {
            return Err(copy_differs());
        }
        fs::remove_file(dest.join(MOVING_FILE)).map_err(AppError::of)?;
        sync_dir(&dest);
        sync_dir(parent);
        Ok::<(), AppError>(())
    })();
    if let Err(e) = copied {
        let _ = remove_copy(&dest);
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

fn copy_differs() -> AppError {
    err(
        Problem::Other,
        "The copy didn't match the original. Nothing was moved.",
    )
}

/// Copies one file and fsyncs it, then compares it with the original byte for
/// byte. It needs no temporary name: the folder is no vault yet.
fn copy_checked(
    src: &Path,
    dest: &Path,
    done: &mut u64,
    total: u64,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<(), AppError> {
    let mut input = File::open(src).map_err(AppError::of)?;
    let mut out = store::create_new_file(dest).map_err(AppError::of)?;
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
    if !same_bytes(src, dest).map_err(AppError::of)? {
        return Err(copy_differs());
    }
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

pub(crate) fn is_unfinished(dir: &Path) -> bool {
    dir.join(MOVING_FILE).is_file()
}

/// Whether `dir` is a copy that an interrupted move did not finish. One with a
/// `vault.pxh` is a vault, and may have been used since.
fn is_leftover(dir: &Path) -> bool {
    let kind = |path: &Path| fs::symlink_metadata(path).map(|meta| meta.file_type());
    kind(dir).is_ok_and(|kind| kind.is_dir())
        && kind(&dir.join(MOVING_FILE)).is_ok_and(|kind| kind.is_file())
        && kind(&dir.join(HEADER_FILE)).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
}

/// Deletes the vault in `dir`, but nothing else that is in its folder. Returns
/// whether the folder is gone too.
///
/// The header goes first: what is left if this is interrupted is no vault any
/// more, and nothing in it can be decrypted, not even with the password. The
/// files are deleted, not wiped, for the same reason as after a move.
pub fn delete_vault(dir: &Path) -> Result<bool, AppError> {
    let meta = fs::symlink_metadata(dir).map_err(AppError::of)?;
    if !meta.is_dir() {
        return Err(err(Problem::InvalidInput, "That isn't a vault folder."));
    }
    // Not while a program has it open. The header may be damaged, so it isn't
    // read, and an interrupted rekey is deleted with the rest.
    let lock = store::VaultLock::try_exclusive(dir)
        .map_err(AppError::of)?
        .ok_or_else(|| AppError::of(store::StoreError::Busy))?;
    let mut files = files_of(dir, is_vault_file).map_err(AppError::of)?;
    // With those of an interrupted rekey, of which one may be the good one.
    files.sort_by_key(|file| {
        !(file.file_name().and_then(|name| name.to_str()))
            .is_some_and(|name| name.starts_with(HEADER_FILE) || name == REPAIR_FILE)
    });
    let dirs = VAULT_DIRS.map(|name| dir.join(name));
    for vault_dir in &dirs {
        files.extend(
            files_of(vault_dir, |name| {
                let name = without_temp(name);
                name.ends_with(".pxp") || name.ends_with(".pxr")
            })
            .map_err(AppError::of)?,
        );
    }
    for file in files {
        match fs::remove_file(file) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(AppError::of(e)),
            _ => {}
        }
    }
    sync_dir(dir);
    drop(lock);
    // What can't be deleted now is not worth an error: no lock is in it, and
    // an empty folder is only untidy.
    let _ = fs::remove_file(dir.join(LOCK_FILE));
    for vault_dir in &dirs {
        let _ = fs::remove_dir(vault_dir);
    }
    Ok(fs::remove_dir(dir).is_ok())
}

/// The files of a vault that are right in its folder, but for its lock.
fn is_vault_file(name: &str) -> bool {
    let name = without_temp(name);
    VAULT_FILES.contains(&name)
        || [
            MOVING_FILE,
            PENDING_HEADER,
            PENDING_CONTAINER,
            OLD_HEADER,
            OLD_CONTAINER,
            COMMIT_MARKER,
        ]
        .contains(&name)
}

/// `vault.pxh` for `vault.pxh.pxtmp` and `vault.pxh.0123456789abcdef.pxtmp`.
fn without_temp(name: &str) -> &str {
    let Some(rest) = name.strip_suffix(TMP_SUFFIX) else {
        return name;
    };
    match rest.rsplit_once('.') {
        Some((name, random))
            if random.len() == 16 && random.bytes().all(|c| c.is_ascii_hexdigit()) =>
        {
            name
        }
        _ => rest,
    }
}

/// The files in `dir` with a name that `is_ours`. None if there is no such
/// folder, or if it is a link to one.
fn files_of(dir: &Path, is_ours: impl Fn(&str) -> bool) -> io::Result<Vec<PathBuf>> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => {}
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => return Ok(Vec::new()),
    }
    let mut files = Vec::new();
    for item in fs::read_dir(dir)? {
        let item = item?;
        let is_file = !item.file_type()?.is_dir();
        if is_file && item.file_name().to_str().is_some_and(&is_ours) {
            files.push(item.path());
        }
    }
    Ok(files)
}

/// Deletes the copy that a move was making in `copy`, but only if it holds
/// nothing but the files of one.
fn remove_copy(copy: &Path) -> Result<(), AppError> {
    let in_the_way = || {
        err(
            Problem::AlreadyExists,
            format!("Remove the folder \"{}\" first.", copy.display()),
        )
    };
    let mut found = Vec::new();
    let mut dirs = vec![copy.to_path_buf()];
    let mut at = 0;
    while let Some(dir) = dirs.get(at).cloned() {
        at += 1;
        let is_vault_dir = dir == copy;
        for item in fs::read_dir(&dir).map_err(AppError::of)? {
            let item = item.map_err(AppError::of)?;
            let kind = item.file_type().map_err(AppError::of)?;
            let name = item.file_name();
            let name = name.to_str().ok_or_else(in_the_way)?;
            let is_ours = if is_vault_dir {
                VAULT_FILES.contains(&name) || name == MOVING_FILE || is_header_temp(name)
            } else {
                name.ends_with(".pxp") || name.ends_with(".pxr")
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
    // The header first and the note last: if this is interrupted too, what is
    // left is still a leftover.
    found.sort_by_key(|path| match path.file_name().and_then(|n| n.to_str()) {
        Some(HEADER_FILE) => 0,
        Some(MOVING_FILE) => 2,
        _ => 1,
    });
    for path in found {
        fs::remove_file(path).map_err(AppError::of)?;
    }
    for dir in dirs.iter().rev() {
        fs::remove_dir(dir).map_err(AppError::of)?;
    }
    Ok(())
}

/// What [`store::write_file_atomic`] may leave of `vault.pxh`.
fn is_header_temp(name: &str) -> bool {
    name.strip_prefix(HEADER_FILE)
        .is_some_and(|rest| rest.starts_with('.') && rest.ends_with(TMP_SUFFIX))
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
