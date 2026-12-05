//! "Delete originals after import": a best-effort wipe of the files the user
//! just imported, plus the checks that make it safe to do at all.
//!
//! # What this can and cannot do (read this first)
//!
//! Overwriting a file's bytes in place only destroys the old data if the
//! storage really writes the new bytes over the old ones. On a lot of
//! today's storage it doesn't:
//!
//! * **SSDs and flash** remap writes to fresh cells (wear levelling); the old
//!   cells keep the data until the drive erases them, whenever it likes.
//! * **Copy-on-write file systems** (btrfs, ZFS, APFS) write new data
//!   elsewhere and keep the old blocks, often in **snapshots**.
//! * **Journals** (ext4 in data=journal mode, NTFS's log) may hold copies.
//! * **Backups, cloud sync folders, the trash, editors' temp files, the
//!   thumbnail cache** keep their own copies, which we never see.
//!
//! So this is a *best effort*: it removes the file's name and contents from
//! the normal view and makes casual recovery ("undelete" tools on a classic
//! hard disk) fail. For strong protection, use full-disk encryption: then
//! every leftover copy is encrypted too. The UI and the docs say so.
//!
//! One pass of random bytes is enough. The famous 35-pass "Gutmann" method
//! was designed for 1990s disk encodings; on any drive made since, one pass
//! is as good as many, and on SSD/CoW storage no number of passes helps
//! (the passes all land somewhere else).
//!
//! # The steps (`wipe_file`)
//!
//! 1. `symlink_metadata` (lstat: describes the path ITSELF, never follows a
//!    link). Refuse symlinks, folders and anything that isn't a regular
//!    file. Refuse files with other hard links (overwriting would destroy
//!    the data under the other names too, which the user never chose),
//!    unless the caller explicitly allows it. If the caller passes the
//!    `FileStamp` it saw when it read the file, refuse a file that changed
//!    since (size, modification time, and on Unix the device + inode).
//! 2. Open it for writing. If it is read-only, try once to give the owner
//!    write permission (through the open file, not the path).
//! 3. Check the OPENED file is the one we checked in step 1 (same device +
//!    inode on Unix). This closes the gap where someone swaps the path for
//!    a symlink between step 1 and the open: we'd notice and stop before
//!    writing a single byte. (Std has no portable O_NOFOLLOW, and the
//!    workspace forbids `unsafe`, so this is our "don't follow".) If the
//!    caller passes the import's SHA-256, read the file once more through
//!    this handle and refuse if the bytes differ from what was imported.
//! 4. Rename it to a random name in the same folder. This is earlier than
//!    the textbook order (rename after truncating) on purpose: it proves we may
//!    change the folder BEFORE we destroy anything. If we couldn't rename
//!    or delete, we'd otherwise leave a file full of random bytes behind.
//!    The open handle keeps pointing at the file.
//! 5. Overwrite the whole length with random bytes from the OS (in 1 MiB
//!    pieces), fsync, truncate to 0, fsync.
//! 6. fsync the folder (Unix), delete the file, fsync the folder again.
//!
//! Every step returns an error value; nothing here panics.
//!
//! # Verifying the import first (`HashingReader`, `verify_entry`)
//!
//! An original must only be wiped once its copy in the vault is known to be
//! good. The importer reads the source through `HashingReader` (SHA-256 and
//! byte count of exactly what was encrypted), fsyncs the new entry, and
//! then `verify_entry` decrypts and authenticates the WHOLE entry again,
//! chunk by chunk, and compares name, length and hash. Only then may the
//! caller call `wipe_file`.

use crate::store;
use chacha20poly1305::aead::{OsRng, rand_core::RngCore};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// The warning shown before every wipe (app dialog, CLI prompt, docs).
/// The page keeps a copy in `ui/wipe.js`; a Node test checks they match.
pub const LIMITS_WARNING: &str = "On SSDs, journaling or copy-on-write filesystems \
(btrfs, ZFS, NTFS, ext4 journal), snapshots, backups, cloud sync and trash folders \
can keep copies. For strong protection use full-disk encryption.";

/// Overwrite in pieces of this size (one buffer, reused).
const WIPE_CHUNK: usize = 1024 * 1024;

// ---- Knowing a file again ----------------------------------------------------------

/// What a file looked like when we read it. Used to refuse wiping a file
/// that changed (or was replaced) after we imported it: then the vault has
/// the OLD contents, and deleting the new ones would lose data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub len: u64,
    pub modified: Option<SystemTime>,
    /// Device and inode (Unix): the file's identity, whatever its name.
    #[cfg(unix)]
    pub dev: u64,
    #[cfg(unix)]
    pub ino: u64,
}

impl FileStamp {
    /// The stamp of `meta` (from `File::metadata` or `symlink_metadata`).
    pub fn of(meta: &Metadata) -> FileStamp {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        FileStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            dev: meta.dev(),
            #[cfg(unix)]
            ino: meta.ino(),
        }
    }

    /// Same file (identity), ignoring size and time.
    fn same_file(&self, other: &FileStamp) -> bool {
        #[cfg(unix)]
        {
            self.dev == other.dev && self.ino == other.ino
        }
        #[cfg(not(unix))]
        {
            let _ = other;
            true
        }
    }
}

/// How many names (hard links) point at this file's data. Windows: we don't
/// ask (std has no stable API for it) and report 1; the docs say so.
fn link_count(meta: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.nlink()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        1
    }
}

// ---- Results -----------------------------------------------------------------------

/// Why a file was NOT wiped. In every case but one the file is left
/// exactly as it was (nothing was overwritten, a permission we changed is
/// put back). The exception is `Io("overwriting failed: ...")`: a disk error
/// in the middle of the overwrite, after which the file may be partly
/// overwritten (its vault copy was verified before we started).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WipeFailure {
    NotFound,
    /// The path is a symbolic link (never followed, never deleted).
    Symlink,
    /// A folder, device, pipe...
    NotRegular,
    /// Other names point at the same data (`n` names in total).
    HardLinked(u64),
    /// Size, time or identity differ from when it was imported.
    Changed,
    PermissionDenied(String),
    Io(String),
}

impl fmt::Display for WipeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WipeFailure::NotFound => write!(f, "it is gone already"),
            WipeFailure::Symlink => write!(f, "it is a symbolic link (links are never followed)"),
            WipeFailure::NotRegular => write!(f, "it is not a regular file"),
            WipeFailure::HardLinked(n) => write!(
                f,
                "it has {} other hard link(s); wiping would destroy those files too",
                n.saturating_sub(1)
            ),
            WipeFailure::Changed => write!(f, "it changed during the import"),
            WipeFailure::PermissionDenied(e) => write!(f, "permission denied ({e})"),
            WipeFailure::Io(e) => write!(f, "{e}"),
        }
    }
}

/// What `wipe_file` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WipeOutcome {
    /// Overwritten, truncated, renamed and deleted; every step succeeded.
    Wiped,
    /// The contents were overwritten, but a later step only partly worked
    /// (e.g. the folder couldn't be fsynced, or the emptied file couldn't
    /// be deleted). The notes say what.
    WipedBestEffort(Vec<String>),
    /// Not wiped; the file is untouched. See `WipeFailure`.
    Failed(WipeFailure),
}

/// Options for `wipe_file`.
#[derive(Debug, Clone, Default)]
pub struct WipeOptions {
    /// The file as it was when imported; a mismatch refuses the wipe.
    pub expected: Option<FileStamp>,
    /// Wipe even if other hard links exist (their data is destroyed too).
    /// The app and the CLI never set this; tests use it to look at the
    /// overwritten data through a second name.
    pub allow_hard_links: bool,
    /// The SHA-256 of what was imported (from `HashingReader`). If set, the
    /// file is read once more THROUGH THE HANDLE WE ARE ABOUT TO OVERWRITE
    /// and must hash the same, or it is kept as `Changed`. Size + time +
    /// inode miss one case: a file deleted and re-created with the same
    /// size within one timestamp tick can get the same inode number back.
    /// The hash doesn't care how the file changed. Costs one more read.
    pub expected_hash: Option<[u8; 32]>,
}

fn io_failure(e: &io::Error) -> WipeFailure {
    match e.kind() {
        ErrorKind::NotFound => WipeFailure::NotFound,
        ErrorKind::PermissionDenied => WipeFailure::PermissionDenied(e.to_string()),
        _ => WipeFailure::Io(e.to_string()),
    }
}

// ---- The wipe ----------------------------------------------------------------------

/// Opens `path` for writing, giving the owner write permission once if it
/// is read-only. `checked` is the lstat result: the opened file must be the
/// same file (else someone swapped the path for something else).
/// Also returns the permissions to put back if we then decide NOT to wipe
/// (only set when we had to change them).
fn open_for_wipe(
    path: &Path,
    checked: &FileStamp,
) -> Result<(File, Option<fs::Permissions>), WipeFailure> {
    match open_checked(path, checked, true) {
        Err(WipeFailure::PermissionDenied(_)) => {
            // Read-only? Open it read-only, check it is still OUR file, and
            // change its permission through the handle (fchmod / the file's
            // attributes), never through the path (which could be swapped).
            let file = open_checked(path, checked, false)?;
            let meta = file.metadata().map_err(|e| io_failure(&e))?;
            let original = meta.permissions();
            let mut perms = original.clone();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                perms.set_mode(perms.mode() | 0o200); // owner may write
            }
            #[cfg(not(unix))]
            {
                // On Windows this clears the read-only attribute. (On Unix
                // the same call would make the file writable for EVERYONE,
                // which is why Unix uses the mode bits above.)
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
            }
            file.set_permissions(perms).map_err(|e| io_failure(&e))?;
            match open_checked(path, checked, true) {
                Ok(writable) => Ok((writable, Some(original))),
                Err(e) => {
                    // Still can't: put the permission back as it was.
                    let _ = file.set_permissions(original);
                    Err(e)
                }
            }
        }
        other => other.map(|file| (file, None)),
    }
}

fn open_checked(path: &Path, checked: &FileStamp, write: bool) -> Result<File, WipeFailure> {
    let mut options = OpenOptions::new();
    // Always readable (for the content check), writable when asked.
    // Never `create` or `truncate`: we only open what is there.
    options.read(true).write(write);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: open a symlink/junction itself
        // instead of what it points to (then the check below refuses it).
        options.custom_flags(0x0020_0000);
    }
    let file = options.open(path).map_err(|e| io_failure(&e))?;
    let meta = file.metadata().map_err(|e| io_failure(&e))?;
    if !meta.is_file() {
        return Err(WipeFailure::NotRegular);
    }
    if !FileStamp::of(&meta).same_file(checked) {
        return Err(WipeFailure::Changed);
    }
    Ok(file)
}

/// A random, unused name next to `path` (".pyxis-wipe-<32 hex>").
fn random_sibling(path: &Path) -> PathBuf {
    let mut random = [0u8; 16];
    OsRng.fill_bytes(&mut random);
    let name = format!(".pyxis-wipe-{}", store::to_hex(&random));
    match path.parent() {
        Some(parent) => parent.join(name),
        None => PathBuf::from(name),
    }
}

/// Best effort: fsync a folder so a rename/delete inside it is durable.
/// (Unix only; Windows can't open folders this way and doesn't need it.)
fn sync_parent(path: &Path, notes: &mut Vec<String>) {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if let Err(e) = File::open(parent).and_then(|d| d.sync_all()) {
            notes.push(format!("couldn't fsync the folder ({e})"));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, notes);
    }
}

/// Steps 3b and 4: the last checks, then the random name. Destroys nothing.
fn check_and_hide(
    file: &mut File,
    path: &Path,
    len: u64,
    options: &WipeOptions,
    report: &mut dyn FnMut(u64),
) -> Result<PathBuf, WipeFailure> {
    if file.metadata().map_err(|e| io_failure(&e))?.len() != len {
        return Err(WipeFailure::Changed);
    }
    // Step 3b: are these still exactly the bytes that went into the vault?
    // Read through the SAME handle we will overwrite, so the check and the
    // overwrite are about the same file.
    if let Some(expected) = &options.expected_hash {
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; WIPE_CHUNK];
        let mut read = 0u64;
        loop {
            let n = match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(io_failure(&e)),
            };
            hasher.update(&buf[..n]);
            read += n as u64;
            report(read);
        }
        let got: [u8; 32] = hasher.finalize().into();
        if read != len || got != *expected {
            return Err(WipeFailure::Changed);
        }
    }
    // Step 4: move it out of the way under a random name. Nothing has been
    // destroyed yet, so a failure here leaves the file exactly as it was.
    let hidden = random_sibling(path);
    fs::rename(path, &hidden).map_err(|e| io_failure(&e))?;
    Ok(hidden)
}

/// Wipes one file (see the module docs for every step and every limit).
/// `progress(done)` is called as it goes, with `done` counting from 0 up to
/// the file's size (the content check, if any, is the first half).
pub fn wipe_file(path: &Path, options: &WipeOptions, progress: &mut dyn FnMut(u64)) -> WipeOutcome {
    match wipe_inner(path, options, progress) {
        Ok(notes) if notes.is_empty() => WipeOutcome::Wiped,
        Ok(notes) => WipeOutcome::WipedBestEffort(notes),
        Err(failure) => WipeOutcome::Failed(failure),
    }
}

fn wipe_inner(
    path: &Path,
    options: &WipeOptions,
    progress: &mut dyn FnMut(u64),
) -> Result<Vec<String>, WipeFailure> {
    let mut notes = Vec::new();

    // Step 1: look at the path itself.
    let meta = fs::symlink_metadata(path).map_err(|e| io_failure(&e))?;
    let kind = meta.file_type();
    if kind.is_symlink() {
        return Err(WipeFailure::Symlink);
    }
    if !kind.is_file() {
        return Err(WipeFailure::NotRegular);
    }
    let links = link_count(&meta);
    if links > 1 {
        if !options.allow_hard_links {
            return Err(WipeFailure::HardLinked(links));
        }
        notes.push(format!(
            "{} other name(s) pointed at the same data (now overwritten)",
            links - 1
        ));
    }
    let stamp = FileStamp::of(&meta);
    if let Some(expected) = &options.expected
        && *expected != stamp
    {
        return Err(WipeFailure::Changed);
    }

    // Steps 2-3: open the very file we just checked.
    let (mut file, changed_perms) = open_for_wipe(path, &stamp)?;
    let len = stamp.len;
    // Progress in "bytes of the file", whatever the number of passes.
    let passes: u64 = if options.expected_hash.is_some() {
        2
    } else {
        1
    };
    let mut report = |work: u64| {
        let scaled =
            u128::from(work) * u128::from(len) / (u128::from(len) * u128::from(passes)).max(1);
        progress(u64::try_from(scaled).unwrap_or(len));
    };

    // Steps 3b-4. If any of them says "no", nothing was destroyed: put a
    // permission we changed back, and leave the file as it was.
    let hidden = match check_and_hide(&mut file, path, len, options, &mut report) {
        Ok(hidden) => hidden,
        Err(failure) => {
            if let Some(perms) = changed_perms {
                let _ = file.set_permissions(perms);
            }
            return Err(failure);
        }
    };

    // Step 5: overwrite, fsync, truncate, fsync. From here on we don't
    // stop on errors: the contents are (being) destroyed, so we try every
    // remaining step and report what didn't work.
    let mut buf = vec![0u8; WIPE_CHUNK];
    let base = len * (passes - 1);
    let mut overwrite = || -> io::Result<()> {
        file.seek(SeekFrom::Start(0))?;
        let mut left = len;
        while left > 0 {
            let n = usize::try_from(left).map_or(WIPE_CHUNK, |l| l.min(WIPE_CHUNK));
            OsRng.fill_bytes(&mut buf[..n]);
            file.write_all(&buf[..n])?;
            left -= n as u64;
            report(base + (len - left));
        }
        file.sync_all()?;
        file.set_len(0)?;
        file.sync_all()
    };
    if let Err(e) = overwrite() {
        // Couldn't overwrite (disk error...). Put the name back if we can,
        // and report a failure: the caller keeps the vault copy either way.
        let _ = fs::rename(&hidden, path);
        return Err(WipeFailure::Io(format!("overwriting failed: {e}")));
    }
    drop(file);

    // Step 6: make the rename durable, delete, make that durable.
    sync_parent(&hidden, &mut notes);
    if let Err(e) = fs::remove_file(&hidden) {
        notes.push(format!(
            "the emptied file {} couldn't be deleted ({e})",
            hidden.display()
        ));
    }
    sync_parent(&hidden, &mut notes);
    notes.dedup();
    Ok(notes)
}

/// After a folder import: removes the folders that held wiped files, from
/// the deepest up, if (and only if) they are now empty, never going above
/// `root` (the folder the user picked; it is removed too if empty). Uses
/// `remove_dir`, which refuses non-empty folders and never deletes
/// anything inside. Returns how many folders were removed.
pub fn remove_empty_dirs(root: &Path, wiped_files: &[PathBuf]) -> usize {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for file in wiped_files {
        let mut cur = file.parent();
        while let Some(dir) = cur {
            if !dir.starts_with(root) {
                break; // never above the chosen root
            }
            if !dirs.iter().any(|d| d == dir) {
                dirs.push(dir.to_path_buf());
            }
            if dir == root {
                break;
            }
            cur = dir.parent();
        }
    }
    // Deepest first, so a parent is tried after its children.
    dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    let mut removed = 0;
    for dir in dirs {
        // `symlink_metadata`: a symlink in place of a folder is left alone.
        let is_dir = fs::symlink_metadata(&dir).is_ok_and(|m| m.file_type().is_dir());
        if is_dir && fs::remove_dir(&dir).is_ok() {
            removed += 1;
        }
    }
    removed
}

// ---- Verifying the import ------------------------------------------------------------

/// A reader that hashes (SHA-256) and counts everything read through it:
/// put it around the source file during the import, and you know exactly
/// what went into the vault.
pub struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
    count: u64,
}

impl<R: Read> HashingReader<R> {
    pub fn new(inner: R) -> Self {
        HashingReader {
            inner,
            hasher: Sha256::new(),
            count: 0,
        }
    }

    /// (bytes read, SHA-256 of them).
    pub fn finish(self) -> (u64, [u8; 32]) {
        (self.count, self.hasher.finalize().into())
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        self.count += n as u64;
        Ok(n)
    }
}

/// A writer that only hashes and counts (for `verify_entry` and for
/// checking a container export before wiping an original).
pub struct HashingWriter {
    hasher: Sha256,
    count: u64,
}

impl HashingWriter {
    pub fn new() -> Self {
        HashingWriter {
            hasher: Sha256::new(),
            count: 0,
        }
    }

    /// (bytes written, SHA-256 of them).
    pub fn finish(self) -> (u64, [u8; 32]) {
        (self.count, self.hasher.finalize().into())
    }
}

impl Default for HashingWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl Write for HashingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.hasher.update(buf);
        self.count += buf.len() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
