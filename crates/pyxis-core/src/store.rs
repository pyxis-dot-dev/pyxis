//! How a vault is laid out on disk, shared by the command-line tool and the app.
//!
//! The crypto modules only ever see readers and writers, which keeps them
//! easy to test. Everything about *where files live* is here, so the CLI and
//! the desktop app can't drift apart.
//!
//! ```text
//! my-vault/
//!   vault.pxh          <- the header: wrapped master key + container settings
//!   vault.pxc          <- the container: superblocks and encrypted pages
//!   .pyxis.lock        <- advisory lock (not secret; see VaultLock)
//! ```

use crate::repair;
use crate::vault::{self, EntryId, Header, ID_LEN, VaultError};
use chacha20poly1305::aead::{OsRng, rand_core::RngCore};
use fs4::fs_std::FileExt;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

/// Name of the header file inside a vault folder.
pub const HEADER_FILE: &str = "vault.pxh";
/// The encrypted container file (`container.rs`), next to the header.
pub const CONTAINER_FILE: &str = "vault.pxc";
/// Advisory lock file at the vault root. It holds no secrets (it is empty).
/// The operating system's file lock on it is held for as long as a program
/// has the vault unlocked (the app session, or a CLI command that writes).
/// A second program then gets a "busy" error instead of writing at the same
/// time. Safe to delete when no program has the vault open. Readers must
/// not treat it as an unknown or damaged vault file.
pub const LOCK_FILE: &str = ".pyxis.lock";
/// Anything that can go wrong while loading a vault's header.
#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    Vault(VaultError),
    /// Another program (or this one, via a different handle) holds `.pyxis.lock`.
    Busy,
    /// `vault.pxh` is no longer the one we read: see [`replace_header`].
    HeaderChanged,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Io(e) => write!(f, "{e}"),
            StoreError::Vault(e) => write!(f, "{e}"),
            StoreError::Busy => write!(f, "this vault is already open in another program"),
            StoreError::HeaderChanged => write!(
                f,
                "another program replaced vault.pxh meanwhile; it was not changed"
            ),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        StoreError::Io(e)
    }
}

impl From<VaultError> for StoreError {
    fn from(e: VaultError) -> Self {
        StoreError::Vault(e)
    }
}

/// An exclusive OS advisory lock on `<vault>/.pyxis.lock`.
///
/// Hold this for the whole time you may write (an unlocked app session, or
/// one CLI command). Dropping it closes the file and releases the lock on
/// both Unix and Windows. The file itself is empty and not secret.
///
/// Do not call [`VaultLock::try_exclusive`] again on the same vault while
/// you already hold a lock in this process: a second attempt is rejected
/// (the same-process rule is checked by tests, not assumed). Pass `&self`
/// into [`crate::rekey::recover`] / `rekey_with_held` instead.
pub struct VaultLock {
    file: File,
    /// The vault folder this lock was taken on. Recovery and rekey
    /// compare it with the path they were given so a lock for vault A
    /// cannot be used to mutate vault B by mistake.
    dir: PathBuf,
    /// Set when the file system has no OS locks (e.g. Android's shared
    /// storage): the key this lock holds in [`LOCAL_LOCKS`].
    local: Option<PathBuf>,
}

/// Fallback for file systems without OS file locks: vault folders locked
/// by this process. It still stops two sessions in this app from writing
/// the same vault; it can't see other processes, which on Android (one app,
/// no CLI) is acceptable.
static LOCAL_LOCKS: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// The OS said "this file system can't lock files" (not "someone else
/// holds it").
fn locks_unsupported(e: &io::Error) -> bool {
    if e.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    // ENOSYS (38) and EOPNOTSUPP (95) on Linux/Android.
    cfg!(unix) && matches!(e.raw_os_error(), Some(38) | Some(95))
}

impl VaultLock {
    fn open(dir: &Path) -> io::Result<File> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        // The lock file holds no secrets, but create it owner-only like
        // every other Pyxis file, atomically at creation time.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(dir.join(LOCK_FILE))
    }

    /// Tries to take the exclusive lock without waiting.
    /// `Ok(None)` means another process already holds it.
    pub fn try_exclusive(dir: &Path) -> io::Result<Option<Self>> {
        let file = Self::open(dir)?;
        // fs4 returns Ok(true) if we got the lock, Ok(false) if someone
        // else already holds it (no error).
        match file.try_lock_exclusive() {
            Ok(true) => Ok(Some(VaultLock {
                file,
                dir: dir.to_path_buf(),
                local: None,
            })),
            Ok(false) => Ok(None),
            Err(e) if locks_unsupported(&e) => Self::try_local(file, dir),
            Err(e) => Err(e),
        }
    }

    fn try_local(file: File, dir: &Path) -> io::Result<Option<Self>> {
        let key = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
        let mut held = LOCAL_LOCKS.lock().unwrap_or_else(|p| p.into_inner());
        if held.contains(&key) {
            return Ok(None);
        }
        held.push(key.clone());
        Ok(Some(VaultLock {
            file,
            dir: dir.to_path_buf(),
            local: Some(key),
        }))
    }

    /// The folder this lock was taken on.
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        // Closing the handle also releases the OS lock; unlocking first
        // is the documented order on Windows (LockFileEx / UnlockFile).
        if let Some(key) = self.local.take() {
            let mut held = LOCAL_LOCKS.lock().unwrap_or_else(|p| p.into_inner());
            held.retain(|d| d != &key);
            return;
        }
        let _ = self.file.unlock();
    }
}

/// Reads and parses `vault.pxh` without running crash recovery and without
/// taking the vault lock. A read-only command can use this so it never
/// writes anything; most callers want `load_header` instead.
///
/// If `vault.pxh` is gone or can't be parsed, this is the copy in the repair
/// file, if there is one. [`open_exclusive`] puts that back in its place.
pub fn read_header(dir: &Path) -> Result<Header, StoreError> {
    read_header_file(dir).or_else(|e| match e {
        e if is_header_lost(&e) => repair::header_copy(dir).ok_or(e),
        e => Err(e),
    })
}

fn read_header_file(dir: &Path) -> Result<Header, StoreError> {
    let bytes = read_header_bytes(&dir.join(HEADER_FILE))?;
    Ok(Header::from_bytes(&bytes)?)
}

fn is_header_lost(e: &StoreError) -> bool {
    match e {
        StoreError::Io(e) => e.kind() == ErrorKind::NotFound,
        StoreError::Vault(e) => *e == VaultError::BadHeader,
        _ => false,
    }
}

/// The raw bytes of a header file, refusing anything larger than
/// [`vault::MAX_HEADER_LEN`] before reading it (and while reading, in case
/// the file grows), so a huge file can't exhaust memory.
pub fn read_header_bytes(path: &Path) -> Result<Vec<u8>, StoreError> {
    use std::io::Read;
    let named =
        |e: io::Error| io::Error::new(e.kind(), format!("couldn't read {}: {e}", path.display()));
    let meta = fs::symlink_metadata(path).map_err(named)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(StoreError::Io(io::Error::new(
            ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        )));
    }
    let file = File::open(path).map_err(named)?;
    let limit = vault::MAX_HEADER_LEN as u64;
    if file.metadata().map_err(named)?.len() > limit {
        return Err(StoreError::Vault(VaultError::BadHeader));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(named)?;
    if bytes.len() as u64 > limit {
        return Err(StoreError::Vault(VaultError::BadHeader));
    }
    Ok(bytes)
}

/// Reads and parses `vault.pxh`. This does not unlock anything yet.
///
/// If nothing else holds `.pyxis.lock`, this takes it just long enough to
/// finish (or undo) a `rekey` that was interrupted by a crash, then
/// releases it. That is handy for tests and for "open and look" paths that
/// will not write afterwards.
///
/// If the lock is already held, recovery is skipped and the current header
/// is still returned, so a live writer is not mistaken for a crash.
/// Callers that are about to unlock or change the vault must use
/// [`open_exclusive`] and **keep** the returned lock for the whole write.
///
/// `pyxis info` should call [`read_header`] instead: this function may
/// write (recovery) when the lock is free.
pub fn load_header(dir: &Path) -> Result<Header, StoreError> {
    match VaultLock::try_exclusive(dir) {
        Ok(Some(lock)) => {
            crate::rekey::recover(dir, &lock)?;
        }
        Ok(None) => {}
        // Can't create or take the lock (read-only folder): still allow
        // reading the header. Recovery would not have been able to write.
        Err(e)
            if e.kind() == ErrorKind::PermissionDenied
                || e.kind() == ErrorKind::ReadOnlyFilesystem => {}
        Err(e) => return Err(e.into()),
    }
    read_header(dir)
}

/// Takes the exclusive vault lock, runs crash recovery, and returns both
/// the header and the lock. Keep the lock until you are done writing
/// (and until an unlocked app session ends).
///
/// Returns [`StoreError::Busy`] if another process — or this process via
/// another handle — already holds the lock.
pub fn open_exclusive(dir: &Path) -> Result<(VaultLock, Header), StoreError> {
    let lock = VaultLock::try_exclusive(dir)?.ok_or(StoreError::Busy)?;
    crate::rekey::recover(dir, &lock)?;
    let header = match read_header_file(dir) {
        Err(e) if is_header_lost(&e) && repair::restore_header(dir, &lock)? => {
            read_header_file(dir)?
        }
        header => header?,
    };
    Ok((lock, header))
}

/// Writes the header safely: write a temporary file, then rename it into
/// place. A rename is a single step, so if the program or computer dies midway
/// you still have a complete header (old or new), never half of one.
///
/// For a vault that is being created. To change an existing one, use
/// [`replace_header`].
pub fn write_header_atomic(dir: &Path, header: &Header) -> io::Result<()> {
    write_header(dir, header, || Ok(()))
}

/// Replaces the header `old`, which the caller read from this folder, with
/// `new`. Refuses if `vault.pxh` is not `old` any more: a sync app may have
/// installed one with another master key while the user typed a password,
/// and writing over that one would lock everybody out of the new container.
pub fn replace_header(dir: &Path, old: &Header, new: &Header) -> Result<(), StoreError> {
    write_header(dir, new, || check_header(dir, old))
}

/// Refuses with [`StoreError::HeaderChanged`] unless `vault.pxh` is `expected`.
pub fn check_header(dir: &Path, expected: &Header) -> Result<(), StoreError> {
    match read_header_file(dir) {
        Ok(now) if now == *expected => Ok(()),
        Ok(_) | Err(StoreError::Vault(_)) => Err(StoreError::HeaderChanged),
        Err(StoreError::Io(e)) if e.kind() == ErrorKind::NotFound => Err(StoreError::HeaderChanged),
        Err(e) => Err(e),
    }
}

fn write_header<E: From<io::Error>>(
    dir: &Path,
    header: &Header,
    before_rename: impl FnOnce() -> Result<(), E>,
) -> Result<(), E> {
    let tmp_path = dir.join(format!("{HEADER_FILE}.pxtmp"));
    match fs::remove_file(&tmp_path) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let mut file = create_new_file(&tmp_path)?;
    file.write_all(&header.to_bytes())?;
    // fsync: make sure the bytes are really on the disk BEFORE the rename
    // makes them "the" header. Without it, a power cut right after the rename
    // could leave a renamed-but-empty file on some file systems.
    file.sync_all()?;
    drop(file);
    // The old header must be gone from the repair file first: if the password
    // was changed, the old one must not open the vault any more.
    if let Err(e) = before_rename().and_then(|()| Ok(repair::forget_header(dir)?)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    fs::rename(&tmp_path, dir.join(HEADER_FILE))?;
    sync_dir(dir);
    // The new one is in place. Without a copy of it, only a vault.pxh that is
    // lost can't be repaired, and the next update makes the copy.
    drop(repair::keep_header(dir, header));
    Ok(())
}

/// Writes `bytes` to `dir/file_name` atomically: readers see either the old
/// file or the complete new one, never a half-written one.
///
/// Step by step:
/// 1. write everything to a temporary file with a random name
///    (`<file_name>.<random>.tmp`), so two programs writing at the same time
///    never write into the same temp file;
/// 2. `sync_all` (fsync) it, so the data is on the disk, not just in a cache;
/// 3. rename it over the real name. On one file system a rename is atomic;
/// 4. fsync the folder, so the rename itself survives a power cut (Unix).
///
/// If anything fails, the temp file is removed, so no stray files are left
/// behind. (If the process is killed between 1 and 3, a temp file does stay;
/// it is ignored by every reader.)
pub fn write_file_atomic(dir: &Path, file_name: &str, bytes: &[u8]) -> io::Result<()> {
    let tmp_path = temp_path_for(dir, file_name);
    let result = (|| {
        let mut file = create_new_file(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, dir.join(file_name))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result?;
    sync_dir(dir);
    Ok(())
}

/// fsync a folder so a rename inside it is durable. Only possible (and only
/// needed) on Unix; on Windows opening a folder like a file fails, and NTFS
/// journals renames anyway. Best effort: an error here doesn't undo the write.
pub(crate) fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Creates a new file for writing, but refuses to replace one that already exists.
/// `create_new` makes "check, then create" a single step, so there's no gap
/// where something else could sneak in, and a typo can't wipe out your data.
///
/// On Unix the file is born owner-only (`0o600`) in the same `open(2)`
/// call: there is never a window in which it exists with the umask's
/// (typically world-readable) default permissions. Every file Pyxis
/// creates goes through here or [`create_new_rw_file`] — keyfiles,
/// `vault.pxh`, `vault.pxc`, rekey/quick-unlock/config state, and
/// exported plaintext — so they are all fail-closed by default. A user
/// who wants to share an export can relax its permissions afterwards.
pub fn create_new_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// [`create_new_file`], but the handle also allows reading: for files
/// written and then read back in place (`vault.pxc`, rekey temporaries).
/// Same atomic owner-only (`0o600`) creation on Unix.
pub fn create_new_rw_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Creates `path` as a new directory, owner-only (`0o700`) on Unix. Used
/// for folders Pyxis creates itself (a new vault folder), so their
/// contents are never group/world-accessible by accident. Existing
/// user-created folders are never altered.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// RAII guard that unlinks a file when dropped, unless the write
/// committed and [`UnlinkOnDrop::disarm`] was called. Used around every
/// plaintext output Pyxis writes: an error, a cancel, a vault lock, or a
/// panic unwind un-links the partial file instead of leaving plaintext
/// behind under a name the user never chose.
///
/// Ordering rule: the guarded file handle must be closed before the guard
/// drops (dropping the writer first; on Windows unlinking an open file
/// fails), and [`UnlinkOnDrop::disarm`] is called only after the content
/// is flushed AND `sync_all`'d. Best-effort unlink on drop.
pub struct UnlinkOnDrop {
    path: Option<PathBuf>,
}

impl UnlinkOnDrop {
    /// From now on, `path` is deleted when this value drops (unless
    /// disarmed).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        UnlinkOnDrop {
            path: Some(path.into()),
        }
    }

    /// The write committed: keep the file. Call only after its handle is
    /// closed and its content flushed and synced.
    pub fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for UnlinkOnDrop {
    fn drop(&mut self) {
        if let Some(path) = &self.path {
            // Best-effort: during unwinding there is nothing useful to do
            // with a failure, and the file is 0o600 anyway.
            let _ = fs::remove_file(path);
        }
    }
}

/// A fresh temp path for writing `final_name` inside `folder`:
/// `<final_name>.<16 random hex>.pxtmp`.
pub(crate) fn temp_path_for(folder: &Path, final_name: &str) -> PathBuf {
    let mut random = [0u8; 8];
    OsRng.fill_bytes(&mut random);
    folder.join(format!("{final_name}.{}.pxtmp", to_hex(&random)))
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Strict parser: exactly 32 lowercase hex digits, nothing else. Because ids
/// are only ever turned into paths through this check, an id like
/// `../../something` can never reach outside the vault.
pub fn from_hex(text: &str) -> Option<EntryId> {
    if text.len() != ID_LEN * 2 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut id = [0u8; ID_LEN];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_vault() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pyxis-store-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn hex_round_trip() {
        let id = [0xab; ID_LEN];
        assert_eq!(from_hex(&to_hex(&id)), Some(id));
    }

    #[test]
    fn hex_parser_is_strict() {
        assert_eq!(from_hex("../../etc/passwd"), None);
        assert_eq!(from_hex(&"A".repeat(32)), None); // uppercase not accepted
        assert_eq!(from_hex(&"a".repeat(31)), None); // too short
        assert_eq!(from_hex(&"a".repeat(33)), None); // too long
        assert_eq!(from_hex(&"g".repeat(32)), None); // not hex
    }

    /// If a second try is rejected, dropping that `None` (or a failed
    /// attempt's file handle inside `try_exclusive`) must not release the
    /// first holder's lock.
    #[test]
    fn rejected_second_attempt_does_not_release_the_first_lock() {
        let dir = scratch_vault();
        let first = VaultLock::try_exclusive(&dir).unwrap().expect("first lock");
        assert!(VaultLock::try_exclusive(&dir).unwrap().is_none());
        // The first lock must still be held.
        assert!(VaultLock::try_exclusive(&dir).unwrap().is_none());
        drop(first);
        assert!(VaultLock::try_exclusive(&dir).unwrap().is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_header_bytes_caps_size_and_create_new_refuses_overwrite() {
        let dir = scratch_vault();
        let header_path = dir.join(HEADER_FILE);
        fs::write(&header_path, vec![0u8; crate::vault::MAX_HEADER_LEN + 1]).unwrap();
        assert!(matches!(
            read_header_bytes(&header_path),
            Err(StoreError::Vault(VaultError::BadHeader))
        ));

        let out = dir.join("fresh.bin");
        assert!(create_new_file(&out).is_ok());
        assert!(
            create_new_file(&out).is_err(),
            "must not overwrite existing file"
        );

        #[cfg(unix)]
        {
            let target = dir.join("target.bin");
            fs::write(&target, b"keep").unwrap();
            let link = dir.join("link.bin");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(create_new_file(&link).is_err(), "must not follow symlink");
            assert_eq!(fs::read(&target).unwrap(), b"keep");

            // read_header_bytes must reject symlinks and FIFOs before opening.
            let hdr_link = dir.join("hdr-link.pxh");
            std::os::unix::fs::symlink(&target, &hdr_link).unwrap();
            assert!(matches!(
                read_header_bytes(&hdr_link),
                Err(StoreError::Io(ref e)) if e.kind() == ErrorKind::InvalidInput
            ));

            let hdr_fifo = dir.join("hdr-fifo.pxh");
            rustix::fs::mknodat(
                rustix::fs::CWD,
                &hdr_fifo,
                rustix::fs::FileType::Fifo,
                rustix::fs::Mode::from_bits_truncate(0o600),
                0,
            )
            .unwrap();
            assert!(matches!(
                read_header_bytes(&hdr_fifo),
                Err(StoreError::Io(ref e)) if e.kind() == ErrorKind::InvalidInput
            ));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_exclusive_returns_busy_while_held() {
        let dir = scratch_vault();
        // No header yet: open_exclusive recovers then reads vault.pxh.
        // Write a minimal missing-header situation: read_header should fail
        // after we get the lock, which still proves Busy when held.
        let first = VaultLock::try_exclusive(&dir).unwrap().expect("first");
        match open_exclusive(&dir) {
            Err(StoreError::Busy) => {}
            _other => panic!("expected Busy, got Ok(...) or a different error"),
        }
        drop(first);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod local_lock_tests {
    use super::*;

    #[test]
    fn local_fallback_is_exclusive_and_released_on_drop() {
        let dir = std::env::temp_dir().join(format!("pyxis-local-lock-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let f = || VaultLock::open(&dir).unwrap();
        let first = VaultLock::try_local(f(), &dir).unwrap();
        assert!(first.is_some());
        assert!(VaultLock::try_local(f(), &dir).unwrap().is_none());
        drop(first);
        assert!(VaultLock::try_local(f(), &dir).unwrap().is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enosys_counts_as_unsupported_but_busy_does_not() {
        assert!(locks_unsupported(&io::Error::from(
            io::ErrorKind::Unsupported
        )));
        #[cfg(unix)]
        assert!(locks_unsupported(&io::Error::from_raw_os_error(38)));
        assert!(!locks_unsupported(&io::Error::from(
            io::ErrorKind::WouldBlock
        )));
    }
}

#[cfg(test)]
mod unlink_on_drop_tests {
    use super::*;

    fn scratch_file(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pyxis-unlink-{}-{tag}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("out.bin")
    }

    #[test]
    fn removes_on_plain_drop() {
        let path = scratch_file("drop");
        fs::write(&path, b"partial").unwrap();
        {
            let _guard = UnlinkOnDrop::new(&path);
        }
        assert!(!path.exists(), "must be unlinked on drop");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn removes_on_panic_unwind() {
        let path = scratch_file("panic");
        fs::write(&path, b"partial").unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = UnlinkOnDrop::new(&path);
            panic!("simulated mid-write panic");
        }));
        assert!(result.is_err());
        assert!(!path.exists(), "must be unlinked during unwind");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn keeps_after_disarm() {
        let path = scratch_file("disarm");
        fs::write(&path, b"complete").unwrap();
        {
            let mut guard = UnlinkOnDrop::new(&path);
            guard.disarm();
        }
        assert!(path.exists(), "a committed write must be kept");
        assert_eq!(fs::read(&path).unwrap(), b"complete");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}

/// Every file and folder Pyxis creates must be owner-only from the exact
/// moment its inode appears — keyfiles, vault headers and containers, and
/// exported plaintext alike — with no `open` → `chmod` race window.
#[cfg(all(test, unix))]
mod owner_only_permissions {
    use super::*;
    use crate::vault::ContainerParams;
    use std::os::unix::fs::PermissionsExt;

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pyxis-store-mode-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn every_created_file_is_owner_only() {
        let dir = scratch();

        let plain = dir.join("plain.bin");
        create_new_file(&plain).unwrap();
        assert_eq!(mode_of(&plain), 0o600, "create_new_file");

        let rw = dir.join("rw.bin");
        create_new_rw_file(&rw).unwrap();
        assert_eq!(mode_of(&rw), 0o600, "create_new_rw_file");

        // write_file_atomic: temp file (create_new_file) + rename, so the
        // final file carries the same 0o600.
        write_file_atomic(&dir, "atomic.bin", b"settings").unwrap();
        assert_eq!(mode_of(&dir.join("atomic.bin")), 0o600, "write_file_atomic");

        // write_header_atomic: a real header through the same path.
        let header = vault::wrap_container_header(
            crate::cipher::Algorithm::XChaCha20Poly1305,
            &[1u8; 32],
            b"password",
            crate::KdfParams {
                mem_kib: 64,
                iterations: 1,
                parallelism: 1,
            },
            ContainerParams {
                vault_id: [7u8; 16],
                page_size: 1024,
                page_count: 16,
                layout: vault::Layout::SingleFile,
            },
        )
        .unwrap();
        write_header_atomic(&dir, &header).unwrap();
        assert_eq!(mode_of(&dir.join(HEADER_FILE)), 0o600, "vault.pxh");

        // The lock file, created via VaultLock::open.
        let _lock = VaultLock::try_exclusive(&dir).unwrap().unwrap();
        assert_eq!(mode_of(&dir.join(LOCK_FILE)), 0o600, ".pyxis.lock");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn created_dirs_are_owner_only() {
        let dir = scratch();
        let sub = dir.join("new-vault");
        create_private_dir(&sub).unwrap();
        assert_eq!(mode_of(&sub), 0o700, "create_private_dir");
        let _ = fs::remove_dir_all(&dir);
    }
}
