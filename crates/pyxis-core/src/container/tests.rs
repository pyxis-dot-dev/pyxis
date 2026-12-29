//! Container storage tests. Behaviour is checked for both algorithms.

use super::*;
use crate::store;
use crate::vault::{self, Algorithm, Header, VaultError, unlock};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const PW: &[u8] = b"testpass";
const PAGE: u32 = 1024;
const PAGES: u32 = 16;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pyxis-container-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn vault(&self) -> PathBuf {
        self.0.join("vault")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn algs() -> [Algorithm; 2] {
    [Algorithm::XChaCha20Poly1305, Algorithm::Aes256Gcm]
}

fn create_at(
    dir: &Path,
    alg: Algorithm,
    pages: u32,
) -> (Header, vault::VaultKey, store::VaultLock, Container) {
    Container::create_for_tests(dir, PW, alg, PAGE, pages).unwrap()
}

fn pxc(dir: &Path) -> PathBuf {
    dir.join(CONTAINER_FILE)
}

fn assert_unique_randoms(rs: &[[u8; FILE_RANDOM_LEN]]) {
    let set: HashSet<_> = rs.iter().copied().collect();
    assert_eq!(
        set.len(),
        rs.len(),
        "an AEAD random R was reused (nonce/key reuse)"
    );
}

fn expect_err<T, E: std::fmt::Display>(result: Result<T, E>) -> E {
    match result {
        Ok(_) => panic!("expected an error"),
        Err(e) => e,
    }
}

fn patch(path: &Path, offset: u64, f: impl FnOnce(&mut [u8])) {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    file.seek(SeekFrom::Start(offset)).unwrap();
    let mut buf = vec![0u8; 1];
    file.read_exact(&mut buf).unwrap();
    f(&mut buf);
    file.seek(SeekFrom::Start(offset)).unwrap();
    file.write_all(&buf).unwrap();
}

fn read_abs(path: &Path, offset: u64, len: u32) -> Vec<u8> {
    let mut file = File::open(path).unwrap();
    file.seek(SeekFrom::Start(offset)).unwrap();
    let mut buf = vec![0u8; len as usize];
    file.read_exact(&mut buf).unwrap();
    buf
}

fn write_abs(path: &Path, offset: u64, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    file.seek(SeekFrom::Start(offset)).unwrap();
    file.write_all(bytes).unwrap();
}

/// Unix: a vault created by Pyxis (folder, `vault.pxc`, `vault.pxh`) is
/// owner-only from the moment each inode appears, even in a permissively
/// ACL'd parent (USB stick, network share, cloud-synced folder).
#[cfg(unix)]
#[test]
fn created_vault_artifacts_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, _lock, _c) = create_at(&dir, Algorithm::XChaCha20Poly1305, PAGES);
    let mode_of = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode_of(&dir), 0o700, "newly created vault folder");
    assert_eq!(mode_of(&pxc(&dir)), 0o600, "vault.pxc");
    assert_eq!(mode_of(&dir.join(store::HEADER_FILE)), 0o600, "vault.pxh");
}

#[cfg(unix)]
fn assert_not_sparse(path: &Path, expected_len: u64) {
    use std::os::unix::fs::MetadataExt;
    let md = fs::metadata(path).unwrap();
    assert_eq!(md.len(), expected_len);
    assert!(
        md.blocks() * 512 >= expected_len,
        "container looks sparse: allocated {} bytes, logical {expected_len}",
        md.blocks() * 512
    );
}

#[test]
fn create_open_wrong_password_both_algorithms() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, c) = create_at(&dir, alg, PAGES);
        assert_eq!(header.format_version(), vault::HEADER_VERSION);
        assert_eq!(header.to_bytes().len(), vault::HEADER_LEN);
        assert_eq!(header.container().page_size, PAGE);
        assert_eq!(header.container().page_count, PAGES);
        assert_eq!(c.health(), SuperblockHealth::Clean);
        assert!(c.list().is_empty());
        assert!(unlock(&header, b"wrongpass").is_err());
        drop(c);
        let key = unlock(&header, PW).unwrap();
        let opened = Container::open(&dir, key, &lock).unwrap();
        assert!(opened.list().is_empty());
        assert_eq!(opened.generation(), 1);
        assert_eq!(opened.free_pages(), PAGES);
    }
}

#[test]
fn add_read_export_range_exact_length_both_algorithms() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, PAGES);
        let small = b"hello container";
        let small_id = c.add(&lock, "notes/hello.txt", small).unwrap();
        assert_eq!(*c.read(&small_id).unwrap(), small);

        // 2000 bytes spans three 963-byte data rooms on a 1 KiB page.
        let mut big = vec![0u8; 2000];
        for (i, b) in big.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let big_id = c.add(&lock, "clips/span.bin", &big).unwrap();
        let got = c.read(&big_id).unwrap();
        assert_eq!(got.len(), 2000, "padding must not be returned");
        assert_eq!(*got, big);

        let range = c.read_range(&big_id, 900, 200).unwrap();
        assert_eq!(&*range, &big[900..1100]);
        assert_eq!(*c.read_range(&big_id, 2000, 10).unwrap(), b"");

        let mut exported = Vec::new();
        let n = c.export(&big_id, &mut exported).unwrap();
        assert_eq!(n, 2000);
        assert_eq!(exported, big);

        let listed = c.list();
        assert_eq!(listed.len(), 2);
        let entry = listed.iter().find(|e| e.id == big_id).unwrap();
        assert_eq!(entry.size, 2000);
        assert_eq!(entry.name, "clips/span.bin");
        assert_eq!(entry.kind, EntryKind::File);
        assert!(!entry.has_thumbnail);

        c.set_thumbnail(&lock, &big_id, b"thumb-bytes").unwrap();
        assert_eq!(
            c.thumbnail(&big_id).unwrap().as_ref().map(|v| v.as_slice()),
            Some(&b"thumb-bytes"[..])
        );
        let listed = c.list();
        let entry = listed.iter().find(|e| e.id == big_id).unwrap();
        assert!(entry.has_thumbnail);

        drop(c);
        let key = unlock(&header, PW).unwrap();
        let mut c = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(*c.read(&small_id).unwrap(), small);
        assert_eq!(*c.read(&big_id).unwrap(), big);
        assert_eq!(*c.read_range(&big_id, 900, 200).unwrap(), &big[900..1100]);
        assert_eq!(
            c.thumbnail(&big_id).unwrap().as_ref().map(|v| v.as_slice()),
            Some(&b"thumb-bytes"[..])
        );

        c.set_thumbnail(&lock, &big_id, b"").unwrap();
        assert_eq!(c.thumbnail(&big_id).unwrap(), None);
    }
}

#[test]
fn encrypted_index_hides_names_and_has_no_sidecars() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, PAGES);
        let secret = "album/SECRET_NAME_UNIQUE_xyz.dat";
        let id = c.add(&lock, secret, b"payload-bytes").unwrap();
        c.add(&lock, "album/second.bin", &[9u8; 40]).unwrap();
        drop(c);

        let body = fs::read(pxc(&dir)).unwrap();
        let hdr = fs::read(dir.join(HEADER_FILE)).unwrap();
        assert!(
            !body.windows(secret.len()).any(|w| w == secret.as_bytes()),
            "filename leaked into vault.pxc"
        );
        assert!(
            !hdr.windows(secret.len()).any(|w| w == secret.as_bytes()),
            "filename leaked into vault.pxh"
        );
        assert!(
            !body
                .windows(b"payload-bytes".len())
                .any(|w| w == b"payload-bytes"),
            "file contents leaked into vault.pxc"
        );

        // Capacity is visible in the header; the live file count is not.
        let parsed = Header::from_bytes(&hdr).unwrap();
        assert_eq!(parsed.container().page_count, PAGES);
        // Offsets 30..34 are page_count (capacity), unchanged by adding files.
        assert_eq!(&hdr[30..34], &PAGES.to_le_bytes());

        let names: HashSet<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.contains(HEADER_FILE));
        assert!(names.contains(CONTAINER_FILE));
        assert!(names.contains(store::LOCK_FILE));
        assert!(
            names
                .iter()
                .all(|n| n == HEADER_FILE || n == CONTAINER_FILE || n == store::LOCK_FILE),
            "unexpected file or leftover temp in the vault folder: {names:?}"
        );

        let key = unlock(&header, PW).unwrap();
        let c = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(c.list().len(), 2);
        assert_eq!(*c.read(&id).unwrap(), b"payload-bytes");
    }
}

#[test]
fn physical_file_matches_reserved_capacity() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (_header, _key, lock, mut c) = create_at(&dir, alg, PAGES);
        let expected = expected_file_len(PAGE, PAGES);
        let path = pxc(&dir);
        assert_eq!(fs::metadata(&path).unwrap().len(), expected);
        #[cfg(unix)]
        assert_not_sparse(&path, expected);
        c.add(&lock, "a.txt", b"abc").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().len(),
            expected,
            "adding a file must not grow the reserved container"
        );
        #[cfg(unix)]
        assert_not_sparse(&path, expected);
    }
}

#[test]
fn create_does_not_overwrite_existing_vaults() {
    let alg = Algorithm::DEFAULT;
    let scratch = Scratch::new();
    let existing = scratch.0.join("existing-vault");
    fs::create_dir(&existing).unwrap();
    fs::write(existing.join(HEADER_FILE), b"not-a-real-header").unwrap();
    let err = expect_err(Container::create_for_tests(&existing, PW, alg, PAGE, PAGES));
    assert!(matches!(err, ContainerError::AlreadyExists));
    assert_eq!(
        fs::read(existing.join(HEADER_FILE)).unwrap(),
        b"not-a-real-header"
    );

    let with_files = scratch.0.join("has-files");
    fs::create_dir(&with_files).unwrap();
    fs::write(with_files.join("file.txt"), b"existing").unwrap();
    let err = expect_err(Container::create_for_tests(
        &with_files,
        PW,
        alg,
        PAGE,
        PAGES,
    ));
    assert!(matches!(err, ContainerError::InvalidInput(_)));
    assert!(with_files.join("file.txt").exists());
    assert!(!with_files.join(CONTAINER_FILE).exists());

    let dir = scratch.vault();
    let _first = create_at(&dir, alg, PAGES);
    let original = fs::read(pxc(&dir)).unwrap();
    let err = expect_err(Container::create_for_tests(&dir, PW, alg, PAGE, PAGES));
    assert!(matches!(err, ContainerError::AlreadyExists));
    assert_eq!(fs::read(pxc(&dir)).unwrap(), original);
}

#[test]
fn locking_is_required_and_exclusive() {
    let alg = Algorithm::DEFAULT;
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, key, lock, c) = create_at(&dir, alg, PAGES);
    assert!(store::VaultLock::try_exclusive(&dir).unwrap().is_none());
    assert!(matches!(
        expect_err(store::open_exclusive(&dir)),
        store::StoreError::Busy
    ));

    let other = Scratch::new();
    let (_h2, _k2, lock2, _c2) = create_at(&other.vault(), alg, PAGES);
    let err = expect_err(Container::open(&dir, key, &lock2));
    assert!(matches!(err, ContainerError::WrongLock));
    drop(c);
    drop(lock);

    // After the first session's lock is dropped, a new exclusive lock works.
    let (lock3, header3) = store::open_exclusive(&dir).unwrap();
    assert_eq!(header3.container().page_size, PAGE);
    let key3 = unlock(&header3, PW).unwrap();
    Container::open(&dir, key3, &lock3).unwrap();
}

#[test]
fn create_is_busy_when_another_lock_is_held() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    fs::create_dir(&dir).unwrap();
    let held = store::VaultLock::try_exclusive(&dir).unwrap().unwrap();
    let err = expect_err(Container::create_for_tests(
        &dir,
        PW,
        Algorithm::DEFAULT,
        PAGE,
        PAGES,
    ));
    assert!(matches!(err, ContainerError::Busy));
    assert!(!dir.join(CONTAINER_FILE).exists());
    drop(held);
}

#[test]
fn tamper_truncation_swap_and_replay_are_detected() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, PAGES);
        let id = c.add(&lock, "kept.txt", b"kept-payload").unwrap();
        // First add uses data page 0 and index page 1 (lowest free pages).
        let path = pxc(&dir);
        drop(c);

        // Bit flip in the first data page.
        patch(&path, data_offset(PAGE, 0) + 40, |b| b[0] ^= 0x5a);
        {
            let key = unlock(&header, PW).unwrap();
            let opened = Container::open(&dir, key, &lock).unwrap();
            assert!(matches!(opened.read(&id), Err(ContainerError::Damaged(_))));
        }
        // Undo the flip so later cases start from a good file.
        patch(&path, data_offset(PAGE, 0) + 40, |b| b[0] ^= 0x5a);

        // Swap data page 0 with index page 1. The newer root then cannot
        // read its index; the older create-state root still can, so open
        // is Degraded (empty) rather than a clean view of the swapped file
        // or a hard failure that hides the surviving generation.
        let p0 = read_abs(&path, data_offset(PAGE, 0), PAGE);
        let p1 = read_abs(&path, data_offset(PAGE, 1), PAGE);
        write_abs(&path, data_offset(PAGE, 0), &p1);
        write_abs(&path, data_offset(PAGE, 1), &p0);
        {
            let key = unlock(&header, PW).unwrap();
            let opened = Container::open(&dir, key, &lock).unwrap();
            assert_eq!(opened.health(), SuperblockHealth::Degraded);
            assert!(opened.list().is_empty());
        }
        write_abs(&path, data_offset(PAGE, 0), &p0);
        write_abs(&path, data_offset(PAGE, 1), &p1);

        // Replay a used page into another location (a dummy page).
        write_abs(&path, data_offset(PAGE, 5), &p0);
        {
            let key = unlock(&header, PW).unwrap();
            let opened = Container::open(&dir, key, &lock).unwrap();
            // The live file still reads (its own page was not changed)...
            assert_eq!(*opened.read(&id).unwrap(), b"kept-payload");
        }
        // ...but using the replayed page as the live one fails: copy it over
        // page 0 after a reuse cycle below.

        // Truncation.
        let good_len = fs::metadata(&path).unwrap().len();
        {
            let file = OpenOptions::new().write(true).open(&path).unwrap();
            file.set_len(good_len - 1).unwrap();
        }
        {
            let key = unlock(&header, PW).unwrap();
            assert!(matches!(
                Container::open(&dir, key, &lock),
                Err(ContainerError::Damaged(_))
            ));
        }
        {
            let file = OpenOptions::new().write(true).open(&path).unwrap();
            file.set_len(good_len).unwrap();
        }
        // Restore page 5 (we copied p0 there) by leaving it; it's a dummy slot
        // still marked free, so integrity of live data is unchanged.

        // Delete then add: the new file must not reuse the deleted file's
        // pages while the previous generation still names them (page 0).
        // Replaying the old page-0 ciphertext there therefore cannot
        // silently become the new file. Replaying it over the new file's
        // live page (page 2) still fails closed.
        let key = unlock(&header, PW).unwrap();
        let mut c = Container::open(&dir, key, &lock).unwrap();
        let old_page = read_abs(&path, data_offset(PAGE, 0), PAGE);
        c.delete(&lock, &id).unwrap();
        let id2 = c.add(&lock, "next.txt", b"next-payload").unwrap();
        assert_eq!(*c.read(&id2).unwrap(), b"next-payload");
        let new_pages = c.test_data_page_indexes(&id2);
        assert!(
            !new_pages.contains(&0),
            "the follow-up file reused page 0 while the older root still named it: {new_pages:?}"
        );
        drop(c);
        write_abs(&path, data_offset(PAGE, 0), &old_page);
        {
            let key = unlock(&header, PW).unwrap();
            let opened = Container::open(&dir, key, &lock).unwrap();
            assert_eq!(
                *opened.read(&id2).unwrap(),
                b"next-payload",
                "a deleted file's page must not be reused while the older root still names it"
            );
        }
        write_abs(&path, data_offset(PAGE, new_pages[0]), &old_page);
        {
            let key = unlock(&header, PW).unwrap();
            let opened = Container::open(&dir, key, &lock).unwrap();
            assert!(
                matches!(opened.read(&id2), Err(ContainerError::Damaged(_))),
                "replaying an old page into the new file's slot must fail"
            );
        }
    }
}

#[test]
fn one_unreadable_superblock_is_degraded_not_claimed_clean() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, PAGES);
        let id = c.add(&lock, "only.txt", b"data").unwrap();
        drop(c);
        let path = pxc(&dir);

        // After the first commit the inactive slot (1) holds the new generation.
        patch(&path, slot_offset(PAGE, 1) + 50, |b| b[0] ^= 0xff);
        {
            let key = unlock(&header, PW).unwrap();
            let opened = Container::open(&dir, key, &lock).unwrap();
            assert_eq!(opened.health(), SuperblockHealth::Degraded);
            // The readable slot is the older generation (empty). We recover
            // something valid, but we do not pretend it is the latest state.
            assert!(opened.list().is_empty());
        }
        // Restore the new slot and damage the old one instead.
        patch(&path, slot_offset(PAGE, 1) + 50, |b| b[0] ^= 0xff);
        patch(&path, slot_offset(PAGE, 0) + 50, |b| b[0] ^= 0xff);
        {
            let key = unlock(&header, PW).unwrap();
            let opened = Container::open(&dir, key, &lock).unwrap();
            assert_eq!(opened.health(), SuperblockHealth::Degraded);
            assert_eq!(*opened.read(&id).unwrap(), b"data");
        }
        // Both damaged: fail closed.
        patch(&path, slot_offset(PAGE, 1) + 50, |b| b[0] ^= 0xff);
        {
            let key = unlock(&header, PW).unwrap();
            assert!(matches!(
                Container::open(&dir, key, &lock),
                Err(ContainerError::Damaged(_))
            ));
        }
    }
}

#[test]
fn interrupted_write_keeps_old_state_and_does_not_reuse_nonces() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, PAGES);
        let kept = c.add(&lock, "kept.txt", b"keep-me").unwrap();
        let before = c.written_randoms().len();
        let err = expect_err(c.add_crashing(
            &lock,
            "new.txt",
            7,
            &mut Cursor::new(&b"fresh-x"[..]),
            CrashAt::BeforeSuperblock,
        ));
        assert!(matches!(err, ContainerError::SimulatedCrash));
        assert_eq!(c.list().len(), 1);
        assert_eq!(*c.read(&kept).unwrap(), b"keep-me");
        assert!(c.written_randoms().len() > before);
        assert_unique_randoms(c.written_randoms());

        // Retry on the same object: every new page write must pick a fresh R.
        let new_id = c.add(&lock, "new.txt", b"fresh-x").unwrap();
        assert_unique_randoms(c.written_randoms());
        assert_eq!(*c.read(&new_id).unwrap(), b"fresh-x");
        assert_eq!(*c.read(&kept).unwrap(), b"keep-me");

        let err = expect_err(c.delete_crashing(&lock, &new_id, CrashAt::BeforeSuperblock));
        assert!(matches!(err, ContainerError::SimulatedCrash));
        assert_eq!(c.list().len(), 2);
        assert_eq!(*c.read(&new_id).unwrap(), b"fresh-x");

        let err = expect_err(c.set_thumbnail_crashing(
            &lock,
            &kept,
            b"preview",
            CrashAt::BeforeSuperblock,
        ));
        assert!(matches!(err, ContainerError::SimulatedCrash));
        assert_eq!(c.thumbnail(&kept).unwrap(), None);
        drop(c);

        let key = unlock(&header, PW).unwrap();
        let mut c = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(c.list().len(), 2);
        assert_eq!(*c.read(&kept).unwrap(), b"keep-me");
        assert_eq!(*c.read(&new_id).unwrap(), b"fresh-x");

        // A crash then a fresh open (no retry on the crashed object) also
        // keeps the committed entries.
        let err = expect_err(c.add_crashing(
            &lock,
            "other.txt",
            1,
            &mut Cursor::new(&b"z"[..]),
            CrashAt::BeforeSuperblock,
        ));
        assert!(matches!(err, ContainerError::SimulatedCrash));
        drop(c);
        let key = unlock(&header, PW).unwrap();
        let c = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(c.list().len(), 2);
        assert!(c.list().iter().all(|e| e.name != "other.txt"));
    }
}

#[test]
fn production_create_rejects_weak_kdf() {
    let scratch = Scratch::new();
    let cheap = crate::KdfParams {
        mem_kib: 64,
        iterations: 1,
        parallelism: 1,
    };
    let err = expect_err(Container::create(
        &scratch.vault(),
        PW,
        Algorithm::XChaCha20Poly1305,
        cheap,
        PAGE,
        PAGES,
    ));
    assert!(matches!(err, ContainerError::Vault(VaultError::WeakKdf)));
}

#[test]
fn superblock_copied_to_the_other_slot_fails_its_location_aad() {
    // Each slot's AAD includes its location, so byte-copying one envelope
    // over the other does not authenticate. We open the remaining slot as
    // Degraded (same as a torn or tampered slot).
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::XChaCha20Poly1305, PAGES);
    c.add(&lock, "gone.txt", b"secret").unwrap();
    drop(c);
    let path = pxc(&dir);
    let old = read_abs(&path, slot_offset(PAGE, 0), PAGE);
    write_abs(&path, slot_offset(PAGE, 1), &old);
    let key = unlock(&header, PW).unwrap();
    let opened = Container::open(&dir, key, &lock).unwrap();
    assert_eq!(opened.health(), SuperblockHealth::Degraded);
    assert!(opened.list().is_empty());
}

#[test]
fn whole_container_rollback_is_not_detected() {
    // Documented limitation: replacing vault.pxc with an older copy of the
    // whole file cannot be distinguished from the current file. Generation
    // numbers only compare the two slots inside one file.
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::XChaCha20Poly1305, PAGES);
    let snapshot = fs::read(pxc(&dir)).unwrap();
    c.add(&lock, "gone.txt", b"secret").unwrap();
    drop(c);
    fs::write(pxc(&dir), snapshot).unwrap();
    let key = unlock(&header, PW).unwrap();
    let opened = Container::open(&dir, key, &lock).unwrap();
    assert_eq!(opened.health(), SuperblockHealth::Clean);
    assert!(opened.list().is_empty());
}

#[test]
fn superblock_only_rollback_is_not_detected() {
    // Documented limitation (F1): replacing only the newest superblock slot
    // with that slot's previous authentic page (just one saved page) yields
    // an exact earlier committed pair (gen N-2 + gen N-1, whose pages remain
    // pinned), which is internally indistinguishable from a one-commit
    // whole-container rollback and opens Clean with the older listing.
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::XChaCha20Poly1305, PAGES);
    // gen 2 lands in slot 1 (slot 0 = gen 1, slot 1 = gen 2).
    let keep_id = c.add(&lock, "keep.txt", b"stay").unwrap();
    let path = pxc(&dir);
    let saved_slot0 = read_abs(&path, slot_offset(PAGE, 0), PAGE);
    // gen 3 lands in slot 0 (slot 0 = gen 3, slot 1 = gen 2; gen 2's pages are pinned).
    c.add(&lock, "gone.txt", b"reverted").unwrap();
    drop(c);

    // Restore only slot 0 to its previous authentic page (gen 1).
    write_abs(&path, slot_offset(PAGE, 0), &saved_slot0);

    let key = unlock(&header, PW).unwrap();
    let opened = Container::open(&dir, key, &lock).unwrap();
    assert_eq!(opened.health(), SuperblockHealth::Clean);
    let names: Vec<String> = opened.list().into_iter().map(|e| e.name).collect();
    assert_eq!(names, vec!["keep.txt"]);
    assert_eq!(*opened.read(&keep_id).unwrap(), b"stay");
}

#[test]
fn equal_generation_roots_must_match() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    c.test_overwrite_super_slot(1, 1, 99).unwrap();
    drop(c);
    let key = unlock(&header, PW).unwrap();
    let err = expect_err(Container::open(&dir, key, &lock));
    assert!(
        matches!(err, ContainerError::Damaged(why) if why.contains("do not match")),
        "{err}"
    );
}

#[test]
fn identical_non_initial_same_generation_is_rejected() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    c.add(&lock, "kept.bin", b"hello").unwrap();
    assert_eq!(c.generation(), 2);
    // Both slots now claim generation 2 with the same (non-empty) root.
    // That is not the initial create state.
    c.test_overwrite_super_slot(0, 2, 1).unwrap();
    drop(c);
    let key = unlock(&header, PW).unwrap();
    let err = expect_err(Container::open(&dir, key, &lock));
    assert!(
        matches!(err, ContainerError::Damaged(why) if why.contains("same generation")),
        "{err}"
    );
}

#[test]
fn degraded_container_refuses_all_mutations() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, 32);
    let id = c.add(&lock, "only.txt", b"data").unwrap();
    drop(c);
    patch(&pxc(&dir), slot_offset(PAGE, 0) + 50, |b| b[0] ^= 0xff);
    let key = unlock(&header, PW).unwrap();
    let mut opened = Container::open(&dir, key, &lock).unwrap();
    assert_eq!(opened.health(), SuperblockHealth::Degraded);
    assert_eq!(*opened.read(&id).unwrap(), b"data");

    assert!(matches!(
        opened.add(&lock, "nope.bin", b"x"),
        Err(ContainerError::UncertainState)
    ));
    assert!(matches!(
        opened.delete(&lock, &id),
        Err(ContainerError::UncertainState)
    ));
    assert!(matches!(
        expect_err(opened.rename(&lock, &id, "b.txt")),
        ContainerError::UncertainState
    ));
    assert!(matches!(
        expect_err(opened.copy(&lock, &id, "c.txt")),
        ContainerError::UncertainState
    ));
    assert!(matches!(
        expect_err(opened.change_password(&lock, PW, b"newpass1", None)),
        ContainerError::UncertainState
    ));
    assert!(matches!(
        expect_err(opened.mkdir(&lock, "Album")),
        ContainerError::UncertainState
    ));
    assert!(matches!(
        expect_err(opened.update_tags(&lock, |tags| tags.add(&[id], "beach"))),
        ContainerError::UncertainState
    ));
    assert!(matches!(
        opened.grow(&lock),
        Err(ContainerError::UncertainState)
    ));
    assert!(matches!(
        opened.try_set_thumbnails(&lock, &[(id, b"thumb".to_vec())]),
        Err(ContainerError::UncertainState)
    ));
    assert!(matches!(
        expect_err(opened.compact_to(&lock, 16)),
        ContainerError::UncertainState
    ));
    assert_eq!(opened.page_count(), 32);
    assert_eq!(opened.meta(&id).unwrap().0, "only.txt");
    assert_eq!(opened.thumbnail(&id).unwrap(), None);
    assert_eq!(*opened.read(&id).unwrap(), b"data");
}

#[test]
fn create_cancel_leaves_no_valid_vault() {
    let scratch = Scratch::new();
    let empty = scratch.0.join("empty");
    fs::create_dir(&empty).unwrap();
    let seen = std::sync::atomic::AtomicU32::new(0);
    let err = expect_err(Container::create_with_for_tests(
        &empty,
        PW,
        Algorithm::DEFAULT,
        PAGE,
        12,
        &mut |done, _| {
            seen.store(done, Ordering::SeqCst);
        },
        &|| seen.load(Ordering::SeqCst) >= 2,
    ));
    assert!(matches!(err, ContainerError::Cancelled), "{err}");
    assert!(!empty.join(HEADER_FILE).exists());
    assert!(!empty.join(CONTAINER_FILE).exists());
    let leftovers: Vec<_> = fs::read_dir(&empty)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(
        leftovers.is_empty(),
        "cancelled create must leave the empty folder empty, got {leftovers:?}"
    );
}

#[test]
fn capacity_preview_reports_reserved_file_not_guessed_usable_bytes() {
    let preview = capacity_preview(DEFAULT_PAGE_SIZE, 64).unwrap();
    assert_eq!(preview.page_size, DEFAULT_PAGE_SIZE);
    assert_eq!(preview.page_count, 64);
    assert_eq!(
        preview.reserved_bytes,
        reserved_file_len(DEFAULT_PAGE_SIZE, 64)
    );
    assert_eq!(
        preview.reserved_bytes,
        u64::from(DEFAULT_PAGE_SIZE) * (64 + 2)
    );
    assert_eq!(
        preview.payload_per_page,
        data_payload_bytes(DEFAULT_PAGE_SIZE)
    );
    assert!(preview.payload_per_page < DEFAULT_PAGE_SIZE);
    assert!(validate_create_params(MIN_PAGE_SIZE - 1, 8).is_err());
    assert!(validate_create_params(MIN_PAGE_SIZE, MIN_PAGE_COUNT - 1).is_err());
}

#[test]
fn torn_newer_root_after_later_commits_keeps_previous_generation() {
    // After two commits the older slot still points at the first file. A
    // torn newer superblock must open that previous generation as Degraded,
    // not lose it because its pages were recycled or dummy-overwritten.
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, PAGES);
        let first = c.add(&lock, "first.txt", b"one").unwrap();
        let second = c.add(&lock, "second.txt", b"two").unwrap();
        assert_eq!(c.generation(), 3);
        drop(c);
        // Create wrote both slots as generation 1; the first add wrote slot
        // 1; the second add wrote slot 0 (the newest root).
        patch(&pxc(&dir), slot_offset(PAGE, 0) + 50, |b| b[0] ^= 0xff);
        let key = unlock(&header, PW).unwrap();
        let mut opened = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(opened.health(), SuperblockHealth::Degraded);
        assert_ne!(opened.health(), SuperblockHealth::Clean);
        let names: Vec<_> = opened.list().iter().map(|e| e.name.clone()).collect();
        assert_eq!(names, vec!["first.txt".to_string()]);
        assert_eq!(*opened.read(&first).unwrap(), b"one");
        assert!(matches!(
            opened.read(&second),
            Err(ContainerError::NotFound)
        ));
        assert!(matches!(
            opened.add(&lock, "nope.txt", b"x"),
            Err(ContainerError::UncertainState)
        ));
    }
}

#[test]
fn repeated_add_delete_thumb_and_crashes_preserve_last_commit() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, PAGES);
        let a = c.add(&lock, "a.txt", b"aaa").unwrap();
        c.set_thumbnail(&lock, &a, b"thumb-a").unwrap();
        let b = c.add(&lock, "b.txt", b"bbb").unwrap();
        c.delete(&lock, &b).unwrap();
        let err = expect_err(c.add_crashing(
            &lock,
            "c.txt",
            3,
            &mut Cursor::new(&b"ccc"[..]),
            CrashAt::BeforeSuperblock,
        ));
        assert!(matches!(err, ContainerError::SimulatedCrash));
        drop(c);
        let key = unlock(&header, PW).unwrap();
        let mut c = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(c.health(), SuperblockHealth::Clean);
        let names: Vec<_> = c.list().iter().map(|e| e.name.clone()).collect();
        assert_eq!(names, vec!["a.txt".to_string()]);
        assert_eq!(*c.read(&a).unwrap(), b"aaa");
        assert_eq!(
            c.thumbnail(&a).unwrap().as_ref().map(|v| v.as_slice()),
            Some(&b"thumb-a"[..])
        );
        let c_id = c.add(&lock, "c.txt", b"ccc").unwrap();
        let err = expect_err(c.delete_crashing(&lock, &a, CrashAt::BeforeSuperblock));
        assert!(matches!(err, ContainerError::SimulatedCrash));
        drop(c);
        let key = unlock(&header, PW).unwrap();
        let opened = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(opened.health(), SuperblockHealth::Clean);
        let mut names: Vec<_> = opened.list().iter().map(|e| e.name.clone()).collect();
        names.sort();
        assert_eq!(names, vec!["a.txt".to_string(), "c.txt".to_string()]);
        assert_eq!(*opened.read(&a).unwrap(), b"aaa");
        assert_eq!(*opened.read(&c_id).unwrap(), b"ccc");
    }
}

#[test]
fn declared_length_mismatch_does_not_commit() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, PAGES);
        let kept = c.add(&lock, "kept.txt", b"keep-me").unwrap();
        let err = expect_err(c.add_from_reader(
            &lock,
            "short.txt",
            20,
            &mut Cursor::new(&b"too-short"[..]),
        ));
        assert!(matches!(err, ContainerError::Io(_)), "{err}");
        let err = expect_err(c.add_from_reader(
            &lock,
            "long.txt",
            4,
            &mut Cursor::new(&b"too-long-body"[..]),
        ));
        assert!(
            matches!(err, ContainerError::InvalidInput(why) if why.contains("longer")),
            "{err}"
        );
        assert_eq!(c.list().len(), 1);
        assert_eq!(*c.read(&kept).unwrap(), b"keep-me");
        drop(c);
        let key = unlock(&header, PW).unwrap();
        let opened = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(opened.list().len(), 1);
        assert_eq!(*opened.read(&kept).unwrap(), b"keep-me");
        assert!(opened.list().iter().all(|e| e.name == "kept.txt"));
    }
}

#[test]
fn create_cancel_does_not_remove_concurrent_unrelated_files() {
    let scratch = Scratch::new();
    let empty = scratch.0.join("empty");
    fs::create_dir(&empty).unwrap();
    let note = empty.join("notes.txt");
    let stranger = empty.join(HEADER_FILE);
    let seen = std::sync::atomic::AtomicU32::new(0);
    let err = expect_err(Container::create_with_for_tests(
        &empty,
        PW,
        Algorithm::DEFAULT,
        PAGE,
        12,
        &mut |done, _| {
            if done == 1 {
                fs::write(&note, b"keep me").unwrap();
                fs::write(&stranger, b"CONCURRENT").unwrap();
            }
            seen.store(done, Ordering::SeqCst);
        },
        &|| seen.load(Ordering::SeqCst) >= 2,
    ));
    assert!(matches!(err, ContainerError::Cancelled), "{err}");
    assert_eq!(fs::read(&note).unwrap(), b"keep me");
    assert_eq!(fs::read(&stranger).unwrap(), b"CONCURRENT");
    assert!(!empty.join(CONTAINER_FILE).exists());
}

#[test]
fn create_does_not_overwrite_a_header_that_appeared_during_fill() {
    let scratch = Scratch::new();
    let empty = scratch.0.join("empty");
    fs::create_dir(&empty).unwrap();
    let header_path = empty.join(HEADER_FILE);
    let err = expect_err(Container::create_with_for_tests(
        &empty,
        PW,
        Algorithm::DEFAULT,
        PAGE,
        8,
        &mut |done, _| {
            if done == 1 {
                fs::write(&header_path, b"CONCURRENT").unwrap();
            }
        },
        &|| false,
    ));
    assert!(matches!(err, ContainerError::AlreadyExists), "{err}");
    assert_eq!(fs::read(&header_path).unwrap(), b"CONCURRENT");
    assert!(!empty.join(CONTAINER_FILE).exists());
}

#[test]
fn header_rejects_huge_or_tiny_capacity_before_open() {
    let scratch = Scratch::new();
    let (header, _key, _lock, _c) =
        create_at(&scratch.vault(), Algorithm::XChaCha20Poly1305, PAGES);
    let original = header.to_bytes();
    let mut huge_count = original.clone();
    huge_count[30..34].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        Header::from_bytes(&huge_count),
        Err(VaultError::BadHeader)
    ));
    let mut huge_size = original.clone();
    huge_size[26..30].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        Header::from_bytes(&huge_size),
        Err(VaultError::BadHeader)
    ));
    let mut tiny_count = original;
    tiny_count[30..34].copy_from_slice(&4u32.to_le_bytes());
    assert!(matches!(
        Header::from_bytes(&tiny_count),
        Err(VaultError::BadHeader)
    ));
}

#[test]
fn rename_is_index_only_and_refuses_duplicates_both_algorithms() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (_header, _key, lock, mut c) = create_at(&dir, alg, PAGES);
        let a = c.add(&lock, "pics/a.txt", b"aaa").unwrap();
        let b = c.add(&lock, "b.txt", b"bbb").unwrap();
        let pages_before = c.test_data_page_indexes(&a);
        c.rename(&lock, &a, "album/a.txt").unwrap();
        assert_eq!(c.meta(&a).unwrap().0, "album/a.txt");
        assert_eq!(*c.read(&a).unwrap(), b"aaa");
        assert_eq!(c.test_data_page_indexes(&a), pages_before);
        assert_eq!(c.meta(&b).unwrap().0, "b.txt");
        // Same name is a no-op (no generation bump needed).
        let generation = c.generation();
        c.rename(&lock, &a, "album/a.txt").unwrap();
        assert_eq!(c.generation(), generation);
        let err = expect_err(c.rename(&lock, &a, "b.txt"));
        assert!(
            matches!(err, ContainerError::NameTaken(ref n) if n == "b.txt"),
            "{err}"
        );
        assert_eq!(c.meta(&a).unwrap().0, "album/a.txt");
        let err = expect_err(c.rename(&lock, &a, "../x"));
        assert!(matches!(err, ContainerError::InvalidInput(_)), "{err}");
        // Path-prefix batch move (implicit folder).
        c.rename_entries(&lock, &[(a, "trip/a.txt".into())])
            .unwrap();
        assert_eq!(c.meta(&a).unwrap().0, "trip/a.txt");
        drop(c);
        let header = store::read_header(&dir).unwrap();
        let key = unlock(&header, PW).unwrap();
        let c = Container::open(&dir, key, &lock).unwrap();
        let names: Vec<_> = c.list().into_iter().map(|e| e.name).collect();
        assert!(names.contains(&"trip/a.txt".into()), "{names:?}");
        assert!(names.contains(&"b.txt".into()), "{names:?}");
    }
}

#[test]
fn rename_crash_before_superblock_rolls_back() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let a = c.add(&lock, "old.txt", b"data").unwrap();
    let err = expect_err(c.rename_crashing(&lock, &a, "new.txt", CrashAt::BeforeSuperblock));
    assert!(matches!(err, ContainerError::SimulatedCrash), "{err}");
    drop(c);
    let key = unlock(&header, PW).unwrap();
    let c = Container::open(&dir, key, &lock).unwrap();
    assert_eq!(c.meta(&a).unwrap().0, "old.txt");
    assert_eq!(*c.read(&a).unwrap(), b"data");
    assert!(c.list().iter().all(|e| e.name != "new.txt"));
}

#[test]
fn copy_reencrypts_into_new_pages_and_survives_source_delete() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (_header, _key, lock, mut c) = create_at(&dir, alg, PAGES);
        let body = vec![9u8; 2000];
        let src = c.add(&lock, "src.bin", &body).unwrap();
        let thumb = b"\xFFthumb-bytes-for-copy-test............";
        c.set_thumbnail(&lock, &src, thumb).unwrap();
        let src_pages = c.test_data_page_indexes(&src);
        let before = c.written_randoms().len();
        let copy = c.copy(&lock, &src, "copy.bin").unwrap();
        assert_ne!(copy, src);
        assert_eq!(
            c.meta(&copy).unwrap(),
            ("copy.bin".into(), body.len() as u64)
        );
        assert_eq!(*c.read(&copy).unwrap(), body);
        assert_eq!(
            c.thumbnail(&copy).unwrap().as_ref().map(|v| v.as_slice()),
            Some(thumb.as_slice())
        );
        let copy_pages = c.test_data_page_indexes(&copy);
        assert!(!copy_pages.is_empty());
        for p in &copy_pages {
            assert!(
                !src_pages.contains(p),
                "copy shared a data page with the source"
            );
        }
        // Fresh R on every new page (data + thumbnail + new index).
        assert_unique_randoms(c.written_randoms());
        assert!(c.written_randoms().len() > before);
        let err = expect_err(c.copy(&lock, &src, "copy.bin"));
        assert!(
            matches!(err, ContainerError::NameTaken(ref n) if n == "copy.bin"),
            "{err}"
        );
        // Deleting the source must not free the copy's pages.
        c.delete(&lock, &src).unwrap();
        assert!(c.meta(&src).is_err());
        assert_eq!(*c.read(&copy).unwrap(), body);
        assert_eq!(
            c.thumbnail(&copy).unwrap().as_ref().map(|v| v.as_slice()),
            Some(thumb.as_slice())
        );
        drop(c);
        let header = store::read_header(&dir).unwrap();
        let key = unlock(&header, PW).unwrap();
        let c = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(*c.read(&copy).unwrap(), body);
        assert_eq!(c.list().len(), 1);
    }
}

#[test]
fn copy_crash_before_superblock_leaves_source_and_does_not_reuse_nonces() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let src = c.add(&lock, "src.txt", b"hello").unwrap();
    let err = expect_err(c.copy_crashing(&lock, &src, "copy.txt", CrashAt::BeforeSuperblock));
    assert!(matches!(err, ContainerError::SimulatedCrash), "{err}");
    assert_unique_randoms(c.written_randoms());
    drop(c);
    let key = unlock(&header, PW).unwrap();
    let c = Container::open(&dir, key, &lock).unwrap();
    assert_eq!(c.list().len(), 1);
    assert_eq!(c.meta(&src).unwrap().0, "src.txt");
    assert_eq!(*c.read(&src).unwrap(), b"hello");
    assert!(c.list().iter().all(|e| e.name != "copy.txt"));
}

#[test]
fn copy_into_a_full_container_is_refused() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, 8);
    assert!(!c.auto_grow());
    let room = data_payload_bytes(PAGE) as usize;
    let src = c.add(&lock, "big.bin", &vec![1u8; room * 5]).unwrap();
    let err = expect_err(c.copy(&lock, &src, "copy.bin"));
    assert!(matches!(err, ContainerError::NeedsGrowth(_)), "{err}");
    assert_eq!(c.list().len(), 1);
    assert_eq!(c.meta(&src).unwrap().0, "big.bin");
}

#[test]
fn replace_conflict_is_one_commit() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let src = c.add(&lock, "src.txt", b"new").unwrap();
    let dest = c.add(&lock, "dest.txt", b"old").unwrap();
    c.apply_changes(
        &lock,
        ContainerChanges {
            copies: vec![(src, "dest.txt".into())],
            deletes: vec![dest],
            ..ContainerChanges::default()
        },
    )
    .unwrap();
    assert!(c.meta(&dest).is_err());
    assert_eq!(c.meta(&src).unwrap().0, "src.txt");
    let copy_id = c.id_by_name("dest.txt").unwrap();
    assert_ne!(copy_id, dest);
    assert_eq!(*c.read(&copy_id).unwrap(), b"new");
    drop(c);
    let key = unlock(&header, PW).unwrap();
    let c = Container::open(&dir, key, &lock).unwrap();
    assert_eq!(*c.read(&c.id_by_name("dest.txt").unwrap()).unwrap(), b"new");
    assert_eq!(*c.read(&src).unwrap(), b"new");
}

#[test]
fn replace_crash_before_superblock_rolls_back() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let src = c.add(&lock, "src.txt", b"new").unwrap();
    let dest = c.add(&lock, "dest.txt", b"old").unwrap();
    let err = expect_err(c.apply_changes_crashing(
        &lock,
        ContainerChanges {
            copies: vec![(src, "dest.txt".into())],
            deletes: vec![dest],
            ..ContainerChanges::default()
        },
        CrashAt::BeforeSuperblock,
    ));
    assert!(matches!(err, ContainerError::SimulatedCrash), "{err}");
    drop(c);
    let key = unlock(&header, PW).unwrap();
    let c = Container::open(&dir, key, &lock).unwrap();
    assert_eq!(*c.read(&src).unwrap(), b"new");
    assert_eq!(*c.read(&dest).unwrap(), b"old");
    assert_eq!(c.list().len(), 2);
}

#[test]
fn change_password_requires_old_password_and_lock() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let id = c.add(&lock, "a.txt", b"xyz").unwrap();
    let err = expect_err(c.change_password(&lock, b"wrongpass", b"newpass1", None));
    assert!(
        matches!(
            err,
            ContainerError::Vault(VaultError::WrongPasswordOrCorrupted)
        ),
        "{err}"
    );
    let other_dir = scratch.0.join("other");
    fs::create_dir_all(&other_dir).unwrap();
    let other_lock = store::VaultLock::try_exclusive(&other_dir)
        .unwrap()
        .unwrap();
    let err = expect_err(c.change_password(&other_lock, PW, b"newpass1", None));
    assert!(matches!(err, ContainerError::WrongLock), "{err}");
    let new_header = c.change_password(&lock, PW, b"newpass1", None).unwrap();
    assert_eq!(new_header.format_version(), vault::HEADER_VERSION);
    assert_eq!(*c.read(&id).unwrap(), b"xyz");
    drop(c);
    assert!(unlock(&new_header, PW).is_err());
    let key = unlock(&new_header, b"newpass1").unwrap();
    let c = Container::open(&dir, key, &lock).unwrap();
    assert_eq!(*c.read(&id).unwrap(), b"xyz");
}

fn names_of(c: &Container) -> Vec<(String, EntryKind, u64)> {
    let mut v: Vec<_> = c
        .list()
        .into_iter()
        .map(|e| (e.name, e.kind, e.size))
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

fn reopen(dir: &Path, header: &Header, lock: &store::VaultLock) -> Container {
    let key = unlock(header, PW).unwrap();
    Container::open(dir, key, lock).unwrap()
}

#[test]
fn mkdir_creates_an_empty_folder_record() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, PAGES);
        let id = c.mkdir(&lock, "Album").unwrap();
        assert_eq!(c.meta(&id).unwrap(), ("Album".into(), 0));
        assert_eq!(names_of(&c), vec![("Album".into(), EntryKind::Folder, 0)]);
        // A trailing slash is the same folder. Parents may stay implicit.
        let nested = c.mkdir(&lock, "Album/2024/").unwrap();
        assert_eq!(c.meta(&nested).unwrap(), ("Album/2024".into(), 0));
        drop(c);
        let c = reopen(&dir, &header, &lock);
        assert_eq!(c.index.version, INDEX_VERSION);
        assert_eq!(
            names_of(&c),
            vec![
                ("Album".into(), EntryKind::Folder, 0),
                ("Album/2024".into(), EntryKind::Folder, 0),
            ]
        );
    }
}

#[test]
fn mkdir_refuses_clashes_and_the_reserved_marker() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    c.add(&lock, "notes.txt", b"hi").unwrap();
    c.add(&lock, "Trip/a.jpg", b"img").unwrap();
    assert!(matches!(
        expect_err(c.mkdir(&lock, "notes.txt")),
        ContainerError::NameTaken(_)
    ));
    // The file's parent is already an implicit folder.
    assert!(matches!(
        expect_err(c.mkdir(&lock, "Trip")),
        ContainerError::NameTaken(_)
    ));
    assert!(matches!(
        expect_err(c.mkdir(&lock, "notes.txt/sub")),
        ContainerError::NameTaken(_)
    ));
    assert!(matches!(
        expect_err(c.mkdir(&lock, "")),
        ContainerError::InvalidInput(_)
    ));
    let err = expect_err(c.mkdir(&lock, ".pyxis-folder"));
    assert!(matches!(err, ContainerError::InvalidInput(_)), "{err}");
}

#[test]
fn delete_drops_the_tags_of_the_removed_entry_from_the_stored_index() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let photo = c.add(&lock, "a.jpg", b"img").unwrap();
    let keep = c.add(&lock, "b.jpg", b"img").unwrap();
    c.update_tags(&lock, |tags| tags.add(&[photo], "secret-trip"))
        .unwrap();
    c.update_tags(&lock, |tags| tags.add(&[keep], "kept-tag"))
        .unwrap();
    c.delete(&lock, &photo).unwrap();
    let pages = c.index_pages.clone();
    let blob = c.pages().index_blob(&pages).unwrap();
    let has = |needle: &[u8]| blob.windows(needle.len()).any(|w| w == needle);
    assert!(
        !has(b"secret-trip"),
        "a deleted entry's tags stayed in the stored index"
    );
    assert!(has(b"kept-tag"));
}

#[test]
fn delete_tree_removes_the_folder_and_its_descendants() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let folder = c.mkdir(&lock, "Trip").unwrap();
    c.mkdir(&lock, "Trip/sub").unwrap();
    let photo = c.add(&lock, "Trip/a.jpg", b"img").unwrap();
    c.add(&lock, "keep.txt", b"ok").unwrap();
    c.update_tags(&lock, |tags| tags.add(&[photo], "beach"))
        .unwrap();
    assert_eq!(c.delete_tree(&lock, "Trip").unwrap(), 3);
    assert!(c.meta(&folder).is_err());
    assert!(c.meta(&photo).is_err());
    assert!(c.tags().get(&photo).is_empty());
    assert_eq!(names_of(&c), vec![("keep.txt".into(), EntryKind::File, 2)]);
    drop(c);
    let c = reopen(&dir, &header, &lock);
    assert_eq!(names_of(&c), vec![("keep.txt".into(), EntryKind::File, 2)]);
}

#[test]
fn rename_and_move_folder_rewrites_children_in_one_commit() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let folder = c.mkdir(&lock, "Trip").unwrap();
    c.mkdir(&lock, "Trip/sub").unwrap();
    let photo = c.add(&lock, "Trip/sub/a.jpg", b"img").unwrap();
    c.update_tags(&lock, |tags| tags.add(&[photo], "beach"))
        .unwrap();
    c.rename(&lock, &folder, "Holiday").unwrap();
    assert_eq!(c.meta(&folder).unwrap(), ("Holiday".into(), 0));
    assert_eq!(c.meta(&photo).unwrap(), ("Holiday/sub/a.jpg".into(), 3));
    assert_eq!(c.tags().get(&photo), &["beach".to_string()]);
    assert_eq!(
        names_of(&c),
        vec![
            ("Holiday".into(), EntryKind::Folder, 0),
            ("Holiday/sub".into(), EntryKind::Folder, 0),
            ("Holiday/sub/a.jpg".into(), EntryKind::File, 3),
        ]
    );
    // Move the whole tree under a new parent folder.
    let dest = c.mkdir(&lock, "Archive").unwrap();
    c.rename(&lock, &folder, "Archive/Holiday").unwrap();
    assert_eq!(
        c.meta(&photo).unwrap(),
        ("Archive/Holiday/sub/a.jpg".into(), 3)
    );
    assert_eq!(c.tags().get(&photo), &["beach".to_string()]);
    drop(c);
    let c = reopen(&dir, &header, &lock);
    assert_eq!(c.meta(&dest).unwrap(), ("Archive".into(), 0));
    assert_eq!(c.meta(&folder).unwrap(), ("Archive/Holiday".into(), 0));
    assert_eq!(
        c.meta(&photo).unwrap(),
        ("Archive/Holiday/sub/a.jpg".into(), 3)
    );
}

#[test]
fn copy_folder_reencrypts_children_and_carries_tags() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let folder = c.mkdir(&lock, "Trip").unwrap();
    let photo = c.add(&lock, "Trip/a.jpg", b"img").unwrap();
    c.update_tags(&lock, |tags| tags.add(&[photo], "beach"))
        .unwrap();
    let copied = c.copy(&lock, &folder, "Holiday").unwrap();
    assert_ne!(copied, folder);
    assert_eq!(c.meta(&copied).unwrap(), ("Holiday".into(), 0));
    assert_eq!(c.meta(&folder).unwrap(), ("Trip".into(), 0));
    assert_eq!(*c.read(&photo).unwrap(), b"img");
    let holiday_photo = c
        .list()
        .into_iter()
        .find(|e| e.name == "Holiday/a.jpg")
        .expect("copied child");
    assert_ne!(holiday_photo.id, photo);
    assert_eq!(*c.read(&holiday_photo.id).unwrap(), b"img");
    assert_eq!(c.tags().get(&photo), &["beach".to_string()]);
    assert_eq!(c.tags().get(&holiday_photo.id), &["beach".to_string()]);
    // Deleting the source must leave the copy readable.
    c.delete_tree(&lock, "Trip").unwrap();
    drop(c);
    let c = reopen(&dir, &header, &lock);
    let holiday_photo = c
        .list()
        .into_iter()
        .find(|e| e.name == "Holiday/a.jpg")
        .unwrap();
    assert_eq!(*c.read(&holiday_photo.id).unwrap(), b"img");
    assert_eq!(c.tags().get(&holiday_photo.id), &["beach".to_string()]);
}

#[test]
fn tags_add_remove_filter_and_follow_rename() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let a = c.add(&lock, "a.jpg", b"a").unwrap();
    let b = c.add(&lock, "b.jpg", b"b").unwrap();
    c.update_tags(&lock, |tags| {
        tags.add(&[a, b], "Beach")?;
        tags.add(&[a], "family")?;
        Ok(())
    })
    .unwrap();
    assert_eq!(
        c.tags().get(&a),
        &["Beach".to_string(), "family".to_string()]
    );
    assert_eq!(c.tags().ids_with("beach"), [a, b].into_iter().collect());
    c.update_tags(&lock, |tags| tags.remove(&[b], "beach"))
        .unwrap();
    assert!(c.tags().get(&b).is_empty());
    c.update_tags(&lock, |tags| tags.rename("family", "Family"))
        .unwrap();
    assert_eq!(
        c.tags().get(&a),
        &["Beach".to_string(), "Family".to_string()]
    );
    // Rename the file: the id (and therefore its tags) stay.
    c.rename(&lock, &a, "moved.jpg").unwrap();
    assert_eq!(
        c.tags().get(&a),
        &["Beach".to_string(), "Family".to_string()]
    );
    drop(c);
    let mut c = reopen(&dir, &header, &lock);
    assert_eq!(
        c.tags().get(&a),
        &["Beach".to_string(), "Family".to_string()]
    );
    c.update_tags(&lock, |tags| tags.delete("Beach")).unwrap();
    assert_eq!(c.tags().get(&a), &["Family".to_string()]);
    // A no-op edit must not write a new generation.
    let before = c.generation;
    c.update_tags(&lock, |_| Ok(())).unwrap();
    assert_eq!(c.generation, before);
}

#[test]
fn mkdir_crash_before_superblock_rolls_back() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let err = expect_err(c.mkdir_crashing(&lock, "Album", CrashAt::BeforeSuperblock));
    assert!(matches!(err, ContainerError::SimulatedCrash), "{err}");
    assert!(c.list().is_empty());
    drop(c);
    let c = reopen(&dir, &header, &lock);
    assert!(c.list().is_empty());
}

#[test]
fn tag_crash_before_superblock_rolls_back() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let id = c.add(&lock, "a.jpg", b"a").unwrap();
    let err = expect_err(c.update_tags_crashing(
        &lock,
        |tags| tags.add(&[id], "beach"),
        CrashAt::BeforeSuperblock,
    ));
    assert!(matches!(err, ContainerError::SimulatedCrash), "{err}");
    assert!(c.tags().get(&id).is_empty());
    drop(c);
    let c = reopen(&dir, &header, &lock);
    assert!(c.tags().get(&id).is_empty());
}

#[test]
fn old_index_version_opens_and_upgrades_on_next_commit() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let id = c.add(&lock, "a.jpg", b"img").unwrap();
    c.rewrite_as_old_version_for_test(&lock, INDEX_VERSION_V1)
        .unwrap();
    assert_eq!(c.index.version, INDEX_VERSION_V1);
    drop(c);
    // Opening a v1 index must not write; the vault stays v1 until a real commit.
    let c = reopen(&dir, &header, &lock);
    assert_eq!(c.index.version, INDEX_VERSION_V1);
    assert_eq!(*c.read(&id).unwrap(), b"img");
    assert!(c.tags().all().is_empty());
    drop(c);
    let mut c = reopen(&dir, &header, &lock);
    c.mkdir(&lock, "Album").unwrap();
    assert_eq!(c.index.version, INDEX_VERSION);
    drop(c);
    let mut c = reopen(&dir, &header, &lock);
    assert_eq!(c.index.version, INDEX_VERSION);
    assert_eq!(
        names_of(&c),
        vec![
            ("Album".into(), EntryKind::Folder, 0),
            ("a.jpg".into(), EntryKind::File, 3),
        ]
    );
    // A tag commit against a fresh v1 (rewrite again) also upgrades.
    c.rewrite_as_old_version_for_test(&lock, INDEX_VERSION_V1)
        .unwrap();
    assert_eq!(c.index.version, INDEX_VERSION_V1);
    c.update_tags(&lock, |tags| tags.add(&[id], "beach"))
        .unwrap();
    assert_eq!(c.index.version, INDEX_VERSION);
    assert_eq!(c.tags().get(&id), &["beach".to_string()]);
}

#[test]
fn version_2_index_with_tags_opens_and_upgrades_on_next_commit() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let id = c.add(&lock, "a.jpg", b"img").unwrap();
    c.update_tags(&lock, |tags| tags.add(&[id], "beach"))
        .unwrap();
    c.rewrite_as_old_version_for_test(&lock, INDEX_VERSION_V2)
        .unwrap();
    drop(c);
    let mut c = reopen(&dir, &header, &lock);
    assert_eq!(c.index.version, INDEX_VERSION_V2);
    assert_eq!(c.tags().get(&id), &["beach".to_string()]);
    c.mkdir(&lock, "Album").unwrap();
    drop(c);
    let c = reopen(&dir, &header, &lock);
    assert_eq!(c.index.version, INDEX_VERSION);
    assert_eq!(c.tags().get(&id), &["beach".to_string()]);
    assert_eq!(*c.read(&id).unwrap(), b"img");
}

/// A version-3 index blob like `encode_index` makes, plus extra TLV fields
/// in every entry record and extra sections after the tags table.
fn v3_blob_with_extras(
    c: &Container,
    entry_extra: Option<(u16, &[u8])>,
    section_extra: Option<(u16, &[u8])>,
) -> Vec<u8> {
    let tlv = |out: &mut Vec<u8>, kind: u16, value: &[u8]| {
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
        out.extend_from_slice(value);
    };
    let mut body = Vec::new();
    body.extend_from_slice(INDEX_MAGIC);
    body.push(INDEX_VERSION);
    body.extend_from_slice(&c.params.vault_id);
    body.extend_from_slice(&c.generation.to_le_bytes());
    body.extend_from_slice(&(c.index.entries.len() as u32).to_le_bytes());
    for e in &c.index.entries {
        let mut rec = Vec::new();
        encode_entry_fixed(e, PageLists::Pages, &mut rec).unwrap();
        if let Some((k, v)) = entry_extra {
            tlv(&mut rec, k, v);
        }
        body.extend_from_slice(&(rec.len() as u32).to_le_bytes());
        body.extend_from_slice(&rec);
    }
    if let Some((k, v)) = section_extra {
        tlv(&mut body, k, v);
    }
    tlv(
        &mut body,
        INDEX_SECTION_TAGS,
        &c.index.tags.encode_plain().unwrap(),
    );
    body
}

#[test]
fn files_of_several_batches_come_back_and_leave_nothing_in_the_padding() {
    let room = data_room(PAGE);
    let batch = batch_pages(PAGE);
    for alg in algs() {
        let scratch = Scratch::new();
        let (_header, _key, lock, mut c) = create_at(&scratch.vault(), alg, 256);
        for pages in [1, 2, batch, batch + 1, 2 * batch + 3] {
            // The last page is nearly empty.
            let mut data = vec![0u8; (pages - 1) * room + 5];
            OsRng.fill_bytes(&mut data);
            c.written_r.clear();
            let id = c.add(&lock, &format!("{pages}.bin"), &data).unwrap();
            assert_unique_randoms(&c.written_r);

            let mut exported = Vec::new();
            assert_eq!(c.export(&id, &mut exported).unwrap(), data.len() as u64);
            assert_eq!(exported, data);
            let entry = c.index.entries.iter().find(|e| e.id == id).unwrap();
            let numbers: HashSet<_> = entry.pages.iter().map(|p| p.index).collect();
            assert_eq!(numbers.len(), pages);
            let last = entry.pages.last().unwrap();
            let envelope = c.disk.read_page(PAGE, last, Ahead::NOTHING).unwrap();
            let (loc, instance) = (last.index, &last.instance);
            let plain = open_page(&c.key, &c.params, KIND_DATA, loc, instance, &envelope);
            let plain = plain.unwrap();
            assert!(plain[DATA_PAGE_HEAD_LEN + 5..].iter().all(|&b| b == 0));
        }
    }
}

#[test]
fn export_stops_at_a_damaged_page_of_a_batch() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES * 4);
    let data = vec![7u8; 6 * data_room(PAGE)];
    let id = c.add(&lock, "a.bin", &data).unwrap();
    let entry = c.index.entries.iter().find(|e| e.id == id).unwrap();
    let offset = data_offset(PAGE, entry.pages[3].index);
    patch(&pxc(&dir), offset + 40, |b| b[0] ^= 1);

    let mut exported = Vec::new();
    let err = expect_err(c.export(&id, &mut exported));
    assert!(matches!(err, ContainerError::Damaged(_)), "{err}");
    assert_eq!(exported, data[..3 * data_room(PAGE)]);
}

#[test]
fn index_v3_skips_unknown_fields_and_refuses_unknown_critical_ones() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let id = c.add(&lock, "a.jpg", b"img").unwrap();
    c.mkdir(&lock, "Album").unwrap();
    c.update_tags(&lock, |tags| tags.add(&[id], "beach"))
        .unwrap();
    let (params, generation) = (c.params.clone(), c.generation);

    // What we write is exactly the plain layout (no extras).
    let mut ours = c.index.moved(&c.params, c.index.entries.clone()).unwrap();
    ours.stamps_section = None;
    let ours = encode_index(&params, generation, &ours).unwrap();
    assert_eq!(*ours, v3_blob_with_extras(&c, None, None));

    // Unknown optional fields and sections (from a newer Pyxis) are skipped.
    let blob = v3_blob_with_extras(&c, Some((0x0042, b"future")), Some((0x0077, b"x")));
    let decoded = decode_index(&params, generation, &[], &blob).unwrap();
    assert_eq!(decoded.entries.len(), 2);
    for (a, b) in decoded.entries.iter().zip(&c.index.entries) {
        assert_eq!((a.id, &a.name, a.size), (b.id, &b.name, b.size));
    }
    assert_eq!(decoded.tags.get(&id), &["beach".to_string()]);

    // Unknown critical ones are refused as "newer version", not "damaged".
    for (entry, section) in [
        (Some((0x8042, &b"must"[..])), None),
        (None, Some((0x8077, &b"must"[..]))),
    ] {
        let blob = v3_blob_with_extras(&c, entry, section);
        assert!(matches!(
            decode_index(&params, generation, &[], &blob),
            Err(ContainerError::UnsupportedFormat("index"))
        ));
    }

    // A newer index version is also "newer", an unknown older one damaged.
    let mut blob = ours.clone();
    blob[4] = INDEX_VERSION + 1;
    assert!(matches!(
        decode_index(&params, generation, &[], &blob),
        Err(ContainerError::UnsupportedFormat("index"))
    ));
    blob[4] = 0;
    assert!(matches!(
        decode_index(&params, generation, &[], &blob),
        Err(ContainerError::Damaged(_))
    ));

    // A record length that runs past the end is caught.
    let mut blob = ours;
    let rec_len_at = 4 + 1 + 16 + 8 + 4;
    blob[rec_len_at..rec_len_at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        decode_index(&params, generation, &[], &blob),
        Err(ContainerError::Damaged(_))
    ));
}

#[test]
fn a_newer_superblock_version_is_refused_as_newer_not_damaged() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, key, lock, c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let params = c.params.clone();
    drop(c);
    // Re-seal slot 0 with a higher superblock version (genuine, keyed).
    let off = slot_offset(PAGE, 0);
    let env = read_abs(&pxc(&dir), off, PAGE);
    let mut plain = open_page(&key, &params, KIND_SUPER, 0, &[0u8; 16], &env).unwrap();
    plain[4] = SUPER_VERSION + 1;
    let sealed = seal_page(&key, &params, KIND_SUPER, 0, &[0u8; 16], &plain, &mut None).unwrap();
    write_abs(&pxc(&dir), off, &sealed);
    let err = open_fails_with(&dir, key, &lock);
    assert!(
        matches!(err, ContainerError::UnsupportedFormat("superblock")),
        "{err}"
    );
    assert!(err.to_string().contains("newer version of Pyxis"));
}

fn open_fails_with(dir: &Path, key: vault::VaultKey, lock: &store::VaultLock) -> ContainerError {
    match Container::open(dir, key, lock) {
        Ok(_) => panic!("expected open to fail"),
        Err(e) => e,
    }
}

#[test]
fn capacity_buckets_are_a_quarter_step_ladder() {
    let buckets = capacity_buckets();
    assert_eq!(buckets[0], MIN_PAGE_COUNT);
    assert_eq!(*buckets.last().unwrap(), MAX_PAGE_COUNT);
    // Every power of two from 8 through the cap is present, and each
    // smaller octave also has the 1.25× and 1.5× steps.
    let mut base = MIN_PAGE_COUNT;
    let mut i = 0;
    loop {
        assert_eq!(buckets[i], base, "missing {base}");
        i += 1;
        if base == MAX_PAGE_COUNT {
            break;
        }
        let quarter = base * 5 / 4;
        let half = base * 3 / 2;
        let next = (base * 2).min(MAX_PAGE_COUNT);
        if base < quarter && quarter < next {
            assert_eq!(buckets[i], quarter);
            i += 1;
        }
        if base < half && half < next {
            assert_eq!(buckets[i], half);
            i += 1;
        }
        base = next;
    }
    assert_eq!(i, buckets.len());
    assert_eq!(next_capacity_pages(8, 9).unwrap(), 10);
    assert_eq!(next_capacity_pages(8, 16).unwrap(), 16);
    assert_eq!(next_capacity_pages(10, 11).unwrap(), 12);
    assert_eq!(next_capacity_pages(16, 100).unwrap(), 128);
    // A 128 GiB container (1 MiB pages) grows to 160, not 256.
    assert_eq!(next_capacity_pages(131_072, 131_073).unwrap(), 163_840);
    assert!(matches!(
        next_capacity_pages(MAX_PAGE_COUNT, MAX_PAGE_COUNT),
        Err(ContainerError::Full)
    ));
}

#[test]
fn grow_and_reopen_preserves_entries_and_snaps_to_a_bucket() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        // A non-bucket create size snaps up on the first grow (9 -> 10).
        let (header, _key, lock, mut c) = create_at(&dir, alg, 9);
        let id = c.add(&lock, "kept.txt", b"payload-ok").unwrap();
        assert_eq!(c.page_count(), 9);
        assert_eq!(
            fs::metadata(pxc(&dir)).unwrap().len(),
            expected_file_len(PAGE, 9)
        );
        c.grow(&lock).unwrap();
        assert_eq!(c.page_count(), 10);
        assert_eq!(
            fs::metadata(pxc(&dir)).unwrap().len(),
            expected_file_len(PAGE, 10)
        );
        assert_eq!(*c.read(&id).unwrap(), b"payload-ok");
        // The header keeps the create-time count (wrap AAD).
        assert_eq!(header.container().page_count, 9);
        drop(c);
        let key = unlock(&header, PW).unwrap();
        let mut opened = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(opened.page_count(), 10);
        assert_eq!(opened.params().page_count, 10);
        // Locked reporting (file length) also sees the grown size.
        let len = fs::metadata(pxc(&dir)).unwrap().len();
        assert_eq!(super::reserved_pages_for_len(PAGE, len), 10);
        assert_eq!(*opened.read(&id).unwrap(), b"payload-ok");
        assert_eq!(opened.health(), SuperblockHealth::Clean);
        // Growing to the current size is a no-op.
        opened.grow_to(&lock, 10).unwrap();
        assert_eq!(opened.page_count(), 10);
        let shrink = expect_err(opened.grow_to(&lock, 8));
        assert!(
            matches!(shrink, ContainerError::InvalidInput(_)),
            "{shrink}"
        );
    }
}

#[test]
fn crash_between_extend_and_commit_leaves_old_container_valid() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, 8);
        let id = c.add(&lock, "kept.txt", b"keep-me").unwrap();
        let err = expect_err(c.grow_to_crashing(&lock, 16, CrashAt::BeforeSuperblock));
        assert!(matches!(err, ContainerError::SimulatedCrash));
        // In-memory state stayed at the committed capacity; the file may
        // already be longer (dummy pages were written first).
        assert_eq!(c.page_count(), 8);
        assert_eq!(*c.read(&id).unwrap(), b"keep-me");
        let len = fs::metadata(pxc(&dir)).unwrap().len();
        assert!(
            len >= expected_file_len(PAGE, 16),
            "file was extended first: {len}"
        );
        drop(c);
        let key = unlock(&header, PW).unwrap();
        let mut opened = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(opened.page_count(), 8);
        assert_eq!(*opened.read(&id).unwrap(), b"keep-me");
        assert_eq!(opened.list().len(), 1);
        // A later grow reuses the trailing bytes (overwritten with fresh
        // dummy ciphertext) and publishes 16 pages.
        opened.grow_to(&lock, 16).unwrap();
        assert_eq!(opened.page_count(), 16);
        assert_eq!(
            fs::metadata(pxc(&dir)).unwrap().len(),
            expected_file_len(PAGE, 16)
        );
        assert_eq!(*opened.read(&id).unwrap(), b"keep-me");
        drop(opened);
        let key = unlock(&header, PW).unwrap();
        let opened = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(opened.page_count(), 16);
        assert_eq!(*opened.read(&id).unwrap(), b"keep-me");
    }
}

#[test]
fn tamper_truncated_or_extended_file_is_detected_or_harmless() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, 8);
        let _id = c.add(&lock, "kept.txt", b"keep-me").unwrap();
        c.grow_to(&lock, 16).unwrap();
        drop(c);
        let path = pxc(&dir);
        let live = expected_file_len(PAGE, 16);

        // Truncating below the live reserved size is damaged.
        {
            let file = OpenOptions::new().write(true).open(&path).unwrap();
            file.set_len(live - 1).unwrap();
        }
        let key = unlock(&header, PW).unwrap();
        let err = expect_err(Container::open(&dir, key, &lock));
        assert!(matches!(err, ContainerError::Damaged(_)), "{err}");
        // Restore the truncated tail with arbitrary bytes so we can also
        // try a short-but-not-empty cut, then restore fully for the extend case.
        {
            let file = OpenOptions::new().write(true).open(&path).unwrap();
            file.set_len(expected_file_len(PAGE, 8)).unwrap();
        }
        let key = unlock(&header, PW).unwrap();
        let err = expect_err(Container::open(&dir, key, &lock));
        assert!(matches!(err, ContainerError::Damaged(_)), "{err}");

        // Start from a fresh vault so we can grow, then extend the file
        // with trailing junk (a harmless extra-bytes attack).
        let scratch2 = Scratch::new();
        let dir = scratch2.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, 8);
        let id = c.add(&lock, "kept.txt", b"keep-me").unwrap();
        c.grow_to(&lock, 16).unwrap();
        drop(c);
        let path = pxc(&dir);
        let mut junk = fs::read(&path).unwrap();
        junk.extend_from_slice(&[0x11u8; 4096]);
        fs::write(&path, &junk).unwrap();
        let key = unlock(&header, PW).unwrap();
        let opened = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(opened.page_count(), 16);
        assert_eq!(*opened.read(&id).unwrap(), b"keep-me");
    }
}

#[test]
fn auto_grow_on_add_snaps_to_the_smallest_fitting_bucket() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, 8);
        assert!(!c.auto_grow());
        c.set_auto_grow(true);
        let room = data_payload_bytes(PAGE) as usize;
        // Six full pages plus the first index will fill an 8-page vault;
        // the next add should grow to the smallest bucket that fits (10),
        // not jump to 16.
        let first = vec![9u8; room * 6];
        let id = c.add(&lock, "one.bin", &first).unwrap();
        assert_eq!(c.page_count(), 8);
        let second = vec![1u8; room];
        let id2 = c.add(&lock, "two.bin", &second).unwrap();
        assert_eq!(c.page_count(), 10);
        assert_eq!(
            fs::metadata(pxc(&dir)).unwrap().len(),
            expected_file_len(PAGE, 10)
        );
        assert_eq!(*c.read(&id).unwrap(), first);
        assert_eq!(*c.read(&id2).unwrap(), second);
        drop(c);
        let key = unlock(&header, PW).unwrap();
        let opened = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(opened.page_count(), 10);
        assert_eq!(opened.list().len(), 2);
    }
}

#[test]
fn grow_reports_progress_then_sync_and_still_reopens() {
    use std::sync::{Arc, Mutex};
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, algs()[0], 8);
    let seen: Arc<Mutex<Vec<GrowProgress>>> = Arc::default();
    let sink = seen.clone();
    c.set_grow_progress(Some(Arc::new(move |p| sink.lock().unwrap().push(p))));
    c.grow_to(&lock, 16).unwrap();
    let seen = seen.lock().unwrap().clone();
    let total = 8 * u64::from(PAGE);
    assert_eq!(
        seen.first(),
        Some(&GrowProgress {
            written: 0,
            total,
            syncing: false
        })
    );
    assert_eq!(
        seen.last(),
        Some(&GrowProgress {
            written: total,
            total,
            syncing: true
        })
    );
    assert!(seen.len() >= 3, "updates while writing: {seen:?}");
    assert!(
        seen.windows(2).all(|w| w[0].written <= w[1].written),
        "never goes back"
    );
    assert!(seen.iter().all(|p| p.written <= p.total));
    // No grow, no reports.
    let before = c.page_count();
    c.grow_to(&lock, before).unwrap();
    drop(c);
    let key = unlock(&header, PW).unwrap();
    let opened = Container::open(&dir, key, &lock).unwrap();
    assert_eq!(opened.page_count(), 16);
    assert_eq!(opened.health(), SuperblockHealth::Clean);
}

#[test]
fn large_grow_seals_every_page_in_place_on_several_threads() {
    // Big enough that a batch holds several pages, so several threads seal
    // each batch, and neither the batches nor the threads divide evenly.
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, 8);
        let id = c.add(&lock, "before.bin", b"kept across the grow").unwrap();
        let before = c.written_r.len();
        c.grow_to(&lock, 2048).unwrap();
        assert_eq!(c.page_count(), 2048);
        assert_eq!(
            fs::metadata(pxc(&dir)).unwrap().len(),
            expected_file_len(PAGE, 2048)
        );
        assert_unique_randoms(&c.written_r);
        // The dummy pages were sealed first, in page order: each grown page
        // on disk starts with the R sealed for it, unless the grow's own
        // index was written over it afterwards.
        let dummies = &c.written_r[before..before + (2048 - 8)];
        let index: HashSet<u32> = c.index_pages.iter().map(|p| p.index).collect();
        let bytes = fs::read(pxc(&dir)).unwrap();
        let mut checked = 0;
        for page in 8..2048u32 {
            if index.contains(&page) {
                continue;
            }
            let off = data_offset(PAGE, page) as usize;
            assert_eq!(
                &bytes[off..off + FILE_RANDOM_LEN],
                &dummies[(page - 8) as usize][..],
                "page {page} holds another page's dummy"
            );
            checked += 1;
        }
        assert!(checked >= 2000);
        // The grown space is usable and the old file survives a reopen.
        let room = data_payload_bytes(PAGE) as usize;
        let big = vec![7u8; room * 1500];
        let id2 = c.add(&lock, "after.bin", &big).unwrap();
        drop(c);
        let key = unlock(&header, PW).unwrap();
        let opened = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(opened.page_count(), 2048);
        assert_eq!(opened.health(), SuperblockHealth::Clean);
        assert_eq!(&opened.read(&id).unwrap()[..], b"kept across the grow");
        assert_eq!(*opened.read(&id2).unwrap(), big);
    }
}

#[test]
fn auto_grow_during_add_reports_progress() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, lock, mut c) = create_at(&dir, algs()[0], 8);
    c.set_auto_grow(true);
    let synced = Arc::new(AtomicBool::new(false));
    let flag = synced.clone();
    c.set_grow_progress(Some(Arc::new(move |p| {
        if p.syncing {
            flag.store(true, Ordering::SeqCst);
        }
    })));
    let room = data_payload_bytes(PAGE) as usize;
    c.add(&lock, "one.bin", &vec![9u8; room * 6]).unwrap();
    assert!(!synced.load(Ordering::SeqCst), "no grow yet");
    c.add(&lock, "two.bin", &vec![1u8; room]).unwrap();
    assert!(synced.load(Ordering::SeqCst), "the auto-grow reported");
}

#[test]
fn write_without_auto_grow_returns_a_growth_plan() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, 8);
    assert!(!c.auto_grow());
    let expected = expected_file_len(PAGE, 8);
    let room = data_payload_bytes(PAGE) as usize;
    let first = vec![9u8; room * 6];
    let id = c.add(&lock, "one.bin", &first).unwrap();
    let err = expect_err(c.add(&lock, "two.bin", &vec![1u8; room]));
    let ContainerError::NeedsGrowth(plan) = err else {
        panic!("expected NeedsGrowth, got {err}");
    };
    assert_eq!(plan.current_pages, 8);
    assert_eq!(plan.proposed_pages, 10);
    assert_eq!(plan.page_size, PAGE);
    assert!(plan.extra_bytes > 0);
    // Nothing was written; reserved size and the first file stay intact.
    assert_eq!(fs::metadata(pxc(&dir)).unwrap().len(), expected);
    assert_eq!(c.page_count(), 8);
    assert_eq!(c.list().len(), 1);
    assert_eq!(*c.read(&id).unwrap(), first);
    // After a manual grow to the proposed size, the add fits.
    c.grow_to(&lock, plan.proposed_pages).unwrap();
    assert_eq!(c.page_count(), 10);
    let id2 = c.add(&lock, "two.bin", &vec![1u8; room]).unwrap();
    assert_eq!(*c.read(&id2).unwrap(), vec![1u8; room]);
}

#[test]
fn try_set_thumbnails_batches_in_one_commit_and_skips_existing() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let a = c.add(&lock, "a.jpg", b"photo-a").unwrap();
    let b = c.add(&lock, "b.jpg", b"photo-b").unwrap();
    let d = c.add(&lock, "c.jpg", b"photo-c").unwrap();
    c.set_thumbnail(&lock, &a, b"already-there").unwrap();
    let folder = c.mkdir(&lock, "album").unwrap();
    let before = c.generation();
    let missing = vault::new_entry_id();
    let too_big = vec![7u8; crate::thumbs::THUMB_MAX_IMAGE + 1];
    let written = c
        .try_set_thumbnails(
            &lock,
            &[
                (a, b"should-not-replace".to_vec()),
                (b, b"thumb-b".to_vec()),
                (d, b"thumb-c".to_vec()),
                (folder, b"folder-thumb".to_vec()),
                (missing, b"no-such-entry".to_vec()),
                (d, b"thumb-c-last".to_vec()),
                (b, Vec::new()),
                (d, too_big),
            ],
        )
        .unwrap();
    assert_eq!(written, 2, "only the two files without a thumbnail");
    assert_eq!(c.generation(), before + 1, "one copy-on-write commit");
    assert_eq!(
        c.thumbnail(&a).unwrap().as_ref().map(|v| v.as_slice()),
        Some(&b"already-there"[..])
    );
    assert_eq!(
        c.thumbnail(&b).unwrap().as_ref().map(|v| v.as_slice()),
        Some(&b"thumb-b"[..])
    );
    assert_eq!(
        c.thumbnail(&d).unwrap().as_ref().map(|v| v.as_slice()),
        Some(&b"thumb-c-last"[..])
    );
    assert_eq!(c.thumbnail(&folder).unwrap(), None);
    drop(c);
    let header = store::read_header(&dir).unwrap();
    let key = unlock(&header, PW).unwrap();
    let c = Container::open(&dir, key, &lock).unwrap();
    assert_eq!(
        c.thumbnail(&a).unwrap().as_ref().map(|v| v.as_slice()),
        Some(&b"already-there"[..])
    );
    assert_eq!(
        c.thumbnail(&b).unwrap().as_ref().map(|v| v.as_slice()),
        Some(&b"thumb-b"[..])
    );
    assert_eq!(
        c.thumbnail(&d).unwrap().as_ref().map(|v| v.as_slice()),
        Some(&b"thumb-c-last"[..])
    );
}

#[test]
fn try_set_thumbnails_does_not_grow_when_full() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, 8);
    c.set_auto_grow(false);
    let mut ids = Vec::new();
    loop {
        let name = format!("f{}.bin", ids.len());
        match c.add(&lock, &name, &[ids.len() as u8; 8]) {
            Ok(id) => ids.push(id),
            Err(ContainerError::NeedsGrowth(_)) => break,
            Err(e) => panic!("unexpected error while filling: {e}"),
        }
        if ids.len() > 16 {
            panic!("never became full");
        }
    }
    assert!(!ids.is_empty());
    let pages = c.page_count();
    let before = c.generation();
    let batch: Vec<_> = ids
        .iter()
        .map(|id| (*id, b"preview-bytes".to_vec()))
        .collect();
    let written = c.try_set_thumbnails(&lock, &batch).unwrap();
    assert_eq!(written, 0, "must not store thumbs by growing");
    assert_eq!(c.page_count(), pages);
    assert_eq!(c.generation(), before, "no commit when nothing fits");
    for id in &ids {
        assert_eq!(c.thumbnail(id).unwrap(), None);
    }
    let err = expect_err(c.set_thumbnail(&lock, &ids[0], b"preview-bytes"));
    assert!(matches!(err, ContainerError::NeedsGrowth(_)), "{err}");
    assert_eq!(c.page_count(), pages);
}

#[test]
fn available_disk_bytes_and_pre_grow_disk_space_check() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, _lock, c) = create_at(&dir, Algorithm::XChaCha20Poly1305, 8);

    #[cfg(any(unix, windows))]
    {
        let free = super::available_disk_bytes(&dir);
        assert!(free.is_some(), "free disk space should be detected");
        let avail = free.unwrap();
        assert!(avail > 0, "free disk space should be non-zero");

        // 0 extra bytes always succeeds.
        assert!(super::grow::check_disk_space(&dir, 0).is_ok());

        // 1 extra byte succeeds if there is space.
        assert!(super::grow::check_disk_space(&dir, 1).is_ok());

        // Asking for more than available must refuse with NoDiskSpace. Other
        // tests free some space meanwhile, but never this much.
        let too_much = avail.saturating_add(1 << 40);
        let err = super::grow::check_disk_space(&dir, too_much).unwrap_err();
        assert!(matches!(err, ContainerError::NoDiskSpace), "{err:?}");
        assert!(
            err.to_string()
                .contains("there is not enough free disk space"),
            "{err}"
        );

        // Growth plan includes available disk bytes in description.
        let plan = c.growth_needed_for_files(&[100_000]).unwrap().unwrap();
        assert!(plan.available_bytes.is_some());
        assert!(plan.available_bytes.unwrap() > 0);
        let desc = super::describe_growth(&plan);
        assert!(
            desc.contains("free on this disk"),
            "growth description should mention free disk space: {desc}"
        );
    }
}

#[test]
fn compact_shrinks_to_bucket_and_reopen_keeps_entries_and_tags() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, 32);

        let id_a = c.add(&lock, "a.txt", b"content-a").unwrap();
        let id_b = c.add(&lock, "b.txt", b"content-b").unwrap();
        let id_c = c.add(&lock, "c.txt", b"content-c").unwrap();

        // Set thumbnail on a.txt
        c.try_set_thumbnails(&lock, &[(id_a, b"thumbnail-bytes".to_vec())])
            .unwrap();
        // Set tags on a.txt
        c.update_tags(&lock, |tags| tags.add(&[id_a], "photo"))
            .unwrap();

        // Grow to 64 pages so we have pages at high indices.
        c.grow_to(&lock, 64).unwrap();
        assert_eq!(c.page_count(), 64);

        // Add a temporary file that allocates higher pages, then delete it.
        let id_temp = c.add(&lock, "temp.txt", &[42u8; 4096]).unwrap();
        c.delete(&lock, &id_temp).unwrap();

        // Now compact:
        let plan = c.compaction_plan().unwrap();
        assert!(plan.is_some(), "compaction should be possible");
        let plan = plan.unwrap();
        assert!(plan.proposed_pages < 64);
        assert!(super::capacity_buckets().contains(&plan.proposed_pages));
        assert!(plan.freed_bytes > 0);

        let desc = super::describe_compaction(&plan);
        assert!(desc.contains("less disk space"), "{desc}");

        let outcome = c.compact(&lock).unwrap();
        assert_eq!(outcome, Some(plan.clone()));
        assert_eq!(c.page_count(), plan.proposed_pages);
        assert_eq!(
            fs::metadata(pxc(&dir)).unwrap().len(),
            expected_file_len(PAGE, plan.proposed_pages)
        );

        // Verify data in memory
        assert_eq!(*c.read(&id_a).unwrap(), b"content-a");
        assert_eq!(*c.read(&id_b).unwrap(), b"content-b");
        assert_eq!(*c.read(&id_c).unwrap(), b"content-c");
        assert_eq!(
            c.thumbnail(&id_a).unwrap(),
            Some(Zeroizing::new(b"thumbnail-bytes".to_vec()))
        );
        assert_eq!(c.tags().get(&id_a), &["photo".to_string()]);

        // Reopen from disk and verify everything survived
        drop(c);
        let key = unlock(&header, PW).unwrap();
        let mut opened = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(opened.page_count(), plan.proposed_pages);
        assert_eq!(opened.health(), SuperblockHealth::Clean);
        assert_eq!(*opened.read(&id_a).unwrap(), b"content-a");
        assert_eq!(*opened.read(&id_b).unwrap(), b"content-b");
        assert_eq!(*opened.read(&id_c).unwrap(), b"content-c");
        assert_eq!(
            opened.thumbnail(&id_a).unwrap(),
            Some(Zeroizing::new(b"thumbnail-bytes".to_vec()))
        );
        assert_eq!(opened.tags().get(&id_a), &["photo".to_string()]);

        // Compact again -> already compact
        assert_eq!(opened.compaction_plan().unwrap(), None);
        assert_eq!(opened.compact(&lock).unwrap(), None);
    }
}

#[test]
fn compact_relocates_live_high_pages_and_thumbs_with_fresh_nonces() {
    // Critically exercises the page-relocation loop (`index >= target_pages`)
    // for both data pages and thumbnail pages under both ciphers.
    let payload_unit = data_payload_bytes(PAGE) as usize;
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, 32);

        // Fill low pages (< 32) with removable filler so subsequent adds land >= 32.
        let filler_a = c
            .add(&lock, "filler_a.bin", &vec![0x11u8; payload_unit * 12])
            .unwrap();
        let filler_b = c
            .add(&lock, "filler_b.bin", &vec![0x22u8; payload_unit * 12])
            .unwrap();
        c.grow_to(&lock, 64).unwrap();

        let high_data: Vec<u8> = (0..(payload_unit * 3 + 137))
            .map(|i| ((i * 29 + 7) % 251) as u8)
            .collect();
        let high_thumb = b"\xFF\xD8\xFF\xE0high-page-thumb-payload".to_vec();
        let high_id = c.add(&lock, "high.bin", &high_data).unwrap();
        c.set_thumbnail(&lock, &high_id, &high_thumb).unwrap();
        c.update_tags(&lock, |tags| tags.add(&[high_id], "relocated"))
            .unwrap();

        // Free the low pages, then do one small commit so the deleted filler
        // pages are no longer pinned by the previous generation's superblock.
        c.delete(&lock, &filler_a).unwrap();
        c.delete(&lock, &filler_b).unwrap();

        let plan = c.compaction_plan().unwrap().expect("must be compactable");
        assert!(plan.proposed_pages < 64);
        assert!(
            c.data_pages(&high_id)
                .iter()
                .any(|&p| p >= plan.proposed_pages),
            "expected live pages >= {} to force relocation, got {:?}",
            plan.proposed_pages,
            c.data_pages(&high_id)
        );

        c.compact(&lock).unwrap().expect("compaction ran");
        assert_eq!(c.page_count(), plan.proposed_pages);
        assert!(
            c.data_pages(&high_id)
                .iter()
                .all(|&p| p < plan.proposed_pages)
        );
        assert_unique_randoms(c.written_randoms());

        // Reopen and verify all relocated data, thumbnail, tags, and new writes work.
        drop(c);
        let key = unlock(&header, PW).unwrap();
        let mut reopened = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(reopened.health(), SuperblockHealth::Clean);
        assert_eq!(*reopened.read(&high_id).unwrap(), high_data);
        assert_eq!(
            reopened.thumbnail(&high_id).unwrap(),
            Some(Zeroizing::new(high_thumb.to_vec()))
        );
        assert_eq!(reopened.tags().get(&high_id), &["relocated".to_string()]);
        reopened.set_auto_grow(true);
        let after_id = reopened.add(&lock, "post_compact.txt", b"ok").unwrap();
        assert_eq!(*reopened.read(&after_id).unwrap(), b"ok");
    }
}

#[test]
fn compact_refuses_corrupt_high_page_without_truncating() {
    let payload_unit = data_payload_bytes(PAGE) as usize;
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, 32);

    let filler_a = c
        .add(&lock, "fa.bin", &vec![0x11u8; payload_unit * 12])
        .unwrap();
    let filler_b = c
        .add(&lock, "fb.bin", &vec![0x22u8; payload_unit * 12])
        .unwrap();
    c.grow_to(&lock, 64).unwrap();
    let high_id = c
        .add(&lock, "high.bin", &vec![0x33u8; payload_unit * 2])
        .unwrap();
    c.delete(&lock, &filler_a).unwrap();
    c.delete(&lock, &filler_b).unwrap();

    let plan = c.compaction_plan().unwrap().unwrap();
    let high_page = *c
        .data_pages(&high_id)
        .iter()
        .find(|&&p| p >= plan.proposed_pages)
        .expect("page >= proposed_pages");
    let before_len = fs::metadata(pxc(&dir)).unwrap().len();

    // Corrupt a byte inside the high page before compacting -> must fail closed
    // without truncating vault.pxc.
    patch(&pxc(&dir), data_offset(PAGE, high_page) + 50, |b| {
        b[0] ^= 0xff
    });
    assert!(c.compact(&lock).is_err());
    assert_eq!(fs::metadata(pxc(&dir)).unwrap().len(), before_len);
    assert_eq!(c.page_count(), 64);
}

#[test]
fn compact_crash_before_superblock_leaves_old_container_valid() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, 32);

        let id = c.add(&lock, "kept.txt", b"stay-safe").unwrap();
        c.grow_to(&lock, 64).unwrap();

        let err = expect_err(c.compact_to_crashing(&lock, 16, CrashAt::BeforeSuperblock));
        assert!(matches!(err, ContainerError::SimulatedCrash));
        assert_eq!(c.page_count(), 64);

        // Reopen: old container is valid with original capacity
        drop(c);
        let key = unlock(&header, PW).unwrap();
        let opened = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(opened.page_count(), 64);
        assert_eq!(*opened.read(&id).unwrap(), b"stay-safe");
        assert_eq!(
            fs::metadata(pxc(&dir)).unwrap().len(),
            expected_file_len(PAGE, 64)
        );
    }
}

#[test]
fn compact_crash_after_superblock_before_truncate_leaves_new_generation_valid() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, 32);

        let id = c.add(&lock, "kept.txt", b"stay-safe").unwrap();

        let err =
            expect_err(c.compact_to_crashing(&lock, 16, CrashAt::AfterSuperblockBeforeTruncate));
        assert!(matches!(err, ContainerError::SimulatedCrash));

        // File is still at old size on disk
        let len = fs::metadata(pxc(&dir)).unwrap().len();
        assert_eq!(len, expected_file_len(PAGE, 32));

        // Reopen: new generation (16 pages) is chosen and fully valid
        drop(c);
        let key = unlock(&header, PW).unwrap();
        let opened = Container::open(&dir, key, &lock).unwrap();
        assert_eq!(opened.page_count(), 16);
        assert_eq!(*opened.read(&id).unwrap(), b"stay-safe");
        assert_eq!(opened.health(), SuperblockHealth::Clean);
    }
}

#[test]
fn compact_is_refused_when_degraded_or_invalid() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::XChaCha20Poly1305, 32);

    // Target not smaller
    let err = expect_err(c.compact_to(&lock, 32));
    assert!(matches!(err, ContainerError::InvalidInput(_)));

    // Target not a bucket
    let err = expect_err(c.compact_to(&lock, 15));
    assert!(matches!(err, ContainerError::InvalidInput(_)));

    // Degraded container
    drop(c);
    patch(&pxc(&dir), slot_offset(PAGE, 0) + 50, |b| b[0] ^= 0xff);
    let key = unlock(&header, PW).unwrap();
    let mut opened = Container::open(&dir, key, &lock).unwrap();
    assert_eq!(opened.health(), SuperblockHealth::Degraded);
    let err = expect_err(opened.compact_to(&lock, 16));
    assert!(matches!(err, ContainerError::UncertainState));
}

#[test]
fn the_import_estimate_matches_one_commit_per_file() {
    // "Ask first" relies on this: if the estimate says the files fit, every
    // one-file-per-commit add must fit; if not, growing to the proposed
    // size must be enough for all of them.
    let mut bad = Vec::new();
    for (pages, before) in [(8u32, 0usize), (16, 2), (32, 3)] {
        for s in [1usize, 1000, 5000] {
            for k in [1usize, 3, 7, 11] {
                let scratch = Scratch::new();
                let dir = scratch.vault();
                let (_h, _k, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, pages);
                // Some earlier files (and so a live and a pinned index).
                for i in 0..before {
                    c.add(&lock, &format!("old{i}"), &[7u8; 700]).unwrap();
                }
                c.set_auto_grow(false);
                let sizes = vec![s as u64; k];
                let plan = match c.growth_needed_for_files(&sizes) {
                    Ok(plan) => plan,
                    Err(ContainerError::Full) => continue,
                    Err(e) => panic!("{e}"),
                };
                if let Some(plan) = &plan {
                    c.grow_to(&lock, plan.proposed_pages).unwrap();
                }
                for i in 0..k {
                    if let Err(e) = c.add(&lock, &format!("f{i}"), &vec![1u8; s]) {
                        bad.push(format!(
                            "pages={pages} before={before} size={s} k={k} grown={} failed at {i}: {e}",
                            plan.is_some()
                        ));
                        break;
                    }
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn batch_plan_conflicts_and_apply_keep_lookup_in_sync() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_h, key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, 64);

    let mut added = Vec::new();
    for i in 0..40 {
        let name = if i % 4 == 0 {
            format!("album/p{i}.jpg")
        } else {
            format!("loose/f{i}.txt")
        };
        let body = format!("payload-{i}").into_bytes();
        let id = c.add(&lock, &name, &body).unwrap();
        added.push((id, name, body));
    }

    let listed = c.list();
    let sources: Vec<ContainerSource> = added
        .iter()
        .take(10)
        .map(|(id, _, _)| ContainerSource::Entry(*id))
        .collect();
    let planned = plan_into(&listed, &sources, "dest", false).unwrap();
    assert_eq!(planned.len(), 10);
    assert!(find_conflicts(&listed, &planned, false).is_empty());

    // Conflict cases: Exists, FolderInTheWay, FileInTheWay, SameTarget.
    let conflict_plans = vec![
        Planned {
            id: added[1].0,
            from: added[1].1.clone(),
            to: added[2].1.clone(),
        },
        Planned {
            id: added[1].0,
            from: added[1].1.clone(),
            to: "album".to_owned(),
        },
        Planned {
            id: added[1].0,
            from: added[1].1.clone(),
            to: format!("{}/nested.txt", added[2].1),
        },
        Planned {
            id: added[3].0,
            from: added[3].1.clone(),
            to: "same/a.txt".to_owned(),
        },
        Planned {
            id: added[5].0,
            from: added[5].1.clone(),
            to: "same/a.txt".to_owned(),
        },
    ];
    let conflicts = find_conflicts(&listed, &conflict_plans, true);
    let kinds: Vec<_> = conflicts.iter().map(|c| c.kind).collect();
    assert!(kinds.contains(&ContainerConflictKind::Exists));
    assert!(kinds.contains(&ContainerConflictKind::FolderInTheWay));
    assert!(kinds.contains(&ContainerConflictKind::FileInTheWay));
    assert!(kinds.contains(&ContainerConflictKind::SameTarget));

    // Apply batch renames + delete, then confirm O(1) lookup reflects new state.
    let renames: Vec<_> = planned.into_iter().map(|p| (p.id, p.to)).collect();
    let deleted_id = added[11].0;
    c.apply_changes(
        &lock,
        ContainerChanges {
            renames: renames.clone(),
            deletes: vec![deleted_id],
            ..Default::default()
        },
    )
    .unwrap();
    drop(c);

    let reopened = Container::open(&dir, key, &lock).unwrap();
    assert!(matches!(
        reopened.read(&deleted_id),
        Err(ContainerError::NotFound)
    ));
    for (id, new_name) in &renames {
        assert_eq!(reopened.meta(id).unwrap().0, *new_name);
    }
    assert_eq!(*reopened.read(&added[0].0).unwrap(), added[0].2);
}

#[test]
fn index_size_matches_encode_index() {
    let s = Scratch::new();
    let dir = s.vault();
    let (_h, _k, lock, mut c) = create_at(&dir, Algorithm::XChaCha20Poly1305, 64);
    let mut ids = Vec::new();
    for i in 0..8 {
        let data = vec![i as u8; i * 600];
        let id = c
            .add(&lock, &format!("dir{}/file_{i}.bin", i % 3), &data)
            .unwrap();
        ids.push(id);
    }
    c.mkdir(&lock, "empty/folder").unwrap();
    c.set_thumbnail(&lock, &ids[2], &vec![9u8; 400]).unwrap();
    c.update_tags(&lock, |tags| {
        tags.add(&[ids[0]], "trip")?;
        tags.add(&[ids[0]], "2026")?;
        tags.add(&[ids[3]], "fav")?;
        Ok(())
    })
    .unwrap();

    let mut index = c.index.moved(&c.params, c.index.entries.clone()).unwrap();
    for _ in 0..2 {
        let size = IndexSize::of(&index).unwrap();
        let encoded = encode_index(&c.params, c.generation(), &index).unwrap();
        assert_eq!(size.plain + size.stamps.unwrap_or(0), encoded.len());
        index.stamps_section = None;
    }
}

#[test]
fn try_set_thumbnails_partial_batch_binary_search_fits_max_prefix() {
    let s = Scratch::new();
    let dir = s.vault();
    // 1024-byte pages hold 968 plaintext bytes each; 20 pages keep slack small.
    let (_h, key, lock, mut c) = create_at(&dir, Algorithm::XChaCha20Poly1305, 20);
    c.set_auto_grow(false);

    let mut ids = Vec::new();
    for i in 0..8 {
        ids.push(c.add(&lock, &format!("p{i}.jpg"), b"x").unwrap());
    }
    // Occupy enough pages that some, but not all, 900-byte thumbnails fit cleanly.
    c.add(&lock, "spacer.bin", &[7u8; 3 * 900]).unwrap();

    let thumbs: Vec<(EntryId, Vec<u8>)> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| (*id, vec![(i + 1) as u8; 900]))
        .collect();
    let gen_before = c.generation();
    let stored = c.try_set_thumbnails(&lock, &thumbs).unwrap();
    assert!(stored > 0 && stored < thumbs.len(), "stored={stored}");
    assert_eq!(c.generation(), gen_before + 1);
    drop(c);

    let reopened = Container::open(&dir, key, &lock).unwrap();
    for (i, (id, expected)) in thumbs.iter().enumerate() {
        let got = reopened.thumbnail(id).unwrap();
        if i < stored {
            assert_eq!(
                got.as_ref().map(|v| v.as_slice()),
                Some(expected.as_slice())
            );
        } else {
            assert!(got.is_none(), "index {i} should not have fit");
        }
    }
}

struct VecBatchSource {
    items: Vec<(String, Result<Vec<u8>, String>)>,
    fail_stop_at: Option<usize>,
    stopped: AtomicUsize,
}

impl VecBatchSource {
    fn new(items: Vec<(String, Result<Vec<u8>, String>)>) -> Self {
        Self {
            items,
            fail_stop_at: None,
            stopped: AtomicUsize::new(0),
        }
    }
}

impl BatchAddSource for VecBatchSource {
    fn len(&self) -> usize {
        self.items.len()
    }
    fn name(&self, i: usize) -> &str {
        &self.items[i].0
    }
    fn size(&self, i: usize) -> u64 {
        match &self.items[i].1 {
            Ok(bytes) => bytes.len() as u64,
            Err(_) => 10,
        }
    }
    fn stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst) != 0
    }
    fn open_reader(&mut self, i: usize) -> Result<Box<dyn Read + '_>, String> {
        if self.fail_stop_at == Some(i) {
            self.stopped.store(1, Ordering::SeqCst);
            return Err("cancelled during read".into());
        }
        match &self.items[i].1 {
            Ok(bytes) => Ok(Box::new(Cursor::new(bytes.as_slice()))),
            Err(msg) => Err(msg.clone()),
        }
    }
}

#[test]
fn add_batch_commits_multiple_recovers_errors_handles_growth_and_cancel() {
    let s = Scratch::new();
    let dir = s.vault();
    let (_h, key, lock, mut c) = create_at(&dir, Algorithm::Aes256Gcm, 24);
    c.set_auto_grow(false);

    // 1) Multi-file batch + per-file OpenFailed + duplicate NameTaken commit in 1 generation.
    let gen0 = c.generation();
    let mut src1 = VecBatchSource::new(vec![
        ("a.txt".into(), Ok(b"alpha".to_vec())),
        ("missing.txt".into(), Err("cannot open missing".into())),
        ("a.txt".into(), Ok(b"dup".to_vec())),
        ("dir/b.txt".into(), Ok(vec![42u8; 2500])),
    ]);
    let out1 = c.add_batch(&lock, &mut src1).unwrap();
    assert!(!out1.stopped);
    assert_eq!(c.generation(), gen0 + 1);
    let id_a = match &out1.statuses[0] {
        BatchAddStatus::Added(id) => *id,
        _ => panic!("expected Added for a.txt"),
    };
    assert!(matches!(out1.statuses[1], BatchAddStatus::OpenFailed(_)));
    assert!(matches!(
        out1.statuses[2],
        BatchAddStatus::Failed(ContainerError::NameTaken(_))
    ));
    let id_b = match &out1.statuses[3] {
        BatchAddStatus::Added(id) => *id,
        _ => panic!("expected Added for dir/b.txt"),
    };
    assert_eq!(*c.read(&id_a).unwrap(), b"alpha");
    assert_eq!(*c.read(&id_b).unwrap(), vec![42u8; 2500]);

    // 2) Cancel mid-batch preserves completed prior item and leaves cancelled/later items unadded.
    let mut src2 = VecBatchSource::new(vec![
        ("c.txt".into(), Ok(b"charlie".to_vec())),
        ("d.txt".into(), Ok(b"delta".to_vec())),
        ("e.txt".into(), Ok(b"echo".to_vec())),
    ]);
    src2.fail_stop_at = Some(1);
    let out2 = c.add_batch(&lock, &mut src2).unwrap();
    assert!(out2.stopped);
    let id_c = match &out2.statuses[0] {
        BatchAddStatus::Added(id) => *id,
        _ => panic!("expected Added for c.txt"),
    };
    assert!(matches!(out2.statuses[1], BatchAddStatus::OpenFailed(_)));
    assert!(matches!(out2.statuses[2], BatchAddStatus::NotRun));
    assert_eq!(*c.read(&id_c).unwrap(), b"charlie");

    // 3) NeedsGrowth inside a batch commits prior staged item, fails on oversized item, stops rest.
    let mut src3 = VecBatchSource::new(vec![
        ("f.txt".into(), Ok(b"foxtrot".to_vec())),
        ("huge.bin".into(), Ok(vec![9u8; 32 * 1024])),
        ("after.txt".into(), Ok(b"never".to_vec())),
    ]);
    let out3 = c.add_batch(&lock, &mut src3).unwrap();
    assert!(!out3.stopped);
    let id_f = match &out3.statuses[0] {
        BatchAddStatus::Added(id) => *id,
        _ => panic!("expected Added for f.txt"),
    };
    assert!(matches!(
        out3.statuses[1],
        BatchAddStatus::Failed(ContainerError::NeedsGrowth(_))
    ));
    assert!(matches!(out3.statuses[2], BatchAddStatus::NotRun));
    drop(c);

    let reopened = Container::open(&dir, key, &lock).unwrap();
    assert_eq!(*reopened.read(&id_f).unwrap(), b"foxtrot");
    assert_eq!(reopened.list().len(), 4);
}

#[test]
fn add_batch_reports_committed_items_when_a_later_commit_fails() {
    let s = Scratch::new();
    let dir = s.vault();
    let (_h, key, lock, mut c) = create_at(&dir, Algorithm::Aes256Gcm, 24);
    // Auto-grow: the big file makes the batch commit what it has, grow,
    // and carry on; the second (final) commit then "crashes".
    c.set_auto_grow(true);
    c.set_batch_crash_at_commit(Some(1));
    let mut src = VecBatchSource::new(vec![
        ("f.txt".into(), Ok(b"foxtrot".to_vec())),
        ("huge.bin".into(), Ok(vec![9u8; 32 * 1024])),
        ("after.txt".into(), Ok(b"golf".to_vec())),
    ]);
    let out = c.add_batch(&lock, &mut src).unwrap();
    assert!(matches!(out.error, Some(ContainerError::SimulatedCrash)));
    let id_f = match &out.statuses[0] {
        BatchAddStatus::Added(id) => *id,
        _ => panic!("f.txt was committed before the failure"),
    };
    assert!(matches!(out.statuses[1], BatchAddStatus::NotRun));
    assert!(matches!(out.statuses[2], BatchAddStatus::NotRun));
    drop(c);

    let reopened = Container::open(&dir, key, &lock).unwrap();
    assert_eq!(*reopened.read(&id_f).unwrap(), b"foxtrot");
    let names: Vec<_> = reopened.list().into_iter().map(|e| e.name).collect();
    assert_eq!(names, vec!["f.txt".to_owned()]);
}

#[test]
fn add_batch_failing_first_commit_reports_nothing_added() {
    let s = Scratch::new();
    let dir = s.vault();
    let (_h, key, lock, mut c) = create_at(&dir, Algorithm::XChaCha20Poly1305, 64);
    c.set_batch_crash_at_commit(Some(0));
    let mut src = VecBatchSource::new(vec![
        ("a.txt".into(), Ok(b"a".to_vec())),
        ("a.txt".into(), Ok(b"dup".to_vec())),
        ("b/c.txt".into(), Ok(b"c".to_vec())),
    ]);
    let out = c.add_batch(&lock, &mut src).unwrap();
    assert!(matches!(out.error, Some(ContainerError::SimulatedCrash)));
    assert!(matches!(out.statuses[0], BatchAddStatus::NotRun));
    // Name checks still see items staged earlier in the same batch.
    assert!(matches!(
        out.statuses[1],
        BatchAddStatus::Failed(ContainerError::NameTaken(_))
    ));
    assert!(matches!(out.statuses[2], BatchAddStatus::NotRun));
    drop(c);
    assert!(Container::open(&dir, key, &lock).unwrap().list().is_empty());
}

#[test]
fn replace_content_updates_atomically_preserves_id_and_tags_and_survives_crash() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);

    let folder = c.mkdir(&lock, "Notes").unwrap();
    let id = c.add(&lock, "Notes/todo.md", b"initial text").unwrap();
    c.update_tags(&lock, |tags| tags.add(&[id], "work"))
        .unwrap();

    // Folders cannot be replaced as files.
    assert!(matches!(
        c.replace_content(&lock, &folder, b"nope"),
        Err(ContainerError::InvalidInput(_))
    ));

    // Grow across multiple pages, then shrink to empty, then write final text.
    let big = vec![b'A'; 3_500];
    c.replace_content(&lock, &id, &big).unwrap();
    assert_eq!(*c.read(&id).unwrap(), big);
    assert_eq!(c.tags().get(&id), &["work".to_string()]);

    c.replace_content(&lock, &id, b"").unwrap();
    assert_eq!(*c.read(&id).unwrap(), b"");

    c.replace_content(&lock, &id, b"# Updated\nhello").unwrap();
    assert_eq!(*c.read(&id).unwrap(), b"# Updated\nhello");
    assert_eq!(c.meta(&id).unwrap(), ("Notes/todo.md".into(), 15));
    assert_eq!(c.tags().get(&id), &["work".to_string()]);

    // Simulated crash before superblock flip keeps previous content intact.
    assert!(matches!(
        c.replace_content_crashing(&lock, &id, b"lost draft", CrashAt::BeforeSuperblock),
        Err(ContainerError::SimulatedCrash)
    ));
    drop(c);

    let c = reopen(&dir, &header, &lock);
    assert_eq!(*c.read(&id).unwrap(), b"# Updated\nhello");
    assert_eq!(c.tags().get(&id), &["work".to_string()]);
}

// ---- Streaming adds (`stream_begin` / `stream_write` / `stream_finish`) ----

fn stream_bytes(
    c: &mut Container,
    lock: &store::VaultLock,
    name: &str,
    data: &[u8],
    step: usize,
) -> EntryId {
    let sid = c.stream_begin(lock, name, None).unwrap();
    for piece in data.chunks(step.max(1)) {
        c.stream_write(lock, sid, piece).unwrap();
    }
    c.stream_finish(lock, sid).unwrap()
}

fn patterned(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

#[test]
fn stream_round_trips_every_boundary_size() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, 64);
        let room = data_payload_bytes(PAGE) as usize;
        let sizes = [0, 1, room - 1, room, room + 1, 3 * room + 5];
        let mut ids = Vec::new();
        for (i, &size) in sizes.iter().enumerate() {
            let data = patterned(size, i as u8);
            // Piece sizes that straddle page boundaries in different ways.
            for (j, step) in [7usize, room, room + 3].into_iter().enumerate() {
                let name = format!("s{i}-{j}.bin");
                let id = stream_bytes(&mut c, &lock, &name, &data, step);
                assert_eq!(c.meta(&id).unwrap(), (name.clone(), size as u64));
                assert_eq!(*c.read(&id).unwrap(), data);
                ids.push((id, data.clone()));
            }
        }
        assert!(!c.has_open_streams());
        assert_unique_randoms(c.written_randoms());
        drop(c);
        let mut c = reopen(&dir, &header, &lock);
        for (id, data) in &ids {
            assert_eq!(*c.read(id).unwrap(), *data);
        }
        assert!(c.ensure_can_commit().is_ok());
    }
}

#[test]
fn stream_abort_leaves_the_vault_unchanged() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let room = data_payload_bytes(PAGE) as usize;
    let free_before = c.free_pages();
    let generation = c.generation();
    let sid = c.stream_begin(&lock, "gone.bin", None).unwrap();
    c.stream_write(&lock, sid, &patterned(room * 3 + 9, 1))
        .unwrap();
    assert_eq!(c.free_pages(), free_before - 3, "sealed pages are held");
    c.stream_abort(sid);
    assert!(!c.has_open_streams());
    assert_eq!(c.free_pages(), free_before);
    assert_eq!(c.generation(), generation, "an abort commits nothing");
    assert!(c.list().is_empty());
    // A finished or aborted id names nothing.
    let err = expect_err(c.stream_write(&lock, sid, b"x"));
    assert!(matches!(err, ContainerError::NotFound), "{err}");
    drop(c);
    let c = reopen(&dir, &header, &lock);
    assert!(c.list().is_empty());
    assert_eq!(c.free_pages(), free_before);
}

#[test]
fn open_stream_pages_are_saved_as_free_so_a_crash_frees_them() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, mut c) = create_at(&dir, alg, 32);
        let room = data_payload_bytes(PAGE) as usize;
        // The same commits without the stream, for the expected free count.
        let control_scratch = Scratch::new();
        let (_h, _k, control_lock, mut control) = create_at(&control_scratch.vault(), alg, 32);
        control.add(&control_lock, "other.txt", b"hello").unwrap();
        control.mkdir(&control_lock, "Folder").unwrap();
        let expected_free = control.free_pages();
        let sid = c.stream_begin(&lock, "half.bin", None).unwrap();
        c.stream_write(&lock, sid, &patterned(room * 4, 2)).unwrap();
        // Other commits while the stream is open must not take its pages
        // and must not save them as used.
        let other = c.add(&lock, "other.txt", b"hello").unwrap();
        c.mkdir(&lock, "Folder").unwrap();
        c.stream_write(&lock, sid, &patterned(room * 2, 3)).unwrap();
        assert_eq!(*c.read(&other).unwrap(), b"hello");
        // Crash / lock: the container goes away with the stream open.
        drop(c);
        let mut c = reopen(&dir, &header, &lock);
        assert!(!c.has_open_streams());
        let names: Vec<String> = c.list().into_iter().map(|e| e.name).collect();
        assert!(names.contains(&"other.txt".to_string()));
        assert!(!names.iter().any(|n| n == "half.bin"));
        assert_eq!(
            c.free_pages(),
            expected_free,
            "the stream's pages are free again"
        );
        assert!(c.ensure_can_commit().is_ok());
        let key = unlock(&header, PW).unwrap();
        drop(c);
        let report = check(&dir, key, &lock, &mut |_, _| {}, &|| false).unwrap();
        assert!(report.is_fully_ok(), "{report:?}");
        let mut c = reopen(&dir, &header, &lock);
        // The freed pages are usable again.
        let id = stream_bytes(&mut c, &lock, "half.bin", &patterned(room * 6, 4), 100);
        assert_eq!(*c.read(&id).unwrap(), patterned(room * 6, 4));
    }
}

#[test]
fn stream_crash_before_its_superblock_rolls_back() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let room = data_payload_bytes(PAGE) as usize;
    let free_before = c.free_pages();
    let sid = c.stream_begin(&lock, "x.bin", None).unwrap();
    c.stream_write(&lock, sid, &patterned(room * 2 + 1, 5))
        .unwrap();
    c.stream_crash_at_commit = true;
    let err = expect_err(c.stream_finish(&lock, sid));
    assert!(matches!(err, ContainerError::SimulatedCrash), "{err}");
    assert!(!c.has_open_streams());
    drop(c);
    let c = reopen(&dir, &header, &lock);
    assert!(c.list().is_empty());
    assert_eq!(c.free_pages(), free_before);
}

#[test]
fn stream_replace_swaps_the_old_file_in_one_commit() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, 32);
    let room = data_payload_bytes(PAGE) as usize;
    let old = c.add(&lock, "a/doc.txt", b"old contents").unwrap();
    c.update_tags(&lock, |tags| tags.add(&[old], "keep"))
        .unwrap();

    // A plain stream to a taken name is refused up front.
    let err = expect_err(c.stream_begin(&lock, "a/doc.txt", None));
    assert!(matches!(err, ContainerError::NameTaken(_)), "{err}");

    // An aborted replace keeps the old file.
    let sid = c.stream_begin(&lock, "a/doc.txt", Some(&old)).unwrap();
    c.stream_write(&lock, sid, &patterned(room * 2, 6)).unwrap();
    assert_eq!(*c.read(&old).unwrap(), b"old contents");
    c.stream_abort(sid);
    assert_eq!(*c.read(&old).unwrap(), b"old contents");

    let free_before = c.free_pages();
    let sid = c.stream_begin(&lock, "a/doc.txt", Some(&old)).unwrap();
    c.stream_write(&lock, sid, &patterned(room * 2, 7)).unwrap();
    let new = c.stream_finish(&lock, sid).unwrap();
    assert_ne!(new, old);
    assert!(matches!(c.meta(&old), Err(ContainerError::NotFound)));
    assert!(c.tags().get(&old).is_empty());
    assert_eq!(c.list().len(), 1);
    assert_eq!(*c.read(&new).unwrap(), patterned(room * 2, 7));
    // Two new data pages in, the old file's one page out.
    assert_eq!(c.free_pages(), free_before - 1);
    drop(c);
    let c = reopen(&dir, &header, &lock);
    assert_eq!(c.id_by_name("a/doc.txt"), Some(new));
    assert_eq!(*c.read(&new).unwrap(), patterned(room * 2, 7));
}

#[test]
fn stream_finish_rechecks_the_name() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    let sid = c.stream_begin(&lock, "race.txt", None).unwrap();
    c.stream_write(&lock, sid, b"streamed").unwrap();
    // Two streams cannot claim one name.
    let err = expect_err(c.stream_begin(&lock, "race.txt", None));
    assert!(matches!(err, ContainerError::NameTaken(_)), "{err}");
    let winner = c.add(&lock, "race.txt", b"added").unwrap();
    let free_before = c.free_pages();
    let err = expect_err(c.stream_finish(&lock, sid));
    assert!(matches!(err, ContainerError::NameTaken(_)), "{err}");
    assert!(!c.has_open_streams());
    assert_eq!(*c.read(&winner).unwrap(), b"added");
    assert_eq!(
        c.free_pages(),
        free_before,
        "the sealed last page was released"
    );
}

#[test]
fn streams_interleave_and_compaction_waits_for_them() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, 64);
    let room = data_payload_bytes(PAGE) as usize;
    let a_data = patterned(room * 3 + 2, 8);
    let b_data = patterned(room * 2 + 7, 9);
    let a = c.stream_begin(&lock, "a.bin", None).unwrap();
    let b = c.stream_begin(&lock, "b.bin", None).unwrap();
    for (pa, pb) in a_data.chunks(room / 2).zip(b_data.chunks(room / 3)) {
        c.stream_write(&lock, a, pa).unwrap();
        c.stream_write(&lock, b, pb).unwrap();
    }
    let a_len = a_data.chunks(room / 2).count();
    let b_len = b_data.chunks(room / 3).count();
    for p in a_data.chunks(room / 2).skip(b_len.min(a_len)) {
        c.stream_write(&lock, a, p).unwrap();
    }
    for p in b_data.chunks(room / 3).skip(a_len.min(b_len)) {
        c.stream_write(&lock, b, p).unwrap();
    }
    let err = expect_err(c.compact_to(&lock, 8));
    assert!(matches!(err, ContainerError::InvalidInput(_)), "{err}");
    let b_id = c.stream_finish(&lock, b).unwrap();
    let a_id = c.stream_finish(&lock, a).unwrap();
    assert_eq!(*c.read(&a_id).unwrap(), a_data);
    assert_eq!(*c.read(&b_id).unwrap(), b_data);
    assert_unique_randoms(c.written_randoms());
    c.compact(&lock).unwrap();
    assert_eq!(*c.read(&a_id).unwrap(), a_data);
    assert_eq!(*c.read(&b_id).unwrap(), b_data);
}

#[test]
fn stream_grows_the_container_when_allowed() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, 8);
    let room = data_payload_bytes(PAGE) as usize;
    let data = patterned(room * 40 + 11, 10);

    // Auto-grow off: refused part-way with a growth plan, nothing kept.
    assert!(!c.auto_grow());
    let free_before = c.free_pages();
    let sid = c.stream_begin(&lock, "big.bin", None).unwrap();
    let mut failed = None;
    for piece in data.chunks(room) {
        if let Err(e) = c.stream_write(&lock, sid, piece) {
            failed = Some(e);
            break;
        }
    }
    let err = failed.expect("an 8-page container cannot hold 41 pages");
    assert!(matches!(err, ContainerError::NeedsGrowth(_)), "{err}");
    assert!(!c.has_open_streams());
    assert_eq!(c.free_pages(), free_before);
    assert_eq!(c.page_count(), 8);

    // Auto-grow on: grows (several commits) while the stream stays open.
    c.set_auto_grow(true);
    let id = stream_bytes(&mut c, &lock, "big.bin", &data, room / 2 + 1);
    assert!(c.page_count() > 41);
    assert_eq!(*c.read(&id).unwrap(), data);
    drop(c);
    let c = reopen(&dir, &header, &lock);
    assert_eq!(*c.read(&id).unwrap(), data);
}

/// A compaction retires pages behind the new end. They are gone with the end
/// of the file, so a grow right after it may use their numbers again. While
/// they stayed pinned, that grow could find no page for its index ("full").
#[test]
fn a_compaction_keeps_no_page_behind_the_new_end() {
    let s = Scratch::new();
    let dir = s.vault();
    let (_h, _k, lock, mut c) = create_at(&dir, Algorithm::XChaCha20Poly1305, 64);
    let mut ids: Vec<_> = (0..14)
        .map(|i| c.add(&lock, &format!("{i}"), &[i as u8; 10]).unwrap())
        .collect();
    // Two of the files left must move from pages 8 and 9.
    ids.sort_by_key(|id| !(8..10).contains(&c.data_pages(id)[0]));
    for id in ids.split_off(5) {
        c.delete(&lock, &id).unwrap();
    }
    assert!(ids[..2].iter().all(|id| c.data_pages(id)[0] >= 8));
    c.compact(&lock).unwrap().unwrap();
    assert_eq!(c.page_count(), 8);
    assert!(c.pinned.iter().all(|&p| p < 8), "{:?}", c.pinned);
    c.grow(&lock).unwrap();
    assert!(ids.iter().all(|id| c.read(id).unwrap().len() == 10));
}

#[test]
fn open_readonly_reads_single_file_and_pack_vaults_without_locking_or_writing() {
    let s = Scratch::new();
    let single_dir = s.0.join("single");
    fs::create_dir(&single_dir).unwrap();
    let (h, key, lock, mut c) = create_at(&single_dir, Algorithm::DEFAULT, 16);
    let payload = b"hello from a read-only usb single-file vault";
    let id = c.add(&lock, "clips/hello.txt", payload).unwrap();
    drop(c);
    drop(lock);
    let _ = fs::remove_file(single_dir.join(crate::store::LOCK_FILE));
    assert!(!single_dir.join(crate::store::LOCK_FILE).exists());

    let mut ro = Container::open_readonly(&single_dir, key.duplicate()).unwrap();
    assert!(ro.is_view_only());
    assert!(
        !single_dir.join(crate::store::LOCK_FILE).exists(),
        "open_readonly must not create .pyxis.lock"
    );
    assert_eq!(&*ro.read(&id).unwrap(), payload);
    assert_eq!(&*ro.read_range(&id, 6, 4).unwrap(), b"from");
    let real_lock = crate::store::VaultLock::try_exclusive(&single_dir)
        .unwrap()
        .unwrap();
    assert!(matches!(
        ro.add(&real_lock, "nope.txt", b"x"),
        Err(ContainerError::ViewOnly)
    ));
    drop(ro);
    let _ = h;

    // Pack layout too.
    let pack_dir = s.0.join("pack");
    fs::create_dir(&pack_dir).unwrap();
    let (_hp, pkey, plock, mut pc) =
        Container::create_packs_for_tests(&pack_dir, PW, Algorithm::DEFAULT, 4096, false).unwrap();
    let pid = pc.add(&plock, "videos/demo.txt", b"pack payload").unwrap();
    drop(pc);
    drop(plock);
    let _ = fs::remove_file(pack_dir.join(crate::store::LOCK_FILE));
    assert!(!pack_dir.join(crate::store::LOCK_FILE).exists());

    let pro = Container::open_readonly(&pack_dir, pkey).unwrap();
    assert!(pro.is_view_only());
    assert!(!pack_dir.join(crate::store::LOCK_FILE).exists());
    assert_eq!(&*pro.read(&pid).unwrap(), b"pack payload");
}
