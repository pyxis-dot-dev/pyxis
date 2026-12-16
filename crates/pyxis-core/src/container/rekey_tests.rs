//! Tests for container master-key rekey, including simulated crashes
//! at each step of the swap protocol.

use super::*;
use crate::cipher::Algorithm;
use crate::container::data_offset;
use crate::rekey::{RekeyError, RekeyObserver, RekeyOptions, RekeyReport};
use crate::store::{self, CONTAINER_FILE, HEADER_FILE};
use crate::vault::{self, Header, VaultError, unlock};
use std::collections::HashSet;
use std::fs;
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
            "pyxis-container-rekey-{}-{}",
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

struct Quiet;
impl RekeyObserver for Quiet {}

struct Stopper {
    stop: bool,
    committed: bool,
}
impl RekeyObserver for Stopper {
    fn should_stop(&self) -> bool {
        self.stop && !self.committed
    }
    fn committed(&mut self) {
        self.committed = true;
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

fn seeded(
    dir: &Path,
    alg: Algorithm,
) -> (
    Header,
    vault::VaultKey,
    store::VaultLock,
    Container,
    vault::EntryId,
) {
    let (header, key, lock, mut c) = create_at(dir, alg, PAGES);
    let _folder = c.mkdir(&lock, "Album").unwrap();
    let id = c.add(&lock, "Album/photo.bin", b"hello-rekey").unwrap();
    c.set_thumbnail(&lock, &id, b"thumb-bytes").unwrap();
    c.update_tags(&lock, |tags| tags.add(&[id], "beach"))
        .unwrap();
    (header, key, lock, c, id)
}

fn run(
    dir: &Path,
    lock: &store::VaultLock,
    options: &RekeyOptions,
    crash: Option<Stage>,
) -> Result<RekeyReport, RekeyError> {
    rekey_container(dir, PW, options, &mut Quiet, crash, lock)
}

fn open_with(dir: &Path, header: &Header, lock: &store::VaultLock) -> Container {
    let key = unlock(header, PW).unwrap();
    Container::open(dir, key, lock).unwrap()
}

fn live_header(dir: &Path) -> Header {
    store::read_header(dir).unwrap()
}

fn page_randoms(path: &Path, page_size: u32, file_pages: u32) -> Vec<[u8; 16]> {
    let bytes = fs::read(path).unwrap();
    let mut out = Vec::new();
    for i in 0..file_pages {
        let off = (i * page_size) as usize;
        let mut r = [0u8; 16];
        r.copy_from_slice(&bytes[off..off + 16]);
        out.push(r);
    }
    out
}

fn assert_unique_and_fresh(old: &[[u8; 16]], new: &[[u8; 16]]) {
    let new_set: HashSet<_> = new.iter().copied().collect();
    assert_eq!(new_set.len(), new.len(), "an AEAD random R was reused");
    for r in old {
        assert!(
            !new_set.contains(r),
            "a rekey reused an old page random R (nonce/key reuse)"
        );
    }
}

fn assert_contents(c: &mut Container, id: &vault::EntryId) {
    assert_eq!(*c.read(id).unwrap(), b"hello-rekey");
    assert_eq!(
        c.thumbnail(id).unwrap().as_ref().map(|v| v.as_slice()),
        Some(&b"thumb-bytes"[..])
    );
    assert_eq!(c.tags().get(id), &["beach".to_string()]);
    let names: Vec<_> = c.list().into_iter().map(|e| e.name).collect();
    assert!(names.iter().any(|n| n == "Album"), "{names:?}");
    assert!(names.iter().any(|n| n == "Album/photo.bin"), "{names:?}");
}

fn leftover_temps(dir: &Path) -> bool {
    needs_recover(dir)
}

fn open_fails(dir: &Path, key: vault::VaultKey, lock: &store::VaultLock) -> ContainerError {
    match Container::open(dir, key, lock) {
        Ok(_) => panic!("expected the old key to fail against the new container"),
        Err(e) => e,
    }
}

#[test]
fn rekey_round_trip_both_algorithms() {
    for alg in algs() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (old_header, old_key, lock, c, id) = seeded(&dir, alg);
        let old_randoms = page_randoms(&dir.join(CONTAINER_FILE), PAGE, 2 + c.page_count());
        drop(c);
        let report = run(&dir, &lock, &RekeyOptions::default(), None).unwrap();
        assert_eq!(report.reencrypted, 1, "{alg:?}");
        assert!(!leftover_temps(&dir), "{alg:?}");

        let new_header = live_header(&dir);
        assert_eq!(new_header.algorithm, alg);
        assert_ne!(new_header.to_bytes(), old_header.to_bytes());
        let mut opened = open_with(&dir, &new_header, &lock);
        assert_eq!(opened.health(), SuperblockHealth::Clean);
        assert_contents(&mut opened, &id);
        drop(opened);

        // The old master key is refused: the new header's MAC (keyed from
        // the new master key) fails before any page is read.
        let err = open_fails(&dir, old_key, &lock);
        assert!(
            matches!(
                err,
                ContainerError::Vault(VaultError::WrongPasswordOrCorrupted)
            ),
            "{alg:?}: {err}"
        );

        // A kept copy of the old header still unlocks (same password),
        // but that old key is useless against the live container.
        assert!(unlock(&old_header, PW).is_ok());
        assert!(unlock(&new_header, PW).is_ok());

        let new_randoms = page_randoms(&dir.join(CONTAINER_FILE), PAGE, 2 + PAGES);
        assert_unique_and_fresh(&old_randoms, &new_randoms);
    }
}

#[test]
fn public_rekey_entry_point_rekeys_a_container() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, lock, c, id) = seeded(&dir, Algorithm::DEFAULT);
    drop(c);
    drop(lock);
    crate::rekey::rekey(&dir, PW, &mut |_, _| {}).unwrap();
    let header = live_header(&dir);
    let lock = store::VaultLock::try_exclusive(&dir).unwrap().unwrap();
    let mut opened = open_with(&dir, &header, &lock);
    assert_contents(&mut opened, &id);
}

/// Unix: the installed (renamed) `vault.pxc` and `vault.pxh` keep the
/// owner-only mode they were created with; a rekey never widens it.
#[cfg(unix)]
#[test]
fn rekeyed_vault_artifacts_stay_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, lock, c, _id) = seeded(&dir, Algorithm::DEFAULT);
    drop(c);
    run(&dir, &lock, &RekeyOptions::default(), None).unwrap();
    assert!(!leftover_temps(&dir));
    let mode_of = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode_of(&dir.join(CONTAINER_FILE)), 0o600, "vault.pxc");
    assert_eq!(mode_of(&dir.join(HEADER_FILE)), 0o600, "vault.pxh");
}

#[test]
fn wrong_password_changes_nothing() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, c, id) = seeded(&dir, Algorithm::DEFAULT);
    let before = fs::read(dir.join(HEADER_FILE)).unwrap();
    let pxc_before = fs::read(dir.join(CONTAINER_FILE)).unwrap();
    drop(c);
    let err = rekey_container(
        &dir,
        b"wrong password",
        &RekeyOptions::default(),
        &mut Quiet,
        None,
        &lock,
    )
    .unwrap_err();
    assert!(matches!(err, RekeyError::Vault(_)), "{err}");
    assert_eq!(fs::read(dir.join(HEADER_FILE)).unwrap(), before);
    assert_eq!(fs::read(dir.join(CONTAINER_FILE)).unwrap(), pxc_before);
    let mut opened = open_with(&dir, &header, &lock);
    assert_contents(&mut opened, &id);
    assert!(!leftover_temps(&dir));
}

#[test]
fn algorithm_switch_xchacha_to_aes() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (old_header, old_key, lock, c, id) = seeded(&dir, Algorithm::XChaCha20Poly1305);
    drop(c);
    assert_eq!(old_header.algorithm, Algorithm::XChaCha20Poly1305);
    let options = RekeyOptions {
        algorithm: Some(Algorithm::Aes256Gcm),
        ..RekeyOptions::default()
    };
    run(&dir, &lock, &options, None).unwrap();
    let new_header = live_header(&dir);
    assert_eq!(new_header.algorithm, Algorithm::Aes256Gcm);
    let mut opened = open_with(&dir, &new_header, &lock);
    assert_contents(&mut opened, &id);
    drop(opened);
    let err = open_fails(&dir, old_key, &lock);
    assert!(matches!(err, ContainerError::Damaged(_)), "{err}");
}

#[test]
fn cancel_before_commit_leaves_the_old_vault() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, c, id) = seeded(&dir, Algorithm::DEFAULT);
    let before = fs::read(dir.join(CONTAINER_FILE)).unwrap();
    drop(c);
    let err = rekey_container(
        &dir,
        PW,
        &RekeyOptions::default(),
        &mut Stopper {
            stop: true,
            committed: false,
        },
        None,
        &lock,
    )
    .unwrap_err();
    assert!(matches!(err, RekeyError::Cancelled), "{err}");
    assert!(!dir.join(COMMIT_MARKER).exists());
    assert!(!dir.join(PENDING_HEADER).exists());
    assert!(!dir.join(PENDING_CONTAINER).exists());
    assert_eq!(fs::read(dir.join(CONTAINER_FILE)).unwrap(), before);
    let mut opened = open_with(&dir, &header, &lock);
    assert_contents(&mut opened, &id);
}

#[test]
fn degraded_container_is_refused() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, c, id) = seeded(&dir, Algorithm::DEFAULT);
    drop(c);
    // Flip a byte in slot 0 so only one superblock authenticates.
    let mut bytes = fs::read(dir.join(CONTAINER_FILE)).unwrap();
    bytes[50] ^= 0xff;
    fs::write(dir.join(CONTAINER_FILE), &bytes).unwrap();
    let key = unlock(&header, PW).unwrap();
    let opened = Container::open(&dir, key, &lock).unwrap();
    assert_eq!(opened.health(), SuperblockHealth::Degraded);
    drop(opened);
    let err = run(&dir, &lock, &RekeyOptions::default(), None).unwrap_err();
    assert!(matches!(err, RekeyError::UncertainState), "{err}");
    // Original file (still readable, still degraded) is unchanged besides
    // the damage we introduced.
    let key = unlock(&header, PW).unwrap();
    let opened = Container::open(&dir, key, &lock).unwrap();
    assert_eq!(*opened.read(&id).unwrap(), b"hello-rekey");
}

#[test]
fn grown_container_keeps_live_capacity() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, lock, mut c, id) = seeded(&dir, Algorithm::DEFAULT);
    c.grow_to(&lock, 20).unwrap();
    assert_eq!(c.page_count(), 20);
    drop(c);
    run(&dir, &lock, &RekeyOptions::default(), None).unwrap();
    let header = live_header(&dir);
    // The header still records the create-time count (wrap AAD); live
    // capacity comes from the superblock.
    assert_eq!(header.container().page_count, PAGES);
    let opened = open_with(&dir, &header, &lock);
    assert_eq!(opened.page_count(), 20);
    assert_eq!(*opened.read(&id).unwrap(), b"hello-rekey");
}

fn pre_commit_stages() -> [Stage; 4] {
    [
        Stage::TempCreated,
        Stage::Pages(0),
        Stage::Pages(3),
        Stage::TempsVerified,
    ]
}

fn post_commit_stages() -> [Stage; 4] {
    [
        Stage::CommitMarker,
        Stage::ContainerInstalled,
        Stage::Installed,
        Stage::OldRemoved,
    ]
}

#[test]
fn crash_before_commit_rolls_back_to_the_old_key() {
    for stage in pre_commit_stages() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _key, lock, c, id) = seeded(&dir, Algorithm::DEFAULT);
        drop(c);
        let err = run(&dir, &lock, &RekeyOptions::default(), Some(stage)).unwrap_err();
        assert!(
            matches!(err, RekeyError::SimulatedCrash),
            "{stage:?}: {err}"
        );
        // Recovery (the same path as open_exclusive) undoes the attempt.
        let rec = recover(&dir, &lock).unwrap();
        assert!(
            matches!(
                rec,
                crate::rekey::Recovery::RolledBack(_) | crate::rekey::Recovery::Nothing
            ),
            "{stage:?}: {rec:?}"
        );
        assert!(!dir.join(COMMIT_MARKER).exists(), "{stage:?}");
        assert!(!dir.join(PENDING_HEADER).exists(), "{stage:?}");
        assert!(!dir.join(PENDING_CONTAINER).exists(), "{stage:?}");
        let mut opened = open_with(&dir, &header, &lock);
        assert_contents(&mut opened, &id);
    }
}

#[test]
fn crash_after_commit_finishes_under_the_new_key() {
    for stage in post_commit_stages() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (old_header, old_key, lock, c, id) = seeded(&dir, Algorithm::DEFAULT);
        drop(c);
        let err = run(&dir, &lock, &RekeyOptions::default(), Some(stage)).unwrap_err();
        assert!(
            matches!(err, RekeyError::SimulatedCrash),
            "{stage:?}: {err}"
        );
        let rec = recover(&dir, &lock).unwrap();
        assert!(
            matches!(rec, crate::rekey::Recovery::Finished(_)),
            "{stage:?}: {rec:?}"
        );
        assert!(!leftover_temps(&dir), "{stage:?}");
        let new_header = live_header(&dir);
        assert_ne!(new_header.to_bytes(), old_header.to_bytes());
        let mut opened = open_with(&dir, &new_header, &lock);
        assert_contents(&mut opened, &id);
        drop(opened);
        let err = open_fails(&dir, old_key, &lock);
        assert!(
            matches!(
                err,
                ContainerError::Vault(VaultError::WrongPasswordOrCorrupted)
            ),
            "{stage:?}: {err}"
        );
    }
}

#[test]
fn open_exclusive_recovers_a_committed_rekey() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_old_header, _old_key, lock, c, id) = seeded(&dir, Algorithm::DEFAULT);
    drop(c);
    let err = run(
        &dir,
        &lock,
        &RekeyOptions::default(),
        Some(Stage::ContainerInstalled),
    )
    .unwrap_err();
    assert!(matches!(err, RekeyError::SimulatedCrash));
    drop(lock);
    let (lock, header) = store::open_exclusive(&dir).unwrap();
    let mut opened = open_with(&dir, &header, &lock);
    assert_contents(&mut opened, &id);
    assert!(!leftover_temps(&dir));
}

#[test]
fn recover_does_not_touch_a_clean_container() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (_header, _key, lock, _c) = create_at(&dir, Algorithm::DEFAULT, PAGES);
    assert_eq!(
        recover(&dir, &lock).unwrap(),
        crate::rekey::Recovery::Nothing
    );
    assert!(!needs_recover(&dir));
}

#[test]
fn algorithm_switch_aes_to_xchacha_and_empty_vault_rekey() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (old_header, old_key, lock, c, id) = seeded(&dir, Algorithm::Aes256Gcm);
    drop(c);
    assert_eq!(old_header.algorithm, Algorithm::Aes256Gcm);
    let options = RekeyOptions {
        algorithm: Some(Algorithm::XChaCha20Poly1305),
        ..RekeyOptions::default()
    };
    run(&dir, &lock, &options, None).unwrap();
    let new_header = live_header(&dir);
    assert_eq!(new_header.algorithm, Algorithm::XChaCha20Poly1305);
    let mut opened = open_with(&dir, &new_header, &lock);
    assert_contents(&mut opened, &id);
    drop(opened);
    assert!(matches!(
        open_fails(&dir, old_key, &lock),
        ContainerError::Damaged(_)
    ));

    // Rekeying an empty container exercises the zero-entry superblock path.
    let empty_scratch = Scratch::new();
    let empty_dir = empty_scratch.vault();
    let (_eh, old_empty_key, elock, ec) = create_at(&empty_dir, Algorithm::DEFAULT, PAGES);
    drop(ec);
    let report = run(&empty_dir, &elock, &RekeyOptions::default(), None).unwrap();
    assert_eq!(report.reencrypted, 0);
    let opened = open_with(&empty_dir, &live_header(&empty_dir), &elock);
    assert!(opened.list().is_empty());
    drop(opened);
    assert!(
        !open_fails(&empty_dir, old_empty_key, &elock)
            .to_string()
            .is_empty()
    );
}

#[test]
fn rekey_rejects_weak_kdf_and_corrupt_source_page_leaves_live_vault_intact() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, _key, lock, c, id) = seeded(&dir, Algorithm::DEFAULT);
    let data_page = c.data_pages(&id)[0];
    drop(c);

    // Weak KDF option is refused before touching disk.
    let weak = RekeyOptions {
        kdf: Some(crate::KdfParams {
            mem_kib: 64,
            iterations: 1,
            parallelism: 1,
        }),
        ..RekeyOptions::default()
    };
    assert!(matches!(
        run(&dir, &lock, &weak, None).unwrap_err(),
        RekeyError::Vault(VaultError::WeakKdf)
    ));
    assert!(!leftover_temps(&dir));

    // Mid-copy cancellation (after progress starts) rolls back all temps.
    struct CancelAfterFirst {
        hits: AtomicUsize,
    }
    impl RekeyObserver for CancelAfterFirst {
        fn progress(&mut self, _done: u64, _total: u64) {
            self.hits.fetch_add(1, Ordering::SeqCst);
        }
        fn should_stop(&self) -> bool {
            self.hits.load(Ordering::SeqCst) >= 1
        }
    }
    let mut cancel_obs = CancelAfterFirst {
        hits: AtomicUsize::new(0),
    };
    let cancel_err = rekey_container(
        &dir,
        PW,
        &RekeyOptions::default(),
        &mut cancel_obs,
        None,
        &lock,
    )
    .unwrap_err();
    assert!(matches!(cancel_err, RekeyError::Cancelled));
    assert!(!leftover_temps(&dir));

    // Corrupt a source data page -> rekey fails and leaves original files intact.
    let pxc_path = dir.join(CONTAINER_FILE);
    let mut bytes = fs::read(&pxc_path).unwrap();
    let off = data_offset(PAGE, data_page) as usize + 50;
    bytes[off] ^= 0xff;
    fs::write(&pxc_path, &bytes).unwrap();
    let header_before = fs::read(dir.join(HEADER_FILE)).unwrap();

    assert!(run(&dir, &lock, &RekeyOptions::default(), None).is_err());
    assert!(!leftover_temps(&dir));
    assert_eq!(fs::read(dir.join(HEADER_FILE)).unwrap(), header_before);
    assert_eq!(live_header(&dir).to_bytes(), header.to_bytes());
}

#[test]
fn verify_temp_pair_streams_chunks_and_detects_tamper_and_length_mismatch() {
    let scratch = Scratch::new();
    let dir = scratch.vault();
    let (header, key, lock, mut c) = create_at(&dir, Algorithm::DEFAULT, 32);
    // Multi-page file spanning 5 data pages at PAGE = 1024, plus an empty file
    // and a folder, so verify_temp_pair exercises multiple chunked windows.
    let room = data_room(PAGE);
    let payload: Vec<u8> = (0..(room * 4 + 100)).map(|i| (i % 251) as u8).collect();
    let id = c.add(&lock, "big.bin", &payload).unwrap();
    c.add(&lock, "empty.bin", b"").unwrap();
    c.mkdir(&lock, "docs").unwrap();
    let last_ref = c
        .index
        .entries
        .iter()
        .find(|e| e.id == id)
        .unwrap()
        .pages
        .last()
        .unwrap()
        .clone();
    let mid_page = c.data_pages(&id)[2];
    let params = c.params.clone();
    drop(c);

    let pending_hdr = dir.join(PENDING_HEADER);
    let pending_ctr = dir.join(PENDING_CONTAINER);
    fs::copy(dir.join(HEADER_FILE), &pending_hdr).unwrap();
    let clean_ctr = fs::read(dir.join(CONTAINER_FILE)).unwrap();
    fs::write(&pending_ctr, &clean_ctr).unwrap();

    // Clean multi-page pending pair passes chunked verification.
    verify_temp_pair(&dir, key.duplicate(), &lock).unwrap();

    // 1) Tampering with a later data page is caught.
    let mut tampered = clean_ctr.clone();
    tampered[data_offset(PAGE, mid_page) as usize + 50] ^= 0xff;
    fs::write(&pending_ctr, &tampered).unwrap();
    let err = verify_temp_pair(&dir, key.duplicate(), &lock).unwrap_err();
    assert!(!err.to_string().is_empty());

    // 2) An authentic AEAD page whose stored payload length is shorter than the
    //    index size expects is caught as a length mismatch.
    let short_payload = &payload[(room * 4)..(room * 4 + 50)]; // 50 bytes instead of 100
    let mut plain = vec![0u8; 29 + room];
    plain[0] = KIND_DATA;
    plain[1..17].copy_from_slice(&id);
    plain[17..25].copy_from_slice(&((room * 4) as u64).to_le_bytes());
    plain[25..29].copy_from_slice(&(short_payload.len() as u32).to_le_bytes());
    plain[29..29 + short_payload.len()].copy_from_slice(short_payload);
    let mut no_log = None;
    let short_env = super::super::seal_page(
        &key,
        &params,
        KIND_DATA,
        last_ref.index,
        &last_ref.instance,
        &plain,
        &mut no_log,
    )
    .unwrap();
    let mut short_ctr = clean_ctr;
    let off = data_offset(PAGE, last_ref.index) as usize;
    short_ctr[off..off + PAGE as usize].copy_from_slice(&short_env);
    fs::write(&pending_ctr, &short_ctr).unwrap();
    let err = verify_temp_pair(&dir, unlock(&header, PW).unwrap(), &lock).unwrap_err();
    assert!(
        err.to_string().contains("expected length") || err.to_string().contains("length"),
        "unexpected error: {err}"
    );
}
