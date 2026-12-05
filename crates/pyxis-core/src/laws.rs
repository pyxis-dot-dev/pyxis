//! The laws in `LAWS.md`: rules Pyxis must never break, each checked here
//! as a property test (`proptest`). A property test runs one rule against
//! many generated inputs (sizes, keys, passwords, damage) and, if one
//! fails, shrinks it to a small example and prints it.
//!
//! Every test is named `lawNN_...` after its law in `LAWS.md`.
//!
//! Speed: Argon2 runs with the cheap test settings (64 KiB, 1 pass, inside
//! the allowed bounds) and containers use 1 KiB pages, so the default case
//! counts (64 to 256 per law) finish in about a second. Set
//! `PYXIS_LAWS_CASES=<n>` to run every law with `n` cases instead (a longer
//! soak before a release; 10000 takes about a minute).
//!
//! A failing law is a real bug: fix the code, never weaken the law.

use crate::chunked::{ChunkedReader, decrypt_stream, encrypt_stream};
use crate::cipher::{Algorithm, FILE_RANDOM_LEN, FileCipher, VaultKey, derive_aes_entry_key};
use crate::container::{self, Container, ContainerError, data_offset, payload_size};
use crate::rekey::{RekeyObserver, RekeyOptions, rekey_with_held_options};
use crate::store::{self, CONTAINER_FILE};
use crate::tags::Tags;
use crate::vault::{self, ContainerParams, Header, KeySlot, VaultError};
use crate::{KdfParams, single_file};
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::Config;
use std::collections::HashSet;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use zeroize::Zeroizing;

// ---- Shared setup ------------------------------------------------------------

/// Cheap Argon2 settings, inside the limits every reader accepts.
const CHEAP_KDF: KdfParams = KdfParams {
    mem_kib: 64,
    iterations: 1,
    parallelism: 1,
};
const PW: &[u8] = b"correct horse battery";
const PAGE: u32 = 1024;
const PAGES: u32 = 32;
const CHUNK_HEADER: usize = 25;
const TAG: usize = 16;

/// `default` cases, or `PYXIS_LAWS_CASES` when set. Failures are printed
/// (with the shrunk input), not saved to a regressions file.
fn config(default: u32) -> Config {
    let cases = std::env::var("PYXIS_LAWS_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default);
    Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    }
}

fn algorithm() -> impl Strategy<Value = Algorithm> {
    proptest::sample::select(Algorithm::ALL.to_vec())
}

fn vault_key(alg: Algorithm, master: [u8; 32]) -> VaultKey {
    VaultKey::new(alg, Zeroizing::new(master))
}

/// A chunk size and a plaintext whose length is often right at a chunk
/// boundary (k chunks, plus or minus one byte), including 0 bytes.
fn chunked_input() -> impl Strategy<Value = (u32, Vec<u8>)> {
    (1u32..=48).prop_flat_map(|cs| {
        let c = cs as i64;
        let len = prop_oneof![
            (0i64..=4, -1i64..=1).prop_map(move |(k, d)| (k * c + d).max(0) as usize),
            0usize..=(5 * cs as usize),
        ];
        (
            Just(cs),
            len.prop_flat_map(|n| proptest::collection::vec(any::<u8>(), n)),
        )
    })
}

fn seal(key: &VaultKey, id: &[u8; 16], data: &[u8], cs: u32) -> Vec<u8> {
    let mut out = Vec::new();
    encrypt_stream(key, id, &mut Cursor::new(data), &mut out, cs).unwrap();
    out
}

fn open(key: &VaultKey, id: &[u8; 16], file: &[u8]) -> Result<Vec<u8>, crate::chunked::ChunkError> {
    let mut out = Vec::new();
    decrypt_stream(key, id, &mut Cursor::new(file), &mut out).map(|()| out)
}

/// Byte ranges of the sealed chunks of a chunked file.
fn chunk_ranges(file_len: usize, cs: u32) -> Vec<std::ops::Range<usize>> {
    let sealed = cs as usize + TAG;
    let mut out = Vec::new();
    let mut start = CHUNK_HEADER;
    while start < file_len {
        let end = (start + sealed).min(file_len);
        out.push(start..end);
        start = end;
    }
    out
}

/// Rebuilds a chunked file from its header and the given chunks.
fn rebuild(file: &[u8], chunks: &[&[u8]]) -> Vec<u8> {
    let mut out = file[..CHUNK_HEADER].to_vec();
    for c in chunks {
        out.extend_from_slice(c);
    }
    out
}

/// "Never returns wrong plaintext": both readers must refuse the file.
fn refused_everywhere(key: &VaultKey, id: &[u8; 16], file: &[u8]) -> Result<(), TestCaseError> {
    prop_assert!(
        open(key, id, file).is_err(),
        "decrypt_stream accepted a changed file"
    );
    if let Ok(mut reader) = ChunkedReader::open(key, id, Cursor::new(file)) {
        let len = reader.plaintext_len() as usize;
        prop_assert!(
            reader.read_range(0, len).is_err(),
            "ChunkedReader read a changed file"
        );
    }
    Ok(())
}

/// A scratch folder, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pyxis-laws-{}-{}",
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

/// File sizes around the page payload boundary (k pages, +-1 byte).
fn page_sized_files(max_files: usize) -> impl Strategy<Value = Vec<Vec<u8>>> {
    let payload = payload_size(PAGE) as i64;
    let size = (0i64..=3, -1i64..=1).prop_map(move |(k, d)| (k * payload + d).max(0) as usize);
    proptest::collection::vec(
        size.prop_flat_map(|n| proptest::collection::vec(any::<u8>(), n)),
        1..=max_files,
    )
}

fn create(dir: &Path, alg: Algorithm) -> (Header, VaultKey, store::VaultLock, Container) {
    Container::create_for_tests(dir, PW, alg, PAGE, PAGES).unwrap()
}

fn reopen(
    dir: &Path,
    password: &[u8],
    lock: &store::VaultLock,
) -> Result<Container, ContainerError> {
    let header = store::read_header(dir)?;
    let key = vault::unlock(&header, password)?;
    Container::open(dir, key, lock)
}

fn container_params() -> ContainerParams {
    ContainerParams {
        vault_id: [7u8; 16],
        page_size: PAGE,
        page_count: PAGES,
    }
}

fn header_for(alg: Algorithm, master: &[u8; 32], password: &[u8]) -> Header {
    vault::wrap_container_header(alg, master, password, CHEAP_KDF, container_params()).unwrap()
}

/// Edits a byte of the container file in place.
fn edit_file(path: &Path, f: impl FnOnce(&mut Vec<u8>)) {
    let mut bytes = fs::read(path).unwrap();
    f(&mut bytes);
    fs::write(path, bytes).unwrap();
}

struct Quiet;
impl RekeyObserver for Quiet {}

/// Every file under `dir` (the vault folder and anything beside it).
fn all_file_bytes(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for entry in fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                todo.push(path);
            } else {
                out.push((path.clone(), fs::read(&path).unwrap()));
            }
        }
    }
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

// ---- Law 1: round trip ---------------------------------------------------------

proptest! {
    #![proptest_config(config(256))]

    /// Law 1 (streams): any size, chunk-boundary sizes and many chunks,
    /// under both algorithms, whole-file and random-access reads.
    #[test]
    fn law01_round_trip_chunked(
        alg in algorithm(),
        master in any::<[u8; 32]>(),
        id in any::<[u8; 16]>(),
        (cs, data) in chunked_input(),
        from in any::<Index>(),
        take in 0usize..100,
    ) {
        let key = vault_key(alg, master);
        let file = seal(&key, &id, &data, cs);
        prop_assert_eq!(open(&key, &id, &file).unwrap(), data.clone());
        let mut reader = ChunkedReader::open(&key, &id, Cursor::new(&file)).unwrap();
        prop_assert_eq!(reader.plaintext_len(), data.len() as u64);
        let start = if data.is_empty() { 0 } else { from.index(data.len()) };
        let end = (start + take).min(data.len());
        let got = reader.read_range(start as u64, take).unwrap();
        prop_assert_eq!(&got[..], &data[start..end]);
    }

    /// Law 1 (single-file format): password-encrypted files round-trip too.
    #[test]
    fn law01_round_trip_single_file(
        alg in algorithm(),
        data in proptest::collection::vec(any::<u8>(), 0..3000),
    ) {
        let mut sealed = Vec::new();
        single_file::encrypt(PW, alg, CHEAP_KDF, &mut Cursor::new(&data), &mut sealed).unwrap();
        let mut out = Vec::new();
        single_file::decrypt(PW, &mut Cursor::new(&sealed), &mut out).unwrap();
        prop_assert_eq!(out, data);
    }
}

proptest! {
    #![proptest_config(config(64))]

    /// Law 1 (container vault): files of 0 bytes, page-boundary sizes and
    /// several pages read back the same, before and after reopening.
    #[test]
    fn law01_round_trip_container(alg in algorithm(), files in page_sized_files(3)) {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (_h, _k, lock, mut c) = create(&dir, alg);
        let mut ids = Vec::new();
        for (i, data) in files.iter().enumerate() {
            ids.push(c.add(&lock, &format!("f{i}.bin"), data).unwrap());
        }
        for (id, data) in ids.iter().zip(&files) {
            prop_assert_eq!(&c.read(id).unwrap(), data);
        }
        drop(c);
        let c = reopen(&dir, PW, &lock).unwrap();
        for (id, data) in ids.iter().zip(&files) {
            prop_assert_eq!(&c.read(id).unwrap(), data);
        }
    }
}

// ---- Law 2: tamper detection -------------------------------------------------

#[derive(Debug, Clone)]
enum Tamper {
    Flip(Index, u8),
    Truncate(Index),
    Extend(Vec<u8>),
    SwapChunks(Index, Index),
}

fn tamper() -> impl Strategy<Value = Tamper> {
    prop_oneof![
        (any::<Index>(), 0u8..8).prop_map(|(i, b)| Tamper::Flip(i, b)),
        any::<Index>().prop_map(Tamper::Truncate),
        proptest::collection::vec(any::<u8>(), 1..40).prop_map(Tamper::Extend),
        (any::<Index>(), any::<Index>()).prop_map(|(a, b)| Tamper::SwapChunks(a, b)),
    ]
}

proptest! {
    #![proptest_config(config(256))]

    /// Law 2 (streams): flipping any bit, cutting the file short, adding
    /// bytes or reordering chunks is always refused.
    #[test]
    fn law02_tamper_is_detected_chunked(
        alg in algorithm(),
        master in any::<[u8; 32]>(),
        id in any::<[u8; 16]>(),
        (cs, data) in chunked_input(),
        change in tamper(),
    ) {
        let key = vault_key(alg, master);
        let file = seal(&key, &id, &data, cs);
        let changed = match change {
            Tamper::Flip(at, bit) => {
                let mut f = file.clone();
                let at = at.index(f.len());
                f[at] ^= 1 << bit;
                f
            }
            Tamper::Truncate(at) => file[..at.index(file.len())].to_vec(),
            Tamper::Extend(extra) => [file.clone(), extra].concat(),
            Tamper::SwapChunks(a, b) => {
                let ranges = chunk_ranges(file.len(), cs);
                let (a, b) = (a.index(ranges.len()), b.index(ranges.len()));
                if ranges.len() < 2 || a == b {
                    return Ok(()); // nothing to swap in a one-chunk file
                }
                let mut chunks: Vec<&[u8]> = ranges.iter().map(|r| &file[r.clone()]).collect();
                chunks.swap(a, b);
                rebuild(&file, &chunks)
            }
        };
        prop_assert_ne!(&changed, &file);
        refused_everywhere(&key, &id, &changed)?;
    }
}

proptest! {
    #![proptest_config(config(64))]

    /// Law 2 (container vault): after flipping any bit anywhere in
    /// vault.pxc, a file is either refused or read back exactly; a flip
    /// inside the file's own pages is always refused.
    #[test]
    fn law02_tamper_is_detected_container(
        alg in algorithm(),
        files in page_sized_files(1),
        at in any::<Index>(),
        bit in 0u8..8,
        in_own_page in any::<bool>(),
    ) {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (_h, _k, lock, mut c) = create(&dir, alg);
        let data = &files[0];
        let id = c.add(&lock, "photo.jpg", data).unwrap();
        let own: Vec<_> = c
            .data_pages(&id)
            .into_iter()
            .map(|p| data_offset(PAGE, p) as usize..(data_offset(PAGE, p) + u64::from(PAGE)) as usize)
            .collect();
        drop(c);
        let path = dir.join(CONTAINER_FILE);
        let mut pos = 0;
        edit_file(&path, |b| {
            // Half the time aim at the file's own pages, so that case is
            // hit often (a random spot is mostly free or index pages).
            let own_bytes: Vec<usize> = own.iter().flat_map(|r| r.clone()).collect();
            pos = if in_own_page && !own_bytes.is_empty() {
                own_bytes[at.index(own_bytes.len())]
            } else {
                at.index(b.len())
            };
            b[pos] ^= 1 << bit;
        });
        let result = reopen(&dir, PW, &lock).and_then(|c| c.read(&id));
        if own.iter().any(|r| r.contains(&pos)) {
            prop_assert!(result.is_err(), "a flipped bit in the file's own page was not caught");
        } else if let Ok(got) = result {
            prop_assert_eq!(&got, data, "wrong plaintext after a flip at {}", pos);
        }
    }
}

// ---- Law 3: no chunk swapping ------------------------------------------------

#[derive(Debug, Clone)]
enum Swap {
    /// Chunk i of another file (same key, same plaintext) put in its place.
    FromOtherFile(Index),
    /// Chunk i moved to position j.
    Move(Index, Index),
    /// A chunk repeated.
    Duplicate(Index),
    /// The final chunk dropped (the file ends on a chunk boundary).
    DropLast,
    /// The whole file read as another entry (another id).
    OtherId,
}

fn swap() -> impl Strategy<Value = Swap> {
    prop_oneof![
        any::<Index>().prop_map(Swap::FromOtherFile),
        (any::<Index>(), any::<Index>()).prop_map(|(a, b)| Swap::Move(a, b)),
        any::<Index>().prop_map(Swap::Duplicate),
        Just(Swap::DropLast),
        Just(Swap::OtherId),
    ]
}

proptest! {
    #![proptest_config(config(256))]

    /// Law 3 (streams): chunks only open in their own file, at their own
    /// position, and the final chunk can't be dropped.
    #[test]
    fn law03_chunks_cannot_move_chunked(
        alg in algorithm(),
        master in any::<[u8; 32]>(),
        id in any::<[u8; 16]>(),
        other_id in any::<[u8; 16]>(),
        cs in 1u32..=32,
        extra in 1usize..200,
        how in swap(),
    ) {
        // At least two chunks, so there is something to move.
        let data: Vec<u8> = (0..cs as usize * 2 + extra).map(|i| (i % 251) as u8).collect();
        let key = vault_key(alg, master);
        let file = seal(&key, &id, &data, cs);
        let other = seal(&key, &id, &data, cs); // same key, id and plaintext
        let ranges = chunk_ranges(file.len(), cs);
        let chunks: Vec<&[u8]> = ranges.iter().map(|r| &file[r.clone()]).collect();
        let (changed, read_as) = match how {
            Swap::FromOtherFile(i) => {
                let i = i.index(chunks.len());
                let theirs = chunk_ranges(other.len(), cs);
                let mut mixed = chunks.clone();
                mixed[i] = &other[theirs[i].clone()];
                (rebuild(&file, &mixed), id)
            }
            Swap::Move(a, b) => {
                let (a, b) = (a.index(chunks.len()), b.index(chunks.len()));
                if a == b {
                    return Ok(());
                }
                let mut moved = chunks.clone();
                let c = moved.remove(a);
                moved.insert(b, c);
                (rebuild(&file, &moved), id)
            }
            Swap::Duplicate(i) => {
                let i = i.index(chunks.len());
                let mut dup = chunks.clone();
                dup.insert(i, chunks[i]);
                (rebuild(&file, &dup), id)
            }
            Swap::DropLast => (rebuild(&file, &chunks[..chunks.len() - 1]), id),
            Swap::OtherId => {
                if other_id == id {
                    return Ok(());
                }
                (file.clone(), other_id)
            }
        };
        refused_everywhere(&key, &read_as, &changed)?;
    }
}

proptest! {
    #![proptest_config(config(64))]

    /// Law 3 (container vault): a page swapped with another page of the
    /// same file, or replaced by the same position of another file with
    /// the same contents, is refused.
    #[test]
    fn law03_pages_cannot_move_container(
        alg in algorithm(),
        pages in 2u32..=3,
        from_other_file in any::<bool>(),
        a in any::<Index>(),
        b in any::<Index>(),
    ) {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (_h, _k, lock, mut c) = create(&dir, alg);
        let data: Vec<u8> = (0..payload_size(PAGE) * pages).map(|i| (i % 251) as u8).collect();
        let mine = c.add(&lock, "mine.bin", &data).unwrap();
        let theirs = c.add(&lock, "theirs.bin", &data).unwrap();
        let my_pages = c.data_pages(&mine);
        let their_pages = c.data_pages(&theirs);
        drop(c);
        let page = |p: u32| data_offset(PAGE, p) as usize..(data_offset(PAGE, p) + u64::from(PAGE)) as usize;
        let i = a.index(my_pages.len());
        let source = if from_other_file {
            their_pages[i]
        } else {
            let j = b.index(my_pages.len());
            if i == j {
                return Ok(());
            }
            my_pages[j]
        };
        edit_file(&dir.join(CONTAINER_FILE), |bytes| {
            let copy = bytes[page(source)].to_vec();
            bytes[page(my_pages[i])].copy_from_slice(&copy);
        });
        let c = reopen(&dir, PW, &lock).unwrap();
        prop_assert!(c.read(&mine).is_err(), "a moved page was accepted");
    }
}

// ---- Law 4: unique nonces ----------------------------------------------------

proptest! {
    #![proptest_config(config(128))]

    /// Law 4 (streams): across many files under one key (even the same
    /// entry id and plaintext), no (key, nonce) pair is used twice.
    #[test]
    fn law04_nonces_never_repeat_chunked(
        alg in algorithm(),
        master in any::<[u8; 32]>(),
        id in any::<[u8; 16]>(),
        files in 2usize..24,
        cs in 1u32..=16,
        len in 0usize..64,
    ) {
        let key = vault_key(alg, master);
        let data = vec![0u8; len];
        let mut used = HashSet::new();
        for _ in 0..files {
            let file = seal(&key, &id, &data, cs);
            let random: [u8; FILE_RANDOM_LEN] = file[9..25].try_into().unwrap();
            // The key that actually seals the chunks: the master key for
            // XChaCha, a per-file HKDF key for AES-GCM.
            let sealing_key = match alg {
                Algorithm::XChaCha20Poly1305 => master,
                Algorithm::Aes256Gcm => *derive_aes_entry_key(&master, &random, &id),
            };
            let cipher = FileCipher::new(&key, &id, &random);
            for index in 0..chunk_ranges(file.len(), cs).len() as u64 {
                prop_assert!(
                    used.insert((sealing_key, cipher.nonce(index))),
                    "a (key, nonce) pair was used twice"
                );
            }
        }
    }
}

proptest! {
    #![proptest_config(config(64))]

    /// Law 4 (container vault): every page ever written (data, index,
    /// superblock, dummy) used a fresh random R, so every page key is
    /// used for exactly one message. Checked over adds, deletes, renames
    /// and tag changes, and on the pages left in the file.
    #[test]
    fn law04_page_randoms_never_repeat_container(
        alg in algorithm(),
        files in page_sized_files(4),
        delete_first in any::<bool>(),
    ) {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (_h, _k, lock, mut c) = create(&dir, alg);
        let mut ids = Vec::new();
        for (i, data) in files.iter().enumerate() {
            ids.push(c.add(&lock, &format!("f{i}.bin"), data).unwrap());
        }
        c.rename(&lock, &ids[0], "renamed.bin").unwrap();
        c.update_tags(&lock, |t: &mut Tags| t.add(&ids, "trip")).unwrap();
        if delete_first {
            c.delete(&lock, &ids[0]).unwrap();
        }
        let written = c.written_randoms().to_vec();
        let distinct: HashSet<_> = written.iter().collect();
        prop_assert_eq!(distinct.len(), written.len(), "a page random R was reused");
        let pages = 2 + c.page_count();
        drop(c);
        let bytes = fs::read(dir.join(CONTAINER_FILE)).unwrap();
        let on_disk: HashSet<_> = (0..pages as usize)
            .map(|i| &bytes[i * PAGE as usize..i * PAGE as usize + FILE_RANDOM_LEN])
            .collect();
        prop_assert_eq!(on_disk.len(), pages as usize, "two pages on disk share an R");
    }
}

// ---- Law 5: wrong password fails ---------------------------------------------

fn wrong_password() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..40),
        // Near misses: one byte changed, one byte cut, one byte added.
        (any::<Index>(), 1u8..=255).prop_map(|(i, x)| {
            let mut p = PW.to_vec();
            p[i.index(PW.len())] ^= x;
            p
        }),
        any::<Index>().prop_map(|i| {
            let mut p = PW.to_vec();
            p.remove(i.index(PW.len()));
            p
        }),
        any::<u8>().prop_map(|x| [PW, &[x]].concat()),
    ]
}

proptest! {
    #![proptest_config(config(128))]

    /// Law 5: any other password is refused, with the one error that
    /// doesn't say whether the password or the file was wrong. It never
    /// yields a key.
    #[test]
    fn law05_wrong_password_is_refused(
        alg in algorithm(),
        master in any::<[u8; 32]>(),
        wrong in wrong_password(),
    ) {
        prop_assume!(wrong != PW);
        let header = header_for(alg, &master, PW);
        prop_assert_eq!(
            vault::unlock(&header, &wrong).map(|_| ()),
            Err(VaultError::WrongPasswordOrCorrupted)
        );
        // The single-file format too.
        let mut sealed = Vec::new();
        single_file::encrypt(PW, alg, CHEAP_KDF, &mut Cursor::new(b"secret"), &mut sealed).unwrap();
        let mut out = Vec::new();
        prop_assert!(single_file::decrypt(&wrong, &mut Cursor::new(&sealed), &mut out).is_err());
    }
}

// ---- Law 6: key wrap round trip ----------------------------------------------

fn new_password() -> impl Strategy<Value = Vec<u8>> {
    // Any bytes that pass the length rule (8 characters if UTF-8, else 8
    // bytes): a few UTF-8 sequences make 8+ bytes but fewer characters.
    proptest::collection::vec(any::<u8>(), 8..32).prop_filter("passes the new-password rule", |p| {
        crate::new_password_ok(p)
    })
}

proptest! {
    #![proptest_config(config(128))]

    /// Law 6 (header): unlocking returns exactly the wrapped master key,
    /// and a password change re-wraps that same key (old password refused).
    #[test]
    fn law06_key_wrap_round_trip(
        alg in algorithm(),
        master in any::<[u8; 32]>(),
        new_pw in new_password(),
    ) {
        prop_assume!(new_pw != PW);
        let header = header_for(alg, &master, PW);
        let key = vault::unlock(&header, PW).unwrap();
        prop_assert_eq!(key.master(), &master);
        prop_assert_eq!(key.algorithm(), alg);
        let changed = vault::change_password(&header, PW, &new_pw).unwrap();
        let rewrapped = vault::unlock(&changed, &new_pw).unwrap();
        prop_assert_eq!(rewrapped.master(), &master);
        prop_assert!(vault::unlock(&changed, PW).is_err());
        prop_assert_eq!(changed.container(), header.container());
    }
}

proptest! {
    #![proptest_config(config(128))]

    /// Law 6 (container vault): after a password change and then a full
    /// rekey (new master key), every file still reads back the same, and
    /// the old master key no longer opens the vault.
    #[test]
    fn law06_password_change_and_rekey_keep_files_readable(
        alg in algorithm(),
        files in page_sized_files(3),
        new_pw in new_password(),
    ) {
        prop_assume!(new_pw != PW);
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (_h, old_key, lock, mut c) = create(&dir, alg);
        let mut ids = Vec::new();
        for (i, data) in files.iter().enumerate() {
            ids.push(c.add(&lock, &format!("f{i}.bin"), data).unwrap());
        }
        c.change_password(&lock, PW, &new_pw, None).unwrap();
        drop(c);
        prop_assert!(reopen(&dir, PW, &lock).is_err(), "old password still opens");
        let c = reopen(&dir, &new_pw, &lock).unwrap();
        for (id, data) in ids.iter().zip(&files) {
            prop_assert_eq!(&c.read(id).unwrap(), data);
        }
        drop(c);

        rekey_with_held_options(&lock, &dir, &new_pw, &RekeyOptions::default(), &mut Quiet).unwrap();
        let c = reopen(&dir, &new_pw, &lock).unwrap();
        for (id, data) in ids.iter().zip(&files) {
            prop_assert_eq!(&c.read(id).unwrap(), data);
        }
        drop(c);
        prop_assert!(Container::open(&dir, old_key, &lock).is_err(), "old master key still opens");
    }
}

// ---- Law 7: header integrity -------------------------------------------------

#[derive(Debug, Clone)]
enum HeaderEdit {
    /// Any bit of the stored header.
    FlipBit(Index, u8),
    /// One byte inserted or removed anywhere.
    Insert(Index, u8),
    Remove(Index),
    /// Field edits, then written out without a new MAC.
    Algorithm,
    Kdf(u32, u32),
    PageSize(u32),
    PageCount(u32),
    VaultId(Index),
    Salt(Index),
    Wrapped(Index),
    ExtraSlot(Vec<u8>),
    Extension(u16, Vec<u8>),
}

fn header_edit() -> impl Strategy<Value = HeaderEdit> {
    prop_oneof![
        (any::<Index>(), 0u8..8).prop_map(|(i, b)| HeaderEdit::FlipBit(i, b)),
        (any::<Index>(), any::<u8>()).prop_map(|(i, b)| HeaderEdit::Insert(i, b)),
        any::<Index>().prop_map(HeaderEdit::Remove),
        Just(HeaderEdit::Algorithm),
        (8u32..=1024, 1u32..=4).prop_map(|(m, i)| HeaderEdit::Kdf(m, i)),
        (1024u32..=8192).prop_map(HeaderEdit::PageSize),
        (8u32..=4096).prop_map(HeaderEdit::PageCount),
        any::<Index>().prop_map(HeaderEdit::VaultId),
        any::<Index>().prop_map(HeaderEdit::Salt),
        any::<Index>().prop_map(HeaderEdit::Wrapped),
        proptest::collection::vec(any::<u8>(), 0..40).prop_map(HeaderEdit::ExtraSlot),
        (
            (0u16..0x8000),
            proptest::collection::vec(any::<u8>(), 0..40)
        )
            .prop_map(|(k, v)| HeaderEdit::Extension(k, v)),
    ]
}

/// The header bytes after `edit`. Field edits keep the old MAC.
fn edited_header_bytes(header: &Header, edit: &HeaderEdit) -> Vec<u8> {
    let mut bytes = header.to_bytes();
    let mut h = header.clone();
    let slot = |h: &mut Header| match &mut h.slots[0] {
        KeySlot::Password(p) => p.clone(),
        KeySlot::Other { .. } => unreachable!("the first slot is the password slot"),
    };
    let set_slot = |h: &mut Header, p| h.slots[0] = KeySlot::Password(p);
    match edit {
        HeaderEdit::FlipBit(i, b) => {
            let at = i.index(bytes.len());
            bytes[at] ^= 1 << b;
            return bytes;
        }
        HeaderEdit::Insert(i, b) => {
            bytes.insert(i.index(bytes.len() + 1), *b);
            return bytes;
        }
        HeaderEdit::Remove(i) => {
            bytes.remove(i.index(bytes.len()));
            return bytes;
        }
        HeaderEdit::Algorithm => {
            h.algorithm = match h.algorithm {
                Algorithm::XChaCha20Poly1305 => Algorithm::Aes256Gcm,
                Algorithm::Aes256Gcm => Algorithm::XChaCha20Poly1305,
            };
        }
        HeaderEdit::Kdf(mem, iterations) => {
            let mut p = slot(&mut h);
            p.kdf = KdfParams {
                mem_kib: *mem,
                iterations: *iterations,
                parallelism: 1,
            };
            set_slot(&mut h, p);
        }
        HeaderEdit::PageSize(v) => h.container.page_size = *v,
        HeaderEdit::PageCount(v) => h.container.page_count = *v,
        HeaderEdit::VaultId(i) => h.container.vault_id[i.index(16)] ^= 1,
        HeaderEdit::Salt(i) => {
            let mut p = slot(&mut h);
            p.salt[i.index(p.salt.len())] ^= 1;
            set_slot(&mut h, p);
        }
        HeaderEdit::Wrapped(i) => {
            let mut p = slot(&mut h);
            p.wrapped[i.index(p.wrapped.len())] ^= 1;
            set_slot(&mut h, p);
        }
        HeaderEdit::ExtraSlot(body) => h.slots.push(KeySlot::Other {
            kind: vault::SLOT_RECOVERY,
            body: body.clone(),
        }),
        HeaderEdit::Extension(kind, value) => h.extensions.push(vault::Extension {
            kind: *kind,
            value: value.clone(),
        }),
    }
    h.to_bytes()
}

proptest! {
    #![proptest_config(config(256))]

    /// Law 7: any change to the stored header (algorithm, KDF settings,
    /// key slots, container settings, extensions, version, any bit) is
    /// refused: either it no longer parses, or its MAC no longer verifies
    /// with the real master key, so the vault won't open with it.
    #[test]
    fn law07_header_changes_are_caught(
        alg in algorithm(),
        master in any::<[u8; 32]>(),
        edit in header_edit(),
    ) {
        let header = header_for(alg, &master, PW);
        let key = vault_key(alg, master);
        prop_assert!(header.verify_mac(&key).is_ok());
        let bytes = edited_header_bytes(&header, &edit);
        prop_assume!(bytes != header.to_bytes());
        if let Ok(parsed) = Header::from_bytes(&bytes) {
            prop_assert!(
                parsed.verify_mac(&key).is_err(),
                "a changed header still verifies: {:?}", edit
            );
        }
    }
}

// ---- Law 8: safe parsing -----------------------------------------------------

/// Garbage, sometimes behind a valid-looking start so the parser gets deep.
fn garbage_after(prefix: Vec<u8>, max: usize) -> impl Strategy<Value = Vec<u8>> {
    (
        any::<bool>(),
        proptest::collection::vec(any::<u8>(), 0..max),
    )
        .prop_map(move |(keep, tail)| {
            if keep {
                [prefix.clone(), tail].concat()
            } else {
                tail
            }
        })
}

/// Little-endian length fields that lie (0, small, huge, all ones).
fn lying_u32() -> impl Strategy<Value = u32> {
    prop_oneof![
        Just(0),
        Just(u32::MAX),
        Just(u32::MAX / 2),
        0u32..64,
        any::<u32>()
    ]
}

proptest! {
    #![proptest_config(config(256))]

    /// Law 8 (header): random bytes, and real headers with a field
    /// overwritten by a lying length, give an error, never a panic.
    #[test]
    fn law08_header_parser_never_panics(
        junk in garbage_after(b"PYXH\x03".to_vec(), 600),
        alg in algorithm(),
        at in any::<Index>(),
        lie in lying_u32(),
    ) {
        let _ = Header::from_bytes(&junk);
        let mut real = header_for(alg, &[1u8; 32], PW).to_bytes();
        let at = at.index(real.len() - 3);
        real[at..at + 4].copy_from_slice(&lie.to_le_bytes());
        let _ = Header::from_bytes(&real);
    }

    /// Law 8 (container superblock and index, after decryption): random
    /// contents, including lying counts and lengths, give an error.
    #[test]
    fn law08_superblock_and_index_parsers_never_panic(
        tail in proptest::collection::vec(any::<u8>(), 0..1200),
        count in lying_u32(),
        generation in any::<u64>(),
    ) {
        let params = container_params();
        let mut sb = b"PXSB\x01".to_vec();
        sb.extend_from_slice(&params.vault_id);
        sb.extend_from_slice(&generation.to_le_bytes());
        sb.extend_from_slice(&count.to_le_bytes());
        sb.extend_from_slice(&tail);
        let _ = container::decode_superblock(&params, &sb);
        let _ = container::decode_superblock(&params, &tail);
        for version in [1u8, 2, 3] {
            let mut ix = b"PXCI".to_vec();
            ix.push(version);
            ix.extend_from_slice(&params.vault_id);
            ix.extend_from_slice(&generation.to_le_bytes());
            ix.extend_from_slice(&count.to_le_bytes());
            ix.extend_from_slice(&tail);
            let _ = container::decode_index(&params, generation, &ix);
        }
        let _ = container::decode_index(&params, generation, &tail);
        let _ = Tags::decode_plain(&tail);
    }

    /// Law 8 (chunked files and single-file prefixes): garbage with a
    /// valid-looking start, and any chunk size, gives an error.
    #[test]
    fn law08_chunked_and_single_file_parsers_never_panic(
        alg in algorithm(),
        chunk_size in lying_u32(),
        tail in proptest::collection::vec(any::<u8>(), 0..300),
        prefix in any::<[u8; single_file::PREFIX_LEN]>(),
    ) {
        let key = vault_key(alg, [5u8; 32]);
        let id = [6u8; 16];
        let mut file = b"PXCK".to_vec();
        file.push(alg.id());
        // Any stated chunk size: 0 and anything over the format's 16 MiB
        // cap are refused before a buffer is allocated.
        file.extend_from_slice(&chunk_size.to_le_bytes());
        file.extend_from_slice(&tail);
        let _ = open(&key, &id, &file);
        let _ = ChunkedReader::open(&key, &id, Cursor::new(&file));
        let _ = open(&key, &id, &tail);
        let _ = single_file::Prefix::parse(&prefix);
        let mut out = Vec::new();
        let _ = single_file::decrypt(PW, &mut Cursor::new([&prefix[..], &tail].concat()), &mut out);
    }
}

// ---- Law 9: KDF limits -------------------------------------------------------

fn kdf_value(max: u32) -> impl Strategy<Value = u32> {
    prop_oneof![
        Just(0),
        Just(1),
        Just(max),
        Just(max + 1),
        Just(u32::MAX),
        0u32..=max + 2,
        any::<u32>()
    ]
}

fn any_kdf() -> impl Strategy<Value = KdfParams> {
    (
        kdf_value(KdfParams::MAX_MEM_KIB),
        kdf_value(KdfParams::MAX_ITERATIONS),
        kdf_value(KdfParams::MAX_PARALLELISM),
    )
        .prop_map(|(mem_kib, iterations, parallelism)| KdfParams {
            mem_kib,
            iterations,
            parallelism,
        })
}

proptest! {
    #![proptest_config(config(256))]

    /// Law 9: Argon2 settings outside the bounds are refused before Argon2
    /// runs (vault header, single-file prefix, single-file encrypt), and
    /// settings inside them can always run.
    #[test]
    fn law09_kdf_limits_are_enforced(kdf in any_kdf(), alg in algorithm()) {
        if kdf.is_acceptable() {
            prop_assert!(kdf.mem_kib <= KdfParams::MAX_MEM_KIB);
            prop_assert!((1..=KdfParams::MAX_ITERATIONS).contains(&kdf.iterations));
            prop_assert!((1..=KdfParams::MAX_PARALLELISM).contains(&kdf.parallelism));
            prop_assert!(
                argon2::Params::new(kdf.mem_kib, kdf.iterations, kdf.parallelism, Some(32)).is_ok(),
                "accepted settings that Argon2 can't run: {:?}", kdf
            );
            return Ok(());
        }
        // A header carrying these settings (as a hostile file would).
        let mut header = header_for(alg, &[2u8; 32], PW);
        if let KeySlot::Password(p) = &mut header.slots[0] {
            p.kdf = kdf;
        }
        prop_assert_eq!(
            Header::from_bytes(&header.to_bytes()).map(|_| ()),
            Err(VaultError::KdfOutOfRange(kdf))
        );
        prop_assert_eq!(vault::unlock(&header, PW).map(|_| ()), Err(VaultError::KdfOutOfRange(kdf)));
        // The single-file format.
        let prefix = single_file::Prefix { algorithm: alg, kdf, salt: [3u8; 16] };
        prop_assert!(single_file::Prefix::parse(&prefix.to_bytes()).is_none());
        let mut out = Vec::new();
        prop_assert!(single_file::encrypt(PW, alg, kdf, &mut Cursor::new(b"x"), &mut out).is_err());
    }
}

// ---- Law 10: names stay hidden ---------------------------------------------

/// Names with letters, digits and some non-ASCII characters, long enough
/// that finding one in random ciphertext by chance is out of the question.
fn secret_name() -> impl Strategy<Value = String> {
    let chars: Vec<char> =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789éüß日本語 -_"
            .chars()
            .collect();
    proptest::collection::vec(proptest::sample::select(chars), 6..16)
        .prop_map(|c| c.into_iter().collect::<String>().trim().to_string())
        .prop_filter("long enough", |s| s.len() >= 6)
}

proptest! {
    #![proptest_config(config(64))]

    /// Law 10: no file name, folder name, old name after a rename, or tag
    /// appears in any byte of any file in the vault folder.
    #[test]
    fn law10_names_never_reach_disk(
        alg in algorithm(),
        folder in secret_name(),
        names in proptest::collection::vec(secret_name(), 1..4),
        renamed in secret_name(),
        tag in secret_name(),
    ) {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (_h, _k, lock, mut c) = create(&dir, alg);
        c.mkdir(&lock, &folder).unwrap();
        let mut ids = Vec::new();
        for (i, name) in names.iter().enumerate() {
            // Same name twice is refused by the vault; make each unique.
            let path = format!("{folder}/{i}{name}.jpg");
            ids.push(c.add(&lock, &path, b"pixels").unwrap());
        }
        c.rename(&lock, &ids[0], &format!("{folder}/{renamed}.png")).unwrap();
        c.update_tags(&lock, |t: &mut Tags| t.add(&ids, &tag)).unwrap();
        drop(c);
        let mut secrets: Vec<String> = vec![folder.clone(), renamed.clone(), tag.clone()];
        secrets.extend(names.iter().cloned());
        for (path, bytes) in all_file_bytes(&scratch.0) {
            for secret in &secrets {
                prop_assert!(
                    !contains(&bytes, secret.as_bytes()),
                    "{:?} appears in {}", secret, path.display()
                );
            }
        }
    }
}
