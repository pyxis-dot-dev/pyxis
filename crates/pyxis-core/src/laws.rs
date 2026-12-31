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
use crate::container::packs::tests::place::{Fault, Shore, open_in};
use crate::container::packs::tests::remote::{Answer, Server, mirror, open_from};
use crate::container::packs::tests::{Files, Vault, World, clean::Fleet, on_disk, put};
use crate::container::{
    self, Container, ContainerError, CrashAt, OtherCopy, SuperblockHealth, data_offset,
    data_payload_bytes, payload_size, slot_offset,
};
use crate::quick::{
    KEYSTORE_IV_LEN, KEYSTORE_SEALED_LEN, KeyLevel, QUICK_LEN, QuickBinding, QuickBlob, QuickError,
    header_hash,
};
use crate::rekey::{RekeyObserver, RekeyOptions, rekey_with_held_options};
use crate::repair::{self, Look, REPAIR_FILE, Repaired};
use crate::store::{self, CONTAINER_FILE, HEADER_FILE};
use crate::tags::Tags;
use crate::vault::{self, ContainerParams, Header, KeySlot, VaultError, clean_entry_path};
use crate::{KdfParams, single_file};
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::Config;
use std::collections::{BTreeSet, HashSet};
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

/// A vault in one of the two layouts.
fn create_any(dir: &Path, alg: Algorithm, in_packs: bool) -> (store::VaultLock, Container) {
    let (_h, _k, lock, mut c) = if in_packs {
        Container::create_packs_for_tests(dir, PW, alg, PAGE, true).unwrap()
    } else {
        create(dir, alg)
    };
    c.set_auto_grow(true);
    (lock, c)
}

/// The files of a pack vault with this ending.
fn pack_files(dir: &Path, ending: &str) -> Vec<PathBuf> {
    let mut files = all_files(dir);
    files.retain(|path| path.extension().is_some_and(|e| e == ending));
    files.sort();
    files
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
        layout: vault::Layout::SingleFile,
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
fn all_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for entry in fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                todo.push(path);
            } else {
                out.push(path);
            }
        }
    }
    out
}

/// Every file under `dir` with its content. No vault in there may be open:
/// Windows does not let anyone read a lock file that is held.
fn all_file_bytes(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let files = all_files(dir).into_iter();
    files
        .map(|path| (path.clone(), fs::read(&path).unwrap()))
        .collect()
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
        // CHEAP_KDF is below the new-file floor; fixtures use the test-only
        // bypass (the public encrypt is proven to reject it in law09).
        single_file::encrypt_for_tests(PW, alg, CHEAP_KDF, &mut Cursor::new(&data), &mut sealed)
            .unwrap();
        let mut out = Vec::new();
        single_file::decrypt(PW, &mut Cursor::new(&sealed), &mut out).unwrap();
        prop_assert_eq!(out, data);
    }
}

proptest! {
    #![proptest_config(config(64))]

    /// Law 1 (container vault): files of 0 bytes, page-boundary sizes and
    /// several pages read back the same (whole-file and random-access slices),
    /// before and after reopening.
    #[test]
    fn law01_round_trip_container(
        alg in algorithm(),
        files in page_sized_files(3),
        from in any::<Index>(),
        take in 0usize..1500,
        streamed in proptest::collection::vec(any::<bool>(), 3),
        step in 1usize..1500,
        in_packs in any::<bool>(),
    ) {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (lock, mut c) = create_any(&dir, alg, in_packs);
        let mut ids = Vec::new();
        for (i, data) in files.iter().enumerate() {
            let name = format!("f{i}.bin");
            if streamed[i % streamed.len()] {
                // Length not known up front: written in `step`-byte pieces.
                let sid = c.stream_begin(&lock, &name, None).unwrap();
                for piece in data.chunks(step) {
                    c.stream_write(&lock, sid, piece).unwrap();
                }
                ids.push(c.stream_finish(&lock, sid).unwrap());
            } else {
                ids.push(c.add(&lock, &name, data).unwrap());
            }
        }
        for (id, data) in ids.iter().zip(&files) {
            prop_assert_eq!(&*c.read(id).unwrap(), data);
            let start = if data.is_empty() { 0 } else { from.index(data.len()) };
            let end = (start + take).min(data.len());
            prop_assert_eq!(
                &*c.read_range(id, start as u64, take as u64).unwrap(),
                &data[start..end]
            );
        }
        drop(c);
        let c = reopen(&dir, PW, &lock).unwrap();
        for (id, data) in ids.iter().zip(&files) {
            prop_assert_eq!(&*c.read(id).unwrap(), data);
            let start = if data.is_empty() { 0 } else { from.index(data.len()) };
            let end = (start + take).min(data.len());
            prop_assert_eq!(
                &*c.read_range(id, start as u64, take as u64).unwrap(),
                &data[start..end]
            );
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
                if ranges.len() < 2 {
                    return Ok(()); // nothing to swap in a one-chunk file
                }
                let a = a.index(ranges.len());
                let step = 1 + b.index(ranges.len() - 1);
                let b = (a + step) % ranges.len();
                let mut chunks: Vec<&[u8]> = ranges.iter().map(|r| &file[r.clone()]).collect();
                chunks.swap(a, b);
                rebuild(&file, &chunks)
            }
        };
        prop_assert_ne!(&changed, &file);
        refused_everywhere(&key, &id, &changed)?;
    }

    /// Law 2 (single-file PXSF): flipping any bit (prefix or body), truncating,
    /// or appending trailing bytes is always refused.
    #[test]
    fn law02_tamper_is_detected_single_file(
        alg in algorithm(),
        data in proptest::collection::vec(any::<u8>(), 0..512),
        at in any::<Index>(),
        bit in 0u8..8,
        mode in 0u8..3,
        extra in proptest::collection::vec(any::<u8>(), 1..24),
    ) {
        let mut sealed = Vec::new();
        // CHEAP_KDF is below the new-file floor; fixtures use the test-only
        // bypass (the public encrypt is proven to reject it in law09).
        single_file::encrypt_for_tests(PW, alg, CHEAP_KDF, &mut Cursor::new(&data), &mut sealed)
            .unwrap();
        let changed = match mode {
            0 => {
                let mut f = sealed.clone();
                let i = at.index(f.len());
                f[i] ^= 1 << bit;
                f
            }
            1 => sealed[..at.index(sealed.len())].to_vec(),
            _ => [sealed.clone(), extra].concat(),
        };
        prop_assert_ne!(&changed, &sealed);
        let mut out = Vec::new();
        prop_assert!(
            single_file::decrypt(PW, &mut Cursor::new(&changed), &mut out).is_err(),
            "single_file::decrypt accepted tampered input (mode={mode})"
        );
    }
}

proptest! {
    #![proptest_config(config(64))]

    /// Law 2 (container vault): after flipping any bit anywhere in vault.pxc,
    /// truncating it, or appending extra bytes, a file is either refused or
    /// read back exactly; a flip inside the file's own pages is always refused.
    #[test]
    fn law02_tamper_is_detected_container(
        alg in algorithm(),
        files in page_sized_files(1),
        at in any::<Index>(),
        bit in 0u8..8,
        kind in 0u8..4,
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
        let mut hit_own = false;
        edit_file(&path, |b| {
            match kind {
                // 0: flip inside the file's own page (if non-empty)
                0 => {
                    let own_bytes: Vec<usize> = own.iter().flat_map(|r| r.clone()).collect();
                    let pos = if !own_bytes.is_empty() {
                        hit_own = true;
                        own_bytes[at.index(own_bytes.len())]
                    } else {
                        at.index(b.len())
                    };
                    b[pos] ^= 1 << bit;
                }
                // 1: flip anywhere in vault.pxc
                1 => {
                    let pos = at.index(b.len());
                    hit_own = own.iter().any(|r| r.contains(&pos));
                    b[pos] ^= 1 << bit;
                }
                // 2: truncate vault.pxc
                2 => {
                    let cut = at.index(b.len());
                    b.truncate(cut);
                    hit_own = true;
                }
                // 3: append trailing bytes
                _ => {
                    b.extend_from_slice(&[0x55; 17]);
                }
            }
        });
        let result = reopen(&dir, PW, &lock).and_then(|c| c.read(&id));
        if hit_own {
            prop_assert!(result.is_err(), "tamper (kind={}) in own page or truncation was not caught", kind);
        } else if let Ok(got) = result {
            prop_assert_eq!(&*got, data, "wrong plaintext after tamper kind={}", kind);
        }
    }
}

proptest! {
    #![proptest_config(config(64))]

    /// Law 2 (pack vault): after flipping any bit in any file of the vault
    /// folder, cutting it short, or adding bytes at its end, a file is refused
    /// or reads back exactly, and a flip in its own page is always refused.
    #[test]
    fn law02_tamper_is_detected_packs(
        alg in algorithm(),
        files in page_sized_files(1),
        which in any::<Index>(),
        at in any::<Index>(),
        bit in 0u8..8,
        kind in 0u8..4,
    ) {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (lock, mut c) = create_any(&dir, alg, true);
        let data = &files[0];
        let id = c.add(&lock, "photo.jpg", data).unwrap();
        let own = c.pack_pages_for_test(&id);
        drop(c);
        // 0: flip in a page of the file; 1: flip anywhere; 2: cut; 3: add.
        let hits_own = kind == 0 && !own.is_empty();
        if hits_own {
            let (path, page) = &own[which.index(own.len())];
            let pos = *page as usize * PAGE as usize + at.index(PAGE as usize);
            edit_file(path, |b| b[pos] ^= 1 << bit);
        } else {
            let mut paths = pack_files(&dir, "pxp");
            paths.extend(pack_files(&dir, "pxr"));
            edit_file(which.get(&paths), |b| match kind {
                0 | 1 => {
                    let pos = at.index(b.len());
                    b[pos] ^= 1 << bit;
                }
                2 => b.truncate(at.index(b.len())),
                _ => b.extend_from_slice(&[0x55; 17]),
            });
        }
        let result = reopen(&dir, PW, &lock).and_then(|c| c.read(&id));
        if hits_own {
            prop_assert!(result.is_err(), "a changed page was accepted");
        } else if let Ok(got) = result {
            prop_assert_eq!(&*got, data, "wrong plaintext after kind {}", kind);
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
                let a = a.index(chunks.len());
                let step = 1 + b.index(chunks.len() - 1);
                let b = (a + step) % chunks.len();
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
    /// same file, replaced by the same position of another file with the
    /// same contents, replaced by a superblock page (cross-kind swap), or a
    /// superblock copied to the other slot, is refused/degraded.
    #[test]
    fn law03_pages_cannot_move_container(
        alg in algorithm(),
        pages in 2u32..=3,
        mode in 0u8..4,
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
        match mode {
            // 0: same position from another file with identical plaintext
            0 => {
                let source = their_pages[i];
                edit_file(&dir.join(CONTAINER_FILE), |bytes| {
                    let copy = bytes[page(source)].to_vec();
                    bytes[page(my_pages[i])].copy_from_slice(&copy);
                });
                let c = reopen(&dir, PW, &lock).unwrap();
                prop_assert!(c.read(&mine).is_err(), "cross-file page swap accepted");
            }
            // 1: different position within the same file
            1 => {
                let step = 1 + b.index(my_pages.len() - 1);
                let j = (i + step) % my_pages.len();
                let source = my_pages[j];
                edit_file(&dir.join(CONTAINER_FILE), |bytes| {
                    let copy = bytes[page(source)].to_vec();
                    bytes[page(my_pages[i])].copy_from_slice(&copy);
                });
                let c = reopen(&dir, PW, &lock).unwrap();
                prop_assert!(c.read(&mine).is_err(), "intra-file page swap accepted");
            }
            // 2: cross-kind swap (copy superblock slot 0 into a data page slot)
            2 => {
                let sb0 = slot_offset(PAGE, 0) as usize..(slot_offset(PAGE, 0) + u64::from(PAGE)) as usize;
                edit_file(&dir.join(CONTAINER_FILE), |bytes| {
                    let copy = bytes[sb0].to_vec();
                    bytes[page(my_pages[i])].copy_from_slice(&copy);
                });
                let c = reopen(&dir, PW, &lock).unwrap();
                prop_assert!(c.read(&mine).is_err(), "cross-kind page swap accepted");
            }
            // 3: copy superblock slot 0 into slot 1 -> fails location AAD (degraded)
            _ => {
                let sb0 = slot_offset(PAGE, 0) as usize..(slot_offset(PAGE, 0) + u64::from(PAGE)) as usize;
                let sb1 = slot_offset(PAGE, 1) as usize..(slot_offset(PAGE, 1) + u64::from(PAGE)) as usize;
                edit_file(&dir.join(CONTAINER_FILE), |bytes| {
                    let copy = bytes[sb0].to_vec();
                    bytes[sb1].copy_from_slice(&copy);
                });
                let opened = reopen(&dir, PW, &lock).unwrap();
                prop_assert_eq!(opened.health(), SuperblockHealth::Degraded);
            }
        }
    }
}

proptest! {
    #![proptest_config(config(64))]

    /// Law 3 (pack vault): a page put in the place of another page of the
    /// same file, of the same position of another file with the same contents,
    /// or a pack or root under the name of another one, is refused.
    #[test]
    fn law03_pages_cannot_move_packs(
        alg in algorithm(),
        // So many that each file stays in its own pack.
        pages in 9u32..=10,
        mode in 0u8..4,
        a in any::<Index>(),
        b in any::<Index>(),
    ) {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (lock, mut c) = create_any(&dir, alg, true);
        let data: Vec<u8> = (0..payload_size(PAGE) * pages).map(|i| (i % 251) as u8).collect();
        let mine = c.add(&lock, "mine.bin", &data).unwrap();
        let theirs = c.add(&lock, "theirs.bin", &data).unwrap();
        let my_pages = c.pack_pages_for_test(&mine);
        let their_pages = c.pack_pages_for_test(&theirs);
        drop(c);
        let i = a.index(my_pages.len());
        let bytes_of = |(path, page): &(PathBuf, u32)| {
            let start = *page as usize * PAGE as usize;
            fs::read(path).unwrap()[start..start + PAGE as usize].to_vec()
        };
        match mode {
            0 | 1 => {
                let source = if mode == 0 {
                    &their_pages[i]
                } else {
                    &my_pages[(i + 1 + b.index(my_pages.len() - 1)) % my_pages.len()]
                };
                let copy = bytes_of(source);
                let (path, page) = &my_pages[i];
                let start = *page as usize * PAGE as usize;
                edit_file(path, |bytes| {
                    bytes[start..start + PAGE as usize].copy_from_slice(&copy);
                });
                let c = reopen(&dir, PW, &lock).unwrap();
                prop_assert!(c.read(&mine).is_err(), "a page of another place was accepted");
            }
            2 => {
                fs::copy(&their_pages[0].0, &my_pages[0].0).unwrap();
                let c = reopen(&dir, PW, &lock).unwrap();
                prop_assert!(c.read(&mine).is_err(), "a renamed pack was accepted");
            }
            // An old root under the name of the newest: it does not count.
            _ => {
                let newest = reopen(&dir, PW, &lock).unwrap().root_path_for_test();
                let old = pack_files(&dir, "pxr").into_iter().find(|root| *root != newest);
                fs::copy(old.unwrap(), &newest).unwrap();
                let c = reopen(&dir, PW, &lock).unwrap();
                prop_assert_eq!(c.sync_state().unwrap().unwrap().unread, 1);
                prop_assert!(c.read(&theirs).is_err());
            }
        }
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
                Algorithm::Aes256Gcm => *derive_aes_entry_key(&master, &random, &id).unwrap(),
            };
            let cipher = FileCipher::new(&key, &id, &random).unwrap();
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
    /// superblock, thumbnail, dummy) used a fresh random R, so every page key
    /// is used for exactly one message. Checked over adds, copies, thumbnails,
    /// renames, tag changes, deletes, grow_to, and compact, and on the pages
    /// left in the file.
    #[test]
    fn law04_page_randoms_never_repeat_container(
        alg in algorithm(),
        files in page_sized_files(3),
        delete_first in any::<bool>(),
    ) {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (_h, _k, lock, mut c) = create(&dir, alg);
        let mut ids = Vec::new();
        for (i, data) in files.iter().enumerate() {
            ids.push(c.add(&lock, &format!("f{i}.bin"), data).unwrap());
        }
        c.set_thumbnail(&lock, &ids[0], b"\xFF\xD8\xFFthumb").unwrap();
        c.rename(&lock, &ids[0], "renamed.bin").unwrap();
        let copy_id = c.copy(&lock, &ids[0], "copied.bin").unwrap();
        c.update_tags(&lock, |t: &mut Tags| t.add(&ids, "trip")).unwrap();
        c.grow_to(&lock, 48).unwrap();
        // A streamed add, a streamed replace, and an aborted stream.
        let streamed = c.stream_begin(&lock, "streamed.bin", None).unwrap();
        c.stream_write(&lock, streamed, &files[1 % files.len()]).unwrap();
        let streamed = c.stream_finish(&lock, streamed).unwrap();
        let sid = c.stream_begin(&lock, "streamed.bin", Some(&streamed)).unwrap();
        c.stream_write(&lock, sid, &files[2 % files.len()]).unwrap();
        c.stream_finish(&lock, sid).unwrap();
        let sid = c.stream_begin(&lock, "aborted.bin", None).unwrap();
        c.stream_write(&lock, sid, &files[0]).unwrap();
        c.stream_abort(sid);
        if delete_first {
            c.delete(&lock, &ids[0]).unwrap();
        }
        c.delete(&lock, &copy_id).unwrap();
        let _ = c.compact(&lock);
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

proptest! {
    #![proptest_config(config(32))]

    /// Law 4 (pack vault): every page in every pack, dummies too, and every
    /// root has a random R of its own.
    #[test]
    fn law04_page_randoms_never_repeat_packs(
        alg in algorithm(),
        files in page_sized_files(3),
    ) {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (lock, mut c) = create_any(&dir, alg, true);
        let mut ids = Vec::new();
        for (i, data) in files.iter().enumerate() {
            ids.push(c.add(&lock, &format!("f{i}.bin"), data).unwrap());
        }
        c.set_thumbnail(&lock, &ids[0], b"\xFF\xD8\xFFthumb").unwrap();
        c.copy(&lock, &ids[0], "copied.bin").unwrap();
        c.update_tags(&lock, |t: &mut Tags| t.add(&ids, "trip")).unwrap();
        let sid = c.stream_begin(&lock, "streamed.bin", None).unwrap();
        c.stream_write(&lock, sid, &files[0]).unwrap();
        c.stream_finish(&lock, sid).unwrap();
        c.delete(&lock, &ids[0]).unwrap();
        let written = c.written_randoms();
        let distinct: HashSet<_> = written.iter().collect();
        prop_assert_eq!(distinct.len(), written.len(), "a page random R was reused");
        let mut on_disk = HashSet::new();
        for path in pack_files(&dir, "pxp") {
            for page in fs::read(path).unwrap().chunks(PAGE as usize) {
                prop_assert!(on_disk.insert(page[..FILE_RANDOM_LEN].to_vec()), "a shared R");
            }
        }
        for path in pack_files(&dir, "pxr") {
            let root = fs::read(path).unwrap();
            prop_assert!(on_disk.insert(root[..FILE_RANDOM_LEN].to_vec()), "a shared R");
        }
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
        single_file::encrypt_for_tests(PW, alg, CHEAP_KDF, &mut Cursor::new(b"secret"), &mut sealed)
            .unwrap();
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
    #![proptest_config(config(64))]

    /// Law 6 (container vault): after a password change and then a full
    /// rekey (new master key, optionally switching cipher), every file,
    /// thumbnail, and tag still reads back the same, and the old master key
    /// no longer opens the vault.
    #[test]
    fn law06_password_change_and_rekey_keep_files_readable(
        alg in algorithm(),
        switch_alg in any::<bool>(),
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
        c.set_thumbnail(&lock, &ids[0], b"\xFF\xD8\xFFthumb").unwrap();
        c.update_tags(&lock, |t: &mut Tags| t.add(&[ids[0]], "kept")).unwrap();
        c.change_password(&lock, PW, &new_pw, None).unwrap();
        drop(c);
        prop_assert!(reopen(&dir, PW, &lock).is_err(), "old password still opens");
        let c = reopen(&dir, &new_pw, &lock).unwrap();
        for (id, data) in ids.iter().zip(&files) {
            prop_assert_eq!(&*c.read(id).unwrap(), data);
        }
        drop(c);

        let target_alg = if switch_alg {
            Some(match alg {
                Algorithm::XChaCha20Poly1305 => Algorithm::Aes256Gcm,
                Algorithm::Aes256Gcm => Algorithm::XChaCha20Poly1305,
            })
        } else {
            None
        };
        let opts = RekeyOptions {
            algorithm: target_alg,
            ..RekeyOptions::default()
        };
        rekey_with_held_options(&lock, &dir, &new_pw, &opts, &mut Quiet).unwrap();
        let c = reopen(&dir, &new_pw, &lock).unwrap();
        for (id, data) in ids.iter().zip(&files) {
            prop_assert_eq!(&*c.read(id).unwrap(), data);
        }
        let thumb = c.thumbnail(&ids[0]).unwrap();
        prop_assert_eq!(thumb.as_ref().map(|v| v.as_slice()), Some(&b"\xFF\xD8\xFFthumb"[..]));
        prop_assert_eq!(c.tags().get(&ids[0]), &["kept".to_string()]);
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
        KeySlot::Recovery(_) | KeySlot::Other { .. } => {
            unreachable!("the first slot is the password slot")
        }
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

    /// Law 8 (header, PXQU quick-unlock, and entry paths): random bytes and
    /// real headers with a field overwritten by a lying length give an error,
    /// never a panic.
    #[test]
    fn law08_header_parser_never_panics(
        junk in garbage_after(b"PYXH\x03".to_vec(), 600),
        pxqu_junk in garbage_after(b"PXQU\x01".to_vec(), 220),
        any_str in ".*",
        alg in algorithm(),
        at in any::<Index>(),
        lie in lying_u32(),
    ) {
        let _ = Header::from_bytes(&junk);
        let _ = QuickBlob::from_bytes(&pxqu_junk);
        let _ = clean_entry_path(&any_str);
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
        let _ = container::decode_superblock(&params, [0; 16], &sb);
        let _ = container::decode_superblock(&params, [0; 16], &tail);
        for version in [1u8, 2, 3] {
            let mut ix = b"PXCI".to_vec();
            ix.push(version);
            ix.extend_from_slice(&params.vault_id);
            ix.extend_from_slice(&generation.to_le_bytes());
            ix.extend_from_slice(&count.to_le_bytes());
            ix.extend_from_slice(&tail);
            let _ = container::decode_index(&params, generation, &[], &ix);
        }
        let _ = container::decode_index(&params, generation, &[], &tail);
        let in_packs = ContainerParams {
            layout: vault::Layout::Packs { hide_used: true },
            ..params
        };
        for n_packs in [0u32, count] {
            let mut ix = b"PXCI\x04".to_vec();
            ix.extend_from_slice(&in_packs.vault_id);
            ix.extend_from_slice(&generation.to_le_bytes());
            ix.extend_from_slice(&count.to_le_bytes());
            ix.extend_from_slice(&n_packs.to_le_bytes());
            ix.extend_from_slice(&count.to_le_bytes());
            ix.extend_from_slice(&tail);
            let _ = container::decode_index(&in_packs, generation, &[], &ix);
        }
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
    /// runs (vault header, single-file prefix, single-file encrypt), settings
    /// inside them can always run, and creation-time floors reject weak params.
    #[test]
    fn law09_kdf_limits_are_enforced(kdf in any_kdf(), alg in algorithm()) {
        // Creation-time OWASP floor: never accepts < 19 MiB or < 2 passes or unacceptable params.
        if crate::kdf::acceptable_for_new(&kdf) {
            prop_assert!(kdf.is_acceptable());
            prop_assert!(kdf.mem_kib >= crate::kdf::Strength::Low.params().mem_kib);
            prop_assert!(kdf.iterations >= crate::kdf::Strength::Low.params().iterations);
        }
        // A NEW single file can never be minted below the floor, whatever a
        // front end passes: the public encrypt fails with BadSettings and
        // writes nothing. (Readers keep the ceiling-only check so old weak
        // files still open.)
        if !crate::kdf::acceptable_for_new(&kdf) {
            let mut out = Vec::new();
            let err =
                single_file::encrypt(PW, alg, kdf, &mut Cursor::new(b"x"), &mut out).unwrap_err();
            prop_assert!(
                matches!(err, single_file::SingleFileError::BadSettings),
                "below-floor settings minted a new file: {err:?} (kdf {kdf:?})"
            );
            prop_assert!(out.is_empty(), "no bytes before the settings check");
        }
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

// ---- Law 10: names & payloads stay hidden ----------------------------------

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

    /// Law 10: no file name, folder name, old name after a rename, deleted
    /// name, tag name, or distinctive file payload appears in any byte of any
    /// file in the vault folder (including after compaction and rekey).
    #[test]
    fn law10_names_never_reach_disk(
        alg in algorithm(),
        folder in secret_name(),
        names in proptest::collection::vec(secret_name(), 2..4),
        renamed in secret_name(),
        tag in secret_name(),
        payload_secret in secret_name(),
        in_packs in any::<bool>(),
    ) {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (lock, mut c) = create_any(&dir, alg, in_packs);
        c.mkdir(&lock, &folder).unwrap();
        let mut ids = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let path = format!("{folder}/{i}{name}.jpg");
            let body = format!("SECRET-PAYLOAD-{i}-{payload_secret}");
            ids.push(c.add(&lock, &path, body.as_bytes()).unwrap());
        }
        c.rename(&lock, &ids[0], &format!("{folder}/{renamed}.png")).unwrap();
        c.update_tags(&lock, |t: &mut Tags| t.add(&ids, &tag)).unwrap();
        c.delete(&lock, &ids[1]).unwrap();
        let _ = c.compact(&lock).unwrap();
        drop(c);
        if !in_packs {
            rekey_with_held_options(&lock, &dir, PW, &RekeyOptions::default(), &mut Quiet)
                .unwrap();
        }
        // Release the exclusive OS lock on `vault.pxh` before reading every
        // file in the folder (required on Windows where byte-range locks are
        // mandatory).
        drop(lock);

        let mut secrets: Vec<String> = vec![
            folder.clone(),
            renamed.clone(),
            tag.clone(),
            format!("SECRET-PAYLOAD-0-{payload_secret}"),
            format!("SECRET-PAYLOAD-1-{payload_secret}"),
        ];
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

// ---- Law 11: path confinement & hostile names -------------------------------

fn hostile_entry_path() -> impl Strategy<Value = String> {
    let seg = prop_oneof![
        Just("..".to_string()),
        Just(".".to_string()),
        Just(String::new()),
        Just("a\\b".to_string()),
        Just("nul\0byte".to_string()),
        Just("line\nbreak".to_string()),
        Just("bidi\u{202E}gpj.exe".to_string()),
        Just("inv\u{200B}name".to_string()),
        Just("\u{FEFF}bom".to_string()),
        "[a-zA-Z0-9._-]{1,8}",
    ];
    proptest::collection::vec(seg, 1..5).prop_map(|parts| parts.join("/"))
}

proptest! {
    #![proptest_config(config(256))]

    /// Law 11 (pyxis-core): any accepted entry path is strictly relative,
    /// bounded, slash-normalized, and free of traversal, backslashes, control
    /// chars, BiDi overrides, and invisible chars.
    #[test]
    fn law11_entry_paths_never_escape(candidate in prop_oneof![hostile_entry_path(), ".*"]) {
        if let Some(clean) = clean_entry_path(&candidate) {
            prop_assert!(!clean.is_empty());
            prop_assert!(clean.len() <= vault::MAX_NAME_LEN);
            prop_assert!(!clean.starts_with('/'));
            prop_assert!(!clean.ends_with('/'));
            prop_assert!(!clean.contains('\\'));
            prop_assert!(!clean.contains("//"));
            let has_hostile = clean.chars().any(|c| {
                c.is_control()
                    || matches!(
                        c,
                        '\u{061C}'
                            | '\u{200B}'..='\u{200F}'
                            | '\u{202A}'..='\u{202E}'
                            | '\u{2066}'..='\u{2069}'
                            | '\u{FEFF}'
                    )
            });
            prop_assert!(!has_hostile);
            for part in clean.split('/') {
                prop_assert!(!part.is_empty() && part != "." && part != "..");
            }
        }
    }
}

// ---- Law 12: Quick unlock (PXQU) binding & tamper ---------------------------

fn key_level() -> impl Strategy<Value = KeyLevel> {
    prop_oneof![Just(KeyLevel::Tee), Just(KeyLevel::StrongBox)]
}

proptest! {
    #![proptest_config(config(128))]

    /// Law 12: a quick.gvq (PXQU) blob only unwraps for its exact
    /// (algorithm, header_hash, enrollment, KeyLevel, QUK). Nonces are unique,
    /// any bit flip or valid-enum AAD substitution (Tee <-> StrongBox,
    /// XChaCha <-> Aes) is caught, and stale headers or wrong QUKs fail closed.
    #[test]
    fn law12_quick_unlock_binding_and_tamper(
        alg in algorithm(),
        level in key_level(),
        master in any::<[u8; 32]>(),
        quk in any::<[u8; 32]>(),
        other_quk in any::<[u8; 32]>(),
        enrollment in any::<[u8; 16]>(),
        header_bytes in proptest::collection::vec(any::<u8>(), 1..128),
        at in any::<Index>(),
        bit in 0u8..8,
    ) {
        prop_assume!(other_quk != quk);
        let key = vault_key(alg, master);
        let binding = QuickBinding {
            algorithm: alg,
            enrollment,
            header_hash: header_hash(&header_bytes),
            level,
        };
        let blob1 = QuickBlob::seal(&key, binding, &quk, [1u8; KEYSTORE_IV_LEN], [2u8; KEYSTORE_SEALED_LEN]).unwrap();
        let blob2 = QuickBlob::seal(&key, binding, &quk, [1u8; KEYSTORE_IV_LEN], [2u8; KEYSTORE_SEALED_LEN]).unwrap();
        let bytes = blob1.to_bytes();
        prop_assert_eq!(bytes.len(), QUICK_LEN);
        prop_assert_ne!(&bytes, &blob2.to_bytes(), "PXQU seal must use a fresh nonce");

        // Exact round-trip succeeds.
        let parsed = QuickBlob::from_bytes(&bytes).unwrap();
        let opened = parsed.open(&quk, &header_bytes).unwrap();
        prop_assert_eq!(opened.master(), &master);
        prop_assert_eq!(opened.algorithm(), alg);

        // Wrong QUK fails closed.
        prop_assert_eq!(parsed.open(&other_quk, &header_bytes).err(), Some(QuickError::Damaged));

        // Changed header (e.g. password change or rekey) fails closed before decrypting.
        let mut changed_header = header_bytes.clone();
        changed_header[0] ^= 1;
        prop_assert_eq!(parsed.open(&quk, &changed_header).err(), Some(QuickError::StaleHeader));

        // Valid-enum AAD substitutions must pass parsing and fail AEAD verification.
        let mut swapped_level = bytes.clone();
        swapped_level[54] = match level {
            KeyLevel::Tee => KeyLevel::StrongBox as u8,
            KeyLevel::StrongBox => KeyLevel::Tee as u8,
        };
        let p_level = QuickBlob::from_bytes(&swapped_level).unwrap();
        prop_assert_eq!(p_level.open(&quk, &header_bytes).err(), Some(QuickError::Damaged));

        let mut swapped_alg = bytes.clone();
        swapped_alg[5] = match alg {
            Algorithm::XChaCha20Poly1305 => Algorithm::Aes256Gcm.id(),
            Algorithm::Aes256Gcm => Algorithm::XChaCha20Poly1305.id(),
        };
        let p_alg = QuickBlob::from_bytes(&swapped_alg).unwrap();
        prop_assert_eq!(p_alg.open(&quk, &header_bytes).err(), Some(QuickError::Damaged));

        // Any bit flip outside the Keystore-authenticated region [55..115) fails.
        let checked_positions: Vec<usize> = (0..bytes.len())
            .filter(|i| !(55..55 + KEYSTORE_IV_LEN + KEYSTORE_SEALED_LEN).contains(i))
            .collect();
        let pos = checked_positions[at.index(checked_positions.len())];
        let mut tampered = bytes;
        tampered[pos] ^= 1 << bit;
        let res = QuickBlob::from_bytes(&tampered).and_then(|b| b.open(&quk, &header_bytes));
        prop_assert!(res.is_err(), "tampered byte {pos} accepted");
    }
}

// ---- Law 13: Crash-safe compaction & page relocation ------------------------

proptest! {
    #![proptest_config(config(32))]

    /// Law 13: shrinking a container via compact relocates live high pages
    /// (>= target_pages) with fresh page randoms R, preserves all data/thumbs/
    /// tags, rolls back cleanly on pre-superblock crash, and recovers cleanly
    /// on post-superblock pre-truncate crash.
    #[test]
    fn law13_compact_relocates_pages_and_survives_crashes(
        alg in algorithm(),
        payload in proptest::collection::vec(any::<u8>(), 1..3000),
        crash_mode in 0u8..3,
    ) {
        let unit = data_payload_bytes(PAGE) as usize;
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (_h, _k, lock, mut c) = create(&dir, alg);

        // Fill low slots (< 32), grow to 64, write target file + thumb at high slots,
        // then delete fillers so target file MUST be relocated down during compact.
        let f1 = c.add(&lock, "fill1.bin", &vec![0xAAu8; unit * 12]).unwrap();
        let f2 = c.add(&lock, "fill2.bin", &vec![0xBBu8; unit * 12]).unwrap();
        c.grow_to(&lock, 64).unwrap();
        let id = c.add(&lock, "live.bin", &payload).unwrap();
        c.set_thumbnail(&lock, &id, b"\xFF\xD8\xFFthumb").unwrap();
        c.update_tags(&lock, |t: &mut Tags| t.add(&[id], "keep")).unwrap();
        c.delete(&lock, &f1).unwrap();
        c.delete(&lock, &f2).unwrap();

        let plan = c.compaction_plan().unwrap().expect("compactable");
        prop_assert!(
            c.data_pages(&id).iter().any(|&p| p >= plan.proposed_pages),
            "live file must occupy high pages to test relocation"
        );

        match crash_mode {
            // 0: normal compaction
            0 => {
                c.compact(&lock).unwrap().expect("compacted");
                let written = c.written_randoms().to_vec();
                let distinct: HashSet<_> = written.iter().collect();
                prop_assert_eq!(distinct.len(), written.len(), "R reused during compact");
                drop(c);
                let reopened = reopen(&dir, PW, &lock).unwrap();
                prop_assert_eq!(reopened.page_count(), plan.proposed_pages);
                prop_assert_eq!(reopened.health(), SuperblockHealth::Clean);
                prop_assert_eq!(&*reopened.read(&id).unwrap(), &payload);
                let thumb = reopened.thumbnail(&id).unwrap();
                prop_assert_eq!(thumb.as_ref().map(|v| v.as_slice()), Some(&b"\xFF\xD8\xFFthumb"[..]));
                prop_assert_eq!(reopened.tags().get(&id), &["keep".to_string()]);
            }
            // 1: crash before superblock commit -> previous generation intact
            1 => {
                prop_assert!(matches!(
                    c.compact_to_crashing(&lock, plan.proposed_pages, CrashAt::BeforeSuperblock),
                    Err(ContainerError::SimulatedCrash)
                ));
                drop(c);
                let reopened = reopen(&dir, PW, &lock).unwrap();
                prop_assert_eq!(reopened.page_count(), 64);
                prop_assert_eq!(&*reopened.read(&id).unwrap(), &payload);
                let thumb = reopened.thumbnail(&id).unwrap();
                prop_assert_eq!(thumb.as_ref().map(|v| v.as_slice()), Some(&b"\xFF\xD8\xFFthumb"[..]));
            }
            // 2: crash after superblock commit before truncate -> new generation clean
            _ => {
                prop_assert!(matches!(
                    c.compact_to_crashing(
                        &lock,
                        plan.proposed_pages,
                        CrashAt::AfterSuperblockBeforeTruncate,
                    ),
                    Err(ContainerError::SimulatedCrash)
                ));
                drop(c);
                let reopened = reopen(&dir, PW, &lock).unwrap();
                prop_assert_eq!(reopened.page_count(), plan.proposed_pages);
                prop_assert_eq!(reopened.health(), SuperblockHealth::Clean);
                prop_assert_eq!(&*reopened.read(&id).unwrap(), &payload);
                let thumb = reopened.thumbnail(&id).unwrap();
                prop_assert_eq!(thumb.as_ref().map(|v| v.as_slice()), Some(&b"\xFF\xD8\xFFthumb"[..]));
            }
        }
    }
}

// ---- Law 15: recovery key slot (type 2) & keyfile 2FA integrity --------------

proptest! {
    #![proptest_config(config(64))]

    /// Law 15: Recovery Key Slot 2 and Keyfile 2FA (`EXT_REQUIRE_KEYFILE`)
    /// preserve exact master-key round-trip, detect any tampering or wrong
    /// credential, catch single-character recovery typos via checksum, and
    /// revoke Recovery Keys on removal or `rekey`.
    #[test]
    fn law15_recovery_key_and_keyfile_2fa_integrity(
        alg in algorithm(),
        master in any::<[u8; 32]>(),
        kf1 in any::<[u8; 32]>(),
        kf2 in any::<[u8; 32]>(),
        new_pw in new_password(),
        flip_pos in any::<usize>(),
    ) {
        prop_assume!(kf1 != kf2);
        prop_assume!(new_pw != PW);

        // 1. Keyfile 2FA round-trip + wrong/missing keyfile rejection.
        let mut header = header_for(alg, &master, PW);
        let key = vault::unlock(&header, PW).unwrap();
        header = vault::change_password_with_keyfile(
            &header,
            PW,
            None,
            PW,
            Some(&kf1),
            None,
        )
        .unwrap();
        prop_assert!(header.requires_keyfile());

        let serialized = header.to_bytes();
        let reparsed = vault::Header::from_bytes(&serialized).unwrap();
        prop_assert!(reparsed.requires_keyfile());

        // Missing keyfile -> explicit KeyfileRequired.
        prop_assert_eq!(
            vault::unlock(&reparsed, PW).map(|_| ()),
            Err(VaultError::KeyfileRequired)
        );
        // Wrong keyfile -> fails closed.
        prop_assert_eq!(
            vault::unlock_with_keyfile(&reparsed, PW, Some(&kf2)).map(|_| ()),
            Err(VaultError::WrongPasswordOrCorrupted)
        );
        // Correct password + keyfile -> exact master key.
        let unlocked = vault::unlock_with_keyfile(&reparsed, PW, Some(&kf1)).unwrap();
        prop_assert_eq!(unlocked.master(), &master);

        // 2. Recovery Key Slot 2 add, Crockford Base32 round-trip + typo check.
        let (with_rec, rec_key) = vault::add_recovery_slot(&reparsed, &unlocked).unwrap();
        prop_assert!(with_rec.has_recovery_key());
        let formatted = rec_key.to_formatted();
        let parsed_rec = crate::recovery::RecoveryKey::parse(&formatted).unwrap();
        prop_assert_eq!(parsed_rec.as_bytes(), rec_key.as_bytes());

        // Flip one Base32 symbol -> checksum must fail.
        let mut chars: Vec<char> = formatted.chars().collect();
        let idx = 6 + (flip_pos % (chars.len() - 6));
        if chars[idx] != '-' {
            chars[idx] = if chars[idx] == 'A' { 'B' } else { 'A' };
            let typo: String = chars.into_iter().collect();
            prop_assert!(crate::recovery::RecoveryKey::parse(&typo).is_err());
        }

        // Recovery key unwraps exact master key.
        let rec_bytes = with_rec.to_bytes();
        let rec_header = vault::Header::from_bytes(&rec_bytes).unwrap();
        let via_rec = vault::unlock_with_recovery_key(&rec_header, &rec_key).unwrap();
        prop_assert_eq!(via_rec.master(), &master);

        // Wrong recovery key -> fails closed.
        let other_rec = crate::recovery::RecoveryKey::generate();
        prop_assume!(other_rec != rec_key);
        prop_assert_eq!(
            vault::unlock_with_recovery_key(&rec_header, &other_rec).map(|_| ()),
            Err(VaultError::InvalidRecoveryKey)
        );

        // Any single bit flip in the serialized header with Slot 2 + TLV must fail.
        let mut tampered = rec_bytes.clone();
        let byte_idx = flip_pos % tampered.len();
        tampered[byte_idx] ^= 1 << (flip_pos % 8);
        if let Ok(th) = vault::Header::from_bytes(&tampered) {
            prop_assert!(vault::unlock_with_recovery_key(&th, &rec_key).is_err());
            prop_assert!(vault::unlock_with_keyfile(&th, PW, Some(&kf1)).is_err());
        }

        // 3. Emergency reset with recovery key sets new password and clears keyfile/recovery.
        let (reset_hdr, reset_key) = vault::reset_password_with_recovery_key(
            &rec_header,
            &rec_key,
            &new_pw,
            None,
            None,
            false,
        )
        .unwrap();
        prop_assert_eq!(reset_key.master(), &master);
        prop_assert!(!reset_hdr.has_recovery_key());
        prop_assert!(!reset_hdr.requires_keyfile());
        prop_assert_eq!(
            vault::unlock_with_recovery_key(&reset_hdr, &rec_key).map(|_| ()),
            Err(VaultError::NoRecoveryKey)
        );
        let unlocked_reset = vault::unlock(&reset_hdr, &new_pw).unwrap();
        prop_assert_eq!(unlocked_reset.master(), &master);

        // 4. Rekey revokes any Recovery Key slot while preserving Keyfile 2FA.
        let (with_rec2, rec_key2) = vault::add_recovery_slot(&rec_header, &key).unwrap();
        let rekeyed = vault::rekey_header_with_keyfile(&with_rec2, PW, Some(&kf1), None, None).unwrap();
        prop_assert!(rekeyed.new_header.requires_keyfile());
        prop_assert!(!rekeyed.new_header.has_recovery_key());
        prop_assert_eq!(
            vault::unlock_with_recovery_key(&rekeyed.new_header, &rec_key2).map(|_| ()),
            Err(VaultError::NoRecoveryKey)
        );
        let unlocked_rekeyed =
            vault::unlock_with_keyfile(&rekeyed.new_header, PW, Some(&kf1)).unwrap();
        prop_assert_eq!(unlocked_rekeyed.master(), rekeyed.new.master());
    }
}

// ---- Law 16: merging ---------------------------------------------------------

/// One device with its own copy of the vault.
struct Device {
    dir: PathBuf,
    lock: store::VaultLock,
    c: Container,
}

#[derive(Debug, Clone)]
enum Change {
    Add(Index),
    Edit(Index),
    Rename(Index, Index),
    Tag(Index, bool),
    Delete(Index),
    /// Take in the copy of another device, perhaps with a crash.
    Merge(Index, Option<CrashAt>),
}

fn change() -> impl Strategy<Value = Change> {
    let i = any::<Index>;
    let crash = prop_oneof![
        4 => Just(None),
        1 => Just(Some(CrashAt::BeforeSuperblock)),
        1 => Just(Some(CrashAt::SuperblockNotConfirmed)),
    ];
    prop_oneof![
        3 => i().prop_map(Change::Add),
        4 => i().prop_map(Change::Edit),
        2 => (i(), i()).prop_map(|(a, b)| Change::Rename(a, b)),
        1 => (i(), any::<bool>()).prop_map(|(a, on)| Change::Tag(a, on)),
        2 => i().prop_map(Change::Delete),
        4 => (i(), crash).prop_map(|(a, crash)| Change::Merge(a, crash)),
    ]
}

impl Device {
    fn open(dir: PathBuf) -> Device {
        let (lock, _) = store::open_exclusive(&dir).unwrap();
        let c = reopen(&dir, PW, &lock).unwrap();
        Device { dir, lock, c }
    }

    /// Everything a user can see: name, content and tags.
    fn files(&self) -> BTreeSet<(String, Vec<u8>, Vec<String>)> {
        let entries = self.c.list().into_iter();
        entries
            .map(|e| {
                let content = self.c.read(&e.id).unwrap().to_vec();
                (e.name.clone(), content, self.c.tags().get(&e.id).to_vec())
            })
            .collect()
    }

    fn contents(&self) -> BTreeSet<Vec<u8>> {
        self.files().into_iter().map(|(_, data, _)| data).collect()
    }

    fn merge(&mut self, other: &Path, crash: Option<CrashAt>) -> Result<(), ContainerError> {
        let header = store::read_header(other)?;
        let other = OtherCopy::open_vault(other, vault::unlock(&header, PW)?)?;
        self.c.merge_crashing(&self.lock, &other, crash)
    }
}

/// A name that is free on the device, one of a few so that devices clash.
fn free_name(c: &Container, i: &Index) -> Option<String> {
    let names = ["a.txt", "b.txt", "dir/a.txt", "dir/b.txt", "x", "x/y"];
    let is_free = |name: &&str| {
        c.list().iter().all(|e| {
            e.name != **name
                && !e.name.starts_with(&format!("{name}/"))
                && !name.starts_with(&format!("{}/", e.name))
        })
    };
    let free: Vec<&str> = names.into_iter().filter(is_free).collect();
    (!free.is_empty()).then(|| i.get(&free).to_string())
}

proptest! {
    #![proptest_config(config(24))]

    /// Law 16: devices change their own copy of a vault and merge in any
    /// order, with crashes. In the end they all have the same files: every
    /// version that nobody replaced or deleted, and no other.
    #[test]
    fn law16_merging_loses_nothing_and_revives_nothing(
        alg in algorithm(),
        n_devices in 2usize..4,
        changes in proptest::collection::vec((any::<Index>(), change()), 1..24),
        in_packs in any::<bool>(),
    ) {
        let scratch = Scratch::new();
        let first = scratch.0.join("0");
        drop(create_any(&first, alg, in_packs));
        let files = all_file_bytes(&first);
        let mut devices = Vec::new();
        for n in 0..n_devices {
            let dir = scratch.0.join(n.to_string());
            if n > 0 {
                for (path, bytes) in &files {
                    let path = dir.join(path.strip_prefix(&first).unwrap());
                    fs::create_dir_all(path.parent().unwrap()).unwrap();
                    fs::write(path, bytes).unwrap();
                }
            }
            devices.push(Device::open(dir));
            devices[n].c.set_auto_grow(true);
        }

        let mut written = BTreeSet::new();
        let mut replaced = BTreeSet::new();
        // The second version of a conflict once the first one was deleted.
        // It counts as saved again then, so it may come back once.
        let mut settled = BTreeSet::new();
        for (n, (device, change)) in changes.iter().enumerate() {
            let k = device.index(n_devices);
            let dirs: Vec<PathBuf> = devices.iter().map(|d| d.dir.clone()).collect();
            let Device { c, lock, .. } = &mut devices[k];
            let ids: Vec<_> = c.list().iter().map(|e| e.id).collect();
            let picked = |i: &Index| (!ids.is_empty()).then(|| *i.get(&ids));
            // Each version is one of a kind, and larger than a page.
            let version = format!("version {n} ").repeat(100).into_bytes();
            match change {
                Change::Add(name) => {
                    if let Some(name) = free_name(c, name) {
                        c.add(lock, &name, &version).unwrap();
                        written.insert(version);
                    }
                }
                Change::Edit(i) => {
                    if let Some(id) = picked(i) {
                        replaced.insert(c.read(&id).unwrap().to_vec());
                        c.replace_content(lock, &id, &version).unwrap();
                        written.insert(version);
                    }
                }
                Change::Rename(i, name) => {
                    if let (Some(id), Some(name)) = (picked(i), free_name(c, name)) {
                        c.rename(lock, &id, &name).unwrap();
                    }
                }
                Change::Tag(i, on) => {
                    if let Some(id) = picked(i) {
                        c.update_tags(lock, |t: &mut Tags| {
                            if *on { t.add(&[id], "tag") } else { t.remove(&[id], "tag") }
                        })
                        .unwrap();
                    }
                }
                Change::Delete(i) => {
                    if let Some(id) = picked(i) {
                        replaced.insert(c.read(&id).unwrap().to_vec());
                        let before = c.content_stamps_for_test();
                        c.delete(lock, &id).unwrap();
                        for (id, stamp) in c.content_stamps_for_test() {
                            if before[&id] != stamp {
                                settled.insert(c.read(&id).unwrap().to_vec());
                            }
                        }
                    }
                }
                Change::Merge(i, crash) => {
                    let other = &dirs[i.index(n_devices)];
                    let before = devices[k].files();
                    let result = devices[k].merge(other, *crash);
                    match (&result, crash) {
                        (Ok(()), _) => continue,
                        (Err(ContainerError::SimulatedCrash), Some(at)) => {
                            let crashed = devices.remove(k);
                            let dir = crashed.dir.clone();
                            drop(crashed);
                            devices.insert(k, Device::open(dir));
                            devices[k].c.set_auto_grow(true);
                            if *at == CrashAt::BeforeSuperblock {
                                prop_assert_eq!(devices[k].files(), before);
                            }
                        }
                        _ => prop_assert!(false, "{result:?}"),
                    }
                }
            }
        }

        // Twice around, and everyone has heard of everything. Once more, and
        // they agree on the names of files that had the same one.
        for _ in 0..3 {
            for k in 0..n_devices {
                let other = devices[(k + 1) % n_devices].dir.clone();
                devices[k].merge(&other, None).unwrap();
            }
        }
        let alive: BTreeSet<Vec<u8>> = written.difference(&replaced).cloned().collect();
        for d in &devices {
            let contents = d.contents();
            prop_assert!(alive.is_subset(&contents), "a version got lost");
            let mut back = contents.difference(&alive);
            prop_assert!(back.all(|v| settled.contains(v)), "a version came back");
            prop_assert_eq!(d.files(), devices[0].files());
        }
    }
}

// ---- Law 17: a pack vault that is still being synced ---------------------------

proptest! {
    #![proptest_config(config(24))]

    /// Law 17: with whatever files a sync app has brought so far, a pack
    /// vault opens at a state that was saved, and each file in it reads back
    /// as it was or says that it is not here. Or it does not open at all. Once
    /// everything has arrived, it is what was saved last.
    #[test]
    fn law17_a_partly_synced_vault_opens_at_a_saved_state_or_not_at_all(
        seed in any::<u64>(),
        hide_used in any::<bool>(),
        steps in 1usize..7,
    ) {
        let scratch = Scratch::new();
        let mut world = World::new(scratch.vault(), hide_used, seed);
        for _ in 0..steps {
            world.step();
        }
        let all = on_disk(&scratch.vault());
        let was_saved = |found: &Files| {
            world.saved.iter().any(|state| {
                state.len() == found.len()
                    && state.iter().zip(found).all(|((name, want), (found, got))| {
                        name == found
                            && want.2 == got.2
                            && got.0.as_ref().is_none_or(|data| want.0.as_ref() == Some(data))
                            && got.1.as_ref().is_none_or(|thumb| want.1.as_ref() == Some(thumb))
                    })
            })
        };
        for round in 0..8 {
            let dir = scratch.0.join(format!("part {round}"));
            let keep = 1 + world.dice.roll(9);
            for (name, bytes) in &all {
                if name != HEADER_FILE && world.dice.roll(10) >= keep {
                    continue;
                }
                // Some are not written to their end yet.
                let is_whole = name == HEADER_FILE || world.dice.roll(10) > 0;
                let len = if is_whole { bytes.len() } else { world.dice.roll(bytes.len()) };
                put(&dir, name, &bytes[..len]);
            }
            match Vault::try_open(&dir) {
                Ok(vault) => {
                    let found = vault.files();
                    prop_assert!(was_saved(&found));
                    let sync = vault.c.sync_state().unwrap().unwrap();
                    for e in vault.c.list() {
                        // A pack that is not complete may have what is read.
                        prop_assert!(found[&e.name].0.is_some() || sync.missing.contains(&e.id));
                    }
                }
                Err(ContainerError::NotSynced) => {}
                Err(e) => prop_assert!(false, "{}", e),
            }
            // The same if only the roots are here, and the packs are read from
            // a server. That one may stop answering at any time.
            let here = scratch.0.join("mirror");
            mirror(&dir, &here);
            let server = Server::new(&dir);
            let local = Vault::try_open(&dir).ok().map(|vault| vault.files());
            let remote = open_from(&here, server.clone()).ok().map(|vault| vault.files());
            prop_assert!(local == remote);
            server.answer(world.dice.roll(12), Answer::Unreachable);
            match open_from(&here, server.clone()) {
                Ok(vault) => {
                    server.answer(0, Answer::Right);
                    prop_assert!(Some(vault.files()) == local);
                }
                Err(ContainerError::Unreachable) => {}
                Err(ContainerError::NotSynced) => prop_assert!(local.is_none()),
                Err(e) => prop_assert!(false, "{}", e),
            }
            for (name, bytes) in &all {
                put(&dir, name, bytes);
            }
            let vault = Vault::try_open(&dir).unwrap();
            prop_assert!(vault.files() == world.want);
            prop_assert!(vault.c.sync_state().unwrap().unwrap().is_complete());
        }
    }
}

proptest! {
    #![proptest_config(config(48))]

    /// Law 17: a phone and a computer change a vault on a server, and the
    /// phone's connection breaks at any moment. A change that the phone called
    /// saved is there. One that failed is there completely or not at all. The
    /// vault opens after each of them, and nothing else in it is touched.
    #[test]
    fn law17_a_save_to_a_server_is_there_completely_or_not_at_all(
        seed in any::<u64>(),
        steps in 1usize..14,
        faults in proptest::collection::vec((0usize..5, 0usize..5), 14),
    ) {
        let scratch = Scratch::new();
        let mut world = World::new(scratch.vault(), seed % 2 == 0, seed);
        for _ in 0..3 {
            world.step();
        }
        let first = world.want.clone();
        drop(world);
        let (server, here) = (scratch.vault(), scratch.0.join("phone"));
        let shore = Shore::new(&server);
        let mut saved = BTreeSet::new();
        let mut unsure = BTreeSet::new();
        for (step, (fault, after)) in faults.into_iter().take(steps).enumerate() {
            let data = vec![step as u8; 1 + 40_000 * (step % 3)];
            if step % 4 == 3 {
                let mut computer = Vault::try_open(&server).unwrap();
                let name = format!("computer {step}");
                computer.try_add(&name, &data).unwrap();
                saved.insert((name, data.clone()));
            }
            // It is opened again only now and then, so it does not know of
            // everything that is there.
            mirror(&server, &here);
            let mut phone = open_in(&here, shore.clone()).unwrap();
            for part in 0..2 {
                shore.fail(after, Fault::ALL[fault]);
                let name = format!("phone {step} {part}");
                match phone.try_add(&name, &data) {
                    Ok(_) => saved.insert((name, data.clone())),
                    Err(ContainerError::Unreachable) => unsure.insert((name, data.clone())),
                    Err(e) => return Err(TestCaseError::fail(e.to_string())),
                };
            }
            shore.fail(0, Fault::None);
            drop(phone);
            shore.settle();
            prop_assert!(Vault::try_open(&server).is_ok());
        }

        let mut computer = Vault::try_open(&server).unwrap();
        computer.merge_others();
        let sync = computer.c.sync_state().unwrap().unwrap();
        prop_assert_eq!((sync.others, sync.missing.len()), (0, 0));
        let mut found = computer.files();
        for (name, want) in &first {
            prop_assert!(found.remove(name).as_ref() == Some(want), "{} was changed", name);
        }
        let found: BTreeSet<_> =
            found.into_iter().map(|(name, file)| (name, file.0.unwrap())).collect();
        prop_assert!(saved.is_subset(&found), "something that was saved is gone");
        for file in found.difference(&saved) {
            prop_assert!(unsure.contains(file), "{} is not what was added", file.0);
        }
    }
}

// ---- Law 18: cleaning up a pack vault --------------------------------------------

proptest! {
    #![proptest_config(config(24))]

    /// Law 18: three devices change a pack vault, get each other's files in
    /// any order, merge, clean up and compact, with weeks in between and some
    /// with a wrong clock. In the end they all have every version that nobody
    /// replaced or deleted, with its data, and no other.
    #[test]
    fn law18_cleaning_up_deletes_nothing_that_is_needed(
        seed in any::<u64>(),
        steps in 1usize..=30,
    ) {
        let mut fleet = Fleet::new(seed);
        for _ in 0..steps {
            fleet.step();
        }
        fleet.finish();
    }
}

// ---- Law 21: repair data ----------------------------------------------------------

proptest! {
    #![proptest_config(config(48))]

    /// Law 21: after saves that the repair data doesn't know of, and random
    /// damage to both files, every file reads as it was saved or not at all. An
    /// update never makes that worse, and one without damage changes nothing.
    #[test]
    fn law21_a_repair_gives_back_what_was_there_or_nothing(
        alg in algorithm(),
        before in page_sized_files(3),
        after in page_sized_files(3),
        damage in prop::collection::vec((any::<Index>(), 1usize..5000, any::<Option<u8>>()), 1..8),
        repair_damage in prop::collection::vec((any::<Index>(), any::<u8>()), 0..4),
    ) {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, key, lock, mut c) = create(&dir, alg);
        let mut wanted = Vec::new();
        for (i, data) in before.iter().enumerate() {
            wanted.push((c.add(&lock, &format!("before {i}"), data).unwrap(), data));
        }
        let update = |look| repair::update(&dir, &lock, &header, look, &mut |_, _| true).unwrap();
        update(Look::Everything);
        for (i, data) in after.iter().enumerate() {
            wanted.push((c.add(&lock, &format!("after {i}"), data).unwrap(), data));
        }
        c.delete(&lock, &wanted.remove(0).0).unwrap();
        drop(c);

        let vault = dir.join(CONTAINER_FILE);
        let good = fs::read(&vault).unwrap();
        // One that nothing is wrong with, on a copy of the repair data.
        let old = fs::read(dir.join(REPAIR_FILE)).unwrap();
        prop_assert_eq!(update(Look::Changes(&[])), Repaired::default());
        prop_assert!(fs::read(&vault).unwrap() == good, "undamaged pages were changed");
        fs::write(dir.join(REPAIR_FILE), old).unwrap();

        edit_file(&vault, |bytes| {
            for (at, len, fill) in &damage {
                let at = at.index(bytes.len());
                let end = bytes.len().min(at + len);
                match fill {
                    Some(fill) => bytes[at..end].fill(*fill),
                    None => bytes[at] ^= 1,
                }
            }
        });
        edit_file(&dir.join(REPAIR_FILE), |bytes| {
            for (at, byte) in &repair_damage {
                let at = at.index(bytes.len());
                bytes[at] = *byte;
            }
        });
        let read = || -> Option<Vec<bool>> {
            let c = Container::open(&dir, key.duplicate(), &lock).ok()?;
            let read = |(id, data): &(_, &Vec<u8>)| match c.read(id) {
                Ok(bytes) => {
                    assert!(*bytes == **data, "something else came back");
                    true
                }
                Err(_) => false,
            };
            Some(wanted.iter().map(read).collect())
        };
        let first = read();
        update(Look::Everything);
        let second = read();
        if let Some(first) = first {
            let second = second.expect("it could be opened before the update");
            for (was_ok, is_ok) in first.iter().zip(second) {
                prop_assert!(is_ok || !was_ok, "an update lost something");
            }
        }
    }

    /// Law 21: wherever a password change stops, no copy of the old header is
    /// left once the new one can be there.
    #[test]
    fn law21_repair_data_keeps_no_old_header(alg in algorithm(), stops in any::<bool>()) {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let (header, _, lock, c) = create(&dir, alg);
        drop(c);
        repair::update(&dir, &lock, &header, Look::Everything, &mut |_, _| true).unwrap();
        let new = vault::change_password(&header, PW, b"another password");
        let new = new.unwrap();
        if stops {
            repair::forget_header(&dir).unwrap();
        } else {
            store::replace_header(&dir, &header, &new).unwrap();
        }
        let kept = fs::read(dir.join(REPAIR_FILE)).unwrap();
        // The salt and the wrapped key of the old password.
        let old = header.to_bytes();
        prop_assert!(!contains(&kept, &old[60..92]));
        if !stops {
            fs::remove_file(dir.join(HEADER_FILE)).unwrap();
            let restored = store::read_header(&dir).unwrap();
            prop_assert!(restored == new);
            prop_assert!(vault::unlock(&restored, PW).is_err());
        }
    }
}
