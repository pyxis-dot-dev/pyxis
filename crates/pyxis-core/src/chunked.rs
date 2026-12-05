//! Chunked authenticated encryption, so big files (like videos) can be
//! encrypted and decrypted piece by piece instead of all at once, and so a
//! player can jump to any position without decrypting everything before it.
//!
//! File layout:
//!   [ header: "PXCK" | algorithm | chunk size | 16 random bytes ]   25 bytes
//!   [ chunk 0 ciphertext + 16-byte tag ]
//!   [ chunk 1 ciphertext + 16-byte tag ]
//!   ...
//!   [ last chunk (may be shorter) + tag ]
//!
//! The byte after "PXCK" used to be called the "version" and was always 1.
//! It is now the algorithm id of the vault the file belongs to (see
//! `cipher.rs`), so every existing file keeps its exact bytes:
//!
//!   1 = XChaCha20-Poly1305. The vault master key is used directly, and
//!       nonce = [ 16 random bytes of this file ][ chunk index, 8 bytes BE ]
//!   2 = AES-256-GCM. The 16 random bytes are an HKDF salt; each file gets its
//!       own key = HKDF-SHA256(master, salt, info = label || 2 || entry id), and
//!       nonce = [ 0 0 0 0 ][ chunk index, 8 bytes BE ]
//!
//! For BOTH algorithms:
//!   AAD = [ entry id ][ chunk size ][ "is this the last chunk?" flag ]
//!
//! What each ingredient defends against:
//!   * index inside the nonce -> chunks can't be reordered, duplicated or dropped
//!   * "last chunk" flag      -> the file can't be cut short without detection
//!   * entry id in the AAD    -> a file can't be passed off as a different entry
//!   * 16 random bytes per file -> chunks can't be mixed between files, and the
//!     same (key, nonce) pair is never used twice. For id 1 they make the nonce
//!     unique; for id 2 they make the KEY unique (see cipher.rs for why AES-GCM
//!     needs that: its 12-byte nonce is too short to pick at random).
//!   * algorithm byte checked against the vault -> an AES vault never runs a
//!     file through the XChaCha code (or the other way round). Changing the
//!     byte is detected: the reader refuses a mismatch with a clear error.

use crate::TAG_LEN;
use crate::cipher::{Algorithm, FILE_RANDOM_LEN, FileCipher, VaultKey};
use chacha20poly1305::aead::{OsRng, rand_core::RngCore};
use std::fmt;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"PXCK";
const CHUNK_HEADER_LEN: usize = 4 + 1 + 4 + FILE_RANDOM_LEN;

/// 64 KiB: small enough to seek quickly, big enough that the 16-byte tag
/// per chunk costs only about 0.02% extra space.
pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024;
// A header comes from a file, so it can lie. Cap the chunk size so a crafted
// file can't make us allocate gigabytes.
const MAX_CHUNK_SIZE: u32 = 16 * 1024 * 1024;

#[derive(Debug)]
pub enum ChunkError {
    Io(io::Error),
    /// Not a chunked file, or its layout doesn't add up.
    BadFormat,
    /// The algorithm byte is not one we know (maybe a newer Pyxis wrote it).
    UnsupportedVersion(u8),
    /// The file says one algorithm, the vault says another. Either the file
    /// was copied in from a different vault, or someone edited its header.
    AlgorithmMismatch {
        vault: Algorithm,
        file: Algorithm,
    },
    InvalidChunkSize,
    /// A chunk failed its check: wrong key, modified, reordered, cut short...
    Corrupt,
    OutOfRange,
    NameTooLong,
    /// The entry name isn't a safe relative path (see `vault::clean_entry_path`).
    InvalidName,
}

impl fmt::Display for ChunkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChunkError::Io(e) => write!(f, "I/O error: {e}"),
            ChunkError::BadFormat => write!(f, "not a valid encrypted file"),
            ChunkError::UnsupportedVersion(v) => {
                write!(f, "unsupported file format (algorithm id {v})")
            }
            ChunkError::AlgorithmMismatch { vault, file } => write!(
                f,
                "this file is marked as {file} but the vault uses {vault}; \
                 it doesn't belong to this vault, or it was modified"
            ),
            ChunkError::InvalidChunkSize => write!(f, "invalid chunk size"),
            ChunkError::Corrupt => {
                write!(
                    f,
                    "file is damaged, modified, cut short, or the wrong key was used"
                )
            }
            ChunkError::OutOfRange => write!(f, "position is outside the file"),
            ChunkError::NameTooLong => write!(f, "file name is too long (max 1024 bytes)"),
            ChunkError::InvalidName => write!(
                f,
                "file name is not allowed (empty folder parts, '.', '..', '\\' or control characters)"
            ),
        }
    }
}

impl std::error::Error for ChunkError {}

impl From<io::Error> for ChunkError {
    fn from(e: io::Error) -> Self {
        ChunkError::Io(e)
    }
}

fn check_chunk_size(chunk_size: u32) -> Result<(), ChunkError> {
    if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
        Err(ChunkError::InvalidChunkSize)
    } else {
        Ok(())
    }
}

/// Extra data that's authenticated but not stored per chunk.
fn chunk_aad(id: &[u8; 16], chunk_size: u32, is_last: bool) -> [u8; 21] {
    let mut aad = [0u8; 21];
    aad[..16].copy_from_slice(id);
    aad[16..20].copy_from_slice(&chunk_size.to_le_bytes());
    aad[20] = u8::from(is_last);
    aad
}

/// Everything needed to seal or open chunks of one file: the cipher (which
/// knows the key and how to build nonces) plus the AAD ingredients.
struct ChunkKeys {
    cipher: FileCipher,
    id: [u8; 16],
    chunk_size: u32,
}

impl ChunkKeys {
    fn seal(&self, index: u64, is_last: bool, plain: &[u8]) -> Result<Vec<u8>, ChunkError> {
        let aad = chunk_aad(&self.id, self.chunk_size, is_last);
        self.cipher
            .seal(index, &aad, plain)
            .map_err(|_| ChunkError::Corrupt)
    }

    fn open(
        &self,
        index: u64,
        is_last: bool,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ChunkError> {
        let aad = chunk_aad(&self.id, self.chunk_size, is_last);
        self.cipher
            .open(index, &aad, sealed)
            .map_err(|_| ChunkError::Corrupt)
    }
}

/// Reads up to `n` bytes, stopping early only at the end of the input.
/// (A plain `read` call may return fewer bytes without being at the end.)
fn read_full<R: Read>(reader: &mut R, n: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(vec![0u8; n]);
    let mut filled = 0;
    while filled < n {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

/// Reads and checks a file header, and sets up the cipher for that file.
///
/// The algorithm byte must match the vault's algorithm. We check this BEFORE
/// decrypting anything, so a file from a different kind of vault (or one
/// whose byte was flipped) gets a clear error instead of a generic
/// "corrupt" one, and is never fed to the wrong cipher.
fn read_header<R: Read>(
    reader: &mut R,
    key: &VaultKey,
    id: &[u8; 16],
) -> Result<ChunkKeys, ChunkError> {
    let header = read_full(reader, CHUNK_HEADER_LEN)?;
    if header.len() != CHUNK_HEADER_LEN || &header[0..4] != MAGIC {
        return Err(ChunkError::BadFormat);
    }
    let file_alg =
        Algorithm::from_id(header[4]).ok_or(ChunkError::UnsupportedVersion(header[4]))?;
    if file_alg != key.algorithm() {
        return Err(ChunkError::AlgorithmMismatch {
            vault: key.algorithm(),
            file: file_alg,
        });
    }
    let chunk_size = u32::from_le_bytes(header[5..9].try_into().unwrap());
    check_chunk_size(chunk_size)?;
    let file_random: [u8; FILE_RANDOM_LEN] = header[9..25].try_into().unwrap();
    Ok(ChunkKeys {
        cipher: FileCipher::new(key, id, &file_random),
        id: *id,
        chunk_size,
    })
}

/// Encrypts everything from `reader` into `writer`, one chunk at a time.
/// Memory use is about one chunk, no matter how big the input is.
///
/// The 16 random bytes of the header are fresh for every call. Never reuse
/// them: for id 1 they are what keeps nonces unique across files.
pub fn encrypt_stream<R: Read, W: Write>(
    key: &VaultKey,
    id: &[u8; 16],
    reader: &mut R,
    writer: &mut W,
    chunk_size: u32,
) -> Result<(), ChunkError> {
    let mut file_random = [0u8; FILE_RANDOM_LEN];
    OsRng.fill_bytes(&mut file_random);
    encrypt_stream_with_random(key, id, reader, writer, chunk_size, file_random)
}

/// `encrypt_stream` with the random bytes supplied by the caller. Only for
/// `encrypt_stream` itself and for tests that need a byte-exact result (the
/// "old vaults are unchanged" regression test). Not public on purpose.
pub(crate) fn encrypt_stream_with_random<R: Read, W: Write>(
    key: &VaultKey,
    id: &[u8; 16],
    reader: &mut R,
    writer: &mut W,
    chunk_size: u32,
    file_random: [u8; FILE_RANDOM_LEN],
) -> Result<(), ChunkError> {
    check_chunk_size(chunk_size)?;
    let size = chunk_size as usize;

    let keys = ChunkKeys {
        cipher: FileCipher::new(key, id, &file_random),
        id: *id,
        chunk_size,
    };

    writer.write_all(MAGIC)?;
    writer.write_all(&[key.algorithm().id()])?;
    writer.write_all(&chunk_size.to_le_bytes())?;
    writer.write_all(&file_random)?;

    // We must know whether a chunk is the LAST one before sealing it, because
    // that fact is authenticated. So we always hold one chunk, and only a
    // look at the next one tells us whether the current one is final.
    let mut current = read_full(reader, size)?;
    let mut index: u64 = 0;
    loop {
        // A short read means the input ended, so this chunk is the last one.
        // A full one is last only if nothing follows it.
        let next = if current.len() < size {
            Zeroizing::new(Vec::new())
        } else {
            read_full(reader, size)?
        };
        let is_last = next.is_empty();
        writer.write_all(&keys.seal(index, is_last, &current)?)?;
        if is_last {
            return Ok(());
        }
        current = next;
        index += 1;
    }
}

/// Decrypts a whole stream front to back. Each chunk is verified BEFORE its
/// plaintext is written, but a problem further on (a cut-off end, say) is only
/// found when we get there, so callers should discard the output on error.
pub fn decrypt_stream<R: Read, W: Write>(
    key: &VaultKey,
    id: &[u8; 16],
    reader: &mut R,
    writer: &mut W,
) -> Result<(), ChunkError> {
    let keys = read_header(reader, key, id)?;
    let sealed_size = keys.chunk_size as usize + TAG_LEN;

    let mut current = read_full(reader, sealed_size)?;
    let mut index: u64 = 0;
    loop {
        let next = if current.len() < sealed_size {
            Zeroizing::new(Vec::new())
        } else {
            read_full(reader, sealed_size)?
        };
        let is_last = next.is_empty();
        let plain = keys.open(index, is_last, &current)?;
        writer.write_all(&plain)?;
        if is_last {
            return Ok(());
        }
        current = next;
        index += 1;
    }
}

/// Random-access reader: decrypts only the chunks that cover the bytes you ask
/// for. This is what a video player will use to seek.
///
/// It keeps the file's cipher (for AES: the per-file key, already derived
/// once) for as long as it lives; the key material is wiped when it's dropped.
pub struct ChunkedReader<R> {
    inner: R,
    keys: ChunkKeys,
    num_chunks: u64,
    /// Size of the final chunk as stored (ciphertext + tag).
    last_sealed_len: u64,
    plaintext_len: u64,
}

impl<R: Read + Seek> ChunkedReader<R> {
    pub fn open(key: &VaultKey, id: &[u8; 16], mut inner: R) -> Result<Self, ChunkError> {
        inner.seek(SeekFrom::Start(0))?;
        let keys = read_header(&mut inner, key, id)?;
        let chunk_size = keys.chunk_size;
        let total = inner.seek(SeekFrom::End(0))?;

        // Work out the layout from the file's size alone.
        let body = total
            .checked_sub(CHUNK_HEADER_LEN as u64)
            .filter(|&b| b > 0)
            .ok_or(ChunkError::BadFormat)?;
        let sealed_size = u64::from(chunk_size) + TAG_LEN as u64;
        let num_chunks = body.div_ceil(sealed_size);
        let last_sealed_len = body - (num_chunks - 1) * sealed_size;
        if last_sealed_len < TAG_LEN as u64 {
            return Err(ChunkError::BadFormat);
        }
        let plaintext_len =
            (num_chunks - 1) * u64::from(chunk_size) + (last_sealed_len - TAG_LEN as u64);

        let mut reader = ChunkedReader {
            inner,
            keys,
            num_chunks,
            last_sealed_len,
            plaintext_len,
        };
        // Decrypt the last chunk right away. If the file was cut short, its
        // "last" flag won't verify, so we learn about it here, before
        // trusting `plaintext_len` or handing any data out.
        reader.read_chunk(num_chunks - 1)?;
        Ok(reader)
    }

    /// Total size of the decrypted data in bytes.
    pub fn plaintext_len(&self) -> u64 {
        self.plaintext_len
    }

    pub fn chunk_size(&self) -> u32 {
        self.keys.chunk_size
    }

    /// Decrypts one chunk by number.
    pub fn read_chunk(&mut self, index: u64) -> Result<Zeroizing<Vec<u8>>, ChunkError> {
        if index >= self.num_chunks {
            return Err(ChunkError::OutOfRange);
        }
        let is_last = index == self.num_chunks - 1;
        let sealed_size = u64::from(self.keys.chunk_size) + TAG_LEN as u64;
        let len = if is_last {
            self.last_sealed_len
        } else {
            sealed_size
        };

        self.inner.seek(SeekFrom::Start(
            CHUNK_HEADER_LEN as u64 + index * sealed_size,
        ))?;
        let sealed = read_full(&mut self.inner, len as usize)?;
        if sealed.len() as u64 != len {
            return Err(ChunkError::Corrupt); // the file changed underneath us
        }

        self.keys.open(index, is_last, &sealed)
    }

    /// Reads `len` bytes starting at `offset` (fewer if the file ends first).
    pub fn read_range(
        &mut self,
        offset: u64,
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, ChunkError> {
        let end = offset.saturating_add(len as u64).min(self.plaintext_len);
        let mut out = Zeroizing::new(Vec::new());
        let chunk_size = u64::from(self.keys.chunk_size);
        let mut pos = offset;
        while pos < end {
            let index = pos / chunk_size;
            let chunk = self.read_chunk(index)?;
            let start = (pos - index * chunk_size) as usize;
            let take = (chunk.len() - start).min((end - pos) as usize);
            out.extend_from_slice(&chunk[start..start + take]);
            pos += take as u64;
        }
        Ok(out)
    }

    /// Streams everything from `start` to the end into `out`, one chunk at a time.
    pub fn write_from<W: Write>(&mut self, start: u64, out: &mut W) -> Result<(), ChunkError> {
        let chunk_size = u64::from(self.keys.chunk_size);
        let mut pos = start;
        while pos < self.plaintext_len {
            let index = pos / chunk_size;
            let chunk = self.read_chunk(index)?;
            out.write_all(&chunk[(pos - index * chunk_size) as usize..])?;
            pos = (index + 1) * chunk_size;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    //! Every test runs for BOTH algorithms (`for alg in Algorithm::ALL`), so
    //! the AES path gets exactly the same tamper checks as the XChaCha path.
    use super::*;
    use std::io::Cursor;

    const ID: [u8; 16] = [9u8; 16];
    const CS: u32 = 16; // tiny chunks make edge cases easy to hit

    fn key(alg: Algorithm) -> VaultKey {
        VaultKey::new(alg, Zeroizing::new([3u8; 32]))
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    fn seal(alg: Algorithm, data: &[u8], chunk_size: u32) -> Vec<u8> {
        let mut out = Vec::new();
        encrypt_stream(&key(alg), &ID, &mut Cursor::new(data), &mut out, chunk_size).unwrap();
        out
    }

    fn unseal(alg: Algorithm, blob: &[u8]) -> Result<Vec<u8>, ChunkError> {
        let mut out = Vec::new();
        decrypt_stream(&key(alg), &ID, &mut Cursor::new(blob), &mut out)?;
        Ok(out)
    }

    fn open_reader(
        alg: Algorithm,
        blob: &[u8],
    ) -> Result<ChunkedReader<Cursor<&[u8]>>, ChunkError> {
        ChunkedReader::open(&key(alg), &ID, Cursor::new(blob))
    }

    /// Bytes of chunk `i` (with its tag) inside a sealed blob made with CS.
    fn chunk_span(i: usize) -> std::ops::Range<usize> {
        let size = CS as usize + TAG_LEN;
        let start = CHUNK_HEADER_LEN + i * size;
        start..start + size
    }

    #[test]
    fn round_trips_at_every_awkward_size() {
        for alg in Algorithm::ALL {
            // Empty, one byte, just under/at/over a chunk boundary, several chunks.
            for len in [0, 1, 15, 16, 17, 31, 32, 33, 48, 100] {
                let data = pattern(len);
                let blob = seal(alg, &data, CS);
                assert_eq!(blob[4], alg.id(), "{alg}: algorithm byte");
                assert_eq!(unseal(alg, &blob).unwrap(), data, "{alg} len {len}");

                let mut reader = open_reader(alg, &blob).unwrap();
                assert_eq!(reader.plaintext_len(), len as u64, "{alg} len {len}");
                assert_eq!(&**reader.read_range(0, len).unwrap(), &data[..]);
            }
        }
    }

    #[test]
    fn round_trips_with_the_real_chunk_size() {
        // Empty, exactly one 64 KiB chunk, exactly two, and a partial last chunk.
        let cs = DEFAULT_CHUNK_SIZE as usize;
        for alg in Algorithm::ALL {
            for len in [0, cs, 2 * cs, 2 * cs + 1, 3 * cs - 1] {
                let data = pattern(len);
                let blob = seal(alg, &data, DEFAULT_CHUNK_SIZE);
                assert_eq!(unseal(alg, &blob).unwrap(), data, "{alg} len {len}");
                let mut reader = open_reader(alg, &blob).unwrap();
                assert_eq!(
                    &**reader.read_range(cs as u64 - 3, 6).unwrap(),
                    data.get(cs - 3..(cs + 3).min(len)).unwrap_or(&[])
                );
            }
        }
    }

    #[test]
    fn stored_size_is_header_plus_tag_per_chunk() {
        for alg in Algorithm::ALL {
            let blob = seal(alg, &pattern(40), CS); // 16 + 16 + 8 -> 3 chunks
            assert_eq!(blob.len(), CHUNK_HEADER_LEN + 40 + 3 * TAG_LEN);
        }
    }

    #[test]
    fn random_access_matches_the_original() {
        for alg in Algorithm::ALL {
            let data = pattern(100);
            let blob = seal(alg, &data, CS);
            let mut reader = open_reader(alg, &blob).unwrap();
            for (offset, len) in [
                (0, 1),
                (5, 10),
                (15, 2),
                (16, 16),
                (30, 40),
                (99, 1),
                (90, 50),
            ] {
                let end = (offset + len).min(100);
                assert_eq!(
                    &**reader.read_range(offset as u64, len).unwrap(),
                    &data[offset..end],
                    "{alg} offset {offset}, len {len}"
                );
            }
            assert!(reader.read_range(100, 10).unwrap().is_empty());
        }
    }

    #[test]
    fn write_from_streams_the_tail() {
        for alg in Algorithm::ALL {
            let data = pattern(100);
            let blob = seal(alg, &data, CS);
            let mut reader = open_reader(alg, &blob).unwrap();
            let mut out = Vec::new();
            reader.write_from(37, &mut out).unwrap();
            assert_eq!(out, &data[37..]);
        }
    }

    #[test]
    fn reordered_chunks_are_rejected() {
        for alg in Algorithm::ALL {
            let mut blob = seal(alg, &pattern(48), CS); // exactly 3 full chunks
            let (a, b) = (blob[chunk_span(0)].to_vec(), blob[chunk_span(1)].to_vec());
            blob[chunk_span(0)].copy_from_slice(&b);
            blob[chunk_span(1)].copy_from_slice(&a);
            assert!(
                matches!(unseal(alg, &blob), Err(ChunkError::Corrupt)),
                "{alg}"
            );
        }
    }

    #[test]
    fn truncation_at_a_chunk_boundary_is_rejected() {
        for alg in Algorithm::ALL {
            let blob = seal(alg, &pattern(48), CS);
            let cut = &blob[..chunk_span(1).end]; // keep only chunks 0 and 1
            assert!(unseal(alg, cut).is_err(), "{alg}");
            // The random-access reader catches it immediately, on open.
            assert!(open_reader(alg, cut).is_err(), "{alg}");
            // Cutting inside a chunk (or the tag) fails too.
            for keep in [blob.len() - 1, blob.len() - TAG_LEN, CHUNK_HEADER_LEN + 3] {
                assert!(unseal(alg, &blob[..keep]).is_err(), "{alg} keep {keep}");
                assert!(
                    open_reader(alg, &blob[..keep]).is_err(),
                    "{alg} keep {keep}"
                );
            }
        }
    }

    #[test]
    fn dropping_the_first_chunk_is_rejected() {
        for alg in Algorithm::ALL {
            let blob = seal(alg, &pattern(48), CS);
            let mut cut = blob[..CHUNK_HEADER_LEN].to_vec();
            cut.extend_from_slice(&blob[chunk_span(1).start..]);
            assert!(unseal(alg, &cut).is_err(), "{alg}");
        }
    }

    #[test]
    fn appended_data_is_rejected() {
        for alg in Algorithm::ALL {
            let mut blob = seal(alg, &pattern(48), CS);
            blob.extend_from_slice(&[0u8; 20]);
            assert!(unseal(alg, &blob).is_err(), "{alg}");
            assert!(open_reader(alg, &blob).is_err(), "{alg}");
        }
    }

    #[test]
    fn chunks_cannot_be_mixed_between_files() {
        for alg in Algorithm::ALL {
            // Same key, same id, different random bytes (= different nonce
            // prefix for id 1, different per-file key for id 2).
            let mut a = seal(alg, &pattern(48), CS);
            let b = seal(alg, &pattern(48), CS);
            a[chunk_span(1)].copy_from_slice(&b[chunk_span(1)]);
            assert!(matches!(unseal(alg, &a), Err(ChunkError::Corrupt)), "{alg}");
        }
    }

    #[test]
    fn chunks_cannot_be_swapped_between_two_entries() {
        // Two different entries (different ids) in the same vault.
        for alg in Algorithm::ALL {
            let k = key(alg);
            let (id_a, id_b) = ([1u8; 16], [2u8; 16]);
            let mut a = Vec::new();
            let mut b = Vec::new();
            encrypt_stream(&k, &id_a, &mut Cursor::new(pattern(48)), &mut a, CS).unwrap();
            encrypt_stream(&k, &id_b, &mut Cursor::new(pattern(48)), &mut b, CS).unwrap();
            a[chunk_span(0)].copy_from_slice(&b[chunk_span(0)]);
            let mut out = Vec::new();
            let r = decrypt_stream(&k, &id_a, &mut Cursor::new(&a), &mut out);
            assert!(matches!(r, Err(ChunkError::Corrupt)), "{alg}");
            // Even the whole of b's header + body doesn't open as entry a.
            assert!(decrypt_stream(&k, &id_a, &mut Cursor::new(&b), &mut out).is_err());
        }
    }

    #[test]
    fn wrong_key_or_id_is_rejected() {
        for alg in Algorithm::ALL {
            let blob = seal(alg, &pattern(40), CS);
            let mut out = Vec::new();
            let other = VaultKey::new(alg, Zeroizing::new([4u8; 32]));
            assert!(decrypt_stream(&other, &ID, &mut Cursor::new(&blob), &mut out).is_err());
            assert!(
                decrypt_stream(&key(alg), &[1u8; 16], &mut Cursor::new(&blob), &mut out).is_err()
            );
        }
    }

    #[test]
    fn every_single_bit_flip_is_detected() {
        // Covers the header (magic, algorithm byte, chunk size, random bytes),
        // every ciphertext byte and every tag byte.
        for alg in Algorithm::ALL {
            let blob = seal(alg, &pattern(40), CS);
            for i in 0..blob.len() {
                for bit in [0x01, 0x80] {
                    let mut evil = blob.clone();
                    evil[i] ^= bit;
                    assert!(
                        unseal(alg, &evil).is_err(),
                        "{alg}: flip in byte {i} went unnoticed"
                    );
                    assert!(
                        open_reader(alg, &evil)
                            .and_then(|mut r| r.read_range(0, 40))
                            .is_err(),
                        "{alg}: byte {i}"
                    );
                }
            }
        }
    }

    #[test]
    fn algorithm_byte_flip_gives_a_clear_error() {
        use Algorithm::{Aes256Gcm as Aes, XChaCha20Poly1305 as XChaCha};
        for (alg, other) in [(XChaCha, Aes), (Aes, XChaCha)] {
            let mut blob = seal(alg, b"hello", CS);
            blob[4] = other.id();
            let err = unseal(alg, &blob).unwrap_err();
            assert!(
                matches!(err, ChunkError::AlgorithmMismatch { vault, file } if vault == alg && file == other),
                "{err:?}"
            );
            // Unknown ids are refused by name, not decrypted.
            blob[4] = 7;
            assert!(matches!(
                unseal(alg, &blob),
                Err(ChunkError::UnsupportedVersion(7))
            ));
        }
    }

    #[test]
    fn a_file_from_the_other_kind_of_vault_fails_cleanly() {
        // Cross-algorithm confusion: an id-1 style file (XChaCha layout)
        // dropped into an id-2 (AES) vault, and vice versa. Even with the SAME
        // master key, nothing is decrypted and the error says why.
        use Algorithm::{Aes256Gcm as Aes, XChaCha20Poly1305 as XChaCha};
        for (writer, vault) in [(XChaCha, Aes), (Aes, XChaCha)] {
            let blob = seal(writer, &pattern(40), CS);
            assert!(matches!(
                unseal(vault, &blob),
                Err(ChunkError::AlgorithmMismatch { .. })
            ));
            assert!(matches!(
                open_reader(vault, &blob),
                Err(ChunkError::AlgorithmMismatch { .. })
            ));
            // And if someone "fixes" the byte to match, the tags still fail,
            // because the key and nonce construction differ.
            let mut forged = blob.clone();
            forged[4] = vault.id();
            assert!(matches!(unseal(vault, &forged), Err(ChunkError::Corrupt)));
        }
    }

    #[test]
    fn two_encryptions_use_different_random_bytes() {
        for alg in Algorithm::ALL {
            let a = seal(alg, b"same", CS);
            let b = seal(alg, b"same", CS);
            assert_ne!(a[9..25], b[9..25]);
            assert_ne!(
                a[25..],
                b[25..],
                "{alg}: same plaintext must not give the same ciphertext"
            );
        }
    }

    #[test]
    fn bad_chunk_sizes_are_rejected() {
        for alg in Algorithm::ALL {
            let mut out = Vec::new();
            for bad in [0, MAX_CHUNK_SIZE + 1] {
                let r = encrypt_stream(&key(alg), &ID, &mut Cursor::new(b"x"), &mut out, bad);
                assert!(matches!(r, Err(ChunkError::InvalidChunkSize)));
            }
            // A forged header asking for a 4 GiB chunk must not be believed.
            let mut blob = seal(alg, b"hello", CS);
            blob[5..9].copy_from_slice(&u32::MAX.to_le_bytes());
            assert!(matches!(
                unseal(alg, &blob),
                Err(ChunkError::InvalidChunkSize)
            ));
        }
    }

    #[test]
    fn garbage_is_not_a_valid_file() {
        for alg in Algorithm::ALL {
            assert!(matches!(
                unseal(alg, &[0u8; 10]),
                Err(ChunkError::BadFormat)
            ));
            assert!(matches!(unseal(alg, &[]), Err(ChunkError::BadFormat)));
            assert!(open_reader(alg, &[0u8; 100]).is_err());
        }
    }

    #[test]
    fn same_random_bytes_give_the_same_output() {
        // Determinism given the random bytes: this is what lets the fixture
        // regression test (in vault.rs) prove old files are byte-identical.
        for alg in Algorithm::ALL {
            let mut a = Vec::new();
            let mut b = Vec::new();
            encrypt_stream_with_random(
                &key(alg),
                &ID,
                &mut Cursor::new(pattern(40)),
                &mut a,
                CS,
                [5; 16],
            )
            .unwrap();
            encrypt_stream_with_random(
                &key(alg),
                &ID,
                &mut Cursor::new(pattern(40)),
                &mut b,
                CS,
                [5; 16],
            )
            .unwrap();
            assert_eq!(a, b);
        }
    }
}
