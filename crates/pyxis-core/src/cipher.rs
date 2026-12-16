//! Which AEAD cipher a vault uses, and the small amount of glue that lets the
//! rest of `pyxis-core` treat both ciphers the same way.
//!
//! A vault picks ONE algorithm when it is created and keeps it forever. The
//! choice is stored as one byte in the vault header (and, for every encrypted
//! file, as one byte in that file's header):
//!
//! | id | algorithm          | notes                                         |
//! |----|--------------------|-----------------------------------------------|
//! | 1  | XChaCha20-Poly1305 | the default; fast everywhere, 24-byte nonces  |
//! | 2  | AES-256-GCM        | fast on CPUs with AES instructions (AES-NI)   |
//!
//! Both are "AEAD" ciphers (Authenticated Encryption with Associated Data):
//! they encrypt AND produce a 16-byte tag that proves nobody changed the
//! ciphertext or the "associated data" (AAD: extra bytes that are checked but
//! not encrypted, such as the entry id).
//!
//! We never implement any cryptography ourselves. Every primitive comes from
//! the RustCrypto project: `chacha20poly1305`, `aes-gcm`, `hkdf`, `sha2`.
//!
//! # The big pitfall: nonce reuse
//!
//! An AEAD cipher needs a *nonce* ("number used once") for every message. If
//! the same (key, nonce) pair is EVER used twice:
//!   * XChaCha20 / AES-GCM both leak the XOR of the two plaintexts, and
//!   * for AES-GCM it is worse: an attacker can recover the GHASH
//!     authentication key and then forge messages that pass the tag check.
//!
//! XChaCha20's nonce is 24 bytes (192 bits), so picking it at random is
//! completely safe. AES-GCM's nonce is only 12 bytes (96 bits). Picking those
//! at random is only safe for about 2^32 messages per key in total, and our
//! old idea (4 random bytes + 8-byte chunk counter) would only have had 32
//! random bits per file: a collision becomes likely after about 2^16 = 65 536
//! files (the "birthday bound"). That is far too few for a photo/video vault.
//!
//! # So how does id 2 (AES-256-GCM) pick nonces?
//!
//! It doesn't need random nonces at all, because every file gets its OWN key:
//!
//! ```text
//! file key = HKDF-SHA256( input key = vault master key,
//!                         salt      = 16 fresh random bytes (stored in the file header),
//!                         info      = "pyxis/v1/entry-subkey/aes-256-gcm" || algorithm id || entry id )
//! nonce    = 00 00 00 00 || chunk index (8 bytes, big-endian)
//! ```
//!
//! Within one file the chunk index never repeats, so nonces never repeat.
//! Across files the KEY is different (fresh 128-bit salt + the entry id), so a
//! repeated nonce value under a different key is harmless. Two files would
//! only share a key if they had the same 128-bit random salt AND the same
//! 128-bit random entry id, which will not happen.
//!
//! Why HKDF (RFC 5869)? It is the standard, well-reviewed tool for turning one
//! good secret key into many independent ones ("key separation"). The `info`
//! string is a label: putting the purpose, the algorithm id and the entry id in
//! it means a key derived for one purpose can never be the same as a key
//! derived for another one.
//!
//! Alternatives we considered (and why we didn't need them):
//!   * AES-GCM-SIV (RFC 8452) survives accidental nonce reuse, but it needs two
//!     passes over each chunk, and our nonces cannot repeat anyway.
//!   * XAES-256-GCM (C2SP) is essentially the same idea as ours (derive a
//!     per-message key, then use plain AES-GCM), but it is newer and has no
//!     RustCrypto implementation yet. HKDF-SHA256 is the conservative choice.
//!
//! # Constant time
//!
//! Secret-dependent timing can leak keys. The `aes` crate detects AES-NI (and
//! the `ghash`/`polyval` crates detect PCLMULQDQ) at RUNTIME and uses them when
//! present; those instructions are constant-time. Without them it falls back
//! to a "fixsliced" software AES that is also written to be constant-time
//! (just slower). ChaCha20 and Poly1305 are constant-time by design. Tag
//! checks inside both crates compare in constant time; we never compare tags
//! ourselves.

use crate::TAG_LEN;
use aes_gcm::Aes256Gcm;
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit, Payload};
use hkdf::Hkdf;
use sha2::Sha256;
use std::fmt;
use zeroize::Zeroizing;

/// Length of an entry id (also defined in `vault`; repeated here so this
/// module doesn't depend on `vault`).
const ID_LEN: usize = 16;

/// The random bytes stored in every encrypted file's header. For id 1 they
/// are the first 16 bytes of every chunk nonce; for id 2 they are the HKDF salt.
pub(crate) const FILE_RANDOM_LEN: usize = 16;

/// Domain-separation label for the per-file AES key. If we ever derive other
/// keys from the master key, they MUST use a different label.
// FORMAT: this label is part of the on-disk format. It is mixed into the key
// derivation / authentication data, so changing even one byte would make
// every existing vault or file unreadable. Never change it.
const AES_ENTRY_INFO_LABEL: &[u8] = b"pyxis/v1/entry-subkey/aes-256-gcm";

/// The cipher a vault uses. The number is what's written to disk, so these
/// values must never change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// id 1, the default.
    XChaCha20Poly1305 = 1,
    /// id 2.
    Aes256Gcm = 2,
}

impl Algorithm {
    /// What new vaults use when nobody chooses.
    pub const DEFAULT: Algorithm = Algorithm::XChaCha20Poly1305;
    /// Every algorithm, in menu order.
    pub const ALL: [Algorithm; 2] = [Algorithm::XChaCha20Poly1305, Algorithm::Aes256Gcm];

    /// The byte stored on disk.
    pub fn id(self) -> u8 {
        self as u8
    }

    /// The inverse of `id`. Unknown ids give `None`; callers turn that into a
    /// clear "unsupported algorithm" error instead of guessing.
    pub fn from_id(id: u8) -> Option<Algorithm> {
        match id {
            1 => Some(Algorithm::XChaCha20Poly1305),
            2 => Some(Algorithm::Aes256Gcm),
            _ => None,
        }
    }

    /// Name for humans, e.g. "AES-256-GCM".
    pub fn display_name(self) -> &'static str {
        match self {
            Algorithm::XChaCha20Poly1305 => "XChaCha20-Poly1305",
            Algorithm::Aes256Gcm => "AES-256-GCM",
        }
    }

    /// Short machine name used by the CLI flag and the app, e.g. "aes256gcm".
    pub fn short_name(self) -> &'static str {
        match self {
            Algorithm::XChaCha20Poly1305 => "xchacha20poly1305",
            Algorithm::Aes256Gcm => "aes256gcm",
        }
    }

    /// The inverse of `short_name`.
    pub fn from_short_name(name: &str) -> Option<Algorithm> {
        Algorithm::ALL.into_iter().find(|a| a.short_name() == name)
    }

    /// Nonce length of the raw cipher: 24 bytes for XChaCha20, 12 for AES-GCM.
    pub(crate) fn nonce_len(self) -> usize {
        match self {
            Algorithm::XChaCha20Poly1305 => 24,
            Algorithm::Aes256Gcm => 12,
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

/// An unlocked vault's master key, together with the algorithm it belongs to.
///
/// Keeping the two in one value means no caller can accidentally open an AES
/// vault's files with the XChaCha code path (or the other way round): every
/// function that encrypts or decrypts entries takes a `&VaultKey`.
///
/// The key bytes live in `Zeroizing`, so they are overwritten with zeros when
/// the `VaultKey` is dropped. `Debug` is written by hand so that printing a
/// `VaultKey` (in a log or a panic message) never shows the key.
pub struct VaultKey {
    algorithm: Algorithm,
    master: pyxis_mlock::LockedKey32,
}

impl VaultKey {
    pub fn new(algorithm: Algorithm, master: Zeroizing<[u8; 32]>) -> VaultKey {
        VaultKey {
            algorithm,
            master: pyxis_mlock::LockedKey32::new(master),
        }
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// `true` if the OS pinned the master key in non-swappable RAM
    /// (`mlock` on Unix, `VirtualLock` on Windows).
    pub fn is_memory_locked(&self) -> bool {
        self.master.is_locked()
    }

    /// A second copy of the same key. The session keeps one for header-only
    /// password changes; `Container::open` takes another by value.
    pub fn duplicate(&self) -> VaultKey {
        VaultKey {
            algorithm: self.algorithm,
            master: self.master.duplicate(),
        }
    }

    /// The raw master key. Only `pyxis-core` itself needs it.
    pub(crate) fn master(&self) -> &[u8; 32] {
        self.master.as_bytes()
    }
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive() // prints `..` instead of the key
    }
}

/// One-shot AEAD encryption with an explicit nonce, used for wrapping the
/// master key in the vault header. Returns ciphertext + 16-byte tag.
///
/// PITFALL: the caller is responsible for never reusing `nonce` with `key`.
pub(crate) fn seal_once(
    algorithm: Algorithm,
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    msg: &[u8],
) -> Result<Vec<u8>, ()> {
    // `from_slice` would panic on a wrong-length nonce, so check first.
    if nonce.len() != algorithm.nonce_len() {
        return Err(());
    }
    let payload = Payload { msg, aad };
    let result = match algorithm {
        Algorithm::XChaCha20Poly1305 => {
            XChaCha20Poly1305::new(key.into()).encrypt(nonce.into(), payload)
        }
        Algorithm::Aes256Gcm => Aes256Gcm::new(key.into()).encrypt(nonce.into(), payload),
    };
    result.map_err(|_| ())
}

/// [`seal_once`] without allocating: `buf` holds the plaintext on entry and
/// the ciphertext on return, and the 16-byte tag is returned. The bytes are
/// exactly what `seal_once` gives (ciphertext then tag), so callers that
/// lay out `buf || tag` produce the same format.
///
/// PITFALL: same as `seal_once`; the caller must never reuse `nonce` with
/// `key`.
pub(crate) fn seal_once_in_place(
    algorithm: Algorithm,
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; TAG_LEN], ()> {
    if nonce.len() != algorithm.nonce_len() {
        return Err(());
    }
    let tag = match algorithm {
        Algorithm::XChaCha20Poly1305 => XChaCha20Poly1305::new(key.into())
            .encrypt_in_place_detached(nonce.into(), aad, buf)
            .map(|t| t.into()),
        Algorithm::Aes256Gcm => Aes256Gcm::new(key.into())
            .encrypt_in_place_detached(nonce.into(), aad, buf)
            .map(|t| t.into()),
    };
    tag.map_err(|_| ())
}

/// The inverse of `seal_once`. Fails (without saying why) if the key, nonce,
/// AAD or ciphertext is wrong. The plaintext is wiped when dropped.
pub(crate) fn open_once(
    algorithm: Algorithm,
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ()> {
    if nonce.len() != algorithm.nonce_len() || sealed.len() < TAG_LEN {
        return Err(());
    }
    let payload = Payload { msg: sealed, aad };
    let result = match algorithm {
        Algorithm::XChaCha20Poly1305 => {
            XChaCha20Poly1305::new(key.into()).decrypt(nonce.into(), payload)
        }
        Algorithm::Aes256Gcm => Aes256Gcm::new(key.into()).decrypt(nonce.into(), payload),
    };
    result.map(Zeroizing::new).map_err(|_| ())
}

/// Derives the AES-256-GCM key for ONE file (see the module docs).
///
/// * `master` - the vault master key (32 random bytes, never used directly
///   by AES-GCM in an id-2 vault);
/// * `salt` - 16 fresh random bytes from this file's header;
/// * `id` - the entry id (the file's name on disk).
///
/// The result is wrapped in `Zeroizing`, so it is wiped when dropped.
///
/// Note: `Hkdf` keeps an internal HMAC state derived from the master key on
/// the stack while this function runs. The `hkdf` crate has no zeroize
/// support, and wiping it ourselves would need `unsafe`, which this project
/// forbids. That state is gone (its stack space reused) as soon as we return,
/// and it never leaves this process.
pub(crate) fn derive_aes_entry_key(
    master: &[u8; 32],
    salt: &[u8; FILE_RANDOM_LEN],
    id: &[u8; ID_LEN],
) -> Result<Zeroizing<[u8; 32]>, ()> {
    // info = label || algorithm id || entry id. Every part has a fixed length,
    // so two different (algorithm, id) pairs can never produce the same info.
    let mut info = Vec::with_capacity(AES_ENTRY_INFO_LABEL.len() + 1 + ID_LEN);
    info.extend_from_slice(AES_ENTRY_INFO_LABEL);
    info.push(Algorithm::Aes256Gcm.id());
    info.extend_from_slice(id);

    let hk = Hkdf::<Sha256>::new(Some(salt), master);
    let mut okm = Zeroizing::new([0u8; 32]);
    // `expand` only fails when the output is longer than 255 * 32 bytes, so
    // 32 is always valid; the Result keeps the (unreachable) failure an
    // error instead of a panic.
    hk.expand(&info, &mut *okm).map_err(|_| ())?;
    Ok(okm)
}

/// Derives a ONE-TIME key for a small record sealed as a single AEAD
/// envelope. Container pages use this with label `pyxis/v1/container-page`
/// (see container.rs).
///
/// ```text
/// record key = HKDF-SHA256( input key = master key,
///                           salt      = 16 fresh random bytes from the file,
///                           info      = label || algorithm id || context )
/// ```
///
/// Why a fresh key per write instead of a random nonce?
///
/// * For AES-256-GCM a random 12-byte nonce under one long-lived key is only
///   safe for a limited number of messages (birthday bound on 96 bits). A
///   key that is used for exactly ONE message can't repeat a nonce at all,
///   so the nonce can simply be all zeros. This is the same idea as the
///   per-file AES subkey of entries (`derive_aes_entry_key`).
/// * For XChaCha20-Poly1305 a random 24-byte nonce alone would also be fine,
///   but using the same construction for both algorithms means one code
///   path, one set of tests, and one explanation in FORMAT.md.
///
/// The `label` keeps these keys apart from every other key in the vault
/// (page keys, subkeys, other record types), and `context` (vault id, page
/// kind, location, and instance for a container page) ties the key to one
/// page: a copied envelope under another location derives a different key
/// and fails to open.
pub(crate) fn derive_record_key(
    master: &[u8; 32],
    label: &[u8],
    algorithm: Algorithm,
    salt: &[u8; FILE_RANDOM_LEN],
    context: &[u8],
) -> Result<Zeroizing<[u8; 32]>, ()> {
    // label and algorithm id have a fixed length per record type, so the
    // concatenation is unambiguous.
    let mut info = Vec::with_capacity(label.len() + 1 + context.len());
    info.extend_from_slice(label);
    info.push(algorithm.id());
    info.extend_from_slice(context);
    let hk = Hkdf::<Sha256>::new(Some(salt), master);
    let mut okm = Zeroizing::new([0u8; 32]);
    // Same as `derive_aes_entry_key`: a 32-byte output can never be too long,
    // so this cannot fail; the Result keeps it panic-free.
    hk.expand(&info, &mut *okm).map_err(|_| ())?;
    Ok(okm)
}

/// Everything needed to seal/open the chunks of ONE encrypted file.
///
/// Both variants hold a ready-to-use cipher object. Both cipher types wipe
/// their key material when dropped: `chacha20poly1305` always does, and for
/// AES we turn on the `zeroize` features of `aes` (round keys) and `polyval`
/// (the GHASH key) in Cargo.toml.
pub(crate) enum FileCipher {
    /// id 1: master key used directly, nonce = 16-byte random prefix || index.
    XChaCha {
        cipher: Box<XChaCha20Poly1305>,
        prefix: [u8; FILE_RANDOM_LEN],
    },
    /// id 2: per-file HKDF key, nonce = 4 zero bytes || index.
    Aes { cipher: Box<Aes256Gcm> },
}

impl FileCipher {
    /// Sets up the cipher for one file. `file_random` is the 16 random bytes
    /// from (or for) the file header. `Err(())` is unreachable in practice:
    /// the AES subkey derivation cannot fail for a 32-byte output (see
    /// `derive_aes_entry_key`); the Result keeps the path panic-free.
    pub(crate) fn new(
        key: &VaultKey,
        id: &[u8; ID_LEN],
        file_random: &[u8; FILE_RANDOM_LEN],
    ) -> Result<FileCipher, ()> {
        match key.algorithm() {
            Algorithm::XChaCha20Poly1305 => Ok(FileCipher::XChaCha {
                cipher: Box::new(XChaCha20Poly1305::new(key.master().into())),
                prefix: *file_random,
            }),
            Algorithm::Aes256Gcm => {
                // The subkey is wiped when `subkey` goes out of scope at the
                // end of this block; the cipher keeps only its expanded form.
                let subkey = derive_aes_entry_key(key.master(), file_random, id)?;
                Ok(FileCipher::Aes {
                    cipher: Box::new(Aes256Gcm::new((&*subkey).into())),
                })
            }
        }
    }

    fn xchacha_nonce(prefix: &[u8; 16], index: u64) -> [u8; 24] {
        let mut nonce = [0u8; 24];
        nonce[..16].copy_from_slice(prefix);
        nonce[16..].copy_from_slice(&index.to_be_bytes());
        nonce
    }

    fn aes_nonce(index: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&index.to_be_bytes());
        nonce
    }

    /// The nonce for chunk number `index`. Because the index is part of the
    /// nonce, chunks can't be reordered without failing their tag check.
    #[cfg(test)]
    pub(crate) fn nonce(&self, index: u64) -> Vec<u8> {
        match self {
            FileCipher::XChaCha { prefix, .. } => Self::xchacha_nonce(prefix, index).to_vec(),
            FileCipher::Aes { .. } => Self::aes_nonce(index).to_vec(),
        }
    }

    pub(crate) fn seal(&self, index: u64, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, ()> {
        let payload = Payload { msg: plain, aad };
        let result = match self {
            FileCipher::XChaCha { cipher, prefix } => {
                let nonce = Self::xchacha_nonce(prefix, index);
                cipher.encrypt((&nonce).into(), payload)
            }
            FileCipher::Aes { cipher } => {
                let nonce = Self::aes_nonce(index);
                cipher.encrypt((&nonce).into(), payload)
            }
        };
        result.map_err(|_| ())
    }

    pub(crate) fn open(
        &self,
        index: u64,
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ()> {
        let payload = Payload { msg: sealed, aad };
        let result = match self {
            FileCipher::XChaCha { cipher, prefix } => {
                let nonce = Self::xchacha_nonce(prefix, index);
                cipher.decrypt((&nonce).into(), payload)
            }
            FileCipher::Aes { cipher } => {
                let nonce = Self::aes_nonce(index);
                cipher.decrypt((&nonce).into(), payload)
            }
        };
        result.map(Zeroizing::new).map_err(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn seal_in_place_matches_seal_once_and_opens() {
        for alg in Algorithm::ALL {
            let key = [0x42u8; 32];
            let nonce = vec![0u8; alg.nonce_len()];
            for len in [0usize, 1, 15, 16, 17, 4096] {
                let msg: Vec<u8> = (0..len).map(|i| i as u8).collect();
                let whole = seal_once(alg, &key, &nonce, b"aad", &msg).unwrap();
                let mut buf = msg.clone();
                let tag = seal_once_in_place(alg, &key, &nonce, b"aad", &mut buf).unwrap();
                buf.extend_from_slice(&tag);
                assert_eq!(buf, whole, "{alg:?} len {len}");
                let opened = open_once(alg, &key, &nonce, b"aad", &buf).unwrap();
                assert_eq!(&opened[..], &msg[..]);
            }
            let mut buf = [0u8; 8];
            let short = vec![0u8; alg.nonce_len() - 1];
            assert!(seal_once_in_place(alg, &key, &short, b"", &mut buf).is_err());
        }
    }

    #[test]
    fn ids_and_names_round_trip() {
        for a in Algorithm::ALL {
            assert_eq!(Algorithm::from_id(a.id()), Some(a));
            assert_eq!(Algorithm::from_short_name(a.short_name()), Some(a));
        }
        assert_eq!(Algorithm::XChaCha20Poly1305.id(), 1);
        assert_eq!(Algorithm::Aes256Gcm.id(), 2);
        assert_eq!(Algorithm::DEFAULT, Algorithm::XChaCha20Poly1305);
        for unknown in [0u8, 3, 255] {
            assert_eq!(Algorithm::from_id(unknown), None);
        }
        assert_eq!(Algorithm::from_short_name("aes"), None);
    }

    #[test]
    fn debug_never_prints_the_key() {
        let key = VaultKey::new(Algorithm::Aes256Gcm, Zeroizing::new([0xAB; 32]));
        let shown = format!("{key:?}");
        assert!(shown.contains("Aes256Gcm"));
        assert!(!shown.contains("171") && !shown.to_lowercase().contains("ab, "));
    }

    // ---- Known-answer tests ------------------------------------------------
    // These check the RustCrypto crates (as we call them) against published
    // test vectors, so a wrong feature flag or a mixed-up argument order would
    // be caught.

    /// AES-256-GCM, "Test Case 16" from McGrew & Viega, "The Galois/Counter
    /// Mode of Operation (GCM)" (the vectors NIST's GCM validation uses):
    /// 256-bit key, 96-bit IV, 60-byte plaintext, 20-byte AAD.
    #[test]
    fn aes_256_gcm_known_answer_test_case_16() {
        let key: [u8; 32] = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
            .try_into()
            .unwrap();
        let iv = hex("cafebabefacedbaddecaf888");
        let plain = hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let expected_ct = hex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        );
        let expected_tag = hex("76fc6ece0f4e1768cddf8853bb2d551b");

        let sealed = seal_once(Algorithm::Aes256Gcm, &key, &iv, &aad, &plain).unwrap();
        assert_eq!(&sealed[..plain.len()], &expected_ct[..]);
        assert_eq!(&sealed[plain.len()..], &expected_tag[..]);
        let opened = open_once(Algorithm::Aes256Gcm, &key, &iv, &aad, &sealed).unwrap();
        assert_eq!(&opened[..], &plain[..]);
    }

    /// Test Cases 13 and 14 (same source): all-zero key and IV.
    #[test]
    fn aes_256_gcm_known_answer_test_cases_13_and_14() {
        let key = [0u8; 32];
        let iv = [0u8; 12];
        let empty = seal_once(Algorithm::Aes256Gcm, &key, &iv, &[], &[]).unwrap();
        assert_eq!(empty, hex("530f8afbc74536b9a963b4f1c4cb738b"));
        let block = seal_once(Algorithm::Aes256Gcm, &key, &iv, &[], &[0u8; 16]).unwrap();
        assert_eq!(
            block,
            hex("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")
        );
    }

    /// HKDF-SHA256, RFC 5869 Appendix A.1 ("Test Case 1").
    #[test]
    fn hkdf_sha256_known_answer_rfc5869_case_1() {
        let ikm = [0x0bu8; 22];
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let mut okm = [0u8; 42];
        Hkdf::<Sha256>::new(Some(&salt), &ikm)
            .expand(&info, &mut okm)
            .unwrap();
        assert_eq!(
            okm.to_vec(),
            hex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
            )
        );
    }

    // ---- Key separation and nonce uniqueness -------------------------------

    #[test]
    fn aes_file_keys_depend_on_master_salt_and_id() {
        let base = derive_aes_entry_key(&[1; 32], &[2; 16], &[3; 16]).unwrap();
        assert_eq!(
            *base,
            *derive_aes_entry_key(&[1; 32], &[2; 16], &[3; 16]).unwrap()
        );
        assert_ne!(
            *base,
            *derive_aes_entry_key(&[9; 32], &[2; 16], &[3; 16]).unwrap()
        );
        assert_ne!(
            *base,
            *derive_aes_entry_key(&[1; 32], &[9; 16], &[3; 16]).unwrap()
        );
        assert_ne!(
            *base,
            *derive_aes_entry_key(&[1; 32], &[2; 16], &[9; 16]).unwrap()
        );
        // ...and the per-file key is never the master key itself.
        assert_ne!(*base, [1; 32]);
    }

    #[test]
    fn aes_nonce_is_four_zero_bytes_then_big_endian_index() {
        let key = VaultKey::new(Algorithm::Aes256Gcm, Zeroizing::new([1; 32]));
        let fc = FileCipher::new(&key, &[0; 16], &[0; 16]).unwrap();
        assert_eq!(fc.nonce(0), [0u8; 12]);
        assert_eq!(
            fc.nonce(0x0102_0304_0506_0708),
            [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]
        );
    }

    #[test]
    fn nonces_never_repeat_within_a_file() {
        for alg in Algorithm::ALL {
            let key = VaultKey::new(alg, Zeroizing::new([1; 32]));
            let fc = FileCipher::new(&key, &[5; 16], &[6; 16]).unwrap();
            let mut seen = HashSet::new();
            for index in (0..10_000u64).chain([u64::MAX - 1, u64::MAX]) {
                assert!(seen.insert(fc.nonce(index)), "{alg}: repeat at {index}");
            }
        }
    }

    /// Across files the AES nonces DO repeat (every file starts at 0), which
    /// is fine because the key differs. What must never repeat is the
    /// (key, nonce) pair. We check that over many files and chunks, using the
    /// real random salts and ids the vault would use.
    #[test]
    fn key_nonce_pairs_never_repeat_across_files() {
        use chacha20poly1305::aead::{OsRng, rand_core::RngCore};
        let master = [7u8; 32];
        let mut pairs: HashSet<([u8; 32], u64)> = HashSet::with_capacity(2_000 * 16);
        let mut xchacha_nonces = HashSet::with_capacity(2_000 * 16);
        let xkey = VaultKey::new(Algorithm::XChaCha20Poly1305, Zeroizing::new(master));
        for _ in 0..2_000 {
            let (mut salt, mut id) = ([0u8; 16], [0u8; 16]);
            OsRng.fill_bytes(&mut salt);
            OsRng.fill_bytes(&mut id);
            let subkey = derive_aes_entry_key(&master, &salt, &id).unwrap();
            let fc = FileCipher::new(&xkey, &id, &salt).unwrap();
            for index in 0..16u64 {
                assert!(pairs.insert((*subkey, index)));
                // XChaCha: one key for the whole vault, so the nonce alone
                // must be unique across files.
                assert!(xchacha_nonces.insert(fc.nonce(index)));
            }
        }
    }

    #[test]
    fn wrong_nonce_length_is_an_error_not_a_panic() {
        let key = [0u8; 32];
        assert!(seal_once(Algorithm::Aes256Gcm, &key, &[0; 24], &[], b"x").is_err());
        assert!(seal_once(Algorithm::XChaCha20Poly1305, &key, &[0; 12], &[], b"x").is_err());
        assert!(open_once(Algorithm::Aes256Gcm, &key, &[0; 12], &[], &[0; 3]).is_err());
    }
}
