//! Quick unlock (Android, biometrics): the optional file `quick.gvq`.
//!
//! **In plain English:** with quick unlock switched on, the vault's master
//! key is ALSO stored a second time, next to the vault, locked by a random
//! "quick-unlock key" (QUK). The QUK itself is locked by a key that lives in
//! the phone's secure hardware (Android Keystore) and only works after a
//! strong biometric (fingerprint) check. So a fingerprint never "says yes"
//! to anything: it lets the hardware decrypt the QUK, and only the QUK can
//! decrypt the master key. Argon2 (the password) is NOT involved on this
//! path, which is the trade-off explained in docs/BIOMETRIC.md.
//!
//! This module is only the format and the cryptography (no Android, no
//! policy): the Keystore part is done by the app, which hands in the
//! Keystore's IV and ciphertext. The app decides *when* quick unlock may
//! be used (pyxis-app `src/quick/policy.rs`).
//!
//! Layout (FORMAT.md section 8), 187 bytes:
//!
//! ```text
//!   0   4  magic "PXQU"
//!   4   1  quick format version = 1
//!   5   1  vault algorithm id (must equal the header's)
//!   6  16  enrollment id (random; names the Keystore key and the state file)
//!  22  32  SHA-256 of vault.pxh when quick unlock was switched on
//!  54   1  where the Keystore key lives: 1 = TEE, 2 = StrongBox
//!  ---- bytes 0..55 are the "prefix": the AAD of BOTH layers ----
//!  55  12  Keystore AES-GCM IV (chosen by the Keystore)
//!  67  48  Keystore AES-256-GCM(QUK) = 32 bytes + 16-byte tag
//! 115  24  XChaCha20-Poly1305 nonce (random)
//! 139  48  XChaCha20-Poly1305(key = QUK, master key) = 32 + 16-byte tag
//! ```
//!
//! AAD = `"pyxis/v1/quick-unlock"` ‖ prefix. Binding the header's hash means
//! any password change or rekey (by any Pyxis version, or the CLI) makes
//! the file useless instead of unlocking with a stale key: it is refused
//! before the fingerprint prompt even opens.

use crate::cipher::{Algorithm, VaultKey, open_once, seal_once};
use chacha20poly1305::aead::{OsRng, rand_core::RngCore};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

/// The file name, at the top of the vault folder (next to vault.pxh).
pub const QUICK_FILE: &str = "quick.gvq";
/// The app's authenticated policy state (pyxis-app `src/quick/state.rs`).
pub const QUICK_STATE_FILE: &str = "quick.gvs";

const MAGIC: &[u8; 4] = b"PXQU";
pub const QUICK_VERSION: u8 = 1;
const AAD_LABEL: &[u8] = b"pyxis/v1/quick-unlock";
pub const ENROLLMENT_LEN: usize = 16;
const PREFIX_LEN: usize = 4 + 1 + 1 + ENROLLMENT_LEN + 32 + 1;
pub const KEYSTORE_IV_LEN: usize = 12;
pub const KEYSTORE_SEALED_LEN: usize = 32 + 16;
const NONCE_LEN: usize = 24;
const WRAPPED_LEN: usize = 32 + 16;
pub const QUICK_LEN: usize =
    PREFIX_LEN + KEYSTORE_IV_LEN + KEYSTORE_SEALED_LEN + NONCE_LEN + WRAPPED_LEN;

/// Where the Keystore says its key lives. A software-only key is never
/// accepted (the app refuses to switch quick unlock on).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyLevel {
    Tee = 1,
    StrongBox = 2,
}

impl KeyLevel {
    pub fn from_id(id: u8) -> Option<KeyLevel> {
        match id {
            1 => Some(KeyLevel::Tee),
            2 => Some(KeyLevel::StrongBox),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            KeyLevel::Tee => "TEE",
            KeyLevel::StrongBox => "StrongBox",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickError {
    /// Not a quick-unlock file, or the wrong size.
    BadFile,
    /// Made by a newer Pyxis.
    UnsupportedVersion(u8),
    /// The vault's key file changed since quick unlock was switched on
    /// (password change, rekey, another vault's file).
    StaleHeader,
    /// The QUK from the Keystore didn't open the master key (tampered file).
    Damaged,
}

impl fmt::Display for QuickError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QuickError::BadFile => write!(f, "not a quick-unlock file"),
            QuickError::UnsupportedVersion(v) => write!(f, "quick-unlock file version {v}"),
            QuickError::StaleHeader => write!(f, "the vault's key file changed"),
            QuickError::Damaged => write!(f, "quick-unlock file failed its integrity check"),
        }
    }
}

impl std::error::Error for QuickError {}

/// SHA-256 of the bytes of vault.pxh.
pub fn header_hash(header_bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(header_bytes).into()
}

/// A new random enrollment id.
pub fn new_enrollment() -> [u8; ENROLLMENT_LEN] {
    let mut id = [0u8; ENROLLMENT_LEN];
    OsRng.fill_bytes(&mut id);
    id
}

/// A new random quick-unlock key (wiped when dropped).
pub fn new_quk() -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *k);
    k
}

/// What the AAD is made of. Known before the Keystore is asked to seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuickBinding {
    pub algorithm: Algorithm,
    pub enrollment: [u8; ENROLLMENT_LEN],
    pub header_hash: [u8; 32],
    pub level: KeyLevel,
}

impl QuickBinding {
    fn prefix(&self) -> [u8; PREFIX_LEN] {
        let mut p = [0u8; PREFIX_LEN];
        p[0..4].copy_from_slice(MAGIC);
        p[4] = QUICK_VERSION;
        p[5] = self.algorithm as u8;
        p[6..22].copy_from_slice(&self.enrollment);
        p[22..54].copy_from_slice(&self.header_hash);
        p[54] = self.level as u8;
        p
    }

    /// The associated data of both layers (Keystore and XChaCha).
    pub fn aad(&self) -> Vec<u8> {
        let mut aad = AAD_LABEL.to_vec();
        aad.extend_from_slice(&self.prefix());
        aad
    }
}

/// A parsed `quick.gvq`.
#[derive(Clone, PartialEq, Eq)]
pub struct QuickBlob {
    pub binding: QuickBinding,
    pub keystore_iv: [u8; KEYSTORE_IV_LEN],
    pub keystore_sealed: [u8; KEYSTORE_SEALED_LEN],
    nonce: [u8; NONCE_LEN],
    wrapped: [u8; WRAPPED_LEN],
}

impl fmt::Debug for QuickBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuickBlob")
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

impl QuickBlob {
    /// Wraps `key` (the master key) under `quk`. `keystore_iv` and
    /// `keystore_sealed` are what the Keystore returned when it sealed the
    /// QUK with `binding.aad()`. The vault's algorithm must match.
    pub fn seal(
        key: &VaultKey,
        binding: QuickBinding,
        quk: &[u8; 32],
        keystore_iv: [u8; KEYSTORE_IV_LEN],
        keystore_sealed: [u8; KEYSTORE_SEALED_LEN],
    ) -> Result<QuickBlob, QuickError> {
        if binding.algorithm != key.algorithm() {
            return Err(QuickError::BadFile);
        }
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        // The QUK is random and used for exactly one message: a random
        // nonce can't repeat under it.
        let sealed = seal_once(
            Algorithm::XChaCha20Poly1305,
            quk,
            &nonce,
            &binding.aad(),
            key.master(),
        )
        .map_err(|_| QuickError::Damaged)?;
        let mut wrapped = [0u8; WRAPPED_LEN];
        wrapped.copy_from_slice(&sealed);
        Ok(QuickBlob {
            binding,
            keystore_iv,
            keystore_sealed,
            nonce,
            wrapped,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(QUICK_LEN);
        out.extend_from_slice(&self.binding.prefix());
        out.extend_from_slice(&self.keystore_iv);
        out.extend_from_slice(&self.keystore_sealed);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.wrapped);
        out
    }

    /// Parses (does not decrypt). Strict: exact length, known version,
    /// known algorithm and key level.
    pub fn from_bytes(data: &[u8]) -> Result<QuickBlob, QuickError> {
        if data.len() < 5 || &data[0..4] != MAGIC {
            return Err(QuickError::BadFile);
        }
        if data[4] != QUICK_VERSION {
            return Err(QuickError::UnsupportedVersion(data[4]));
        }
        if data.len() != QUICK_LEN {
            return Err(QuickError::BadFile);
        }
        let algorithm = Algorithm::from_id(data[5]).ok_or(QuickError::BadFile)?;
        let level = KeyLevel::from_id(data[54]).ok_or(QuickError::BadFile)?;
        let at = |from: usize, len: usize| &data[from..from + len];
        let mut o = PREFIX_LEN;
        // The length check above pins every field, so these conversions
        // cannot fail; map_err keeps any (unreachable) failure an error.
        let conv_err = || QuickError::BadFile;
        let keystore_iv: [u8; KEYSTORE_IV_LEN] =
            at(o, KEYSTORE_IV_LEN).try_into().map_err(|_| conv_err())?;
        o += KEYSTORE_IV_LEN;
        let keystore_sealed: [u8; KEYSTORE_SEALED_LEN] = at(o, KEYSTORE_SEALED_LEN)
            .try_into()
            .map_err(|_| conv_err())?;
        o += KEYSTORE_SEALED_LEN;
        let nonce: [u8; NONCE_LEN] = at(o, NONCE_LEN).try_into().map_err(|_| conv_err())?;
        o += NONCE_LEN;
        let wrapped: [u8; WRAPPED_LEN] = at(o, WRAPPED_LEN).try_into().map_err(|_| conv_err())?;
        Ok(QuickBlob {
            binding: QuickBinding {
                algorithm,
                enrollment: data[6..22].try_into().map_err(|_| conv_err())?,
                header_hash: data[22..54].try_into().map_err(|_| conv_err())?,
                level,
            },
            keystore_iv,
            keystore_sealed,
            nonce,
            wrapped,
        })
    }

    /// True if this file was made for exactly this vault.pxh.
    pub fn matches_header(&self, header_bytes: &[u8]) -> bool {
        use subtle::ConstantTimeEq;
        bool::from(self.binding.header_hash.ct_eq(&header_hash(header_bytes)))
    }

    /// Opens the master key with the QUK the Keystore released. Checks the
    /// header binding first (`StaleHeader`), then authenticates everything
    /// (`Damaged`).
    pub fn open(&self, quk: &[u8; 32], header_bytes: &[u8]) -> Result<VaultKey, QuickError> {
        if !self.matches_header(header_bytes) {
            return Err(QuickError::StaleHeader);
        }
        let plain = open_once(
            Algorithm::XChaCha20Poly1305,
            quk,
            &self.nonce,
            &self.binding.aad(),
            &self.wrapped,
        )
        .map_err(|_| QuickError::Damaged)?;
        if plain.len() != 32 {
            return Err(QuickError::Damaged);
        }
        let mut master = Zeroizing::new([0u8; 32]);
        master.copy_from_slice(&plain);
        Ok(VaultKey::new(self.binding.algorithm, master))
    }
}

/// True if `a` and `b` hold the same master key (constant time). Used by
/// the app's tests and to double-check a freshly enabled quick unlock.
pub fn same_key(a: &VaultKey, b: &VaultKey) -> bool {
    use subtle::ConstantTimeEq;
    a.algorithm() == b.algorithm() && bool::from(a.master().ct_eq(b.master()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(alg: Algorithm, b: u8) -> VaultKey {
        VaultKey::new(alg, Zeroizing::new([b; 32]))
    }

    /// Stands in for the Keystore layer: just copies the QUK (the real one
    /// is AES-GCM in secure hardware; the app's tests fake that too).
    fn blob_for(k: &VaultKey, header: &[u8], quk: &[u8; 32]) -> QuickBlob {
        let binding = QuickBinding {
            algorithm: k.algorithm(),
            enrollment: [7; 16],
            header_hash: header_hash(header),
            level: KeyLevel::Tee,
        };
        let mut sealed = [0u8; KEYSTORE_SEALED_LEN];
        sealed[..32].copy_from_slice(quk);
        QuickBlob::seal(k, binding, quk, [1; 12], sealed).unwrap()
    }

    #[test]
    fn round_trip_for_both_algorithms() {
        for alg in Algorithm::ALL {
            for level in [KeyLevel::Tee, KeyLevel::StrongBox] {
                let k = key(alg, 9);
                let header = b"header bytes".to_vec();
                let quk = [5u8; 32];
                let binding = QuickBinding {
                    algorithm: alg,
                    enrollment: [7u8; 16],
                    header_hash: header_hash(&header),
                    level,
                };
                let mut sealed = [0u8; KEYSTORE_SEALED_LEN];
                sealed[..32].copy_from_slice(&quk);
                let blob = QuickBlob::seal(&k, binding, &quk, [1; 12], sealed).unwrap();
                let blob2 = QuickBlob::seal(&k, binding, &quk, [1; 12], sealed).unwrap();
                assert_ne!(blob.to_bytes(), blob2.to_bytes(), "fresh nonce per seal");
                let bytes = blob.to_bytes();
                assert_eq!(bytes.len(), QUICK_LEN);
                assert_eq!(QUICK_LEN, 187);
                let back = QuickBlob::from_bytes(&bytes).unwrap();
                assert_eq!(back, blob);
                let opened = back.open(&quk, &header).unwrap();
                assert!(same_key(&opened, &k));
                assert_eq!(opened.algorithm(), alg);
                assert!(!same_key(&opened, &key(alg, 10)));
                let other_alg = match alg {
                    Algorithm::XChaCha20Poly1305 => Algorithm::Aes256Gcm,
                    Algorithm::Aes256Gcm => Algorithm::XChaCha20Poly1305,
                };
                assert!(!same_key(&opened, &key(other_alg, 9)));
            }
        }
    }

    #[test]
    fn every_byte_is_authenticated_or_checked() {
        for alg in Algorithm::ALL {
            let k = key(alg, 3);
            let header = b"h".to_vec();
            let quk = [8u8; 32];
            let bytes = blob_for(&k, &header, &quk).to_bytes();
            for i in 0..bytes.len() {
                // The Keystore part (55..115) is authenticated by the Keystore's
                // own GCM tag, not here; everything else must fail.
                if (PREFIX_LEN..PREFIX_LEN + KEYSTORE_IV_LEN + KEYSTORE_SEALED_LEN).contains(&i) {
                    continue;
                }
                let mut bad = bytes.clone();
                bad[i] ^= 1;
                let opened = QuickBlob::from_bytes(&bad).and_then(|b| b.open(&quk, &header));
                assert!(opened.is_err(), "{alg}: byte {i} not checked");
            }

            // Valid-enum AAD substitution (must pass from_bytes and fail open() via AAD):
            // 1) KeyLevel Tee (1) -> StrongBox (2)
            let mut swapped_level = bytes.clone();
            swapped_level[54] = KeyLevel::StrongBox as u8;
            let parsed_level = QuickBlob::from_bytes(&swapped_level).unwrap();
            assert_eq!(
                parsed_level.open(&quk, &header).unwrap_err(),
                QuickError::Damaged
            );

            // 2) Algorithm XChaCha (1) <-> Aes (2)
            let mut swapped_alg = bytes;
            swapped_alg[5] = match alg {
                Algorithm::XChaCha20Poly1305 => Algorithm::Aes256Gcm.id(),
                Algorithm::Aes256Gcm => Algorithm::XChaCha20Poly1305.id(),
            };
            let parsed_alg = QuickBlob::from_bytes(&swapped_alg).unwrap();
            assert_eq!(
                parsed_alg.open(&quk, &header).unwrap_err(),
                QuickError::Damaged
            );
        }
    }

    #[test]
    fn another_vault_or_a_changed_header_is_refused_before_decrypting() {
        let k = key(Algorithm::Aes256Gcm, 1);
        let quk = [2u8; 32];
        let blob = blob_for(&k, b"vault A header", &quk);
        assert_eq!(
            blob.open(&quk, b"vault B header").unwrap_err(),
            QuickError::StaleHeader
        );
        assert!(!blob.matches_header(b"vault B header"));
        assert!(blob.matches_header(b"vault A header"));
    }

    #[test]
    fn a_wrong_quk_fails() {
        let k = key(Algorithm::XChaCha20Poly1305, 1);
        let blob = blob_for(&k, b"h", &[2u8; 32]);
        assert_eq!(
            blob.open(&[3u8; 32], b"h").unwrap_err(),
            QuickError::Damaged
        );
    }

    #[test]
    fn versions_lengths_and_levels_are_strict() {
        let k = key(Algorithm::XChaCha20Poly1305, 1);
        let bytes = blob_for(&k, b"h", &[2u8; 32]).to_bytes();
        let mut newer = bytes.clone();
        newer[4] = 2;
        assert_eq!(
            QuickBlob::from_bytes(&newer).unwrap_err(),
            QuickError::UnsupportedVersion(2)
        );
        assert_eq!(
            QuickBlob::from_bytes(&bytes[..QUICK_LEN - 1]).unwrap_err(),
            QuickError::BadFile
        );
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            QuickBlob::from_bytes(&longer).unwrap_err(),
            QuickError::BadFile
        );
        let mut software = bytes.clone();
        software[54] = 0;
        assert_eq!(
            QuickBlob::from_bytes(&software).unwrap_err(),
            QuickError::BadFile
        );
        let mut alg = bytes.clone();
        alg[5] = 9;
        assert_eq!(
            QuickBlob::from_bytes(&alg).unwrap_err(),
            QuickError::BadFile
        );
        assert_eq!(
            QuickBlob::from_bytes(b"GVLT").unwrap_err(),
            QuickError::BadFile
        );
    }

    #[test]
    fn the_algorithm_must_match_the_key() {
        let k = key(Algorithm::XChaCha20Poly1305, 1);
        let binding = QuickBinding {
            algorithm: Algorithm::Aes256Gcm,
            enrollment: [0; 16],
            header_hash: [0; 32],
            level: KeyLevel::StrongBox,
        };
        assert!(QuickBlob::seal(&k, binding, &[1; 32], [0; 12], [0; 48]).is_err());
    }

    #[test]
    fn debug_never_shows_key_material() {
        let k = key(Algorithm::XChaCha20Poly1305, 0xAB);
        let blob = blob_for(&k, b"h", &[0xCD; 32]);
        let text = format!("{blob:?}");
        assert!(!text.contains("wrapped") && !text.contains("nonce"));
    }
}
