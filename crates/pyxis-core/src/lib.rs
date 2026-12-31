//! pyxis-core: all the cryptography for Pyxis lives here.
//! Front ends (the CLI now, the Tauri app later) are thin layers on top.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, rand_core::RngCore},
};
use zeroize::Zeroizing;

pub mod chunked;
pub mod cipher;
pub mod container;
pub mod kdf;
pub mod ops;
pub mod problem;
pub mod quick;
pub mod recovery;
pub mod rekey;
pub mod repair;
pub mod single_file;
pub mod store;
pub mod tags;
pub mod thumbs;
pub mod vault;
pub mod wipe;

/// XChaCha20 nonces are always 24 bytes (192 bits).
pub(crate) const NONCE_LEN: usize = 24;
/// Poly1305 authentication tags are always 16 bytes.
pub(crate) const TAG_LEN: usize = 16;
pub const SALT_LEN: usize = 16;

/// Makes a new random salt. Call this ONCE when a vault is created,
/// then store it with the vault and reuse it to unlock.
pub fn generate_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN]; // 16 zero bytes...
    OsRng.fill_bytes(&mut salt); // ...overwritten with secure random bytes
    salt
}

/// Argon2id cost settings. They get stored in the vault header, so they can be
/// raised in the future without breaking old vaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory used per guess, in KiB (65536 KiB = 64 MiB).
    pub mem_kib: u32,
    /// Number of passes over that memory.
    pub iterations: u32,
    /// Number of threads.
    pub parallelism: u32,
}

impl KdfParams {
    pub const DEFAULT: KdfParams = KdfParams {
        mem_kib: 65536,
        iterations: 3,
        parallelism: 1,
    };

    // Limits on what a FILE may ask for. Settings are read from files (the
    // vault header, a single encrypted file), and files can be hostile:
    // without limits, a crafted file could ask Argon2 for 4 TB of RAM and
    // freeze the program before the password is even checked.
    //
    // The memory ceiling depends on the platform: a phone that is asked for
    // 1 GiB is likely to be killed by the system halfway, so Android reads
    // at most 512 MiB (the app already refuses "Paranoid" there for new
    // vaults). Desktop reads up to 1 GiB, the "Paranoid" preset.
    #[cfg(not(target_os = "android"))]
    pub const MAX_MEM_KIB: u32 = 1024 * 1024; // 1 GiB
    #[cfg(target_os = "android")]
    pub const MAX_MEM_KIB: u32 = 512 * 1024; // 512 MiB
    pub const MAX_ITERATIONS: u32 = 20;
    pub const MAX_PARALLELISM: u32 = 16;
    /// Argon2's own floor is 8 KiB per lane; anything below cannot run.
    pub const MIN_MEM_KIB_PER_LANE: u32 = 8;

    /// True if these settings are within the limits above (and not zero).
    /// Used by every reader of stored settings, so the vault header and the
    /// single-file format can never drift apart. Checked BEFORE Argon2 runs.
    pub fn is_acceptable(&self) -> bool {
        self.mem_kib <= Self::MAX_MEM_KIB
            && (1..=Self::MAX_ITERATIONS).contains(&self.iterations)
            && (1..=Self::MAX_PARALLELISM).contains(&self.parallelism)
            && self.mem_kib >= Self::MIN_MEM_KIB_PER_LANE * self.parallelism
    }
}

/// The shortest NEW password we accept, in characters (not bytes, so "ü"
/// counts once). Shared by the CLI, the desktop app and every core function
/// that sets a password, so they can't disagree.
///
/// Why only when SETTING a password? Old vaults and files may have shorter
/// passwords (the CLI used to accept anything). Refusing to OPEN them would
/// lock people out of their own data, so unlocking never checks this.
pub const MIN_PASSWORD_CHARS: usize = 8;

/// Checks a new password against `MIN_PASSWORD_CHARS`. Passwords reach us as
/// bytes; if they're valid UTF-8 we count characters, otherwise bytes.
pub fn new_password_ok(password: &[u8]) -> bool {
    let chars = match std::str::from_utf8(password) {
        Ok(text) => text.chars().count(),
        Err(_) => password.len(),
    };
    chars >= MIN_PASSWORD_CHARS
}

/// Turns a password + salt into a 32-byte key, using the given cost settings.
/// Same password + same salt + same settings = same key, every time.
/// That's how unlocking works.
pub fn derive_key_with_params(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    kdf: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, argon2::Error> {
    // Some(32) = output length in bytes (our key size).
    let params = Params::new(kdf.mem_kib, kdf.iterations, kdf.parallelism, Some(32))?;
    // Argon2id is the recommended variant: it resists both GPU guessing
    // and side-channel attacks. V0x13 is the current version of the algorithm.
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    // Zeroizing wraps the key so its memory is overwritten with zeros
    // automatically when it goes out of scope. No leftover key bytes in RAM.
    let mut key = Zeroizing::new([0u8; 32]);
    // The Argon2 workspace is KEK-equivalent key material, not scratch
    // space: with parallelism = 1 (all Pyxis presets) its final 1 KiB block
    // alone regenerates the derived key via blake2b_long with zero
    // password guessing. It therefore lives on exclusively owned,
    // page-aligned OS pages that (on Linux/Android) crash dumps exclude
    // and forked children never inherit, that are best-effort `mlock`ed
    // up to 64 MiB, and that are volatile-zeroized and returned to the OS
    // on every exit path — `Drop` runs on the `Ok` and `Err` branches
    // alike. `hash_password_into_with_memory` takes that workspace from
    // us; `hash_password_into` would allocate a plain `Vec<Block>` and
    // drop it unwiped.
    let mut workspace =
        pyxis_mlock::GuardedSlice::<argon2::Block>::new(argon2.params().block_count());
    // `&mut *key` reaches through the Zeroizing wrapper to the array inside.
    argon2.hash_password_into_with_memory(password, salt, &mut *key, workspace.as_mut_slice())?;
    Ok(key)
}

/// Same as `derive_key_with_params`, using the default settings.
pub fn derive_key(
    password: &[u8],
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; 32]>, argon2::Error> {
    derive_key_with_params(password, salt, &KdfParams::DEFAULT)
}

/// Encrypts `plaintext` and returns nonce + ciphertext as one blob.
/// Returns `None` if the AEAD rejects the input (e.g. plaintext exceeding
/// the ChaCha20 32-bit block-counter limit); like `decrypt` below, this
/// never panics.
pub fn encrypt(key: &[u8; 32], plaintext: &[u8]) -> Option<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    // A fresh random nonce every single time. Never reuse one with the same key.
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let ciphertext = cipher.encrypt(&nonce, plaintext).ok()?;

    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Some(out)
}

/// Returns None if the data is too short, the key is wrong, or it was tampered with.
pub fn decrypt(key: &[u8; 32], data: &[u8]) -> Option<Vec<u8>> {
    // Even empty plaintext produces a nonce and a tag, so anything shorter is garbage.
    if data.len() < NONCE_LEN + TAG_LEN {
        return None;
    }
    let (nonce, ciphertext) = data.split_at(NONCE_LEN);
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher.decrypt(XNonce::from_slice(nonce), ciphertext).ok()
}

/// The headerless single-file layout (read only, see `single_file.rs`):
/// `[salt 16][nonce 24][ciphertext + tag 16]`, key = Argon2id with the
/// DEFAULT settings (not stored in the file!). Files are written in the
/// prefixed format in `single_file.rs`; there is deliberately no headerless
/// *encrypt* function (tests build such files by hand).
///
/// Encrypted file bytes + password in, plaintext out (or None).
pub fn decrypt_with_password(password: &[u8], data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if data.len() < SALT_LEN {
        return None;
    }
    let (salt, rest) = data.split_at(SALT_LEN);

    // Turn the 16-byte slice into a fixed [u8; 16] array.
    // `.ok()?` means "if this fails, return None from the whole function".
    let salt: &[u8; SALT_LEN] = salt.try_into().ok()?;

    let key = derive_key(password, salt).ok()?;

    // Wrap the plaintext in Zeroizing so it's wiped when the caller is done with it.
    decrypt(&key, rest).map(Zeroizing::new)
}

/// The laws in LAWS.md, as property tests.
#[cfg(test)]
mod laws;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_key_known_answer() {
        // Pins the exact keys the historical `hash_password_into`-based
        // implementation produced (captured before the guarded-workspace
        // change). The guarded workspace must derive bit-identical keys,
        // or every existing vault and single file would stop opening.
        let a = derive_key_with_params(
            b"correct horse battery staple",
            &[7u8; SALT_LEN],
            &KdfParams {
                mem_kib: 64,
                iterations: 1,
                parallelism: 1,
            },
        )
        .unwrap();
        assert_eq!(
            *a,
            [
                0x96, 0xa8, 0x8b, 0xe1, 0x5c, 0x96, 0x89, 0xb1, 0x9b, 0x14, 0x53, 0xa1, 0xb6, 0xa9,
                0x3f, 0x5c, 0x63, 0x0c, 0x5a, 0xdf, 0x3f, 0xde, 0x1b, 0xd9, 0xad, 0x08, 0xce, 0xb8,
                0xe8, 0x1a, 0xda, 0x54,
            ]
        );
        // A second lane exercises the multi-lane workspace layout.
        let b = derive_key_with_params(
            b"correct horse battery staple",
            &[7u8; SALT_LEN],
            &KdfParams {
                mem_kib: 64,
                iterations: 1,
                parallelism: 2,
            },
        )
        .unwrap();
        assert_eq!(
            *b,
            [
                0x2f, 0xfa, 0xb4, 0xa4, 0xba, 0x01, 0x9b, 0x26, 0x1d, 0x73, 0x32, 0x76, 0x75, 0xa7,
                0x96, 0xd4, 0xed, 0x16, 0x36, 0x14, 0xda, 0x9b, 0xf9, 0x84, 0xa1, 0x91, 0xa3, 0xcc,
                0x4f, 0x5a, 0x40, 0x35,
            ]
        );
    }

    #[test]
    fn argon2_block_is_zeroize() {
        // Compile-time proof that the `zeroize` feature on our argon2
        // dependency is enabled: without it the crate never wipes its
        // internal H0 digest (64 bytes of Blake2b state over the raw
        // password) nor its finalize intermediates.
        fn assert_zeroize<T: zeroize::Zeroize>() {}
        assert_zeroize::<argon2::Block>();
    }

    #[test]
    fn round_trip() {
        let key = [7u8; 32];
        let blob = encrypt(&key, b"hello vault").unwrap();
        assert_eq!(decrypt(&key, &blob).unwrap(), b"hello vault");
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let key = [7u8; 32];
        let blob = encrypt(&key, b"").unwrap();
        assert_eq!(blob.len(), NONCE_LEN + TAG_LEN);
        assert_eq!(decrypt(&key, &blob).unwrap(), b"");
    }

    #[test]
    fn tampering_is_detected() {
        let key = [7u8; 32];
        let mut blob = encrypt(&key, b"hello vault").unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 1; // flip one bit
        assert!(decrypt(&key, &blob).is_none());
    }

    #[test]
    fn wrong_key_fails() {
        let blob = encrypt(&[7u8; 32], b"hello vault").unwrap();
        assert!(decrypt(&[8u8; 32], &blob).is_none());
    }

    #[test]
    fn too_short_input_is_rejected() {
        assert!(decrypt(&[7u8; 32], &[0u8; 30]).is_none());
    }

    #[test]
    fn nonces_are_never_reused() {
        let key = [7u8; 32];
        let a = encrypt(&key, b"same message").unwrap();
        let b = encrypt(&key, b"same message").unwrap();
        assert_ne!(a[..NONCE_LEN], b[..NONCE_LEN]);
        assert_ne!(a, b);
    }

    const CHEAP_KDF: KdfParams = KdfParams {
        mem_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    #[test]
    fn same_password_and_salt_gives_same_key() {
        let salt = [1u8; SALT_LEN];
        let a = derive_key_with_params(b"correct horse", &salt, &CHEAP_KDF).unwrap();
        let b = derive_key_with_params(b"correct horse", &salt, &CHEAP_KDF).unwrap();
        assert_eq!(*a, *b); // `*` looks through the Zeroizing wrapper
    }

    #[test]
    fn different_salt_gives_different_key() {
        let a = derive_key_with_params(b"correct horse", &[1u8; SALT_LEN], &CHEAP_KDF).unwrap();
        let b = derive_key_with_params(b"correct horse", &[2u8; SALT_LEN], &CHEAP_KDF).unwrap();
        assert_ne!(*a, *b);
    }

    #[test]
    fn password_round_trip_and_wrong_password() {
        let salt = generate_salt();
        let key = derive_key_with_params(b"correct horse", &salt, &CHEAP_KDF).unwrap();
        let blob = encrypt(&key, b"secret photo bytes").unwrap();

        // Right password: we get the data back.
        let key_again = derive_key_with_params(b"correct horse", &salt, &CHEAP_KDF).unwrap();
        assert_eq!(decrypt(&key_again, &blob).unwrap(), b"secret photo bytes");

        // Wrong password: different key, so the tag check fails.
        let wrong = derive_key_with_params(b"wrong horse", &salt, &CHEAP_KDF).unwrap();
        assert!(decrypt(&wrong, &blob).is_none());
    }

    #[test]
    fn legacy_file_round_trip() {
        // Build a legacy file by hand: salt, then nonce + ciphertext + tag.
        let salt = [9u8; SALT_LEN];
        let key = derive_key(b"legacy pw", &salt).unwrap();
        let mut blob = salt.to_vec();
        blob.extend_from_slice(&encrypt(&key, b"file contents").unwrap());
        assert_eq!(
            &**decrypt_with_password(b"legacy pw", &blob).unwrap(),
            b"file contents"
        );
        assert!(decrypt_with_password(b"nope", &blob).is_none());
    }

    #[test]
    fn new_password_rule_counts_characters() {
        assert!(!new_password_ok(b""));
        assert!(!new_password_ok(b"1234567"));
        assert!(new_password_ok(b"12345678"));
        // 7 characters but 14 bytes: still too short.
        assert!(!new_password_ok("ééééééé".as_bytes()));
        assert!(new_password_ok("éééééééé".as_bytes()));
    }

    #[test]
    fn kdf_limits() {
        assert!(KdfParams::DEFAULT.is_acceptable());
        let ok = KdfParams::DEFAULT;
        for bad in [
            KdfParams {
                mem_kib: KdfParams::MAX_MEM_KIB + 1,
                ..ok
            },
            KdfParams {
                iterations: 0,
                ..ok
            },
            KdfParams {
                iterations: 21,
                ..ok
            },
            KdfParams {
                parallelism: 0,
                ..ok
            },
            KdfParams {
                parallelism: 17,
                ..ok
            },
            // Memory floor: Argon2 needs 8 KiB per lane.
            KdfParams { mem_kib: 0, ..ok },
            KdfParams {
                mem_kib: 15,
                parallelism: 2,
                ..ok
            },
        ] {
            assert!(!bad.is_acceptable(), "{bad:?}");
        }
    }
}
