//! Tests for the single-file format, both algorithms, plus the legacy
//! fallback. Legacy files are built here in code (no binary fixtures).

use super::*;
use crate::{derive_key, encrypt as legacy_seal};
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Cheap Argon2 so the tests stay fast.
const CHEAP: KdfParams = KdfParams {
    mem_kib: 64,
    iterations: 1,
    parallelism: 1,
};
const PW: &[u8] = b"test password";

/// A scratch folder that deletes itself.
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Scratch {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pyxis-single-file-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn seal(alg: Algorithm, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // CHEAP settings are below the new-file floor, so fixtures go through
    // the test-only bypass; the public `encrypt` is separately proven to
    // reject them.
    encrypt_for_tests(PW, alg, CHEAP, &mut Cursor::new(data), &mut out).unwrap();
    out
}

fn open(blob: &[u8], pw: &[u8]) -> Result<Vec<u8>, SingleFileError> {
    let mut out = Vec::new();
    decrypt(pw, &mut Cursor::new(blob), &mut out).map(|()| out)
}

/// A legacy file: salt | nonce | ciphertext | tag, Argon2 defaults.
fn legacy(pw: &[u8], salt: [u8; SALT_LEN], data: &[u8]) -> Vec<u8> {
    let key = derive_key(pw, &salt).unwrap();
    let mut blob = salt.to_vec();
    let sealed = legacy_seal(&key, data);
    blob.extend_from_slice(&sealed.expect("legacy seal"));
    blob
}

#[test]
fn public_encrypt_enforces_the_kdf_floor() {
    // Everything below kdf::acceptable_for_new is refused for NEW files,
    // with no public bypass. (The reader keeps the ceiling-only check, so
    // files like these, once made, still decrypt.)
    let below_floor = [
        // The old cheap fixture as a whole.
        CHEAP,
        // One KiB under the 19 MiB floor, passes and lanes fine.
        KdfParams {
            mem_kib: crate::kdf::MIN_NEW_MEM_KIB - 1,
            iterations: crate::kdf::MIN_NEW_ITERATIONS,
            parallelism: 1,
        },
        // Enough memory, but a single pass.
        KdfParams {
            mem_kib: crate::kdf::MIN_NEW_MEM_KIB,
            iterations: 1,
            parallelism: 1,
        },
    ];
    for kdf in below_floor {
        let mut out = Vec::new();
        assert!(
            matches!(
                encrypt(
                    PW,
                    Algorithm::DEFAULT,
                    kdf,
                    &mut Cursor::new(b"x"),
                    &mut out
                ),
                Err(SingleFileError::BadSettings)
            ),
            "{kdf:?} must be refused for a new file"
        );
        assert!(out.is_empty(), "nothing may be written before the check");
    }
}

#[test]
fn public_encrypt_accepts_low_and_still_writes_nothing_weaker() {
    // Strength::Low is the documented minimum and must pass.
    let low = crate::kdf::Strength::Low.params();
    let mut out = Vec::new();
    encrypt(
        PW,
        Algorithm::DEFAULT,
        low,
        &mut Cursor::new(b"x"),
        &mut out,
    )
    .expect("Strength::Low must be accepted");
    // The written prefix carries exactly the Low settings.
    let mut raw = [0u8; PREFIX_LEN];
    raw.copy_from_slice(&out[..PREFIX_LEN]);
    let prefix = Prefix::parse(&raw).unwrap();
    assert_eq!(prefix.kdf, low);
}

#[test]
fn decrypt_still_opens_legacy_weak_pxsf_files() {
    // Files minted before the floor (or by a hostile writer) still open:
    // the read path keeps the ceiling-only check.
    let blob = seal(Algorithm::DEFAULT, b"weak but old");
    assert_eq!(open(&blob, PW).unwrap(), b"weak but old");
}

#[test]
fn round_trip_for_both_algorithms_and_many_sizes() {
    for alg in Algorithm::ALL {
        for size in [0usize, 1, 65_535, 65_536, 65_537, 200_000] {
            let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let blob = seal(alg, &data);
            assert_eq!(&blob[0..4], MAGIC);
            assert_eq!(blob[4], FORMAT_VERSION);
            assert_eq!(blob[5], alg.id());
            assert_eq!(open(&blob, PW).unwrap(), data, "{alg} {size}");
            assert!(open(&blob, b"wrong password").is_err());
        }
    }
}

#[test]
fn the_settings_are_stored_and_used() {
    let blob = seal(Algorithm::Aes256Gcm, b"x");
    let p = Prefix::parse(blob[..PREFIX_LEN].try_into().unwrap()).unwrap();
    assert_eq!(p.kdf, CHEAP);
    assert_eq!(p.algorithm, Algorithm::Aes256Gcm);
    // Two files of the same data never look alike (fresh salt each time).
    assert_ne!(blob, seal(Algorithm::Aes256Gcm, b"x"));
}

#[test]
fn every_prefix_byte_and_the_body_are_authenticated() {
    for alg in Algorithm::ALL {
        let blob = seal(alg, b"some secret text");
        for i in 0..blob.len() {
            let mut bad = blob.clone();
            bad[i] ^= 0x01;
            assert!(
                open(&bad, PW).is_err(),
                "{alg}: flipping byte {i} went unnoticed"
            );
        }
        // Cut short anywhere: refused.
        for cut in [PREFIX_LEN, PREFIX_LEN + 10, blob.len() - 1] {
            assert!(open(&blob[..cut], PW).is_err());
        }
    }
}

#[test]
fn hostile_settings_are_refused_before_argon2_runs() {
    let mut p = Prefix {
        algorithm: Algorithm::DEFAULT,
        kdf: CHEAP,
        salt: [0; SALT_LEN],
    };
    p.kdf.mem_kib = KdfParams::MAX_MEM_KIB + 1;
    assert!(Prefix::parse(&p.to_bytes()).is_none());
    p.kdf = KdfParams {
        iterations: 0,
        ..CHEAP
    };
    assert!(Prefix::parse(&p.to_bytes()).is_none());
    let mut bytes = Prefix { kdf: CHEAP, ..p }.to_bytes();
    bytes[5] = 9; // unknown algorithm
    assert!(Prefix::parse(&bytes).is_none());
    // And we never WRITE such settings either.
    let bad = KdfParams {
        parallelism: 99,
        ..CHEAP
    };
    let err = encrypt(
        PW,
        Algorithm::DEFAULT,
        bad,
        &mut Cursor::new(b""),
        &mut Vec::new(),
    );
    assert!(matches!(err, Err(SingleFileError::BadSettings)));
}

#[test]
fn new_passwords_must_be_long_enough() {
    for pw in [&b""[..], b"pw", b"1234567"] {
        let r = encrypt(
            pw,
            Algorithm::DEFAULT,
            CHEAP,
            &mut Cursor::new(b"x"),
            &mut Vec::new(),
        );
        assert!(matches!(r, Err(SingleFileError::PasswordTooShort)));
    }
}

#[test]
fn decrypt_file_reads_the_new_format_and_cleans_up_on_failure() {
    let s = Scratch::new();
    let enc = s.file("a.pxsf");
    fs::write(&enc, seal(Algorithm::DEFAULT, b"hello")).unwrap();

    let out = s.file("a.txt");
    assert_eq!(decrypt_file(PW, &enc, &out).unwrap(), Format::Versioned);
    assert_eq!(fs::read(&out).unwrap(), b"hello");
    // The plaintext output is created owner-only, like every Pyxis file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "decrypted output must be owner-only");
    }
    // Never overwrites.
    assert!(matches!(
        decrypt_file(PW, &enc, &out),
        Err(SingleFileError::Io(_))
    ));
    assert_eq!(fs::read(&out).unwrap(), b"hello");

    // Wrong password: an error, and no output file left behind.
    let out2 = s.file("b.txt");
    assert!(matches!(
        decrypt_file(b"wrong password", &enc, &out2),
        Err(SingleFileError::WrongPasswordOrCorrupted)
    ));
    assert!(!out2.exists());
}

#[test]
fn old_legacy_files_still_decrypt() {
    let s = Scratch::new();
    let enc = s.file("old.bin");
    // Legacy files may have short passwords: opening never checks length.
    fs::write(&enc, legacy(b"pw", [7; SALT_LEN], b"made long ago")).unwrap();
    let out = s.file("old.txt");
    assert_eq!(decrypt_file(b"pw", &enc, &out).unwrap(), Format::Legacy);
    assert_eq!(fs::read(&out).unwrap(), b"made long ago");
    let out2 = s.file("nope.txt");
    assert!(decrypt_file(b"wrong", &enc, &out2).is_err());
    assert!(!out2.exists());
}

#[test]
fn a_legacy_file_that_happens_to_start_with_the_magic_still_decrypts() {
    let s = Scratch::new();
    // Case 1: random-looking bytes after "PXSF": the prefix doesn't parse.
    let mut salt = [0xAB; SALT_LEN];
    salt[..4].copy_from_slice(MAGIC);
    let enc = s.file("lookalike1.bin");
    fs::write(&enc, legacy(b"pw", salt, b"one")).unwrap();
    assert_eq!(
        decrypt_file(b"pw", &enc, &s.file("1.txt")).unwrap(),
        Format::Legacy
    );

    // Case 2 (the nasty one): the first 34 bytes form a VALID prefix, so we
    // try the new format first; it fails to authenticate, and the legacy
    // fallback must still find the file. The salt supplies bytes 0..16; the
    // 24-byte nonce supplies bytes 16..40, so we deterministically choose a
    // nonce whose first two bytes are [0, 0] (the top half of "parallelism = 1").
    let mut salt = [0u8; SALT_LEN];
    salt[..4].copy_from_slice(MAGIC);
    salt[4..].copy_from_slice(&[1, 1, 64, 0, 0, 0, 1, 0, 0, 0, 1, 0]);
    let key = derive_key(b"pw", &salt).unwrap();
    let nonce = [
        0u8, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
    ];
    let ct =
        crate::cipher::seal_once(Algorithm::XChaCha20Poly1305, &key, &nonce, &[], b"two").unwrap();
    let mut blob = salt.to_vec();
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);
    assert!(Prefix::parse(blob[..PREFIX_LEN].try_into().unwrap()).is_some());
    let enc = s.file("lookalike2.bin");
    fs::write(&enc, &blob).unwrap();
    let out = s.file("2.txt");
    assert_eq!(decrypt_file(b"pw", &enc, &out).unwrap(), Format::Legacy);
    assert_eq!(fs::read(&out).unwrap(), b"two");
}

#[test]
fn short_files_version_zero_and_inner_algorithm_mismatch_are_refused() {
    let s = Scratch::new();
    for len in [0usize, 10, 33, 55] {
        let enc = s.file(&format!("short-{len}.bin"));
        fs::write(&enc, vec![0x42u8; len]).unwrap();
        let out = s.file(&format!("short-{len}.out"));
        assert!(decrypt_file(b"test password", &enc, &out).is_err());
        assert!(!out.exists());
    }

    // PXSF magic with version 0 is refused cleanly.
    let mut v0 = vec![0u8; PREFIX_LEN + 32];
    v0[..4].copy_from_slice(MAGIC);
    v0[4] = 0;
    let enc_v0 = s.file("v0.pxsf");
    fs::write(&enc_v0, &v0).unwrap();
    assert!(decrypt_file(b"test password", &enc_v0, &s.file("v0.out")).is_err());

    // Prefix algorithm disagrees with inner PXCK algorithm byte -> refused.
    let mut sealed = Vec::new();
    encrypt_for_tests(
        b"test password",
        Algorithm::XChaCha20Poly1305,
        CHEAP,
        &mut Cursor::new(b"payload"),
        &mut sealed,
    )
    .unwrap();
    sealed[PREFIX_LEN + 4] = Algorithm::Aes256Gcm.id();
    let mut out = Vec::new();
    assert!(decrypt(b"test password", &mut Cursor::new(&sealed), &mut out).is_err());
}

#[test]
fn a_huge_non_pxsf_file_is_rejected_without_reading_it_all() {
    // H6: a non-PXSF file bigger than LEGACY_FALLBACK_MAX must not be read
    // into RAM. A sparse file keeps the test cheap on disk and in memory.
    let s = Scratch::new();
    let enc = s.file("huge.bin");
    let f = fs::File::create(&enc).unwrap();
    f.set_len(LEGACY_FALLBACK_MAX + 1).unwrap();
    drop(f);
    let out = s.file("out.txt");
    let start = std::time::Instant::now();
    assert!(matches!(
        decrypt_file(PW, &enc, &out),
        Err(SingleFileError::WrongPasswordOrCorrupted)
    ));
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "must reject from the size check, not by reading the whole file"
    );
    assert!(!out.exists());
}

#[test]
fn a_pxsf_prefix_with_a_future_version_is_refused() {
    // H6: a header that looks versioned but with an unknown version is
    // UnsupportedVersion, not a legacy fallback (which would misread a
    // future format). Garbage after "PXSF" still falls through (see the
    // lookalike test above).
    let s = Scratch::new();
    let enc = s.file("future.pxsf");
    let mut bytes = vec![0u8; PREFIX_LEN + 16];
    bytes[0..4].copy_from_slice(MAGIC);
    bytes[4] = FORMAT_VERSION + 1;
    bytes[5] = Algorithm::DEFAULT.id();
    // Cheap but acceptable Argon2 settings (same shape as a real prefix).
    bytes[6..10].copy_from_slice(&64u32.to_le_bytes()); // mem_kib
    bytes[10..14].copy_from_slice(&1u32.to_le_bytes()); // iterations
    bytes[14..18].copy_from_slice(&1u32.to_le_bytes()); // parallelism
    fs::write(&enc, &bytes).unwrap();
    let out = s.file("out.txt");
    match decrypt_file(PW, &enc, &out) {
        Err(SingleFileError::UnsupportedVersion(v)) => assert_eq!(v, FORMAT_VERSION + 1),
        other => panic!("expected UnsupportedVersion, got {other:?}"),
    }
    assert!(!out.exists());
}

// ---- A file that is written again (SealedFile) ----

fn sealed(password: &[u8]) -> SealedFile {
    SealedFile::new(password, Algorithm::DEFAULT, CHEAP, false).unwrap()
}

#[test]
fn a_sealed_file_is_a_normal_single_file() {
    let bytes = sealed(b"list password").seal(b"what is in it").unwrap();
    let mut plain = Vec::new();
    decrypt(b"list password", &mut &bytes[..], &mut plain).unwrap();
    assert_eq!(plain, b"what is in it");
    assert_eq!(SealedFile::kdf_of(&bytes), Some(CHEAP));
    assert_eq!(SealedFile::kdf_of(b"PXSF"), None);
}

#[test]
fn it_can_be_written_again_without_the_password() {
    let first = sealed(b"list password").seal(b"one").unwrap();
    let (file, plain) = SealedFile::open(b"list password", &first).unwrap();
    assert_eq!(*plain, b"one");
    let again = file.seal(b"one").unwrap();
    let other = file.seal(b"two").unwrap();
    // The same key, but nothing after the prefix is the same: a new nonce.
    assert_eq!(again[..PREFIX_LEN], first[..PREFIX_LEN]);
    assert_ne!(again[PREFIX_LEN..], first[PREFIX_LEN..]);
    let (_, plain) = SealedFile::open(b"list password", &other).unwrap();
    assert_eq!(*plain, b"two");
}

#[test]
fn a_sealed_file_does_not_open_with_another_password_or_damaged() {
    let bytes = sealed(b"list password").seal(b"one").unwrap();
    let wrong = |password: &[u8], bytes: &[u8]| {
        matches!(
            SealedFile::open(password, bytes),
            Err(SingleFileError::WrongPasswordOrCorrupted)
        )
    };
    assert!(wrong(b"Another password", &bytes));
    assert!(wrong(b"list password", &bytes[..bytes.len() - 1]));
    assert!(wrong(b"list password", b""));
    // The salt, and something in the stream.
    for at in [20, PREFIX_LEN + 3, bytes.len() - 1] {
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        assert!(wrong(b"list password", &changed), "byte {at}");
    }
}

#[test]
fn a_sealed_file_has_the_limits_of_every_new_file() {
    let new = |password: &[u8], kdf| SealedFile::create(password, Algorithm::DEFAULT, kdf);
    let short = new(b"short", CHEAP);
    assert!(matches!(short, Err(SingleFileError::PasswordTooShort)));
    let weak = new(b"list password", CHEAP);
    assert!(matches!(weak, Err(SingleFileError::BadSettings)));
}
