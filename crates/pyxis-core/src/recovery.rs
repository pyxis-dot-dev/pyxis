//! Printable 256-bit recovery keys (Crockford Base32 + 24-bit integrity check)
//! and streaming SHA-256 keyfile hashing for optional 2FA.
//!
//! # Recovery key encoding
//!
//! A recovery key is 32 random bytes from `OsRng` (256 bits of entropy). To
//! catch transcription typos immediately (before touching AEAD), Pyxis appends
//! a 3-byte (24-bit) domain-separated checksum:
//!
//! ```text
//! checksum = SHA-256("pyxis/v1/recovery-checksum" ‖ raw_32_bytes)[0..3]
//! payload  = raw_32_bytes ‖ checksum               (35 bytes = 280 bits)
//! ```
//!
//! 280 bits divides evenly by 5 (`280 / 5 = 56`), so the Crockford Base32
//! representation is **exactly 56 characters** with zero padding bits. It is
//! displayed as 14 groups of 4 characters prefixed with `PYXIS-`:
//!
//! ```text
//! PYXIS-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX
//! ```
//!
//! Parsing is deliberately tolerant of human entry: case-insensitive, ignores
//! spaces/hyphens/newlines and an optional `PYXIS-` prefix, and maps Crockford
//! look-alikes (`O/o → 0`, `I/i/L/l → 1`).

use chacha20poly1305::aead::{OsRng, rand_core::RngCore};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Raw recovery key length in bytes (256 bits).
pub const RECOVERY_KEY_LEN: usize = 32;
/// Appended integrity checksum length in bytes (24 bits; catches >99.99999% of typos).
pub const RECOVERY_CHECKSUM_LEN: usize = 3;
/// Total encoded byte length (`32 + 3 = 35` bytes = `280` bits = `56` Base32 chars).
pub const RECOVERY_PAYLOAD_LEN: usize = RECOVERY_KEY_LEN + RECOVERY_CHECKSUM_LEN;
/// Number of Crockford Base32 characters in a formatted recovery key (excluding prefix/hyphens).
pub const RECOVERY_BASE32_CHARS: usize = 56;
/// Human-readable display prefix.
pub const RECOVERY_PREFIX: &str = "PYXIS-";
/// Size of a freshly generated random keyfile (512 bits).
pub const GENERATED_KEYFILE_LEN: usize = 64;

/// Domain-separation label for the recovery-key transcription checksum.
// FORMAT: this label is part of the recovery-key format. Never change it.
pub(crate) const RECOVERY_CHECKSUM_LABEL: &[u8] = b"pyxis/v1/recovery-checksum";

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Error returned when parsing a user-typed recovery key string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryKeyError {
    /// Wrong number of Base32 characters (expected 56) or invalid character.
    InvalidFormat,
    /// The 24-bit checksum did not match (likely a typo in one or more characters).
    BadChecksum,
}

impl fmt::Display for RecoveryKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecoveryKeyError::InvalidFormat => write!(
                f,
                "invalid recovery key format (expected 56 Crockford Base32 characters)"
            ),
            RecoveryKeyError::BadChecksum => write!(
                f,
                "recovery key checksum failed (check for a typo in one of the groups)"
            ),
        }
    }
}

impl std::error::Error for RecoveryKeyError {}

/// A 256-bit vault recovery secret held in `Zeroizing` memory.
///
/// `Debug` never prints key material.
#[derive(Clone)]
pub struct RecoveryKey {
    bytes: Zeroizing<[u8; RECOVERY_KEY_LEN]>,
}

impl RecoveryKey {
    /// Generates a brand-new 256-bit random recovery key from `OsRng`.
    pub fn generate() -> Self {
        let mut raw = Zeroizing::new([0u8; RECOVERY_KEY_LEN]);
        OsRng.fill_bytes(&mut *raw);
        Self { bytes: raw }
    }

    /// Constructs a recovery key from raw 32-byte secret material.
    pub fn from_bytes(bytes: Zeroizing<[u8; RECOVERY_KEY_LEN]>) -> Self {
        Self { bytes }
    }

    /// The raw 32-byte recovery secret.
    pub fn as_bytes(&self) -> &[u8; RECOVERY_KEY_LEN] {
        &self.bytes
    }

    /// Formats the key as `PYXIS-XXXX-XXXX-...` (14 groups of 4 Crockford Base32 chars).
    /// Wrapped in `Zeroizing<String>` so callers can wipe it after display.
    pub fn to_formatted(&self) -> Zeroizing<String> {
        let mut payload = Zeroizing::new([0u8; RECOVERY_PAYLOAD_LEN]);
        payload[..RECOVERY_KEY_LEN].copy_from_slice(&*self.bytes);
        let check = compute_checksum(&self.bytes);
        payload[RECOVERY_KEY_LEN..].copy_from_slice(&check);

        let encoded = encode_crockford_base32(&payload);
        let mut out = Zeroizing::new(String::with_capacity(
            RECOVERY_PREFIX.len() + RECOVERY_BASE32_CHARS + 13,
        ));
        out.push_str(RECOVERY_PREFIX);
        for (idx, chunk) in encoded.chunks(4).enumerate() {
            if idx > 0 {
                out.push('-');
            }
            for &b in chunk {
                out.push(b as char);
            }
        }
        out
    }

    /// Parses a user-entered recovery key string (tolerant of case, whitespace,
    /// hyphens, optional `PYXIS-` prefix, and Crockford `O/0`, `I/L/1` aliases)
    /// and verifies its 24-bit checksum in constant time.
    pub fn parse(input: &str) -> Result<Self, RecoveryKeyError> {
        let trimmed = input.trim();
        // Strip optional "PYXIS" prefix (with or without hyphen/space after it).
        let body = if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("PYXIS") {
            let rest = &trimmed[5..];
            if rest.is_empty()
                || rest.starts_with('-')
                || rest.starts_with(' ')
                || rest.starts_with('\n')
                || rest.starts_with('\t')
            {
                rest
            } else {
                trimmed
            }
        } else {
            trimmed
        };

        let mut symbols = Zeroizing::new(Vec::with_capacity(RECOVERY_BASE32_CHARS));
        for ch in body.chars() {
            if ch == '-' || ch.is_whitespace() {
                continue;
            }
            let val = decode_crockford_char(ch).ok_or(RecoveryKeyError::InvalidFormat)?;
            if symbols.len() >= RECOVERY_BASE32_CHARS {
                return Err(RecoveryKeyError::InvalidFormat);
            }
            symbols.push(val);
        }
        if symbols.len() != RECOVERY_BASE32_CHARS {
            return Err(RecoveryKeyError::InvalidFormat);
        }

        let payload = decode_crockford_base32(&symbols);
        let mut raw = Zeroizing::new([0u8; RECOVERY_KEY_LEN]);
        raw.copy_from_slice(&payload[..RECOVERY_KEY_LEN]);
        let expected = compute_checksum(&raw);
        let got = &payload[RECOVERY_KEY_LEN..];
        if !bool::from(expected.ct_eq(got)) {
            return Err(RecoveryKeyError::BadChecksum);
        }
        Ok(Self { bytes: raw })
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryKey").finish_non_exhaustive()
    }
}

impl PartialEq for RecoveryKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.bytes.ct_eq(&*other.bytes))
    }
}

impl Eq for RecoveryKey {}

fn compute_checksum(raw: &[u8; RECOVERY_KEY_LEN]) -> [u8; RECOVERY_CHECKSUM_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(RECOVERY_CHECKSUM_LABEL);
    hasher.update(raw);
    let digest = hasher.finalize();
    [digest[0], digest[1], digest[2]]
}

fn encode_crockford_base32(
    bytes: &[u8; RECOVERY_PAYLOAD_LEN],
) -> Zeroizing<[u8; RECOVERY_BASE32_CHARS]> {
    let mut out = Zeroizing::new([0u8; RECOVERY_BASE32_CHARS]);
    // Process 5 bytes (40 bits) -> 8 Base32 chars at a time (7 blocks total).
    for block in 0..7 {
        let src = &bytes[block * 5..block * 5 + 5];
        let val: u64 = ((src[0] as u64) << 32)
            | ((src[1] as u64) << 24)
            | ((src[2] as u64) << 16)
            | ((src[3] as u64) << 8)
            | (src[4] as u64);
        let dst = &mut out[block * 8..block * 8 + 8];
        for (i, slot) in dst.iter_mut().enumerate() {
            let shift = 35 - i * 5;
            *slot = CROCKFORD_ALPHABET[((val >> shift) & 0x1F) as usize];
        }
    }
    out
}

fn decode_crockford_base32(symbols: &[u8]) -> Zeroizing<[u8; RECOVERY_PAYLOAD_LEN]> {
    let mut out = Zeroizing::new([0u8; RECOVERY_PAYLOAD_LEN]);
    for block in 0..7 {
        let src = &symbols[block * 8..block * 8 + 8];
        let mut val: u64 = 0;
        for &sym in src {
            val = (val << 5) | (sym as u64);
        }
        let dst = &mut out[block * 5..block * 5 + 5];
        dst[0] = ((val >> 32) & 0xFF) as u8;
        dst[1] = ((val >> 24) & 0xFF) as u8;
        dst[2] = ((val >> 16) & 0xFF) as u8;
        dst[3] = ((val >> 8) & 0xFF) as u8;
        dst[4] = (val & 0xFF) as u8;
    }
    out
}

fn decode_crockford_char(ch: char) -> Option<u8> {
    if !ch.is_ascii() {
        return None;
    }
    match (ch as u8).to_ascii_uppercase() {
        b'0' | b'O' => Some(0),
        b'1' | b'I' | b'L' => Some(1),
        b'2' => Some(2),
        b'3' => Some(3),
        b'4' => Some(4),
        b'5' => Some(5),
        b'6' => Some(6),
        b'7' => Some(7),
        b'8' => Some(8),
        b'9' => Some(9),
        b'A' => Some(10),
        b'B' => Some(11),
        b'C' => Some(12),
        b'D' => Some(13),
        b'E' => Some(14),
        b'F' => Some(15),
        b'G' => Some(16),
        b'H' => Some(17),
        b'J' => Some(18),
        b'K' => Some(19),
        b'M' => Some(20),
        b'N' => Some(21),
        b'P' => Some(22),
        b'Q' => Some(23),
        b'R' => Some(24),
        b'S' => Some(25),
        b'T' => Some(26),
        b'V' => Some(27),
        b'W' => Some(28),
        b'X' => Some(29),
        b'Y' => Some(30),
        b'Z' => Some(31),
        _ => None,
    }
}

/// Streams a keyfile in 64 KiB `Zeroizing` chunks into `SHA-256`.
/// Refuses empty (0-byte) files so an accidental empty file can't silently
/// weaken 2FA.
pub fn keyfile_digest(reader: &mut dyn Read) -> io::Result<Zeroizing<[u8; 32]>> {
    let mut hasher = Sha256::new();
    let mut buf = Zeroizing::new([0u8; 64 * 1024]);
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut *buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    if total == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "keyfile is empty (choose a non-empty file or generate a new keyfile)",
        ));
    }
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Opens a regular keyfile at `path` and returns its streaming SHA-256 digest.
pub fn keyfile_digest_path(path: &Path) -> io::Result<Zeroizing<[u8; 32]>> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "keyfile must be a regular file, not a folder",
        ));
    }
    let mut f = File::open(path)?;
    keyfile_digest(&mut f)
}

/// Generates 64 CSPRNG bytes suitable for saving as a dedicated Pyxis keyfile.
pub fn generate_keyfile_bytes() -> Zeroizing<[u8; GENERATED_KEYFILE_LEN]> {
    let mut bytes = Zeroizing::new([0u8; GENERATED_KEYFILE_LEN]);
    OsRng.fill_bytes(&mut *bytes);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_key_round_trip_and_tolerant_parsing() {
        let key = RecoveryKey::generate();
        let formatted = key.to_formatted();
        assert!(formatted.starts_with("PYXIS-"));
        // 14 groups of 4 chars + 13 hyphens + "PYXIS-" (6 chars) = 75 chars
        assert_eq!(formatted.len(), 6 + 56 + 13);

        // Exact string parses back
        assert_eq!(RecoveryKey::parse(&formatted).unwrap(), key);

        // Lowercase, spaces, newlines, no prefix, and Crockford O/I/L aliases
        let bare = formatted.strip_prefix("PYXIS-").unwrap();
        let messy = bare
            .to_lowercase()
            .replace('-', "  \n")
            .replace('0', "o")
            .replace('1', "l");
        assert_eq!(RecoveryKey::parse(&messy).unwrap(), key);

        // Prefix without hyphen still works if whitespace follows
        let space_prefix = format!("pyxis  {bare}");
        assert_eq!(RecoveryKey::parse(&space_prefix).unwrap(), key);
    }

    #[test]
    fn recovery_key_rejects_typo_and_wrong_length() {
        let key = RecoveryKey::generate();
        let formatted = key.to_formatted();
        let mut chars: Vec<char> = formatted.chars().collect();
        // Flip the last character to a different valid Crockford char
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        let mutated: String = chars.into_iter().collect();
        assert_eq!(
            RecoveryKey::parse(&mutated).unwrap_err(),
            RecoveryKeyError::BadChecksum
        );

        assert_eq!(
            RecoveryKey::parse("PYXIS-1234").unwrap_err(),
            RecoveryKeyError::InvalidFormat
        );
        assert_eq!(
            RecoveryKey::parse(&format!("{}A", *formatted)).unwrap_err(),
            RecoveryKeyError::InvalidFormat
        );
        // 'U' is not in Crockford Base32
        let invalid_char = format!("PYXIS-{}", "U".repeat(56));
        assert_eq!(
            RecoveryKey::parse(&invalid_char).unwrap_err(),
            RecoveryKeyError::InvalidFormat
        );
    }

    #[test]
    fn keyfile_digest_rejects_empty_and_streams_large() {
        let mut empty: &[u8] = &[];
        assert!(keyfile_digest(&mut empty).is_err());

        let data = vec![0x42u8; 200_000];
        let mut r = &data[..];
        let d1 = keyfile_digest(&mut r).unwrap();
        let mut expected = Sha256::new();
        expected.update(&data);
        assert_eq!(&*d1, expected.finalize().as_slice());
    }

    #[test]
    fn debug_does_not_leak_recovery_key() {
        let key = RecoveryKey::from_bytes(Zeroizing::new([0xABu8; 32]));
        let dbg = format!("{key:?}");
        assert!(dbg.contains("RecoveryKey"));
        assert!(!dbg.contains("171"));
        assert!(!dbg.contains("ab"));
    }
}
