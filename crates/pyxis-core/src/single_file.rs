//! Single-file encryption (`pyxis encrypt` / `decrypt`): one password
//! protected file, without a vault folder.
//!
//! # Two layouts: prefixed (written) and headerless (read only)
//!
//! `decrypt` also accepts a headerless layout (`Format::Legacy`, read through
//! `decrypt_with_password` in lib.rs); Pyxis never writes it:
//!
//! ```text
//! headerless = salt (16) | XChaCha20 nonce (24) | ciphertext | tag (16)
//! ```
//!
//! It has no magic bytes (a program can't tell what the file is), no version
//! (it can never change), and it does NOT store the Argon2 settings: it
//! assumes the default settings, and it has to fit in memory. That is why
//! `encrypt` writes the prefixed format below instead.
//!
//! # The prefixed format
//!
//! ```text
//! offset 0   4   magic "PXSF" (format marker; kept unchanged)
//! offset 4   1   format version (1)
//! offset 5   1   algorithm id (1 = XChaCha20-Poly1305, 2 = AES-256-GCM)
//! offset 6   12  Argon2id memory KiB, iterations, parallelism (u32 LE each)
//! offset 18  16  Argon2id salt
//! offset 34  ... a chunked stream, exactly like a vault entry (chunked.rs)
//! ```
//!
//! This 34-byte prefix has the same shape as the first 34 bytes of a vault
//! header, on purpose: same fields, same reader limits
//! (`KdfParams::is_acceptable`). On WRITE, `encrypt` additionally enforces
//! the new-vault floor (`kdf::acceptable_for_new`: at least 19 MiB / 2
//! passes), with no bypass: settings that weak are locked into the file
//! forever. On READ, only the ceiling applies, so old/weak files still
//! open.
//!
//! Keys and binding, step by step:
//! 1. `KEK = Argon2id(password, salt, settings from the prefix)`. Every file
//!    gets a fresh random salt, so every file gets its own key.
//! 2. That key encrypts the chunked stream with the chosen algorithm, the
//!    same way a vault master key encrypts an entry.
//! 3. The chunked stream authenticates a 16-byte "id" with every chunk. Here
//!    it is `SHA-256("pyxis/v1/single-file" | prefix)[..16]`, so changing ANY
//!    prefix byte (magic, version, algorithm, settings, salt) makes the file
//!    fail to decrypt. (Changing the salt or settings would already give the
//!    wrong key; the hash also covers magic and version, and the label keeps
//!    these ids apart from the index's and from entry ids.)
//!
//! # Telling the two layouts apart
//!
//! A prefixed file starts with "PXSF". A headerless file starts with 16
//! RANDOM salt bytes, so about 1 in 4 billion of them will also start with
//! "PXSF" by pure chance. So "starts with PXSF" can't be the whole rule:
//!
//! * If the 34-byte prefix doesn't parse (wrong version, unknown algorithm,
//!   settings outside the limits), it isn't a prefixed file: treat it as
//!   headerless. For a random salt, also passing those checks is less
//!   likely than guessing a 100-bit key.
//! * If it parses but doesn't decrypt (wrong password or damage), ALSO try
//!   the headerless layout, as long as the file is small enough to be read
//!   into memory whole (`LEGACY_FALLBACK_MAX`). This costs one extra Argon2
//!   run on a wrong password.
//!
//! Is the fallback a "downgrade" risk? No: both formats are authenticated
//! encryption under a key from the password. An attacker who flips bytes to
//! make Pyxis try the other layout just gets a failed authentication there too.

use crate::chunked::{self, ChunkError, DEFAULT_CHUNK_SIZE};
use crate::cipher::{Algorithm, VaultKey};
use crate::{
    KdfParams, MIN_PASSWORD_CHARS, SALT_LEN, decrypt_with_password, derive_key_with_params,
    generate_salt, new_password_ok,
};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 4] = b"PXSF";
pub const FORMAT_VERSION: u8 = 1;
/// magic + version + algorithm + 3 settings + salt
pub const PREFIX_LEN: usize = 4 + 1 + 1 + 12 + SALT_LEN;
// FORMAT: this label is part of the on-disk format. It is mixed into the key
// derivation / authentication data, so changing even one byte would make
// every existing vault or file unreadable. Never change it.
const AAD_LABEL: &[u8] = b"pyxis/v1/single-file";
/// Biggest file that is also tried as a headerless file when a "PXSF" file
/// fails to decrypt (headerless files are read into memory in one piece).
pub const LEGACY_FALLBACK_MAX: u64 = 256 * 1024 * 1024;

#[derive(Debug)]
pub enum SingleFileError {
    Io(io::Error),
    /// A NEW password shorter than `MIN_PASSWORD_CHARS`.
    PasswordTooShort,
    /// Argon2 settings for a new file that are below the minimum strength
    /// (19 MiB / 2 passes, the same floor as a new vault) or above the
    /// reader ceilings (1 GiB / 20 passes).
    BadSettings,
    /// One message for "wrong password" and "damaged file", on purpose.
    WrongPasswordOrCorrupted,
    /// The file starts with the PXSF magic but a version this build does
    /// not know. Refused instead of trying the headerless fallback, so a
    /// future format is never misread as legacy.
    UnsupportedVersion(u8),
}

impl fmt::Display for SingleFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SingleFileError::Io(e) => write!(f, "{e}"),
            SingleFileError::PasswordTooShort => write!(
                f,
                "use at least {MIN_PASSWORD_CHARS} characters; a long phrase is better than a short complicated word"
            ),
            SingleFileError::BadSettings => write!(
                f,
                "Argon2 settings are too weak for a new file (at least 19 MiB and \
                 2 passes) or outside the allowed limits"
            ),
            SingleFileError::WrongPasswordOrCorrupted => {
                write!(f, "wrong password, or the file was damaged or modified")
            }
            SingleFileError::UnsupportedVersion(v) => write!(
                f,
                "this encrypted file uses format version {v}, which this Pyxis build doesn't support"
            ),
        }
    }
}

impl std::error::Error for SingleFileError {}

impl From<io::Error> for SingleFileError {
    fn from(e: io::Error) -> Self {
        SingleFileError::Io(e)
    }
}

/// Which layout a file turned out to be (so the CLI can suggest
/// re-encrypting headerless files). `Legacy` = the headerless layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Versioned,
    Legacy,
}

/// The readable start of a versioned file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prefix {
    pub algorithm: Algorithm,
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
}

impl Prefix {
    pub fn to_bytes(&self) -> [u8; PREFIX_LEN] {
        let mut p = [0u8; PREFIX_LEN];
        p[0..4].copy_from_slice(MAGIC);
        p[4] = FORMAT_VERSION;
        p[5] = self.algorithm.id();
        p[6..10].copy_from_slice(&self.kdf.mem_kib.to_le_bytes());
        p[10..14].copy_from_slice(&self.kdf.iterations.to_le_bytes());
        p[14..18].copy_from_slice(&self.kdf.parallelism.to_le_bytes());
        p[18..34].copy_from_slice(&self.salt);
        p
    }

    /// Parses a prefix, or `None` if these bytes aren't a valid one. The
    /// settings are checked with the SAME limits as a vault header, BEFORE
    /// Argon2 ever sees them.
    pub fn parse(p: &[u8; PREFIX_LEN]) -> Option<Prefix> {
        if &p[0..4] != MAGIC || p[4] != FORMAT_VERSION {
            return None;
        }
        let algorithm = Algorithm::from_id(p[5])?;
        // Fixed offsets in a fixed-size prefix: read the bytes explicitly so
        // no conversion can fail.
        let u32_at = |i: usize| u32::from_le_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]]);
        let kdf = KdfParams {
            mem_kib: u32_at(6),
            iterations: u32_at(10),
            parallelism: u32_at(14),
        };
        if !kdf.is_acceptable() {
            return None;
        }
        Some(Prefix {
            algorithm,
            kdf,
            salt: p[18..34].try_into().ok()?,
        })
    }

    /// The 16-byte id the chunked stream authenticates (see module docs).
    fn aad_id(&self) -> [u8; 16] {
        let digest = Sha256::new()
            .chain_update(AAD_LABEL)
            .chain_update(self.to_bytes())
            .finalize();
        // SHA-256 output is always 32 bytes, so copying the first 16 is total.
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        id
    }

    /// Runs Argon2id and wraps the result as a key for the chunked stream.
    fn key(&self, password: &[u8]) -> Result<VaultKey, SingleFileError> {
        let kek = derive_key_with_params(password, &self.salt, &self.kdf)
            .map_err(|_| SingleFileError::WrongPasswordOrCorrupted)?;
        Ok(VaultKey::new(self.algorithm, kek))
    }
}

/// Encrypts everything from `input` into `output` in the versioned format,
/// one chunk at a time (so files of any size work with little memory).
///
/// The Argon2 settings must pass [`crate::kdf::acceptable_for_new`] — the
/// same floor as a new vault or a password change (OWASP's 19 MiB / 2
/// passes minimum). There is deliberately no way around this: a PXSF file
/// is made to be moved around (e-mailed, cloud-stored), so a weak KDF gets
/// locked into the format forever with no upgrade path. Settings above the
/// reader ceilings (1 GiB / 20 passes) are refused too.
pub fn encrypt<R: Read, W: Write>(
    password: &[u8],
    algorithm: Algorithm,
    kdf: KdfParams,
    input: &mut R,
    output: &mut W,
) -> Result<(), SingleFileError> {
    encrypt_inner(password, algorithm, kdf, input, output, true)
}

/// Same as [`encrypt`], but skips the new-file KDF floor. Exists only so
/// tests (and only tests) can build weak fixtures quickly; never compiled
/// into non-test builds.
#[cfg(test)]
pub(crate) fn encrypt_for_tests<R: Read, W: Write>(
    password: &[u8],
    algorithm: Algorithm,
    kdf: KdfParams,
    input: &mut R,
    output: &mut W,
) -> Result<(), SingleFileError> {
    encrypt_inner(password, algorithm, kdf, input, output, false)
}

fn encrypt_inner<R: Read, W: Write>(
    password: &[u8],
    algorithm: Algorithm,
    kdf: KdfParams,
    input: &mut R,
    output: &mut W,
    check_kdf: bool,
) -> Result<(), SingleFileError> {
    SealedFile::new(password, algorithm, kdf, check_kdf)?.write(input, output)
}

/// Decrypts a versioned file from `input` into `output`. Each chunk is
/// verified before it is written, but damage further on is only found when
/// we get there, so on error the caller must throw the output away
/// (`decrypt_file` does).
pub fn decrypt<R: Read, W: Write>(
    password: &[u8],
    input: &mut R,
    output: &mut W,
) -> Result<(), SingleFileError> {
    SealedFile::unlock(password, input)?.read(input, output)
}

/// A small versioned file whose password was typed once and that is written
/// again and again since (the app's locked list of vaults).
///
/// Writing it again keeps the salt, and so the key. That is safe: every
/// chunked stream has 16 fresh random bytes of its own, from which its nonces
/// come, just like two entries of a vault under the one master key.
///
/// It has no `Debug`: it holds a key.
pub struct SealedFile {
    prefix: Prefix,
    key: VaultKey,
}

impl SealedFile {
    /// A new file, with the same limits as [`encrypt`].
    pub fn create(
        password: &[u8],
        algorithm: Algorithm,
        kdf: KdfParams,
    ) -> Result<Self, SingleFileError> {
        Self::new(password, algorithm, kdf, true)
    }

    fn new(
        password: &[u8],
        algorithm: Algorithm,
        kdf: KdfParams,
        check_kdf: bool,
    ) -> Result<Self, SingleFileError> {
        if !new_password_ok(password) {
            return Err(SingleFileError::PasswordTooShort);
        }
        if check_kdf && !crate::kdf::acceptable_for_new(&kdf) {
            return Err(SingleFileError::BadSettings);
        }
        let prefix = Prefix {
            algorithm,
            kdf,
            salt: generate_salt(), // fresh for every file -> a fresh key
        };
        let key = prefix.key(password)?;
        Ok(Self { prefix, key })
    }

    /// Reads the prefix from `input` and derives the key. Whether the password
    /// is right only shows when the rest is read.
    fn unlock<R: Read>(password: &[u8], input: &mut R) -> Result<Self, SingleFileError> {
        let mut raw = [0u8; PREFIX_LEN];
        input
            .read_exact(&mut raw)
            .map_err(|_| SingleFileError::WrongPasswordOrCorrupted)?;
        let prefix = Prefix::parse(&raw).ok_or(SingleFileError::WrongPasswordOrCorrupted)?;
        let key = prefix.key(password)?;
        Ok(Self { prefix, key })
    }

    /// Opens what [`Self::seal`] made. Only the versioned format: these files
    /// never had another one.
    pub fn open(
        password: &[u8],
        sealed: &[u8],
    ) -> Result<(Self, Zeroizing<Vec<u8>>), SingleFileError> {
        let mut input = sealed;
        let file = Self::unlock(password, &mut input)?;
        // Never longer than what it was made from, so the buffer isn't moved,
        // which would leave a copy behind that nothing wipes.
        let mut plain = Zeroizing::new(Vec::with_capacity(sealed.len()));
        file.read(&mut input, &mut *plain)?;
        Ok((file, plain))
    }

    /// The same with the key from [`Self::key`] (quick unlock) and no password.
    pub fn open_with(
        key: VaultKey,
        sealed: &[u8],
    ) -> Result<(Self, Zeroizing<Vec<u8>>), SingleFileError> {
        let prefix = sealed.first_chunk().and_then(Prefix::parse);
        let prefix = prefix.filter(|p| p.algorithm == key.algorithm());
        let prefix = prefix.ok_or(SingleFileError::WrongPasswordOrCorrupted)?;
        let file = Self { prefix, key };
        let mut plain = Zeroizing::new(Vec::with_capacity(sealed.len()));
        file.read(&mut &sealed[PREFIX_LEN..], &mut *plain)?;
        Ok((file, plain))
    }

    /// The key of this file, for the quick unlock to wrap.
    pub fn key(&self) -> &VaultKey {
        &self.key
    }

    /// The whole file with `plain` in it.
    pub fn seal(&self, plain: &[u8]) -> Result<Vec<u8>, SingleFileError> {
        let mut out = Vec::new();
        self.write(&mut &plain[..], &mut out)?;
        Ok(out)
    }

    /// The Argon2 settings in the file `sealed`, to look at the memory they
    /// need before [`Self::open`]. `None` if it isn't a versioned file.
    pub fn kdf_of(sealed: &[u8]) -> Option<KdfParams> {
        Some(Prefix::parse(sealed.first_chunk()?)?.kdf)
    }

    fn write<R: Read, W: Write>(
        &self,
        input: &mut R,
        output: &mut W,
    ) -> Result<(), SingleFileError> {
        output.write_all(&self.prefix.to_bytes())?;
        chunked::encrypt_stream(
            &self.key,
            &self.prefix.aad_id(),
            input,
            output,
            DEFAULT_CHUNK_SIZE,
        )
        .map_err(chunk_error)?;
        output.flush()?;
        Ok(())
    }

    /// The rest of the file, after the prefix.
    fn read<R: Read, W: Write>(
        &self,
        input: &mut R,
        output: &mut W,
    ) -> Result<(), SingleFileError> {
        chunked::decrypt_stream(&self.key, &self.prefix.aad_id(), input, output)
            .map_err(chunk_error)?;
        output.flush()?;
        Ok(())
    }
}

fn chunk_error(e: ChunkError) -> SingleFileError {
    match e {
        ChunkError::Io(e) => SingleFileError::Io(e),
        _ => SingleFileError::WrongPasswordOrCorrupted,
    }
}

/// True when `raw` looks like a versioned single-file header except for the
/// version byte: same layout, a known algorithm id, and Argon2 settings that
/// pass the usual limits. Used so a future format is refused, while a
/// headerless file whose random salt just happens to start with "PXSF" still
/// falls through to the legacy path.
fn looks_like_foreign_versioned_prefix(raw: &[u8; PREFIX_LEN]) -> bool {
    if &raw[0..4] != MAGIC || raw[4] == FORMAT_VERSION {
        return false;
    }
    if Algorithm::from_id(raw[5]).is_none() {
        return false;
    }
    // Fixed offsets in a fixed-size prefix: read the bytes explicitly so
    // no conversion can fail.
    let u32_at = |i: usize| u32::from_le_bytes([raw[i], raw[i + 1], raw[i + 2], raw[i + 3]]);
    let kdf = KdfParams {
        mem_kib: u32_at(6),
        iterations: u32_at(10),
        parallelism: u32_at(14),
    };
    kdf.is_acceptable()
}

/// Decrypts the file at `input` (either format) into a NEW file at
/// `output`. Never overwrites an existing file, and never leaves a partial
/// output behind on failure. Returns which format the file was.
pub fn decrypt_file(
    password: &[u8],
    input: &Path,
    output: &Path,
) -> Result<Format, SingleFileError> {
    // Step 1: look at the first bytes to decide what to try first.
    let mut file = File::open(input)?;
    let len = file.metadata()?.len();
    let mut start = [0u8; PREFIX_LEN];
    let have = read_up_to(&mut file, &mut start)?;

    // A header that looks versioned but with a version we don't know: refuse
    // up front. Falling through to the headerless path would misread a
    // future format as a legacy file (and could pull a huge file into RAM).
    // A random legacy salt that merely starts with "PXSF" usually fails the
    // "looks like a real header" check and still reaches the legacy path.
    if have == PREFIX_LEN && looks_like_foreign_versioned_prefix(&start) {
        return Err(SingleFileError::UnsupportedVersion(start[4]));
    }

    let parsed = (have == PREFIX_LEN)
        .then(|| Prefix::parse(&start))
        .flatten();

    // Step 2: a well-formed versioned prefix -> try the versioned format.
    if parsed.is_some() {
        let result = write_new_output(output, |out| {
            let mut input = BufReader::new(File::open(input)?);
            decrypt(password, &mut input, out)
        });
        match result {
            Ok(()) => return Ok(Format::Versioned),
            // A real I/O problem (disk full...) is not "maybe it's headerless".
            Err(SingleFileError::Io(e)) => return Err(SingleFileError::Io(e)),
            // Didn't authenticate. Could still be a headerless file whose random
            // salt happens to look like a prefix: fall through, if small.
            Err(e) if len > LEGACY_FALLBACK_MAX => return Err(e),
            Err(_) => {}
        }
    }

    // Step 3: the headerless layout. Never pull a huge file into RAM: the
    // headerless format is only tried up to LEGACY_FALLBACK_MAX. The size
    // check comes first; the bounded read is a second line of defence if
    // the file grows between the metadata check and the read.
    if len > LEGACY_FALLBACK_MAX {
        return Err(SingleFileError::WrongPasswordOrCorrupted);
    }
    let input_file = File::open(input)?;
    let mut data = Vec::new();
    let n = input_file
        .take(LEGACY_FALLBACK_MAX.saturating_add(1))
        .read_to_end(&mut data)?;
    if (n as u64) > LEGACY_FALLBACK_MAX {
        return Err(SingleFileError::WrongPasswordOrCorrupted);
    }
    let plain =
        decrypt_with_password(password, &data).ok_or(SingleFileError::WrongPasswordOrCorrupted)?;
    write_new_output(output, |out| Ok(out.write_all(&plain)?))?;
    Ok(Format::Legacy)
}

/// Reads until `buf` is full or the input ends; returns how much was read.
fn read_up_to(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match r.read(&mut buf[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}

/// Creates `path` (refusing to replace an existing file), lets `fill` write
/// to it, and deletes it again if anything fails, so no partial plaintext
/// is ever left behind — including on a panic unwind (`UnlinkOnDrop`).
fn write_new_output(
    path: &Path,
    fill: impl FnOnce(&mut BufWriter<File>) -> Result<(), SingleFileError>,
) -> Result<(), SingleFileError> {
    let file = crate::store::create_new_file(path)?;
    let mut guard = crate::store::UnlinkOnDrop::new(path);
    let mut out = BufWriter::new(file);
    let result = fill(&mut out).and_then(|()| Ok(out.flush()?));
    drop(out);
    // The handle is closed: commit keeps the file, anything else unlinks
    // the partial plaintext (guard drops armed on the Err path).
    match result {
        Ok(()) => guard.disarm(),
        Err(_) => drop(guard),
    }
    result
}

#[cfg(test)]
mod tests;
