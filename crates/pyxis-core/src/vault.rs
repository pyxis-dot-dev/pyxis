//! The vault header: a random master key, locked by a key made from the password.

use crate::cipher::{open_once, seal_once};
use crate::container::{MAX_PACK_PAGE_SIZE, PACK_PAGE_COUNT};
use crate::recovery::RecoveryKey;
use crate::{
    KdfParams, MIN_PASSWORD_CHARS, NONCE_LEN, SALT_LEN, TAG_LEN, derive_key_with_params,
    generate_salt, new_password_ok,
};
use chacha20poly1305::aead::{OsRng, rand_core::RngCore};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fmt;

use zeroize::Zeroizing;

// The algorithm types live in cipher.rs; re-exported so callers can keep
// writing `vault::Algorithm` and `vault::VaultKey`.
pub use crate::cipher::{Algorithm, VaultKey};

// ---- Header layout, version 3 (all numbers little-endian) -------------------
//
// Fixed part (34 bytes):
//  0..4    magic "PYXH"
//  4       header version (3)
//  5..9    flags (u32). No flag is defined yet; a reader refuses any bit it
//          doesn't know (a newer Pyxis uses them for "must understand" changes)
//  9       algorithm id: 1 = XChaCha20-Poly1305, 2 = AES-256-GCM
//  10..26  container vault id (16)
//  26..30  page size
//  30..34  reserved page count (create-time; the live count is in the superblock)
//
// Key slots:
//  34      slot count (1..=MAX_SLOTS)
//  then per slot: type (u8), body length (u16), body. Types:
//    1 = password (below), 2 = recovery key (reserved),
//    3 = ML-KEM shared key (reserved). Unknown types are skipped (and kept
//    when the header is rewritten for a password change). A header needs
//    at least one password slot this version can read.
//  Password slot body (101 bytes):
//    0       KDF id (1 = Argon2id)
//    1..13   Argon2 memory (KiB), passes, lanes (3 x u32)
//    13..29  salt (16)
//    29..53  wrap nonce (24): XChaCha uses all 24; AES-GCM uses 12, then
//            12 zero bytes (checked, so they can't hide a flipped bit)
//    53..101 wrapped master key: 32 bytes of key + 16-byte tag
//  The wrap's AAD is the fixed part + that slot's type, length and body up
//  to (not including) the wrapped key.
//
// Extensions:
//  u32 total length, then records: type (u16), length (u32), value. A type
//  with the top bit (0x8000) set is "critical": a reader that doesn't know
//  it refuses the vault. Other unknown types are skipped and kept.
//
// MAC (32 bytes, last): HMAC-SHA256 over every byte before it, keyed with
// HKDF-SHA256(master key, info = "pyxis/v1/header-mac"). Checked right
// after the master key is unwrapped, before the key is used for anything,
// so the slot table and extensions can't be edited (slots added, removed
// or swapped) without the master key.
//
// The master key is wrapped with the vault's OWN algorithm, using the
// "key-encrypting key" (KEK) that Argon2id makes from the password and salt.
//
// Why a random 12-byte nonce is fine for the AES wrap (unlike for files):
// the danger with random 12-byte nonces is a repeat under the SAME key. But
// every time we wrap (create, and every password change) we pick a brand-new
// random salt, so Argon2id gives a brand-new KEK, and that KEK encrypts
// exactly ONE message, ever. With one message per key a nonce can't repeat.
//
// The fixed part (which includes the algorithm id) is in the AAD of every
// wrap, so flipping id 1 <-> 2 is detected: the tag check fails, and for
// 1 -> 2 the zero-padding check usually fails even earlier.
// ----------------------------------------------------------------------------
pub(crate) const MAGIC: &[u8; 4] = b"PYXH";
/// The header version written by this build (byte 4; see FORMAT.md).
pub const HEADER_VERSION: u8 = 3;
/// Length of the fixed part (magic .. page count).
pub const FIXED_LEN: usize = 34;
/// The most key slots a header may have.
pub const MAX_SLOTS: usize = 8;
/// The largest vault.pxh we read. Checked before reading the file, so a
/// huge file can't exhaust memory. Leaves room for several ML-KEM slots.
pub const MAX_HEADER_LEN: usize = 16 * 1024;
pub const HEADER_MAC_LEN: usize = 32;
/// Key slot types (FORMAT: never renumber).
pub const SLOT_PASSWORD: u8 = 1;
pub const SLOT_RECOVERY: u8 = 2;
pub const SLOT_MLKEM: u8 = 3;
/// KDF ids inside a password slot.
pub const KDF_ARGON2ID: u8 = 1;
/// Extension types with this bit set must be understood by the reader.
pub const EXT_CRITICAL: u16 = 0x8000;
/// Critical extension (empty value): this vault's password slot mixes a
/// user-supplied keyfile (`HKDF-SHA256` with `SHA-256(keyfile)`).
/// FORMAT: never renumber.
pub const EXT_REQUIRE_KEYFILE: u16 = EXT_CRITICAL | 0x0001;
/// Critical extension: the vault has another layout than `vault.pxc` (see
/// [`Layout`]). FORMAT: never renumber.
pub const EXT_LAYOUT: u16 = EXT_CRITICAL | 0x0002;
/// First byte of [`EXT_LAYOUT`]: the pack layout. The second byte says
/// whether used space is hidden.
const LAYOUT_PACKS: u8 = 1;
/// HKDF label of the header MAC key. FORMAT: never change it.
const HEADER_MAC_LABEL: &[u8] = b"pyxis/v1/header-mac";
/// HKDF label of the recovery-key slot KEK (Key Slot Type 2). FORMAT: never change it.
const RECOVERY_SLOT_LABEL: &[u8] = b"pyxis/v1/recovery-slot";
/// HKDF label mixing a keyfile SHA-256 digest into the password KEK. FORMAT: never change it.
const KEYFILE_KEK_LABEL: &[u8] = b"pyxis/v1/keyfile-kek";

const WRAPPED_KEY_LEN: usize = 32 + TAG_LEN;
/// KDF id + 3 x u32 settings + salt + nonce, then the wrapped key.
const PASSWORD_DESC_LEN: usize = 1 + 12 + SALT_LEN + NONCE_LEN;
pub const PASSWORD_SLOT_LEN: usize = PASSWORD_DESC_LEN + WRAPPED_KEY_LEN;
/// Recovery slot (type 2): salt (16) + wrap nonce (24) + wrapped master key (48) = 88 bytes.
const RECOVERY_DESC_LEN: usize = SALT_LEN + NONCE_LEN;
pub const RECOVERY_SLOT_LEN: usize = RECOVERY_DESC_LEN + WRAPPED_KEY_LEN;
/// Size of a header with one password slot and no extensions.
pub const HEADER_LEN: usize = FIXED_LEN + 1 + 3 + PASSWORD_SLOT_LEN + 4 + HEADER_MAC_LEN;

#[derive(Debug, PartialEq, Eq)]
pub enum VaultError {
    /// Not a vault header, or it's truncated or malformed.
    BadHeader,
    /// A Pyxis header, but not a container vault.
    NotContainer,
    UnsupportedVersion(u8),
    UnsupportedAlgorithm(u8),
    /// The header uses a flag, a critical extension or only key slots that
    /// this version doesn't know (made by a newer Pyxis).
    NewerFeature,
    /// The stored Argon2 settings are outside what this device accepts
    /// (refused before Argon2 runs).
    KdfOutOfRange(KdfParams),
    /// Deliberately one error for both cases: an attacker shouldn't learn which.
    WrongPasswordOrCorrupted,
    KeyDerivation,
    /// An entry's file name doesn't fit in the format (max 1024 bytes).
    NameTooLong,
    /// An entry's name isn't a safe relative path (see `clean_entry_path`).
    InvalidName,
    /// An entry failed its integrity check, or isn't laid out as expected.
    CorruptEntry,
    /// A NEW password is shorter than `MIN_PASSWORD_CHARS`.
    PasswordTooShort,
    /// NEW Argon2 settings are below the floors (or above the limits) in
    /// `kdf::acceptable_for_new`. Old vaults with such settings still open;
    /// this is only refused when creating a vault or changing a password.
    WeakKdf,
    /// This vault requires a keyfile (2FA) in addition to the password.
    KeyfileRequired,
    /// The recovery key was malformed or failed its checksum / authentication.
    InvalidRecoveryKey,
    /// This vault does not have a recovery key slot enabled.
    NoRecoveryKey,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::BadHeader => write!(f, "not a valid vault header"),
            VaultError::NotContainer => write!(f, "not a Pyxis container vault"),
            VaultError::UnsupportedVersion(v) => write!(
                f,
                "this vault was made by a newer version of Pyxis (header version {v})"
            ),
            VaultError::UnsupportedAlgorithm(a) => write!(
                f,
                "unsupported encryption algorithm id {a} (this version of Pyxis knows 1 = XChaCha20-Poly1305 and 2 = AES-256-GCM)"
            ),
            VaultError::NewerFeature => {
                write!(f, "this vault uses a feature from a newer version of Pyxis")
            }
            VaultError::KdfOutOfRange(k) => write!(
                f,
                "this vault's Argon2 settings ({} KiB, {} passes, {} lanes) are outside what \
                 this device accepts (at most {} KiB and {} passes)",
                k.mem_kib,
                k.iterations,
                k.parallelism,
                KdfParams::MAX_MEM_KIB,
                KdfParams::MAX_ITERATIONS
            ),
            VaultError::WrongPasswordOrCorrupted => {
                write!(f, "wrong password, or the vault header was damaged")
            }
            VaultError::KeyDerivation => write!(f, "key derivation failed"),
            VaultError::NameTooLong => write!(f, "file name is too long (max 1024 bytes)"),
            VaultError::InvalidName => write!(f, "file name is not a safe relative path"),
            VaultError::CorruptEntry => {
                write!(f, "file is damaged, modified, or in the wrong place")
            }
            VaultError::PasswordTooShort => write!(
                f,
                "use at least {MIN_PASSWORD_CHARS} characters; a long phrase is better than a short complicated word"
            ),
            VaultError::WeakKdf => write!(
                f,
                "those Argon2 settings are outside the allowed range for a new vault \
                 (at least {} KiB of memory and {} passes, at most {} KiB and {} passes)",
                crate::kdf::MIN_NEW_MEM_KIB,
                crate::kdf::MIN_NEW_ITERATIONS,
                KdfParams::MAX_MEM_KIB,
                KdfParams::MAX_ITERATIONS
            ),
            VaultError::KeyfileRequired => {
                write!(
                    f,
                    "this vault requires its keyfile in addition to the password"
                )
            }
            VaultError::InvalidRecoveryKey => {
                write!(f, "wrong recovery key, or the vault header was damaged")
            }
            VaultError::NoRecoveryKey => {
                write!(f, "this vault does not have a recovery key enabled")
            }
        }
    }
}

// Lets VaultError be used with `?` in functions returning Box<dyn Error>.
impl std::error::Error for VaultError {}

/// Which files a vault folder has, next to `vault.pxh`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Layout {
    /// `vault.pxc`, with room reserved in advance.
    #[default]
    SingleFile,
    /// Many files that are written once and never changed, for a folder that
    /// is synced.
    Packs {
        /// Pad the vault, so that its size does not say how much is in it.
        hide_used: bool,
    },
}

/// Clear, authenticated parameters of a container vault.
/// `page_count` is reserved capacity (visible), not how many files are stored.
/// It has no meaning in the pack layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerParams {
    pub vault_id: [u8; 16],
    pub page_size: u32,
    pub page_count: u32,
    pub layout: Layout,
}

/// A password key slot: the master key wrapped under an Argon2id KEK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PasswordSlot {
    pub(crate) kdf: KdfParams,
    pub(crate) salt: [u8; SALT_LEN],
    pub(crate) nonce: [u8; NONCE_LEN],
    pub(crate) wrapped: [u8; WRAPPED_KEY_LEN],
}

/// A recovery key slot (type 2): the master key wrapped under an HKDF KEK
/// derived from a random 256-bit recovery key and per-slot salt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecoverySlot {
    pub(crate) salt: [u8; SALT_LEN],
    pub(crate) nonce: [u8; NONCE_LEN],
    pub(crate) wrapped: [u8; WRAPPED_KEY_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeySlot {
    Password(PasswordSlot),
    Recovery(RecoverySlot),
    /// A slot this version can't use (ML-KEM, a newer KDF):
    /// kept byte for byte so a password change doesn't drop it.
    Other {
        kind: u8,
        body: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Extension {
    pub(crate) kind: u16,
    pub(crate) value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub algorithm: Algorithm,
    /// Header format version (`HEADER_VERSION`, currently 3).
    pub(crate) version: u8,
    pub(crate) flags: u32,
    pub(crate) container: ContainerParams,
    pub(crate) slots: Vec<KeySlot>,
    pub(crate) extensions: Vec<Extension>,
    pub(crate) mac: [u8; HEADER_MAC_LEN],
}

/// A bounds-checked reader over header bytes.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], VaultError> {
        let end = self.pos.checked_add(n).ok_or(VaultError::BadHeader)?;
        let s = self.data.get(self.pos..end).ok_or(VaultError::BadHeader)?;
        self.pos = end;
        Ok(s)
    }
    /// `take` already guarantees the length, so this cannot fail; the
    /// map_err keeps the (unreachable) failure an error, not a panic.
    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], VaultError> {
        self.take(N)?.try_into().map_err(|_| VaultError::BadHeader)
    }
    fn u8(&mut self) -> Result<u8, VaultError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, VaultError> {
        Ok(u16::from_le_bytes(self.take_array()?))
    }
    fn u32(&mut self) -> Result<u32, VaultError> {
        Ok(u32::from_le_bytes(self.take_array()?))
    }
}

impl Header {
    /// The header version (currently 3).
    pub fn format_version(&self) -> u8 {
        self.version
    }

    /// The container's clear parameters (vault id, page size, reserved pages).
    pub fn container(&self) -> &ContainerParams {
        &self.container
    }

    /// The Argon2 settings of the first password slot (the one the app
    /// and CLI show and change).
    pub fn kdf(&self) -> Result<KdfParams, VaultError> {
        Ok(self.password_slot()?.kdf)
    }

    /// How many key slots the header has (of any type).
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// `true` if the header includes a Recovery Key slot (Key Slot Type 2).
    pub fn has_recovery_key(&self) -> bool {
        self.slots.iter().any(|s| matches!(s, KeySlot::Recovery(_)))
    }

    /// `true` if the header carries the critical `EXT_REQUIRE_KEYFILE` extension
    /// (meaning unlocking with a password also requires the vault's keyfile).
    pub fn requires_keyfile(&self) -> bool {
        self.extensions
            .iter()
            .any(|e| e.kind == EXT_REQUIRE_KEYFILE)
    }

    pub(crate) fn password_slot(&self) -> Result<&PasswordSlot, VaultError> {
        self.slots
            .iter()
            .find_map(|s| match s {
                KeySlot::Password(p) => Some(p),
                KeySlot::Recovery(_) | KeySlot::Other { .. } => None,
            })
            // Parsing and every constructor guarantee one password slot;
            // a header without one is malformed, not a panic.
            .ok_or(VaultError::BadHeader)
    }

    /// The fixed part (34 bytes); the start of every wrap's AAD.
    fn fixed_bytes(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(FIXED_LEN);
        p.extend_from_slice(MAGIC);
        p.push(HEADER_VERSION);
        p.extend_from_slice(&self.flags.to_le_bytes());
        p.push(self.algorithm.id());
        let c = &self.container;
        p.extend_from_slice(&c.vault_id);
        p.extend_from_slice(&c.page_size.to_le_bytes());
        p.extend_from_slice(&c.page_count.to_le_bytes());
        p
    }

    /// Everything before the MAC.
    fn body_bytes(&self) -> Vec<u8> {
        let mut out = self.fixed_bytes();
        out.push(self.slots.len() as u8);
        for slot in &self.slots {
            let (kind, body) = slot_kind_and_body(slot);
            out.push(kind);
            out.extend_from_slice(&(body.len() as u16).to_le_bytes());
            out.extend_from_slice(&body);
        }
        let mut ext = Vec::new();
        for e in &self.extensions {
            ext.extend_from_slice(&e.kind.to_le_bytes());
            ext.extend_from_slice(&(e.value.len() as u32).to_le_bytes());
            ext.extend_from_slice(&e.value);
        }
        out.extend_from_slice(&(ext.len() as u32).to_le_bytes());
        out.extend_from_slice(&ext);
        out
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.body_bytes();
        out.extend_from_slice(&self.mac);
        out
    }

    pub fn from_bytes(data: &[u8]) -> Result<Header, VaultError> {
        if data.len() < 5 || &data[0..4] != MAGIC {
            return Err(VaultError::BadHeader);
        }
        match data[4] {
            HEADER_VERSION => {}
            // Version 2 was the previous container header; 3+ unknown
            // versions are also refused here. Version 0/1 were never
            // container headers.
            v if v >= 2 => return Err(VaultError::UnsupportedVersion(v)),
            _ => return Err(VaultError::NotContainer),
        }
        if data.len() > MAX_HEADER_LEN {
            return Err(VaultError::BadHeader);
        }
        let mut r = Reader { data, pos: 5 };
        let flags = r.u32()?;
        if flags != 0 {
            return Err(VaultError::NewerFeature);
        }
        let alg_id = r.u8()?;
        let algorithm =
            Algorithm::from_id(alg_id).ok_or(VaultError::UnsupportedAlgorithm(alg_id))?;
        let vault_id: [u8; 16] = r.take_array()?;
        let page_size = r.u32()?;
        let page_count = r.u32()?;
        let mut container = checked_container_params(vault_id, page_size, page_count)?;

        let n_slots = r.u8()? as usize;
        if !(1..=MAX_SLOTS).contains(&n_slots) {
            return Err(VaultError::BadHeader);
        }
        let mut slots = Vec::with_capacity(n_slots);
        for _ in 0..n_slots {
            let kind = r.u8()?;
            let len = r.u16()? as usize;
            let body = r.take(len)?;
            slots.push(parse_slot(kind, body, algorithm)?);
        }
        if !slots.iter().any(|s| matches!(s, KeySlot::Password(_))) {
            return Err(VaultError::NewerFeature);
        }

        let ext_len = r.u32()? as usize;
        let ext = r.take(ext_len)?;
        let mut er = Reader { data: ext, pos: 0 };
        let mut extensions: Vec<Extension> = Vec::new();
        while er.pos < ext.len() {
            let kind = er.u16()?;
            let len = er.u32()? as usize;
            let value = er.take(len)?.to_vec();
            if kind == EXT_REQUIRE_KEYFILE {
                if !value.is_empty() || extensions.iter().any(|e| e.kind == EXT_REQUIRE_KEYFILE) {
                    return Err(VaultError::BadHeader);
                }
                extensions.push(Extension { kind, value });
                continue;
            }
            if kind == EXT_LAYOUT {
                if container.layout != Layout::SingleFile {
                    return Err(VaultError::BadHeader);
                }
                container.layout = parse_layout(&value)?;
                if page_count != PACK_PAGE_COUNT || page_size > MAX_PACK_PAGE_SIZE {
                    return Err(VaultError::BadHeader);
                }
                extensions.push(Extension { kind, value });
                continue;
            }
            if kind & EXT_CRITICAL != 0 {
                return Err(VaultError::NewerFeature);
            }
            extensions.push(Extension { kind, value });
        }

        let mac: [u8; HEADER_MAC_LEN] = r.take_array()?;
        if r.pos != data.len() {
            return Err(VaultError::BadHeader);
        }
        Ok(Header {
            algorithm,
            version: HEADER_VERSION,
            flags,
            container,
            slots,
            extensions,
            mac,
        })
    }

    /// The AAD for wrapping the master key in password slot `slot`.
    fn password_aad(&self, slot: &PasswordSlot) -> Vec<u8> {
        let mut aad = self.fixed_bytes();
        aad.push(SLOT_PASSWORD);
        aad.extend_from_slice(&(PASSWORD_SLOT_LEN as u16).to_le_bytes());
        aad.extend_from_slice(&password_desc(slot));
        aad
    }

    /// The AAD for wrapping the master key in recovery slot `slot` (Type 2).
    fn recovery_aad(&self, slot: &RecoverySlot) -> Vec<u8> {
        let mut aad = self.fixed_bytes();
        aad.push(SLOT_RECOVERY);
        aad.extend_from_slice(&(RECOVERY_SLOT_LEN as u16).to_le_bytes());
        aad.extend_from_slice(&recovery_desc(slot));
        aad
    }

    fn compute_mac(&self, master: &[u8; 32]) -> Result<[u8; HEADER_MAC_LEN], VaultError> {
        let mac_key = header_mac_key(master)?;
        // HMAC accepts any key length, so this cannot fail for our 32-byte
        // MAC key; the map_err keeps the (unreachable) failure an error,
        // not a panic.
        let mut m = <HmacSha256 as Mac>::new_from_slice(&*mac_key)
            .map_err(|_| VaultError::KeyDerivation)?;
        m.update(&self.body_bytes());
        Ok(m.finalize().into_bytes().into())
    }

    /// Checks the header MAC with an unwrapped master key. Every path that
    /// gets a master key (password unlock, quick unlock via
    /// `Container::open`) calls this before using the key.
    pub fn verify_mac(&self, key: &VaultKey) -> Result<(), VaultError> {
        if key.algorithm() != self.algorithm {
            return Err(VaultError::WrongPasswordOrCorrupted);
        }
        let mac_key = header_mac_key(key.master())?;
        // HMAC accepts any key length, so this cannot fail for our 32-byte
        // MAC key; the map_err keeps the (unreachable) failure an error,
        // not a panic.
        let mut m = <HmacSha256 as Mac>::new_from_slice(&*mac_key)
            .map_err(|_| VaultError::KeyDerivation)?;
        m.update(&self.body_bytes());
        // `verify_slice` compares in constant time.
        m.verify_slice(&self.mac)
            .map_err(|_| VaultError::WrongPasswordOrCorrupted)
    }

    /// Recomputes the MAC after any change (new slot, new wrap).
    fn seal(&mut self, master: &[u8; 32]) -> Result<(), VaultError> {
        self.mac = self.compute_mac(master)?;
        Ok(())
    }
}

type HmacSha256 = Hmac<Sha256>;

fn header_mac_key(master: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let hk = Hkdf::<Sha256>::new(None, master);
    let mut okm = Zeroizing::new([0u8; 32]);
    // `expand` only fails when the output is longer than 255 * 32 bytes, so
    // 32 is always valid; the Result keeps the (unreachable) failure an
    // error instead of a panic.
    hk.expand(HEADER_MAC_LABEL, &mut *okm)
        .map_err(|_| VaultError::KeyDerivation)?;
    Ok(okm)
}

pub(crate) fn checked_container_params(
    vault_id: [u8; 16],
    page_size: u32,
    page_count: u32,
) -> Result<ContainerParams, VaultError> {
    // Same bounds the container module uses, applied here so a hostile
    // header cannot advertise a huge page_count before any later
    // allocation runs.
    if !(1024..=16 * 1024 * 1024).contains(&page_size) || !(8..=1_048_576).contains(&page_count) {
        return Err(VaultError::BadHeader);
    }
    Ok(ContainerParams {
        vault_id,
        page_size,
        page_count,
        layout: Layout::SingleFile,
    })
}

/// The value of [`EXT_LAYOUT`]. What we do not know is from a newer Pyxis.
fn parse_layout(value: &[u8]) -> Result<Layout, VaultError> {
    match value {
        [LAYOUT_PACKS, hide_used @ (0 | 1)] => Ok(Layout::Packs {
            hide_used: *hide_used == 1,
        }),
        _ => Err(VaultError::NewerFeature),
    }
}

/// Bounds-checks stored Argon2 settings BEFORE Argon2 runs.
pub(crate) fn checked_kdf(kdf: KdfParams) -> Result<KdfParams, VaultError> {
    if kdf.is_acceptable() {
        Ok(kdf)
    } else {
        Err(VaultError::KdfOutOfRange(kdf))
    }
}

/// Checks the wrap nonce: AES-GCM uses 12 of the 24 bytes, the rest must
/// be zero (otherwise those bytes would be ignored and a flipped bit there
/// would go unnoticed).
pub(crate) fn checked_nonce(
    algorithm: Algorithm,
    nonce: [u8; NONCE_LEN],
) -> Result<[u8; NONCE_LEN], VaultError> {
    if nonce[algorithm.nonce_len()..].iter().any(|&b| b != 0) {
        return Err(VaultError::BadHeader);
    }
    Ok(nonce)
}

fn parse_slot(kind: u8, body: &[u8], algorithm: Algorithm) -> Result<KeySlot, VaultError> {
    if kind == SLOT_RECOVERY {
        if body.len() != RECOVERY_SLOT_LEN {
            return Err(VaultError::BadHeader);
        }
        let mut r = Reader { data: body, pos: 0 };
        let salt = r.take_array()?;
        let nonce = checked_nonce(algorithm, r.take_array()?)?;
        let wrapped = r.take_array()?;
        return Ok(KeySlot::Recovery(RecoverySlot {
            salt,
            nonce,
            wrapped,
        }));
    }
    if kind != SLOT_PASSWORD || body.first() != Some(&KDF_ARGON2ID) {
        // ML-KEM / a newer KDF: not usable here, kept as is.
        return Ok(KeySlot::Other {
            kind,
            body: body.to_vec(),
        });
    }
    if body.len() != PASSWORD_SLOT_LEN {
        return Err(VaultError::BadHeader);
    }
    let mut r = Reader { data: body, pos: 1 };
    let kdf = checked_kdf(KdfParams {
        mem_kib: r.u32()?,
        iterations: r.u32()?,
        parallelism: r.u32()?,
    })?;
    let salt = r.take_array()?;
    let nonce = checked_nonce(algorithm, r.take_array()?)?;
    let wrapped = r.take_array()?;
    Ok(KeySlot::Password(PasswordSlot {
        kdf,
        salt,
        nonce,
        wrapped,
    }))
}

/// A password slot's body without the wrapped key (part of its AAD).
fn password_desc(slot: &PasswordSlot) -> Vec<u8> {
    let mut d = Vec::with_capacity(PASSWORD_DESC_LEN);
    d.push(KDF_ARGON2ID);
    d.extend_from_slice(&slot.kdf.mem_kib.to_le_bytes());
    d.extend_from_slice(&slot.kdf.iterations.to_le_bytes());
    d.extend_from_slice(&slot.kdf.parallelism.to_le_bytes());
    d.extend_from_slice(&slot.salt);
    d.extend_from_slice(&slot.nonce);
    d
}

/// A recovery slot's body without the wrapped key (part of its AAD).
fn recovery_desc(slot: &RecoverySlot) -> Vec<u8> {
    let mut d = Vec::with_capacity(RECOVERY_DESC_LEN);
    d.extend_from_slice(&slot.salt);
    d.extend_from_slice(&slot.nonce);
    d
}

fn slot_kind_and_body(slot: &KeySlot) -> (u8, Vec<u8>) {
    match slot {
        KeySlot::Password(p) => {
            let mut b = password_desc(p);
            b.extend_from_slice(&p.wrapped);
            (SLOT_PASSWORD, b)
        }
        KeySlot::Recovery(r) => {
            let mut b = recovery_desc(r);
            b.extend_from_slice(&r.wrapped);
            (SLOT_RECOVERY, b)
        }
        KeySlot::Other { kind, body } => (*kind, body.clone()),
    }
}

fn derive_password_kek(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    kdf: &KdfParams,
    keyfile_digest: Option<&[u8; 32]>,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let argon_kek =
        derive_key_with_params(password, salt, kdf).map_err(|_| VaultError::KeyDerivation)?;
    let Some(kf) = keyfile_digest else {
        return Ok(argon_kek);
    };
    let hk = Hkdf::<Sha256>::new(Some(kf), &*argon_kek);
    let mut okm = Zeroizing::new([0u8; 32]);
    // A 32-byte HKDF-SHA256 output can never be too long (the cap is
    // 255 * 32 bytes), so this cannot fail; the Result keeps it panic-free.
    hk.expand(KEYFILE_KEK_LABEL, &mut *okm)
        .map_err(|_| VaultError::KeyDerivation)?;
    Ok(okm)
}

fn derive_recovery_kek(
    recovery_key: &RecoveryKey,
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), recovery_key.as_bytes());
    let mut okm = Zeroizing::new([0u8; 32]);
    // Same as `derive_password_kek`: a 32-byte output cannot fail.
    hk.expand(RECOVERY_SLOT_LABEL, &mut *okm)
        .map_err(|_| VaultError::KeyDerivation)?;
    Ok(okm)
}

fn set_require_keyfile_extension(extensions: &mut Vec<Extension>, required: bool) {
    extensions.retain(|e| e.kind != EXT_REQUIRE_KEYFILE);
    if required {
        extensions.push(Extension {
            kind: EXT_REQUIRE_KEYFILE,
            value: Vec::new(),
        });
    }
}

/// A fresh password slot (fresh salt, fresh nonce) for `master`, sealed
/// against `header`'s fixed part. Returns the slot; the caller puts it in
/// place and then re-MACs the header.
pub(crate) fn new_password_slot_with_keyfile(
    header: &Header,
    master: &[u8; 32],
    password: &[u8],
    keyfile_digest: Option<&[u8; 32]>,
    kdf: KdfParams,
) -> Result<PasswordSlot, VaultError> {
    let salt = generate_salt();
    // Only the first `nonce_len()` bytes are used; the rest stay zero.
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce[..header.algorithm.nonce_len()]);
    password_slot_with_keyfile(header, master, password, keyfile_digest, kdf, salt, nonce)
}

/// `new_password_slot` with the random parts supplied (tests use this).
#[cfg_attr(not(test), allow(dead_code))]
fn password_slot_with(
    header: &Header,
    master: &[u8; 32],
    password: &[u8],
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<PasswordSlot, VaultError> {
    password_slot_with_keyfile(header, master, password, None, kdf, salt, nonce)
}

fn password_slot_with_keyfile(
    header: &Header,
    master: &[u8; 32],
    password: &[u8],
    keyfile_digest: Option<&[u8; 32]>,
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<PasswordSlot, VaultError> {
    let kek = derive_password_kek(password, &salt, &kdf, keyfile_digest)?;
    let mut slot = PasswordSlot {
        kdf,
        salt,
        nonce,
        wrapped: [0u8; WRAPPED_KEY_LEN],
    };
    let aad = header.password_aad(&slot);
    let wrapped = seal_once(
        header.algorithm,
        &kek,
        &nonce[..header.algorithm.nonce_len()],
        &aad,
        master,
    )
    .map_err(|_| VaultError::WrongPasswordOrCorrupted)?;
    slot.wrapped.copy_from_slice(&wrapped);
    Ok(slot)
}

fn new_recovery_slot(
    header: &Header,
    master: &[u8; 32],
    recovery_key: &RecoveryKey,
) -> Result<RecoverySlot, VaultError> {
    let salt = generate_salt();
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce[..header.algorithm.nonce_len()]);
    let kek = derive_recovery_kek(recovery_key, &salt)?;
    let mut slot = RecoverySlot {
        salt,
        nonce,
        wrapped: [0u8; WRAPPED_KEY_LEN],
    };
    let aad = header.recovery_aad(&slot);
    let wrapped = seal_once(
        header.algorithm,
        &kek,
        &nonce[..header.algorithm.nonce_len()],
        &aad,
        master,
    )
    .map_err(|_| VaultError::InvalidRecoveryKey)?;
    slot.wrapped.copy_from_slice(&wrapped);
    Ok(slot)
}

/// A brand-new version-3 header: one password slot, optional keyfile extension, MAC.
#[cfg_attr(not(test), allow(dead_code))]
fn wrap_master_key(
    algorithm: Algorithm,
    master: &[u8; 32],
    password: &[u8],
    kdf: KdfParams,
    container: ContainerParams,
) -> Result<Header, VaultError> {
    wrap_master_key_with_keyfile(algorithm, master, password, None, kdf, container)
}

fn wrap_master_key_with_keyfile(
    algorithm: Algorithm,
    master: &[u8; 32],
    password: &[u8],
    keyfile_digest: Option<&[u8; 32]>,
    kdf: KdfParams,
    container: ContainerParams,
) -> Result<Header, VaultError> {
    let mut header = empty_header(algorithm, container);
    set_require_keyfile_extension(&mut header.extensions, keyfile_digest.is_some());
    let slot = new_password_slot_with_keyfile(&header, master, password, keyfile_digest, kdf)?;
    header.slots.push(KeySlot::Password(slot));
    header.seal(master)?;
    Ok(header)
}

fn empty_header(algorithm: Algorithm, container: ContainerParams) -> Header {
    let mut extensions = Vec::new();
    if let Layout::Packs { hide_used } = container.layout {
        extensions.push(Extension {
            kind: EXT_LAYOUT,
            value: vec![LAYOUT_PACKS, u8::from(hide_used)],
        });
    }
    Header {
        algorithm,
        version: HEADER_VERSION,
        flags: 0,
        container,
        slots: Vec::new(),
        extensions,
        mac: [0u8; HEADER_MAC_LEN],
    }
}

/// `header` as version 3 with its first password slot replaced by a new
/// wrap of `master` under `password` (+ optional keyfile). Other slots and
/// unrelated extensions are kept. The MAC is redone.
pub(crate) fn rewrap_password_with_keyfile(
    header: &Header,
    master: &[u8; 32],
    password: &[u8],
    keyfile_digest: Option<&[u8; 32]>,
    kdf: KdfParams,
) -> Result<Header, VaultError> {
    let mut new = header.clone();
    new.version = HEADER_VERSION;
    set_require_keyfile_extension(&mut new.extensions, keyfile_digest.is_some());
    let slot = new_password_slot_with_keyfile(&new, master, password, keyfile_digest, kdf)?;
    let first = new
        .slots
        .iter()
        .position(|s| matches!(s, KeySlot::Password(_)))
        // Parsing and every constructor guarantee one password slot; a
        // header without one is malformed, not a panic.
        .ok_or(VaultError::BadHeader)?;
    new.slots[first] = KeySlot::Password(slot);
    new.seal(master)?;
    Ok(new)
}

/// Wraps a master key as a container header. `container` params
/// go into the authenticated fixed part (capacity is visible; used count is not).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn wrap_container_header(
    algorithm: Algorithm,
    master: &[u8; 32],
    password: &[u8],
    kdf: KdfParams,
    container: ContainerParams,
) -> Result<Header, VaultError> {
    wrap_master_key_with_keyfile(algorithm, master, password, None, kdf, container)
}

pub(crate) fn wrap_container_header_with_keyfile(
    algorithm: Algorithm,
    master: &[u8; 32],
    password: &[u8],
    keyfile_digest: Option<&[u8; 32]>,
    kdf: KdfParams,
    container: ContainerParams,
) -> Result<Header, VaultError> {
    wrap_master_key_with_keyfile(algorithm, master, password, keyfile_digest, kdf, container)
}

/// Unlocks a vault with password only. Fails with [`VaultError::KeyfileRequired`]
/// if the vault requires a keyfile 2FA.
pub fn unlock(header: &Header, password: &[u8]) -> Result<VaultKey, VaultError> {
    unlock_with_keyfile(header, password, None)
}

/// Unlocks a vault with password and optional keyfile SHA-256 digest:
/// `(password, keyfile?) -> KEK -> master key`, then checks the header MAC
/// before returning the key.
pub fn unlock_with_keyfile(
    header: &Header,
    password: &[u8],
    keyfile_digest: Option<&[u8; 32]>,
) -> Result<VaultKey, VaultError> {
    if header.requires_keyfile() && keyfile_digest.is_none() {
        return Err(VaultError::KeyfileRequired);
    }
    for slot in &header.slots {
        let KeySlot::Password(slot) = slot else {
            continue;
        };
        let kek = derive_password_kek(
            password,
            &slot.salt,
            &checked_kdf(slot.kdf)?,
            keyfile_digest,
        )?;
        let nonce = &slot.nonce[..header.algorithm.nonce_len()];
        let Ok(plain) = open_once(
            header.algorithm,
            &kek,
            nonce,
            &header.password_aad(slot),
            &slot.wrapped,
        ) else {
            continue;
        };
        if plain.len() != 32 {
            return Err(VaultError::WrongPasswordOrCorrupted);
        }
        let mut master = Zeroizing::new([0u8; 32]);
        master.copy_from_slice(&plain);
        let key = VaultKey::new(header.algorithm, master);
        header.verify_mac(&key)?;
        return Ok(key);
    }
    Err(VaultError::WrongPasswordOrCorrupted)
}

/// Unlocks a vault using its 256-bit Recovery Key (Key Slot Type 2).
/// Checks the header MAC before returning the master key.
pub fn unlock_with_recovery_key(
    header: &Header,
    recovery_key: &RecoveryKey,
) -> Result<VaultKey, VaultError> {
    if !header.has_recovery_key() {
        return Err(VaultError::NoRecoveryKey);
    }
    for slot in &header.slots {
        let KeySlot::Recovery(slot) = slot else {
            continue;
        };
        let kek = derive_recovery_kek(recovery_key, &slot.salt)?;
        let nonce = &slot.nonce[..header.algorithm.nonce_len()];
        let Ok(plain) = open_once(
            header.algorithm,
            &kek,
            nonce,
            &header.recovery_aad(slot),
            &slot.wrapped,
        ) else {
            continue;
        };
        if plain.len() != 32 {
            return Err(VaultError::InvalidRecoveryKey);
        }
        let mut master = Zeroizing::new([0u8; 32]);
        master.copy_from_slice(&plain);
        let key = VaultKey::new(header.algorithm, master);
        header
            .verify_mac(&key)
            .map_err(|_| VaultError::InvalidRecoveryKey)?;
        return Ok(key);
    }
    Err(VaultError::InvalidRecoveryKey)
}

/// Adds (or rotates) a Recovery Key slot (Key Slot Type 2) on `header`.
/// Caller must already hold the authentic unlocked `key`. Returns the newly
/// MAC'd header and the one-time `RecoveryKey`.
pub fn add_recovery_slot(
    header: &Header,
    key: &VaultKey,
) -> Result<(Header, RecoveryKey), VaultError> {
    header.verify_mac(key)?;
    let recovery_key = RecoveryKey::generate();
    let mut new = header.clone();
    new.version = HEADER_VERSION;
    new.slots.retain(|s| !matches!(s, KeySlot::Recovery(_)));
    if new.slots.len() >= MAX_SLOTS {
        return Err(VaultError::BadHeader);
    }
    let slot = new_recovery_slot(&new, key.master(), &recovery_key)?;
    new.slots.push(KeySlot::Recovery(slot));
    new.seal(key.master())?;
    Ok((new, recovery_key))
}

/// Removes any Recovery Key slot (Key Slot Type 2) from `header` and re-MACs it.
pub fn remove_recovery_slot(header: &Header, key: &VaultKey) -> Result<Header, VaultError> {
    header.verify_mac(key)?;
    let mut new = header.clone();
    new.version = HEADER_VERSION;
    new.slots.retain(|s| !matches!(s, KeySlot::Recovery(_)));
    new.seal(key.master())?;
    Ok(new)
}

/// Emergency password (and optional keyfile) reset using a Recovery Key.
/// Unwraps the master key from Slot 2, re-wraps the password slot under
/// `(new_password, new_keyfile_digest, kdf)`, optionally drops Slot 2 if
/// `!keep_recovery`, and returns the new header + unlocked `VaultKey`.
pub fn reset_password_with_recovery_key(
    header: &Header,
    recovery_key: &RecoveryKey,
    new_password: &[u8],
    new_keyfile_digest: Option<&[u8; 32]>,
    new_kdf: Option<KdfParams>,
    keep_recovery: bool,
) -> Result<(Header, VaultKey), VaultError> {
    if !new_password_ok(new_password) {
        return Err(VaultError::PasswordTooShort);
    }
    let kdf = new_kdf.unwrap_or(header.kdf()?);
    if new_kdf.is_some() && !crate::kdf::acceptable_for_new(&kdf) {
        return Err(VaultError::WeakKdf);
    }
    let key = unlock_with_recovery_key(header, recovery_key)?;
    let mut new =
        rewrap_password_with_keyfile(header, key.master(), new_password, new_keyfile_digest, kdf)?;
    if !keep_recovery {
        new.slots.retain(|s| !matches!(s, KeySlot::Recovery(_)));
        new.seal(key.master())?;
    }
    Ok((new, key))
}

/// Changes the password by re-wrapping the SAME master key. No file in the
/// vault needs to be touched, and the algorithm stays the same.
///
/// This makes a new salt, so the new password gives a new KEK, which is
/// what keeps the random AES wrap nonce safe.
pub fn change_password(
    header: &Header,
    old_password: &[u8],
    new_password: &[u8],
) -> Result<Header, VaultError> {
    change_password_with(header, old_password, new_password, None)
}

/// `change_password` that can also change the Argon2 strength.
pub fn change_password_with(
    header: &Header,
    old_password: &[u8],
    new_password: &[u8],
    new_kdf: Option<KdfParams>,
) -> Result<Header, VaultError> {
    change_password_with_keyfile(header, old_password, None, new_password, None, new_kdf)
}

/// `change_password` with full Keyfile 2FA support: authenticates with
/// `(old_password, old_keyfile_digest)` and re-wraps under
/// `(new_password, new_keyfile_digest, kdf)` (attaching, changing, or removing
/// `EXT_REQUIRE_KEYFILE` accordingly).
pub fn change_password_with_keyfile(
    header: &Header,
    old_password: &[u8],
    old_keyfile_digest: Option<&[u8; 32]>,
    new_password: &[u8],
    new_keyfile_digest: Option<&[u8; 32]>,
    new_kdf: Option<KdfParams>,
) -> Result<Header, VaultError> {
    // Check the new password first: no point running Argon2 if we'll refuse.
    if !new_password_ok(new_password) {
        return Err(VaultError::PasswordTooShort);
    }
    let kdf = new_kdf.unwrap_or(header.kdf()?);
    if new_kdf.is_some() && !crate::kdf::acceptable_for_new(&kdf) {
        return Err(VaultError::WeakKdf);
    }
    let key = unlock_with_keyfile(header, old_password, old_keyfile_digest)?;
    rewrap_password_with_keyfile(header, key.master(), new_password, new_keyfile_digest, kdf)
}

/// The header half of `rekey`: unlocks with `password`, then makes a
/// brand-new random master key and wraps it with the SAME password and a
/// new salt. Returns the new header plus BOTH keys (old to read, new to
/// write). Other key slots (recovery, ML-KEM) wrap the OLD master key, so
/// they are dropped; extensions (including `EXT_REQUIRE_KEYFILE`) are kept.
pub fn rekey_header_with(
    header: &Header,
    password: &[u8],
    algorithm: Option<Algorithm>,
    new_kdf: Option<KdfParams>,
) -> Result<RekeyKeys, VaultError> {
    rekey_header_with_keyfile(header, password, None, algorithm, new_kdf)
}

/// Like [`rekey_header_with`], supporting Keyfile 2FA vaults.
pub fn rekey_header_with_keyfile(
    header: &Header,
    password: &[u8],
    keyfile_digest: Option<&[u8; 32]>,
    algorithm: Option<Algorithm>,
    new_kdf: Option<KdfParams>,
) -> Result<RekeyKeys, VaultError> {
    let old = unlock_with_keyfile(header, password, keyfile_digest)?;
    let algorithm = algorithm.unwrap_or(header.algorithm);
    let kdf = new_kdf.unwrap_or(header.kdf()?);
    if new_kdf.is_some() && !crate::kdf::acceptable_for_new(&kdf) {
        return Err(VaultError::WeakKdf);
    }
    let mut master = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *master);
    let mut new_header = empty_header(algorithm, header.container.clone());
    new_header.extensions = header.extensions.clone();
    let slot = new_password_slot_with_keyfile(&new_header, &master, password, keyfile_digest, kdf)?;
    new_header.slots.push(KeySlot::Password(slot));
    new_header.seal(&master)?;
    Ok(RekeyKeys {
        new_header,
        old,
        new: VaultKey::new(algorithm, master),
    })
}

/// What `rekey_header_with` returns. Both keys are wiped when this is dropped.
pub struct RekeyKeys {
    pub new_header: Header,
    pub old: VaultKey,
    pub new: VaultKey,
}

// ---- Entry ids and names ------------------------------------------------------
// A name may be a relative path such as "Vacation/2024/img1.jpg"; folders
// are derived from the names (plus explicit folder records in a container).
// ----------------------------------------------------------------------------

pub const ID_LEN: usize = 16;
pub type EntryId = [u8; ID_LEN];

/// Longest entry name (a whole path like "a/b/c.jpg") in bytes. The length is
/// stored as a u16, so the format itself allows up to 65535; we pick a saner
/// limit so a hostile or buggy caller can't make names absurdly long.
pub const MAX_NAME_LEN: usize = 1024;

/// Checks that `name` is a safe *relative path* for an entry, and returns it
/// if so. We are strict on purpose and reject instead of "fixing" things:
///
/// * empty names, and empty parts such as `a//b`, a leading `/` (that would be
///   an absolute path) or a trailing `/`;
/// * `.` and `..` parts. `..` is the classic "path traversal" trick: if a name
///   like `../../.bashrc` were ever turned into a real path (say, when
///   exporting a folder), it could escape the target folder;
/// * backslashes, because Windows treats `\` as a separator too, so `a\..\b`
///   would sneak `..` past a check that only splits on `/`;
/// * control characters (NUL, newline, escape, ...). They confuse terminals,
///   logs and file systems, and are never part of a real file name;
/// * anything longer than `MAX_NAME_LEN` bytes.
///
/// Unicode is fine: "Ferien/Strand 🌊.jpg" is a valid name.
///
/// Why return an `Option<String>` instead of a `bool`? It reads naturally at
/// the call site (`let name = clean_entry_path(x).ok_or(...)?`) and leaves room
/// to normalise names later without changing every caller.
fn is_hostile_path_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

pub fn clean_entry_path(name: &str) -> Option<String> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return None;
    }
    if name.contains('\\') || name.chars().any(is_hostile_path_char) {
        return None;
    }
    // `split('/')` on "/a" gives ["", "a"], and on "a/" gives ["a", ""], so the
    // "no empty part" rule also catches leading, trailing and doubled slashes.
    let all_parts_ok = name
        .split('/')
        .all(|part| !part.is_empty() && part != "." && part != "..");
    all_parts_ok.then(|| name.to_owned())
}

/// A random entry id. 128 random bits never collide.
pub fn new_entry_id() -> EntryId {
    let mut id = [0u8; ID_LEN];
    OsRng.fill_bytes(&mut id);
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    // Cheap settings so tests don't wait on 64 MiB Argon2 every time.
    const CHEAP: KdfParams = KdfParams {
        mem_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    fn fast_header(alg: Algorithm, master: &[u8; 32], pw: &[u8]) -> Header {
        wrap_master_key(alg, master, pw, CHEAP, params()).unwrap()
    }

    fn params() -> ContainerParams {
        ContainerParams {
            vault_id: [7; 16],
            page_size: 1024,
            page_count: 16,
            layout: Layout::SingleFile,
        }
    }

    use Algorithm::{Aes256Gcm as Aes, XChaCha20Poly1305 as XChaCha};

    // ---- Header / master key ----------------------------------------------

    // Byte offsets in a header with one password slot (see the layout).
    const ALG_AT: usize = 9;
    const SLOTS_AT: usize = 34;
    const BODY_AT: usize = 38; // after slot type (35) and length (36..38)
    const MEM_AT: usize = BODY_AT + 1;
    const ITER_AT: usize = BODY_AT + 5;
    const SALT_AT: usize = BODY_AT + 13;
    const NONCE_AT: usize = SALT_AT + SALT_LEN;
    const EXT_AT: usize = BODY_AT + PASSWORD_SLOT_LEN;

    /// `bytes` with a raw extension block (and a fresh MAC from `master`, so
    /// the header is genuine).
    fn with_extension(header: &Header, master: &[u8; 32], kind: u16, value: &[u8]) -> Header {
        let mut h = header.clone();
        h.extensions.push(Extension {
            kind,
            value: value.to_vec(),
        });
        h.seal(master).unwrap();
        h
    }

    #[test]
    fn header_survives_save_and_load() {
        for alg in Algorithm::ALL {
            let header = fast_header(alg, &[2; 32], b"pw");
            let bytes = header.to_bytes();
            assert_eq!(bytes.len(), HEADER_LEN);
            assert_eq!(&bytes[0..4], MAGIC);
            assert_eq!(bytes[4], HEADER_VERSION);
            assert_eq!(bytes[ALG_AT], alg.id());
            assert_eq!(bytes[SLOTS_AT], 1);
            assert_eq!(bytes[BODY_AT - 3], SLOT_PASSWORD);
            assert_eq!(&bytes[EXT_AT..EXT_AT + 4], &[0; 4], "no extensions");
            let loaded = Header::from_bytes(&bytes).unwrap();
            assert_eq!(loaded, header);
            assert_eq!(unlock(&loaded, b"pw").unwrap().master(), &[2; 32]);
        }
    }

    #[test]
    fn aes_header_uses_a_12_byte_nonce_padded_with_zeros() {
        let a = fast_header(Aes, &[3; 32], b"pw").to_bytes();
        let b = fast_header(Aes, &[3; 32], b"pw").to_bytes();
        let pad = NONCE_AT + 12..NONCE_AT + 24;
        assert_eq!(a[pad.clone()], [0u8; 12], "padding must be zero");
        assert_ne!(
            a[NONCE_AT..NONCE_AT + 12],
            b[NONCE_AT..NONCE_AT + 12],
            "each wrap gets a fresh random nonce"
        );
        assert_ne!(
            a[SALT_AT..NONCE_AT],
            b[SALT_AT..NONCE_AT],
            "...and a fresh salt, so a fresh KEK"
        );
        // Non-zero padding is refused while parsing (a hidden bit flip).
        for i in pad {
            let mut evil = a.clone();
            evil[i] = 1;
            assert_eq!(
                Header::from_bytes(&evil),
                Err(VaultError::BadHeader),
                "byte {i}"
            );
        }
    }

    #[test]
    fn editing_any_header_byte_breaks_unlock() {
        for alg in Algorithm::ALL {
            let master = [9u8; 32];
            let plain = fast_header(alg, &master, b"pw");
            // With an extension too, so its bytes are covered as well.
            let ext = with_extension(&plain, &master, 0x0001, b"ext");
            for bytes in [plain.to_bytes(), ext.to_bytes()] {
                // Flip one bit in every position, one at a time.
                for i in 0..bytes.len() {
                    for bit in [0x01, 0x80] {
                        let mut evil = bytes.clone();
                        evil[i] ^= bit;
                        let ok = match Header::from_bytes(&evil) {
                            Err(_) => false,                    // rejected while parsing
                            Ok(h) => unlock(&h, b"pw").is_ok(), // rejected while unlocking
                        };
                        assert!(!ok, "{alg}: tampering with byte {i} went unnoticed");
                    }
                }
            }
        }
    }

    #[test]
    fn the_mac_covers_slots_and_extensions() {
        let master = [5u8; 32];
        let header = fast_header(XChaCha, &master, b"pw");
        let key = unlock(&header, b"pw").unwrap();
        // An extra slot or an extension added without the master key: the
        // password slot still unwraps, but the MAC check refuses.
        let mut added = header.clone();
        added.slots.push(KeySlot::Other {
            kind: SLOT_MLKEM,
            body: vec![1, 2, 3],
        });
        let added = Header::from_bytes(&added.to_bytes()).unwrap();
        assert_eq!(
            unlock(&added, b"pw").unwrap_err(),
            VaultError::WrongPasswordOrCorrupted
        );
        let mut ext = header.clone();
        ext.extensions.push(Extension {
            kind: 7,
            value: vec![0],
        });
        assert!(ext.verify_mac(&key).is_err());
        // A wrong key (quick unlock with another vault's key) fails too.
        let other = VaultKey::new(XChaCha, Zeroizing::new([6u8; 32]));
        assert!(header.verify_mac(&other).is_err());
        assert!(header.verify_mac(&key).is_ok());
    }

    #[test]
    fn unknown_slots_and_extensions_are_kept_and_critical_ones_refused() {
        let master = [4u8; 32];
        let header = fast_header(Aes, &master, b"pw");
        // Unknown slot (e.g. ML-KEM from a newer Pyxis) + optional extension.
        let mut h = with_extension(&header, &master, 0x0042, b"later");
        h.slots.push(KeySlot::Other {
            kind: SLOT_MLKEM,
            body: vec![9; 40],
        });
        h.seal(&master).unwrap();
        let loaded = Header::from_bytes(&h.to_bytes()).unwrap();
        assert_eq!(loaded, h);
        assert_eq!(loaded.slot_count(), 2);
        assert_eq!(unlock(&loaded, b"pw").unwrap().master(), &master);
        // A password change keeps them (they wrap the same master key).
        let changed = change_password(&loaded, b"pw", b"new password").unwrap();
        assert_eq!(changed.slots[1], h.slots[1]);
        assert_eq!(changed.extensions, h.extensions);
        assert!(unlock(&changed, b"new password").is_ok());
        // A rekey drops the other slots (they wrap the OLD key).
        let rk = rekey_header_with(&changed, b"new password", None, None).unwrap();
        assert_eq!(rk.new_header.slot_count(), 1);
        assert_eq!(rk.new_header.extensions, h.extensions);

        // Unknown critical extension, unknown flag, no password slot: "newer".
        let crit = with_extension(&header, &master, EXT_CRITICAL | 0x0042, b"x");
        assert_eq!(
            Header::from_bytes(&crit.to_bytes()),
            Err(VaultError::NewerFeature)
        );
        // Defined EXT_REQUIRE_KEYFILE must have an empty value.
        let bad_kf_ext = with_extension(&header, &master, EXT_REQUIRE_KEYFILE, b"x");
        assert_eq!(
            Header::from_bytes(&bad_kf_ext.to_bytes()),
            Err(VaultError::BadHeader)
        );
        let mut flags = header.to_bytes();
        flags[5] = 1;
        assert_eq!(Header::from_bytes(&flags), Err(VaultError::NewerFeature));
        let mut only_mlkem = header.clone();
        only_mlkem.slots = vec![KeySlot::Other {
            kind: SLOT_MLKEM,
            body: vec![1],
        }];
        assert_eq!(
            Header::from_bytes(&only_mlkem.to_bytes()),
            Err(VaultError::NewerFeature)
        );
    }

    #[test]
    fn the_layout_is_in_the_header_and_a_newer_one_is_refused() {
        let master = [4u8; 32];
        for hide_used in [false, true] {
            let packs = ContainerParams {
                page_count: PACK_PAGE_COUNT,
                layout: Layout::Packs { hide_used },
                ..params()
            };
            let header = wrap_container_header(Aes, &master, b"pw", CHEAP, packs.clone()).unwrap();
            let loaded = Header::from_bytes(&header.to_bytes()).unwrap();
            assert_eq!(loaded, header);
            assert_eq!(loaded.container, packs);
            assert!(unlock(&loaded, b"pw").is_ok());
            let digest = Some(&[3; 32]);
            let with_keyfile =
                change_password_with_keyfile(&loaded, b"pw", None, b"new password", digest, None);
            let loaded = Header::from_bytes(&with_keyfile.unwrap().to_bytes()).unwrap();
            assert!(loaded.requires_keyfile() && loaded.container == packs);

            // With a value that means something else, or twice.
            for value in [&b""[..], b"\x01", b"\x01\x02", b"\x02\x00", b"\x01\x00\x00"] {
                let mut other = header.clone();
                other.extensions[0].value = value.to_vec();
                let parsed = Header::from_bytes(&other.to_bytes());
                assert_eq!(parsed, Err(VaultError::NewerFeature), "{value:?}");
            }
            let twice = with_extension(&header, &master, EXT_LAYOUT, b"\x01\x00");
            let mut more_pages = header.clone();
            more_pages.container.page_count += 1;
            let mut large_pages = header.clone();
            large_pages.container.page_size = 2 * MAX_PACK_PAGE_SIZE;
            for bad in [twice, more_pages, large_pages] {
                let parsed = Header::from_bytes(&bad.to_bytes());
                assert_eq!(parsed, Err(VaultError::BadHeader));
            }
        }
        // It is not taken off without a trace: the MAC covers it.
        let mut header = fast_header(Aes, &master, b"pw");
        header.extensions.push(Extension {
            kind: EXT_LAYOUT,
            value: vec![1, 0],
        });
        header.container.page_count = PACK_PAGE_COUNT;
        let parsed = Header::from_bytes(&header.to_bytes()).unwrap();
        assert!(unlock(&parsed, b"pw").is_err());
    }

    #[test]
    fn slot_count_and_size_are_capped() {
        let header = fast_header(XChaCha, &[1; 32], b"pw");
        let mut bytes = header.to_bytes();
        bytes[SLOTS_AT] = 0;
        assert_eq!(Header::from_bytes(&bytes), Err(VaultError::BadHeader));
        bytes[SLOTS_AT] = (MAX_SLOTS + 1) as u8;
        assert_eq!(Header::from_bytes(&bytes), Err(VaultError::BadHeader));
        let mut big = header.to_bytes();
        big.resize(MAX_HEADER_LEN + 1, 0);
        assert_eq!(Header::from_bytes(&big), Err(VaultError::BadHeader));
        // Trailing bytes after the MAC are refused.
        let mut long = header.to_bytes();
        long.push(0);
        assert_eq!(Header::from_bytes(&long), Err(VaultError::BadHeader));
    }

    #[test]
    fn flipping_the_algorithm_id_is_detected() {
        // 2 -> 1: parses (a 12-byte nonce + zeros is a valid-looking 24-byte
        // nonce), but the fixed part is the AAD of the wrap, so unlock fails.
        let mut bytes = fast_header(Aes, &[4; 32], b"pw").to_bytes();
        bytes[ALG_AT] = XChaCha.id();
        let h = Header::from_bytes(&bytes).unwrap();
        assert_eq!(
            unlock(&h, b"pw").unwrap_err(),
            VaultError::WrongPasswordOrCorrupted
        );

        // 1 -> 2: a random XChaCha nonce almost never ends in 12 zero bytes,
        // so parsing already fails...
        let mut bytes = fast_header(XChaCha, &[4; 32], b"pw").to_bytes();
        bytes[ALG_AT] = Aes.id();
        assert_eq!(Header::from_bytes(&bytes), Err(VaultError::BadHeader));

        // ...and even when it does (we force it here), the AAD catches it.
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..12].copy_from_slice(&[7; 12]);
        let mut h = empty_header(XChaCha, params());
        let slot = password_slot_with(&h, &[4; 32], b"pw", CHEAP, [1; 16], nonce).unwrap();
        h.slots.push(KeySlot::Password(slot));
        h.seal(&[4; 32]).unwrap();
        let mut bytes = h.to_bytes();
        bytes[ALG_AT] = Aes.id();
        let h = Header::from_bytes(&bytes).unwrap();
        assert_eq!(
            unlock(&h, b"pw").unwrap_err(),
            VaultError::WrongPasswordOrCorrupted
        );
    }

    #[test]
    fn unknown_algorithm_ids_get_a_clear_error() {
        let mut bytes = fast_header(XChaCha, &[1u8; 32], b"pw").to_bytes();
        for id in [0u8, 3, 99, 255] {
            bytes[ALG_AT] = id;
            let err = Header::from_bytes(&bytes).unwrap_err();
            assert_eq!(err, VaultError::UnsupportedAlgorithm(id));
            assert!(err.to_string().contains(&format!("id {id}")));
        }
    }

    #[test]
    fn hostile_kdf_settings_are_refused_before_argon2() {
        let bytes = fast_header(XChaCha, &[1u8; 32], b"pw").to_bytes();
        let mut huge = bytes.clone();
        huge[MEM_AT..MEM_AT + 4].copy_from_slice(&u32::MAX.to_le_bytes()); // ~4 TB
        assert!(matches!(
            Header::from_bytes(&huge),
            Err(VaultError::KdfOutOfRange(k)) if k.mem_kib == u32::MAX
        ));
        let mut tiny = bytes.clone();
        tiny[MEM_AT..MEM_AT + 4].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            Header::from_bytes(&tiny),
            Err(VaultError::KdfOutOfRange(_))
        ));
        let mut passes = bytes;
        passes[ITER_AT..ITER_AT + 4].copy_from_slice(&1000u32.to_le_bytes());
        let err = Header::from_bytes(&passes).unwrap_err();
        assert!(err.to_string().contains("outside what this device accepts"));
    }

    #[test]
    fn garbage_and_future_versions_are_rejected() {
        assert_eq!(Header::from_bytes(&[0u8; 10]), Err(VaultError::BadHeader));
        let mut bytes = fast_header(XChaCha, &[1u8; 32], b"pw").to_bytes();
        bytes[4] = 99;
        assert_eq!(
            Header::from_bytes(&bytes),
            Err(VaultError::UnsupportedVersion(99))
        );
        assert!(
            VaultError::UnsupportedVersion(99)
                .to_string()
                .contains("newer version of Pyxis")
        );
        bytes[4] = 2;
        assert_eq!(
            Header::from_bytes(&bytes),
            Err(VaultError::UnsupportedVersion(2))
        );
        bytes[4] = 1;
        assert_eq!(Header::from_bytes(&bytes), Err(VaultError::NotContainer));
    }

    #[test]
    fn change_password_keeps_the_master_key_and_algorithm() {
        for alg in Algorithm::ALL {
            let header = fast_header(alg, &[6; 32], b"old");
            // The OLD password may be short (made before the rule existed).
            let new_header = change_password(&header, b"old", b"new password").unwrap();
            assert_eq!(new_header.algorithm, alg);
            assert_ne!(
                new_header.password_slot().unwrap().salt,
                header.password_slot().unwrap().salt,
                "new salt -> new KEK"
            );
            assert_ne!(new_header.mac, header.mac, "the MAC is redone");
            let key = unlock(&new_header, b"new password").unwrap();
            assert_eq!(key.master(), &[6; 32]);
            assert_eq!(key.algorithm(), alg);
            assert!(unlock(&new_header, b"old").is_err());
        }
    }

    #[test]
    fn strength_presets_go_into_the_password_slot() {
        use crate::kdf::Strength;
        let low = Strength::Low.params();
        let header = wrap_master_key(XChaCha, &[2; 32], b"long enough", low, params()).unwrap();
        let bytes = header.to_bytes();
        assert_eq!(bytes.len(), HEADER_LEN);
        assert_eq!(&bytes[0..4], MAGIC, "magic unchanged");
        assert_eq!(bytes[BODY_AT], KDF_ARGON2ID);
        assert_eq!(&bytes[MEM_AT..MEM_AT + 4], &low.mem_kib.to_le_bytes());
        assert_eq!(&bytes[ITER_AT..ITER_AT + 4], &low.iterations.to_le_bytes());
        assert_eq!(Header::from_bytes(&bytes).unwrap(), header);
        assert_eq!(unlock(&header, b"long enough").unwrap().master(), &[2; 32]);
    }

    #[test]
    fn a_password_change_can_change_the_strength() {
        use crate::kdf::Strength;
        // An OLD vault with cheap settings (allowed to open) moves to Low.
        let header = fast_header(Aes, &[8; 32], b"old");
        let low = Strength::Low.params();
        let changed = change_password_with(&header, b"old", b"new password", Some(low)).unwrap();
        assert_eq!(changed.kdf().unwrap(), low);
        assert_eq!(
            unlock(&changed, b"new password").unwrap().master(),
            &[8; 32]
        );
        // `None` keeps the settings it had.
        let same = change_password_with(&header, b"old", b"new password", None).unwrap();
        assert_eq!(same.kdf().unwrap(), CHEAP);
        // Weak new settings are refused; the wrong old password still fails.
        assert_eq!(
            change_password_with(&header, b"old", b"new password", Some(CHEAP)).err(),
            Some(VaultError::WeakKdf)
        );
        assert_eq!(
            change_password_with(&header, b"bad", b"new password", None).err(),
            Some(VaultError::WrongPasswordOrCorrupted)
        );
    }

    #[test]
    fn new_passwords_must_be_long_enough_but_old_ones_still_open() {
        for alg in Algorithm::ALL {
            // A vault made with a short password (allowed in the past) opens,
            // and can move to a long password, but not to another short one.
            let header = fast_header(alg, &[3; 32], b"pw");
            assert!(unlock(&header, b"pw").is_ok());
            assert_eq!(
                change_password(&header, b"pw", b"1234567").err(),
                Some(VaultError::PasswordTooShort)
            );
            assert!(change_password(&header, b"pw", b"12345678").is_ok());
        }
    }

    // ---- Entry paths --------------------------------------------------------

    #[test]
    fn clean_entry_path_accepts_normal_relative_paths() {
        for ok in [
            "cat.jpg",
            "Vacation/2024/img1.jpg",
            "a/b/c/d/e.png",
            ".hidden",              // a dot file is fine, only "." alone isn't
            "..dots..in..name.txt", // only a part that IS ".." is dangerous
            "Ferien/Strand 🌊.jpg", // unicode is fine
            "名前/写真.png",
        ] {
            assert_eq!(clean_entry_path(ok).as_deref(), Some(ok), "{ok}");
        }
    }

    #[test]
    fn clean_entry_path_rejects_traversal_and_odd_paths() {
        for bad in [
            "",
            "/etc/passwd", // absolute
            "../secret",   // traversal
            "a/../../b",   // traversal in the middle
            "a/./b",       // "." part
            ".",
            "..",
            "a//b",     // empty part
            "a/",       // trailing slash
            "a\\..\\b", // backslash (Windows separator)
            "C:\\x",
            "nul\0byte",           // NUL
            "line\nbreak",         // control character
            "esc\u{1b}[31m",       // terminal escape
            "bidi\u{202E}gpj.exe", // RLO BiDi override
            "inv\u{200B}x.jpg",    // zero-width space
            "\u{FEFF}bom.txt",     // BOM / invisible
        ] {
            assert_eq!(clean_entry_path(bad), None, "{bad:?} should be rejected");
        }
    }

    #[test]
    fn clean_entry_path_length_limit() {
        assert!(clean_entry_path(&"x".repeat(MAX_NAME_LEN)).is_some());
        assert!(clean_entry_path(&"x".repeat(MAX_NAME_LEN + 1)).is_none());
        // The limit is in bytes: "é" is 2 bytes in UTF-8.
        assert!(clean_entry_path(&"é".repeat(MAX_NAME_LEN / 2)).is_some());
        assert!(clean_entry_path(&"é".repeat(MAX_NAME_LEN / 2 + 1)).is_none());
    }
}
