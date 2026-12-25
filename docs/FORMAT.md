# Pyxis on-disk format

**Summary.** A vault is an ordinary folder. A header file (`vault.pxh`, 175 bytes with one
password) holds a random *master key*, locked with your password in a key slot. The vault's contents live inside one
pre-allocated container file (`vault.pxc`), divided into authenticated fixed-size pages. Unused
pages are filled with real dummy ciphertext so directory listings do not reveal file count or
individual sizes — only the reserved capacity.

This document describes every byte, so that a compatible reader can be written without reading the
Rust code.

Status: header version **3**, index version **3**, as implemented in `crates/pyxis-core` (`vault.rs`, `chunked.rs`,
`cipher.rs`, `store.rs`, `container.rs`, `tags.rs`, `thumbs.rs`, `kdf.rs`, `single_file.rs`, `quick.rs`).
The test `crates/pyxis-core/tests/format_doc.rs` checks the sizes, offsets and labels below against the code.

Contents:
- [1. Folder layout](#1-folder-layout)
- [2. Algorithms](#2-algorithms)
- [3. `vault.pxh`: the header (version 3)](#3-vaultpxh-the-header-version-3)
- [4. `vault.pxc`: container structure and page envelope](#4-vaultpxc-container-structure-and-page-envelope)
- [5. Key derivation summary](#5-key-derivation-summary)
- [6. Writing safely, capacity growth, compaction and rekey](#6-writing-safely-capacity-growth-compaction-and-rekey)
- [7. Single files: `pyxis encrypt` / `decrypt` (no vault)](#7-single-files-pyxis-encrypt--decrypt-no-vault)
- [8. Quick unlock (Android): `quick.gvq` and `quick.gvs` (optional)](#8-quick-unlock-android-quickgvq-and-quickgvs-optional)
- [9. Versions and compatibility](#9-versions-and-compatibility)

Conventions: `‖` is concatenation. Integers are **little-endian** unless marked **BE** (big-endian).
"KiB" = 1024 bytes; "MiB" = 1,048,576 bytes. All random bytes come from the operating system's CSPRNG (`OsRng`).

---

## 1. Folder layout

```text
my-vault/
  vault.pxh                 header (version 3; 175 bytes with one password slot, at most 16 KiB)
  vault.pxc                 pre-allocated container file
  .pyxis.lock               advisory lock, empty, not secret; safe to delete when no program has the vault open
```

On Android, switching on quick unlock (optional) adds, in the app's private storage and NOT in
the vault folder (`<app data>/quick/<vault id as 32 hex>/`):
```text
  quick.gvq                 wrapped master key for quick unlock (187 bytes, section 8)
  quick.gvs                 authenticated policy state and counters (section 8)
```

Temporary files that may appear in the vault folder:
- `vault.pxh.pxtmp` (during password change)
- `<name>.<16 random hex>.pxtmp` (atomic writes)
- `vault.pxc.rekey`, `vault.pxh.rekey`, `vault.pxc.old`, `vault.pxh.old`, `vault.rekey-commit` (during rekey)

*(Note: when in-vault archive creation spills past 32 MiB of RAM, `ArchiveScratch`
writes ephemeral XChaCha20-Poly1305 encrypted `.pyxis-arch-<hex>.tmp` pages inside app-private temp
storage—never in the vault folder and never in plaintext; see [THREAT_MODEL.md](THREAT_MODEL.md).)*

---

## 2. Algorithms

The algorithm is chosen once per vault and stored as an id:

| id | AEAD | key | nonce | tag |
| --- | --- | --- | --- | --- |
| 1 | XChaCha20-Poly1305 (default) | 32 bytes | 24 bytes | 16 bytes |
| 2 | AES-256-GCM | 32 bytes | 12 bytes | 16 bytes |

Any other id is refused ("unsupported algorithm"). Every encrypted piece of a vault (header wrap,
container pages) uses the vault's algorithm; a record whose algorithm byte differs from the header's is
refused before any decryption.

---

## 3. `vault.pxh`: the header (version 3)

The header is stored in `vault.pxh`. With one password slot and no extensions it is 175 bytes.
Readers refuse a file larger than **16 KiB** before reading it, and at most **8** key slots.

**Fixed part** (34 bytes):

| offset | size | field |
| --- | --- | --- |
| 0 | 4 | magic `PYXH` (`50 59 58 48`) |
| 4 | 1 | header version = `3` |
| 5 | 4 | flags (u32). None defined; any set bit is refused ("newer version of Pyxis") |
| 9 | 1 | algorithm id (1 or 2) |
| 10 | 16 | vault id (random 16 bytes) |
| 26 | 4 | page size in bytes (u32 LE) |
| 30 | 4 | page count (u32 LE, create-time minimum) |

**Key slots**: at offset 34, a slot count (u8, 1..8), then per slot: type (u8), body length
(u16), body. Types: `1` password, `2` recovery key, `3` ML-KEM shared key (reserved).
A slot this version can't use is skipped and kept byte for byte when the header is rewritten for a
password change; a rekey drops all non-password slots (including any recovery key slot, since they
wrap the old master key). At least one usable password slot is required.

Password slot body (101 bytes):

| offset | size | field |
| --- | --- | --- |
| 0 | 1 | KDF id = `1` (Argon2id) |
| 1 | 4 | Argon2id memory in KiB (u32) |
| 5 | 4 | Argon2id iterations (u32) |
| 9 | 4 | Argon2id parallelism / lanes (u32) |
| 13 | 16 | Argon2id salt |
| 29 | 24 | wrap nonce (id 1: 24 random bytes; id 2: 12 random bytes ‖ 12 zero bytes) |
| 53 | 48 | wrapped master key: 32 bytes ciphertext ‖ 16-byte tag |

```text
argon2_kek = Argon2id(password, salt, memory, iterations, parallelism, key_len = 32)
# Without keyfile 2FA:
KEK = argon2_kek
# With keyfile 2FA (when critical extension 0x8001 is present):
KEK = HKDF-SHA256(ikm = argon2_kek, salt = SHA-256(keyfile_bytes), info = "pyxis/v1/keyfile-kek")

aad = fixed part ‖ slot type ‖ slot length ‖ slot body bytes 0..53
wrapped_key = AEAD_Encrypt(key = KEK, nonce = wrap_nonce, aad, plaintext = master_key)
```

Argon2 settings are checked before Argon2 runs: memory at least 8 KiB per lane and at most 1 GiB
(512 MiB on Android), 1..20 passes, 1..16 lanes. Anything else is refused with a clear error.

Recovery key slot body (type `2`, 88 bytes, optional — off by default):

| offset | size | field |
| --- | --- | --- |
| 0 | 16 | random salt (16 bytes) |
| 16 | 24 | wrap nonce (id 1: 24 random bytes; id 2: 12 random bytes ‖ 12 zero bytes) |
| 40 | 48 | wrapped master key: 32 bytes ciphertext ‖ 16-byte tag |

```text
recovery_kek = HKDF-SHA256(ikm = raw_32_byte_recovery_key, salt = slot_salt, info = "pyxis/v1/recovery-slot")
aad = fixed part ‖ slot type (2) ‖ slot length (88 LE) ‖ slot body bytes 0..40
wrapped_key = AEAD_Encrypt(key = recovery_kek, nonce = wrap_nonce, aad, plaintext = master_key)
```

For human transcription, the 32-byte random recovery key is paired with a 3-byte (24-bit) checksum
`SHA-256("pyxis/v1/recovery-checksum" ‖ raw_32_byte_recovery_key)[0..3]` (35 bytes = 280 bits =
56 Crockford Base32 characters, formatted as `PYXIS-` followed by 14 groups of 4 characters).

**Extensions**: a u32 total length, then records `type (u16) ‖ length (u32) ‖ value`. A type with
the top bit set (`0x8000`) is critical: a reader that doesn't know it refuses the vault. Other
unknown types are skipped and kept.

Defined extensions:
* `0x8001` (`EXT_REQUIRE_KEYFILE`, critical, length `0`, empty value): indicates that the vault's
  password slot mixes a keyfile (`pyxis/v1/keyfile-kek`). Non-empty values or duplicate `0x8001`
  records are rejected as `BadHeader`. No keyfile path or identifier is stored.

**MAC** (last 32 bytes): `HMAC-SHA256(key = HKDF-SHA256(ikm = master, info = "pyxis/v1/header-mac"),
every header byte before the MAC)`. It is checked right after the master key is unwrapped (and
whenever a container is opened with a stored master key, e.g. quick unlock), before the key is used.
So the slot table and extensions can't be changed without the master key.

`vault.pxh` is rewritten atomically on password change using a temporary file with suffix `.pxtmp`.

Older header version `2` (130 bytes, one wrap, no MAC) is not read. Opening such a vault fails with
the unsupported-version error.

---

## 4. `vault.pxc`: container structure and page envelope

`vault.pxc` is at least `(2 + page_count) × page_size` bytes. The first two pages are superblock
slots; the rest are data pages. Every page is written as real AEAD ciphertext at create time and
when the file grows (not a sparse hole, not a run of zeros).

### 4.1 Page envelope

Every page and both superblock slots use the same fixed-size envelope:

```text
R (16 bytes, fresh on every write)  ‖  AEAD ciphertext and tag
```

Plaintext length is `page_size - 32`.

* `R` is 16 bytes from `OsRng`, stored in the clear as the envelope prefix.
* Key = `HKDF-SHA256(ikm = master, salt = R, info = "pyxis/v1/container-page" ‖ algorithm id ‖ context)`
* Context and AAD (the same bytes) = `vault_id ‖ page format 2 ‖ kind (1 byte) ‖ location (u32 LE) ‖ instance (16 bytes)`.
* The page format byte is fixed at `2` (it was the header version when pages were first written);
  it does not follow the header version.
* Nonce = all zeros (each write picks a fresh `R`, so each key encrypts exactly one envelope).
* Kinds: `0` dummy, `1` file data, `2` index, `3` thumbnail, `4` superblock.

### 4.2 Superblock

Magic `PXSB`, version `1`, then vault id, generation (`u64`), other slot's generation, page size,
page count, index page references `(page index, instance)`, and the free-map.

A superblock with a higher version than this reader knows is refused as "written by a newer
version of Pyxis" (not as damaged), even if the other slot is readable.

Two superblock slots sit at page index 0 and 1. Readers authenticate both slots:
* Both valid and consecutive (`newer = older + 1` and `newer.other_gen = older`): use the newer, health **Clean**.
* Only one valid: use it, health **Degraded** (read-only; mutations refused until recovered).

### 4.3 Logical index

The index is a blob split over index pages. Version 3:

```text
"PXCI" ‖ version 3 ‖ vault id (16) ‖ generation (u64, must match the superblock) ‖ entry count (u32)
per entry:  record length (u32) ‖ fixed fields ‖ TLV fields
then:       TLV sections until the end of the blob
TLV = type (u16) ‖ length (u32) ‖ value
```

Fixed entry fields: id (16), kind (u8: 0 file, 1 empty folder), logical size (u64), name length
(u16) ‖ UTF-8 relative path (validated by `clean_entry_path`: max 1024 bytes, no `\`, no `.`/`..`
or empty segments, no control chars, no Unicode BiDi overrides or invisible/BOM characters), data
page count (u32) ‖ `(page index u32, instance 16)` each, thumbnail size (u32), thumbnail page count
(u32) ‖ `(page index, instance)` each.

No entry field type is defined yet. Section type `1` is the tags table, `2` the change stamps (§4.4).
A type with the top bit set (`0x8000`) is critical: an unknown one is refused as "newer version of
Pyxis". Other unknown fields and sections are skipped (and not kept when the index is rewritten). A
higher index version is refused the same way.

Versions 1 (entries without record lengths, no tags) and 2 (the same, then the raw tags table) are
still read; the next commit writes version 3.

Readers return exactly the logical size. Padding inside a page is never returned.

### 4.4 Change stamps (index section `2`, optional)

Two copies of a vault that were changed separately can only be merged if it is known whether a file
that one copy lacks was deleted there or never arrived. So each change has a stamp,
`(writer id, count)`, and the index lists every writer whose changes it includes.

* A **writer** is one opening of the container that changed something. Its id is 16 bytes from
  `OsRng`, picked anew each time and never stored outside the vault: an id kept on the device would
  come back with a restored backup or a cloned phone, and two devices would then give one stamp to
  two different changes.
* **Count** goes up by one with each commit that changes something, from 1. All that a commit changes
  has the same stamp.
* After a commit that failed, a new writer takes over. The failed one may be on the disk all the same
  and get to another device, and this copy must not claim to have seen it. A new writer also takes
  over after a save without this section, so that no stamp is given out twice.
* A copy that lists a writer with last count *n* has **seen** all its changes up to *n*. A stamp that
  a copy has seen but no entry there holds was replaced or deleted.

```text
section format 1 (u8)
writer count (u32) ‖ per writer:  id (16) ‖ baseline (u8: 0 or 1) ‖ last count (u32, at least 1)
entry count (u32)  ‖ per entry, in index order:
    content saved at (i64, seconds since 1970, 0 if unknown)
    content stamp ‖ name stamp ‖ tag count (u8) ‖ one stamp per tag, in the order of the tags table
stamp = writer number (u32, its place in the list above, from 0) ‖ count (u32)
```

The saved time is for people to read: it never decides what a merge keeps. A new thumbnail, growing
and compacting are not changes. A rekey and a complete `recover` copy keep the stamps.

**Without the section.** An older Pyxis drops it when it saves. Pyxis itself leaves it out if the index
would be too large with it (16 MiB, or more index pages than the superblock can list), or if the vault
is full, cannot grow, and has room for the change only without it. A section that is damaged,
does not fit the entries, or has another format number counts as missing too; the vault stays
readable. All entries then get the stamp `(B, 1)`, where `B` is the instance of the first page of the
index they were read from (§4.1), and that one writer is marked as a **baseline**. Two devices that start
from the same commit arrive at the same stamps that way. The instance is random and stands only in the
encrypted superblock, so nobody without the key can make a vault that claims to share this history.

**Merging.** Of two copies `A` and `B`, the version of a file in `A` stays if `B` holds the same
content stamp, or has not seen that stamp. Names and tags follow the same rule; of two names, the one
that was set later stays. A merge adds nothing to the format, only entries and stamps whose ids follow
from what was merged, so that all devices arrive at the same ones:

* If two versions of an entry stay, the one with the greater (saved time, stamp) keeps the entry id. The
  other becomes an entry of its own, with its stamps unchanged and the id
  `"\0alt"` ‖ SHA-256(`pyxis/v1/merge-entry` ‖ entry id ‖ writer id ‖ count (u32))`[0..12]`.
  Its first 4 bytes only tell a reader where to look for such versions. An older Pyxis sees an ordinary file.
* If the two versions are the same content, one stays. Its stamp is a new one: count 1 of the writer
  SHA-256(`pyxis/v1/merge-stamp` ‖ entry id ‖ the joined stamps, sorted)`[0..16]`. If just one of the two
  stamps is from a baseline, which stands for a lost stamp and not for a change, the other one is kept
  instead, and of two such stamps the greater one.
* If the same file was added in both copies (another entry id, but the same name and content), the entry
  with the smallest id stays. Its content stamp is made in the same way, always a new one. A tag that only
  the other entry has moves to this one, with a stamp made from the one it had.
* The merged list of writers has every writer of both copies with the greater last count.

Two vaults are copies of one vault if they have the same key and vault id, or a writer in common: a rekey
keeps the writers. A vault id alone proves nothing, because it is not encrypted. If they are not, files
are only added, never removed. A file that is added gets the id a version of it that was set aside would
have, so that adding it again changes nothing.

**Forgetting.** At most 100,000 writers are kept that no stamp in the index names; beyond that, those
that changed something longest ago are dropped. A file they deleted then looks new if a very old copy
is merged: it can come back, but nothing is lost.

---

## 5. Key derivation summary

| Purpose | Function | Label / Info |
| --- | --- | --- |
| Header KEK (password only) | Argon2id(password, salt) | — |
| Header KEK (password + keyfile 2FA) | HKDF-SHA256(ikm = argon2_kek, salt = SHA-256(keyfile)) | `pyxis/v1/keyfile-kek` |
| Recovery key slot (type 2) | HKDF-SHA256(ikm = recovery_key, salt = slot_salt) | `pyxis/v1/recovery-slot` |
| Recovery key checksum (24-bit) | SHA-256(label ‖ recovery_key)[0..3] | `pyxis/v1/recovery-checksum` |
| Header MAC key | HKDF-SHA256(ikm = master) | `pyxis/v1/header-mac` |
| Container page | HKDF-SHA256(ikm = master, salt = R, info) | `pyxis/v1/container-page` ‖ algorithm id ‖ context |
| AES-256-GCM subkey | HKDF-SHA256(ikm = master, salt = R, info) | `pyxis/v1/entry-subkey/aes-256-gcm` ‖ `02` ‖ entry id |
| Single file (§7) | Argon2id(password, salt) | `pyxis/v1/single-file` |
| Quick unlock (§8) | Hardware Keystore + QUK wrap | `pyxis/v1/quick-unlock` |
| Entry id of a version set aside by a merge (§4.4) | SHA-256, no key | `pyxis/v1/merge-entry` |
| Stamp made by a merge (§4.4) | SHA-256, no key | `pyxis/v1/merge-stamp` |

---

## 6. Writing safely, capacity growth, compaction and rekey

### 6.1 Atomic writes
Writes to standalone files use `.pxtmp` temporary files, fsync, and atomic rename.

`vault.pxc` is written in place, so a writer must notice when another program replaces the file under
it. Every superblock write has a fresh `R` (§4.1), so the two slots' `R`s name one commit. Before each
change, a writer opens `vault.pxc` by its path again and refuses to go on unless both `R`s are the ones
it last read or wrote. It checks again just before and just after it writes the superblock.

### 6.2 Capacity growth and compaction
Live reserved capacity is the authenticated superblock's `page_count`. Growth snaps to a fixed
page-count ladder (starting at 8, with ~25% steps: 8, 10, 12, 16, 20, 24, 32, ...).
Compaction (`pyxis compact`) relocates live pages toward the front, commits a new superblock, and
truncates `vault.pxc` to the bucket boundary.

### 6.3 Master-key rekey
`pyxis rekey` replaces the master key with a new random one and re-encrypts every page:
1. **Prepare.** Write a complete new container to `vault.pxc.rekey` and its header to `vault.pxh.rekey`.
2. **Commit.** Create `vault.rekey-commit`.
3. **Install.** Rename `vault.pxc` to `vault.pxc.old`, `vault.pxc.rekey` to `vault.pxc`; then `vault.pxh` to `vault.pxh.old`, `vault.pxh.rekey` to `vault.pxh`. (Neither step overwrites an existing path, so it cannot replace an existing file unexpectedly).
4. **Clean up.** Delete `*.old` files and the commit marker.

### 6.4 Check and recovery
`pyxis check` verifies the header, superblocks, index, and all referenced pages.
`pyxis recover DEST` copies all authentic entries into a fresh container at `DEST`.

---

## 7. Single files: `pyxis encrypt` / `decrypt` (no vault)

Prefix length: **34 bytes**.
Header magic: `PXSF`, format version `1`.

| offset | size | field |
| --- | --- | --- |
| 0 | 4 | magic `PXSF` (`50 58 53 46`) |
| 4 | 1 | format version = `1` |
| 5 | 1 | algorithm id (1 or 2) |
| 6 | 4 | Argon2id memory in KiB (u32) |
| 10 | 4 | Argon2id iterations (u32) |
| 14 | 4 | Argon2id parallelism / lanes (u32) |
| 18 | 16 | Argon2id salt |

Offset 34 onwards is a chunked stream:
- Stream magic `PXCK` (`50 58 43 4B`)
- Stream algorithm id (1 byte)
- Chunk size (u32 LE, 65536)
- 16 random bytes
- Chunks (each ciphertext + 16-byte tag)

AAD id: `SHA-256("pyxis/v1/single-file" ‖ the 34 prefix bytes)[..16]`.
Headerless legacy fallback is capped at most 256 MiB.

---

## 8. Quick unlock (Android): `quick.gvq` and `quick.gvs` (optional)

### 8.1 `quick.gvq`: the master key, wrapped twice (187 bytes)

Length: 187 bytes. Magic: `PXQU`.

| offset | size | field |
| --- | --- | --- |
| 0 | 4 | magic `PXQU` (`50 58 51 55`) |
| 4 | 1 | quick format version = 1 |
| 5 | 1 | vault algorithm id |
| 6 | 16 | enrollment id |
| 22 | 32 | SHA-256 of `vault.pxh` when quick unlock was enabled |
| 54 | 1 | Keystore key level (1 = TEE, 2 = StrongBox) |
| 55 | 12 | Keystore AES-GCM IV |
| 67 | 48 | Keystore AES-256-GCM wrapped QUK (32 bytes + 16-byte tag) |
| 115 | 24 | XChaCha20-Poly1305 nonce |
| 139 | 48 | XChaCha20-Poly1305(key = QUK, master key) = 32 + 16-byte tag |

AAD: `"pyxis/v1/quick-unlock"` ‖ bytes 0..55.

### 8.2 `quick.gvs`: policy state and counters
Holds HMAC-SHA256-authenticated quick-unlock policy rules, counters, and timestamps (see
[BIOMETRIC.md](BIOMETRIC.md) for the full layout and fail-closed rules).

---

## 9. Versions and compatibility

* Header version `3`, page format `2`, superblock version `1`, index version `3`.
* A newer header, superblock or index version, an unknown flag or an unknown critical extension or
  field is refused with "made by a newer version of Pyxis"; nothing is changed.
* Header magic `PYXH`, superblock `PXSB`, index `PXCI`.
* Temp file suffix: `.pxtmp`.
