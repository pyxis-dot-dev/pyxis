# Pyxis on-disk format

**Summary.** A vault is an ordinary folder. A header file (`vault.pxh`, 175 bytes with one
password) holds a random *master key*, locked with your password in a key slot. The vault's contents live inside one
pre-allocated container file (`vault.pxc`), divided into authenticated fixed-size pages. Unused
pages are filled with real dummy ciphertext so directory listings do not reveal file count or
individual sizes — only the reserved capacity. A vault made for a synced folder has the *pack layout*
instead: many files that are written once, in place of `vault.pxc` (section 4.5).

This document describes every byte, so that a compatible reader can be written without reading the
Rust code.

Status: header version **3**, index version **3** (**4** in the pack layout), as implemented in `crates/pyxis-core` (`vault.rs`, `chunked.rs`,
`cipher.rs`, `store.rs`, `container.rs`, `container/packs.rs`, `tags.rs`, `thumbs.rs`, `kdf.rs`, `single_file.rs`, `quick.rs`).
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
- [10. `vault.pxr`: repair data (optional)](#10-vaultpxr-repair-data-optional)

Conventions: `‖` is concatenation. Integers are **little-endian** unless marked **BE** (big-endian).
"KiB" = 1024 bytes; "MiB" = 1,048,576 bytes. All random bytes come from the operating system's CSPRNG (`OsRng`).

---

## 1. Folder layout

```text
my-vault/
  vault.pxh                 header (version 3; 175 bytes with one password slot, at most 16 KiB)
  vault.pxc                 pre-allocated container file
  vault.pxr                 repair data for both, if it is turned on (section 10)
  .pyxis.lock               advisory lock, empty, not secret; safe to delete when no program has the vault open
```

A vault with the pack layout has the folders `packs/` and `roots/` in place of `vault.pxc` (section 4.5).

On Android, switching on quick unlock (optional) adds, in the app's private storage and NOT in
the vault folder (`<app data>/quick/<vault id as 32 hex>/`):
```text
  quick.gvq                 wrapped master key for quick unlock (187 bytes, section 8)
  quick.gvs                 authenticated policy state and counters (section 8)
```

Temporary files that may appear in the vault folder:
- `vault.pxh.pxtmp` (during password change)
- `<name>.<16 random hex>.pxtmp` (atomic writes; in the pack layout also in `packs/` and `roots/`)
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
* `0x8002` (critical, length `2`): the vault has the pack layout (§4.5). The first byte is the layout, `1`;
  the second one is `1` if used space is hidden, or `0`. Any other value is refused as "newer version of
  Pyxis". The page count in the fixed part has no meaning then, and is 8.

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

**The trash** is a convention for names, and no part of the format: a file or folder that was deleted but can
still be restored has the name `.pyxis-trash/<time>-<id>/<old name>`. `<time>` is when it was deleted, in ms
since 1970 UTC in decimal digits, and `<id>` is 8 lowercase hex digits. Any other name is not in the trash. An
older Pyxis shows a folder.

A TLV type with the top bit set (`0x8000`) is critical: an unknown one is refused as "newer version of
Pyxis". A higher index version is refused the same way. Section type `1` is the tags table, `2` the
change stamps (§4.4). Other unknown sections are skipped, and not kept when the index is rewritten.

The entry fields are optional:

| Type | Value |
| --- | --- |
| `1` | changed: seconds since 1970 UTC (i64) |
| `2` | taken: seconds since 1970-01-01 00:00 on the camera's clock (i64) ‖ how many minutes that clock was ahead of UTC (i16, `-32768` if unknown) |

They are for sorting and for people to read. A value that has another length, is outside the years 1 to
9999, or is more than 18 hours from UTC counts as missing, and so does a field that is not there; the
time a content was saved (§4.4) is then the only one known. A new content gets a new time of change and
keeps the time it was taken. If the index has no room for the dates of a new file, or would lose the
change stamps because of them, the file is saved without.

An unknown entry field that is not critical is about the content. It stays with the entry, also in a copy
of the file, until the content changes. So a new field type must not depend on anything else, such as the
name. Pyxis 0.4 and older drop all of these fields when they save.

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
* If one copy has moved an entry to the trash (§4.3) and has not seen the content stamp that the other copy
  holds, the entry gets its name from outside the trash. The stamp of the name is a new one, made in the same
  way from the two stamps of the name.
* If the same file was added in both copies (another entry id, but the same name and content), the entry
  with the smallest id stays. Its content stamp is made in the same way, always a new one. A tag that only
  the other entry has moves to this one, with a stamp made from the one it had.
* Of the optional fields (§4.3) of two entries with the same content, the earlier time of change stays, and
  the time taken that has an offset from UTC, or else the earlier one. Of two sets of unknown fields the
  longer one stays, or else the greater one.
* The merged list of writers has every writer of both copies with the greater last count.

Two vaults are copies of one vault if they have the same key and vault id, or a writer in common: a rekey
keeps the writers. A vault id alone proves nothing, because it is not encrypted. If they are not, files
are only added, never removed. A file that is added gets the id a version of it that was set aside would
have, so that adding it again changes nothing.

**Forgetting.** At most 100,000 writers are kept that no stamp in the index names; beyond that, those
that changed something longest ago are dropped. A file they deleted then looks new if a very old copy
is merged: it can come back, but nothing is lost.

### 4.5 Pack layout (optional, for synced folders)

A vault with the critical header extension `0x8002` (§3) has no `vault.pxc`. Its pages are in many files
that are written once and never changed again, so a sync app uploads only what is new, and two devices never
change the same file:

```text
my-vault/
  vault.pxh
  packs/<pack id>.pxp       16, 32, 64, 128 or 256 pages
  roots/<root id>.pxr       4096 bytes, one per save
```

Ids are 16 bytes from `OsRng`, new for each attempt to write a file; in file names they are 32 lowercase hex
digits. Files with any other name are ignored. The page size is at most 256 KiB. New vaults have 64 KiB, so a
pack is 1 to 16 MiB, or 256 KiB if they are made for more than 1 TiB: then a pack is 4 to 64 MiB.

**Pack.** A pack is a row of page envelopes (§4.1) without a header. The location of a page is its number in
the pack, from 0, and its instance is the pack id. A page reference `(page, instance)` so names the file as
well. The kinds are the same as in `vault.pxc`. Pages that a save does not need are dummies (kind `0`). A
**padding pack** has only dummies.

**Root.** One page envelope of 4096 bytes, whatever the vault's page size is, with kind `5`, location 0, and
the root id as the instance. Its plaintext, padded with zeros:

```text
"PXRT" ‖ version 1 (u8) ‖ vault id (16) ‖ generation (u64) ‖ saved at (i64, seconds since 1970)
‖ stamp of this save: writer id (16) ‖ count (u32)
‖ index length in bytes (u32) ‖ number of index extents (u32, 1 to 128)
‖ per extent: pack id (16) ‖ first page (u32) ‖ page count (u32)
```

**Index version 4** is the index of a pack vault, and of no other. After the generation it has a list of packs,
and entries refer to pages by the numbers in it:

```text
"PXCI" ‖ version 4 ‖ vault id (16) ‖ generation (u64, must match the root)
‖ padded size (u32, in units of 16 pages; 0 if used space is not hidden)
‖ pack count (u32) ‖ per pack: id (16) ‖ page count (u16) ‖ state (u8) ‖ retired at (i64)
‖ entry count (u32) ‖ entries and sections as in version 3
page list = extent count (u32) ‖ per extent: pack number (u32, from 0) ‖ first page (u16) ‖ page count (u16)
```

* The states: `0` in use, `1` padding, `2` retired. A pack is **retired** if no entry and not the index has a
  page in it any more. Since when is in seconds since 1970 (0 for the other states).
* An entry may have the critical field `0x8001`, content id (16 bytes): its data and thumbnail pages were
  written for that entry id. Without the field, that is the entry's own id. A merge so sets a version aside
  (§4.4) without writing it again.
* The entry of a file may have the critical field `0x8002`, **move counters** (8 bytes): how often its data
  pages (u32) and its thumbnail pages (u32) were replaced by others while the content stamp stayed. Without the
  field, both are 0.
* The change stamps (section `2`, §4.4) are always there. Each save has a stamp of its own, also if it changes
  only a thumbnail, and the list of writers includes it.
* **A new content stamp always means newly written pages**, also where a file has the same content as before
  (one version of a conflict was chosen, or two equal files became one). Another device may have dropped the
  old pages long ago, and it cannot know that somebody still needs them. Two entries use the same page only if
  they have the same content stamp.

**Save.** Everything is new files, each written under a temporary name in the same folder (§1), fsynced, and
renamed: first the packs with the new data and index pages, then `packs/` is fsynced, then the root, then
`roots/`. Whatever fails before the root has its name leaves only files that no root refers to, and the
writer removes those it wrote; after a crash they stay. Before each save the writer checks that `vault.pxh`
still belongs to its key. A pack that an earlier root lists gets no new references: what a save adds is in packs
that no root knows yet.

**Moving pages.** A pack can only be deleted when nothing in it is needed any more, so a save may write pages
again, with the same plaintext, in one of its new packs. That is not a change (§4.4): the content stamp stays,
and the counter of that page list goes up by one. A new thumbnail counts up in the same way. A new content stamp
sets both counters back to 0. Pyxis does this in every save: where the last new pack would be filled with
dummies, it takes what is left in packs of which at most half is needed, if the save gets no larger by it.

**Open.** A root **counts** as soon as its index can be read. It has been **replaced** if the list of writers of
another root that counts includes its stamp. The roots that are left when all replaced ones are taken away are
the **current states** of the vault: one, or several if devices saved without knowing of each other. Of those,
the greatest by (generation, writer id, count) is opened. If no root counts, nothing is opened.

A file whose packs are not there is listed, and reading it fails: its data is still being synced, or lost. Roots
of another size, that cannot be opened with the key, or whose index cannot be read, are reported as a vault that
is not completely synced. If a root or an index has a higher version than the reader knows, the vault is refused
as "newer version of Pyxis".

The current states are merged like conflict copies (§4.4), except that data is not copied: it is in the folder
already. The generation of a new root is one more than the greatest one of the states it is made from. A merge
after which no file is different from the state that is open is not saved. Otherwise two devices that merge at the
same time would answer each other's roots for ever. The next save replaces both states.

If both states hold a version of a file, but on different pages, all devices have to choose alike, whichever of
them merges, and in whichever order. They also must not go back to pages that were given up, because the pack may
be deleted. So the greater pages stay, separately for the data and the thumbnail:

1. pages that were written for the entry the version was made in are greater than those that were written for an
   id that a merge derived from it (§4.4),
2. then those with the greater move counter,
3. then the greater list, compared page by page by (pack id, page number).

A state gives up pages only for greater ones, or together with the version. So merging two states never needs
pages that one of these two has given up. It can need some that a third one has given up; then the two are merged
after that one.

Two states may give a pack different states in their lists. In the merged list, a pack with a live page is in
use, whatever the lists say, and a padding pack stays one unless the other list has it as retired. All others are
retired: since the later time if both lists have one, and since now if one of the two still had the pack in use,
or if the time is still to come.

**Padding.** The second byte of the header extension says if used space is hidden (`1`) or not (`0`). If so, the
vault grows in steps of the ladder in §6.2, in units of 16 pages. The current step is the *padded size*. A save
raises it to the smallest step that holds all packs but the padding and those that were retired more than 30 days
ago. If that is a greater one, padding packs make up the difference. Each has the largest pack size that is at
most 1/32 of the padded size (at least 16 pages). One is deleted when the others reach the padded size without
it, the greatest id first. It is then listed as retired since 30 days before that save, so that a merge can tell
it from one that has not arrived yet. So the total is between the step and one padding pack more. A padding pack
that is missing is no damage.

Only a compaction lowers the padded size: otherwise a vault at the edge of a step would write and delete a fifth
of its size again and again. For the same reason, no padding takes the place of packs that are deleted after
their 30 days. Until the vault grows beyond its step again, or is compacted, its size shows how much was deleted.

**Size.** A reader refuses more than 2^24 pages in all packs together that are not retired, and more page
references than that in all entries. That is 1 TiB with pages of 64 KiB, and 4 TiB with 256 KiB. A writer adds
no data or padding beyond 63/64 of it, so that files can still be deleted.

**Deleting files.** A retired pack may still be needed by a device that has not got the newer state, so it stays
for 30 days. When Pyxis opens the vault to change it, and there is only one current state, no root that cannot be
read, and no file whose data is missing, it deletes

* first the roots that a state had replaced that was saved at least 30 days ago: the greatest such state is taken,
  and its list of writers says which ones. So each state that was a current one in this time can still be opened
  completely;
* then the packs that were retired at least 30 days ago, unless one of the roots that stay has its index there.

If data is missing, the old packs may be the only ones that have it, so they stay.

A save leaves a pack out of the list 60 days after it was retired, if its file is gone. A device that was away
for longer loses nothing: what it has changed is merged as always.

**Compaction** does not wait. It writes the pages of all packs of which at most 75 % are needed into new ones,
lowers the padded size to the smallest step that fits, and retires all other packs since the time 0. After that
root is saved, it deletes the replaced roots and the retired packs. It is refused while there is more than one
current state, or data is missing.

Roots that cannot be read, and packs that no list has, stay. A save writes its root last, so such a pack may belong
to one that is still on its way, or be left from a save that was interrupted. If the first is true, that save may
have moved pages into it that no other pack has any more. So nothing deletes them but a compaction, if the user
chooses that, and only if they came into the folder at least 30 days ago. For that, a reader must not rely on the
modification time alone: a sync app may set the one from the device that wrote the file.

**What a reader refuses** as damaged, besides wrong magic, vault id, or length:

* header: extension `0x8002` twice, a page count other than 8, or a page size above 256 KiB;
* root: version 0; a count of 0; no extents or more than 128; an empty extent, or one that ends after page 256;
  an index over 16 MiB, or a length that does not fit the number of pages; bytes other than 0 after the end; a
  stamp that is not the last one of its writer in the index;
* packs: an id twice; another page count or state than those above; more pages than §4.5 allows; a pack with a
  live page that is not "in use", or one that is without any;
* entries: a pack number that is not in the list; an extent that is empty or ends after its pack; more or fewer
  pages than the size needs; a page used by two entries with different content stamps, or twice by one, or by an
  entry and the index; content id or move counters twice or on a folder; move counters that are both 0; missing
  or unreadable change stamps.

Counts are checked against the bytes that are left before memory is reserved for them.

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
truncates `vault.pxc` to the bucket boundary. For a pack vault, see §4.5.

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

### 7.1 `vaults.pxsf`: the app's locked list of vaults (optional)

Not a part of any vault: the app keeps it next to its `settings.json` if the list of vaults has a
password. It is a file as above, so `pyxis decrypt` opens it. It is written again with the same prefix,
and so the same salt and key, whenever the list changes. Every write has 16 new random bytes in its
stream, from which the nonces come. A new password makes a new salt.

In it is JSON: `version` (= `1`), `lastVault`, `knownVaults`, `pinnedVaults` and `vaultLabels`, as they
are in `settings.json` otherwise, then spaces up to a multiple of 16 KiB. The app reads at most 1 MiB.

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

Quick unlock of the locked list of vaults (§7.1) uses the same file, in `<app data>/quick/list/`. It
wraps the key of `vaults.pxsf` in place of a master key, and the hash at offset 22 is that of the 34
prefix bytes of that file in place of `vault.pxh`.

### 8.2 `quick.gvs`: policy state and counters
Holds HMAC-SHA256-authenticated quick-unlock policy rules, counters, and timestamps (see
[BIOMETRIC.md](BIOMETRIC.md) for the full layout and fail-closed rules).

---

## 9. Versions and compatibility

* Header version `3`, page format `2`, superblock version `1`, index version `3`. In the pack layout: root
  version `1`, index version `4`. Pyxis versions up to 0.2.0 refuse a vault with it, because they do not know
  the critical header extension `0x8002`.
* A newer header, superblock or index version, an unknown flag or an unknown critical extension or
  field is refused with "made by a newer version of Pyxis"; nothing is changed.
* Header magic `PYXH`, superblock `PXSB`, index `PXCI`, root `PXRT`.
* Temp file suffix: `.pxtmp`.
* `vault.pxr` has a version of its own. A reader that does not know it, or has no use for it, ignores the file.

---

## 10. `vault.pxr`: repair data (optional)

With this file, damaged pages of `vault.pxc` can be worked out again, and so can a lost `vault.pxh`. If the
file is there, repair data is turned on. It is made from encrypted pages without any key, and nothing in it is
authenticated: **a reader must authenticate every page that it gets from it**, as any other page (§4.1). Only a
vault with a single file can have it. (The files in `roots/` of the pack layout end in `.pxr` as well, but have
nothing to do with it.)

Here, *page* `i` is byte `i × page_size` and on of `vault.pxc`: pages 0 and 1 are the superblocks.

**Stripes.** Every 768 pages are a group, and the last group can be smaller. A group of `n` pages has
`s = ceil(n / 48)` stripes. Stripe `k` has the pages `k, k + s, k + 2s, …` of the group, at most 48. Each stripe
has 3 parity pages. So up to 3 damaged pages of a stripe can be repaired, and in a full group up to 48 in a row.

**Parity.** A byte is an element of the field with 256 elements and the polynomial `0x11D`. With `d_i` for a byte
of page number `i` of the stripe (from 0), the parity pages have at the same place

- `P0 = sum of d_i`, `P1 = sum of 2^i · d_i`, `P2 = sum of 4^i · d_i` (adding is XOR).

**Blocks.** Pages are checked and repaired in blocks of `page_size / 64` bytes (rounded down), but at least 1024
and at most 16384. The last block of a page also has what is left over. So 3 damaged blocks at each place of a
stripe can be repaired, also if more than 3 of its pages are damaged. The hash of a block is the first 16 bytes
of its SHA-256.

**Layout:**

| Part | Bytes |
| --- | --- |
| Head | 32768, see below |
| For each stripe, in the order of the groups | record, then the 3 parity pages |

| Head | Bytes |
| --- | --- |
| magic `PXRP` | 4 |
| version = `1` | 1 |
| length of the copy of `vault.pxh`, or 0 | 2 |
| 0 | 1 |
| vault id, as in the header (§3) | 16 |
| page size | 4 |
| number of pages in `vault.pxc`, with the superblocks | 4 |
| SHA-256(`"pyxis/repair/head"` ‖ bytes 0–31 ‖ bytes 64–32767) | 32 |
| copy of `vault.pxh`, then zeros | 32704 |

| Record of a stripe with `d` pages | Bytes |
| --- | --- |
| SHA-256(`"pyxis/repair/stripe"` ‖ vault id ‖ number of its first page in the file ‖ `s` ‖ `d` ‖ the rest of the record), numbers with 4 bytes | 32 |
| the first 16 bytes of each page (its `R`, §4.1) | 16 · d |
| the hashes of the blocks of each page, then of each parity page | 16 · blocks · (d + 3) |

A head or a record with a wrong hash is as good as none. A page whose hashes are all zeros was lost already when
the record was written, and can't be repaired.

**Bringing it up to date.** Other programs that change the vault may not know the file, so it can be older than the
vault. That is no problem, because Pyxis can tell a page that was written from a damaged one:

- Every write of a page has a new `R`, so all of its blocks change, and they look random. If the `R` or any block
  is still the same, or a block is one byte again and again, or can't be read, but the page is not as recorded, it
  is **damaged**. It is worked out from the record, and written back only if all its hashes are right.
- If all blocks are new, the page **was written**. The stripe gets new parity and a new record.

For speed, only the `R` of each page is compared, unless all of the vault is to be checked. A page that is damaged
somewhere else is found when it is read: it does not authenticate.

A superblock is repaired only if no page was written since the record. Otherwise the last save would be undone, and
nobody would notice.

**The copy of the header** is deleted from the file (length 0), and that is on the disk, before `vault.pxh` is
replaced or a rekey is committed (§6.3). The new one is copied after that. Otherwise the old password would open the
vault with the copy. The copy is used only if `vault.pxh` is missing or can't be parsed. It is then written back.
