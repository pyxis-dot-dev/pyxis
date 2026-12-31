# Metadata-private storage

**Status: Implemented, and the default vault format.** Container storage (`vault.pxh` + `vault.pxc`) is
implemented in `pyxis-core` and used across the CLI, desktop app, and Android app — including
bucketed capacity growth (`grow` / `--auto-grow`), compaction (`compact`), crash-safe master-key
rekey (`rekey`), integrity checking (`check`), and salvage recovery (`recover`). This document
describes the design and the tradeoffs the core actually made. External review is still required
before any production confidence or privacy claims.

A vault made **for a synced folder** (opt-in) has many files that are written once in place of `vault.pxc`
([FORMAT.md](FORMAT.md) §4.5). It hides less; §13 says what is given up and why.

Related reading: [FORMAT.md](FORMAT.md) (on-disk layout),
[THREAT_MODEL.md](THREAT_MODEL.md) §2 (what a listing reveals),
[ROADMAP.md](../ROADMAP.md) (project status and known limitations).

Pyxis only combines well-reviewed crates (`chacha20poly1305`, `aes-gcm`,
`hkdf`, `sha2`, `argon2`, `zeroize`). This design does not invent primitives
and does not call for ORAM or other machinery that would hide disk access
patterns from someone watching the machine while the vault is unlocked.

---

## 1. The problem

If a vault were an ordinary folder of one ciphertext file per entry,
anyone who could browse that folder — a stolen laptop, a USB drive, a
cloud-sync account, a backup — could still see quite a lot without the
password ([THREAT_MODEL.md](THREAT_MODEL.md) §2): how many files there
are, how big each one is, which have a thumbnail, and when the vault
changed.

The header, algorithm id and Argon2 settings are also in the clear, and
the folder is recognisably a Pyxis vault. Hiding *that you use Pyxis* is
out of scope (same as today's threat model).

The container design reduces what a vault listing reveals without giving up
streaming video, crash-safe writes, bounded memory, or "no plaintext temporary files".

---

## 2. Threat model

Three situations, with very different what-we-can-honestly-hide.

### 2.1 One snapshot (the main target)

The attacker has **one** copy of the vault folder. Pyxis is not running
on a machine they control. They do not have the password. This is the
same case [THREAT_MODEL.md](THREAT_MODEL.md) §2 is written for (stolen
disk, one backup, one cloud download).

This is the situation a careful design can improve.

### 2.2 Repeat snapshots

The attacker keeps copies over time: cloud version history, Time Machine,
an earlier USB clone compared with a later one.

They will always be able to see that the vault **changed** (the container
or some files have a new mtime; the total size may have grown). If unused
capacity is not reserved, they can also infer roughly how much was added.
If a container is updated in place, a binary diff of two versions shows
**which pages** changed — so "one file was edited" vs "the vault was
rewritten" is visible unless extra dummy pages are rewritten too (costly;
not proposed for a first version).

We will not claim to hide activity from someone who already has two copies.

### 2.3 Compromised runtime

Malware, another process running as you, or someone who can watch the
unlocked app. Out of scope, same as today: names and sizes are in RAM,
the master key is in RAM, and disk seeks during video playback can reveal
which part of the vault is being read. Hiding that would mean ORAM or
constant dummy I/O, which this project should not take on.

---

## 3. Container architecture

Put entries, the encrypted index, tags, and thumbnails inside one
container file (`vault.pxc`) next to `vault.pxh`. Directory listing then
shows a header, a lock file and a container — not individual file ids.

A container **does not hide the number of files** if its size grows in
proportion to the number of live records. Anyone who can `ls -l` can
divide size by typical record size and get a good estimate. To hide the
*used* count, unused capacity must be **reserved and filled** with real
authenticated ciphertext that is indistinguishable from a used page
without the key.

Fixed-size authenticated **pages** (a simple allocation table, not a
miniature filesystem with directories) are the workable shape:

* Every page is one AEAD region of a fixed size, so a page can be read or
  rewritten without touching the rest of the container.
* A file occupies one or more pages recorded in an encrypted index.
* Free pages are filled with dummy ciphertext of the same length, written
  for real (see §6 on sparse files).
* New files should pick free pages in a way that does not pack every new
  object onto a predictable "next offset" if that is cheap to avoid;
  sequential pages for a single large video are still preferred for
  playback. From *one* snapshot, page order is not visible without the
  key anyway. The allocation policy is mainly about performance and
  about what a repeat-snapshot diff would show.

The encrypted index and thumbnails live **inside** the container, not as
separate files beside it.

Growing the container should happen in coarse steps (a batch of extra
dummy pages at a time). Growth then reveals "capacity went up by a
chunk", not "exactly one 3.1 MiB file was added".

---

## 4. Implementation phases

The storage and locking milestones below were implemented in order. The
pre-allocated container (`vault.pxh` + `vault.pxc`) was the sole vault format then, and is the default now.

### Phase 0 — Single-writer lock (`.pyxis.lock`)

`.pyxis.lock` is an exclusive advisory lock ([FORMAT.md](FORMAT.md)
§1). It is held for the life of an unlocked app session and by
each CLI command that asks for the password, so a second app or CLI receives `Busy`
instead of writing at the same time. `pyxis info` only reads the header
(`read_header`): it never takes the lock and never runs recovery. The Android
TV app only reads, and opens a vault on a USB drive without the lock.
Recovery runs when the lock is taken (`open_exclusive`) or when
`load_header` can take it briefly.

### Phase 1 — Container (`vault.pxh` + `vault.pxc`)

The usual vault kind: `vault.pxh` (header) plus `vault.pxc`
(container). The app starts every new vault with 64 MiB of reserved
capacity, and `pyxis create --pages` can set another size. Writing it can
be cancelled in the app.

Padding and reserved dummy pages live **inside** the container (size
buckets for stored objects, plus filled unused pages so the visible
size is capacity, not the live count).

**What this hides** from a single snapshot:

* The exact live file count, *if* unused pages are reserved and filled.
  The visible number is the **capacity** (how many pages the container
  was grown to), not how many are in use.
* Individual entry ids and per-file timestamps (only the container's
  mtime remains).
* Exact entry lengths (objects round up to a page or an internal size
  bucket).
* Sidecars of every kind, because they live inside the container.

**What it still does not hide:**

* Capacity, and therefore an upper bound on how much is stored.
* Growth of the container when reserved slack runs out.
* That the container's mtime changed.
* Which pages changed, if an attacker diffs two versions (unless a later
  revision rewrites extra dummy pages on purpose; not in the first
  container version).
* Secure erasure after delete or compact (see §9).
* Whole-container rollback to an older copy (see §8).
* Runtime access patterns.
* That the folder is a Pyxis vault (header and lock file remain).
* Anything a compromised runtime can see.

Do not describe the container as "the folder reveals nothing".

Streaming video reads directly from authenticated container pages in memory via
`libmpv`'s `mpv_stream_cb_add_ro` (`pyxis://`), while desktop `ffmpeg` thumbnailing
gets the start of a video through a pipe. Encrypted video, PDF, and image thumbnails
are stored inside the container. Image previews are written into the same per-entry
thumbnail pages the first time they are made, and only when reserved slack already
allows it (the container is not grown just to store a preview).

---

## 5. Parameters (what the core implemented)

The core resolved the tentative numbers conservatively. Extra object-size
buckets (padding a file into 64 KiB / 256 KiB / … rather than whole pages)
were left out rather than implemented as an unsafe or half-specified shortcut.
Reserved-capacity growth uses a fixed page-count ladder with about 25%
steps (each power of two also has the 1.25× and 1.5× sizes).

**Implemented:**

* **Pages:** authenticated fixed-size envelopes. Default page size in code
  is 1 MiB; the minimum accepted is 1 KiB (used by tests). Two superblock
  slots occupy the first two pages of `vault.pxc`. The app also offers
  256 KiB pages (*For many small files*). The page size is in the header,
  so anyone who has the vault can see which kind it is.
* **Capacity:** chosen at create time as `page_count` (minimum 8). The
  header keeps that create-time count (it is in the wrap AAD). Live
  reserved capacity is the authenticated superblock's `page_count`. The
  file is filled up front. Adding a file does not change the visible size
  until reserved slack runs out and the container grows.
* **No extra size buckets.** A file occupies a whole number of pages. Spare
  bytes in the last page are internal zero padding and are never returned
  as file data. From one snapshot the attacker sees capacity, not the
  logical length.
* **Growth and compaction:** Growth is implemented in fixed page-count buckets (8, 10, 12, 16, …,
  131,072, 163,840, 196,608, …, 1,048,576). New space is filled with the
  same dummy ciphertext as create. The file is extended first; a
  copy-on-write superblock commit then publishes the new count. A write
  that would not fit is refused until the container is grown to the
  smallest bucket that covers it. The default is to ask first (the app
  prompts; the CLI fails unless `--auto-grow` is passed). The file size
  and mtime change, which is visible without a password and reveals that
  capacity went up by a step on the ladder, not the exact size of that
  write. A finer ladder hides less than doubling would, and reserves less
  unused space. Compaction (`pyxis compact`, or **Compact** in **Vault Info &
  Maintenance**) relocates live pages toward the front and shrinks `vault.pxc`
  to the smallest bucket that fits.
* **Thumbnails:** stored as their own pages and listed in the encrypted
  index, not as sidecar files and not as one packed vault-wide region.
  Video frames and image previews share that slot. Image previews are
  persisted on first generation when slack remains; they do not trigger
  a grow.
* **Names:** the current name lives in the encrypted index.
* **Change stamps:** for merging copies that were changed separately, the encrypted index records when
  each file's content was saved, and which session made which change (random ids, a new one each time
  the vault is opened; [FORMAT.md](FORMAT.md) §4.4). None of it is visible without the password.
  Someone who has the password can tell when files were saved, and which were changed in the same
  session. They cannot tell which device it was. The index gets longer by about 21 bytes per session
  and 25 per file, which shows from outside only if the vault has to grow for it.

**Not implemented (deliberately omitted or deferred):** internal multi-bucket padding
(64 KiB / 256 KiB / … within a page), a create-time UI hint separate from reserved
size, and rewriting extra dummy pages on each commit to muddy repeat-snapshot diffs.

---

## 6. Disk use, sparse files, and hypothetical overhead

Reserved capacity costs **real** disk. A sparse file (`lseek` then write
at a high offset, or `fallocate` without writing) is not good enough:
`ls -l` may show the logical size while `du` or `SEEK_HOLE` reveals which
pages were never written. Some file systems also punch holes in runs of
zero bytes. Dummy pages must be written as AEAD ciphertext (which does
not look like zeros on disk, even if the dummy plaintext is zeros).

After a correct fill, logical size and allocated size should match. An
acceptance test should compare them (see §12).

The figures below are **hypothetical illustrations derived from the
rules above, not measurements and not benchmarks**. Real overhead depends
on the mix of files, names, and how full the last bucket or page is.

*Internal-bucket illustration (made-up mix, if objects were padded
without a container).* 50 tiny files of about 20 KiB, 140
JPEGs of about 2.5 MiB, 10 videos of about 180 MiB:

* Tiny files each occupy the 64 KiB bucket: 50 × 64 KiB ≈ 3.2 MiB
  instead of about 1 MiB.
* JPEGs each occupy the 4 MiB bucket: 140 × 4 MiB = 560 MiB instead of
  about 350 MiB.
* Videos each occupy 192 MiB (the next 64 MiB step): 10 × 192 MiB =
  1 920 MiB instead of about 1 800 MiB.

Stored total about 2.48 GiB versus about 2.15 GiB of original data in
this mix — roughly fifteen percent in padding, plus the usual per-chunk
authentication tags (16 bytes per 64 KiB).

*Container example (same mix, 1 MiB pages, derived).* Each file rounds up
to a whole number of pages: 50 × 1 MiB + 140 × 3 MiB + 10 × 180 MiB =
2 270 MiB of used pages. Add 256 reserved dummy pages (256 MiB) as slack.
The container is about 2.5 GiB. A listing does not show "200 files"; it
shows one file whose size reveals "about 2 526 pages of capacity".
Without those dummy pages, adding the 201st file would grow the
container by roughly that file's rounded size, and a repeat snapshot
would see it.

---

## 7. Crypto, nonces, and review

Use the same algorithms and the same crates as today. New HKDF info
strings should start with `pyxis/` and name a single purpose
([FORMAT.md](FORMAT.md) §5).

Nonce uniqueness, especially on **rewrites and crash retries**:

* Today's safe pattern is "a fresh random salt or per-write `R`, so this
  key encrypts exactly one message" (page keys, tags, thumbnails,
  header wraps) or "a per-file `R` plus a chunk counter, and the file is
  never rewritten in place" (entries). AES-256-GCM never uses a random
  12-byte nonce for file data; it derives a per-file key and counts
  inside it ([FORMAT.md](FORMAT.md) §5, §7).
* A container page *is* rewritten (delete, replace, thumbnail update,
  index update). Each rewrite must use a new `R` or a new HKDF key.
  Include a **generation** counter in the page AAD so an old copy of
  that page cannot be swapped back under a newer generation.
* If a write crashes and is retried, the retry gets a **new** `R` (or
  generation), even if the failed attempt's bytes never became visible
  in the committed superblock. Reusing the nonce with different
  plaintext would be a nonce reuse. Do not "resume" a half-written page
  with the same nonce.

The allocation index / superblock is authenticated and carries a
generation number. Copy-on-write commit:

1. Write new or replacement pages (fresh nonces) and `fsync` them.
2. Write the inactive superblock slot with generation *n* + 1,
   `fsync`.
3. Readers take the highest generation that authenticates.

A crash before step 2 leaves the old generation as truth; unused new
pages become free space. This is the container equivalent of
temp + `fsync` + rename ([FORMAT.md](FORMAT.md) §6.1).

**External review is required** before claiming that counts or sizes are hidden
with production confidence. Until audited, treat this design and its limits
as pre-release.

---

## 8. Crash consistency and rollback

A container uses the two-slot superblock above. Limitations to state
honestly:

* There is still **no external trusted clock or counter**. Rollback is
  not detectable whether an attacker restores the *whole* container (both
  superblock slots and the data pages) or only the **superblock pages**:
  for a one-commit rollback, keeping just **one** previous authentic
  superblock page and writing it back over the newest slot yields an
  exact earlier committed pair (generation *N*−2 and *N*−1, whose pages
  remain pinned until the next commit) that opens clean and writable
  ([THREAT_MODEL.md](THREAT_MODEL.md) §2, "Tampering, deletion and
  rollback"). Generation numbers only choose the newer of two slots
  *inside* one file.
* Names live in the encrypted index inside the container. Rolling back
  the whole container or its superblock pages restores older names too.
  There is no separate counter outside the vault that would detect that.
* Authenticity of each page is detected (tamper, truncate, swap from
  another vault). Deletion of a page or of the whole file is not.

---

## 9. Deletion, compaction, SSDs and backups

Marking a page free and overwriting it with fresh dummy ciphertext is
best-effort hygiene, like today's wipe of import originals. It does
**not** guarantee erasure:

* SSDs remap blocks; TRIM is not a promise.
* Cloud sync, Time Machine and volume snapshots keep old versions of
  the container or of individual files.
* Compaction (rewriting a smaller container) can return spare capacity
  to the user, and should be an explicit later action, not something
  that happens silently on every delete. The old larger file may still
  exist in backups.

* A vault for a synced folder keeps deleted data on purpose, for 30 days or
  until a compaction, for devices that have not synced yet
  ([FORMAT.md](FORMAT.md) §4.5). Then it deletes the files. That is no
  guarantee either, for the reasons above.

Do not advertise "secure delete" for metadata-private vaults.

---

## 10. Recovery

A damaged container can be checked (`pyxis check`) and recovered into a new container (`pyxis recover`):

1. Create a **new** container vault in the destination folder (built under a temporary name, renamed upon completion).
2. Read authenticated entries from the source: decrypt in memory, re-encrypt into the new container layout. No plaintext temporary files.
3. Carry tags and authentic thumbnails across.
4. Plaintext never touches disk.

---

## 11. Streaming, memory and Android

The playback stack should keep today's contract:

* `libmpv` streaming (`mpv_stream_cb_add_ro` / `pyxis://`) decrypts only
  the requested authenticated chunks (≤ 256 KiB per read) straight into
  memory; desktop `ffmpeg` thumbnailing gets the start of a video
  through a pipe.
* Bounded memory: do not load a whole video or a whole container into
  RAM in order to pad it or to seek.
* No plaintext temporary files for import, thumbnails, playback, PDF
  viewing, or in-vault archive operations.
* Android uses the exact same `mpv_stream_cb_add_ro` `pyxis://` stream
  callback in `pyxis-ffi` and direct FFI byte retrieval for images and
  rendered PDF pages. A container is an implementation detail of "open
  entry id, serve these plaintext bytes". Codec support stays a platform
  matter ([ROADMAP.md](../ROADMAP.md) known limitations).
* Quick unlock (opt-in, Android only): if the user switches it on,
  Pyxis writes `quick.gvq` and `quick.gvs` to the app's private storage
  (`<app data>/quick/<vault id>/`), never into the vault folder (see
  [FORMAT.md](FORMAT.md) and [THREAT_MODEL.md](THREAT_MODEL.md)).
  Those files are **observable metadata** to someone who can read the
  app's private storage — their presence shows that quick unlock was
  enrolled on this device. They do not contain entry
  counts, file names, types or sizes, and this design does not claim
  that they hide or leak that information. They are not written unless
  quick unlock is enabled.

Page-granularity storage must still answer a Range request by walking
that file's page list and decrypting only the overlapping chunks.

---

## 12. Acceptance tests and failure injection

**Phase 0 (locking).** While one session holds the lock, a second process
cannot unlock or mutate (it sees `Busy`). The lock is released on Lock,
vault switch and process exit. Existing rekey crash-recovery tests still
pass. `pyxis info` remains usable because it never takes the lock.

**Phase 1 (container storage, implemented and tested).** Covered for
both algorithms, with small page sizes and page counts: create/open and
wrong password; add/read/export/range returning the exact logical length
and no padding; encrypted-index confidentiality (names, types and the
live count are not in plaintext; no sidecar that exposes the count);
physical reserved-file construction (`st_blocks` shows the file is not
sparse); tamper, truncation, page swapping, and replay into a reused
slot where detection is promised; interrupted writes (failure injection
before the superblock flip) that keep the old contents and do not reuse
AEAD `R` values; a full container that preserves existing entries;
locking (exclusive session lock, busy, wrong-lock refused); create
refuses to overwrite an existing vault. One superblock slot failing
authentication opens the other as **Degraded**, not as a silent clean
current state. Replacing the whole container with an older copy is
**not** detected (documented negative test).

Growth and compaction are tested across the core, CLI (`cli_container.rs`),
and service (`crates/pyxis-service/src/contain.rs`) layers (grow and reopen, crash between extend and
commit, truncated or extended files, growth plans when auto-grow is off,
auto-grow on add when enabled, shrinking and compaction, and refusal when
degraded).

---

## 13. Tradeoffs

* **Disk vs privacy.** Reserved pages and size buckets use extra space.
  That is the price of not leaking exact lengths and used counts.
* **Sync.** A folder of separate files uploads and versions per file. A
  large container tends to resync a much bigger object: for a `vault.pxc` of
  1 GiB, a sync app uploads 12 to 23 MiB for one small change if it sends only
  the changed blocks of 4 MiB, and 1 GiB if it sends whole files (measured).
  So there is an opt-in layout for synced folders with files that are written
  once. The same small change uploads 1 MiB there. The price is privacy:
  * Saves can be counted and dated, and each shows its size as 1, 2, 4, 8 or
    16 MiB or a sum of those (4 to 64 MiB in a vault that was made for more
    than 1 TiB, which its header shows). One snapshot is enough for that; for `vault.pxc`
    it takes repeat snapshots (§2.2), which a sync service has anyway.
  * How much is in use stays hidden if the vault is padded, which is the
    default: the size of the folder follows the same ladder as in §5. The
    padding is in packs of its own, of at most 1/32 of the vault, so that it
    can be taken away in parts when real data comes in.
  * Deletions show. When old packs are deleted after 30 days, the folder
    shrinks by their size, and new padding is only added when the vault
    outgrows its step or is compacted. Making up for each deletion would
    upload as much as was deleted, and that is what this layout is there to
    avoid.
* **Complexity & compatibility.** A container requires crash-safe allocation
  plus internal padding, and old readers must refuse unknown format versions
  rather than guess. The container layout is the default across the CLI,
  desktop app, and Android, and the only one on pyxisOS.

---

## 14. Choices (resolved in the core vs still open)

Resolved conservatively by the storage core:

1. **Names** live in the encrypted index. Rename is a change to that
   index, not a rewrite of the file.
2. **Thumbnails** are separate authenticated pages referenced from the
   index, not one packed thumbnail region.
3. **Signalling:** header version 3 (key slots, extensions, header MAC)
   with authenticated `vault_id`, `page_size` and `page_count`. Older
   readers refuse version 3.
4. **Page size** default 1 MiB (1 KiB minimum). Capacity is explicit at
   create (`page_count` in the header) and may grow later in fixed
   buckets (about 25% steps). Growth asks first by default; automatic
   growth is optional. Either way, a grow leaks the new file size
   without a password.
5. **File name / magic:** `vault.pxc`; superblock `PXSB`; index `PXCI`.
6. **Dummy rewrite on commit:** no extra dummy pages are rewritten just
   to muddy diffs.
7. **Empty folders:** stored in the encrypted index as `EntryKind::Folder`
   (wired across core, CLI `mkdir`, and the Flutter app). The index is the
   source of truth — so an index-only folder would vanish if the index were
   lost, same as names of files.

Still open: a later revision that rewrites extra dummy pages on each commit.

---

## 15. What "done" looks like

One exclusive process-held lock for an unlocked session
(and for each CLI command that asks for the password), with `pyxis info` remaining read-only.

The container storage core is in `crates/pyxis-core/src/container.rs`
([FORMAT.md](FORMAT.md)). A reviewer who inspects the vault folder can see
a header, a lock file and `vault.pxc` — not individual file ids, exact sizes,
or sidecar files. On Android, switching on quick unlock also writes `quick.gvq` and
`quick.gvs` to the app's private storage (not the vault folder); those
optional files do not reveal entry counts or names. What a single snapshot still reveals
(algorithm, KDF, reserved capacity, mtime) is documented, as is
change-pattern leakage across snapshots and the fact that whole-container rollback is not detected.

CLI commands create/open/list/add/export/extract/delete, grow, compact,
and full app create/unlock/list/import/export/delete, image/video/PDF viewing,
and in-vault `.zip`/`.7z`/`.rar` archive operations all operate directly on
container pages, with crash-safe master-key rekey and check/recover into a
new container. External review is still required before production confidence.
