# Pyxis threat model

**Summary.** Pyxis is meant to keep your files private if someone gets a copy of
the vault folder (a stolen laptop or USB drive, a cloud sync account, a backup). Without your password
they should learn very little and be unable to change files without it being noticed. It does **not**
protect you from someone who controls your computer while the vault is open, and it can't detect every
kind of meddling with the folder. It has had **no independent security audit**. Keep backups and
don't rely on it for data you can't afford to lose or expose.

Byte-level details are in [FORMAT.md](FORMAT.md). This document refers to header version **3** and
index version **3** in the container format (`vault.pxh` + `vault.pxc`). What is different for a vault
for a synced folder (index version **4**, `packs/` and `roots/` in place of `vault.pxc`) is in
[its own part](#vaults-for-a-synced-folder-packs-and-roots) of section 2.

Contents: [1. Assets](#1-assets) · [2. Vault folder at rest](#2-attacker-with-the-vault-folder-at-rest-offline) ·
[3. While unlocked](#3-while-the-vault-is-unlocked-runtime) · [4. Out of scope](#4-out-of-scope) ·
[5. Open source and review](#5-open-source-and-review)

## 1. Assets

* File contents, file names, folder paths, tags and previews stored in a vault.
* The password, the optional keyfile and recovery key, and the random 32-byte master key that they
  unlock.
* The integrity of what you see: that a file shown under a name is the file you added under that name.

## 2. Attacker with the vault folder at rest (offline)

This is the main case Pyxis is designed for: the attacker has a copy of the folder, but not your
password, and Pyxis is not running on a machine they control.

### What is protected

* **Contents and previews** of every file: encrypted with XChaCha20-Poly1305 (default) or AES-256-GCM,
  in authenticated pages of one size: 1 MiB, 256 KiB in a vault for many small files, 64 KiB in one for
  a synced folder (256 KiB if it was made for more than 1 TiB).
* **Names, folder paths and tags**: stored only in the encrypted index. File kind (image/video/other)
  is derived from the name, so it's hidden too.
* **Integrity of each file**: each page is bound to its vault, its cipher, its kind, its place and the
  one time it was written. A page that was changed, cut short, moved, swapped for an older one or taken
  from another vault is refused. (Putting *all* of a vault back to an older state is not noticed, see
  [below](#tampering-deletion-and-rollback-honest-limits).)
* **The header**: the Argon2 settings, salt, algorithm id, key slot table and extensions are
  authenticated (per-slot wrap AAD plus a header MAC keyed from the master key); editing them makes
  unlocking fail.

### Password guessing

The only way in without breaking the ciphers is guessing the password. Each guess costs one Argon2id
computation with the parameters in the header. New vaults use **64 MiB, 3 iterations, 1 lane**
by default ("Balanced"; roughly 0.1 to 0.5 s on a desktop). That is in line with common guidance for interactive logins, but
an attacker with GPUs or many machines can still try a large number of guesses: a short or common
password **will** be found. Use a long passphrase (for example several random words). Notes:

* New passwords must have at least 8 characters (`MIN_PASSWORD_CHARS`, the same rule in the core
  library, the CLI and the app, for `create`, `passwd` and single-file `encrypt`). That only stops the
  worst mistakes: 8 characters can still be weak, and only the length is checked. Existing vaults and
  files with shorter passwords still open (the rule is never applied when unlocking).
* **Strength presets**: Low (19 MiB, 2 passes), Balanced (64 MiB, 3), High (256 MiB, 3),
  Paranoid (1 GiB, 4), all 1 lane, chosen at creation (`create --strength`, or the app's "Unlock
  strength") and changeable together with the password (`passwd --strength`, Change password);
  `rekey` keeps them. New settings below 19 MiB or 2 passes are refused (the OWASP minimum for
  Argon2id). **Low** makes each guess about 5 times cheaper than Balanced: use it only with a long
  passphrase. A stronger preset only raises the cost per guess linearly; a longer passphrase raises
  it exponentially. Changing the strength with `passwd` does not help against an attacker who
  already has an old header copy (it still has the old settings and the old password).
* The app's time estimate comes from one real Argon2 run on this computer (on a worker thread, cached
  for the session) and is scaled per preset; slower devices take longer. Paranoid needs 1 GiB of free
  memory on every device that opens the vault, and the app warns when a preset needs more than half
  of this computer's available memory.
* Parameter limits when reading a header (memory ≥ 8 KiB per lane and ≤ 1 GiB, or ≤ 512 MiB on
  Android; iterations ≤ 20; lanes ≤ 16; the file itself ≤ 16 KiB) are checked before Argon2 runs and
  stop a hostile header from exhausting memory, but a header edited up to those limits can still make one unlock
  attempt slow before it fails.

### What leaks (visible without the password)

* **Reserved capacity**: the on-disk size of the container file (`vault.pxc`), and the create-time
  `page_size` and `page_count` in `vault.pxh`. Unused pages are filled with real dummy ciphertext so
  the file count, individual file sizes, names, and tags are hidden.
* **Timestamps**: file-system times of `vault.pxh` (creation, last password change or rekey) and
  `vault.pxc` (last write/mutation). When each file was saved is stored too, but inside the encrypted
  index: only someone with the password can read it (see
  [METADATA-PRIVACY.md](METADATA-PRIVACY.md) §5).
* **Header fields**: header version (3), flags, algorithm id, the number and types of key slots
  (including whether an optional Recovery Key Slot `2` is present), each password slot's Argon2
  parameters and salt, and any extensions (including the 0-byte `require_keyfile` TLV flag `0x8001`
  when Keyfile 2FA is enabled — which reveals *that* a keyfile is required, never which file or its
  contents).
* **Quick unlock** (if enabled on Android): the presence of `quick.gvq` and `quick.gvs` in the app's
  private storage shows that quick unlock was enrolled on this device.

### Optional Keyfile Second Factor (Password + Keyfile 2FA)

Vaults can optionally require a **keyfile** alongside the password (`pyxis create --keyfile`,
`--keyfile` on unlock/maintenance, or the app's Create / Unlock / Settings screens). Pyxis streams
the keyfile through `SHA-256` and mixes it with the Argon2id key via
`HKDF-SHA256(ikm = argon2_kek, salt = SHA256(keyfile), info = "pyxis/v1/keyfile-kek")` before
wrapping or unwrapping the master key, and marks the header with the authenticated critical TLV
extension `0x8001` (`require_keyfile`).

* **What it protects against:** an attacker who guesses, phishes, or keylogs your password alone
  still lacks the 256-bit keyfile entropy (e.g. a file stored on a removable USB stick or separate
  device) and cannot unlock the vault.
* **What it does not protect against:** an attacker who obtains *both* the keyfile (e.g. stored in
  the same folder or cloud drive as the vault) and your password. Never store the keyfile inside or
  alongside the vault folder.
* **Operational risk:** modifying a single byte of the keyfile or losing it permanently locks you
  out of the vault **unless** you also created a Recovery Key. Always keep a separate backup of
  your keyfile.

### Optional Printable Recovery Key (Header v3 Key Slot Type `2`)

Recovery keys are **strictly opt-in and off by default**. A vault without a recovery key has no
Slot `2` in `vault.pxh` and zero added attack surface.

When you choose to generate one (**Settings & Security → Recovery Key** or `pyxis recovery create`),
Pyxis draws 32 fresh OS-random bytes (full 256-bit entropy — immune to brute force), derives a
wrap key via `HKDF-SHA256(ikm = recovery_secret, salt = vault_id || slot_salt, info = "pyxis/v1/recovery-slot")`,
wraps the existing 32-byte master key with the vault's AEAD inside Key Slot Type `2` (covered by the
header MAC), and displays the key **once** in Crockford Base32 with a 24-bit integrity checksum
(`PYXIS-XXXX-...`). Pyxis never stores the recovery key in plaintext.

* **Emergency access:** unlocking with the recovery key bypasses *both* a forgotten password and a
  lost keyfile, and immediately prompts you to set a new password (revoking the used recovery key
  by default unless you explicitly keep it).
* **Revocation (`remove` vs. `rekey`):** removing the recovery key deletes Slot `2` from the
  *current* `vault.pxh`, which blocks use against the current folder. Just like `passwd`, however,
  an attacker who already copied an *older* `vault.pxh` containing Slot `2` plus the leaked printed
  key could still unwrap the old master key. If a printed recovery key is ever lost or exposed, run
  **`rekey`** — `rekey` generates a brand-new master key, re-encrypts every page of `vault.pxc`,
  and automatically strips Slot `2`.
* **Physical security tradeoff (honest limit):** anyone who holds **both** your vault folder and
  your printed recovery key can decrypt the vault without your password or keyfile. Store the
  printed sheet in a genuinely separate physical location (fireproof safe, locked filing cabinet,
  or bank safe deposit box) — never take a photo of it, never save it in cloud notes, and never
  store it next to the vault.

### Tampering, deletion and rollback (honest limits)

Pyxis authenticates every container page. There is **no external rollback protection**, so:

| Attack by someone who can write to the folder | Detected? |
| --- | --- |
| Modify, truncate, extend or corrupt pages of `vault.pxc` | **Yes**, reported as damaged (integrity check fails) |
| Edit the header `vault.pxh` (settings, salt, algorithm, add/remove/swap key slots or extensions) | **Yes**, unlock fails (each slot's wrap authenticates the fixed part and that slot; a MAC keyed from the master key covers the whole header and is checked before the key is used) |
| **Roll back** `vault.pxc` (the whole file or only the superblock pages) to an older copy | **No** (rollback is not detected without external state; replacing either the whole file or only the newest superblock slot with its previous authentic page — just one saved page — restores the prior committed state cleanly) |
| Put back an **old `vault.pxh`** after a password change | **No**, and the **old password unlocks it**: the password only locks the master key and `passwd` changes the lock, not the key, so an old header copy + old password still gets the key and decrypts the container. **Mitigated by `rekey`** (below), for everything in the vault from then on |
| Delete or corrupt quick unlock files | Harmless: quick unlock falls back to requiring the password |

Consequence for password changes: your files are encrypted with the master key, and
the password is only the lock on that key. `passwd` replaces the lock. Someone who learns your old
password can't use it on the *current* header, but if they **also** have a copy of the *old* header
(from a backup, a sync service's history, a stolen laptop image), the old password still opens that
copy and gives them the unchanged master key. So `passwd` alone is enough **only if** nobody has an old
header copy. That old copies of a vault open with their old password is expected; what matters is
that the key inside them still fits the vault.

**`rekey`** (`pyxis rekey`, or **Settings & Security → Replace vault master key (Rekey)** in the app)
gives the vault a new random master key and re-encrypts every page of the container and the index
under it (same password; design and crash safety in [FORMAT.md](FORMAT.md) §6.3). After a rekey, an
old header + old password unwraps only the OLD master key, which opens none of the pages now in the
vault, nor anything added later. What it honestly can't do:

* **Copies made before the rekey stay readable** with the old key: an attacker who already copied the
  folder (an older `vault.pxh` + `vault.pxc`) and knows the old
  password, or has the old master key, can still decrypt those copies. Nothing can take back data
  they already decrypted.
* **Old ciphertext isn't securely erased.** Backups, sync-service version history, snapshots, and
  the disk itself (SSDs and journaling or copy-on-write file systems) may keep the old files.
* It **keeps the current password**. If the current password leaked, run `passwd` first, then
  `rekey`. If the attacker can watch you type (malware), neither helps.
* Rekey refuses a degraded or unreadable container; run `check` / `recover` first. A failed rekey
  leaves the old vault unchanged.
* It's also visible: `vault.pxc` and `vault.pxh` get new timestamps and contents.

So: if an old password leaked together with a copy of the old header, run `rekey` (after `passwd` if
needed) to protect everything from then on, and treat whatever the attacker may already have copied
as exposed.

**Merging another copy.** `pyxis merge` and the app's merge screen read a second copy of the vault,
often one that a sync service delivered:

* A conflict copy is accepted only if its pages open with the key of the vault that is open. Someone
  without the key cannot put files into the vault that way. They *can* offer an old copy again; since
  the vault has seen those changes, merging it brings nothing back (Vault Law 16 in
  [LAWS.md](../LAWS.md)). For a copy without change stamps, which an older Pyxis saved, that is not
  known: files that are missing on one side are kept and listed.
* The other copy is opened read-only, and never changed or deleted. If a file in it cannot be read,
  nothing is merged. If only its last save cannot be read, the one before it is merged, and Pyxis says
  so. A preview that cannot be read is left out.
* A vault with a key of its own needs its own password. The key is used to read that copy and is wiped
  after the merge, when the merge screen closes, at Lock, or when the command ends.
* A vault that someone gives you together with its password can only add files. For a merge to delete
  any, it must have seen a change of your vault, and the random names of those (§4.4 in
  [FORMAT.md](FORMAT.md)) are only in the encrypted part.
* Nothing decrypted is written: files go from one vault to the other through memory.
* A merged vault has all versions both copies had, so a conflict can bring back content that you
  meant to replace. Delete the version you do not want.

### Repair data (`vault.pxr`, off by default)

It is made only from what is in `vault.pxc` and `vault.pxh` anyway, without a key, so it says nothing about the
contents. Pyxis trusts nothing in it (Vault Law 21). What it adds for someone who has the folder:

* **An older state of some pages.** Until it is brought up to date, it is older than the vault: the `R`s and hashes
  in it tell which pages were written since, as an older copy of the folder would. With the parity, up to 3 pages of
  each 48 can be worked out as they were, also deleted ones that were overwritten in `vault.pxc` since. They are
  still encrypted. The app is up to date a few seconds after the last change, or after the next unlock, and the
  command line at the end of each command.
* **A copy of the header.** Pyxis removes the old one before it changes the password. **An older Pyxis doesn't**: it
  does not know the file. Until a newer one opens the vault, the old password still opens it with that copy. That is
  the same as with any old copy of `vault.pxh`, see above.
* **Rewriting it** can't bring anything into the vault. Pages from it that don't authenticate are refused. At
  worst, damage can't be repaired, or a page that nobody can read is replaced by another that nobody can read.

### Vaults for a synced folder (`packs/` and `roots/`)

An opt-in layout ([FORMAT.md](FORMAT.md) §4.5): each save adds files that never change again. The pages and
the keys are the same as in `vault.pxc`, and so is what protects contents, names, tags and integrity. What
someone without the password can see and do is different. This matters because a synced folder is, by
its purpose, one that others can read: the sync service, and whoever gets into the account.

**Also visible, although `vault.pxc` hides it:**

* **When each save was made, and how many there were.** There is one file in `roots/` for each, and its time
  stays. With `vault.pxc`, one copy of the folder shows only the last one. (A sync service sees the
  history of both.)
* **About how large each save was.** A save adds packs of 1, 2, 4, 8 or 16 MiB. A small change is always
  1 MiB: an edited note, a rename, a tag and a deletion look the same. A new photo of 3 MB is 4 MiB, then 1 MiB
  for its preview, and a video of 1 GiB is about 65 packs. So the statement above that the size of single files
  is hidden **does not hold here**: someone who sees that a save added about 700 MiB can conclude that one
  large file, or many at once, went in.
* **If it was made for more than 1 TiB.** `vault.pxh` says so, and all sizes here are then four times as
  large: a small change is 4 MiB.
* **What was read.** A sync app that downloads files on demand tells its service which packs were opened.

**Hidden by the padding** (on by default, off with `--no-padding`): how much of the vault is in use. All
packs together have one of the sizes 1, 1.25, 1.5, 2, 2.5, 3, 4, ... × 8 MiB, plus at most one padding pack.
But whoever has watched the folder from the start can add up the saves, and padding gives itself away to them:
its packs are written together when the vault reaches its next size, and deleted one by one as it fills.
Without padding, the size shows about how much is in use, with what was replaced or deleted in the last 30 days.

**What was deleted shows, too.** When Pyxis deletes packs after their 30 days, the folder gets smaller by as
much. Padding does not make up for it, because that would upload as much as was deleted. The folder then has a
size between two steps until it grows beyond the greater one, or until a compaction (`pyxis compact`, **Clean up
now…**) pads it to the smallest step that fits. That step shows by about how much the vault has shrunk.

**Someone who can write to the folder:**

| Attack | Detected? |
| --- | --- |
| Change, cut short or swap files in `packs/` or `roots/` | **Yes**, as damaged or as not completely synced |
| Delete a pack that is in use | **Yes**: the files in it are listed as missing |
| Delete the newest roots | **No**, if no other device adds them again: the vault opens at an older state, as it was. It is the same kind of rollback as with `vault.pxc` |
| Put back files that were deleted | Harmless: newer roots win. So restoring a backup *over* the folder does nothing either |
| Add files that cannot be read | **Partly**: roots are reported as saves that have not arrived. As long as they are there, nothing is deleted after 30 days, and the vault grows until the user cleans up. After a month, that can delete them as well |
| Keep back packs of a new save, and hope that the old ones are deleted | Pyxis deletes nothing while data is missing |
| Keep files of one device from another | **No**: each device sees the state of what it has |

**Data stays longer.** Nothing is overwritten. The content of deleted and replaced files stays in the folder,
encrypted, for at least 30 days. The next device that unlocks the vault after that deletes it. While something is
still to be merged, is missing or cannot be read, it stays longer. A compaction deletes it at once. A sync service may keep it
longer still. Someone with the password and such a copy can read it.

**Any device can delete for all of them.** Cleaning up deletes files in the synced folder, and the sync app passes
that on. A Pyxis that is wrong about what is needed would so destroy data everywhere. Vault Law 18 in
[LAWS.md](../LAWS.md) is about that. It does not replace a backup.

**A new master key means a new vault.** If an old password leaked together with a copy of `vault.pxh`, copy the
vault into a new one (`pyxis convert <vault> <new-vault> --to synced`, or **With a new master key…** in the app)
and delete the old one. There is no `rekey` in place. It would upload everything again just the same, and the
folder would have files with both keys until all devices are done.

A conflict copy of `vault.pxh`, which is the only file that changes, comes from a password change on two
devices. Both open the vault, each with its own password.

### The container index and generation binding

The logical index (`PXCI`) lives encrypted inside `vault.pxc`, authenticated under the master key
and bound via `vault_id` and the superblock `generation` number (`FORMAT.md` §4.2–§4.3). Every
mutation writes updated index pages with fresh `R` salts and commits the next superblock generation
copy-on-write, so an attacker cannot forge index entries or mix an older index blob with a newer
superblock. As noted above, rollback is not detected without external state — whether an attacker replaces
the **entire** `vault.pxc` with an older genuine copy or restores only the superblock pages
(replacing just the newest superblock slot with its previous authentic page requires keeping only
one page and reverts one commit cleanly, because the prior generation's pages remain pinned until
the next commit).

### Single files (`pyxis encrypt` / `decrypt`)

Current single files (`PXSF`, [FORMAT.md](FORMAT.md) §7) get the same chunked authenticated
encryption as vault entries, with their Argon2 settings and algorithm stored and authenticated, and
the same parameter limits as a vault header. They hide the contents but **not** the size (exact
length plus 16 bytes per 64 KiB chunk) or the fact that it is a Pyxis file; the original file name is
not stored at all. Each file has its own salt, so every file has its own key, and there is no way to
change a single file's password other than decrypting and encrypting it again. `decrypt` also accepts
headerless files ([FORMAT.md](FORMAT.md) §7); that fallback can't be abused to weaken a prefixed
file, because both layouts are authenticated under a password-derived key; a wrong password just
costs one more Argon2 run.

**KDF floor on creation, ceiling on read.** A new single file must pass the same minimum strength as
a new vault (`kdf::acceptable_for_new`: at least 19 MiB / 2 passes, the OWASP minimum for Argon2id),
enforced in the core library so no front end can mint a file whose password is commodity-GPU-cheap
to guess — there is deliberately no bypass, because the settings are locked into the format forever
with no upgrade path. Reading keeps only the hostile-reader *ceiling* checks (memory ≥ 8 KiB per lane
and ≤ 1 GiB, iterations ≤ 20, lanes ≤ 16), so older or weaker files you already have still open.

## 3. While the vault is unlocked (runtime)

When you unlock, the master key and decrypted data exist on your machine. Pyxis reduces this where
it can, but cannot guarantee it:

* **Keys in RAM (`mlock` / `VirtualLock`, dedicated pages):** the 32-byte master key (`VaultKey`)
  lives on a **dedicated, exclusively owned OS page** (`mmap` on Unix, `VirtualAlloc` on Windows —
  `crates/pyxis-mlock`), best-effort locked into physical RAM with `mlock`/`VirtualLock` so the OS
  avoids paging it to swap. A dedicated page (not a heap box) means `munlock`, which always applies
  to whole pages, can never interfere with a neighbouring allocation: dropping one duplicated key
  cannot unlock a still-live sibling. On Drop (Lock or exit), the bytes are zeroized **before**
  unlocking and the zeroed page is handed straight back to the OS, never to an allocator free-list.
  Derived page/chunk keys and AES/GHASH key schedules live in `Zeroizing` buffers and are wiped on
  drop too. **Settings & Security → About Pyxis** shows whether OS memory locking succeeded for the
  current session. **Honest limits:** OS per-process limits (`RLIMIT_MEMLOCK` on Linux,
  working-set quota on Windows) may cause locking to fall back gracefully to unlocked `Zeroizing`
  RAM; `mlock`/`VirtualLock` does **not** protect against OS hibernation images, crash dumps,
  root/debugger memory inspection, or unlocked file/media buffers in Rust/Dart/GPU RAM. Use
  full-disk encryption (including swap) for real protection.
* **The Argon2id workspace (`GuardedSlice`):** the KDF's working memory (19 MiB–1 GiB of blocks,
  which is *key-equivalent* material: with parallelism 1 its final 1 KiB block regenerates the
  derived key outright, no password guessing) is **not** left to the `argon2` crate's plain
  heap `Vec`. Every derivation allocates it on exclusively owned, page-aligned OS pages
  (`pyxis_mlock::GuardedSlice`), zeroed, unlocked and returned to the OS on every exit path
  (`Ok`, `Err`, panic unwind). On Linux/Android the pages are additionally best-effort
  `madvise`d with `MADV_DONTDUMP` (kept out of core dumps/crash reports — no `RLIMIT_MEMLOCK`
  cost) and `MADV_WIPEONFORK` (zeroed in forked children, so `ffmpeg`/thumbnail helper
  processes never inherit KDF state), and locked with `mlock`/`VirtualLock` only when the
  workspace is ≤ 64 MiB so a 256 MiB–1 GiB "High"/"Paranoid" derivation can never exhaust
  `RLIMIT_MEMLOCK` or OOM a small machine. The `argon2` dependency's `"zeroize"` feature is
  enabled, so the crate's internal H0 digest (64 bytes of Blake2b state over the raw password)
  and finalize intermediates are wiped too. **Honest limits:** swap capture of an *unlocked*
  workspace page while the derivation runs, hibernation images, and root/debugger reads remain
  possible exactly as for the master key above; the wipe is guaranteed on drop, the lock is
  best-effort.
* **Passwords & recovery keys across FFI:** `flutter_rust_bridge` delivers user-entered passwords
  and recovery keys from Dart as plain `String`/`Option<String>`;
  `crates/pyxis-ffi/src/api.rs` and `dto.rs` wrap them immediately into `Zeroizing<String>` before
  passing them into `pyxis-service`, which never accepts raw `String` secrets on input or output.
  Raw FFI password request DTOs do not implement `Debug` or `Clone`; ephemeral
  session/confirmation tokens redact `Debug` via `finish_non_exhaustive()`, are stored in
  `Zeroizing<String>`, and are compared in constant time (`subtle::ConstantTimeEq`). **Honest
  limit:** Dart strings live on the Dart VM heap until garbage-collected and cannot be
  deterministically wiped from Dart.
* **Decrypted content in Rust is `Zeroizing` end to end**: container reads (`Container::read` /
  `read_range` / `thumbnail`), full-resolution images served to the UI (up to 100 MiB per file),
  the text editor's loaded note (up to 16 MiB — converted from bytes to `String` in place, with no
  second unwiped copy), the mpv page cache, PDF buffers, and the generated Recovery Key all live in
  `Zeroizing`/wiped-on-drop allocations from the moment they are decrypted until ownership crosses
  the FFI boundary, where they are moved (never cloned) into the bridge's return values.
  **Honest limits:** `flutter_rust_bridge` v2 serializes returned `String`/`Vec<u8>` into its own
  SSE wire buffer without zeroization, and from there the bytes live on the Dart VM heap until
  garbage-collected — those two copies are outside Rust's control (the bridge's generated code
  drops its buffer immediately after the copy; Dart memory is the same limit as the bullet above).
  `MediaBytes` (media replies) prints only its length and MIME type through a hand-written
  `Debug`.
* **Auto-clearing clipboard (30 s):** copying a Recovery Key, a vault's path, or using the
  Text/Markdown editor's **Copy (auto-clears in 30s)** action schedules a 30-second countdown (`SecureClipboardController`)
  and immediately clears the clipboard on vault Lock (only if the clipboard still holds the exact
  text Pyxis copied, so unrelated copies are never overwritten). **Honest limit:** OS clipboard
  history managers (such as Windows Clipboard History, KDE Klipper, or Android clipboard history) or
  other local apps reading the clipboard within the 30-second window can still capture copied text.
* **Names in RAM**: the list of names and sizes is held in Rust (the index catalog, ordinary strings
  not wiped on drop) and in the Flutter UI's Dart state until Lock. The decrypted index buffer is
  wiped, but intermediate copies made while it grew may not be.
* **No plaintext on disk from Pyxis itself**: images and thumbnails are decrypted in memory and
  returned directly from Rust to Flutter over FFI as raw bytes (`get_thumbnail` / `get_image`).
  Thumbnails are kept only in bounded RAM caches (48 MiB in Rust, bounded LRU in Dart whose
  `Uint8List` buffers are zero-filled on eviction and Lock) and dropped on Lock. Videos and audio
  stream directly in memory from `pyxis-core` into `libmpv` (`media_kit`) via `mpv_stream_cb_add_ro`
  (`pyxis://`, ≤ 256 KiB authenticated chunk reads into `Zeroizing` scratch buffers), cutting off
  immediately when `session.closed` is raised on Lock. The only plaintext Pyxis writes is an
  **export you ask for** — written directly under the name you chose (created with O_EXCL, so an
  existing file or symlink is never followed or clobbered), deleted again on any failure, cancel or
  lock, and cleaned up by an RAII guard even on a panic unwind. A `.gvtmp` staging file is used only
  for a **confirmed overwrite** in "Save as" (the OS dialog had you agree to replace a file): the
  replacement is staged with owner-only permissions, fsynced, and atomically renamed over the
  target, so a mid-stream failure never destroys the file you already had. **Honest limit:** a hard
  crash (`SIGKILL`, power loss) mid-export can still leave a partial plaintext file behind — no
  userspace program can prevent that; files finished before the crash are complete. Adding files
  never changes your originals, unless you turn on "Delete originals after import" (see below).
* **Exporting folders and selections** (app "Export" or CLI `export`): the
  decrypted files go into a folder chosen in the system's folder dialog (never a path from the UI).
  Names come from the vault and are treated as hostile (`crates/pyxis-service/src/lib.rs` `safe_file_name_for`
  and `files.rs`, plus `crates/pyxis-cli/src/container_cli.rs`): each part of a name is
  cleaned on its own (separators `/` `\`, `:*?"<>|`, control characters and NUL, bidi overrides and
  other invisible characters, slash look-alikes become `_`; trailing dots/spaces are dropped; Windows
  device names like `CON` or `nul.txt` get a leading `_`; parts are cut to 255 bytes), and an item
  whose name has nothing safe left (`..`, `.`, empty) is skipped and reported, never "fixed" into a
  path. Every folder written into is created fresh by the export (an existing folder of the same name
  becomes "Docs (2)", never reused), and every file is created with create-new (O_EXCL): nothing is
  overwritten and no symlink is followed. A file that fails half-way (Cancel, Lock/auto-lock, a damaged
  entry, a full disk) is deleted at once — including on a panic unwind (`store::UnlinkOnDrop`); files
  finished before stay. At most 100,000 items per export.
  Limits: another program running as you could swap a just-created folder for a symlink before Pyxis
  writes into it (no `openat`-style defence); `Ctrl+C` on the CLI leaves the file being written.
* **File permissions (owner-only by default)**: every file Pyxis creates — generated keyfiles,
  `vault.pxh` and `vault.pxc`, rekey/quick-unlock/config state, and exported or decrypted plaintext
  — is born owner-only (`0o600` on Unix) in the same `open(2)` call that creates it (the
  `store::create_new_file` choke point: no umask window, no open-then-chmod race). Vault folders
  the app creates itself are `0o700`. If you want to share an exported file with another local
  account, relax its permissions yourself. **Honest limits:** Unix modes do nothing on FAT32/exFAT
  USB sticks, SMB/network shares, or cloud-sync folders mounted without POSIX modes — there the
  location's own ACLs decide; Windows applies NTFS ACL inheritance from the parent folder instead
  of a POSIX mode; and an attacker who is *already you* (malware in your session) reads everything
  anyway.
* **Flutter & `libmpv` memory**: Flutter's image/GPU texture cache and `libmpv` decoder buffers
  hold decoded pixels and video frames in RAM/VRAM while open. Pyxis evicts and clears Flutter's
  `ImageCache`, zero-fills its Dart byte LRU caches, and disposes `media_kit` players on close and
  Lock so memory can be freed, but cannot wipe GPU or third-party decoder allocations.
* **HEIC and AVIF pictures on Android**: Pyxis has no decoder for these, so Android's own `ImageDecoder`
  decodes them inside the app's process, in native code (HEVC and AV1) that Pyxis neither ships nor
  updates. An old phone without security updates can have known holes there. This happens as soon as a
  folder with such a picture is opened, because its preview is made the same way. Pyxis reads the size of
  the picture first and refuses more than 134 megapixels. Nothing is written to a file for it.
* **`ffmpeg` for previews of videos** (on a computer, if it is installed): it gets the start of the video
  through a pipe and gives small raw pictures back through another. So the decrypted video is in no file,
  and nothing about it is on the command line. It may open pipes only (`-protocol_whitelist pipe`), and it
  is killed on Lock and after 20 seconds. Up to version 0.4.0 it got the video from a server inside Pyxis
  that only the same computer could reach. There is no such server any more, also not for playing.
* **HEIC pictures on a computer**: the `ffmpeg` of the system decodes them, started with the same pipe-only
  restrictions as for videos (`-protocol_whitelist pipe`, killed on Lock and after 30 seconds). Pyxis itself
  takes the container apart in pure Rust without `unsafe` and sends only the HEVC tile data, so `ffmpeg` never
  sees the file's EXIF metadata and doesn't parse the container format.
* **Auto-lock & lock route cleanup** (app): after 15 minutes without mouse, keyboard or touch input
  (choose off/1/5/15/30 in Settings), with a 30-second warning (`AutoLockController` in Flutter). It does
  everything Lock does, including stopping a video or slideshow and popping all pushed Flutter
  routes/dialogs (`NavigatorState.popUntil((r) => r.isFirst)`) so viewers, settings, and open
  dialogs cannot remain visible over the lock screen. A playing video or slideshow does **not** keep
  the vault open unless you turn that on (on a TV it does unless you turn it off, see
  [Android TV](#android-tv-a-vault-on-a-server)); imports and rekeys do (they'd otherwise be cut off).
  Archive and disc-image extractions hold the lock off without counting as activity: if the idle
  time runs out while one runs, the extraction finishes and the vault then locks at once (input in
  the meantime does not cancel that), so a password is needed again. "Lock
  when the window is minimized or hidden" is off by default. Limits: auto-lock is an in-app timer,
  so it only runs while the app runs (a suspended computer locks on the first tick after it wakes,
  not while asleep), and it can't help if someone uses the computer while you're still at it.
* **Drag and drop** (app): OS-dropped paths are handed to Rust (`on_drag_drop`), which keeps them in
  a single-use slot for at most two minutes and only imports them when `import_dropped` is called
  (with only the target folder inside the vault). Drops are refused while locked. Symbolic links are
  skipped, as with "Add folder".
* **File manager** (app): the Flutter UI sends Rust only entry ids and vault names (validated again
  in Rust via `clean_entry_path`, which rejects traversal, backslashes, control chars, and Unicode
  BiDi/invisible chars; no command takes an arbitrary disk path). Lock forgets the selection and
  single-step "Undo". Copies have no progress or cancel (import, export, archive operations, and
  rekey do); if the session ends anyway (quitting), the original is untouched.
* **Passwords typed into the app** go to Rust over FFI and the text controllers are cleared right
  after (also when a dialog is cancelled). Dart can't wipe its own immutable `String` copies; Rust
  wipes its copies (`Zeroizing`).
* **On-screen keyboards** are asked not to learn from what is typed, in every text field, and not to
  suggest or correct anything in password and recovery key fields. It is a request: a keyboard app
  sees every key, and a bad one can ignore it.
* **Damaged or hostile files** are parsed defensively: lengths are checked, images are size- and
  dimension-capped before decoding, SVG and other active formats are not rendered, and decrypted names
  are shown as text only.
* **No media file can make the player go online**: libmpv and FFmpeg know a file by its first bytes,
  not by its name, and open what a playlist names, also on the internet. A crafted `holiday.mp4` could
  so report when and from where it is watched. Two locks prevent it. Rust refuses a video or audio file
  whose first line is text (`not-media`, `crates/pyxis-service/src/playlist.rs`), before any of its bytes
  reach the player or the desktop `ffmpeg` thumbnail helper: every playlist format they know is text,
  and no video is. And `libmpv` runs with `access-references=no`, so it opens nothing but the file
  itself (`load-unsafe-playlists=no` alone does not stop web links). The Android phone app has no
  `INTERNET` permission and pyxisOS has no network, so neither depends on these locks.
* **Hardened `.avi` video playback**: `.avi` entries stream strictly in memory via `mpv_stream_cb_add_ro`
  (`pyxis://`) like other videos, with extra container hardening because legacy RIFF/AVI demuxers and
  FFmpeg probing have a larger attack surface. Before any bytes reach `libmpv` or the desktop `ffmpeg`
  thumbnail helper, Rust's pure-Rust (`unsafe`-forbidden) validator (`crates/pyxis-service/src/avi.rs`)
  reads at most the first 16 KiB and verifies a well-formed `RIFF`/`AVI ` header, bounded `LIST hdrl`
  and `avih` chunk, and sane stream count (1–32) and dimensions (≤ 16,384 × 16,384), rejecting spoofed
  or polyglot files (`invalid-avi`) up front. FFmpeg inside `libmpv` may open nothing itself
  (`protocol_whitelist=none`; videos come from the in-memory `pyxis://` stream callback, which is
  `libmpv`'s own), `load-unsafe-playlists=no`, `access-references=no`, `sub-auto=no`,
  `audio-file-auto=no`, bounded
  in-memory demuxer buffers (32 MiB forward / 16 MiB back), and explicit demuxer pinning
  (`demuxer-lavf-format=avi` in `libmpv` and `-f avi` in `ffmpeg`) so `.avi` streams cannot trigger
  playlist or arbitrary format probing. **Honest limit:** codecs inside a valid `.avi` container
  (MPEG-4 ASP, DivX, Xvid, MJPEG, H.264, etc.) are still decoded in-process by native `libmpv`/FFmpeg
  decoders, which remain part of the runtime trust boundary (§4).
* **Automatic video thumbnails**: on writable local vaults, missing video previews are generated
  automatically one at a time (`MAX_CONCURRENT = 1`, paused during foreground playback, cancelled on
  Lock/Rekey) and batched into container writes via `pending_image_thumbs`. Every video passes
  `validate_video_container` (playlist/text rejection, AVI RIFF validation, scrambled VOB rejection)
  before any decoder sees it: desktop uses the pipe-only `ffmpeg` helper; Android uses
  `MediaMetadataRetriever` backed by an in-memory JNI `MediaDataSource` (`<= 256 KiB` reads, zero
  temp files, wiped buffers); and pyxisOS, desktop without `ffmpeg`, and unsupported Android formats
  fall back to a dedicated headless `libmpv` instance over `pyxis://` with the same hardening
  options (`protocol_whitelist=none`, `access-references=no`, `cache-on-disk=no`,
  `gpu-shader-cache=no`, `ao=null`, `aid=no`, `sid=no`, `hwdec=no`, `demuxer-max-bytes=16MiB`,
  10 s timeout). Read-only, Android TV, and untouched remote vaults never auto-generate previews.
  **Honest limit:** scrolling past or importing an untrusted video on a writable local vault invokes
  the video decoder automatically rather than waiting for explicit playback; native decoders remain
  part of the runtime trust boundary (§4).
* **In-vault archives (`.zip`, `.7z`, `.rar`)**: archives are inspected, created, and extracted
  entirely in pure Rust (`unsafe_code = "forbid"`, `crates/pyxis-service/src/archive/`) directly
  against encrypted `vault.pxc` pages via a seekable 64 KiB `Zeroizing` stream reader (`VaultEntryReader`).
  Extracted members stream straight into new vault entries (`VaultEntryWriter` over
  `Container::stream_begin`/`stream_write`/`stream_finish`): each page is sealed as it fills, the
  unsealed tail of the current page stays in `Zeroizing` RAM, and the entry becomes visible only in
  the single copy-on-write commit after the member (and, for RAR, its checksum) is complete; a
  "Replace" conflict swaps the old file in that same commit. Until then the member's pages are saved
  as free in every superblock, so cancel, error, Lock, or a crash leaves them as unreferenced page
  ciphertext and the old file untouched. Archives being created still stage their output: up to
  32 MiB in `Zeroizing` RAM, beyond that in app-private temporary pages encrypted with
  XChaCha20-Poly1305 under a fresh per-operation random 256-bit in-RAM key (`ArchiveScratch`),
  unlinked and wiped immediately on finish, cancel, error, or Lock — **zero plaintext ever touches
  disk**. Password-protected archives created by Pyxis use
  WinZip **AES-256** for `.zip` (legacy ZipCrypto creation is never used; legacy ZipCrypto is read-only
  for existing archives), **LZMA2 + AES-256 with encrypted headers** for `.7z`, and **RAR5 + AES-256
  with encrypted headers** for `.rar`. Extraction enforces strict zip-slip/traversal rejection, skips
  symlinks and special nodes, disables RAR3 arbitrary VM programs, caps entry count (10,000), nesting
  depth (32), decoder dictionary RAM (RAR5: 64 MiB Android / 256 MiB desktop; 7z: up to 256 MiB
  single-threaded, bounded by available RAM via `/proc/meminfo`), member/total decompressed
  bytes (16/32 GiB Android, 64/128 GiB desktop), and expansion ratio (100× past 16 MiB), and stops
  immediately on Cancel or Lock.
  **Honest limits:** (1) standard `.zip` files do not encrypt entry filenames in their central
  directory — filenames stay encrypted inside `vault.pxc`, but if you export a `.zip` out of the
  vault, its entry list is readable without the archive password (use `.7z` or `.rar` when exported
  filename secrecy matters); (2) archive parsers (`zip`, `sevenz-rust2`, `rars`) are third-party
  pure-Rust crates that run in-process (wrapped in `catch_unwind` and resource limits, but not
  OS-sandboxed); (3) while Pyxis holds archive passwords in `Zeroizing<String>` and passes borrowed
  slices wherever the upstream API allows (`zip`, `rars` read/extract), `rars` (`Builder::password`
  on RAR5 creation) and `sevenz-rust2` (`Password` on 7z inspect/extract/create) take owned `Vec<u8>`
  buffers without zeroize-on-drop or buffer-retrieval APIs, so a transient heap copy of an archive
  password (not the vault master key) can remain unwiped inside those crates until the allocator
  reuses the memory (on pyxisOS, panic lock `SIGKILL`s the UI process and `init_on_free=1` zeroes
  all pages).
* **In-vault PDF viewing (`.pdf`)**: PDFs are decrypted, parsed, rasterized, and searched entirely
  in pure Rust (`#![forbid(unsafe_code)]`, `crates/pyxis-service/src/pdf.rs` backed by `hayro` —
  zero C/C++ PDFium/JBIG2/JPEG2000 parsers). Raw decrypted PDF bytes never touch disk and never
  cross FFI into Dart: they live exclusively in a `Zeroizing<Vec<u8>>` inside the active unlocked
  `Session` (at most one open PDF at a time) and are dropped and zeroized immediately on viewer
  close, opening another PDF, or Lock. A PDF that is still being decrypted counts as well: opening
  another one waits until it is gone, and viewer close or Lock stops it after at most 16 MiB. A PDF
  over 64 MiB is also closed before a page or search if less than 128 MiB of RAM is free. Because
  rendering is strictly read-only CPU rasterization, embedded JavaScript (`/JS`, `/OpenAction`, `/AA`), XFA dynamic forms, external links (`/URI`,
  `/Launch`, `/GoToR`, `/SubmitForm`, Windows UNC/SMB paths), and network fetches are completely
  inert. Untrusted PDFs are bounded by `%PDF-` header verification, size caps (512 MiB on
  desktops and Android phones / 64 MiB on Android TV, plus a `2× size + 128 MiB` available-RAM check
  when `/proc/meminfo` is present, and 100 MiB desktop / 64 MiB Android for background cover
  thumbnails), page count cap (5,000), a cap on what one stream may unpack to (256 MiB on computers,
  128 MiB on Android, 64 MiB on 32-bit devices) and on the pixels of a picture (144, 72 and 36
  million), per-page rasterization caps (4,096 px max edge and
  12M px max area), per-page text search extraction cap (256 KiB), and `catch_unwind` panic
  isolation. `hayro-syntax` has no limits on unpacking of its own, so Pyxis builds a patched copy
  (`third_party/hayro-syntax/PYXIS.md`). Covers of PDFs and large pictures are made one at a time.
  Password-protected PDFs (RC4, AES-128, AES-256 R5/R6) are decrypted strictly in
  memory with passwords wrapped in `Zeroizing<String>` in Rust and cleared from Dart controllers
  on submit, cancel, and dispose. Flutter caches at most 8 rendered page bitmaps (24 MiB) in a
  RAM LRU that zero-fills buffers on eviction, close, and Lock, and never writes PDF text to the
  system clipboard; Android `FLAG_SECURE` blocks screenshots and recents thumbnails. Page-1 cover
  thumbnails for unencrypted PDFs are stored encrypted inside `vault.pxc`'s sealed thumbnail pages.
  **Honest limits:** (1) `hayro` runs in-process (pure Rust, memory-safe, wrapped in `catch_unwind`,
  not OS-sandboxed); (2) Flutter/GPU decoded textures cannot be explicitly wiped until evicted or
  process exit; (3) `hayro::render` is synchronous and cannot be preempted mid-page, so `close_pdf`
  and Lock wait up to 250 ms (`PDF_CLOSE_DRAIN_TIMEOUT`) for an in-flight render to finish and
  zeroize its `ActivePdfSession` without stalling the UI thread — if a slow page render exceeds
  250 ms, the decrypted PDF buffer is dropped and zeroized immediately when that render returns
  (before PNG encoding).
* **Disc images (`.iso`) in the vault, read-only**: Pyxis reads ISO 9660 with Joliet and Rock
  Ridge (SUSP, continuation areas, deep-directory relocation) using its own pure-Rust parser
  (`crates/pyxis-disc`, `unsafe_code = "forbid"`, no third-party ISO/UDF crates). It reads 2 KiB
  sectors straight from the encrypted entry through `VaultEntryReader` and never changes the
  `.iso`. An El Torito boot catalog is shown as information only; nothing on a disc is run or
  booted. A member is decrypted into `Zeroizing` RAM only when it is opened, under the same caps as
  the vault's own viewers (pictures 100 MiB, text 16 MiB, PDFs as above, with the PDF bytes staying
  in Rust). Videos on a disc, and the titles of a DVD-Video disc, stream in place through the same
  in-memory `pyxis://` callback as vault videos, addressed as `pyxis://disc/<token>/<item number>`. Audio, archives and nested discs do not open in place: they are
  extracted into the vault first. DVD title tables (`VIDEO_TS/*.IFO`) are parsed by the same crate:
  at most 99 titles, 1,024 cells per title and 32 MiB of tables, and a title can only be built from
  sectors inside its own VOB files. CSS copy protection is detected and reported, never removed.
  Extraction streams each member into a new vault entry through the
  archive extractor's commit path (ciphertext only, same conflict, cancel and Lock behaviour).
  Member names are untrusted: every path goes through `sanitize_member_path` (Vault Law 11), a
  refused name is skipped together with everything under it, and names are never logged or put into
  a media URI. The parser is bounded: at most 200,000 entries on desktop / 50,000 on Android,
  nesting depth 32, 256 MiB / 64 MiB of directory records read, 8 continuation hops per record and
  1,024 extents per file. Files may claim at most 8× the image size plus 64 MiB in total, every
  extent must lie inside the image, and directory loops are detected by sector address. Parsing runs
  under `catch_unwind` and is property-tested against damaged images (Vault Law 14). The open disc
  is addressed by a random 128-bit token, compared in constant time, held on the `Session`, and
  dropped on close, when another disc opens, and on Lock. The disc browser has no export on any
  platform.
  **Honest limits:** (1) the parser runs in-process (memory-safe and bounded, but not
  OS-sandboxed); (2) zisofs-compressed Rock Ridge files are listed but cannot be opened or
  extracted, and UDF-only discs (such as Blu-ray) are refused for now; (3) video on a disc is
  demuxed and decoded in-process by native `libmpv`/FFmpeg, like any vault video (§4); (4) decoded
  picture textures in Flutter cannot be wiped explicitly (see the image viewer), although the
  decrypted bytes are zero-filled when the preview closes.
* **In-vault Text & Markdown editor & full-text search (`crates/pyxis-service/src/text.rs`)**: text
  and Markdown files (capped at **16 MiB**, UTF-8 validated, NUL-byte/binary files refused) are
  decrypted strictly into RAM, rendered offline in Markdown preview with **zero** network image
  fetches and **zero** external URL launches, and saved atomically in place via
  `Container::replace_content` (preserving entry id and tags, writing zero temp files). Full-text
  note search (`search_text_files`) streams candidate text entries in Rust RAM, returns bounded
  line snippets, builds zero on-disk index, and stops when another search comes, when it is closed and
  on Lock. The notes it read stay in a bounded `Zeroizing` cache in RAM for the next search, until
  something in the vault changes or it locks. Dart `TextEditingController`
  state is cleared on close and Lock (subject to Dart GC immutable `String` limits). Unsaved changes
  are kept **in the vault** when it locks: as a new file next to the note, never over it. Lock waits
  for that for at most 3 seconds, and the panic lock of pyxisOS not at all. The message afterwards
  does not name the note.
* **Pure-Rust EXIF/GPS metadata scrubber (`crates/pyxis-service/src/exif.rs`)**: `#![forbid(unsafe_code)]`,
  bounded by the 100 MiB inline image cap. It keeps only what is needed to show the picture and its
  ICC color profile. Everything else goes: EXIF, GPS, XMP, IPTC, comments, thumbnails, data of the
  camera maker, blocks it does not know, and whatever comes after the end of the picture (second
  pictures such as an HDR gain map, the video of a motion photo). A file whose structure it does not
  understand is refused, not called clean. It works strictly in RAM (losslessly for upright JPEG, PNG,
  and WebP; orientation-preserving decode/re-encode for EXIF-rotated JPEGs so pixels stay upright)
  and commits atomically in place via `Container::replace_content`.
* **Dates of files (`crates/pyxis-service/src/taken.rs`)**: on import, Pyxis notes when a file was last
  changed, and for a photo or video when it was taken. Our own bounded parser (safe Rust, Vault Law 14)
  reads that date and its offset from UTC, and nothing else, such as the place. Dates are only in the
  encrypted index, like names. Whoever can open the vault sees them, also those of a photo whose
  metadata was removed later: that removes what is in the photo, not when it was taken from the index.
* **Encrypted duplicate finder (`crates/pyxis-service/src/contain.rs`)**: pre-filters entries by
  byte length (skipping unique sizes and 0-byte entries) and hashes candidate payloads page-by-page
  in O(1) RAM using `HMAC-SHA256` keyed with a fresh random 32-byte per-scan key (`Zeroizing`,
  wiped on return — never persisted, never crosses FFI). Stops on Cancel and when the vault locks.

### Deleting originals after import (best-effort wipe)

Optional and off by default: the app's "Delete originals after import (best-effort wipe)" setting
(Settings & Security → Imports & Container Growth; every import asks first) and the
CLI's `pyxis add … --wipe-originals` (asks first; `--yes` for scripts).
Code: `crates/pyxis-core/src/wipe.rs`, `crates/pyxis-service/src/importer.rs`.

**What it does.**

* *Only files you chose.* The list comes from the native file picker, the folder walk or the
  operating system's drop event, and stays in Rust. With the box ticked the app first only *plans*
  the import and shows a confirmation with the number of files and the warning below (Cancel has the
  focus); the page can only answer "yes, that list" with a one-time token. Waiting lists expire after
  10 minutes and are forgotten on Lock. A file inside the vault's own folder (compared on the real,
  canonical folders) is refused with wiping on, so picking the vault folder by mistake can't destroy it.
* *Copy first, verified.* Each source is read through a SHA-256 hasher while it is encrypted; the
  container data and updated superblock/index are flushed to `vault.pxc`, then decrypted and
  authenticated in full and compared with the name, length and hash that were read. A mismatch
  removes the new entry and keeps the original. The encrypted index is committed before any original
  is touched.
* *Only if the vault still has them.* Before each original goes (on Android: once, just before the other
  app is asked to delete them), `vault.pxc` on the disk must still be the version the files went into. If
  a sync app replaced it meanwhile, the remaining originals are kept. In a vault for a synced folder, the
  files in `packs/` that hold the copy must still be there, and so must the saved state that lists it
  (its root, and the packs with its index).
* *Nothing on Cancel.* Cancel (or Lock) during the import wipes nothing. Cancel during the wipe phase
  stops between two files; a file being wiped is always finished, never left half-overwritten.
* *Per file* (`wipe_file`): `lstat`; refuse symlinks, folders, devices/pipes, files whose size,
  modification time or (Unix) device + inode differ from when the import opened them, and files with
  more than one hard link (overwriting would destroy the data under the other names too). Open for
  writing (a read-only file gets owner-write through the open handle, once); compare the opened file
  with the `lstat` result (device + inode) and stop before writing if they differ; read it once more
  through that same handle and compare its SHA-256 with what went into the vault (any difference: kept,
  untouched); rename to
  `.pyxis-wipe-<random>` in the same folder (done *before* overwriting, so a folder Pyxis may not change
  is noticed before anything is destroyed); overwrite the whole length once with OS random bytes;
  fsync; truncate to 0; fsync; fsync the folder (Unix); delete; fsync the folder. Any failure before the
  overwrite leaves the file as it was (renamed back if needed) and is reported.
* *Folders.* After a folder import, folders that are now empty are removed with `remove_dir` (which
  refuses non-empty folders), deepest first, up to and including the folder you picked, never above it.
* The summary lists N imported, M wiped and K kept, with the reason for each kept file.

**What it does not do (honest limits).**

* On SSDs, journaling or copy-on-write filesystems (btrfs, ZFS, NTFS, ext4 journal), snapshots,
  backups, cloud sync and trash folders can keep copies. For strong protection use full-disk encryption.
  In detail: SSDs and flash remap writes (wear levelling), so the old cells keep the data until the drive
  erases them; copy-on-write file systems (btrfs, ZFS, APFS) write the random bytes elsewhere and old
  blocks live on, often in snapshots; journals may hold copies of data; and backups, sync clients,
  editors' temporary files, thumbnail caches and the trash keep their own copies that Pyxis never sees.
  Pyxis does **not** detect cloud-sync or trash folders.
* One pass is used on purpose: on any modern disk more passes add nothing, and on SSD/CoW storage no
  number of passes helps.
* **Time-of-check / time-of-use.** Rust's standard library has no portable `O_NOFOLLOW`, and the
  workspace forbids `unsafe`, so the "don't follow links" rule is an `lstat` followed by an identity
  check of the opened file (device + inode). Another process running as you can still change the
  file's *contents* between that check and the overwrite (Pyxis would then overwrite and delete its new
  contents), or swap a folder above it between steps; the rename and delete act on a path, not on the
  open handle. Anything running as your user can do worse anyway; this protects against accidents
  and changes made during the import, not against a local attacker.
* The content check happens just before the overwrite; a change made in the moment between that
  check and the overwrite is not noticed (and destroyed). The check costs one more read of each file.
* **Windows**: hard-link counts aren't checked (the standard library has no stable API for them),
  there is no folder fsync, and the identity check is skipped; the file is opened with
  `FILE_FLAG_OPEN_REPARSE_POINT` so a symlink/junction itself is opened, not its target. These paths
  are untested so far.
* The metadata of the deletion (that a file of that size existed and was removed, the random name in
  the folder's journal) is not hidden.

### The trash

"Delete" in the app moves files to the trash of the vault, unless the user turns that off or presses
`Shift+Delete`. A file in the trash is an ordinary encrypted entry under another name, so nothing outside the
vault says what was deleted or when.

* **It is not gone.** Whoever unlocks the vault can open it for at least 30 days, and until the next import or
  deletion after that. Someone who has to delete a file for certain has to empty the trash as well.
* **A deletion for good starts with the date of this device.** With a clock that is years ahead, files leave the
  trash too early. A clock that is behind only keeps them for longer.
* **The trash never deletes a change nobody has seen.** If another device changed the file at the same time, a
  merge takes it out of the trash. A file that was *restored* on one device while another one, which does not know
  that yet, deletes it for good after its 30 days, is deleted.
* Only names that Pyxis writes itself count as trash. An import, an archive or a new name can't put a file there.

### Metadata the app stores

The app keeps one small settings file, `settings.json`, in its config folder
(Linux: `~/.config/dev.pyxis.app/`, Windows: `%APPDATA%\dev.pyxis.app\`, Android: the app's private
storage; Settings & Security → About Pyxis shows the exact path). Mode `0600` on
Unix, written atomically. It holds only:

* the auto-lock choices (minutes, lock-when-hidden, whether playback counts as activity; on a TV
  `lockWhilePlaying` for the last one);
* on a TV, how much of each vault on a server may stay there encrypted (`remoteCacheLimit`);
* whether "Delete originals after import" is on (`wipeAfterImport` on desktop, `deleteAfterImport`
  on Android; both off by default);
* the container growth preference (`containerGrow`: ask or auto);
* the appearance: dark, light or like the system, the palettes, the accent color, density, text size and
  reduced motion;
* whether to remember vaults, and, if so, the start screen's **list of vaults**: the paths of those you
  opened, created or added (`knownVaults`, at most 32), the last one (`lastVault`), which are pinned
  (`pinnedVaults`) and the names you gave them (`vaultLabels`). Never a password, a key, a file name or
  anything else from inside a vault;
* whether locking a vault also locks that list (`lockListWithVault`).

The list tells anyone who can read your user account's files which vaults you have, where they are and
what you call them (they could also find them by their `vault.pxh` files). Take a vault off it, clear
it, or turn "Remember the vaults you open" off to remove it, or give it a password (next section). A
missing, unreadable, oversized or newer-version file is ignored and defaults are used.
View state (open folder, search text, selection, sort order) lives in Flutter memory only and is
cleared on Lock. The **Diagnostics log** (Settings & Security → About Pyxis → Open Diagnostics log)
is an in-memory main-thread lag and lifecycle probe (`crates/pyxis-service/src/watchdog.rs`); it is
never persisted to disk and never holds vault file names, paths, tags, or passwords
([USER_GUIDE.md](USER_GUIDE.md#pyxis-feels-slow)).

What else Android and Android TV keep outside a vault (quick unlock files, what was downloaded from a
server, saved servers) is in the parts on [quick unlock](#quick-unlock-with-biometrics-android-off-by-default),
[Android](#android-experimental) and [Android TV](#android-tv-a-vault-on-a-server).

### A password for the list of vaults (off by default)

**Settings & Security → Auto-lock & Privacy** can give the list a password of its own. The list then is not in
`settings.json` but in `vaults.pxsf` next to it, a password-protected file as `pyxis encrypt` makes
them ([FORMAT.md](FORMAT.md) §7, Argon2id "Balanced"), filled up to a multiple of 16 KiB. Until the
password is typed, Pyxis shows no name, no place and no number of vaults, and what is opened meanwhile
is not remembered. The list is locked at every start, after the auto-lock time, on Android whenever
the app leaves the screen, and, if you want that, together with a vault.

**What it is for:** somebody who picks up the unlocked computer or phone, or who gets a copy of the
app's settings, does not learn from Pyxis which vaults there are.

**What it does not do:**

* It protects no vault. Each has its own password, and can be opened without the list.
* It hides no vault from somebody who searches the disk: a vault is a folder with a `vault.pxh` in it.
  On Android, vaults inside Pyxis are in `<app data>/vaults/<name>`, with the name you gave them, and a
  vault on a server leaves a folder with its name and address in `<app data>/remote/`. Other apps can't
  read those folders, but root or a forensic copy of the phone can. The same goes for the vault ids in
  `<app data>/quick/`, if quick unlock is on.
* That there is a locked list can be seen (the file is there), and about how long it is, in steps of
  16 KiB, which only very many long paths fill.
* When the password is set, the old `settings.json` is replaced, not wiped. On flash storage and
  file systems with snapshots, the old list may survive in blocks that are free now.
* While it is open, the list is in memory as normal text, also in the user interface's, which can't be
  wiped surely. A vault that is open or picked shows its own path, whether the list is locked or not.
* There is no limit on wrong passwords, only the cost of Argon2id for each. Somebody with a copy of the
  file can guess for as long as they like. Use a good password, and not that of a vault: a weak one that
  is guessed here would then open the vault too.
* A forgotten password can't be recovered. "Forgot it?" makes a new, empty list, without the old
  password: it deletes the list, but no vault. So somebody at the unlocked device can also do that.
* On Android, a fingerprint can open the list, if you switch that on. It works as for a vault (next
  section), with the "balanced" rules, and is switched off when the list's password changes.

pyxisOS keeps no list (`LAW-03.6`), and the Android TV app has no such password for its servers yet.

### Deleting a vault from the start screen

"Delete vault…" on computers and phones deletes a vault without its password, after the name of its
folder was typed. Whoever can use your account can do the same with a file manager, so this opens
nothing new, but keep a backup. It deletes Pyxis's own files only (the header first, without which
nobody can read the rest), follows no links, and leaves other files where they are. It is a plain
delete, not a secure one: on flash storage the encrypted data may survive, and with it the old header,
which the password still opens. A sync app carries the deletion to your other devices. It is refused
for vaults that can only be viewed, on Android TV and on pyxisOS (Vault Law 20).

### Quick unlock with biometrics (Android, off by default)

With quick unlock switched on (Settings, password required), a fingerprint can open the vault
instead of the password, within rules the user picks (details and the full analysis:
[BIOMETRIC.md](BIOMETRIC.md)). It adds a **second way to the master key** that doesn't go through
the password and Argon2:

* `quick.gvq` (in the app's private storage, `<app data>/quick/<vault id>/`, never in the vault
  folder) holds the master key wrapped by a random key, which is wrapped
  by an Android Keystore AES-256-GCM key (TEE or StrongBox, non-exportable, one strong-biometric
  match per use, unusable while the phone is locked, destroyed when fingerprints are added or the
  screen lock is removed). No device-PIN fallback. The file is useless off this phone.
  The presence of `quick.gvq` and `quick.gvs` is visible to whoever can list the app's private
  storage (only if the user switched quick unlock on). Files left in a vault folder by older
  builds are deleted with their Keystore key, and quick unlock has to be switched on again. Those files do not encode how many entries the vault
  holds or what they are named.
* Rules decided in Rust and failing closed: the password is needed again after a chosen time
  (1 hour to 7 days), a chosen idle time, a number of quick unlocks, failed fingerprints, Android's
  lockout, every phone restart, optionally every app restart, a password change or rekey (the file
  is bound to the header's hash), and "Lock and require password". Clock changes don't extend
  anything (monotonic boot clock and wall clock, the larger elapsed time wins).
* The counters live in `quick.gvs`, authenticated with a separate Keystore HMAC key; a failed check
  switches quick unlock off. It is kept in app-private storage, so other apps (even with access to
  shared storage, where a sideloaded build may keep the vault) can't put back an older copy.
* **What remains:** coercion (a finger can be forced onto the sensor), a rooted phone (it can roll
  `quick.gvs` back to an older genuine copy, resetting counters and times, and read the key from
  memory after any unlock), a compromised TEE or biometric stack, and a screen-lock PIN changed to
  another PIN (not detectable). Quick unlock trades the password's protection for the phone's on
  this one device; every other copy of the vault still needs the password.

### Android (experimental)

The Android build ([ANDROID.md](ANDROID.md)) keeps the same vault format and
cryptography; what changes is where things live and what the phone may do
with the window. Rust enforces each rule (`crates/pyxis-service/src/platform.rs`);
the Flutter UI only hides the controls. Android Keystore and SAF file descriptors are bridged
directly between Rust and Kotlin via JNI (`crates/pyxis-ffi/src/android_jni.rs`) and never pass
through Dart.

* **Where vaults live.** Play Store build: only in `<app data>/vaults/<name>`,
  which other apps can't read without root; any other folder is refused.
  Sideload build: there, or in any folder on the phone or SD card ("All
  files access"). Always refused: a symlinked vault folder, and names with
  path or invisible characters.
  This is defence in depth, not encryption: on a rooted phone, or one with
  the bootloader unlocked, assume the files can be copied (they are still
  encrypted, as on a computer).
* **Uninstalling deletes the vaults kept inside Pyxis.** App-private storage
  goes with the app. Sideload build: vaults in other folders stay, and other
  apps with "All files access" can see and copy their (encrypted) files and
  folder names. A Play Store build keeps every vault inside Pyxis.
* **Backups are off.** `android:allowBackup="false"` plus rules that exclude
  everything from cloud backup and device-to-device transfer, committed directly in
  `app/android/app/src/main/AndroidManifest.xml` and `res/xml/`, so no copy of
  a header (with an old password) outlives the vault.
* **No screenshots.** `FLAG_SECURE` on the window: Android blanks it in
  screenshots, screen recordings, casting to non-secure displays and the
  recent-apps thumbnail. It does not stop a camera pointed at the screen,
  or malware with accessibility or root access.
* **Locks in the background.** When the app goes to the background
  (Flutter `WidgetsBindingObserver` `AppLifecycleState.paused`: home, app switcher, screen off, a
  call), Rust locks: the key is wiped, caches are cleared, and Flutter pops pushed routes back to
  the lock screen, whatever the "lock when hidden" setting says. A rekey past its commit point
  finishes first (as on a computer), then the UI locks. A vault that is still being opened does
  not open. Android may also kill the app in the
  background; the vault is then simply locked. **One exception:** Add files
  opens Android's file picker, which is another app's screen and so sends
  Pyxis to the background. While that picker is open (a ticket taken right
  before it opens and released when it returns, whatever happens), going
  to the background doesn't lock, for 5 minutes at most; then a timer locks
  anyway. After the picker returns, the normal rule applies again. So the
  key can stay in memory for up to 5 minutes while the picker is on
  screen; someone who takes the phone during that time sees the picker,
  not the vault, and Pyxis locks on the next home/app switch after it.
* **The wipe is meaningless on flash and is off.** Phone storage is flash
  with wear levelling, usually under file-based encryption; overwriting a
  file does not reliably erase its old blocks. Pyxis never overwrites
  originals on Android (the UI can't turn the wipe on; Rust forces it
  off).
* **Plain delete instead, honestly named.** Android has a separate, off by
  default setting "Delete originals after import (plain delete, not a
  secure wipe; flash storage and trash/backups may keep copies)". It asks
  the app holding each original to delete it, after the same checks as the
  desktop wipe (synced, decrypted back and compared, nothing before the
  whole import or after Cancel) plus a re-read of the original that must
  still match. It is a normal delete: the old blocks, the source app's
  trash, cloud copies and backups may keep the file. Many apps refuse
  (Gallery shares); those originals are kept and listed. Rust refuses the
  option on a computer and the UI can't force it (the setting must be on
  and every import confirmed).
* **Picked, shared and folder files.** Imports read Android `content://`
  files through file handles the picker, the folder picker or the share
  sheet grants (read only, temporary, never made persistent; no storage
  permission). Their addresses are never stored on disk, logged or shown;
  they live in memory only as long as the import (or, for shares waiting
  for an unlock, at most 30 minutes and never across a lock). Shared
  `file://` addresses and anything served by Pyxis itself are refused, so
  another app can't make Pyxis import its own private files.
* **Add folder** walks the picked tree with limits (64 levels, 20,000
  entries, each folder once) and the same name rules as on a computer; a
  folder picker open counts like the file picker for the background-lock
  exception (5 minutes at most).
* **A vault on a server** is read and changed through another app that you chose, such as an SFTP app. That app
  and the server see what a sync service would see (§2, *Vaults for a synced folder*), and also **which parts
  are read and when**: opening a file reads the packs with its data. They see **when you change something and
  how much is uploaded**, too. They never get a key, a password or anything
  decrypted, and every page they give is authenticated. They can keep data back, which shows as "can't be
  reached" or as not completely uploaded, and they can show an **older state** of the vault, which nothing can
  detect. On the phone, in Pyxis's private storage (`<app data>/remote/`, not in backups):
  * the vault's header and roots, and what was read of the packs, **encrypted as it came**, up to 1 GiB.
    Someone with that copy and the password can read it, also after the password was changed on the server.
    **Delete what was downloaded** and **Remove from the list** delete the parts that were read, but as
    everywhere on flash storage, old blocks may survive;
  * the folder's address in the other app and its name. **The address can contain the server's name, your user
    name there and the path.** It is never logged or put into an error message. It is deleted when the vault is
    removed from the list, or once it is locked if "Remember the vaults you open" is off.
  A vault can also be **copied there**. That app gets only encrypted files, and Pyxis may write in the folder you
  pick for as long as the vault is on the list. Pyxis reads every file back and compares it before the copy counts as done, because an
  app that loses its connection can leave a gap without saying so. What a server damages after that is noticed
  when you open the file. A copy that was not finished is no vault, but if it can't be deleted, its encrypted
  files stay on the server, and Pyxis says so.
  **Changes** are saved in the same way: only new, encrypted files are added, and no file that is there is
  replaced. The other app can say that it stored something and lose it later, or delete the vault, as any server
  can: keep a backup. Pyxis has the right to write in that folder until the vault is removed from the list, but
  the password is still needed to add anything that a device would accept.
* **Memory.** Argon2 "Paranoid" (1 GiB) can't be chosen for a new vault,
  and before unlocking Pyxis checks that the vault's Argon2 memory plus 64
  MiB is free, so a phone doesn't kill the app mid-unlock. Decrypted
  images and video pass through Flutter's texture cache and `libmpv` decoder memory, as on a
  computer; swap is less common on phones, but zram (compressed RAM) is.
* **Save to device, zero network permission.** Nothing leaves the vault decrypted on
  Android unless you pick "Save to device…" and confirm the "not
  encrypted" warning. One file goes through the "Save as" picker; several
  files, folders or both into one folder you pick (write access, not
  persisted), where the selected folders and their sub-folders are created
  fresh (the folder's app picks a free name on a clash; names are cleaned
  part by part as for Export). Rust
  opens each new document's file descriptor directly via Kotlin JNI (`ContentResolver`)
  and decrypts into it one page at a time: no temporary or cached copy,
  never the whole file in memory. A file that fails or is cancelled
  (Cancel, Lock, leaving the app) is deleted again through
  `DocumentsContract.deleteDocument`; if the folder's app refuses, the
  summary says so. After a cancel, folders this save created that are
  still empty are deleted too; after a failure they stay. The saved copies are ordinary files: other apps, the
  folder's app (a cloud app may upload them) and backups can read them.
  The phone app makes no network requests and does **not** ask for the `INTERNET`
  permission. CI checks both in the finished app (Vault Law 19). The app for
  Android TV is different, see below.

### Android TV: a vault on a server

This app is new in 0.3.0 and experimental. The TV app (`dev.pyxis.tv`, [ANDROID-TV.md](ANDROID-TV.md)) is a separate app that
only reads. It opens a vault on a USB drive, or connects by itself to a server over
SFTP, WebDAV or S3. It is the **only** Pyxis program with network code (Vault Law 19).

The attacker here is the server, whoever runs it or broke into it, and anyone on the
way there.

**What they can't do**

* **Read the vault.** The server has encrypted packs only. The vault's password, keyfile and
  keys never leave the TV, and nothing decrypted is ever sent.
* **Change it unnoticed.** Each page is authenticated (Vault Laws 2, 3 and 17), as for a
  vault in a synced folder.
* **Listen in on the way.** WebDAV and S3 only work over HTTPS. `http://` and redirects are
  refused, so that a login is never sent somewhere else. SFTP shows the server's
  key fingerprint before the first login, and refuses a server whose key has changed.
* **Get a login that is for another server.** A login belongs to one protocol, address, port, user
  name and bucket. If one of them is changed in the app, Pyxis asks for the login again, also for a
  connection test. A pinned SFTP host key is dropped if the address or port changes, unless the user
  has just confirmed that same key for the new address.
* **Crash or freeze the app with a listing.** Vault Law 19, with limits for the size of every
  answer and a time limit for each request.

**What they can do**

* **See what you use.** The server sees your address, when you connect, and which parts of which
  packs are read and when. Someone on the way sees which server it is, and how much data flows.
* **Show an older state** of the vault, which nothing can detect, or keep data back, or send so
  much of it that opening the vault takes long or fills the space Pyxis keeps for downloads.
* **Use your login, if they are the server.** With SFTP and WebDAV, a password is sent to the
  server, inside the encrypted connection. (An SSH key and an S3 secret key are not sent.) Use
  an account that can only read, and only the vault's folder, with a password of its own.
* **Pretend to be the server, with a false certificate.** HTTPS trusts the usual public
  certificate authorities. There is no pinning. Someone who gets one of them to sign a false
  certificate gets the WebDAV login, but still only an encrypted vault.

**What stays on the TV,** in the app's private storage and not in backups:

* for each vault its header and roots, and up to 1 GiB of the packs that were read, encrypted as they
  came. **Settings** can delete the packs of all vaults at any time, and set a smaller limit or none,
  which deletes what is over it at once. Removing the server from the TV deletes all of it. So does
  changing its entry to another folder or server;
* for each server its address, your user name there, the path and the fingerprint of its key. They
  are **not encrypted**, but are never logged;
* the server login, if you chose to save it, encrypted with a key in the Android Keystore. A TV has
  no fingerprint reader, so nothing asks before that key is used: someone who controls the TV can
  use it. **Ask every time** keeps the login in memory only, until the vault is locked.

**While something plays, a TV does not lock by itself.** Nobody presses a key during a film, so there
the idle time counts only when nothing plays. A slideshow in a loop therefore keeps the vault open
until someone locks it, leaves the app or turns the TV off. **Settings → Lock anyway** changes that.

A TV is also in a room with other people. Passwords are masked, but someone can watch which keys
you choose on the screen's keyboard.

## 4. Out of scope

Pyxis does not try to protect against:

* malware, spyware or another user with admin/root rights on the machine where you unlock;
* keyloggers or screen recorders capturing your password or what you view;
* cold-boot and DMA attacks, or anyone with physical access to the running, unlocked computer;
* a compromised operating system, Flutter runtime, GPU driver or media decoder (`libmpv`/FFmpeg codecs);
* side channels such as timing measured by local code (Pyxis relies on the RustCrypto crates being
  constant-time, which they aim to be on supported CPUs);
* hiding *that* you use Pyxis (the folder layout and magic bytes are recognisable), and coercion
  (there is no hidden vault / plausible deniability);
* traffic analysis of sync services (they see file counts, sizes and change times, as above).

## 5. Open source and review

The design follows Kerckhoffs's principle: security depends only on the password and keys, not on
keeping the code or format secret, so publishing both costs nothing and lets others check them. The
cryptography comes from widely used RustCrypto crates (`chacha20poly1305`, `aes-gcm`, `argon2`,
`hkdf`, `sha2`); Pyxis only composes them. The composition (chunking, nonces, AAD, key derivation,
index) is Pyxis's own and **has not been independently reviewed**. Reports are welcome; see
[SECURITY.md](../SECURITY.md).
