# Pyxis laws

Pyxis is an encrypted vault. These are the rules it must never break. Each
rule is checked by property tests (`proptest`) in
`crates/pyxis-core/src/laws.rs` (Laws 1–13 & 15–18) and
`crates/pyxis-service/src/laws.rs` (Laws 11, 14 & 19; the rest of Law 19 in
`remote/direct/laws.rs`, and Law 20 in `crates/pyxis-ffi/src/api/calls.rs`): each test states the rule
once, then `proptest` tries it against many generated inputs (file sizes, keys,
passwords, names, paths, malformed containers, kinds of damage). If a case
breaks the rule, `proptest` shrinks it to a small example and prints it.

A failing law is a bug in Pyxis. Fix the code; never weaken the law.

## These laws and pyxisOS

When Pyxis runs as the pyxisOS kiosk, a second set of laws applies too:
[`pyxisOS/laws.md`](pyxisOS/laws.md), the **OS laws**, cited as `LAW-NN.M`.
To keep the two sets apart, cite the laws in this file as **Vault Law N**
(e.g. "Vault Law 11", never bare "Law 11" or "LAW-11").

* Both sets always apply. Where both speak to the same behavior, the stricter
  one wins. An OS law may *remove* an app feature on pyxisOS, but never
  relaxes a Vault law, and a Vault law is never permission to relax an OS law
  (`LAW-00`).
* If the two cannot both be met, that is a bug in the laws: fix the wording of
  both files in the same commit.
* What pyxisOS changes for the app is listed in
  [On pyxisOS](#on-pyxisos) under the review rule below.

Run them (they take a couple of seconds):

```sh
cargo test -p pyxis-core --lib laws::
cargo test -p pyxis-service --lib laws::
cargo test -p pyxis-ffi --lib law20
```

Part of Law 19 is about the network code of the Android TV app, which is not
compiled without its Cargo features:

```sh
scripts/check-network-code.py
cargo test -p pyxis-service --features remote-direct,android-tv --lib laws::law19
```

For a longer soak run before a release, raise the number of cases per law:

```sh
PYXIS_LAWS_CASES=10000 cargo test -p pyxis-core --lib laws::
PYXIS_LAWS_CASES=1000 cargo test -p pyxis-service --lib laws::
```

Where the laws look:

* **Container vault** (`pyxis-core`): `vault.pxh` (the header, with the wrapped
  master key) and `vault.pxc` (fixed-size encrypted pages). This is what the
  app and the CLI store your files in. A vault for a synced folder, called
  *pack vault* here, has the same pages in many files that are written once,
  in `packs/` and `roots/`, in place of `vault.pxc`
  ([FORMAT.md](docs/FORMAT.md) §4.5).
* **Chunked & single-file streams** (`pyxis-core`): the chunk format of single
  encrypted files (`PXSF` / `PXCK`), which can also be read piece by piece.
* **Quick unlock** (`pyxis-core`): the Android biometric `PXQU` blob
  (`quick.gvq`).
* **Untrusted media, archive, disc & scratch boundaries** (`pyxis-service`,
  `pyxis-disc`): AVI RIFF validation, PDF parsing/bounds, the ISO 9660 /
  Joliet / Rock Ridge / El Torito disc image and DVD title table parsers,
  archive/disc/export path confinement, and XChaCha20-Poly1305 encrypted
  scratch spillover (`ArchiveScratch`).
* **The network** (`pyxis-service`, Android TV only): which programs have
  network code at all, and what a WebDAV or S3 server sends as a listing.

Both ciphers, XChaCha20-Poly1305 and AES-256-GCM, are tested in every
cryptographic law.

| # | Law | Crate | Tests |
|---|-----|-------|-------|
| 1 | Round trip | `pyxis-core` | `law01_round_trip_chunked`, `law01_round_trip_single_file`, `law01_round_trip_container` |
| 2 | Tamper detection | `pyxis-core` | `law02_tamper_is_detected_chunked`, `law02_tamper_is_detected_single_file`, `law02_tamper_is_detected_container`, `law02_tamper_is_detected_packs` |
| 3 | No chunk or page swapping | `pyxis-core` | `law03_chunks_cannot_move_chunked`, `law03_pages_cannot_move_container`, `law03_pages_cannot_move_packs` |
| 4 | Unique nonces | `pyxis-core` | `law04_nonces_never_repeat_chunked`, `law04_page_randoms_never_repeat_container`, `law04_page_randoms_never_repeat_packs` |
| 5 | Wrong password fails | `pyxis-core` | `law05_wrong_password_is_refused` |
| 6 | Key wrap round trip | `pyxis-core` | `law06_key_wrap_round_trip`, `law06_password_change_and_rekey_keep_files_readable` |
| 7 | Header integrity | `pyxis-core` | `law07_header_changes_are_caught` |
| 8 | Safe parsing | `pyxis-core` | `law08_header_parser_never_panics`, `law08_superblock_and_index_parsers_never_panic`, `law08_chunked_and_single_file_parsers_never_panic` |
| 9 | KDF limits | `pyxis-core` | `law09_kdf_limits_are_enforced` |
| 10 | Names & payloads stay hidden | `pyxis-core` | `law10_names_never_reach_disk` |
| 11 | Path confinement & hostile names | `pyxis-core`, `pyxis-service` | `law11_entry_paths_never_escape`, `law11_archive_and_export_paths_never_escape`, `law11_disc_member_names_never_escape` |
| 12 | Quick unlock (`PXQU`) binding & tamper | `pyxis-core` | `law12_quick_unlock_binding_and_tamper` |
| 13 | Crash-safe compaction & page relocation | `pyxis-core` | `law13_compact_relocates_pages_and_survives_crashes` |
| 14 | Untrusted media, archive, disc & scratch safety | `pyxis-service` (with `pyxis-disc`) | `law14_avi_and_pdf_parsers_never_panic`, `law14_pdf_thumbnailer_never_panics`, `law14_disc_parsers_never_panic`, `law14_dvd_tables_never_panic`, `law14_archive_scratch_hides_plaintext_and_detects_tamper` |
| 15 | Recovery key & keyfile 2FA integrity | `pyxis-core` | `law15_recovery_key_and_keyfile_2fa_integrity` |
| 16 | Merging loses nothing and revives nothing | `pyxis-core` | `law16_merging_loses_nothing_and_revives_nothing` |
| 17 | A partly synced vault is a saved one or none | `pyxis-core` | `law17_a_partly_synced_vault_opens_at_a_saved_state_or_not_at_all`, `law17_a_save_to_a_server_is_there_completely_or_not_at_all` |
| 18 | Cleaning up deletes nothing that is needed | `pyxis-core` | `law18_cleaning_up_deletes_nothing_that_is_needed` |
| 19 | Only the TV app uses the network, and trusts nothing from it | `pyxis-service` (`law19_remote…` and `law19_hostile…` with `remote-direct`) | `law19_playlists_never_reach_the_player`, `law19_the_playlist_check_never_panics`, `law19_remote_listings_never_panic_or_escape`, `law19_remote_listings_keep_every_name`, `law19_hostile_listings_are_parsed_quickly`, `scripts/check-network-code.py`, `scripts/check-android-app.py` |
| 20 | A vault that can only be viewed is never changed, and one in another app only safely | `pyxis-ffi` | `law20_a_vault_that_can_only_be_viewed_is_never_changed`, `law20_a_vault_in_another_app_is_only_changed_by_what_is_safe_there`, `every_call_does_what_its_label_says` |
| 21 | Repair data gives back what was there, or nothing | `pyxis-core` | `law21_a_repair_gives_back_what_was_there_or_nothing`, `law21_repair_data_keeps_no_old_header` |

## 1. Round trip

**Rule:** decrypting what Pyxis encrypted gives back exactly the same bytes:
for any size, including 0 bytes, sizes right at a chunk or page boundary
(one byte under, exactly, one byte over), and files of many chunks or pages,
under both ciphers. Reading any random-access slice (`read_range`) from a
chunked stream or a container gives the exact matching slice of the original.
A container gives the same bytes again after it is closed and reopened, whether
a file was added whole or streamed in pieces without its length known first
(`stream_begin`/`stream_write`/`stream_finish`). The same holds for a pack vault.

**Why:** a vault that loses or changes a single byte of a photo or video stream
is broken, however good its crypto is. Boundary sizes are where off-by-one bugs
live.

## 2. Tamper detection

**Rule:** if any byte of an encrypted chunked file or `PXSF` single file is
changed (any bit flipped), the file is cut short, bytes are added at the end,
or two chunks change places, decryption fails. It never hands out different
plaintext. In a container, flipping any bit anywhere in `vault.pxc` (or
truncating/extending `vault.pxc`) means a file is either refused or read back
exactly right, and a flip inside the file's own pages is always refused. In a
pack vault this holds for every file in `packs/` and `roots/`.

**Why:** an attacker (or a bad disk) who can edit the vault must not be able
to make you see a changed photo or document as if it were yours. Each chunk
and page has an authentication tag; this law shows every check is wired up.

## 3. No chunk or page swapping

**Rule:** a chunk only opens in its own file and at its own position. Taken
from another file (even one with the same key, entry id and contents), moved
to another position, repeated, or with the final chunk dropped so the file
ends on a chunk boundary: refused. A file read as another entry (another id)
is refused. In a container, a data page copied from another position of the
same file, from the same position of another file with the same contents, or
from another page kind (such as an index or thumbnail page), or a superblock
copied to the other superblock slot, is refused. So is, in a pack vault, a page
moved within its pack or to another one, and a pack or root under the name of
another.

**Why:** each chunk could be perfectly genuine and the file still wrong if
pieces can be rearranged or cut off. The chunk index and the "last chunk"
flag are bound into each chunk's nonce and authenticated data (AAD); each
page's key and AAD are bound to the vault, the page kind, its location and
one write. This law shows that binding works.

## 4. Unique nonces

**Rule:** no two encryptions under the same key use the same nonce. For
streams: across many files under one key (even the same entry id and
plaintext), every `(key, nonce)` pair used for a chunk is new. For a
container: every page ever written (data, index, superblock, thumbnail, dummy
filler) gets a fresh 16-byte random value `R` that makes its page key used for
exactly one message, checked across adds, renames, copies, tag changes,
thumbnails, deletes, `grow_to`, and `compact`, streamed adds and replaces
(including an aborted stream), and for all pages left on disk. In a pack vault
that includes the padding and the roots.

**Why:** reusing a nonce with the same key leaks the XOR of two plaintexts,
and for AES-GCM lets an attacker forge messages. It is the classic way
"correct" encryption is broken in practice—especially during copy or compaction
if ciphertext pages were ever copied verbatim without fresh randomness.

## 5. Wrong password fails

**Rule:** any password other than the right one is refused, whether random
or a near miss (one byte changed, one byte missing, one byte extra), with one
error that doesn't say whether the password or the file was wrong. It never
yields a key. Same for the single-file format.

**Why:** a wrong password must never open the vault, and never produce some
other key that "works" and returns garbage as if it were your data.

## 6. Key wrap round trip

**Rule:** unlocking returns exactly the master key that was wrapped. A
password change re-wraps that same key (the new password works, the old one
is refused, the container settings are kept). In a container, after a
password change and then a full rekey (a new master key, optionally switching
ciphers, every page re-encrypted), every file, thumbnail, and tag still reads
back the same and the old master key no longer opens the vault.

**Why:** changing a password or rotating the key must never lose files.

## 7. Header integrity

**Rule:** any change to the stored header is caught: any bit flipped, a byte
inserted or removed, or a field edited (cipher, Argon2 settings, salt,
wrapped key, page size, page count, vault id, an added key slot or
extension). The changed header either no longer parses, or its MAC no
longer verifies with the real master key, so the vault won't open with it.
The header version is covered by the bit flips (a header of another version
is refused when it is read).

**Why:** the header says how to unlock the vault and how big it is. If an
attacker could quietly weaken the Argon2 settings, swap the cipher, or add a
key slot, they could attack the vault more easily or trick the app.

## 8. Safe parsing

**Rule:** random or garbage bytes given to the header, superblock, index,
tags table, `PXQU` quick-unlock blob, entry path validator, chunked-file and
single-file parsers give a clean error, never a panic. The inputs include real
headers with a field overwritten by a lying length (0, huge, all ones) and
garbage behind a valid-looking start, so the parsers are exercised past their
first check.

**Why:** a vault file can come from anywhere. A crash on a bad file is a
denial of service at best and, in other languages, a security hole.

**Limit:** "no huge allocation" is not measured directly (there is no
allocation counter in the tests). The lying-length inputs would make a
parser that trusts a length try to allocate gigabytes and abort the test
run; the parsers check every length against the data or a fixed cap first.

## 9. KDF limits

**Rule:** Argon2 settings outside the allowed bounds (memory over 1 GiB on a
computer or 512 MiB on Android, 0 or more than 20 passes, 0 or more than 16
lanes, less than 8 KiB per lane) are always refused before Argon2 runs: in a
vault header (both when it is read and when unlocking), in a single-file
prefix, and when encrypting a single file. Settings inside the bounds can
always run. Creation-time settings below the OWASP Argon2id floor
(`19 MiB` memory or `2` passes) are always refused by `kdf::acceptable_for_new()`.

**Why:** the settings are read from a file before the password is checked.
Without upper limits, a crafted vault could ask for terabytes of memory or
hours of work and hang or crash the app the moment you try to open it; without
a creation floor, new vaults could accidentally be created with weak KDF cost.

## 10. Names & payloads stay hidden

**Rule:** with a container vault, no file name, folder name, old name after a
rename, deleted file name, tag name, or distinctive file payload appears in
any byte of any file in the vault folder—even after rekey and compaction (which
pack vaults don't have). The names include non-ASCII characters.

**Why:** names often say as much as the files ("passport.jpg",
"Divorce/lawyer"). Pyxis promises names, tags, and payloads are all encrypted.

**Limit:** the test looks for the raw UTF-8/payload bytes in the vault folder.
Copies the operating system keeps elsewhere (search indexes, recent files
lists, the folder you imported from) are outside what Pyxis controls; see
`docs/THREAT_MODEL.md`.

## 11. Path confinement & hostile names

**Rule:** untrusted entry paths (`clean_entry_path`), archive member paths
(`sanitize_member_path`, `clean_archive_filename`), disc image member names
(`disc::member_path`: raw ISO 9660 identifiers, Joliet UCS-2 names and Rock
Ridge `NM` names, including names read through `CE` continuation areas), and
exported file names (`safe_file_name_for`, Unix and Windows modes) can never
escape their root or smuggle hostile characters: traversal (`..`, `.`), leading/trailing/doubled
slashes, backslashes, Windows drive letters (`C:`), control characters, NUL
bytes, Unicode BiDi overrides (`\u{202E}` etc.) and zero-width invisible
characters (`\u{200B}`, `\u{FEFF}`), reserved folder markers (`.pyxis-folder`),
and Windows reserved device names (`CON`, `NUL`, `COM1`, `LPT9`) are refused or
safely neutralized on export, and never panic. One disc name is always exactly
one folder level: a name holding `/` or `\`, or an empty name, is refused
rather than adding a level or collapsing into its parent's path.

**Why:** vaults, archives, and exported folders ingest names from untrusted
sources. A single missed traversal or BiDi spoof can overwrite files outside
the destination or disguise an executable's extension.

## 12. Quick unlock (`PXQU`) binding & tamper

**Rule:** a `quick.gvq` (`PXQU`) blob only unwraps the master key for the exact
`(vault header hash, algorithm, enrollment id, hardware KeyLevel, QUK)` it was
sealed for, under both ciphers and both hardware security levels (`Tee` and
`StrongBox`). Every seal uses a fresh random nonce; any bit flip, length
change, AAD substitution (`Tee <-> StrongBox` or `XChaCha <-> Aes` passing
parsing), stale header hash (after `passwd` or `rekey`), or wrong QUK fails
closed.

**Why:** quick unlock bypasses Argon2 on Android in favor of hardware Keystore
biometrics. If a blob could be replayed across vaults, re-used after a password
change or rekey, or have its algorithm/security level silently downgraded, the
biometric trust boundary would be broken.

## 13. Crash-safe compaction & page relocation

**Rule:** shrinking a container with `compact` relocates live data and
thumbnail pages from above `target_pages` into low free slots using fresh page
randoms `R`, preserves every file, thumbnail, and tag after closing and
reopening, leaves the container clean and writable, rolls back to the previous
generation on a crash before superblock commit, and opens cleanly on the new
generation if a crash happens after superblock commit before file truncation.

**Why:** compaction physically truncates `vault.pxc`. A bug in page relocation,
free-map reconstruction, or crash ordering could permanently destroy user data.

## 14. Untrusted media, archive, disc & scratch safety

**Rule:** untrusted or adversarial bytes fed to the pure-Rust AVI RIFF
validator (`avi::validate_avi_header`) or PDF sanitizer/opener
(`pdf::sanitize_page_points`, `pdf::open_pdf`) never panic and enforce hard
bounds. That includes what a PDF unpacks to: a small file cannot take much
memory. The disc image parsers (`pyxis_disc::inspect`, `MemberReader`)
never panic on garbage, lying lengths, directory loops, broken multi-extent
chains, `CE` loops, truncated images or out-of-range extents. Anything they
accept stays inside the image and the `DiscLimits` caps: every extent lies
within the image, every file reads back exactly its stated size, the entry
count, folder depth and directory bytes read are capped, and the files'
total claimed size is at most `MAX_CLAIM_RATIO` times the image (plus a small
slack), so many entries sharing one extent cannot become an extraction
bomb. The DVD title tables (`pyxis_disc::dvd_video`, `open_title`) never
panic on lying offsets, counts, sector ranges or angle links either: a disc
lists at most `MAX_DVD_TITLES` titles, and a title reads back in full from
inside the image, never longer than its stated size. Looking for the date in
a photo or video (`taken::when_taken`) never panics on wrong offsets, counts
or boxes, reads at most 1 MiB of the file, and a file it does not understand
just has no date. When in-vault archive
creation spills past the RAM threshold into `ArchiveScratch`, the encrypted
spill file on disk never contains the plaintext payload, detects any bit flip
or page swap via AEAD, and deletes itself on drop.

**Why:** media viewers, archive tools and the disc browser parse complex
third-party container formats in-process. Safe parsing, strict resource caps, and encrypted scratch
spillover ensure hostile files cannot crash the app or leave decrypted bytes
on disk.

## 15. Recovery key & keyfile 2FA integrity

**Rule:** across both ciphers (XChaCha20-Poly1305 and AES-256-GCM):

* Every generated 256-bit `RecoveryKey` round-trips cleanly through Crockford
  Base32 formatting and parsing (case- and separator-insensitive), and any
  single-character corruption fails checksum verification immediately.
* A Key Slot Type `2` recovery slot unwraps the exact vault master key for its
  recovery key, refuses any wrong recovery key, and catches any bit flip inside
  the slot or header MAC.
* Emergency reset (`reset_password_with_recovery_key`) works even when the
  original password and keyfile are unknown, atomically writes the new password
  slot (with or without a new keyfile), and revokes Slot `2` when
  `keep_recovery = false`.
* Full master-key rotation (`rekey`) automatically strips Slot `2` so the old
  recovery key cannot unlock the rekeyed vault.
* A keyfile-2FA vault (`EXT_REQUIRE_KEYFILE = 0x8001`) refuses unlocking with
  no keyfile (`KeyfileRequired`) or any wrong keyfile digest (`WrongPassword`),
  and succeeds only with both the right password and the exact right keyfile.

**Why:** recovery keys and keyfile 2FA sit directly on the vault's root of
trust. Any flaw in slot authentication, checksum validation, keyfile mixing, or
revocation on `rekey` would either lock users out permanently or leave an
unintended backdoor open.

## 16. Merging loses nothing and revives nothing

**Rule:** several devices start from one vault, change their own copy (add,
edit, rename, tag, delete) and merge each other's copies in any order, with
crashes in between:

* Every version of a file that was saved on any device is still there after the
  merges, unless a device that had it replaced or deleted it. If two devices
  changed the same file, both versions stay. If one deleted a file that another
  changed, the changed version stays.
* A version that was replaced or deleted by a device that had it does not come
  back, except for what the limits below say.
* Once every device has merged the others' copies, all have the same files with
  the same names and contents.
* A merge is one commit: after a crash, the vault is as it was before the merge,
  or fully merged. The other copy is only read.

This holds for both kinds of vault. The states that several devices saved in one
synced folder are merged by the same code as copies of it.

**Why:** people sync the vault folder themselves, so two devices do change it at
the same time. A merge that picks a winner loses the other person's work without
a word, and one that brings back deleted files makes a delete worthless.

**Limits:**

* Deleting one of the two versions of a file that was changed on two devices
  counts as saving the other one again. If a second device changed that other
  one in the meantime, both are kept, although the older one was replaced.
* A vault from before change stamps, or one that an older Pyxis saved in between,
  does not say what it has seen. A file that only one copy has then stays and is
  reported, so a deleted file can come back, and a version can be there twice.
  Pyxis itself saves without stamps if the vault is full and cannot grow, or the
  index is at its size limit. A merge never does the first of these.
* Two devices that added the same file under the same name get one file out of
  it. If a third device saw the two apart and deleted both, the file can come
  back.
* If two devices settle the same conflict between three versions, each on its
  own, the version they both kept can be there twice.
* Names can need one more round of merging than contents until all devices agree,
  if several files had the same name.
* A device that never merges the others' changes, or a vault that has
  forgotten writers (more than 100,000, [FORMAT.md](docs/FORMAT.md) §4.4), is
  outside this law.

The rule itself, without files, is tested on many more histories in
`crates/pyxis-core/src/container/merge/rule_tests.rs`.

## 17. A partly synced vault is a saved one or none

**Rule:** several devices change a pack vault, and any part of the files in its
folder has arrived on another one, some of them not to their end. Then the vault
opens there at a state that one of the devices saved, with all its names and
tags, or it says that it is not completely synced and does not open. Each file in
it reads back as it was saved or says that its data is not here; it never gives
other bytes. The same goes for a vault on a server whose data is only fetched when
it is needed: a read that fails because the server is away says so, and is never
taken for damage or for an empty file. Once all files have arrived, the vault
opens with everything that was saved, also if somebody opened it in between.

A save to a vault on a server is there completely or not at all, wherever the
connection breaks: all of its packs arrive and are compared first, and the root
that makes them count comes last. If Pyxis cannot find out whether the root
arrived, it says that the change may be saved or not, and deletes none of its
packs.

**Why:** sync apps bring files in any order and stop in the middle. An index of
one state with the data of another would show wrong files, or lose some at the
next save.

**Limits:**

* This is about pack vaults. A `vault.pxc` that arrives in parts is refused or
  read-only (Law 2), but a sync app that mixes two versions of it can damage it.
* The state that opens can be an older one, or the one of a single device. Pyxis
  then says that something is missing if there is a trace of it: a root that
  cannot be read, a file without its data, or a second state. A state of which
  nothing has arrived cannot be noticed.
* The state that a device had can be deleted by another one that has cleaned up
  (Law 18). If that deletion arrives before the newer state does, the vault does
  not open until it has arrived.
* A server can show an older state of a vault that is opened there. Nothing can
  tell that from the current one. But if the server cannot be reached, the vault
  does not open, although an older state of it may still be on the device.

## 18. Cleaning up deletes nothing that is needed

**Rule:** several devices change a pack vault. A sync app brings any part of the
files, in any order. Devices are away for weeks or months, and some have a wrong
clock. Each merges what it finds, deletes what has not been needed for 30 days,
and sometimes compacts the vault at once. Then:

* No merge, cleanup or compaction loses a version of a file. Only the user does
  that, by replacing or deleting it. A device that was away for longer than the
  30 days can still merge what it has changed.
* When all files have arrived everywhere, all devices have the same files, each
  with all its data and its thumbnail, and exactly those versions that nobody
  replaced or deleted.
* The devices come to an end: a merge that leads to nothing new is not saved, so
  they do not answer each other's saves for ever.
* Nothing is deleted while what replaces it has not arrived. Then the old files
  may be all there is.
* Each state that was a current one in the last 30 days still opens completely,
  unless the vault was compacted.

**Why:** a pack is used by many files and by several saves, and nobody sees which
of the files in the folder are still needed. A cleanup that is wrong about one of
them destroys files on all devices, as soon as the sync app passes it on.

**Limits:**

* A device that has got the deletion of a pack, but not yet the save that no
  longer needs it, cannot read the files in it until that save arrives.
* A compaction deletes at once. Until the sync app has uploaded the new files,
  the device that did it may have the only complete copy.
* A part of a save that never becomes complete stays. The user can choose to have
  it deleted by a compaction once it has been here for 30 days. If a device is
  still uploading that save, files can get lost, also ones that nobody changed.
* A root that cannot be read, or a file whose data is missing, stops the cleanup
  after 30 days. If it is lost for good, the vault keeps growing until the user
  deletes that file, or has the root deleted.
* If the clock of a device is wrong, packs can be deleted earlier or later than
  after 30 days. That has the first limit above, and loses nothing.
* Two devices that added the same file on their own, with equal names and
  contents, have it on different pages. In rare cases two merges each wait for
  the other because of that. The states then stay apart, with nothing lost, until
  one of the files is changed.

The last part of the rule, crashes during a compaction, and saves of which a part
stays away for long have tests of their own in
`crates/pyxis-core/src/container/packs/tests/clean.rs`.

## 19. Only the TV app uses the network, and trusts nothing from it

**Rule:**

* The Android TV app (`dev.pyxis.tv`) is the only program with code that can
  reach another computer. The desktop app, the phone app, the CLI and pyxisOS are
  built without it: no network crate is in their dependency tree, and no source
  file opens an IP socket, not even one for the same computer.
* The phone app does not ask for the `INTERNET` permission, so Android itself
  keeps it offline, whatever is in it.
* A file in the vault cannot make Pyxis go online. The media player opens what a
  playlist names, and knows a playlist by its content, so a video or audio file
  that starts with text never reaches it. The player also runs with
  `access-references=no`.
* Whatever a server sends as a listing, reading it never panics, takes time that
  grows with its size only, and gives names that are one plain part of a path. A
  folder can have 100,000 entries at most. Longer listings are refused.

**Why:** "offline" is the promise that people choose Pyxis for. One dependency
or one build flag in the wrong place would break it, and nobody would see that
in the app. In the TV app, the server is the attacker: what it sends is read
before any key can check it.

**Checked by:** `scripts/check-network-code.py` for the dependency trees and
the Rust sources, `app/test/security_and_invariants_test.dart` for the Dart
code, and `scripts/check-android-app.py` for the permissions of both Android apps
and the library inside a finished APK. All of them run in CI. The last two points
have property tests.

**Limits:**

* The checks know network crates by name (the lists are in the script). A new one
  that is not on them is only found if it is noticed in review.
* A C library could open a socket itself. `libmpv` can, and is kept from it by its
  options and by the check above ([THREAT_MODEL.md](docs/THREAT_MODEL.md)).
* On a phone, a vault can be opened and changed through another app that has
  access to the network. That app only ever gets encrypted data.

## 20. A vault that can only be viewed is never changed, and one in another app only safely

**Rule:** some vaults can only be viewed: any vault on an Android TV, one that
another app has without letting Pyxis change it, one that was opened read-only,
and one of which a part of the header area is damaged. Whatever the app asks for,
no file of such a vault changes, nothing is added to its folder, and a call that
is there to change a vault is refused. That also holds for a locked vault. On a
TV, no vault is made or copied either.

A vault that another app has, such as one for a server, can be changed on a phone
if that app allows it and the user gave Pyxis the right to write in its folder.
Then:

* Pyxis only adds files there. It never writes into a file that is in the vault
  or replaces one, and deletes only files of its own save that failed.
* What needs more than that is refused, with a reason: a new password, recovery
  key or keyfile (they replace `vault.pxh`), cleaning up, and deleting the vault.

**Why:** another app may have no way to replace a file in one step. A connection
that breaks in the middle of a new `vault.pxh` would lose the vault.

The app hides the buttons that do not apply, but hiding is only for looks. The
rule has to hold in every one of the calls that Rust offers to the app, and there
are more than a hundred, with a new one every few weeks.

**Checked by:** `crates/pyxis-ffi/src/api/calls.rs` has a table with every call
of the bridge and a label that says what it does to the vault. A call without a
label fails the test. Each call is tried on each kind of vault, and the files are
compared before and after. The labels are tried as well: in a vault that can be
changed, a call must change something exactly if its label says so.

**Limits:**

* What another program does to the vault's files is not in this law.
* "A locked vault" is one that nothing was typed for, not one that is safe from
  its owner. The start screen can move or delete a vault that this device could
  change, without its password, as a file manager can. It asks for the name of the
  vault's folder first, deletes only Pyxis's own files in it, and is refused for
  every vault that can only be viewed, on a TV and on pyxisOS. In the table, such
  calls are marked `Selected`.
* Calls that need a phone or a server fail before they get far in these tests.
  They are marked `Untried` in the table.

## 21. Repair data gives back what was there, or nothing

**Rule:** `vault.pxr` ([FORMAT.md](docs/FORMAT.md) §10) is made without a key and is not trusted:

* Whatever is in it, and whatever is damaged, a file in the vault reads as it was saved or not at
  all. A page that is worked out from it has to authenticate like any other.
* A page on the disk is replaced only by one with exactly the hashes that were recorded for it, and
  never if Pyxis wrote to it since. A superblock is not replaced if anything was written since: a
  repair never takes back a save.
* It never keeps an old header. Before `vault.pxh` is replaced (a new password, a recovery key, a
  rekey), the copy of the old one is gone from the disk.

**Why:** repairing a vault means changing it by itself, without anybody asking for it. That must not be
a way to lose something, and a forgotten copy of the header would let the old password in again.

**Checked by:** random saves between two updates, random damage to `vault.pxc` and to `vault.pxr`, and
password changes that are stopped before the new header is in place.

**Limits:**

* An older Pyxis doesn't know the file. If it changes the password, the copy of the old header stays
  until a newer Pyxis opens the vault and brings the file up to date.
* Someone who can write to the folder can roll `vault.pxr` back together with `vault.pxc`, as without
  it ([THREAT_MODEL.md](docs/THREAT_MODEL.md)).
## Review rule: plaintext never touches disk

This rule is app-wide (Rust `pyxis-core`/`pyxis-service`/`pyxis-ffi` and
Flutter `app/`), enforced by code review plus targeted tests. Pyxis never
writes decrypted file contents, thumbnails, PDFs, archive scratch, or names to
disk, except an export / "Save to device" the user explicitly asks for (an
exception that does not exist on pyxisOS; see [On pyxisOS](#on-pyxisos)).

**Scope: ciphertext is not plaintext.** The rule is about *decrypted* bytes.
Writing the vault itself (`vault.pxh`, `vault.pxc`, `vault.pxr`), encrypted single files
(`PXSF` / `PXCK`), and AEAD-encrypted scratch spill is not a plaintext write
and is not limited by this rule. Vault Laws 2–4, 7, 10, 13 and 14 are what
make those writes safe. What the rule does forbid is any *side* file next to
those writes: a plaintext staging copy, an unencrypted journal or index, or a
decrypted temporary made "just for a moment" before encrypting.

When reviewing a change, check that it:

* decrypts images, thumbnails, and PDFs into memory only (`Zeroizing` RAM in
  Rust, zero-filled LRU caches in Dart, wiped on eviction and Lock), and never
  into a temp file, cache folder, clipboard, or log;
* streams video directly in memory via `libmpv` `mpv_stream_cb_add_ro`
  (`pyxis://`, ≤ 256 KiB chunks, `cache-on-disk=no`, `gpu-shader-cache=no`,
  no `player.open(Media(...))` temp playlist files); desktop `ffmpeg` video
  thumbnailing gets the video through a pipe, and may open pipes only;
* keeps in-vault archive creation scratch in `Zeroizing` RAM (≤ 32 MiB) or
  XChaCha20-Poly1305 encrypted scratch files (`ArchiveScratch`), unlinked on
  finish, cancel, error, or Lock, and streams extracted archive members
  straight into vault pages (a page's unwritten tail stays in `Zeroizing`
  RAM; nothing is staged in a file);
* writes desktop exports only through the export path (unpredictable
  `.<random>.gvtmp` temporary name, `O_EXCL` create-new, atomic rename, deleted
  on error) and Android saves directly through `ContentResolver` file
  descriptors.

Existing checks: `docs/THREAT_MODEL.md` ("No plaintext on disk from Pyxis
itself"), `encrypted_index_hides_names_and_has_no_sidecars`
(`crates/pyxis-core/src/container/tests.rs`), `export_temp_names_are_unpredictable`
(`crates/pyxis-service/src/lib.rs`), `encrypted_spill_hides_plaintext_on_disk_and_cleans_up_on_drop`
(`crates/pyxis-service/src/archive/scratch.rs`), Dart production file-write and
`libmpv`/Android hardening invariants (`app/test/security_and_invariants_test.dart`),
and Vault Laws 10 & 14 above.

### On pyxisOS

The OS laws in [`pyxisOS/laws.md`](pyxisOS/laws.md) tighten this rule for the
kiosk build. Every Vault law above still holds unchanged. These are the only
differences:

| App behavior (elsewhere) | On pyxisOS | OS law |
|---|---|---|
| Export / "Save to device" writes plaintext on request | **Removed.** No plaintext export of any kind. Ciphertext (new vault, `PXSF`/`PXCK`) may be written only inside an exposed vault directory. | `LAW-03.5` |
| Vault folder anywhere the user picks | Only on removable media, in the single directory `pyxis-sysd` exposes read-write at `/run/pyxis/vaults/<uuid>`. The rest of the volume is read-only. | `LAW-03.4`, `LAW-03.6` |
| `ArchiveScratch` spills under `app_data_dir()/scratch` (or the OS temp dir) | Spills **only** to `/run/pyxis/scratch` (tmpfs, still AEAD-encrypted); no fallback, fails closed. No plaintext file of any kind, even on tmpfs. | `LAW-02.3` |
| Video: `pyxis://` via libmpv; desktop `ffmpeg` thumbnails through a pipe | `pyxis://` via `mpv_stream_cb_add_ro` **only**. The UI may open no IP sockets, and there is no `ffmpeg`. | `LAW-05.4` |
| Lock zeroizes keys and caches in-process | Same, then panic lock also `SIGKILL`s the UI process so `init_on_free=1` zeroes every page it held. An interrupted vault write is a crash covered by Vault Law 13. | `LAW-05.3` |
| Vault Law 12 (`PXQU` quick unlock) | Not applicable (Android only). Must not be enabled on pyxisOS. | n/a |

Vault Law 13 (crash-safe compaction) is also checked on the real pyxisOS image
for every filesystem the OS will mount read-write (`LAW-07.4`), because USB
removal and power loss mid-write are expected events on a kiosk.
