# Pyxis laws

Pyxis is an encrypted vault. These are the rules it must never break. Each
rule is checked by property tests (`proptest`) in
`crates/pyxis-core/src/laws.rs` (Laws 1–13 & 15) and
`crates/pyxis-service/src/laws.rs` (Laws 11 & 14): each test states the rule
once, then `proptest` tries it against many generated inputs (file sizes, keys,
passwords, names, paths, malformed containers, kinds of damage). If a case
breaks the rule, `proptest` shrinks it to a small example and prints it.

A failing law is a bug in Pyxis. Fix the code; never weaken the law.

Run them (they take a couple of seconds):

```sh
cargo test -p pyxis-core --lib laws::
cargo test -p pyxis-service --lib laws::
```

For a longer soak run before a release, raise the number of cases per law:

```sh
PYXIS_LAWS_CASES=10000 cargo test -p pyxis-core --lib laws::
PYXIS_LAWS_CASES=1000 cargo test -p pyxis-service --lib laws::
```

Where the laws look:

* **Container vault** (`pyxis-core`): `vault.pxh` (the header, with the wrapped
  master key) and `vault.pxc` (fixed-size encrypted pages). This is what the
  app and the CLI store your files in.
* **Chunked & single-file streams** (`pyxis-core`): the chunk format of single
  encrypted files (`PXSF` / `PXCK`), which can also be read piece by piece.
* **Quick unlock** (`pyxis-core`): the Android biometric `PXQU` blob
  (`quick.gvq`).
* **Untrusted media, archive & scratch boundaries** (`pyxis-service`): AVI RIFF
  validation, PDF parsing/bounds, archive/export path confinement, and
  XChaCha20-Poly1305 encrypted scratch spillover (`ArchiveScratch`).

Both ciphers, XChaCha20-Poly1305 and AES-256-GCM, are tested in every
cryptographic law.

| # | Law | Crate | Tests |
|---|-----|-------|-------|
| 1 | Round trip | `pyxis-core` | `law01_round_trip_chunked`, `law01_round_trip_single_file`, `law01_round_trip_container` |
| 2 | Tamper detection | `pyxis-core` | `law02_tamper_is_detected_chunked`, `law02_tamper_is_detected_single_file`, `law02_tamper_is_detected_container` |
| 3 | No chunk or page swapping | `pyxis-core` | `law03_chunks_cannot_move_chunked`, `law03_pages_cannot_move_container` |
| 4 | Unique nonces | `pyxis-core` | `law04_nonces_never_repeat_chunked`, `law04_page_randoms_never_repeat_container` |
| 5 | Wrong password fails | `pyxis-core` | `law05_wrong_password_is_refused` |
| 6 | Key wrap round trip | `pyxis-core` | `law06_key_wrap_round_trip`, `law06_password_change_and_rekey_keep_files_readable` |
| 7 | Header integrity | `pyxis-core` | `law07_header_changes_are_caught` |
| 8 | Safe parsing | `pyxis-core` | `law08_header_parser_never_panics`, `law08_superblock_and_index_parsers_never_panic`, `law08_chunked_and_single_file_parsers_never_panic` |
| 9 | KDF limits | `pyxis-core` | `law09_kdf_limits_are_enforced` |
| 10 | Names & payloads stay hidden | `pyxis-core` | `law10_names_never_reach_disk` |
| 11 | Path confinement & hostile names | `pyxis-core`, `pyxis-service` | `law11_entry_paths_never_escape`, `law11_archive_and_export_paths_never_escape` |
| 12 | Quick unlock (`PXQU`) binding & tamper | `pyxis-core` | `law12_quick_unlock_binding_and_tamper` |
| 13 | Crash-safe compaction & page relocation | `pyxis-core` | `law13_compact_relocates_pages_and_survives_crashes` |
| 14 | Untrusted media, archive & scratch safety | `pyxis-service` | `law14_avi_and_pdf_parsers_never_panic`, `law14_archive_scratch_hides_plaintext_and_detects_tamper` |
| 15 | Recovery key & keyfile 2FA integrity | `pyxis-core` | `law15_recovery_key_and_keyfile_2fa_integrity` |

## 1. Round trip

**Rule:** decrypting what Pyxis encrypted gives back exactly the same bytes:
for any size, including 0 bytes, sizes right at a chunk or page boundary
(one byte under, exactly, one byte over), and files of many chunks or pages,
under both ciphers. Reading any random-access slice (`read_range`) from a
chunked stream or a container gives the exact matching slice of the original.
A container gives the same bytes again after it is closed and reopened.

**Why:** a vault that loses or changes a single byte of a photo or video stream
is broken, however good its crypto is. Boundary sizes are where off-by-one bugs
live.

## 2. Tamper detection

**Rule:** if any byte of an encrypted chunked file or `PXSF` single file is
changed (any bit flipped), the file is cut short, bytes are added at the end,
or two chunks change places, decryption fails. It never hands out different
plaintext. In a container, flipping any bit anywhere in `vault.pxc` (or
truncating/extending `vault.pxc`) means a file is either refused or read back
exactly right, and a flip inside the file's own pages is always refused.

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
copied to the other superblock slot, is refused.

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
thumbnails, deletes, `grow_to`, and `compact`, and for all pages left on disk.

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
any byte of any file in the vault folder—even after rekey and compaction. The
names include non-ASCII characters.

**Why:** names often say as much as the files ("passport.jpg",
"Divorce/lawyer"). Pyxis promises names, tags, and payloads are all encrypted.

**Limit:** the test looks for the raw UTF-8/payload bytes in the vault folder.
Copies the operating system keeps elsewhere (search indexes, recent files
lists, the folder you imported from) are outside what Pyxis controls; see
`docs/THREAT_MODEL.md`.

## 11. Path confinement & hostile names

**Rule:** untrusted entry paths (`clean_entry_path`), archive member paths
(`sanitize_member_path`, `clean_archive_filename`), and exported file names
(`safe_file_name_for`, Unix and Windows modes) can never escape their root or
smuggle hostile characters: traversal (`..`, `.`), leading/trailing/doubled
slashes, backslashes, Windows drive letters (`C:`), control characters, NUL
bytes, Unicode BiDi overrides (`\u{202E}` etc.) and zero-width invisible
characters (`\u{200B}`, `\u{FEFF}`), reserved folder markers (`.pyxis-folder`),
and Windows reserved device names (`CON`, `NUL`, `COM1`, `LPT9`) are refused or
safely neutralized on export, and never panic.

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

## 14. Untrusted media, archive & scratch safety

**Rule:** untrusted or adversarial bytes fed to the pure-Rust AVI RIFF
validator (`avi::validate_avi_header`) or PDF sanitizer/opener
(`pdf::sanitize_page_points`, `pdf::open_pdf`) never panic and enforce hard
bounds. When in-vault archive creation or extraction spills past the RAM
threshold into `ArchiveScratch`, the encrypted spill file on disk never
contains the plaintext payload, detects any bit flip or page swap via AEAD,
and deletes itself on drop.

**Why:** media viewers and archive tools parse complex third-party container
formats in-process. Safe parsing, strict resource caps, and encrypted scratch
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

## Review rule: plaintext never touches disk

This rule is app-wide (Rust `pyxis-core`/`pyxis-service`/`pyxis-ffi` and
Flutter `app/`), enforced by code review plus targeted tests. Pyxis never
writes decrypted file contents, thumbnails, PDFs, archive scratch, or names to
disk, except an export / "Save to device" the user explicitly asks for.

When reviewing a change, check that it:

* decrypts images, thumbnails, and PDFs into memory only (`Zeroizing` RAM in
  Rust, zero-filled LRU caches in Dart, wiped on eviction and Lock), and never
  into a temp file, cache folder, clipboard, or log;
* streams video directly in memory via `libmpv` `mpv_stream_cb_add_ro`
  (`pyxis://`, ≤ 256 KiB chunks, `cache-on-disk=no`, `gpu-shader-cache=no`,
  no `player.open(Media(...))` temp playlist files); desktop `ffmpeg` video
  thumbnailing uses only the `127.0.0.1` loopback server with a single-video
  grant, `Cache-Control: no-store`, and strict `Origin` rejection (`403`);
* keeps in-vault archive scratch in `Zeroizing` RAM (≤ 32 MiB) or
  XChaCha20-Poly1305 encrypted scratch files (`ArchiveScratch`), unlinked on
  finish, cancel, error, or Lock;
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
and Laws 10 & 14 above.
