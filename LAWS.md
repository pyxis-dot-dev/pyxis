# Pyxis laws

Pyxis is an encrypted vault. These are the rules it must never break. Each
rule is checked by a property test in `crates/pyxis-core/src/laws.rs`: the
test states the rule once, then `proptest` tries it against many generated
inputs (file sizes, keys, passwords, names, kinds of damage). If a case
breaks the rule, proptest shrinks it to a small example and prints it.

A failing law is a bug in Pyxis. Fix the code; never weaken the law.

Run them (they take about a second):

```sh
cargo test -p pyxis-core --lib laws::
```

For a longer run before a release, raise the number of cases per law
(10000 takes about a minute):

```sh
PYXIS_LAWS_CASES=10000 cargo test -p pyxis-core --lib laws::
```

Where the laws look:

* **Container vault**: `vault.pxh` (the header, with the wrapped master key)
  and `vault.pxc` (fixed-size encrypted pages). This is what the app and the
  CLI store your files in.
* **Chunked stream**: the chunk format of single encrypted files (the CLI's
  `encrypt`/`decrypt`), which can also be read piece by piece.

Both ciphers, XChaCha20-Poly1305 and AES-256-GCM, are tested in every law.

| # | Law | Tests |
|---|-----|-------|
| 1 | Round trip | `law01_round_trip_chunked`, `law01_round_trip_single_file`, `law01_round_trip_container` |
| 2 | Tamper detection | `law02_tamper_is_detected_chunked`, `law02_tamper_is_detected_container` |
| 3 | No chunk or page swapping | `law03_chunks_cannot_move_chunked`, `law03_pages_cannot_move_container` |
| 4 | Unique nonces | `law04_nonces_never_repeat_chunked`, `law04_page_randoms_never_repeat_container` |
| 5 | Wrong password fails | `law05_wrong_password_is_refused` |
| 6 | Key wrap round trip | `law06_key_wrap_round_trip`, `law06_password_change_and_rekey_keep_files_readable` |
| 7 | Header integrity | `law07_header_changes_are_caught` |
| 8 | Safe parsing | `law08_header_parser_never_panics`, `law08_superblock_and_index_parsers_never_panic`, `law08_chunked_and_single_file_parsers_never_panic` |
| 9 | KDF limits | `law09_kdf_limits_are_enforced` |
| 10 | Names stay hidden | `law10_names_never_reach_disk` |

## 1. Round trip

**Rule:** decrypting what Pyxis encrypted gives back exactly the same bytes:
for any size, including 0 bytes, sizes right at a chunk or page boundary
(one byte under, exactly, one byte over), and files of many chunks or pages,
under both ciphers. Reading a piece from the middle gives the same bytes as
that piece of the original. A container gives the same bytes again after it
is closed and reopened.

**Why:** a vault that loses or changes a single byte of a photo is broken,
however good its crypto is. Boundary sizes are where off-by-one bugs live.

## 2. Tamper detection

**Rule:** if any byte of an encrypted file is changed (any bit flipped), the
file is cut short, bytes are added at the end, or two chunks change places,
decryption fails. It never hands out different plaintext. In a container,
flipping any bit anywhere in `vault.pxc` means a file is either refused or
read back exactly right, and a flip inside the file's own pages is always
refused.

**Why:** an attacker (or a bad disk) who can edit the vault must not be able
to make you see a changed photo or document as if it were yours. Each chunk
and page has an authentication tag; this law shows every check is wired up.

## 3. No chunk or page swapping

**Rule:** a chunk only opens in its own file and at its own position. Taken
from another file (even one with the same key, entry id and contents), moved
to another position, repeated, or with the final chunk dropped so the file
ends on a chunk boundary: refused. A file read as another entry (another id)
is refused. In a container, a data page copied from another position of the
same file, or from the same position of another file with the same contents,
is refused.

**Why:** each chunk could be perfectly genuine and the file still wrong if
pieces can be rearranged or cut off. The chunk index and the "last chunk"
flag are bound into each chunk's nonce and authenticated data (AAD); each
page's key and AAD are bound to the vault, the page kind, its location and
one write. This law shows that binding works.

## 4. Unique nonces

**Rule:** no two encryptions under the same key use the same nonce. For
streams: across many files under one key (even the same entry id and
plaintext), every (key, nonce) pair used for a chunk is new. For a
container: every page ever written (data, index, superblock, unused filler)
gets a fresh 16-byte random value that makes its key used for exactly one
message, checked over adds, renames, tag changes and deletes, and for the
pages left in the file.

**Why:** reusing a nonce with the same key leaks the XOR of two plaintexts,
and for AES-GCM lets an attacker forge messages. It's the classic way
"correct" encryption is broken in practice.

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
password change and then a full rekey (a new master key, every page
re-encrypted), every file still reads back the same and the old master key
no longer opens the vault.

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
tags table, chunked-file and single-file parsers give a clean error, never a
panic. The inputs include real headers with a field overwritten by a lying
length (0, huge, all ones) and garbage behind a valid-looking start, so the
parsers are exercised past their first check.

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
always run.

**Why:** the settings are read from a file, before the password is checked.
Without limits, a crafted vault could ask for terabytes of memory or hours
of work and hang or crash the app the moment you try to open it.

## 10. Names stay hidden

**Rule:** with a container vault (names are always encrypted there), no file
name, folder name, old name after a rename, or tag name appears in any byte
of any file in the vault folder. The names include non-ASCII characters.

**Why:** names often say as much as the files ("passport.jpg",
"Divorce/lawyer"). Pyxis promises they are encrypted too.

**Limit:** the test looks for the UTF-8 bytes of each name in the vault
folder. Copies the operating system keeps elsewhere (search indexes, recent
files lists, the folder you imported from) are outside what Pyxis controls;
see `docs/THREAT_MODEL.md`.

## Review rule: plaintext never touches disk

This one is app-wide (Rust and the web page), so it's a rule for code review
rather than a property test. Pyxis never writes decrypted file contents,
thumbnails or names to disk, except an export the user asks for (written to
a temporary name and renamed into place).

When reviewing a change, check that it:

* decrypts into memory only (thumbnails and video chunks are RAM caches,
  wiped on Lock), and never into a temp file, cache folder or log;
* serves decrypted media to the window only through the `pyxis://` protocol
  or the loopback video server, both with `Cache-Control: no-store`;
* writes exports only through the export path (temporary name, then rename).

Existing checks: `docs/THREAT_MODEL.md` ("No plaintext on disk from Pyxis
itself"), the container test `encrypted_index_hides_names_and_has_no_sidecars`
(crates/pyxis-core/src/container/tests.rs), the export temp-name test
`export_temp_names_are_unpredictable` (crates/pyxis-app/src/lib.rs), and law
10 above.
