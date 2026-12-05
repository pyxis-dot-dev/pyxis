# Pyxis roadmap

Pyxis is a cross-platform encrypted media vault written in Rust. This document records the goals,
the fixed design decisions, the current status, the known limitations and the plans. It is updated
whenever a feature is completed or a decision changes.

For an overview, start with the [README](README.md).

---

## 1. Goals and non-goals

### Goals

- Encrypt and decrypt files, images and videos with a password.
- Built-in file browser, image viewer and streaming video player.
- **Decrypted data never written to disk** unless the user explicitly exports it.
- Each vault chooses its algorithm: XChaCha20-Poly1305 or AES-256-GCM.
- A versioned format, so new features (like post-quantum key sharing) can be added without breaking existing vaults.
- Runs on Linux, Windows, then mobile.
- Free tools and services only.

### Non-goals (for now)

- No cloud sync or accounts. The vault is just a folder you can sync yourself.
- No hand-rolled crypto. Pyxis only combines well-reviewed crates.
- Not claiming protection against malware on your computer or someone watching your screen.

## 2. Fixed decisions

| Area | Decision | Why |
| --- | --- | --- |
| Language | Rust | Memory safety, mature cryptography crates |
| Crypto | RustCrypto crates (`chacha20poly1305`, `aes-gcm`, `hkdf` + `sha2`), `zeroize` | Reviewed, maintained; no custom primitives |
| Password hashing | Argon2id, parameters stored in the header | Memory-hard; tunable later |
| Key design | Random master key, wrapped by a key from the password | Changing the password re-wraps 32 bytes instead of re-encrypting everything |
| File format | Chunked (64 KiB), STREAM-style, per-chunk authentication | Streaming, seeking, tamper and truncation detection |
| UI | Tauri 2 with plain HTML/JS first | Small, Rust backend, desktop and mobile |
| Dev setup | Arch Linux for development, Windows for testing and packaging | |
| Safety rules | `unsafe` forbidden, clippy clean, rustfmt, tests for every format rule | |

## 3. Architecture

```text
pyxis/
  crates/
    pyxis-core/     crypto + container format (no UI, no direct file-path logic except store.rs)
      lib.rs        Argon2id key derivation, single-blob encrypt/decrypt
      vault.rs      header v3 (key slots, TLV extensions, header MAC), algorithms, path validation
      chunked.rs    chunked authenticated stream, random access reader
      container.rs  authenticated fixed-size page container (vault.pxc), superblocks, index, CRUD, add_batch
      container/    grow, compact, mutate, plan, recover, rekey, tests
      laws.rs       property tests for the ten laws (LAWS.md)
      store.rs      folder layout on disk (vault.pxh, vault.pxc, .pyxis.lock), atomic writes
      cipher.rs     algorithms (XChaCha20-Poly1305 / AES-256-GCM), master key, HKDF subkeys
      ops.rs        file-manager operations: conflicts, move/copy planning, folder markers
      rekey.rs      shared master-key rotation helpers
      tags.rs       user tags, encrypted in the container index
      thumbs.rs     encrypted thumbnail helpers
      quick.rs      Android quick-unlock blob format (PXQU)
      single_file.rs standalone PXSF single-file streaming encryption
      wipe.rs       best-effort wipe of import originals
      kdf.rs        Argon2 strength presets, floors, benchmark and time estimate
      problem.rs    plain-language errors with stable codes for the app and the CLI
    pyxis-cli/      command-line tool (binary `pyxis`)
    pyxis-app/      Tauri desktop and Android app
      src/lib.rs        Tauri commands, app state, progress + cancel, pyxis:// registration
      src/contain.rs    container session, check, recover, grow, compact, media backing
      src/files.rs      file-manager commands (fm_check / fm_apply / fm_undo / fm_mkdir / fm_delete / fm_export)
      src/config.rs     settings.json (auto-lock, remember last vault, container grow, wipe/delete)
      src/panel.rs      Settings, change password, rekey, grow/compact commands, OS drag and drop
      src/errors.rs     AppError {code, message, hint, detail}: what every command fails with
      src/tagcmds.rs    tag commands (tags_add / tags_remove / tags_rename / tags_delete)
      src/strength.rs   Argon2 presets for the page and the off-thread benchmark
      src/import.rs     plans "Add folder" imports (walks folders, never follows symlinks)
      src/importer.rs   verified import and best-effort wipe / Android plain delete
      src/media.rs      pyxis:// image protocol: in-memory decrypt, thumbnails, RAM cache
      src/video.rs      video over HTTP Range: decrypt only requested chunks, chunk LRU cache
      src/vidthumb.rs   desktop video thumbnail capture via ffmpeg over loopback (ffprobe for duration when present)
      src/loopback.rs   locked-down 127.0.0.1 server (thread pool): ffmpeg thumbnails on all desktops; video playback is Linux-only
      src/platform.rs   desktop vs. Android feature rules
      src/mobile.rs     Android Storage Access Framework file opening
      src/picker.rs     Android background-lock guard while system pickers are open
      src/tree.rs       Android SAF folder-tree walker
      src/share.rs      Android share-sheet inbox
      src/relocate.rs   Android sideload vault move
      src/devicesave.rs Android "Save to device" through system pickers
      src/watchdog.rs   Android main-thread delay probe for the diagnostics log
      src/quick/        Android biometric quick-unlock policy, state, Keystore bridge
      ui/               plain HTML/CSS/JS as ES modules (no framework, no build step)
      ui-test/          Node unit tests + headless-Chrome UI tests (not shipped)
```

Rules:

- Crypto code lives only in `pyxis-core`. The CLI and app are thin.
- The UI never receives keys or chooses file paths; Rust opens file pickers and holds the key.
- Every new format feature gets a version/algorithm id and tests for tampering.

## 4. The vault format (current: header version 3)

A summary; the byte-level spec is [docs/FORMAT.md](docs/FORMAT.md).

```text
vault-folder/
  vault.pxh          header (175 bytes with one password, little-endian):
                       0..4 magic PYXH | 4 version (3) | 5..9 flags | 9 algorithm id
                       10..26 vault id | 26..30 page size | 30..34 page count
                       key slots (count, then type | length | body; password slot =
                       Argon2 params, salt, wrap nonce, wrapped master key)
                       TLV extensions | 32-byte HMAC-SHA256 over everything before it
                     The master key is wrapped with the vault's own algorithm under the Argon2id KEK.
  vault.pxc          container file with authenticated fixed-size pages:
                     pages 0..1: superblocks (PXSB)
                     pages 2..N: encrypted logical index (PXCI) and data pages
```

**Algorithms** (chosen per vault at creation, can't change later; the id is in the header):

| id | Algorithm | Wrap nonce (password slot body 29..53, header 67..91) | Per-page key |
| --- | --- | --- | --- |
| 1 | XChaCha20-Poly1305 (default) | random 24 bytes | `HKDF-SHA256(ikm = master, salt = R, info = "pyxis/v1/container-page" ‖ 1 ‖ context)` |
| 2 | AES-256-GCM | random 12 bytes ‖ 12 zero bytes | `HKDF-SHA256(ikm = master, salt = R, info = "pyxis/v1/container-page" ‖ 2 ‖ context)` |

Both algorithms use the same page envelope: a 16-byte random salt `R` in the clear followed by AEAD ciphertext and 16-byte tag. The nonce is all zeros (fresh `R` on every write).

Entry names are validated by `vault::clean_entry_path`:
no empty parts, no leading `/`, no `.`/`..` parts, no backslashes or control characters, max 1024 bytes.

What this protects: contents, file names, integrity, ordering, truncation, swapping pages or slots.
What it does **not** hide: reserved capacity, file timestamps of the container. The full,
byte-level spec is [docs/FORMAT.md](docs/FORMAT.md); attacks and leaks are in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## 5. Status

Status key: ✅ implemented · 🚧 in progress · ⬜ planned · 🧪 experimental (off by default)

### Implemented

#### Core and format (`crates/pyxis-core`)

- ✅ Header version 3 (`vault.pxh`) with key slots, TLV extensions, and HMAC-SHA256 header MAC;
  header-only password change (`passwd`) and crash-safe container rekey (`rekey`) with recovery rules
  for every crash point.
- ✅ Two algorithms, chosen per vault: XChaCha20-Poly1305 (id 1, default) and AES-256-GCM (id 2,
  per-page HKDF key derivation). AES round keys, GHASH key, and derived keys are wiped on drop (`zeroize`).
- ✅ Authenticated container storage (`vault.pxc`, `PXSB` two-slot superblock, `PXCI` v3 encrypted
  index, dummy-filled unused pages, single-writer `.pyxis.lock`), capacity growth in fixed buckets
  (`grow` / `--auto-grow`), compaction (`compact`), integrity check (`check`), and recovery (`recover`).
- ✅ File-manager operations: folder markers for empty folders, move/rename, copy, delete, conflict
  handling, and export with hostile-name cleaning.
- ✅ Encrypted tags in the container index, carried through renames, copies, rekeys, and recovery.
- ✅ Argon2id strength presets (Low 19 MiB/2, Balanced 64 MiB/3 default, High 256 MiB/3, Paranoid
  1 GiB/4) with floors for new settings and a measured time estimate.
- ✅ Single-file streaming encryption (`PXSF`, both algorithms).
- ✅ Best-effort wipe of originals after a verified import (`wipe.rs`).
- ✅ Plain-language errors with stable codes (`problem.rs`) shared by the CLI and the app.
- ✅ A minimum length of 8 characters for new passwords (`MIN_PASSWORD_CHARS`); opening never checks
  it.

#### Command line (`crates/pyxis-cli`)

- ✅ `create` (with `--algorithm`, `--strength`, `--pages`, `--page-size`), `info`, `add` (with
  `--wipe-originals`, `--auto-grow`), `list` (with `--tag`), `extract`, `export`, `mkdir`, `mv`
  (with `--auto-grow`), `cp` (with `--auto-grow`), `rm`, `tag`, `passwd` (with
  `--strength`), `rekey`, `grow`, `compact`, `check`, `recover`, `encrypt`, `decrypt`; progress bars;
  `--password-stdin` for scripts. Errors are printed as "Error / What to do / Details (code)".

#### Desktop app (`crates/pyxis-app`, Tauri 2, plain HTML/CSS/JavaScript)

- ✅ **Browser:** breadcrumbs, folder tree side panel (ARIA tree, virtualised rows, resizable), grid
  and list views, natural sorting, search in a folder or the whole vault, rubber-band selection,
  drag feedback, a layout that keeps the toolbar and selection bar in place and moves secondary
  buttons into a "More" menu below 900 px. On the desktop, folders with more than 120 items use a
  windowed (virtualized) grid or list; smaller folders, and the Android grid, are built in steps
  (60 items first, then 24 at a time).
- ✅ **Images:** the `pyxis://` protocol decrypts in memory only (strict ids, 401 when locked, 100 MiB
  cap, image allowlist without SVG, `no-store`, `nosniff`, at most 3 decodes at once); thumbnails
  are decoded with limits and kept in a 48 MiB RAM-only cache that is dropped on Lock. Viewer with
  zoom, pan, fit/1:1/fill, rotate, fullscreen, info panel, preloading and a configurable slideshow.
- ✅ **Video:** HTTP Range streaming that decrypts only the requested chunks (an 8 MiB RAM-only chunk
  cache). On Linux, WebKitGTK only plays http(s) URLs, so a locked-down loopback server on 127.0.0.1
  feeds the `<video>` element (random port, a 256-bit token per unlock compared in constant time,
  strict Host and Origin checks, CORS headers only for the app page so a canvas can grab a
  video thumbnail, GET/HEAD/OPTIONS, connection limits, stopped on Lock). The
  element always has `loop` set because WebKitGTK otherwise buffers the decrypted video to
  `/var/tmp`; "Loop off" is implemented by the player. Desktop video thumbnails are grabbed with
  the system `ffmpeg` over the same loopback server (a per-video token, valid at most 3 minutes
  and revoked after the grab). If `ffprobe` is also on `PATH`, it is used to pick a better
  thumbnail timestamp; without it, fixed seek points are tried, and a missing `ffprobe` is looked
  up again later. The request header has a 10-second overall deadline. Details:
  threat model §3.
- ✅ **File manager:** selection, context menu, rename, new folder, move and copy (drag and drop, cut
  and paste, "Move to…"), conflict dialog, duplicate, delete with a list of what goes, undo of the
  last instant move, export of files, folders and selections.
- ✅ **Tags:** add and remove on selected files, chips, a tag browser (cloud, search, all/any
  matching), "Manage tags" for renaming and deleting.
- ✅ **Settings & container tools:** auto-lock (idle time, warning, optional lock when hidden),
  remembering the last vault (path only), container growth preference (ask first or auto-grow),
  manual `Grow…` and `Compact…` in About, `Check` and `Recover to new container…` for degraded or
  damaged containers, change password (optionally followed by a rekey), rekey with progress and
  Cancel until commit, "Delete originals after import", keyboard shortcuts, and About. Stored by
  Rust in a versioned `settings.json` (mode 0600, atomic writes).
- ✅ **Import:** files, folders (symlinks skipped, depth limit) and drag and drop, with progress and
  Cancel; partial entries are removed.
- ✅ **Errors and accessibility:** `{code, message, hint, detail}` errors with folded technical details;
  serious errors in an alert box; accessible names on every icon button, "Skip to files", focus
  management, 3:1 control contrast, reduced-motion support and axe-core checks in the UI tests.

#### Android (🚧 experimental; [docs/ANDROID.md](docs/ANDROID.md))

- ✅ Platform rules in Rust (`src/platform.rs`): no overwrite-wipe and no desktop Export (Save to
  device through Android's pickers instead), no Paranoid preset, a free-memory check before unlock,
  lock when the app goes to the background (with a guard while a system picker or the All files
  access screen is open). Sideload builds allow vaults anywhere via All files access
  (`MANAGE_EXTERNAL_STORAGE`) and can Move a vault; Play Store builds keep vaults in app-private
  storage only.
- ✅ Hardening patches (`FLAG_SECURE`, `allowBackup="false"`, backup and data-extraction rules that
  exclude everything), a phone-first UI ([docs/MOBILE-UI.md](docs/MOBILE-UI.md)), Add folder through
  the Storage Access Framework, the share sheet, and an optional plain delete of originals
  (including `MediaStore.createDeleteRequest` for Gallery photos on Android 11+).
- ✅ Quick unlock with biometrics (off by default, Android 9+; [docs/BIOMETRIC.md](docs/BIOMETRIC.md)).
  Quick-unlock files live in app data (`<app data>/quick/<vault id>/`).

#### Testing and CI

- ✅ Rust unit and integration tests (tamper tests for both algorithms, simulated crashes for rekey
  and the move journal, a reference vault fixture that must open and re-encrypt byte for byte),
  property tests for the ten laws in [LAWS.md](LAWS.md) (`proptest`; `PYXIS_LAWS_CASES` raises the
  case count), Node tests for the page logic, headless-Chrome UI scenarios with a mock backend
  ([crates/pyxis-app/ui-test/README.md](crates/pyxis-app/ui-test/README.md)).
- ✅ GitHub Actions: fmt, clippy `-D warnings`, tests and Node tests on Ubuntu and Windows, the UI
  scenarios on Ubuntu, a non-blocking Android `cargo check`, weekly `cargo audit`, Dependabot, actions
  pinned to commit hashes, read-only tokens. Rust and pip caches, cancel-in-progress on a new push,
  and the workflow skipped for docs-only changes. `release-build.yml` builds unsigned desktop
  installers on demand, and `android-apk.yml` builds a signed Android APK on demand.

### Performance

Measured on an 8-core Intel Xeon with AES-NI, an SSD and a warm file cache.

Ciphers (`cargo run --release -p pyxis-core --example cipher_throughput`, 256 MiB in 64 KiB chunks):
XChaCha20-Poly1305 ≈ 770 MiB/s encrypt and 700 MiB/s decrypt; AES-256-GCM ≈ 900 and 800 MiB/s. Both
are far faster than disks or video playback need, so XChaCha20-Poly1305, which is fast without
hardware support, is the default. The `aes` crate uses AES-NI when available and constant-time
software otherwise; on ARM it uses the ARMv8 AES instructions only when built with
`RUSTFLAGS="--cfg aes_armv8"`.

### Planned

#### Core and format

- ⬜ Independent external security review before claiming production security confidence.

#### Windows testing and packaging 🚧

- ⬜ Run the Windows code paths for real: the wipe without hard-link counts or folder fsync, read-only
  files, file locking during renames and deletes, WebView2. So far they are only type-checked
  (`cargo clippy --target x86_64-pc-windows-msvc`) and covered by CI tests.
- ⬜ Try the Windows installers by hand (WebView2, SmartScreen warning, video playback).
- Signed installers are not free, so builds stay unsigned; the SmartScreen warning is documented.

#### App

- ⬜ Multi-step undo (currently only the last instant move or rename).
- ⬜ Archive import (ZIP, 7z, and RAR if a suitable library exists): stream each
  extracted file straight into vault encryption with no plaintext temporary
  files, keep the archive's folder structure as entry prefixes, and refuse path
  traversal, symlinks and archive bombs (limits on entry count, total
  uncompressed size and compression ratio). Which formats and crates to use —
  and whether a license-compatible RAR implementation is available — still
  needs evaluation; this does not assume a free RAR decoder exists. Separate
  from exporting a whole vault as one archive file (see section 7).

#### Android

- ⬜ Try quick unlock on more phones (checklist in [docs/BIOMETRIC.md](docs/BIOMETRIC.md) §5),
  including one with StrongBox.
- ⬜ Try the phone UI on more phones (checklist in
  [crates/pyxis-app/ui-test/README.md](crates/pyxis-app/ui-test/README.md) §13): Back, gestures,
  keyboard, safe areas, large fonts.
- ⬜ Check the Kotlin bridge, share-sheet cold and warm starts and delete per provider on more phones
  (see [docs/ANDROID.md](docs/ANDROID.md)). (`gen/android` is already committed.)
- ✅ Save to device through Android's "Save as" and folder pickers (files and folders; test on a phone).
- iOS needs a Mac and a paid developer account, so it is out of scope while the project uses free
  tools only.

## 6. Known limitations

- **Undo** covers only the last move/rename in the same session (not copies or deletes).
- **Copies run without progress or cancel.** Export and rekey have progress and cancel.
- **Drag and drop inside the window is untested on Windows** (WebView2 with Tauri's native drop handler
  may not deliver HTML5 drags); Cut/Paste, "Move to…" and the context menu work everywhere.
- **Duplicate names are allowed when importing.** Importing the same file twice creates two entries with
  the same path (the file manager itself refuses clashes or asks).
- **The webview's memory can't be wiped from Rust.** While an image is shown, the webview holds the decrypted
  bytes and decoded pixels in its own memory. Pyxis clears every `src` on close and Lock so it *can* free them,
  and sends `Cache-Control: no-store`, but it can't control webview internals (memory caches, GPU textures, swap).
- **Thumbnails** live only in RAM (48 MiB cache) and are dropped on Lock, with encrypted thumbnails
  persisted inside `vault.pxc` when slack allows; each displayed thumbnail is copied into the webview
  like any other image.
- **SVG is intentionally unsupported** (SVG files can contain scripts). HEIC is not supported either.
- **The container index lives in RAM while unlocked** (names and sizes, like the page's list). Its
  plaintext is not in a `Zeroizing` buffer after parsing (`String`s); it's dropped on Lock.
- **Container writes need a writable vault folder.** A degraded container (one superblock invalid) opens
  read-only until recovered with `recover`.
- **Whole-container rollback is not detected.** Restoring an older `vault.pxc` restores its older
  entries and tags without a warning. Tags can't be read or forged without the key. Emoji joined with
  a zero-width joiner are refused in tags.
- **Big vaults rewrite the logical index (`PXCI`)** on each commit inside `vault.pxc`.
- **Images over 100 MiB** aren't shown (export them instead). Very large dimensions (over 20000 px) get no thumbnail.
- **Video codecs depend on the system.** On Linux, WebKitGTK plays what your GStreamer plugins decode: VP9/Opus
  WebM and Theora work out of the box; H.264/AAC MP4 needs `gst-libav` (Arch: `sudo pacman -S gst-libav
  gst-plugins-bad gst-plugins-good`). The AppImage carries its own GStreamer plugins (built on Ubuntu,
  `bundleMediaFramework`), so it plays what those decode; not yet tested on Arch. Windows (WebView2) plays
  roughly what Edge plays. No transcoding.
- **Windows/macOS video is untested.** They use `pyxis://` (`http://pyxis.localhost` on Windows) with Range requests;
  WebView2 might also treat a capped 206 differently or cache media; this needs checking (see "Planned").
- **The temp-file fix relies on WebKit internals** (no download buffering for looping media). A future
  WebKitGTK could change that; re-check after updates with the manual check in
  [crates/pyxis-app/ui-test/README.md](crates/pyxis-app/ui-test/README.md) §6 (`/proc/<pid>/fd`).
- **Closing an H.264 video can freeze the page for a few seconds** (seen with gst-libav 1.26 and software
  rendering: `pause()` blocks inside GStreamer). The viewer hides first so it looks closed at once.
- **The loopback server is reachable by other programs of the same user** (any local process can connect to
  127.0.0.1), but they need the 256-bit token, which only the app's page receives. Local malware running as you could
  read it from memory anyway. Loopback traffic is unencrypted but only root can sniff it.
- **Decrypted video passes through the webview's memory** (and GStreamer's buffers); Pyxis can't wipe those.
- **Video thumbnails need `ffmpeg` on desktop.** Without it the ▶ tile is kept. `ffprobe` is optional
  (better seek points when present). Android grabs a frame in the webview instead.

- **No vault-wide rollback protection.** Every container page and superblock is authenticated, so
  tampering is detected, but rolling the entire `vault.pxc` back to an older copy is not detected
  (see the threat model).
- **A copy of `vault.pxh` made before `passwd` still opens with the previous password** (the master key stays
  the same).
  Mitigated by `rekey`, which only protects what is in the vault **after** it runs: snapshots of
  `vault.pxc` and `vault.pxh` copied before the rekey stay readable with the earlier header and password,
  data already decrypted can't be taken back, and earlier ciphertext may survive in backups, sync history
  and on the disk itself (no secure delete). Rekey keeps the password, so if the CURRENT password leaked,
  run `passwd` and then `rekey`.
- **A rekey must not run while the vault is used elsewhere** (guarded by `.pyxis.lock` on local
  filesystems; do not mutate the same synced folder concurrently from two machines).
- **Minimum password length is only 8 characters** and only length is checked (no strength meter, no
  dictionary check). Existing vaults and files with shorter passwords still open, by design.

- **"Delete originals" is best effort.** On SSDs, journaling or copy-on-write filesystems, snapshots,
  backups, cloud sync and trash folders copies can survive; Pyxis doesn't detect sync or trash folders.
  Without `O_NOFOLLOW` (no `unsafe`) symlink safety is lstat + an identity check of the opened file;
  other programs running as you can still race it. Windows paths (no hard-link count, no folder
  fsync) are untested. See `docs/THREAT_MODEL.md`.
- **Quick unlock (Android) is weaker than the password by design**: it relies on the phone's
  biometric sensor and Keystore. Root can roll its counter file back; a PIN changed to another PIN
  isn't noticed; a password change switches it off (switch it on again); Android 9+ only; tested on
  one phone so far. See `docs/BIOMETRIC.md`.
- **Opening a second vault on Android after locking the first** can stay on the loading empty state
  until the app is restarted.
- **File locking and rename on an exFAT SD card are unverified.**
- **Header version 2 vaults** (pre-release test vaults) no longer open. Index v1/v2 still upgrade to
  v3.

## 7. Feature backlog (ideas, not committed)

Status key: 💭 idea, not committed.

- 💭 **Post-quantum key sharing (ML-KEM)**: share a vault with another person without sharing the password. Format version bump plus a new "key slot" section in the header (several ways to unlock the same master key).
- 💭 **Key files / hardware keys** as a second factor (a key slot using a key file or a YubiKey HMAC).
- 💭 **Recovery key**: a printable one-time recovery code stored as another key slot.
- 💭 **Duress / hidden vault** (plausible deniability). Hard to do honestly; study first.
- 💭 **Import/export whole vault** as a single archive file.
- 💭 **Audio player and PDF/text viewer.**
- 💭 **Sync-friendly design**: tolerate the same vault edited on two devices (conflict handling).
- 💭 **Memory locking** (`mlock`) of the master key. Needs `unsafe` or a vetted crate, so decide deliberately.

## 8. Security checklist (re-checked for every change)

- [ ] No nonce is ever reused with the same key (tests prove uniqueness rules).
      Container pages: fresh 16-byte random salt `R` per write with HKDF-derived page key and zero nonce
      (each key encrypts one envelope). Single files (`PXSF`): id 1 uses 16-byte prefix ‖ chunk counter;
      id 2 derives a per-file HKDF key with chunk counters. Header wraps: fresh salt/KEK per wrap.
- [ ] Key separation: every key has its own HKDF label (`pyxis/v1/header-mac`, `pyxis/v1/container-page`,
      `pyxis/v1/entry-subkey/aes-256-gcm`, `pyxis/v1/single-file`, `pyxis/v1/quick-unlock`); the KEK only wraps.
- [ ] The algorithm id is authenticated (header AAD) and checked against every file before decrypting.
- [ ] Every ciphertext is authenticated, including headers, names, chunk order and the last chunk.
- [ ] No decrypted data written to disk except explicit export (watch caches, thumbnails, temp files, swap, crash dumps).
      Images are served from memory via `pyxis://` with `no-store`. Encrypted thumbnails may persist
      in `vault.pxc`; they are never written to disk in plaintext. Displayed thumbs also live in a
      RAM cache that is dropped on Lock.
      Video: no temp files from Pyxis; WebKitGTK's own `/var/tmp/WebKit-Media-*` buffering is avoided (always-loop),
      re-check after WebKitGTK updates.
- [ ] Local servers (Linux video): 127.0.0.1 only, secret token, Host/Origin checks, CORS only for the app page, stopped on Lock.
- [ ] Keys and passwords live in `Zeroizing` wrappers and are dropped as early as possible.
- [ ] Untrusted input (headers, ids, sizes, file names) is validated before use; limits stop huge allocations.
- [ ] Errors do not leak whether the password or the file was wrong.
- [ ] The UI cannot choose paths, never receives keys, and renders decrypted names as text only.
- [ ] Anything served to the webview is whitelisted by type (no SVG/HTML), size-capped, and refused when locked.
- [ ] Entry names are validated (`clean_entry_path`) so a name can never become a path that escapes a folder.
- [ ] Dependencies are minimal and audited (`cargo audit` runs in CI weekly; `cargo deny` is not set up).
- [ ] Format changes bump the version; header v2 is no longer opened (pre-release test vaults).
      Index v1/v2 still upgrade to v3.
- [ ] Every key has its own HKDF label (page keys, subkeys); no key is used for two purposes.
- [ ] Every write of a standalone file (vault.pxh) is atomic: temp + fsync + rename (+ folder fsync),
      and no temp file survives a failed write.
- [ ] Multi-file operations (rekey) have one atomic commit point and a recovery rule for every crash
      point, tested by simulated crashes; recovery needs no password and is safe to repeat.
- [ ] New passwords go through `new_password_ok` (`MIN_PASSWORD_CHARS`); opening never re-checks them.
- [ ] Nothing derived from secrets is written in the clear (index plaintext, names, sizes) and container
      capacity is padded in fixed buckets.

## 9. Before a public release

- [x] Threat model document: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
- [x] Format specification document: [docs/FORMAT.md](docs/FORMAT.md) (checked by `tests/format_doc.rs`).
- [x] Laws and property tests: [LAWS.md](LAWS.md).
- [x] `SECURITY.md` (GitHub Private Vulnerability Reporting) and `CONTRIBUTING.md`.
- [x] Open-source license: MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`, `[workspace.package]`).
- [x] README states the status plainly: pre-release, no independent audit, keep backups.
- [ ] Turn on GitHub private vulnerability reporting right when the repository goes public.
- [x] CI with tests, clippy, fmt and `cargo audit` (GitHub Actions; Linux + Windows).
- [ ] Ask experienced reviewers to read `vault.rs`, `container.rs` and `chunked.rs` first.
- [ ] No test data with real passwords or personal files in git history.

## 10. Development practice

- Each change is designed, implemented in small steps, tested and documented before it is committed.
- Every line of cryptographic code is reviewed and understood before it is merged; comments explain the why.
- Run the checks in [CONTRIBUTING.md](CONTRIBUTING.md#checks) before each commit.
- Commit messages say what and why, for example: `Add chunked streaming encryption`.

## 11. Quick reference

The CLI commands are in the [README](README.md#cli-quick-start) (and `pyxis <command> --help`), and
desktop usage/shortcuts are in [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

```bash
# Desktop app
cd crates/pyxis-app && cargo tauri dev

# Checks
./test.sh
./test.sh --quick
cargo run --release -p pyxis-core --example cipher_throughput   # MiB/s of both algorithms
```

Viewer keys: ←/→ PageUp/PageDown Home/End · +/− zoom · 0 fit · 1 100% · 2 fill · R / Shift+R rotate ·
F fullscreen · I info · Space slideshow play/pause · Esc (fullscreen → slideshow → close)

Video keys: Space/K play/pause · ←/→ −/+5 s · J/L −/+10 s · ↑/↓ volume · M mute · Home/End start/end ·
PageUp/PageDown previous/next file · F fullscreen · I info · Esc (fullscreen → close)
