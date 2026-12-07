# Pyxis roadmap

Pyxis is a cross-platform encrypted media and document vault built on a pure-Rust cryptographic core
and a Flutter desktop & Android UI. This document records the goals, fixed design decisions,
architecture, current status, known limitations, and backlog.

For an overview, start with the [README](README.md).

---

## 1. Goals and non-goals

### Goals

- Encrypt and decrypt files, photos, videos, PDFs, and archives with a password.
- Built-in file browser, image viewer, PDF reader, streaming video player, and in-vault archive
  manager.
- **Decrypted data never written to disk** unless the user explicitly exports it.
- Each vault chooses its algorithm: XChaCha20-Poly1305 or AES-256-GCM.
- A versioned format, so new features (like post-quantum key sharing) can be added without breaking
  existing vaults.
- Runs on Linux, Windows, macOS, and Android using free tools and services only.

### Non-goals (for now)

- No cloud sync or accounts. The vault is just a folder you can sync yourself.
- No hand-rolled crypto. Pyxis only combines well-reviewed crates.
- Not claiming protection against malware running as your user or someone watching your screen.

---

## 2. Fixed decisions

| Area | Decision | Why |
| --- | --- | --- |
| Core & service | Rust (2024 edition) | Memory safety, mature cryptography crates, zero GC pauses |
| Crypto | RustCrypto (`chacha20poly1305`, `aes-gcm`, `hkdf`, `sha2`, `argon2`), `zeroize` | Reviewed, maintained; no custom primitives |
| Password hashing | Argon2id, parameters stored in the header | Memory-hard; tunable presets |
| Key design | Random 32-byte master key wrapped by a password-derived KEK | Changing the password re-wraps 32 bytes instead of re-encrypting everything |
| Storage format | Authenticated fixed-size container pages (`vault.pxc`) + header v3 (`vault.pxh`) | Hides file count & individual sizes; streaming random access; tamper detection |
| UI & bridge | **Flutter** (`app/`, Dart `^3.14.2`) + `flutter_rust_bridge` v2 (`pyxis-ffi`) + `media_kit` (`libmpv`) | Native desktop & Android UI, zero WebView quirks, direct in-memory video callbacks |
| Safety rules | `unsafe_code = "forbid"` in `pyxis-core`, `pyxis-cli`, `pyxis-service`; narrow `unsafe` only in `pyxis-ffi` C-ABI/JNI; Clippy `-D warnings`; `rustfmt`; 14 property-test laws | Minimizes memory-safety attack surface while keeping zero-copy C/JNI interop |

---

## 3. Architecture

```text
pyxis/
  crates/
    pyxis-core/         cryptography + container format (no UI, unsafe_code = "forbid")
      lib.rs            Argon2id key derivation, single-blob encrypt/decrypt
      vault.rs          header v3 (key slots, TLV extensions, header MAC), algorithms, clean_entry_path (incl. BiDi rejection)
      chunked.rs        chunked authenticated stream, random access reader
      container.rs      authenticated fixed-size page container (vault.pxc), superblocks, index, CRUD, add_batch
      container/        grow, compact, mutate, plan, recover, rekey, tests
      laws.rs           property tests for Laws 1-13 (LAWS.md)
      store.rs          folder layout on disk (vault.pxh, vault.pxc, .pyxis.lock), atomic writes
      cipher.rs         algorithms (XChaCha20-Poly1305 / AES-256-GCM), master key, HKDF subkeys
      ops.rs            file-manager operations: conflicts, move/copy planning, folder markers
      rekey.rs          shared master-key rotation helpers
      tags.rs           user tags, encrypted in the container index
      thumbs.rs         encrypted thumbnail helpers
      quick.rs          Android quick-unlock blob format (PXQU)
      single_file.rs    standalone PXSF single-file streaming encryption
      wipe.rs           best-effort wipe of import originals
      kdf.rs            Argon2 strength presets, floors, benchmark and time estimate
      problem.rs        plain-language errors with stable codes for the app and CLI
    pyxis-cli/          command-line tool (`pyxis`, unsafe_code = "forbid")
    pyxis-service/      UI-agnostic application service layer (unsafe_code = "forbid")
      lib.rs            AppService, Session, progress/cancel, safe_file_name_for
      contain.rs        container session, check, recover, grow, compact, media backing
      files.rs          file-manager commands (fm_check / fm_apply / fm_undo / fm_mkdir / fm_delete / fm_export)
      config.rs         settings.json (auto-lock, remember last vault, container grow, wipe/delete)
      panel.rs          Settings, change password, rekey, grow/compact, OS drag-and-drop
      errors.rs         AppError {code, message, hint, detail}
      tagcmds.rs        tag commands (tags_add / tags_remove / tags_rename / tags_delete)
      strength.rs       Argon2 presets and off-thread benchmark
      import.rs         "Add folder" planner (walks folders, never follows symlinks)
      importer.rs       verified import and best-effort wipe / Android plain delete
      media.rs          in-memory image decrypt, bounded thumbnailer, 48 MiB RAM LRU cache
      video.rs          authenticated Range-read planning for video streams
      avi.rs            pure-Rust RIFF/AVI header pre-validator (anti-polyglot / anti-DoS)
      pdf.rs            pure-Rust hayro PDF viewer & search backend (zero JS/XFA/links)
      archive/          pure-Rust .zip / .7z / .rar codecs, Zip-Slip/bomb guards, ArchiveScratch encrypted spillover
      vidthumb.rs       desktop video thumbnail capture via ffmpeg over loopback (optional ffprobe)
      loopback.rs       locked-down 127.0.0.1 server (ffmpeg thumbnails + fallback; strict 403 on Origin, 405 on OPTIONS)
      platform.rs       desktop vs. Android feature rules and content:// URI scrubbing
      providers.rs      host capability traits (paths, picker, events, share, keystore)
      picker.rs         Android background-lock guard while system pickers are open
      tree.rs           Android SAF folder-tree walker
      share.rs          Android share-sheet inbox
      relocate.rs       Android sideload vault move
      devicesave.rs     Android "Save to device" through system pickers
      watchdog.rs       main-thread lag & lifecycle probe for Diagnostics
      quick/            Android biometric quick-unlock policy, HMAC state, Keystore bridge
      laws.rs           property tests for Laws 11 & 14 (LAWS.md)
    pyxis-ffi/          flutter_rust_bridge v2 adapter (narrow unsafe C-ABI / JNI boundary)
      api.rs            PyxisHandle FFI methods & lifecycle
      dto.rs            serializable DTOs & MediaBytes
      mpv_stream.rs     direct in-memory libmpv mpv_stream_cb_add_ro callbacks (`pyxis://`)
      android_jni.rs    direct Rust <-> Kotlin JNI for Keystore & SAF file descriptors
      providers.rs      desktop & Android HostProviders wiring
  app/                  Flutter desktop & Android app
    lib/                Dart UI (auth, browser, viewer, pdf_viewer, player, archive, container, settings, diagnostics)
    test/               Flutter widget, unit, invariant, and live-FFI integration tests
    android/            directly owned Kotlin & Gradle Android project (MainActivity, QuickUnlockPlugin, PyxisBridge)
    linux/, windows/, macos/  directly owned desktop Flutter runners
```

Rules:

- Crypto code lives only in `pyxis-core`. The CLI, service, and UI are cleanly layered.
- The Flutter UI never receives master or file keys; Rust holds the session and opens native pickers.
- Every new format feature gets a version/algorithm id, `docs/FORMAT.md` updates, and tamper tests.

---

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

**Algorithms** (chosen per vault at creation; authenticated in the header):

| id | Algorithm | Wrap nonce (password slot body 29..53, header 67..91) | Per-page key |
| --- | --- | --- | --- |
| 1 | XChaCha20-Poly1305 (default) | random 24 bytes | `HKDF-SHA256(ikm = master, salt = R, info = "pyxis/v1/container-page" ‖ 1 ‖ context)` |
| 2 | AES-256-GCM | random 12 bytes ‖ 12 zero bytes | `HKDF-SHA256(ikm = master, salt = R, info = "pyxis/v1/container-page" ‖ 2 ‖ context)` |

Both algorithms use the same page envelope: a 16-byte random salt `R` in the clear followed by AEAD
ciphertext and 16-byte tag. The nonce is all zeros (fresh `R` on every write).

Entry names are validated by `vault::clean_entry_path`: no empty parts, no leading `/`, no `.`/`..`
parts, no backslashes, no control characters, no Unicode BiDi overrides or invisible/BOM characters,
max 1024 bytes.

What this protects: contents, file names, integrity, ordering, truncation, swapping pages or slots.
What it does **not** hide: reserved capacity, file timestamps of the container. See
[docs/FORMAT.md](docs/FORMAT.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

---

## 5. Status

Status key: ✅ implemented · 🚧 in progress · ⬜ planned · 🧪 experimental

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
- ✅ Single-file streaming encryption (`PXSF`, both algorithms) and best-effort wipe of import originals
  (`wipe.rs`).
- ✅ Plain-language errors with stable codes (`problem.rs`), minimum 8-character rule for new
  passwords (`MIN_PASSWORD_CHARS`), and Unicode BiDi/invisible-character rejection in
  `clean_entry_path`.

#### Command line (`crates/pyxis-cli`)

- ✅ `create` (`--algorithm`, `--strength`, `--pages`, `--page-size`), `info`, `add`
  (`--wipe-originals`, `--auto-grow`), `list` (`--tag`), `extract`, `export`, `mkdir`, `mv`
  (`--auto-grow`), `cp` (`--auto-grow`), `rm`, `tag` (`add`/`remove`/`list`/`rename`/`delete`),
  `passwd` (`--strength`), `rekey`, `grow`, `compact`, `check`, `recover`, `encrypt`, `decrypt`;
  progress bars; `--password-stdin` for scripts.

#### Desktop & cross-platform app (`app/`, `crates/pyxis-service`, `crates/pyxis-ffi`)

- ✅ **Browser:** adaptive `AppBar` + sidebar/drawer (`Folders` & `Tags` tabs), breadcrumbs, lazy
  `GridView.builder` and `ListView.separated` views, natural sorting, vault/folder search, grid
  density pinch / `Ctrl+Scroll` (`1..5` columns), mouse marquee selection, `Ctrl/⌘+click` and
  `Shift+click` selection.
- ✅ **In-memory image viewer:** raw decrypted bytes returned over FFI (100 MiB cap, SVG/HTML
  refused, bounded 48 MiB RAM thumbnail LRU cache cleared on Lock, max 3 concurrent decodes). Zoom,
  pan, rotate, info panel, and slideshow.
- ✅ **In-memory video player (`media_kit` / `libmpv`):** direct `mpv_stream_cb_add_ro` (`pyxis://`)
  C-ABI streaming reading ≤ 256 KiB authenticated chunks straight from `pyxis-core` into `libmpv`
  RAM (zero temp files, zero sockets for primary playback). Pure-Rust `.avi` RIFF header
  pre-validator (`avi.rs`), per-file demuxer pinning, `libmpv` disk-cache/script hardening, and
  in-player frame capture for thumbnails. Desktop `ffmpeg` thumbnailing (optional `ffprobe`) uses a
  locked-down `127.0.0.1` loopback server (256-bit token, strict `Origin → 403` with zero CORS,
  `OPTIONS → 405`, stopped on Lock).
- ✅ **Pure-Rust in-vault PDF viewer (`hayro`):** renders pages to PNG in Rust memory (`Zeroizing`
  buffer, raw PDF bytes never cross into Dart), Page-1 encrypted gallery thumbnails, password-protected
  PDF support, dark-mode invert, in-vault text search, size/page/pixel caps, zero JS/XFA/external
  links.
- ✅ **Pure-Rust in-vault archive manager (`.zip`, `.7z`, `.rar`):** inspect, compress, and extract
  password-protected ZIP (WinZip AES-256), 7z (LZMA2 + AES-256, encrypted headers), and RAR5
  (AES-256, encrypted headers) inside the vault. Hybrid `Zeroizing` RAM (≤ 32 MiB) + ephemeral
  XChaCha20-Poly1305 encrypted scratch spillover (`0o600`, unlinked on drop), Zip-Slip/symlink/special-node
  skipping, entry-count/depth/size/ratio/decoder-memory caps, and post-commit cleanup.
- ✅ **File manager & tags:** new folder, rename, move, copy, delete with affected-item summary,
  conflict resolution (replace / keep both / skip), toast Undo for the last instant move/rename,
  safe export, and vault-wide tag add/remove/rename/delete.
- ✅ **Settings, lock safety & container tools:** auto-lock (`IdleController`), optional lock on
  minimize/background, automatic route-popping on lock (`popUntil` clears viewers, settings, and
  dialogs), optional "Remember last vault" (path only in `settings.json`, mode `0600`), container
  growth preference, Vault Info & Maintenance (`Grow`, `Compact`, `Check`, `Recover`), change
  password (with optional rekey), standalone rekey, optional best-effort wipe, and in-memory
  Diagnostics log.

#### Android (🧪 experimental; [docs/ANDROID.md](docs/ANDROID.md))

- ✅ Platform rules in Rust (`crates/pyxis-service/src/platform.rs`): no overwrite-wipe, no desktop
  Export (**Save to device** through Android pickers instead), no Paranoid preset, pre-unlock
  free-memory check, background lock via Flutter `WidgetsBindingObserver` (with picker guard).
  Sideload builds allow vaults anywhere via `MANAGE_EXTERNAL_STORAGE` and vault Move; Play Store
  release builds keep vaults in app-private storage only.
- ✅ Hardening (`FLAG_SECURE` before `super.onCreate`, `allowBackup="false"`, restrictive backup and
  data-extraction rules, zero `INTERNET` permission), adaptive Flutter phone UI
  ([docs/MOBILE-UI.md](docs/MOBILE-UI.md)), SAF folder import, share-sheet intake, and optional plain
  delete of originals (including `MediaStore.createDeleteRequest` on Android 11+).
- ✅ Quick unlock with biometrics (off by default, Android 9+; [docs/BIOMETRIC.md](docs/BIOMETRIC.md)),
  communicating directly over Rust ↔ Kotlin JNI (`QuickUnlockPlugin.kt` ↔ `android_jni.rs`) so
  secrets never enter the Dart VM heap.

#### Testing and CI

- ✅ **523 Rust tests** across `pyxis-core`, `pyxis-cli`, `pyxis-service`, and `pyxis-ffi`, including
  all **14 property-test laws** in [LAWS.md](LAWS.md) (`proptest`, configurable via
  `PYXIS_LAWS_CASES`), `format_doc` spec-contract tests, crash-recovery simulations, hostile
  ZIP/7z/RAR/AVI/PDF tests, and C-ABI null/tamper/use-after-drop tests for `mpv_stream.rs`.
- ✅ **Flutter test suite** (`app/test/`): `flutter analyze` + widget, controller, static security
  invariant (`security_and_invariants_test.dart`), PDF/archive UI, media pipeline, and live-FFI
  round-trip tests (`ffi_roundtrip_test.dart`).
- ✅ **GitHub Actions:** `ci.yml` runs Rust fmt/clippy/tests on Ubuntu, Windows, and macOS, Flutter +
  Live FFI on Linux, and a blocking **Android Rust FFI check** (`aarch64-linux-android`). Weekly
  `cargo audit`, Dependabot, commit-pinned actions, read-only tokens, plus manual `release-build.yml`
  and `android-apk.yml` workflows.

### Performance

Measured on an 8-core Intel Xeon with AES-NI, an SSD, and a warm file cache.

Ciphers (`cargo run --release -p pyxis-core --example cipher_throughput`, 256 MiB in 64 KiB chunks):
XChaCha20-Poly1305 ≈ 770 MiB/s encrypt and 700 MiB/s decrypt; AES-256-GCM ≈ 900 and 800 MiB/s. Both
are far faster than disks or video playback need, so XChaCha20-Poly1305, which is fast without
hardware support, is the default. The `aes` crate uses AES-NI when available and constant-time
software otherwise; on ARM it uses ARMv8 AES instructions when built with
`RUSTFLAGS="--cfg aes_armv8"`.

### Planned

#### Core and format

- ⬜ Independent external security review before claiming production security confidence.

#### Windows & macOS runtime verification 🚧

- ⬜ Verify Windows and macOS Flutter desktop bundles on real hardware (video playback via `libmpv`,
  drag-and-drop, best-effort wipe without hard-link counts/folder fsync on Windows, file locking
  during renames/deletes).
- Signed installers are not free, so CI bundles remain unsigned; SmartScreen / Gatekeeper warnings
  are documented.

#### App

- ⬜ Multi-step undo (currently single-step toast Undo for the last instant move or rename).
- ⬜ Expanded browser keyboard shortcuts (e.g., `F2` rename, `Delete`, arrow navigation, `Ctrl+Z`
  undo) and drag-to-move onto folders in Flutter.

#### Android

- ⬜ Test quick unlock across more devices (including StrongBox hardware; see
  [docs/BIOMETRIC.md](docs/BIOMETRIC.md) §5).
- ⬜ Test the adaptive Flutter phone UI, Kotlin bridge, share-sheet cold/warm starts, and per-provider
  deletion across more Android versions and OEMs (see [docs/ANDROID.md](docs/ANDROID.md)).
- iOS requires a Mac and a paid developer account, so it is out of scope while the project uses free
  tools only.

---

## 6. Known limitations

- **Undo** covers only the last instant move/rename in the same session (via the toast Undo button,
  not copies or deletes).
- **Copies run without progress or cancel.** Import, export, archive operations, and rekey have
  progress and cancel.
- **Duplicate names are allowed when importing.** Importing the same file twice creates two entries
  with the same path (the file manager itself refuses clashes or asks).
- **Flutter/GPU and `libmpv` memory cannot be zeroized from Rust.** While media is displayed,
  decoded pixels and video frames live in Flutter's `ImageCache`, GPU textures, or `libmpv` decoder
  buffers. Pyxis wipes its own Rust `Zeroizing` buffers and Dart `Uint8List` LRU caches (`MediaMemoryCache`,
  `PdfPageByteCache`) on eviction and Lock, and clears Flutter's `ImageCache`, but cannot control OS
  swap, hibernation files, or driver/GPU internals.
- **SVG is intentionally unsupported** (SVG can carry scripts). HEIC viewing is not supported.
- **The container index lives in RAM while unlocked** (`String`s in memory, dropped on Lock).
- **Container writes need a writable vault folder.** A degraded container (one superblock invalid)
  opens read-only until recovered with `recover`.
- **No vault-wide rollback protection.** Every container page and superblock is authenticated, so
  tampering is detected, but replacing the entire `vault.pxc` with an older copy is not detected.
  Emoji joined with a zero-width joiner are refused in tags.
- **Big vaults rewrite the logical index (`PXCI`)** on each commit inside `vault.pxc`.
- **Size caps:** Images over 100 MiB aren't shown inline (export instead); very large dimensions
  (> 20,000 px) get no thumbnail; PDFs are capped at 100 MiB desktop / 64 MiB Android and 5,000 pages.
- **Video playback & loopback server:** Primary playback uses `media_kit` (`libmpv`) with in-memory
  `mpv_stream_cb_add_ro` (`pyxis://`) and zero sockets. The desktop loopback server (`127.0.0.1`) is
  only used for optional `ffmpeg` thumbnailing (and as a fallback if `mpv_stream_cb_add_ro` fails);
  it requires a 256-bit constant-time token, rejects any `Origin` with `403` (zero CORS), rejects
  non-`GET`/`HEAD` with `405`, and stops on Lock. Local malware running as your user is out of scope.
- **Video thumbnails on desktop** use optional `ffmpeg` (and `ffprobe` when present); without it,
  video tiles keep the ▶ icon or can be captured manually from inside the video player.
- **A copy of `vault.pxh` made before `passwd` still opens with the previous password** (the master
  key stays the same). Run `rekey` to replace the master key for future commits; snapshots copied
  before the rekey remain readable under the old header and password.
- **Concurrent access:** `.pyxis.lock` prevents two local writers; do not mutate the same synced
  vault concurrently from two machines.
- **Minimum password length is 8 characters** (no strength meter or dictionary check). Existing
  vaults with shorter passwords still open.
- **"Delete originals" is best effort** on SSDs, CoW/journaling filesystems, snapshots, backups,
  cloud sync, and trash folders. Windows wipe paths are untested on hardware.
- **Quick unlock (Android) is weaker than the password by design:** it relies on the device's
  biometric sensor and Keystore, root can roll its counter file back, a password change turns it off,
  and it requires Android 9+. See [docs/BIOMETRIC.md](docs/BIOMETRIC.md).
- **File locking and rename on exFAT SD cards** are unverified.
- **Header version 2 vaults** (pre-release test vaults) no longer open. Index v1/v2 still upgrade to
  v3.

---

## 7. Feature backlog (ideas, not committed)

Status key: 💭 idea, not committed.

- 💭 **Post-quantum key sharing (ML-KEM):** share a vault without sharing the password via a new key
  slot type.
- 💭 **Key files / hardware keys** as a second factor (key file or YubiKey HMAC key slot).
- 💭 **Recovery key:** a printable one-time recovery code stored as another key slot.
- 💭 **Duress / hidden vault** (plausible deniability). Hard to do honestly; study first.
- 💭 **Import/export whole vault** as a single archive file.
- 💭 **Audio player and plain-text viewer.** (In-vault PDF viewing and `.zip`/`.7z`/`.rar` archive
  management are already implemented.)
- 💭 **Sync-friendly design:** tolerate the same vault edited on two devices (conflict handling).
- 💭 **Memory locking (`mlock`)** of the master key.

---

## 8. Security checklist (re-checked for every change)

- [ ] No nonce is ever reused with the same key (enforced by Law 4).
- [ ] Key separation: every key has its own HKDF label (`pyxis/v1/header-mac`,
      `pyxis/v1/container-page`, `pyxis/v1/entry-subkey/aes-256-gcm`, `pyxis/v1/single-file`,
      `pyxis/v1/quick-unlock`); the KEK only wraps.
- [ ] The algorithm id is authenticated (header AAD) and checked before decrypting.
- [ ] Every ciphertext is authenticated, including headers, names, chunk/page order, and EOF.
- [ ] No decrypted data written to disk except explicit export (or encrypted `ArchiveScratch`
      `0o600` spill pages using ephemeral XChaCha20-Poly1305 keys, unlinked on drop).
- [ ] Video streams in memory via `mpv_stream_cb_add_ro` (`pyxis://`); `libmpv` disk caches and
      scripts are disabled; `.avi` headers are pre-validated in pure Rust.
- [ ] Desktop loopback thumbnail server: `127.0.0.1` only, 256-bit constant-time token, strict
      `Host` check, unconditional `Origin → 403` (zero CORS), `GET`/`HEAD` only (`405` otherwise),
      stopped on Lock.
- [ ] Keys and passwords live in `Zeroizing` wrappers and never cross FFI into Dart; Android
      biometric Keystore secrets stay on the direct Rust ↔ Kotlin JNI path.
- [ ] Locking the vault immediately cuts off media/video/PDF/archive streams, wipes RAM caches, and
      pops all pushed Flutter routes/dialogs back to the lock screen.
- [ ] Untrusted input (headers, ids, sizes, paths, AVI/PDF/archive payloads) is validated with hard
      limits before allocation or decoding (Laws 8, 11, 14).
- [ ] Errors never leak whether the password or file was wrong, nor keys/passwords/`content://` URIs.
- [ ] Entry names are validated (`clean_entry_path`) against traversal, control chars, and Unicode
      BiDi/invisible chars.
- [ ] Dependencies are minimal and audited (`cargo audit` runs weekly in CI).
- [ ] Atomic writes for standalone files (`vault.pxh`, `settings.json`); crash-safe single commit
      point for multi-file operations (`rekey`) and container compaction (`compact`, Law 13).

---

## 9. Before a public release

- [x] Threat model document: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
- [x] Format specification document: [docs/FORMAT.md](docs/FORMAT.md) (checked by `tests/format_doc.rs`).
- [x] 14 security laws and property tests: [LAWS.md](LAWS.md).
- [x] `SECURITY.md` (GitHub Private Vulnerability Reporting) and `CONTRIBUTING.md`.
- [x] Open-source license: MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`).
- [x] README states the status plainly: pre-release, no independent audit, keep backups.
- [ ] Turn on GitHub private vulnerability reporting right when the repository goes public.
- [x] CI with tests, clippy, fmt, Flutter + live FFI, Android check, and `cargo audit` (Linux, Windows, macOS).
- [ ] Ask experienced reviewers to read `vault.rs`, `container.rs`, `chunked.rs`, and `mpv_stream.rs` first.
- [ ] Verify no test data with real passwords or personal files in git history.

---

## 10. Development practice

- Design, implement in small steps, test, and document each change before committing.
- Review every line of cryptographic code before merging; comments explain *why*.
- Run the checks in [CONTRIBUTING.md](CONTRIBUTING.md#checks) before each commit.
- Commit messages say *what* and *why*, for example `Add chunked streaming encryption`.

---

## 11. Quick reference

CLI commands are in [README.md](README.md#cli-quick-start) (`pyxis <command> --help`), and full app
usage and shortcuts are in [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

```bash
# Desktop app (build FFI library, then run Flutter)
cargo build -p pyxis-ffi
cd app && flutter run -d linux

# Checks
./test.sh
./test.sh --quick
cargo run --release -p pyxis-core --example cipher_throughput   # MiB/s of both algorithms
```

Photo viewer keys: `←`/`→` prev/next · `+`/`−` zoom · `0` reset · `R` rotate 90° CW · `I` info · `Space` slideshow · `Esc` close

Video player keys: `Space` play/pause · `←`/`→` −/+5 s · `PageUp`/`P`/`Shift+←` prev · `PageDown`/`N`/`Shift+→` next · `F` fullscreen · `Esc` exit fullscreen / close

PDF viewer keys: `←`/`PageUp` prev page · `→`/`PageDown` next page · `Home`/`End` first/last page · `Esc` close search / close
