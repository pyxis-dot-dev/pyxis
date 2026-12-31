# Pyxis roadmap

Pyxis is a cross-platform encrypted media and document vault built on a pure-Rust cryptographic core
and a Flutter UI for desktop, Android, Android TV, and pyxisOS. This document records the goals, fixed
design decisions, architecture, current status, known limitations, and backlog.

For an overview, start with the [README](README.md). To learn how to use Pyxis, read the
[User Guide](docs/USER_GUIDE.md).

---

## 1. Goals and non-goals

### Goals

- Encrypt and decrypt files, photos, videos, audio, PDFs, text/Markdown notes, and archives with a
  password.
- Built-in file browser, image viewer (with pure-Rust EXIF/GPS scrubber), PDF reader, offline
  text/Markdown editor with full-text search, streaming video & audio player, in-vault archive
  manager, disc image browser, and encrypted duplicate finder.
- **Decrypted data never written to disk** unless the user explicitly exports it.
- Each vault chooses its algorithm: XChaCha20-Poly1305 or AES-256-GCM.
- A versioned format, so new features (like recovery keys and post-quantum key sharing) can be added
  without breaking existing vaults.
- Runs on Linux, Windows, Android phones and Android TV, and from a USB stick of its own (pyxisOS),
  using free tools and services only.

### Non-goals (for now)

- No built-in cloud sync or accounts. The vault is just a folder you can sync yourself. The desktop app,
  the phone app, the CLI and pyxisOS stay 100% offline. Only the separate, read-only Android TV app
  connects to a server, and only to one you enter ([Vault Law 19](LAWS.md)).
- No macOS. The Flutter runner in `app/macos/` is left from the start of the project. Nobody builds or
  tests it. No iOS either: it requires a Mac and a paid developer account.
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
| Storage format for synced folders | The same pages in many files that are written once (`packs/`, `roots/`) | A small change uploads about 1 MiB; two devices never change the same file |
| Network | None, except in the separate, read-only Android TV app ([Vault Law 19](LAWS.md)) | What has no network code can't send anything |
| UI & bridge | **Flutter** (`app/`, Dart `^3.14.2`) + `flutter_rust_bridge` v2 (`pyxis-ffi`) + `media_kit` (`libmpv`) | Native desktop & Android UI, zero WebView quirks, direct in-memory video callbacks |
| Safety rules | `unsafe_code = "forbid"` in `pyxis-core`, `pyxis-cli`, `pyxis-service`, `pyxis-disc`; narrow `unsafe` only in `pyxis-mlock` (OS `mlock`/`VirtualLock`) and `pyxis-ffi` (C-ABI/JNI); Clippy `-D warnings`; `rustfmt`; 20 property-test laws | Minimizes memory-safety attack surface while keeping OS key locking and zero-copy C/JNI interop |

---

## 3. Architecture

```text
pyxis/
  crates/
    pyxis-mlock/        tiny OS memory-lock helper (mlock/VirtualLock + zeroize-before-unlock for 32-byte keys)
    pyxis-core/         cryptography + container format (no UI, unsafe_code = "forbid")
      lib.rs            Argon2id key derivation, single-blob encrypt/decrypt
      vault.rs          header v3 (password & recovery Slot 2, EXT_REQUIRE_KEYFILE 0x8001, header MAC), algorithms, clean_entry_path
      recovery.rs       256-bit Crockford Base32 Recovery Key (+ 24-bit checksum) & streaming SHA-256 keyfile digest
      chunked.rs        chunked authenticated stream, random access reader
      container.rs      authenticated fixed-size page container (vault.pxc), superblocks, index, CRUD, add_batch
      container/        grow, compact, merge, mutate, packs, plan, recover, rekey, stamps, tests
      laws.rs           property tests for Laws 1-13 & 15-18 (LAWS.md)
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
      main.rs           arguments, passwords, single files, keyfiles and recovery keys
      container_cli.rs  commands on a vault: create, list, export, mv, cp, rm, tags, rekey, check, recover, ...
      add_cli.rs        `add` for several files and folders
      merge_cli.rs      `merge`
    pyxis-service/      UI-agnostic application service layer (unsafe_code = "forbid")
      lib.rs            AppService, Session, progress/cancel, safe_file_name_for
      contain.rs        container session, check, recover, grow, compact, media backing, encrypted duplicate finder
      files.rs          file-manager commands (fm_check / fm_apply / fm_undo / fm_mkdir / fm_delete / fm_export)
      config.rs         settings.json (auto-lock, list of vaults, container grow, wipe/delete)
      vault_list.rs     which vaults are remembered, pinned and named
      vaults.rs         the start screen's list: add, forget, find, move and delete vaults
      list_lock.rs      a password for that list (vaults.pxsf), also with quick unlock
      panel.rs          Settings, change password, rekey, grow/compact, OS drag-and-drop
      security.rs       Recovery Key create/remove/emergency unlock & Keyfile 2FA session management
      operation.rs      one long operation at a time, each with its own Cancel
      merge.rs          merges a conflict copy or another vault into the open one
      synced.rs         vaults for a synced folder: make, copy from one layout to the other, clean up
      replaced.rs       keeps the open version if a sync app replaced the vault's files
      readonly_unlock.rs  pyxisOS: checks the password before the vault folder becomes writable
      remote/           a vault on a server: copy of its header and roots, page cache, fetch, upload, copy there
      remote/direct/    SFTP, WebDAV and S3 clients (`remote-direct` feature, only in the Android TV app)
      errors.rs         AppError {code, message, hint, detail}
      tagcmds.rs        tag commands (tags_add / tags_remove / tags_rename / tags_delete)
      strength.rs       Argon2 presets and off-thread benchmark
      import.rs         "Add folder" planner (walks folders, never follows symlinks)
      importer.rs       verified import and best-effort wipe / Android plain delete
      media.rs          in-memory image decrypt, bounded thumbnailer, 48 MiB RAM LRU cache
      exif.rs           pure-Rust EXIF/GPS/XMP metadata scrubber (JPEG lossless + orientation-aware, PNG, WebP)
      text.rs           in-vault UTF-8 text & Markdown read/save (<= 16 MiB) and cancellable full-text note search
      video.rs          authenticated Range-read planning for video & audio streams
      avi.rs            pure-Rust RIFF/AVI header pre-validator (anti-polyglot / anti-DoS)
      playlist.rs       refuses text (such as a playlist) that is named like a video or a song
      pdf.rs            pure-Rust hayro PDF viewer & search backend (zero JS/XFA/links; 512 MiB, 64 MiB on Android TV)
      archive/          pure-Rust .zip / .7z / .rar codecs, Zip-Slip/bomb guards, ArchiveScratch encrypted spillover
      disc/             read-only .iso browsing: sector source over VaultEntryReader, member open/read, extract into the vault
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
      laws.rs           property tests for Laws 11, 14 & 19 (LAWS.md)
    pyxis-disc/         own ISO 9660 + Joliet + Rock Ridge reader, El Torito info, DVD title tables (no I/O of its own, unsafe_code = "forbid")
    pyxis-ffi/          flutter_rust_bridge v2 adapter (narrow unsafe C-ABI / JNI boundary)
      api.rs            PyxisHandle FFI methods & lifecycle
      api/calls.rs      what each call may do to a vault, tried out in tests (Law 20)
      dto.rs            serializable DTOs & MediaBytes
      mpv_stream.rs     direct in-memory libmpv mpv_stream_cb_add_ro callbacks (`pyxis://` video & audio)
      android_jni.rs    direct Rust <-> Kotlin JNI for Keystore & SAF file descriptors
      providers.rs      desktop & Android HostProviders wiring
  app/                  Flutter app for desktop, Android, Android TV, and the pyxisOS kiosk
    lib/features/       the screens: auth, browser, viewer, player, disc, container, settings, diagnostics
    lib/core/, lib/media/, lib/platform/, lib/bridge/  theme and backend access, players and caches, platform channels, generated FFI bindings
    lib/tv/             the Android TV screens, for a remote control
    test/               Flutter widget, unit, invariant, and live-FFI integration tests
    android/            directly owned Kotlin & Gradle Android project, with the flavors `phone` and `tv`
    linux/, windows/    directly owned desktop Flutter runners
  pyxis-sysd/           pyxisOS: the system daemon (sticks, vault folders, USB policy, panic lock, TPM phrase)
  systemd/, mkosi/      pyxisOS: units, mounts, and the definition of the image
  third_party/          a copy of `hayro-syntax` with limits on unpacking (see its PYXIS.md)
  scripts/, semgrep/, .github/  build, release and check scripts, static rules, CI
  docs/, pyxisOS/       documentation, and the pyxisOS laws
```

Rules:

- Crypto code lives only in `pyxis-core`. The CLI, service, and UI are cleanly layered.
- The Flutter UI never receives master or file keys; Rust holds the session and opens native pickers.
- Every new format feature gets a version/algorithm id, `docs/FORMAT.md` updates, and tamper tests.

---

## 4. The vault format (current: header version 3)

A summary of the ordinary layout; the byte-level spec is [docs/FORMAT.md](docs/FORMAT.md). A vault for a
synced folder has the same header and the same kind of pages, in `packs/` and `roots/` instead of
`vault.pxc` (§4.5 there).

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
- 🧪 Pack layout for synced folders (`packs/`, `roots/`): files that are written once in place of
  `vault.pxc` (see Phase 5).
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
- ✅ **Printable 256-bit Recovery Key (Header v3 Slot `2`, strictly opt-in):** Crockford Base32 +
  24-bit `pyxis/v1/recovery-checksum`, HKDF `pyxis/v1/recovery-slot`, emergency unlock bypassing
  both forgotten password and lost keyfile, automatic slot revocation on `rekey`, enforced by Law 15.
- ✅ **Optional Keyfile Second Factor (Password + Keyfile 2FA):** streaming `SHA-256(keyfile)` mixed
  via `HKDF-SHA256(..., info = "pyxis/v1/keyfile-kek")`, authenticated critical header TLV flag
  `EXT_REQUIRE_KEYFILE = 0x8001`.
- ✅ **Best-effort OS Master-Key Memory Locking (`crates/pyxis-mlock`):** heap-pinned 32-byte
  `VaultKey` locked via `mlock` (Unix) / `VirtualLock` (Windows), zeroized before unlocking on Drop,
  while keeping `unsafe_code = "forbid"` across `pyxis-core`, `pyxis-service`, and `pyxis-cli`.

#### Command line (`crates/pyxis-cli`)

- ✅ **Vaults:** `create` (`--algorithm`, `--strength`, `--pages`, `--page-size`; `--synced`, `--no-padding`,
  `--large`), `info` (shows Keyfile 2FA & Recovery Key status; `--check-index`), `convert` (`--to synced|single`).
- ✅ **Files:** `add` (`--into`, `--on-conflict`, `--auto-grow`, `--wipe-originals`), `list` (`--tag`), `extract`,
  `export`, `mkdir`, `mv` and `cp` (`--on-conflict`, `--auto-grow`), `rm`, `tag`
  (`add`/`remove`/`list`/`rename`/`delete`).
- ✅ **Passwords and keys:** `passwd` (`--strength`), `rekey`, `keyfile generate`, `recovery
  create|remove|unlock` (`--keep-recovery`), and `--keyfile <PATH>` for every command.
- ✅ **Maintenance:** `grow`, `compact`, `check`, `recover` (`--include-partial`), `merge` (`--dry-run`,
  `--other-keyfile`).
- ✅ **Single files:** `encrypt`, `decrypt`. Progress bars, and `--password-stdin` for scripts.

#### Desktop & cross-platform app (`app/`, `crates/pyxis-service`, `crates/pyxis-ffi`)

- ✅ **Browser & Command Palette:** adaptive `AppBar` + sidebar/drawer (`Folders` & `Tags` tabs),
  breadcrumbs, lazy `GridView.builder` and `ListView.separated` views, natural sorting, vault/folder
  search, grid density pinch / `Ctrl+Scroll` (`1..5` columns), mouse marquee selection (with
  scrollbar-gutter guard), `Ctrl+click` and `Shift+click` selection, **desktop right-click context
  menus** (item, multi-selection, and empty canvas; auto-deselects temporary single-item selection
  on dismiss), global **`Ctrl+K` Command Palette** (fuzzy jump across files, folders,
  `#tags`, actions, and live full-text note search), and desktop keyboard shortcuts (`Ctrl+N`,
  `Ctrl+Shift+N`, `Ctrl+A`, `Ctrl+Z`, `F2`, `Delete`, `Backspace`, `Esc`).
- ✅ **Themes & visual polish:** Persistent **Dark / Light / System** modes with four dark
  palettes (Midnight Slate, AMOLED Pure Black, Nord Arctic, Graphite), two light palettes
  (Daylight, Warm Paper), 7 WCAG AAA accent presets (Blue, Emerald, Violet, Amber, Rose, Teal,
  Coral) plus a validated custom `#RRGGBB` accent, UI density / text-size / reduced-motion
  options, propagated cleanly through `PyxisPalette` `ThemeExtension`, shared-element `Hero` photo
  transitions, subtle mobile haptics, and native mobile bottom sheets (`< 680 px`).
- ✅ **In-memory image viewer & EXIF/GPS scrubber:** raw decrypted bytes returned over FFI (100 MiB
  cap, SVG/HTML refused, bounded 48 MiB RAM thumbnail LRU cache cleared on Lock, max 3 concurrent
  decodes). Zoom, pan, rotate, info panel, slideshow, and on-demand pure-Rust **EXIF/GPS/XMP
  metadata scrubber** (`exif.rs`: lossless stripping for upright JPEG, PNG, and WebP; orientation-preserving
  decode/re-encode for EXIF-rotated JPEGs; atomic in-place `Container::replace_content` keeping
  EntryId & tags).
- ✅ **In-memory video player (`media_kit` / `libmpv`):** direct `mpv_stream_cb_add_ro` (`pyxis://`)
  C-ABI streaming reading ≤ 256 KiB authenticated chunks straight from `pyxis-core` into `libmpv`
  RAM (zero temp files, zero sockets for primary playback). Pure-Rust `.avi` RIFF header
  pre-validator (`avi.rs`), per-file demuxer pinning, `libmpv` disk-cache/script hardening, and
  in-player frame capture for thumbnails. Desktop `ffmpeg` thumbnailing (optional `ffprobe`) uses a
  locked-down `127.0.0.1` loopback server (256-bit token, strict `Origin → 403` with zero CORS,
  `OPTIONS → 405`, stopped on Lock).
- ✅ **In-memory audio player (`media_kit` / `libmpv`):** `.mp3`, `.flac`, `.ogg`, `.opus`, `.wav`,
  `.m4a`, `.aac`, `.wma` streamed straight from `vault.pxc` into `libmpv` RAM via `pyxis://` with a
  persistent docked mini-player bar in `VaultShell` and expandable **Now Playing** sheet (folder
  queue, shuffle, repeat off/all/one, `0.75×`–`2×` playback speed), auto-pause when opening video,
  and immediate stop & wipe on Lock.
- ✅ **Pure-Rust in-vault PDF viewer (`hayro`):** renders pages to PNG in Rust memory (`Zeroizing`
  buffer, raw PDF bytes never cross into Dart), Page-1 encrypted gallery thumbnails (up to 100 MiB
  desktop / 64 MiB Android), password-protected PDF support, dark-mode invert, in-vault text search,
  **512 MiB** cap on desktop and Android phones (guarded by dynamic `2× size + 128 MiB`
  `MemAvailable` RAM headroom check) / **64 MiB** on Android TV, 5,000-page & pixel caps, zero JS/XFA/external links.
- ✅ **Offline in-vault Text & Markdown editor + full-text search:** create (`+ → New text note…` /
  `Ctrl+N`) and edit UTF-8 `.txt`, `.md`, `.json`, `.yaml`, `.toml`, `.csv`, and code/config files up
  to **16 MiB** (NUL-byte/binary rejection). Edit / Split / Preview Markdown rendering (100% offline,
  zero external images or link launches), Find & Replace (`Ctrl+F` / `Ctrl+H`), atomic in-place saves
  via `Container::replace_content` (preserving EntryId & tags), and live encrypted full-text note
  search via `Ctrl+K` jumping straight to the matching line and query.
- ✅ **Pure-Rust in-vault archive manager (`.zip`, `.7z`, `.rar`):** inspect, compress, and extract
  password-protected ZIP (WinZip AES-256), 7z (LZMA2 + AES-256, encrypted headers), and RAR5
  (AES-256, encrypted headers) inside the vault. Extraction streams each member straight into vault
  pages (no staging copy); creation uses hybrid `Zeroizing` RAM (≤ 32 MiB) + ephemeral
  XChaCha20-Poly1305 encrypted scratch spillover (`0o600`, unlinked on drop), Zip-Slip/symlink/special-node
  skipping, entry-count/depth/size/ratio/decoder-memory caps, and post-commit cleanup.
- ✅ **Read-only disc images (`.iso`) in the vault:** own ISO 9660 + Joliet + Rock Ridge reader
  (`crates/pyxis-disc`), a disc browser with volume details, folder navigation and sizes, in-RAM
  previews of pictures, text and PDFs, videos played straight from the disc, DVD-Video by title, and
  extraction of the whole disc or a selection into the vault. Entry/depth/metadata/claimed-size caps,
  Law 11 name sanitizing and the Law 14 fuzz law cover the parser. Still to come: playing audio
  straight from a disc, and UDF.
- ✅ **File manager & tags:** new folder, rename, move, copy, delete with affected-item summary,
  conflict resolution (replace / keep both / skip), toast / `Ctrl+Z` Undo for the last instant
  move/rename, safe export, and vault-wide tag add/remove/rename/delete.
- ✅ **Settings, lock safety & container tools:** auto-lock (`AutoLockController`), optional lock on
  minimize/background, automatic route-popping on lock (`popUntil` clears viewers, settings, and
  dialogs), unsaved notes kept in the vault as a new file, **30-second auto-clearing clipboard**
  (`SecureClipboardController`, wiped immediately on
  Lock, wired into Recovery Key reveal and Text/Markdown editor), **Recovery Key** one-time reveal &
  emergency unlock dialogs, **Keyfile 2FA** controls on Create/Unlock/Settings, live master-key
  `mlock`/`VirtualLock` status in About Pyxis, the start screen's list of vaults
  (add, pin, rename, find, move, remove, delete; paths and names in `settings.json`, mode `0600`, or
  under a password of its own in `vaults.pxsf`), container growth preference, Vault Info & Maintenance (`Grow`,
  `Compact`, `Check`, `Recover`, and **Encrypted Duplicate Finder** using size pre-filter +
  streaming ephemeral-keyed `HMAC-SHA256`), change password (with optional rekey), standalone rekey,
  optional best-effort wipe, and in-memory Diagnostics log.
- ✅ **Merging and synced folders:** merge a conflict copy or another vault, and 🧪 vaults for a synced
  folder (Phase 5 below).

#### Android (🧪 experimental; [docs/ANDROID.md](docs/ANDROID.md))

- ✅ Platform rules in Rust (`crates/pyxis-service/src/platform.rs`): no overwrite-wipe, no desktop
  Export (**Save to device** through Android pickers instead), no Paranoid preset, pre-unlock
  free-memory check, background lock via Flutter `WidgetsBindingObserver` (with picker guard).
  Sideload builds allow vaults anywhere via `MANAGE_EXTERNAL_STORAGE` and vault Move; Play Store
  release builds keep vaults in app-private storage only.
- ✅ Hardening (`FLAG_SECURE` before `super.onCreate`, `allowBackup="false"`, restrictive backup and
  data-extraction rules, zero `INTERNET` permission), adaptive Flutter phone UI
  ([docs/MOBILE-UI.md](docs/MOBILE-UI.md)) with compact single-row toolbar, clean Photo Viewer HUD,
  mobile bottom sheets, **double-back-to-exit** at vault root (2 s confirmation), SAF folder import,
  share-sheet intake, and optional plain delete of originals (including
  `MediaStore.createDeleteRequest` on Android 11+).
- ✅ Quick unlock with biometrics (off by default, Android 9+; [docs/BIOMETRIC.md](docs/BIOMETRIC.md)),
  communicating directly over Rust ↔ Kotlin JNI (`QuickUnlockPlugin.kt` ↔ `android_jni.rs`) so
  secrets never enter the Dart VM heap.
- 🧪 **Vaults on a server, through another app** such as SFTP-SAF: look at them (since 0.3.0), change them
  (since 0.4.0), and copy a vault from the phone there. Pyxis itself still has no permission for the network.
  Changing the password, checking and cleaning up such a vault need a computer.

#### Android TV (🧪 experimental; [docs/ANDROID-TV.md](docs/ANDROID-TV.md))

- ✅ A separate app (`dev.pyxis.tv`, since 0.3.0) that only reads: photos and slideshows, videos, and music,
  by folder or tag, with a remote control.
- ✅ Vaults on a USB drive (both layouts), and vaults for a synced folder on a server over SFTP, WebDAV
  (HTTPS), or S3. The login is kept encrypted with a key in the Android Keystore, or asked every time.
- ✅ The only Pyxis program with network code. The Cargo features `remote-direct` and `android-tv` keep that
  code out of all others, and CI checks it (Vault Law 19).
- ⬜ Real TVs: only an emulator test so far. The checklist is in
  [docs/ANDROID-TV.md](docs/ANDROID-TV.md#9-what-is-tested-and-what-is-not-yet).

#### pyxisOS ([pyxisOS/README.md](pyxisOS/README.md))

- ✅ A signed image that starts from a USB stick, runs from memory, and shows only Pyxis: Secure Boot,
  dm-verity, no network, no swap, no writing to the PC's disks, a USB allow-list, a panic hotkey, and a phrase
  that shows whether the stick is still yours.
- ✅ The [security findings](pyxisOS/REMEDIATION.md) are fixed and checked on the real image, except one that is
  partly done (H1: the drivers for the sticks' file systems still run in the kernel).
- ⬜ Vaults for a synced folder. pyxisOS refuses them with a message.
- Not in the releases: the image has to be built and signed by whoever uses it
  ([pyxisOS/BUILDING.md](pyxisOS/BUILDING.md)).

#### Testing and CI

- ✅ **Rust test suite** across `pyxis-mlock`, `pyxis-core`, `pyxis-cli`, `pyxis-service`, `pyxis-disc`, and `pyxis-ffi`, including
  all **20 property-test laws** in [LAWS.md](LAWS.md) (`proptest`, configurable via
  `PYXIS_LAWS_CASES`), `format_doc` spec-contract tests, crash-recovery simulations, hostile
  ZIP/7z/RAR/AVI/PDF/ISO tests, EXIF scrubber, full-text note search, encrypted duplicate finder,
  Recovery Key + Keyfile 2FA E2E tests, and C-ABI null/tamper/use-after-drop tests for `mpv_stream.rs`.
- ✅ **Flutter test suite** (`app/test/`): `flutter analyze` + widget, controller, static security
  & theme invariant (`security_and_invariants_test.dart`), PDF/archive/text/audio/EXIF/duplicate UI,
  media pipeline, and live-FFI round-trip tests (`ffi_roundtrip_test.dart`, auto-detecting
  `libpyxis_ffi.so` when `PYXIS_FFI_LIB` is unset).
- ✅ **GitHub Actions** (what each does is in [CONTRIBUTING.md](CONTRIBUTING.md)):
  - `ci.yml`, on every PR, runs what the change can break: Rust fmt/clippy/tests and Flutter + Live FFI on Linux
    and Windows, the Rust code for Android and for the TV app's network, the finished Android apps with their
    permissions, and the Semgrep rules.
  - `android-emulator.yml` uses the phone app and the TV app on emulators, `pyxisos-gate.yml` builds and boots
    the pyxisOS image, and `audit.yml` runs `cargo audit`: each weekly, and on PRs that touch their files.
  - `release.yml` builds the downloads for a version tag as a draft release. `release-build.yml` and
    `android-apk.yml` build test versions by hand.
  - Dependabot, commit-pinned actions, and read-only tokens.

### Performance

Measured on an 8-core Intel Xeon with AES-NI, an SSD, and a warm file cache.

Ciphers (`cargo run --release -p pyxis-core --example cipher_throughput`, 256 MiB in 64 KiB chunks):
XChaCha20-Poly1305 ≈ 770 MiB/s encrypt and 700 MiB/s decrypt; AES-256-GCM ≈ 900 and 800 MiB/s. Both
are far faster than disks or video playback need, so XChaCha20-Poly1305, which is fast without
hardware support, is the default. The `aes` crate uses AES-NI when available and constant-time
software otherwise; on ARM it uses ARMv8 AES instructions when built with
`RUSTFLAGS="--cfg aes_armv8"`.

### Planned (Phased Roadmap)

#### Phase Summary

| Phase | Scope | Status |
| :--- | :--- | :--- |
| **Phase 1 — Polish & Quick Wins** | AMOLED & 4 WCAG AAA accent presets · `Ctrl+K` Command Palette · Desktop browser shortcuts · Hero gallery transitions · Mobile bottom sheets & haptics · Auto-detect `libpyxis_ffi.so` in `flutter test` | ✅ Completed |
| **Phase 2 — Complete Media, Search & Privacy** | In-Vault Audio Player (mini-player + `pyxis://`) · Desktop right-click context menus · Full-text search across notes/Markdown · Pure-Rust EXIF/GPS privacy scrubber · Encrypted duplicate finder | ✅ Completed |
| **Phase 3 — Cryptographic Superpowers** | Printable 256-bit Recovery Key (Header v3 Slot `2` + Law 15) · Optional Keyfile 2FA · Master-key `mlock`/`VirtualLock` + 30 s auto-clearing clipboard | ✅ Completed |
| **Phase 4 — Resilience & Workflow** | One-Click Verified Encrypted Backup · Multi-step Session Undo/Redo (`Ctrl+Z`/`Ctrl+Shift+Z`) · Drag-to-Move onto folders & sidebar · Opt-in Strip EXIF on Import | ⬜ Planned |
| **Phase 5 — Cloud-Friendly Sync** | Swap guard · Change stamps · Sync-Conflict Vault Merger · Write-once packs for Google Drive / OneDrive / Nextcloud / Syncthing · Automatic merge and cleanup | ✅ Completed (vaults for a synced folder are 🧪 experimental) |
| **Phase 6 — Moonshots** | Android Direct-to-Vault Camera & Voice Memo Capture (zero `/DCIM`/MediaStore leak) · Post-Quantum Hybrid Sharing (Header v3 Slot `3`, ML-KEM-768 + X25519) | ⬜ Planned |

#### Phase 3 — Cryptographic Superpowers ✅

- ✅ **Printable 256-bit Recovery Key (Header v3 Key Slot Type `2`):**
  - Strictly opt-in 256-bit random recovery secret formatted as 14 Crockford Base32 groups with a
    24-bit `pyxis/v1/recovery-checksum` (`PYXIS-XXXX-XXXX-...`, immune to `0/O` & `1/I/L` confusion).
  - Wraps the 32-byte master key in Key Slot Type `2` using the vault's AEAD + HKDF label
    `pyxis/v1/recovery-slot`, authenticated by the header MAC.
  - Supports `unlock_with_recovery_key` (bypassing both forgotten password and lost keyfile and
    atomically setting a new password), automatic slot revocation on `rekey`, one-time reveal +
    emergency unlock dialogs in Flutter, `pyxis recovery create|remove|unlock` in CLI, and **Law 15**
    verifying tamper detection, wrong-key refusal, and revocation on `rekey`.
- ✅ **Optional Keyfile Second Factor (Password + Keyfile):**
  - Mixes `HKDF-SHA256(ikm = argon2_kek, salt = SHA256(keyfile_bytes), info = "pyxis/v1/keyfile-kek")`
    when a keyfile is attached, recording the critical header TLV flag `EXT_REQUIRE_KEYFILE = 0x8001`
    (0-byte value) so Pyxis gives a clear unlock hint without revealing which file it is.
  - Supported across Create / Unlock / Settings UI and CLI (`--keyfile`, `pyxis keyfile generate`).
- ✅ **Master-Key `mlock` / `VirtualLock` & Auto-Clearing Clipboard:**
  - Best-effort OS memory locking (`crates/pyxis-mlock`: `mlock` on Unix, `VirtualLock` on Windows,
    zeroized before unlocking on Drop) for the 32-byte `VaultKey` with live status in Settings → About.
  - 30-second auto-clearing clipboard (`SecureClipboardController`, wiped immediately on Lock) for
    Recovery Key copies and Text/Markdown editor secure copies.

#### Immediate Follow-Ups & Known Bugs ⬜

- ⬜ **Fix in-vault audio playback protocol error:** Playing audio files currently fails with
  *"the protocol is either unsupported, or was disabled at compile time"* (check `pyxis://`
  `mpv_stream_cb_add_ro` protocol registration / `audio_controller.dart` `libmpv` player attach).
  Probably fixed since tracks load without a temporary playlist file (`f989b10`). Play one on each
  platform, then remove this entry.
- ⬜ **Keyfile 2FA optional Rekey checkbox:** Add an **"Also replace master key (Rekey)"** checkbox
  with a short explainer on the Settings **Keyfile Second Factor (2FA)** card (matching **Change
  password**), so users replacing or adding a keyfile on a vault with older `vault.pxh` backups can
  rotate the master key in one step.
- ✅ **Persistent & more robust theming / theme settings:** Appearance choices now persist in
  `settings.json` and survive restarts and lock/unlock: Dark / Light / System-follow mode, curated
  dark palettes (Midnight Slate, AMOLED Pure Black, Nord Arctic, Graphite), light palettes (Daylight,
  Warm Paper), seven WCAG AAA accent presets plus a validated custom `#RRGGBB` accent, UI density,
  text size, and reduced motion — all editable from a dedicated **Appearance & Theme** screen with a
  live preview.

#### Phase 4 — Resilience & Workflow ⬜

- ⬜ **One-Click Verified Encrypted Backup:**
  - Copy an encrypted vault snapshot (`vault.pxh` + `vault.pxc`) to a chosen backup folder/USB drive
    with byte-for-byte hash verification, progress, and cancel — without decrypting a single byte.
- ⬜ **Multi-Step Session Undo/Redo Stack (`Ctrl+Z` / `Ctrl+Shift+Z`):**
  - Upgrade single-step toast Undo into a session-scoped undo/redo stack for moves, renames, folder
    creation, and tag changes (wiped immediately on Lock).
- ⬜ **Drag-to-Move onto Folders & Expanded Keyboard Navigation:**
  - Drag files or multi-selected items directly onto folder tiles or sidebar tree nodes to move via
    `fmCheck` + `fmApply`, plus arrow-key focus navigation + `Enter` to open in the browser.
- ⬜ **Opt-In Strip EXIF/GPS on Import:**
  - Settings toggle to automatically run the pure-Rust EXIF scrubber (`exif.rs`) on imported
    JPEG/PNG/WebP photos before encrypting them into `vault.pxc`.

#### Phase 5 — Cloud-Friendly Sync ✅

- ✅ **Swap guard:** every save first checks that `vault.pxc` on the disk is still the version that is
  open. If a sync app replaced it, the save is refused instead of being lost, and the open version can
  be kept as a separate vault.
- ✅ **Change stamps:** the encrypted index records which session made the last change to each file's
  content, name and tags, and which changes a copy has seen. A merge can so tell a deleted file from
  one that never arrived ([docs/FORMAT.md](docs/FORMAT.md) §4.4).
- ✅ **Sync-Conflict Vault Merger:** `pyxis merge` and the app's **Merge Another Copy** screen take the
  changes of another copy into the open vault, in one commit and without writing anything decrypted.
  - Finds the conflict copies a sync app left in the vault folder. Another vault folder works too, also
    with a password of its own.
  - If both copies changed a file, both versions stay, next to each other. The app shows them and lets
    you keep only one. Deleted files stay deleted (Vault Law 16 in [LAWS.md](LAWS.md)).
  - Never changes or deletes the other copy.
- 🧪 **Write-once packs (Google Drive / OneDrive / Nextcloud / iCloud / Syncthing friendly):** an opt-in
  layout for new vaults (`pyxis create --synced`, **For a synced folder** in the app).
  - Pyxis stays **100% offline**: users sync the vault folder themselves.
  - Each save adds new files and never changes an old one ([docs/FORMAT.md](docs/FORMAT.md) §4.5). So a
    sync app uploads only what is new, and two devices never get a conflict over the same file.
  - Measured on a vault with 750 MiB of files: a sync app uploads **1 MiB** for an edited note, a rename or
    a deleted photo, and about 5 MiB for a new photo of 3 MB with its preview. The same changes to a
    `vault.pxc` of 1 GiB upload 12 to 23 MiB if the app sends only changed blocks of 4 MiB, and 1 GiB if
    it sends whole files.
  - A folder that is only partly synced opens at a state that was saved, or not at all (Vault Law 17 in
    [LAWS.md](LAWS.md)), and Pyxis says that something is still missing.
  - Padding hides how full the vault is. That is on by default, and adds one larger upload now and then.
  - What several devices saved at the same time is merged by the rule above, without copying any data.
  - On Android, such a vault can stay on a server. Pyxis opens it through another app that connects there
    (SFTP-SAF, for example), downloads only what is looked at, uploads only what is changed, and still has no
    permission for the network. A vault on the phone can be copied straight there. Changing its password and
    cleaning it up need a computer ([docs/ANDROID.md](docs/ANDROID.md)).
  - `pyxis convert` and **Copy into a new vault…** in the app copy a vault from one layout to the other, or
    into one of the same kind with a new master key.
  - Up to 1 TiB, or 4 TiB if it is made for that (`--large`, **For more than 1 TiB**). Measured with the
    file list of a vault of 4.2 TB and empty files in place of its packs: it opens in 0.3 s and saves a small
    change in 1.0 to 1.4 s, with 0.6 to 0.8 GB of memory.
  - Rewritable shards of 16–32 MiB, which were planned here first, did not pass a simulation: most
    vaults that were half synced or changed on two devices could not be read any more.
  - Not yet on pyxisOS, which refuses these vaults with a message.
- 🧪 **Automatic merge and cleanup** of vaults for a synced folder:
  - Unlocking the vault in the app, and each command that changes it, first merges what several devices
    saved. If two of them changed one file, both versions stay and Pyxis names them. What arrives while the
    vault is open is offered, not merged unasked.
  - Each save puts what is left in old packs into the room its last pack has left, which costs no upload.
    Packs that nothing needs are deleted after 30 days, or at once with **Clean up now…** /
    `pyxis compact`.
  - A device can be away for any time and still merge what it has changed. Three devices that sync in any
    order, with weeks in between and wrong clocks, never lose a file by it (Vault Law 18 in
    [LAWS.md](LAWS.md)).

#### Phase 6 — Moonshots ⬜

- ⬜ **Android Direct-to-Vault Camera & Voice Memo Capture:**
  - Snap a photo or record a voice memo directly into Rust RAM → `vault.pxc` without **ever**
    writing to `/DCIM`, `MediaStore`, or cloud photo backups (ideal for IDs, passports, recovery
    codes, and private voice notes).
- ⬜ **Post-Quantum Hybrid Sharing (Header v3 Key Slot Type `3`):**
  - Combine **ML-KEM-768** (FIPS 203, pure Rust `ml-kem`) + **X25519** hybrid KEM to wrap the vault
    master key for a recipient's public key in Key Slot Type `3`, enabling password-free vault
    sharing over sync folders or removable drives.

#### Verification & Platform QA 🚧

- ⬜ **Independent external security review** before claiming production security confidence.
- ⬜ **Windows hardware verification:** test the Flutter desktop bundle on real Windows
  hardware (video/audio playback via `libmpv`, drag-and-drop, best-effort wipe without
  hard-link counts/folder fsync on Windows, file locking during renames/deletes). Signed installers
  are not free, so CI bundles remain unsigned; the SmartScreen warning is documented.
- ⬜ **Android multi-device QA:** test quick unlock across more devices (including StrongBox
  hardware; see [docs/BIOMETRIC.md](docs/BIOMETRIC.md) §5) and verify the adaptive Flutter phone UI,
  Kotlin bridge, share-sheet cold/warm starts, and per-provider deletion across more Android versions
  and OEMs (see [docs/ANDROID.md](docs/ANDROID.md)).
- ⬜ **Android TV on real devices:** the checklist in
  [docs/ANDROID-TV.md](docs/ANDROID-TV.md#9-what-is-tested-and-what-is-not-yet).

---

## 6. Known limitations

- **Undo** covers only the last instant move/rename in the same session (via the toast Undo button or
  `Ctrl+Z`, not copies or deletes; multi-step undo/redo is planned in Phase 4).
- **Copies run without progress or cancel.** Import, export, archive operations, and rekey have
  progress and cancel.
- **Duplicate names are allowed when importing in the app.** Importing the same file twice creates two entries
  with the same path (the file manager itself refuses clashes or asks, and so does `pyxis add`). Use **Vault
  Info & Maintenance → Scan for duplicates** to detect identical copies and reclaim space with **Compact**.
- **Flutter/GPU and `libmpv` memory cannot be zeroized from Rust.** While media is displayed,
  decoded pixels and video frames live in Flutter's `ImageCache`, GPU textures, or `libmpv` decoder
  buffers. Pyxis wipes its own Rust `Zeroizing` buffers and Dart `Uint8List` LRU caches (`MediaMemoryCache`,
  `PdfPageByteCache`) on eviction and Lock, and clears Flutter's `ImageCache`, but cannot control OS
  swap, hibernation files, or driver/GPU internals.
- **SVG is intentionally unsupported** (SVG can carry scripts). HEIC is shown only
  on Android 9 and later, and AVIF on Android 12 and later: the computer versions of Flutter have no decoder for them.
- **The container index lives in RAM while unlocked** (`String`s in memory, dropped on Lock).
- **Container writes need a writable vault folder.** A degraded container (one superblock invalid)
  opens read-only until recovered with `recover`.
- **No vault-wide rollback protection.** Every container page and superblock is authenticated, so
  tampering is detected, but replacing the entire `vault.pxc` with an older copy is not detected.
- **Tag character restrictions.** Emoji joined with a zero-width joiner are refused in tags.
- **Big vaults rewrite the logical index (`PXCI`)** on each commit inside `vault.pxc`.
- **Size caps:** Images over 100 MiB aren't shown inline (export instead); very large dimensions
  (> 20,000 px) get no thumbnail; PDFs are capped at **512 MiB** on desktop and Android phones
  (guarded by a dynamic `2× size + 128 MiB` `MemAvailable` RAM headroom check) / **64 MiB** on
  Android TV and 5,000 pages
  (background Page-1 cover thumbnails are capped at 100 MiB desktop / 64 MiB Android); text/Markdown
  files are capped at **16 MiB**.
- **Video & audio playback & loopback server:** Primary video and audio playback uses `media_kit`
  (`libmpv`) with in-memory `mpv_stream_cb_add_ro` (`pyxis://`) and zero sockets. The desktop
  loopback server (`127.0.0.1`) is only used for optional `ffmpeg` thumbnailing (and as a fallback
  if `mpv_stream_cb_add_ro` fails); it requires a 256-bit constant-time token, rejects any `Origin`
  with `403` (zero CORS), rejects non-`GET`/`HEAD` with `405`, and stops on Lock. Local malware
  running as your user is out of scope.
- **Video thumbnails on desktop** use optional `ffmpeg` (and `ffprobe` when present); without it,
  video tiles keep the ▶ icon or can be captured manually from inside the video player.
- **A copy of `vault.pxh` made before `passwd` still opens with the previous password** (the master
  key stays the same). Run `rekey` to replace the master key for future commits; snapshots copied
  before the rekey remain readable under the old header and password.
- **Concurrent access:** `.pyxis.lock` prevents two local writers; do not change the same ordinary
  vault (`vault.pxc`) on two machines at once. If a sync app replaces `vault.pxc` while it is open, Pyxis
  refuses to save and offers to keep the open version as a copy. A replacement in the instant after
  the last check is only noticed at the next change. Conflict copies are merged by hand
  (**Merge another copy…**, `pyxis merge`). Not tested with real sync clients, on Windows, or on Android.
- **Vaults for a synced folder are new and experimental**, and not tested with real sync clients either.
  Each save adds 1 MiB or more, and the data of deleted files stays for 30 days. A device that gets a
  deletion before the newer state cannot open some files, or the vault, until the rest has arrived. They
  get a new master key only by copying them into a new vault. Whoever sees the folder sees when each save
  was made and about how much it added or deleted ([docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) §2).
- **Minimum password length is 8 characters** (no strength meter or dictionary check). Existing
  vaults with shorter passwords still open.
- **"Delete originals" is best effort** on SSDs, CoW/journaling filesystems, snapshots, backups,
  cloud sync, and trash folders. Windows wipe paths are untested on hardware.
- **Quick unlock (Android) is weaker than the password by design:** it relies on the device's
  biometric sensor and Keystore, root can roll its counter file back, a password change turns it off,
  and it requires Android 9+. See [docs/BIOMETRIC.md](docs/BIOMETRIC.md).
- **File locking and rename on exFAT SD cards** are unverified.
- **Header version 2 vaults** (pre-release test vaults) no longer open. Index v1/v2 still upgrade to
  v3 (v4 is for the pack layout).

---

## 7. Feature backlog (beyond Phases 3–6, not committed)

Status key: 💭 idea, not committed. *(Recovery Key, Keyfile 2FA, `mlock`, Verified Backup,
Multi-Step Undo, Drag-to-Move, Write-Once Packs, Sync-Conflict Merger, Direct-to-Vault Camera, and
Post-Quantum Hybrid Sharing are tracked in **Phases 3–6** under §5 above.)*

- 💭 **Hardware keys (YubiKey HMAC / FIDO2)** as an unlock factor via a dedicated key slot.
- 💭 **Duress / hidden vault** (plausible deniability). Hard to do honestly; study first.
- 💭 **Import/export whole vault** as a single archive file.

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
- [ ] Video and audio stream in memory via `mpv_stream_cb_add_ro` (`pyxis://`); `libmpv` disk
      caches and scripts are disabled; `.avi` headers are pre-validated in pure Rust.
- [ ] Text/Markdown editing, full-text search, pure-Rust EXIF scrubbing, and duplicate hashing
      (`HMAC-SHA256` with a fresh ephemeral 32-byte per-scan key) run strictly in RAM with zero disk
      temp files or network requests.
- [ ] Desktop loopback thumbnail server: `127.0.0.1` only, 256-bit constant-time token, strict
      `Host` check, unconditional `Origin → 403` (zero CORS), `GET`/`HEAD` only (`405` otherwise),
      stopped on Lock.
- [ ] Keys and passwords live in `Zeroizing` wrappers and never cross FFI into Dart; Android
      biometric Keystore secrets stay on the direct Rust ↔ Kotlin JNI path.
- [ ] Locking the vault immediately cuts off media/video/audio/PDF/text/archive/duplicate streams,
      wipes RAM caches, and pops all pushed Flutter routes/dialogs back to the lock screen.
- [ ] Untrusted input (headers, ids, sizes, paths, AVI/PDF/archive/EXIF/text payloads) is validated
      with hard limits before allocation or decoding (Laws 8, 11, 14).
- [ ] Errors never leak whether the password or file was wrong, nor keys/passwords/`content://` URIs.
- [ ] Entry names are validated (`clean_entry_path`) against traversal, control chars, and Unicode
      BiDi/invisible chars.
- [ ] Dependencies are minimal and audited (`cargo audit` runs weekly in CI).
- [ ] Atomic writes for standalone files (`vault.pxh`, `settings.json`); crash-safe single commit
      point for multi-file operations (`rekey`) and container compaction (`compact`, Law 13).

---

## 9. Before version 1.0

Done: the [threat model](docs/THREAT_MODEL.md), the [format specification](docs/FORMAT.md) (checked by
`tests/format_doc.rs`), 20 laws with property tests ([LAWS.md](LAWS.md)), private vulnerability reporting on
GitHub ([SECURITY.md](SECURITY.md)), CI for all platforms, and the license.

Still open:

- [ ] Ask experienced reviewers to read `vault.rs`, `container.rs`, `chunked.rs`, and `mpv_stream.rs` first.
- [ ] Verify no test data with real passwords or personal files in git history.
- [ ] The independent security review and the tests on real hardware (§5, *Verification & Platform QA*).
