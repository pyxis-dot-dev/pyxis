# Pyxis for Android TV (Read-Only Remote & USB Vaults) — Design

**Status:** in the releases since 0.3.0, as an experimental app (`app/lib/tv/`,
`crates/pyxis-service/src/remote/direct/`). CI uses it on an Android TV emulator with an SFTP server
([ANDROID.md](ANDROID.md) §4). On real TVs, the checklist in §10 is still open. This was written as the
design. For what an attacker can and can't do, [THREAT_MODEL.md](THREAT_MODEL.md) is the reference, and for
how to use the app, the [user guide](USER_GUIDE.md#pyxis-on-an-android-tv).

**Summary.** A dedicated, read-only Android TV flavor of Pyxis (`dev.pyxis.tv`, `arm64-v8a`) that
browses and streams encrypted Pyxis vaults from:

1. **Remote servers** directly over **SFTP**, **WebDAV (HTTPS)**, or **S3-compatible object
   storage** (AWS S3, Cloudflare R2, Backblaze B2, MinIO, Synology/Nextcloud WebDAV, Hetzner
   Storage Box, `rclone serve`) — reusing the `PackSource`, mirror, encrypted sparse `PageCache`,
   cancellation, and view-only service machinery built in `feat/android-remote-vaults` rather than
   duplicating it; and
2. **Local USB drives** attached to the TV box (both single-file `vault.pxc` and pack vaults),
   opened strictly read-only with zero writes to the USB volume.

Shipping Android TV as a **separate Android product flavor and `applicationId`** (`dev.pyxis.tv`)
with direct network backends gated behind an opt-in Cargo feature (`remote-direct`) keeps the
existing Android phone app (`dev.pyxis.app`) and pyxisOS 100% offline with zero network code or
permissions.

- Existing Android phone build & SAF remote vaults: [ANDROID.md](ANDROID.md)
- On-disk container & pack formats: [FORMAT.md](FORMAT.md)
- Threat model: [THREAT_MODEL.md](THREAT_MODEL.md)
- Vault laws: [../LAWS.md](../LAWS.md)

## Contents

- [1. Coordination with `feat/android-remote-vaults` (no duplicated work)](#1-coordination-with-featandroid-remote-vaults-no-duplicated-work)
- [2. Goals, confirmed scope & non-goals](#2-goals-confirmed-scope--non-goals)
- [3. Build flavor, ABI & permission isolation](#3-build-flavor-abi--permission-isolation)
- [4. Core changes (`pyxis-core`)](#4-core-changes-pyxis-core)
- [5. Service layer & direct remote transport (`pyxis-service`)](#5-service-layer--direct-remote-transport-pyxis-service)
- [6. Streaming performance, caching & thumbnails (`pyxis-service` / `pyxis-ffi`)](#6-streaming-performance-caching--thumbnails-pyxis-service--pyxis-ffi)
- [7. Local USB vaults on Android TV (read-only)](#7-local-usb-vaults-on-android-tv-read-only)
- [8. Security model & TV-specific threat analysis](#8-security-model--tv-specific-threat-analysis)
- [9. Android TV 10-foot UI & navigation (`app/`)](#9-android-tv-10-foot-ui--navigation-app)
- [10. Phased implementation plan & verification checklist](#10-phased-implementation-plan--verification-checklist)

---

## 1. Coordination with `feat/android-remote-vaults` (no duplicated work)

The companion branch `feat/android-remote-vaults` already builds the read-only remote pack-vault
stack for Android phones (using Android's Storage Access Framework `DocumentsProvider` — e.g.
`SFTP-SAF` — so the phone app stays 100% offline with zero `INTERNET` permission).

**Android TV builds directly on top of `feat/android-remote-vaults` and reuses all of it:**

| Layer | Already built in `feat/android-remote-vaults` (reused as-is) | Added by Android TV (`dev.pyxis.tv`) |
| :--- | :--- | :--- |
| **`pyxis-core`** | `PackSource` trait, `PackPage`, `Ahead<'_>` lookahead hints, `SourceError`, `Container::open_from`, `Container::is_view_only`, `ContainerError::{Unreachable, ViewOnly}`, `Problem::{Unreachable, ViewOnly}`, Vault Law 17 updates & remote tests (`container/packs/source.rs`, `tests/remote.rs`) | Tiny `Container::open_readonly(dir, key)` for zero-write local USB vaults (supports both `vault.pxc` and pack layouts without `.pyxis.lock` or `O_RDWR`) |
| **`pyxis-service` remote engine** | Mirror layout (`<app data>/remote/<id>/` with `vault.pxh` + `roots/`), sparse ciphertext `PageCache` (`remote/cache.rs`, up to 1 GiB / 25% free), `with_cancel` thread-local cancellation, `Session::is_read_only()`, `Session::require_local()`, `Session::or_unreachable()`, `Session::max_preview_source()` (1 MiB), `AppService::{refresh_remote, remote_details, clear_remote_cache, forget_remote_vault, interrupt_remote}` | Generalize `remote/mirror.rs` + `remote/fetch.rs` behind an internal `RemoteTransport` seam so SAF (`SafTransport`, phone) and direct network (`DirectTransport`: SFTP, WebDAV HTTPS, S3-compatible under `--features remote-direct`, TV) share the exact same mirror, `PageCache`, cancellation, and `Session` plumbing |
| **`pyxis-ffi`** | `mpv_stream.rs` wired to `remote::with_cancel` and `video::read_problem` (`"unreachable"` vs `"damaged"`), FFI methods (`refreshRemote`, `remoteDetails`, `clearRemoteCache`, `forgetRemoteVault`, `interruptRemote`), DTO fields (`remote`, `FfiRemoteDetails`) | FFI methods for managing direct remote profiles (add/test/list/remove, SFTP host-key approval, per-session credential prompt) + USB volume discovery & read-only local open |
| **Android / Flutter** | `RemoteVaultCard`, `RemoteWait`, `confirmForgetRemoteVault` patterns | Separate `dev.pyxis.tv` flavor (`arm64-v8a`, `LEANBACK_LAUNCHER`, `INTERNET`), `RemoteCredsPlugin.kt` (Keystore credential wrapper), `UsbStoragePlugin.kt`, and dedicated 10-foot D-pad UI (`app/lib/tv/`) |

### Why Android TV adds direct network transport instead of relying on SAF `DocumentsProvider`

1. Stock Android TV / Google TV ships without a full system `DocumentsUI` picker (`ACTION_OPEN_DOCUMENT_TREE`
   either throws `ActivityNotFoundException` or cannot launch third-party `DocumentsProvider` apps
   like `SFTP-SAF`).
2. Third-party SAF provider apps are phone touch apps, not D-pad/TV-navigable, and juggling two
   apps with a TV remote breaks living-room usability.
3. Direct SFTP / WebDAV / S3 inside `DirectTransport` enables **coalesced multi-page range reads**
   (1–4 MiB per request) and **pipelined SFTP reads**, avoiding SAF's proxy-fd and non-seekable
   pipe bottlenecks during 4K video seeking.

---

## 2. Goals, confirmed scope & non-goals

### Confirmed decisions & scope

- **ABI:** **`arm64-v8a` + `armeabi-v7a`** for the `tv` flavor (verified on real Google TV Streamer
  `kirkwood`, which runs 32-bit `armeabi-v7a` Android TV userspace; `phone` stays `arm64-v8a`-only).
- **Read-only everywhere on TV:** Browse folders and tags, search by filename, view photos and run
  slideshows, play audio, and stream videos (including `.iso` / DVD-Video titles). Zero writes to
  remote servers or attached USB drives.
- **Remote vault format:** **Pack vaults ("For a synced folder")** — matching
  `feat/android-remote-vaults`. Pack files are immutable write-once objects (64–256 KiB pages),
  which makes them snapshot-consistent while other devices sync changes and safely cacheable in
  `PageCache` without invalidation.
- **Remote protocols:** **SFTP** (built to interoperate directly with the remote pack-vault model
  from `feat/android-remote-vaults`), **WebDAV (HTTPS)**, and **S3-compatible** (AWS S3, Cloudflare
  R2, Backblaze B2, MinIO, Wasabi, Hetzner Storage Box, `rclone serve`).
- **Remote credential modes (both supported per profile):**
  1. **Save encrypted on this TV** (Android Keystore AES-256-GCM wrapped in app-private storage,
     unwrapped directly in Rust via JNI into `Zeroizing` RAM); and
  2. **Ask every time** (held strictly in `Zeroizing` RAM for the active connection and wiped on
     Lock, disconnect, or app pause).
  *(The vault password itself is **never** saved in either mode.)*
- **Local USB vaults (read-only):** Supported for **both** single-file (`vault.pxc`) and pack
  vaults on attached USB flash drives / SSDs, opened without `.pyxis.lock` or write access so a
  drive can be unplugged safely at any time.
- **Zero plaintext on disk:** Preserves [../LAWS.md](../LAWS.md) end-to-end. Only ciphertext
  traverses the network and sits in `PageCache`; all decryption and `libmpv` streaming (`pyxis://`)
  stay strictly in RAM (`cache-on-disk=no`, `gpu-shader-cache=no`).

### Non-goals (v1)

- No remote or USB writes (no import, rename, move, tag edit, delete, rekey, compaction, merge, or
  thumbnail write-back).
- No plaintext export / "Save to device" on TV.
- No remote single-file `vault.pxc` streaming (use pack layout for remote; local USB supports both
  `vault.pxc` and pack layout).
- No proprietary OAuth cloud APIs (Google Drive, Dropbox, OneDrive) or SMB/CIFS in v1.
- No LAN companion-phone unlock protocol in v1.

---

## 3. Build flavor, ABI & permission isolation

The phone app enforces a strict offline invariant (`android.permission.INTERNET` is absent from
`app/android/app/src/main/AndroidManifest.xml`, asserted by
`app/test/security_and_invariants_test.dart`). Adding `INTERNET` to `dev.pyxis.app` would break
that guarantee for phone users.

Android TV is therefore built as a **separate Gradle product flavor** with its own `applicationId`,
manifest overlay, and Rust Cargo feature:

| Property | Phone sideload (`dev.pyxis.app`) | Phone Play Store (`dev.pyxis.app`) | Android TV sideload (`dev.pyxis.tv`) | Android TV Play Store (`dev.pyxis.tv`)* |
| :--- | :--- | :--- | :--- | :--- |
| `applicationId` | `dev.pyxis.app` | `dev.pyxis.app` | `dev.pyxis.tv` | `dev.pyxis.tv` |
| ABI (`cargo ndk` / Gradle) | `arm64-v8a` | `arm64-v8a` | `arm64-v8a` + `armeabi-v7a` | `arm64-v8a` + `armeabi-v7a` |
| `INTERNET` | **Absent** | **Absent** | **Present** | **Present** |
| `MANAGE_EXTERNAL_STORAGE` | Present | Removed | **Present** *(read-only USB vaults on Android 11+)* | **Removed** *(remote-only)* |
| `USE_BIOMETRIC` | Present | Present | **Removed** | **Removed** |
| Share-sheet `SEND` intents | Present | Present | **Removed** | **Removed** |
| `LEANBACK_LAUNCHER` + banner | Absent | Absent | **Present** | **Present** |
| `touchscreen` feature | Required | Required | `android:required="false"` | `android:required="false"` |
| `usesCleartextTraffic` | `false` | `false` | `false` | `false` |
| `allowBackup` + exclude rules | `false` | `false` | `false` | `false` |
| `FLAG_SECURE` | Enabled | Enabled | Enabled *(verify on TV hwdec)* | Enabled |
| Cargo features (`pyxis-ffi`) | *(default)* | `play-store` | `remote-direct,android-tv` | `remote-direct,android-tv,play-store` |

`--flavor tv` is all it takes, for the Rust features and the TV's screens alike
([build commands](ANDROID.md#3-build-and-install-an-apk)). `--dart-define=PYXIS_TV=true` shows the TV's
screens in another build, such as on a desktop while working on them.

*\*Note on USB storage permissions (Android 11+):* Scoped media permissions (`READ_MEDIA_*`) do
not allow reading `.pxh`, `.pxc`, `.pxp`, or `.pxr` files on `/storage/<UUID>/`, and stock Android
TV lacks a full SAF folder picker. Consequently, the sideload TV APK uses
`MANAGE_EXTERNAL_STORAGE` (read-only in Rust) for USB vaults, while a Play Store TV build strips it
via `tools:node="remove"` and offers remote vaults only.

`app/test/security_and_invariants_test.dart` continues to assert that `dev.pyxis.app`'s main and
Play Store manifests contain **no** `INTERNET` permission, and adds an assertion that the TV
manifest keeps `usesCleartextTraffic="false"`, `allowBackup="false"`, `LEANBACK_LAUNCHER`, and
`touchscreen required="false"`.

---

## 4. Core changes (`pyxis-core`)

`feat/android-remote-vaults` already gives `pyxis-core` everything remote pack vaults need
(`PackSource`, `PackPage`, `Ahead<'_>`, `SourceError`, `Container::open_from`, `is_view_only`,
`Unreachable`, `ViewOnly`). **Do not add a second remote trait in `pyxis-core`.**

Only one small addition is needed in `pyxis-core` — for **read-only local USB vaults**:

### `Container::open_readonly(dir: &Path, key: VaultKey)`

Today, `Container::open` (`crates/pyxis-core/src/container.rs`) requires a `VaultLock` (writing
`.pyxis.lock`) and opens `vault.pxc` with `OpenOptions::new().read(true).write(true)`. On a TV USB
drive, we want zero filesystem writes (works even on read-only mounts and is safe if unplugged).

- Add `Container::open_readonly(dir: &Path, key: VaultKey) -> Result<Container, ContainerError>`:
  - Reads and verifies `vault.pxh` (`read_checked_header`), taking **no** `VaultLock` and running
    no crash recovery or rekey install.
  - **Single-file layout (`vault.pxc`):** opens `vault.pxc` with `File::open` (read-only), picks the
    live superblock via `pick_superblock`, loads the index, and sets `Disk::ReadOnlyFile(file)` (so
    `disk.check_local()` / `is_view_only()` returns `ViewOnly` on any mutation attempt).
  - **Pack layout (`packs/` + `roots/`):** opens local `Packs` with a `read_only: true` flag (same
    `check_local()` → `ViewOnly` guard, no auto-merge commit, no 30-day cleanup deletes).
- Property tests in `crates/pyxis-core/src/laws.rs`: verify `Container::open_readonly` on a
  read-only directory (`chmod 0555`) for both `vault.pxc` and pack vaults, confirming zero files
  created/modified and all mutation methods return `ContainerError::ViewOnly`.

---

## 5. Service layer & direct remote transport (`pyxis-service`)

### 5.1 Unifying SAF and direct transports under `crates/pyxis-service/src/remote/`

In `feat/android-remote-vaults`, `remote.rs` owns the `<app data>/remote/<id>/` mirror directory,
`remote/mirror.rs` syncs `vault.pxh` + `roots/` into it via `Reach` (`FilePickerProvider`), and
`remote/fetch.rs` implements `PackSource` via `Fetcher` + `PageCache`.

To avoid duplicating any of that lifecycle:

1. **Extend `Place` in `remote/mirror.rs`** (tagged enum, version-bumped or backward-compatible):
   - `PlaceKind::Saf { uri, root }` — existing Android phone SAF provider (unchanged).
   - `PlaceKind::Sftp { host, port, username, remote_path, host_key_sha256, host_key_pub, auth_mode }` *(only when `#[cfg(feature = "remote-direct")]`)*.
   - `PlaceKind::WebDav { endpoint_url, username, auth_mode }` *(only when `#[cfg(feature = "remote-direct")]`)*.
   - `PlaceKind::S3 { endpoint_url, region, bucket, prefix, access_key_id, path_style, auth_mode }` *(only when `#[cfg(feature = "remote-direct")]`)*.
   - `auth_mode`: `CredentialMode::SavedKeystore` | `CredentialMode::AskEveryTime`.
   - Non-secret metadata stays in `<app data>/remote/<id>/remote.json` (`0o600`), never containing
     passwords, SSH private keys, or S3 secret keys.

2. **Internal `RemoteTransport` trait** (inside `crates/pyxis-service/src/remote/`):
   ```rust
   pub(super) trait RemoteTransport: Send + Sync {
       /// Lists top-level files, `roots/`, and `packs/` and fetches `vault.pxh`
       /// and any new `roots/*.pxr` into the mirror directory.
       fn sync_mirror(
           &self,
           dir: &Path,
           should_stop: &dyn Fn() -> bool,
           on_progress: &mut dyn FnMut(u32, u32),
       ) -> Result<HashMap<[u8; 16], RemotePack>, AppError>;

       /// Builds the `PackSource` used by `Container::open_from` (backed by
       /// the shared `PageCache` in `<dir>/pages/`).
       fn make_source(
           &self,
           page_size: u32,
           cache: PageCache,
           packs: HashMap<[u8; 16], RemotePack>,
       ) -> Arc<dyn RemotePackSource>;
   }
   ```
   - `SafTransport` wraps the exact existing `Reach` + `Fetcher` from `feat/android-remote-vaults`.
   - `DirectTransport` (compiled only under `--features remote-direct`) provides the SFTP, WebDAV,
     and S3 backends and plugs straight into the same `AppService::open_remote`, `refresh_remote`,
     `remote_details`, `clear_remote_cache`, `forget_remote_vault`, `interrupt_remote`, and
     `PageCache`!

### 5.2 Direct network backends (`--features remote-direct`)

All direct backends are pure Rust (`unsafe_code = "forbid"` in `pyxis-service`, zero C/OpenSSL
cross-compile dependencies). Per `AGENTS.md` §7, adding these crates requires explicit approval
before Phase 2 starts:

| Backend | Candidate pure-Rust crates | Auth methods | Protocol details |
| :--- | :--- | :--- | :--- |
| **SFTP** | `russh` + `russh-sftp` (on a small owned `tokio` runtime) | SSH Ed25519 / RSA / ECDSA private key (optional passphrase), or SSH password | Persistent SSH session + auto-reconnect on drop; **pipelined concurrent `READ` requests** (8–16 in-flight 64 KiB packets per 1–4 MiB window) so WAN RTT does not stall playback; mandatory host-key verification |
| **WebDAV (HTTPS)** | `reqwest` (`rustls-tls`, HTTP/2) | HTTP Basic or Bearer token | `PROPFIND` (Depth: 1) on vault root, `roots/`, `packs/`; `GET` with `Range: bytes=start-end` for packs; strict HTTPS |
| **S3-compatible** | Same `reqwest` (`rustls-tls`) + ~100-line SigV4 signer using existing `hmac` + `sha2` | Access key ID + Secret access key (+ optional session token) | `ListObjectsV2` on `<prefix>/roots/` & `<prefix>/packs/`; `GET` with `Range: bytes=start-end`; supports virtual-hosted and path-style endpoints (AWS S3, R2, B2, MinIO, Wasabi) |

#### Transport security rules (enforced in Rust)

- **SFTP host-key pinning (no silent TOFU):** First connection returns `Problem::HostKeyUnknown`
  carrying the server's SHA-256 fingerprint and key type so the TV UI asks the user to verify and
  confirm before any credentials are sent. The accepted public key is pinned in `remote.json`. Any
  subsequent mismatch fails closed with `Problem::HostKeyChanged` before authentication.
- **HTTPS only (WebDAV & S3):** Reject `http://` URLs (`Problem::TlsError`); TLS 1.2/1.3 only via
  `rustls`; never forward `Authorization` headers across cross-origin redirects.
- **Strict remote filenames & bounds:** Ignore non-matching files; accept only valid
  `<32-lowercase-hex>.pxr` / `.pxp`; enforce connect timeout (10 s), read timeout (30 s), and
  response length caps before allocation (`≤ 16 KiB` for `vault.pxh`, `4096 B` for roots,
  `≤ 4 MiB` for directory/XML listings, exact requested length for pack ranges).
- **Zero credential leaks:** Transport secrets (`Zeroizing<String>` / `Zeroizing<Vec<u8>>`) never
  appear in `Debug`, logs, error strings, or `remote.json`.

### 5.3 Credential storage — both modes supported

Every remote vault profile lets the user choose (and later switch in Settings or in the vault's actions):

1. **Save encrypted on this TV (`SavedKeystore`):**
   - On profile save, Rust passes the serialized transport secret (SFTP password or SSH private key
     PEM, WebDAV password, or S3 secret access key) directly over JNI to `RemoteCredsPlugin.kt`.
   - `RemoteCredsPlugin.kt` encrypts it with a non-exportable Android Keystore AES-256-GCM key
     (`pyxis-remote-cred-<profile-id>`, TEE/StrongBox backed, `setRandomizedEncryptionRequired(true)`,
     `setUnlockedDeviceRequired(true)` where supported) and returns `iv ‖ ciphertext ‖ tag`, which
     Rust writes atomically (`0o600`) to `<app data>/remote/<id>/cred.pxrc`.
   - When connecting, Rust unwraps `cred.pxrc` via JNI into `Zeroizing` RAM, establishes the
     transport session, and drops the unwrapped buffer as soon as the handshake finishes (or on
     Lock/disconnect).
   - Removing the profile (`forget_remote_vault`) or switching to "Ask every time" deletes
     `cred.pxrc` and deletes the Android Keystore alias.
2. **Ask every time (`AskEveryTime`):**
   - No `cred.pxrc` and no Keystore entry are created.
   - Before `update_if_remote` / `open_remote`, the TV UI prompts for the server credential
     (password / secret key / SSH key passphrase), sends it to Rust over FFI (wrapped immediately in
     `Zeroizing`), and clears the Dart text controller immediately.
   - Rust holds the session credential only in `Zeroizing` RAM while the vault is open and wipes it
     on Lock, disconnect, error, or app backgrounding.

**Editing a profile.** A server login belongs to one protocol, host, port, user name and bucket.
Rust does not use it, or save it, for a profile in which one of them has changed: neither the saved
login nor one that was typed to open the vault. The user is asked for it again. A pinned SFTP host
key belongs to one host and port in the same way. If the profile now names another folder, its
mirror and `PageCache` are deleted before the change is saved.

In **both** modes, the **vault password** (and optional USB keyfile) is never saved on disk.

### 5.4 Platform rules (`Platform::AndroidTv`) & new `Problem` codes

Extend `crates/pyxis-service/src/platform.rs` with TV enforcement in Rust:

- `Session::is_read_only()` is **always `true`** on Android TV (both for remote vaults and local
  USB vaults).
- Refuses `Export`, `SaveToDevice`, `AddFolder`, `DropImport`, `WipeOriginals`, `DeleteOriginals`,
  and biometric quick unlock.
- Retains Android's 512 MiB Argon2 ceiling and pre-unlock free-memory check
  (`Argon2 mem + 64 MiB <= MemAvailable`).

Reuse `Problem::Unreachable` (`"unreachable"`) and `Problem::ViewOnly` (`"view-only"`) from
`feat/android-remote-vaults`, adding only the direct-transport-specific codes needed for clear TV
diagnostics:

| Code | Meaning |
| :--- | :--- |
| `remote-auth-failed` | Server rejected the SFTP / WebDAV / S3 credentials |
| `host-key-unknown` | First SFTP connection; includes fingerprint for user confirmation |
| `host-key-changed` | Pinned SFTP host key changed (refused before sending credentials) |
| `tls-error` | TLS handshake / certificate error or non-HTTPS URL refused |

---

## 6. Streaming performance, caching & thumbnails (`pyxis-service` / `pyxis-ffi`)

### 6.1 Coalesced range reads + shared encrypted `PageCache`

`feat/android-remote-vaults` already passes `Ahead<'_>` lookahead hints into `PackSource::read` and
provides `remote/cache.rs` (`PageCache`: sparse encrypted page files in `<app data>/remote/<id>/pages/`,
capped at `min(1 GiB, free_space / 4)`).

For `DirectTransport`, `DirectFetcher` implements `PackSource` using that **same `PageCache`** plus
coalesced network range reads:

```text
PackSource::read(page, ahead)
    │
    ├── 1. RAM ring hit (8–16 MiB ciphertext ring) ──▶ return immediately
    ├── 2. PageCache hit (<dir>/pages/<pack>)       ──▶ return immediately (zero network)
    └── 3. Cache miss:
            • Look at `ahead.pages()`: coalesce contiguous pages in the SAME pack
              up to a fetch window (2 MiB default, 4 MiB on sequential video streak)
            • Issue ONE coalesced range read (HTTP Range or pipelined SFTP READ)
            • Store fetched ciphertext pages in RAM ring + async write to PageCache
            • (Not built: fetching the next 4–8 MiB in the background)
            • Respect `with_cancel` (from Lock / seek / mpv `cancel_fn`) immediately
```

Why this works so well:

- Sequential video files in a pack vault occupy contiguous pages inside 16 MiB packs (256 × 64 KiB
  pages), so coalescing turns 32–64 individual 64 KiB reads into a single 2–4 MiB network fetch.
- Because `PageCache` persists **ciphertext** pages across seeks (and across sessions until evicted
  or cleared via the existing **Delete what was downloaded** button), rewinding, pausing, or
  re-watching a clip hits local flash at SSD speed.
- On TV boxes with small internal flash, expose a Settings option for the ciphertext cache limit
  (e.g. **Off (RAM only)** / **256 MiB** / **512 MiB** / **1 GiB** — default `min(512 MiB, free/4)`).
- `crates/pyxis-ffi/src/mpv_stream.rs` already wraps reads in `remote::with_cancel(&state.cancelled, ...)`
  and maps `Problem::Unreachable` cleanly; no separate streaming protocol is needed (`pyxis://`
  stays the sole video path with `cache-on-disk=no`, `gpu-shader-cache=no`, and
  `hwdec=mediacodec,mediacodec-copy`).

### 6.2 Thumbnails

Reuses `feat/android-remote-vaults`'s `Session::max_preview_source()` (1 MiB cap):

- Entries with stored encrypted thumbnails (`entry.thumb_pages`) fetch just their 64 KiB thumbnail
  pages on demand (max 3 concurrent) into `ThumbCache` (48 MiB RAM) and `PageCache`.
- Entries without stored thumbnails larger than 1 MiB are **never** downloaded just to draw a grid
  tile; they show a clean media-type placeholder card.

---

## 7. Local USB vaults on Android TV (read-only)

Android TV boxes (Nvidia Shield, Google TV Streamer with USB-C hub, etc.) commonly host external
USB drives with existing Pyxis vaults (`vault.pxc` or pack layout).

### Discovery & opening flow

1. **Permission (sideload TV APK):** If the user selects **USB drives** and `MANAGE_EXTERNAL_STORAGE`
   is not granted yet, guide them to Android's "All files access" toggle (reusing the existing
   picker-ticket pattern so switching to Settings does not spuriously race).
2. **Volume enumeration (`UsbStoragePlugin.kt` via JNI):** Uses Android `StorageManager.getStorageVolumes()`
   to list mounted removable volumes (`isRemovable == true && state == MEDIA_MOUNTED`) with their
   label and root directory (`/storage/<UUID>`), scanning top-level folders (depth ≤ 2, symlink-free)
   for directories containing `vault.pxh` — **never** requiring a broken Android TV SAF picker.
3. **Read-only open:** Calls `Container::open_readonly(dir, key)` (§4) with `Session.read_only = true`:
   - Supports **both** single-file `vault.pxc` and pack vaults.
   - Takes no `.pyxis.lock` and opens files `O_RDONLY`, so zero writes ever reach the USB drive and
     unplugging mid-session fails cleanly as an I/O error (never corrupting the vault).
   - Listens for `ACTION_MEDIA_EJECT` / `ACTION_MEDIA_UNMOUNTED` / `ACTION_MEDIA_BAD_REMOVAL`
     broadcasts in `MainActivity.kt` to automatically lock the vault if the active USB drive is
     unplugged.
4. **USB keyfile 2FA:** If a remote or USB vault requires a keyfile (`0x8001`), the TV unlock screen
   can also select a keyfile from an attached USB drive (streamed through `SHA-256` in Rust, never
   copied to internal storage).

---

## 8. Security model & TV-specific threat analysis

### Preserved guarantees

- **End-to-end AEAD authentication:** Every page decrypted from a remote server or USB stick is
  verified against its AEAD tag and AAD before leaving `pyxis-core` (Vault Laws 1–3, 7, 17). A
  compromised server cannot alter files, swap pages, or forge index entries.
- **Plaintext never touches disk:** Neither remote streaming, USB playback, nor `PageCache` (which
  stores raw ciphertext pages only) ever writes decrypted bytes to disk.
- **RAM & key hygiene:** `VaultKey` on `mlock`-guarded dedicated OS pages (`pyxis-mlock`),
  Argon2id workspace in `GuardedSlice`, zeroized RAM caches, `allowBackup="false"`, and
  `FLAG_SECURE`.
- **Phone & pyxisOS isolation:** `dev.pyxis.app` and pyxisOS never compile `remote-direct` and
  never gain `INTERNET`.

### Honest TV-specific risks & mitigations

| Risk | Honest limit | Mitigation |
| :--- | :--- | :--- |
| **Network stack in TV binary** | Adding `INTERNET`, `russh`, and `reqwest`/`rustls` enlarges `dev.pyxis.tv`'s attack surface relative to the offline phone app. | Strictly isolated to `dev.pyxis.tv` (`--features remote-direct`); pure-Rust crates; strict response caps and timeouts. |
| **Access-pattern / traffic analysis** | The server sees which pack files and byte ranges are fetched and when. | Documented in [THREAT_MODEL.md](THREAT_MODEL.md); TLS/SSH encrypts transport; filenames and payloads remain encrypted. |
| **Server rollback** | A malicious server can present an older authentic set of `roots/` or `vault.pxh`. | Same honest limit as synced vaults; read-only TV cannot overwrite or merge over a rolled-back state; unreachable servers refuse to open stale local mirrors (Vault Law 17). |
| **Saved transport credentials** | TV boxes lack biometric hardware, so `SavedKeystore` credentials rely on Android Keystore + app sandbox rather than a fingerprint prompt. | Transport credentials only expose **ciphertext** (never the vault password); users can pick **Ask every time** per profile and should use a dedicated **read-only** SFTP/WebDAV/S3 account scoped to the vault folder. |
| **Living-room shoulder surfing** | Entering a passphrase via on-screen D-pad highlights each character on a large screen. | Always mask input; support Android TV Remote app, Bluetooth keyboards, and USB keyboards; never display cleartext passwords. |
| **Unattended living-room TV** | Walking away leaves the vault visible on screen. | Auto-lock on app background, screensaver, TV sleep, USB eject, and idle timeout (default 15 min when browsing). Keep unlocked during active video/slideshow playback so movies aren't cut off, then lock after playback finishes + idle window. |

---

## 9. Android TV 10-foot UI & navigation (`app/`)

Add a dedicated, lightweight 10-foot UI under `app/lib/tv/` selected by `isPyxisTvActive`
(`app/lib/platform/pyxis_tv.dart`), reusing `AppController`, `BrowserController`,
`PyxisVideoController`, `MediaCache`, and `PyxisPalette.of(context)` (Midnight Slate / AMOLED dark
themes work great on TVs).

### 9.1 D-pad & overscan rules

- **Overscan safe margins:** `48 dp` horizontal and `27 dp` vertical padding on all root screens.
- **Clear focus states:** High-contrast `PyxisPalette.accent` border + slight card scale on focus;
  no hover-only controls.
- **Remote control mapping:**
  - D-pad arrows: `FocusTraversalGroup` spatial navigation (explicit rail ↔ grid transitions).
  - `select` / `enter` / `numpadEnter` / `gameButtonA`: activate.
  - `goBack` / `escape`: dismiss HUD/dialog → step up folder → confirm Lock/exit at root.
  - `mediaPlayPause`, `mediaFastForward`, `mediaRewind`, `mediaTrackNext`, `mediaTrackPrevious`,
    `mediaStop`: wired directly into `PyxisVideoController` and `SlideshowController`.

### 9.2 Read-only TV screens

1. **Sources (Home):** Two clean sections — **Remote Vaults** (saved SFTP / WebDAV / S3 cards +
   *Add remote vault* wizard with protocol selector, credential mode toggle, *Test connection*, and
   SFTP host-key fingerprint confirmation dialog) and **USB Drives** (auto-detected read-only vaults
   on attached removable storage).
   OK opens a vault. Holding OK, the Menu key, or OK while **Manage** is on shows its actions
   (`TvVaultActionsDialog`): open, edit or test the connection, save or forget the server login, pin
   to the front, remove from this TV. A USB vault can only be opened or looked at: nothing on a TV
   deletes, moves or changes a vault (Vault Law 20).
2. **Unlock:** Vault title + source badge (Remote / USB), server credential prompt if `AskEveryTime`
   is selected, masked vault passphrase field (Android TV Remote app / keyboard friendly), optional
   USB keyfile picker if `0x8001` is present, Argon2id progress + `RemoteWait` cancel panel, and
   clear guidance if `not-enough-memory` occurs on a low-RAM box.
3. **Browser:** Collapsible left rail (**Folders**, **Tags**, **Search**, **Look for changes** for
   remote vaults, **Settings**, **Lock**) + 4–5 column focusable media grid with breadcrumbs, sort
   order, and a read-only sync-state indicator when unmerged/missing packs exist. All mutation UI is
   omitted.
4. **Video Player:** Full-screen `media_kit_video` over `pyxis://` with auto-hiding TV HUD
   (left/right seek ±10 s / ±30 s, up/down opens audio/subtitle track, speed, and playlist panel,
   back dismisses HUD then exits).
5. **Photo Viewer & Slideshow:** Full-screen photo view with D-pad prev/next, play/pause slideshow,
   and zoom/rotate.
6. **Audio Player:** Full-screen "Now playing" layout with track list, seek bar, and media keys.
7. **TV Settings:** Cache size cap (`Off` / `256 MiB` / `512 MiB` / `1 GiB`) + *Delete cached
   ciphertext* (`clearRemoteCache`), idle auto-lock timeout and whether it also locks while something
   plays, credential mode per saved profile, and
   appearance/theme.

---

## 10. Phased implementation plan & verification checklist

### Phase 0 — Real-device Android TV spike (de-risk first)

- [ ] Build an `arm64-v8a` test APK with `LEANBACK_LAUNCHER` and verify `media_kit` + `pyxis://`
  video playback (1080p/4K H.264/HEVC/AV1, `hwdec=mediacodec`, seeking, audio) on a real Android
  TV box (e.g. Shield / Google TV Streamer).
- [ ] Confirm `FLAG_SECURE` does not black out hardware-decoded video surfaces over HDMI.
- [ ] Measure Argon2id "Balanced" (64 MiB) unlock time and `/proc/meminfo` headroom on target TV
  hardware.

### Phase 1 — Core read-only USB open + `RemoteTransport` seam (stacked on `feat/android-remote-vaults`)

- [ ] Wait for `feat/android-remote-vaults` to merge (or branch directly from it) so zero work is
  duplicated.
- [ ] Add `Container::open_readonly(dir, key)` in `crates/pyxis-core` + read-only directory law
  tests for both `vault.pxc` and pack vaults.
- [ ] Refactor `crates/pyxis-service/src/remote/` to separate `SafTransport` (existing phone path,
  behavior unchanged) behind an internal `RemoteTransport` trait sharing `mirror`, `PageCache`,
  `with_cancel`, and `Session` plumbing.

### Phase 2 — Direct remote backends (`--features remote-direct`) & credentials

- [ ] Get explicit dependency approval (`AGENTS.md` §7) for `tokio`, `russh`, `russh-sftp`, and
  `reqwest` (`rustls-tls`) under the opt-in `remote-direct` Cargo feature.
- [ ] Implement `DirectTransport` + `DirectFetcher` (coalesced 2–4 MiB pack range reads + shared
  `PageCache`) for **SFTP** (pipelined reads + host-key pinning), **WebDAV (HTTPS)**, and
  **S3-compatible** (SigV4).
- [ ] Implement both credential modes (`SavedKeystore` via `RemoteCredsPlugin.kt` JNI +
  `AskEveryTime` RAM-only) and add `Platform::AndroidTv` read-only enforcement.
- [ ] Add integration tests against local loopback SFTP, WebDAV, and S3 test servers (latency,
  disconnects, host-key mismatch refusal, Lock mid-stream cancellation).

### Phase 3 — `dev.pyxis.tv` flavor, USB discovery & 10-foot Flutter UI

- [ ] Add `phone` / `tv` Gradle product flavors (`dev.pyxis.app` vs. `dev.pyxis.tv`, `arm64-v8a`),
  TV manifest overlay, and `security_and_invariants_test.dart` assertions keeping `dev.pyxis.app`
  offline.
- [ ] Add `UsbStoragePlugin.kt` + media-eject auto-lock broadcast receiver for read-only USB
  vaults (and USB keyfiles).
- [ ] Build the `app/lib/tv/` 10-foot UI with D-pad focus traversal and widget tests.

### Real-device verification checklist

`scripts/check-android-emulator.py tv` covers a part of this on an emulator: SFTP with **Ask every time**, a
picture, a short video, a changed host key before any password is sent, a server that is off, what is left
in the app's files, and a single-file vault on a virtual USB drive that is taken out. It can't stand in for a
real TV's remote control, USB port, decoders and sleep, nor for its hardware-backed key store: a login that
is **saved** was never tested by it.

- [ ] Stream a 10+ GiB 1080p/4K video from a remote pack vault over **SFTP**, **WebDAV**, and
  **S3**; verify smooth playback and fast arbitrary seeking.
- [ ] Open both a `vault.pxc` vault and a pack vault from a **USB drive**; unplug the USB drive
  mid-playback and verify the vault locks cleanly with zero writes to the drive.
- [ ] Test both **Save encrypted on this TV** and **Ask every time** credential modes; verify
  switching from saved to ask-every-time deletes `cred.pxrc` and its Keystore key.
- [ ] Change the SFTP server's host key and verify connection fails closed with `host-key-changed`
  before credentials are sent.
- [ ] Drop Wi-Fi/Ethernet mid-stream and verify clean `unreachable` handling with zero hangs.
- [ ] Trigger Lock, Home, screensaver, and TV sleep mid-playback; verify stream stops immediately,
  keys/RAM caches are wiped, and the lock screen is shown on resume.
- [ ] Inspect `<app data>` via `adb shell`: confirm only encrypted ciphertext (`vault.pxh`,
  `roots/`, sparse `pages/`, `cred.pxrc`) exists on disk — zero plaintext media, thumbnails, or
  shader caches.
- [ ] Verify the phone release APK (`dev.pyxis.app`) still has zero `INTERNET` permission and zero
  `remote-direct` network symbols.
