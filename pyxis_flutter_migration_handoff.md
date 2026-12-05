# Pyxis: Tauri-to-Flutter Migration Handoff

## 1. Objective

Migrate **Pyxis** from Tauri v2 (OS WebView + vanilla JS frontend) to **Flutter + `flutter_rust_bridge` (v2)** across **Linux, Windows, macOS, and Android**, while preserving 100% of existing vault functionality, security standards, and multi-platform support.

This migration eliminates WebView rendering inconsistencies, removes the browser engine attack surface, and retires the `apply-android-patches.sh` workflow in favor of a directly owned `android/` project.

## 2. Hard Gate: Zero Security Compromise & `LAWS.md` Compliance

**This is the highest-priority constraint of the entire migration.** Before planning or modifying any code, the agent MUST read:
* `LAWS.md` (root of repository)
* `crates/pyxis-core/src/laws.rs` (executable law enforcement tests)
* `docs/THREAT_MODEL.md`
* `docs/METADATA-PRIVACY.md`
* `docs/BIOMETRIC.md`
* `SECURITY.md`

### Non-Negotiable Rules
1. **Every law in `LAWS.md` must pass without exception.** Never relax, bypass, `#[ignore]`, weaken, or rewrite a law or security assertion to accommodate Flutter, Dart, FFI, or a third-party plugin. If a Flutter/FFI design conflicts with any law in `LAWS.md`, **change the Flutter/FFI design**, never the law.
2. **Zero security regressions:** No temporary hacks that leave plaintext on disk, weaken KDF/encryption parameters, expose keys across FFI, disable `FLAG_SECURE`, or relax Android backup/data-extraction rules.
3. **`crates/pyxis-core` and `crates/pyxis-cli` remain untouched** (except strictly necessary visibility tweaks that do not alter behavior). All cryptography, KDF, chunked storage, container compaction/recovery/rekeying, tags, and secure wiping stay in `pyxis-core`.
4. **Keys never cross into Dart:** Vault sessions, master keys, and sensitive handles must stay in Rust behind `flutter_rust_bridge` opaque handles (`RustOpaque`). Rust must deterministically `zeroize` keys on lock, idle timeout, or drop.
5. **No plaintext temp files:** Never write decrypted media or documents to disk (`/tmp`, app cache, etc.) to display them.
   * **Images & thumbnails:** Decrypt in Rust and pass raw bytes over FFI (`Uint8List` -> `MemoryImage`). Do not route images through `loopback.rs`.
   * **Video:** Use `media_kit` (`libmpv`). If `loopback.rs` (token-gated, `127.0.0.1` only) is used during initial parity, it must preserve every existing loopback security invariant; the hardened end-state is custom in-memory streaming (`mpv_stream_cb_add_ro`) feeding decrypted chunks directly from `pyxis-core`.
6. **Android hardening:** Preserve `FLAG_SECURE`, `backup_rules.xml`, `data_extraction_rules.xml`, Android Keystore / `BiometricPrompt` quick-unlock, all-files permissions, and share-intent filters.
7. **All relevant tests must pass at every phase:** Do not advance to the next phase while any unit test, integration test, law test (`laws.rs`), CLI test, or security audit (`cargo audit`) is failing.

## 3. Target Workspace Layout

```
pyxis/
├── Cargo.toml                  # Workspace: pyxis-core, pyxis-cli, pyxis-service, pyxis-ffi (+ pyxis-app until Phase 5)
├── LAWS.md                     # Binding project laws (must remain 100% satisfied)
├── crates/
│   ├── pyxis-core/             # Pure crypto/vault engine + laws.rs (untouched)
│   ├── pyxis-cli/              # CLI binary (untouched)
│   ├── pyxis-service/          # NEW: Tauri-free app/session/media/quick-unlock logic
│   ├── pyxis-ffi/              # NEW: Thin flutter_rust_bridge v2 API over pyxis-service
│   └── pyxis-app/              # Legacy Tauri shell (thin wrapper in Phase 1; removed in Phase 5)
└── app/                        # NEW: Flutter project (Linux, Windows, macOS, Android)
    ├── lib/                    # Dart UI & state management
    └── android/                # Directly owned Android project (replaces android-patches/)
```

## 4. Phased Execution Plan

### Phase 1: Extract `crates/pyxis-service` (Pure Rust Refactor)

**Goal:** Decouple all application logic from Tauri so `pyxis-app` becomes a thin IPC adapter.

1. Create `crates/pyxis-service` and add it to the root `Cargo.toml` workspace.
2. Move Tauri-independent modules from `crates/pyxis-app/src/` into `crates/pyxis-service/src/`:
   * **Vault & Session:** Non-Tauri state/session management from `lib.rs`, plus `watchdog.rs`, `config.rs`, `errors.rs`, `strength.rs`.
   * **Files & Containers:** `files.rs`, `contain.rs`, `import.rs`, `importer.rs` (with `importer/tests.rs`), `devicesave.rs`, `relocate.rs` (with `relocate/tests.rs`), `tree.rs`, `tagcmds.rs`, `panel.rs`.
   * **Media:** `media.rs`, `video.rs`, `vidthumb.rs` (and `loopback.rs` temporarily for Phase 3 video parity).
   * **Quick Unlock:** `quick/clock.rs`, `quick/flow.rs` (with `quick/flow/tests.rs`), `quick/keystore.rs`, `quick/policy.rs`, `quick/state.rs`.
3. Define platform-abstraction traits in `pyxis-service` for OS-specific operations currently in `mobile.rs`, `picker.rs`, `platform.rs`, `share.rs`, and `quick/android.rs`:
   * `KeystoreProvider` / `BiometricProvider`
   * `FilePickerProvider`
   * `ShareProvider`
   * `PlatformPathsProvider`
4. Refactor `crates/pyxis-app/src/lib.rs` and `quick/cmds.rs` so Tauri commands simply delegate to `pyxis-service`.

**Phase 1 Mandatory Gate:**
* `cargo test --workspace` passes (including all `pyxis-core` tests, `laws.rs`, `pyxis-cli` tests, and `pyxis-service` tests).
* `./test.sh` passes with zero regressions in the existing Tauri app.
* `cargo audit` passes.

### Phase 2: Flutter Shell, `pyxis-ffi`, and Native Android Migration

**Goal:** Stand up the Flutter app, connect it to `pyxis-service` via `flutter_rust_bridge` v2, and port the native Android plugins.

1. Create `crates/pyxis-ffi` using `flutter_rust_bridge` v2:
   * Expose `VaultSession` / `AppService` via `RustOpaque`.
   * Expose async commands, progress streams (for imports, compaction, rekeying, wipe), and raw-byte thumbnail/image getters.
2. Initialize `app/` with Flutter (`linux`, `windows`, `macos`, `android` targets) and wire up `flutter_rust_bridge_codegen`.
3. **Port Android native code (retire `apply-android-patches.sh`):**
   * Port `crates/pyxis-app/android-patches/PyxisPlugin.kt` (20 KB) and `QuickUnlockPlugin.kt` (15 KB) from Tauri plugin APIs to Flutter `MethodChannel` plugins registered in `MainActivity.kt`.
   * Port `MainActivity.kt` (`FLAG_SECURE`, intent handling, lifecycle hooks).
   * Merge `all-files-permissions.xml`, `quick-unlock-permissions.xml`, and `share-intent-filters.xml` into `app/android/app/src/main/AndroidManifest.xml`.
   * Copy `res/xml/backup_rules.xml`, `res/xml/data_extraction_rules.xml`, and launcher mipmaps/drawables into `app/android/app/src/main/res/`.

**Phase 2 Mandatory Gate:**
* `cargo test --workspace` and `cargo audit` pass (including all `LAWS.md` checks).
* Flutter app compiles and launches on desktop and Android emulator/device.
* Smoke test verifies: Dart calls `pyxis-ffi` to create/unlock/lock a test vault, keys never cross FFI, and Android QuickUnlock / `FLAG_SECURE` work via `MethodChannel`.

### Phase 3: Media & Video Pipeline

**Goal:** Achieve fast, cache-free media rendering on desktop and Android.

1. **Images & Thumbnails:**
   * Implement a bounded in-memory LRU cache in Rust (`pyxis-service`) or Dart that is cleared immediately on vault lock.
   * Fetch decrypted bytes via `pyxis-ffi` and render with `Image.memory` / `MemoryImage`.
2. **Video Playback:**
   * Integrate `media_kit` + `media_kit_video` + `media_kit_libs_video`.
   * **Step 3a (Parity):** Wire `media_kit` to the token-gated `loopback.rs` stream to validate seeking, audio, and hardware decoding across Linux, Windows, macOS, and Android.
   * **Step 3b (Hardening):** Replace `loopback.rs` with `libmpv` custom stream callbacks (`mpv_stream_cb_add_ro`) reading decrypted chunks directly from `pyxis-core` in memory. Delete `loopback.rs` once verified.

**Phase 3 Mandatory Gate:**
* `cargo test --workspace` and `LAWS.md` checks pass.
* Gallery scrolls smoothly at 60/120fps with zero plaintext temp files written to disk.
* Video playback, seeking, and thumbnail generation work on both desktop and Android.
* Locking the vault immediately clears in-memory image caches, drops opaque handles, and stops active playback.

### Phase 4: Port UI in Vertical Slices

Map existing `crates/pyxis-app/ui/` modules into `app/lib/features/` in dependency order. Reuse the existing Lucide SVG icons from `crates/pyxis-app/ui/icons/` and `logo-mark.svg`.

| Slice | Legacy UI Modules (`crates/pyxis-app/ui/`) | Flutter Feature (`app/lib/features/`) |
| ----- | ----- | ----- |
| **1. Vault & Auth** | `main.js`, `strength.js`, `kdf.js`, `kdftext.js`, `keytext.js`, `quickui.js`, `quickunlock.js`, `autolock.js`, `idle.js`, `errors.js`, `toast.js`, `messages.js` | `auth/` (Start screen, unlock, KDF settings, passphrase strength, QuickUnlock, idle/autolock watchdog) |
| **2. File Manager & Nav** | `filemanager.js`, `fm.js`, `browser.js`, `tree.js`, `treepanel.js`, `foldertree.js`, `tagpanel.js`, `tagcloud.js`, `tags.js`, `tagtext.js`, `layout.js`, `layouttext.js`, `mobilenav.js`, `scrollhint.js` | `browser/` (Responsive desktop sidebar + mobile nav, folder tree, tag cloud/filter, list/grid views, drag & drop, dropzone) |
| **3. Gallery & Viewer** | `gallery.js`, `viewer.js`, `slideshow.js`, `marquee.js`, `rubberband.js`, `gestures.js`, `touch.js`, `dragfeedback.js`, `dragtext.js`, `motion.js` | `viewer/` (Gallery grid, pinch-to-zoom viewer, slideshow, desktop marquee/rubberband selection, touch gestures) |
| **4. Video & Power Tools** | `video.js`, `player.js`, `vidthumbs.js`, `container.js`, `devicesave.js`, `plaindelete.js`, `wipe.js`, `settings.js`, `diag.js`, `a11y.js` | `player/`, `container/`, `settings/`, `diagnostics/` (Video player, container compaction/rekey/relocate, device save, secure wipe, diagnostics) |

**Responsive Rule:** Maintain a single Flutter codebase with adaptive breakpoints (replacing the `style.css` / `mobile.css` split) so desktop gets keyboard shortcuts, context menus, and marquee selection, while Android gets touch gestures, bottom sheets, and share-intent ingestion.

**Phase 4 Mandatory Gate:**
* Each slice must include widget/integration tests and pass `flutter test` + `cargo test --workspace` before moving to the next slice.

### Phase 5: Testing, CI/CD, and Retiring Tauri

1. **UI & Integration Tests:**
   * Port all relevant test coverage from `crates/pyxis-app/ui-test/` (contrast, gestures, marquee, slideshow, quickunlock, wipe, container, devicesave, autolock/idle, error handling, etc.) to Flutter widget and integration tests (`app/test/` and `app/integration_test/`).
2. **CI/CD Workflows:**
   * Update `.github/workflows/ci.yml`, `android-apk.yml`, and `release-build.yml` to build `pyxis-ffi` + Flutter targets (Linux, Windows, macOS, Android APK) and run both `cargo test --workspace` and `flutter test`.
   * Keep `.github/workflows/audit.yml` (`cargo audit`) running across the updated workspace.
3. **Cleanup:**
   * Remove `crates/pyxis-app/` from the workspace **only after** Flutter reaches 100% feature parity, 100% `LAWS.md` compliance, and all tests pass.
   * Update `README.md`, `docs/ANDROID.md`, `docs/MOBILE-UI.md`, and `docs/THREAT_MODEL.md` to reflect the Flutter architecture.

## 5. Agent Working Rules

* **Work one phase at a time.** Do not start Phase 2 until Phase 1 passes `cargo test --workspace`, `cargo audit`, and `./test.sh`.
* **Never compromise `LAWS.md` or security tests.** If a dependency or UI pattern conflicts with `LAWS.md` or `docs/THREAT_MODEL.md`, stop and report the conflict rather than working around the law.
* **Prefer small, reviewable commits** per module moved or UI slice implemented.