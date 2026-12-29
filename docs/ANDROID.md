# Pyxis on Android (experimental)

Status: **experimental**. The Rust core/service/FFI crates and Flutter UI compile for Android
(`arm64-v8a`) and enforce every Android rule below. Real-device verification across multiple phones
is still needed; see [Checks still needed](#checks-still-needed-on-real-phones).

iOS is not planned (it requires a Mac and a paid developer account).

- Desktop & CLI usage: [USER_GUIDE.md](USER_GUIDE.md)
- Full threat model: [THREAT_MODEL.md](THREAT_MODEL.md)
- Phone layout & gestures: [MOBILE-UI.md](MOBILE-UI.md)
- Biometric quick unlock: [BIOMETRIC.md](BIOMETRIC.md)

## Contents

- [SDK & build flavors](#sdk--build-flavors)
- [What is different on Android](#what-is-different-on-android)
- [Vaults anywhere (sideload build)](#vaults-anywhere-sideload-build)
- [Vaults on a server, through another app](#vaults-on-a-server-through-another-app)
- [Going to the background, and the file picker](#going-to-the-background-and-the-file-picker)
- [Add folder (Storage Access Framework)](#add-folder-storage-access-framework)
- [Share sheet ("Share → Pyxis")](#share-sheet-share--pyxis)
- [Delete originals after import: wipe vs plain delete](#delete-originals-after-import-wipe-vs-plain-delete)
- [Quick unlock with biometrics](#quick-unlock-with-biometrics)
- [The phone layout](#the-phone-layout)
- [Building it yourself (Linux)](#building-it-yourself-linux)
- [Checks still needed (on real phones)](#checks-still-needed-on-real-phones)

---

## SDK & build flavors

| Property | Value |
| :--- | :--- |
| **ABI** | `arm64-v8a` (`aarch64-linux-android`) |
| **SDK levels** | `minSdk = 24` (Android 7.0) · `targetSdk = 35` (Android 15) · `compileSdk = 36` |
| **NDK & Java** | NDK `28.2.13676358` · Java 17 bytecode target (OpenJDK 21 in CI) |
| **Network permission** | None in a release build. Debug builds have `INTERNET`, because Flutter's tools need it |
| **Sideload build** *(default)* | Vaults in app-private storage or anywhere on device/SD card (`MANAGE_EXTERNAL_STORAGE`) |
| **Play Store build** (`PYXIS_PLAY_STORE=1`) | Vaults in `<app data>/vaults/<name>` only; release manifest strips all external storage permissions |

---

## What is different on Android

Rust enforces every rule (`crates/pyxis-service/src/platform.rs`); the Flutter UI only hides
controls that would lead to an error. The rules are plain functions unit-tested on desktop
(`cargo test -p pyxis-service platform`).

| Topic | Computer | Android |
| --- | --- | --- |
| Where vaults live | Any folder you choose | Any folder on the phone or SD card (needs "All files access"), or inside Pyxis (`<app data>/vaults/<name>`, deleted on uninstall). Play Store build: inside Pyxis only |
| Folder picker | Yes | Android's folder picker, for a vault's folder (sideload build only) |
| Vault on a server | Through a mounted folder | Through another app's folders (`ACTION_OPEN_DOCUMENT_TREE`), vaults for a synced folder only; can be changed if that app allows it |
| Move vault… | Yes | Yes (sideload build only) |
| Add files | Native file dialog | Android's picker (`ACTION_OPEN_DOCUMENT`, read and write; `content://` files, opened by Rust via JNI) |
| Add folder | Yes | Yes: Android's folder picker (Storage Access Framework), walked by Rust (`crates/pyxis-service/src/tree.rs`) |
| Share sheet ("Share → Pyxis") | No | Yes: shared files wait in memory until a vault is unlocked (`crates/pyxis-service/src/share.rs`) |
| Drag and drop import | Yes | No (refused) |
| Export | Yes | No (refused); "Save to device" instead |
| Save to device | No (refused: use Export) | Yes, after one "not encrypted" warning with the file count. One file via "Save as" (`ACTION_CREATE_DOCUMENT`); several files/folders into one picked folder (`ACTION_OPEN_DOCUMENT_TREE`), recreating sub-folders. Rust decrypts straight into each document's file descriptor (`crates/pyxis-service/src/devicesave.rs`) |
| Delete originals: **wipe** (overwrite, then delete) | Optional ("best-effort wipe", `wipeAfterImport`) | Never: forced off in Rust, whatever the UI or settings say |
| Delete originals: **plain delete** | No (refused: `not-on-this-device`) | Optional, off by default (`deleteAfterImport`): asks the app holding each original to delete it; NOT a secure erase |
| Argon2 "Paranoid" (1 GiB) | Offered | Not offered, and refused for a new vault |
| Free-memory check before unlock | No | Yes: Argon2 memory + 64 MiB must be free, else `not-enough-memory` |
| Lock when hidden | A setting | Always: Flutter `WidgetsBindingObserver` calls Rust to lock on `AppLifecycleState.paused`, except while a system picker ticket is held (5 minutes max) |
| Lock when an SD card or USB drive is taken out | No | Always, also if the vault is somewhere else |
| Screenshots / recent-apps thumbnail | Allowed | Blocked (`FLAG_SECURE`, set before `super.onCreate`) |
| Backups | Your choice | Off (`allowBackup="false"` plus exclude-everything rules) |
| Quick unlock with biometrics | No | Optional, off by default, Android 9+ ([BIOMETRIC.md](BIOMETRIC.md)) |

Vault names: 1 to 64 characters after trimming, no leading or trailing dot, none of
`/ \ : * ? " < > |`, no control, text-direction or invisible characters. A symlinked vault folder
is refused. In the Play Store build, anything outside `<app data>/vaults` is also refused.

Error codes (`crates/pyxis-core/src/problem.rs`, mirrored in `app/lib/core/errors.dart`):
`not-on-this-device`, `not-enough-memory`, `delete-not-allowed`, `original-changed`, `unreachable`, and
`view-only`.

Images, thumbnails, text/Markdown notes, and rendered PDF pages are returned from Rust to Flutter
as raw bytes in RAM (never written to disk and zero-wiped on cache eviction or Lock). Videos and
audio stream directly from `pyxis-core` to `libmpv` (`media_kit`) in memory via
`mpv_stream_cb_add_ro` (`pyxis://`). No HTTP server is started on Android, and a release build has no
`INTERNET` permission.

---

## Vaults anywhere (sideload build)

A vault is a folder with `vault.pxh` and `vault.pxc`, or with `vault.pxh`, `packs/`, and `roots/` if it is
for a synced folder. On sideload builds, Pyxis can keep it in any folder on the phone or SD card so
uninstalling Pyxis does not delete it, and a new install (or a computer) can open it with the password.

- **Permission:** "All files access" (`MANAGE_EXTERNAL_STORAGE`, Android 11+), or the storage
  permission on Android 10 and older. With it, vault files are plain files so locking, fsync, and
  atomic write-then-rename work just as on desktop (SAF cannot rename over a file or lock one).
- **Start screen:** Lists vaults inside Pyxis and, while "Remember the vaults you open" is on, external
  vaults you opened or added ([user guide](USER_GUIDE.md#the-list-of-vaults)). **Add vault…**
  offers a new vault, with a choice of `Where to keep it` (`Documents/Pyxis (default)`,
  `Choose folder…`, or `Inside Pyxis (app storage)`), an existing one, or one on a server.
- **Folder picker:** Only folders on internal storage or an SD card / USB drive have a real path;
  Downloads, cloud drives, and other apps' folders are refused. Vaults for a synced folder are the exception:
  they can be opened in another app's folder and copied there (see below).
- **Move** (while locked, never decrypts; `crates/pyxis-service/src/relocate.rs`): copies
  into `<destination>/<name>` (fsync, byte-for-byte comparison), `vault.pxh` last, and only then
  deletes the old files. Any failure removes the partial copy and leaves the original intact. While
  the copy is unfinished, it has the file `.pyxis-moving`; if the app is killed, the next move to the
  same place clears it away.
- **Visibility:** Other apps with "All files access" can see and copy the encrypted files and the
  vault folder name; choose a neutral name if that matters.
- **Quick unlock** keys live in the Android Keystore and are deleted on uninstall, so a reinstall
  always asks for the password.

### Play Store build

Google Play restricts "All files access" to narrow app categories. A Play Store release build keeps
vaults strictly inside `<app data>/vaults/<name>` and hides external-folder pickers and Move:

```sh
cd app
PYXIS_PLAY_STORE=1 flutter build apk --release --flavor phone --target-platform android-arm64
```

When `PYXIS_PLAY_STORE=1` is set, `app/android/app/build.gradle.kts` sets
`manifestPlaceholders["pyxisLegacyExternalStorage"] = "false"`, overlays
`app/android/app/src/playstore/AndroidManifest.xml` onto the **`release`** source set (stripping
`MANAGE_EXTERNAL_STORAGE`, `READ_EXTERNAL_STORAGE`, and `WRITE_EXTERNAL_STORAGE` via
`tools:node="remove"`), and passes `--features play-store` to `cargo ndk` (`ANDROID_ALL_FILES` in
`crates/pyxis-service/src/platform.rs`).

---

## Vaults on a server, through another app

**Open vault on a server…** (both builds) opens a [vault for a synced folder](FORMAT.md) that another app has:
one that connects to a server and shows its folders in Android's picker (a `DocumentsProvider`), such as
SFTP-SAF. Pyxis still has no `INTERNET` permission. How to use it:
[user guide](USER_GUIDE.md#opening-a-vault-on-a-server-from-an-android-phone).

- **Permission:** `ACTION_OPEN_DOCUMENT_TREE`, with a persisted **read and write** grant for that one folder
  (`takePersistableUriPermission`), or only a read grant if the other app gives no more. It is given back when
  the vault is taken off the list. A vault that an older version put on the list has a read grant only:
  choose its folder again to change it.
- **The copy** (`crates/pyxis-service/src/remote/mirror.rs`): `<app data>/remote/<random id>/` has the vault's
  `vault.pxh` and `roots/`, `remote.json` (the folder's address and name in the other app), and `pages/`. It
  is brought up to date before each unlock and with **Look for changes**. If that fails, the vault does not open:
  the copy may be an old state. Copies that are not on the list any more are deleted.
- **The data** (`remote/fetch.rs`): pages of the packs are fetched when something reads them, by at most 3
  threads that each keep one file open and read ahead. All page reads go through `PackSource`
  (`crates/pyxis-core/src/container/packs/source.rs`); every page is authenticated there like one from a file.
  No answer for 30 seconds counts as unreachable. Lock, Cancel and leaving the app end all waits.
- **The cache** (`remote/cache.rs`): fetched pages stay in `pages/`, encrypted as they came, up to 1 GiB, and never
  more than a quarter of the free space. What was not used for longest goes first.
- **Copying a vault there** (`remote/copy.rs`, `remote/upload.rs`): **Copy into a new vault…** for a synced folder
  can go to a folder of another app. The picked folder is read and written with a grant that is not persisted;
  it is kept only if the copy worked and the vault is put on the list. Each pack is made in memory, written
  through a `PackTarget` (`crates/pyxis-core/src/container/packs/target.rs`) by one of 3 threads, then read back
  and compared, and written again up to 4 times if that fails. The read-back is needed: when SFTP-SAF's
  connection breaks, it opens another one and goes on, and what was on its way is missing in the middle of the
  file, without an error and with the right length. No more than 64 MiB wait at a time. The empty vault that the
  copy starts with (at most 32 MiB, encrypted) is on the phone until the end. When the other app also lists all
  packs and the root with the right length, `vault.pxh` is written, so an unfinished copy is no vault. If the
  copy fails, is cancelled, or the vault locks, the new folder is deleted.
- **Saving a change** (`remote/writer.rs`): the vault can be changed if the grant includes writing and the other
  app says that files can be made in `packs/` and `roots/` (`FLAG_DIR_SUPPORTS_CREATE`). New packs are uploaded
  and compared as for a copy, and the root is written last, so a save is there completely or not at all (Vault
  Law 17). Nothing is stored unencrypted, and no file that is there is ever changed. If the connection breaks,
  the change is undone in the open vault and what was uploaded is deleted, as far as the other app can be
  reached. If it breaks just when the root is written, Pyxis can't know the outcome: it says so, and leaves the
  packs. Cancel works until the root is written. Lock ends all waits. Reading waits while a change is saved.
- **Refused for these vaults** in Rust (`not-on-this-device`): a new password, recovery key or keyfile, which
  would replace `vault.pxh` (SAF can't do that in one step), cleaning up, and what would download all of it:
  check, recover, duplicates, and copying into a new vault. If the vault can't be changed, or on a TV, every
  change is refused (`view-only`, Vault Law 20).
- **Previews** are made from pictures of up to 1 MiB, and of files that were just added. They are saved only for
  those, so that looking at a vault never uploads anything.

---

## Going to the background, and the file picker

Android's file picker is another app's Activity, so opening it pauses Pyxis—which normally locks the
vault. The picker guard in Rust (`crates/pyxis-service/src/picker.rs`, unit-tested on desktop)
handles this cleanly:

- Operations that open system UI (Add files, Add folder, Save to device, choosing a vault or a folder for
  one, and the "All files access" screen) take a RAII picker ticket right before opening the system UI and
  release it on drop when it returns.
- While a ticket is held, and for at most **5 minutes** after it was taken, pausing does not lock.
  If the picker is still open when the 5 minutes expire, a timer locks the vault anyway.
- Once the picker returns, backgrounding locks immediately again.
- A vault that is still being opened when Pyxis goes to the background does not open.
- Long work that holds the auto-lock off (`AutoLockController.beginHold`: adding files, exports, merging, copying the vault)
  also keeps the screen on, since a screen that turns off locks the vault and ends the work. Leaving Pyxis still
  does that.
- Shares do not touch the guard: sharing into Pyxis brings it to the foreground.
- Background locking is triggered by Flutter's `WidgetsBindingObserver.didChangeAppLifecycleState`
  in `app/lib/main.dart` (`AppLifecycleState.paused` → `onAppPaused()` → Rust
  `lock_in_background()`), which wipes keys/caches, emits `locked-in-background`, and pops all
  pushed Flutter routes/dialogs back to the lock screen.

Picked files are opened directly by Rust through Kotlin JNI (`PyxisBridge.kt` →
`ContentResolver.openFileDescriptor`; file descriptors never enter Dart). Each gets the decoded tail
of its `content://` URI when valid, else `imported-<UTC time>-<n>.<ext>` (extension guessed from
magic bytes). `content://` URIs are scrubbed from all error details.

---

## Add folder (Storage Access Framework)

"Add folder…" opens `ACTION_OPEN_DOCUMENT_TREE` via `PyxisPlugin.kt` (owned in
`app/android/app/src/main/kotlin/dev/pyxis/app/`), invoked from Rust over JNI with a picker ticket.
The read-only grant is never persisted (`takePersistableUriPermission` is not called).

Rust walks the tree (`crates/pyxis-service/src/tree.rs`), requesting one folder listing at a time
(`listChildren`, `DocumentsContract`). Rules mirror desktop `import.rs`: every path passes
`clean_entry_path`, iterative stack (no recursion), max 64 levels and 20,000 entries, cycle-safe,
virtual documents skipped, and each file opened only when reached.

---

## Share sheet ("Share → Pyxis")

The phone app registers share-sheet intent filters in
`app/android/app/src/phone/AndroidManifest.xml` for single and multiple images, videos, audio files,
and documents (plus `*/*` for mixed multi-file selections; plain text/links are excluded). The TV app is
not in the share sheet.

- `MainActivity.kt` captures shared `content://` URIs into `SharedInbox` (memory only) on cold start
  (`onCreate`) and warm start (`onNewIntent`, `singleTask`). Rust pulls them via `takeShared` on
  resume (`crates/pyxis-service/src/share.rs`).
- Rust accepts only external `content://` URIs (no `file://`, nothing from Pyxis itself), capped at
  500 files and 32 GiB per import. Waiting lists expire after 30 minutes or on Lock/Discard and are
  never written to disk.

---

## Delete originals after import: wipe vs plain delete

Two distinct options:

- **Desktop:** **Delete originals after import** (`wipeAfterImport`, CLI `--wipe-originals`): a best-effort
  wipe that overwrites the file, then deletes it
  ([threat model](THREAT_MODEL.md#deleting-originals-after-import-best-effort-wipe)). Always forced off in
  Rust on Android.
- **Android:** **Delete originals after import (plain delete)** (`deleteAfterImport`, off by default): not a
  secure erase, and flash storage, a trash folder or backups may keep copies. Every import asks for
  confirmation first. Refused in Rust on desktop.

Order (`crates/pyxis-service/src/importer.rs` `delete_originals`): every file is imported, fsynced,
decrypted back, and verified; nothing is deleted until the whole import succeeds (and nothing after
Cancel); each original is re-hashed and must still match before Kotlin runs `deleteDocuments`
(`DocumentsContract.deleteDocument`, Android 11+ `MediaStore.createDeleteRequest` with a picker
ticket, or `ContentResolver.delete`). Refusals are reported per file without stopping other items.

---

## Quick unlock with biometrics

**Settings & Security → Quick unlock with biometrics** (off by default; requires vault password +
one strong biometric match to enable) lets **Quick unlock with biometrics** on the unlock screen
open the vault under **Strict**, **Balanced (recommended)**, or **Relaxed** rules (custom policies
are also supported in Rust's `policy.rs`). The password is always required again after a phone
restart, failed matches, biometric enrollment changes, password change/rekey, or **Lock & require
password**.

Requires Android 9+ (API 28) and a strong biometric. `AndroidManifest.xml` declares `USE_BIOMETRIC`
only (`USE_FINGERPRINT` is removed via `tools:node="remove"`), `build.gradle.kts` includes
`androidx.biometric:biometric:1.1.0`, and `QuickUnlockPlugin.kt` is called directly from Rust via
JNI (`crates/pyxis-ffi/src/android_jni.rs`) so wrapped Keystore secrets never enter the Dart VM
heap. Full design & checklist: [BIOMETRIC.md](BIOMETRIC.md).

---

## The phone layout

See [MOBILE-UI.md](MOBILE-UI.md) for the full Flutter layout and gesture reference. In short:

- An adaptive `Scaffold` (`app/lib/features/browser/vault_shell.dart`) with a top `AppBar` (drawer
  toggle, vault title, `+` Add menu incl. New text note, Slideshow, Vault info, Settings, Lock), a
  compact single-row toolbar, a slide-out `Drawer` housing the `Folders` and `Tags` tabs, a docked
  audio mini-player when audio is playing, and double-back-to-exit at the vault root.
- A responsive `GridView.builder` (pinch to adjust 1–5 columns) or `ListView.separated`, scrollable
  breadcrumbs, Command Palette & search, sort, native mobile bottom sheets, and a selection bar when
  items are selected.
- Safe-area padding (`SafeArea`), 44–48 dp touch targets, four dark and two light color schemes with WCAG
  contrast checks (`app/test/security_and_invariants_test.dart`), and in-memory photo (with EXIF/GPS
  scrubber), video, audio, PDF, and Text/Markdown viewers.

---

## Building it yourself (Linux)

### 1. Tools

- **Rust** stable (2024 edition) with `rustup target add aarch64-linux-android` and
  `cargo install cargo-ndk --version 4.1.2 --locked` (the version that CI uses)
- **Flutter SDK** stable (Dart `^3.14.2`)
- **OpenJDK 21** and Android SDK/NDK (`platforms;android-36`, `build-tools;36.0.0`,
  `ndk;28.2.13676358`)

### 2. Directly owned Android project

`app/android/` is directly owned in the repository (no patch scripts):

- `MainActivity.kt` extends `FlutterFragmentActivity`, sets `FLAG_SECURE` before `super.onCreate`,
  captures share-sheet intents into `SharedInbox`, and registers `PyxisAndroidHost` with Rust via
  JNI (`PyxisBridge.kt`);
- `PyxisPlugin.kt` and `QuickUnlockPlugin.kt` live beside `MainActivity.kt`, and so do
  `RemoteCredsPlugin.kt` (saved server logins of the TV app) and `UsbStoragePlugin.kt` (USB drives on a TV,
  and the signal that a drive or SD card was taken out);
- `src/main/AndroidManifest.xml` sets `android:allowBackup="false"`, `res/xml/backup_rules.xml`,
  `res/xml/data_extraction_rules.xml`, `USE_BIOMETRIC`, and **no** `INTERNET` permission. `src/phone/` adds
  the share-sheet intent filters, `src/tv/` what a TV needs, `INTERNET` included, and `src/debug/` and
  `src/profile/` the `INTERNET` permission that Flutter's tools need;
- `app/android/app/build.gradle.kts` defines two apps, `phone` (`dev.pyxis.app`, this document) and
  `tv` (`dev.pyxis.tv`, [ANDROID-TV.md](ANDROID-TV.md)), and runs `cargo ndk` automatically to build
  `libpyxis_ffi.so` for the chosen one before packaging.

### 3. Build and install an APK

```bash
cd app
flutter build apk --debug --flavor phone --target-platform android-arm64
adb install -r build/app/outputs/flutter-apk/app-phone-debug.apk

# Release APK (add PYXIS_PLAY_STORE=1 for Play Store build without All files access):
flutter build apk --release --flavor phone --target-platform android-arm64
```

Always pass `--flavor`: it picks the app to build, and it is part of the APK's file name. Use a release build
for real vaults: a debug build has the `INTERNET` permission.

For the [TV app](ANDROID-TV.md), also for TVs that run 32-bit apps only (needs
`rustup target add armv7-linux-androideabi`):

```bash
flutter build apk --release --flavor tv --target-platform android-arm64,android-arm
```

For an x86_64 emulator (needs `rustup target add x86_64-linux-android`), and only as a debug build. For the
TV app, use `--flavor tv`:

```bash
PYXIS_ANDROID_EMULATOR=1 flutter build apk --debug --flavor phone --target-platform android-x64
# From the repository folder, on a fresh emulator. It refuses real devices. The TV part makes a system
# user for its SFTP server, so it runs only on GitHub Actions.
scripts/check-android-emulator.py phone app/build/app/outputs/flutter-apk/app-phone-debug.apk
```

### 4. What CI checks and builds

- `.github/workflows/ci.yml`, job **`Android Rust FFI check`**: runs `cargo check -p pyxis-core` and
  `cargo clippy -p pyxis-ffi --lib -- -D warnings` for `aarch64-linux-android` (blocking).
- `ci.yml`, job **`Android TV Rust (network code)`**: runs Clippy with the TV app's Cargo features on
  Linux and for both TV ABIs, and the tests of its network clients.
- `ci.yml`, job **`Android apps (Kotlin, permissions)`**: compiles the Kotlin of both release apps and
  checks their merged manifests with `scripts/check-android-app.py`. A permission that is not on that
  script's list, such as `INTERNET` in the phone app, fails the job.
- `.github/workflows/android-apk.yml` (manual `workflow_dispatch`): builds a release APK of the phone or
  the TV app (optional `play_store` boolean), signs it (with `ANDROID_KEYSTORE_*` secrets or a throwaway
  debug key), and uploads it for 7 days. This workflow and `release.yml` run
  `scripts/check-android-app.py` on the finished APK, which also checks that it has libraries for our
  processors only, and that the phone app's library contains no network code.
- `.github/workflows/android-emulator.yml` (every week, by hand, and on pull requests that change
  `app/android/`, the TV app's code, the workflow or its script): runs
  `scripts/check-android-emulator.py` for both apps.
  - **Phone app, Android 15:** it creates a vault inside Pyxis, locks it, tries a wrong password, unlocks
    it, stops the app, and unlocks it again.
  - **TV app, Android TV 16**, with the keys of a remote control only: it adds a vault on a read-only
    OpenSSH server, checks the server's key, logs in each time, looks at a picture, plays a video, locks,
    and unlocks again after a restart. A server with another key must get no password, and nothing from
    the vault may be left readable in the app's files. It also opens a single-file vault from a virtual
    USB drive, which must not change it, and must lock when the drive is taken out.
  - For both, a screenshot of the open vault must be blank, and the log must have no crash, no ANR, no
    Dart error and no password. They are x86_64 debug builds: release builds (R8), real ARM devices,
    biometrics, pickers, keyfiles, real USB drives, WebDAV and S3 are not covered. Nor are saved server
    logins: they need a hardware-backed key store, which no emulator has. The test checks that the TV app
    refuses to save one without it.

---

## Checks still needed (on real phones)

- Live playback via `libmpv` `mpv_stream_cb_add_ro` (`pyxis://`) across hardware/software decoders
  and Android versions.
- Large video imports through `content://` JNI descriptors and SAF folder trees on internal storage,
  SD cards, and cloud providers.
- Picker background-lock exception: Add files / Add folder / Save to device do not lock while the
  picker is open, and home/app-switcher after returning locks immediately.
- Share-sheet cold and warm starts; plain delete across Files, Gallery (`MediaStore`), and cloud
  providers.
- `AppLifecycleState.paused` delivery across home, app switcher, screen off, and incoming calls,
  plus `FLAG_SECURE` blanking recents thumbnails (screenshots: checked on the emulator).
- Quick unlock checklist ([BIOMETRIC.md](BIOMETRIC.md) §5), including StrongBox hardware.
- Free-memory check (`/proc/meminfo` `MemAvailable`) accuracy on memory-constrained devices.
- Vaults anywhere (sideload): creating, opening, moving across storage/SD card (exFAT locking and
  rename unverified), and surviving reinstall.

## Known gaps

- No desktop Export, drag-and-drop, or overwrite-wipe on Android (**Save to device** and optional
  plain delete replace them).
- SAF folder listings via `DocumentsContract` can be slow on very large trees.
