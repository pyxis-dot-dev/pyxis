# Pyxis on Android (experimental)

Status: **experimental**. The Rust core/service/FFI crates and Flutter UI compile for Android
(`arm64-v8a`) and enforce every Android rule below. Real-device verification across multiple
phones is still needed; see "Checks still needed".

iOS is not planned (it needs a Mac and a paid developer account).

## What is different on Android

Rust enforces every rule (`crates/pyxis-service/src/platform.rs`); the Flutter UI only
hides the controls that would lead to an error. The rules are plain
functions with unit tests that run on any computer
(`cargo test -p pyxis-service platform`).

| Topic | Computer | Android |
| --- | --- | --- |
| Where vaults live | Any folder you choose | Any folder on the phone or SD card (needs "All files access"), or inside Pyxis (`<app data>/vaults/<name>`, deleted on uninstall). Play Store build: inside Pyxis only |
| Folder picker | Yes | Android's folder picker, for a vault's folder (sideload build only) |
| Move vault… | Yes | Yes (sideload build only) |
| Add files | Native file dialog | Android's picker (ACTION_OPEN_DOCUMENT, read and write; `content://` files, opened by Rust) |
| Add folder | Yes | Yes: Android's folder picker (Storage Access Framework), walked by Rust (`src/tree.rs`) |
| Share sheet ("Share → Pyxis") | No | Yes: shared files wait in memory until a vault is unlocked (`src/share.rs`) |
| Drag and drop import | Yes | No (refused) |
| Export | Yes | No (refused); "Save to device…" instead |
| Save to device | No (refused: use Export) | Yes, after one "not encrypted" warning with the file count. One file through the "Save as" picker (ACTION_CREATE_DOCUMENT); several files, folders or both into one folder picked once (ACTION_OPEN_DOCUMENT_TREE), with the vault's sub-folders recreated (createDocument, folder type). Rust decrypts straight into each new document's file descriptor (`src/devicesave.rs`) |
| Delete originals: **wipe** (overwrite, then delete) | Optional ("best-effort wipe", `wipeAfterImport`) | Never: forced off in Rust, whatever the page or settings say |
| Delete originals: **plain delete** | No (refused: `not-on-this-device`) | Optional, off by default (`deleteAfterImport`): asks the app holding each original to delete it; NOT a secure erase |
| Argon2 "Paranoid" (1 GiB) | Offered | Not offered, and refused for a new vault |
| Free-memory check before unlock | No | Yes: Argon2 memory + 64 MiB must be free, else `not-enough-memory` |
| Lock when hidden | A setting | Always: Rust locks when the app goes to the background, except while Add files has the system picker open (5 minutes at most) |
| Screenshots / recent-apps thumbnail | Allowed | Blocked (`FLAG_SECURE`, see below) |
| Backups | Your choice | Off (`allowBackup="false"` plus exclude-everything rules) |
| Quick unlock with biometrics | No | Optional, off by default, Android 9+ ([BIOMETRIC.md](BIOMETRIC.md)) |

Vault names: 1 to 64 characters after trimming, no leading or trailing dot,
none of `/ \ : * ? " < > |`, no control, text-direction or invisible
characters. A vault folder that is a symlink is refused. In the Play Store
build, so is anything but a folder directly in `<app data>/vaults`.

Error codes (pyxis-core `problem.rs`, mirrored in `app/lib/core/errors.dart`):
`not-on-this-device` ("That isn't available on this device.") and
`not-enough-memory`, both saying what to do instead; for the plain delete,
`delete-not-allowed` (the app holding the original refused) and
`original-changed` (it changed after the import, so it was kept).

Images and thumbnails are returned directly from Rust to Flutter as raw bytes in RAM (never
written to disk and zero-wiped on cache eviction or Lock). Videos stream directly from `pyxis-core`
to `libmpv` (`media_kit`) in memory via `mpv_stream_cb_add_ro` (`pyxis://`). No HTTP server is
started on Android, and `INTERNET` is completely absent from `AndroidManifest.xml`.

## Vaults anywhere (sideload build)

A vault is a folder with `vault.pxh` and `vault.pxc`. Pyxis may keep it in
any folder on the phone or its SD card, so it doesn't depend on the app:
uninstalling Pyxis doesn't delete it, and a new install (or a computer)
opens it with the password.

- **Permission:** "All files access" (`MANAGE_EXTERNAL_STORAGE`, Android
  11+), or the storage permission on Android 10 and older. Pyxis opens the
  system screen the first time it needs it. With it, vault files are plain
  files, so locking, fsync and the header's write-then-rename work exactly
  as on a computer. (The Storage Access Framework can't rename over a file
  or lock one, which the vault format needs.)
- **Start screen:** the vaults inside Pyxis, then the vault folders you
  opened elsewhere (`knownVaults` in the settings file, paths only, only
  while "Remember the last vault folder" is on), each with a short place.
  **Where** (new vault): Documents/Pyxis (default), Choose folder…, or
  Inside Pyxis. **Open vault…** picks a vault's folder.
- **Folder picker:** only folders on the phone's own storage or an SD card
  / USB drive have a path; Downloads, cloud drives and other apps' folders
  are refused ("Choose a folder on the phone or its SD card.").
- **Move** (start screen; on a computer "Move…" under the remembered
  vault): only while locked, never decrypts (`src/relocate.rs`). It copies
  `vault.pxc` first and `vault.pxh` last into
  `<destination>/.pyxis-moving-<name>` (each file: temp name, fsync,
  rename, then compared byte for byte with the original), renames that
  folder to `<name>`, and only then deletes the old files. Any failure
  first removes the partial copy and leaves the original untouched.
- **Visibility:** other apps with "All files access" (file managers,
  backup apps) can see and copy the vault's files. They are encrypted, and
  the folder name is visible; choose a neutral name if that matters.
- **Quick unlock** uses a key in the Android Keystore, which uninstalling
  deletes: after a reinstall it asks for the password, as for a new phone.

### Play Store build

Google Play allows "All files access" only for a few kinds of apps. A Play
Store build keeps vaults inside Pyxis (as before) and hides Where, Open
vault… and Move. Set `PYXIS_PLAY_STORE=1` when building the APK:

```sh
cd app
PYXIS_PLAY_STORE=1 flutter build apk --release --target-platform android-arm64
```

`app/android/app/build.gradle.kts` automatically overlays `src/playstore/AndroidManifest.xml`
(which strips `MANAGE_EXTERNAL_STORAGE`, `READ_EXTERNAL_STORAGE`, `WRITE_EXTERNAL_STORAGE`, and
`requestLegacyExternalStorage` via `tools:node="remove"`) and passes `--features play-store` to
`cargo ndk` (`ANDROID_ALL_FILES` in `crates/pyxis-service/src/platform.rs`).

## Going to the background, and the file picker

Android's file picker is another app's screen, so opening it sends Pyxis to
the background (`WindowEvent::Suspended`), which normally locks the vault.
Without an exception, Add files could never work. The rule, in Rust
(`src/picker.rs`, unit-tested on any computer):

- Add files takes a picker "ticket" right before the picker opens and
  drops it as soon as the picker returns, however it returns (files, Back,
  an error, a panic: the ticket is released on drop, so it can't get
  stuck).
- While a ticket is held, and for at most 5 minutes after the first one
  was taken, `Suspended` doesn't lock. The skipped lock is not forgotten:
  if the picker is still open when the 5 minutes are up, a timer locks the
  vault then (as if it had just gone to the background).
- Once the picker has returned, going to the background locks as before.
  `Resumed` changes nothing either way; an old timer from an earlier
  picker never locks because of a newer one.
- Add files, Add folder, Save to device, **Open vault…** (sideload: the
  vault-folder picker), **Choose folder…** for a new vault, and the
  "All files access" permission screen all open system UI and take a
  ticket. Desktop Export is refused before any dialog opens. On a Play
  Store build, Open vault… and Choose folder… are hidden and refused.
- Shares don't touch the guard: a file shared to Pyxis brings it to the
  front (`Resumed`), which neither takes nor releases a ticket.
- The Flutter UI defers background locking on Android to Rust: `MainActivity.onPause` notifies
  `PyxisBridge` / `PyxisHandle::lock_in_background` directly, and Rust emits `locked-in-background`
  over the FFI event stream when a lock occurs.

Picked files are opened directly by Rust through the Kotlin JNI bridge (`PyxisBridge.kt` →
`ContentResolver.openFileDescriptor`; file descriptors never pass through Dart). Each one gets the
last part of its `content://` address as its name when that decodes to a valid name with an
extension, else `imported-<UTC time>-<n>.<ext>` (the extension from the file's first bytes). A file
that can't be opened, can only be read as a stream, or gets an unusable name is listed on its own
("Picked file 2: …") with the usual error code, message and hint; `content://` addresses are
removed from the technical detail. "Opening picked files…" shows progress before the import's own
progress.

## Add folder (Storage Access Framework)

Android has no folder paths for other apps' files. "Add folder…" opens
Android's folder picker (`ACTION_OPEN_DOCUMENT_TREE`) through `PyxisPlugin.kt`
(directly owned in `app/android/app/src/main/kotlin/dev/pyxis/app/`), invoked by Rust via JNI with
a picker ticket around it like Add files. The grant is read-only and is never
made persistent (`takePersistableUriPermission` is not called), so it ends
with the app.

Rust walks the tree (`crates/pyxis-service/src/tree.rs`, unit-tested with a fake tree), asking
Kotlin via JNI for one folder listing at a time (`listChildren`, `DocumentsContract`). The rules
are the desktop's (`import.rs` `plan_folder_import`): every file becomes `<folder you are
in>/<picked folder>/<path inside it>`, every name passes `clean_entry_path` (a display name with
`/` in it is refused, not turned into folders), an explicit stack instead of recursion, at most 64
levels and 20,000 entries, each folder listed once (no cycles), virtual documents (e.g. online
documents with no bytes of their own) skipped. Each file is opened only when the importer reaches
it, so a big folder never holds thousands of open files. Problems are listed per file with code,
message and hint, by vault name, never by address.

## Share sheet ("Share → Pyxis")

Pyxis appears in Android's share sheet for one or several images, videos,
audio files and documents (`share-intent-filters.xml`; several files also
with `*/*`, the type Android uses for a mixed selection; plain text such as
links is not offered). It asks for no storage permission: each share comes
with a temporary read grant.

- `MainActivity.kt` puts the shared `content://` addresses into
  `SharedInbox` (Kotlin, memory only): on a cold start from the starting
  intent, on a warm start from `onNewIntent` (the activity is
  `singleTask`). Rust takes them over (`takeShared`) when the page asks and
  on `Resumed`, and keeps them in memory only (`src/share.rs`).
- Rust accepts only `content://` addresses from other apps (no `file://`,
  nothing served by Pyxis itself), at most 500 files and 32 GiB per import.
  The list is dropped after 30 minutes, when an unlocked vault locks, on
  "Discard", and when the app is killed. It is never written anywhere; the
  page only ever learns how many files wait.
- Locked: the start screen says "N shared files waiting – unlock a vault to
  import them". Unlocking asks right away where to import them (the open
  vault, a folder of it) and imports at once (the grants are temporary).
  For another vault: Discard, lock, open that vault and share again.
- Names follow the picker's rules (`imported-<UTC time>-<n>.<ext>` when the
  address has no usable name).

## Delete originals after import: wipe vs plain delete

Two different options with different names, so nobody mistakes one for the
other:

- **Computers: "Delete originals after import (best-effort wipe)"**
  (`wipeAfterImport`, `--wipe-originals` in the CLI): overwrite, then
  delete (see THREAT_MODEL). On Android it is forced off in Rust: overwriting
  means nothing on flash storage, and a `content://` file has no path to
  overwrite.
- **Android: "Delete originals after import (plain delete, not a secure
  wipe; flash storage and trash/backups may keep copies)"**
  (`deleteAfterImport`, off by default). Switching it on asks first, and
  every import with it on asks again with the number of files ("Import and
  delete originals" / "Import, keep originals" / Cancel, Cancel focused).
  Rust refuses it on a computer and ignores it while the setting is off.

The order (`importer.rs` `delete_originals`, tested with a fake provider):
each file is imported, fsynced and decrypted back and compared (the
desktop wipe's checks); nothing is deleted before the whole import is done,
nothing after Cancel; then each original is read once more and must still
hash to what went into the vault. Only those are deleted, in ONE request
to Kotlin (`deleteDocuments`):

1. Files from Add files: Pyxis's own picker (`pickFiles`,
   ACTION_OPEN_DOCUMENT) asks for write access, so
   `DocumentsContract.deleteDocument` works where the provider allows it.
2. Gallery items (a MediaStore address, or a media document mapped with
   `MediaStore.getMediaUri`): one system "Allow Pyxis to delete?" prompt
   for all of them (`MediaStore.createDeleteRequest`, Android 11+). Rust
   holds a picker ticket while it is up. On Android 10 and older these
   are kept ("needs Android 11 or newer").
3. Anything else: `ContentResolver.delete`.

A refusal changes nothing else and is reported per file:
`delete-not-allowed` (the app doesn't let Pyxis delete it, or Deny was
chosen), `original-changed`, `not-found`. The result says exactly how many
originals were deleted and lists every kept one with the hint to delete it
in the app it came from. Add folder keeps its read-only grant: its gallery
files can still go through prompt 2, other files are usually kept.

## Quick unlock with biometrics

Settings → "Quick unlock (biometrics)" (off by default; needs the vault
password and one fingerprint to switch on) lets "Unlock with fingerprint"
open the vault, within rules: Strict, Balanced (default), Relaxed or Custom.
The password is always needed again after a phone restart, failed
fingerprints, a new fingerprint, a password change and "Lock and require
password", and after the chosen time, idle time and number of quick
unlocks. The unlock screen says why when the password is needed. Requires
Android 9 or later and a strong biometric (fingerprint; most face unlocks
are not "strong"). The manifest (`app/android/app/src/main/AndroidManifest.xml`) declares `USE_BIOMETRIC` only
(`USE_FINGERPRINT` is stripped via `tools:node="remove"`), `build.gradle.kts` includes
`androidx.biometric:biometric:1.1.0`, and `QuickUnlockPlugin.kt` is directly owned in
`app/android/app/src/main/kotlin/dev/pyxis/app/` and called directly from Rust via JNI
(`crates/pyxis-ffi/src/android_jni.rs`) so wrapped Keystore secrets never enter Dart. Design,
trade-offs and the phone checklist: [BIOMETRIC.md](BIOMETRIC.md).

## The phone layout

The full design (principles, navigation, screens, gestures, decisions) is
[MOBILE-UI.md](MOBILE-UI.md). In short:

The Flutter UI asks Rust (`platformInfo()`) and adapts its layout for Android and narrow screens
(`app/lib/features/browser/vault_shell.dart`, `app/lib/features/viewer/photo_viewer.dart`,
`app/lib/features/auth/auth_screens.dart`).

- A top app bar (the vault's name, Search, Sort and view, Lock) and a
  bottom navigation bar: Files, Tags, Import (Add files, Add folder, New folder) and Settings.
- A responsive grid of square thumbnails or a list, horizontally scrollable breadcrumbs, and a
  drawer/sheet for the folder tree and tags.
- Tap opens a folder, image or video. A long press selects and starts selection mode; then taps
  select or unselect.
- Every dialog and menu respects safe areas (`SafeArea`), 44–48 dp touch targets, WCAG AA/AAA
  contrast (`app/test/security_and_invariants_test.dart`), and step-by-step Back navigation via
  Flutter's `PopScope`.

## Building it yourself (Linux)

### 1. Tools

- **Rust** stable 1.85+ with `rustup target add aarch64-linux-android` and `cargo install cargo-ndk`
- **Flutter SDK** (stable)
- **OpenJDK 21** and Android SDK/NDK (`platforms;android-36`, `build-tools;36.0.0`, `ndk;27.2.12479018`)

### 2. Directly owned Android project

`app/android/` is directly owned in the repository (no patch script required):

- `MainActivity.kt` extends `FlutterFragmentActivity`, sets `FLAG_SECURE` before `super.onCreate`
  (no screenshots, screen recording, casting to non-secure displays, or recent-apps thumbnail),
  captures share-sheet intents into `SharedInbox`, and registers `PyxisAndroidHost` with Rust via
  JNI (`PyxisBridge.kt`);
- `PyxisPlugin.kt` and `QuickUnlockPlugin.kt` live directly beside `MainActivity.kt`;
- `AndroidManifest.xml` has `android:allowBackup="false"`, `res/xml/backup_rules.xml`,
  `res/xml/data_extraction_rules.xml`, share-sheet intent filters, `USE_BIOMETRIC`, and **no**
  `INTERNET` permission;
- `app/android/app/build.gradle.kts` invokes `cargo ndk -t arm64-v8a` automatically to compile
  `libpyxis_ffi.so` into `jniLibs/arm64-v8a/` before packaging.

### 3. Build and install a debug or release APK

```bash
cd app
flutter build apk --debug --target-platform android-arm64
adb install -r build/app/outputs/flutter-apk/app-debug.apk

# Release APK (add PYXIS_PLAY_STORE=1 for Play Store build without All files access):
flutter build apk --release --target-platform android-arm64
```

### 4. What CI checks and builds

- `.github/workflows/ci.yml`, job "Android cross-check (aarch64-linux-android)":
  `cargo check -p pyxis-core` and `cargo clippy -p pyxis-ffi --lib -- -D warnings` for
  `aarch64-linux-android`.
- `.github/workflows/android-apk.yml` (manual `workflow_dispatch`): builds a release ARM64 APK
  (`flutter build apk --release --target-platform android-arm64`), optionally with
  `PYXIS_PLAY_STORE=1`, signs `pyxis-android-arm64.apk` (using `ANDROID_KEYSTORE_*` secrets if
  set, or a throwaway key otherwise), and uploads it as an artifact for 7 days.

## Checks still needed (on real phones)

These have not been checked systematically across real Android devices:

- The app starts, decodes thumbnails/images in memory, and plays video via `libmpv`
  `mpv_stream_cb_add_ro` (`pyxis://`) with hardware/software decoding.
- Android's file picker returns `content://` files opened directly in Rust via JNI; big videos
  import without running out of memory; names come out sensibly
  (`imported-<UTC time>-<n>.<ext>` when the provider hides the name).
- The picker exception: Add files with the vault unlocked doesn't lock it,
  pressing Back in the picker doesn't either, and home or the app switcher
  after the picker has returned does lock.
- The Kotlin JNI bridge (`PyxisBridge.kt` / `PyxisPlugin.kt`) on more devices. Add folder: the tree
  picker opens and returns, listings work on the phone's own storage, an SD
  card and a cloud provider (Drive), the structure is kept, virtual
  documents are skipped; Add folder doesn't lock the vault.
- Share sheet: Pyxis shows up for photos, videos and documents (one and
  several); cold start (Pyxis not running) and warm start (running,
  locked or unlocked) both show the files waiting; the read grant still
  works when the import starts after unlocking.
- Plain delete, per provider: files from a picked folder (Files app,
  Downloads, SD card) are deleted; Gallery/MediaStore shares are refused and
  listed with the hint; cloud providers may refuse or move to their trash.
- `MainActivity.onPause` arrives on every way of leaving the app (home, app switcher, screen off, a
  phone call), and the vault locks each time.
- `FLAG_SECURE` blanks the recent-apps thumbnail and screenshots.
- Quick unlock (BIOMETRIC.md §5): the Keystore key is created in the TEE
  or StrongBox; the prompt appears over Pyxis without locking the vault;
  the failure limit closes the prompt; a reboot, a new fingerprint and a
  lockout are detected; removing `USE_FINGERPRINT` doesn't break the
  prompt on Android 9.
- The free-memory check uses `/proc/meminfo` `MemAvailable`; Android may
  report more or less than it will really give an app.
- Pinch zoom, swipe, 44–48 dp targets, safe-area padding, and `PopScope` Back navigation on a
  phone with a notch and gesture navigation.
- Vaults anywhere: the "All files access" screen opens and returns;
  creating in Documents/Pyxis, on an SD card and in a picked folder; Open
  vault…; Move (inside Pyxis → phone, phone → SD card, and back); a move
  cancelled by killing the app leaves the original working; vaults survive
  uninstalling and reinstalling Pyxis (quick unlock asks for the password).
  File locking and rename on an SD card's exFAT are unverified.
- Uninstalling deletes only vaults kept inside Pyxis.

## Known gaps

- No desktop Export, drag and drop or wipe on Android. "Save to device"
  saves files and folders through Android's pickers instead.
- Folder listings via `DocumentsContract` can still be slow on very large SAF trees.
