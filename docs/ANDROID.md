# Pyxis on Android (experimental)

Status: **experimental**. The Rust code compiles for Android and enforces
the Android rules below; the page has a phone layout. A debug APK has been
used on one phone, where the main features (unlocking, browsing, Add files,
Add folder, the share sheet and quick unlock) appear to work. It has not
been checked systematically or on other phones; see "Checks still needed".

iOS is not planned (it needs a Mac and a paid developer account).

## What is different on Android

Rust enforces every rule (`crates/pyxis-app/src/platform.rs`); the page only
hides the controls that would lead to an error. The rules are plain
functions with unit tests that run on any computer
(`cargo test -p pyxis-app platform`).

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

Error codes (pyxis-core `problem.rs`, mirrored in `ui/errors.js`):
`not-on-this-device` ("That isn't available on this device.") and
`not-enough-memory`, both saying what to do instead; for the plain delete,
`delete-not-allowed` (the app holding the original refused) and
`original-changed` (it changed after the import, so it was kept).

Media responses from the `pyxis://` protocol carry `Cache-Control: no-store`
(as on a computer). The Linux-only loopback video server is never started on
Android; videos play through `pyxis://` with HTTP Range requests, as on
Windows.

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
vault… and Move. One switch, used in two places:

```sh
PYXIS_PLAY_STORE=1 crates/pyxis-app/android-patches/apply-android-patches.sh
cargo tauri android build --features play-store
```

The first leaves the permissions and `requestLegacyExternalStorage` out of
the manifest (and removes them if a sideload build put them there); the
second is the Cargo feature `play-store` (`ANDROID_ALL_FILES` in
`platform.rs`). Run the script without the variable to go back. A sideload
APK built from an unpatched manifest says "This build of Pyxis can't use
folders outside the app." instead of failing later.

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
- The page ignores `visibilitychange` on Android (the picker hides it too);
  Rust decides and tells it with `locked-in-background`.

Picked files are opened by Rust through tauri-plugin-fs (a file descriptor
from Android's ContentResolver). Each one gets the last part of its
`content://` address as its name when that decodes to a valid name with an
extension, else `imported-<UTC time>-<n>.<ext>` (the extension from the
file's first bytes). A file that can't be opened, can only be read as a
stream, or gets an unusable name is listed on its own ("Picked file 2:
…") with the usual error code, message and hint; `content://` addresses
are removed from the technical detail. "Opening picked files…" shows
progress before the import's own progress.

## Add folder (Storage Access Framework)

Android has no folder paths for other apps' files. "Add folder…" opens
Android's folder picker (ACTION_OPEN_DOCUMENT_TREE) through Pyxis's own
small Kotlin plugin (`android-patches/PyxisPlugin.kt`, `pickTree`), with a
picker ticket around it like Add files. The grant is read-only and is never
made persistent (`takePersistableUriPermission` is not called), so it ends
with the app.

Rust walks the tree (`src/tree.rs`, unit-tested with a fake tree), asking
Kotlin for one folder listing at a time (`listChildren`,
DocumentsContract). The rules are the desktop's (`import.rs`
`plan_folder_import`): every file becomes `<folder you are in>/<picked
folder>/<path inside it>`, every name passes `clean_entry_path` (a display
name with `/` in it is refused, not turned into folders), an explicit stack
instead of recursion, at most 64 levels and 20,000 entries, each folder
listed once (no cycles), virtual documents (e.g. online documents with no
bytes of their own) skipped. Each file is opened only when the importer
reaches it, so a big folder never holds thousands of open files. Problems
are listed per file with code, message and hint, by vault name, never by
address.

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
are not "strong"). The manifest gets `USE_BIOMETRIC` only (the
`androidx.biometric` library's `USE_FINGERPRINT` is removed), between
`pyxis-quick-unlock` markers added by `apply-android-patches.sh`, which also
adds the `androidx.biometric:biometric:1.1.0` dependency and copies
`QuickUnlockPlugin.kt`. Design, trade-offs and the phone checklist:
[BIOMETRIC.md](BIOMETRIC.md).

## The phone layout

The full design (principles, navigation, screens, gestures, decisions) is
[MOBILE-UI.md](MOBILE-UI.md). In short:

`ui/platform.js` asks Rust (`platform_info`) and sets
`<html data-platform="android">`. Every phone rule is scoped to that (most of
them in `ui/mobile.css`; a Node test checks every selector), and
`ui/mobile.js` runs only then, so a computer looks and behaves exactly as
before.

- A top app bar (the vault's name, Search, Sort and view, Lock) and a
  bottom navigation: Files, Tags, Import (a raised round button: Add files,
  Add folder, New folder) and Settings.
- A grid of big square thumbnails (two columns on a phone, more on a
  tablet) or a list. The breadcrumbs scroll sideways; the folder tree and
  the tag browser are in a sheet.
- Tap opens a folder, image or video. A long press (500 ms) selects and
  starts selection mode; then taps select or unselect. A selection bar
  replaces the bottom navigation: Select all, Clear, Move, Copy to, Tags,
  Delete, Rename, Cut, Copy, Save (no Export).
- Every item has a visible "⋯" button for its menu, which opens as a
  bottom sheet (no right-click or hover on a phone). The rubber band never
  starts from a finger.
- Every dialog is a bottom sheet; Settings and the long forms are full
  screen. Touch targets are at least 44px everywhere (tested), safe-area
  padding (notch, gesture bar), no long-press text selection, no rubber band.
- **Back** goes one step back: it closes a sheet or dialog (like Cancel),
  the item menu or the viewer, ends selection mode, clears a search or tag
  filter, goes up a folder, and at the top of the vault **locks** it. On the
  start screen it leaves Pyxis. This uses one browser-history entry (Tauri
  moves the WebView back when Back is pressed); no new permission.
- Viewer: edge to edge; a tap shows or hides the bars; swipe left or right
  for next / previous (when not zoomed in), pinch or double-tap to zoom,
  swipe down to close. Rotate and slideshow are at the bottom; big video
  controls with a thumb-sized seek bar.
- The unlock and create screens have Show password, big fields and the
  fingerprint button first; the layout makes room for the on-screen
  keyboard (`visualViewport`).
- The gesture and Back rules are pure functions in `ui/touch.js`,
  `ui/gestures.js` and `ui/mobilenav.js` (Node tests). The UI scenarios
  `android_*` and `phone_*` run the real page with touch at 390x844,
  360x740, 844x390 and 800x1280, with axe-core, the 44px check, 200% text,
  reduced motion and a 5,000-item folder.

## Building it yourself (Arch Linux)

Everything below is free. Versions are the ones the current build was made with.

### 1. Tools

```bash
sudo pacman -S jdk21-openjdk android-tools android-udev rustup
rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android
# Arch's cargo-tauri package is 2.11.x; the project needs 2.12 or newer:
cargo install tauri-cli --version "^2.12" --locked
```

The Android SDK command-line tools: download "Command line tools only" from
<https://developer.android.com/studio#command-line-tools-only>, unpack to
`~/Android/Sdk/cmdline-tools/latest`, then:

```bash
export JAVA_HOME=/usr/lib/jvm/java-21-openjdk
export ANDROID_HOME="$HOME/Android/Sdk"
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$PATH"
yes | sdkmanager --licenses
sdkmanager "platform-tools" "platforms;android-37.0" "build-tools;37.0.0" "ndk;30.0.16248370"
export NDK_HOME="$ANDROID_HOME/ndk/30.0.16248370"
```

### 2. Generate the Android project (once)

```bash
cd crates/pyxis-app
cargo tauri android init --ci
android-patches/apply-android-patches.sh
```

`init` writes `crates/pyxis-app/gen/android` (Gradle project, Kotlin
`MainActivity`, manifest). The patch script then adds Pyxis's hardening and
Android parts, and is safe to run again (it only changes what isn't patched
yet):

- `MainActivity.kt` with `FLAG_SECURE` (no screenshots, screen recording,
  casting to non-secure displays, or recent-apps thumbnail of the window)
  and the share sheet hand-over;
- `PyxisPlugin.kt` next to it: Pyxis's small Tauri plugin (folder picker,
  folder listings, shared files, plain delete), registered from Rust;
- the share-sheet intent filters on `MainActivity` (no new permission);
- `android:allowBackup="false"`, `res/xml/backup_rules.xml` (Android 6 to
  11) and `res/xml/data_extraction_rules.xml` (Android 12+), both
  excluding everything from cloud backup and device-to-device transfer.

`gen/android` is already committed in the repository. Run the patch script again whenever `gen/android`
is regenerated or updated: the repository's `.gitignore` lets `crates/pyxis-app/gen/android` through
(launcher icons included) while still ignoring `gen/schemas`, and the `.gitignore` files `init` writes
leave out `build/`, `.gradle`, `local.properties` and the copied native libraries.

### 3. Build and install a debug APK

```bash
cd crates/pyxis-app
cargo tauri android build --debug --apk --target aarch64
adb install -r gen/android/app/build/outputs/apk/universal/debug/app-universal-debug.apk
```

Or `cargo tauri android dev` with the phone connected (USB debugging on).
A release APK needs your own signing key (`keytool`), see Tauri's
"Android code signing" guide; nothing in this repository is signed.

The native library in the APK must come from `cargo tauri android build`
(with or without `--debug`). The Tauri CLI turns on the
`tauri/custom-protocol` Cargo feature for packaged builds. Pyxis leaves
that feature off in `Cargo.toml` (`default = []`) so `cargo tauri dev`
can still load the UI from a development server.

Do not replace `libpyxis_app_lib.so` in a finished APK with a library
from a plain `cargo build --target aarch64-linux-android`, even
`--release`. That command does not enable
`tauri/custom-protocol`. On Android, Tauri then compiles in development
mode and proxies WebView requests for `https://tauri.localhost` to a
development server instead of serving the embedded UI from
`frontendDist` (`./ui`). With no server running, startup fails with
"Failed to request tauri.localhost" (or another "Failed to request …"
error). The UI files can still be present inside the `.so` and still
not be served.

To make a smaller test APK (for example to send it as a chat
attachment), let the Tauri CLI build it in release mode and only shrink
what the CLI produced:

```sh
cd crates/pyxis-app
cargo tauri android build --apk --target aarch64
# output: gen/android/app/build/outputs/apk/universal/release/app-universal-release-unsigned.apk
```

Then, on that APK only: `llvm-strip --strip-unneeded` the CLI-built
`lib/arm64-v8a/libpyxis_app_lib.so` (keep it stored, uncompressed), run
`zipalign -P 16 4`, and sign it with `apksigner`. Never swap in a
library from any other build. To check a library, look for the
development proxy: `strings libpyxis_app_lib.so | grep -c "Failed to
request"` must print 0 for an APK build.

### 4. What CI checks and builds

- `.github/workflows/ci.yml`, job "Android cargo check (non-blocking)":
  `cargo check` of `pyxis-core` and `cargo clippy -D warnings` of the app
  library for `aarch64-linux-android`, with the NDK GitHub's Ubuntu image
  already has. It is `continue-on-error` while Android is experimental: the
  runner's NDK changes on GitHub's schedule, and nothing Android is released
  yet.
- `.github/workflows/android-apk.yml` (manual `workflow_dispatch`): runs
  `apply-android-patches.sh`, builds a release APK for `aarch64`, verifies the
  UI is embedded (not a dev-server proxy), `zipalign`s and signs `pyxis-android-arm64.apk`
  (using `ANDROID_KEYSTORE_*` secrets if set, or a throwaway key otherwise),
  and uploads it as an artifact for 7 days.

## Checks still needed (on real phones)

These have not been checked systematically, or not on more than one phone:

- The app starts, the WebView loads `pyxis://` images and plays video with
  Range requests (codecs depend on the phone).
- Android's file picker returns `content://` files that Rust can open
  through tauri-plugin-fs (`src/mobile.rs`); big videos import without
  running out of memory; names come out sensibly
  (`imported-<UTC time>-<n>.<ext>` when the provider hides the name).
- The picker exception: Add files with the vault unlocked doesn't lock it,
  pressing Back in the picker doesn't either, and home or the app switcher
  after the picker has returned does lock.
- The Kotlin bridge (`PyxisPlugin.kt`) on more devices. Add folder: the tree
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
- `WindowEvent::Suspended` (Activity `onPause`) arrives on every way of
  leaving the app (home, app switcher, screen off, a phone call), and the
  vault locks each time.
- `FLAG_SECURE` blanks the recent-apps thumbnail and screenshots.
- Quick unlock (BIOMETRIC.md §5): the Keystore key is created in the TEE
  or StrongBox; the prompt appears over Pyxis without locking the vault;
  the failure limit closes the prompt; a reboot, a new fingerprint and a
  lockout are detected; removing `USE_FINGERPRINT` doesn't break the
  prompt on Android 9 (believed fine: Android 9+ accepts `USE_BIOMETRIC`).
- The free-memory check uses `/proc/meminfo` `MemAvailable`; Android may
  report more or less than it will really give an app.
- Pinch zoom and swipe feel right; the 44px targets and safe-area padding
  look right on a phone with a notch and gesture navigation.
- The phone UI (MOBILE-UI.md §9): the Back button and back gesture reach
  the page (Tauri's default `goBack()`), double tap and swipe down feel
  right, the on-screen keyboard leaves the password field visible, large
  system font sizes, and scrolling a 5,000-item folder on a mid-range phone.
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
- Folder listings run on Android's main thread (a very large folder may
  stutter the UI while it is walked).
- The generated manifest keeps Tauri's `INTERNET` permission (used by
  `cargo tauri android dev`); Pyxis makes no network requests.
  Removing it for release builds is a possible later hardening.
