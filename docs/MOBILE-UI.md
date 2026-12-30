# Pyxis on a phone: the adaptive Flutter UI

Status: implemented in Flutter (`app/lib/`) and verified with automated Flutter widget, controller,
and invariant tests (`app/test/`). Real-device QA across multiple phones is still needed; see
[Not verified](#5-not-verified-needs-checks-on-real-phones).

- Android platform rules & APK builds: [ANDROID.md](ANDROID.md)
- Desktop & CLI workflows: [USER_GUIDE.md](USER_GUIDE.md)
- Biometric quick unlock: [BIOMETRIC.md](BIOMETRIC.md)

---

## 1. Scope and security rules

- **Single adaptive Flutter codebase:** `app/lib/` queries Rust (`platformInfo()`) and adapts to
  screen width via `PyxisBreakpoints.isMobile`. Wide desktop windows show a persistent left
  `BrowserSidebar`; narrow/phone screens tuck the same sidebar into a slide-out `Drawer`.
- **Security invariants stay enforced in Rust:**
  - Rust enforces every platform policy (`crates/pyxis-service/src/platform.rs`).
  - No WebView, no HTML/JS injection surface, and zero `INTERNET` permission on Android.
  - Background locking on Android is triggered by Flutter's `WidgetsBindingObserver`
    (`AppLifecycleState.paused` in `app/lib/main.dart`) calling Rust `lock_in_background()`, which
    wipes keys/caches and pops all pushed Flutter routes/dialogs back to the lock screen.
  - Android Keystore and SAF file descriptors cross directly over Rust ↔ Kotlin JNI
    (`crates/pyxis-ffi/src/android_jni.rs`) and never enter the Dart VM heap.
- **Accessibility & theme:**
  - Material 3 color schemes: four dark ones (**Midnight Slate**, **AMOLED Pure Black** with a `#000000`
    canvas, **Nord Arctic**, **Graphite**) and two light ones (**Daylight**, **Warm Paper**), with seven
    accent colors or a custom one, via the `PyxisPalette` `ThemeExtension` (`app/lib/core/theme.dart`),
    verified by automated contrast and palette-enforcement tests in
    `app/test/security_and_invariants_test.dart`. Density, text size, and reduced motion can be set too.
  - Semantic labels/tooltips, `SafeArea` / `MediaQuery.paddingOf(context)` insets, system font
    scaling via `MediaQuery.textScalerOf(context)`, 44–48 dp touch targets, and subtle haptics
    (multi-select, pinch column snaps, double-back exit).

---

## 2. Navigation & layout (`VaultShell`)

```text
┌────────────────────────────────────┐
│ ☰  Vault Name     ＋  ▶  ⓘ  ⚙  🔒 │  Top AppBar (drawer, title, Add, Slideshow, Info, Settings, Lock)
│ ⌂ › Vacation › 2024      🔍 ⇅ ⊞   │  Compact single-row toolbar (breadcrumbs, search, sort, grid/list)
│ [Selection bar when items picked]  │  Rename · Move · Copy · Tag · Compress · Extract · Save/Export · Delete
│ ┌──────┐ ┌──────┐ ┌──────┐        │
│ │      │ │      │ │      │  Grid  │  Lazy GridView.builder (pinch to adjust 1..5 cols) or ListView.separated
│ └──────┘ └──────┘ └──────┘        │
│ [🎵 Docked Audio Mini-Player Bar]  │  Shown while encrypted audio is active (tap to expand Now Playing sheet)
└────────────────────────────────────┘
```

- **Top `AppBar`** (`app/lib/features/browser/vault_shell.dart`):
  - **Drawer toggle (`☰`)** on mobile opens the slide-out `Drawer` containing `BrowserSidebar` with
    **Folders** (tree) and **Tags** (list with per-tag `⋯` Rename/Delete) tabs.
  - **`+` (Add to vault)** popup menu: **Add files…**, **Add folder…**, **New text note…**, **New
    folder…**.
  - **Slideshow**, **Vault info & maintenance (`i`)** (including **Duplicate Finder**), **Settings
    (`⚙`)**, and **Lock (`🔒`)**. A vault on a server also has **Look for changes from other devices**.
- **Mobile bottom sheets & Back behavior:**
  - On mobile widths (`< 680 px`), entry details, tag picker, sort/filter, Command Palette, Now
    Playing audio sheet, and archive dialogs present as ergonomic draggable modal bottom sheets.
  - Pressing Android **Back** closes an open drawer, clears an active selection, or navigates up one
    folder; at the vault root, Back arms a **double-back-to-exit** confirmation (2-second toast
    window) so accidental swipes don't exit the app.
- **Selection bar:** Long-pressing an item (or toggling selection) reveals the selection bar with
  **Rename**, **Move**, **Copy**, **Tag**, **Compress**, **Extract**, **Save to device** (Android,
  `crates/pyxis-service/src/devicesave.rs`) or **Export** (desktop), **Delete**, and **Clear**.
- **Dialogs & full-screen routes:** Settings, Vault Info & Maintenance, Diagnostics, Photo Viewer,
  Video Player, PDF Viewer, and Text/Markdown Editor open as standard Flutter routes and
  automatically pop back to the lock screen whenever the vault locks (docked audio also stops and
  wipes immediately on Lock).

---

## 3. Viewers & touch gestures

- **Gallery (`app/lib/features/viewer/gallery_view.dart`):**
  - Tap opens a folder, image, video, audio track, PDF, text/Markdown note, or archive.
  - Long press starts selection mode (with haptic tick).
  - Two-finger pinch adjusts grid density between **1 and 5 columns** with a live column badge and
    haptic snap.
- **Photo viewer (`app/lib/features/viewer/photo_viewer.dart`):**
  - Shared-element `Hero` transition from the tapped gallery tile into full screen and back.
  - `PageView` horizontal swipe between images.
  - Pinch and double-tap to zoom; drag to pan while zoomed.
  - Vertical swipe-down to dismiss (`drag > 110 dp` or fast downward flick).
  - Tap toggles clean mobile HUD controls (rotate, compact slideshow pill, details bottom sheet with
    **Strip EXIF metadata**, save/export, close).
- **Video player (`app/lib/features/player/video_player_screen.dart`):**
  - `PageView` horizontal swipe between videos (auto-pauses any active audio track).
  - Tap toggles HUD controls (play/pause, seek slider, fullscreen, playlist, settings, and **Save current
    frame as thumbnail**).
  - Double-tap on the left or right third jumps 10 seconds back or forward, in the middle it toggles
    fullscreen. Holding plays at double speed. Pinch zooms, and drag pans while zoomed.
  - `PopScope` exits fullscreen on Back before closing the player.
- **Audio player (`app/lib/features/player/audio_mini_player.dart`):**
  - Tapping any audio file starts streaming via `pyxis://` (`libmpv`) and docks a compact mini-player
    bar at the bottom of `VaultShell` so you can keep browsing or writing notes.
  - Tapping the mini-player opens the **Now Playing** sheet with seek bar, folder queue, shuffle,
    repeat (off / all / one), and `0.75×`–`2×` playback speed.
- **PDF viewer (`app/lib/features/viewer/pdf_viewer.dart`):**
  - Pinch/zoom, page navigation buttons & jump-to-page dialog, rotate, dark-mode invert, and
    in-vault text search.
- **Text & Markdown editor (`app/lib/features/viewer/text_editor_screen.dart`):**
  - Offline UTF-8 editor with Edit / Preview Markdown toggle, Find & Replace, prose/monospace &
    word-wrap toggles, live word/line stats, and atomic save into `vault.pxc`.

---

## 4. Performance & memory hygiene

- **Lazy list & grid rendering:** `GridView.builder` (600 px scroll cache extent) and
  `ListView.separated` render only visible items, avoiding frame drops in large folders.
- **Bounded RAM caches:**
  - `MediaMemoryCache` (`app/lib/media/media_cache.dart`) bounds Dart image/thumbnail bytes and
    zero-fills evicted `Uint8List` buffers; cleared on Lock along with Flutter's `ImageCache`.
  - `PdfPageByteCache` (`app/lib/features/viewer/pdf_viewer.dart`) caps rendered PDF pages at 8
    pages / 24 MiB and zero-fills buffers on overwrite, eviction, close, and Lock.
  - `VideoThumbQueue` (`app/lib/media/video_thumb_queue.dart`) serializes desktop thumbnail requests.
- **On-screen keyboard:** Standard Flutter `Scaffold` inset resizing (`windowSoftInputMode="adjustResize"`)
  and `TextField(obscureText: ...)` with controllers cleared on submit, cancel, and dispose.

---

## 5. Not verified (needs checks on real phones)

- Gesture feel (tap vs. swipe thresholds, pinch column stepping, swipe-down dismiss) across screens.
- Android system Back gesture / button behavior across drawers, dialogs, viewers, and fullscreen
  video.
- On-screen keyboard inset handling across diverse OEM keyboards.
- Safe areas on notched displays and gesture navigation bars, plus large system font sizes.
- Scrolling a 5,000-item folder on a mid-range Android device.
