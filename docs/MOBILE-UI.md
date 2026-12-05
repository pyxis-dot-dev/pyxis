# Pyxis on a phone: the mobile UI

Status: the phone UI is implemented in Flutter (`app/lib/`) and verified with automated Flutter
widget and invariant tests. Real-device QA across multiple phones is still needed; see "Not
verified" at the end.

**Summary.** On Android (and narrow screens), Pyxis looks and works like a phone app. There is a
bar at the top with the vault's name, search and Lock, and a bar at the bottom with Files, Tags,
Import and Settings. Menus and dialogs slide up from the bottom. The Back button or gesture closes
whatever is on top, one step at a time (via Flutter `PopScope`). The viewer fills the screen and
works with swipes, pinches and taps. On desktop, the sidebar layout is preserved.

## 1. Scope and rules

* **Adaptive Flutter UI.** `platformInfo()` comes from Rust (`crates/pyxis-service/src/platform.rs`).
  Narrow/Android layouts use bottom navigation, modal bottom sheets, and drawer/sheet browsers,
  while wide desktop windows show the persistent folder-tree sidebar and toolbar.
* **Security rules stay as they are:**
  * Rust enforces every policy (`crates/pyxis-service`).
  * No WebView, no HTML injection surface, and no network access (`INTERNET` permission removed).
  * View preferences and the opt-in Diagnostics log hold zero vault names, paths, tags, or secrets.
  * Locking in the background is enforced directly by Rust via `MainActivity.onPause` → JNI.
* **Accessibility:**
  * WCAG AA/AAA contrast invariants are enforced in `app/test/security_and_invariants_test.dart`.
  * Every control has tooltips / semantic labels and minimum 44–48 dp touch targets.
  * Flutter's native `MediaQuery` scales text automatically with system font size and respects
    `disableAnimations` / reduced motion.

## 2. Principles

1. **One hand, thumb zone.** Frequent actions sit at the bottom: the navigation, the Import button
   and the selection actions. The top bar holds what is used less often: search and Lock.
2. **Touch targets of at least 48 dp** where there is room, and never less than 44 CSS px. A test
   checks every visible control on the phone layouts.
3. **Safe areas.** The bars pad with `env(safe-area-inset-*)`, for notches and the gesture bar.
4. **No hover, no right-click, no rubber band.** Every action has a visible button. A long press
   selects. "⋯" opens an item's actions. Selection mode has its own bottom bar.
5. **Back always means "one step back".** It closes, in this order:
   * a sheet or dialog;
   * the item menu;
   * the viewer;
   * the selection;
   * the search or tag filter.

   Then it goes up a folder. At the top level of the vault it **locks** the vault and shows the
   start screen. On the start screen it leaves Pyxis. So leaving with Back always locks first.
6. **Nothing jumps.** The bars have fixed heights; only the file list scrolls.

## 3. Navigation model

```text
┌──────────────────────────────┐
│ Photos            🔍  ⇅  🔒  │  top app bar (title = vault name, search, view options, lock)
│ ‹ Vault › Vacation › 2024  ⌂ │  breadcrumb strip (scrolls sideways), Folders sheet button
│ 3 folders · 12 files · 40 MB │  summary
│ ┌────┐ ┌────┐                │
│ │    │ │    │   file grid    │  2 columns at 360–412 px, more on tablets; list view optional
│ └────┘ └────┘                │
│                              │
│ Files   Tags  (＋)  Settings │  bottom navigation; (＋) = Import, a raised round button
└──────────────────────────────┘
```

* **Bottom navigation:** Files, Tags, Import and Settings.
  * Import is the floating action button: a raised round button docked in the bar as its third
    item. It opens the Import sheet: Add files, Add folder, and New folder.
  * Tags opens the browse sheet on its Tags tab.
  * Settings opens Settings full screen.
  * Files closes any sheet and shows the files.
* **Top app bar:** the vault's name, plus three buttons:
  * Search opens a search row with the scope menu.
  * View options opens a sheet with sort, direction, grid/list and Slideshow.
  * Lock.
* **Breadcrumb strip:** Up, then the folder chain as a strip that scrolls sideways and stays
  scrolled to the end. A "Folders" button opens the browse sheet on its Folders tab (the folder
  tree). The desktop side panel is not shown on a phone.
* **Selection mode** starts with a long press or the tick box. The bottom navigation is replaced
  by a selection bar:
  * a row with the count, Select all and Clear;
  * two rows of large buttons: Move to, Copy to, Tags, Delete, then Rename, Cut, Copy. On a
    tablet or in landscape, as many as fit per row.

  Export is not offered on Android; Rust refuses it. "Save…" (files and folders) saves decrypted
  copies through Android's pickers after a "not encrypted" warning (`src/devicesave.rs`).
* **Back handling:** handled natively by Flutter's `PopScope` and `Navigator`: Back closes any
  open modal sheet/dialog or viewer first, exits selection mode or search/tag filter, moves up a
  folder, and at the top level of the vault locks it before returning to the start screen.

## 4. Screens and states

| Screen | Phone layout | States |
| --- | --- | --- |
| Start | Logo, vault list as big rows, "New vault" field | no vaults, shared files waiting, error, note after locking |
| Unlock | Large password field with Show/Hide, "Unlock with fingerprint" first when allowed | wrong password, quick-unlock reason, working |
| Create | Password twice with Show/Hide, strength, encryption and unlock strength | measuring, warnings, mismatch |
| Files | App bar, crumbs, summary, grid (default) or list, bottom navigation | loading, empty vault, empty folder, no search results, tag filter, damaged files note, progress card, undo toast |
| Selection | Count / Select all / ✕, action grid at the bottom | 1 item (Rename on), many items, cut/copied (Paste here) |
| Browse sheet | Tabs: Folders (tree) and Tags (cloud, all/any, Manage tags) | no tags, many tags (Show more), filter active |
| Import sheet | Add files, Add folder, New folder | busy (buttons off) |
| View sheet | Sort by, direction, Grid/List, Slideshow | — |
| Sheets (dialogs) | Every `<dialog>` slides up from the bottom; Settings, Change password, Rekey, Quick unlock and Slideshow settings are full screen | errors in place, buttons in a sticky footer |
| Item menu | The "⋯" menu as a bottom sheet | busy (items off) |
| Viewer | Edge to edge. Tap shows or hides the bars. Swipe for next/previous, swipe down to close, pinch or double-tap to zoom. Rotate, Slideshow and its settings in a bottom bar; Info, Lock and Close at the top; no filmstrip and no zoom buttons. Big video controls with a 44 px seek bar (volume: the phone's keys) | loading, error, video, slideshow, info sheet |

## 5. Gestures (`ui/gestures.js`, pure and tested)

* **Tap:** moved less than 10 px and lasted less than 500 ms.
* **Double tap:** two taps within 300 ms and 30 px. In the viewer it zooms to 2.5× there, or back
  to fit. On a video it skips 10 s back (left half) or forward (right half).
* **Tap on a video:** shows or hides the controls, like on a picture. It does not pause; ▶ / ❚❚
  is in the control bar.
* **Swipe sideways:** the picture follows the finger, with its neighbours beside it
  (`ui/gallery.js`). Letting go after a flick (at least 50 px within 800 ms, the `touch.js` rule)
  or after dragging past 35% of the width glides to the next or previous item; otherwise it glides
  back. Not when zoomed in (a drag pans). The current picture loads first, then up to two ahead
  and one behind; farther ones are dropped, so memory stays bounded.
* **Swipe down:** at least 90 px within 800 ms, or a drag past 25% of the height, mostly
  downwards, not zoomed in. It closes the viewer; the backdrop fades while dragging.
* **Messages:** a result message ("Deleted 10 files.") goes away after 4–9 s (longer text stays
  longer; a finger on it holds it), and Undo after 6 s. Both can be swiped away sideways. Errors
  stay until dismissed (`ui/toast.js`).
* **Pinch:** zoom (existing).
* **Long press:** 500 ms on an item selects it (existing). The tick box and "⋯" are always
  visible buttons too, so no action needs a gesture.

## 6. Keyboard and font size

* The password fields use `autocomplete="off"`. Show/Hide switches `type` between `password` and
  `text`; the field is hidden again on submit, on lock and when the screen changes. The vault name
  field uses `autocapitalize="off"`.
* **The on-screen keyboard:** `visualViewport` gives the keyboard's height as `--kb`. Screens and
  sheets add that much space at the bottom, and the focused field is scrolled into view.
* **Font scaling:** the phone layout uses `rem` and min-heights, never fixed text heights, so it
  works at 200% (tested).

## 7. Performance

* Thumbnails load lazily (`loading="lazy"`), as before.
* A folder is built in steps (60 cards first, then 24 per task) so a large folder or a cleared tag
  filter does not freeze the page. Cards also use `content-visibility: auto`, so off-screen cards
  skip layout work. This is tested with 5,000 items in the mock.
* The folder tree stays virtualised; its rows are 44 px on a phone (`--tree-row-h`).
* Sheets animate only `transform` and `opacity`, and not at all with reduced motion.

## 8. Decisions

* **Light theme:** none. Pyxis is dark only, and adding a light theme is not small.
  `prefers-color-scheme` is therefore not used.
* **Import:** the floating action button is docked in the bottom navigation as its middle item.
  The bar would otherwise need two Import buttons.
* **Folder tree:** it moves into the browse sheet (tab Folders), and the breadcrumbs stay on
  screen.
* **Pull to refresh:** not added. The list refreshes itself after every change, and a pull would
  clash with scrolling.
* **Swipe actions on items:** not added. The "⋯" button and selection mode cover them, and a
  sideways swipe on a list is easy to trigger by accident.
* **Haptics:** nothing new; only the existing short vibration on a long press.
* **Viewer filmstrip and zoom buttons:** hidden on Android. Swipes and pinch / double tap replace
  them, and the bottom of the screen is kept for the thumb's buttons.
* **Keyboard shortcuts** (Settings): hidden on Android; a phone has no keyboard for them.
* **Tablets** use the same phone UI with more grid columns, and centred, narrower sheets.
* **The item menu** opens as a bottom sheet over a dimmed page. A tap outside closes it and does
  nothing else, so it can't open the item underneath.

## 9. Not verified (needs checks on real phones)

* How the gestures feel (tap vs swipe thresholds, double-tap timing, pinch zoom).
* Android system Back gesture / button flow across sheets, viewer, selection mode, and vault lock.
* On-screen keyboard inset handling across diverse Android OEM keyboards.
* Safe areas on phones with a notch, and the gesture bar.
* Large system font sizes and display sizes.
* Scrolling a 5,000-item folder on a mid-range phone.
