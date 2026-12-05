# Pyxis UI tests (not shipped with the app)

The real Tauri window can't easily be driven by tests, so the UI is tested in
two layers. Both run on free tools only.

## 1. Pure logic (Node, no browser)

These modules in `ui/` have no DOM code, so plain Node can test them:

- `tree.js`: folders, search, sort;
- `foldertree.js`: the folder tree side panel (folders from entry names and empty-folder markers,
  which rows show, the keyboard rules, the virtual scroll window, the panel prefs), tested with
  5,000 folders and 800 levels of nesting;
- `marquee.js`: rubber-band selection (rectangles, fast hit-testing checked against a brute-force
  scan, Ctrl/Shift modes, auto-scroll speed);
- `fm.js`: file manager selection rules, name checks, conflict / result / delete sentences, the
  shortcut list;
- `slideshow.js`: playlist, shuffle, timer, settings;
- `player.js`: video time, seeking and error texts;
- `strength.js`: the password strength hint and change-password form checks;
- `idle.js`: auto-lock timing;
- `keytext.js`: the password / master key / rekey messages and the vault-size hint;
- `errors.js`: turning Rust's `{code, message, hint, detail}` (or a plain string) into one error
  object with a stable code;
- `tagtext.js`: the tag rules (same as pyxis-core `tags.rs`), case-insensitive filtering, the
  selection's tags and the tag sentences;
- `dragtext.js`: the drag status line, the tip text and where it goes, the ghost's count badge;
- `tagcloud.js`: the tag cloud sizes (log scale), tag search, the "show more" cap, AND/OR filtering,
  the tag indicator text and the stored tab name;
- `kdftext.js`: the Argon2 preset numbers, help lines, warnings and time-estimate wording;
- `layouttext.js`: the sort-direction label ("A→Z", "0→9"), the vault folder name in the header,
  and arrow-key movement in the "⋯ More" menu;
- `devicesave.js`: Android "Save to device…": the "not encrypted" warning, the file count for
  folders and the summary (its test also checks in `filemanager.js` that the warning comes once, before the save);
- `wipe.js`: the "delete originals" texts and the import summary (its test also checks that the
  warning matches Rust's `LIMITS_WARNING`);
- `messages.js`: shared wording helpers: plurals ("1 file" / "2 files", never "file(s)"), numbers
  with separators, progress text ("Indexing… 61 of 100,000 files (0%)"), the Delete dialog's names
  and labels, and the empty-state words (never "empty" while the vault is still being read);
- `scrollhint.js`: when a scrolling dialog shows "▾ More below";
- `motion.js`: reduced motion (no slideshow crossfade) and the fade slider's seconds/ms;
- `touch.js`: the phone gestures (Android): tap = open or select, long press, "moved too far = a
  scroll", swipe direction in the viewer, pinch zoom factor;
- `gestures.js`: the viewer's tap, double tap (and its zoom), swipe down to close;
- `gallery.js`: the viewer's phone gallery: which pictures stay loaded, drag resistance at the ends,
  when a drag moves on or glides back, drag down to close;
- `toast.js`: how long messages and Undo stay on a phone, and when a swipe dismisses a card;
- `mobilenav.js`: what the Android Back button does next (dialog, menu, viewer, selection, filter,
  up a folder, lock at the top), the lit bottom-navigation tab, the keyboard height;
- `mobilecss.test.mjs` checks that every rule in `mobile.css` starts with
  `:root[data-platform="android"]`, so the phone layout can never change the desktop page;
- `contrast.test.mjs` reads the colours in `style.css` itself and fails if a text pair drops below
  4.5:1 or a control edge below 3:1 (see the table in section 12).

```bash
node --test crates/pyxis-app/ui-test/*.test.mjs
```

## 2. The real UI in headless Chrome, with a fake backend

`run_ui_tests.py` loads the real `ui/` files in Chrome. `mock-tauri.js` stands
in for Rust (`window.__TAURI__`): a fake vault with nested folders, and
generated images instead of the `pyxis://` protocol. CI runs these scenarios on
Ubuntu as a separate job. Set `window.__mock.pickKind = 'empty'` to get the
create-vault screen (with its Encryption menu) instead of unlock. Pages are served with the
app's Content-Security-Policy, so an inline script or style would fail the run.

One-time setup:

```bash
pip install --user -r crates/pyxis-app/ui-test/requirements.txt   # pinned playwright + pillow (same as CI)
# uses /usr/bin/google-chrome if it exists; otherwise:
python3 -m playwright install chromium
```

Run (from the repo root):

```bash
python3 crates/pyxis-app/ui-test/run_ui_tests.py
UI_ONLY=slideshow python3 crates/pyxis-app/ui-test/run_ui_tests.py   # a subset
```

Optional, for the accessibility scan (`w3_axe_scan_of_every_screen`): `npm ci` in
`crates/pyxis-app/ui-test/` installs [axe-core](https://github.com/dequelabs/axe-core) (MPL-2.0)
into `ui-test/node_modules/` (git-ignored, dev-only; the app never loads it). The scan runs axe
on the start, unlock, grid, list, settings, context menu, tag, viewer and slideshow-settings
screens and fails on any violation except the one documented in `AXE_SKIP`. Without it that
scenario prints a note and passes; CI installs it.

```bash
npm ci --prefix crates/pyxis-app/ui-test
```

Video scenarios need `ffmpeg` once: it makes a small VP9/Opus test clip in
`ui-test/.cache/` (git-ignored). Without ffmpeg they are skipped with a note.

### What the mock implements

`mock-tauri.js` plays the Rust side. The `__mock` hooks let a
scenario set up a situation or check what "happened":

- **Videos:** it stands in for the Linux loopback server (`video_source` returns
  `http://pyxis.test/loop/<token>/`) and serves the test clip with Range support.
- **Settings file:** kept in `sessionStorage`, so it survives `page.reload()` the way the real file
  survives a restart.
- **Quick unlock (Android):** `quick_status`, `quick_unlock`, `quick_enable`, `quick_set_policy`,
  `quick_disable`, `quick_lock_require_password`; `__mock.quick.blockedBy` is the rule that asks for
  the password (Rust's reason code) and `__mock.quick.outcome` what the next fingerprint prompt
  answers (`match`, `cancelled`, `failed`, `lockout`, `invalidated`).
- **Change password and rekey:** `change_password`, and `rekey_vault` with step-by-step progress;
  `__mock.rekeyCommitAt` is the step after which Cancel no longer works.
- **Drag and drop from the system:** `__mock.dragEnter(n)`, `__mock.dragLeave()` and
  `__mock.drop([...names])` emit the same `file-drop` events as `panel.rs`.
  `__mock.emit('window-hidden', null)` stands in for minimizing the window.
- **File manager:** `fm_check`, `fm_apply`, `fm_undo`, `fm_mkdir` and `fm_delete` follow pyxis-core
  `ops.rs` (conflict kinds, "keep both" numbering, folder markers named `<folder>/.pyxis-folder` that
  `list_entries` turns into `folders`). Copies write new ids (no progress or
  Cancel, matching Rust). Drag and drop inside the page uses Playwright's real HTML5 drag
  (`drag_to`).
- **Export:** `fm_export` plans like pyxis-core `export.rs` (a file keeps its own name, a folder its
  structure, markers become empty folders); `__mock.exportDest` plays the folder dialog (`null` =
  closed) and `__mock.exported` records what was "written".
- **Errors:** failures are `{code, message, hint, detail}` objects like `src/errors.rs`
  (some handlers still throw plain strings, which the page must handle too).
  `__mock.unlockFails = [code, message, hint, detail]` makes the next unlocks fail that way;
  `__mock.vaultChanged = true` makes listings fail with `vault-changed`.
- **Tags:** each entry may carry `tags`; `list_entries` returns them with the tag counts,
  `tagsProblem` and `tagsReadOnly` (set `__mock.tagsProblem` / `__mock.tagsReadOnly`).
  `tags_add` / `tags_remove` / `tags_rename` / `tags_delete` follow `tagcmds.rs` (folders stand for
  their files, one spelling per tag); copies carry tags to the new id.
- **Argon2 strength:** `kdf_presets` returns the same presets as `kdf.rs`;
  `kdf_benchmark` waits `__mock.benchmarkMs` and counts calls in `__mock.benchmarks`;
  `create_vault` / `change_password` accept `strength` and keep it in `__mock.strength`.
- **Auto-lock:** tested with Playwright's fake clock (`page.clock.run_for`).
- **Delete originals after import:** with `wipe: true`, `add_files` / `add_folder` /
  `import_dropped` only park the list (`__mock.pendingImport`) and return `pending`, like `lib.rs`
  `start_import`; `confirm_import` / `discard_import` take the token. `__mock.wipedOriginals` records
  what was "wiped", `__mock.changedOriginals` names files that pretend to change during the import
  (kept), and `__mock.importStepMs`, `__mock.folderFiles` and `__mock.pickFiles` set speed and lists.

- **Android:** `window.__MOCK_PLATFORM = "android"` (the `phone_scenario` decorator sets
  it, with a 390x844 touch viewport) makes `platform_info` say "android", `mobile_vaults` /
  `mobile_choose_vault` play the vault list (`__mock.mobileVaults`), `kdf_presets` drop Paranoid,
  and `pick_folder`, `add_folder`, `import_dropped`, `export_entry`, `fm_export` fail with
  `not-on-this-device` like `src/platform.rs`. `__mock.background()` plays the app going to the
  background (Rust locks, then emits `locked-in-background`). Without it, `platform_info` says
  "desktop" and nothing changes.
- **The phone UI (docs/MOBILE-UI.md):** `phone_sizes` runs a scenario at 390x844, 360x740, 844x390
  and 800x1280 (touch, mobile viewport). `phone_*` scenarios check every visible control is at
  least 44x44 CSS px (checkboxes with their label; inline links in a sentence excepted), axe on
  every main screen and sheet, no sideways scrolling, Back (`history.back()`, as Tauri does) step
  by step down to "lock at the top", the viewer gestures (dispatched touch pointer events), the
  on-screen keyboard (a smaller `visualViewport`), 200% text size, reduced motion, 44px tree rows
  and a 5,000-item folder. `desktop_page_unchanged_by_the_phone_ui` checks the computer page.

### Screenshots and limits

Screenshots land in `ui-test/screenshots/` (git-ignored). A failing scenario
also saves `FAIL-<name>.png`.

What this can't test: the real Rust protocol (that's covered by the unit tests
in `src/media.rs`, `src/video.rs` and `src/loopback.rs`), native dialogs, real
fullscreen, and WebKitGTK's own video behaviour (codecs, how it reads ranges,
its temp-file buffering): try those by hand in the real window
(`cargo tauri dev`, checklists below). Also not testable here: Tauri's real drag-and-drop events
(the mock emits what `on_drag_drop` would), the real config folder and its
file permissions (covered by the Rust tests in `src/config.rs` with a temp
folder), minimize detection, and how WebKitGTK throttles timers in a hidden
window.

## 3. Manual checklist for the app polish (`cargo tauri dev`)

1. Unlock a vault, quit, start again: the start screen offers "Unlock *name*".
   `~/.config/dev.pyxis.app/settings.json` contains only the settings and the
   folder path (`ls -l` shows `-rw-------`). "Forget" removes the path.
2. Rename the vault folder, start again, press "Unlock *name*": a clear
   "isn't there" message, no crash.
3. Write garbage into `settings.json`, start: defaults, and Settings shows a
   note; changing a setting replaces the file.
4. Drag a few photos and a folder with sub-folders from the file manager onto
   the window: the overlay appears, the import runs into the current folder
   with progress and Cancel, the sub-folders are kept. Drop while locked: the
   overlay says "Unlock a vault first" and nothing is added.
5. Settings → Change password: try too short, mismatch, wrong current, then a
   real change; lock and unlock with the new password; the old one fails.
   Again with "Also replace the vault's master key" ticked (it starts
   unticked; the size and free-space line should match `du -sb files` and
   `df`): the rekey progress follows, and the message starts with "Password
   changed and the vault key replaced." Once more, pressing Cancel early: the
   message starts with "Your password WAS changed." and the new password works.
6. Settings → Rekey on a copy of a vault with some big videos: progress moves,
   Lock is greyed out, Cancel early → "Nothing was changed" and the vault
   still opens; run again to the end → Cancel greys out after the switch, the
   vault stays open and every file still opens. Then `pyxis info` works.
7. Kill the app (`kill -9`) in the middle of a rekey, start it and unlock: the
   vault opens (rolled back or forward), no `.rekey` files are left.
8. Auto-lock: set 1 minute, don't touch anything: a warning toast after 30 s,
   then the start screen with "Locked automatically…". Moving the mouse during
   the warning cancels it. A playing slideshow locks too (unless "A playing
   video or slideshow counts as activity" is on). A long import doesn't lock.
9. "Lock when the window is minimized or hidden": minimize the window, restore
   it: it's locked. With it off, minimizing doesn't lock.
10. Shrink the window to its smallest: Lock and ⚙ stay top-right; Esc closes
    every dialog; Tab moves through the Settings controls.

## 4. Manual checklist for the file manager (`cargo tauri dev`)

Use a scratch vault (some photos, a short video, a few folders) and, for step 9, a copy of it.

1. **New folder** (toolbar, Ctrl+Shift+N, right-click on empty space): "a/b", "..", a name that exists
   and `.pyxis-folder` are refused with a message; a name with a leading space is kept as typed (a
   hint says so). The empty folder shows, opens, and survives Lock/unlock and `pyxis list`.
2. **Rename** a file (F2): the part before the extension is pre-selected; the new name shows at once,
   also after Lock/unlock. Rename a folder with many files: instant. Ctrl+Z (or the toast's Undo) puts
   it back. On disk only `vault.pxc` (plus `.pyxis.lock` while open) exists—no sidecar files appear.
3. **Selection**: click, Ctrl+click, Shift+click, the tick box on a card, Ctrl+A, Esc; arrow keys,
   Home/End, Shift+arrows, Space, Enter. A single click still opens images, videos and folders.
4. **Drag and drop**: drag files onto a folder card and onto a breadcrumb (moved); hold Ctrl (copied).
   No "Drop to encrypt" overlay appears for these internal drags and nothing is imported. Drag an item
   from Pyxis onto the desktop or a text editor: nothing is created, no name appears. Dragging a
   folder onto itself is refused.
5. **Cut / Copy / Paste** (Ctrl+X/C/V and the selection bar): cut items are dimmed, Paste moves them
   and empties the clipboard; a copy can be pasted twice. Lock empties the clipboard.
6. **Conflicts**: copy a file into a folder that has the same name: Replace / Keep both ("name (2).ext")
   / Skip; with several clashes, "Do this for the other N conflicts too"; Esc cancels everything and
   nothing changes. A file can't take a folder's name (Replace is disabled).
7. **Move to…**: select a file or folder and use "Move to…" to relocate it inside the vault; verify
   it plays from its new folder and `pyxis list` shows the updated path.
8. **Copy / Duplicate** a video: progress + Cancel, Lock greyed out; the copy plays.
9. **Delete** a selection of files and folders with the Delete key: the dialog says exactly what goes
   and Cancel has the focus.
10. **Container tampering & recovery** (on the copy): flip a byte inside `vault.pxc`, unlock, and run
    **Check** (or `pyxis check`) and **Recover to new container…** (or `pyxis recover`): damaged
    pages are reported cleanly and healthy entries recover into a fresh container.
11. **Crash safety**: `kill -9` the app during a large folder rename or a big copy; start again and
    unlock: the vault opens cleanly (old or new state) with no stray `.pxtmp` files left.
12. **Empty folders**: create an empty folder, lock and unlock: it is still shown as a folder, never
    as a `.pyxis-folder` file.
13. **Rekey** after some renames (Settings → Security): afterwards `pyxis check` passes and every file
    shows its current name.
14. **Search**: "This folder" vs "All files"; the breadcrumb says where it searched.
15. **Export**: cards and rows have no Export/Delete buttons; Export… is in the context menu, the
    selection bar and on Ctrl+E. One file: the "Save as" dialog. A folder (with an empty
    sub-folder) and a mixed selection: the system's folder dialog, then `<dest>/Docs/...` with the same
    structure and contents (open a few files), the empty folder exists, no `.pyxis-folder` file anywhere.
    Export the same folder again: a new "Docs (2)" appears and the first export is untouched. Put a
    file with the same name in the destination first: it is kept, the exported one is "name (2).ext". Export a big
    video and press Cancel: Lock is greyed out meanwhile, and no partial video is left in the
    destination. Repeat on Windows (names like `a:b` or `CON` must come out as `a_b`, `_CON`).
16. **Windows** (untested so far): check that dragging items onto folders works with WebView2; if not,
    Cut/Paste and "Move to…" are the way (and note it in ROADMAP.md).

## 5. Manual checklist for "Delete originals after import" (`cargo tauri dev`)

Use scratch COPIES of files you don't need, in a folder of their own.

1. **Default off**: a fresh settings file has Settings → Import unticked and no red sign in the
   toolbar. Tick it in Settings: "Wipe originals: ON" shows in the toolbar now and after a restart;
   clicking the sign opens Settings. There is no wipe checkbox in the toolbar.
2. **Real-window wipe**: with the setting on, "Add folder…" on a folder with sub-folders. The dialog
   shows the file count, the warning text, and Cancel has the focus (Enter = Cancel: nothing imported, nothing
   deleted). Again with "Import and delete originals": the progress shows "Encrypting…" then
   "Deleting originals [i/n]"; the summary says N imported, M wiped, K kept. The folder and its
   now-empty sub-folders are gone; nothing above the picked folder changed; every file opens in the vault.
   No `.pyxis-wipe-*` file is left anywhere.
3. **Files and drag and drop**: the same with "Add files…" and with a drop of files + a folder.
   "Import, keep originals" imports and deletes nothing.
4. **Read-only file**: `chmod 444 a.jpg` (in a writable folder): it is wiped. In a read-only folder
   (`chmod 555 dir`): kept, with "permission denied" in the summary, and its contents unchanged
   (`sha256sum` before/after).
5. **Symlink**: drop a symlink and a folder containing one: links are skipped (never followed), the
   target file is untouched. A file with a second hard link (`ln a.jpg b.jpg`) is imported but kept,
   with a "hard link" reason, and both names still have the data.
6. **Cancel mid-import**: a folder with a few big videos; press Cancel while "Encrypting…": the summary
   says every original was kept ("the import was cancelled"). Press Cancel during "Deleting originals":
   the file being wiped finishes, the rest are kept and listed.
7. **Changed during import**: start a big import with wipe and, once a file has been encrypted
   (but before "Deleting originals" reaches it), append to it (`echo x >> file`): that file is kept,
   "changed during the import", with its new contents.
8. **The vault folder itself**: "Add folder…" on the open vault's folder with the setting on: every file
   is refused ("inside this vault's folder"), nothing is deleted, the vault still opens.
9. **Lock while the dialog is open** (or auto-lock): the waiting list is forgotten; "Import" afterwards
   says it is no longer waiting.
10. **CLI**: `pyxis add vault file --wipe-originals` asks on the terminal (anything but "yes" does nothing);
    with `--password-stdin` it refuses without `--yes`.

## 6. Manual check after a WebKitGTK update (Linux)

The player avoids WebKitGTK's hidden media buffer file (`/var/tmp/WebKit-Media-*`, which would hold
decrypted video) by always setting the video element's `loop` attribute. That relies on WebKit
internals, so re-check it after a WebKitGTK update:

1. Start the app (`cargo tauri dev`), unlock a vault and play a video of a few hundred MB for a minute,
   seeking a few times.
2. In a terminal:

   ```bash
   for p in $(pgrep -f WebKitWebProcess); do ls -l /proc/$p/fd 2>/dev/null; done | grep -i webkit-media
   ```

   It must print nothing. Any `WebKit-Media` line means decrypted video is being buffered to disk:
   note it in `ROADMAP.md` (known limitations) and the threat model.

## 7. Manual checklist for the folder tree and rubber-band selection (`cargo tauri dev`)

The headless scenarios (`UI_ONLY=tree`, `UI_ONLY=rubber`) cover the logic; these need a real window,
a real mouse and a screen reader.

1. **Tree basics**: the panel shows on the left with "Vault" and the top-level folders (empty folders
   too). Click a folder: the file list and breadcrumbs follow and the row is highlighted. Navigate with
   folder cards, breadcrumbs and Backspace: the tree opens down to the current folder and highlights it.
2. **Open/close**: the ▸ arrow opens/closes without navigating; double-click also toggles. The state is
   kept while you browse, and Lock/unlock forgets it (the tree starts closed again).
3. **Keyboard**: Tab into the tree; ↑/↓, Home/End, → (open, then go in), ← (close, then go up), Enter
   (open in the file list). F2 renames, Delete deletes (asks first), Ctrl+V pastes into, Ctrl+Shift+N
   makes a folder inside, and the Menu key / Shift+F10 opens the menu, all for the focused folder, never
   the file selection.
4. **Screen reader** (Orca on Linux, Narrator on Windows): the tree is announced as a tree, each row with
   its level, "n of m" and expanded/collapsed; moving with the arrows reads the folder name.
5. **Drag onto the tree**: drag a file, and a Ctrl+click selection, onto a tree folder: moved (Ctrl held:
   copied), with the usual conflict questions and the Undo toast. Hover over a closed folder for a
   moment while dragging: it opens. Drag near the panel's top/bottom edge: it scrolls. A folder can't be
   dropped into itself or its sub-folders.
6. **Tree menu**: right-click a folder: Open, New folder inside…, Paste (after a Cut/Copy), Rename…,
   Export…, Move to…, Delete…; right-click "Vault": no Rename/Delete. Esc returns focus to the tree.
7. **Big vault**: a vault with a few thousand folders: opening a big folder, scrolling and End stay
   smooth; only a screenful of rows exists (DevTools → Elements, `#tree-rows`).
8. **Toggle and width**: the 🗂 button hides/shows the panel; drag its right edge (or focus it and use
   ←/→) to resize. Restart the app: visibility and width are kept. In DevTools → Application → Local
   Storage, `pyxis.tree.v1` holds only `visible` and `width`, and no folder name appears anywhere there.
9. **Rubber band, grid**: press on empty space (between or below cards) and drag: a rectangle appears
   and everything it touches is selected, live. Ctrl/⌘+drag adds to the selection; Shift+drag flips what
   it touches; Esc while dragging puts the old selection back. A plain click on empty space still clears.
10. **Rubber band, scrolling**: in a folder with more files than fit, drag down to the window's bottom
    edge and hold: the page scrolls and the band keeps growing; drag back up: it shrinks again.
11. **Rubber band, list view**: start below the last row (or in the empty area) and drag over rows.
12. **No regressions**: pressing on a card or row and dragging still moves it onto folders (no band);
    the tick boxes toggle at once; right-click on empty space opens the folder menu (no band); arrow
    keys and Shift+arrows select as usual; selecting text in file names doesn't happen while banding.
13. **Windows/WebView2 and macOS** (untested so far): repeat 5, 9 and 10 there.

## 8. Manual checklist for tags, errors and the unlock strength (`cargo tauri dev`)

Use a scratch vault, and a copy of it for step 6.

1. **Create with a strength.** Choose an empty folder: "Unlock strength" shows Balanced
   (recommended) with "64 MiB memory · 3 passes · 1 lane". The line under it says "Measuring…" and
   then "Unlocking takes about N s on this computer"; the window stays responsive meanwhile (type in
   the password field). Low and Paranoid show warnings. Create with High; `pyxis info` shows
   `Strength: High (Argon2id 256 MiB ...)`, and unlocking takes about as long as estimated.
2. **Change it.** Settings → About shows "Unlock strength: High". Change password with "Keep the
   current setting": still High. Again with Low: About shows Low; the old password fails, the new one
   works. Settings → Rekey says the strength stays the same.
3. **Tags.** Select three files and a folder, "Tags…" (selection bar or right-click): add "Beach";
   chips appear on the cards and in the list view. Add "beach" to another file: it shows as "Beach".
   Try a tag with a tab or a pasted zero-width space: refused with a reason. "Tags" (toolbar) shows
   "Beach" with its count; clicking it shows only those files, across folders; typing in Search
   narrows it.
4. **Tags follow files.** Rename and move a tagged file, copy one, delete one: the chips follow,
   the deleted file's count is gone. Lock, unlock: same.
   Run Settings → Rekey: tags are still there. `ls` the vault folder: only `vault.pxh` and
   `vault.pxc` (no tag text in any file name; `strings vault.pxc` shows nothing readable).
5. **Manage tags** ("Manage tags…" at the top of the tag browser): rename "Beach" to "Sea" (and to
   an existing tag: they merge), delete one: "Keep" has the focus; the files stay.
6. **Errors.** Wrong password: the message says it may also be a damaged key file, with "Technical
   details" folded. Make the vault folder read-only (`chmod -w`) and add a file: "permission
   denied"/"read-only" with what to do. On a tiny full disk (a small loop-mounted file system), add a
   big file: "The disk is full." While unlocked, replace `vault.pxh` with a copy from another vault
   (or move the folder away) and refresh/add: "The vault was changed by another program…". No
   message shows a full path, a key or a password (the details may show an OS error text).

## 9. Manual checklist for drag feedback and the tag browser (`cargo tauri dev`)

The headless scenarios (`UI_ONLY=d11_`) cover the logic; Chrome draws the drag image differently from
WebKitGTK (Linux), WebView2 (Windows) and WKWebView (macOS), so check these in the real window.

1. **Drag image.** Drag one file, then a Ctrl+click selection of three: the image is a small,
   see-through card with a badge "3", to the lower-right of the pointer; the folder under the
   pointer stays readable. (If a platform ignores `setDragImage`, the default image appears; the
   outline, tip and status line must still make the target clear.)
2. **Tree target.** Drag over the tree's folders: the row under the pointer has an amber outline,
   bold name and a ◀ at its end; the yellow tip above it says "Move here → Family"; the bottom line
   says "Move 3 files to: Family" (the full path for nested folders). Hold Ctrl: "Copy…". Hover a
   closed folder 0.7 s: it opens; hold near the tree's top/bottom edge: it scrolls.
3. **Grid target.** The same over folder cards, list rows and breadcrumbs. Over empty space: "Drag
   onto a folder to move…" and no tip. Drop, or press Esc: every hint goes away at once.
4. **Reduced motion** (GNOME: Settings → Accessibility → Reduce animation; Windows: Animation
   effects off): the tip jumps instead of sliding.
5. **Tag browser.** "Tags" opens the side panel on the Tags tab with the focus in "Find a tag…".
   Often-used tags are bigger; each button reads "Beach, 12 files" in a screen reader; the tabs
   work with ←/→. Click "Beach": all Beach files from every folder, breadcrumb 'Tag “Beach”', the tag
   bar above the list. Click "Kids" too: only files with both; "Match: any": files with either. The
   "Tags" button shows a badge "2". Open a picture (viewer), select with a band, right-click: all as
   usual. "Clear" goes back to the folder.
6. **Many tags.** In a vault with hundreds of tags the cloud stays responsive; "Show more" adds 200.
7. **Privacy.** Lock: the cloud and tag bar are empty. DevTools → Application → Local Storage:
   `pyxis.sidepanel.v1` holds only `{"tab": ...}`; no tag name anywhere.

## 10. Manual checklist for the layout (`cargo tauri dev`)

The headless scenarios (`UI_ONLY=w1_`) measure positions in Chrome; scrollbars, fonts and `<select>`
widths differ in WebKitGTK, WebView2 and WKWebView, so check these in the real window.

1. **Only the list scrolls.** Open a folder with a few hundred files, select two, scroll to the
   bottom with the wheel, the scrollbar and PageDown: the toolbar, search, sort buttons and "2
   selected · Move to… · Delete…" stay in place; the side panel does not move. Press on the list's
   scrollbar and drag it: it scrolls (no rubber band starts).
2. **Nothing jumps.** Hover a card and select it with its tick box: the card stays under the mouse
   (the summary line turns into the selection actions in the same place). Start an import or an
   export: the progress card floats at the bottom right; the list does not move. The result message
   floats there too; ✕ dismisses it. "Moved…  Undo" stacks in the same corner.
3. **Small window (800x600 and smaller).** The toolbar is one row: Add files…, "⋯ More", ⚙, Lock.
   Tab to "⋯ More", press ↓: the menu opens on "Add folder…"; ↑/↓ move, Enter runs, Esc closes and
   returns to the button; a click elsewhere closes it. The navbar stays one row (deep folders show
   "… › 2024 › Day trip"). Below about 640 px the search box takes its own row.
4. **Big window (1920x1080).** Cards are bigger (about 210 px), "Sidebar" has its word, the list
   reaches the bottom of the window.
5. **Buttons.** The sort button reads "A→Z" / "Z→A" ("0→9" / "9→0" for Size) and is not confused
   with Up ("↰", hidden at the top level). The header shows the vault folder's name; hover it for
   the full path. The sidebar button has a filled background while the sidebar is shown.
6. **Wipe sign.** Settings → Import → "Delete originals after import" on: a red "Wipe originals: ON"
   appears in the toolbar (also in a narrow window); every import asks first. Off: the sign goes,
   imports never ask.

## 11. Manual checklist for messages, alerts and wording (`cargo tauri dev`)

From the UI review (worker 2). The automated side is the `w2_*` scenarios and
`messages.test.mjs`; these checks need the real window.

- [ ] **Error box.** Trigger a `vault-changed` or permission error (for example, `chmod -w` the
  vault folder and try to rename a file in the app). A red box with ⚠ appears under the
  toolbar, not grey text. "Technical details" is folded. ✕ closes it; the next action also clears
  it. A screen reader (Orca / Narrator) reads it at once.
- [ ] **Reading large vault.** Unlock a large test vault (e.g. 20,000 entries). While loading, the
  file area says "Reading the vault…", never "Your vault is empty".
- [ ] **Empty vault.** A new vault shows "Your vault is empty" with working "Add files…" and "Add
  folder…" buttons. A search with no results offers "Clear search".
- [ ] **Unlock screen.** A wrong password shows a red box under the field, above the buttons, no wider
  than the form, with the Caps Lock advice on its own line. Both password fields have visible
  labels.
- [ ] **Create screen.** The Encryption menu shows "XChaCha20-Poly1305 (recommended)" in full (check
  the native WebKitGTK / WebView2 menu too). Choosing Paranoid shows the warnings in amber with ⚠.
- [ ] **Viewer.** The zoom read-out (for example "78%") has no border; the button next to Fit says
  "1:1".
- [ ] **Move to….** With items selected in a folder, Move to… opens with the hint "Choose a destination
  folder." and no red text; red appears only after picking the folder they are already in.
- [ ] **Delete.** Select 8 items and press Delete: the title is "Delete 8 items?", five names are
  listed (folders end in "/"), then "…and 3 more"; the red button says "Delete 8 items" and Cancel
  has the focus.
- [ ] **One message.** Drag a file onto a folder: "Moved 1 file." shows once, in the Undo toast, not
  also above the files. No "(s)" anywhere.
- [ ] **800x600.** Settings and Rekey scroll inside; "▾ More below" shows over the buttons until you
  reach the end. A Change password error is scrolled into view.
- [ ] **Slideshow settings.** The "Fade length" slider reads "0.6 s" and the crossfade is 0.6 s.

## 12. Accessibility and visual polish (`cargo tauri dev`)

Automated: `UI_ONLY=w3_` (axe scan, control edges, names, icons, thumbnails, reduced motion, the
fade slider, skip link and focus) and `contrast.test.mjs`. Check these by hand in the real window,
because WebKitGTK and WebView2 draw some of them differently from Chrome:

1. **Control edges.** Inputs, selects, buttons and tick boxes have a clearly visible grey edge
   (`--control-line`) on a dim screen too. Tick boxes and radio buttons look the same as in Chrome
   (blue fill with a dark tick), and Space still ticks them.
2. **Icons.** Settings, Lock, the tree toggle, Up, grid/list, and the viewer's rotate, info,
   slideshow, fullscreen, lock and close buttons show line icons (not emoji or empty boxes). Folder
   cards, list rows and tree rows show the same folder icon. Hover: the icon turns with the text.
3. **States.** Hover gives a lighter background; pressing darkens it; "on" toggles (grid/list,
   tree, Loop, Mute, Shuffle, Fit/1:1/Fill, All/Any) are filled blue-grey with a blue edge.
4. **Scrollbars.** Thin, rounded grey thumbs in the file area, tree, dialogs and filmstrip
   (WebKitGTK uses `::-webkit-scrollbar`, WebView2 `scrollbar-color`).
5. **Thumbnails.** In a big folder, cards still loading show a soft moving shine and the type
   badge ("JPG"), then the picture fades in. Video tiles show a round ▶ badge.
6. **Viewer.** "− 78% +" and "Fit | 1:1 | Fill" are two groups; the counter and zoom readout stay
   readable over a white photo.
7. **Keyboard.** On the vault screen the first Tab shows "Skip to files"; Enter puts the focus on
   the first file. Open Settings with Enter, press Esc: the focus is back on the gear. Settings →
   Change password → Cancel: the focus lands on a control, not nowhere.
8. **Reduced motion** (GNOME: Settings → Accessibility → Reduce animation; KDE: Animation speed to
   instant; Windows: Settings → Accessibility → Visual effects → Animation effects off). Nothing
   fades or shines; the viewer spinner is a still ring with "Loading…"; a running slideshow
   switches images without a crossfade, and its settings say why. Turn the option off again: the
   crossfade is back (the saved setting never changed).
9. **Screen reader** (Orca on Linux, Narrator on Windows). Icon buttons are read by name ("Lock
   the vault", "Zoom in", "Sorted A to Z. Click for Z to A."); "3 selected" is read when the selection changes;
   a viewer error is read at once.

Contrast of the theme (WCAG 2.x; text needs 4.5:1, control edges 3:1), checked by
`contrast.test.mjs`:

| Pair | Ratio | Result |
| --- | --- | --- |
| Text `#e6e9f2` on bg `#11151f` / panel `#1a2030` | 15.03 / 13.38 | pass |
| Muted `#8b95ad` on bg / panel / panel-2 `#222a3d` | 6.08 / 5.41 / 4.77 | pass |
| Muted on selected `#1d2b47` | 4.70 | pass |
| Accent `#60a5fa` on panel / selected | 6.39 / 5.55 | pass |
| Text `#0b1220` on accent | 7.36 | pass |
| Control edge `#6b7894` on bg / panel / panel-2 / selected | 4.12 / 3.66 / 3.23 / 3.18 | pass (was 1.43 / 1.27) |
| Viewer readout `#c7cede` on the bar over white (75% opaque) | 6.08 | pass (was ~3) |
| Decorative edge `--line` `#2a3247` on bg | 1.43 | decorative only (cards, panels) |

Known axe exception (`AXE_SKIP` in `run_ui_tests.py`): `nested-interactive` (a card or list row is
one keyboard item that also holds a mouse-only tick box and open button, both `tabindex="-1"`).
`region` is checked again: the toasts float in the dock and the context menu sits inside the
vault screen's `<main>`.

## 13. Manual checklist for Android (a real phone, `cargo tauri android dev`)

How to build and install: [docs/ANDROID.md](../../../docs/ANDROID.md). A debug APK has been used
on one phone; this list has not been checked systematically.

- [ ] The start screen lists vaults by name; "Create" with a bad name ("a/b", "..") shows a plain
      error; a new vault opens the create screen without "Paranoid".
- [ ] Add files… opens Android's picker; photos and a large video import; names are kept, or
      `imported-<UTC time>-<n>.<ext>` when the app that provided them hides the name.
- [ ] Add folder… opens Android's folder picker; a folder with sub-folders imports with its
      structure (`<folder>/<sub>/<file>`); the vault stays unlocked while the picker is open; Back in
      the picker imports nothing; an online document in the folder is listed as skipped.
- [ ] Share → Pyxis from Gallery (one photo, then several photos and a video) and from Files: with
      Pyxis not running (cold start) and running locked/unlocked (warm start). Locked: "N shared files
      waiting – unlock a vault to import them"; unlocking asks for the folder and imports; Discard
      imports nothing; locking before importing drops them.
- [ ] Settings → "Delete originals after import (plain delete, …)" is off at first; switching it on
      asks; an import then asks with the count. Files from a picked folder (Files app, Downloads)
      are deleted; Gallery shares are kept and listed with "delete it in the app it came from";
      Cancel during the import deletes nothing.
- [ ] Thumbnails, full images and video (seek, pause) work; swipe and pinch in the viewer feel right.
- [ ] Quick unlock (biometrics), the full list in [docs/BIOMETRIC.md](../../../docs/BIOMETRIC.md) §5:
      switching on needs the password and a fingerprint; "Unlock with fingerprint" shows only when
      the rules allow and opens the vault; "Use password" is silent; 3 wrong fingers, a reboot, a new
      fingerprint, a password change and "Lock and require password" each require the password
      with a plain reason; Strict asks after closing Pyxis; "Turn off" removes it.
- [ ] Tap opens, long press selects, "⋯" opens the item menu; there is no desktop Export,
      fullscreen or overwrite-wipe anywhere (Add folder and Save to device are there).
- [ ] Save to device: one file through "Save as"; several files or a folder into a picked folder,
      with sub-folders recreated; the "not encrypted" warning is shown once with the file count.
- [ ] Home button, app switcher, screen off and an incoming call each lock the vault; coming back
      shows the start screen with "Locked because Pyxis went to the background."
- [ ] The recent-apps thumbnail is blank and a screenshot is refused (FLAG_SECURE).
- [ ] Nothing hides under the status bar, a notch or the gesture bar (portrait and landscape).
- [ ] TalkBack reads the vault list, the "⋯" buttons ("Actions for …") and the selection count.
- [ ] Uninstall, reinstall: vaults kept inside Pyxis are gone (app-private storage, no backup).
      On a sideload build, vaults kept elsewhere (All files access) survive; quick unlock asks
      for the password again.

Phone UI (docs/MOBILE-UI.md), portrait and landscape, on a small and a large phone:

- [ ] The bottom navigation and the round Import button sit above the gesture bar; the app bar
      sits below the status bar or notch; nothing is cut off at the edges.
- [ ] Back (button and edge gesture) closes a sheet, the item menu, the viewer, selection mode
      and a search, then goes up folder by folder, then locks; on the start screen it leaves Pyxis.
      Back on the Delete question deletes nothing.
- [ ] Every button can be hit with a thumb without mistakes (the "⋯" and the tick box on a card,
      the selection bar, the crumbs).
- [ ] Viewer: one tap hides and shows the bars; double tap zooms in where tapped and back out;
      swipe down closes (not while zoomed in); swipe sideways and pinch still work; video seek
      with the thumb works.
- [ ] The on-screen keyboard on the unlock, create and New folder screens doesn't cover the field
      being typed in; Show password works and is hidden again after Back.
- [ ] Android's font size and display size at their largest: text grows, nothing overlaps or
      runs off the screen (Settings scrolls).
- [ ] Remove animations (Accessibility) turns off the sheet slide.
- [ ] A folder with thousands of photos scrolls smoothly; thumbnails load as they come into view.
