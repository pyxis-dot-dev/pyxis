# Pyxis User Guide

This guide covers day-to-day use of the Pyxis Flutter app (desktop & mobile) and the `pyxis` CLI:
creating vaults, viewing photos/videos/audio/PDFs, editing text & Markdown notes, working with
in-vault archives, shortcuts, duplicate finding, container maintenance, and troubleshooting.

- Security guarantees and limits: [THREAT_MODEL.md](THREAT_MODEL.md)
- On-disk vault format: [FORMAT.md](FORMAT.md)
- Android rules & APK builds: [ANDROID.md](ANDROID.md) · [MOBILE-UI.md](MOBILE-UI.md) · [BIOMETRIC.md](BIOMETRIC.md)

## Contents

- [1. Creating and opening a vault](#1-creating-and-opening-a-vault)
- [2. Supported formats & in-vault viewers](#2-supported-formats--in-vault-viewers)
- [3. Adding, organizing, tagging, and exporting](#3-adding-organizing-tagging-and-exporting)
- [4. In-vault PDF reader & archive manager](#4-in-vault-pdf-reader--archive-manager)
- [5. Keyboard shortcuts & gestures](#5-keyboard-shortcuts--gestures)
- [6. Container growth, compaction, check, and recovery](#6-container-growth-compaction-check-and-recovery)
- [7. Password changes vs. rekeying](#7-password-changes-vs-rekeying)
- [8. CLI quick reference](#8-cli-quick-reference)
- [9. Troubleshooting & FAQ](#9-troubleshooting--faq)

---

## 1. Creating and opening a vault

A Pyxis vault is a portable folder containing two files (see [FORMAT.md](FORMAT.md)):

- `vault.pxh`: the header file. Its public metadata (algorithm, Argon2id parameters, salt, slot
  table) is plaintext; the random 32-byte master key is wrapped inside a key slot under your
  password-derived key, and the entire header is authenticated with an HMAC keyed from the master
  key.
- `vault.pxc`: the pre-allocated encrypted container storing all files, empty-folder markers, tags,
  thumbnails, and the encrypted index.

A vault made for a synced folder has the folders `packs/` and `roots/` in place of `vault.pxc`; see
[Vaults for a synced folder](#vaults-for-a-synced-folder).

To **open** an existing vault on desktop, click **Open vault…** and pick the vault's `vault.pxh`
file (the rest of the vault must sit in the same folder). On Android (sideload build), choose the
vault's folder (see [ANDROID.md](ANDROID.md)). From then on it is on the start screen's list.

### The list of vaults

The start screen lists the vaults you opened or added; tap one to open it. **Add vault…** makes a new
one, or puts an existing one on the list without opening it. On a computer, you can also drop vault
folders on the window.

The menu of a vault (⋮, the right mouse button, or a long press) has:

- **Pin to the top**, and **Rename…**, which only changes the name on the list, not the folder's.
- **Find it…**, if a vault is no longer where it was. If it is on a drive, connect that first.
- **Move…** to another folder, and **Copy path** (cleared from the clipboard after 30 seconds).
- **Remove from the list…**: the vault itself stays where it is.
- **Delete vault…**: deletes the vault for good, from this device and, if a sync app keeps its folder,
  from your others. You have to type the name of its folder. Pyxis has no copy.

**A password for the list.** In **Settings & Security → Auto-lock & Privacy** you can set one. Then the
start screen shows neither which vaults you have nor where they are until you type it, and what you open
without it is not remembered. It is locked at every start and after inactivity, on Android also whenever
you leave the app, and if you like together with a vault. The lock at the top of the start screen locks
it at once. On Android, a fingerprint can open it. If you forget the password, reset the list with
**Forgot it?** and add your vaults again: they and their passwords stay as they are. It does not hide
the vaults' folders themselves; see [THREAT_MODEL.md](THREAT_MODEL.md).

To keep no list at all, turn **Remember the vaults you open** off there.

When creating a vault (**New vault…** or `pyxis create <dir>`):

1. **Choose a strong password.** New passwords require at least **8 characters** (existing vaults
   and single files with shorter passwords still open); longer passphrases are strongly recommended.
2. **Encryption algorithm** (fixed for the lifetime of the vault):
   - **XChaCha20-Poly1305** (default): fast on all hardware, including devices without AES acceleration.
   - **AES-256-GCM**: slightly faster on x86/ARM CPUs with hardware AES acceleration.
3. **Unlock strength (Argon2id):**
   - `Low` (19 MiB, 2 passes): for slow devices only; pair with a long passphrase.
   - `Balanced` (64 MiB, 3 passes, default): ~0.1–0.5 s on a typical desktop.
   - `High` (256 MiB, 3 passes): 4× higher cost per guess.
   - `Paranoid` (1 GiB, 4 passes): requires **1 GiB of free RAM** on every device that opens the
     vault (not offered on Android).
4. **Reserved container capacity:** Choose how much space `vault.pxc` reserves upfront. The CLI
   defaults to **64** reserved **1 MiB** data pages (64 MiB of data space; ~**66 MiB** on disk
   including two 1 MiB superblock pages). Unused pages are filled with real dummy ciphertext so
   directory listings reveal only reserved capacity, not file count or individual sizes.
   **For many small files** (off by default) makes the pages 256 KiB instead of 1 MiB. Every file and
   every preview takes up at least one page, so a vault of notes, icons or small photos then needs up
   to four times less space. Such a vault can grow to 256 GiB instead of 1 TiB. On the command line,
   it is `--page-size 262144 --pages 256`. You can't change it later.
5. **For a synced folder** (off by default): tick it if Syncthing, Dropbox or the like will keep the
   vault in sync. It then needs no reserved capacity. See
   [Vaults for a synced folder](#vaults-for-a-synced-folder).

> [!IMPORTANT]
> Back up your vault folder and never forget your password. There is no password recovery backdoor.

---

## 2. Supported formats & in-vault viewers

Every file type can be stored and exported. The formats below also support in-vault viewing or
management **without writing plaintext to disk**:

| Category | Extensions | In-Vault Capabilities & Limits |
| :--- | :--- | :--- |
| **Images** | `.jpg`, `.jpeg`, `.jfif`, `.png`, `.webp`, `.gif`, `.bmp`, `.avif` | In-memory viewer (zoom, pan, rotate, info, slideshow); bounded 48 MiB RAM thumbnail LRU + encrypted thumbnails persisted in `vault.pxc`; on-demand pure-Rust **metadata scrubber** (JPEG, PNG, WebP) from Photo Details or desktop right-click menu. Max **100 MiB** inline, **20,000 px** for thumbnails. `.svg` (active script risk) and `.heic` are not rendered inline. |
| **Videos** | `.mp4`, `.m4v`, `.webm`, `.mov`, `.mkv`, `.avi`, `.ogv`, `.vob`, `.vro`, `.mpg`, `.mpeg`, `.m2v`, `.m2ts`, `.mts`, `.wmv`, `.asf` | Direct in-memory streaming via `libmpv` (`mpv_stream_cb_add_ro` / `pyxis://`, zero temp files, zero sockets). `.avi` undergoes pure-Rust RIFF/AVI header pre-validation and demuxer pinning. `.ts` files open as text (TypeScript), not as video. DRM-protected `.wmv` files do not play. Thumbnails via desktop `ffmpeg` (optional) or in-player frame capture. |
| **Audio** | `.mp3`, `.flac`, `.ogg`, `.opus`, `.wav`, `.m4a`, `.aac`, `.wma` | Direct in-memory streaming via `libmpv` (`pyxis://`, zero temp files, zero sockets). Persistent docked mini-player bar in the browser + expandable **Now Playing** sheet (folder queue, shuffle, repeat off/all/one, `0.75×`–`2×` playback speed). Auto-pauses when opening a video and stops immediately on Lock. |
| **PDFs** | `.pdf` | Pure-Rust offline renderer (`hayro`, zero JS/XFA/external links, zero clipboard writes), encrypted Page-1 cover thumbnails (up to **100 MiB** desktop / **64 MiB** Android), password prompt, dark-mode invert, and in-vault text search. Viewer capped at **512 MiB** on computers and Android phones / **64 MiB** on Android TV (subject to free RAM: twice the PDF's size plus 128 MiB) and **5,000 pages**. Pictures over **144 million pixels** in a PDF (72 million on Android) are left out. |
| **Text & Markdown** | `.txt`, `.md`, `.json`, `.yaml`, `.toml`, `.csv`, code/config files | Built-in offline UTF-8 text & Markdown editor (`+ → New text note…`, `Ctrl+N`, or click any text file): live Edit / Split / Preview Markdown rendering, Find & Replace (`Ctrl+F` / `Ctrl+H`), prose/monospace & word-wrap toggles, undo/redo, live word/line/cursor stats, atomic encrypted save (`Ctrl+S`), unsaved-changes prompt, full-text search via `Ctrl+K`, and RAM wipe on Lock. If the vault locks while a note has unsaved changes, they are in a new file next to it, `name (unsaved changes).md`. Capped at **16 MiB**. |
| **Archives** | `.zip`, `.7z`, `.rar` | Pure-Rust inspection, creation, and extraction directly inside the vault. Extracted files stream straight into the vault (up to **64 GiB** per file / **128 GiB** per extraction on a computer, **16 GiB** / **32 GiB** on Android); creating an archive uses hybrid `Zeroizing` RAM (≤ 32 MiB) + ephemeral XChaCha20-Poly1305 encrypted scratch spillover (`0o600`). Zip-Slip/symlink/bomb defenses. |
| **Disc images** | `.iso` | Browse without extracting: pictures, text, PDFs, and videos open straight from the image, and a **DVD-Video** disc plays by title (see [Playing a DVD image](#playing-a-dvd-image)). Any file or folder can also be extracted into the vault. Read-only; ISO 9660 with Joliet and Rock Ridge. UDF-only discs (Blu-ray and some data discs) are not supported. |

---

## 3. Adding, organizing, tagging, and exporting

### Importing files and folders

- **App:** Click the top-bar **`+` (Add to vault)** menu and choose **Add files…**, **Add folder…**,
  **New text note…** (`Ctrl+N`), or **New folder…** (`Ctrl+Shift+N`). On desktop, you can also drag
  files or folders from your OS file manager directly onto the Pyxis window. Symbolic links are
  skipped.
- **CLI:** `pyxis add <vault> <file>`
- **Deleting originals (off by default):**
  - **Desktop app:** Enable *Delete originals after import* in **Settings & Security → Imports &
    Container Growth**. Every import still prompts for confirmation first.
  - **CLI:** Pass `--wipe-originals`. On a TTY, `pyxis` asks for confirmation; `--yes` skips the
    prompt, and `--password-stdin` requires `--yes`.
  - **Verification:** An original is only wiped *after* its encrypted copy is flushed to `vault.pxc`,
    decrypted back in full, and verified by length and SHA-256. See [THREAT_MODEL.md](THREAT_MODEL.md)
    §3 for SSD/CoW/sync limits.

### Organizing, searching, and appearance

- **Views, density & sorting:** Switch between lazy `Grid` and `List` views, sort by name/size/type,
  and search the current folder or the entire vault. Adjust grid density between **1 and 5 columns**
  with `Ctrl+Scroll` / `⌘+Scroll` (desktop) or two-finger pinch (touch/trackpad).
- **Command Palette & full-text note search (`Ctrl+K` / `⌘+K`):** Open the global Command Palette
  (or tap the quick-jump search button in the toolbar) to fuzzy-jump to any file, folder, `#tag`, or
  vault action, and to search **inside the contents of encrypted text/Markdown notes** (clicking a
  hit opens the note straight at the matching line).
- **Selecting, right-click menus, moving & copying:** Select items with click/long-press,
  `Ctrl/⌘+click`, `Shift+click`, or mouse marquee drag on the grid. On desktop, **right-click** any
  item (or empty canvas) for a context menu with Open/Play, Strip EXIF/GPS metadata (for
  JPEG/PNG/WebP), Rename, Move, Copy, Tag, Compress, Extract, Export, and Delete; right-clicking an
  unselected item temporarily selects it and automatically clears the selection when the menu closes
  or completes.
- **Undo:** Immediately after a move or rename, press `Ctrl+Z` / `⌘+Z` or click **Undo** on the
  toast banner to restore the previous names in the same session.
- **Conflicts:** When moving or copying onto an existing name, choose **Replace**, **Keep both**
  (`name (2).ext`), or **Skip**.
- **Appearance:** In **Settings & Security → Appearance → Customize theme & appearance…**, choose
  **Dark**, **Light**, or **System** mode; curated dark palettes (**Midnight Slate**, **AMOLED Pure
  Black**, **Nord Arctic**, **Graphite**) and light palettes (**Daylight**, **Warm Paper**); 7
  high-contrast accent colors (Blue, Emerald, Violet, Amber, Rose, Teal, Coral) or a validated custom
  `#RRGGBB` color with a live WCAG contrast badge; plus UI density, text size, and reduced motion.
  All choices are saved in `settings.json` and survive restarts. `Ctrl+K` also has quick
  Light/Dark/System theme commands.
- **Stripping photo metadata (EXIF/GPS):** Open any JPEG, PNG, or WebP photo and open **Details**
  (`I`) → **Strip EXIF/GPS metadata** (or right-click the image on desktop). Pyxis keeps the picture
  and its color profile, and removes everything else in the file: GPS coordinates, camera and software
  tags, comments, embedded thumbnails, and what some phones put after the picture (the video of a
  motion photo, the brightness data for HDR screens, so such a photo looks as on a normal screen).
  It is saved in place and keeps its tags. If Pyxis does not understand a file, it says so and leaves
  it as it is.

### Tags

- Select one or more files and click **Tag** in the selection bar to add or remove tags.
- Open the **Tags** tab in the sidebar (or left drawer on mobile) to filter the vault by tag. Each
  tag row has a **`⋯`** menu to **Rename tag** or **Delete tag** vault-wide.
- Tag rules: max 48 characters per tag, up to 32 tags per file and 10,000 per vault; matching is
  case-insensitive (`Beach` and `beach` are the same tag); invisible and text-direction characters
  are rejected.

### Exporting

Plaintext touches disk only when you explicitly export:

- **Desktop:** Select items and click **Export** in the selection bar (or the export icon inside the
  viewer). Exporting one file opens a "Save as" dialog; exporting folders or multiple items creates
  sanitized subfolders inside your chosen destination without overwriting existing files
  (`name (2)`).
- **Android:** Use **Save to device** (see [ANDROID.md](ANDROID.md)).
- **CLI:** `pyxis extract <vault> <id> <output>` (by entry id from `pyxis list`) or
  `pyxis export <vault> <vault-name> <dest-dir>` (by vault path).

---

## 4. In-vault PDF reader & archive manager

### PDF reader

Click any `.pdf` entry to open it in Pyxis's pure-Rust offline reader (`hayro`):

- **Password-protected PDFs:** Pyxis prompts for the document password without leaving bytes on disk
  or retaining the password in Dart text controllers.
- **Reading tools:** Page navigation (`←`/`→`, `PageUp`/`PageDown`, `Home`/`End`, or tap the page
  counter to jump to a page), zoom, rotate, **dark-mode color invert**, and **in-document text
  search** (up to 500 hits; never touches the system clipboard).
- **Zero active content:** JavaScript, XFA forms, and external links are inert. Closing the viewer
  or locking the vault immediately wipes the in-RAM PDF buffer and zero-fills the rendered page
  cache.

### In-vault archive manager (`.zip`, `.7z`, `.rar`)

- **Compress:** Select files or folders and click **Compress** in the selection bar. Pick a format
  — **`.7z`** (default, LZMA2 + AES-256), **`.zip`** (WinZip AES-256), or **`.rar`** (RAR5
  AES-256) — compression level (`Store`, `Fast`, `Normal`, `Max`), an optional archive password,
  header/filename encryption (`.7z` and `.rar`; `.zip` does not encrypt filenames in its central
  directory), and optionally **Delete originals inside vault after compressing** (runs only after
  the archive is durably committed).
- **Inspect & Extract:** Click any `.zip`, `.7z`, or `.rar` entry (or select it and click
  **Extract**) to inspect entry counts/encryption and extract directly into a vault folder with
  conflict handling (`Keep both`, `Skip`, `Replace`) and optional post-extraction archive deletion.
  Traversal paths (`../`), symlinks, special nodes, and decompression bombs are automatically
  blocked.

---

## 5. Keyboard shortcuts & gestures

### File browser

| Input | Action |
| :--- | :--- |
| `Click` / tap | Open folder, image, video, audio, PDF, text note, or archive |
| `Right-click` (desktop) | Open context menu on item, selection, or empty canvas |
| `Ctrl+K` / `⌘+K` | Open global Command Palette (files, folders, `#tags`, actions, full-text note search) |
| `Ctrl+N` / `⌘+N` | New text note in current folder |
| `Ctrl+Shift+N` | New folder |
| `Ctrl+A` / `⌘+A` | Select all visible items |
| `Ctrl+Z` / `⌘+Z` | Undo last move or rename |
| `F2` | Rename selected item |
| `Delete` | Delete selected item(s) |
| `Backspace` | Go up one folder |
| `Esc` | Clear selection or search query |
| `Ctrl+click` / `⌘+click` | Toggle item selection |
| `Shift+click` | Select range |
| Drag on grid | Marquee box selection (hold `Shift`/`Ctrl`/`⌘` to add) |
| `Ctrl+Scroll` / `⌘+Scroll` or pinch | Change grid density (`1..5` columns) |
| Long press (touch) | Start selection mode |

### Text & Markdown editor

| Shortcut | Action |
| :--- | :--- |
| `Ctrl+S` / `⌘+S` | Save changes atomically into `vault.pxc` |
| `Ctrl+F` / `⌘+F` | Open Find bar |
| `Ctrl+H` / `⌘+H` | Open Find & Replace |
| `Esc` | Close Find bar, or close editor (prompts if unsaved) |

### Image viewer & slideshow

| Shortcut | Action |
| :--- | :--- |
| `←` / `→` | Previous / next image |
| `Space` | Play / pause slideshow |
| `=` / `+` / `-` or `Ctrl+Scroll` | Zoom in / out |
| `0` | Reset zoom and rotation |
| `R` | Rotate 90° clockwise |
| `I` | Toggle info panel |
| `Esc` | Close viewer |

### Video player

| Shortcut | Action |
| :--- | :--- |
| `Space` | Play / pause |
| `←` / `→` | Seek −5 s / +5 s |
| `PageUp` / `P` / `Shift+←` | Previous video |
| `PageDown` / `N` / `Shift+→` | Next video |
| `F` (or double-tap) | Toggle fullscreen |
| `Esc` | Exit fullscreen, or close player |

*Tip:* Click the **camera/thumbnail icon** inside the video player bar to capture the current frame
in memory and save it as that video's encrypted thumbnail (works on Android and on desktops without
`ffmpeg`).

### Playing a DVD image

Open the `.iso` from the vault. Nothing is extracted; the video is decrypted in memory as it plays.

- **Play** starts the longest title, which is normally the film. **Titles** lists every title on the
  disc with its length, for episodes and extras.
- You can also open any single video file on the disc, such as a `.vob` in `VIDEO_TS`. A film is split
  over several of these, so playing the title is what gives you the whole film with the right length.
- There are no DVD menus. Audio and subtitle tracks are picked in the player.
- **Copy-protected (CSS) discs do not play.** Pyxis says so and does not remove the protection.
- To watch DVD files you copied as loose `.vob` files, add them to the vault and open them like any
  other video.

### PDF viewer

| Shortcut | Action |
| :--- | :--- |
| `←` / `PageUp` | Previous page |
| `→` / `PageDown` | Next page |
| `Home` / `End` | First / last page |
| `Esc` | Close search bar, or close viewer |

---

## 6. Container growth, compaction, check, and recovery

- **Growing capacity:** When an import or copy needs more space than reserved in `vault.pxc`:
  - **App:** Asks before growing by default, or grows automatically when **Settings & Security →
    Imports & Container Growth → When container runs out of reserved space** is set to **Grow
    automatically**.
  - **CLI:** Refuses to grow and reports the required size unless `--auto-grow` is passed (for
    example on `add`, `mv`, `cp`, or `mkdir`).
  Growth snaps to fixed ~25% bucket steps so exact file sizes are not exposed. You can also grow
  manually in **Vault Info & Maintenance** (top-bar **`i`** button) or via `pyxis grow <vault> --by
  128MiB` (or `--to` / `--to-pages`).
- **Finding duplicates:** Open **Vault Info & Maintenance** (top-bar **`i`** button) → **Scan for
  duplicates**. Pyxis pre-filters by file size (skipping unique sizes and 0-byte entries) and
  streams candidate pages through a fresh ephemeral-keyed `HMAC-SHA256` in Rust RAM (nothing is written
  to disk). You see how far it is and can cancel it. Identical copies are grouped together with a **Keep** badge on the first
  copy so you can safely delete extra copies and then run **Compact** to shrink `vault.pxc`.
- **Compacting:** After deleting many files, reclaim unused space from **Vault Info & Maintenance**
  (top-bar **`i`** button) or `pyxis compact <vault>`. Compaction packs live pages toward the front
  and shrinks `vault.pxc` to the smallest bucket that fits.
- **Checking integrity (`check`):** Run `pyxis check <vault>` or open **Vault Info & Maintenance**
  (**`i`**) → **Check** (or **Check or recover damaged vault…** on the Unlock screen) to
  authenticate `vault.pxh`, both superblock copies, the encrypted index, and every referenced
  data/thumbnail page.
- **Degraded vaults & recovery (`recover`):** If one of the two superblock copies is damaged, Pyxis
  opens the vault **read-only** ("Degraded"). Export your files or run `pyxis recover <vault>
  <new-vault>` (add `--include-partial` on the CLI to salvage intact prefixes of partially damaged
  files) or **Recover to new container…** in **Vault Info & Maintenance** / the Unlock screen. The new
  vault opens with the password alone. If the old one needs a keyfile, turn that on again in the
  new vault's settings.
- A [vault for a synced folder](#vaults-for-a-synced-folder) has no reserved capacity, so there is
  nothing to grow. It deletes old data by itself after a month; **Clean up now…** (`pyxis compact`) does
  it at once. **Check** and **Recover** work as above.

---

## 7. Password changes vs. rekeying

- **Change password (`passwd`):** Takes under a second because it only re-wraps the existing 32-byte
  master key in `vault.pxh`. Any *older backup copy* of `vault.pxh` still opens with the *old*
  password and holds the same master key.
- **Rekey (`rekey`):** Generates a **new** random master key and crash-safely re-encrypts all of
  `vault.pxc` (requiring roughly as much free disk space as the vault). After a rekey, older
  copies of `vault.pxh` cannot decrypt the current `vault.pxc`.
- **Which should I run?**
  - Routine password update on trusted devices: **Change password** is enough.
  - Old password may have leaked and an attacker might hold an old `vault.pxh` backup: run
    **Change password** with **Also replace master key (Rekey)** checked (or run **Rekey vault…** /
    `pyxis passwd` followed by `pyxis rekey`). Snapshots copied *before* the rekey remain readable
    with their old header and password.
  - A [vault for a synced folder](#vaults-for-a-synced-folder) gets a new master key as a copy: choose
    **With a new master key…** in **Vault Info & Maintenance**, or run
    `pyxis convert <vault> <new-vault> --to synced`. Password and keyfile stay the same. Check the new
    vault, then delete the old one. (All of it would have to be uploaded again anyway, and this way no
    device mixes files with the old and the new key.)

### Optional Keyfile Second Factor (2FA) & Printable Recovery Key

- **Keyfile 2FA (off by default):** Attach any file (or generate a random 64-byte `.key` file) on
  the **Create new vault** screen, in **Settings & Security → Keyfile Second Factor (2FA)**, or on
  the CLI via `pyxis keyfile generate <out>` + `--keyfile <path>`. When enabled, unlocking requires
  **both** your password and that exact keyfile (a USB stick or separate device is ideal). Keep a
  backup of your keyfile — losing it without a Recovery Key means permanent loss of access.
- **Printable Recovery Key (off by default):** Enable in **Settings & Security → Recovery Key** or
  via `pyxis recovery create <vault>`. Pyxis shows a one-time 256-bit Crockford Base32 key
  (`PYXIS-XXXX-...`) that can unlock the vault and reset your password even if you forget your
  password *and* lose your keyfile (**Unlock screen → Unlock with Recovery Key…** or
  `pyxis recovery unlock <vault>`). Store the printed key physically separate from your vault,
  never photograph it, and run **Rekey** if it is ever lost or exposed (Rekey automatically revokes
  the recovery slot and rotates the master key).
- **30-second auto-clearing clipboard & master-key `mlock`:** Copying a recovery key or using the
  Text/Markdown editor's **Copy (auto-clears in 30s)** toolbar button automatically wipes the
  clipboard after 30 seconds and immediately on Lock. You can verify whether OS master-key memory
  locking (`mlock` / `VirtualLock`) is active in **Settings & Security → About Pyxis**.

---

## 8. CLI quick reference

All subcommands accept `--help`, `--password-stdin` (reads passwords one per line for scripts), and
the global `--keyfile <PATH>` flag for vaults using Keyfile 2FA:

| Command | Purpose |
| :--- | :--- |
| `pyxis create <dir> [--keyfile <path>] [--algorithm xchacha20poly1305\|aes256gcm] [--strength low\|balanced\|high\|paranoid] [--pages N] [--page-size B]` | Create a new container vault (optionally with Keyfile 2FA) |
| `pyxis create <dir> --synced [--no-padding] [--large] ...` | Create a vault for a synced folder; without padding, its size shows how much is in it; `--large` is for more than 1 TiB |
| `pyxis convert <vault> <new-vault> --to synced\|single [--no-padding] [--large]` | Copy everything into a new vault with a new master key, for a synced folder or with a single file; `<vault>` is not changed |
| `pyxis info <vault>` | Show public header metadata, Keyfile 2FA & Recovery Key status, and capacity (no password, no lock) |
| `pyxis keyfile generate <out>` | Generate a fresh 64-byte random keyfile (mode `0600` on Unix) |
| `pyxis recovery create <vault>` | Add or rotate an optional 256-bit Printable Recovery Key (Header v3 Slot `2`) |
| `pyxis recovery remove <vault>` | Remove the Recovery Key slot from the current `vault.pxh` |
| `pyxis recovery unlock <vault>` | Emergency unlock with a Recovery Key to set a new password (and optional `--keyfile`) |
| `pyxis add <vault> <path>... [--into <folder>] [--on-conflict fail\|skip\|keep-both\|replace] [--auto-grow] [--wipe-originals] [--yes]` | Encrypt files or folders recursively into the vault |
| `pyxis list <vault> [--tag <name>]` | List entry ids, sizes, and vault paths |
| `pyxis extract <vault> <id> <out-file>` | Decrypt one entry by id |
| `pyxis export <vault> <vault-path> <dest-dir>` | Decrypt a file or folder tree into `<dest-dir>` |
| `pyxis mkdir <vault> <folder>` | Create an empty folder inside the vault |
| `pyxis mv <vault> <src> <dest> [--on-conflict replace\|keep-both\|skip] [--auto-grow]` | Move or rename inside the vault |
| `pyxis cp <vault> <src> <dest> [--on-conflict replace\|keep-both\|skip] [--auto-grow]` | Copy inside the vault |
| `pyxis rm <vault> <path> [-r]` | Delete a file or folder (`-r` required for folders; no undo) |
| `pyxis tag <add\|remove\|list\|rename\|delete> <vault> ...` | Manage encrypted vault tags |
| `pyxis passwd <vault> [--strength ...]` | Fast header-only password / Argon2 strength change |
| `pyxis rekey <vault>` | Rotate master key and re-encrypt all pages (for a synced folder: `convert … --to synced`) |
| `pyxis grow <vault> (--by SIZE \| --to SIZE \| --to-pages N)` | Grow reserved container capacity |
| `pyxis compact <vault>` | Pack live pages forward and shrink container |
| `pyxis compact <vault> [--yes] [--drop-unread]` | In a vault for a synced folder: delete everything that is not needed any more, now |
| `pyxis merge <vault> [--dry-run]` | In a vault for a synced folder: bring together what several devices saved at the same time (commands that change the vault do so by themselves) |
| `pyxis merge <vault> <other> [--dry-run] [--auto-grow] [--other-keyfile <file>]` | Take the changes of a conflict copy (`.pxc`) or another vault folder into `<vault>`; `<other>` is only read |
| `pyxis check <vault>` | Authenticate header, superblocks, index, and all pages |
| `pyxis recover <vault> <new-vault> [--include-partial]` | Salvage authentic entries into a fresh container |
| `pyxis encrypt <in> <out.pxsf> [--algorithm ...]` | Standalone single-file encryption (no vault) |
| `pyxis decrypt <in.pxsf> <out>` | Standalone single-file decryption |

---

## 9. Troubleshooting & FAQ

### Video won't play on Linux
Pyxis uses Flutter's `media_kit` backed by **`libmpv`**. Ensure `libmpv` and the Flutter Linux
runtime libraries are installed:
- **Debian / Ubuntu:** `sudo apt-get install -y libmpv-dev mpv libgtk-3-dev liblzma-dev` (plus
  `clang cmake ninja-build pkg-config` when building from source).
- **Arch Linux:** `sudo pacman -S --needed mpv gtk3 xz` (plus `clang cmake ninja pkgconf` when
  building from source).

### Video cards show `▶` instead of thumbnail previews
- Automatic desktop video thumbnail generation uses `ffmpeg` on your `PATH` (and optional `ffprobe`
  for smarter seek timestamps; installing `ffprobe` while Pyxis is running is picked up
  automatically). Video playback itself does not require `ffmpeg`.
- Even without `ffmpeg` (and on Android), you can open any video and tap the **capture thumbnail**
  button in the player to save the current frame as its encrypted preview.

### Windows SmartScreen warns on CI bundles
- CI test bundles are unsigned because code-signing certificates are paid. Verify build provenance
  and run only bundles you trust or compiled yourself.

### "This vault is locked by another program" (`Busy`)
- Only one unlocked app session or writing CLI command can hold `.pyxis.lock` at a time. Lock or
  close the app before running mutating CLI commands (`add`, `mv`, `rm`, `passwd`, `rekey`, `grow`,
  `compact`). Read-only `pyxis info <vault>` works anytime without taking the lock.

### Can I sync my vault folder with Syncthing / Dropbox / Nextcloud?
Yes, a vault is an ordinary folder. If you do so regularly, use a
[vault for a synced folder](#vaults-for-a-synced-folder). For an ordinary one (`vault.pxh` and
`vault.pxc`), follow these rules:

1. **Lock Pyxis before syncing.** Lock the vault on this device, let the sync app finish, and only
   then unlock it on another device. A vault that is saved while it uploads can arrive incomplete.
2. **Change the vault on one device at a time if you can.** If two devices saved changes, your sync app
   keeps one version and usually saves the other as a "conflict" copy. Merge that copy (below). Until
   then its changes are missing in the vault.
3. Cloud version history keeps older snapshots of `vault.pxh` and `vault.pxc` (see
   [METADATA-PRIVACY.md](METADATA-PRIVACY.md) §2.2 and [THREAT_MODEL.md](THREAT_MODEL.md) §2).

### Vaults for a synced folder
> [!WARNING]
> New and experimental. Keep a backup. Pyxis 0.2.0 and older, and pyxisOS, can't open these vaults.

In an ordinary vault, everything is in one large file. Each change makes a sync app upload much or all of
it again. A vault for a synced folder is many files that never change once they are written, so a sync app
uploads only what is new: 1 MiB for an edited note or a new name, about 5 MiB for a photo of 3 MB with
its preview.

- **Make one:** tick **For a synced folder** when you create a vault (`pyxis create <dir> --synced`). For
  a vault you have, choose **Copy into a new vault…** in **Vault Info & Maintenance**
  (`pyxis convert <vault> <new-vault> --to synced`). The new vault has the same password, keyfile and
  files, but a new master key and no recovery key. The old one stays as it is: check the new one, then
  delete the old one yourself. The same way leads back to an ordinary vault. Pyxis makes no copy while
  something is still missing or not merged, because you would delete it with the old vault.
  The new vault may be on a network mount such as rclone: wait until all is uploaded before you delete the
  old one. If Pyxis is stopped while it copies, the new folder has no `vault.pxh`: empty it and start again.
- **If another device saves in the old folder after that**, choose **Merge another copy…** in the new vault
  and pick the old folder. Its changes are taken over.
- **Two devices can save at the same time.** The sync app has no conflict to solve, and nothing is lost.
  When you unlock the vault, Pyxis brings the changes together by itself, by the same rules as for a
  conflict copy (below). If both devices changed the same file, both versions stay, and Pyxis tells you
  their names, on the device that merged them. Delete the one you do not need.
- **While the vault is open**, what other devices save is not taken in by itself. When you come back to the
  window, Pyxis looks for it and offers **Merge…**. On the command line, commands that change the vault
  merge too. Those that delete or replace something merge afterwards, so they never take along what you have
  not seen. Commands that only read tell you that there is something to merge.
- **If not everything has arrived yet**, Pyxis opens the latest state it can read and tells you what is
  missing. Such a file is listed but does not open. Let the sync app finish, lock the vault and unlock it
  again. If the sync app is done and something is still missing, look in its trash or version history for
  files in `packs/` and `roots/`.
- **Deleted data stays for 30 days.** Every save adds at least 1 MiB. Pyxis puts what is left of old files
  together as you go on saving, and deletes what nothing has needed for 30 days when you unlock the vault.
  The time is for your other devices: one that has not got the newer changes yet can still read all files.
  A device can be away for longer. It then says that the vault is not completely synced until it has
  everything, and what you changed there is merged as always.
- **To delete it at once**, choose **Clean up now…** in **Vault Info & Maintenance**, or run
  `pyxis compact <vault>`. Do this when **all your devices have synced everything**, and with the vault
  locked on the others. Then **keep this device connected until your sync app has finished**: until then, it
  may have the only complete copy. After that, deleted files cannot be recovered.
- **Parts of a save that never became complete** stay in the folder. If they are still there after a month,
  **Clean up now…** offers to delete them (`--drop-unread`). Do that only if no device is still uploading:
  you can lose files with them, also some that you have not changed.
- **Hide how full it is** (on by default) adds random data, so that the size of the folder says little
  about how much is in it. That takes up to a third more space, and at least 8 MiB (32 MiB in a very
  large vault). Now and then one save
  uploads more, when the vault reaches its next size. After you delete a lot, the folder shows about how
  much that was, until it grows again or you clean up. What others can see anyway is in
  [THREAT_MODEL.md](THREAT_MODEL.md) §2.
- **It can have up to 1 TiB**, with the padding and what was deleted in the last 30 days, and 100,000 files.
  For more, tick **For more than 1 TiB** when you make it (`--large`). It can then have **4 TiB**, but:
  - Every save uploads at least 4 MiB instead of 1, and up to 16 MiB with tens of thousands of files. Each
    file takes up at least 256 KiB, and its preview as much again. So it is best for videos and other big
    files.
  - Pyxis needs up to 1 GB of memory while a nearly full one is open. That is too much for many phones.
  - Every device that opens all of it needs room for all of it. Several smaller vaults are often better.
  - To change it later, copy the vault into a new one.
- **To move the vault to another folder**, let the sync finish on all devices first. What arrives later
  stays in the old folder.
- **Never delete or rename files in `packs/` and `roots/`**, and let the sync app sync all of the folder. An
  app that keeps files "online only" must download them before Pyxis can read them.
- **To go back to a backup**, restore it into a new folder. In the old folder, the newer files win.
- Change the password on one device, and let the sync finish before you change it on another one.

### Opening a vault on a server from an Android phone
A [vault for a synced folder](#vaults-for-a-synced-folder) can stay on a server, such as a seedbox or a home
server with SFTP. Pyxis on Android opens it there, downloads only what you look at, and uploads only what you
add or change. It never goes online itself: another app connects to the server and shows its folders in Android's file picker.

1. **On the phone, install an app that connects to your server** and works with Android's file picker. For
   SFTP, that is **SFTP-SAF** from F-Droid. Add your server in it.
2. **Get the vault onto the server.** You can copy a vault that is on the phone straight there, see below. Or
   make one on a computer with **For a synced folder**, and upload its folder or keep it in sync.
3. **In Pyxis, choose Open vault on a server…** Your server is in the menu **☰** of the file picker. Pick the
   vault's folder there, the one with `vault.pxh` in it. From then on it is on the start screen. A vault that
   you copied there with this phone is on it already.

**To copy a vault from the phone to the server**, open it and choose **Copy into a new vault…** in **Vault Info
& Maintenance**. Enter a name, set **Where to keep it** to **Choose folder, or a server…**, and tap **Copy**.
Then pick a folder on your server; the vault gets a folder of its own in it.

- The copy goes straight to the server, so it needs no space on the phone. Pyxis uploads all of the vault and
  downloads it once to check that it arrived, so **use Wi-Fi**. For a large vault, a computer is better.
- **Stay in Pyxis until it is done.** If you leave the app, the vault locks and the copy stops.
- If the copy is stopped or fails, Pyxis deletes what is on the server of it. If it can't, it says so, and you
  can delete that folder yourself. The vault on the phone is never changed.
- Open the new vault and look at your files before you delete the old one.

About a vault on a server:

- **You can add, change and delete files** as in a vault on the phone, if the other app lets Pyxis write there.
  Each change is uploaded at once and downloaded again to check it. **Stay in Pyxis until it is done**: if you
  leave the app or the connection breaks, that change is not saved, and Pyxis says so. The files that were in
  the vault stay as they were.
- **If it says "View only"**, Pyxis may only read the folder. A vault that you opened with an older version
  has to be allowed once: lock it, choose **Open vault on a server…** and pick its folder again. If it still
  says so, the server or the other app allows no changes.
- **Some things need a computer:** a new password, recovery key or keyfile, checking the vault, and cleaning it
  up. Deleted files use space on the server until a computer has cleaned up.
- **What other devices save** shows when you unlock the vault, or when you tap **Look for changes**. If two
  devices saved at the same time, that also merges the changes. If you can only look at the vault, open it on a
  computer once to merge them.
- **What is downloaded stays on the phone, encrypted**, so that it need not be downloaded again: at most 1 GiB,
  and never more than a quarter of the free space. **Vault info** shows how much it is and can delete it.
- **Without a connection, the vault does not open**, because Pyxis could not tell whether what it has is still
  the newest state. If the connection breaks while the vault is open, only what was downloaded can be seen.
- **Pictures without a preview** show an icon, and Pyxis makes no previews of videos: it would have to download
  all of them. Previews that were made on a computer are shown.
- The first time you unlock it, or open a file, can take a few seconds. A video starts before it is downloaded.
- **To take it off the list**, tap **×** next to it. That deletes what was downloaded, not the vault.

On Linux, `rclone mount` does the same for the desktop app and the command line.

### Pyxis on an Android TV
The TV app is a separate download, `pyxis-<version>-androidtv.apk`. It shows the photos, videos and music of a
vault on the TV, with the remote control, and never changes the vault. **It is new and experimental**: tell us
what does not work on your TV. Unlike all other Pyxis programs it uses the network, but it only connects to
the server that you enter ([what that server can see](THREAT_MODEL.md#android-tv-a-vault-on-a-server)).

**From a USB drive:** plug in a drive with a vault on it and choose **Scan USB**. All vaults work, also those
that are one large file. The first time, Android may ask you to let Pyxis see all files. If the vault needs a
[keyfile](#optional-keyfile-second-factor-2fa--printable-recovery-key), have it on a USB drive too and pick it on the unlock screen.

**From your own server,** over SFTP, WebDAV (HTTPS) or S3. This needs a
[vault for a synced folder](#vaults-for-a-synced-folder).

1. **Make a login that can only read the vault's folder**, just for the TV. With OpenSSH, for a user
   `pyxis-tv` and a vault in `/srv/pyxis-tv/vault`, that is this in `/etc/ssh/sshd_config` (the folder
   `/srv/pyxis-tv` must belong to `root`):

   ```text
   Match User pyxis-tv
       ChrootDirectory /srv/pyxis-tv
       ForceCommand internal-sftp -R
       AllowTcpForwarding no
   ```

2. **On the TV, choose Add Remote Vault** and enter the server, the login and the folder with `vault.pxh` in
   it (`/vault` in the example). The Android TV app on a phone makes typing easier. With SFTP, the TV can also
   make an SSH key, so that you need no password.
3. **Choose Test connection.** For SFTP, the TV shows the fingerprint of the server's key. Compare it with
   what `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` prints on the server, then trust it. If the key
   ever changes, Pyxis refuses to connect.
4. **Choose Save Vault.** The login is kept encrypted on the TV, or pick **Ask every time**. Pyxis refuses to
   keep it on a TV that has no hardware to protect it. The vault's password is never saved.

- To edit a saved server, test it, pin it or remove it from the TV, hold **OK** on its card, or choose **Manage**
  first. Nothing on the server or a USB drive is changed or deleted.
- **Back** goes up one folder. At the top, press it twice to lock the vault. It also locks when you leave the
  app or the TV goes to sleep, and after a while without a key press, but not while something plays.
- What was downloaded stays on the TV, encrypted. **Settings** shows how much it is, limits it and deletes it.
- If a vault needs more memory to unlock than the TV has, change its password on a computer with the
  **Balanced** strength.

### Merging a conflict copy or another vault
If your sync app left a conflict copy in the vault folder, Pyxis says so when you unlock the vault.
Choose **Merge…** there, or **Merge another copy…** in **Vault Info & Maintenance** (top-bar **`i`**
button). Pyxis first shows what would change, and changes nothing until you choose **Merge**. In a terminal:
`pyxis merge <vault> <other> --dry-run`, then the same without `--dry-run`.

- New files, newer versions, new names, tags and deletions are taken over from the other copy.
- If **both copies changed the same file**, both versions stay, next to each other. One of them gets a
  name like `photo (conflict 1a2b3c).jpg`. In the app you can choose to keep only one. The command
  always keeps both.
- If one copy deleted a file and the other one changed it, the changed file stays.
- Pyxis **never changes or deletes the other copy**. Check your files, then delete it yourself.
- If several devices have changes, merge on one of them, let the sync app finish, and only then change
  the vault on the others.
- **A copy saved by an older Pyxis**, one that cannot merge yet, does not say which files were
  deleted. Files that only one copy has are then kept and listed; the app lets you delete them right
  there. So update Pyxis on all devices first.
- **Another vault folder** can be merged too. If it has another password, Pyxis asks for it. If it is one for
  a synced folder where several devices saved at the same time, Pyxis takes the state that would open there
  and says that it is not complete: unlock that vault and merge there first. A folder
  that is this vault from before a rekey merges like a conflict copy. Files from a vault that has
  nothing to do with this one are only added, and nothing is deleted. On Android, the app offers only
  copies in or next to the vault's folder that have the same key.
- **A conflict copy from before a rekey** does not open with the vault's new key. Put it in a folder of
  its own, named `vault.pxc`, next to the old `vault.pxh`, and merge that folder with the old password.
- "The other copy is damaged or not completely synced yet": let the sync app finish and try again. Nothing
  was merged.

### "Another program replaced this vault's files"
Your sync app put a newer version of the vault in place while it was open here. Pyxis stops saving,
because a save would be lost or would damage the new version.

- **Keep my version as a copy** makes a new vault next to this one, called `<name> (my version)`,
  with everything that was saved here before the swap. It has the same password. On a computer you can
  pick another place. The change that was just refused may be missing from it: check, and make it again
  after unlocking the copy or the new version.
- **To bring the two together**, unlock the new version and merge the copy into it (above).
- **Lock vault** closes the version that was open. Unlock again to see the new one. If you did not keep
  a copy, the version you had open is gone from Pyxis, also when the vault locks by itself.
- If the sync app wrote into the existing file instead of replacing it, there is no version left to
  copy, and Pyxis says so. Look in the sync app's own version history.
- An import with "Delete originals" keeps every original it has not deleted yet.
- If the swap happens during a **rekey**, the rekey stops and the version that arrived is opened.

### Diagnostics log
If Pyxis feels sluggish or you want to diagnose a stall, open **Settings & Security → About Pyxis →
Open Diagnostics log**.

- **What it shows:** An in-memory main-thread lag and lifecycle probe (`Peak main-thread lag`,
  `Pending wait`, and selectable `Lifecycle log` with a **Refresh** button).
- **Privacy:** Never persisted to disk and never records file or folder names, file contents, tags,
  passwords, or keys.

### Why are SVG and HEIC not rendered in the viewer?
- **SVG** can embed executable scripts and is intentionally refused by the viewer allowlist.
- **HEIC** is not supported by the current Rust image decoder dependencies. You can still store and
  export both file types inside a vault.
