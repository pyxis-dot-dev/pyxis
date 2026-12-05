# Pyxis User Guide

This guide covers day-to-day use of the Pyxis desktop app and CLI (`pyxis`), keyboard shortcuts,
container maintenance, security hygiene, and platform troubleshooting.

For security guarantees and limits, see [THREAT_MODEL.md](THREAT_MODEL.md). For Android-specific
behavior, see [ANDROID.md](ANDROID.md) and [MOBILE-UI.md](MOBILE-UI.md).

---

## 1. Creating and opening a vault

A Pyxis vault is a folder containing two files:

- `vault.pxh`: the header file. Its metadata fields (algorithm, Argon2id parameters, salt, slot
  table) are plaintext; only the random 32-byte master key is wrapped inside a key slot under your
  password-derived key, and the whole header is authenticated with an HMAC keyed from the master
  key.
- `vault.pxc`: the pre-allocated encrypted container storing all files, folder markers, tags,
  thumbnails, and the encrypted index.

To **open** an existing vault on the desktop, choose **Open vault…** and pick the vault's
`vault.pxh` file (`vault.pxc` must be in the same folder). The app can remember the last vault
folder (Settings). On Android, **Open vault…** picks the vault's folder (sideload build; see
[ANDROID.md](ANDROID.md)).

When creating a vault (desktop **New vault…**, which chooses a folder for the new vault, or
`pyxis create <dir>`):

1. **Choose a strong password.** New passwords require at least **8 characters** (existing vaults
   and single files with shorter passwords still open), though longer passphrases (such as several
   random words) are strongly recommended.
2. **Encryption algorithm** (fixed for the lifetime of the vault):
   - **XChaCha20-Poly1305** (default): fast on all hardware, including devices without AES acceleration.
   - **AES-256-GCM**: slightly faster on x86/ARM CPUs with hardware AES support.
3. **Unlock strength (Argon2id):**
   - `Low` (19 MiB, 2 passes): for slow devices only; pair with a long passphrase.
   - `Balanced` (64 MiB, 3 passes, default): ~0.1–0.5 s on a typical desktop.
   - `High` (256 MiB, 3 passes): 4× higher cost per guess.
   - `Paranoid` (1 GiB, 4 passes): requires **1 GiB of free RAM** on every device that opens the
     vault (not offered on Android).
4. **Reserved container capacity:** Choose how much space `vault.pxc` reserves upfront. The CLI
   defaults to **64** reserved **1 MiB** data pages (64 MiB of data space; the `vault.pxc` file is
   slightly larger—about **66 MiB**—because of two 1 MiB superblock pages). Unused pages are filled
   with real dummy ciphertext so directory listings reveal only reserved capacity, not file count or
   individual sizes.

> **Important:** Back up your vault folder and never forget your password. There is no password
> recovery backdoor.

---

## 2. Adding, organizing, tagging, and exporting

### Importing files and folders

- **Desktop:** Click **Add files…** or **Add folder…**, or drag files/folders from your file
  manager directly onto the Pyxis window. Symbolic links are skipped.
- **CLI:** `pyxis add <vault> <file>`
- **Deleting originals (off by default):**
  - **Desktop app:** Enable *Delete originals after import* in **Settings → Import**. Every import
    still prompts for confirmation first.
  - **CLI:** Pass `--wipe-originals`. On a TTY, `pyxis` asks for confirmation first; `--yes` skips
    the prompt, and `--password-stdin` requires `--yes` (since there is no interactive terminal to
    confirm).
  - **Verification:** An original is only wiped *after* its encrypted copy is flushed to `vault.pxc`,
    decrypted back in full, and verified by length and SHA-256. See [THREAT_MODEL.md](THREAT_MODEL.md)
    §3 for SSD/CoW/sync limits.

### Organizing and searching

- **Views & sorting:** Switch between grid and list views, sort by name/size/type, and search either
  the current folder or the whole vault. On the desktop, a folder with more than 120 items uses a
  windowed (virtualized) grid or list so only nearby items are in the page. Smaller folders, and
  the Android grid, are built in steps (60 items first, then 24 at a time) so a large listing does
  not freeze the page.
- **Moving & copying:** Drag items onto folder cards, breadcrumbs, or the folder tree sidebar (hold
  `Ctrl` while dragging to copy), or use Cut/Copy/Paste (`Ctrl+X` / `Ctrl+C` / `Ctrl+V`) and
  **Move to…**.
- **Undo:** `Ctrl+Z` undoes the last move or rename in the current session.
- **Conflicts:** When moving or copying onto an existing name, choose **Replace**, **Keep both**
  (`name (2).ext`), or **Skip**.

### Tags

- Select one or more files (or folders in the CLI) and click **Tags…** to attach or remove labels.
- Open the **Tags** browser (toolbar button or sidebar tab) to filter across all folders with
  **Match: all** or **Match: any**, search tags, or open **Manage tags…** to rename/merge or delete
  tags vault-wide.
- Tag rules: max 48 characters per tag, up to 32 tags per file and 10,000 per vault; matching is
  case-insensitive (`Beach` and `beach` are the same tag); invisible and text-direction characters
  are rejected.

### Exporting

Pyxis never writes decrypted files to disk when browsing or viewing media. Plaintext touches disk
only when you export:

- **Desktop:** Select items and press `Ctrl+E` or choose **Export…** from the selection bar or
  context menu. Exporting one file uses a "Save as" dialog; exporting folders or multiple items
  creates sanitized subfolders inside a chosen destination without overwriting existing files
  (`name (2)`).
- **CLI:** `pyxis extract <vault> <id> <output>` (by entry id from `pyxis list`) or
  `pyxis export <vault> <vault-name> <dest-dir>` (by vault path).

---

## 3. Keyboard shortcuts (desktop)

### File browser

| Shortcut | Action |
| --- | --- |
| `Click` / `Enter` | Open folder, image, or video |
| `Ctrl+click` / `⌘+click` | Toggle item selection |
| `Shift+click` | Select range |
| `Ctrl+A` | Select all |
| `Arrows` / `Home` / `End` | Move focus (`Shift` extends selection) |
| `Space` | Toggle focused item |
| `F2` | Rename |
| `Ctrl+E` | Export to folder or file |
| `Delete` | Delete selected items (asks confirmation) |
| `Ctrl+X` / `Ctrl+C` / `Ctrl+V` | Cut, copy, or paste |
| `Ctrl+Z` | Undo last move or rename |
| `Ctrl+Shift+N` | New folder |
| `Shift+F10` / `Menu` | Open context menu |
| `Backspace` / `Alt+↑` | Go up one folder |
| `Esc` | Clear selection/clipboard or close dialog |
| Drag onto folder | Move items (hold `Ctrl` to copy) |
| Drag empty space | Rubber-band box selection (`Esc` cancels) |
| Tree: `↑` `↓` `←` `→` `Enter` | Navigate, expand/collapse, or open folders |

### Image viewer & slideshow

| Shortcut | Action |
| --- | --- |
| `←` / `→` / `PageUp` / `PageDown` | Previous / next item |
| `Home` / `End` | First / last item (when not in slideshow) |
| `+` / `-` | Zoom in / out |
| `0` / `1` / `2` | Fit / 100% (`1:1`) / Fill |
| `r` / `Shift+R` | Rotate clockwise / counter-clockwise |
| `F` | Toggle fullscreen |
| `I` | Toggle info panel |
| `Space` | Play / pause slideshow |
| `S` | Toggle shuffle (during slideshow) |
| `Esc` | Step out: fullscreen → slideshow → close viewer |

### Video player

| Shortcut | Action |
| --- | --- |
| `Space` / `K` | Play / pause |
| `←` / `→` | Seek −5 s / +5 s |
| `J` / `L` | Seek −10 s / +10 s |
| `↑` / `↓` | Volume up / down |
| `M` | Mute / unmute |
| `Home` / `End` | Jump to start / end |
| `PageUp` / `PageDown` | Previous / next file |
| `F` / `I` / `Esc` | Fullscreen / info / close |

---

## 4. Container growth, compaction, check, and recovery

- **Growing capacity:** When an import or copy needs more space than reserved in `vault.pxc`:
  - **Desktop app:** Asks before growing by default, or grows automatically if **Settings → Container
    growth → Grow automatically** is selected.
  - **CLI:** Refuses to grow and tells you the required size unless `--auto-grow` is passed (for
    example on `add`, `mv`, `cp`, or `mkdir`).
  Growth snaps to fixed ~25% bucket steps so exact file sizes are not exposed; the larger `vault.pxc`
  file size is visible without a password. You can also grow manually in **Settings → About →
  Grow…** or via `pyxis grow <vault> --by 128MiB` (or `--to` / `--to-pages`).
- **Compacting:** After deleting many files, reclaim unused space with **Settings → About →
  Compact…** or `pyxis compact <vault>`. Compaction packs live pages toward the front and shrinks
  `vault.pxc` to the smallest bucket that fits. Anyone observing the folder sees the file shrink.
- **Checking integrity (`check`):** Run `pyxis check <vault>` (or **Check** in the degraded/damaged
  container banner in the app) to authenticate `vault.pxh`, both superblock copies, the encrypted
  index, and every referenced data/thumbnail page.
- **Degraded vaults & recovery (`recover`):** If one of the two superblock copies is damaged, Pyxis
  opens the vault **read-only** ("Degraded") so you cannot accidentally make matters worse. Export
  your files or run `pyxis recover <vault> <new-vault>` (or **Recover to new container…** in the
  app; add `--include-partial` on the CLI to salvage intact prefixes of partially damaged files) to
  copy every authentic entry, folder, tag, and thumbnail into a healthy new container.

---

## 5. Password changes vs. rekeying

- **Change password (`passwd`):** Takes under a second because it only re-wraps the existing 32-byte
  master key in `vault.pxh`. Note that any *older backup copy* of `vault.pxh` still opens with the
  *old* password and holds the same master key.
- **Rekey (`rekey`):** Generates a **new** random master key and crash-safely re-encrypts all of
  `vault.pxc` (requiring roughly as much free disk space as the vault). After a rekey, older
  copies of `vault.pxh` cannot decrypt the current `vault.pxc`.
- **Which should I run?**
  - Routine password update on trusted devices: **Change password** is enough.
  - Old password may have leaked and an attacker might hold an old `vault.pxh` backup: run
    **Change password** (with *"Also rekey the vault's master key afterward"* checked, or run `passwd`
    followed by `rekey`). Note that snapshots copied *before* the rekey remain readable with their
    old header and password.

---

## 6. Troubleshooting & FAQ

### Video won't play on Linux
- **Native builds:** Install GStreamer plugins (`gst-plugins-base`, `gst-plugins-good`,
  `gst-plugins-bad`, and `gst-libav` for H.264/HEVC/AAC).
- **AppImage on non-Ubuntu distros (e.g., Arch):** The CI AppImage bundles Ubuntu's GStreamer
  plugins; if system WebKitGTK/GPU drivers conflict on your distro, compile natively with
  `cargo tauri build --no-bundle` from `crates/pyxis-app`. To build an AppImage locally, from
  `crates/pyxis-app` run `NO_STRIP=true cargo tauri build --bundles appimage` (`NO_STRIP` avoids a
  known linuxdeploy strip failure; add `APPIMAGE_EXTRACT_AND_RUN=1` where FUSE is unavailable).

### Video cards show `▶` instead of thumbnail previews
- Desktop video thumbnail generation requires `ffmpeg` on your `PATH`. Install `ffmpeg` and view or
  re-open the folder; video playback itself works without `ffmpeg`. If `ffprobe` is also on `PATH`
  (often installed with `ffmpeg`), it is used to pick a better thumbnail timestamp; without it,
  fixed seek points are tried. A missing `ffprobe` is looked up again later, so installing it
  while the app is running is picked up.

### Windows SmartScreen warns when running `.msi` or `.exe`
- CI test installers are unsigned because code-signing certificates are paid. On Windows, verify
  the build provenance and use *More info → Run anyway* only for builds you trust or compiled
  yourself.

### "This vault is locked by another program" (`Busy`)
- Only one unlocked app session or writing CLI command can open a vault at a time (`.pyxis.lock`).
  Close the desktop app (or lock the vault) before running mutating CLI commands (`add`, `mv`, `rm`,
  `passwd`, `rekey`, `grow`, `compact`). Read-only `pyxis info <vault>` works anytime without taking
  the lock.

### Can I sync my vault folder with Syncthing / Dropbox / Nextcloud?
- Technically yes—a vault is an ordinary folder (`vault.pxh` and `vault.pxc`)—but keep two caveats in
  mind:
  1. Never open or mutate the vault from two devices at the same time (no conflict merge; two
     writers on the same synced folder can diverge).
  2. Cloud version history retains older snapshots of `vault.pxh` and `vault.pxc` (see
     [METADATA-PRIVACY.md](METADATA-PRIVACY.md) §2.2 and [THREAT_MODEL.md](THREAT_MODEL.md) §2).

### Diagnostics log (off by default)
If Pyxis freezes or feels slow, you can switch on **Settings → About → Diagnostics log** and send
the log with a bug report. It takes effect at once; no restart is needed.

- **What it records:** the steps you take, described by button and dialog ids (a file or folder is
  only ever "item"), the names of the app's internal commands and how long they took (never their
  arguments), Back/history steps, the app going to the background and back, times the page was busy
  or stuck, the JavaScript memory use and number of thumbnails shown, error messages with names and
  paths removed, and the browser engine, app version and build.
- **What it never records:** file or folder names, file contents, tags, passwords or keys, or what
  you type.
- **Where it is kept:** only on this device, in the app's web storage (the newest 300 lines, plus
  two small markers that tell the next start where a frozen run stopped). Nothing is sent anywhere.
- **Copy it:** Settings → About → Diagnostics → **Copy**, then paste it into your report.
- **Clear it:** press **Clear**, or switch the log off: that deletes the stored log at once.

### Why are SVG and HEIC not rendered in the viewer?
- **SVG** can embed executable scripts and is intentionally refused by the viewer allowlist.
- **HEIC** is not supported by the current Rust image decoder dependencies. You can still store and
  export both file types inside a vault.
