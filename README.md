<p align="center">
  <img src="docs/logo.svg" alt="Pyxis logo: a teal and purple faceted gem with a starry keyhole" width="160">
</p>

# Pyxis

[![CI](https://github.com/pyxis-dot-dev/pyxis/actions/workflows/ci.yml/badge.svg)](https://github.com/pyxis-dot-dev/pyxis/actions/workflows/ci.yml)
[![cargo audit](https://github.com/pyxis-dot-dev/pyxis/actions/workflows/audit.yml/badge.svg)](https://github.com/pyxis-dot-dev/pyxis/actions/workflows/audit.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust 1.85+](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](#building-from-source)

Pyxis (pronounced **PIK-sis**) keeps your photos, videos, and other files inside an **encrypted
container vault**: a folder containing a small header (`vault.pxh`) and a pre-allocated encrypted
container (`vault.pxc`). File contents, file names, folder structure, tags, and thumbnails are all
encrypted with a master key that only your password can unlock. You can copy or back up a vault
folder anywhere; a directory listing shows reserved capacity rather than the file count.

Pyxis includes a **desktop app** (Tauri 2) with an in-memory photo viewer and streaming video player
(nothing is decrypted to disk while you view), an **experimental Android build**, and a
**command-line tool (`pyxis`)**. It is written in Rust with `unsafe` code forbidden across the
workspace.

> **Status: pre-release, not independently audited.** The cryptographic primitives come from
> well-known RustCrypto crates, but Pyxis's own design and composition have had **no independent
> security review**. Do not rely on it for data you cannot afford to lose or expose, and **keep
> backups** of anything you store in a vault: a forgotten password or a damaged container means the
> data cannot be recovered.

<!-- Optional: add desktop/mobile screenshots here once captured from a live build. -->

## Contents

- [Platform support](#platform-support)
- [Features](#features)
- [Getting and running Pyxis](#getting-and-running-pyxis)
- [CLI quick start](#cli-quick-start)
- [How security works](#how-security-works)
- [Limitations](#limitations)
- [Documentation](#documentation)
- [Project layout](#project-layout)
- [License](#license)

## Platform support

| Target | Status | Notes |
| --- | --- | --- |
| **Linux (desktop)** | Tested | Native builds and AppImage/deb workflows; video uses WebKitGTK + GStreamer |
| **Windows (desktop)** | CI-tested, runtime untested | Compiled and unit-tested in CI; real WebView2, drag-and-drop, video, and wipe paths are not yet verified on hardware |
| **macOS (desktop)** | Untested | Cross-platform Tauri/Rust codebase, not built or tested on macOS |
| **Android** | Experimental | Phone-first UI, Storage Access Framework, share sheet, optional biometrics; tested on one device |
| **CLI (`pyxis`)** | Tested | Linux and Windows tested in CI; full vault and single-file operations |

## Features

### Vault and cryptography

- **Authenticated container format (header v3):** Each vault picks its cipher once at creation:
  **XChaCha20-Poly1305** (default) or **AES-256-GCM**. **Argon2id** derives the key that wraps the
  random master key, and keys are wiped from memory on drop (`zeroize`, including AES round keys
  and GHASH keys).
- **Hidden contents and counts:** File contents, file names, folder structure, tags, and previews
  live encrypted inside fixed-size authenticated pages in `vault.pxc`. Unused pages are filled with
  real dummy ciphertext, so a directory listing reveals only reserved capacity—not file count or
  individual file sizes.
- **Tunable Argon2id presets:** Low, Balanced (default: 64 MiB, 3 passes), High, and Paranoid, with
  real numbers and a live timing estimate measured on your hardware.
- **Fast password change & full rekey:** `passwd` re-wraps the master key in `vault.pxh` in under a
  second; `rekey` generates a fresh master key and crash-safely re-encrypts every page in `vault.pxc`.
- **Encrypted tags & instant index:** Tag files inside the encrypted container index without leaking
  tag text in file names.
- **Capacity & recovery tools:** Grow reserved container capacity in fixed buckets (`grow` /
  `--auto-grow`), compact and shrink unused pages (`compact`), verify integrity (`check`), and
  salvage healthy entries into a fresh container (`recover`).
- **Standalone single-file mode:** Encrypt or decrypt individual files outside a vault (`pyxis
  encrypt` / `decrypt`).

### Desktop app (Tauri)

- **Browser & navigation:** Grid and list views, natural sorting, folder/vault-wide search, a
  resizable keyboard-accessible folder tree sidebar, breadcrumbs, and rubber-band selection.
  On the desktop, folders with more than 120 items use a windowed (virtualized) grid or list so
  only nearby items are in the page.
- **In-memory viewer & video player:** Image viewer with zoom, pan, rotate, fullscreen, info panel,
  and slideshow; streaming HTTP Range video player that decrypts only requested chunks. Pyxis writes
  plaintext to disk only when you explicitly **export**.
- **File management:** New folder, rename (`F2`), move (drag-and-drop with hover preview, cut/paste,
  "Move to…"), copy, duplicate, delete (confirmation listing affected items), conflict resolution
  (replace / keep both / skip), and single-step undo of the last move/rename.
- **Safe export:** Export a single file ("Save as") or folders/selections into a chosen folder with
  path sanitization and collision-safe naming (`" (2)"`).
- **Tags:** Add/remove tags on selections, browse the weighted tag cloud (all/any matching, live
  search), and rename or delete tags vault-wide.
- **Security & settings:** Configurable auto-lock (default 15 minutes), optional lock on minimize,
  optional "Remember last vault" (path only in `settings.json`), change password (with optional
  `"Also rekey the vault's master key afterward"`), container `Check` and `Recover to new
  container…`, and optional **Delete originals after import** (off by default, best-effort wipe).
- **Plain-language errors & accessibility:** Clear `{code, message, hint}` dialogs with foldable
  technical details, full keyboard navigation, WCAG contrast checks, and reduced-motion support.

### Android (experimental)

- Dedicated phone-first UI (bottom navigation, bottom sheets, step-by-step Back handling, swipe/pinch
  viewer gestures), **Add folder** via Storage Access Framework, Android share-sheet integration,
  **Save to device** through Android's pickers, optional **Quick unlock with biometrics** (off by
  default, Android 9+), sideload vaults anywhere via All files access, and `FLAG_SECURE` / backups
  disabled. See [docs/ANDROID.md](docs/ANDROID.md) and [docs/BIOMETRIC.md](docs/BIOMETRIC.md).

### Command line (`pyxis`)

- Full vault lifecycle and maintenance without a GUI: `create`, `info`, `add`, `list`, `extract`,
  `export`, `mkdir`, `mv`, `cp`, `rm`, `tag`, `passwd`, `rekey`, `grow`, `compact`, `check`,
  `recover`, `encrypt`, and `decrypt`.

## Getting and running Pyxis

> **Note:** There are no tagged binary releases yet. Pre-built test installers and the CLI can be
> obtained either from GitHub Actions artifacts or by building from source.

### Option A: Download CI test builds (no Rust required)

Downloading GitHub Actions artifacts requires repository access (and signing in to GitHub).
Authorized maintainers or fork owners can trigger manual builds from the **Actions** tab:

- **Desktop installers (`.AppImage`, `.deb`, `.msi`, setup `.exe`):** Run the **Release build**
  workflow (`.github/workflows/release-build.yml`) and download artifacts within 7 days.
- **Android APK (`pyxis-android-arm64.apk`):** Run the **Android APK** workflow
  (`.github/workflows/android-apk.yml`).

> **Unsigned installers:** Desktop CI installers are **unsigned** (Windows SmartScreen will warn:
> *More info → Run anyway*). The AppImage bundles Ubuntu's WebKitGTK and GStreamer plugins
> (`bundle.linux.appimage.bundleMediaFramework`) so video works across distributions. If video
> misbehaves on non-Ubuntu Linux (such as Arch), build natively from source below.

### Option B: Building from source

#### 1. Prerequisites

- **Rust** stable **1.85 or newer** (2024 edition): <https://rustup.rs>.
- **Desktop app only:** Tauri 2 system libraries (see Tauri's
  [prerequisites](https://v2.tauri.app/start/prerequisites/) and `.github/workflows/ci.yml` for the
  exact Debian/Ubuntu apt packages).
- **Desktop video on Linux:** GStreamer plugins (e.g. on Arch:
  `sudo pacman -S gst-plugins-base gst-plugins-good gst-plugins-bad gst-libav`; without
  `gst-libav`, VP9/WebM and Theora play, while H.264 MP4 does not).
- **Desktop video thumbnails (optional):** `ffmpeg` on `PATH` (without it, video cards keep the `▶`
  icon; playback does not need `ffmpeg`). `ffmpeg` reads the decrypted stream from Pyxis's local
  loopback server and returns one JPEG on stdout—no plaintext temp files are written. If `ffprobe`
  is also on `PATH` (often installed with `ffmpeg`), it is used to pick a better thumbnail
  timestamp; without it, fixed seek points are tried. A missing `ffprobe` is looked up again later,
  so installing it while the app is running is picked up.
- **Tauri CLI (for desktop/Android builds):**
  ```bash
  cargo install tauri-cli --version "^2.12" --locked
  ```

#### 2. Build, run, and test

```bash
# Install the CLI tool (`pyxis`)
cargo install --path crates/pyxis-cli

# Or build the entire workspace and run checks
cargo build --workspace
./test.sh --quick                 # fmt, clippy, cargo test (including the laws in LAWS.md), and Node unit tests
./test.sh                         # full suite including Playwright UI scenarios (fails if Playwright is missing)
# Optional longer law run before a release (see LAWS.md):
# PYXIS_LAWS_CASES=10000 cargo test -p pyxis-core --lib laws::

# Run or bundle the desktop app
cd crates/pyxis-app
cargo tauri dev                   # development window
# Linux AppImage: NO_STRIP avoids a known linuxdeploy strip failure on newer
# libraries. APPIMAGE_EXTRACT_AND_RUN=1 is needed where FUSE is unavailable
# (CI sets both). Bundles land in <repo root>/target/release/bundle/appimage/
# (or $CARGO_TARGET_DIR/release/bundle/ if that variable is set).
NO_STRIP=true cargo tauri build --bundles appimage
# NO_STRIP=true cargo tauri build  # default bundles (AppImage and .deb on Linux)
cargo tauri build --no-bundle     # native binary only (recommended on Arch Linux)
```

For headless Chrome UI testing setup, see
[crates/pyxis-app/ui-test/README.md](crates/pyxis-app/ui-test/README.md). For Android builds, see
[docs/ANDROID.md](docs/ANDROID.md).

## CLI quick start

Run `pyxis --help` or `pyxis <command> --help` for full options. For scripts, `--password-stdin`
reads passwords from standard input (one per line). New passwords must be at least 8 characters
(existing vaults and single files with shorter passwords still open).

```bash
# Create a vault (cipher is fixed at creation) and inspect its public metadata
pyxis create my-vault                             # XChaCha20-Poly1305, Balanced Argon2id, 64 pages
pyxis create my-vault --algorithm aes256gcm --strength high --pages 128
pyxis info my-vault                               # algorithm, Argon2 settings, capacity (no password)

# Add, list, extract, and export files
pyxis add my-vault photo.jpg
pyxis add my-vault photo.jpg --auto-grow          # grow reserved container capacity if needed
pyxis add my-vault photo.jpg --wipe-originals     # best-effort wipe after verified import
pyxis list my-vault                               # ids, sizes, and names
pyxis extract my-vault <id> photo-copy.jpg        # one file by id
pyxis export my-vault "Trip 2024" ~/Desktop       # file or folder by vault name -> ~/Desktop/Trip 2024/

# Organize inside the vault (names are paths inside the vault, not disk paths)
pyxis mkdir my-vault Trip
pyxis mv my-vault photo.jpg Trip/
pyxis mv my-vault Trip "Trip 2024"
pyxis cp my-vault "Trip 2024" Backup/ --on-conflict keep-both
pyxis rm my-vault Backup -r                       # -r required for folders; no undo

# Tags (stored encrypted inside the container index)
pyxis tag add my-vault Beach "Trip 2024"
pyxis tag remove my-vault Beach "Trip 2024/photo.jpg"
pyxis tag list my-vault
pyxis tag rename my-vault Beach Sea
pyxis tag delete my-vault Sea
pyxis list my-vault --tag sea

# Passwords, master key rotation, capacity, and integrity
pyxis passwd my-vault --strength paranoid         # fast header-only re-wrap + new Argon2 strength
pyxis rekey my-vault                              # new master key, crash-safely re-encrypts all pages
pyxis grow my-vault --by 128MiB                   # reserve more capacity in bucket steps
pyxis compact my-vault                            # pack live pages forward and shrink container
pyxis check my-vault                              # authenticate header, superblocks, index, and pages
pyxis recover my-vault my-vault-clean             # copy authentic entries into a new container

# Single files (no vault)
pyxis encrypt in.jpg out.pxsf                     # --algorithm aes256gcm also supported
pyxis decrypt out.pxsf in-copy.jpg
```

For full day-to-day workflows, keyboard shortcuts, and troubleshooting, see
[docs/USER_GUIDE.md](docs/USER_GUIDE.md).

## How security works

- **Password vs. master key:** Your files are encrypted under a random 32-byte master key, which is
  wrapped by your password-derived Argon2id key inside `vault.pxh`. Changing your password
  (`passwd`) only re-wraps that 32-byte key in `vault.pxh`; any old backup copy of `vault.pxh`
  still opens with the old password. If an old password may have leaked alongside an old header, run
  `rekey` to generate a new master key and re-encrypt the container.
- **Unlock strength:** Argon2id presets (`Low`, `Balanced`, `High`, `Paranoid`) control memory and
  passes per guess. `Paranoid` requires 1 GiB of free RAM on every device that opens the vault.
- **Deleting originals (best-effort wipe):** When enabled (`--wipe-originals` or Settings → Import),
  an original is only touched after its encrypted copy is flushed to `vault.pxc`, decrypted in full,
  and verified by length and SHA-256. Symlinks, special files, multi-hard-link files, and files
  modified mid-import are never wiped. On SSDs, copy-on-write or journaling filesystems, snapshots,
  and cloud-synced folders, copies can still survive—use full-disk encryption for strong erasure.

## Limitations

Key constraints (see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and
[ROADMAP.md](ROADMAP.md) §6 for the complete, candid list):

- **No independent security audit.**
- **Visible without the password:** reserved container capacity (`vault.pxc` file size),
  timestamps, algorithm id, and Argon2 parameters (`vault.pxh`).
- **No external rollback protection:** replacing the entire `vault.pxc` (or restoring an old
  `vault.pxh` after `passwd`) is not detected.
- **Runtime exposure:** while unlocked, keys and decrypted names/media live in RAM (including the
  OS webview's memory/GPU buffers, which Rust cannot zeroize) and may reach swap or hibernation
  files. Local malware running as your user is out of scope.
- **Best-effort wipe limits** on SSDs, CoW/journaling filesystems, snapshots, and sync folders.
- **Windows and macOS** desktop runtime paths (WebView2 video, drag-and-drop, wipe) are untested on
  real hardware.
- **Android support is experimental:** tested on one device; desktop export and overwrite-wipe are
  disabled by design ("Save to device" saves files and folders through Android's pickers) (optional plain delete asks the source provider). Quick unlock with biometrics
  trades password strength for device hardware security within strict expiry rules.

## Documentation

| Document | Contents |
| --- | --- |
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | Everyday desktop/CLI usage, shortcuts, maintenance, troubleshooting, FAQ |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Assets, offline/runtime protections, metadata leaks, out-of-scope threats |
| [docs/FORMAT.md](docs/FORMAT.md) | Byte-level on-disk format (`vault.pxh` v3, `vault.pxc`, `PXSF`, `PXQU`) |
| [docs/METADATA-PRIVACY.md](docs/METADATA-PRIVACY.md) | Container architecture, allocation/growth tradeoffs, and privacy limits |
| [docs/ANDROID.md](docs/ANDROID.md) | Android rules, sideload vs. Play Store builds, APK build instructions |
| [docs/MOBILE-UI.md](docs/MOBILE-UI.md) | Phone layout principles, navigation, Back behavior, gestures |
| [docs/BIOMETRIC.md](docs/BIOMETRIC.md) | Android quick unlock design, policy rules, Keystore analysis |
| [LAWS.md](LAWS.md) | The ten rules Pyxis must never break, and the property tests that check them |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting policy, scope, and non-vulnerabilities |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Local checks, CI workflows, code & format rules |
| [ROADMAP.md](ROADMAP.md) | Architecture, status, benchmarks, known limitations, and backlog |
| [crates/pyxis-app/ui-test/README.md](crates/pyxis-app/ui-test/README.md) | Automated UI tests and manual QA checklists |

## Project layout

- `crates/pyxis-core`: cryptography, container format (`vault.pxh` / `vault.pxc`), single-file
  crypto (`PXSF`), wipe, tags, and error codes (no UI).
- `crates/pyxis-cli`: the `pyxis` command-line tool.
- `crates/pyxis-app`: the Tauri 2 desktop and Android app (`src/` Rust backend, `ui/` plain
  HTML/CSS/JS ES modules with no build step). On Linux, a locked-down `127.0.0.1` loopback server
  streams video to WebKitGTK (`ROADMAP.md` §5).

## License

Dual-licensed under either [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT License](LICENSE-MIT) at your option. Copyright 2026 pyxis-dev.

Line icons in `crates/pyxis-app/ui/icons/` are from [Lucide](https://lucide.dev) (ISC license; see
[LICENSE-lucide.txt](crates/pyxis-app/ui/icons/LICENSE-lucide.txt)).

Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in
this project shall be dual-licensed as above, without any additional terms or conditions.
