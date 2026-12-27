<div align="center">

<img src="docs/logo.svg" alt="Pyxis logo: a teal and violet faceted gem with a starry keyhole" width="128" />

# Pyxis

**A private, encrypted home for your photos, videos, music, notes, and documents.**<br />
Open them, play them, and edit them right inside the vault. Decrypted copies are never written to your disk.

*Pronounced **PIK-sis** · Linux · Windows · Android · CLI · free and open source*

<p>
  <a href="https://github.com/pyxis-dot-dev/pyxis/releases/latest"><img src="https://img.shields.io/github/v/release/pyxis-dot-dev/pyxis?style=flat&color=8b5cf6&label=download" alt="Latest release" /></a>
  <a href="https://github.com/pyxis-dot-dev/pyxis/actions/workflows/ci.yml"><img src="https://github.com/pyxis-dot-dev/pyxis/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/pyxis-dot-dev/pyxis/actions/workflows/audit.yml"><img src="https://github.com/pyxis-dot-dev/pyxis/actions/workflows/audit.yml/badge.svg" alt="cargo audit" /></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-2dd4bf?style=flat" alt="License: MIT OR Apache-2.0" /></a>
</p>

<p>
  <a href="#download"><strong>Download</strong></a> &nbsp;·&nbsp;
  <a href="#take-a-tour">Tour</a> &nbsp;·&nbsp;
  <a href="#get-started-in-a-minute">Get started</a> &nbsp;·&nbsp;
  <a href="#how-pyxis-keeps-your-files-private">Privacy &amp; security</a> &nbsp;·&nbsp;
  <a href="#pyxisos-pyxis-on-a-usb-stick">pyxisOS</a> &nbsp;·&nbsp;
  <a href="#for-developers">Developers</a>
</p>

<img src="docs/screenshots/desktop-gallery.png" alt="Pyxis desktop app showing an unlocked vault: a folder sidebar on the left and a grid of photo thumbnails on the right" width="900" />

</div>

---

## Why Pyxis?

Most "encrypted folders" protect your files only until you open one. Then the app writes a decrypted copy to a temp folder, and it may stay there. Pyxis has a built-in viewer, player, and editor for each file type, so your files stay encrypted on disk even while you're using them.

- 🔒 **Everything is encrypted:** file contents, file and folder names, tags, and thumbnails. Someone who copies your vault can't tell how many files you have, what they're called, or how big each one is.
- 🖼️ **Use your files without exporting them:** browse photos, stream video and music, read PDFs, write Markdown notes, and open `.zip`/`.7z`/`.rar` archives, all from inside the vault.
- 📁 **One portable folder:** a vault is just a folder (`vault.pxh` + `vault.pxc`). Keep it on a USB stick or an external drive, or back it up wherever you like.
- ✈️ **Fully offline:** no account, no cloud, no telemetry. The Android app doesn't even ask for internet permission. (The app for [Android TV](docs/USER_GUIDE.md#pyxis-on-an-android-tv) can open a vault on your own server. It's a separate app, and the only one with [network code](docs/THREAT_MODEL.md#android-tv-a-vault-on-a-server).)
- 🧰 **Grown-up tools included:** change your password instantly, rotate the master key, add a keyfile as a second factor, print a recovery key, check a vault and salvage a damaged one, and find duplicate files.

---

## Take a tour

### 🔍 Find anything with `Ctrl+K`

Search file names, tags, and actions, plus the text inside your notes. Your music keeps playing in the docked mini-player.

<img src="docs/screenshots/desktop-command-palette.png" alt="The Ctrl+K command palette searching the vault for 'fjord', with matches in a song, a video, a photo, and inside a note" width="100%" />

### 🖼️ Photos and notes

**Left:** the photo viewer has zoom, rotate, and a slideshow, and it can strip EXIF/GPS location data from a photo with one click. **Right:** an encrypted Markdown and text editor with live preview, find & replace, and full-text search.

<p>
  <img src="docs/screenshots/desktop-photo-viewer.jpg" alt="The photo viewer showing a landscape, with the file info panel and a Strip EXIF metadata button" width="49%" />
  <img src="docs/screenshots/desktop-markdown-editor.png" alt="The Markdown editor in split view: source on the left, rendered preview with headings, a numbered list, and a checklist on the right" width="49%" />
</p>

### 📄 PDFs and themes

**Left:** read and search PDFs offline, with no scripts and no external links. **Right:** choose dark, light, or follow the system, then pick a palette and an accent color or set your own.

<p>
  <img src="docs/screenshots/desktop-pdf-reader.png" alt="The built-in PDF reader showing page 1 of a two-page document" width="49%" />
  <img src="docs/screenshots/desktop-light-theme.png" alt="The photo grid in the light theme with a violet accent color" width="49%" />
</p>

### 📱 On your phone, too

The same app runs on Android, with folder import, the share sheet, and optional biometric unlock.

<p align="center">
  <img src="docs/screenshots/mobile-gallery.png" alt="Pyxis on a phone-sized screen showing a two-column photo grid" width="32%" />
  &nbsp;
  <img src="docs/screenshots/mobile-note.png" alt="Pyxis on a phone-sized screen showing a rendered Markdown note" width="32%" />
</p>

<sub>Screenshots use a demo vault with generated sample content.</sub>

---

## Download

Grab the latest build from the **[Releases page](https://github.com/pyxis-dot-dev/pyxis/releases/latest)**.

| Platform | File | How to run it |
| :--- | :--- | :--- |
| 🐧 **Linux** (x86-64) | `pyxis-<version>-linux-x86_64.AppImage` | `chmod +x pyxis-*.AppImage`, then double-click it or run `./pyxis-*.AppImage` |
| 🪟 **Windows** (x86-64) | `pyxis-<version>-windows-x86_64.zip` | Extract the **whole** folder, then run `pyxis.exe`. The build isn't code-signed yet, so SmartScreen may ask you to confirm on first launch. |
| 🤖 **Android** (arm64) | `pyxis-<version>-android.apk` | Install the APK, or add `https://github.com/pyxis-dot-dev/pyxis` to [Obtainium](https://github.com/ImranR98/Obtainium) to get updates automatically. Set its filter for APKs to `android\.apk$`, so that it doesn't pick the TV app. |
| 📺 **Android TV** | `pyxis-<version>-androidtv.apk` | Install the APK on the TV. It only views vaults, from a USB drive or your own server ([how to use it](docs/USER_GUIDE.md#pyxis-on-an-android-tv)). |
| ⌨️ **Command line** | build from source | `cargo install --path crates/pyxis-cli` (see [For developers](#for-developers)) |

<details>
<summary><strong>Verify your download (recommended)</strong></summary>

Each release includes a `SHA256SUMS.txt`. Put it next to the file you downloaded and run:

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt
```

</details>

| | Status |
| :--- | :--- |
| **Linux desktop** | ✅ Tested |
| **Windows desktop** | 🧪 Built in CI. It hasn't been tested on real hardware yet, so bug reports are very welcome. |
| **Android** | 🧪 Experimental |
| **Android TV** | 🧪 New in 0.3.0 and experimental. Tested on an emulator, hardly on real TVs yet, so bug reports are very welcome. |
| **CLI** | ✅ Tested on Linux and Windows |

---

## Get started in a minute

1. **Create a vault.** Open Pyxis and click **New vault…**. Pick a folder and a strong password (at least 8 characters, and a long passphrase is better). The defaults are fine for almost everyone.
2. **Add your files.** Click **+** to import files or whole folders. If you like, Pyxis can also make a best-effort wipe of the originals, but only after it has checked that the vault copy is good.
3. **Enjoy them.** Click a photo, video, song, PDF, or note to open it right in the vault. Press `Ctrl+K` to jump to anything.
4. **Lock it** with the 🔒 button when you're done. Pyxis also locks on its own after you've been idle for a while.

> [!IMPORTANT]
> **There is no "forgot password" button.** If you lose your password, nobody can open the vault, including us. Set up an optional **printable recovery key** under *Settings & Security*, and **keep a backup of your vault folder**.

The **[User Guide](docs/USER_GUIDE.md)** covers everything else: supported formats, keyboard shortcuts, tags, archives, exporting, and troubleshooting.

---

## What can it open?

Every file type can be stored and exported. These open **directly inside the vault**:

| | Formats | What you get |
| :--- | :--- | :--- |
| 🖼️ **Photos** | JPG, PNG, WebP, GIF, BMP, AVIF | Viewer with zoom, rotate, info panel, slideshow, and an EXIF/GPS metadata scrubber |
| 🎬 **Video** | MP4, M4V, WebM, MOV, MKV, AVI, OGV, VOB, MPG, M2TS | Streamed straight from the vault through `libmpv`, with no temp files |
| 🎵 **Music** | MP3, FLAC, OGG, Opus, WAV, M4A, AAC, WMA | A docked mini-player with queue, shuffle, repeat, and playback speed |
| 📄 **PDF** | PDF | An offline reader with text search and a dark-mode page invert |
| 📝 **Notes** | Markdown, TXT, JSON, YAML, TOML, CSV, code | An editor with live Markdown preview, find & replace, and full-text search |
| 🗜️ **Archives** | ZIP, 7z, RAR (including password-protected ones) | Browse, extract, and create archives without leaving the vault |
| 💿 **Disc images** | ISO | Browse the disc and play its videos, including DVD titles, without extracting |

---

## How Pyxis keeps your files private

**In plain words:** Pyxis creates a random 256-bit key that encrypts everything in your vault. Your password only unlocks that key. While a vault is open, decrypted data stays in memory, and Pyxis writes plaintext to disk only when you explicitly export a file.

<details>
<summary><strong>The technical details</strong></summary>

- **Encryption:** XChaCha20-Poly1305 (default) or AES-256-GCM. You choose the cipher when you create the vault, and every page is authenticated, so tampering is detected.
- **Password hardening:** Argon2id with `Low`, `Balanced` (default), `High`, and `Paranoid` presets, and live timing on your hardware.
- **Optional extras:** a keyfile as a second factor, and an opt-in 256-bit printable recovery key.
- **Hiding sizes:** the container `vault.pxc` reserves fixed-size space and fills unused pages with real dummy ciphertext, so its size shows reserved capacity, not how much you've stored.
- **Keys in memory:** the master key is memory-locked (`mlock`/`VirtualLock`) and wiped when it's no longer needed. Copied secrets clear from the clipboard after 30 seconds.
- **Password vs. master key:** `passwd` changes your password instantly by re-wrapping the master key. If an old password *and* an old copy of `vault.pxh` may have leaked, run `rekey`, which re-encrypts everything under a new master key.
- **15 security laws:** the core rules (for example, "plaintext never touches disk") are written down in [LAWS.md](LAWS.md), and `proptest` property tests enforce them in CI.

</details>

> [!NOTE]
> Pyxis is a solo open-source hobby project, provided as-is with no warranty. It's built on standard, well-reviewed RustCrypto primitives, but **the app and its container format have not had an independent security audit**. Some things are out of its reach: malware running as your user, data that reaches swap while a vault is unlocked, and copies left behind by "secure delete" on SSDs or synced folders. The [threat model](docs/THREAT_MODEL.md) explains exactly what Pyxis does and doesn't protect against.

---

## pyxisOS: Pyxis on a USB stick

Need to open your vault on a computer you don't fully trust? **pyxisOS** is a tiny, air-gapped operating system that boots from a USB stick and runs entirely from RAM. It shows the Pyxis unlock screen, and then nothing else. It never touches the computer's own disks, it has no network at all, and it has a panic hotkey that kills the app, wipes its memory, and returns to the unlock screen.

👉 Read more in **[pyxisOS/README.md](pyxisOS/README.md)** and the **[pyxisOS User Guide](pyxisOS/USER_GUIDE.md)**.

---

## For developers

<details>
<summary><strong>Build from source</strong></summary>

**You'll need:**

- **Rust** stable (2024 edition). Get it from <https://rustup.rs>.
- **Flutter SDK** stable with **Dart 3.14.2+**. See <https://docs.flutter.dev/get-started/install>.
- *Optional:* `ffmpeg` (and `ffprobe`) on your `PATH` for video thumbnails on desktop. Playback uses `libmpv` and doesn't need `ffmpeg`, and you can always capture a thumbnail from inside the player.

**Linux system packages:**

```bash
# Debian / Ubuntu
sudo apt-get install -y clang cmake ninja-build pkg-config libgtk-3-dev liblzma-dev libmpv-dev mpv

# Arch Linux
sudo pacman -S --needed clang cmake ninja pkgconf gtk3 xz mpv
```

**Android** needs the Android SDK (`compileSdk 36`, `targetSdk 35`, `minSdk 24`), NDK `28.2.13676358`, `cargo-ndk`, and the `aarch64-linux-android` Rust target. See [docs/ANDROID.md](docs/ANDROID.md).

**Build, run, and test:**

```bash
# The `pyxis` command-line tool
cargo install --path crates/pyxis-cli

# Local checks: fmt, clippy, Rust tests + the 20 laws, Flutter analyze & test
./test.sh --quick                 # Rust + Flutter (skips the Android cross-check)
./test.sh                         # full suite, including the Android Rust FFI check

# Run or bundle the desktop app
cargo build --release -p pyxis-ffi
cd app
flutter run -d linux              # or -d windows
flutter build linux --release     # bundle in app/build/linux/x64/release/bundle/
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the CI setup, release builds, and code rules.

</details>

<details>
<summary><strong>CLI quick start</strong></summary>

Run `pyxis --help` or `pyxis <command> --help` for every option. In scripts, `--password-stdin` reads passwords from standard input, one per line.

```bash
# Create a vault and look at its public settings
pyxis create my-vault                             # XChaCha20-Poly1305, Balanced Argon2id, 64 pages
pyxis create my-vault --algorithm aes256gcm --strength high --pages 128
pyxis info my-vault                               # algorithm, Argon2 settings, capacity (no password)

# Add, list, extract, and export files
pyxis add my-vault photo.jpg
pyxis add my-vault photo.jpg --auto-grow          # grow reserved capacity if needed
pyxis add my-vault photo.jpg --wipe-originals     # best-effort wipe after a verified import
pyxis list my-vault                               # ids, sizes, and names
pyxis extract my-vault <id> photo-copy.jpg        # one file by id
pyxis export my-vault "Trip 2024" ~/Desktop       # file or folder by vault name

# Organize inside the vault (vault names, never disk paths)
pyxis mkdir my-vault Trip
pyxis mv my-vault photo.jpg Trip/
pyxis cp my-vault Trip Backup/ --on-conflict keep-both
pyxis rm my-vault Backup -r                       # -r for folders; there is no undo

# Encrypted tags
pyxis tag add my-vault Beach "Trip/photo.jpg"
pyxis tag list my-vault
pyxis list my-vault --tag beach

# Keyfile 2FA and the printable recovery key
pyxis keyfile generate usb.key
pyxis create my-vault --keyfile usb.key
pyxis --keyfile usb.key list my-vault
pyxis recovery create my-vault
pyxis recovery unlock my-vault                    # emergency unlock and password reset

# Passwords, keys, capacity, and integrity
pyxis passwd my-vault --strength paranoid         # instant: re-wraps the master key only
pyxis rekey my-vault                              # new master key; re-encrypts every page
pyxis grow my-vault --by 128MiB
pyxis compact my-vault
pyxis check my-vault
pyxis recover my-vault my-vault-clean             # copy authentic entries into a new vault

# Take in a sync app's conflict copy, or another vault (it is only read)
pyxis merge my-vault "my-vault/vault (conflicted copy).pxc" --dry-run
pyxis merge my-vault old-vault

# A vault for a synced folder: small uploads, and several devices can save
pyxis create synced-vault --synced
pyxis convert my-vault my-synced-vault --to synced  # copy an existing one
pyxis merge synced-vault                            # bring together what several devices saved
pyxis compact synced-vault                          # delete old data now, not after 30 days

# Encrypt a single file (no vault)
pyxis encrypt in.jpg out.pxsf
pyxis decrypt out.pxsf in-copy.jpg
```

</details>

<details>
<summary><strong>Architecture</strong></summary>

All cryptography, storage, and file parsing live in Rust (`unsafe_code = "forbid"` everywhere except the two small FFI and memory-locking crates). Master keys and file keys never cross into Dart.

```text
Flutter UI (Desktop & Android)
        │  FFI bytes & DTOs
        ▼
pyxis-ffi (flutter_rust_bridge v2 · libmpv pyxis:// · Android JNI)
        │  In-memory streams & Rust API
        ▼
pyxis-service (Sessions · PDF · Text · EXIF · Archives · Dedup)
        │  Authenticated page I/O
        ▼
pyxis-core (XChaCha20-Poly1305 / AES-256-GCM · Argon2id · vault.pxc)
        │  Atomic writes & locks
        ▼
vault.pxh + vault.pxc (encrypted pages on disk)
```

| Path | What's inside |
| :--- | :--- |
| `crates/pyxis-mlock` | A tiny OS memory-locking helper, so `pyxis-core` can stay 100% `unsafe`-free |
| `crates/pyxis-core` | Cryptography, the container format, single-file encryption (`PXSF`), quick-unlock blob (`PXQU`), and the property-test laws |
| `crates/pyxis-service` | The UI-agnostic app layer: sessions, import/export, thumbnails, EXIF scrubber, text & search, PDF engine (`hayro`), archives, and the duplicate finder |
| `crates/pyxis-cli` | The `pyxis` command-line tool |
| `crates/pyxis-ffi` | The `flutter_rust_bridge` adapter, in-memory `libmpv` streaming, and Android JNI |
| `app/` | The Flutter app for desktop, Android, and the pyxisOS kiosk |
| `pyxis-sysd/`, `systemd/`, `mkosi/` | The pyxisOS system daemon, units, and image definitions |

</details>

---

## Documentation

| | |
| :--- | :--- |
| 📘 [User Guide](docs/USER_GUIDE.md) | Everyday use on desktop, Android, and the CLI, plus formats, shortcuts, and troubleshooting |
| 🛡️ [Threat Model](docs/THREAT_MODEL.md) | What Pyxis protects, what it doesn't, and what stays visible |
| 📐 [Format Spec](docs/FORMAT.md) | The byte-level on-disk format (`vault.pxh`, `vault.pxc`, `PXSF`, `PXQU`), checked by tests |
| 🔏 [Metadata Privacy](docs/METADATA-PRIVACY.md) | How the container hides file counts and sizes, and the trade-offs |
| 🤖 [Android](docs/ANDROID.md) · [Mobile UI](docs/MOBILE-UI.md) · [Biometric unlock](docs/BIOMETRIC.md) | Android builds, the phone layout, and how biometric unlock works |
| ⚖️ [Security Laws](LAWS.md) | The 15 rules Pyxis must never break, and the tests that enforce them |
| 🚨 [Security Policy](SECURITY.md) | How to report a vulnerability privately |
| 🤝 [Contributing](CONTRIBUTING.md) | Local checks, CI, release builds, and code rules |
| 🗺️ [Roadmap](ROADMAP.md) · [Ideas](IDEAS.md) | What has shipped, what's planned, benchmarks, and what's still just an idea |
| 💾 [pyxisOS docs](pyxisOS/README.md) | [User guide](pyxisOS/USER_GUIDE.md), [architecture](pyxisOS/ARCHITECTURE.md), [building](pyxisOS/BUILDING.md), [threat model](pyxisOS/THREAT_MODEL.md), [laws](pyxisOS/laws.md), [remediation](pyxisOS/REMEDIATION.md) |

---

## Contributing

Bug reports, ideas, and pull requests are welcome. Testing on **Windows** and **Android** is especially helpful right now. Before you open a PR, please read [CONTRIBUTING.md](CONTRIBUTING.md) and run `./test.sh --quick`. To report a security issue, follow [SECURITY.md](SECURITY.md) rather than opening a public issue.

## License

Dual-licensed under either the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT License](LICENSE-MIT), at your option. Copyright 2026 pyxis-dev.

Line icons in `app/assets/icons/` are from [Lucide](https://lucide.dev) (ISC license; see [LICENSE-lucide.txt](app/assets/icons/LICENSE-lucide.txt)).

Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in this project shall be dual-licensed as above, without any additional terms or conditions.
