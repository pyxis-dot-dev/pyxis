<div align="center">

<img src="docs/logo.svg" alt="Pyxis logo: a teal and violet faceted gem with a starry keyhole" width="128" />

# Pyxis

**A private, encrypted home for your photos, videos, music, notes, and documents.**<br />
Open them, play them, and edit them right inside the vault. Pyxis never writes a decrypted copy to your disk unless you export one.

*Pronounced **PIK-sis** · Linux · Windows · Android · Android TV · command line · free and open source*

<p>
  <a href="https://github.com/pyxis-dot-dev/pyxis/releases/latest"><img src="https://img.shields.io/github/v/release/pyxis-dot-dev/pyxis?style=flat&color=8b5cf6&label=download" alt="Latest release" /></a>
  <a href="https://github.com/pyxis-dot-dev/pyxis/actions/workflows/ci.yml"><img src="https://github.com/pyxis-dot-dev/pyxis/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/pyxis-dot-dev/pyxis/actions/workflows/audit.yml"><img src="https://github.com/pyxis-dot-dev/pyxis/actions/workflows/audit.yml/badge.svg" alt="cargo audit" /></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-2dd4bf?style=flat" alt="License: MIT OR Apache-2.0" /></a>
</p>

<p>
  <a href="#download"><strong>Download</strong></a> &nbsp;·&nbsp;
  <a href="#what-pyxis-can-do">What it can do</a> &nbsp;·&nbsp;
  <a href="#get-started-in-a-minute">Get started</a> &nbsp;·&nbsp;
  <a href="docs/USER_GUIDE.md">User guide</a> &nbsp;·&nbsp;
  <a href="#how-pyxis-keeps-your-files-private">Privacy &amp; security</a> &nbsp;·&nbsp;
  <a href="#pyxisos-pyxis-on-a-usb-stick">pyxisOS</a> &nbsp;·&nbsp;
  <a href="#for-developers">Developers</a>
</p>

<img src="docs/screenshots/desktop-gallery.png" alt="Pyxis desktop app showing an unlocked vault: a folder sidebar on the left and a grid of photo thumbnails on the right" width="900" />

</div>

---

## Why Pyxis?

Most "encrypted folders" protect your files only until you open one. Then a decrypted copy goes to a temp folder, and it may stay there. Pyxis has its own viewers, players, and editor, so your files stay encrypted on disk even while you're using them.

- 🔒 **Everything is encrypted:** file contents, file and folder names, tags, and thumbnails. Someone who copies your vault can't tell what your files are called, how many there are, or how big each one is. (A vault made for a synced folder [shows a little more](docs/THREAT_MODEL.md#vaults-for-a-synced-folder-packs-and-roots).)
- 🖼️ **Use your files without exporting them:** browse photos, stream video and music, read PDFs, write Markdown notes, and open archives and disc images, all from inside the vault.
- 📁 **A vault is just a folder:** keep it on your computer, a USB stick, or an external drive. Back it up wherever you like, or let Syncthing, Dropbox, or Nextcloud keep it on all your devices.
- ✈️ **Fully offline:** no account, no cloud, no telemetry. The Android app doesn't even ask for internet permission. (The app for [Android TV](docs/USER_GUIDE.md#pyxis-on-an-android-tv) can open a vault on your own server. It's a separate app, and the only one with [network code](docs/THREAT_MODEL.md#android-tv-a-vault-on-a-server).)
- 🧰 **Grown-up tools included:** a keyfile as a second factor, a printable recovery key, damage checks and repair, duplicate search, merging, and a full command-line tool.

---

## What Pyxis can do

### 🖼️ Open your files right in the vault

| | Formats | What you can do |
| :--- | :--- | :--- |
| **Photos** | JPG, PNG, WebP, GIF, BMP, HEIC (Android 9 or later, or a computer with FFmpeg), AVIF (Android 12 or later) | Zoom, rotate, run a slideshow, and strip the EXIF and GPS data from JPG, PNG, and WebP files |
| **Video** | MP4, M4V, MKV, WebM, MOV, AVI, WMV, ASF, MPG, MPEG, M2V, VOB, VRO, MTS, M2TS, OGV | Play the folder as a playlist, pick audio and subtitle tracks, change the speed (0.25× to 3×), loop a part, step frame by frame, and choose the thumbnail |
| **Music** | MP3, FLAC, OGG, Opus, WAV, M4A, AAC, WMA | Keep listening in a mini-player while you browse, with a queue, shuffle, repeat, and speed |
| **PDF** | PDF, also with a password | Search the text, jump to a page, zoom, rotate, and invert the colors for reading in the dark. Scripts and links in the file do nothing. |
| **Notes and text** | Markdown, TXT, CSV, JSON, YAML, TOML, source code | Write and edit with a live Markdown preview, find & replace, and undo |
| **Archives** | ZIP, 7z, RAR, also with a password | Look inside, extract into the vault, and pack files into a new archive |
| **Disc images** | ISO | Browse the disc, play its videos, and watch a DVD title by title |

Any other file can be stored and exported, too. The user guide has [all formats and limits](docs/USER_GUIDE.md#3-what-opens-inside-the-vault).

<p>
  <img src="docs/screenshots/desktop-photo-viewer.jpg" alt="The photo viewer showing a landscape, with the file info panel and a Strip EXIF metadata button" width="49%" />
  <img src="docs/screenshots/desktop-markdown-editor.png" alt="The Markdown editor in split view: source on the left, rendered preview with headings, a numbered list, and a checklist on the right" width="49%" />
</p>
<p>
  <img src="docs/screenshots/desktop-pdf-reader.png" alt="The built-in PDF reader showing page 1 of a two-page document" width="49%" />
  <img src="docs/screenshots/desktop-light-theme.png" alt="The photo grid in the light theme with a violet accent color" width="49%" />
</p>

### 🔍 Find and organize

- **Find anything with `Ctrl+K`:** files, folders, tags, actions, and the text inside your notes.
- **Folders and tags:** rename, move, copy, and sort files, select many at once, and undo the last move or rename.
- **Bring files in:** pick files or whole folders, drag them onto the window, or share them from another Android app. Pyxis can delete the originals afterwards, but only once it has read the encrypted copy back and compared it.
- **Take files out:** export a single file or a whole folder tree. That's the only time a decrypted copy is written to disk.
- **Make it yours:** dark, light, or like your system, with six palettes, seven accent colors or your own, and settings for density, text size, and motion.

<img src="docs/screenshots/desktop-command-palette.png" alt="The Ctrl+K command palette searching the vault for 'fjord', with matches in a song, a video, a photo, and inside a note" width="100%" />

### 🔐 Protect it your way

- **It locks itself** when you've been idle for 15 minutes (you can change that), when you minimize the window if you like, and on Android whenever you leave the app. Unsaved text in a note is kept.
- **Second factor:** require a [keyfile](docs/USER_GUIDE.md#keyfile-second-factor-2fa) as well as the password, for example one on a USB stick.
- **Recovery key:** print a key that opens the vault if you forget the password or lose the keyfile.
- **Fingerprint or face unlock on Android**, which still asks for your password from time to time.
- **Change your password in about a second.** If someone may have both your old password and an old copy of the vault, replace the master key as well.
- **Hide which vaults you have:** give the start screen's list of vaults a password of its own.

### 🔄 Use it on several devices

- **Sync a vault** 🧪 with Syncthing, Dropbox, Nextcloud, and the like. In a [vault for a synced folder](docs/USER_GUIDE.md#vaults-for-a-synced-folder), a small change uploads about 1 MiB instead of much of the vault, and two devices can save at the same time. If both changed the same file, you get both versions.
- **Merge vaults:** take in the "conflicted copy" your sync app left behind, or a different vault. You see what will change before anything does.
- **Keep a vault on your own server** 🧪 and [open it from your Android phone](docs/USER_GUIDE.md#opening-a-vault-on-a-server-from-an-android-phone), which downloads only what you look at. Or [watch it on your TV](docs/USER_GUIDE.md#pyxis-on-an-android-tv).

### 🧰 Look after it

- **Check** a vault for damage, and **recover** everything that's still intact into a new one.
- **Repair damage** 🧪 by itself: with repair data next to the vault (about 7% of its size), Pyxis restores parts that the disk damaged or lost.
- **Find duplicates** by content and delete the extra copies.
- **Manage space:** a vault grows in steps as you add files, and gives space back when you compact it.
- **Copy a vault into a new one** when you want a new master key, or the other kind of vault.
- **Encrypt a single file** without any vault, from the command line.

### 📱 What works where

| | Linux and Windows | Android phone 🧪 | Android TV 🧪 | pyxisOS | Command line |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Create, open, and change vaults | ✅ | ✅ | view only | ✅ | ✅ |
| Photos, video, and music | ✅ | ✅ | ✅ | ✅ | – |
| Notes, PDFs, archives, disc images | ✅ | ✅ | – | ✅ | – |
| Export files | ✅ | ✅ | – | – | ✅ |
| Check, recover, merge, compact | ✅ | ✅ | – | ✅ | ✅ |
| Vaults for a synced folder 🧪 | ✅ | ✅ | ✅ | – | ✅ |
| Vault on your own server 🧪 | if you mount it as a folder | through another app | SFTP, WebDAV, S3 | – | if you mount it as a folder |
| Fingerprint or face unlock | – | ✅ | – | – | – |

🧪 = experimental. Keep a backup.

<p align="center">
  <img src="docs/screenshots/mobile-gallery.png" alt="Pyxis on a phone-sized screen showing a two-column photo grid" width="32%" />
  &nbsp;
  <img src="docs/screenshots/mobile-note.png" alt="Pyxis on a phone-sized screen showing a rendered Markdown note" width="32%" />
</p>

<sub>Screenshots use a demo vault with generated sample content.</sub>

---

## Download

Get the latest version from the **[Releases page](https://github.com/pyxis-dot-dev/pyxis/releases/latest)**.

| Your device | What to do |
| :--- | :--- |
| 🐧 **Linux** (x86-64) | Download the `.AppImage`, run `chmod +x pyxis-*.AppImage`, and start it. It needs glibc 2.39 or newer, such as Ubuntu 24.04, Debian 13, or Arch. (0.3.0 needs glibc 2.43: Ubuntu 26.04 or Arch.) |
| 🪟 **Windows** (x86-64) | Download the `.zip`, extract the **whole** folder, and run `pyxis.exe`. The build isn't code-signed, so SmartScreen may ask you to confirm. If 0.3.0 says that `MSVCP140.dll` or `VCRUNTIME140.dll` is missing, install Microsoft's [Visual C++ Redistributable (x64)](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist). |
| 🤖 **Android phone** (7.0 or later, arm64) | Install the APK that ends in `-android.apk`. For automatic updates, add `https://github.com/pyxis-dot-dev/pyxis` to [Obtainium](https://github.com/ImranR98/Obtainium) and set its filter for APKs to `android\.apk$`, so that it doesn't pick the TV app. |
| 📺 **Android TV** (7.0 or later) | Install the APK that ends in `-androidtv.apk` on the TV. [How to use it](docs/USER_GUIDE.md#pyxis-on-an-android-tv) |
| ⌨️ **Command line** | Not in the releases. Build it with `cargo install --path crates/pyxis-cli` ([For developers](#for-developers)). |
| 💾 **pyxisOS** | Not in the releases. [Build the image yourself](pyxisOS/BUILDING.md). |

There is no version for macOS or iOS.

**How far along is it?** The Linux app and the command line are tested. The Windows app is built and tested automatically, but hasn't been tried on real hardware yet. The Android apps are experimental (the TV app has hardly run on real TVs), and so are vaults for a synced folder. Bug reports are very welcome.

**New in 0.4.0** (older versions don't have it): the list of your vaults on the start screen and its password, changing a vault on a server from the phone, WMV and ASF video, vaults for many small files, PDFs over 64 MiB on phones, and keeping unsaved notes when the vault locks.

<details>
<summary><strong>Verify your download (recommended)</strong></summary>

Each release includes a `SHA256SUMS.txt`. Put it next to the file you downloaded and run:

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt
```

On Windows, run `Get-FileHash pyxis-*.zip` in PowerShell and compare the result with the line in `SHA256SUMS.txt` (upper or lower case doesn't matter).

</details>

---

## Get started in a minute

1. **Create a vault.** Open Pyxis and click **New vault…**. Pick a folder and a strong password (at least 8 characters, and a long passphrase is better). The defaults are fine for almost everyone. If a sync app will keep the vault on several devices, tick **For a synced folder**.
2. **Add your files.** Click **+** to import files or whole folders, or drag them onto the window.
3. **Enjoy them.** Click a photo, video, song, PDF, or note to open it right in the vault. Press `Ctrl+K` to jump to anything.
4. **Lock it** with the 🔒 button when you're done. Pyxis also locks on its own after you've been idle for a while.

> [!IMPORTANT]
> **There is no "forgot password" button.** If you lose your password, nobody can open the vault, including us. Set up an optional **printable recovery key** under *Settings & Security*, and **keep a backup of your vault folder**.

The **[User Guide](docs/USER_GUIDE.md)** explains everything else, from keyboard shortcuts to syncing and troubleshooting.

---

## How Pyxis keeps your files private

**In plain words:** Pyxis creates a random 256-bit key that encrypts everything in your vault. Your password only unlocks that key. While a vault is open, decrypted data stays in memory, and Pyxis writes plaintext to disk only when you explicitly export a file.

<details>
<summary><strong>The technical details</strong></summary>

- **Encryption:** XChaCha20-Poly1305 (default) or AES-256-GCM. You choose the cipher when you create the vault, and every page is authenticated, so tampering is detected.
- **Password hardening:** Argon2id with `Low`, `Balanced` (default), `High`, and `Paranoid` presets, and an estimate of how long each takes on your device.
- **Optional extras:** a keyfile as a second factor, and an opt-in 256-bit printable recovery key.
- **Hiding sizes:** the container `vault.pxc` reserves fixed-size space and fills unused pages with real dummy ciphertext, so its size shows reserved capacity, not how much you've stored. A vault for a synced folder is many write-once files instead. Padding hides how full it is, but the folder shows when you saved and about how much.
- **Keys in memory:** the master key is memory-locked (`mlock`/`VirtualLock`) and wiped when it's no longer needed. Copied secrets clear from the clipboard after 30 seconds.
- **Password vs. master key:** `passwd` changes your password instantly by re-wrapping the master key. If an old password *and* an old copy of `vault.pxh` may have leaked, run `rekey`, which re-encrypts everything under a new master key.
- **20 security laws:** the core rules (for example, "plaintext never touches disk") are written down in [LAWS.md](LAWS.md), and property tests enforce them in CI.

</details>

> [!NOTE]
> Pyxis is a solo open-source hobby project, provided as-is with no warranty. It's built on standard, well-reviewed RustCrypto primitives, but **the app and its container format have not had an independent security audit**. Some things are out of its reach: malware running as your user, data that reaches swap while a vault is unlocked, and copies left behind by "secure delete" on SSDs or synced folders. The [threat model](docs/THREAT_MODEL.md) explains exactly what Pyxis does and doesn't protect against.

---

## pyxisOS: Pyxis on a USB stick

Need to open your vault on a computer you don't fully trust? **pyxisOS** is a tiny, air-gapped operating system that boots from a USB stick and runs entirely from RAM. It shows the Pyxis unlock screen, and then nothing else. It never writes to the computer's own disks, it has no network at all, and it has a panic hotkey that kills the app, wipes its memory, and returns to the unlock screen.

You work with your files there as in the desktop app, but nothing can be exported. It needs a 64-bit PC with UEFI and 4 GB of RAM, opens ordinary vaults on USB sticks, and can't open vaults for a synced folder yet. There's no ready-made image: you build and sign your own.

👉 Read more in **[pyxisOS/README.md](pyxisOS/README.md)** and the **[pyxisOS User Guide](pyxisOS/USER_GUIDE.md)**.

---

## For developers

<details>
<summary><strong>Build from source</strong></summary>

**You'll need:**

- **Rust** stable (2024 edition). Get it from <https://rustup.rs>.
- **Flutter SDK** stable with **Dart 3.14.2+**. See <https://docs.flutter.dev/get-started/install>. The command-line tool doesn't need it.
- *Optional:* `ffmpeg` on your `PATH` for video thumbnails on desktop. Playback uses `libmpv` and doesn't need `ffmpeg`, and you can always capture a thumbnail from inside the player.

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

# Local checks: fmt, clippy, Rust tests + the 21 laws, Flutter analyze & test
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

Run `pyxis --help` or `pyxis <command> --help` for every option, or see the [command list](docs/USER_GUIDE.md#13-the-command-line). In scripts, `--password-stdin` reads passwords from standard input, one per line.

```bash
# Create a vault and look at its public settings
pyxis create my-vault                             # XChaCha20-Poly1305, Balanced Argon2id, 64 MiB reserved
pyxis create strong-vault --algorithm aes256gcm --strength high --pages 128
pyxis info my-vault                               # algorithm, Argon2 settings, capacity (no password)

# Add, list, extract, and export files
pyxis add my-vault photo.jpg notes/               # files and whole folders
pyxis add my-vault clip.mp4 --into "Trip 2024"    # into a vault folder
pyxis add my-vault big.mkv --auto-grow            # grow reserved capacity if needed
pyxis add my-vault scan.pdf --wipe-originals      # best-effort wipe after a verified import
pyxis list my-vault                               # ids, sizes, and names
pyxis extract my-vault <id> photo-copy.jpg        # one file by id
pyxis export my-vault "Trip 2024" ~/Desktop       # file or folder by vault name

# Organize inside the vault (vault names, never disk paths)
pyxis mkdir my-vault Backup
pyxis mv my-vault photo.jpg "Trip 2024/"
pyxis cp my-vault "Trip 2024" Backup/ --on-conflict keep-both
pyxis rm my-vault Backup -r                       # -r for folders; there is no undo

# Encrypted tags
pyxis tag add my-vault Beach "Trip 2024/photo.jpg"
pyxis tag list my-vault
pyxis list my-vault --tag beach

# Keyfile 2FA and the printable recovery key
pyxis keyfile generate usb.key
pyxis create locked-vault --keyfile usb.key
pyxis list locked-vault --keyfile usb.key
pyxis recovery create my-vault
pyxis recovery unlock my-vault                    # emergency unlock and password reset

# Passwords, keys, capacity, and integrity
pyxis passwd my-vault --strength paranoid         # instant: re-wraps the master key only
pyxis rekey my-vault                              # new master key; re-encrypts every page
pyxis grow my-vault --by 128MiB
pyxis compact my-vault
pyxis check my-vault
pyxis protect my-vault                            # keep repair data, and repair damage with it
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
Flutter UI (desktop, Android, Android TV, pyxisOS)
        │  FFI bytes & DTOs
        ▼
pyxis-ffi (flutter_rust_bridge v2 · libmpv pyxis:// · Android JNI)
        │  In-memory streams & Rust API
        ▼
pyxis-service (Sessions · PDF · Text · EXIF · Archives · Discs · Dedup · Merge · Server vaults)
        │  Authenticated page I/O
        ▼
pyxis-core (XChaCha20-Poly1305 / AES-256-GCM · Argon2id · container pages)
        │  Atomic writes & locks
        ▼
vault.pxh + vault.pxc, or vault.pxh + packs/ + roots/ for a synced folder
```

| Path | What's inside |
| :--- | :--- |
| `crates/pyxis-mlock` | A tiny OS memory-locking helper, so `pyxis-core` can stay 100% `unsafe`-free |
| `crates/pyxis-core` | Cryptography, the container format, merging, single-file encryption (`PXSF`), quick-unlock blob (`PXQU`), and most of the property-test laws |
| `crates/pyxis-disc` | The reader for disc images (ISO 9660, Joliet, Rock Ridge) and DVD title tables |
| `crates/pyxis-service` | The UI-agnostic app layer: sessions, import/export, thumbnails, EXIF scrubber, text & search, PDF engine (`hayro`), archives, the duplicate finder, and vaults on a server |
| `crates/pyxis-cli` | The `pyxis` command-line tool |
| `crates/pyxis-ffi` | The `flutter_rust_bridge` adapter, in-memory `libmpv` streaming, and Android JNI |
| `app/` | The Flutter app for desktop, Android, Android TV (`app/lib/tv/`), and the pyxisOS kiosk |
| `pyxis-sysd/`, `systemd/`, `mkosi/` | The pyxisOS system daemon, units, and image definitions |

</details>

---

## Documentation

| | |
| :--- | :--- |
| 📘 [User Guide](docs/USER_GUIDE.md) | Everyday use on desktop, Android, Android TV, and the command line, plus formats, shortcuts, syncing, and troubleshooting |
| 🛡️ [Threat Model](docs/THREAT_MODEL.md) | What Pyxis protects, what it doesn't, and what stays visible |
| ⚖️ [Security Laws](LAWS.md) | The 20 rules Pyxis must never break, and the tests that enforce them |
| 🔏 [Metadata Privacy](docs/METADATA-PRIVACY.md) | How the container hides file counts and sizes, and the trade-offs |
| 📐 [Format Spec](docs/FORMAT.md) | The byte-level on-disk format (`vault.pxh`, `vault.pxc`, packs and roots, `PXSF`, `PXQU`), checked by tests |
| 🤖 [Android](docs/ANDROID.md) · [Android TV](docs/ANDROID-TV.md) · [Mobile UI](docs/MOBILE-UI.md) · [Biometric unlock](docs/BIOMETRIC.md) | Android builds, the TV app's design, the phone layout, and how biometric unlock works |
| 💾 [pyxisOS docs](pyxisOS/README.md) | [User guide](pyxisOS/USER_GUIDE.md), [architecture](pyxisOS/ARCHITECTURE.md), [building](pyxisOS/BUILDING.md), [threat model](pyxisOS/THREAT_MODEL.md), [laws](pyxisOS/laws.md), [remediation](pyxisOS/REMEDIATION.md) |
| 🗺️ [Roadmap](ROADMAP.md) · [Ideas](IDEAS.md) | What has shipped, what's planned, known limits, benchmarks, and what's still just an idea |
| 🤝 [Contributing](CONTRIBUTING.md) · [Releasing](docs/RELEASING.md) | Local checks, CI, release builds, and code rules |
| 🚨 [Security Policy](SECURITY.md) | How to report a vulnerability privately |

---

## Contributing

Bug reports, ideas, and pull requests are welcome. Testing on **Windows**, **Android**, and **Android TV** is especially helpful right now. Before you open a PR, please read [CONTRIBUTING.md](CONTRIBUTING.md) and run `./test.sh --quick`. To report a security issue, follow [SECURITY.md](SECURITY.md) rather than opening a public issue.

## License

Dual-licensed under either the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT License](LICENSE-MIT), at your option. Copyright 2026 pyxis-dev.

Line icons in `app/assets/icons/` are from [Lucide](https://lucide.dev) (ISC license; see [LICENSE-lucide.txt](app/assets/icons/LICENSE-lucide.txt)).

Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in this project shall be dual-licensed as above, without any additional terms or conditions.
