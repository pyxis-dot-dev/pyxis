<div align="center">

<img src="docs/logo.svg" alt="Pyxis logo: a teal and violet faceted gem with a starry keyhole" width="144" />

# Pyxis

**An encrypted, zero-plaintext-on-disk local media & document vault**  
*Pronounced **PIK-sis** · Rust core + Flutter desktop & Android app + CLI*

<p>
  <a href="https://github.com/pyxis-dot-dev/pyxis/actions/workflows/ci.yml"><img src="https://github.com/pyxis-dot-dev/pyxis/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/pyxis-dot-dev/pyxis/actions/workflows/audit.yml"><img src="https://github.com/pyxis-dot-dev/pyxis/actions/workflows/audit.yml/badge.svg" alt="cargo audit" /></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-8b5cf6?style=flat" alt="License: MIT OR Apache-2.0" /></a>
  <a href="#getting-and-building-pyxis"><img src="https://img.shields.io/badge/rust-2024%20edition-2dd4bf?style=flat&logo=rust&logoColor=white" alt="Rust 2024 edition" /></a>
  <a href="#getting-and-building-pyxis"><img src="https://img.shields.io/badge/flutter-Dart%203.14%2B-38bdf8?style=flat&logo=flutter&logoColor=white" alt="Flutter / Dart 3.14+" /></a>
  <a href="LAWS.md"><img src="https://img.shields.io/badge/security%20laws-15%20proptest%20invariants-0d9488?style=flat" alt="15 Security Laws" /></a>
</p>

<p>
  <a href="#highlights">Highlights</a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#platform-support">Platforms</a> &nbsp;·&nbsp;
  <a href="#getting-and-building-pyxis">Build &amp; Run</a> &nbsp;·&nbsp;
  <a href="#cli-quick-start">CLI</a> &nbsp;·&nbsp;
  <a href="#security-model">Security</a> &nbsp;·&nbsp;
  <a href="#documentation">Docs</a>
</p>

</div>

---

**Pyxis** keeps your photos, videos, audio, PDFs, text/Markdown notes, archives, and arbitrary files inside an **authenticated container vault**: a portable folder holding a tiny header (`vault.pxh`) and a fixed-capacity encrypted container (`vault.pxc`). File contents, names, folder trees, tags, and previews are all encrypted under a random 256-bit master key wrapped by your password—so a directory listing reveals only reserved capacity, never file count or individual sizes.

View photos (with on-demand EXIF/GPS scrubbing), stream video & audio (`libmpv`), edit & full-text-search Markdown notes, read and search PDFs (`hayro`), find encrypted duplicates, and compress or extract `.zip`/`.7z`/`.rar` archives **entirely in memory** without ever writing decrypted plaintext to disk unless you explicitly export.

> [!WARNING]
> **Solo hobby project — pre-release, provided as-is, not independently audited.** Pyxis is a solo hobby project provided as-is with **no warranty and no support guarantees**. It composes well-known RustCrypto primitives (`XChaCha20-Poly1305`, `AES-256-GCM`, `Argon2id`, `HKDF-SHA256`, `HMAC-SHA256`), but its own format and application design have had **no independent security review**. Do not rely on it for data you cannot afford to lose or expose, and **always keep backups**: a forgotten password or unrecoverable container damage means the data cannot be recovered.

---

## Highlights

| Pillar | What Pyxis Does |
| :--- | :--- |
| **Authenticated Container Vault** | Per-vault **XChaCha20-Poly1305** (default) or **AES-256-GCM** with **Argon2id** key wrapping (`Low`, `Balanced`, `High`, `Paranoid` presets + live hardware timing), optional **Keyfile 2FA**, and strictly opt-in **256-bit Printable Recovery Key** (Header v3 Slot `2`). Fixed-size authenticated pages in `vault.pxc` padded with real dummy ciphertext; master key OS memory-locked (`mlock`/`VirtualLock`) and wiped on drop via `zeroize`; 30 s auto-clearing clipboard. |
| **Zero-Disk-Plaintext Media & Notes** | In-memory **image viewer** (zoom, pan, rotate, slideshow, pure-Rust **EXIF/GPS scrubber**), direct in-memory **`libmpv` video & audio streaming** (`pyxis://` with docked **audio mini-player**, queue/shuffle/repeat/speed, and `.avi` RIFF pre-validation), pure-Rust **`hayro` PDF reader** (up to **512 MiB** desktop / 64 MiB Android, Page-1 thumbnails, dark invert, text search), and an offline **Text & Markdown editor** with live preview and full-text note search. |
| **Pure-Rust In-Vault Archives** | Inspect, create, and extract password-protected **`.7z`** (LZMA2 + AES-256, encrypted headers), **`.zip`** (WinZip AES-256), and **`.rar`** (RAR5 AES-256, encrypted headers) right inside the vault. Large payloads spill to ephemeral **XChaCha20-Poly1305** encrypted scratch pages (`0o600`), with Zip-Slip, symlink, and bomb defenses. |
| **Vault Maintenance & Privacy** | Instant header-only password change (`passwd`), crash-safe master-key rotation (`rekey`), bucketed capacity expansion (`grow` / auto-grow), space reclamation (`compact`), full-container verification (`check`), salvage of authentic entries (`recover`), and an **encrypted duplicate finder** (streaming ephemeral-keyed HMAC-SHA256). |
| **Desktop, Android & CLI** | Adaptive **Flutter** UI (**Dark / Light / System** themes, curated dark & light palettes, 7 WCAG AAA accents + custom hex, density/text-size/reduced-motion, `Ctrl+K` Command Palette, desktop right-click menus, Hero transitions, mobile bottom sheets & double-back-to-exit), experimental **Android** (SAF folder import, share sheet, Save to device, Android 9+ Keystore biometric quick unlock, `FLAG_SECURE`, zero `INTERNET` permission), plus the full **`pyxis` CLI** and standalone `PXSF` single-file encryption. |

---

## Architecture

Pyxis isolates all cryptography, storage, and parsing inside pure Rust (`unsafe_code = "forbid"` in `pyxis-core`, `pyxis-cli`, and `pyxis-service`). Master keys and file keys never cross the FFI boundary into Dart.

```mermaid
flowchart LR
    UI["Flutter UI<br/>(Desktop & Android)"]
    FFI["pyxis-ffi<br/>(FRB v2 · libmpv pyxis:// · Android JNI)"]
    SVC["pyxis-service<br/>(Sessions · PDF · Text · EXIF · Archives · Dedup)"]
    CORE["pyxis-core<br/>(XChaCha20 / AES-GCM · Argon2id · vault.pxc)"]
    DISK[("vault.pxh + vault.pxc<br/>Encrypted Pages")]

    UI <-->|FFI bytes & DTOs| FFI
    FFI <-->|In-memory streams & Rust API| SVC
    SVC <-->|Authenticated page I/O| CORE
    CORE <-->|Atomic writes & locks| DISK
```

<details>
<summary><strong>Project layout (5 Rust crates + Flutter app)</strong></summary>

- `crates/pyxis-mlock` — Tiny internal OS memory-locking helper (`mlock` on Unix, `VirtualLock` on Windows, zeroize-before-unlock on Drop) keeping `pyxis-core` 100% `unsafe`-free.
- `crates/pyxis-core` — Cryptography, container format (`vault.pxh` v3 with Keyfile 2FA & Slot `2` Recovery Key / `vault.pxc`), single-file streaming (`PXSF`), quick-unlock blob (`PXQU`), best-effort wipe, encrypted tags, error codes, and property-test Laws 1–13 & 15 (`unsafe_code = "forbid"`).
- `crates/pyxis-cli` — The `pyxis` command-line tool (`unsafe_code = "forbid"`).
- `crates/pyxis-service` — UI-agnostic application service layer: sessions, import/export/wipe, media & thumbnail cache, pure-Rust EXIF/GPS scrubber (`exif.rs`), in-vault UTF-8 text/Markdown & full-text search (`text.rs`), pure-Rust `hayro` PDF engine, pure-Rust `.zip`/`.7z`/`.rar` archive manager + encrypted `ArchiveScratch`, `.avi` RIFF pre-validator, encrypted duplicate finder, desktop `ffmpeg` thumbnail loopback server, quick-unlock policy/state, and Laws 11 & 14 (`unsafe_code = "forbid"`).
- `crates/pyxis-ffi` — Narrow `flutter_rust_bridge` v2 adapter, direct in-memory `libmpv` `mpv_stream_cb_add_ro` C-ABI callbacks (`pyxis://` video & audio), and direct Rust ↔ Kotlin JNI for Android Keystore and SAF file descriptors.
- `app/` — Cross-platform Flutter UI (`lib/`, `test/`, `assets/`) and directly owned native `linux/`, `windows/`, `macos/`, and `android/` projects.

</details>

---

## Platform Support

| Target | Status | Notes |
| :--- | :--- | :--- |
| **Linux (desktop)** | Tested | Native Flutter Linux bundle + `pyxis-ffi`; video & audio stream in-memory via `media_kit` (`libmpv` + `mpv_stream_cb_add_ro`) |
| **Windows (desktop)** | CI-built, runtime untested | Rust & Flutter release bundle compiled in CI; desktop runtime, video, and wipe paths not yet verified on hardware |
| **macOS (desktop)** | Buildable locally, runtime untested | Flutter macOS runner & Rust crates build locally; macOS CI jobs are currently paused to conserve private-repo Actions minutes |
| **Android** | Experimental | Adaptive Flutter UI, Storage Access Framework, share sheet, Save to device, optional Android 9+ biometric quick unlock, `FLAG_SECURE`, zero `INTERNET` permission |
| **CLI (`pyxis`)** | Tested | Tested in CI on Linux and Windows (buildable on macOS); full vault and standalone single-file operations |

---

## Getting and Building Pyxis

### Download a Release

Prebuilt binaries are published on the [GitHub Releases](https://github.com/pyxis-dot-dev/pyxis/releases) page along with a combined `SHA256SUMS.txt`.

- **Linux (`x86_64` AppImage):** Download `pyxis-v0.1.0-linux-x86_64.AppImage`, make it executable, and run it:
  ```bash
  chmod +x pyxis-v0.1.0-linux-x86_64.AppImage
  ./pyxis-v0.1.0-linux-x86_64.AppImage
  ```
- **Windows (`x86_64`):** Download `pyxis-v0.1.0-windows-x86_64.zip`, extract the full folder (keeping `pyxis.exe`, the `.dll` files, and `data/` together), and launch `pyxis.exe` (or run `pyxis-v0.1.0-windows-x86_64-setup.exe` if an installer is attached). Desktop builds are unsigned, so Windows SmartScreen may prompt before first launch.
- **Android (`arm64-v8a` APK):** Download and install `pyxis-v0.1.0-android.apk` directly, or track updates automatically with [Obtainium](https://github.com/ImranR98/Obtainium) by adding `https://github.com/pyxis-dot-dev/pyxis`.
- **Verify checksums:** Download `SHA256SUMS.txt` alongside your release file and run:
  ```bash
  sha256sum -c --ignore-missing SHA256SUMS.txt
  ```

### Build from Source

#### Prerequisites

- **Rust** stable (2024 edition; see <https://rustup.rs>)
- **Flutter SDK** stable with **Dart 3.14.2+** (see <https://docs.flutter.dev/get-started/install>)
- **Optional (desktop video thumbnails):** `ffmpeg` (and optionally `ffprobe`) on `PATH`. Playback uses `libmpv` and does not need `ffmpeg`; you can also capture any video frame as a thumbnail directly inside the player.

<details>
<summary><strong>Linux system packages (Debian/Ubuntu &amp; Arch Linux)</strong></summary>

**Debian / Ubuntu:**
```bash
sudo apt-get install -y clang cmake ninja-build pkg-config libgtk-3-dev liblzma-dev libmpv-dev mpv
```

**Arch Linux:**
```bash
sudo pacman -S --needed clang cmake ninja pkgconf gtk3 xz mpv
```

</details>

<details>
<summary><strong>Android build prerequisites</strong></summary>

Requires Android SDK (`compileSdk 36`, `targetSdk 35`, `minSdk 24`), NDK `28.2.13676358`, `cargo-ndk`, and the `aarch64-linux-android` Rust target. See [docs/ANDROID.md](docs/ANDROID.md) for full sideload and Play Store build steps.

</details>

#### Build, Run, and Test

```bash
# Install the CLI tool (`pyxis`)
cargo install --path crates/pyxis-cli

# Build the Rust workspace & run all local checks (fmt, clippy, Rust tests + 15 laws, Flutter analyze & test)
cargo build --workspace
./test.sh --quick                 # Rust + Flutter checks (skips Android cross-check)
./test.sh                         # Full suite including Android Rust FFI check

# Run or bundle the Flutter desktop app
cargo build --release -p pyxis-ffi
cd app
flutter run -d linux              # or -d windows / -d macos
flutter build linux --release     # native bundle in app/build/linux/x64/release/bundle/
```

---

## CLI Quick Start

Run `pyxis --help` or `pyxis <command> --help` for full options. For scripts, `--password-stdin` reads passwords from standard input (one per line). New passwords must be at least 8 characters.

<details>
<summary><strong>Common CLI workflows (create, add, organize, tag, maintain, single-file)</strong></summary>

```bash
# Create a vault (cipher is fixed at creation) and inspect public metadata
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

# Organize inside the vault (paths are vault-internal, never disk paths)
pyxis mkdir my-vault Trip
pyxis mv my-vault photo.jpg Trip/
pyxis mv my-vault Trip "Trip 2024"
pyxis cp my-vault "Trip 2024" Backup/ --on-conflict keep-both
pyxis rm my-vault Backup -r                       # -r required for folders; no undo

# Encrypted tags (stored inside the container index)
pyxis tag add my-vault Beach "Trip 2024"
pyxis tag remove my-vault Beach "Trip 2024/photo.jpg"
pyxis tag list my-vault
pyxis tag rename my-vault Beach Sea
pyxis tag delete my-vault Sea
pyxis list my-vault --tag sea

# Keyfile 2FA & optional Printable Recovery Key
pyxis keyfile generate usb.key                    # 64 random bytes (mode 0600 on Unix)
pyxis create my-vault --keyfile usb.key           # require both password + keyfile
pyxis --keyfile usb.key list my-vault
pyxis recovery create my-vault                    # opt-in 256-bit Crockford Base32 recovery key
pyxis recovery unlock my-vault                    # emergency unlock & password reset
pyxis recovery remove my-vault

# Passwords, master key rotation, capacity, and integrity
pyxis passwd my-vault --strength paranoid         # fast header-only re-wrap + new Argon2 strength
pyxis rekey my-vault                              # new master key, crash-safely re-encrypts all pages
pyxis grow my-vault --by 128MiB                   # reserve more capacity in bucket steps
pyxis compact my-vault                            # pack live pages forward and shrink container
pyxis check my-vault                              # authenticate header, superblocks, index, and pages
pyxis recover my-vault my-vault-clean             # copy authentic entries into a new container

# Standalone single files (no vault)
pyxis encrypt in.jpg out.pxsf                     # --algorithm aes256gcm also supported
pyxis decrypt out.pxsf in-copy.jpg
```

</details>

---

## Security Model

- **Password vs. master key:** Files are encrypted under a random 32-byte master key wrapped by your Argon2id KEK inside `vault.pxh`. Changing your password (`passwd`) only re-wraps those 32 bytes; if an old password and old `vault.pxh` may have leaked, run `rekey` to replace the master key and re-encrypt every page.
- **15 enforced property-test laws:** Every cryptographic, container, path-confinement, quick-unlock, compaction, parser, encrypted-scratch, recovery-key, and keyfile-2FA invariant is continuously checked by `proptest` suites in `pyxis-core` and `pyxis-service` (see [LAWS.md](LAWS.md)).
- **Best-effort wipe limits:** Deleting originals (`--wipe-originals` or Settings) only touches an original after its vault copy is flushed, decrypted, and verified by length and SHA-256. Symlinks, special files, multi-hard-link files, and files modified mid-import are never wiped. On SSDs, CoW/journaling filesystems, snapshots, and cloud-synced folders, copies can still survive—use full-disk encryption for strong erasure.
- **Known limitations:** No independent audit; reserved container size (`vault.pxc`), timestamps, algorithm id, and Argon2 parameters (`vault.pxh`) are visible without the password; no whole-container rollback protection; unlocked keys and decoded Flutter/GPU/`libmpv` buffers live in RAM and may reach swap; local malware running as your user is out of scope. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [ROADMAP.md](ROADMAP.md) §6 for the full, candid analysis.

---

## Documentation

| Document | What It Covers |
| :--- | :--- |
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | Desktop, mobile & CLI workflows, supported formats, PDF & archive tools, shortcuts, troubleshooting |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Assets, offline & runtime defenses, metadata visibility, out-of-scope threats |
| [docs/FORMAT.md](docs/FORMAT.md) | Byte-level on-disk specification (`vault.pxh` v3, `vault.pxc`, `PXSF`, `PXQU`) — test-checked |
| [docs/METADATA-PRIVACY.md](docs/METADATA-PRIVACY.md) | Container storage architecture, allocation/growth buckets, and privacy tradeoffs |
| [docs/ANDROID.md](docs/ANDROID.md) | Android rules, sideload vs. Play Store flavors, SDK setup, and APK build instructions |
| [docs/MOBILE-UI.md](docs/MOBILE-UI.md) | Adaptive Flutter phone layout, gestures, navigation, and media caching |
| [docs/BIOMETRIC.md](docs/BIOMETRIC.md) | Android 9+ Keystore quick-unlock design, JNI isolation, and policy expiry rules |
| [LAWS.md](LAWS.md) | The **15 security laws** Pyxis must never break, and the `proptest` suites that enforce them |
| [SECURITY.md](SECURITY.md) | Private vulnerability reporting policy, scope, and documented non-vulnerabilities |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Local checks (`./test.sh`), GitHub Actions CI, manual release builds, and code/format rules |
| [ROADMAP.md](ROADMAP.md) | Architecture, shipped vs. planned status, benchmarks, known limitations, and backlog |
| [IDEAS.md](IDEAS.md) | Exploratory ideas for Pyxis and pyxisOS that are not planned work |

### pyxisOS

pyxisOS is a small, air-gapped operating system that boots from a USB stick, runs entirely from RAM, and opens Pyxis vaults without touching the PC's own disks or network.

| Document | What It Covers |
| :--- | :--- |
| [pyxisOS/README.md](pyxisOS/README.md) | What pyxisOS is, what it protects against, requirements, status |
| [pyxisOS/USER_GUIDE.md](pyxisOS/USER_GUIDE.md) | Making the stick, first start and key enrollment, opening vaults, the phrase, panic lock, import, recovery, troubleshooting |
| [pyxisOS/ARCHITECTURE.md](pyxisOS/ARCHITECTURE.md) | Boot chain, `toram`, image layout, services, `pyxis-sysd` and its IPC protocol, USB and mount policy |
| [pyxisOS/BUILDING.md](pyxisOS/BUILDING.md) | Signing keys, building the image, writing a stick, checks and the QEMU gate |
| [pyxisOS/THREAT_MODEL.md](pyxisOS/THREAT_MODEL.md) | What pyxisOS protects, what it does not, residual risks |
| [pyxisOS/laws.md](pyxisOS/laws.md) | The OS laws (`LAW-NN.M`) every pyxisOS change must keep |
| [pyxisOS/REMEDIATION.md](pyxisOS/REMEDIATION.md) | Security findings, fixes and the on-image check for each |

---

## License

Dual-licensed under either [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option. Copyright 2026 pyxis-dev.

Line icons in `app/assets/icons/` are from [Lucide](https://lucide.dev) (ISC license; see [LICENSE-lucide.txt](app/assets/icons/LICENSE-lucide.txt)).

Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in this project shall be dual-licensed as above, without any additional terms or conditions.
