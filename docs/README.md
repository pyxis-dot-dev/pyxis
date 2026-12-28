# Pyxis Documentation

An index of the guides and specifications in `docs/`, plus pointers to the top-level and pyxisOS documentation.

## Guides & specifications (`docs/`)

| Document | Audience | What it covers |
| :--- | :--- | :--- |
| [USER_GUIDE.md](USER_GUIDE.md) | Users | Everyday use of the desktop/mobile app and `pyxis` CLI: vaults, media viewers, archives, shortcuts, duplicate finder, maintenance, and troubleshooting |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Everyone | What Pyxis protects against, what it does not, and what stays visible |
| [FORMAT.md](FORMAT.md) | Developers & reviewers | Byte-level on-disk specification (`vault.pxh`, `vault.pxc`, pack vaults, `PXSF`/`PXCK`, `PXQU`, KDF labels), verified by `format_doc` tests |
| [METADATA-PRIVACY.md](METADATA-PRIVACY.md) | Everyone | How container storage hides file counts, sizes, and names, plus growth and compaction trade-offs |
| [ANDROID.md](ANDROID.md) | Developers & users | Android phone builds (sideload & Play Store), storage/offline guarantees, and emulator testing |
| [MOBILE-UI.md](MOBILE-UI.md) | Developers | Adaptive Flutter phone layout and navigation |
| [BIOMETRIC.md](BIOMETRIC.md) | Developers & users | Android quick unlock (`PXQU`), hardware Keystore binding, and password fallback rules |
| [ANDROID-TV.md](ANDROID-TV.md) | Developers | Read-only Android TV design: remote vaults (SFTP/WebDAV/S3), USB browsing, and D-pad UI |
| [RELEASING.md](RELEASING.md) | Maintainers | Short checklist for bumping versions, gating pyxisOS, tagging, and publishing releases |

## Elsewhere in the repository

| Document | What it covers |
| :--- | :--- |
| [../README.md](../README.md) | Project overview, downloads, and quick start |
| [../LAWS.md](../LAWS.md) | The Vault laws (Vault Laws 1–20) and the "plaintext never touches disk" review rule |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | Local checks, CI workflows, release process, and code rules |
| [../SECURITY.md](../SECURITY.md) | Private vulnerability reporting policy |
| [../ROADMAP.md](../ROADMAP.md) | Goals, architecture, current status, and planned work |
| [../IDEAS.md](../IDEAS.md) | Exploratory ideas that are not committed roadmap items |
| [../pyxisOS/README.md](../pyxisOS/README.md) | pyxisOS user guide, architecture, build & QEMU gate docs, OS laws, and remediation tracker |
