# Pyxis for Android TV: how it works

**Status:** in the releases since 0.3.0, as an experimental app. This page is for developers and explains how the
TV app is built, and why. To use the app, read the [user guide](USER_GUIDE.md#pyxis-on-an-android-tv). For what an
attacker can and can't do, the [threat model](THREAT_MODEL.md#android-tv-a-vault-on-a-server) is the reference.

The TV app (`dev.pyxis.tv`) shows the photos, videos, and music of a vault on a TV and never changes the vault. It
opens vaults from:

1. **a server**, directly over **SFTP**, **WebDAV (HTTPS)**, or **S3-compatible storage** (AWS S3, Cloudflare R2,
   Backblaze B2, MinIO, and others). Only vaults for a synced folder;
2. **a USB drive** on the TV. Both kinds of vaults.

It is a separate app, so that the phone app and pyxisOS stay free of network code.

## Contents

- [1. What it does, and what it leaves out](#1-what-it-does-and-what-it-leaves-out)
- [2. A separate app, and why](#2-a-separate-app-and-why)
- [3. What it shares with the phone app](#3-what-it-shares-with-the-phone-app)
- [4. The network code](#4-the-network-code)
- [5. Reading fast enough for video](#5-reading-fast-enough-for-video)
- [6. USB drives](#6-usb-drives)
- [7. Security: what is special about a TV](#7-security-what-is-special-about-a-tv)
- [8. The screens and the remote control](#8-the-screens-and-the-remote-control)
- [9. What is tested, and what is not yet](#9-what-is-tested-and-what-is-not-yet)

---

## 1. What it does, and what it leaves out

- **Browse** by folder or tag, sort, and search for file names.
- **Look at photos** and slideshows, **play videos and music**. PDFs, notes, archives, and disc images don't open on a
  TV.
- **Nothing is ever written** to the server or the USB drive: no import, rename, tags, merge, or clean-up, and no
  previews that are saved there. There is no export either.
- **From a server, only vaults for a synced folder.** Their packs never change once they are written. So what was
  downloaded can be kept without asking the server whether it is still current, and what the TV sees stays consistent
  while other devices save.
- **Not planned for now:** Google Drive, Dropbox, OneDrive, and SMB, and unlocking the TV from a phone.

---

## 2. A separate app, and why

The phone app promises to have no `INTERNET` permission, and CI checks that. So the TV app is a Gradle product flavor
with an `applicationId`, a manifest, and Cargo features of its own.

On a phone, Pyxis reaches a server through another app and Android's folder picker. That doesn't work on a TV:

- Many TVs have no folder picker (`ACTION_OPEN_DOCUMENT_TREE`), or it doesn't list other apps.
- The apps that connect to servers are made for touch screens.
- With a connection of its own, Pyxis can read large ranges at once, which seeking in a video needs.

| | Phone (`dev.pyxis.app`) | Android TV (`dev.pyxis.tv`) |
| :--- | :--- | :--- |
| Processors | `arm64-v8a` | `arm64-v8a` and `armeabi-v7a` (many TVs run 32-bit apps only) |
| `INTERNET` | **no** | **yes** |
| `MANAGE_EXTERNAL_STORAGE` | yes, not in a Play Store build | yes, for USB drives, not in a Play Store build |
| `USE_BIOMETRIC`, share menu | yes | no |
| `LEANBACK_LAUNCHER`, banner | no | yes |
| Touch screen | needed | not needed |
| `usesCleartextTraffic`, `allowBackup` | `false` | `false` |
| `FLAG_SECURE` (no screenshots) | yes | yes |
| Cargo features of `pyxis-ffi` | none | `remote-direct`, `android-tv` |

A Play Store build (`PYXIS_PLAY_STORE=1`) adds the feature `play-store` and has no access to USB drives: Android gives
apps no other way to read `.pxh`, `.pxc`, `.pxp`, and `.pxr` files there.

`--flavor tv` is all it takes, for the Rust features and the TV's screens alike
([build commands](ANDROID.md#3-build-and-install-an-apk)). `--dart-define=PYXIS_TV=true` shows the TV's screens in
another build, such as on a desktop while working on them.

What keeps the network out of all other programs is Vault Law 19 ([LAWS.md](../LAWS.md)), with three checks:
`scripts/check-network-code.py` (dependencies and source), `scripts/check-android-app.py` (the finished apps), and
`app/test/security_and_invariants_test.dart` (the manifests).

---

## 3. What it shares with the phone app

A vault on a server is handled by the same code on both, in `crates/pyxis-service/src/remote.rs`. Only the
transport differs (`RemoteKind::Saf` on the phone, `RemoteKind::Direct` on the TV).

| Part | What it does for both |
| :--- | :--- |
| `PackSource`, `Container::open_from` (`pyxis-core`) | Reads the pages of packs from somewhere else than a file. Every page is authenticated as usual (Vault Laws 2, 3, 17) |
| `<app data>/remote/<id>/` | A copy of `vault.pxh` and `roots/`, brought up to date before every unlock. If that fails, the vault doesn't open: the copy may be an old state |
| `PageCache` (`remote/cache.rs`) | Keeps the pages that were read, encrypted as they came |
| `remote::with_cancel`, `interrupt_remote` | Lock, Cancel, and seeking end a wait at once |
| `Problem::Unreachable`, `Problem::ViewOnly` | The same messages for "can't be reached" and "can only be viewed" |

That a TV never changes a vault is one rule in Rust: `Device::allows` (`crates/pyxis-service/src/platform.rs`)
answers "no" to everything that writes, adds, or exports if the build is for a TV. `crates/pyxis-ffi/src/api/calls.rs`
tries out every call of the app with it (Vault Law 20).

---

## 4. The network code

It is in `crates/pyxis-service/src/remote/direct/` and only compiled with the feature `remote-direct`. It is written in
Rust, without `unsafe` in our own code and without OpenSSL.

| File | What it does |
| :--- | :--- |
| `mod.rs` | The saved servers, their logins, the connection test |
| `sftp.rs` | SFTP with `russh` and `russh-sftp`: password or SSH key, the server's key |
| `webdav.rs` | WebDAV with `reqwest` and `rustls`: `PROPFIND` for listings, `GET` with `Range`; a user name and password, or a token |
| `s3.rs` | S3 with the same HTTP client and our own SigV4 signatures: `ListObjectsV2`, `GET` with `Range`; virtual-hosted or path-style addresses |
| `fetcher.rs` | Reads pages in large ranges (section 5) |

### Saved servers (`DirectProfile`)

A saved server is in `<app data>/remote/<id>/direct.json` (mode `0600`): its name, protocol, address, port, user name,
path, bucket and region, the fingerprint of an SFTP server's key, and whether the login is saved. Never a password or
a key. These fields are not encrypted, but they are never logged.

### Logins

The viewer chooses for each server, and can change it later:

- **Saved on this TV** (`SavedKeystore`). The login is encrypted with an AES-256-GCM key from the Android Keystore that
  can't be exported (`pyxis-remote-cred-<id>`), and stored as `cred.pxrc`. If the TV has no hardware for such keys, Pyxis
  refuses to save it. Removing the server, or changing to **Ask every time**, deletes the file and the key.
- **Ask every time** (`AskEveryTime`). The login is only in memory (`Zeroizing`) while the vault is open, and wiped at
  Lock.

It is typed in Flutter, like any password. From then on only Rust has it, and hands it to `RemoteCredsPlugin.kt` through
JNI. The password of the **vault** is never saved, and neither is its keyfile.

For SFTP with an SSH key, the TV can make an ECDSA P-384 key itself, so that only the public key ever has to be copied.
A key can also be read from a USB drive, or pasted (including OpenSSH 10.6+ hybrid `ssh-mldsa44-ed25519` and
`ssh-mldsa87-p384` keys). SFTP prefers hybrid post-quantum key exchange (`mlkem768x25519-sha256`), and HTTPS/TLS prefers
`X25519MLKEM768`, when the server supports them.

**If a saved server is edited:** a login belongs to one protocol, address, port, user name, and bucket. If one of them
is changed, Rust doesn't use the login any more, also not one that was only typed, and asks for it again. The
fingerprint of an SFTP server belongs to one address and port in the same way. If the server's entry now names
another folder, what was downloaded before is deleted before the change is saved.

### Rules for every connection

- **SFTP: the server's key is checked first.** At the first connection, the app shows its SHA-256 fingerprint, and
  sends no login until the viewer trusts it. If the key is another one later, Pyxis refuses to connect
  (`host-key-changed`), again before any login is sent.
- **WebDAV and S3: HTTPS only.** `http://` is refused, and so are redirects, so a login never goes anywhere else. The
  certificate must come from a public authority (the list is built in). A self-signed one is refused.
- **What the server sends is hostile input** (Vault Law 19): limits for every answer (4 MiB for a listing, 100,000
  entries, 16 KiB for `vault.pxh`, 4,096 bytes for a root), and only names that Pyxis itself would write.
- **Time limits:** 10 seconds to connect, 30 seconds for an answer.
- **No login, address, or path** in a log, an error message, or `Debug` output.

| Error code | Meaning |
| :--- | :--- |
| `remote-auth-failed` | The server refused the login |
| `host-key-unknown` | The first connection over SFTP: the viewer has to check the fingerprint |
| `host-key-changed` | The SFTP server has another key than before |
| `tls-error` | No valid certificate, or an address without HTTPS |

---

## 5. Reading fast enough for video

A pack has up to 256 pages in a row, of 64 KiB each (256 KiB if the vault was made for more than 1 TiB). `DirectFetcher`
uses that:

```text
a page is needed
  1. in the last 16 MiB that were read (RAM, encrypted)?   done
  2. in the PageCache (storage, encrypted)?                done
  3. else: ask the server for this page and those behind it in the same pack,
     up to 2 MiB at once, or 4 MiB if more than 2 MiB is needed anyway
```

- With SFTP, up to 12 requests of 64 KiB are on their way at the same time, so a slow answer doesn't stop the video.
  The pack that was read last stays open.
- The video player reads through `pyxis://` as everywhere else, with its own caches on disk switched off. Nothing
  decrypted leaves the memory.
- **The cache** has at most 1 GiB, and never more than a quarter of the free space. That is for each vault. **Settings**
  offers less (512 MiB, 256 MiB, or none). The choice is saved, holds at once for all vaults, and deletes what is over
  it. **Delete cached ciphertext** deletes the pages of all vaults, whether one is open or not.
- **Previews:** those stored in the vault are shown. For a picture of up to 1 MiB without one, the TV makes it. Larger
  files show an icon, because they would have to be downloaded for it.

**Known gaps:**

- Pyxis doesn't read ahead in the background.

---

## 6. USB drives

- **Finding them** (`UsbStoragePlugin.kt`): all mounted removable volumes, down to two folders deep, without following
  links. A folder with a `vault.pxh` is a vault. The app asks for "All files access" first if it needs to.
- **Opening** (`Container::open_readonly`): without `.pyxis.lock` and without opening any file for writing, so that not
  one byte on the drive changes. It works on a read-only drive as well.
- **Keyfiles** are looked for on all USB drives. Rust reads the file and keeps only its hash, in memory.
- **If a drive is pulled out**, the open vault locks, also one on a server (`ACTION_MEDIA_EJECT`,
  `ACTION_MEDIA_UNMOUNTED`, `ACTION_MEDIA_BAD_REMOVAL`).

---

## 7. Security: what is special about a TV

What holds everywhere holds here as well: every page is authenticated, plaintext is never written, the keys are in
locked memory, and there are no backups or screenshots. This is different:

| Risk | What is done, and what remains |
| :--- | :--- |
| **More code that talks to strangers** (`russh`, `reqwest`, `rustls`) | It is only in this app, with the limits of section 4, and written in Rust (its cryptography, `aws-lc-rs`, is partly C and assembly). It is still a larger target than an app without a network. |
| **The server sees what is read, and when** | That can't be hidden. Names and contents stay encrypted. |
| **The server shows an old state of the vault** | Nothing can detect that without a memory outside the vault. A server that can't be reached is an error, never a reason to show the copy on the TV. |
| **A saved login, on a TV without a fingerprint reader** | Whoever controls the TV can use it, and gets encrypted files with it. A login of its own that can only read the vault's folder keeps the damage small ([how](USER_GUIDE.md#pyxis-on-an-android-tv)). |
| **Others in the room see what is typed** | Passwords are masked, but the on-screen keyboard shows which letter is chosen. Typing on a phone or a real keyboard is better. |
| **The TV is left alone** | The vault locks when the app is left, when the TV goes to sleep, when the USB drive is gone, and 15 minutes after the last key press. A notice comes 30 seconds before. While a video, music, or a slideshow plays, **it doesn't lock** unless **Lock anyway** is chosen in **Settings**, so a slideshow in a loop keeps the vault open. |

---

## 8. The screens and the remote control

They are in `app/lib/tv/`, made for a view from the sofa: large cards, a clear border around what is selected, and
margins of 48 and 27 dp, because some TVs cut off the edge. The controllers behind them are those of the other apps.

1. **Start** (`tv_sources_screen.dart`): the saved servers and the vaults on USB drives. **Manage** and holding OK, or the
   Menu key, open a card's menu: edit, test the connection, save or forget the login, pin to the front, remove from this
   TV. For a USB vault there is only its information: nothing on a TV deletes, moves, or changes a vault.
2. **Unlock** (`tv_unlock_screen.dart`): the server's login if it isn't saved, the vault's password, and the keyfile if
   it needs one.
3. **Browser** (`tv_browser_screen.dart`): folders, tags, search, sorting, and **Look for changes** for a server. If
   other devices saved something that is not merged yet, or data is missing, it says so.
4. **Players** for videos, photos, and music.
5. **Settings** (`tv_settings_screen.dart`): the cache, the saved servers, auto-lock, and the colors.

| Key | Browser | Video | Photos | Music |
| :--- | :--- | :--- | :--- | :--- |
| OK | Open; hold: menu (on the start screen) | Play or pause | Start or stop the slideshow | Press the button |
| Left / right | Move | 10 seconds back or forward; hold: faster and faster | Previous or next | Move |
| Up / down | Move | Audio track, subtitles, speed, playlist | Show or hide the options | Move |
| Back | Up one folder; at the top, twice to lock | Close the panel, then the player | Close | Close; the music plays on |
| Play/pause, next, previous | | As labelled | As labelled | As labelled |
| Rewind, fast forward | | 30 seconds; hold: faster and faster | | 10 seconds |
| Stop | | Close the player | | Stop and close |

---

## 9. What is tested, and what is not yet

**On every pull request that touches it** (`ci.yml`): Clippy for both processors, WebDAV and S3 from end to end with small
servers of their own (`remote/direct/tests.rs`), how SFTP reads (`sftp.rs`), the laws, the table of calls, the widget tests
of the screens (`app/test/tv/tv_ui_test.dart`), and the permissions of the finished app. A whole SFTP connection, with
the server's key and the login, is only in the next test.

**On an Android TV emulator** (`scripts/check-android-emulator.py tv`, weekly and on pull requests that touch the TV
app): a vault on an OpenSSH server with **Ask every time**, a picture, a short video, a changed server key before any
password is sent, a server that is off, what is left in the app's files, and an ordinary vault on a virtual USB drive that
is taken out.

An emulator can't stand in for a TV's remote control, USB port, decoders, and sleep, nor for its hardware-backed key
store. This list is still open:

- [ ] Play 1080p and 4K videos (H.264, HEVC, AV1), with seeking and sound, on real TVs, and check that `FLAG_SECURE`
  doesn't turn the picture black over HDMI.
- [ ] Measure how long unlocking takes with the **Balanced** strength (64 MiB), and how much memory is free.
- [ ] Play a video of more than 10 GiB from a server over **SFTP**, **WebDAV**, and **S3**, also with seeking.
- [ ] Open both kinds of vaults from a real **USB drive**. Pull it out during a video: the vault must lock, and nothing on
  the drive may have changed.
- [ ] Save a login on the TV, and change it to **Ask every time**: `cred.pxrc` and its key must be gone.
- [ ] Change the key of the SFTP server: Pyxis must refuse to connect.
- [ ] Break the network during a video: a message must come, and nothing may hang.
- [ ] Lock, press Home, start the screensaver, and let the TV sleep during a video: it must stop at once, and the unlock
  screen must be there afterwards.
- [ ] Look at `<app data>` with `adb shell`: only encrypted files, and the servers of section 4.
