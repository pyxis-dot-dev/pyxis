# Contributing

Pyxis favours small, well-explained changes. This page lists the local checks, CI workflows, build
commands, and code/format rules that every change follows.

## Before you start

- **Security problems:** follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
- **Bugs & feature ideas:** use the issue templates in `.github/ISSUE_TEMPLATE/` (never include real
  passwords or personal files).
- **Bigger changes:** open an issue first for anything bigger than a small fix, especially changes to
  `crates/pyxis-core` or the on-disk format ([docs/FORMAT.md](docs/FORMAT.md)).
- **Pull requests:** fill out [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md)
  when opening a PR.

## Checks

All of these must pass with zero warnings before a commit (they mirror CI). You can run them with
`./test.sh` (full suite including the Android Rust FFI cross-check) or `./test.sh --quick` (Rust +
Flutter checks, skipping Android cross-compilation):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace            # includes the laws in LAWS.md, except a part of Law 19 (Android TV)
cargo build -p pyxis-ffi
semgrep scan --config semgrep/crypto.yml --severity ERROR --error --metrics off  # crypto tripwires
cd app && flutter analyze
cd app && flutter test            # auto-detects ../target/debug/libpyxis_ffi.so (or set PYXIS_FFI_LIB)
```

`./test.sh` runs the semgrep gate too when `semgrep` is on your `PATH` (install once with
`pipx install semgrep`); CI always runs it, pinned to `semgrep==1.189.0`.

`cargo test --workspace` runs the **property-test laws** across `crates/pyxis-core/src/laws.rs`
(Laws 1–13 & 15–18) and `crates/pyxis-service/src/laws.rs` (Laws 11, 14 and a part of 19). The rest
of Law 19 needs the Android TV features. Law 20 is in `crates/pyxis-ffi/src/api/calls.rs`, which has a
label for every call from the app to Rust, so a new call needs one there. For a longer soak before a
release, raise the case count (see [LAWS.md](LAWS.md)):

```bash
PYXIS_LAWS_CASES=10000 cargo test -p pyxis-core --lib laws::
PYXIS_LAWS_CASES=1000 cargo test -p pyxis-service --lib laws::
```

## Continuous integration (GitHub Actions)

The workflows live in `.github/workflows/`:

- **`ci.yml`** runs on every push to `main` (full suite) and every pull request (except docs-only
  changes, but `docs/FORMAT.md` is checked against the code and counts as code; PRs path-filter to the jobs affected by the changed files):
  - **Rust workspace** on **Ubuntu and Windows**: `cargo fmt` (Linux), `cargo clippy
    --workspace --all-targets -- -D warnings`, and `cargo test --workspace`. On Ubuntu also
    `scripts/check-network-code.py`: only the Android TV app may contain network code (Vault Law 19).
  - **Flutter + Live FFI (Linux):** builds `pyxis-ffi`, runs `flutter pub get`, `flutter analyze`,
    `flutter test` with `PYXIS_FFI_LIB` pointing to the live shared library, and `flutter build linux
    --debug`.
  - **Flutter + Live FFI (Windows):** the same on Windows with `flutter build windows --debug`, without
    `flutter analyze` (it does not depend on the system) and without libmpv in the tests.
  - **Android Rust FFI check:** verifies `pyxis-core` and `pyxis-ffi` compile and pass Clippy
    (`-D warnings`) for `aarch64-linux-android` (blocking; see [docs/ANDROID.md](docs/ANDROID.md)).
  - **Android TV Rust:** runs Clippy, the tests of `pyxis-service` and the table of calls (Vault Law 20)
    with the TV app's Cargo features (`remote-direct,android-tv`), which no other job turns on.
  - **Android apps:** compiles the Kotlin of the phone and TV apps and fails if either asks for a
    permission that is not listed in `scripts/check-android-app.py`. The phone app must never have
    `INTERNET`.
  - **Semgrep crypto tripwires (Linux):** runs the custom rules in `semgrep/crypto.yml`
    (pinned `semgrep==1.189.0`) with `--severity ERROR --error`, blocking on banned-primitive
    use, literal/reused nonces, non-`OsRng` randomness, secret bytes returned unzeroized, raw
    `String` passwords outside the FFI boundary, derived-`Debug` secret fields, non-constant-time
    secret comparisons, and unwrapped AEAD results.
- **`pyxisos-gate.yml`** builds the pyxisOS image, signed with throwaway keys, and runs the QEMU gate on
  it (`scripts/verify-qemu.py --tests commit,secureboot`): on pull requests that touch pyxisOS files,
  every week, and on demand (`workflow_dispatch`). The image is never uploaded. When you still need
  a local gate run is in [pyxisOS/BUILDING.md](pyxisOS/BUILDING.md#8-ci).
- **`audit.yml`** runs `cargo audit --deny warnings` every week and whenever dependencies change.
  Accepted advisories live in `.cargo/audit.toml` (currently `ignore = []`). Never ignore an advisory
  for a crate Pyxis relies on directly without a documented, time-bounded justification.
- **`release-build.yml`** builds unsigned Flutter desktop release bundles and `pyxis` CLI binaries
  for Linux and Windows on demand (`workflow_dispatch`, below).
- **`android-apk.yml`** builds an aligned and signed APK of the phone or the TV app on demand
  (`workflow_dispatch`), with an optional `play_store` boolean input (using `ANDROID_KEYSTORE_*`
  secrets if configured, or a throwaway debug key otherwise).
- **`android-emulator.yml`** installs debug builds of the phone and the TV app on Android emulators and
  uses them: the phone app makes a vault, the TV app opens one on an SFTP server. It runs every week,
  on demand, and on pull requests that change `app/android/`, the TV app's code, the workflow or
  `scripts/check-android-emulator.py` ([docs/ANDROID.md](docs/ANDROID.md) §4). Start it by hand for
  other changes that could stop an app from starting on Android.
- **`release.yml`** runs when a `vX.Y.Z` tag is pushed: it builds the Linux AppImage, Windows zip,
  and the signed APKs for phones and TVs and puts them, with `SHA256SUMS.txt`, on a **draft** GitHub Release
  ([Publishing a release](#publishing-a-release), below). The APKs are built without the signing key.
  A second job signs them: it builds nothing, installs nothing and uses no cache, so the code of others
  that a build runs never sees the key.

Actions are pinned to commit hashes (Dependabot proposes updates), and workflows receive a read-only
token (`ci.yml`, `release-build.yml`, `pyxisos-gate.yml` and `android-emulator.yml` use no secrets;
`android-apk.yml` optionally uses `ANDROID_KEYSTORE_*` signing secrets; `release.yml` requires them, and
only its final job gets `contents: write` to create the draft release). Check workflow changes with
[actionlint](https://github.com/rhysd/actionlint) before pushing.

## Release builds (manual)

On GitHub: **Actions** tab → **Release build** → **Run workflow**, then pick the branch. The run
builds **unsigned** Flutter desktop release bundles (`pyxis-linux-unsigned`, `pyxis-windows-unsigned`)
and the `pyxis` CLI for Linux and Windows. Download them from the run's **Artifacts** section within
7 days (requires GitHub sign-in).

- Windows SmartScreen warns about unsigned bundles.
- Locally (requires Rust 2024 edition and Flutter stable / Dart `^3.14.2`):

```bash
# CLI + native FFI library
cargo build --release -p pyxis-cli -p pyxis-ffi

# Desktop Flutter bundle (run from app/)
cd app
flutter build linux --release     # or: windows
```

For Android APK builds (sideload and Play Store flavors), see [docs/ANDROID.md](docs/ANDROID.md).

## Publishing a release

Merged fixes and features can pile up on `main`; a release happens only when a version tag is
pushed.

`scripts/release.sh` does the version bump and the tagging for you (`status`, `bump X.Y.Z`, `tag`);
[docs/RELEASING.md](docs/RELEASING.md) is the one-page cheat sheet. The steps it automates:

1. **Bump the version** (AGENTS.md section 9) in a PR and merge it: root `Cargo.toml`
   (`[workspace.package] version`, inherited by every crate), `Cargo.lock`, and `app/pubspec.yaml`
   (raise the `+N` build number too).
2. **Gate pyxisOS locally** on the commit you will tag: build the image and run the full
   `scripts/verify-qemu.py` (see `pyxisOS/BUILDING.md`). This stays on the maintainer's machine,
   because it needs the Secure Boot and PCR signing keys. A green `pyxisos-gate.yml` run does not
   replace it: that image is signed with throwaway keys.
3. **Check and tag** that commit on `main`:

   ```bash
   git switch main && git pull --ff-only
   scripts/check-release-version.sh v0.1.2
   git tag -a v0.1.2 -m "Pyxis v0.1.2"
   git push origin v0.1.2
   ```

4. **`release.yml` runs.** It refuses a tag that doesn't match the version files or isn't on
   `main`, and an APK that isn't signed with the release certificate (so it always installs as an
   update). It then creates a **draft** release with the AppImage, Windows zip, both APKs, and
   `SHA256SUMS.txt`, and auto-generated notes.
5. **Review and publish** the draft on GitHub: rewrite the notes for users, try the downloads,
   then press *Publish release*.

**One-time setup: the Android signing key.** `release.yml` reads the keystore from the GitHub
environment `release`, which only `v*` tags can use, so no other workflow or branch can read it.
The environment already exists; the repository owner adds the four secrets once, on their own
machine, from the repository folder (passwords are typed at `gh`'s prompt and never shown):

```bash
base64 -w0 /path/to/pyxis-release.jks | gh secret set ANDROID_KEYSTORE_BASE64 --env release
gh secret set ANDROID_KEYSTORE_PASSWORD --env release
gh secret set ANDROID_KEY_ALIAS --env release
gh secret set ANDROID_KEY_PASSWORD --env release
```

Published releases are immutable (repository setting): their files and tag can't be changed or
reused afterwards, so check the draft before publishing.

To redo a failed or wrong release before publishing, delete the draft and the tag
(`git push --delete origin v0.1.2 && git tag -d v0.1.2`), fix `main`, and tag again.

## Rules

- **Code style & `unsafe`:** `pyxis-core`, `pyxis-cli`, and `pyxis-service` strictly forbid `unsafe`
  via workspace lints (`unsafe_code = "forbid"`). Only `pyxis-mlock` (tiny OS `mlock`/`VirtualLock`
  helper) and the narrow `pyxis-ffi` crate (`flutter_rust_bridge`, `libmpv` `mpv_stream_cb_add_ro`
  C-ABI callbacks, and Android JNI) permit `unsafe`, and every `unsafe` block must carry a
  `// SAFETY:` comment. Comments explain *why*; crypto changes always include tamper tests for both
  algorithms.
- **Format changes:** never change how existing vaults are read. Update
  [docs/FORMAT.md](docs/FORMAT.md); `cargo test -p pyxis-core --test format_doc` verifies that header
  sizes, container/rekey constants, and every `pyxis/` key-derivation label remain byte-identical
  with the spec.
- **No real data:** never commit personal media, real passwords, or real vaults. Test passwords such
  as `correct horse battery` and `testpass1` are deliberately fake. New passwords require at least 8
  characters (`MIN_PASSWORD_CHARS`).
- **Secret handling:** `pyxis-service` and `pyxis-core` never accept raw `String` passwords or
  recovery keys — wrap them into `Zeroizing` at the `pyxis-ffi` boundary (`api.rs`/`dto.rs`, the
  only place raw `String` may appear). Secret-bearing DTOs must never derive `Debug`; either write
  a manual redacting `fmt::Debug` (`finish_non_exhaustive()`) or drop the impl entirely. Ephemeral
  tokens are compared with `subtle::ConstantTimeEq`.
- **Dependencies:** keep dependencies minimal, permissively licensed, and justified in a comment.
- **Line endings:** `.gitattributes` stores and checks out text files with LF on every system; don't
  commit CRLF files.
- **Commit messages:** say *what* and *why*, for example `Add chunked streaming encryption`.
