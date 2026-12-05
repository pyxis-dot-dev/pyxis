# Contributing

Pyxis favours small, well-explained changes. This page lists the checks, the CI setup and the rules
that every change follows.

## Before you start

- **Security problems:** follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
- **Bugs & feature ideas:** use the issue templates in `.github/ISSUE_TEMPLATE/` (never include real
  passwords or personal files).
- **Bigger changes:** open an issue first for anything bigger than a small fix, especially changes to
  `crates/pyxis-core` or the on-disk format ([docs/FORMAT.md](docs/FORMAT.md)).
- **Pull requests:** fill out `.github/PULL_REQUEST_TEMPLATE.md` when opening a PR.

## Checks

All of these must pass with zero warnings before a commit (they are the same commands CI runs). You
can run them with `./test.sh` (fails if Playwright is missing) or `./test.sh --quick` (skips
Playwright UI scenarios and Android):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace            # includes the laws in LAWS.md
node --test crates/pyxis-app/ui-test/*.test.mjs
python crates/pyxis-app/ui-test/run_ui_tests.py   # what ./test.sh runs; needs Playwright, see ui-test/README.md
```

`cargo test --workspace` already runs the ten law tests in `crates/pyxis-core/src/laws.rs`. For a
longer run before a release, raise the case count: `PYXIS_LAWS_CASES=10000 cargo test -p pyxis-core
--lib laws::` (see [LAWS.md](LAWS.md)).

## Continuous integration (GitHub Actions)

The workflows live in `.github/workflows/`:

- **`ci.yml`** runs on every push to `main` and every pull request (except docs-only changes). On
  Ubuntu and Windows: formatting (Linux only), clippy, the Rust tests and the Node tests. The
  headless UI scenarios run on Ubuntu as a separate job. A third job, "Android cargo check", checks
  that `pyxis-core` and the app library still compile for `aarch64-linux-android` (non-blocking
  while Android support is experimental; see [docs/ANDROID.md](docs/ANDROID.md)).
- **`audit.yml`** runs `cargo audit --deny warnings` every week and whenever the dependencies change.
  Accepted advisories are listed in `.cargo/audit.toml`, each with a reason. Only add one for Tauri's
  GTK 3 Linux stack, never for a crate Pyxis relies on directly.
- **`release-build.yml`** builds unsigned desktop test installers by hand (`workflow_dispatch`,
  below).
- **`android-apk.yml`** builds an aligned and signed Android ARM64 APK by hand (`workflow_dispatch`),
  using `ANDROID_KEYSTORE_*` secrets if configured or a throwaway key otherwise.

Actions are pinned to commit hashes (Dependabot proposes updates), and workflows get a read-only token
(`release-build.yml` and `ci.yml` use no secrets; `android-apk.yml` optionally uses `ANDROID_KEYSTORE_*`
signing secrets). Check workflow changes with [actionlint](https://github.com/rhysd/actionlint) before
pushing.

## Release builds (manual)

On GitHub: **Actions** tab → **Release build** → **Run workflow**, then pick the branch. The run
builds **unsigned** installers: a Windows `.msi` and setup `.exe`, and a Linux `.AppImage` and `.deb`.
Download them from the run's **Artifacts** section within 7 days (requires repository access and
GitHub sign-in).

- Windows SmartScreen warns about unsigned installers ("More info" → "Run anyway").
- The AppImage bundles its own GStreamer plugins so video plays on non-Ubuntu distributions (see the
  README); the workflow fails if they are missing.
- Locally: `cargo install tauri-cli --version "^2.12" --locked`, then from
  `crates/pyxis-app`: `NO_STRIP=true cargo tauri build --bundles appimage` for a
  Linux AppImage (`NO_STRIP` avoids a known linuxdeploy strip failure; add
  `APPIMAGE_EXTRACT_AND_RUN=1` where FUSE is unavailable), or
  `cargo tauri build --no-bundle` for a native binary. Bundles land in
  `<repo root>/target/release/bundle/` (or `$CARGO_TARGET_DIR/release/bundle/`
  if that variable is set).

## Rules

- **Code style:** no `unsafe` (the workspace forbids it); comments explain *why*; crypto changes come
  with tamper tests for both algorithms.
- **Format changes:** never change how existing vaults are read, and never regenerate
  `crates/pyxis-core/tests/fixtures/`. Update `docs/FORMAT.md`; the `format_doc` test checks it.
  Key-derivation labels are part of the format and never change: they start with
  `pyxis/`. The `format_doc` test finds every label and requires each one to be documented.
- **No real data:** don't commit media, personal files, real passwords or vaults made from them. Test
  passwords such as `correct horse` and `fixture password` are deliberately fake. New passwords need
  at least 8 characters (`MIN_PASSWORD_CHARS`), so tests use phrases like `test password`.
- **Dependencies:** as few as possible, permissively licensed, and justified in a comment.
- **Line endings:** `.gitattributes` stores and checks out text files with LF on every system; don't
  commit CRLF files. The vault fixtures are binary and must stay byte-identical.
- **Commit messages** say what and why, for example `Add chunked streaming encryption`.
