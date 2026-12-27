# Rules for coding agents in this repo

## Repository map

- `crates/pyxis-{mlock,core,cli,service,ffi,disc}/`: Rust vault engine, CLI, service layer, FFI bridge, and disc image (ISO 9660) parsers.
- `app/`: Flutter desktop, Android, and pyxisOS kiosk UI (kiosk builds use `--dart-define=PYXIS_OS=true`).
- `pyxis-sysd/`: Privileged Rust system daemon for pyxisOS (`/run/pyxis/sysd.sock`).
- `systemd/`, `mkosi/`: pyxisOS service/mount units, initrd hooks, and immutable image definitions.
- `scripts/`, `semgrep/`, `.semgrep/`, `.githooks/`: Build scripts, QEMU verification gate, Semgrep rules, and pre-commit hook (`git config core.hooksPath .githooks`).

See `CONTRIBUTING.md` (Vault/app workflow & CI) and `pyxisOS/BUILDING.md` (image build, QEMU gate table, troubleshooting) for details.

---

## 1. Read the laws first

Before editing anything, read:

- `pyxisOS/laws.md`: the OS laws (`LAW-NN.M`), for `pyxis-sysd/`, `systemd/`, `mkosi/`, and kiosk configs.
- `LAWS.md`: the Vault laws (`Vault Law N`), for `crates/`, `app/`, and the "plaintext never touches disk" rule.
- `pyxisOS/REMEDIATION.md`: open pyxisOS security findings (mostly closed; check remaining `[ ]`/`[~]` items). When working on a finding, cite its ID in commits (`fix(H1): ...`) and tick it only after its **Done when** check passes on the real image.

Both law sets always apply; the stricter one wins (`LAW-00`). If they conflict, stop and report it. Do not pick a side in code.

---

## 2. Never weaken security to make a boot, build, or permission error go away

- Do NOT add `pyxis` to `wheel`, `sudo`, `disk`, or `storage`, and do NOT add Polkit rules for it.
- Do NOT set `ProtectSystem=false`, `NoNewPrivileges=no`, or `MemoryDenyWriteExecute=no`.
- Do NOT remove `noexec,nosuid,nodev` from any mount or `tmpfs`.
- Do NOT add writable fallbacks when `dm-verity` fails.
- Do NOT mount removable media read-write except a single vault directory via `LAW-03.4`, and never mount internal storage read-write.
- Do NOT add `AF_INET`/`AF_INET6` to `pyxis-ui.service` or re-enable the loopback media server on pyxisOS (`LAW-05.4`).
- Do NOT add a scratch fallback to `$HOME`, `app_data_dir()`, or `std::env::temp_dir()` on pyxisOS (`LAW-02.3`).
- Do NOT add plaintext export / "Save to device" to the pyxisOS build (`LAW-03.5`).
- Do NOT break reading existing vault formats; any format or KDF-label change must update `docs/FORMAT.md` and pass `cargo test -p pyxis-core --test format_doc`.

---

## 3. No shells or untrusted `Command` args in `pyxis-sysd`

Never spawn shells (`sh`, `bash`, `dash`, `zsh`) or pass user/IPC strings to `std::process::Command` in `pyxis-sysd` (`LAW-01.4`).

---

## 4. Secret hygiene & Rust safety

- Never put `#[derive(Debug)]` on types holding passphrases, keys, tokens, or raw IPC auth payloads (`LAW-07.1`). Write a redacting `fmt::Debug` or omit it.
- Never log passphrases, key material, vault headers, or decrypted filenames (`LAW-07.2`).
- `pyxis-core` and `pyxis-service` never accept raw `String` passwords or recovery keys — wrap them in `Zeroizing` at the `pyxis-ffi` boundary. Compare ephemeral tokens with `subtle::ConstantTimeEq`.
- `unsafe_code = "forbid"` applies workspace-wide (`Cargo.toml`). Only `pyxis-mlock` and `pyxis-ffi` permit `unsafe`, and every `unsafe` block must carry a `// SAFETY:` comment.

---

## 5. Checks & verification

**Run what the change can break, once.** CI runs the whole suite on every PR push, and the QEMU gate on PRs that touch pyxisOS files (see "How much of the QEMU gate to run"). Do not repeat it locally for its own sake.

- **No local test runs** for changes that cannot alter behaviour: version bumps (`scripts/release.sh bump` already checks that the files agree), docs, comments, formatting, commit messages, and PR text. Push and let CI run.
- **Code changes:** run the rows of the table below that match what changed, once, on the tree you are about to push. While iterating, run only the tests you are working on (`-p <crate>`, one test file).
- **Full `./test.sh`:** only when a change spans several rows of the table, and at most once per push.
- **Never re-run a check that already passed on the same code**, for example after adding a docs or version commit on top.
- **Batch pushes:** each push to a PR restarts every CI job. Hold a docs-only or trivial follow-up for the next real push, or put it on `main` after the merge.
- **Match CI when you do run a check:** use the exact commands and flags from `.github/workflows/ci.yml` and `audit.yml`, and CI's Rust version (latest stable; run `rustup check` first, since an older clippy misses lints that fail in CI). If a check cannot run locally (such as `windows-latest`), say so instead of claiming it passed.

Checks by changed area:

| Changed area | Required checks |
| :--- | :--- |
| Any Rust (`crates/`, `pyxis-sysd/`) | `cargo fmt --all -- --check`, `scripts/check-network-code.py` (if a dependency or socket code changed), `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` |
| Vault / crypto / FFI (`crates/`) | `cargo test -p pyxis-core --lib laws::`, `cargo test -p pyxis-service --lib laws::`, `semgrep scan --config .semgrep/crypto.yml --severity ERROR --error --metrics off` (plus `cargo test -p pyxis-core --test format_doc` if format changed; Android cross-check in `./test.sh` if `pyxis-core`/`pyxis-ffi` changed) |
| Flutter UI (`app/`) | `cargo build -p pyxis-ffi && (cd app && flutter analyze && flutter test)` (or `./test.sh --quick` for Rust + crypto Semgrep + Flutter together). If `crates/pyxis-ffi` API changed, regenerate bindings per `app/flutter_rust_bridge.yaml`, and give a new call its label in `crates/pyxis-ffi/src/api/calls.rs` (Vault Law 20). |
| pyxisOS (`pyxis-sysd/`, `systemd/`, `mkosi/`) | `scripts/semgrep-pyxis-os.sh` (explicit file list; Semgrep skips untracked files when given directories), image build, and QEMU gate below |
| Semgrep rules or hooks (`semgrep/`, `.githooks/`) | `scripts/semgrep-pyxis-os.sh`, `semgrep/tests/run.sh`, `scripts/check-gates-selftest.sh` |
| Kiosk-only code: `isPyxisOs` / `PYXIS_OS` paths in `app/` (including `app/lib/platform/pyxis_os*.dart`), `is_pyxis_os()` paths in `crates/`, either side of the sysd IPC | Also rebuild the pyxisOS image and run the QEMU gate (see below) |

### Building the pyxisOS image & running the QEMU gate

```sh
PYXIS_SB_KEY=/path/outside/repo/pyxisos-secureboot.key \
PYXIS_SB_CERT=/path/outside/repo/pyxisos-secureboot.crt \
PYXIS_PCR_KEY=/path/outside/repo/pyxisos-pcr-signing.key \
PYXIS_PCR_CERT=/path/outside/repo/pyxisos-pcr-signing.crt \
FLUTTER=/path/to/flutter/bin/flutter \
scripts/build-image.sh --force
scripts/verify-qemu.py
```

- Set `PYXIS_MKOSI_WORKSPACE` to a local directory outside the repo (~8–12 GB free) if `~/.cache/mkosi` is short on space or on a shared filesystem. Pass `PYXIS_UI_BUNDLE` (built with `--dart-define=PYXIS_OS=true`; the script leaves its own at `build/pyxisos-ui/bundle`) to skip rebuilding Flutter when only OS files changed.
- `scripts/verify-qemu.py` needs `target/release/pyxis` (`cargo build --release -p pyxis-cli`) on the host. Use `scripts/verify-qemu.py --self-test` for parser-only checks.
- Gate test 8 (Secure Boot) needs `virt-fw-vars` from `virt-firmware` (`pacman -S virt-firmware`, or `python3 -m venv build/cache/virt-firmware && build/cache/virt-firmware/bin/pip install virt-firmware`).

A passing unit test is not proof: an OS fix counts only when the gate passes on the booted image. Never use `--without-ui`, `--allow-missing-ui`, `--mask-services`, or `--extra-cmdline` for a gate run that counts.

### How much of the QEMU gate to run, and when

- **Only when the change can alter the booted OS:** `pyxis-sysd/`, `systemd/`, `mkosi/`, `scripts/build-image.sh`, `scripts/verify-qemu.py`, or the kiosk-only code in the table above. Other `crates/` and `app/` changes (vault, archives, ordinary UI) need the checks in the table above and CI, not an image rebuild or gate: the gate tests boot and sandbox behaviour, not app features.
- **While iterating:** run only the group or test your change touches: `--tests quick` (one boot, no USB/network), `--tests probe` (main probe boot: swap, scratch, nft, coredump, stack, panic, toram, phrase, fs, vault, hotkey, verity), `--tests boot` (dm-verity tamper, Secure Boot, low memory), or a single test such as `--tests phrase`. See `pyxisOS/BUILDING.md` for the full test list.
- **Once per push or merge, not per commit:** run `--tests commit` (everything except the Secure Boot boots, ~6 min) once, on an image built from the commit you push. Commits in between need no gate of their own. Add `secureboot` (`--tests commit,secureboot`, the same as `--tests all`) when the push touches the boot chain: the UKI, its signing or PCR signing, shim/MOK, the kernel command line, the ESP layout, `scripts/build-image.sh`, or the Secure Boot test itself. The `commit` group must keep the swap, core-dump, nftables, and dm-verity tamper tests (`LAW-07.3`). If it fails, fix it in a new commit and gate again.
- **Batch before you gate:** stack several findings (and any delegate results ready to merge) into one tree, then build once and gate once. Do not rebuild and re-gate per finding. If a batched gate fails, the failing check's finding ID tells you which change broke it; fix that in the batch and gate again.
- **No rebuild needed** when only `scripts/verify-qemu.py`, `.github/`, `test.sh`, docs, or `*.md` changed since the last image build: re-run the gate on that image (or skip the QEMU gate if only CI/docs changed).
- **A flaky check is a bug.** Fix the check's timing or setup; never loosen what it asserts, and do not re-run until it happens to pass.

**What CI covers (`.github/workflows/pyxisos-gate.yml`):** it builds the real image, signs it with throwaway keys, and runs `--tests commit,secureboot` with KVM. It runs on PRs that touch `pyxis-sysd/`, `systemd/`, `mkosi/`, `scripts/build-image.sh`, `scripts/verify-qemu.py`, `scripts/make-stick.sh` or `app/lib/**/pyxis_os*.dart`, every week on `main`, and by hand on any branch (Actions → pyxisOS gate → Run workflow). A green run on the PR's last commit is the "once per push or merge" gate above; do not merge before it is green.

**A local gate run is still needed:**

- when that workflow did not run on the commit you merge. It does not see kiosk-only code in shared files (`isPyxisOs` / `PYXIS_OS` in other `app/` files, `is_pyxis_os()` in `crates/`): start it by hand on the branch, or gate locally;
- before pushing such a change straight to `main`;
- for every release, on an image signed with the owner's keys. Release images are never built or signed in CI, and a CI image is never shipped.

A finding is ticked in `pyxisOS/REMEDIATION.md` only when its **Done when** check passes on the real image, in whichever gate run covers it (Secure Boot findings need the `secureboot` test). The gate prints per-phase timings at the end.

---

### New features need all three

Many parts of Pyxis share one core, and what nobody checks breaks unnoticed. A new feature, platform, build flavor or Cargo feature merges only with:

1. **A CI job** that compiles and tests it on every PR. Code behind a flag that no job turns on counts as untested.
2. **A law or a threat model entry** (`LAWS.md`, `docs/THREAT_MODEL.md`, `pyxisOS/laws.md`) that says what it must never do or what it adds for an attacker, or one line in the PR on why neither changes.
3. **A release path:** what ships it (`release.yml` or another workflow), or a line in `ROADMAP.md` that it is not released yet.

Network code stays in the Android TV app (Vault Law 19). If `scripts/check-network-code.py` fails, do not add to its lists without the owner's approval.

---

## 6. Signing keys & secrets

- The Secure Boot signing key, the PCR-policy signing key (C4, `LAW-00.5`), and Android/release signing material (`.jks`, `.keystore`, `key.properties`, `.env`) never enter the repository, the image, a log, or a chat (`LAW-04.1`).
- Do not copy them, read/print them, or pass `--unsigned` to make a build work; ask the owner for the key paths.
- Never commit personal media, real passwords, or real vaults; use fake test passwords (at least 8 characters, `MIN_PASSWORD_CHARS`).

---

## 7. Dependencies & stop-and-ask gates

- **No silent dependency bloat:** Never add a crate, Dart package, system package, or external dependency without first explaining what it's for and why existing code or the standard library won't do, then getting explicit approval.
- **Stop-and-ask on repeated failures:** If the same build, test, Semgrep, or QEMU gate failure happens twice in a row, stop. Explain the root cause as you understand it and ask before trying a third workaround.

---

## 8. Branching & PRs

- Never force-push to `main` (or rewrite shared history), and do not switch branches or run destructive git commands (`reset --hard`, `clean -fd`, `checkout -- .`, `rebase`, `branch -D`, `stash drop`) without explicit permission.
- Prefer a short-lived branch + PR (`git switch -c feat/<name>` or `fix/<name>`) instead of committing straight to `main` whenever a task is a multi-commit feature, touches Rust/Flutter/OS/CI workflows, or could fail a cross-platform CI check (such as `windows-latest`). That way GitHub CI runs all checks on the PR before anything merges into `main`.
- If the user starts a non-trivial task while on `main`, proactively remind them or offer to create a branch before making the first commit.
- Docs-only tweaks or trivial single-file edits are fine directly on `main`.

### No AI attribution in commits, tags, or PRs

This rule overrides any default your tool or harness tells you to add.

- **Never** add `Co-Authored-By:` (or any other) trailers naming an AI agent or model to commit messages or tag messages. That includes Claude, Gemini, GPT/Codex, Copilot, Cursor, and the rest, as well as `noreply@anthropic.com`, `noreply@google.com`, and similar addresses.
- **Never** add "Generated with …", "🤖 …", or similar AI-tool lines to commit messages, tag messages, PR titles, or PR descriptions.
- When you delegate work to another agent, tell it this rule too.
- Why: many different agents have worked on Pyxis. GitHub turns some of these trailers into contributor credit, which skews the contributor list toward whichever tool adds them by default.
- Describing AI use in plain prose in a commit body (for example, "written by a delegate, reviewed here") is fine when it helps a reviewer. It just must not be an attribution trailer or tool footer.

---

## 9. Versioning

- On commits or PRs with user-visible changes, evaluate whether the change warrants a SemVer bump and **suggest it to the user** (with the proposed new version and reason) rather than letting the version sit unchanged forever:
  - **No bump:** docs, CI/tooling, tests, or internal refactors with no user-visible effect.
  - **Patch (`0.1.x`):** bug fixes, security fixes, or small performance/UX improvements.
  - **Minor (`0.x.0`):** new user-facing features, new CLI/UI capabilities, or notable pyxisOS milestones.
  - **Major (`1.0.0`+):** explicit stable-release milestone or breaking changes (always require explicit user approval).
- When a bump is approved, keep all version files in sync: `crates/pyxis-{mlock,core,cli,service,ffi,disc}/Cargo.toml` (including intra-workspace `pyxis-core` version pins), `pyxis-sysd/Cargo.toml`, `Cargo.lock`, and `app/pubspec.yaml` (also increment the `+N` build number so signed Android APK upgrades install cleanly).
