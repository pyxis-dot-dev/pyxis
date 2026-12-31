# Building and Testing pyxisOS

This document is for developers. It covers the signing keys, building the image, writing a stick, and the checks every change must pass. The rules for agents and contributors are in [../AGENTS.md](../AGENTS.md). Read that and [laws.md](laws.md) before changing anything under `pyxis-sysd/`, `systemd/` or `mkosi/`.

## Contents

1. [Host requirements](#1-host-requirements)
2. [Signing keys](#2-signing-keys)
3. [Building the image](#3-building-the-image)
4. [Writing a stick](#4-writing-a-stick)
5. [Checks](#5-checks)
6. [The QEMU gate](#6-the-qemu-gate)
7. [When to run what](#7-when-to-run-what)
8. [CI](#8-ci)
9. [Common problems](#9-common-problems)

---

## 1. Host requirements

The image is built on an x86-64 Linux host. Arch Linux is the tested host, because the image is built from Arch packages.

| Tool | Used for | Arch package |
| :--- | :--- | :--- |
| `mkosi` 27 or newer | Building the image | `mkosi` |
| `systemd-ukify`, `systemd-sbsign`, `systemd-measure` | Building and signing the UKI, signing the PCR 11 policy | `systemd-ukify`, `systemd` |
| `erofs-utils` | The root file system | `erofs-utils` |
| `openssl` | Checking that the key and certificate match, writing the DER certificate | `openssl` |
| Rust (stable) with `cargo` | `pyxis-sysd`, the host `pyxis` CLI used by the gate | `rustup` |
| Flutter (Linux desktop) | The UI bundle | from flutter.dev |
| `qemu-system-x86_64` with `virtio-gpu-pci`, OVMF (`edk2-ovmf`) | The QEMU gate | `qemu-full`, or `qemu-base` with `qemu-hw-display-virtio-gpu` and `qemu-hw-display-virtio-gpu-pci` (without the first, QEMU crashes); `edk2-ovmf` |
| `swtpm` | The phrase tests (a virtual TPM 2.0) | `swtpm` |
| `virt-fw-vars` | Gate test 8 (Secure Boot): writes keys into OVMF variables | `virt-firmware` |
| `dosfstools`, `exfatprogs`, `e2fsprogs`, `mtools`, `util-linux` | Test sticks for the gate, `make-stick.sh` | same names |
| `semgrep` | Static rules | `pipx install semgrep` |

Without the `virt-firmware` package:

```sh
python3 -m venv build/cache/virt-firmware && build/cache/virt-firmware/bin/pip install virt-firmware
```

The install step of `.github/workflows/pyxisos-gate.yml` lists everything a bare Arch system needs, including the base tools this table leaves out.

KVM (`/dev/kvm`) makes the gate several times faster. Without it the gate falls back to TCG emulation (`--accel tcg`).

Disk space: the build needs about 8 GB free on the disk that holds mkosi's workspace (`~/.cache/mkosi` by default). Use `PYXIS_MKOSI_WORKSPACE` to move it to another local disk. Do not put it on a network or shared file system, and never inside the repository.

## 2. Signing keys

pyxisOS uses two separate key pairs. Neither may enter the repository, the image, a log or a chat (`LAW-04.1`, `LAW-00.5`). `build-image.sh` refuses a key whose path is inside the repository.

| Key pair | Variables | Signs | Trusted by |
| :--- | :--- | :--- | :--- |
| Secure Boot key | `PYXIS_SB_KEY`, `PYXIS_SB_CERT` | The UKI | Each PC's MOK list (the user enrolls `ENROLL-pyxisOS-key.cer`, the DER form of the certificate) |
| PCR-policy key | `PYXIS_PCR_KEY`, `PYXIS_PCR_CERT` | The expected PCR 11 values (`.pcrsig`, with the public key in `.pcrpkey`) | The phrase seal (C4) |

The PCR-policy key must not be the Secure Boot key: the build checks this.

Creating a pair (example, run outside the repository and keep the private keys offline):

```sh
openssl req -new -x509 -newkey rsa:2048 -nodes -days 3650 -sha256 \
  -subj "/CN=pyxisOS Secure Boot/" \
  -keyout pyxisos-secureboot.key -out pyxisos-secureboot.crt
openssl req -new -x509 -newkey rsa:2048 -nodes -days 3650 -sha256 \
  -subj "/CN=pyxisOS PCR policy/" \
  -keyout pyxisos-pcr-signing.key -out pyxisos-pcr-signing.crt
chmod 0400 *.key
```

What changing a key means:

- **A new Secure Boot key:** every PC must enroll the new certificate once. Each PC's PCR 7 value also changes, so saved phrases stop unsealing and must be saved again. At a planned rotation, RSA-3072 or RSA-4096 is supported by UEFI and shim.
- **A new PCR-policy key:** saved phrases stop unsealing (the seal is bound to the old policy key) and must be saved again. Keep `PYXIS_PCR_KEY` at RSA-2048 unless all target PCs' TPM 2.0 chips are confirmed to support larger RSA moduli for `TPM2_VerifySignature` / `PolicyAuthorize`.
- **The same keys, a new build:** phrases keep working. That is the point of the signed PCR 11 policy.

## 3. Building the image

```sh
PYXIS_SB_KEY=/path/outside/repo/pyxisos-secureboot.key \
PYXIS_SB_CERT=/path/outside/repo/pyxisos-secureboot.crt \
PYXIS_PCR_KEY=/path/outside/repo/pyxisos-pcr-signing.key \
PYXIS_PCR_CERT=/path/outside/repo/pyxisos-pcr-signing.crt \
FLUTTER=/path/to/flutter/bin/flutter \
scripts/build-image.sh --force
```

What the script does:

1. Builds `pyxis-sysd` (release, `--locked`).
2. Builds the Flutter UI with `--dart-define=PYXIS_OS=true` into `build/pyxisos-ui/bundle`, or takes a ready bundle from `PYXIS_UI_BUNDLE`, which must have been built with that flag. Flutter itself writes to `app/build/linux/x64/release/bundle`, so the script parks the desktop bundle there during the build and puts it back afterwards: building the image never turns your desktop app into the kiosk.
3. Stages both into `build/pyxisos-root/`, which `mkosi.conf` copies into the image. A bare `mkosi build` fails without this tree, so an image without the kiosk stack is never built by accident.
4. Downloads the Microsoft-signed shim 16.1 and MokManager (a Fedora build) into `build/cache/`, checks them against pinned SHA-256 sums, and stages them with the DER certificate `ENROLL-pyxisOS-key.cer`.
5. Runs mkosi, which builds the root, the verity tree and the UKI, signs the UKI, signs the PCR 11 policy, and writes `mkosi/image.raw`.

| Option | Effect |
| :--- | :--- |
| `--force` | Rebuild even if an image exists (passed to mkosi) |
| `--without-ui` | A `pyxis-sysd`-only development image. The gate then needs `--allow-missing-ui`. Never ship it |
| `--unsigned` | No Secure Boot signing and no shim. Boots only with Secure Boot off. Never ship it. Agents must not use it to get around a missing key (AGENTS rule 6) |
| `-- <args>` | Extra arguments for mkosi |

| Variable | Meaning |
| :--- | :--- |
| `FLUTTER` | Path to the `flutter` binary (default: `flutter` on `PATH`) |
| `PYXIS_UI_BUNDLE` | A prebuilt kiosk Flutter Linux bundle, such as `build/pyxisos-ui/bundle` from an earlier run |
| `PYXIS_MKOSI_WORKSPACE` | mkosi's workspace directory, on a local disk with room for the full root tree |

Outputs in `mkosi/`: `image.raw` (the disk image), `image.efi` (the UKI), `image.vmlinuz`, `image.initrd`.

## 4. Writing a stick

```sh
sudo scripts/make-stick.sh [--image mkosi/image.raw] [--fs exfat|vfat] [--vault-size 8G] [--yes] /dev/sdX
```

The script writes the image, reads it back byte for byte, moves the GPT backup header to the end of the stick, appends an `exfat` (default) or `vfat` vault partition labelled `PYXISVAULT` (Microsoft basic data type, at least 32 MiB), formats it, and checks again that the pyxisOS partitions are byte-identical to the image. It asks you to type the device name again unless `--yes` is given.

For a test image instead of a real stick, give a file and a size:

```sh
scripts/make-stick.sh --size 4G --fs vfat --yes stick.raw
```

Run it only on a build host, never on pyxisOS: pyxisOS never partitions or formats (`LAW-03.6`).

## 5. Checks

After every change (AGENTS rule 5):

```sh
# Static rules. Semgrep only scans git-tracked files when given directories, so list files.
semgrep scan --config semgrep/pyxis-os.yaml --error --strict --metrics=off \
  pyxis-sysd/src/*.rs systemd/*.service systemd/*.mount \
  systemd/initrd/*.service systemd/initrd/*.mount mkosi/mkosi.conf mkosi/mkosi.postinst
# or, with the full file list CI uses:
scripts/semgrep-pyxis-os.sh

# Vault law suites (after changes under crates/ or app/)
cargo test -p pyxis-core --lib laws::
cargo test -p pyxis-service --lib laws::

# The daemon
cargo test -p pyxis-sysd
cargo clippy -p pyxis-sysd --all-targets -- -D warnings
```

Other useful checks:

- `semgrep/tests/run.sh`: the semgrep rules' own fixtures.
- `scripts/check-gates-selftest.sh`: proves in a scratch repository that a bad unit (`ExecStart=/bin/sh -c`) or a `Command::new("sh")`, staged or untracked, fails both the pre-commit hook and the CI scanner.
- The pre-commit hook in `.githooks/pre-commit` scans the staged tree. Enable it with `git config core.hooksPath .githooks`.
- Flutter: `cd app && flutter analyze && flutter test`. Tests that use the Rust library need `cargo build -p pyxis-ffi --release` first, so `target/release/libpyxis_ffi.so` is current.

A passing unit test is not proof. A fix to the OS counts only when the QEMU gate passes on the booted image.

## 6. The QEMU gate

`scripts/verify-qemu.py` boots the real `mkosi/image.raw` in QEMU with OVMF (UEFI) and a virtual TPM, drives the real UI with simulated key presses, and checks the laws from inside and outside the guest. The gate needs `target/release/pyxis` on the host to create and inspect test vaults (`cargo build --release -p pyxis-cli`).

```sh
scripts/verify-qemu.py                    # everything (--tests all)
scripts/verify-qemu.py --tests commit     # everything except the Secure Boot boots
scripts/verify-qemu.py --tests quick      # one boot, no USB or network
scripts/verify-qemu.py --tests phrase     # one test
scripts/verify-qemu.py --tests commit,secureboot
```

### Tests

| Name | Checks |
| :--- | :--- |
| `swap` | No swap of any kind (`LAW-02.1`) |
| `scratch` | RAM mounts, their flags and caps (`LAW-02.2`) |
| `nft` | The drop-all ruleset and its counters: a guest connect attempt is dropped (`LAW-05.1`) |
| `coredump` | No core dumps (`LAW-02.4`) |
| `tamper` | A flipped byte in the root partition halts the boot (`LAW-04.3`) |
| `stack` | The service stack, sandboxing, users and groups, no shells, no IP sockets from the UI, the USB policy, a vault partition on the pyxisOS stick (`LAW-01`, `LAW-03.6`, `LAW-03.7`, `LAW-05`, `LAW-06`) |
| `panic` | PID 1 makes sysd's mounts; panic lock leaves no UI process, no mount and an empty scratch (`LAW-05.3`, `LAW-07.4`) |
| `secureboot` | The ESP holds only the pinned shim, MokManager, the UKI and the certificate; firmware → shim → UKI boots to the UI with both the 2011 and the 2023 Microsoft CA; a UKI signed by a key that is not enrolled is refused; an appended command line is ignored; the PCR 11 policy is signed with the separate key; the not-verified notice shows with Secure Boot off (`LAW-04.1`, `LAW-04.5`, `LAW-00.5`) |
| `toram` | The root runs from RAM copies; pulling the boot stick changes nothing and does not trigger panic lock (`LAW-04.4`) |
| `lowmem` | A 2 GB guest shows the "needs 4 GB" notice and halts |
| `phrase` | Saving and showing the phrase with a virtual TPM and every phrase state, driven through the real UI; the import (F7) and both recovery flows (F8) (`LAW-04.6`, `LAW-00.5`) |
| `fs` | Only the allowed file system modules exist, ext4 mounts read-only, ext2 is refused (H1) |
| `vault` | Vault exposure on FAT32 and exFAT, crash safety with power cut and stick removal mid-write, a sysd crash with a stick mounted (`LAW-03.4`, `LAW-07.4`, M6) |
| `hotkey` | `Ctrl+Alt+Escape` in the UI runs panic lock; `Escape` alone does not |
| `verity` | Corrupting the RAM copy of the root after boot and reading it halts the system (runs last) |

### Groups

| Group | Tests | Time (KVM) |
| :--- | :--- | :--- |
| `quick` | `swap`, `scratch`, `coredump`, `stack` | one boot |
| `probe` | everything that runs in the main probe boot: `swap`, `scratch`, `nft`, `coredump`, `stack`, `panic`, `toram`, `phrase`, `fs`, `vault`, `hotkey`, `verity` | a few minutes |
| `boot` | `tamper`, `secureboot`, `lowmem` | |
| `commit` | all except `secureboot` | about 6 minutes |
| `all` | everything (the default) | about 12 minutes |

The gate prints one line per check, a pass/fail summary, and per-phase timings at the end. Logs (serial consoles, journals, screendumps) go to `.verify-work/logs/`.

Useful options:

| Option | Meaning |
| :--- | :--- |
| `--accel auto\|kvm\|tcg` | Virtualization (default: KVM when available) |
| `--memory MiB` | Guest RAM (default 4096, the minimum pyxisOS starts with) |
| `--ovmf-code`, `--ovmf-vars`, `--ovmf-secboot-code` | OVMF images, if not found in the usual `/usr/share/edk2` or `/usr/share/OVMF` places |
| `--virt-fw-vars PATH` | `virt-fw-vars` for test 8 |
| `--keep` | Keep the work directory (tampered image copy and so on) |
| `--allow-missing-ui` | For a `--without-ui` image |
| `--extra-cmdline`, `--mask-services`, `--ui-debug`, `--verbose` | Debugging aids. Never use them for a gate run that counts |
| `--self-test` | Run the gate's own GPT, FAT and PE parser self-test and exit |

## 7. When to run what

From [AGENTS.md](../AGENTS.md):

- **Only for changes that can alter the booted OS:** `pyxis-sysd/`, `systemd/`, `mkosi/`, `scripts/build-image.sh`, `scripts/verify-qemu.py` (`scripts/verify_qemu/`), kiosk-only app code (`isPyxisOs` / `PYXIS_OS`, `is_pyxis_os()`) and the sysd IPC. Other vault and app changes rely on `./test.sh` and CI.
- **While iterating:** run only the group your change touches (`quick`, `probe`, `boot`, or a single test).
- **Once per push or merge, not per commit:** `--tests commit` on an image built from the commit you push. Add `secureboot` (`--tests commit,secureboot`, the same as `--tests all`) when the push touches the boot chain: the UKI, its signing or PCR signing, shim or MOK, the kernel command line, the ESP layout, `scripts/build-image.sh`, or the Secure Boot test.
- **On a pull request, CI runs this gate** when the change touches the pyxisOS files. [Section 8](#8-ci) says when you still need to run it yourself.
- **Batch before you gate:** stack several fixes into one tree, build once, gate once.
- **No rebuild needed** when only `scripts/verify-qemu.py` (`scripts/verify_qemu/`) or documentation changed since the last build.
- **A flaky check is a bug.** Fix its timing or setup. Never loosen what it asserts, and do not re-run until it happens to pass.

A finding in [REMEDIATION.md](REMEDIATION.md) is ticked only when its **Done when** check passes on the real image. Commits cite the finding ID: `fix(C1): ...`.

## 8. CI

`.github/workflows/ci.yml` runs the semgrep job: `scripts/semgrep-pyxis-os.sh` (explicit file list, fails if it finds no files), the rule fixtures, and `scripts/check-gates-selftest.sh`, next to the app's own build and test jobs.

`.github/workflows/pyxisos-gate.yml` builds the image with `scripts/build-image.sh` in an Arch container and runs `scripts/verify-qemu.py --tests commit,secureboot` on it with KVM. It runs:

- on pull requests that touch `pyxis-sysd/`, `systemd/`, `mkosi/`, `scripts/build-image.sh`, `scripts/verify-qemu.py`, `scripts/verify_qemu/`, `scripts/make-stick.sh`, `app/lib/**/pyxis_os*.dart` or the workflow itself;
- every week on `main`, which also catches changes in the Arch packages that go into the image;
- by hand: **Actions → pyxisOS gate → Run workflow**, on any branch.

Both signing key pairs are throwaway keys, made for that run and deleted right after the build. The workflow uses no secrets, and never uploads or caches the image or the keys. When it fails, the gate's logs are in the run's artifacts for 5 days.

Run the gate on your own machine:

- while iterating, with only the tests your change touches (section 7);
- when the workflow did not run on the commit you merge: kiosk-only code in files shared with the desktop app (`isPyxisOs`, `is_pyxis_os()`) does not trigger it. Starting it by hand on the branch works too;
- before every release, on the image signed with your own keys. CI images are test images: never ship one.

## 9. Common problems

| Problem | Fix |
| :--- | :--- |
| `PYXIS_SB_KEY and PYXIS_SB_CERT must name the readable pyxisOS signing key` | Set all four key variables. Do not use `--unsigned` for a real build |
| `refusing a signing key inside the repository` | Move the keys outside the repository |
| `PYXIS_PCR_KEY is the Secure Boot key` | Use a separate PCR-policy key pair |
| `checksum mismatch` for shim | The download in `build/cache/` is damaged or changed. Delete it and build again. Never edit the pinned sum to match |
| mkosi runs out of space | Free space on the disk holding `~/.cache/mkosi`, or point `PYXIS_MKOSI_WORKSPACE` at a larger local disk. Delete stale `target/` and `app/build/` directories in extra worktrees |
| mkosi refuses the workspace | It must be outside the repository (mkosi refuses a workspace inside its build sources) |
| Flutter tests fail on FFI calls | `cargo build -p pyxis-ffi --release` |
| The gate says `target/release/pyxis` is missing | `cargo build --release -p pyxis-cli` |
| The gate says `swtpm` is missing | `pacman -S swtpm` |
| Test 8 cannot find `virt-fw-vars` | Install `virt-firmware` (see [section 1](#1-host-requirements)) |
| A gate check fails only sometimes | Treat it as a bug in the check's timing or setup (AGENTS rule 5) |
