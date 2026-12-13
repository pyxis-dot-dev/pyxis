# pyxisOS

pyxisOS is a small operating system that starts from a USB stick and does one thing: open Pyxis vaults on a PC you do not fully trust, without leaving anything behind on that PC.

You plug the stick in and start the PC from it. pyxisOS copies itself into memory and shows the Pyxis unlock screen. You open a vault that lives on a USB stick, work with your files, and turn the PC off. Nothing was written to the PC's own disks, nothing went over a network, and no plaintext was written anywhere: decrypted files only ever exist in memory.

pyxisOS is built from Arch Linux packages with [mkosi](https://github.com/systemd/mkosi). It is part of the Pyxis repository and runs the same Flutter app and Rust core as the desktop app, built in a locked-down "kiosk" mode.

## What it protects against

| Threat | What pyxisOS does |
| :--- | :--- |
| Plaintext left on the PC | The PC's internal disks are never mounted read-write. There is no swap, crash dumps are off, and `/tmp` lives in RAM. Decrypted bytes stay in process memory, never in a file. |
| Malware on the PC's installed system | That system never runs: the PC starts pyxisOS instead. |
| A changed pyxisOS stick ("evil maid") | Secure Boot checks the signed system before it starts. dm-verity then checks every block of the system as it is read. A phrase only the genuine pyxisOS on that PC can show tells you the stick is yours. |
| Data leaving over the network | No Wi-Fi stack is in the image, a firewall drops all traffic, and radios are switched off. The app cannot even open an IP socket. |
| Malicious USB devices | Only keyboards, mice and hubs work by default. A storage stick works only after you allow that one stick. |
| Someone walking up while a vault is open | The panic hotkey (`Ctrl+Alt+Escape`) or pulling the vault stick kills the app, wipes its memory, unmounts everything and returns to the unlock screen. |

What it does **not** protect against is in [THREAT_MODEL.md](THREAT_MODEL.md).

## What you need

- An x86-64 PC with UEFI firmware. Most PCs made since about 2012 have it. Old BIOS-only PCs are not supported.
- At least 4 GB of RAM. pyxisOS runs entirely from memory, so the stick can be pulled out once it has started.
- A USB stick of at least 2 GB for pyxisOS. Your vault can live on the same stick in an extra partition, or on a second stick.
- Secure Boot is recommended. pyxisOS still starts with Secure Boot off, but then shows a warning that nothing checked it (see the user guide).

pyxisOS deliberately has no network, no Wi-Fi, no terminal, no web browser and no way to export plaintext files.

## Documents

| Document | For | What it covers |
| :--- | :--- | :--- |
| [USER_GUIDE.md](USER_GUIDE.md) | People using pyxisOS | Making the stick, first start, Secure Boot key enrollment, opening and creating vaults, the phrase, panic lock, import, recovery, troubleshooting |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Developers and reviewers | Boot chain, `toram`, partitions, services, `pyxis-sysd` and its IPC protocol, mounts and exposures, USB policy, panic lock, the TPM phrase |
| [BUILDING.md](BUILDING.md) | Developers | Signing keys, building the image, writing a stick, the QEMU gate and its test groups, local checks, common build problems |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Everyone | What is protected, what is not, residual risks and known limits |
| [laws.md](laws.md) | Developers | The OS laws (`LAW-NN.M`) every change must keep |
| [REMEDIATION.md](REMEDIATION.md) | Developers | Security findings, their fixes and the check that proves each one on the real image |
| [../LAWS.md](../LAWS.md) | Developers | The Vault laws, which also apply on pyxisOS |
| [../docs/USER_GUIDE.md](../docs/USER_GUIDE.md) | Everyone | Using the Pyxis app itself: viewers, shortcuts, tags, archives, password change |
| [../IDEAS.md](../IDEAS.md) | Everyone | Ideas that are not planned work |

## Status

All findings in [REMEDIATION.md](REMEDIATION.md) are fixed and checked on the real image, except two that are partly done:

- **H7:** CI does not yet build the image or run the QEMU gate. That needs the signing keys as CI secrets and a KVM runner. The semgrep gates already run in CI.
- **H1:** sticks are read by the kernel's own FAT32, exFAT and ext4 drivers. The planned fix moves that work into sandboxed user-space drivers (FUSE), so a hostile stick only reaches a locked-down process. The design is decided and the work is scheduled for later.

Other known limits:

- Vaults can be written on FAT32 and exFAT sticks. ext4 sticks are read-only for now.
- The phrase (anti-evil-maid check) needs a TPM 2.0 chip in the PC.
- Only one vault directory per stick can be open for writing at a time.

## Layout of this part of the repository

```
pyxisOS/             these documents, the OS laws and the remediation list
pyxis-sysd/          the root broker daemon (Rust)
systemd/             the pyxis-ui and pyxis-sysd units, RAM mounts
systemd/initrd/      toram: copies the system into RAM before dm-verity
mkosi/               the image definition (packages, config, partitions, postinst)
scripts/build-image.sh   builds and signs the image
scripts/make-stick.sh    writes the image (and an optional vault partition) to a stick
scripts/verify-qemu.py   the QEMU gate: boots the real image and checks the laws
semgrep/pyxis-os.yaml    static rules for the daemon, units and image config
```
