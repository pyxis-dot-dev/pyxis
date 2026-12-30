# pyxisOS Threat Model

This document says what pyxisOS protects, against whom, and where the protection ends. It adds to the Pyxis [threat model](../docs/THREAT_MODEL.md), which covers the vault format, the cryptography and the app. Everything there still holds on pyxisOS. This document covers what the operating system adds.

How the pieces work is in [ARCHITECTURE.md](ARCHITECTURE.md). The rules are in [laws.md](laws.md).

## 1. What pyxisOS is for

The desktop Pyxis app protects a vault at rest and keeps plaintext off disk, but it runs on top of whatever system the PC has. If that system is compromised, a keylogger reads the password and a screen grabber reads the files. pyxisOS replaces that system for the length of a session: the PC runs pyxisOS from a USB stick, and its installed system never starts.

### Assets

1. The vault password, keyfile and recovery key, typed or loaded during a session.
2. Decrypted file contents and file names while a vault is open.
3. The vault ciphertext on the vault stick, and its integrity.
4. The PC owner's data on internal disks, which pyxisOS must not touch.

### Attackers considered

| Attacker | Capability |
| :--- | :--- |
| **Compromised PC software** | Malware in the PC's installed system, or on its disks. |
| **Network attacker** | Anything reachable over Wi-Fi, Ethernet, Bluetooth or other radios. |
| **Hostile USB device** | A stick, cable or gadget built to attack the host: a fake keyboard, a network adapter, a malformed file system. |
| **Evil maid** | Someone who has the pyxisOS stick, or the PC, alone for a while before you use it, and can change or swap either. |
| **Grab-and-run** | Someone who takes the PC, or walks up to it, while a vault is open. |
| **Forensic examiner** | Someone who examines the PC's disks after you leave. |

## 2. What is protected

### Against compromised PC software

- The PC's installed system never runs. pyxisOS boots from the stick and runs entirely from RAM.
- Internal disks (NVMe, SATA, eMMC) are never mounted, read-only or otherwise, and are not even listed (`LAW-03.1`). systemd's automatic partition mounting is off (`systemd.gpt_auto=0`).
- Firmware-level malware is **not** covered: see [section 3](#3-what-is-not-protected).

### Against a network attacker

- No Wi-Fi stack exists in the image: no 802.11 kernel code, drivers, firmware or daemon (`LAW-05.1`).
- The firewall drops everything except loopback, in both directions, for the whole session.
- All radios are blocked at boot and again on panic lock. Only pyxis-sysd can change that.
- The UI process cannot create an IP socket at all (`LAW-05.4`). There is no loopback media server.
- Nothing in pyxisOS reaches out: no updates, no time sync, no telemetry.

### Against a hostile USB device

- `usbcore.authorized_default=2` plus usbguard: a USB device is unusable until policy allows it (`LAW-03.7`).
- Only devices whose interfaces are **all** HID (keyboards, mice), and plain hubs, are allowed automatically. A "keyboard" that also exposes a network, serial, audio or storage interface is blocked whole.
- Storage is allowed only on request, one device at a time, and only if every interface is mass storage. A new plug-in gets a new device id, so a swapped device never inherits a grant.
- File systems are limited to FAT32, exFAT and ext4. All other file system modules are removed from the image, and btrfs auto-probing is disabled (H1).
- Every stick is mounted `ro,nosuid,nodev,noexec`, and its block device is set read-only (`BLKROSET`) as it appears (M8). Only one vault directory can be writable, only while unlocked (`LAW-03.4`).
- Device names and serials are treated as untrusted text: parsed with quoting honored and shown only as short printable strings.
- DMA from devices is confined by the IOMMU settings on the kernel command line.

### Against an evil maid

- **Secure Boot chain:** firmware checks the Microsoft-signed shim; shim checks the UKI against the pyxisOS certificate the user enrolled; the UKI carries the kernel, initrd and command line under one signature (`LAW-04.1`).
- **dm-verity:** every block of the root is checked against a hash inside that signature. A changed block halts the system, with no writable fallback and no debug shell (`LAW-04.2`, `LAW-04.3`).
- **Notice when unverified:** with Secure Boot off or in setup mode, the UI says so before the password field (`LAW-04.5`).
- **The phrase:** a phrase sealed to the PC's TPM and to the signed pyxisOS boot. A swapped or modified stick cannot show it. Users are told plainly that a missing phrase, on a PC where they saw it before, means do not unlock (`LAW-04.6`).
- **No hidden inputs:** credentials passed by firmware or a hypervisor are ignored (`systemd.import_credentials=no`), sysext and confext are masked, and the debug shell is masked even if requested on the command line.

### Against grab-and-run

- **Panic lock** (`Ctrl+Alt+Escape`, or pulling the vault stick while unlocked): the vault is locked, the UI process is killed (so the kernel zeroes all its memory, `init_on_free=1`), every stick is unmounted and blocked, scratch is recreated, caches are dropped, and radios are blocked again (`LAW-05.3`).
- Auto-lock after inactivity, as in the desktop app.
- No terminal, virtual console, login prompt or shell exists to fall back to.

### Against a forensic examiner

- Nothing is written to the PC's internal disks.
- No swap, no core dumps, a RAM-only journal, RAM-only `/tmp`, `/var/tmp` and `/var/lib`.
- Decrypted data never goes into a file, not even on tmpfs (`LAW-02.3`). Only AEAD-encrypted spill files may exist in the scratch tmpfs.
- Memory is zeroed on allocation and on free. When the PC is turned off, RAM contents fade within seconds to minutes (see cold boot below).
- No plaintext export exists on pyxisOS (`LAW-03.5`), so nothing decrypted can be saved to a stick by mistake.

## 3. What is not protected

These limits are known. Some are inherent, some are planned work.

### Inherent

- **Compromised firmware or hardware.** Malware in the PC's UEFI firmware, its embedded controller, its management engine, or a hardware keylogger sees everything pyxisOS sees. Secure Boot trusts the firmware it runs on.
- **Screen and keyboard observers.** A camera pointed at the screen or keyboard, or someone looking over your shoulder.
- **Cold-boot attacks.** Someone who freezes and removes the RAM soon after the PC was running with a vault open may recover keys. Panic lock and `init_on_free=1` reduce what is left in memory, but keys of an **open** vault must be in RAM.
- **A user who unlocks anyway.** The "not verified" notice and the phrase only help if they are heeded. On a PC without Secure Boot or without a TPM, pyxisOS cannot prove it was not changed.
- **First use on a new PC.** The phrase only proves authenticity on a PC where it was saved before. On a new PC, rely on Secure Boot and keep the stick in your control.
- **Secure Boot trust roots.** Secure Boot trusts Microsoft's UEFI CA (for shim) and the user's MOK list. A leak of the Microsoft signing infrastructure, a vulnerable signed shim that has not been revoked, or a leak of the pyxisOS signing key would let an attacker sign a fake pyxisOS. The pyxisOS keys never enter the repository, the image or CI logs (`LAW-04.1`).
- **The vault stick itself.** pyxisOS keeps the stick's ciphertext safe from pyxisOS, but whoever holds the stick holds the ciphertext. Its protection is the vault format and the password (see the Pyxis [threat model](../docs/THREAT_MODEL.md)).
- **Rollback of the vault.** An attacker who swaps in an older copy of the vault can show you older contents. This is a vault-format limit described in the Pyxis threat model.

### Residual, with planned or possible fixes

- **Kernel file system parsers (H1, partly done).** A stick you allow is read by the kernel's own FAT32, exFAT or ext4 driver. A malformed file system that triggers a kernel bug could take over the system. The planned fix runs a separate, sandboxed user-space driver (FUSE) for each stick, so the kernel never parses the stick's contents. The design is decided and scheduled for later.
- **Partition tables and udev probing.** The kernel parses a stick's partition table, and udev's `blkid` probes it, as soon as you allow it. Neither is covered by the FUSE plan. Both are separate, later questions.
- **Built-in kernel file systems.** ext4, btrfs, fuse, virtiofs and autofs are compiled into the Arch kernel and cannot be removed as modules. pyxis-sysd never mounts btrfs, and the udev rule that probes btrfs is deleted.
- **`session_unlock` is asserted by the UI.** pyxis-sysd accepts it only from the UI's own cgroup (H2), but it does not check that a vault was really opened. A compromised UI already holds the open vault, so this adds no new exposure.
- **The `BLKROSET` race.** A stick swapped in during the instant before udev removes the old device link could have its read-only flag changed. Closing that needs an ioctl that pyxis-sysd's no-`unsafe` rule rules out.
- **CI boots an image of its own.** It builds the image from the same source and runs the QEMU gate on it, but signs it with throwaway keys (H7). The released image is built and tested by the owner. Nothing checks that the two are the same.
- **Graphics and sound stack.** The UI needs the GPU (Mesa, DRM) and sound (ALSA; PipeWire is in the image but not started). Bugs in those drivers are reachable from the UI process, which is sandboxed but not isolated from the kernel.

## 4. Out of scope

- PCs that are not x86-64 with UEFI, and BIOS-only PCs (`LAW-04.5`).
- Use with any network. pyxisOS has none, and adding one would require changing the laws first.
- Protecting the PC owner from the pyxisOS user. pyxisOS does not write the PC's disks or TPM storage, but it is not designed to resist a user who wants to harm the PC.
- Denial of service. Anyone with physical access can turn the PC off or take the stick.

## 5. How the claims are checked

Every claim in [section 2](#2-what-is-protected) is backed by a law in [laws.md](laws.md), and most by a check that `scripts/verify-qemu.py` runs on the real, booted image: no swap, no core dumps, firewall drop counters, dm-verity tamper halt, the Secure Boot chain, toram and stick removal, the 4 GB minimum, USB policy, file system allowlist, vault exposure crash safety, panic lock, the phrase and the hotkey. See [BUILDING.md](BUILDING.md) for the test list. The history of each fix and its check is in [REMEDIATION.md](REMEDIATION.md).
