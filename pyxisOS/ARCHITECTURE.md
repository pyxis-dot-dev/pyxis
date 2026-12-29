# pyxisOS Architecture

This document explains how pyxisOS is put together and why. It is for developers and reviewers. The rules every part must keep are in [laws.md](laws.md) (`LAW-NN.M`) and the root [LAWS.md](../LAWS.md) (`Vault Law N`). Where this document and the laws disagree, the laws win and this document is wrong.

## Contents

1. [Overview](#1-overview)
2. [Boot chain](#2-boot-chain)
3. [The disk image](#3-the-disk-image)
4. [Services and processes](#4-services-and-processes)
5. [pyxis-sysd](#5-pyxis-sysd)
6. [IPC reference](#6-ipc-reference)
7. [Removable media](#7-removable-media)
8. [USB policy](#8-usb-policy)
9. [Panic lock](#9-panic-lock)
10. [The anti-evil-maid phrase](#10-the-anti-evil-maid-phrase)
11. [Memory, scratch and secrets](#11-memory-scratch-and-secrets)
12. [Network and radios](#12-network-and-radios)
13. [The app in pyxisOS mode](#13-the-app-in-pyxisos-mode)
14. [Where to find things](#14-where-to-find-things)

---

## 1. Overview

```
 firmware ──► shim (Microsoft-signed) ──► UKI (pyxisOS-signed: kernel + initrd + cmdline)
                                              │
                                   initrd: pyxis-toram copies root + verity into RAM
                                              │
                               dm-verity over the RAM copy ──► erofs root (read-only)
                                              │
            ┌─────────────────────────────────┴───────────────────────────────┐
            │ systemd (PID 1)                                                 │
            │   usbguard      nftables (drop all)     journald (volatile)     │
            │                                                                 │
            │   pyxis-sysd (root, sandboxed) ◄── /run/pyxis/sysd.sock ──┐     │
            │        │ D-Bus: transient mounts, unit kill, usbguard     │     │
            │        ▼                                                  │     │
            │   PID 1 mounts /run/pyxis/{mounts,vaults}/<uuid>          │     │
            │                                                           │     │
            │   pyxis-ui.service (user pyxis): cage ──► Flutter app ────┘     │
            │        pyxis-core (Rust, in-process): all vault crypto         │
            └─────────────────────────────────────────────────────────────────┘
```

Two processes matter:

- **The UI** (`pyxis-ui.service`) runs as the unprivileged user `pyxis`. It is the Pyxis Flutter app inside the `cage` Wayland kiosk compositor. All vault cryptography happens in this process, in `pyxis-core`. Keys never leave it.
- **The broker** (`pyxis-sysd.service`) runs as root inside a tight systemd sandbox. It does the few privileged things the UI needs: allow a USB stick, mount it, expose one vault directory for writing, seal or unseal the phrase, run the system half of panic lock. It never sees a vault key or a password, never spawns a shell, and asks PID 1 to perform every mount.

Everything else is either read-only (the root file system), in RAM (`/run`, `/tmp`, `/var/tmp`, `/var/lib`, the journal), or absent (network, Wi-Fi, shells, package manager).

## 2. Boot chain

| Step | What runs | What it checks | Law |
| :--- | :--- | :--- | :--- |
| 1 | UEFI firmware | With Secure Boot on: shim's Microsoft signature | `LAW-04.1`, `LAW-04.5` |
| 2 | `shim` 16.1 (Fedora build, pinned SHA-256) | The UKI's signature, against the pyxisOS certificate in the PC's MOK list | `LAW-04.1` |
| 3 | `MokManager` (first boot only) | Lets the user enroll `ENROLL-pyxisOS-key.cer` from the ESP | `LAW-04.1` |
| 4 | UKI (kernel, initrd, command line, signed as one) | The kernel command line and the dm-verity `roothash=` are inside the signature | `LAW-04.1`, `LAW-04.2` |
| 5 | initrd: `pyxis-toram` | RAM size (≥ 4 GB), copies root and verity partitions into RAM | `LAW-04.4` |
| 6 | initrd: `systemd-veritysetup` | Every block of the RAM copy against `roothash=`, `panic-on-corruption` | `LAW-04.3` |
| 7 | `switch-root` into the erofs root | Read-only, verified | `LAW-04.2` |

There is no boot menu, no BIOS boot path and no unsigned fallback. `SecureBootAutoEnroll=no`: pyxisOS never writes the firmware's own key databases. It is trusted through shim's MOK list, which the user approves once per PC.

With Secure Boot off, the same chain runs, but nothing checks steps 1 to 4. The kernel still checks dm-verity against the `roothash=` on its command line, but an attacker who can change the stick can change that too. pyxis-sysd reports this (`boot_status`), and the UI shows "This PC did not verify pyxisOS" before unlock (`LAW-04.5`).

### Kernel command line

Built into the signed UKI (`mkosi/mkosi.conf`, `KernelCommandLine=`):

| Parameters | Why |
| :--- | :--- |
| `noswap systemd.swap=0` | No swap, ever (`LAW-02.1`) |
| `init_on_alloc=1 init_on_free=1` | Zero memory on allocation and on free, so a killed UI leaves nothing (`LAW-02.5`) |
| `slab_nomerge pti=on` | Kernel hardening |
| `lockdown=confidentiality module.sig_enforce=1` | No kernel memory reads from user space, only signed modules |
| `intel_iommu=on amd_iommu=force_isolation iommu=force iommu.passthrough=0 iommu.strict=1 efi=disable_early_pci_dma` | DMA attacks from devices (Thunderbolt and others) |
| `rfkill.default_state=0` | Radios start blocked (`LAW-05.1`) |
| `usbcore.authorized_default=2` | External USB devices start unauthorized until usbguard decides (`LAW-03.7`) |
| `systemd.getty_auto=0` | No login prompt on any console |
| `systemd.gpt_auto=0` | systemd never auto-mounts partitions it finds |
| `systemd.crash_reboot=1` | A PID 1 crash reboots instead of giving a shell |
| `systemd.import_credentials=no` | Ignore credentials passed in by firmware or a hypervisor |
| `systemd.verity_root_data=/dev/pyxis/root systemd.verity_root_hash=/dev/pyxis/root-verity` | dm-verity reads the RAM copies, never the stick |
| `systemd.verity_root_options=panic-on-corruption` | A bad block halts the system (`LAW-04.3`) |
| `quiet console=tty0` | Quiet boot on the screen (the 4 GB notice still shows) |

### toram

`systemd/initrd/pyxis-toram` runs in the initrd before `systemd-veritysetup@root.service`:

1. Reads `MemTotal`. Below 3072 MiB (a "4 GB" PC reports 3.3 to 3.9 GiB) it prints the "needs 4 GB" notice and halts. There is no fallback that keeps reading the stick.
2. Takes the root and verity partition UUIDs from `roothash=` (the two halves of it, as systemd does) and waits for them.
3. Checks the copy fits in `MemAvailable` with 1 GiB to spare.
4. Shrinks its tmpfs (`/run/pyxis-toram`, `0700,nosuid,nodev,noexec`) to exactly the copy size.
5. Records the boot stick's USB port, vendor:product and serial in `/run/pyxis-toram/boot-medium`, but only if every partition on it is a pyxisOS image partition. pyxis-sysd uses this record so the start screen does not offer the bare boot stick (F9).
6. Copies both partitions with `dd`, checks the sizes, and attaches them as read-only loop devices. `60-pyxis-toram.rules` names them `/dev/pyxis/root` and `/dev/pyxis/root-verity`.

The copy needs no trust in the stick: dm-verity checks every block when it is read. If the copy fails, `FailureAction=halt-force` stops the PC. Inside the initrd only, `61-pyxis-usb-initrd.rules` authorizes USB devices so the stick can be read; after switch-root, usbguard re-applies its policy to every present device and blocks the stick again.

## 3. The disk image

`mkosi/mkosi.repart/` defines three GPT partitions:

| Partition | Format | Size | Contents |
| :--- | :--- | :--- | :--- |
| ESP | FAT32 | 512 MiB | shim as `EFI/BOOT/BOOTX64.EFI`, MokManager as `EFI/BOOT/mmx64.efi`, the signed UKI, `ENROLL-pyxisOS-key.cer` |
| root-verity | dm-verity hash tree | minimized | Merkle tree over the root |
| root | erofs, zstd level 9 | minimized | The whole system, read-only |

There is no writable partition (`LAW-03.6`). `scripts/make-stick.sh`, run on another computer, may append a vault partition (Microsoft basic data type, `PYXISVAULT`, exFAT or FAT32) after writing the image. To pyxisOS that partition is an ordinary removable volume.

### Contents

The package list is in `mkosi/mkosi.conf`: `systemd`, `linux` and `linux-firmware`, `mesa`, `cage` and `seatd`, `pipewire` and `wireplumber`, `usbguard`, `nftables`, `cryptsetup`, `tpm2-tss`, `gtk3`, `mpv`, `ttf-dejavu`, plus `bash`, `coreutils` and `util-linux` which the build needs.

`mkosi/mkosi.postinst` and `RemoveFiles=` then strip:

- every shell binary, `python`, `lua`, `pacman`, `openssh` and `xorg-xwayland`. The running system has no interpreter a user could reach.
- every file system module except `erofs`, `fat`, `exfat`, `nls`, `pstore` and `quota` (a keep-list). ext4, btrfs, fuse, virtiofs and autofs are built into the Arch kernel and cannot be removed. pyxis-sysd never mounts btrfs, and `64-btrfs.rules` is deleted so udev never makes the kernel parse a stick that claims to be btrfs.
- the Wi-Fi stack (`cfg80211`, `mac80211`, drivers and firmware).

The QEMU gate adds `bash` and `python3` back only for its own test boots, through a separate initrd add-on (`mkosi/pyxisos-gate-tools`). They are never in the shipped image.

### Configuration in `mkosi/mkosi.extra`

| File | Purpose |
| :--- | :--- |
| `etc/nftables.conf` | Drop everything except loopback (`LAW-05.1`) |
| `etc/usbguard/rules.conf`, `usbguard-daemon.conf` | USB policy ([section 8](#8-usb-policy)) |
| `etc/sysctl.d/99-pyxisos.conf` | No core dumps (`kernel.core_pattern=/dev/null`, `fs.suid_dumpable=0`), `dmesg_restrict`, `kptr_restrict=2`, `yama.ptrace_scope=3` |
| `etc/systemd/coredump.conf.d` | `Storage=none` (`LAW-02.4`) |
| `etc/systemd/journald.conf.d` | Volatile journal, RAM only |
| `etc/systemd/logind.conf.d` | No virtual terminals (`NAutoVTs=0`, `ReserveVT=0`) |
| `etc/sysusers.d/pyxis.conf` | The `pyxis` user and group, no extra groups (`LAW-01.1`) |
| `etc/tmpfiles.d/pyxis.conf` | Runtime directories |
| `etc/udev/rules.d/71-pyxisos-rfkill.rules` | `/dev/rfkill` is not handed to the logged-in seat |
| `etc/udev/rules.d/80-pyxisos-block-ro.rules` | Every removable or USB partition (and unpartitioned removable disk) is set read-only at the block layer (`BLKROSET`) as it appears (M8) |
| system preset `90-pyxisos.preset` | Exactly the units pyxisOS needs are enabled |

## 4. Services and processes

### `pyxis-ui.service`

Runs `cage -- /opt/pyxis/pyxis` on `tty1` as `User=pyxis`, `Group=pyxis` (`LAW-06.1`):

- `CapabilityBoundingSet=` (empty), `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `ProtectKernelTunables/Modules`, `ProtectControlGroups`, `RestrictSUIDSGID=yes`.
- `RestrictAddressFamilies=AF_UNIX AF_NETLINK`: the app cannot open an IP socket (`LAW-05.4`). There is no loopback media server: video plays through libmpv's in-memory `pyxis://` stream callback.
- `ReadWritePaths=` only `/run/pyxis/scratch` and `/run/pyxis/vaults`.
- A `/dev/shm` of its own (`TemporaryFileSystem=`, `noexec`, at most half of the RAM) and `PrivateIPC=yes`: shared memory can hold drawn frames and decrypted bytes, so no other service sees it, and it is gone when the UI stops.
- `NoExecPaths=/`: only `cage`, `/opt/pyxis` and the libraries in `/usr/lib` can be executed (H6).
- `DeviceAllow=` only DRM (graphics), ALSA (sound) and `tty1`. Sound goes to ALSA directly: PipeWire is in the image, but nothing starts it (M1).
- Ordered after `pyxis-sysd.service`, which signals readiness only once its socket exists and stale mounts are gone.

### `pyxis-sysd.service`

Runs `/usr/bin/pyxis-sysd` as root, `Group=pyxis`, `Type=notify` (`LAW-06.2`):

- `CapabilityBoundingSet=CAP_SYS_ADMIN CAP_NET_ADMIN`.
- `NoNewPrivileges=yes`, `MemoryDenyWriteExecute=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `RestrictNamespaces=yes`, `LockPersonality=yes`, `SystemCallArchitectures=native`.
- `SystemCallFilter=@system-service ~@mount`: it cannot even call `mount(2)`. Every mount goes through PID 1.
- `RestrictAddressFamilies=AF_UNIX AF_NETLINK`, `DevicePolicy=closed` with only `/dev/rfkill` writable.
- `ReadWritePaths=/run/pyxis /proc/sys/vm/drop_caches`.
- `LimitCORE=0`, `UMask=0007`.

### RAM mounts

| Mount | Unit | Options |
| :--- | :--- | :--- |
| `/run/pyxis/scratch` | `run-pyxis-scratch.mount` | tmpfs, `mode=0700`, owned by `pyxis`, `nosuid,nodev,noexec`, `size=20%` |
| `/tmp` | `tmp.mount` | tmpfs, `mode=1777,nosuid,nodev,noexec`, `size=5%` |
| `/var/tmp` | `var-tmp.mount` | tmpfs, `mode=1777,nosuid,nodev,noexec`, `size=5%` |
| `/var/lib` | `var-lib.mount` | tmpfs, `mode=0755,nosuid,nodev,noexec`, `size=64M` |

Sizes are a share of RAM (R1), so a large PC is not limited to a fixed size and a small one cannot be exhausted.

## 5. pyxis-sysd

Source: `pyxis-sysd/src/`. `#![forbid(unsafe_code)]`. No shells, no user strings passed to `std::process::Command` (`LAW-01.4`, AGENTS rule 3).

| Module | Role |
| :--- | :--- |
| `main.rs`, `server.rs` | Socket setup, connection handling, request dispatch, the exposure watcher |
| `ipc.rs` | Request and response types. Hand-written `Deserialize` so the phrase is never buffered in a non-zeroizing serde buffer (M5). Redacting `Debug` (`LAW-07.1`) |
| `peer.rs` | Who may connect (H2): root, or user `pyxis` only from the `pyxis-ui.service` cgroup, checked with `SO_PEERCRED` and `SO_PEERPIDFD` |
| `session.rs` | The locked/unlocked flag and its generation counter |
| `usb.rs` | usbguard over D-Bus: list storage devices, allow one, block all |
| `devices.rs` | Removable volume discovery, path validation, read-only mounts, eject |
| `exposure.rs` | `LAW-03.4` vault directory write exposure |
| `phrase.rs` | Seal and unseal the phrase through systemd's varlink credentials service |
| `boot.rs` | Secure Boot state from the firmware variables |
| `lockdown.rs` | The system half of panic lock |
| `systemd.rs` | PID 1 over D-Bus: transient mount units, `blockdev` oneshots, killing and restarting units |
| `notify.rs` | `sd_notify(READY=1)` without libsystemd |
| `error.rs` | Error codes with static messages only |

### Why PID 1 does the mounts

pyxis-sysd runs in its own mount namespace (`ProtectSystem=strict`, `PrivateTmp=yes`). A mount it made itself would only change its own view (C1). It therefore asks PID 1 over D-Bus to start a transient `.mount` unit. PID 1 acts in the host namespace, and the UI's namespace receives the mount through propagation. The same applies to unmounting, to `BLKROSET` (a transient `blockdev --setro` oneshot), and to killing `pyxis-ui.service`.

### Startup

On start, sysd binds `/run/pyxis/sysd.sock` (`root:pyxis 0660`, `LAW-01.3`). If an earlier sysd died with removable mounts or vault exposures still up, the new process knows nothing about them, so it first runs steps 2 to 6 of panic lock ([section 9](#9-panic-lock)) and sets the read-only flag again on any removable volume left writable (M6, M8). At a normal boot nothing matches and this does nothing. If systemd cannot be asked, sysd exits instead of serving next to mounts it cannot see. Only then does it report ready and start the UI, which is bound to it (`BindsTo=`) and ordered after it. The session starts locked.

### Limits

Requests are one JSON object per line, at most 64 KiB, with a 30-second read timeout and at most 16 connections at once. Every request except the polled queries (`devices_list`, `boot_status`) writes one audit line to the journal: `pyxis-sysd: request <op>: <outcome>`. Field values are never logged.

## 6. IPC reference

Socket: `/run/pyxis/sysd.sock`, newline-delimited JSON, one reply per request. Every request has an `op` field. Unknown fields and unknown ops are rejected.

### Requests

| `op` | Fields | Needs unlocked session | Reply `result` | What it does |
| :--- | :--- | :---: | :--- | :--- |
| `session_unlock` | none | | `session` | The UI asserts that pyxis-core unlocked a vault. Only accepted from the UI cgroup (H2) |
| `session_lock` | none | | `session` | Ends every vault exposure, then marks the session locked |
| `usb_storage_list` | none | | `usb_storage` | USB storage devices as usbguard sees them |
| `usb_storage_allow` | `id` (u32) | | `ok` | Allows this one device, only if every interface is mass storage (`LAW-03.7`) |
| `devices_list` | none | | `devices` | Removable volumes that may be mounted |
| `device_mount` | `device` | | `mounted` | Mounts a volume read-only at `/run/pyxis/mounts/<uuid>` |
| `device_eject` | `uuid` | | `ejected` | Unmounts a read-only volume and revokes its USB grant when safe. Refused while a vault exposure is active |
| `panic_lock` | none | | `panic_locked` | Runs the system half of panic lock ([section 9](#9-panic-lock)) |
| `boot_status` | none | | `boot_status` | Secure Boot state, for the "not verified" notice |
| `phrase_show` | `uuid`, `directory` | | `phrase` | Unseals this PC's phrase for a vault on a read-only mount |
| `phrase_save` | `uuid`, `phrase` | yes | `phrase_saved` | Seals the phrase to this PC and writes it into the live exposure |
| `vault_expose` | `device`, `uuid`, `directory`, `create` (bool) | yes | `vault_exposed` | `LAW-03.4` write exposure of one directory. With `create`, sysd creates the new empty directory itself |
| `vault_release` | `uuid` | | `ok` | Ends that volume's exposure. The volume is left unmounted, so call `device_mount` to read it again |

### Replies

```json
{"result":"ok"}
{"result":"session","unlocked":true}
{"result":"usb_storage","devices":[{"id":7,"allowed":false,"storage_only":true,"boot_medium":false,"usb_id":"0781:5583","name":"..."}]}
{"result":"devices","devices":[{"device":"/dev/sdb1","uuid":"C4C4-0001","filesystem":"exfat"}]}
{"result":"mounted","device":"/dev/sdb1","uuid":"C4C4-0001","mount_point":"/run/pyxis/mounts/C4C4-0001","filesystem":"exfat"}
{"result":"ejected","unmounted":true,"usb_blocked":true}
{"result":"vault_exposed","device":"/dev/sdb1","uuid":"C4C4-0001","directory":"Photos","mount_point":"/run/pyxis/vaults/C4C4-0001"}
{"result":"phrase_saved","replaced":1}
{"result":"panic_locked","failures":[]}
{"result":"boot_status","secure_boot":"enabled","verified":true}
{"result":"phrase","state":"shown","phrase":"..."}
{"result":"error","code":"conflict","message":"the device holds another volume than the one asked for"}
```

- `secure_boot` is `enabled`, `disabled`, `setup_mode` or `unknown`. The UI treats anything but `enabled` with `verified: true` as not verified.
- `state` (phrase) is `shown`, `none_saved`, `not_unsealed` or `no_tpm`. `phrase` is present only with `shown`.
- `boot_medium: true` marks the recorded boot stick (F9). The UI does not offer it, but `usb_storage_allow` still accepts it if asked.
- `usb_storage_allow` ids come from usbguard and change on every plug-in, so a swapped device never inherits a grant.
- Error `code`s: `invalid_request`, `locked`, `not_found`, `unsupported`, `conflict`, `io`, `dbus`, `mount`, `timeout`, `forbidden`, `busy`. Messages are fixed strings and never contain user data or secrets.

## 7. Removable media

### What is listed

`devices_list` returns only partitions (or unpartitioned whole disks) on removable or USB media. It never lists:

- internal disks (NVMe, SATA, eMMC). They are never mounted, read-only or otherwise (`LAW-03.1`);
- partitions typed as part of an operating system image: EFI system, XBOOTLDR, root, `/usr`, verity, verity signature (`LAW-03.6`). This keeps pyxisOS's own partitions, on the boot stick or any other, out of reach;
- a whole disk that has a partition table (only its partitions);
- loop, RAM, device-mapper, zram, optical, floppy and NBD devices.

### Path validation

Every `device` argument is canonicalized, must resolve directly under `/dev` to a block special file, and must not involve symlinks or `..` (`LAW-03.2`). sysd then re-reads the device's properties from udev and sysfs itself. It never trusts what the UI sent beyond the path.

### Read-only mounts

`device_mount` asks PID 1 for `/run/pyxis/mounts/<uuid>` with `ro,nosuid,nodev,noexec` (`LAW-03.3`). Only three file systems are allowed (H1):

| File system | Read-only mount options | Writable (vault exposure) |
| :--- | :--- | :--- |
| FAT32 (`vfat`) | `uid=0,gid=pyxis,fmask=0137,dmask=0027` | yes, with `flush` |
| exFAT | `uid=0,gid=pyxis,fmask=0137,dmask=0027` | yes |
| ext4 | `norecovery`, so a dirty journal is not replayed (which would write) | not yet: ext4 keeps file owners from the PC that wrote them, and sysd may not override permissions (F1b) |

ext2 and ext3 are refused by name, although the ext4 driver could read them. Every removable partition is also set read-only at the block layer as it appears (`80-pyxisos-block-ro.rules`, M8), so even a kernel bug in a read-only mount path cannot write.

### Vault directory exposure (`LAW-03.4`)

The only writable path on removable media. `vault_expose` requires an unlocked session, a directory name that is a single safe path component (Vault Law 11 rules), and either an existing vault (`vault.pxh` and `vault.pxc`, regular files, Pyxis magic in the header) or `create: true` for a new empty directory. The `uuid` must match the volume on `device` at that moment. A stick swapped between listing and exposing is refused with `conflict` before anything is written.

PID 1 then builds three mounts, all `nosuid,nodev,noexec`:

1. the whole volume, read-write, at `/run/pyxis/staging/<uuid>` (`0700`, root only), bound to the device;
2. the whole volume through a read-only bind at `/run/pyxis/mounts/<uuid>`;
3. exactly the one directory, through a read-write bind, at `/run/pyxis/vaults/<uuid>`.

Before the read-write mount, the block device's read-only flag is cleared through a PID 1 `blockdev` oneshot, and it is set again when the exposure ends.

The exposure ends on `vault_release`, `session_lock`, panic lock, or removal of the device. A watcher polls every 500 ms. If an exposed device disappears, sysd runs panic lock (`LAW-05.3`). A teardown that fails escalates to panic lock as well, so a half-torn-down exposure never stays. At lockdown and after a sysd restart, the block-layer read-only flag is restored on every removable volume, up to 8 at a time, within 10 s (lockdown) or 30 s (restart). If that fails or runs out of time, sysd blocks all USB storage instead.

## 8. USB policy

usbguard (`/etc/usbguard/rules.conf`), first match wins:

1. **Block** any device with a mass-storage interface (class `08`). This rule comes first, so a "keyboard with built-in storage" cannot bring a disk in.
2. **Allow** devices whose interfaces are **all** HID (class `03`). A "keyboard" that also exposes network, serial, audio or vendor interfaces is blocked.
3. **Allow** hubs with exactly one interface of the hub class (`09:00`). Devices behind the hub are checked separately.
4. Everything else is blocked (`ImplicitPolicyTarget=block`).

Daemon settings: `PresentDevicePolicy=apply-policy` (devices plugged in at boot, including the boot stick, are checked too), `InsertedDevicePolicy=apply-policy`, `AuthorizedDefault=none`, `RestoreControllerDeviceState=false`, `IPCAllowedUsers=root` (only sysd), `AuditBackend=LinuxAudit` (no device serials in a log file).

The kernel's `usbcore.authorized_default=2` keeps external devices unauthorized until usbguard decides, so nothing plugged in before usbguard starts is usable either.

A storage device becomes usable only through `usb_storage_allow`: sysd calls usbguard's D-Bus `applyDevicePolicy` for that one device id (never the CLI), and only if every interface is mass storage. Device names and serials from usbguard's rule strings are parsed with quoting honored, and reach the UI only as short, printable display strings.

## 9. Panic lock

Triggered by `Ctrl+Alt+Escape` in the UI (a global key handler that works in any dialog), or by sysd when a device with an active vault exposure disappears (`LAW-05.3`). Each step runs even if an earlier one failed:

1. **In-process lock** (UI-initiated only): pyxis-core drops the session and zeroizes keys and caches, then the UI sends `panic_lock`.
2. **Kill the UI:** sysd `SIGKILL`s `pyxis-ui.service` through PID 1. Process death plus `init_on_free=1` zeroes every page the UI held, including the Dart heap, which in-process zeroization cannot reach.
3. **Unmount:** every vault exposure and every removable mount, then block every allowed USB storage device again.
4. **Scratch:** unmount and recreate `/run/pyxis/scratch`.
5. **Caches:** `vm.drop_caches=3`, after the unmounts so freed page cache is included.
6. **Radios:** `rfkill block all` again.
7. **Restart:** `pyxis-ui.service` restarts to the start screen.

The reply lists any steps that failed (`failures`, with fixed step names and messages). Removing the pyxisOS boot stick after toram is normal and does not trigger panic lock (`LAW-04.4`).

## 10. The anti-evil-maid phrase

The phrase (C4, `LAW-00.5`, `LAW-04.6`) lets the user notice a swapped or modified pyxisOS stick before typing a password.

- **Sealing:** `phrase_save` seals the phrase with systemd's credentials service, called over varlink (`io.systemd.Credentials.Encrypt` on `/run/systemd/io.systemd.Credentials`, no `systemd-creds` process). The seal is bound to the TPM, to a **signed PCR 11 policy** and to the **literal PCR 7** value, without the host key.
  - PCR 11 holds the measured UKI. Its policy is signed with a separate **PCR-policy key** (never the Secure Boot key, and kept outside the repository like it). Any UKI signed with that key can unseal, so a pyxisOS update keeps the phrase working.
  - PCR 7 holds the Secure Boot state and the keys used to verify the boot. The same PC with Secure Boot switched off or with different keys gets a different value and cannot unseal. A UKI not built and signed by the owner has no signed policy for its PCR 11 value, so it cannot unseal either.
- **Storage:** the sealed file is written to `<vault directory>/pyxisos-phrase/<16 hex>.cred`, through the live exposure only. No PC identifier is written: "this PC's file" is whichever file unseals here, and saving replaces it.
- **Showing:** before unlock, `phrase_show` reads the files from the read-only mount and asks the credentials service to decrypt each one (`io.systemd.Credentials.Decrypt`). One that opens is this PC's phrase.
- **Limits:** no TPM means no phrase (`no_tpm`). pyxisOS never writes TPM NV storage or persistent handles, and never clears the TPM. A firmware update that changes PCR 7 stops the phrase from unsealing until it is saved again.

## 11. Memory, scratch and secrets

- **No swap** (`noswap`, `systemd.swap=0`, no zram or swapfile units), **no core dumps** (`fs.suid_dumpable=0`, `LimitCORE=0`, `Storage=none`) (`LAW-02.1`, `LAW-02.4`).
- **Decrypted bytes stay in process memory.** Previews, thumbnails, archive extracts, PDF renders and file names are never written to any file, tmpfs included (`LAW-02.3`). The only files in `/run/pyxis/scratch` are AEAD-encrypted spill files (Vault Law 14), unlinked on finish, cancel, error or lock. On pyxisOS the app's scratch directory is `/run/pyxis/scratch` with no fallback: if it is missing, the operation fails.
- **Zeroization:** passphrases, keys and IPC phrase buffers are `Zeroizing<T>` in Rust. Types holding them never derive `Debug` (`LAW-07.1`). Logs never contain secrets or decrypted names (`LAW-07.2`).
- **Journal:** volatile, in RAM only.

## 12. Network and radios

- No Wi-Fi stack in the image: no `cfg80211`, `mac80211`, Wi-Fi drivers, firmware or daemons (`LAW-05.1`).
- `nftables`: `policy drop` on `input`, `forward` and `output`. Only loopback is accepted. pyxisOS has no network feature, so this holds for the whole session.
- `rfkill.default_state=0` at boot, and `rfkill block all` again on panic lock. `/dev/rfkill` is writable only by sysd.
- The UI cannot create `AF_INET` or `AF_INET6` sockets (`LAW-05.4`).
- `cage` runs without XWayland, clipboard managers or screen-capture portals (`LAW-05.2`).

## 13. The app in pyxisOS mode

`scripts/build-image.sh` builds the Flutter app with `--dart-define=PYXIS_OS=true` (`kPyxisOs` in `app/lib/platform/pyxis_os.dart`) and installs the bundle as `/opt/pyxis`. In this mode the app:

- starts at the pyxisOS start screen (`app/lib/features/auth/pyxis_os_screens.dart`): USB sticks, their read-only volumes, and the vault folders on them;
- shows the Secure Boot notice and the phrase above the password field;
- calls `vault_expose` before writing and `session_unlock` / `session_lock` around a session;
- binds `Ctrl+Alt+Escape` to panic lock;
- calls `device_eject` from the "Eject" button of each volume on the start screen;
- offers "Import to another stick" (F7, `pyxis_os_import_screen.dart`) and "Recover damaged vault" / "Recover this vault…" (F8, `pyxis_os_recover_screen.dart`) instead of the desktop's folder pickers and recovery dialog;
- has no plaintext export, no "Save to device" and no loopback media server (`LAW-03.5`, `LAW-05.4`).

The app talks to sysd through `sysdCall()` in `app/lib/platform/pyxis_os.dart`, one request per connection.

## 14. Where to find things

| Topic | Files |
| :--- | :--- |
| Image definition | `mkosi/mkosi.conf`, `mkosi/mkosi.initrd.conf`, `mkosi/mkosi.postinst`, `mkosi/mkosi.repart/` |
| Initrd and toram | `systemd/initrd/` |
| Units | `systemd/*.service`, `systemd/*.mount` |
| Static config | `mkosi/mkosi.extra/` |
| Broker | `pyxis-sysd/src/` |
| App (pyxisOS parts) | `app/lib/platform/pyxis_os*.dart`, `app/lib/features/auth/pyxis_os_*.dart` |
| Build and stick | `scripts/build-image.sh`, `scripts/make-stick.sh` |
| Gates | `scripts/verify-qemu.py` (`scripts/verify_qemu/`), `semgrep/pyxis-os.yaml`, `scripts/semgrep-pyxis-os.sh`, `scripts/check-gates-selftest.sh` |
| Rules | `pyxisOS/laws.md`, `LAWS.md`, `AGENTS.md` |
| Findings | `pyxisOS/REMEDIATION.md` |
