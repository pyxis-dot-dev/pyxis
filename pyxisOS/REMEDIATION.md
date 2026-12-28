# pyxisOS remediation plan

Source: the 2026-12-11 read-only audit of `pyxis-sysd/`, `systemd/`, `mkosi/`,
`semgrep/`, `.githooks/`, `scripts/`, plus the fixes carried over from the
laws reconciliation (`F1`–`F6`). Every finding has an ID, so commits and PRs can
cite it (`fix(H1): …`). Tick an item only when its **Done when** check passes on
the real image, not just in a unit test.

Status key: `[ ]` open · `[~]` in progress · `[x]` done.

**58 of 59 findings are closed and verified on the real image.** Their full
records and resolved design decisions are archived in
[REMEDIATION_ARCHIVE.md](REMEDIATION_ARCHIVE.md).

---

## Open / in-progress findings

- [~] **H1. Hostile filesystems reach the kernel.** The fstype comes from blkid
  (`devices.rs:79-80, 276`) and mounts are allowed while locked
  (`server.rs:109-114`).
  *Fix:* fstype allowlist (vfat/exfat; ext4 only with `norecovery`);
  `install <fs> /bin/false` in `modprobe.d` for every other filesystem; gate
  list and mount on unlock; longer term, a sandboxed FUSE driver so the kernel
  never parses the media.
  **Allowlist done 2026-12-12:** sysd mounts only vfat, exfat and ext4 (with
  `norecovery`); iso9660 and udf are gone (ext2/ext3 are refused by name
  although the built-in ext4 driver could read them). The image keeps only
  `kernel/fs/{erofs,fat,exfat,nls,pstore,quota}` (a keep-list in
  `mkosi.postinst`, `msdos.ko` removed too), which is stronger than
  `install … /bin/false`: the other drivers are not in the image at all.
  btrfs, ext4, fuse, virtiofs and autofs are built into the Arch kernel and
  cannot be removed (virtiofs needs a hypervisor's virtio-fs device, never a
  stick); sysd never mounts btrfs, and systemd's `64-btrfs.rules` is deleted
  from the image and the initrd, because its `btrfs ready` call made the
  kernel parse any stick claiming to be btrfs without a mount. Gate group
  `fs`: module dirs, no loadable module for 35 other filesystems and no unexpected built-in
  one, no btrfs rules;
  a hot-plugged stick whose ext4 partition mounts `ro,nosuid,nodev,noexec`
  and is read, and whose ext2 partition is refused.
  *Not done, by design:* "list and mount on unlock". A vault is opened from
  its stick, so the stick must be mounted (read-only) before unlock, and
  LAW-00.5/LAW-04.6 read the phrase file before unlock from that read-only
  mount. The session flag is also self-asserted by the UI until H2. The
  remaining kernel exposure is the vfat/exfat/ext4 parsers on a stick the
  user asked for; the FUSE idea above is what would close it.
  **FUSE design decided 2026-12-13 (owner, after a delegate study):**
  - keep all three formats: exFAT and FAT32 read-write (vault folder
    only), ext4 read-only;
  - each mounted stick is parsed by its own FUSE driver, started by PID1
    as a transient unit with no capabilities, no network, seccomp, and only
    that one block device. Drivers: `fuse2fs -o ro,norecovery` (ext4), the
    C `exfat-fuse` driver (exFAT, accepted only if it passes the LAW-07.4
    power-cut gate; to be replaced by Rust later), and a small Rust FAT32
    driver of our own (`fuser` + `fatfs`);
  - a tiny helper (about 150 lines of Rust, started by PID1, never reads
    the stick) opens `/dev/fuse`, makes the mount and hands the fd to the
    driver. `fusermount3` (setuid root) is not shipped. A new LAW-06.3 will
    define the drivers' sandbox;
  - stages: (1) plumbing + ext4 via fuse2fs, (2) exFAT, then remove
    `exfat.ko`, (3) Rust FAT32, then remove `fat`/`nls`. About 4–6 weeks;
  - partition-table parsing in the kernel and udev's blkid probe remain,
    as separate later questions.
  Scheduled later (owner): not started yet.

---

## Decisions still open

- **Audio:** PipeWire through sysd (LAW-01.2) or no audio (M1).

(All earlier audit decisions — Secure Boot/shim, dropping Wi-Fi, TPM-sealed
phrase storage, single-stick layout, `rw` filesystem allowlist, and the 4 GB
RAM floor — are resolved and recorded in
[REMEDIATION_ARCHIVE.md](REMEDIATION_ARCHIVE.md#resolved-decisions).)

---

## Closed findings summary

Full details and verification logs live in
[REMEDIATION_ARCHIVE.md](REMEDIATION_ARCHIVE.md).

| Phase | Closed IDs |
| :--- | :--- |
| Phase 1: Boot & test stack | `S1.1`–`S1.5`, `N1`–`N8` |
| Phase 2: Critical defects | `C1`–`C4`, `F4` |
| Phase 3: High | `H2`–`H7`, `F1`, `F2`, `F6`–`F9` (`H1` above) |
| Phase 4: Medium | `M1`–`M8`, `F3`, `F5` |
| Phase 5: Low | `L1`–`L10` |
| Phase 6: Static & runtime check blind spots | `B1`–`B8` |
| Later | `R1` |

---

## Architecture direction (from the audit)

1. PID1 owns every mount (C1, M8, L9); a FUSE sandbox for hostile media later
   (H1).
2. Callers are authenticated by cgroup, not by claims (H2).
3. Signed UKI, booted directly; test access only in the test profile (C2, S1.4).
4. Kernel surface cut on the cmdline and with sysctls, including
   `kernel.modules_disabled=1` after boot with a preloaded module set (H1, H3,
   H4, H5, L1).
5. Layered UI confinement: `ExecPaths`, `DevicePolicy`, then Landlock (H6).
6. No other uid-`pyxis` processes, or a patched cage without screencopy and
   data-control globals (M1).
7. `toram`, then usbguard blocks storage except per-device grants (C3).
8. No Wi-Fi until something needs it.
