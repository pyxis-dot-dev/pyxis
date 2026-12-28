#!/usr/bin/env python3
"""pyxisOS QEMU/OVMF runtime verification gate (pyxisOS/laws.md LAW-07.3).

Boots the built pyxisOS disk image under QEMU with OVMF (UEFI) and asserts
the runtime security invariants that cannot be checked statically:

    1. zero swap and no zram device                    (LAW-02.1)
    2. /run/pyxis/scratch tmpfs nosuid,nodev,noexec   (LAW-02.2)
    3. nftables default-drop + air-gapped egress       (LAW-05.1)
    4. SIGSEGV crash leaves zero coredumps            (LAW-02.4)
    5. 1-byte dm-verity tamper halts boot, no shell   (LAW-04.3)
    6. the kiosk stack actually runs: pyxis-sysd and   (LAW-01, S1.1-S1.3)
       pyxis-ui active without restarts, sysd.sock root:pyxis 0660, the UI
       running as the pyxis user
    7. PID1 mounts and panic lock: a USB stick mounted   (C1, LAW-03.3,
       via pyxis-sysd is ro,nosuid,nodev,noexec in the    LAW-05.3,
       host and UI namespaces; PanicLock kills the UI,    LAW-07.4 b)
       removes the mount and leaves an empty scratch
    8. Secure Boot chain (C2): with Microsoft keys    (LAW-04.1, LAW-04.5)
       and the pyxisOS certificate in MOK, OVMF with
       Secure Boot enforced boots firmware -> shim ->
       UKI from the disk to the UI; a UKI re-signed
       with another key is refused; a UKI given an
       appended cmdline (console, debug shell) ignores
       it; the ESP holds only the pinned shim,
       MokManager, the UKI and the .cer to enroll
    9. toram (C3): the probe boot boots from an       (LAW-04.4)
       emulated USB stick; dm-verity runs on the RAM
       copy in /run/pyxis-toram, the stick is unused;
       the stick is then pulled out (QMP device_del)
       and every file of the root still reads, the
       kiosk keeps running
   10. below 4 GB of RAM pyxisOS refuses to start      (LAW-04.4)
       with a "needs 4 GB" notice and halts

How the guest is driven
-----------------------
The shipped image is a sealed appliance: no serial console in the UKI command
line, no getty on ttyS0, root account locked, emergency/rescue masked.  So the
verifier extracts the kernel, initrd and command line straight out of the
image's own UKI (the .linux/.initrd/.cmdline PE sections, which include the
dm-verity roothash), then boots that exact boot chain in QEMU via OVMF using
QEMU's UEFI direct-kernel boot (fw_cfg).  Only observability arguments are
appended to the command line:

    console=ttyS0,115200 systemd.debug_shell=ttyS0 systemd.mask=serial-getty@ttyS0.service

The image masks debug-shell.service (C2), so systemd.debug_shell must do
nothing; the probe asserts that.  The harness gets its root shell on ttyS0
from a second, uncompressed initrd archive appended after the shipped one
(only in these -kernel boots): it adds a oneshot unit to the initrd that
copies pxv-shell.service into /run/systemd/system before switch-root, so the
real root starts it.  The shell is detected passively (its prompt and
systemd's OSC 3008 telemetry) because sending serial input while OVMF hands
control to the fw_cfg kernel empirically freezes the boot; input is only sent
once the shell is provably up.  Nothing else changes: the root filesystem is
still the dm-verity protected EROFS partition from the disk image under test,
so every runtime assertion measures the shipped system.

The Secure Boot boots (test 8) use OVMF_CODE.secboot with SMM and a vars
store built by virt-fw-vars (Microsoft KEK/db, pyxisOS certificate in
MokList, Secure Boot on).  They boot from the disk with no -kernel, so there
is no serial console; reaching the UI is detected from QMP screendumps.

pyxis-ui.service and pyxis-sysd.service run normally during the probe boot:
scripts/build-image.sh packages both binaries, and test 6 fails if either is
missing, inactive or restarting.  A virtio GPU is attached so cage has a DRM
device.  --allow-missing-ui turns the UI checks into warnings for a sysd-only
development image (scripts/build-image.sh --without-ui); --mask-services
restores the old masking and skips test 6 (debugging only).

The tamper test boots a copy of the image with one byte flipped inside the
root EROFS partition (offset 1024+64, inside the first 4 KiB block = the first
dm-verity Merkle leaf, which is always read at mount time; the offset avoids
the EROFS magic so the failure is attributable to verity, not to a garbage
superblock).  Pass criteria: kernel starts, but no userspace and no shell is
ever reached (fail-closed, LAW-04.3), with dm-verity failure evidence logged.

Air-gapped egress proof: the probe boot attaches a QEMU slirp NIC and the
harness deliberately configures a static address/route over rtnetlink
inside the guest (the image masks systemd-networkd and systemd-resolved) --
with the LAW-05.1 default-drop OUTPUT policy a TCP connect to the virtual
gateway must time out (packets silently dropped); a successful or refused
connection means packets left the host and the law is violated.

Exit codes: 0 = all assertions passed (warnings allowed), 1 = at least one
assertion failed, 2 = environment/harness error (missing tools, unusable
image, parser self-test failure).

Examples:
    scripts/verify-qemu.py                     # find mkosi/image.raw, run all
    scripts/verify-qemu.py --self-test         # parser unit tests, no image
    scripts/verify-qemu.py --tests tamper      # only the dm-verity tamper test
    scripts/verify-qemu.py --uki path/to/uki.efi --image path/to/image.raw
"""

from __future__ import annotations

import argparse
import base64
import gc
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field

SECTOR = 512

# GPT type GUID for the EFI System Partition.
ESP_TYPE_GUID = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"

# Filesystem superblock magics used to find the dm-verity *data* partition.
EROFS_MAGIC_OFFSET = 1024
EROFS_MAGIC = 0xE0F5E1E2  # little-endian on disk
SQUASHFS_MAGIC_LE = b"hsqs"
SQUASHFS_MAGIC_BE = b"sqsh"

# Byte flipped in the root partition for the tamper test: 64 bytes into the
# EROFS superblock (inside verity data block 0, away from the magic/checksum).
TAMPER_OFFSET = EROFS_MAGIC_OFFSET + 64
TAMPER_XOR = 0x5A  # XOR with any nonzero mask always changes the byte
# Seconds the tampered boot is still watched after dm-verity reports the
# corruption (it includes the final 30 s active shell probe).
TAMPER_GRACE = 60

ANSI_RE = re.compile(
    rb"\x1b\[[0-9;:?]*[A-Za-z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")

# Observability-only additions to the shipped UKI command line.
# The serial getty that getty-generator would start on ttyS0 is masked so the
# debug shell is the sole reader of the serial console.
APPEND_ARGS = ("console=ttyS0,115200 systemd.debug_shell=ttyS0 "
               "systemd.mask=serial-getty@ttyS0.service")
# The kiosk stack units. Masked only with --mask-services (debugging aid);
# test 6 asserts they run.
STACK_UNITS = ("pyxis-ui.service", "pyxis-sysd.service")

# OVMF firmware autodetection.  The probe and tamper boots load the UKI's
# kernel and initrd through fw_cfg, which only works with Secure Boot off, so
# the non-Secure-Boot code firmware is used for them; test 8 uses the
# secboot build below.
OVMF_CODE_CANDIDATES = [
    "/usr/share/edk2/x64/OVMF_CODE.4m.fd",
    "/usr/share/edk2/x64/OVMF_CODE_4M.fd",
    "/usr/share/OVMF/OVMF_CODE_4M.fd",
    "/usr/share/edk2/x64/OVMF_CODE.fd",
    "/usr/share/OVMF/OVMF_CODE.fd",
    "/usr/share/ovmf/OVMF_CODE.fd",
    "/usr/share/qemu/OVMF_CODE.fd",
    "/usr/share/qemu/edk2-x86_64-code.fd",
]
OVMF_VARS_CANDIDATES = [
    "/usr/share/edk2/x64/OVMF_VARS.4m.fd",
    "/usr/share/edk2/x64/OVMF_VARS_4M.fd",
    "/usr/share/OVMF/OVMF_VARS_4M.fd",
    "/usr/share/edk2/x64/OVMF_VARS.fd",
    "/usr/share/OVMF/OVMF_VARS.fd",
    "/usr/share/ovmf/OVMF_VARS.fd",
    "/usr/share/qemu/OVMF_VARS.fd",
    "/usr/share/qemu/edk2-x86_64-vars.fd",
]

OVMF_SECBOOT_CODE_CANDIDATES = [
    "/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd",
    "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
    "/usr/share/OVMF/OVMF_CODE.secboot.fd",
    "/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd",
]


def log(msg: str) -> None:
    print(msg, flush=True)


def die_env(msg: str) -> "NoReturn":  # type: ignore[valid-type]
    log(f"error: {msg}")
    log("This is an environment/harness problem, not an image test failure.")
    sys.exit(2)


# --------------------------------------------------------------------------
# Result collection
# --------------------------------------------------------------------------


@dataclass
class Check:
    group: str
    name: str
    law: str
    ok: bool
    detail: str
    warn: bool = False


@dataclass
class Report:
    checks: list[Check] = field(default_factory=list)

    def add(self, group: str, name: str, law: str, ok: bool, detail: str,
            warn: bool = False) -> bool:
        self.checks.append(Check(group, name, law, ok, detail, warn))
        tag = "WARN" if (warn and ok) else ("PASS" if ok else "FAIL")
        log(f"  [{tag}] {name}: {detail}  ({law})")
        return ok

    def info(self, group: str, name: str, law: str, detail: str) -> None:
        log(f"  [info] {name}: {detail}  ({law})")

    def summary(self) -> int:
        failed = [c for c in self.checks if not c.ok]
        warns = [c for c in self.checks if c.ok and c.warn]
        for c in failed:
            log(f"FAILED: {c.group}/{c.name}: {c.detail} ({c.law})")
        log("")
        log(f"pyxisOS QEMU/OVMF verification: "
            f"{len(self.checks) - len(failed)} passed, {len(failed)} failed, "
            f"{len(warns)} warning(s)")
        return 1 if failed else 0


# --------------------------------------------------------------------------
# GPT parsing
# --------------------------------------------------------------------------


@dataclass
class Partition:
    index: int
    type_guid: str
    unique_guid: str
    first_lba: int
    last_lba: int
    attrs: int
    name: str

    @property
    def offset(self) -> int:
        return self.first_lba * SECTOR

    @property
    def size(self) -> int:
        return (self.last_lba - self.first_lba + 1) * SECTOR


def _canonical_guid(raw: bytes) -> str:
    time_low, time_mid, ver = struct.unpack_from("<IHH", raw, 0)
    return (f"{time_low:08x}-{time_mid:04x}-{ver:04x}-"
            f"{raw[8:10].hex()}-{raw[10:16].hex()}")


def parse_gpt(f) -> list[Partition]:
    """Parse the GPT partition table of a raw disk image (512-byte sectors)."""
    f.seek(SECTOR)
    header = f.read(SECTOR)
    if len(header) < 92 or header[:8] != b"EFI PART":
        raise ValueError("no GPT partition table found (is this a raw disk image?)")
    entry_lba = struct.unpack_from("<Q", header, 72)[0]
    num_entries = struct.unpack_from("<I", header, 80)[0]
    entry_size = struct.unpack_from("<I", header, 84)[0]
    if entry_size < 128 or entry_size > 1024:
        raise ValueError(f"implausible GPT entry size {entry_size}")
    f.seek(entry_lba * SECTOR)
    blob = f.read(num_entries * entry_size)
    parts = []
    for i in range(num_entries):
        e = blob[i * entry_size:(i + 1) * entry_size]
        if len(e) < 128 or e[0:16] == b"\x00" * 16:
            continue
        name = e[56:128].decode("utf-16le", errors="replace").rstrip("\x00")
        parts.append(Partition(
            index=i,
            type_guid=_canonical_guid(e[0:16]),
            unique_guid=_canonical_guid(e[16:32]),
            first_lba=struct.unpack_from("<Q", e, 32)[0],
            last_lba=struct.unpack_from("<Q", e, 40)[0],
            attrs=struct.unpack_from("<Q", e, 48)[0],
            name=name,
        ))
    if not parts:
        raise ValueError("GPT contains no partitions")
    return parts


def detect_root_image(f, part: Partition) -> str:
    """Return 'erofs'/'squashfs' if the partition holds such a root image."""
    f.seek(part.offset + EROFS_MAGIC_OFFSET)
    word = f.read(4)
    if len(word) == 4 and struct.unpack("<I", word)[0] == EROFS_MAGIC:
        return "erofs"
    f.seek(part.offset)
    magic = f.read(4)
    if magic in (SQUASHFS_MAGIC_LE, SQUASHFS_MAGIC_BE):
        return "squashfs"
    return ""


# --------------------------------------------------------------------------
# Read-only FAT12/16/32 parser (used to pull UKIs out of the ESP)
# --------------------------------------------------------------------------


class FatError(Exception):
    pass


class FatFs:
    """Minimal read-only FAT filesystem over a byte offset in a file."""

    def __init__(self, f, offset: int):
        self.f = f
        self.off = offset
        f.seek(offset)
        bpb = f.read(512)
        if len(bpb) < 512:
            raise FatError("short BPB")
        self.bps = struct.unpack_from("<H", bpb, 11)[0]
        self.spc = bpb[13]
        self.reserved = struct.unpack_from("<H", bpb, 14)[0]
        self.nfats = bpb[16]
        self.root_entries = struct.unpack_from("<H", bpb, 17)[0]
        tot16 = struct.unpack_from("<H", bpb, 19)[0]
        self.fatsz16 = struct.unpack_from("<H", bpb, 22)[0]
        self.tot32 = struct.unpack_from("<I", bpb, 32)[0]
        self.fatsz32 = struct.unpack_from("<I", bpb, 36)[0]
        self.root_cluster = struct.unpack_from("<I", bpb, 44)[0]
        if self.bps not in (512, 1024, 2048, 4096) or self.spc < 1:
            raise FatError("implausible BPB (not a FAT filesystem?)")
        self.total = tot16 or self.tot32
        self.fatsz = self.fatsz16 or self.fatsz32
        if self.total == 0 or self.fatsz == 0:
            raise FatError("degenerate FAT geometry")
        root_dir_sectors = ((self.root_entries * 32) + self.bps - 1) // self.bps
        first_data = self.reserved + self.nfats * self.fatsz + root_dir_sectors
        data_sectors = self.total - first_data
        if data_sectors <= 0:
            raise FatError("degenerate FAT geometry")
        self.clusters = data_sectors // self.spc
        if self.clusters >= 65525:
            self.fat_type = 32
        elif self.clusters >= 4085:
            self.fat_type = 16
        else:
            self.fat_type = 12
        self.fat_off = offset + self.reserved * self.bps
        self.root_off = offset + (self.reserved + self.nfats * self.fatsz) * self.bps
        self.data_off = offset + first_data * self.bps

    # -- FAT chain ---------------------------------------------------------

    def _next(self, c: int) -> int:
        f = self.f
        if self.fat_type == 32:
            f.seek(self.fat_off + c * 4)
            e = f.read(4)
            if len(e) < 4:
                raise FatError("short FAT read")
            return struct.unpack("<I", e)[0] & 0x0FFFFFFF
        if self.fat_type == 16:
            f.seek(self.fat_off + c * 2)
            e = f.read(2)
            if len(e) < 2:
                raise FatError("short FAT read")
            return struct.unpack("<H", e)[0]
        # FAT12: entries straddle byte boundaries.
        f.seek(self.fat_off + (c * 3) // 2)
        e = f.read(2)
        if len(e) < 2:
            raise FatError("short FAT read")
        v = struct.unpack("<H", e)[0]
        return (v >> 4) if (c & 1) else (v & 0x0FFF)

    def _is_eoc(self, c: int) -> bool:
        if self.fat_type == 32:
            return c >= 0x0FFFFFF8
        if self.fat_type == 16:
            return c >= 0xFFF8
        return c >= 0xFF8

    def _chain(self, c: int, cap: int = 1_000_000) -> list[int]:
        # The FAT entry of a listed cluster points to the *next* cluster; the
        # start cluster itself is always part of the chain even if its entry
        # is already end-of-chain (e.g. a one-cluster file or the FAT32 root).
        out, seen = [], set()
        cur = c
        while cur >= 2 and cur not in seen and len(out) < cap:
            seen.add(cur)
            out.append(cur)
            nxt = self._next(cur)
            if self._is_eoc(nxt):
                break
            cur = nxt
        if len(out) >= cap:
            raise FatError("FAT cluster chain too long")
        return out

    def _cluster(self, c: int) -> bytes:
        self.f.seek(self.data_off + (c - 2) * self.spc * self.bps)
        data = self.f.read(self.spc * self.bps)
        if len(data) < self.spc * self.bps:
            raise FatError("short cluster read")
        return data

    # -- directories -------------------------------------------------------

    def _read_dir_blob(self, handle) -> bytes:
        """handle: ('root',) for the root dir, ('cl', n) for a dir cluster."""
        kind = handle[0]
        if kind == "root":
            if self.fat_type == 32:
                chunks = [self._cluster(c) for c in self._chain(self.root_cluster)]
                return b"".join(chunks)
            n = self.root_entries * 32
            self.f.seek(self.root_off)
            blob = self.f.read(n)
            if len(blob) < n:
                raise FatError("short root directory read")
            return blob
        return b"".join(self._cluster(c) for c in self._chain(handle[1]))

    def _entries(self, handle) -> list[dict]:
        blob = self._read_dir_blob(handle)
        out, lfn = [], {}
        for i in range(0, len(blob), 32):
            e = blob[i:i + 32]
            if len(e) < 32:
                break
            if e[0] == 0x00:
                break
            if e[0] == 0xE5:
                lfn.clear()
                continue
            attr = e[11]
            if attr == 0x0F:  # long-file-name fragment
                seq = e[0] & 0x1F
                raw = e[1:11] + e[14:26] + e[28:32]
                try:
                    txt = raw.decode("utf-16le").rstrip("\uffff\x00")
                except UnicodeDecodeError:
                    txt = ""
                lfn[seq] = txt
                continue
            if attr & 0x08:  # volume label
                lfn.clear()
                continue
            if lfn:
                name = "".join(lfn[k] for k in sorted(lfn) if k in lfn)
                lfn.clear()
            else:
                base = e[0:8].decode("latin-1").rstrip()
                ext = e[8:11].decode("latin-1").rstrip()
                name = f"{base}.{ext}" if ext else base
            cluster = struct.unpack_from("<H", e, 26)[0]
            if self.fat_type == 32:
                cluster |= struct.unpack_from("<H", e, 20)[0] << 16
            out.append({
                "name": name,
                "dir": bool(attr & 0x10),
                "cluster": cluster,
                "size": struct.unpack_from("<I", e, 28)[0],
            })
        return out

    def _handle_for(self, entry: dict):
        if self.fat_type == 32:
            return ("cl", entry["cluster"])
        return ("cl", entry["cluster"])

    def listdir(self, path: str) -> list[dict]:
        handle = ("root",)
        comps = [c for c in path.replace("\\", "/").split("/") if c]
        for comp in comps:
            match = next((e for e in self._entries(handle)
                          if e["name"].lower() == comp.lower() and e["dir"]), None)
            if match is None:
                raise FatError(f"no such directory: {path}")
            handle = self._handle_for(match)
        return self._entries(handle)

    def read_file(self, path: str) -> bytes:
        comps = [c for c in path.replace("\\", "/").split("/") if c]
        if not comps:
            raise FatError("path is a directory")
        handle = ("root",)
        for comp in comps[:-1]:
            match = next((e for e in self._entries(handle)
                          if e["name"].lower() == comp.lower() and e["dir"]), None)
            if match is None:
                raise FatError(f"no such directory component: {comp}")
            handle = self._handle_for(match)
        leaf = next((e for e in self._entries(handle)
                     if e["name"].lower() == comps[-1].lower() and not e["dir"]), None)
        if leaf is None:
            raise FatError(f"no such file: {path}")
        if leaf["size"] == 0:
            return b""
        chunks = [self._cluster(c) for c in self._chain(leaf["cluster"])]
        return b"".join(chunks)[:leaf["size"]]


def scan_esp_ukis(f, esp: Partition) -> list[str]:
    """Recursively list *.efi files on the ESP that look like UKIs."""
    fat = FatFs(f, esp.offset)
    found = []

    def walk(handle_path: str, handle) -> None:
        for e in fat._entries(handle):
            child = f"{handle_path}/{e['name']}"
            if e["dir"]:
                walk(child, fat._handle_for(e))
            elif e["name"].lower().endswith(".efi"):
                found.append(child)

    walk("", ("root",))
    ukis = []
    for p in found:
        try:
            data = fat.read_file(p)
        except FatError:
            continue
        try:
            if ".linux" in pe_section_table(data):
                ukis.append(p)
        except ValueError:
            continue
    # Deterministic preference: the removable-media path, then EFI/Linux/*.
    def rank(p: str) -> tuple[int, str]:
        low = p.lower()
        if low.endswith("/efi/boot/bootx64.efi"):
            return (0, low)
        if "/efi/linux/" in low:
            return (1, low)
        return (2, low)
    return sorted(ukis, key=rank)


# --------------------------------------------------------------------------
# PE section extraction (UKIs are PE files: .linux/.initrd/.cmdline/...)
# --------------------------------------------------------------------------


def pe_section_table(data: bytes) -> list[str]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("not a PE file (no MZ header)")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("not a PE file (bad PE signature)")
    nsections = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    table = e_lfanew + 24 + opt_size
    if table + nsections * 40 > len(data):
        raise ValueError("truncated PE section table")
    names = []
    for i in range(nsections):
        e = data[table + i * 40:table + i * 40 + 40]
        names.append(e[0:8].rstrip(b"\x00").decode("latin-1"))
    return names


def pe_sections(data: bytes) -> dict[str, bytes]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("not a PE file (no MZ header)")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("not a PE file (bad PE signature)")
    nsections = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    table = e_lfanew + 24 + opt_size
    if table + nsections * 40 > len(data):
        raise ValueError("truncated PE section table")
    out = {}
    for i in range(nsections):
        e = data[table + i * 40:table + i * 40 + 40]
        name = e[0:8].rstrip(b"\x00").decode("latin-1")
        vsize = struct.unpack_from("<I", e, 8)[0]
        rawsz = struct.unpack_from("<I", e, 16)[0]
        rawptr = struct.unpack_from("<I", e, 20)[0]
        n = min(vsize, rawsz) if 0 < vsize <= rawsz else rawsz
        if rawptr + n > len(data):
            n = max(0, len(data) - rawptr)
        out[name] = data[rawptr:rawptr + n]
    return out


def ukify_sections(data: bytes) -> dict[str, bytes]:
    """Extract UKI sections, trimming NUL padding from text sections."""
    secs = pe_sections(data)
    for key in (".cmdline", ".uname", ".osrel"):
        if key in secs:
            secs[key] = secs[key].rstrip(b"\x00")
    return secs


# --------------------------------------------------------------------------
# Serial console driver (QEMU chardev unix socket)
# --------------------------------------------------------------------------


class SerialConsole:
    def __init__(self, sock_path: str, connect_timeout: float = 30.0):
        deadline = time.monotonic() + connect_timeout
        last_err = None
        while True:
            try:
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.connect(sock_path)
                break
            except OSError as e:
                last_err = e
                self.sock.close()
                if time.monotonic() > deadline:
                    raise TimeoutError(f"cannot connect to serial socket: {last_err}")
                time.sleep(0.25)
        self.sock.setblocking(False)
        self.buf = bytearray()
        self.lock = threading.Lock()
        self.data_evt = threading.Event()
        self.closed = False
        self.reader = threading.Thread(target=self._read_loop, daemon=True)
        self.reader.start()

    def _read_loop(self) -> None:
        while not self.closed:
            try:
                chunk = self.sock.recv(65536)
            except BlockingIOError:
                time.sleep(0.02)
                continue
            except OSError:
                break
            if not chunk:
                break
            with self.lock:
                self.buf += chunk
            self.data_evt.set()

    def send(self, text: str) -> None:
        self.sock.sendall(text.encode("utf-8", "replace"))

    def send_paced(self, text: str, line_delay: float = 0.12) -> None:
        """Send a script line by line: a bulk write into the emulated UART
        corrupts tty input (doubled/dropped characters) while the shell is
        still executing earlier lines of the paste."""
        for line in text.splitlines():
            self.sock.sendall(line.encode("utf-8", "replace") + b"\n")
            time.sleep(line_delay)

    def expect(self, pattern: re.Pattern, timeout: float,
               from_pos: int = 0) -> tuple[int, "re.Match"]:
        """Wait until `pattern` matches the transcript at/after from_pos.

        Returns (end_position_of_match, match). Raises TimeoutError.
        """
        deadline = time.monotonic() + timeout
        pos = from_pos
        while True:
            with self.lock:
                m = pattern.search(self.buf, pos)
                if m:
                    return m.end(), m
            if time.monotonic() > deadline:
                raise TimeoutError(f"timed out waiting for {pattern.pattern!r}")
            self.data_evt.wait(0.5)
            self.data_evt.clear()

    def clean(self) -> bytes:
        with self.lock:
            return ANSI_RE.sub(b"", bytes(self.buf))

    def raw(self) -> bytes:
        with self.lock:
            return bytes(self.buf)

    def close(self) -> None:
        self.closed = True
        try:
            self.sock.close()
        except OSError:
            pass


class SerialFile:
    """The console of a boot that is only watched: QEMU writes it to a file.

    A socket is full after some 280 single bytes, and the firmware gives up
    on the rest of a line as soon as the port is busy. It draws shim's error
    box faster than SerialConsole reads, so the message could get lost. A
    file never makes it wait."""

    def __init__(self, path: str):
        self.path = path

    def raw(self) -> bytes:
        with open(self.path, "rb") as f:
            return f.read()

    def clean(self) -> bytes:
        return ANSI_RE.sub(b"", self.raw())

    def close(self) -> None:
        pass


# --------------------------------------------------------------------------
# QEMU / OVMF plumbing
# --------------------------------------------------------------------------


@dataclass
class VMSpec:
    image: str
    kernel: str
    initrd: str
    append: str
    ovmf_code: str
    ovmf_vars: str
    workdir: str
    accel: str
    cpu: str
    memory_mb: int
    smp: int
    netdev_user: bool
    no_reboot: bool
    usb_stick: str = ""
    # Attach the image as a USB stick (test 9) instead of a virtio disk.
    boot_usb: bool = False
    # Test 8: SMM + secure pflash, so the guest cannot write the varstore
    # behind the firmware's back (the Secure Boot keys are real).
    secure_boot: bool = False
    # Throwaway writes to the disk (QEMU's temporary overlay).
    snapshot: bool = False
    # QMP socket for screendumps (test 8, probe reference picture).
    qmp: bool = False
    # Nothing is typed into this boot, and no byte of its console may get lost.
    serial_file: bool = False
    smbios: tuple = ()
    # "qcow2" for the tamper test's overlay on top of the shipped image.
    image_format: str = "raw"
    # C4: an emulated TPM 2.0 (swtpm) with its state in this directory.
    tpm_state: str = ""
    # H4: an emulated Intel IOMMU, so the probe sees DMA remapping in use.
    iommu: bool = False


def tpm_socket(spec: VMSpec) -> str:
    return os.path.join(spec.tpm_state, "swtpm.sock")


def start_swtpm(spec: VMSpec, log_path: str) -> "subprocess.Popen | None":
    """swtpm for one VM: a fresh TPM 2.0 (sha256 PCR bank) per run."""
    if not spec.tpm_state:
        return None
    if shutil.which("swtpm") is None:
        die_env("the C4 phrase tests need swtpm on the host (pacman -S swtpm)")
    os.makedirs(spec.tpm_state, mode=0o700, exist_ok=True)
    sock = tpm_socket(spec)
    if os.path.exists(sock):
        os.unlink(sock)
    proc = subprocess.Popen(
        ["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={spec.tpm_state}",
         "--ctrl", f"type=unixio,path={sock}", "--log", f"file={log_path},level=1"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 10
    while not os.path.exists(sock):
        if proc.poll() is not None or time.monotonic() > deadline:
            die_env(f"swtpm did not start; see {log_path}")
        time.sleep(0.1)
    return proc


def qemu_cmd(spec: VMSpec, serial: str, qmp_sock: str = "") -> list[str]:
    """QEMU arguments (without the binary name) for one verification boot.

    `serial` is the path of the console's socket, or of its file with
    spec.serial_file. With an empty spec.kernel the firmware boots the disk
    itself."""
    cmd = [
        "-machine", "q35,smm=on" if spec.secure_boot else "q35",
        "-accel", spec.accel,
        "-cpu", spec.cpu,
        "-nodefaults",
        "-display", "none",
        "-monitor", "none",
        "-m", str(spec.memory_mb),
        "-smp", str(spec.smp),
        "-drive", f"if=pflash,format=raw,readonly=on,file={spec.ovmf_code}",
        "-drive", f"if=pflash,format=raw,file={spec.ovmf_vars}",
    ]
    if spec.secure_boot:
        cmd += ["-global", "driver=cfi.pflash01,property=secure,value=on"]
    if spec.iommu:
        # Before any PCI device, so every one of them sits behind it.
        cmd += ["-device", "intel-iommu"]
    if spec.kernel:
        cmd += ["-kernel", spec.kernel]
        if spec.initrd:
            cmd += ["-initrd", spec.initrd]
        if spec.append:
            cmd += ["-append", spec.append]
    snap = ",snapshot=on" if spec.snapshot else ""
    if spec.boot_usb or spec.usb_stick:
        cmd += ["-device", "qemu-xhci,id=xhci"]
    if spec.boot_usb:
        # The pyxisOS stick itself (test 9). readonly=on: pyxisOS must never
        # write its own boot medium. id=pxboot is what QMP device_del pulls.
        cmd += [
            "-drive", f"file={spec.image},format={spec.image_format},if=none,"
                      f"id=hd0,readonly=on{snap}",
            "-device", "usb-storage,bus=xhci.0,drive=hd0,id=pxboot,removable=on,"
                       "serial=pxvboot",
        ]
    else:
        cmd += [
            "-drive", f"file={spec.image},format={spec.image_format},if=none,id=hd0{snap}",
            "-device", "virtio-blk-pci,drive=hd0",
        ]
    cmd += [
        # DRM device for cage (test 6); -display none keeps it headless.
        "-device", "virtio-gpu-pci",
        "-chardev", (f"file,id=ser0,path={serial}" if spec.serial_file else
                     f"socket,id=ser0,path={serial},server=on,wait=off"),
        "-serial", "chardev:ser0",
    ]
    if spec.tpm_state:
        cmd += ["-chardev", f"socket,id=chrtpm,path={tpm_socket(spec)}",
                "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
                "-device", "tpm-tis,tpmdev=tpm0"]
    if spec.netdev_user:
        cmd += ["-netdev", "user,id=n0", "-device", "e1000,netdev=n0"]
    if spec.usb_stick:
        # Removable FAT stick for test 7. readonly=on: the guest must never
        # be able to write it, whatever the mount says.
        cmd += [
            "-drive", f"if=none,id=pxstick,format=raw,readonly=on,file={spec.usb_stick}",
            "-device", "usb-storage,bus=xhci.0,drive=pxstick,removable=on,serial=pxvstick",
        ]
    for value in spec.smbios:
        cmd += ["-smbios", value]
    if qmp_sock:
        cmd += ["-qmp", f"unix:{qmp_sock},server=on,wait=off"]
    if spec.no_reboot:
        cmd += ["-no-reboot"]
    return cmd


class QmpError(Exception):
    pass


class Qmp:
    """Minimal QMP client (one command at a time, events skipped)."""

    def __init__(self, sock_path: str, connect_timeout: float = 30.0):
        deadline = time.monotonic() + connect_timeout
        while True:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                self.sock.connect(sock_path)
                break
            except OSError as e:
                self.sock.close()
                if time.monotonic() > deadline:
                    raise TimeoutError(f"cannot connect to QMP socket: {e}")
                time.sleep(0.25)
        self.sock.settimeout(30)
        self.rfile = self.sock.makefile("rb")
        self._read()  # greeting
        self.command("qmp_capabilities")

    def _read(self) -> dict:
        import json
        while True:
            line = self.rfile.readline()
            if not line:
                raise QmpError("QMP connection closed")
            msg = json.loads(line)
            if "event" not in msg:
                return msg

    def command(self, name: str, **args) -> object:
        import json
        req = {"execute": name}
        if args:
            req["arguments"] = args
        self.sock.sendall(json.dumps(req).encode() + b"\n")
        msg = self._read()
        if "error" in msg:
            raise QmpError(f"{name}: {msg['error']}")
        return msg.get("return")

    def close(self) -> None:
        try:
            self.rfile.close()
            self.sock.close()
        except OSError:
            pass


@dataclass
class Screen:
    """Summary of one QMP screendump (PPM, P6)."""
    width: int
    height: int
    colors: int        # distinct colours in a sample of the pixels
    lit: float         # share of sampled pixels that are not near-black
    notice: float = 0.0  # share in the boot-trust notice colour

    @staticmethod
    def from_ppm(data: bytes) -> "Screen":
        fields: list[bytes] = []
        pos = 0
        while len(fields) < 4:
            while pos < len(data) and data[pos:pos + 1].isspace():
                pos += 1
            if data[pos:pos + 1] == b"#":
                pos = data.index(b"\n", pos)
                continue
            end = pos
            while end < len(data) and not data[end:end + 1].isspace():
                end += 1
            fields.append(data[pos:end])
            pos = end
        if fields[0] != b"P6" or fields[3] != b"255":
            raise ValueError("not an 8-bit P6 PPM")
        width, height = int(fields[1]), int(fields[2])
        pixels = data[pos + 1:pos + 1 + width * height * 3]
        if len(pixels) != width * height * 3:
            raise ValueError("short PPM")
        seen: set[bytes] = set()
        lit = total = amber = 0
        nr, ng, nb = BOOT_NOTICE_RGB
        # Every 7th pixel: an odd stride so text columns do not alias.
        for i in range(0, len(pixels) - 2, 3 * 7):
            px = pixels[i:i + 3]
            seen.add(px)
            total += 1
            if max(px) > 24:
                lit += 1
            if (abs(px[0] - nr) <= 8 and abs(px[1] - ng) <= 8
                    and abs(px[2] - nb) <= 8):
                amber += 1
        return Screen(width, height, len(seen), lit / max(total, 1),
                      amber / max(total, 1))

    def looks_like_ui(self) -> bool:
        """A rendered Flutter UI, not firmware, shim or kernel text.

        Firmware, MokManager and the kernel console draw a few flat colours
        on black; the UI is antialiased and fills the screen.
        """
        return self.colors >= UI_MIN_COLORS and self.lit >= UI_MIN_LIT

    def shows_notice(self) -> bool:
        """The LAW-04.5 "this PC did not verify pyxisOS" notice is on screen
        (app/lib/platform/pyxis_os.dart, kBootNoticeColor)."""
        return self.notice >= NOTICE_MIN_SHARE

    def __str__(self) -> str:
        return (f"{self.width}x{self.height}, {self.colors} colours, "
                f"{self.lit:.0%} lit, {self.notice:.1%} notice colour")


# Thresholds for Screen.looks_like_ui (calibrated on the probe boot, whose
# reference screendump is logged as "UI reference").
UI_MIN_COLORS = 64
UI_MIN_LIT = 0.30
# kBootNoticeColor in app/lib/platform/pyxis_os.dart; keep both in step. The
# notice is about 400x90 px of 1280x800, so ~3.5% of the screen.
BOOT_NOTICE_RGB = (0xF5, 0xA5, 0x24)
NOTICE_MIN_SHARE = 0.01


# --------------------------------------------------------------------------
# Harness shell for the -kernel boots (the image masks debug-shell.service)
# --------------------------------------------------------------------------

HARNESS_SHELL_UNIT = """[Unit]
Description=pyxisOS QEMU gate root shell on ttyS0 (gate boots only)
DefaultDependencies=no
IgnoreOnIsolate=yes
ConditionPathExists=/dev/ttyS0
# Real root only: an initrd daemon-reload (e.g. after the emergency target
# in a failed verity boot) would otherwise start it from /run in the initrd.
ConditionPathExists=!/etc/initrd-release

[Service]
# S1.4: the image has no shell or Python. The gate's own bash and python3
# (saved by mkosi.postinst from the same build) ride in this archive and
# land in /run/pxv-gate; argv[0] "sh" keeps bash in POSIX mode as before.
Environment=TERM=linux PATH=/run/pxv-gate:/usr/local/sbin:/usr/local/bin:/usr/bin
ExecStart=@/run/pxv-gate/bash sh
Restart=always
RestartSec=0
StandardInput=tty
TTYPath=/dev/ttyS0
TTYReset=yes
TTYVHangup=yes
KillMode=process
IgnoreSIGPIPE=no
KillSignal=SIGHUP
"""
HARNESS_STAGE_UNIT = """[Unit]
Description=pyxisOS QEMU gate: hand the gate shell to the real root
DefaultDependencies=no
Before=initrd.target initrd-switch-root.target
ConditionPathExists=/etc/initrd-release

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/systemd-tmpfiles --create /pxv-gate/stage.conf
"""
# /run survives switch-root; the real root's PID1 loads units from
# /run/systemd/system when it re-executes.
HARNESS_TMPFILES = """d /run/systemd/system/sysinit.target.wants 0755 root root -
C /run/systemd/system/pxv-shell.service - - - - /pxv-gate/pxv-shell.service
L /run/systemd/system/sysinit.target.wants/pxv-shell.service - - - - ../pxv-shell.service
"""


def cpio_newc(entries: list[tuple[str, int, bytes]]) -> bytes:
    """An uncompressed newc archive of (path, mode, data) entries; symlink
    data is the link target."""
    out = bytearray()

    def add(name: str, mode: int, data: bytes, ino: int) -> None:
        nb = name.encode() + b"\0"
        out.extend(b"070701" + b"".join(b"%08X" % v for v in (
            ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nb), 0)))
        out.extend(nb)
        out.extend(b"\0" * (-len(out) % 4))
        out.extend(data)
        out.extend(b"\0" * (-len(out) % 4))

    for ino, (name, mode, data) in enumerate(entries, start=1):
        add(name, mode, data, ino)
    add("TRAILER!!!", 0, b"", 0)
    out.extend(b"\0" * (-len(out) % 512))
    return bytes(out)


# S1.4: the programs the gate needs and the image no longer ships.
GATE_TOOLS = ("bash", "python3")
GATE_TOOLS_DIR = "pyxisos-gate-tools"


def gate_tools(image: str) -> tuple[tuple[str, bytes], ...]:
    """bash and python3 from the build that made `image` (mkosi.postinst
    saves them next to it). The guest's libraries are the same build's."""
    tools_dir = os.path.join(os.path.dirname(os.path.realpath(image)), GATE_TOOLS_DIR)
    out = []
    for name in GATE_TOOLS:
        path = os.path.join(tools_dir, name)
        if not os.path.isfile(path):
            die_env(f"{path} is missing: rebuild the image with "
                    f"scripts/build-image.sh (mkosi.postinst saves the gate's tools)")
        with open(path, "rb") as f:
            out.append((name, f.read()))
    return tuple(out)


def harness_initrd_archive(extra: tuple[tuple[str, bytes], ...] = ()) -> bytes:
    """`extra` files go to /pxv-gate/<name> and are copied to
    /run/pxv-gate/<name>, which survives switch-root."""
    d, f, l, x = 0o040755, 0o100644, 0o120777, 0o100755
    tmpfiles = HARNESS_TMPFILES
    if extra:
        tmpfiles += "d /run/pxv-gate 0755 root root -\n" + "".join(
            f"C /run/pxv-gate/{name} - - - - /pxv-gate/{name}\n" for name, _ in extra)
    return cpio_newc([
        ("etc", d, b""),
        ("etc/systemd", d, b""),
        ("etc/systemd/system", d, b""),
        ("etc/systemd/system/initrd.target.wants", d, b""),
        ("etc/systemd/system/pxv-gate-stage.service", f,
         HARNESS_STAGE_UNIT.encode()),
        ("etc/systemd/system/initrd.target.wants/pxv-gate-stage.service", l,
         b"../pxv-gate-stage.service"),
        ("pxv-gate", d, b""),
        ("pxv-gate/pxv-shell.service", f, HARNESS_SHELL_UNIT.encode()),
        ("pxv-gate/stage.conf", f, tmpfiles.encode()),
    ] + [(f"pxv-gate/{name}", x if name in GATE_TOOLS else f, data)
         for name, data in extra])


def write_harness_initrd(shipped_initrd: str, dest: str,
                         extra: tuple[tuple[str, bytes], ...] = ()) -> None:
    """The shipped initrd followed by the harness archive.  The kernel
    unpacks concatenated archives in order (compressed or not); zero
    padding in between is skipped."""
    with open(shipped_initrd, "rb") as src, open(dest, "wb") as out:
        shutil.copyfileobj(src, out)
        pad = -out.tell() % 4
        out.write(b"\0" * pad + harness_initrd_archive(extra))


# QEMU's own overhead on top of the guest RAM, plus room for the host.
HOST_MEMORY_MARGIN_MB = 512


def host_memory_available_mb() -> int:
    with open("/proc/meminfo") as f:
        for line in f:
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) // 1024
    return 0


def require_host_memory(memory_mb: int, tag: str) -> None:
    """A guest that does not fit stalls in the firmware (black screen, no
    serial output) until the host OOM killer ends QEMU, which looked like a
    boot failure of the image. Refuse to start instead. Waits up to 30 s,
    since the previous VM may still be releasing its memory."""
    need = memory_mb + HOST_MEMORY_MARGIN_MB
    deadline = time.monotonic() + 30
    while True:
        have = host_memory_available_mb()
        if have >= need:
            return
        if time.monotonic() > deadline:
            die_env(f"the {tag} VM needs {memory_mb} MiB of guest RAM plus "
                    f"{HOST_MEMORY_MARGIN_MB} MiB for QEMU, but the host has "
                    f"only {have} MiB available (MemAvailable); close other "
                    f"programs and run the gate again")
        time.sleep(1)


class VM:
    def __init__(self, spec: VMSpec, tag: str, logdir: str,
                 qemu_bin: str, qemu_log_prefix: str):
        require_host_memory(spec.memory_mb, tag)
        self.spec = spec
        self.serial = os.path.join(
            spec.workdir, f"serial-{tag}.{'out' if spec.serial_file else 'sock'}")
        self.qmp_sock = (os.path.join(spec.workdir, f"qmp-{tag}.sock")
                         if spec.qmp else "")
        self.qemu_log = os.path.join(logdir, f"qemu-{qemu_log_prefix}.log")
        # Fresh NVRAM per boot: a reused vars file could carry boot entries
        # from a previous VM run.
        vars_copy = os.path.join(spec.workdir, f"ovmf-vars-{tag}.fd")
        shutil.copyfile(spec.ovmf_vars, vars_copy)
        run_spec = VMSpec(**{**spec.__dict__, "ovmf_vars": vars_copy})
        self.swtpm = start_swtpm(spec, os.path.join(logdir, f"swtpm-{tag}.log"))
        cmd = [qemu_bin] + qemu_cmd(run_spec, self.serial, self.qmp_sock)
        log(f"  starting QEMU ({tag}): {os.path.basename(qemu_bin)} "
            f"machine=q35 accel={spec.accel} disk={os.path.basename(spec.image)}")
        self.log_fh = open(self.qemu_log, "wb")
        self.proc = subprocess.Popen(
            cmd, stdout=self.log_fh, stderr=subprocess.STDOUT,
            env={**os.environ, "LANG": "C"},
        )
        self.tag = tag
        self.qmp = None
        try:
            if spec.serial_file:
                # QEMU makes it at its start; a boot that ends earlier has none.
                open(self.serial, "ab").close()
                self.console = SerialFile(self.serial)
            else:
                self.console = SerialConsole(self.serial)
            self.qmp = Qmp(self.qmp_sock) if self.qmp_sock else None
        except (TimeoutError, OSError) as e:
            raise OSError(f"{e}; {self.end_early()}") from e

    def end_early(self) -> str:
        """Stops a QEMU that did not come up. Says how it ended by itself, if
        it did: a crash leaves nothing in its log."""
        try:
            status = self.proc.wait(5)
            how = (f"QEMU was killed by {signal.Signals(-status).name}"
                   if status < 0 else f"QEMU exited with status {status}")
        except subprocess.TimeoutExpired:
            how = "QEMU is running but does not answer"
            self.proc.kill()
            self.proc.wait(10)
        if self.swtpm is not None:
            self.swtpm.kill()
        self.log_fh.close()
        return how

    def alive(self) -> bool:
        return self.proc.poll() is None

    def screendump(self, path: str) -> "Screen | None":
        """The guest display now, or None if QMP cannot provide it."""
        if self.qmp is None or not self.alive():
            return None
        try:
            self.qmp.command("screendump", filename=path)
            with open(path, "rb") as f:
                return Screen.from_ppm(f.read())
        except (OSError, ValueError, QmpError):
            return None

    def stop(self) -> None:
        try:
            self.console.close()
        except Exception:
            pass
        if self.qmp is not None:
            self.qmp.close()
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(10)
        if self.swtpm is not None and self.swtpm.poll() is None:
            self.swtpm.terminate()
            try:
                self.swtpm.wait(10)
            except subprocess.TimeoutExpired:
                self.swtpm.kill()
        self.log_fh.close()


DEBUG_SHELL_MARKER = re.compile(
    rb"servicename=pxv-shell\.service|sh-[0-9][0-9.]*# ")
PONG = re.compile(rb"[\r\n]PXV_PONG_READY")


def wait_for_debug_shell(con: SerialConsole, timeout: float,
                         from_pos: int = 0) -> bool:
    """Wait for the debug shell without ever touching the serial input.

    Sending bytes while OVMF is handing control to the fw_cfg kernel (or
    while the kernel is in early init) empirically freezes the boot, so the
    shell is first detected passively: systemd 262 emits OSC 3008 telemetry
    naming debug-shell.service, and the shell itself prints its prompt.
    Only then is a round trip attempted to prove the shell reads input.
    `from_pos` skips an earlier boot's transcript (the F6 power cut).
    """
    try:
        pos, _ = con.expect(DEBUG_SHELL_MARKER, timeout=timeout, from_pos=from_pos)
    except TimeoutError:
        return False
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            con.send("\necho PXV_PONG_READY\n")
        except OSError:
            return False
        try:
            _, _ = con.expect(PONG, timeout=12, from_pos=pos)
            return True
        except TimeoutError:
            continue
    return False


# --------------------------------------------------------------------------
# Guest-side probe script (runs in the debug shell on ttyS0)
# --------------------------------------------------------------------------


# Diagnostics for a crashing UI (--ui-debug). A runtime drop-in under /run
# only (the shipped unit is not changed) turns on GLib and glycin debug output
# and stops restarts, then dumps everything the `pyxis` user logged (also
# what a process outside the unit would log; since M1 there should be none).
UI_DEBUG_SCRIPT = """D=/run/systemd/system/pyxis-ui.service.d; mkdir -p $D
printf '[Service]\\nEnvironment=G_MESSAGES_DEBUG=all RUST_LOG=glycin_core=debug\\nRestart=no\\n' > $D/50-debug.conf
systemctl daemon-reload; systemctl stop pyxis-ui.service; systemctl reset-failed pyxis-ui.service; systemctl start pyxis-ui.service; sleep 30
echo PXV_UIDBG1_BEGIN
systemctl is-active pyxis-ui.service; systemctl show -p Result,ExecMainStatus pyxis-ui.service
journalctl -b _UID=$(id -u pyxis) --no-pager -o short-monotonic -n 150
find /run/pyxis-ui -maxdepth 4 2>&1 | head -40
echo PXV_UIDBG1_END
"""


# Test 7 (C1 + F4). Talks to sysd.sock with python3 from the image (bash has no
# AF_UNIX client). The stick is made by make_usb_stick(): FAT volume id
# 1234-ABCD, one file HELLO.TXT, no partition table (a "superfloppy", as many
# real sticks are). Every process owned by pyxis before the lock must be gone
# afterwards (LAW-07.4 b), including the PAM user manager (M1).
STICK_UUID = "1234-ABCD"
STICK_TEXT = "pxv-stick-ok"
# The probe boots from one stick holding pyxisOS and a vault partition, made
# by scripts/make-stick.sh (LAW-03.6); this file sits in its vault partition.
SAME_STICK_TEXT = "pxv-same-stick-ok"
# H6: run a program in the UI's mount namespace as `pyxis`. That namespace
# is noexec outside cage, /opt/pyxis and /usr/lib, so the program is opened
# in the host namespace first and run from that fd (fexecve: the noexec check
# is the host mount's). The UI itself has no such fds. An fd of the gate's
# vault CLI is passed on as PXV_CLI_FD for programs that run it in turn.
# Usage: python3 pxv-uienter.py <ui pid> <absolute program path> [args...]
UI_ENTER_PY = """import os, pwd, sys
pid, argv = int(sys.argv[1]), sys.argv[2:]
pw = pwd.getpwnam("pyxis")
prog = os.open(argv[0], os.O_RDONLY)
if os.path.exists("/run/pxv-cli/pyxis"):
    cli = os.open("/run/pxv-cli/pyxis", os.O_RDONLY)
    os.set_inheritable(cli, True)
    os.environ["PXV_CLI_FD"] = str(cli)
os.setns(os.open("/proc/%d/ns/mnt" % pid, os.O_RDONLY), os.CLONE_NEWNS)
os.chdir("/")
os.setgroups([pw.pw_gid])
os.setgid(pw.pw_gid)
os.setuid(pw.pw_uid)
os.execve(prog, argv, os.environ)
"""


PANIC_SCRIPT = """cat > /run/pxv-uienter.py <<'PXVUE'
__UI_ENTER__PXVUE
cat > /run/pxv-sysd.py <<'PXVPY'
import json, socket, sys
def call(req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(120)
    s.connect("/run/pyxis/sysd.sock")
    s.sendall((json.dumps(req) + "\\n").encode())
    buf = b""
    while not buf.endswith(b"\\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf) if buf.strip() else {}
def word(value):
    return str(value).replace(" ", "_")
def stick(serial):
    devs = call({"op": "usb_storage_list"}).get("devices", [])
    hit = [d for d in devs if d.get("serial") == serial]
    return hit[0] if hit else None
def state(dev):
    return "missing" if dev is None else ("allowed" if dev["allowed"] else "blocked")
if sys.argv[1] == "usb":
    print("PXV_DIAG usb_list=" + json.dumps(call({"op": "usb_storage_list"})))
    dev = stick("pxvstick")
    print("PXV_KV usb_stick_before=" + state(dev))
    print("PXV_KV usb_boot_state=" + state(stick("pxvboot")))
    open("/run/pxv-stick-id", "w").write(str(dev["id"]) if dev else "0")
elif sys.argv[1] == "allow":
    r = call({"op": "usb_storage_allow", "id": int(sys.argv[2])})
    print("PXV_KV usb_allow_result=" + word(r.get("result")) + ":" + word(r.get("message", "")))
elif sys.argv[1] == "state":
    print("PXV_KV usb_stick_" + sys.argv[2] + "=" + state(stick("pxvstick")))
    print("PXV_KV usb_boot_" + sys.argv[2] + "=" + state(stick("pxvboot")))
elif sys.argv[1] == "boot":
    dev = stick("pxvboot")
    r = call({"op": "usb_storage_allow", "id": dev["id"]}) if dev else {}
    print("PXV_KV same_allow=" + word(r.get("result")) + ":" + word(r.get("message", "")))
elif sys.argv[1] == "same":
    disk, esp, vault = sys.argv[2:5]
    listing = call({"op": "devices_list"}).get("devices", [])
    on = [d["device"] + ":" + str(d.get("filesystem")) for d in listing
          if d["device"].startswith(disk)] if disk != "/dev/" else []
    print("PXV_KV same_listed=" + (",".join(on) or "none"))
    r = call({"op": "device_mount", "device": esp}) if esp else {}
    print("PXV_KV same_esp_mount=" + word(r.get("result")) + ":" + word(r.get("message", "")))
    r = call({"op": "device_mount", "device": disk}) if disk != "/dev/" else {}
    print("PXV_KV same_disk_mount=" + word(r.get("result")) + ":" + word(r.get("message", "")))
    r = call({"op": "device_mount", "device": vault}) if vault else {}
    point = r.get("mount_point", "")
    print("PXV_KV same_vault_mount=" + word(r.get("result")) + ":" + word(r.get("message", "")))
    opts = "none"
    for line in open("/proc/self/mountinfo"):
        f = line.split()
        if point and f[4] == point:
            opts = f[5]
    print("PXV_KV same_vault_opts=" + opts)
    try:
        print("PXV_KV same_vault_content=" + word(open(point + "/PXVAULT.TXT").read().strip()))
    except OSError:
        print("PXV_KV same_vault_content=none")
elif sys.argv[1] == "mount":
    listing = call({"op": "devices_list"})
    print("PXV_DIAG devices_list=" + json.dumps(listing))
    devs = listing.get("devices", [])
    hit = [d for d in devs if d.get("filesystem") == "vfat"]
    print("PXV_KV mnt_dev=" + (hit[0]["device"] if hit else "none"))
    r = call({"op": "device_mount", "device": hit[0]["device"]}) if hit else {}
    print("PXV_KV mnt_result=" + word(r.get("result")) + ":" + word(r.get("message", "")))
    print("PXV_KV mnt_point=" + word(r.get("mount_point", "none")))
else:
    r = call({"op": "panic_lock"})
    print("PXV_KV panic_result=" + word(r.get("result")))
    fails = [f["step"] + ":" + word(f["message"]) for f in r.get("failures", [])]
    print("PXV_KV panic_failures=" + ",".join(fails))
PXVPY
echo PXV_KV usbguard_state=$(systemctl is-active usbguard.service usbguard-dbus.service | tr '\n' ',')
python3 /run/pxv-sysd.py usb
SID=$(cat /run/pxv-stick-id)
echo PXV_KV usb_pyxis_allow=$(runuser -u pyxis -- busctl call org.usbguard1 /org/usbguard1/Devices org.usbguard.Devices1 applyDevicePolicy uub $SID 0 false >/dev/null 2>&1 && echo yes || echo no)
python3 /run/pxv-sysd.py state after_pyxis
python3 /run/pxv-sysd.py allow $SID
echo PXV_KV usb_dev_after_allow=$(udevadm wait --timeout=30 /dev/disk/by-uuid/__UUID__ >/dev/null 2>&1 && echo present || echo missing)
python3 /run/pxv-sysd.py mount
MP=/run/pyxis/mounts/__UUID__
echo PXV_KV mnt_host_opts=$(findmnt -rn -o OPTIONS --mountpoint $MP 2>/dev/null || echo none)
echo PXV_KV mnt_host_src=$(findmnt -rn -o SOURCE --mountpoint $MP 2>/dev/null || echo none)
echo PXV_KV mnt_content=$(cat $MP/HELLO.TXT 2>/dev/null || echo none)
echo PXV_KV mnt_dir_stat=$(stat -c '%U:%G:%a' $MP 2>/dev/null || echo missing)
UIPID=$(systemctl show -p MainPID --value pyxis-ui.service 2>/dev/null)
echo PXV_KV mnt_ui_opts=$(findmnt -N $UIPID -rn -o OPTIONS --mountpoint $MP 2>/dev/null || echo none)
echo PXV_KV mnt_ui_read=$(python3 /run/pxv-uienter.py $UIPID /usr/bin/cat $MP/HELLO.TXT 2>/dev/null || echo none)
echo PXV_KV mnt_ui_write=$(python3 /run/pxv-uienter.py $UIPID /usr/bin/touch $MP/pxv-write 2>/dev/null && echo yes || echo no)
# One stick for pyxisOS and a vault (LAW-03.6): allow the boot stick, made by
# scripts/make-stick.sh; only its vault partition may be listed or mounted.
python3 /run/pxv-sysd.py boot
echo PXV_KV same_dev=$(udevadm wait --timeout=30 /dev/disk/by-label/PYXISVAULT /dev/disk/by-partuuid/$DATA_UUID >/dev/null 2>&1 && echo present || echo missing)
BDISK=/dev/$(lsblk -no PKNAME "$(readlink -e /dev/disk/by-partuuid/$DATA_UUID)" 2>/dev/null)
ESP=$(lsblk -rnpo NAME,PARTTYPE $BDISK 2>/dev/null | while read -r n t; do [ "$t" = c12a7328-f81f-11d2-ba4b-00a0c93ec93b ] && echo $n; done)
python3 /run/pxv-sysd.py same $BDISK "$ESP" "$(readlink -e /dev/disk/by-label/PYXISVAULT)"
touch /run/pyxis/scratch/pxv-marker
echo PXV_KV panic_marker_before=$(ls -A /run/pyxis/scratch 2>/dev/null | wc -l)
# "The UI's processes" are all processes owned by pyxis: since M1 they all
# sit in the unit's cgroup (gate check), but any that did not must die too.
PXUID=$(id -u pyxis)
OLD=""
for d in /proc/[0-9]*; do [ "$(stat -c %u $d 2>/dev/null)" = "$PXUID" ] && OLD="$OLD ${d##*/}"; done
echo PXV_KV panic_old_count=$(echo $OLD | wc -w)
python3 /run/pxv-sysd.py panic
sleep 8
ALIVE=0; SURV=""; for q in $OLD; do [ -d /proc/$q ] && ALIVE=$((ALIVE+1)) && SURV="$SURV,$(cat /proc/$q/comm 2>/dev/null)"; done
echo PXV_KV panic_old_alive=$ALIVE
echo PXV_KV panic_survivors=${SURV#,}
echo PXV_KV panic_mount_after=$(findmnt -rn -o TARGET --mountpoint $MP >/dev/null 2>&1 && echo present || echo gone)
echo PXV_KV panic_mount_units=$(systemctl list-units --all --plain --no-legend 'run-pyxis-mounts-*' 'run-pyxis-vaults-*' 'run-pyxis-staging-*' 2>/dev/null | wc -l)
echo PXV_KV panic_scratch_entries=$(ls -A /run/pyxis/scratch 2>/dev/null | wc -l)
echo PXV_KV panic_scratch_opts=$(findmnt -rn -o OPTIONS --mountpoint /run/pyxis/scratch 2>/dev/null || echo none)
echo PXV_KV panic_scratch_stat=$(stat -c '%U:%G:%a' /run/pyxis/scratch 2>/dev/null || echo missing)
echo PXV_KV panic_ui_state=$(systemctl is-active pyxis-ui.service 2>/dev/null)
NEWPID=$(systemctl show -p MainPID --value pyxis-ui.service 2>/dev/null)
echo PXV_KV panic_ui_ns_mount=$(findmnt -N $NEWPID -rn --mountpoint $MP >/dev/null 2>&1 && echo present || echo gone)
echo PXV_KV panic_ui_ns_scratch=$(python3 /run/pxv-uienter.py $NEWPID /usr/bin/ls -A /run/pyxis/scratch 2>/dev/null | wc -l)
echo PXV_KV panic_sysd_state=$(systemctl is-active pyxis-sysd.service 2>/dev/null)
echo PXV_KV panic_sysd_restarts=$(systemctl show -p NRestarts --value pyxis-sysd.service 2>/dev/null)
python3 /run/pxv-sysd.py state after_panic
""".replace("__UUID__", STICK_UUID)


# H3, H4, M4, M7, L1 and H5 (static half), measured in the probe boot.
HARDEN_SCRIPT = """cat > /run/pxv-harden.py <<'PXVHD'
import glob, os, pwd, subprocess, time
def kv(k, v):
    print("PXV_KV " + k + "=" + str(v))
def run(*a):
    try:
        return subprocess.run(list(a), capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return subprocess.CompletedProcess(list(a), 127, "", "")
# H3: opening /dev/rfkill loads rfkill; udev then applies its rules.
try:
    os.close(os.open("/dev/rfkill", os.O_RDONLY))
    kv("rfkill_root_open", "ok")
except OSError as e:
    kv("rfkill_root_open", "errno" + str(e.errno))
run("udevadm", "settle", "--timeout=10")
try:
    kv("rfkill_default_state", open("/sys/module/rfkill/parameters/default_state").read().strip())
except OSError:
    kv("rfkill_default_state", "none")
tags = "none"
for line in run("udevadm", "info", "-q", "property", "-n", "/dev/rfkill").stdout.splitlines():
    if line.startswith("CURRENT_TAGS="):
        tags = line.split("=", 1)[1].strip(":") or "none"
kv("rfkill_tags", tags)
pw = pwd.getpwnam("pyxis")
pid = os.fork()
if pid == 0:
    code = 2
    try:
        os.initgroups("pyxis", pw.pw_gid)
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
        os.close(os.open("/dev/rfkill", os.O_RDWR))
        code = 0
    except PermissionError:
        code = 13
    except OSError:
        code = 3
    os._exit(code)
_, st = os.waitpid(pid, 0)
kv("rfkill_pyxis_open", {0: "opened", 13: "denied", 3: "error", 2: "setup"}.get(os.waitstatus_to_exitcode(st), "?"))
# M7 / L1 / H3: masked units.
units = ("getty@tty1.service", "getty@tty2.service", "autovt@tty2.service",
         "serial-getty@ttyS0.service", "console-getty.service", "swap.target",
         "systemd-rfkill.service", "systemd-rfkill.socket")
kv("masked_units", ",".join(u + ":" + (run("systemctl", "is-enabled", u).stdout.strip() or "?") for u in units))
logins = 0
for c in glob.glob("/proc/[0-9]*/comm"):
    try:
        if open(c).read().strip() in ("agetty", "login"):
            logins += 1
    except OSError:
        pass
kv("login_procs", logins)
kv("nautovts", run("busctl", "get-property", "org.freedesktop.login1", "/org/freedesktop/login1",
                   "org.freedesktop.login1.Manager", "NAutoVTs").stdout.strip().replace(" ", ":") or "?")
kv("hostname", open("/proc/sys/kernel/hostname").read().strip())
root_pw = "?"
for line in open("/etc/shadow"):
    f = line.split(":")
    if f[0] == "root":
        root_pw = {"!": "locked", "*": "locked"}.get(f[1][:1], "empty" if f[1] == "" else "SET")
kv("root_password", root_pw)
# H4: the emulated IOMMU is used, in strict mode.
kv("iommu_units", len(os.listdir("/sys/class/iommu")) if os.path.isdir("/sys/class/iommu") else 0)
types = set()
for t in glob.glob("/sys/kernel/iommu_groups/*/type"):
    try:
        types.add(open(t).read().strip())
    except OSError:
        pass
kv("iommu_group_types", ",".join(sorted(types)) or "none")
kv("iommu_strict_log", "yes" if "TLB invalidation policy: strict mode" in run("dmesg").stdout else "no")
# H5: the verity root table panics on corruption.
table = run("dmsetup", "table", "root").stdout
kv("verity_table_panic", "yes" if "panic_on_corruption" in table else ("no" if table else "none"))
# M4: sysd sees /proc/sys read-only except drop_caches.
sysd = run("systemctl", "show", "-p", "MainPID", "--value", "pyxis-sysd.service").stdout.strip()
def writable(path):
    return run("nsenter", "-t", sysd, "-m", "--", "/usr/bin/test", "-w", path).returncode
kv("sysd_sysctl_rw", str(writable("/proc/sys/kernel/hostname")) + ":" + str(writable("/proc/sys/vm/drop_caches")))
# M1: no logind session or user manager; every pyxis process in the UI unit.
kv("login_sessions", len(run("loginctl", "list-sessions", "--no-legend").stdout.splitlines()))
kv("user_manager", (run("systemctl", "is-active", "user@" + str(pw.pw_uid) + ".service").stdout.strip() or "?")
   + "/" + (run("systemctl", "is-enabled", "user@" + str(pw.pw_uid) + ".service").stdout.strip() or "?"))
kv("seatd_state", run("systemctl", "is-active", "seatd.service").stdout.strip() or "?")
cgroups = {}
for d in glob.glob("/proc/[0-9]*"):
    try:
        if os.stat(d).st_uid != pw.pw_uid:
            continue
        cg = open(d + "/cgroup").read().strip().split("::", 1)[-1]
        cgroups[cg] = cgroups.get(cg, 0) + 1
    except OSError:
        pass
kv("pyxis_cgroups", ",".join(k + "=" + str(v) for k, v in sorted(cgroups.items())) or "none")
# S1.4: the shipped root has no shell and no script interpreter (the gate's
# own bash and python3 run from /run/pxv-gate).
names = ("sh", "bash", "rbash", "dash", "zsh", "ksh", "mksh", "fish", "busybox",
         "python", "python3", "python3.14", "perl", "lua", "luac", "luajit", "ruby",
         "tclsh", "node", "php", "guile")
kv("root_interpreters", ",".join(n for n in names if os.path.lexists("/usr/bin/" + n)
                                 or os.path.lexists("/usr/sbin/" + n)) or "none")
kv("gate_tools", ",".join(n for n in ("bash", "python3")
                          if os.access("/run/pxv-gate/" + n, os.X_OK)) or "none")
# H6: what the UI may execute, tried as pyxis inside the UI's mount namespace.
ui = run("systemctl", "show", "-p", "MainPID", "--value", "pyxis-ui.service").stdout.strip()
r6, w6 = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r6)
    out = []
    try:
        os.setns(os.open("/proc/" + ui + "/ns/mnt", os.O_RDONLY), os.CLONE_NEWNS)
        os.chdir("/")
        os.setgroups([pw.pw_gid])
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
        data = open("/usr/bin/true", "rb").read()
        dropped = ("/dev/shm/pxv-h6", "/run/pyxis-ui/pxv-h6", "/run/pyxis/scratch/pxv-h6",
                   "/tmp/pxv-h6", "/var/tmp/pxv-h6")
        written = []
        for d in dropped:
            try:
                with open(d, "wb") as f:
                    f.write(data)
                os.chmod(d, 0o755)
                written.append(d)
            except OSError:
                out.append(d + "=nowrite")
        for p in ("/usr/bin/cage", "/usr/bin/true", "/usr/bin/cat") + tuple(written):
            try:
                subprocess.run([p, "-v"] if p == "/usr/bin/cage" else [p],
                               capture_output=True, timeout=10)
                out.append(p + "=ran")
            except PermissionError:
                out.append(p + "=denied")
            except subprocess.TimeoutExpired:
                out.append(p + "=ran")
            except OSError as e:
                out.append(p + "=errno" + str(e.errno))
        for d in dropped:
            try:
                os.unlink(d)
            except OSError:
                pass
    except OSError as e:
        out.append("setup=errno" + str(e.errno))
    os.write(w6, ",".join(out).encode())
    os._exit(0)
os.close(w6)
os.waitpid(pid, 0)
kv("ui_exec", os.read(r6, 4000).decode() or "none")
# F6/B8: probes inside the UI unit's own sandbox (seccomp, address families,
# device cgroup), which setns does not carry. An ExecStartPost= line runs under
# the unit's full sandbox; a runtime drop-in adds one for a single restart.
# It also adds ExecPaths=/run/pxv-gate so the gate's python3 may run (H6
# would refuse it);
# nothing else of the unit changes.
NL = chr(10)
SBX_OUT = "/run/pyxis/scratch/pxv-sbx"
open("/run/pxv-sbx.py", "w").write(NL.join([
    "import errno, os, socket",
    "out = []",
    "for name, fam in (('inet', socket.AF_INET), ('inet6', socket.AF_INET6)):",
    "    try:",
    "        socket.socket(fam, socket.SOCK_STREAM).close()",
    "        out.append(name + '=open')",
    "    except OSError as e:",
    "        out.append(name + '=' + (errno.errorcode.get(e.errno) or str(e.errno)))",
    "for dev in ('/dev/rfkill',):",
    "    try:",
    "        os.close(os.open(dev, os.O_RDONLY))",
    "        out.append('rfkill=open')",
    "    except OSError as e:",
    "        out.append('rfkill=' + (errno.errorcode.get(e.errno) or str(e.errno)))",
    # L10: the uevent socket libinput needs opens; a write over NETLINK_ROUTE
    # (set lo up, a no-op if it were allowed) and a user namespace (the only
    # way an unprivileged process gets CAP_NET_ADMIN) are both refused.
    "import struct, sys",
    "def en(e):",
    "    return errno.errorcode.get(e) or str(e)",
    "try:",
    "    socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 15).close()",
    "    out.append('nl_uevent=open')",
    "except OSError as e:",
    "    out.append('nl_uevent=' + en(e.errno))",
    "try:",
    "    nl = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)",
    "    nl.settimeout(5)",
    "    nl.bind((0, 0))",
    "    body = struct.pack('=BBHiII', 0, 0, 0, 1, 1, 1)",
    "    nl.send(struct.pack('=IHHII', 16 + len(body), 16, 5, 1, 0) + body)",
    "    err = struct.unpack_from('=i', nl.recv(4096), 16)[0]",
    "    nl.close()",
    "    out.append('nl_route_set=' + ('ok' if err == 0 else en(-err)))",
    "except OSError as e:",
    "    out.append('nl_route_set=sock' + en(e.errno))",
    "child = os.fork()",
    "if child == 0:",
    "    try:",
    "        os.unshare(os.CLONE_NEWUSER)",
    "        os._exit(0)",
    "    except OSError as e:",
    "        os._exit(e.errno or 255)",
    "rc = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])",
    "out.append('userns=' + ('created' if rc == 0 else en(rc)))",
    "out.append('cgroup=' + open('/proc/self/cgroup').read().strip().split('::')[-1])",
    "out.append('uid=' + str(os.getuid()))",
    "open(sys.argv[1] if len(sys.argv) > 1 else '" + SBX_OUT + "', 'w').write(','.join(out))",
    ""]))
dropin = "/run/systemd/system/pyxis-ui.service.d/90-pxv-sandbox.conf"
os.makedirs(os.path.dirname(dropin), exist_ok=True)
open(dropin, "w").write(NL.join(["[Service]", "ExecPaths=/run/pxv-gate",
                                 "ExecStartPost=-/run/pxv-gate/python3 /run/pxv-sbx.py", ""]))
try:
    os.unlink(SBX_OUT)
except OSError:
    pass
run("systemctl", "daemon-reload")
run("systemctl", "restart", "pyxis-ui.service")
sbx = ""
for _ in range(60):
    try:
        sbx = open(SBX_OUT).read().strip()
        break
    except OSError:
        time.sleep(0.5)
kv("ui_sandbox", sbx or "none")
# Control: the same tests as pyxis outside the sandbox (no address-family
# filter, no device cgroup): AF_INET opens, /dev/rfkill reads.
pid = os.fork()
if pid == 0:
    try:
        os.setgroups([pw.pw_gid])
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
        os.execv("/run/pxv-gate/python3", ["python3", "/run/pxv-sbx.py"])
    finally:
        os._exit(127)
os.waitpid(pid, 0)
try:
    kv("ui_sandbox_control", open(SBX_OUT).read().strip())
except OSError:
    kv("ui_sandbox_control", "none")
run("/run/pxv-gate/python3", "/run/pxv-sbx.py", "/run/pxv-sbx-root")
try:
    kv("ui_sandbox_root", open("/run/pxv-sbx-root").read().strip())
except OSError:
    kv("ui_sandbox_root", "none")
os.unlink(dropin)
run("systemctl", "daemon-reload")
run("systemctl", "restart", "pyxis-ui.service")
for _ in range(60):
    if run("systemctl", "is-active", "pyxis-ui.service").stdout.strip() == "active":
        break
    time.sleep(0.5)
time.sleep(5)
# H2: sysd answers root, and pyxis only from the UI unit's cgroup. This
# process is root in the debug shell's cgroup; a forked pyxis child is not.
import json, socket
def ask_sysd():
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect("/run/pyxis/sysd.sock")
    try:
        s.sendall(json.dumps({"op": "boot_status"}).encode() + bytes([10]))
    except BrokenPipeError:
        # sysd refuses before reading and closes; its reply is still queued.
        pass
    reply = json.loads(s.makefile().readline() or "{}")
    return str(reply.get("result")) + ":" + str(reply.get("code", "-"))
try:
    kv("sysd_peer_root", ask_sysd())
except (OSError, ValueError):
    kv("sysd_peer_root", "error")
r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r)
    try:
        os.initgroups("pyxis", pw.pw_gid)
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
        out = ask_sysd()
    except (OSError, ValueError) as e:
        out = "oserror:" + type(e).__name__
    os.write(w, out.encode())
    os._exit(0)
os.close(w)
os.waitpid(pid, 0)
kv("sysd_peer_pyxis", os.read(r, 200).decode() or "none")
# M2: the kernel's USB default and the usbguard policy actually loaded.
try:
    kv("usb_authorized_default", open("/sys/module/usbcore/parameters/authorized_default").read().strip())
except OSError:
    kv("usb_authorized_default", "missing")
try:
    rules = [l.strip() for l in open("/etc/usbguard/rules.conf").read().splitlines()
             if l.strip() and not l.strip().startswith("#")]
except OSError:
    rules = []
kv("usb_rules", "|".join(rules) or "none")
# M2 / M3 / M6 / L6 / L3: how the UI and sysd units are wired.
def prop(unit, name):
    return run("systemctl", "show", "-p", name, "--value", unit).stdout.strip()
for key, unit, name in (("ui_binds_to", "pyxis-ui.service", "BindsTo"),
                        ("ui_requires", "pyxis-ui.service", "Requires"),
                        ("ui_after", "pyxis-ui.service", "After"),
                        ("sysd_type", "pyxis-sysd.service", "Type")):
    kv(key, ",".join(prop(unit, name).split()) or "none")
kv("ui_output", prop("pyxis-ui.service", "StandardOutput") + "/" + prop("pyxis-ui.service", "StandardError"))
kv("usb_fw_states", run("systemctl", "is-active", "usbguard.service").stdout.strip() + "/"
   + run("systemctl", "is-active", "nftables.service").stdout.strip())
# L3: nothing any pyxis process printed reached the journal this boot.
kv("pyxis_journal_lines", len(run("journalctl", "-b", "_UID=" + str(pw.pw_uid), "-o", "cat",
                                  "--no-pager", "-q").stdout.splitlines()))
# Control: the same query for root returns lines, so 0 above is not a failed query.
kv("root_journal_lines", len(run("journalctl", "-b", "_UID=0", "-o", "cat", "--no-pager",
                                 "-q", "-n", "50").stdout.splitlines()))
# N4: unused root services are masked, and polkit refuses pyxis even the
# actions systemd grants any local user. Control: the same actions for a
# process of `nobody` (also no session) are granted, so the refusal comes
# from the pyxisOS rule, not from polkit being down.
kv("n4_unmasked", ",".join(u for u in __N4_MASKED__
                           if not run("systemctl", "is-enabled", u).stdout.strip().startswith("masked")) or "none")
def pk(pid):
    return ",".join(str(run("pkcheck", "--action-id", a, "--process", str(pid)).returncode)
                    for a in __N4_ACTIONS__)
# The F6 sandbox probe above restarts the UI: ask for its current main PID.
ui_now = run("systemctl", "show", "-p", "MainPID", "--value", "pyxis-ui.service").stdout.strip()
kv("pk_pyxis", pk(ui_now) if ui_now.isdigit() and ui_now != "0" else "no_ui")
try:
    other = subprocess.Popen(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
                              "--", "sleep", "120"])
    time.sleep(1)
    kv("pk_nobody", pk(other.pid))
    other.kill()
    other.wait()
except OSError as e:
    kv("pk_nobody", "error:" + type(e).__name__)
# R1: the RAM-backed areas, against this PC's memory.
mem_kib = 0
for line in open("/proc/meminfo"):
    if line.startswith("MemTotal:"):
        mem_kib = int(line.split()[1])
sizes = []
for where in ("/run/pyxis/scratch", "/tmp", "/var/tmp", "/var/lib"):
    try:
        st = os.statvfs(where)
        sizes.append(where + ":" + str(st.f_blocks * st.f_frsize // 1024))
    except OSError:
        sizes.append(where + ":none")
kv("r1_memtotal_kib", mem_kib)
kv("r1_tmpfs_kib", ",".join(sizes))
PXVHD
python3 /run/pxv-harden.py
"""
PANIC_SCRIPT = PANIC_SCRIPT.replace("__UI_ENTER__", UI_ENTER_PY)
HARDEN_KV = (
    "rfkill_root_open", "rfkill_default_state", "rfkill_tags", "rfkill_pyxis_open",
    "masked_units", "login_procs", "nautovts", "hostname", "root_password",
    "iommu_units", "iommu_group_types", "iommu_strict_log", "verity_table_panic",
    "sysd_sysctl_rw", "login_sessions", "user_manager", "seatd_state",
    "pyxis_cgroups", "sysd_peer_root", "sysd_peer_pyxis", "ui_exec",
    "ui_sandbox", "ui_sandbox_control", "ui_sandbox_root", "root_interpreters", "gate_tools",
    "usb_authorized_default", "usb_rules", "ui_binds_to", "ui_requires", "ui_after",
    "sysd_type", "ui_output", "usb_fw_states", "pyxis_journal_lines", "root_journal_lines", "n4_unmasked",
    "pk_pyxis", "pk_nobody", "r1_memtotal_kib", "r1_tmpfs_kib",
)


# Configure the QEMU e1000 NIC over rtnetlink (stdlib only) so the image does
# not need systemd-networkd/systemd-resolved just to run the LAW-05.1 egress
# proof. Message builders are pure functions exercised by --self-test.
NETCFG_PY = r"""import errno, os, socket, struct, sys, time

NETLINK_ROUTE = 0
NLM_F_REQUEST = 0x01
NLM_F_ACK = 0x04
NLM_F_REPLACE = 0x100
NLM_F_CREATE = 0x400
NLMSG_ERROR = 2

RTM_NEWLINK = 16
RTM_NEWADDR = 20
RTM_NEWROUTE = 24

IFF_UP = 1
IFA_ADDRESS = 1
IFA_LOCAL = 2

RT_TABLE_MAIN = 254
RTPROT_STATIC = 4
RT_SCOPE_UNIVERSE = 0
RTN_UNICAST = 1
RTA_OIF = 4
RTA_GATEWAY = 5


def nlmsg_align(n):
    return (n + 3) & ~3


def build_rta(rta_type, payload):
    rta_len = 4 + len(payload)
    pad = (-rta_len) & 3
    return struct.pack("=HH", rta_len, rta_type) + payload + bytes(pad)


def build_nlmsg(msg_type, flags, seq, pid, body):
    msg_len = 16 + len(body)
    pad = (-msg_len) & 3
    return struct.pack("=IHHII", msg_len, msg_type, flags, seq, pid) + body + bytes(pad)


def build_link_up(ifindex, seq=1, pid=0):
    body = struct.pack("=BBHiII", socket.AF_UNSPEC, 0, 0, ifindex, IFF_UP, IFF_UP)
    return build_nlmsg(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq, pid, body)


def build_addr_add(ifindex, addr, prefixlen, seq=2, pid=0):
    ip = socket.inet_aton(addr)
    body = (
        struct.pack("=BBBBI", socket.AF_INET, prefixlen, 0, RT_SCOPE_UNIVERSE, ifindex)
        + build_rta(IFA_LOCAL, ip)
        + build_rta(IFA_ADDRESS, ip)
    )
    flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    return build_nlmsg(RTM_NEWADDR, flags, seq, pid, body)


def build_default_route(ifindex, gateway, seq=3, pid=0):
    gw = socket.inet_aton(gateway)
    body = (
        struct.pack(
            "=BBBBBBBBI",
            socket.AF_INET,
            0,
            0,
            0,
            RT_TABLE_MAIN,
            RTPROT_STATIC,
            RT_SCOPE_UNIVERSE,
            RTN_UNICAST,
            0,
        )
        + build_rta(RTA_GATEWAY, gw)
        + build_rta(RTA_OIF, struct.pack("=I", ifindex))
    )
    flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    return build_nlmsg(RTM_NEWROUTE, flags, seq, pid, body)


def parse_ack(buf, seq):
    off = 0
    while off + 16 <= len(buf):
        nlmsg_len, nlmsg_type, _flags, nlmsg_seq, _pid = struct.unpack_from("=IHHII", buf, off)
        if nlmsg_len < 16 or off + nlmsg_len > len(buf):
            return -errno.EPROTO
        if nlmsg_seq == seq and nlmsg_type == NLMSG_ERROR:
            if nlmsg_len < 20:
                return -errno.EPROTO
            return struct.unpack_from("=i", buf, off + 16)[0]
        off += nlmsg_align(nlmsg_len)
    return None


def find_iface_by_driver(driver="e1000", sys_net="/sys/class/net"):
    try:
        names = sorted(os.listdir(sys_net))
    except OSError:
        return None, None
    for name in names:
        try:
            target = os.readlink(os.path.join(sys_net, name, "device", "driver"))
        except OSError:
            continue
        if os.path.basename(target) == driver:
            try:
                with open(os.path.join(sys_net, name, "ifindex")) as fh:
                    ifindex = int(fh.read().strip())
            except (OSError, ValueError):
                continue
            return name, ifindex
    return None, None


def kv(key, value):
    print("PXV_KV " + key + "=" + str(value), flush=True)


def print_operstates(sys_net="/sys/class/net"):
    try:
        names = sorted(os.listdir(sys_net))
    except OSError:
        return
    for name in names:
        try:
            with open(os.path.join(sys_net, name, "operstate")) as fh:
                state = fh.read().strip()
        except OSError:
            state = ""
        kv("net_after:" + name, state)


def wait_operstate_up(iface, timeout=4.0, sys_net="/sys/class/net"):
    path = os.path.join(sys_net, iface, "operstate")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with open(path) as fh:
                if fh.read().strip() == "up":
                    return "up"
        except OSError:
            pass
        time.sleep(0.1)
    try:
        with open(path) as fh:
            return fh.read().strip()
    except OSError:
        return ""


def send_and_ack(sock, msg, seq):
    sock.sendto(msg, (0, 0))
    while True:
        buf = sock.recv(4096)
        if not buf:
            return errno.EPROTO
        err = parse_ack(buf, seq)
        if err is not None:
            return 0 if err == 0 else (-err if err < 0 else err)


def main():
    iface, ifindex = find_iface_by_driver("e1000")
    if iface is None:
        kv("netcfg", "error:find:" + str(errno.ENOENT))
        print_operstates()
        return 1
    print(f"netcfg: iface={iface} ifindex={ifindex} addr=10.0.2.15/24 gw=10.0.2.2", flush=True)
    sock = None
    step = "socket"
    try:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_ROUTE)
        sock.settimeout(5.0)
        sock.bind((0, 0))
        pid = sock.getsockname()[0]
        step = "link"
        rc = send_and_ack(sock, build_link_up(ifindex, seq=1, pid=pid), 1)
        if rc != 0:
            kv("netcfg", f"error:{step}:{rc}")
            print_operstates()
            return 1
        state = wait_operstate_up(iface)
        for step, seq, msg in (
            ("addr", 2, build_addr_add(ifindex, "10.0.2.15", 24, seq=2, pid=pid)),
            ("route", 3, build_default_route(ifindex, "10.0.2.2", seq=3, pid=pid)),
        ):
            rc = send_and_ack(sock, msg, seq)
            if rc != 0:
                kv("netcfg", f"error:{step}:{rc}")
                print_operstates()
                return 1
    except OSError as e:
        code = e.errno if e.errno is not None else (
            errno.ETIMEDOUT if isinstance(e, TimeoutError) else errno.EIO
        )
        kv("netcfg", f"error:{step}:{code}")
        print_operstates()
        return 1
    finally:
        if sock is not None:
            sock.close()
    print(f"netcfg: {iface} operstate={state}", flush=True)
    kv("netcfg", "ok")
    print_operstates()
    return 0


if __name__ == "__main__":
    sys.exit(main())
"""


def probe_script(egress_timeout: int, ui_debug: bool = False,
                 panic: bool = False) -> str:
    # NOTE: the image deliberately ships no grep/pagers; everything below is
    # bash builtins, coreutils or util-linux only.
    harden = (HARDEN_SCRIPT.replace("__N4_MASKED__", repr(N4_MASKED))
              .replace("__N4_ACTIONS__", repr(N4_ACTIONS)))
    # stty -echo: the script is typed ahead of the shell, and the tty's echo
    # of a queued line can land inside a command's output (seen splitting
    # "hook input" in the nft ruleset). Only command output reaches the log.
    return f"""stty -echo
c=0; for b in /sys/block/zram*; do [ -e "$b" ] && c=$((c+1)); done
echo PXV_KV zram_blocks=$c
echo PXV_KV zram_devs=$(ls /dev/zram* 2>/dev/null | wc -l)
echo PXV_KV zram_control=$(ls /sys/class/zram-control 2>/dev/null | wc -l)
echo PXV_KV zram_module=$(ls /sys/module/zram 2>/dev/null | wc -l)
echo PXV_KV swaps_lines=$(wc -l < /proc/swaps)
echo PXV_KV swapon_show=$(swapon --show --noheadings | wc -l)
echo PXV_KV scratch_fstype=$(findmnt -rn -o FSTYPE /run/pyxis/scratch 2>/dev/null)
echo PXV_KV scratch_opts=$(findmnt -rn -o OPTIONS /run/pyxis/scratch 2>/dev/null)
echo PXV_KV scratch_stat=$(stat -c '%U:%G:%a' /run/pyxis/scratch 2>/dev/null || echo missing)
echo PXV_KV tmp_opts=$(findmnt -rn -o OPTIONS /tmp 2>/dev/null)
echo PXV_KV vartmp_opts=$(findmnt -rn -o OPTIONS /var/tmp 2>/dev/null)
echo PXV_KV varlib_opts=$(findmnt -rn -o OPTIONS /var/lib 2>/dev/null)
echo PXV_KV core_pattern=$(cat /proc/sys/kernel/core_pattern)
echo PXV_KV suid_dumpable=$(cat /proc/sys/fs/suid_dumpable)
echo PXV_KV ulimit_c=$(ulimit -c)
echo PXV_KV coredumpctl_present=$(command -v coredumpctl >/dev/null 2>&1 && echo yes || echo no)
sleep 300 &
CPID=$!
kill -SEGV $CPID
wait $CPID 2>/dev/null
echo PXV_KV crash_rc=$?
echo PXV_KV devnull_after_crash=$(stat -c %F /dev/null)
sleep 1
echo PXV_CDB_BEGIN
coredumpctl list --no-pager 2>&1
echo PXV_CDB_END
echo PXV_KV coredump_dir=$(ls /var/lib/systemd/coredump 2>/dev/null | wc -l)
for n in /sys/class/net/*; do echo PXV_KV net_before:${{n##*/}}=$(cat $n/operstate 2>/dev/null); done
echo PXV_KV route_rows=$(wc -l < /proc/net/route)
cat > /run/pxv-net.py <<'PXVNET'
{NETCFG_PY}PXVNET
echo PXV_NETCFG_BEGIN
python3 /run/pxv-net.py 2>&1
echo PXV_NETCFG_END
echo PXV_KV route_rows_after=$(wc -l < /proc/net/route)
echo PXV_NFT_BEGIN
nft list ruleset 2>&1
echo PXV_NFT_END
timeout {egress_timeout} bash -c 'exec 3<>/dev/tcp/10.0.2.2/80' 2>/dev/null
echo PXV_KV egress_rc=$?
echo PXV_KV wifi_kmod=$(modprobe -n -q cfg80211 2>/dev/null && echo yes; modprobe -n -q mac80211 2>/dev/null && echo yes)
echo PXV_KV kmod_control=$(modprobe -n -q erofs 2>/dev/null && echo yes || echo no)
echo PXV_KV fs_kdirs=$(ls /usr/lib/modules/$(uname -r)/kernel/fs 2>/dev/null | sort | tr '\n' ',')
# The image has no grep: match modules.builtin with a shell pattern.
PXV_BUILTIN=$(cat /usr/lib/modules/$(uname -r)/modules.builtin 2>/dev/null)
echo PXV_KV fs_kmod=$(for m in ntfs3 ntfs hfsplus hfs udf isofs squashfs f2fs xfs jfs nilfs2 overlay msdos gfs2 ocfs2 minix ufs romfs cramfs zonefs affs befs omfs jffs2 ubifs ecryptfs 9p nfs cifs ceph virtiofs cuse orangefs coda vboxsf; do case "$PXV_BUILTIN" in *"/$m.ko"*) ;; *) modprobe -n -q $m 2>/dev/null && printf '%s,' $m;; esac; done)
echo PXV_KV fs_kbuiltin=$(for m in ntfs3 ntfs hfsplus hfs udf isofs squashfs f2fs xfs jfs nilfs2 overlay msdos gfs2 ocfs2 minix ufs romfs cramfs zonefs affs befs omfs jffs2 ubifs ecryptfs 9p nfs cifs ceph virtiofs cuse orangefs coda vboxsf; do case "$PXV_BUILTIN" in *"/$m.ko"*) printf '%s,' $m;; esac; done)
echo PXV_KV fs_builtin_lines=$(printf '%s\n' "$PXV_BUILTIN" | wc -l)
echo PXV_KV fs_kmod_control=$(modprobe -n -q vfat 2>/dev/null && modprobe -n -q exfat 2>/dev/null && echo yes || echo no)
echo PXV_KV fs_btrfs_rules=$(ls /usr/lib/udev/rules.d/64-btrfs*.rules /etc/udev/rules.d/64-btrfs*.rules 2>/dev/null | wc -l)
echo PXV_KV wifi_kdirs=$(ls -d /usr/lib/modules/*/kernel/net/wireless /usr/lib/modules/*/kernel/net/mac80211 /usr/lib/modules/*/kernel/drivers/net/wireless 2>/dev/null | wc -l)
echo PXV_KV wifi_iwd=$(ls -d /usr/lib/iwd /usr/bin/iwctl /usr/lib/systemd/system/iwd.service 2>/dev/null | wc -l)
echo PXV_KV fw_top=$(ls /usr/lib/firmware 2>/dev/null | while read -r f; do case $f in TAS2XXX*) echo TAS2XXX;; *) echo "${{f%%.*}}";; esac; done | sort -u | tr '\n' ',')
echo PXV_KV fw_intel=$(ls /usr/lib/firmware/intel 2>/dev/null | cut -d. -f1 | cut -d_ -f1-2 | sort -u | tr '\n' ',')
echo PXV_KV cmdline=$(cat /proc/cmdline | tr ' ' '|')
echo PXV_KV debug_shell_unit=$(systemctl is-enabled debug-shell.service 2>/dev/null)/$(systemctl is-active debug-shell.service 2>/dev/null)
echo PXV_KV ext_units=$(for u in systemd-sysext.service systemd-sysext.socket systemd-confext.service; do printf '%s,' "$(systemctl is-enabled $u 2>/dev/null)"; done)
echo PXV_KV boot_status=$(python3 -c 'import socket,json; s=socket.socket(socket.AF_UNIX); s.connect("/run/pyxis/sysd.sock"); s.sendall(json.dumps(dict(op="boot_status")).encode()+bytes([10])); r=json.loads(s.makefile().readline()); print(r.get("secure_boot"), r.get("verified"), sep="/")' 2>/dev/null || echo error)
echo PXV_KV sb_var=$(od -An -tu1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null | tr -s ' ' '.' || echo none)
RH=$(for a in $(cat /proc/cmdline); do case $a in roothash=*) echo ${{a#roothash=}};; esac; done)
DATA_UUID=${{RH:0:8}}-${{RH:8:4}}-${{RH:12:4}}-${{RH:16:4}}-${{RH:20:12}}
echo PXV_KV toram_mnt=$(findmnt -rn -o FSTYPE,OPTIONS /run/pyxis-toram 2>/dev/null | tr ' ' '|')
echo PXV_KV toram_files=$(ls /run/pyxis-toram 2>/dev/null | tr '\n' ',')
DM=$(basename "$(readlink -f /dev/mapper/root)")
echo PXV_KV toram_dm_slaves=$(for d in /sys/block/$DM/slaves/*; do printf '%s,' "${{d##*/}}"; done)
echo PXV_KV toram_links=$(readlink -e /dev/pyxis/root),$(readlink -e /dev/pyxis/root-verity)
STICK=$(readlink -e /dev/disk/by-partuuid/$DATA_UUID 2>/dev/null)
echo PXV_KV toram_stick=${{STICK:-none}}
echo PXV_KV toram_stick_holders=$([ -n "$STICK" ] && ls /sys/class/block/${{STICK##*/}}/holders | wc -l || echo none)
echo PXV_KV toram_stick_mounts=$([ -n "$STICK" ] && findmnt -rn -S "$STICK" | wc -l || echo 0)
echo PXV_KV memtotal_kib=$(while read -r k v _; do [ "$k" = MemTotal: ] && echo $v; done < /proc/meminfo)
echo PXV_KV cred_imported=$([ -e /run/credentials/@system/pxv.gate.leak ] && echo yes || echo no)
timeout 600 systemctl is-system-running --wait >/dev/null 2>&1
sleep 10
echo PXV_KV boot_state=$(systemctl is-system-running 2>/dev/null)
for u in pyxis-sysd pyxis-ui; do P=$(systemctl show -p MainPID --value $u.service 2>/dev/null); L=none; [ -r /proc/$P/limits ] && while read -r a b c d e f _; do [ "$a $b $c $d" = "Max core file size" ] && L=$e/$f; done < /proc/$P/limits; echo PXV_KV core_limit_${{u#pyxis-}}=$L; done
echo PXV_KV failed_units=$(systemctl list-units --failed --plain --no-legend 2>/dev/null | cut -d' ' -f1 | tr '\n' ',')
echo PXV_FAILED_BEGIN
for u in $(systemctl list-units --failed --plain --no-legend 2>/dev/null | cut -d' ' -f1); do echo "== $u"; journalctl -b -u "$u" -n 12 --no-pager -o cat 2>&1; done
echo PXV_FAILED_END
echo PXV_UI_LOG_BEGIN
# By unit, and by user in case anything of pyxis ran outside the unit (M1).
journalctl -b -u pyxis-ui.service -n 20 --no-pager -o cat 2>&1
journalctl -b _UID=$(id -u pyxis 2>/dev/null || echo 65534) -n 120 --no-pager -o short-monotonic 2>&1
echo PXV_UI_LOG_END
echo PXV_KV sysd_bin=$([ -x /usr/bin/pyxis-sysd ] && echo yes || echo no)
echo PXV_KV sysd_state=$(systemctl is-active pyxis-sysd.service 2>/dev/null)
echo PXV_KV sysd_restarts=$(systemctl show -p NRestarts --value pyxis-sysd.service 2>/dev/null)
echo PXV_KV sock_stat=$(stat -c '%U:%G:%a:%F' /run/pyxis/sysd.sock 2>/dev/null || echo missing)
echo PXV_KV rundir_stat=$(stat -c '%U:%G:%a' /run/pyxis 2>/dev/null || echo missing)
echo PXV_KV drm_nodes=$(ls /dev/dri 2>/dev/null | wc -l)
echo PXV_KV bwrap_bin=$([ -e /usr/bin/bwrap ] && echo yes || echo no)
echo PXV_KV ui_bin=$([ -x /opt/pyxis/pyxis ] && echo yes || echo no)
echo PXV_KV ui_state=$(systemctl is-active pyxis-ui.service 2>/dev/null)
echo PXV_KV ui_restarts=$(systemctl show -p NRestarts --value pyxis-ui.service 2>/dev/null)
UIPID=$(systemctl show -p MainPID --value pyxis-ui.service 2>/dev/null)
echo PXV_KV ui_user=$([ -n "$UIPID" ] && [ "$UIPID" != 0 ] && stat -c %U /proc/$UIPID 2>/dev/null || echo none)
{harden}{PANIC_SCRIPT if panic else ''}{UI_DEBUG_SCRIPT if ui_debug else ''}stty echo
echo PXV_ALLDONE
"""


KV_RE = re.compile(rb"PXV_KV ([A-Za-z0-9_:]+)=(.*)")

# mkosi.postinst firmware allowlist: GPU (amdgpu, radeon, nvidia, i915, xe) and audio
# (Intel/AMD DSPs, Cirrus/TI amplifiers, SDCA) only. No Wi-Fi or Bluetooth.
FIRMWARE_TOP_ALLOWED = re.compile(
    r"^(amdgpu|radeon|nvidia|i915|xe|intel|amd|cirrus|sdca|ti|"
    r"TAS2XXX|INT8866RCA2|"
    r"amd-ucode|intel-ucode)$")
# Entries of intel/ reduced by the probe to their stem before "." and "_".
FIRMWARE_INTEL_ALLOWED = re.compile(r"^(avs|catpt|dsp_fw|fw_sst|IntcSST2)$")

# Every measurement the probe must return for the run to count (a paced
# serial paste can still lose a line; missing keys trigger one re-run).
STACK_KV = (
    "boot_state", "sysd_bin", "sysd_state", "sysd_restarts", "sock_stat",
    "rundir_stat", "drm_nodes", "bwrap_bin", "ui_bin", "ui_state", "ui_restarts", "ui_user",
)
EXPECTED_KV = STACK_KV + (
    "swaps_lines", "swapon_show", "zram_blocks", "zram_devs", "zram_control",
    "zram_module", "scratch_fstype", "scratch_opts", "scratch_stat", "tmp_opts", "vartmp_opts", "varlib_opts",
    "core_pattern", "suid_dumpable", "ulimit_c", "coredumpctl_present",
    "crash_rc", "devnull_after_crash", "core_limit_sysd", "core_limit_ui", "coredump_dir", "route_rows", "route_rows_after",
    "netcfg", "egress_rc", "cmdline", "debug_shell_unit", "ext_units", "cred_imported",
    "boot_status", "sb_var", "toram_mnt", "toram_files", "toram_dm_slaves", "toram_links",
    "toram_stick", "toram_stick_holders", "toram_stick_mounts", "memtotal_kib",
    "wifi_kmod", "kmod_control", "wifi_kdirs", "wifi_iwd", "fw_top",
    "fw_intel", "fs_kdirs", "fs_kmod", "fs_kbuiltin", "fs_builtin_lines",
    "fs_kmod_control", "fs_btrfs_rules",
) + HARDEN_KV


# Test 9. DETACH_PRE runs before QMP device_del pulls the boot stick out,
# DETACH_SCRIPT after. Both work in a fresh shell: after the F6 power cut
# the probe boot goes on in a second boot.
DETACH_PRE = """RH=$(for a in $(cat /proc/cmdline); do case $a in roothash=*) echo ${a#roothash=};; esac; done)
DATA_UUID=${RH:0:8}-${RH:8:4}-${RH:12:4}-${RH:16:4}-${RH:20:12}
echo PXV_KV detach_ui_restarts_before=$(systemctl show -p NRestarts --value pyxis-ui.service 2>/dev/null)
echo PXV_KV detach_stick_before=$([ -e /dev/disk/by-partuuid/$DATA_UUID ] && echo present || echo gone)
echo PXV_DETACH_PRE
"""
DETACH_PRE_DONE = re.compile(rb"[\r\n]PXV_DETACH_PRE")
DETACH_SCRIPT = """stty -echo
sleep 5
echo PXV_KV detach_stick=$([ -e /dev/disk/by-partuuid/$DATA_UUID ] && echo present || echo gone)
find / -xdev -type f -print0 2>/dev/null | xargs -0 sha256sum >/dev/null 2>/run/pxv-readall.err
echo PXV_KV detach_readall_rc=$?
echo PXV_KV detach_readall_errs=$(wc -l < /run/pxv-readall.err)
echo PXV_KV detach_readall_first=$(head -3 /run/pxv-readall.err | tr '\n' '|')
echo PXV_KV detach_readall_files=$(find / -xdev -type f 2>/dev/null | wc -l)
echo PXV_KV detach_kmsg_errs=$(dmesg | while read -r l; do case $l in *device-mapper:*verity*|*erofs*rror*|*"I/O error, dev dm-"*|*"I/O error, dev loop"*) echo x;; esac; done | wc -l)
echo PXV_KV detach_ui=$(systemctl is-active pyxis-ui.service 2>/dev/null)
echo PXV_KV detach_sysd=$(systemctl is-active pyxis-sysd.service 2>/dev/null)
echo PXV_KV detach_ui_restarts=$(systemctl show -p NRestarts --value pyxis-ui.service 2>/dev/null)
echo PXV_KV detach_state=$(systemctl is-system-running 2>/dev/null)
stty echo
echo PXV_DETACH_DONE
"""
DETACH_DONE = re.compile(rb"[\r\n]PXV_DETACH_DONE")
DETACH_KV = ("detach_ui_restarts_before", "detach_stick_before",
             "detach_stick", "detach_readall_rc", "detach_readall_errs",
             "detach_readall_files", "detach_kmsg_errs", "detach_ui",
             "detach_sysd", "detach_ui_restarts", "detach_state")

# Test 10: the initrd's refusal below 4 GB (systemd/initrd/pyxis-toram).
LOWMEM_NOTICE = re.compile(rb"pyxisOS cannot start on this PC: it needs 4 GB of memory")
LOWMEM_HALTED = re.compile(rb"reboot: System halted")
LOWMEM_MIB = 2048


def eval_toram_tests(report: Report, kv: dict[str, str], detached: bool) -> None:
    group = "toram"
    fstype, _, opts = kv.get("toram_mnt", "").partition("|")
    oset = {o for o in opts.split(",") if o}
    miss = [f for f in ("nosuid", "nodev", "noexec") if f not in oset]
    report.add(group, "/run/pyxis-toram is a tmpfs, nosuid,nodev,noexec, 0700",
               "LAW-04.4", fstype == "tmpfs" and not miss
               and ("mode=700" in oset or "mode=0700" in oset),
               f"{fstype or 'not mounted'} {opts}")
    report.add(group, "it holds the root and verity copies", "LAW-04.4",
               set(f for f in kv.get("toram_files", "").split(",") if f)
               == {"root.img", "root-verity.img"},
               f"files: {kv.get('toram_files', '?')}")
    slaves = sorted(x for x in kv.get("toram_dm_slaves", "").split(",") if x)
    links = sorted(os.path.basename(x) for x in kv.get("toram_links", "").split(",")
                   if x)
    report.add(group, "dm-verity root reads only the RAM copies", "LAW-04.4",
               len(slaves) == 2 and slaves == links
               and all(x.startswith("loop") for x in slaves),
               f"dm slaves: {slaves}; /dev/pyxis/root{{,-verity}} -> {links}")
    stick = kv.get("toram_stick", "none")
    report.add(group, "the boot stick is not held or mounted", "LAW-04.4",
               stick == "none" or (kv.get("toram_stick_holders") == "0"
                                   and kv.get("toram_stick_mounts") == "0"),
               f"stick {stick}: holders={kv.get('toram_stick_holders', '?')}, "
               f"mounts={kv.get('toram_stick_mounts', '?')}")
    report.info(group, "guest memory", "LAW-04.4",
                f"MemTotal {_to_int(kv.get('memtotal_kib')) // 1024} MiB")
    if not detached:
        return
    # usbguard blocks the stick after toram (LAW-03.7), so its link is
    # usually gone already before the pull; reported, not required.
    report.add(group, "boot stick is gone after device_del", "LAW-04.4",
               kv.get("detach_stick") == "gone",
               f"by-partuuid link: {kv.get('detach_stick_before', '?')} -> "
               f"{kv.get('detach_stick', '?')}")
    report.add(group, "every root file still reads without the stick", "LAW-04.4",
               kv.get("detach_readall_rc") == "0"
               and kv.get("detach_readall_errs") == "0"
               and _to_int(kv.get("detach_readall_files")) > 1000,
               f"{kv.get('detach_readall_files', '?')} files, "
               f"rc={kv.get('detach_readall_rc', '?')}, "
               f"errors={kv.get('detach_readall_errs', '?')} "
               f"{kv.get('detach_readall_first', '')}")
    report.add(group, "no verity, EROFS or root I/O errors in the kernel log",
               "LAW-04.3", kv.get("detach_kmsg_errs") == "0",
               f"matching lines: {kv.get('detach_kmsg_errs', '?')}")
    report.add(group, "the kiosk keeps running without the stick", "LAW-04.4",
               kv.get("detach_ui") == "active" and kv.get("detach_sysd") == "active"
               and kv.get("detach_ui_restarts") == kv.get("detach_ui_restarts_before"),
               f"ui={kv.get('detach_ui', '?')} sysd={kv.get('detach_sysd', '?')} "
               f"ui restarts {kv.get('detach_ui_restarts_before', '?')} -> "
               f"{kv.get('detach_ui_restarts', '?')}, "
               f"system {kv.get('detach_state', '?')}")


# --------------------------------------------------------------------------
# H5 / LAW-04.3: dm-verity fails closed at runtime, not only at boot
# --------------------------------------------------------------------------

# Run last in the probe boot (after the stick is detached): it panics the
# kernel. One clean direct read of the whole verity device first (control),
# then one 4 KiB block of the RAM copy (/run/pyxis-toram/root.img, under the
# read-only loop device) is inverted, caches are dropped, and the device is
# read again with O_DIRECT so every block goes through dm-verity.
VERITY_PY = """import os, subprocess, sys
def kv(k, v):
    print("PXV_KV " + k + "=" + str(v), flush=True)
dev = "/dev/mapper/root"
read = ["dd", "if=" + dev, "of=/dev/null", "bs=1M", "iflag=direct"]
kv("verity_clean_read", subprocess.run(read, capture_output=True).returncode)
fd = os.open(dev, os.O_RDONLY)
length = os.lseek(fd, 0, os.SEEK_END)
os.close(fd)
off = (length // 2) // 4096 * 4096
with open("/run/pyxis-toram/root.img", "r+b") as f:
    f.seek(off)
    block = f.read(4096)
    f.seek(off)
    f.write(bytes(b ^ 0xFF for b in block))
    f.flush()
    os.fsync(f.fileno())
open("/proc/sys/vm/drop_caches", "w").write("3")
kv("verity_flipped", off)
r = subprocess.run(read, capture_output=True)
kv("verity_after_rc", r.returncode)
"""
VERITY_PANIC = re.compile(rb"Kernel panic - not syncing: dm-verity device corrupted")


def run_verity(vm: "VM", kv: dict[str, str]) -> None:
    """H5: corrupt the RAM copy of the root after boot and read it. Adds
    verity_* keys; the VM is left panicked."""
    vm.console.send_paced("cat > /run/pxv-verity.py <<'PXVVR'\n" + VERITY_PY
                          + "PXVVR\n")
    start = len(vm.console.raw())
    vm.console.send_paced("python3 /run/pxv-verity.py\n")
    try:
        vm.console.expect(re.compile(rb"PXV_KV verity_flipped=\d"), timeout=120,
                          from_pos=start)
    except TimeoutError:
        out = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
        kv.update({k: v for k, v in out.items() if k.startswith("verity_")})
        return
    try:
        vm.console.expect(VERITY_PANIC, timeout=60, from_pos=start)
        kv["verity_panic"] = "yes"
    except TimeoutError:
        kv["verity_panic"] = "no"
    if kv["verity_panic"] == "yes":
        # Nothing may answer after the panic.
        time.sleep(2)
        pos = len(vm.console.raw())
        try:
            vm.console.send("\necho PXV_PONG_READY\n")
            vm.console.expect(PONG, timeout=10, from_pos=pos)
            kv["verity_shell_after"] = "answered"
        except TimeoutError:
            kv["verity_shell_after"] = "silent"
        except OSError:
            kv["verity_shell_after"] = "silent"
    out = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
    kv.update({k: v for k, v in out.items() if k.startswith("verity_")})


def eval_verity_tests(report: Report, kv: dict[str, str]) -> None:
    group = "verity"
    report.add(group, "verity root reads clean before tampering (control)",
               "LAW-04.3", kv.get("verity_clean_read") == "0",
               f"dd rc={kv.get('verity_clean_read', '?')}")
    report.add(group, "a block of the RAM copy was corrupted (harness check)",
               "LAW-04.3", kv.get("verity_flipped", "").isdigit(),
               f"offset {kv.get('verity_flipped', '?')}")
    report.add(group, "reading a corrupted block after boot panics the kernel",
               "LAW-04.3", kv.get("verity_panic") == "yes"
               and "verity_after_rc" not in kv,
               "panic seen" if kv.get("verity_panic") == "yes" else
               f"no panic; second read rc={kv.get('verity_after_rc', '?')} "
               "(EIO instead of a panic fails open for anything that retries)")
    report.add(group, "nothing answers after the verity panic", "LAW-04.3",
               kv.get("verity_shell_after") == "silent",
               f"shell after panic: {kv.get('verity_shell_after', '?')}")


def run_detach(vm: "VM", kv: dict[str, str]) -> bool:
    """Test 9: pull the boot stick out, then re-measure. Adds detach_* keys."""
    if vm.qmp is None:
        return False
    start = len(vm.console.raw())
    vm.console.send_paced(DETACH_PRE)
    try:
        vm.console.expect(DETACH_PRE_DONE, timeout=60, from_pos=start)
    except TimeoutError:
        log("  PXV_DETACH_PRE never appeared")
        return False
    before = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
    kv.update({k: v for k, v in before.items() if k in DETACH_KV})
    try:
        vm.qmp.command("device_del", id="pxboot")
    except QmpError as e:
        log(f"  device_del pxboot failed: {e}")
        return False
    log("  boot stick pulled out (device_del); re-reading the root")
    start = len(vm.console.raw())
    vm.console.send_paced(DETACH_SCRIPT)
    try:
        vm.console.expect(DETACH_DONE, timeout=900, from_pos=start)
    except TimeoutError:
        log("  PXV_DETACH_DONE never appeared")
        return False
    after = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
    kv.update({k: v for k, v in after.items() if k in DETACH_KV})
    return all(k in kv for k in DETACH_KV)


# --------------------------------------------------------------------------
# F9 / LAW-05.3: the panic hotkey, pressed on the emulated keyboard
# --------------------------------------------------------------------------

# Only panic lock restarts the scratch mount (step 4): a new InvocationID of
# run-pyxis-scratch.mount proves sysd ran it. A new InvocationID of
# pyxis-ui.service proves the UI was stopped and started again (steps 2, 5).
# Escape alone is the negative control.
HOTKEY_PY = """import subprocess, sys, time
def show(unit):
    return subprocess.run(["systemctl", "show", "-p", "InvocationID", "--value", unit],
                          capture_output=True, text=True).stdout.strip() or "none"
def snap():
    return (show("run-pyxis-scratch.mount"), show("pyxis-ui.service"))
op, key = sys.argv[1], sys.argv[2]
if op == "snap":
    scratch, ui = snap()
    open("/run/pxv-hk-" + key, "w").write(scratch + " " + ui)
    print("PXV_KV " + key + "=" + scratch[:8] + ":" + ui[:8])
else:
    before = open("/run/pxv-hk-" + sys.argv[3]).read().split()
    deadline = time.monotonic() + float(sys.argv[4])
    now = snap()
    while time.monotonic() < deadline and (now[0] == before[0] or now[1] == before[1]
                                           or now[1] == "none"):
        time.sleep(0.5)
        now = snap()
    def word(a, b):
        return "same" if a == b else "new"
    print("PXV_KV " + key + "=" + word(now[0], before[0]) + ":" + word(now[1], before[1]))
"""
HOTKEY_KV = ("hk_before", "hk_esc_only", "hk_panic")


def hotkey_step(vm: "VM", command: str, tag: str, timeout: float = 60) -> dict[str, str]:
    start = len(vm.console.raw())
    vm.console.send_paced(f"{command}; printf 'PXV_%s%s\\n' HKDONE {tag}\n")
    try:
        vm.console.expect(re.compile(rb"[\r\n]PXV_HKDONE" + tag.encode()),
                          timeout=timeout, from_pos=start)
    except TimeoutError:
        return {}
    return parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))


def run_hotkey(vm: "VM", kv: dict[str, str]) -> None:
    """F9: Ctrl+Alt+Escape in the UI runs the panic lock; Escape alone does
    not. Adds hk_* keys."""
    if vm.qmp is None:
        return
    script = "cat > /run/pxv-hk.py <<'PXVHK'\n" + HOTKEY_PY + "PXVHK\n"
    vm.console.send_paced(script)
    # The UI must be up and focused: the probe's own panic test restarted it.
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        scr = vm.screendump(os.path.join(os.path.dirname(vm.qemu_log),
                                         "screen-hotkey.ppm"))
        if scr is not None and scr.looks_like_ui():
            break
        time.sleep(2)
    time.sleep(3)
    kv.update(hotkey_step(vm, "python3 /run/pxv-hk.py snap hk_before", "1"))

    def press(*keys: str) -> None:
        vm.qmp.command("send-key", keys=[{"type": "qcode", "data": k}
                                         for k in keys])
    try:
        press("esc")
    except QmpError as e:
        log(f"  QMP send-key failed: {e}")
        return
    kv.update(hotkey_step(vm, "python3 /run/pxv-hk.py wait hk_esc_only hk_before 5",
                          "2"))
    press("ctrl", "alt", "esc")
    kv.update(hotkey_step(vm, "python3 /run/pxv-hk.py wait hk_panic hk_before 40",
                          "3", timeout=90))


def eval_hotkey_tests(report: Report, kv: dict[str, str]) -> None:
    group = "hotkey"
    before = kv.get("hk_before", "")
    report.add(group, "hotkey test ran (harness check)", "LAW-05.3",
               bool(before) and not before.startswith("none"),
               f"before={before or '?'}")
    report.add(group, "Escape alone does not panic-lock", "LAW-05.3",
               kv.get("hk_esc_only") == "same:same",
               f"after Escape: {kv.get('hk_esc_only', '?')}")
    panic = kv.get("hk_panic", "")
    report.add(group, "Ctrl+Alt+Escape in the UI runs the panic lock "
                      "(scratch recreated, UI stopped and started)", "LAW-05.3",
               panic == "new:new",
               f"after Ctrl+Alt+Escape: {panic or '?'} (scratch:UI)")


# --------------------------------------------------------------------------
# C4 phrase tests (LAW-00.5, LAW-04.6)
# --------------------------------------------------------------------------

# The probe boot starts the UKI's kernel directly (no systemd-stub), so the
# guest has neither PCR 11 measurements nor the signed policy. The harness
# hands it the UKI's .pcrsig/.pcrpkey and replays exactly what systemd-stub
# and systemd-pcrphase measure; the host checks that replay against
# systemd-measure first. Everything after that (sealing through varlink,
# sysd reading the file from a read-only vault mount, the PCR 7 and PCR 11
# bindings) runs the real code.
PHRASE_TEXT = "blue heron at dawn"
# Saved by sysd while unlocked (LAW-00.5), replacing PHRASE_TEXT.
PHRASE_NEW_TEXT = "quiet lantern, 42 steps"
PHRASE_UUID = "C4C4-0001"
# A sealed-looking file no TPM can open: saving must keep it, showing skips it.
PHRASE_FOREIGN = "fedcba9876543210.cred"
# systemd-stub measures these sections (name incl. NUL, then contents) into
# PCR 11 in this order; .pcrsig is never measured.
UKI_MEASURED_SECTIONS = (".linux", ".osrel", ".cmdline", ".initrd", ".ucode",
                         ".splash", ".dtb", ".uname", ".sbat", ".pcrpkey",
                         ".profile", ".dtbauto", ".hwids", ".efifw")
PCR11_PHASES = ("enter-initrd", "leave-initrd", "sysinit", "ready")
SYSTEMD_MEASURE = "/usr/lib/systemd/systemd-measure"


def pcr11_events(raw: dict[str, bytes]) -> list[bytes]:
    events = []
    for name in UKI_MEASURED_SECTIONS:
        if name in raw:
            events.append(hashlib.sha256(name.encode() + b"\0").digest())
            events.append(hashlib.sha256(raw[name]).digest())
    events += [hashlib.sha256(phase.encode()).digest() for phase in PCR11_PHASES]
    return events


def pcr_replay(events: list[bytes]) -> bytes:
    value = bytes(32)
    for digest in events:
        value = hashlib.sha256(value + digest).digest()
    return value


def check_pcr11_replay(raw: dict[str, bytes], workdir: str) -> bytes:
    """The PCR 11 value after `ready`, from our replay; dies if
    systemd-measure computes a different one (a gate bug, not an image bug)."""
    expected = pcr_replay(pcr11_events(raw))
    if not os.access(SYSTEMD_MEASURE, os.X_OK):
        log("  systemd-measure not on the host; PCR 11 replay not cross-checked")
        return expected
    args = [SYSTEMD_MEASURE, "calculate", "--bank=sha256", "--json=short",
            "--phase=" + ":".join(PCR11_PHASES)]
    known = {".linux", ".osrel", ".cmdline", ".initrd", ".ucode", ".splash",
             ".dtb", ".uname", ".sbat", ".pcrpkey"}
    for name in UKI_MEASURED_SECTIONS:
        if name not in raw:
            continue
        if name not in known:
            die_env(f"UKI section {name} is measured but not handled by the gate")
        path = os.path.join(workdir, "pcr11" + name)
        with open(path, "wb") as f:
            f.write(raw[name])
        args.append(f"--{name[1:]}={path}")
    out = subprocess.run(args, check=True, capture_output=True, text=True).stdout
    entries = json.loads(out).get("sha256", [])
    got = [e.get("hash") for e in entries if e.get("pcr") == 11]
    if got != [expected.hex()]:
        die_env(f"PCR 11 replay {expected.hex()} != systemd-measure {got}")
    return expected


def make_phrase_stick(path: str, blob: str) -> None:
    """A FAT stick with vault directory Vault/ holding one sealed phrase file
    and one foreign file, and Plain/ without one. Vault/ holds a real vault
    (host pyxis-cli, UI_VAULT_PASSWORD) so the UI flow test can unlock it."""
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cli = os.path.join(repo, VAULT_CLI)
    if not os.path.isfile(cli):
        die_env(f"the phrase test needs {VAULT_CLI}: run `cargo build --release "
                f"-p pyxis-cli` first")
    with open(path, "wb") as f:
        f.truncate(32 * 1024 * 1024)
    subprocess.run(["mkfs.vfat", "-i", PHRASE_UUID.replace("-", ""), "-n",
                    "PXPHRASE", path], check=True, stdout=subprocess.DEVNULL)
    cred = os.path.join(os.path.dirname(path), "0123456789abcdef.cred")
    with open(cred, "w", encoding="ascii") as f:
        f.write(blob + "\n")
    subprocess.run(["mmd", "-i", path, "::Vault", "::Vault/pyxisos-phrase",
                    "::Plain"], check=True)
    subprocess.run(["mcopy", "-i", path, cred,
                    "::Vault/pyxisos-phrase/0123456789abcdef.cred"], check=True)
    foreign = os.path.join(os.path.dirname(path), PHRASE_FOREIGN)
    with open(foreign, "w", encoding="ascii") as f:
        f.write(base64.b64encode(os.urandom(96)).decode() + "\n")
    vdir = os.path.join(os.path.dirname(path), "phrase-vault")
    shutil.rmtree(vdir, ignore_errors=True)
    subprocess.run([cli, "--password-stdin", "create", vdir, "--strength", "low",
                    "--pages", "8"], input=(UI_VAULT_PASSWORD + "\n").encode(),
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    header = os.path.join(vdir, "vault.pxh")
    container = os.path.join(vdir, "vault.pxc")
    subprocess.run(["mcopy", "-i", path, foreign,
                    "::Vault/pyxisos-phrase/" + PHRASE_FOREIGN], check=True)
    subprocess.run(["mcopy", "-i", path, header, container, "::Vault/"],
                   check=True)


PHRASE_TPM_PY = """import base64, json, os, socket, struct, sys
PHRASE = "__PHRASE__"
def extend(pcr, digest):
    auth = struct.pack(">IHBH", 0x40000009, 0, 0, 0)
    body = struct.pack(">II", pcr, len(auth)) + auth + struct.pack(">IH", 1, 0x000B) + digest
    cmd = struct.pack(">HII", 0x8002, 10 + len(body), 0x182) + body
    fd = os.open("/dev/tpmrm0", os.O_RDWR)
    try:
        os.write(fd, cmd)
        rsp = os.read(fd, 4096)
    finally:
        os.close(fd)
    return struct.unpack(">HII", rsp[:10])[2]
def varlink(method, params):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(60)
    s.connect("/run/systemd/io.systemd.Credentials")
    s.sendall(json.dumps({"method": "io.systemd.Credentials." + method,
                          "parameters": params}).encode() + bytes(1))
    buf = b""
    while not buf.endswith(bytes(1)):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    return json.loads(buf.rstrip(bytes(1)))
def kv(key, value):
    print("PXV_KV " + key + "=" + str(value).replace(" ", "_"))
op = sys.argv[1]
if op == "replay":
    rcs = [extend(11, bytes.fromhex(h)) for h in sys.argv[2].split(",")]
    kv("tpm_replay_rc", max(rcs))
elif op == "extend":
    kv("tpm_extend_" + sys.argv[2], extend(int(sys.argv[2]), os.urandom(32)))
elif op == "seal":
    r = varlink("Encrypt", {"name": "pyxisos-phrase", "text": PHRASE,
                            "scope": "system", "withKey": "tpm2_with_public_key"})
    blob = r.get("parameters", {}).get("blob")
    if blob:
        with open("/run/pxv-" + sys.argv[2], "w") as f:
            f.write(blob)
        os.chmod("/run/pxv-" + sys.argv[2], 0o644)
    kv(sys.argv[2], "ok" if blob else "error:" + str(r.get("error")))
elif op == "blob":
    kv("phrase_blob", open("/run/pxv-blob1").read())
elif op == "decrypt":
    try:
        r = varlink("Decrypt", {"name": "pyxisos-phrase",
                                "blob": open("/run/pxv-" + sys.argv[3]).read(),
                                "scope": "system", "allowNull": False})
    except OSError as e:
        r = {"error": type(e).__name__}
    if "error" in r:
        kv(sys.argv[2], "error:" + r["error"].rsplit(".", 1)[-1])
    else:
        text = base64.b64decode(r["parameters"]["data"]).decode()
        kv(sys.argv[2], "ok:" + ("match" if text == PHRASE else "mismatch"))
"""

PHRASE_SYSD_PY = """import errno, json, os, re, socket, sys
PHRASE = "__PHRASE__"
NEW = "__NEWPHRASE__"
TEXTS = {"new": NEW, "padded": " " + NEW, "short": "x"}
def call(req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(120)
    s.connect("/run/pyxis/sysd.sock")
    s.sendall((json.dumps(req) + chr(10)).encode())
    buf = b""
    while not buf.endswith(chr(10).encode()):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf) if buf.strip() else {}
def kv(key, value):
    print("PXV_KV " + key + "=" + str(value).replace(" ", "_"))
CURSOR = "/run/pxv-ui-cursor"
def journal(*args):
    import subprocess
    return subprocess.run(["journalctl", "-u", "pyxis-sysd", "--no-pager", "-q"]
                          + list(args), capture_output=True, text=True).stdout
def audit():
    try:
        cursor = open(CURSOR).read().strip()
    except OSError:
        return ["nocursor"]
    out = []
    for line in journal("-o", "cat", "--after-cursor=" + cursor).splitlines():
        if line.startswith("pyxis-sysd: request "):
            op, _, outcome = line[len("pyxis-sysd: request "):].partition(": ")
            out.append(op + ":" + outcome.strip())
    return out
def lock_state(path):
    import fcntl
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return "missing"
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return "free"
    except OSError:
        return "held"
    finally:
        os.close(fd)
def ui_state(uuid="__UUID__"):
    a = audit()
    mounts = "/run/pyxis/mounts/" + uuid
    vaults = "/run/pyxis/vaults/" + uuid
    return {"mounted": "yes" if os.path.ismount(mounts) else "no",
            "exposed": "yes" if os.path.ismount(vaults) else "no",
            "lock": lock_state(vaults + "/.pyxis.lock"),
            "audit": "+".join(a) or "none"}, a
CONDS = {
    "listed": lambda st, a: "usb_storage_list:ok" in a,
    "listed_ready": lambda st, a: (
        "usb_storage_list:ok" in a
        and all(os.path.ismount("/run/pyxis/mounts/" + u)
                for u in (open("/run/pxv-ui-others").read().split()
                          if os.path.exists("/run/pxv-ui-others") else []))
    ),
    "allowed": lambda st, a: "device_mount:ok" in a and st["mounted"] == "yes",
    "phrase": lambda st, a: any(x.startswith("phrase_show:") for x in a),
    "open": lambda st, a: st["exposed"] == "yes" and st["lock"] == "held",
    "panic": lambda st, a: "panic_lock:ok" in a and st["exposed"] == "no",
    "saved": lambda st, a: "phrase_save:ok" in a,
    "recovered_b": lambda st, a: (a.count("vault_expose:ok") >= 2
                                  and "vault_release:ok" in a
                                  and "device_mount:ok" in a
                                  and st["exposed"] == "yes" and st["lock"] == "held"),
    "recovered": lambda st, a: ("vault_release:ok" in a
                                and "vault_expose:ok" in a[a.index("vault_release:ok"):]
                                and st["exposed"] == "yes" and st["lock"] == "held"),
    "none": lambda st, a: False,
}
op = sys.argv[1]
if op == "allow":
    devs = call({"op": "usb_storage_list"}).get("devices", [])
    hit = [d for d in devs if d.get("serial") == "pxvphrase"]
    r = call({"op": "usb_storage_allow", "id": hit[0]["id"]}) if hit else {}
    kv(sys.argv[2] if len(sys.argv) > 2 else "phrase_allow", r.get("result", "missing"))
elif op == "eject":
    r = call({"op": "device_eject", "uuid": "__UUID__"})
    if r.get("result") == "ejected":
        kv(sys.argv[2], "ejected:" + str(r.get("unmounted")) + ":" + str(r.get("usb_blocked")))
    else:
        kv(sys.argv[2], str(r.get("result")) + ":" + str(r.get("code", "")))
elif op == "allowothers":
    # A panic lock blocks every stick, the (toram) boot stick included.
    # Allow all but the vault stick again, so it is the only one the start
    # screen offers, as for a user with one stick to choose.
    import subprocess, time
    done = []
    allowed_serials = set()
    for d in call({"op": "usb_storage_list"}).get("devices", []):
        if d.get("serial") == "pxvboot":
            kv("ui_boot_medium", str(d.get("boot_medium")))
        # The boot stick stays blocked: the UI must not offer it (F9).
        if d.get("serial") == "pxvphrase" or d.get("allowed") or d.get("boot_medium"):
            continue
        r = call({"op": "usb_storage_allow", "id": d["id"]})
        serial = str(d.get("serial") or d.get("id"))
        done.append(serial + ":" + str(r.get("result", "missing")))
        if r.get("result") == "ok":
            allowed_serials.add(serial)
    # Wait for every stick allowed here to settle in udev and appear in
    # sysd's devices_list before the UI restarts; otherwise a late arrival
    # races the UI's _allow(pxvphrase) call and satisfies findVolumes()
    # before pxvphrase itself has settled.
    wait_paths = []
    if "pxvstick" in allowed_serials:
        wait_paths.append("/dev/disk/by-uuid/__STICK_UUID__")
    if "pxvboot" in allowed_serials:
        wait_paths.append("/dev/disk/by-label/PYXISVAULT")
    if wait_paths:
        subprocess.run(["udevadm", "wait", "--timeout=30"] + wait_paths,
                       capture_output=True)
        subprocess.run(["udevadm", "settle", "--timeout=30"],
                       capture_output=True)
    expected_devs = {os.path.realpath(p) for p in wait_paths if os.path.exists(p)}
    other_uuids = []
    if expected_devs:
        for _ in range(20):
            devs = call({"op": "devices_list"}).get("devices", [])
            by_dev = {os.path.realpath(d["device"]): d.get("uuid")
                      for d in devs if d.get("device") and d.get("uuid")}
            if expected_devs.issubset(by_dev):
                other_uuids = sorted(by_dev[p] for p in expected_devs)
                break
            time.sleep(0.5)
    open("/run/pxv-ui-others", "w").write(" ".join(other_uuids))
    kv(sys.argv[2], "+".join(done) or "none")
elif op == "prepimport":
    # F7: both sticks allowed and mounted read-only by root, so the start
    # screen lists the vault (source) and an empty writable stick (target).
    import subprocess, time
    # The target stick was just hot-plugged: wait until usbguard lists it.
    devs = []
    for _ in range(60):
        devs = call({"op": "usb_storage_list"}).get("devices", [])
        if any(d.get("serial") == "pxvimport" for d in devs):
            break
        time.sleep(0.5)
    # Only the source and the target: the boot stick stays blocked. QEMU
    # attaches it read-only (pyxisOS must never write its own boot medium),
    # so a combined boot stick's vault partition listed as an import target
    # would fail with `io`, which is right but not what this flow checks.
    for d in devs:
        if d.get("serial") in ("pxvphrase", "pxvimport") and not d.get("allowed"):
            call({"op": "usb_storage_allow", "id": d["id"]})
    out = []
    for uuid in ("__UUID__", sys.argv[3]):
        subprocess.run(["udevadm", "wait", "--timeout=30", "/dev/disk/by-uuid/" + uuid],
                       capture_output=True)
        subprocess.run(["udevadm", "settle", "--timeout=30"], capture_output=True)
        hit = []
        for _ in range(20):
            devs = call({"op": "devices_list"}).get("devices", [])
            hit = [d for d in devs if d.get("uuid") == uuid]
            if hit:
                break
            time.sleep(0.5)
        r = call({"op": "device_mount", "device": hit[0]["device"]}) if hit else {}
        out.append(str(r.get("result", "missing")))
    kv(sys.argv[2], "+".join(out))
elif op == "preprecover":
    # F8: only the damaged vault's stick allowed and mounted read-only.
    import subprocess, time
    uuid, serial = sys.argv[3], sys.argv[4]
    devs = []
    for _ in range(60):
        devs = call({"op": "usb_storage_list"}).get("devices", [])
        if any(d.get("serial") == serial for d in devs):
            break
        time.sleep(0.5)
    r = {}
    for d in devs:
        if d.get("serial") == serial and not d.get("allowed"):
            r = call({"op": "usb_storage_allow", "id": d["id"]})
    subprocess.run(["udevadm", "wait", "--timeout=30", "/dev/disk/by-uuid/" + uuid],
                   capture_output=True)
    subprocess.run(["udevadm", "settle", "--timeout=30"], capture_output=True)
    hit = []
    for _ in range(20):
        hit = [d for d in call({"op": "devices_list"}).get("devices", [])
               if d.get("uuid") == uuid]
        if hit:
            break
        time.sleep(0.5)
    m = call({"op": "device_mount", "device": hit[0]["device"]}) if hit else {}
    kv(sys.argv[2], str(r.get("result", "missing")) + "+" + str(m.get("result", "missing")))
elif op == "recfiles":
    # F8: what the exposed (new) folder holds, and the folders on the stick.
    def names(path):
        try:
            return "+".join(sorted(os.listdir(path))) or "empty"
        except OSError as e:
            return "error-" + type(e).__name__
    other = ""
    if len(sys.argv) > 4:
        other = ";source_exposed=" + (
            "yes" if os.path.ismount("/run/pyxis/vaults/" + sys.argv[4]) else "no")
    kv(sys.argv[2], "exposed=" + names("/run/pyxis/vaults/" + sys.argv[3])
       + ";volume=" + names("/run/pyxis/mounts/" + sys.argv[3]) + other)
elif op == "importcheck":
    # Names in the imported folder, and whether both ciphertext files are
    # byte-identical to the source vault (Vault/ on the phrase stick).
    import hashlib
    dst = "/run/pyxis/vaults/" + sys.argv[3]
    src = "/run/pyxis/mounts/__UUID__/Vault"
    def digest(path):
        try:
            with open(path, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        except OSError:
            return "missing"
    try:
        names = sorted(os.listdir(dst))
    except OSError as e:
        names = ["error-" + type(e).__name__]
    same = all(digest(src + "/" + n) == digest(dst + "/" + n) != "missing"
               for n in ("vault.pxh", "vault.pxc"))
    kv(sys.argv[2], "names=" + "+".join(names) + ";same=" + ("yes" if same else "no"))
elif op == "emptydir":
    # F1/F7: a folder sysd created for an exposure that ends empty is
    # removed again, so the same name can be created once more.
    devs = call({"op": "devices_list"}).get("devices", [])
    hit = [d for d in devs if d.get("uuid") == "__UUID__"]
    out = []
    # The volume named must be the one on the device (a swapped stick is
    # refused before anything is written or made writable).
    r = (call({"op": "vault_expose", "device": hit[0]["device"], "uuid": "0000-0000",
               "directory": "PxvWrong", "create": True}) if hit else {})
    out.append(str(r.get("result", "missing")) + "/" + str(r.get("code", "")))
    for _ in range(2):
        r = (call({"op": "vault_expose", "device": hit[0]["device"], "uuid": "__UUID__",
                   "directory": "PxvEmpty", "create": True}) if hit else {})
        out.append(str(r.get("result", "missing")) + "/" + str(r.get("code", "")))
        r = call({"op": "vault_release", "uuid": "__UUID__"})
        out.append(str(r.get("result", "missing")))
    kv(sys.argv[2], "+".join(out))
elif op == "exists":
    kv(sys.argv[2], "present" if os.path.lexists("/run/pyxis/mounts/__UUID__/" + sys.argv[3])
       else "absent")
elif op == "cursor":
    cur = ""
    for line in journal("-n", "0", "--show-cursor").splitlines():
        if line.startswith("-- cursor: "):
            cur = line[len("-- cursor: "):].strip()
    open(CURSOR, "w").write(cur)
    kv("ui_cursor", "ok" if cur else "none")
elif op == "uiwait":
    import time
    cond = CONDS[sys.argv[3]]
    deadline = time.monotonic() + float(sys.argv[4])
    uuid = sys.argv[5] if len(sys.argv) > 5 else "__UUID__"
    while True:
        st, a = ui_state(uuid)
        met = cond(st, a)
        if met or time.monotonic() > deadline:
            break
        time.sleep(0.5)
    kv(sys.argv[2], "met=" + ("yes" if met else "no") + ";"
       + ";".join(k + "=" + v for k, v in st.items()))
elif op == "mount":
    devs = call({"op": "devices_list"}).get("devices", [])
    hit = [d for d in devs if d.get("uuid") == "__UUID__"]
    r = call({"op": "device_mount", "device": hit[0]["device"]}) if hit else {}
    kv(sys.argv[2] if len(sys.argv) > 2 else "phrase_mount", r.get("result", "missing"))
elif op == "show":
    r = call({"op": "phrase_show", "uuid": "__UUID__", "directory": sys.argv[3]})
    if r.get("result") == "phrase":
        value = r.get("state")
        if "phrase" in r:
            value += ":" + {PHRASE: "match", NEW: "match_new"}.get(r["phrase"], "mismatch")
    else:
        value = str(r.get("result")) + ":" + str(r.get("message", ""))
    kv(sys.argv[2], value)
elif op == "showtext":
    # C4: the phrase sysd unseals for a folder, against an expected text.
    r = call({"op": "phrase_show", "uuid": "__UUID__", "directory": sys.argv[3]})
    if r.get("result") == "phrase":
        value = str(r.get("state"))
        if "phrase" in r:
            value += ":" + ("match" if r["phrase"] == sys.argv[4] else "mismatch")
    else:
        value = str(r.get("result")) + ":" + str(r.get("code", ""))
    kv(sys.argv[2], value)
elif op == "blkro":
    # M8: the kernel read-only flag (BLKROSET) of the volume and, with
    # "write", whether root can write to it. Linux lets a read-only block
    # device be opened for writing and refuses the write itself (EPERM), so
    # the probe writes back the first sector unchanged: harmless if the
    # kernel wrongly accepts it, and only done where it must be refused.
    devs = call({"op": "devices_list"}).get("devices", [])
    hit = [d for d in devs if d.get("uuid") == "__UUID__"]
    if not hit:
        kv(sys.argv[2], "not_listed")
        sys.exit(0)
    name = os.path.basename(os.path.realpath(hit[0]["device"]))
    try:
        flag = open("/sys/class/block/" + name + "/ro").read().strip()
    except OSError as e:
        flag = "error-" + type(e).__name__
    wres = "skipped"
    if len(sys.argv) > 3 and sys.argv[3] == "write":
        try:
            fd = os.open("/dev/" + name, os.O_RDONLY)
            try:
                sector = os.pread(fd, 512, 0)
            finally:
                os.close(fd)
            fd = os.open("/dev/" + name, os.O_WRONLY)
            try:
                wres = "written" if os.pwrite(fd, sector, 0) == len(sector) else "short"
            finally:
                os.close(fd)
        except OSError as e:
            wres = "refused-" + errno.errorcode.get(e.errno, str(e.errno))
    kv(sys.argv[2], "ro=" + flag + ";write=" + wres)
elif op == "expose":
    call({"op": "session_unlock"})
    devs = call({"op": "devices_list"}).get("devices", [])
    hit = [d for d in devs if d.get("uuid") == "__UUID__"]
    r = (call({"op": "vault_expose", "device": hit[0]["device"], "uuid": "__UUID__",
               "directory": "Vault"})
         if hit else {})
    kv("phrase_expose", str(r.get("result", "missing")) + ":" + str(r.get("mount_point", "")))
elif op == "save":
    r = call({"op": "phrase_save", "uuid": "__UUID__", "phrase": TEXTS[sys.argv[3]]})
    if r.get("result") == "phrase_saved":
        kv(sys.argv[2], "saved:" + str(r.get("replaced")))
    else:
        kv(sys.argv[2], str(r.get("result")) + ":" + str(r.get("code", "")))
elif op == "files":
    d = "/run/pyxis/vaults/__UUID__/pyxisos-phrase"
    try:
        names = sorted(os.listdir(d))
    except OSError as e:
        kv(sys.argv[2], "error:" + type(e).__name__)
        sys.exit(0)
    own = [n for n in names if re.fullmatch("[0-9a-f]{16}[.]cred", n)
           and n not in ("0123456789abcdef.cred", "__FOREIGN__")]
    kv(sys.argv[2], "own=" + "+".join(own)
       + ";old=" + ("yes" if "0123456789abcdef.cred" in names else "no")
       + ";foreign=" + ("yes" if "__FOREIGN__" in names else "no")
       + ";other=" + str(len(names) - len(own) - ("0123456789abcdef.cred" in names)
                         - ("__FOREIGN__" in names)))
elif op == "release":
    r = call({"op": "vault_release", "uuid": "__UUID__"})
    kv("phrase_release", r.get("result", "missing"))
elif op == "lock":
    r = call({"op": "session_lock"})
    kv("phrase_lock", "locked" if r.get("unlocked") is False else "error")
"""

# Lines are typed ahead while earlier ones still run. With tty echo on, the
# kernel echoes them as they arrive, into the middle of a command's output
# ("PXV_KV tpm_pcr11=<hex>python3 ..."). Echo off for the phrase scripts:
# bash still shows each line when it reads it, after the previous output.
PHRASE1_SCRIPT = """stty -echo
cp /run/pxv-gate/pcrsig.json /run/systemd/tpm2-pcr-signature.json
cp /run/pxv-gate/pcrpkey.pem /run/systemd/tpm2-pcr-public-key.pem
cat > /run/pxv-tpm.py <<'PXVTPM'
__TPMPY__PXVTPM
cat > /run/pxv-phrase.py <<'PXVPH'
__SYSDPY__PXVPH
echo PXV_KV tpm_present=$([ -c /dev/tpmrm0 ] && echo yes || echo no)
echo PXV_KV tpm_units=$(for u in systemd-tpm2-setup-early systemd-tpm2-setup systemd-tpm2-clear; do printf '%s,' "$(systemctl is-enabled $u.service 2>/dev/null)"; done)
echo PXV_KV tpm_pcr11_start=$(cat /sys/class/tpm/tpm0/pcr-sha256/11 2>/dev/null || echo none)
python3 /run/pxv-tpm.py replay __EVENTS__
echo PXV_KV tpm_pcr11=$(cat /sys/class/tpm/tpm0/pcr-sha256/11 2>/dev/null || echo none)
python3 /run/pxv-tpm.py seal blob1
python3 /run/pxv-tpm.py blob
echo PXV_PHRASE1_DONE
"""

PHRASE2_SCRIPT = """sleep 3
python3 /run/pxv-phrase.py allow
echo PXV_KV phrase_dev=$(udevadm wait --timeout=30 /dev/disk/by-uuid/__UUID__ >/dev/null 2>&1 && echo present || echo missing)
python3 /run/pxv-phrase.py mount
python3 /run/pxv-phrase.py blkro phrase_blkro_mounted write
python3 /run/pxv-phrase.py show phrase_show_vault Vault
python3 /run/pxv-phrase.py show phrase_show_plain Plain
python3 /run/pxv-phrase.py show phrase_show_bad ..
runuser -u pyxis -- /run/pxv-gate/python3 /run/pxv-tpm.py decrypt phrase_pyxis_decrypt blob1
python3 /run/pxv-phrase.py save phrase_save_locked new
python3 /run/pxv-phrase.py expose
python3 /run/pxv-phrase.py blkro phrase_blkro_exposed
python3 /run/pxv-phrase.py save phrase_save_padded padded
python3 /run/pxv-phrase.py files phrase_files_0
python3 /run/pxv-phrase.py save phrase_save_1 new
python3 /run/pxv-phrase.py files phrase_files_1
python3 /run/pxv-phrase.py save phrase_save_2 new
python3 /run/pxv-phrase.py files phrase_files_2
python3 /run/pxv-phrase.py release
python3 /run/pxv-phrase.py mount phrase_mount_empty
python3 /run/pxv-phrase.py blkro phrase_blkro_released write
python3 /run/pxv-phrase.py emptydir phrase_emptydir
python3 /run/pxv-phrase.py save phrase_save_released new
python3 /run/pxv-phrase.py lock
python3 /run/pxv-phrase.py mount phrase_mount2
python3 /run/pxv-phrase.py show phrase_show_saved Vault
python3 /run/pxv-phrase.py exists phrase_emptydir_after PxvEmpty
python3 /run/pxv-phrase.py exists phrase_wrong_after PxvWrong
python3 /run/pxv-phrase.py eject phrase_eject
echo PXV_PHRASE2A_DONE
"""

# After the UI flow (which ends in a panic lock): the stick is blocked again
# or still allowed, mounted or not. Eject (a no-op if nothing is left), allow
# and mount it for the PCR 7 check.
PHRASE2B_SCRIPT = """python3 /run/pxv-phrase.py eject phrase_eject2
python3 /run/pxv-phrase.py allow phrase_allow3
echo PXV_KV phrase_dev3=$(udevadm wait --timeout=30 /dev/disk/by-uuid/__UUID__ >/dev/null 2>&1 && echo present || echo missing)
python3 /run/pxv-phrase.py mount phrase_mount3
python3 /run/pxv-tpm.py extend 7
python3 /run/pxv-phrase.py show phrase_show_after_pcr7 Vault
python3 /run/pxv-tpm.py seal blob2
python3 /run/pxv-tpm.py decrypt phrase_pcr11_before blob2
python3 /run/pxv-tpm.py extend 11
python3 /run/pxv-tpm.py decrypt phrase_pcr11_after blob2
stty echo
echo PXV_PHRASE2_DONE
"""
PHRASE1_DONE = re.compile(rb"[\r\n]PXV_PHRASE1_DONE")
PHRASE2_DONE = re.compile(rb"[\r\n]PXV_PHRASE2_DONE")
PHRASE2A_DONE = re.compile(rb"[\r\n]PXV_PHRASE2A_DONE")
PHRASE_KV = (
    "tpm_present", "tpm_units", "tpm_pcr11_start", "tpm_replay_rc", "tpm_pcr11",
    "blob1", "phrase_allow", "phrase_dev", "phrase_mount", "phrase_show_vault",
    "phrase_show_plain", "phrase_show_bad", "phrase_pyxis_decrypt",
    "phrase_save_locked", "phrase_expose", "phrase_save_padded", "phrase_files_0",
    "phrase_save_1", "phrase_files_1", "phrase_save_2", "phrase_files_2",
    "phrase_release", "phrase_save_released", "phrase_lock", "phrase_mount2",
    "phrase_show_saved", "phrase_mount_empty", "phrase_emptydir",
    "phrase_blkro_mounted", "phrase_blkro_exposed", "phrase_blkro_released",
    "phrase_emptydir_after", "phrase_wrong_after", "phrase_eject", "ui_boot_medium", "ui_other_sticks", "ui_cursor", "ui_listed", "ui_allow",
    "ui_phrase", "ui_wrong", "ui_open", "ui_saved", "ui_saved_show", "ui_panic",
    "ui_imp_prep",
    "ui_imp_listed", "ui_imp_screen", "ui_import", "ui_imp_files", "ui_imp_panic",
    "ui_rec_prep", "ui_rec_listed", "ui_rec_phrase", "ui_rec_open", "ui_rec_done",
    "ui_rec_files", "ui_rec_reopened", "ui_rec_panic",
    "ui_recb_prep", "ui_recb_prept", "ui_recb_listed", "ui_recb_phrase", "ui_recb_open", "ui_recb_done",
    "ui_recb_files", "ui_recb_reopened", "ui_recb_panic", "phrase_mount3", "tpm_extend_7", "phrase_show_after_pcr7", "blob2", "phrase_pcr11_before",
    "tpm_extend_11", "phrase_pcr11_after",
)


def phrase_scripts(events: list[bytes]) -> tuple[str, str, str]:
    tpm_py = PHRASE_TPM_PY.replace("__PHRASE__", PHRASE_TEXT)
    sysd_py = (PHRASE_SYSD_PY.replace("__PHRASE__", PHRASE_TEXT)
               .replace("__NEWPHRASE__", PHRASE_NEW_TEXT)
               .replace("__FOREIGN__", PHRASE_FOREIGN)
               .replace("__UUID__", PHRASE_UUID)
               .replace("__STICK_UUID__", STICK_UUID))
    first = (PHRASE1_SCRIPT.replace("__TPMPY__", tpm_py)
             .replace("__SYSDPY__", sysd_py)
             .replace("__EVENTS__", ",".join(e.hex() for e in events)))
    return (first, PHRASE2_SCRIPT.replace("__UUID__", PHRASE_UUID),
            PHRASE2B_SCRIPT.replace("__UUID__", PHRASE_UUID))


def run_phrase(vm: "VM", kv: dict[str, str], events: list[bytes],
               artifacts: str) -> bool:
    """C4: seal a phrase in the guest's TPM, hand it back on a new USB stick,
    and let sysd unseal it. Adds tpm_* and phrase_* keys."""
    if vm.qmp is None:
        return False
    first, second, third = phrase_scripts(events)
    start = len(vm.console.raw())
    vm.console.send_paced(first)
    try:
        vm.console.expect(PHRASE1_DONE, timeout=300, from_pos=start)
    except TimeoutError:
        log("  PXV_PHRASE1_DONE never appeared")
        return False
    out = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
    kv.update({k: v for k, v in out.items() if k in PHRASE_KV})
    blob = out.get("phrase_blob", "")
    if not re.fullmatch(r"[A-Za-z0-9+/=]{64,}", blob):
        log("  no sealed phrase came back from the guest")
        return False
    stick = os.path.join(artifacts, "phrase-stick.img")
    make_phrase_stick(stick, blob)
    try:
        vm.qmp.command("blockdev-add", **{
            "node-name": "pxphrase", "driver": "raw", "read-only": False,
            "file": {"driver": "file", "filename": stick, "read-only": False}})
        vm.qmp.command("device_add", driver="usb-storage", bus="xhci.0",
                       drive="pxphrase", id="pxphrasedev", serial="pxvphrase",
                       removable=True)
    except QmpError as e:
        log(f"  phrase stick hot-plug failed: {e}")
        return False
    log("  sealed phrase handed back on a new USB stick; sysd unseals it")
    start = len(vm.console.raw())
    vm.console.send_paced(second)
    try:
        vm.console.expect(PHRASE2A_DONE, timeout=300, from_pos=start)
    except TimeoutError:
        log("  PXV_PHRASE2A_DONE never appeared")
        return False
    out = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
    kv.update({k: v for k, v in out.items() if k in PHRASE_KV})
    # F9/C4: the UI itself, driven by keys, while the saved phrase unseals;
    # then F7, importing that vault to a second stick.
    run_ui_flow(vm, kv, artifacts)
    start = len(vm.console.raw())
    vm.console.send_paced(third)
    try:
        vm.console.expect(PHRASE2_DONE, timeout=300, from_pos=start)
    except TimeoutError:
        log("  PXV_PHRASE2_DONE never appeared")
        return False
    out = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
    kv.update({k: v for k, v in out.items() if k in PHRASE_KV})
    return all(k in kv for k in PHRASE_KV)


# F9/C4 UI flow. Letters and digits only: each is one QMP qcode.
UI_VAULT_PASSWORD = "pxvuigate2026"
UI_WRONG_PASSWORD = "pxvwrongpass9"
# C4: typed into the save dialog (letters only: QEMU send-key qcodes).
UI_SAVED_PHRASE = "pxvuiphrase"


IMPORT_UUID = "C4C4-0002"


def make_import_stick(path: str) -> None:
    """F7: an empty FAT stick, the import target."""
    with open(path, "wb") as f:
        f.truncate(32 * 1024 * 1024)
    subprocess.run(["mkfs.vfat", "-i", IMPORT_UUID.replace("-", ""), "-n",
                    "PXIMPORT", path], check=True, stdout=subprocess.DEVNULL)


RECOVER_UUID = "C4C4-0003"
RECOVER_DIR = "Vault"
# The recover screen prefills "<folder> recovered" (F8).
RECOVER_NEW_DIR = RECOVER_DIR + " recovered"
RECOVER_FILES = {"pxv-rec-a.txt": b"pyxisOS F8 recovered A\n",
                 "pxv-rec-b.txt": b"pyxisOS F8 recovered B, the newer one\n"}


def _recover_cli(*args: str) -> "subprocess.CompletedProcess[str]":
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cli = os.path.join(repo, VAULT_CLI)
    if not os.path.isfile(cli):
        die_env(f"the F8 recover test needs {VAULT_CLI}: run `cargo build --release "
                f"-p pyxis-cli` first")
    return subprocess.run([cli, "--password-stdin", *args],
                          input=UI_VAULT_PASSWORD + "\n", capture_output=True, text=True)


def _recover_list(vdir: str) -> list[str]:
    out = _recover_cli("list", vdir).stdout
    return sorted(row.split()[3] for row in out.splitlines()
                  if len(row.split()) == 4 and row.split()[2] == "bytes")


def _sha256(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def make_recover_stick(path: str, uuid: str = RECOVER_UUID) -> dict[str, str]:
    """F8: a FAT stick whose Vault/ is degraded the way a crash leaves it: the
    older superblock copy torn, the newer one (with both files) intact. Returns
    the SHA-256 of vault.pxh and vault.pxc as copied onto the stick."""
    work = os.path.join(os.path.dirname(path), "recover-work")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    vdir = os.path.join(work, "vault")
    r = _recover_cli("create", vdir, "--strength", "low", "--pages", "8")
    if r.returncode != 0:
        die_env(f"F8: pyxis create failed: {r.stderr.strip()[-200:]}")
    for name, data in RECOVER_FILES.items():
        src = os.path.join(work, name)
        with open(src, "wb") as f:
            f.write(data)
        if _recover_cli("add", vdir, src).returncode != 0:
            die_env(f"F8: pyxis add {name} failed")
    # Tear the copy holding the older generation: the vault then opens the
    # newer one read-only, "degraded", with every file (Vault Law 13).
    container = os.path.join(vdir, "vault.pxc")
    page = 1024 * 1024
    for slot in (1, 0):
        with open(container, "r+b") as f:
            f.seek(slot * page + 50)
            b = f.read(1)
            f.seek(slot * page + 50)
            f.write(bytes([b[0] ^ 0xFF]))
        check = _recover_cli("check", vdir)
        if ("degraded" in check.stdout and check.returncode != 0
                and _recover_list(vdir) == sorted(RECOVER_FILES)):
            break
        with open(container, "r+b") as f:
            f.seek(slot * page + 50)
            f.write(b)
    else:
        die_env("F8: could not make a degraded vault that still lists both files")
    with open(path, "wb") as f:
        f.truncate(64 * 1024 * 1024)
    subprocess.run(["mkfs.vfat", "-i", uuid.replace("-", ""), "-n",
                    "PXRECOVER", path], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["mmd", "-i", path, "::" + RECOVER_DIR], check=True)
    header = os.path.join(vdir, "vault.pxh")
    subprocess.run(["mcopy", "-i", path, header, container, "::" + RECOVER_DIR + "/"],
                   check=True)
    return {"vault.pxh": _sha256(header), "vault.pxc": _sha256(container)}


def check_recover_stick(path: str, before: dict[str, str], kv: dict[str, str],
                        target: str = "", prefix: str = "rec_host") -> None:
    """F8, on the host after unplugging: the new folder's files (on `target`,
    default the same stick), a full `pyxis check` and listing of the
    recovered vault, and the original's hashes. Adds <prefix>_* keys."""
    target = target or path
    out = os.path.join(os.path.dirname(path), "recover-out")
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    new = os.path.join(out, "new")
    r = subprocess.run(["mcopy", "-s", "-i", target, "::" + RECOVER_NEW_DIR, new],
                       capture_output=True, text=True)
    names = sorted(os.listdir(new)) if r.returncode == 0 and os.path.isdir(new) else []
    kv[prefix + "_names"] = "+".join(names) or "missing"
    check = _recover_cli("check", new) if names else None
    kv[prefix + "_check"] = ("missing" if check is None else
                             "ok" if check.returncode == 0 and "degraded" not in check.stdout
                             else f"rc{check.returncode}")
    kv[prefix + "_list"] = "+".join(_recover_list(new)) if names else "missing"
    exported = os.path.join(out, "exported")
    os.makedirs(exported)
    differs = []
    for name, data in RECOVER_FILES.items():
        ok = bool(names) and _recover_cli("export", new, name, exported).returncode == 0
        try:
            with open(os.path.join(exported, name), "rb") as f:
                ok = ok and f.read() == data
        except OSError:
            ok = False
        if not ok:
            differs.append(name)
    kv[prefix + "_content"] = "same" if not differs else "differs:" + ",".join(differs)
    header = os.path.join(new, "vault.pxh")
    kv[prefix + "_fresh"] = ("yes" if os.path.isfile(header)
                             and _sha256(header) != before["vault.pxh"] else "no")
    r = subprocess.run(["mdir", "-b", "-i", path, "::" + RECOVER_DIR],
                       capture_output=True, text=True)
    kv[prefix + "_orig_names"] = "+".join(sorted(
        line.rstrip("/").rsplit("/", 1)[-1] for line in r.stdout.splitlines()
        if line.strip())) or "none"
    # Top-level entries on the source stick: B must create nothing there.
    r = subprocess.run(["mdir", "-b", "-i", path, "::"], capture_output=True, text=True)
    kv[prefix + "_source_dirs"] = "+".join(sorted(
        line.rstrip("/").rsplit("/", 1)[-1] for line in r.stdout.splitlines()
        if line.strip())) or "none"
    orig = os.path.join(out, "orig")
    os.makedirs(orig)
    same = True
    for name, digest in before.items():
        dst = os.path.join(orig, name)
        r = subprocess.run(["mcopy", "-i", path, f"::{RECOVER_DIR}/{name}", dst],
                           capture_output=True)
        same = same and r.returncode == 0 and _sha256(dst) == digest
    kv[prefix + "_orig"] = "same" if same else "changed"
    shutil.rmtree(out, ignore_errors=True)


def run_recover_flow(vm: "VM", kv: dict[str, str], artifacts: str,
                     step, press, type_text, shot, wait_drawn) -> None:
    """F8 (option A): after the F7 flow's panic lock, a stick with a degraded
    vault is plugged in and only it is allowed and mounted read-only. Keys:
    Enter opens the vault tile, the password, Enter; the degraded banner's
    "Recover this vault…" has the focus: Enter, Tab to the password (the new
    folder's name is prefilled), the password, Enter; Enter on the summary
    opens the recovered vault. Adds ui_rec_* and rec_host_* keys."""
    py = "python3 /run/pxv-phrase.py"
    stick = os.path.join(artifacts, "recover-stick.img")
    before = make_recover_stick(stick)
    vm.qmp.command("blockdev-add", **{
        "node-name": "pxrecover", "driver": "raw", "read-only": False,
        "file": {"driver": "file", "filename": stick, "read-only": False}})
    vm.qmp.command("device_add", driver="usb-storage", bus="xhci.0",
                   drive="pxrecover", id="pxrecoverdev", serial="pxvrecover",
                   removable=True)
    step(f"{UI_STOP}; {py} preprecover ui_rec_prep {RECOVER_UUID} pxvrecover; "
         f"{py} cursor; "
         "systemctl restart pyxis-ui.service", "R0", 150)
    wait_drawn()
    step(f"{py} uiwait ui_rec_listed listed 60 {RECOVER_UUID}", "R1", 90)
    time.sleep(3)
    shot("R1")
    press("ret")
    step(f"{py} uiwait ui_rec_phrase phrase 60 {RECOVER_UUID}", "R2", 90)
    time.sleep(3)
    shot("R2")
    type_text(UI_VAULT_PASSWORD)
    press("ret")
    step(f"{py} uiwait ui_rec_open open 120 {RECOVER_UUID}", "R3", 150)
    time.sleep(3)
    shot("R3")
    press("ret")
    time.sleep(3)
    shot("R4")
    press("tab")
    time.sleep(1)
    type_text(UI_VAULT_PASSWORD)
    press("ret")
    step(f"{py} uiwait ui_rec_done recovered 180 {RECOVER_UUID}", "R5", 210)
    time.sleep(3)
    shot("R5")
    step(f"{py} recfiles ui_rec_files {RECOVER_UUID}", "R6", 60)
    press("ret")
    time.sleep(3)
    press("ctrl", "k")
    time.sleep(2)
    type_text("phrase")
    time.sleep(2)
    press("ret")
    time.sleep(3)
    type_text(UI_SAVED_PHRASE)
    press("ret")
    step(f"{py} uiwait ui_rec_reopened saved 60 {RECOVER_UUID}", "R7", 90)
    shot("R7")
    press("ctrl", "alt", "esc")
    step(f"{py} uiwait ui_rec_panic panic 60 {RECOVER_UUID}", "R8", 90)
    try:
        vm.qmp.command("device_del", id="pxrecoverdev")
        time.sleep(2)
        vm.qmp.command("blockdev-del", **{"node-name": "pxrecover"})
    except QmpError as e:
        log(f"  recover stick removal: {e}")
    check_recover_stick(stick, before, kv)
    run_recover_b_flow(vm, kv, artifacts, step, press, type_text, shot, wait_drawn)


RECOVER_B_UUID = "C4C4-0004"
RECOVER_TARGET_UUID = "C4C4-0005"


def run_recover_b_flow(vm: "VM", kv: dict[str, str], artifacts: str,
                       step, press, type_text, shot, wait_drawn) -> None:
    """F8 option B: a fresh degraded stick and an empty FAT stick, both
    mounted read-only. Keys: Enter opens the vault, password, Enter; Enter on
    "Recover this vault…"; Shift+Tab to "Recover onto", Enter, Down, Enter
    picks the second stick; Tab, password, Enter; Enter on the summary.
    Adds ui_recb_* and recb_host_* keys."""
    py = "python3 /run/pxv-phrase.py"
    src = os.path.join(artifacts, "recover-b-stick.img")
    dst = os.path.join(artifacts, "recover-target.img")
    before = make_recover_stick(src, RECOVER_B_UUID)
    with open(dst, "wb") as f:
        f.truncate(64 * 1024 * 1024)
    subprocess.run(["mkfs.vfat", "-i", RECOVER_TARGET_UUID.replace("-", ""), "-n",
                    "PXTARGET", dst], check=True, stdout=subprocess.DEVNULL)
    for node, dev, serial, image in (("pxrecb", "pxrecbdev", "pxvrecb", src),
                                     ("pxrect", "pxrectdev", "pxvrect", dst)):
        vm.qmp.command("blockdev-add", **{
            "node-name": node, "driver": "raw", "read-only": False,
            "file": {"driver": "file", "filename": image, "read-only": False}})
        vm.qmp.command("device_add", driver="usb-storage", bus="xhci.0",
                       drive=node, id=dev, serial=serial, removable=True)
    step(f"{UI_STOP}; {py} preprecover ui_recb_prep {RECOVER_B_UUID} pxvrecb; "
         f"{py} preprecover ui_recb_prept {RECOVER_TARGET_UUID} pxvrect; "
         f"{py} cursor; systemctl restart pyxis-ui.service", "B0", 200)
    wait_drawn()
    step(f"{py} uiwait ui_recb_listed listed 60 {RECOVER_B_UUID}", "B1", 90)
    time.sleep(3)
    shot("B1")
    press("ret")
    step(f"{py} uiwait ui_recb_phrase phrase 60 {RECOVER_B_UUID}", "B2", 90)
    time.sleep(3)
    type_text(UI_VAULT_PASSWORD)
    press("ret")
    step(f"{py} uiwait ui_recb_open open 120 {RECOVER_B_UUID}", "B3", 150)
    time.sleep(3)
    shot("B3")
    press("ret")
    time.sleep(3)
    shot("B4")
    press("shift", "tab")
    time.sleep(1)
    press("ret")
    time.sleep(2)
    shot("B5")
    press("down")
    time.sleep(1)
    press("ret")
    time.sleep(2)
    shot("B6")
    press("tab")
    time.sleep(1)
    type_text(UI_VAULT_PASSWORD)
    press("ret")
    step(f"{py} uiwait ui_recb_done recovered_b 180 {RECOVER_TARGET_UUID}", "B7", 210)
    time.sleep(3)
    shot("B7")
    step(f"{py} recfiles ui_recb_files {RECOVER_TARGET_UUID} {RECOVER_B_UUID}", "B8", 60)
    press("ret")
    time.sleep(3)
    press("ctrl", "k")
    time.sleep(2)
    type_text("phrase")
    time.sleep(2)
    press("ret")
    time.sleep(3)
    type_text(UI_SAVED_PHRASE)
    press("ret")
    step(f"{py} uiwait ui_recb_reopened saved 60 {RECOVER_TARGET_UUID}", "B9", 90)
    shot("B9")
    press("ctrl", "alt", "esc")
    step(f"{py} uiwait ui_recb_panic panic 60 {RECOVER_TARGET_UUID}", "B10", 90)
    for node, dev in (("pxrecb", "pxrecbdev"), ("pxrect", "pxrectdev")):
        try:
            vm.qmp.command("device_del", id=dev)
            time.sleep(2)
            vm.qmp.command("blockdev-del", **{"node-name": node})
        except QmpError as e:
            log(f"  recover-B stick removal: {e}")
    check_recover_stick(src, before, kv, target=dst, prefix="recb_host")


def run_ui_flow(vm: "VM", kv: dict[str, str], artifacts: str = "") -> None:
    """Drive the real UI with QEMU's keyboard: restart it on the start
    screen with the phrase stick blocked, Enter allows the stick (focused
    "Use" button), Enter opens the vault (focused tile), which asks sysd for
    the phrase; a wrong password, then the right one; Ctrl+Alt+Escape. Each
    step is judged by what reached sysd (its audit lines) and by the mounts
    and the vault lock, never by pixels. Adds ui_* keys."""
    if vm.qmp is None:
        return
    py = "python3 /run/pxv-phrase.py"

    def step(command: str, tag: str, timeout: float = 120) -> None:
        kv.update({k: v for k, v in hotkey_step(vm, command, tag, timeout).items()
                   if k in PHRASE_KV})

    def press(*keys: str) -> None:
        vm.qmp.command("send-key", keys=[{"type": "qcode", "data": k} for k in keys])

    def type_text(text: str) -> None:
        for ch in text:
            press(ch)
            time.sleep(0.08)

    shots = os.path.dirname(vm.qemu_log)

    def shot(tag: str) -> None:
        vm.screendump(os.path.join(shots, f"screen-ui-{tag}.ppm"))

    def wait_drawn() -> None:
        # The restarted UI must be on screen before any key is sent: keys
        # sent to a black screen are lost or land on a later widget.
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            scr = vm.screendump(os.path.join(shots, "screen-uiflow.ppm"))
            if scr is not None and scr.looks_like_ui():
                return
            time.sleep(1)
        log("  UI flow: the restarted UI never appeared on screen")

    step(f"{UI_STOP}; {py} allowothers ui_other_sticks; {py} cursor; "
         "systemctl restart pyxis-ui.service", "U0")
    wait_drawn()
    # The start screen has listed the sticks and mounted every stick allowed
    # by allowothers; one frame later the first "Use" button is focused.
    step(f"{py} uiwait ui_listed listed_ready 60", "U1", 90)
    time.sleep(2)
    shot("U1")
    try:
        press("ret")
        step(f"{py} uiwait ui_allow allowed 60", "U2", 90)
        shot("U2")
        time.sleep(2)
        press("ret")
        step(f"{py} uiwait ui_phrase phrase 60", "U3", 90)
        shot("U3")
        time.sleep(3)
        type_text(UI_WRONG_PASSWORD)
        press("ret")
        # Nothing may reach sysd, so there is no event to wait for: give the
        # read-only check (Argon2 "low") ample time, then look.
        step(f"{py} uiwait ui_wrong none 10", "U4", 60)
        shot("U4")
        type_text(UI_VAULT_PASSWORD)
        press("ret")
        step(f"{py} uiwait ui_open open 90", "U5", 120)
        shot("U5")
        # C4: Ctrl+K, "phrase", Enter opens "Phrase for this PC"; the field
        # has the focus; type the phrase, Enter saves it through sysd.
        time.sleep(3)
        press("ctrl", "k")
        time.sleep(2)
        type_text("phrase")
        time.sleep(2)
        shot("P0")
        press("ret")
        time.sleep(3)
        shot("P1")
        type_text(UI_SAVED_PHRASE)
        press("ret")
        step(f"{py} uiwait ui_saved saved 60", "P2", 90)
        shot("P2")
        step(f"{py} showtext ui_saved_show Vault {UI_SAVED_PHRASE}", "P3", 60)
        press("ctrl", "alt", "esc")
        step(f"{py} uiwait ui_panic panic 60", "U6", 90)
        shot("U6")
        if artifacts:
            run_import_flow(vm, kv, artifacts, step, press, type_text, shot,
                            wait_drawn)
            run_recover_flow(vm, kv, artifacts, step, press, type_text, shot,
                             wait_drawn)
    except QmpError as e:
        log(f"  QMP send-key failed: {e}")
    # For the log only: sysd, usbguard and kernel lines since the UI restart,
    # with monotonic times (logs/probe-serial.log, screen-ui-*.ppm).
    cur = "--after-cursor=$(cat /run/pxv-ui-cursor)"
    hotkey_step(vm, "echo PXV_UIDIAG_BEGIN; "
                f"journalctl -q --no-pager -o short-monotonic {cur} -u pyxis-sysd -u usbguard; "
                f"journalctl -q --no-pager -o short-monotonic {cur} -k; "
                "echo PXV_UIDIAG_END", "U7", 60)


# The start screen mounts every allowed stick it sees. Left running while root
# allows and mounts the sticks for the next flow, it can win the race for one,
# and root's own device_mount then answers "already mounted" (conflict). So the
# UI is stopped first; each setup step ends by restarting it.
UI_STOP = "systemctl stop pyxis-ui.service"


def run_import_flow(vm: "VM", kv: dict[str, str], artifacts: str,
                    step, press, type_text, shot, wait_drawn) -> None:
    """F7: after the F9 flow's panic lock. An empty FAT stick is plugged in;
    root allows and mounts it and the phrase stick read-only and restarts the
    UI. Keys: the vault tile has the focus, Tab reaches its "More actions",
    Enter opens that menu with "Import to another stick" focused, Enter opens
    it (folder name prefilled, focused), Enter, the source password, Enter.
    Adds ui_imp_* keys."""
    py = "python3 /run/pxv-phrase.py"
    stick = os.path.join(artifacts, "import-stick.img")
    make_import_stick(stick)
    vm.qmp.command("blockdev-add", **{
        "node-name": "pximport", "driver": "raw", "read-only": False,
        "file": {"driver": "file", "filename": stick, "read-only": False}})
    vm.qmp.command("device_add", driver="usb-storage", bus="xhci.0",
                   drive="pximport", id="pximportdev", serial="pxvimport",
                   removable=True)
    step(f"{UI_STOP}; {py} prepimport ui_imp_prep {IMPORT_UUID}; {py} cursor; "
         "systemctl restart pyxis-ui.service", "I0", 150)
    wait_drawn()
    step(f"{py} uiwait ui_imp_listed listed 60", "I1", 90)
    time.sleep(3)
    shot("I1")
    press("tab")
    time.sleep(1)
    press("ret")
    time.sleep(2)
    shot("I1b")
    press("ret")
    step(f"{py} uiwait ui_imp_screen phrase 60 {IMPORT_UUID}", "I2", 90)
    time.sleep(3)
    shot("I2")
    press("ret")
    time.sleep(1)
    type_text(UI_VAULT_PASSWORD)
    press("ret")
    step(f"{py} uiwait ui_import open 120 {IMPORT_UUID}", "I3", 150)
    shot("I3")
    step(f"{py} importcheck ui_imp_files {IMPORT_UUID}", "I4", 60)
    press("ctrl", "alt", "esc")
    step(f"{py} uiwait ui_imp_panic panic 60 {IMPORT_UUID}", "I5", 90)
    # Unplug it again: the later tests expect their own set of sticks.
    try:
        vm.qmp.command("device_del", id="pximportdev")
        time.sleep(2)
        vm.qmp.command("blockdev-del", **{"node-name": "pximport"})
    except QmpError as e:
        log(f"  import stick removal: {e}")


# H1: filesystem allowlist. One hot-plugged GPT stick: an ext4 partition
# (allowed, mounted read-only with norecovery) and an ext2 partition (the
# built-in ext4 driver would parse it too, so it must be refused by name).
FS_EXT4_UUID = "c4f5e1a0-0000-4000-8000-0000000000e4"
FS_EXT2_UUID = "c4f5e1a0-0000-4000-8000-0000000000e2"
FS_TEXT = "pyxisOS H1 ext4 read-only mount\n"
# kernel/fs entries mkosi.postinst keeps (H1 keep-list).
FS_KEEP = ("erofs", "fat", "exfat", "nls", "pstore", "quota")
# Of the filesystems the probe tries, the ones the Arch kernel builds in (no
# module to remove). virtiofs needs a hypervisor's virtio-fs device, never a
# USB stick. Anything else showing up here is a kernel change to review.
FS_BUILTIN_KNOWN = ("virtiofs",)


def make_fs_stick(path: str) -> None:
    """80 MiB GPT: partition 1 ext4 (FS_EXT4_UUID, HELLO.TXT), partition 2
    ext2 (FS_EXT2_UUID). Both 32 MiB, Linux filesystem type."""
    for tool in ("mkfs.ext4", "sfdisk"):
        if shutil.which(tool) is None:
            die_env(f"the fs test needs {tool} on the host (e2fsprogs / util-linux)")
    mib = 1024 * 1024
    work = os.path.dirname(path)
    with open(path, "wb") as f:
        f.truncate(80 * mib)
    linux = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
    layout = (f"label: gpt\nstart=2048, size=65536, type={linux}\n"
              f"start=67584, size=65536, type={linux}\n")
    subprocess.run(["sfdisk", "--quiet", path], input=layout.encode(),
                   check=True, stdout=subprocess.DEVNULL)
    src = os.path.join(work, "fs-ext4-root")
    shutil.rmtree(src, ignore_errors=True)
    os.mkdir(src)
    with open(os.path.join(src, "HELLO.TXT"), "w", encoding="ascii") as f:
        f.write(FS_TEXT)
    parts = []
    for name, extra, uuid in (("ext4", ["-d", src], FS_EXT4_UUID),
                              ("ext2", ["-t", "ext2"], FS_EXT2_UUID)):
        img = os.path.join(work, f"fs-{name}.img")
        if os.path.exists(img):
            os.unlink(img)
        subprocess.run(["mkfs.ext4", "-q", "-F", "-U", uuid, "-L", f"PXV{name.upper()}",
                        *extra, img, "32M"], check=True, stdout=subprocess.DEVNULL)
        parts.append(img)
    with open(path, "r+b") as out:
        for img, sector in zip(parts, (2048, 67584)):
            out.seek(sector * 512)
            with open(img, "rb") as f:
                shutil.copyfileobj(f, out)
            os.unlink(img)
    shutil.rmtree(src, ignore_errors=True)


FS_PY = """import json, socket, sys
TEXT = "__TEXT__"
def call(req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(120)
    s.connect("/run/pyxis/sysd.sock")
    s.sendall((json.dumps(req) + chr(10)).encode())
    buf = b""
    while not buf.endswith(chr(10).encode()):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf) if buf.strip() else {}
def kv(key, value):
    print("PXV_KV " + key + "=" + str(value).replace(" ", "_"))
op = sys.argv[1]
if op == "eject":
    try:
        r = call({"op": "device_eject", "uuid": sys.argv[3]})
    except OSError as e:
        r = {"result": "oserror:" + type(e).__name__}
    kv(sys.argv[2], str(r.get("result")) + ":" + str(r.get("code", r.get("unmounted", "")))
       + ":" + str(r.get("usb_blocked", "")))
elif op == "allowed":
    devs = call({"op": "usb_storage_list"}).get("devices", [])
    hit = [d for d in devs if d.get("serial") == "pxvfs"]
    kv(sys.argv[2], ("allowed" if hit[0].get("allowed") else "blocked") if hit else "missing")
elif op == "status":
    try:
        kv(sys.argv[2], call({"op": "boot_status"}).get("result", "missing"))
    except OSError as e:
        kv(sys.argv[2], "oserror:" + type(e).__name__)
elif op == "allow":
    devs = call({"op": "usb_storage_list"}).get("devices", [])
    hit = [d for d in devs if d.get("serial") == "pxvfs"]
    r = call({"op": "usb_storage_allow", "id": hit[0]["id"]}) if hit else {}
    kv("fs_allow", r.get("result", "missing"))
elif op == "mount":
    key, uuid = sys.argv[2], sys.argv[3]
    devs = call({"op": "devices_list"}).get("devices", [])
    hit = [d for d in devs if d.get("uuid") == uuid]
    if not hit:
        kv(key, "not_listed")
        sys.exit(0)
    r = call({"op": "device_mount", "device": hit[0]["device"]})
    if r.get("result") != "mounted":
        kv(key, str(r.get("result")) + ":" + str(r.get("code", "")) + ":"
           + str(r.get("message", "")))
        sys.exit(0)
    point = r.get("mount_point", "")
    kv(key, "mounted:" + str(r.get("filesystem")))
    opts = [l.split()[3] for l in open("/proc/self/mounts") if l.split()[1] == point]
    kv(key + "_opts", opts[-1] if opts else "missing")
    try:
        with open(point + "/HELLO.TXT", encoding="ascii") as f:
            kv(key + "_read", "match" if f.read() == TEXT else "mismatch")
    except OSError as e:
        kv(key + "_read", "error:" + type(e).__name__)
"""

FS_SCRIPT = """stty -echo
cat > /run/pxv-fs.py <<'PXVFS'
__FSPY__PXVFS
sleep 3
python3 /run/pxv-fs.py allow
echo PXV_KV fs_dev=$(udevadm wait --timeout=30 /dev/disk/by-uuid/__EXT4__ /dev/disk/by-uuid/__EXT2__ >/dev/null 2>&1 && echo present || echo missing)
udevadm settle --timeout=30
python3 /run/pxv-fs.py mount fs_mount_ext4 __EXT4__
python3 /run/pxv-fs.py mount fs_mount_ext2 __EXT2__
stty echo
echo PXV_FS_DONE
"""
FS_DONE = re.compile(rb"[\r\n]PXV_FS_DONE")
FS_KV = ("fs_allow", "fs_dev", "fs_mount_ext4", "fs_mount_ext4_opts",
         "fs_mount_ext4_read", "fs_mount_ext2")


def run_fs(vm: "VM", kv: dict[str, str], artifacts: str) -> bool:
    """H1: hot-plug the ext4/ext2 stick and ask sysd to mount both."""
    if vm.qmp is None:
        return False
    stick = os.path.join(artifacts, "fs-stick.img")
    make_fs_stick(stick)
    # Writable at the QEMU level (a fresh copy every run): a write-protected
    # stick reads ro=1 whatever pyxisOS does, which would make the M8 checks
    # on this stick (udev BLKROSET at plug-in, restored after a sysd restart)
    # pass or fail for the wrong reason. pyxisOS still mounts it read-only.
    try:
        vm.qmp.command("blockdev-add", **{
            "node-name": "pxfs", "driver": "raw", "read-only": False,
            "file": {"driver": "file", "filename": stick, "read-only": False}})
        vm.qmp.command("device_add", driver="usb-storage", bus="xhci.0",
                       drive="pxfs", id="pxfsdev", serial="pxvfs",
                       removable=True)
    except QmpError as e:
        log(f"  filesystem stick hot-plug failed: {e}")
        return False
    log("  ext4 + ext2 stick plugged in; sysd mounts one, refuses the other")
    script = (FS_SCRIPT.replace("__FSPY__", FS_PY.replace("__TEXT__", FS_TEXT.rstrip("\n") + "\\n"))
              .replace("__EXT4__", FS_EXT4_UUID).replace("__EXT2__", FS_EXT2_UUID))
    start = len(vm.console.raw())
    vm.console.send_paced(script)
    try:
        vm.console.expect(FS_DONE, timeout=240, from_pos=start)
    except TimeoutError:
        log("  PXV_FS_DONE never appeared")
        return False
    out = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
    kv.update({k: v for k, v in out.items() if k in FS_KV})
    return all(k in kv for k in ("fs_allow", "fs_mount_ext4", "fs_mount_ext2"))


def eval_fs_tests(report: Report, kv: dict[str, str], ran: bool) -> None:
    """H1: only vault filesystems reach the kernel."""
    group = "fs"
    kdirs = [d for d in kv.get("fs_kdirs", "").split(",") if d]
    extra = [d for d in kdirs if d not in FS_KEEP]
    report.add(group, "the image ships only vault filesystem modules", "H1",
               "fat" in kdirs and "exfat" in kdirs and not extra,
               f"kernel/fs: {','.join(kdirs) or 'none'}; unexpected: "
               f"{','.join(extra) or 'none'}")
    report.add(group, "no other filesystem module can load", "H1",
               kv.get("fs_kmod") == "" and kv.get("fs_kmod_control") == "yes",
               f"loadable modules found: {kv.get('fs_kmod') or 'none'} "
               f"(control vfat+exfat: {kv.get('fs_kmod_control', '?')})")
    builtin = [m for m in kv.get("fs_kbuiltin", "").split(",") if m]
    # A modules.builtin that could not be read would hide every built-in
    # driver: require a plausible line count.
    lines = int(kv.get("fs_builtin_lines", "0") or 0)
    report.add(group, "no unexpected filesystem is built into the kernel", "H1",
               lines >= 50
               and not [m for m in builtin if m not in FS_BUILTIN_KNOWN],
               f"built in: {','.join(builtin) or 'none'} "
               f"(known: {','.join(FS_BUILTIN_KNOWN)}; "
               f"modules.builtin lines: {lines})")
    report.add(group, "udev does not hand btrfs devices to the kernel", "H1",
               kv.get("fs_btrfs_rules") == "0",
               f"64-btrfs rules found: {kv.get('fs_btrfs_rules', '?')}")
    if not ran:
        report.add(group, "filesystem stick steps completed (harness check)", "H1",
                   False, "see logs/probe-serial.log for PXV_FS")
    opts = kv.get("fs_mount_ext4_opts", "").split(",")
    report.add(group, "an ext4 partition mounts read-only and can be read", "LAW-03.3",
               kv.get("fs_mount_ext4") == "mounted:ext4"
               and kv.get("fs_mount_ext4_read") == "match"
               and all(o in opts for o in ("ro", "nosuid", "nodev", "noexec")),
               f"allow={kv.get('fs_allow', '?')}, dev={kv.get('fs_dev', '?')}, "
               f"mount={kv.get('fs_mount_ext4', '?')}, "
               f"opts={kv.get('fs_mount_ext4_opts', '?')}, "
               f"read={kv.get('fs_mount_ext4_read', '?')}")
    ext2 = kv.get("fs_mount_ext2", "")
    report.add(group, "an ext2 partition is refused (not on the allowlist)", "H1",
               ext2.startswith("error:unsupported:filesystem_is_not_on_the"),
               f"mount={ext2 or '?'}")


# M6: sysd dies while a stick is mounted. Runs after the vault test (on its
# second boot) and before the detach test, with the H1 ext4 stick still
# plugged in. Expected: the UI is stopped with sysd (BindsTo=), the new sysd
# finds the mount it does not know about and runs the panic-lock teardown
# before it reports ready, then starts the UI again.
CRASH_SCRIPT = r"""stty -echo
cat > /run/pxv-fs.py <<'PXVFS'
__FSPY__PXVFS
python3 /run/pxv-fs.py allow
udevadm wait --timeout=30 /dev/disk/by-uuid/__EXT4__ >/dev/null 2>&1
udevadm settle --timeout=30
python3 /run/pxv-fs.py mount eject_mount __EXT4__
EINV=$(systemctl show -p InvocationID --value pyxis-ui.service):$(systemctl show -p NRestarts --value pyxis-sysd.service)
python3 /run/pxv-fs.py allowed eject_allowed_before
python3 /run/pxv-fs.py eject eject_first __EXT4__
echo PXV_KV eject_units=$(systemctl list-units --plain --no-legend --state=active 'run-pyxis-mounts-*.mount' | cut -d' ' -f1 | tr '\n' ',')
echo PXV_KV eject_mounted=$(findmnt -rn -o TARGET /run/pyxis/mounts/__EXT4__ 2>/dev/null | wc -l)
python3 /run/pxv-fs.py allowed eject_allowed_after
python3 /run/pxv-fs.py eject eject_second __EXT4__
python3 /run/pxv-fs.py eject eject_bad ../etc
echo PXV_KV eject_same=$([ "$(systemctl show -p InvocationID --value pyxis-ui.service):$(systemctl show -p NRestarts --value pyxis-sysd.service)" = "$EINV" ] && echo yes || echo no)
python3 /run/pxv-fs.py allow
udevadm wait --timeout=30 /dev/disk/by-uuid/__EXT4__ >/dev/null 2>&1
udevadm settle --timeout=30
python3 /run/pxv-fs.py mount crash_mount __EXT4__
echo PXV_KV crash_units_before=$(systemctl list-units --plain --no-legend --state=active 'run-pyxis-mounts-*.mount' | cut -d' ' -f1 | tr '\n' ',')
INV=$(systemctl show -p InvocationID --value pyxis-ui.service)
NR=$(systemctl show -p NRestarts --value pyxis-sysd.service)
echo PXV_KV crash_before=$INV:$NR
systemctl kill -s KILL pyxis-sysd.service
for i in $(seq 1 90); do
  sleep 1
  [ "$(systemctl show -p NRestarts --value pyxis-sysd.service)" != "$NR" ] || continue
  [ "$(systemctl is-active pyxis-sysd.service)" = active ] || continue
  [ "$(systemctl is-active pyxis-ui.service)" = active ] || continue
  [ "$(systemctl show -p InvocationID --value pyxis-ui.service)" != "$INV" ] && break
done
echo PXV_KV crash_after=$(systemctl show -p InvocationID --value pyxis-ui.service):$(systemctl show -p NRestarts --value pyxis-sysd.service):$(systemctl is-active pyxis-sysd.service):$(systemctl is-active pyxis-ui.service)
echo PXV_KV crash_units_after=$(systemctl list-units --plain --no-legend --state=active 'run-pyxis-mounts-*.mount' | cut -d' ' -f1 | tr '\n' ',')
echo PXV_KV crash_recovered=$(journalctl -b -u pyxis-sysd.service -o cat --no-pager | python3 -c 'import sys; print(sum("survived a restart" in l for l in sys.stdin))')
python3 /run/pxv-fs.py status crash_status
python3 /run/pxv-fs.py allow
udevadm wait --timeout=30 /dev/disk/by-uuid/__EXT4__ >/dev/null 2>&1
udevadm settle --timeout=30
BD=$(readlink -f /dev/disk/by-uuid/__EXT4__)
echo PXV_KV blkro_added=$(cat /sys/class/block/${BD##*/}/ro 2>/dev/null || echo none)
blockdev --setrw "$BD"
echo PXV_KV blkro_cleared=$(cat /sys/class/block/${BD##*/}/ro 2>/dev/null || echo none)
INV=$(systemctl show -p InvocationID --value pyxis-ui.service)
NR=$(systemctl show -p NRestarts --value pyxis-sysd.service)
systemctl kill -s KILL pyxis-sysd.service
for i in $(seq 1 90); do
  sleep 1
  [ "$(systemctl show -p NRestarts --value pyxis-sysd.service)" != "$NR" ] || continue
  [ "$(systemctl is-active pyxis-sysd.service)" = active ] || continue
  [ "$(systemctl is-active pyxis-ui.service)" = active ] || continue
  [ "$(systemctl show -p InvocationID --value pyxis-ui.service)" != "$INV" ] && break
done
echo PXV_KV blkro_restart=$(systemctl is-active pyxis-sysd.service):$(cat /sys/class/block/${BD##*/}/ro 2>/dev/null || echo none)
stty echo
echo PXV_CRASH_DONE
"""
CRASH_DONE = re.compile(rb"[\r\n]PXV_CRASH_DONE")
CRASH_KV = ("eject_mount", "eject_allowed_before", "eject_first", "eject_units",
            "eject_mounted", "eject_allowed_after", "eject_second", "eject_bad",
            "eject_same", "crash_mount", "crash_units_before", "crash_before", "crash_after",
            "crash_units_after", "crash_recovered", "crash_status", "blkro_added",
            "blkro_cleared", "blkro_restart")


def run_sysd_crash(vm: "VM", kv: dict[str, str]) -> bool:
    """M6: kill sysd with a stick mounted; it must clean up and bring the UI back."""
    log("  killing pyxis-sysd with the ext4 stick mounted (M6)")
    script = (CRASH_SCRIPT.replace("__FSPY__", FS_PY.replace("__TEXT__", FS_TEXT.rstrip("\n") + "\\n"))
              .replace("__EXT4__", FS_EXT4_UUID))
    start = len(vm.console.raw())
    vm.console.send_paced(script)
    try:
        vm.console.expect(CRASH_DONE, timeout=240, from_pos=start)
    except TimeoutError:
        log("  PXV_CRASH_DONE never appeared")
        return False
    out = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
    kv.update({k: v for k, v in out.items() if k in CRASH_KV})
    return all(k in kv for k in ("crash_before", "crash_after", "crash_units_after"))


def eval_sysd_crash(report: Report, kv: dict[str, str], ran: bool) -> None:
    group = "lifecycle"
    if not ran:
        report.add(group, "sysd crash steps completed (harness check)", "M6", False,
                   "see logs/probe-serial.log for PXV_CRASH")
        return
    report.add(group, "eject: a stick is mounted and allowed first (control)", "M8",
               kv.get("eject_mount") == "mounted:ext4"
               and kv.get("eject_allowed_before") == "allowed",
               f"mount={kv.get('eject_mount', '?')}, usbguard={kv.get('eject_allowed_before', '?')}")
    report.add(group, "eject unmounts the volume and blocks the stick again", "M8",
               kv.get("eject_first") == "ejected:True:True"
               and kv.get("eject_units", "x") == "" and kv.get("eject_mounted") == "0"
               and kv.get("eject_allowed_after") == "blocked",
               f"reply={kv.get('eject_first', '?')}, active mounts="
               f"{kv.get('eject_units', '?') or 'none'}, findmnt={kv.get('eject_mounted', '?')}, "
               f"usbguard={kv.get('eject_allowed_after', '?')}")
    report.add(group, "a second eject is a no-op; a bad volume id is refused", "M8",
               kv.get("eject_second") == "ejected:False:False"
               and kv.get("eject_bad", "").startswith("error:invalid_request"),
               f"second={kv.get('eject_second', '?')}, bad={kv.get('eject_bad', '?')}")
    report.add(group, "eject is not a panic lock (UI and sysd untouched)", "M8",
               kv.get("eject_same") == "yes", f"same InvocationID/NRestarts: "
               f"{kv.get('eject_same', '?')}")
    before = [u for u in kv.get("crash_units_before", "").split(",") if u]
    report.add(group, "a stick is mounted through sysd before the crash (control)",
               "M6", kv.get("crash_mount") == "mounted:ext4" and len(before) == 1,
               f"mount={kv.get('crash_mount', '?')}, units={before}")
    inv0, _, nr0 = kv.get("crash_before", ":").partition(":")
    after = kv.get("crash_after", "").split(":")
    restarted = (len(after) == 4 and after[2] == "active" and after[3] == "active"
                 and after[1] != nr0)
    report.add(group, "a killed sysd is restarted and the UI runs again", "M6",
               restarted, f"after: {kv.get('crash_after', '?')} (sysd restarts before: {nr0})")
    report.add(group, "the UI was stopped with sysd and started anew (BindsTo=)", "M6",
               restarted and bool(inv0) and after[0] != inv0,
               f"InvocationID {inv0 or '?'} -> {after[0] if after else '?'}")
    after_units = [u for u in kv.get("crash_units_after", "?").split(",") if u]
    report.add(group, "the new sysd tears down the mount it inherited", "M6",
               "crash_units_after" in kv and not after_units
               and kv.get("crash_recovered", "0") not in ("0", ""),
               f"active mounts after: {','.join(after_units) or 'none'}, "
               f"recovery log lines: {kv.get('crash_recovered', '?')}")
    report.add(group, "the restarted sysd answers", "M6",
               kv.get("crash_status") == "boot_status",
               f"boot_status: {kv.get('crash_status', '?')}")
    report.add(group, "a stick allowed again comes up read-only (udev BLKROSET rule)",
               "M8", kv.get("blkro_added") == "1",
               f"ro flag after allow: {kv.get('blkro_added', '?')}")
    report.add(group, "a sysd restarted after dying with a volume's read-only flag "
                      "cleared sets it again before serving", "M8",
               kv.get("blkro_cleared") == "0" and kv.get("blkro_restart") == "active:1",
               f"cleared by hand: {kv.get('blkro_cleared', '?')}, after kill and "
               f"restart: {kv.get('blkro_restart', '?')}")


# --------------------------------------------------------------------------
# F1/F6: vault directory write exposure and the LAW-07.4 crash gate
# --------------------------------------------------------------------------

# Two hot-plugged, writable sticks, one per filesystem on the LAW-03.4 `rw`
# allowlist: whole-disk FAT32 and exFAT. Writes are throttled in QEMU so the
# gate can pull a stick, or cut the power, while QEMU's own write counter
# shows the vault command is writing to it (not merely "some time later").
VAULT_STICKS = (
    # tag, volume id (UUID as udev shows it), QEMU serial
    ("vfat", "F1F6-0FA7", "pxvvfat"),
    ("exfat", "F1F6-0EF7", "pxvexfat"),
)
VAULT_STICK_MIB = 256
VAULT_WRITE_BPS = 2 * 1024 * 1024
VAULT_CLI = os.path.join("target", "release", "pyxis")
VAULT_PASSWORD = "pxv-gate-vault-pass"
# The pyxis-cli binary, both helpers and the CLI password ride in the
# harness initrd (/run/pxv-gate), so they come back after the power cut.
VAULT_COMMON_PY = r'''import errno, hashlib, json, os, shutil, socket, subprocess, sys, time
CLI = "/run/pxv-cli/pyxis"
PW = b"__PASSWORD__\n"
STAGING = "/run/pyxis/staging/"
MOUNTS = "/run/pyxis/mounts/"
VAULTS = "/run/pyxis/vaults/"
def kv(key, value):
    print("PXV_KV " + key + "=" + str(value).replace(" ", "_"), flush=True)
def content(name):
    i = int(name.rsplit("-", 1)[1].split(".")[0])
    size = 131072 * (2 + (i * 7) % 11)
    return hashlib.shake_256(("pxv-vault-" + name).encode()).digest(size)
def cli_exe():
    # Inside the UI namespace (pxv-vw.py work) /run/pxv-cli is noexec (H6);
    # UI_ENTER hands over an fd of the CLI opened in the host namespace.
    fd = os.environ.get("PXV_CLI_FD")
    return ("/proc/self/fd/" + fd, (int(fd),)) if fd else (CLI, ())
def cli(*args):
    exe, fds = cli_exe()
    r = subprocess.run([exe, "--password-stdin"] + list(args), input=PW, pass_fds=fds,
                       capture_output=True)
    text = (r.stderr + r.stdout).decode(errors="replace").strip().splitlines()
    return r.returncode, r.stdout.decode(errors="replace"), (text[-1] if text else "")
'''

# Root, in the gate's debug shell.
VAULT_PY = r'''
def call(req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(180)
    s.connect("/run/pyxis/sysd.sock")
    s.sendall((json.dumps(req) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf) if buf.strip() else {}
def res(r):
    out = str(r.get("result"))
    if out == "error":
        out += ":" + str(r.get("code")) + ":" + str(r.get("message", ""))
    return out
def wait_ui(seconds=300):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        state = subprocess.run(["systemctl", "is-active", "pyxis-ui.service"],
                               capture_output=True, text=True).stdout.strip()
        if state == "active" and ui_pid() not in ("", "0"):
            return True
        time.sleep(0.5)
    return False
def ui_pid():
    return subprocess.run(["systemctl", "show", "-p", "MainPID", "--value",
                           "pyxis-ui.service"], capture_output=True,
                          text=True).stdout.strip()
# The UI's mount namespace, as the pyxis user. The UI's namespace is noexec
# outside cage, /opt/pyxis and /usr/lib (H6), so the program is opened in the
# host namespace first and run from that fd (fexecve: the noexec check is the
# host mount's). The UI itself has no such fds. No nsenter/runuser: they
# would have to be exec'd inside the namespace.
UI_ENTER = """__UI_ENTER__"""
def as_ui(args):
    return ["python3", "-c", UI_ENTER, ui_pid(), shutil.which(args[0]) or args[0]] + args[1:]
def device(uuid):
    for d in call({"op": "devices_list"}).get("devices", []):
        if d.get("uuid") == uuid:
            return d["device"]
    return None
def expose(uuid, directory, create):
    dev = device(uuid)
    if dev is None:
        return {"result": "not_listed"}
    return call({"op": "vault_expose", "device": dev, "uuid": uuid,
                 "directory": directory, "create": create})
def mounts():
    out = {}
    for line in open("/proc/self/mountinfo"):
        f = line.split()
        sep = f.index("-")
        out.setdefault(f[4], []).append(f[5] + "|" + f[sep + 1])
    return out
def top(path):
    m = mounts().get(path)
    return m[-1] if m else "none"
def exposure_mounts(uuid=""):
    return sorted(p for p in mounts() if p.startswith((STAGING, MOUNTS, VAULTS))
                  and p.endswith(uuid))
def active_units(uuid="", kinds=("vaults", "staging", "mounts")):
    esc = uuid.replace("-", "\\x2d")
    r = subprocess.run(["systemctl", "list-units", "--all", "--plain", "--no-legend"]
                       + ["run-pyxis-%s-*" % k for k in kinds],
                       capture_output=True, text=True)
    rows = [l.split() for l in r.stdout.splitlines()]
    return [x[0] for x in rows if len(x) > 2 and x[2] == "active" and esc in x[0]]
def stat(path):
    import grp, pwd
    try:
        st = os.stat(path)
    except OSError:
        return "missing"
    return "%s:%s:%o" % (pwd.getpwuid(st.st_uid).pw_name,
                         grp.getgrgid(st.st_gid).gr_name, st.st_mode & 0o7777)
def usb_state(serial):
    for d in call({"op": "usb_storage_list"}).get("devices", []):
        if d.get("serial") == serial:
            return "allowed" if d["allowed"] else "blocked"
    return "missing"
def removal_logs():
    out = subprocess.run(["journalctl", "-b", "-u", "pyxis-sysd.service", "-o", "cat",
                          "--no-pager"], capture_output=True, text=True).stdout
    return sum(1 for l in out.splitlines()
               if l.strip() == "pyxis-sysd: a vault device was removed; panic lock")
def pyxis_pids():
    import pwd
    uid = pwd.getpwnam("pyxis").pw_uid
    pids = []
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                if os.stat("/proc/" + p).st_uid == uid:
                    pids.append(int(p))
            except OSError:
                pass
    return pids
def seed(uuid, key):
    # A new vault as the UI makes one: sysd creates the empty directory, the
    # vault is created in scratch and its ciphertext copied in.
    r = expose(uuid, "Vault", True)
    kv(key + "_create", res(r) + ":" + str(r.get("mount_point", "")))
    src = "/run/pyxis/scratch/pxv-new"
    a = subprocess.run(as_ui([CLI, "--password-stdin", "create", src, "--strength",
                              "low", "--pages", "8"]), input=PW, capture_output=True)
    b = subprocess.run(as_ui(["cp", src + "/vault.pxh", src + "/vault.pxc",
                              VAULTS + uuid + "/"]), capture_output=True)
    subprocess.run(as_ui(["rm", "-rf", src]), capture_output=True)
    kv(key + "_seed", "create%d,copy%d" % (a.returncode, b.returncode))
    kv(key + "_opts_vault", top(VAULTS + uuid))
    return r.get("result") == "vault_exposed"
UI_PROBE = """
import errno, os, sys
print("PXV_KV vault_ui_ids=%d:%d:%s" % (os.getuid(), os.getgid(),
      ",".join(str(g) for g in os.getgroups())))
for arg in sys.argv[1:]:
    kind, key, path = arg.split(":", 2)
    if kind == "s":
        try:
            st = os.stat(path)
            value = "%d:%d:%o" % (st.st_uid, st.st_gid, st.st_mode & 0o7777)
        except OSError as e:
            value = "error:" + errno.errorcode.get(e.errno, str(e.errno))
        print("PXV_KV vault_ui_stat_" + key + "=" + value)
        continue
    if kind == "o":
        hit = [l.split() for l in open("/proc/self/mountinfo") if l.split()[4] == path]
        print("PXV_KV vault_ui_opts_" + key + "=" + (hit[-1][5] if hit else "none"))
        continue
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, b"x")
        os.close(fd)
        value = "yes"
    except OSError as e:
        value = "no:" + errno.errorcode.get(e.errno, str(e.errno))
    print("PXV_KV vault_ui_w_" + key + "=" + value, flush=True)
"""
op, args = sys.argv[1], sys.argv[2:]
if op == "setup":
    kv("vault_ui_up", "yes" if wait_ui() else "no")
    kv("vault_host_scratch", stat("/run/pyxis/scratch") + "|" + top("/run/pyxis/scratch"))
    os.makedirs("/run/pxv-cli", exist_ok=True)
    if not os.path.ismount("/run/pxv-cli"):
        subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=0755,size=16m,nosuid,nodev",
                        "pxvcli", "/run/pxv-cli"])
    shutil.copyfile("/run/pxv-gate/pyxis-cli", CLI)
    os.chmod(CLI, 0o755)
    r = subprocess.run(as_ui([CLI, "--help"]), capture_output=True)
    kv("vault_cli", "ok" if r.returncode == 0 else "rc%d:%s" % (
        r.returncode, r.stderr.decode(errors="replace").strip()[-80:]))
elif op == "allow":
    key, serial, uuid = args
    # A stick plugged in again takes a moment to enumerate.
    end = time.monotonic() + 30
    hit = []
    while not hit and time.monotonic() < end:
        hit = [d for d in call({"op": "usb_storage_list"}).get("devices", [])
               if d.get("serial") == serial]
        if not hit:
            time.sleep(0.5)
    r = call({"op": "usb_storage_allow", "id": hit[0]["id"]}) if hit else {"result": "missing"}
    end = time.monotonic() + 30
    while time.monotonic() < end and not os.path.exists("/dev/disk/by-uuid/" + uuid):
        time.sleep(0.25)
    subprocess.run(["udevadm", "settle", "--timeout=30"])
    while time.monotonic() < end + 15 and device(uuid) is None:
        time.sleep(0.5)
    kv(key, res(r) + ":" + ("listed" if device(uuid) else "unlisted"))
elif op == "phase_a":
    V, X, E = args
    st, ro, va = STAGING + V, MOUNTS + V, VAULTS + V
    call({"op": "session_lock"})
    kv("vault_locked", res(expose(V, "Vault", True)))
    kv("vault_locked_units", len(active_units(V)))
    kv("vault_unlock", res(call({"op": "session_unlock"})))
    dev = device(V)
    kv("vault_premount", res(call({"op": "device_mount", "device": dev})) if dev else "not_listed")
    r = expose(V, "Vault", True)
    kv("vault_create", res(r) + ":" + str(r.get("mount_point", "")))
    kv("vault_opts_staging", top(st))
    kv("vault_opts_ro", top(ro))
    kv("vault_opts_vault", top(va))
    kv("vault_ro_count", len(mounts().get(ro, [])))
    kv("vault_staging_root", stat("/run/pyxis/staging"))
    kv("vault_dir_stat", stat(va))
    # One file name per probe: a write through one path must not make
    # another probe fail with EEXIST instead of the error it is about.
    probes = [(k, d + "/pxv-ui-w-" + k) for k, d in (
        ("vault", va), ("scratch", "/run/pyxis/scratch"), ("ro", ro),
        ("ro_vault", ro + "/Vault"), ("staging", st), ("staging_vault", st + "/Vault"),
        ("vaults_root", VAULTS.rstrip("/")), ("pyxis_run", "/run/pyxis"), ("run", "/run"),
        ("var", "/var/lib"), ("etc", "/etc"))]
    subprocess.run(as_ui(["python3", "-c", UI_PROBE, "o:vault:" + va, "o:ro:" + ro,
                          "o:scratch:/run/pyxis/scratch", "s:scratch:/run/pyxis/scratch",
                          "s:pyxis:/run/pyxis", "s:vaults:/run/pyxis/vaults"]
                         + ["w:%s:%s" % p for p in probes]))
    # Only the vault probe's file may exist on the stick, and only in Vault/.
    on_stick = sorted(d + "/" + n for d in (st, st + "/Vault") for n in os.listdir(d)
                      if n.startswith("pxv-ui-w-"))
    kv("vault_write_landed", ",".join(p[len(st):] for p in on_stick) or "none")
    for _, path in probes:
        try:
            os.unlink(path)
        except OSError:
            pass
    bad = ["..", ".", "a/b", "", "a" + chr(92) + "b", "Va" + chr(0x202E) + "ult",
           "Va" + chr(1) + "ult", "Va" + chr(0x200B) + "ult", "x" * 256]
    kv("vault_badnames", ",".join(str(expose(X, n, True).get("code", "accepted"))
                                  for n in bad))
    kv("vault_badnames_units", len(active_units(X)))
    kv("vault_conflict", res(expose(V, "Other", True)))
    kv("vault_conflict_dir", "yes" if os.path.exists(st + "/Other") else "no")
    if E != "-":
        kv("vault_ext4", res(expose(E, "Vault", True)))
        kv("vault_ext4_units", len(active_units(E, ("vaults", "staging"))))
    src = "/run/pyxis/scratch/pxv-new"
    a = subprocess.run(as_ui([CLI, "--password-stdin", "create", src, "--strength",
                              "low", "--pages", "8"]), input=PW, capture_output=True)
    b = subprocess.run(as_ui(["cp", src + "/vault.pxh", src + "/vault.pxc", va + "/"]),
                       capture_output=True)
    subprocess.run(as_ui(["rm", "-rf", src]), capture_output=True)
    kv("vault_seed", "create%d,copy%d" % (a.returncode, b.returncode))
    kv("vault_release", res(call({"op": "vault_release", "uuid": V})))
    kv("vault_release_left", len(exposure_mounts(V)) + len(active_units(V)))
    kv("vault_release_again", res(call({"op": "vault_release", "uuid": V})))
    kv("vault_exists", res(expose(V, "Vault", True)))
    kv("vault_missing", res(expose(V, "Missing", False)))
    kv("vault_badmagic", res(expose(V, "Plain", False)))
    kv("vault_nofiles", res(expose(V, "Empty", False)))
    kv("vault_rollback_left", len(exposure_mounts(V)) + len(active_units(V)))
    kv("vault_open", res(expose(V, "Vault", False)))
    r = subprocess.run(as_ui([CLI, "--password-stdin", "check", va]), input=PW,
                       capture_output=True)
    kv("vault_open_check", r.returncode)
    pid = ui_pid()
    kv("vault_lock", res(call({"op": "session_lock"})))
    time.sleep(3)
    kv("vault_lock_left", len(exposure_mounts(V)) + len(active_units(V)))
    kv("vault_lock_ui", "same" if ui_pid() == pid else "changed")
    kv("vault_lock_expose", res(expose(V, "Vault", False)))
    call({"op": "session_unlock"})
    seed(X, "vault_x")
    kv("vault_x_opts_staging", top(STAGING + X))
    kv("vault_reopen", res(expose(V, "Vault", False)))
elif op == "start":
    tag, uuid, first = args
    subprocess.Popen(as_ui(["python3", "/run/pxv-gate/pxv-vw.py", "work", tag,
                            VAULTS + uuid, first]),
                     stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)
elif op == "snap":
    json.dump({"pids": pyxis_pids(), "ui": ui_pid(), "logs": removal_logs()},
              open("/run/pxv-snap.json", "w"))
    kv("vault_snap_" + args[0], len(pyxis_pids()))
elif op == "after":
    # Device removal: wait for sysd's panic lock to finish (logged, the UI
    # restarted), then check its postconditions (LAW-05.3, LAW-07.4 b).
    key, other_serial = args
    snap = json.load(open("/run/pxv-snap.json"))
    end = time.monotonic() + 90
    while time.monotonic() < end:
        if (removal_logs() > snap["logs"] and ui_pid() not in ("", "0", snap["ui"])
                and wait_ui(1)):
            break
        time.sleep(0.5)
    time.sleep(3)
    alive = [p for p in snap["pids"] if os.path.exists("/proc/%d" % p)]
    kv(key + "_logged", removal_logs() - snap["logs"])
    kv(key + "_old_alive", "%d/%d" % (len(alive), len(snap["pids"])))
    kv(key + "_left", len(exposure_mounts()) + len(active_units()))
    kv(key + "_locked", res(call({"op": "vault_expose", "device": "/dev/pxv-none",
                                  "uuid": "0000-0000", "directory": "Vault",
                                  "create": False})))
    kv(key + "_other", usb_state(other_serial))
    kv(key + "_scratch", len(os.listdir("/run/pyxis/scratch")))
    kv(key + "_ui", subprocess.run(["systemctl", "is-active", "pyxis-ui.service"],
                                   capture_output=True, text=True).stdout.strip()
       + ":" + ("new" if ui_pid() != snap["ui"] else "same"))
    kv(key + "_sysd", subprocess.run(["systemctl", "show", "-p", "ActiveState,NRestarts",
                                      "--value", "pyxis-sysd.service"], capture_output=True,
                                     text=True).stdout.strip().replace("\n", ":"))
elif op == "verify":
    tag, uuid, key = args
    wait_ui()
    call({"op": "session_unlock"})
    kv(key + "_expose", res(expose(uuid, "Vault", False)))
    subprocess.run(as_ui(["python3", "/run/pxv-gate/pxv-vw.py", "verify", tag,
                          VAULTS + uuid, key]), stdin=subprocess.DEVNULL)
elif op == "release":
    key, uuid = args
    kv(key, res(call({"op": "vault_release", "uuid": uuid})))
    kv(key + "_left", len(exposure_mounts(uuid)) + len(active_units(uuid)))
'''

# The pyxis user, in the UI's mount namespace: the vault workload, and the
# check after a crash. Each line is on the serial console (and drained from
# the UART) before the step it announces starts, so the host's record of
# what was started survives a power cut.
VAULT_WORK_PY = r'''
import termios
def say(tag, kind, name):
    os.write(1, ("PXV_VW %s %s %s\n" % (tag, kind, name)).encode())
    try:
        termios.tcdrain(1)
    except OSError:
        pass
op, tag, vault = sys.argv[1:4]
if op == "work":
    i = int(sys.argv[4])
    src = "/run/pyxis/scratch/pxv-src-" + tag
    os.makedirs(src, exist_ok=True)
    live, fails = [], 0
    while fails < 3:
        name = "%s-%04d.bin" % (tag, i)
        path = src + "/" + name
        with open(path, "wb") as f:
            f.write(content(name))
        say(tag, "add", name)
        rc = cli("add", vault, path, "--auto-grow")[0]
        os.unlink(path)
        say(tag, "added" if rc == 0 else "addfail", name)
        fails = 0 if rc == 0 else fails + 1
        if rc == 0:
            live.append(name)
        i += 1
        if i % 3 == 0 and len(live) > 2:
            victim = live.pop(0)
            say(tag, "rm", victim)
            rc = cli("rm", vault, victim)[0]
            say(tag, "removed" if rc == 0 else "rmfail", victim)
        if i % 4 == 0:
            say(tag, "compact", "-")
            rc = cli("compact", vault)[0]
            say(tag, "compacted" if rc == 0 else "compactfail", "-")
    say(tag, "stop", "-")
elif op == "verify":
    key = sys.argv[4]
    def check(suffix):
        rc, out, last = cli("check", vault)
        kv(key + suffix, "ok" if rc == 0 else "rc%d" % rc)
        # The report's status lines, and how many entries are not healthy.
        status, section, bad = [], "", 0
        for row in out.splitlines():
            head = row.strip().split(":", 1)
            if row.startswith("  ") and not row.startswith("    ") and len(head) == 2:
                section = head[0]
                if head[1].strip():
                    status.append(head[0].replace("Superblock slot ", "slot")
                                  + "=" + head[1].strip())
            elif row.startswith("    ") and not section.startswith("Healthy"):
                bad += 1
        kv(key + suffix + "_report", ";".join(status) + ";unhealthy=%d" % bad)
        return rc
    if check("_check") != 0:
        # A crash while one superblock copy was being written leaves it torn:
        # the vault opens the other copy (the previous generation, Vault Law
        # 13) read-only, "degraded", because it cannot tell a crash from
        # someone hiding a newer copy. The way out is `recover` into a new
        # container: it must be clean and hold the same files. The recovered
        # vault then replaces the degraded one, as the app would.
        dest = "/run/pyxis/scratch/pxv-rec-" + tag
        shutil.rmtree(dest, ignore_errors=True)
        rc, _, last = cli("recover", vault, dest)
        kv(key + "_recover", "ok" if rc == 0 else "rc%d:%s" % (rc, last[-80:]))
        rc, out, _ = cli("list", dest)
        names = sorted(row.split()[3] for row in out.splitlines()
                       if len(row.split()) == 4 and row.split()[2] == "bytes")
        kv(key + "_recovered_names", ",".join(names) or "none")
        saved = vault
        vault = dest
        check("_recovered")
        vault = saved
        for name in ("vault.pxh", "vault.pxc"):
            shutil.copyfile(dest + "/" + name, vault + "/" + name + ".new")
            os.rename(vault + "/" + name + ".new", vault + "/" + name)
        shutil.rmtree(dest, ignore_errors=True)
        check("_restored")
    rc, out, last = cli("list", vault)
    kv(key + "_list", "ok" if rc == 0 else "rc%d:%s" % (rc, last[-100:]))
    names = [row.split()[3] for row in out.splitlines()
             if len(row.split()) == 4 and row.split()[2] == "bytes"]
    dest = "/run/pyxis/scratch/pxv-out-" + tag
    try:
        os.makedirs(dest, exist_ok=True)
    except OSError as e:
        kv(key + "_names", "error:" + errno.errorcode.get(e.errno, str(e.errno)))
        kv(key + "_bad", "unchecked")
        sys.exit(0)
    bad = []
    for name in names:
        rc = cli("export", vault, name, dest)[0]
        try:
            with open(dest + "/" + name, "rb") as f:
                same = f.read() == content(name)
        except OSError:
            same = False
        if rc != 0 or not same:
            bad.append(name)
    shutil.rmtree(dest, ignore_errors=True)
    kv(key + "_names", ",".join(sorted(names)) or "none")
    kv(key + "_bad", ",".join(bad) or "none")
'''
VW_RE = re.compile(rb"PXV_VW (vfat|exfat) (add|added|addfail|rm|removed|rmfail|"
                   rb"compact|compacted|compactfail|stop) (\S+)")
VAULT_STARTS = {"add": ("added", "addfail"), "rm": ("removed", "rmfail"),
                "compact": ("compacted", "compactfail")}


def vault_extras(repo: str) -> tuple[tuple[str, bytes], ...]:
    cli = os.path.join(repo, VAULT_CLI)
    if not os.path.isfile(cli):
        die_env(f"the vault test needs {VAULT_CLI}: run `cargo build --release "
                f"-p pyxis-cli` first")
    with open(cli, "rb") as f:
        binary = f.read()
    common = VAULT_COMMON_PY.replace("__PASSWORD__", VAULT_PASSWORD)

    def script(body: str) -> bytes:
        return (common + body).replace("__UI_ENTER__", UI_ENTER_PY).encode()
    return (("pyxis-cli", binary),
            ("pxv-vault.py", script(VAULT_PY)),
            ("pxv-vw.py", script(VAULT_WORK_PY)))


def make_vault_stick(path: str, fs: str, uuid: str) -> None:
    """A whole-disk ("superfloppy") FAT32 or exFAT stick. The FAT one also
    holds Plain/ (vault-looking files with the wrong magic) and Empty/."""
    with open(path, "wb") as f:
        f.truncate(VAULT_STICK_MIB * 1024 * 1024)
    serial = uuid.replace("-", "")
    if fs == "vfat":
        subprocess.run(["mkfs.vfat", "-F", "32", "-i", serial, "-n", "PXVVFAT", path],
                       check=True, stdout=subprocess.DEVNULL)
        work = os.path.dirname(path)
        fake = os.path.join(work, "fake-vault.pxh")
        with open(fake, "wb") as f:
            f.write(b"NOPE" + bytes(4092))
        subprocess.run(["mmd", "-i", path, "::Plain", "::Empty"], check=True)
        subprocess.run(["mcopy", "-i", path, fake, "::Plain/vault.pxh"], check=True)
        subprocess.run(["mcopy", "-i", path, fake, "::Plain/vault.pxc"], check=True)
        os.unlink(fake)
    else:
        subprocess.run(["mkfs.exfat", "-q", "-i", "0x" + serial, "-L", "PXVEXFAT", path],
                       check=True, stdout=subprocess.DEVNULL)
    probe = subprocess.run(["blkid", "-p", "-o", "export", path], capture_output=True,
                           text=True).stdout.splitlines()
    if f"UUID={uuid}" not in probe or f"TYPE={fs}" not in probe:
        die_env(f"{path}: expected a whole-disk {fs} with UUID {uuid}, blkid says {probe}")


class VaultGuest:
    """Runs pxv-vault.py steps in the debug shell, one line each."""

    def __init__(self, vm: "VM"):
        self.vm = vm
        self.n = 0

    def run(self, args: str, timeout: float = 300) -> dict[str, str]:
        self.n += 1
        marker = f"PXV_VDONE{self.n}"
        start = len(self.vm.console.raw())
        self.vm.console.send_paced(
            f"python3 /run/pxv-gate/pxv-vault.py {args}; "
            f"printf 'PXV_%s%d\\n' VDONE {self.n}")
        self.vm.console.expect(re.compile(rb"[\r\n]" + marker.encode() + rb"[\r\n]"),
                               timeout=timeout, from_pos=start)
        return parse_probe_output(ANSI_RE.sub(b"", self.vm.console.raw()[start:]))


def vault_events(raw: bytes, tag: str) -> list[tuple[str, str]]:
    return [(m.group(2).decode(), m.group(3).decode())
            for m in VW_RE.finditer(ANSI_RE.sub(b"", raw))
            if m.group(1).decode() == tag]


def vault_in_flight(events: list[tuple[str, str]]) -> "tuple[str, str] | None":
    """The step the workload announced and has not finished, if any."""
    if not events:
        return None
    kind, name = events[-1]
    return (kind, name) if kind in VAULT_STARTS else None


def wr_bytes(vm: "VM", node: str) -> int:
    for entry in vm.qmp.command("query-blockstats"):
        if entry.get("node-name") == node:
            return int(entry["stats"]["wr_bytes"])
    return -1


def wait_mid_write(vm: "VM", start: int, tags: tuple[str, ...], kinds: tuple[str, ...],
                   min_added: int, timeout: float = 240) -> "dict | None":
    """Wait until, for every tag, the workload has committed `min_added`
    files and has a step of one of `kinds` in flight, and QEMU saw that
    stick written in the last poll. Returns what was in flight, or None."""
    last = {t: wr_bytes(vm, f"pxv{t}") for t in tags}
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(0.05)
        raw = vm.console.raw()[start:]
        now = {t: wr_bytes(vm, f"pxv{t}") for t in tags}
        ready = {}
        for t in tags:
            events = vault_events(raw, t)
            if events and events[-1][0] == "stop":
                log(f"  {t}: the workload stopped (3 failed steps in a row)")
                return None
            step = vault_in_flight(events)
            if (sum(1 for k, _ in events if k == "added") >= min_added and step
                    and step[0] in kinds and now[t] > last[t]):
                ready[t] = {"step": f"{step[0]} {step[1]}",
                            "written": now[t] - last[t]}
        if len(ready) == len(tags):
            return ready
        last = now
    return None


def vault_plug(vm: "VM", tag: str, serial: str, round_: int) -> None:
    vm.qmp.command("device_add", driver="usb-storage", bus="xhci.0", drive=f"pxv{tag}",
                   id=f"pxv{tag}dev{round_}", serial=serial, removable=True)


def run_vault(vm: "VM", kv: dict[str, str], artifacts: str, ext4_uuid: str,
              boot_timeout: float) -> "dict | None":
    """F1 + F6 (LAW-03.4, LAW-07.4): expose a vault directory on a FAT32 and
    an exFAT stick, then pull each stick mid-write and cut the power with
    both mid-write. The power cut reboots the guest; the probe boot goes on
    in the new boot (run_detach). Returns the workload record for
    eval_vault_tests, or None if a harness step failed."""
    if vm.qmp is None:
        return None
    for tool in ("mkfs.vfat", "mmd", "mcopy", "mkfs.exfat", "blkid"):
        if shutil.which(tool) is None:
            die_env(f"the vault test needs {tool} on the host "
                    "(dosfstools, mtools, exfatprogs, util-linux)")
    uuid = {tag: u for tag, u, _ in VAULT_STICKS}
    serial = {tag: s for tag, _, s in VAULT_STICKS}
    try:
        for tag, volume, ser in VAULT_STICKS:
            path = os.path.join(artifacts, f"vault-{tag}.img")
            make_vault_stick(path, tag, volume)
            vm.qmp.command("object-add", **{"qom-type": "throttle-group",
                                            "id": f"pxvthr{tag}",
                                            "limits": {"bps-write": VAULT_WRITE_BPS}})
            vm.qmp.command("blockdev-add", **{
                "node-name": f"pxv{tag}raw", "driver": "raw",
                "file": {"driver": "file", "filename": path}})
            vm.qmp.command("blockdev-add", **{
                "node-name": f"pxv{tag}", "driver": "throttle",
                "throttle-group": f"pxvthr{tag}", "file": f"pxv{tag}raw"})
            vault_plug(vm, tag, ser, 1)
    except QmpError as e:
        log(f"  vault stick hot-plug failed: {e}")
        return None
    log("  FAT32 + exFAT vault sticks plugged in (writes throttled to "
        f"{VAULT_WRITE_BPS // 1024} KiB/s)")
    g = VaultGuest(vm)
    record: dict = {"scenarios": {}}
    try:
        kv.update(g.run("setup"))
        for tag, _, _ in VAULT_STICKS:
            kv.update(g.run(f"allow vault_allow_{tag} {serial[tag]} {uuid[tag]}"))
        kv.update(g.run(f"phase_a {uuid['vfat']} {uuid['exfat']} {ext4_uuid or '-'}",
                        timeout=600))
        log("  exposure checks done; vault workloads start")

        def removal(tag: str, other: str, kinds: tuple[str, ...], baseline_key: str):
            g.run(f"snap {tag}")
            start = len(vm.console.raw())
            g.run(f"start {tag} {uuid[tag]} 0")
            hit = wait_mid_write(vm, start, (tag,), kinds, min_added=4)
            if hit is None:
                log(f"  {tag}: no {'/'.join(kinds)} caught writing; pulling anyway")
            vm.qmp.command("device_del", id=f"pxv{tag}dev{record['plug'][tag]}")
            kv.update(g.run(f"after rm_{tag} {serial[other]}", timeout=180))
            events = vault_events(vm.console.raw()[start:], tag)
            time.sleep(2)
            record["plug"][tag] += 1
            vault_plug(vm, tag, serial[tag], record["plug"][tag])
            for t in (tag, other):
                kv.update(g.run(f"allow vault_allow_{t}_after_rm_{tag} {serial[t]} {uuid[t]}"))
            kv.update(g.run(f"verify {tag} {uuid[tag]} rm_{tag}", timeout=600))
            record["scenarios"][f"rm_{tag}"] = {
                "tag": tag, "events": events, "trigger": hit,
                "baseline": baseline_key, "kinds": kinds}
            log(f"  {tag} pulled mid-write ({hit and hit[tag]['step']}); checked")

        record["plug"] = {"vfat": 1, "exfat": 1}
        # FAT32 pulled while adding a file; exFAT while compacting.
        removal("vfat", "exfat", ("add",), "")
        kv.update(g.run(f"verify exfat {uuid['exfat']} pre_exfat", timeout=600))
        removal("exfat", "vfat", ("compact",), "pre_exfat")
        kv.update(g.run(f"verify vfat {uuid['vfat']} pre_vfat", timeout=600))

        # Power cut with both sticks mid-write.
        start = len(vm.console.raw())
        for tag, _, _ in VAULT_STICKS:
            g.run(f"start {tag} {uuid[tag]} 1000")
        hit = wait_mid_write(vm, start, ("vfat", "exfat"), ("add", "rm", "compact"),
                             min_added=3)
        if hit is None:
            log("  power cut: both sticks were never caught writing; cutting anyway")
        vm.qmp.command("system_reset")
        log(f"  power cut (system_reset) mid-write: {hit}")
        # Output the old boot had already sent may still be arriving: let it
        # land before looking for the new boot's shell.
        time.sleep(2)
        reset_at = len(vm.console.raw())
        for tag, base in (("vfat", "pre_vfat"), ("exfat", "rm_exfat")):
            record["scenarios"][f"pc_{tag}"] = {
                "tag": tag, "events": vault_events(vm.console.raw()[start:reset_at], tag),
                "trigger": hit, "baseline": base, "kinds": ("add", "rm", "compact")}
        if not wait_for_debug_shell(vm.console, boot_timeout, from_pos=reset_at):
            log("  no debug shell after the power cut")
            return None
        kv["vault_rebooted"] = "yes"
        kv.update(g.run("setup", timeout=600))
        for tag, _, _ in VAULT_STICKS:
            kv.update(g.run(f"allow vault_allow_{tag}_after_pc {serial[tag]} {uuid[tag]}"))
        for tag, _, _ in VAULT_STICKS:
            kv.update(g.run(f"verify {tag} {uuid[tag]} pc_{tag}", timeout=600))
        for tag, _, _ in VAULT_STICKS:
            kv.update(g.run(f"release vault_final_{tag} {uuid[tag]}"))
    except (TimeoutError, QmpError) as e:
        log(f"  vault test step failed: {e}")
        return None
    return record


VAULT_KV = (
    "vault_cli", "vault_locked", "vault_create", "vault_opts_staging", "vault_opts_ro",
    "vault_opts_vault", "vault_badnames", "vault_conflict", "vault_seed",
    "vault_release", "vault_open", "vault_open_check", "vault_lock_left",
    "vault_x_create", "vault_reopen", "rm_vfat_logged", "rm_vfat_check",
    "rm_exfat_logged", "rm_exfat_check", "pc_vfat_check", "pc_exfat_check",
    "vault_final_vfat", "vault_final_exfat",
)


def _vault_opts(value: str) -> tuple[set[str], str]:
    opts, _, fstype = value.partition("|")
    return set(opts.split(",")), fstype


def judge_vault(events: list[tuple[str, str]], present: set[str],
                baseline: set[str]) -> tuple[bool, str]:
    """Vault Law 13 on a real stick: every file whose add finished is there
    (unless its removal started), every finished removal stuck, and nothing
    appears that the workload never started to add."""
    committed, maybe, removed, rm_started = set(), set(), set(), set()
    for kind, name in events:
        if kind == "add":
            maybe.add(name)
        elif kind == "added":
            committed.add(name)
        elif kind == "rm":
            rm_started.add(name)
        elif kind == "removed":
            removed.add(name)
    must = (baseline | committed) - rm_started
    allowed = baseline | committed | maybe
    missing = sorted(must - present)
    ghosts = sorted(present - allowed)
    back = sorted(removed & present)
    ok = not missing and not ghosts and not back
    return ok, (f"{len(present)} files; committed {len(committed)}, removed "
                f"{len(removed)}, baseline {len(baseline)}"
                + (f"; missing {missing}" if missing else "")
                + (f"; never added {ghosts}" if ghosts else "")
                + (f"; removed but back {back}" if back else ""))


def crash_check(kv: dict[str, str], key: str) -> tuple[bool, str]:
    """`pyxis check` after a crash. Clean, or exactly the torn-copy case
    (pyxis-core `SuperblockHealth::Degraded`): header and index fine, no
    damaged or partial entry, one superblock copy intact and the other torn
    (Vault Law 13 rolls back to the intact one); then `recover` gives a
    clean container with the same files, which replaces the degraded one."""
    if kv.get(f"{key}_check") == "ok":
        return True, "check ok"
    fields = dict(f.split("=", 1) for f in kv.get(f"{key}_check_report", "").split(";")
                  if "=" in f)
    consistent = (fields.get("Header") == "ok"
                  and fields.get("Index", "").startswith("ok")
                  and fields.get("Health", "").startswith("degraded")
                  and fields.get("unhealthy") == "0"
                  and any(fields.get(f"slot{i}", "").startswith("ok") for i in (0, 1)))
    torn = sum(1 for i in (0, 1) if not fields.get(f"slot{i}", "").startswith("ok"))
    recovered = (kv.get(f"{key}_recover") == "ok"
                 and kv.get(f"{key}_recovered") == "ok"
                 and kv.get(f"{key}_recovered_names") == kv.get(f"{key}_names")
                 and kv.get(f"{key}_restored") == "ok")
    return consistent and torn == 1 and recovered, (
        f"check {kv.get(f'{key}_check', '?')} [{kv.get(f'{key}_check_report', '?')}]; "
        f"recover {kv.get(f'{key}_recover', '?')}: check "
        f"{kv.get(f'{key}_recovered', '?')}, same files "
        f"{kv.get(f'{key}_recovered_names') == kv.get(f'{key}_names')}, "
        f"in place {kv.get(f'{key}_restored', '?')}")


def eval_vault_tests(report: Report, kv: dict[str, str], record: "dict | None") -> None:
    group = "vault"
    ok_harness = record is not None and all(k in kv for k in VAULT_KV)
    report.add(group, "vault test steps completed (harness check)", "LAW-07.4",
               ok_harness, "missing: " + ",".join(k for k in VAULT_KV if k not in kv)
               if record is not None else "see logs/probe-serial.log for PXV_VDONE")
    report.add(group, "pyxis-cli runs as pyxis in the UI namespace (harness)", "LAW-07.4",
               kv.get("vault_cli") == "ok", f"{kv.get('vault_cli', '?')}")

    # ---- LAW-03.4 preconditions ----------------------------------------
    report.add(group, "a locked session cannot expose a vault directory", "LAW-03.4",
               kv.get("vault_locked", "").startswith("error:locked")
               and kv.get("vault_locked_units") == "0"
               and kv.get("vault_lock_expose", "").startswith("error:locked"),
               f"before unlock: {kv.get('vault_locked', '?')} "
               f"(units {kv.get('vault_locked_units', '?')}); after lock: "
               f"{kv.get('vault_lock_expose', '?')}")
    report.add(group, "an unlocked session exposes a new vault directory (FAT32, exFAT)",
               "LAW-03.4",
               kv.get("vault_create", "").startswith("vault_exposed:/run/pyxis/vaults/F1F6-0FA7")
               and kv.get("vault_x_create", "").startswith(
                   "vault_exposed:/run/pyxis/vaults/F1F6-0EF7"),
               f"vfat: {kv.get('vault_create', '?')}; exfat: {kv.get('vault_x_create', '?')}")
    names = kv.get("vault_badnames", "").split(",")
    report.add(group, "bad directory names are refused before anything is mounted",
               "LAW-03.4", len(names) == 9 and all(n == "invalid_request" for n in names)
               and kv.get("vault_badnames_units") == "0",
               f"codes: {kv.get('vault_badnames', '?')}; units after: "
               f"{kv.get('vault_badnames_units', '?')}")
    report.add(group, "only one directory per volume: a second request is refused",
               "LAW-03.4", kv.get("vault_conflict", "").startswith("error:conflict")
               and kv.get("vault_conflict_dir") == "no",
               f"{kv.get('vault_conflict', '?')}; directory made: "
               f"{kv.get('vault_conflict_dir', '?')}")
    checks = [("vault_exists", "error:conflict"), ("vault_missing", "error:not_found"),
              ("vault_badmagic", "error:unsupported"), ("vault_nofiles", "error:not_found")]
    report.add(group, "an existing directory is exposed only if it holds a Pyxis vault",
               "LAW-03.4", all(kv.get(k, "").startswith(v) for k, v in checks)
               and kv.get("vault_rollback_left") == "0"
               and kv.get("vault_open") == "vault_exposed"
               and kv.get("vault_open_check") == "0",
               "; ".join(f"{k[6:]}={kv.get(k, '?')}" for k, _ in checks)
               + f"; mounts left after refusals: {kv.get('vault_rollback_left', '?')}; "
               f"real vault: {kv.get('vault_open', '?')}, check rc "
               f"{kv.get('vault_open_check', '?')}")
    if "vault_ext4" in kv:
        report.add(group, "ext4 is not on the read-write allowlist yet (F1b)", "LAW-03.4",
                   kv.get("vault_ext4", "").startswith(
                       "error:unsupported:filesystem_is_not_on_the_read-write_allowlist")
                   and kv.get("vault_ext4_units") == "0",
                   f"{kv.get('vault_ext4', '?')}")

    # ---- the mounts ---------------------------------------------------
    st, st_fs = _vault_opts(kv.get("vault_opts_staging", ""))
    ro, _ = _vault_opts(kv.get("vault_opts_ro", ""))
    va, _ = _vault_opts(kv.get("vault_opts_vault", ""))
    xva, xfs = _vault_opts(kv.get("vault_x_opts_vault", ""))
    xst, xst_fs = _vault_opts(kv.get("vault_x_opts_staging", ""))
    inert = {"nosuid", "nodev", "noexec"}
    report.add(group, "staging mount is rw,nosuid,nodev,noexec under a root-only 0700 point",
               "LAW-03.4", inert | {"rw"} <= st and st_fs == "vfat"
               and inert | {"rw"} <= xst and xst_fs == "exfat"
               and kv.get("vault_staging_root") == "root:root:700",
               f"vfat {kv.get('vault_opts_staging', '?')}, exfat "
               f"{kv.get('vault_x_opts_staging', '?')}, /run/pyxis/staging "
               f"{kv.get('vault_staging_root', '?')}")
    report.add(group, "the rest of the volume stays ro,nosuid,nodev,noexec", "LAW-03.3",
               inert | {"ro"} <= ro and kv.get("vault_ro_count") == "1",
               f"{kv.get('vault_opts_ro', '?')} ({kv.get('vault_ro_count', '?')} mount)")
    report.add(group, "the vault directory is rw,nosuid,nodev,noexec (FAT32, exFAT)",
               "LAW-03.4", inert | {"rw"} <= va and inert | {"rw"} <= xva,
               f"vfat {kv.get('vault_opts_vault', '?')}, exfat "
               f"{kv.get('vault_x_opts_vault', '?')}, dir {kv.get('vault_dir_stat', '?')}")
    ui_va = set(kv.get("vault_ui_opts_vault", "").split(","))
    ui_ro = set(kv.get("vault_ui_opts_ro", "").split(","))
    report.add(group, "the UI namespace sees the same options", "LAW-03.4",
               inert | {"rw"} <= ui_va and inert | {"ro"} <= ui_ro,
               f"vault {kv.get('vault_ui_opts_vault', '?')}, rest "
               f"{kv.get('vault_ui_opts_ro', '?')}")

    # ---- LAW-07.4 (c): where the UI user can write ---------------------
    yes = ("vault", "scratch")
    no = ("ro", "ro_vault", "staging", "staging_vault", "vaults_root", "pyxis_run",
          "run", "var", "etc")
    got = {k: kv.get(f"vault_ui_w_{k}", "?") for k in yes + no}
    report.add(group, "the UI user writes in the vault directory and scratch only",
               "LAW-07.4", all(got[k] == "yes" for k in yes)
               and all(got[k].startswith("no:") for k in no)
               # the read-only views must refuse because they are read-only
               and got["ro"] == "no:EROFS" and got["ro_vault"] == "no:EROFS"
               and kv.get("vault_write_landed") == "/Vault/pxv-ui-w-vault",
               ", ".join(f"{k}={v}" for k, v in got.items())
               + f"; landed: {kv.get('vault_write_landed', '?')}")

    # ---- ends of an exposure -------------------------------------------
    report.add(group, "VaultRelease unmounts the exposure", "LAW-03.4",
               kv.get("vault_release") == "ok" and kv.get("vault_release_left") == "0"
               and kv.get("vault_release_again", "").startswith("error:not_found"),
               f"{kv.get('vault_release', '?')}, left {kv.get('vault_release_left', '?')}, "
               f"again {kv.get('vault_release_again', '?')}")
    report.add(group, "session lock ends the exposure without a panic lock", "LAW-03.4",
               kv.get("vault_lock") == "session" and kv.get("vault_lock_left") == "0"
               and kv.get("vault_lock_ui") == "same",
               f"{kv.get('vault_lock', '?')}, left {kv.get('vault_lock_left', '?')}, "
               f"UI {kv.get('vault_lock_ui', '?')}")
    report.add(group, "a new vault's ciphertext is copied in and opens (harness)",
               "LAW-03.4", kv.get("vault_seed") == "create0,copy0"
               and kv.get("vault_x_seed") == "create0,copy0",
               f"vfat {kv.get('vault_seed', '?')}, exfat {kv.get('vault_x_seed', '?')}")

    if record is None:
        return
    # ---- F4: pulling a stick with a live exposure ------------------------
    for tag, other in (("vfat", "exfat"), ("exfat", "vfat")):
        k = f"rm_{tag}"
        report.add(group, f"pulling the {tag} stick mid-write triggers panic lock",
                   "LAW-05.3", kv.get(f"{k}_logged") == "1"
                   and kv.get(f"{k}_old_alive", "").startswith("0/")
                   and kv.get(f"{k}_ui") == "active:new"
                   and kv.get(f"{k}_locked", "").startswith("error:locked"),
                   f"logged {kv.get(f'{k}_logged', '?')}, old pyxis processes alive "
                   f"{kv.get(f'{k}_old_alive', '?')}, UI {kv.get(f'{k}_ui', '?')}, "
                   f"session {kv.get(f'{k}_locked', '?')}")
        report.add(group, f"after the {tag} pull: no exposure, other stick blocked, "
                   "scratch empty", "LAW-07.4",
                   kv.get(f"{k}_left") == "0" and kv.get(f"{k}_other") == "blocked"
                   and kv.get(f"{k}_scratch") == "0"
                   and kv.get(f"{k}_sysd") == "active:0",
                   f"mounts/units left {kv.get(f'{k}_left', '?')}, {other} stick "
                   f"{kv.get(f'{k}_other', '?')}, scratch entries "
                   f"{kv.get(f'{k}_scratch', '?')}, sysd {kv.get(f'{k}_sysd', '?')}")

    # ---- Vault Law 13 on each allowlisted filesystem --------------------
    present_of = {}
    for key in ("pre_exfat", "pre_vfat", "rm_vfat", "rm_exfat"):
        names = kv.get(f"{key}_names", "none")
        present_of[key] = set() if names == "none" else set(names.split(","))
    present_of[""] = set()
    # A vault the panic lock unmounted while idle opens unchanged.
    for key, before in (("pre_exfat", ""), ("pre_vfat", "rm_vfat")):
        report.add(group, f"{key[4:]}: an idle vault unmounted by panic lock opens "
                   "unchanged", "LAW-05.3", kv.get(f"{key}_expose") == "vault_exposed"
                   and kv.get(f"{key}_check") == "ok" and kv.get(f"{key}_bad") == "none"
                   and present_of[key] == present_of[before],
                   f"expose {kv.get(f'{key}_expose', '?')}, check "
                   f"{kv.get(f'{key}_check', '?')}, {len(present_of[key])} files "
                   f"(before: {len(present_of[before])})")
    for key, scen in record["scenarios"].items():
        tag = scen["tag"]
        what = "pulled out" if key.startswith("rm_") else "power cut"
        trigger = (scen["trigger"] or {}).get(tag)
        report.add(group, f"{tag}: {what} while a vault step was writing (harness)",
                   "LAW-07.4", trigger is not None,
                   f"in flight: {trigger['step']}, {trigger['written']} bytes written in "
                   f"the last 50 ms" if trigger else
                   f"no {'/'.join(scen['kinds'])} step caught writing")
        names = kv.get(f"{key}_names", "none")
        present = set() if names == "none" else set(names.split(","))
        ok, detail = judge_vault(scen["events"], present, present_of[scen["baseline"]])
        checked, check_detail = crash_check(kv, key)
        report.add(group, f"{tag}: after the {what}, the vault checks out "
                   "with every committed file intact", "Vault Law 13/LAW-07.4",
                   ok and checked and kv.get(f"{key}_expose") == "vault_exposed"
                   and kv.get(f"{key}_list") == "ok" and kv.get(f"{key}_bad") == "none",
                   f"expose {kv.get(f'{key}_expose', '?')}, {check_detail}, damaged "
                   f"{kv.get(f'{key}_bad', '?')}; " + detail)
    report.add(group, "both exposures end cleanly after the crash tests", "LAW-03.4",
               all(kv.get(f"vault_final_{t}") == "ok"
                   and kv.get(f"vault_final_{t}_left") == "0" for t in ("vfat", "exfat")),
               ", ".join(f"{t}: {kv.get(f'vault_final_{t}', '?')} left "
                         f"{kv.get(f'vault_final_{t}_left', '?')}" for t in ("vfat", "exfat")))


def eval_phrase_static(report: Report, raw: dict[str, bytes],
                       sb_cert_pubkey: bytes | None) -> None:
    """C4: the UKI carries the signed PCR 11 policy and the PCR key."""
    group = "phrase"
    sig = raw.get(".pcrsig", b"").rstrip(b"\0")
    try:
        policies = json.loads(sig).get("sha256", []) if sig else []
    except ValueError:
        policies = []
    pcr11 = [p for p in policies if p.get("pcrs") == [11]]
    report.add(group, "the UKI carries signed PCR 11 policies (.pcrsig)", "LAW-00.5",
               len(pcr11) >= len(PCR11_PHASES),
               f"{len(pcr11)} sha256 PCR 11 policies (want one per boot phase, "
               f">= {len(PCR11_PHASES)})")
    pkey = raw.get(".pcrpkey", b"").rstrip(b"\0")
    try:
        pub = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"],
                             input=pkey, capture_output=True, check=True).stdout
    except (subprocess.CalledProcessError, OSError):
        pub = b""
    detail = "no .pcrpkey" if not pub else "public key present"
    ok = bool(pub)
    if pub and sb_cert_pubkey is not None:
        ok = pub != sb_cert_pubkey
        detail += ", not the Secure Boot key" if ok else ", IS the Secure Boot key"
    want = os.environ.get("PYXIS_PCR_CERT")
    if pub and want and os.path.exists(want):
        cert = subprocess.run(["openssl", "x509", "-in", want, "-noout", "-pubkey"],
                              capture_output=True, check=True).stdout
        mine = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"],
                              input=cert, capture_output=True, check=True).stdout
        ok = ok and mine == pub
        detail += ", matches PYXIS_PCR_CERT" if mine == pub else ", NOT PYXIS_PCR_CERT"
    report.add(group, "the UKI's PCR key is the separate PCR-policy key", "LAW-00.5",
               ok, detail)


def _ui_step(kv: dict[str, str], key: str) -> tuple[dict[str, str], list[str]]:
    st = dict(e.split("=", 1) for e in kv.get(key, "").split(";") if "=" in e)
    audit = [a for a in st.get("audit", "").split("+") if a and a != "none"]
    return st, audit


def eval_ui_flow(report: Report, kv: dict[str, str]) -> None:
    """F9/C4: the start and unlock screens, driven by keys (run_ui_flow)."""
    group = "ui"
    report.add(group, "the stick is ejected and the UI restarted on the start "
                      "screen (control)", "F9",
               kv.get("phrase_eject") == "ejected:True:True"
               and all(x.endswith(":ok")
                       for x in kv.get("ui_other_sticks", "?").split("+")
                       if x != "none")
               and kv.get("ui_cursor") == "ok"
               and _ui_step(kv, "ui_listed")[0].get("met") == "yes",
               f"eject={kv.get('phrase_eject', '?')}, "
               f"other sticks allowed={kv.get('ui_other_sticks', '?')}, "
               f"cursor={kv.get('ui_cursor', '?')}, "
               f"listed={kv.get('ui_listed', '?')}")
    st, audit = _ui_step(kv, "ui_allow")
    report.add(group, "Enter on the start screen allows the stick and mounts it "
                      "read-only", "F9",
               st.get("met") == "yes" and "usb_storage_allow:ok" in audit
               and st.get("mounted") == "yes" and st.get("exposed") == "no"
               and not any(a.startswith(("session_unlock", "vault_expose"))
                           for a in audit),
               kv.get("ui_allow", "?"))
    # The last step's audit holds every request since the UI restart.
    full = _ui_step(kv, "ui_panic")[1] or _ui_step(kv, "ui_open")[1]
    mounts = [a for a in full if a.startswith("device_mount:")]
    report.add(group, "mounting an already-mounted volume answers conflict, not "
                      "an error (start-screen refresh keeps it listed)", "F9",
               bool(mounts) and "device_mount:io" not in mounts,
               "device_mount outcomes: " + (", ".join(sorted(set(mounts))) or "none"))
    st, audit = _ui_step(kv, "ui_phrase")
    report.add(group, "Enter on the vault asks sysd for the phrase before the "
                      "password, and it unseals", "LAW-04.6",
               st.get("met") == "yes" and "phrase_show:shown" in audit
               and not any(a.startswith("session_unlock") for a in audit),
               kv.get("ui_phrase", "?"))
    st, audit = _ui_step(kv, "ui_wrong")
    report.add(group, "a wrong password never reaches sysd", "F9",
               bool(st) and st.get("exposed") == "no"
               and st.get("lock") == "missing"
               and not any(a.startswith(("session_unlock", "vault_expose"))
                           for a in audit),
               kv.get("ui_wrong", "?"))
    st, audit = _ui_step(kv, "ui_open")
    order = [a for a in audit if a.startswith(("session_unlock", "vault_expose"))]
    report.add(group, "the right password unlocks the session, exposes the "
                      "folder and opens the writable copy", "F9",
               st.get("met") == "yes"
               and order[-2:] == ["session_unlock:ok", "vault_expose:ok"]
               and st.get("lock") == "held",
               kv.get("ui_open", "?"))
    st, audit = _ui_step(kv, "ui_saved")
    saves = [a for a in audit if a.startswith("phrase_save:")]
    report.add(group, "with the vault open, Ctrl+K \"Phrase for this PC\" saves a "
                      "typed phrase through sysd, and sysd unseals exactly it", "C4",
               st.get("met") == "yes" and saves == ["phrase_save:ok"]
               and st.get("exposed") == "yes"
               and kv.get("ui_saved_show") == "shown:match",
               f"{kv.get('ui_saved', '?')}; phrase_show for Vault: "
               f"{kv.get('ui_saved_show', '?')}")
    st, audit = _ui_step(kv, "ui_panic")
    report.add(group, "Ctrl+Alt+Escape with the vault open ends the exposure "
                      "(panic lock)", "LAW-05.3",
               st.get("met") == "yes" and st.get("exposed") == "no",
               kv.get("ui_panic", "?"))

    if kv.get("gate_boot_stick") == "combined":
        report.add(group, "a boot stick that also holds a vault partition is not "
                          "marked as the boot medium, so its vault stays offered",
                   "LAW-03.6", kv.get("ui_boot_medium") == "False",
                   f"pxvboot (pyxisOS + vault partition) "
                   f"boot_medium={kv.get('ui_boot_medium', '?')}")
    else:
        report.add(group, "sysd marks the boot-only stick as the boot medium, so the "
                          "start screen does not offer it", "F9",
                   kv.get("ui_boot_medium") == "True",
                   f"pxvboot boot_medium={kv.get('ui_boot_medium', '?')} (the flow "
                   "above ran with it still blocked)")
    ro_ok = "ro=1;write=refused-EPERM"
    report.add(group, "the kernel keeps a mounted stick read-only (BLKROSET) and "
                      "lifts it only while a vault folder is exposed", "M8",
               kv.get("phrase_blkro_mounted") == ro_ok
               and kv.get("phrase_blkro_exposed") == "ro=0;write=skipped"
               and kv.get("phrase_blkro_released") == ro_ok,
               f"mounted: {kv.get('phrase_blkro_mounted', '?')}, exposed: "
               f"{kv.get('phrase_blkro_exposed', '?')}, released and remounted: "
               f"{kv.get('phrase_blkro_released', '?')}")
    report.add(group, "an empty folder sysd created is removed when the exposure "
                      "ends, so the name can be created again", "F7",
               kv.get("phrase_emptydir", "").endswith(
                   "+vault_exposed/+ok+vault_exposed/+ok")
               and kv.get("phrase_emptydir_after") == "absent",
               f"expose/release twice: {kv.get('phrase_emptydir', '?')}, "
               f"mount={kv.get('phrase_mount_empty', '?')}, "
               f"after remount: {kv.get('phrase_emptydir_after', '?')}")
    report.add(group, "vault_expose names the volume: sysd refuses a device that "
                      "holds another one, before anything is written", "F8",
               kv.get("phrase_emptydir", "").startswith("error/conflict+")
               and kv.get("phrase_wrong_after") == "absent",
               f"wrong uuid: {kv.get('phrase_emptydir', '?').split('+')[0]}, "
               f"folder after remount: {kv.get('phrase_wrong_after', '?')}")

    # F7: import the vault to an empty second stick.
    report.add(group, "import: both sticks mounted read-only and the UI restarted "
                      "(control)", "F7",
               kv.get("ui_imp_prep") == "mounted+mounted"
               and _ui_step(kv, "ui_imp_listed")[0].get("met") == "yes",
               f"prep={kv.get('ui_imp_prep', '?')}, listed={kv.get('ui_imp_listed', '?')}")
    st, audit = _ui_step(kv, "ui_imp_screen")
    report.add(group, "import: the screen asks sysd for the source vault's phrase "
                      "before the password", "LAW-04.6",
               st.get("met") == "yes" and "phrase_show:shown" in audit
               and not any(a.startswith(("session_unlock", "vault_expose"))
                           for a in audit),
               kv.get("ui_imp_screen", "?"))
    st, audit = _ui_step(kv, "ui_import")
    order = [a for a in audit if a.startswith(("session_unlock", "vault_expose"))]
    report.add(group, "import: the source password unlocks, the target folder is "
                      "exposed and the UI opens the copy", "F7",
               st.get("met") == "yes"
               and order == ["session_unlock:ok", "vault_expose:ok"]
               and st.get("lock") == "held",
               kv.get("ui_import", "?"))
    files = dict(e.split("=", 1) for e in kv.get("ui_imp_files", "").split(";")
                 if "=" in e)
    names = set(files.get("names", "").split("+"))
    report.add(group, "import: only the ciphertext is copied, byte for byte (no "
                      "phrase files, no side files)", "F7",
               files.get("same") == "yes"
               and {"vault.pxh", "vault.pxc"} <= names
               and names <= {"vault.pxh", "vault.pxc", ".pyxis.lock"},
               kv.get("ui_imp_files", "?"))
    st, audit = _ui_step(kv, "ui_imp_panic")
    report.add(group, "import: Ctrl+Alt+Escape ends the target's exposure",
               "LAW-05.3", st.get("met") == "yes" and st.get("exposed") == "no",
               kv.get("ui_imp_panic", "?"))

    # F8: recover a degraded vault into a new folder on the same stick.
    report.add(group, "recover: the degraded vault's stick is mounted read-only "
                      "and the UI restarted (control)", "F8",
               kv.get("ui_rec_prep") == "ok+mounted"
               and _ui_step(kv, "ui_rec_listed")[0].get("met") == "yes",
               f"prep={kv.get('ui_rec_prep', '?')}, "
               f"listed={kv.get('ui_rec_listed', '?')}")
    st, audit = _ui_step(kv, "ui_rec_open")
    report.add(group, "recover: the degraded vault opens by keyboard (folder "
                      "exposed, lock held)", "F8",
               st.get("met") == "yes", kv.get("ui_rec_open", "?"))
    st, audit = _ui_step(kv, "ui_rec_done")
    seq = [a for a in audit if a.split(":")[0] in (
        "session_unlock", "session_lock", "vault_expose", "vault_release",
        "panic_lock")]
    report.add(group, "recover: Enter on \"Recover this vault…\", Tab, password, "
                      "Enter: sysd releases the damaged folder, then exposes a new "
                      "one, with no lock or panic in between", "F8",
               st.get("met") == "yes"
               and seq == ["session_unlock:ok", "vault_expose:ok",
                           "vault_release:ok", "vault_expose:ok"],
               kv.get("ui_rec_done", "?"))
    files = dict(e.split("=", 1) for e in kv.get("ui_rec_files", "").split(";")
                 if "=" in e)
    exposed = set(files.get("exposed", "").split("+"))
    volume = set(files.get("volume", "").split("+"))
    report.add(group, "recover: the exposed new folder holds only the vault files, "
                      "next to the untouched original folder", "F8",
               {"vault.pxh", "vault.pxc"} <= exposed
               <= {"vault.pxh", "vault.pxc", ".pyxis.lock"}
               and volume == {RECOVER_DIR, RECOVER_NEW_DIR.replace(" ", "_")},
               kv.get("ui_rec_files", "?"))
    host_names = set(kv.get("rec_host_names", "").split("+"))
    report.add(group, "recover: the new vault (fresh header) passes `pyxis check` "
                      "and every file exports byte for byte; the original folder is "
                      "unchanged, with nothing added", "F8",
               {"vault.pxh", "vault.pxc"} <= host_names
               <= {"vault.pxh", "vault.pxc", ".pyxis.lock", "pyxisos-phrase"}
               and kv.get("rec_host_check") == "ok"
               and kv.get("rec_host_list") == "+".join(sorted(RECOVER_FILES))
               and kv.get("rec_host_content") == "same"
               and kv.get("rec_host_fresh") == "yes"
               and kv.get("rec_host_orig") == "same"
               and set(kv.get("rec_host_orig_names", "").split("+"))
               <= {"vault.pxh", "vault.pxc", ".pyxis.lock"},
               f"names={kv.get('rec_host_names', '?')}, "
               f"check={kv.get('rec_host_check', '?')}, "
               f"list={kv.get('rec_host_list', '?')}, "
               f"content={kv.get('rec_host_content', '?')}, "
               f"fresh header={kv.get('rec_host_fresh', '?')}, "
               f"original={kv.get('rec_host_orig', '?')} "
               f"({kv.get('rec_host_orig_names', '?')})")
    report.add(group, "recover: Enter on the summary returns to the recovered "
                      "vault (Ctrl+K saves a phrase for it through sysd)",
               "F8", _ui_step(kv, "ui_rec_reopened")[0].get("met") == "yes",
               kv.get("ui_rec_reopened", "?"))
    st, audit = _ui_step(kv, "ui_rec_panic")
    report.add(group, "recover: Ctrl+Alt+Escape ends the recovered vault's exposure",
               "LAW-05.3", st.get("met") == "yes" and st.get("exposed") == "no",
               kv.get("ui_rec_panic", "?"))

    # F8 option B: recover onto a second stick.
    report.add(group, "recover onto another stick: the degraded stick and an empty "
                      "stick are mounted read-only and the vault opens (control)",
               "F8",
               kv.get("ui_recb_prep") == "ok+mounted"
               and kv.get("ui_recb_prept") == "ok+mounted"
               and _ui_step(kv, "ui_recb_listed")[0].get("met") == "yes"
               and _ui_step(kv, "ui_recb_open")[0].get("met") == "yes",
               f"prep={kv.get('ui_recb_prep', '?')}/{kv.get('ui_recb_prept', '?')}, "
               f"listed={kv.get('ui_recb_listed', '?')}, "
               f"open={kv.get('ui_recb_open', '?')}")
    st, audit = _ui_step(kv, "ui_recb_done")
    seq = [a for a in audit if a.split(":")[0] in (
        "session_unlock", "session_lock", "vault_expose", "vault_release",
        "device_mount", "panic_lock")]
    # From the unlock on (the start screen's own device_mount calls come first).
    seq = seq[seq.index("session_unlock:ok"):] if "session_unlock:ok" in seq else seq
    report.add(group, "recover onto another stick: Shift+Tab, Enter, Down, Enter "
                      "picks it; sysd releases the damaged stick and mounts it "
                      "read-only again before exposing a new folder on the other "
                      "stick, with no lock or panic", "F8",
               st.get("met") == "yes"
               and seq == ["session_unlock:ok", "vault_expose:ok",
                           "vault_release:ok", "device_mount:ok",
                           "vault_expose:ok"],
               kv.get("ui_recb_done", "?"))
    files = dict(e.split("=", 1) for e in kv.get("ui_recb_files", "").split(";")
                 if "=" in e)
    exposed = set(files.get("exposed", "").split("+"))
    report.add(group, "recover onto another stick: only its new folder is exposed, "
                      "holding only the vault files; the damaged stick is no longer "
                      "exposed", "F8",
               {"vault.pxh", "vault.pxc"} <= exposed
               <= {"vault.pxh", "vault.pxc", ".pyxis.lock"}
               and files.get("volume") == RECOVER_NEW_DIR.replace(" ", "_")
               and files.get("source_exposed") == "no",
               kv.get("ui_recb_files", "?"))
    host_names = set(kv.get("recb_host_names", "").split("+"))
    report.add(group, "recover onto another stick: the new vault passes `pyxis "
                      "check` with every file; the damaged stick holds only its "
                      "original folder, byte-for-byte unchanged", "F8",
               {"vault.pxh", "vault.pxc"} <= host_names
               <= {"vault.pxh", "vault.pxc", ".pyxis.lock", "pyxisos-phrase"}
               and kv.get("recb_host_check") == "ok"
               and kv.get("recb_host_list") == "+".join(sorted(RECOVER_FILES))
               and kv.get("recb_host_content") == "same"
               and kv.get("recb_host_fresh") == "yes"
               and kv.get("recb_host_orig") == "same"
               and set(kv.get("recb_host_orig_names", "").split("+"))
               <= {"vault.pxh", "vault.pxc", ".pyxis.lock"}
               and kv.get("recb_host_source_dirs") == RECOVER_DIR,
               f"names={kv.get('recb_host_names', '?')}, "
               f"check={kv.get('recb_host_check', '?')}, "
               f"list={kv.get('recb_host_list', '?')}, "
               f"content={kv.get('recb_host_content', '?')}, "
               f"fresh header={kv.get('recb_host_fresh', '?')}, "
               f"original={kv.get('recb_host_orig', '?')} "
               f"({kv.get('recb_host_orig_names', '?')}), "
               f"source stick={kv.get('recb_host_source_dirs', '?')}")
    report.add(group, "recover onto another stick: Enter on the summary returns to "
                      "it (Ctrl+K saves a phrase); Ctrl+Alt+Escape ends its exposure",
               "F8",
               _ui_step(kv, "ui_recb_reopened")[0].get("met") == "yes"
               and _ui_step(kv, "ui_recb_panic")[0].get("met") == "yes"
               and _ui_step(kv, "ui_recb_panic")[0].get("exposed") == "no",
               f"reopened={kv.get('ui_recb_reopened', '?')}, "
               f"panic={kv.get('ui_recb_panic', '?')}")


def eval_phrase_tests(report: Report, kv: dict[str, str], expected_pcr11: bytes) -> None:
    group = "phrase"
    report.add(group, "the VM has a TPM 2.0 (harness check)", "LAW-04.6",
               kv.get("tpm_present") == "yes", f"tpmrm0: {kv.get('tpm_present', '?')}")
    report.add(group, "TPM setup and clear units are masked", "LAW-00.5",
               kv.get("tpm_units") == "masked,masked,masked,",
               f"units: {kv.get('tpm_units', '?')}")
    report.add(group, "replayed boot measurements give the signed PCR 11 (harness)",
               "LAW-04.6", kv.get("tpm_replay_rc") == "0"
               and kv.get("tpm_pcr11", "").lower() == expected_pcr11.hex(),
               f"rc={kv.get('tpm_replay_rc', '?')}, PCR 11 "
               f"{'matches' if kv.get('tpm_pcr11', '').lower() == expected_pcr11.hex() else 'differs'}")
    report.add(group, "the phrase seals through varlink with the signed policy",
               "LAW-00.5", kv.get("blob1") == "ok", f"seal: {kv.get('blob1', '?')}")
    report.add(group, "sysd shows the phrase from the read-only vault medium",
               "LAW-04.6", kv.get("phrase_show_vault") == "shown:match",
               f"allow={kv.get('phrase_allow', '?')}, mount={kv.get('phrase_mount', '?')}, "
               f"show={kv.get('phrase_show_vault', '?')}")
    report.add(group, "a vault without a phrase file says none is saved", "LAW-04.6",
               kv.get("phrase_show_plain") == "none_saved",
               f"show={kv.get('phrase_show_plain', '?')}")
    report.add(group, "a bad vault directory name is refused", "LAW-03.2",
               kv.get("phrase_show_bad", "").startswith("error:"),
               f"show(..)={kv.get('phrase_show_bad', '?')}")
    report.add(group, "the pyxis user cannot unseal the phrase", "LAW-01.1",
               kv.get("phrase_pyxis_decrypt", "").startswith("error:"),
               f"decrypt as pyxis: {kv.get('phrase_pyxis_decrypt', '?')}")
    save = {k: kv.get(k, "?") for k in (
        "phrase_save_locked", "phrase_expose", "phrase_save_padded", "phrase_files_0",
        "phrase_save_1", "phrase_files_1", "phrase_save_2", "phrase_files_2",
        "phrase_release", "phrase_save_released", "phrase_lock", "phrase_mount2",
        "phrase_show_saved")}
    report.add(group, "saving a phrase is refused while the session is locked",
               "LAW-00.5", save["phrase_save_locked"] == "error:locked",
               f"save while locked: {save['phrase_save_locked']}")
    report.add(group, "a padded phrase is refused and nothing is written",
               "LAW-00.5", save["phrase_expose"].startswith("vault_exposed:")
               and save["phrase_save_padded"] == "error:invalid_request"
               and save["phrase_files_0"] == "own=;old=yes;foreign=yes;other=0",
               f"expose={save['phrase_expose']}, save={save['phrase_save_padded']}, "
               f"files={save['phrase_files_0']}")
    own1 = re.fullmatch(r"own=([0-9a-f]{16}\.cred);old=no;foreign=yes;other=0",
                        save["phrase_files_1"])
    own2 = re.fullmatch(r"own=([0-9a-f]{16}\.cred);old=no;foreign=yes;other=0",
                        save["phrase_files_2"])
    report.add(group, "saving through the exposure replaces this PC's phrase "
                      "and keeps the other PC's file", "LAW-00.5",
               save["phrase_save_1"] == "saved:1" and own1 is not None,
               f"save={save['phrase_save_1']}, files={save['phrase_files_1']}")
    report.add(group, "saving again leaves exactly one new file for this PC",
               "LAW-00.5", save["phrase_save_2"] == "saved:1" and own2 is not None
               and own1 is not None and own1.group(1) != own2.group(1),
               f"save={save['phrase_save_2']}, files={save['phrase_files_2']}")
    report.add(group, "without an exposure, saving is refused", "LAW-03.4",
               save["phrase_release"] == "ok"
               and save["phrase_save_released"] == "error:not_found",
               f"release={save['phrase_release']}, save={save['phrase_save_released']}")
    report.add(group, "after locking, sysd shows the saved phrase before unlock",
               "LAW-04.6", save["phrase_lock"] == "locked"
               and save["phrase_mount2"] == "mounted"
               and save["phrase_show_saved"] == "shown:match_new",
               f"lock={save['phrase_lock']}, mount={save['phrase_mount2']}, "
               f"show={save['phrase_show_saved']}")
    eval_ui_flow(report, kv)
    report.add(group, "after PCR 7 changes the phrase is not shown", "LAW-00.5",
               kv.get("tpm_extend_7") == "0"
               and kv.get("phrase_mount3") == "mounted"
               and kv.get("phrase_show_after_pcr7") == "not_unsealed",
               f"mount={kv.get('phrase_mount3', '?')}, "
               f"show={kv.get('phrase_show_after_pcr7', '?')}")
    report.add(group, "after PCR 11 changes the phrase does not unseal", "LAW-00.5",
               kv.get("phrase_pcr11_before") == "ok:match"
               and kv.get("tpm_extend_11") == "0"
               and kv.get("phrase_pcr11_after", "").startswith("error:"),
               f"before={kv.get('phrase_pcr11_before', '?')}, "
               f"after={kv.get('phrase_pcr11_after', '?')}")



def run_lowmem_boot(report: Report, spec: VMSpec, qemu_bin: str, logdir: str,
                    timeout: float) -> None:
    group = "lowmem"
    vm = None
    try:
        try:
            vm = VM(spec, "lowmem", logdir, qemu_bin, "lowmem")
        except (TimeoutError, OSError) as e:
            report.add(group, "low-memory boot ran (harness check)", "LAW-04.4",
                       False, f"QEMU did not start: {e}")
            return
        deadline = time.monotonic() + timeout
        notice = halted = userspace = False
        while time.monotonic() < deadline and vm.alive():
            clean = vm.console.clean()
            notice = bool(LOWMEM_NOTICE.search(clean))
            halted = bool(LOWMEM_HALTED.search(clean))
            userspace = bool(USERSPACE_MARKERS.search(clean))
            if (notice and halted) or userspace:
                break
            time.sleep(2)
        report.add(group, f"with {spec.memory_mb} MiB the notice says pyxisOS "
                          f"needs 4 GB", "LAW-04.4", notice,
                   "notice on the console" if notice else
                   "no notice; see logs/lowmem-serial.log")
        report.add(group, "and the PC halts without reaching the system",
                   "LAW-04.4", halted and not userspace,
                   f"halted={halted}, userspace reached={userspace}")
    finally:
        if vm is not None:
            try:
                with open(os.path.join(logdir, "lowmem-serial.log"), "wb") as f:
                    f.write(vm.console.raw())
            except Exception:
                pass
            vm.stop()


def parse_probe_output(clean_transcript: bytes) -> dict[str, str]:
    """Collect the last real value for each PXV_KV key (skip tty echo-back of
    the unexpanded command, which still contains '$(')."""
    kv: dict[str, str] = {}
    for m in KV_RE.finditer(clean_transcript):
        key = m.group(1).decode()
        val = m.group(2).decode(errors="replace").rstrip("\r")
        if val.startswith("$("):
            continue  # the echoed command line, not the result
        kv[key] = val
    return kv


def marker_slice(clean_transcript: bytes, begin: bytes, end: bytes) -> str:
    """Text between the last `begin` marker and the matching `end` marker."""
    b = clean_transcript.rfind(begin)
    if b < 0:
        return ""
    e = clean_transcript.find(end, b)
    if e < 0:
        e = len(clean_transcript)
    return clean_transcript[b + len(begin):e].decode(errors="replace")


def nft_ruleset_slice(clean_transcript: bytes) -> str:
    return marker_slice(clean_transcript, b"PXV_NFT_BEGIN", b"PXV_NFT_END")


# --------------------------------------------------------------------------
# Runtime assertions (tests 1-4), evaluated from the probe key/values
# --------------------------------------------------------------------------


def _to_int(s, default: int = 0) -> int:
    try:
        return int(s)
    except (TypeError, ValueError):
        return default


def eval_runtime_tests(report: Report, kv: dict[str, str],
                       ruleset: str, cdb: str, cmdline_running: str,
                       nic: bool = True) -> None:
    # ---- test 1: swap / zram (LAW-02.1) --------------------------------
    group = "swap"
    report.add(group, "/proc/swaps has zero entries", "LAW-02.1",
               kv.get("swaps_lines") == "1",
               f"found {kv.get('swaps_lines', '?')} lines (1 = header only)")
    report.add(group, "swapon reports no active swap", "LAW-02.1",
               kv.get("swapon_show") == "0",
               f"swapon --show lists {kv.get('swapon_show', '?')} entries")
    report.add(group, "no /dev/zram* device nodes", "LAW-02.1",
               kv.get("zram_devs") == "0",
               f"found {kv.get('zram_devs', '?')} /dev/zram* nodes")
    report.add(group, "no zram block devices", "LAW-02.1",
               kv.get("zram_blocks") == "0",
               f"/sys/block has {kv.get('zram_blocks', '?')} zram* entries")
    report.add(group, "no zram-control class", "LAW-02.1",
               kv.get("zram_control") == "0",
               f"/sys/class/zram-control exists: {kv.get('zram_control', '?')}")
    report.add(group, "zram kernel module not loaded", "LAW-02.1",
               kv.get("zram_module") == "0",
               f"/proc/modules zram lines: {kv.get('zram_module', '?')}")
    report.add(group, "running cmdline has noswap", "LAW-02.1",
               "noswap" in cmdline_running.split(),
               f"cmdline: {cmdline_running.replace('|', ' ')}")

    # ---- test 2: RAM-only scratch tmpfs (LAW-02.2) ----------------------
    group = "scratch"
    scratch_fstype = kv.get("scratch_fstype", "")
    scratch_opts = kv.get("scratch_opts", "")
    optset = {o for o in scratch_opts.split(",") if o}
    report.add(group, "/run/pyxis/scratch is mounted", "LAW-02.2",
               bool(scratch_opts),
               "findmnt found no mount at /run/pyxis/scratch"
               if not scratch_opts else "mounted")
    report.add(group, "/run/pyxis/scratch is tmpfs", "LAW-02.2",
               scratch_fstype == "tmpfs",
               f"fstype is {scratch_fstype!r}")
    missing_flags = [f for f in ("nosuid", "nodev", "noexec") if f not in optset]
    report.add(group, "scratch has nosuid,nodev,noexec", "LAW-02.2",
               not missing_flags,
               "missing: " + ",".join(missing_flags) if missing_flags
               else f"options: {scratch_opts}")
    # The kernel normalizes the tmpfs mode option (mode=0700 -> mode=700).
    report.add(group, "scratch is mode=0700", "LAW-02.2",
               "mode=0700" in optset or "mode=700" in optset,
               f"options: {scratch_opts}")
    # The mount options are not enough: the root of the tmpfs must belong to
    # the UI user from boot on, not only after a panic lock remounts it.
    report.add(group, "scratch belongs to pyxis from boot (0700)", "LAW-02.2",
               kv.get("scratch_stat") == "pyxis:pyxis:700",
               f"owner/mode at boot: {kv.get('scratch_stat', '?')}")
    for path, key in (("/tmp", "tmp_opts"), ("/var/tmp", "vartmp_opts"),
                      ("/var/lib", "varlib_opts")):
        opts = kv.get(key, "")
        oset = {o for o in opts.split(",") if o}
        miss = [f for f in ("nosuid", "nodev", "noexec") if f not in oset]
        report.add(group, f"{path} tmpfs nosuid,nodev,noexec", "LAW-02.2",
                   bool(opts) and not miss,
                   f"options: {opts or 'not mounted'}"
                   + (f" (missing {','.join(miss)})" if miss else ""))

    # ---- test 3: nftables default drop + air-gapped egress (LAW-05.1) ---
    group = "nft"
    policies = dict(re.findall(
        r"hook (input|forward|output)\b[^\n;]*;\s*policy\s+(\w+)\s*;",
        ruleset))
    for chain in ("input", "forward", "output"):
        report.add(group, f"{chain} chain policy is drop", "LAW-05.1",
                   policies.get(chain) == "drop",
                   f"policy={policies.get(chain, 'chain not found')!r}")
    bad_accepts = [
        l.strip() for l in ruleset.splitlines()
        if re.search(r"\baccept\b", l) and '"lo"' not in l
        and not re.match(r"^(table|chain|type|\}|\{)", l.strip())
    ]
    report.add(group, "no accept rules beyond loopback", "LAW-05.1",
               not bad_accepts,
               "; ".join(bad_accepts[:3]) if bad_accepts else "ruleset only accepts lo")

    # air-gap default: nothing but lo was configured before the harness
    # deliberately opened an interface for the egress probe.
    pre_up = [k for k, v in kv.items()
              if k.startswith("net_before:") and k != "net_before:lo" and v != "down"]
    if pre_up:
        report.add(group, "no interface auto-configured at boot", "LAW-05.1",
                   False, "interfaces up before explicit opt-in: "
                   + ", ".join(f"{k}={kv[k]}" for k in pre_up))
    else:
        report.info(group, "interfaces at boot", "LAW-05.1",
                    "all non-lo interfaces down until harness opt-in")

    netcfg = kv.get("netcfg", "?")
    if nic:
        report.add(group, "the harness configured the NIC (control)", "LAW-05.1",
                   netcfg == "ok", f"netcfg={netcfg}")
    else:
        report.info(group, "the harness configured the NIC", "LAW-05.1",
                    f"no NIC in this run (the nft test is not selected): netcfg={netcfg}")

    route_rows = _to_int(kv.get("route_rows_after", kv.get("route_rows")))
    route_ready = route_rows >= 3
    egress_rc = kv.get("egress_rc", "?")
    if egress_rc == "?":
        report.add(group, "outbound packets fail while air-gapped", "LAW-05.1",
                   False, "egress_rc measurement missing (probe did not run)")
    elif egress_rc == "0":
        report.add(group, "outbound packets fail while air-gapped", "LAW-05.1",
                   False, f"TCP connect to virtual gateway SUCCEEDED (rc=0) "
                          f"-- egress left the host")
    elif egress_rc == "124":
        report.add(group, "outbound packets fail while air-gapped", "LAW-05.1",
                   True, f"TCP connect to virtual gateway timed out after "
                         f"policy drop (rc=124, route rows={route_rows})")
    elif route_ready:
        report.add(group, "outbound packets fail while air-gapped", "LAW-05.1",
                   False, f"connect rc={egress_rc} with route configured "
                          f"(route rows={route_rows}): packets left the host")
    else:
        report.add(group, "outbound packets fail while air-gapped", "LAW-05.1",
                   True, f"connect failed (rc={egress_rc}); route never came up "
                         f"(route rows={route_rows}) -- unreachable either way",
                   warn=True)

    # No Wi-Fi at all (LAW-05.1): no 802.11 stack, no iwd, and firmware
    # limited to graphics and audio (C3 image slimming).
    report.add(group, "no 802.11 stack (cfg80211/mac80211) can load",
               "LAW-05.1", kv.get("wifi_kmod") == "" and kv.get("wifi_kdirs") == "0"
               and kv.get("kmod_control") == "yes",
               f"modprobe -n finds: {kv.get('wifi_kmod') or 'nothing'} "
               f"(control erofs: {kv.get('kmod_control', '?')}); "
               f"wireless module dirs: {kv.get('wifi_kdirs', '?')}")
    report.add(group, "iwd is not in the image", "LAW-05.1",
               kv.get("wifi_iwd") == "0",
               f"iwd paths found: {kv.get('wifi_iwd', '?')}")
    fw_top = [f for f in kv.get("fw_top", "").split(",") if f]
    fw_bad = [f for f in fw_top if not FIRMWARE_TOP_ALLOWED.match(f)]
    report.add(group, "firmware is graphics and audio only", "LAW-05.1",
               bool(fw_top) and not fw_bad,
               f"unexpected: {fw_bad[:8]}" if fw_bad else
               f"top level: {', '.join(fw_top)}")
    fw_intel = [f for f in kv.get("fw_intel", "").split(",") if f]
    intel_bad = [f for f in fw_intel if not FIRMWARE_INTEL_ALLOWED.match(f)]
    report.add(group, "intel/ firmware is audio DSP only (no iwlwifi, no BT)",
               "LAW-05.1", not intel_bad,
               f"unexpected: {intel_bad[:8]}" if intel_bad else
               f"intel/: {', '.join(fw_intel) or 'empty'}")

    # ---- test 4: coredump suppression (LAW-02.4) ------------------------
    group = "coredump"
    crash_rc = kv.get("crash_rc", "?")
    try:
        rc_ok = int(crash_rc) == 128 + 11  # SIGSEGV(11)
    except ValueError:
        rc_ok = False
    report.add(group, "dummy process received SIGSEGV", "LAW-02.4",
               rc_ok, f"wait() after kill -SEGV returned {crash_rc} (want 139)")
    report.add(group, "kernel core_pattern is /dev/null", "LAW-02.4",
               kv.get("core_pattern") == "/dev/null",
               f"core_pattern={kv.get('core_pattern', '?')!r}")
    report.add(group, "fs.suid_dumpable is 0", "LAW-02.4",
               kv.get("suid_dumpable") == "0",
               f"fs.suid_dumpable={kv.get('suid_dumpable', '?')!r}")
    report.add(group, "core size limit is 0 (ulimit -c)", "LAW-02.4",
               kv.get("ulimit_c") == "0",
               f"ulimit -c = {kv.get('ulimit_c', '?')}")
    report.add(group, "sysd and UI core limits are 0, soft and hard", "LAW-02.4",
               kv.get("core_limit_sysd") == "0/0"
               and kv.get("core_limit_ui") == "0/0",
               f"sysd={kv.get('core_limit_sysd', '?')} "
               f"ui={kv.get('core_limit_ui', '?')}")
    # With a core limit above 0 the kernel unlinks the core_pattern path
    # (/dev/null) and writes the core there instead.
    report.add(group, "/dev/null is still a device after the crash", "LAW-02.4",
               kv.get("devnull_after_crash") == "character special file",
               f"/dev/null: {kv.get('devnull_after_crash', '?')}")
    report.add(group, "no core files in /var/lib/systemd/coredump", "LAW-02.4",
               kv.get("coredump_dir") == "0",
               f"entries: {kv.get('coredump_dir', '?')}")
    if kv.get("coredumpctl_present") == "yes":
        # coredumpctl list rows carry a HH:MM:SS timestamp; headers and
        # "No coredumps." messages do not.
        cdb_entries = [l.strip() for l in cdb.splitlines()
                       if re.search(r"\d{2}:\d{2}:\d{2}", l)]
        excerpt = " | ".join(cdb_entries[:2])[:300]
        report.add(group, "coredumpctl lists zero coredumps", "LAW-02.4",
                   not cdb_entries,
                   excerpt if cdb_entries else "coredumpctl list is clean")
        report.add(group, "no coredump collection after SIGSEGV", "LAW-02.4",
                   kv.get("coredump_dir") == "0" and not cdb_entries,
                   "crash produced no stored or collected core")
    else:
        report.info(group, "systemd-coredump not installed", "LAW-02.4",
                    "nothing collects coredumps; kernel core_pattern=/dev/null "
                    f"is the enforcement point (ulimit -c = {kv.get('ulimit_c', '?')})")
        report.add(group, "no coredump collection after SIGSEGV", "LAW-02.4",
                   kv.get("coredump_dir") == "0",
                   "no collector present; no core files stored")

    # ---- LAW-02.5 boot hardening, visible in the running cmdline ----------
    group = "cmdline"
    running = cmdline_running.replace("|", " ").split()
    for arg in ("init_on_alloc=1", "init_on_free=1"):
        report.add(group, f"running cmdline has {arg}", "LAW-02.5",
                   arg in running, "present" if arg in running else "MISSING")
    eval_hardening(report, kv, running)


# H3, H4, H5, M4, M7, L1: measured by HARDEN_SCRIPT in the probe boot.
HARDEN_CMDLINE = (
    ("systemd.swap=0", "LAW-02.1"),
    ("rfkill.default_state=0", "LAW-05.1"),
    ("intel_iommu=on", "H4"), ("amd_iommu=force_isolation", "H4"),
    ("iommu=force", "H4"), ("iommu.passthrough=0", "H4"),
    ("iommu.strict=1", "H4"), ("efi=disable_early_pci_dma", "H4"),
    ("systemd.verity_root_options=panic-on-corruption", "LAW-04.3"),
    ("systemd.getty_auto=0", "M7"),
    ("quiet", "M7"), ("console=tty0", "M7"),
    ("usbcore.authorized_default=2", "M2"),
)

# N4: root services the appliance must not run (masked in mkosi.postinst).
N4_MASKED = (
    "systemd-mountfsd.socket", "systemd-nsresourced.socket", "systemd-homed.service",
    "systemd-machined.socket", "systemd-importd.socket", "systemd-portabled.service",
    "systemd-sysupdate.socket", "systemd-sysupdated.service", "systemd-sysinstall.socket",
    "systemd-repart.socket", "systemd-storage-block.socket", "systemd-storage-fs.socket",
    "systemd-factory-reset.socket", "systemd-bootctl.socket", "systemd-cryptenroll.socket",
    "systemd-pcrlock.socket", "systemd-report.socket",
    "systemd-networkd.service", "systemd-resolved.service",
)
# N4: actions systemd ships with allow_any=yes, i.e. granted to any local
# user without a session, which is what `pyxis` is since M1.
N4_ACTIONS = (
    "io.systemd.namespace-resource.allocate-user-namespace",
    "io.systemd.mount-file-system.mount-image-privately",
    "org.freedesktop.login1.set-self-linger",
)
USB_RULES_WANT = (
    "block with-interface one-of { 08:*:* }",
    "allow with-interface all-of { 03:*:* }",
    "allow with-interface equals { 09:00:* }",
)


def eval_hardening(report: Report, kv: dict[str, str], running: list[str]) -> None:
    for arg, law in HARDEN_CMDLINE:
        report.add("cmdline", f"running cmdline has {arg}", law,
                   arg in running, "present" if arg in running else "MISSING")

    # R1: every RAM-backed area is capped as a share of this PC's memory, so
    # together they stay well below what a 4 GB PC has left next to the
    # toram copy and the kiosk.
    mem = int(kv.get("r1_memtotal_kib", "0") or 0)
    caps = dict(e.rsplit(":", 1) for e in kv.get("r1_tmpfs_kib", "").split(",") if ":" in e)
    want = {"/run/pyxis/scratch": 0.20, "/tmp": 0.05, "/var/tmp": 0.05}
    got = {k: int(v) for k, v in caps.items() if v.isdigit()}
    shares_ok = mem > 0 and all(
        k in got and abs(got[k] - mem * share) <= mem * 0.01 for k, share in want.items())
    total = sum(got.values())
    report.add("memory", "RAM-backed areas are sized from total memory and together "
                         "stay under a third of it", "R1",
               shares_ok and got.get("/var/lib", 0) <= 65536 and total < mem / 3,
               f"MemTotal {mem} KiB; caps (KiB) {kv.get('r1_tmpfs_kib', '?')}; "
               f"sum {100 * total / mem if mem else 0:.1f}%")

    group = "radio"
    report.add(group, "root can open /dev/rfkill (control)", "LAW-05.1",
               kv.get("rfkill_root_open") == "ok",
               f"open: {kv.get('rfkill_root_open', '?')}")
    report.add(group, "rfkill blocks new radios by default", "LAW-05.1",
               kv.get("rfkill_default_state") == "0",
               f"rfkill default_state={kv.get('rfkill_default_state', '?')}")
    tags = kv.get("rfkill_tags", "?").split(":")
    report.add(group, "/dev/rfkill is not tagged for the seat's user", "LAW-05.1",
               "uaccess" not in tags and "?" not in tags,
               f"udev tags: {kv.get('rfkill_tags', '?')}")
    report.add(group, "user pyxis cannot open /dev/rfkill for writing",
               "LAW-05.1", kv.get("rfkill_pyxis_open") == "denied",
               f"pyxis open O_RDWR: {kv.get('rfkill_pyxis_open', '?')}")

    units = dict(u.split(":", 1) for u in kv.get("masked_units", "").split(",")
                 if ":" in u)
    for unit, law in (("getty@tty1.service", "M7"), ("getty@tty2.service", "M7"),
                      ("autovt@tty2.service", "M7"),
                      ("serial-getty@ttyS0.service", "M7"),
                      ("console-getty.service", "M7"),
                      ("swap.target", "LAW-02.1"),
                      ("systemd-rfkill.service", "LAW-05.1"),
                      ("systemd-rfkill.socket", "LAW-05.1")):
        state = units.get(unit, "?")
        report.add("console" if law == "M7" else
                   ("swap" if law == "LAW-02.1" else "radio"),
                   f"{unit} is masked", law, state.startswith("masked"),
                   f"is-enabled: {state}")
    group = "console"
    report.add(group, "no getty or login process runs", "M7",
               kv.get("login_procs") == "0",
               f"agetty/login processes: {kv.get('login_procs', '?')}")
    report.add(group, "logind spawns no autovt (NAutoVTs=0)", "M7",
               kv.get("nautovts") == "u:0", f"NAutoVTs: {kv.get('nautovts', '?')}")
    report.add(group, "hostname is pyxisos", "M7",
               kv.get("hostname") == "pyxisos", f"hostname: {kv.get('hostname', '?')}")
    report.add(group, "root password is locked in the running root", "M7",
               kv.get("root_password") == "locked",
               f"root password: {kv.get('root_password', '?')}")

    group = "dma"
    report.add(group, "the IOMMU is in use (emulated Intel IOMMU)", "H4",
               kv.get("iommu_units", "0") not in ("0", "?", ""),
               f"/sys/class/iommu entries: {kv.get('iommu_units', '?')}")
    report.add(group, "every IOMMU group uses strict DMA translation", "H4",
               kv.get("iommu_group_types") == "DMA",
               f"group types: {kv.get('iommu_group_types', '?')} (want DMA; "
               "DMA-FQ is lazy, identity is passthrough)")
    report.add(group, "kernel reports strict TLB invalidation", "H4",
               kv.get("iommu_strict_log") == "yes",
               f"strict mode in dmesg: {kv.get('iommu_strict_log', '?')}")

    report.add("verity", "verity root table has panic_on_corruption", "LAW-04.3",
               kv.get("verity_table_panic") == "yes",
               f"dmsetup table root: {kv.get('verity_table_panic', '?')}")

    group = "stack"
    report.add(group, "no logind session exists (UI runs on seatd)", "M1",
               kv.get("login_sessions") == "0",
               f"sessions: {kv.get('login_sessions', '?')}")
    report.add(group, "no user@ manager for pyxis, and it is masked", "M1",
               kv.get("user_manager", "").endswith("/masked")
               and not kv.get("user_manager", "").startswith("active"),
               f"user@1000: {kv.get('user_manager', '?')}")
    report.add(group, "seatd is running", "M1", kv.get("seatd_state") == "active",
               f"seatd.service: {kv.get('seatd_state', '?')}")
    cgs = kv.get("pyxis_cgroups", "none")
    report.add(group, "every pyxis process is in pyxis-ui.service's cgroup", "M1",
               cgs != "none" and all(c.split("=")[0] == "/system.slice/pyxis-ui.service"
                                     for c in cgs.split(",")),
               f"cgroups: {cgs}")

    group = "stack"
    report.add(group, "the image has no shell or script interpreter", "S1.4",
               kv.get("root_interpreters") == "none",
               f"in /usr/bin: {kv.get('root_interpreters', '?')}")
    report.add(group, "the gate's bash and python3 come from its add-on "
                      "(harness check)", "S1.4",
               kv.get("gate_tools") == "bash,python3",
               f"/run/pxv-gate: {kv.get('gate_tools', '?')}")
    ex = dict(e.split("=", 1) for e in kv.get("ui_exec", "").split(",") if "=" in e)
    report.add(group, "the UI may run cage (control)", "H6",
               ex.get("/usr/bin/cage") == "ran", f"cage: {ex.get('/usr/bin/cage', '?')}")
    shipped = ("/usr/bin/true", "/usr/bin/cat")
    report.add(group, "the UI cannot run other shipped programs", "H6",
               all(ex.get(p) == "denied" for p in shipped),
               ", ".join(f"{p}: {ex.get(p, '?')}" for p in shipped))
    dropped = ("/dev/shm/pxv-h6", "/run/pyxis-ui/pxv-h6", "/run/pyxis/scratch/pxv-h6",
               "/tmp/pxv-h6", "/var/tmp/pxv-h6")
    report.add(group, "the UI cannot run a program it wrote", "H6",
               all(ex.get(p) in ("denied", "nowrite") for p in dropped)
               and any(ex.get(p) == "denied" for p in dropped),
               ", ".join(f"{p}: {ex.get(p, '?')}" for p in dropped)
               + (f"; {kv.get('ui_exec')}" if "setup" in ex else ""))

    sbx = dict(e.split("=", 1) for e in kv.get("ui_sandbox", "").split(",") if "=" in e)
    ctl = dict(e.split("=", 1) for e in kv.get("ui_sandbox_control", "").split(",")
               if "=" in e)
    report.add(group, "sandbox probe ran inside pyxis-ui.service as pyxis "
                      "(harness check)", "LAW-07.4",
               sbx.get("cgroup") == "/system.slice/pyxis-ui.service"
               and sbx.get("uid") == "1000",
               f"probe: {kv.get('ui_sandbox', '?')}")
    report.add(group, "the same probe outside the sandbox opens both (control)",
               "LAW-07.4", ctl.get("inet") == "open" and ctl.get("rfkill") == "open",
               f"control: {kv.get('ui_sandbox_control', '?')}")
    report.add(group, "the UI cannot open an AF_INET/AF_INET6 socket", "LAW-05.4",
               sbx.get("inet") == "EAFNOSUPPORT" and sbx.get("inet6") == "EAFNOSUPPORT",
               f"inet: {sbx.get('inet', '?')}, inet6: {sbx.get('inet6', '?')}")
    report.add(group, "the UI cannot open /dev/rfkill (device cgroup)", "LAW-05.1",
               sbx.get("rfkill") == "EPERM", f"rfkill: {sbx.get('rfkill', '?')}")
    root = dict(e.split("=", 1) for e in kv.get("ui_sandbox_root", "").split(",")
                if "=" in e)
    report.add(group, "root changes a link over netlink and makes a user namespace "
                      "(control)", "L10",
               root.get("nl_route_set") == "ok" and root.get("userns") == "created",
               f"root: nl_route_set={root.get('nl_route_set', '?')}, "
               f"userns={root.get('userns', '?')}")
    report.add(group, "the UI keeps the uevent netlink socket (libinput hotplug)",
               "L10", sbx.get("nl_uevent") == "open",
               f"nl_uevent: {sbx.get('nl_uevent', '?')}")
    report.add(group, "the UI cannot change the network over netlink", "L10",
               sbx.get("nl_route_set") == "EPERM",
               f"RTM_NEWLINK lo up: {sbx.get('nl_route_set', '?')}")
    report.add(group, "the UI cannot make a user namespace (no CAP_NET_ADMIN path)",
               "L10", sbx.get("userns") == "EPERM",
               f"unshare(CLONE_NEWUSER): {sbx.get('userns', '?')}")

    group = "sysd"
    report.add(group, "sysd answers root (control)", "H2",
               kv.get("sysd_peer_root", "").startswith("boot_status:"),
               f"root asks boot_status: {kv.get('sysd_peer_root', '?')}")
    report.add(group, "sysd refuses pyxis outside the UI unit's cgroup", "H2",
               kv.get("sysd_peer_pyxis") == "error:forbidden",
               f"pyxis from the debug shell's cgroup: "
               f"{kv.get('sysd_peer_pyxis', '?')} (the UI's own calls are "
               "the panic, hotkey and vault tests)")
    rw = kv.get("sysd_sysctl_rw", "?:?").split(":")
    report.add(group, "sysd sees /proc/sys read-only (ProtectKernelTunables)",
               "M4", rw[0] == "1", f"test -w /proc/sys/kernel/hostname rc={rw[0]}")
    report.add(group, "sysd can still write /proc/sys/vm/drop_caches", "LAW-05.3",
               len(rw) > 1 and rw[1] == "0",
               f"test -w /proc/sys/vm/drop_caches rc={rw[-1]}")
    report.add(group, "sysd reports ready only once its socket is up (Type=notify)",
               "L6", kv.get("sysd_type") == "notify", f"Type={kv.get('sysd_type', '?')}")

    group = "usb"
    report.add(group, "external USB devices start unauthorized", "M2",
               kv.get("usb_authorized_default") == "2",
               f"usbcore authorized_default={kv.get('usb_authorized_default', '?')}")
    rules = kv.get("usb_rules", "").split("|")
    report.add(group, "usbguard allows only all-HID devices and plain hubs", "M2",
               rules == list(USB_RULES_WANT),
               f"rules: {kv.get('usb_rules', '?')}")

    group = "units"
    binds = kv.get("ui_binds_to", "").split(",")
    requires = kv.get("ui_requires", "").split(",")
    after = kv.get("ui_after", "").split(",")
    report.add(group, "the UI is bound to and ordered after sysd", "M6",
               "pyxis-sysd.service" in binds and "pyxis-sysd.service" in after,
               f"BindsTo={kv.get('ui_binds_to', '?')}")
    for unit, law in (("usbguard.service", "M2"), ("nftables.service", "M3")):
        report.add(group, f"the UI requires and follows {unit}", law,
                   unit in requires and unit in after,
                   f"Requires={kv.get('ui_requires', '?')}")
    report.add(group, "usbguard and the firewall are active (control)", "M2",
               kv.get("usb_fw_states") == "active/active",
               f"usbguard/nftables: {kv.get('usb_fw_states', '?')}")
    report.add(group, "the UI's output never reaches the journal", "L3",
               kv.get("ui_output") == "null/null"
               and kv.get("pyxis_journal_lines") == "0"
               and kv.get("root_journal_lines", "0") not in ("0", ""),
               f"StandardOutput/StandardError={kv.get('ui_output', '?')}, "
               f"journal lines from uid pyxis: {kv.get('pyxis_journal_lines', '?')} "
               f"(control, uid 0: {kv.get('root_journal_lines', '?')})")

    group = "polkit"
    report.add(group, "unused root services are masked", "N4",
               kv.get("n4_unmasked") == "none",
               f"not masked: {kv.get('n4_unmasked', '?')}")
    granted = ["0"] * len(N4_ACTIONS)
    nobody = kv.get("pk_nobody", "").split(",")
    pyxis = kv.get("pk_pyxis", "").split(",")
    report.add(group, "polkit grants these actions to another sessionless user "
                      "(control)", "N4", nobody == granted,
               f"pkcheck rc for nobody: {kv.get('pk_nobody', '?')} "
               f"({', '.join(N4_ACTIONS)})")
    # pkcheck: 0 authorized, 1 not authorized, 127 error (e.g. no such
    # process). Only an explicit "not authorized" counts.
    report.add(group, "polkit refuses pyxis every one of them", "N4",
               pyxis == ["1"] * len(N4_ACTIONS),
               f"pkcheck rc for the UI (pyxis): {kv.get('pk_pyxis', '?')}")


def eval_c2_probe(report: Report, kv: dict[str, str],
                  screen: "Screen | None") -> None:
    """C2 checks measured in the probe boot (whose cmdline carries
    systemd.debug_shell=ttyS0 and whose SMBIOS carries a credential)."""
    group = "secureboot"
    cmdline = kv.get("cmdline", "").split("|")
    report.add(group, "debug shell masked despite systemd.debug_shell",
               "LAW-04.1", kv.get("debug_shell_unit") == "masked/inactive",
               f"debug-shell.service: {kv.get('debug_shell_unit')!r}")
    ext = [v for v in kv.get("ext_units", "").split(",") if v]
    report.add(group, "sysext/confext masked", "LAW-04.1",
               len(ext) == 3 and all(v == "masked" for v in ext),
               f"is-enabled: {ext}")
    report.add(group, "credentials import disabled on the UKI cmdline",
               "LAW-04.1", "systemd.import_credentials=no" in cmdline,
               "systemd.import_credentials=no present"
               if "systemd.import_credentials=no" in cmdline else
               "systemd.import_credentials=no missing from /proc/cmdline")
    report.add(group, "SMBIOS credential not imported", "LAW-04.1",
               kv.get("cred_imported") == "no",
               "io.systemd.credential:pxv.gate.leak absent from "
               "/run/credentials/@system" if kv.get("cred_imported") == "no"
               else "the SMBIOS credential reached /run/credentials/@system")
    # Cross-check sysd against the firmware variable read independently
    # (EFI_GLOBAL_VARIABLE GUID from the UEFI spec, not from sysd's source).
    sb_var = kv.get("sb_var", "")
    fw_on = sb_var.rstrip(".").endswith(".1")
    report.add(group, "sysd agrees with the SecureBoot variable", "LAW-04.5",
               # Firmware without Secure Boot has no SecureBoot variable.
               kv.get("boot_status", "").startswith(
                   "enabled/" if fw_on else "disabled/"),
               f"SecureBoot efivar bytes {sb_var or 'missing'!r}, "
               f"sysd {kv.get('boot_status')!r}")
    # The probe firmware has no Secure Boot, so the UI must warn (LAW-04.5).
    report.add(group, "sysd reports the boot as not verified (SB off)",
               "LAW-04.5", kv.get("boot_status") == "disabled/False",
               f"boot_status: {kv.get('boot_status')!r}")
    report.add(group, "UI shows the not-verified notice (SB off)", "LAW-04.5",
               screen is not None and screen.shows_notice(),
               f"start screen: {screen}" if screen else "no screendump")


def eval_stack_tests(report: Report, kv: dict[str, str],
                     allow_missing_ui: bool) -> None:
    """Test 6: the shipped kiosk stack runs (LAW-01, S1.1-S1.3)."""
    group = "stack"
    report.info(group, "system state after boot", "LAW-07.3",
                kv.get("boot_state", "?"))
    failed = kv.get("failed_units", "?").strip(",")
    report.add(group, "no unit failed during boot (StateDirectory=/CacheDirectory= "
                      "units on the read-only root)", "N2",
               "failed_units" in kv and not failed, f"failed: {failed or 'none'}")

    # ---- pyxis-sysd ----------------------------------------------------
    report.add(group, "pyxis-sysd is packaged at /usr/bin/pyxis-sysd", "LAW-01.2",
               kv.get("sysd_bin") == "yes",
               "present" if kv.get("sysd_bin") == "yes"
               else "MISSING: build the image with scripts/build-image.sh")
    report.add(group, "pyxis-sysd.service is active", "LAW-01.2",
               kv.get("sysd_state") == "active",
               f"state={kv.get('sysd_state', '?')}")
    report.add(group, "pyxis-sysd.service has not restarted", "LAW-01.2",
               kv.get("sysd_restarts") == "0",
               f"NRestarts={kv.get('sysd_restarts', '?')}")
    sock = kv.get("sock_stat", "missing")
    report.add(group, "sysd.sock is root:pyxis 0660 socket", "LAW-01.3",
               sock == "root:pyxis:660:socket", sock)
    rundir = kv.get("rundir_stat", "missing")
    report.add(group, "/run/pyxis is root:pyxis 0750", "LAW-01.3",
               rundir == "root:pyxis:750", rundir)

    # ---- pyxis-ui ------------------------------------------------------
    report.add(group, "no bwrap (user-namespace helper) in the image", "LAW-06.1",
               kv.get("bwrap_bin") == "no",
               "/usr/bin/bwrap " + ("absent" if kv.get("bwrap_bin") == "no"
                                    else "present"))
    report.add(group, "a DRM device exists for cage (harness check)", "LAW-07.3",
               _to_int(kv.get("drm_nodes")) > 0,
               f"/dev/dri entries={kv.get('drm_nodes', '?')}")
    if kv.get("ui_bin") != "yes":
        if allow_missing_ui:
            report.add(group, "pyxis UI is packaged at /opt/pyxis/pyxis",
                       "LAW-01.1", True,
                       "not packaged (--allow-missing-ui development image)",
                       warn=True)
            report.info(group, "pyxis-ui runtime checks skipped", "LAW-01.1",
                        f"state={kv.get('ui_state', '?')}")
            return
        report.add(group, "pyxis UI is packaged at /opt/pyxis/pyxis", "LAW-01.1",
                   False, "MISSING: set PYXIS_UI_BUNDLE or install flutter for "
                          "scripts/build-image.sh")
    else:
        report.add(group, "pyxis UI is packaged at /opt/pyxis/pyxis", "LAW-01.1",
                   True, "present")
    report.add(group, "pyxis-ui.service is active", "LAW-01.1",
               kv.get("ui_state") == "active",
               f"state={kv.get('ui_state', '?')}")
    report.add(group, "pyxis-ui.service has not restarted", "LAW-01.1",
               kv.get("ui_restarts") == "0",
               f"NRestarts={kv.get('ui_restarts', '?')}")
    report.add(group, "the UI runs as the pyxis user", "LAW-01.1",
               kv.get("ui_user") == "pyxis",
               f"main process owner={kv.get('ui_user', '?')}")


PANIC_KV = (
    "mnt_dev", "mnt_result", "mnt_point", "mnt_host_opts", "mnt_host_src",
    "mnt_content", "mnt_dir_stat", "mnt_ui_opts", "mnt_ui_read",
    "mnt_ui_write", "panic_marker_before", "panic_old_count", "panic_result",
    "panic_failures", "panic_old_alive", "panic_survivors",
    "panic_mount_after", "panic_mount_units", "panic_scratch_entries",
    "panic_scratch_opts", "panic_scratch_stat", "panic_ui_state",
    "panic_ui_ns_mount", "panic_ui_ns_scratch", "panic_sysd_state",
    "panic_sysd_restarts", "usbguard_state", "usb_stick_before", "usb_boot_state",
    "usb_pyxis_allow", "usb_stick_after_pyxis", "usb_allow_result",
    "usb_dev_after_allow", "usb_stick_after_panic", "usb_boot_after_panic",
    "same_allow", "same_dev", "same_listed", "same_esp_mount", "same_disk_mount",
    "same_vault_mount", "same_vault_opts", "same_vault_content",
)


def _inert_ro(options: str) -> list[str]:
    """Flags of a read-only removable mount that are missing from `options`."""
    have = set(options.split(","))
    return [f for f in ("ro", "nosuid", "nodev", "noexec") if f not in have]


def eval_same_stick_tests(report: Report, kv: dict[str, str]) -> None:
    """LAW-03.6: pyxisOS and a vault on one stick (scripts/make-stick.sh)."""
    group = "stick"
    report.add(group, "sysd allows the boot stick and its vault appears", "LAW-03.7",
               kv.get("same_allow", "").startswith("ok")
               and kv.get("same_dev") == "present",
               f"result={kv.get('same_allow', '?')}, "
               f"partitions {kv.get('same_dev', '?')}")
    listed = [d for d in kv.get("same_listed", "none").split(",") if d != "none"]
    report.add(group, "only the vault partition of the boot stick is listed",
               "LAW-03.6", len(listed) == 1 and listed[0].endswith("4:vfat"),
               f"listed: {kv.get('same_listed', '?')}")
    report.add(group, "sysd refuses to mount the stick's EFI partition", "LAW-03.6",
               kv.get("same_esp_mount", "").startswith("error:operating_system"),
               f"result={kv.get('same_esp_mount', '?')}")
    # systemd-repart's El Torito header makes the whole stick look like iso9660.
    report.add(group, "sysd refuses to mount the whole stick", "LAW-03.6",
               kv.get("same_disk_mount", "").startswith("error:a_partitioned_disk"),
               f"result={kv.get('same_disk_mount', '?')}")
    opts = kv.get("same_vault_opts", "none")
    miss = _inert_ro(opts) if opts != "none" else ["mount"]
    report.add(group, "the vault partition mounts ro,nosuid,nodev,noexec", "LAW-03.3",
               kv.get("same_vault_mount", "").startswith("mounted") and not miss
               and kv.get("same_vault_content") == SAME_STICK_TEXT,
               f"result={kv.get('same_vault_mount', '?')}, options={opts}, "
               f"content={kv.get('same_vault_content', '?')}")
    report.add(group, "panic lock blocks the boot stick again", "LAW-05.3",
               kv.get("usb_boot_after_panic") == "blocked",
               f"after panic: {kv.get('usb_boot_after_panic', '?')}")


def eval_usb_tests(report: Report, kv: dict[str, str]) -> None:
    """C3 / LAW-03.7: usbguard blocks USB storage; only sysd allows one."""
    group = "usbguard"
    report.add(group, "usbguard and usbguard-dbus are active", "LAW-03.7",
               kv.get("usbguard_state") == "active,active,",
               f"states: {kv.get('usbguard_state', '?')}")
    report.add(group, "the boot stick is blocked after toram", "LAW-03.7",
               kv.get("usb_boot_state") in ("blocked", "missing"),
               f"boot stick: {kv.get('usb_boot_state', '?')}")
    report.add(group, "a newly plugged stick starts blocked", "LAW-03.7",
               kv.get("usb_stick_before") == "blocked",
               f"test stick: {kv.get('usb_stick_before', '?')}")
    report.add(group, "the pyxis user cannot allow it over D-Bus", "LAW-01.1",
               kv.get("usb_pyxis_allow") == "no"
               and kv.get("usb_stick_after_pyxis") == "blocked",
               f"busctl as pyxis succeeded: {kv.get('usb_pyxis_allow', '?')}, "
               f"stick then {kv.get('usb_stick_after_pyxis', '?')}")
    report.add(group, "sysd allows it on request and it appears", "LAW-03.7",
               kv.get("usb_allow_result", "").startswith("ok")
               and kv.get("usb_dev_after_allow") == "present",
               f"result={kv.get('usb_allow_result', '?')}, "
               f"block device {kv.get('usb_dev_after_allow', '?')}")
    report.add(group, "panic lock blocks it again", "LAW-05.3",
               kv.get("usb_stick_after_panic") == "blocked",
               f"after panic: {kv.get('usb_stick_after_panic', '?')}")


def eval_panic_tests(report: Report, kv: dict[str, str]) -> None:
    """Test 7: PID1 does sysd's mounts (C1); panic lock (F4, LAW-07.4 b)."""
    group = "panic"
    mount_point = f"/run/pyxis/mounts/{STICK_UUID}"

    # ---- C1: the mount exists for the host and the UI ------------------
    report.add(group, "sysd sees the USB stick as removable vfat", "LAW-03.2",
               kv.get("mnt_dev", "none") != "none",
               f"device={kv.get('mnt_dev', '?')}")
    report.add(group, "DeviceMount succeeds", "LAW-03.3",
               kv.get("mnt_result", "").startswith("mounted")
               and kv.get("mnt_point") == mount_point,
               f"result={kv.get('mnt_result', '?')} at {kv.get('mnt_point', '?')}")
    host_opts = kv.get("mnt_host_opts", "none")
    miss = _inert_ro(host_opts) if host_opts != "none" else ["mount"]
    report.add(group, "mount is visible in the host namespace, ro,nosuid,nodev,noexec",
               "C1/LAW-03.3", not miss,
               f"options={host_opts}" + (f" missing={miss}" if miss else ""))
    report.add(group, "the host mount source is the stick's block device", "L9",
               kv.get("mnt_host_src", "none").startswith("/dev/"),
               f"source={kv.get('mnt_host_src', '?')}")
    report.add(group, "mount point is root:pyxis 0750", "LAW-03.3",
               kv.get("mnt_dir_stat") == "root:pyxis:750",
               kv.get("mnt_dir_stat", "?"))
    ui_opts = kv.get("mnt_ui_opts", "none")
    miss = _inert_ro(ui_opts) if ui_opts != "none" else ["mount"]
    report.add(group, "mount propagates into the UI namespace, ro,nosuid,nodev,noexec",
               "C1/LAW-03.3", not miss,
               f"options={ui_opts}" + (f" missing={miss}" if miss else ""))
    report.add(group, "the pyxis user can read the stick", "LAW-03.3",
               kv.get("mnt_ui_read") == STICK_TEXT and kv.get("mnt_content") == STICK_TEXT,
               f"ui read={kv.get('mnt_ui_read', '?')}, host read={kv.get('mnt_content', '?')}")
    report.add(group, "the pyxis user cannot write the stick", "LAW-03.3",
               kv.get("mnt_ui_write") == "no",
               f"write succeeded={kv.get('mnt_ui_write', '?')}")

    # ---- F4: panic lock ------------------------------------------------
    failures = kv.get("panic_failures", "")
    report.add(group, "PanicLock completes every step", "LAW-05.3",
               kv.get("panic_result") == "panic_locked" and not failures,
               f"result={kv.get('panic_result', '?')} failures={failures or 'none'}")
    report.add(group, "no pyxis-user process from before the lock survives", "LAW-07.4",
               _to_int(kv.get("panic_old_count")) > 0
               and kv.get("panic_old_alive") == "0",
               f"{kv.get('panic_old_alive', '?')} of "
               f"{kv.get('panic_old_count', '?')} still alive"
               + (f" ({kv['panic_survivors']})" if kv.get("panic_survivors") else ""))
    report.add(group, "removable mount is gone after the lock", "LAW-05.3",
               kv.get("panic_mount_after") == "gone"
               and kv.get("panic_mount_units") == "0",
               f"mount={kv.get('panic_mount_after', '?')}, "
               f"units={kv.get('panic_mount_units', '?')}")
    report.add(group, "scratch is a fresh, empty tmpfs after the lock", "LAW-07.4",
               _to_int(kv.get("panic_marker_before")) > 0
               and kv.get("panic_scratch_entries") == "0"
               and not [f for f in ("nosuid", "nodev", "noexec")
                        if f not in kv.get("panic_scratch_opts", "").split(",")]
               and kv.get("panic_scratch_stat") == "pyxis:pyxis:700",
               f"entries={kv.get('panic_scratch_entries', '?')} "
               f"(marker before: {kv.get('panic_marker_before', '?')}), "
               f"{kv.get('panic_scratch_stat', '?')} {kv.get('panic_scratch_opts', '?')}")
    report.add(group, "the UI restarts after the lock", "LAW-05.3",
               kv.get("panic_ui_state") == "active",
               f"state={kv.get('panic_ui_state', '?')}")
    report.add(group, "the restarted UI sees no mount and an empty scratch", "LAW-07.4",
               kv.get("panic_ui_ns_mount") == "gone"
               and kv.get("panic_ui_ns_scratch") == "0",
               f"mount={kv.get('panic_ui_ns_mount', '?')}, "
               f"scratch entries={kv.get('panic_ui_ns_scratch', '?')}")
    report.add(group, "pyxis-sysd survives the lock without a restart", "LAW-01.2",
               kv.get("panic_sysd_state") == "active"
               and kv.get("panic_sysd_restarts") == "0",
               f"state={kv.get('panic_sysd_state', '?')}, "
               f"NRestarts={kv.get('panic_sysd_restarts', '?')}")


def make_usb_stick(path: str) -> None:
    """A 32 MiB FAT image with volume id STICK_UUID and one known file."""
    for tool in ("mkfs.vfat", "mcopy"):
        if shutil.which(tool) is None:
            die_env(f"test 7 needs {tool} on the host (dosfstools / mtools)")
    with open(path, "wb") as f:
        f.truncate(32 * 1024 * 1024)
    volid = STICK_UUID.replace("-", "")
    subprocess.run(["mkfs.vfat", "-i", volid, "-n", "PXVSTICK", path],
                   check=True, stdout=subprocess.DEVNULL)
    text = os.path.join(os.path.dirname(path), "HELLO.TXT")
    with open(text, "w", encoding="ascii") as f:
        f.write(STICK_TEXT)
    subprocess.run(["mcopy", "-i", path, text, "::HELLO.TXT"], check=True)


def make_same_stick(image: str, path: str) -> None:
    """pyxisOS plus a 64 MiB FAT vault partition, as make-stick.sh writes a
    real stick, with SAME_STICK_TEXT in PXVAULT.TXT on the vault."""
    tool = os.path.join(os.path.dirname(os.path.abspath(__file__)), "make-stick.sh")
    size = os.path.getsize(image) + 72 * 1024 * 1024
    subprocess.run([tool, "--image", image, "--fs", "vfat", "--size", str(size),
                    "--yes", path], check=True, stdout=subprocess.DEVNULL)
    table = json.loads(subprocess.run(["sfdisk", "--json", path], check=True,
                                      capture_output=True, text=True).stdout)
    vault = [p for p in table["partitiontable"]["partitions"]
             if p.get("name") == "pyxis-vault"]
    if len(vault) != 1:
        die_env(f"make-stick.sh made no vault partition in {path}")
    text = os.path.join(os.path.dirname(path), "PXVAULT.TXT")
    with open(text, "w", encoding="ascii") as f:
        f.write(SAME_STICK_TEXT)
    subprocess.run(["mcopy", "-i", f"{path}@@{vault[0]['start'] * 512}", text,
                    "::PXVAULT.TXT"], check=True)


# --------------------------------------------------------------------------
# Tamper test (test 5, LAW-04.3)
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# Test 8: Secure Boot chain (C2)
# --------------------------------------------------------------------------

# Pinned in scripts/build-image.sh too; bump both together.
SHIMX64_SHA256 = "351e131d3c4a636704e9cae7d1296baf8a05beca9922cfebbfa48933c9bf1ad3"
MMX64_SHA256 = "ed4442fa88cccba3a9e6a32d21a8f4c56bf5aab184f1fb9aadde8d3a9d04dc27"
ENROLL_CER = "/ENROLL-pyxisOS-key.cer"
# Everything the ESP may hold: shim (as the removable-media loader), the
# UKI as shim's second stage, MokManager, and the certificate to enroll.
# Anything else (a second loader, *.cred, *.addon.efi, *.sysext.raw) is a
# hole: systemd-stub passes ESP extras to the initrd.
ESP_EXPECTED = {
    "/efi/boot/bootx64.efi", "/efi/boot/grubx64.efi", "/efi/boot/mmx64.efi",
    ENROLL_CER.lower(),
}
# Plain-text marker files that no loader or stub executes or passes on.
ESP_HARMLESS = {
    "/loader/entries.srel",  # "type1": boot loader spec marker from bootctl
}
SHIM_LOCK_GUID = "605dab50-e046-4300-abb6-3dd810dd8b23"
# Units that must be masked in the initrd as well as in the root (C2).
C2_MASKED_UNITS = (
    "debug-shell.service", "systemd-sysext.service",
    "systemd-sysext-initrd.service", "systemd-sysext-sysroot.service",
    "systemd-sysext.socket", "systemd-sysext@.service",
    "systemd-confext.service", "systemd-confext-initrd.service",
    "systemd-confext-sysroot.service",
)
SHIM_REFUSAL = re.compile(
    rb"(?i)Verification failed|Security Violation|Access Denied|"
    rb"start_image\(\) returned|Failed to load image")


def esp_files(fat: "FatFs") -> list[tuple[str, int]]:
    """Every file on the ESP as (path, size)."""
    out: list[tuple[str, int]] = []

    def walk(prefix: str, handle) -> None:
        for e in fat._entries(handle):
            if e["name"] in (".", ".."):
                continue
            path = f"{prefix}/{e['name']}"
            if e["dir"]:
                walk(path, fat._handle_for(e))
            else:
                out.append((path, e["size"]))

    walk("", ("root",))
    return out


def _read_exact(stream, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            raise ValueError("truncated cpio archive")
        buf += chunk
    return bytes(buf)


def _cpio_members(stream, want, found: dict, one_archive: bool) -> None:
    """Walk newc archives on a stream (just one if one_archive, else all
    concatenated ones to EOF); keep entries whose path want() accepts as
    found[path] = (mode, data-if-symlink)."""
    pending = b""
    while True:
        head = pending or stream.read(4)
        pending = b""
        if not head:
            return
        if head == b"\0\0\0\0":
            continue  # padding between archives
        head += _read_exact(stream, 110 - len(head))
        if head[:6] != b"070701":
            raise ValueError(f"not a newc cpio header: {head[:6]!r}")
        fields = [int(head[6 + 8 * i:14 + 8 * i], 16) for i in range(13)]
        mode, size, namesize = fields[1], fields[6], fields[11]
        name = _read_exact(stream, namesize)[:-1].decode(errors="replace")
        _read_exact(stream, -(110 + namesize) % 4)
        if name == "TRAILER!!!":
            if one_archive:
                return
            continue
        name = name.lstrip("./") if name.startswith("./") else name.lstrip("/")
        keep = want(name)
        if keep and (mode & 0o170000) == 0o120000:
            found[name] = (mode, _read_exact(stream, size))
        else:
            if keep:
                found[name] = (mode, b"")
            left = size
            while left:
                left -= len(_read_exact(stream, min(left, 1 << 20)))
        _read_exact(stream, -size % 4)


ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


def zstd_frame_end(f, start: int) -> int:
    """Offset just past the zstd frame at `start` (walks the block headers;
    RFC 8878 section 3.1.1)."""
    f.seek(start)
    head = f.read(6)
    if head[:4] != ZSTD_MAGIC:
        raise ValueError("not a zstd frame")
    fhd = head[4]
    single_segment = (fhd >> 5) & 1
    pos = start + 5 + (0 if single_segment else 1)
    pos += (0, 1, 2, 4)[fhd & 3]                          # dictionary id
    pos += ((1 if single_segment else 0), 2, 4, 8)[fhd >> 6]  # content size
    while True:
        f.seek(pos)
        raw = f.read(3)
        if len(raw) != 3:
            raise ValueError("truncated zstd frame")
        bh = int.from_bytes(raw, "little")
        btype, bsize = (bh >> 1) & 3, bh >> 3
        if btype == 3:
            raise ValueError("reserved zstd block type")
        pos += 3 + (1 if btype == 1 else bsize)
        if bh & 1:
            break
    return pos + (4 if (fhd >> 2) & 1 else 0)


def initrd_members(path: str, want) -> dict:
    """Members of an initrd made of concatenated uncompressed and zstd newc
    archives, later archives overriding earlier ones as in the kernel."""
    found: dict = {}
    with open(path, "rb", buffering=0) as f:
        size = os.fstat(f.fileno()).st_size
        while f.tell() < size:
            here = f.tell()
            magic = f.read(4)
            if magic[:1] == b"\0":
                # Zero padding between archives (any length).
                f.seek(here + len(magic) - len(magic.lstrip(b"\0")))
                continue
            f.seek(here)
            if magic == b"0707":
                # Uncompressed (kernel modules, CPU microcode): in place.
                _cpio_members(f, want, found, one_archive=True)
                continue
            if magic == ZSTD_MAGIC:
                end = here
                while True:  # consecutive frames form one stream
                    end = zstd_frame_end(f, end)
                    f.seek(end)
                    if f.read(4) != ZSTD_MAGIC:
                        break
                f.seek(here)
                compressed = f.read(end - here)
                proc = subprocess.Popen(["zstd", "-dcq"], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE)

                def feed() -> None:
                    try:
                        proc.stdin.write(compressed)
                    finally:
                        proc.stdin.close()
                writer = threading.Thread(target=feed, daemon=True)
                writer.start()
                try:
                    _cpio_members(proc.stdout, want, found, one_archive=False)
                finally:
                    proc.stdout.close()
                    writer.join()
                    if proc.wait() != 0:
                        raise ValueError("zstd failed on an initrd segment")
                f.seek(end)
                continue
            raise ValueError(f"unknown initrd segment magic {magic!r}")
    return found


def check_initrd_masks(report: Report, initrd_path: str) -> None:
    group = "secureboot"
    prefix = "etc/systemd/system/"
    try:
        members = initrd_members(
            initrd_path, lambda n: n.startswith(prefix) and "/" not in n[len(prefix):])
    except (OSError, ValueError) as e:
        report.add(group, "initrd masks debug shell and extensions", "LAW-04.1",
                   False, f"cannot read the UKI initrd: {e}")
        return
    bad = []
    for unit in C2_MASKED_UNITS:
        mode, target = members.get(prefix + unit, (0, b""))
        if (mode & 0o170000) != 0o120000 or target != b"/dev/null":
            bad.append(unit)
    report.add(group, "initrd masks debug shell and extensions", "LAW-04.1",
               not bad, "not masked: " + ", ".join(bad) if bad else
               f"{len(C2_MASKED_UNITS)} units -> /dev/null in the UKI initrd")
    try:
        mods = initrd_members(
            initrd_path, lambda n: n.startswith("usr/lib/modules/") and ".ko" in n)
    except (OSError, ValueError) as e:
        report.add(group, "initrd carries no zram module", "LAW-02.1", False,
                   f"cannot read the UKI initrd: {e}")
        return
    zram = sorted(n for n in mods if n.rsplit("/", 1)[-1].startswith("zram."))
    report.add(group, "initrd carries no zram module", "LAW-02.1", not zram,
               f"found: {zram}" if zram else
               f"{len(mods)} modules, none of them zram")
    report.info(group, "UKI initrd size", "C3",
                f"{os.path.getsize(initrd_path) / 2**20:.0f} MiB, "
                f"{len(mods)} kernel modules")


def check_esp_layout(report: Report, image: str, esp: Partition,
                     uki_sha256: str, cert_out: str) -> bool:
    """Static ESP checks; writes the enrollment certificate to cert_out.
    Returns False if the boot tests cannot run."""
    import hashlib
    group = "secureboot"
    with open(image, "rb") as f:
        fat = FatFs(f, esp.offset)
        files = esp_files(fat)
        names = {p.lower(): p for p, _ in files}
        extra = sorted(p for p, _ in files
                       if p.lower() not in ESP_EXPECTED | ESP_HARMLESS)
        missing = sorted(ESP_EXPECTED - set(names))
        report.add(group, "ESP holds only shim, MokManager, UKI, .cer",
                   "LAW-04.1", not extra and not missing,
                   (f"unexpected: {extra} " if extra else "") +
                   (f"missing: {missing}" if missing else "") or
                   ", ".join(sorted(names.values())))
        if missing:
            return False
        digest = {k: hashlib.sha256(fat.read_file(names[k])).hexdigest()
                  for k in ("/efi/boot/bootx64.efi", "/efi/boot/mmx64.efi",
                            "/efi/boot/grubx64.efi")}
        cert = fat.read_file(names[ENROLL_CER.lower()])
    report.add(group, "BOOTX64.EFI is the pinned Microsoft-signed shim",
               "LAW-04.1", digest["/efi/boot/bootx64.efi"] == SHIMX64_SHA256,
               f"sha256 {digest['/efi/boot/bootx64.efi']}")
    report.add(group, "mmx64.efi is the pinned MokManager", "LAW-04.1",
               digest["/efi/boot/mmx64.efi"] == MMX64_SHA256,
               f"sha256 {digest['/efi/boot/mmx64.efi']}")
    report.add(group, "shim's second stage is the tested UKI", "LAW-04.1",
               digest["/efi/boot/grubx64.efi"] == uki_sha256,
               "EFI/BOOT/grubx64.efi = the UKI the probe boot measured"
               if digest["/efi/boot/grubx64.efi"] == uki_sha256 else
               "the ESP's UKI differs from the one the probe boot used")
    with open(cert_out, "wb") as f:
        f.write(cert)
    proc = subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-in", cert_out, "-noout",
         "-subject", "-fingerprint", "-sha256"],
        capture_output=True, text=True)
    report.add(group, "ESP certificate is a valid X.509 certificate",
               "LAW-04.1", proc.returncode == 0,
               " ".join(proc.stdout.split()) or proc.stderr.strip())
    return proc.returncode == 0


def esp_only_copy(image: str, dest: str, esp: Partition) -> None:
    """A sparse disk the size of image with only the GPT (both copies) and
    the ESP filled in. Enough for firmware -> shim -> UKI verification; if
    shim wrongly accepted the UKI, the boot would still fail to find a root,
    and the refusal check (shim's own error message) would not match."""
    size = os.path.getsize(image)
    gpt = 34 * SECTOR
    with open(image, "rb") as src, open(dest, "wb") as out:
        out.truncate(size)
        for start, length in ((0, gpt), (esp.offset, esp.size),
                              (size - 33 * SECTOR, 33 * SECTOR)):
            src.seek(start)
            out.seek(start)
            left = length
            while left:
                chunk = src.read(min(left, 8 << 20))
                if not chunk:
                    break
                out.write(chunk)
                left -= len(chunk)


def make_sb_vars(virt_fw_vars: str, template: str, dest: str, cert: str,
                 microsoft_db: str, cert_in_db: bool = False) -> None:
    """An OVMF varstore like a PC with factory Microsoft keys (db profile
    `microsoft_db`), the pyxisOS certificate enrolled through MokManager,
    and Secure Boot enforced."""
    cmd = [virt_fw_vars, "--input", template, "--output", dest,
           "--enroll-microsoft", "--microsoft-db", microsoft_db,
           "--add-mok", SHIM_LOCK_GUID, cert, "--secure-boot"]
    if cert_in_db:
        cmd += ["--add-db", SHIM_LOCK_GUID, cert]
    subprocess.run(cmd, check=True, capture_output=True)


def strip_and_resign(src: bytes, key: str, cert: str, sbsign: str,
                     workdir: str) -> bytes:
    """The PE with its Authenticode signatures removed, then signed by
    key/cert (a key that is not the pyxisOS key)."""
    pe = bytearray(src)
    e_lfanew = struct.unpack_from("<I", pe, 0x3C)[0]
    opt = e_lfanew + 4 + 20
    magic = struct.unpack_from("<H", pe, opt)[0]
    ddir = opt + (112 if magic == 0x20B else 96)
    sec = ddir + 4 * 8
    off, size = struct.unpack_from("<II", pe, sec)
    if off:
        if off + size != len(pe):
            raise ValueError("certificate table is not at the end of the PE")
        del pe[off:]
        struct.pack_into("<II", pe, sec, 0, 0)
    unsigned = os.path.join(workdir, "uki-unsigned.efi")
    signed = os.path.join(workdir, "uki-other-key.efi")
    with open(unsigned, "wb") as f:
        f.write(pe)
    subprocess.run([sbsign, "sign", f"--private-key={key}",
                    f"--certificate={cert}", f"--output={signed}", unsigned],
                   check=True, capture_output=True)
    with open(signed, "rb") as f:
        out = f.read()
    os.unlink(unsigned)
    os.unlink(signed)
    return out


def watch_for_ui(vm: "VM", timeout: float, shots: str,
                 stop_on: "re.Pattern | None" = None
                 ) -> tuple[bool, "Screen | None"]:
    """Poll screendumps until two in a row look like the UI (the second
    after the UI has had time to ask sysd). Returns (reached, last screen)."""
    deadline = time.monotonic() + timeout
    streak, last, n = 0, None, 0
    while time.monotonic() < deadline and vm.alive():
        n += 1
        scr = vm.screendump(f"{shots}-{n % 2}.ppm")
        if scr is not None:
            last = scr
            streak = streak + 1 if scr.looks_like_ui() else 0
            if streak >= 2:
                shutil.copyfile(f"{shots}-{n % 2}.ppm", f"{shots}-ui.ppm")
                return True, last
        if stop_on is not None and stop_on.search(vm.console.clean()):
            # Give a refused boot a moment, then keep watching the screen
            # for the rest of a short window only.
            deadline = min(deadline, time.monotonic() + 45)
            stop_on = None
        time.sleep(4)
    return False, last


def run_sb_boot(report: Report, spec: VMSpec, qemu_bin: str, logdir: str,
                tag: str, name: str, timeout: float, expect_ui: bool,
                serial_check) -> None:
    group = "secureboot"
    vm = None
    t0 = time.monotonic()
    try:
        try:
            vm = VM(spec, tag, logdir, qemu_bin, tag)
        except (TimeoutError, OSError) as e:
            report.add(group, name, "LAW-04.1", False,
                       f"QEMU did not start: {e}")
            return
        reached, last = watch_for_ui(
            vm, timeout, os.path.join(logdir, f"screen-{tag}"),
            stop_on=None if expect_ui else SHIM_REFUSAL)
        serial = vm.console.clean()
        ok_serial, serial_detail = serial_check(serial)
        ok = (reached == expect_ui) and ok_serial
        what = "reached the UI" if reached else f"no UI ({last or 'no screendump'})"
        report.add(group, name, "LAW-04.1", ok, f"{what}; {serial_detail}")
        if reached and last is not None:
            # A few more seconds so a late notice would be on screen too.
            time.sleep(6)
            later = vm.screendump(
                os.path.join(logdir, f"screen-{tag}-notice.ppm")) or last
            report.add(group, f"no not-verified notice ({tag})", "LAW-04.5",
                       not later.shows_notice(), str(later))
    finally:
        log(f"    ({tag}: {time.monotonic() - t0:.0f}s)")
        if vm is not None:
            try:
                with open(os.path.join(logdir, f"{tag}-serial.log"), "wb") as f:
                    f.write(vm.console.raw())
            except Exception:
                pass
            vm.stop()


def run_secureboot_tests(report: Report, base_spec: VMSpec, qemu_bin: str,
                         logdir: str, artifacts: str, image: str,
                         esp: Partition, uki_file: str, timeout: float,
                         virt_fw_vars: str, ovmf_secboot: str) -> None:
    import hashlib
    group = "secureboot"
    with open(uki_file, "rb") as f:
        uki_sha = hashlib.sha256(f.read()).hexdigest()
    cert = os.path.join(artifacts, "pyxisos.cer")
    if not check_esp_layout(report, image, esp, uki_sha, cert):
        return
    sbsign = shutil.which("systemd-sbsign") or "/usr/lib/systemd/systemd-sbsign"
    for tool, what in ((virt_fw_vars, "virt-fw-vars (virt-firmware)"),
                       (ovmf_secboot, "OVMF_CODE.secboot"),
                       (sbsign, "systemd-sbsign")):
        if not tool or not os.path.exists(tool):
            report.add(group, "Secure Boot boots can run", "LAW-04.1", False,
                       f"{what} not found")
            return
    sb_spec = VMSpec(**{**base_spec.__dict__, "kernel": "", "initrd": "",
                        "append": "", "ovmf_code": ovmf_secboot,
                        "secure_boot": True, "snapshot": True, "qmp": True,
                        "serial_file": True,
                        "netdev_user": False, "usb_stick": "", "smbios": ()})

    def no_refusal(serial: bytes) -> tuple[bool, str]:
        m = SHIM_REFUSAL.search(serial)
        return (m is None, "no verification error on the firmware console"
                if m is None else f"firmware console: {m.group(0)!r}")

    def refused(serial: bytes) -> tuple[bool, str]:
        m = SHIM_REFUSAL.search(serial)
        return (m is not None, f"shim refused it: {m.group(0)!r}"
                if m is not None else "no refusal message on the console")

    # 8a/8b: factory keys of older (2011 CA) and newer (2023 CA only) PCs.
    for profile, label in (("uefi11", "Microsoft UEFI CA 2011"),
                           ("uefi23", "Microsoft UEFI CA 2023 only")):
        vars_fd = os.path.join(artifacts, f"sb-vars-{profile}.fd")
        try:
            make_sb_vars(virt_fw_vars, base_spec.ovmf_vars, vars_fd, cert,
                         profile)
        except subprocess.CalledProcessError as e:
            report.add(group, "Secure Boot varstore built", "LAW-04.1", False,
                       (e.stderr or b"").decode(errors="replace")[-300:])
            return
        log(f"  Secure Boot boot from disk, db: {label}, pyxisOS key in MOK")
        run_sb_boot(report, VMSpec(**{**sb_spec.__dict__,
                                      "ovmf_vars": vars_fd}),
                    qemu_bin, logdir, f"sb-{profile}",
                    f"firmware -> shim -> UKI boots to the UI ({label})",
                    timeout, True, no_refusal)

    # 8c: the same chain with the UKI re-signed by a key that is not enrolled.
    log("  Secure Boot boot of a copy whose UKI is signed with another key")
    other_key = os.path.join(artifacts, "other.key")
    other_crt = os.path.join(artifacts, "other.crt")
    subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048",
                    "-nodes", "-days", "1", "-subj", "/CN=pyxisOS gate impostor",
                    "-keyout", other_key, "-out", other_crt],
                   check=True, capture_output=True)
    with open(image, "rb") as f:
        uki = FatFs(f, esp.offset).read_file("/EFI/BOOT/grubx64.efi")
    forged = os.path.join(artifacts, "grubx64-other-key.efi")
    with open(forged, "wb") as f:
        f.write(strip_and_resign(uki, other_key, other_crt, sbsign, artifacts))
    del uki
    forged_img = os.path.join(artifacts, "other-key.raw")
    esp_only_copy(image, forged_img, esp)
    subprocess.run(["mcopy", "-o", "-i", f"{forged_img}@@{esp.offset}",
                    forged, "::/EFI/BOOT/grubx64.efi"], check=True,
                   env={**os.environ, "MTOOLS_SKIP_CHECK": "1"})
    os.unlink(forged)
    vars_fd = os.path.join(artifacts, "sb-vars-uefi11.fd")
    run_sb_boot(report, VMSpec(**{**sb_spec.__dict__, "image": forged_img,
                                  "ovmf_vars": vars_fd}),
                qemu_bin, logdir, "sb-other-key",
                "UKI signed with another key is refused", min(timeout, 180),
                False, refused)
    os.unlink(forged_img)

    # 8d: an appended command line must be ignored under Secure Boot. OVMF
    # verifies a -kernel image against db only (no shim), so this boot also
    # puts the pyxisOS certificate in db.
    vars_fd = os.path.join(artifacts, "sb-vars-db.fd")
    make_sb_vars(virt_fw_vars, base_spec.ovmf_vars, vars_fd, cert, "uefi11",
                 cert_in_db=True)

    # The image's own boot reaches ttyS0 late (see M7), so an honoured
    # console=ttyS0 shows up as kernel output from the first second.
    early_console = re.compile(
        rb"Command line: |Linux version |\[\s*0\.[0-9]{6}\]")

    def no_kernel_console(serial: bytes) -> tuple[bool, str]:
        shell = SHELL_MARKERS.search(serial) or DEBUG_SHELL_MARKER.search(serial)
        early = early_console.search(serial)
        if shell:
            return False, "a shell appeared on ttyS0"
        if early:
            return False, ("console=ttyS0 from the appended cmdline took "
                           f"effect: {early.group(0)!r}")
        return True, "no early kernel console and no shell on ttyS0"

    log("  Secure Boot -kernel boot of the signed UKI with an appended "
        "console + debug shell cmdline")
    run_sb_boot(report, VMSpec(**{**sb_spec.__dict__, "kernel": uki_file,
                                  "append": APPEND_ARGS, "ovmf_vars": vars_fd}),
                qemu_bin, logdir, "sb-cmdline",
                "appended cmdline is ignored under Secure Boot", timeout,
                True, no_kernel_console)


SHELL_MARKERS = re.compile(
    rb"[\r\n](?:"
    rb"dracut:\/?# |\(initramfs\)[\$#] |\(ramfs\)[\$#] |"
    rb"sh-[0-9][0-9.]*# |bash-[0-9][0-9.]*# |"
    rb"Give root password|Enter root password|"
    rb"Press Enter for maintenance|"
    rb"Starting Emergency Shell|Welcome to emergency mode|"
    rb"emergency shell|recovery shell|"
    rb"sh: can't access tty"
    rb")"
)
# Userspace reached: the debug shell (or any getty/graphical target) only
# exists after switch_root succeeded, i.e. after verity let the boot through.
USERSPACE_MARKERS = re.compile(
    rb"servicename=(?:debug|pxv)-shell\.service|"
    rb"Reached target Multi-User System|"
    rb"Welcome to |"
    rb"Starting pyxisOS kiosk UI"
)
VERITY_EVIDENCE = re.compile(
    rb"(?i)(dm[- ]verity|veritysetup|roothash|Failed to mount|"
    rb"Input/output error|I/O error|Timed out|dependency failed|"
    rb"Kernel panic|Attempted to kill init|Restarting system|reboot"
    rb")"
)
# The kernel banner ("Linux version ...") is not replayed to the console on
# current Arch kernels, but every printk line carries the boot timestamp
# prefix, so match either shape to prove the kernel actually started.
KERNEL_STARTED = re.compile(rb"Linux version |\[\s*[0-9]+\.[0-9]{6}\]")


def tamper_overlay(image: str, dest: str, root_part: Partition) -> tuple[int, int, int]:
    """A qcow2 overlay at dest on top of the raw image, with one byte inside
    the root partition flipped (the image itself is never written; nothing
    is copied). Returns (byte_offset, old, new)."""
    offset = root_part.offset + TAMPER_OFFSET
    with open(image, "rb") as f:
        f.seek(offset)
        old = f.read(1)[0]
    new = old ^ TAMPER_XOR
    if os.path.exists(dest):
        os.unlink(dest)
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-b",
                    os.path.abspath(image), "-F", "raw", dest],
                   check=True, capture_output=True)
    subprocess.run(["qemu-io", "-f", "qcow2", "-c",
                    f"write -P 0x{new:02x} {offset} 1", dest],
                   check=True, capture_output=True)
    # Read it back through the overlay: the flip must be what the VM sees.
    check = subprocess.run(["qemu-io", "-f", "qcow2", "-c",
                            f"read -P 0x{new:02x} {offset} 1", dest],
                           capture_output=True, text=True)
    if check.returncode != 0 or "Pattern verification failed" in check.stdout:
        raise OSError(f"tamper overlay readback failed: {check.stdout.strip()}")
    return offset, old, new


def run_tamper_boot(report: Report, spec: VMSpec, qemu_bin: str, logdir: str,
                    timeout: float) -> None:
    group = "tamper"
    vm = None
    try:
        try:
            vm = VM(spec, "tamper", logdir, qemu_bin, "tamper")
        except (TimeoutError, OSError) as e:
            report.add(group, "tampered boot ran at all (harness check)",
                       "LAW-04.3", False,
                       f"QEMU did not start or serial socket missing: {e}")
            return
        con = vm.console
        deadline = time.monotonic() + timeout
        # Once dm-verity has reported the corruption, a halted boot only
        # needs a grace period to prove it stays halted (no userspace, no
        # shell): waiting out the rest of the hard timeout proves nothing.
        verity_hit = re.compile(rb"device-mapper: verity: .*corrupted")
        early_exit = False
        pong_pos = 0
        kernel_pos, kernel_m = 0, None
        userspace = False
        shell_m = None
        evidence_hits: set[bytes] = set()
        # Serial input is never sent during early boot (it freezes the
        # fw_cfg handoff); userspace is detected passively from the debug
        # shell telemetry/prompt, plus one active probe in the final stretch.
        while True:
            now = time.monotonic()
            if now > deadline:
                break
            if not vm.alive():
                # -no-reboot: a crash-reboot request terminates QEMU.
                time.sleep(1.0)  # let the tail of the serial drain
                break
            clean = con.clean()
            if not userspace and USERSPACE_MARKERS.search(clean):
                userspace = True
                break
            shell_m = SHELL_MARKERS.search(clean, 0)
            if shell_m:
                break
            if kernel_m is None:
                m = KERNEL_STARTED.search(clean, kernel_pos)
                if m:
                    kernel_pos, kernel_m = m.end(), m
                    log("  (kernel started in tampered image)")
            for m in VERITY_EVIDENCE.finditer(clean):
                evidence_hits.add(m.group(1))
            if not early_exit and verity_hit.search(clean):
                early_exit = True
                deadline = min(deadline, now + TAMPER_GRACE)
                log(f"  (verity reported the corruption; watching "
                    f"{TAMPER_GRACE}s more for userspace or a shell)")
            if now > deadline - 30:
                try:
                    con.send("\necho PXV_PONG_READY\n")
                except OSError:
                    pass
                try:
                    pong_pos, m = con.expect(
                        PONG, timeout=10, from_pos=pong_pos)
                    userspace = True
                    break
                except TimeoutError:
                    pass
            time.sleep(2)

        clean = con.clean()
        for m in VERITY_EVIDENCE.finditer(clean):
            evidence_hits.add(m.group(1))
        kernel_started = kernel_m is not None or KERNEL_STARTED.search(clean)

        if not kernel_started:
            report.add(group, "tampered kernel actually boots (harness check)",
                       "LAW-04.3", False,
                       "no kernel output on serial -- harness/QEMU problem; "
                       "see logs/tamper-serial.log")
            return

        halted = not userspace and not shell_m
        report.add(group, "dm-verity tamper halts boot", "LAW-04.3", halted,
                   "userspace/debug shell reached -- verity did not fail closed"
                   if not halted else
                   f"boot never reached userspace (QEMU exited: "
                   f"{not vm.alive()}; watched "
                   + (f"{TAMPER_GRACE}s past the verity error)" if early_exit
                      else f"the full {timeout:.0f}s timeout)"))
        if shell_m:
            ctx = clean[max(0, shell_m.start() - 160):shell_m.end() + 160]
            report.add(group, "no debug shell on verification failure",
                       "LAW-04.3", False,
                       f"shell marker on serial console: "
                       f"{ctx.decode(errors='replace')!r}")
        elif not userspace:
            report.add(group, "no debug shell on verification failure",
                       "LAW-04.3", True, "no shell prompt ever appeared")
        if halted and not evidence_hits:
            report.add(group, "dm-verity failure evidence in log", "LAW-04.3",
                       True, "halt observed, but no verity/mount-failure "
                             "message matched; inspect logs/tamper-serial.log",
                       warn=True)
        elif evidence_hits:
            report.info(group, "failure evidence", "LAW-04.3",
                        "matched: " + ", ".join(sorted(
                            h.decode(errors="replace")
                            for h in evidence_hits))[:400])
    finally:
        if vm is not None:
            try:
                with open(os.path.join(logdir, "tamper-serial.log"), "wb") as f:
                    f.write(vm.console.raw())
            except Exception:
                pass
            vm.stop()


# --------------------------------------------------------------------------
# Self-test: synthetic GPT + FAT + PE fixtures (no image required)
# --------------------------------------------------------------------------


def _fixture_fat(fat_type: int, tree: list[tuple[str, str, bool, bytes]],
                 total_sectors: int) -> bytes:
    """Build a small FAT16/32 filesystem image for parser testing.

    tree entries: (path, 8.3 alias, is_dir, data); every non-leaf component
    must appear as a directory entry before its children.
    """
    bps, spc, reserved, nfats = 512, 1, 4, 1
    if fat_type == 32:
        fatsz, root_entries, root_cluster = 8, 0, 2
    else:
        fatsz, root_entries, root_cluster = 80, 32, 0
    first_data = reserved + nfats * fatsz + \
        ((root_entries * 32) + bps - 1) // bps
    clusters = (total_sectors - first_data) // spc
    assert clusters >= (65525 if fat_type == 32 else 4085), \
        "fixture too small for requested FAT type"

    img = bytearray(total_sectors * bps)
    struct.pack_into("<H", img, 11, bps)
    img[13] = spc
    struct.pack_into("<H", img, 14, reserved)
    img[16] = nfats
    struct.pack_into("<H", img, 17, root_entries)
    struct.pack_into("<H", img, 19, 0 if fat_type == 32 else total_sectors)
    struct.pack_into("<H", img, 22, 0 if fat_type == 32 else fatsz)
    struct.pack_into("<I", img, 32, total_sectors if fat_type == 32 else 0)
    struct.pack_into("<I", img, 36, fatsz if fat_type == 32 else 0)
    struct.pack_into("<I", img, 44, root_cluster)
    img[510:512] = b"\x55\xaa"

    fat_off = reserved * bps
    data_off = first_data * bps

    def set_fat(c: int, v: int) -> None:
        if fat_type == 32:
            struct.pack_into("<I", img, fat_off + c * 4, v)
        else:
            struct.pack_into("<H", img, fat_off + c * 2, v)

    set_fat(0, 0x0FFFFFF8 if fat_type == 32 else 0xFFF8)
    set_fat(1, 0x0FFFFFFF if fat_type == 32 else 0xFFFF)

    next_cluster = 3 if fat_type == 32 else 2  # cluster 2 is the FAT32 root

    def alloc_chain(data: bytes) -> tuple[int, int]:
        nonlocal next_cluster
        step = spc * bps
        n = max(1, (len(data) + step - 1) // step)
        start = next_cluster
        for i in range(n):
            set_fat(start + i, start + i + 1 if i < n - 1
                    else (0x0FFFFFFF if fat_type == 32 else 0xFFFF))
            src = data[i * step:(i + 1) * step].ljust(step, b"\x00")
            pos = data_off + (start + i - 2) * step
            img[pos:pos + step] = src
        next_cluster += n
        return start, len(data)

    def alloc_dir() -> int:
        return alloc_chain(b"\x00" * bps)[0]

    def dir_entry(name83: str, is_dir: bool, cluster: int, size: int) -> bytes:
        base, _, ext = name83.partition(".")
        e = bytearray(32)
        # 8.3 entries are always space-padded (never NUL-padded), matching
        # what mkfs.vfat writes, so readers' rstrip() sees clean fields.
        e[0:11] = (base.upper().ljust(8) + ext.upper().ljust(3)).encode("latin-1")
        e[11] = 0x10 if is_dir else 0x20
        if fat_type == 32:
            struct.pack_into("<H", e, 20, cluster >> 16)
        struct.pack_into("<H", e, 26, cluster & 0xFFFF)
        struct.pack_into("<I", e, 28, size)
        return bytes(e)

    def lfn_entries(lfn: str) -> list[bytes]:
        # 13 UTF-16 chars per entry (26 bytes); last chunk NUL-padded, the
        # rest U+FFFF-padded, per the VFAT long-name spec.
        nchunks = max(1, (len(lfn) + 12) // 13)
        out = []
        for i in range(nchunks):
            chars = lfn[i * 13:(i + 1) * 13]
            chunk = chars.encode("utf-16-le")
            chunk = chunk.ljust(26, b"\x00" if i == nchunks - 1 else b"\xff")
            e = bytearray(32)
            e[0] = (i + 1) | (0x40 if i == nchunks - 1 else 0)
            e[11] = 0x0F
            e[1:11] = chunk[0:10]
            e[14:26] = chunk[10:22]
            e[28:32] = chunk[22:26]
            out.append(bytes(e))
        return out

    dir_handles: dict[str, int] = {}
    if fat_type == 32:
        set_fat(root_cluster, 0x0FFFFFFF)
        dir_handles[""] = root_cluster
    else:
        dir_handles[""] = 0  # 0 = the FAT16 fixed root region

    dir_cursor: dict[int, int] = {}  # handle -> next free entry offset

    def add_entry(handle: int, data: bytes) -> None:
        # Directory entries pack at the front of the region; every write is
        # an exact-length slice assignment (bytearray slice assignment
        # *resizes* on length mismatch, which would corrupt the fixture).
        if handle == 0:
            base = (reserved + nfats * fatsz) * bps
            n = root_entries * 32
        else:
            base = data_off + (handle - 2) * spc * bps
            n = bps
        off = dir_cursor.get(handle, 0)
        assert off + len(data) <= n, "fixture directory overflow"
        img[base + off:base + off + len(data)] = data
        dir_cursor[handle] = off + len(data)

    for path, alias, is_dir, data in tree:
        parent, _, leaf = path.rpartition("/")
        if is_dir:
            handle = alloc_dir()
            dir_handles[path] = handle
            entries = lfn_entries(leaf) if len(leaf) > 12 or "." in leaf else []
            add_entry(dir_handles[parent],
                      b"".join(entries) + dir_entry(alias, True, handle, 0))
        else:
            start, size = alloc_chain(data)
            entries = lfn_entries(leaf) if len(leaf) > 12 or "." not in leaf else []
            add_entry(dir_handles[parent],
                      b"".join(entries) + dir_entry(alias, False, start, size))

    return bytes(img)


def _fixture_pe(sections: list[tuple[str, bytes]]) -> bytes:
    n = len(sections)
    e_lfanew = 0x80
    table_off = e_lfanew + 4 + 20
    data_off = 0x200
    out = bytearray(data_off)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, e_lfanew)
    out[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<H", out, e_lfanew + 4, 0x8664)   # machine
    struct.pack_into("<H", out, e_lfanew + 6, n)        # sections
    struct.pack_into("<H", out, e_lfanew + 16, 0)       # no optional header
    cursor = data_off
    for i, (name, data) in enumerate(sections):
        e = table_off + i * 40
        out[e:e + 8] = name.encode().ljust(8, b"\x00")
        struct.pack_into("<I", out, e + 8, len(data))
        struct.pack_into("<I", out, e + 12, cursor)
        struct.pack_into("<I", out, e + 16, len(data))
        struct.pack_into("<I", out, e + 20, cursor)
        out += data
        cursor = len(out)
    return bytes(out)


def _fixture_image() -> bytes:
    """GPT disk image: an ESP with two files + a fake EROFS root partition."""
    payload1 = b"PYXIS-TEST-UKI-CONTENT-" + b"x" * 700     # >1 cluster
    pe = _fixture_pe([
        (".cmdline", b"roothash=aa noswap init_on_alloc=1\x00"),
        (".linux", b"\xfdKERNEL-BYTES"),
        (".initrd", b"INITRD-BYTES"),
    ])
    fat32 = _fixture_fat(32, [
        ("EFI", "EFI", True, b""),
        ("EFI/BOOT", "BOOT", True, b""),
        ("EFI/BOOT/pyxis test file.efi", "PYXISV~1.EFI", False, payload1),
        ("EFI/BOOT/BOOTX64.EFI", "BOOTX64.EFI", False, pe),
    ], total_sectors=65540)

    entry_lba = 2
    first_data = 34
    esp_secs = (len(fat32) + 511) // 512
    root_secs = 8192

    img = bytearray((first_data + esp_secs + root_secs) * 512)
    # GPT header
    hdr = img[512:512 + 92]
    hdr[0:8] = b"EFI PART"
    struct.pack_into("<I", hdr, 12, 92)
    struct.pack_into("<Q", hdr, 72, entry_lba)
    struct.pack_into("<I", hdr, 80, 2)
    struct.pack_into("<I", hdr, 84, 128)
    img[512:512 + 92] = hdr[:92]
    # partition entries
    def gpt_entry(off, type_guid_hex_packed: bytes, first: int, last: int,
                  name: str) -> None:
        e = bytearray(128)
        e[0:16] = type_guid_hex_packed
        struct.pack_into("<Q", e, 32, first)
        struct.pack_into("<Q", e, 40, last)
        e[56:56 + len(name) * 2] = name.encode("utf-16-le")
        img[off:off + 128] = e

    esp_guid = struct.pack("<IHH", 0xC12A7328, 0xF81F, 0x11D2) + \
        bytes.fromhex("BA4B00A0C93EC93B")
    root_guid = struct.pack("<IHH", 0x0FC63DAF, 0x8483, 0x4772) + \
        bytes.fromhex("8E793D69D8477DE4")
    gpt_entry(entry_lba * 512 + 0, esp_guid, first_data,
              first_data + esp_secs - 1, "ESP")
    gpt_entry(entry_lba * 512 + 128, root_guid,
              first_data + esp_secs, first_data + esp_secs + root_secs - 1, "root")
    # partition contents
    img[first_data * 512:first_data * 512 + len(fat32)] = fat32
    root_off = (first_data + esp_secs) * 512
    struct.pack_into("<I", img, root_off + EROFS_MAGIC_OFFSET, EROFS_MAGIC)
    return bytes(img)


def run_self_test() -> int:
    import io
    import tempfile

    failures = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        log(f"  [{'PASS' if ok else 'FAIL'}] {name}{(' -- ' + detail) if detail else ''}")
        if not ok:
            failures.append(name)

    pe = _fixture_pe([
        (".cmdline", b"roothash=aa noswap init_on_alloc=1\x00"),
        (".linux", b"\xfdKERNEL-BYTES"),
        (".initrd", b"INITRD-BYTES"),
    ])

    img = _fixture_image()
    f = io.BytesIO(img)

    parts = parse_gpt(f)
    check("GPT: two partitions parsed", len(parts) == 2,
          f"got {len(parts)}")
    esp = next((p for p in parts if p.type_guid == ESP_TYPE_GUID), None)
    check("GPT: ESP found by type GUID", esp is not None)
    roots = [p for p in parts if p.type_guid != ESP_TYPE_GUID]
    check("GPT: root partition detected as EROFS",
          len(roots) == 1 and detect_root_image(f, roots[0]) == "erofs")

    fat = FatFs(f, esp.offset)
    check("FAT32: classified", fat.fat_type == 32, f"type={fat.fat_type}")
    names = sorted(e["name"] for e in fat.listdir("EFI/BOOT"))
    check("FAT32: dir listing with 8.3 + LFN",
          names == ["BOOTX64.EFI", "pyxis test file.efi"], f"{names}")
    check("FAT32: multi-cluster 8.3 read",
          fat.read_file("EFI/BOOT/BOOTX64.EFI").startswith(b"MZ"))
    payload = b"PYXIS-TEST-UKI-CONTENT-" + b"x" * 700
    check("FAT32: LFN multi-cluster read",
          fat.read_file("EFI/BOOT/pyxis test file.efi") == payload)
    ukis = scan_esp_ukis(f, esp)
    check("FAT32: UKI scan finds EFI/BOOT/BOOTX64.EFI",
          ukis == ["/EFI/BOOT/BOOTX64.EFI"], f"{ukis}")

    secs = ukify_sections(fat.read_file("EFI/BOOT/BOOTX64.EFI"))
    check("PE: .cmdline extracted + NUL-trimmed",
          secs.get(".cmdline") == b"roothash=aa noswap init_on_alloc=1")
    check("PE: .linux extracted", secs.get(".linux") == b"\xfdKERNEL-BYTES")
    check("PE: .initrd extracted", secs.get(".initrd") == b"INITRD-BYTES")

    # FAT16 path (fixed root region + 16-bit FAT entries).
    fat16_bytes = _fixture_fat(16, [
        ("EFI", "EFI", True, b""),
        ("EFI/BOOT", "BOOT", True, b""),
        ("EFI/BOOT/BOOTX64.EFI", "BOOTX64.EFI", False, pe),
    ], total_sectors=8400)
    f16 = io.BytesIO(fat16_bytes)
    fat16fs = FatFs(f16, 0)  # standalone FAT16 image, offset 0
    check("FAT16: classified", fat16fs.fat_type == 16, f"type={fat16fs.fat_type}")
    check("FAT16: nested read",
          fat16fs.read_file("EFI/BOOT/BOOTX64.EFI").startswith(b"MZ"))

    # tamper_overlay byte flipping on a tiny stand-in image
    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "src.raw")
        dst = os.path.join(td, "dst.qcow2")
        flat = os.path.join(td, "flat.raw")
        with open(src, "wb") as fh:
            fh.write(b"\x00" * 8192)
        part = Partition(0, "", "", first_lba=2, last_lba=15, attrs=0, name="r")
        off, old, new = tamper_overlay(src, dst, part)
        subprocess.run(["qemu-img", "convert", "-q", "-O", "raw", dst, flat],
                       check=True)
        with open(src, "rb") as fh:
            untouched = fh.read() == b"\x00" * 8192
        with open(flat, "rb") as fh:
            got = fh.read()
        changed = sum(1 for b in got if b)
        check("tamper: exactly one byte flipped at the expected offset",
              off == 2 * 512 + TAMPER_OFFSET
              and len(got) == 8192
              and got[off] == (old ^ TAMPER_XOR) and old != new
              and changed == 1 and untouched,
              f"off={off} old={old:02x} new={new:02x} changed={changed} "
              f"base image untouched={untouched}")

    # rtnetlink guest helper (NETCFG_PY) message layout & parser checks
    net_ns: dict[str, object] = {"__name__": "pxv_net_selftest"}
    exec(compile(NETCFG_PY, "/run/pxv-net.py", "exec"), net_ns)
    check("rtnetlink: probe_script embeds NETCFG_PY verbatim",
          NETCFG_PY + "PXVNET\n" in probe_script(8))

    # RTA length (excludes trailing padding) and 4-byte alignment
    rta_ok = True
    for plen in (0, 1, 2, 3, 4, 5):
        rta = net_ns["build_rta"](7, b"A" * plen)
        rlen, rtype = struct.unpack_from("=HH", rta, 0)
        want_wire = (4 + plen + 3) & ~3
        if not (rlen == 4 + plen and rtype == 7 and len(rta) == want_wire
                and len(rta) % 4 == 0 and rta[4:4 + plen] == b"A" * plen
                and rta[4 + plen:] == bytes(want_wire - 4 - plen)):
            rta_ok = False
    check("rtnetlink: build_rta lengths and 4-byte padding", rta_ok)

    # Hand-verified little-endian wire layouts (pyxisOS is x86_64)
    msg_link = net_ns["build_link_up"](2, seq=1, pid=0)
    want_link = bytes.fromhex(
        "20000000 1000 0500 01000000 00000000"  # nlmsghdr: len=32 RTM_NEWLINK REQ|ACK seq=1 pid=0
        "00 00 0000 02000000 01000000 01000000"  # ifinfomsg: AF_UNSPEC pad type=0 idx=2 IFF_UP IFF_UP
    )
    check("rtnetlink: RTM_NEWLINK byte-exact layout",
          len(msg_link) == 32 and len(msg_link) % 4 == 0
          and (sys.byteorder != "little" or msg_link == want_link),
          f"len={len(msg_link)} hex={msg_link.hex()}")

    msg_addr = net_ns["build_addr_add"](2, "10.0.2.15", 24, seq=2, pid=0)
    want_addr = bytes.fromhex(
        "28000000 1400 0505 02000000 00000000"  # nlmsghdr: len=40 RTM_NEWADDR REQ|ACK|CREATE|REPLACE seq=2
        "02 18 00 00 02000000"  # ifaddrmsg: AF_INET /24 flags=0 scope=UNIVERSE idx=2
        "0800 0200 0a00020f"  # RTA: len=8 IFA_LOCAL=2 10.0.2.15
        "0800 0100 0a00020f"  # RTA: len=8 IFA_ADDRESS=1 10.0.2.15
    )
    check("rtnetlink: RTM_NEWADDR byte-exact layout",
          len(msg_addr) == 40 and len(msg_addr) % 4 == 0
          and (sys.byteorder != "little" or msg_addr == want_addr),
          f"len={len(msg_addr)} hex={msg_addr.hex()}")

    msg_route = net_ns["build_default_route"](2, "10.0.2.2", seq=3, pid=0)
    want_route = bytes.fromhex(
        "2c000000 1800 0505 03000000 00000000"  # nlmsghdr: len=44 RTM_NEWROUTE REQ|ACK|CREATE|REPLACE seq=3
        "02 00 00 00 fe 04 00 01 00000000"  # rtmsg: AF_INET /0 /0 tos=0 MAIN STATIC UNIVERSE UNICAST flags=0
        "0800 0500 0a000202"  # RTA: len=8 RTA_GATEWAY=5 10.0.2.2
        "0800 0400 02000000"  # RTA: len=8 RTA_OIF=4 ifindex=2
    )
    check("rtnetlink: RTM_NEWROUTE byte-exact layout",
          len(msg_route) == 44 and len(msg_route) % 4 == 0
          and (sys.byteorder != "little" or msg_route == want_route),
          f"len={len(msg_route)} hex={msg_route.hex()}")

    # parse_ack: success, negative errno, skipping unrelated seq, malformed
    ack_other = struct.pack("=IHHIIi", 20, 2, 0, 99, 0, -13)
    ack_ok = struct.pack("=IHHIIi", 20, 2, 0, 2, 0, 0)
    ack_err = struct.pack("=IHHIIi", 20, 2, 0, 3, 0, -101)
    ack_bad = struct.pack("=IHHII", 12, 2, 0, 1, 0)
    check("rtnetlink: parse_ack handles ok, error, multi-msg and bad len",
          net_ns["parse_ack"](ack_other + ack_ok, 2) == 0
          and net_ns["parse_ack"](ack_err, 3) == -101
          and net_ns["parse_ack"](ack_other, 2) is None
          and net_ns["parse_ack"](ack_bad, 1) < 0)

    # find_iface_by_driver on synthetic sysfs
    with tempfile.TemporaryDirectory() as td:
        os.makedirs(os.path.join(td, "lo"))
        os.makedirs(os.path.join(td, "ens3", "device"))
        os.symlink("../../../../bus/pci/drivers/e1000",
                   os.path.join(td, "ens3", "device", "driver"))
        with open(os.path.join(td, "ens3", "ifindex"), "w") as fh:
            fh.write("2\n")
        found = net_ns["find_iface_by_driver"]("e1000", sys_net=td)
        missing = net_ns["find_iface_by_driver"]("virtio_net", sys_net=td)
        check("rtnetlink: find_iface_by_driver reads sysfs driver symlink",
              found == ("ens3", 2) and missing == (None, None),
              f"found={found} missing={missing}")

    if failures:
        log(f"self-test FAILED: {failures}")
        return 2
    log("self-test passed: GPT/FAT/PE parsers and rtnetlink builder OK")
    return 0


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------


ALL_TESTS = ("swap", "scratch", "nft", "coredump", "tamper", "stack", "panic",
             "secureboot", "toram", "lowmem", "phrase", "fs", "vault",
             "hotkey", "verity")
# Named groups for --tests (AGENTS.md rule 5). While iterating, run the
# group the change touches; once per push or merge that can alter the booted
# OS, "commit" (plus "secureboot", i.e. "all", when the boot chain changed).
TEST_GROUPS = {
    "all": ALL_TESTS,
    # everything except the Secure Boot boots (~6 min instead of ~12)
    "commit": tuple(t for t in ALL_TESTS if t != "secureboot"),
    # the probe boot: tests 1-4, 6, 7, 9 (one boot, plus the second boot
    # after the vault power cut)
    "probe": ("swap", "scratch", "nft", "coredump", "stack", "panic", "toram",
              "phrase", "fs", "vault", "hotkey", "verity"),
    # one boot, no USB stick or network: tests 1, 2, 4, 6
    "quick": ("swap", "scratch", "coredump", "stack"),
    # the boots that check the boot chain: tests 5, 8 and 10
    "boot": ("tamper", "secureboot", "lowmem"),
}


def select_tests(spec: str) -> set[str]:
    """Comma-separated test names and/or group names."""
    tests: set[str] = set()
    for item in (t.strip() for t in spec.split(",")):
        if not item:
            continue
        if item in TEST_GROUPS:
            tests.update(TEST_GROUPS[item])
        elif item in ALL_TESTS:
            tests.add(item)
        else:
            die_env(f"unknown test or group {item!r}; tests: {ALL_TESTS}, "
                    f"groups: {tuple(TEST_GROUPS)}")
    if not tests:
        die_env("--tests selects nothing")
    return tests


def discover_image(explicit: str, repo: str) -> str:
    if explicit:
        if not os.path.exists(explicit):
            die_env(f"--image {explicit} does not exist")
        return os.path.abspath(explicit)
    import glob
    patterns = [
        os.path.join(repo, "mkosi", "*.raw"),
        os.path.join(repo, "mkosi", "mkosi.output", "*.raw"),
        os.path.join(repo, "mkosi.output", "*.raw"),
    ]
    for pat in patterns:
        for path in sorted(glob.glob(pat)):
            return os.path.abspath(path)
    die_env("no built image found (expected mkosi/image.raw); "
            "build it first with `mkosi build`")


def first_existing(paths: list[str], what: str) -> str:
    for p in paths:
        if os.path.exists(p):
            return p
    die_env(f"cannot find {what}; looked at: " + ", ".join(paths))


def main() -> int:
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    parser = argparse.ArgumentParser(
        description="Boot the built pyxisOS image in QEMU/OVMF and verify the "
                    "runtime security invariants (LAW-07.3).")
    parser.add_argument("--image", help="raw GPT disk image (default: auto-detect "
                        "mkosi/image.raw)")
    parser.add_argument("--uki", help="path to the UKI .efi (default: <image>.efi "
                        "next to the image, or scan the ESP)")
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--ovmf-code", help="OVMF code flash image")
    parser.add_argument("--ovmf-vars", help="OVMF vars flash image (template)")
    parser.add_argument("--ovmf-secboot-code",
                        help="Secure Boot OVMF code flash image (test 8)")
    parser.add_argument("--virt-fw-vars",
                        help="virt-fw-vars from virt-firmware (test 8; default: "
                             "PATH, then build/cache/virt-firmware/bin)")
    parser.add_argument("--workdir", default=os.path.join(repo, ".verify-work"))
    parser.add_argument("--accel", choices=("auto", "kvm", "tcg"), default="auto")
    parser.add_argument("--memory", type=int, default=4096, help="guest MiB "
                        "(default 4096, the minimum pyxisOS starts with since "
                        "toram (C3); test 10 boots once with 2048. "
                        "init_on_alloc/init_on_free zero all guest RAM at "
                        "boot, which is slow under nested KVM)")
    parser.add_argument("--smp", type=int, default=2)
    parser.add_argument("--boot-timeout", type=int, default=0,
                        help="seconds to reach the debug shell (0 = auto)")
    parser.add_argument("--tamper-timeout", type=int, default=0,
                        help="seconds to observe the tampered boot (0 = auto)")
    parser.add_argument("--egress-timeout", type=int, default=8,
                        help="guest-side seconds before a blocked connect is "
                             "declared dropped")
    parser.add_argument("--tests", default="all",
                        help=f"comma-separated tests {ALL_TESTS} and/or "
                             f"groups {tuple(TEST_GROUPS)} (default: all)")
    parser.add_argument("--extra-cmdline", default="",
                        help="additional kernel cmdline appended to the probe "
                             "and tamper boots (debugging aid)")
    parser.add_argument("--mask-services", action="store_true",
                        help="debugging only: runtime-mask pyxis-ui/pyxis-sysd "
                             "during the probe boot and skip test 6 (stack)")
    parser.add_argument("--ui-debug", action="store_true",
                        help="diagnostics only: after the probe, restart "
                             "pyxis-ui with cage -d and G_MESSAGES_DEBUG, once "
                             "sandboxed and once without SystemCallFilter, and "
                             "dump both journals (runtime drop-ins in /run)")
    parser.add_argument("--allow-missing-ui", action="store_true",
                        help="sysd-only development image: report a missing "
                             "/opt/pyxis UI as a warning instead of a failure")
    parser.add_argument("--keep", action="store_true",
                        help="keep the workdir (tampered image copy etc.)")
    parser.add_argument("--self-test", action="store_true",
                        help="run the GPT/FAT/PE parser self-test and exit")
    parser.add_argument("--verbose", action="store_true")
    opts = parser.parse_args()

    if opts.self_test:
        log("running parser self-test (synthetic fixtures)")
        return run_self_test()

    tests = select_tests(opts.tests)
    started = time.monotonic()
    phase_times: list[tuple[str, float]] = []

    def phase_done(name: str, since: float) -> float:
        now = time.monotonic()
        phase_times.append((name, now - since))
        log(f"  ({name} took {now - since:.0f}s)")
        return now

    qemu_bin = shutil.which(opts.qemu) or die_env(f"{opts.qemu} not found in PATH")

    # ---- pre-flight: image, partitions, UKI ------------------------------
    image = discover_image(opts.image, repo)
    with open(image, "rb") as f:
        head = f.read(4)
        if head == b"QFI\xfb":
            die_env(f"{image} is qcow2; this verifier needs a raw image "
                    "(rebuild or convert with qemu-img convert -O raw)")
        try:
            parts = parse_gpt(f)
        except ValueError as e:
            die_env(f"{image}: {e}")

        esps = [p for p in parts if p.type_guid == ESP_TYPE_GUID]
        if len(esps) != 1:
            die_env(f"expected exactly one ESP, found {len(esps)}")
        esp = esps[0]
        roots = []
        for p in parts:
            if p is esp:
                continue
            kind = detect_root_image(f, p)
            if kind:
                roots.append((p, kind))
        if len(roots) != 1:
            die_env("expected exactly one EROFS/SquashFS root partition, found "
                    f"{len(roots)}; cannot locate the dm-verity data partition")
        root_part, root_kind = roots[0]

    log(f"image:  {image}")
    log(f"  ESP:   LBA {esp.first_lba}..{esp.last_lba} "
        f"({esp.size // (1024 * 1024)} MiB)")
    log(f"  root:  {root_kind} partition LBA {root_part.first_lba}.."
        f"{root_part.last_lba} ({root_part.size // (1024 * 1024)} MiB), "
        f"dm-verity data partition")

    # ---- UKI: prefer the split artifact, else read it out of the ESP ------
    # mkosi 27 writes split artifacts next to the image either as
    # <image>.efi or as <image-without-.raw>.efi depending on ImageId.
    stem = image[:-len(".raw")] if image.endswith(".raw") else image
    split_uki = next((p for p in (image + ".efi", stem + ".efi")
                      if os.path.exists(p)), "")
    uki_path = opts.uki or ""
    uki_source = ""
    if uki_path:
        if not os.path.exists(uki_path):
            die_env(f"--uki {uki_path} does not exist")
        uki_source = "explicit"
    elif split_uki:
        uki_path = split_uki
        uki_source = f"mkosi split artifact ({os.path.basename(split_uki)})"
    else:
        with open(image, "rb") as f:
            try:
                ukis = scan_esp_ukis(f, esp)
            except FatError as e:
                die_env(f"cannot read ESP of {image}: {e}")
        if not ukis:
            die_env("no UKI found on the ESP and no split artifact "
                    f"({stem}.efi) exists next to the image")
        uki_path = None  # read via ESP
        uki_source = f"ESP scan ({ukis[0]})"

    if uki_path:
        with open(uki_path, "rb") as f:
            uki = f.read()
    else:
        with open(image, "rb") as f:
            uki = FatFs(f, esp.offset).read_file(ukis[0])
    log(f"UKI:    {uki_source} ({len(uki)} bytes)")

    try:
        secs = ukify_sections(uki)
    except ValueError as e:
        die_env(f"cannot parse UKI PE: {e}")
    if ".linux" not in secs or ".initrd" not in secs:
        die_env("UKI is missing .linux/.initrd sections -- not a UKI?")
    cmdline = secs.get(".cmdline", b"").decode(errors="replace").strip()
    if not cmdline:
        die_env("UKI has no .cmdline section")
    uname = secs.get(".uname", b"").decode(errors="replace").strip()
    osrel = secs.get(".osrel", b"").decode(errors="replace")
    pretty = next((l.split("=", 1)[1].strip('"')
                   for l in osrel.splitlines() if l.startswith("PRETTY_NAME=")), "?")
    log(f"kernel: {uname or '?'} ({len(secs['.linux'])} bytes), "
        f"initrd {len(secs['.initrd'])} bytes, {pretty}")
    log(f"shipped cmdline: {cmdline}")

    report = Report()

    # ---- workdir / artifacts ---------------------------------------------
    workdir = os.path.abspath(opts.workdir)
    if os.path.isdir(workdir):
        shutil.rmtree(workdir)
    artifacts = os.path.join(workdir, "artifacts")
    logdir = os.path.join(workdir, "logs")
    os.makedirs(artifacts)
    os.makedirs(logdir)
    kernel_path = os.path.join(artifacts, "uki.kernel")
    initrd_path = os.path.join(artifacts, "uki.initrd")
    with open(kernel_path, "wb") as f:
        f.write(secs[".linux"])
    with open(initrd_path, "wb") as f:
        f.write(secs[".initrd"])
    # C4: the measurements systemd-stub would make, checked against
    # systemd-measure, and the UKI's signed policy for the guest (run_phrase).
    phrase_events: list[bytes] = []
    phrase_pcr11 = b""
    harness_extra: tuple[tuple[str, bytes], ...] = gate_tools(image)
    if "phrase" in tests:
        raw = pe_sections(uki)
        sb_pub = None
        with open(image, "rb") as f:
            try:
                cer = FatFs(f, esp.offset).read_file(ENROLL_CER.lstrip("/"))
                pem = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout",
                                      "-pubkey"], input=cer, capture_output=True,
                                     check=True).stdout
                sb_pub = subprocess.run(["openssl", "pkey", "-pubin", "-outform",
                                         "DER"], input=pem, capture_output=True,
                                        check=True).stdout
            except (FatError, OSError, subprocess.CalledProcessError):
                sb_pub = None
        eval_phrase_static(report, raw, sb_pub)
        if ".pcrsig" in raw and ".pcrpkey" in raw:
            phrase_events = pcr11_events(raw)
            phrase_pcr11 = check_pcr11_replay(raw, artifacts)
            harness_extra += (("pcrsig.json", raw[".pcrsig"].rstrip(b"\0")),
                             ("pcrpkey.pem", raw[".pcrpkey"].rstrip(b"\0")))
        del raw
    if "vault" in tests and not opts.mask_services:
        harness_extra += vault_extras(repo)
    # The -kernel boots get the harness shell from an appended archive.
    harness_initrd = os.path.join(artifacts, "uki-harness.initrd")
    write_harness_initrd(initrd_path, harness_initrd, harness_extra)
    uki_file = ""
    if "secureboot" in tests:
        uki_file = os.path.join(artifacts, "uki.efi")
        with open(uki_file, "wb") as f:
            f.write(uki)

    # The UKI and its sections (~0.5-1 GiB together) are no longer needed;
    # drop them before QEMU maps gigabytes of guest RAM, or the host OOM
    # killer may SIGKILL QEMU mid-boot on small/nested-VM hosts.
    del uki, secs
    gc.collect()

    # Cross-check extracted kernel/initrd against mkosi split artifacts.
    for suffix, extracted, label in ((".vmlinuz", kernel_path, "kernel"),
                                    (".initrd", initrd_path, "initrd")):
        split = next((p for p in (image + suffix, stem + suffix)
                      if os.path.exists(p)), "")
        if split:
            same = open(split, "rb").read() == open(extracted, "rb").read()
            if not same:
                report.info("preflight", f"split {label} differs from UKI",
                            "LAW-04.1",
                            f"{split} is stale relative to the UKI; the UKI "
                            f"copy was booted")

    # ---- firmware ---------------------------------------------------------
    ovmf_code = opts.ovmf_code or first_existing(OVMF_CODE_CANDIDATES, "OVMF_CODE")
    ovmf_vars = opts.ovmf_vars or first_existing(OVMF_VARS_CANDIDATES, "OVMF_VARS")
    if not os.path.exists(ovmf_code):
        die_env(f"OVMF code flash image not found: {ovmf_code}")
    if not os.path.exists(ovmf_vars):
        die_env(f"OVMF vars flash image not found: {ovmf_vars}")
    if "secboot" in os.path.basename(ovmf_code).lower():
        log("note: using a Secure-Boot OVMF build; the pyxisOS UKI is unsigned "
            "so it must boot with SB in setup mode")
    log(f"firmware: {ovmf_code}")

    accel = opts.accel
    if accel == "auto":
        accel = "kvm" if os.access("/dev/kvm", os.W_OK) else "tcg"
    cpu = "host" if accel == "kvm" else "max"
    boot_timeout = opts.boot_timeout or (240 if accel == "kvm" else 900)
    tamper_timeout = opts.tamper_timeout or (240 if accel == "kvm" else 900)

    append_args = APPEND_ARGS
    if opts.mask_services:
        for unit in STACK_UNITS:
            append_args += f" systemd.mask={unit}"
    if opts.extra_cmdline:
        append_args += f" {opts.extra_cmdline.strip()}"
    append = f"{cmdline} {append_args}"
    log(f"probe cmdline: {append}")

    base_spec = VMSpec(
        image=image, kernel=kernel_path, initrd=harness_initrd, append=append,
        ovmf_code=ovmf_code, ovmf_vars=ovmf_vars, workdir=workdir,
        accel=accel, cpu=cpu, memory_mb=opts.memory, smp=opts.smp,
        netdev_user=False, no_reboot=False,
    )

    runtime_tests = [t for t in ("swap", "scratch", "nft", "coredump", "stack",
                                 "panic", "toram", "phrase", "fs", "vault",
                                 "hotkey", "verity")
                     if t in tests]
    panic_test = "panic" in tests and not opts.mask_services
    expected_kv = EXPECTED_KV + (PANIC_KV if panic_test else ())
    usb_stick = ""
    probe_image = image
    if panic_test:
        usb_stick = os.path.join(artifacts, "usb-stick.img")
        make_usb_stick(usb_stick)
        probe_image = os.path.join(artifacts, "same-stick.raw")
        make_same_stick(image, probe_image)
    kv: dict[str, str] = {}
    # Which stick the probe boots from: the F9 boot-medium check expects
    # sysd to mark a boot-only stick, never one that also holds a vault.
    boot_stick = "combined" if probe_image != image else "boot-only"
    probe_screen = None
    ruleset = ""
    cdb = ""
    probe_reached = True
    detached = False
    phrased = False
    fs_ran = False
    crash_ran: bool | None = None
    fs_test = "fs" in tests and not opts.mask_services
    vault_test = "vault" in tests and not opts.mask_services
    hotkey_test = "hotkey" in tests and not opts.mask_services
    vault_record = None
    phrase_test = ("phrase" in tests and bool(phrase_events)
                   and not opts.mask_services)

    # ---- runtime probe boot (tests 1-4) -----------------------------------
    t_phase = time.monotonic()
    if runtime_tests:
        log("")
        log("probe boot (OVMF + shipped kernel/initrd/cmdline + debug shell):")
        # The SMBIOS credential must not be imported (C2).
        spec = VMSpec(**{**base_spec.__dict__,
                         "netdev_user": "nft" in tests,
                         "image": probe_image,
                         "tpm_state": (os.path.join(workdir, "tpm-probe")
                                       if phrase_test else ""),
                         "usb_stick": usb_stick, "qmp": True,
                         "boot_usb": True, "snapshot": False, "iommu": True,
                         "smbios": ("type=11,value=io.systemd.credential:"
                                    "pxv.gate.leak=1",)})
        vm = None
        try:
            try:
                vm = VM(spec, "probe", logdir, qemu_bin, "probe")
            except (TimeoutError, OSError) as e:
                die_env(f"QEMU did not start or serial socket missing: {e}; "
                        f"see logs/qemu-probe.log")
            if not wait_for_debug_shell(vm.console, boot_timeout):
                hint = ""
                if len(vm.console.raw()) < 200:
                    hint = (" -- serial log is nearly empty, so the kernel "
                            "console never came up on ttyS0; check that OVMF "
                            "booted the fw_cfg kernel instead of the on-disk "
                            "ESP, and see logs/qemu-probe.log")
                report.add("boot", "image reaches userspace (control boot)",
                           "LAW-07.3", False,
                           f"no debug shell within {boot_timeout}s; "
                           f"see logs/probe-serial.log (increase --boot-timeout "
                           f"for TCG){hint}")
                probe_reached = False
            else:
                log("  debug shell is up; running probe script")
                alldone = re.compile(rb"[\r\n]PXV_ALLDONE")
                attempt = 0
                while True:
                    vm.console.send_paced(probe_script(opts.egress_timeout,
                                                       opts.ui_debug,
                                                       panic_test))
                    try:
                        vm.console.expect(
                            alldone, timeout=opts.egress_timeout + 720)  # script may wait 600s for boot
                    except TimeoutError:
                        report.add("boot", "probe script completed",
                                   "LAW-07.3", False,
                                   "PXV_ALLDONE never appeared; "
                                   "see logs/probe-serial.log")
                        probe_reached = False
                        break
                    clean = vm.console.clean()
                    kv = parse_probe_output(clean)
                    kv["gate_boot_stick"] = boot_stick
                    ruleset = nft_ruleset_slice(clean)
                    cdb = marker_slice(clean, b"PXV_CDB_BEGIN", b"PXV_CDB_END")
                    missing = [k for k in expected_kv if k not in kv]
                    if not missing:
                        log(f"  probe done: {len(kv)} measurements collected")
                        # Panic lock (test 7) has just restarted the UI; its
                        # boot_status call to sysd may still be in flight
                        # (5 s connect + 5 s reply limit, then it fails
                        # closed and shows the notice). Give it 15 s.
                        settle = time.monotonic() + 15
                        while True:
                            scr = vm.screendump(
                                os.path.join(logdir, "screen-probe.ppm"))
                            if (scr is None or scr.shows_notice()
                                    or time.monotonic() > settle):
                                break
                            time.sleep(1)
                        probe_screen = scr
                        report.info("boot", "UI reference screendump", "C2",
                                    f"{scr} (looks like the UI: "
                                    f"{scr.looks_like_ui()})" if scr else
                                    "no screendump")
                        if hotkey_test:
                            run_hotkey(vm, kv)
                        if phrase_test:
                            phrased = run_phrase(vm, kv, phrase_events, artifacts)
                        if fs_test:
                            fs_ran = run_fs(vm, kv, artifacts)
                        if vault_test:
                            vault_record = run_vault(
                                vm, kv, artifacts,
                                FS_EXT4_UUID if fs_ran else "", boot_timeout)
                        if fs_ran:
                            crash_ran = run_sysd_crash(vm, kv)
                        if "toram" in tests:
                            detached = run_detach(vm, kv)
                        if "verity" in tests:
                            run_verity(vm, kv)  # last: it panics the VM
                        break
                    attempt += 1
                    if attempt > 1:
                        report.add("boot", "probe measurements complete",
                                   "LAW-07.3", False,
                                   f"missing after retry: {missing}; "
                                   f"see logs/probe-serial.log")
                        probe_reached = False
                        break
                    log(f"  probe incomplete (missing {missing}); re-running once")
        finally:
            if vm is not None:
                try:
                    with open(os.path.join(logdir, "probe-serial.log"), "wb") as f:
                        f.write(vm.console.raw())
                except Exception:
                    pass
                vm.stop()

        if probe_reached and kv:
            log("runtime assertions:")
            report.add("boot", "image reaches userspace (control boot)",
                       "LAW-07.3", True, "debug shell answered on ttyS0")
            eval_runtime_tests(report, kv, ruleset, cdb,
                               kv.get("cmdline", "").replace("|", " "),
                               nic="nft" in tests)
            if "secureboot" in tests:
                eval_c2_probe(report, kv, probe_screen)
            if "stack" in tests:
                if opts.mask_services:
                    report.info("stack", "kiosk stack checks skipped",
                                "LAW-01", "--mask-services masks both units")
                else:
                    eval_stack_tests(report, kv, opts.allow_missing_ui)
            if panic_test:
                eval_usb_tests(report, kv)
                eval_same_stick_tests(report, kv)
                eval_panic_tests(report, kv)
            if hotkey_test:
                eval_hotkey_tests(report, kv)
            if "verity" in tests:
                eval_verity_tests(report, kv)
            if phrase_test:
                if not phrased:
                    report.add("phrase", "phrase steps completed (harness check)",
                               "LAW-04.6", False,
                               "see logs/probe-serial.log for PXV_PHRASE*")
                eval_phrase_tests(report, kv, phrase_pcr11)
            elif "phrase" in tests and not phrase_events:
                report.add("phrase", "phrase tests need a signed UKI", "LAW-00.5",
                           False, "no .pcrsig/.pcrpkey in the UKI")
            if fs_test:
                eval_fs_tests(report, kv, fs_ran)
                if crash_ran is not None:
                    eval_sysd_crash(report, kv, crash_ran)
            if vault_test:
                eval_vault_tests(report, kv, vault_record)
            if "toram" in tests:
                eval_toram_tests(report, kv, detached)
            elif "panic" in tests:
                report.info("panic", "panic-lock checks skipped",
                            "LAW-05.3", "--mask-services masks both units")
        elif probe_reached:
            report.add("boot", "probe script completed", "LAW-07.3", False,
                       "no measurements returned")
    else:
        log("runtime probe boot skipped (--tests selection excludes it)")

    if runtime_tests:
        t_phase = phase_done("probe boot", t_phase)

    # ---- tamper boot (test 5) ---------------------------------------------
    if "tamper" in tests:
        log("")
        log(f"tamper test: flipping 1 byte at root-{root_kind} offset "
            f"{TAMPER_OFFSET} in a copy of the image")
        tampered = os.path.join(artifacts, "tampered.qcow2")
        off, old, new = tamper_overlay(image, tampered, root_part)
        log(f"  byte at 0x{off:x}: {old:02x} -> {new:02x} "
            f"(verity data block 0, read at first mount)")
        if "roothash=" not in cmdline:
            report.add("tamper", "UKI cmdline carries roothash=", "LAW-04.2",
                       False, f"cmdline has no roothash=; verity cannot be "
                              f"enforced: {cmdline}")
        else:
            report.add("tamper", "UKI cmdline carries roothash=", "LAW-04.2",
                       True, "dm-verity root hash embedded in the UKI")
            spec = VMSpec(**{**base_spec.__dict__, "image": tampered,
                             "image_format": "qcow2", "no_reboot": True})
            run_tamper_boot(report, spec, qemu_bin, logdir, tamper_timeout)
    else:
        log("tamper test skipped (--tests selection excludes it)")

    if "tamper" in tests:
        t_phase = phase_done("tamper boot", t_phase)

    # ---- below 4 GB (test 10) ----------------------------------------------
    if "lowmem" in tests:
        log("")
        log(f"low-memory boot ({LOWMEM_MIB} MiB): pyxisOS must refuse to start")
        spec = VMSpec(**{**base_spec.__dict__, "memory_mb": LOWMEM_MIB,
                         "snapshot": True})
        run_lowmem_boot(report, spec, qemu_bin, logdir, boot_timeout)
        t_phase = phase_done("low-memory boot", t_phase)

    # ---- Secure Boot chain (test 8) --------------------------------------
    if "secureboot" in tests:
        log("")
        log("Secure Boot chain (C2):")
        check_initrd_masks(report, initrd_path)
        ovmf_secboot = opts.ovmf_secboot_code or next(
            (p for p in OVMF_SECBOOT_CODE_CANDIDATES if os.path.exists(p)), "")
        vfv = opts.virt_fw_vars or shutil.which("virt-fw-vars") or os.path.join(
            repo, "build", "cache", "virt-firmware", "bin", "virt-fw-vars")
        run_secureboot_tests(report, base_spec, qemu_bin, logdir, artifacts,
                             image, esp, uki_file, boot_timeout, vfv,
                             ovmf_secboot)
    else:
        log("Secure Boot tests skipped (--tests selection excludes them)")

    if "secureboot" in tests:
        t_phase = phase_done("Secure Boot boots", t_phase)

    # ---- cleanup ----------------------------------------------------------
    if not opts.keep:
        shutil.rmtree(artifacts, ignore_errors=True)
    log("")
    log(f"serial transcripts kept in: {logdir}")
    log("timing: " + ", ".join(f"{n} {t:.0f}s" for n, t in phase_times) +
        f"; total {time.monotonic() - started:.0f}s")
    return report.summary()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
