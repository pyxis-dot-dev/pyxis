"""GPT, FAT16/FAT32, PE/UKI, CPIO, and Zstd image inspection helpers."""

from __future__ import annotations

import os
import struct
import subprocess
import threading
from dataclasses import dataclass

from .common import (
    EROFS_MAGIC,
    EROFS_MAGIC_OFFSET,
    SECTOR,
    SQUASHFS_MAGIC_BE,
    SQUASHFS_MAGIC_LE,
    die_env,
)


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
