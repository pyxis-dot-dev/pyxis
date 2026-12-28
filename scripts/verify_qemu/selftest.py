"""Synthetic GPT, FAT, PE, and rtnetlink parser self-tests (--self-test)."""

from __future__ import annotations

import os
import struct
import subprocess
import sys

from .common import (
    EROFS_MAGIC,
    EROFS_MAGIC_OFFSET,
    ESP_TYPE_GUID,
    TAMPER_OFFSET,
    TAMPER_XOR,
    log,
)
from .image import (
    FatFs,
    Partition,
    detect_root_image,
    parse_gpt,
    scan_esp_ukis,
    ukify_sections,
)
from .probe_scripts import NETCFG_PY, probe_script
from .boot import tamper_overlay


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
