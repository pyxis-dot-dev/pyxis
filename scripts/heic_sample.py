#!/usr/bin/env python3
"""Make a HEIC picture like those of an iPhone, for tests.

    scripts/heic_sample.py <file.heic>

A colourful 1000 x 900 test picture, cut into 2 x 2 HEVC tiles of 512 x 512,
which a `grid` item puts together again. FFmpeg can encode the tiles, but not
write such a file. Needs ffmpeg with libx265.
"""

import struct
import subprocess
import sys
from pathlib import Path

TILE, WIDTH, HEIGHT = 512, 1000, 900
COLUMNS, ROWS = 2, 2


def box(kind: bytes, *inner: bytes) -> bytes:
    data = b"".join(inner)
    return struct.pack(">I", len(data) + 8) + kind + data


def full_box(kind: bytes, version: int, flags: int, *inner: bytes) -> bytes:
    return box(kind, struct.pack(">I", version << 24 | flags), *inner)


def tile(column: int, row: int) -> list[bytes]:
    """The NAL units of one tile, as one HEVC key frame."""
    size = f"{TILE * COLUMNS}x{TILE * ROWS}"
    done = subprocess.run(
        ["ffmpeg", "-loglevel", "error", "-f", "lavfi", "-i", f"testsrc2=size={size}",
         "-vf", f"crop={TILE}:{TILE}:{TILE * column}:{TILE * row}", "-frames:v", "1",
         "-pix_fmt", "yuv420p", "-c:v", "libx265", "-profile:v", "main",
         "-x265-params", "log-level=error:info=0:repeat-headers=1",
         "-f", "hevc", "-"],
        capture_output=True, check=True, timeout=60)
    units = done.stdout.replace(b"\0\0\0\1", b"\0\0\1").split(b"\0\0\1")
    return [unit for unit in units if unit]


def kind(unit: bytes) -> int:
    return unit[0] >> 1 & 0x3F


def decoder_config(sets: list[bytes]) -> bytes:
    """`hvcC`: the parameter sets, and what a reader wants to know first."""
    sps = next(unit for unit in sets if kind(unit) == 33)
    # Without the bytes that keep a start code from appearing in it.
    profile = sps.replace(b"\0\0\3", b"\0\0")[3:15]
    head = b"\1" + profile + struct.pack(">HBBBBHB", 0xF000, 0xFC, 0xFD, 0xF8, 0xF8, 0, 0x0F)
    arrays = b"".join(
        struct.pack(">BHH", 0x80 | kind(unit), 1, len(unit)) + unit for unit in sets)
    return box(b"hvcC", head, bytes([len(sets)]), arrays)


def heic() -> bytes:
    tiles = [tile(column, row) for row in range(ROWS) for column in range(COLUMNS)]
    sets = [unit for unit in tiles[0] if kind(unit) in (32, 33, 34)]
    pictures = [
        b"".join(struct.pack(">I", len(unit)) + unit for unit in units if kind(unit) < 32)
        for units in tiles
    ]
    grid = struct.pack(">BBBBHH", 0, 0, ROWS - 1, COLUMNS - 1, WIDTH, HEIGHT)
    # Item 1 is the picture, the others are its tiles.
    items = [(1, b"grid", grid)] + [
        (i, b"hvc1", data) for i, data in enumerate(pictures, 2)]
    infos = b"".join(
        full_box(b"infe", 2, 0 if name == b"grid" else 1, struct.pack(">HH", i, 0), name, b"\0")
        for i, name, _ in items)
    made_of = box(b"dimg", struct.pack(">HH", 1, len(pictures)),
                  *(struct.pack(">H", i) for i, _, _ in items[1:]))
    # 1: how to decode a tile. 2: its size. 3: that of the picture.
    properties = box(
        b"ipco", decoder_config(sets),
        full_box(b"ispe", 0, 0, struct.pack(">II", TILE, TILE)),
        full_box(b"ispe", 0, 0, struct.pack(">II", WIDTH, HEIGHT)))
    of_items = struct.pack(">I", len(items)) + b"".join(
        struct.pack(">HB", i, 1) + b"\3" if name == b"grid"
        else struct.pack(">HB", i, 2) + b"\x81\2"
        for i, name, _ in items)

    def build(start: int) -> bytes:
        places, at = b"", start
        for i, _, data in items:
            places += struct.pack(">HHHII", i, 0, 1, at, len(data))
            at += len(data)
        meta = full_box(
            b"meta", 0, 0,
            full_box(b"hdlr", 0, 0, b"\0\0\0\0pict", bytes(13)),
            full_box(b"pitm", 0, 0, struct.pack(">H", 1)),
            full_box(b"iloc", 0, 0, b"\x44\0", struct.pack(">H", len(items)), places),
            full_box(b"iinf", 0, 0, struct.pack(">H", len(items)), infos),
            full_box(b"iref", 0, 0, made_of),
            box(b"iprp", properties, full_box(b"ipma", 0, 0, of_items)))
        return box(b"ftyp", b"heic\0\0\0\0mif1heic") + meta

    start = len(build(0)) + 8
    return build(start) + box(b"mdat", *(data for _, _, data in items))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    Path(sys.argv[1]).write_bytes(heic())
