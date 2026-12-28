"""Shared constants, logging, report types, and probe-output parsers."""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field


SCRIPTS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(SCRIPTS_DIR)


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


KV_RE = re.compile(rb"PXV_KV ([A-Za-z0-9_:]+)=(.*)")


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
