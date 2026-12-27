#!/usr/bin/env python3
"""Check that only the Android TV app contains network code (Vault Law 19).

    scripts/check-network-code.py

The network clients are behind the Cargo feature `remote-direct`, which only
the Android TV app turns on. This fails if

- a crate that talks to a network is in the dependency tree of any program
  without that feature, on any platform, or
- Rust source opens an IP socket anywhere but in the TV clients and in the
  loopback server that hands video to ffmpeg on the desktop.

It also fails if the TV build has none of those crates: then the list below is
out of date, and the first check would pass without looking for anything.

What it can't see: a C library that opens a socket itself. libmpv is kept from
it by its options and by a check of each file (docs/THREAT_MODEL.md), and the
phone app by its missing INTERNET permission (scripts/check-android-app.py).
"""

import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TV_FEATURES = "remote-direct,android-tv"

# In the TV app, and nowhere else.
TV_CRATES = {"hyper", "reqwest", "russh", "russh-sftp", "rustls"}
# In no app. Listed so that another way to get a network client is noticed too.
OTHER_CRATES = {
    "async-ssh2", "attohttpc", "aws-config", "aws-sdk-s3", "curl", "curl-sys",
    "h3", "isahc", "libssh2-sys", "minreq", "native-tls", "openssl",
    "openssl-sys", "opendal", "quinn", "rust-s3", "schannel", "ssh2", "surf",
    "tonic", "tungstenite", "ureq",
}

SOCKET = re.compile(
    r"\b(?:std|core|tokio|mio)::net\b|\bsocket2::"
    r"|\b(?:Tcp(?:Stream|Listener|Socket)|UdpSocket)\b"
)
MAY_OPEN_SOCKETS = (
    "crates/pyxis-service/src/loopback.rs",
    "crates/pyxis-service/src/remote/direct/",
)


def crates(*args: str) -> set[str]:
    out = subprocess.run(
        ["cargo", "tree", "--locked", "--target", "all", "--edges", "normal,build",
         "--prefix", "none", "--format", "{p}", *args],
        cwd=REPO, check=True, stdout=subprocess.PIPE, text=True,
    ).stdout
    return {line.split()[0] for line in out.splitlines() if line.strip()}


def sources() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "*.rs"],
        cwd=REPO, check=True, stdout=subprocess.PIPE, text=True,
    ).stdout
    return out.splitlines()


def main() -> None:
    problems = []

    if found := crates("--workspace") & (TV_CRATES | OTHER_CRATES):
        problems.append(
            f"network crates without the TV features: {', '.join(sorted(found))}. "
            "`cargo tree -i <crate>` shows what needs them."
        )
    tv = crates("--package", "pyxis-ffi", "--features", TV_FEATURES)
    if missing := TV_CRATES - tv:
        problems.append(
            f"the TV build no longer has {', '.join(sorted(missing))}: "
            "update TV_CRATES in this script."
        )
    if found := tv & OTHER_CRATES:
        problems.append(f"unexpected network crates in the TV build: {', '.join(sorted(found))}")

    files = sources()
    for name in files:
        if name.startswith(MAY_OPEN_SOCKETS):
            continue
        for number, line in enumerate((REPO / name).read_text().splitlines(), 1):
            if SOCKET.search(line.split("//")[0]):
                problems.append(f"{name}:{number}: opens an IP socket: {line.strip()}")
    for allowed in MAY_OPEN_SOCKETS:
        if not any(name.startswith(allowed) for name in files):
            problems.append(f"{allowed} is gone: update MAY_OPEN_SOCKETS in this script.")

    if problems:
        for problem in problems:
            print(f"check-network-code: {problem}", file=sys.stderr)
        sys.exit(1)
    print("Only the Android TV app contains network code.")


if __name__ == "__main__":
    main()
