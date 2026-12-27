#!/usr/bin/env python3
"""Check what an Android build of Pyxis is allowed to do.

    scripts/check-android-app.py phone <merged AndroidManifest.xml | .apk>
    scripts/check-android-app.py tv    <merged AndroidManifest.xml | .apk>

The phone app must stay offline; only the TV app may use the network. The
manifests in the source tree can't prove that: a plugin adds its permissions
when Gradle merges them. So this reads the result, and refuses any permission
that is not listed here. For an APK it also checks for which processors it has
libraries, and looks for network code in ours. That needs aapt2 (from
$BUILD_TOOLS, $ANDROID_HOME or PATH).
"""

import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ANDROID = "{http://schemas.android.com/apk/res/android}"
FILES = {
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
}
APPS = {
    "phone": {
        "package": "dev.pyxis.app",
        "allowed": FILES | {"android.permission.USE_BIOMETRIC"},
        "network": False,
        "abis": {"arm64-v8a"},
    },
    "tv": {
        "package": "dev.pyxis.tv",
        "allowed": FILES | {"android.permission.INTERNET"},
        "network": True,
        "abis": {"arm64-v8a", "armeabi-v7a"},
    },
}
# Crate names that a library with the remote-direct feature has in its panic
# messages, also after stripping.
NETWORK_CRATES = (b"russh", b"reqwest", b"rustls")


def aapt2() -> str:
    dirs = []
    if tools := os.environ.get("BUILD_TOOLS"):
        dirs.append(Path(tools))
    if sdk := os.environ.get("ANDROID_HOME"):
        versions = Path(sdk, "build-tools").glob("*")
        key = lambda p: [int(n) for n in re.findall(r"\d+", p.name)]
        dirs += sorted(versions, key=key, reverse=True)
    for d in dirs:
        if (d / "aapt2").is_file():
            return str(d / "aapt2")
    if found := shutil.which("aapt2"):
        return found
    sys.exit("aapt2 not found: set BUILD_TOOLS or ANDROID_HOME.")


def read_manifest(path: Path) -> tuple[str, set[str]]:
    root = ET.parse(path).getroot()
    names = {
        el.get(ANDROID + "name", "")
        for tag in ("uses-permission", "uses-permission-sdk-23")
        for el in root.iter(tag)
    }
    return root.get("package", ""), names


def read_apk(path: Path) -> tuple[str, set[str]]:
    out = subprocess.run(
        [aapt2(), "dump", "permissions", str(path)],
        check=True, capture_output=True, text=True,
    ).stdout
    package = re.search(r"^package: (\S+)", out, re.M)
    names = set(re.findall(r"^uses-permission(?:-sdk-23)?: name='([^']+)'", out, re.M))
    return package.group(1) if package else "", names


def check_libraries(path: Path, app: dict) -> list[str]:
    problems = []
    with zipfile.ZipFile(path) as apk:
        names = [name for name in apk.namelist() if re.fullmatch(r"lib/[^/]+/.+", name)]
        ours = [name for name in names if name.endswith("/libpyxis_ffi.so")]
        libs = {name.split("/")[1]: apk.read(name) for name in ours}
    # Android installs the app where it finds any library for the device.
    everything = {name.split("/")[1] for name in names}
    for what, abis in (("libpyxis_ffi.so", set(libs)), ("a library", everything)):
        if abis != app["abis"]:
            problems.append(f"{what} is there for {sorted(abis)}, expected {sorted(app['abis'])}")
    for abi, data in sorted(libs.items()):
        found = [c.decode() for c in NETWORK_CRATES if c in data]
        if found and not app["network"]:
            problems.append(f"the {abi} library has network code: {', '.join(found)}")
        # Without this, a search that finds nothing any more would pass.
        if app["network"] and len(found) != len(NETWORK_CRATES):
            problems.append(f"the {abi} library lacks network code, found only {found}")
    return problems


def main() -> None:
    if len(sys.argv) != 3 or sys.argv[1] not in APPS:
        sys.exit(__doc__)
    app, path = APPS[sys.argv[1]], Path(sys.argv[2])
    is_apk = path.suffix == ".apk"
    package, names = read_apk(path) if is_apk else read_manifest(path)

    problems = []
    if package != app["package"]:
        problems.append(f"the app is {package!r}, expected {app['package']!r}")
    # AndroidX gives each app a permission of its own that only it can hold.
    own = {f"{package}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"}
    if extra := names - app["allowed"] - own:
        problems.append(f"permissions that are not on the list: {', '.join(sorted(extra))}")
    if app["network"] and "android.permission.INTERNET" not in names:
        problems.append("the INTERNET permission is missing")
    if is_apk:
        problems += check_libraries(path, app)

    if problems:
        for p in problems:
            print(f"{path}: {p}", file=sys.stderr)
        sys.exit(1)
    print(f"{path.name}: {package}, {len(names)} permissions, all on the list.")


if __name__ == "__main__":
    main()
