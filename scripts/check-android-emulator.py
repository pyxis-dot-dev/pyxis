#!/usr/bin/env python3
"""Install the Pyxis phone app on an Android emulator and use it once.

    scripts/check-android-emulator.py <debug .apk> [--serial emulator-5554]
                                      [--logs emulator-logs]
    scripts/check-android-emulator.py --self-test

Creates a vault, locks it, tries a wrong password, unlocks it, stops the app
and unlocks it again. Also checks that a screenshot of the open vault is blank
(FLAG_SECURE), and that the log has no crash, no ANR and neither password.

It needs a fresh emulator: it changes system settings, and stops if Pyxis is
already there. It never talks to a real device. The app is found and used
through its accessibility tree, as `uiautomator` prints it. How to build the
APK: docs/ANDROID.md.
"""

import argparse
import os
import re
import secrets
import struct
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

APP = "dev.pyxis.app"
VAULT = "EmulatorTest"
# Fake, and not found anywhere else in the log by chance.
PASSWORD = "fake-emulator-password-7391"
WRONG_PASSWORD = "wrong-emulator-password-2846"
# Its row in the list. A folder follows in a second line, unless the vault is
# in the app's own storage.
VAULT_ROW = rf"{VAULT}(\n.*)?"

# Argon2 and a debug build are slow on a shared runner.
SLOW = 180
REMOTE_TREE = "/data/local/tmp/pyxis-tree.xml"
REMOTE_SHOT = "/data/local/tmp/pyxis-shot.raw"

# A crash in Java or Kotlin, in native code, an ANR, or an error in Dart.
CRASH = re.compile(
    r"am_(?:crash|anr)\b.*\b{0}\b|ANR in {0}\b|Process: {0}\b|>>> {0} <<<"
    r"|Unhandled Exception:|EXCEPTION CAUGHT BY".format(re.escape(APP))
)


class Failure(Exception):
    pass


@dataclass
class Node:
    text: str
    kind: str
    tappable: bool
    password: bool
    bounds: tuple[int, int, int, int]

    def point(self) -> tuple[int, int]:
        """Where to tap: above the middle, because the app draws behind the
        navigation bar, which can cover the lower half of the last button."""
        left, top, right, bottom = self.bounds
        return (left + right) // 2, top + (bottom - top) // 3


def parse_tree(xml: str) -> list[Node]:
    """The app's nodes on the screen. Flutter puts a label or tooltip into
    content-desc, and what is in a text field or selectable text into text."""
    nodes = []
    for el in ET.fromstring(xml).iter("node"):
        if el.get("package") != APP:
            continue
        bounds = [int(n) for n in re.findall(r"-?\d+", el.get("bounds", ""))]
        if len(bounds) != 4:
            continue
        nodes.append(Node(
            text=el.get("text") or el.get("content-desc") or "",
            kind=el.get("class", ""),
            tappable=el.get("clickable") == "true" and el.get("enabled") == "true",
            password=el.get("password") == "true",
            bounds=(bounds[0], bounds[1], bounds[2], bounds[3]),
        ))
    return nodes


def find(nodes: list[Node], pattern: str, tappable: bool = False) -> Node | None:
    for node in nodes:
        if re.fullmatch(pattern, node.text, re.S) and (node.tappable or not tappable):
            return node
    return None


def text_fields(nodes: list[Node]) -> list[Node]:
    return [n for n in nodes if n.kind == "android.widget.EditText"]


def is_blank(shot: bytes) -> bool:
    """Whether the middle half of a raw `screencap` has only one color. The
    rest has the system's bars, which a screenshot always shows."""
    if len(shot) < 12:
        raise Failure("screencap wrote nothing")
    width, height, fmt = struct.unpack_from("<III", shot)
    header = len(shot) - width * height * 4
    if fmt not in (1, 2) or header not in (12, 16):
        raise Failure(f"unknown screencap format: {width}x{height}, format {fmt}, "
                      f"{len(shot)} bytes")
    row = width * 4
    middle = shot[header + row * (height // 4):header + row * (height * 3 // 4)]
    return middle == middle[:4] * (len(middle) // 4)


def log_problems(log: str) -> list[str]:
    problems = []
    for line in log.splitlines():
        if PASSWORD in line or WRONG_PASSWORD in line:
            problems.append(f"a password is in the log: {line}")
        elif CRASH.search(line):
            problems.append(f"the app crashed or hung: {line}")
    return problems


class Emulator:
    def __init__(self, serial: str, logs: Path):
        # A real phone could have real vaults.
        if not re.fullmatch(r"emulator-\d+", serial):
            raise Failure(f"{serial!r} is not an emulator")
        self.serial, self.logs = serial, logs
        self.tree = ""

    def adb(self, *args: str, timeout: int = 60, check: bool = True) -> bytes:
        cmd = ["adb", "-s", self.serial, *args]
        try:
            done = subprocess.run(cmd, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise Failure(f"no answer in {timeout} s: {' '.join(cmd)}") from None
        if check and done.returncode != 0:
            out = (done.stdout + done.stderr).decode(errors="replace").strip()
            raise Failure(f"{' '.join(cmd)}: exit code {done.returncode}\n{out}")
        return done.stdout

    def shell(self, *args: str, timeout: int = 60, check: bool = True) -> str:
        out = self.adb("shell", *args, timeout=timeout, check=check)
        return out.decode(errors="replace").strip()

    def wait_for_boot(self) -> None:
        end = time.monotonic() + 600
        while self.shell("getprop", "sys.boot_completed", check=False) != "1":
            if time.monotonic() > end:
                raise Failure("the emulator did not start in 10 minutes")
            time.sleep(3)

    def nodes(self) -> list[Node]:
        """What the app shows now. Empty if the screen did not come to rest,
        or if Flutter has not made its tree yet: it starts to when uiautomator
        connects, so the first try often has only the empty window."""
        self.shell("rm", "-f", REMOTE_TREE)
        self.shell("uiautomator", "dump", REMOTE_TREE, check=False)
        xml = self.adb("exec-out", "cat", REMOTE_TREE, check=False).decode(errors="replace")
        try:
            nodes = parse_tree(xml)
        except ET.ParseError:
            return []
        self.tree = xml
        return nodes

    def wait_for(self, pattern: str, seconds: int = 60, tappable: bool = False,
                 without: str | None = None) -> Node:
        """`without` must not be on the same screen. A look of its own would
        prove nothing: that one can come back empty."""
        end = time.monotonic() + seconds
        while True:
            nodes = self.nodes()
            if node := find(nodes, pattern, tappable):
                if without and find(nodes, without):
                    raise Failure(f"{without!r} is there together with {pattern!r}")
                return node
            if time.monotonic() > end:
                shown = [n.text for n in nodes if n.text]
                raise Failure(f"{pattern!r} did not appear in {seconds} s. On the screen: {shown}")

    def tap(self, node: Node) -> None:
        x, y = node.point()
        self.shell("input", "tap", str(x), str(y))

    def tap_button(self, pattern: str, seconds: int = 60) -> None:
        self.tap(self.wait_for(pattern, seconds, tappable=True))

    def find_at_the_end(self, pattern: str) -> Node:
        """Scrolls down until nothing moves any more, so that the last button
        is there with its whole height."""
        last = None
        for _ in range(12):
            nodes = self.nodes()
            node = find(nodes, pattern, tappable=True)
            if node and last and node.bounds == last.bounds:
                return node
            last = node
            if nodes:
                width = max(n.bounds[2] for n in nodes)
                height = max(n.bounds[3] for n in nodes)
                self.shell("input", "swipe", str(width // 2), str(height * 2 // 3),
                           str(width // 2), str(height // 3), "400")
        raise Failure(f"{pattern!r} is not at the end of this page")

    def type_into(self, index: int, text: str) -> None:
        """Types into the text field with this index. A busy emulator can lose
        a key, so this looks at what arrived and tries again. A password field
        shows one dot for each character."""
        for _ in range(3):
            fields = text_fields(self.nodes())
            if len(fields) <= index:
                continue
            field = fields[index]
            self.tap(field)
            # Until it has the focus, keys go to the field that had it before.
            time.sleep(1)
            if field.text:
                self.shell("input", "keyevent", "KEYCODE_MOVE_END",
                           *["KEYCODE_DEL"] * len(field.text))
            self.shell("input", "text", text)
            fields = text_fields(self.nodes())
            if len(fields) > index:
                shown = fields[index].text
                if len(shown) == len(text) and (fields[index].password or shown == text):
                    return
        raise Failure(f"could not type into text field {index}")

    def screenshot_is_blank(self) -> bool:
        self.shell("screencap", REMOTE_SHOT)
        return is_blank(self.adb("exec-out", "cat", REMOTE_SHOT))

    def start_app(self) -> str:
        self.shell("am", "start", "-W", "-n", f"{APP}/.MainActivity", timeout=SLOW)
        self.wait_for("New vault", SLOW, tappable=True, without="Lock vault")
        return self.shell("pidof", APP)

    def check_same_process(self, pid: str) -> None:
        now = self.shell("pidof", APP, check=False)
        if now != pid:
            raise Failure(f"the app started again by itself: process {pid}, then {now or 'none'}")


def unlock(emu: Emulator, password: str) -> None:
    emu.type_into(0, password)
    emu.tap_button("Unlock")


def use_app(emu: Emulator, apk: Path) -> None:
    def step(text: str) -> None:
        print(f"==> {text}", flush=True)

    step("Prepare the emulator")
    emu.wait_for_boot()
    if emu.shell("pm", "path", APP, check=False):
        raise Failure(f"{APP} is already installed; this needs a fresh emulator")
    for namespace, key, value in (
        ("global", "window_animation_scale", "0"),
        ("global", "transition_animation_scale", "0"),
        ("global", "animator_duration_scale", "0"),
        # Another app that hangs must not cover ours. The log still has it.
        ("global", "hide_error_dialogs", "1"),
    ):
        emu.shell("settings", "put", namespace, key, value)
    # A screen that turns off locks the vault.
    emu.shell("svc", "power", "stayon", "true")
    emu.shell("wm", "dismiss-keyguard")

    step("Check that a screenshot of another app is not blank")
    emu.shell("am", "start", "-W", "-a", "android.settings.SETTINGS", timeout=SLOW)
    end = time.monotonic() + 60
    while emu.screenshot_is_blank():
        if time.monotonic() > end:
            raise Failure("screenshots are always blank here, so they prove nothing")
        time.sleep(2)

    step("Install and start Pyxis")
    emu.adb("install", str(apk), timeout=600)
    pid = emu.start_app()

    step("Create a vault")
    emu.tap_button("New vault")
    emu.wait_for("Continue", tappable=True)
    emu.type_into(0, VAULT)
    # Needs no storage permission, unlike the default place.
    emu.tap_button(r"Where to keep it.*")
    emu.tap_button(r"Inside Pyxis \(app storage\)")
    emu.wait_for(r"Where to keep it.*Inside Pyxis.*")
    emu.tap_button("Continue")
    emu.wait_for("Create new vault")
    emu.type_into(0, PASSWORD)
    emu.type_into(1, PASSWORD)
    emu.tap(emu.find_at_the_end("Create vault"))
    emu.wait_for("Lock vault", SLOW, tappable=True)

    step("Check that a screenshot of the open vault is blank")
    if not emu.screenshot_is_blank():
        raise Failure("a screenshot shows the app: FLAG_SECURE does not work")
    emu.wait_for("Lock vault", tappable=True)

    step("Lock it")
    emu.tap_button("Lock vault")
    emu.wait_for("New vault", tappable=True, without="Lock vault")

    step("Try a wrong password")
    emu.tap_button(VAULT_ROW)
    emu.wait_for("Unlock vault")
    unlock(emu, WRONG_PASSWORD)
    emu.wait_for("Wrong password.*", SLOW, without="Lock vault")

    step("Unlock it with the right one")
    unlock(emu, PASSWORD)
    emu.wait_for("Lock vault", SLOW, tappable=True)
    emu.check_same_process(pid)

    step("Stop the app, start it again and unlock")
    emu.shell("am", "force-stop", APP)
    if emu.shell("pidof", APP, check=False):
        raise Failure("the app still runs after a force-stop")
    pid = emu.start_app()
    emu.tap_button(VAULT_ROW)
    emu.wait_for("Unlock vault")
    unlock(emu, PASSWORD)
    emu.wait_for("Lock vault", SLOW, tappable=True)
    emu.check_same_process(pid)


def check_log(emu: Emulator, path: Path) -> None:
    print("==> Check the log", flush=True)
    # The log arrives late. Once this line is there, so is all before it.
    marker = f"pyxis-check-{secrets.token_hex(8)}"
    emu.shell("log", "-t", "pyxis-check", marker)
    end = time.monotonic() + 60
    while marker not in (log := path.read_text(errors="replace")):
        if time.monotonic() > end:
            raise Failure("the log stopped early, so it proves nothing")
        time.sleep(1)
    if len(re.findall(rf"am_proc_start\b.*\b{re.escape(APP)}\b", log)) < 2:
        raise Failure("the log does not have both starts of the app, so it proves nothing")
    if problems := log_problems(log):
        raise Failure("\n".join(problems[:20]))


def run(apk: Path, serial: str, logs: Path) -> None:
    emu = Emulator(serial, logs)
    if not apk.is_file():
        raise Failure(f"{apk} is not there")
    logs.mkdir(parents=True, exist_ok=True)
    emu.adb("wait-for-device", timeout=600)
    emu.wait_for_boot()
    emu.adb("logcat", "-G", "16M")
    path = logs / "logcat.txt"
    with path.open("wb") as out:
        logcat = subprocess.Popen(
            ["adb", "-s", serial, "logcat", "-b", "main,system,crash,events",
             "-v", "threadtime"],
            stdout=out, stderr=subprocess.STDOUT,
        )
        try:
            use_app(emu, apk)
            check_log(emu, path)
        except Failure as e:
            (logs / "last-screen.xml").write_text(emu.tree)
            # A crash explains why something did not appear.
            crash = log_problems(path.read_text(errors="replace"))[:20]
            raise Failure("\n".join(dict.fromkeys([*str(e).splitlines(), *crash]))) from None
        finally:
            logcat.kill()
            logcat.wait()


def self_test() -> None:
    """The checks have to be able to fail."""
    def node(text="", desc="", kind="View", tap="true", package=APP, password="false"):
        return (f'<node text="{text}" content-desc="{desc}" class="android.widget.{kind}" '
                f'package="{package}" clickable="{tap}" enabled="true" '
                f'password="{password}" bounds="[0,100][200,400]" />')

    nodes = parse_tree("<hierarchy>" + "".join([
        node(desc="Unlock vault", tap="false"),
        node(desc="Unlock", kind="Button"),
        node(desc="EmulatorTest&#10;Inside Pyxis", kind="Button"),
        node(text="••••", kind="EditText", password="true"),
        node(text="Wrong password, or damaged.", tap="false"),
        node(desc="Lock vault", package="com.example.other"),
    ]) + "</hierarchy>")
    assert find(nodes, "Unlock", tappable=True).point() == (100, 200)
    assert find(nodes, "Unlock vault") and not find(nodes, "Unlock vault", tappable=True)
    assert find(nodes, VAULT_ROW, tappable=True)
    assert re.fullmatch(VAULT_ROW, VAULT) and not re.fullmatch(VAULT_ROW, VAULT + "2")
    assert find(nodes, "Wrong password.*")
    assert not find(nodes, "Lock vault"), "that one is in another app"
    assert [(f.text, f.password) for f in text_fields(nodes)] == [("••••", True)]

    def shot(paint: dict[int, bytes], extra: bytes = bytes(4)) -> bytes:
        pixels = [paint.get(i, b"\0\0\0\xff") for i in range(4 * 8)]
        return struct.pack("<III", 4, 8, 1) + extra + b"".join(pixels)

    white = b"\xff" * 4
    assert is_blank(shot({}))
    assert is_blank(shot({}, extra=b""))
    assert is_blank(shot({0: white, 31: white})), "only the system's bars"
    assert not is_blank(shot({13: white}))
    for bad in (b"", shot({})[:-16]):
        try:
            is_blank(bad)
        except Failure:
            continue
        raise AssertionError("a broken screenshot is not a blank one")

    good = (
        f"I am_proc_start: [0,1,1,{APP},next-top-activity,{{{APP}/{APP}.MainActivity}}]\n"
        "E AndroidRuntime: Process: com.example.other, PID: 7\n"
        "I am_anr  : [0,7,com.example.other,1,Input dispatching timed out]\n"
    )
    assert log_problems(good) == []
    for bad in (
        f"I am_crash: [1,0,{APP},1,java.lang.IllegalStateException]",
        f"I am_anr  : [0,1,{APP},1,Input dispatching timed out]",
        f"E ActivityManager: ANR in {APP} ({APP}/.MainActivity)",
        f"E AndroidRuntime: Process: {APP}, PID: 1",
        f"F DEBUG   : pid: 1, tid: 2, name: 1.ui  >>> {APP} <<<",
        "E flutter : [ERROR:x.cc(1)] Unhandled Exception: Bad state",
        "I flutter : ══╡ EXCEPTION CAUGHT BY WIDGETS LIBRARY ╞══",
        f"D any     : {PASSWORD}",
        f"D any     : x={WRONG_PASSWORD}.",
    ):
        assert len(log_problems(good + bad)) == 1, bad

    for serial in ("R5CT1234567", "192.168.1.5:5555", "emulator-5554 "):
        try:
            Emulator(serial, Path())
        except Failure:
            continue
        raise AssertionError(f"{serial!r} is not an emulator")
    print("Self-test passed.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("apk", nargs="?", type=Path)
    parser.add_argument("--serial", default="emulator-5554")
    parser.add_argument("--logs", type=Path, default=Path("emulator-logs"))
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if args.apk is None:
        parser.error("an APK is needed")
    try:
        run(args.apk, args.serial, args.logs)
    except Failure as e:
        print(f"FAILED: {e}", file=sys.stderr)
        sys.exit(1)
    print("Everything works.")


if __name__ == "__main__":
    main()
