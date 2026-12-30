#!/usr/bin/env python3
"""Install a Pyxis app on an Android emulator and use it once.

    scripts/check-android-emulator.py phone <debug .apk>
    scripts/check-android-emulator.py tv <debug .apk> --cli target/debug/pyxis
    scripts/check-android-emulator.py --self-test

Options: --serial emulator-5554, --logs emulator-logs

The phone app creates a vault, locks it, tries a wrong password, unlocks it,
stops, and unlocks it again.

The TV app opens a vault on an SFTP server, with the keys of a remote control
only: it checks the server's key, must refuse to save the login on a device
without a hardware keystore, shows a PNG and a HEIC picture and plays a video, locks, starts
again, and must refuse a server with another key. It also opens a vault on a USB
drive, which must not change, and must lock it when the drive is pulled out. The server is OpenSSH on this machine. That makes a system
user, so this part runs only on GitHub Actions.

Both check that a screenshot of the open vault is blank (FLAG_SECURE), and that
the log has no crash, no ANR and no password. For the TV app, that its files
have no password and nothing from the vault either.

It needs a fresh emulator: it changes system settings, and stops if Pyxis is
already there. It never talks to a real device. The app is found and used
through its accessibility tree, as `uiautomator` prints it. How to build the
APKs: docs/ANDROID.md.
"""

import argparse
import os
import re
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import heic_sample

PHONE, TV = "dev.pyxis.app", "dev.pyxis.tv"
# In both.
ACTIVITY = "dev.pyxis.app.MainActivity"
VAULT = "EmulatorTest"
# Fake, and not found anywhere else in the log by chance.
PASSWORD = "fake-emulator-password-7391"
WRONG_PASSWORD = "wrong-emulator-password-2846"
SERVER_PASSWORD = "fake-server-password-5173"
PASSWORDS = (PASSWORD, WRONG_PASSWORD, SERVER_PASSWORD)
# Its row in the list. A folder follows in a second line, unless the vault is
# in the app's own storage.
VAULT_ROW = rf"{VAULT}(\n.*)?"
# The start screen has the first one until there is a vault to list.
START_BUTTON = "(New|Add) vault…"

# Argon2 and a debug build are slow on a shared runner.
SLOW = 180
REMOTE_TREE = "/data/local/tmp/pyxis-tree.xml"
REMOTE_SHOT = "/data/local/tmp/pyxis-shot.raw"

# What is in the TV's vault: the names of the files, and a text inside them.
PICTURE = "tv-picture-6185.png"
# Comes after the other one. Only Android can decode it.
IPHONE_PICTURE = "tv-picture-7185.heic"
VIDEO = "tv-video-6185.mp4"
IN_THE_FILES = "plaintext-of-the-tv-vault-6185"
USB_VAULT = "UsbVault"

# A crash in Java or Kotlin, in native code, an ANR, or an error in Dart.
CRASH = re.compile(
    r"am_(?:crash|anr)\b.*\b{0}\b|ANR in {0}\b|Process: {0}\b|>>> {0} <<<"
    r"|Unhandled Exception:|EXCEPTION CAUGHT BY".format(r"dev\.pyxis\.(?:app|tv)")
)


class Failure(Exception):
    pass


@dataclass
class Node:
    text: str
    kind: str
    tappable: bool
    password: bool
    focused: bool
    # Its text and hint, and those of all in it, one per line.
    inside: str
    bounds: tuple[int, int, int, int]

    def point(self) -> tuple[int, int]:
        """Where to tap: above the middle, because the app draws behind the
        navigation bar, which can cover the lower half of the last button."""
        left, top, right, bottom = self.bounds
        return (left + right) // 2, top + (bottom - top) // 3


def parse_tree(xml: str, app: str) -> list[Node]:
    """The app's nodes on the screen. Flutter puts a label or tooltip into
    content-desc, and what is in a text field or selectable text into text."""
    nodes = []
    for el in ET.fromstring(xml).iter("node"):
        if el.get("package") != app:
            continue
        bounds = [int(n) for n in re.findall(r"-?\d+", el.get("bounds", ""))]
        if len(bounds) != 4:
            continue
        nodes.append(Node(
            text=el.get("text") or el.get("content-desc") or "",
            kind=el.get("class", ""),
            tappable=el.get("clickable") == "true" and el.get("enabled") == "true",
            password=el.get("password") == "true",
            # Android's own view around all that Flutter draws has it as well.
            focused=el.get("focused") == "true" and not el.get("class", "").endswith("Layout"),
            inside="\n".join(
                text for part in el.iter("node") for key in ("text", "content-desc", "hint")
                if (text := part.get(key))),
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


def lines(nodes: list[Node]) -> list[str]:
    """All texts on the screen. Flutter makes one node, with a line for each, of
    texts that nobody can choose on their own."""
    return [line for n in nodes for line in n.text.split("\n")]


def times(nodes: list[Node]) -> list[int]:
    """The times that a player shows, such as 0:07 and 1:00, in seconds."""
    found = [re.fullmatch(r"(\d+):(\d\d)", line) for line in lines(nodes)]
    return [int(m[1]) * 60 + int(m[2]) for m in found if m]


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
        if any(password in line for password in PASSWORDS):
            problems.append(f"a password is in the log: {line}")
        elif PICTURE in line or VIDEO in line:
            problems.append(f"the name of a file in the vault is in the log: {line}")
        elif CRASH.search(line):
            problems.append(f"the app crashed or hung: {line}")
    return problems


class Emulator:
    def __init__(self, serial: str, logs: Path, app: str):
        # A real phone could have real vaults.
        if not re.fullmatch(r"emulator-\d+", serial):
            raise Failure(f"{serial!r} is not an emulator")
        self.serial, self.logs, self.app = serial, logs, app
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
        """Until Android has started and adb stays connected. Its end in the
        emulator restarts once at about that time, which cuts off the command
        that runs, so the same process has to answer for a while."""
        end = time.monotonic() + 600
        first, since = "", 0.0
        while True:
            # The parent of this shell is Android's end of adb.
            now = self.shell("getprop", "sys.boot_completed", ";", "echo", "$PPID", check=False)
            if now != first:
                first, since = now, time.monotonic()
            if re.fullmatch(r"1\s+\d+", now) and time.monotonic() - since >= 15:
                return
            if time.monotonic() > end:
                raise Failure(f"the emulator did not start in 10 minutes, and says {now!r}")
            time.sleep(3)

    def nodes(self) -> list[Node]:
        """What the app shows now. Empty if the screen did not come to rest,
        or if Flutter has not made its tree yet: it starts to when uiautomator
        connects, so the first try often has only the empty window."""
        self.shell("rm", "-f", REMOTE_TREE)
        self.shell("uiautomator", "dump", REMOTE_TREE, check=False)
        xml = self.adb("exec-out", "cat", REMOTE_TREE, check=False).decode(errors="replace")
        try:
            nodes = parse_tree(xml, self.app)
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

    def prepare_and_install(self, apk: Path) -> None:
        step("Prepare the emulator")
        if self.shell("pm", "path", self.app, check=False):
            raise Failure(f"{self.app} is already installed; this needs a fresh emulator")
        for namespace, key, value in (
            ("global", "window_animation_scale", "0"),
            ("global", "transition_animation_scale", "0"),
            ("global", "animator_duration_scale", "0"),
            # Another app that hangs must not cover ours. The log still has it.
            ("global", "hide_error_dialogs", "1"),
        ):
            self.shell("settings", "put", namespace, key, value)
        # A screen that turns off locks the vault.
        self.shell("svc", "power", "stayon", "true")
        self.shell("wm", "dismiss-keyguard")

        step("Check that a screenshot of another app is not blank")
        self.shell("am", "start", "-W", "-a", "android.settings.SETTINGS", timeout=SLOW)
        end = time.monotonic() + 60
        while self.screenshot_is_blank():
            if time.monotonic() > end:
                raise Failure("screenshots are always blank here, so they prove nothing")
            time.sleep(2)

        step("Install and start Pyxis")
        self.adb("install", str(apk), timeout=600)

    def check_screenshot_is_blank(self) -> None:
        if not self.screenshot_is_blank():
            raise Failure("a screenshot shows the app: FLAG_SECURE does not work")

    def start_app(self) -> str:
        self.shell("am", "start", "-W", "-n", f"{self.app}/{ACTIVITY}", timeout=SLOW)
        if self.app == TV:
            self.wait_for(r"Add Remote Vault\n.*", SLOW, tappable=True)
        else:
            self.wait_for(START_BUTTON, SLOW, tappable=True, without="Lock vault")
        return self.shell("pidof", self.app)

    def stop_app(self) -> None:
        self.shell("am", "force-stop", self.app)
        if self.shell("pidof", self.app, check=False):
            raise Failure("the app still runs after a force-stop")

    def check_same_process(self, pid: str) -> None:
        now = self.shell("pidof", self.app, check=False)
        if now != pid:
            raise Failure(f"the app started again by itself: process {pid}, then {now or 'none'}")


class Remote(Emulator):
    """Uses the app like somebody in front of a TV: with the arrow keys, OK and
    Back of a remote control, and never by touch."""

    def press(self, *keys: str) -> None:
        self.shell("input", "keyevent", *(f"KEYCODE_{key}" for key in keys))

    def wait_until(self, what: str, done: Callable[[list[Node]], object],
                   seconds: int = 60) -> list[Node]:
        end = time.monotonic() + seconds
        while not ((nodes := self.nodes()) and done(nodes)):
            if time.monotonic() > end:
                shown = [n.text for n in nodes if n.text]
                raise Failure(f"{what}: not in {seconds} s. On the screen: {shown}")
        return nodes

    def focus(self) -> Node | None:
        """What the arrow keys have reached. The last one is the innermost."""
        nodes = self.wait_until("the screen comes to rest", lambda nodes: True)
        return next((n for n in reversed(nodes) if n.focused), None)

    def move_to(self, label: str, *arrows: str) -> None:
        """Presses these arrow keys in turn until the focus is on something
        that has a line which starts with `label`."""
        way = []
        for i in range(30):
            node = self.focus()
            if node and re.search(rf"^{label}", node.inside, re.M):
                return
            way.append(node.inside if node else None)
            self.press(f"DPAD_{arrows[i % len(arrows)]}" if arrows else "DPAD_DOWN")
            time.sleep(0.3)
        raise Failure(f"the arrow keys do not reach {label!r}. On the way: {way}")

    def choose(self, label: str, *arrows: str) -> None:
        self.move_to(label, *arrows)
        self.press("DPAD_CENTER")

    def enter(self, label: str, text: str, *arrows: str) -> None:
        """Types into the text field with this label, then leaves it as the
        viewer does: Back closes the keyboard on the screen, and if that was
        not all, Back once more. It must not close the page."""
        self.choose(label, *arrows)

        def field(nodes: list[Node]) -> Node | None:
            return next((n for n in text_fields(nodes) if n.focused), None)

        def arrived(nodes: list[Node]) -> bool:
            node = field(nodes)
            return bool(node) and (
                len(node.text) == len(text) if node.password else node.text == text)

        for _ in range(3):
            before = field(self.wait_until(f"{label!r} can be edited", field))
            if before.text:
                self.press("MOVE_END", *["DEL"] * len(before.text))
            self.shell("input", "text", text)
            # A busy emulator can lose a key.
            if arrived(self.wait_until(f"{label!r} has text", field)):
                break
        else:
            raise Failure(f"could not type into {label!r}")
        self.press("BACK")
        if field(self.wait_until("Back closes the keyboard", lambda nodes: True)):
            self.press("BACK")
        self.wait_until(f"Back leaves {label!r}", lambda nodes: not field(nodes))
        self.move_to(label)

    def wait_for_shell(self, what: str, pattern: str, *cmd: str) -> re.Match[str]:
        end = time.monotonic() + 60
        while not (found := re.search(pattern, out := self.shell(*cmd, check=False), re.M)):
            if time.monotonic() > end:
                raise Failure(f"{what}: not in 60 s. {' '.join(cmd)} says:\n{out}")
            time.sleep(1)
        return found

    def plug_in_drive(self, vault: Path) -> tuple[str, str]:
        """Android's own drive for tests, formatted like a USB drive, with the
        vault on it. Returns the volume and the vault's folder."""
        self.shell("sm", "set-virtual-disk", "true")
        disk = self.wait_for_shell("the drive is there", r"^disk:\S+", "sm", "list-disks")[0]
        self.shell("sm", "partition", disk, "public", timeout=SLOW)
        volume = self.wait_for_shell("the drive is mounted", r"^(public:\S+) mounted (\S+)",
                                     "sm", "list-volumes", "public")
        folder = f"/storage/{volume[2]}/{USB_VAULT}"
        self.adb("push", str(vault), folder, timeout=SLOW)
        return volume[1], folder

    def files_with(self, text: str) -> str:
        """The files of the app that have `text` in them."""
        # grep ends with 1 if there are none, and with 2 if it could not look.
        return self.shell("run-as", self.app, "grep", "-rlF", "-e", text, ".",
                          "||", "test", "$?", "-eq", "1")


def picture() -> bytes:
    """A PNG of stripes, with a text in it."""
    width, height = 640, 360
    row = b"\0" + b"".join(bytes((x % 256, x // 3 % 256, 90)) for x in range(width))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data)))

    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"tEXt", b"Comment\0" + IN_THE_FILES.encode())
            + chunk(b"IDAT", zlib.compress(row * height)) + chunk(b"IEND", b""))


class Server:
    """A vault on an SFTP server: OpenSSH on this machine, which can only read,
    and only that folder. The emulator knows this machine as 10.0.2.2."""

    HOST, PORT, USER = "10.0.2.2", 2222, "pyxis-tv-test"
    ROOT = "/srv/pyxis-tv-test"

    def __init__(self, cli: Path, folder: Path):
        """Makes the vaults in this folder: one for the server, and one with a
        single large file, `on_usb`."""
        if os.environ.get("GITHUB_ACTIONS") != "true":
            raise Failure("this makes a system user and an SSH server: only on GitHub Actions")
        (folder / PICTURE).write_bytes(picture())
        (folder / IPHONE_PICTURE).write_bytes(heic_sample.heic())
        self.run("ffmpeg", "-loglevel", "error",
                 "-f", "lavfi", "-i", "testsrc=size=640x360:rate=24",
                 "-f", "lavfi", "-i", "sine=frequency=440",
                 "-t", "60", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac",
                 "-metadata", f"comment={IN_THE_FILES}", "-movflags", "+faststart",
                 str(folder / VIDEO))
        for file in (PICTURE, VIDEO):
            if IN_THE_FILES.encode() not in (folder / file).read_bytes():
                raise Failure(f"{file} has no text to look for, so it proves nothing")
        vault = folder / "vault"
        pyxis = (str(cli), "--password-stdin")
        self.run(*pyxis, "create", "--synced", str(vault), stdin=PASSWORD)
        for file in (PICTURE, IPHONE_PICTURE, VIDEO):
            self.run(*pyxis, "add", str(vault), str(folder / file), stdin=PASSWORD)
        self.on_usb = folder / USB_VAULT
        self.run(*pyxis, "create", "--pages", "8", str(self.on_usb), stdin=PASSWORD)
        self.run(*pyxis, "add", str(self.on_usb), str(folder / PICTURE), stdin=PASSWORD)
        self.root("mkdir", "-p", f"{self.ROOT}/files", "/run/sshd")
        self.root("cp", "-r", "--no-preserve=all", str(vault), f"{self.ROOT}/files/vault")
        self.root("chmod", "-R", "a+rX", self.ROOT)
        self.root("useradd", "--no-create-home", "--shell", "/usr/sbin/nologin", self.USER)
        self.root("chpasswd", stdin=f"{self.USER}:{SERVER_PASSWORD}")
        self.root("tee", f"{self.ROOT}/sshd_config", stdin=f"""
Port {self.PORT}
ListenAddress 127.0.0.1
HostKey {self.ROOT}/host_key
PidFile {self.ROOT}/pid
AllowUsers {self.USER}
PasswordAuthentication yes
KbdInteractiveAuthentication no
UsePAM no
Subsystem sftp internal-sftp
ForceCommand internal-sftp -R
ChrootDirectory {self.ROOT}/files
AllowTcpForwarding no
""")
        self.start()

    @staticmethod
    def run(*cmd: str, stdin: str = "") -> str:
        done = subprocess.run(cmd, input=stdin + "\n", capture_output=True, text=True,
                              timeout=300)
        if done.returncode != 0:
            raise Failure(f"{' '.join(cmd)}: exit code {done.returncode}\n"
                          f"{done.stdout}{done.stderr}")
        return done.stdout

    def root(self, *cmd: str, stdin: str = "") -> str:
        return self.run("sudo", *cmd, stdin=stdin)

    def start(self) -> None:
        """With a new key and an empty log."""
        key = f"{self.ROOT}/host_key"
        self.root("rm", "-f", key, f"{key}.pub", f"{self.ROOT}/log")
        self.root("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
        self.fingerprint = self.root("ssh-keygen", "-lf", key).split()[1]
        self.root("/usr/sbin/sshd", "-f", f"{self.ROOT}/sshd_config", "-E", f"{self.ROOT}/log")
        self.wait_for_port(True)

    def stop(self) -> None:
        self.root("kill", self.root("cat", f"{self.ROOT}/pid").strip())
        self.wait_for_port(False)

    def wait_for_port(self, is_open: bool) -> None:
        end = time.monotonic() + 30
        while True:
            with socket.socket() as probe:
                if (probe.connect_ex(("127.0.0.1", self.PORT)) == 0) == is_open:
                    return
            if time.monotonic() > end:
                raise Failure(f"the SFTP server did not {'start' if is_open else 'stop'}")
            time.sleep(0.5)

    def log(self) -> str:
        return self.root("cat", f"{self.ROOT}/log")


def step(text: str) -> None:
    print(f"==> {text}", flush=True)


def unlock(emu: Emulator, password: str) -> None:
    emu.type_into(0, password)
    emu.tap_button("Unlock")


def use_phone_app(emu: Emulator, apk: Path) -> None:
    emu.prepare_and_install(apk)
    pid = emu.start_app()

    step("Create a vault")
    emu.tap_button("New vault…")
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
    emu.check_screenshot_is_blank()
    emu.wait_for("Lock vault", tappable=True)

    step("Lock it")
    emu.tap_button("Lock vault")
    emu.wait_for(START_BUTTON, tappable=True, without="Lock vault")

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
    emu.stop_app()
    pid = emu.start_app()
    emu.tap_button(VAULT_ROW)
    emu.wait_for("Unlock vault")
    unlock(emu, PASSWORD)
    emu.wait_for("Lock vault", SLOW, tappable=True)
    emu.check_same_process(pid)


def use_tv_app(emu: Remote, apk: Path, server: Server) -> None:
    card = f"{VAULT} SFTP vault"
    # The cards of the files, once the vault is open.
    in_the_vault = rf"{re.escape(PICTURE)} image\n.*"

    def unlock_on_tv(password: str, login: str | None = None) -> None:
        emu.wait_for(r"Unlock(\n.*)?", SLOW, tappable=True)
        if login:
            emu.enter("Server Credential", login, "UP")
        emu.enter("Vault Passphrase", password, "DOWN" if login else "UP")
        emu.choose("Unlock$", "DOWN", "RIGHT")

    emu.prepare_and_install(apk)
    pid = emu.start_app()

    step("Add the server")
    emu.choose("Add Remote Vault$", "DOWN")
    emu.enter("Vault Name", VAULT, "DOWN")
    emu.enter("SFTP Host", server.HOST, "DOWN")
    emu.enter("Port", str(server.PORT), "RIGHT")
    emu.enter("Remote Vault Path", "/vault", "DOWN")
    emu.enter("Username", server.USER, "DOWN")
    emu.enter("SSH Password", SERVER_PASSWORD, "DOWN")
    emu.choose("Test connection", "DOWN", "LEFT")

    step("Check the server's key, then log in and save")
    emu.wait_for(rf".*{re.escape(server.fingerprint)}.*", SLOW)
    if "password" in server.log():
        raise Failure("the app logged in before the server's key was confirmed")
    emu.choose("Trust & Pin Key")
    emu.wait_for(".*host key verified and pinned.*")
    emu.choose("Test connection")
    emu.wait_for(r".*Connected to pack vault\..*", SLOW)
    # An emulator has no hardware that keeps a key, so it must not get to keep
    # the login either.
    emu.choose("Save Vault")
    emu.wait_for('.*Could not save profile: Hardware-backed .* Choose "Ask every time".*')
    emu.choose("Ask every time$", "UP", "UP", "RIGHT")
    emu.choose("Save Vault", "DOWN", "RIGHT")
    emu.wait_for(rf"{card}\n.*", tappable=True)

    step("Try a wrong password")
    emu.choose(card, "LEFT")
    unlock_on_tv(WRONG_PASSWORD, SERVER_PASSWORD)
    emu.wait_for("Wrong password.*", SLOW)

    step("Unlock it with the right one")
    unlock_on_tv(PASSWORD, SERVER_PASSWORD)
    emu.wait_for(in_the_vault, SLOW, tappable=True)

    step("Look at the picture")
    emu.choose(re.escape(PICTURE), "RIGHT", "DOWN")
    for number in (1, 2):
        # Until the picture is there, and if it never comes, its size is.
        emu.wait_until(f"picture {number} appears", lambda nodes: (
            f"{number} / 2" in lines(nodes)
            and not any(re.fullmatch(r"[\d.]+ [KM]?B", line) for line in lines(nodes))))
        emu.check_screenshot_is_blank()
        if number == 1:
            emu.press("DPAD_RIGHT")
    emu.press("BACK")
    emu.wait_for(in_the_vault, tappable=True)

    step("Play the video")
    # All three are in one row, and Down leaves it.
    emu.choose(re.escape(VIDEO), "RIGHT")
    time.sleep(10)
    # The panel stays, and with it the time. While it plays, the screen never
    # comes to rest, so it is read with the video paused.
    emu.press("DPAD_UP", "MEDIA_PLAY_PAUSE")
    first = times(emu.wait_until("the video's times", lambda nodes: len(times(nodes)) == 2))
    emu.press("MEDIA_PLAY_PAUSE")
    time.sleep(5)
    emu.press("MEDIA_PLAY_PAUSE")
    second = times(emu.wait_until("the video's times", lambda nodes: len(times(nodes)) == 2))
    print(f"    {first}, then {second}", flush=True)
    if first[1] != 60 or not 0 < first[0] < second[0]:
        raise Failure(f"the video does not play: {first}, then {second}")
    emu.check_screenshot_is_blank()
    for _ in range(4):
        emu.press("BACK")
        time.sleep(1)
        if find(emu.nodes(), in_the_vault):
            break
    emu.wait_for(in_the_vault, tappable=True)

    step("Lock it")
    emu.choose("Lock$", "LEFT", "DOWN")
    emu.wait_for(rf"{card}\n.*", tappable=True)
    emu.check_same_process(pid)

    step("Open a vault on a USB drive, once Android allows it")
    volume, folder = emu.plug_in_drive(server.on_usb)
    state = ("find", folder, "-type", "f", "-exec", "sha256sum", "{}", "+")
    before = sorted(emu.shell(*state).splitlines())
    # Up reaches "Manage", which is left of it.
    emu.choose("Scan USB$", "UP", "RIGHT")
    emu.wait_for_shell("Android asks for access", r"settings", "dumpsys", "activity",
                       "activities", "|", "grep", "topResumedActivity")
    emu.shell("appops", "set", "--uid", emu.app, "MANAGE_EXTERNAL_STORAGE", "allow")
    emu.press("BACK")
    emu.wait_for(rf"{USB_VAULT} USB vault on .*", tappable=True)
    emu.choose(f"{USB_VAULT} USB vault", "DOWN", "LEFT")
    unlock_on_tv(PASSWORD)
    emu.wait_for(in_the_vault, SLOW, tappable=True)
    after = sorted(emu.shell(*state).splitlines())
    if len(before) < 2 or after != before:
        raise Failure(f"the vault on the drive changed: {before}, then {after}")

    step("Pull the drive out")
    emu.shell("sm", "unmount", volume, timeout=SLOW)
    emu.wait_for(".*USB drive removed.*", without=in_the_vault)
    emu.check_same_process(pid)

    step("Check that nothing readable is left on the TV")
    if not emu.files_with(server.HOST):
        raise Failure("the saved server is not in the app's files, so a search proves nothing")
    for text in (*PASSWORDS, PICTURE, IPHONE_PICTURE, VIDEO, IN_THE_FILES):
        if files := emu.files_with(text):
            raise Failure(f"{text!r} is in the app's files: {files}")

    step("Stop the app, start it again and unlock the saved server's vault")
    emu.stop_app()
    pid = emu.start_app()
    emu.choose(card, "LEFT", "UP")
    unlock_on_tv(PASSWORD, SERVER_PASSWORD)
    emu.wait_for(in_the_vault, SLOW, tappable=True)
    emu.choose("Lock$", "LEFT", "DOWN")
    emu.wait_for(rf"{card}\n.*", tappable=True)

    step("Refuse a server with another key")
    server.stop()
    server.start()
    emu.choose(card, "LEFT", "UP")
    unlock_on_tv(PASSWORD, SERVER_PASSWORD)
    emu.wait_for(".*host key does not match.*", SLOW)
    if "password" in (log := server.log()):
        raise Failure(f"the app did not stop at the server's key:\n{log}")

    step("Say that a server is off")
    server.stop()
    unlock_on_tv(PASSWORD, SERVER_PASSWORD)
    emu.wait_for(".*can't be reached.*", SLOW, without=".*host key does not match.*")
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
    if len(re.findall(rf"am_proc_start\b.*\b{re.escape(emu.app)}\b", log)) < 2:
        raise Failure("the log does not have both starts of the app, so it proves nothing")
    if problems := log_problems(log):
        raise Failure("\n".join(problems[:20]))


def run(app: str, apk: Path, cli: Path | None, serial: str, logs: Path) -> None:
    if not apk.is_file():
        raise Failure(f"{apk} is not there")
    if app == "tv":
        emu = Remote(serial, logs, TV)
        with tempfile.TemporaryDirectory() as tmp:
            server = Server(cli, Path(tmp))
            return use_and_check(emu, logs, lambda: use_tv_app(emu, apk, server))
    emu = Emulator(serial, logs, PHONE)
    use_and_check(emu, logs, lambda: use_phone_app(emu, apk))


def use_and_check(emu: Emulator, logs: Path, use_app: Callable[[], None]) -> None:
    logs.mkdir(parents=True, exist_ok=True)
    emu.adb("wait-for-device", timeout=600)
    emu.wait_for_boot()
    emu.adb("logcat", "-G", "16M")
    path = logs / "logcat.txt"
    with path.open("wb") as out:
        logcat = subprocess.Popen(
            ["adb", "-s", emu.serial, "logcat", "-b", "main,system,crash,events",
             "-v", "threadtime"],
            stdout=out, stderr=subprocess.STDOUT,
        )
        try:
            use_app()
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
    def node(text="", desc="", kind="View", tap="true", package=PHONE, password="false",
             hint="", focused="false", inside=""):
        return (f'<node text="{text}" content-desc="{desc}" class="android.widget.{kind}" '
                f'package="{package}" clickable="{tap}" enabled="true" hint="{hint}" '
                f'password="{password}" focused="{focused}" bounds="[0,100][200,400]">'
                f'{inside}</node>')

    nodes = parse_tree("<hierarchy>" + "".join([
        node(desc="Unlock vault", tap="false"),
        node(desc="Unlock", kind="Button"),
        node(desc="EmulatorTest&#10;Inside Pyxis", kind="Button"),
        node(text="••••", kind="EditText", password="true"),
        node(text="Wrong password, or damaged.", tap="false"),
        node(desc="Lock vault", package="com.example.other"),
    ]) + "</hierarchy>", PHONE)
    assert find(nodes, "Unlock", tappable=True).point() == (100, 200)
    assert find(nodes, "Unlock vault") and not find(nodes, "Unlock vault", tappable=True)
    assert find(nodes, VAULT_ROW, tappable=True)
    assert re.fullmatch(VAULT_ROW, VAULT) and not re.fullmatch(VAULT_ROW, VAULT + "2")
    assert find(nodes, "Wrong password.*")
    assert not find(nodes, "Lock vault"), "that one is in another app"
    assert [(f.text, f.password) for f in text_fields(nodes)] == [("••••", True)]

    nodes = parse_tree(node(kind="FrameLayout", focused="true", package=TV, inside=(
        node(desc="a.mp4&#10;0:07&#10;1:00&#10;Paused", package=TV) + node(desc="7", package=TV)
        + node(desc="OK to edit", focused="true", package=TV,
               inside=node(text="22", hint="Port", kind="EditText", package=TV))
    )), TV)
    assert times(nodes) == [7, 60]
    assert "Paused" in lines(nodes) and "Pause" not in lines(nodes)
    assert [n.inside for n in nodes if n.focused] == ["OK to edit\n22\nPort"]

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
        f"I am_proc_start: [0,1,1,{TV},next-top-activity,{{{TV}/{ACTIVITY}}}]\n"
        "E AndroidRuntime: Process: com.example.other, PID: 7\n"
        "I am_anr  : [0,7,com.example.other,1,Input dispatching timed out]\n"
    )
    assert log_problems(good) == []
    for bad in (
        f"I am_crash: [1,0,{TV},1,java.lang.IllegalStateException]",
        f"I am_anr  : [0,1,{PHONE},1,Input dispatching timed out]",
        f"E ActivityManager: ANR in {PHONE} ({PHONE}/.MainActivity)",
        f"E AndroidRuntime: Process: {PHONE}, PID: 1",
        f"F DEBUG   : pid: 1, tid: 2, name: 1.ui  >>> {PHONE} <<<",
        "E flutter : [ERROR:x.cc(1)] Unhandled Exception: Bad state",
        "I flutter : ══╡ EXCEPTION CAUGHT BY WIDGETS LIBRARY ╞══",
        f"D any     : {PASSWORD}",
        f"D any     : x={WRONG_PASSWORD}.",
        f"D any     : {SERVER_PASSWORD}",
        f"D any     : /{PICTURE}",
    ):
        assert len(log_problems(good + bad)) == 1, bad

    class Booting(Emulator):
        """Android's end of adb is process 7, is gone once, and then is 9."""
        def __init__(self) -> None:
            super().__init__("emulator-5554", Path(), PHONE)
            self.clock = 0.0

        def shell(self, *_args: str, **_options: object) -> str:
            self.clock += 1
            return ("\n7" if self.clock < 5 else "1\n7" if self.clock < 12
                    else "" if self.clock < 14 else "1\n9")

    booting = Booting()
    real_time = time.monotonic, time.sleep
    try:
        time.monotonic = lambda: booting.clock
        time.sleep = lambda _seconds: None
        booting.wait_for_boot()
    finally:
        time.monotonic, time.sleep = real_time
    assert booting.clock == 14 + 15, booting.clock

    for serial in ("R5CT1234567", "192.168.1.5:5555", "emulator-5554 "):
        try:
            Emulator(serial, Path(), PHONE)
        except Failure:
            continue
        raise AssertionError(f"{serial!r} is not an emulator")
    print("Self-test passed.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("app", nargs="?", choices=["phone", "tv"])
    parser.add_argument("apk", nargs="?", type=Path)
    parser.add_argument("--cli", type=Path, help="the pyxis command, which makes the TV's vault")
    parser.add_argument("--serial", default="emulator-5554")
    parser.add_argument("--logs", type=Path, default=Path("emulator-logs"))
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if args.apk is None or (args.app == "tv" and args.cli is None):
        parser.error("an app and its APK are needed, and --cli for the TV app")
    try:
        run(args.app, args.apk, args.cli, args.serial, args.logs)
    except Failure as e:
        print(f"FAILED: {e}", file=sys.stderr)
        sys.exit(1)
    print("Everything works.")


if __name__ == "__main__":
    main()
