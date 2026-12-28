"""QEMU/OVMF/swtpm launcher, QMP/screendump driver, and harness initrd builders."""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import socket
import subprocess
import threading
import time
from dataclasses import dataclass

from .common import ANSI_RE, die_env, log
from .image import cpio_newc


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
