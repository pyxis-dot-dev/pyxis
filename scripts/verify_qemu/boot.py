"""Secure Boot chain (C2) and 1-byte dm-verity tamper boot tests (LAW-04.1, LAW-04.3)."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import struct
import subprocess
import time

from .common import (
    APPEND_ARGS,
    Report,
    SECTOR,
    TAMPER_GRACE,
    TAMPER_OFFSET,
    TAMPER_XOR,
    log,
)
from .image import FatFs, Partition, initrd_members
from .vm import (
    DEBUG_SHELL_MARKER,
    PONG,
    Screen,
    VM,
    VMSpec,
)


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
