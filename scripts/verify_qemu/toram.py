"""toram detach, low-memory refusal, runtime dm-verity tamper, and panic hotkey checks."""

from __future__ import annotations

import os
import re
import time

from .common import (
    ANSI_RE,
    Report,
    _to_int,
    log,
    parse_probe_output,
)
from .vm import (
    PONG,
    QmpError,
    VM,
    VMSpec,
)
from .boot import USERSPACE_MARKERS


# Test 9. DETACH_PRE runs before QMP device_del pulls the boot stick out,
# DETACH_SCRIPT after. Both work in a fresh shell: after the F6 power cut
# the probe boot goes on in a second boot.
DETACH_PRE = """RH=$(for a in $(cat /proc/cmdline); do case $a in roothash=*) echo ${a#roothash=};; esac; done)
DATA_UUID=${RH:0:8}-${RH:8:4}-${RH:12:4}-${RH:16:4}-${RH:20:12}
echo PXV_KV detach_ui_restarts_before=$(systemctl show -p NRestarts --value pyxis-ui.service 2>/dev/null)
echo PXV_KV detach_stick_before=$([ -e /dev/disk/by-partuuid/$DATA_UUID ] && echo present || echo gone)
echo PXV_DETACH_PRE
"""


DETACH_PRE_DONE = re.compile(rb"[\r\n]PXV_DETACH_PRE")


DETACH_SCRIPT = """stty -echo
sleep 5
echo PXV_KV detach_stick=$([ -e /dev/disk/by-partuuid/$DATA_UUID ] && echo present || echo gone)
find / -xdev -type f -print0 2>/dev/null | xargs -0 sha256sum >/dev/null 2>/run/pxv-readall.err
echo PXV_KV detach_readall_rc=$?
echo PXV_KV detach_readall_errs=$(wc -l < /run/pxv-readall.err)
echo PXV_KV detach_readall_first=$(head -3 /run/pxv-readall.err | tr '\n' '|')
echo PXV_KV detach_readall_files=$(find / -xdev -type f 2>/dev/null | wc -l)
echo PXV_KV detach_kmsg_errs=$(dmesg | while read -r l; do case $l in *device-mapper:*verity*|*erofs*rror*|*"I/O error, dev dm-"*|*"I/O error, dev loop"*) echo x;; esac; done | wc -l)
echo PXV_KV detach_ui=$(systemctl is-active pyxis-ui.service 2>/dev/null)
echo PXV_KV detach_sysd=$(systemctl is-active pyxis-sysd.service 2>/dev/null)
echo PXV_KV detach_ui_restarts=$(systemctl show -p NRestarts --value pyxis-ui.service 2>/dev/null)
echo PXV_KV detach_state=$(systemctl is-system-running 2>/dev/null)
stty echo
echo PXV_DETACH_DONE
"""


DETACH_DONE = re.compile(rb"[\r\n]PXV_DETACH_DONE")


DETACH_KV = ("detach_ui_restarts_before", "detach_stick_before",
             "detach_stick", "detach_readall_rc", "detach_readall_errs",
             "detach_readall_files", "detach_kmsg_errs", "detach_ui",
             "detach_sysd", "detach_ui_restarts", "detach_state")


# Test 10: the initrd's refusal below 4 GB (systemd/initrd/pyxis-toram).
LOWMEM_NOTICE = re.compile(rb"pyxisOS cannot start on this PC: it needs 4 GB of memory")


LOWMEM_HALTED = re.compile(rb"reboot: System halted")


LOWMEM_MIB = 2048


def eval_toram_tests(report: Report, kv: dict[str, str], detached: bool) -> None:
    group = "toram"
    fstype, _, opts = kv.get("toram_mnt", "").partition("|")
    oset = {o for o in opts.split(",") if o}
    miss = [f for f in ("nosuid", "nodev", "noexec") if f not in oset]
    report.add(group, "/run/pyxis-toram is a tmpfs, nosuid,nodev,noexec, 0700",
               "LAW-04.4", fstype == "tmpfs" and not miss
               and ("mode=700" in oset or "mode=0700" in oset),
               f"{fstype or 'not mounted'} {opts}")
    report.add(group, "it holds the root and verity copies", "LAW-04.4",
               set(f for f in kv.get("toram_files", "").split(",") if f)
               == {"root.img", "root-verity.img"},
               f"files: {kv.get('toram_files', '?')}")
    slaves = sorted(x for x in kv.get("toram_dm_slaves", "").split(",") if x)
    links = sorted(os.path.basename(x) for x in kv.get("toram_links", "").split(",")
                   if x)
    report.add(group, "dm-verity root reads only the RAM copies", "LAW-04.4",
               len(slaves) == 2 and slaves == links
               and all(x.startswith("loop") for x in slaves),
               f"dm slaves: {slaves}; /dev/pyxis/root{{,-verity}} -> {links}")
    stick = kv.get("toram_stick", "none")
    report.add(group, "the boot stick is not held or mounted", "LAW-04.4",
               stick == "none" or (kv.get("toram_stick_holders") == "0"
                                   and kv.get("toram_stick_mounts") == "0"),
               f"stick {stick}: holders={kv.get('toram_stick_holders', '?')}, "
               f"mounts={kv.get('toram_stick_mounts', '?')}")
    report.info(group, "guest memory", "LAW-04.4",
                f"MemTotal {_to_int(kv.get('memtotal_kib')) // 1024} MiB")
    if not detached:
        return
    # usbguard blocks the stick after toram (LAW-03.7), so its link is
    # usually gone already before the pull; reported, not required.
    report.add(group, "boot stick is gone after device_del", "LAW-04.4",
               kv.get("detach_stick") == "gone",
               f"by-partuuid link: {kv.get('detach_stick_before', '?')} -> "
               f"{kv.get('detach_stick', '?')}")
    report.add(group, "every root file still reads without the stick", "LAW-04.4",
               kv.get("detach_readall_rc") == "0"
               and kv.get("detach_readall_errs") == "0"
               and _to_int(kv.get("detach_readall_files")) > 1000,
               f"{kv.get('detach_readall_files', '?')} files, "
               f"rc={kv.get('detach_readall_rc', '?')}, "
               f"errors={kv.get('detach_readall_errs', '?')} "
               f"{kv.get('detach_readall_first', '')}")
    report.add(group, "no verity, EROFS or root I/O errors in the kernel log",
               "LAW-04.3", kv.get("detach_kmsg_errs") == "0",
               f"matching lines: {kv.get('detach_kmsg_errs', '?')}")
    report.add(group, "the kiosk keeps running without the stick", "LAW-04.4",
               kv.get("detach_ui") == "active" and kv.get("detach_sysd") == "active"
               and kv.get("detach_ui_restarts") == kv.get("detach_ui_restarts_before"),
               f"ui={kv.get('detach_ui', '?')} sysd={kv.get('detach_sysd', '?')} "
               f"ui restarts {kv.get('detach_ui_restarts_before', '?')} -> "
               f"{kv.get('detach_ui_restarts', '?')}, "
               f"system {kv.get('detach_state', '?')}")


# --------------------------------------------------------------------------
# H5 / LAW-04.3: dm-verity fails closed at runtime, not only at boot
# --------------------------------------------------------------------------

# Run last in the probe boot (after the stick is detached): it panics the
# kernel. One clean direct read of the whole verity device first (control),
# then one 4 KiB block of the RAM copy (/run/pyxis-toram/root.img, under the
# read-only loop device) is inverted, caches are dropped, and the device is
# read again with O_DIRECT so every block goes through dm-verity.
VERITY_PY = """import os, subprocess, sys
def kv(k, v):
    print("PXV_KV " + k + "=" + str(v), flush=True)
dev = "/dev/mapper/root"
read = ["dd", "if=" + dev, "of=/dev/null", "bs=1M", "iflag=direct"]
kv("verity_clean_read", subprocess.run(read, capture_output=True).returncode)
fd = os.open(dev, os.O_RDONLY)
length = os.lseek(fd, 0, os.SEEK_END)
os.close(fd)
off = (length // 2) // 4096 * 4096
with open("/run/pyxis-toram/root.img", "r+b") as f:
    f.seek(off)
    block = f.read(4096)
    f.seek(off)
    f.write(bytes(b ^ 0xFF for b in block))
    f.flush()
    os.fsync(f.fileno())
open("/proc/sys/vm/drop_caches", "w").write("3")
kv("verity_flipped", off)
r = subprocess.run(read, capture_output=True)
kv("verity_after_rc", r.returncode)
"""


VERITY_PANIC = re.compile(rb"Kernel panic - not syncing: dm-verity device corrupted")


def run_verity(vm: "VM", kv: dict[str, str]) -> None:
    """H5: corrupt the RAM copy of the root after boot and read it. Adds
    verity_* keys; the VM is left panicked."""
    vm.console.send_paced("cat > /run/pxv-verity.py <<'PXVVR'\n" + VERITY_PY
                          + "PXVVR\n")
    start = len(vm.console.raw())
    vm.console.send_paced("python3 /run/pxv-verity.py\n")
    try:
        vm.console.expect(re.compile(rb"PXV_KV verity_flipped=\d"), timeout=120,
                          from_pos=start)
    except TimeoutError:
        out = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
        kv.update({k: v for k, v in out.items() if k.startswith("verity_")})
        return
    try:
        vm.console.expect(VERITY_PANIC, timeout=60, from_pos=start)
        kv["verity_panic"] = "yes"
    except TimeoutError:
        kv["verity_panic"] = "no"
    if kv["verity_panic"] == "yes":
        # Nothing may answer after the panic.
        time.sleep(2)
        pos = len(vm.console.raw())
        try:
            vm.console.send("\necho PXV_PONG_READY\n")
            vm.console.expect(PONG, timeout=10, from_pos=pos)
            kv["verity_shell_after"] = "answered"
        except TimeoutError:
            kv["verity_shell_after"] = "silent"
        except OSError:
            kv["verity_shell_after"] = "silent"
    out = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
    kv.update({k: v for k, v in out.items() if k.startswith("verity_")})


def eval_verity_tests(report: Report, kv: dict[str, str]) -> None:
    group = "verity"
    report.add(group, "verity root reads clean before tampering (control)",
               "LAW-04.3", kv.get("verity_clean_read") == "0",
               f"dd rc={kv.get('verity_clean_read', '?')}")
    report.add(group, "a block of the RAM copy was corrupted (harness check)",
               "LAW-04.3", kv.get("verity_flipped", "").isdigit(),
               f"offset {kv.get('verity_flipped', '?')}")
    report.add(group, "reading a corrupted block after boot panics the kernel",
               "LAW-04.3", kv.get("verity_panic") == "yes"
               and "verity_after_rc" not in kv,
               "panic seen" if kv.get("verity_panic") == "yes" else
               f"no panic; second read rc={kv.get('verity_after_rc', '?')} "
               "(EIO instead of a panic fails open for anything that retries)")
    report.add(group, "nothing answers after the verity panic", "LAW-04.3",
               kv.get("verity_shell_after") == "silent",
               f"shell after panic: {kv.get('verity_shell_after', '?')}")


def run_detach(vm: "VM", kv: dict[str, str]) -> bool:
    """Test 9: pull the boot stick out, then re-measure. Adds detach_* keys."""
    if vm.qmp is None:
        return False
    start = len(vm.console.raw())
    vm.console.send_paced(DETACH_PRE)
    try:
        vm.console.expect(DETACH_PRE_DONE, timeout=60, from_pos=start)
    except TimeoutError:
        log("  PXV_DETACH_PRE never appeared")
        return False
    before = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
    kv.update({k: v for k, v in before.items() if k in DETACH_KV})
    try:
        vm.qmp.command("device_del", id="pxboot")
    except QmpError as e:
        log(f"  device_del pxboot failed: {e}")
        return False
    log("  boot stick pulled out (device_del); re-reading the root")
    start = len(vm.console.raw())
    vm.console.send_paced(DETACH_SCRIPT)
    try:
        vm.console.expect(DETACH_DONE, timeout=900, from_pos=start)
    except TimeoutError:
        log("  PXV_DETACH_DONE never appeared")
        return False
    after = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
    kv.update({k: v for k, v in after.items() if k in DETACH_KV})
    return all(k in kv for k in DETACH_KV)


# --------------------------------------------------------------------------
# F9 / LAW-05.3: the panic hotkey, pressed on the emulated keyboard
# --------------------------------------------------------------------------

# Only panic lock restarts the scratch mount (step 4): a new InvocationID of
# run-pyxis-scratch.mount proves sysd ran it. A new InvocationID of
# pyxis-ui.service proves the UI was stopped and started again (steps 2, 5).
# Escape alone is the negative control.
HOTKEY_PY = """import subprocess, sys, time
def show(unit):
    return subprocess.run(["systemctl", "show", "-p", "InvocationID", "--value", unit],
                          capture_output=True, text=True).stdout.strip() or "none"
def snap():
    return (show("run-pyxis-scratch.mount"), show("pyxis-ui.service"))
op, key = sys.argv[1], sys.argv[2]
if op == "snap":
    scratch, ui = snap()
    open("/run/pxv-hk-" + key, "w").write(scratch + " " + ui)
    print("PXV_KV " + key + "=" + scratch[:8] + ":" + ui[:8])
else:
    before = open("/run/pxv-hk-" + sys.argv[3]).read().split()
    deadline = time.monotonic() + float(sys.argv[4])
    now = snap()
    while time.monotonic() < deadline and (now[0] == before[0] or now[1] == before[1]
                                           or now[1] == "none"):
        time.sleep(0.5)
        now = snap()
    def word(a, b):
        return "same" if a == b else "new"
    print("PXV_KV " + key + "=" + word(now[0], before[0]) + ":" + word(now[1], before[1]))
"""


HOTKEY_KV = ("hk_before", "hk_esc_only", "hk_panic")


def hotkey_step(vm: "VM", command: str, tag: str, timeout: float = 60) -> dict[str, str]:
    start = len(vm.console.raw())
    vm.console.send_paced(f"{command}; printf 'PXV_%s%s\\n' HKDONE {tag}\n")
    try:
        vm.console.expect(re.compile(rb"[\r\n]PXV_HKDONE" + tag.encode()),
                          timeout=timeout, from_pos=start)
    except TimeoutError:
        return {}
    return parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))


def run_hotkey(vm: "VM", kv: dict[str, str]) -> None:
    """F9: Ctrl+Alt+Escape in the UI runs the panic lock; Escape alone does
    not. Adds hk_* keys."""
    if vm.qmp is None:
        return
    script = "cat > /run/pxv-hk.py <<'PXVHK'\n" + HOTKEY_PY + "PXVHK\n"
    vm.console.send_paced(script)
    # The UI must be up and focused: the probe's own panic test restarted it.
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        scr = vm.screendump(os.path.join(os.path.dirname(vm.qemu_log),
                                         "screen-hotkey.ppm"))
        if scr is not None and scr.looks_like_ui():
            break
        time.sleep(2)
    time.sleep(3)
    kv.update(hotkey_step(vm, "python3 /run/pxv-hk.py snap hk_before", "1"))

    def press(*keys: str) -> None:
        vm.qmp.command("send-key", keys=[{"type": "qcode", "data": k}
                                         for k in keys])
    try:
        press("esc")
    except QmpError as e:
        log(f"  QMP send-key failed: {e}")
        return
    kv.update(hotkey_step(vm, "python3 /run/pxv-hk.py wait hk_esc_only hk_before 5",
                          "2"))
    press("ctrl", "alt", "esc")
    kv.update(hotkey_step(vm, "python3 /run/pxv-hk.py wait hk_panic hk_before 40",
                          "3", timeout=90))


def eval_hotkey_tests(report: Report, kv: dict[str, str]) -> None:
    group = "hotkey"
    before = kv.get("hk_before", "")
    report.add(group, "hotkey test ran (harness check)", "LAW-05.3",
               bool(before) and not before.startswith("none"),
               f"before={before or '?'}")
    report.add(group, "Escape alone does not panic-lock", "LAW-05.3",
               kv.get("hk_esc_only") == "same:same",
               f"after Escape: {kv.get('hk_esc_only', '?')}")
    panic = kv.get("hk_panic", "")
    report.add(group, "Ctrl+Alt+Escape in the UI runs the panic lock "
                      "(scratch recreated, UI stopped and started)", "LAW-05.3",
               panic == "new:new",
               f"after Ctrl+Alt+Escape: {panic or '?'} (scratch:UI)")


def run_lowmem_boot(report: Report, spec: VMSpec, qemu_bin: str, logdir: str,
                    timeout: float) -> None:
    group = "lowmem"
    vm = None
    try:
        try:
            vm = VM(spec, "lowmem", logdir, qemu_bin, "lowmem")
        except (TimeoutError, OSError) as e:
            report.add(group, "low-memory boot ran (harness check)", "LAW-04.4",
                       False, f"QEMU did not start: {e}")
            return
        deadline = time.monotonic() + timeout
        notice = halted = userspace = False
        while time.monotonic() < deadline and vm.alive():
            clean = vm.console.clean()
            notice = bool(LOWMEM_NOTICE.search(clean))
            halted = bool(LOWMEM_HALTED.search(clean))
            userspace = bool(USERSPACE_MARKERS.search(clean))
            if (notice and halted) or userspace:
                break
            time.sleep(2)
        report.add(group, f"with {spec.memory_mb} MiB the notice says pyxisOS "
                          f"needs 4 GB", "LAW-04.4", notice,
                   "notice on the console" if notice else
                   "no notice; see logs/lowmem-serial.log")
        report.add(group, "and the PC halts without reaching the system",
                   "LAW-04.4", halted and not userspace,
                   f"halted={halted}, userspace reached={userspace}")
    finally:
        if vm is not None:
            try:
                with open(os.path.join(logdir, "lowmem-serial.log"), "wb") as f:
                    f.write(vm.console.raw())
            except Exception:
                pass
            vm.stop()
