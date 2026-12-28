"""Filesystem allowlist checks (H1) and pyxis-sysd crash-recovery checks (M6)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess

from .common import (
    ANSI_RE,
    Report,
    die_env,
    log,
    parse_probe_output,
)
from .vm import QmpError, VM


# H1: filesystem allowlist. One hot-plugged GPT stick: an ext4 partition
# (allowed, mounted read-only with norecovery) and an ext2 partition (the
# built-in ext4 driver would parse it too, so it must be refused by name).
FS_EXT4_UUID = "c4f5e1a0-0000-4000-8000-0000000000e4"


FS_EXT2_UUID = "c4f5e1a0-0000-4000-8000-0000000000e2"


FS_TEXT = "pyxisOS H1 ext4 read-only mount\n"


# kernel/fs entries mkosi.postinst keeps (H1 keep-list).
FS_KEEP = ("erofs", "fat", "exfat", "nls", "pstore", "quota")


# Of the filesystems the probe tries, the ones the Arch kernel builds in (no
# module to remove). virtiofs needs a hypervisor's virtio-fs device, never a
# USB stick. Anything else showing up here is a kernel change to review.
FS_BUILTIN_KNOWN = ("virtiofs",)


def make_fs_stick(path: str) -> None:
    """80 MiB GPT: partition 1 ext4 (FS_EXT4_UUID, HELLO.TXT), partition 2
    ext2 (FS_EXT2_UUID). Both 32 MiB, Linux filesystem type."""
    for tool in ("mkfs.ext4", "sfdisk"):
        if shutil.which(tool) is None:
            die_env(f"the fs test needs {tool} on the host (e2fsprogs / util-linux)")
    mib = 1024 * 1024
    work = os.path.dirname(path)
    with open(path, "wb") as f:
        f.truncate(80 * mib)
    linux = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
    layout = (f"label: gpt\nstart=2048, size=65536, type={linux}\n"
              f"start=67584, size=65536, type={linux}\n")
    subprocess.run(["sfdisk", "--quiet", path], input=layout.encode(),
                   check=True, stdout=subprocess.DEVNULL)
    src = os.path.join(work, "fs-ext4-root")
    shutil.rmtree(src, ignore_errors=True)
    os.mkdir(src)
    with open(os.path.join(src, "HELLO.TXT"), "w", encoding="ascii") as f:
        f.write(FS_TEXT)
    parts = []
    for name, extra, uuid in (("ext4", ["-d", src], FS_EXT4_UUID),
                              ("ext2", ["-t", "ext2"], FS_EXT2_UUID)):
        img = os.path.join(work, f"fs-{name}.img")
        if os.path.exists(img):
            os.unlink(img)
        subprocess.run(["mkfs.ext4", "-q", "-F", "-U", uuid, "-L", f"PXV{name.upper()}",
                        *extra, img, "32M"], check=True, stdout=subprocess.DEVNULL)
        parts.append(img)
    with open(path, "r+b") as out:
        for img, sector in zip(parts, (2048, 67584)):
            out.seek(sector * 512)
            with open(img, "rb") as f:
                shutil.copyfileobj(f, out)
            os.unlink(img)
    shutil.rmtree(src, ignore_errors=True)


FS_PY = """import json, socket, sys
TEXT = "__TEXT__"
def call(req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(120)
    s.connect("/run/pyxis/sysd.sock")
    s.sendall((json.dumps(req) + chr(10)).encode())
    buf = b""
    while not buf.endswith(chr(10).encode()):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf) if buf.strip() else {}
def kv(key, value):
    print("PXV_KV " + key + "=" + str(value).replace(" ", "_"))
op = sys.argv[1]
if op == "eject":
    try:
        r = call({"op": "device_eject", "uuid": sys.argv[3]})
    except OSError as e:
        r = {"result": "oserror:" + type(e).__name__}
    kv(sys.argv[2], str(r.get("result")) + ":" + str(r.get("code", r.get("unmounted", "")))
       + ":" + str(r.get("usb_blocked", "")))
elif op == "allowed":
    devs = call({"op": "usb_storage_list"}).get("devices", [])
    hit = [d for d in devs if d.get("serial") == "pxvfs"]
    kv(sys.argv[2], ("allowed" if hit[0].get("allowed") else "blocked") if hit else "missing")
elif op == "status":
    try:
        kv(sys.argv[2], call({"op": "boot_status"}).get("result", "missing"))
    except OSError as e:
        kv(sys.argv[2], "oserror:" + type(e).__name__)
elif op == "allow":
    devs = call({"op": "usb_storage_list"}).get("devices", [])
    hit = [d for d in devs if d.get("serial") == "pxvfs"]
    r = call({"op": "usb_storage_allow", "id": hit[0]["id"]}) if hit else {}
    kv("fs_allow", r.get("result", "missing"))
elif op == "mount":
    key, uuid = sys.argv[2], sys.argv[3]
    devs = call({"op": "devices_list"}).get("devices", [])
    hit = [d for d in devs if d.get("uuid") == uuid]
    if not hit:
        kv(key, "not_listed")
        sys.exit(0)
    r = call({"op": "device_mount", "device": hit[0]["device"]})
    if r.get("result") != "mounted":
        kv(key, str(r.get("result")) + ":" + str(r.get("code", "")) + ":"
           + str(r.get("message", "")))
        sys.exit(0)
    point = r.get("mount_point", "")
    kv(key, "mounted:" + str(r.get("filesystem")))
    opts = [l.split()[3] for l in open("/proc/self/mounts") if l.split()[1] == point]
    kv(key + "_opts", opts[-1] if opts else "missing")
    try:
        with open(point + "/HELLO.TXT", encoding="ascii") as f:
            kv(key + "_read", "match" if f.read() == TEXT else "mismatch")
    except OSError as e:
        kv(key + "_read", "error:" + type(e).__name__)
"""


FS_SCRIPT = """stty -echo
cat > /run/pxv-fs.py <<'PXVFS'
__FSPY__PXVFS
sleep 3
python3 /run/pxv-fs.py allow
echo PXV_KV fs_dev=$(udevadm wait --timeout=30 /dev/disk/by-uuid/__EXT4__ /dev/disk/by-uuid/__EXT2__ >/dev/null 2>&1 && echo present || echo missing)
udevadm settle --timeout=30
python3 /run/pxv-fs.py mount fs_mount_ext4 __EXT4__
python3 /run/pxv-fs.py mount fs_mount_ext2 __EXT2__
stty echo
echo PXV_FS_DONE
"""


FS_DONE = re.compile(rb"[\r\n]PXV_FS_DONE")


FS_KV = ("fs_allow", "fs_dev", "fs_mount_ext4", "fs_mount_ext4_opts",
         "fs_mount_ext4_read", "fs_mount_ext2")


def run_fs(vm: "VM", kv: dict[str, str], artifacts: str) -> bool:
    """H1: hot-plug the ext4/ext2 stick and ask sysd to mount both."""
    if vm.qmp is None:
        return False
    stick = os.path.join(artifacts, "fs-stick.img")
    make_fs_stick(stick)
    # Writable at the QEMU level (a fresh copy every run): a write-protected
    # stick reads ro=1 whatever pyxisOS does, which would make the M8 checks
    # on this stick (udev BLKROSET at plug-in, restored after a sysd restart)
    # pass or fail for the wrong reason. pyxisOS still mounts it read-only.
    try:
        vm.qmp.command("blockdev-add", **{
            "node-name": "pxfs", "driver": "raw", "read-only": False,
            "file": {"driver": "file", "filename": stick, "read-only": False}})
        vm.qmp.command("device_add", driver="usb-storage", bus="xhci.0",
                       drive="pxfs", id="pxfsdev", serial="pxvfs",
                       removable=True)
    except QmpError as e:
        log(f"  filesystem stick hot-plug failed: {e}")
        return False
    log("  ext4 + ext2 stick plugged in; sysd mounts one, refuses the other")
    script = (FS_SCRIPT.replace("__FSPY__", FS_PY.replace("__TEXT__", FS_TEXT.rstrip("\n") + "\\n"))
              .replace("__EXT4__", FS_EXT4_UUID).replace("__EXT2__", FS_EXT2_UUID))
    start = len(vm.console.raw())
    vm.console.send_paced(script)
    try:
        vm.console.expect(FS_DONE, timeout=240, from_pos=start)
    except TimeoutError:
        log("  PXV_FS_DONE never appeared")
        return False
    out = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
    kv.update({k: v for k, v in out.items() if k in FS_KV})
    return all(k in kv for k in ("fs_allow", "fs_mount_ext4", "fs_mount_ext2"))


def eval_fs_tests(report: Report, kv: dict[str, str], ran: bool) -> None:
    """H1: only vault filesystems reach the kernel."""
    group = "fs"
    kdirs = [d for d in kv.get("fs_kdirs", "").split(",") if d]
    extra = [d for d in kdirs if d not in FS_KEEP]
    report.add(group, "the image ships only vault filesystem modules", "H1",
               "fat" in kdirs and "exfat" in kdirs and not extra,
               f"kernel/fs: {','.join(kdirs) or 'none'}; unexpected: "
               f"{','.join(extra) or 'none'}")
    report.add(group, "no other filesystem module can load", "H1",
               kv.get("fs_kmod") == "" and kv.get("fs_kmod_control") == "yes",
               f"loadable modules found: {kv.get('fs_kmod') or 'none'} "
               f"(control vfat+exfat: {kv.get('fs_kmod_control', '?')})")
    builtin = [m for m in kv.get("fs_kbuiltin", "").split(",") if m]
    # A modules.builtin that could not be read would hide every built-in
    # driver: require a plausible line count.
    lines = int(kv.get("fs_builtin_lines", "0") or 0)
    report.add(group, "no unexpected filesystem is built into the kernel", "H1",
               lines >= 50
               and not [m for m in builtin if m not in FS_BUILTIN_KNOWN],
               f"built in: {','.join(builtin) or 'none'} "
               f"(known: {','.join(FS_BUILTIN_KNOWN)}; "
               f"modules.builtin lines: {lines})")
    report.add(group, "udev does not hand btrfs devices to the kernel", "H1",
               kv.get("fs_btrfs_rules") == "0",
               f"64-btrfs rules found: {kv.get('fs_btrfs_rules', '?')}")
    if not ran:
        report.add(group, "filesystem stick steps completed (harness check)", "H1",
                   False, "see logs/probe-serial.log for PXV_FS")
    opts = kv.get("fs_mount_ext4_opts", "").split(",")
    report.add(group, "an ext4 partition mounts read-only and can be read", "LAW-03.3",
               kv.get("fs_mount_ext4") == "mounted:ext4"
               and kv.get("fs_mount_ext4_read") == "match"
               and all(o in opts for o in ("ro", "nosuid", "nodev", "noexec")),
               f"allow={kv.get('fs_allow', '?')}, dev={kv.get('fs_dev', '?')}, "
               f"mount={kv.get('fs_mount_ext4', '?')}, "
               f"opts={kv.get('fs_mount_ext4_opts', '?')}, "
               f"read={kv.get('fs_mount_ext4_read', '?')}")
    ext2 = kv.get("fs_mount_ext2", "")
    report.add(group, "an ext2 partition is refused (not on the allowlist)", "H1",
               ext2.startswith("error:unsupported:filesystem_is_not_on_the"),
               f"mount={ext2 or '?'}")


# M6: sysd dies while a stick is mounted. Runs after the vault test (on its
# second boot) and before the detach test, with the H1 ext4 stick still
# plugged in. Expected: the UI is stopped with sysd (BindsTo=), the new sysd
# finds the mount it does not know about and runs the panic-lock teardown
# before it reports ready, then starts the UI again.
CRASH_SCRIPT = r"""stty -echo
cat > /run/pxv-fs.py <<'PXVFS'
__FSPY__PXVFS
python3 /run/pxv-fs.py allow
udevadm wait --timeout=30 /dev/disk/by-uuid/__EXT4__ >/dev/null 2>&1
udevadm settle --timeout=30
python3 /run/pxv-fs.py mount eject_mount __EXT4__
EINV=$(systemctl show -p InvocationID --value pyxis-ui.service):$(systemctl show -p NRestarts --value pyxis-sysd.service)
python3 /run/pxv-fs.py allowed eject_allowed_before
python3 /run/pxv-fs.py eject eject_first __EXT4__
echo PXV_KV eject_units=$(systemctl list-units --plain --no-legend --state=active 'run-pyxis-mounts-*.mount' | cut -d' ' -f1 | tr '\n' ',')
echo PXV_KV eject_mounted=$(findmnt -rn -o TARGET /run/pyxis/mounts/__EXT4__ 2>/dev/null | wc -l)
python3 /run/pxv-fs.py allowed eject_allowed_after
python3 /run/pxv-fs.py eject eject_second __EXT4__
python3 /run/pxv-fs.py eject eject_bad ../etc
echo PXV_KV eject_same=$([ "$(systemctl show -p InvocationID --value pyxis-ui.service):$(systemctl show -p NRestarts --value pyxis-sysd.service)" = "$EINV" ] && echo yes || echo no)
python3 /run/pxv-fs.py allow
udevadm wait --timeout=30 /dev/disk/by-uuid/__EXT4__ >/dev/null 2>&1
udevadm settle --timeout=30
python3 /run/pxv-fs.py mount crash_mount __EXT4__
echo PXV_KV crash_units_before=$(systemctl list-units --plain --no-legend --state=active 'run-pyxis-mounts-*.mount' | cut -d' ' -f1 | tr '\n' ',')
INV=$(systemctl show -p InvocationID --value pyxis-ui.service)
NR=$(systemctl show -p NRestarts --value pyxis-sysd.service)
echo PXV_KV crash_before=$INV:$NR
systemctl kill -s KILL pyxis-sysd.service
for i in $(seq 1 90); do
  sleep 1
  [ "$(systemctl show -p NRestarts --value pyxis-sysd.service)" != "$NR" ] || continue
  [ "$(systemctl is-active pyxis-sysd.service)" = active ] || continue
  [ "$(systemctl is-active pyxis-ui.service)" = active ] || continue
  [ "$(systemctl show -p InvocationID --value pyxis-ui.service)" != "$INV" ] && break
done
echo PXV_KV crash_after=$(systemctl show -p InvocationID --value pyxis-ui.service):$(systemctl show -p NRestarts --value pyxis-sysd.service):$(systemctl is-active pyxis-sysd.service):$(systemctl is-active pyxis-ui.service)
echo PXV_KV crash_units_after=$(systemctl list-units --plain --no-legend --state=active 'run-pyxis-mounts-*.mount' | cut -d' ' -f1 | tr '\n' ',')
echo PXV_KV crash_recovered=$(journalctl -b -u pyxis-sysd.service -o cat --no-pager | python3 -c 'import sys; print(sum("survived a restart" in l for l in sys.stdin))')
python3 /run/pxv-fs.py status crash_status
python3 /run/pxv-fs.py allow
udevadm wait --timeout=30 /dev/disk/by-uuid/__EXT4__ >/dev/null 2>&1
udevadm settle --timeout=30
BD=$(readlink -f /dev/disk/by-uuid/__EXT4__)
echo PXV_KV blkro_added=$(cat /sys/class/block/${BD##*/}/ro 2>/dev/null || echo none)
blockdev --setrw "$BD"
echo PXV_KV blkro_cleared=$(cat /sys/class/block/${BD##*/}/ro 2>/dev/null || echo none)
INV=$(systemctl show -p InvocationID --value pyxis-ui.service)
NR=$(systemctl show -p NRestarts --value pyxis-sysd.service)
systemctl kill -s KILL pyxis-sysd.service
for i in $(seq 1 90); do
  sleep 1
  [ "$(systemctl show -p NRestarts --value pyxis-sysd.service)" != "$NR" ] || continue
  [ "$(systemctl is-active pyxis-sysd.service)" = active ] || continue
  [ "$(systemctl is-active pyxis-ui.service)" = active ] || continue
  [ "$(systemctl show -p InvocationID --value pyxis-ui.service)" != "$INV" ] && break
done
echo PXV_KV blkro_restart=$(systemctl is-active pyxis-sysd.service):$(cat /sys/class/block/${BD##*/}/ro 2>/dev/null || echo none)
stty echo
echo PXV_CRASH_DONE
"""


CRASH_DONE = re.compile(rb"[\r\n]PXV_CRASH_DONE")


CRASH_KV = ("eject_mount", "eject_allowed_before", "eject_first", "eject_units",
            "eject_mounted", "eject_allowed_after", "eject_second", "eject_bad",
            "eject_same", "crash_mount", "crash_units_before", "crash_before", "crash_after",
            "crash_units_after", "crash_recovered", "crash_status", "blkro_added",
            "blkro_cleared", "blkro_restart")


def run_sysd_crash(vm: "VM", kv: dict[str, str]) -> bool:
    """M6: kill sysd with a stick mounted; it must clean up and bring the UI back."""
    log("  killing pyxis-sysd with the ext4 stick mounted (M6)")
    script = (CRASH_SCRIPT.replace("__FSPY__", FS_PY.replace("__TEXT__", FS_TEXT.rstrip("\n") + "\\n"))
              .replace("__EXT4__", FS_EXT4_UUID))
    start = len(vm.console.raw())
    vm.console.send_paced(script)
    try:
        vm.console.expect(CRASH_DONE, timeout=240, from_pos=start)
    except TimeoutError:
        log("  PXV_CRASH_DONE never appeared")
        return False
    out = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
    kv.update({k: v for k, v in out.items() if k in CRASH_KV})
    return all(k in kv for k in ("crash_before", "crash_after", "crash_units_after"))


def eval_sysd_crash(report: Report, kv: dict[str, str], ran: bool) -> None:
    group = "lifecycle"
    if not ran:
        report.add(group, "sysd crash steps completed (harness check)", "M6", False,
                   "see logs/probe-serial.log for PXV_CRASH")
        return
    report.add(group, "eject: a stick is mounted and allowed first (control)", "M8",
               kv.get("eject_mount") == "mounted:ext4"
               and kv.get("eject_allowed_before") == "allowed",
               f"mount={kv.get('eject_mount', '?')}, usbguard={kv.get('eject_allowed_before', '?')}")
    report.add(group, "eject unmounts the volume and blocks the stick again", "M8",
               kv.get("eject_first") == "ejected:True:True"
               and kv.get("eject_units", "x") == "" and kv.get("eject_mounted") == "0"
               and kv.get("eject_allowed_after") == "blocked",
               f"reply={kv.get('eject_first', '?')}, active mounts="
               f"{kv.get('eject_units', '?') or 'none'}, findmnt={kv.get('eject_mounted', '?')}, "
               f"usbguard={kv.get('eject_allowed_after', '?')}")
    report.add(group, "a second eject is a no-op; a bad volume id is refused", "M8",
               kv.get("eject_second") == "ejected:False:False"
               and kv.get("eject_bad", "").startswith("error:invalid_request"),
               f"second={kv.get('eject_second', '?')}, bad={kv.get('eject_bad', '?')}")
    report.add(group, "eject is not a panic lock (UI and sysd untouched)", "M8",
               kv.get("eject_same") == "yes", f"same InvocationID/NRestarts: "
               f"{kv.get('eject_same', '?')}")
    before = [u for u in kv.get("crash_units_before", "").split(",") if u]
    report.add(group, "a stick is mounted through sysd before the crash (control)",
               "M6", kv.get("crash_mount") == "mounted:ext4" and len(before) == 1,
               f"mount={kv.get('crash_mount', '?')}, units={before}")
    inv0, _, nr0 = kv.get("crash_before", ":").partition(":")
    after = kv.get("crash_after", "").split(":")
    restarted = (len(after) == 4 and after[2] == "active" and after[3] == "active"
                 and after[1] != nr0)
    report.add(group, "a killed sysd is restarted and the UI runs again", "M6",
               restarted, f"after: {kv.get('crash_after', '?')} (sysd restarts before: {nr0})")
    report.add(group, "the UI was stopped with sysd and started anew (BindsTo=)", "M6",
               restarted and bool(inv0) and after[0] != inv0,
               f"InvocationID {inv0 or '?'} -> {after[0] if after else '?'}")
    after_units = [u for u in kv.get("crash_units_after", "?").split(",") if u]
    report.add(group, "the new sysd tears down the mount it inherited", "M6",
               "crash_units_after" in kv and not after_units
               and kv.get("crash_recovered", "0") not in ("0", ""),
               f"active mounts after: {','.join(after_units) or 'none'}, "
               f"recovery log lines: {kv.get('crash_recovered', '?')}")
    report.add(group, "the restarted sysd answers", "M6",
               kv.get("crash_status") == "boot_status",
               f"boot_status: {kv.get('crash_status', '?')}")
    report.add(group, "a stick allowed again comes up read-only (udev BLKROSET rule)",
               "M8", kv.get("blkro_added") == "1",
               f"ro flag after allow: {kv.get('blkro_added', '?')}")
    report.add(group, "a sysd restarted after dying with a volume's read-only flag "
                      "cleared sets it again before serving", "M8",
               kv.get("blkro_cleared") == "0" and kv.get("blkro_restart") == "active:1",
               f"cleared by hand: {kv.get('blkro_cleared', '?')}, after kill and "
               f"restart: {kv.get('blkro_restart', '?')}")
