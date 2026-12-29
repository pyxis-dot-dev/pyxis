"""Guest-side shell and Python probe scripts (networking, hardening, panic) and stick builders."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess

from .common import SCRIPTS_DIR, die_env


# --------------------------------------------------------------------------
# Guest-side probe script (runs in the debug shell on ttyS0)
# --------------------------------------------------------------------------


# Diagnostics for a crashing UI (--ui-debug). A runtime drop-in under /run
# only (the shipped unit is not changed) turns on GLib and glycin debug output
# and stops restarts, then dumps everything the `pyxis` user logged (also
# what a process outside the unit would log; since M1 there should be none).
UI_DEBUG_SCRIPT = """D=/run/systemd/system/pyxis-ui.service.d; mkdir -p $D
printf '[Service]\\nEnvironment=G_MESSAGES_DEBUG=all RUST_LOG=glycin_core=debug\\nRestart=no\\n' > $D/50-debug.conf
systemctl daemon-reload; systemctl stop pyxis-ui.service; systemctl reset-failed pyxis-ui.service; systemctl start pyxis-ui.service; sleep 30
echo PXV_UIDBG1_BEGIN
systemctl is-active pyxis-ui.service; systemctl show -p Result,ExecMainStatus pyxis-ui.service
journalctl -b _UID=$(id -u pyxis) --no-pager -o short-monotonic -n 150
find /run/pyxis-ui -maxdepth 4 2>&1 | head -40
echo PXV_UIDBG1_END
"""


# Test 7 (C1 + F4). Talks to sysd.sock with python3 from the image (bash has no
# AF_UNIX client). The stick is made by make_usb_stick(): FAT volume id
# 1234-ABCD, one file HELLO.TXT, no partition table (a "superfloppy", as many
# real sticks are). Every process owned by pyxis before the lock must be gone
# afterwards (LAW-07.4 b), including the PAM user manager (M1).
STICK_UUID = "1234-ABCD"


STICK_TEXT = "pxv-stick-ok"


# The probe boots from one stick holding pyxisOS and a vault partition, made
# by scripts/make-stick.sh (LAW-03.6); this file sits in its vault partition.
SAME_STICK_TEXT = "pxv-same-stick-ok"


# H6: run a program in the UI's mount namespace as `pyxis`. That namespace
# is noexec outside cage, /opt/pyxis and /usr/lib, so the program is opened
# in the host namespace first and run from that fd (fexecve: the noexec check
# is the host mount's). The UI itself has no such fds. An fd of the gate's
# vault CLI is passed on as PXV_CLI_FD for programs that run it in turn.
# Usage: python3 pxv-uienter.py <ui pid> <absolute program path> [args...]
UI_ENTER_PY = """import os, pwd, sys
pid, argv = int(sys.argv[1]), sys.argv[2:]
pw = pwd.getpwnam("pyxis")
prog = os.open(argv[0], os.O_RDONLY)
if os.path.exists("/run/pxv-cli/pyxis"):
    cli = os.open("/run/pxv-cli/pyxis", os.O_RDONLY)
    os.set_inheritable(cli, True)
    os.environ["PXV_CLI_FD"] = str(cli)
os.setns(os.open("/proc/%d/ns/mnt" % pid, os.O_RDONLY), os.CLONE_NEWNS)
os.chdir("/")
os.setgroups([pw.pw_gid])
os.setgid(pw.pw_gid)
os.setuid(pw.pw_uid)
os.execve(prog, argv, os.environ)
"""


PANIC_SCRIPT = """cat > /run/pxv-uienter.py <<'PXVUE'
__UI_ENTER__PXVUE
cat > /run/pxv-sysd.py <<'PXVPY'
import json, socket, sys
def call(req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(120)
    s.connect("/run/pyxis/sysd.sock")
    s.sendall((json.dumps(req) + "\\n").encode())
    buf = b""
    while not buf.endswith(b"\\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf) if buf.strip() else {}
def word(value):
    return str(value).replace(" ", "_")
def stick(serial):
    devs = call({"op": "usb_storage_list"}).get("devices", [])
    hit = [d for d in devs if d.get("serial") == serial]
    return hit[0] if hit else None
def state(dev):
    return "missing" if dev is None else ("allowed" if dev["allowed"] else "blocked")
if sys.argv[1] == "usb":
    print("PXV_DIAG usb_list=" + json.dumps(call({"op": "usb_storage_list"})))
    dev = stick("pxvstick")
    print("PXV_KV usb_stick_before=" + state(dev))
    print("PXV_KV usb_boot_state=" + state(stick("pxvboot")))
    open("/run/pxv-stick-id", "w").write(str(dev["id"]) if dev else "0")
elif sys.argv[1] == "allow":
    r = call({"op": "usb_storage_allow", "id": int(sys.argv[2])})
    print("PXV_KV usb_allow_result=" + word(r.get("result")) + ":" + word(r.get("message", "")))
elif sys.argv[1] == "state":
    print("PXV_KV usb_stick_" + sys.argv[2] + "=" + state(stick("pxvstick")))
    print("PXV_KV usb_boot_" + sys.argv[2] + "=" + state(stick("pxvboot")))
elif sys.argv[1] == "boot":
    dev = stick("pxvboot")
    r = call({"op": "usb_storage_allow", "id": dev["id"]}) if dev else {}
    print("PXV_KV same_allow=" + word(r.get("result")) + ":" + word(r.get("message", "")))
elif sys.argv[1] == "same":
    disk, esp, vault = sys.argv[2:5]
    listing = call({"op": "devices_list"}).get("devices", [])
    on = [d["device"] + ":" + str(d.get("filesystem")) for d in listing
          if d["device"].startswith(disk)] if disk != "/dev/" else []
    print("PXV_KV same_listed=" + (",".join(on) or "none"))
    r = call({"op": "device_mount", "device": esp}) if esp else {}
    print("PXV_KV same_esp_mount=" + word(r.get("result")) + ":" + word(r.get("message", "")))
    r = call({"op": "device_mount", "device": disk}) if disk != "/dev/" else {}
    print("PXV_KV same_disk_mount=" + word(r.get("result")) + ":" + word(r.get("message", "")))
    r = call({"op": "device_mount", "device": vault}) if vault else {}
    point = r.get("mount_point", "")
    print("PXV_KV same_vault_mount=" + word(r.get("result")) + ":" + word(r.get("message", "")))
    opts = "none"
    for line in open("/proc/self/mountinfo"):
        f = line.split()
        if point and f[4] == point:
            opts = f[5]
    print("PXV_KV same_vault_opts=" + opts)
    try:
        print("PXV_KV same_vault_content=" + word(open(point + "/PXVAULT.TXT").read().strip()))
    except OSError:
        print("PXV_KV same_vault_content=none")
elif sys.argv[1] == "mount":
    listing = call({"op": "devices_list"})
    print("PXV_DIAG devices_list=" + json.dumps(listing))
    devs = listing.get("devices", [])
    hit = [d for d in devs if d.get("filesystem") == "vfat"]
    print("PXV_KV mnt_dev=" + (hit[0]["device"] if hit else "none"))
    r = call({"op": "device_mount", "device": hit[0]["device"]}) if hit else {}
    print("PXV_KV mnt_result=" + word(r.get("result")) + ":" + word(r.get("message", "")))
    print("PXV_KV mnt_point=" + word(r.get("mount_point", "none")))
else:
    r = call({"op": "panic_lock"})
    print("PXV_KV panic_result=" + word(r.get("result")))
    fails = [f["step"] + ":" + word(f["message"]) for f in r.get("failures", [])]
    print("PXV_KV panic_failures=" + ",".join(fails))
PXVPY
echo PXV_KV usbguard_state=$(systemctl is-active usbguard.service usbguard-dbus.service | tr '\n' ',')
python3 /run/pxv-sysd.py usb
SID=$(cat /run/pxv-stick-id)
echo PXV_KV usb_pyxis_allow=$(runuser -u pyxis -- busctl call org.usbguard1 /org/usbguard1/Devices org.usbguard.Devices1 applyDevicePolicy uub $SID 0 false >/dev/null 2>&1 && echo yes || echo no)
python3 /run/pxv-sysd.py state after_pyxis
python3 /run/pxv-sysd.py allow $SID
echo PXV_KV usb_dev_after_allow=$(udevadm wait --timeout=30 /dev/disk/by-uuid/__UUID__ >/dev/null 2>&1 && echo present || echo missing)
python3 /run/pxv-sysd.py mount
MP=/run/pyxis/mounts/__UUID__
echo PXV_KV mnt_host_opts=$(findmnt -rn -o OPTIONS --mountpoint $MP 2>/dev/null || echo none)
echo PXV_KV mnt_host_src=$(findmnt -rn -o SOURCE --mountpoint $MP 2>/dev/null || echo none)
echo PXV_KV mnt_content=$(cat $MP/HELLO.TXT 2>/dev/null || echo none)
echo PXV_KV mnt_dir_stat=$(stat -c '%U:%G:%a' $MP 2>/dev/null || echo missing)
UIPID=$(systemctl show -p MainPID --value pyxis-ui.service 2>/dev/null)
echo PXV_KV mnt_ui_opts=$(findmnt -N $UIPID -rn -o OPTIONS --mountpoint $MP 2>/dev/null || echo none)
echo PXV_KV mnt_ui_read=$(python3 /run/pxv-uienter.py $UIPID /usr/bin/cat $MP/HELLO.TXT 2>/dev/null || echo none)
echo PXV_KV mnt_ui_write=$(python3 /run/pxv-uienter.py $UIPID /usr/bin/touch $MP/pxv-write 2>/dev/null && echo yes || echo no)
# One stick for pyxisOS and a vault (LAW-03.6): allow the boot stick, made by
# scripts/make-stick.sh; only its vault partition may be listed or mounted.
python3 /run/pxv-sysd.py boot
echo PXV_KV same_dev=$(udevadm wait --timeout=30 /dev/disk/by-label/PYXISVAULT /dev/disk/by-partuuid/$DATA_UUID >/dev/null 2>&1 && echo present || echo missing)
BDISK=/dev/$(lsblk -no PKNAME "$(readlink -e /dev/disk/by-partuuid/$DATA_UUID)" 2>/dev/null)
ESP=$(lsblk -rnpo NAME,PARTTYPE $BDISK 2>/dev/null | while read -r n t; do [ "$t" = c12a7328-f81f-11d2-ba4b-00a0c93ec93b ] && echo $n; done)
python3 /run/pxv-sysd.py same $BDISK "$ESP" "$(readlink -e /dev/disk/by-label/PYXISVAULT)"
touch /run/pyxis/scratch/pxv-marker
echo PXV_KV panic_marker_before=$(ls -A /run/pyxis/scratch 2>/dev/null | wc -l)
# "The UI's processes" are all processes owned by pyxis: since M1 they all
# sit in the unit's cgroup (gate check), but any that did not must die too.
PXUID=$(id -u pyxis)
OLD=""
for d in /proc/[0-9]*; do [ "$(stat -c %u $d 2>/dev/null)" = "$PXUID" ] && OLD="$OLD ${d##*/}"; done
echo PXV_KV panic_old_count=$(echo $OLD | wc -w)
python3 /run/pxv-sysd.py panic
sleep 8
ALIVE=0; SURV=""; for q in $OLD; do [ -d /proc/$q ] && ALIVE=$((ALIVE+1)) && SURV="$SURV,$(cat /proc/$q/comm 2>/dev/null)"; done
echo PXV_KV panic_old_alive=$ALIVE
echo PXV_KV panic_survivors=${SURV#,}
echo PXV_KV panic_mount_after=$(findmnt -rn -o TARGET --mountpoint $MP >/dev/null 2>&1 && echo present || echo gone)
echo PXV_KV panic_mount_units=$(systemctl list-units --all --plain --no-legend 'run-pyxis-mounts-*' 'run-pyxis-vaults-*' 'run-pyxis-staging-*' 2>/dev/null | wc -l)
echo PXV_KV panic_scratch_entries=$(ls -A /run/pyxis/scratch 2>/dev/null | wc -l)
echo PXV_KV panic_scratch_opts=$(findmnt -rn -o OPTIONS --mountpoint /run/pyxis/scratch 2>/dev/null || echo none)
echo PXV_KV panic_scratch_stat=$(stat -c '%U:%G:%a' /run/pyxis/scratch 2>/dev/null || echo missing)
echo PXV_KV panic_ui_state=$(systemctl is-active pyxis-ui.service 2>/dev/null)
NEWPID=$(systemctl show -p MainPID --value pyxis-ui.service 2>/dev/null)
echo PXV_KV panic_ui_ns_mount=$(findmnt -N $NEWPID -rn --mountpoint $MP >/dev/null 2>&1 && echo present || echo gone)
echo PXV_KV panic_ui_ns_scratch=$(python3 /run/pxv-uienter.py $NEWPID /usr/bin/ls -A /run/pyxis/scratch 2>/dev/null | wc -l)
echo PXV_KV panic_sysd_state=$(systemctl is-active pyxis-sysd.service 2>/dev/null)
echo PXV_KV panic_sysd_restarts=$(systemctl show -p NRestarts --value pyxis-sysd.service 2>/dev/null)
python3 /run/pxv-sysd.py state after_panic
""".replace("__UUID__", STICK_UUID)


# H3, H4, M4, M7, L1 and H5 (static half), measured in the probe boot.
HARDEN_SCRIPT = """cat > /run/pxv-harden.py <<'PXVHD'
import glob, os, pwd, subprocess, time
def kv(k, v):
    print("PXV_KV " + k + "=" + str(v))
def run(*a):
    try:
        return subprocess.run(list(a), capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return subprocess.CompletedProcess(list(a), 127, "", "")
# H3: opening /dev/rfkill loads rfkill; udev then applies its rules.
try:
    os.close(os.open("/dev/rfkill", os.O_RDONLY))
    kv("rfkill_root_open", "ok")
except OSError as e:
    kv("rfkill_root_open", "errno" + str(e.errno))
run("udevadm", "settle", "--timeout=10")
try:
    kv("rfkill_default_state", open("/sys/module/rfkill/parameters/default_state").read().strip())
except OSError:
    kv("rfkill_default_state", "none")
tags = "none"
for line in run("udevadm", "info", "-q", "property", "-n", "/dev/rfkill").stdout.splitlines():
    if line.startswith("CURRENT_TAGS="):
        tags = line.split("=", 1)[1].strip(":") or "none"
kv("rfkill_tags", tags)
pw = pwd.getpwnam("pyxis")
pid = os.fork()
if pid == 0:
    code = 2
    try:
        os.initgroups("pyxis", pw.pw_gid)
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
        os.close(os.open("/dev/rfkill", os.O_RDWR))
        code = 0
    except PermissionError:
        code = 13
    except OSError:
        code = 3
    os._exit(code)
_, st = os.waitpid(pid, 0)
kv("rfkill_pyxis_open", {0: "opened", 13: "denied", 3: "error", 2: "setup"}.get(os.waitstatus_to_exitcode(st), "?"))
# M7 / L1 / H3: masked units.
units = ("getty@tty1.service", "getty@tty2.service", "autovt@tty2.service",
         "serial-getty@ttyS0.service", "console-getty.service", "swap.target",
         "systemd-rfkill.service", "systemd-rfkill.socket")
kv("masked_units", ",".join(u + ":" + (run("systemctl", "is-enabled", u).stdout.strip() or "?") for u in units))
logins = 0
for c in glob.glob("/proc/[0-9]*/comm"):
    try:
        if open(c).read().strip() in ("agetty", "login"):
            logins += 1
    except OSError:
        pass
kv("login_procs", logins)
kv("nautovts", run("busctl", "get-property", "org.freedesktop.login1", "/org/freedesktop/login1",
                   "org.freedesktop.login1.Manager", "NAutoVTs").stdout.strip().replace(" ", ":") or "?")
kv("hostname", open("/proc/sys/kernel/hostname").read().strip())
root_pw = "?"
for line in open("/etc/shadow"):
    f = line.split(":")
    if f[0] == "root":
        root_pw = {"!": "locked", "*": "locked"}.get(f[1][:1], "empty" if f[1] == "" else "SET")
kv("root_password", root_pw)
# H4: the emulated IOMMU is used, in strict mode.
kv("iommu_units", len(os.listdir("/sys/class/iommu")) if os.path.isdir("/sys/class/iommu") else 0)
types = set()
for t in glob.glob("/sys/kernel/iommu_groups/*/type"):
    try:
        types.add(open(t).read().strip())
    except OSError:
        pass
kv("iommu_group_types", ",".join(sorted(types)) or "none")
kv("iommu_strict_log", "yes" if "TLB invalidation policy: strict mode" in run("dmesg").stdout else "no")
# H5: the verity root table panics on corruption.
table = run("dmsetup", "table", "root").stdout
kv("verity_table_panic", "yes" if "panic_on_corruption" in table else ("no" if table else "none"))
# M4: sysd sees /proc/sys read-only except drop_caches.
sysd = run("systemctl", "show", "-p", "MainPID", "--value", "pyxis-sysd.service").stdout.strip()
def writable(path):
    return run("nsenter", "-t", sysd, "-m", "--", "/usr/bin/test", "-w", path).returncode
kv("sysd_sysctl_rw", str(writable("/proc/sys/kernel/hostname")) + ":" + str(writable("/proc/sys/vm/drop_caches")))
# M1: no logind session or user manager; every pyxis process in the UI unit.
kv("login_sessions", len(run("loginctl", "list-sessions", "--no-legend").stdout.splitlines()))
kv("user_manager", (run("systemctl", "is-active", "user@" + str(pw.pw_uid) + ".service").stdout.strip() or "?")
   + "/" + (run("systemctl", "is-enabled", "user@" + str(pw.pw_uid) + ".service").stdout.strip() or "?"))
kv("seatd_state", run("systemctl", "is-active", "seatd.service").stdout.strip() or "?")
cgroups = {}
for d in glob.glob("/proc/[0-9]*"):
    try:
        if os.stat(d).st_uid != pw.pw_uid:
            continue
        cg = open(d + "/cgroup").read().strip().split("::", 1)[-1]
        cgroups[cg] = cgroups.get(cg, 0) + 1
    except OSError:
        pass
kv("pyxis_cgroups", ",".join(k + "=" + str(v) for k, v in sorted(cgroups.items())) or "none")
# S1.4: the shipped root has no shell and no script interpreter (the gate's
# own bash and python3 run from /run/pxv-gate).
names = ("sh", "bash", "rbash", "dash", "zsh", "ksh", "mksh", "fish", "busybox",
         "python", "python3", "python3.14", "perl", "lua", "luac", "luajit", "ruby",
         "tclsh", "node", "php", "guile")
kv("root_interpreters", ",".join(n for n in names if os.path.lexists("/usr/bin/" + n)
                                 or os.path.lexists("/usr/sbin/" + n)) or "none")
kv("gate_tools", ",".join(n for n in ("bash", "python3")
                          if os.access("/run/pxv-gate/" + n, os.X_OK)) or "none")
# H6: what the UI may execute, tried as pyxis inside the UI's mount namespace.
ui = run("systemctl", "show", "-p", "MainPID", "--value", "pyxis-ui.service").stdout.strip()
# A file every other service can see in /dev/shm: the UI has one of its own.
with open("/dev/shm/pxv-host", "w") as f:
    f.write("host")
os.chmod("/dev/shm/pxv-host", 0o644)
r6, w6 = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r6)
    out = []
    try:
        os.setns(os.open("/proc/" + ui + "/ns/mnt", os.O_RDONLY), os.CLONE_NEWNS)
        os.chdir("/")
        os.setgroups([pw.pw_gid])
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
        out.append("shm=" + ("shared" if os.path.exists("/dev/shm/pxv-host") else "private"))
        data = open("/usr/bin/true", "rb").read()
        dropped = ("/dev/shm/pxv-h6", "/run/pyxis-ui/pxv-h6", "/run/pyxis/scratch/pxv-h6",
                   "/tmp/pxv-h6", "/var/tmp/pxv-h6")
        written = []
        for d in dropped:
            try:
                with open(d, "wb") as f:
                    f.write(data)
                os.chmod(d, 0o755)
                written.append(d)
            except OSError:
                out.append(d + "=nowrite")
        for p in ("/usr/bin/cage", "/usr/bin/true", "/usr/bin/cat") + tuple(written):
            try:
                subprocess.run([p, "-v"] if p == "/usr/bin/cage" else [p],
                               capture_output=True, timeout=10)
                out.append(p + "=ran")
            except PermissionError:
                out.append(p + "=denied")
            except subprocess.TimeoutExpired:
                out.append(p + "=ran")
            except OSError as e:
                out.append(p + "=errno" + str(e.errno))
        for d in dropped:
            try:
                os.unlink(d)
            except OSError:
                pass
    except OSError as e:
        out.append("setup=errno" + str(e.errno))
    os.write(w6, ",".join(out).encode())
    os._exit(0)
os.close(w6)
os.waitpid(pid, 0)
kv("ui_exec", os.read(r6, 4000).decode() or "none")
# F6/B8: probes inside the UI unit's own sandbox (seccomp, address families,
# device cgroup), which setns does not carry. An ExecStartPost= line runs under
# the unit's full sandbox; a runtime drop-in adds one for a single restart.
# It also adds ExecPaths=/run/pxv-gate so the gate's python3 may run (H6
# would refuse it);
# nothing else of the unit changes.
NL = chr(10)
SBX_OUT = "/run/pyxis/scratch/pxv-sbx"
open("/run/pxv-sbx.py", "w").write(NL.join([
    "import errno, os, socket",
    "out = []",
    "for name, fam in (('inet', socket.AF_INET), ('inet6', socket.AF_INET6)):",
    "    try:",
    "        socket.socket(fam, socket.SOCK_STREAM).close()",
    "        out.append(name + '=open')",
    "    except OSError as e:",
    "        out.append(name + '=' + (errno.errorcode.get(e.errno) or str(e.errno)))",
    "for dev in ('/dev/rfkill',):",
    "    try:",
    "        os.close(os.open(dev, os.O_RDONLY))",
    "        out.append('rfkill=open')",
    "    except OSError as e:",
    "        out.append('rfkill=' + (errno.errorcode.get(e.errno) or str(e.errno)))",
    # L10: the uevent socket libinput needs opens; a write over NETLINK_ROUTE
    # (set lo up, a no-op if it were allowed) and a user namespace (the only
    # way an unprivileged process gets CAP_NET_ADMIN) are both refused.
    "import struct, sys",
    "def en(e):",
    "    return errno.errorcode.get(e) or str(e)",
    "try:",
    "    socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 15).close()",
    "    out.append('nl_uevent=open')",
    "except OSError as e:",
    "    out.append('nl_uevent=' + en(e.errno))",
    "try:",
    "    nl = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)",
    "    nl.settimeout(5)",
    "    nl.bind((0, 0))",
    "    body = struct.pack('=BBHiII', 0, 0, 0, 1, 1, 1)",
    "    nl.send(struct.pack('=IHHII', 16 + len(body), 16, 5, 1, 0) + body)",
    "    err = struct.unpack_from('=i', nl.recv(4096), 16)[0]",
    "    nl.close()",
    "    out.append('nl_route_set=' + ('ok' if err == 0 else en(-err)))",
    "except OSError as e:",
    "    out.append('nl_route_set=sock' + en(e.errno))",
    "child = os.fork()",
    "if child == 0:",
    "    try:",
    "        os.unshare(os.CLONE_NEWUSER)",
    "        os._exit(0)",
    "    except OSError as e:",
    "        os._exit(e.errno or 255)",
    "rc = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])",
    "out.append('userns=' + ('created' if rc == 0 else en(rc)))",
    "out.append('cgroup=' + open('/proc/self/cgroup').read().strip().split('::')[-1])",
    "out.append('uid=' + str(os.getuid()))",
    "open(sys.argv[1] if len(sys.argv) > 1 else '" + SBX_OUT + "', 'w').write(','.join(out))",
    ""]))
dropin = "/run/systemd/system/pyxis-ui.service.d/90-pxv-sandbox.conf"
os.makedirs(os.path.dirname(dropin), exist_ok=True)
open(dropin, "w").write(NL.join(["[Service]", "ExecPaths=/run/pxv-gate",
                                 "ExecStartPost=-/run/pxv-gate/python3 /run/pxv-sbx.py", ""]))
try:
    os.unlink(SBX_OUT)
except OSError:
    pass
run("systemctl", "daemon-reload")
run("systemctl", "restart", "pyxis-ui.service")
sbx = ""
for _ in range(60):
    try:
        sbx = open(SBX_OUT).read().strip()
        break
    except OSError:
        time.sleep(0.5)
kv("ui_sandbox", sbx or "none")
# Control: the same tests as pyxis outside the sandbox (no address-family
# filter, no device cgroup): AF_INET opens, /dev/rfkill reads.
pid = os.fork()
if pid == 0:
    try:
        os.setgroups([pw.pw_gid])
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
        os.execv("/run/pxv-gate/python3", ["python3", "/run/pxv-sbx.py"])
    finally:
        os._exit(127)
os.waitpid(pid, 0)
try:
    kv("ui_sandbox_control", open(SBX_OUT).read().strip())
except OSError:
    kv("ui_sandbox_control", "none")
run("/run/pxv-gate/python3", "/run/pxv-sbx.py", "/run/pxv-sbx-root")
try:
    kv("ui_sandbox_root", open("/run/pxv-sbx-root").read().strip())
except OSError:
    kv("ui_sandbox_root", "none")
os.unlink(dropin)
run("systemctl", "daemon-reload")
run("systemctl", "restart", "pyxis-ui.service")
for _ in range(60):
    if run("systemctl", "is-active", "pyxis-ui.service").stdout.strip() == "active":
        break
    time.sleep(0.5)
time.sleep(5)
# H2: sysd answers root, and pyxis only from the UI unit's cgroup. This
# process is root in the debug shell's cgroup; a forked pyxis child is not.
import json, socket
def ask_sysd():
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect("/run/pyxis/sysd.sock")
    try:
        s.sendall(json.dumps({"op": "boot_status"}).encode() + bytes([10]))
    except BrokenPipeError:
        # sysd refuses before reading and closes; its reply is still queued.
        pass
    reply = json.loads(s.makefile().readline() or "{}")
    return str(reply.get("result")) + ":" + str(reply.get("code", "-"))
try:
    kv("sysd_peer_root", ask_sysd())
except (OSError, ValueError):
    kv("sysd_peer_root", "error")
r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r)
    try:
        os.initgroups("pyxis", pw.pw_gid)
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
        out = ask_sysd()
    except (OSError, ValueError) as e:
        out = "oserror:" + type(e).__name__
    os.write(w, out.encode())
    os._exit(0)
os.close(w)
os.waitpid(pid, 0)
kv("sysd_peer_pyxis", os.read(r, 200).decode() or "none")
# M2: the kernel's USB default and the usbguard policy actually loaded.
try:
    kv("usb_authorized_default", open("/sys/module/usbcore/parameters/authorized_default").read().strip())
except OSError:
    kv("usb_authorized_default", "missing")
try:
    rules = [l.strip() for l in open("/etc/usbguard/rules.conf").read().splitlines()
             if l.strip() and not l.strip().startswith("#")]
except OSError:
    rules = []
kv("usb_rules", "|".join(rules) or "none")
# M2 / M3 / M6 / L6 / L3: how the UI and sysd units are wired.
def prop(unit, name):
    return run("systemctl", "show", "-p", name, "--value", unit).stdout.strip()
for key, unit, name in (("ui_binds_to", "pyxis-ui.service", "BindsTo"),
                        ("ui_requires", "pyxis-ui.service", "Requires"),
                        ("ui_after", "pyxis-ui.service", "After"),
                        ("sysd_type", "pyxis-sysd.service", "Type")):
    kv(key, ",".join(prop(unit, name).split()) or "none")
kv("ui_output", prop("pyxis-ui.service", "StandardOutput") + "/" + prop("pyxis-ui.service", "StandardError"))
kv("usb_fw_states", run("systemctl", "is-active", "usbguard.service").stdout.strip() + "/"
   + run("systemctl", "is-active", "nftables.service").stdout.strip())
# L3: nothing any pyxis process printed reached the journal this boot.
kv("pyxis_journal_lines", len(run("journalctl", "-b", "_UID=" + str(pw.pw_uid), "-o", "cat",
                                  "--no-pager", "-q").stdout.splitlines()))
# Control: the same query for root returns lines, so 0 above is not a failed query.
kv("root_journal_lines", len(run("journalctl", "-b", "_UID=0", "-o", "cat", "--no-pager",
                                 "-q", "-n", "50").stdout.splitlines()))
# N4: unused root services are masked, and polkit refuses pyxis even the
# actions systemd grants any local user. Control: the same actions for a
# process of `nobody` (also no session) are granted, so the refusal comes
# from the pyxisOS rule, not from polkit being down.
kv("n4_unmasked", ",".join(u for u in __N4_MASKED__
                           if not run("systemctl", "is-enabled", u).stdout.strip().startswith("masked")) or "none")
def pk(pid):
    return ",".join(str(run("pkcheck", "--action-id", a, "--process", str(pid)).returncode)
                    for a in __N4_ACTIONS__)
# The F6 sandbox probe above restarts the UI: ask for its current main PID.
ui_now = run("systemctl", "show", "-p", "MainPID", "--value", "pyxis-ui.service").stdout.strip()
kv("pk_pyxis", pk(ui_now) if ui_now.isdigit() and ui_now != "0" else "no_ui")
try:
    other = subprocess.Popen(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
                              "--", "sleep", "120"])
    time.sleep(1)
    kv("pk_nobody", pk(other.pid))
    other.kill()
    other.wait()
except OSError as e:
    kv("pk_nobody", "error:" + type(e).__name__)
# R1: the RAM-backed areas, against this PC's memory.
mem_kib = 0
for line in open("/proc/meminfo"):
    if line.startswith("MemTotal:"):
        mem_kib = int(line.split()[1])
sizes = []
for where in ("/run/pyxis/scratch", "/tmp", "/var/tmp", "/var/lib"):
    try:
        st = os.statvfs(where)
        sizes.append(where + ":" + str(st.f_blocks * st.f_frsize // 1024))
    except OSError:
        sizes.append(where + ":none")
kv("r1_memtotal_kib", mem_kib)
kv("r1_tmpfs_kib", ",".join(sizes))
PXVHD
python3 /run/pxv-harden.py
"""


PANIC_SCRIPT = PANIC_SCRIPT.replace("__UI_ENTER__", UI_ENTER_PY)


HARDEN_KV = (
    "rfkill_root_open", "rfkill_default_state", "rfkill_tags", "rfkill_pyxis_open",
    "masked_units", "login_procs", "nautovts", "hostname", "root_password",
    "iommu_units", "iommu_group_types", "iommu_strict_log", "verity_table_panic",
    "sysd_sysctl_rw", "login_sessions", "user_manager", "seatd_state",
    "pyxis_cgroups", "sysd_peer_root", "sysd_peer_pyxis", "ui_exec",
    "ui_sandbox", "ui_sandbox_control", "ui_sandbox_root", "root_interpreters", "gate_tools",
    "usb_authorized_default", "usb_rules", "ui_binds_to", "ui_requires", "ui_after",
    "sysd_type", "ui_output", "usb_fw_states", "pyxis_journal_lines", "root_journal_lines", "n4_unmasked",
    "pk_pyxis", "pk_nobody", "r1_memtotal_kib", "r1_tmpfs_kib",
)


# Configure the QEMU e1000 NIC over rtnetlink (stdlib only) so the image does
# not need systemd-networkd/systemd-resolved just to run the LAW-05.1 egress
# proof. Message builders are pure functions exercised by --self-test.
NETCFG_PY = r"""import errno, os, socket, struct, sys, time

NETLINK_ROUTE = 0
NLM_F_REQUEST = 0x01
NLM_F_ACK = 0x04
NLM_F_REPLACE = 0x100
NLM_F_CREATE = 0x400
NLMSG_ERROR = 2

RTM_NEWLINK = 16
RTM_NEWADDR = 20
RTM_NEWROUTE = 24

IFF_UP = 1
IFA_ADDRESS = 1
IFA_LOCAL = 2

RT_TABLE_MAIN = 254
RTPROT_STATIC = 4
RT_SCOPE_UNIVERSE = 0
RTN_UNICAST = 1
RTA_OIF = 4
RTA_GATEWAY = 5


def nlmsg_align(n):
    return (n + 3) & ~3


def build_rta(rta_type, payload):
    rta_len = 4 + len(payload)
    pad = (-rta_len) & 3
    return struct.pack("=HH", rta_len, rta_type) + payload + bytes(pad)


def build_nlmsg(msg_type, flags, seq, pid, body):
    msg_len = 16 + len(body)
    pad = (-msg_len) & 3
    return struct.pack("=IHHII", msg_len, msg_type, flags, seq, pid) + body + bytes(pad)


def build_link_up(ifindex, seq=1, pid=0):
    body = struct.pack("=BBHiII", socket.AF_UNSPEC, 0, 0, ifindex, IFF_UP, IFF_UP)
    return build_nlmsg(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq, pid, body)


def build_addr_add(ifindex, addr, prefixlen, seq=2, pid=0):
    ip = socket.inet_aton(addr)
    body = (
        struct.pack("=BBBBI", socket.AF_INET, prefixlen, 0, RT_SCOPE_UNIVERSE, ifindex)
        + build_rta(IFA_LOCAL, ip)
        + build_rta(IFA_ADDRESS, ip)
    )
    flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    return build_nlmsg(RTM_NEWADDR, flags, seq, pid, body)


def build_default_route(ifindex, gateway, seq=3, pid=0):
    gw = socket.inet_aton(gateway)
    body = (
        struct.pack(
            "=BBBBBBBBI",
            socket.AF_INET,
            0,
            0,
            0,
            RT_TABLE_MAIN,
            RTPROT_STATIC,
            RT_SCOPE_UNIVERSE,
            RTN_UNICAST,
            0,
        )
        + build_rta(RTA_GATEWAY, gw)
        + build_rta(RTA_OIF, struct.pack("=I", ifindex))
    )
    flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    return build_nlmsg(RTM_NEWROUTE, flags, seq, pid, body)


def parse_ack(buf, seq):
    off = 0
    while off + 16 <= len(buf):
        nlmsg_len, nlmsg_type, _flags, nlmsg_seq, _pid = struct.unpack_from("=IHHII", buf, off)
        if nlmsg_len < 16 or off + nlmsg_len > len(buf):
            return -errno.EPROTO
        if nlmsg_seq == seq and nlmsg_type == NLMSG_ERROR:
            if nlmsg_len < 20:
                return -errno.EPROTO
            return struct.unpack_from("=i", buf, off + 16)[0]
        off += nlmsg_align(nlmsg_len)
    return None


def find_iface_by_driver(driver="e1000", sys_net="/sys/class/net"):
    try:
        names = sorted(os.listdir(sys_net))
    except OSError:
        return None, None
    for name in names:
        try:
            target = os.readlink(os.path.join(sys_net, name, "device", "driver"))
        except OSError:
            continue
        if os.path.basename(target) == driver:
            try:
                with open(os.path.join(sys_net, name, "ifindex")) as fh:
                    ifindex = int(fh.read().strip())
            except (OSError, ValueError):
                continue
            return name, ifindex
    return None, None


def kv(key, value):
    print("PXV_KV " + key + "=" + str(value), flush=True)


def print_operstates(sys_net="/sys/class/net"):
    try:
        names = sorted(os.listdir(sys_net))
    except OSError:
        return
    for name in names:
        try:
            with open(os.path.join(sys_net, name, "operstate")) as fh:
                state = fh.read().strip()
        except OSError:
            state = ""
        kv("net_after:" + name, state)


def wait_operstate_up(iface, timeout=4.0, sys_net="/sys/class/net"):
    path = os.path.join(sys_net, iface, "operstate")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with open(path) as fh:
                if fh.read().strip() == "up":
                    return "up"
        except OSError:
            pass
        time.sleep(0.1)
    try:
        with open(path) as fh:
            return fh.read().strip()
    except OSError:
        return ""


def send_and_ack(sock, msg, seq):
    sock.sendto(msg, (0, 0))
    while True:
        buf = sock.recv(4096)
        if not buf:
            return errno.EPROTO
        err = parse_ack(buf, seq)
        if err is not None:
            return 0 if err == 0 else (-err if err < 0 else err)


def main():
    iface, ifindex = find_iface_by_driver("e1000")
    if iface is None:
        kv("netcfg", "error:find:" + str(errno.ENOENT))
        print_operstates()
        return 1
    print(f"netcfg: iface={iface} ifindex={ifindex} addr=10.0.2.15/24 gw=10.0.2.2", flush=True)
    sock = None
    step = "socket"
    try:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_ROUTE)
        sock.settimeout(5.0)
        sock.bind((0, 0))
        pid = sock.getsockname()[0]
        step = "link"
        rc = send_and_ack(sock, build_link_up(ifindex, seq=1, pid=pid), 1)
        if rc != 0:
            kv("netcfg", f"error:{step}:{rc}")
            print_operstates()
            return 1
        state = wait_operstate_up(iface)
        for step, seq, msg in (
            ("addr", 2, build_addr_add(ifindex, "10.0.2.15", 24, seq=2, pid=pid)),
            ("route", 3, build_default_route(ifindex, "10.0.2.2", seq=3, pid=pid)),
        ):
            rc = send_and_ack(sock, msg, seq)
            if rc != 0:
                kv("netcfg", f"error:{step}:{rc}")
                print_operstates()
                return 1
    except OSError as e:
        code = e.errno if e.errno is not None else (
            errno.ETIMEDOUT if isinstance(e, TimeoutError) else errno.EIO
        )
        kv("netcfg", f"error:{step}:{code}")
        print_operstates()
        return 1
    finally:
        if sock is not None:
            sock.close()
    print(f"netcfg: {iface} operstate={state}", flush=True)
    kv("netcfg", "ok")
    print_operstates()
    return 0


if __name__ == "__main__":
    sys.exit(main())
"""


def probe_script(egress_timeout: int, ui_debug: bool = False,
                 panic: bool = False) -> str:
    # NOTE: the image deliberately ships no grep/pagers; everything below is
    # bash builtins, coreutils or util-linux only.
    harden = (HARDEN_SCRIPT.replace("__N4_MASKED__", repr(N4_MASKED))
              .replace("__N4_ACTIONS__", repr(N4_ACTIONS)))
    # stty -echo: the script is typed ahead of the shell, and the tty's echo
    # of a queued line can land inside a command's output (seen splitting
    # "hook input" in the nft ruleset). Only command output reaches the log.
    return f"""stty -echo
c=0; for b in /sys/block/zram*; do [ -e "$b" ] && c=$((c+1)); done
echo PXV_KV zram_blocks=$c
echo PXV_KV zram_devs=$(ls /dev/zram* 2>/dev/null | wc -l)
echo PXV_KV zram_control=$(ls /sys/class/zram-control 2>/dev/null | wc -l)
echo PXV_KV zram_module=$(ls /sys/module/zram 2>/dev/null | wc -l)
echo PXV_KV swaps_lines=$(wc -l < /proc/swaps)
echo PXV_KV swapon_show=$(swapon --show --noheadings | wc -l)
echo PXV_KV scratch_fstype=$(findmnt -rn -o FSTYPE /run/pyxis/scratch 2>/dev/null)
echo PXV_KV scratch_opts=$(findmnt -rn -o OPTIONS /run/pyxis/scratch 2>/dev/null)
echo PXV_KV scratch_stat=$(stat -c '%U:%G:%a' /run/pyxis/scratch 2>/dev/null || echo missing)
echo PXV_KV tmp_opts=$(findmnt -rn -o OPTIONS /tmp 2>/dev/null)
echo PXV_KV vartmp_opts=$(findmnt -rn -o OPTIONS /var/tmp 2>/dev/null)
echo PXV_KV varlib_opts=$(findmnt -rn -o OPTIONS /var/lib 2>/dev/null)
echo PXV_KV core_pattern=$(cat /proc/sys/kernel/core_pattern)
echo PXV_KV suid_dumpable=$(cat /proc/sys/fs/suid_dumpable)
echo PXV_KV ulimit_c=$(ulimit -c)
echo PXV_KV coredumpctl_present=$(command -v coredumpctl >/dev/null 2>&1 && echo yes || echo no)
sleep 300 &
CPID=$!
kill -SEGV $CPID
wait $CPID 2>/dev/null
echo PXV_KV crash_rc=$?
echo PXV_KV devnull_after_crash=$(stat -c %F /dev/null)
sleep 1
echo PXV_CDB_BEGIN
coredumpctl list --no-pager 2>&1
echo PXV_CDB_END
echo PXV_KV coredump_dir=$(ls /var/lib/systemd/coredump 2>/dev/null | wc -l)
for n in /sys/class/net/*; do echo PXV_KV net_before:${{n##*/}}=$(cat $n/operstate 2>/dev/null); done
echo PXV_KV route_rows=$(wc -l < /proc/net/route)
cat > /run/pxv-net.py <<'PXVNET'
{NETCFG_PY}PXVNET
echo PXV_NETCFG_BEGIN
python3 /run/pxv-net.py 2>&1
echo PXV_NETCFG_END
echo PXV_KV route_rows_after=$(wc -l < /proc/net/route)
echo PXV_NFT_BEGIN
nft list ruleset 2>&1
echo PXV_NFT_END
timeout {egress_timeout} bash -c 'exec 3<>/dev/tcp/10.0.2.2/80' 2>/dev/null
echo PXV_KV egress_rc=$?
echo PXV_KV wifi_kmod=$(modprobe -n -q cfg80211 2>/dev/null && echo yes; modprobe -n -q mac80211 2>/dev/null && echo yes)
echo PXV_KV kmod_control=$(modprobe -n -q erofs 2>/dev/null && echo yes || echo no)
echo PXV_KV fs_kdirs=$(ls /usr/lib/modules/$(uname -r)/kernel/fs 2>/dev/null | sort | tr '\n' ',')
# The image has no grep: match modules.builtin with a shell pattern.
PXV_BUILTIN=$(cat /usr/lib/modules/$(uname -r)/modules.builtin 2>/dev/null)
echo PXV_KV fs_kmod=$(for m in ntfs3 ntfs hfsplus hfs udf isofs squashfs f2fs xfs jfs nilfs2 overlay msdos gfs2 ocfs2 minix ufs romfs cramfs zonefs affs befs omfs jffs2 ubifs ecryptfs 9p nfs cifs ceph virtiofs cuse orangefs coda vboxsf; do case "$PXV_BUILTIN" in *"/$m.ko"*) ;; *) modprobe -n -q $m 2>/dev/null && printf '%s,' $m;; esac; done)
echo PXV_KV fs_kbuiltin=$(for m in ntfs3 ntfs hfsplus hfs udf isofs squashfs f2fs xfs jfs nilfs2 overlay msdos gfs2 ocfs2 minix ufs romfs cramfs zonefs affs befs omfs jffs2 ubifs ecryptfs 9p nfs cifs ceph virtiofs cuse orangefs coda vboxsf; do case "$PXV_BUILTIN" in *"/$m.ko"*) printf '%s,' $m;; esac; done)
echo PXV_KV fs_builtin_lines=$(printf '%s\n' "$PXV_BUILTIN" | wc -l)
echo PXV_KV fs_kmod_control=$(modprobe -n -q vfat 2>/dev/null && modprobe -n -q exfat 2>/dev/null && echo yes || echo no)
echo PXV_KV fs_btrfs_rules=$(ls /usr/lib/udev/rules.d/64-btrfs*.rules /etc/udev/rules.d/64-btrfs*.rules 2>/dev/null | wc -l)
echo PXV_KV wifi_kdirs=$(ls -d /usr/lib/modules/*/kernel/net/wireless /usr/lib/modules/*/kernel/net/mac80211 /usr/lib/modules/*/kernel/drivers/net/wireless 2>/dev/null | wc -l)
echo PXV_KV wifi_iwd=$(ls -d /usr/lib/iwd /usr/bin/iwctl /usr/lib/systemd/system/iwd.service 2>/dev/null | wc -l)
echo PXV_KV fw_top=$(ls /usr/lib/firmware 2>/dev/null | while read -r f; do case $f in TAS2XXX*) echo TAS2XXX;; *) echo "${{f%%.*}}";; esac; done | sort -u | tr '\n' ',')
echo PXV_KV fw_intel=$(ls /usr/lib/firmware/intel 2>/dev/null | cut -d. -f1 | cut -d_ -f1-2 | sort -u | tr '\n' ',')
echo PXV_KV cmdline=$(cat /proc/cmdline | tr ' ' '|')
echo PXV_KV debug_shell_unit=$(systemctl is-enabled debug-shell.service 2>/dev/null)/$(systemctl is-active debug-shell.service 2>/dev/null)
echo PXV_KV ext_units=$(for u in systemd-sysext.service systemd-sysext.socket systemd-confext.service; do printf '%s,' "$(systemctl is-enabled $u 2>/dev/null)"; done)
echo PXV_KV boot_status=$(python3 -c 'import socket,json; s=socket.socket(socket.AF_UNIX); s.connect("/run/pyxis/sysd.sock"); s.sendall(json.dumps(dict(op="boot_status")).encode()+bytes([10])); r=json.loads(s.makefile().readline()); print(r.get("secure_boot"), r.get("verified"), sep="/")' 2>/dev/null || echo error)
echo PXV_KV sb_var=$(od -An -tu1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null | tr -s ' ' '.' || echo none)
RH=$(for a in $(cat /proc/cmdline); do case $a in roothash=*) echo ${{a#roothash=}};; esac; done)
DATA_UUID=${{RH:0:8}}-${{RH:8:4}}-${{RH:12:4}}-${{RH:16:4}}-${{RH:20:12}}
echo PXV_KV toram_mnt=$(findmnt -rn -o FSTYPE,OPTIONS /run/pyxis-toram 2>/dev/null | tr ' ' '|')
echo PXV_KV toram_files=$(ls /run/pyxis-toram 2>/dev/null | tr '\n' ',')
DM=$(basename "$(readlink -f /dev/mapper/root)")
echo PXV_KV toram_dm_slaves=$(for d in /sys/block/$DM/slaves/*; do printf '%s,' "${{d##*/}}"; done)
echo PXV_KV toram_links=$(readlink -e /dev/pyxis/root),$(readlink -e /dev/pyxis/root-verity)
STICK=$(readlink -e /dev/disk/by-partuuid/$DATA_UUID 2>/dev/null)
echo PXV_KV toram_stick=${{STICK:-none}}
echo PXV_KV toram_stick_holders=$([ -n "$STICK" ] && ls /sys/class/block/${{STICK##*/}}/holders | wc -l || echo none)
echo PXV_KV toram_stick_mounts=$([ -n "$STICK" ] && findmnt -rn -S "$STICK" | wc -l || echo 0)
echo PXV_KV memtotal_kib=$(while read -r k v _; do [ "$k" = MemTotal: ] && echo $v; done < /proc/meminfo)
echo PXV_KV cred_imported=$([ -e /run/credentials/@system/pxv.gate.leak ] && echo yes || echo no)
timeout 600 systemctl is-system-running --wait >/dev/null 2>&1
sleep 10
echo PXV_KV boot_state=$(systemctl is-system-running 2>/dev/null)
for u in pyxis-sysd pyxis-ui; do P=$(systemctl show -p MainPID --value $u.service 2>/dev/null); L=none; [ -r /proc/$P/limits ] && while read -r a b c d e f _; do [ "$a $b $c $d" = "Max core file size" ] && L=$e/$f; done < /proc/$P/limits; echo PXV_KV core_limit_${{u#pyxis-}}=$L; done
echo PXV_KV failed_units=$(systemctl list-units --failed --plain --no-legend 2>/dev/null | cut -d' ' -f1 | tr '\n' ',')
echo PXV_FAILED_BEGIN
for u in $(systemctl list-units --failed --plain --no-legend 2>/dev/null | cut -d' ' -f1); do echo "== $u"; journalctl -b -u "$u" -n 12 --no-pager -o cat 2>&1; done
echo PXV_FAILED_END
echo PXV_UI_LOG_BEGIN
# By unit, and by user in case anything of pyxis ran outside the unit (M1).
journalctl -b -u pyxis-ui.service -n 20 --no-pager -o cat 2>&1
journalctl -b _UID=$(id -u pyxis 2>/dev/null || echo 65534) -n 120 --no-pager -o short-monotonic 2>&1
echo PXV_UI_LOG_END
echo PXV_KV sysd_bin=$([ -x /usr/bin/pyxis-sysd ] && echo yes || echo no)
echo PXV_KV sysd_state=$(systemctl is-active pyxis-sysd.service 2>/dev/null)
echo PXV_KV sysd_restarts=$(systemctl show -p NRestarts --value pyxis-sysd.service 2>/dev/null)
echo PXV_KV sock_stat=$(stat -c '%U:%G:%a:%F' /run/pyxis/sysd.sock 2>/dev/null || echo missing)
echo PXV_KV rundir_stat=$(stat -c '%U:%G:%a' /run/pyxis 2>/dev/null || echo missing)
echo PXV_KV drm_nodes=$(ls /dev/dri 2>/dev/null | wc -l)
echo PXV_KV bwrap_bin=$([ -e /usr/bin/bwrap ] && echo yes || echo no)
echo PXV_KV ui_bin=$([ -x /opt/pyxis/pyxis ] && echo yes || echo no)
echo PXV_KV ui_state=$(systemctl is-active pyxis-ui.service 2>/dev/null)
echo PXV_KV ui_restarts=$(systemctl show -p NRestarts --value pyxis-ui.service 2>/dev/null)
UIPID=$(systemctl show -p MainPID --value pyxis-ui.service 2>/dev/null)
echo PXV_KV ui_user=$([ -n "$UIPID" ] && [ "$UIPID" != 0 ] && stat -c %U /proc/$UIPID 2>/dev/null || echo none)
{harden}{PANIC_SCRIPT if panic else ''}{UI_DEBUG_SCRIPT if ui_debug else ''}stty echo
echo PXV_ALLDONE
"""


# mkosi.postinst firmware allowlist: GPU (amdgpu, radeon, nvidia, i915, xe) and audio
# (Intel/AMD DSPs, Cirrus/TI amplifiers, SDCA) only. No Wi-Fi or Bluetooth.
FIRMWARE_TOP_ALLOWED = re.compile(
    r"^(amdgpu|radeon|nvidia|i915|xe|intel|amd|cirrus|sdca|ti|"
    r"TAS2XXX|INT8866RCA2|"
    r"amd-ucode|intel-ucode)$")


# Entries of intel/ reduced by the probe to their stem before "." and "_".
FIRMWARE_INTEL_ALLOWED = re.compile(r"^(avs|catpt|dsp_fw|fw_sst|IntcSST2)$")


# Every measurement the probe must return for the run to count (a paced
# serial paste can still lose a line; missing keys trigger one re-run).
STACK_KV = (
    "boot_state", "sysd_bin", "sysd_state", "sysd_restarts", "sock_stat",
    "rundir_stat", "drm_nodes", "bwrap_bin", "ui_bin", "ui_state", "ui_restarts", "ui_user",
)


EXPECTED_KV = STACK_KV + (
    "swaps_lines", "swapon_show", "zram_blocks", "zram_devs", "zram_control",
    "zram_module", "scratch_fstype", "scratch_opts", "scratch_stat", "tmp_opts", "vartmp_opts", "varlib_opts",
    "core_pattern", "suid_dumpable", "ulimit_c", "coredumpctl_present",
    "crash_rc", "devnull_after_crash", "core_limit_sysd", "core_limit_ui", "coredump_dir", "route_rows", "route_rows_after",
    "netcfg", "egress_rc", "cmdline", "debug_shell_unit", "ext_units", "cred_imported",
    "boot_status", "sb_var", "toram_mnt", "toram_files", "toram_dm_slaves", "toram_links",
    "toram_stick", "toram_stick_holders", "toram_stick_mounts", "memtotal_kib",
    "wifi_kmod", "kmod_control", "wifi_kdirs", "wifi_iwd", "fw_top",
    "fw_intel", "fs_kdirs", "fs_kmod", "fs_kbuiltin", "fs_builtin_lines",
    "fs_kmod_control", "fs_btrfs_rules",
) + HARDEN_KV


# N4: root services the appliance must not run (masked in mkosi.postinst).
N4_MASKED = (
    "systemd-mountfsd.socket", "systemd-nsresourced.socket", "systemd-homed.service",
    "systemd-machined.socket", "systemd-importd.socket", "systemd-portabled.service",
    "systemd-sysupdate.socket", "systemd-sysupdated.service", "systemd-sysinstall.socket",
    "systemd-repart.socket", "systemd-storage-block.socket", "systemd-storage-fs.socket",
    "systemd-factory-reset.socket", "systemd-bootctl.socket", "systemd-cryptenroll.socket",
    "systemd-pcrlock.socket", "systemd-report.socket",
    "systemd-networkd.service", "systemd-resolved.service",
)


# N4: actions systemd ships with allow_any=yes, i.e. granted to any local
# user without a session, which is what `pyxis` is since M1.
N4_ACTIONS = (
    "io.systemd.namespace-resource.allocate-user-namespace",
    "io.systemd.mount-file-system.mount-image-privately",
    "org.freedesktop.login1.set-self-linger",
)


def make_usb_stick(path: str) -> None:
    """A 32 MiB FAT image with volume id STICK_UUID and one known file."""
    for tool in ("mkfs.vfat", "mcopy"):
        if shutil.which(tool) is None:
            die_env(f"test 7 needs {tool} on the host (dosfstools / mtools)")
    with open(path, "wb") as f:
        f.truncate(32 * 1024 * 1024)
    volid = STICK_UUID.replace("-", "")
    subprocess.run(["mkfs.vfat", "-i", volid, "-n", "PXVSTICK", path],
                   check=True, stdout=subprocess.DEVNULL)
    text = os.path.join(os.path.dirname(path), "HELLO.TXT")
    with open(text, "w", encoding="ascii") as f:
        f.write(STICK_TEXT)
    subprocess.run(["mcopy", "-i", path, text, "::HELLO.TXT"], check=True)


def make_same_stick(image: str, path: str) -> None:
    """pyxisOS plus a 64 MiB FAT vault partition, as make-stick.sh writes a
    real stick, with SAME_STICK_TEXT in PXVAULT.TXT on the vault."""
    tool = os.path.join(SCRIPTS_DIR, "make-stick.sh")
    size = os.path.getsize(image) + 72 * 1024 * 1024
    subprocess.run([tool, "--image", image, "--fs", "vfat", "--size", str(size),
                    "--yes", path], check=True, stdout=subprocess.DEVNULL)
    table = json.loads(subprocess.run(["sfdisk", "--json", path], check=True,
                                      capture_output=True, text=True).stdout)
    vault = [p for p in table["partitiontable"]["partitions"]
             if p.get("name") == "pyxis-vault"]
    if len(vault) != 1:
        die_env(f"make-stick.sh made no vault partition in {path}")
    text = os.path.join(os.path.dirname(path), "PXVAULT.TXT")
    with open(text, "w", encoding="ascii") as f:
        f.write(SAME_STICK_TEXT)
    subprocess.run(["mcopy", "-i", f"{path}@@{vault[0]['start'] * 512}", text,
                    "::PXVAULT.TXT"], check=True)
