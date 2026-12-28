"""Vault directory write exposure and mid-write power-cut / stick-pull crash tests (LAW-03.4, LAW-07.4)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time

from .common import (
    ANSI_RE,
    Report,
    die_env,
    log,
    parse_probe_output,
)
from .vm import QmpError, VM, wait_for_debug_shell
from .probe_scripts import UI_ENTER_PY


# --------------------------------------------------------------------------
# F1/F6: vault directory write exposure and the LAW-07.4 crash gate
# --------------------------------------------------------------------------

# Two hot-plugged, writable sticks, one per filesystem on the LAW-03.4 `rw`
# allowlist: whole-disk FAT32 and exFAT. Writes are throttled in QEMU so the
# gate can pull a stick, or cut the power, while QEMU's own write counter
# shows the vault command is writing to it (not merely "some time later").
VAULT_STICKS = (
    # tag, volume id (UUID as udev shows it), QEMU serial
    ("vfat", "F1F6-0FA7", "pxvvfat"),
    ("exfat", "F1F6-0EF7", "pxvexfat"),
)


VAULT_STICK_MIB = 256


VAULT_WRITE_BPS = 2 * 1024 * 1024


VAULT_CLI = os.path.join("target", "release", "pyxis")


VAULT_PASSWORD = "pxv-gate-vault-pass"


# The pyxis-cli binary, both helpers and the CLI password ride in the
# harness initrd (/run/pxv-gate), so they come back after the power cut.
VAULT_COMMON_PY = r'''import errno, hashlib, json, os, shutil, socket, subprocess, sys, time
CLI = "/run/pxv-cli/pyxis"
PW = b"__PASSWORD__\n"
STAGING = "/run/pyxis/staging/"
MOUNTS = "/run/pyxis/mounts/"
VAULTS = "/run/pyxis/vaults/"
def kv(key, value):
    print("PXV_KV " + key + "=" + str(value).replace(" ", "_"), flush=True)
def content(name):
    i = int(name.rsplit("-", 1)[1].split(".")[0])
    size = 131072 * (2 + (i * 7) % 11)
    return hashlib.shake_256(("pxv-vault-" + name).encode()).digest(size)
def cli_exe():
    # Inside the UI namespace (pxv-vw.py work) /run/pxv-cli is noexec (H6);
    # UI_ENTER hands over an fd of the CLI opened in the host namespace.
    fd = os.environ.get("PXV_CLI_FD")
    return ("/proc/self/fd/" + fd, (int(fd),)) if fd else (CLI, ())
def cli(*args):
    exe, fds = cli_exe()
    r = subprocess.run([exe, "--password-stdin"] + list(args), input=PW, pass_fds=fds,
                       capture_output=True)
    text = (r.stderr + r.stdout).decode(errors="replace").strip().splitlines()
    return r.returncode, r.stdout.decode(errors="replace"), (text[-1] if text else "")
'''


# Root, in the gate's debug shell.
VAULT_PY = r'''
def call(req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(180)
    s.connect("/run/pyxis/sysd.sock")
    s.sendall((json.dumps(req) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf) if buf.strip() else {}
def res(r):
    out = str(r.get("result"))
    if out == "error":
        out += ":" + str(r.get("code")) + ":" + str(r.get("message", ""))
    return out
def wait_ui(seconds=300):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        state = subprocess.run(["systemctl", "is-active", "pyxis-ui.service"],
                               capture_output=True, text=True).stdout.strip()
        if state == "active" and ui_pid() not in ("", "0"):
            return True
        time.sleep(0.5)
    return False
def ui_pid():
    return subprocess.run(["systemctl", "show", "-p", "MainPID", "--value",
                           "pyxis-ui.service"], capture_output=True,
                          text=True).stdout.strip()
# The UI's mount namespace, as the pyxis user. The UI's namespace is noexec
# outside cage, /opt/pyxis and /usr/lib (H6), so the program is opened in the
# host namespace first and run from that fd (fexecve: the noexec check is the
# host mount's). The UI itself has no such fds. No nsenter/runuser: they
# would have to be exec'd inside the namespace.
UI_ENTER = """__UI_ENTER__"""
def as_ui(args):
    return ["python3", "-c", UI_ENTER, ui_pid(), shutil.which(args[0]) or args[0]] + args[1:]
def device(uuid):
    for d in call({"op": "devices_list"}).get("devices", []):
        if d.get("uuid") == uuid:
            return d["device"]
    return None
def expose(uuid, directory, create):
    dev = device(uuid)
    if dev is None:
        return {"result": "not_listed"}
    return call({"op": "vault_expose", "device": dev, "uuid": uuid,
                 "directory": directory, "create": create})
def mounts():
    out = {}
    for line in open("/proc/self/mountinfo"):
        f = line.split()
        sep = f.index("-")
        out.setdefault(f[4], []).append(f[5] + "|" + f[sep + 1])
    return out
def top(path):
    m = mounts().get(path)
    return m[-1] if m else "none"
def exposure_mounts(uuid=""):
    return sorted(p for p in mounts() if p.startswith((STAGING, MOUNTS, VAULTS))
                  and p.endswith(uuid))
def active_units(uuid="", kinds=("vaults", "staging", "mounts")):
    esc = uuid.replace("-", "\\x2d")
    r = subprocess.run(["systemctl", "list-units", "--all", "--plain", "--no-legend"]
                       + ["run-pyxis-%s-*" % k for k in kinds],
                       capture_output=True, text=True)
    rows = [l.split() for l in r.stdout.splitlines()]
    return [x[0] for x in rows if len(x) > 2 and x[2] == "active" and esc in x[0]]
def stat(path):
    import grp, pwd
    try:
        st = os.stat(path)
    except OSError:
        return "missing"
    return "%s:%s:%o" % (pwd.getpwuid(st.st_uid).pw_name,
                         grp.getgrgid(st.st_gid).gr_name, st.st_mode & 0o7777)
def usb_state(serial):
    for d in call({"op": "usb_storage_list"}).get("devices", []):
        if d.get("serial") == serial:
            return "allowed" if d["allowed"] else "blocked"
    return "missing"
def removal_logs():
    out = subprocess.run(["journalctl", "-b", "-u", "pyxis-sysd.service", "-o", "cat",
                          "--no-pager"], capture_output=True, text=True).stdout
    return sum(1 for l in out.splitlines()
               if l.strip() == "pyxis-sysd: a vault device was removed; panic lock")
def pyxis_pids():
    import pwd
    uid = pwd.getpwnam("pyxis").pw_uid
    pids = []
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                if os.stat("/proc/" + p).st_uid == uid:
                    pids.append(int(p))
            except OSError:
                pass
    return pids
def seed(uuid, key):
    # A new vault as the UI makes one: sysd creates the empty directory, the
    # vault is created in scratch and its ciphertext copied in.
    r = expose(uuid, "Vault", True)
    kv(key + "_create", res(r) + ":" + str(r.get("mount_point", "")))
    src = "/run/pyxis/scratch/pxv-new"
    a = subprocess.run(as_ui([CLI, "--password-stdin", "create", src, "--strength",
                              "low", "--pages", "8"]), input=PW, capture_output=True)
    b = subprocess.run(as_ui(["cp", src + "/vault.pxh", src + "/vault.pxc",
                              VAULTS + uuid + "/"]), capture_output=True)
    subprocess.run(as_ui(["rm", "-rf", src]), capture_output=True)
    kv(key + "_seed", "create%d,copy%d" % (a.returncode, b.returncode))
    kv(key + "_opts_vault", top(VAULTS + uuid))
    return r.get("result") == "vault_exposed"
UI_PROBE = """
import errno, os, sys
print("PXV_KV vault_ui_ids=%d:%d:%s" % (os.getuid(), os.getgid(),
      ",".join(str(g) for g in os.getgroups())))
for arg in sys.argv[1:]:
    kind, key, path = arg.split(":", 2)
    if kind == "s":
        try:
            st = os.stat(path)
            value = "%d:%d:%o" % (st.st_uid, st.st_gid, st.st_mode & 0o7777)
        except OSError as e:
            value = "error:" + errno.errorcode.get(e.errno, str(e.errno))
        print("PXV_KV vault_ui_stat_" + key + "=" + value)
        continue
    if kind == "o":
        hit = [l.split() for l in open("/proc/self/mountinfo") if l.split()[4] == path]
        print("PXV_KV vault_ui_opts_" + key + "=" + (hit[-1][5] if hit else "none"))
        continue
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, b"x")
        os.close(fd)
        value = "yes"
    except OSError as e:
        value = "no:" + errno.errorcode.get(e.errno, str(e.errno))
    print("PXV_KV vault_ui_w_" + key + "=" + value, flush=True)
"""
op, args = sys.argv[1], sys.argv[2:]
if op == "setup":
    kv("vault_ui_up", "yes" if wait_ui() else "no")
    kv("vault_host_scratch", stat("/run/pyxis/scratch") + "|" + top("/run/pyxis/scratch"))
    os.makedirs("/run/pxv-cli", exist_ok=True)
    if not os.path.ismount("/run/pxv-cli"):
        subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=0755,size=16m,nosuid,nodev",
                        "pxvcli", "/run/pxv-cli"])
    shutil.copyfile("/run/pxv-gate/pyxis-cli", CLI)
    os.chmod(CLI, 0o755)
    r = subprocess.run(as_ui([CLI, "--help"]), capture_output=True)
    kv("vault_cli", "ok" if r.returncode == 0 else "rc%d:%s" % (
        r.returncode, r.stderr.decode(errors="replace").strip()[-80:]))
elif op == "allow":
    key, serial, uuid = args
    # A stick plugged in again takes a moment to enumerate.
    end = time.monotonic() + 30
    hit = []
    while not hit and time.monotonic() < end:
        hit = [d for d in call({"op": "usb_storage_list"}).get("devices", [])
               if d.get("serial") == serial]
        if not hit:
            time.sleep(0.5)
    r = call({"op": "usb_storage_allow", "id": hit[0]["id"]}) if hit else {"result": "missing"}
    end = time.monotonic() + 30
    while time.monotonic() < end and not os.path.exists("/dev/disk/by-uuid/" + uuid):
        time.sleep(0.25)
    subprocess.run(["udevadm", "settle", "--timeout=30"])
    while time.monotonic() < end + 15 and device(uuid) is None:
        time.sleep(0.5)
    kv(key, res(r) + ":" + ("listed" if device(uuid) else "unlisted"))
elif op == "phase_a":
    V, X, E = args
    st, ro, va = STAGING + V, MOUNTS + V, VAULTS + V
    call({"op": "session_lock"})
    kv("vault_locked", res(expose(V, "Vault", True)))
    kv("vault_locked_units", len(active_units(V)))
    kv("vault_unlock", res(call({"op": "session_unlock"})))
    dev = device(V)
    kv("vault_premount", res(call({"op": "device_mount", "device": dev})) if dev else "not_listed")
    r = expose(V, "Vault", True)
    kv("vault_create", res(r) + ":" + str(r.get("mount_point", "")))
    kv("vault_opts_staging", top(st))
    kv("vault_opts_ro", top(ro))
    kv("vault_opts_vault", top(va))
    kv("vault_ro_count", len(mounts().get(ro, [])))
    kv("vault_staging_root", stat("/run/pyxis/staging"))
    kv("vault_dir_stat", stat(va))
    # One file name per probe: a write through one path must not make
    # another probe fail with EEXIST instead of the error it is about.
    probes = [(k, d + "/pxv-ui-w-" + k) for k, d in (
        ("vault", va), ("scratch", "/run/pyxis/scratch"), ("ro", ro),
        ("ro_vault", ro + "/Vault"), ("staging", st), ("staging_vault", st + "/Vault"),
        ("vaults_root", VAULTS.rstrip("/")), ("pyxis_run", "/run/pyxis"), ("run", "/run"),
        ("var", "/var/lib"), ("etc", "/etc"))]
    subprocess.run(as_ui(["python3", "-c", UI_PROBE, "o:vault:" + va, "o:ro:" + ro,
                          "o:scratch:/run/pyxis/scratch", "s:scratch:/run/pyxis/scratch",
                          "s:pyxis:/run/pyxis", "s:vaults:/run/pyxis/vaults"]
                         + ["w:%s:%s" % p for p in probes]))
    # Only the vault probe's file may exist on the stick, and only in Vault/.
    on_stick = sorted(d + "/" + n for d in (st, st + "/Vault") for n in os.listdir(d)
                      if n.startswith("pxv-ui-w-"))
    kv("vault_write_landed", ",".join(p[len(st):] for p in on_stick) or "none")
    for _, path in probes:
        try:
            os.unlink(path)
        except OSError:
            pass
    bad = ["..", ".", "a/b", "", "a" + chr(92) + "b", "Va" + chr(0x202E) + "ult",
           "Va" + chr(1) + "ult", "Va" + chr(0x200B) + "ult", "x" * 256]
    kv("vault_badnames", ",".join(str(expose(X, n, True).get("code", "accepted"))
                                  for n in bad))
    kv("vault_badnames_units", len(active_units(X)))
    kv("vault_conflict", res(expose(V, "Other", True)))
    kv("vault_conflict_dir", "yes" if os.path.exists(st + "/Other") else "no")
    if E != "-":
        kv("vault_ext4", res(expose(E, "Vault", True)))
        kv("vault_ext4_units", len(active_units(E, ("vaults", "staging"))))
    src = "/run/pyxis/scratch/pxv-new"
    a = subprocess.run(as_ui([CLI, "--password-stdin", "create", src, "--strength",
                              "low", "--pages", "8"]), input=PW, capture_output=True)
    b = subprocess.run(as_ui(["cp", src + "/vault.pxh", src + "/vault.pxc", va + "/"]),
                       capture_output=True)
    subprocess.run(as_ui(["rm", "-rf", src]), capture_output=True)
    kv("vault_seed", "create%d,copy%d" % (a.returncode, b.returncode))
    kv("vault_release", res(call({"op": "vault_release", "uuid": V})))
    kv("vault_release_left", len(exposure_mounts(V)) + len(active_units(V)))
    kv("vault_release_again", res(call({"op": "vault_release", "uuid": V})))
    kv("vault_exists", res(expose(V, "Vault", True)))
    kv("vault_missing", res(expose(V, "Missing", False)))
    kv("vault_badmagic", res(expose(V, "Plain", False)))
    kv("vault_nofiles", res(expose(V, "Empty", False)))
    kv("vault_rollback_left", len(exposure_mounts(V)) + len(active_units(V)))
    kv("vault_open", res(expose(V, "Vault", False)))
    r = subprocess.run(as_ui([CLI, "--password-stdin", "check", va]), input=PW,
                       capture_output=True)
    kv("vault_open_check", r.returncode)
    pid = ui_pid()
    kv("vault_lock", res(call({"op": "session_lock"})))
    time.sleep(3)
    kv("vault_lock_left", len(exposure_mounts(V)) + len(active_units(V)))
    kv("vault_lock_ui", "same" if ui_pid() == pid else "changed")
    kv("vault_lock_expose", res(expose(V, "Vault", False)))
    call({"op": "session_unlock"})
    seed(X, "vault_x")
    kv("vault_x_opts_staging", top(STAGING + X))
    kv("vault_reopen", res(expose(V, "Vault", False)))
elif op == "start":
    tag, uuid, first = args
    subprocess.Popen(as_ui(["python3", "/run/pxv-gate/pxv-vw.py", "work", tag,
                            VAULTS + uuid, first]),
                     stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)
elif op == "snap":
    json.dump({"pids": pyxis_pids(), "ui": ui_pid(), "logs": removal_logs()},
              open("/run/pxv-snap.json", "w"))
    kv("vault_snap_" + args[0], len(pyxis_pids()))
elif op == "after":
    # Device removal: wait for sysd's panic lock to finish (logged, the UI
    # restarted), then check its postconditions (LAW-05.3, LAW-07.4 b).
    key, other_serial = args
    snap = json.load(open("/run/pxv-snap.json"))
    end = time.monotonic() + 90
    while time.monotonic() < end:
        if (removal_logs() > snap["logs"] and ui_pid() not in ("", "0", snap["ui"])
                and wait_ui(1)):
            break
        time.sleep(0.5)
    time.sleep(3)
    alive = [p for p in snap["pids"] if os.path.exists("/proc/%d" % p)]
    kv(key + "_logged", removal_logs() - snap["logs"])
    kv(key + "_old_alive", "%d/%d" % (len(alive), len(snap["pids"])))
    kv(key + "_left", len(exposure_mounts()) + len(active_units()))
    kv(key + "_locked", res(call({"op": "vault_expose", "device": "/dev/pxv-none",
                                  "uuid": "0000-0000", "directory": "Vault",
                                  "create": False})))
    kv(key + "_other", usb_state(other_serial))
    kv(key + "_scratch", len(os.listdir("/run/pyxis/scratch")))
    kv(key + "_ui", subprocess.run(["systemctl", "is-active", "pyxis-ui.service"],
                                   capture_output=True, text=True).stdout.strip()
       + ":" + ("new" if ui_pid() != snap["ui"] else "same"))
    kv(key + "_sysd", subprocess.run(["systemctl", "show", "-p", "ActiveState,NRestarts",
                                      "--value", "pyxis-sysd.service"], capture_output=True,
                                     text=True).stdout.strip().replace("\n", ":"))
elif op == "verify":
    tag, uuid, key = args
    wait_ui()
    call({"op": "session_unlock"})
    kv(key + "_expose", res(expose(uuid, "Vault", False)))
    subprocess.run(as_ui(["python3", "/run/pxv-gate/pxv-vw.py", "verify", tag,
                          VAULTS + uuid, key]), stdin=subprocess.DEVNULL)
elif op == "release":
    key, uuid = args
    kv(key, res(call({"op": "vault_release", "uuid": uuid})))
    kv(key + "_left", len(exposure_mounts(uuid)) + len(active_units(uuid)))
'''


# The pyxis user, in the UI's mount namespace: the vault workload, and the
# check after a crash. Each line is on the serial console (and drained from
# the UART) before the step it announces starts, so the host's record of
# what was started survives a power cut.
VAULT_WORK_PY = r'''
import termios
def say(tag, kind, name):
    os.write(1, ("PXV_VW %s %s %s\n" % (tag, kind, name)).encode())
    try:
        termios.tcdrain(1)
    except OSError:
        pass
op, tag, vault = sys.argv[1:4]
if op == "work":
    i = int(sys.argv[4])
    src = "/run/pyxis/scratch/pxv-src-" + tag
    os.makedirs(src, exist_ok=True)
    live, fails = [], 0
    while fails < 3:
        name = "%s-%04d.bin" % (tag, i)
        path = src + "/" + name
        with open(path, "wb") as f:
            f.write(content(name))
        say(tag, "add", name)
        rc = cli("add", vault, path, "--auto-grow")[0]
        os.unlink(path)
        say(tag, "added" if rc == 0 else "addfail", name)
        fails = 0 if rc == 0 else fails + 1
        if rc == 0:
            live.append(name)
        i += 1
        if i % 3 == 0 and len(live) > 2:
            victim = live.pop(0)
            say(tag, "rm", victim)
            rc = cli("rm", vault, victim)[0]
            say(tag, "removed" if rc == 0 else "rmfail", victim)
        if i % 4 == 0:
            say(tag, "compact", "-")
            rc = cli("compact", vault)[0]
            say(tag, "compacted" if rc == 0 else "compactfail", "-")
    say(tag, "stop", "-")
elif op == "verify":
    key = sys.argv[4]
    def check(suffix):
        rc, out, last = cli("check", vault)
        kv(key + suffix, "ok" if rc == 0 else "rc%d" % rc)
        # The report's status lines, and how many entries are not healthy.
        status, section, bad = [], "", 0
        for row in out.splitlines():
            head = row.strip().split(":", 1)
            if row.startswith("  ") and not row.startswith("    ") and len(head) == 2:
                section = head[0]
                if head[1].strip():
                    status.append(head[0].replace("Superblock slot ", "slot")
                                  + "=" + head[1].strip())
            elif row.startswith("    ") and not section.startswith("Healthy"):
                bad += 1
        kv(key + suffix + "_report", ";".join(status) + ";unhealthy=%d" % bad)
        return rc
    if check("_check") != 0:
        # A crash while one superblock copy was being written leaves it torn:
        # the vault opens the other copy (the previous generation, Vault Law
        # 13) read-only, "degraded", because it cannot tell a crash from
        # someone hiding a newer copy. The way out is `recover` into a new
        # container: it must be clean and hold the same files. The recovered
        # vault then replaces the degraded one, as the app would.
        dest = "/run/pyxis/scratch/pxv-rec-" + tag
        shutil.rmtree(dest, ignore_errors=True)
        rc, _, last = cli("recover", vault, dest)
        kv(key + "_recover", "ok" if rc == 0 else "rc%d:%s" % (rc, last[-80:]))
        rc, out, _ = cli("list", dest)
        names = sorted(row.split()[3] for row in out.splitlines()
                       if len(row.split()) == 4 and row.split()[2] == "bytes")
        kv(key + "_recovered_names", ",".join(names) or "none")
        saved = vault
        vault = dest
        check("_recovered")
        vault = saved
        for name in ("vault.pxh", "vault.pxc"):
            shutil.copyfile(dest + "/" + name, vault + "/" + name + ".new")
            os.rename(vault + "/" + name + ".new", vault + "/" + name)
        shutil.rmtree(dest, ignore_errors=True)
        check("_restored")
    rc, out, last = cli("list", vault)
    kv(key + "_list", "ok" if rc == 0 else "rc%d:%s" % (rc, last[-100:]))
    names = [row.split()[3] for row in out.splitlines()
             if len(row.split()) == 4 and row.split()[2] == "bytes"]
    dest = "/run/pyxis/scratch/pxv-out-" + tag
    try:
        os.makedirs(dest, exist_ok=True)
    except OSError as e:
        kv(key + "_names", "error:" + errno.errorcode.get(e.errno, str(e.errno)))
        kv(key + "_bad", "unchecked")
        sys.exit(0)
    bad = []
    for name in names:
        rc = cli("export", vault, name, dest)[0]
        try:
            with open(dest + "/" + name, "rb") as f:
                same = f.read() == content(name)
        except OSError:
            same = False
        if rc != 0 or not same:
            bad.append(name)
    shutil.rmtree(dest, ignore_errors=True)
    kv(key + "_names", ",".join(sorted(names)) or "none")
    kv(key + "_bad", ",".join(bad) or "none")
'''


VW_RE = re.compile(rb"PXV_VW (vfat|exfat) (add|added|addfail|rm|removed|rmfail|"
                   rb"compact|compacted|compactfail|stop) (\S+)")


VAULT_STARTS = {"add": ("added", "addfail"), "rm": ("removed", "rmfail"),
                "compact": ("compacted", "compactfail")}


def vault_extras(repo: str) -> tuple[tuple[str, bytes], ...]:
    cli = os.path.join(repo, VAULT_CLI)
    if not os.path.isfile(cli):
        die_env(f"the vault test needs {VAULT_CLI}: run `cargo build --release "
                f"-p pyxis-cli` first")
    with open(cli, "rb") as f:
        binary = f.read()
    common = VAULT_COMMON_PY.replace("__PASSWORD__", VAULT_PASSWORD)

    def script(body: str) -> bytes:
        return (common + body).replace("__UI_ENTER__", UI_ENTER_PY).encode()
    return (("pyxis-cli", binary),
            ("pxv-vault.py", script(VAULT_PY)),
            ("pxv-vw.py", script(VAULT_WORK_PY)))


def make_vault_stick(path: str, fs: str, uuid: str) -> None:
    """A whole-disk ("superfloppy") FAT32 or exFAT stick. The FAT one also
    holds Plain/ (vault-looking files with the wrong magic) and Empty/."""
    with open(path, "wb") as f:
        f.truncate(VAULT_STICK_MIB * 1024 * 1024)
    serial = uuid.replace("-", "")
    if fs == "vfat":
        subprocess.run(["mkfs.vfat", "-F", "32", "-i", serial, "-n", "PXVVFAT", path],
                       check=True, stdout=subprocess.DEVNULL)
        work = os.path.dirname(path)
        fake = os.path.join(work, "fake-vault.pxh")
        with open(fake, "wb") as f:
            f.write(b"NOPE" + bytes(4092))
        subprocess.run(["mmd", "-i", path, "::Plain", "::Empty"], check=True)
        subprocess.run(["mcopy", "-i", path, fake, "::Plain/vault.pxh"], check=True)
        subprocess.run(["mcopy", "-i", path, fake, "::Plain/vault.pxc"], check=True)
        os.unlink(fake)
    else:
        subprocess.run(["mkfs.exfat", "-q", "-i", "0x" + serial, "-L", "PXVEXFAT", path],
                       check=True, stdout=subprocess.DEVNULL)
    probe = subprocess.run(["blkid", "-p", "-o", "export", path], capture_output=True,
                           text=True).stdout.splitlines()
    if f"UUID={uuid}" not in probe or f"TYPE={fs}" not in probe:
        die_env(f"{path}: expected a whole-disk {fs} with UUID {uuid}, blkid says {probe}")


class VaultGuest:
    """Runs pxv-vault.py steps in the debug shell, one line each."""

    def __init__(self, vm: "VM"):
        self.vm = vm
        self.n = 0

    def run(self, args: str, timeout: float = 300) -> dict[str, str]:
        self.n += 1
        marker = f"PXV_VDONE{self.n}"
        start = len(self.vm.console.raw())
        self.vm.console.send_paced(
            f"python3 /run/pxv-gate/pxv-vault.py {args}; "
            f"printf 'PXV_%s%d\\n' VDONE {self.n}")
        self.vm.console.expect(re.compile(rb"[\r\n]" + marker.encode() + rb"[\r\n]"),
                               timeout=timeout, from_pos=start)
        return parse_probe_output(ANSI_RE.sub(b"", self.vm.console.raw()[start:]))


def vault_events(raw: bytes, tag: str) -> list[tuple[str, str]]:
    return [(m.group(2).decode(), m.group(3).decode())
            for m in VW_RE.finditer(ANSI_RE.sub(b"", raw))
            if m.group(1).decode() == tag]


def vault_in_flight(events: list[tuple[str, str]]) -> "tuple[str, str] | None":
    """The step the workload announced and has not finished, if any."""
    if not events:
        return None
    kind, name = events[-1]
    return (kind, name) if kind in VAULT_STARTS else None


def wr_bytes(vm: "VM", node: str) -> int:
    for entry in vm.qmp.command("query-blockstats"):
        if entry.get("node-name") == node:
            return int(entry["stats"]["wr_bytes"])
    return -1


def wait_mid_write(vm: "VM", start: int, tags: tuple[str, ...], kinds: tuple[str, ...],
                   min_added: int, timeout: float = 240) -> "dict | None":
    """Wait until, for every tag, the workload has committed `min_added`
    files and has a step of one of `kinds` in flight, and QEMU saw that
    stick written in the last poll. Returns what was in flight, or None."""
    last = {t: wr_bytes(vm, f"pxv{t}") for t in tags}
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(0.05)
        raw = vm.console.raw()[start:]
        now = {t: wr_bytes(vm, f"pxv{t}") for t in tags}
        ready = {}
        for t in tags:
            events = vault_events(raw, t)
            if events and events[-1][0] == "stop":
                log(f"  {t}: the workload stopped (3 failed steps in a row)")
                return None
            step = vault_in_flight(events)
            if (sum(1 for k, _ in events if k == "added") >= min_added and step
                    and step[0] in kinds and now[t] > last[t]):
                ready[t] = {"step": f"{step[0]} {step[1]}",
                            "written": now[t] - last[t]}
        if len(ready) == len(tags):
            return ready
        last = now
    return None


def vault_plug(vm: "VM", tag: str, serial: str, round_: int) -> None:
    vm.qmp.command("device_add", driver="usb-storage", bus="xhci.0", drive=f"pxv{tag}",
                   id=f"pxv{tag}dev{round_}", serial=serial, removable=True)


def run_vault(vm: "VM", kv: dict[str, str], artifacts: str, ext4_uuid: str,
              boot_timeout: float) -> "dict | None":
    """F1 + F6 (LAW-03.4, LAW-07.4): expose a vault directory on a FAT32 and
    an exFAT stick, then pull each stick mid-write and cut the power with
    both mid-write. The power cut reboots the guest; the probe boot goes on
    in the new boot (run_detach). Returns the workload record for
    eval_vault_tests, or None if a harness step failed."""
    if vm.qmp is None:
        return None
    for tool in ("mkfs.vfat", "mmd", "mcopy", "mkfs.exfat", "blkid"):
        if shutil.which(tool) is None:
            die_env(f"the vault test needs {tool} on the host "
                    "(dosfstools, mtools, exfatprogs, util-linux)")
    uuid = {tag: u for tag, u, _ in VAULT_STICKS}
    serial = {tag: s for tag, _, s in VAULT_STICKS}
    try:
        for tag, volume, ser in VAULT_STICKS:
            path = os.path.join(artifacts, f"vault-{tag}.img")
            make_vault_stick(path, tag, volume)
            vm.qmp.command("object-add", **{"qom-type": "throttle-group",
                                            "id": f"pxvthr{tag}",
                                            "limits": {"bps-write": VAULT_WRITE_BPS}})
            vm.qmp.command("blockdev-add", **{
                "node-name": f"pxv{tag}raw", "driver": "raw",
                "file": {"driver": "file", "filename": path}})
            vm.qmp.command("blockdev-add", **{
                "node-name": f"pxv{tag}", "driver": "throttle",
                "throttle-group": f"pxvthr{tag}", "file": f"pxv{tag}raw"})
            vault_plug(vm, tag, ser, 1)
    except QmpError as e:
        log(f"  vault stick hot-plug failed: {e}")
        return None
    log("  FAT32 + exFAT vault sticks plugged in (writes throttled to "
        f"{VAULT_WRITE_BPS // 1024} KiB/s)")
    g = VaultGuest(vm)
    record: dict = {"scenarios": {}}
    try:
        kv.update(g.run("setup"))
        for tag, _, _ in VAULT_STICKS:
            kv.update(g.run(f"allow vault_allow_{tag} {serial[tag]} {uuid[tag]}"))
        kv.update(g.run(f"phase_a {uuid['vfat']} {uuid['exfat']} {ext4_uuid or '-'}",
                        timeout=600))
        log("  exposure checks done; vault workloads start")

        def removal(tag: str, other: str, kinds: tuple[str, ...], baseline_key: str):
            g.run(f"snap {tag}")
            start = len(vm.console.raw())
            g.run(f"start {tag} {uuid[tag]} 0")
            hit = wait_mid_write(vm, start, (tag,), kinds, min_added=4)
            if hit is None:
                log(f"  {tag}: no {'/'.join(kinds)} caught writing; pulling anyway")
            vm.qmp.command("device_del", id=f"pxv{tag}dev{record['plug'][tag]}")
            kv.update(g.run(f"after rm_{tag} {serial[other]}", timeout=180))
            events = vault_events(vm.console.raw()[start:], tag)
            time.sleep(2)
            record["plug"][tag] += 1
            vault_plug(vm, tag, serial[tag], record["plug"][tag])
            for t in (tag, other):
                kv.update(g.run(f"allow vault_allow_{t}_after_rm_{tag} {serial[t]} {uuid[t]}"))
            kv.update(g.run(f"verify {tag} {uuid[tag]} rm_{tag}", timeout=600))
            record["scenarios"][f"rm_{tag}"] = {
                "tag": tag, "events": events, "trigger": hit,
                "baseline": baseline_key, "kinds": kinds}
            log(f"  {tag} pulled mid-write ({hit and hit[tag]['step']}); checked")

        record["plug"] = {"vfat": 1, "exfat": 1}
        # FAT32 pulled while adding a file; exFAT while compacting.
        removal("vfat", "exfat", ("add",), "")
        kv.update(g.run(f"verify exfat {uuid['exfat']} pre_exfat", timeout=600))
        removal("exfat", "vfat", ("compact",), "pre_exfat")
        kv.update(g.run(f"verify vfat {uuid['vfat']} pre_vfat", timeout=600))

        # Power cut with both sticks mid-write.
        start = len(vm.console.raw())
        for tag, _, _ in VAULT_STICKS:
            g.run(f"start {tag} {uuid[tag]} 1000")
        hit = wait_mid_write(vm, start, ("vfat", "exfat"), ("add", "rm", "compact"),
                             min_added=3)
        if hit is None:
            log("  power cut: both sticks were never caught writing; cutting anyway")
        vm.qmp.command("system_reset")
        log(f"  power cut (system_reset) mid-write: {hit}")
        # Output the old boot had already sent may still be arriving: let it
        # land before looking for the new boot's shell.
        time.sleep(2)
        reset_at = len(vm.console.raw())
        for tag, base in (("vfat", "pre_vfat"), ("exfat", "rm_exfat")):
            record["scenarios"][f"pc_{tag}"] = {
                "tag": tag, "events": vault_events(vm.console.raw()[start:reset_at], tag),
                "trigger": hit, "baseline": base, "kinds": ("add", "rm", "compact")}
        if not wait_for_debug_shell(vm.console, boot_timeout, from_pos=reset_at):
            log("  no debug shell after the power cut")
            return None
        kv["vault_rebooted"] = "yes"
        kv.update(g.run("setup", timeout=600))
        for tag, _, _ in VAULT_STICKS:
            kv.update(g.run(f"allow vault_allow_{tag}_after_pc {serial[tag]} {uuid[tag]}"))
        for tag, _, _ in VAULT_STICKS:
            kv.update(g.run(f"verify {tag} {uuid[tag]} pc_{tag}", timeout=600))
        for tag, _, _ in VAULT_STICKS:
            kv.update(g.run(f"release vault_final_{tag} {uuid[tag]}"))
    except (TimeoutError, QmpError) as e:
        log(f"  vault test step failed: {e}")
        return None
    return record


VAULT_KV = (
    "vault_cli", "vault_locked", "vault_create", "vault_opts_staging", "vault_opts_ro",
    "vault_opts_vault", "vault_badnames", "vault_conflict", "vault_seed",
    "vault_release", "vault_open", "vault_open_check", "vault_lock_left",
    "vault_x_create", "vault_reopen", "rm_vfat_logged", "rm_vfat_check",
    "rm_exfat_logged", "rm_exfat_check", "pc_vfat_check", "pc_exfat_check",
    "vault_final_vfat", "vault_final_exfat",
)


def _vault_opts(value: str) -> tuple[set[str], str]:
    opts, _, fstype = value.partition("|")
    return set(opts.split(",")), fstype


def judge_vault(events: list[tuple[str, str]], present: set[str],
                baseline: set[str]) -> tuple[bool, str]:
    """Vault Law 13 on a real stick: every file whose add finished is there
    (unless its removal started), every finished removal stuck, and nothing
    appears that the workload never started to add."""
    committed, maybe, removed, rm_started = set(), set(), set(), set()
    for kind, name in events:
        if kind == "add":
            maybe.add(name)
        elif kind == "added":
            committed.add(name)
        elif kind == "rm":
            rm_started.add(name)
        elif kind == "removed":
            removed.add(name)
    must = (baseline | committed) - rm_started
    allowed = baseline | committed | maybe
    missing = sorted(must - present)
    ghosts = sorted(present - allowed)
    back = sorted(removed & present)
    ok = not missing and not ghosts and not back
    return ok, (f"{len(present)} files; committed {len(committed)}, removed "
                f"{len(removed)}, baseline {len(baseline)}"
                + (f"; missing {missing}" if missing else "")
                + (f"; never added {ghosts}" if ghosts else "")
                + (f"; removed but back {back}" if back else ""))


def crash_check(kv: dict[str, str], key: str) -> tuple[bool, str]:
    """`pyxis check` after a crash. Clean, or exactly the torn-copy case
    (pyxis-core `SuperblockHealth::Degraded`): header and index fine, no
    damaged or partial entry, one superblock copy intact and the other torn
    (Vault Law 13 rolls back to the intact one); then `recover` gives a
    clean container with the same files, which replaces the degraded one."""
    if kv.get(f"{key}_check") == "ok":
        return True, "check ok"
    fields = dict(f.split("=", 1) for f in kv.get(f"{key}_check_report", "").split(";")
                  if "=" in f)
    consistent = (fields.get("Header") == "ok"
                  and fields.get("Index", "").startswith("ok")
                  and fields.get("Health", "").startswith("degraded")
                  and fields.get("unhealthy") == "0"
                  and any(fields.get(f"slot{i}", "").startswith("ok") for i in (0, 1)))
    torn = sum(1 for i in (0, 1) if not fields.get(f"slot{i}", "").startswith("ok"))
    recovered = (kv.get(f"{key}_recover") == "ok"
                 and kv.get(f"{key}_recovered") == "ok"
                 and kv.get(f"{key}_recovered_names") == kv.get(f"{key}_names")
                 and kv.get(f"{key}_restored") == "ok")
    return consistent and torn == 1 and recovered, (
        f"check {kv.get(f'{key}_check', '?')} [{kv.get(f'{key}_check_report', '?')}]; "
        f"recover {kv.get(f'{key}_recover', '?')}: check "
        f"{kv.get(f'{key}_recovered', '?')}, same files "
        f"{kv.get(f'{key}_recovered_names') == kv.get(f'{key}_names')}, "
        f"in place {kv.get(f'{key}_restored', '?')}")


def eval_vault_tests(report: Report, kv: dict[str, str], record: "dict | None") -> None:
    group = "vault"
    ok_harness = record is not None and all(k in kv for k in VAULT_KV)
    report.add(group, "vault test steps completed (harness check)", "LAW-07.4",
               ok_harness, "missing: " + ",".join(k for k in VAULT_KV if k not in kv)
               if record is not None else "see logs/probe-serial.log for PXV_VDONE")
    report.add(group, "pyxis-cli runs as pyxis in the UI namespace (harness)", "LAW-07.4",
               kv.get("vault_cli") == "ok", f"{kv.get('vault_cli', '?')}")

    # ---- LAW-03.4 preconditions ----------------------------------------
    report.add(group, "a locked session cannot expose a vault directory", "LAW-03.4",
               kv.get("vault_locked", "").startswith("error:locked")
               and kv.get("vault_locked_units") == "0"
               and kv.get("vault_lock_expose", "").startswith("error:locked"),
               f"before unlock: {kv.get('vault_locked', '?')} "
               f"(units {kv.get('vault_locked_units', '?')}); after lock: "
               f"{kv.get('vault_lock_expose', '?')}")
    report.add(group, "an unlocked session exposes a new vault directory (FAT32, exFAT)",
               "LAW-03.4",
               kv.get("vault_create", "").startswith("vault_exposed:/run/pyxis/vaults/F1F6-0FA7")
               and kv.get("vault_x_create", "").startswith(
                   "vault_exposed:/run/pyxis/vaults/F1F6-0EF7"),
               f"vfat: {kv.get('vault_create', '?')}; exfat: {kv.get('vault_x_create', '?')}")
    names = kv.get("vault_badnames", "").split(",")
    report.add(group, "bad directory names are refused before anything is mounted",
               "LAW-03.4", len(names) == 9 and all(n == "invalid_request" for n in names)
               and kv.get("vault_badnames_units") == "0",
               f"codes: {kv.get('vault_badnames', '?')}; units after: "
               f"{kv.get('vault_badnames_units', '?')}")
    report.add(group, "only one directory per volume: a second request is refused",
               "LAW-03.4", kv.get("vault_conflict", "").startswith("error:conflict")
               and kv.get("vault_conflict_dir") == "no",
               f"{kv.get('vault_conflict', '?')}; directory made: "
               f"{kv.get('vault_conflict_dir', '?')}")
    checks = [("vault_exists", "error:conflict"), ("vault_missing", "error:not_found"),
              ("vault_badmagic", "error:unsupported"), ("vault_nofiles", "error:not_found")]
    report.add(group, "an existing directory is exposed only if it holds a Pyxis vault",
               "LAW-03.4", all(kv.get(k, "").startswith(v) for k, v in checks)
               and kv.get("vault_rollback_left") == "0"
               and kv.get("vault_open") == "vault_exposed"
               and kv.get("vault_open_check") == "0",
               "; ".join(f"{k[6:]}={kv.get(k, '?')}" for k, _ in checks)
               + f"; mounts left after refusals: {kv.get('vault_rollback_left', '?')}; "
               f"real vault: {kv.get('vault_open', '?')}, check rc "
               f"{kv.get('vault_open_check', '?')}")
    if "vault_ext4" in kv:
        report.add(group, "ext4 is not on the read-write allowlist yet (F1b)", "LAW-03.4",
                   kv.get("vault_ext4", "").startswith(
                       "error:unsupported:filesystem_is_not_on_the_read-write_allowlist")
                   and kv.get("vault_ext4_units") == "0",
                   f"{kv.get('vault_ext4', '?')}")

    # ---- the mounts ---------------------------------------------------
    st, st_fs = _vault_opts(kv.get("vault_opts_staging", ""))
    ro, _ = _vault_opts(kv.get("vault_opts_ro", ""))
    va, _ = _vault_opts(kv.get("vault_opts_vault", ""))
    xva, xfs = _vault_opts(kv.get("vault_x_opts_vault", ""))
    xst, xst_fs = _vault_opts(kv.get("vault_x_opts_staging", ""))
    inert = {"nosuid", "nodev", "noexec"}
    report.add(group, "staging mount is rw,nosuid,nodev,noexec under a root-only 0700 point",
               "LAW-03.4", inert | {"rw"} <= st and st_fs == "vfat"
               and inert | {"rw"} <= xst and xst_fs == "exfat"
               and kv.get("vault_staging_root") == "root:root:700",
               f"vfat {kv.get('vault_opts_staging', '?')}, exfat "
               f"{kv.get('vault_x_opts_staging', '?')}, /run/pyxis/staging "
               f"{kv.get('vault_staging_root', '?')}")
    report.add(group, "the rest of the volume stays ro,nosuid,nodev,noexec", "LAW-03.3",
               inert | {"ro"} <= ro and kv.get("vault_ro_count") == "1",
               f"{kv.get('vault_opts_ro', '?')} ({kv.get('vault_ro_count', '?')} mount)")
    report.add(group, "the vault directory is rw,nosuid,nodev,noexec (FAT32, exFAT)",
               "LAW-03.4", inert | {"rw"} <= va and inert | {"rw"} <= xva,
               f"vfat {kv.get('vault_opts_vault', '?')}, exfat "
               f"{kv.get('vault_x_opts_vault', '?')}, dir {kv.get('vault_dir_stat', '?')}")
    ui_va = set(kv.get("vault_ui_opts_vault", "").split(","))
    ui_ro = set(kv.get("vault_ui_opts_ro", "").split(","))
    report.add(group, "the UI namespace sees the same options", "LAW-03.4",
               inert | {"rw"} <= ui_va and inert | {"ro"} <= ui_ro,
               f"vault {kv.get('vault_ui_opts_vault', '?')}, rest "
               f"{kv.get('vault_ui_opts_ro', '?')}")

    # ---- LAW-07.4 (c): where the UI user can write ---------------------
    yes = ("vault", "scratch")
    no = ("ro", "ro_vault", "staging", "staging_vault", "vaults_root", "pyxis_run",
          "run", "var", "etc")
    got = {k: kv.get(f"vault_ui_w_{k}", "?") for k in yes + no}
    report.add(group, "the UI user writes in the vault directory and scratch only",
               "LAW-07.4", all(got[k] == "yes" for k in yes)
               and all(got[k].startswith("no:") for k in no)
               # the read-only views must refuse because they are read-only
               and got["ro"] == "no:EROFS" and got["ro_vault"] == "no:EROFS"
               and kv.get("vault_write_landed") == "/Vault/pxv-ui-w-vault",
               ", ".join(f"{k}={v}" for k, v in got.items())
               + f"; landed: {kv.get('vault_write_landed', '?')}")

    # ---- ends of an exposure -------------------------------------------
    report.add(group, "VaultRelease unmounts the exposure", "LAW-03.4",
               kv.get("vault_release") == "ok" and kv.get("vault_release_left") == "0"
               and kv.get("vault_release_again", "").startswith("error:not_found"),
               f"{kv.get('vault_release', '?')}, left {kv.get('vault_release_left', '?')}, "
               f"again {kv.get('vault_release_again', '?')}")
    report.add(group, "session lock ends the exposure without a panic lock", "LAW-03.4",
               kv.get("vault_lock") == "session" and kv.get("vault_lock_left") == "0"
               and kv.get("vault_lock_ui") == "same",
               f"{kv.get('vault_lock', '?')}, left {kv.get('vault_lock_left', '?')}, "
               f"UI {kv.get('vault_lock_ui', '?')}")
    report.add(group, "a new vault's ciphertext is copied in and opens (harness)",
               "LAW-03.4", kv.get("vault_seed") == "create0,copy0"
               and kv.get("vault_x_seed") == "create0,copy0",
               f"vfat {kv.get('vault_seed', '?')}, exfat {kv.get('vault_x_seed', '?')}")

    if record is None:
        return
    # ---- F4: pulling a stick with a live exposure ------------------------
    for tag, other in (("vfat", "exfat"), ("exfat", "vfat")):
        k = f"rm_{tag}"
        report.add(group, f"pulling the {tag} stick mid-write triggers panic lock",
                   "LAW-05.3", kv.get(f"{k}_logged") == "1"
                   and kv.get(f"{k}_old_alive", "").startswith("0/")
                   and kv.get(f"{k}_ui") == "active:new"
                   and kv.get(f"{k}_locked", "").startswith("error:locked"),
                   f"logged {kv.get(f'{k}_logged', '?')}, old pyxis processes alive "
                   f"{kv.get(f'{k}_old_alive', '?')}, UI {kv.get(f'{k}_ui', '?')}, "
                   f"session {kv.get(f'{k}_locked', '?')}")
        report.add(group, f"after the {tag} pull: no exposure, other stick blocked, "
                   "scratch empty", "LAW-07.4",
                   kv.get(f"{k}_left") == "0" and kv.get(f"{k}_other") == "blocked"
                   and kv.get(f"{k}_scratch") == "0"
                   and kv.get(f"{k}_sysd") == "active:0",
                   f"mounts/units left {kv.get(f'{k}_left', '?')}, {other} stick "
                   f"{kv.get(f'{k}_other', '?')}, scratch entries "
                   f"{kv.get(f'{k}_scratch', '?')}, sysd {kv.get(f'{k}_sysd', '?')}")

    # ---- Vault Law 13 on each allowlisted filesystem --------------------
    present_of = {}
    for key in ("pre_exfat", "pre_vfat", "rm_vfat", "rm_exfat"):
        names = kv.get(f"{key}_names", "none")
        present_of[key] = set() if names == "none" else set(names.split(","))
    present_of[""] = set()
    # A vault the panic lock unmounted while idle opens unchanged.
    for key, before in (("pre_exfat", ""), ("pre_vfat", "rm_vfat")):
        report.add(group, f"{key[4:]}: an idle vault unmounted by panic lock opens "
                   "unchanged", "LAW-05.3", kv.get(f"{key}_expose") == "vault_exposed"
                   and kv.get(f"{key}_check") == "ok" and kv.get(f"{key}_bad") == "none"
                   and present_of[key] == present_of[before],
                   f"expose {kv.get(f'{key}_expose', '?')}, check "
                   f"{kv.get(f'{key}_check', '?')}, {len(present_of[key])} files "
                   f"(before: {len(present_of[before])})")
    for key, scen in record["scenarios"].items():
        tag = scen["tag"]
        what = "pulled out" if key.startswith("rm_") else "power cut"
        trigger = (scen["trigger"] or {}).get(tag)
        report.add(group, f"{tag}: {what} while a vault step was writing (harness)",
                   "LAW-07.4", trigger is not None,
                   f"in flight: {trigger['step']}, {trigger['written']} bytes written in "
                   f"the last 50 ms" if trigger else
                   f"no {'/'.join(scen['kinds'])} step caught writing")
        names = kv.get(f"{key}_names", "none")
        present = set() if names == "none" else set(names.split(","))
        ok, detail = judge_vault(scen["events"], present, present_of[scen["baseline"]])
        checked, check_detail = crash_check(kv, key)
        report.add(group, f"{tag}: after the {what}, the vault checks out "
                   "with every committed file intact", "Vault Law 13/LAW-07.4",
                   ok and checked and kv.get(f"{key}_expose") == "vault_exposed"
                   and kv.get(f"{key}_list") == "ok" and kv.get(f"{key}_bad") == "none",
                   f"expose {kv.get(f'{key}_expose', '?')}, {check_detail}, damaged "
                   f"{kv.get(f'{key}_bad', '?')}; " + detail)
    report.add(group, "both exposures end cleanly after the crash tests", "LAW-03.4",
               all(kv.get(f"vault_final_{t}") == "ok"
                   and kv.get(f"vault_final_{t}_left") == "0" for t in ("vfat", "exfat")),
               ", ".join(f"{t}: {kv.get(f'vault_final_{t}', '?')} left "
                         f"{kv.get(f'vault_final_{t}_left', '?')}" for t in ("vfat", "exfat")))
