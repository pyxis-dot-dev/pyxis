"""TPM-sealed anti-evil-maid phrase checks (PCR 11 replay, sysd, and static checks)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess

from .common import (
    ANSI_RE,
    REPO_ROOT,
    Report,
    die_env,
    log,
    parse_probe_output,
)
from .vm import QmpError, VM
from .probe_scripts import STICK_UUID
from .vault import VAULT_CLI
from .ui_flows import (
    PHRASE_KV,
    UI_VAULT_PASSWORD,
    eval_ui_flow,
    run_ui_flow,
)


# --------------------------------------------------------------------------
# C4 phrase tests (LAW-00.5, LAW-04.6)
# --------------------------------------------------------------------------

# The probe boot starts the UKI's kernel directly (no systemd-stub), so the
# guest has neither PCR 11 measurements nor the signed policy. The harness
# hands it the UKI's .pcrsig/.pcrpkey and replays exactly what systemd-stub
# and systemd-pcrphase measure; the host checks that replay against
# systemd-measure first. Everything after that (sealing through varlink,
# sysd reading the file from a read-only vault mount, the PCR 7 and PCR 11
# bindings) runs the real code.
PHRASE_TEXT = "blue heron at dawn"


# Saved by sysd while unlocked (LAW-00.5), replacing PHRASE_TEXT.
PHRASE_NEW_TEXT = "quiet lantern, 42 steps"


PHRASE_UUID = "C4C4-0001"


# A sealed-looking file no TPM can open: saving must keep it, showing skips it.
PHRASE_FOREIGN = "fedcba9876543210.cred"


# systemd-stub measures these sections (name incl. NUL, then contents) into
# PCR 11 in this order; .pcrsig is never measured.
UKI_MEASURED_SECTIONS = (".linux", ".osrel", ".cmdline", ".initrd", ".ucode",
                         ".splash", ".dtb", ".uname", ".sbat", ".pcrpkey",
                         ".profile", ".dtbauto", ".hwids", ".efifw")


PCR11_PHASES = ("enter-initrd", "leave-initrd", "sysinit", "ready")


SYSTEMD_MEASURE = "/usr/lib/systemd/systemd-measure"


def pcr11_events(raw: dict[str, bytes]) -> list[bytes]:
    events = []
    for name in UKI_MEASURED_SECTIONS:
        if name in raw:
            events.append(hashlib.sha256(name.encode() + b"\0").digest())
            events.append(hashlib.sha256(raw[name]).digest())
    events += [hashlib.sha256(phase.encode()).digest() for phase in PCR11_PHASES]
    return events


def pcr_replay(events: list[bytes]) -> bytes:
    value = bytes(32)
    for digest in events:
        value = hashlib.sha256(value + digest).digest()
    return value


def check_pcr11_replay(raw: dict[str, bytes], workdir: str) -> bytes:
    """The PCR 11 value after `ready`, from our replay; dies if
    systemd-measure computes a different one (a gate bug, not an image bug)."""
    expected = pcr_replay(pcr11_events(raw))
    if not os.access(SYSTEMD_MEASURE, os.X_OK):
        log("  systemd-measure not on the host; PCR 11 replay not cross-checked")
        return expected
    args = [SYSTEMD_MEASURE, "calculate", "--bank=sha256", "--json=short",
            "--phase=" + ":".join(PCR11_PHASES)]
    known = {".linux", ".osrel", ".cmdline", ".initrd", ".ucode", ".splash",
             ".dtb", ".uname", ".sbat", ".pcrpkey"}
    for name in UKI_MEASURED_SECTIONS:
        if name not in raw:
            continue
        if name not in known:
            die_env(f"UKI section {name} is measured but not handled by the gate")
        path = os.path.join(workdir, "pcr11" + name)
        with open(path, "wb") as f:
            f.write(raw[name])
        args.append(f"--{name[1:]}={path}")
    out = subprocess.run(args, check=True, capture_output=True, text=True).stdout
    entries = json.loads(out).get("sha256", [])
    got = [e.get("hash") for e in entries if e.get("pcr") == 11]
    if got != [expected.hex()]:
        die_env(f"PCR 11 replay {expected.hex()} != systemd-measure {got}")
    return expected


def make_phrase_stick(path: str, blob: str) -> None:
    """A FAT stick with vault directory Vault/ holding one sealed phrase file
    and one foreign file, and Plain/ without one. Vault/ holds a real vault
    (host pyxis-cli, UI_VAULT_PASSWORD) so the UI flow test can unlock it."""
    repo = REPO_ROOT
    cli = os.path.join(repo, VAULT_CLI)
    if not os.path.isfile(cli):
        die_env(f"the phrase test needs {VAULT_CLI}: run `cargo build --release "
                f"-p pyxis-cli` first")
    with open(path, "wb") as f:
        f.truncate(32 * 1024 * 1024)
    subprocess.run(["mkfs.vfat", "-i", PHRASE_UUID.replace("-", ""), "-n",
                    "PXPHRASE", path], check=True, stdout=subprocess.DEVNULL)
    cred = os.path.join(os.path.dirname(path), "0123456789abcdef.cred")
    with open(cred, "w", encoding="ascii") as f:
        f.write(blob + "\n")
    subprocess.run(["mmd", "-i", path, "::Vault", "::Vault/pyxisos-phrase",
                    "::Plain"], check=True)
    subprocess.run(["mcopy", "-i", path, cred,
                    "::Vault/pyxisos-phrase/0123456789abcdef.cred"], check=True)
    foreign = os.path.join(os.path.dirname(path), PHRASE_FOREIGN)
    with open(foreign, "w", encoding="ascii") as f:
        f.write(base64.b64encode(os.urandom(96)).decode() + "\n")
    vdir = os.path.join(os.path.dirname(path), "phrase-vault")
    shutil.rmtree(vdir, ignore_errors=True)
    subprocess.run([cli, "--password-stdin", "create", vdir, "--strength", "low",
                    "--pages", "8"], input=(UI_VAULT_PASSWORD + "\n").encode(),
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    header = os.path.join(vdir, "vault.pxh")
    container = os.path.join(vdir, "vault.pxc")
    subprocess.run(["mcopy", "-i", path, foreign,
                    "::Vault/pyxisos-phrase/" + PHRASE_FOREIGN], check=True)
    subprocess.run(["mcopy", "-i", path, header, container, "::Vault/"],
                   check=True)


PHRASE_TPM_PY = """import base64, json, os, socket, struct, sys
PHRASE = "__PHRASE__"
def extend(pcr, digest):
    auth = struct.pack(">IHBH", 0x40000009, 0, 0, 0)
    body = struct.pack(">II", pcr, len(auth)) + auth + struct.pack(">IH", 1, 0x000B) + digest
    cmd = struct.pack(">HII", 0x8002, 10 + len(body), 0x182) + body
    fd = os.open("/dev/tpmrm0", os.O_RDWR)
    try:
        os.write(fd, cmd)
        rsp = os.read(fd, 4096)
    finally:
        os.close(fd)
    return struct.unpack(">HII", rsp[:10])[2]
def varlink(method, params):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(60)
    s.connect("/run/systemd/io.systemd.Credentials")
    s.sendall(json.dumps({"method": "io.systemd.Credentials." + method,
                          "parameters": params}).encode() + bytes(1))
    buf = b""
    while not buf.endswith(bytes(1)):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    return json.loads(buf.rstrip(bytes(1)))
def kv(key, value):
    print("PXV_KV " + key + "=" + str(value).replace(" ", "_"))
op = sys.argv[1]
if op == "replay":
    rcs = [extend(11, bytes.fromhex(h)) for h in sys.argv[2].split(",")]
    kv("tpm_replay_rc", max(rcs))
elif op == "extend":
    kv("tpm_extend_" + sys.argv[2], extend(int(sys.argv[2]), os.urandom(32)))
elif op == "seal":
    r = varlink("Encrypt", {"name": "pyxisos-phrase", "text": PHRASE,
                            "scope": "system", "withKey": "tpm2_with_public_key"})
    blob = r.get("parameters", {}).get("blob")
    if blob:
        with open("/run/pxv-" + sys.argv[2], "w") as f:
            f.write(blob)
        os.chmod("/run/pxv-" + sys.argv[2], 0o644)
    kv(sys.argv[2], "ok" if blob else "error:" + str(r.get("error")))
elif op == "blob":
    kv("phrase_blob", open("/run/pxv-blob1").read())
elif op == "decrypt":
    try:
        r = varlink("Decrypt", {"name": "pyxisos-phrase",
                                "blob": open("/run/pxv-" + sys.argv[3]).read(),
                                "scope": "system", "allowNull": False})
    except OSError as e:
        r = {"error": type(e).__name__}
    if "error" in r:
        kv(sys.argv[2], "error:" + r["error"].rsplit(".", 1)[-1])
    else:
        text = base64.b64decode(r["parameters"]["data"]).decode()
        kv(sys.argv[2], "ok:" + ("match" if text == PHRASE else "mismatch"))
"""


PHRASE_SYSD_PY = """import errno, json, os, re, socket, sys
PHRASE = "__PHRASE__"
NEW = "__NEWPHRASE__"
TEXTS = {"new": NEW, "padded": " " + NEW, "short": "x"}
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
CURSOR = "/run/pxv-ui-cursor"
def journal(*args):
    import subprocess
    return subprocess.run(["journalctl", "-u", "pyxis-sysd", "--no-pager", "-q"]
                          + list(args), capture_output=True, text=True).stdout
def audit():
    try:
        cursor = open(CURSOR).read().strip()
    except OSError:
        return ["nocursor"]
    out = []
    for line in journal("-o", "cat", "--after-cursor=" + cursor).splitlines():
        if line.startswith("pyxis-sysd: request "):
            op, _, outcome = line[len("pyxis-sysd: request "):].partition(": ")
            out.append(op + ":" + outcome.strip())
    return out
def lock_state(path):
    import fcntl
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return "missing"
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return "free"
    except OSError:
        return "held"
    finally:
        os.close(fd)
def ui_state(uuid="__UUID__"):
    a = audit()
    mounts = "/run/pyxis/mounts/" + uuid
    vaults = "/run/pyxis/vaults/" + uuid
    return {"mounted": "yes" if os.path.ismount(mounts) else "no",
            "exposed": "yes" if os.path.ismount(vaults) else "no",
            "lock": lock_state(vaults + "/.pyxis.lock"),
            "audit": "+".join(a) or "none"}, a
CONDS = {
    "listed": lambda st, a: "usb_storage_list:ok" in a,
    "listed_ready": lambda st, a: (
        "usb_storage_list:ok" in a
        and all(os.path.ismount("/run/pyxis/mounts/" + u)
                for u in (open("/run/pxv-ui-others").read().split()
                          if os.path.exists("/run/pxv-ui-others") else []))
    ),
    "allowed": lambda st, a: "device_mount:ok" in a and st["mounted"] == "yes",
    "phrase": lambda st, a: any(x.startswith("phrase_show:") for x in a),
    "open": lambda st, a: st["exposed"] == "yes" and st["lock"] == "held",
    "panic": lambda st, a: "panic_lock:ok" in a and st["exposed"] == "no",
    "saved": lambda st, a: "phrase_save:ok" in a,
    "recovered_b": lambda st, a: (a.count("vault_expose:ok") >= 2
                                  and "vault_release:ok" in a
                                  and "device_mount:ok" in a
                                  and st["exposed"] == "yes" and st["lock"] == "held"),
    "recovered": lambda st, a: ("vault_release:ok" in a
                                and "vault_expose:ok" in a[a.index("vault_release:ok"):]
                                and st["exposed"] == "yes" and st["lock"] == "held"),
    "none": lambda st, a: False,
}
op = sys.argv[1]
if op == "allow":
    devs = call({"op": "usb_storage_list"}).get("devices", [])
    hit = [d for d in devs if d.get("serial") == "pxvphrase"]
    r = call({"op": "usb_storage_allow", "id": hit[0]["id"]}) if hit else {}
    kv(sys.argv[2] if len(sys.argv) > 2 else "phrase_allow", r.get("result", "missing"))
elif op == "eject":
    r = call({"op": "device_eject", "uuid": "__UUID__"})
    if r.get("result") == "ejected":
        kv(sys.argv[2], "ejected:" + str(r.get("unmounted")) + ":" + str(r.get("usb_blocked")))
    else:
        kv(sys.argv[2], str(r.get("result")) + ":" + str(r.get("code", "")))
elif op == "allowothers":
    # A panic lock blocks every stick, the (toram) boot stick included.
    # Allow all but the vault stick again, so it is the only one the start
    # screen offers, as for a user with one stick to choose.
    import subprocess, time
    done = []
    allowed_serials = set()
    for d in call({"op": "usb_storage_list"}).get("devices", []):
        if d.get("serial") == "pxvboot":
            kv("ui_boot_medium", str(d.get("boot_medium")))
        # The boot stick stays blocked: the UI must not offer it (F9).
        if d.get("serial") == "pxvphrase" or d.get("allowed") or d.get("boot_medium"):
            continue
        r = call({"op": "usb_storage_allow", "id": d["id"]})
        serial = str(d.get("serial") or d.get("id"))
        done.append(serial + ":" + str(r.get("result", "missing")))
        if r.get("result") == "ok":
            allowed_serials.add(serial)
    # Wait for every stick allowed here to settle in udev and appear in
    # sysd's devices_list before the UI restarts; otherwise a late arrival
    # races the UI's _allow(pxvphrase) call and satisfies findVolumes()
    # before pxvphrase itself has settled.
    wait_paths = []
    if "pxvstick" in allowed_serials:
        wait_paths.append("/dev/disk/by-uuid/__STICK_UUID__")
    if "pxvboot" in allowed_serials:
        wait_paths.append("/dev/disk/by-label/PYXISVAULT")
    if wait_paths:
        subprocess.run(["udevadm", "wait", "--timeout=30"] + wait_paths,
                       capture_output=True)
        subprocess.run(["udevadm", "settle", "--timeout=30"],
                       capture_output=True)
    expected_devs = {os.path.realpath(p) for p in wait_paths if os.path.exists(p)}
    other_uuids = []
    if expected_devs:
        for _ in range(20):
            devs = call({"op": "devices_list"}).get("devices", [])
            by_dev = {os.path.realpath(d["device"]): d.get("uuid")
                      for d in devs if d.get("device") and d.get("uuid")}
            if expected_devs.issubset(by_dev):
                other_uuids = sorted(by_dev[p] for p in expected_devs)
                break
            time.sleep(0.5)
    open("/run/pxv-ui-others", "w").write(" ".join(other_uuids))
    kv(sys.argv[2], "+".join(done) or "none")
elif op == "prepimport":
    # F7: both sticks allowed and mounted read-only by root, so the start
    # screen lists the vault (source) and an empty writable stick (target).
    import subprocess, time
    # The target stick was just hot-plugged: wait until usbguard lists it.
    devs = []
    for _ in range(60):
        devs = call({"op": "usb_storage_list"}).get("devices", [])
        if any(d.get("serial") == "pxvimport" for d in devs):
            break
        time.sleep(0.5)
    # Only the source and the target: the boot stick stays blocked. QEMU
    # attaches it read-only (pyxisOS must never write its own boot medium),
    # so a combined boot stick's vault partition listed as an import target
    # would fail with `io`, which is right but not what this flow checks.
    for d in devs:
        if d.get("serial") in ("pxvphrase", "pxvimport") and not d.get("allowed"):
            call({"op": "usb_storage_allow", "id": d["id"]})
    out = []
    for uuid in ("__UUID__", sys.argv[3]):
        subprocess.run(["udevadm", "wait", "--timeout=30", "/dev/disk/by-uuid/" + uuid],
                       capture_output=True)
        subprocess.run(["udevadm", "settle", "--timeout=30"], capture_output=True)
        hit = []
        for _ in range(20):
            devs = call({"op": "devices_list"}).get("devices", [])
            hit = [d for d in devs if d.get("uuid") == uuid]
            if hit:
                break
            time.sleep(0.5)
        r = call({"op": "device_mount", "device": hit[0]["device"]}) if hit else {}
        out.append(str(r.get("result", "missing")))
    kv(sys.argv[2], "+".join(out))
elif op == "preprecover":
    # F8: only the damaged vault's stick allowed and mounted read-only.
    import subprocess, time
    uuid, serial = sys.argv[3], sys.argv[4]
    devs = []
    for _ in range(60):
        devs = call({"op": "usb_storage_list"}).get("devices", [])
        if any(d.get("serial") == serial for d in devs):
            break
        time.sleep(0.5)
    r = {}
    for d in devs:
        if d.get("serial") == serial and not d.get("allowed"):
            r = call({"op": "usb_storage_allow", "id": d["id"]})
    subprocess.run(["udevadm", "wait", "--timeout=30", "/dev/disk/by-uuid/" + uuid],
                   capture_output=True)
    subprocess.run(["udevadm", "settle", "--timeout=30"], capture_output=True)
    hit = []
    for _ in range(20):
        hit = [d for d in call({"op": "devices_list"}).get("devices", [])
               if d.get("uuid") == uuid]
        if hit:
            break
        time.sleep(0.5)
    m = call({"op": "device_mount", "device": hit[0]["device"]}) if hit else {}
    kv(sys.argv[2], str(r.get("result", "missing")) + "+" + str(m.get("result", "missing")))
elif op == "recfiles":
    # F8: what the exposed (new) folder holds, and the folders on the stick.
    def names(path):
        try:
            return "+".join(sorted(os.listdir(path))) or "empty"
        except OSError as e:
            return "error-" + type(e).__name__
    other = ""
    if len(sys.argv) > 4:
        other = ";source_exposed=" + (
            "yes" if os.path.ismount("/run/pyxis/vaults/" + sys.argv[4]) else "no")
    kv(sys.argv[2], "exposed=" + names("/run/pyxis/vaults/" + sys.argv[3])
       + ";volume=" + names("/run/pyxis/mounts/" + sys.argv[3]) + other)
elif op == "importcheck":
    # Names in the imported folder, and whether both ciphertext files are
    # byte-identical to the source vault (Vault/ on the phrase stick).
    import hashlib
    dst = "/run/pyxis/vaults/" + sys.argv[3]
    src = "/run/pyxis/mounts/__UUID__/Vault"
    def digest(path):
        try:
            with open(path, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        except OSError:
            return "missing"
    try:
        names = sorted(os.listdir(dst))
    except OSError as e:
        names = ["error-" + type(e).__name__]
    same = all(digest(src + "/" + n) == digest(dst + "/" + n) != "missing"
               for n in ("vault.pxh", "vault.pxc"))
    kv(sys.argv[2], "names=" + "+".join(names) + ";same=" + ("yes" if same else "no"))
elif op == "emptydir":
    # F1/F7: a folder sysd created for an exposure that ends empty is
    # removed again, so the same name can be created once more.
    devs = call({"op": "devices_list"}).get("devices", [])
    hit = [d for d in devs if d.get("uuid") == "__UUID__"]
    out = []
    # The volume named must be the one on the device (a swapped stick is
    # refused before anything is written or made writable).
    r = (call({"op": "vault_expose", "device": hit[0]["device"], "uuid": "0000-0000",
               "directory": "PxvWrong", "create": True}) if hit else {})
    out.append(str(r.get("result", "missing")) + "/" + str(r.get("code", "")))
    for _ in range(2):
        r = (call({"op": "vault_expose", "device": hit[0]["device"], "uuid": "__UUID__",
                   "directory": "PxvEmpty", "create": True}) if hit else {})
        out.append(str(r.get("result", "missing")) + "/" + str(r.get("code", "")))
        r = call({"op": "vault_release", "uuid": "__UUID__"})
        out.append(str(r.get("result", "missing")))
    kv(sys.argv[2], "+".join(out))
elif op == "exists":
    kv(sys.argv[2], "present" if os.path.lexists("/run/pyxis/mounts/__UUID__/" + sys.argv[3])
       else "absent")
elif op == "cursor":
    cur = ""
    for line in journal("-n", "0", "--show-cursor").splitlines():
        if line.startswith("-- cursor: "):
            cur = line[len("-- cursor: "):].strip()
    open(CURSOR, "w").write(cur)
    kv("ui_cursor", "ok" if cur else "none")
elif op == "uiwait":
    import time
    cond = CONDS[sys.argv[3]]
    deadline = time.monotonic() + float(sys.argv[4])
    uuid = sys.argv[5] if len(sys.argv) > 5 else "__UUID__"
    while True:
        st, a = ui_state(uuid)
        met = cond(st, a)
        if met or time.monotonic() > deadline:
            break
        time.sleep(0.5)
    kv(sys.argv[2], "met=" + ("yes" if met else "no") + ";"
       + ";".join(k + "=" + v for k, v in st.items()))
elif op == "mount":
    devs = call({"op": "devices_list"}).get("devices", [])
    hit = [d for d in devs if d.get("uuid") == "__UUID__"]
    r = call({"op": "device_mount", "device": hit[0]["device"]}) if hit else {}
    kv(sys.argv[2] if len(sys.argv) > 2 else "phrase_mount", r.get("result", "missing"))
elif op == "show":
    r = call({"op": "phrase_show", "uuid": "__UUID__", "directory": sys.argv[3]})
    if r.get("result") == "phrase":
        value = r.get("state")
        if "phrase" in r:
            value += ":" + {PHRASE: "match", NEW: "match_new"}.get(r["phrase"], "mismatch")
    else:
        value = str(r.get("result")) + ":" + str(r.get("message", ""))
    kv(sys.argv[2], value)
elif op == "showtext":
    # C4: the phrase sysd unseals for a folder, against an expected text.
    r = call({"op": "phrase_show", "uuid": "__UUID__", "directory": sys.argv[3]})
    if r.get("result") == "phrase":
        value = str(r.get("state"))
        if "phrase" in r:
            value += ":" + ("match" if r["phrase"] == sys.argv[4] else "mismatch")
    else:
        value = str(r.get("result")) + ":" + str(r.get("code", ""))
    kv(sys.argv[2], value)
elif op == "blkro":
    # M8: the kernel read-only flag (BLKROSET) of the volume and, with
    # "write", whether root can write to it. Linux lets a read-only block
    # device be opened for writing and refuses the write itself (EPERM), so
    # the probe writes back the first sector unchanged: harmless if the
    # kernel wrongly accepts it, and only done where it must be refused.
    devs = call({"op": "devices_list"}).get("devices", [])
    hit = [d for d in devs if d.get("uuid") == "__UUID__"]
    if not hit:
        kv(sys.argv[2], "not_listed")
        sys.exit(0)
    name = os.path.basename(os.path.realpath(hit[0]["device"]))
    try:
        flag = open("/sys/class/block/" + name + "/ro").read().strip()
    except OSError as e:
        flag = "error-" + type(e).__name__
    wres = "skipped"
    if len(sys.argv) > 3 and sys.argv[3] == "write":
        try:
            fd = os.open("/dev/" + name, os.O_RDONLY)
            try:
                sector = os.pread(fd, 512, 0)
            finally:
                os.close(fd)
            fd = os.open("/dev/" + name, os.O_WRONLY)
            try:
                wres = "written" if os.pwrite(fd, sector, 0) == len(sector) else "short"
            finally:
                os.close(fd)
        except OSError as e:
            wres = "refused-" + errno.errorcode.get(e.errno, str(e.errno))
    kv(sys.argv[2], "ro=" + flag + ";write=" + wres)
elif op == "expose":
    call({"op": "session_unlock"})
    devs = call({"op": "devices_list"}).get("devices", [])
    hit = [d for d in devs if d.get("uuid") == "__UUID__"]
    r = (call({"op": "vault_expose", "device": hit[0]["device"], "uuid": "__UUID__",
               "directory": "Vault"})
         if hit else {})
    kv("phrase_expose", str(r.get("result", "missing")) + ":" + str(r.get("mount_point", "")))
elif op == "save":
    r = call({"op": "phrase_save", "uuid": "__UUID__", "phrase": TEXTS[sys.argv[3]]})
    if r.get("result") == "phrase_saved":
        kv(sys.argv[2], "saved:" + str(r.get("replaced")))
    else:
        kv(sys.argv[2], str(r.get("result")) + ":" + str(r.get("code", "")))
elif op == "files":
    d = "/run/pyxis/vaults/__UUID__/pyxisos-phrase"
    try:
        names = sorted(os.listdir(d))
    except OSError as e:
        kv(sys.argv[2], "error:" + type(e).__name__)
        sys.exit(0)
    own = [n for n in names if re.fullmatch("[0-9a-f]{16}[.]cred", n)
           and n not in ("0123456789abcdef.cred", "__FOREIGN__")]
    kv(sys.argv[2], "own=" + "+".join(own)
       + ";old=" + ("yes" if "0123456789abcdef.cred" in names else "no")
       + ";foreign=" + ("yes" if "__FOREIGN__" in names else "no")
       + ";other=" + str(len(names) - len(own) - ("0123456789abcdef.cred" in names)
                         - ("__FOREIGN__" in names)))
elif op == "release":
    r = call({"op": "vault_release", "uuid": "__UUID__"})
    kv("phrase_release", r.get("result", "missing"))
elif op == "lock":
    r = call({"op": "session_lock"})
    kv("phrase_lock", "locked" if r.get("unlocked") is False else "error")
"""


# Lines are typed ahead while earlier ones still run. With tty echo on, the
# kernel echoes them as they arrive, into the middle of a command's output
# ("PXV_KV tpm_pcr11=<hex>python3 ..."). Echo off for the phrase scripts:
# bash still shows each line when it reads it, after the previous output.
PHRASE1_SCRIPT = """stty -echo
cp /run/pxv-gate/pcrsig.json /run/systemd/tpm2-pcr-signature.json
cp /run/pxv-gate/pcrpkey.pem /run/systemd/tpm2-pcr-public-key.pem
cat > /run/pxv-tpm.py <<'PXVTPM'
__TPMPY__PXVTPM
cat > /run/pxv-phrase.py <<'PXVPH'
__SYSDPY__PXVPH
echo PXV_KV tpm_present=$([ -c /dev/tpmrm0 ] && echo yes || echo no)
echo PXV_KV tpm_units=$(for u in systemd-tpm2-setup-early systemd-tpm2-setup systemd-tpm2-clear; do printf '%s,' "$(systemctl is-enabled $u.service 2>/dev/null)"; done)
echo PXV_KV tpm_pcr11_start=$(cat /sys/class/tpm/tpm0/pcr-sha256/11 2>/dev/null || echo none)
python3 /run/pxv-tpm.py replay __EVENTS__
echo PXV_KV tpm_pcr11=$(cat /sys/class/tpm/tpm0/pcr-sha256/11 2>/dev/null || echo none)
python3 /run/pxv-tpm.py seal blob1
python3 /run/pxv-tpm.py blob
echo PXV_PHRASE1_DONE
"""


PHRASE2_SCRIPT = """sleep 3
python3 /run/pxv-phrase.py allow
echo PXV_KV phrase_dev=$(udevadm wait --timeout=30 /dev/disk/by-uuid/__UUID__ >/dev/null 2>&1 && echo present || echo missing)
python3 /run/pxv-phrase.py mount
python3 /run/pxv-phrase.py blkro phrase_blkro_mounted write
python3 /run/pxv-phrase.py show phrase_show_vault Vault
python3 /run/pxv-phrase.py show phrase_show_plain Plain
python3 /run/pxv-phrase.py show phrase_show_bad ..
runuser -u pyxis -- /run/pxv-gate/python3 /run/pxv-tpm.py decrypt phrase_pyxis_decrypt blob1
python3 /run/pxv-phrase.py save phrase_save_locked new
python3 /run/pxv-phrase.py expose
python3 /run/pxv-phrase.py blkro phrase_blkro_exposed
python3 /run/pxv-phrase.py save phrase_save_padded padded
python3 /run/pxv-phrase.py files phrase_files_0
python3 /run/pxv-phrase.py save phrase_save_1 new
python3 /run/pxv-phrase.py files phrase_files_1
python3 /run/pxv-phrase.py save phrase_save_2 new
python3 /run/pxv-phrase.py files phrase_files_2
python3 /run/pxv-phrase.py release
python3 /run/pxv-phrase.py mount phrase_mount_empty
python3 /run/pxv-phrase.py blkro phrase_blkro_released write
python3 /run/pxv-phrase.py emptydir phrase_emptydir
python3 /run/pxv-phrase.py save phrase_save_released new
python3 /run/pxv-phrase.py lock
python3 /run/pxv-phrase.py mount phrase_mount2
python3 /run/pxv-phrase.py show phrase_show_saved Vault
python3 /run/pxv-phrase.py exists phrase_emptydir_after PxvEmpty
python3 /run/pxv-phrase.py exists phrase_wrong_after PxvWrong
python3 /run/pxv-phrase.py eject phrase_eject
echo PXV_PHRASE2A_DONE
"""


# After the UI flow (which ends in a panic lock): the stick is blocked again
# or still allowed, mounted or not. Eject (a no-op if nothing is left), allow
# and mount it for the PCR 7 check.
PHRASE2B_SCRIPT = """python3 /run/pxv-phrase.py eject phrase_eject2
python3 /run/pxv-phrase.py allow phrase_allow3
echo PXV_KV phrase_dev3=$(udevadm wait --timeout=30 /dev/disk/by-uuid/__UUID__ >/dev/null 2>&1 && echo present || echo missing)
python3 /run/pxv-phrase.py mount phrase_mount3
python3 /run/pxv-tpm.py extend 7
python3 /run/pxv-phrase.py show phrase_show_after_pcr7 Vault
python3 /run/pxv-tpm.py seal blob2
python3 /run/pxv-tpm.py decrypt phrase_pcr11_before blob2
python3 /run/pxv-tpm.py extend 11
python3 /run/pxv-tpm.py decrypt phrase_pcr11_after blob2
stty echo
echo PXV_PHRASE2_DONE
"""


PHRASE1_DONE = re.compile(rb"[\r\n]PXV_PHRASE1_DONE")


PHRASE2_DONE = re.compile(rb"[\r\n]PXV_PHRASE2_DONE")


PHRASE2A_DONE = re.compile(rb"[\r\n]PXV_PHRASE2A_DONE")


def phrase_scripts(events: list[bytes]) -> tuple[str, str, str]:
    tpm_py = PHRASE_TPM_PY.replace("__PHRASE__", PHRASE_TEXT)
    sysd_py = (PHRASE_SYSD_PY.replace("__PHRASE__", PHRASE_TEXT)
               .replace("__NEWPHRASE__", PHRASE_NEW_TEXT)
               .replace("__FOREIGN__", PHRASE_FOREIGN)
               .replace("__UUID__", PHRASE_UUID)
               .replace("__STICK_UUID__", STICK_UUID))
    first = (PHRASE1_SCRIPT.replace("__TPMPY__", tpm_py)
             .replace("__SYSDPY__", sysd_py)
             .replace("__EVENTS__", ",".join(e.hex() for e in events)))
    return (first, PHRASE2_SCRIPT.replace("__UUID__", PHRASE_UUID),
            PHRASE2B_SCRIPT.replace("__UUID__", PHRASE_UUID))


def run_phrase(vm: "VM", kv: dict[str, str], events: list[bytes],
               artifacts: str) -> bool:
    """C4: seal a phrase in the guest's TPM, hand it back on a new USB stick,
    and let sysd unseal it. Adds tpm_* and phrase_* keys."""
    if vm.qmp is None:
        return False
    first, second, third = phrase_scripts(events)
    start = len(vm.console.raw())
    vm.console.send_paced(first)
    try:
        vm.console.expect(PHRASE1_DONE, timeout=300, from_pos=start)
    except TimeoutError:
        log("  PXV_PHRASE1_DONE never appeared")
        return False
    out = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
    kv.update({k: v for k, v in out.items() if k in PHRASE_KV})
    blob = out.get("phrase_blob", "")
    if not re.fullmatch(r"[A-Za-z0-9+/=]{64,}", blob):
        log("  no sealed phrase came back from the guest")
        return False
    stick = os.path.join(artifacts, "phrase-stick.img")
    make_phrase_stick(stick, blob)
    try:
        vm.qmp.command("blockdev-add", **{
            "node-name": "pxphrase", "driver": "raw", "read-only": False,
            "file": {"driver": "file", "filename": stick, "read-only": False}})
        vm.qmp.command("device_add", driver="usb-storage", bus="xhci.0",
                       drive="pxphrase", id="pxphrasedev", serial="pxvphrase",
                       removable=True)
    except QmpError as e:
        log(f"  phrase stick hot-plug failed: {e}")
        return False
    log("  sealed phrase handed back on a new USB stick; sysd unseals it")
    start = len(vm.console.raw())
    vm.console.send_paced(second)
    try:
        vm.console.expect(PHRASE2A_DONE, timeout=300, from_pos=start)
    except TimeoutError:
        log("  PXV_PHRASE2A_DONE never appeared")
        return False
    out = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
    kv.update({k: v for k, v in out.items() if k in PHRASE_KV})
    # F9/C4: the UI itself, driven by keys, while the saved phrase unseals;
    # then F7, importing that vault to a second stick.
    run_ui_flow(vm, kv, artifacts)
    start = len(vm.console.raw())
    vm.console.send_paced(third)
    try:
        vm.console.expect(PHRASE2_DONE, timeout=300, from_pos=start)
    except TimeoutError:
        log("  PXV_PHRASE2_DONE never appeared")
        return False
    out = parse_probe_output(ANSI_RE.sub(b"", vm.console.raw()[start:]))
    kv.update({k: v for k, v in out.items() if k in PHRASE_KV})
    return all(k in kv for k in PHRASE_KV)


def eval_phrase_static(report: Report, raw: dict[str, bytes],
                       sb_cert_pubkey: bytes | None) -> None:
    """C4: the UKI carries the signed PCR 11 policy and the PCR key."""
    group = "phrase"
    sig = raw.get(".pcrsig", b"").rstrip(b"\0")
    try:
        policies = json.loads(sig).get("sha256", []) if sig else []
    except ValueError:
        policies = []
    pcr11 = [p for p in policies if p.get("pcrs") == [11]]
    report.add(group, "the UKI carries signed PCR 11 policies (.pcrsig)", "LAW-00.5",
               len(pcr11) >= len(PCR11_PHASES),
               f"{len(pcr11)} sha256 PCR 11 policies (want one per boot phase, "
               f">= {len(PCR11_PHASES)})")
    pkey = raw.get(".pcrpkey", b"").rstrip(b"\0")
    try:
        pub = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"],
                             input=pkey, capture_output=True, check=True).stdout
    except (subprocess.CalledProcessError, OSError):
        pub = b""
    detail = "no .pcrpkey" if not pub else "public key present"
    ok = bool(pub)
    if pub and sb_cert_pubkey is not None:
        ok = pub != sb_cert_pubkey
        detail += ", not the Secure Boot key" if ok else ", IS the Secure Boot key"
    want = os.environ.get("PYXIS_PCR_CERT")
    if pub and want and os.path.exists(want):
        cert = subprocess.run(["openssl", "x509", "-in", want, "-noout", "-pubkey"],
                              capture_output=True, check=True).stdout
        mine = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"],
                              input=cert, capture_output=True, check=True).stdout
        ok = ok and mine == pub
        detail += ", matches PYXIS_PCR_CERT" if mine == pub else ", NOT PYXIS_PCR_CERT"
    report.add(group, "the UKI's PCR key is the separate PCR-policy key", "LAW-00.5",
               ok, detail)


def eval_phrase_tests(report: Report, kv: dict[str, str], expected_pcr11: bytes) -> None:
    group = "phrase"
    report.add(group, "the VM has a TPM 2.0 (harness check)", "LAW-04.6",
               kv.get("tpm_present") == "yes", f"tpmrm0: {kv.get('tpm_present', '?')}")
    report.add(group, "TPM setup and clear units are masked", "LAW-00.5",
               kv.get("tpm_units") == "masked,masked,masked,",
               f"units: {kv.get('tpm_units', '?')}")
    report.add(group, "replayed boot measurements give the signed PCR 11 (harness)",
               "LAW-04.6", kv.get("tpm_replay_rc") == "0"
               and kv.get("tpm_pcr11", "").lower() == expected_pcr11.hex(),
               f"rc={kv.get('tpm_replay_rc', '?')}, PCR 11 "
               f"{'matches' if kv.get('tpm_pcr11', '').lower() == expected_pcr11.hex() else 'differs'}")
    report.add(group, "the phrase seals through varlink with the signed policy",
               "LAW-00.5", kv.get("blob1") == "ok", f"seal: {kv.get('blob1', '?')}")
    report.add(group, "sysd shows the phrase from the read-only vault medium",
               "LAW-04.6", kv.get("phrase_show_vault") == "shown:match",
               f"allow={kv.get('phrase_allow', '?')}, mount={kv.get('phrase_mount', '?')}, "
               f"show={kv.get('phrase_show_vault', '?')}")
    report.add(group, "a vault without a phrase file says none is saved", "LAW-04.6",
               kv.get("phrase_show_plain") == "none_saved",
               f"show={kv.get('phrase_show_plain', '?')}")
    report.add(group, "a bad vault directory name is refused", "LAW-03.2",
               kv.get("phrase_show_bad", "").startswith("error:"),
               f"show(..)={kv.get('phrase_show_bad', '?')}")
    report.add(group, "the pyxis user cannot unseal the phrase", "LAW-01.1",
               kv.get("phrase_pyxis_decrypt", "").startswith("error:"),
               f"decrypt as pyxis: {kv.get('phrase_pyxis_decrypt', '?')}")
    save = {k: kv.get(k, "?") for k in (
        "phrase_save_locked", "phrase_expose", "phrase_save_padded", "phrase_files_0",
        "phrase_save_1", "phrase_files_1", "phrase_save_2", "phrase_files_2",
        "phrase_release", "phrase_save_released", "phrase_lock", "phrase_mount2",
        "phrase_show_saved")}
    report.add(group, "saving a phrase is refused while the session is locked",
               "LAW-00.5", save["phrase_save_locked"] == "error:locked",
               f"save while locked: {save['phrase_save_locked']}")
    report.add(group, "a padded phrase is refused and nothing is written",
               "LAW-00.5", save["phrase_expose"].startswith("vault_exposed:")
               and save["phrase_save_padded"] == "error:invalid_request"
               and save["phrase_files_0"] == "own=;old=yes;foreign=yes;other=0",
               f"expose={save['phrase_expose']}, save={save['phrase_save_padded']}, "
               f"files={save['phrase_files_0']}")
    own1 = re.fullmatch(r"own=([0-9a-f]{16}\.cred);old=no;foreign=yes;other=0",
                        save["phrase_files_1"])
    own2 = re.fullmatch(r"own=([0-9a-f]{16}\.cred);old=no;foreign=yes;other=0",
                        save["phrase_files_2"])
    report.add(group, "saving through the exposure replaces this PC's phrase "
                      "and keeps the other PC's file", "LAW-00.5",
               save["phrase_save_1"] == "saved:1" and own1 is not None,
               f"save={save['phrase_save_1']}, files={save['phrase_files_1']}")
    report.add(group, "saving again leaves exactly one new file for this PC",
               "LAW-00.5", save["phrase_save_2"] == "saved:1" and own2 is not None
               and own1 is not None and own1.group(1) != own2.group(1),
               f"save={save['phrase_save_2']}, files={save['phrase_files_2']}")
    report.add(group, "without an exposure, saving is refused", "LAW-03.4",
               save["phrase_release"] == "ok"
               and save["phrase_save_released"] == "error:not_found",
               f"release={save['phrase_release']}, save={save['phrase_save_released']}")
    report.add(group, "after locking, sysd shows the saved phrase before unlock",
               "LAW-04.6", save["phrase_lock"] == "locked"
               and save["phrase_mount2"] == "mounted"
               and save["phrase_show_saved"] == "shown:match_new",
               f"lock={save['phrase_lock']}, mount={save['phrase_mount2']}, "
               f"show={save['phrase_show_saved']}")
    eval_ui_flow(report, kv)
    report.add(group, "after PCR 7 changes the phrase is not shown", "LAW-00.5",
               kv.get("tpm_extend_7") == "0"
               and kv.get("phrase_mount3") == "mounted"
               and kv.get("phrase_show_after_pcr7") == "not_unsealed",
               f"mount={kv.get('phrase_mount3', '?')}, "
               f"show={kv.get('phrase_show_after_pcr7', '?')}")
    report.add(group, "after PCR 11 changes the phrase does not unseal", "LAW-00.5",
               kv.get("phrase_pcr11_before") == "ok:match"
               and kv.get("tpm_extend_11") == "0"
               and kv.get("phrase_pcr11_after", "").startswith("error:"),
               f"before={kv.get('phrase_pcr11_before', '?')}, "
               f"after={kv.get('phrase_pcr11_after', '?')}")
