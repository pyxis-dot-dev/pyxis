"""Real-UI flows driven via QMP keys (unlock, phrase, import, and vault recovery)."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import time

from .common import (
    REPO_ROOT,
    Report,
    die_env,
    log,
)
from .vm import QmpError, VM
from .toram import hotkey_step
from .vault import VAULT_CLI


PHRASE_KV = (
    "tpm_present", "tpm_units", "tpm_pcr11_start", "tpm_replay_rc", "tpm_pcr11",
    "blob1", "phrase_allow", "phrase_dev", "phrase_mount", "phrase_show_vault",
    "phrase_show_plain", "phrase_show_bad", "phrase_pyxis_decrypt",
    "phrase_save_locked", "phrase_expose", "phrase_save_padded", "phrase_files_0",
    "phrase_save_1", "phrase_files_1", "phrase_save_2", "phrase_files_2",
    "phrase_release", "phrase_save_released", "phrase_lock", "phrase_mount2",
    "phrase_show_saved", "phrase_mount_empty", "phrase_emptydir",
    "phrase_blkro_mounted", "phrase_blkro_exposed", "phrase_blkro_released",
    "phrase_emptydir_after", "phrase_wrong_after", "phrase_eject", "ui_boot_medium", "ui_other_sticks", "ui_cursor", "ui_listed", "ui_allow",
    "ui_phrase", "ui_wrong", "ui_open", "ui_saved", "ui_saved_show", "ui_panic",
    "ui_imp_prep",
    "ui_imp_listed", "ui_imp_screen", "ui_import", "ui_imp_files", "ui_imp_panic",
    "ui_rec_prep", "ui_rec_listed", "ui_rec_phrase", "ui_rec_open", "ui_rec_done",
    "ui_rec_files", "ui_rec_reopened", "ui_rec_panic",
    "ui_recb_prep", "ui_recb_prept", "ui_recb_listed", "ui_recb_phrase", "ui_recb_open", "ui_recb_done",
    "ui_recb_files", "ui_recb_reopened", "ui_recb_panic", "phrase_mount3", "tpm_extend_7", "phrase_show_after_pcr7", "blob2", "phrase_pcr11_before",
    "tpm_extend_11", "phrase_pcr11_after",
)


# F9/C4 UI flow. Letters and digits only: each is one QMP qcode.
UI_VAULT_PASSWORD = "pxvuigate2026"


UI_WRONG_PASSWORD = "pxvwrongpass9"


# C4: typed into the save dialog (letters only: QEMU send-key qcodes).
UI_SAVED_PHRASE = "pxvuiphrase"


IMPORT_UUID = "C4C4-0002"


def make_import_stick(path: str) -> None:
    """F7: an empty FAT stick, the import target."""
    with open(path, "wb") as f:
        f.truncate(32 * 1024 * 1024)
    subprocess.run(["mkfs.vfat", "-i", IMPORT_UUID.replace("-", ""), "-n",
                    "PXIMPORT", path], check=True, stdout=subprocess.DEVNULL)


RECOVER_UUID = "C4C4-0003"


RECOVER_DIR = "Vault"


# The recover screen prefills "<folder> recovered" (F8).
RECOVER_NEW_DIR = RECOVER_DIR + " recovered"


RECOVER_FILES = {"pxv-rec-a.txt": b"pyxisOS F8 recovered A\n",
                 "pxv-rec-b.txt": b"pyxisOS F8 recovered B, the newer one\n"}


def _recover_cli(*args: str) -> "subprocess.CompletedProcess[str]":
    repo = REPO_ROOT
    cli = os.path.join(repo, VAULT_CLI)
    if not os.path.isfile(cli):
        die_env(f"the F8 recover test needs {VAULT_CLI}: run `cargo build --release "
                f"-p pyxis-cli` first")
    return subprocess.run([cli, "--password-stdin", *args],
                          input=UI_VAULT_PASSWORD + "\n", capture_output=True, text=True)


def _recover_list(vdir: str) -> list[str]:
    out = _recover_cli("list", vdir).stdout
    return sorted(row.split()[3] for row in out.splitlines()
                  if len(row.split()) == 4 and row.split()[2] == "bytes")


def _sha256(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def make_recover_stick(path: str, uuid: str = RECOVER_UUID) -> dict[str, str]:
    """F8: a FAT stick whose Vault/ is degraded the way a crash leaves it: the
    older superblock copy torn, the newer one (with both files) intact. Returns
    the SHA-256 of vault.pxh and vault.pxc as copied onto the stick."""
    work = os.path.join(os.path.dirname(path), "recover-work")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    vdir = os.path.join(work, "vault")
    r = _recover_cli("create", vdir, "--strength", "low", "--pages", "8")
    if r.returncode != 0:
        die_env(f"F8: pyxis create failed: {r.stderr.strip()[-200:]}")
    for name, data in RECOVER_FILES.items():
        src = os.path.join(work, name)
        with open(src, "wb") as f:
            f.write(data)
        if _recover_cli("add", vdir, src).returncode != 0:
            die_env(f"F8: pyxis add {name} failed")
    # Tear the copy holding the older generation: the vault then opens the
    # newer one read-only, "degraded", with every file (Vault Law 13).
    container = os.path.join(vdir, "vault.pxc")
    page = 1024 * 1024
    for slot in (1, 0):
        with open(container, "r+b") as f:
            f.seek(slot * page + 50)
            b = f.read(1)
            f.seek(slot * page + 50)
            f.write(bytes([b[0] ^ 0xFF]))
        check = _recover_cli("check", vdir)
        if ("degraded" in check.stdout and check.returncode != 0
                and _recover_list(vdir) == sorted(RECOVER_FILES)):
            break
        with open(container, "r+b") as f:
            f.seek(slot * page + 50)
            f.write(b)
    else:
        die_env("F8: could not make a degraded vault that still lists both files")
    with open(path, "wb") as f:
        f.truncate(64 * 1024 * 1024)
    subprocess.run(["mkfs.vfat", "-i", uuid.replace("-", ""), "-n",
                    "PXRECOVER", path], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["mmd", "-i", path, "::" + RECOVER_DIR], check=True)
    header = os.path.join(vdir, "vault.pxh")
    subprocess.run(["mcopy", "-i", path, header, container, "::" + RECOVER_DIR + "/"],
                   check=True)
    return {"vault.pxh": _sha256(header), "vault.pxc": _sha256(container)}


def check_recover_stick(path: str, before: dict[str, str], kv: dict[str, str],
                        target: str = "", prefix: str = "rec_host") -> None:
    """F8, on the host after unplugging: the new folder's files (on `target`,
    default the same stick), a full `pyxis check` and listing of the
    recovered vault, and the original's hashes. Adds <prefix>_* keys."""
    target = target or path
    out = os.path.join(os.path.dirname(path), "recover-out")
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    new = os.path.join(out, "new")
    r = subprocess.run(["mcopy", "-s", "-i", target, "::" + RECOVER_NEW_DIR, new],
                       capture_output=True, text=True)
    names = sorted(os.listdir(new)) if r.returncode == 0 and os.path.isdir(new) else []
    kv[prefix + "_names"] = "+".join(names) or "missing"
    check = _recover_cli("check", new) if names else None
    kv[prefix + "_check"] = ("missing" if check is None else
                             "ok" if check.returncode == 0 and "degraded" not in check.stdout
                             else f"rc{check.returncode}")
    kv[prefix + "_list"] = "+".join(_recover_list(new)) if names else "missing"
    exported = os.path.join(out, "exported")
    os.makedirs(exported)
    differs = []
    for name, data in RECOVER_FILES.items():
        ok = bool(names) and _recover_cli("export", new, name, exported).returncode == 0
        try:
            with open(os.path.join(exported, name), "rb") as f:
                ok = ok and f.read() == data
        except OSError:
            ok = False
        if not ok:
            differs.append(name)
    kv[prefix + "_content"] = "same" if not differs else "differs:" + ",".join(differs)
    header = os.path.join(new, "vault.pxh")
    kv[prefix + "_fresh"] = ("yes" if os.path.isfile(header)
                             and _sha256(header) != before["vault.pxh"] else "no")
    r = subprocess.run(["mdir", "-b", "-i", path, "::" + RECOVER_DIR],
                       capture_output=True, text=True)
    kv[prefix + "_orig_names"] = "+".join(sorted(
        line.rstrip("/").rsplit("/", 1)[-1] for line in r.stdout.splitlines()
        if line.strip())) or "none"
    # Top-level entries on the source stick: B must create nothing there.
    r = subprocess.run(["mdir", "-b", "-i", path, "::"], capture_output=True, text=True)
    kv[prefix + "_source_dirs"] = "+".join(sorted(
        line.rstrip("/").rsplit("/", 1)[-1] for line in r.stdout.splitlines()
        if line.strip())) or "none"
    orig = os.path.join(out, "orig")
    os.makedirs(orig)
    same = True
    for name, digest in before.items():
        dst = os.path.join(orig, name)
        r = subprocess.run(["mcopy", "-i", path, f"::{RECOVER_DIR}/{name}", dst],
                           capture_output=True)
        same = same and r.returncode == 0 and _sha256(dst) == digest
    kv[prefix + "_orig"] = "same" if same else "changed"
    shutil.rmtree(out, ignore_errors=True)


def run_recover_flow(vm: "VM", kv: dict[str, str], artifacts: str,
                     step, press, type_text, shot, wait_drawn) -> None:
    """F8 (option A): after the F7 flow's panic lock, a stick with a degraded
    vault is plugged in and only it is allowed and mounted read-only. Keys:
    Enter opens the vault tile, the password, Enter; the degraded banner's
    "Recover this vault…" has the focus: Enter, Tab to the password (the new
    folder's name is prefilled), the password, Enter; Enter on the summary
    opens the recovered vault. Adds ui_rec_* and rec_host_* keys."""
    py = "python3 /run/pxv-phrase.py"
    stick = os.path.join(artifacts, "recover-stick.img")
    before = make_recover_stick(stick)
    vm.qmp.command("blockdev-add", **{
        "node-name": "pxrecover", "driver": "raw", "read-only": False,
        "file": {"driver": "file", "filename": stick, "read-only": False}})
    vm.qmp.command("device_add", driver="usb-storage", bus="xhci.0",
                   drive="pxrecover", id="pxrecoverdev", serial="pxvrecover",
                   removable=True)
    step(f"{UI_STOP}; {py} preprecover ui_rec_prep {RECOVER_UUID} pxvrecover; "
         f"{py} cursor; "
         "systemctl restart pyxis-ui.service", "R0", 150)
    wait_drawn()
    step(f"{py} uiwait ui_rec_listed listed 60 {RECOVER_UUID}", "R1", 90)
    time.sleep(3)
    shot("R1")
    press("ret")
    step(f"{py} uiwait ui_rec_phrase phrase 60 {RECOVER_UUID}", "R2", 90)
    time.sleep(3)
    shot("R2")
    type_text(UI_VAULT_PASSWORD)
    press("ret")
    step(f"{py} uiwait ui_rec_open open 120 {RECOVER_UUID}", "R3", 150)
    time.sleep(3)
    shot("R3")
    press("ret")
    time.sleep(3)
    shot("R4")
    press("tab")
    time.sleep(1)
    type_text(UI_VAULT_PASSWORD)
    press("ret")
    step(f"{py} uiwait ui_rec_done recovered 180 {RECOVER_UUID}", "R5", 210)
    time.sleep(3)
    shot("R5")
    step(f"{py} recfiles ui_rec_files {RECOVER_UUID}", "R6", 60)
    press("ret")
    time.sleep(3)
    press("ctrl", "k")
    time.sleep(2)
    type_text("phrase")
    time.sleep(2)
    press("ret")
    time.sleep(3)
    type_text(UI_SAVED_PHRASE)
    press("ret")
    step(f"{py} uiwait ui_rec_reopened saved 60 {RECOVER_UUID}", "R7", 90)
    shot("R7")
    press("ctrl", "alt", "esc")
    step(f"{py} uiwait ui_rec_panic panic 60 {RECOVER_UUID}", "R8", 90)
    try:
        vm.qmp.command("device_del", id="pxrecoverdev")
        time.sleep(2)
        vm.qmp.command("blockdev-del", **{"node-name": "pxrecover"})
    except QmpError as e:
        log(f"  recover stick removal: {e}")
    check_recover_stick(stick, before, kv)
    run_recover_b_flow(vm, kv, artifacts, step, press, type_text, shot, wait_drawn)


RECOVER_B_UUID = "C4C4-0004"


RECOVER_TARGET_UUID = "C4C4-0005"


def run_recover_b_flow(vm: "VM", kv: dict[str, str], artifacts: str,
                       step, press, type_text, shot, wait_drawn) -> None:
    """F8 option B: a fresh degraded stick and an empty FAT stick, both
    mounted read-only. Keys: Enter opens the vault, password, Enter; Enter on
    "Recover this vault…"; Shift+Tab to "Recover onto", Enter, Down, Enter
    picks the second stick; Tab, password, Enter; Enter on the summary.
    Adds ui_recb_* and recb_host_* keys."""
    py = "python3 /run/pxv-phrase.py"
    src = os.path.join(artifacts, "recover-b-stick.img")
    dst = os.path.join(artifacts, "recover-target.img")
    before = make_recover_stick(src, RECOVER_B_UUID)
    with open(dst, "wb") as f:
        f.truncate(64 * 1024 * 1024)
    subprocess.run(["mkfs.vfat", "-i", RECOVER_TARGET_UUID.replace("-", ""), "-n",
                    "PXTARGET", dst], check=True, stdout=subprocess.DEVNULL)
    for node, dev, serial, image in (("pxrecb", "pxrecbdev", "pxvrecb", src),
                                     ("pxrect", "pxrectdev", "pxvrect", dst)):
        vm.qmp.command("blockdev-add", **{
            "node-name": node, "driver": "raw", "read-only": False,
            "file": {"driver": "file", "filename": image, "read-only": False}})
        vm.qmp.command("device_add", driver="usb-storage", bus="xhci.0",
                       drive=node, id=dev, serial=serial, removable=True)
    step(f"{UI_STOP}; {py} preprecover ui_recb_prep {RECOVER_B_UUID} pxvrecb; "
         f"{py} preprecover ui_recb_prept {RECOVER_TARGET_UUID} pxvrect; "
         f"{py} cursor; systemctl restart pyxis-ui.service", "B0", 200)
    wait_drawn()
    step(f"{py} uiwait ui_recb_listed listed 60 {RECOVER_B_UUID}", "B1", 90)
    time.sleep(3)
    shot("B1")
    press("ret")
    step(f"{py} uiwait ui_recb_phrase phrase 60 {RECOVER_B_UUID}", "B2", 90)
    time.sleep(3)
    type_text(UI_VAULT_PASSWORD)
    press("ret")
    step(f"{py} uiwait ui_recb_open open 120 {RECOVER_B_UUID}", "B3", 150)
    time.sleep(3)
    shot("B3")
    press("ret")
    time.sleep(3)
    shot("B4")
    press("shift", "tab")
    time.sleep(1)
    press("ret")
    time.sleep(2)
    shot("B5")
    press("down")
    time.sleep(1)
    press("ret")
    time.sleep(2)
    shot("B6")
    press("tab")
    time.sleep(1)
    type_text(UI_VAULT_PASSWORD)
    press("ret")
    step(f"{py} uiwait ui_recb_done recovered_b 180 {RECOVER_TARGET_UUID}", "B7", 210)
    time.sleep(3)
    shot("B7")
    step(f"{py} recfiles ui_recb_files {RECOVER_TARGET_UUID} {RECOVER_B_UUID}", "B8", 60)
    press("ret")
    time.sleep(3)
    press("ctrl", "k")
    time.sleep(2)
    type_text("phrase")
    time.sleep(2)
    press("ret")
    time.sleep(3)
    type_text(UI_SAVED_PHRASE)
    press("ret")
    step(f"{py} uiwait ui_recb_reopened saved 60 {RECOVER_TARGET_UUID}", "B9", 90)
    shot("B9")
    press("ctrl", "alt", "esc")
    step(f"{py} uiwait ui_recb_panic panic 60 {RECOVER_TARGET_UUID}", "B10", 90)
    for node, dev in (("pxrecb", "pxrecbdev"), ("pxrect", "pxrectdev")):
        try:
            vm.qmp.command("device_del", id=dev)
            time.sleep(2)
            vm.qmp.command("blockdev-del", **{"node-name": node})
        except QmpError as e:
            log(f"  recover-B stick removal: {e}")
    check_recover_stick(src, before, kv, target=dst, prefix="recb_host")


def run_ui_flow(vm: "VM", kv: dict[str, str], artifacts: str = "") -> None:
    """Drive the real UI with QEMU's keyboard: restart it on the start
    screen with the phrase stick blocked, Enter allows the stick (focused
    "Use" button), Enter opens the vault (focused tile), which asks sysd for
    the phrase; a wrong password, then the right one; Ctrl+Alt+Escape. Each
    step is judged by what reached sysd (its audit lines) and by the mounts
    and the vault lock, never by pixels. Adds ui_* keys."""
    if vm.qmp is None:
        return
    py = "python3 /run/pxv-phrase.py"

    def step(command: str, tag: str, timeout: float = 120) -> None:
        kv.update({k: v for k, v in hotkey_step(vm, command, tag, timeout).items()
                   if k in PHRASE_KV})

    def press(*keys: str) -> None:
        vm.qmp.command("send-key", keys=[{"type": "qcode", "data": k} for k in keys])

    def type_text(text: str) -> None:
        for ch in text:
            press(ch)
            time.sleep(0.08)

    shots = os.path.dirname(vm.qemu_log)

    def shot(tag: str) -> None:
        vm.screendump(os.path.join(shots, f"screen-ui-{tag}.ppm"))

    def wait_drawn() -> None:
        # The restarted UI must be on screen before any key is sent: keys
        # sent to a black screen are lost or land on a later widget.
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            scr = vm.screendump(os.path.join(shots, "screen-uiflow.ppm"))
            if scr is not None and scr.looks_like_ui():
                return
            time.sleep(1)
        log("  UI flow: the restarted UI never appeared on screen")

    step(f"{UI_STOP}; {py} allowothers ui_other_sticks; {py} cursor; "
         "systemctl restart pyxis-ui.service", "U0")
    wait_drawn()
    # The start screen has listed the sticks and mounted every stick allowed
    # by allowothers; one frame later the first "Use" button is focused.
    step(f"{py} uiwait ui_listed listed_ready 60", "U1", 90)
    time.sleep(2)
    shot("U1")
    try:
        press("ret")
        step(f"{py} uiwait ui_allow allowed 60", "U2", 90)
        shot("U2")
        time.sleep(2)
        press("ret")
        step(f"{py} uiwait ui_phrase phrase 60", "U3", 90)
        shot("U3")
        time.sleep(3)
        type_text(UI_WRONG_PASSWORD)
        press("ret")
        # Nothing may reach sysd, so there is no event to wait for: give the
        # read-only check (Argon2 "low") ample time, then look.
        step(f"{py} uiwait ui_wrong none 10", "U4", 60)
        shot("U4")
        type_text(UI_VAULT_PASSWORD)
        press("ret")
        step(f"{py} uiwait ui_open open 90", "U5", 120)
        shot("U5")
        # C4: Ctrl+K, "phrase", Enter opens "Phrase for this PC"; the field
        # has the focus; type the phrase, Enter saves it through sysd.
        time.sleep(3)
        press("ctrl", "k")
        time.sleep(2)
        type_text("phrase")
        time.sleep(2)
        shot("P0")
        press("ret")
        time.sleep(3)
        shot("P1")
        type_text(UI_SAVED_PHRASE)
        press("ret")
        step(f"{py} uiwait ui_saved saved 60", "P2", 90)
        shot("P2")
        step(f"{py} showtext ui_saved_show Vault {UI_SAVED_PHRASE}", "P3", 60)
        press("ctrl", "alt", "esc")
        step(f"{py} uiwait ui_panic panic 60", "U6", 90)
        shot("U6")
        if artifacts:
            run_import_flow(vm, kv, artifacts, step, press, type_text, shot,
                            wait_drawn)
            run_recover_flow(vm, kv, artifacts, step, press, type_text, shot,
                             wait_drawn)
    except QmpError as e:
        log(f"  QMP send-key failed: {e}")
    # For the log only: sysd, usbguard and kernel lines since the UI restart,
    # with monotonic times (logs/probe-serial.log, screen-ui-*.ppm).
    cur = "--after-cursor=$(cat /run/pxv-ui-cursor)"
    hotkey_step(vm, "echo PXV_UIDIAG_BEGIN; "
                f"journalctl -q --no-pager -o short-monotonic {cur} -u pyxis-sysd -u usbguard; "
                f"journalctl -q --no-pager -o short-monotonic {cur} -k; "
                "echo PXV_UIDIAG_END", "U7", 60)


# The start screen mounts every allowed stick it sees. Left running while root
# allows and mounts the sticks for the next flow, it can win the race for one,
# and root's own device_mount then answers "already mounted" (conflict). So the
# UI is stopped first; each setup step ends by restarting it.
UI_STOP = "systemctl stop pyxis-ui.service"


def run_import_flow(vm: "VM", kv: dict[str, str], artifacts: str,
                    step, press, type_text, shot, wait_drawn) -> None:
    """F7: after the F9 flow's panic lock. An empty FAT stick is plugged in;
    root allows and mounts it and the phrase stick read-only and restarts the
    UI. Keys: the vault tile has the focus, Tab reaches its "More actions",
    Enter opens that menu with "Import to another stick" focused, Enter opens
    it (folder name prefilled, focused), Enter, the source password, Enter.
    Adds ui_imp_* keys."""
    py = "python3 /run/pxv-phrase.py"
    stick = os.path.join(artifacts, "import-stick.img")
    make_import_stick(stick)
    vm.qmp.command("blockdev-add", **{
        "node-name": "pximport", "driver": "raw", "read-only": False,
        "file": {"driver": "file", "filename": stick, "read-only": False}})
    vm.qmp.command("device_add", driver="usb-storage", bus="xhci.0",
                   drive="pximport", id="pximportdev", serial="pxvimport",
                   removable=True)
    step(f"{UI_STOP}; {py} prepimport ui_imp_prep {IMPORT_UUID}; {py} cursor; "
         "systemctl restart pyxis-ui.service", "I0", 150)
    wait_drawn()
    step(f"{py} uiwait ui_imp_listed listed 60", "I1", 90)
    time.sleep(3)
    shot("I1")
    press("tab")
    time.sleep(1)
    press("ret")
    time.sleep(2)
    shot("I1b")
    press("ret")
    step(f"{py} uiwait ui_imp_screen phrase 60 {IMPORT_UUID}", "I2", 90)
    time.sleep(3)
    shot("I2")
    press("ret")
    time.sleep(1)
    type_text(UI_VAULT_PASSWORD)
    press("ret")
    step(f"{py} uiwait ui_import open 120 {IMPORT_UUID}", "I3", 150)
    shot("I3")
    step(f"{py} importcheck ui_imp_files {IMPORT_UUID}", "I4", 60)
    press("ctrl", "alt", "esc")
    step(f"{py} uiwait ui_imp_panic panic 60 {IMPORT_UUID}", "I5", 90)
    # Unplug it again: the later tests expect their own set of sticks.
    try:
        vm.qmp.command("device_del", id="pximportdev")
        time.sleep(2)
        vm.qmp.command("blockdev-del", **{"node-name": "pximport"})
    except QmpError as e:
        log(f"  import stick removal: {e}")


def _ui_step(kv: dict[str, str], key: str) -> tuple[dict[str, str], list[str]]:
    st = dict(e.split("=", 1) for e in kv.get(key, "").split(";") if "=" in e)
    audit = [a for a in st.get("audit", "").split("+") if a and a != "none"]
    return st, audit


def eval_ui_flow(report: Report, kv: dict[str, str]) -> None:
    """F9/C4: the start and unlock screens, driven by keys (run_ui_flow)."""
    group = "ui"
    report.add(group, "the stick is ejected and the UI restarted on the start "
                      "screen (control)", "F9",
               kv.get("phrase_eject") == "ejected:True:True"
               and all(x.endswith(":ok")
                       for x in kv.get("ui_other_sticks", "?").split("+")
                       if x != "none")
               and kv.get("ui_cursor") == "ok"
               and _ui_step(kv, "ui_listed")[0].get("met") == "yes",
               f"eject={kv.get('phrase_eject', '?')}, "
               f"other sticks allowed={kv.get('ui_other_sticks', '?')}, "
               f"cursor={kv.get('ui_cursor', '?')}, "
               f"listed={kv.get('ui_listed', '?')}")
    st, audit = _ui_step(kv, "ui_allow")
    report.add(group, "Enter on the start screen allows the stick and mounts it "
                      "read-only", "F9",
               st.get("met") == "yes" and "usb_storage_allow:ok" in audit
               and st.get("mounted") == "yes" and st.get("exposed") == "no"
               and not any(a.startswith(("session_unlock", "vault_expose"))
                           for a in audit),
               kv.get("ui_allow", "?"))
    # The last step's audit holds every request since the UI restart.
    full = _ui_step(kv, "ui_panic")[1] or _ui_step(kv, "ui_open")[1]
    mounts = [a for a in full if a.startswith("device_mount:")]
    report.add(group, "mounting an already-mounted volume answers conflict, not "
                      "an error (start-screen refresh keeps it listed)", "F9",
               bool(mounts) and "device_mount:io" not in mounts,
               "device_mount outcomes: " + (", ".join(sorted(set(mounts))) or "none"))
    st, audit = _ui_step(kv, "ui_phrase")
    report.add(group, "Enter on the vault asks sysd for the phrase before the "
                      "password, and it unseals", "LAW-04.6",
               st.get("met") == "yes" and "phrase_show:shown" in audit
               and not any(a.startswith("session_unlock") for a in audit),
               kv.get("ui_phrase", "?"))
    st, audit = _ui_step(kv, "ui_wrong")
    report.add(group, "a wrong password never reaches sysd", "F9",
               bool(st) and st.get("exposed") == "no"
               and st.get("lock") == "missing"
               and not any(a.startswith(("session_unlock", "vault_expose"))
                           for a in audit),
               kv.get("ui_wrong", "?"))
    st, audit = _ui_step(kv, "ui_open")
    order = [a for a in audit if a.startswith(("session_unlock", "vault_expose"))]
    report.add(group, "the right password unlocks the session, exposes the "
                      "folder and opens the writable copy", "F9",
               st.get("met") == "yes"
               and order[-2:] == ["session_unlock:ok", "vault_expose:ok"]
               and st.get("lock") == "held",
               kv.get("ui_open", "?"))
    st, audit = _ui_step(kv, "ui_saved")
    saves = [a for a in audit if a.startswith("phrase_save:")]
    report.add(group, "with the vault open, Ctrl+K \"Phrase for this PC\" saves a "
                      "typed phrase through sysd, and sysd unseals exactly it", "C4",
               st.get("met") == "yes" and saves == ["phrase_save:ok"]
               and st.get("exposed") == "yes"
               and kv.get("ui_saved_show") == "shown:match",
               f"{kv.get('ui_saved', '?')}; phrase_show for Vault: "
               f"{kv.get('ui_saved_show', '?')}")
    st, audit = _ui_step(kv, "ui_panic")
    report.add(group, "Ctrl+Alt+Escape with the vault open ends the exposure "
                      "(panic lock)", "LAW-05.3",
               st.get("met") == "yes" and st.get("exposed") == "no",
               kv.get("ui_panic", "?"))

    if kv.get("gate_boot_stick") == "combined":
        report.add(group, "a boot stick that also holds a vault partition is not "
                          "marked as the boot medium, so its vault stays offered",
                   "LAW-03.6", kv.get("ui_boot_medium") == "False",
                   f"pxvboot (pyxisOS + vault partition) "
                   f"boot_medium={kv.get('ui_boot_medium', '?')}")
    else:
        report.add(group, "sysd marks the boot-only stick as the boot medium, so the "
                          "start screen does not offer it", "F9",
                   kv.get("ui_boot_medium") == "True",
                   f"pxvboot boot_medium={kv.get('ui_boot_medium', '?')} (the flow "
                   "above ran with it still blocked)")
    ro_ok = "ro=1;write=refused-EPERM"
    report.add(group, "the kernel keeps a mounted stick read-only (BLKROSET) and "
                      "lifts it only while a vault folder is exposed", "M8",
               kv.get("phrase_blkro_mounted") == ro_ok
               and kv.get("phrase_blkro_exposed") == "ro=0;write=skipped"
               and kv.get("phrase_blkro_released") == ro_ok,
               f"mounted: {kv.get('phrase_blkro_mounted', '?')}, exposed: "
               f"{kv.get('phrase_blkro_exposed', '?')}, released and remounted: "
               f"{kv.get('phrase_blkro_released', '?')}")
    report.add(group, "an empty folder sysd created is removed when the exposure "
                      "ends, so the name can be created again", "F7",
               kv.get("phrase_emptydir", "").endswith(
                   "+vault_exposed/+ok+vault_exposed/+ok")
               and kv.get("phrase_emptydir_after") == "absent",
               f"expose/release twice: {kv.get('phrase_emptydir', '?')}, "
               f"mount={kv.get('phrase_mount_empty', '?')}, "
               f"after remount: {kv.get('phrase_emptydir_after', '?')}")
    report.add(group, "vault_expose names the volume: sysd refuses a device that "
                      "holds another one, before anything is written", "F8",
               kv.get("phrase_emptydir", "").startswith("error/conflict+")
               and kv.get("phrase_wrong_after") == "absent",
               f"wrong uuid: {kv.get('phrase_emptydir', '?').split('+')[0]}, "
               f"folder after remount: {kv.get('phrase_wrong_after', '?')}")

    # F7: import the vault to an empty second stick.
    report.add(group, "import: both sticks mounted read-only and the UI restarted "
                      "(control)", "F7",
               kv.get("ui_imp_prep") == "mounted+mounted"
               and _ui_step(kv, "ui_imp_listed")[0].get("met") == "yes",
               f"prep={kv.get('ui_imp_prep', '?')}, listed={kv.get('ui_imp_listed', '?')}")
    st, audit = _ui_step(kv, "ui_imp_screen")
    report.add(group, "import: the screen asks sysd for the source vault's phrase "
                      "before the password", "LAW-04.6",
               st.get("met") == "yes" and "phrase_show:shown" in audit
               and not any(a.startswith(("session_unlock", "vault_expose"))
                           for a in audit),
               kv.get("ui_imp_screen", "?"))
    st, audit = _ui_step(kv, "ui_import")
    order = [a for a in audit if a.startswith(("session_unlock", "vault_expose"))]
    report.add(group, "import: the source password unlocks, the target folder is "
                      "exposed and the UI opens the copy", "F7",
               st.get("met") == "yes"
               and order == ["session_unlock:ok", "vault_expose:ok"]
               and st.get("lock") == "held",
               kv.get("ui_import", "?"))
    files = dict(e.split("=", 1) for e in kv.get("ui_imp_files", "").split(";")
                 if "=" in e)
    names = set(files.get("names", "").split("+"))
    report.add(group, "import: only the ciphertext is copied, byte for byte (no "
                      "phrase files, no side files)", "F7",
               files.get("same") == "yes"
               and {"vault.pxh", "vault.pxc"} <= names
               and names <= {"vault.pxh", "vault.pxc", ".pyxis.lock"},
               kv.get("ui_imp_files", "?"))
    st, audit = _ui_step(kv, "ui_imp_panic")
    report.add(group, "import: Ctrl+Alt+Escape ends the target's exposure",
               "LAW-05.3", st.get("met") == "yes" and st.get("exposed") == "no",
               kv.get("ui_imp_panic", "?"))

    # F8: recover a degraded vault into a new folder on the same stick.
    report.add(group, "recover: the degraded vault's stick is mounted read-only "
                      "and the UI restarted (control)", "F8",
               kv.get("ui_rec_prep") == "ok+mounted"
               and _ui_step(kv, "ui_rec_listed")[0].get("met") == "yes",
               f"prep={kv.get('ui_rec_prep', '?')}, "
               f"listed={kv.get('ui_rec_listed', '?')}")
    st, audit = _ui_step(kv, "ui_rec_open")
    report.add(group, "recover: the degraded vault opens by keyboard (folder "
                      "exposed, lock held)", "F8",
               st.get("met") == "yes", kv.get("ui_rec_open", "?"))
    st, audit = _ui_step(kv, "ui_rec_done")
    seq = [a for a in audit if a.split(":")[0] in (
        "session_unlock", "session_lock", "vault_expose", "vault_release",
        "panic_lock")]
    report.add(group, "recover: Enter on \"Recover this vault…\", Tab, password, "
                      "Enter: sysd releases the damaged folder, then exposes a new "
                      "one, with no lock or panic in between", "F8",
               st.get("met") == "yes"
               and seq == ["session_unlock:ok", "vault_expose:ok",
                           "vault_release:ok", "vault_expose:ok"],
               kv.get("ui_rec_done", "?"))
    files = dict(e.split("=", 1) for e in kv.get("ui_rec_files", "").split(";")
                 if "=" in e)
    exposed = set(files.get("exposed", "").split("+"))
    volume = set(files.get("volume", "").split("+"))
    report.add(group, "recover: the exposed new folder holds only the vault files, "
                      "next to the untouched original folder", "F8",
               {"vault.pxh", "vault.pxc"} <= exposed
               <= {"vault.pxh", "vault.pxc", ".pyxis.lock"}
               and volume == {RECOVER_DIR, RECOVER_NEW_DIR.replace(" ", "_")},
               kv.get("ui_rec_files", "?"))
    host_names = set(kv.get("rec_host_names", "").split("+"))
    report.add(group, "recover: the new vault (fresh header) passes `pyxis check` "
                      "and every file exports byte for byte; the original folder is "
                      "unchanged, with nothing added", "F8",
               {"vault.pxh", "vault.pxc"} <= host_names
               <= {"vault.pxh", "vault.pxc", ".pyxis.lock", "pyxisos-phrase"}
               and kv.get("rec_host_check") == "ok"
               and kv.get("rec_host_list") == "+".join(sorted(RECOVER_FILES))
               and kv.get("rec_host_content") == "same"
               and kv.get("rec_host_fresh") == "yes"
               and kv.get("rec_host_orig") == "same"
               and set(kv.get("rec_host_orig_names", "").split("+"))
               <= {"vault.pxh", "vault.pxc", ".pyxis.lock"},
               f"names={kv.get('rec_host_names', '?')}, "
               f"check={kv.get('rec_host_check', '?')}, "
               f"list={kv.get('rec_host_list', '?')}, "
               f"content={kv.get('rec_host_content', '?')}, "
               f"fresh header={kv.get('rec_host_fresh', '?')}, "
               f"original={kv.get('rec_host_orig', '?')} "
               f"({kv.get('rec_host_orig_names', '?')})")
    report.add(group, "recover: Enter on the summary returns to the recovered "
                      "vault (Ctrl+K saves a phrase for it through sysd)",
               "F8", _ui_step(kv, "ui_rec_reopened")[0].get("met") == "yes",
               kv.get("ui_rec_reopened", "?"))
    st, audit = _ui_step(kv, "ui_rec_panic")
    report.add(group, "recover: Ctrl+Alt+Escape ends the recovered vault's exposure",
               "LAW-05.3", st.get("met") == "yes" and st.get("exposed") == "no",
               kv.get("ui_rec_panic", "?"))

    # F8 option B: recover onto a second stick.
    report.add(group, "recover onto another stick: the degraded stick and an empty "
                      "stick are mounted read-only and the vault opens (control)",
               "F8",
               kv.get("ui_recb_prep") == "ok+mounted"
               and kv.get("ui_recb_prept") == "ok+mounted"
               and _ui_step(kv, "ui_recb_listed")[0].get("met") == "yes"
               and _ui_step(kv, "ui_recb_open")[0].get("met") == "yes",
               f"prep={kv.get('ui_recb_prep', '?')}/{kv.get('ui_recb_prept', '?')}, "
               f"listed={kv.get('ui_recb_listed', '?')}, "
               f"open={kv.get('ui_recb_open', '?')}")
    st, audit = _ui_step(kv, "ui_recb_done")
    seq = [a for a in audit if a.split(":")[0] in (
        "session_unlock", "session_lock", "vault_expose", "vault_release",
        "device_mount", "panic_lock")]
    # From the unlock on (the start screen's own device_mount calls come first).
    seq = seq[seq.index("session_unlock:ok"):] if "session_unlock:ok" in seq else seq
    report.add(group, "recover onto another stick: Shift+Tab, Enter, Down, Enter "
                      "picks it; sysd releases the damaged stick and mounts it "
                      "read-only again before exposing a new folder on the other "
                      "stick, with no lock or panic", "F8",
               st.get("met") == "yes"
               and seq == ["session_unlock:ok", "vault_expose:ok",
                           "vault_release:ok", "device_mount:ok",
                           "vault_expose:ok"],
               kv.get("ui_recb_done", "?"))
    files = dict(e.split("=", 1) for e in kv.get("ui_recb_files", "").split(";")
                 if "=" in e)
    exposed = set(files.get("exposed", "").split("+"))
    report.add(group, "recover onto another stick: only its new folder is exposed, "
                      "holding only the vault files; the damaged stick is no longer "
                      "exposed", "F8",
               {"vault.pxh", "vault.pxc"} <= exposed
               <= {"vault.pxh", "vault.pxc", ".pyxis.lock"}
               and files.get("volume") == RECOVER_NEW_DIR.replace(" ", "_")
               and files.get("source_exposed") == "no",
               kv.get("ui_recb_files", "?"))
    host_names = set(kv.get("recb_host_names", "").split("+"))
    report.add(group, "recover onto another stick: the new vault passes `pyxis "
                      "check` with every file; the damaged stick holds only its "
                      "original folder, byte-for-byte unchanged", "F8",
               {"vault.pxh", "vault.pxc"} <= host_names
               <= {"vault.pxh", "vault.pxc", ".pyxis.lock", "pyxisos-phrase"}
               and kv.get("recb_host_check") == "ok"
               and kv.get("recb_host_list") == "+".join(sorted(RECOVER_FILES))
               and kv.get("recb_host_content") == "same"
               and kv.get("recb_host_fresh") == "yes"
               and kv.get("recb_host_orig") == "same"
               and set(kv.get("recb_host_orig_names", "").split("+"))
               <= {"vault.pxh", "vault.pxc", ".pyxis.lock"}
               and kv.get("recb_host_source_dirs") == RECOVER_DIR,
               f"names={kv.get('recb_host_names', '?')}, "
               f"check={kv.get('recb_host_check', '?')}, "
               f"list={kv.get('recb_host_list', '?')}, "
               f"content={kv.get('recb_host_content', '?')}, "
               f"fresh header={kv.get('recb_host_fresh', '?')}, "
               f"original={kv.get('recb_host_orig', '?')} "
               f"({kv.get('recb_host_orig_names', '?')}), "
               f"source stick={kv.get('recb_host_source_dirs', '?')}")
    report.add(group, "recover onto another stick: Enter on the summary returns to "
                      "it (Ctrl+K saves a phrase); Ctrl+Alt+Escape ends its exposure",
               "F8",
               _ui_step(kv, "ui_recb_reopened")[0].get("met") == "yes"
               and _ui_step(kv, "ui_recb_panic")[0].get("met") == "yes"
               and _ui_step(kv, "ui_recb_panic")[0].get("exposed") == "no",
               f"reopened={kv.get('ui_recb_reopened', '?')}, "
               f"panic={kv.get('ui_recb_panic', '?')}")
