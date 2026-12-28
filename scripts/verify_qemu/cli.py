"""CLI argument parser, test selection, and main orchestration entrypoint."""

from __future__ import annotations

import argparse
import gc
import os
import re
import shutil
import subprocess
import time

from .common import (
    APPEND_ARGS,
    ESP_TYPE_GUID,
    REPO_ROOT,
    Report,
    STACK_UNITS,
    TAMPER_OFFSET,
    die_env,
    log,
    marker_slice,
    nft_ruleset_slice,
    parse_probe_output,
)
from .image import (
    FatError,
    FatFs,
    detect_root_image,
    discover_image,
    first_existing,
    parse_gpt,
    pe_sections,
    scan_esp_ukis,
    ukify_sections,
)
from .vm import (
    OVMF_CODE_CANDIDATES,
    OVMF_SECBOOT_CODE_CANDIDATES,
    OVMF_VARS_CANDIDATES,
    VM,
    VMSpec,
    gate_tools,
    wait_for_debug_shell,
    write_harness_initrd,
)
from .probe_scripts import (
    EXPECTED_KV,
    make_same_stick,
    make_usb_stick,
    probe_script,
)
from .probe_eval import (
    PANIC_KV,
    eval_c2_probe,
    eval_panic_tests,
    eval_runtime_tests,
    eval_same_stick_tests,
    eval_stack_tests,
    eval_usb_tests,
)
from .boot import (
    ENROLL_CER,
    check_initrd_masks,
    run_secureboot_tests,
    run_tamper_boot,
    tamper_overlay,
)
from .toram import (
    LOWMEM_MIB,
    eval_hotkey_tests,
    eval_toram_tests,
    eval_verity_tests,
    run_detach,
    run_hotkey,
    run_lowmem_boot,
    run_verity,
)
from .vault import eval_vault_tests, run_vault, vault_extras
from .phrase import (
    check_pcr11_replay,
    eval_phrase_static,
    eval_phrase_tests,
    pcr11_events,
    run_phrase,
)
from .fs_crash import (
    FS_EXT4_UUID,
    eval_fs_tests,
    eval_sysd_crash,
    run_fs,
    run_sysd_crash,
)
from .selftest import run_self_test


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------


ALL_TESTS = ("swap", "scratch", "nft", "coredump", "tamper", "stack", "panic",
             "secureboot", "toram", "lowmem", "phrase", "fs", "vault",
             "hotkey", "verity")


# Named groups for --tests (AGENTS.md rule 5). While iterating, run the
# group the change touches; once per push or merge that can alter the booted
# OS, "commit" (plus "secureboot", i.e. "all", when the boot chain changed).
TEST_GROUPS = {
    "all": ALL_TESTS,
    # everything except the Secure Boot boots (~6 min instead of ~12)
    "commit": tuple(t for t in ALL_TESTS if t != "secureboot"),
    # the probe boot: tests 1-4, 6, 7, 9 (one boot, plus the second boot
    # after the vault power cut)
    "probe": ("swap", "scratch", "nft", "coredump", "stack", "panic", "toram",
              "phrase", "fs", "vault", "hotkey", "verity"),
    # one boot, no USB stick or network: tests 1, 2, 4, 6
    "quick": ("swap", "scratch", "coredump", "stack"),
    # the boots that check the boot chain: tests 5, 8 and 10
    "boot": ("tamper", "secureboot", "lowmem"),
}


def select_tests(spec: str) -> set[str]:
    """Comma-separated test names and/or group names."""
    tests: set[str] = set()
    for item in (t.strip() for t in spec.split(",")):
        if not item:
            continue
        if item in TEST_GROUPS:
            tests.update(TEST_GROUPS[item])
        elif item in ALL_TESTS:
            tests.add(item)
        else:
            die_env(f"unknown test or group {item!r}; tests: {ALL_TESTS}, "
                    f"groups: {tuple(TEST_GROUPS)}")
    if not tests:
        die_env("--tests selects nothing")
    return tests


def main() -> int:
    repo = REPO_ROOT
    parser = argparse.ArgumentParser(
        description="Boot the built pyxisOS image in QEMU/OVMF and verify the "
                    "runtime security invariants (LAW-07.3).")
    parser.add_argument("--image", help="raw GPT disk image (default: auto-detect "
                        "mkosi/image.raw)")
    parser.add_argument("--uki", help="path to the UKI .efi (default: <image>.efi "
                        "next to the image, or scan the ESP)")
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--ovmf-code", help="OVMF code flash image")
    parser.add_argument("--ovmf-vars", help="OVMF vars flash image (template)")
    parser.add_argument("--ovmf-secboot-code",
                        help="Secure Boot OVMF code flash image (test 8)")
    parser.add_argument("--virt-fw-vars",
                        help="virt-fw-vars from virt-firmware (test 8; default: "
                             "PATH, then build/cache/virt-firmware/bin)")
    parser.add_argument("--workdir", default=os.path.join(repo, ".verify-work"))
    parser.add_argument("--accel", choices=("auto", "kvm", "tcg"), default="auto")
    parser.add_argument("--memory", type=int, default=4096, help="guest MiB "
                        "(default 4096, the minimum pyxisOS starts with since "
                        "toram (C3); test 10 boots once with 2048. "
                        "init_on_alloc/init_on_free zero all guest RAM at "
                        "boot, which is slow under nested KVM)")
    parser.add_argument("--smp", type=int, default=2)
    parser.add_argument("--boot-timeout", type=int, default=0,
                        help="seconds to reach the debug shell (0 = auto)")
    parser.add_argument("--tamper-timeout", type=int, default=0,
                        help="seconds to observe the tampered boot (0 = auto)")
    parser.add_argument("--egress-timeout", type=int, default=8,
                        help="guest-side seconds before a blocked connect is "
                             "declared dropped")
    parser.add_argument("--tests", default="all",
                        help=f"comma-separated tests {ALL_TESTS} and/or "
                             f"groups {tuple(TEST_GROUPS)} (default: all)")
    parser.add_argument("--extra-cmdline", default="",
                        help="additional kernel cmdline appended to the probe "
                             "and tamper boots (debugging aid)")
    parser.add_argument("--mask-services", action="store_true",
                        help="debugging only: runtime-mask pyxis-ui/pyxis-sysd "
                             "during the probe boot and skip test 6 (stack)")
    parser.add_argument("--ui-debug", action="store_true",
                        help="diagnostics only: after the probe, restart "
                             "pyxis-ui with cage -d and G_MESSAGES_DEBUG, once "
                             "sandboxed and once without SystemCallFilter, and "
                             "dump both journals (runtime drop-ins in /run)")
    parser.add_argument("--allow-missing-ui", action="store_true",
                        help="sysd-only development image: report a missing "
                             "/opt/pyxis UI as a warning instead of a failure")
    parser.add_argument("--keep", action="store_true",
                        help="keep the workdir (tampered image copy etc.)")
    parser.add_argument("--self-test", action="store_true",
                        help="run the GPT/FAT/PE parser self-test and exit")
    parser.add_argument("--verbose", action="store_true")
    opts = parser.parse_args()

    if opts.self_test:
        log("running parser self-test (synthetic fixtures)")
        return run_self_test()

    tests = select_tests(opts.tests)
    started = time.monotonic()
    phase_times: list[tuple[str, float]] = []

    def phase_done(name: str, since: float) -> float:
        now = time.monotonic()
        phase_times.append((name, now - since))
        log(f"  ({name} took {now - since:.0f}s)")
        return now

    qemu_bin = shutil.which(opts.qemu) or die_env(f"{opts.qemu} not found in PATH")

    # ---- pre-flight: image, partitions, UKI ------------------------------
    image = discover_image(opts.image, repo)
    with open(image, "rb") as f:
        head = f.read(4)
        if head == b"QFI\xfb":
            die_env(f"{image} is qcow2; this verifier needs a raw image "
                    "(rebuild or convert with qemu-img convert -O raw)")
        try:
            parts = parse_gpt(f)
        except ValueError as e:
            die_env(f"{image}: {e}")

        esps = [p for p in parts if p.type_guid == ESP_TYPE_GUID]
        if len(esps) != 1:
            die_env(f"expected exactly one ESP, found {len(esps)}")
        esp = esps[0]
        roots = []
        for p in parts:
            if p is esp:
                continue
            kind = detect_root_image(f, p)
            if kind:
                roots.append((p, kind))
        if len(roots) != 1:
            die_env("expected exactly one EROFS/SquashFS root partition, found "
                    f"{len(roots)}; cannot locate the dm-verity data partition")
        root_part, root_kind = roots[0]

    log(f"image:  {image}")
    log(f"  ESP:   LBA {esp.first_lba}..{esp.last_lba} "
        f"({esp.size // (1024 * 1024)} MiB)")
    log(f"  root:  {root_kind} partition LBA {root_part.first_lba}.."
        f"{root_part.last_lba} ({root_part.size // (1024 * 1024)} MiB), "
        f"dm-verity data partition")

    # ---- UKI: prefer the split artifact, else read it out of the ESP ------
    # mkosi 27 writes split artifacts next to the image either as
    # <image>.efi or as <image-without-.raw>.efi depending on ImageId.
    stem = image[:-len(".raw")] if image.endswith(".raw") else image
    split_uki = next((p for p in (image + ".efi", stem + ".efi")
                      if os.path.exists(p)), "")
    uki_path = opts.uki or ""
    uki_source = ""
    if uki_path:
        if not os.path.exists(uki_path):
            die_env(f"--uki {uki_path} does not exist")
        uki_source = "explicit"
    elif split_uki:
        uki_path = split_uki
        uki_source = f"mkosi split artifact ({os.path.basename(split_uki)})"
    else:
        with open(image, "rb") as f:
            try:
                ukis = scan_esp_ukis(f, esp)
            except FatError as e:
                die_env(f"cannot read ESP of {image}: {e}")
        if not ukis:
            die_env("no UKI found on the ESP and no split artifact "
                    f"({stem}.efi) exists next to the image")
        uki_path = None  # read via ESP
        uki_source = f"ESP scan ({ukis[0]})"

    if uki_path:
        with open(uki_path, "rb") as f:
            uki = f.read()
    else:
        with open(image, "rb") as f:
            uki = FatFs(f, esp.offset).read_file(ukis[0])
    log(f"UKI:    {uki_source} ({len(uki)} bytes)")

    try:
        secs = ukify_sections(uki)
    except ValueError as e:
        die_env(f"cannot parse UKI PE: {e}")
    if ".linux" not in secs or ".initrd" not in secs:
        die_env("UKI is missing .linux/.initrd sections -- not a UKI?")
    cmdline = secs.get(".cmdline", b"").decode(errors="replace").strip()
    if not cmdline:
        die_env("UKI has no .cmdline section")
    uname = secs.get(".uname", b"").decode(errors="replace").strip()
    osrel = secs.get(".osrel", b"").decode(errors="replace")
    pretty = next((l.split("=", 1)[1].strip('"')
                   for l in osrel.splitlines() if l.startswith("PRETTY_NAME=")), "?")
    log(f"kernel: {uname or '?'} ({len(secs['.linux'])} bytes), "
        f"initrd {len(secs['.initrd'])} bytes, {pretty}")
    log(f"shipped cmdline: {cmdline}")

    report = Report()

    # ---- workdir / artifacts ---------------------------------------------
    workdir = os.path.abspath(opts.workdir)
    if os.path.isdir(workdir):
        shutil.rmtree(workdir)
    artifacts = os.path.join(workdir, "artifacts")
    logdir = os.path.join(workdir, "logs")
    os.makedirs(artifacts)
    os.makedirs(logdir)
    kernel_path = os.path.join(artifacts, "uki.kernel")
    initrd_path = os.path.join(artifacts, "uki.initrd")
    with open(kernel_path, "wb") as f:
        f.write(secs[".linux"])
    with open(initrd_path, "wb") as f:
        f.write(secs[".initrd"])
    # C4: the measurements systemd-stub would make, checked against
    # systemd-measure, and the UKI's signed policy for the guest (run_phrase).
    phrase_events: list[bytes] = []
    phrase_pcr11 = b""
    harness_extra: tuple[tuple[str, bytes], ...] = gate_tools(image)
    if "phrase" in tests:
        raw = pe_sections(uki)
        sb_pub = None
        with open(image, "rb") as f:
            try:
                cer = FatFs(f, esp.offset).read_file(ENROLL_CER.lstrip("/"))
                pem = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout",
                                      "-pubkey"], input=cer, capture_output=True,
                                     check=True).stdout
                sb_pub = subprocess.run(["openssl", "pkey", "-pubin", "-outform",
                                         "DER"], input=pem, capture_output=True,
                                        check=True).stdout
            except (FatError, OSError, subprocess.CalledProcessError):
                sb_pub = None
        eval_phrase_static(report, raw, sb_pub)
        if ".pcrsig" in raw and ".pcrpkey" in raw:
            phrase_events = pcr11_events(raw)
            phrase_pcr11 = check_pcr11_replay(raw, artifacts)
            harness_extra += (("pcrsig.json", raw[".pcrsig"].rstrip(b"\0")),
                             ("pcrpkey.pem", raw[".pcrpkey"].rstrip(b"\0")))
        del raw
    if "vault" in tests and not opts.mask_services:
        harness_extra += vault_extras(repo)
    # The -kernel boots get the harness shell from an appended archive.
    harness_initrd = os.path.join(artifacts, "uki-harness.initrd")
    write_harness_initrd(initrd_path, harness_initrd, harness_extra)
    uki_file = ""
    if "secureboot" in tests:
        uki_file = os.path.join(artifacts, "uki.efi")
        with open(uki_file, "wb") as f:
            f.write(uki)

    # The UKI and its sections (~0.5-1 GiB together) are no longer needed;
    # drop them before QEMU maps gigabytes of guest RAM, or the host OOM
    # killer may SIGKILL QEMU mid-boot on small/nested-VM hosts.
    del uki, secs
    gc.collect()

    # Cross-check extracted kernel/initrd against mkosi split artifacts.
    for suffix, extracted, label in ((".vmlinuz", kernel_path, "kernel"),
                                    (".initrd", initrd_path, "initrd")):
        split = next((p for p in (image + suffix, stem + suffix)
                      if os.path.exists(p)), "")
        if split:
            same = open(split, "rb").read() == open(extracted, "rb").read()
            if not same:
                report.info("preflight", f"split {label} differs from UKI",
                            "LAW-04.1",
                            f"{split} is stale relative to the UKI; the UKI "
                            f"copy was booted")

    # ---- firmware ---------------------------------------------------------
    ovmf_code = opts.ovmf_code or first_existing(OVMF_CODE_CANDIDATES, "OVMF_CODE")
    ovmf_vars = opts.ovmf_vars or first_existing(OVMF_VARS_CANDIDATES, "OVMF_VARS")
    if not os.path.exists(ovmf_code):
        die_env(f"OVMF code flash image not found: {ovmf_code}")
    if not os.path.exists(ovmf_vars):
        die_env(f"OVMF vars flash image not found: {ovmf_vars}")
    if "secboot" in os.path.basename(ovmf_code).lower():
        log("note: using a Secure-Boot OVMF build; the pyxisOS UKI is unsigned "
            "so it must boot with SB in setup mode")
    log(f"firmware: {ovmf_code}")

    accel = opts.accel
    if accel == "auto":
        accel = "kvm" if os.access("/dev/kvm", os.W_OK) else "tcg"
    cpu = "host" if accel == "kvm" else "max"
    boot_timeout = opts.boot_timeout or (240 if accel == "kvm" else 900)
    tamper_timeout = opts.tamper_timeout or (240 if accel == "kvm" else 900)

    append_args = APPEND_ARGS
    if opts.mask_services:
        for unit in STACK_UNITS:
            append_args += f" systemd.mask={unit}"
    if opts.extra_cmdline:
        append_args += f" {opts.extra_cmdline.strip()}"
    append = f"{cmdline} {append_args}"
    log(f"probe cmdline: {append}")

    base_spec = VMSpec(
        image=image, kernel=kernel_path, initrd=harness_initrd, append=append,
        ovmf_code=ovmf_code, ovmf_vars=ovmf_vars, workdir=workdir,
        accel=accel, cpu=cpu, memory_mb=opts.memory, smp=opts.smp,
        netdev_user=False, no_reboot=False,
    )

    runtime_tests = [t for t in ("swap", "scratch", "nft", "coredump", "stack",
                                 "panic", "toram", "phrase", "fs", "vault",
                                 "hotkey", "verity")
                     if t in tests]
    panic_test = "panic" in tests and not opts.mask_services
    expected_kv = EXPECTED_KV + (PANIC_KV if panic_test else ())
    usb_stick = ""
    probe_image = image
    if panic_test:
        usb_stick = os.path.join(artifacts, "usb-stick.img")
        make_usb_stick(usb_stick)
        probe_image = os.path.join(artifacts, "same-stick.raw")
        make_same_stick(image, probe_image)
    kv: dict[str, str] = {}
    # Which stick the probe boots from: the F9 boot-medium check expects
    # sysd to mark a boot-only stick, never one that also holds a vault.
    boot_stick = "combined" if probe_image != image else "boot-only"
    probe_screen = None
    ruleset = ""
    cdb = ""
    probe_reached = True
    detached = False
    phrased = False
    fs_ran = False
    crash_ran: bool | None = None
    fs_test = "fs" in tests and not opts.mask_services
    vault_test = "vault" in tests and not opts.mask_services
    hotkey_test = "hotkey" in tests and not opts.mask_services
    vault_record = None
    phrase_test = ("phrase" in tests and bool(phrase_events)
                   and not opts.mask_services)

    # ---- runtime probe boot (tests 1-4) -----------------------------------
    t_phase = time.monotonic()
    if runtime_tests:
        log("")
        log("probe boot (OVMF + shipped kernel/initrd/cmdline + debug shell):")
        # The SMBIOS credential must not be imported (C2).
        spec = VMSpec(**{**base_spec.__dict__,
                         "netdev_user": "nft" in tests,
                         "image": probe_image,
                         "tpm_state": (os.path.join(workdir, "tpm-probe")
                                       if phrase_test else ""),
                         "usb_stick": usb_stick, "qmp": True,
                         "boot_usb": True, "snapshot": False, "iommu": True,
                         "smbios": ("type=11,value=io.systemd.credential:"
                                    "pxv.gate.leak=1",)})
        vm = None
        try:
            try:
                vm = VM(spec, "probe", logdir, qemu_bin, "probe")
            except (TimeoutError, OSError) as e:
                die_env(f"QEMU did not start or serial socket missing: {e}; "
                        f"see logs/qemu-probe.log")
            if not wait_for_debug_shell(vm.console, boot_timeout):
                hint = ""
                if len(vm.console.raw()) < 200:
                    hint = (" -- serial log is nearly empty, so the kernel "
                            "console never came up on ttyS0; check that OVMF "
                            "booted the fw_cfg kernel instead of the on-disk "
                            "ESP, and see logs/qemu-probe.log")
                report.add("boot", "image reaches userspace (control boot)",
                           "LAW-07.3", False,
                           f"no debug shell within {boot_timeout}s; "
                           f"see logs/probe-serial.log (increase --boot-timeout "
                           f"for TCG){hint}")
                probe_reached = False
            else:
                log("  debug shell is up; running probe script")
                alldone = re.compile(rb"[\r\n]PXV_ALLDONE")
                attempt = 0
                while True:
                    vm.console.send_paced(probe_script(opts.egress_timeout,
                                                       opts.ui_debug,
                                                       panic_test))
                    try:
                        vm.console.expect(
                            alldone, timeout=opts.egress_timeout + 720)  # script may wait 600s for boot
                    except TimeoutError:
                        report.add("boot", "probe script completed",
                                   "LAW-07.3", False,
                                   "PXV_ALLDONE never appeared; "
                                   "see logs/probe-serial.log")
                        probe_reached = False
                        break
                    clean = vm.console.clean()
                    kv = parse_probe_output(clean)
                    kv["gate_boot_stick"] = boot_stick
                    ruleset = nft_ruleset_slice(clean)
                    cdb = marker_slice(clean, b"PXV_CDB_BEGIN", b"PXV_CDB_END")
                    missing = [k for k in expected_kv if k not in kv]
                    if not missing:
                        log(f"  probe done: {len(kv)} measurements collected")
                        # Panic lock (test 7) has just restarted the UI; its
                        # boot_status call to sysd may still be in flight
                        # (5 s connect + 5 s reply limit, then it fails
                        # closed and shows the notice). Give it 15 s.
                        settle = time.monotonic() + 15
                        while True:
                            scr = vm.screendump(
                                os.path.join(logdir, "screen-probe.ppm"))
                            if (scr is None or scr.shows_notice()
                                    or time.monotonic() > settle):
                                break
                            time.sleep(1)
                        probe_screen = scr
                        report.info("boot", "UI reference screendump", "C2",
                                    f"{scr} (looks like the UI: "
                                    f"{scr.looks_like_ui()})" if scr else
                                    "no screendump")
                        if hotkey_test:
                            run_hotkey(vm, kv)
                        if phrase_test:
                            phrased = run_phrase(vm, kv, phrase_events, artifacts)
                        if fs_test:
                            fs_ran = run_fs(vm, kv, artifacts)
                        if vault_test:
                            vault_record = run_vault(
                                vm, kv, artifacts,
                                FS_EXT4_UUID if fs_ran else "", boot_timeout)
                        if fs_ran:
                            crash_ran = run_sysd_crash(vm, kv)
                        if "toram" in tests:
                            detached = run_detach(vm, kv)
                        if "verity" in tests:
                            run_verity(vm, kv)  # last: it panics the VM
                        break
                    attempt += 1
                    if attempt > 1:
                        report.add("boot", "probe measurements complete",
                                   "LAW-07.3", False,
                                   f"missing after retry: {missing}; "
                                   f"see logs/probe-serial.log")
                        probe_reached = False
                        break
                    log(f"  probe incomplete (missing {missing}); re-running once")
        finally:
            if vm is not None:
                try:
                    with open(os.path.join(logdir, "probe-serial.log"), "wb") as f:
                        f.write(vm.console.raw())
                except Exception:
                    pass
                vm.stop()

        if probe_reached and kv:
            log("runtime assertions:")
            report.add("boot", "image reaches userspace (control boot)",
                       "LAW-07.3", True, "debug shell answered on ttyS0")
            eval_runtime_tests(report, kv, ruleset, cdb,
                               kv.get("cmdline", "").replace("|", " "),
                               nic="nft" in tests)
            if "secureboot" in tests:
                eval_c2_probe(report, kv, probe_screen)
            if "stack" in tests:
                if opts.mask_services:
                    report.info("stack", "kiosk stack checks skipped",
                                "LAW-01", "--mask-services masks both units")
                else:
                    eval_stack_tests(report, kv, opts.allow_missing_ui)
            if panic_test:
                eval_usb_tests(report, kv)
                eval_same_stick_tests(report, kv)
                eval_panic_tests(report, kv)
            if hotkey_test:
                eval_hotkey_tests(report, kv)
            if "verity" in tests:
                eval_verity_tests(report, kv)
            if phrase_test:
                if not phrased:
                    report.add("phrase", "phrase steps completed (harness check)",
                               "LAW-04.6", False,
                               "see logs/probe-serial.log for PXV_PHRASE*")
                eval_phrase_tests(report, kv, phrase_pcr11)
            elif "phrase" in tests and not phrase_events:
                report.add("phrase", "phrase tests need a signed UKI", "LAW-00.5",
                           False, "no .pcrsig/.pcrpkey in the UKI")
            if fs_test:
                eval_fs_tests(report, kv, fs_ran)
                if crash_ran is not None:
                    eval_sysd_crash(report, kv, crash_ran)
            if vault_test:
                eval_vault_tests(report, kv, vault_record)
            if "toram" in tests:
                eval_toram_tests(report, kv, detached)
            elif "panic" in tests:
                report.info("panic", "panic-lock checks skipped",
                            "LAW-05.3", "--mask-services masks both units")
        elif probe_reached:
            report.add("boot", "probe script completed", "LAW-07.3", False,
                       "no measurements returned")
    else:
        log("runtime probe boot skipped (--tests selection excludes it)")

    if runtime_tests:
        t_phase = phase_done("probe boot", t_phase)

    # ---- tamper boot (test 5) ---------------------------------------------
    if "tamper" in tests:
        log("")
        log(f"tamper test: flipping 1 byte at root-{root_kind} offset "
            f"{TAMPER_OFFSET} in a copy of the image")
        tampered = os.path.join(artifacts, "tampered.qcow2")
        off, old, new = tamper_overlay(image, tampered, root_part)
        log(f"  byte at 0x{off:x}: {old:02x} -> {new:02x} "
            f"(verity data block 0, read at first mount)")
        if "roothash=" not in cmdline:
            report.add("tamper", "UKI cmdline carries roothash=", "LAW-04.2",
                       False, f"cmdline has no roothash=; verity cannot be "
                              f"enforced: {cmdline}")
        else:
            report.add("tamper", "UKI cmdline carries roothash=", "LAW-04.2",
                       True, "dm-verity root hash embedded in the UKI")
            spec = VMSpec(**{**base_spec.__dict__, "image": tampered,
                             "image_format": "qcow2", "no_reboot": True})
            run_tamper_boot(report, spec, qemu_bin, logdir, tamper_timeout)
    else:
        log("tamper test skipped (--tests selection excludes it)")

    if "tamper" in tests:
        t_phase = phase_done("tamper boot", t_phase)

    # ---- below 4 GB (test 10) ----------------------------------------------
    if "lowmem" in tests:
        log("")
        log(f"low-memory boot ({LOWMEM_MIB} MiB): pyxisOS must refuse to start")
        spec = VMSpec(**{**base_spec.__dict__, "memory_mb": LOWMEM_MIB,
                         "snapshot": True})
        run_lowmem_boot(report, spec, qemu_bin, logdir, boot_timeout)
        t_phase = phase_done("low-memory boot", t_phase)

    # ---- Secure Boot chain (test 8) --------------------------------------
    if "secureboot" in tests:
        log("")
        log("Secure Boot chain (C2):")
        check_initrd_masks(report, initrd_path)
        ovmf_secboot = opts.ovmf_secboot_code or next(
            (p for p in OVMF_SECBOOT_CODE_CANDIDATES if os.path.exists(p)), "")
        vfv = opts.virt_fw_vars or shutil.which("virt-fw-vars") or os.path.join(
            repo, "build", "cache", "virt-firmware", "bin", "virt-fw-vars")
        run_secureboot_tests(report, base_spec, qemu_bin, logdir, artifacts,
                             image, esp, uki_file, boot_timeout, vfv,
                             ovmf_secboot)
    else:
        log("Secure Boot tests skipped (--tests selection excludes them)")

    if "secureboot" in tests:
        t_phase = phase_done("Secure Boot boots", t_phase)

    # ---- cleanup ----------------------------------------------------------
    if not opts.keep:
        shutil.rmtree(artifacts, ignore_errors=True)
    log("")
    log(f"serial transcripts kept in: {logdir}")
    log("timing: " + ", ".join(f"{n} {t:.0f}s" for n, t in phase_times) +
        f"; total {time.monotonic() - started:.0f}s")
    return report.summary()
