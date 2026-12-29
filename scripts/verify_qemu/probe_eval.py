"""Assertions for runtime invariants, hardening, stack, USB, and panic lock."""

from __future__ import annotations

import re

from .common import Report, _to_int
from .vm import Screen
from .probe_scripts import (
    FIRMWARE_INTEL_ALLOWED,
    FIRMWARE_TOP_ALLOWED,
    N4_ACTIONS,
    SAME_STICK_TEXT,
    STICK_TEXT,
    STICK_UUID,
)


def eval_runtime_tests(report: Report, kv: dict[str, str],
                       ruleset: str, cdb: str, cmdline_running: str,
                       nic: bool = True) -> None:
    # ---- test 1: swap / zram (LAW-02.1) --------------------------------
    group = "swap"
    report.add(group, "/proc/swaps has zero entries", "LAW-02.1",
               kv.get("swaps_lines") == "1",
               f"found {kv.get('swaps_lines', '?')} lines (1 = header only)")
    report.add(group, "swapon reports no active swap", "LAW-02.1",
               kv.get("swapon_show") == "0",
               f"swapon --show lists {kv.get('swapon_show', '?')} entries")
    report.add(group, "no /dev/zram* device nodes", "LAW-02.1",
               kv.get("zram_devs") == "0",
               f"found {kv.get('zram_devs', '?')} /dev/zram* nodes")
    report.add(group, "no zram block devices", "LAW-02.1",
               kv.get("zram_blocks") == "0",
               f"/sys/block has {kv.get('zram_blocks', '?')} zram* entries")
    report.add(group, "no zram-control class", "LAW-02.1",
               kv.get("zram_control") == "0",
               f"/sys/class/zram-control exists: {kv.get('zram_control', '?')}")
    report.add(group, "zram kernel module not loaded", "LAW-02.1",
               kv.get("zram_module") == "0",
               f"/proc/modules zram lines: {kv.get('zram_module', '?')}")
    report.add(group, "running cmdline has noswap", "LAW-02.1",
               "noswap" in cmdline_running.split(),
               f"cmdline: {cmdline_running.replace('|', ' ')}")

    # ---- test 2: RAM-only scratch tmpfs (LAW-02.2) ----------------------
    group = "scratch"
    scratch_fstype = kv.get("scratch_fstype", "")
    scratch_opts = kv.get("scratch_opts", "")
    optset = {o for o in scratch_opts.split(",") if o}
    report.add(group, "/run/pyxis/scratch is mounted", "LAW-02.2",
               bool(scratch_opts),
               "findmnt found no mount at /run/pyxis/scratch"
               if not scratch_opts else "mounted")
    report.add(group, "/run/pyxis/scratch is tmpfs", "LAW-02.2",
               scratch_fstype == "tmpfs",
               f"fstype is {scratch_fstype!r}")
    missing_flags = [f for f in ("nosuid", "nodev", "noexec") if f not in optset]
    report.add(group, "scratch has nosuid,nodev,noexec", "LAW-02.2",
               not missing_flags,
               "missing: " + ",".join(missing_flags) if missing_flags
               else f"options: {scratch_opts}")
    # The kernel normalizes the tmpfs mode option (mode=0700 -> mode=700).
    report.add(group, "scratch is mode=0700", "LAW-02.2",
               "mode=0700" in optset or "mode=700" in optset,
               f"options: {scratch_opts}")
    # The mount options are not enough: the root of the tmpfs must belong to
    # the UI user from boot on, not only after a panic lock remounts it.
    report.add(group, "scratch belongs to pyxis from boot (0700)", "LAW-02.2",
               kv.get("scratch_stat") == "pyxis:pyxis:700",
               f"owner/mode at boot: {kv.get('scratch_stat', '?')}")
    for path, key in (("/tmp", "tmp_opts"), ("/var/tmp", "vartmp_opts"),
                      ("/var/lib", "varlib_opts")):
        opts = kv.get(key, "")
        oset = {o for o in opts.split(",") if o}
        miss = [f for f in ("nosuid", "nodev", "noexec") if f not in oset]
        report.add(group, f"{path} tmpfs nosuid,nodev,noexec", "LAW-02.2",
                   bool(opts) and not miss,
                   f"options: {opts or 'not mounted'}"
                   + (f" (missing {','.join(miss)})" if miss else ""))

    # ---- test 3: nftables default drop + air-gapped egress (LAW-05.1) ---
    group = "nft"
    policies = dict(re.findall(
        r"hook (input|forward|output)\b[^\n;]*;\s*policy\s+(\w+)\s*;",
        ruleset))
    for chain in ("input", "forward", "output"):
        report.add(group, f"{chain} chain policy is drop", "LAW-05.1",
                   policies.get(chain) == "drop",
                   f"policy={policies.get(chain, 'chain not found')!r}")
    bad_accepts = [
        l.strip() for l in ruleset.splitlines()
        if re.search(r"\baccept\b", l) and '"lo"' not in l
        and not re.match(r"^(table|chain|type|\}|\{)", l.strip())
    ]
    report.add(group, "no accept rules beyond loopback", "LAW-05.1",
               not bad_accepts,
               "; ".join(bad_accepts[:3]) if bad_accepts else "ruleset only accepts lo")

    # air-gap default: nothing but lo was configured before the harness
    # deliberately opened an interface for the egress probe.
    pre_up = [k for k, v in kv.items()
              if k.startswith("net_before:") and k != "net_before:lo" and v != "down"]
    if pre_up:
        report.add(group, "no interface auto-configured at boot", "LAW-05.1",
                   False, "interfaces up before explicit opt-in: "
                   + ", ".join(f"{k}={kv[k]}" for k in pre_up))
    else:
        report.info(group, "interfaces at boot", "LAW-05.1",
                    "all non-lo interfaces down until harness opt-in")

    netcfg = kv.get("netcfg", "?")
    if nic:
        report.add(group, "the harness configured the NIC (control)", "LAW-05.1",
                   netcfg == "ok", f"netcfg={netcfg}")
    else:
        report.info(group, "the harness configured the NIC", "LAW-05.1",
                    f"no NIC in this run (the nft test is not selected): netcfg={netcfg}")

    route_rows = _to_int(kv.get("route_rows_after", kv.get("route_rows")))
    route_ready = route_rows >= 3
    egress_rc = kv.get("egress_rc", "?")
    if egress_rc == "?":
        report.add(group, "outbound packets fail while air-gapped", "LAW-05.1",
                   False, "egress_rc measurement missing (probe did not run)")
    elif egress_rc == "0":
        report.add(group, "outbound packets fail while air-gapped", "LAW-05.1",
                   False, f"TCP connect to virtual gateway SUCCEEDED (rc=0) "
                          f"-- egress left the host")
    elif egress_rc == "124":
        report.add(group, "outbound packets fail while air-gapped", "LAW-05.1",
                   True, f"TCP connect to virtual gateway timed out after "
                         f"policy drop (rc=124, route rows={route_rows})")
    elif route_ready:
        report.add(group, "outbound packets fail while air-gapped", "LAW-05.1",
                   False, f"connect rc={egress_rc} with route configured "
                          f"(route rows={route_rows}): packets left the host")
    else:
        report.add(group, "outbound packets fail while air-gapped", "LAW-05.1",
                   True, f"connect failed (rc={egress_rc}); route never came up "
                         f"(route rows={route_rows}) -- unreachable either way",
                   warn=True)

    # No Wi-Fi at all (LAW-05.1): no 802.11 stack, no iwd, and firmware
    # limited to graphics and audio (C3 image slimming).
    report.add(group, "no 802.11 stack (cfg80211/mac80211) can load",
               "LAW-05.1", kv.get("wifi_kmod") == "" and kv.get("wifi_kdirs") == "0"
               and kv.get("kmod_control") == "yes",
               f"modprobe -n finds: {kv.get('wifi_kmod') or 'nothing'} "
               f"(control erofs: {kv.get('kmod_control', '?')}); "
               f"wireless module dirs: {kv.get('wifi_kdirs', '?')}")
    report.add(group, "iwd is not in the image", "LAW-05.1",
               kv.get("wifi_iwd") == "0",
               f"iwd paths found: {kv.get('wifi_iwd', '?')}")
    fw_top = [f for f in kv.get("fw_top", "").split(",") if f]
    fw_bad = [f for f in fw_top if not FIRMWARE_TOP_ALLOWED.match(f)]
    report.add(group, "firmware is graphics and audio only", "LAW-05.1",
               bool(fw_top) and not fw_bad,
               f"unexpected: {fw_bad[:8]}" if fw_bad else
               f"top level: {', '.join(fw_top)}")
    fw_intel = [f for f in kv.get("fw_intel", "").split(",") if f]
    intel_bad = [f for f in fw_intel if not FIRMWARE_INTEL_ALLOWED.match(f)]
    report.add(group, "intel/ firmware is audio DSP only (no iwlwifi, no BT)",
               "LAW-05.1", not intel_bad,
               f"unexpected: {intel_bad[:8]}" if intel_bad else
               f"intel/: {', '.join(fw_intel) or 'empty'}")

    # ---- test 4: coredump suppression (LAW-02.4) ------------------------
    group = "coredump"
    crash_rc = kv.get("crash_rc", "?")
    try:
        rc_ok = int(crash_rc) == 128 + 11  # SIGSEGV(11)
    except ValueError:
        rc_ok = False
    report.add(group, "dummy process received SIGSEGV", "LAW-02.4",
               rc_ok, f"wait() after kill -SEGV returned {crash_rc} (want 139)")
    report.add(group, "kernel core_pattern is /dev/null", "LAW-02.4",
               kv.get("core_pattern") == "/dev/null",
               f"core_pattern={kv.get('core_pattern', '?')!r}")
    report.add(group, "fs.suid_dumpable is 0", "LAW-02.4",
               kv.get("suid_dumpable") == "0",
               f"fs.suid_dumpable={kv.get('suid_dumpable', '?')!r}")
    report.add(group, "core size limit is 0 (ulimit -c)", "LAW-02.4",
               kv.get("ulimit_c") == "0",
               f"ulimit -c = {kv.get('ulimit_c', '?')}")
    report.add(group, "sysd and UI core limits are 0, soft and hard", "LAW-02.4",
               kv.get("core_limit_sysd") == "0/0"
               and kv.get("core_limit_ui") == "0/0",
               f"sysd={kv.get('core_limit_sysd', '?')} "
               f"ui={kv.get('core_limit_ui', '?')}")
    # With a core limit above 0 the kernel unlinks the core_pattern path
    # (/dev/null) and writes the core there instead.
    report.add(group, "/dev/null is still a device after the crash", "LAW-02.4",
               kv.get("devnull_after_crash") == "character special file",
               f"/dev/null: {kv.get('devnull_after_crash', '?')}")
    report.add(group, "no core files in /var/lib/systemd/coredump", "LAW-02.4",
               kv.get("coredump_dir") == "0",
               f"entries: {kv.get('coredump_dir', '?')}")
    if kv.get("coredumpctl_present") == "yes":
        # coredumpctl list rows carry a HH:MM:SS timestamp; headers and
        # "No coredumps." messages do not.
        cdb_entries = [l.strip() for l in cdb.splitlines()
                       if re.search(r"\d{2}:\d{2}:\d{2}", l)]
        excerpt = " | ".join(cdb_entries[:2])[:300]
        report.add(group, "coredumpctl lists zero coredumps", "LAW-02.4",
                   not cdb_entries,
                   excerpt if cdb_entries else "coredumpctl list is clean")
        report.add(group, "no coredump collection after SIGSEGV", "LAW-02.4",
                   kv.get("coredump_dir") == "0" and not cdb_entries,
                   "crash produced no stored or collected core")
    else:
        report.info(group, "systemd-coredump not installed", "LAW-02.4",
                    "nothing collects coredumps; kernel core_pattern=/dev/null "
                    f"is the enforcement point (ulimit -c = {kv.get('ulimit_c', '?')})")
        report.add(group, "no coredump collection after SIGSEGV", "LAW-02.4",
                   kv.get("coredump_dir") == "0",
                   "no collector present; no core files stored")

    # ---- LAW-02.5 boot hardening, visible in the running cmdline ----------
    group = "cmdline"
    running = cmdline_running.replace("|", " ").split()
    for arg in ("init_on_alloc=1", "init_on_free=1"):
        report.add(group, f"running cmdline has {arg}", "LAW-02.5",
                   arg in running, "present" if arg in running else "MISSING")
    eval_hardening(report, kv, running)


# H3, H4, H5, M4, M7, L1: measured by HARDEN_SCRIPT in the probe boot.
HARDEN_CMDLINE = (
    ("systemd.swap=0", "LAW-02.1"),
    ("rfkill.default_state=0", "LAW-05.1"),
    ("intel_iommu=on", "H4"), ("amd_iommu=force_isolation", "H4"),
    ("iommu=force", "H4"), ("iommu.passthrough=0", "H4"),
    ("iommu.strict=1", "H4"), ("efi=disable_early_pci_dma", "H4"),
    ("systemd.verity_root_options=panic-on-corruption", "LAW-04.3"),
    ("systemd.getty_auto=0", "M7"),
    ("quiet", "M7"), ("console=tty0", "M7"),
    ("usbcore.authorized_default=2", "M2"),
)


USB_RULES_WANT = (
    "block with-interface one-of { 08:*:* }",
    "allow with-interface all-of { 03:*:* }",
    "allow with-interface equals { 09:00:* }",
)


def eval_hardening(report: Report, kv: dict[str, str], running: list[str]) -> None:
    for arg, law in HARDEN_CMDLINE:
        report.add("cmdline", f"running cmdline has {arg}", law,
                   arg in running, "present" if arg in running else "MISSING")

    # R1: every RAM-backed area is capped as a share of this PC's memory, so
    # together they stay well below what a 4 GB PC has left next to the
    # toram copy and the kiosk.
    mem = int(kv.get("r1_memtotal_kib", "0") or 0)
    caps = dict(e.rsplit(":", 1) for e in kv.get("r1_tmpfs_kib", "").split(",") if ":" in e)
    want = {"/run/pyxis/scratch": 0.20, "/tmp": 0.05, "/var/tmp": 0.05}
    got = {k: int(v) for k, v in caps.items() if v.isdigit()}
    shares_ok = mem > 0 and all(
        k in got and abs(got[k] - mem * share) <= mem * 0.01 for k, share in want.items())
    total = sum(got.values())
    report.add("memory", "RAM-backed areas are sized from total memory and together "
                         "stay under a third of it", "R1",
               shares_ok and got.get("/var/lib", 0) <= 65536 and total < mem / 3,
               f"MemTotal {mem} KiB; caps (KiB) {kv.get('r1_tmpfs_kib', '?')}; "
               f"sum {100 * total / mem if mem else 0:.1f}%")

    group = "radio"
    report.add(group, "root can open /dev/rfkill (control)", "LAW-05.1",
               kv.get("rfkill_root_open") == "ok",
               f"open: {kv.get('rfkill_root_open', '?')}")
    report.add(group, "rfkill blocks new radios by default", "LAW-05.1",
               kv.get("rfkill_default_state") == "0",
               f"rfkill default_state={kv.get('rfkill_default_state', '?')}")
    tags = kv.get("rfkill_tags", "?").split(":")
    report.add(group, "/dev/rfkill is not tagged for the seat's user", "LAW-05.1",
               "uaccess" not in tags and "?" not in tags,
               f"udev tags: {kv.get('rfkill_tags', '?')}")
    report.add(group, "user pyxis cannot open /dev/rfkill for writing",
               "LAW-05.1", kv.get("rfkill_pyxis_open") == "denied",
               f"pyxis open O_RDWR: {kv.get('rfkill_pyxis_open', '?')}")

    units = dict(u.split(":", 1) for u in kv.get("masked_units", "").split(",")
                 if ":" in u)
    for unit, law in (("getty@tty1.service", "M7"), ("getty@tty2.service", "M7"),
                      ("autovt@tty2.service", "M7"),
                      ("serial-getty@ttyS0.service", "M7"),
                      ("console-getty.service", "M7"),
                      ("swap.target", "LAW-02.1"),
                      ("systemd-rfkill.service", "LAW-05.1"),
                      ("systemd-rfkill.socket", "LAW-05.1")):
        state = units.get(unit, "?")
        report.add("console" if law == "M7" else
                   ("swap" if law == "LAW-02.1" else "radio"),
                   f"{unit} is masked", law, state.startswith("masked"),
                   f"is-enabled: {state}")
    group = "console"
    report.add(group, "no getty or login process runs", "M7",
               kv.get("login_procs") == "0",
               f"agetty/login processes: {kv.get('login_procs', '?')}")
    report.add(group, "logind spawns no autovt (NAutoVTs=0)", "M7",
               kv.get("nautovts") == "u:0", f"NAutoVTs: {kv.get('nautovts', '?')}")
    report.add(group, "hostname is pyxisos", "M7",
               kv.get("hostname") == "pyxisos", f"hostname: {kv.get('hostname', '?')}")
    report.add(group, "root password is locked in the running root", "M7",
               kv.get("root_password") == "locked",
               f"root password: {kv.get('root_password', '?')}")

    group = "dma"
    report.add(group, "the IOMMU is in use (emulated Intel IOMMU)", "H4",
               kv.get("iommu_units", "0") not in ("0", "?", ""),
               f"/sys/class/iommu entries: {kv.get('iommu_units', '?')}")
    report.add(group, "every IOMMU group uses strict DMA translation", "H4",
               kv.get("iommu_group_types") == "DMA",
               f"group types: {kv.get('iommu_group_types', '?')} (want DMA; "
               "DMA-FQ is lazy, identity is passthrough)")
    report.add(group, "kernel reports strict TLB invalidation", "H4",
               kv.get("iommu_strict_log") == "yes",
               f"strict mode in dmesg: {kv.get('iommu_strict_log', '?')}")

    report.add("verity", "verity root table has panic_on_corruption", "LAW-04.3",
               kv.get("verity_table_panic") == "yes",
               f"dmsetup table root: {kv.get('verity_table_panic', '?')}")

    group = "stack"
    report.add(group, "no logind session exists (UI runs on seatd)", "M1",
               kv.get("login_sessions") == "0",
               f"sessions: {kv.get('login_sessions', '?')}")
    report.add(group, "no user@ manager for pyxis, and it is masked", "M1",
               kv.get("user_manager", "").endswith("/masked")
               and not kv.get("user_manager", "").startswith("active"),
               f"user@1000: {kv.get('user_manager', '?')}")
    report.add(group, "seatd is running", "M1", kv.get("seatd_state") == "active",
               f"seatd.service: {kv.get('seatd_state', '?')}")
    cgs = kv.get("pyxis_cgroups", "none")
    report.add(group, "every pyxis process is in pyxis-ui.service's cgroup", "M1",
               cgs != "none" and all(c.split("=")[0] == "/system.slice/pyxis-ui.service"
                                     for c in cgs.split(",")),
               f"cgroups: {cgs}")

    group = "stack"
    report.add(group, "the image has no shell or script interpreter", "S1.4",
               kv.get("root_interpreters") == "none",
               f"in /usr/bin: {kv.get('root_interpreters', '?')}")
    report.add(group, "the gate's bash and python3 come from its add-on "
                      "(harness check)", "S1.4",
               kv.get("gate_tools") == "bash,python3",
               f"/run/pxv-gate: {kv.get('gate_tools', '?')}")
    ex = dict(e.split("=", 1) for e in kv.get("ui_exec", "").split(",") if "=" in e)
    report.add(group, "the UI may run cage (control)", "H6",
               ex.get("/usr/bin/cage") == "ran", f"cage: {ex.get('/usr/bin/cage', '?')}")
    shipped = ("/usr/bin/true", "/usr/bin/cat")
    report.add(group, "the UI cannot run other shipped programs", "H6",
               all(ex.get(p) == "denied" for p in shipped),
               ", ".join(f"{p}: {ex.get(p, '?')}" for p in shipped))
    dropped = ("/dev/shm/pxv-h6", "/run/pyxis-ui/pxv-h6", "/run/pyxis/scratch/pxv-h6",
               "/tmp/pxv-h6", "/var/tmp/pxv-h6")
    report.add(group, "the UI cannot run a program it wrote", "H6",
               all(ex.get(p) in ("denied", "nowrite") for p in dropped)
               and any(ex.get(p) == "denied" for p in dropped),
               ", ".join(f"{p}: {ex.get(p, '?')}" for p in dropped)
               + (f"; {kv.get('ui_exec')}" if "setup" in ex else ""))
    # The UI must still be able to write there (cage and Mesa share memory),
    # so "nowrite" is a failure too.
    report.add(group, "the UI has a /dev/shm of its own, writable and noexec", "H6",
               ex.get("shm") == "private" and ex.get("/dev/shm/pxv-h6") == "denied",
               f"/dev/shm: {ex.get('shm', '?')}, "
               f"a program in it: {ex.get('/dev/shm/pxv-h6', '?')}")

    sbx = dict(e.split("=", 1) for e in kv.get("ui_sandbox", "").split(",") if "=" in e)
    ctl = dict(e.split("=", 1) for e in kv.get("ui_sandbox_control", "").split(",")
               if "=" in e)
    report.add(group, "sandbox probe ran inside pyxis-ui.service as pyxis "
                      "(harness check)", "LAW-07.4",
               sbx.get("cgroup") == "/system.slice/pyxis-ui.service"
               and sbx.get("uid") == "1000",
               f"probe: {kv.get('ui_sandbox', '?')}")
    report.add(group, "the same probe outside the sandbox opens both (control)",
               "LAW-07.4", ctl.get("inet") == "open" and ctl.get("rfkill") == "open",
               f"control: {kv.get('ui_sandbox_control', '?')}")
    report.add(group, "the UI cannot open an AF_INET/AF_INET6 socket", "LAW-05.4",
               sbx.get("inet") == "EAFNOSUPPORT" and sbx.get("inet6") == "EAFNOSUPPORT",
               f"inet: {sbx.get('inet', '?')}, inet6: {sbx.get('inet6', '?')}")
    report.add(group, "the UI cannot open /dev/rfkill (device cgroup)", "LAW-05.1",
               sbx.get("rfkill") == "EPERM", f"rfkill: {sbx.get('rfkill', '?')}")
    root = dict(e.split("=", 1) for e in kv.get("ui_sandbox_root", "").split(",")
                if "=" in e)
    report.add(group, "root changes a link over netlink and makes a user namespace "
                      "(control)", "L10",
               root.get("nl_route_set") == "ok" and root.get("userns") == "created",
               f"root: nl_route_set={root.get('nl_route_set', '?')}, "
               f"userns={root.get('userns', '?')}")
    report.add(group, "the UI keeps the uevent netlink socket (libinput hotplug)",
               "L10", sbx.get("nl_uevent") == "open",
               f"nl_uevent: {sbx.get('nl_uevent', '?')}")
    report.add(group, "the UI cannot change the network over netlink", "L10",
               sbx.get("nl_route_set") == "EPERM",
               f"RTM_NEWLINK lo up: {sbx.get('nl_route_set', '?')}")
    report.add(group, "the UI cannot make a user namespace (no CAP_NET_ADMIN path)",
               "L10", sbx.get("userns") == "EPERM",
               f"unshare(CLONE_NEWUSER): {sbx.get('userns', '?')}")

    group = "sysd"
    report.add(group, "sysd answers root (control)", "H2",
               kv.get("sysd_peer_root", "").startswith("boot_status:"),
               f"root asks boot_status: {kv.get('sysd_peer_root', '?')}")
    report.add(group, "sysd refuses pyxis outside the UI unit's cgroup", "H2",
               kv.get("sysd_peer_pyxis") == "error:forbidden",
               f"pyxis from the debug shell's cgroup: "
               f"{kv.get('sysd_peer_pyxis', '?')} (the UI's own calls are "
               "the panic, hotkey and vault tests)")
    rw = kv.get("sysd_sysctl_rw", "?:?").split(":")
    report.add(group, "sysd sees /proc/sys read-only (ProtectKernelTunables)",
               "M4", rw[0] == "1", f"test -w /proc/sys/kernel/hostname rc={rw[0]}")
    report.add(group, "sysd can still write /proc/sys/vm/drop_caches", "LAW-05.3",
               len(rw) > 1 and rw[1] == "0",
               f"test -w /proc/sys/vm/drop_caches rc={rw[-1]}")
    report.add(group, "sysd reports ready only once its socket is up (Type=notify)",
               "L6", kv.get("sysd_type") == "notify", f"Type={kv.get('sysd_type', '?')}")

    group = "usb"
    report.add(group, "external USB devices start unauthorized", "M2",
               kv.get("usb_authorized_default") == "2",
               f"usbcore authorized_default={kv.get('usb_authorized_default', '?')}")
    rules = kv.get("usb_rules", "").split("|")
    report.add(group, "usbguard allows only all-HID devices and plain hubs", "M2",
               rules == list(USB_RULES_WANT),
               f"rules: {kv.get('usb_rules', '?')}")

    group = "units"
    binds = kv.get("ui_binds_to", "").split(",")
    requires = kv.get("ui_requires", "").split(",")
    after = kv.get("ui_after", "").split(",")
    report.add(group, "the UI is bound to and ordered after sysd", "M6",
               "pyxis-sysd.service" in binds and "pyxis-sysd.service" in after,
               f"BindsTo={kv.get('ui_binds_to', '?')}")
    for unit, law in (("usbguard.service", "M2"), ("nftables.service", "M3")):
        report.add(group, f"the UI requires and follows {unit}", law,
                   unit in requires and unit in after,
                   f"Requires={kv.get('ui_requires', '?')}")
    report.add(group, "usbguard and the firewall are active (control)", "M2",
               kv.get("usb_fw_states") == "active/active",
               f"usbguard/nftables: {kv.get('usb_fw_states', '?')}")
    report.add(group, "the UI's output never reaches the journal", "L3",
               kv.get("ui_output") == "null/null"
               and kv.get("pyxis_journal_lines") == "0"
               and kv.get("root_journal_lines", "0") not in ("0", ""),
               f"StandardOutput/StandardError={kv.get('ui_output', '?')}, "
               f"journal lines from uid pyxis: {kv.get('pyxis_journal_lines', '?')} "
               f"(control, uid 0: {kv.get('root_journal_lines', '?')})")

    group = "polkit"
    report.add(group, "unused root services are masked", "N4",
               kv.get("n4_unmasked") == "none",
               f"not masked: {kv.get('n4_unmasked', '?')}")
    granted = ["0"] * len(N4_ACTIONS)
    nobody = kv.get("pk_nobody", "").split(",")
    pyxis = kv.get("pk_pyxis", "").split(",")
    report.add(group, "polkit grants these actions to another sessionless user "
                      "(control)", "N4", nobody == granted,
               f"pkcheck rc for nobody: {kv.get('pk_nobody', '?')} "
               f"({', '.join(N4_ACTIONS)})")
    # pkcheck: 0 authorized, 1 not authorized, 127 error (e.g. no such
    # process). Only an explicit "not authorized" counts.
    report.add(group, "polkit refuses pyxis every one of them", "N4",
               pyxis == ["1"] * len(N4_ACTIONS),
               f"pkcheck rc for the UI (pyxis): {kv.get('pk_pyxis', '?')}")


def eval_c2_probe(report: Report, kv: dict[str, str],
                  screen: "Screen | None") -> None:
    """C2 checks measured in the probe boot (whose cmdline carries
    systemd.debug_shell=ttyS0 and whose SMBIOS carries a credential)."""
    group = "secureboot"
    cmdline = kv.get("cmdline", "").split("|")
    report.add(group, "debug shell masked despite systemd.debug_shell",
               "LAW-04.1", kv.get("debug_shell_unit") == "masked/inactive",
               f"debug-shell.service: {kv.get('debug_shell_unit')!r}")
    ext = [v for v in kv.get("ext_units", "").split(",") if v]
    report.add(group, "sysext/confext masked", "LAW-04.1",
               len(ext) == 3 and all(v == "masked" for v in ext),
               f"is-enabled: {ext}")
    report.add(group, "credentials import disabled on the UKI cmdline",
               "LAW-04.1", "systemd.import_credentials=no" in cmdline,
               "systemd.import_credentials=no present"
               if "systemd.import_credentials=no" in cmdline else
               "systemd.import_credentials=no missing from /proc/cmdline")
    report.add(group, "SMBIOS credential not imported", "LAW-04.1",
               kv.get("cred_imported") == "no",
               "io.systemd.credential:pxv.gate.leak absent from "
               "/run/credentials/@system" if kv.get("cred_imported") == "no"
               else "the SMBIOS credential reached /run/credentials/@system")
    # Cross-check sysd against the firmware variable read independently
    # (EFI_GLOBAL_VARIABLE GUID from the UEFI spec, not from sysd's source).
    sb_var = kv.get("sb_var", "")
    fw_on = sb_var.rstrip(".").endswith(".1")
    report.add(group, "sysd agrees with the SecureBoot variable", "LAW-04.5",
               # Firmware without Secure Boot has no SecureBoot variable.
               kv.get("boot_status", "").startswith(
                   "enabled/" if fw_on else "disabled/"),
               f"SecureBoot efivar bytes {sb_var or 'missing'!r}, "
               f"sysd {kv.get('boot_status')!r}")
    # The probe firmware has no Secure Boot, so the UI must warn (LAW-04.5).
    report.add(group, "sysd reports the boot as not verified (SB off)",
               "LAW-04.5", kv.get("boot_status") == "disabled/False",
               f"boot_status: {kv.get('boot_status')!r}")
    report.add(group, "UI shows the not-verified notice (SB off)", "LAW-04.5",
               screen is not None and screen.shows_notice(),
               f"start screen: {screen}" if screen else "no screendump")


def eval_stack_tests(report: Report, kv: dict[str, str],
                     allow_missing_ui: bool) -> None:
    """Test 6: the shipped kiosk stack runs (LAW-01, S1.1-S1.3)."""
    group = "stack"
    report.info(group, "system state after boot", "LAW-07.3",
                kv.get("boot_state", "?"))
    failed = kv.get("failed_units", "?").strip(",")
    report.add(group, "no unit failed during boot (StateDirectory=/CacheDirectory= "
                      "units on the read-only root)", "N2",
               "failed_units" in kv and not failed, f"failed: {failed or 'none'}")

    # ---- pyxis-sysd ----------------------------------------------------
    report.add(group, "pyxis-sysd is packaged at /usr/bin/pyxis-sysd", "LAW-01.2",
               kv.get("sysd_bin") == "yes",
               "present" if kv.get("sysd_bin") == "yes"
               else "MISSING: build the image with scripts/build-image.sh")
    report.add(group, "pyxis-sysd.service is active", "LAW-01.2",
               kv.get("sysd_state") == "active",
               f"state={kv.get('sysd_state', '?')}")
    report.add(group, "pyxis-sysd.service has not restarted", "LAW-01.2",
               kv.get("sysd_restarts") == "0",
               f"NRestarts={kv.get('sysd_restarts', '?')}")
    sock = kv.get("sock_stat", "missing")
    report.add(group, "sysd.sock is root:pyxis 0660 socket", "LAW-01.3",
               sock == "root:pyxis:660:socket", sock)
    rundir = kv.get("rundir_stat", "missing")
    report.add(group, "/run/pyxis is root:pyxis 0750", "LAW-01.3",
               rundir == "root:pyxis:750", rundir)

    # ---- pyxis-ui ------------------------------------------------------
    report.add(group, "no bwrap (user-namespace helper) in the image", "LAW-06.1",
               kv.get("bwrap_bin") == "no",
               "/usr/bin/bwrap " + ("absent" if kv.get("bwrap_bin") == "no"
                                    else "present"))
    report.add(group, "a DRM device exists for cage (harness check)", "LAW-07.3",
               _to_int(kv.get("drm_nodes")) > 0,
               f"/dev/dri entries={kv.get('drm_nodes', '?')}")
    if kv.get("ui_bin") != "yes":
        if allow_missing_ui:
            report.add(group, "pyxis UI is packaged at /opt/pyxis/pyxis",
                       "LAW-01.1", True,
                       "not packaged (--allow-missing-ui development image)",
                       warn=True)
            report.info(group, "pyxis-ui runtime checks skipped", "LAW-01.1",
                        f"state={kv.get('ui_state', '?')}")
            return
        report.add(group, "pyxis UI is packaged at /opt/pyxis/pyxis", "LAW-01.1",
                   False, "MISSING: set PYXIS_UI_BUNDLE or install flutter for "
                          "scripts/build-image.sh")
    else:
        report.add(group, "pyxis UI is packaged at /opt/pyxis/pyxis", "LAW-01.1",
                   True, "present")
    report.add(group, "pyxis-ui.service is active", "LAW-01.1",
               kv.get("ui_state") == "active",
               f"state={kv.get('ui_state', '?')}")
    report.add(group, "pyxis-ui.service has not restarted", "LAW-01.1",
               kv.get("ui_restarts") == "0",
               f"NRestarts={kv.get('ui_restarts', '?')}")
    report.add(group, "the UI runs as the pyxis user", "LAW-01.1",
               kv.get("ui_user") == "pyxis",
               f"main process owner={kv.get('ui_user', '?')}")


PANIC_KV = (
    "mnt_dev", "mnt_result", "mnt_point", "mnt_host_opts", "mnt_host_src",
    "mnt_content", "mnt_dir_stat", "mnt_ui_opts", "mnt_ui_read",
    "mnt_ui_write", "panic_marker_before", "panic_old_count", "panic_result",
    "panic_failures", "panic_old_alive", "panic_survivors",
    "panic_mount_after", "panic_mount_units", "panic_scratch_entries",
    "panic_scratch_opts", "panic_scratch_stat", "panic_ui_state",
    "panic_ui_ns_mount", "panic_ui_ns_scratch", "panic_sysd_state",
    "panic_sysd_restarts", "usbguard_state", "usb_stick_before", "usb_boot_state",
    "usb_pyxis_allow", "usb_stick_after_pyxis", "usb_allow_result",
    "usb_dev_after_allow", "usb_stick_after_panic", "usb_boot_after_panic",
    "same_allow", "same_dev", "same_listed", "same_esp_mount", "same_disk_mount",
    "same_vault_mount", "same_vault_opts", "same_vault_content",
)


def _inert_ro(options: str) -> list[str]:
    """Flags of a read-only removable mount that are missing from `options`."""
    have = set(options.split(","))
    return [f for f in ("ro", "nosuid", "nodev", "noexec") if f not in have]


def eval_same_stick_tests(report: Report, kv: dict[str, str]) -> None:
    """LAW-03.6: pyxisOS and a vault on one stick (scripts/make-stick.sh)."""
    group = "stick"
    report.add(group, "sysd allows the boot stick and its vault appears", "LAW-03.7",
               kv.get("same_allow", "").startswith("ok")
               and kv.get("same_dev") == "present",
               f"result={kv.get('same_allow', '?')}, "
               f"partitions {kv.get('same_dev', '?')}")
    listed = [d for d in kv.get("same_listed", "none").split(",") if d != "none"]
    report.add(group, "only the vault partition of the boot stick is listed",
               "LAW-03.6", len(listed) == 1 and listed[0].endswith("4:vfat"),
               f"listed: {kv.get('same_listed', '?')}")
    report.add(group, "sysd refuses to mount the stick's EFI partition", "LAW-03.6",
               kv.get("same_esp_mount", "").startswith("error:operating_system"),
               f"result={kv.get('same_esp_mount', '?')}")
    # systemd-repart's El Torito header makes the whole stick look like iso9660.
    report.add(group, "sysd refuses to mount the whole stick", "LAW-03.6",
               kv.get("same_disk_mount", "").startswith("error:a_partitioned_disk"),
               f"result={kv.get('same_disk_mount', '?')}")
    opts = kv.get("same_vault_opts", "none")
    miss = _inert_ro(opts) if opts != "none" else ["mount"]
    report.add(group, "the vault partition mounts ro,nosuid,nodev,noexec", "LAW-03.3",
               kv.get("same_vault_mount", "").startswith("mounted") and not miss
               and kv.get("same_vault_content") == SAME_STICK_TEXT,
               f"result={kv.get('same_vault_mount', '?')}, options={opts}, "
               f"content={kv.get('same_vault_content', '?')}")
    report.add(group, "panic lock blocks the boot stick again", "LAW-05.3",
               kv.get("usb_boot_after_panic") == "blocked",
               f"after panic: {kv.get('usb_boot_after_panic', '?')}")


def eval_usb_tests(report: Report, kv: dict[str, str]) -> None:
    """C3 / LAW-03.7: usbguard blocks USB storage; only sysd allows one."""
    group = "usbguard"
    report.add(group, "usbguard and usbguard-dbus are active", "LAW-03.7",
               kv.get("usbguard_state") == "active,active,",
               f"states: {kv.get('usbguard_state', '?')}")
    report.add(group, "the boot stick is blocked after toram", "LAW-03.7",
               kv.get("usb_boot_state") in ("blocked", "missing"),
               f"boot stick: {kv.get('usb_boot_state', '?')}")
    report.add(group, "a newly plugged stick starts blocked", "LAW-03.7",
               kv.get("usb_stick_before") == "blocked",
               f"test stick: {kv.get('usb_stick_before', '?')}")
    report.add(group, "the pyxis user cannot allow it over D-Bus", "LAW-01.1",
               kv.get("usb_pyxis_allow") == "no"
               and kv.get("usb_stick_after_pyxis") == "blocked",
               f"busctl as pyxis succeeded: {kv.get('usb_pyxis_allow', '?')}, "
               f"stick then {kv.get('usb_stick_after_pyxis', '?')}")
    report.add(group, "sysd allows it on request and it appears", "LAW-03.7",
               kv.get("usb_allow_result", "").startswith("ok")
               and kv.get("usb_dev_after_allow") == "present",
               f"result={kv.get('usb_allow_result', '?')}, "
               f"block device {kv.get('usb_dev_after_allow', '?')}")
    report.add(group, "panic lock blocks it again", "LAW-05.3",
               kv.get("usb_stick_after_panic") == "blocked",
               f"after panic: {kv.get('usb_stick_after_panic', '?')}")


def eval_panic_tests(report: Report, kv: dict[str, str]) -> None:
    """Test 7: PID1 does sysd's mounts (C1); panic lock (F4, LAW-07.4 b)."""
    group = "panic"
    mount_point = f"/run/pyxis/mounts/{STICK_UUID}"

    # ---- C1: the mount exists for the host and the UI ------------------
    report.add(group, "sysd sees the USB stick as removable vfat", "LAW-03.2",
               kv.get("mnt_dev", "none") != "none",
               f"device={kv.get('mnt_dev', '?')}")
    report.add(group, "DeviceMount succeeds", "LAW-03.3",
               kv.get("mnt_result", "").startswith("mounted")
               and kv.get("mnt_point") == mount_point,
               f"result={kv.get('mnt_result', '?')} at {kv.get('mnt_point', '?')}")
    host_opts = kv.get("mnt_host_opts", "none")
    miss = _inert_ro(host_opts) if host_opts != "none" else ["mount"]
    report.add(group, "mount is visible in the host namespace, ro,nosuid,nodev,noexec",
               "C1/LAW-03.3", not miss,
               f"options={host_opts}" + (f" missing={miss}" if miss else ""))
    report.add(group, "the host mount source is the stick's block device", "L9",
               kv.get("mnt_host_src", "none").startswith("/dev/"),
               f"source={kv.get('mnt_host_src', '?')}")
    report.add(group, "mount point is root:pyxis 0750", "LAW-03.3",
               kv.get("mnt_dir_stat") == "root:pyxis:750",
               kv.get("mnt_dir_stat", "?"))
    ui_opts = kv.get("mnt_ui_opts", "none")
    miss = _inert_ro(ui_opts) if ui_opts != "none" else ["mount"]
    report.add(group, "mount propagates into the UI namespace, ro,nosuid,nodev,noexec",
               "C1/LAW-03.3", not miss,
               f"options={ui_opts}" + (f" missing={miss}" if miss else ""))
    report.add(group, "the pyxis user can read the stick", "LAW-03.3",
               kv.get("mnt_ui_read") == STICK_TEXT and kv.get("mnt_content") == STICK_TEXT,
               f"ui read={kv.get('mnt_ui_read', '?')}, host read={kv.get('mnt_content', '?')}")
    report.add(group, "the pyxis user cannot write the stick", "LAW-03.3",
               kv.get("mnt_ui_write") == "no",
               f"write succeeded={kv.get('mnt_ui_write', '?')}")

    # ---- F4: panic lock ------------------------------------------------
    failures = kv.get("panic_failures", "")
    report.add(group, "PanicLock completes every step", "LAW-05.3",
               kv.get("panic_result") == "panic_locked" and not failures,
               f"result={kv.get('panic_result', '?')} failures={failures or 'none'}")
    report.add(group, "no pyxis-user process from before the lock survives", "LAW-07.4",
               _to_int(kv.get("panic_old_count")) > 0
               and kv.get("panic_old_alive") == "0",
               f"{kv.get('panic_old_alive', '?')} of "
               f"{kv.get('panic_old_count', '?')} still alive"
               + (f" ({kv['panic_survivors']})" if kv.get("panic_survivors") else ""))
    report.add(group, "removable mount is gone after the lock", "LAW-05.3",
               kv.get("panic_mount_after") == "gone"
               and kv.get("panic_mount_units") == "0",
               f"mount={kv.get('panic_mount_after', '?')}, "
               f"units={kv.get('panic_mount_units', '?')}")
    report.add(group, "scratch is a fresh, empty tmpfs after the lock", "LAW-07.4",
               _to_int(kv.get("panic_marker_before")) > 0
               and kv.get("panic_scratch_entries") == "0"
               and not [f for f in ("nosuid", "nodev", "noexec")
                        if f not in kv.get("panic_scratch_opts", "").split(",")]
               and kv.get("panic_scratch_stat") == "pyxis:pyxis:700",
               f"entries={kv.get('panic_scratch_entries', '?')} "
               f"(marker before: {kv.get('panic_marker_before', '?')}), "
               f"{kv.get('panic_scratch_stat', '?')} {kv.get('panic_scratch_opts', '?')}")
    report.add(group, "the UI restarts after the lock", "LAW-05.3",
               kv.get("panic_ui_state") == "active",
               f"state={kv.get('panic_ui_state', '?')}")
    report.add(group, "the restarted UI sees no mount and an empty scratch", "LAW-07.4",
               kv.get("panic_ui_ns_mount") == "gone"
               and kv.get("panic_ui_ns_scratch") == "0",
               f"mount={kv.get('panic_ui_ns_mount', '?')}, "
               f"scratch entries={kv.get('panic_ui_ns_scratch', '?')}")
    report.add(group, "pyxis-sysd survives the lock without a restart", "LAW-01.2",
               kv.get("panic_sysd_state") == "active"
               and kv.get("panic_sysd_restarts") == "0",
               f"state={kv.get('panic_sysd_state', '?')}, "
               f"NRestarts={kv.get('panic_sysd_restarts', '?')}")
