#!/usr/bin/env python3
"""pyxisOS QEMU/OVMF runtime verification gate (pyxisOS/laws.md LAW-07.3).

Thin CLI entrypoint for the ``scripts/verify_qemu/`` package. Boots the built
pyxisOS disk image under QEMU with OVMF (UEFI) and asserts the runtime security
invariants that cannot be checked statically:

    1. zero swap and no zram device                    (LAW-02.1)
    2. /run/pyxis/scratch tmpfs nosuid,nodev,noexec   (LAW-02.2)
    3. nftables default-drop + air-gapped egress       (LAW-05.1)
    4. SIGSEGV crash leaves zero coredumps            (LAW-02.4)
    5. 1-byte dm-verity tamper halts boot, no shell   (LAW-04.3)
    6. the kiosk stack actually runs: pyxis-sysd and   (LAW-01, S1.1-S1.3)
       pyxis-ui active without restarts, sysd.sock root:pyxis 0660, the UI
       running as the pyxis user
    7. PID1 mounts and panic lock: a USB stick mounted   (C1, LAW-03.3,
       via pyxis-sysd is ro,nosuid,nodev,noexec in the    LAW-05.3,
       host and UI namespaces; PanicLock kills the UI,    LAW-07.4 b)
       removes the mount and leaves an empty scratch
    8. Secure Boot chain (C2): with Microsoft keys    (LAW-04.1, LAW-04.5)
       and the pyxisOS certificate in MOK, OVMF with
       Secure Boot enforced boots firmware -> shim ->
       UKI from the disk to the UI; a UKI re-signed
       with another key is refused; a UKI given an
       appended cmdline (console, debug shell) ignores
       it; the ESP holds only the pinned shim,
       MokManager, the UKI and the .cer to enroll
    9. toram (C3): the probe boot boots from an       (LAW-04.4)
       emulated USB stick; dm-verity runs on the RAM
       copy in /run/pyxis-toram, the stick is unused;
       the stick is then pulled out (QMP device_del)
       and every file of the root still reads, the
       kiosk keeps running
   10. below 4 GB of RAM pyxisOS refuses to start      (LAW-04.4)
       with a "needs 4 GB" notice and halts

Exit codes: 0 = all assertions passed (warnings allowed), 1 = at least one
assertion failed, 2 = environment/harness error (missing tools, unusable
image, parser self-test failure).

Examples:
    scripts/verify-qemu.py                     # find mkosi/image.raw, run all
    scripts/verify-qemu.py --self-test         # parser unit tests, no image
    scripts/verify-qemu.py --tests tamper      # only the dm-verity tamper test
    scripts/verify-qemu.py --uki path/to/uki.efi --image path/to/image.raw
"""

from __future__ import annotations

import os
import sys

# Ensure sibling `verify_qemu` package is importable even when invoked via
# symlink or from another working directory.
_SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from verify_qemu.cli import main  # noqa: E402


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
