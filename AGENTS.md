# Rules for coding agents in this repo

1. Before editing anything, read:
   - `pyxisOS/laws.md`: the OS laws (`LAW-NN.M`), for `pyxis-sysd/`, `systemd/`, `mkosi/`, and kiosk configs.
   - `LAWS.md`: the Vault laws (`Vault Law N`), for `crates/`, `app/`, and the "plaintext never touches disk" rule.
   - `pyxisOS/REMEDIATION.md`: the open security findings and the order to fix them. Cite the finding ID in commits (`fix(C1): ...`) and tick it only after its **Done when** check passes on the real image.

   Both law sets always apply; the stricter one wins (`LAW-00`). If they conflict, stop and report it. Do not pick a side in code.
2. Never weaken security to make a boot or permission error go away:
   - Do NOT add `pyxis` to `wheel`, `sudo`, `disk`, or `storage`, and do NOT add Polkit rules for it.
   - Do NOT set `ProtectSystem=false`, `NoNewPrivileges=no`, or `MemoryDenyWriteExecute=no`.
   - Do NOT remove `noexec,nosuid,nodev` from any mount or `tmpfs`.
   - Do NOT add writable fallbacks when `dm-verity` fails.
   - Do NOT mount removable media read-write except a single vault directory via `LAW-03.4`, and never mount internal storage read-write.
   - Do NOT add `AF_INET`/`AF_INET6` to `pyxis-ui.service` or re-enable the loopback media server on pyxisOS (`LAW-05.4`).
   - Do NOT add a scratch fallback to `$HOME`, `app_data_dir()`, or `std::env::temp_dir()` on pyxisOS (`LAW-02.3`).
   - Do NOT add plaintext export / "Save to device" to the pyxisOS build (`LAW-03.5`).
3. Never spawn shells (`sh`, `bash`) or pass user/IPC strings to `std::process::Command` in `pyxis-sysd`.
4. Never put `#[derive(Debug)]` on types holding passphrases, keys, or tokens.
5. After every change, run the checks. Semgrep only scans git-tracked files when given directories, so list files explicitly:

   ```sh
   semgrep scan --config semgrep/pyxis-os.yaml --error --strict --metrics=off \
     pyxis-sysd/src/*.rs systemd/*.service systemd/*.mount \
     systemd/initrd/*.service systemd/initrd/*.mount mkosi/mkosi.conf mkosi/mkosi.postinst
   cargo test -p pyxis-core --lib laws::      # after changes under crates/ or app/
   cargo test -p pyxis-service --lib laws::
   ```

   After changes under `pyxis-sysd/`, `systemd/`, or `mkosi/`, also build the image and run the QEMU gate:

   ```sh
   PYXIS_SB_KEY=/path/outside/repo/pyxisos-secureboot.key \
   PYXIS_SB_CERT=/path/outside/repo/pyxisos-secureboot.crt \
   PYXIS_PCR_KEY=/path/outside/repo/pyxisos-pcr-signing.key \
   PYXIS_PCR_CERT=/path/outside/repo/pyxisos-pcr-signing.crt \
   FLUTTER=/path/to/flutter/bin/flutter scripts/build-image.sh --force
   scripts/verify-qemu.py
   ```

   A passing unit test is not proof: a fix counts only when the gate passes on the booted image.

   How much of the gate to run, and when:

   - **While iterating:** run only the group your change touches: `--tests quick` (one boot, no USB/network),
     `--tests probe` (tests 1-4, 6, 7, 9 and the phrase test), `--tests boot` (dm-verity tamper, Secure Boot,
     low memory), or single tests such as `--tests phrase`.
   - **Before every commit:** run `--tests commit` (everything except the Secure Boot boots, about 6 min) on the
     image built from the tree you commit. Add `secureboot` (`--tests commit,secureboot`) when the change touches
     the boot chain: the UKI, its signing or PCR signing, shim/MOK, the kernel command line, the ESP layout,
     `scripts/build-image.sh`, or the Secure Boot test itself. The `commit` group must keep the swap,
     core-dump, nftables and dm-verity tamper tests: `LAW-07.3` requires them on every agent commit.
   - **Batch before you gate.** Stack several findings (and any delegate results ready to merge) into one tree,
     then build once and run `--tests commit` once. Commit them together, or as a series whose last tree is
     the one you gated. Do not rebuild and re-gate per finding. If a batched gate fails, the failing check's
     finding ID tells you which change broke it; fix that in the batch and gate again.
   - **Before every push or merge:** run the full gate (`--tests all`, the default) once, on an image built from
     the commit you push. If it fails, fix it in a new commit and run the full gate again.
   - **No rebuild needed** when only `scripts/verify-qemu.py`, docs, or `*.md` changed since the last image
     build: re-run the gate on that image.
   - **A flaky check is a bug.** Fix the check's timing or setup; never loosen what it asserts, and do not
     re-run until it happens to pass.

   A finding is ticked in `REMEDIATION.md` only when its **Done when** check passes on the real image, in
   whichever gate run covers it (Secure Boot findings need the `secureboot` test). The gate prints per-phase
   timings at the end.

   Gate test 8 (Secure Boot) needs `virt-fw-vars` from `virt-firmware` (`pacman -S virt-firmware`,
   or `python3 -m venv build/cache/virt-firmware && build/cache/virt-firmware/bin/pip install virt-firmware`).
6. The Secure Boot signing key and the PCR-policy signing key (C4, `LAW-00.5`) never enter the
   repository, the image, a log or a chat (`LAW-04.1`).
   Do not copy it, print it or pass `--unsigned` to make a build work; ask the owner for the key path.
