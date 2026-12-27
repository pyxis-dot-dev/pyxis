# pyxisOS remediation plan

Source: the 2026-12-11 read-only audit of `pyxis-sysd/`, `systemd/`, `mkosi/`,
`semgrep/`, `.githooks/`, `scripts/`, plus the fixes carried over from the
laws reconciliation (`F1`–`F6`). Every finding has an ID, so commits and PRs can
cite it (`fix(C1): …`). Tick an item only when its **Done when** check passes on
the real image, not just in a unit test.

The plan runs in phases. Each phase depends on the ones before it: there is no
point fixing panic lock (Phase 2) before the stack can boot and be tested
(Phase 1).

Status key: `[ ]` open · `[~]` in progress · `[x]` done.

---

## Phase 1: Make the real stack boot and be tested

Nothing below can be verified until the shipped image contains both binaries
and the QEMU gate stops masking them.

- [x] **S1.1 Package `pyxis-sysd` into the image.** `scripts/build-image.sh`
  builds it (`--release --locked`) and stages it at `build/pyxisos-root/usr/bin/`;
  `mkosi.conf` `ExtraTrees=` copies that tree in, and fails if it was not staged.
  *Done when:* `/usr/bin/pyxis-sysd` exists in the booted guest and
  `pyxis-sysd.service` is `active`. **Verified 2026-12-11:** active, 0 restarts,
  `sysd.sock` root:pyxis 0660, `/run/pyxis` root:pyxis 0750.
- [x] **S1.2 Package the Flutter UI at `/opt/pyxis/`.** Built by
  `flutter build linux --release`, or taken from `PYXIS_UI_BUNDLE=<bundle dir>`.
  Runtime libraries (`gtk3`, `mpv` for `libmpv`, fonts) are in `Packages=`.
  *Done when:* `/opt/pyxis/pyxis` exists and `pyxis-ui.service` is `active` with
  zero restarts after boot. **Verified 2026-12-11:** active, `NRestarts=0`,
  main process owned by `pyxis` (after N6).
- [x] **S1.3 QEMU gate stops masking the kiosk services** and asserts they run,
  with a virtio GPU so `cage` has a DRM device. `--mask-services` is opt-in;
  `--allow-missing-ui` downgrades only the UI checks to warnings for sysd-only
  development images; `--ui-debug` dumps the `pyxis` user's journal (with
  `PAMName=` the UI runs in a logind session scope, so `journalctl -u` misses
  its output). *Done when:* `scripts/verify-qemu.py` passes with no masking.
  **Verified 2026-12-11:** 42 passed, 0 failed. Boot state is still
  `degraded` (iwd, homed, usbguard: N2, N3); the gate reports it as info.
- [x] **S1.5 Build-host space.** With the UI runtime the image pulls in 331
  packages (`mpv` → `ffmpeg`; `mesa` → `llvm-libs`; `systemd-ukify` → Python).
  `systemd-repart` copies the whole root tree into the mkosi workspace's
  `/var/tmp` to build the EROFS root, so the build needs roughly 12 GB free.
  The workspace must be a local filesystem outside the repo: virtiofs fails
  with unprivileged user-namespace ownership, and mkosi refuses a workspace
  inside `BuildSources=..`. Set `PYXIS_MKOSI_WORKSPACE` to such a directory.
  The host also needs `dosfstools` and `mtools` (ESP formatting), unless a
  mkosi tools tree is used (`ToolsTree=`, which must also live on a local disk).
### Found by the first real-image gate runs (2026-12-11)

- [x] **N1. systemd 262 overrode the core pattern.** The new
  `systemd-coredump-register.service` rewrote `kernel.core_pattern` to
  `@@/run/systemd/coredumpd/kernel`, so a crashing process's core went to
  `systemd-coredumpd` despite our `/dev/null` sysctl (LAW-02.4). Fixed: the
  whole coredump stack is masked in `mkosi.postinst`. Gate: core-dump checks
  pass. The preset step logs `systemd-coredumpd.service is masked`; harmless.
- [x] **N2. Read-only `/var/lib` broke every `StateDirectory=` unit:**
  `systemd-logind` (so cage could never get a seat), `iwd`, `timesyncd`,
  `homed`, `networkd-persistent-storage`. Fixed by `systemd/var-lib.mount`
  (tmpfs, `nosuid,nodev,noexec`, 64M). **Verified:** logind, timesyncd and
  networkd now start; the gate asserts the mount's flags. Still failing:
  `systemd-homed` (`CacheDirectory=` in read-only `/var/cache`;
  mask it, the kiosk does not use it). `iwd` is gone with Wi-Fi (2026-12-12),
  so `/var/lib` no longer holds Wi-Fi PSKs.
  **Done 2026-12-13:** homed is disabled and masked with the other unused
  root services (N4), and networkd with it (below). The gate's "failed
  units after boot" line, until now informational, is a check: no unit may
  fail during boot. Commit + Secure Boot gate 244 passed, 0 failed.
- [x] **N3. `usbguard.service` never starts, so USB policy is not enforced
  at all** (M2's fail-open, confirmed on the real image). Current cause:
  `Permissions for /etc/usbguard/usbguard-daemon.conf should be 0600`; the
  first boot also showed a `/dev` mount-namespace error (226/NAMESPACE). The
  permission fix is one `chmod 0600` in `mkosi.postinst` (git cannot store
  0600). **Do not ship that fix alone:** a working usbguard with today's
  rules de-authorizes the LiveUSB boot stick (C3). Fix together with C3
  (`toram`), then add a gate check that usbguard is active with the policy
  loaded. **Done 2026-12-12 with C3:** `mkosi.postinst` sets both files to
  0600 and enables `usbguard-dbus`; the 226/NAMESPACE error did not recur.
  Gate (`panic`, group `usbguard`): both services active, boot stick and a
  newly plugged stick blocked.
- [x] **N4. `polkit` is in the image**, pulled in as a dependency of the UI
  runtime packages. LAW-01.1 forbids polkit elevation for `pyxis`: add a gate
  check that no polkit rule or `allow_active` action grants `pyxis` anything,
  or remove polkit if nothing needs it.
  *Note 2026-12-12:* `usbguard-dbus` (LAW-03.7) now needs polkit. Its
  actions give the active seat user (`pyxis`) only `listDevices`,
  `listRules` and `getParameter`; every change is `auth_admin`, and no agent
  runs. The gate checks `pyxis` cannot `applyDevicePolicy`.
  **Done 2026-12-13.** Since M1 `pyxis` has no logind session, so polkit
  judges it by `allow_any`, and systemd ships `allow_any=yes` for e.g.
  mounting images privately, allocating user namespaces and delegating
  mounts. `mkosi.postinst` writes `/usr/share/polkit-1/rules.d/00-pyxisos.rules`,
  which refuses `pyxis` everything (the UI talks only to sysd). Not in
  `/etc`: there the directory is 0750 root:root in the image, polkitd
  cannot read it, and the first attempt was silently ignored (the gate's
  `pkcheck` caught it). It also
  disables and masks 43 root services the appliance never uses, several of
  which accept any local user: mountfsd, nsresourced, homed, machined,
  importd, portabled, sysupdate, sysinstall, repart, storage export,
  factory-reset, bootctl, cryptenroll, pcrlock and the report sockets.
  *Gate (probe):* 17 of them are masked; `pkcheck` for three `allow_any=yes`
  actions answers 1 (not authorized) for the UI's process and 0 for a
  `nobody` process (control). *Still enabled:* `systemd-networkd` and
  resolved's sockets, because the gate's egress test configures a NIC
  through networkd; dropping them needs another way to set up that NIC.
  Commit + Secure Boot gate 234 passed, 0 failed.
  **Follow-up done 2026-12-13** (delegate, Antigravity Gemini 4 Neon,
  reviewed here): networkd, its sockets, wait-online, network-generator,
  resolved and its sockets are disabled and masked too. The gate brings
  its own NIC setup: a stdlib-only rtnetlink helper (link up, address,
  default route), byte-checked against the kernel headers in `--self-test`.
  *Gate:* "the harness configured the NIC (control)" plus the unchanged
  egress test (connect times out with three route rows); the masked-unit
  check now includes networkd and resolved. Commit + Secure Boot gate 244 passed, 0 failed.
- [x] **N5. `pyxis-ui.service` reports `active` even when `/opt/pyxis/pyxis`
  is missing:** `ExecStart=/usr/bin/env … cage -- /opt/pyxis/pyxis` hides the
  missing client from systemd. Fixed with
  `ConditionPathIsExecutable=/opt/pyxis/pyxis`, so a missing binary leaves the
  unit inactive and the gate's `ui_state` check fails. The `env` wrapper stays:
  `pam_systemd`'s `XDG_RUNTIME_DIR=/run/user/<uid>` overrides `Environment=`,
  and `/run/user` is masked by `ProtectHome=yes`.
- [x] **N8. The UI could not write its own scratch until the first panic
  lock.** The scratch tmpfs mounts below `/run/pyxis` before sysd starts, so
  PID1 creates `/run/pyxis` as root:root; sysd's `RuntimeDirectory=pyxis`
  (owner root:pyxis) then made systemd chown the whole tree, the scratch
  root included, to root:pyxis. The probe only checked the mount options,
  and test 7 checked the owner only after panic lock had remounted scratch.
  Found by the F6 UI write probes. Fixed 2026-12-12:
  `mkosi.extra/etc/tmpfiles.d/pyxis.conf` sets `/run/pyxis` to root:pyxis
  0750 before sysd starts, so systemd does not recurse. Gate: scratch is
  `pyxis:pyxis 700` at boot, before any panic lock.
- [x] **N7. `DeviceMount`/`DevicesList` rejected every real device.** The
  path check in `devices.rs` expected `/dev/sda` to be `RootDir, "sda"`, so
  every device failed as "path traversal" and the list was always empty;
  the unit tests only covered rejections. Fixed (`is_direct_dev_child`) with
  a positive test; gate test 7 exercises the real path.
- [x] **N6. The UI crash-looped with SIGABRT inside its sandbox.** gdk-pixbuf
  decodes GTK's theme icons through glycin, which runs its decoder under
  `bwrap` in new user namespaces. Glycin's "does bwrap work?" probe failed with
  `EACCES` inside the unit and glycin then *assumed* bwrap works; bwrap failed
  under `RestrictNamespaces=yes` and GTK aborted on the first icon. Fixed
  without loosening the unit: `GLYCIN_DISABLE_SANDBOX=i-know-the-risks` (the
  decoder runs as a plain child under the unit's own seccomp/namespace/
  read-only sandbox and only ever sees icon files from the verity root; no
  Linux plugin uses gdk-pixbuf, vault media is decoded by Flutter/libmpv),
  `MESA_SHADER_CACHE_DISABLE=true`, and `bwrap` removed from the image
  (`RemoveFiles=`). Gate: asserts `/usr/bin/bwrap` is absent and the UI has 0
  restarts. Note for S1.4: the image has no `grep`; probe scripts must use
  shell builtins.

- [x] **S1.4 Separate test profile.** The debug shell, `bash` and every probe
  tool live in a mkosi test profile, not the shipped image (prerequisite for C2
  and H6). *Done when:* the production image has no shell and the gate still
  runs against the test profile.
  **Done 2026-12-12, as a gate add-on instead of a second image** (owner's
  choice): the gate keeps booting the exact image that ships, and brings its
  own tools.
  - The root has no shell and no script interpreter. `RemoveFiles=` drops
    `bash`, `sh`, `rbash`, `python*`, `pydoc*`, `idle*`, `lua*`, `luac*`,
    `luajit*`, plus the dead `bashbug` and `python*-config` scripts. The
    packages stay because libraries need them (readline, libpython for mpv,
    liblua and libluajit); only the programs go. `systemd-ukify` and
    `erofs-utils` are no longer installed: mkosi runs the host's copies.
  - `shadow.service`/`.timer` are masked (the only unit that ran a shell).
  - `mkosi.postinst` copies this build's `bash` and `python3` to
    `mkosi/pyxisos-gate-tools/` (git-ignored, outside the image). The gate
    puts them in its initrd add-on at `/run/pxv-gate`, and its debug shell
    and probes run from there.
  - The initrd still has `bash`: `pyxis-toram` is a shell script. It runs
    before the root is switched and is gone after.
  - Gate: `/usr/bin` and `/usr/sbin` hold none of `sh`, `bash`, `dash`,
    `zsh`, `ksh`, `mksh`, `fish`, `busybox`, `python*`, `perl`, `lua`,
    `luac`, `luajit`, `ruby`, `tclsh`, `node`, `php`, `guile`. The gate's
    tools come from its add-on. Commit gate 196 passed, 0 failed.

---

## Phase 2: Critical defects

- [x] **C1. sysd mounts are invisible to the host and UI.**
  `ProtectSystem`/`ProtectHome`/`PrivateTmp` give `pyxis-sysd` a private mount
  namespace, so `DeviceMount` (`devices.rs:273`) and panic lock's scratch
  remount (`lockdown.rs:27-62`) only change sysd's own view.
  *Fix:* have PID1 do every mount: transient `.mount` units via
  `StartTransientUnit` (`What=/dev/disk/by-diskseq/N`,
  `Options=ro,nosuid,nodev,noexec`, `BindsTo=` the device unit). Panic lock uses
  `KillUnit`/`StopUnit`/`RestartUnit`. Drop `@mount` from sysd's syscall filter.
  *Done when:* after `DeviceMount`, `findmnt` in the **host** namespace and in
  the UI's namespace shows the mount; after panic lock, the host's
  `/run/pyxis/scratch` is a fresh, empty tmpfs.
  **Done 2026-12-11** (`pyxis-sysd/src/systemd.rs`): every mount is a
  transient `.mount` unit started by PID1 (`What=/dev/disk/by-diskseq/…`,
  `BindsTo=`/`After=` the device unit, `LazyUnmount`, 30 s timeout,
  `CollectMode=inactive-or-failed`); options are `ro,nosuid,nodev,noexec`
  plus a per-filesystem allowlist (vfat/exfat get `gid=pyxis,fmask=0137,
  dmask=0027`; ext4 gets `norecovery`; iso9660, udf (dropped by H1);
  everything else is refused). sysd has `SystemCallFilter=~@mount` and no `nix::mount`; semgrep
  rules `pyxisos-sysd-no-local-mount`, `pyxisos-sysd-transient-mount-options`
  and `pyxisos-systemd-sysd-mount-syscalls` keep it that way.
  `RuntimeDirectoryPreserve=yes` so a sysd restart never deletes `/run/pyxis`
  under live mounts. **Gate test 7:** a USB stick mounted through sysd is
  `ro,nosuid,nodev,noexec` in the host and the UI namespace, readable but not
  writable by `pyxis`.
- [x] **F4. Panic lock per LAW-05.3** (needs C1): the UI zeroizes, then sysd
  SIGKILLs `pyxis-ui.service` over D-Bus, removes vault exposures and mounts,
  recreates scratch, drops caches, blocks radios, and the UI restarts at the
  unlock screen. Add a device-removal watcher (udev netlink) that triggers it.
  Files: `lockdown.rs:85-106`, `server.rs:115-120`.
  *Done when:* gate check (b) of LAW-07.4 passes: no `pyxis-ui` process from
  before the lock, no vault exposure, empty scratch.
  **Done 2026-12-11 except the removal watcher** (`lockdown.rs`): sysd locks
  its session, then in its own task (so the dying caller cannot cancel it),
  serialized against concurrent locks: `KillUnit(pyxis-ui, SIGKILL)` *and*
  logind `KillUser(pyxis, SIGKILL)` (the UI lives in a session scope, see
  M1) → `StopUnit(pyxis-ui)` to cancel its auto-restart → `StopUnit` every
  `run-pyxis-mounts-*`/`run-pyxis-vaults-*` unit → `RestartUnit
  (run-pyxis-scratch.mount)` (sysd no longer `Requires=` it, or the restart
  would restart sysd mid-lock) → `drop_caches` → rfkill soft-block (one
  8-byte event; the old 9-byte `write_all` always failed) → `StartUnit
  (pyxis-ui)`. **Gate test 7:** 0 of 8 pyxis-owned processes survive, mount
  and units gone, scratch fresh and empty in the host and the restarted UI's
  namespace, UI active again, sysd not restarted, no step failures.
  Removal of a plain read-only stick is handled by `BindsTo=` (systemd
  unmounts it) and is not a panic trigger by law; the trigger belongs to
  vault exposures. **Removal trigger done 2026-12-12 with F1:** sysd watches
  each exposure's vault mount unit (every 500 ms) and panic-locks when it
  goes inactive without sysd having ended the exposure (release and session
  lock take the exposure out of the watched set first). **Gate (`vault`):**
  a FAT32 stick pulled mid-add and an exFAT stick pulled mid-compaction each
  panic-lock once: no `pyxis` process from before survives, the UI restarts,
  no exposure or removable mount unit is left, the other vault stick is
  blocked again, scratch is empty, sysd is not restarted, the session is
  locked.
- [x] **C2. Verified boot is not anchored.** The UKI is unsigned (the gate
  itself logs this), the cmdline can be edited, and `debug-shell.service` is not
  masked (`mkosi.postinst:38`).
  *Fix (decided, see "Decisions"):* sign the UKI with the pyxisOS key
  (`SecureBoot=yes`, key path from the environment, never in the repo); boot
  Microsoft-signed `shim` → UKI with no editable menu (`ShimBootloader=signed`;
  put the certificate's `.cer` on the ESP for MokManager's "enroll from
  disk"); mask `debug-shell.service` in both the image and the initrd; the
  debug shell lives only in the S1.4 test profile; UEFI only, no BIOS boot
  path (LAW-04.5); show a "this PC did not verify pyxisOS" notice when Secure
  Boot is off.
  *Done when:* the gate boots via firmware → shim → UKI (no `-kernel`) with
  Microsoft keys and the pyxisOS MOK enrolled in OVMF and Secure Boot
  enforced; a UKI signed with another key is refused; an appended
  `systemd.debug_shell` is ignored.
  *Progress:* boot chain done (`fix(C2): sign the UKI, boot it through
  shim`). `build-image.sh` needs `PYXIS_SB_KEY`/`PYXIS_SB_CERT` (or
  `--unsigned` for a dev image), stages the pinned Fedora shim 16.1-7 and
  MokManager (SHA-256 checked) and puts `ENROLL-pyxisOS-key.cer` on the ESP;
  `systemd.import_credentials=no`; debug shell and sysext/confext masked in
  the image and the initrd. Gate test 8 passes: ESP holds only the pinned
  shim, MokManager, the UKI and the `.cer`; firmware → shim → UKI reaches the
  UI with db = UEFI CA 2011 and with db = UEFI CA 2023 only; a UKI re-signed
  with another key is refused by shim; a `-kernel` boot with an appended
  `console=ttyS0 systemd.debug_shell` ignores it; the probe boot shows the
  debug shell masked and an SMBIOS credential not imported. The gate's own
  shell now comes from an appended initrd archive, only in its `-kernel`
  boots. Notice done (`fix(C2): not-verified notice`): sysd `boot_status`
  reads the firmware's `SecureBoot`/`SetupMode` variables; the kiosk build
  (`--dart-define=PYXIS_OS=true`) shows an amber "This PC did not verify
  pyxisOS" notice on the start, unlock and create-vault screens unless sysd
  says `enabled`, and fails closed if sysd cannot be asked. Gate: sysd says
  `disabled` and the notice is on screen in the SB-off probe boot; no notice
  on any Secure Boot boot; sysd agrees with the variable read by the probe.
- [x] **C4. Detect a replaced stick (anti-evil-maid).** With factory Secure
  Boot keys, any Microsoft-signed boot chain boots, so a stick swapped for a
  look-alike system could phish the vault passphrase. Seal a user-chosen
  phrase in the PC's TPM to the genuine pyxisOS boot (systemd signed PCR
  policy, so signed updates keep working) and show it before the unlock
  screen. Needs a home for the sealed blob that respects LAW-03.6. Also
  works on PCs with Secure Boot off.
  **Groundwork done 2026-12-12** (owner: PCR 11 signed + PCR 7, groundwork
  before F1). Separate PCR-policy key outside the repo
  (`/path/outside/repo/pyxisos-pcr-signing/`, `PYXIS_PCR_KEY` /
  `PYXIS_PCR_CERT`; `build-image.sh` refuses the SB key or a key in the
  repo); the UKI carries `.pcrsig` (signed PCR 11 per boot phase) and
  `.pcrpkey`. `tpm2-tss` in the image; `systemd-tpm2-setup{,-early}` and
  `systemd-tpm2-clear` masked (no TPM NV or persistent handles, never clear).
  A `systemd-creds@.service` drop-in adds `--tpm2-pcrs=7`, so varlink
  `Encrypt` with `tpm2_with_public_key` binds PCR 7 too (without it, PCR 7
  was not bound: the gate caught it). sysd `phrase_show {uuid, directory}`
  (`phrase.rs`) reads `<vault dir>/pyxisos-phrase/<16 hex>.cred` from the
  read-only mount (no symlinks, size and count caps) and unseals through
  varlink `io.systemd.Credentials.Decrypt` (no process spawned); states
  `shown`, `none_saved`, `not_unsealed`, `no_tpm`; the phrase is zeroized
  and never logged. LAW-00.5 and LAW-04.6 added. Gate group `phrase`
  (swtpm): static `.pcrsig`/`.pcrpkey` checks (separate key); the probe
  replays systemd-stub's PCR 11 measurements (cross-checked with
  `systemd-measure`) because it boots the bare kernel, seals through
  varlink, hot-plugs a stick with the sealed file, and sysd shows the
  phrase; no-file and bad-name cases; `pyxis` cannot unseal; changing PCR 7
  hides it; changing PCR 11 stops unsealing. Full gate 119 passed, 0 failed.
  **Saving done 2026-12-12:** sysd `phrase_save {uuid, phrase}` works only
  while the session is unlocked and the volume has a live LAW-03.4 exposure.
  It seals through varlink `Encrypt` (`tpm2_with_public_key`, plus PCR 7 from
  the drop-in) holding no lock, so a panic lock never waits on the TPM. It
  then re-checks the session and exposure and writes
  `pyxisos-phrase/<random 16 hex>.cred` into the exposure (temporary name,
  flushed, renamed), then removes the files that unseal on this PC. "This
  PC's file" is simply the one that unseals here, so no PC identifier is
  written to the stick. Files of other PCs are kept (at most 32). The phrase
  and every varlink buffer that holds it are zeroizing with a fixed capacity;
  the Decrypt reply is parsed by borrowing, so no plain `String` copy is
  made. Gate (`phrase`):
  - refused while locked, refused if padded, refused without an exposure;
  - the first save replaces the old file and keeps a foreign one;
  - a second save leaves exactly one new file;
  - after locking, sysd shows the new phrase from the read-only mount;
  - after PCR 7 changes it is not shown.
  *Still open:* the UI screens (show the phrase before unlock, LAW-04.6, and
  "save my phrase" while unlocked) are built with F9 (2026-12-12) but not yet
  checked on the image; see F9.
  **UI checked 2026-12-13 (F9 gate group `ui`):** opening the vault on the
  image asks sysd for the phrase, which unseals (`shown`), before the
  password is typed. The "save my phrase" dialog is reached through Settings
  and is not driven by the gate; sysd's saving path is (group `phrase`).
  Commit gate 230 passed, 0 failed. C4 stays open until the save dialog is gate-checked too.
  **Save dialog checked 2026-12-13, C4 done.** With a vault on a stick open,
  Ctrl+K lists "Phrase for this PC" (the vault view now takes the keyboard
  focus when it opens, so the shortcut works without a mouse) and Enter in
  the phrase field saves. *Gate (`ui`):* Ctrl+K, "phrase", Enter, the phrase,
  Enter: sysd's audit shows exactly one `phrase_save:ok` while the folder is
  exposed, and `phrase_show` for that folder unseals exactly the typed text.
  Commit + Secure Boot gate 265 passed, 0 failed.
- [x] **C3. LiveUSB boot de-authorizes its own root device.**
  `rules.conf:6` blocks class 08 and `PresentDevicePolicy=apply-policy`
  (`usbguard-daemon.conf:12`) applies it to the boot stick; `toram` (LAW-04.4) is
  not implemented.
  *Fix:* implement `toram` in the initrd (copy the root and verity data to RAM,
  check `roothash` against the RAM copy, release the stick). Then authorize
  storage per device only through sysd calling usbguard's IPC on an explicit
  user request.
  *Done when:* the gate boots from an emulated USB stick (`-device qemu-xhci
  -device usb-storage`), the stick can be detached after boot, and the system
  keeps running.
  **Done 2026-12-12.** *toram* (`systemd/initrd/`): in the initrd,
  `pyxis-toram.service` (wanted by and ordered before
  `systemd-veritysetup@root`; `IgnoreOnIsolate=` so switch-root does not
  stop the open volume with it) waits for
  the root and verity partitions (UUIDs = halves of `roothash=`), copies
  them into the `tmpfs` that `run-pyxis\x2dtoram.mount` puts at
  `/run/pyxis-toram` (0700, `nosuid,nodev,noexec`, capped at the copy; the
  service itself has the LAW-06 floor and writes only there) and attaches read-only loop devices; `60-pyxis-toram.rules`
  names them `/dev/pyxis/root{,-verity}` (matched on the loop's
  `lo_file_name`: `loop/backing_file` reads `/root.img` after switch-root)
  and `systemd.verity_root_data=`/`_hash=` on the signed cmdline point
  dm-verity there. Below 3 GiB MemTotal (a 4 GB PC shows 3.3-3.9 GiB) it
  prints "pyxisOS cannot start on this PC: it needs 4 GB of memory" and
  halts; a failed copy halts too (`FailureAction=halt-force`). LAW-04.4
  updated. *Slimming:* Wi-Fi/firmware (above), EROFS zstd level 9 with
  64 KiB clusters, shim and systemd-boot left out of the root: root
  partition 1.95 GiB -> 0.81 GiB, verity 16 MB -> 6 MB. The 17 MB
  `vmlinuz` stays (mkosi builds the UKI from it after the root is made;
  repart `ExcludeFiles=` has no globs). Graphics drivers stay in the initrd:
  not needed to fit. *usbguard:* storage stays blocked, boot stick
  included; sysd's `usb_storage_list`/`usb_storage_allow` (`usb.rs`) allow
  one storage-only device through `org.usbguard1` `applyDevicePolicy`;
  panic lock blocks them again (LAW-03.7, LAW-05.3 step 3). Gate test 9
  (`toram`): the probe boot boots from a USB stick at 4 GiB, dm-verity's
  only slaves are the two RAM loops, the stick is unused, then QMP
  `device_del` pulls it, every root file is read back with no error and the
  kiosk keeps running. Test 10 (`lowmem`): 2 GiB shows the notice and
  halts. Gate guests now default to 4096 MiB.

---

## Phase 3: High

- [x] **H7. Make the gates real** (do this early, so later fixes are checked).
  - Semgrep scans untracked files: pass explicit file lists, or run it in CI on
    the committed tree (AGENTS/pre-commit currently scan only tracked files).
  - CI runs `semgrep/pyxis-os.yaml` (today `ci.yml:191` runs only
    `.semgrep/crypto.yml`).
  - CI builds the image and runs `scripts/verify-qemu.py` (needs KVM or TCG).
  - The pre-commit hook scans the staged tree, not the working tree (L7).
  *Done when:* a deliberately bad unit or `Command::new("sh")` fails CI.
  **Partly done 2026-12-13** (delegate, Antigravity Gemini 4 Neon, reviewed
  here): `scripts/semgrep-pyxis-os.sh` scans an explicit file list (sysd
  sources, units, drop-ins, `.socket` units, mkosi config and
  `mkosi.extra` units) and fails if it finds none. CI's semgrep job runs it,
  the rule fixtures (`semgrep/tests/run.sh`) and
  `scripts/check-gates-selftest.sh`, which proves in a scratch repo that a
  staged or untracked `ExecStart=/bin/sh -c` unit and a
  `Command::new("sh")` file fail (19 checks).
  **Done 2026-12-27:** `.github/workflows/pyxisos-gate.yml` builds the image,
  signed with throwaway keys made for that run, and runs `--tests
  commit,secureboot` on it with KVM. It runs on pull requests that change
  pyxisOS files, and every week. Its first full run (PR #38) passed all 278
  checks in 22 minutes. The owner's keys are not in CI, so release images are
  still built and gated by the owner.
- [~] **H1. Hostile filesystems reach the kernel.** The fstype comes from blkid
  (`devices.rs:79-80, 276`) and mounts are allowed while locked
  (`server.rs:109-114`).
  *Fix:* fstype allowlist (vfat/exfat; ext4 only with `norecovery`);
  `install <fs> /bin/false` in `modprobe.d` for every other filesystem; gate
  list and mount on unlock; longer term, a sandboxed FUSE driver so the kernel
  never parses the media.
  **Allowlist done 2026-12-12:** sysd mounts only vfat, exfat and ext4 (with
  `norecovery`); iso9660 and udf are gone (ext2/ext3 are refused by name
  although the built-in ext4 driver could read them). The image keeps only
  `kernel/fs/{erofs,fat,exfat,nls,pstore,quota}` (a keep-list in
  `mkosi.postinst`, `msdos.ko` removed too), which is stronger than
  `install … /bin/false`: the other drivers are not in the image at all.
  btrfs, ext4, fuse, virtiofs and autofs are built into the Arch kernel and
  cannot be removed (virtiofs needs a hypervisor's virtio-fs device, never a
  stick); sysd never mounts btrfs, and systemd's `64-btrfs.rules` is deleted
  from the image and the initrd, because its `btrfs ready` call made the
  kernel parse any stick claiming to be btrfs without a mount. Gate group
  `fs`: module dirs, no loadable module for 35 other filesystems and no unexpected built-in
  one, no btrfs rules;
  a hot-plugged stick whose ext4 partition mounts `ro,nosuid,nodev,noexec`
  and is read, and whose ext2 partition is refused.
  *Not done, by design:* "list and mount on unlock". A vault is opened from
  its stick, so the stick must be mounted (read-only) before unlock, and
  LAW-00.5/LAW-04.6 read the phrase file before unlock from that read-only
  mount. The session flag is also self-asserted by the UI until H2. The
  remaining kernel exposure is the vfat/exfat/ext4 parsers on a stick the
  user asked for; the FUSE idea above is what would close it.
  **FUSE design decided 2026-12-13 (owner, after a delegate study):**
  - keep all three formats: exFAT and FAT32 read-write (vault folder
    only), ext4 read-only;
  - each mounted stick is parsed by its own FUSE driver, started by PID1
    as a transient unit with no capabilities, no network, seccomp, and only
    that one block device. Drivers: `fuse2fs -o ro,norecovery` (ext4), the
    C `exfat-fuse` driver (exFAT, accepted only if it passes the LAW-07.4
    power-cut gate; to be replaced by Rust later), and a small Rust FAT32
    driver of our own (`fuser` + `fatfs`);
  - a tiny helper (about 150 lines of Rust, started by PID1, never reads
    the stick) opens `/dev/fuse`, makes the mount and hands the fd to the
    driver. `fusermount3` (setuid root) is not shipped. A new LAW-06.3 will
    define the drivers' sandbox;
  - stages: (1) plumbing + ext4 via fuse2fs, (2) exFAT, then remove
    `exfat.ko`, (3) Rust FAT32, then remove `fat`/`nls`. About 4–6 weeks;
  - partition-table parsing in the kernel and udev's blkid probe remain,
    as separate later questions.
  Scheduled later (owner): not started yet.
- [x] **H2. No peer authentication on `sysd.sock`.** `server.rs:144` ignores
  peer credentials and `SessionUnlock` is self-asserted (`server.rs:57-60`).
  *Fix:* `SO_PEERCRED` uid check plus `SO_PEERPIDFD` and a cgroup check for
  `pyxis-ui.service`; socket activation (`pyxis-sysd.socket`, root:pyxis 0660);
  remove `SessionUnlock` or bind it to real proof.
  Note: since M1 (2026-12-12) the UI is in `pyxis-ui.service`'s cgroup, so
  the cgroup check can be added.
  **Peer check done 2026-12-12** (`peer.rs`). Every connection is judged from
  the kernel's view of the peer, before any request is read:
  - root is accepted (it can already do all sysd does);
  - `pyxis` is accepted only if its process is in
    `/system.slice/pyxis-ui.service`. The cgroup is read for the pid the
    peer's `SO_PEERPIDFD` names, and that pidfd is checked again afterwards,
    so a reused pid cannot pass;
  - everyone else gets `forbidden` and the connection is closed.

  **Gate (probe):** root's `boot_status` is answered; a `pyxis` process forked
  from the debug shell's cgroup gets `error:forbidden`; the UI's own calls
  (the panic, hotkey and vault tests) still work.
  *Not done here:*
  - **Socket activation** moves to M6. Taking the listening socket from
    `LISTEN_FDS` needs `unsafe` (`FromRawFd`), which sysd forbids, or a new
    dependency; that is an owner decision. sysd keeps binding the socket
    itself, `root:pyxis 0660`, checked after `bind`.
  - **`session_unlock` stays self-asserted by the UI.** Only the UI can send
    it now. Real proof would mean sysd checking the vault key itself, and a
    compromised UI already holds the open vault anyway.
- [x] **H3. Radios are on at boot, and the UI can unblock them.**
  *Wi-Fi is gone (2026-12-12):* no 802.11 stack, no Wi-Fi firmware, no iwd
  in the image (gate checks under `nft`). What is left is Bluetooth and any
  other rfkill radio. Nothing does
  `rfkill block all` at boot; `/dev/rfkill` is `uaccess`-tagged
  (`70-uaccess.rules:97`).
  *Fix:* `rfkill.default_state=0`; udev rule `KERNEL=="rfkill", TAG-="uaccess"`;
  UI `DevicePolicy=closed`.
  **Done 2026-12-12:**
  - `rfkill.default_state=0` on the command line;
  - `71-pyxisos-rfkill.rules` removes the `uaccess`/`seat` tags, so logind
    gives the session user no ACL;
  - `systemd-rfkill.service`/`.socket` masked, so no saved state is restored;
  - the UI's `DevicePolicy=closed` was done in B7.

  **Gate (probe):** after root opens `/dev/rfkill`, which loads rfkill:
  - `default_state=0`;
  - udev tags without `uaccess`;
  - user `pyxis` gets EACCES opening it for writing;
  - both systemd-rfkill units are masked.
- [x] **H4. No DMA protection.** Add `intel_iommu=on amd_iommu=force_isolation
  iommu=force iommu.strict=1 efi=disable_early_pci_dma` (`mkosi.conf:27`);
  blacklist `thunderbolt` or add a bolt policy.
  **Done 2026-12-12:** those arguments plus `iommu.passthrough=0`.
  **Gate (probe):** the probe VM now has an emulated Intel IOMMU. The checks:
  - it is in use (`/sys/class/iommu`);
  - every IOMMU group is type `DMA` (strict, not `DMA-FQ` or `identity`);
  - the kernel logs "TLB invalidation policy: strict mode".

  *Thunderbolt: kept, and the "policy" is that nothing authorizes.*
  - The `thunderbolt` driver stays: on USB4 ports with a software connection
    manager it also carries USB 3 tunnels, which the boot stick may use (it
    is in `KernelInitrdModules=`).
  - The image has no `bolt` and nothing writes `authorized`, so the kernel
    sets up no PCIe tunnel for a new device.
  - Blacklisting the driver would not stop firmware connection managers
    (Intel TB3 with BIOS security level "none"), which tunnel PCIe without
    the OS. Against those, the strict IOMMU is the protection: the kernel
    marks tunnelled devices untrusted and gives them their own DMA domain.
- [x] **H5. dm-verity does not fail closed at runtime.** Add
  `systemd.verity_root_options=panic-on-corruption`; add a gate test that
  corrupts a data block read **after** boot (today only the superblock is
  flipped, `verify-qemu.py:92`).
  **Done 2026-12-12.** **Gate `verity`:** runs last in the probe boot, after
  the boot stick is pulled:
  - the verity table has `panic_on_corruption`;
  - a clean `O_DIRECT` read of `/dev/mapper/root` succeeds;
  - one 4 KiB block of the RAM copy (`/run/pyxis-toram/root.img`) is
    inverted and caches are dropped;
  - the next read gives "data block N is corrupted" and then "Kernel panic -
    not syncing: dm-verity device corrupted". There is no EIO return, and
    nothing answers on the console after.
- [x] **H6. The UI sandbox has writable+exec paths and the image ships a full
  userland.** `/dev/shm` and `/run/pyxis-ui` are writable and executable;
  `bash`, `util-linux`, Python (via `systemd-ukify`) and the `mpv` CLI are in the
  image.
  *Fix:* `NoExecPaths=/` + `ExecPaths=/usr/bin/cage /opt/pyxis /usr/lib`;
  `DevicePolicy=closed` with `DeviceAllow=char-drm rw, char-input r,
  /dev/tty1 rw`; drop `bash`/`systemd-ukify`/`erofs-utils` from the runtime image
  (S1.4); later, Landlock self-restriction in the app.
  **Done 2026-12-12: sandbox half, then image slimming with S1.4.** Landlock
  in the app stays a later layer (Architecture direction 5).
  - `ExecPaths=/usr/bin/cage /opt/pyxis /usr/lib` with
    `NoExecPaths=/ /dev /dev/shm /run /tmp /var/tmp /run/pyxis-ui`. Every
    writable mount has to be named: `/` did not reach `/dev/shm` or the
    RuntimeDirectory, and `/dev` did not reach `/dev/shm`. The gate found
    both.
  - `ExecStart=` runs cage directly (no `env` wrapper, possible since M1).
  - `DevicePolicy=closed` was done in B7 and covers every UI process since M1.

  **Gate (probe), as `pyxis` inside the UI's mount namespace:**
  - cage runs (control);
  - `/usr/bin/true`, `bash` and `python3` are refused;
  - a binary written to `/dev/shm`, `/run/pyxis-ui`, scratch, `/tmp` or
    `/var/tmp` is refused.

  The gate's own UI-namespace helper (`UI_ENTER_PY`) now opens each program
  in the host namespace and runs it from that fd. The noexec check then
  applies to the host mount; the UI has no such fds.
  **Image slimming (with S1.4):** `bash`, Python, Lua and LuaJIT,
  `systemd-ukify` and `erofs-utils` are gone; the `mpv` CLI already was.
  `util-linux` stays: systemd runs `/usr/bin/mount` and `umount` for every
  mount unit. The exec probes now expect `true` and `cat` to be refused, as
  shipped programs outside `ExecPaths=`. Commit gate 196 passed, 0 failed.
- [x] **F1. Vault directory write exposure (LAW-03.4)** (needs C1, C3, H1): new
  IPC request, root-only staging mount, bind-mount of exactly one directory
  `rw,nosuid,nodev,noexec` at `/run/pyxis/vaults/<uuid>`. Today `devices.rs:277`
  is always `MS_RDONLY`. Do it as PID1 transient units like C1, and bring
  F4's device-removal panic trigger with it (watch the exposure's mount unit
  going inactive without sysd having stopped it).
  Also: import a vault from another removable medium (ciphertext copy into
  the exposed vault directory), decided 2026-12-12 with the shared stick.
  **Decided 2026-12-12 (owner):** F1 ships for FAT32 and exFAT first; ext4
  stays read-only until a follow-up (F1b). ext4 keeps each file's owner from
  the PC that wrote it and the vault app writes 0600/0700, so neither the UI
  nor sysd could open a vault from another PC, and LAW-06.2 does not let
  sysd override permissions or change owners. F1b: ID-mapped mounts
  (`X-mount.idmap=`) so the kernel shows the vault's owner as `pyxis` to the
  UI and as root to sysd, with no new capabilities; ext4 joins the `rw`
  allowlist only with its LAW-07.4 crash tests.
  **Done 2026-12-12 (FAT32, exFAT; import moved to F7).** IPC
  `vault_expose {device, directory, create}` and `vault_release {uuid}`
  (`exposure.rs`), refused while the session is locked (checked again under
  the session lock after mounting). PID1 transient units: the volume
  `rw,nosuid,nodev,noexec` at `/run/pyxis/staging/<uuid>` (root:root 0700),
  a `bind,ro,nosuid,nodev,noexec` of it at `/run/pyxis/mounts/<uuid>`
  (replacing the read-only mount), and a `bind,rw,nosuid,nodev,noexec` of
  only the vault directory at `/run/pyxis/vaults/<uuid>`; FAT/exFAT
  `uid=0,gid=pyxis,fmask=0117,dmask=0007` (FAT also `flush`). `create`
  makes the new, empty directory itself; otherwise it must be a real
  directory holding regular `vault.pxh` (magic `PYXH`) and `vault.pxc`.
  Session lock and panic lock end every exposure. Semgrep rule
  `pyxisos-sysd-exposure-mount-options` pins the three option sets. Two bugs
  found by the gate and fixed: mount points were prepared (chowned) before
  the read-only mount was stopped, so exposing a mounted stick failed; and
  stopping a unit systemd did not have ("not loaded") counted as a failure.
  **Gate (`vault`):** refused while locked (nothing mounted); FAT32 and exFAT
  exposures with the right options in the host and the UI namespace; nine
  bad names refused before anything is mounted; a second directory, a
  missing one, an empty one, one with a wrong magic, and `create` on an
  existing one are refused and leave nothing mounted; ext4 refused (F1b);
  release and session lock unmount everything (no panic lock).
  *Found by the crash tests (Vault design, not an OS bug):* a power cut
  while one of the two 1 MiB superblock copies is being written leaves it
  torn; pyxis-core then opens the other copy (the previous generation) as
  `Degraded`, read-only, because it cannot tell a crash from someone hiding
  a newer copy, until the vault is recovered into a new container (F8).
  Seen on exFAT in 2 of 4 gate power cuts; not specific to exFAT.
- [x] **F2. UI `ReadWritePaths=/run/pyxis/vaults`** (`pyxis-ui.service:67`),
  needs F1. **Done 2026-12-12:** `ReadWritePaths=/run/pyxis/scratch
  /run/pyxis/vaults`; sysd's `RuntimeDirectory=pyxis pyxis/vaults` creates
  the directory before the UI starts. Semgrep rule
  `pyxisos-systemd-ui-writable-paths`. **Gate:** as `pyxis` in the UI's
  mount namespace, writes succeed in the vault directory and scratch and
  fail everywhere else tried (the read-only rest of the volume with
  `EROFS`, staging, `/run/pyxis`, `/run/pyxis/vaults`, `/run`, `/var/lib`,
  `/etc`); the one file written lands in the vault directory on the stick.
- [x] **F6. LAW-07.4 combined gate checks:** Vault Law 13 crash tests on a real
  vault exposure for every allowlisted filesystem (power cut and device removal
  mid-write); panic-lock postconditions checked from the host namespace; UI-uid
  negative tests (no `AF_INET`, no writes outside scratch and vaults, no
  `/dev/rfkill`).
  **Done 2026-12-12 except the `AF_INET` and `/dev/rfkill` UI tests** (they
  need a probe inside the UI unit's own sandbox; `nsenter` does not carry
  its seccomp and address-family filters). Gate test `vault` (in `probe`,
  `commit`, `all`): two writable hot-plugged sticks, whole-disk FAT32 and
  exFAT, writes throttled in QEMU to 2 MiB/s so a pull or power cut happens
  while QEMU's write counter shows the vault command writing. The host-built
  `pyxis` CLI and the helpers ride in the harness initrd; a workload as
  `pyxis` in the UI namespace adds, removes and compacts, announcing each
  step on the serial console (drained) *before* it starts. FAT32 pulled
  mid-add, exFAT pulled mid-compaction, then a power cut (QMP
  `system_reset`) with both mid-add; the probe goes on in the second boot
  (test 9 runs there). After each: the vault is exposed again, `pyxis check`
  passes or shows exactly one torn superblock copy (then `pyxis recover`
  must give a clean vault with the same files, which replaces it), every
  committed file is present and byte-identical, every finished removal
  stuck, nothing appears that was never added. Panic-lock postconditions
  from the host namespace: see F4. Commit gate 136 passed, 0 failed.
  **`AF_INET` and `/dev/rfkill` UI tests done 2026-12-12** (possible since M1
  keeps the UI in its unit). A runtime drop-in adds
  `ExecStartPost=-/run/pxv-gate/python3 /run/pxv-sbx.py` to `pyxis-ui.service`
  for one restart. Every `Exec*=` line runs under the unit's full sandbox:
  seccomp, address families, device cgroup, namespaces. The drop-in also adds
  `ExecPaths=/run/pxv-gate` so the gate's python3 may run (H6, S1.4), and
  changes nothing else; it is removed and the UI restarted.

  Inside the sandbox, as `pyxis` in `/system.slice/pyxis-ui.service`:
  - `AF_INET` and `AF_INET6` give `EAFNOSUPPORT`;
  - opening `/dev/rfkill` for reading gives `EPERM` from the device cgroup.

  The same script as `pyxis` outside the unit opens all three (control).
- [x] **F7. Import a vault from another removable medium** (from F1, decided
  2026-12-12 with the shared stick): ciphertext copy into the exposed vault
  directory. Not from the PC's internal disks (owner, 2026-12-12).
  **Done 2026-12-13** (delegate, Antigravity Gemini 4 Neon, reviewed here).
  Under each vault on a stick the start screen offers "Copy this vault to
  another stick" (`pyxis_os_import_screen.dart`, `pyxis_os_import.dart`):
  - the user picks a writable FAT/exFAT volume on another stick and a new
    folder name;
  - the C4 phrase of the source is shown, then the source password is
    checked on the read-only copy (nothing written);
  - only then `session_unlock` and `vault_expose {create: true}` on the
    target, and the app copies `vault.pxh` and `vault.pxc` byte for byte
    (ciphertext only; `RandomAccessFile` is allowed in this one file by a
    scoped carve-out in `security_and_invariants_test.dart`) and opens the
    copy.
  Also, a folder sysd made with `create: true` that is still empty when the
  exposure ends is removed again (plain `rmdir` while staging is mounted,
  never recursive; panic lock leaves it), so cancelling leaves nothing
  behind and the same name works again.
  *Gate (group `ui`, keyboard-driven):* a second stick is hot-plugged; both
  sticks mount read-only; the phrase is shown before unlock; the audit order
  is `session_unlock` then `vault_expose` with the lock held; the target
  folder holds only `vault.pxh`, `vault.pxc` and `.pyxis.lock`, byte for byte
  equal to the source; panic ends the exposure. Empty-folder cleanup: expose
  and release twice with the same new name, and the folder is gone after a
  remount. One commit-gate run listed the combined boot stick's vault
  partition as the target; QEMU attaches the boot stick read-only, so
  `vault_expose` failed with `io`, sysd set the block device read-only again
  (M8) and the UI locked the session. That is the right outcome for a
  write-protected stick; the flow now allows only its two sticks.
  Commit + Secure Boot gate 259 passed, 0 failed.
  **Review follow-ups 2026-12-13** (delegate fixes): the import checks that
  sysd exposed the volume it asked for (`uuid` and `mount_point` in the
  reply) before writing anything, and releases whatever sysd did expose if
  not; its clean-up deletes copied files only after its own copy finished,
  never files that were already in the target folder.
- [x] **F8. Recover a degraded vault on pyxisOS.** After a crash mid-commit
  (see F1) the vault opens read-only until recovered into a new container;
  the UI has no recover flow yet. The gate does it the way the app could:
  `recover` into scratch (ciphertext only), then copy `vault.pxh`/`vault.pxc`
  back through the exposure. Owner to decide the UI flow.
  **Options for the owner (2026-12-13, delegate study):**
  - A. recover into a new folder on the same stick: the degraded original
    stays as a read-only safety net, no new sysd op; needs free space for a
    second copy, and the C4 phrase is saved again for the new folder;
  - B. the same onto a second stick, with F7's target picker;
  - C. repair in place through `/run/pyxis/scratch`: overwrites the
    original, capped by the 2 GiB scratch tmpfs, and strains LAW-02.3
    (scratch is for archive spill files only).
  Recommended: A now, B later through the same engine. A and B both need
  `salvage` to stage inside an existing empty folder (today it writes a
  sibling temp dir and renames it, which fails on `/run/pyxis/vaults/<uuid>`)
  and to read a read-only source without `.pyxis.lock`; that groundwork is
  in progress. Also: the unlock screen's "Check or recover damaged vault…"
  button needs an open session and cannot work on pyxisOS; hide it there.
  **Decided 2026-12-13 (owner):** A now, B later through the same engine.
  **Option A done 2026-12-13** (core and UI by a delegate, reviewed here).
  - `salvage_into_empty_dir` (pyxis-core) recovers every fully
    authenticated entry from a read-only source (no `.pyxis.lock` there)
    into an existing empty folder, and the new container must pass `check`.
  - On pyxisOS a degraded vault's banner offers "Recover this vault…" and
    takes the keyboard focus. The screen prefills a free name
    (`<folder> recovered`), Tab reaches the password, Enter recovers. The
    app releases the old exposure, asks sysd to expose the new empty
    folder (`create: true`, no new sysd op), recovers into it, and shows
    what was recovered, partly recovered and lost; Enter opens the new
    vault for writing. The original folder is never written. The unlock
    screen's damaged-vault button is hidden on pyxisOS.
  *Gate (`ui`):* the host builds a vault with two files on a FAT stick and
  tears the superblock copy holding the older generation, so pyxisOS opens
  it degraded with both files. By keys alone: open, Enter on the banner
  button, Tab, password, Enter. sysd sees `vault_release` then
  `vault_expose` and no lock or panic in between; the exposed folder holds
  only `vault.pxh`, `vault.pxc` and `.pyxis.lock`. After unplugging, the
  host's `pyxis check` passes on the new vault with both files listed, and
  the original's ciphertext is byte-for-byte unchanged. Enter on the
  summary opens the new vault; Ctrl+Alt+Escape ends its exposure.
  Commit gate 251 passed, 0 failed.
  **Option B done 2026-12-13** (delegate, reviewed here). The recover
  screen's "Recover onto" list offers the damaged vault's own stick first
  (option A) and every other mounted FAT32/exFAT stick (F7's filter; the
  boot medium is never listed). A read-only source (ext4) defaults to
  another stick. Only sticks with a live mount in `/proc/self/mountinfo`
  count. For another stick the app releases the damaged folder, has sysd
  mount that stick read-only again (BLKROSET back on), then exposes the new
  folder on the target and recovers from the read-only path.
  **Review follow-ups 2026-12-13** (independent delegate review of A and
  B; fixes by a delegate and here):
  - the password is checked against the read-only copy before anything
    reaches sysd: a wrong one changes nothing and leaves the vault open;
  - clean-up deletes copied files only after this run's copy finished;
    every failure after the first sysd call ends with `session_lock`;
  - the password field is cleared as soon as it is read;
  - `vault_expose` must name the volume (`uuid`): sysd refuses a device
    that now holds another volume (a swapped stick) before anything is
    made writable or created;
  - salvage refuses a `.pyxis.lock` that is a symlink or not a regular
    file, and opens the source only if `vault.pxh`/`vault.pxc` are regular
    files (no FIFO or symlink on a hostile read-only stick);
  - the vault view gives the keyboard back to itself when the recover
    button goes away, only while it is the top screen.
  *Gate (`ui`, `phrase`):* option B by keys alone (Shift+Tab, Enter, Down,
  Enter picks the other stick). sysd sees the release, `device_mount`,
  then `vault_expose`. The new folder holds only the vault files, and on
  the host the new vault (with a fresh header) passes `pyxis check` and
  every file exports byte for byte. The damaged stick holds only its
  original folder, unchanged. In both A and B, the step after the summary
  saves a phrase through Ctrl+K, which proves the summary really closed.
  A `vault_expose` naming another volume is refused (`conflict`) and
  creates nothing.
- [x] **F9. The pyxisOS UI has no stick-and-vault flow** (found 2026-12-12
  while starting C4's UI). The app opens vaults through a file picker
  (`rfd`, `providers.rs:113`), which needs desktop services that pyxisOS does
  not ship. It never calls sysd's `usb_storage_*`, `device_mount`,
  `session_unlock`, `vault_expose` or `phrase_show`. Unlocking also takes
  `.pyxis.lock` in the vault folder (`store.rs` `open_exclusive`), which
  fails on the read-only mount. So on the image the UI can neither open a
  vault on a stick nor write one. Needed:
  - a pyxisOS start screen that lists sticks and allows one;
  - mounting it read-only and listing its vault folders;
  - the C4 phrase before the password field;
  - then unlock, expose and open for writing.

  **Decided 2026-12-12 (owner):** the password is checked against the
  read-only copy first, with nothing written; only then does the UI ask sysd to
  unlock the session and expose the folder. It opens the writable copy with
  the key it already derived, after checking the header is byte-for-byte the
  one it verified. The panic hotkey is also missing on pyxisOS: add it with
  this flow.

  **Built 2026-12-12; the hotkey is gate-checked, the screens are not yet.**
  - Two-step unlock (`pyxis-service/src/readonly_unlock.rs`):
    `verify_password_readonly` reads the header from the read-only copy and
    derives the key; nothing is written and no lock file is taken.
    `unlock_verified` then opens the writable copy with that key. It refuses
    if the header is not byte-for-byte the verified one. The key is dropped on
    lock, on leaving the folder and on any failure. Unit test
    `readonly_check_then_writable_open`.
  - App (`pyxis_os_sticks.dart`, `pyxis_os_screens.dart`):
    - the start screen lists sticks, allows one, mounts it read-only and lists
      its vault folders, with "New vault on this stick" for FAT/exFAT;
    - the unlock screen shows the C4 phrase, or a warning for each state where
      it cannot be shown, above the password field;
    - a wrong password never reaches sysd. A right one runs `session_unlock`
      then `vault_expose`, then the writable open. If any step fails, the
      session is locked again;
    - Settings shows "Phrase for this PC" (save the phrase) while a vault on a
      stick is open.
  - Panic hotkey: **Ctrl+Alt+Escape**, a global keyboard handler in the app.
    The UI locks its vault, then asks sysd for the panic lock. LAW-05.3 says
    "the hotkey" without naming it; the owner may want the key in the law.
    **Gate `hotkey`:** keys pressed on QEMU's emulated keyboard while the UI
    runs. Escape alone changes nothing. Ctrl+Alt+Escape gives a new
    InvocationID to both `run-pyxis-scratch.mount` (only the panic lock
    restarts it) and `pyxis-ui.service`.
  *Still open:* the stick, phrase and unlock screens are covered by
  `flutter test` only, not on the image. A gate check needs driving the UI by
  mouse or keyboard through QMP. That is the **Done when** for ticking F9.
  **Done 2026-12-13: the screens are gate-checked on the image.**
  - Keyboard use: after each start-screen action the next step is focused
    (the first vault that can be opened, else the first stick that can be
    allowed), and after a wrong password the password field gets its focus
    back. Both were missing: Enter on a single-line field drops its focus,
    so a keyboard-only user could not retry. `flutter test` checks the retry
    with Enter (it fails without the fix).
  - sysd answered `io` instead of `conflict` when asked to mount a volume
    that was already mounted (it tried to chown the mounted read-only
    root first), and the UI drops anything but `conflict`, so "Look for
    sticks again" hid mounted sticks. `prepare_target` now refuses a mount
    point that is already mounted with `conflict` before touching it.
  - After allowing a stick, the UI stopped waiting as soon as any volume was
    listed, so with another stick still mounted the new stick's volume never
    showed. It now waits for a volume it did not show before, and focuses
    that stick's first vault.
  - sysd writes one audit line per request, op name and outcome only (the
    phrase state for `phrase_show`), never a UUID, folder, device or phrase;
    `devices_list` and `boot_status` are not logged (polled). The journal is
    volatile.
  - *Gate group `ui` (inside the `phrase` test, while the saved phrase
    unseals):* the phrase stick holds a real vault (host `pyxis-cli`). sysd
    ejects it, the UI restarts on the start screen, and QEMU's keyboard
    does the rest. Each step is judged by sysd's audit lines, the mounts and
    the vault's `flock`, never by pixels:
    - Enter allows the stick and mounts it read-only;
    - Enter on the vault makes `phrase_show` answer `shown` before any
      `session_unlock`;
    - a wrong password reaches sysd not at all (no `session_unlock`, no
      exposure, no lock file);
    - the right one gives `session_unlock`, then `vault_expose`, and the UI
      holds the writable copy's `.pyxis.lock`;
    - Ctrl+Alt+Escape then ends the exposure;
    - no `device_mount` in the flow fails with `io`.
    Commit gate 230 passed, 0 failed.
  *Follow-up (UX, not security):* a panic lock blocks the toram boot stick
  too, and the start screen then offers it ("Use QEMU USB HARDDISK") first,
  ahead of the vault stick. Allowing it is harmless (sysd never mounts OS
  partitions) but a dead end for the user. The first gate run hit exactly
  this; the gate now allows every other stick again before the flow. Proper fix:
  sysd remembers the boot medium's USB identity at start and marks it in
  `usb_storage_list`, so the UI never offers it.
  **Done 2026-12-13.** usbguard blocks the boot stick before sysd starts, so
  sysd cannot inspect its partitions itself (the first gate run showed
  `boot_medium=false`). `pyxis-toram` now records it in the initrd, while
  the stick is still readable: if every partition on it is a pyxisOS image
  partition, it writes `"<usb port> <vvvv:pppp> <hex serial>"` to
  `/run/pyxis-toram/boot-medium` (root-only tmpfs, kept across switch-root;
  best effort, it never stops the boot). sysd parses it strictly and accepts
  it only if the live USB device on that port has the same id and serial
  (so another stick of the same model on that port is not hidden); it then
  marks that stick `boot_medium` and the start screen hides it. A stick that
  also holds a vault partition is not recorded and stays offered.
  Second review (2026-12-13): `pyxis-toram` strips trailing carriage
  returns from the serial as sysd does, and both accept the longest USB
  serial (378 bytes of UTF-8).
  *Gate (`ui`):* booted from a pyxisOS-only stick, `pxvboot` reports
  `boot_medium: true` and the flow runs with it still blocked; booted from
  a combined stick (pyxisOS plus a vault partition, the `panic` group's
  probe), it reports `false` and its vault stays offered (LAW-03.6). The
  first commit gate caught the second case: the check had assumed a
  pyxisOS-only stick. It also caught the import flow sending keys before
  the restarted UI was on screen; the flow now waits for it, as the F9 flow
  already did.

---

## Phase 4: Medium

- [x] **M1. `PAMName=login` starts an unsandboxed `user@1000` manager**
  (`pyxis-ui.service:24`), whose children can reach `sysd.sock` and the Wayland
  socket. *Fix:* `user-light` session class (systemd ≥ 256) or seatd; mask
  `user@.service`. Also decide audio (PipeWire is unreachable today).
  **Confirmed on the image (2026-12-11), and worse than first thought:**
  pam_systemd moves cage and the app *out of* `pyxis-ui.service` into
  `user.slice/user-1000.slice/session-N.scope`. The processes keep the unit's
  namespaces and seccomp filter (inherited at exec), but every cgroup-level
  control misses them: `KillUnit`, resource limits, `journalctl -u`, and the
  cgroup check H2 plans. Panic lock works around it with logind `KillUser`
  (C1/F4). The real fix is to keep the UI in its own cgroup: seatd (no PAM
  session), or a session that logind attaches to the existing unit.
  **Done 2026-12-12 with seatd.**
  - `pyxis-ui.service` has no `PAMName=`. It `Requires=seatd.service` (the
    Arch unit, already sandboxed: no network, `DevicePolicy=strict`, four
    capabilities) and sets `LIBSEAT_BACKEND=seatd`.
  - `SupplementaryGroups=seat video audio`: `seat` for `/run/seatd.sock`.
    `video` and `audio` replace the logind ACLs. Mesa's software renderer
    opens the card node itself when the GPU has no render node (virtio-gpu
    without 3D, simpledrm), and without `video` cage crash-looped on the
    image. `DevicePolicy=closed` still limits the UI to DRM, ALSA and tty1,
    and since M1 it applies to every UI process.
  - `user@.service` is masked. The panic lock keeps logind `KillUser` as a
    second net behind `KillUnit`; a user logind does not know is not an
    error.
  - Audio: playback stays on ALSA directly. PipeWire is not started (no user
    manager); bringing it in would be a system service and an owner decision.

  **Gate (probe):**
  - no logind session;
  - `user@1000.service` is inactive and masked;
  - seatd is active;
  - every process owned by `pyxis` is in `/system.slice/pyxis-ui.service`;
  - the panic, hotkey and vault tests pass unchanged.
- [x] **M2. usbguard rules are too broad and fail open.** Use
  `allow with-interface all-of { 03:*:* }` and
  `allow with-interface equals { 09:00:* }`; add `usbcore.authorized_default=2`;
  make the UI `Requires=usbguard.service`.
  **Done 2026-12-13.** Rules: storage blocked first, then
  `allow with-interface all-of { 03:*:* }` and
  `allow with-interface equals { 09:00:* }`. `usbcore.authorized_default=2`
  is on the kernel command line. The initrd still has to read the boot
  stick, and usbguard is not in it, so `systemd/initrd/61-pyxis-usb-initrd.rules`
  authorizes USB devices in the initrd only; after switch-root usbguard
  applies its policy to every device present (the boot stick is blocked
  again). The UI `Requires=`/`After=usbguard.service`. *Gate (probe):*
  cmdline, `authorized_default` reads 2, the exact rule list, the UI
  dependency, usbguard active. Commit + Secure Boot gate 234 passed, 0 failed.
- [x] **M3. The firewall fails open.** A drop-in making the UI
  `Requires=`/`After=nftables.service`. There is no egress toggle to build:
  pyxisOS has no network feature (LAW-05.1, Wi-Fi dropped 2026-12-12).
  **Done 2026-12-13.** The UI `Requires=`/`After=nftables.service`; a
  drop-in gives Arch's oneshot `RemainAfterExit=yes`, so the unit stays
  active while the ruleset is in force (it has no `ExecStop=`, so nothing
  flushes it). *Gate (probe):* the dependency, and nftables is active.
  Commit + Secure Boot gate 234 passed, 0 failed.
- [x] **M4. sysd without `ProtectKernelTunables`** (`pyxis-sysd.service:30-33`).
  Enable it and keep `ReadWritePaths=/proc/sys/vm/drop_caches`; verify the
  deeper path stays writable.
  **Done 2026-12-12.** **Gate (probe):** in sysd's mount namespace,
  `/proc/sys/kernel/hostname` is not writable and `/proc/sys/vm/drop_caches`
  is; the panic lock's `drop_caches` step reports no failure.
- [x] **M5. Credential copies escape `Zeroizing`.** Fixed 64 KiB `Zeroizing`
  buffer with no reallocation (`server.rs:230,259`); wipe `chunk` (231); a
  dedicated passphrase deserializer instead of an internally tagged enum
  (`ipc.rs:14,22`). *Since Wi-Fi was dropped no request carries a credential
  into sysd*, so only the generic request buffers are left. C4's
  `phrase_save` now carries the anti-evil-maid phrase (not a vault secret, but
  private): serde's internally tagged enum buffers it in a non-zeroizing copy
  before `Phrase` wraps it. Fix with the dedicated deserializer.
  **Done 2026-12-12** (delegate commit reviewed here).
  - `Request` has a hand-written `MapAccess` deserializer, so no field is
    buffered in serde's `Content`. It still refuses unknown, duplicate and
    other-op fields, as `deny_unknown_fields` did.
  - `Phrase` copies a borrowed string straight into a `Zeroizing` buffer of
    the right size.
  - The request buffer is a fixed 64 KiB `Zeroizing` vector that never
    grows; `chunk` is `Zeroizing` and wiped after each read; replies are
    serialized into a `Zeroizing` buffer.
  - Known limit: a phrase with JSON backslash escapes is unescaped in
    serde_json's own scratch buffer, which is not wiped. This only happens
    when the phrase contains a `"`, a `\` or a control character.
  Commit gate 196 passed, 0 failed.
- [x] **M6. Lifecycle fragility.** Move scratch out of sysd's
  `RuntimeDirectory=pyxis` (or `RuntimeDirectoryPreserve=yes`); UI
  `BindsTo=pyxis-sysd.service` so the UI fails closed when sysd dies; socket
  activation (with H2). `RuntimeDirectoryPreserve=yes` is done (C1).
  **Done 2026-12-13, with `Type=notify` instead of socket activation**
  (taking a socket from systemd needs `unsafe` code, which sysd forbids).
  - The UI has `BindsTo=pyxis-sysd.service`: if sysd dies, the app and its
    key die with it.
  - `pyxis-sysd.service` is `Type=notify`; `notify.rs` sends `READY=1` (safe
    Rust, path or abstract socket) only after the socket is bound and
    secured.
  - A sysd that starts while removable mounts or exposures are active
    replaces one that died without tearing them down. It runs the panic
    lock's system steps (UI killed, mounts stopped, USB storage blocked,
    scratch recreated, caches dropped, radios blocked) before it reports
    ready, then starts the UI. At a normal boot nothing matches and nothing
    runs.
  *Gate (lifecycle, second probe boot):* with an ext4 stick mounted through
  sysd, `systemctl kill -s KILL pyxis-sysd`. sysd is restarted, the UI comes
  back with a new InvocationID, no removable mount is left, sysd logs the
  recovery and answers `boot_status`. Commit + Secure Boot gate 234 passed, 0 failed.
- [x] **M7. Gettys and VT switching.** `NAutoVTs=0`, `ReserveVT=0`, mask
  `getty@`, `autovt@`, `serial-getty@` and `console-getty`; UI
  `Restart=always`. Verify root is locked in the rootfs, not just the initrd.
  *Confirmed (C2 gate, Secure Boot disk boot):* with no `console=` on the
  cmdline the kernel still ends up with a console on ttyS0 about 30 s into
  boot, and `serial-getty@ttyS0` shows `archlinux login:` there. Also set the
  hostname (it is `archlinux`) and decide `console=`/`quiet` on the cmdline.
  **Done 2026-12-12 except `console=`/`quiet` (owner's choice; no law
  covers it):**
  - `getty@`, `autovt@`, `serial-getty@`, `console-getty` and
    `container-getty@` are masked. `getty@` is disabled first: its `autovt@`
    alias symlink pointed at the real unit and would have bypassed the mask;
  - `systemd.getty_auto=0`;
  - logind `NAutoVTs=0`, `ReserveVT=0`;
  - hostname `pyxisos`;
  - the UI has `Restart=always`. Its `ConditionPathIsExecutable=` (not a
    systemd key, so it was ignored) is now `ConditionFileIsExecutable=`, so a
    missing binary still leaves the unit inactive instead of looping (N5).

  **Gate (probe):** all of those units report `masked`; no `agetty` or
  `login` process runs; NAutoVTs is 0; the hostname is right; root's password
  is locked in the running root.
  **`console=`/`quiet` decided 2026-12-13 (owner): `quiet console=tty0`.**
  The boot shows only real errors on screen (the "needs 4 GB" notice and
  verity failures still show), and nothing goes to a serial port; the
  kernel no longer picks up ttyS0 late in boot. The gate's own boots append
  `console=ttyS0` for observation, so the probe still reads its serial log;
  the Secure Boot test that an appended cmdline is ignored is unchanged.
  *Gate (`cmdline`):* the running cmdline has `quiet` and `console=tty0`.
  Commit + Secure Boot gate 265 passed, 0 failed.
- [x] **M8. Mount handling gaps.** Unmount/eject API; no stale UUID directories
  (`devices.rs:257-262`); a timeout on hostile slow devices; `BLKROSET` before a
  read-only mount; `norecovery` for ext4; identify devices by `diskseq`, not the
  attacker-chosen UUID. Mostly solved by C1's transient units.
  **Partly done with C1:** diskseq identity, 30 s timeout, ext4 `norecovery`,
  filesystem allowlist, stale mount-point directories are reused. Still open:
  unmount/eject IPC, `BLKROSET` before mounting.
  **Eject done 2026-12-13** (delegate, Antigravity Gemini 4 Neon, reviewed
  here). `{"op":"device_eject","uuid":...}`, allowed locked or unlocked:
  - refused (`conflict`) while a LAW-03.4 exposure is active on the volume;
  - the UUID only names the unit: the mount's `What=` (or, after a release,
    the `by-diskseq` path sysd recorded itself) is re-validated against the
    live device (removable, not an OS-image partition, diskseq and UUID
    match) before anything is stopped. PID1 reports an active mount's
    `What=` as the kernel node (`mount(8)` resolves the `by-diskseq` link),
    so sysd maps a direct `/dev` block device back to its `by-diskseq` path
    through sysfs; anything else is refused. The first gate run caught this
    (every eject returned `conflict`); the sibling-mount check had the same
    blind spot and uses the same mapping;
  - stops the read-only mount through PID1, removes the empty mount point,
    and blocks the stick in usbguard again, unless another mount on the
    same disk or USB device is still active; a changed usbguard id is
    refused;
  - idempotent: a second eject returns `unmounted: false, usb_blocked: false`.
  Added here: mount, eject, expose and release run one at a time (a `mounts`
  lock; panic lock does not wait on it), so an eject cannot stop the
  read-only mount an exposure of the same volume is being built on.
  *Gate (lifecycle, second probe boot):* eject unmounts and re-blocks the
  stick, a second eject is a no-op, `../etc` is refused, and UI and sysd
  keep their InvocationID and restart count. Commit gate 217 passed, 0 failed.
  **`BLKROSET` done 2026-12-13** (delegate, Antigravity Gemini 4 Neon,
  reviewed here). Neither `rustix` nor `nix` has a safe wrapper, and
  `#![forbid(unsafe_code)]` stays, so:
  - a udev rule (`80-pyxisos-block-ro.rules`, `ACTION=="add"` only) runs
    `/usr/bin/blockdev --setro` on every removable or USB partition and
    unpartitioned disk (never a partitioned whole disk: the kernel ORs the
    disk's flag into every partition, which would make a LAW-03.4 exposure
    of one partition impossible);
  - sysd sets it again before every read-only mount, clears it only for a
    LAW-03.4 staging mount and sets it back on release, session lock, eject
    and failed exposures. It does so through a PID1 transient oneshot
    running `/usr/bin/blockdev` with a fixed argument list and only the
    re-validated `by-diskseq` path, `CapabilityBoundingSet=CAP_SYS_ADMIN`,
    `DevicePolicy=closed` with that one node readable, and the LAW-06 floor.
    sysd spawns nothing itself. Fail closed: if setting the flag fails the
    mount is refused, and if clearing it fails the exposure is refused;
  - panic lock restores it, bounded (10 s, in parallel), and reports a
    failure (see the second review below).
  *Gate (`phrase`):* after mounting, `/sys/class/block/<dev>/ro` is 1 and
  root's write of the unchanged first sector fails with `EPERM`; while
  exposed it is 0; after release and a new mount it is 1 and the write fails
  again. (Linux lets a read-only block device be opened for writing and
  refuses the write itself, which the first version of this check missed.)
  Commit + Secure Boot gate 259 passed, 0 failed.
  **Review follow-ups 2026-12-13** (independent delegate review of
  f9bcbc2, fixed here):
  - a failed `vault_release` dropped the exposure from sysd's list before
    the unmounts ran, so the removal watcher stopped and a later session
    lock skipped it. It now stays listed (and watched) until it really ends;
  - `session_lock` did not wait for a mount or exposure in progress. It now
    locks first, then waits for the `mounts` lock; the session carries a
    generation number, so an exposure that started before a lock and an
    unlock is refused. If a lock cannot end an exposure, the panic lockdown
    ends it;
  - the removal watcher removed the exposure before calling the panic lock,
    which then did not restore its read-only flag; a failed `--setrw` did
    not restore it either;
  - a sysd that died between clearing the flag and mounting left a writable
    volume with no mount to find. At start sysd now sets every removable
    volume whose flag is clear back to read-only, and waits for it (bounded)
    before the UI starts;
  - the `blockdev` helper is bound (`BindsTo=`/`After=`) to the
    `by-diskseq` device unit, so PID1 does not run it once that link is
    gone. Residual: a stick swapped in the moment before udev removes the
    old link could still be flagged; only an fd-based `BLKGETDISKSEQ` check
    (an ioctl, ruled out in sysd) would close that.
  *Gate (`lifecycle`):* a stick allowed again comes up `ro=1` (the udev
  rule); with its flag cleared by hand and sysd killed, the restarted sysd
  has set it back to 1. The H1 stick is now attached writable at the QEMU
  level, so both checks measure pyxisOS, not a write-protected image.
  Commit + Secure Boot gate 265 passed, 0 failed.
  **Second review follow-ups 2026-12-13** (independent delegate review of
  74757b5; fixes by a delegate, reviewed here):
  - an exposure whose clean-up failed (after a lock during the expose, or a
    failed mount or `--setrw`) was dropped silently. sysd now runs the panic
    lockdown with that volume's path, so its flag is restored;
  - a panic lock does not wait for the `mounts` lock, so an exposure in
    progress could clear the flag and mount after it. The volume's path is
    now registered before `--setrw` (the lockdown reads it), and the expose
    re-checks the session generation before `--setrw`, before the staging
    mount and before the writable bind, undoing everything if it changed;
  - at start, a volume that cannot be set read-only again (or a failed
    scan) now de-authorizes every USB stick instead of only logging it;
    volumes are restored in parallel, so one slow stick cannot use up the
    30 s budget;
  - a removed stick's watcher claims its exposure atomically and an entry
    stays listed (marked releasing) during `vault_release`, so two watchers
    cannot run two lockdowns back to back and a lockdown during a release
    still restores that volume;
  - lockdown now waits (bounded) for the read-only restore and reports a
    failure, instead of restoring in a detached task; a volume whose
    `by-diskseq` link is already gone counts as restored;
  - the start-up scan skips empty drives and `loop`/`ram`/`dm-`/`zram`/`sr`/
    `fd`/`nbd` devices (as the udev rule does) and treats a disk with
    partitions in sysfs as partitioned even without udev data.
  Commit gate 251 passed, 0 failed (with F8).
- [x] **F3. Scratch directory is `/run/pyxis/scratch` on pyxisOS** with no
  fallback (LAW-02.3): `crates/pyxis-service/src/archive/mod.rs:677-683`.
  **Done 2026-12-12.** The changes come from a delegate (Antigravity, Gemini 4
  Neon), were reviewed here, and their tests were fixed to compile.
  `AppService::scratch_dir()` is the only source of the scratch path. On
  pyxisOS it is `/run/pyxis/scratch` and nothing else: if that is missing, a
  symlink, not a directory, read-only or unreadable, the operation fails
  with a clear error. `ArchiveScratch` does not create the directory there
  (`with_create_dir(false)`), so it can never appear somewhere else. Stale
  spill files are still cleaned on each lookup. pyxisOS is detected at run
  time when `PYXIS_OS=1` is set *or* `/usr/bin/pyxis-sysd` or the sysd socket
  exists; on the image the binary is always there, so unsetting the variable
  turns nothing off. Unit tests cover the present, missing, symlink,
  read-only and desktop cases, and that `app_data_dir()/scratch` is never
  created. Commit gate 196 passed, 0 failed.
- [x] **F5. pyxisOS UI build:** remove plaintext export (LAW-03.5:
  `files.rs:236`, `lib.rs:2115`) and the loopback fallback (LAW-05.4:
  `lib.rs:1490`, `app/lib/media/video_controller.dart:270`).
  **Done 2026-12-12** (same delegate and review as F3).
  - Export, three layers deep:
    - `export_entry`, `fm_export` and `save_to_device` refuse on pyxisOS
      ("not on this device");
    - `platformInfo` and `vaultInfo` report export and save-to-device off,
      and quick unlock off;
    - every screen hides its Export item when `isPyxisOs` (the compile-time
      `PYXIS_OS` flag), even if a callback is passed in.
  - Loopback: `LoopbackServer::start`, `loopback_video_base_url` and the
    ffmpeg thumbnailer refuse on pyxisOS. The video and audio players use
    only `pyxis://`; without it they show an error and never ask for a
    loopback URL.
  - Tests: Rust (each API refuses on pyxisOS and works on desktop) and
    Flutter (`app/test/pyxis_os_hardening_test.dart`). The image's UI
    already has no `AF_INET` (F6). Commit gate 196 passed, 0 failed.

---

## Phase 5: Low

- [x] **L1.** Replace the `noswap` placebo with `systemd.swap=0`; mask
  `swap.target`; drop the "cmdline has noswap" check.
  **Done 2026-12-12, but `noswap` is kept with its check.** LAW-02.1 names
  `noswap`, so it stays; the stricter rule wins and nothing conflicts.
  `systemd.swap=0` is added and `swap.target` is masked; the gate checks both.
- [x] **L2.** `DefaultLimitCORE=0` (`system.conf.d`) and `LimitCORE=0` on both
  services. **Done 2026-12-12**, and worse than Low: with an unlimited core
  limit (systemd's default) the kernel unlinks the `core_pattern` path before
  writing the core, so any crashing root process replaced `/dev/null` with a
  root-only file holding its memory, and every `PrivateDevices=` unit after
  that failed with 226/NAMESPACE (polkit, so usbguard refused sysd). Now
  `DefaultLimitCORE=0` in `system.conf.d` and `user.conf.d`, `LimitCORE=0` on
  sysd and the UI (neither has `CAP_SYS_RESOURCE` to raise it). Gate: shell,
  sysd and UI limits are 0, and `/dev/null` is still a device after the
  SIGSEGV test.
- [x] **L3.** UI `StandardOutput=null` in release builds, or rotate and vacuum
  the journal on panic lock.
  **Done 2026-12-13:** `StandardOutput=null` and `StandardError=null` on the
  UI in every build (log lines can name vault files; the journal is a file,
  LAW-02.3). systemd still logs the unit's own state changes. *Gate:* the
  unit's settings, and 0 journal lines from uid `pyxis` this boot (control:
  uid 0 has lines). Commit + Secure Boot gate 234 passed, 0 failed.
- [x] **L4.** iwd agent checks the D-Bus sender is iwd. **Closed 2026-12-12:**
  Wi-Fi was dropped, `wifi.rs` and the agent no longer exist.
- [x] **L5.** Connection cap and read timeout on `sysd.sock`
  (`server.rs:142-156`).
  **Done 2026-12-12** (delegate commit reviewed here). At most 16 connections
  at once; the 17th gets `busy` and is closed. The peer check (H2) runs
  first, and a refusal's reply has a 5 s write limit. A connection that sends
  no complete line within 30 s of connecting, or of its last reply, is
  closed. Only the wait for input is timed: a slow request (panic lock, a
  mount) is never cut off. The app opens one connection per request, so the
  timeout never hits it. Unit tests: cap and recovery, idle, partial line,
  idle after a reply. Commit gate 196 passed, 0 failed.
- [x] **L6.** UI-before-socket race: fixed by socket activation (moved from H2 to M6).
  **Done 2026-12-13 with `Type=notify` (M6):** the UI starts only after
  sysd reports ready, which it does after binding the socket. Commit + Secure Boot gate 234 passed, 0 failed.
- [x] **L7.** Pre-commit scans the staged tree (with H7).
  **Done 2026-12-13:** `.githooks/pre-commit` exports the index with
  `git checkout-index` to a temporary directory and scans that, so untracked
  or unstaged files neither hide nor cause a finding (self-test checks both).
  Clippy still builds the working tree.
- [x] **L8.** `BuildSources=..` binds the whole repo; bind only what the build
  needs (`mkosi.conf:14`).
  **Done 2026-12-13:** `BuildSources=../systemd:systemd`. Both postinst
  scripts read only `$SRCDIR/systemd`, which stays at the same path; `.git`,
  build caches and the other crates no longer reach the build sandbox. A
  Semgrep rule (`pyxisos-mkosi-narrow-build-sources`, with fixtures) refuses
  `..` coming back. The image built and every unit and initrd rule check
  passed. Commit + Secure Boot gate 244 passed, 0 failed.
- [x] **L9.** Device check-then-mount race: fixed by `diskseq` (C1/M8). The
  validated `/dev/<name>` must equal the canonical target of its
  `by-diskseq` link, and PID1 mounts the by-diskseq path.
- [x] **L10.** UI `AF_NETLINK` broader than `KOBJECT_UEVENT`; seccomp argument
  filter if it matters.
  **Decided 2026-12-13: no protocol filter; proven harmless instead.**
  systemd can only filter the address family, not the netlink protocol, so
  a filter would mean a new seccomp loader in front of cage, on the boot
  path, for little gain. The UI has no capabilities and cannot make a user
  namespace (`RestrictNamespaces=yes`), so it can never get `CAP_NET_ADMIN`.
  Every netlink request that changes state needs that, so the UI can only
  read link and route state.
  *Gate (probe, inside the UI's own sandbox):* the uevent socket opens (libinput
  needs it), `RTM_NEWLINK` on `lo` is refused with `EPERM`, and
  `unshare(CLONE_NEWUSER)` is refused with `EPERM`; root does both (control).
  Commit + Secure Boot gate 244 passed, 0 failed. Reopen if the UI ever gains a capability or user namespaces.

---

## Phase 6: Static and runtime check blind spots

- [x] **B1.** Shell rule matches literals only: also catch `/usr/bin/bash`,
  `/bin/dash`, a variable program, `.args(["-c", …])`, `CommandExt::exec`,
  `nix::unistd::execv*`; add a taint rule for IPC strings reaching `Command`.
- [x] **B2.** Socket-mode rule sees identifiers, not values (`server.rs:193`
  passes `SOCKET_MODE`).
- [x] **B3.** Mount rule: require `MS_RDONLY` (or the LAW-03.4 vault path);
  cover `fsmount`/`mount_setattr`/`move_mount` and `Command::new("mount")`.
- [x] **B4.** `/dev` path rule misses `Path::new("/dev").join(x)`
  (`devices.rs:198`) and `format!("/dev/{x}")`.
- [x] **B5.** `Debug` rule is name-based: match types holding `Zeroizing` or
  `SecretString`, including tuple structs (`wifi.rs:204`).
- [x] **B6.** Logging rule ignores `eprintln!`/`println!`.
- [x] **B7.** systemd rules: scan drop-ins, `.socket` units and
  `mkosi.extra/etc/systemd/system`; catch `CapabilityBoundingSet=~…`
  (a deny-list), `ExecStart=/bin/sh -c`, and `Options=noexec,exec`; require
  `CapabilityBoundingSet`, `SystemCallFilter` and `DevicePolicy`.
  **B1-B7 done 2026-12-12.** B1, B2, B3, B5 and B6 were written by a
  delegate (OpenCode, DeepSeek V4 Pro) and reviewed here. Every rule only
  gets stricter, and every pattern has must-flag and must-not-flag fixtures
  in `semgrep/tests/` (`semgrep/tests/run.sh`: Rust 9/9, systemd 4/4, scope
  check, required-settings check). B4: constant propagation is back on, and
  `devices.rs` lists `/dev` itself instead of joining names onto it.
  B7: drop-ins, `.socket` units and `mkosi.extra/etc/systemd/system` are
  scanned. The new `pyxisos-systemd-required-confinement` rule is met:
  - `pyxis-ui.service` has `CapabilityBoundingSet=` (empty, so no
    capabilities) and `DevicePolicy=closed`, plus `char-drm`, `char-alsa`
    and `/dev/tty1`;
  - `pyxis-sysd.service` has `DevicePolicy=closed` plus `/dev/rfkill w`.

  The old rule wrongly flagged the empty `CapabilityBoundingSet=`, the
  strictest value; it now flags only the `~` forms. Caveat (M1): pam_systemd
  moves the UI processes out of the unit's cgroup, so its device filter does
  not follow them until M1 is fixed. Commit gate 142/0.
- [x] **B8.** QEMU gate: boot through firmware → UKI (C2); USB disk (C3); run
  probes as the `pyxis` uid too (F6).
  **Done 2026-12-12.**
  - Firmware → signed UKI from disk: the Secure Boot boots (test 8).
  - USB disk: the probe boots from a USB stick, then detaches it (test 9).
  - As the `pyxis` uid:
    - the UI namespace write probes (F6);
    - the exec probes (H6);
    - the probes inside the UI unit's own sandbox (F6: `AF_INET`,
      `/dev/rfkill`);
    - `/dev/rfkill` outside it (H3);
    - the sysd peer check (H2).

## Later

- [x] **R1. Memory on 4 GB PCs** (deferred by the owner 2026-12-12). With
  `toram` the root copy holds ~0.8 GiB of RAM, and the RAM-backed areas may
  grow to `run-pyxis-scratch` 2G + `/tmp` 1G + `/var/tmp` 1G + `/var/lib`
  64M on top: more than a 4 GB PC has left once the kiosk runs, so a large
  archive or media operation can run the machine out of memory (no swap,
  LAW-02.1). Size the caps from total RAM, or lower them.
  **Done 2026-12-13 (owner: do it now).** The caps are shares of total
  memory: `/run/pyxis/scratch` 20% (was 2G), `/tmp` 5% and `/var/tmp` 5%
  (were 1G each), `/var/lib` stays 64M. Together just over 30%: about
  1.1 GiB on a 4 GB PC, next to ~0.85 GiB for the toram copy and the kiosk;
  a 16 GB PC gets 3.2 GiB of scratch. A full scratch fails the operation
  (ENOSPC), it does not exhaust memory. *Gate (`memory`):* each area's size
  matches its share of `MemTotal` and their sum stays under a third of it.
  Commit + Secure Boot gate 265 passed, 0 failed.

---

## Decisions still needed

- ~~Secure Boot keys vs. boot-anywhere LiveUSB~~ **Decided 2026-12-12:**
  pyxisOS should boot on most PCs with their factory settings, run by
  someone who is an admin of that PC's installed OS but is not expected to
  change firmware settings. Boot chain: Microsoft-signed `shim` → UKI signed
  with the pyxisOS key; each PC with Secure Boot on enrolls the pyxisOS
  certificate once in shim's MOK screen; PCs with Secure Boot off boot
  without it and get a "not verified" warning. Legacy-BIOS-only PCs are not
  supported (LAW-04.5). Key: RSA 2048 / SHA-256, created 2026-12-12, kept
  outside the repo (owner moves it to secure storage); certificate SHA-256
  `86:86:9A:D4:…:53:74:BC:A3`. Known limit: with factory keys a PC trusts
  every Microsoft-signed boot chain, so Secure Boot cannot stop a stick from
  being *replaced* by a look-alike system; that needs the TPM "genuine
  pyxisOS" secret (new item C4) and keeping the stick in your possession.
  If pyxisOS is shared widely, consider a Microsoft-signed shim with the
  pyxisOS certificate built in (shim review + EV code-signing certificate),
  which removes the per-PC enrollment step.
- ~~Wi-Fi~~ **Decided 2026-12-12: drop Wi-Fi.** Delete `wifi.rs` and its
  IPC requests, iwd, cfg80211/mac80211 and the Wi-Fi firmware; update
  LAW-01.2 and LAW-05 in the same commit. Closes H3's 802.11 surface and L4,
  removes M3's toggle question, shrinks the image for `toram`.
  **Done 2026-12-12:** `wifi.rs` and the `wifi_*` requests are gone (they are
  now unknown operations), and with them the only credential sysd ever held.
  `mkosi.postinst` deletes `net/wireless`, `net/mac80211`,
  `drivers/net/wireless` and the two other modules that need them and
  re-runs depmod; `iwd` is not installed. Firmware is an allowlist of
  graphics and audio, also in `mkosi.postinst` (mkosi's `FirmwareFiles=`
  would copy all GPU firmware into the initrd too): 442 MB -> 164 MB, root
  partition 1.95 GiB -> 1.66 GiB, UKI unchanged at 96 MB. LAW-01.2 and
  LAW-05.1 reworded: no network feature, so the drop policy holds all
  session. Gate (`nft`): `cfg80211`/`mac80211` cannot load (with a
  `modprobe` control), no iwd, firmware top level and `intel/` are on the
  allowlist. Full gate: 82 passed.
- **Decided 2026-12-12: C4 stores the sealed phrase on the vault medium**
  (option A): one small TPM-sealed file per PC next to the vault, read-only
  before unlock, written only while unlocked (LAW-03.4). Nothing is written
  into the PC's TPM NV storage. A separate PCR-policy signing key (not the
  Secure Boot key), kept outside the repo like the SB key. Needs a law line
  that allows this sealed file (LAW-00.4 lists only vault ciphertext) and
  one that says a missing phrase on a PC that had one means "do not unlock".
  Start with a fixed phrase; a TOTP-style code is a possible later upgrade.
- **Decided 2026-12-12: pyxisOS and a vault may share one stick**, as long
  as it stays as safe as two sticks. Plan: the image still ships no writable
  partition (LAW-03.6); a host-side tool (e.g. `scripts/make-stick.sh`, run
  on the owner's own OS) writes the image and adds a vault partition in the
  free space. pyxisOS never repartitions a disk. After `toram` (C3) that
  partition is handled like any other removable vault medium (sysd, usbguard
  grant, read-only before unlock, one read-write vault directory). The
  image's own partitions are never mounted read-write. Vaults on other
  removable media keep working and can be imported (ciphertext copy into
  the vault directory). Reword LAW-03.6 to say this. Importing from the PC's
  internal disks is **not** decided: ask the owner first (the laws forbid
  mounting internal storage read-write; read-only import needs its own
  decision). **Decided 2026-12-12: no import from the PC's internal disks.**
  **Done 2026-12-12 (except import).** `scripts/make-stick.sh`, run on the
  owner's own OS, writes the image, checks it reads back, moves the GPT
  backup header to the end, appends a "Microsoft basic data" partition
  labelled `PYXISVAULT` (exFAT by default, `--fs vfat` optional), formats it
  and checks every byte of the pyxisOS partitions is unchanged. It refuses a
  non-USB/non-removable disk, a disk with anything mounted, the disk the
  host runs from, and erases only after the device name is typed again.
  `devices.rs` never lists or mounts a partition whose GPT/MBR type is an
  OS-image type (ESP, XBOOTLDR, x86-64 root, `/usr`, verity,
  verity-signature), on any medium, nor a whole disk that has a partition
  table (systemd-repart's El Torito header makes the stick itself look like
  iso9660). LAW-03.6 reworded. Gate: the probe boot
  now boots from such a combined stick; group `stick` allows it through
  sysd, checks only the vault partition is listed, the ESP and whole-disk mounts
  are refused,
  the vault mounts `ro,nosuid,nodev,noexec` and reads back, and panic lock
  blocks the stick again. Full gate: 107 passed. *Import* (ciphertext copy from another removable
  vault into the vault directory) needs the LAW-03.4 write exposure, so it
  moves to F1. Import from internal disks: still the owner's decision.
- **Read-write filesystem allowlist** for vault volumes (F1, LAW-03.4).
  **Decided 2026-12-12: exFAT, FAT32 and ext4**, each only after it passes
  the LAW-07.4 crash gate (power cut, stick pulled mid-write).
- **Audio:** PipeWire through sysd (LAW-01.2) or no audio (M1).
- **Image size vs. `toram`:** `toram` (C3) needs RAM for the whole root image.
  `gtk3` + `mpv` + `mesa` make it multiple GB. Options: a slimmer libmpv build,
  dropping unused firmware, or software rendering only. This decides the
  minimum RAM for LiveUSB laptops.
  *Data (2026-12-12):* the kernel-modules initrd is now limited to boot
  storage drivers (`KernelInitrdModules=` in `mkosi.conf`): UKI 445 MB -> 93 MB,
  initrd 429 MiB / 6574 modules -> 76 MiB / 374 modules (no zram, LAW-02.1).
  The root image is still ~2.1 GB used.
  **Decided 2026-12-12: minimum 4 GB RAM.** Below it pyxisOS refuses to boot
  with a clear "needs 4 GB" message; no "keep the stick in" fallback. Slim
  in this order until `toram` fits: drop the UKI/boot files duplicated into
  the root partition, EROFS compression, firmware limited to GPU/audio
  (Wi-Fi is gone), graphics drivers out of the initrd.

## Architecture direction (from the audit)

1. PID1 owns every mount (C1, M8, L9); a FUSE sandbox for hostile media later
   (H1).
2. Callers are authenticated by cgroup, not by claims (H2).
3. Signed UKI, booted directly; test access only in the test profile (C2, S1.4).
4. Kernel surface cut on the cmdline and with sysctls, including
   `kernel.modules_disabled=1` after boot with a preloaded module set (H1, H3,
   H4, H5, L1).
5. Layered UI confinement: `ExecPaths`, `DevicePolicy`, then Landlock (H6).
6. No other uid-`pyxis` processes, or a patched cage without screencopy and
   data-control globals (M1).
7. `toram`, then usbguard blocks storage except per-device grants (C3).
8. No Wi-Fi until something needs it.
