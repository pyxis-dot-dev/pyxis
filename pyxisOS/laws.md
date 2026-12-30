# pyxisOS Architectural & Security Invariants (`laws.md`)

Every commit to `pyxisOS` (system daemon, initramfs hooks, `mkosi` image definitions, `systemd` units, and kiosk configs) MUST satisfy these invariants. A build that boots while violating any law is a failed build.

---

## LAW-00: Scope, Naming & Precedence
1. **Two Law Sets:** pyxisOS is governed by two documents that both apply at all times:
   - this file, the **OS laws**, cited as `LAW-NN.M` (e.g. `LAW-03.4`);
   - the root [`LAWS.md`](../LAWS.md), the **Vault laws**, cited as `Vault Law N` (e.g. `Vault Law 13`). They govern the vault format, cryptography, parsers, and the app-wide "plaintext never touches disk" review rule.
2. **Stricter Rule Wins:** Where both sets speak to the same behavior, the stricter one applies. An OS law MAY remove an app feature on pyxisOS (e.g. `LAW-03.5`), but MUST NEVER relax a Vault law. A Vault law MUST NEVER be read as permission to relax an OS law.
3. **Conflicts Are Bugs in the Laws:** If two laws cannot both be satisfied, the build is failed until the wording of *both* documents is fixed in the same commit. Never resolve a conflict by weakening code to satisfy one side silently.
4. **Ciphertext Is Not Plaintext:** Writing vault ciphertext (`vault.pxh`, `vault.pxc`, `PXSF`/`PXCK` files, AEAD-encrypted scratch spill) is not a plaintext write. Its safety is guaranteed by Vault Laws 2–4, 7, 10, 13 and 14, not by the OS. OS laws restrict *where* ciphertext may be written (`LAW-03.4`), never *whether* a vault may be updated.
5. **TPM-Sealed Phrase File:** Besides vault ciphertext, the only file pyxisOS MAY keep on a vault medium is one TPM-sealed phrase file per PC, in `pyxisos-phrase/` inside a `LAW-03.4` vault directory (`LAW-04.6`). It is sealed with `systemd-creds` to that PC's TPM, bound to a signed PCR 11 policy (signed by the separate PCR-policy key, never the Secure Boot key, kept outside the repository like it, `LAW-04.1`) and to the literal PCR 7 value, without the host key. `pyxis-sysd` reads it before unlock only from the read-only mount and writes it only while a session is unlocked, through `LAW-03.4`. pyxisOS MUST NOT write the PC's TPM NV storage or persistent handles and MUST NOT clear the TPM.

---

## LAW-01: Strict Privilege Separation & Typed IPC Boundary
1. **Unprivileged UI:** The Pyxis Flutter binary and `cage` Wayland compositor MUST execute under the dedicated unprivileged `pyxis` user and group (`uid >= 1000`). The `pyxis` user MUST NOT belong to `wheel`, `sudo`, `disk`, `storage`, or `adm`, and MUST NOT have `sudo` or Polkit elevation rules.
2. **Single Privileged Broker (`pyxis-sysd`):** All privileged operations (external block device inspection/mounting via `udisks2` or `mount(2)`, vault-directory write exposure (`LAW-03.4`), PipeWire audio routing, `systemd-logind` power/brightness, and the system half of panic lock (`LAW-05.3`)) MUST flow exclusively through `pyxis-sysd`. Key material never crosses into `pyxis-sysd`: vault keys live only in `pyxis-core` inside the UI process.
3. **Restricted Socket:** `pyxis-sysd` MUST expose only `/run/pyxis/sysd.sock` owned by `root:pyxis` with mode `0660`.
4. **Zero Shell Execution:** `pyxis-sysd` MUST NOT spawn interactive or non-interactive shells (`sh`, `bash`, `dash`, `zsh`) or pass user/IPC strings to `std::process::Command`. Control of other units (e.g. killing `pyxis-ui.service` in `LAW-05.3`) MUST use the systemd D-Bus API, not `systemctl` or `kill` subprocesses.

---

## LAW-02: Zero Persistent Plaintext & Ephemeral Scratch
1. **No Swap:** Swap MUST be disabled at kernel boot (`noswap`), and `zram` or swapfile units MUST NOT exist in the image.
2. **RAM-Only Scratch:** `/tmp`, `/var/tmp`, and `/run/pyxis/scratch` MUST be mounted as `tmpfs` with `nosuid,nodev,noexec` and explicit size caps. `/run/pyxis/scratch` MUST be `mode=0700` and owned by `pyxis`. `/tmp` and `/var/tmp` are `mode=1777` (sticky), because system services that do not run as root need them; the UI MUST NOT see them, but have private ones of its own (`PrivateTmp=yes`).
3. **Scratch Containment:** Decrypted bytes (media previews, archive extractions, PDF renders, thumbnails, file and folder names) MUST stay in process memory (`Zeroizing` buffers in Rust, zero-filled caches in Dart) and MUST NOT be written to *any* file, including files on `tmpfs`. The only files permitted under `/run/pyxis/scratch` are AEAD-encrypted spill files that satisfy Vault Law 14 (`ArchiveScratch`), unlinked on finish, cancel, error, or Lock. On pyxisOS the app's scratch directory MUST resolve to `/run/pyxis/scratch` and MUST NOT fall back to `app_data_dir()`, `$HOME`, or `std::env::temp_dir()`; if `/run/pyxis/scratch` is unavailable the operation MUST fail closed.
4. **Core Dump Suppression:** Kernel and userspace core dumps MUST be disabled (`fs.suid_dumpable=0`, `ulimit -c 0`, `Storage=none` in `coredump.conf`).
5. **Memory Poisoning & Zeroization:** Kernel boot MUST enable `init_on_alloc=1` and `init_on_free=1`. Inside `pyxis-sysd` and `pyxis-core`, all passphrases, derived keys, and IPC credential buffers MUST be wrapped in `Zeroizing<T>` and zeroized on drop—including early-return error paths.

---

## LAW-03: Block Device & Mount Confinement
1. **No Host Auto-Mount:** Internal storage controllers (NVMe, SATA, eMMC) MUST NOT auto-mount during LiveUSB or unauthenticated boot states, and MUST NEVER be mounted read-write by pyxisOS.
2. **Canonical Path Validation:** Before inspecting or mounting any removable block device, `pyxis-sysd` MUST canonicalize the device path, verify it resolves directly under `/dev/` as a block special file (`S_IFBLK`), and reject symlinks or path traversal (`..`).
3. **Read-Only by Default:** Every removable media mount visible to the UI under `/run/pyxis/mounts/<validated-uuid>` MUST be `ro,nosuid,nodev,noexec`. The *only* read-write exposure of removable media is the single vault directory described in `LAW-03.4`; there is no other `rw` case.
4. **Vault Directory Write Exposure:** So that Vault Laws 6 and 13 (password change, rekey, compaction) and ordinary adds/renames/deletes can work, `pyxis-sysd` MAY expose exactly one directory of a removable volume read-write, and only when all of the following hold:
   - the request arrives over `sysd.sock` while a Pyxis session is unlocked;
   - the directory is named by a single relative path component under the volume root, validated with the same rules as Vault Law 11 (no `..`, `.`, slashes, backslashes, control/BiDi/zero-width characters, NUL), and is a real directory, not a symlink;
   - it either already holds regular (non-symlink) `vault.pxh` and `vault.pxc` files whose header carries the Pyxis magic, or it is a new, empty directory created by `pyxis-sysd` itself for a new vault;
   - the volume's filesystem is on an explicit `rw` allowlist, and every filesystem on that allowlist passes the `LAW-07.4` crash gate.

   `pyxis-sysd` MUST mount the filesystem at a root-only (`0700`) staging point, bind-mount **only that directory** `rw,nosuid,nodev,noexec` at `/run/pyxis/vaults/<validated-uuid>`, and keep the rest of the volume `ro` under `/run/pyxis/mounts/<validated-uuid>`. The exposure ends on session lock, panic lock, or device removal.
5. **No Plaintext Export on pyxisOS:** The export exception in the Vault laws' "plaintext never touches disk" rule (export / "Save to device") does not exist on pyxisOS. The pyxisOS build of the UI MUST NOT offer plaintext export, and `pyxis-sysd` MUST refuse any write exposure that is not a vault directory under `LAW-03.4`. Ciphertext-only outputs (a new vault, `PXSF`/`PXCK` encrypted files) MAY be written, but only inside a `LAW-03.4` vault directory.
6. **No Persistent Writable Storage in the Image:** The pyxisOS image MUST NOT contain a writable persistent partition, and pyxisOS MUST NEVER create, resize or format a partition. Vaults live only on removable media exposed under `LAW-03.4`; app settings that must persist live inside the vault (encrypted) or nowhere. A vault partition MAY share the pyxisOS boot stick, but only when a tool run outside pyxisOS (`scripts/make-stick.sh`) adds it after writing the image; after `toram` (`LAW-04.4`) that partition is a removable medium like any other (`LAW-03.3`, `LAW-03.4`, `LAW-03.7`). `pyxis-sysd` MUST NOT list or mount any partition whose type marks it as part of an operating system image (EFI system, XBOOTLDR, root, `/usr`, verity or verity-signature), on the boot stick or any other medium, nor a whole disk that has a partition table (only its partitions), so the image's own partitions and its hybrid ISO header are never mounted, read-only or read-write.
7. **USB Storage Is Blocked by Default:** `usbguard` MUST block every USB mass-storage device, the pyxisOS boot stick included (it is not needed after `toram`, `LAW-04.4`), and MUST run with its policy loaded. A storage device becomes usable only when the user asks for that one device: `pyxis-sysd` then allows it through usbguard's D-Bus API (`applyDevicePolicy`, never the `usbguard` CLI, `LAW-01.4`), and only if every interface of the device is mass storage. The UI user MUST NOT be able to allow a device itself. Panic lock blocks every allowed storage device again (`LAW-05.3`).

---

## LAW-04: Immutable Root & Verified Boot Chain
1. **Signed UKI:** The kernel, initramfs, and hardened command line MUST be packaged into a Unified Kernel Image (`.efi`) signed with the owner-controlled pyxisOS signing key. So that pyxisOS boots on PCs with factory Secure Boot settings, the UKI is started by Microsoft-signed `shim`, which MUST verify the UKI against the pyxisOS certificate enrolled once per PC in shim's MOK list. Nothing unsigned may be started after shim, and the signing key MUST never be stored in the repository or the image.
2. **Read-Only Verified Root:** The root filesystem MUST be immutable (`EROFS` or `SquashFS`) protected by a `dm-verity` Merkle root hash embedded in the signed UKI.
3. **Fail-Closed Verification:** Any `dm-verity` block mismatch MUST immediately panic or halt boot. Writable root overlays or emergency debug shells on verification failure are forbidden.
4. **LiveUSB Detach (`toram`):** LiveUSB boots MUST copy and verify the root image into RAM before mounting userspace and unmount the physical USB boot partition so the stick can be removed post-boot. The initrd copies the dm-verity data and hash partitions into a RAM-only `tmpfs` (`nosuid,nodev,noexec`, `0700`), and dm-verity reads only those copies, checked against the signed `roothash=`; nothing reads the boot medium afterwards. pyxisOS needs at least 4 GB of RAM: below that it MUST refuse to start with a clear "needs 4 GB" message and halt; there is no fallback that keeps running from the stick. Removing the boot medium after `toram` completes is normal operation and MUST NOT by itself trigger panic lock (see `LAW-05.3`).
5. **Supported Firmware:** pyxisOS supports x86-64 PCs with UEFI firmware only. Legacy-BIOS-only PCs (no UEFI, roughly pre-2012) are not supported: they cannot anchor verified boot, and the image MUST NOT ship a BIOS boot path. On UEFI PCs with Secure Boot disabled, pyxisOS still boots, but MUST tell the user before the unlock screen that this PC did not verify the image.
6. **Anti-Evil-Maid Phrase:** Before the unlock screen, pyxisOS MUST show the user's phrase unsealed from the vault medium (`LAW-00.5`). Only the genuine pyxisOS boot on that PC can unseal it, so the phrase proves the stick was not replaced. If no phrase unseals, the UI MUST say so plainly, and tell the user that on a PC where they saw their phrase before, a missing phrase means: do not unlock.

---

## LAW-05: Air-Gapped Network Default & Kiosk Isolation
1. **No Wi-Fi, Radio & Egress Kill Default:** pyxisOS has no Wi-Fi. The image MUST NOT contain the 802.11 stack (`cfg80211`, `mac80211`) or any kernel module that needs it, Wi-Fi firmware, or a Wi-Fi daemon (`iwd`, `wpa_supplicant`); `pyxis-sysd` has no Wi-Fi requests. Boot MUST initialize with `rfkill block all` (for any radio that remains, e.g. Bluetooth) and a default-drop `nftables` policy (`policy drop` on `input`, `forward`, and `output`). pyxisOS has no network feature, so the drop policy holds for the whole session; adding one (wired or wireless) requires amending this law first.
2. **Minimal Kiosk Surface:** `cage` MUST run without XWayland, clipboard persistence managers, or `xdg-desktop-portal` screen-capture/screencast backends.
3. **Panic Lock:** Panic lock is triggered by the hotkey (detected by the UI) or by removal of any device that holds an active `LAW-03.4` vault exposure (detected by `pyxis-sysd`). It MUST run these steps in order, attempting every step even if an earlier one fails:
   1. **In-process lock:** when the UI initiates, `pyxis-core` drops the session and zeroizes all keys and caches (the Vault laws' Lock path) *before* sending `PanicLock` to `pyxis-sysd`.
   2. **Kill the UI:** `pyxis-sysd` MUST `SIGKILL` `pyxis-ui.service` through the systemd D-Bus API, whoever initiated. Process death, together with `init_on_free=1`, zeroes every page the UI held, including copies in-process zeroization cannot reach (e.g. the Dart heap). A torn vault write is then a crash covered by Vault Law 13.
   3. **Unmount:** remove every `LAW-03.4` vault exposure and every removable mount, then block every allowed USB storage device again (`LAW-03.7`).
   4. **Scratch:** unmount and recreate `/run/pyxis/scratch`.
   5. **Caches:** flush kernel caches (`vm.drop_caches=3`), after the unmounts so freed page cache is included.
   6. **Radios:** re-engage `rfkill block all`.
   7. **Restart:** `pyxis-ui.service` restarts to the Argon2id unlock screen.
4. **No IP Sockets in the UI:** `pyxis-ui.service` MUST restrict address families to `AF_UNIX AF_NETLINK`. The Vault laws' `127.0.0.1` loopback media server (WebKitGTK fallback and desktop `ffmpeg` thumbnailing) is therefore disabled on pyxisOS. Video MUST play only through the in-memory `libmpv` `mpv_stream_cb_add_ro` (`pyxis://`) path. If that path is unavailable, playback fails closed; it never falls back to loopback HTTP.

---

## LAW-06: Systemd Sandboxing Floor
1. **UI Service (`pyxis-ui.service`):** MUST declare `User=pyxis`, `Group=pyxis`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictSUIDSGID=yes`, and `RestrictAddressFamilies=AF_UNIX AF_NETLINK` (`LAW-05.4`). `ReadWritePaths=` MUST be limited to `/run/pyxis/scratch` and `/run/pyxis/vaults`.
2. **Daemon Service (`pyxis-sysd.service`):** MUST declare `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `RestrictSUIDSGID=yes`, `MemoryDenyWriteExecute=yes`, and a minimal `CapabilityBoundingSet=` restricted strictly to `CAP_SYS_ADMIN` (for `mount`/`umount`, and the systemd D-Bus privilege check used in `LAW-05.3`) and `CAP_NET_ADMIN` (for `rfkill`/`nftables`).

---

## LAW-07: Secret Hygiene & Automated Verification Gates
1. **No Derived `Debug` on Sensitive Types:** Structs or enums handling passphrases, keys, tokens, or raw IPC auth payloads MUST NOT use `#[derive(Debug)]`; any manual `fmt::Debug` implementation MUST redact secret fields as `"[REDACTED]"`.
2. **Zero Secret Logging:** `tracing` and `log` macros MUST NEVER emit passphrases, key material, vault headers, or decrypted filenames.
3. **Mandatory CI Gates:** Every PR or agent commit MUST pass `semgrep --config semgrep/pyxis-os.yaml --error`, the Vault law suites (`cargo test -p pyxis-core --lib laws::` and `cargo test -p pyxis-service --lib laws::`), and automated QEMU/OVMF runtime assertions (zero swap, zero core dumps, `nftables` drop counters, and `dm-verity` tamper boot halt).
4. **Combined OS × Vault Gate:** The QEMU suite MUST also assert, on the real image: (a) the Vault Law 13 crash-safety tests pass on a `LAW-03.4` vault exposure for every filesystem on the `rw` allowlist, including power-cut and device-removal mid-write; (b) panic lock leaves no `pyxis-ui` process, no vault exposure, and an empty `/run/pyxis/scratch`; (c) `pyxis-ui` cannot open an `AF_INET`/`AF_INET6` socket or write outside `/run/pyxis/scratch` and `/run/pyxis/vaults`.
