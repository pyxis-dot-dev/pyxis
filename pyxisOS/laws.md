# pyxisOS Architectural & Security Invariants (`laws.md`)

Every commit to `pyxisOS` (system daemon, initramfs hooks, `mkosi` image definitions, `systemd` units, and kiosk configs) MUST satisfy these invariants. A build that boots while violating any law is a failed build.

---

## LAW-01: Strict Privilege Separation & Typed IPC Boundary
1. **Unprivileged UI:** The Pyxis Flutter binary and `cage` Wayland compositor MUST execute under the dedicated unprivileged `pyxis` user and group (`uid >= 1000`). The `pyxis` user MUST NOT belong to `wheel`, `sudo`, `disk`, `storage`, or `adm`, and MUST NOT have `sudo` or Polkit elevation rules.
2. **Single Privileged Broker (`pyxis-sysd`):** All privileged operations (Wi-Fi via `iwd`, external block device inspection/mounting via `udisks2` or `mount(2)`, PipeWire audio routing, `systemd-logind` power/brightness, and panic lock) MUST flow exclusively through `pyxis-sysd`.
3. **Restricted Socket:** `pyxis-sysd` MUST expose only `/run/pyxis/sysd.sock` owned by `root:pyxis` with mode `0660`.
4. **Zero Shell Execution:** `pyxis-sysd` MUST NOT spawn interactive or non-interactive shells (`sh`, `bash`, `dash`, `zsh`) or pass user/IPC strings to `std::process::Command`.

---

## LAW-02: Zero Persistent Plaintext & Ephemeral Scratch
1. **No Swap:** Swap MUST be disabled at kernel boot (`noswap`), and `zram` or swapfile units MUST NOT exist in the image.
2. **RAM-Only Scratch:** `/tmp`, `/var/tmp`, and `/run/pyxis/scratch` MUST be mounted as `tmpfs` with `mode=0700,nosuid,nodev,noexec` and explicit size caps.
3. **Scratch Containment:** Decrypted media previews, archive extractions, PDF render caches, and thumbnail buffers MUST reside exclusively under `/run/pyxis/scratch` and unlink immediately on close.
4. **Core Dump Suppression:** Kernel and userspace core dumps MUST be disabled (`fs.suid_dumpable=0`, `ulimit -c 0`, `Storage=none` in `coredump.conf`).
5. **Memory Poisoning & Zeroization:** Kernel boot MUST enable `init_on_alloc=1` and `init_on_free=1`. Inside `pyxis-sysd` and `pyxis-core`, all passphrases, derived keys, and IPC credential buffers MUST be wrapped in `Zeroizing<T>` and zeroized on drop—including early-return error paths.

---

## LAW-03: Block Device & Mount Confinement
1. **No Host Auto-Mount:** Internal storage controllers (NVMe, SATA, eMMC) MUST NOT auto-mount during LiveUSB or unauthenticated boot states.
2. **Canonical Path Validation:** Before inspecting or mounting any removable block device, `pyxis-sysd` MUST canonicalize the device path, verify it resolves directly under `/dev/` as a block special file (`S_IFBLK`), and reject symlinks or path traversal (`..`).
3. **Mandatory Mount Flags:** Every removable media mount created by `pyxis-sysd` or `.mount` units MUST enforce `ro,nosuid,nodev,noexec` (or `rw,nosuid,nodev,noexec` only when explicitly exporting an encrypted vault archive) under `/run/pyxis/mounts/<validated-uuid>`.

---

## LAW-04: Immutable Root & Verified Boot Chain
1. **Signed UKI:** The kernel, initramfs, and hardened command line MUST be packaged into a Unified Kernel Image (`.efi`) signed with owner-controlled UEFI Secure Boot keys.
2. **Read-Only Verified Root:** The root filesystem MUST be immutable (`EROFS` or `SquashFS`) protected by a `dm-verity` Merkle root hash embedded in the signed UKI.
3. **Fail-Closed Verification:** Any `dm-verity` block mismatch MUST immediately panic or halt boot. Writable root overlays or emergency debug shells on verification failure are forbidden.
4. **LiveUSB Detach (`toram`):** LiveUSB boots MUST copy and verify the root image into RAM before mounting userspace and unmount the physical USB boot partition so the stick can be removed post-boot.

---

## LAW-05: Air-Gapped Network Default & Kiosk Isolation
1. **Radio & Egress Kill Default:** Boot MUST initialize with `rfkill block all` and a default-drop `nftables` policy (`policy drop` on `input`, `forward`, and `output`). Network interfaces and TLS 1.3 egress rules may open only when explicitly toggled inside an unlocked Pyxis session.
2. **Minimal Kiosk Surface:** `cage` MUST run without XWayland, clipboard persistence managers, or `xdg-desktop-portal` screen-capture/screencast backends.
3. **Panic Lock:** Triggering panic lock (hotkey or USB removal in LiveUSB mode) MUST zeroize active keys in `pyxis-core`, unmount and recreate `/run/pyxis/scratch`, flush kernel caches (`vm.drop_caches=3`), re-engage `rfkill block all`, and return to the Argon2id unlock screen.

---

## LAW-06: Systemd Sandboxing Floor
1. **UI Service (`pyxis-ui.service`):** MUST declare `User=pyxis`, `Group=pyxis`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, and `RestrictSUIDSGID=yes`.
2. **Daemon Service (`pyxis-sysd.service`):** MUST declare `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `RestrictSUIDSGID=yes`, `MemoryDenyWriteExecute=yes`, and a minimal `CapabilityBoundingSet=` restricted strictly to `CAP_SYS_ADMIN` (for `mount`/`umount`) and `CAP_NET_ADMIN` (for `rfkill`/`nftables`).

---

## LAW-07: Secret Hygiene & Automated Verification Gates
1. **No Derived `Debug` on Sensitive Types:** Structs or enums handling passphrases, keys, tokens, or raw IPC auth payloads MUST NOT use `#[derive(Debug)]`; any manual `fmt::Debug` implementation MUST redact secret fields as `"[REDACTED]"`.
2. **Zero Secret Logging:** `tracing` and `log` macros MUST NEVER emit passphrases, key material, vault headers, or decrypted filenames.
3. **Mandatory CI Gates:** Every PR or agent commit MUST pass `semgrep --config semgrep/pyxis-os.yaml --error` and automated QEMU/OVMF runtime assertions (zero swap, zero core dumps, `nftables` drop counters, and `dm-verity` tamper boot halt).
