# pyxisOS Hard Rules for All AI Agents

1. Read `pyxisOS/laws.md` before writing or editing any file.
2. Never weaken security to fix a boot or permission error:
   - Do NOT add `pyxis` to `wheel`, `sudo`, `disk`, or `storage`.
   - Do NOT create Polkit rules granting privileges to `pyxis`.
   - Do NOT set `ProtectSystem=false`, `NoNewPrivileges=no`, or `MemoryDenyWriteExecute=no`.
   - Do NOT remove `noexec,nosuid,nodev` from any mount or `tmpfs`.
   - Do NOT add writable fallbacks when `dm-verity` fails.
3. Never spawn shells (`sh`, `bash`) or use `std::process::Command` with user/IPC strings in `pyxis-sysd`.
4. Never put `#[derive(Debug)]` on structs holding passphrases, keys, or tokens.
5. After every change, run:
   `semgrep scan --config semgrep/pyxis-os.yaml --error --strict pyxis-sysd/ systemd/ mkosi/`