# Pyxis — Multi-Platform Public Repo & GitHub Release Handoff

## 1. Mission & Non-Negotiable Safety Rules
- **Goal:** Prepare this private repository to be safely made public on GitHub and publish an initial tagged release (`v0.1.0`) containing:
  1. Signed Android `.apk` (`pyxis-v0.1.0-android.apk`)
  2. Linux `AppImage` (`pyxis-v0.1.0-linux-x86_64.AppImage`)
  3. Windows release build (`pyxis-v0.1.0-windows-x86_64.zip` portable bundle or `pyxis-v0.1.0-windows-x86_64-setup.exe` installer)
  4. Combined `SHA256SUMS.txt`
- **Source of Truth:** Inspect the current repository on disk as-is. Do not assume outdated file paths, crate layouts, or build scripts.
- **Hard Human-in-the-Loop Gates (NEVER BYPASS):**
  1. **NEVER** flip repository visibility to `public` (`gh repo edit --visibility public`) without explicit human approval after Phase 3.
  2. **NEVER** push tags or run `gh release create` without explicit human approval.
  3. **NEVER** read, print, log, or stage signing keystores (`.jks`, `.keystore`, `key.properties`), `.env` files, or personal secrets.
  4. **NEVER** rewrite Git history (`git filter-repo`, `rebase`, force-push) automatically—report any findings and wait for human instructions.

---

## 2. Phase 1: Read-Only Repo & Git History Audit
Run these checks first and output a concise **Pre-Release Audit Report** before modifying any files:

1. **Repository & Build Layout:**
   - Check `git status`, `git branch -a`, `git tag`, and `git log -n 15 --oneline`.
   - Identify current Rust workspace/crates, Flutter/desktop build configs, existing packaging scripts, `laws.md`, and Semgrep configs.
2. **Full Git History Secret & Artifact Scan:**
   - If `gitleaks` is installed, run `gitleaks detect --verbose --redact` across all commits.
   - Inspect all historical file paths via `git log --all --full-history --pretty=format: --name-only | sort -u` and flag any committed binaries (`.apk`, `.aab`, `.exe`, `.dll`, `.so`, `.AppImage`), signing files (`.jks`, `.keystore`, `key.properties`), `.env` files, test vault files, or personal documents.
   - Check for hardcoded local paths (e.g., `/home/`, `C:\Users\`) or personal identifiers in tracked files.
3. **Commit Author Email Check:**
   - Run `git log --all --format="%ae" | sort -u` and report which email addresses appear in existing commits (note: historical commit emails are permanent unless history is rewritten).
4. **`.gitignore` Verification:**
   - Verify `.gitignore` excludes build outputs (`target/`, `build/`, `.dart_tool/`, `AppDir/`, `dist/`), signing files (`*.jks`, `*.keystore`, `key.properties`), release artifacts (`*.apk`, `*.aab`, `*.AppImage`, `*.exe`, `*.zip`, `SHA256SUMS.txt`), and local test vaults.

**STOP HERE** if any secrets, signing keys, or unwanted files exist in Git history, and present cleanup options to the user.

---

## 3. Phase 2: Open-Source Hygiene Files
Once Phase 1 is clean, prepare the minimal public-facing files (ask the user before choosing a license if `LICENSE` does not exist):

1. **`LICENSE`:** Verify a valid open-source license file exists in the repo root (e.g., MIT or Apache-2.0).
2. **`README.md`:** Write or update a clean, factual `README.md` containing:
   - What Pyxis does (local-first encrypted file/media vault for Linux, Windows, and Android) and the cryptographic primitives actually verified in the current codebase.
   - Clear disclaimer: solo hobby project provided as-is with no warranty or support guarantees.
   - Download & run instructions for all three release artifacts (`AppImage` `chmod +x`, Windows zip/installer, Android APK / Obtainium).
   - Minimal build-from-source instructions matching the current repo setup.
3. **`.github/FUNDING.yml` (Optional):** Ask the user if they want a passive sponsor button (`ko_fi:` or `github:`). Only create `.github/FUNDING.yml` if they provide a handle.

---

## 4. Phase 3: Verification & Multi-Platform Release Builds
1. **Run Existing Checks:** Execute the repository's existing test suite and static checks (`cargo test`, `flutter test`, Semgrep rules if configured) and confirm everything passes.
2. **Build & Package Release Artifacts (into a staging folder ignored by Git, e.g., `dist/`):**
   - **Android:** Locate the existing Android release build command and produce `dist/pyxis-v0.1.0-android.apk` without printing keystore credentials.
   - **Linux (`AppImage`):** Build `flutter build linux --release`, assemble `AppDir/` with the release bundle (`executable`, `lib/`, `data/`), a valid `AppRun` entrypoint, `.desktop` file, and icon, and package `dist/pyxis-v0.1.0-linux-x86_64.AppImage` via `appimagetool`.
   - **Windows (`.exe` / bundle):** Build `flutter build windows --release` (on Windows or via the repo's configured Windows build environment). Package the entire `build/windows/x64/runner/Release/` directory (including `pyxis.exe`, `flutter_windows.dll`, Rust FFI `.dll`, and `data/`) into `dist/pyxis-v0.1.0-windows-x86_64.zip`—or compile a single-file `dist/pyxis-v0.1.0-windows-x86_64-setup.exe` if Inno Setup (`iscc`) is available.
3. **Generate Combined Checksums:**
   - Run `cd dist && sha256sum pyxis-v0.1.0-* > SHA256SUMS.txt && sha256sum -c SHA256SUMS.txt` and verify all hashes pass.

---

## 5. Phase 4: Final Pre-Flight Check (Wait for User Go-Ahead)
Present a final checklist to the user confirming:
- [ ] Git history scan is clean and `.gitignore` blocks keystores, binaries, and staging folders.
- [ ] `LICENSE` and `README.md` are committed and ready to push.
- [ ] Local tests and static checks pass.
- [ ] All three release artifacts and `SHA256SUMS.txt` are built and verified in `dist/`.
- [ ] Exact commands ready to run upon user confirmation:
  - `git push origin main`
  - `gh repo edit --visibility public --accept-visibility-change-consequences`
  - `git tag -a v0.1.0 -m "Initial release"`
  - `git push origin v0.1.0`
  - `gh release create v0.1.0 dist/pyxis-v0.1.0-* dist/SHA256SUMS.txt --title "v0.1.0" --notes "Initial release for Linux (AppImage), Windows, and Android."`

**Do not execute the Phase 4 commands until the user explicitly confirms.**