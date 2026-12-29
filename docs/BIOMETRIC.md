# Quick unlock with biometrics (Android)

**Summary.** On Android (9+) you can let a fingerprint (or another *strong* biometric) open a vault
instead of typing the password, within strict rules you choose. The password is still required
regularly: after a set time, after the vault was unused for a while, after a number of quick
unlocks, after failed fingerprints, after every phone restart, after a new fingerprint is enrolled,
after a password change or rekey, and whenever you press **Lock & require password**. Quick unlock
is **off by default**, requires the password to switch on, and is never offered on desktop or in the
CLI.

The locked list of vaults ([THREAT_MODEL.md](THREAT_MODEL.md), "A password for the list of vaults") can
be opened with a fingerprint too. It has its own Keystore key and counters, always the **Balanced** rules,
and does not ask by itself. Everything below about a vault's password and header goes for the list's
password and `vaults.pxsf` then.

- Android rules & APK builds: [ANDROID.md](ANDROID.md)
- Desktop & CLI guide: [USER_GUIDE.md](USER_GUIDE.md)
- On-disk `PXQU` byte layout: [FORMAT.md](FORMAT.md) §8

Status: implemented and tested with a fake Keystore in Rust (`crates/pyxis-service`) and Flutter
widget/controller tests (`app/test/`), and exercised on one phone. The full
[Phone checklist](#5-phone-checklist) has not yet been run systematically across multiple devices.

---

## 1. What it costs (the trade-off)

Normally the only path to the vault's master key is your password through Argon2id. With quick
unlock enabled, there is a **second** path: Android Keystore hardware keeps a key that unwraps a
copy of the master key only after the biometric sensor reports a **strong** match.

- The protection of that local copy is the phone's biometric sensor, Keystore hardware, and Android
  itself—**not** your password. Someone who can force your finger onto the sensor (or fool it) gets
  in within the configured rule limits.
- Every other copy of the vault (backups, a computer, a synced folder) is unaffected: the quick
  unlock files live in app-private storage and are useless off this phone and installation.
- The rules bound how long and how often the password can be skipped. There is no "never ask"
  setting; the longest window is 7 days.

The Settings card states this trade-off before anything is stored.

---

## 2. Design choices (Android + Flutter + Rust JNI)

| Option | What it does | Why (not) used |
| --- | --- | --- |
| `androidx.biometric` `BiometricPrompt` + `CryptoObject` | System prompt where a strong match unlocks one operation of a bound Keystore key | **Used** (`androidx.biometric:biometric:1.1.0`) |
| `BiometricPrompt` without `CryptoObject` | Only a boolean "success" callback | **Not used:** callbacks can be bypassed in-process; a hardware-bound cipher operation cannot |
| `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` (API 30+) / `setUserAuthenticationValidityDurationSeconds(-1)` (API 28–29) | Key works for exactly one operation per strong biometric match | **Used** ("auth per use") |
| `setInvalidatedByBiometricEnrollment(true)` | Adding a fingerprint (or removing all) permanently invalidates the key | **Used** |
| `setUnlockedDeviceRequired(true)` (API 28+) | Key cannot be used while the device is locked | **Used** |
| `setIsStrongBoxBacked(true)` (API 28+) | Key inside a dedicated secure element when available | **Used when available**, falling back to TEE; hardware level is recorded; software-only keys are refused |
| `DEVICE_CREDENTIAL` (PIN/pattern fallback) | Allows screen-lock PIN to unlock the key | **Not used:** device PINs are often short/observed; "Use password" always means the vault password |
| `BIOMETRIC_WEAK` (class 2, e.g. many face unlocks) | Weaker biometrics | **Not used:** cannot bind Keystore crypto keys |
| Dart/Flutter biometric plugins | Driven from Dart | **Not used:** wrapped keys and unwrapped secrets would pass through the Dart VM heap |

Pyxis owns its own small Kotlin plugin
(`app/android/app/src/main/kotlin/dev/pyxis/app/QuickUnlockPlugin.kt`) invoked **directly from Rust
over JNI** (`crates/pyxis-ffi/src/android_jni.rs`). Flutter only triggers the operation and receives
status DTOs—neither the master key nor the intermediate quick-unlock key (QUK) ever enters Dart.

---

## 3. Architecture

### 3.1 Two cryptographic layers

```text
master key ──XChaCha20-Poly1305(QUK)──▶ quick.gvq (app-private storage)
QUK (random 32 bytes) ──Keystore AES-256-GCM (strong biometric per use)──▶ quick.gvq
```

Both files live in app-private storage (`<app data>/quick/<vault id as 32 hex>/`), never inside the
vault folder (which a sideload build may keep on shared storage). Naming by vault id lets a moved
vault retain quick unlock. Legacy files left inside a vault folder by older builds are deleted along
with their Keystore key on first sight.

- **QUK:** a fresh random 32-byte quick-unlock key generated on enable; Rust wraps the master key
  with XChaCha20-Poly1305 (random 24-byte nonce).
- **Keystore key** `pyxis-quick-<enrollment id as 32 hex>`: non-exportable AES-256-GCM key bound to
  one strong biometric match per use, invalidated on enrollment changes, unusable while locked.
- **Shared AAD:** `"pyxis/v1/quick-unlock"` ‖ bytes `0..55` (format version, vault algorithm,
  enrollment id, **SHA-256 of `vault.pxh`**, hardware level). Changing any field breaks both layers.
- Binding the `vault.pxh` hash guarantees that a password change or rekey by **any** Pyxis build or
  the CLI immediately invalidates `quick.gvq`.

Byte layouts: [FORMAT.md](FORMAT.md) §8.

### 3.2 Policy rules (decided in Rust)

All decisions live in `crates/pyxis-service/src/quick/policy.rs`: a pure function
`decide(policy, marks, now, password_typed_in_this_process)`, unit-tested on desktop. Anything
unknown, unreadable, or out of range fails closed (**password required**):

| Rule | Allowed choices | Strict | Balanced *(default)* | Relaxed |
| --- | --- | --- | --- | --- |
| **Lock & require password** pressed | always | ✓ | ✓ | ✓ |
| Android biometric lockout | always | ✓ | ✓ | ✓ |
| Phone restarted (or boot clock regressed) | always | ✓ | ✓ | ✓ |
| Pyxis closed/killed since last password | on / off | on | off | off |
| Consecutive failed matches | 1, 2, 3, 5 | 3 | 3 | 3 |
| Quick unlocks since last password | 5, 10, 25 | 5 | 10 | 25 |
| Time since password was typed | 1 h, 12 h, 24 h, 3 d, 7 d | 1 h | 24 h | 7 d |
| Time unused (since last unlock or lock) | 5 m, 15 m, 1 h, 4 h | 15 min | 1 h | 4 h |
| New fingerprint / screen lock removed | always (Keystore key dies) | ✓ | ✓ | ✓ |
| Password change or rekey | always (turns off) | ✓ | ✓ | ✓ |

*(Rust's `Policy` supports any combination from the allowed choices; the Flutter Settings screen
exposes the three presets: **Strict**, **Balanced (recommended)**, and **Relaxed**.)*

- **Dual clocks:** `CLOCK_BOOTTIME` (monotonic, counts deep sleep) and wall clock; the **larger**
  elapsed duration wins, so setting the system clock backward never extends a window, and a
  monotonic regression counts as a restart.
- **Restart detection:** `/proc/sys/kernel/random/boot_id` and Android `Settings.Global.BOOT_COUNT`.
  If neither can be compared, a restart is assumed.
- **Loosening vs. tightening:** Loosening rules requires typing the password; tightening does not.
- **Plain-language reasons:** When the password is required, the unlock screen explains why (e.g.,
  *"Password needed: it's been more than 24 hours since you last typed it."*).

### 3.3 The authenticated state file (`quick.gvs`)

Counters and timestamps update while the vault is **locked**, so `quick.gvs` is authenticated with
HMAC-SHA256 under a second non-exportable Keystore key (`pyxis-quick-state`, no biometric required).
Any bit flip, JSON tampering, or failed persistence check fails closed and disables quick unlock.

### 3.4 Switching on, using, switching off

- **Enable** (**Settings & Security → Quick unlock with biometrics**, vault open): enter the vault
  password (Argon2id runs again), pick a preset (**Strict**, **Balanced (recommended)**, **Relaxed**)
  and **Prompt automatically on unlock screen** (defaults to **on**), then confirm with one strong
  biometric match. Any failure leaves nothing behind.
- **Unlock:** **Quick unlock with biometrics** appears on the unlock screen only when `quick_status`
  permits it. Choosing "Use password" returns to the password field.
- **Lock & require password:** Button in Settings (and locks fail-closed even if marking state fails).
- **Disable:** **Turn off quick unlock** deletes `quick.gvq`, `quick.gvs`, and the Keystore key.
- **Password change / rekey:** Automatically disables quick unlock; re-enable it afterward if desired.

### 3.5 Error codes

| Code | Meaning |
| --- | --- |
| `quick-unlock-unavailable` | Not enabled, no strong biometric, no secure screen lock, Android < 9, or software-only Keystore |
| `quick-unlock-expired` | A policy rule requires the password now (message explains which) |
| `quick-unlock-invalidated` | Keystore key invalidated (biometric/lock change) or `vault.pxh` changed; quick unlock disabled |
| `quick-unlock-failed` | Biometric mismatch (failure count incremented) or state/blob verification failed (disabled) |
| `quick-unlock-lockout` | Android biometric lockout active; password required |

---

## 4. Security analysis

### 4.1 Protects against

- **Stolen locked phone:** Keystore key is unusable while locked and requires a fresh strong
  biometric match per use; copying `quick.gvq` off the phone is useless.
- **Vault backups/copies:** `quick.gvq` only works with this device's Keystore key; `allowBackup` is
  disabled.
- **Clock manipulation & state tampering:** Dual-clock checks and HMAC-SHA256 state verification
  fail closed.
- **Stale wrap after `passwd` / `rekey`:** Caught via the `vault.pxh` SHA-256 hash in AAD.
- **Dart VM / UI heap exposure:** Secrets stay on the direct Rust ↔ Kotlin JNI path and never enter
  Dart.

### 4.2 Does NOT protect against

- **Coercion:** Someone who can force your finger onto the sensor can unlock within policy limits.
  Use **Lock & require password** when that is a concern, or keep quick unlock off.
- **Rooted or compromised device:** Root can read memory after unlock or roll `quick.gvs` back to an
  older genuine copy (valid HMAC, resetting counters/times—though it still cannot bypass a real
  biometric match, a reboot, or a newly enrolled fingerprint). Compromised TEE/StrongBox hardware is
  out of scope.
- **PIN-to-PIN changes:** Removing the screen lock invalidates the Keystore key, but changing one
  PIN to another does not.
- **JNI string lifetime:** Hex strings crossing Kotlin ↔ Rust JNI stay in JVM memory until garbage
  collected (Kotlin wipes its byte arrays and Rust wipes its `Zeroizing` buffers).

---

## 5. Phone checklist

Run on a real Android 9+ device with a strong biometric enrolled using a debug APK:

1. **Settings & Security → Quick unlock with biometrics** appears only on Android and starts **Off**.
2. Wrong vault password is refused without showing a biometric prompt; right password shows the
   system prompt with "Use password", and after a match shows `TEE` or `StrongBox`.
3. Lock and reopen: **Quick unlock with biometrics** unlocks on match; "Use password" returns to the
   password field.
4. Wrong finger 3 times (Balanced): prompt closes, message reports 3 failures, and the button hides
   until the password is typed.
5. Restart phone: unlock screen notes restart and requires password; password re-enables quick unlock.
6. Enroll a new fingerprint in Android Settings: next attempt disables quick unlock.
7. Strict preset: swipe Pyxis away from recents and reopen → password required.
8. Change vault password → quick unlock is automatically turned off.
9. **Lock & require password** → unlock screen explains why and hides the biometric button.
10. **Turn off quick unlock** → `<app data>/quick/<vault id>/` is removed (`adb shell run-as …`).
11. The biometric prompt while enabling does not trigger background lock.
12. Moving the phone's clock backward does not extend the time limit.

---

## 6. Files

- `crates/pyxis-core/src/quick.rs` — `PXQU` (`quick.gvq`) format and two-layer cryptography.
- `crates/pyxis-service/src/quick/` — `mod.rs`, `policy.rs` (rules), `state.rs` (`quick.gvs` HMAC
  state), `flow.rs` (enable/unlock/disable), `keystore.rs` (trait + fake for tests), `clock.rs`.
- `crates/pyxis-ffi/src/android_jni.rs` & `crates/pyxis-ffi/src/api.rs` — Direct Rust ↔ Kotlin JNI
  bridge and FFI status/command surface.
- `app/android/app/src/main/kotlin/dev/pyxis/app/QuickUnlockPlugin.kt` &
  `app/android/app/src/main/AndroidManifest.xml` — Android Keystore / `BiometricPrompt` plugin and
  `USE_BIOMETRIC` permission (`USE_FINGERPRINT` removed).
- `app/lib/features/settings/settings_screen.dart` & `app/lib/features/auth/auth_screens.dart` —
  Flutter Settings card and Unlock screen UI.
