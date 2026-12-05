# Quick unlock with biometrics (Android)

**Summary.** On Android you can let a fingerprint (or another *strong* biometric)
open a vault instead of typing the password, within strict rules you choose. The password is
still needed regularly: after a set time, after the vault was unused for a while, after a number
of quick unlocks, after failed fingerprints, after every restart of the phone, after a new
fingerprint is added, after a password change, and whenever you press "Lock and require
password". Quick unlock is **off by default**, needs the password to switch on, and is never
offered on a computer or in the CLI.

Status: implemented and tested with a fake key store (Rust) and a mocked app (browser tests), and
used on one phone, where it appears to work. The full "Phone checklist" at the end has not been run
systematically or on other phones.

## 1. What it costs (the trade-off)

Normally the only way to the vault's master key is your password through Argon2 (slow on purpose,
so guessing is expensive). With quick unlock on, there is a **second** way: the phone's secure
hardware (Android Keystore) keeps a key that unwraps a copy of the master key, and it only does
so after the phone's biometric sensor reports a strong match.

* The protection of that copy is the phone's biometric sensor, its Keystore hardware and Android
  itself, **not** your password. Someone who can make you touch the sensor (or fool it) gets in
  within the rules' limits.
* Every other copy of the vault (backups, a computer, a synced folder) is unaffected: the extra
  files are useless anywhere but this phone, in this installation of Pyxis.
* The rules limit how long and how often the password can be skipped. There is no "never ask"
  setting; the longest is 7 days.

The app says this in the "Turn on quick unlock" dialog before anything is stored.

## 2. Options considered (Android and Tauri, 2026)

| option | what it does | why (not) used |
| --- | --- | --- |
| `androidx.biometric` `BiometricPrompt` + `CryptoObject` | The system prompt; a successful match unlocks one operation of a Keystore key bound to it | **Used** (library 1.1.0, the latest stable; 1.4.0 is still alpha) |
| `BiometricPrompt` without `CryptoObject` | Only a "success" callback | Not used: a callback can be faked by anything that controls the process; a key operation can't |
| Keystore `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` (API 30+), `setUserAuthenticationValidityDurationSeconds(-1)` (API 28–29) | The key works for exactly one operation after each strong biometric match | **Used** ("auth per use") |
| `setInvalidatedByBiometricEnrollment(true)` | Adding a fingerprint (or removing all) permanently invalidates the key | **Used** |
| `setUnlockedDeviceRequired(true)` (API 28+) | The key can't be used while the phone is locked | **Used** |
| `setIsStrongBoxBacked(true)` (API 28+) | Key in a separate secure chip, if the phone has one | **Used when available**, else the TEE; the level is recorded; software-only keys are refused |
| `DEVICE_CREDENTIAL` (PIN/pattern as a fallback) | Lets the screen-lock PIN unlock the key | **Not used**: the phone PIN is often short and seen by others; "Use password" means the vault password |
| `BIOMETRIC_WEAK` (class 2, e.g. many face unlocks) | Weaker biometrics | **Not used**: Keystore keys can't be bound to them anyway |
| `tauri-plugin-biometric` 2.x (official) | `authenticate`, and `biometricCipher` since 2.5 | Not used: it is driven from JavaScript (secrets would pass through the web page), it opens its own Activity (that pauses Pyxis, which locks the vault), its status check accepts `BIOMETRIC_WEAK`, and it offers the device-credential fallback |
| `tauri-plugin-keystore` (third party, alpha) | Keystore storage for Tauri | Not used: alpha, a different key policy, one more dependency |

So Pyxis has its own small Kotlin plugin (`android-patches/QuickUnlockPlugin.kt`, added by
`apply-android-patches.sh`) that is called **only from Rust**; the web page can ask for "quick
unlock" but never sees a key, the IV or the wrapped data.

## 3. Design

### 3.1 Two layers

```text
master key ──XChaCha20-Poly1305(QUK)──▶ quick.gvq (on disk)
QUK (random 32 bytes) ──Keystore AES-256-GCM (fingerprint per use)──▶ quick.gvq (on disk)
```

Both files live in the app's private storage, `<app data>/quick/<vault id as 32 hex>/`, never in
the vault folder (which a sideloaded build may keep on shared storage, where another app could put
back an older `quick.gvs`). The folder is named by the vault id, so a moved vault keeps quick
unlock. Files that older builds wrote into a vault folder are deleted together with their Keystore
key on first sight; the user switches quick unlock on again.

* **QUK**: a random 32-byte "quick-unlock key", made when quick unlock is switched on. Rust wraps
  the master key with it (XChaCha20-Poly1305, random nonce).
* **Keystore key** `pyxis-quick-<enrollment id as 32 hex digits>`: AES-256-GCM, non-exportable,
  random IV chosen by the Keystore, bound to one strong-biometric match per use, invalidated by a
  biometric enrollment, unusable while the phone is locked. It wraps the QUK.
* Both layers use the same additional data (AAD): `"pyxis/v1/quick-unlock"` ‖ the file's first 55
  bytes (format version, vault algorithm, enrollment id, **SHA-256 of `vault.pxh`**, hardware
  level). Changing any of them makes both layers fail.
* Binding the header hash means a password change or rekey, by **any** Pyxis build or the CLI,
  makes `quick.gvq` stale; Pyxis notices before showing a prompt and switches quick unlock off.
* The "policy id" of the plan is the random **enrollment id**: it names the Keystore key and ties
  `quick.gvs` (the rules) to `quick.gvq`.

Byte layouts: [docs/FORMAT.md](FORMAT.md) section 8.

### 3.2 The rules (decided in Rust)

All decisions are in `crates/pyxis-app/src/quick/policy.rs`: a pure function
`decide(policy, marks, now, password_typed_in_this_process)`, tested without Android. Anything
unknown, unreadable or out of range means **password** (fail closed). The checks, in order:

| # | rule | choices | Strict | Balanced (default) | Relaxed |
| --- | --- | --- | --- | --- | --- |
| g | "Lock and require password" pressed | always | ✓ | ✓ | ✓ |
| c | Android's own biometric lockout | always | ✓ | ✓ | ✓ |
| d | the phone restarted (or the boot clock went back) | always | ✓ | ✓ | ✓ |
| e | Pyxis was closed or killed since the password | on/off | on | off | off |
| c | failed fingerprints in a row | 1, 2, 3, 5 | 3 | 3 | 3 |
| i | quick unlocks since the password | 5, 10, 25 | 5 | 10 | 25 |
| a | time since the password was typed | 1 h, 12 h, 24 h, 3 days, 7 days | 1 h | 24 h | 7 days |
| b | time unused (since the last unlock or lock) | 5 min, 15 min, 1 h, 4 h | 15 min | 1 h | 4 h |
| f | new fingerprint / all removed / screen lock removed | always (the Keystore key dies) | ✓ | ✓ | ✓ |
| h | password change or rekey | always (quick unlock is switched off) | ✓ | ✓ | ✓ |

"Custom" lets each choice be set separately. Every choice is from the lists above (Rust refuses
anything else); there is no "never".

* **Time** is measured with two clocks: `CLOCK_BOOTTIME` (monotonic, counts deep sleep, can't be
  changed by the user) and the wall clock. The elapsed time is the **larger** of the two, so moving
  the phone's clock back doesn't extend anything, and a monotonic clock that went back counts as a
  restart.
* **Restart** detection: the kernel's boot id (`/proc/sys/kernel/random/boot_id`) and Android's
  `Settings.Global.BOOT_COUNT`. If neither can be compared, a restart is assumed.
* **Loosening** the rules (any longer time, more tries or quick unlocks, or switching "after Pyxis
  was closed" off) needs the password; tightening doesn't.
* Typing the password (unlock, or switching quick unlock on) resets the counters and times.
* The **reason** for "password needed" is said in plain words above the password field, e.g.
  "Password needed: it's been more than 24 hours since you last typed it."

### 3.3 The state file

The counters and times change while the vault is **locked**, so they can't be encrypted with the
master key. `quick.gvs` is authenticated instead: HMAC-SHA256 with a second Keystore key
(`pyxis-quick-state`, non-exportable, no biometric needed). Editing the file (to reset the failure
count, say) makes the check fail, and a failed check switches quick unlock **off** (both files
and the Keystore key are deleted). Reads and writes of the state are serialized in the app.

### 3.4 Switching on, using, switching off

* **On** (Settings → "Quick unlock (biometrics)", vault open): type the vault password (Argon2 runs
  again; the open session is not enough), choose rules, then one fingerprint to seal the QUK. Any
  failure leaves nothing behind. Requires Android 9 (API 28) or later and a phone with a strong
  biometric enrolled and a secure screen lock.
* **Unlock**: the button "Unlock with fingerprint" shows only when `quick_status` says the rules
  allow it now. Optional: "Ask for the fingerprint as soon as the unlock screen opens" (off by
  default, once per visit). "Use password" in the prompt just returns to the password field.
* **Off**: "Turn off quick unlock" deletes `quick.gvq`, `quick.gvs` and the Keystore key. Pyxis has
  no in-app "delete vault"; uninstalling the app removes its Keystore keys, and switching quick
  unlock on again deletes keys left over from vaults that are gone.
* **Password change / rekey**: quick unlock is switched off (the user switches it on again). It is
  not silently re-sealed, because that would need a fingerprint in the middle of a password change.

### 3.5 Error codes

| code | meaning |
| --- | --- |
| `quick-unlock-unavailable` | not set up, no strong biometric, no secure screen lock, Android older than 9, or no secure hardware |
| `quick-unlock-expired` | a rule asks for the password now (the message says which) |
| `quick-unlock-invalidated` | the Keystore key is gone (new fingerprint, screen lock removed) or the vault's key file changed; quick unlock was switched off |
| `quick-unlock-failed` | the fingerprint didn't match (the failure count goes up), or the saved data failed its check (switched off) |
| `quick-unlock-lockout` | Android paused biometrics after too many tries; the password is needed |

## 4. Security analysis

### 4.1 What it protects against

* **A stolen locked phone**: the Keystore key can't be used while the phone is locked, and every
  use needs a fresh strong-biometric match checked by the secure hardware. Copying `quick.gvq`
  off the phone is useless: the Keystore key never leaves the hardware.
* **A copy of the vault folder** (backup, cloud, computer): the extra files only work with this
  phone's Keystore key; Pyxis also sets `allowBackup="false"`.
* **Time-based attacks** on the rules: changing the phone's clock doesn't extend the time (two
  clocks, larger wins); restarting the phone always requires the password.
* **Tampering with the rules file**: authenticated with a hardware key; a bad check switches
  quick unlock off.
* **A stale wrap after a password change or rekey**: the header hash in the AAD.
* **Brute force on the sensor**: Android's own lockout plus Pyxis's failure limit (1–5).
* **A malicious web page script** (XSS) can't get the key: it never reaches the page.

### 4.2 What it does NOT protect against

* **Coercion**: someone who can force a finger onto the sensor gets in, as long as the rules allow.
  Use "Lock and require password" (Settings) when that is a concern, or keep quick unlock off.
* **A rooted or compromised phone** (an attacker running code as root or as Pyxis):
  * can wait for you to unlock and read the master key from memory, exactly as without quick
    unlock;
  * can put back an **older genuine copy** of `quick.gvs` (a rollback: the HMAC still checks) to
    reset the counters and times. This needs write access to the app's private storage (root).
    Pyxis can't detect this without a hardware monotonic counter. It
    **can't** fake a restart check across a reboot, a new fingerprint, or the biometric match itself;
  * can call the Keystore key itself, but still only after a real biometric match (the hardware
    enforces it), so it needs your finger too;
  * a compromised TEE or StrongBox, or a broken biometric sensor stack, breaks everything here.
* **Weak screen-lock changes**: the Keystore key is destroyed when the secure screen lock is
  removed or biometrics change, but **not** when the PIN is merely changed to another PIN; Pyxis
  can't see that.
* **Memory hygiene**: the QUK and master key cross from Kotlin to Rust as hex strings; Kotlin wipes
  its byte arrays, Rust wipes its copies, but Java/JSON strings can't be wiped and stay until
  garbage collected.

## 5. Phone checklist

Run on a real phone (Android 9+, a fingerprint enrolled) with the debug APK:

1. Settings → "Quick unlock (biometrics)" appears only on the phone; it says "Off".
2. "Turn on quick unlock…": the trade-off text shows; a wrong password is refused without a
   fingerprint prompt; the right one shows the system prompt with "Use password"; after a match the
   status says "Quick unlock is on … Key kept in: TEE" (or StrongBox).
3. Lock, open the vault: "Unlock with fingerprint" shows; a match opens the vault; "Use password"
   returns quietly to the password field.
4. Wrong finger 3 times (Balanced): the prompt closes, the note says the fingerprint didn't match
   3 times; the button is gone until the password is typed.
5. Restart the phone: the note says the phone was restarted; the password works and re-enables the
   button.
6. Add a new fingerprint in Android settings: the next try says quick unlock was turned off.
7. Strict: close Pyxis from the recent-apps list and reopen: password needed.
8. Change the vault password: quick unlock is off afterwards.
9. "Lock and require password": the start screen says why; the button is gone until the password.
10. "Turn off quick unlock": the status says Off; `<app data>/quick/<vault id>/` is gone
    (`adb shell run-as …` on a debug build). The vault folder never holds `quick.gvq` or `quick.gvs`.
11. The fingerprint prompt doesn't lock the vault while switching on (no "Locked because Pyxis went
    to the background").
12. Set the phone's clock forward and back: the time rule isn't extended.

## 6. Files

* `crates/pyxis-core/src/quick.rs`: the `quick.gvq` format and the two-layer cryptography.
* `crates/pyxis-app/src/quick/`: `policy.rs` (rules), `state.rs` (`quick.gvs`), `flow.rs`
  (switch on/off, unlock), `keystore.rs` (the Keystore interface and the test fake), `clock.rs`,
  `android.rs` (the Kotlin bridge), `cmds.rs` (Tauri commands).
* `crates/pyxis-app/android-patches/QuickUnlockPlugin.kt`, `quick-unlock-permissions.xml`
  (`USE_BIOMETRIC` only; the library's `USE_FINGERPRINT` is removed).
* `crates/pyxis-app/ui/quickunlock.js`, `ui/quickui.js`: the page.
