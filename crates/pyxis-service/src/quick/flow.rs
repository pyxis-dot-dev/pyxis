//! Quick unlock, step by step: switch on, unlock, record events, switch off.
//! Plain functions over a [`Place`] (the vault folder and the app-private
//! folder holding quick unlock's files), the Keystore trait and the time,
//! so all of it runs in the tests (fake Keystore, temp folders).
//!
//! Fail closed everywhere: a missing, damaged or mismatched file, a state
//! that doesn't verify, a vault.pxh that changed, a Keystore key that is
//! gone: quick unlock is switched OFF (both files and the Keystore key are
//! deleted) and the password is needed. Nothing here ever unlocks without
//! the Keystore releasing the quick-unlock key after a fingerprint.

use super::keystore::{Keystore, KsError, Prompted, Sealed};
use super::policy::{Decision, Marks, Now, Policy, Reason, Sticky, remaining_label};
use super::state::{self, QuickState, StateError};
use super::to_hex;
use crate::AppError;
use pyxis_core::problem::Problem;
use pyxis_core::quick::{self, QUICK_FILE, QUICK_STATE_FILE, QuickBinding, QuickBlob, QuickError};
use pyxis_core::single_file;
use pyxis_core::store::{self, HEADER_FILE};
use pyxis_core::vault::VaultKey;
use serde::Serialize;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

/// Prefix of every quick-unlock Keystore alias ("pyxis-quick-<32 hex>").
pub const ALIAS_PREFIX: &str = "pyxis-quick-";

pub fn alias_for(enrollment: &[u8; quick::ENROLLMENT_LEN]) -> String {
    format!("{ALIAS_PREFIX}{}", to_hex(enrollment))
}

/// What quick unlock opens. Only the first bytes of it are read here, which
/// change with its password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opens {
    /// The vault in this folder (`vault.pxh`).
    Vault(PathBuf),
    /// The locked list of vaults, this file (`list_lock`).
    List(PathBuf),
}

/// Where quick unlock keeps its files for one vault: `quick.gvq` and
/// `quick.gvs` live in app-private storage (`<app data>/quick/<vault id>/`),
/// never in the vault folder, which can be shared storage where another
/// app could put back an older copy of the counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub opens: Opens,
    /// The app-private folder for its quick-unlock files.
    pub files: PathBuf,
}

impl Place {
    /// `root` is the app-private quick-unlock folder. The vault id comes
    /// from `vault.pxh`, so a moved vault keeps its quick unlock and a
    /// rekey (same id, new header) is still noticed.
    pub fn new(root: &Path, vault: &Path) -> Result<Place, AppError> {
        let header = store::read_header(vault).map_err(AppError::of)?;
        Ok(Place {
            opens: Opens::Vault(vault.to_path_buf()),
            files: root.join(to_hex(&header.container().vault_id)),
        })
    }

    /// For the list of vaults in `file`. No vault id is "list".
    pub fn of_list(root: &Path, file: &Path) -> Place {
        Place {
            opens: Opens::List(file.to_path_buf()),
            files: root.join("list"),
        }
    }

    /// Quick unlock is (or was, before the move to app storage) set up.
    pub fn is_set_up(&self) -> bool {
        self.files.join(QUICK_FILE).exists() || legacy::present(&self.opens)
    }
}

/// TEMPORARY: earlier builds kept `quick.gvq` and `quick.gvs` in the vault
/// folder. They are not moved (a copy there may already have been rolled
/// back): they are deleted with their Keystore key, and quick unlock has
/// to be switched on again. Remove once no such files remain.
mod legacy {
    use super::*;

    pub(super) fn present(opens: &Opens) -> bool {
        let Opens::Vault(vault) = opens else {
            return false;
        };
        vault.join(QUICK_FILE).exists() || vault.join(QUICK_STATE_FILE).exists()
    }

    /// Deletes the old files and their Keystore key. True if there were any.
    pub(super) fn remove_all(opens: &Opens, ks: &dyn Keystore) -> bool {
        let Opens::Vault(vault) = opens else {
            return false;
        };
        if !present(opens) {
            return false;
        }
        if let Ok(Some(bytes)) = read_optional(vault, QUICK_FILE, quick::QUICK_LEN)
            && let Ok(blob) = QuickBlob::from_bytes(&bytes)
        {
            ks.delete(&alias_for(&blob.binding.enrollment));
        }
        remove(vault, QUICK_FILE);
        remove(vault, QUICK_STATE_FILE);
        true
    }
}

/// Why quick unlock was switched off by Pyxis itself (shown once).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnedOff {
    /// The phone's fingerprints / screen lock changed (Keystore key invalid).
    Invalidated,
    /// The state file or quick.gvq didn't verify (damaged or edited).
    Damaged,
    /// The password changed or the vault was rekeyed.
    PasswordChanged,
    /// An update moved quick unlock's files out of the vault folder.
    Updated,
}

impl TurnedOff {
    pub fn message(self) -> &'static str {
        match self {
            TurnedOff::Invalidated => {
                "Quick unlock was turned off: the phone's fingerprints or screen lock changed. \
                 Turn it on again in Settings after unlocking with the password."
            }
            TurnedOff::Damaged => {
                "Quick unlock was turned off: its saved data couldn't be verified (damaged or \
                 changed). Turn it on again in Settings after unlocking with the password."
            }
            TurnedOff::PasswordChanged => {
                "Quick unlock was turned off because the password or key changed. Turn \
                 it on again in Settings."
            }
            TurnedOff::Updated => {
                "Quick unlock was turned off by an app update. Turn it on again in Settings \
                 after unlocking with the password."
            }
        }
    }
}

/// What the page shows (unlock screen and Settings). No secrets.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    /// Quick unlock is set up for this vault.
    pub enabled: bool,
    /// The fingerprint button may be shown now.
    pub allowed: bool,
    /// Show the prompt at once when the unlock screen opens.
    pub auto_prompt: bool,
    /// When not allowed: the rule ("since-password", "idle", ...).
    pub reason: Option<&'static str>,
    /// The plain-language line ("Password needed: ...") or a status line.
    pub message: String,
    pub policy: Option<Policy>,
    /// "strict" / "balanced" / "relaxed" / "custom".
    pub preset: Option<&'static str>,
    /// "TEE" or "StrongBox".
    pub key_level: Option<&'static str>,
    /// Why Pyxis switched it off just now, if it did.
    pub turned_off: Option<&'static str>,
}

impl Status {
    pub fn off(turned_off: Option<TurnedOff>) -> Status {
        Status {
            enabled: false,
            allowed: false,
            auto_prompt: false,
            reason: None,
            message: turned_off
                .map(|t| t.message().to_string())
                .unwrap_or_default(),
            policy: None,
            preset: None,
            key_level: None,
            turned_off: turned_off.map(TurnedOff::message),
        }
    }
}

fn read_optional(dir: &Path, name: &str, max_len: usize) -> Result<Option<Vec<u8>>, AppError> {
    let file = match fs::File::open(dir.join(name)) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(AppError::of(e)),
    };
    let meta = file.metadata().map_err(AppError::of)?;
    if meta.len() > max_len as u64 {
        return Err(AppError::with(
            Problem::QuickUnlockFailed,
            "Quick unlock file is oversize.",
        ));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_len));
    file.take((max_len as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(AppError::of)?;
    if buf.len() > max_len {
        return Err(AppError::with(
            Problem::QuickUnlockFailed,
            "Quick unlock file is oversize.",
        ));
    }
    Ok(Some(buf))
}

fn header_bytes(opens: &Opens) -> Result<Vec<u8>, AppError> {
    match opens {
        Opens::Vault(dir) => store::read_header_bytes(&dir.join(HEADER_FILE)).map_err(AppError::of),
        Opens::List(file) => {
            let mut prefix = vec![0; single_file::PREFIX_LEN];
            let mut file = fs::File::open(file).map_err(AppError::of)?;
            file.read_exact(&mut prefix).map_err(AppError::of)?;
            Ok(prefix)
        }
    }
}

/// Both files, verified against each other. `Ok(None)` = not set up.
/// `Err(TurnedOff)` = present but unusable (the caller switches it off).
fn load(p: &Place, ks: &dyn Keystore) -> Result<Option<(QuickBlob, QuickState)>, TurnedOff> {
    if legacy::remove_all(&p.opens, ks) {
        return Err(TurnedOff::Updated);
    }
    let blob = match read_optional(&p.files, QUICK_FILE, quick::QUICK_LEN) {
        Ok(None) => return Ok(None),
        Ok(Some(b)) => QuickBlob::from_bytes(&b).map_err(|_| TurnedOff::Damaged)?,
        Err(_) => return Err(TurnedOff::Damaged),
    };
    let state = match read_optional(&p.files, QUICK_STATE_FILE, state::MAX_STATE_LEN) {
        Ok(Some(b)) => state::decode(&b, ks).map_err(|e| match e {
            // The MAC key itself is gone: the Keystore was reset.
            StateError::Keystore(KsError::Invalidated) => TurnedOff::Invalidated,
            _ => TurnedOff::Damaged,
        })?,
        _ => return Err(TurnedOff::Damaged),
    };
    if state.enrollment != blob.binding.enrollment {
        return Err(TurnedOff::Damaged);
    }
    match header_bytes(&p.opens) {
        Ok(h) if blob.matches_header(&h) => Ok(Some((blob, state))),
        _ => Err(TurnedOff::PasswordChanged),
    }
}

fn save_state(p: &Place, s: &QuickState, ks: &dyn Keystore) -> Result<(), AppError> {
    let bytes = state::encode(s, ks).map_err(|e| {
        AppError::with(
            Problem::QuickUnlockFailed,
            format!("Couldn't save quick unlock's state ({e:?})."),
        )
    })?;
    store::write_file_atomic(&p.files, QUICK_STATE_FILE, &bytes).map_err(AppError::of)
}

fn remove(dir: &Path, name: &str) {
    match fs::remove_file(dir.join(name)) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        // Can't delete: overwrite it with nothing usable instead.
        Err(_) => {
            let _ = fs::write(dir.join(name), b"");
        }
    }
}

/// Switches quick unlock off for this vault: the Keystore key (from the
/// blob's enrollment id, if readable) and both files go.
pub fn disable(p: &Place, ks: &dyn Keystore) {
    legacy::remove_all(&p.opens, ks);
    if let Ok(Some(bytes)) = read_optional(&p.files, QUICK_FILE, quick::QUICK_LEN)
        && let Ok(blob) = QuickBlob::from_bytes(&bytes)
    {
        ks.delete(&alias_for(&blob.binding.enrollment));
    }
    remove(&p.files, QUICK_FILE);
    remove(&p.files, QUICK_STATE_FILE);
    let _ = fs::remove_dir(&p.files);
}

/// The Keystore alias in one app-private quick-unlock folder (for
/// `Keystore::purge`).
pub fn alias_in(files: &Path) -> Option<String> {
    let bytes = read_optional(files, QUICK_FILE, quick::QUICK_LEN).ok()??;
    QuickBlob::from_bytes(&bytes)
        .ok()
        .map(|b| alias_for(&b.binding.enrollment))
}

fn allowed_line(policy: &Policy, d: Decision) -> String {
    match d {
        Decision::Allowed {
            password_due_ms,
            idle_due_ms,
            unlocks_left,
            ..
        } => format!(
            "Quick unlock is on. The password is needed again in {} at the latest, after {} \
             without use, or after {} more quick unlock{}.",
            remaining_label(password_due_ms),
            remaining_label(idle_due_ms),
            unlocks_left,
            if unlocks_left == 1 { "" } else { "s" }
        ),
        Decision::Password(r) => r.message(policy),
    }
}

/// The status for the page. Unusable files are cleaned up here (fail
/// closed), and `turned_off` says why.
pub fn status(p: &Place, ks: &dyn Keystore, now: &Now, password_here: bool) -> Status {
    let (blob, st) = match load(p, ks) {
        Ok(None) => return Status::off(None),
        Ok(Some(pair)) => pair,
        Err(why) => {
            disable(p, ks);
            return Status::off(Some(why));
        }
    };
    let decision = super::policy::decide(&st.policy, &st.marks, now, password_here);
    let device = ks.device();
    let (allowed, reason, message) = match decision {
        Decision::Allowed { .. } if !device.ok() => (
            false,
            Some("device"),
            format!("Password needed: {}", device.why_not()),
        ),
        Decision::Allowed { .. } => (true, None, allowed_line(&st.policy, decision)),
        Decision::Password(r) => (false, Some(r.code()), r.message(&st.policy)),
    };
    Status {
        enabled: true,
        allowed,
        auto_prompt: st.auto_prompt,
        reason,
        message,
        policy: Some(st.policy),
        preset: Some(st.policy.preset_name()),
        key_level: Some(blob.binding.level.name()),
        turned_off: None,
    }
}

fn unavailable(message: impl Into<String>) -> AppError {
    AppError::with(Problem::QuickUnlockUnavailable, message)
}

fn turned_off_error(why: TurnedOff) -> AppError {
    let problem = match why {
        TurnedOff::Damaged => Problem::QuickUnlockFailed,
        _ => Problem::QuickUnlockInvalidated,
    };
    AppError::with(problem, why.message())
}

/// Switches quick unlock on. `key` must come from the password JUST typed
/// (the caller ran Argon2 on it). Replaces an earlier setup. On any
/// failure nothing is left behind (no file, no Keystore key).
#[allow(clippy::too_many_arguments)]
pub fn enable(
    p: &Place,
    key: &VaultKey,
    ks: &dyn Keystore,
    policy: Policy,
    auto_prompt: bool,
    now: &Now,
    keep_aliases: &[String],
) -> Result<(), AppError> {
    if !policy.is_valid() {
        return Err(AppError::with(
            Problem::InvalidInput,
            "Those quick-unlock rules aren't allowed.",
        ));
    }
    let device = ks.device();
    if !device.ok() {
        return Err(unavailable(device.why_not()));
    }
    disable(p, ks);
    // Keys of vaults that no longer exist (or of earlier setups).
    ks.purge(keep_aliases);
    let enrollment = quick::new_enrollment();
    let alias = alias_for(&enrollment);
    let result = (|| {
        let level = ks.create_key(&alias).map_err(|e| match e {
            KsError::Insecure => unavailable(
                "This phone can't keep the key in secure hardware, so quick unlock isn't offered.",
            ),
            other => unavailable(format!("The phone's key store refused ({other:?}).")),
        })?;
        let header = header_bytes(&p.opens)?;
        let binding = QuickBinding {
            algorithm: key.algorithm(),
            enrollment,
            header_hash: quick::header_hash(&header),
            level,
        };
        let quk = quick::new_quk();
        let Prompted { result, .. } = ks.seal(&alias, &binding.aad(), &quk);
        let sealed = result.map_err(prompt_error)?;
        let blob = QuickBlob::seal(key, binding, &quk, sealed.iv, sealed.sealed)
            .map_err(|e| AppError::with(Problem::QuickUnlockFailed, e.to_string()))?;
        fs::create_dir_all(&p.files).map_err(AppError::of)?;
        store::write_file_atomic(&p.files, QUICK_FILE, &blob.to_bytes()).map_err(AppError::of)?;
        let st = QuickState {
            enrollment,
            policy,
            auto_prompt,
            // Typing the password to switch it on counts as typing it.
            marks: Marks::after_password(&Now {
                at: now.at,
                boot: super::policy::Boot {
                    boot_id: now.boot.boot_id.clone(),
                    boot_count: now.boot.boot_count.or(device.boot_count),
                },
            }),
        };
        save_state(p, &st, ks)
    })();
    if result.is_err() {
        ks.delete(&alias);
        remove(&p.files, QUICK_FILE);
        remove(&p.files, QUICK_STATE_FILE);
        let _ = fs::remove_dir(&p.files);
    }
    result
}

fn prompt_error(e: KsError) -> AppError {
    match e {
        KsError::Cancelled => AppError::with(Problem::Cancelled, "Cancelled."),
        KsError::Failed => {
            AppError::with(Problem::QuickUnlockFailed, "The fingerprint didn't match.")
        }
        KsError::Lockout => AppError::with(
            Problem::QuickUnlockLockout,
            Problem::QuickUnlockLockout.message(),
        ),
        KsError::Invalidated => turned_off_error(TurnedOff::Invalidated),
        KsError::Damaged => turned_off_error(TurnedOff::Damaged),
        KsError::Insecure => unavailable("The key isn't in secure hardware."),
        KsError::Unavailable(code) => {
            let mut e = unavailable(Problem::QuickUnlockUnavailable.message());
            e.detail = code;
            e
        }
    }
}

/// Unlocks with the fingerprint, if the rules allow it now. Every outcome
/// is recorded in the state file BEFORE returning (a success that can't be
/// recorded is not a success: the count must not be bypassable).
pub fn unlock(
    p: &Place,
    ks: &dyn Keystore,
    now: &Now,
    password_here: bool,
) -> Result<VaultKey, AppError> {
    let (blob, mut st) = match load(p, ks) {
        Ok(None) => return Err(unavailable("Quick unlock isn't on here.")),
        Ok(Some(pair)) => pair,
        Err(why) => {
            disable(p, ks);
            return Err(turned_off_error(why));
        }
    };
    let tries_left = match super::policy::decide(&st.policy, &st.marks, now, password_here) {
        Decision::Password(reason) => {
            let mut e = AppError::with(Problem::QuickUnlockExpired, reason.message(&st.policy));
            e.detail = reason.code().into();
            return Err(e);
        }
        Decision::Allowed { tries_left, .. } => tries_left,
    };
    let device = ks.device();
    if !device.ok() {
        return Err(unavailable(device.why_not()));
    }
    let alias = alias_for(&blob.binding.enrollment);
    let sealed = Sealed {
        iv: blob.keystore_iv,
        sealed: blob.keystore_sealed,
    };
    let Prompted { result, failures } = ks.open(&alias, &blob.binding.aad(), &sealed, tries_left);
    st.marks.failures = st.marks.failures.saturating_add(failures);
    match result {
        Ok(quk) => {
            let header = header_bytes(&p.opens)?;
            match blob.open(&quk, &header) {
                Ok(key) => {
                    st.marks.failures = 0;
                    st.marks.quick_count = st.marks.quick_count.saturating_add(1);
                    st.marks.last_used = now.at;
                    save_state(p, &st, ks)?;
                    Ok(key)
                }
                Err(QuickError::StaleHeader) => {
                    disable(p, ks);
                    Err(turned_off_error(TurnedOff::PasswordChanged))
                }
                Err(_) => {
                    disable(p, ks);
                    Err(turned_off_error(TurnedOff::Damaged))
                }
            }
        }
        Err(KsError::Invalidated) => {
            disable(p, ks);
            Err(turned_off_error(TurnedOff::Invalidated))
        }
        Err(KsError::Damaged) => {
            disable(p, ks);
            Err(turned_off_error(TurnedOff::Damaged))
        }
        Err(KsError::Lockout) => {
            st.marks.sticky = Some(Sticky::Lockout);
            save_state(p, &st, ks)?;
            Err(prompt_error(KsError::Lockout))
        }
        Err(e) => {
            save_state(p, &st, ks)?;
            let mut err = prompt_error(e);
            if st.marks.failures >= st.policy.max_failures {
                err = AppError::with(
                    Problem::QuickUnlockFailed,
                    Reason::Failures.message(&st.policy),
                );
                err.hint = "Unlock with the password. Quick unlock works again afterwards.".into();
            }
            Err(err)
        }
    }
}

/// After a PASSWORD unlock: fresh marks (time, counts, sticky marks), same
/// rules. Nothing to do if quick unlock is off; unusable files are removed.
pub fn password_typed(p: &Place, ks: &dyn Keystore, now: &Now) -> Result<(), AppError> {
    match load(p, ks) {
        Ok(None) => Ok(()),
        Ok(Some((_, mut st))) => {
            st.marks = Marks::after_password(now);
            save_state(p, &st, ks)
        }
        Err(_) => {
            disable(p, ks);
            Ok(())
        }
    }
}

/// On lock: the idle time counts from now.
pub fn used(p: &Place, ks: &dyn Keystore, now: &Now) -> Result<(), AppError> {
    if let Ok(Some((_, mut st))) = load(p, ks) {
        // Never move "last used" backwards (or into another boot).
        if st.marks.boot.same_as(&now.boot) && now.at.mono_ms >= st.marks.last_used.mono_ms {
            st.marks.last_used = now.at;
            return save_state(p, &st, ks);
        }
    }
    Ok(())
}

/// "Lock and require password".
pub fn require_password(p: &Place, ks: &dyn Keystore) -> Result<(), AppError> {
    match load(p, ks) {
        Ok(Some((_, mut st))) => {
            st.marks.sticky = Some(Sticky::Manual);
            save_state(p, &st, ks)
        }
        Ok(None) => Ok(()),
        Err(_) => {
            disable(p, ks);
            Ok(())
        }
    }
}

/// The answer of `change_policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyChange {
    /// The new rules are looser: send them again with the password.
    pub needs_password: bool,
}

/// New rules (and the auto-prompt switch). Stricter rules apply at once;
/// looser ones only with `password_checked` (the caller verified the
/// password), which also counts as typing it.
pub fn change_policy(
    p: &Place,
    ks: &dyn Keystore,
    policy: Policy,
    auto_prompt: bool,
    password_checked: bool,
    now: &Now,
) -> Result<PolicyChange, AppError> {
    if !policy.is_valid() {
        return Err(AppError::with(
            Problem::InvalidInput,
            "Those quick-unlock rules aren't allowed.",
        ));
    }
    let (_, mut st) = match load(p, ks) {
        Ok(Some(pair)) => pair,
        Ok(None) => return Err(unavailable("Quick unlock isn't on here.")),
        Err(why) => {
            disable(p, ks);
            return Err(turned_off_error(why));
        }
    };
    // Switching the automatic prompt ON is not looser: the rules decide
    // the same way, it only saves a tap.
    if policy.loosens(&st.policy) && !password_checked {
        return Ok(PolicyChange {
            needs_password: true,
        });
    }
    st.policy = policy;
    st.auto_prompt = auto_prompt;
    if password_checked {
        st.marks = Marks::after_password(now);
    }
    save_state(p, &st, ks)?;
    Ok(PolicyChange {
        needs_password: false,
    })
}

#[cfg(test)]
mod tests;
