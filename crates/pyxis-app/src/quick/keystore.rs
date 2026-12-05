//! The Android Keystore, as Rust sees it: a trait, so the flows in
//! `flow.rs` run on any computer against `fake::FakeKeystore` in the tests,
//! and on a phone against `android::AndroidKeystore` (Kotlin,
//! QuickUnlockPlugin.kt).
//!
//! The Keystore ENFORCES the biometric check (the key only works inside a
//! CryptoObject-bound BiometricPrompt with BIOMETRIC_STRONG). It decides
//! nothing about WHEN: that is `policy.rs`, in Rust, before the prompt is
//! ever shown.

use pyxis_core::quick::{KEYSTORE_IV_LEN, KEYSTORE_SEALED_LEN, KeyLevel};
use zeroize::Zeroizing;

/// Can this phone do quick unlock right now?
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Device {
    /// "ok", or why not: "too-old" (before Android 9), "no-hardware",
    /// "none-enrolled", "no-screen-lock", "hw-unavailable",
    /// "security-update", "unavailable".
    pub status: String,
    /// Settings.Global.BOOT_COUNT, if Android tells us.
    pub boot_count: Option<u64>,
}

impl Device {
    pub(crate) fn ok(&self) -> bool {
        self.status == "ok"
    }

    /// A sentence for the user.
    pub(crate) fn why_not(&self) -> &'static str {
        match self.status.as_str() {
            "ok" => "",
            "too-old" => "Quick unlock needs Android 9 or newer.",
            "no-hardware" => "This phone has no strong (Class 3) biometric sensor.",
            "none-enrolled" => {
                "No fingerprint is set up on this phone. Add one in Android's settings first."
            }
            "no-screen-lock" => {
                "This phone has no screen lock. Set a PIN, pattern or password in Android's settings first."
            }
            "security-update" => "Android needs a security update before biometrics can be used.",
            _ => "The fingerprint sensor isn't available right now.",
        }
    }
}

/// The Keystore's answer to sealing the QUK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sealed {
    pub iv: [u8; KEYSTORE_IV_LEN],
    pub sealed: [u8; KEYSTORE_SEALED_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KsError {
    /// The user pressed "Use password" / Back, or the prompt timed out.
    Cancelled,
    /// The fingerprint didn't match (as often as Rust allowed this time).
    Failed,
    /// Android's own biometric lockout.
    Lockout,
    /// The key is gone or permanently invalid (new fingerprint enrolled,
    /// screen lock removed), or it never existed.
    Invalidated,
    /// The Keystore said the sealed data is wrong (AEAD tag).
    Damaged,
    /// The key would only live in software: refused.
    Insecure,
    /// Anything else (no sensor right now, ...). A short code, no secrets.
    Unavailable(String),
}

/// What a prompt returned, plus how many non-matching tries it saw.
#[derive(Debug)]
pub(crate) struct Prompted<T> {
    pub result: Result<T, KsError>,
    pub failures: u32,
}

pub(crate) trait Keystore {
    fn device(&self) -> Device;
    /// Makes a NEW hardware key under `alias` (replacing any old one):
    /// AES-256-GCM, biometric-strong per use, invalidated by new
    /// enrollments, unlocked device required. Returns where it lives.
    fn create_key(&self, alias: &str) -> Result<KeyLevel, KsError>;
    /// Shows the fingerprint prompt and encrypts `secret` with `aad`.
    fn seal(&self, alias: &str, aad: &[u8], secret: &[u8; 32]) -> Prompted<Sealed>;
    /// Shows the fingerprint prompt (cancelled by Kotlin after
    /// `max_failures` non-matching tries) and decrypts.
    fn open(
        &self,
        alias: &str,
        aad: &[u8],
        sealed: &Sealed,
        max_failures: u32,
    ) -> Prompted<Zeroizing<[u8; 32]>>;
    fn delete(&self, alias: &str);
    /// Deletes every quick-unlock key whose alias isn't in `keep`.
    fn purge(&self, keep: &[String]);
    /// HMAC-SHA256 with a separate Keystore key (no user check needed):
    /// authenticates the state file.
    fn mac(&self, data: &[u8]) -> Result<[u8; 32], KsError>;
}

/// An in-memory stand-in for the Keystore, with scripted prompt outcomes.
#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::cell::RefCell;
    use std::collections::{HashMap, VecDeque};

    /// What the next prompt does.
    #[derive(Debug, Clone)]
    pub(crate) enum Act {
        /// The finger matches after `n` non-matching tries.
        Match(u32),
        /// `n` non-matching tries, then the result.
        Fail(u32, KsError),
    }

    /// One sealed secret: IV, AAD, the secret.
    type Entry = ([u8; 12], Vec<u8>, [u8; 32]);

    #[derive(Default)]
    pub(crate) struct FakeKeystore {
        pub device_status: RefCell<String>,
        pub boot_count: Option<u64>,
        /// alias -> the secrets sealed under it, by IV (with their AAD).
        keys: RefCell<HashMap<String, Vec<Entry>>>,
        pub prompts: RefCell<VecDeque<Act>>,
        pub prompts_shown: RefCell<u32>,
        pub max_failures_seen: RefCell<Vec<u32>>,
        pub software_only: bool,
        pub mac_key: RefCell<u8>,
        pub deleted: RefCell<Vec<String>>,
        counter: RefCell<u8>,
    }

    impl FakeKeystore {
        pub(crate) fn new() -> Self {
            let f = FakeKeystore {
                boot_count: Some(7),
                ..Default::default()
            };
            *f.device_status.borrow_mut() = "ok".into();
            f
        }
        pub(crate) fn script(&self, acts: &[Act]) {
            self.prompts.borrow_mut().extend(acts.iter().cloned());
        }
        pub(crate) fn has_key(&self, alias: &str) -> bool {
            self.keys.borrow().contains_key(alias)
        }
        /// "A new fingerprint was enrolled": every key is invalid.
        pub(crate) fn invalidate_all(&self) {
            self.keys.borrow_mut().clear();
        }
        fn next(&self, max: u32) -> (Result<(), KsError>, u32) {
            *self.prompts_shown.borrow_mut() += 1;
            match self
                .prompts
                .borrow_mut()
                .pop_front()
                .unwrap_or(Act::Match(0))
            {
                Act::Match(n) if n < max => (Ok(()), n),
                Act::Match(_) => (Err(KsError::Failed), max),
                Act::Fail(n, e) => (Err(e), n.min(max)),
            }
        }
    }

    impl Keystore for FakeKeystore {
        fn device(&self) -> Device {
            Device {
                status: self.device_status.borrow().clone(),
                boot_count: self.boot_count,
            }
        }
        fn create_key(&self, alias: &str) -> Result<KeyLevel, KsError> {
            if self.software_only {
                return Err(KsError::Insecure);
            }
            self.keys.borrow_mut().insert(alias.into(), Vec::new());
            Ok(KeyLevel::Tee)
        }
        fn seal(&self, alias: &str, aad: &[u8], secret: &[u8; 32]) -> Prompted<Sealed> {
            if !self.has_key(alias) {
                return Prompted {
                    result: Err(KsError::Invalidated),
                    failures: 0,
                };
            }
            let (r, failures) = self.next(u32::MAX);
            let result = r.map(|()| {
                *self.counter.borrow_mut() += 1;
                let iv = [*self.counter.borrow(); 12];
                self.keys
                    .borrow_mut()
                    .get_mut(alias)
                    .unwrap()
                    .push((iv, aad.to_vec(), *secret));
                // The "ciphertext" is unrelated to the secret, as in real life.
                Sealed {
                    iv,
                    sealed: [0xEE; 48],
                }
            });
            Prompted { result, failures }
        }
        fn open(
            &self,
            alias: &str,
            aad: &[u8],
            sealed: &Sealed,
            max_failures: u32,
        ) -> Prompted<Zeroizing<[u8; 32]>> {
            self.max_failures_seen.borrow_mut().push(max_failures);
            if !self.has_key(alias) {
                return Prompted {
                    result: Err(KsError::Invalidated),
                    failures: 0,
                };
            }
            let (r, failures) = self.next(max_failures);
            let result = r.and_then(|()| {
                let keys = self.keys.borrow();
                let found = keys[alias].iter().find(|(iv, _, _)| *iv == sealed.iv);
                match found {
                    Some((_, a, secret)) if a == aad && sealed.sealed == [0xEE; 48] => {
                        Ok(Zeroizing::new(*secret))
                    }
                    _ => Err(KsError::Damaged),
                }
            });
            Prompted { result, failures }
        }
        fn delete(&self, alias: &str) {
            self.keys.borrow_mut().remove(alias);
            self.deleted.borrow_mut().push(alias.into());
        }
        fn purge(&self, keep: &[String]) {
            self.keys.borrow_mut().retain(|a, _| keep.contains(a));
        }
        fn mac(&self, data: &[u8]) -> Result<[u8; 32], KsError> {
            let mut input = vec![*self.mac_key.borrow()];
            input.extend_from_slice(data);
            Ok(pyxis_core::quick::header_hash(&input))
        }
    }
}
