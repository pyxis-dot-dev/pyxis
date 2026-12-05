//! The real Keystore: calls into QuickUnlockPlugin.kt (copied into
//! gen/android by apply-android-patches.sh). Kotlin creates and uses the
//! hardware key and shows BiometricPrompt; it decides nothing else.
//!
//! Secrets cross the bridge as hex text: the QUK on its way in (seal) and
//! out (open). Kotlin wipes its byte arrays; the JSON strings on both sides
//! can't be wiped reliably (docs/BIOMETRIC.md, "What remains").

use super::keystore::{Device, Keystore, KsError, Prompted, Sealed};
use super::{from_hex, to_hex};
use crate::AppError;
use pyxis_core::problem::Problem;
use pyxis_core::quick::KeyLevel;
use serde::{Deserialize, Serialize};
use tauri::plugin::{PluginHandle, TauriPlugin};
use tauri::{AppHandle, Manager, Wry};
use zeroize::Zeroizing;

pub(crate) struct QuickBridge(PluginHandle<Wry>);

/// Registers QuickUnlockPlugin.kt (class `dev.pyxis.app.QuickUnlockPlugin`).
pub(crate) fn plugin() -> TauriPlugin<Wry> {
    tauri::plugin::Builder::<Wry>::new("pyxisquick")
        .setup(|app, api| {
            let handle = api.register_android_plugin("dev.pyxis.app", "QuickUnlockPlugin")?;
            app.manage(QuickBridge(handle));
            Ok(())
        })
        .build()
}

pub(crate) struct AndroidKeystore<'a> {
    pub app: &'a AppHandle,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Reply {
    error: String,
    status: String,
    boot_count: i64,
    level: String,
    iv: String,
    sealed: String,
    secret: String,
    mac: String,
    failures: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Args<'s> {
    alias: &'s str,
    aad: String,
    iv: String,
    sealed: String,
    secret: String,
    max_failures: u32,
    keep: &'s [String],
    data: String,
}

impl Drop for Args<'_> {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret.zeroize();
    }
}

fn args(alias: &str) -> Args<'_> {
    Args {
        alias,
        aad: String::new(),
        iv: String::new(),
        sealed: String::new(),
        secret: String::new(),
        max_failures: 0,
        keep: &[],
        data: String::new(),
    }
}

impl AndroidKeystore<'_> {
    fn call(&self, command: &str, args: &Args<'_>) -> Result<Reply, AppError> {
        let bridge = self.app.try_state::<QuickBridge>().ok_or_else(|| {
            AppError::with(
                Problem::QuickUnlockUnavailable,
                "Pyxis's Android part isn't loaded.",
            )
        })?;
        bridge.0.run_mobile_plugin(command, args).map_err(|e| {
            let mut error = AppError::with(
                Problem::QuickUnlockUnavailable,
                "Android didn't answer as expected.",
            );
            error.detail = e.to_string().chars().take(200).collect();
            error
        })
    }

    fn ks_call(&self, command: &str, args: &Args<'_>) -> Result<Reply, KsError> {
        let reply = self
            .call(command, args)
            .map_err(|e| KsError::Unavailable(e.detail))?;
        match reply.error.as_str() {
            "" => Ok(reply),
            other => Err(error_of(other)),
        }
    }
}

fn error_of(code: &str) -> KsError {
    match code {
        "cancelled" => KsError::Cancelled,
        "failed" => KsError::Failed,
        "lockout" => KsError::Lockout,
        "invalidated" => KsError::Invalidated,
        "damaged" => KsError::Damaged,
        "insecure" => KsError::Insecure,
        other => KsError::Unavailable(other.chars().take(40).collect()),
    }
}

fn fixed<const N: usize>(hex: &str) -> Option<[u8; N]> {
    from_hex(hex)?.try_into().ok()
}

impl Keystore for AndroidKeystore<'_> {
    fn device(&self) -> Device {
        match self.call("quickDevice", &args("")) {
            Ok(r) => Device {
                status: if r.status.is_empty() {
                    "unavailable".into()
                } else {
                    r.status.clone()
                },
                boot_count: u64::try_from(r.boot_count).ok(),
            },
            Err(_) => Device {
                status: "unavailable".into(),
                boot_count: None,
            },
        }
    }

    fn create_key(&self, alias: &str) -> Result<KeyLevel, KsError> {
        let r = self.ks_call("quickCreateKey", &args(alias))?;
        match r.level.as_str() {
            "strongbox" => Ok(KeyLevel::StrongBox),
            "tee" => Ok(KeyLevel::Tee),
            _ => {
                self.delete(alias);
                Err(KsError::Insecure)
            }
        }
    }

    fn seal(&self, alias: &str, aad: &[u8], secret: &[u8; 32]) -> Prompted<Sealed> {
        let mut a = args(alias);
        a.aad = to_hex(aad);
        a.secret = to_hex(secret);
        match self.ks_call("quickSeal", &a) {
            Ok(r) => {
                let failures = r.failures;
                let result = match (fixed(&r.iv), fixed(&r.sealed)) {
                    (Some(iv), Some(sealed)) => Ok(Sealed { iv, sealed }),
                    _ => Err(KsError::Damaged),
                };
                Prompted { result, failures }
            }
            Err(e) => Prompted {
                result: Err(e),
                failures: 0,
            },
        }
    }

    fn open(
        &self,
        alias: &str,
        aad: &[u8],
        sealed: &Sealed,
        max_failures: u32,
    ) -> Prompted<Zeroizing<[u8; 32]>> {
        let mut a = args(alias);
        a.aad = to_hex(aad);
        a.iv = to_hex(&sealed.iv);
        a.sealed = to_hex(&sealed.sealed);
        a.max_failures = max_failures;
        // Errors come back with a failure count too, so call directly.
        let mut reply = match self.call("quickOpen", &a) {
            Ok(r) => r,
            Err(e) => {
                return Prompted {
                    result: Err(KsError::Unavailable(e.detail)),
                    failures: 0,
                };
            }
        };
        let failures = reply.failures;
        let secret = Zeroizing::new(std::mem::take(&mut reply.secret));
        let result = if reply.error.is_empty() {
            from_hex(&secret)
                .map(Zeroizing::new)
                .and_then(|v| {
                    let mut out = Zeroizing::new([0u8; 32]);
                    (v.len() == 32).then(|| {
                        out.copy_from_slice(&v);
                        out
                    })
                })
                .ok_or(KsError::Damaged)
        } else {
            Err(error_of(&reply.error))
        };
        Prompted { result, failures }
    }

    fn delete(&self, alias: &str) {
        let _ = self.call("quickDelete", &args(alias));
    }

    fn purge(&self, keep: &[String]) {
        let mut a = args("");
        a.keep = keep;
        let _ = self.call("quickPurge", &a);
    }

    fn mac(&self, data: &[u8]) -> Result<[u8; 32], KsError> {
        let mut a = args("");
        a.data = to_hex(data);
        let r = self.ks_call("quickMac", &a)?;
        fixed(&r.mac).ok_or(KsError::Damaged)
    }
}
