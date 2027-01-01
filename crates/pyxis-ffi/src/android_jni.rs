//! Direct Rust <-> Kotlin JNI host bridge on Android.
//!
//! Security boundary:
//! - Biometric Keystore operations (`quickSeal`, `quickOpen`, `quickMac`, ...)
//!   call `QuickUnlockPlugin` directly over JNI so 32-byte quick-unlock secrets
//!   NEVER enter the Dart VM heap.
//! - SAF `content://` reads/writes detach a raw Unix file descriptor from
//!   Android's `ParcelFileDescriptor` directly into Rust `std::fs::File`, so
//!   file plaintext NEVER passes through Kotlin or Dart byte arrays.

use jni::errors::LogErrorAndDefault;
use jni::objects::{JByteArray, JObject, JString, JValue};
use jni::refs::Global;
use jni::strings::JNIStr;
use jni::sys::{JNI_FALSE, JNI_TRUE, jboolean, jint, jlong};
use jni::{Env, EnvUnowned, JavaVM, jni_sig, jni_str};
use pyxis_core::problem::Problem;
use pyxis_core::quick::KeyLevel;
use pyxis_service::errors::AppError;
use pyxis_service::platform;
use pyxis_service::providers::{
    FilePickerProvider, PickedEntry, PickedTreeInfo, RemoteCredsProvider, SealedRemoteCred,
    ShareProvider, VideoThumbProvider, VideoThumbSource,
};
use pyxis_service::quick::keystore::{Device, Keystore, KsError, Prompted, Sealed};
use pyxis_service::quick::{from_hex, to_hex};
use pyxis_service::tree::DocChild;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use zeroize::Zeroizing;

struct HostSlot {
    vm: JavaVM,
    host: Global<JObject<'static>>,
}

static ANDROID_HOST: OnceLock<Mutex<Option<Arc<HostSlot>>>> = OnceLock::new();

fn slot() -> &'static Mutex<Option<Arc<HostSlot>>> {
    ANDROID_HOST.get_or_init(|| Mutex::new(None))
}

/// Called once from Kotlin `PyxisBridge.registerHost(host)` during
/// `MainActivity.configureFlutterEngine`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_pyxis_app_PyxisBridge_nativeRegisterHost<'local>(
    mut env: EnvUnowned<'local>,
    _class: JObject<'local>,
    host: JObject<'local>,
) {
    env.with_env(|env| -> jni::errors::Result<()> {
        let registered = Arc::new(HostSlot {
            vm: env.get_java_vm()?,
            host: env.new_global_ref(host)?,
        });
        *slot().lock().unwrap_or_else(|e| e.into_inner()) = Some(registered);
        Ok(())
    })
    .resolve::<LogErrorAndDefault>();
}

/// Calls into Kotlin. `None` if that failed; an exception it threw is cleared.
///
/// The lock on the slot is released first: a call can wait for the user.
fn with_host<T>(
    call: impl FnOnce(&mut Env<'_>, &JObject<'static>) -> jni::errors::Result<T>,
) -> Result<Option<T>, AppError> {
    let registered = slot().lock().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(registered) = registered else {
        return Err(AppError::with(
            Problem::Other,
            "Pyxis's Android part isn't loaded.",
        ));
    };
    // The error can name a `content://` document, so it goes no further.
    Ok(registered
        .vm
        .attach_current_thread(|env| call(env, &registered.host))
        .ok())
}

fn call_host_string(method: &JNIStr, command: &str, args_json: &str) -> Result<String, AppError> {
    with_host(|env, host| {
        let j_cmd = env.new_string(command)?;
        let j_args = env.new_string(args_json)?;
        let result = env
            .call_method(
                host,
                method,
                jni_sig!("(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"),
                &[JValue::Object(&j_cmd), JValue::Object(&j_args)],
            )?
            .into_object()?;
        if result.is_null() {
            return Ok("{}".into());
        }
        env.cast_local::<JString>(result)?.try_to_string(env)
    })?
    .ok_or_else(|| AppError::with(Problem::Other, "Android didn't answer as expected."))
}

fn open_content_fd(uri: &str, mode: &str) -> Result<File, AppError> {
    if !uri.starts_with("content://") {
        return Err(AppError::with(
            Problem::InvalidInput,
            "This isn't a file Android provided.",
        ));
    }
    let fd = with_host(|env, host| {
        let j_uri = env.new_string(uri)?;
        let j_mode = env.new_string(mode)?;
        env.call_method(
            host,
            jni_str!("openContentFd"),
            jni_sig!("(Ljava/lang/String;Ljava/lang/String;)I"),
            &[JValue::Object(&j_uri), JValue::Object(&j_mode)],
        )?
        .into_int()
    })?;
    let Some(fd) = fd.filter(|fd| *fd >= 0) else {
        return Err(AppError::with(
            Problem::PermissionDenied,
            "Android couldn't open this file.",
        ));
    };
    // SAFETY: Kotlin called `ParcelFileDescriptor.detachFd()`, transferring
    // sole ownership of `fd` to Rust.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    Ok(File::from(owned))
}

fn call_plugin<T: for<'de> Deserialize<'de>>(
    command: &str,
    payload: impl Serialize,
) -> Result<T, AppError> {
    let args_json = serde_json::to_string(&payload).map_err(AppError::of)?;
    let reply_json = call_host_string(jni_str!("callPlugin"), command, &args_json)?;
    serde_json::from_str(&reply_json).map_err(|e| {
        let mut error = AppError::with(Problem::Other, "Android didn't answer as expected.");
        error.detail = platform::scrub_content_uris(&e.to_string());
        error
    })
}

pub(crate) struct AndroidFilePicker;
pub(crate) struct AndroidShareProvider;
pub(crate) struct AndroidKeystore;

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct PickedTreeReply {
    uri: Option<String>,
    root_id: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct StorageAccessReply {
    granted: bool,
    declared: bool,
    primary: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ListingReply {
    children: Vec<DocChild>,
    error: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct UrisReply {
    uris: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct PickedDocReply {
    uri: Option<String>,
    name: String,
    error: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DeleteReply {
    reasons: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DiscardReply {
    deleted: bool,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ChangeReply {
    allowed: bool,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn delete_outcome(reason: &str) -> Result<(), AppError> {
    let refused = |message: &str| {
        let mut e = AppError::kind(Problem::DeleteNotAllowed);
        e.message = message.into();
        e
    };
    match reason {
        "" => Ok(()),
        "not-found" => Err(AppError::with(
            Problem::NotFound,
            "The original was already gone.",
        )),
        "declined" => Err(refused("Not deleted: you didn't allow it.")),
        "old-android" => Err(refused("Deleting gallery files needs Android 11 or newer.")),
        "not-supported" => Err(refused(
            "The app that holds the original doesn't support deleting it.",
        )),
        _ => Err(AppError::kind(Problem::DeleteNotAllowed)),
    }
}

/// `None` if the user did not choose anything.
fn picked_tree(picked: PickedTreeReply) -> Option<PickedTreeInfo> {
    let uri = picked.uri.filter(|uri| uri.starts_with("content://"))?;
    let name = (picked.name.filter(|n| !n.is_empty()))
        .unwrap_or_else(|| format!("Folder {}", platform::utc_stamp(now_secs())));
    Some(PickedTreeInfo {
        uri,
        root_id: picked.root_id?,
        name,
    })
}

impl FilePickerProvider for AndroidFilePicker {
    fn pick_files(&self) -> Result<Option<Vec<PickedEntry>>, AppError> {
        let picked: UrisReply = call_plugin("pickFiles", serde_json::json!({}))?;
        let entries: Vec<PickedEntry> = picked
            .uris
            .into_iter()
            .filter(|u| u.starts_with("content://"))
            .map(PickedEntry::ContentUri)
            .collect();
        Ok((!entries.is_empty()).then_some(entries))
    }

    fn pick_tree(&self) -> Result<Option<PickedTreeInfo>, AppError> {
        let picked: PickedTreeReply = call_plugin("pickTree", serde_json::json!({}))?;
        Ok(picked_tree(picked))
    }

    fn pick_remote_tree(&self) -> Result<Option<PickedTreeInfo>, AppError> {
        // A TV only shows vaults (Vault Law 20).
        let args = serde_json::json!({ "write": !platform::ANDROID_TV });
        let picked: PickedTreeReply = call_plugin("pickRemoteTree", args)?;
        Ok(picked_tree(picked))
    }

    fn release_tree(&self, tree_uri: &str) -> Result<(), AppError> {
        let _: serde_json::Value =
            call_plugin("releaseTree", serde_json::json!({ "tree": tree_uri }))?;
        Ok(())
    }

    fn pick_new_vault_tree(&self) -> Result<Option<PickedTreeInfo>, AppError> {
        let picked: PickedTreeReply = call_plugin("pickNewVaultTree", serde_json::json!({}))?;
        Ok(picked_tree(picked))
    }

    fn keep_tree(&self, tree_uri: &str) -> Result<(), AppError> {
        let _: serde_json::Value =
            call_plugin("keepTree", serde_json::json!({ "tree": tree_uri }))?;
        Ok(())
    }

    fn can_change_tree(&self, tree_uri: &str) -> bool {
        call_plugin("canChangeTree", serde_json::json!({ "tree": tree_uri }))
            .is_ok_and(|reply: ChangeReply| reply.allowed)
    }

    fn list_tree_children(
        &self,
        tree_uri: &str,
        folder_id: &str,
    ) -> Result<Vec<DocChild>, AppError> {
        let listing: ListingReply = call_plugin(
            "listChildren",
            serde_json::json!({ "tree": tree_uri, "id": folder_id }),
        )?;
        if !listing.error.is_empty() {
            return Err(match listing.error.as_str() {
                "not-allowed" => AppError::kind(Problem::PermissionDenied),
                _ => AppError::with(Problem::Other, "Android couldn't list this folder."),
            });
        }
        Ok(listing
            .children
            .into_iter()
            .filter(|c| c.uri.starts_with("content://"))
            .collect())
    }

    fn ensure_all_files(&self) -> Result<PathBuf, AppError> {
        let access: StorageAccessReply = call_plugin("storageAccess", serde_json::json!({}))?;
        if !access.declared {
            return Err(AppError::with(
                Problem::NotOnThisDevice,
                "This build of Pyxis can't use folders outside the app.",
            ));
        }
        if !access.granted {
            let _: serde_json::Value = call_plugin("requestAllFiles", serde_json::json!({}))?;
            let mut e = AppError::with(
                Problem::PermissionDenied,
                "Allow \"All files access\" for Pyxis, then try again.",
            );
            e.hint = "Pyxis keeps vaults in folders you choose.".into();
            return Err(e);
        }
        let primary = PathBuf::from(access.primary);
        if !primary.is_absolute() {
            return Err(AppError::with(
                Problem::Other,
                "Android didn't answer as expected.",
            ));
        }
        Ok(primary)
    }

    fn pick_real_folder(&self) -> Result<Option<PathBuf>, AppError> {
        let primary = self.ensure_all_files()?;
        let Some(tree) = self.pick_tree()? else {
            return Ok(None);
        };
        pyxis_service::relocate::tree_path(&tree.uri, &tree.root_id, &primary).map(Some)
    }

    fn open_content_read(&self, uri: &str) -> Result<File, AppError> {
        open_content_fd(uri, "r")
    }

    fn open_content_write(&self, uri: &str) -> Result<File, AppError> {
        open_content_fd(uri, "wt")
    }

    fn delete_content_documents(&self, uris: &[&str]) -> Vec<Result<(), AppError>> {
        let answer: DeleteReply =
            match call_plugin("deleteDocuments", serde_json::json!({ "uris": uris })) {
                Ok(a) => a,
                Err(e) => return uris.iter().map(|_| Err(e.clone())).collect(),
            };
        (0..uris.len())
            .map(|i| delete_outcome(answer.reasons.get(i).map_or("failed", String::as_str)))
            .collect()
    }

    fn pick_save_document(
        &self,
        name: &str,
        mime: &str,
    ) -> Result<Option<(String, String)>, AppError> {
        let picked: PickedDocReply = call_plugin(
            "pickSaveFile",
            serde_json::json!({ "name": name, "mime": mime }),
        )?;
        if !picked.error.is_empty() {
            return Err(AppError::with(
                Problem::NotOnThisDevice,
                "Android has no app to save files with.",
            ));
        }
        Ok(picked
            .uri
            .filter(|u| u.starts_with("content://"))
            .map(|u| (u, picked.name)))
    }

    fn pick_save_tree(&self) -> Result<Option<(String, String)>, AppError> {
        let picked: PickedTreeReply = call_plugin("pickSaveFolder", serde_json::json!({}))?;
        Ok(match picked.uri {
            Some(uri) if uri.starts_with("content://") && picked.root_id.is_some() => {
                Some((uri, picked.name.unwrap_or_default()))
            }
            _ => None,
        })
    }

    fn create_document(
        &self,
        tree: &str,
        parent: Option<&str>,
        name: &str,
        mime: &str,
    ) -> Result<(String, String), AppError> {
        let made: PickedDocReply = call_plugin(
            "createDocument",
            serde_json::json!({
                "tree": tree,
                "parent": parent,
                "name": name,
                "mime": mime,
            }),
        )?;
        match (made.error.as_str(), made.uri) {
            ("", Some(uri)) if uri.starts_with("content://") => {
                let shown = if made.name.is_empty() {
                    name.to_owned()
                } else {
                    made.name
                };
                Ok((uri, shown))
            }
            ("not-allowed", _) => Err(AppError::kind(Problem::PermissionDenied)),
            _ if mime == pyxis_service::devicesave::MIME_DIR => Err(AppError::with(
                Problem::Other,
                "Android couldn't create the folder there.",
            )),
            _ => Err(AppError::with(
                Problem::Other,
                "Android couldn't create the file in that folder.",
            )),
        }
    }

    fn discard_document(&self, uri: &str) -> bool {
        call_plugin::<DiscardReply>("discardDocument", serde_json::json!({ "uri": uri }))
            .is_ok_and(|a| a.deleted)
    }
}

impl ShareProvider for AndroidShareProvider {
    fn take_shared_uris(&self) -> Vec<String> {
        call_plugin::<UrisReply>("takeShared", serde_json::json!({}))
            .map(|r| r.uris)
            .unwrap_or_default()
    }
}

// ---- AndroidKeystore over JNI (Zero secrets in Dart!) ----------------------

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct QuickReply {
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
struct QuickArgs<'s> {
    alias: &'s str,
    aad: String,
    iv: String,
    sealed: String,
    secret: String,
    max_failures: u32,
    keep: &'s [String],
    data: String,
}

impl Drop for QuickArgs<'_> {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret.zeroize();
    }
}

fn quick_args(alias: &str) -> QuickArgs<'_> {
    QuickArgs {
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

fn ks_error_of(code: &str) -> KsError {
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

impl AndroidKeystore {
    fn call(&self, command: &str, args: &QuickArgs<'_>) -> Result<QuickReply, AppError> {
        let json = Zeroizing::new(serde_json::to_string(args).map_err(AppError::of)?);
        let reply = Zeroizing::new(call_host_string(jni_str!("callQuick"), command, &json)?);
        serde_json::from_str(&reply).map_err(|_| {
            AppError::with(
                Problem::QuickUnlockUnavailable,
                "Android didn't answer as expected.",
            )
        })
    }

    fn ks_call(&self, command: &str, args: &QuickArgs<'_>) -> Result<QuickReply, KsError> {
        let reply = self
            .call(command, args)
            .map_err(|e| KsError::Unavailable(e.detail))?;
        match reply.error.as_str() {
            "" => Ok(reply),
            other => Err(ks_error_of(other)),
        }
    }
}

impl Keystore for AndroidKeystore {
    fn device(&self) -> Device {
        match self.call("quickDevice", &quick_args("")) {
            Ok(r) => Device {
                status: if r.status.is_empty() {
                    "unavailable".into()
                } else {
                    r.status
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
        let r = self.ks_call("quickCreateKey", &quick_args(alias))?;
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
        let mut a = quick_args(alias);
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
        let mut a = quick_args(alias);
        a.aad = to_hex(aad);
        a.iv = to_hex(&sealed.iv);
        a.sealed = to_hex(&sealed.sealed);
        a.max_failures = max_failures;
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
            Err(ks_error_of(&reply.error))
        };
        Prompted { result, failures }
    }

    fn delete(&self, alias: &str) {
        let _ = self.call("quickDelete", &quick_args(alias));
    }

    fn purge(&self, keep: &[String]) {
        let mut a = quick_args("");
        a.keep = keep;
        let _ = self.call("quickPurge", &a);
    }

    fn mac(&self, data: &[u8]) -> Result<[u8; 32], KsError> {
        let mut a = quick_args("");
        a.data = to_hex(data);
        let r = self.ks_call("quickMac", &a)?;
        fixed(&r.mac).ok_or(KsError::Damaged)
    }
}

// ---- Android TV saved remote transport credentials -------------------------

#[derive(Serialize)]
struct RemoteCredArgs<'a> {
    alias: &'a str,
    #[serde(skip_serializing_if = "String::is_empty")]
    secret: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    aad: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    iv: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    sealed: String,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    keep: &'a [String],
}

impl Drop for RemoteCredArgs<'_> {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret.zeroize();
    }
}

#[derive(Deserialize, Default)]
struct RemoteCredReply {
    #[serde(default)]
    error: String,
    #[serde(default)]
    iv: String,
    #[serde(default)]
    sealed: String,
    #[serde(default)]
    level: String,
    #[serde(default)]
    secret: String,
}

fn remote_cred_error(code: &str) -> AppError {
    match code {
        "damaged" => AppError::kind(Problem::Damaged),
        "invalidated" => AppError::with(
            Problem::RemoteAuthFailed,
            "The saved server credential is no longer valid on this device. Enter it again.",
        ),
        "insecure" => AppError::with(
            Problem::NotOnThisDevice,
            "Hardware-backed Android Keystore is required to save server credentials.",
        ),
        _ => AppError::with(
            Problem::Other,
            "Could not access saved server credentials on this device.",
        ),
    }
}

/// Hardware-backed Android Keystore credential wrapper bridged to
/// `RemoteCredsPlugin.kt` via `PyxisAndroidHost.callRemoteCreds`.
pub(crate) struct AndroidRemoteCreds;

impl AndroidRemoteCreds {
    fn call(&self, command: &str, args: &RemoteCredArgs<'_>) -> Result<RemoteCredReply, AppError> {
        let payload = Zeroizing::new(serde_json::to_string(args).map_err(AppError::of)?);
        let raw = Zeroizing::new(call_host_string(
            jni_str!("callRemoteCreds"),
            command,
            &payload,
        )?);
        serde_json::from_str::<RemoteCredReply>(&raw).map_err(AppError::of)
    }
}

impl RemoteCredsProvider for AndroidRemoteCreds {
    fn seal(&self, alias: &str, secret: &[u8], aad: &[u8]) -> Result<SealedRemoteCred, AppError> {
        let args = RemoteCredArgs {
            alias,
            secret: to_hex(secret),
            aad: to_hex(aad),
            iv: String::new(),
            sealed: String::new(),
            keep: &[],
        };
        let reply = self.call("remoteCredSeal", &args)?;
        if !reply.error.is_empty() {
            return Err(remote_cred_error(&reply.error));
        }
        let iv = from_hex(&reply.iv).ok_or_else(|| AppError::kind(Problem::Damaged))?;
        let sealed = from_hex(&reply.sealed).ok_or_else(|| AppError::kind(Problem::Damaged))?;
        Ok(SealedRemoteCred {
            iv,
            sealed,
            level: reply.level,
        })
    }

    fn open(
        &self,
        alias: &str,
        iv: &[u8],
        sealed: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, AppError> {
        let args = RemoteCredArgs {
            alias,
            secret: String::new(),
            aad: to_hex(aad),
            iv: to_hex(iv),
            sealed: to_hex(sealed),
            keep: &[],
        };
        let mut reply = self.call("remoteCredOpen", &args)?;
        let secret_hex = Zeroizing::new(std::mem::take(&mut reply.secret));
        if !reply.error.is_empty() {
            return Err(remote_cred_error(&reply.error));
        }
        from_hex(&secret_hex)
            .map(Zeroizing::new)
            .ok_or_else(|| AppError::kind(Problem::Damaged))
    }

    fn delete(&self, alias: &str) -> Result<(), AppError> {
        let args = RemoteCredArgs {
            alias,
            secret: String::new(),
            aad: String::new(),
            iv: String::new(),
            sealed: String::new(),
            keep: &[],
        };
        let _ = self.call("remoteCredDelete", &args);
        Ok(())
    }

    fn purge(&self, keep_aliases: &[String]) -> Result<(), AppError> {
        let args = RemoteCredArgs {
            alias: "",
            secret: String::new(),
            aad: String::new(),
            iv: String::new(),
            sealed: String::new(),
            keep: keep_aliases,
        };
        let _ = self.call("remoteCredPurge", &args);
        Ok(())
    }
}

// ---- Android in-memory MediaMetadataRetriever video thumbnails -------------

const VIDEO_THUMB_MAX_READ: usize = 256 * 1024;
const VIDEO_THUMB_MAX_REPLY_BYTES: usize = 4 * 1024 * 1024;

static VIDEO_THUMB_STREAMS: OnceLock<Mutex<HashMap<i64, Arc<dyn VideoThumbSource>>>> =
    OnceLock::new();
static NEXT_VIDEO_THUMB_HANDLE: AtomicI64 = AtomicI64::new(1);

fn video_thumb_streams() -> &'static Mutex<HashMap<i64, Arc<dyn VideoThumbSource>>> {
    VIDEO_THUMB_STREAMS.get_or_init(|| Mutex::new(HashMap::new()))
}

struct VideoThumbHandleGuard(i64);

impl Drop for VideoThumbHandleGuard {
    fn drop(&mut self) {
        video_thumb_streams()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

/// Platform-native Android video thumbnail extractor backed by Kotlin's
/// `MediaMetadataRetriever` reading directly from an in-memory `MediaDataSource`.
pub(crate) struct AndroidVideoThumbProvider;

impl VideoThumbProvider for AndroidVideoThumbProvider {
    fn extract_video_thumb(
        &self,
        source: Arc<dyn VideoThumbSource>,
        _entry_name: &str,
    ) -> Result<Option<Vec<u8>>, AppError> {
        let size = i64::try_from(source.size()).map_err(|_| {
            AppError::with(Problem::InvalidInput, "Video is too large for a preview.")
        })?;
        let handle = NEXT_VIDEO_THUMB_HANDLE.fetch_add(1, Ordering::Relaxed);
        video_thumb_streams()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(handle, source);
        let _guard = VideoThumbHandleGuard(handle);

        let reply = with_host(|env, host| {
            let result = env
                .call_method(
                    host,
                    jni_str!("extractVideoThumb"),
                    jni_sig!("(JJ)[B"),
                    &[JValue::Long(handle), JValue::Long(size)],
                )?
                .into_object()?;
            if result.is_null() {
                return Ok(None);
            }
            let array = env.cast_local::<JByteArray>(result)?;
            let len = array.len(env)?;
            if len == 0 || len > VIDEO_THUMB_MAX_REPLY_BYTES {
                return Ok(None);
            }
            let bytes = env.convert_byte_array(&array)?;
            Ok(Some(bytes))
        })?;
        Ok(reply.flatten())
    }
}

/// Called from Kotlin's in-memory `MediaDataSource.readAt` while extracting a
/// video thumbnail. Reads authenticated chunks directly into `buf` without
/// touching disk. Returns `-1` on EOF, cancellation, or invalid arguments.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_pyxis_app_PyxisBridge_nativeReadVideoThumb<'local>(
    mut env: EnvUnowned<'local>,
    _class: JObject<'local>,
    handle: jlong,
    offset: jlong,
    buf: JByteArray<'local>,
    dst_offset: jint,
    len: jint,
) -> jint {
    if offset < 0 || dst_offset < 0 || len < 0 || buf.is_null() {
        return -1;
    }
    let source = video_thumb_streams()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&handle)
        .cloned();
    let Some(source) = source else {
        return -1;
    };
    if source.is_cancelled() {
        return -1;
    }
    if len == 0 {
        return 0;
    }
    env.with_env(|env| -> jni::errors::Result<Option<jint>> {
        let buf_len = buf.len(env)?;
        let dst = dst_offset as usize;
        if dst >= buf_len {
            return Ok(Some(-1));
        }
        let avail = buf_len - dst;
        let want = (len as usize).min(VIDEO_THUMB_MAX_READ).min(avail);
        if want == 0 {
            return Ok(Some(0));
        }
        let mut tmp = Zeroizing::new(vec![0u8; want]);
        let n = match source.read_at(offset as u64, &mut tmp) {
            Ok(0) => return Ok(Some(-1)),
            Ok(n) => n.min(want),
            Err(_) => return Ok(Some(-1)),
        };
        if source.is_cancelled() {
            return Ok(Some(-1));
        }
        let signed = Zeroizing::new(tmp[..n].iter().map(|&b| b as i8).collect::<Vec<i8>>());
        buf.set_region(env, dst_offset, &signed)?;
        Ok(Some(n as jint))
    })
    .resolve::<LogErrorAndDefault>()
    .unwrap_or(-1)
}

/// Called from Kotlin during video thumbnail extraction to abort promptly on
/// vault lock or rekey.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_pyxis_app_PyxisBridge_nativeIsVideoThumbCancelled<'local>(
    _env: EnvUnowned<'local>,
    _class: JObject<'local>,
    handle: jlong,
) -> jboolean {
    let cancelled = video_thumb_streams()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&handle)
        .is_none_or(|source| source.is_cancelled());
    if cancelled { JNI_TRUE } else { JNI_FALSE }
}
