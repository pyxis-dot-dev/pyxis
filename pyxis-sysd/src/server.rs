use std::{
    collections::{HashMap, HashSet},
    fs::{self, Permissions},
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use nix::unistd::{Group, Uid, User, chown};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::{Mutex, OwnedSemaphorePermit, Semaphore},
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    boot,
    devices::{self, TrackedVolume, UsbIdentity},
    error::{Error, ErrorCode, Result},
    exposure::{self, ActiveExposure, ExposeError, ExposureUnits, SessionGuard},
    ipc::{PanicFailure, Request, Response},
    lockdown, peer, phrase,
    session::Session,
    systemd::{Systemd, UnitState},
    usb,
};

const SOCKET_PATH: &str = "/run/pyxis/sysd.sock";
const RUNTIME_DIRECTORY: &str = "/run/pyxis";
const SOCKET_MODE: u32 = 0o660;
const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// L5: cap on concurrent active connections on `sysd.sock`.
const MAX_CONNECTIONS: usize = 16;
/// L5: a connection that sends no complete request line within this time of
/// connecting or of its previous reply is closed.
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Refused connections get one error line and are closed; bound the write so
/// a peer that never reads cannot pin a task.
const REFUSE_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// How often each vault exposure is checked for a pulled device (F4).
const EXPOSURE_WATCH_INTERVAL: Duration = Duration::from_millis(500);

#[derive(Debug, PartialEq, Eq)]
enum WatchState {
    /// Entry still matches `watch_id` and is not releasing; poll `is_active`.
    Active,
    /// Entry is currently being released by `VaultRelease`; wait without polling.
    Releasing,
    /// Entry is absent or replaced by another `watch_id`; exit watcher.
    Gone,
}

#[derive(Debug, PartialEq, Eq)]
enum WatchClaim {
    /// Atomically claimed: all live exposures were drained and their
    /// `by-diskseq` paths captured for `panic_lock_with`.
    Claimed(Vec<String>),
    /// `VaultRelease` began while polling; do not panic-lock, sleep and re-check
    /// in case `VaultRelease` fails and clears `releasing`.
    Releasing,
    /// Claim failed (entry removed, replaced, or already claimed); exit watcher.
    Lost,
}

/// State shared by the request handlers and the exposure watchers.
struct Shared {
    session: Mutex<Session>,
    /// Serializes panic locks: a second request waits for the first to finish.
    panic: Arc<Mutex<()>>,
    /// Live `LAW-03.4` exposures, keyed by validated volume UUID. While
    /// `VaultRelease` runs, the entry stays here with `releasing = true` so a
    /// concurrent `panic_lock` still sees its `by-diskseq` path.
    exposures: Mutex<HashMap<String, ActiveExposure>>,
    /// Authoritative `by-diskseq` and usbguard identity of volumes mounted or
    /// exposed by this daemon, keyed by validated UUID (L9, M8).
    volumes: Mutex<HashMap<String, TrackedVolume>>,
    /// M8: `by-diskseq` paths of in-flight `vault_expose` operations from
    /// before `--setrw` until tracked or cleanly undone, plus failed cleanups
    /// escalating to `panic_lock`. `panic_lock` reads this without taking
    /// `mounts`.
    in_flight_whats: Mutex<HashSet<String>>,
    /// Monotonic watcher id counter assigned to each newly tracked exposure.
    next_watch_id: AtomicU64,
    /// M8: device_mount, device_eject, vault_expose and vault_release run one
    /// at a time, so an eject can never stop the read-only mount an exposure
    /// of the same volume is being built on (or the other way round). Panic
    /// lock does not take it: it must never wait behind a slow mount.
    mounts: Mutex<()>,
    /// F9: USB identities of boot-only pyxisOS media detected at daemon
    /// startup (see `devices::detect_boot_media`). Preserved across panic
    /// locks.
    boot_media: HashSet<UsbIdentity>,
}

impl Shared {
    fn next_watch_id(&self) -> u64 {
        self.next_watch_id.fetch_add(1, Ordering::Relaxed)
    }

    /// `LAW-05.3`: lock, forget every exposure (their units are stopped by
    /// the lockdown), then run the system steps in their own task, so a
    /// dropped connection (the UI is killed in step 2) cannot cancel them.
    async fn panic_lock(&self) -> Vec<PanicFailure> {
        self.panic_lock_with(Vec::new()).await
    }

    async fn panic_lock_with(&self, extra_whats: Vec<String>) -> Vec<PanicFailure> {
        self.session.lock().await.lock();
        let exposed_uuids: HashSet<String> = self
            .exposures
            .lock()
            .await
            .drain()
            .map(|(uuid, _)| uuid)
            .collect();
        let mut volumes = self.volumes.lock().await;
        let in_flight: Vec<String> = self.in_flight_whats.lock().await.iter().cloned().collect();
        let exposed_whats =
            collect_exposed_whats(&exposed_uuids, &volumes, &in_flight, &extra_whats);
        volumes.clear();
        drop(volumes);
        let panic = self.panic.clone();
        let task = tokio::spawn(async move {
            let _serialized = panic.lock().await;
            lockdown::system_lockdown(exposed_whats).await
        });
        task.await.unwrap_or_else(|_| {
            vec![PanicFailure {
                step: "lockdown",
                message: "system lockdown task failed",
            }]
        })
    }

    /// Escalate a failed exposure cleanup to `panic_lock`, ensuring `what` is
    /// covered by both `in_flight_whats` (for any concurrent lockdown) and
    /// this lockdown's exposed set.
    async fn escalate_cleanup_failure(&self, what: String) {
        self.in_flight_whats.lock().await.insert(what.clone());
        let failures = self.panic_lock_with(vec![what.clone()]).await;
        self.in_flight_whats.lock().await.remove(&what);
        if !failures.is_empty() {
            eprintln!("pyxis-sysd: panic lock after exposure cleanup failure had failures");
        }
    }

    async fn watch_state(&self, uuid: &str, watch_id: u64) -> WatchState {
        match self.exposures.lock().await.get(uuid) {
            Some(entry) if entry.watch_id == watch_id && entry.releasing => WatchState::Releasing,
            Some(entry) if entry.watch_id == watch_id => WatchState::Active,
            _ => WatchState::Gone,
        }
    }

    /// Atomically verify `uuid` still carries `watch_id` and is not releasing,
    /// then drain all exposures and collect their `by-diskseq` paths before
    /// releasing the locks so two concurrent watchers cannot trigger
    /// back-to-back panic locks.
    async fn try_claim_for_panic(&self, uuid: &str, watch_id: u64) -> WatchClaim {
        let mut exposures = self.exposures.lock().await;
        match exposures.get(uuid) {
            Some(entry) if entry.watch_id == watch_id && entry.releasing => {
                return WatchClaim::Releasing;
            }
            Some(entry) if entry.watch_id == watch_id => {}
            _ => return WatchClaim::Lost,
        }
        let exposed_uuids: HashSet<String> = exposures.drain().map(|(id, _)| id).collect();
        let mut volumes = self.volumes.lock().await;
        let claimed_whats = collect_exposed_whats(&exposed_uuids, &volumes, &[], &[]);
        volumes.clear();
        drop(volumes);
        drop(exposures);
        WatchClaim::Claimed(claimed_whats)
    }

    /// Mark `uuid` as releasing without removing it (so `panic_lock` still
    /// sees its `by-diskseq` path) and capture the current session generation.
    async fn begin_release(
        &self,
        uuid: &str,
    ) -> Result<(ActiveExposure, Option<u64>, Option<String>)> {
        let generation = self.session.lock().await.unlocked_generation();
        let mut exposures = self.exposures.lock().await;
        let Some(entry) = exposures.get_mut(uuid) else {
            return Err(Error::new(
                ErrorCode::NotFound,
                "no vault exposure for this volume",
            ));
        };
        if entry.releasing {
            return Err(Error::new(
                ErrorCode::Conflict,
                "vault exposure is already being released",
            ));
        }
        entry.releasing = true;
        let active = entry.clone();
        drop(exposures);
        let tracked_what = self
            .volumes
            .lock()
            .await
            .get(uuid)
            .map(|record| record.what.clone());
        Ok((active, generation, tracked_what))
    }

    /// Finalize `VaultRelease`: remove the entry on success; on error, clear
    /// `releasing` only if the session generation is unchanged (never spawning
    /// a second watcher).
    async fn finish_release(
        &self,
        uuid: &str,
        watch_id: u64,
        generation: Option<u64>,
        succeeded: bool,
    ) {
        if succeeded {
            let mut exposures = self.exposures.lock().await;
            if exposures
                .get(uuid)
                .is_some_and(|entry| entry.watch_id == watch_id)
            {
                exposures.remove(uuid);
            }
            return;
        }
        let session = self.session.lock().await;
        let unchanged = generation.is_some() && session.unlocked_generation() == generation;
        if unchanged {
            let mut exposures = self.exposures.lock().await;
            if let Some(entry) = exposures.get_mut(uuid)
                && entry.watch_id == watch_id
            {
                entry.releasing = false;
            }
        }
    }

    /// `LAW-03.4`: locking ends every exposure. The session is locked first,
    /// so an exposure being built sees the lock; then this waits for it (the
    /// `mounts` lock) and ends every exposure. If one does not end, it goes
    /// back on the list and the panic lockdown ends it: a locked session
    /// never keeps a writable exposure.
    async fn lock_session(&self) {
        self.session.lock().await.lock();
        let _serialized = self.mounts.lock().await;
        let exposures: Vec<(String, ActiveExposure)> =
            self.exposures.lock().await.drain().collect();
        let mut failed = Vec::new();
        for (uuid, active) in exposures {
            let tracked_what = self
                .volumes
                .lock()
                .await
                .get(&uuid)
                .map(|record| record.what.clone());
            if exposure::release(&uuid, &active, tracked_what.as_deref())
                .await
                .is_err()
            {
                eprintln!("pyxis-sysd: a vault exposure did not end on lock; panic lock");
                failed.push((uuid, active));
            }
        }
        if !failed.is_empty() {
            self.exposures.lock().await.extend(failed);
            let failures = self.panic_lock().await;
            if !failures.is_empty() {
                eprintln!("pyxis-sysd: panic lock after a failed session lock had failures");
            }
        }
    }
}

/// F4 / `LAW-05.3`: the device of a live exposure disappeared (its mounts
/// went away without sysd ending them): panic lock.
async fn watch_exposure(shared: Arc<Shared>, uuid: String, watch_id: u64) {
    loop {
        tokio::time::sleep(EXPOSURE_WATCH_INTERVAL).await;
        match shared.watch_state(&uuid, watch_id).await {
            WatchState::Active => {}
            WatchState::Releasing => continue,
            WatchState::Gone => return,
        }
        // A D-Bus hiccup is not a removal; check again next round.
        if !matches!(exposure::is_active(&uuid).await, Ok(false)) {
            continue;
        }
        match shared.try_claim_for_panic(&uuid, watch_id).await {
            WatchClaim::Claimed(claimed_whats) => {
                eprintln!("pyxis-sysd: a vault device was removed; panic lock");
                let failures = shared.panic_lock_with(claimed_whats).await;
                if !failures.is_empty() {
                    eprintln!("pyxis-sysd: panic lock after removal had failures");
                }
                return;
            }
            WatchClaim::Releasing => continue,
            WatchClaim::Lost => return,
        }
    }
}

struct Daemon {
    shared: Arc<Shared>,
}

impl Daemon {
    #[cfg(test)]
    fn new() -> Self {
        Self::with_boot_media(HashSet::new())
    }

    fn with_boot_media(boot_media: HashSet<UsbIdentity>) -> Self {
        Self {
            shared: Arc::new(Shared {
                session: Mutex::new(Session::new()),
                panic: Arc::new(Mutex::new(())),
                exposures: Mutex::new(HashMap::new()),
                volumes: Mutex::new(HashMap::new()),
                in_flight_whats: Mutex::new(HashSet::new()),
                next_watch_id: AtomicU64::new(1),
                mounts: Mutex::new(()),
                boot_media,
            }),
        }
    }

    async fn vault_expose(
        &self,
        device: String,
        uuid: String,
        directory: String,
        create: bool,
    ) -> Result<Response> {
        let locked = || Error::new(ErrorCode::Locked, "the session is locked");
        let (generation, guard) = {
            let session = self.shared.session.lock().await;
            let Some(generation) = session.unlocked_generation() else {
                return Err(locked());
            };
            (
                generation,
                SessionGuard::new(generation, session.subscribe()),
            )
        };
        let (exposed, tracked, mut active) = match exposure::expose(
            device,
            uuid,
            directory,
            create,
            &guard,
            &self.shared.in_flight_whats,
        )
        .await
        {
            Ok(result) => result,
            Err(ExposeError::Failed(error)) => return Err(error),
            Err(ExposeError::CleanupFailed { error, what }) => {
                eprintln!("pyxis-sysd: vault exposure cleanup failed; panic lock");
                self.shared.escalate_cleanup_failure(what).await;
                return Err(error);
            }
        };
        // The session may have been locked (and even unlocked again) while
        // the mounts were made: decide under the session lock, against the
        // generation checked above, so a lock either sees this exposure or
        // this check sees the lock.
        let session = self.shared.session.lock().await;
        if session.unlocked_generation() != Some(generation) {
            drop(session);
            if exposure::release(&exposed.uuid, &active, Some(&tracked.what))
                .await
                .is_err()
            {
                eprintln!(
                    "pyxis-sysd: vault exposure release after session lock failed; panic lock"
                );
                self.shared.escalate_cleanup_failure(tracked.what).await;
            } else {
                self.shared
                    .in_flight_whats
                    .lock()
                    .await
                    .remove(&tracked.what);
            }
            return Err(locked());
        }
        let watch_id = self.shared.next_watch_id();
        active.watch_id = watch_id;
        self.shared
            .exposures
            .lock()
            .await
            .insert(exposed.uuid.clone(), active);
        self.shared
            .volumes
            .lock()
            .await
            .insert(exposed.uuid.clone(), tracked.clone());
        drop(session);
        self.shared
            .in_flight_whats
            .lock()
            .await
            .remove(&tracked.what);
        tokio::spawn(watch_exposure(
            self.shared.clone(),
            exposed.uuid.clone(),
            watch_id,
        ));
        Ok(Response::VaultExposed(exposed))
    }

    /// M8: safely unmount a read-only removable volume and revoke its usbguard
    /// grant so the stick is safe to pull.
    ///
    /// Allowed while the session is locked or unlocked (nothing in `LAW-03`
    /// restricts unmounting read-only media or re-blocking USB storage; a user
    /// must be able to remove a stick before unlocking). Refuses with
    /// `Conflict` if a `LAW-03.4` vault exposure is active on this volume.
    /// Idempotent: ejecting a volume that is already unmounted with no active
    /// grant returns `Response::Ejected { unmounted: false, usb_blocked: false }`.
    async fn device_eject(&self, uuid: String) -> Result<Response> {
        if !devices::valid_component(&uuid, 64) {
            return Err(Error::invalid("invalid volume UUID"));
        }
        let units = ExposureUnits::for_uuid(&uuid)?;
        if self.shared.exposures.lock().await.contains_key(&uuid) {
            return Err(Error::new(
                ErrorCode::Conflict,
                "a vault exposure is active on this volume",
            ));
        }

        let systemd = Systemd::connect().await?;
        if systemd.unit_state(&units.vault).await? != UnitState::Inactive
            || systemd.unit_state(&units.staging).await? != UnitState::Inactive
        {
            return Err(Error::new(
                ErrorCode::Conflict,
                "a vault exposure is active on this volume",
            ));
        }

        let ro_state = systemd.unit_state(&units.read_only).await?;
        let ro_active = ro_state != UnitState::Inactive;
        let unit_what = if ro_active {
            match systemd.mount_what(&units.read_only).await? {
                Some(what) if exposure::is_staging_path(&what) => Some(what),
                Some(what) => devices::mount_source_diskseq(what).await?,
                None => None,
            }
        } else {
            None
        };
        let tracked = self.shared.volumes.lock().await.get(&uuid).cloned();
        let target = select_eject_target(ro_active, unit_what.as_deref(), tracked.as_ref())?;
        let (is_mounted, what, tracked_usbguard_id) = match target {
            EjectTarget::Mounted {
                what,
                tracked_usbguard_id,
            } => (true, what, tracked_usbguard_id),
            EjectTarget::UnmountedTracked(record) => (false, record.what, record.usbguard_id),
            EjectTarget::Nothing => {
                return Ok(Response::Ejected {
                    unmounted: false,
                    usb_blocked: false,
                });
            }
        };

        // L9: re-validate the authoritative `by-diskseq` path against the live
        // removable device before stopping mounts or resolving usbguard.
        let live = devices::inspect_mounted_diskseq(what.clone(), uuid.clone()).await?;
        let live_present = live.is_some();
        let mut usb_target: Option<(u32, u64, String)> = None;
        if let Some(live_info) = live
            && let Some(usb_info) = live_info.usb
        {
            let live_id = usb::find_storage_device_id(&usb_info.port, &usb_info.usb_id).await?;
            if devices::diskseq_still_matches(what.clone(), live_info.canonical_path).await?
                && let Some(id) = verify_usbguard_id(tracked_usbguard_id, live_id)?
            {
                usb_target = Some((id, live_info.diskseq, usb_info.port));
            }
        }

        let mut unmounted = false;
        if is_mounted {
            if !exposure::stop_units(&systemd, &[&units.read_only]).await {
                return Err(Error::new(
                    ErrorCode::Mount,
                    "the removable mount did not stop",
                ));
            }
            devices::remove_mount_point(uuid.clone()).await;
            unmounted = true;
        }
        // M8: ensure the ejected volume is back to read-only at kernel level
        // before usbguard runs (also covers sibling-mount and non-USB cases).
        if live_present {
            let _ = devices::restore_volume_read_only(&systemd, &what).await;
        }

        let mut usb_blocked = false;
        if let Some((usbguard_id, diskseq, usb_port)) = usb_target {
            if self.shared.exposures.lock().await.contains_key(&uuid) {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    "a vault exposure is active on this volume",
                ));
            }
            if !has_sibling_mount(&systemd, &units.read_only, diskseq, &usb_port).await? {
                usb_blocked = usb::block_storage_by_id(usbguard_id).await?;
            }
        }

        self.shared.volumes.lock().await.remove(&uuid);
        Ok(Response::Ejected {
            unmounted,
            usb_blocked,
        })
    }

    /// The session is unlocked and `uuid` has a live, non-releasing exposure.
    async fn unlocked_exposure(&self, uuid: &str) -> Result<()> {
        if !self.shared.session.lock().await.unlocked() {
            return Err(Error::new(ErrorCode::Locked, "the session is locked"));
        }
        if !self
            .shared
            .exposures
            .lock()
            .await
            .get(uuid)
            .is_some_and(|entry| !entry.releasing)
        {
            return Err(Error::new(
                ErrorCode::NotFound,
                "no vault exposure for this volume",
            ));
        }
        Ok(())
    }

    /// LAW-00.5: seal first (slow, TPM), holding no lock, so a panic lock is
    /// never kept waiting; then write only if the session is still unlocked
    /// and the exposure still live. A lock in the few milliseconds of the
    /// write can still race it; its unmount then ends the write.
    async fn phrase_save(&self, uuid: String, phrase: phrase::Phrase) -> Result<Response> {
        self.unlocked_exposure(&uuid).await?;
        let sealed = phrase::seal(uuid.clone(), phrase).await?;
        self.unlocked_exposure(&uuid).await?;
        let replaced = phrase::write(sealed).await?;
        Ok(Response::PhraseSaved { replaced })
    }

    async fn dispatch(&self, request: Request) -> Response {
        let op = request.op_name();
        let audit = !request.is_query();
        let result = self.dispatch_inner(request).await;
        if audit {
            // Op name and outcome only: no UUID, folder, device or phrase
            // (LAW-07.1); the journal is volatile (RAM) on pyxisOS.
            eprintln!("pyxis-sysd: request {op}: {}", audit_outcome(&result));
        }
        match result {
            Ok(response) => response,
            Err(error) => Response::from(error),
        }
    }

    async fn dispatch_inner(&self, request: Request) -> Result<Response> {
        match request {
            Request::SessionUnlock => {
                self.shared.session.lock().await.unlock();
                Ok(Response::Session { unlocked: true })
            }
            Request::SessionLock => {
                self.shared.lock_session().await;
                Ok(Response::Session { unlocked: false })
            }
            Request::BootStatus => {
                let secure_boot = boot::secure_boot_state();
                Ok(Response::BootStatus {
                    secure_boot,
                    verified: secure_boot.verified(),
                })
            }
            Request::PhraseShow { uuid, directory } => {
                let (state, phrase) = phrase::show(uuid, directory).await?;
                Ok(Response::Phrase { state, phrase })
            }
            Request::PhraseSave { uuid, phrase } => self.phrase_save(uuid, phrase).await,
            Request::UsbStorageList => Ok(Response::UsbStorage {
                devices: usb::list_storage(&self.shared.boot_media).await?,
            }),
            Request::UsbStorageAllow { id } => {
                usb::allow_storage(id).await?;
                Ok(Response::Ok)
            }
            Request::DevicesList => Ok(Response::Devices {
                devices: devices::list().await?,
            }),
            Request::DeviceMount { device } => {
                let _serialized = self.shared.mounts.lock().await;
                let (info, tracked) = devices::mount_device(device).await?;
                self.shared
                    .volumes
                    .lock()
                    .await
                    .insert(info.uuid.clone(), tracked);
                Ok(Response::Mounted(info))
            }
            Request::DeviceEject { uuid } => {
                let _serialized = self.shared.mounts.lock().await;
                self.device_eject(uuid).await
            }
            Request::VaultExpose {
                device,
                uuid,
                directory,
                create,
            } => {
                let _serialized = self.shared.mounts.lock().await;
                self.vault_expose(device, uuid, directory, create).await
            }
            Request::VaultRelease { uuid } => {
                let _serialized = self.shared.mounts.lock().await;
                let (active, generation, tracked_what) = self.shared.begin_release(&uuid).await?;
                let result = exposure::release(&uuid, &active, tracked_what.as_deref()).await;
                self.shared
                    .finish_release(&uuid, active.watch_id, generation, result.is_ok())
                    .await;
                result?;
                Ok(Response::Ok)
            }
            Request::PanicLock => Ok(Response::PanicLocked {
                failures: self.shared.panic_lock().await,
            }),
        }
    }
}

/// Collect deduplicated, validated `by-diskseq` paths for every UUID in
/// `exposures`, plus any `in_flight` or `extra` paths (e.g. an exposure mid-
/// setup or whose cleanup failed), so panic lock restores `BLKROSET` read-only
/// on all of them.
fn collect_exposed_whats(
    exposures: &HashSet<String>,
    volumes: &HashMap<String, TrackedVolume>,
    in_flight: &[String],
    extra: &[String],
) -> Vec<String> {
    let mut whats = Vec::new();
    let mut push_valid = |what: &str| {
        if devices::parse_diskseq_what(what).is_some()
            && !whats.iter().any(|existing: &String| existing == what)
        {
            whats.push(what.to_owned());
        }
    };
    for uuid in exposures {
        if let Some(record) = volumes.get(uuid) {
            push_valid(&record.what);
        }
    }
    for what in in_flight {
        push_valid(what);
    }
    for what in extra {
        push_valid(what);
    }
    whats.sort();
    whats
}

#[derive(Debug, PartialEq, Eq)]
enum EjectTarget {
    Mounted {
        what: String,
        tracked_usbguard_id: Option<u32>,
    },
    UnmountedTracked(TrackedVolume),
    Nothing,
}

/// Decide the authoritative `by-diskseq` target for `device_eject` without
/// ever selecting a device solely from a client-chosen UUID (L9).
/// `ok`, the phrase state for `phrase_show`, or the error code.
fn audit_outcome(result: &Result<Response>) -> &'static str {
    match result {
        Ok(Response::Phrase { state, .. }) => state.as_str(),
        Ok(_) => "ok",
        Err(error) => error.code.as_str(),
    }
}

fn select_eject_target(
    ro_active: bool,
    unit_what: Option<&str>,
    tracked: Option<&TrackedVolume>,
) -> Result<EjectTarget> {
    if ro_active {
        let Some(what) = unit_what else {
            return Err(Error::new(
                ErrorCode::Conflict,
                "mount source is not a validated diskseq device",
            ));
        };
        if exposure::is_staging_path(what) {
            return Err(Error::new(
                ErrorCode::Conflict,
                "a vault exposure is active on this volume",
            ));
        }
        if devices::parse_diskseq_what(what).is_none() {
            return Err(Error::new(
                ErrorCode::Conflict,
                "mount source is not a validated diskseq device",
            ));
        }
        let tracked_usbguard_id = tracked
            .filter(|record| record.what == what)
            .and_then(|record| record.usbguard_id);
        return Ok(EjectTarget::Mounted {
            what: what.to_owned(),
            tracked_usbguard_id,
        });
    }
    match tracked {
        Some(record) if devices::parse_diskseq_what(&record.what).is_some() => {
            Ok(EjectTarget::UnmountedTracked(record.clone()))
        }
        _ => Ok(EjectTarget::Nothing),
    }
}

/// Refuse to revoke usbguard if the per-plug-in device id changed since the
/// volume was mounted or exposed.
fn verify_usbguard_id(tracked_id: Option<u32>, live_id: Option<u32>) -> Result<Option<u32>> {
    match (tracked_id, live_id) {
        (Some(recorded), Some(live)) if recorded != live => Err(Error::new(
            ErrorCode::Conflict,
            "USB device changed before eject",
        )),
        (_, live) => Ok(live),
    }
}

/// True if another active mount or vault exposure sits on the same physical
/// disk (`diskseq`) or the same USB device (`usb_port`), so revoking usbguard
/// would rip that sibling away.
async fn has_sibling_mount(
    systemd: &Systemd,
    self_unit: &str,
    diskseq: u64,
    usb_port: &str,
) -> Result<bool> {
    let units = systemd.units_matching(devices::MOUNT_UNIT_PATTERNS).await?;
    for unit in units {
        if unit == self_unit {
            continue;
        }
        if systemd.unit_state(&unit).await? == UnitState::Inactive {
            continue;
        }
        let Some(what) = systemd.mount_what(&unit).await? else {
            if unit.starts_with("run-pyxis-staging-") || unit.starts_with("run-pyxis-vaults-") {
                return Ok(true);
            }
            continue;
        };
        let what = devices::mount_source_diskseq(what.clone())
            .await?
            .unwrap_or(what);
        if let Some((other_seq, _)) = devices::parse_diskseq_what(&what) {
            if other_seq == diskseq {
                return Ok(true);
            }
            if devices::usb_port_for_diskseq(what)
                .await?
                .is_some_and(|port| port == usb_port)
            {
                return Ok(true);
            }
        } else if unit.starts_with("run-pyxis-staging-") {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) struct Server {
    listener: UnixListener,
    daemon: Arc<Daemon>,
    /// The `pyxis` user, the only non-root peer allowed (H2, `peer.rs`).
    ui_uid: u32,
    /// L5: cap on concurrent active connections.
    connections: Arc<Semaphore>,
}

impl Server {
    pub(crate) async fn bind() -> Result<Self> {
        let boot_media = devices::detect_boot_media().await;
        prepare_socket().await?;
        let listener = UnixListener::bind(SOCKET_PATH)
            .map_err(|_| Error::io("cannot bind pyxis-sysd socket"))?;
        secure_socket()?;
        let ui_uid = User::from_name("pyxis")
            .map_err(|_| Error::io("cannot look up pyxis user"))?
            .ok_or(Error::io("pyxis user does not exist"))?
            .uid
            .as_raw();
        Ok(Self {
            listener,
            daemon: Arc::new(Daemon::with_boot_media(boot_media)),
            ui_uid,
            connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        })
    }

    pub(crate) async fn serve(self) -> Result<()> {
        loop {
            let (stream, _) = self
                .listener
                .accept()
                .await
                .map_err(|_| Error::io("pyxis-sysd socket accept failed"))?;
            let daemon = self.daemon.clone();
            let ui_uid = self.ui_uid;
            let connections = self.connections.clone();
            tokio::spawn(async move {
                // H2 peer check runs first, before anything else.
                if let Err(refused) = peer::authorize(&stream, ui_uid) {
                    eprintln!("pyxis-sysd: refused a connection: {refused}");
                    refuse_connection(stream, refused).await;
                    return;
                }
                serve_authorized(stream, daemon, connections, READ_TIMEOUT).await;
            });
        }
    }
}

fn try_acquire_connection(connections: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit> {
    connections
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::new(ErrorCode::Busy, "too many concurrent connections"))
}

async fn refuse_connection(stream: UnixStream, error: Error) {
    let (_, mut writer) = stream.into_split();
    let _ = tokio::time::timeout(
        REFUSE_WRITE_TIMEOUT,
        write_response(&mut writer, &Response::from(error)),
    )
    .await;
}

async fn serve_authorized(
    stream: UnixStream,
    daemon: Arc<Daemon>,
    connections: Arc<Semaphore>,
    read_timeout: Duration,
) {
    let permit = match try_acquire_connection(&connections) {
        Ok(permit) => permit,
        Err(busy) => {
            eprintln!("pyxis-sysd: refused a connection: {busy}");
            refuse_connection(stream, busy).await;
            return;
        }
    };
    if let Err(error) = handle_connection(stream, daemon, read_timeout).await {
        eprintln!("pyxis-sysd connection: {error}");
    }
    drop(permit);
}

async fn prepare_socket() -> Result<()> {
    let group = Group::from_name("pyxis")
        .map_err(|_| Error::io("cannot look up pyxis group"))?
        .ok_or(Error::io("pyxis group does not exist"))?;
    let runtime_directory = Path::new(RUNTIME_DIRECTORY);
    fs::create_dir_all(runtime_directory)
        .map_err(|_| Error::io("cannot create pyxis runtime directory"))?;
    let metadata = fs::symlink_metadata(runtime_directory)
        .map_err(|_| Error::io("cannot inspect pyxis runtime directory"))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(Error::io("invalid pyxis runtime directory"));
    }
    chown(runtime_directory, Some(Uid::from_raw(0)), Some(group.gid))
        .map_err(|_| Error::io("cannot own pyxis runtime directory"))?;
    fs::set_permissions(runtime_directory, Permissions::from_mode(0o0750))
        .map_err(|_| Error::io("cannot secure pyxis runtime directory"))?;

    match fs::symlink_metadata(SOCKET_PATH) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            fs::remove_file(SOCKET_PATH).map_err(|_| Error::io("cannot remove stale socket"))?;
        }
        Ok(_) => return Err(Error::io("refusing to replace a non-socket path")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Error::io("cannot inspect pyxis-sysd socket path")),
    }
    Ok(())
}

fn secure_socket() -> Result<()> {
    let group = Group::from_name("pyxis")
        .map_err(|_| Error::io("cannot look up pyxis group"))?
        .ok_or(Error::io("pyxis group does not exist"))?;
    chown(SOCKET_PATH, Some(Uid::from_raw(0)), Some(group.gid))
        .map_err(|_| Error::io("cannot own pyxis-sysd socket"))?;
    fs::set_permissions(SOCKET_PATH, Permissions::from_mode(SOCKET_MODE))
        .map_err(|_| Error::io("cannot secure pyxis-sysd socket"))?;

    let metadata = fs::symlink_metadata(SOCKET_PATH)
        .map_err(|_| Error::io("cannot verify pyxis-sysd socket"))?;
    if metadata.uid() != 0
        || metadata.gid() != group.gid.as_raw()
        || metadata.permissions().mode() & 0o777 != SOCKET_MODE
        || !metadata.file_type().is_socket()
    {
        return Err(Error::io("pyxis-sysd socket ownership verification failed"));
    }
    Ok(())
}

async fn write_response<W>(writer: &mut W, response: &Response) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    // Fixed initial capacity holds any `Response::Phrase` without reallocating,
    // and `Zeroizing` wipes the serialized bytes on drop (M5).
    let mut encoded = Zeroizing::new(Vec::with_capacity(4096));
    serde_json::to_writer(&mut *encoded, response)
        .map_err(|_| Error::io("cannot encode pyxis-sysd response"))?;
    writer
        .write_all(&encoded)
        .await
        .map_err(|_| Error::io("cannot write pyxis-sysd response"))?;
    writer
        .write_all(b"\n")
        .await
        .map_err(|_| Error::io("cannot terminate pyxis-sysd response"))?;
    writer
        .flush()
        .await
        .map_err(|_| Error::io("cannot flush pyxis-sysd response"))
}

enum ReadLine {
    Line(Zeroizing<Vec<u8>>),
    Eof,
    TooLarge,
}

async fn read_request_line<R>(
    reader: &mut R,
    pending: &mut Zeroizing<Vec<u8>>,
    chunk: &mut Zeroizing<[u8; 4096]>,
) -> Result<ReadLine>
where
    R: AsyncRead + Unpin,
{
    loop {
        if let Some(newline) = pending.iter().position(|byte| *byte == b'\n') {
            let line = Zeroizing::new(pending.drain(..=newline).collect::<Vec<u8>>());
            if pending.is_empty() {
                pending.zeroize();
            }
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            return Ok(ReadLine::Line(line));
        }

        let read = reader
            .read(&mut chunk[..])
            .await
            .map_err(|_| Error::io("cannot read pyxis-sysd request"))?;
        if read == 0 {
            return Ok(ReadLine::Eof);
        }
        if pending.len() + read > MAX_REQUEST_BYTES {
            chunk[..read].zeroize();
            return Ok(ReadLine::TooLarge);
        }
        pending.extend_from_slice(&chunk[..read]);
        chunk[..read].zeroize();
    }
}

async fn handle_connection(
    stream: UnixStream,
    daemon: Arc<Daemon>,
    read_timeout: Duration,
) -> Result<()> {
    let (mut reader, mut writer) = stream.into_split();
    // Fixed capacity: never reallocates, so no unzeroized copy escapes (M5).
    let mut pending = Zeroizing::new(Vec::with_capacity(MAX_REQUEST_BYTES));
    let mut chunk = Zeroizing::new([0_u8; 4096]);

    loop {
        // L5: only wait-for-input is bounded; dispatch runs outside the timeout
        // so slow operations (panic_lock, mounts, phrase_save) are never cut off.
        let read_line = match tokio::time::timeout(
            read_timeout,
            read_request_line(&mut reader, &mut pending, &mut chunk),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => {
                return Err(Error::new(ErrorCode::Timeout, "IPC request read timed out"));
            }
        };
        let line = match read_line {
            ReadLine::Line(line) => line,
            ReadLine::Eof => return Ok(()),
            ReadLine::TooLarge => {
                let response = Response::from(Error::invalid("IPC request exceeds 64 KiB"));
                write_response(&mut writer, &response).await?;
                return Ok(());
            }
        };
        let parsed = serde_json::from_slice::<Request>(&line);
        drop(line);
        let response = match parsed {
            Ok(request) => daemon.dispatch(request).await,
            Err(_) => Response::from(Error::invalid("invalid JSON IPC request")),
        };
        write_response(&mut writer, &response).await?;
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{HashMap, HashSet},
        sync::Arc,
        time::Duration,
    };

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixStream,
        sync::Semaphore,
    };
    use zeroize::Zeroizing;

    use crate::{
        devices::TrackedVolume,
        error::ErrorCode,
        exposure::ActiveExposure,
        ipc::{Request, Response},
    };

    use super::{
        Daemon, EjectTarget, MAX_REQUEST_BYTES, ReadLine, WatchClaim, WatchState,
        collect_exposed_whats, handle_connection, read_request_line, select_eject_target,
        serve_authorized, try_acquire_connection, verify_usbguard_id,
    };

    async fn read_line(stream: &mut UnixStream) -> Option<String> {
        let mut bytes = Vec::new();
        let mut byte = [0_u8; 1];
        loop {
            match stream.read(&mut byte).await.ok()? {
                0 => break,
                _ => {
                    bytes.push(byte[0]);
                    if byte[0] == b'\n' {
                        break;
                    }
                }
            }
        }
        String::from_utf8(bytes).ok()
    }

    async fn send_boot_status(stream: &mut UnixStream) -> Option<String> {
        stream.write_all(b"{\"op\":\"boot_status\"}\n").await.ok()?;
        stream.flush().await.ok()?;
        read_line(stream).await
    }

    #[tokio::test]
    async fn session_starts_locked_and_relocks() {
        let daemon = Daemon::new();
        assert!(!daemon.shared.session.lock().await.unlocked());
        assert!(matches!(
            daemon.dispatch(Request::SessionUnlock).await,
            Response::Session { unlocked: true }
        ));
        assert!(matches!(
            daemon.dispatch(Request::SessionLock).await,
            Response::Session { unlocked: false }
        ));
        assert!(!daemon.shared.session.lock().await.unlocked());
    }

    #[tokio::test]
    async fn vault_exposure_needs_an_unlocked_session() {
        let daemon = Daemon::new();
        let response = daemon
            .dispatch(Request::VaultExpose {
                device: "/dev/sda1".to_owned(),
                uuid: "1234-ABCD".to_owned(),
                directory: "Vault".to_owned(),
                create: true,
            })
            .await;
        assert!(matches!(
            response,
            Response::Error {
                code: crate::ErrorCode::Locked,
                ..
            }
        ));
        assert!(matches!(
            daemon
                .dispatch(Request::VaultRelease {
                    uuid: "1234-ABCD".to_owned()
                })
                .await,
            Response::Error {
                code: crate::ErrorCode::NotFound,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn phrase_save_needs_an_unlocked_session_and_an_exposure() {
        let daemon = Daemon::new();
        let request = || {
            serde_json::from_str::<Request>(
                r#"{"op":"phrase_save","uuid":"1234-ABCD","phrase":"blue heron"}"#,
            )
            .unwrap_or(Request::SessionLock)
        };
        assert!(matches!(
            daemon.dispatch(request()).await,
            Response::Error {
                code: crate::ErrorCode::Locked,
                ..
            }
        ));
        daemon.dispatch(Request::SessionUnlock).await;
        assert!(matches!(
            daemon.dispatch(request()).await,
            Response::Error {
                code: crate::ErrorCode::NotFound,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn device_eject_rejects_invalid_uuids_and_active_exposures() {
        let daemon = Daemon::new();
        // Invalid UUIDs are refused before touching D-Bus, both locked and unlocked.
        for bad in ["", ".", "..", "../escape", "a/b", "bad,opt", "bad uuid"] {
            assert!(
                matches!(
                    daemon
                        .dispatch(Request::DeviceEject {
                            uuid: bad.to_owned(),
                        })
                        .await,
                    Response::Error {
                        code: ErrorCode::InvalidRequest,
                        ..
                    }
                ),
                "{bad}"
            );
        }

        // Active vault exposure must be refused with Conflict, never silently released.
        daemon.dispatch(Request::SessionUnlock).await;
        daemon
            .shared
            .exposures
            .lock()
            .await
            .insert("1234-ABCD".to_owned(), ActiveExposure::existing());
        assert!(matches!(
            daemon
                .dispatch(Request::DeviceEject {
                    uuid: "1234-ABCD".to_owned(),
                })
                .await,
            Response::Error {
                code: ErrorCode::Conflict,
                ..
            }
        ));
        assert!(
            daemon
                .shared
                .exposures
                .lock()
                .await
                .contains_key("1234-ABCD")
        );
    }

    #[test]
    fn select_eject_target_enforces_diskseq_and_staging_checks() {
        let tracked = TrackedVolume {
            what: "/dev/disk/by-diskseq/9-part1".to_owned(),
            usbguard_id: Some(7),
        };
        // Active RO mount with matching diskseq keeps tracked usbguard id.
        assert_eq!(
            select_eject_target(true, Some("/dev/disk/by-diskseq/9-part1"), Some(&tracked)).ok(),
            Some(EjectTarget::Mounted {
                what: "/dev/disk/by-diskseq/9-part1".to_owned(),
                tracked_usbguard_id: Some(7),
            })
        );
        // Active RO mount whose diskseq differs drops stale tracked usbguard id.
        assert_eq!(
            select_eject_target(true, Some("/dev/disk/by-diskseq/10-part1"), Some(&tracked)).ok(),
            Some(EjectTarget::Mounted {
                what: "/dev/disk/by-diskseq/10-part1".to_owned(),
                tracked_usbguard_id: None,
            })
        );
        // Active RO bind of a staging mount is refused as an active exposure.
        assert!(matches!(
            select_eject_target(true, Some("/run/pyxis/staging/1234-ABCD"), Some(&tracked)),
            Err(error) if matches!(error.code, ErrorCode::Conflict)
        ));
        // Active mount with non-diskseq or missing source is refused.
        assert!(matches!(
            select_eject_target(true, Some("/dev/sda1"), None),
            Err(error) if matches!(error.code, ErrorCode::Conflict)
        ));
        assert!(matches!(
            select_eject_target(true, None, Some(&tracked)),
            Err(error) if matches!(error.code, ErrorCode::Conflict)
        ));
        // Inactive mount with tracked volume (e.g. after vault_release) uses tracked diskseq.
        assert_eq!(
            select_eject_target(false, None, Some(&tracked)).ok(),
            Some(EjectTarget::UnmountedTracked(tracked))
        );
        // Inactive mount with no tracked volume is an idempotent no-op.
        assert_eq!(
            select_eject_target(false, None, None).ok(),
            Some(EjectTarget::Nothing)
        );
    }

    #[test]
    fn verify_usbguard_id_catches_device_swap() {
        assert_eq!(verify_usbguard_id(Some(7), Some(7)).ok(), Some(Some(7)));
        assert_eq!(verify_usbguard_id(None, Some(7)).ok(), Some(Some(7)));
        assert_eq!(verify_usbguard_id(Some(7), None).ok(), Some(None));
        assert_eq!(verify_usbguard_id(None, None).ok(), Some(None));
        assert!(matches!(
            verify_usbguard_id(Some(7), Some(8)),
            Err(error) if matches!(error.code, ErrorCode::Conflict)
        ));
    }

    #[test]
    fn try_acquire_connection_respects_cap() {
        let connections = Arc::new(Semaphore::new(2));
        let first = try_acquire_connection(&connections);
        let second = try_acquire_connection(&connections);
        assert!(first.is_ok());
        assert!(second.is_ok());
        assert!(matches!(
            try_acquire_connection(&connections),
            Err(error) if matches!(error.code, ErrorCode::Busy)
        ));
        drop(first);
        assert!(try_acquire_connection(&connections).is_ok());
    }

    #[tokio::test]
    async fn connection_cap_refuses_excess_and_recovers_after_close() {
        let daemon = Arc::new(Daemon::new());
        let connections = Arc::new(Semaphore::new(2));

        let pair1 = UnixStream::pair();
        let pair2 = UnixStream::pair();
        let pair3 = UnixStream::pair();
        let pair4 = UnixStream::pair();
        assert!(pair1.is_ok() && pair2.is_ok() && pair3.is_ok() && pair4.is_ok());
        let (Ok((mut c1, s1)), Ok((mut c2, s2)), Ok((mut c3, s3)), Ok((mut c4, s4))) =
            (pair1, pair2, pair3, pair4)
        else {
            return;
        };

        let t1 = tokio::spawn(serve_authorized(
            s1,
            daemon.clone(),
            connections.clone(),
            Duration::from_secs(5),
        ));
        let t2 = tokio::spawn(serve_authorized(
            s2,
            daemon.clone(),
            connections.clone(),
            Duration::from_secs(5),
        ));

        // Wait until both active connections have answered, proving both
        // permits are held before the third connection arrives.
        let r1 = send_boot_status(&mut c1).await.unwrap_or_default();
        let r2 = send_boot_status(&mut c2).await.unwrap_or_default();
        assert!(r1.contains("\"result\":\"boot_status\""), "{r1}");
        assert!(r2.contains("\"result\":\"boot_status\""), "{r2}");

        let t3 = tokio::spawn(serve_authorized(
            s3,
            daemon.clone(),
            connections.clone(),
            Duration::from_secs(5),
        ));
        let mut refused_bytes = Vec::new();
        assert!(c3.read_to_end(&mut refused_bytes).await.is_ok());
        let refused = String::from_utf8(refused_bytes).unwrap_or_default();
        assert!(
            refused.contains("\"result\":\"error\"") && refused.contains("\"code\":\"busy\""),
            "{refused}"
        );
        assert!(t3.await.is_ok());

        // Closing one active connection frees its permit for the next client.
        drop(c1);
        assert!(t1.await.is_ok());

        let t4 = tokio::spawn(serve_authorized(
            s4,
            daemon.clone(),
            connections.clone(),
            Duration::from_secs(5),
        ));
        let r4 = send_boot_status(&mut c4).await.unwrap_or_default();
        assert!(r4.contains("\"result\":\"boot_status\""), "{r4}");

        drop(c2);
        drop(c4);
        assert!(t2.await.is_ok());
        assert!(t4.await.is_ok());
    }

    #[tokio::test]
    async fn idle_connection_times_out_and_closes() {
        let daemon = Arc::new(Daemon::new());
        let pair = UnixStream::pair();
        assert!(pair.is_ok());
        let Ok((mut client, server)) = pair else {
            return;
        };
        let task = tokio::spawn(handle_connection(server, daemon, Duration::from_millis(50)));
        let mut received = Vec::new();
        assert!(client.read_to_end(&mut received).await.is_ok());
        assert!(received.is_empty());
        assert!(matches!(
            task.await,
            Ok(Err(error)) if matches!(error.code, ErrorCode::Timeout)
        ));
    }

    #[tokio::test]
    async fn partial_line_times_out_and_closes() {
        let daemon = Arc::new(Daemon::new());
        let pair = UnixStream::pair();
        assert!(pair.is_ok());
        let Ok((mut client, server)) = pair else {
            return;
        };
        let task = tokio::spawn(handle_connection(server, daemon, Duration::from_millis(50)));
        assert!(client.write_all(b"{\"op\":\"boot_status\"").await.is_ok());
        assert!(client.flush().await.is_ok());
        let mut received = Vec::new();
        assert!(client.read_to_end(&mut received).await.is_ok());
        assert!(received.is_empty());
        assert!(matches!(
            task.await,
            Ok(Err(error)) if matches!(error.code, ErrorCode::Timeout)
        ));
    }

    #[tokio::test]
    async fn idle_after_reply_times_out_and_closes() {
        let daemon = Arc::new(Daemon::new());
        let pair = UnixStream::pair();
        assert!(pair.is_ok());
        let Ok((mut client, server)) = pair else {
            return;
        };
        let task = tokio::spawn(handle_connection(server, daemon, Duration::from_millis(80)));
        let reply = send_boot_status(&mut client).await.unwrap_or_default();
        assert!(reply.contains("\"result\":\"boot_status\""), "{reply}");

        let mut rest = Vec::new();
        assert!(client.read_to_end(&mut rest).await.is_ok());
        assert!(rest.is_empty());
        assert!(matches!(
            task.await,
            Ok(Err(error)) if matches!(error.code, ErrorCode::Timeout)
        ));
    }

    #[tokio::test]
    async fn read_request_line_keeps_fixed_capacity_and_rejects_oversized() {
        let mut pending = Zeroizing::new(Vec::with_capacity(MAX_REQUEST_BYTES));
        let mut chunk = Zeroizing::new([0_u8; 4096]);
        let mut input: &[u8] = b"   \n{\"op\":\"boot_status\"}\n{\"op\":\"session_lock\"}\n";

        let first = read_request_line(&mut input, &mut pending, &mut chunk).await;
        assert!(matches!(
            first,
            Ok(ReadLine::Line(line)) if line.as_slice() == b"{\"op\":\"boot_status\"}\n"
        ));
        assert_eq!(pending.capacity(), MAX_REQUEST_BYTES);

        let second = read_request_line(&mut input, &mut pending, &mut chunk).await;
        assert!(matches!(
            second,
            Ok(ReadLine::Line(line)) if line.as_slice() == b"{\"op\":\"session_lock\"}\n"
        ));
        assert_eq!(pending.capacity(), MAX_REQUEST_BYTES);

        let third = read_request_line(&mut input, &mut pending, &mut chunk).await;
        assert!(matches!(third, Ok(ReadLine::Eof)));
        assert_eq!(pending.capacity(), MAX_REQUEST_BYTES);

        let oversized = vec![b'a'; MAX_REQUEST_BYTES + 1];
        let mut oversized_slice = oversized.as_slice();
        let too_large = read_request_line(&mut oversized_slice, &mut pending, &mut chunk).await;
        assert!(matches!(too_large, Ok(ReadLine::TooLarge)));
        assert_eq!(pending.capacity(), MAX_REQUEST_BYTES);
    }

    #[test]
    fn collect_exposed_whats_returns_only_valid_exposed_diskseq_paths() {
        let mut exposures = HashSet::new();
        exposures.insert("uuid-a".to_owned());
        exposures.insert("uuid-b".to_owned());
        exposures.insert("uuid-dup".to_owned());
        exposures.insert("uuid-bad".to_owned());
        exposures.insert("uuid-missing".to_owned());

        let mut volumes = HashMap::new();
        volumes.insert(
            "uuid-a".to_owned(),
            TrackedVolume {
                what: "/dev/disk/by-diskseq/9-part1".to_owned(),
                usbguard_id: Some(7),
            },
        );
        volumes.insert(
            "uuid-b".to_owned(),
            TrackedVolume {
                what: "/dev/disk/by-diskseq/12".to_owned(),
                usbguard_id: None,
            },
        );
        volumes.insert(
            "uuid-dup".to_owned(),
            TrackedVolume {
                what: "/dev/disk/by-diskseq/9-part1".to_owned(),
                usbguard_id: Some(7),
            },
        );
        volumes.insert(
            "uuid-bad".to_owned(),
            TrackedVolume {
                what: "/dev/sdb1".to_owned(),
                usbguard_id: None,
            },
        );
        volumes.insert(
            "uuid-ro-only".to_owned(),
            TrackedVolume {
                what: "/dev/disk/by-diskseq/15-part1".to_owned(),
                usbguard_id: None,
            },
        );

        let in_flight = vec![
            "/dev/disk/by-diskseq/21-part1".to_owned(),
            "/dev/disk/by-diskseq/9-part1".to_owned(),
            "/dev/sdc1".to_owned(),
        ];
        let extra = vec![
            "/dev/disk/by-diskseq/30".to_owned(),
            "/dev/disk/by-diskseq/21-part1".to_owned(),
        ];

        assert_eq!(
            collect_exposed_whats(&exposures, &volumes, &in_flight, &extra),
            vec![
                "/dev/disk/by-diskseq/12".to_owned(),
                "/dev/disk/by-diskseq/21-part1".to_owned(),
                "/dev/disk/by-diskseq/30".to_owned(),
                "/dev/disk/by-diskseq/9-part1".to_owned(),
            ]
        );
    }

    #[tokio::test]
    async fn watcher_claim_is_atomic_and_prevents_back_to_back_panic_locks() {
        let daemon = Daemon::new();
        daemon.shared.session.lock().await.unlock();

        let id_a = daemon.shared.next_watch_id();
        let id_b = daemon.shared.next_watch_id();
        assert_ne!(id_a, id_b);

        let mut exp_a = ActiveExposure::existing();
        exp_a.watch_id = id_a;
        let mut exp_b = ActiveExposure::existing();
        exp_b.watch_id = id_b;
        daemon
            .shared
            .exposures
            .lock()
            .await
            .insert("uuid-a".to_owned(), exp_a);
        daemon
            .shared
            .exposures
            .lock()
            .await
            .insert("uuid-b".to_owned(), exp_b);
        daemon.shared.volumes.lock().await.insert(
            "uuid-a".to_owned(),
            TrackedVolume {
                what: "/dev/disk/by-diskseq/10-part1".to_owned(),
                usbguard_id: Some(1),
            },
        );
        daemon.shared.volumes.lock().await.insert(
            "uuid-b".to_owned(),
            TrackedVolume {
                what: "/dev/disk/by-diskseq/11-part1".to_owned(),
                usbguard_id: Some(2),
            },
        );

        // Stale watch id cannot claim and sees Gone.
        assert_eq!(
            daemon.shared.watch_state("uuid-a", id_a + 99).await,
            WatchState::Gone
        );
        assert_eq!(
            daemon.shared.try_claim_for_panic("uuid-a", id_a + 99).await,
            WatchClaim::Lost
        );

        // First watcher claims atomically and collects BOTH sticks' by-diskseq paths.
        assert_eq!(
            daemon.shared.try_claim_for_panic("uuid-a", id_a).await,
            WatchClaim::Claimed(vec![
                "/dev/disk/by-diskseq/10-part1".to_owned(),
                "/dev/disk/by-diskseq/11-part1".to_owned(),
            ])
        );
        // Second watcher (e.g. second stick pulled together) sees Lost and exits.
        assert_eq!(
            daemon.shared.try_claim_for_panic("uuid-b", id_b).await,
            WatchClaim::Lost
        );
        assert!(daemon.shared.exposures.lock().await.is_empty());
        assert!(daemon.shared.volumes.lock().await.is_empty());
    }

    #[tokio::test]
    async fn release_keeps_entry_visible_and_clears_releasing_only_if_gen_unchanged() {
        let daemon = Daemon::new();
        daemon.shared.session.lock().await.unlock();

        let id = daemon.shared.next_watch_id();
        let mut active = ActiveExposure::existing();
        active.watch_id = id;
        daemon
            .shared
            .exposures
            .lock()
            .await
            .insert("uuid-a".to_owned(), active);
        daemon.shared.volumes.lock().await.insert(
            "uuid-a".to_owned(),
            TrackedVolume {
                what: "/dev/disk/by-diskseq/9-part1".to_owned(),
                usbguard_id: Some(3),
            },
        );

        // begin_release marks releasing=true while keeping the entry tracked.
        let started = daemon.shared.begin_release("uuid-a").await;
        assert!(started.is_ok());
        let Ok((released_active, generation, tracked_what)) = started else {
            return;
        };
        assert_eq!(released_active.watch_id, id);
        assert_eq!(
            tracked_what.as_deref(),
            Some("/dev/disk/by-diskseq/9-part1")
        );
        assert!(daemon.shared.exposures.lock().await.contains_key("uuid-a"));
        assert_eq!(
            daemon.shared.watch_state("uuid-a", id).await,
            WatchState::Releasing
        );
        // Watcher must not trigger panic_lock while release is in progress.
        assert_eq!(
            daemon.shared.try_claim_for_panic("uuid-a", id).await,
            WatchClaim::Releasing
        );
        // phrase_save sees the releasing exposure as unavailable.
        assert!(daemon.unlocked_exposure("uuid-a").await.is_err());

        // Failed release with unchanged generation clears releasing (same watcher resumes).
        daemon
            .shared
            .finish_release("uuid-a", id, generation, false)
            .await;
        assert_eq!(
            daemon.shared.watch_state("uuid-a", id).await,
            WatchState::Active
        );

        // Failed release after a lock+unlock (generation changed) does NOT clear releasing.
        let started2 = daemon.shared.begin_release("uuid-a").await;
        assert!(started2.is_ok());
        let Ok((_, gen2, _)) = started2 else {
            return;
        };
        daemon.shared.session.lock().await.lock();
        daemon.shared.session.lock().await.unlock();
        daemon
            .shared
            .finish_release("uuid-a", id, gen2, false)
            .await;
        assert_eq!(
            daemon.shared.watch_state("uuid-a", id).await,
            WatchState::Releasing
        );

        // Successful release removes the entry so the watcher sees Gone and exits.
        daemon.shared.finish_release("uuid-a", id, gen2, true).await;
        assert_eq!(
            daemon.shared.watch_state("uuid-a", id).await,
            WatchState::Gone
        );
        assert!(!daemon.shared.exposures.lock().await.contains_key("uuid-a"));
    }
}
