//! The system half of panic lock (LAW-05.3, F4).
//!
//! Every step is attempted even if an earlier one failed, and every unit or
//! mount action goes to PID1 over D-Bus (LAW-01.4, C1): sysd's own mount
//! namespace is private, so a local `umount(2)` would leave the host's and the
//! UI's view untouched.

use std::{
    fs::{self, OpenOptions},
    future::Future,
    io::Write,
    sync::Arc,
    time::Duration,
};

use nix::unistd::User;
use tokio::sync::Semaphore;

use crate::{
    devices::{self, MOUNT_UNIT_PATTERNS},
    error::Result,
    ipc::PanicFailure,
    systemd::{SIGKILL, Systemd, UnitState},
    usb,
};

const UI_UNIT: &str = "pyxis-ui.service";
const SCRATCH_UNIT: &str = "run-pyxis-scratch.mount";
const DROP_CACHES_PATH: &str = "/proc/sys/vm/drop_caches";
const RFKILL_PATH: &str = "/dev/rfkill";
const UNIT_TIMEOUT: Duration = Duration::from_secs(20);

fn failure(step: &'static str, message: &'static str) -> PanicFailure {
    PanicFailure { step, message }
}

fn flush_kernel_caches() -> std::result::Result<(), &'static str> {
    fs::write(DROP_CACHES_PATH, b"3").map_err(|_| "cannot write vm.drop_caches=3")
}

fn block_radios() -> std::result::Result<(), &'static str> {
    // struct rfkill_event (v1, 8 bytes): native-endian u32 index, then type,
    // op, soft, hard. RFKILL_TYPE_ALL + RFKILL_OP_CHANGE_ALL + soft-block.
    // The kernel consumes at most one event per write(2) and rejects a short
    // trailing write, so send exactly one v1 event and check it was taken.
    let mut event = [0_u8; 8];
    event[5] = 3;
    event[6] = 1;
    let mut rfkill = match OpenOptions::new().write(true).open(RFKILL_PATH) {
        Ok(rfkill) => rfkill,
        // No /dev/rfkill means the rfkill core is not loaded. Every radio
        // driver (Bluetooth; Wi-Fi is not in the image, LAW-05.1) depends on
        // it, so no radio exists that could be left transmitting.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("cannot open rfkill control device"),
    };
    match rfkill.write(&event) {
        Ok(written) if written == event.len() => Ok(()),
        _ => Err("cannot soft-block all radios"),
    }
}

/// Step 2: SIGKILL every UI process, then stop the unit so its
/// `Restart=` cannot bring it back before step 7.
///
/// Since M1 the UI has no logind session and stays in its unit's cgroup, so
/// `KillUnit` reaches all of it. `KillUser` through logind stays as a second
/// net for any other process of the `pyxis` user.
async fn kill_ui(systemd: &Systemd, failures: &mut Vec<PanicFailure>) {
    if systemd.kill_unit(UI_UNIT, SIGKILL).await.is_err() {
        failures.push(failure("kill_ui", "cannot SIGKILL pyxis-ui.service"));
    }
    match User::from_name("pyxis") {
        Ok(Some(user)) => {
            if systemd.kill_user(user.uid.as_raw(), SIGKILL).await.is_err() {
                failures.push(failure("kill_ui", "cannot SIGKILL the pyxis user"));
            }
        }
        _ => failures.push(failure("kill_ui", "cannot look up the pyxis user")),
    }
    match systemd.stop_unit(UI_UNIT, UNIT_TIMEOUT).await {
        Ok(UnitState::Inactive | UnitState::Failed) => {}
        Ok(_) => failures.push(failure("kill_ui", "pyxis-ui.service did not stop")),
        Err(_) => failures.push(failure("kill_ui", "cannot stop pyxis-ui.service")),
    }
}

/// Step 3: stop every removable mount and vault exposure unit.
async fn unmount_all(systemd: &Systemd, failures: &mut Vec<PanicFailure>) {
    let units = match systemd.units_matching(MOUNT_UNIT_PATTERNS).await {
        Ok(units) => units,
        Err(_) => {
            failures.push(failure("unmount", "cannot list mount units"));
            return;
        }
    };
    for unit in units {
        match systemd.stop_unit(&unit, UNIT_TIMEOUT).await {
            Ok(UnitState::Inactive | UnitState::Failed) => {}
            Ok(_) => failures.push(failure("unmount", "a removable mount did not stop")),
            Err(_) => failures.push(failure("unmount", "cannot stop a removable mount")),
        }
    }
}

/// Step 3, continued: every USB storage device the user allowed is blocked
/// again (LAW-03.7), so using it after the lock needs a new explicit grant.
fn apply_usb_block_result(result: Result<usize>, failures: &mut Vec<PanicFailure>) {
    match result {
        Ok(0) => {}
        Ok(_) => failures.push(failure("usb", "a USB storage device stayed allowed")),
        Err(_) => failures.push(failure("usb", "cannot reach usbguard")),
    }
}

async fn block_usb_storage(failures: &mut Vec<PanicFailure>) {
    apply_usb_block_result(usb::block_all_storage().await, failures);
}

/// Step 4: PID1 unmounts the scratch tmpfs and mounts a fresh, empty one.
/// `pyxis-ui.service` requires the mount, so the restart propagates to it only
/// as a try-restart, which leaves the stopped UI stopped.
async fn recreate_scratch(systemd: &Systemd, failures: &mut Vec<PanicFailure>) {
    match systemd.restart_unit(SCRATCH_UNIT, UNIT_TIMEOUT).await {
        Ok(UnitState::Active) => {}
        Ok(_) => failures.push(failure("scratch", "fresh scratch tmpfs is not mounted")),
        Err(_) => failures.push(failure("scratch", "cannot restart the scratch mount")),
    }
}

/// Step 7: the UI comes back at the unlock screen.
async fn restart_ui(systemd: &Systemd, failures: &mut Vec<PanicFailure>) {
    match systemd.start_unit(UI_UNIT, UNIT_TIMEOUT).await {
        Ok(UnitState::Active) => {}
        Ok(_) => failures.push(failure("restart_ui", "pyxis-ui.service did not start")),
        Err(_) => failures.push(failure("restart_ui", "cannot start pyxis-ui.service")),
    }
}

async fn local_step(
    step: &'static str,
    action: fn() -> std::result::Result<(), &'static str>,
    failures: &mut Vec<PanicFailure>,
) {
    match tokio::task::spawn_blocking(action).await {
        Ok(Ok(())) => {}
        Ok(Err(message)) => failures.push(failure(step, message)),
        Err(_) => failures.push(failure(step, "lockdown step task failed")),
    }
}

/// True for a `LAW-03.4` staging mount unit name.
fn is_staging_unit(unit: &str) -> bool {
    unit.starts_with("run-pyxis-staging-") && unit.ends_with(".mount")
}

/// Maximum concurrent `BLKROSET` helper units during recovery or lockdown.
const BLKROSET_MAX_CONCURRENCY: usize = 8;
/// Bound for restoring `BLKROSET` at startup (each helper has its own timeout).
const RESTART_BLKROSET_TIMEOUT: Duration = Duration::from_secs(30);
/// Bound for restoring `BLKROSET` during panic lock (M8).
const LOCKDOWN_BLKROSET_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RestoreOutcome {
    AllOk,
    Failed,
    TimedOut,
}

/// Restore `BLKROSET` read-only concurrently across `whats` with bounded
/// fan-out and a total time budget.
async fn restore_many_bounded<F, Fut>(
    whats: Vec<String>,
    max_concurrency: usize,
    budget: Duration,
    restore_one: F,
) -> RestoreOutcome
where
    F: Fn(String) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    if whats.is_empty() {
        return RestoreOutcome::AllOk;
    }
    let permits = Arc::new(Semaphore::new(max_concurrency.max(1)));
    let restore_one = Arc::new(restore_one);
    let mut tasks = tokio::task::JoinSet::new();
    for what in whats {
        let permits = permits.clone();
        let restore_one = restore_one.clone();
        tasks.spawn(async move {
            let Ok(_permit) = permits.acquire_owned().await else {
                return false;
            };
            restore_one(what).await.is_ok()
        });
    }

    let run = async {
        let mut all_ok = true;
        while let Some(joined) = tasks.join_next().await {
            if !matches!(joined, Ok(true)) {
                all_ok = false;
            }
        }
        all_ok
    };

    match tokio::time::timeout(budget, run).await {
        Ok(true) => RestoreOutcome::AllOk,
        Ok(false) => RestoreOutcome::Failed,
        Err(_) => {
            tasks.abort_all();
            RestoreOutcome::TimedOut
        }
    }
}

/// Startup fail-closed `BLKROSET` recovery: on scan error, restore failure, or
/// timeout, de-authorize USB storage and record the failure rather than
/// starting open or hanging boot.
async fn recover_writable_volumes_with<RestoreOne, RestoreFut, BlockUsb, BlockUsbFut>(
    scan: Result<Vec<String>>,
    max_concurrency: usize,
    budget: Duration,
    restore_one: RestoreOne,
    block_usb: BlockUsb,
    failures: &mut Vec<PanicFailure>,
) where
    RestoreOne: Fn(String) -> RestoreFut + Send + Sync + 'static,
    RestoreFut: Future<Output = Result<()>> + Send + 'static,
    BlockUsb: FnOnce() -> BlockUsbFut,
    BlockUsbFut: Future<Output = Result<usize>>,
{
    let outcome = match scan {
        Ok(whats) => restore_many_bounded(whats, max_concurrency, budget, restore_one).await,
        Err(_) => {
            failures.push(failure(
                "blkroset",
                "cannot list writable removable volumes",
            ));
            apply_usb_block_result(block_usb().await, failures);
            return;
        }
    };
    match outcome {
        RestoreOutcome::AllOk => {}
        RestoreOutcome::Failed => {
            failures.push(failure("blkroset", "a removable volume stayed writable"));
            apply_usb_block_result(block_usb().await, failures);
        }
        RestoreOutcome::TimedOut => {
            failures.push(failure("blkroset", "BLKROSET recovery timed out"));
            apply_usb_block_result(block_usb().await, failures);
        }
    }
}

/// Steps 2-7 of LAW-05.3 (step 1, the in-process lock, ran before this).
pub(crate) async fn system_lockdown(exposed_whats: Vec<String>) -> Vec<PanicFailure> {
    lockdown(true, exposed_whats).await
}

/// M6: a sysd that starts while removable mounts or vault exposures are up
/// replaces one that died without tearing them down. Nothing in this new
/// process knows about them (no exposure watcher, no F4 removal trigger), and
/// the next UI could write into a stale vault exposure before any unlock
/// (LAW-03.4). So run steps 2-6 of the panic lock before the socket is
/// announced ready: the UI is bound to this unit (`BindsTo=`) and ordered
/// after it, so it is down until then. At a normal boot nothing matches and
/// this does nothing. `Err` when systemd cannot be asked: sysd then exits
/// and fails closed rather than serving next to mounts it cannot see.
pub(crate) async fn recover_after_restart() -> Result<Vec<PanicFailure>> {
    let systemd = Systemd::connect().await?;
    let mut stale = false;
    let mut exposed_whats = Vec::new();
    for unit in systemd.units_matching(MOUNT_UNIT_PATTERNS).await? {
        if !matches!(
            systemd.unit_state(&unit).await?,
            UnitState::Inactive | UnitState::Failed
        ) {
            stale = true;
            if is_staging_unit(&unit)
                && let Some(what) = systemd.mount_what(&unit).await.ok().flatten()
                && let Some(diskseq) = devices::mount_source_diskseq(what).await.ok().flatten()
                && !exposed_whats.contains(&diskseq)
            {
                exposed_whats.push(diskseq);
            }
        }
    }
    let mut failures = if stale {
        eprintln!("pyxis-sysd: removable mounts survived a restart; locking down");
        lockdown(false, exposed_whats).await
    } else {
        Vec::new()
    };
    // M8: also a sysd that died after clearing BLKROSET but before a staging
    // mount came up (or after it went down) leaves a writable volume with no
    // mount to find. Set every such volume read-only again concurrently within
    // the startup budget; on any failure or timeout, fail closed by
    // de-authorizing USB storage.
    let scan = devices::writable_removable_volumes().await;
    let restore_systemd = systemd.clone();
    recover_writable_volumes_with(
        scan,
        BLKROSET_MAX_CONCURRENCY,
        RESTART_BLKROSET_TIMEOUT,
        move |what| {
            let systemd = restore_systemd.clone();
            async move { devices::restore_volume_read_only(&systemd, &what).await }
        },
        usb::block_all_storage,
        &mut failures,
    )
    .await;
    Ok(failures)
}

/// M6: (re)start the UI once the socket is ready. At boot this merges with
/// the start job `multi-user.target` already queued; after a sysd restart it
/// brings back the UI that `BindsTo=` stopped.
pub(crate) async fn ensure_ui_started() -> Vec<PanicFailure> {
    let mut failures = Vec::new();
    match Systemd::connect().await {
        Ok(systemd) => restart_ui(&systemd, &mut failures).await,
        Err(_) => failures.push(failure("dbus", "cannot reach systemd")),
    }
    failures
}

async fn lockdown(restart: bool, exposed_whats: Vec<String>) -> Vec<PanicFailure> {
    let mut failures = Vec::new();
    let systemd = match Systemd::connect().await {
        Ok(systemd) => Some(systemd),
        Err(_) => {
            failures.push(failure("dbus", "cannot reach systemd"));
            None
        }
    };
    if let Some(systemd) = &systemd {
        kill_ui(systemd, &mut failures).await;
        unmount_all(systemd, &mut failures).await;
    }
    block_usb_storage(&mut failures).await;
    // M8: await bounded concurrent BLKROSET restoration before returning, so
    // non-USB removable media (or a USB device whose usbguard block failed)
    // cannot remain writable after panic_lock returns.
    if !exposed_whats.is_empty() {
        match &systemd {
            Some(systemd) => {
                let restore_systemd = systemd.clone();
                match restore_many_bounded(
                    exposed_whats,
                    BLKROSET_MAX_CONCURRENCY,
                    LOCKDOWN_BLKROSET_TIMEOUT,
                    move |what| {
                        let systemd = restore_systemd.clone();
                        async move { devices::restore_volume_read_only(&systemd, &what).await }
                    },
                )
                .await
                {
                    RestoreOutcome::AllOk => {}
                    RestoreOutcome::Failed => {
                        failures.push(failure("blkroset", "a removable volume stayed writable"));
                    }
                    RestoreOutcome::TimedOut => {
                        failures.push(failure("blkroset", "BLKROSET restore timed out"));
                    }
                }
            }
            None => {
                failures.push(failure(
                    "blkroset",
                    "cannot restore BLKROSET without systemd",
                ));
            }
        }
    }
    if let Some(systemd) = &systemd {
        recreate_scratch(systemd, &mut failures).await;
    }
    // Caches are dropped after the unmounts so their freed pages are included.
    local_step("drop_caches", flush_kernel_caches, &mut failures).await;
    local_step("rfkill", block_radios, &mut failures).await;
    if restart && let Some(systemd) = &systemd {
        restart_ui(systemd, &mut failures).await;
    }
    failures
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };

    use crate::error::Error;

    use super::{
        RestoreOutcome, is_staging_unit, recover_writable_volumes_with, restore_many_bounded,
    };

    #[test]
    fn staging_unit_matcher_identifies_only_staging_mounts() {
        assert!(is_staging_unit("run-pyxis-staging-1234\\x2dABCD.mount"));
        assert!(!is_staging_unit("run-pyxis-mounts-1234\\x2dABCD.mount"));
        assert!(!is_staging_unit("run-pyxis-vaults-1234\\x2dABCD.mount"));
        assert!(!is_staging_unit("run-pyxis-staging-1234.service"));
    }

    #[tokio::test]
    async fn restore_many_bounded_runs_concurrently_within_cap() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let whats: Vec<String> = [
            "/dev/disk/by-diskseq/1",
            "/dev/disk/by-diskseq/2",
            "/dev/disk/by-diskseq/3",
            "/dev/disk/by-diskseq/4",
            "/dev/disk/by-diskseq/5",
            "/dev/disk/by-diskseq/6",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let started = Instant::now();
        let active_ref = active.clone();
        let peak_ref = peak.clone();
        let outcome = restore_many_bounded(whats, 3, Duration::from_secs(2), move |_| {
            let active = active_ref.clone();
            let peak = peak_ref.clone();
            async move {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(60)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                Ok(())
            }
        })
        .await;

        assert_eq!(outcome, RestoreOutcome::AllOk);
        assert!(peak.load(Ordering::SeqCst) <= 3);
        assert!(peak.load(Ordering::SeqCst) >= 2);
        // 6 tasks x 60ms serial = 360ms; at concurrency 3 it takes ~120ms.
        assert!(started.elapsed() < Duration::from_millis(320));
    }

    #[tokio::test]
    async fn restore_many_bounded_reports_failure_and_timeout() {
        let whats = vec![
            "/dev/disk/by-diskseq/1".to_owned(),
            "/dev/disk/by-diskseq/2".to_owned(),
        ];
        let failed = restore_many_bounded(
            whats.clone(),
            4,
            Duration::from_secs(1),
            |what| async move {
                if what.ends_with("/2") {
                    Err(Error::io("failed"))
                } else {
                    Ok(())
                }
            },
        )
        .await;
        assert_eq!(failed, RestoreOutcome::Failed);

        let started = Instant::now();
        let timed_out =
            restore_many_bounded(whats, 4, Duration::from_millis(60), |what| async move {
                if what.ends_with("/2") {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                Ok(())
            })
            .await;
        assert_eq!(timed_out, RestoreOutcome::TimedOut);
        assert!(started.elapsed() < Duration::from_millis(500));
    }

    #[tokio::test]
    async fn startup_recovery_blocks_usb_storage_on_scan_error_failure_or_timeout() {
        // Scan error -> records failure and calls block_usb.
        {
            let blocked = Arc::new(AtomicBool::new(false));
            let blocked_ref = blocked.clone();
            let mut failures = Vec::new();
            recover_writable_volumes_with(
                Err(Error::io("dev unreadable")),
                4,
                Duration::from_secs(1),
                |_| async { Ok(()) },
                move || async move {
                    blocked_ref.store(true, Ordering::SeqCst);
                    Ok(0)
                },
                &mut failures,
            )
            .await;
            assert!(blocked.load(Ordering::SeqCst));
            assert!(failures.iter().any(|item| item.step == "blkroset"));
        }

        // Restore error -> records failure and calls block_usb (and records usb failure if any).
        {
            let blocked = Arc::new(AtomicBool::new(false));
            let blocked_ref = blocked.clone();
            let mut failures = Vec::new();
            recover_writable_volumes_with(
                Ok(vec!["/dev/disk/by-diskseq/5".to_owned()]),
                4,
                Duration::from_secs(1),
                |_| async { Err(Error::io("blockdev failed")) },
                move || async move {
                    blocked_ref.store(true, Ordering::SeqCst);
                    Ok(1)
                },
                &mut failures,
            )
            .await;
            assert!(blocked.load(Ordering::SeqCst));
            assert!(failures.iter().any(|item| item.step == "blkroset"));
            assert!(failures.iter().any(|item| item.step == "usb"));
        }

        // Restore timeout -> records failure and calls block_usb.
        {
            let blocked = Arc::new(AtomicBool::new(false));
            let blocked_ref = blocked.clone();
            let mut failures = Vec::new();
            recover_writable_volumes_with(
                Ok(vec!["/dev/disk/by-diskseq/6".to_owned()]),
                4,
                Duration::from_millis(50),
                |_| async {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Ok(())
                },
                move || async move {
                    blocked_ref.store(true, Ordering::SeqCst);
                    Ok(0)
                },
                &mut failures,
            )
            .await;
            assert!(blocked.load(Ordering::SeqCst));
            assert!(failures.iter().any(|item| item.step == "blkroset"));
        }

        // All restores succeed -> no failure and block_usb is not called.
        {
            let blocked = Arc::new(AtomicBool::new(false));
            let blocked_ref = blocked.clone();
            let mut failures = Vec::new();
            recover_writable_volumes_with(
                Ok(vec!["/dev/disk/by-diskseq/7".to_owned()]),
                4,
                Duration::from_secs(1),
                |_| async { Ok(()) },
                move || async move {
                    blocked_ref.store(true, Ordering::SeqCst);
                    Ok(0)
                },
                &mut failures,
            )
            .await;
            assert!(!blocked.load(Ordering::SeqCst));
            assert!(failures.is_empty());
        }
    }
}
