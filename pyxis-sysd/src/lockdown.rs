//! The system half of panic lock (LAW-05.3, F4).
//!
//! Every step is attempted even if an earlier one failed, and every unit or
//! mount action goes to PID1 over D-Bus (LAW-01.4, C1): sysd's own mount
//! namespace is private, so a local `umount(2)` would leave the host's and the
//! UI's view untouched.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    time::Duration,
};

use nix::unistd::User;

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
async fn block_usb_storage(failures: &mut Vec<PanicFailure>) {
    match usb::block_all_storage().await {
        Ok(0) => {}
        Ok(_) => failures.push(failure("usb", "a USB storage device stayed allowed")),
        Err(_) => failures.push(failure("usb", "cannot reach usbguard")),
    }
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

/// Best-effort restoration of `BLKROSET` read-only on volumes that were
/// exposed read-write before panic lock or crash recovery (M8). Run in a
/// detached task so the panic path never waits on slow or hostile media.
async fn restore_read_only_best_effort(whats: Vec<String>) {
    let Ok(systemd) = Systemd::connect().await else {
        return;
    };
    for what in whats {
        if devices::restore_volume_read_only(&systemd, &what)
            .await
            .is_err()
        {
            eprintln!("pyxis-sysd: best-effort BLKROSET after lockdown failed");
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
    // mount to find. Set every such volume read-only again, and wait for it
    // (bounded) before the UI is started.
    let restore = async {
        let mut ok = true;
        for what in devices::writable_removable_volumes().await {
            if devices::restore_volume_read_only(&systemd, &what)
                .await
                .is_err()
            {
                ok = false;
            }
        }
        ok
    };
    match tokio::time::timeout(RESTART_BLKROSET_TIMEOUT, restore).await {
        Ok(true) => {}
        Ok(false) | Err(_) => {
            failures.push(failure("blkroset", "a removable volume stayed writable"));
        }
    }
    Ok(failures)
}

/// Bound for restoring BLKROSET at startup (each helper has its own timeout).
const RESTART_BLKROSET_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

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
    // M8: restore BLKROSET read-only in a detached best-effort task so the
    // panic path never waits on slow devices or an extra transient unit. USB
    // sticks are already de-authorized above; this covers non-USB removable
    // media or a failed usbguard call.
    if !exposed_whats.is_empty() {
        tokio::spawn(restore_read_only_best_effort(exposed_whats));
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
    use super::is_staging_unit;

    #[test]
    fn staging_unit_matcher_identifies_only_staging_mounts() {
        assert!(is_staging_unit("run-pyxis-staging-1234\\x2dABCD.mount"));
        assert!(!is_staging_unit("run-pyxis-mounts-1234\\x2dABCD.mount"));
        assert!(!is_staging_unit("run-pyxis-vaults-1234\\x2dABCD.mount"));
        assert!(!is_staging_unit("run-pyxis-staging-1234.service"));
    }
}
