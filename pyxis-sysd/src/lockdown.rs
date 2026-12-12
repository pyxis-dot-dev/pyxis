use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::Path,
};

use nix::{
    mount::{MntFlags, MsFlags, mount, umount2},
    unistd::{Group, User},
};

use crate::ipc::PanicFailure;

const SCRATCH_PATH: &str = "/run/pyxis/scratch";
const DROP_CACHES_PATH: &str = "/proc/sys/vm/drop_caches";
const RFKILL_PATH: &str = "/dev/rfkill";

fn recreate_scratch() -> std::result::Result<(), &'static str> {
    let user = User::from_name("pyxis")
        .map_err(|_| "cannot look up pyxis user")?
        .ok_or("pyxis user does not exist")?;
    let group = Group::from_name("pyxis")
        .map_err(|_| "cannot look up pyxis group")?
        .ok_or("pyxis group does not exist")?;

    umount2(
        SCRATCH_PATH,
        MntFlags::MNT_DETACH | MntFlags::UMOUNT_NOFOLLOW,
    )
    .map_err(|_| "cannot unmount scratch")?;

    let scratch = Path::new(SCRATCH_PATH);
    match fs::symlink_metadata(scratch) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err("scratch mount point is not a direct directory");
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o0700);
            builder
                .create(scratch)
                .map_err(|_| "cannot recreate scratch directory")?;
        }
        Err(_) => return Err("cannot inspect scratch mount point"),
    }
    // tmpfs creates its root inode with these ownership/mode options. Avoid a
    // post-unmount chown(2): CAP_CHOWN is intentionally outside our bounding set.
    let options = format!(
        "mode=0700,uid={},gid={},nosuid,nodev,noexec,size=2G",
        user.uid.as_raw(),
        group.gid.as_raw()
    );
    mount(
        Some("tmpfs"),
        scratch,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        Some(options.as_str()),
    )
    .map_err(|_| "cannot mount fresh scratch tmpfs")?;
    Ok(())
}

fn flush_kernel_caches() -> std::result::Result<(), &'static str> {
    fs::write(DROP_CACHES_PATH, b"3").map_err(|_| "cannot write vm.drop_caches=3")
}

fn block_radios() -> std::result::Result<(), &'static str> {
    // struct rfkill_event: native-endian u32 index followed by four bytes.
    // RFKILL_TYPE_ALL + RFKILL_OP_CHANGE_ALL + soft-block, hard-block unchanged.
    let mut event = [0_u8; 9];
    event[5] = 3;
    event[6] = 1;
    let mut rfkill = OpenOptions::new()
        .write(true)
        .open(RFKILL_PATH)
        .map_err(|_| "cannot open rfkill control device")?;
    rfkill
        .write_all(&event)
        .map_err(|_| "cannot soft-block all radios")
}

fn system_lockdown_blocking() -> Vec<PanicFailure> {
    let mut failures = Vec::new();
    if let Err(message) = recreate_scratch() {
        failures.push(PanicFailure {
            step: "scratch",
            message,
        });
    }
    if let Err(message) = flush_kernel_caches() {
        failures.push(PanicFailure {
            step: "drop_caches",
            message,
        });
    }
    if let Err(message) = block_radios() {
        failures.push(PanicFailure {
            step: "rfkill",
            message,
        });
    }
    failures
}

/// Unmount/recreate scratch, flush caches, and block RF, attempting every step.
pub(crate) async fn system_lockdown() -> Vec<PanicFailure> {
    match tokio::task::spawn_blocking(system_lockdown_blocking).await {
        Ok(failures) => failures,
        Err(_) => vec![PanicFailure {
            step: "lockdown",
            message: "system lockdown task failed",
        }],
    }
}
