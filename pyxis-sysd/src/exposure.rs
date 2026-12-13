//! Vault directory write exposure (`LAW-03.4`, F1).
//!
//! The only read-write exposure of removable media. PID1 makes every mount
//! (C1):
//!
//! 1. the whole volume, read-write, at a root-only staging point
//!    `/run/pyxis/staging/<uuid>` (0700), bound to the device;
//! 2. the whole volume again, through a read-only bind, at the usual
//!    `/run/pyxis/mounts/<uuid>` (`LAW-03.3`);
//! 3. exactly one directory, through a read-write bind, at
//!    `/run/pyxis/vaults/<uuid>`.
//!
//! Every mount is `nosuid,nodev,noexec`. The exposure ends on release,
//! session lock, panic lock, or removal of the device (which also triggers
//! panic lock, `LAW-05.3`; see `server.rs`).

use std::{
    fs::{self, OpenOptions},
    io::{ErrorKind, Read},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

use nix::{
    fcntl::OFlag,
    unistd::{Gid, Uid, chown},
};

use crate::{
    devices::{
        MOUNT_ROOT, MOUNT_TIMEOUT, TrackedVolume, UsbIdentity, mount_source_diskseq,
        parse_diskseq_what, prepare_mount_root, prepare_target, restore_volume_read_only,
        rw_filesystem_policy, set_volume_access, valid_component, validate_volume,
    },
    error::{Error, ErrorCode, Result},
    ipc::VaultExposure,
    phrase::valid_vault_directory,
    systemd::{BlockAccess, Systemd, TransientMount, UnitState, unit_name_from_path},
    usb,
};

/// Root-only: the UI never sees the read-write volume.
const STAGING_ROOT: &str = "/run/pyxis/staging";
pub(crate) const VAULT_ROOT: &str = "/run/pyxis/vaults";
/// The staging mount of the whole volume. Filesystem options are appended.
const STAGING_MOUNT_OPTIONS: &str = "rw,nosuid,nodev,noexec";
/// The rest of the volume, as the UI sees it (`LAW-03.3`).
const READ_ONLY_BIND_MOUNT_OPTIONS: &str = "bind,ro,nosuid,nodev,noexec";
/// The one writable directory (`LAW-03.4`).
const VAULT_BIND_MOUNT_OPTIONS: &str = "bind,rw,nosuid,nodev,noexec";
const HEADER_FILE: &str = "vault.pxh";
const CONTAINER_FILE: &str = "vault.pxc";
/// `pyxis-core`'s vault header magic (`vault.rs`).
const HEADER_MAGIC: &[u8; 4] = b"PYXH";

/// True if `path` lies under the root-only staging directory of an exposure.
pub(crate) fn is_staging_path(path: &str) -> bool {
    path.starts_with(STAGING_ROOT)
        && path
            .as_bytes()
            .get(STAGING_ROOT.len())
            .is_some_and(|byte| *byte == b'/')
}

/// Per-exposure state retained by the daemon while a `LAW-03.4` exposure is
/// live.
///
/// Only a directory that this `pyxis-sysd` process created with `create: true`
/// is recorded here, so `vault_release` or `session_lock` can `rmdir` it if it
/// is still empty. Pre-existing directories (`create: false`) store `None` and
/// are never removed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ActiveExposure {
    created_directory: Option<String>,
}

impl ActiveExposure {
    pub(crate) fn existing() -> Self {
        Self {
            created_directory: None,
        }
    }

    fn created(directory: String) -> Self {
        Self {
            created_directory: Some(directory),
        }
    }
}

/// Outcome of trying to remove an empty vault directory created by this
/// exposure.
#[derive(Debug, PartialEq, Eq)]
enum CreatedDirCleanup {
    /// The exposure used a pre-existing directory; nothing to remove.
    NotCreated,
    /// The created directory was still empty and was removed.
    Removed,
    /// The created directory is non-empty (`ENOTEMPTY`/`EEXIST`); kept.
    KeptNonEmpty,
    /// The created directory is already absent (`ENOENT`).
    AlreadyGone,
    /// Refused to remove: invalid name, or staging root / target is a symlink
    /// or not a real directory.
    SkippedUnsafe,
    /// Metadata inspection or `rmdir` failed with another I/O error.
    Failed,
}

/// The three mount units of one exposure.
pub(crate) struct ExposureUnits {
    pub(crate) vault: String,
    pub(crate) read_only: String,
    pub(crate) staging: String,
}

impl ExposureUnits {
    pub(crate) fn for_uuid(uuid: &str) -> Result<Self> {
        Ok(Self {
            vault: unit_name_from_path(&format!("{VAULT_ROOT}/{uuid}"), ".mount")?,
            read_only: unit_name_from_path(&format!("{MOUNT_ROOT}/{uuid}"), ".mount")?,
            staging: unit_name_from_path(&format!("{STAGING_ROOT}/{uuid}"), ".mount")?,
        })
    }
}

/// A directory sysd itself made, owned by root, with `mode`.
fn prepare_directory(path: &Path, mode: u32, group: Option<Gid>) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(Error::new(
                ErrorCode::Conflict,
                "exposure mount point is not a directory",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .mode(mode)
                .create(path)
                .map_err(|_| Error::io("cannot create an exposure mount point"))?;
        }
        Err(_) => return Err(Error::io("cannot inspect an exposure mount point")),
    }
    if let Some(group) = group {
        chown(path, Some(Uid::from_raw(0)), Some(group))
            .map_err(|_| Error::io("cannot own an exposure mount point"))?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|_| Error::io("cannot secure an exposure mount point"))
}

/// What `expose` mounts, checked before any mount exists.
struct Plan {
    uuid: String,
    device: String,
    what: String,
    device_unit: String,
    fstype: &'static str,
    staging_options: String,
    staging: String,
    read_only: String,
    vault: String,
    group: Gid,
    usb: Option<UsbIdentity>,
}

/// Validate the request and the volume. Touches no mount point: they may
/// still be mounts (a read-only mount, or a live exposure).
fn plan_blocking(requested: &str, directory: &str) -> Result<Plan> {
    if !valid_vault_directory(directory) {
        return Err(Error::invalid("invalid vault directory name"));
    }
    let volume = validate_volume(requested)?;
    let (fstype, extra) =
        rw_filesystem_policy(&volume.filesystem, volume.group).ok_or(Error::new(
            ErrorCode::Unsupported,
            "filesystem is not on the read-write allowlist",
        ))?;
    let staging = Path::new(STAGING_ROOT).join(&volume.uuid);
    let read_only = Path::new(MOUNT_ROOT).join(&volume.uuid);
    let vault = Path::new(VAULT_ROOT).join(&volume.uuid);
    let text = |path: &Path| {
        path.to_str()
            .map(str::to_owned)
            .ok_or(Error::invalid("mount point is not UTF-8"))
    };
    Ok(Plan {
        staging: text(&staging)?,
        read_only: text(&read_only)?,
        vault: text(&vault)?,
        uuid: volume.uuid,
        device: volume.public.device,
        what: volume.what,
        device_unit: volume.device_unit,
        fstype,
        staging_options: format!("{STAGING_MOUNT_OPTIONS},{extra}"),
        group: volume.group,
        usb: volume.usb,
    })
}

/// The three mount points, once none of them is mounted. Staging is 0700
/// root:root, so only sysd and PID1 reach the writable volume.
fn prepare_points_blocking(plan: &Plan) -> Result<()> {
    let root = Some(Gid::from_raw(0));
    prepare_directory(Path::new(STAGING_ROOT), 0o0700, root)?;
    prepare_directory(Path::new(&plan.staging), 0o0700, root)?;
    prepare_mount_root(plan.group)?;
    prepare_target(Path::new(&plan.read_only), plan.group)?;
    prepare_directory(Path::new(VAULT_ROOT), 0o0750, Some(plan.group))?;
    prepare_directory(Path::new(&plan.vault), 0o0750, Some(plan.group))
}

/// `LAW-03.4`: the directory either holds a real vault, or is new and was
/// made by sysd. FAT and exFAT have no symlinks, so nothing on the volume
/// can redirect the bind PID1 makes next.
fn check_directory_blocking(staging: &str, directory: &str, create: bool) -> Result<()> {
    let path = Path::new(staging).join(directory);
    if create {
        return fs::DirBuilder::new()
            .mode(0o0770)
            .create(&path)
            .map_err(|error| match error.kind() {
                ErrorKind::AlreadyExists => {
                    Error::new(ErrorCode::Conflict, "the vault directory already exists")
                }
                _ => Error::io("cannot create the vault directory"),
            });
    }
    let metadata = fs::symlink_metadata(&path).map_err(|error| match error.kind() {
        ErrorKind::NotFound => Error::new(ErrorCode::NotFound, "no such vault directory"),
        _ => Error::io("cannot inspect the vault directory"),
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "the vault directory is not a real directory",
        ));
    }
    for name in [HEADER_FILE, CONTAINER_FILE] {
        let file = fs::symlink_metadata(path.join(name))
            .map_err(|_| Error::new(ErrorCode::NotFound, "the directory holds no vault"))?;
        if !file.file_type().is_file() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "the vault files are not regular files",
            ));
        }
    }
    let mut magic = [0_u8; 4];
    OpenOptions::new()
        .read(true)
        .custom_flags(OFlag::O_NOFOLLOW.bits())
        .open(path.join(HEADER_FILE))
        .and_then(|mut header| header.read_exact(&mut magic))
        .map_err(|_| Error::io("cannot read the vault header"))?;
    if &magic != HEADER_MAGIC {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "the directory holds no Pyxis vault",
        ));
    }
    Ok(())
}

/// Stop the given units, innermost first. Best effort; true if all stopped.
/// A unit systemd does not have is already stopped: `StopUnit` would refuse
/// it as "not loaded" (e.g. no read-only mount before an exposure).
pub(crate) async fn stop_units(systemd: &Systemd, units: &[&str]) -> bool {
    let mut stopped = true;
    for unit in units {
        if matches!(systemd.unit_state(unit).await, Ok(UnitState::Inactive)) {
            continue;
        }
        stopped &= matches!(
            systemd.stop_unit(unit, MOUNT_TIMEOUT).await,
            Ok(UnitState::Inactive | UnitState::Failed)
        );
    }
    stopped
}

async fn start(systemd: &Systemd, mount: &TransientMount<'_>) -> Result<()> {
    match systemd.start_transient_mount(mount, MOUNT_TIMEOUT).await? {
        UnitState::Active => Ok(()),
        _ => Err(Error::new(
            ErrorCode::Mount,
            "a vault exposure mount failed",
        )),
    }
}

/// Best-effort removal of an empty directory that this `pyxis-sysd` process
/// created during `vault_expose { create: true }`.
///
/// Operates relative to `staging_root` using the single-component validated
/// directory name, re-checks `symlink_metadata` so symlinks are never followed
/// or removed, and uses plain `rmdir` (`fs::remove_dir`, never recursive) so
/// any non-empty directory is kept untouched.
fn remove_empty_created_dir_blocking(
    staging_root: &Path,
    active: &ActiveExposure,
) -> CreatedDirCleanup {
    let Some(directory) = active.created_directory.as_deref() else {
        return CreatedDirCleanup::NotCreated;
    };
    if !valid_vault_directory(directory) {
        return CreatedDirCleanup::SkippedUnsafe;
    }
    let root_metadata = match fs::symlink_metadata(staging_root) {
        Ok(metadata) => metadata,
        Err(_) => return CreatedDirCleanup::Failed,
    };
    if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
        return CreatedDirCleanup::SkippedUnsafe;
    }

    let target = staging_root.join(directory);
    let metadata = match fs::symlink_metadata(&target) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return CreatedDirCleanup::AlreadyGone;
        }
        Err(_) => return CreatedDirCleanup::Failed,
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return CreatedDirCleanup::SkippedUnsafe;
    }

    match fs::remove_dir(&target) {
        Ok(()) => CreatedDirCleanup::Removed,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DirectoryNotEmpty | ErrorKind::AlreadyExists
            ) =>
        {
            CreatedDirCleanup::KeptNonEmpty
        }
        Err(error) if error.kind() == ErrorKind::NotFound => CreatedDirCleanup::AlreadyGone,
        Err(_) => CreatedDirCleanup::Failed,
    }
}

/// Stop an exposure's mounts innermost first. If this exposure created the
/// vault directory (`create: true`), try a non-recursive `rmdir` after the
/// vault bind (and read-only bind) have stopped and while the read-write
/// staging mount is still active. Any failure to remove the directory is
/// logged with a static message (never the folder name, `LAW-07.1`) and never
/// fails the teardown.
async fn teardown(
    systemd: &Systemd,
    uuid: &str,
    units: &ExposureUnits,
    active: &ActiveExposure,
) -> bool {
    let vault_stopped = stop_units(systemd, &[&units.vault]).await;
    let read_only_stopped = stop_units(systemd, &[&units.read_only]).await;

    if vault_stopped
        && active.created_directory.is_some()
        && valid_component(uuid, 64)
        && matches!(
            systemd.unit_state(&units.staging).await,
            Ok(UnitState::Active)
        )
    {
        let staging = Path::new(STAGING_ROOT).join(uuid);
        let active = active.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            remove_empty_created_dir_blocking(&staging, &active)
        })
        .await;
        match outcome {
            Ok(
                CreatedDirCleanup::NotCreated
                | CreatedDirCleanup::Removed
                | CreatedDirCleanup::KeptNonEmpty
                | CreatedDirCleanup::AlreadyGone,
            ) => {}
            Ok(CreatedDirCleanup::SkippedUnsafe) => {
                eprintln!(
                    "pyxis-sysd: skipped removing created vault directory (not a real directory)"
                );
            }
            Ok(CreatedDirCleanup::Failed) | Err(_) => {
                eprintln!("pyxis-sysd: could not remove empty created vault directory");
            }
        }
    }

    let staging_stopped = stop_units(systemd, &[&units.staging]).await;
    vault_stopped && read_only_stopped && staging_stopped
}

/// Expose `directory` of the volume on `requested` read-write
/// (`LAW-03.4`). The caller checks that a session is unlocked.
pub(crate) async fn expose(
    requested: String,
    directory: String,
    create: bool,
) -> Result<(VaultExposure, TrackedVolume, ActiveExposure)> {
    let plan = {
        let directory = directory.clone();
        tokio::task::spawn_blocking(move || plan_blocking(&requested, &directory))
            .await
            .map_err(|_| Error::io("vault exposure task failed"))??
    };
    let units = ExposureUnits::for_uuid(&plan.uuid)?;
    let systemd = Systemd::connect().await?;
    if systemd.unit_state(&units.vault).await? != UnitState::Inactive
        || systemd.unit_state(&units.staging).await? != UnitState::Inactive
    {
        return Err(Error::new(
            ErrorCode::Conflict,
            "a directory of this volume is already exposed",
        ));
    }
    // The read-only mount becomes the read-only bind of the staging mount.
    if !stop_units(&systemd, &[&units.read_only]).await {
        return Err(Error::new(
            ErrorCode::Mount,
            "the read-only mount did not stop",
        ));
    }
    let plan = tokio::task::spawn_blocking(move || prepare_points_blocking(&plan).map(|()| plan))
        .await
        .map_err(|_| Error::io("vault exposure task failed"))??;
    // M8: clear BLKROSET only for this validated LAW-03.4 staging mount.
    // Fails closed: if clearing read-only fails, refuse the exposure.
    if let Err(error) = set_volume_access(&systemd, &plan.what, BlockAccess::ReadWrite).await {
        // The helper may have run even if its unit's result was not seen.
        if restore_volume_read_only(&systemd, &plan.what)
            .await
            .is_err()
        {
            eprintln!("pyxis-sysd: could not restore BLKROSET after a failed clear");
        }
        return Err(error);
    }
    let mut created_dir = false;
    let result = mount_all(
        &systemd,
        &plan,
        &units,
        &directory,
        create,
        &mut created_dir,
    )
    .await;
    let active = if created_dir {
        ActiveExposure::created(directory.clone())
    } else {
        ActiveExposure::existing()
    };
    if result.is_err() {
        teardown(&systemd, &plan.uuid, &units, &active).await;
        if restore_volume_read_only(&systemd, &plan.what)
            .await
            .is_err()
        {
            eprintln!("pyxis-sysd: could not restore BLKROSET after a failed exposure");
        }
    }
    result?;
    let usbguard_id = match &plan.usb {
        Some(identity) => usb::find_storage_device_id(&identity.port, &identity.usb_id)
            .await
            .ok()
            .flatten(),
        None => None,
    };
    let tracked = TrackedVolume {
        what: plan.what,
        usbguard_id,
    };
    let exposure = VaultExposure {
        device: plan.device,
        uuid: plan.uuid,
        directory,
        mount_point: plan.vault,
    };
    Ok((exposure, tracked, active))
}

async fn mount_all(
    systemd: &Systemd,
    plan: &Plan,
    units: &ExposureUnits,
    directory: &str,
    create: bool,
    created_directory: &mut bool,
) -> Result<()> {
    start(
        systemd,
        &TransientMount {
            description: "pyxisOS vault volume (staging, root only)",
            what: &plan.what,
            where_: &plan.staging,
            fstype: Some(plan.fstype),
            options: &plan.staging_options,
            binds_to: &plan.device_unit,
        },
    )
    .await?;
    {
        let staging = plan.staging.clone();
        let directory = directory.to_owned();
        tokio::task::spawn_blocking(move || check_directory_blocking(&staging, &directory, create))
            .await
            .map_err(|_| Error::io("vault directory check failed"))??;
        if create {
            *created_directory = true;
        }
    }
    start(
        systemd,
        &TransientMount {
            description: "pyxisOS removable media (read-only)",
            what: &plan.staging,
            where_: &plan.read_only,
            fstype: None,
            options: READ_ONLY_BIND_MOUNT_OPTIONS,
            binds_to: &units.staging,
        },
    )
    .await?;
    let source = format!("{}/{directory}", plan.staging);
    start(
        systemd,
        &TransientMount {
            description: "pyxisOS vault directory (read-write)",
            what: &source,
            where_: &plan.vault,
            fstype: None,
            options: VAULT_BIND_MOUNT_OPTIONS,
            binds_to: &units.staging,
        },
    )
    .await
}

/// Pick the authoritative `by-diskseq` path to re-lock read-only when an
/// exposure ends: prefer the live staging unit's `What`, falling back to the
/// daemon's tracked record if the staging unit was already stopped.
fn select_release_what(staging_what: Option<&str>, tracked_what: Option<&str>) -> Option<String> {
    staging_what
        .filter(|what| parse_diskseq_what(what).is_some())
        .or_else(|| tracked_what.filter(|what| parse_diskseq_what(what).is_some()))
        .map(str::to_owned)
}

/// End the exposure of `uuid`: unmount the vault bind and the read-only bind,
/// remove the created vault directory if it is still empty while staging is
/// mounted, then unmount the staging mount and restore `BLKROSET` read-only
/// on the block volume (M8). The volume is left unmounted.
pub(crate) async fn release(
    uuid: &str,
    active: &ActiveExposure,
    tracked_what: Option<&str>,
) -> Result<()> {
    let units = ExposureUnits::for_uuid(uuid)?;
    let systemd = Systemd::connect().await?;
    let staging_what = match systemd.mount_what(&units.staging).await.ok().flatten() {
        Some(what) => mount_source_diskseq(what).await.ok().flatten(),
        None => None,
    };
    let what = select_release_what(staging_what.as_deref(), tracked_what);
    let stopped = teardown(&systemd, uuid, &units, active).await;
    let restored = match what {
        Some(what) => restore_volume_read_only(&systemd, &what).await,
        None => Ok(()),
    };
    if !stopped {
        return Err(Error::new(
            ErrorCode::Mount,
            "a vault exposure mount did not stop",
        ));
    }
    restored
}

/// True while the vault bind of `uuid` is mounted.
pub(crate) async fn is_active(uuid: &str) -> Result<bool> {
    let units = ExposureUnits::for_uuid(uuid)?;
    let systemd = Systemd::connect().await?;
    Ok(systemd.unit_state(&units.vault).await? == UnitState::Active)
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    use super::{
        ActiveExposure, CreatedDirCleanup, ExposureUnits, READ_ONLY_BIND_MOUNT_OPTIONS,
        STAGING_MOUNT_OPTIONS, VAULT_BIND_MOUNT_OPTIONS, is_staging_path,
        remove_empty_created_dir_blocking, select_release_what,
    };

    fn unique_temp_dir(label: &str) -> Result<PathBuf, std::io::Error> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "pyxis-sysd-exposure-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(path)
    }

    #[test]
    fn every_exposure_mount_is_inert() {
        for options in [
            STAGING_MOUNT_OPTIONS,
            READ_ONLY_BIND_MOUNT_OPTIONS,
            VAULT_BIND_MOUNT_OPTIONS,
        ] {
            let set: Vec<&str> = options.split(',').collect();
            for required in ["nosuid", "nodev", "noexec"] {
                assert!(set.contains(&required), "{options}");
            }
        }
        assert!(READ_ONLY_BIND_MOUNT_OPTIONS.split(',').any(|o| o == "ro"));
    }

    #[test]
    fn exposure_units_are_escaped_per_uuid() -> Result<(), crate::Error> {
        let units = ExposureUnits::for_uuid("1234-ABCD")?;
        assert_eq!(units.vault, "run-pyxis-vaults-1234\\x2dABCD.mount");
        assert_eq!(units.read_only, "run-pyxis-mounts-1234\\x2dABCD.mount");
        assert_eq!(units.staging, "run-pyxis-staging-1234\\x2dABCD.mount");
        Ok(())
    }

    #[test]
    fn staging_path_check_requires_directory_boundary() {
        assert!(is_staging_path("/run/pyxis/staging/1234-ABCD"));
        assert!(!is_staging_path("/run/pyxis/staging"));
        assert!(!is_staging_path("/run/pyxis/staging-other/1234"));
        assert!(!is_staging_path("/dev/disk/by-diskseq/9-part1"));
    }

    #[test]
    fn empty_created_folder_is_removed() -> Result<(), std::io::Error> {
        let staging = unique_temp_dir("empty-created")?;
        let vault = staging.join("NewVault");
        fs::create_dir(&vault)?;

        let outcome = remove_empty_created_dir_blocking(
            &staging,
            &ActiveExposure::created("NewVault".to_owned()),
        );
        assert_eq!(outcome, CreatedDirCleanup::Removed);
        assert!(!vault.exists());
        assert!(staging.exists());

        let _ = fs::remove_dir_all(&staging);
        Ok(())
    }

    #[test]
    fn non_empty_created_folder_is_kept() -> Result<(), std::io::Error> {
        let staging = unique_temp_dir("non-empty")?;

        // Directory with a file inside is kept.
        let with_file = staging.join("WithFile");
        fs::create_dir(&with_file)?;
        fs::write(with_file.join("vault.pxh"), b"PYXH")?;
        let outcome = remove_empty_created_dir_blocking(
            &staging,
            &ActiveExposure::created("WithFile".to_owned()),
        );
        assert_eq!(outcome, CreatedDirCleanup::KeptNonEmpty);
        assert!(with_file.is_dir());
        assert!(with_file.join("vault.pxh").is_file());

        // Directory with an empty subdirectory is also kept (never recursive).
        let with_subdir = staging.join("WithSubdir");
        fs::create_dir_all(with_subdir.join("nested"))?;
        let outcome = remove_empty_created_dir_blocking(
            &staging,
            &ActiveExposure::created("WithSubdir".to_owned()),
        );
        assert_eq!(outcome, CreatedDirCleanup::KeptNonEmpty);
        assert!(with_subdir.join("nested").is_dir());

        let _ = fs::remove_dir_all(&staging);
        Ok(())
    }

    #[test]
    fn preexisting_folder_is_never_removed_even_when_empty() -> Result<(), std::io::Error> {
        let staging = unique_temp_dir("preexisting")?;
        let vault = staging.join("ExistingVault");
        fs::create_dir(&vault)?;

        let outcome = remove_empty_created_dir_blocking(&staging, &ActiveExposure::existing());
        assert_eq!(outcome, CreatedDirCleanup::NotCreated);
        assert!(vault.is_dir());

        let _ = fs::remove_dir_all(&staging);
        Ok(())
    }

    #[test]
    fn symlink_in_place_of_folder_is_kept_and_not_followed() -> Result<(), std::io::Error> {
        let root = unique_temp_dir("symlink")?;
        let staging = root.join("staging");
        let outside = root.join("outside-empty");
        fs::create_dir(&staging)?;
        fs::create_dir(&outside)?;

        let link = staging.join("VaultLink");
        std::os::unix::fs::symlink(&outside, &link)?;

        let outcome = remove_empty_created_dir_blocking(
            &staging,
            &ActiveExposure::created("VaultLink".to_owned()),
        );
        assert_eq!(outcome, CreatedDirCleanup::SkippedUnsafe);
        assert!(
            fs::symlink_metadata(&link).is_ok_and(|meta| meta.file_type().is_symlink()),
            "symlink itself must remain untouched"
        );
        assert!(outside.is_dir(), "symlink target must not be removed");

        // Regular file in place of the folder is likewise untouched.
        let file = staging.join("RegularFile");
        fs::write(&file, b"data")?;
        let outcome = remove_empty_created_dir_blocking(
            &staging,
            &ActiveExposure::created("RegularFile".to_owned()),
        );
        assert_eq!(outcome, CreatedDirCleanup::SkippedUnsafe);
        assert!(file.is_file());

        // Symlink as staging root is also refused and never followed.
        let staging_link = root.join("staging-link");
        let real_dir = root.join("real-staging");
        fs::create_dir_all(real_dir.join("InnerEmpty"))?;
        std::os::unix::fs::symlink(&real_dir, &staging_link)?;
        let outcome = remove_empty_created_dir_blocking(
            &staging_link,
            &ActiveExposure::created("InnerEmpty".to_owned()),
        );
        assert_eq!(outcome, CreatedDirCleanup::SkippedUnsafe);
        assert!(real_dir.join("InnerEmpty").is_dir());

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn invalid_names_and_missing_dirs_are_handled_safely() -> Result<(), std::io::Error> {
        let root = unique_temp_dir("edge-cases")?;
        let staging = root.join("staging");
        let sibling = root.join("sibling-empty");
        fs::create_dir(&staging)?;
        fs::create_dir(&sibling)?;

        for bad in ["", ".", "..", "../sibling-empty", "a/b", "a\\b"] {
            let outcome = remove_empty_created_dir_blocking(
                &staging,
                &ActiveExposure::created(bad.to_owned()),
            );
            assert_eq!(outcome, CreatedDirCleanup::SkippedUnsafe, "{bad}");
        }
        assert!(sibling.is_dir());

        let missing = remove_empty_created_dir_blocking(
            &staging,
            &ActiveExposure::created("AlreadyRemoved".to_owned()),
        );
        assert_eq!(missing, CreatedDirCleanup::AlreadyGone);

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn release_what_prefers_validated_staging_then_tracked() {
        assert_eq!(
            select_release_what(
                Some("/dev/disk/by-diskseq/9-part1"),
                Some("/dev/disk/by-diskseq/8-part1")
            )
            .as_deref(),
            Some("/dev/disk/by-diskseq/9-part1")
        );
        assert_eq!(
            select_release_what(None, Some("/dev/disk/by-diskseq/8-part1")).as_deref(),
            Some("/dev/disk/by-diskseq/8-part1")
        );
        assert_eq!(
            select_release_what(Some("/dev/sdb1"), Some("/dev/disk/by-diskseq/8-part1")).as_deref(),
            Some("/dev/disk/by-diskseq/8-part1")
        );
        assert_eq!(
            select_release_what(Some("/run/pyxis/staging/1234"), Some("/dev/sdb1")),
            None
        );
        assert_eq!(select_release_what(None, None), None);
    }
}
