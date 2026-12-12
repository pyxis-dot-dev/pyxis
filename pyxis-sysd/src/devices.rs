use std::{
    fs::{self, Metadata},
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

use std::time::Duration;

use nix::{
    sys::stat::SFlag,
    unistd::{Gid, Group, Uid, chown},
};

use crate::{
    error::{Error, ErrorCode, Result},
    ipc::{MountInfo, RemovableDevice},
    systemd::{Systemd, TransientMount, UnitState, unit_name_from_path},
};

const DEV_ROOT: &str = "/dev";
const SYSFS_BLOCK_ROOT: &str = "/sys/class/block";
const UDEV_DATA_ROOT: &str = "/run/udev/data";
pub(crate) const MOUNT_ROOT: &str = "/run/pyxis/mounts";
const DISKSEQ_ROOT: &str = "/dev/disk/by-diskseq";
/// A hostile or failing stick must not hang the broker (M8).
pub(crate) const MOUNT_TIMEOUT: Duration = Duration::from_secs(30);
/// Every removable mount is read-only and inert (LAW-03.3). Filesystem-specific
/// options are appended to this, never substituted for it.
const BASE_MOUNT_OPTIONS: &str = "ro,nosuid,nodev,noexec";
/// Partition types of an OS image (UAPI Discoverable Partitions, as udev
/// reports them in `ID_PART_ENTRY_TYPE`): the EFI system partition (GPT and
/// MBR), XBOOTLDR, and the x86-64 root, `/usr`, verity and verity-signature
/// partitions. sysd never lists or mounts them, on the pyxisOS stick or any
/// other, so a vault partition can share the boot stick while the image's
/// own partitions stay untouched (LAW-03.6).
const OS_IMAGE_PARTITION_TYPES: [&str; 9] = [
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", // esp
    "0xef",                                 // esp (MBR)
    "bc13c2ff-59e6-4262-a352-b275fd6f7172", // xbootldr
    "4f68bce3-e8cd-4db1-96e7-fbcaf984b709", // root-x86-64
    "8484680c-9521-48c6-9c11-b0720656f69e", // usr-x86-64
    "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5", // root-x86-64-verity
    "77ff5f63-e7b6-4633-acf4-1565b864c0e6", // usr-x86-64-verity
    "41092b05-9fc8-4523-994f-2def0408b176", // root-x86-64-verity-sig
    "e7bb33fb-06cf-4e81-8273-e543b413e2e2", // usr-x86-64-verity-sig
];

#[derive(Default)]
struct UdevProperties {
    uuid: Option<String>,
    filesystem: Option<String>,
    partition_type: Option<String>,
    partition_table: bool,
    removable: bool,
    usb: bool,
}

struct ValidatedDevice {
    path: PathBuf,
    sysfs_path: PathBuf,
    properties: UdevProperties,
}

pub(crate) fn valid_component(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value != "."
        && value != ".."
        && !value.contains("..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn is_block_device(metadata: &Metadata) -> bool {
    let file_type = metadata.mode() & SFlag::S_IFMT.bits();
    SFlag::from_bits_truncate(file_type) == SFlag::S_IFBLK
}

fn read_udev_properties(sysfs_path: &Path) -> Result<UdevProperties> {
    let device_number = fs::read_to_string(sysfs_path.join("dev"))
        .map_err(|_| Error::io("cannot read block-device number"))?;
    let (major, minor) = device_number
        .trim()
        .split_once(':')
        .ok_or(Error::io("invalid block-device number"))?;
    let major = major
        .parse::<u64>()
        .map_err(|_| Error::io("invalid block-device major number"))?;
    let minor = minor
        .parse::<u64>()
        .map_err(|_| Error::io("invalid block-device minor number"))?;
    let udev_path = Path::new(UDEV_DATA_ROOT).join(format!("b{major}:{minor}"));
    let data = match fs::read_to_string(udev_path) {
        Ok(data) => data,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(UdevProperties::default());
        }
        Err(_) => return Err(Error::io("cannot read udev block-device metadata")),
    };

    let mut properties = UdevProperties::default();
    for line in data.lines() {
        if let Some(value) = line.strip_prefix("E:ID_FS_UUID=") {
            properties.uuid = Some(value.to_owned());
        } else if let Some(value) = line.strip_prefix("E:ID_FS_TYPE=") {
            properties.filesystem = Some(value.to_owned());
        } else if let Some(value) = line.strip_prefix("E:ID_PART_ENTRY_TYPE=") {
            properties.partition_type = Some(value.to_ascii_lowercase());
        } else if line.starts_with("E:ID_PART_TABLE_TYPE=") {
            properties.partition_table = true;
        } else if line == "E:ID_REMOVABLE=1" {
            properties.removable = true;
        } else if line == "E:ID_BUS=usb" {
            properties.usb = true;
        }
    }
    Ok(properties)
}

fn sysfs_reports_removable(sysfs_path: &Path) -> bool {
    if fs::read_to_string(sysfs_path.join("removable")).is_ok_and(|value| value.trim() == "1") {
        return true;
    }
    if !sysfs_path.join("partition").exists() {
        return false;
    }
    sysfs_path.parent().is_some_and(|parent| {
        fs::read_to_string(parent.join("removable")).is_ok_and(|value| value.trim() == "1")
    })
}

/// `path` is exactly `/dev/<name>`: root, `dev`, `name`, nothing else.
fn is_direct_dev_child(path: &Path, name: &str) -> bool {
    let mut components = path.components();
    matches!(components.next(), Some(Component::RootDir))
        && matches!(components.next(), Some(Component::Normal(dev)) if dev == "dev")
        && matches!(components.next(), Some(Component::Normal(child)) if child == name)
        && components.next().is_none()
}

fn inspect_device(requested: &str) -> Result<ValidatedDevice> {
    let name = requested
        .strip_prefix("/dev/")
        .ok_or(Error::invalid("device must be a direct /dev path"))?;
    if !valid_component(name, 255) || name.contains('/') {
        return Err(Error::invalid("invalid block-device path"));
    }

    let requested_path = Path::new(requested);
    if !is_direct_dev_child(requested_path, name) {
        return Err(Error::invalid("block-device path traversal rejected"));
    }

    let original_metadata = fs::symlink_metadata(requested_path)
        .map_err(|_| Error::new(ErrorCode::NotFound, "block device not found"))?;
    if original_metadata.file_type().is_symlink() || !is_block_device(&original_metadata) {
        return Err(Error::invalid("device is not a direct block special file"));
    }

    let canonical = fs::canonicalize(requested_path)
        .map_err(|_| Error::io("cannot canonicalize block-device path"))?;
    if canonical.parent() != Some(Path::new(DEV_ROOT))
        || canonical.file_name() != requested_path.file_name()
    {
        return Err(Error::invalid(
            "device does not resolve directly under /dev",
        ));
    }
    let canonical_metadata =
        fs::metadata(&canonical).map_err(|_| Error::io("cannot inspect canonical block device"))?;
    if !is_block_device(&canonical_metadata) {
        return Err(Error::invalid("canonical path is not S_IFBLK"));
    }

    let sysfs_path = fs::canonicalize(Path::new(SYSFS_BLOCK_ROOT).join(name))
        .map_err(|_| Error::io("cannot canonicalize sysfs block-device path"))?;
    if sysfs_path.file_name() != Some(std::ffi::OsStr::new(name)) {
        return Err(Error::invalid("sysfs block-device name mismatch"));
    }
    let properties = read_udev_properties(&sysfs_path)?;

    Ok(ValidatedDevice {
        path: canonical,
        sysfs_path,
        properties,
    })
}

fn is_removable(device: &ValidatedDevice) -> bool {
    sysfs_reports_removable(&device.sysfs_path)
        || device.properties.removable
        || device.properties.usb
}

/// A whole disk with a partition table is used only through its partitions.
/// A filesystem signature on it is a hybrid image header (the El Torito ISO
/// that systemd-repart writes over the pyxisOS stick), not a medium.
fn is_partitioned_whole_disk(device: &ValidatedDevice) -> bool {
    device.properties.partition_table && !device.sysfs_path.join("partition").exists()
}

fn is_os_image_partition(properties: &UdevProperties) -> bool {
    properties
        .partition_type
        .as_deref()
        .is_some_and(|kind| OS_IMAGE_PARTITION_TYPES.contains(&kind))
}

fn public_device(device: &ValidatedDevice) -> Result<RemovableDevice> {
    let path = device
        .path
        .to_str()
        .ok_or(Error::invalid("block-device path is not UTF-8"))?;
    let uuid = device
        .properties
        .uuid
        .as_ref()
        .filter(|uuid| valid_component(uuid, 64))
        .cloned();
    let filesystem = device
        .properties
        .filesystem
        .as_ref()
        .filter(|filesystem| valid_component(filesystem, 32))
        .cloned();
    Ok(RemovableDevice {
        device: path.to_owned(),
        uuid,
        filesystem,
    })
}

fn list_blocking() -> Result<Vec<RemovableDevice>> {
    // B4: list /dev itself, so each path comes from the directory entry and
    // no /dev path is built from a name; inspect_device re-checks it anyway.
    let entries = fs::read_dir(DEV_ROOT).map_err(|_| Error::io("cannot list block devices"))?;
    let mut devices = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        if !entry.file_type().is_ok_and(|kind| kind.is_block_device()) {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !valid_component(&name, 255) {
            continue;
        }
        let Ok(requested) = entry.path().into_os_string().into_string() else {
            continue;
        };
        let Ok(device) = inspect_device(&requested) else {
            continue;
        };
        if !is_removable(&device)
            || is_os_image_partition(&device.properties)
            || is_partitioned_whole_disk(&device)
        {
            continue;
        }
        if let Ok(public) = public_device(&device) {
            devices.push(public);
        }
    }
    devices.sort_by(|left, right| left.device.cmp(&right.device));
    Ok(devices)
}

pub(crate) async fn list() -> Result<Vec<RemovableDevice>> {
    tokio::task::spawn_blocking(list_blocking)
        .await
        .map_err(|_| Error::io("block-device listing task failed"))?
}

pub(crate) fn prepare_mount_root(group: Gid) -> Result<()> {
    fs::create_dir_all(MOUNT_ROOT).map_err(|_| Error::io("cannot create removable mount root"))?;
    let metadata = fs::symlink_metadata(MOUNT_ROOT)
        .map_err(|_| Error::io("cannot inspect removable mount root"))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(Error::new(
            ErrorCode::Conflict,
            "invalid removable mount root",
        ));
    }
    chown(MOUNT_ROOT, Some(Uid::from_raw(0)), Some(group))
        .map_err(|_| Error::io("cannot own removable mount root"))?;
    fs::set_permissions(MOUNT_ROOT, fs::Permissions::from_mode(0o0750))
        .map_err(|_| Error::io("cannot secure removable mount root"))
}

/// Kernel filesystem type and extra mount options for each filesystem we are
/// willing to mount read-only. Anything else is refused (H1): every kernel
/// filesystem driver is attack surface for a hostile stick, so only the
/// filesystems a vault may live on are mounted (`LAW-03.4` `rw` allowlist:
/// exFAT, FAT32, ext4), and the image ships no other filesystem module.
fn filesystem_policy(udev_type: &str, group: Gid) -> Option<(&'static str, String)> {
    let gid = group.as_raw();
    match udev_type {
        // FAT and exFAT have no ownership: make everything root:pyxis, files
        // 0640 and directories 0750, so only the kiosk user can read.
        "vfat" => Some(("vfat", format!("uid=0,gid={gid},fmask=0137,dmask=0027"))),
        "exfat" => Some(("exfat", format!("uid=0,gid={gid},fmask=0137,dmask=0027"))),
        // `ro` alone still replays a dirty ext4 journal, which writes to the
        // device; `norecovery` makes the mount truly read-only (M8).
        "ext4" => Some(("ext4", "norecovery".to_owned())),
        _ => None,
    }
}

/// Kernel filesystem type and extra options for the read-write staging mount
/// of a vault exposure (`LAW-03.4` `rw` allowlist). Only filesystems without
/// file ownership for now: ext4 keeps each file's owner from the PC that
/// wrote it, and sysd may not override permissions (`LAW-06.2`), so it waits
/// for ID-mapped mounts (F1b). Root and the `pyxis` group may write; only the
/// vault directory reaches the UI writable, the rest through a read-only bind.
pub(crate) fn rw_filesystem_policy(udev_type: &str, group: Gid) -> Option<(&'static str, String)> {
    let gid = group.as_raw();
    match udev_type {
        // `flush` writes back early, which shortens the window a pulled stick
        // can lose (the vault format itself is crash-safe, Vault Law 13).
        "vfat" => Some((
            "vfat",
            format!("uid=0,gid={gid},fmask=0117,dmask=0007,flush"),
        )),
        "exfat" => Some(("exfat", format!("uid=0,gid={gid},fmask=0117,dmask=0007"))),
        _ => None,
    }
}

fn mount_options(extra: &str) -> String {
    if extra.is_empty() {
        BASE_MOUNT_OPTIONS.to_owned()
    } else {
        format!("{BASE_MOUNT_OPTIONS},{extra}")
    }
}

fn read_sysfs_number(path: &Path) -> Result<u64> {
    fs::read_to_string(path)
        .map_err(|_| Error::io("cannot read sysfs attribute"))?
        .trim()
        .parse::<u64>()
        .map_err(|_| Error::io("invalid sysfs number"))
}

/// `/dev/disk/by-diskseq/<seq>[-part<n>]` for the validated device.
///
/// The kernel gives every newly attached medium a fresh, never-reused disk
/// sequence number, so a stick swapped in after validation cannot be mounted
/// in its place (L9): the old by-diskseq name simply stops existing.
fn diskseq_path(device: &ValidatedDevice) -> Result<PathBuf> {
    let partition = device.sysfs_path.join("partition");
    let name = if partition.exists() {
        let number = read_sysfs_number(&partition)?;
        let parent = device
            .sysfs_path
            .parent()
            .ok_or(Error::io("partition has no parent disk"))?;
        let seq = read_sysfs_number(&parent.join("diskseq"))?;
        format!("{seq}-part{number}")
    } else {
        let seq = read_sysfs_number(&device.sysfs_path.join("diskseq"))?;
        format!("{seq}")
    };
    let path = Path::new(DISKSEQ_ROOT).join(name);
    let resolved =
        fs::canonicalize(&path).map_err(|_| Error::io("no by-diskseq link for the device"))?;
    if resolved != device.path {
        return Err(Error::new(
            ErrorCode::Conflict,
            "device changed during validation",
        ));
    }
    Ok(path)
}

/// A removable volume that passed every check for mounting (`LAW-03.2`,
/// `LAW-03.6`), with the stable name PID1 mounts it by.
pub(crate) struct Volume {
    pub(crate) public: RemovableDevice,
    pub(crate) uuid: String,
    pub(crate) filesystem: String,
    /// `/dev/disk/by-diskseq/...` (L9).
    pub(crate) what: String,
    pub(crate) device_unit: String,
    pub(crate) group: Gid,
}

/// Validate `requested` as a mountable removable volume. Blocking.
pub(crate) fn validate_volume(requested: &str) -> Result<Volume> {
    let device = inspect_device(requested)?;
    if !is_removable(&device) {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "block device is not removable",
        ));
    }
    if is_os_image_partition(&device.properties) {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "operating system partitions are never mounted",
        ));
    }
    if is_partitioned_whole_disk(&device) {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "a partitioned disk is mounted only through its partitions",
        ));
    }
    let public = public_device(&device)?;
    let uuid = public.uuid.clone().ok_or(Error::new(
        ErrorCode::Unsupported,
        "removable filesystem has no validated UUID",
    ))?;
    let filesystem = public.filesystem.clone().ok_or(Error::new(
        ErrorCode::Unsupported,
        "removable volume has no recognized filesystem",
    ))?;
    let group = Group::from_name("pyxis")
        .map_err(|_| Error::io("cannot look up pyxis group"))?
        .ok_or(Error::io("pyxis group does not exist"))?;
    let what_path = diskseq_path(&device)?;
    let what = what_path
        .to_str()
        .ok_or(Error::invalid("by-diskseq path is not UTF-8"))?
        .to_owned();
    let device_unit = unit_name_from_path(&what, ".device")?;
    Ok(Volume {
        public,
        uuid,
        filesystem,
        what,
        device_unit,
        group: group.gid,
    })
}

/// Everything the PID1 mount needs, checked without holding any mount.
struct PreparedMount {
    public: RemovableDevice,
    uuid: String,
    what: String,
    target: String,
    fstype: &'static str,
    options: String,
    device_unit: String,
}

pub(crate) fn prepare_target(target: &Path, group: Gid) -> Result<()> {
    match fs::symlink_metadata(target) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(Error::new(
                ErrorCode::Conflict,
                "UUID mount point is not a directory",
            ));
        }
        // Left over from an earlier, now stopped, mount of the same volume.
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o0750);
            builder
                .create(target)
                .map_err(|_| Error::io("cannot create UUID mount point"))?;
        }
        Err(_) => return Err(Error::io("cannot inspect UUID mount point")),
    }
    chown(target, Some(Uid::from_raw(0)), Some(group))
        .map_err(|_| Error::io("cannot own UUID mount point"))?;
    fs::set_permissions(target, fs::Permissions::from_mode(0o0750))
        .map_err(|_| Error::io("cannot secure UUID mount point"))
}

fn prepare_mount_blocking(requested: &str) -> Result<PreparedMount> {
    let volume = validate_volume(requested)?;
    let (fstype, extra) = filesystem_policy(&volume.filesystem, volume.group).ok_or(Error::new(
        ErrorCode::Unsupported,
        "filesystem is not on the read-only allowlist",
    ))?;
    prepare_mount_root(volume.group)?;
    let target_path = Path::new(MOUNT_ROOT).join(&volume.uuid);
    prepare_target(&target_path, volume.group)?;
    let target = target_path
        .to_str()
        .ok_or(Error::invalid("mount point is not UTF-8"))?
        .to_owned();

    Ok(PreparedMount {
        public: volume.public,
        uuid: volume.uuid,
        what: volume.what,
        target,
        fstype,
        options: mount_options(&extra),
        device_unit: volume.device_unit,
    })
}

/// Mount a validated removable device read-only at
/// `/run/pyxis/mounts/<uuid>`. PID1 performs the mount (C1), so it exists in
/// the host namespace and propagates into the UI's; `BindsTo=` the device
/// unit makes systemd unmount it when the medium disappears.
pub(crate) async fn mount_device(requested: String) -> Result<MountInfo> {
    let prepared = tokio::task::spawn_blocking(move || prepare_mount_blocking(&requested))
        .await
        .map_err(|_| Error::io("removable mount task failed"))??;
    let systemd = Systemd::connect().await?;
    let unit = unit_name_from_path(&prepared.target, ".mount")?;
    if systemd.unit_state(&unit).await? != UnitState::Inactive {
        return Err(Error::new(
            ErrorCode::Conflict,
            "a volume with this UUID is already mounted",
        ));
    }
    let state = systemd
        .start_transient_mount(
            &TransientMount {
                description: "pyxisOS removable media (read-only)",
                what: &prepared.what,
                where_: &prepared.target,
                fstype: Some(prepared.fstype),
                options: &prepared.options,
                binds_to: &prepared.device_unit,
            },
            MOUNT_TIMEOUT,
        )
        .await?;
    if state != UnitState::Active {
        return Err(Error::new(
            ErrorCode::Mount,
            "read-only removable mount failed",
        ));
    }
    Ok(MountInfo {
        device: prepared.public.device,
        uuid: prepared.uuid,
        mount_point: prepared.target,
        filesystem: prepared.public.filesystem,
    })
}

/// Unit-name globs for every removable mount and vault exposure sysd makes.
pub(crate) const MOUNT_UNIT_PATTERNS: &[&str] = &[
    "run-pyxis-vaults-*.mount",
    "run-pyxis-mounts-*.mount",
    "run-pyxis-staging-*.mount",
];

#[cfg(test)]
mod tests {
    use nix::unistd::Gid;

    use std::path::Path;

    use super::{
        UdevProperties, filesystem_policy, inspect_device, is_block_device, is_direct_dev_child,
        is_os_image_partition, mount_options, valid_component,
    };

    #[test]
    fn uuid_and_device_components_are_restricted() {
        assert!(valid_component("1234-ABCD", 64));
        assert!(valid_component("01234567-89ab-cdef-0123-456789abcdef", 64));
        assert!(!valid_component("../escape", 64));
        assert!(!valid_component("uuid/with/slash", 64));
        assert!(!valid_component("uuid,options", 64));
        assert!(!valid_component("", 64));
    }

    #[test]
    fn only_direct_dev_children_pass_the_path_check() {
        assert!(is_direct_dev_child(Path::new("/dev/sda"), "sda"));
        assert!(is_direct_dev_child(Path::new("/dev/sdb1"), "sdb1"));
        assert!(!is_direct_dev_child(Path::new("/dev/sda"), "sdb"));
        assert!(!is_direct_dev_child(Path::new("/sda"), "sda"));
        assert!(!is_direct_dev_child(Path::new("/dev/disk/sda"), "sda"));
        assert!(!is_direct_dev_child(Path::new("/dev/../dev/sda"), "sda"));
        assert!(!is_direct_dev_child(Path::new("dev/sda"), "sda"));
        assert!(!is_direct_dev_child(Path::new("/proc/sda"), "sda"));
    }

    #[test]
    fn traversal_and_non_block_devices_are_rejected() {
        assert!(inspect_device("/dev/../dev/null").is_err());
        assert!(inspect_device("null").is_err());
        assert!(inspect_device("/dev/null").is_err());
    }

    #[test]
    fn every_allowed_filesystem_mounts_inert_and_read_only() {
        for fs in ["vfat", "exfat", "ext4"] {
            let policy = filesystem_policy(fs, Gid::from_raw(1000));
            assert!(policy.is_some(), "{fs} should be allowed");
            let (_, extra) = policy.unwrap_or(("", String::new()));
            let options = mount_options(&extra);
            let set: Vec<&str> = options.split(',').collect();
            for required in ["ro", "nosuid", "nodev", "noexec"] {
                assert!(set.contains(&required), "{fs}: {options}");
            }
            assert!(!set.contains(&"rw"), "{fs}: {options}");
        }
        // H1: only the vault filesystems; ext2/ext3 would reach the built-in
        // ext4 driver under another name, iso9660/udf have no module.
        for fs in [
            "ntfs",
            "ntfs3",
            "btrfs",
            "crypto_LUKS",
            "iso9660",
            "udf",
            "ext2",
            "ext3",
            "msdos",
            "hfsplus",
            "squashfs",
            "xfs",
            "f2fs",
            "",
        ] {
            assert!(filesystem_policy(fs, Gid::from_raw(1000)).is_none(), "{fs}");
        }
    }

    #[test]
    fn only_ownerless_filesystems_are_writable() {
        // F1: FAT32 and exFAT only; ext4 waits for ID-mapped mounts (F1b).
        for fs in ["vfat", "exfat"] {
            let policy = super::rw_filesystem_policy(fs, Gid::from_raw(1000));
            let (_, extra) = policy.unwrap_or(("", String::new()));
            assert!(
                extra.contains("gid=1000") && extra.contains("fmask=0117"),
                "{fs}"
            );
        }
        for fs in ["ext4", "ext2", "ntfs", "btrfs", "iso9660", ""] {
            assert!(
                super::rw_filesystem_policy(fs, Gid::from_raw(1000)).is_none(),
                "{fs}"
            );
        }
    }

    #[test]
    fn os_image_partitions_are_recognized() {
        let with = |kind: &str| UdevProperties {
            partition_type: Some(kind.to_owned()),
            ..UdevProperties::default()
        };
        // The three partitions of the pyxisOS image (mkosi.repart).
        assert!(is_os_image_partition(&with(
            "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
        )));
        assert!(is_os_image_partition(&with(
            "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5"
        )));
        assert!(is_os_image_partition(&with(
            "4f68bce3-e8cd-4db1-96e7-fbcaf984b709"
        )));
        assert!(is_os_image_partition(&with("0xef")));
        // Microsoft basic data (make-stick.sh vault partition), Linux data, MBR FAT32.
        assert!(!is_os_image_partition(&with(
            "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
        )));
        assert!(!is_os_image_partition(&with(
            "0fc63daf-8483-4772-8e79-3d69d8477de4"
        )));
        assert!(!is_os_image_partition(&with("0xc")));
        assert!(!is_os_image_partition(&UdevProperties::default()));
    }

    #[test]
    fn regular_files_are_not_block_devices() -> Result<(), std::io::Error> {
        let metadata = std::fs::metadata(std::env::current_exe()?)?;
        assert!(!is_block_device(&metadata));
        Ok(())
    }
}
