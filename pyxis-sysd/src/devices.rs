use std::{
    fs::{self, Metadata},
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

use nix::{
    mount::{MsFlags, mount},
    sys::stat::SFlag,
    unistd::{Gid, Group, Uid, chown},
};

use crate::{
    error::{Error, ErrorCode, Result},
    ipc::{MountInfo, RemovableDevice},
};

const DEV_ROOT: &str = "/dev";
const SYSFS_BLOCK_ROOT: &str = "/sys/class/block";
const UDEV_DATA_ROOT: &str = "/run/udev/data";
const MOUNT_ROOT: &str = "/run/pyxis/mounts";

#[derive(Default)]
struct UdevProperties {
    uuid: Option<String>,
    filesystem: Option<String>,
    removable: bool,
    usb: bool,
}

struct ValidatedDevice {
    path: PathBuf,
    sysfs_path: PathBuf,
    properties: UdevProperties,
}

fn valid_component(value: &str, max_len: usize) -> bool {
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

fn inspect_device(requested: &str) -> Result<ValidatedDevice> {
    let name = requested
        .strip_prefix("/dev/")
        .ok_or(Error::invalid("device must be a direct /dev path"))?;
    if !valid_component(name, 255) || name.contains('/') {
        return Err(Error::invalid("invalid block-device path"));
    }

    let requested_path = Path::new(requested);
    let mut components = requested_path.components();
    if !matches!(components.next(), Some(Component::RootDir))
        || !matches!(components.next(), Some(Component::Normal(component)) if component == name)
        || components.next().is_some()
    {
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
    let entries =
        fs::read_dir(SYSFS_BLOCK_ROOT).map_err(|_| Error::io("cannot list sysfs block devices"))?;
    let mut devices = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !valid_component(&name, 255) {
            continue;
        }
        let requested = Path::new(DEV_ROOT)
            .join(name)
            .to_string_lossy()
            .into_owned();
        let Ok(device) = inspect_device(&requested) else {
            continue;
        };
        if !is_removable(&device) {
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

fn prepare_mount_root(group: Gid) -> Result<()> {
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

fn mount_blocking(requested: &str) -> Result<MountInfo> {
    let device = inspect_device(requested)?;
    if !is_removable(&device) {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "block device is not removable",
        ));
    }
    let public = public_device(&device)?;
    let uuid = public.uuid.ok_or(Error::new(
        ErrorCode::Unsupported,
        "removable filesystem has no validated UUID",
    ))?;
    let group = Group::from_name("pyxis")
        .map_err(|_| Error::io("cannot look up pyxis group"))?
        .ok_or(Error::io("pyxis group does not exist"))?;
    prepare_mount_root(group.gid)?;

    let target = Path::new(MOUNT_ROOT).join(&uuid);
    if fs::symlink_metadata(&target).is_ok() {
        return Err(Error::new(
            ErrorCode::Conflict,
            "UUID mount point already exists",
        ));
    }
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o0750);
    builder
        .create(&target)
        .map_err(|_| Error::io("cannot create UUID mount point"))?;
    if chown(&target, Some(Uid::from_raw(0)), Some(group.gid)).is_err() {
        drop(fs::remove_dir(&target));
        return Err(Error::io("cannot own UUID mount point"));
    }

    let mount_result = mount(
        Some(device.path.as_path()),
        &target,
        public.filesystem.as_deref(),
        MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        None::<&str>,
    );
    if mount_result.is_err() {
        drop(fs::remove_dir(&target));
        return Err(Error::new(
            ErrorCode::Mount,
            "read-only removable mount failed",
        ));
    }

    Ok(MountInfo {
        device: public.device,
        uuid,
        mount_point: target.to_string_lossy().into_owned(),
        filesystem: public.filesystem,
    })
}

pub(crate) async fn mount_device(requested: String) -> Result<MountInfo> {
    tokio::task::spawn_blocking(move || mount_blocking(&requested))
        .await
        .map_err(|_| Error::io("removable mount task failed"))?
}

#[cfg(test)]
mod tests {
    use super::{inspect_device, is_block_device, valid_component};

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
    fn traversal_and_non_block_devices_are_rejected() {
        assert!(inspect_device("/dev/../dev/null").is_err());
        assert!(inspect_device("null").is_err());
        assert!(inspect_device("/dev/null").is_err());
    }

    #[test]
    fn regular_files_are_not_block_devices() -> Result<(), std::io::Error> {
        let metadata = std::fs::metadata(std::env::current_exe()?)?;
        assert!(!is_block_device(&metadata));
        Ok(())
    }
}
