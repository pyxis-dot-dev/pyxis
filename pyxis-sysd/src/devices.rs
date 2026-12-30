use std::{
    collections::{HashMap, HashSet},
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
    exposure::ExposureUnits,
    ipc::{MountInfo, RemovableDevice},
    systemd::{
        BLOCKDEV_TIMEOUT, BlockAccess, BlockdevOp, Systemd, TransientMount, UnitState,
        unit_name_from_path,
    },
    usb,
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

/// True if sysfs shows any child directory with a `partition` file, matching
/// `systemd/initrd/pyxis-toram` (fallback when udev's `ID_PART_TABLE_TYPE` is
/// absent or not yet populated).
fn sysfs_has_child_partition(sysfs_path: &Path) -> bool {
    let Ok(entries) = fs::read_dir(sysfs_path) else {
        return false;
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir())
            && entry.path().join("partition").is_file()
        {
            return true;
        }
    }
    false
}

/// A whole disk with a partition table is used only through its partitions.
/// A filesystem signature on it is a hybrid image header (the El Torito ISO
/// that systemd-repart writes over the pyxisOS stick), not a medium.
fn is_partitioned_whole_disk(device: &ValidatedDevice) -> bool {
    if device.sysfs_path.join("partition").exists() {
        return false;
    }
    device.properties.partition_table || sysfs_has_child_partition(&device.sysfs_path)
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

/// Summary of the removable block devices observed under one physical USB
/// device, used at daemon startup to tell a boot-only pyxisOS stick from a
/// combined boot+vault stick (`LAW-03.6`) or a regular vault stick (F9).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct UsbBlockSummary {
    has_os_image_partition: bool,
    has_usable_volume: bool,
}

impl UsbBlockSummary {
    /// True only when the USB device holds OS image partition(s) and zero
    /// usable non-OS volumes. A stick built with `scripts/make-stick.sh` has a
    /// vault partition too (`has_usable_volume == true`) and stays offered.
    fn is_boot_only_medium(self) -> bool {
        self.has_os_image_partition && !self.has_usable_volume
    }
}

/// Pure classification helper for boot-only USB media (F9).
///
/// Each observation is `(usb_identity, is_os_image_partition, is_usable_volume)`.
fn classify_boot_media(
    observations: impl IntoIterator<Item = (UsbIdentity, bool, bool)>,
) -> HashSet<UsbIdentity> {
    let mut by_usb: HashMap<UsbIdentity, UsbBlockSummary> = HashMap::new();
    for (identity, is_os_image, is_usable) in observations {
        let entry = by_usb.entry(identity).or_default();
        if is_os_image {
            entry.has_os_image_partition = true;
        }
        if is_usable {
            entry.has_usable_volume = true;
        }
    }
    by_usb
        .into_iter()
        .filter_map(|(identity, summary)| summary.is_boot_only_medium().then_some(identity))
        .collect()
}

/// Written by `pyxis-toram` in the initrd (root-only tmpfs, kept across
/// switch-root): `"<usb port> <vvvv:pppp> <hex serial or ->"` of a
/// boot-only boot stick.
const BOOT_MEDIUM_RECORD: &str = "/run/pyxis-toram/boot-medium";
const USB_DEVICES: &str = "/sys/bus/usb/devices";

/// Parse the initrd's boot-medium record: exactly one line, a sysfs USB port,
/// a lowercase `vvvv:pppp` id and the serial as lowercase hex (`-` for none).
/// Anything else is ignored (fail safe: the stick is then offered like any
/// other).
fn parse_boot_medium_record(text: &str) -> Option<UsbIdentity> {
    let line = text.strip_suffix('\n')?;
    if line.contains('\n') {
        return None;
    }
    let mut fields = line.split(' ');
    let (port, usb_id, serial_hex) = (fields.next()?, fields.next()?, fields.next()?);
    if fields.next().is_some() {
        return None;
    }
    let (vendor, product) = usb_id.split_once(':')?;
    let lower_hex4 = |value: &str| is_hex4(value) && value == value.to_ascii_lowercase();
    if !(is_usb_device_port(port) && lower_hex4(vendor) && lower_hex4(product)) {
        return None;
    }
    let serial = if serial_hex == "-" {
        String::new()
    } else {
        decode_lower_hex(serial_hex).and_then(|bytes| String::from_utf8(bytes).ok())?
    };
    Some(UsbIdentity {
        port: port.to_owned(),
        usb_id: usb_id.to_owned(),
        serial,
    })
}

/// Maximum hex-encoded USB serial length: a USB string descriptor holds up to
/// 126 UTF-16 code units, which encode to at most 378 UTF-8 bytes (756 hex
/// characters).
const MAX_USB_SERIAL_HEX_LEN: usize = 378 * 2;
/// Maximum byte length of `/run/pyxis-toram/boot-medium` (port + id + 756 hex
/// serial + whitespace/newline).
const MAX_BOOT_MEDIUM_RECORD_BYTES: usize = 1024;

/// Lowercase hex, non-empty, at most 378 bytes (756 hex characters).
fn decode_lower_hex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || !text.len().is_multiple_of(2) || text.len() > MAX_USB_SERIAL_HEX_LEN {
        return None;
    }
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    text.as_bytes()
        .chunks(2)
        .map(|pair| match pair {
            [high, low] => Some(digit(*high)? << 4 | digit(*low)?),
            _ => None,
        })
        .collect()
}

/// F9: the boot stick recorded by the initrd, if the same USB device (port
/// and id) is still present. usbguard blocks the stick before this daemon
/// starts, so its partitions can no longer be inspected here.
fn recorded_boot_medium_blocking() -> Option<UsbIdentity> {
    let text = fs::read_to_string(BOOT_MEDIUM_RECORD).ok()?;
    if text.len() > MAX_BOOT_MEDIUM_RECORD_BYTES {
        return None;
    }
    let recorded = parse_boot_medium_record(&text)?;
    let live = usb_identity_from_sysfs(&Path::new(USB_DEVICES).join(&recorded.port))?;
    (live == recorded).then_some(live)
}

fn detect_boot_media_blocking() -> HashSet<UsbIdentity> {
    // B4: list /dev itself rather than joining names onto "/dev".
    let Ok(entries) = fs::read_dir(DEV_ROOT) else {
        return HashSet::new();
    };
    let mut observations = Vec::new();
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
        if !is_removable(&device) {
            continue;
        }
        let Some(identity) = usb_identity_from_sysfs(&device.sysfs_path) else {
            continue;
        };
        let is_os_image = is_os_image_partition(&device.properties);
        let is_usable = !is_os_image && !is_partitioned_whole_disk(&device);
        observations.push((identity, is_os_image, is_usable));
    }
    let mut media = classify_boot_media(observations);
    media.extend(recorded_boot_medium_blocking());
    media
}

/// Virtual or non-disk block device names excluded from `BLKROSET` recovery,
/// matching `mkosi/mkosi.extra/etc/udev/rules.d/80-pyxisos-block-ro.rules`.
fn is_excluded_block_name(name: &str) -> bool {
    const PREFIXES: [&str; 7] = ["loop", "ram", "dm-", "zram", "sr", "fd", "nbd"];
    PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

/// True when sysfs explicitly reports `size == 0` (e.g. an empty card-reader
/// slot or unattached device).
fn sysfs_device_has_zero_size(sysfs_path: &Path) -> bool {
    read_sysfs_number(&sysfs_path.join("size")).is_ok_and(|sectors| sectors == 0)
}

fn writable_removable_volumes_blocking() -> Result<Vec<String>> {
    let entries = fs::read_dir(DEV_ROOT).map_err(|_| Error::io("cannot list block devices"))?;
    let mut whats = Vec::new();
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|kind| kind.is_block_device()) {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !valid_component(&name, 255) || is_excluded_block_name(&name) {
            continue;
        }
        let Ok(requested) = entry.path().into_os_string().into_string() else {
            continue;
        };
        let Ok(device) = inspect_device(&requested) else {
            continue;
        };
        if !is_removable(&device)
            || is_partitioned_whole_disk(&device)
            || is_os_image_partition(&device.properties)
            || sysfs_device_has_zero_size(&device.sysfs_path)
        {
            continue;
        }
        let read_only =
            fs::read_to_string(device.sysfs_path.join("ro")).is_ok_and(|flag| flag.trim() == "1");
        if read_only {
            continue;
        }
        if let Some(what) = diskseq_path(&device)
            .ok()
            .and_then(|path| path.to_str().map(str::to_owned))
            .filter(|path| parse_diskseq_what(path).is_some())
            && !whats.contains(&what)
        {
            whats.push(what);
        }
    }
    Ok(whats)
}

/// M8 / M6: the removable volumes whose kernel read-only flag is clear. At
/// startup no exposure exists, so every one of them is left over from a sysd
/// that died between clearing the flag and setting it again.
pub(crate) async fn writable_removable_volumes() -> Result<Vec<String>> {
    tokio::task::spawn_blocking(writable_removable_volumes_blocking)
        .await
        .map_err(|_| Error::io("writable block-device scan task failed"))?
}

/// F9: the USB identities of boot-only pyxisOS media: the one `pyxis-toram`
/// recorded in the initrd (port, id and serial must match the live device,
/// also after an M6 restart), plus any still visible at daemon startup with
/// OS image partitions and no usable non-OS volume. Fails safe to an empty
/// set, so a user's vault stick is never hidden.
pub(crate) async fn detect_boot_media() -> HashSet<UsbIdentity> {
    tokio::task::spawn_blocking(detect_boot_media_blocking)
        .await
        .unwrap_or_default()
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

/// Identity of the physical USB device hosting a removable block device,
/// read from its `DEVTYPE=usb_device` sysfs ancestor.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct UsbIdentity {
    /// Sysfs port name (e.g. `"1-1"`, `"2-1.3"`), matching usbguard's `via-port`.
    pub(crate) port: String,
    /// Lowercase `"vvvv:pppp"` (`idVendor:idProduct`), matching usbguard's `id`.
    pub(crate) usb_id: String,
    /// USB serial string from sysfs `serial` (empty if absent), matching
    /// usbguard's `serial`.
    pub(crate) serial: String,
}

/// Authoritative kernel identity of a mounted or exposed removable volume,
/// kept so `device_eject` can still revoke usbguard after `vault_release`
/// without trusting a client-chosen UUID (L9, M8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TrackedVolume {
    /// `/dev/disk/by-diskseq/<seq>[-part<n>]` (L9).
    pub(crate) what: String,
    /// Per-plug-in usbguard device id captured while `what` was live.
    pub(crate) usbguard_id: Option<u32>,
}

/// Result of re-validating a `by-diskseq` mount source against the live device.
pub(crate) struct LiveDiskseq {
    pub(crate) diskseq: u64,
    pub(crate) canonical_path: PathBuf,
    pub(crate) usb: Option<UsbIdentity>,
}

/// Re-validated removable block volume identity for `BLKROSET` (M8).
///
/// Both paths are derived by `pyxis-sysd` itself, never taken raw from IPC:
/// - `diskseq_what`: `/dev/disk/by-diskseq/<seq>[-part<n>]` (L9).
/// - `canonical_dev`: `/dev/<name>`, direct child of `/dev`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidatedBlockTarget {
    pub(crate) diskseq_what: String,
    pub(crate) canonical_dev: String,
}

impl ValidatedBlockTarget {
    /// Enforce the path invariants for a `(by-diskseq, /dev/<name>)` pair.
    pub(crate) fn new(diskseq_what: String, canonical_dev: String) -> Result<Self> {
        if parse_diskseq_what(&diskseq_what).is_none() {
            return Err(Error::invalid(
                "block-device target is not a validated diskseq path",
            ));
        }
        let Some(name) = canonical_dev.strip_prefix("/dev/") else {
            return Err(Error::invalid(
                "canonical block device must be a direct /dev path",
            ));
        };
        if !valid_component(name, 255)
            || name.contains('/')
            || !is_direct_dev_child(Path::new(&canonical_dev), name)
        {
            return Err(Error::invalid("invalid canonical block-device path"));
        }
        Ok(Self {
            diskseq_what,
            canonical_dev,
        })
    }
}

/// Parse `/dev/disk/by-diskseq/<seq>` or `/dev/disk/by-diskseq/<seq>-part<n>`.
///
/// Both `seq` and `n` must be non-zero ASCII decimal integers. Any other path
/// (traversal, raw `/dev/sdX`, staging bind path, trailing junk) returns `None`.
pub(crate) fn parse_diskseq_what(what: &str) -> Option<(u64, Option<u64>)> {
    let suffix = what.strip_prefix(DISKSEQ_ROOT)?.strip_prefix('/')?;
    let parse_pos = |digits: &str| -> Option<u64> {
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let value = digits.parse::<u64>().ok()?;
        (value > 0).then_some(value)
    };
    if let Some((seq_str, part_str)) = suffix.split_once("-part") {
        Some((parse_pos(seq_str)?, Some(parse_pos(part_str)?)))
    } else {
        Some((parse_pos(suffix)?, None))
    }
}

/// True for a Linux USB device sysfs port name (`<bus>-<port>[.<port>...]`),
/// excluding root hubs (`usb1`) and USB interfaces (`1-1:1.0`).
fn is_usb_device_port(name: &str) -> bool {
    let Some((bus, chain)) = name.split_once('-') else {
        return false;
    };
    if bus.is_empty() || !bus.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    if chain.is_empty() {
        return false;
    }
    chain
        .split('.')
        .all(|segment| !segment.is_empty() && segment.bytes().all(|byte| byte.is_ascii_digit()))
}

fn is_hex4(value: &str) -> bool {
    value.len() == 4 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Walk up a canonical sysfs block-device path to its closest
/// `DEVTYPE=usb_device` ancestor (the physical USB device, never a parent hub
/// or root hub). Returns `None` for non-USB removable devices.
pub(crate) fn usb_identity_from_sysfs(sysfs_path: &Path) -> Option<UsbIdentity> {
    for ancestor in sysfs_path.ancestors() {
        let uevent = fs::read_to_string(ancestor.join("uevent")).ok();
        let is_usb_device = uevent
            .as_deref()
            .is_some_and(|text| text.lines().any(|line| line == "DEVTYPE=usb_device"));
        if !is_usb_device {
            continue;
        }
        let port = ancestor.file_name()?.to_str()?;
        if !is_usb_device_port(port) {
            return None;
        }
        let vendor = fs::read_to_string(ancestor.join("idVendor")).ok()?;
        let product = fs::read_to_string(ancestor.join("idProduct")).ok()?;
        let vendor = vendor.trim().to_ascii_lowercase();
        let product = product.trim().to_ascii_lowercase();
        if !is_hex4(&vendor) || !is_hex4(&product) {
            return None;
        }
        let serial = fs::read_to_string(ancestor.join("serial"))
            .map(|text| text.trim_end_matches(['\r', '\n']).to_owned())
            .unwrap_or_default();
        return Some(UsbIdentity {
            port: port.to_owned(),
            usb_id: format!("{vendor}:{product}"),
            serial,
        });
    }
    None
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
    pub(crate) usb: Option<UsbIdentity>,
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
    let usb = usb_identity_from_sysfs(&device.sysfs_path);
    Ok(Volume {
        public,
        uuid,
        filesystem,
        what,
        device_unit,
        group: group.gid,
        usb,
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
    usb: Option<UsbIdentity>,
}

/// `target` is the root of another filesystem than its parent directory.
/// An unreadable parent counts as mounted (refuse rather than chown).
pub(crate) fn is_mount_point(target: &Path, metadata: &fs::Metadata) -> bool {
    target
        .parent()
        .and_then(|parent| fs::symlink_metadata(parent).ok())
        .is_none_or(|parent| parent.dev() != metadata.dev())
}

pub(crate) fn prepare_target(target: &Path, group: Gid) -> Result<()> {
    match fs::symlink_metadata(target) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(Error::new(
                ErrorCode::Conflict,
                "UUID mount point is not a directory",
            ));
        }
        // Something is still mounted here (a refresh of a mounted volume):
        // refuse before touching it, so the caller sees `Conflict` and not a
        // failed chown of the mounted read-only root.
        Ok(metadata) if is_mount_point(target, &metadata) => {
            return Err(Error::new(
                ErrorCode::Conflict,
                "a volume with this UUID is already mounted",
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
        usb: volume.usb,
    })
}

/// Mount a validated removable device read-only at
/// `/run/pyxis/mounts/<uuid>`. PID1 performs the mount (C1), so it exists in
/// the host namespace and propagates into the UI's; `BindsTo=` the device
/// unit makes systemd unmount it when the medium disappears.
pub(crate) async fn mount_device(requested: String) -> Result<(MountInfo, TrackedVolume)> {
    let prepared = tokio::task::spawn_blocking(move || prepare_mount_blocking(&requested))
        .await
        .map_err(|_| Error::io("removable mount task failed"))??;
    let systemd = Systemd::connect().await?;
    let units = ExposureUnits::for_uuid(&prepared.uuid)?;
    if systemd.unit_state(&units.read_only).await? != UnitState::Inactive
        || systemd.unit_state(&units.staging).await? != UnitState::Inactive
        || systemd.unit_state(&units.vault).await? != UnitState::Inactive
    {
        return Err(Error::new(
            ErrorCode::Conflict,
            "a volume with this UUID is already mounted",
        ));
    }
    // M8: enforce kernel-level read-only (BLKROSET) before mounting read-only.
    // Fails closed: if this fails, the volume is never mounted.
    set_volume_access(&systemd, &prepared.what, BlockAccess::ReadOnly).await?;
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
    let usbguard_id = match &prepared.usb {
        Some(identity) => usb::find_storage_device_id(&identity.port, &identity.usb_id)
            .await
            .ok()
            .flatten(),
        None => None,
    };
    let tracked = TrackedVolume {
        what: prepared.what,
        usbguard_id,
    };
    let info = MountInfo {
        device: prepared.public.device,
        uuid: prepared.uuid,
        mount_point: prepared.target,
        filesystem: prepared.public.filesystem,
    };
    Ok((info, tracked))
}

fn inspect_mounted_diskseq_blocking(
    what: &str,
    expected_uuid: &str,
) -> Result<Option<LiveDiskseq>> {
    let Some((diskseq, _)) = parse_diskseq_what(what) else {
        return Err(Error::invalid(
            "mount source is not a validated diskseq path",
        ));
    };
    let canonical = match fs::canonicalize(what) {
        Ok(path) => path,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::io("cannot canonicalize diskseq path")),
    };
    let canonical_str = canonical
        .to_str()
        .ok_or(Error::invalid("block-device path is not UTF-8"))?;
    let device = inspect_device(canonical_str)?;
    if !is_removable(&device) {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "block device is not removable",
        ));
    }
    if is_os_image_partition(&device.properties) || is_partitioned_whole_disk(&device) {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "operating system or whole-disk devices cannot be ejected",
        ));
    }
    if diskseq_path(&device)? != Path::new(what) {
        return Err(Error::new(
            ErrorCode::Conflict,
            "device changed during validation",
        ));
    }
    let public = public_device(&device)?;
    if public.uuid.as_deref() != Some(expected_uuid) {
        return Err(Error::new(
            ErrorCode::Conflict,
            "mounted volume UUID does not match device",
        ));
    }
    let usb = usb_identity_from_sysfs(&device.sysfs_path);
    Ok(Some(LiveDiskseq {
        diskseq,
        canonical_path: device.path,
        usb,
    }))
}

/// Re-validate a `by-diskseq` mount source against the live block device (L9).
/// Returns `Ok(None)` if the `by-diskseq` link has already disappeared.
pub(crate) async fn inspect_mounted_diskseq(
    what: String,
    expected_uuid: String,
) -> Result<Option<LiveDiskseq>> {
    tokio::task::spawn_blocking(move || inspect_mounted_diskseq_blocking(&what, &expected_uuid))
        .await
        .map_err(|_| Error::io("diskseq inspection task failed"))?
}

/// Confirm that `what` still canonicalizes to `expected_canonical` (L9).
pub(crate) async fn diskseq_still_matches(
    what: String,
    expected_canonical: PathBuf,
) -> Result<bool> {
    tokio::task::spawn_blocking(move || {
        if parse_diskseq_what(&what).is_none() {
            return false;
        }
        fs::canonicalize(&what).is_ok_and(|path| path == expected_canonical)
    })
    .await
    .map_err(|_| Error::io("diskseq re-check task failed"))
}

fn revalidate_diskseq_target_blocking(what: &str) -> Result<Option<ValidatedBlockTarget>> {
    if parse_diskseq_what(what).is_none() {
        return Err(Error::invalid(
            "block-device target is not a validated diskseq path",
        ));
    }
    let canonical = match fs::canonicalize(what) {
        Ok(path) => path,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::io("cannot canonicalize diskseq path")),
    };
    let canonical_str = canonical
        .to_str()
        .ok_or(Error::invalid("block-device path is not UTF-8"))?;
    let device = inspect_device(canonical_str)?;
    if !is_removable(&device) {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "block device is not removable",
        ));
    }
    if is_os_image_partition(&device.properties) || is_partitioned_whole_disk(&device) {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "operating system or whole-disk devices cannot be toggled",
        ));
    }
    if diskseq_path(&device)? != Path::new(what) {
        return Err(Error::new(
            ErrorCode::Conflict,
            "device changed during validation",
        ));
    }
    let canonical_dev = device
        .path
        .to_str()
        .ok_or(Error::invalid("block-device path is not UTF-8"))?
        .to_owned();
    ValidatedBlockTarget::new(what.to_owned(), canonical_dev).map(Some)
}

async fn revalidate_diskseq_target(what: String) -> Result<Option<ValidatedBlockTarget>> {
    tokio::task::spawn_blocking(move || revalidate_diskseq_target_blocking(&what))
        .await
        .map_err(|_| Error::io("diskseq target validation task failed"))?
}

/// Set or clear `BLKROSET` on a live removable volume (M8). Fails closed if
/// the device vanished, fails re-validation, or PID1's `blockdev` helper fails.
pub(crate) async fn set_volume_access(
    systemd: &Systemd,
    what: &str,
    access: BlockAccess,
) -> Result<()> {
    let target = revalidate_diskseq_target(what.to_owned())
        .await?
        .ok_or(Error::new(
            ErrorCode::NotFound,
            "block device disappeared before BLKROSET",
        ))?;
    systemd
        .set_block_access(
            &BlockdevOp {
                diskseq_what: &target.diskseq_what,
                canonical_dev: &target.canonical_dev,
                access,
            },
            BLOCKDEV_TIMEOUT,
        )
        .await
}

fn diskseq_is_gone_blocking(what: &str) -> bool {
    parse_diskseq_what(what).is_some()
        && matches!(
            fs::canonicalize(what),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        )
}

async fn diskseq_is_gone(what: String) -> bool {
    tokio::task::spawn_blocking(move || diskseq_is_gone_blocking(&what))
        .await
        .unwrap_or(false)
}

/// Restore `BLKROSET` read-only on a removable volume after a mount or
/// exposure ends (M8). A vanished device (`NotFound` on the `by-diskseq` link,
/// either before or while `blockdev` runs, e.g. after `usb::block_all_storage`
/// de-authorizes the stick) returns `Ok(())`; any failure on a live device
/// returns `Err`.
pub(crate) async fn restore_volume_read_only(systemd: &Systemd, what: &str) -> Result<()> {
    let target = match revalidate_diskseq_target(what.to_owned()).await {
        Ok(Some(target)) => target,
        Ok(None) => return Ok(()),
        Err(error) => {
            if diskseq_is_gone(what.to_owned()).await {
                return Ok(());
            }
            return Err(error);
        }
    };
    match systemd
        .set_block_access(
            &BlockdevOp {
                diskseq_what: &target.diskseq_what,
                canonical_dev: &target.canonical_dev,
                access: BlockAccess::ReadOnly,
            },
            BLOCKDEV_TIMEOUT,
        )
        .await
    {
        Ok(()) => Ok(()),
        Err(error) => {
            if diskseq_is_gone(what.to_owned()).await {
                return Ok(());
            }
            Err(error)
        }
    }
}

fn mount_source_diskseq_blocking(what: &str) -> Option<String> {
    if parse_diskseq_what(what).is_some() {
        return Some(what.to_owned());
    }
    let device = inspect_device(what).ok()?;
    let path = diskseq_path(&device).ok()?;
    let path = path.to_str()?.to_owned();
    parse_diskseq_what(&path).map(|_| path)
}

/// The `by-diskseq` path for a mount unit's `What`.
///
/// sysd mounts `/dev/disk/by-diskseq/...`, but `mount(8)` resolves that link
/// first, so PID1 reports the kernel node (`/dev/sdb1`) once the mount is
/// active. The node cannot be reused while it is mounted, so mapping it back
/// through sysfs names the same device. `None` for anything that is not a
/// direct `/dev` block device with a `by-diskseq` link (binds, staging paths).
pub(crate) async fn mount_source_diskseq(what: String) -> Result<Option<String>> {
    tokio::task::spawn_blocking(move || mount_source_diskseq_blocking(&what))
        .await
        .map_err(|_| Error::io("mount source lookup task failed"))
}

/// Resolve a `by-diskseq` path to its physical USB port, if any.
pub(crate) async fn usb_port_for_diskseq(what: String) -> Result<Option<String>> {
    tokio::task::spawn_blocking(move || {
        parse_diskseq_what(&what)?;
        let canonical = fs::canonicalize(&what).ok()?;
        let canonical_str = canonical.to_str()?;
        let device = inspect_device(canonical_str).ok()?;
        usb_identity_from_sysfs(&device.sysfs_path).map(|identity| identity.port)
    })
    .await
    .map_err(|_| Error::io("USB port lookup task failed"))
}

fn remove_empty_dir_if_real(path: &Path) {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return;
    }
    let _ = fs::remove_dir(path);
}

/// Best-effort removal of an unmounted `/run/pyxis/mounts/<uuid>` directory.
/// If a lazy unmount keeps it briefly busy, `prepare_target` reuses it on the
/// next mount.
pub(crate) async fn remove_mount_point(uuid: String) {
    if !valid_component(&uuid, 64) {
        return;
    }
    let _ = tokio::task::spawn_blocking(move || {
        remove_empty_dir_if_real(&Path::new(MOUNT_ROOT).join(uuid));
    })
    .await;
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
        UdevProperties, UsbIdentity, ValidatedBlockTarget, ValidatedDevice, classify_boot_media,
        filesystem_policy, inspect_device, is_block_device, is_direct_dev_child,
        is_excluded_block_name, is_mount_point, is_os_image_partition, is_partitioned_whole_disk,
        is_usb_device_port, mount_options, mount_source_diskseq_blocking, parse_boot_medium_record,
        parse_diskseq_what, remove_empty_dir_if_real, sysfs_device_has_zero_size,
        usb_identity_from_sysfs, valid_component,
    };

    #[test]
    fn a_plain_directory_is_not_a_mount_point_but_proc_is() {
        let child = std::env::temp_dir().join(format!("pyxis-sysd-mp-{}", std::process::id()));
        assert!(std::fs::create_dir(&child).is_ok());
        let meta = std::fs::symlink_metadata(&child);
        assert!(
            meta.as_ref()
                .is_ok_and(|meta| !is_mount_point(&child, meta))
        );
        assert!(std::fs::remove_dir(&child).is_ok());
        let proc = Path::new("/proc");
        let meta = std::fs::symlink_metadata(proc);
        assert!(meta.as_ref().is_ok_and(|meta| is_mount_point(proc, meta)));
    }

    #[test]
    fn mount_source_maps_only_diskseq_or_real_block_devices() {
        // A diskseq source passes through untouched.
        assert_eq!(
            mount_source_diskseq_blocking("/dev/disk/by-diskseq/9-part1").as_deref(),
            Some("/dev/disk/by-diskseq/9-part1")
        );
        // Bind sources, traversal, and non-block files never map to a device.
        for bad in [
            "/run/pyxis/staging/1234-ABCD",
            "/dev/../etc/passwd",
            "/dev/null",
            "/dev/disk/by-diskseq/0",
            "relative",
            "",
        ] {
            assert_eq!(mount_source_diskseq_blocking(bad), None, "{bad}");
        }
    }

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

    #[test]
    fn diskseq_what_parser_accepts_only_valid_diskseq_paths() {
        assert_eq!(
            parse_diskseq_what("/dev/disk/by-diskseq/9"),
            Some((9, None))
        );
        assert_eq!(
            parse_diskseq_what("/dev/disk/by-diskseq/12-part1"),
            Some((12, Some(1)))
        );
        assert_eq!(
            parse_diskseq_what("/dev/disk/by-diskseq/42-part15"),
            Some((42, Some(15)))
        );
        for bad in [
            "",
            "/dev/sda1",
            "/run/pyxis/staging/1234-ABCD",
            "/dev/disk/by-diskseq/",
            "/dev/disk/by-diskseq/0",
            "/dev/disk/by-diskseq/9-part0",
            "/dev/disk/by-diskseq/9-part",
            "/dev/disk/by-diskseq/-part1",
            "/dev/disk/by-diskseq/+9",
            "/dev/disk/by-diskseq/9/part1",
            "/dev/disk/by-diskseq/../sda1",
            "/dev/disk/by-diskseq/9-part1-extra",
            "/dev/disk/by-diskseq/abc",
        ] {
            assert_eq!(parse_diskseq_what(bad), None, "{bad}");
        }
    }

    #[test]
    fn usb_device_port_rejects_hubs_interfaces_and_junk() {
        for good in ["1-1", "2-1.3", "10-2.1.4"] {
            assert!(is_usb_device_port(good), "{good}");
        }
        for bad in [
            "", "usb1", "1-1:1.0", "1-", "-1", "1-1.", "1-.1", "1-1..2", "../1-1", "a-1",
        ] {
            assert!(!is_usb_device_port(bad), "{bad}");
        }
    }

    #[test]
    fn usb_identity_finds_closest_usb_device_ancestor() -> Result<(), std::io::Error> {
        let unique = format!(
            "pyxis-sysd-usb-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let root = std::env::temp_dir().join(unique);
        // Simulate root hub -> external hub -> stick -> interface -> scsi -> block -> partition.
        let hub = root.join("usb2/2-1");
        let stick = hub.join("2-1.3");
        let part = stick.join("2-1.3:1.0/host0/target0:0:0/0:0:0:0/block/sda/sda1");
        std::fs::create_dir_all(&part)?;
        std::fs::write(root.join("usb2/uevent"), "DEVTYPE=usb_device\n")?;
        std::fs::write(hub.join("uevent"), "DEVTYPE=usb_device\n")?;
        std::fs::write(hub.join("idVendor"), "1111\n")?;
        std::fs::write(hub.join("idProduct"), "2222\n")?;
        std::fs::write(stick.join("uevent"), "DEVTYPE=usb_device\n")?;
        std::fs::write(stick.join("idVendor"), "46F4\n")?;
        std::fs::write(stick.join("idProduct"), "0001\n")?;
        std::fs::write(stick.join("2-1.3:1.0/uevent"), "DEVTYPE=usb_interface\n")?;
        std::fs::write(part.join("uevent"), "DEVTYPE=partition\n")?;

        let found = usb_identity_from_sysfs(&part);
        assert_eq!(
            found,
            Some(UsbIdentity {
                port: "2-1.3".to_owned(),
                usb_id: "46f4:0001".to_owned(),
                serial: String::new(),
            })
        );

        // When sysfs exposes a serial attribute, it is read with trailing
        // newlines trimmed to match usbguard's `serial` attribute.
        std::fs::write(stick.join("serial"), "pxvboot\n")?;
        let found_with_serial = usb_identity_from_sysfs(&part);
        assert_eq!(
            found_with_serial,
            Some(UsbIdentity {
                port: "2-1.3".to_owned(),
                usb_id: "46f4:0001".to_owned(),
                serial: "pxvboot".to_owned(),
            })
        );

        // Non-USB block device has no usb_device ancestor.
        let nvme = root.join("pci0/nvme0/nvme0n1/nvme0n1p1");
        std::fs::create_dir_all(&nvme)?;
        std::fs::write(nvme.join("uevent"), "DEVTYPE=partition\n")?;
        assert_eq!(usb_identity_from_sysfs(&nvme), None);

        // Root hub alone is never returned.
        let under_root_hub = root.join("usb2/block/sdb");
        std::fs::create_dir_all(&under_root_hub)?;
        assert_eq!(usb_identity_from_sysfs(&under_root_hub), None);

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn remove_mount_point_only_removes_real_empty_dirs() -> Result<(), std::io::Error> {
        let unique = format!(
            "pyxis-sysd-rmdir-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let root = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&root)?;

        // Real empty dir is removed.
        let empty = root.join("empty");
        std::fs::create_dir(&empty)?;
        remove_empty_dir_if_real(&empty);
        assert!(!empty.exists());

        // Non-empty dir is left alone without failing.
        let nonempty = root.join("nonempty");
        std::fs::create_dir(&nonempty)?;
        std::fs::write(nonempty.join("file"), b"x")?;
        remove_empty_dir_if_real(&nonempty);
        assert!(nonempty.exists());

        // Symlink to a real empty dir is neither followed nor removed.
        let target = root.join("target");
        std::fs::create_dir(&target)?;
        let link = root.join("link");
        std::os::unix::fs::symlink(&target, &link)?;
        remove_empty_dir_if_real(&link);
        assert!(link.symlink_metadata().is_ok());
        assert!(target.exists());

        // Missing path is a no-op.
        remove_empty_dir_if_real(&root.join("missing"));

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn boot_medium_record_is_parsed_strictly() {
        let identity = |port: &str, usb_id: &str, serial: &str| UsbIdentity {
            port: port.to_owned(),
            usb_id: usb_id.to_owned(),
            serial: serial.to_owned(),
        };
        assert_eq!(
            parse_boot_medium_record("1-1 46f4:0001 707876626f6f74\n"),
            Some(identity("1-1", "46f4:0001", "pxvboot"))
        );
        assert_eq!(
            parse_boot_medium_record("3-2.4 abcd:ef01 -\n"),
            Some(identity("3-2.4", "abcd:ef01", ""))
        );
        // 378-byte ASCII serial (756 hex chars): maximum USB UTF-8 length.
        let max_ascii = "a".repeat(378);
        let max_ascii_hex = "61".repeat(378);
        assert_eq!(
            parse_boot_medium_record(&format!("1-1 46f4:0001 {max_ascii_hex}\n")),
            Some(identity("1-1", "46f4:0001", &max_ascii))
        );
        // 126 x 3-byte UTF-8 chars = 378 bytes (756 hex chars).
        let max_utf8 = "€".repeat(126);
        let max_utf8_hex = "e282ac".repeat(126);
        assert_eq!(max_utf8.len(), 378);
        assert_eq!(max_utf8_hex.len(), 756);
        assert_eq!(
            parse_boot_medium_record(&format!("1-1 46f4:0001 {max_utf8_hex}\n")),
            Some(identity("1-1", "46f4:0001", &max_utf8))
        );
        // 379-byte serial (758 hex chars) exceeds the cap and is rejected.
        let over_hex = "61".repeat(379);
        assert_eq!(
            parse_boot_medium_record(&format!("1-1 46f4:0001 {over_hex}\n")),
            None
        );
        for bad in [
            "",
            "1-1 46f4:0001 -",
            "1-1 46f4:0001\n",
            "1-1 46f4:0001 -\n\n",
            "1-1 46F4:0001 -\n",
            "1-1  46f4:0001 -\n",
            "../1-1 46f4:0001 -\n",
            "1-1 46f4:0001 - x\n",
            "1-1 46f4:0001 7078\x20\n",
            "1-1 46f4:0001 707\n",
            "1-1 46f4:0001 70XX\n",
            "1-1 46f4:0001 7078 \n",
            "1-1 46f4:0001 \n",
            "1-1 46f4:0001 ff\n",
            "usb1 1d6b:0003 -\n",
            "1-1 46f4 -\n",
        ] {
            assert_eq!(parse_boot_medium_record(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn classify_boot_media_marks_only_boot_only_sticks() {
        let boot_only = UsbIdentity {
            port: "1-1".to_owned(),
            usb_id: "46f4:0001".to_owned(),
            serial: "pxvboot".to_owned(),
        };
        let combined = UsbIdentity {
            port: "1-2".to_owned(),
            usb_id: "46f4:0001".to_owned(),
            serial: "pxvsame".to_owned(),
        };
        let vault_only = UsbIdentity {
            port: "1-3".to_owned(),
            usb_id: "46f4:0001".to_owned(),
            serial: "pxvvault".to_owned(),
        };

        let media = classify_boot_media([
            // Boot-only stick: partitioned whole disk + ESP + verity + root.
            (boot_only.clone(), false, false),
            (boot_only.clone(), true, false),
            (boot_only.clone(), true, false),
            (boot_only.clone(), true, false),
            // Combined make-stick.sh stick (LAW-03.6): OS partitions + vault partition.
            (combined.clone(), false, false),
            (combined.clone(), true, false),
            (combined.clone(), true, false),
            (combined.clone(), false, true),
            // Regular vault stick: usable whole disk or data partition only.
            (vault_only.clone(), false, true),
        ]);

        assert!(media.contains(&boot_only));
        assert!(!media.contains(&combined));
        assert!(!media.contains(&vault_only));
        assert_eq!(media.len(), 1);
    }

    #[test]
    fn validated_block_target_enforces_diskseq_and_direct_dev_child() {
        assert!(
            ValidatedBlockTarget::new("/dev/disk/by-diskseq/9".to_owned(), "/dev/sdb".to_owned())
                .is_ok()
        );
        assert!(
            ValidatedBlockTarget::new(
                "/dev/disk/by-diskseq/12-part4".to_owned(),
                "/dev/sdb4".to_owned()
            )
            .is_ok()
        );
        for (what, dev) in [
            ("/dev/sdb1", "/dev/sdb1"),
            ("/dev/disk/by-diskseq/0", "/dev/sdb"),
            ("/dev/disk/by-diskseq/9-part0", "/dev/sdb1"),
            ("/dev/disk/by-diskseq/../sdb1", "/dev/sdb1"),
            ("/run/pyxis/staging/1234", "/dev/sdb1"),
            ("/dev/disk/by-diskseq/9-part1", "/dev/disk/sdb1"),
            ("/dev/disk/by-diskseq/9-part1", "/dev/../dev/sdb1"),
            ("/dev/disk/by-diskseq/9-part1", "sdb1"),
            ("/dev/disk/by-diskseq/9-part1", "/dev/"),
            ("/dev/disk/by-diskseq/9-part1", "/tmp/sdb1"),
        ] {
            assert!(
                ValidatedBlockTarget::new(what.to_owned(), dev.to_owned()).is_err(),
                "{what} -> {dev}"
            );
        }
    }

    #[test]
    fn excluded_block_names_match_udev_rule() {
        for excluded in [
            "loop0", "loop12", "ram0", "ram1", "dm-0", "dm-4", "zram0", "sr0", "fd0", "nbd0",
            "nbd0p1",
        ] {
            assert!(is_excluded_block_name(excluded), "{excluded}");
        }
        for allowed in [
            "sda",
            "sda1",
            "sdb",
            "mmcblk0",
            "mmcblk0p1",
            "nvme0n1",
            "vda1",
            "dma0",
        ] {
            assert!(!is_excluded_block_name(allowed), "{allowed}");
        }
    }

    #[test]
    fn zero_size_sysfs_devices_are_detected() -> Result<(), std::io::Error> {
        let root = std::env::temp_dir().join(format!(
            "pyxis-sysd-size-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let zero = root.join("zero");
        let nonzero = root.join("nonzero");
        let missing = root.join("missing");
        std::fs::create_dir_all(&zero)?;
        std::fs::create_dir_all(&nonzero)?;
        std::fs::create_dir_all(&missing)?;
        std::fs::write(zero.join("size"), "0\n")?;
        std::fs::write(nonzero.join("size"), "2048\n")?;

        assert!(sysfs_device_has_zero_size(&zero));
        assert!(!sysfs_device_has_zero_size(&nonzero));
        assert!(!sysfs_device_has_zero_size(&missing));

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn partitioned_whole_disk_detects_sysfs_child_partitions() -> Result<(), std::io::Error> {
        let root = std::env::temp_dir().join(format!(
            "pyxis-sysd-part-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let disk = root.join("sda");
        let part = disk.join("sda1");
        let non_part_dir = disk.join("queue");
        std::fs::create_dir_all(&part)?;
        std::fs::create_dir_all(&non_part_dir)?;

        let make_dev = |sysfs_path: &Path, partition_table: bool| ValidatedDevice {
            path: std::path::PathBuf::from("/dev/sda"),
            sysfs_path: sysfs_path.to_path_buf(),
            properties: UdevProperties {
                partition_table,
                ..UdevProperties::default()
            },
        };

        // Without ID_PART_TABLE_TYPE and without a child `partition` file: not partitioned.
        assert!(!is_partitioned_whole_disk(&make_dev(&disk, false)));
        // With ID_PART_TABLE_TYPE set: partitioned.
        assert!(is_partitioned_whole_disk(&make_dev(&disk, true)));

        // Adding a child `sda1/partition` marks the whole disk partitioned even
        // when udev's `ID_PART_TABLE_TYPE` is not set.
        std::fs::write(part.join("partition"), "1\n")?;
        assert!(is_partitioned_whole_disk(&make_dev(&disk, false)));

        // The partition itself is never treated as a partitioned whole disk.
        assert!(!is_partitioned_whole_disk(&make_dev(&part, false)));
        assert!(!is_partitioned_whole_disk(&make_dev(&part, true)));

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }
}
