//! PID1 control over the systemd D-Bus API (LAW-01.4, C1).
//!
//! `pyxis-sysd` runs in its own mount namespace (`ProtectSystem=strict`,
//! `PrivateTmp=yes`, ...), so a `mount(2)` it made would only change its own
//! view. Every mount and every unit action therefore goes to PID1, which acts in
//! the host namespace; the UI's namespace receives the mounts by propagation.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use zbus::{Connection, OwnedObjectPath, OwnedVariant, Proxy, Variant};

use crate::error::{Error, ErrorCode, Result};

const SYSTEMD_SERVICE: &str = "org.freedesktop.systemd1";
const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";
const MANAGER_INTERFACE: &str = "org.freedesktop.systemd1.Manager";
const UNIT_INTERFACE: &str = "org.freedesktop.systemd1.Unit";
const MOUNT_INTERFACE: &str = "org.freedesktop.systemd1.Mount";
const JOB_INTERFACE: &str = "org.freedesktop.systemd1.Job";
const PROPERTIES_INTERFACE: &str = "org.freedesktop.DBus.Properties";
const LOGIND_SERVICE: &str = "org.freedesktop.login1";
const LOGIND_PATH: &str = "/org/freedesktop/login1";
const LOGIND_MANAGER_INTERFACE: &str = "org.freedesktop.login1.Manager";
const LOGIND_NO_SUCH_USER: &str = "org.freedesktop.login1.NoSuchUser";
const JOB_POLL: Duration = Duration::from_millis(50);

/// `SIGKILL`, spelled out so the crate needs no `libc` dependency.
pub(crate) const SIGKILL: i32 = 9;
/// Linux `CAP_SYS_ADMIN` bit in systemd's `CapabilityBoundingSet` mask.
const CAP_SYS_ADMIN_MASK: u64 = 1_u64 << 21;
/// Linux `EPERM` for `SystemCallErrorNumber`.
const EPERM: i32 = 1;
/// Fixed path to `util-linux` `blockdev` inside the immutable root image.
const BLOCKDEV_BIN: &str = "/usr/bin/blockdev";
/// Timeout for a single `BLKROSET` ioctl invocation on a removable device.
pub(crate) const BLOCKDEV_TIMEOUT: Duration = Duration::from_secs(10);
/// Monotonic counter for unique transient `pyxis-blkro-*.service` unit names.
static BLOCKDEV_UNIT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Desired kernel read-only flag (`BLKROSET`) on a removable block volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockAccess {
    /// `blockdev --setro`: kernel refuses all writes to this block device.
    ReadOnly,
    /// `blockdev --setrw`: kernel permits writes (only for a `LAW-03.4` staging mount).
    ReadWrite,
}

impl BlockAccess {
    pub(crate) const fn blockdev_flag(self) -> &'static str {
        match self {
            Self::ReadOnly => "--setro",
            Self::ReadWrite => "--setrw",
        }
    }

    pub(crate) const fn description(self) -> &'static str {
        match self {
            Self::ReadOnly => "pyxisOS set block device read-only (BLKROSET)",
            Self::ReadWrite => "pyxisOS clear block device read-only (LAW-03.4)",
        }
    }
}

/// Parameters for toggling `BLKROSET` on a re-validated removable block volume
/// through a confined PID1 transient `.service` unit.
pub(crate) struct BlockdevOp<'a> {
    /// Sysd-derived `/dev/disk/by-diskseq/<seq>[-part<n>]` path (L9).
    pub(crate) diskseq_what: &'a str,
    /// Canonical `/dev/<name>` block node, used to scope `DeviceAllow=` to
    /// this single device read-only (`r`).
    pub(crate) canonical_dev: &'a str,
    pub(crate) access: BlockAccess,
}

/// Build a unique, valid systemd `.service` unit name for a transient
/// `blockdev` helper.
pub(crate) fn blockdev_unit_name(pid: u32, seq: u64) -> String {
    format!("pyxis-blkro-{pid}-{seq}.service")
}

/// D-Bus property list for a confined transient `blockdev` oneshot unit.
///
/// Running `blockdev` through PID1 keeps `pyxis-sysd.service` at
/// `DevicePolicy=closed` with only `/dev/rfkill w` (B7), avoids spawning
/// subprocesses from `pyxis-sysd` (LAW-01.4), and scopes the helper's device
/// cgroup to the single validated removable block node (`r` only; `BLKROSET`
/// uses `O_RDONLY` + `CAP_SYS_ADMIN`). `RemainAfterExit=true` with
/// `CollectMode=inactive-or-failed` makes `UnitState::Active` an unambiguous
/// proof that `blockdev` exited 0 before the caller immediately stops the unit.
/// `device_unit` is the `.device` unit of `op.diskseq_what`: the helper is
/// bound to it, so PID1 does not run it once udev has removed that
/// `by-diskseq` link (a stick pulled, or swapped for another, after sysd
/// validated the path).
pub(crate) fn blockdev_unit_properties<'a>(
    op: &'a BlockdevOp<'a>,
    device_unit: &'a str,
    limit: Duration,
) -> Vec<(&'static str, Variant<'a>)> {
    let deps: Vec<&str> = vec![device_unit];
    let timeout_usec = u64::try_from(limit.as_micros()).unwrap_or(u64::MAX);
    let exec_start: Vec<(&str, Vec<&str>, bool)> = vec![(
        BLOCKDEV_BIN,
        vec![BLOCKDEV_BIN, op.access.blockdev_flag(), op.diskseq_what],
        false,
    )];
    let device_allow: Vec<(&str, &str)> = vec![(op.canonical_dev, "r")];
    let address_families: (bool, Vec<&str>) = (true, Vec::new());
    let syscall_arch: Vec<&str> = vec!["native"];
    let syscall_filter: (bool, Vec<&str>) = (true, vec!["@system-service"]);
    vec![
        ("Description", Variant::from(op.access.description())),
        ("Type", Variant::from("oneshot")),
        ("RemainAfterExit", Variant::from(true)),
        ("BindsTo", Variant::from(deps.clone())),
        ("After", Variant::from(deps)),
        ("CollectMode", Variant::from("inactive-or-failed")),
        ("TimeoutStartUSec", Variant::from(timeout_usec)),
        ("ExecStart", Variant::from(exec_start)),
        ("NoNewPrivileges", Variant::from(true)),
        ("ProtectSystem", Variant::from("strict")),
        ("ProtectHome", Variant::from("yes")),
        ("PrivateTmp", Variant::from(true)),
        ("RestrictSUIDSGID", Variant::from(true)),
        ("MemoryDenyWriteExecute", Variant::from(true)),
        ("ProtectKernelTunables", Variant::from(true)),
        ("ProtectControlGroups", Variant::from(true)),
        ("ProtectKernelLogs", Variant::from(true)),
        ("ProtectClock", Variant::from(true)),
        ("ProtectHostname", Variant::from(true)),
        ("LockPersonality", Variant::from(true)),
        ("KeyringMode", Variant::from("private")),
        ("LimitCORE", Variant::from(0_u64)),
        ("CapabilityBoundingSet", Variant::from(CAP_SYS_ADMIN_MASK)),
        ("AmbientCapabilities", Variant::from(0_u64)),
        ("RestrictNamespaces", Variant::from(0_u64)),
        ("RestrictAddressFamilies", Variant::from(address_families)),
        ("SystemCallArchitectures", Variant::from(syscall_arch)),
        ("SystemCallFilter", Variant::from(syscall_filter)),
        ("SystemCallErrorNumber", Variant::from(EPERM)),
        ("DevicePolicy", Variant::from("closed")),
        ("DeviceAllow", Variant::from(device_allow)),
        ("StandardInput", Variant::from("null")),
        ("StandardOutput", Variant::from("null")),
        ("StandardError", Variant::from("null")),
    ]
}

/// The final state of a unit after its job finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnitState {
    Active,
    Inactive,
    Failed,
    Other,
}

/// Escape an absolute path into a unit name, like `systemd-escape --path`.
///
/// Only the characters systemd leaves unescaped pass through; everything else
/// becomes `\xNN`, so the result can never name a different path.
pub(crate) fn unit_name_from_path(path: &str, suffix: &str) -> Result<String> {
    let trimmed = path.trim_matches('/');
    if !path.starts_with('/') || trimmed.is_empty() {
        return Err(Error::invalid("unit path must be absolute and not /"));
    }
    let mut name = String::with_capacity(trimmed.len() + suffix.len() + 8);
    for (index, component) in trimmed.split('/').enumerate() {
        if component.is_empty() || component == "." || component == ".." {
            return Err(Error::invalid("unit path is not normalized"));
        }
        if index > 0 {
            name.push('-');
        }
        for (position, byte) in component.bytes().enumerate() {
            let keep = byte.is_ascii_alphanumeric()
                || byte == b'_'
                || byte == b':'
                || (byte == b'.' && !(index == 0 && position == 0));
            if keep {
                name.push(char::from(byte));
            } else {
                name.push_str(&format!("\\x{byte:02x}"));
            }
        }
    }
    name.push_str(suffix);
    if name.len() > 255 {
        return Err(Error::invalid("unit name too long"));
    }
    Ok(name)
}

#[derive(Clone)]
pub(crate) struct Systemd {
    connection: Connection,
}

impl Systemd {
    pub(crate) async fn connect() -> Result<Self> {
        let connection = Connection::system()
            .await
            .map_err(|_| Error::dbus("cannot connect to the system bus"))?;
        Ok(Self { connection })
    }

    async fn manager(&self) -> Result<Proxy<'_>> {
        Proxy::new(
            &self.connection,
            SYSTEMD_SERVICE,
            SYSTEMD_PATH,
            MANAGER_INTERFACE,
        )
        .await
        .map_err(|_| Error::dbus("cannot create systemd manager proxy"))
    }

    async fn properties(&self, path: &OwnedObjectPath) -> Result<Proxy<'_>> {
        Proxy::new(
            &self.connection,
            SYSTEMD_SERVICE,
            path.clone(),
            PROPERTIES_INTERFACE,
        )
        .await
        .map_err(|_| Error::dbus("cannot create systemd properties proxy"))
    }

    /// Wait until `job` is gone, i.e. finished, failed or cancelled.
    async fn wait_job(&self, job: &OwnedObjectPath, limit: Duration) -> Result<()> {
        let properties = self.properties(job).await?;
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            let state: zbus::Result<OwnedVariant> =
                properties.call("Get", &(JOB_INTERFACE, "State")).await;
            if state.is_err() {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::new(ErrorCode::Timeout, "systemd job timed out"));
            }
            tokio::time::sleep(JOB_POLL).await;
        }
    }

    /// The unit's `ActiveState`; a unit systemd no longer knows is `Inactive`.
    pub(crate) async fn unit_state(&self, unit: &str) -> Result<UnitState> {
        let manager = self.manager().await?;
        let path: zbus::Result<OwnedObjectPath> = manager.call("GetUnit", &(unit,)).await;
        let Ok(path) = path else {
            return Ok(UnitState::Inactive);
        };
        let properties = self.properties(&path).await?;
        let value: OwnedVariant = properties
            .call("Get", &(UNIT_INTERFACE, "ActiveState"))
            .await
            .map_err(|_| Error::dbus("cannot read unit state"))?;
        let state: &str = (&*value)
            .try_into()
            .map_err(|_| Error::dbus("unexpected unit state type"))?;
        Ok(match state {
            "active" | "reloading" | "refreshing" => UnitState::Active,
            "inactive" => UnitState::Inactive,
            "failed" => UnitState::Failed,
            _ => UnitState::Other,
        })
    }

    /// The `What` property of a loaded `.mount` unit (`None` if unloaded or empty).
    pub(crate) async fn mount_what(&self, unit: &str) -> Result<Option<String>> {
        let manager = self.manager().await?;
        let path: zbus::Result<OwnedObjectPath> = manager.call("GetUnit", &(unit,)).await;
        let Ok(path) = path else {
            return Ok(None);
        };
        let properties = self.properties(&path).await?;
        let value: OwnedVariant = properties
            .call("Get", &(MOUNT_INTERFACE, "What"))
            .await
            .map_err(|_| Error::dbus("cannot read mount source"))?;
        let what: &str = (&*value)
            .try_into()
            .map_err(|_| Error::dbus("unexpected mount source type"))?;
        if what.is_empty() {
            Ok(None)
        } else {
            Ok(Some(what.to_owned()))
        }
    }

    async fn job_call(&self, method: &str, unit: &str, limit: Duration) -> Result<UnitState> {
        let manager = self.manager().await?;
        let job: OwnedObjectPath = manager
            .call(method, &(unit, "replace"))
            .await
            .map_err(|_| Error::dbus("systemd rejected the unit job"))?;
        self.wait_job(&job, limit).await?;
        self.unit_state(unit).await
    }

    pub(crate) async fn start_unit(&self, unit: &str, limit: Duration) -> Result<UnitState> {
        self.job_call("StartUnit", unit, limit).await
    }

    pub(crate) async fn stop_unit(&self, unit: &str, limit: Duration) -> Result<UnitState> {
        self.job_call("StopUnit", unit, limit).await
    }

    pub(crate) async fn restart_unit(&self, unit: &str, limit: Duration) -> Result<UnitState> {
        self.job_call("RestartUnit", unit, limit).await
    }

    /// Send `signal` to every process of `unit` (`KillUnit(name, "all", sig)`).
    pub(crate) async fn kill_unit(&self, unit: &str, signal: i32) -> Result<()> {
        let manager = self.manager().await?;
        let result: zbus::Result<()> = manager.call("KillUnit", &(unit, "all", signal)).await;
        result.map_err(|_| Error::dbus("systemd could not signal the unit"))
    }

    /// Send `signal` to every process of `uid` through logind (`KillUser`).
    ///
    /// The second net behind `KillUnit` in the panic lock (the UI has had no
    /// logind session since M1). A user logind does not know is not an error.
    pub(crate) async fn kill_user(&self, uid: u32, signal: i32) -> Result<()> {
        let logind = Proxy::new(
            &self.connection,
            LOGIND_SERVICE,
            LOGIND_PATH,
            LOGIND_MANAGER_INTERFACE,
        )
        .await
        .map_err(|_| Error::dbus("cannot create logind proxy"))?;
        let result: zbus::Result<()> = logind.call("KillUser", &(uid, signal)).await;
        match result {
            Ok(()) => Ok(()),
            Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == LOGIND_NO_SUCH_USER => {
                Ok(())
            }
            Err(_) => Err(Error::dbus("logind could not signal the user")),
        }
    }

    /// Names of loaded units matching any of the glob `patterns`.
    pub(crate) async fn units_matching(&self, patterns: &[&str]) -> Result<Vec<String>> {
        type UnitRow = (
            String,
            String,
            String,
            String,
            String,
            String,
            OwnedObjectPath,
            u32,
            String,
            OwnedObjectPath,
        );
        let manager = self.manager().await?;
        let states: &[&str] = &[];
        let rows: Vec<UnitRow> = manager
            .call("ListUnitsByPatterns", &(states, patterns))
            .await
            .map_err(|_| Error::dbus("cannot list systemd units"))?;
        Ok(rows.into_iter().map(|row| row.0).collect())
    }

    /// Ask PID1 to mount `what` on `where_` as a transient `.mount` unit bound
    /// to `mount.binds_to`, and wait for the result.
    pub(crate) async fn start_transient_mount(
        &self,
        mount: &TransientMount<'_>,
        limit: Duration,
    ) -> Result<UnitState> {
        let unit = unit_name_from_path(mount.where_, ".mount")?;
        let deps = vec![mount.binds_to];
        let timeout_usec = u64::try_from(limit.as_micros()).unwrap_or(u64::MAX);
        let mut properties: Vec<(&str, Variant<'_>)> = vec![
            ("Description", Variant::from(mount.description)),
            ("What", Variant::from(mount.what)),
            ("Where", Variant::from(mount.where_)),
            ("Options", Variant::from(mount.options)),
            ("TimeoutUSec", Variant::from(timeout_usec)),
            ("LazyUnmount", Variant::from(true)),
            ("CollectMode", Variant::from("inactive-or-failed")),
            ("BindsTo", Variant::from(deps.clone())),
            ("After", Variant::from(deps)),
        ];
        if let Some(fstype) = mount.fstype {
            properties.push(("Type", Variant::from(fstype)));
        }
        let aux: Vec<(&str, Vec<(&str, Variant<'_>)>)> = Vec::new();
        let manager = self.manager().await?;
        let job: OwnedObjectPath = manager
            .call(
                "StartTransientUnit",
                &(unit.as_str(), "fail", properties, aux),
            )
            .await
            .map_err(|_| Error::new(ErrorCode::Mount, "systemd refused the mount unit"))?;
        self.wait_job(&job, limit + Duration::from_secs(5)).await?;
        self.unit_state(&unit).await
    }

    /// Ask PID1 to run `/usr/bin/blockdev --setro|--setrw` against a validated
    /// removable block device in a confined transient `.service` unit (M8).
    ///
    /// Fails closed unless the transient unit finishes in `UnitState::Active`
    /// (`RemainAfterExit=true`), then immediately stops and collects it.
    pub(crate) async fn set_block_access(
        &self,
        op: &BlockdevOp<'_>,
        limit: Duration,
    ) -> Result<()> {
        let seq = BLOCKDEV_UNIT_SEQ.fetch_add(1, Ordering::Relaxed);
        let unit = blockdev_unit_name(std::process::id(), seq);
        let device_unit = unit_name_from_path(op.diskseq_what, ".device")?;
        let properties = blockdev_unit_properties(op, &device_unit, limit);
        let aux: Vec<(&str, Vec<(&str, Variant<'_>)>)> = Vec::new();
        let manager = self.manager().await?;
        let job: OwnedObjectPath = manager
            .call(
                "StartTransientUnit",
                &(unit.as_str(), "fail", properties, aux),
            )
            .await
            .map_err(|_| Error::new(ErrorCode::Mount, "systemd refused the blockdev unit"))?;
        let wait_result = self.wait_job(&job, limit + Duration::from_secs(5)).await;
        let state = self.unit_state(&unit).await;
        if !matches!(state, Ok(UnitState::Inactive)) {
            let _ = self.stop_unit(&unit, Duration::from_secs(5)).await;
        }
        wait_result?;
        match state? {
            UnitState::Active => Ok(()),
            _ => Err(Error::new(
                ErrorCode::Mount,
                match op.access {
                    BlockAccess::ReadOnly => "failed to set block device read-only",
                    BlockAccess::ReadWrite => "failed to clear block device read-only flag",
                },
            )),
        }
    }
}

/// Parameters of a removable-media mount done by PID1.
pub(crate) struct TransientMount<'a> {
    pub(crate) description: &'a str,
    pub(crate) what: &'a str,
    pub(crate) where_: &'a str,
    /// The filesystem type; `None` for a bind mount.
    pub(crate) fstype: Option<&'a str>,
    pub(crate) options: &'a str,
    /// The unit the mount lives and dies with: the device unit, or for a
    /// bind mount, the mount unit it binds from.
    pub(crate) binds_to: &'a str,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use zbus::Variant;

    use super::{
        BLOCKDEV_BIN, BlockAccess, BlockdevOp, CAP_SYS_ADMIN_MASK, blockdev_unit_name,
        blockdev_unit_properties, unit_name_from_path,
    };

    #[test]
    fn paths_escape_like_systemd() -> Result<(), crate::Error> {
        assert_eq!(
            unit_name_from_path("/run/pyxis/mounts/1234-ABCD", ".mount")?,
            "run-pyxis-mounts-1234\\x2dABCD.mount"
        );
        assert_eq!(
            unit_name_from_path("/dev/disk/by-diskseq/12-part1", ".device")?,
            "dev-disk-by\\x2ddiskseq-12\\x2dpart1.device"
        );
        assert_eq!(
            unit_name_from_path("/run/pyxis/scratch", ".mount")?,
            "run-pyxis-scratch.mount"
        );
        assert_eq!(
            unit_name_from_path("/run/pyxis/mounts/a b\\c", ".mount")?,
            "run-pyxis-mounts-a\\x20b\\x5cc.mount"
        );
        Ok(())
    }

    #[test]
    fn unnormalized_paths_are_rejected() {
        assert!(unit_name_from_path("relative/path", ".mount").is_err());
        assert!(unit_name_from_path("/", ".mount").is_err());
        assert!(unit_name_from_path("/run//pyxis", ".mount").is_err());
        assert!(unit_name_from_path("/run/../etc", ".mount").is_err());
    }

    #[test]
    fn blockdev_unit_name_is_unique_and_valid() {
        let a = blockdev_unit_name(42, 1);
        let b = blockdev_unit_name(42, 2);
        assert_eq!(a, "pyxis-blkro-42-1.service");
        assert_ne!(a, b);
        assert!(a.len() <= 255);
        assert!(a.ends_with(".service"));
    }

    #[test]
    fn blockdev_unit_properties_carry_expected_confinement_and_signatures() {
        fn find<'a>(
            props: &'a [(&'static str, Variant<'a>)],
            key: &str,
        ) -> Option<&'a Variant<'a>> {
            props.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
        }

        for (access, expected_flag) in [
            (BlockAccess::ReadOnly, "--setro"),
            (BlockAccess::ReadWrite, "--setrw"),
        ] {
            let op = BlockdevOp {
                diskseq_what: "/dev/disk/by-diskseq/9-part1",
                canonical_dev: "/dev/sdb1",
                access,
            };
            let props = blockdev_unit_properties(
                &op,
                "dev-disk-by\\x2ddiskseq-9\\x2dpart1.device",
                Duration::from_secs(10),
            );
            let expected_deps: Variant<'_> =
                Variant::from(vec!["dev-disk-by\\x2ddiskseq-9\\x2dpart1.device"]);
            assert_eq!(find(&props, "BindsTo"), Some(&expected_deps));
            assert_eq!(find(&props, "After"), Some(&expected_deps));

            let exec = find(&props, "ExecStart");
            assert!(exec.is_some());
            assert_eq!(
                exec.map(|v| v.value_signature().to_string()).as_deref(),
                Some("a(sasb)")
            );
            let expected_exec: Variant<'_> = Variant::from(vec![(
                BLOCKDEV_BIN,
                vec![BLOCKDEV_BIN, expected_flag, "/dev/disk/by-diskseq/9-part1"],
                false,
            )]);
            assert_eq!(exec, Some(&expected_exec));

            let dev_allow = find(&props, "DeviceAllow");
            assert_eq!(
                dev_allow
                    .map(|v| v.value_signature().to_string())
                    .as_deref(),
                Some("a(ss)")
            );
            let expected_allow: Variant<'_> = Variant::from(vec![("/dev/sdb1", "r")]);
            assert_eq!(dev_allow, Some(&expected_allow));

            assert_eq!(find(&props, "DevicePolicy"), Some(&Variant::from("closed")));
            assert_eq!(
                find(&props, "CapabilityBoundingSet"),
                Some(&Variant::from(CAP_SYS_ADMIN_MASK))
            );
            assert_eq!(
                find(&props, "AmbientCapabilities"),
                Some(&Variant::from(0_u64))
            );
            assert_eq!(find(&props, "LimitCORE"), Some(&Variant::from(0_u64)));
            assert_eq!(
                find(&props, "RestrictNamespaces"),
                Some(&Variant::from(0_u64))
            );
            assert_eq!(
                find(&props, "RestrictAddressFamilies")
                    .map(|v| v.value_signature().to_string())
                    .as_deref(),
                Some("(bas)")
            );
            assert_eq!(
                find(&props, "SystemCallFilter")
                    .map(|v| v.value_signature().to_string())
                    .as_deref(),
                Some("(bas)")
            );
            assert_eq!(
                find(&props, "SystemCallArchitectures")
                    .map(|v| v.value_signature().to_string())
                    .as_deref(),
                Some("as")
            );
            assert_eq!(
                find(&props, "TimeoutStartUSec"),
                Some(&Variant::from(10_000_000_u64))
            );
            assert_eq!(find(&props, "NoNewPrivileges"), Some(&Variant::from(true)));
            assert_eq!(
                find(&props, "ProtectSystem"),
                Some(&Variant::from("strict"))
            );
            assert_eq!(find(&props, "ProtectHome"), Some(&Variant::from("yes")));
            assert_eq!(find(&props, "PrivateTmp"), Some(&Variant::from(true)));
            assert_eq!(find(&props, "RestrictSUIDSGID"), Some(&Variant::from(true)));
            assert_eq!(
                find(&props, "MemoryDenyWriteExecute"),
                Some(&Variant::from(true))
            );
            assert_eq!(find(&props, "RemainAfterExit"), Some(&Variant::from(true)));
            assert_eq!(
                find(&props, "CollectMode"),
                Some(&Variant::from("inactive-or-failed"))
            );
        }
    }
}
