//! H2: who may talk to `sysd.sock`.
//!
//! The socket is `root:pyxis 0660`, so only root and members of group `pyxis`
//! can connect at all. On top of that every connection is checked from the
//! kernel's view of the peer (`SO_PEERCRED`, `SO_PEERPIDFD`), never from
//! anything the peer sends:
//!
//! - root is accepted: it can already do everything sysd does;
//! - user `pyxis` is accepted only from the UI unit's own cgroup
//!   (`/system.slice/pyxis-ui.service`). Since M1 cage and the app run there
//!   and nowhere else, so a `pyxis` process started any other way cannot
//!   unlock the session, expose a vault or mount a stick;
//! - anyone else is refused.
//!
//! The cgroup is read through `/proc/<pid>/cgroup` for the pid the peer's
//! pidfd refers to, and the pidfd is checked again afterwards. A pidfd keeps
//! naming the same process, so if it still reports the same pid the cgroup
//! that was read belonged to the peer, not to a later process that reused
//! its pid.

use std::{
    fs,
    os::fd::{AsFd, AsRawFd},
};

use nix::sys::socket::{getsockopt, sockopt};

use crate::error::{Error, ErrorCode, Result};

/// The UI unit's cgroup (cgroup v2, unified hierarchy).
pub(crate) const UI_CGROUP: &str = "/system.slice/pyxis-ui.service";

const FORBIDDEN: Error = Error::new(
    ErrorCode::Forbidden,
    "only the pyxisOS UI may use pyxis-sysd",
);

/// Accept or refuse the peer of `stream`. `ui_uid` is the `pyxis` user.
pub(crate) fn authorize<F: AsFd>(stream: &F, ui_uid: u32) -> Result<()> {
    let credentials = getsockopt(stream, sockopt::PeerCredentials).map_err(|_| FORBIDDEN)?;
    let uid = credentials.uid();
    if uid == 0 {
        return Ok(());
    }
    if uid != ui_uid {
        return Err(FORBIDDEN);
    }
    let pidfd = getsockopt(stream, sockopt::PeerPidfd).map_err(|_| FORBIDDEN)?;
    let fdinfo = format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd());
    let pid = live_pid(&fs::read_to_string(&fdinfo).map_err(|_| FORBIDDEN)?).ok_or(FORBIDDEN)?;
    let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup")).map_err(|_| FORBIDDEN)?;
    // The peer must still be the same live process after the cgroup read.
    if live_pid(&fs::read_to_string(&fdinfo).map_err(|_| FORBIDDEN)?) != Some(pid) {
        return Err(FORBIDDEN);
    }
    if unified_cgroup(&cgroup) != Some(UI_CGROUP) {
        return Err(FORBIDDEN);
    }
    Ok(())
}

/// The pid a pidfd's fdinfo reports, if the process has not been reaped
/// (`Pid: -1` once it is gone).
fn live_pid(fdinfo: &str) -> Option<u32> {
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|value| value.trim().parse::<i64>().ok())
        .filter(|pid| *pid > 0)
        .and_then(|pid| u32::try_from(pid).ok())
}

/// The cgroup v2 path from `/proc/<pid>/cgroup` (`0::/path`). Anything else
/// (a v1 line, more than one line) is refused.
fn unified_cgroup(contents: &str) -> Option<&str> {
    let mut lines = contents.lines().filter(|line| !line.is_empty());
    let path = lines.next()?.strip_prefix("0::")?;
    if lines.next().is_some() {
        return None;
    }
    Some(path)
}

#[cfg(test)]
mod tests {
    use super::{UI_CGROUP, live_pid, unified_cgroup};

    #[test]
    fn fdinfo_pid() {
        let alive =
            "pos:\t0\nflags:\t02000002\nmnt_id:\t15\nino:\t1057\nPid:\t1234\nNSpid:\t1234\n";
        assert_eq!(live_pid(alive), Some(1234));
        assert_eq!(live_pid("pos:\t0\nPid:\t-1\nNSpid:\t-1\n"), None);
        assert_eq!(live_pid("pos:\t0\nPid:\t0\n"), None);
        assert_eq!(live_pid("pos:\t0\n"), None);
        assert_eq!(live_pid("Pid:\tabc\n"), None);
    }

    #[test]
    fn cgroup_line() {
        assert_eq!(
            unified_cgroup("0::/system.slice/pyxis-ui.service\n"),
            Some(UI_CGROUP)
        );
        assert_eq!(
            unified_cgroup("0::/user.slice/user-1000.slice/session-2.scope\n"),
            Some("/user.slice/user-1000.slice/session-2.scope")
        );
        // A sub-cgroup of the unit is not the unit.
        assert_ne!(
            unified_cgroup("0::/system.slice/pyxis-ui.service/x\n"),
            Some(UI_CGROUP)
        );
        assert_eq!(unified_cgroup("1:name=systemd:/\n0::/\n"), None);
        assert_eq!(unified_cgroup("0::/a\n0::/b\n"), None);
        assert_eq!(unified_cgroup(""), None);
    }
}
