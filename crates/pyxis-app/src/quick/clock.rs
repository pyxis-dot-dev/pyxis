//! Reading the time for the policy: the monotonic boot clock (counts deep
//! sleep, can't be set by the user), the wall clock, and which boot this is.

use super::policy::{Boot, Now, Stamp};

/// `CLOCK_BOOTTIME` in milliseconds (Android's `elapsedRealtime`).
fn boot_clock_ms() -> u64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    let secs = u64::try_from(t.tv_sec).unwrap_or(0);
    let nanos = u64::try_from(t.tv_nsec).unwrap_or(0);
    secs.saturating_mul(1000).saturating_add(nanos / 1_000_000)
}

/// The kernel's random id of this boot, if this app may read it.
fn boot_id() -> Option<String> {
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let text = text.trim();
    let ok = text.len() == 36 && text.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    ok.then(|| text.to_ascii_lowercase())
}

/// Now. `boot_count` comes from Kotlin (Settings.Global.BOOT_COUNT).
pub(crate) fn now(boot_count: Option<u64>) -> Now {
    let wall_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Now {
        at: Stamp {
            mono_ms: boot_clock_ms(),
            wall_s,
        },
        boot: Boot {
            boot_id: boot_id(),
            boot_count,
        },
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_boot_clock_moves_forward_and_this_boot_has_an_identity() {
        let a = super::now(None);
        std::thread::sleep(std::time::Duration::from_millis(5));
        let b = super::now(None);
        assert!(b.at.mono_ms >= a.at.mono_ms + 4);
        // On Linux the boot id is readable and stable within a boot.
        if let Some(id) = &a.boot.boot_id {
            assert_eq!(Some(id), b.boot.boot_id.as_ref());
        }
    }
}
