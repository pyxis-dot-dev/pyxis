//! WHEN quick unlock may be used: the strict rules, as plain functions of
//! (rules, saved marks, the time now). No Android, no files: everything is
//! passed in, so every rule and boundary is unit-tested on any computer.
//!
//! The password is required again when ANY of these is true (in this
//! order, the first one found is the reason shown):
//!
//! 1. a sticky mark says so: "Lock and require password", or Android's own
//!    biometric lockout;
//! 2. the phone restarted (boot id / boot count changed, or the monotonic
//!    clock went backwards). Always on: monotonic time can't be measured
//!    across a restart, so no preset can turn this off;
//! 3. Pyxis was closed and started again, if the rules say so (Strict);
//! 4. too many failed fingerprint tries in a row;
//! 5. the quick-unlock count since the password was typed is used up;
//! 6. too long since the password was last TYPED;
//! 7. too long since the vault was last used (idle).
//!
//! Times are measured with BOTH clocks and the larger elapsed time wins:
//! the monotonic boot clock (`CLOCK_BOOTTIME`, counts deep sleep, can't be
//! set by the user) and the wall clock (only ever makes it stricter: moving
//! the wall clock back gives 0 there, the monotonic one still counts).
//! Rules can only be loosened with the password (`loosens`).

use serde::{Deserialize, Serialize};

const MIN: u64 = 60 * 1000;

/// "Password again after" choices, in minutes (1 h, 12 h, 24 h, 3 d, 7 d).
/// No "never": 7 days is the maximum.
pub(crate) const PASSWORD_EVERY: [u32; 5] = [60, 720, 1440, 4320, 10080];
/// Idle choices, in minutes.
pub(crate) const IDLE: [u32; 4] = [5, 15, 60, 240];
/// Failed fingerprint tries in a row before the password is needed.
pub(crate) const FAILURES: [u32; 4] = [1, 2, 3, 5];
/// Quick unlocks between two password unlocks.
pub(crate) const COUNTS: [u32; 3] = [5, 10, 25];

/// The rules. Stored (authenticated) in the state file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Policy {
    pub password_every_mins: u32,
    pub idle_mins: u32,
    pub max_failures: u32,
    pub quick_unlocks: u32,
    /// Closing Pyxis (or Android killing it) also asks for the password.
    pub password_after_app_restart: bool,
}

impl Policy {
    pub(crate) const STRICT: Policy = Policy {
        password_every_mins: 60,
        idle_mins: 15,
        max_failures: 3,
        quick_unlocks: 5,
        password_after_app_restart: true,
    };
    pub(crate) const BALANCED: Policy = Policy {
        password_every_mins: 1440,
        idle_mins: 60,
        max_failures: 3,
        quick_unlocks: 10,
        password_after_app_restart: false,
    };
    pub(crate) const RELAXED: Policy = Policy {
        password_every_mins: 10080,
        idle_mins: 240,
        max_failures: 3,
        quick_unlocks: 25,
        password_after_app_restart: false,
    };
    pub(crate) const DEFAULT: Policy = Policy::BALANCED;

    /// Every value is one of the offered choices (anything else, e.g. from
    /// a damaged or edited file or a buggy page, is refused).
    pub(crate) fn is_valid(&self) -> bool {
        PASSWORD_EVERY.contains(&self.password_every_mins)
            && IDLE.contains(&self.idle_mins)
            && FAILURES.contains(&self.max_failures)
            && COUNTS.contains(&self.quick_unlocks)
    }

    pub(crate) fn preset(name: &str) -> Option<Policy> {
        match name {
            "strict" => Some(Policy::STRICT),
            "balanced" => Some(Policy::BALANCED),
            "relaxed" => Some(Policy::RELAXED),
            _ => None,
        }
    }

    /// "strict", "balanced", "relaxed" or "custom".
    pub(crate) fn preset_name(&self) -> &'static str {
        if *self == Policy::STRICT {
            "strict"
        } else if *self == Policy::BALANCED {
            "balanced"
        } else if *self == Policy::RELAXED {
            "relaxed"
        } else {
            "custom"
        }
    }

    /// True if `self` allows anything `old` didn't (a longer time, more
    /// tries or unlocks, or no password after an app restart). Loosening
    /// needs the password; tightening doesn't.
    pub(crate) fn loosens(&self, old: &Policy) -> bool {
        self.password_every_mins > old.password_every_mins
            || self.idle_mins > old.idle_mins
            || self.max_failures > old.max_failures
            || self.quick_unlocks > old.quick_unlocks
            || (old.password_after_app_restart && !self.password_after_app_restart)
    }
}

/// A moment on both clocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Stamp {
    /// Milliseconds on the monotonic boot clock (CLOCK_BOOTTIME).
    pub mono_ms: u64,
    /// Seconds since 1970 on the wall clock (can be changed by the user).
    pub wall_s: u64,
}

/// Which boot of the phone this is. Either part may be unknown; if BOTH
/// are unknown (now or saved), a restart is assumed (fail closed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Boot {
    /// /proc/sys/kernel/random/boot_id (if readable).
    pub boot_id: Option<String>,
    /// Settings.Global.BOOT_COUNT (from Kotlin, if available).
    pub boot_count: Option<u64>,
}

impl Boot {
    /// Same boot? Needs at least one id known on both sides, and every id
    /// known on both sides must be equal.
    pub(crate) fn same_as(&self, other: &Boot) -> bool {
        let mut compared = false;
        if let (Some(a), Some(b)) = (&self.boot_id, &other.boot_id) {
            if a != b {
                return false;
            }
            compared = true;
        }
        if let (Some(a), Some(b)) = (self.boot_count, other.boot_count) {
            if a != b {
                return false;
            }
            compared = true;
        }
        compared
    }
}

/// The time now, as the caller read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Now {
    pub at: Stamp,
    pub boot: Boot,
}

/// Something that requires the password until the next password unlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Sticky {
    /// "Lock and require password".
    Manual,
    /// Android's biometric lockout (too many tries at the system level).
    Lockout,
}

/// What the state file remembers between unlocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Marks {
    /// When the password was last typed (unlock, or switching quick unlock on).
    pub password_at: Stamp,
    /// When the vault was last unlocked or locked (idle counts from here).
    pub last_used: Stamp,
    /// The boot the two stamps belong to.
    pub boot: Boot,
    /// Quick unlocks since the password was typed.
    pub quick_count: u32,
    /// Failed fingerprint tries in a row.
    pub failures: u32,
    pub sticky: Option<Sticky>,
}

impl Marks {
    /// Fresh marks: the password was typed just now.
    pub(crate) fn after_password(now: &Now) -> Marks {
        Marks {
            password_at: now.at,
            last_used: now.at,
            boot: now.boot.clone(),
            quick_count: 0,
            failures: 0,
            sticky: None,
        }
    }
}

/// Why the password is needed (the first rule that applies).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reason {
    Manual,
    Lockout,
    Restarted,
    AppRestarted,
    Failures,
    CountUsedUp,
    SincePassword,
    Idle,
}

/// The answer of `decide`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decision {
    /// Quick unlock may be offered. The numbers are for the status line.
    Allowed {
        /// Until the "since the password" limit (ms).
        password_due_ms: u64,
        /// Until the idle limit (ms), counted from the last use.
        idle_due_ms: u64,
        unlocks_left: u32,
        tries_left: u32,
    },
    Password(Reason),
}

fn elapsed_ms(from: &Stamp, now: &Stamp) -> u64 {
    let mono = now.mono_ms.saturating_sub(from.mono_ms);
    let wall = now.wall_s.saturating_sub(from.wall_s).saturating_mul(1000);
    mono.max(wall)
}

/// Decides. `password_in_this_process`: the password was typed since Pyxis
/// started (needed for `password_after_app_restart`).
pub(crate) fn decide(
    policy: &Policy,
    marks: &Marks,
    now: &Now,
    password_in_this_process: bool,
) -> Decision {
    if let Some(sticky) = marks.sticky {
        return Decision::Password(match sticky {
            Sticky::Manual => Reason::Manual,
            Sticky::Lockout => Reason::Lockout,
        });
    }
    if !policy.is_valid()
        || !now.boot.same_as(&marks.boot)
        || now.at.mono_ms < marks.password_at.mono_ms
        || now.at.mono_ms < marks.last_used.mono_ms
    {
        return Decision::Password(Reason::Restarted);
    }
    if policy.password_after_app_restart && !password_in_this_process {
        return Decision::Password(Reason::AppRestarted);
    }
    if marks.failures >= policy.max_failures {
        return Decision::Password(Reason::Failures);
    }
    if marks.quick_count >= policy.quick_unlocks {
        return Decision::Password(Reason::CountUsedUp);
    }
    let password_limit = u64::from(policy.password_every_mins) * MIN;
    let since_password = elapsed_ms(&marks.password_at, &now.at);
    if since_password >= password_limit {
        return Decision::Password(Reason::SincePassword);
    }
    let idle_limit = u64::from(policy.idle_mins) * MIN;
    let idle = elapsed_ms(&marks.last_used, &now.at);
    if idle >= idle_limit {
        return Decision::Password(Reason::Idle);
    }
    Decision::Allowed {
        password_due_ms: password_limit - since_password,
        idle_due_ms: idle_limit - idle,
        unlocks_left: policy.quick_unlocks - marks.quick_count,
        tries_left: policy.max_failures - marks.failures,
    }
}

/// "1 hour", "12 hours", "3 days", "15 minutes".
pub(crate) fn duration_label(mins: u32) -> String {
    let plural = |n: u32, unit: &str| {
        if n == 1 {
            format!("1 {unit}")
        } else {
            format!("{n} {unit}s")
        }
    };
    if mins > 1440 && mins.is_multiple_of(1440) {
        plural(mins / 1440, "day")
    } else if mins >= 60 && mins.is_multiple_of(60) {
        plural(mins / 60, "hour")
    } else {
        plural(mins, "minute")
    }
}

/// A short "in 3 h 20 min" style text for a remaining time.
pub(crate) fn remaining_label(ms: u64) -> String {
    let mins = ms.div_ceil(MIN);
    if mins >= 48 * 60 {
        format!("{} days", mins / (24 * 60))
    } else if mins >= 60 {
        let (h, m) = (mins / 60, mins % 60);
        if m == 0 {
            format!("{h} h")
        } else {
            format!("{h} h {m} min")
        }
    } else {
        format!("{mins} min")
    }
}

impl Reason {
    /// The plain-language line above the password field.
    pub(crate) fn message(self, policy: &Policy) -> String {
        match self {
            Reason::Manual => "Password needed: you chose \"Require password now\".".into(),
            Reason::Lockout => {
                "Password needed: Android paused fingerprint unlock after too many tries.".into()
            }
            Reason::Restarted => {
                "Password needed: the phone was restarted (or its clock went back).".into()
            }
            Reason::AppRestarted => {
                "Password needed: Pyxis was closed since you last typed it (your rules ask for \
                 the password then)."
                    .into()
            }
            Reason::Failures => format!(
                "Password needed: the fingerprint didn't match {} in a row.",
                if policy.max_failures == 1 {
                    "once".to_string()
                } else {
                    format!("{} times", policy.max_failures)
                }
            ),
            Reason::CountUsedUp => format!(
                "Password needed: quick unlock was used {} times since you last typed it.",
                policy.quick_unlocks
            ),
            Reason::SincePassword => format!(
                "Password needed: it's been more than {} since you last typed it.",
                duration_label(policy.password_every_mins)
            ),
            Reason::Idle => format!(
                "Password needed: the vault wasn't used for more than {}.",
                duration_label(policy.idle_mins)
            ),
        }
    }

    /// A stable word for the page and the tests.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Reason::Manual => "manual",
            Reason::Lockout => "lockout",
            Reason::Restarted => "restarted",
            Reason::AppRestarted => "app-restarted",
            Reason::Failures => "failures",
            Reason::CountUsedUp => "count",
            Reason::SincePassword => "since-password",
            Reason::Idle => "idle",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: u64 = 60 * MIN;

    fn boot() -> Boot {
        Boot {
            boot_id: Some("b1".into()),
            boot_count: Some(7),
        }
    }

    fn now(mono_ms: u64, wall_s: u64) -> Now {
        Now {
            at: Stamp { mono_ms, wall_s },
            boot: boot(),
        }
    }

    /// Password typed at mono 1_000_000 ms, wall 1_700_000_000 s.
    fn start() -> (Now, Marks) {
        let t0 = now(1_000_000, 1_700_000_000);
        let m = Marks::after_password(&t0);
        (t0, m)
    }

    fn later(t0: &Now, ms: u64) -> Now {
        now(t0.at.mono_ms + ms, t0.at.wall_s + ms / 1000)
    }

    fn reason(d: Decision) -> Option<Reason> {
        match d {
            Decision::Password(r) => Some(r),
            Decision::Allowed { .. } => None,
        }
    }

    #[test]
    fn presets_map_to_the_documented_values() {
        assert_eq!(Policy::DEFAULT, Policy::BALANCED);
        let s = Policy::STRICT;
        assert_eq!(
            (s.password_every_mins, s.idle_mins, s.quick_unlocks),
            (60, 15, 5)
        );
        assert!(s.password_after_app_restart);
        assert_eq!(s.max_failures, 3);
        let b = Policy::BALANCED;
        assert_eq!(
            (b.password_every_mins, b.idle_mins, b.quick_unlocks),
            (1440, 60, 10)
        );
        assert!(!b.password_after_app_restart);
        let r = Policy::RELAXED;
        assert_eq!(
            (r.password_every_mins, r.idle_mins, r.quick_unlocks),
            (10080, 240, 25)
        );
        for (name, p) in [("strict", s), ("balanced", b), ("relaxed", r)] {
            assert!(p.is_valid());
            assert_eq!(Policy::preset(name), Some(p));
            assert_eq!(p.preset_name(), name);
        }
        assert_eq!(Policy::preset("never"), None);
        let custom = Policy {
            idle_mins: 5,
            ..Policy::BALANCED
        };
        assert_eq!(custom.preset_name(), "custom");
        // The loosest possible rules still have limits: no "never".
        assert_eq!(*PASSWORD_EVERY.iter().max().unwrap(), 7 * 24 * 60);
        assert!(IDLE.iter().all(|&m| m <= 240));
    }

    #[test]
    fn values_outside_the_choices_are_invalid_and_fail_closed() {
        for bad in [
            Policy {
                password_every_mins: 0,
                ..Policy::BALANCED
            },
            Policy {
                password_every_mins: 10081,
                ..Policy::BALANCED
            },
            Policy {
                password_every_mins: u32::MAX,
                ..Policy::BALANCED
            },
            Policy {
                idle_mins: 0,
                ..Policy::BALANCED
            },
            Policy {
                max_failures: 0,
                ..Policy::BALANCED
            },
            Policy {
                max_failures: 100,
                ..Policy::BALANCED
            },
            Policy {
                quick_unlocks: 0,
                ..Policy::BALANCED
            },
            Policy {
                quick_unlocks: 1000,
                ..Policy::BALANCED
            },
        ] {
            assert!(!bad.is_valid(), "{bad:?}");
            let (t0, m) = start();
            assert!(reason(decide(&bad, &m, &later(&t0, MIN), true)).is_some());
        }
    }

    #[test]
    fn loosening_is_detected_field_by_field() {
        let b = Policy::BALANCED;
        assert!(!b.loosens(&b));
        assert!(Policy::RELAXED.loosens(&b));
        assert!(!Policy::STRICT.loosens(&b));
        assert!(b.loosens(&Policy::STRICT));
        assert!(
            Policy {
                password_every_mins: 4320,
                ..b
            }
            .loosens(&b)
        );
        assert!(
            Policy {
                idle_mins: 240,
                ..b
            }
            .loosens(&b)
        );
        assert!(
            Policy {
                max_failures: 5,
                ..b
            }
            .loosens(&b)
        );
        assert!(
            Policy {
                quick_unlocks: 25,
                ..b
            }
            .loosens(&b)
        );
        let strict_restart = Policy {
            password_after_app_restart: true,
            ..b
        };
        assert!(b.loosens(&strict_restart));
        assert!(!strict_restart.loosens(&b));
        // Mixed: one stricter, one looser = looser.
        assert!(
            Policy {
                idle_mins: 5,
                quick_unlocks: 25,
                ..b
            }
            .loosens(&b)
        );
    }

    #[test]
    fn allowed_right_after_the_password_with_the_numbers_for_the_status_line() {
        let (t0, m) = start();
        match decide(&Policy::BALANCED, &m, &later(&t0, MIN), false) {
            Decision::Allowed {
                password_due_ms,
                idle_due_ms,
                unlocks_left,
                tries_left,
            } => {
                assert_eq!(password_due_ms, 24 * H - MIN);
                assert_eq!(idle_due_ms, H - MIN);
                assert_eq!(unlocks_left, 10);
                assert_eq!(tries_left, 3);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn time_since_the_password_boundary() {
        let p = Policy {
            idle_mins: 240,
            ..Policy::STRICT
        };
        let (t0, mut m) = start();
        // Keep "last used" fresh so only the password rule can trigger.
        m.last_used = later(&t0, H - 1).at;
        assert_eq!(reason(decide(&p, &m, &later(&t0, H - 1), true)), None);
        m.last_used = later(&t0, H).at;
        assert_eq!(
            reason(decide(&p, &m, &later(&t0, H), true)),
            Some(Reason::SincePassword)
        );
    }

    #[test]
    fn every_password_choice_has_its_boundary() {
        for mins in PASSWORD_EVERY {
            let p = Policy {
                password_every_mins: mins,
                idle_mins: 240,
                ..Policy::RELAXED
            };
            let (t0, mut m) = start();
            let limit = u64::from(mins) * MIN;
            m.last_used = later(&t0, limit - 1).at;
            assert_eq!(
                reason(decide(&p, &m, &later(&t0, limit - 1), true)),
                None,
                "{mins}"
            );
            assert_eq!(
                reason(decide(&p, &m, &later(&t0, limit), true)),
                Some(Reason::SincePassword),
                "{mins}"
            );
        }
    }

    #[test]
    fn idle_boundary_counts_from_the_last_use() {
        let p = Policy::BALANCED;
        let (t0, mut m) = start();
        m.last_used = later(&t0, 3 * H).at;
        assert_eq!(reason(decide(&p, &m, &later(&t0, 4 * H - 1), false)), None);
        assert_eq!(
            reason(decide(&p, &m, &later(&t0, 4 * H), false)),
            Some(Reason::Idle)
        );
    }

    #[test]
    fn the_wall_clock_can_only_make_it_stricter() {
        let p = Policy::BALANCED;
        let (t0, m) = start();
        // Wall clock moved 2 days forward, monotonic only 1 minute: expired.
        let mut n = later(&t0, MIN);
        n.at.wall_s += 2 * 24 * 3600;
        assert_eq!(
            reason(decide(&p, &m, &n, false)),
            Some(Reason::SincePassword)
        );
        // Wall clock moved back a year, monotonic says 25 h: still expired.
        let mut n = later(&t0, 25 * H);
        n.at.wall_s = t0.at.wall_s - 365 * 24 * 3600;
        let mut m2 = m.clone();
        m2.last_used = later(&t0, 25 * H - MIN).at;
        m2.last_used.wall_s = n.at.wall_s;
        assert_eq!(
            reason(decide(&p, &m2, &n, false)),
            Some(Reason::SincePassword)
        );
    }

    #[test]
    fn a_restart_or_a_monotonic_rollback_needs_the_password() {
        let p = Policy::RELAXED;
        let (t0, m) = start();
        let mut n = later(&t0, MIN);
        n.boot.boot_id = Some("b2".into());
        assert_eq!(reason(decide(&p, &m, &n, true)), Some(Reason::Restarted));
        let mut n = later(&t0, MIN);
        n.boot.boot_count = Some(8);
        assert_eq!(reason(decide(&p, &m, &n, true)), Some(Reason::Restarted));
        // Same ids but the boot clock went backwards: also a restart.
        let n = now(t0.at.mono_ms - 1, t0.at.wall_s + 60);
        assert_eq!(reason(decide(&p, &m, &n, true)), Some(Reason::Restarted));
        // Monotonic clock behind "last used".
        let mut m2 = m.clone();
        m2.last_used = later(&t0, 10 * MIN).at;
        assert_eq!(
            reason(decide(&p, &m2, &later(&t0, 5 * MIN), true)),
            Some(Reason::Restarted)
        );
    }

    #[test]
    fn unknown_boot_identity_fails_closed() {
        let p = Policy::RELAXED;
        let (t0, mut m) = start();
        let mut n = later(&t0, MIN);
        n.boot = Boot::default();
        assert_eq!(reason(decide(&p, &m, &n, true)), Some(Reason::Restarted));
        m.boot = Boot::default();
        assert_eq!(
            reason(decide(&p, &m, &later(&t0, MIN), true)),
            Some(Reason::Restarted)
        );
        // One id known on both sides is enough.
        let (t0, mut m) = start();
        m.boot.boot_id = None;
        assert_eq!(reason(decide(&p, &m, &later(&t0, MIN), true)), None);
        assert!(
            Boot {
                boot_id: None,
                boot_count: Some(1)
            }
            .same_as(&Boot {
                boot_id: Some("x".into()),
                boot_count: Some(1)
            })
        );
        assert!(
            !Boot {
                boot_id: None,
                boot_count: Some(1)
            }
            .same_as(&Boot {
                boot_id: Some("x".into()),
                boot_count: None
            })
        );
    }

    #[test]
    fn app_restart_rule_only_in_strict_style_rules() {
        let (t0, m) = start();
        let n = later(&t0, MIN);
        assert_eq!(
            reason(decide(&Policy::STRICT, &m, &n, false)),
            Some(Reason::AppRestarted)
        );
        assert_eq!(reason(decide(&Policy::STRICT, &m, &n, true)), None);
        assert_eq!(reason(decide(&Policy::BALANCED, &m, &n, false)), None);
    }

    #[test]
    fn failed_tries_lock_quick_unlock_out() {
        let p = Policy::BALANCED;
        let (t0, mut m) = start();
        let n = later(&t0, MIN);
        m.failures = 2;
        match decide(&p, &m, &n, true) {
            Decision::Allowed { tries_left, .. } => assert_eq!(tries_left, 1),
            other => panic!("{other:?}"),
        }
        m.failures = 3;
        assert_eq!(reason(decide(&p, &m, &n, true)), Some(Reason::Failures));
        m.failures = u32::MAX;
        assert_eq!(reason(decide(&p, &m, &n, true)), Some(Reason::Failures));
        let one = Policy {
            max_failures: 1,
            ..p
        };
        m.failures = 1;
        assert_eq!(reason(decide(&one, &m, &n, true)), Some(Reason::Failures));
    }

    #[test]
    fn the_quick_unlock_count_is_a_hard_limit() {
        for limit in COUNTS {
            let p = Policy {
                quick_unlocks: limit,
                ..Policy::RELAXED
            };
            let (t0, mut m) = start();
            let n = later(&t0, MIN);
            m.quick_count = limit - 1;
            assert_eq!(reason(decide(&p, &m, &n, true)), None);
            m.quick_count = limit;
            assert_eq!(reason(decide(&p, &m, &n, true)), Some(Reason::CountUsedUp));
        }
    }

    #[test]
    fn sticky_marks_win_over_everything() {
        let (t0, mut m) = start();
        let n = later(&t0, MIN);
        m.sticky = Some(Sticky::Manual);
        assert_eq!(
            reason(decide(&Policy::RELAXED, &m, &n, true)),
            Some(Reason::Manual)
        );
        m.sticky = Some(Sticky::Lockout);
        assert_eq!(
            reason(decide(&Policy::RELAXED, &m, &n, true)),
            Some(Reason::Lockout)
        );
        // A password unlock clears them.
        assert_eq!(Marks::after_password(&n).sticky, None);
    }

    #[test]
    fn messages_are_plain_and_name_the_rule() {
        let b = Policy::BALANCED;
        assert_eq!(
            Reason::SincePassword.message(&b),
            "Password needed: it's been more than 24 hours since you last typed it."
        );
        assert_eq!(
            Reason::Idle.message(&b),
            "Password needed: the vault wasn't used for more than 1 hour."
        );
        assert_eq!(
            Reason::SincePassword.message(&Policy::RELAXED),
            "Password needed: it's been more than 7 days since you last typed it."
        );
        assert!(Reason::Failures.message(&b).contains("3 times"));
        assert!(Reason::CountUsedUp.message(&b).contains("10 times"));
        for r in [
            Reason::Manual,
            Reason::Lockout,
            Reason::Restarted,
            Reason::AppRestarted,
            Reason::Failures,
            Reason::CountUsedUp,
            Reason::SincePassword,
            Reason::Idle,
        ] {
            assert!(r.message(&b).starts_with("Password needed: "));
            assert!(!r.code().is_empty());
        }
        assert_eq!(duration_label(15), "15 minutes");
        assert_eq!(duration_label(60), "1 hour");
        assert_eq!(duration_label(720), "12 hours");
        assert_eq!(duration_label(1440), "24 hours");
        assert_eq!(duration_label(4320), "3 days");
        assert_eq!(remaining_label(H * 23 + 1), "23 h 1 min");
        assert_eq!(remaining_label(5 * MIN), "5 min");
        assert_eq!(remaining_label(3 * 24 * H), "3 days");
    }
}
