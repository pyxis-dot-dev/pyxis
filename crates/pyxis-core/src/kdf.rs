//! Argon2 "strength" presets for NEW vaults (and for a password change).
//!
//! Why presets instead of three raw numbers? Most people can't judge what
//! "131072 KiB, 3 passes, 1 lane" means. Four named steps, each showing its
//! real numbers and a time measured on THIS computer, are easier to choose
//! from and impossible to get badly wrong.
//!
//! Nothing here changes the file format: the vault header has always stored
//! the Argon2 settings (bytes 6..18 of vault.pxh, see docs/FORMAT.md), and
//! every reader already accepts any value within `KdfParams::is_acceptable`.
//! A vault made with "High" therefore opens in every Pyxis version that
//! accepts its numbers (all of them do: High and Paranoid are within the
//! long-standing 1 GiB / 20 pass limits).
//!
//! No crypto is implemented here: the benchmark simply runs the same
//! `derive_key_with_params` (RustCrypto's `argon2` crate) that unlocking uses.

use crate::{KdfParams, SALT_LEN, derive_key_with_params};
use std::time::{Duration, Instant};

/// The four choices offered when a vault is created (and when the password
/// is changed). `Balanced` is the long-standing default, so a vault made
/// before presets existed simply shows up as "Balanced".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Strength {
    Low,
    Balanced,
    High,
    Paranoid,
}

impl Strength {
    /// In the order the UI lists them (weakest first).
    pub const ALL: [Strength; 4] = [
        Strength::Low,
        Strength::Balanced,
        Strength::High,
        Strength::Paranoid,
    ];

    /// The Argon2id settings behind each name.
    ///
    /// Why parallelism 1 everywhere? Our `argon2` build has no "parallel"
    /// feature, so extra lanes would run one after another: same time cost
    /// for us, but an attacker with many cores would get them for free.
    pub const fn params(self) -> KdfParams {
        match self {
            // OWASP's minimum recommendation for Argon2id (19 MiB, 2 passes).
            // For slow phones or old laptops; we warn when it is picked.
            Strength::Low => KdfParams {
                mem_kib: 19 * 1024,
                iterations: 2,
                parallelism: 1,
            },
            // The default since the first vault format (64 MiB, 3 passes).
            Strength::Balanced => KdfParams::DEFAULT,
            // Four times the memory: every password guess costs 4x as much.
            Strength::High => KdfParams {
                mem_kib: 256 * 1024,
                iterations: 3,
                parallelism: 1,
            },
            // The most any Pyxis version will accept (1 GiB). Unlocking needs
            // 1 GiB of free RAM on EVERY device that opens the vault.
            Strength::Paranoid => KdfParams {
                mem_kib: PARANOID_MEM_KIB,
                iterations: 4,
                parallelism: 1,
            },
        }
    }

    /// The stable name used by the CLI (`--strength high`) and the app.
    pub const fn id(self) -> &'static str {
        match self {
            Strength::Low => "low",
            Strength::Balanced => "balanced",
            Strength::High => "high",
            Strength::Paranoid => "paranoid",
        }
    }

    /// A short label for people ("High").
    pub const fn label(self) -> &'static str {
        match self {
            Strength::Low => "Low",
            Strength::Balanced => "Balanced",
            Strength::High => "High",
            Strength::Paranoid => "Paranoid",
        }
    }

    /// The reverse of `id`. Case-insensitive, so "High" works too.
    pub fn parse(text: &str) -> Option<Strength> {
        Strength::ALL
            .into_iter()
            .find(|s| s.id().eq_ignore_ascii_case(text.trim()))
    }

    /// Which preset (if any) a header's settings are. Vaults made by hand
    /// or by a future version may match none: then the numbers are shown.
    pub fn of(params: &KdfParams) -> Option<Strength> {
        Strength::ALL.into_iter().find(|s| s.params() == *params)
    }

    /// A warning to show next to the choice, or None. Plain language on
    /// purpose: this is what the user reads before deciding.
    pub fn warning(self) -> Option<&'static str> {
        match self {
            Strength::Low => Some(
                "Low makes each password guess cheap for an attacker. Only use it if \
                 this vault must open on a slow phone or an old computer, and then \
                 use a long passphrase.",
            ),
            Strength::Paranoid => Some(
                "Paranoid needs 1 GiB of free memory on every device that unlocks this \
                 vault (phones and small laptops may fail or freeze), and unlocking \
                 takes several seconds.",
            ),
            _ => None,
        }
    }
}

// ---- Floors for NEW settings -------------------------------------------------
//
// `KdfParams::is_acceptable` is the CEILING every reader enforces (so a
// hostile file can't ask for 4 TB of RAM). It deliberately has no real floor:
// old vaults and files made with cheap settings must still open.
//
// A NEW vault (or a new password) must not be weaker than `Low`, though. The
// app and the CLI only offer the presets, so these floors are a second line
// of defence in the core, where every front end goes through.

/// Memory of the "Paranoid" preset (1 GiB). Fixed, so a Paranoid vault is
/// the same everywhere; Android cannot open it (its read limit is lower).
pub const PARANOID_MEM_KIB: u32 = 1024 * 1024;

/// Smallest memory a new vault may use: OWASP's 19 MiB minimum.
pub const MIN_NEW_MEM_KIB: u32 = 19 * 1024;
/// Fewest passes a new vault may use.
pub const MIN_NEW_ITERATIONS: u32 = 2;

/// True if `params` may be used for a NEW vault or password: within the
/// reader limits AND at least as strong as the floors above.
pub fn acceptable_for_new(params: &KdfParams) -> bool {
    params.is_acceptable()
        && params.mem_kib >= MIN_NEW_MEM_KIB
        && params.iterations >= MIN_NEW_ITERATIONS
        // Argon2 itself requires at least 8 KiB per lane.
        && params.mem_kib >= 8 * params.parallelism
}

// ---- Benchmark ----------------------------------------------------------------

/// Runs ONE real Argon2id derivation with `params` (random salt, a dummy
/// password) and returns how long it took on this computer.
///
/// This is slow on purpose (that is the point of Argon2): call it on a
/// background thread, never on a UI thread. Callers cache the answer for the
/// session; the time hardly changes from one run to the next.
pub fn benchmark(params: &KdfParams) -> Result<Duration, argon2::Error> {
    let salt: [u8; SALT_LEN] = crate::generate_salt();
    let started = Instant::now();
    // The derived key is thrown away (and wiped: it's a `Zeroizing`).
    let _key = derive_key_with_params(b"pyxis benchmark", &salt, params)?;
    Ok(started.elapsed())
}

/// Estimates how long `target` takes from one measured run of `measured`.
///
/// Argon2's work is roughly memory x passes (it fills `mem_kib` KiB of
/// memory `iterations` times), so we scale by that ratio. It's an estimate:
/// memory bandwidth and caches make big settings a little slower than
/// linear. One measurement of `Balanced` is enough for all four presets,
/// which avoids running `Paranoid` (1 GiB) just to show a number.
pub fn estimate(measured: Duration, measured_params: &KdfParams, target: &KdfParams) -> Duration {
    let work = |p: &KdfParams| u128::from(p.mem_kib) * u128::from(p.iterations);
    let base = work(measured_params).max(1);
    let nanos = measured.as_nanos() * work(target) / base;
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

// ---- Memory check ---------------------------------------------------------------

/// How much memory this computer could give Argon2 right now, in KiB, if
/// we can tell (Linux: "MemAvailable" in /proc/meminfo). `None` elsewhere
/// or if the file can't be read; callers then just skip the warning.
pub fn available_memory_kib() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    parse_meminfo(&text)
}

/// The parsing half of `available_memory_kib`, separate so tests can feed it.
fn parse_meminfo(text: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let rest = line.strip_prefix("MemAvailable:")?;
        rest.trim().strip_suffix("kB")?.trim().parse().ok()
    })
}

/// A warning if `params` would use a large share of this computer's free
/// memory (more than half of it), else None. Other devices that open the
/// vault (a phone, an older laptop) may have even less: the text says so.
pub fn memory_warning(params: &KdfParams, available_kib: Option<u64>) -> Option<String> {
    let available = available_kib?;
    if u64::from(params.mem_kib) * 2 <= available {
        return None;
    }
    Some(format!(
        "This setting needs {} MiB of memory to unlock, and this computer has only about \
         {} MiB free right now. Unlocking may be very slow or fail here, and on phones or \
         smaller computers.",
        params.mem_kib / 1024,
        available / 1024
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_are_ordered_and_within_every_limit() {
        let mut last_work = 0u64;
        for s in Strength::ALL {
            let p = s.params();
            // Every preset must open in every Pyxis version (the reader
            // limits) and be allowed for new vaults (the floors).
            assert!(p.is_acceptable(), "{s:?}");
            assert!(acceptable_for_new(&p), "{s:?}");
            let work = u64::from(p.mem_kib) * u64::from(p.iterations);
            assert!(work > last_work, "{s:?} must cost more than the one before");
            last_work = work;
            assert_eq!(Strength::parse(s.id()), Some(s));
            assert_eq!(Strength::parse(&s.label().to_uppercase()), Some(s));
            assert_eq!(Strength::of(&p), Some(s));
        }
        // The default must stay "Balanced", so existing vaults keep their name.
        assert_eq!(Strength::of(&KdfParams::DEFAULT), Some(Strength::Balanced));
        assert_eq!(Strength::parse("extreme"), None);
    }

    #[test]
    fn floors_refuse_weak_and_oversized_settings() {
        let ok = Strength::Low.params();
        assert!(acceptable_for_new(&ok));
        for bad in [
            KdfParams {
                mem_kib: MIN_NEW_MEM_KIB - 1,
                ..ok
            },
            KdfParams {
                iterations: 1,
                ..ok
            },
            KdfParams {
                mem_kib: KdfParams::MAX_MEM_KIB + 1,
                ..ok
            },
            KdfParams {
                iterations: KdfParams::MAX_ITERATIONS + 1,
                ..ok
            },
            KdfParams {
                parallelism: 0,
                ..ok
            },
            // The test-only "cheap" settings must never pass for real vaults.
            KdfParams {
                mem_kib: 64,
                iterations: 1,
                parallelism: 1,
            },
        ] {
            assert!(!acceptable_for_new(&bad), "{bad:?}");
        }
    }

    #[test]
    fn estimate_scales_with_memory_times_passes() {
        let base = Strength::Balanced.params();
        let one = Duration::from_millis(400);
        assert_eq!(estimate(one, &base, &base), one);
        // High: 4x the memory, same passes.
        assert_eq!(estimate(one, &base, &Strength::High.params()), one * 4);
        // Paranoid: 16x memory, 4/3 passes.
        let p = estimate(one, &base, &Strength::Paranoid.params());
        assert_eq!(p.as_millis(), 400 * 16 * 4 / 3);
        // A zero measurement never divides by zero.
        let zero = KdfParams { mem_kib: 0, ..base };
        let _ = estimate(one, &zero, &base);
    }

    #[test]
    fn benchmark_runs_a_real_derivation() {
        // Cheap settings: we test the plumbing, not the speed.
        let cheap = KdfParams {
            mem_kib: 64,
            iterations: 1,
            parallelism: 1,
        };
        assert!(benchmark(&cheap).is_ok());
        let broken = KdfParams {
            mem_kib: 1,
            iterations: 1,
            parallelism: 1,
        };
        assert!(benchmark(&broken).is_err(), "Argon2 refuses < 8 KiB");
    }

    #[test]
    fn meminfo_parsing_and_memory_warning() {
        let text = "MemTotal:       16000000 kB\nMemFree:  100 kB\nMemAvailable:    800000 kB\n";
        assert_eq!(parse_meminfo(text), Some(800_000));
        assert_eq!(parse_meminfo("nothing here"), None);
        assert_eq!(parse_meminfo("MemAvailable: lots"), None);

        let paranoid = Strength::Paranoid.params();
        // 1 GiB needed, ~781 MiB free: warn, with both numbers.
        let w = memory_warning(&paranoid, Some(800_000)).unwrap();
        assert!(w.contains("1024 MiB") && w.contains("781 MiB"), "{w}");
        // Plenty free: no warning. Unknown: no warning.
        assert_eq!(memory_warning(&paranoid, Some(64 * 1024 * 1024)), None);
        assert_eq!(memory_warning(&paranoid, None), None);
        assert_eq!(
            memory_warning(&Strength::Balanced.params(), Some(800_000)),
            None
        );
    }
}
