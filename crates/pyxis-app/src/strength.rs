//! Argon2 "strength" choice at vault creation (and at a password change).
//!
//! The page shows four presets (pyxis-core `kdf::Strength`): Low, Balanced,
//! High, Paranoid, each with its real numbers (memory, passes, lanes) and a
//! time estimate measured on THIS computer, plus warnings (Low is weak;
//! Paranoid needs 1 GiB on every device; little free memory here).
//!
//! The page only ever sends a preset NAME back ("high"), never raw numbers:
//! the floors and ceilings are enforced in pyxis-core either way
//! (`kdf::acceptable_for_new`), and a page bug can't invent settings.
//!
//! The benchmark runs ONE real Argon2 derivation with the Balanced settings
//! on a worker thread (never the UI thread), and the result is cached in
//! `AppState` for the rest of the app's run: it hardly changes, and running
//! Argon2 again every time the screen opens would waste a second each time.

use crate::{AppError, AppState, blocking, guard};
use pyxis_core::kdf::{self, Strength};
use serde::Serialize;
use std::time::Duration;
use tauri::{AppHandle, Manager};

/// One preset, as the strength picker shows it.
#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PresetView {
    /// "low", "balanced", "high", "paranoid": what the page sends back.
    id: &'static str,
    label: &'static str,
    memory_mib: u32,
    iterations: u32,
    parallelism: u32,
    /// The preset's own warning (Low, Paranoid), if any.
    warning: Option<&'static str>,
    /// "This computer has only N MiB free" if the preset needs more than
    /// half of the free memory right now (Linux only; None elsewhere).
    memory_warning: Option<String>,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StrengthChoices {
    presets: Vec<PresetView>,
    /// The preselected preset.
    default: &'static str,
}

/// Parses the page's preset name. `None` (an older page) = Balanced.
pub(crate) fn parse_strength(name: Option<&str>) -> Result<Strength, AppError> {
    match name {
        None => Ok(Strength::Balanced),
        Some(text) => Strength::parse(text).ok_or_else(|| {
            AppError::with(
                pyxis_core::problem::Problem::InvalidInput,
                format!("\"{text}\" isn't one of the strength choices."),
            )
        }),
    }
}

/// The presets with their numbers and warnings. Instant: no Argon2 here.
#[tauri::command]
pub(crate) fn kdf_presets() -> StrengthChoices {
    let free = kdf::available_memory_kib();
    StrengthChoices {
        presets: Strength::ALL
            .into_iter()
            // Android doesn't offer "Paranoid" (platform.rs); desktop: all.
            .filter(|s| crate::Platform::CURRENT.offers_strength(*s))
            .map(|s| {
                let p = s.params();
                PresetView {
                    id: s.id(),
                    label: s.label(),
                    memory_mib: p.mem_kib / 1024,
                    iterations: p.iterations,
                    parallelism: p.parallelism,
                    warning: s.warning(),
                    memory_warning: kdf::memory_warning(&p, free),
                }
            })
            .collect(),
        default: Strength::Balanced.id(),
    }
}

/// Estimated unlock time of one preset on this computer.
#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Estimate {
    id: &'static str,
    millis: u64,
}

/// Measures Balanced once (cached for this run) and estimates the others
/// from it (see `kdf::estimate`). Runs on a worker thread.
#[tauri::command]
pub(crate) async fn kdf_benchmark(app: AppHandle) -> Result<Vec<Estimate>, AppError> {
    let cached = *guard(&app.state::<AppState>().benchmark);
    let measured = match cached {
        Some(d) => d,
        None => {
            let d = blocking(|| {
                kdf::benchmark(&Strength::Balanced.params()).map_err(|e| {
                    AppError::from(format!("Couldn't measure this computer's speed ({e})."))
                })
            })
            .await?;
            *guard(&app.state::<AppState>().benchmark) = Some(d);
            d
        }
    };
    Ok(estimates(measured))
}

fn estimates(measured: Duration) -> Vec<Estimate> {
    let base = Strength::Balanced.params();
    Strength::ALL
        .into_iter()
        .map(|s| Estimate {
            id: s.id(),
            millis: u64::try_from(kdf::estimate(measured, &base, &s.params()).as_millis())
                .unwrap_or(u64::MAX),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_show_real_numbers_and_warnings() {
        let choices = kdf_presets();
        assert_eq!(choices.default, "balanced");
        let ids: Vec<_> = choices.presets.iter().map(|p| p.id).collect();
        assert_eq!(ids, ["low", "balanced", "high", "paranoid"]);
        let low = &choices.presets[0];
        assert_eq!(
            (low.memory_mib, low.iterations, low.parallelism),
            (19, 2, 1)
        );
        assert!(low.warning.is_some());
        assert!(choices.presets[1].warning.is_none());
        assert_eq!(choices.presets[3].memory_mib, 1024);
        assert!(choices.presets[3].warning.unwrap().contains("1 GiB"));
    }

    #[test]
    fn estimates_scale_from_one_measurement() {
        let e = estimates(Duration::from_millis(300));
        assert_eq!(e[1].millis, 300);
        assert_eq!(e[2].millis, 1200);
        assert!(e[0].millis < 300 && e[3].millis > 1200);
    }

    #[test]
    fn only_known_preset_names_are_accepted() {
        assert_eq!(parse_strength(None).unwrap(), Strength::Balanced);
        assert_eq!(parse_strength(Some("HIGH")).unwrap(), Strength::High);
        let e = parse_strength(Some("65536")).unwrap_err();
        assert_eq!(e.code, "invalid-input");
    }
}
