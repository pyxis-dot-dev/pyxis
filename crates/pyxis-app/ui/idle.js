// Auto-lock timing, as pure functions (no DOM, no timers), so Node can test
// every case with made-up times (ui-test/idle.test.mjs). autolock.js wires
// it to the page: activity events, a 1-second tick, the warning toast.

/** Offered in Settings, in minutes (0 = off). Same list as Rust's config.rs. */
export const AUTO_LOCK_CHOICES = [0, 1, 5, 15, 30];

/** Show the "locking soon" warning this long before locking. */
export const WARN_MS = 30_000;

/**
 * Where are we in the idle countdown?
 *   now, lastActivity: milliseconds (Date.now() style)
 *   minutes: the setting (0 = auto-lock off)
 * Returns { phase, leftMs }:
 *   "off"  - auto-lock is off;
 *   "idle" - counting, nothing to show yet;
 *   "warn" - show "Locking in N s" (the last 30 s, or the last half for
 *            very short settings);
 *   "lock" - time's up: lock now.
 */
export function idlePhase(now, lastActivity, minutes) {
  if (!minutes || minutes <= 0) return { phase: "off", leftMs: Infinity };
  const limit = minutes * 60_000;
  // A clock that jumped backwards (system time changed) counts as activity:
  // never lock because of a negative idle time.
  const idle = Math.max(0, now - lastActivity);
  const leftMs = limit - idle;
  if (leftMs <= 0) return { phase: "lock", leftMs: 0 };
  if (leftMs <= Math.min(WARN_MS, limit / 2)) return { phase: "warn", leftMs };
  return { phase: "idle", leftMs };
}

/**
 * Should the clock be "kept awake" right now (= treat this moment as
 * activity)? Long operations always do: an import or a rekey shouldn't be
 * cut off by auto-lock (and Lock is disabled during a rekey). Playback
 * only does if the user chose so in Settings.
 */
export function keepsAwake({ busy, playing, playbackKeepsUnlocked }) {
  return Boolean(busy) || (Boolean(playing) && Boolean(playbackKeepsUnlocked));
}

/** "0:42" style countdown text. */
export function formatCountdown(ms) {
  const seconds = Math.max(0, Math.ceil(ms / 1000));
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
}
