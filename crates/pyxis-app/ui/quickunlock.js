// Quick unlock with biometrics (Android): words and the rule presets for
// the page. Pure functions, tested in ui-test/quickunlock.test.mjs.
//
// Rust decides everything (src/quick/policy.rs): whether the fingerprint
// button may show, whether rules are looser (then it asks for the
// password), what the reason is. The page only offers the same choices
// Rust accepts, and shows what Rust says.

/** The presets, exactly as Rust's Policy::STRICT / BALANCED / RELAXED. */
export const QUICK_PRESETS = Object.freeze({
  strict: Object.freeze({ passwordEveryMins: 60, idleMins: 15, maxFailures: 3, quickUnlocks: 5, passwordAfterAppRestart: true }),
  balanced: Object.freeze({ passwordEveryMins: 1440, idleMins: 60, maxFailures: 3, quickUnlocks: 10, passwordAfterAppRestart: false }),
  relaxed: Object.freeze({ passwordEveryMins: 10080, idleMins: 240, maxFailures: 3, quickUnlocks: 25, passwordAfterAppRestart: false }),
});

/** The choices Rust accepts (policy.rs). No "never". */
export const QUICK_CHOICES = Object.freeze({
  passwordEveryMins: [60, 720, 1440, 4320, 10080],
  idleMins: [5, 15, 60, 240],
  maxFailures: [1, 2, 3, 5],
  quickUnlocks: [5, 10, 25],
});

/** "15 minutes", "1 hour", "24 hours", "3 days" (like policy.rs). */
export function durationLabel(mins) {
  const plural = (n, unit) => (n === 1 ? `1 ${unit}` : `${n} ${unit}s`);
  if (mins > 1440 && mins % 1440 === 0) return plural(mins / 1440, "day");
  if (mins >= 60 && mins % 60 === 0) return plural(mins / 60, "hour");
  return plural(mins, "minute");
}

/** "strict" / "balanced" / "relaxed" / "custom". */
export function presetOf(policy) {
  for (const [name, p] of Object.entries(QUICK_PRESETS)) {
    if (Object.keys(p).every((k) => p[k] === policy?.[k])) return name;
  }
  return "custom";
}

/** One line describing a set of rules. */
export function describeRules(p) {
  const restart = p.passwordAfterAppRestart ? ", after Pyxis was closed" : "";
  return (
    `Password again after ${durationLabel(p.passwordEveryMins)}, after ${durationLabel(p.idleMins)} unused, ` +
    `after ${p.quickUnlocks} quick unlocks, after ${p.maxFailures} failed ${p.maxFailures === 1 ? "try" : "tries"}${restart}, ` +
    "and after every restart of the phone."
  );
}

/** True if `next` allows anything `old` didn't (Rust checks this too). */
export function loosens(next, old) {
  return (
    next.passwordEveryMins > old.passwordEveryMins ||
    next.idleMins > old.idleMins ||
    next.maxFailures > old.maxFailures ||
    next.quickUnlocks > old.quickUnlocks ||
    (old.passwordAfterAppRestart && !next.passwordAfterAppRestart)
  );
}

/** The trade-off, said plainly before quick unlock is switched on. */
export const QUICK_TRADE_OFF =
  "Quick unlock stores the vault's key a second time on this phone, locked by the phone's secure " +
  "hardware and your fingerprint. Opening it that way skips the password and its slow key " +
  "derivation, so the protection becomes \"this phone's fingerprint sensor and key store\" " +
  "instead of \"your password\". Someone who can make you touch the sensor, or who controls a " +
  "rooted or compromised phone, gets in without the password. Your password still protects " +
  "every other copy of the vault, and is still needed regularly by the rules below.";

/** The label on the unlock screen's button. */
export const QUICK_BUTTON = "Unlock with fingerprint";
