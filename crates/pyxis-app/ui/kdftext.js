// Words for the Argon2 strength picker (create vault, change password).
// Pure functions, tested with Node (ui-test/kdftext.test.mjs). The numbers
// come from Rust (`kdf_presets`, `kdf_benchmark`, see src/strength.rs).

/** "64 MiB memory · 3 passes · 1 lane": the real Argon2id settings. */
export function presetNumbers(p) {
  const passes = `${p.iterations} pass${p.iterations === 1 ? "" : "es"}`;
  const lanes = `${p.parallelism} lane${p.parallelism === 1 ? "" : "s"}`;
  const memory = p.memoryMib >= 1024 ? `${p.memoryMib / 1024} GiB` : `${p.memoryMib} MiB`;
  return `${memory} memory · ${passes} · ${lanes}`;
}

/** The dropdown label: "Balanced (recommended)". */
export const presetLabel = (p, defaultId) => (p.id === defaultId ? `${p.label} (recommended)` : p.label);

/** One plain line per preset: what it is for. */
export const PRESET_HELP = {
  low: "For slow phones or old computers. Each password guess is cheap for an attacker: use a long passphrase.",
  balanced: "Recommended for most devices. A good balance between unlock time and resistance to guessing.",
  high: "Four times the work per guess. Unlocking takes noticeably longer.",
  paranoid: "The maximum. Every device that opens this vault needs 1 GiB of free memory.",
};

/**
 * "Unlocking takes about 0.4 s on this computer." from a measured estimate
 * in milliseconds; null while it's still being measured.
 */
export function estimateText(ms) {
  if (ms === null || ms === undefined) return "Measuring how long unlocking takes on this computer…";
  if (ms < 100) return "Unlocking takes well under a second on this computer.";
  const seconds = ms / 1000;
  const shown = seconds < 10 ? seconds.toFixed(1) : String(Math.round(seconds));
  return `Unlocking takes about ${shown} s on this computer (other devices may be slower).`;
}

/** The warnings to show for a preset (its own one and the memory one). */
export const presetWarnings = (p) => [p.warning, p.memoryWarning].filter(Boolean);
