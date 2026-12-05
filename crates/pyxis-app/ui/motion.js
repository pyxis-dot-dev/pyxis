// Motion helpers: "reduce motion" and the slideshow fade, in one small,
// testable place.
//
// Some people get dizzy or distracted by things that slide, fade or spin.
// Every desktop (GNOME, KDE, Windows, macOS) has a setting for that, and the
// web view reports it as the CSS media query `prefers-reduced-motion: reduce`.
// style.css turns off its own animations with that query; this file covers
// the motion that JavaScript starts (the slideshow crossfade).
//
// The pure functions below take plain values, so the Node tests in
// ui-test/motion.test.mjs can check them without a browser.

/** The longest crossfade we allow, in milliseconds (same as slideshow.js). */
export const MAX_FADE_MS = 3000;

/**
 * Does the system ask for less motion right now?
 * `win` is the window object (passed in so tests can fake it). Returns false
 * when the browser can't tell (no matchMedia), i.e. "normal motion".
 */
export function prefersReducedMotion(win = globalThis) {
  try {
    return Boolean(win?.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches);
  } catch {
    return false; // a very old web view: behave as before
  }
}

/**
 * How long the crossfade between two images should take, in ms.
 *   - Only a running slideshow fades; normal browsing is instant.
 *   - "None" as the transition means no fade.
 *   - Reduced motion always wins: no fade, whatever the setting says.
 * The saved setting is never changed, so turning the system option off
 * brings the fade back.
 */
export function effectiveFadeMs({ inSlideshow, transition, transitionMs, reduced }) {
  if (!inSlideshow || reduced || transition !== "crossfade") return 0;
  const ms = Number(transitionMs);
  if (!Number.isFinite(ms) || ms <= 0) return 0;
  return Math.min(Math.round(ms), MAX_FADE_MS);
}

/** 600 → 0.6 (for the "Fade length" slider, which works in seconds). */
export function msToSeconds(ms) {
  const n = Number(ms);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.round(Math.min(n, MAX_FADE_MS) / 100) / 10; // one decimal
}

/** 0.6 → 600 (the setting itself stays in milliseconds). */
export function secondsToMs(seconds) {
  const n = Number(seconds);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.min(Math.round(n * 1000), MAX_FADE_MS);
}

/** The slider's readout: 0 → "Off", 0.6 → "0.6 s", 2 → "2.0 s". */
export function formatFade(seconds) {
  const n = Number(seconds);
  if (!Number.isFinite(n) || n <= 0) return "Off";
  return `${n.toFixed(1)} s`;
}
