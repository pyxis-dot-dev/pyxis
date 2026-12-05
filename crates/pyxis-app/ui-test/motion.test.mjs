// Tests for ui/motion.js (reduced motion and the slideshow fade).
// Run: node --test crates/pyxis-app/ui-test/*.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import {
  prefersReducedMotion, effectiveFadeMs, msToSeconds, secondsToMs, formatFade, MAX_FADE_MS,
} from "../ui/motion.js";

// A fake window whose matchMedia answers `matches` for the reduce query.
const fakeWin = (matches) => ({ matchMedia: (q) => ({ matches: matches && q.includes("reduce") }) });

test("reduced motion is read from matchMedia, and missing support means no", () => {
  assert.equal(prefersReducedMotion(fakeWin(true)), true);
  assert.equal(prefersReducedMotion(fakeWin(false)), false);
  assert.equal(prefersReducedMotion({}), false);
  assert.equal(prefersReducedMotion(null), false);
  assert.equal(prefersReducedMotion({ matchMedia: () => { throw new Error("old"); } }), false);
});

test("the crossfade only runs in a slideshow, with crossfade on, without reduced motion", () => {
  const base = { inSlideshow: true, transition: "crossfade", transitionMs: 600, reduced: false };
  assert.equal(effectiveFadeMs(base), 600);
  assert.equal(effectiveFadeMs({ ...base, reduced: true }), 0, "reduced motion wins");
  assert.equal(effectiveFadeMs({ ...base, inSlideshow: false }), 0, "browsing is instant");
  assert.equal(effectiveFadeMs({ ...base, transition: "none" }), 0);
  assert.equal(effectiveFadeMs({ ...base, transitionMs: "abc" }), 0);
  assert.equal(effectiveFadeMs({ ...base, transitionMs: -5 }), 0);
  assert.equal(effectiveFadeMs({ ...base, transitionMs: 99999 }), MAX_FADE_MS, "capped");
});

test("the fade slider converts between seconds and milliseconds", () => {
  assert.equal(msToSeconds(600), 0.6);
  assert.equal(msToSeconds(0), 0);
  assert.equal(msToSeconds(3000), 3);
  assert.equal(msToSeconds(5000), 3, "capped");
  assert.equal(msToSeconds("x"), 0);
  assert.equal(secondsToMs("0.6"), 600);
  assert.equal(secondsToMs(2.5), 2500);
  assert.equal(secondsToMs(9), MAX_FADE_MS);
  assert.equal(secondsToMs(-1), 0);
  // A round trip keeps the old 100 ms steps.
  for (let ms = 0; ms <= 3000; ms += 100) assert.equal(secondsToMs(msToSeconds(ms)), ms);
});

test("the fade readout says Off for zero", () => {
  assert.equal(formatFade(0), "Off");
  assert.equal(formatFade(0.6), "0.6 s");
  assert.equal(formatFade(2), "2.0 s");
  assert.equal(formatFade("nope"), "Off");
});
