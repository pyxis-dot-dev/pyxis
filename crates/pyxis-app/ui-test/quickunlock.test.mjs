import test from "node:test";
import assert from "node:assert/strict";
import { QUICK_CHOICES, QUICK_PRESETS, QUICK_TRADE_OFF, describeRules, durationLabel, loosens, presetOf } from "../ui/quickunlock.js";

test("presets match Rust's and only use offered choices", () => {
  assert.deepEqual(QUICK_PRESETS.strict, { passwordEveryMins: 60, idleMins: 15, maxFailures: 3, quickUnlocks: 5, passwordAfterAppRestart: true });
  assert.equal(QUICK_PRESETS.balanced.passwordEveryMins, 1440);
  assert.equal(QUICK_PRESETS.relaxed.passwordEveryMins, 7 * 24 * 60);
  for (const p of Object.values(QUICK_PRESETS)) {
    for (const [k, list] of Object.entries(QUICK_CHOICES)) assert.ok(list.includes(p[k]), k);
  }
  // No "never": the longest choice is 7 days.
  assert.equal(Math.max(...QUICK_CHOICES.passwordEveryMins), 10080);
});

test("presetOf recognises presets and custom", () => {
  assert.equal(presetOf(QUICK_PRESETS.strict), "strict");
  assert.equal(presetOf({ ...QUICK_PRESETS.balanced }), "balanced");
  assert.equal(presetOf({ ...QUICK_PRESETS.balanced, idleMins: 5 }), "custom");
  assert.equal(presetOf(null), "custom");
});

test("durations read like Rust's", () => {
  assert.equal(durationLabel(15), "15 minutes");
  assert.equal(durationLabel(60), "1 hour");
  assert.equal(durationLabel(1440), "24 hours");
  assert.equal(durationLabel(4320), "3 days");
  assert.equal(durationLabel(10080), "7 days");
});

test("loosening is detected per field", () => {
  const b = QUICK_PRESETS.balanced;
  assert.equal(loosens(b, b), false);
  assert.equal(loosens(QUICK_PRESETS.relaxed, b), true);
  assert.equal(loosens(QUICK_PRESETS.strict, b), false);
  assert.equal(loosens({ ...b, maxFailures: 5 }, b), true);
  assert.equal(loosens(b, QUICK_PRESETS.strict), true);
});

test("the rules and the trade-off are said plainly", () => {
  const text = describeRules(QUICK_PRESETS.strict);
  assert.match(text, /after 1 hour, after 15 minutes unused, after 5 quick unlocks, after 3 failed tries, after Pyxis was closed/);
  assert.match(text, /every restart of the phone/);
  assert.match(QUICK_TRADE_OFF, /skips the password/);
  assert.match(QUICK_TRADE_OFF, /rooted/);
});

test("the quick-unlock error codes are known to the page and match Rust", async () => {
  const { CODES, errorCode } = await import("../ui/errors.js");
  const { readFileSync } = await import("node:fs");
  const rust = readFileSync(new URL("../../pyxis-core/src/problem.rs", import.meta.url), "utf8");
  const quick = [...rust.matchAll(/=> "(quick-unlock-[a-z]+)"/g)].map((m) => m[1]);
  assert.deepEqual(quick, ["quick-unlock-unavailable", "quick-unlock-expired", "quick-unlock-invalidated", "quick-unlock-failed", "quick-unlock-lockout"]);
  for (const code of quick) {
    assert.ok(CODES.includes(code), code);
    assert.equal(errorCode({ code, message: "m" }), code);
  }
});
