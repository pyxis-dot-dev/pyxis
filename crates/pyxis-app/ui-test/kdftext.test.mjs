// Tests for ui/kdftext.js (the Argon2 strength picker's words).
import test from "node:test";
import assert from "node:assert/strict";
import { estimateText, presetLabel, presetNumbers, presetWarnings, PRESET_HELP } from "../ui/kdftext.js";

const balanced = { id: "balanced", label: "Balanced", memoryMib: 64, iterations: 3, parallelism: 1, warning: null, memoryWarning: null };
const paranoid = { id: "paranoid", label: "Paranoid", memoryMib: 1024, iterations: 4, parallelism: 1, warning: "w1", memoryWarning: "w2" };

test("the real numbers are shown", () => {
  assert.equal(presetNumbers(balanced), "64 MiB memory · 3 passes · 1 lane");
  assert.equal(presetNumbers(paranoid), "1 GiB memory · 4 passes · 1 lane");
  assert.equal(presetNumbers({ ...balanced, iterations: 1, parallelism: 4 }), "64 MiB memory · 1 pass · 4 lanes");
});

test("the default is marked recommended", () => {
  assert.equal(presetLabel(balanced, "balanced"), "Balanced (recommended)");
  assert.equal(presetLabel(paranoid, "balanced"), "Paranoid");
});

test("time estimates", () => {
  assert.match(estimateText(null), /Measuring/);
  assert.match(estimateText(40), /well under a second/);
  assert.match(estimateText(420), /about 0\.4 s/);
  assert.match(estimateText(12_600), /about 13 s/);
});

test("warnings and help", () => {
  assert.deepEqual(presetWarnings(paranoid), ["w1", "w2"]);
  assert.deepEqual(presetWarnings(balanced), []);
  for (const id of ["low", "balanced", "high", "paranoid"]) assert.ok(PRESET_HELP[id], id);
});
