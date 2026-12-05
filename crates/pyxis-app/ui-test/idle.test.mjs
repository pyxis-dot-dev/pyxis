// Tests for ui/idle.js, the auto-lock timing (run with: node --test).
import test from "node:test";
import assert from "node:assert/strict";
import { idlePhase, keepsAwake, formatCountdown, WARN_MS } from "../ui/idle.js";

const MIN = 60_000;

test("off means never", () => {
  assert.equal(idlePhase(10 * 60 * MIN, 0, 0).phase, "off");
});

test("counts down, warns 30 s before, then locks", () => {
  assert.equal(idlePhase(0, 0, 15).phase, "idle");
  assert.equal(idlePhase(15 * MIN - WARN_MS - 1, 0, 15).phase, "idle");
  const warn = idlePhase(15 * MIN - WARN_MS, 0, 15);
  assert.equal(warn.phase, "warn");
  assert.equal(warn.leftMs, WARN_MS);
  assert.equal(idlePhase(15 * MIN, 0, 15).phase, "lock");
  assert.equal(idlePhase(99 * MIN, 0, 15).phase, "lock", "a throttled/sleeping tab locks on the next tick");
});

test("one minute warns for the last half", () => {
  assert.equal(idlePhase(29_000, 0, 1).phase, "idle");
  assert.equal(idlePhase(31_000, 0, 1).phase, "warn");
});

test("a clock jumping backwards never locks", () => {
  assert.equal(idlePhase(1000, 50 * MIN, 1).phase, "idle");
});

test("what keeps the vault unlocked", () => {
  assert.equal(keepsAwake({ busy: true }), true, "imports and rekeys");
  assert.equal(keepsAwake({ playing: true, playbackKeepsUnlocked: false }), false, "default");
  assert.equal(keepsAwake({ playing: true, playbackKeepsUnlocked: true }), true);
  assert.equal(keepsAwake({ playing: false, playbackKeepsUnlocked: true }), false);
});

test("countdown text", () => {
  assert.equal(formatCountdown(30_000), "0:30");
  assert.equal(formatCountdown(1), "0:01");
  assert.equal(formatCountdown(61_000), "1:01");
});
