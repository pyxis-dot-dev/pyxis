// Node tests for ui/touch.js (the phone gestures). Run: node --test crates/pyxis-app/ui-test/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  LONG_PRESS_MS,
  MOVE_TOLERANCE_PX,
  SWIPE_MAX_MS,
  SWIPE_MIN_PX,
  distance,
  movedTooFar,
  pinchFactor,
  swipeStep,
  tapAction,
} from "../ui/touch.js";

test("a tap opens folders, images and videos, unless something is selected", () => {
  assert.equal(tapAction({ selecting: false, openable: true }), "open");
  assert.equal(tapAction({ selecting: true, openable: true }), "toggle");
  // A plain file (a PDF) has nothing to open: a tap selects it.
  assert.equal(tapAction({ selecting: false, openable: false }), "toggle");
  assert.equal(tapAction({ selecting: true, openable: false }), "toggle");
});

test("a finger that moves is scrolling, not pressing", () => {
  const start = { x: 100, y: 100 };
  assert.equal(movedTooFar(start, { x: 100 + MOVE_TOLERANCE_PX, y: 100 }), false);
  assert.equal(movedTooFar(start, { x: 108, y: 108 }), true); // 11.3px diagonally
  assert.equal(movedTooFar(start, start), false);
  assert.ok(LONG_PRESS_MS >= 400 && LONG_PRESS_MS <= 700, "a long press feels like Android's");
});

test("swipes: left = next, right = previous, otherwise nothing", () => {
  assert.equal(swipeStep(-120, 10, 200), 1);
  assert.equal(swipeStep(120, -10, 200), -1);
  assert.equal(swipeStep(-(SWIPE_MIN_PX - 1), 0, 200), 0, "too short");
  assert.equal(swipeStep(-SWIPE_MIN_PX, 0, 200), 1, "just long enough");
  assert.equal(swipeStep(-120, 100, 200), 0, "mostly up/down");
  assert.equal(swipeStep(-120, 0, SWIPE_MAX_MS + 1), 0, "too slow: a drag, not a swipe");
  assert.equal(swipeStep(-120, 0, NaN), 0);
  assert.equal(swipeStep(-120, 0, -5), 0);
});

test("pinch: the ratio of finger distances, limited per step", () => {
  assert.equal(distance({ x: 0, y: 0 }, { x: 3, y: 4 }), 5);
  assert.equal(pinchFactor(100, 150), 1.5);
  assert.equal(pinchFactor(100, 50), 0.5);
  assert.equal(pinchFactor(100, 400), 2, "capped");
  assert.equal(pinchFactor(100, 10), 1, "fingers too close to measure");
  assert.equal(pinchFactor(0, 100), 1);
  assert.equal(pinchFactor(NaN, 100), 1);
});
