// Node tests for ui/gestures.js (viewer gestures on a phone). Run: node --test crates/pyxis-app/ui-test/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  DOUBLE_TAP_MS,
  DOUBLE_TAP_PX,
  DOUBLE_TAP_ZOOM,
  SWIPE_DOWN_MAX_MS,
  SWIPE_DOWN_MIN_PX,
  TAP_MAX_MS,
  TAP_SLOP_PX,
  doubleTapScale,
  isDoubleTap,
  isSwipeDown,
  isTap,
} from "../ui/gestures.js";

const at = (x, y, t) => ({ x, y, t });

test("a tap is short and hardly moves", () => {
  assert.equal(isTap(at(100, 100, 0), at(103, 104, 120)), true);
  assert.equal(isTap(at(100, 100, 0), at(100, 100, TAP_MAX_MS)), true);
  assert.equal(isTap(at(100, 100, 0), at(100, 100, TAP_MAX_MS + 1)), false, "a long press is not a tap");
  assert.equal(isTap(at(100, 100, 0), at(100 + TAP_SLOP_PX + 1, 100, 50)), false, "a drag is not a tap");
  assert.equal(isTap(at(100, 100, 50), at(100, 100, 10)), false, "time going backwards");
  assert.equal(isTap(null, at(0, 0, 0)), false);
  assert.equal(isTap(at(NaN, 0, 0), at(0, 0, 0)), false);
});

test("two taps close in time and space make a double tap", () => {
  const first = at(200, 300, 1000);
  assert.equal(isDoubleTap(first, at(205, 310, 1000 + 200)), true);
  assert.equal(isDoubleTap(first, at(200, 300, 1000 + DOUBLE_TAP_MS)), true);
  assert.equal(isDoubleTap(first, at(200, 300, 1000 + DOUBLE_TAP_MS + 1)), false, "too slow");
  assert.equal(isDoubleTap(first, at(200 + DOUBLE_TAP_PX + 1, 300, 1100)), false, "too far apart");
  assert.equal(isDoubleTap(null, first), false, "no earlier tap");
  assert.equal(isDoubleTap(first, at(200, 300, 900)), false, "earlier, not later");
});

test("a swipe down is far, quick and mostly downwards", () => {
  assert.equal(isSwipeDown(0, SWIPE_DOWN_MIN_PX, 200), true);
  assert.equal(isSwipeDown(20, 150, 300), true);
  assert.equal(isSwipeDown(0, SWIPE_DOWN_MIN_PX - 1, 200), false, "too short");
  assert.equal(isSwipeDown(0, -200, 200), false, "upwards");
  assert.equal(isSwipeDown(120, 150, 200), false, "diagonal: more like a sideways swipe");
  assert.equal(isSwipeDown(0, 300, SWIPE_DOWN_MAX_MS + 1), false, "a slow drag");
  assert.equal(isSwipeDown(0, 300, -1), false);
  assert.equal(isSwipeDown(NaN, 300, 10), false);
});

test("double tap zooms in from fit and back out when zoomed", () => {
  // A big photo shown at 20%: 2.5 × fit = 50%; 1:1 is more than 4 × fit, so 4 × fit (80%).
  assert.equal(doubleTapScale(0.2, 0.2), 0.8);
  // A photo at 50%: 2.5 × fit (125%) is already more than 1:1.
  assert.equal(doubleTapScale(0.5, 0.5), 0.5 * DOUBLE_TAP_ZOOM);
  // A tiny photo already at 300%: 2.5 × more.
  assert.equal(doubleTapScale(3, 3), 3 * DOUBLE_TAP_ZOOM);
  // Zoomed in (pinch or a double tap before): back to fit.
  assert.equal(doubleTapScale(1.25, 0.5), 0.5);
  // A hair over fit (rounding) still counts as "at fit".
  assert.equal(doubleTapScale(0.505, 0.5), 1.25);
  // Zoomed OUT below fit: zoom in.
  assert.equal(doubleTapScale(0.3, 0.5), 1.25);
  assert.equal(doubleTapScale(NaN, 0.5), 1);
  assert.equal(doubleTapScale(1, 0), 1);
});
