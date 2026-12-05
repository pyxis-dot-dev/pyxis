// Node tests for ui/gallery.js (the viewer's phone gallery rules).
// Run: node --test crates/pyxis-app/ui-test/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  AXIS_SLOP_PX,
  EDGE_RESISTANCE,
  SETTLE_SHARE,
  backdropFor,
  dragAxis,
  dragClosed,
  dragOffset,
  settleStep,
  wantedIndexes,
} from "../ui/gallery.js";

const images = (n) => Array(n).fill("image");
const wanted = (kinds, index, dir) => wantedIndexes(kinds.length, (i) => kinds[i], index, dir);

test("keeps the current picture first, then ahead, then behind", () => {
  assert.deepEqual(wanted(images(10), 5, 1), [5, 6, 4, 7]);
  assert.deepEqual(wanted(images(10), 5, -1), [5, 4, 6, 3]);
  assert.deepEqual(wanted(images(10), 0, 1), [0, 1, 2]);
  assert.deepEqual(wanted(images(10), 9, 1), [9, 8]);
  assert.deepEqual(wanted(images(1), 0, 1), [0]);
});

test("never more than four pictures, and never videos", () => {
  for (let i = 0; i < 20; i++) assert.ok(wanted(images(20), i, 1).length <= 4);
  const kinds = ["image", "video", "image", "image", "video"];
  assert.deepEqual(wanted(kinds, 0, 1), [0, 2]);
  assert.deepEqual(wanted(kinds, 1, 1), [2, 0, 3], "a video itself is not preloaded");
  assert.deepEqual(wanted(kinds, 3, 1), [3, 2]);
});

test("bad input keeps nothing", () => {
  assert.deepEqual(wanted(images(3), -1, 1), []);
  assert.deepEqual(wanted(images(3), 3, 1), []);
  assert.deepEqual(wanted(images(3), NaN, 1), []);
  assert.deepEqual(wanted([], 0, 1), []);
});

test("the picture follows the finger, with resistance at the ends", () => {
  assert.equal(dragOffset(-80, true, true), -80);
  assert.equal(dragOffset(80, false, true), 80 * EDGE_RESISTANCE, "first picture: no previous");
  assert.equal(dragOffset(-80, true, false), -80 * EDGE_RESISTANCE, "last picture: no next");
  assert.equal(dragOffset(NaN, true, true), 0);
});

test("a drag picks its direction once it has moved a little", () => {
  assert.equal(dragAxis(3, 2), null);
  assert.equal(dragAxis(AXIS_SLOP_PX, 0), "x");
  assert.equal(dragAxis(-20, 5), "x");
  assert.equal(dragAxis(4, 30), "y");
  assert.equal(dragAxis(NaN, 30), null);
});

test("a flick or a long drag moves on; a short slow one snaps back", () => {
  const w = 400;
  assert.equal(settleStep(-120, 5, 150, w), 1, "flick left = next");
  assert.equal(settleStep(120, 5, 150, w), -1, "flick right = previous");
  assert.equal(settleStep(-(w * SETTLE_SHARE), 0, 2000, w), 1, "slow but far");
  assert.equal(settleStep(-(w * SETTLE_SHARE) + 1, 0, 2000, w), 0, "slow and short: back");
  assert.equal(settleStep(-30, 0, 100, w), 0, "too short for a flick");
  assert.equal(settleStep(-200, 300, 2000, w), 0, "mostly down: not sideways");
  assert.equal(settleStep(-200, 0, 2000, 0), 0);
});

test("dragging down far enough closes, and the backdrop fades on the way", () => {
  assert.equal(dragClosed(250, 800), true);
  assert.equal(dragClosed(150, 800), false);
  assert.equal(dragClosed(NaN, 800), false);
  assert.equal(backdropFor(0, 800), 1);
  assert.equal(backdropFor(-50, 800), 1);
  assert.ok(backdropFor(400, 800) < 1 && backdropFor(400, 800) >= 0.35);
  assert.equal(backdropFor(5000, 800), 0.35);
});

test("a broken measurement never moves", () => {
  assert.equal(settleStep(NaN, 0, 100, 400), 0);
  assert.equal(settleStep(-120, NaN, 100, 400), 0);
});
