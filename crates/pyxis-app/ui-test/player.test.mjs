// Tests for ui/player.js (pure video-player helpers). Run:
//   node --test crates/pyxis-app/ui-test/*.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_PLAYER,
  SPEEDS,
  bufferedEnd,
  formatTime,
  fraction,
  problemMessage,
  seekTarget,
  validatePlayer,
} from "../ui/player.js";

test("formatTime: minutes, hours, and unknown durations", () => {
  assert.equal(formatTime(0), "0:00");
  assert.equal(formatTime(5.9), "0:05");
  assert.equal(formatTime(65), "1:05");
  assert.equal(formatTime(600), "10:00");
  assert.equal(formatTime(3600), "1:00:00");
  assert.equal(formatTime(3725), "1:02:05");
  assert.equal(formatTime(NaN), "0:00");
  assert.equal(formatTime(Infinity), "0:00");
  assert.equal(formatTime(-3), "0:00");
});

test("seekTarget stays inside the video", () => {
  assert.equal(seekTarget(10, 5, 100), 15);
  assert.equal(seekTarget(3, -5, 100), 0);
  assert.equal(seekTarget(98, 10, 100), 100);
  assert.equal(seekTarget(10, 10, NaN), 20); // duration not known yet
});

test("bufferedEnd uses the range we are in", () => {
  const ranges = [[0, 12], [300, 320]];
  assert.equal(bufferedEnd(ranges, 5), 12);
  assert.equal(bufferedEnd(ranges, 305), 320);
  assert.equal(bufferedEnd(ranges, 100), 100); // nothing buffered here
  assert.equal(bufferedEnd([], 7), 7);
});

test("fraction handles unknown durations", () => {
  assert.equal(fraction(50, 100), 0.5);
  assert.equal(fraction(150, 100), 1);
  assert.equal(fraction(5, NaN), 0);
  assert.equal(fraction(5, 0), 0);
});

test("validatePlayer cleans stored settings", () => {
  assert.deepEqual(validatePlayer(null), DEFAULT_PLAYER);
  assert.deepEqual(validatePlayer("junk"), DEFAULT_PLAYER);
  assert.deepEqual(validatePlayer({ volume: 0.3, muted: true, speed: 1.5, loop: true }), {
    volume: 0.3, muted: true, speed: 1.5, loop: true,
  });
  const odd = validatePlayer({ volume: 7, muted: "yes", speed: 3, loop: 1 });
  assert.deepEqual(odd, { volume: 1, muted: false, speed: 1, loop: false });
  assert.equal(validatePlayer({ volume: -1 }).volume, 0);
  assert.ok(SPEEDS.includes(1));
});

test("problemMessage tells the cases apart", () => {
  assert.match(problemMessage("damaged", true).title, /integrity/);
  assert.match(problemMessage("unsupported", true).title, /file type/);
  assert.match(problemMessage("locked", false).title, /locked/);
  const codec = problemMessage(null, true);
  assert.match(codec.title, /this system/);
  assert.match(codec.detail, /pacman -S gst-libav gst-plugins-bad gst-plugins-good/);
  assert.doesNotMatch(problemMessage(null, false).detail, /pacman/);
});
