// Node tests for ui/toast.js (how long messages stay, swipe to dismiss).
// Run: node --test crates/pyxis-app/ui-test/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  MESSAGE_MAX_MS,
  MESSAGE_MIN_MS,
  UNDO_DESKTOP_MS,
  UNDO_PHONE_MS,
  messageMs,
  swipeDismisses,
  undoMs,
} from "../ui/toast.js";

test("Undo stays shorter on a phone", () => {
  assert.equal(undoMs(false), UNDO_DESKTOP_MS);
  assert.equal(undoMs(true), UNDO_PHONE_MS);
  assert.ok(UNDO_PHONE_MS >= 4000 && UNDO_PHONE_MS < UNDO_DESKTOP_MS);
});

test("result messages go away on their own, longer text stays longer", () => {
  assert.equal(messageMs("Deleted 10 files."), MESSAGE_MIN_MS);
  const long = "Moved 3 files. 2 were skipped because a file with the same name is already in the folder you picked.";
  assert.ok(messageMs(long) > MESSAGE_MIN_MS);
  assert.ok(messageMs("word ".repeat(200)) === MESSAGE_MAX_MS);
});

test("empty text and notes still in progress stay", () => {
  assert.equal(messageMs(""), 0);
  assert.equal(messageMs("   "), 0);
  assert.equal(messageMs(null), 0);
  assert.equal(messageMs("Reading the vault…"), 0);
});

test("a flick or a long drag sideways dismisses a card", () => {
  assert.equal(swipeDismisses(-120, 5, 150, 360), true, "flick");
  assert.equal(swipeDismisses(150, 0, 2000, 360), true, "slow but far");
  assert.equal(swipeDismisses(60, 0, 2000, 360), false, "short and slow");
  assert.equal(swipeDismisses(10, 200, 150, 360), false, "up/down is a scroll");
  assert.equal(swipeDismisses(NaN, 0, 100, 360), false);
});
