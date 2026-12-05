// Tests for ui/scrollhint.js: when is there "more below" in a dialog?
// Run with: node --test crates/pyxis-app/ui-test/
import test from "node:test";
import assert from "node:assert/strict";
import { hasMoreBelow } from "../ui/scrollhint.js";

test("more below: only while the end isn't in view (2 px slack)", () => {
  assert.equal(hasMoreBelow({ scrollTop: 0, clientHeight: 500, scrollHeight: 900 }), true);
  assert.equal(hasMoreBelow({ scrollTop: 400, clientHeight: 500, scrollHeight: 900 }), false, "at the end");
  assert.equal(hasMoreBelow({ scrollTop: 399, clientHeight: 500, scrollHeight: 900 }), false, "rounding slack");
  assert.equal(hasMoreBelow({ scrollTop: 0, clientHeight: 500, scrollHeight: 500 }), false, "fits: no hint");
});
