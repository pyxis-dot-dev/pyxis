// Unit tests for the rubber-band selection maths (ui/marquee.js).
import test from "node:test";
import assert from "node:assert/strict";
import {
  autoScrollStep,
  bandMode,
  combineSelection,
  hitTest,
  intersects,
  movedEnough,
  prepareHits,
  rectFromPoints,
} from "../ui/marquee.js";

const rect = (left, top, w, h) => ({ left, top, right: left + w, bottom: top + h });

/** A grid of `rows` × `cols` cards, 100×80 with 10 px gaps, keys "r,c". */
function grid(rows, cols) {
  const items = [];
  for (let r = 0; r < rows; r++) {
    for (let c = 0; c < cols; c++) items.push({ key: `${r},${c}`, rect: rect(c * 110, r * 90, 100, 80) });
  }
  return items;
}

test("rectangles from two corners, either direction", () => {
  assert.deepEqual(rectFromPoints({ x: 50, y: 70 }, { x: 10, y: 20 }), { left: 10, top: 20, right: 50, bottom: 70 });
  assert.ok(intersects(rect(0, 0, 10, 10), rect(10, 10, 5, 5)), "touching corners count");
  assert.ok(!intersects(rect(0, 0, 10, 10), rect(11, 0, 5, 5)));
  assert.ok(intersects(rect(0, 0, 100, 100), rect(40, 40, 1, 1)), "inside counts");
});

test("hit-testing selects exactly what the band touches", () => {
  const prepared = prepareHits(grid(5, 4));
  // From the gap left of card 1,1 to the middle of card 2,2.
  const band = rectFromPoints({ x: 105, y: 95 }, { x: 260, y: 200 });
  assert.deepEqual(hitTest(prepared, band).sort(), ["1,1", "1,2", "2,1", "2,2"]);
  // A band entirely in a gap touches nothing.
  assert.deepEqual(hitTest(prepared, rectFromPoints({ x: 101, y: 0 }, { x: 109, y: 400 })), []);
  // Above and below everything.
  assert.deepEqual(hitTest(prepared, rect(0, -50, 500, 10)), []);
  assert.deepEqual(hitTest(prepared, rect(0, 2000, 500, 10)), []);
});

test("hit-testing agrees with checking every item, also for uneven rows", () => {
  // Items of different heights in random order (like a list with tall rows).
  let seed = 7;
  const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31);
  const items = Array.from({ length: 400 }, (_, i) => ({ key: String(i), rect: rect(rnd() * 800, rnd() * 4000, 20 + rnd() * 100, 5 + rnd() * 300) }));
  const prepared = prepareHits(items);
  for (let n = 0; n < 200; n++) {
    const band = rectFromPoints({ x: rnd() * 900, y: rnd() * 4200 }, { x: rnd() * 900, y: rnd() * 4200 });
    const fast = hitTest(prepared, band).sort();
    const slow = items.filter((i) => intersects(i.rect, band)).map((i) => i.key).sort();
    assert.deepEqual(fast, slow);
  }
});

test("hit-testing is fast for a big folder", () => {
  const prepared = prepareHits(grid(2500, 8)); // 20,000 cards
  const started = process.hrtime.bigint();
  let total = 0;
  for (let i = 0; i < 1000; i++) total += hitTest(prepared, rect(0, i * 50, 300, 200)).length;
  const ms = Number(process.hrtime.bigint() - started) / 1e6;
  assert.ok(total > 0);
  assert.ok(ms < 500, `1000 hit tests on 20,000 items took ${ms} ms`);
});

test("modifier keys: plain replaces, Ctrl adds, Shift flips", () => {
  const base = new Set(["a", "b"]);
  assert.deepEqual([...combineSelection(base, ["b", "c"], "replace")].sort(), ["b", "c"]);
  assert.deepEqual([...combineSelection(base, ["b", "c"], "add")].sort(), ["a", "b", "c"]);
  assert.deepEqual([...combineSelection(base, ["b", "c"], "toggle")].sort(), ["a", "c"]);
  assert.deepEqual([...combineSelection(base, [], "add")].sort(), ["a", "b"], "shrinking the band gives it back");
  assert.notEqual(combineSelection(base, [], "add"), base, "always a new Set");
  assert.equal(bandMode({}), "replace");
  assert.equal(bandMode({ ctrlKey: true }), "add");
  assert.equal(bandMode({ metaKey: true }), "add");
  assert.equal(bandMode({ shiftKey: true }), "toggle");
  assert.equal(bandMode({ shiftKey: true, ctrlKey: true }), "toggle");
});

test("auto-scroll near the edges, faster the closer you get", () => {
  assert.equal(autoScrollStep(400, 0, 800), 0, "middle: no scroll");
  assert.ok(autoScrollStep(790, 0, 800) > autoScrollStep(760, 0, 800), "faster nearer the bottom");
  assert.ok(autoScrollStep(760, 0, 800) > 0);
  assert.ok(autoScrollStep(5, 0, 800) < 0, "up near the top");
  assert.equal(autoScrollStep(2000, 0, 800), 28, "past the edge: full speed");
  assert.equal(autoScrollStep(-300, 0, 800), -28);
  assert.equal(autoScrollStep(50, 0, 60) > 0, true, "a tiny window still works");
});

test("a small wobble is still a click", () => {
  assert.ok(!movedEnough({ x: 10, y: 10 }, { x: 13, y: 14 }));
  assert.ok(movedEnough({ x: 10, y: 10 }, { x: 16, y: 10 }));
});
