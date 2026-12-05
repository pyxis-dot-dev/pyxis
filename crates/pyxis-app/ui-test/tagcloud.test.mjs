// Tests for ui/tagcloud.js (tag browser: sizes, search, AND/OR filtering).
import test from "node:test";
import assert from "node:assert/strict";
import {
  CLOUD_LEVELS,
  cloudItems,
  cloudLevel,
  describeTags,
  filterByTags,
  findTags,
  isSelected,
  matchesTags,
  pruneTags,
  toggleTag,
  validTab,
} from "../ui/tagcloud.js";

test("count -> size step: log scale, ends and middle", () => {
  assert.equal(cloudLevel(1, 1, 1000), 0);
  assert.equal(cloudLevel(1000, 1, 1000), CLOUD_LEVELS - 1);
  // Log scale: ~sqrt(1000) ≈ 32 is the middle, not 500.
  assert.equal(cloudLevel(32, 1, 1000), 3);
  assert.ok(cloudLevel(500, 1, 1000) >= 4);
  // All equal: the middle size.
  assert.equal(cloudLevel(7, 7, 7), 2);
  // Monotonic and inside the range.
  let last = -1;
  for (let c = 1; c <= 1000; c += 7) {
    const level = cloudLevel(c, 1, 1000);
    assert.ok(level >= last && level >= 0 && level < CLOUD_LEVELS);
    last = level;
  }
  // Out-of-range counts are clamped.
  assert.equal(cloudLevel(5000, 1, 1000), CLOUD_LEVELS - 1);
});

const tags = [
  { name: "Beach", count: 40 },
  { name: "Kids", count: 3 },
  { name: "beach-bar", count: 1 },
];

test("finding tags ignores case", () => {
  assert.deepEqual(findTags(tags, "BEA").map((t) => t.name), ["Beach", "beach-bar"]);
  assert.deepEqual(findTags(tags, "  "), tags);
  assert.deepEqual(findTags(tags, "zzz"), []);
});

test("cloud items: sizes from ALL tags, capped, with the rest counted", () => {
  const { items, more } = cloudItems(tags, findTags(tags, "beach"), 1);
  assert.equal(items.length, 1);
  assert.equal(more, 1);
  assert.equal(items[0].level, CLOUD_LEVELS - 1, "Beach keeps its big size while searching");
  const many = Array.from({ length: 5000 }, (_, i) => ({ name: `t${i}`, count: (i % 50) + 1 }));
  const big = cloudItems(many, many, 200);
  assert.equal(big.items.length, 200);
  assert.equal(big.more, 4800);
  assert.deepEqual(cloudItems([], [], 200), { items: [], more: 0 });
});

test("choosing tags: toggle ignoring case", () => {
  let sel = toggleTag([], "Beach");
  sel = toggleTag(sel, "Kids");
  assert.deepEqual(sel, ["Beach", "Kids"]);
  assert.ok(isSelected(sel, "beach"));
  assert.deepEqual(toggleTag(sel, "BEACH"), ["Kids"]);
});

const entries = [
  { id: "1", tags: ["Beach", "Kids"] },
  { id: "2", tags: ["beach"] },
  { id: "3", tags: ["Kids"] },
  { id: "4", tags: [] },
  { id: "5" },
];
const ids = (list) => list.map((e) => e.id);

test("AND / OR filtering", () => {
  assert.deepEqual(ids(filterByTags(entries, ["Beach"], "and")), ["1", "2"]);
  assert.deepEqual(ids(filterByTags(entries, ["Beach", "kids"], "and")), ["1"]);
  assert.deepEqual(ids(filterByTags(entries, ["Beach", "kids"], "or")), ["1", "2", "3"]);
  assert.deepEqual(ids(filterByTags(entries, [], "and")), ["1", "2", "3", "4", "5"]);
  assert.equal(matchesTags({ tags: ["X"] }, ["x", "y"], "and"), false);
  assert.equal(matchesTags({ tags: ["X"] }, ["x", "y"], "or"), true);
});

test("selection follows renames/deletes, and the indicator text", () => {
  assert.deepEqual(pruneTags(["beach", "Gone"], tags), ["beach"]);
  assert.equal(describeTags([], "and"), "");
  assert.equal(describeTags(["beach"], "and"), "Tag “beach”");
  assert.equal(describeTags(["a", "b"], "and"), "Tags “a” and “b”");
  assert.equal(describeTags(["a", "b", "c"], "or"), "Tags “a”, “b” or “c”");
});

test("only a valid tab name is ever stored", () => {
  assert.equal(validTab("tags"), "tags");
  assert.equal(validTab("Beach"), "folders");
  assert.equal(validTab(undefined), "folders");
});
