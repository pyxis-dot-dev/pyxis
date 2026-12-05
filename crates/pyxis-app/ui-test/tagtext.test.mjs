// Tests for ui/tagtext.js (tag rules and sentences on the page side).
// The same rules are enforced (again) by Rust: pyxis-core tags.rs.
import test from "node:test";
import assert from "node:assert/strict";
import { describeTagChange, filterByTag, normalizeTag, selectionTags, tagKey, tagOptionLabel } from "../ui/tagtext.js";

test("normalizing: trim, squeeze spaces, NFC", () => {
  assert.deepEqual(normalizeTag("  Beach   Day "), { tag: "Beach Day", problem: "" });
  // "e" + combining acute becomes the single character é (NFC).
  assert.equal(normalizeTag("Cafe\u0301").tag, "Caf\u00e9");
});

test("rejected: empty, too long, control, bidi, invisible", () => {
  assert.match(normalizeTag("   ").problem, /empty/);
  assert.match(normalizeTag("x".repeat(49)).problem, /48/);
  assert.equal(normalizeTag("x".repeat(48)).problem, "");
  // 48 emoji are 48 characters (not 96 UTF-16 units).
  assert.equal(normalizeTag("😀".repeat(48)).problem, "");
  assert.match(normalizeTag("a\tb").problem, /control/);
  assert.match(normalizeTag("a\nb").problem, /control/);
  assert.match(normalizeTag("abc\u202Egpj").problem, /direction/);
  assert.match(normalizeTag("a\u200Bb").problem, /invisible/);
  assert.match(normalizeTag("a\uFEFF").problem, /invisible/);
});

test("case-insensitive matching and filtering", () => {
  assert.equal(tagKey("BEACH"), tagKey("beach"));
  const entries = [
    { id: "1", tags: ["Beach"] },
    { id: "2", tags: ["beach", "Kids"] },
    { id: "3", tags: [] },
    { id: "4" },
  ];
  assert.deepEqual(filterByTag(entries, "BEACH").map((e) => e.id), ["1", "2"]);
  assert.deepEqual(filterByTag(entries, "kids").map((e) => e.id), ["2"]);
});

test("selection tags: counts and 'on all'", () => {
  const got = selectionTags([{ tags: ["Beach", "Kids"] }, { tags: ["beach"] }]);
  assert.deepEqual(got, [
    { name: "Beach", count: 2, all: true },
    { name: "Kids", count: 1, all: false },
  ]);
  assert.deepEqual(selectionTags([]), []);
});

test("sentences", () => {
  assert.equal(describeTagChange({ changed: 2, files: 3, tag: "Beach" }, "add"), "Added “Beach” to 2 files (1 already had it).");
  assert.equal(describeTagChange({ changed: 0, files: 1, tag: "Beach" }, "add"), "All 1 file already had “Beach”.");
  assert.equal(describeTagChange({ changed: 1, files: 1, tag: "Beach" }, "remove"), "Removed “Beach” from 1 file.");
  assert.equal(describeTagChange({ changed: 0, files: 2, tag: "Beach" }, "remove"), "None of the selected files had “Beach”.");
  assert.match(describeTagChange({ changed: 4, files: 4, tag: "Sea" }, "rename"), /Renamed the tag to “Sea” on 4 files/);
  assert.match(describeTagChange({ changed: 4, files: 4, tag: "Sea" }, "delete"), /files themselves are unchanged/);
  assert.equal(tagOptionLabel({ name: "Beach", count: 3 }), "Beach (3)");
});
