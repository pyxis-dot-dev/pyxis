// Tests for ui/layouttext.js: the sort-direction label, the toolbar's vault
// folder name, and keyboard movement in the "⋯ More" menu.
// Run: node --test crates/pyxis-app/ui-test/

import { test } from "node:test";
import assert from "node:assert/strict";
import { folderName, menuMove, sortDirLabel } from "../ui/layouttext.js";

test("sortDirLabel says what the order is, never a bare arrow", () => {
  assert.equal(sortDirLabel("name", true).text, "A→Z");
  assert.equal(sortDirLabel("name", false).text, "Z→A");
  assert.equal(sortDirLabel("type", true).text, "A→Z");
  assert.equal(sortDirLabel("size", true).text, "0→9");
  assert.equal(sortDirLabel("size", false).text, "9→0");
  // The spoken label tells the current order AND what a click does.
  assert.match(sortDirLabel("size", true).label, /smallest first.*largest first/i);
  assert.match(sortDirLabel("name", false).label, /Z to A.*A to Z/);
  // Not the "Up one folder" arrow.
  for (const key of ["name", "size", "type"]) {
    for (const asc of [true, false]) assert.doesNotMatch(sortDirLabel(key, asc).text, /^[↑↓↰]$/);
  }
});

test("folderName keeps only the last part of a path", () => {
  assert.equal(folderName("/home/user/test-vault"), "test-vault");
  assert.equal(folderName("/home/user/test-vault/"), "test-vault");
  assert.equal(folderName("C:\\Users\\me\\Vault"), "Vault");
  assert.equal(folderName("D:\\"), "D:");
  assert.equal(folderName("relative"), "relative");
  assert.equal(folderName("/"), "/");
  assert.equal(folderName(""), "");
  assert.equal(folderName(undefined), "");
});

test("menuMove: arrows wrap, Home/End jump, disabled items are skipped", () => {
  const all = [true, true, true];
  assert.equal(menuMove(-1, "ArrowDown", all), 0);
  assert.equal(menuMove(0, "ArrowDown", all), 1);
  assert.equal(menuMove(2, "ArrowDown", all), 0); // wraps
  assert.equal(menuMove(0, "ArrowUp", all), 2); // wraps
  assert.equal(menuMove(-1, "ArrowUp", all), 2);
  assert.equal(menuMove(1, "Home", all), 0);
  assert.equal(menuMove(0, "End", all), 2);
  const middleOff = [true, false, true];
  assert.equal(menuMove(0, "ArrowDown", middleOff), 2);
  assert.equal(menuMove(2, "ArrowUp", middleOff), 0);
  assert.equal(menuMove(-1, "Home", [false, true, true]), 1);
  assert.equal(menuMove(-1, "End", [true, true, false]), 1);
  // Other keys, empty or all-disabled menus: stay put.
  assert.equal(menuMove(1, "x", all), 1);
  assert.equal(menuMove(-1, "ArrowDown", []), -1);
  assert.equal(menuMove(0, "ArrowDown", [false, false]), 0);
});
