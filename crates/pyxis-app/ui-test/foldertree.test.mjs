// Unit tests for the folder tree side panel's pure logic (ui/foldertree.js).
import test from "node:test";
import assert from "node:assert/strict";
import {
  buildFolderIndex,
  pruneExpanded,
  rowWindow,
  scrollToShow,
  TREE_DEFAULT_WIDTH,
  TREE_MAX_WIDTH,
  TREE_MIN_WIDTH,
  treeKeyAction,
  validateTreePrefs,
  visibleRows,
  withAncestors,
} from "../ui/foldertree.js";
import { normalizeEntries } from "../ui/tree.js";

const make = (names) => normalizeEntries(names.map((name, i) => ({ id: `id${i}`, name, size: 1, kind: "other" })));

const entries = make([
  "top.jpg",
  "Vacation/2024/img10.jpg",
  "Vacation/2024/Day trip/a.png",
  "Vacation/2023/x.jpg",
  "Vacation/beach.jpg",
  "Family/kid.webp",
  "img10/a.jpg",
  "img2/a.jpg",
]);

test("folders come from entry names and from empty-folder markers", () => {
  const nodes = buildFolderIndex(entries, ["Empty", "Family/Old/Older"]);
  assert.deepEqual(nodes.get("").children, ["Empty", "Family", "img2", "img10", "Vacation"], "natural order");
  assert.deepEqual(nodes.get("Vacation").children, ["Vacation/2023", "Vacation/2024"]);
  assert.deepEqual(nodes.get("Family").children, ["Family/Old"], "a marker's parents exist too");
  assert.equal(nodes.get("Vacation/2024/Day trip").depth, 3);
  assert.equal(nodes.get("Vacation/2024/Day trip").name, "Day trip");
  assert.equal(nodes.get("Vacation/2024/Day trip").parent, "Vacation/2024");
  assert.ok(!nodes.has("top.jpg"), "files are not folders");
});

test("only open folders show their children", () => {
  const nodes = buildFolderIndex(entries);
  const closed = visibleRows(nodes, new Set([""]));
  assert.deepEqual(closed.map((r) => r.path), ["", "Family", "img2", "img10", "Vacation"]);
  assert.equal(closed[0].expanded, true);
  assert.equal(closed[4].hasChildren, true);
  assert.equal(closed[4].expanded, false);
  assert.deepEqual([closed[2].posInSet, closed[2].setSize], [2, 4], "screen readers hear '2 of 4'");
  const open = visibleRows(nodes, new Set(["", "Vacation", "Vacation/2024"]));
  assert.deepEqual(open.map((r) => r.path), [
    "",
    "Family",
    "img2",
    "img10",
    "Vacation",
    "Vacation/2023",
    "Vacation/2024",
    "Vacation/2024/Day trip",
  ]);
  // A closed parent hides an open child.
  const hidden = visibleRows(nodes, new Set(["", "Vacation/2024"]));
  assert.ok(!hidden.some((r) => r.path.startsWith("Vacation/")));
});

test("withAncestors opens the way to a folder, pruneExpanded forgets gone ones", () => {
  const opened = withAncestors(new Set(), "Vacation/2024/Day trip");
  assert.deepEqual([...opened].sort(), ["", "Vacation", "Vacation/2024"]);
  const nodes = buildFolderIndex(make(["Vacation/x.jpg"]));
  assert.deepEqual([...pruneExpanded(opened, nodes)].sort(), ["", "Vacation"]);
});

test("keyboard follows the WAI-ARIA tree pattern", () => {
  const nodes = buildFolderIndex(entries);
  const rows = visibleRows(nodes, new Set(["", "Vacation"]));
  // rows: "", Family, img2, img10, Vacation, Vacation/2023, Vacation/2024
  assert.deepEqual(treeKeyAction(rows, "", "ArrowDown"), { type: "focus", path: "Family" });
  assert.deepEqual(treeKeyAction(rows, "", "ArrowUp"), { type: "focus", path: "" }, "clamped at the top");
  assert.deepEqual(treeKeyAction(rows, "Family", "End"), { type: "focus", path: "Vacation/2024" });
  assert.deepEqual(treeKeyAction(rows, "Vacation/2024", "Home"), { type: "focus", path: "" });
  assert.deepEqual(treeKeyAction(rows, "Vacation/2024", "ArrowRight"), { type: "expand", path: "Vacation/2024" });
  assert.deepEqual(treeKeyAction(rows, "Vacation", "ArrowRight"), { type: "focus", path: "Vacation/2023" }, "→ on an open folder goes in");
  assert.deepEqual(treeKeyAction(rows, "Family", "ArrowRight"), { type: "focus", path: "Family" }, "no children: stays");
  assert.deepEqual(treeKeyAction(rows, "Vacation", "ArrowLeft"), { type: "collapse", path: "Vacation" });
  assert.deepEqual(treeKeyAction(rows, "Vacation/2023", "ArrowLeft"), { type: "focus", path: "Vacation" }, "← goes up");
  assert.deepEqual(treeKeyAction(rows, "Family", "ArrowLeft"), { type: "focus", path: "" });
  assert.deepEqual(treeKeyAction(rows, "img2", "Enter"), { type: "open", path: "img2" });
  assert.equal(treeKeyAction(rows, "img2", "a"), null, "other keys aren't the tree's");
  assert.deepEqual(treeKeyAction(rows, "gone", "ArrowDown"), { type: "focus", path: "Family" }, "unknown focus = first row");
  assert.equal(treeKeyAction([], "", "ArrowDown"), null);
});

test("thousands of folders and very deep nesting", () => {
  const many = [];
  for (let i = 0; i < 5000; i++) many.push(`Big/f${i}/x.jpg`);
  const deep = Array.from({ length: 800 }, (_, i) => `d${i}`).join("/");
  const started = Date.now();
  const nodes = buildFolderIndex(make([...many, `${deep}/leaf.jpg`]));
  assert.equal(nodes.get("Big").children.length, 5000);
  assert.equal(nodes.get("Big").children[2], "Big/f2", "natural order f2 before f10");
  assert.equal(nodes.get(deep).depth, 800, "800 levels: no stack overflow");
  const everything = new Set(nodes.keys());
  const rows = visibleRows(nodes, everything);
  assert.equal(rows.length, nodes.size);
  assert.ok(Date.now() - started < 2000, "fast enough");
  assert.deepEqual(treeKeyAction(rows, deep, "ArrowLeft"), { type: "focus", path: deep.slice(0, deep.lastIndexOf("/")) });
});

test("only the rows in view are drawn (virtualised)", () => {
  assert.deepEqual(rowWindow(0, 260, 10_000, 26, 0), { first: 0, last: 10 });
  assert.deepEqual(rowWindow(2600, 260, 10_000, 26, 8), { first: 92, last: 118 });
  assert.deepEqual(rowWindow(0, 2600, 5, 26), { first: 0, last: 4 }, "never past the end");
  assert.deepEqual(rowWindow(0, 100, 0), { first: 0, last: -1 });
  assert.equal(scrollToShow(0, 260, 3, 26), 0, "already visible");
  assert.equal(scrollToShow(0, 260, 20, 26), 21 * 26 - 260, "scrolls down just enough");
  assert.equal(scrollToShow(1000, 260, 2, 26), 52, "scrolls up to the row");
});

test("panel prefs: two harmless values, cleaned", () => {
  assert.deepEqual(validateTreePrefs(null), { visible: true, width: TREE_DEFAULT_WIDTH });
  assert.deepEqual(validateTreePrefs(null, false), { visible: false, width: TREE_DEFAULT_WIDTH });
  assert.deepEqual(validateTreePrefs({ visible: false, width: 300.4 }), { visible: false, width: 300 });
  assert.equal(validateTreePrefs({ width: 5 }).width, TREE_MIN_WIDTH);
  assert.equal(validateTreePrefs({ width: 99_999 }).width, TREE_MAX_WIDTH);
  assert.equal(validateTreePrefs({ width: "wide", visible: "yes" }).width, TREE_DEFAULT_WIDTH);
  assert.equal(validateTreePrefs({ visible: "yes" }).visible, true, "only a real boolean counts");
  assert.deepEqual(Object.keys(validateTreePrefs({ visible: true, width: 200, folder: "Secret" })), ["visible", "width"],
    "nothing else is kept");
});
