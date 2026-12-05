// Unit tests for the file manager's pure helpers (ui/fm.js).
import test from "node:test";
import assert from "node:assert/strict";
import {
  caseTwinNote,
  checkLeaf,
  clickSelect,
  conflictText,
  deleteQuestion,
  describeExport,
  describeOutcome,
  dropProblem,
  folderTree,
  isAtOrInside,
  joinPath,
  keyOf,
  leafHint,
  leafOf,
  parentOf,
  pruneSelection,
  refOfKey,
  SHORTCUTS,
  stepKey,
} from "../ui/fm.js";

test("names are checked exactly as typed, never fixed", () => {
  assert.equal(checkLeaf("photo.jpg"), "");
  assert.equal(checkLeaf(" spaced "), ""); // allowed (no silent trimming)...
  assert.match(leafHint(" spaced "), /space/); // ...but pointed out
  assert.equal(leafHint("plain"), "");
  assert.match(checkLeaf(""), /Type a name/);
  assert.match(checkLeaf("a/b"), /“\/”/);
  assert.match(checkLeaf("a\\b"), /“\\”/);
  assert.match(checkLeaf("tab\there"), /control/);
  assert.match(checkLeaf("line\u0085break"), /control/); // C1 control, like Rust's is_control
  assert.match(checkLeaf("."), /can't be used/);
  assert.match(checkLeaf(".."), /can't be used/);
  assert.match(checkLeaf(".pyxis-folder"), /reserved/);
  assert.equal(checkLeaf("..."), ""); // only "." and ".." are special
  // The limit is on the FULL name in UTF-8 bytes (vault::MAX_NAME_LEN).
  assert.equal(checkLeaf("é".repeat(500), "Trip"), "");
  assert.match(checkLeaf("é".repeat(510), "Trip"), /too long/);
});

test("paths", () => {
  assert.equal(joinPath("", "a"), "a");
  assert.equal(joinPath("a/b", "c"), "a/b/c");
  assert.equal(parentOf("a/b/c"), "a/b");
  assert.equal(parentOf("c"), "");
  assert.equal(leafOf("a/b/c"), "c");
  assert.ok(isAtOrInside("a/b", "a") && isAtOrInside("a", "a"));
  assert.ok(!isAtOrInside("ab", "a"));
});

test("keys round-trip to the references Rust expects (ids for files, names for folders)", () => {
  assert.equal(keyOf({ type: "entry", id: "ab" }), "f:ab");
  assert.equal(keyOf({ type: "folder", path: "Trip/Day 1" }), "d:Trip/Day 1");
  assert.deepEqual(refOfKey("f:ab"), { type: "entry", id: "ab" });
  assert.deepEqual(refOfKey("d:Trip/Day 1"), { type: "folder", path: "Trip/Day 1" });
});

test("click, Ctrl+click and Shift+click like a desktop file manager", () => {
  const order = ["a", "b", "c", "d", "e"];
  let s = clickSelect(order, new Set(), null, "b");
  assert.deepEqual([...s.selected], ["b"]);
  s = clickSelect(order, s.selected, s.anchor, "d", { toggle: true });
  assert.deepEqual([...s.selected].sort(), ["b", "d"]);
  assert.equal(s.anchor, "d");
  s = clickSelect(order, s.selected, s.anchor, "d", { toggle: true });
  assert.deepEqual([...s.selected], ["b"]); // toggled off
  // Shift: from the anchor, replacing the selection; the anchor stays.
  s = clickSelect(order, new Set(["a"]), "b", "d", { range: true });
  assert.deepEqual([...s.selected], ["b", "c", "d"]);
  assert.equal(s.anchor, "b");
  s = clickSelect(order, s.selected, s.anchor, "a", { range: true }); // shrink/flip
  assert.deepEqual([...s.selected], ["a", "b"]);
  // Ctrl+Shift adds the range.
  s = clickSelect(order, new Set(["e"]), "a", "b", { range: true, toggle: true });
  assert.deepEqual([...s.selected].sort(), ["a", "b", "e"]);
  // No anchor yet: Shift+click selects just that item.
  s = clickSelect(order, new Set(), null, "c", { range: true });
  assert.deepEqual([...s.selected], ["c"]);
  assert.deepEqual([...pruneSelection(new Set(["a", "zz"]), order)], ["a"]);
});

test("stepping through items stops at the ends", () => {
  const order = ["a", "b", "c"];
  assert.equal(stepKey(order, "a", 1), "b");
  assert.equal(stepKey(order, "c", 1), "c");
  assert.equal(stepKey(order, "a", -5), "a");
  assert.equal(stepKey(order, "b", 4), "c");
  assert.equal(stepKey(order, "gone", 1), "a");
  assert.equal(stepKey([], "a", 1), null);
});

test("drops that make no sense are refused before anything is sent", () => {
  const trip = { type: "folder", path: "Trip", name: "Trip" };
  const photo = { type: "entry", id: "1", name: "Trip/a.jpg" };
  assert.match(dropProblem([trip], "Trip"), /into itself/);
  assert.match(dropProblem([trip], "Trip/Day 1"), /into itself/);
  assert.equal(dropProblem([trip], "Trips"), ""); // a different folder, same prefix
  assert.match(dropProblem([photo], "Trip"), /already/);
  assert.equal(dropProblem([photo], ""), "");
  assert.match(dropProblem([], ""), /Nothing/);
});

test("the folder tree lists every folder (empty ones too) in tree order", () => {
  const entries = [{ name: "b/x.jpg" }, { name: "a/2/y.jpg" }, { name: "a/10/z.jpg" }, { name: "top.jpg" }];
  const tree = folderTree(entries, ["c/empty"]);
  assert.deepEqual(
    tree.map((f) => `${f.depth}:${f.path}`),
    ["0:", "1:a", "2:a/2", "2:a/10", "1:b", "1:c", "2:c/empty"],
  );
});

test("conflict sentences", () => {
  assert.equal(conflictText({ target: "Trip/a.jpg", kind: "exists" }), "“a.jpg” already exists in “Trip”.");
  assert.match(conflictText({ target: "a.jpg", kind: "exists" }), /the top level/);
  assert.match(conflictText({ target: "a", kind: "sameTarget" }), /Two of the selected/);
  assert.match(conflictText({ target: "a", kind: "folderInTheWay" }), /folder called/);
  assert.match(conflictText({ target: "a/b", kind: "fileInTheWay" }), /file is in the way/);
});

test("outcome sentences", () => {
  const base = { skipped: [], failed: [], replaced: 0, cancelled: false, indexError: null, mode: "instant" };
  const done = (n, to = "x") => Array.from({ length: n }, () => ({ from: "a", to, id: "1" }));
  assert.equal(describeOutcome("move", { ...base, done: done(2) }), "Moved 2 files.");
  assert.equal(describeOutcome("copy", { ...base, done: done(1), mode: "reencrypt" }), "Copied 1 file (each copy is re-encrypted).");
  assert.equal(
    describeOutcome("rename", { ...base, done: done(3) }, { from: "Trip", to: "Trips" }),
    "Renamed “Trip” to “Trips”.",
  );
  assert.equal(describeOutcome("undo", { ...base, done: done(1) }), "Put back 1 file.");
  // An empty folder moves as its marker; it isn't counted as a file.
  assert.equal(describeOutcome("move", { ...base, done: done(1, "E/.pyxis-folder") }), "Moved 1 empty folder.");
  const mixed = {
    ...base,
    done: done(1),
    replaced: 1,
    skipped: [{ from: "b", reason: "skipped" }],
    failed: [{ from: "c", reason: "disk full" }],
    cancelled: true,
    indexError: "x",
  };
  const text = describeOutcome("move", mixed);
  for (const part of ["Moved 1 file.", "Replaced 1 existing file.", "Skipped 1 item.", "c: disk full", "Cancelled", "index"]) {
    assert.ok(text.includes(part), `${part} in ${text}`);
  }
  assert.equal(describeOutcome("move", { ...base, done: [], skipped: [{ from: "a", reason: "" }] }), "Skipped 1 item.");
});

test("delete questions say exactly what goes", () => {
  assert.equal(deleteQuestion([{ type: "entry", name: "Trip/a.jpg" }]), "Delete “a.jpg”?");
  assert.equal(deleteQuestion([{ type: "folder", name: "Trip", count: 3 }]), "Delete the folder “Trip” and the 3 files in it?");
  assert.equal(deleteQuestion([{ type: "folder", name: "E", count: 0 }]), "Delete the empty folder “E”?");
  assert.equal(
    deleteQuestion([{ type: "folder", name: "A", count: 2 }, { type: "entry", name: "b" }, { type: "entry", name: "c" }]),
    "Delete 3 items (2 files and 1 folder with 2 files in it)?",
  );
});

test("warnings: case twins", () => {
  assert.equal(caseTwinNote([]), "");
  assert.match(caseTwinNote([{ name: "a/Photo.jpg", twin: "a/photo.jpg" }]), /“Photo.jpg” and “photo.jpg” differ only/);
  assert.match(caseTwinNote([{ name: "A", twin: "a" }, { name: "B", twin: "b" }]), /and 1 more/);
});

test("static texts: the shortcut list", () => {
  const keys = SHORTCUTS.map(([k]) => k).join(" ");
  for (const k of ["F2", "Delete", "Ctrl+A", "Ctrl+X", "Ctrl+V", "Enter", "Backspace", "Esc", "Ctrl+Z", "Ctrl+E"]) {
    assert.ok(keys.includes(k), k);
  }
});

test("export summaries: counts, cancel, renamed and skipped items", () => {
  const base = { dest: "/home/u/Out", files: 0, folders: 0, bytes: 0, skipped: [], renamed: [], cancelled: false };
  assert.equal(describeExport({ ...base, files: 1 }), "Exported 1 file to /home/u/Out.");
  assert.equal(describeExport({ ...base, files: 3, folders: 2 }), "Exported 3 files and 2 folders to /home/u/Out.");
  assert.equal(
    describeExport({ ...base, files: 2, cancelled: true }),
    "Export cancelled after 2 files; the file in progress was removed.",
  );
  const renamed = describeExport({
    ...base,
    files: 2,
    renamed: [
      { from: "Docs/CON", to: "Docs/_CON" },
      { from: "a.jpg", to: "a (2).jpg" },
    ],
  });
  assert.ok(renamed.includes("“CON” as “Docs/_CON” and 1 more"), renamed);
  const skipped = describeExport({
    ...base,
    skipped: [1, 2, 3, 4].map((i) => ({ from: `x${i}/..`, reason: "the name can't be used safely" })),
  });
  assert.ok(skipped.startsWith("Exported 0 files"), skipped);
  assert.ok(skipped.includes("Skipped 4 items: x1/.. (the name can't be used safely);"), skipped);
  assert.ok(skipped.endsWith("; and 1 more."), skipped);
});

test("describeOutcome mentions tags that couldn't follow (step 11c)", () => {
  const result = { done: [{ from: "a.jpg", to: "b.jpg", id: "1" }], skipped: [], failed: [], replaced: 0, cancelled: false, mode: "instant", tagsError: "The disk is full." };
  assert.match(describeOutcome("move", result), /Moved 1 file\. \(The tags couldn't follow the files: The disk is full\.\)/);
  assert.doesNotMatch(describeOutcome("move", { ...result, tagsError: null }), /tags/);
});
