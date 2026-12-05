// Tests for ui/dragtext.js (drag-and-drop feedback words and positions).
import test from "node:test";
import assert from "node:assert/strict";
import { dragStatus, dragWhat, dropTip, folderLabel, ghostBadge, GHOST_GAP, tipPosition } from "../ui/dragtext.js";

const file = { type: "entry", id: "1" };
const folder = { type: "folder", path: "A" };

test("what is dragged", () => {
  assert.equal(dragWhat([file]), "1 file");
  assert.equal(dragWhat([file, file, file]), "3 files");
  assert.equal(dragWhat([folder, folder]), "2 folders");
  assert.equal(dragWhat([file, folder]), "2 items");
});

test("the live status line names the target folder", () => {
  assert.equal(dragStatus([file, file, file], "Holidays/2024", false), "Move 3 files to: Holidays/2024");
  assert.equal(dragStatus([file], "", true), "Copy 1 file to: Vault (top level)");
  assert.equal(dragStatus([file], null, false), "Drag onto a folder to move 1 file (hold Ctrl to copy)");
  assert.equal(dragStatus([file], null, true), "Drag onto a folder to copy 1 file");
  assert.equal(folderLabel("a/b"), "a/b");
});

test("the tip names only the folder's own name", () => {
  assert.equal(dropTip("Holidays/2024", false), "Move here → 2024");
  assert.equal(dropTip("", true), "Copy here → Vault");
  // A hostile name is just text (the DOM side uses textContent).
  assert.equal(dropTip("x/<img src=x>", false), "Move here → <img src=x>");
});

test("ghost badge and gap", () => {
  assert.equal(ghostBadge(1), "1");
  assert.equal(ghostBadge(999), "999");
  assert.equal(ghostBadge(1500), "999+");
  assert.ok(GHOST_GAP >= 12, "the ghost starts clearly beside the pointer");
});

test("the tip goes above the target, or below when there is no room, inside the window", () => {
  assert.deepEqual(tipPosition({ left: 100, top: 200, bottom: 226 }, 120, 20, 1000), { x: 106, y: 176 });
  assert.deepEqual(tipPosition({ left: 100, top: 5, bottom: 31 }, 120, 20, 1000), { x: 106, y: 35 });
  assert.deepEqual(tipPosition({ left: 950, top: 200, bottom: 226 }, 120, 20, 1000), { x: 878, y: 176 });
  assert.equal(tipPosition({ left: -50, top: 200, bottom: 226 }, 120, 20, 1000).x, 2);
});
