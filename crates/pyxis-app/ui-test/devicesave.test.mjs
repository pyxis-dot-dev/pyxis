// Tests for ui/devicesave.js (Android "Save to device…") and its wiring in
// ui/filemanager.js. The flow itself needs the DOM and Tauri, so the
// wiring is checked in the source, like lockvault.test.mjs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { SAVE_WARNING, canSave, countFiles, describeSave, isSingleFile, saveQuestion } from "../ui/devicesave.js";

const fm = readFileSync(new URL("../ui/filemanager.js", import.meta.url), "utf8");
const platform = readFileSync(new URL("../ui/platform.js", import.meta.url), "utf8");

const file = (id) => ({ type: "entry", id });
const folder = (path) => ({ type: "folder", path });

test("the warning says the copy is not encrypted, short", () => {
  assert.match(SAVE_WARNING, /not encrypted/);
  assert.ok(SAVE_WARNING.length <= 80, SAVE_WARNING);
  assert.equal(saveQuestion(1), `Save a decrypted copy to this device? ${SAVE_WARNING}`);
  assert.match(saveQuestion(3), /^Save decrypted copies of 3 files to a folder on this device\? The copies are not encrypted\./);
});

test("files, folders and mixed selections can be saved; one file uses Save as", () => {
  assert.equal(canSave([]), false);
  assert.equal(canSave([file("a")]), true);
  assert.equal(canSave([file("a"), folder("Trip")]), true);
  assert.equal(canSave([folder("Trip")]), true);
  assert.equal(isSingleFile([file("a")]), true);
  assert.equal(isSingleFile([folder("Trip")]), false);
  assert.equal(isSingleFile([file("a"), file("b")]), false);
});

test("countFiles: every file inside the selected folders, nested, once", () => {
  const entries = [
    { id: "1", name: "Trip/a.jpg" },
    { id: "2", name: "Trip/2024/day1/b.jpg" },
    { id: "3", name: "Trip/2024/.pyxis-folder" },
    { id: "4", name: "Tripod/c.jpg" },
    { id: "5", name: "cover.png" },
  ];
  assert.equal(countFiles([folder("Trip")], entries), 2);
  assert.equal(countFiles([folder("Trip"), file("1"), file("5")], entries), 3);
  assert.equal(countFiles([folder("Trip/2024")], entries), 1);
  assert.equal(countFiles([folder("Empty")], entries), 0);
  assert.equal(countFiles([file("5")], entries), 1);
  // A folder selection always gets the folder wording, even with one file.
  assert.match(saveQuestion(1, false), /^Save decrypted copies of 1 file to a folder/);
});

test("describeSave: one file, several, failures, cancel, backed out", () => {
  // Backed out of the picker: Rust answers null, nothing to say.
  assert.equal(describeSave(null), "");
  assert.equal(
    describeSave({ saved: 1, bytes: 5, names: ["IMG_1.jpg"], folder: null, failed: [], failedCount: 0, cancelled: false, leftPartial: 0 }),
    "Saved \u201cIMG_1.jpg\u201d.",
  );
  assert.equal(
    describeSave({ saved: 3, names: ["a", "b", "c"], folder: "Download", failed: [], failedCount: 0, cancelled: false }),
    "Saved 3 files to Download.",
  );
  assert.equal(
    describeSave({
      saved: 2,
      folder: "Download",
      failed: [
        { file: "x.mp4", reason: "The disk is full." },
        { file: "y.jpg", reason: "Not allowed." },
      ],
      failedCount: 2,
      cancelled: false,
      leftPartial: 0,
    }),
    "Saved 2 files to Download. Not saved: 2 items: x.mp4 (The disk is full.); y.jpg (Not allowed.).",
  );
  assert.equal(
    describeSave({ saved: 5, folders: 3, folder: "Download", failed: [{ file: "T/a/b/c.jpg", reason: "r" }], failedCount: 1 }),
    "Saved 5 files in 3 folders to Download. Not saved: 1 item: T/a/b/c.jpg (r).",
  );
  const many = Array.from({ length: 5 }, (_, i) => ({ file: `f${i}`, reason: "r" }));
  assert.match(describeSave({ saved: 0, folder: "D", failed: many, failedCount: 7 }), /f0 \(r\); f1 \(r\); f2 \(r\); and 4 more\.$/);
  assert.equal(
    describeSave({ saved: 1, folder: "Download", failed: [], failedCount: 0, cancelled: true }),
    "Saving cancelled after 1 file; the file in progress was removed.",
  );
  assert.match(describeSave({ saved: 0, folder: "D", failed: [{ file: "a", reason: "r" }], failedCount: 1, leftPartial: 1 }), /1 incomplete copy couldn't be removed; delete it in Files\.$/);
});

test("filemanager asks once with the file count, before Rust is called, on Android only", () => {
  const start = fm.indexOf("export async function saveToDevice");
  assert.ok(start >= 0, "saveToDevice is defined");
  const body = fm.slice(start, fm.indexOf("\n}\n", start));
  assert.match(body, /saveQuestion\(countFiles\(items, allEntries\(\)\), isSingleFile\(items\)\)/);
  const ask = body.indexOf("askConfirm(question");
  const call = body.indexOf('invoke("save_to_device"');
  assert.ok(ask >= 0 && call > ask, "the warning comes before the save");
  assert.equal(body.split("askConfirm(").length - 1, 1, "asked once per save, not per file");
  assert.match(body, /canSave\(items\)/);
  // Only ids go to Rust, never names or paths.
  assert.match(body, /items: items\.map\(refOf\)/);
  // The menu entry and the bar button only where Rust offers it.
  assert.match(fm, /if \(allows\("saveToDevice"\)\) add\("Save to device…", \(\) => saveToDevice\(items\)/);
  // The folder tree's menu too.
  assert.match(fm, /add\("Save to device…", \(\) => saveToDevice\(\[folder\]\)/);
  assert.match(fm, /\$\("fm-save"\)\.classList\.toggle\("hidden", n === 0 \|\| !allows\("saveToDevice"\)/);
  // A computer never offers it (desktop defaults), so Export is unchanged there.
  assert.match(platform, /saveToDevice: false,/);
});
