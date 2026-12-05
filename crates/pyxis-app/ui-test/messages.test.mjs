// Tests for ui/messages.js: plurals, number formatting, progress text, the
// Delete dialog's names and labels, and the empty-state wording.
// Run with: node --test crates/pyxis-app/ui-test/
import test from "node:test";
import assert from "node:assert/strict";
import {
  andMore,
  damagedNote,
  deleteLabels,
  deleteNames,
  emptyState,
  formatCount,
  pendingNote,
  percent,
  plural,
  progressCount,
  progressText,
} from "../ui/messages.js";

test("plural: 1 is singular, everything else plural, irregular words work", () => {
  assert.equal(plural(0, "file"), "0 files");
  assert.equal(plural(1, "file"), "1 file");
  assert.equal(plural(2, "file"), "2 files");
  assert.equal(plural(1, "pass", "passes"), "1 pass");
  assert.equal(plural(3, "pass", "passes"), "3 passes");
  // Big numbers get separators; no "(s)" anywhere.
  assert.equal(plural(100000, "file"), "100,000 files");
  assert.doesNotMatch(plural(1, "file") + plural(5, "file"), /\(s\)/);
});

test("formatCount: separators, and junk becomes 0 (never NaN)", () => {
  assert.equal(formatCount(61), "61");
  assert.equal(formatCount(1234567), "1,234,567");
  assert.equal(formatCount(NaN), "0");
  assert.equal(formatCount(undefined), "0");
  assert.equal(formatCount(12.9), "12");
});

test("percent: floor, clamped, null without a total", () => {
  assert.equal(percent(61, 100000), 0);
  assert.equal(percent(50, 100), 50);
  assert.equal(percent(999, 1000), 99, "100% only when really done");
  assert.equal(percent(1000, 1000), 100);
  assert.equal(percent(5000, 1000), 100);
  assert.equal(percent(1, 0), null);
  assert.equal(percent(1, undefined), null);
});

test("progressCount and progressText: indexing reads as a sentence", () => {
  assert.equal(progressCount(61, 100000), "61 of 100,000 (0%)");
  assert.equal(progressCount(3, 0), "", "indeterminate: no numbers");
  // Rust's index rebuild label is reworded with separators and percentage.
  assert.equal(progressText("Indexing… 61/100000", 61, 100000), "Indexing… 61 of 100,000 files (0%)");
  assert.equal(progressText("Indexing… 0/0", 0, 0), "Indexing…");
  // Other labels keep their words and gain a percentage.
  assert.equal(progressText("Exporting (decrypting)…", 3, 21), "Exporting (decrypting)… 14%");
  assert.equal(progressText("Encrypting [2/50] a.jpg", 1000, 1e6), "Encrypting [2/50] a.jpg 0%");
  // No total: the label alone (the bar is indeterminate).
  assert.equal(progressText("Working…", 0, 0), "Working…");
  assert.equal(progressText(undefined, 0, 0), "");
});

test("deleteNames: first five leaf names, folders marked, the rest counted", () => {
  const items = [
    { type: "entry", name: "Trip/a.jpg" },
    { type: "folder", name: "Docs" },
    { type: "entry", name: "b.png" },
    { type: "entry", name: "c.png" },
    { type: "entry", name: "d.png" },
    { type: "entry", name: "e.png" },
    { type: "entry", name: "f.png" },
  ];
  const { names, more } = deleteNames(items);
  assert.deepEqual(names, ["a.jpg", "Docs/", "b.png", "c.png", "d.png"]);
  assert.equal(more, 2);
  assert.equal(andMore(more), "…and 2 more");
  assert.equal(andMore(0), "");
  // A name that looks like markup is returned as-is: it is set as TEXT later.
  assert.deepEqual(deleteNames([{ type: "entry", name: "<img src=x onerror=alert(1)>.txt" }]).names, ["<img src=x onerror=alert(1)>.txt"]);
});

test("deleteLabels: the title and the red button say what happens", () => {
  assert.deepEqual(deleteLabels([{ type: "entry", name: "a" }]), { title: "Delete this file?", button: "Delete file" });
  assert.deepEqual(deleteLabels([{ type: "folder", name: "a" }]), { title: "Delete this folder?", button: "Delete folder" });
  assert.deepEqual(deleteLabels([{}, {}, {}]), { title: "Delete 3 items?", button: "Delete 3 items" });
});

test("summary notes: proper plurals", () => {
  assert.equal(damagedNote(1), "1 damaged file hidden");
  assert.equal(damagedNote(3), "3 damaged files hidden");
  assert.equal(damagedNote(0), "");
  assert.equal(pendingNote(1), "1 file not indexed yet");
  assert.equal(pendingNote(2000), "2,000 files not indexed yet");
});

test("emptyState: never says 'empty' while the vault is being read", () => {
  const loading = emptyState({ loading: true, vaultEmpty: true });
  assert.doesNotMatch(`${loading.title} ${loading.text}`, /empty/i);
  assert.match(loading.title, /Reading the vault/);
  assert.deepEqual(loading.actions, [], "no 'Add files' hints while indexing");

  const empty = emptyState({ vaultEmpty: true });
  assert.equal(empty.title, "Your vault is empty");
  assert.deepEqual(empty.actions, ["add-files", "add-folder"]);
  assert.match(empty.text, /drag files/);

  assert.equal(emptyState({}).title, "This folder is empty");
  assert.deepEqual(emptyState({ searching: true, query: "x" }).actions, ["clear-search"]);
  const tags = emptyState({ searching: true, tagCount: 2, tagMode: "and" });
  assert.match(tags.title, /all of these tags/);
  assert.deepEqual(tags.actions, ["clear-tags"]);
  assert.match(emptyState({ searching: true, tagCount: 1 }).title, /No files have this tag/);
});
