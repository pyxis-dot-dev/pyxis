// Unit tests for the "delete originals" texts (ui/wipe.js).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describeAdd, WIPE_LABEL, WIPE_WARNING, wipeQuestion } from "../ui/wipe.js";

test("the warning is the exact agreed text, and the same as in Rust", () => {
  assert.equal(
    WIPE_WARNING,
    "On SSDs, journaling or copy-on-write filesystems (btrfs, ZFS, NTFS, ext4 journal), snapshots, backups, cloud sync and trash folders can keep copies. For strong protection use full-disk encryption.",
  );
  // The Rust constant, with its "\<newline>" line continuations joined.
  const rust = readFileSync(new URL("../../pyxis-core/src/wipe.rs", import.meta.url), "utf8");
  const match = rust.match(/pub const LIMITS_WARNING: &str = "((?:[^"\\]|\\\n)*)";/);
  assert.ok(match, "LIMITS_WARNING not found in wipe.rs");
  assert.equal(match[1].replace(/\\\n/g, ""), WIPE_WARNING);
  // And the HTML dialog shows it (filled in by main.js, so check the id).
  const html = readFileSync(new URL("../ui/index.html", import.meta.url), "utf8");
  assert.match(html, /id="wipe-warning"/);
  assert.equal(WIPE_LABEL, "Delete originals after import");
  assert.ok(html.includes(WIPE_LABEL), "the checkbox label is in index.html");
});

test("the question names the count and size", () => {
  assert.equal(
    wipeQuestion({ files: 3, bytes: 2048 }),
    "Encrypt 3 files (2.0 KB) into the vault, check each copy, then overwrite and delete all 3 from your disk? This can't be undone.",
  );
  assert.match(wipeQuestion({ files: 1, bytes: 5 }), /^Encrypt 1 file \(5 B\).*delete it from/);
  // Garbage never throws.
  assert.match(wipeQuestion({}), /0 files/);
  assert.match(wipeQuestion(null), /0 files/);
});

test("describeAdd without wiping is unchanged", () => {
  assert.equal(describeAdd({ added: 2, errors: [], cancelled: false }), "Added 2 files.");
  assert.equal(describeAdd({ added: 0, errors: [], cancelled: false }), "");
  assert.equal(
    describeAdd({ added: 1, errors: ["x: denied"], cancelled: true }),
    "Added 1 file. Cancelled; the file in progress was not kept. Problems: x: denied",
  );
});

test("describeAdd reports wiped, kept with reasons, folders and notes", () => {
  const text = describeAdd({
    added: 3,
    errors: [],
    cancelled: false,
    wipe: {
      wiped: 2,
      kept: 1,
      reasons: ["Trip/a.txt: kept, it changed during the import"],
      notes: ["Trip/b.txt: couldn't sync the folder"],
      foldersRemoved: 1,
    },
  });
  assert.equal(
    text,
    "Added 3 files. Deleted 2 originals (best-effort wipe); kept 1: Trip/a.txt: kept, it changed during the import. Removed 1 empty folder. Notes: Trip/b.txt: couldn't sync the folder.",
  );
  assert.equal(
    describeAdd({ added: 0, errors: [], cancelled: true, wipe: { wiped: 0, kept: 2, reasons: [], notes: [], foldersRemoved: 0 } }),
    "Added 0 files. Cancelled; the file in progress was not kept, and originals not yet deleted were kept. Deleted 0 originals (best-effort wipe); kept 2.",
  );
});

test("describeAdd lists per-file problems from the Android picker", () => {
  assert.equal(
    describeAdd({
      added: 1,
      errors: ["a.txt: denied"],
      cancelled: false,
      problems: [
        { file: "Picked file 2", code: "permission-denied", message: "Pyxis couldn't open it.", hint: "Pick it again.", detail: "x" },
        { file: "Picked file 3", code: "invalid-input", message: "The name can't be used.", hint: "", detail: "" },
      ],
    }),
    "Added 1 file. Problems: a.txt: denied; Picked file 2: Pyxis couldn't open it. Pick it again.; Picked file 3: The name can't be used.",
  );
  // Only problems, nothing added.
  assert.equal(
    describeAdd({ added: 0, errors: [], cancelled: false, problems: [{ file: "Picked file 1", message: "Gone.", hint: "" }] }),
    "Problems: Picked file 1: Gone.",
  );
});
