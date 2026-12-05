// Tests for ui/plaindelete.js (Android: plain delete and share sheet texts).
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  DELETE_LABEL,
  DELETE_WARNING,
  deleteQuestion,
  describeDelete,
  folderChoices,
  sharedBanner,
  sharedQuestion,
} from "../ui/plaindelete.js";
import { WIPE_LABEL } from "../ui/wipe.js";

test("the plain delete never calls itself a wipe or secure", () => {
  assert.match(DELETE_LABEL, /plain delete, not a secure wipe/);
  assert.match(DELETE_WARNING, /not a secure wipe/);
  assert.notEqual(DELETE_LABEL, WIPE_LABEL);
  assert.doesNotMatch(deleteQuestion({ files: 2, bytes: 10 }), /wipe|overwrite|secure/i);
});

test("deleteQuestion counts files", () => {
  assert.equal(
    deleteQuestion({ files: 1, bytes: 2048 }),
    "Encrypt 1 file (2.0 KB) into the vault, check each copy, then delete its original (plain delete)? This can't be undone.",
  );
  assert.match(deleteQuestion({ files: 3, bytes: 0 }), /delete the 3 originals/);
  assert.match(deleteQuestion({}), /0 files/);
});

test("describeDelete lists what was and wasn't deleted", () => {
  assert.equal(describeDelete(null), "");
  assert.equal(
    describeDelete({ deleted: 2, kept: 0, deletedFiles: ["a", "b"], notDeleted: [], notImported: 0 }),
    "Deleted 2 originals (plain delete, not a secure wipe).",
  );
  assert.equal(
    describeDelete({
      deleted: 1,
      kept: 2,
      notDeleted: [{ file: "Camera/x.jpg", code: "delete-not-allowed", message: "Not allowed.", hint: "Delete it in Gallery." }],
      notImported: 1,
    }),
    "Deleted 1 original (plain delete, not a secure wipe). Kept 2 originals (1 not imported, see above): Camera/x.jpg: Not allowed. Delete it in Gallery.",
  );
});

test("the shared-files banner and question", () => {
  assert.equal(sharedBanner(0), "");
  assert.equal(sharedBanner(undefined), "");
  assert.equal(sharedBanner(1), "1 shared file waiting \u2013 unlock a vault to import it.");
  assert.equal(sharedBanner(3), "3 shared files waiting \u2013 unlock a vault to import them.");
  assert.equal(sharedQuestion(2, "Photos"), "Import 2 shared files into \u201cPhotos\u201d now?");
});

test("folderChoices: top level, every parent, empty folders, sorted", () => {
  assert.deepEqual(folderChoices([], []), [""]);
  assert.deepEqual(
    folderChoices([{ name: "a.jpg" }, { name: "Trip/2024/b.jpg" }, { name: "Trip/c.jpg" }], ["Empty", "Trip"]),
    ["", "Empty", "Trip", "Trip/2024"],
  );
});
