// Tests for ui/keytext.js (run with: node --test crates/pyxis-app/ui-test/)
import test from "node:test";
import assert from "node:assert/strict";
import {
  describeRekey,
  passwordChangedRekeyFailed,
  rekeySizeHint,
  PASSWORD_CHANGED,
  PASSWORD_CHANGED_AND_REKEYED,
  PASSWORD_CHANGED_REKEY_CANCELLED,
  REKEY_OPTION_HELP,
} from "../ui/keytext.js";

const done = { reencrypted: 7, damaged: 0, indexError: null, cancelled: false, locked: false };

test("after a password change, every outcome says the password changed", () => {
  assert.equal(describeRekey(done, true), PASSWORD_CHANGED_AND_REKEYED);
  assert.equal(describeRekey({ ...done, cancelled: true }, true), PASSWORD_CHANGED_REKEY_CANCELLED);
  assert.match(PASSWORD_CHANGED_REKEY_CANCELLED, /^Your password WAS changed\./);
  assert.match(PASSWORD_CHANGED_REKEY_CANCELLED, /Rekey later from Settings/);
  const failed = passwordChangedRekeyFailed("disk full.");
  assert.match(failed, /^Your password WAS changed\. The key replacement was not completed: disk full\./);
  assert.match(failed, /Rekey later from Settings/);
});

test("a plain rekey says nothing about a password change", () => {
  assert.match(describeRekey(done), /^Rekey done: 7 files now use the new master key\./);
  // Proper singular/plural (no "file(s)"):
  assert.match(describeRekey({ ...done, reencrypted: 1 }), /^Rekey done: 1 file now uses/);
  assert.match(describeRekey({ ...done, damaged: 1 }), /1 damaged file was left as it was/);
  assert.match(describeRekey({ ...done, cancelled: true }), /Nothing was changed/);
  assert.doesNotMatch(describeRekey(done), /password WAS/);
  assert.match(describeRekey({ ...done, damaged: 2, indexError: "x" }), /2 damaged.*rebuilt: x/);
});

test("the wording is calm and explains the master key", () => {
  assert.match(PASSWORD_CHANGED[0], /^Password changed\. Your vault now opens with the new password\.$/);
  assert.match(PASSWORD_CHANGED[1], /as expected/);
  assert.doesNotMatch(PASSWORD_CHANGED.join(" "), /OLD/, "no shouting");
  assert.match(REKEY_OPTION_HELP, /only changes the lock on the master key/);
});

test("size hint: size, free space, too-full warning, no invented time", () => {
  const ok = rekeySizeHint({ bytes: 3 * 1024 ** 3, files: 120, freeBytes: 50 * 1024 ** 3 });
  assert.equal(ok.short, false);
  assert.match(ok.text, /^This vault: 3\.0 GB in 120 files\. Rekey needs about that much free disk space \(50\.0 GB free now\)\./);
  assert.match(ok.text, /several minutes for large vaults/);
  assert.doesNotMatch(ok.text, /\d+ (seconds|minutes) to/);
  const full = rekeySizeHint({ bytes: 2048, files: 1, freeBytes: 1024 });
  assert.equal(full.short, true);
  assert.match(full.text, /1 file\. .*not enough/);
  const unknown = rekeySizeHint({ bytes: 1024, files: 2, freeBytes: null });
  assert.doesNotMatch(unknown.text, /free now/);
  assert.match(rekeySizeHint(null).text, /about as much free disk space as the vault/);
});
