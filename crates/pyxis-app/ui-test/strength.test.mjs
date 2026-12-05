// Tests for ui/strength.js (run with: node --test crates/pyxis-app/ui-test/)
import test from "node:test";
import assert from "node:assert/strict";
import { passwordStrength, charCount, checkNewPassword } from "../ui/strength.js";

test("too short is refused, counting characters not bytes", () => {
  assert.equal(passwordStrength("").ok, false);
  assert.equal(passwordStrength("1234567").score, 0);
  assert.match(passwordStrength("abc").hint, /at least 8 characters \(3 so far\)/);
  // 7 accented letters are 14 bytes but still 7 characters, like Rust.
  assert.equal(charCount("ééééééé"), 7);
  assert.equal(passwordStrength("ééééééé").ok, false);
  assert.equal(passwordStrength("éééééééé").ok, true);
  assert.match(passwordStrength("abcd", 12).hint, /at least 12/);
});

test("length and variety raise the score", () => {
  assert.equal(passwordStrength("kq7wmzpx").score, 1);
  assert.equal(passwordStrength("kq7wmzpxrtvb").score, 2);
  assert.equal(passwordStrength("kq7wmzpxrtvbnlsd").score, 3);
  assert.equal(passwordStrength("Kq7wmzpx-rtvbnlsd").score, 4);
  assert.equal(passwordStrength("correct horse battery staple").score, 4);
});

test("obvious patterns and common words stay weak", () => {
  for (const pw of ["12345678", "abcdefgh", "aaaaaaaaaaaa", "password123", "Qwerty12345!"]) {
    const r = passwordStrength(pw);
    assert.equal(r.ok, true, pw);
    assert.equal(r.score, 1, pw);
  }
});

test("every result has a label and a hint", () => {
  for (const pw of ["", "x", "longer password", "Tr0ub4dor&3 extra words"]) {
    const r = passwordStrength(pw);
    assert.ok(r.label && r.hint, pw);
    assert.ok(r.score >= 0 && r.score <= 4);
  }
});

test("change-password form checks", () => {
  assert.match(checkNewPassword("", "longenough", "longenough"), /current password/);
  assert.match(checkNewPassword("old", "short", "short"), /at least 8/);
  assert.equal(checkNewPassword("old", "short", "short", 4), "", "the minimum comes from Rust");
  assert.match(checkNewPassword("old", "longenough", "longenougH"), /don't match/);
  assert.match(checkNewPassword("longenough", "longenough", "longenough"), /same as the current/);
  assert.equal(checkNewPassword("old", "longenough", "longenough"), "");
});
