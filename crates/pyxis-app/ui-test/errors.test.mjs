// Tests for ui/errors.js (the page side of structured errors).
// Run: node --test crates/pyxis-app/ui-test/*.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { CODES, PyxisError, errorCode, toPyxisError } from "../ui/errors.js";

test("Rust's error object keeps its code, message, hint and detail", () => {
  const e = toPyxisError({ code: "disk-full", message: "The disk is full.", hint: "Free some space.", detail: "os error 28" });
  assert.ok(e instanceof PyxisError);
  assert.ok(e instanceof Error);
  assert.equal(e.code, "disk-full");
  assert.equal(e.detail, "os error 28");
  // String(e) and `${e}` read as one plain sentence pair, no code, no detail.
  assert.equal(String(e), "The disk is full. Free some space.");
  assert.equal(`Error: ${e}`, "Error: The disk is full. Free some space.");
});

test("plain strings and JS errors become 'other'", () => {
  const s = toPyxisError("The vault is locked.");
  assert.equal(s.code, "other");
  assert.equal(String(s), "The vault is locked.");
  const j = toPyxisError(new TypeError("x is undefined"));
  assert.equal(j.code, "other");
  assert.equal(j.message, "x is undefined");
  assert.equal(j.detail, "TypeError");
  assert.equal(errorCode(undefined), "other");
  assert.equal(toPyxisError(undefined).message, "Something went wrong.");
});

test("unknown codes fall back to 'other', known ones are stable", () => {
  assert.equal(toPyxisError({ code: "from-the-future", message: "Hm." }).code, "other");
  for (const code of ["wrong-password", "damaged", "unsupported-version", "disk-full", "permission-denied", "vault-locked", "vault-changed"]) {
    assert.ok(CODES.includes(code), code);
    assert.equal(errorCode({ code, message: "m" }), code);
  }
});

test("an existing PyxisError passes through unchanged", () => {
  const e = new PyxisError({ code: "busy", message: "Another task is still running." });
  assert.equal(toPyxisError(e), e);
});
