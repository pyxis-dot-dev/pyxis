// Static check that lockVault closes every open <dialog> and clears the
// sensitive fields the security review flagged (H8). lockVault itself needs
// a full DOM + Tauri mock to run; the existing node tests don't boot main.js
// that way, so we assert the source instead.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const main = readFileSync(new URL("../ui/main.js", import.meta.url), "utf8");

test("lockVault closes every open dialog and clears shared-file fields", () => {
  const start = main.indexOf("async function lockVault");
  assert.ok(start >= 0, "lockVault is defined");
  // Take the function body up to the next top-level function/const after it.
  const after = main.slice(start);
  const endMatch = after.slice(1).search(/\n(?:async function |function |const |\$\()/);
  const body = endMatch < 0 ? after : after.slice(0, endMatch + 1);

  assert.match(body, /querySelectorAll\([\"']dialog\[open\][\"']\)/);
  assert.match(body, /shared-folder/);
  assert.match(body, /replaceChildren\(\)/);
});
