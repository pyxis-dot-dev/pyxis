// The phone stylesheet must never touch the desktop page: every selector in
// ui/mobile.css starts with :root[data-platform="android"] (docs/MOBILE-UI.md).
// Run: node --test crates/pyxis-app/ui-test/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const PREFIX = ':root[data-platform="android"]';
const css = readFileSync(new URL("../ui/mobile.css", import.meta.url), "utf8");

/** The selector lists of every style rule (at-rules and keyframes skipped). */
function selectors(source) {
  const text = source.replace(/\/\*[\s\S]*?\*\//g, "");
  const found = [];
  let depth = 0;
  let start = 0;
  const stack = []; // what each open block is: "rule", "group" (@media) or "frames"
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "{") {
      const head = text.slice(start, i).trim();
      let kind = "rule";
      if (head.startsWith("@keyframes")) kind = "frames";
      else if (head.startsWith("@")) kind = "group";
      else if (stack.includes("frames")) kind = "frame-step";
      if (kind === "rule") found.push(head);
      stack.push(kind);
      depth++;
      start = i + 1;
    } else if (c === "}") {
      stack.pop();
      depth--;
      start = i + 1;
    } else if (c === ";" && stack[stack.length - 1] !== "group") {
      start = i + 1;
    }
  }
  assert.equal(depth, 0, "braces balance");
  return found;
}

/** Splits "a, b:not(c, d)" at the top-level commas only. */
function splitList(list) {
  const parts = [];
  let depth = 0;
  let from = 0;
  for (let i = 0; i < list.length; i++) {
    if (list[i] === "(") depth++;
    else if (list[i] === ")") depth--;
    else if (list[i] === "," && depth === 0) {
      parts.push(list.slice(from, i).trim());
      from = i + 1;
    }
  }
  parts.push(list.slice(from).trim());
  return parts;
}

test("every rule in mobile.css is for Android only", () => {
  const lists = selectors(css);
  assert.ok(lists.length > 100, `found ${lists.length} rules`);
  for (const list of lists) {
    for (const one of splitList(list)) {
      assert.ok(one.startsWith(PREFIX), `not Android-only: ${one}`);
    }
  }
});

test("the splitter keeps :not(a, b) together", () => {
  assert.deepEqual(splitList("x .a, x .b:not(#c, #d)"), ["x .a", "x .b:not(#c, #d)"]);
});

test("mobile.css has no imports, no remote URLs and no inline-script tricks", () => {
  assert.doesNotMatch(css, /@import/);
  assert.doesNotMatch(css, /url\(\s*["']?(https?:|data:|\/\/)/i);
  assert.doesNotMatch(css, /expression\(|javascript:/i);
});
