// Colour contrast of the theme, checked from style.css itself.
// WCAG 2.x: text needs 4.5:1 (AA), the edges of controls ("non-text") 3:1.
// If someone changes a colour in style.css so that a pair fails, this test
// says which one. Run: node --test crates/pyxis-app/ui-test/*.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const css = readFileSync(new URL("../ui/style.css", import.meta.url), "utf8");

/** Every `--name: #rrggbb;` in style.css (a later definition wins, like CSS). */
function tokens(source) {
  const out = {};
  for (const m of source.matchAll(/(--[a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{6})\b/g)) out[m[1]] = m[2];
  return out;
}

/** WCAG relative luminance of "#rrggbb". */
function luminance(hex) {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/** Contrast ratio between two colours, 1..21. */
export function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

const t = tokens(css);

test("the maths matches the WCAG examples", () => {
  assert.equal(Math.round(contrast("#000000", "#ffffff") * 100) / 100, 21);
  assert.equal(contrast("#777777", "#777777"), 1);
});

test("every token the checks need is defined", () => {
  for (const name of ["--bg", "--panel", "--panel-2", "--text", "--muted", "--accent", "--danger",
    "--control-line", "--selected-bg", "--on-accent", "--scroll-thumb"]) {
    assert.ok(t[name], `${name} missing from style.css`);
  }
});

test("text colours pass AA (4.5:1) on every background they sit on", () => {
  const pairs = [
    ["--text", "--bg"], ["--text", "--panel"], ["--text", "--panel-2"], ["--text", "--selected-bg"],
    ["--muted", "--bg"], ["--muted", "--panel"], ["--muted", "--panel-2"], ["--muted", "--selected-bg"],
    ["--accent", "--bg"], ["--accent", "--panel"], ["--accent", "--selected-bg"],
    ["--danger", "--bg"], ["--danger", "--panel"],
    ["--on-accent", "--accent"],
  ];
  for (const [fg, bg] of pairs) {
    const r = contrast(t[fg], t[bg]);
    assert.ok(r >= 4.5, `${fg} on ${bg} is ${r.toFixed(2)}:1, needs 4.5`);
  }
});

test("control edges pass the 3:1 non-text rule (M13)", () => {
  for (const bg of ["--bg", "--panel", "--panel-2", "--selected-bg"]) {
    const r = contrast(t["--control-line"], t[bg]);
    assert.ok(r >= 3, `--control-line on ${bg} is ${r.toFixed(2)}:1, needs 3`);
  }
  // The focus ring and the scrollbar thumb as well.
  assert.ok(contrast(t["--accent"], t["--bg"]) >= 3, "focus ring on bg");
  assert.ok(contrast(t["--accent"], t["--selected-bg"]) >= 3, "focus ring on a selected card");
  assert.ok(contrast(t["--scroll-thumb"], t["--bg"]) >= 3, "scrollbar thumb");
});

test("controls use the strong edge, not the decorative one", () => {
  // The polish section sets --control-line on inputs, selects and buttons.
  assert.match(css, /select, button \{\s*border-color: var\(--control-line\);/);
  assert.match(css, /input\[type="checkbox"\], input\[type="radio"\] \{[^}]*border: 1\.5px solid var\(--control-line\)/);
});

test("reduced motion switches every animation and transition off", () => {
  const block = css.slice(css.lastIndexOf("@media (prefers-reduced-motion: reduce)"));
  assert.match(block, /animation-duration: 0\.01ms !important/);
  assert.match(block, /transition-duration: 0s !important/);
  assert.match(block, /\.spinner \{ animation: none !important/);
});
