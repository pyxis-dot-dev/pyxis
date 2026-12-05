// Node tests for ui/diag.js (the freeze log). Run: node --test crates/pyxis-app/ui-test/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { BURST, MAX, bursts, describeTarget, formatLog, lagNotes, pushEntry, safeError, stallMs, waitMark } from "../ui/diag.js";

test("the log keeps only the newest lines", () => {
  let list = [];
  for (let i = 0; i < MAX + 5; i++) list = pushEntry(list, { t: i, m: `step ${i}` });
  assert.equal(list.length, MAX);
  assert.equal(list[0].m, "step 5");
  assert.equal(list.at(-1).m, `step ${MAX + 4}`);
});

test("a late timer counts as a stuck thread only past the threshold", () => {
  assert.equal(stallMs(0, 250), 0);
  assert.equal(stallMs(0, 1000), 0);
  assert.equal(stallMs(0, 1250), 1000);
  assert.equal(stallMs(1000, 6250), 5000);
});

test("a waiting Rust call is logged at 3 s, 10 s, 30 s and 2 min, once each", () => {
  assert.equal(waitMark(2999), 0);
  assert.equal(waitMark(3000), 3000);
  assert.equal(waitMark(9000, 3000), 0);
  assert.equal(waitMark(31000, 3000), 30000);
  assert.equal(waitMark(31000, 30000), 0);
});

test("main-thread delays are logged only when big", () => {
  assert.deepEqual(lagNotes({ worstMs: 120, waitingMs: 0 }), []);
  assert.deepEqual(lagNotes({ worstMs: 4200, waitingMs: 0 }), ["main thread delayed 4200ms"]);
  assert.deepEqual(lagNotes({ worstMs: 0, waitingMs: 6000 }), ["main thread not answering for 6000ms"]);
  assert.deepEqual(lagNotes(null), []);
  assert.deepEqual(lagNotes({ worstMs: 900, waitingMs: 0, events: ["app paused", "background lock took 12ms"] }), [
    "app paused",
    "background lock took 12ms",
    "main thread delayed 900ms",
  ]);
});

test("observer counters are logged only when they burst, then reset", () => {
  const map = new Map([["dialog observer", 3], ["thumb observer entries", BURST + 1]]);
  assert.deepEqual(bursts(map), [`thumb observer entries ${BURST + 1}/s`]);
  assert.equal(map.size, 0);
});

test("targets name buttons by id, never a file", () => {
  const node = (attrs, parent = null) => ({
    ...attrs,
    closest(sel) {
      for (let n = this; n; n = n.parent) {
        if (sel === "[id]" && n.id) return n;
        if (sel === "[data-key]" && n.key) return n;
        if (sel === "button" && n.tagName === "BUTTON") return n;
      }
      return null;
    },
    parent,
  });
  const close = node({ tagName: "BUTTON", id: "settings-close" });
  assert.equal(describeTarget(node({ tagName: "SPAN" }, close)), "#settings-close");
  const card = node({ tagName: "DIV", key: "f:secret-name.jpg", id: "" }, node({ tagName: "DIV", id: "grid" }));
  assert.equal(describeTarget(node({ tagName: "IMG" }, card)), "item");
  assert.equal(describeTarget(null), "?");
});

test("the text form has one line per step", () => {
  assert.equal(formatLog([]), "Nothing recorded yet.");
  const text = formatLog([
    { t: 0, wall: Date.UTC(2026, 0, 1, 10, 0, 0, 5), m: "open #settings-dialog" },
    { t: 1, wall: Date.UTC(2026, 0, 1, 10, 0, 1, 0), m: "close #settings-dialog" },
  ]);
  assert.equal(text, "10:00:00.005 open #settings-dialog\n10:00:01.000 close #settings-dialog");
});

test("error text never keeps a file name, a path or a password", () => {
  const leaked = [
    safeError("ENOENT: no such file /vaults/family.pyxis"),
    safeError("Cannot read \"holiday.png\" at /home/u/photos/holiday.png"),
    safeError("password is \"hunter2\""),
    safeError("Failed to open C:\\Users\\someone\\Desktop\\tax.pdf"),
    safeError("fetch file://secret/notes.txt failed"),
    safeError("cannot decode IMG_2041.cr2 (beach-trip.heif)"),
  ].join("\n");
  for (const secret of ["family.pyxis", "holiday.png", "hunter2", "tax.pdf", "/vaults/", "/home/u/", "C:\\Users", "notes.txt", "IMG_2041", "beach-trip"]) {
    assert.equal(leaked.includes(secret), false, secret);
  }
  assert.equal(safeError(""), "error");
});

test("an in-flight marker round-trips and names the step a frozen run was in", async () => {
  const { flightText, parseFlight, hungNote } = await import("../ui/diag.js");
  const t = Date.UTC(2026, 10, 15, 21, 41, 13, 532);
  const text = flightText({ n: "click item", t });
  assert.equal(text, `click item ${t}`);
  assert.deepEqual(parseFlight(text), { n: "click item", t });
  assert.equal(hungNote(text), "previous run hung in click item since 21:41:13.532");
  assert.equal(hungNote(""), "");
  assert.equal(hungNote(null), "");
});

test("a long task is blamed on the step it ran, never on a later one", async () => {
  const { stepFor } = await import("../ui/diag.js");
  const steps = [
    { n: "down item", at: 100 },
    { n: "long-press item", at: 1000 },
    { n: "invoke lock", at: 15400 },
  ];
  assert.equal(stepFor(steps, 999, 14300), "long-press item");
  assert.equal(stepFor(steps, 1001, 14300), "long-press item"); // marked just before the task began
  assert.equal(stepFor(steps, 200, 500), "down item");
  assert.equal(stepFor([], 0, 1), "");
});

test("a gap across a hidden or frozen page is a pause, not a stuck thread", async () => {
  const { stallText } = await import("../ui/diag.js");
  assert.equal(stallText(2400, true), "stuck 2400ms");
  // e.g. freeze at 22:15:50, resume at 23:30:32: not "stuck 4482171ms".
  assert.equal(stallText(4482171, false), "timers paused 4482171ms (hidden)");
});

// A window stub that counts what the log does with it.
function stubWindow(stored = {}) {
  const calls = { listen: 0, timers: 0, writes: 0 };
  const map = new Map(Object.entries(stored));
  const target = { addEventListener: () => calls.listen++ };
  const win = {
    ...target,
    document: { ...target, visibilityState: "visible", querySelectorAll: () => [] },
    navigator: { userAgent: "" },
    history: { pushState() {}, back() {} },
    performance: { now: () => 0 },
    setInterval: () => calls.timers++,
    setTimeout: () => 0,
    MutationObserver: class { observe() {} },
    PerformanceObserver: class { observe() {} },
    localStorage: {
      getItem: (k) => (map.has(k) ? map.get(k) : null),
      setItem: (k, v) => { calls.writes++; map.set(k, String(v)); },
      removeItem: (k) => map.delete(k),
    },
  };
  return { win, calls, map };
}

test("off by default: nothing is listened to, timed or stored", async () => {
  const diag = await import("../ui/diag.js");
  const { win, calls, map } = stubWindow({ "pyxis-diag": JSON.stringify([{ t: 1, m: "old" }]) });
  assert.equal(diag.diagEnabled(win), false);
  diag.startDiag(win);
  diag.note("click item");
  diag.countDiag("thumbs started");
  diag.diagStep("long-press item");
  assert.deepEqual(calls, { listen: 0, timers: 0, writes: 0 });
  assert.equal(diag.diagActive(), false);
  assert.equal(map.get("pyxis-diag"), JSON.stringify([{ t: 1, m: "old" }])); // untouched, not read
});

test("switched on it records; switched off it stops and deletes the stored log", async () => {
  const diag = await import("../ui/diag.js");
  const { win, calls, map } = stubWindow();
  diag.setDiagEnabled(true, win);
  assert.equal(map.get(diag.ENABLED_KEY), "1");
  assert.equal(diag.diagActive(), true);
  assert.ok(calls.listen > 0 && calls.timers > 0);
  diag.note("open #settings-dialog");
  assert.match(diag.diagText(), /open #settings-dialog/);
  assert.match(map.get("pyxis-diag"), /open #settings-dialog/);
  diag.setDiagEnabled(false, win);
  assert.equal(diag.diagActive(), false);
  for (const key of [diag.ENABLED_KEY, "pyxis-diag", "pyxis-diag-alive", "pyxis-diag-flight"]) assert.equal(map.has(key), false, key);
  const writes = calls.writes;
  diag.note("click item");
  assert.equal(calls.writes, writes);
  assert.equal(diag.diagText(), "Nothing recorded yet.");
});
