// Unit tests for the pure slideshow logic. Run: node --test crates/pyxis-app/ui-test/
import test from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_SETTINGS,
  Playlist,
  SlideTimer,
  shuffleInPlace,
  stepInterval,
  validateSettings,
} from "../ui/slideshow.js";

const items = (n) => Array.from({ length: n }, (_, i) => ({ id: `id${i}`, name: `img${i}.jpg` }));
const ids = (list) => list.map((x) => x.id);

/** A predictable random number generator (mulberry32) for repeatable tests. */
function seeded(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Plays a whole round: current() plus next() until null. */
function playAll(playlist, limit = 1000) {
  const seen = [playlist.current()];
  for (let i = 0; i < limit; i++) {
    const next = playlist.next();
    if (!next) break;
    seen.push(next);
  }
  return seen;
}

test("sequential plays everything once, in order, then stops", () => {
  const p = new Playlist(items(5));
  assert.deepEqual(ids(playAll(p)), ["id0", "id1", "id2", "id3", "id4"]);
  assert.equal(p.ended, true);
});

test("sequential starting from the current image wraps around once", () => {
  const p = new Playlist(items(5), { startId: "id3" });
  assert.deepEqual(ids(playAll(p)), ["id3", "id4", "id0", "id1", "id2"]);
});

test("unknown start id starts at the beginning", () => {
  const p = new Playlist(items(3), { startId: "nope" });
  assert.equal(p.current().id, "id0");
});

test("loop keeps going past the end", () => {
  const p = new Playlist(items(3), { loop: true });
  const seen = [p.current()];
  for (let i = 0; i < 7; i++) seen.push(p.next());
  assert.deepEqual(ids(seen), ["id0", "id1", "id2", "id0", "id1", "id2", "id0", "id1"]);
  assert.equal(p.ended, false);
});

test("shuffle covers every image exactly once per round", () => {
  for (let seed = 1; seed <= 50; seed++) {
    const p = new Playlist(items(20), { order: "shuffle", rng: seeded(seed) });
    const seen = ids(playAll(p));
    assert.equal(seen.length, 20);
    assert.equal(new Set(seen).size, 20, "no repeats within a round");
  }
});

test("shuffle actually shuffles, and starts with the chosen image", () => {
  const p = new Playlist(items(20), { order: "shuffle", rng: seeded(7), startId: "id13" });
  const seen = ids(playAll(p));
  assert.equal(seen[0], "id13");
  assert.notDeepEqual(seen, ids(items(20)));
});

test("shuffle without a start id does not always start with the first image", () => {
  const firsts = new Set();
  for (let seed = 1; seed <= 30; seed++) {
    firsts.add(new Playlist(items(10), { order: "shuffle", rng: seeded(seed) }).current().id);
  }
  assert.ok(firsts.size > 3, `first images: ${[...firsts]}`);
});

test("looping shuffle: every round is complete and rounds never repeat back-to-back", () => {
  for (let seed = 1; seed <= 30; seed++) {
    const p = new Playlist(items(6), { order: "shuffle", loop: true, rng: seeded(seed) });
    const seen = [p.current()];
    for (let i = 0; i < 6 * 5 - 1; i++) seen.push(p.next());
    const all = ids(seen);
    for (let r = 0; r < 5; r++) {
      assert.equal(new Set(all.slice(r * 6, r * 6 + 6)).size, 6, `round ${r} complete`);
    }
    for (let i = 1; i < all.length; i++) assert.notEqual(all[i], all[i - 1], "no back-to-back repeat");
  }
});

test("failed images are skipped, now and in later rounds", () => {
  const p = new Playlist(items(5), { loop: true });
  p.markFailed("id1");
  p.markFailed("id3");
  const seen = [p.current()];
  for (let i = 0; i < 5; i++) seen.push(p.next());
  assert.deepEqual(ids(seen), ["id0", "id2", "id4", "id0", "id2", "id4"]);
});

test("a failed first image is skipped with skipFailed()", () => {
  const p = new Playlist(items(3));
  p.markFailed("id0");
  assert.equal(p.skipFailed().id, "id1");
});

test("everything failing ends the show instead of looping forever", () => {
  const p = new Playlist(items(3), { loop: true });
  for (const it of items(3)) p.markFailed(it.id);
  assert.equal(p.hasPlayable(), false);
  assert.equal(p.next(), null);
  assert.equal(p.ended, true);
});

test("empty playlist is handled", () => {
  const p = new Playlist([]);
  assert.equal(p.current(), null);
  assert.equal(p.next(), null);
  assert.equal(p.length, 0);
});

test("prev goes back, stops at the start unless looping", () => {
  const p = new Playlist(items(3));
  p.next();
  p.next();
  assert.equal(p.prev().id, "id1");
  assert.equal(p.prev().id, "id0");
  assert.equal(p.prev().id, "id0"); // no wrap
  const q = new Playlist(items(3), { loop: true });
  assert.equal(q.prev().id, "id2"); // wraps
});

test("position counter is 1-based", () => {
  const p = new Playlist(items(4));
  assert.equal(p.position, 1);
  p.next();
  assert.equal(p.position, 2);
});

test("Fisher-Yates is a permutation and roughly uniform", () => {
  const counts = new Map();
  const rng = seeded(42);
  for (let i = 0; i < 6000; i++) {
    const key = shuffleInPlace([1, 2, 3], rng).join("");
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  assert.equal(counts.size, 6); // all 6 orders appear
  for (const c of counts.values()) assert.ok(c > 850 && c < 1150, `count ${c}`);
});

test("settings validation clamps, fixes and drops junk", () => {
  assert.deepEqual(validateSettings(null), { ...DEFAULT_SETTINGS });
  assert.deepEqual(validateSettings("garbage"), { ...DEFAULT_SETTINGS });
  const s = validateSettings({
    interval: 999,
    order: "random",
    loop: "yes",
    transitionMs: -5,
    fit: "fill",
    recursive: false,
    caption: "path",
    evil: "<script>",
  });
  assert.equal(s.interval, 120);
  assert.equal(s.order, "sequential");
  assert.equal(s.loop, false);
  assert.equal(s.transitionMs, 0);
  assert.equal(s.fit, "fill");
  assert.equal(s.recursive, false);
  assert.equal(s.caption, "path");
  assert.equal("evil" in s, false);
  assert.equal(validateSettings({ interval: 0 }).interval, 1);
  assert.equal(validateSettings({ interval: "7" }).interval, 7);
  assert.equal(validateSettings({ interval: NaN }).interval, 5);
  assert.equal(DEFAULT_SETTINGS.recursive, true, "recursive is on by default");
});

test("speed steps", () => {
  assert.equal(stepInterval(5, +1), 8);
  assert.equal(stepInterval(5, -1), 3);
  assert.equal(stepInterval(1, -1), 1);
  assert.equal(stepInterval(120, +1), 120);
  assert.equal(stepInterval(4, -1), 3);
});

test("timer: waits for the image, runs, pauses, resumes", () => {
  const t = new SlideTimer(1000);
  t.start();
  assert.equal(t.due(5000), false, "not due while the image is loading");
  t.shown(0);
  assert.equal(t.progress(500), 0.5);
  assert.equal(t.due(999), false);
  t.pause(600);
  assert.equal(t.due(10_000), false, "paused never becomes due");
  assert.equal(t.progress(10_000), 0.6);
  t.resume(20_000);
  assert.equal(t.due(20_399), false);
  assert.equal(t.due(20_400), true);
  t.wait();
  assert.equal(t.due(30_000), false);
  t.shown(30_000);
  assert.equal(t.due(31_000), true);
  t.stop();
  assert.equal(t.playing, false);
  assert.equal(t.progress(40_000), 0);
});

test("timer: an image shown while paused stays paused", () => {
  const t = new SlideTimer(1000);
  t.start();
  t.pause(0);
  t.shown(10);
  assert.equal(t.state, "paused");
  assert.equal(t.due(5000), false);
  t.resume(5000);
  assert.equal(t.due(6000), true);
});

test("timer: speed change keeps elapsed time", () => {
  const t = new SlideTimer(10_000);
  t.start();
  t.shown(0);
  t.setInterval(2000);
  assert.equal(t.due(1999), false);
  assert.equal(t.due(2000), true);
});
