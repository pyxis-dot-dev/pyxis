// Slideshow logic: settings, the playlist and the timer.
//
// Like tree.js this is a "pure" module (no DOM), so all of the fiddly rules
// (shuffle without repeats, looping, skipping broken images, the timer) are
// unit-tested in ../ui-test/slideshow.test.mjs with plain Node.

/** Interval choices for the quick buttons and for the −/+ speed controls. */
export const INTERVAL_STEPS = [1, 2, 3, 5, 8, 10, 15, 20, 30, 45, 60, 90, 120];

/** Default settings. Everything here is harmless to store in localStorage. */
export const DEFAULT_SETTINGS = Object.freeze({
  interval: 5, // seconds per image, 1..120
  order: "sequential", // "sequential" | "shuffle"
  loop: false, // start again after the last image
  transition: "crossfade", // "none" | "crossfade"
  transitionMs: 600, // crossfade duration, 0..3000
  fit: "fit", // "fit" (whole image visible) | "fill" (cover the screen)
  recursive: true, // include images in all sub-folders
  startFrom: "current", // "current" | "beginning" (when started from the viewer)
  caption: "name", // "name" | "path" | "none"
  showProgress: true, // thin timer bar at the top
  pauseOnBlur: false, // pause while the window is in the background
  pauseOnNavigate: false, // pressing next/prev pauses instead of restarting the timer
});

const pick = (value, allowed, fallback) => (allowed.includes(value) ? value : fallback);
const bool = (value, fallback) => (typeof value === "boolean" ? value : fallback);
function number(value, min, max, fallback) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.round(n)));
}

/**
 * Turns anything (e.g. JSON from localStorage that may be old, edited or
 * broken) into valid settings: unknown keys are dropped, missing or invalid
 * values fall back to the defaults, numbers are clamped to their range.
 */
export function validateSettings(raw) {
  const s = raw && typeof raw === "object" ? raw : {};
  const d = DEFAULT_SETTINGS;
  return {
    interval: number(s.interval, 1, 120, d.interval),
    order: pick(s.order, ["sequential", "shuffle"], d.order),
    loop: bool(s.loop, d.loop),
    transition: pick(s.transition, ["none", "crossfade"], d.transition),
    transitionMs: number(s.transitionMs, 0, 3000, d.transitionMs),
    fit: pick(s.fit, ["fit", "fill"], d.fit),
    recursive: bool(s.recursive, d.recursive),
    startFrom: pick(s.startFrom, ["current", "beginning"], d.startFrom),
    caption: pick(s.caption, ["name", "path", "none"], d.caption),
    showProgress: bool(s.showProgress, d.showProgress),
    pauseOnBlur: bool(s.pauseOnBlur, d.pauseOnBlur),
    pauseOnNavigate: bool(s.pauseOnNavigate, d.pauseOnNavigate),
  };
}

/** The next slower (+1) or faster (−1) interval from INTERVAL_STEPS. */
export function stepInterval(current, direction) {
  if (direction > 0) return INTERVAL_STEPS.find((s) => s > current) ?? 120;
  return [...INTERVAL_STEPS].reverse().find((s) => s < current) ?? 1;
}

/**
 * Fisher–Yates shuffle (in place). Every order is equally likely, which is
 * NOT true for the popular `array.sort(() => Math.random() - 0.5)` trick.
 * `rng` returns a number in [0, 1); tests pass a predictable one.
 */
export function shuffleInPlace(array, rng = Math.random) {
  for (let i = array.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1)); // 0 <= j <= i
    [array[i], array[j]] = [array[j], array[i]];
  }
  return array;
}

/**
 * The order in which a slideshow shows its items.
 *
 * Every "round" shows each item exactly once:
 *   sequential: in the given order, starting at `startId` and wrapping
 *               around, so starting at image 5 of 10 shows 5..10, then 1..4;
 *   shuffle:    a fresh random order per round, starting with `startId`.
 * After a round: stop, or (with `loop`) start a new round. A new shuffled
 * round never begins with the image that just ended the previous one.
 *
 * Items that failed to load are remembered and skipped from then on.
 */
export class Playlist {
  constructor(items, { order = "sequential", loop = false, startId = null, rng = Math.random } = {}) {
    this.items = [...items];
    this.order = order;
    this.loop = loop;
    this.rng = rng;
    this.failed = new Set();
    this.ended = false;
    this.round = 0;
    // -1 when there's no start id (or it isn't in the list): start at the top.
    const start = this.items.findIndex((it) => it.id === startId);
    this.sequence = this.#makeRound(start);
    this.pos = 0;
  }

  #makeRound(startIndex, avoidFirstId = null) {
    if (this.order === "shuffle") {
      const seq = shuffleInPlace([...this.items], this.rng);
      if (this.round === 0 && startIndex >= 0) {
        // Put the chosen start image first.
        const at = seq.indexOf(this.items[startIndex]);
        [seq[0], seq[at]] = [seq[at], seq[0]];
      } else if (avoidFirstId !== null && seq.length > 1 && seq[0].id === avoidFirstId) {
        [seq[0], seq[1]] = [seq[1], seq[0]]; // no back-to-back repeat across rounds
      }
      return seq;
    }
    const s = Math.max(0, startIndex);
    return [...this.items.slice(s), ...this.items.slice(0, s)];
  }

  get length() {
    return this.items.length;
  }

  /** 1-based position in the current round, for a "3 / 120" counter. */
  get position() {
    return this.pos + 1;
  }

  current() {
    return this.sequence[this.pos] ?? null;
  }

  /** True while at least one item hasn't failed. */
  hasPlayable() {
    return this.items.some((it) => !this.failed.has(it.id));
  }

  markFailed(id) {
    this.failed.add(id);
  }

  /**
   * Moves to the next playable item and returns it, or returns `null` when
   * the show is over (end of the round without loop, or nothing playable).
   */
  next() {
    if (!this.hasPlayable()) {
      this.ended = true;
      return null;
    }
    // At most one full extra round of skipping is ever needed.
    for (let guard = 0; guard <= this.sequence.length * 2; guard++) {
      if (this.pos + 1 < this.sequence.length) {
        this.pos += 1;
      } else if (this.loop) {
        const last = this.current();
        this.round += 1;
        this.sequence = this.#makeRound(-1, last ? last.id : null);
        this.pos = 0;
      } else {
        this.ended = true;
        return null;
      }
      if (!this.failed.has(this.current().id)) return this.current();
    }
    this.ended = true;
    return null;
  }

  /** Moves back one playable item (wrapping only when looping). */
  prev() {
    this.ended = false;
    for (let step = 0; step < this.sequence.length; step++) {
      if (this.pos > 0) this.pos -= 1;
      else if (this.loop) this.pos = this.sequence.length - 1;
      else break;
      if (!this.failed.has(this.current().id)) return this.current();
    }
    return this.current();
  }

  /** Makes sure the current item is playable (e.g. the very first one failed). */
  skipFailed() {
    const cur = this.current();
    if (cur && !this.failed.has(cur.id)) return cur;
    return this.next();
  }
}

/**
 * The slideshow clock, as a tiny state machine with three states:
 *   "stopped" -> start() -> "waiting" (image loading) -> shown() -> "running"
 *   "running" <-> pause()/resume() <-> "paused"
 * The page calls `due(now)` a few times per second; when it says true, the
 * page moves to the next image and calls `wait()` until that image is shown.
 * Time is passed in (`now` in ms) instead of read from a clock, so tests can
 * fast-forward without actually waiting.
 */
export class SlideTimer {
  constructor(intervalMs) {
    this.intervalMs = intervalMs;
    this.state = "stopped";
    this.elapsed = 0; // ms of the current slide already shown (while paused)
    this.since = 0; // when "running" started
  }

  start() {
    this.state = "waiting";
    this.elapsed = 0;
  }

  /** The image for this slide is on screen: start counting from zero. */
  shown(now) {
    if (this.state === "stopped") return;
    this.elapsed = 0;
    this.since = now;
    if (this.state !== "paused") this.state = "running";
  }

  /** Waiting for the next image to load: the clock doesn't run meanwhile. */
  wait() {
    if (this.state === "running") this.state = "waiting";
    this.elapsed = 0;
  }

  pause(now) {
    if (this.state === "running") this.elapsed += now - this.since;
    if (this.state !== "stopped") this.state = "paused";
  }

  resume(now) {
    if (this.state !== "paused") return;
    this.since = now;
    this.state = "running";
  }

  stop() {
    this.state = "stopped";
    this.elapsed = 0;
  }

  get playing() {
    return this.state === "running" || this.state === "waiting";
  }

  /** Changing speed keeps the time already spent on this slide. */
  setInterval(ms) {
    this.intervalMs = ms;
  }

  shownFor(now) {
    return this.state === "running" ? this.elapsed + (now - this.since) : this.elapsed;
  }

  /** 0..1, for the progress bar. */
  progress(now) {
    if (this.state === "stopped" || this.state === "waiting") return 0;
    return Math.min(1, this.shownFor(now) / this.intervalMs);
  }

  due(now) {
    return this.state === "running" && this.shownFor(now) >= this.intervalMs;
  }
}
