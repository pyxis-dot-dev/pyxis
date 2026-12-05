// Rubber-band ("marquee") selection: the pure maths.
//
// You press the mouse on empty space in the file list and drag: a rectangle
// follows the pointer and every item it touches gets selected. This module
// has NO DOM (Node tests it in ui-test/marquee.test.mjs); rubberband.js
// handles the mouse and draws the rectangle.
//
// All rectangles here are plain objects { left, top, right, bottom } in
// coordinates relative to the file list's own top-left corner (rubberband.js
// converts). Those don't change when the page scrolls or when something
// above the list grows, so the item positions only have to be measured once,
// when the drag starts, and the rectangle still lines up after auto-scrolling.

/** The rectangle spanned by two corner points, whichever way you dragged. */
export function rectFromPoints(a, b) {
  return {
    left: Math.min(a.x, b.x),
    top: Math.min(a.y, b.y),
    right: Math.max(a.x, b.x),
    bottom: Math.max(a.y, b.y),
  };
}

/** Do two rectangles overlap? Touching edges count ("the items it touches"). */
export const intersects = (a, b) =>
  a.left <= b.right && a.right >= b.left && a.top <= b.bottom && a.bottom >= b.top;

/**
 * Prepares measured items for fast hit-testing. `items` = [{ key, rect }].
 *
 * Why: a folder may hold thousands of files, and the pointer moves ~60
 * times a second. Checking every item each time is wasteful. Instead we sort
 * the items by their top edge (in a grid or list they are already nearly in
 * that order) and remember, for each position, the lowest bottom edge seen
 * so far ("prefix maximum"). Then hitTest() can skip, with two binary
 * searches, every item that is entirely above or entirely below the band,
 * and only looks at the rows the band actually covers.
 */
export function prepareHits(items) {
  const sorted = [...items].sort((a, b) => a.rect.top - b.rect.top);
  const maxBottom = new Array(sorted.length);
  let max = -Infinity;
  for (let i = 0; i < sorted.length; i++) {
    max = Math.max(max, sorted[i].rect.bottom);
    maxBottom[i] = max;
  }
  return { sorted, maxBottom };
}

/** The first index in [0, n) where `test(i)` is true (test is monotone). */
function firstWhere(n, test) {
  let lo = 0;
  let hi = n;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (test(mid)) hi = mid;
    else lo = mid + 1;
  }
  return lo;
}

/** The keys of every prepared item the band touches, in top-to-bottom order. */
export function hitTest(prepared, band) {
  const { sorted, maxBottom } = prepared;
  // Items before `start` all end above the band (their prefix max is above).
  const start = firstWhere(sorted.length, (i) => maxBottom[i] >= band.top);
  // Items from `end` on all start below the band.
  const end = firstWhere(sorted.length, (i) => sorted[i].rect.top > band.bottom);
  const keys = [];
  for (let i = start; i < end; i++) {
    if (intersects(sorted[i].rect, band)) keys.push(sorted[i].key);
  }
  return keys;
}

/**
 * The selection while the band is drawn. `base` = what was selected when
 * the drag started, `hits` = keys the band touches now, `mode`:
 *   "replace"  plain drag: only what the band touches
 *   "add"      Ctrl/⌘ held: the old selection plus what the band touches
 *   "toggle"   Shift held: what the band touches flips (selected items
 *              inside the band are unselected, the others are added)
 * Because we always start again from `base`, shrinking the band gives back
 * exactly what it covered before. Returns a NEW Set.
 */
export function combineSelection(base, hits, mode = "replace") {
  if (mode === "replace") return new Set(hits);
  const next = new Set(base);
  for (const key of hits) {
    if (mode === "toggle" && base.has(key)) next.delete(key);
    else next.add(key);
  }
  return next;
}

/** Which mode the modifier keys pick (see combineSelection). */
export function bandMode({ ctrlKey = false, metaKey = false, shiftKey = false } = {}) {
  if (shiftKey) return "toggle";
  if (ctrlKey || metaKey) return "add";
  return "replace";
}

/**
 * How far to auto-scroll per animation frame when the pointer is near (or
 * past) the top or bottom edge of the visible area [start, end]. Inside the
 * `edge` zone the speed grows the closer you get; past the edge it is
 * `max`. Returns pixels (negative = up), 0 when not near an edge.
 */
export function autoScrollStep(pos, start, end, edge = 48, max = 28) {
  if (end - start <= edge * 2) edge = Math.max(1, (end - start) / 4); // tiny window
  if (pos < start + edge) {
    const depth = Math.min(1, (start + edge - pos) / edge);
    return -Math.ceil(depth * max);
  }
  if (pos > end - edge) {
    const depth = Math.min(1, (pos - (end - edge)) / edge);
    return Math.ceil(depth * max);
  }
  return 0;
}

/** Has the pointer moved far enough from where it was pressed to be a drag? */
export const movedEnough = (a, b, threshold = 5) => Math.abs(a.x - b.x) > threshold || Math.abs(a.y - b.y) > threshold;
