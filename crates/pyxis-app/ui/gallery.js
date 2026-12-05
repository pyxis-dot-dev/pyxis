// The phone-gallery rules of the viewer, as small pure functions so Node can
// test them (ui-test/gallery.test.mjs). viewer.js does the DOM work.
//
// Why this exists: every picture is decrypted by Rust on request, and the
// webview is told not to keep a copy (`Cache-Control: no-store`). Setting
// the same URL on a second <img> therefore decrypts the file AGAIN. So the
// viewer keeps a few loaded <img> elements (the current picture and its
// neighbours) and moves those around instead of re-pointing a fixed pair
// of layers at new URLs. Swiping to a neighbour is then instant, and far
// pictures are dropped so memory stays bounded.

import { swipeStep } from "./touch.js";

/** Pictures kept ready ahead, in the direction you are going... */
export const AHEAD = 2;
/** ...and behind. */
export const BEHIND = 1;
/** Gap between two pictures while dragging (px). */
export const SLIDE_GAP_PX = 24;
/** A drag past this share of the width moves on, even when slow. */
export const SETTLE_SHARE = 0.35;
/** How far a drag goes past the first or last picture (share of the finger). */
export const EDGE_RESISTANCE = 0.35;
/** A finger must move this far (px) before a drag picks its direction. */
export const AXIS_SLOP_PX = 10;
/** A drag down past this share of the height closes the viewer. */
export const CLOSE_SHARE = 0.25;

/**
 * Which pictures to keep loaded, most wanted first: the current one, then
 * the next ones in the direction of travel (`dir` +1 or -1), then the one
 * behind. Only images (videos load when opened). Returns list indexes.
 * `kindAt(i)` gives the kind of list item i ("image", "video", ...), so a
 * folder of 10,000 files is never copied just to look at five of them.
 */
export function wantedIndexes(n, kindAt, index, dir = 1, ahead = AHEAD, behind = BEHIND) {
  if (!Number.isInteger(n) || !Number.isInteger(index) || index < 0 || index >= n) return [];
  const step = dir < 0 ? -1 : 1;
  const out = [index];
  const add = (i) => {
    if (i >= 0 && i < n && kindAt(i) === "image" && !out.includes(i)) out.push(i);
  };
  for (let k = 1; k <= ahead; k++) {
    add(index + step * k);
    if (k <= behind) add(index - step * k);
  }
  for (let k = ahead + 1; k <= behind; k++) add(index - step * k);
  if (kindAt(index) !== "image") out.shift();
  return out;
}

/** The finger's sideways offset, slowed down where there is no picture. */
export function dragOffset(dx, canPrev, canNext) {
  if (!Number.isFinite(dx)) return 0;
  if ((dx > 0 && !canPrev) || (dx < 0 && !canNext)) return dx * EDGE_RESISTANCE;
  return dx;
}

/** "x" (sideways), "y" (up/down) or null (not moved far enough yet). */
export function dragAxis(dx, dy, slop = AXIS_SLOP_PX) {
  if (!Number.isFinite(dx) || !Number.isFinite(dy)) return null;
  if (Math.hypot(dx, dy) < slop) return null;
  return Math.abs(dx) >= Math.abs(dy) ? "x" : "y";
}

/**
 * Where a sideways drag settles when the finger lifts: +1 (next), -1
 * (previous) or 0 (back to the current picture). A quick flick counts
 * (touch.js swipeStep), and so does a slow drag past SETTLE_SHARE.
 */
export function settleStep(dx, dy, ms, width) {
  if (!Number.isFinite(dx) || !Number.isFinite(dy)) return 0;
  const flick = swipeStep(dx, dy, ms);
  if (flick) return flick;
  if (!(width > 0)) return 0;
  if (Math.abs(dy) > Math.abs(dx)) return 0;
  if (Math.abs(dx) < width * SETTLE_SHARE) return 0;
  return dx < 0 ? 1 : -1;
}

/** A finished drag down that should close the viewer (slow but far). */
export function dragClosed(dy, height) {
  return Number.isFinite(dy) && height > 0 && dy >= height * CLOSE_SHARE;
}

/** How dark the backdrop stays while a picture is dragged down (1 = fully). */
export function backdropFor(dy, height) {
  if (!Number.isFinite(dy) || !(height > 0) || dy <= 0) return 1;
  return Math.max(0.35, 1 - dy / height);
}
