// Touch rules for the phone layout (Android), as small pure functions so
// Node can test them (ui-test/touch.test.mjs). browser.js and viewer.js
// listen to the pointer and ask these what a gesture means.
//
//   tap         on a folder, image or video: open it; while something is
//               selected ("selection mode"): select / unselect instead
//   long press  select / unselect (starts selection mode)
//   ⋯ button    the item's menu (what right-click opens on a computer)
//   swipe       in the viewer: next / previous image
//   pinch       in the viewer: zoom

/** How long a finger must rest on an item to select it (ms). */
export const LONG_PRESS_MS = 500;
/** A finger that moves further than this is scrolling, not pressing (px). */
export const MOVE_TOLERANCE_PX = 10;
/** A swipe must cover at least this far sideways (px)... */
export const SWIPE_MIN_PX = 50;
/** ...within this time (ms), and be clearly more sideways than up/down. */
export const SWIPE_MAX_MS = 800;

/** Distance between two points {x, y}. */
export const distance = (a, b) => Math.hypot(a.x - b.x, a.y - b.y);

/** True once a press has moved far enough to count as scrolling. */
export const movedTooFar = (start, now) => distance(start, now) > MOVE_TOLERANCE_PX;

/**
 * What a tap on an item does.
 * @param {{ selecting: boolean, openable: boolean }} s  selecting: something
 *   is selected; openable: a folder, image or video (has an "open" action)
 * @returns {"open" | "toggle"}
 */
export function tapAction({ selecting, openable }) {
  if (selecting || !openable) return "toggle";
  return "open";
}

/**
 * A finished swipe: +1 (finger moved left: next), -1 (moved right:
 * previous) or 0 (not a swipe).
 */
export function swipeStep(dx, dy, ms) {
  if (!(ms >= 0) || ms > SWIPE_MAX_MS) return 0;
  if (!Number.isFinite(dx) || !Number.isFinite(dy)) return 0;
  if (Math.abs(dx) < SWIPE_MIN_PX) return 0;
  if (Math.abs(dy) > Math.abs(dx) * 0.6) return 0; // mostly up/down
  return dx < 0 ? 1 : -1;
}

/**
 * The zoom factor for a pinch since the last step: the ratio of the finger
 * distances, ignoring fingers too close together to measure well, and
 * limited per step so a glitch can't jump to the zoom limits.
 */
export function pinchFactor(before, after) {
  if (!(before > 20) || !(after > 20)) return 1;
  return Math.min(2, Math.max(0.5, after / before));
}
