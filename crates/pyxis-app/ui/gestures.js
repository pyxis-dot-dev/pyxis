// Phone gestures in the viewer (Android), as small pure functions so Node
// can test them (ui-test/gestures.test.mjs). viewer.js listens to the
// pointer; these say what a finished touch means. See docs/MOBILE-UI.md §5.
//
//   tap          show / hide the viewer's bars
//   double tap   zoom in there (2.5 × "fit"), or back to fit when zoomed
//   swipe down   close the viewer (only when not zoomed in)
//   swipe sideways / pinch: touch.js (swipeStep, pinchFactor)

/** A tap is short... (ms) */
export const TAP_MAX_MS = 500;
/** ...and moves less than this (px). */
export const TAP_SLOP_PX = 10;
/** Two taps this close in time (ms)... */
export const DOUBLE_TAP_MS = 300;
/** ...and space (px) are one double tap. */
export const DOUBLE_TAP_PX = 30;
/** A swipe down must cover at least this far (px)... */
export const SWIPE_DOWN_MIN_PX = 90;
/** ...within this time (ms). */
export const SWIPE_DOWN_MAX_MS = 800;
/** Double tap zooms to this many times the "fit" size. */
export const DOUBLE_TAP_ZOOM = 2.5;

const finite = (...xs) => xs.every((x) => Number.isFinite(x));

/**
 * True when a touch from `start` to `end` ({x, y, t}) was a tap: short in
 * time and hardly moved.
 */
export function isTap(start, end) {
  if (!start || !end || !finite(start.x, start.y, start.t, end.x, end.y, end.t)) return false;
  const ms = end.t - start.t;
  if (ms < 0 || ms > TAP_MAX_MS) return false;
  return Math.hypot(end.x - start.x, end.y - start.y) <= TAP_SLOP_PX;
}

/**
 * True when `tap` ({x, y, t}, where the finger lifted) follows the earlier
 * tap `previous` closely enough to make a double tap.
 */
export function isDoubleTap(previous, tap) {
  if (!previous || !tap || !finite(previous.x, previous.y, previous.t, tap.x, tap.y, tap.t)) return false;
  const ms = tap.t - previous.t;
  if (ms < 0 || ms > DOUBLE_TAP_MS) return false;
  return Math.hypot(tap.x - previous.x, tap.y - previous.y) <= DOUBLE_TAP_PX;
}

/**
 * True for a swipe down (close the viewer): far enough down, quickly, and
 * clearly more down than sideways. An upward or sideways move is not one.
 */
export function isSwipeDown(dx, dy, ms) {
  if (!finite(dx, dy, ms) || ms < 0 || ms > SWIPE_DOWN_MAX_MS) return false;
  if (dy < SWIPE_DOWN_MIN_PX) return false;
  return Math.abs(dx) <= dy * 0.6;
}

/**
 * The scale a double tap goes to: back to `fit` when the picture is zoomed
 * in (more than 2% over fit), otherwise DOUBLE_TAP_ZOOM × fit, or 1:1
 * when that is bigger and no more than 4 × fit (a large photo then shows
 * its real pixels).
 */
export function doubleTapScale(scale, fit) {
  if (!finite(scale, fit) || fit <= 0) return 1;
  if (scale > fit * 1.02) return fit;
  return Math.max(fit * DOUBLE_TAP_ZOOM, Math.min(1, fit * 4));
}
