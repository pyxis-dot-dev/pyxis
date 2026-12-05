// How long the floating messages stay, and when a swipe dismisses one, as
// pure functions so Node can test them (ui-test/toast.test.mjs). The DOM
// side is in mobile.js (phone) and filemanager.js (the Undo toast).
//
// On a computer the status message stays until the next action or ✕, and
// Undo stays 15 s. On a phone a message that needs a tap on a small ✕ feels
// broken, so results go away on their own; errors (the red alert box) still
// stay until dismissed.

import { swipeStep } from "./touch.js";

/** The Undo toast on a computer (ms). */
export const UNDO_DESKTOP_MS = 15_000;
/** The Undo toast on a phone (ms). Ctrl+Z / Undo in the menu still work later. */
export const UNDO_PHONE_MS = 6_000;
/** A result message on a phone stays at least... */
export const MESSAGE_MIN_MS = 4_000;
/** ...and at most this long (ms), longer for longer text. */
export const MESSAGE_MAX_MS = 9_000;
/** A swipe past this share of the card's width dismisses it. */
export const DISMISS_SHARE = 0.4;

/** How long the Undo toast stays. */
export const undoMs = (phone) => (phone ? UNDO_PHONE_MS : UNDO_DESKTOP_MS);

/**
 * How long a result message stays on a phone (ms), or 0 for "until
 * dismissed": empty text, or a note that ends in "…" (still working).
 * About a quarter second per word on top of the minimum, so a long note
 * can still be read.
 */
export function messageMs(text) {
  const t = String(text ?? "").trim();
  if (!t || t.endsWith("…") || t.endsWith("...")) return 0;
  const words = t.split(/\s+/).length;
  return Math.min(MESSAGE_MAX_MS, Math.max(MESSAGE_MIN_MS, 2_500 + words * 250));
}

/** True when a sideways drag on a card should dismiss it: a flick, or far enough. */
export function swipeDismisses(dx, dy, ms, width) {
  if (!Number.isFinite(dx) || !Number.isFinite(dy)) return false;
  if (swipeStep(dx, dy, ms)) return true;
  if (!(width > 0)) return false;
  return Math.abs(dx) >= width * DISMISS_SHARE && Math.abs(dx) > Math.abs(dy);
}
