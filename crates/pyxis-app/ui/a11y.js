// Keyboard and screen-reader helpers that don't belong to one screen.
//
// 1. "Skip to files": the vault screen starts with about 15 buttons. The
//    first Tab shows a small "Skip to files" button (style.css .skip-link);
//    pressing it puts the focus straight on the file grid or list.
// 2. Focus comes back after a dialog closes. <dialog>.showModal() already
//    traps the focus inside and closes on Esc. When it closes, browsers try to
//    return the focus to where it was, but not always (one dialog can open
//    another, e.g. Settings → Change password, or the button that opened it
//    was redrawn). If the focus would end up on nothing (<body>), we put it
//    back on the last control that had it outside any dialog.
//
// Nothing here reads or stores a file name, and nothing is sent anywhere.

import { $ } from "./util.js";
import { focusList } from "./browser.js";

/** The last focused element that was NOT inside an open dialog. */
let lastOutside = null;

/** Is `node` inside a <dialog> that is open right now? */
const inOpenDialog = (node) => Boolean(node?.closest?.("dialog[open]"));

/** Can `node` still take the focus (still on the page and visible)? */
function focusable(node) {
  if (!node || !node.isConnected || node.disabled) return false;
  // getClientRects() is empty for display:none (or inside a hidden screen).
  return node.getClientRects().length > 0;
}

/**
 * Called when a dialog has closed. Only acts if the focus fell back to the
 * page itself; if the dialog's own code already focused something sensible
 * (e.g. the renamed file), that choice is kept.
 */
function afterDialogClosed() {
  const active = document.activeElement;
  const lost = !active || active === document.body || active === document.documentElement;
  if (!lost) return;
  if (focusable(lastOutside)) {
    lastOutside.focus();
  } else if (!$("screen-vault").classList.contains("hidden")) {
    focusList(); // the vault is open: back into the files
  }
}

export function initA11y() {
  // Remember where the focus is, outside dialogs. focusin bubbles (focus
  // doesn't), so one listener on the document sees every change.
  document.addEventListener("focusin", (e) => {
    if (!inOpenDialog(e.target)) lastOutside = e.target;
  });
  // "close" doesn't bubble, so listen in the capture phase to catch every
  // dialog, including ones added later. setTimeout(0) runs after the
  // dialog's own close handlers had their chance to move the focus.
  document.addEventListener("close", (e) => {
    if (e.target instanceof HTMLDialogElement) setTimeout(afterDialogClosed, 0);
  }, true);

  $("skip-to-files").addEventListener("click", () => {
    focusList();
    // An empty folder has nothing to focus: land on the "empty" note's
    // area instead, so the next Tab continues from the files.
    if (!document.activeElement || document.activeElement === $("skip-to-files")) {
      // tabindex -1 only for this moment: a permanent one would let a
      // mouse click on empty space (where a rubber band starts) take focus.
      const area = $("file-area");
      area.tabIndex = -1;
      area.addEventListener("blur", () => area.removeAttribute("tabindex"), { once: true });
      area.focus();
    }
  });
}
