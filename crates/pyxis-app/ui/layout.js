// The vault screen's bars (see the "Layout" comment in index.html):
//
//   - "⋯ More": in a narrow window the secondary toolbar buttons (Add
//     folder…, New folder…, Slideshow) are hidden by CSS and offered in this
//     menu instead. Each menu item simply clicks the real (hidden) button,
//     so there is only ONE place where each command is wired up (main.js,
//     filemanager.js). Keyboard: Enter/Space/↓ open it, ↑/↓/Home/End move,
//     Esc or Tab closes it, focus goes back to the "⋯ More" button.
//   - The floating message card (#status-dock): hidden while the message is
//     empty, and ✕ empties it.
//   - The "Wipe originals: ON" sign in the toolbar.
//
// Nothing here stores anything, and no file names are involved.

import { $ } from "./util.js";
import { menuMove } from "./layouttext.js";
import { focusList } from "./browser.js";

// ---- "⋯ More" ----------------------------------------------------------------------

// Hidden items (e.g. a command this build or these settings don't offer) are skipped.
const items = () => [...$("more-menu").querySelectorAll(".menu-item:not(.hidden)")];
const isOpen = () => !$("more-menu").classList.contains("hidden");

/** Opens the menu; `focusLast` = opened with ↑ (start at the bottom). */
function openMore(focusLast = false) {
  // A menu item is usable exactly when its real button is (e.g. disabled
  // while an import runs).
  for (const item of items()) item.disabled = $(item.dataset.target).disabled;
  $("more-menu").classList.remove("hidden");
  $("btn-more").setAttribute("aria-expanded", "true");
  const enabled = items().map((i) => !i.disabled);
  const at = menuMove(-1, focusLast ? "End" : "Home", enabled);
  items()[at]?.focus();
}

/** Closes the menu; `refocus` puts the keyboard back on "⋯ More". */
export function closeMore(refocus = false) {
  if (!isOpen()) return;
  $("more-menu").classList.add("hidden");
  $("btn-more").setAttribute("aria-expanded", "false");
  if (refocus) $("btn-more").focus();
}

function onMenuKey(e) {
  // Keys pressed inside the menu belong to the menu: they must not also
  // reach the file list's shortcuts (Delete, Backspace, arrows, Esc...).
  if (e.key !== "Tab") e.stopPropagation();
  if (e.key === "Escape") {
    e.preventDefault();
    e.stopPropagation(); // Esc must not also clear the file selection
    closeMore(true);
    return;
  }
  if (e.key === "Tab") {
    closeMore(false); // let Tab move on normally
    return;
  }
  const list = items();
  const current = list.indexOf(document.activeElement);
  const next = menuMove(current, e.key, list.map((i) => !i.disabled));
  if (next !== current) {
    e.preventDefault();
    list[next].focus();
  }
}

function onMenuClick(e) {
  const item = e.target instanceof Element ? e.target.closest(".menu-item") : null;
  if (!item || item.disabled) return;
  closeMore(true);
  // Run the real command (its own click handler does the work).
  $(item.dataset.target).click();
}

// ---- The floating message ------------------------------------------------------------

/** Shows the message card only while #vault-message has something in it. */
function syncMessageCard() {
  const message = $("vault-message");
  const empty = message.textContent.trim() === "" && message.children.length === 0;
  $("message-card").classList.toggle("hidden", empty);
}

// ---- The wipe sign -----------------------------------------------------------------------

/** Shows or hides "Wipe originals: ON" (main.js calls this from the settings). */
export function setWipePill(on) {
  $("wipe-pill").classList.toggle("hidden", !on);
}

// ---- Setup ----------------------------------------------------------------------------------

/**
 * @param {{ openSettings: () => void }} hooks  openSettings opens the Settings
 *   dialog (main.js checks it's not busy).
 */
export function initLayout(hooks) {
  const more = $("btn-more");
  more.addEventListener("click", () => (isOpen() ? closeMore(false) : openMore()));
  more.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      e.stopPropagation(); // not "move in the file list" / "go up a folder"
      openMore(e.key === "ArrowUp");
    } else if (e.key === "Escape" && isOpen()) {
      e.preventDefault();
      e.stopPropagation();
      closeMore(true);
    }
  });
  $("more-menu").addEventListener("keydown", onMenuKey);
  $("more-menu").addEventListener("click", onMenuClick);
  // A click anywhere else closes the menu (capture: before other handlers).
  document.addEventListener(
    "pointerdown",
    (e) => {
      if (isOpen() && e.target instanceof Node && !$("btn-more").parentElement.contains(e.target)) closeMore(false);
    },
    true,
  );
  // The window got wider: the buttons are back, the menu has no purpose.
  window.addEventListener("resize", () => {
    if (isOpen() && !$("btn-more").offsetParent) closeMore(false);
  });

  // The message card follows the message (any module may set its text).
  new MutationObserver(syncMessageCard).observe($("vault-message"), {
    childList: true,
    characterData: true,
    subtree: true,
  });
  syncMessageCard();
  $("message-close").addEventListener("click", () => {
    $("vault-message").replaceChildren();
    // Back to the file list, so the keyboard isn't left on a hidden button.
    focusList();
  });

  $("wipe-pill").addEventListener("click", () => hooks.openSettings());
}
