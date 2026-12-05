// The phone's Back button and gesture (Android), as pure functions so Node
// can test them (ui-test/mobilenav.test.mjs). mobile.js keeps one extra
// browser-history entry while there is somewhere to go back to; Android's
// Back moves back through the WebView history (Tauri's default), the page
// gets a "popstate", asks backAction() what to do, and adds the entry
// again. See docs/MOBILE-UI.md §3.
//
// Back always means "one step back": close the sheet or dialog on top, the
// item menu, the viewer; leave selection mode; clear the search or tag
// filter; go up a folder. At the top of the vault it LOCKS (and shows the
// start screen), so leaving Pyxis with Back never leaves a vault open.

/**
 * @typedef {object} BackState
 * @property {"start"|"password"|"vault"} screen  the screen on show
 * @property {number} dialogs     open <dialog>s (sheets included)
 * @property {boolean} menu       the item menu ("⋯") is open
 * @property {boolean} viewer     the viewer is open
 * @property {boolean} searchOpen the phone's search row is open
 * @property {boolean} selecting  items are selected
 * @property {boolean} filtered   a search or tag filter replaces the folder
 * @property {string} folder      the current folder ("" = top level)
 */

/**
 * What one press of Back does.
 * @param {BackState} s
 * @returns {"close-dialog"|"close-menu"|"close-viewer"|"close-search"|"clear-selection"|"clear-filter"|"up"|"lock"|"back-to-start"|"exit"}
 */
export function backAction(s) {
  if (s.dialogs > 0) return "close-dialog";
  if (s.screen === "start") return "exit";
  if (s.screen === "password") return "back-to-start";
  if (s.menu) return "close-menu";
  if (s.viewer) return "close-viewer";
  if (s.selecting) return "clear-selection";
  if (s.filtered) return "clear-filter";
  if (s.searchOpen) return "close-search";
  if (s.folder) return "up";
  return "lock";
}

/**
 * Whether the page keeps its extra history entry: always, except on the
 * start screen with nothing open (then Back leaves Pyxis).
 */
export const wantsBackEntry = (s) => backAction(s) !== "exit";

/** Which bottom-navigation tab is lit: the open sheet's, else Files. */
export function activeTab({ settingsOpen = false, browseOpen = false, browseTab = "folders" } = {}) {
  if (settingsOpen) return "settings";
  if (browseOpen && browseTab === "tags") return "tags";
  return "files";
}

/**
 * How much of the window the on-screen keyboard covers (px), from the
 * window height and the visual viewport. Under 60 px is a toolbar or a
 * rounding difference, not a keyboard: 0.
 */
export function keyboardInset(innerHeight, viewportHeight, viewportTop = 0) {
  if (![innerHeight, viewportHeight, viewportTop].every(Number.isFinite)) return 0;
  const covered = Math.round(innerHeight - viewportHeight - viewportTop);
  return covered >= 60 ? covered : 0;
}
