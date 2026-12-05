// Small, pure helpers for the vault screen's bars (no DOM here, so Node can
// test them: ui-test/layouttext.test.mjs). layout.js and browser.js use them.

/**
 * The sort-direction button's text and its spoken label.
 *
 * It used to be a bare "↑"/"↓", right next to (and looking exactly like) the
 * "Up one folder" arrow. Now it says what the order IS, in words that fit
 * the sort key:
 *   name / type  →  "A→Z"   or "Z→A"
 *   size         →  "0→9"   (smallest first) or "9→0"
 *
 * @param {string} sortKey   "name" | "size" | "type"
 * @param {boolean} ascending
 * @returns {{ text: string, label: string }}
 */
export function sortDirLabel(sortKey, ascending) {
  if (sortKey === "size") {
    return ascending
      ? { text: "0→9", label: "Sorted smallest first. Click for largest first." }
      : { text: "9→0", label: "Sorted largest first. Click for smallest first." };
  }
  return ascending
    ? { text: "A→Z", label: "Sorted A to Z. Click for Z to A." }
    : { text: "Z→A", label: "Sorted Z to A. Click for A to Z." };
}

/**
 * The last part of a folder path, for the toolbar ("test-vault" instead of
 * "/home/user/test-vault"). Works with / and \ (Windows) and ignores a
 * trailing separator. An empty or root path gives back the path itself.
 *
 * @param {string} path
 * @returns {string}
 */
export function folderName(path) {
  const text = String(path ?? "");
  const parts = text.split(/[\\/]+/).filter((p) => p !== "");
  return parts.length ? parts[parts.length - 1] : text;
}

/**
 * Keyboard movement inside a menu of `count` items (the "⋯ More" menu):
 * ↓/↑ move and wrap around, Home/End jump. Disabled items are skipped
 * (`enabled[i]` false). Returns the new index, or `current` if no key
 * matched or nothing is enabled.
 *
 * @param {number} current  index of the focused item (-1 = none yet)
 * @param {string} key      KeyboardEvent.key
 * @param {boolean[]} enabled
 * @returns {number}
 */
export function menuMove(current, key, enabled) {
  const n = enabled.length;
  if (!n || !enabled.some(Boolean)) return current;
  let step;
  let at;
  if (key === "ArrowDown") [step, at] = [1, current];
  else if (key === "ArrowUp") [step, at] = [-1, current < 0 ? n : current];
  else if (key === "Home") [step, at] = [1, -1];
  else if (key === "End") [step, at] = [-1, n];
  else return current;
  // Walk in the chosen direction until an enabled item (wrapping around).
  for (let i = 0; i < n; i += 1) {
    at = (((at + step) % n) + n) % n;
    if (enabled[at]) return at;
  }
  return current;
}
