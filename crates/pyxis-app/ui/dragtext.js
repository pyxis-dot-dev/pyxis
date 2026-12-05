// Words and numbers for the drag-and-drop feedback (dragfeedback.js).
// Pure functions: no DOM, no Tauri; tested by ui-test/dragtext.test.mjs.
//
// Why this exists: while you drag files onto a folder, the browser draws a
// "ghost" picture of what you drag under the pointer, and it used to cover
// the very folder you were aiming at. So the page now (1) draws a small
// ghost BESIDE the pointer and (2) names the target folder in words, away
// from the pointer, updated live.

/** "Vault (top level)" for "", else the folder path as shown in the vault. */
export const folderLabel = (path) => (path ? path : "Vault (top level)");

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

/** "3 items" / "1 file" / "2 folders": what is being dragged. */
export function dragWhat(items) {
  const folders = items.filter((i) => i.type === "folder").length;
  const files = items.length - folders;
  if (folders === 0) return plural(files, "file");
  if (files === 0) return plural(folders, "folder");
  return plural(items.length, "item");
}

/**
 * The live line while dragging. `target` is a folder path, or null when the
 * pointer isn't over a folder that accepts the drop.
 *   "Move 3 files to: Holidays/2024"
 *   "Copy 1 file to: Vault (top level)"
 *   "Drag onto a folder to move 3 files (hold Ctrl to copy)"
 */
export function dragStatus(items, target, copy) {
  const what = dragWhat(items);
  if (target === null || target === undefined) {
    return copy
      ? `Drag onto a folder to copy ${what}`
      : `Drag onto a folder to move ${what} (hold Ctrl to copy)`;
  }
  return `${copy ? "Copy" : "Move"} ${what} to: ${folderLabel(target)}`;
}

/** The short tag next to the hovered folder: "→ 2024" (its own name only). */
export function dropTip(target, copy) {
  const leaf = target ? target.split("/").pop() : "Vault";
  return `${copy ? "Copy" : "Move"} here → ${leaf}`;
}

/** The count badge on the ghost: "1" … "999", then "999+". */
export const ghostBadge = (n) => (n > 999 ? "999+" : String(n));

/**
 * Where the pointer sits on the ghost image (setDragImage's x/y). The
 * ghost element has a transparent margin of GHOST_GAP px on its top and
 * left, and the pointer is placed at its top-left corner, so the visible
 * part starts GHOST_GAP px to the lower-right of the pointer, never on top
 * of the folder under it. (A plain negative offset isn't honoured by every
 * engine; a transparent margin is.)
 */
export const GHOST_GAP = 18;
export const GHOST_POINTER = { x: 0, y: 0 };

/**
 * Where to put the floating tip for a target whose box is `rect` (page
 * coordinates), in a window `width` wide: just ABOVE the target's top-left
 * corner (the ghost hangs below-right of the pointer, so above is free),
 * or just below if there's no room above. Kept inside the window.
 */
export function tipPosition(rect, tipWidth, tipHeight, width) {
  const gap = 4;
  let y = rect.top - tipHeight - gap;
  if (y < 2) y = rect.bottom + gap;
  const x = Math.max(2, Math.min(rect.left + 6, width - tipWidth - 2));
  return { x: Math.round(x), y: Math.round(y) };
}
