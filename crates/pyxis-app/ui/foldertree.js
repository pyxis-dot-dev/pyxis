// The folder tree side panel's pure logic: which folders exist, which rows
// are on screen, and what each key does.
//
// Like tree.js and fm.js this module has NO DOM and NO Tauri code, so plain
// Node can test it (ui-test/foldertree.test.mjs). treepanel.js draws the
// panel and calls these functions.
//
// Step by step, how the panel works:
//   1. buildFolderIndex() turns the flat list of entry names ("a/b/c.jpg")
//      plus the empty folders (hidden marker entries, listed apart by Rust)
//      into a map: folder path -> { name, parent, depth, children }.
//      Everything stays in page memory; nothing here is ever saved.
//   2. The user opens and closes folders. `expanded` is a Set of folder
//      paths that are open. It lives only in memory for this session (Lock
//      forgets it), because folder NAMES must never reach localStorage.
//   3. visibleRows() walks the tree and lists only the rows you can see
//      (open folders show their children). A vault with 10,000 folders that
//      are all closed gives just a handful of rows.
//   4. rowWindow() picks the few rows that fit in the panel's scroll area
//      ("virtualising"), so only those ~30 rows become DOM nodes, however
//      long the list is.

import { naturalCompare } from "./tree.js";

/** Height of one tree row in CSS pixels (style.css .tree-row uses the same). */
export const TREE_ROW_HEIGHT = 26;
/** The same on a phone: 44 px rows for a finger (mobile.css, --tree-row-h). */
export const TREE_ROW_HEIGHT_TOUCH = 44;

/** "a/b/c" -> "a/b"; "a" -> "" (the top level). */
const parentPath = (path) => {
  const cut = path.lastIndexOf("/");
  return cut < 0 ? "" : path.slice(0, cut);
};

/** "a/b/c" -> "c". */
const leafName = (path) => path.slice(path.lastIndexOf("/") + 1);

/**
 * Builds the folder map from the browser's normalised entries (they carry
 * `dir`, see tree.js normalizeEntries) and the empty folders.
 *
 * Returns a Map: path -> { path, name, parent, depth, children: [paths] }.
 * The top level is the path "" (named "Vault", depth 0). Children are
 * sorted in natural order ("img2" before "img10"), like the file list.
 *
 * Cost: each entry costs one Map lookup for its own folder; a folder's
 * parents are only walked the first time that folder is seen. So 100,000
 * files in 5,000 folders is fast, and deep nesting (folders 500 levels
 * deep) uses a loop, not recursion, so it can't overflow the call stack.
 */
export function buildFolderIndex(entries, extraFolders = []) {
  const nodes = new Map();
  nodes.set("", { path: "", name: "Vault", parent: null, depth: 0, children: [] });

  const ensure = (path) => {
    if (!path || nodes.has(path)) return;
    // Walk up until we reach a folder we already know, remembering the
    // missing ones, then create them top-down so every parent exists first.
    const missing = [];
    let p = path;
    while (p && !nodes.has(p)) {
      missing.push(p);
      p = parentPath(p);
    }
    for (let i = missing.length - 1; i >= 0; i--) {
      const q = missing[i];
      const parent = nodes.get(parentPath(q));
      nodes.set(q, { path: q, name: leafName(q), parent: parent.path, depth: parent.depth + 1, children: [] });
      parent.children.push(q);
    }
  };

  for (const entry of entries) ensure(entry.dir ?? parentPath(String(entry.name)));
  for (const folder of extraFolders) ensure(String(folder));

  for (const node of nodes.values()) {
    if (node.children.length > 1) {
      node.children.sort((a, b) => naturalCompare(leafName(a), leafName(b)));
    }
  }
  return nodes;
}

/**
 * The rows the panel shows, top to bottom: the top level, then every folder
 * whose parents are all open. Each row: { path, name, depth, hasChildren,
 * expanded, setSize, posInSet } (the last two are for screen readers:
 * "folder 3 of 7").
 *
 * Uses an explicit stack instead of recursion (deep trees are fine).
 */
export function visibleRows(nodes, expanded) {
  const rows = [];
  const root = nodes.get("");
  if (!root) return rows;
  // Stack items: [path, setSize, posInSet]. Children are pushed in reverse
  // so the first child is popped (and listed) first.
  const stack = [["", 1, 1]];
  while (stack.length) {
    const [path, setSize, posInSet] = stack.pop();
    const node = nodes.get(path);
    const open = expanded.has(path) && node.children.length > 0;
    rows.push({
      path,
      name: node.name,
      depth: node.depth,
      hasChildren: node.children.length > 0,
      expanded: open,
      setSize,
      posInSet,
    });
    if (open) {
      const kids = node.children;
      for (let i = kids.length - 1; i >= 0; i--) stack.push([kids[i], kids.length, i + 1]);
    }
  }
  return rows;
}

/**
 * A copy of `expanded` with every folder ABOVE `path` opened (and the top
 * level), so the current folder is visible in the tree. The folder itself
 * is left as it was.
 */
export function withAncestors(expanded, path) {
  const next = new Set(expanded);
  next.add("");
  let p = parentPath(path);
  while (p) {
    next.add(p);
    p = parentPath(p);
  }
  return next;
}

/** Drops folders that no longer exist (after a delete, move or rename). */
export function pruneExpanded(expanded, nodes) {
  return new Set([...expanded].filter((p) => nodes.has(p)));
}

/**
 * What a key press does in the tree (the WAI-ARIA "tree view" pattern).
 * `rows` from visibleRows(), `focus` = the path of the focused row.
 * Returns one of:
 *   { type: "focus", path }     move the focus to another row
 *   { type: "expand", path }    open this folder
 *   { type: "collapse", path }  close this folder
 *   { type: "open", path }      go to this folder in the file list (Enter)
 *   null                        not a tree key: let others handle it
 */
export function treeKeyAction(rows, focus, key) {
  if (rows.length === 0) return null;
  let at = rows.findIndex((r) => r.path === focus);
  if (at < 0) at = 0;
  const row = rows[at];
  const focusAt = (i) => ({ type: "focus", path: rows[Math.max(0, Math.min(rows.length - 1, i))].path });
  switch (key) {
    case "ArrowDown":
      return focusAt(at + 1);
    case "ArrowUp":
      return focusAt(at - 1);
    case "Home":
      return focusAt(0);
    case "End":
      return focusAt(rows.length - 1);
    case "ArrowRight":
      // Closed folder with children: open it. Open folder: go to its
      // first child. A folder with nothing inside: nothing happens.
      if (row.hasChildren && !row.expanded) return { type: "expand", path: row.path };
      if (row.expanded) return focusAt(at + 1);
      return { type: "focus", path: row.path };
    case "ArrowLeft": {
      // Open folder: close it. Otherwise: jump to the folder above.
      if (row.expanded) return { type: "collapse", path: row.path };
      if (row.path === "") return { type: "focus", path: "" };
      return { type: "focus", path: parentPath(row.path) };
    }
    case "Enter":
      return { type: "open", path: row.path };
    default:
      return null;
  }
}

/**
 * Which rows to draw for a scroll position ("virtualising"): the ones in
 * view plus `overscan` extra rows above and below, so a quick scroll doesn't
 * show a gap. Returns { first, last } (inclusive; last < first if empty).
 */
export function rowWindow(scrollTop, viewHeight, total, rowHeight = TREE_ROW_HEIGHT, overscan = 8) {
  if (total <= 0) return { first: 0, last: -1 };
  const first = Math.max(0, Math.floor(scrollTop / rowHeight) - overscan);
  const last = Math.min(total - 1, Math.ceil((scrollTop + Math.max(0, viewHeight)) / rowHeight) + overscan);
  return { first, last };
}

/**
 * The scrollTop that brings row `index` into view, moving as little as
 * possible (unchanged if it is already fully visible).
 */
export function scrollToShow(scrollTop, viewHeight, index, rowHeight = TREE_ROW_HEIGHT) {
  const top = index * rowHeight;
  const bottom = top + rowHeight;
  if (top < scrollTop) return top;
  if (bottom > scrollTop + viewHeight) return Math.max(0, bottom - viewHeight);
  return scrollTop;
}

/** Panel width limits in CSS pixels (the resizer and saved prefs use them). */
export const TREE_MIN_WIDTH = 140;
export const TREE_MAX_WIDTH = 600;
export const TREE_DEFAULT_WIDTH = 230;

/**
 * Cleans the panel preferences read from localStorage (they may be old,
 * edited or broken). Only two harmless values exist: is the panel shown,
 * and how wide is it. Never a folder name.
 */
export function validateTreePrefs(raw, defaultVisible = true) {
  const prefs = raw && typeof raw === "object" ? raw : {};
  const width = Number(prefs.width);
  return {
    visible: typeof prefs.visible === "boolean" ? prefs.visible : defaultVisible,
    width: Number.isFinite(width)
      ? Math.round(Math.min(TREE_MAX_WIDTH, Math.max(TREE_MIN_WIDTH, width)))
      : TREE_DEFAULT_WIDTH,
  };
}
