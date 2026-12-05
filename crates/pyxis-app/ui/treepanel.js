// The folder tree side panel (left of the file list).
//
// What it does:
//   - shows every folder of the vault as a tree (empty folders too), with
//     the folder you're looking at highlighted, in step with the breadcrumbs;
//   - click a folder to open it; click its arrow to open/close it;
//   - keyboard: ↑/↓, Home/End, → opens / goes in, ← closes / goes up,
//     Enter opens the folder in the file list; F2, Delete, Ctrl+V,
//     Ctrl+Shift+N and the Menu key (or Shift+F10) act on the focused folder;
//   - drag files or a selection onto a folder to move them (Ctrl: copy):
//     the SAME check/confirm/undo path as dropping onto a folder card;
//   - right-click a folder for its menu (Open, New folder, Rename, Export,
//     Paste, Delete), built by filemanager.js;
//   - a toggle button and a resizer; whether it's shown and how wide it is
//     are remembered in localStorage (two numbers, never a folder name).
//
// Safety and speed, step by step:
//   1. Folder names come from decrypted data, so they are only ever set with
//      `textContent` (util.js `el`), never innerHTML: a folder called
//      "<img src=x onerror=...>" shows up as text.
//   2. Which folders are open is kept in page memory only, and Lock forgets
//      it (clearTree). It is never saved, because it is made of names.
//   3. Only the rows that fit in the panel are DOM nodes ("virtualised"),
//      so 10,000 open folders cost the same to draw as 30. The rows are
//      positioned with a CSS variable (--row), not inline styles (CSP).
//   4. The tree itself keeps keyboard focus and points at the focused row
//      with aria-activedescendant, so screen readers follow it even though
//      rows come and go while scrolling.

import { $, el, loadJson, saveJson } from "./util.js";
import { isAndroid } from "./platform.js";
import {
  buildFolderIndex,
  pruneExpanded,
  rowWindow,
  scrollToShow,
  TREE_MAX_WIDTH,
  TREE_MIN_WIDTH,
  TREE_ROW_HEIGHT,
  TREE_ROW_HEIGHT_TOUCH,
  treeKeyAction,
  validateTreePrefs,
  visibleRows,
  withAncestors,
} from "./foldertree.js";

const PREFS_KEY = "pyxis.tree.v1";
// How long a drag has to hover over a closed folder before it opens.
const SPRING_OPEN_MS = 700;

let hooks = {
  navigate: (_path) => {},
  // filemanager.js (through browser.js):
  menu: (_point, _path, _returnFocus) => {},
  rename: (_path) => {},
  remove: (_path) => {},
  paste: (_path) => {},
  newFolder: (_path) => {},
  canDrop: (_event, _path) => false,
  drop: (_event, _path) => {},
};

// Shown on a narrow window only if the user asked for it before.
const prefs = validateTreePrefs(loadJson(PREFS_KEY, null), window.innerWidth >= 700);

const t = {
  nodes: null, // Map from foldertree.js buildFolderIndex (null = locked)
  source: null, // the entries array the map was built from (to skip rebuilds)
  extra: null, // the empty-folder list it was built from
  expanded: new Set([""]), // open folders (memory only, see note 2 above)
  rows: [], // visibleRows()
  index: new Map(), // path -> row number, for quick lookups
  current: "", // the folder the file list shows
  shownCurrent: null, // the last `current` we expanded the tree for
  focus: "", // the row with keyboard focus
  dropPath: null, // the row a drag hovers over
  springTimer: 0,
  springPath: null,
  frame: 0,
  version: 0, // bumped whenever `rows` changes
  drawn: null, // { first, last, version } of the rows in the DOM now
};

const panel = () => $("tree-panel");
const box = () => $("folder-tree");

// ---- Updating from the browser ------------------------------------------------

/**
 * Called by browser.js render(): the entries, the empty folders and the
 * current folder. Cheap when only the current folder changed: the folder
 * map is rebuilt only when the list itself changed (a refresh).
 */
export function updateTree({ entries, extraFolders, current }) {
  const indexChanged = entries !== t.source || extraFolders !== t.extra || !t.nodes;
  if (!indexChanged && current === t.shownCurrent) {
    return;
  }
  if (indexChanged) {
    t.nodes = buildFolderIndex(entries, extraFolders);
    t.source = entries;
    t.extra = extraFolders;
    t.expanded = pruneExpanded(t.expanded, t.nodes);
    t.expanded.add("");
    if (!t.nodes.has(t.focus)) t.focus = current;
  }
  t.current = current;
  let reveal = false;
  if (current !== t.shownCurrent) {
    // Navigated (click, breadcrumb, Backspace...): open the way to the new
    // folder and move the tree's focus there, so the two never disagree.
    t.expanded = withAncestors(t.expanded, current);
    t.shownCurrent = current;
    t.focus = current;
    reveal = true;
  }
  rebuildRows();
  draw();
  if (reveal) revealFocus(false);
}

function rebuildRows() {
  t.version += 1; // the drawn rows are out of date (see draw)
  t.rows = t.nodes ? visibleRows(t.nodes, t.expanded) : [];
  t.index = new Map(t.rows.map((r, i) => [r.path, i]));
  if (!t.index.has(t.focus)) t.focus = t.index.has(t.current) ? t.current : "";
}

/** Opens the folders above `path` so it shows (e.g. a just-created folder). */
export function revealInTree(path) {
  if (!t.nodes) return;
  t.expanded = withAncestors(t.expanded, path);
  rebuildRows();
  draw();
}

/** On Lock: forget every name and every open/closed state. */
export function clearTree() {
  t.nodes = null;
  t.source = null;
  t.extra = null;
  t.expanded = new Set([""]);
  t.rows = [];
  t.index = new Map();
  t.current = "";
  t.shownCurrent = null;
  t.focus = "";
  t.dropPath = null;
  stopSpring();
  t.drawn = null;
  $("tree-rows").replaceChildren();
  $("tree-spacer").style.setProperty("--rows", "0");
  box().removeAttribute("aria-activedescendant");
}

// ---- Drawing --------------------------------------------------------------------

const rowId = (i) => `tree-row-${i}`;

/** Row height: 26 px, or 44 px for a finger on a phone (mobile.css matches). */
const rowHeight = () => (isAndroid() ? TREE_ROW_HEIGHT_TOUCH : TREE_ROW_HEIGHT);

/** Draws only the rows in view (plus a few), see foldertree.js rowWindow. */
function draw() {
  const rowsBox = $("tree-rows");
  // The spacer is as tall as ALL rows, so the scrollbar is right.
  $("tree-spacer").style.setProperty("--rows", String(t.rows.length));
  if (panel().classList.contains("hidden")) {
    rowsBox.replaceChildren(); // nothing to see, nothing to keep
    t.drawn = null;
    return;
  }
  const { first, last } = rowWindow(box().scrollTop, box().clientHeight, t.rows.length, rowHeight());
  const d = t.drawn;
  if (d && d.first === first && d.last === last && d.version === t.version && rowsBox.childElementCount) {
    // Same rows as last time: only refresh the marks. Re-creating the nodes
    // here would break a click in progress (the row pressed would vanish
    // between mouse-down and mouse-up, when the tree takes focus).
    for (const node of rowsBox.children) markRow(node, t.rows[Number(node.dataset.row)]);
  } else {
    const nodes = [];
    for (let i = first; i <= last; i++) nodes.push(rowNode(t.rows[i], i));
    rowsBox.replaceChildren(...nodes);
    t.drawn = { first, last, version: t.version };
  }
  const focusAt = t.index.get(t.focus);
  if (focusAt !== undefined && focusAt >= first && focusAt <= last) {
    box().setAttribute("aria-activedescendant", rowId(focusAt));
  } else {
    box().removeAttribute("aria-activedescendant");
  }
}

function rowNode(row, i) {
  const node = el("div", "tree-row");
  node.id = rowId(i);
  node.setAttribute("role", "treeitem");
  node.setAttribute("aria-level", String(row.depth + 1));
  node.setAttribute("aria-setsize", String(row.setSize));
  node.setAttribute("aria-posinset", String(row.posInSet));
  if (row.hasChildren) node.setAttribute("aria-expanded", String(row.expanded));
  markRow(node, row);
  node.dataset.row = String(i); // a row NUMBER, never a name
  node.title = row.path || "Vault (top level)"; // a property: plain text
  node.style.setProperty("--row", String(i));
  node.style.setProperty("--depth", String(row.depth));
  const twisty = el("span", "twisty", row.hasChildren ? (row.expanded ? "▾" : "▸") : "");
  twisty.setAttribute("aria-hidden", "true");
  // tree-icon-*: style.css swaps the emoji for a drawn icon (same on every OS).
  const icon = el("span", `tree-icon tree-icon-${row.path === "" ? "root" : "folder"}`, row.path === "" ? "🔒" : "📁");
  icon.setAttribute("aria-hidden", "true");
  node.append(twisty, icon, el("span", "tree-label", row.name)); // textContent: safe
  return node;
}

/** The marks that change without the rows changing: current, focus, drop. */
function markRow(node, row) {
  const current = row.path === t.current;
  node.setAttribute("aria-selected", String(current));
  if (current) node.setAttribute("aria-current", "page");
  else node.removeAttribute("aria-current");
  node.classList.toggle("focused", row.path === t.focus);
  node.classList.toggle("drop-target", row.path === t.dropPath);
}

/** Scrolls so the focused row is visible, then redraws (and focuses). */
function revealFocus(takeFocus = true) {
  const at = t.index.get(t.focus);
  if (at === undefined || panel().classList.contains("hidden")) return;
  const top = scrollToShow(box().scrollTop, box().clientHeight, at, rowHeight());
  if (top !== box().scrollTop) box().scrollTop = top;
  draw();
  if (takeFocus) box().focus({ preventScroll: true });
}

const rowAt = (target) => {
  const node = target instanceof Element ? target.closest(".tree-row") : null;
  return node ? t.rows[Number(node.dataset.row)] ?? null : null;
};

// ---- Opening and closing ---------------------------------------------------------

function setExpanded(path, open) {
  const next = new Set(t.expanded);
  if (open) next.add(path);
  else next.delete(path);
  t.expanded = next;
  rebuildRows();
  draw();
}

// ---- Mouse ------------------------------------------------------------------------

function onClick(e) {
  const row = rowAt(e.target);
  if (!row) return;
  t.focus = row.path;
  if (e.target.classList.contains("twisty") && row.hasChildren) {
    setExpanded(row.path, !row.expanded);
    revealFocus();
    return;
  }
  revealFocus();
  hooks.navigate(row.path);
}

function onDoubleClick(e) {
  const row = rowAt(e.target);
  if (row && row.hasChildren && !e.target.classList.contains("twisty")) setExpanded(row.path, !row.expanded);
}

function onContextMenu(e) {
  const row = rowAt(e.target);
  e.preventDefault();
  if (!row) return;
  t.focus = row.path;
  revealFocus();
  hooks.menu({ x: e.clientX, y: e.clientY }, row.path, () => revealFocus());
}

// ---- Keyboard ---------------------------------------------------------------------

function onKey(e) {
  if (e.altKey) return;
  const ctrl = e.ctrlKey || e.metaKey;
  const action = ctrl || e.shiftKey ? null : treeKeyAction(t.rows, t.focus, e.key);
  if (action) {
    e.preventDefault();
    if (action.type === "focus") t.focus = action.path;
    else if (action.type === "expand") setExpanded(action.path, true);
    else if (action.type === "collapse") setExpanded(action.path, false);
    else if (action.type === "open") hooks.navigate(action.path);
    revealFocus();
    return;
  }
  // File-manager keys, for the FOCUSED folder (not the file selection).
  // filemanager.js ignores keys typed in the tree, so nothing runs twice.
  const key = e.key.length === 1 ? e.key.toLowerCase() : e.key;
  const path = t.focus;
  let handled = true;
  if (key === "F2" && !ctrl && path) hooks.rename(path);
  else if (key === "Delete" && !ctrl && path) hooks.remove(path);
  else if (ctrl && !e.shiftKey && key === "v") hooks.paste(path);
  else if (ctrl && e.shiftKey && key === "n") hooks.newFolder(path);
  else if (key === "ContextMenu" || (e.shiftKey && key === "F10")) {
    const at = t.index.get(path);
    const node = at === undefined ? null : $(rowId(at));
    const r = (node ?? box()).getBoundingClientRect();
    hooks.menu({ x: r.left + 24, y: r.top + 18 }, path, () => revealFocus());
  } else handled = false;
  if (handled) e.preventDefault();
}

// ---- Drag and drop onto tree folders ----------------------------------------------

function setDropPath(path) {
  if (t.dropPath === path) return;
  t.dropPath = path;
  for (const node of $("tree-rows").children) {
    node.classList.toggle("drop-target", t.rows[Number(node.dataset.row)]?.path === path);
  }
}

function stopSpring() {
  clearTimeout(t.springTimer);
  t.springPath = null;
}

function onDragOver(e) {
  const row = rowAt(e.target);
  // Auto-scroll the panel when a drag hovers near its top or bottom edge.
  const r = box().getBoundingClientRect();
  if (e.clientY < r.top + 24) box().scrollTop -= 8;
  else if (e.clientY > r.bottom - 24) box().scrollTop += 8;
  const node = e.target instanceof Element ? e.target.closest(".tree-row") : null;
  // `node` lets the drag feedback highlight the row and name it in a tip
  // above it (dragfeedback.js), away from the drag ghost.
  if (!row || !hooks.canDrop(e, row.path, node)) {
    setDropPath(null);
    stopSpring();
    return;
  }
  e.preventDefault(); // = "a drop is allowed here"
  setDropPath(row.path);
  // Hovering over a closed folder opens it after a moment ("spring-loaded"),
  // so you can drop deep into the tree without letting go.
  if (row.hasChildren && !row.expanded && t.springPath !== row.path) {
    stopSpring();
    t.springPath = row.path;
    t.springTimer = setTimeout(() => {
      if (t.springPath === row.path) setExpanded(row.path, true);
    }, SPRING_OPEN_MS);
  }
}

function onDragLeave(e) {
  if (!box().contains(e.relatedTarget)) {
    setDropPath(null);
    stopSpring();
  }
}

function onDrop(e) {
  const row = rowAt(e.target);
  setDropPath(null);
  stopSpring();
  if (!row || !hooks.canDrop(e, row.path)) return;
  e.preventDefault();
  e.stopPropagation();
  hooks.drop(e, row.path);
}

// ---- Show / hide and width -----------------------------------------------------------

function applyPrefs() {
  panel().classList.toggle("hidden", !prefs.visible);
  $("btn-tree").setAttribute("aria-pressed", String(prefs.visible));
  $("btn-tree").classList.toggle("active", prefs.visible);
  $("vault-body").style.setProperty("--tree-w", `${prefs.width}px`);
  const handle = $("tree-resizer");
  handle.setAttribute("aria-valuenow", String(prefs.width));
  handle.setAttribute("aria-valuemin", String(TREE_MIN_WIDTH));
  handle.setAttribute("aria-valuemax", String(TREE_MAX_WIDTH));
}

function savePrefs() {
  saveJson(PREFS_KEY, { visible: prefs.visible, width: prefs.width });
}

/** The toggle button: show or hide the panel (remembered). */
export function toggleTree() {
  prefs.visible = !prefs.visible;
  applyPrefs();
  savePrefs();
  draw();
  if (prefs.visible) revealFocus(false);
}

function setWidth(width) {
  prefs.width = validateTreePrefs({ width }).width;
  applyPrefs();
}

function initResizer() {
  const handle = $("tree-resizer");
  let start = null;
  handle.addEventListener("pointerdown", (e) => {
    if (e.button !== 0) return;
    e.preventDefault();
    start = { x: e.clientX, width: prefs.width };
    handle.setPointerCapture(e.pointerId);
    document.body.classList.add("resizing");
  });
  handle.addEventListener("pointermove", (e) => {
    if (start) setWidth(start.width + e.clientX - start.x);
  });
  const stop = () => {
    if (!start) return;
    start = null;
    document.body.classList.remove("resizing");
    savePrefs();
    draw();
  };
  handle.addEventListener("pointerup", stop);
  handle.addEventListener("pointercancel", stop);
  // Keyboard: ←/→ by 16 px (Shift: 64), Home/End = narrowest/widest.
  handle.addEventListener("keydown", (e) => {
    const step = e.shiftKey ? 64 : 16;
    const next = {
      ArrowLeft: prefs.width - step,
      ArrowRight: prefs.width + step,
      Home: TREE_MIN_WIDTH,
      End: TREE_MAX_WIDTH,
    }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    setWidth(next);
    savePrefs();
  });
}

// ---- Setup ------------------------------------------------------------------------------

export function initTree(newHooks) {
  hooks = { ...hooks, ...newHooks };
  const tree = box();
  tree.addEventListener("click", onClick);
  tree.addEventListener("dblclick", onDoubleClick);
  tree.addEventListener("contextmenu", onContextMenu);
  tree.addEventListener("keydown", onKey);
  tree.addEventListener("dragover", onDragOver);
  tree.addEventListener("dragleave", onDragLeave);
  tree.addEventListener("drop", onDrop);
  // Redraw on scroll, at most once per frame.
  tree.addEventListener(
    "scroll",
    () => {
      cancelAnimationFrame(t.frame);
      t.frame = requestAnimationFrame(draw);
    },
    { passive: true },
  );
  // When focus comes in with Tab, show where it is.
  tree.addEventListener("focus", () => revealFocus(false));
  window.addEventListener("resize", () => draw());
  document.addEventListener("dragend", () => {
    setDropPath(null);
    stopSpring();
  });
  $("btn-tree").addEventListener("click", toggleTree);
  initResizer();
  applyPrefs();
}

/** Is the panel shown? (for tests and the settings help) */
export const treeVisible = () => prefs.visible;

/**
 * Redraws the rows from scratch (the Folders tab was hidden behind the Tags
 * tab, so the drawn rows may be stale or missing). tagpanel.js calls it.
 */
export function redrawTree() {
  t.drawn = null;
  draw();
  revealFocus(false);
}
