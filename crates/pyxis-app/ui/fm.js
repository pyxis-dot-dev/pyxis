// The file manager's pure helpers: selection rules, name checks, messages.
//
// Like tree.js this module has NO DOM and NO Tauri code, so plain Node can
// test it (ui-test/fm.test.mjs). filemanager.js and browser.js do the
// drawing and call Rust; everything they decide is worked out here.
//
// A word on safety: the page only ever sends Rust entry IDS and vault NAMES.
// Rust checks both again (ids must be 32 hex digits, names go through
// pyxis-core's `clean_entry_path`), so these checks are for friendly
// messages, not for security. They mirror the Rust rules so the user hears
// about a bad name before anything is sent.

// "1 file" / "2 files" / "1,234 files": one shared helper (messages.js,
// also DOM-free, so Node can still import this file).
import { plural } from "./messages.js";

/** The hidden entry that keeps an empty folder alive (pyxis-core ops.rs). */
export const FOLDER_MARKER = ".pyxis-folder";

/** pyxis-core vault::MAX_NAME_LEN: a full name, in UTF-8 bytes. */
export const MAX_NAME_BYTES = 1024;

const utf8Length = (text) => new TextEncoder().encode(text).length;

// C0 and C1 control characters, like Rust's `char::is_control`.
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

/**
 * Checks ONE part of a name (a file or folder name typed in a dialog).
 * Returns "" when it is fine, otherwise a sentence for the user. The name
 * is never "fixed" (no trimming, no replacing): what you type is what is
 * stored, or you get told why not.
 */
export function checkLeaf(name, folder = "") {
  if (name === "") return "Type a name.";
  if (name.includes("/")) return "A name can't contain “/” (use Move to put it in another folder).";
  if (name.includes("\\")) return "A name can't contain “\\”.";
  if (CONTROL.test(name)) return "A name can't contain control characters (like tabs or line breaks).";
  if (name === "." || name === "..") return "“.” and “..” can't be used as names.";
  if (name === FOLDER_MARKER) return `“${FOLDER_MARKER}” is reserved for Pyxis.`;
  if (utf8Length(joinPath(folder, name)) > MAX_NAME_BYTES) return "That name is too long.";
  return "";
}

/** A name that LOOKS odd but is allowed: shown as a hint, not an error. */
export function leafHint(name) {
  if (name !== name.trim()) return "Note: the name starts or ends with a space.";
  return "";
}

/** "a/b" + "c" -> "a/b/c"; "" + "c" -> "c". */
export const joinPath = (folder, leaf) => (folder ? `${folder}/${leaf}` : leaf);

/** "a/b/c" -> "a/b"; "c" -> "". */
export function parentOf(path) {
  const cut = path.lastIndexOf("/");
  return cut < 0 ? "" : path.slice(0, cut);
}

/** "a/b/c" -> "c". */
export const leafOf = (path) => path.slice(path.lastIndexOf("/") + 1);

/** Is `path` the folder `folder` or somewhere inside it? */
export const isAtOrInside = (path, folder) => path === folder || path.startsWith(`${folder}/`);

// ---- Items and keys ------------------------------------------------------------
//
// The browser shows two kinds of items: files ({ type: "entry", id, name })
// and folders ({ type: "folder", path, name }). A "key" names one of them in
// the selection: "f:<id>" for a file, "d:<path>" for a folder.

/** The selection key of an item. */
export const keyOf = (item) => (item.type === "folder" ? `d:${item.path}` : `f:${item.id}`);

/** The item reference Rust expects, for a key. */
export function refOfKey(key) {
  if (key.startsWith("d:")) return { type: "folder", path: key.slice(2) };
  return { type: "entry", id: key.slice(2) };
}

/** The current full name of an item (a folder's path, a file's name). */
export const pathOf = (item) => (item.type === "folder" ? item.path : item.name);

// ---- Selection ---------------------------------------------------------------

/**
 * What a click does to the selection, like a desktop file manager:
 *   plain click   -> only this item (it becomes the "anchor")
 *   Ctrl/⌘+click  -> add or remove this item (it becomes the anchor)
 *   Shift+click   -> everything from the anchor to here (in display order);
 *                    with Ctrl too, that range is ADDED to the selection.
 * `order` is the list of keys as shown. Returns a NEW { selected, anchor }.
 */
export function clickSelect(order, selected, anchor, key, { toggle = false, range = false } = {}) {
  if (range) {
    const from = order.indexOf(anchor);
    const to = order.indexOf(key);
    const start = from < 0 ? to : Math.min(from, to);
    const end = from < 0 ? to : Math.max(from, to);
    const next = toggle ? new Set(selected) : new Set();
    for (const k of order.slice(start, end + 1)) next.add(k);
    // The anchor stays put, so Shift+click can grow or shrink the range.
    return { selected: next, anchor: from < 0 ? key : anchor };
  }
  if (toggle) {
    const next = new Set(selected);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    return { selected: next, anchor: key };
  }
  return { selected: new Set([key]), anchor: key };
}

/** Keeps only keys that are still shown (after a refresh or navigation). */
export function pruneSelection(selected, order) {
  const shown = new Set(order);
  return new Set([...selected].filter((k) => shown.has(k)));
}

/** The key `delta` steps from `current` in `order`, clamped to the ends. */
export function stepKey(order, current, delta) {
  if (order.length === 0) return null;
  const at = order.indexOf(current);
  if (at < 0) return order[delta < 0 ? order.length - 1 : 0];
  return order[Math.max(0, Math.min(order.length - 1, at + delta))];
}

// ---- Moving ------------------------------------------------------------------

/**
 * Would moving `items` into folder `dest` do anything, and is it allowed?
 * Returns "" when it is fine, or the reason it isn't. (Rust checks again.)
 */
export function dropProblem(items, dest) {
  if (items.length === 0) return "Nothing is selected.";
  for (const item of items) {
    if (item.type === "folder" && isAtOrInside(dest, item.path)) {
      return `Can't move “${item.name}” into itself.`;
    }
  }
  if (items.every((item) => parentOf(pathOf(item)) === dest)) return "They're already in that folder.";
  return "";
}

/**
 * Every folder in the vault, for the "Move to…" tree: [{ path, name, depth }]
 * in tree order (a folder, then the folders inside it). `extraFolders` are
 * empty folders (they have no files to find them by).
 */
export function folderTree(entries, extraFolders = []) {
  const paths = new Set();
  const addWithParents = (path) => {
    let p = path;
    while (p) {
      paths.add(p);
      p = parentOf(p);
    }
  };
  for (const e of entries) addWithParents(e.dir ?? parentOf(e.name));
  for (const f of extraFolders) addWithParents(f);
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
  const splitPaths = [...paths].map((path) => ({ path, parts: path.split("/") }));
  splitPaths.sort((a, b) => {
    const pa = a.parts;
    const pb = b.parts;
    for (let i = 0; i < Math.min(pa.length, pb.length); i++) {
      const c = collator.compare(pa[i], pb[i]);
      if (c !== 0) return c;
    }
    return pa.length - pb.length;
  });
  return [
    { path: "", name: "Vault (top level)", depth: 0 },
    ...splitPaths.map(({ path, parts }) => ({ path, name: parts[parts.length - 1], depth: parts.length })),
  ];
}

// ---- Words -------------------------------------------------------------------


/** "“beach.jpg”" or "the top level" for a folder path. */
export const folderLabel = (path) => (path ? `“${leafOf(path)}”` : "the top level");

/** One sentence per conflict, for the conflict dialog. */
export function conflictText(conflict) {
  const target = `“${leafOf(conflict.target)}”`;
  const where = folderLabel(parentOf(conflict.target));
  switch (conflict.kind) {
    case "exists":
      return `${target} already exists in ${where}.`;
    case "sameTarget":
      return `Two of the selected items would both become ${target} in ${where}.`;
    case "folderInTheWay":
      return `There is a folder called ${target} in ${where}; a file can't take its name.`;
    case "fileInTheWay":
      return `A file is in the way: the folder path for ${target} uses the name of an existing file.`;
    default:
      return `${target} can't be used in ${where}.`;
  }
}

/**
 * The sentence after a move / copy / rename / undo (from Rust's OpResult).
 * For a rename, `renamed` = { from, to } (the item's old and new leaf
 * name), because a folder rename changes many entries at once.
 */
export function describeOutcome(op, result, renamed = null) {
  const parts = [];
  // Empty-folder markers move along with their folder; they aren't files.
  const all = result.done.length;
  const n = result.done.filter((d) => leafOf(d.to) !== FOLDER_MARKER).length;
  const reencrypted = result.mode === "reencrypt" && op !== "copy";
  const extra = op === "copy" ? " (each copy is re-encrypted)" : reencrypted ? " (re-encrypted)" : "";
  if (op === "rename" && renamed && all > 0) {
    parts.push(`Renamed “${renamed.from}” to “${renamed.to}”${extra}.`);
  } else if (all > 0 || (!result.skipped.length && !result.failed.length && !result.cancelled)) {
    const verb = { move: "Moved", copy: "Copied", rename: "Renamed", undo: "Put back" }[op] ?? "Changed";
    const what = n > 0 || all === 0 ? plural(n, "file") : plural(all, "empty folder");
    parts.push(`${verb} ${what}${n > 0 ? extra : ""}.`);
  }
  if (result.replaced) parts.push(`Replaced ${plural(result.replaced, "existing file")}.`);
  if (result.skipped.length) parts.push(`Skipped ${plural(result.skipped.length, "item")}.`);
  if (result.failed.length) {
    const first = result.failed[0];
    parts.push(`${plural(result.failed.length, "item")} failed (${first.from}: ${first.reason}).`);
  }
  if (result.cancelled) parts.push("Cancelled; the file in progress was left as it was.");
  if (result.indexError) parts.push("(The index couldn't be saved; the next listing rebuilds it.)");
  // The files moved fine, but their tags couldn't be updated.
  if (result.tagsError) parts.push(`(The tags couldn't follow the files: ${result.tagsError})`);
  return parts.join(" ");
}

/** A warning about names that differ only in upper/lower case. */
export function caseTwinNote(twins) {
  if (!twins || twins.length === 0) return "";
  const { name, twin } = twins[0];
  const more = twins.length > 1 ? ` (and ${plural(twins.length - 1, "more")})` : "";
  return `Note: “${leafOf(name)}” and “${leafOf(twin)}” differ only in upper/lower case${more}. Pyxis keeps both, but some computers can't when you export them.`;
}

/**
 * The question in the Delete dialog. `items` are the selected items; a
 * folder carries `count` (files inside, at any depth).
 */
export function deleteQuestion(items) {
  if (items.length === 1) {
    const item = items[0];
    if (item.type === "folder") {
      return item.count
        ? `Delete the folder “${item.name}” and the ${plural(item.count, "file")} in it?`
        : `Delete the empty folder “${item.name}”?`;
    }
    return `Delete “${item.name.split("/").pop()}”?`;
  }
  const files = items.filter((i) => i.type !== "folder").length;
  const folders = items.filter((i) => i.type === "folder");
  const inside = folders.reduce((sum, f) => sum + (f.count ?? 0), 0);
  const bits = [];
  if (files) bits.push(plural(files, "file"));
  if (folders.length) {
    // "1 folder with 3 files in it" / "2 folders with 3 files in them".
    const pronoun = folders.length === 1 ? "it" : "them";
    bits.push(`${plural(folders.length, "folder")}${inside ? ` with ${plural(inside, "file")} in ${pronoun}` : ""}`);
  }
  return `Delete ${plural(items.length, "item")} (${bits.join(" and ")})?`;
}

/**
 * The sentence after exporting to a folder (from Rust's ExportResult).
 * Skipped items name the first few with their reason, so a hostile or
 * unusable name is visible to the user instead of silently dropped.
 */
export function describeExport(result) {
  const parts = [];
  const what = plural(result.files, "file");
  const folders = result.folders ? ` and ${plural(result.folders, "folder")}` : "";
  if (result.cancelled) {
    parts.push(`Export cancelled after ${what}; the file in progress was removed.`);
  } else {
    parts.push(`Exported ${what}${folders} to ${result.dest}.`);
  }
  if (result.renamed.length) {
    const { from, to } = result.renamed[0];
    const more = result.renamed.length > 1 ? ` and ${plural(result.renamed.length - 1, "more")}` : "";
    parts.push(`Saved under a different name: “${leafOf(from)}” as “${to}”${more}.`);
  }
  if (result.skipped.length) {
    const shown = result.skipped.slice(0, 3).map((s) => `${s.from} (${s.reason})`).join("; ");
    const more = result.skipped.length > 3 ? `; and ${result.skipped.length - 3} more` : "";
    parts.push(`Skipped ${plural(result.skipped.length, "item")}: ${shown}${more}.`);
  }
  return parts.join(" ");
}

/** Keyboard shortcuts, for Settings → "Keyboard shortcuts" (one list, tested). */
export const SHORTCUTS = [
  ["Click / Enter", "Open folder, image, or video"],
  ["Ctrl+click / ⌘+click", "Toggle item selection"],
  ["Shift+click", "Select range"],
  ["Ctrl+A", "Select all"],
  ["Arrows / Home / End", "Move focus (Shift: extend selection)"],
  ["Space", "Toggle focused item"],
  ["F2", "Rename"],
  ["Ctrl+E", "Export to folder or file"],
  ["Delete", "Delete selected items"],
  ["Ctrl+X / Ctrl+C / Ctrl+V", "Cut, copy, or paste"],
  ["Ctrl+Z", "Undo last instant move or rename"],
  ["Ctrl+Shift+N", "New folder"],
  ["Shift+F10 / Menu", "Open context menu"],
  ["Backspace / Alt+↑", "Go up one folder"],
  ["Esc", "Clear selection/clipboard or close dialog"],
  ["Drag onto folder", "Move items (hold Ctrl to copy)"],
  ["Drag empty space", "Box-select items (Esc cancels)"],
  ["Tree: ↑ ↓ ← → Enter", "Navigate, expand/collapse, or open folders"],
];

