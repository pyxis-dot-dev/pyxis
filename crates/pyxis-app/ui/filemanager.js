// The file manager: rename, new folder, move, copy, delete, cut/copy/paste,
// drag and drop between folders, the context menu, keyboard shortcuts and
// "Undo". The pure rules (selection, name checks, sentences) are in fm.js;
// the list itself and the selection are drawn by browser.js.
//
// Safety, step by step:
//   1. What we send Rust is only entry IDS and vault NAMES
//      ({ type: "entry", id } / { type: "folder", path }), never a path on
//      disk. Rust checks them again (see src/files.rs).
//   2. Every move/copy/rename is done in two steps: `fm_check` (what would
//      happen, which names clash; changes nothing), then, after the user
//      answered every clash, `fm_apply`.
//   3. Dragging inside the window uses our OWN data type with a random
//      one-time token as its only content: no file name or id leaves the
//      page if you drop it on another app, and a drop from outside can't
//      pretend to be ours. OS file drops are a different path entirely
//      (Rust's drag-drop event, see dropzone.js) and never start a move.
//   4. The clipboard (Cut / Copy) lives in this page's memory only (not the
//      system clipboard), and Lock empties it like everything else.

import { invoke } from "./api.js";
import { askConfirm, can } from "./container.js";
import { $, el, formatSize } from "./util.js";
import { andMore, deleteLabels, deleteNames, plural } from "./messages.js";
import {
  clearSelection,
  currentFolder,
  extraFolders,
  focusedItem,
  focusList,
  allEntries,
  itemForKey,
  nodeForKey,
  openItem,
  refresh,
  refreshMarks,
  selectAll,
  selectedCount,
  selectedItems,
  setSelection,
  showInTree,
  tagView,
} from "./browser.js";
import {
  caseTwinNote,
  checkLeaf,
  conflictText,
  deleteQuestion,
  describeExport,
  describeOutcome,
  dropProblem,
  folderLabel,
  folderTree,
  isAtOrInside,
  joinPath,
  keyOf,
  leafHint,
  leafOf,
  parentOf,
  pathOf,
} from "./fm.js";
import { openTagDialog } from "./tags.js";
import { endDrag, hoverTarget, startDrag } from "./dragfeedback.js";
import { allows, isAndroid } from "./platform.js";
import { undoMs } from "./toast.js";
import { canSave, countFiles, describeSave, isSingleFile, saveQuestion } from "./devicesave.js";

/** Our drag-and-drop data type. Anything else dragged over us is ignored. */
export const DRAG_TYPE = "application/x-pyxis-items";

let hooks = {
  run: async (task) => task(), // main.js: busy flag, message line, progress
  isBusy: () => false,
  settings: () => ({}),
  setLockBlocked: (_on) => {}, // greys out Lock during a copy
  message: (_text) => {},
  error: (_error) => {}, // main.js: the red alert box (errors that need attention)
};

// Cut / Copy: { mode: "cut" | "copy", items: [...], keys: Set }.
let clipboard = null;
// The drag in progress: { token, items }.
let dragging = null;
// The last instant move/rename: what `fm_undo` needs to put it back.
let lastUndo = null;
let undoTimer = 0;

/** The reference Rust wants for an item (no names for files, only ids). */
const refOf = (item) => (item.type === "folder" ? { type: "folder", path: item.path } : { type: "entry", id: item.id });

/** The selection, or the focused item when nothing is selected. */
function targets() {
  const items = selectedItems();
  if (items.length) return items;
  const focused = focusedItem();
  return focused ? [focused] : [];
}

function busyRefusal() {
  if (!hooks.isBusy()) return false;
  hooks.message("Busy: wait for the current task to finish.");
  return true;
}

function blocked(feature, action) {
  if (can(feature)) return false;
  if (feature === "delete" || feature === "import" || feature === "export") {
    hooks.message(`${action} isn't available while this container vault is read-only.`);
  } else {
    hooks.message(`${action} isn't supported in container vaults yet.`);
  }
  return true;
}

// ---- Move / copy / rename: check, ask, apply ---------------------------------------

/**
 * Runs one operation. `request` is what Rust gets ({ op, items, dest?,
 * newName? }). Options:
 *   autoDecision  answer every clash this way without asking (Duplicate
 *                 always keeps both).
 *   renamed       { from, to } leaf names, for the sentence afterwards.
 */
async function doOp(request, { autoDecision = null, renamed = null } = {}) {
  if (busyRefusal()) return null;
  let check;
  try {
    check = await invoke("fm_check", { request });
  } catch (e) {
    // A real failure: the red alert box (main.js), not the grey status line.
    hooks.error(e);
    return null;
  }
  if (check.count === 0) {
    hooks.message("Nothing to do.");
    return null;
  }
  // One question per clash, unless "Do this for all" was ticked.
  const decisions = {};
  let forAll = autoDecision;
  for (let i = 0; i < check.conflicts.length; i++) {
    const conflict = check.conflicts[i];
    let choice = forAll === "replace" && !conflict.canReplace ? null : forAll;
    if (!choice) {
      const answer = await askConflict(conflict, check.conflicts.length - i - 1);
      if (!answer) {
        hooks.message("Cancelled. Nothing was changed.");
        focusList();
        return null;
      }
      choice = answer.choice;
      if (answer.all) forAll = choice;
    }
    decisions[conflict.from] = choice;
  }
  const slow = request.op === "copy";
  let result = null;
  await hooks.run(async () => {
    // A copy rewrites pages into new ids and holds the session until it
    // finishes. Rust does not report progress or honour Cancel for a copy
    // (export and rekey do). Lock is greyed out until it ends; quitting or
    // auto-lock still end the session safely, see src/files.rs.
    if (slow) hooks.setLockBlocked(true);
    try {
      result = await invoke("fm_apply", { request, decisions });
    } finally {
      if (slow) hooks.setLockBlocked(false);
    }
    await refresh();
    selectResults(result);
    const text = [describeOutcome(request.op, result, renamed), caseTwinNote(check.caseTwins)].filter(Boolean).join(" ");
    // Say it ONCE: when Undo is possible the toast carries the sentence
    // (with its Undo button) and the status line stays empty; otherwise the
    // status line says it. (Before, both showed it at the same time, with
    // two different wordings.)
    if (result.undo && result.undo.length && !result.cancelled) {
      offerUndo(result.undo, text);
      return "";
    }
    return text;
  });
  focusList();
  return result;
}

/** After a move/copy: select what arrived in the folder you're looking at. */
function selectResults(result) {
  if (!result) return;
  const here = currentFolder();
  const keys = new Set();
  for (const { to, id } of result.done) {
    if (parentOf(to) === here) keys.add(keyOf({ type: "entry", id }));
    else if (isAtOrInside(to, here) || here === "") {
      // Something deeper: select the folder it lives in, one level below here.
      const rest = here ? to.slice(here.length + 1) : to;
      const child = rest.split("/")[0];
      if (rest.includes("/")) keys.add(keyOf({ type: "folder", path: joinPath(here, child) }));
    }
  }
  if (keys.size) setSelection(keys);
}

// ---- Undo --------------------------------------------------------------------------

function offerUndo(items, text) {
  lastUndo = items;
  $("undo-text").textContent = text;
  $("undo-toast").classList.remove("hidden");
  clearTimeout(undoTimer);
  // The toast goes after 15 s (6 s on a phone, toast.js); Ctrl+Z keeps
  // working until the next change.
  undoTimer = setTimeout(() => $("undo-toast").classList.add("hidden"), undoMs(isAndroid()));
}

function hideUndo() {
  clearTimeout(undoTimer);
  $("undo-toast").classList.add("hidden");
}

async function undo() {
  if (blocked("moveCopy", "Undo")) return;
  if (!lastUndo) {
    hooks.message("Nothing to undo.");
    return;
  }
  if (busyRefusal()) return;
  const items = lastUndo;
  lastUndo = null;
  hideUndo();
  await hooks.run(async () => {
    const result = await invoke("fm_undo", { items });
    await refresh();
    selectResults(result);
    return describeOutcome("undo", result);
  });
  focusList();
}

// ---- Dialogs -------------------------------------------------------------------------

/**
 * Asks for a name (New folder / Rename). Resolves to the typed name, or
 * null on Cancel / Esc. The name is checked as you type (fm.js checkLeaf),
 * and OK stays disabled while it's not acceptable.
 */
function askName({ title, label, initial, ok, folder, selectStem = false, taken = () => "" }) {
  return new Promise((resolve) => {
    const dialog = $("name-dialog");
    const input = $("name-input");
    $("name-title").textContent = title;
    $("name-label").textContent = label;
    $("name-ok").textContent = ok;
    input.value = initial;
    const validate = () => {
      const problem = checkLeaf(input.value, folder) || taken(input.value);
      $("name-error").textContent = input.value === "" ? "" : problem;
      $("name-hint").textContent = problem ? "" : leafHint(input.value);
      $("name-ok").disabled = problem !== "";
      return problem === "";
    };
    let answer = null;
    const onInput = () => validate();
    const onSubmit = (e) => {
      e.preventDefault();
      if (!validate()) return;
      answer = input.value;
      dialog.close();
    };
    const onCancel = () => dialog.close();
    const onClose = () => {
      input.removeEventListener("input", onInput);
      $("name-form").removeEventListener("submit", onSubmit);
      $("name-cancel").removeEventListener("click", onCancel);
      dialog.removeEventListener("close", onClose);
      input.value = "";
      resolve(answer);
    };
    input.addEventListener("input", onInput);
    $("name-form").addEventListener("submit", onSubmit);
    $("name-cancel").addEventListener("click", onCancel);
    dialog.addEventListener("close", onClose);
    validate();
    dialog.showModal();
    input.focus();
    // Rename: select the part before the extension, like file managers do.
    const dot = initial.lastIndexOf(".");
    input.setSelectionRange(0, selectStem && dot > 0 ? dot : initial.length);
  });
}

/** One clash: resolves to { choice, all } or null for "Cancel everything". */
function askConflict(conflict, remaining) {
  return new Promise((resolve) => {
    const dialog = $("conflict-dialog");
    $("conflict-text").textContent = conflictText(conflict);
    $("conflict-from").textContent = `From: ${conflict.from}`;
    // Both sizes, when we know them, help decide between Replace and Keep both.
    const sizes = conflictSizes(conflict);
    $("conflict-sizes").textContent = sizes;
    $("conflict-sizes").classList.toggle("hidden", sizes === "");
    $("conflict-replace").disabled = !conflict.canReplace;
    $("conflict-replace").title = conflict.canReplace ? "Delete the existing file and put this one in its place" : "Only a file can replace a file";
    $("conflict-all").checked = false;
    $("conflict-all-row").classList.toggle("hidden", remaining === 0);
    $("conflict-all-label").textContent = `Do this for the other ${plural(remaining, "conflict")} too`;
    dialog.returnValue = "";
    const onClose = () => {
      dialog.removeEventListener("close", onClose);
      const choice = dialog.returnValue;
      if (!["replace", "keepBoth", "skip"].includes(choice)) resolve(null);
      else resolve({ choice, all: $("conflict-all").checked });
    };
    dialog.addEventListener("close", onClose);
    dialog.showModal();
    // The safest answer has the focus: Enter = "Keep both".
    $("conflict-keep").focus();
  });
}

/**
 * "Existing: 300 B · This one: 1.2 KB" for a clash between two FILES, from
 * the sizes the browser already has (the names Rust sent us are vault
 * names, so we can look them up). "" when either isn't a known file.
 */
function conflictSizes(conflict) {
  if (conflict.kind !== "exists") return "";
  const sizeOf = (name) => allEntries().find((e) => e.name === name)?.size;
  const existing = sizeOf(conflict.target);
  const incoming = sizeOf(conflict.from);
  if (existing === undefined || incoming === undefined) return "";
  return `Existing: ${formatSize(existing)} · This one: ${formatSize(incoming)}`;
}

/** Delete: resolves to true when confirmed. */
function askDelete(items) {
  return new Promise((resolve) => {
    const dialog = $("delete-dialog");
    // The title and the red button say what happens ("Delete 3 items").
    const labels = deleteLabels(items);
    $("delete-title").textContent = labels.title;
    $("delete-ok").textContent = labels.button;
    $("delete-text").textContent = deleteQuestion(items);
    // Name what goes: the first few names, then "…and 2 more". Each name
    // is set with textContent (via el), so a name like "<b>x" stays text.
    // One item is already named in the question above, so no list then.
    const { names, more } = deleteNames(items);
    $("delete-names").replaceChildren(...(items.length > 1 ? names.map((n) => el("li", "", n)) : []));
    $("delete-names").classList.toggle("hidden", items.length <= 1);
    $("delete-more").textContent = items.length > 1 ? andMore(more) : "";
    $("delete-more").classList.toggle("hidden", items.length <= 1 || more === 0);
    dialog.returnValue = "";
    const onClose = () => {
      dialog.removeEventListener("close", onClose);
      resolve(dialog.returnValue === "delete");
    };
    dialog.addEventListener("close", onClose);
    dialog.showModal();
    $("delete-cancel").focus(); // Enter on its own never deletes
  });
}

/**
 * Move to… / Copy to…: a folder tree (role="tree"). Resolves to
 * { dest } or null. Folders you can't use (a moved folder itself and
 * everything inside it) are shown but disabled.
 */
function askFolder(op, items) {
  return new Promise((resolve) => {
    const dialog = $("picker-dialog");
    const tree = $("picker-tree");
    const moving = op === "move";
    $("picker-title").textContent = moving ? "Move to…" : "Copy to…";
    $("picker-ok").textContent = moving ? "Move here" : "Copy here";
    $("picker-error").textContent = "";
    $("picker-hint").textContent = "";
    tree.replaceChildren();
    const folders = folderTree(allEntries(), extraFolders());
    let chosen = currentFolder();
    const nodes = [];
    for (const folder of folders) {
      const li = el("li", "tree-item", folder.depth === 0 ? folder.name : `📁 ${folder.name}`);
      li.setAttribute("role", "treeitem");
      li.setAttribute("aria-level", String(folder.depth + 1));
      li.style.setProperty("--depth", String(folder.depth));
      li.title = folder.path || "Top level";
      li.dataset.path = folder.path;
      const blocked = items.some((i) => i.type === "folder" && isAtOrInside(folder.path, i.path));
      if (blocked) li.setAttribute("aria-disabled", "true");
      li.addEventListener("click", () => pick(folder.path));
      li.addEventListener("dblclick", () => {
        pick(folder.path);
        submit();
      });
      nodes.push(li);
      tree.append(li);
    }
    // `byUser` is false for the folder we start on (the current one). If
    // that one can't be used (e.g. "They're already in that folder") we
    // don't greet the user with a red error before they chose anything:
    // a neutral hint asks them to pick, and the OK button stays disabled.
    // Red only appears after THEY pick a folder that doesn't work.
    const pick = (path, focus = true, byUser = true) => {
      chosen = path;
      for (const n of nodes) {
        const on = n.dataset.path === path;
        n.setAttribute("aria-selected", String(on));
        n.tabIndex = on ? 0 : -1;
        if (on && focus) n.focus();
      }
      const problem = moving ? dropProblem(items, path) : copyProblem(items, path);
      $("picker-error").textContent = byUser ? problem : "";
      $("picker-hint").textContent = problem && !byUser ? "Choose a destination folder." : "";
      $("picker-ok").disabled = problem !== "";
    };
    const onKey = (e) => {
      const at = nodes.findIndex((n) => n.dataset.path === chosen);
      const next = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: nodes.length - 1 }[e.key];
      if (next !== undefined) {
        e.preventDefault();
        pick(nodes[Math.max(0, Math.min(nodes.length - 1, next))].dataset.path);
      }
    };
    let answer = null;
    const submit = () => {
      if ($("picker-ok").disabled) return;
      answer = { dest: chosen };
      dialog.close();
    };
    const onSubmit = (e) => {
      e.preventDefault();
      submit();
    };
    const onCancel = () => dialog.close();
    const onClose = () => {
      tree.removeEventListener("keydown", onKey);
      $("picker-form").removeEventListener("submit", onSubmit);
      $("picker-cancel").removeEventListener("click", onCancel);
      dialog.removeEventListener("close", onClose);
      tree.replaceChildren();
      resolve(answer);
    };
    tree.addEventListener("keydown", onKey);
    $("picker-form").addEventListener("submit", onSubmit);
    $("picker-cancel").addEventListener("click", onCancel);
    dialog.addEventListener("close", onClose);
    dialog.showModal();
    pick(chosen, true, false);
  });
}

/** Copying a folder into itself would never end; everything else is fine. */
function copyProblem(items, dest) {
  for (const item of items) {
    if (item.type === "folder" && isAtOrInside(dest, item.path)) return `Can't copy “${item.name}” into itself.`;
  }
  return "";
}

// ---- The actions ---------------------------------------------------------------------

/** New folder… in `here` (the current folder, or a folder in the tree). */
export async function newFolder(here = currentFolder()) {
  if (busyRefusal() || blocked("folders", "Creating a folder")) return;
  const taken = (name) => (itemForKey(`d:${joinPath(here, name)}`) || allEntries().some((e) => e.name === joinPath(here, name))
    ? "Something with that name is already here."
    : "");
  const name = await askName({ title: "New folder", label: `Name of the new folder in ${folderLabel(here)}`, initial: "", ok: "Create", folder: here, taken });
  if (name === null) return focusList();
  const path = joinPath(here, name);
  await hooks.run(async () => {
    await invoke("fm_mkdir", { path });
    await refresh();
    setSelection([keyOf({ type: "folder", path })]);
    showInTree(path); // open the tree down to the new folder
    return `Created the folder “${name}”.`;
  });
  focusList();
}

/** Rename… the selection (or, from the folder tree, one given folder). */
export async function rename(items = targets()) {
  if (busyRefusal() || blocked("rename", "Renaming")) return;
  if (items.length !== 1) {
    hooks.message(items.length ? "Rename works on one item at a time." : "Select something to rename.");
    return;
  }
  const item = items[0];
  const old = leafOf(pathOf(item));
  const folder = parentOf(pathOf(item));
  const name = await askName({ title: item.type === "folder" ? "Rename folder" : "Rename", label: "New name", initial: old, ok: "Rename", folder, selectStem: item.type !== "folder" });
  if (name === null || name === old) return focusList();
  await doOp({ op: "rename", items: [refOf(item)], newName: name }, { renamed: { from: old, to: name } });
}

export async function moveOrCopyTo(op) {
  if (busyRefusal() || blocked("moveCopy", "Moving or copying")) return;
  const items = targets();
  if (!items.length) return hooks.message("Select something first.");
  const answer = await askFolder(op, items);
  if (!answer) return focusList();
  await doOp({ op, items: items.map(refOf), dest: answer.dest });
}

export function cutOrCopy(mode) {
  if (blocked("moveCopy", "Cut, copy and paste")) return;
  const items = targets();
  if (!items.length) return hooks.message("Select something first.");
  clipboard = { mode, items, keys: new Set(items.map(keyOf)) };
  refreshMarks();
  const what = items.length === 1 ? `“${leafOf(pathOf(items[0]))}”` : plural(items.length, "item");
  hooks.message(`${mode === "cut" ? "Cut" : "Copied"} ${what}. Open a folder and press Ctrl+V (Paste).`);
}

export async function paste(dest = currentFolder()) {
  if (blocked("moveCopy", "Paste")) return;
  if (!clipboard) return hooks.message("Nothing to paste: Cut or Copy something first.");
  const { mode, items } = clipboard;
  const moving = mode === "cut";
  const problem = moving ? dropProblem(items, dest) : copyProblem(items, dest);
  if (problem) return hooks.message(problem);
  const result = await doOp({ op: moving ? "move" : "copy", items: items.map(refOf), dest });
  // A cut is used up once pasted (like any file manager); a copy can be
  // pasted again.
  if (result && moving) {
    clipboard = null;
    refreshMarks();
  }
}

export async function duplicate() {
  if (blocked("moveCopy", "Duplicate")) return;
  const items = targets();
  if (!items.length) return;
  const folder = parentOf(pathOf(items[0]));
  if (items.some((i) => parentOf(pathOf(i)) !== folder)) {
    return hooks.message("Duplicate works on items from one folder.");
  }
  // Same folder = every name clashes: always "keep both" → "photo (2).jpg".
  await doOp({ op: "copy", items: items.map(refOf), dest: folder }, { autoDecision: "keepBoth" });
}

/** Delete… the selection (or, from the folder tree, one given folder). */
export async function remove(items = targets()) {
  if (busyRefusal() || blocked("delete", "Deleting")) return;
  if (!items.length) return hooks.message("Select something to delete.");
  if (!(await askDelete(items))) return focusList();
  await hooks.run(async () => {
    const result = await invoke("fm_delete", { items: items.map(refOf) });
    await refresh();
    const parts = [`Deleted ${plural(result.deleted, "file")}.`];
    if (result.errors.length) parts.push(`Problems: ${result.errors.join("; ")}`);
    return parts.join(" ");
  });
  focusList();
}

/**
 * Export…: one file keeps its "Save as" dialog (export_entry). Anything
 * else (a folder, several items) goes into a folder the user picks in the
 * system's folder dialog, keeping the folder structure (fm_export). The
 * page sends only ids and vault folder names; Rust asks for the folder,
 * cleans every name and never overwrites anything (pyxis-core export.rs).
 */
export async function exportSelection(items = targets()) {
  if (busyRefusal() || blocked("export", "Exporting")) return;
  if (!items.length) return hooks.message("Select something to export.");
  if (items.length === 1 && items[0].type === "entry") {
    await hooks.run(async () => {
      const saved = await invoke("export_entry", { id: items[0].id });
      return saved ? `Saved to ${saved}` : "";
    });
    return focusList();
  }
  await hooks.run(async () => {
    // Decrypting many files can take a while: like a copy, Lock is greyed
    // out meanwhile (Cancel stops it; auto-lock or quitting stop it too,
    // and the file being written is removed).
    hooks.setLockBlocked(true);
    let result;
    try {
      result = await invoke("fm_export", { items: items.map(refOf) });
    } finally {
      hooks.setLockBlocked(false);
    }
    return result ? describeExport(result) : "";
  });
  focusList();
}

/**
 * Android: "Save to device…". One file goes through Android's "Save as"
 * picker; several files, folders or both into one folder the user picks,
 * keeping the vault's folders (devicesave.rs). The copies are not
 * encrypted, so we ask first, once per save, with the number of files.
 * Backing out of the picker does nothing.
 */
export async function saveToDevice(items = targets()) {
  if (busyRefusal() || blocked("export", "Saving")) return;
  if (!canSave(items)) return hooks.message("Select something to save.");
  const question = saveQuestion(countFiles(items, allEntries()), isSingleFile(items));
  if (!(await askConfirm(question, "Save"))) return focusList();
  await hooks.run(async () => {
    // Like Export: Lock waits (Cancel stops it; leaving the app locks and
    // stops it too, and the file in progress is removed).
    hooks.setLockBlocked(true);
    let result;
    try {
      result = await invoke("save_to_device", { items: items.map(refOf) });
    } finally {
      hooks.setLockBlocked(false);
    }
    return describeSave(result);
  });
  focusList();
}

// ---- Context menu ----------------------------------------------------------------------

let menuReturn = null; // where focus goes when the menu closes

export function closeMenu(restoreFocus = true) {
  const menu = $("context-menu");
  if (menu.classList.contains("hidden")) return;
  menu.classList.add("hidden");
  menu.replaceChildren();
  if (restoreFocus) (menuReturn ?? focusList)();
  menuReturn = null;
}

/**
 * Fills and shows the context menu at `point`. `build(add, separator)`
 * adds the entries; the menu keeps itself inside the window and focuses its
 * first usable entry.
 */
function showMenu(point, build) {
  const menu = $("context-menu");
  menu.replaceChildren();
  const entries = [];
  const add = (label, action, { shortcut = "", disabled = false, danger = false } = {}) => {
    const button = el("button", `menu-item${danger ? " danger" : ""}`);
    button.setAttribute("role", "menuitem");
    button.tabIndex = -1;
    button.disabled = disabled;
    button.append(el("span", "", label), el("span", "menu-key", shortcut));
    button.addEventListener("click", () => {
      closeMenu(false);
      action();
    });
    entries.push(button);
    menu.append(button);
  };
  const separator = () => {
    const hr = el("div", "menu-sep");
    hr.setAttribute("role", "separator");
    menu.append(hr);
  };
  build(add, separator);
  menu.classList.remove("hidden");
  // Keep the menu inside the window. Position via CSS variables (our CSP
  // forbids inline style attributes; setting a custom property is fine).
  const box = menu.getBoundingClientRect();
  const x = Math.max(4, Math.min(point.x, innerWidth - box.width - 4));
  const y = Math.max(4, Math.min(point.y, innerHeight - box.height - 4));
  menu.style.setProperty("--x", `${x}px`);
  menu.style.setProperty("--y", `${y}px`);
  const first = entries.find((b) => !b.disabled);
  first?.focus();
}

/** Shows the menu at `point` for the selection (`key` set) or the folder. */
function openMenu(point, key) {
  showMenu(point, (add, separator) => buildItemMenu(add, separator, key));
}

function buildItemMenu(add, separator, key) {
  const items = key ? targets() : [];
  const busy = hooks.isBusy();
  if (items.length) {
    const single = items.length === 1 ? items[0] : null;
    if (single && (single.type === "folder" || ["image", "video"].includes(single.entry?.kind))) {
      add("Open", () => openItem(single), { shortcut: "Enter" });
    }
    add("Rename…", rename, { shortcut: "F2", disabled: !single || busy || !can("rename") });
    // Not offered where it can't work (Android: Rust refuses it anyway).
    if (allows("export")) add("Export…", exportSelection, { shortcut: "Ctrl+E", disabled: busy || !can("export") });
    // Android: decrypted copies through the system pickers.
    if (allows("saveToDevice")) add("Save to device…", () => saveToDevice(items), { disabled: busy || !can("export") });
    add("Tags…", openTagDialog, { disabled: busy || !can("tags") });
    separator();
    add("Cut", () => cutOrCopy("cut"), { shortcut: "Ctrl+X", disabled: !can("moveCopy") });
    add("Copy", () => cutOrCopy("copy"), { shortcut: "Ctrl+C", disabled: !can("moveCopy") });
    if (single && single.type === "folder" && clipboard) {
      add("Paste into this folder", () => paste(single.path), { disabled: busy || !can("moveCopy") });
    }
    add("Duplicate", duplicate, { disabled: busy || !can("moveCopy") });
    add("Move to…", () => moveOrCopyTo("move"), { disabled: busy || !can("moveCopy") });
    add("Copy to…", () => moveOrCopyTo("copy"), { disabled: busy || !can("moveCopy") });
    separator();
    add("Delete…", remove, { shortcut: "Del", disabled: busy || !can("delete"), danger: true });
  } else {
    add("New folder…", newFolder, { shortcut: "Ctrl+Shift+N", disabled: busy || !can("folders") });
    add("Paste here", () => paste(), { shortcut: "Ctrl+V", disabled: !clipboard || busy || !can("moveCopy") });
    add("Select all", selectAll, { shortcut: "Ctrl+A" });
  }
}

/** The folder item for a vault folder path ("" = the top level: null). */
const folderItem = (path) => (path ? itemForKey(keyOf({ type: "folder", path })) : null);

/**
 * The menu for ONE folder in the folder tree. It acts on that folder, not on
 * the file selection: the same actions as a folder card's menu that make
 * sense there. The top level ("Vault") only offers New folder and Paste.
 */
function openFolderMenu(point, path) {
  const folder = folderItem(path);
  if (path && !folder) return; // gone meanwhile
  const busy = hooks.isBusy();
  showMenu(point, (add, separator) => {
    add("Open", () => openItem(folder ?? { type: "folder", path: "" }), { shortcut: "Enter" });
    add("New folder inside…", () => newFolder(path), { disabled: busy || !can("folders") });
    if (clipboard) {
      add(path ? "Paste into this folder" : "Paste here", () => paste(path), { shortcut: "Ctrl+V", disabled: busy || !can("moveCopy") });
    }
    if (!folder) return;
    add("Rename…", () => rename([folder]), { shortcut: "F2", disabled: busy || !can("rename") });
    if (allows("export")) add("Export…", () => exportSelection([folder]), { disabled: busy || !can("export") });
    if (allows("saveToDevice")) add("Save to device…", () => saveToDevice([folder]), { disabled: busy || !can("export") });
    add("Move to…", () => moveFolderTo(folder), { disabled: busy || !can("moveCopy") });
    separator();
    add("Delete…", () => remove([folder]), { shortcut: "Del", disabled: busy || !can("delete"), danger: true });
  });
}

/** "Move to…" for one folder (from the tree menu). */
async function moveFolderTo(folder) {
  if (busyRefusal() || blocked("moveCopy", "Moving")) return;
  const answer = await askFolder("move", [folder]);
  if (!answer) return;
  await doOp({ op: "move", items: [refOf(folder)], dest: answer.dest });
}

function onMenuKey(e) {
  const menu = $("context-menu");
  const items = [...menu.querySelectorAll(".menu-item:not(:disabled)")];
  const at = items.indexOf(document.activeElement);
  const move = { ArrowDown: 1, ArrowUp: -1 }[e.key];
  if (move) {
    e.preventDefault();
    items[(at + move + items.length) % items.length]?.focus();
  } else if (e.key === "Home" || e.key === "End") {
    e.preventDefault();
    items[e.key === "Home" ? 0 : items.length - 1]?.focus();
  } else if (e.key === "Escape" || e.key === "Tab") {
    e.preventDefault();
    e.stopPropagation();
    closeMenu();
  }
}

// ---- Drag and drop (inside the window) -------------------------------------------------

function randomToken() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

const isOurs = (e) => dragging !== null && [...(e.dataTransfer?.types ?? [])].includes(DRAG_TYPE);

/** Hooks for browser.js: what the list calls on right-click, drag and drop. */
export const fmHooks = {
  contextMenu: (point, key) => {
    menuReturn = key ? () => focusList() : null;
    openMenu(point, key);
  },
  dragStart: (e) => {
    const items = selectedItems();
    if (!items.length || hooks.isBusy()) {
      e.preventDefault();
      return;
    }
    dragging = { token: randomToken(), items };
    // Only the token travels with the drag; the items stay in this page.
    e.dataTransfer.setData(DRAG_TYPE, dragging.token);
    e.dataTransfer.effectAllowed = "copyMove";
    // A small ghost beside the pointer + the live "Move N files to: …"
    // line, so the ghost never hides the folder you aim at.
    startDrag(e, items);
  },
  // `node` (optional): the element under the pointer, for the highlight
  // and the tip next to it (dragfeedback.js).
  canDrop: (e, folder, node = null) => {
    if (!isOurs(e) || hooks.isBusy() || !can("moveCopy")) return false;
    const copy = e.ctrlKey || e.altKey;
    const problem = copy ? copyProblem(dragging.items, folder) : dropProblem(dragging.items, folder);
    if (problem) return false;
    e.dataTransfer.dropEffect = copy ? "copy" : "move";
    if (e.type === "dragover") hoverTarget(e, folder, node);
    return true;
  },
  drop: (e, folder) => {
    if (!dragging || e.dataTransfer.getData(DRAG_TYPE) !== dragging.token) return;
    const { items } = dragging;
    dragging = null;
    endDrag();
    const op = e.ctrlKey || e.altKey ? "copy" : "move";
    doOp({ op, items: items.map(refOf), dest: folder });
  },
  isCut: (key) => clipboard?.mode === "cut" && clipboard.keys.has(key),
  selectionChanged: () => updateBar(),
  // The folder tree (treepanel.js): one folder path at a time. Esc or an
  // action puts the focus back into the tree (`returnFocus`).
  folderMenu: (point, path, returnFocus) => {
    menuReturn = returnFocus ?? null;
    openFolderMenu(point, path);
  },
  renameFolder: (path) => {
    const folder = folderItem(path);
    if (folder) rename([folder]);
  },
  deleteFolder: (path) => {
    const folder = folderItem(path);
    if (folder) remove([folder]);
  },
  pasteInto: (path) => paste(path),
  newFolderIn: (path) => newFolder(path),
};

// ---- The selection bar ------------------------------------------------------------------

function updateBar() {
  const n = selectedCount();
  $("fm-count").textContent = n ? `${n} selected` : "";
  for (const id of ["fm-rename", "fm-cut", "fm-copy", "fm-move", "fm-copyto", "fm-export", "fm-tags", "fm-delete", "fm-clear"]) {
    $(id).classList.toggle("hidden", n === 0);
  }
  // Android only (index.html: android-only).
  $("fm-save").classList.toggle("hidden", n === 0 || !allows("saveToDevice"));
  $("fm-rename").disabled = n !== 1 || !can("rename");
  $("fm-cut").disabled = !can("moveCopy");
  $("fm-copy").disabled = !can("moveCopy");
  $("fm-move").disabled = !can("moveCopy");
  $("fm-copyto").disabled = !can("moveCopy");
  $("fm-export").disabled = !can("export");
  $("fm-save").disabled = !can("export");
  $("fm-tags").disabled = !can("tags") || Boolean(tagView().readOnly);
  $("fm-delete").disabled = !can("delete");
  $("fm-paste").disabled = !can("moveCopy");
  $("fm-paste").classList.toggle("hidden", !clipboard);
  $("fm-clip").textContent = clipboard
    ? `${clipboard.mode === "cut" ? "Cut" : "Copied"}: ${clipboard.items.length} item${clipboard.items.length === 1 ? "" : "s"}`
    : "";
  $("fm-bar").classList.toggle("hidden", n === 0 && !clipboard);
}

// ---- Keyboard ---------------------------------------------------------------------------

function onKey(e) {
  if ($("screen-vault").classList.contains("hidden")) return;
  if (!$("viewer").classList.contains("hidden")) return;
  if (document.querySelector("dialog[open]")) return; // a dialog has the keys
  if (!$("context-menu").classList.contains("hidden")) return onMenuKey(e);
  const t = e.target;
  // The folder tree has its own keys for the focused folder (treepanel.js).
  if (t instanceof Element && t.closest("#folder-tree")) return;
  if (t instanceof HTMLInputElement || t instanceof HTMLSelectElement || t instanceof HTMLTextAreaElement) return;
  const ctrl = e.ctrlKey || e.metaKey;
  const key = e.key.length === 1 ? e.key.toLowerCase() : e.key;
  let handled = true;
  if (key === "F2" && !ctrl) rename();
  else if (key === "Delete" && !ctrl) remove();
  else if (ctrl && e.shiftKey && key === "n") newFolder();
  else if (ctrl && !e.shiftKey && key === "a") selectAll();
  else if (ctrl && !e.shiftKey && key === "x") cutOrCopy("cut");
  else if (ctrl && !e.shiftKey && key === "c") cutOrCopy("copy");
  else if (ctrl && !e.shiftKey && key === "v") paste();
  else if (ctrl && !e.shiftKey && key === "z") undo();
  else if (ctrl && !e.shiftKey && key === "e") exportSelection();
  else if (key === "Escape") {
    if (clipboard) {
      clipboard = null;
      refreshMarks();
    }
    clearSelection();
  } else if (key === "ContextMenu" || (e.shiftKey && key === "F10")) {
    const focus = focusedItem() ?? selectedItems()[0];
    const node = focus ? nodeForKey(keyOf(focus)) : null;
    const box = node ? node.getBoundingClientRect() : $("grid").getBoundingClientRect();
    fmHooks.contextMenu({ x: box.left + 20, y: box.top + 20 }, focus ? keyOf(focus) : null);
  } else handled = false;
  if (handled) e.preventDefault();
}

// ---- Setup ----------------------------------------------------------------------------

export function initFileManager(newHooks) {
  hooks = { ...hooks, ...newHooks };
  document.addEventListener("keydown", onKey);
  document.addEventListener("dragend", () => {
    dragging = null;
    endDrag();
  });
  // A click anywhere outside the menu closes it.
  document.addEventListener("pointerdown", (e) => {
    if (!e.target.closest?.("#context-menu")) closeMenu(false);
  });
  window.addEventListener("blur", () => closeMenu(false));
  // Wrapped in arrows: these functions take optional arguments, and a click
  // handler would otherwise pass them the click event.
  $("btn-new-folder").addEventListener("click", () => newFolder());
  $("fm-rename").addEventListener("click", () => rename());
  $("fm-cut").addEventListener("click", () => cutOrCopy("cut"));
  $("fm-copy").addEventListener("click", () => cutOrCopy("copy"));
  $("fm-move").addEventListener("click", () => moveOrCopyTo("move"));
  $("fm-copyto").addEventListener("click", () => moveOrCopyTo("copy"));
  $("fm-export").addEventListener("click", () => exportSelection());
  $("fm-save").addEventListener("click", () => saveToDevice());
  $("fm-delete").addEventListener("click", () => remove());
  $("fm-clear").addEventListener("click", () => {
    clearSelection();
    focusList();
  });
  $("fm-paste").addEventListener("click", () => paste());
  $("undo-btn").addEventListener("click", undo);
  $("undo-close").addEventListener("click", hideUndo);
  updateBar();
}

/** On Lock: forget the clipboard, the drag, Undo, and close every piece. */
export function clearFileManager() {
  clipboard = null;
  dragging = null;
  lastUndo = null;
  endDrag();
  hideUndo();
  closeMenu(false);
  for (const id of ["name-dialog", "picker-dialog", "conflict-dialog", "delete-dialog"]) {
    if ($(id).open) $(id).close();
  }
  $("picker-tree").replaceChildren();
  updateBar();
}
