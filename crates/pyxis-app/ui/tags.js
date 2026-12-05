// Tags in the page (step 11c): the "Tags…" dialog for the selected items,
// "Manage tags…" (rename or delete a tag on every file; its link is at the
// top of the tag browser), and the "tags couldn't be read" notice.
// Filtering by tags is the tag browser's job (tagpanel.js): the navbar's
// "Tags" button opens it. (There used to be a tag dropdown in the navbar
// too; two controls for one thing confused more than they helped.)
//
// Where tags live: in Rust, encrypted in the vault's container index
// (pyxis-core tags.rs, docs/FORMAT.md §4), never in file names. The page only sees
// them after unlocking (each listed entry has `tags`), and every change is
// a command (`tags_add`, `tags_remove`, `tags_rename`, `tags_delete`) that
// Rust checks and saves. Rules and sentences are in tagtext.js.
//
// The selection logic and the list drawing stay in browser.js; this file
// only reads the selection and asks browser.js to filter.

import { invoke } from "./api.js";
import { can } from "./container.js";
import { $, el } from "./util.js";
import { allEntries, focusList, focusedItem, refresh, selectedItems, tagView } from "./browser.js";
import { clearError, showError, toPyxisError } from "./errors.js";
import { describeTagChange, normalizeTag, selectionTags } from "./tagtext.js";

let hooks = {
  isBusy: () => false,
  message: (_text) => {},
  focusList, // back to the file list when the tag dialog closes
};

// The items the tag dialog works on (fixed while it is open).
let dialogItems = [];

/** What Rust wants for an item: ids for files, paths for folders. */
const refOf = (item) => (item.type === "folder" ? { type: "folder", path: item.path } : { type: "entry", id: item.id });

/** The selection, or the focused item when nothing is selected. */
function targets() {
  const items = selectedItems();
  if (items.length) return items;
  const focused = focusedItem();
  return focused ? [focused] : [];
}

/** The FILE entries the items stand for (a folder = every file inside). */
function filesOf(items) {
  const all = allEntries();
  const ids = new Set();
  for (const item of items) {
    if (item.type === "folder") {
      for (const e of all) if (e.name.startsWith(`${item.path}/`)) ids.add(e.id);
    } else ids.add(item.id);
  }
  // Fresh entries (with their current tags), not the ones captured earlier.
  return all.filter((e) => ids.has(e.id));
}

// ---- "Manage tags…" link and the tags notice --------------------------------------

/** Updates the Manage link and the tags notice. browser.js calls this. */
export function tagsChanged() {
  const { tags, selected, problem, readOnly } = tagView();
  // Nothing to manage: hide the "Manage tags…" link (in the tag browser).
  const none = tags.length === 0 && selected.length === 0;
  $("btn-tags").classList.toggle("hidden", none);
  const note = $("tags-note");
  if (problem) {
    showError(note, problem);
    note.classList.remove("hidden");
  } else {
    clearError(note);
    note.classList.add("hidden");
  }
  $("fm-tags").disabled = readOnly || !can("tags");
}

// ---- The "Tags…" dialog (selected items) ---------------------------------------------

/** Opens the tag dialog for the selection (fm-bar button, context menu). */
export function openTagDialog() {
  if (hooks.isBusy()) return hooks.message("Busy: wait for the current task to finish.");
  const items = targets();
  if (!items.length) return hooks.message("Select files or folders to tag.");
  if (tagView().readOnly) {
    const problem = tagView().problem;
    return hooks.message(problem?.message ?? "Tags were saved by a newer version of Pyxis; this version can show them but not change them.");
  }
  dialogItems = items;
  $("tag-input").value = "";
  clearError($("tag-error"));
  $("tag-status").textContent = "";
  renderTagDialog();
  $("tag-dialog").showModal();
  $("tag-input").focus();
}

function renderTagDialog() {
  const files = filesOf(dialogItems);
  const n = files.length;
  $("tag-for").textContent =
    n === 0 ? "No files selected (empty folders can't have tags)." : `For ${n} file${n === 1 ? "" : "s"}.`;
  const list = $("tag-current");
  list.replaceChildren();
  const current = selectionTags(files);
  if (!current.length) list.append(el("li", "muted small-text", "No tags yet."));
  for (const t of current) {
    const li = el("li", "tag-row");
    li.append(el("span", "tag-chip", t.name));
    if (!t.all) {
      li.append(el("span", "muted small-text", `on ${t.count} of ${n}`));
      const all = el("button", "small", "Add to all");
      all.type = "button";
      all.setAttribute("aria-label", `Add “${t.name}” to all selected files`);
      all.addEventListener("click", () => change("tags_add", "add", t.name));
      li.append(all);
    }
    const remove = el("button", "small", "Remove");
    remove.type = "button";
    remove.setAttribute("aria-label", `Remove “${t.name}” from the selected files`);
    remove.addEventListener("click", () => change("tags_remove", "remove", t.name));
    li.append(remove);
    list.append(li);
  }
  // Suggestions while typing: every tag in the vault.
  $("tag-suggestions").replaceChildren(...tagView().tags.map((t) => new Option(t.name)));
  $("tag-add").disabled = n === 0;
}

/** Runs one add/remove for the dialog's items and shows what happened. */
async function change(command, verb, tag) {
  clearError($("tag-error"));
  try {
    const result = await invoke(command, { items: dialogItems.map(refOf), tag });
    await refresh();
    $("tag-status").textContent = describeTagChange(result, verb);
    renderTagDialog();
    return true;
  } catch (e) {
    showError($("tag-error"), e);
    return false;
  }
}

$("tag-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  // Instant feedback with Rust's own words; Rust checks again anyway.
  const { tag, problem } = normalizeTag($("tag-input").value);
  if (problem) {
    showError($("tag-error"), { code: "invalid-input", message: problem });
    $("tag-input").focus();
    return;
  }
  if (await change("tags_add", "add", tag)) $("tag-input").value = "";
  $("tag-input").focus();
});
$("tag-close").addEventListener("click", () => $("tag-dialog").close());
$("tag-dialog").addEventListener("close", () => {
  dialogItems = [];
  hooks.focusList();
});

// ---- Manage tags (rename / delete everywhere) -------------------------------------

function openManage() {
  if (hooks.isBusy()) return hooks.message("Busy: wait for the current task to finish.");
  clearError($("tags-error"));
  $("tags-status").textContent = "";
  renderManage();
  $("tags-dialog").showModal();
  $("tags-all").querySelector("button")?.focus();
}

function renderManage() {
  const { tags, readOnly } = tagView();
  const list = $("tags-all");
  list.replaceChildren();
  if (!tags.length) list.append(el("li", "muted small-text", "No tags in this vault."));
  for (const t of tags) {
    const li = el("li", "tag-row");
    li.append(el("span", "tag-chip", t.name), el("span", "muted small-text", `${t.count} file${t.count === 1 ? "" : "s"}`));
    const rename = el("button", "small", "Rename…");
    rename.type = "button";
    rename.disabled = readOnly;
    rename.setAttribute("aria-label", `Rename the tag “${t.name}”`);
    rename.addEventListener("click", () => startRename(li, t));
    const del = el("button", "small danger", "Delete…");
    del.type = "button";
    del.disabled = readOnly;
    del.setAttribute("aria-label", `Delete the tag “${t.name}”`);
    del.addEventListener("click", () => confirmDelete(li, t));
    li.append(rename, del);
    list.append(li);
  }
}

/** Swaps a row for "new name [Save] [Cancel]". */
function startRename(li, t) {
  li.replaceChildren();
  const input = el("input", "tag-rename-input");
  input.type = "text";
  input.value = t.name;
  input.setAttribute("aria-label", `New name for the tag “${t.name}”`);
  const save = el("button", "small primary", "Save");
  save.type = "button";
  const cancel = el("button", "small", "Cancel");
  cancel.type = "button";
  const go = async () => {
    const { tag, problem } = normalizeTag(input.value);
    if (problem) return showError($("tags-error"), { code: "invalid-input", message: problem });
    await manage("tags_rename", "rename", { from: t.name, to: tag });
  };
  save.addEventListener("click", go);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      go();
    } else if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      renderManage();
    }
  });
  cancel.addEventListener("click", renderManage);
  li.append(input, save, cancel);
  input.focus();
  input.select();
}

/** Swaps a row for "Delete “X” from N files? [Delete] [Keep]". */
function confirmDelete(li, t) {
  li.replaceChildren();
  li.append(el("span", "", `Delete “${t.name}” from ${t.count} file${t.count === 1 ? "" : "s"}? The files stay.`));
  const yes = el("button", "small danger-fill", "Delete");
  yes.type = "button";
  const no = el("button", "small", "Keep");
  no.type = "button";
  yes.addEventListener("click", () => manage("tags_delete", "delete", { tag: t.name }));
  no.addEventListener("click", renderManage);
  li.append(yes, no);
  no.focus(); // the safe choice has the focus
}

async function manage(command, verb, args) {
  clearError($("tags-error"));
  try {
    const result = await invoke(command, args);
    await refresh();
    $("tags-status").textContent = describeTagChange(result, verb);
  } catch (e) {
    showError($("tags-error"), toPyxisError(e));
    // The list may be out of date (e.g. "no such tag": renamed elsewhere).
    await refresh().catch(() => {});
  }
  renderManage();
}

$("tags-close").addEventListener("click", () => $("tags-dialog").close());

// ---- Setup -------------------------------------------------------------------------

export function initTags(newHooks) {
  hooks = { ...hooks, ...newHooks };
  $("btn-tags").addEventListener("click", openManage);
  $("fm-tags").addEventListener("click", openTagDialog);
  tagsChanged();
}

/** On Lock: close both dialogs (browser.js already forgot the tags). */
export function closeTagDialogs() {
  for (const id of ["tag-dialog", "tags-dialog"]) if ($(id).open) $(id).close();
  $("tag-current").replaceChildren();
  $("tags-all").replaceChildren();
  $("tag-suggestions").replaceChildren();
}
