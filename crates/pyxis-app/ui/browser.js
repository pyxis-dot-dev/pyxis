// The file browser: folders, breadcrumbs, grid/list views, sort and search,
// plus the selection (click, Ctrl+click, Shift+click, arrow keys).
//
// The data comes from Rust's `list_entries` (ids, names, sizes, kinds). All
// folder logic lives in tree.js, the selection rules in fm.js; this file only
// draws and reacts. What happens to selected items (rename, move, delete,
// drag and drop, the context menu) is in filemanager.js, reached through
// `hooks.fm`. The folder tree on the left is treepanel.js, the rubber-band
// selection rubberband.js; both are fed from here.
//
// Tags (step 11c): each entry from Rust carries `tags`; the tag browser
// (tagpanel.js) calls `setTagSelection`, and a filtered view is shown like
// search results (flat, across the vault or the current folder). The tag
// editing itself lives in tags.js.

import { invoke, thumbUrl, fullUrl } from "./api.js";
import { diagStep } from "./diag.js";
import { bindVideoThumb, watchThumbs, unwatchThumbs, resetThumbWatch } from "./vidthumbs.js";
import { $, el, formatSize, loadJson, saveJson } from "./util.js";
import { clickSelect, keyOf, pruneSelection, stepKey } from "./fm.js";
import { DAMAGED_HELP, damagedNote, emptyState, pendingNote, plural } from "./messages.js";
import { describeTags, filterByTags, pruneTags } from "./tagcloud.js";
import { sortDirLabel } from "./layouttext.js";
import {
  folderChain,
  folderExists,
  imagesIn,
  listFolder,
  normalizeEntries,
  parentFolder,
  searchEntries,
  sortItems,
} from "./tree.js";
import { clearTree, initTree, revealInTree, updateTree } from "./treepanel.js";
import { cancelRubberBand, initRubberBand } from "./rubberband.js";
// Android: the touch rules (tap, long press, "⋯") instead of the mouse ones.
import { isAndroid } from "./platform.js";
import { LONG_PRESS_MS, movedTooFar, tapAction } from "./touch.js";

const PREFS_KEY = "pyxis.browser.v1";

// ---- State -------------------------------------------------------------------
// One plain object holds everything the browser shows. Every change goes
// through `render()`, which redraws from this state. Simple and predictable.

const state = {
  entries: [], // normalised entries (see tree.js)
  byId: new Map(), // entry id -> entry, so looking up a selected file is instant
  folderCounts: new Map(), // folder path -> recursive file count (O(1) folder lookup)
  folder: "", // current folder path, "" = top level
  query: "", // search text; non-empty = flat search results
  // Empty folders (kept by a hidden marker entry; Rust lists them apart).
  extraFolders: [],
  damaged: 0,
  // The selection: keys ("f:<id>" / "d:<path>", see fm.js), the anchor of
  // Shift+click ranges, the item with keyboard focus, and the keys in the
  // order they are shown (filled by render()).
  selected: new Set(),
  anchor: null,
  focusKey: null,
  order: [],
  orderIndex: new Map(), // key -> index in state.order
  // Entries the index hasn't checked yet because indexing was cancelled.
  pending: 0,
  // False until the first listing after unlocking has arrived. Until then
  // the vault may be indexing (a big vault can take minutes), and an empty
  // list means "not read yet", NOT "this vault is empty".
  loaded: false,
  // Bumped on every Lock. A listing that was still running when you locked
  // comes back with an old number and is thrown away, so no names reach a
  // locked page.
  generation: 0,
  // Remembered between runs (no secrets: just view settings).
  // `searchScope`: "all" (whole vault) or "folder" (the current folder).
  // Tags: every tag with its file count (from Rust), the chosen tags
  // ([] = no tag filter) and how they combine ("and" / "or"), why tags
  // couldn't be read (a PyxisError-like object) and whether they are
  // read-only (written by a newer Pyxis). All in memory only; Lock clears.
  tags: [],
  tagSel: [],
  tagMode: "and",
  tagsProblem: null,
  tagsReadOnly: false,
  prefs: { view: "grid", sortKey: "name", ascending: true, searchScope: "all", ...loadJson(PREFS_KEY, {}) },
};

// Hooks the main module fills in (opening the viewer, showing messages...).
let hooks = {
  openViewer: (_list, _index) => {},
  run: async (task) => task(),
  // filemanager.js fills these in.
  fm: {
    contextMenu: (_point, _key) => {},
    dragStart: (_event) => {},
    canDrop: (_event, _folder) => false,
    drop: (_event, _folder) => {},
    isCut: (_key) => false,
    selectionChanged: () => {},
    // The folder tree's actions on ONE folder path (filemanager.js).
    folderMenu: (_point, _path, _returnFocus) => {},
    renameFolder: (_path) => {},
    deleteFolder: (_path) => {},
    pasteInto: (_path) => {},
    newFolderIn: (_path) => {},
  },
  // tags.js / tagpanel.js: redraw the tag controls after a listing or a filter change.
  tagsChanged: () => {},
};

let searchTimer = null;
const SEARCH_DEBOUNCE_THRESHOLD = 500;
const SEARCH_DEBOUNCE_MS = 100;
let cachedGridCols = { width: -1, len: -1, cols: 1 };

export function initBrowser(newHooks) {
  hooks = { ...hooks, ...newHooks };

  $("btn-up").addEventListener("click", () => goUp());
  $("search").addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = null;
    const val = $("search").value;
    if (val === "" || state.entries.length <= SEARCH_DEBOUNCE_THRESHOLD) {
      state.query = val;
      render();
      return;
    }
    searchTimer = setTimeout(() => {
      searchTimer = null;
      state.query = $("search").value;
      render();
    }, SEARCH_DEBOUNCE_MS);
  });
  $("search").addEventListener("keydown", (e) => {
    if (e.key === "Escape") clearSearch();
  });
  $("search-scope").addEventListener("change", () => {
    state.prefs.searchScope = $("search-scope").value;
    savePrefs();
  });
  $("sort-key").addEventListener("change", () => {
    state.prefs.sortKey = $("sort-key").value;
    savePrefs();
  });
  $("sort-dir").addEventListener("click", () => {
    state.prefs.ascending = !state.prefs.ascending;
    savePrefs();
  });
  $("view-grid").addEventListener("click", () => setView("grid"));
  // The empty-state buttons do exactly what the toolbar buttons do (the
  // toolbar's own click handlers in main.js run, busy checks included).
  $("empty-add").addEventListener("click", () => $("btn-add").click());
  $("empty-add-folder").addEventListener("click", () => $("btn-add-folder").click());
  $("empty-clear-search").addEventListener("click", () => {
    clearSearch();
    $("search").focus();
  });
  $("empty-clear-tags").addEventListener("click", () => setTagSelection([]));
  $("view-list").addEventListener("click", () => setView("list"));

  // Keyboard inside the grid / list: arrows, Home/End, Space, Enter.
  for (const id of ["grid", "file-rows"]) $(id).addEventListener("keydown", onItemKey);
  // A click on empty space clears the selection; a right-click there opens
  // the menu for the current folder (New folder, Paste, Select all).
  // Android: a long press fires "contextmenu". Cancel it first thing
  // (capture), so the WebView never starts its own long-press menu,
  // selection or drag on a card; our long-press timer does the selecting.
  // (Not stopped: the item's handler returns at once on Android, and the
  // diagnostics time the whole dispatch at the window.)
  for (const id of ["grid", "file-rows"]) {
    $(id).addEventListener(
      "contextmenu",
      (e) => {
        if (!isAndroid()) return;
        e.preventDefault();
      },
      true,
    );
  }
  for (const id of ["grid", "file-table", "empty-note"]) {
    $(id).addEventListener("click", (e) => {
      if (!e.target.closest("[data-key]") && !e.ctrlKey && !e.metaKey && !e.shiftKey) clearSelection();
    });
    $(id).addEventListener("contextmenu", (e) => {
      if (e.target.closest("[data-key]")) return; // the item's own handler
      e.preventDefault();
      hooks.fm.contextMenu({ x: e.clientX, y: e.clientY }, null);
    });
  }

  // The folder tree: clicks navigate, drops and menus go to filemanager.js
  // through the same hooks the folder cards use.
  initTree({
    navigate: (path) => navigate(path),
    menu: (point, path, returnFocus) => hooks.fm.folderMenu(point, path, returnFocus),
    rename: (path) => hooks.fm.renameFolder(path),
    remove: (path) => hooks.fm.deleteFolder(path),
    paste: (path) => hooks.fm.pasteInto(path),
    newFolder: (path) => hooks.fm.newFolderIn(path),
    canDrop: (e, path, node) => hooks.fm.canDrop(e, path, node),
    drop: (e, path) => hooks.fm.drop(e, path),
  });

  // Rubber-band selection on empty space in the grid / list.
  initRubberBand({
    items: () => {
      flushItems(); // the band can reach items not built yet
      return [...document.querySelectorAll("#grid [data-key], #file-rows [data-key]")].map((node) => ({
        key: node.dataset.key,
        node,
      }));
    },
    rects: () => virtualRects(),
    selection: () => state.selected,
    apply: (next) => showBandSelection(next),
    finish: (next) => finishBandSelection(next),
    enabled: () => !$("screen-vault").classList.contains("rekeying"),
  });

  const fileArea = $("file-area");
  fileArea?.addEventListener("scroll", () => {
    if (!virt.active || virt.frame) return;
    virt.frame = requestAnimationFrame(() => {
      virt.frame = 0;
      if (virt.active) drawVirtual(false);
    });
  }, { passive: true });
  fileArea?.addEventListener("keydown", onParkedKey);
  if (typeof ResizeObserver === "function" && fileArea) {
    new ResizeObserver(() => {
      if (!virt.active) return;
      measureVirtual();
      drawVirtual(true);
    }).observe(fileArea);
  }

  // Backspace / Alt+↑ go up a folder (when not typing in a text box, and
  // when the viewer isn't open).
  document.addEventListener("keydown", (e) => {
    if ($("screen-vault").classList.contains("hidden")) return;
    if (!$("viewer").classList.contains("hidden")) return;
    if (document.querySelector("dialog[open]")) return; // a dialog has the keys
    if (e.target instanceof HTMLInputElement || e.target instanceof HTMLSelectElement) return;
    if (e.key === "Backspace" || (e.altKey && e.key === "ArrowUp")) {
      e.preventDefault();
      goUp();
    }
  });
}

function savePrefs() {
  saveJson(PREFS_KEY, state.prefs);
  render();
}

function setView(view) {
  state.prefs.view = view;
  savePrefs();
}

function goUp() {
  if (state.query) {
    clearSearch();
  } else if (state.folder) {
    navigate(parentFolder(state.folder));
  }
}

function clearSearch() {
  clearTimeout(searchTimer);
  searchTimer = null;
  state.query = "";
  $("search").value = "";
  render();
}

/** Opens a folder ("" = top level). */
export function navigate(folder) {
  clearTimeout(searchTimer);
  searchTimer = null;
  cancelRubberBand();
  if (folder !== state.folder) {
    state.selected = new Set();
    state.anchor = null;
    state.focusKey = null;
  }
  state.folder = folder;
  state.query = "";
  $("search").value = "";
  // Opening a folder leaves the tag filter too (like it leaves a search).
  if (state.tagSel.length) {
    state.tagSel = [];
    hooks.tagsChanged();
  }
  render();
}

/** The folder the user is looking at (new files are added here). */
export const currentFolder = () => state.folder;

/** All entries (normalised), e.g. for building a recursive slideshow. */
export const allEntries = () => state.entries;

/** Is a search active? */
export const isSearching = () => state.query.trim() !== "" || state.tagSel.length > 0;

/**
 * The tags as tags.js / tagpanel.js need them: all tags with counts, the
 * chosen ones and their mode, `filter` (the one chosen tag, "" if none or
 * several), the problem and read-only flag.
 */
export const tagView = () => ({
  tags: state.tags,
  selected: state.tagSel,
  mode: state.tagMode,
  filter: state.tagSel.length === 1 ? state.tagSel[0] : "",
  problem: state.tagsProblem,
  readOnly: state.tagsReadOnly,
});

/** Shows only files with `tag` ("" = all files again). A one-tag shortcut. */
export function setTagFilter(tag) {
  setTagSelection(tag ? [tag] : [], state.tagMode);
}

/**
 * Shows only files with the chosen tags, across the whole vault (a flat
 * result view, like search). `mode`: "and" (all of them) or "or" (any).
 */
export function setTagSelection(tags, mode = state.tagMode) {
  state.tagSel = [...tags];
  state.tagMode = mode === "or" ? "or" : "and";
  hooks.tagsChanged();
  render();
}

/**
 * The images visible right now, in display order: the current folder's
 * images, or the image search results.
 */
export function visibleImages() {
  return currentView().files.filter((e) => e.kind === "image");
}

/**
 * Everything the viewer can open (images AND videos) visible right now, in
 * display order. The viewer steps through this list with ←/→.
 */
export function visibleMedia() {
  return currentView().files.filter((e) => e.kind === "image" || e.kind === "video");
}

/** Images for a slideshow started from the browser toolbar. */
export function slideshowImages(recursive) {
  if (isSearching()) return visibleImages();
  return imagesIn(state.entries, state.folder, recursive);
}

function buildFolderCounts(entries, extraFolders) {
  const counts = new Map();
  const touchAncestors = (path, delta) => {
    let cur = path;
    while (cur) {
      counts.set(cur, (counts.get(cur) ?? 0) + delta);
      cur = parentFolder(cur);
    }
  };
  for (const e of entries) touchAncestors(e.dir, 1);
  for (const extra of extraFolders) touchAncestors(extra, 0);
  return counts;
}

/** Reloads the list from Rust. */
export async function refresh() {
  const generation = state.generation;
  const list = await invoke("list_entries");
  if (generation !== state.generation) return list; // locked meanwhile
  state.entries = normalizeEntries(list.entries);
  state.byId = new Map(state.entries.map((e) => [e.id, e]));
  state.extraFolders = list.folders ?? [];
  state.folderCounts = buildFolderCounts(state.entries, state.extraFolders);
  state.damaged = list.damaged;
  state.loaded = true;
  state.pending = list.pending ?? 0;
  state.tags = list.tags ?? [];
  state.tagsProblem = list.tagsProblem ?? null;
  state.tagsReadOnly = list.tagsReadOnly ?? false;
  // The filtered tag was deleted or renamed: show everything again.
  state.tagSel = pruneTags(state.tagSel, state.tags);
  hooks.tagsChanged();
  // If the current folder vanished (e.g. its last file was deleted), climb up.
  while (state.folder && !folderExists(state.entries, state.folder, state.extraFolders)) {
    state.folder = parentFolder(state.folder);
  }
  render();
  return list;
}

/** Forgets everything (on Lock), so no names stay in memory or on screen. */
export function clearBrowser() {
  clearTimeout(searchTimer);
  searchTimer = null;
  cachedGridCols = { width: -1, len: -1, cols: 1 };
  cancelRubberBand();
  clearTree();
  state.entries = [];
  state.byId = new Map();
  state.folderCounts = new Map();
  state.extraFolders = [];
  state.selected = new Set();
  state.anchor = null;
  state.focusKey = null;
  state.order = [];
  state.orderIndex = new Map();
  state.folder = "";
  state.query = "";
  state.damaged = 0;
  state.pending = 0;
  state.loaded = false; // the next unlock reads the vault again
  $("damaged-help")?.classList.add("hidden");
  state.tags = [];
  state.tagSel = [];
  state.tagMode = "and";
  state.tagsProblem = null;
  state.tagsReadOnly = false;
  state.generation += 1;
  hooks.tagsChanged();
  $("search").value = "";
  cancelBuild();
  resetVirtual();
  $("grid").replaceChildren();
  $("file-rows").replaceChildren();
  $("breadcrumbs").replaceChildren();
  $("summary").textContent = "";
}

// ---- What to show --------------------------------------------------------------

/** The folder a search looks in: "" (everything) or the current folder. */
const searchRoot = () => (state.prefs.searchScope === "folder" ? state.folder : "");

function currentView() {
  const { sortKey, ascending } = state.prefs;
  if (isSearching()) {
    // A search, a tag filter, or both (both = files matching both).
    // Tags alone look across the whole vault; with search text, the
    // search's own scope (all files / this folder) applies.
    let files = state.query.trim() ? searchEntries(state.entries, state.query, searchRoot()) : state.entries;
    if (state.tagSel.length) files = filterByTags(files, state.tagSel, state.tagMode);
    return sortItems([], files, sortKey, ascending);
  }
  const { folders, files } = listFolder(state.entries, state.folder, state.extraFolders);
  return sortItems(folders, files, sortKey, ascending);
}

// ---- Drawing -------------------------------------------------------------------

export function render() {
  const view = currentView();
  const searching = isSearching();
  // The selection only ever holds what is on screen.
  state.order = [...view.folders.map(keyOf), ...view.files.map((f) => keyOf({ type: "entry", id: f.id }))];
  state.orderIndex = new Map(state.order.map((k, i) => [k, i]));
  state.selected = pruneSelection(state.selected, state.order);
  if (!state.orderIndex.has(state.focusKey)) state.focusKey = null;
  $("search-scope").value = state.prefs.searchScope;
  $("search").placeholder = state.prefs.searchScope === "folder" ? "Search this folder…" : "Search all files…";

  renderBreadcrumbs(searching, view);
  // The tree highlights the same folder the breadcrumbs end with.
  updateTree({ entries: state.entries, extraFolders: state.extraFolders, current: state.folder });
  $("btn-up").disabled = !searching && state.folder === "";
  $("sort-key").value = state.prefs.sortKey;
  // "A→Z" / "Z→A" (or "0→9" for size): words, not an arrow that looks
  // like the "Up one folder" button next to the breadcrumbs.
  const dir = sortDirLabel(state.prefs.sortKey, state.prefs.ascending);
  $("sort-dir").textContent = dir.text;
  // The spoken name starts with the visible text (WCAG 2.5.3, label in
  // name: speech users say what they see), then says what a click does.
  $("sort-dir").setAttribute("aria-label", `${dir.text}: ${dir.label}`);
  $("sort-dir").title = dir.label; // already says "Click for …"
  $("view-grid").classList.toggle("active", state.prefs.view === "grid");
  $("view-list").classList.toggle("active", state.prefs.view === "list");
  // The same "which view is on" for screen readers.
  $("view-grid").setAttribute("aria-pressed", String(state.prefs.view === "grid"));
  $("view-list").setAttribute("aria-pressed", String(state.prefs.view === "list"));

  renderSummary(view);

  const empty = view.folders.length === 0 && view.files.length === 0;
  $("empty-note").classList.toggle("hidden", !empty);
  if (empty) renderEmptyState(searching);

  const grid = state.prefs.view === "grid";
  cancelBuild();
  $("grid").classList.toggle("hidden", !grid || empty);
  $("file-table").classList.toggle("hidden", grid || empty);
  // Draw the active view and empty the other one, so hidden thumbnails don't
  // keep loading (or keep decrypted previews alive) in the background.
  if (grid) {
    $("file-rows").replaceChildren();
    renderGrid(view, searching);
  } else {
    $("grid").replaceChildren();
    renderList(view, searching);
  }
  markSelection({ all: true });
}

/**
 * The summary line: counts and total size of what's shown ("2 folders ·
 * 5 files · 3 images · 1.2 MB"), plus notes about damaged or not-yet-indexed
 * files. Nothing while the vault is still being read ("0 files · 0 B"
 * during indexing would be as alarming as "This vault is empty").
 */
function renderSummary(view) {
  const summary = $("summary");
  if (!state.loaded) {
    summary.replaceChildren();
    return;
  }
  const fileBytes = view.files.reduce((sum, f) => sum + f.size, 0);
  const folderBytes = view.folders.reduce((sum, f) => sum + f.size, 0);
  const parts = [];
  if (view.folders.length) parts.push(plural(view.folders.length, "folder"));
  parts.push(plural(view.files.length, "file"));
  const images = view.files.filter((f) => f.kind === "image").length;
  if (images) parts.push(plural(images, "image"));
  parts.push(formatSize(fileBytes + folderBytes));
  // Indexing was cancelled part-way: those files exist, we just haven't
  // read their names yet. The next refresh (any add/delete, or unlocking
  // again) picks up where it stopped.
  if (state.pending > 0) parts.push(pendingNote(state.pending));
  summary.replaceChildren(document.createTextNode(parts.join(" · ")));
  // "1 damaged file hidden" is a link-style button: clicking it explains
  // what that means and what to do (the text is in messages.js).
  if (state.damaged > 0) {
    const button = el("button", "link small-link", damagedNote(state.damaged));
    button.type = "button";
    button.setAttribute("aria-expanded", String(!$("damaged-help").classList.contains("hidden")));
    button.setAttribute("aria-controls", "damaged-help");
    button.addEventListener("click", () => {
      const help = $("damaged-help");
      help.textContent = DAMAGED_HELP;
      help.classList.toggle("hidden");
      button.setAttribute("aria-expanded", String(!help.classList.contains("hidden")));
    });
    summary.append(document.createTextNode(" · "), button);
  } else {
    $("damaged-help").classList.add("hidden");
  }
}

/**
 * The empty file area: a title, one sentence and the buttons that help
 * (messages.js decides which). While the vault is still being read it says
 * "Reading the vault…" instead of "Your vault is empty".
 */
function renderEmptyState(searching) {
  const info = emptyState({
    loading: !state.loaded,
    searching,
    query: state.query,
    tagCount: state.tagSel.length,
    tagMode: state.tagMode,
    vaultEmpty: state.entries.length === 0,
  });
  $("empty-note").classList.toggle("loading", !state.loaded);
  $("empty-title").textContent = info.title;
  $("empty-text").textContent = info.text;
  $("empty-text").classList.toggle("hidden", info.text === "");
  const buttons = {
    "add-files": "empty-add",
    "add-folder": "empty-add-folder",
    "clear-search": "empty-clear-search",
    "clear-tags": "empty-clear-tags",
  };
  for (const [action, id] of Object.entries(buttons)) {
    $(id).classList.toggle("hidden", !info.actions.includes(action));
  }
}

function renderBreadcrumbs(searching, view) {
  const list = $("breadcrumbs");
  list.replaceChildren();
  const crumb = (label, folder, current) => {
    const li = el("li");
    const button = el("button", "crumb", label);
    if (current) button.setAttribute("aria-current", "page");
    button.addEventListener("click", () => navigate(folder));
    // Breadcrumbs are drop targets: drag files onto "Vault" to move them up.
    dropTarget(button, folder);
    li.append(button);
    list.append(li);
  };
  crumb("Vault", "", !searching && state.folder === "");
  if (searching) {
    const where = searchRoot() && state.query.trim() ? ` in “${searchRoot().split("/").pop()}”` : "";
    const what = [];
    if (state.tagSel.length) what.push(describeTags(state.tagSel, state.tagMode));
    if (state.query.trim()) what.push(`Search “${state.query.trim()}”`);
    const li = el("li", "crumb-note", `${what.join(" + ")}${where} (${view.files.length})`);
    list.append(li);
    return;
  }
  const chain = folderChain(state.folder);
  chain.forEach((folder, i) => crumb(folder.split("/").pop(), folder, i === chain.length - 1));
}

/** Short type label for a file: "JPG", "MP4"... */
function typeLabel(entry) {
  const dot = entry.base.lastIndexOf(".");
  return dot > 0 ? entry.base.slice(dot + 1).toUpperCase().slice(0, 5) : "FILE";
}

/** Opens the viewer (images and videos) at `entry`. */
function openImage(entry) {
  const media = visibleMedia();
  const index = media.findIndex((m) => m.id === entry.id);
  hooks.openViewer(media, Math.max(0, index));
}

/** Can the viewer open this entry? */
const openable = (entry) => entry.kind === "image" || entry.kind === "video";

/**
 * A thumbnail <img>. If the thumbnail fails (e.g. AVIF, which Rust can't
 * decode), we try the full image once and let CSS scale it. If that fails
 * too, the card shows its type label instead.
 */
function thumbImage(entry) {
  const img = el("img", "thumb-img");
  img.alt = ""; // decorative; the name is shown as text next to it
  img.loading = "lazy"; // only load when scrolled into view
  img.decoding = "async";
  img.draggable = false;
  let triedFull = false;
  // Until the picture arrives the card shows a soft placeholder and the type
  // badge (style.css); "loaded" on the card art hides both.
  img.addEventListener("load", () => img.parentElement?.classList.add("loaded"));
  img.addEventListener("error", () => {
    if (!triedFull) {
      triedFull = true;
      img.src = fullUrl(entry.id);
    } else {
      img.classList.add("broken");
      img.removeAttribute("src");
      img.parentElement?.classList.add("no-thumb");
    }
  });
  img.dataset.thumbSrc = thumbUrl(entry.id);
  return img;
}

function makeGridCard(entryOrFolder, searching) {
  if (entryOrFolder.type === "folder") {
    const folder = entryOrFolder;
    const card = el("div", "card folder");
    const main = el("button", "card-main");
    main.title = folder.path;
    const art = el("div", "card-art folder-art", "📁");
    const label = el("div", "card-label", folder.name); // textContent: safe
    const meta = el("div", "card-meta", `${plural(folder.count, "item")} · ${formatSize(folder.size)}`);
    main.append(art, label, meta);
    card.append(selectBox(folder.name), main);
    if (isAndroid()) card.append(itemMoreButton(folder.name));
    wireItem(card, main, folder);
    dropTarget(card, folder.path);
    return card;
  }
  const entry = entryOrFolder;
  const card = el("div", `card file kind-${entry.kind}`);
  // Images and videos open in the viewer, so they get a real button.
  const main = el(openable(entry) ? "button" : "div", "card-main");
  main.title = entry.name;
  const art = el("div", "card-art");
  if (entry.kind === "image") {
    art.append(thumbImage(entry));
  } else if (entry.kind === "video") {
    // Try the sealed preview; on miss, grab a frame in the page (vidthumbs.js).
    bindVideoThumb(entry, art);
  } else {
    art.classList.add("no-thumb");
  }
  art.append(el("span", "type-badge", typeLabel(entry)));
  const label = el("div", "card-label", searching ? entry.name : entry.base);
  const meta = el("div", "card-meta", formatSize(entry.size));
  main.append(art, label, meta);
  if (entry.tags?.length) main.append(tagChips(entry.tags));
  card.append(selectBox(entry.base), main);
  if (isAndroid()) card.append(itemMoreButton(entry.base));
  wireItem(card, openable(entry) ? main : null, fileItem(entry));
  return card;
}

function makeListRow(entryOrFolder, searching) {
  if (entryOrFolder.type === "folder") {
    const folder = entryOrFolder;
    const tr = el("tr", "folder-row");
    const name = el("td", "name");
    const open = el("button", "link", folder.name);
    name.append(open);
    if (isAndroid()) name.append(itemMoreButton(folder.name));
    wireItem(tr, open, folder);
    dropTarget(tr, folder.path);
    tr.append(
      el("td", "kind-col kind-ico kind-ico-folder", "📁"), // the glyph is drawn as an icon (style.css)
      name,
      el("td", "muted", `Folder · ${plural(folder.count, "item")}`),
      el("td", "num", formatSize(folder.size)),
    );
    return tr;
  }
  const entry = entryOrFolder;
  const tr = el("tr");
  const name = el("td", "name");
  const shown = searching ? entry.name : entry.base;
  let opener = null;
  if (openable(entry)) {
    opener = el("button", "link", shown);
    name.append(opener);
  } else {
    name.textContent = shown;
  }
  if (entry.tags?.length) name.append(tagChips(entry.tags));
  if (isAndroid()) name.append(itemMoreButton(shown));
  wireItem(tr, opener, fileItem(entry));
  const icon = { image: "🖼", video: "🎞" }[entry.kind] ?? "📄";
  // kind-ico-*: style.css draws the same icon on every OS instead of the emoji.
  const kindClass = { image: "image", video: "video" }[entry.kind] ?? "file";
  tr.append(
    el("td", `kind-col kind-ico kind-ico-${kindClass}`, icon),
    name,
    el("td", "muted", typeLabel(entry)),
    el("td", "num", formatSize(entry.size)),
  );
  return tr;
}

function renderGrid(view, searching) {
  const grid = $("grid");
  cachedGridCols = { width: -1, len: -1, cols: 1 };
  resetThumbWatch();
  resetVirtual();
  grid.replaceChildren();
  const items = [...view.folders, ...view.files];
  if (!isAndroid() && items.length > VIRTUAL_THRESHOLD) {
    startVirtual("grid", items, searching);
    return;
  }
  const makers = items.map((item) => () => makeGridCard(item, searching));
  startBuild(grid, makers);
}

function renderList(view, searching) {
  const rows = $("file-rows");
  resetVirtual();
  rows.replaceChildren();
  const items = [...view.folders, ...view.files];
  if (!isAndroid() && items.length > VIRTUAL_THRESHOLD) {
    startVirtual("list", items, searching);
    return;
  }
  const makers = items.map((item) => () => makeListRow(item, searching));
  startBuild(rows, makers);
}

// ---- Windowed desktop virtualization (> VIRTUAL_THRESHOLD items) -------------
// Only the cards near the viewport exist. In this mode every card (and list
// row) has ONE fixed height, measured from a template that has a tag chip
// (style.css clamps tags, names and meta to one line), so positions are
// pure arithmetic: row r starts at origin + r * stride. Cards are kept by
// key across scroll steps: only the ones entering the window are built and
// only the ones leaving it are removed (and their thumbnails unwatched).
const VIRTUAL_THRESHOLD = 120;
const OVERSCAN_ROWS = 3;
const NAV_KEYS = new Set(["ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight", "Home", "End", " ", "Enter"]);
const virt = {
  active: false,
  mode: null,
  items: [],
  searching: false,
  cols: 1,
  colW: 180,
  gapX: 12,
  gapY: 12,
  cardH: 210,
  rowStride: 222,
  rowH: 38,
  originX: 4,
  originY: 4,
  tableLeft: 4,
  tableWidth: 800,
  rowsTop: 38,
  first: -1,
  last: -1,
  frame: 0,
  mounted: new Map(), // key -> node currently in the DOM
  spacers: null, // list mode: [top, bottom] spacer rows
  parked: false, // focus sits on #file-area because its card scrolled out
};

function resetVirtual() {
  virt.active = false;
  virt.mode = null;
  virt.items = [];
  virt.first = -1;
  virt.last = -1;
  virt.mounted = new Map();
  virt.spacers = null;
  virt.parked = false;
  if (virt.frame) {
    cancelAnimationFrame(virt.frame);
    virt.frame = 0;
  }
  const grid = $("grid");
  grid?.classList.remove("virtual");
  grid?.style.setProperty("--v-pad-top", "0px");
  grid?.style.setProperty("--v-pad-bottom", "0px");
  $("file-rows")?.classList.remove("virtual");
}

function spacerRow() {
  const tr = el("tr", "virtual-spacer");
  tr.setAttribute("aria-hidden", "true");
  const td = el("td");
  td.colSpan = 4;
  tr.append(td);
  return tr;
}

/** A card or row with a tag chip: the tallest a virtual item can be. */
function templateItem() {
  return {
    type: "entry",
    id: "virtual-template",
    name: "Template.jpg",
    base: "Template.jpg",
    dir: "",
    kind: "image",
    size: 1024,
    tags: ["Tag"],
  };
}

function measureVirtual() {
  if (!virt.active || virt.items.length === 0) return;
  if (virt.mode === "grid") {
    const grid = $("grid");
    grid.classList.add("virtual");
    const cs = typeof getComputedStyle === "function" ? getComputedStyle(grid) : null;
    const gapX = parseFloat(cs?.columnGap) || 12;
    const gapY = parseFloat(cs?.rowGap) || 12;
    const tracks = (cs?.gridTemplateColumns || "").trim().split(/\s+/).filter((t) => t.endsWith("px"));
    const sample = makeGridCard(templateItem(), false);
    sample.style.height = "auto";
    sample.style.visibility = "hidden";
    grid.prepend(sample);
    const colW = parseFloat(tracks[0]) || sample.offsetWidth || 180;
    const cardH = Math.ceil(sample.getBoundingClientRect?.().height || sample.offsetHeight || 210);
    sample.remove();
    const cols = tracks.length > 0
      ? tracks.length
      : Math.max(1, Math.floor(((grid.clientWidth || 800) + gapX) / (colW + gapX)));
    virt.cols = Math.max(1, cols);
    virt.colW = colW;
    virt.gapX = gapX;
    virt.gapY = gapY;
    virt.cardH = cardH;
    virt.rowStride = cardH + gapY;
    grid.style.setProperty("--v-card-h", `${cardH}px`);
  } else {
    const rows = $("file-rows");
    rows.classList.add("virtual");
    const sample = makeListRow(templateItem(), false);
    sample.style.height = "auto";
    sample.style.visibility = "hidden";
    rows.prepend(sample);
    const rowH = Math.ceil(sample.getBoundingClientRect?.().height || sample.offsetHeight || 38);
    sample.remove();
    rows.style.setProperty("--v-row-h", `${rowH}px`);
    virt.rowH = rowH;
  }
  virtualOrigin();
  virt.first = -1;
  virt.last = -1;
}

/**
 * Where the first item sits, in #file-area content coordinates. Read live
 * (two rects), since a bar appearing above the list moves it without
 * resizing the scroll box.
 */
function virtualOrigin() {
  const area = $("file-area");
  const areaRect = area?.getBoundingClientRect?.();
  if (virt.mode === "grid") {
    // The first row starts at the grid's top; the top padding stands in
    // for the rows above the window.
    const gridRect = $("grid")?.getBoundingClientRect?.();
    virt.originX = areaRect && gridRect ? gridRect.left - areaRect.left + area.scrollLeft : 4;
    virt.originY = areaRect && gridRect ? gridRect.top - areaRect.top + area.scrollTop : 4;
  } else {
    const tableRect = $("file-table")?.getBoundingClientRect?.();
    const rowsRect = $("file-rows")?.getBoundingClientRect?.();
    virt.tableLeft = areaRect && tableRect ? tableRect.left - areaRect.left + area.scrollLeft : 4;
    virt.tableWidth = tableRect?.width || area?.clientWidth || 800;
    // The tbody's top: the top spacer stands in for the rows above.
    virt.rowsTop = areaRect && rowsRect ? rowsRect.top - areaRect.top + area.scrollTop : 38;
  }
}

/** Which items [first, last] should exist for the current scroll position. */
function virtualWindow() {
  virtualOrigin();
  const total = virt.items.length;
  const area = $("file-area");
  const viewH = area?.clientHeight || 800;
  if (virt.mode === "grid") {
    const scrollTop = Math.max(0, (area?.scrollTop ?? 0) - virt.originY);
    const totalRows = Math.ceil(total / virt.cols);
    const firstRow = Math.max(0, Math.floor(scrollTop / virt.rowStride) - OVERSCAN_ROWS);
    const lastRow = Math.min(totalRows - 1, Math.ceil((scrollTop + viewH) / virt.rowStride) + OVERSCAN_ROWS);
    return {
      first: firstRow * virt.cols,
      last: Math.min(total - 1, (lastRow + 1) * virt.cols - 1),
      padTop: firstRow * virt.rowStride,
      padBottom: Math.max(0, totalRows - 1 - lastRow) * virt.rowStride,
    };
  }
  const scrollTop = Math.max(0, (area?.scrollTop ?? 0) - virt.rowsTop);
  const first = Math.max(0, Math.floor(scrollTop / virt.rowH) - OVERSCAN_ROWS * 3);
  const last = Math.min(total - 1, Math.ceil((scrollTop + viewH) / virt.rowH) + OVERSCAN_ROWS * 3);
  return { first, last, padTop: first * virt.rowH, padBottom: Math.max(0, total - 1 - last) * virt.rowH };
}

/** Parks keyboard focus on the list box while the focused card is away. */
function parkFocus() {
  const area = $("file-area");
  if (!area) return;
  // tabindex -1 only while parked (as in a11y.js): a permanent one would let
  // a click on empty space take focus.
  area.tabIndex = -1;
  area.addEventListener(
    "blur",
    () => {
      area.removeAttribute("tabindex");
      virt.parked = false;
    },
    { once: true },
  );
  area.focus({ preventScroll: true });
  virt.parked = document.activeElement === area;
}

function drawVirtual(force = false) {
  if (!virt.active) return;
  if (virt.items.length === 0) return;
  const win = virtualWindow();
  if (!force && win.first === virt.first && win.last === virt.last) return;
  virt.first = win.first;
  virt.last = win.last;
  const focus = state.focusKey ?? state.order[0];
  const grid = virt.mode === "grid";
  const box = grid ? $("grid") : $("file-rows");
  if (grid) {
    box.style.setProperty("--v-pad-top", `${win.padTop}px`);
    box.style.setProperty("--v-pad-bottom", `${win.padBottom}px`);
  } else {
    if (!virt.spacers || !virt.spacers[0].isConnected) {
      virt.spacers = [spacerRow(), spacerRow()];
      box.replaceChildren(...virt.spacers);
    }
    virt.spacers[0].firstChild.style.setProperty("--v-h", `${win.padTop}px`);
    virt.spacers[1].firstChild.style.setProperty("--v-h", `${win.padBottom}px`);
  }
  // 1. Remove the items that left the window.
  for (const [key, node] of virt.mounted) {
    if (!node.isConnected) {
      virt.mounted.delete(key); // the box was emptied under us
      continue;
    }
    const i = state.orderIndex.get(key);
    if (i !== undefined && i >= win.first && i <= win.last) continue;
    if (node.contains(document.activeElement)) parkFocus();
    unwatchThumbs(node);
    node.remove();
    virt.mounted.delete(key);
  }
  // 2. Add the ones that entered it, in order. The kept ones are one
  // contiguous run in the right order, so each new node goes right after
  // the previous item (kept nodes are never moved, so focus stays put).
  let prev = grid ? null : virt.spacers[0];
  for (let i = win.first; i <= win.last; i++) {
    const key = state.order[i];
    let node = virt.mounted.get(key);
    if (!node) {
      node = grid ? makeGridCard(virt.items[i], virt.searching) : makeListRow(virt.items[i], virt.searching);
      if (prev) prev.after(node);
      else box.prepend(node);
      virt.mounted.set(key, node);
      markNode(node, focus);
      if (grid) watchThumbs(node);
    }
    prev = node;
  }
  // 3. The focused card is back: give it its focus again.
  if (virt.parked && document.activeElement === $("file-area")) {
    const node = virt.mounted.get(state.focusKey);
    if (node) node.focus({ preventScroll: true });
  }
}

/**
 * A key pressed while focus is parked on the list box (its card scrolled
 * out): bring the card back and let it handle the key as usual.
 */
function onParkedKey(e) {
  if (!virt.active || !virt.parked || e.target !== $("file-area") || !NAV_KEYS.has(e.key)) return;
  const key = state.focusKey;
  if (!key) return;
  const node = itemNode(key);
  if (!node) return;
  e.preventDefault();
  node.focus({ preventScroll: true });
  node.dispatchEvent(
    new KeyboardEvent("keydown", {
      key: e.key,
      code: e.code,
      shiftKey: e.shiftKey,
      ctrlKey: e.ctrlKey,
      metaKey: e.metaKey,
      altKey: e.altKey,
      bubbles: true,
      cancelable: true,
    }),
  );
}

function startVirtual(mode, items, searching) {
  cancelBuild();
  virt.active = true;
  virt.mode = mode;
  virt.items = items;
  virt.searching = searching;
  measureVirtual();
  drawVirtual(true);
}

function virtualRects() {
  if (!virt.active) return null;
  virtualOrigin();
  const out = new Array(state.order.length);
  if (virt.mode === "grid") {
    const stepX = virt.colW + virt.gapX;
    for (let i = 0; i < state.order.length; i++) {
      const row = Math.floor(i / virt.cols);
      const col = i % virt.cols;
      const left = virt.originX + col * stepX;
      const top = virt.originY + row * virt.rowStride;
      out[i] = {
        key: state.order[i],
        rect: { left, top, right: left + virt.colW, bottom: top + virt.cardH },
      };
    }
  } else {
    const right = virt.tableLeft + virt.tableWidth;
    for (let i = 0; i < state.order.length; i++) {
      const top = virt.rowsTop + i * virt.rowH;
      out[i] = {
        key: state.order[i],
        rect: { left: virt.tableLeft, top, right, bottom: top + virt.rowH },
      };
    }
  }
  return out;
}

// ---- Building the list in steps ----------------------------------------------------
// A big folder is not built in one go: the first screenful (and a bit) is
// built at once, the rest in small steps in later tasks, each with its own
// frame. On a phone every new card costs style/layout/accessibility work
// (~10 ms per card): 800 cards at once froze the page for 8–9 s when a tag
// filter was cleared. Code that needs a node that isn't built yet
// (itemNode, the rubber band) builds the rest first (flushItems).

/** Items built at once, then per step. */
export const FIRST_ITEMS = 60;
export const STEP_ITEMS = 24;
const build = { container: null, makers: [], next: 0, gen: 0 };

/** Runs `fn` in a later task (not a timer: a fake test clock doesn't hold it back). */
function later(fn) {
  const sched = globalThis.scheduler;
  if (typeof sched?.postTask === "function") {
    sched.postTask(fn, { priority: "user-visible" }).catch(() => {});
    return;
  }
  const channel = new MessageChannel();
  channel.port1.onmessage = () => {
    channel.port1.close();
    fn();
  };
  channel.port2.postMessage(0);
}

function cancelBuild() {
  build.gen += 1;
  build.container = null;
  build.makers = [];
  build.next = 0;
}

function startBuild(container, makers) {
  cancelBuild();
  build.container = container;
  build.makers = makers;
  appendItems(FIRST_ITEMS);
  const gen = build.gen;
  const step = () => {
    if (gen !== build.gen || build.makers.length === 0) return;
    appendItems(STEP_ITEMS);
    if (build.makers.length) later(step);
  };
  if (build.makers.length) later(step);
}

/** Builds and adds the next `n` items, marked like the rest (selection, focus). */
function appendItems(n) {
  const { container, makers } = build;
  const end = Math.min(makers.length, build.next + n);
  if (!container || end <= build.next) return;
  const part = document.createDocumentFragment();
  const nodes = [];
  for (let i = build.next; i < end; i++) {
    const node = makers[i]();
    nodes.push(node);
    part.append(node);
  }
  build.next = end;
  if (end >= makers.length) {
    build.makers = [];
    build.next = 0;
  }
  container.append(part);
  const focus = state.focusKey ?? state.order[0];
  for (const node of nodes) {
    markNode(node, focus);
    watchThumbs(node);
  }
}

/** Builds every item still waiting (for code that needs all the nodes). */
export function flushItems() {
  if (build.makers.length) appendItems(Infinity);
}

/** Items still to be built (tests, diagnostics). */
export const itemsPending = () => (build.makers.length ? build.makers.length - build.next : 0);

/**
 * The tag chips under a file name. Plain text in spans (tags are user
 * text from the vault: never HTML). Not buttons: they sit inside the card's
 * own button; filtering goes through the tag browser (navbar "Tags").
 */
function tagChips(tags) {
  const box = el("span", "tag-chips");
  box.setAttribute("aria-label", `Tags: ${tags.join(", ")}`);
  for (const tag of tags) box.append(el("span", "tag-chip", tag));
  return box;
}

// ---- Items, selection and keyboard ---------------------------------------------

/** The item filemanager.js works with, for a file entry. */
const fileItem = (entry) => ({ type: "entry", id: entry.id, name: entry.name, entry });

/**
 * A small tick box on each card (shown on hover and when selected): one more
 * way to select with the mouse alone. It mirrors aria-selected, so screen
 * readers get the state from the card itself; the box is hidden from them.
 */
function selectBox(label) {
  const box = el("input", "select-box");
  box.type = "checkbox";
  box.tabIndex = -1;
  box.setAttribute("aria-hidden", "true");
  box.title = `Select ${label}`;
  return box;
}

/**
 * Android: the visible "⋯" on every item. A touch screen has no right-click
 * and no hover, so this is how the item's menu (rename, move, delete...)
 * is reached. The label is set as text (names are never HTML).
 */
function itemMoreButton(label) {
  const button = el("button", "item-more", "⋯");
  button.type = "button";
  button.tabIndex = -1; // the item itself is the Tab stop (like the tick box)
  button.setAttribute("aria-label", `Actions for ${label}`);
  button.setAttribute("aria-haspopup", "menu");
  return button;
}

/**
 * Android: a tap, the tick box, or "⋯" on an item.
 *   ⋯         select this item (unless it is already part of the selection)
 *             and open its menu next to the button
 *   tick box  select / unselect
 *   tap       open it, or (while something is selected) select / unselect
 */
function touchClick(e, key, opener, item) {
  const onBox = e.target instanceof Element && e.target.classList.contains("select-box");
  // Never cancel a click on the tick box: Chrome would then put `checked`
  // back to what it was before the click, over what markSelection() drew,
  // and the tick would show one step late (see wireItem).
  if (!onBox) e.preventDefault();
  const more = e.target instanceof Element ? e.target.closest(".item-more") : null;
  if (more) {
    if (!state.selected.has(key)) select(key);
    else setFocus(key);
    const box = more.getBoundingClientRect();
    hooks.fm.contextMenu({ x: box.right, y: box.bottom }, key);
    return;
  }
  const action = onBox ? "toggle" : tapAction({ selecting: state.selected.size > 0, openable: Boolean(opener) });
  if (action === "open") {
    state.focusKey = key;
    openItem(item);
  } else {
    select(key, { toggle: true });
  }
}

/**
 * Android: a finger resting on an item for LONG_PRESS_MS selects it (and
 * so starts "selection mode"). Moving the finger (scrolling) cancels it.
 * The click that follows the long press is swallowed.
 */
function wireLongPress(node, key) {
  let press = null;
  const cancel = () => {
    if (press) clearTimeout(press.timer);
    press = null;
  };
  node.addEventListener("pointerdown", (e) => {
    delete node.dataset.longPressed; // a new touch: forget an old long press
    if (e.pointerType === "mouse" || e.target.closest?.(".item-more, .select-box")) return;
    cancel();
    press = {
      start: { x: e.clientX, y: e.clientY },
      timer: setTimeout(() => {
        diagStep("long-press item"); // Diagnostics: in flight until the next frame
        node.dataset.longPressed = "1";
        press = null;
        select(key, { toggle: true });
        // After the frame with the tick: never in front of it.
        requestAnimationFrame(() => setTimeout(() => navigator.vibrate?.(15), 0));
      }, LONG_PRESS_MS),
    };
  });
  node.addEventListener("pointermove", (e) => {
    if (press && movedTooFar(press.start, { x: e.clientX, y: e.clientY })) cancel();
  });
  for (const type of ["pointerup", "pointercancel", "pointerleave"]) node.addEventListener(type, cancel);
}

/**
 * Makes `node` (a card or a table row) a selectable item:
 *   - `opener` (the big card button / the name link) opens on a plain click;
 *     with Ctrl or Shift held it selects instead (see fm.js clickSelect);
 *   - a click elsewhere on the item, or on its tick box, selects;
 *   - right-click opens the context menu; dragging starts a move.
 * The opener and tick box are taken out of the Tab order: the item itself
 * holds keyboard focus (one Tab stop for the whole list, "roving tabindex").
 */
function wireItem(node, opener, item) {
  const key = keyOf(item);
  node.dataset.key = key;
  node.setAttribute("role", node.tagName === "TR" ? "row" : "option");
  node.tabIndex = -1;
  // No drag and drop on a touch screen: a long press selects instead.
  node.draggable = !isAndroid();
  if (opener) opener.tabIndex = -1;
  if (isAndroid()) wireLongPress(node, key);
  node.addEventListener("click", (e) => {
    if (isAndroid()) {
      // The click at the end of a long press: already handled.
      if (node.dataset.longPressed) {
        delete node.dataset.longPressed;
        e.preventDefault();
        return;
      }
      touchClick(e, key, opener, item);
      return;
    }
    const onBox = e.target.classList.contains("select-box");
    const toggle = e.ctrlKey || e.metaKey || onBox;
    const range = e.shiftKey;
    if (!toggle && !range && opener && opener.contains(e.target)) {
      state.focusKey = key;
      openItem(item);
      return;
    }
    // Never cancel a click on the tick box itself. For a checkbox, the
    // browser flips `checked` first, runs our handler, and then, if the click
    // was cancelled, flips it BACK to what it was before. That undo would
    // overwrite the state markSelection() just drew, so the tick would show
    // the previous selection (one click behind). Other targets are fine.
    if (!onBox) e.preventDefault();
    select(key, { toggle, range });
  });
  node.addEventListener("contextmenu", (e) => {
    e.preventDefault();
    // Android sends "contextmenu" for a long press: that selects (above).
    if (isAndroid()) return;
    if (!state.selected.has(key)) select(key);
    else setFocus(key);
    hooks.fm.contextMenu({ x: e.clientX, y: e.clientY }, key);
  });
  node.addEventListener("dragstart", (e) => {
    // Dragging an unselected item drags only that item.
    if (!state.selected.has(key)) select(key);
    hooks.fm.dragStart(e);
  });
}

/** Lets items be dropped onto `node` (a folder card/row or a breadcrumb). */
function dropTarget(node, folder) {
  node.addEventListener("dragover", (e) => {
    if (!hooks.fm.canDrop(e, folder, node)) return; // not ours, or not allowed here
    e.preventDefault(); // = "a drop is allowed here"
    node.classList.add("drop-target");
  });
  node.addEventListener("dragleave", () => node.classList.remove("drop-target"));
  node.addEventListener("drop", (e) => {
    node.classList.remove("drop-target");
    if (!hooks.fm.canDrop(e, folder)) return;
    e.preventDefault();
    e.stopPropagation();
    hooks.fm.drop(e, folder);
  });
}

/** Opens an item: a folder is entered, an image or video is shown. */
export function openItem(item) {
  if (item.type === "folder") navigate(item.path);
  else if (openable(item.entry)) openImage(item.entry);
}

/** Applies a click (or Space / Shift+arrow) to the selection. */
function select(key, how = {}) {
  ({ selected: state.selected, anchor: state.anchor } = clickSelect(
    state.order,
    state.selected,
    state.anchor,
    key,
    how,
  ));
  setFocus(key);
}

/** Moves the keyboard focus to an item (and scrolls it into view). */
function setFocus(key) {
  state.focusKey = key;
  markSelection();
  const node = itemNode(key);
  // A phone has no keyboard focus ring to follow: no scroll-into-view
  // (a forced layout) on every tap or long press.
  if (node && document.activeElement !== node) node.focus({ preventScroll: isAndroid() });
}

const ITEM_SEL = "#grid [data-key], #file-rows [data-key]";

const mountedNode = (key) => {
  if (!key) return null;
  const q = CSS.escape(key);
  return document.querySelector(`#grid [data-key="${q}"], #file-rows [data-key="${q}"]`);
};

const itemNode = (key) => {
  const node = mountedNode(key);
  if (node || !key) return node;
  if (virt.active) {
    const idx = state.orderIndex.get(key);
    if (idx === undefined) return null;
    const area = $("file-area");
    if (area) {
      const row = virt.mode === "grid" ? Math.floor(idx / virt.cols) : idx;
      const top = (virt.mode === "grid" ? virt.originY : virt.rowsTop) + row * (virt.mode === "grid" ? virt.rowStride : virt.rowH);
      const height = virt.mode === "grid" ? virt.cardH : virt.rowH;
      const viewH = area.clientHeight || 800;
      if (top < area.scrollTop) area.scrollTop = top;
      else if (top + height > area.scrollTop + viewH) area.scrollTop = top + height - viewH;
    }
    drawVirtual(true);
    return mountedNode(key);
  }
  if (!build.makers.length) return null;
  flushItems(); // not built yet (e.g. End, or a far key)
  return mountedNode(key);
};

/** Last marks drawn on the page, so the next update touches only what changed. */
const painted = { selected: new Set(), focus: null, cut: new Set() };

/** Draws the selected / cut / focus marks of ONE item node. */
function markNode(node, focus) {
  const key = node.dataset.key;
  const on = state.selected.has(key);
  node.classList.toggle("selected", on);
  node.setAttribute("aria-selected", String(on));
  node.classList.toggle("cut", hooks.fm.isCut(key));
  node.tabIndex = key === focus ? 0 : -1;
  const box = node.querySelector(".select-box");
  if (box) box.checked = on;
}

/** The keys currently marked as cut. Cheap (no DOM); used to diff marks. */
function cutKeys() {
  const cut = new Set();
  for (const key of state.order) {
    if (hooks.fm.isCut(key)) cut.add(key);
  }
  return cut;
}

/**
 * Updates the selected / focused / cut marks without redrawing.
 * Only the items whose state changed are touched, so entering selection
 * or ticking one card in a large folder stays smooth. Pass `{ all: true }`
 * after the list is rebuilt, when every node is fresh.
 */
function markSelection({ all = false } = {}) {
  const focus = state.focusKey ?? state.order[0];
  const cut = cutKeys();
  const keys = new Set();
  if (!all) {
    for (const key of painted.selected) if (!state.selected.has(key)) keys.add(key);
    for (const key of state.selected) if (!painted.selected.has(key)) keys.add(key);
    for (const key of painted.cut) if (!cut.has(key)) keys.add(key);
    for (const key of cut) if (!painted.cut.has(key)) keys.add(key);
    if (painted.focus !== focus) {
      if (painted.focus) keys.add(painted.focus);
      if (focus) keys.add(focus);
    }
  }
  // A large change (Select all, a fresh render) is cheaper as one query
  // than a query per key. A one-card toggle stays a single lookup.
  if (all || keys.size > 32) {
    for (const node of document.querySelectorAll(ITEM_SEL)) {
      if (all || keys.has(node.dataset.key)) markNode(node, focus);
    }
  } else {
    for (const key of keys) {
      const node = mountedNode(key);
      if (node) markNode(node, focus);
    }
  }
  painted.selected = new Set(state.selected);
  painted.focus = focus;
  painted.cut = cut;
  // "Selection mode" for tests and Android chrome. Tick-box visibility is
  // not driven by this class: a page-wide style would restyle every card.
  if (isAndroid()) document.body.classList.toggle("selecting", state.selected.size > 0);
  hooks.fm.selectionChanged();
}

// ---- Rubber band (rubberband.js) ----------------------------------------------------

/**
 * While a band is dragged: show `next` as the selection. Only the items
 * whose state CHANGED are touched, so a big folder stays smooth.
 */
function showBandSelection(next) {
  const before = state.selected;
  state.selected = next;
  const focus = state.focusKey ?? state.order[0];
  for (const node of document.querySelectorAll("#grid [data-key], #file-rows [data-key]")) {
    const key = node.dataset.key;
    if (before.has(key) !== next.has(key)) markNode(node, focus);
  }
  // What the page shows now: markSelection() diffs against this (Esc puts
  // the old selection back, and those cards must be redrawn too).
  painted.selected = new Set(next);
  hooks.fm.selectionChanged(); // the "N selected" bar
}

/**
 * The band was let go: keep `next`. The first selected item becomes the
 * anchor for a later Shift+click, and gets the keyboard focus, so arrow
 * keys carry on from there.
 */
function finishBandSelection(next) {
  state.selected = pruneSelection(next, state.order);
  const first = state.order.find((k) => state.selected.has(k)) ?? null;
  if (first) {
    state.anchor = first;
    state.focusKey = first;
  }
  markSelection();
  if (first) itemNode(first)?.focus({ preventScroll: true });
}

/** How many grid cards fit in one row (for ↑/↓ in the grid). */
function columns() {
  if (state.prefs.view !== "grid") return 1;
  if (virt.active && virt.mode === "grid") return virt.cols;
  const grid = $("grid");
  const cards = grid.children;
  if (cards.length === 0) return 1;
  const width = grid.clientWidth;
  if (cachedGridCols.width === width && cachedGridCols.len === cards.length) {
    return cachedGridCols.cols;
  }
  const top = cards[0].offsetTop;
  let n = -1;
  for (let i = 1; i < cards.length; i += 1) {
    if (cards[i].offsetTop !== top) {
      n = i;
      break;
    }
  }
  const cols = n < 0 ? cards.length : Math.max(1, n);
  cachedGridCols = { width, len: cards.length, cols };
  return cols;
}

/** Arrow keys, Home/End, Space and Enter while an item has focus. */
function onItemKey(e) {
  const node = e.target.closest?.("[data-key]");
  if (!node || e.target !== node) return; // typing in a field, or a button inside
  const key = node.dataset.key;
  let delta;
  if (e.key === "ArrowRight") delta = 1;
  else if (e.key === "ArrowLeft") delta = -1;
  else if (e.key === "ArrowDown") delta = state.prefs.view === "grid" ? columns() : 1;
  else if (e.key === "ArrowUp") delta = state.prefs.view === "grid" ? -columns() : -1;
  else if (e.key === "Home") delta = -Infinity;
  else if (e.key === "End") delta = Infinity;
  if (delta !== undefined && !e.altKey) {
    e.preventDefault();
    const next = Number.isFinite(delta)
      ? stepKey(state.order, key, delta)
      : state.order[delta < 0 ? 0 : state.order.length - 1];
    if (!next) return;
    if (e.shiftKey) select(next, { range: true, toggle: e.ctrlKey || e.metaKey });
    else if (e.ctrlKey || e.metaKey) setFocus(next); // move without selecting
    else select(next);
    return;
  }
  if (e.key === " " && !e.altKey) {
    e.preventDefault();
    select(key, { toggle: true });
  } else if (e.key === "Enter" && !e.altKey && !e.ctrlKey && !e.metaKey) {
    e.preventDefault();
    const item = itemForKey(key);
    if (item) openItem(item);
  }
}

/** The item for a selection key, or null if it isn't there any more. */
export function itemForKey(key) {
  if (key.startsWith("f:")) {
    const entry = state.byId.get(key.slice(2));
    return entry ? fileItem(entry) : null;
  }
  const path = key.slice(2);
  if (path === "") return null;
  const count = state.folderCounts.get(path);
  if (count === undefined) return null;
  return { type: "folder", path, name: path.split("/").pop(), count };
}

/** Number of selected items without building an array of item descriptors. */
export const selectedCount = () => state.selected.size;

/** The selected items, in display order. */
export const selectedItems = () =>
  state.order.filter((k) => state.selected.has(k)).map(itemForKey).filter(Boolean);

/** The focused item (for F2 / Menu key with nothing selected), or null. */
export const focusedItem = () => (state.focusKey ? itemForKey(state.focusKey) : null);

/** Selects exactly these keys (e.g. what was just pasted) and focuses the first. */
export function setSelection(keys) {
  state.selected = pruneSelection(new Set(keys), state.order);
  const first = state.order.find((k) => state.selected.has(k)) ?? null;
  state.anchor = first;
  state.focusKey = first;
  markSelection();
}

/** Ctrl+A: everything shown. */
export function selectAll() {
  state.selected = new Set(state.order);
  state.anchor = state.order[0] ?? null;
  markSelection();
}

/** Esc / click on empty space. */
export function clearSelection() {
  if (state.selected.size === 0) return;
  state.selected = new Set();
  markSelection();
}

/** Puts keyboard focus back into the list (after a dialog or menu). */
export function focusList() {
  const key = state.focusKey ?? state.order.find((k) => state.selected.has(k)) ?? state.order[0];
  if (key) setFocus(key);
}

/** The DOM node of an item (to place the context menu for the Menu key). */
export const nodeForKey = (key) => itemNode(key);

/** Empty folders (for the "Move to…" tree). */
export const extraFolders = () => state.extraFolders;

/** Opens the tree down to `path` (e.g. a folder just created there). */
export const showInTree = (path) => revealInTree(path);

/** Redraws the cut marks (after Cut or Paste). */
export const refreshMarks = () => markSelection();
