// The tag browser: the "Tags" tab of the left side panel (next to
// "Folders"), the navbar's "Tags" button (the ONE tag control there; a badge
// on it counts the chosen tags), and the tag bar above the file list while
// files are filtered by tags.
//
// - The cloud lists every tag of the vault as a button with its count;
//   more-used tags are drawn bigger (tagcloud.js cloudLevel, log scale).
//   It is a real list of buttons (aria-pressed = chosen), so keyboards and
//   screen readers use it like any list.
// - Click a tag: the file list shows every file with it, across all
//   folders ("Tag “beach”" in the breadcrumbs, and the tag bar with Clear).
//   Click more tags to combine them. "Match: all" (AND, default) or
//   "Match: any" (OR); the tag browser and the tag bar use the same words.
// - "Manage tags…" (rename/delete, tags.js) is a link at the top here.
// - Thousands of tags: at most CLOUD_PAGE buttons are drawn, "Show more"
//   adds more; the search box narrows the list.
//
// Privacy: tag names and counts come from the in-memory list Rust sends
// after unlocking. Only WHICH TAB is open is stored (localStorage key
// pyxis.sidepanel.v1), never a tag; Lock empties everything here.
// Names only ever go in with textContent (util.js `el`).

import { $, el, loadJson, saveJson } from "./util.js";
import { setTagSelection, tagView } from "./browser.js";
import { redrawTree, toggleTree, treeVisible } from "./treepanel.js";
import { CLOUD_PAGE, cloudItems, describeTags, findTags, isSelected, toggleTag, validTab } from "./tagcloud.js";

const TAB_KEY = "pyxis.sidepanel.v1";

const p = {
  tab: validTab(loadJson(TAB_KEY, {})?.tab),
  limit: CLOUD_PAGE, // how many cloud buttons to draw
};

// ---- Tabs ------------------------------------------------------------------------

function applyTab() {
  const tags = p.tab === "tags";
  $("tab-folders").setAttribute("aria-selected", String(!tags));
  $("tab-tags").setAttribute("aria-selected", String(tags));
  // Roving tabindex: Tab reaches the chosen tab; ←/→ move between tabs.
  $("tab-folders").tabIndex = tags ? -1 : 0;
  $("tab-tags").tabIndex = tags ? 0 : -1;
  $("folder-tree").classList.toggle("hidden", tags);
  $("tag-browser").classList.toggle("hidden", !tags);
  // The navbar "Tags" button looks pressed while the tag browser is shown.
  $("btn-tag-cloud").setAttribute("aria-pressed", String(tags && treeVisible()));
}

/** Switches the side panel to "folders" or "tags" (remembered). */
export function showTab(tab, focus = false) {
  p.tab = validTab(tab);
  saveJson(TAB_KEY, { tab: p.tab }); // the tab name only
  applyTab();
  if (p.tab === "tags") {
    renderCloud();
    if (focus) $("tag-search").focus();
  } else {
    redrawTree();
    if (focus) $("folder-tree").focus();
  }
}

/** The toolbar button: show the panel (if hidden) on its Tags tab. */
function openTagBrowser() {
  if (!treeVisible()) toggleTree();
  showTab("tags", true);
}

// ---- The cloud ---------------------------------------------------------------------

/** Redraws the cloud from the current tags (cheap: at most `limit` buttons). */
export function renderCloud() {
  const { tags, selected, mode, problem } = tagView();
  $("tag-mode-and").setAttribute("aria-pressed", String(mode !== "or"));
  $("tag-mode-or").setAttribute("aria-pressed", String(mode === "or"));
  if ($("tag-browser").classList.contains("hidden")) return; // drawn when shown
  const query = $("tag-search").value;
  const found = findTags(tags, query);
  const { items, more } = cloudItems(tags, found, p.limit);
  const cloud = $("tag-cloud");
  cloud.replaceChildren(
    ...items.map((t) => {
      const li = el("li");
      const chosen = isSelected(selected, t.name);
      const button = el("button", `cloud-tag cloud-${t.level}${chosen ? " chosen" : ""}`);
      button.type = "button";
      button.dataset.tag = t.name; // read back on click; never stored
      button.setAttribute("aria-pressed", String(chosen));
      button.setAttribute("aria-label", `${t.name}, ${t.count} file${t.count === 1 ? "" : "s"}`);
      button.append(el("span", "cloud-name", t.name), el("span", "cloud-count", String(t.count)));
      li.append(button);
      return li;
    }),
  );
  const moreButton = $("tag-more");
  moreButton.classList.toggle("hidden", more === 0);
  moreButton.textContent = `Show more (${more} more)`;
  const note = $("tag-cloud-note");
  if (problem) note.textContent = "The tags couldn't be read (see the note above the file list).";
  else if (tags.length === 0) note.textContent = "No tags yet. Select files and choose “Tags…” to add some.";
  else if (found.length === 0) note.textContent = `No tag matches “${query.trim()}”.`;
  else if (selected.length) note.textContent = `${describeTags(selected, mode)}: click more tags to combine, or a chosen tag to drop it.`;
  else note.textContent = `${countLine(tags.length, items.length)}. Bigger = used more. Click one to see its files.`;
}

/** "12 tags", or "603 tags · showing 200" when not all are drawn. */
const countLine = (total, shown) =>
  `${total} tag${total === 1 ? "" : "s"}${shown < total ? ` · showing ${shown}` : ""}`;

// ---- The tag bar (above the file list) ------------------------------------------------

function renderBar() {
  const { selected, mode } = tagView();
  // The badge on the navbar "Tags" button: how many tags filter the list.
  const badge = $("tag-count");
  badge.textContent = selected.length ? String(selected.length) : "";
  badge.classList.toggle("hidden", selected.length === 0);
  $("btn-tag-cloud").setAttribute(
    "aria-label",
    selected.length ? `Tags (${selected.length} chosen)` : "Tags",
  );
  const bar = $("tag-bar");
  bar.classList.toggle("hidden", selected.length === 0);
  if (!selected.length) {
    $("tag-bar-chips").replaceChildren();
    return;
  }
  $("tag-bar-label").textContent = selected.length === 1 ? "Showing files tagged" : "Showing files with";
  $("tag-bar-chips").replaceChildren(
    ...selected.map((tag) => {
      const chip = el("button", "tag-chip removable", tag);
      chip.type = "button";
      chip.dataset.tag = tag;
      chip.title = "Remove this tag from the filter";
      chip.setAttribute("aria-label", `Remove “${tag}” from the filter`);
      return chip;
    }),
  );
  $("tag-bar-mode").classList.toggle("hidden", selected.length < 2);
  $("tag-bar-and").setAttribute("aria-pressed", String(mode !== "or"));
  $("tag-bar-or").setAttribute("aria-pressed", String(mode === "or"));
}

/** browser.js (through main.js) calls this after every tag change. */
export function tagPanelChanged() {
  renderCloud();
  renderBar();
  applyTab();
}

// ---- Clicks ----------------------------------------------------------------------

function onCloudClick(e) {
  const button = e.target instanceof Element ? e.target.closest(".cloud-tag") : null;
  if (!button) return;
  const { selected, mode } = tagView();
  setTagSelection(toggleTag(selected, button.dataset.tag), mode);
  // Keep the keyboard on the same tag after the redraw.
  const again = [...$("tag-cloud").querySelectorAll(".cloud-tag")].find((b) => b.dataset.tag === button.dataset.tag);
  again?.focus();
}

const setMode = (mode) => setTagSelection(tagView().selected, mode);

function onTabKey(e) {
  if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
  e.preventDefault();
  const next = e.key === "Home" ? "folders" : e.key === "End" ? "tags" : p.tab === "tags" ? "folders" : "tags";
  showTab(next, false);
  $(next === "tags" ? "tab-tags" : "tab-folders").focus();
}

// ---- Setup and Lock --------------------------------------------------------------------

export function initTagPanel() {
  $("tab-folders").addEventListener("click", () => showTab("folders"));
  $("tab-tags").addEventListener("click", () => showTab("tags"));
  $("tab-folders").addEventListener("keydown", onTabKey);
  $("tab-tags").addEventListener("keydown", onTabKey);
  $("btn-tag-cloud").addEventListener("click", openTagBrowser);
  $("tag-search").addEventListener("input", () => {
    p.limit = CLOUD_PAGE;
    renderCloud();
  });
  $("tag-cloud").addEventListener("click", onCloudClick);
  $("tag-more").addEventListener("click", () => {
    p.limit += CLOUD_PAGE;
    renderCloud();
  });
  $("tag-mode-and").addEventListener("click", () => setMode("and"));
  $("tag-mode-or").addEventListener("click", () => setMode("or"));
  $("tag-bar-and").addEventListener("click", () => setMode("and"));
  $("tag-bar-or").addEventListener("click", () => setMode("or"));
  $("tag-bar-clear").addEventListener("click", () => setTagSelection([], tagView().mode));
  $("tag-bar-chips").addEventListener("click", (e) => {
    const chip = e.target instanceof Element ? e.target.closest(".tag-chip") : null;
    if (chip) setTagSelection(toggleTag(tagView().selected, chip.dataset.tag), tagView().mode);
  });
  applyTab();
}

/** On Lock: forget the search text and every drawn tag. */
export function clearTagPanel() {
  $("tag-search").value = "";
  p.limit = CLOUD_PAGE;
  $("tag-cloud").replaceChildren();
  $("tag-cloud-note").textContent = "";
  $("tag-more").classList.add("hidden");
  $("tag-bar-chips").replaceChildren();
  $("tag-bar").classList.add("hidden");
  $("tag-count").textContent = "";
  $("tag-count").classList.add("hidden");
}
