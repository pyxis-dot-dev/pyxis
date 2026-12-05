// The phone shell (Android only, docs/MOBILE-UI.md): the top app bar's
// search, the bottom navigation, the Import / "Sort and view" / folders and
// tags sheets, the selection bar's "Select all", Show password, the
// on-screen keyboard, and the Back button.
//
// Nothing here runs on a computer: it starts only when platform.js puts
// <html data-platform="android"> (Rust's platform_info says so). It adds
// no new powers: every action clicks the same buttons the desktop page has
// (their busy checks included), or calls the same browser.js functions.
// Names are only ever moved as existing DOM nodes or set as text.

import { $, el } from "./util.js";
import { countDiag } from "./diag.js";
import { isAndroid } from "./platform.js";
import { activeTab, backAction, keyboardInset, wantsBackEntry } from "./mobilenav.js";
import { clearSelection, currentFolder, isSearching, navigate, selectAll, selectedItems } from "./browser.js";
import { closeMenu } from "./filemanager.js";
import { showTab } from "./tagpanel.js";
import { toggleTree, treeVisible } from "./treepanel.js";
import { viewerIsOpen } from "./viewer.js";
import { messageMs, swipeDismisses } from "./toast.js";

const SCREENS = { "screen-start": "start", "screen-password": "password", "screen-vault": "vault" };
const SHEETS = ["m-import-sheet", "m-view-sheet", "m-browse-sheet"];

let started = false;
let armed = false; // our extra history entry is in place
let skipPop = false; // the next popstate is our own history.back()

/** The screen on show: "start", "password" or "vault". */
function screen() {
  for (const [id, name] of Object.entries(SCREENS)) {
    if (!$(id).classList.contains("hidden")) return name;
  }
  return "start";
}

/** Everything backAction() needs to know (mobilenav.js). */
function backState() {
  return {
    screen: screen(),
    dialogs: document.querySelectorAll("dialog[open]").length,
    menu: !$("context-menu").classList.contains("hidden"),
    viewer: viewerIsOpen(),
    searchOpen: $("screen-vault").classList.contains("m-search-open"),
    selecting: selectedItems().length > 0,
    filtered: isSearching(),
    folder: currentFolder(),
  };
}

// ---- Back ---------------------------------------------------------------------------

/**
 * Keeps one extra history entry while Back has something to do, so the
 * Android Back button lands in "popstate" instead of leaving the app.
 * Called after every change and on every touch (Chrome may skip entries
 * added without a user gesture; a later touch counts as one).
 */
function syncBackEntry() {
  if (!started) return;
  const want = wantsBackEntry(backState());
  if (want) {
    // If Chrome dropped an entry added without a gesture, armed can be
    // stale: check history.state and push again when the entry is gone.
    if (history.state?.pyxisBack !== true) {
      history.pushState({ pyxisBack: true }, "");
    }
    armed = history.state?.pyxisBack === true;
  } else if (armed && !skipPop) {
    // Back on the start screen leaves Pyxis at once, not one press later.
    skipPop = true;
    armed = false;
    history.back();
  }
}

/** The dialog on top: the one with the focus, else the last one opened. */
function topDialog() {
  const open = [...document.querySelectorAll("dialog[open]")];
  const focused = document.activeElement?.closest?.("dialog[open]");
  return focused ?? open[open.length - 1] ?? null;
}

/** Closes a dialog the way Esc does: "cancel" first, which may refuse. */
function cancelDialog(dialog) {
  const event = new Event("cancel", { cancelable: true });
  if (dialog.dispatchEvent(event)) closeDialog(dialog);
}

const anyDialogOpen = () => document.querySelector("dialog[open]") != null;

/**
 * Skips the file grid (mobile.css .modal-open) before a dialog un-inerts
 * the page. HTMLDialogElement.close() un-inerts synchronously after it
 * removes `open`; a MutationObserver on `open` can run too late (after
 * that un-inert), which is why Back (JS close from popstate) froze
 * Settings while the Close button (form method=dialog) did not.
 * The close event removes the class afterwards.
 */
function prepareDialogClose() {
  document.documentElement.classList.add("modal-open");
}

function showGridAfterDialogClose() {
  if (!anyDialogOpen()) document.documentElement.classList.remove("modal-open");
}

/** Every programmatic close goes through here (and through the patched close). */
function closeDialog(dialog, returnValue) {
  if (!(dialog instanceof HTMLDialogElement) || !dialog.open) return;
  prepareDialogClose();
  if (returnValue === undefined) dialog.close();
  else dialog.close(returnValue);
}

/**
 * Makes every close path cheap: JS close/requestClose, Esc/cancel, and
 * form method=dialog. Native close may not go through the JS prototype,
 * so cancel and submit are hooked too. A cancel/submit that is prevented
 * must not leave the grid hidden: hide only if the close will proceed.
 */
function installCheapDialogClose() {
  const nativeClose = HTMLDialogElement.prototype.close;
  HTMLDialogElement.prototype.close = function close(returnValue) {
    if (this.open) prepareDialogClose();
    return arguments.length ? nativeClose.call(this, returnValue) : nativeClose.call(this);
  };
  if (typeof HTMLDialogElement.prototype.requestClose === "function") {
    const nativeRequest = HTMLDialogElement.prototype.requestClose;
    HTMLDialogElement.prototype.requestClose = function requestClose(returnValue) {
      if (this.open) prepareDialogClose();
      return arguments.length ? nativeRequest.call(this, returnValue) : nativeRequest.call(this);
    };
  }
  // After other cancel/submit listeners, before the browser's close.
  document.addEventListener(
    "cancel",
    (event) => {
      const dialog = event.target;
      if (!(dialog instanceof HTMLDialogElement)) return;
      dialog.addEventListener(
        "cancel",
        () => {
          if (!event.defaultPrevented && dialog.open) prepareDialogClose();
        },
        { once: true },
      );
    },
    true,
  );
  document.addEventListener(
    "submit",
    (event) => {
      const form = event.target;
      if (!(form instanceof HTMLFormElement) || form.getAttribute("method") !== "dialog") return;
      form.addEventListener(
        "submit",
        () => {
          if (!event.defaultPrevented) prepareDialogClose();
        },
        { once: true },
      );
    },
    true,
  );
}

/** Backup: if `open` is already gone, hide before a late un-inert. */
function hideGridForDialogClose() {
  if (!anyDialogOpen()) prepareDialogClose();
}

/** One press of Back (see mobilenav.js backAction). */
export function goBack() {
  const action = backAction(backState());
  switch (action) {
    case "close-dialog": {
      const dialog = topDialog();
      if (dialog) cancelDialog(dialog);
      break;
    }
    case "close-menu":
      closeMenu();
      break;
    case "close-viewer":
      $("v-close").click();
      break;
    case "clear-selection":
      clearSelection();
      break;
    case "clear-filter":
      closeSearch(false);
      navigate(currentFolder()); // leaves the search and the tag filter
      break;
    case "close-search":
      closeSearch(true);
      break;
    case "up":
      $("btn-up").click();
      break;
    case "lock":
      $("btn-lock").click(); // the same Lock (refused while a rekey commits)
      break;
    case "back-to-start":
      $("btn-back").click();
      break;
    default:
      break; // "exit": Android leaves Pyxis (which locks it)
  }
  return action;
}

function initBack() {
  window.addEventListener("popstate", () => {
    if (skipPop) {
      skipPop = false;
      return;
    }
    armed = false;
    goBack();
    // Re-arm now so a second Back goes up another folder (or locks),
    // instead of leaving the app because the timer had not run yet.
    // The timeout still runs: a dialog close can settle one tick later.
    syncBackEntry();
    setTimeout(syncBackEntry, 0);
  });
  document.addEventListener("pointerdown", syncBackEntry, true);
  document.addEventListener("keydown", syncBackEntry, true);
}

// ---- Sheets -------------------------------------------------------------------------

function openSheet(id) {
  const sheet = $(id);
  if (sheet.open) return;
  for (const other of SHEETS) if (other !== id && $(other).open) $(other).close();
  sheet.showModal();
}

function closeSheets() {
  for (const id of SHEETS) if ($(id).open) $(id).close();
}

/** Import sheet: the same buttons as the desktop toolbar (disabled while busy). */
function openImport() {
  for (const item of $("m-import-sheet").querySelectorAll("[data-target]")) {
    const target = $(item.dataset.target);
    if (!target) {
      item.classList.add("hidden");
      continue;
    }
    item.disabled = target.disabled;
    // Items for optional features follow their button's visibility.
    if (item.hasAttribute("data-optional")) item.classList.toggle("hidden", target.classList.contains("hidden"));
  }
  openSheet("m-import-sheet");
}

/** The folder tree / tag browser sheet, on the given tab. */
function openBrowse(tab) {
  if (!treeVisible()) toggleTree(); // the panel draws only while "shown"
  openSheet("m-browse-sheet");
  showTab(tab);
  updateTabs();
}

function initSheets() {
  for (const id of SHEETS) {
    const sheet = $(id);
    sheet.addEventListener("click", (event) => {
      // A tap on the dimmed backdrop (outside the sheet's box) closes it.
      if (event.target === sheet) {
        const box = sheet.getBoundingClientRect();
        const inside =
          event.clientX >= box.left && event.clientX <= box.right && event.clientY >= box.top && event.clientY <= box.bottom;
        if (!inside) sheet.close();
      }
    });
    sheet.addEventListener("close", () => {
      updateTabs();
      syncBackEntry();
    });
    for (const button of sheet.querySelectorAll(".m-sheet-close")) button.addEventListener("click", () => sheet.close());
    for (const item of sheet.querySelectorAll("[data-target]")) {
      item.addEventListener("click", () => {
        const target = $(item.dataset.target);
        sheet.close();
        target?.click(); // the toolbar button's own handler (and busy check)
      });
    }
  }
  // Choosing a folder in the tree opens it: the sheet closes. (Tags stay
  // open: several can be picked; Done closes.)
  $("folder-tree").addEventListener("click", (event) => {
    const row = event.target instanceof Element ? event.target.closest(".tree-row") : null;
    if (row && !event.target.closest(".twisty")) setTimeout(() => $("m-browse-sheet").close(), 0);
  });
  $("folder-tree").addEventListener("keydown", (event) => {
    if (event.key === "Enter") setTimeout(() => $("m-browse-sheet").close(), 0);
  });
  $("tab-folders").addEventListener("click", updateTabs);
  $("tab-tags").addEventListener("click", updateTabs);
}

// ---- App bar, crumbs and bottom navigation -------------------------------------------

function closeSearch(clear) {
  const vault = $("screen-vault");
  if (!vault.classList.contains("m-search-open")) return;
  vault.classList.remove("m-search-open");
  $("m-search").setAttribute("aria-expanded", "false");
  if (clear && $("search").value) {
    $("search").value = "";
    $("search").dispatchEvent(new Event("input"));
  }
}

function toggleSearch() {
  const vault = $("screen-vault");
  if (vault.classList.contains("m-search-open")) {
    closeSearch(true);
    $("m-search").focus();
  } else {
    vault.classList.add("m-search-open");
    $("m-search").setAttribute("aria-expanded", "true");
    $("search").focus();
  }
  syncBackEntry();
}

/** Lights the bottom-navigation tab of what is open (mobilenav.js activeTab). */
function updateTabs() {
  const tab = activeTab({
    settingsOpen: $("settings-dialog").open,
    browseOpen: $("m-browse-sheet").open,
    browseTab: $("tab-tags").getAttribute("aria-selected") === "true" ? "tags" : "folders",
  });
  for (const [name, id] of [
    ["files", "m-nav-files"],
    ["tags", "m-nav-tags"],
    ["settings", "m-nav-settings"],
  ]) {
    if (name === tab) $(id).setAttribute("aria-current", "page");
    else $(id).removeAttribute("aria-current");
  }
}

function initNav() {
  $("m-search").addEventListener("click", toggleSearch);
  $("m-view").addEventListener("click", () => openSheet("m-view-sheet"));
  $("m-folders").addEventListener("click", () => openBrowse("folders"));
  $("m-nav-files").addEventListener("click", () => {
    closeSheets();
    updateTabs();
  });
  $("m-nav-tags").addEventListener("click", () => openBrowse("tags"));
  $("m-fab").addEventListener("click", openImport);
  $("m-nav-settings").addEventListener("click", () => {
    closeSheets();
    $("btn-settings").click(); // the same Settings (refused while busy)
    updateTabs();
  });
  // Settings is a dialog, not a sheet: light its tab only while it is open.
  $("settings-dialog").addEventListener("close", () => {
    updateTabs();
    syncBackEntry();
  });
  $("m-select-all").addEventListener("click", () => selectAll());

  // "Sort and view": the desktop's sort and view controls move into the sheet.
  const slot = $("m-view-slot");
  const view = document.querySelector(".navbar .segmented");
  const viewLabel = el("span", "m-slot-label", "View");
  slot.append($("sort-key"), $("sort-dir"), viewLabel, view);

  // The folder tree and tag browser move into their sheet.
  $("m-browse-slot").append($("tree-panel"));
}

// ---- Mirrors: what the desktop page shows, the phone shows too --------------------------

function observe(node, options, callback) {
  new MutationObserver(() => {
    countDiag("mirror observer");
    callback();
  }).observe(node, options);
  callback();
}

function initMirrors() {
  // The selection bar replaces the bottom navigation.
  observe($("fm-bar"), { attributes: true, attributeFilter: ["class"], subtree: true }, () => {
    const barOpen = !$("fm-bar").classList.contains("hidden");
    // Class the chrome that actually changes, not .vault (an ancestor of
    // every card): a selector from there can restyle the whole grid.
    $("m-nav").classList.toggle("m-bar-open", barOpen);
    $("file-end").classList.toggle("m-bar-open", barOpen);
    $("status-dock").classList.toggle("m-bar-open", barOpen);
    $("m-select-all").classList.toggle("hidden", $("fm-clear").classList.contains("hidden"));
  });
  // The tag filter count on the Tags tab.
  observe($("tag-count"), { attributes: true, childList: true, characterData: true, subtree: true }, () => {
    $("m-tag-count").textContent = $("tag-count").textContent;
    $("m-tag-count").classList.toggle("hidden", $("tag-count").classList.contains("hidden"));
  });
  // The breadcrumb strip stays scrolled to the current folder (its end).
  observe($("breadcrumbs"), { childList: true }, () => {
    const crumbs = $("breadcrumbs");
    crumbs.scrollLeft = crumbs.scrollWidth;
  });
  // Screens: leaving the vault closes the phone's sheets and search; any
  // screen change hides a shown password again.
  for (const id of Object.keys(SCREENS)) {
    new MutationObserver(() => {
      countDiag("screen observer");
      hidePassword();
      if ($("screen-vault").classList.contains("hidden")) {
        closeSheets();
        closeSearch(true);
      }
      syncBackEntry();
    }).observe($(id), { attributes: true, attributeFilter: ["class"] });
  }
  // Dialogs, the viewer and the item menu: Back must know.
  for (const dialog of document.querySelectorAll("dialog")) {
    new MutationObserver(() => {
      countDiag("dialog observer");
      updateTabs();
      syncBackEntry();
      hideGridForDialogClose();
    }).observe(dialog, { attributes: true, attributeFilter: ["open"] });
  }
  for (const id of ["viewer", "context-menu"]) {
    new MutationObserver(syncBackEntry).observe($(id), { attributes: true, attributeFilter: ["class"] });
  }
}

// ---- The item menu: a tap outside closes it, and does nothing else ------------------------

function initMenuGuard() {
  let swallow = false;
  document.addEventListener(
    "pointerdown",
    (event) => {
      const menu = $("context-menu");
      swallow = !menu.classList.contains("hidden") && !menu.contains(event.target);
    },
    true,
  );
  document.addEventListener(
    "click",
    (event) => {
      if (!swallow) return;
      swallow = false;
      event.preventDefault();
      event.stopPropagation();
    },
    true,
  );
}

// ---- Password screen ---------------------------------------------------------------------

function setPasswordShown(shown) {
  for (const id of ["password", "password-confirm"]) $(id).type = shown ? "text" : "password";
  $("pw-show").setAttribute("aria-pressed", String(shown));
  $("pw-show-label").textContent = shown ? "Hide password" : "Show password";
}

function hidePassword() {
  if ($("pw-show").getAttribute("aria-pressed") === "true") setPasswordShown(false);
}

function initPassword() {
  $("pw-show").addEventListener("click", () => {
    setPasswordShown($("pw-show").getAttribute("aria-pressed") !== "true");
  });
  // Hidden again before the form is handled (and on every screen change).
  $("password-form").addEventListener("submit", hidePassword, true);
  document.addEventListener("visibilitychange", hidePassword);
}

// ---- The on-screen keyboard ------------------------------------------------------------------

function initKeyboard() {
  const vv = window.visualViewport;
  if (!vv) return;
  const update = () => {
    const inset = keyboardInset(window.innerHeight, vv.height, vv.offsetTop);
    document.documentElement.style.setProperty("--kb", `${inset}px`);
    document.documentElement.classList.toggle("m-keyboard", inset > 0);
    const field = document.activeElement;
    if (inset > 0 && field instanceof HTMLElement && field.matches("input, select, textarea")) {
      field.scrollIntoView({ block: "center" });
    }
  };
  vv.addEventListener("resize", update);
  vv.addEventListener("scroll", update);
  update();
}

// ---- The viewer --------------------------------------------------------------------------------

function initViewerBar() {
  // Rotate, slideshow and its settings go to a bottom bar, in thumb reach.
  const bar = $("m-viewer-actions");
  bar.append($("v-rot-left"), $("v-rot-right"), $("v-play"), $("v-settings"));
}

// ---- Messages that go away on their own ------------------------------------------------------

/**
 * A result message ("Deleted 10 files.") clears itself after a few seconds
 * (toast.js messageMs), not only with its small ✕; a finger resting on it
 * holds it. Errors are in the red alert box and stay. Both the message and
 * the Undo toast can also be swiped away sideways.
 */
function initToasts() {
  const message = $("vault-message");
  let timer = 0;
  let held = false;
  const schedule = () => {
    clearTimeout(timer);
    const ms = messageMs(message.textContent);
    if (ms && !held) timer = setTimeout(() => message.replaceChildren(), ms);
  };
  new MutationObserver(schedule).observe(message, { childList: true, characterData: true, subtree: true });
  swipeAway($("message-card"), () => message.replaceChildren(), (on) => {
    held = on;
    if (on) clearTimeout(timer);
    else schedule();
  });
  swipeAway($("undo-toast"), () => $("undo-close").click());
}

/** A card that follows a finger sideways and is dismissed by a flick or a long drag. */
function swipeAway(card, dismiss, hold = () => {}) {
  let start = null;
  const move = (dx) => {
    card.style.setProperty("--swipe-x", `${dx}px`);
    card.style.setProperty("--swipe-o", String(Math.max(0.2, 1 - Math.abs(dx) / (card.offsetWidth || 1))));
  };
  const finish = (event) => {
    if (!start || event.pointerId !== start.id) return;
    const dx = event.clientX - start.x;
    const gone = event.type === "pointerup" && swipeDismisses(dx, event.clientY - start.y, event.timeStamp - start.t, card.offsetWidth);
    start = null;
    card.classList.add("swipe-settle");
    move(0);
    setTimeout(() => card.classList.remove("swipe-settle"), 250);
    hold(false);
    if (gone) dismiss();
  };
  card.addEventListener("pointerdown", (event) => {
    if (event.pointerType !== "touch" || event.target.closest("button")) return;
    start = { id: event.pointerId, x: event.clientX, y: event.clientY, t: event.timeStamp };
    card.classList.remove("swipe-settle");
    hold(true);
  });
  card.addEventListener("pointermove", (event) => {
    if (start && event.pointerId === start.id) move(event.clientX - start.x);
  });
  card.addEventListener("pointerup", finish);
  card.addEventListener("pointercancel", finish);
}

// ---- Start-up ---------------------------------------------------------------------------------

function start() {
  if (started || !isAndroid()) return;
  started = true;
  initNav();
  initSheets();
  initMirrors();
  initMenuGuard();
  initPassword();
  initKeyboard();
  initViewerBar();
  initToasts();
  initBack();
  updateTabs();
  syncBackEntry();
  installCheapDialogClose();
  document.addEventListener(
    "close",
    (event) => {
      if (event.target instanceof HTMLDialogElement) showGridAfterDialogClose();
    },
    true,
  );
}

// platform.js sets data-platform once Rust has answered (main.js loadPlatform).
new MutationObserver(start).observe(document.documentElement, { attributes: true, attributeFilter: ["data-platform"] });
start();
