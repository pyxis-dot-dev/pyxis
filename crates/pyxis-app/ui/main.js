// The app's entry point: screens (start → password → vault), the toolbar
// buttons, progress and cancel. The file browser lives in browser.js, the
// viewer/slideshow in viewer.js, Settings (and change password / rekey) in
// settings.js, auto-lock in autolock.js, drag and drop from the OS in
// dropzone.js, and the file manager (rename, move, copy, delete, menus) in
// filemanager.js, tags in tags.js, the Argon2 strength picker in kdf.js.
// Errors from Rust arrive as PyxisError (errors.js): `showError` prints the
// plain-language message and hint, with the technical detail folded away.
//
// The page's job is only to show things and send button clicks to Rust.
// It never sees a key, and it never chooses a file path.

import { note, startDiag } from "./diag.js";
import { invoke, listen } from "./api.js";
import { cancelVideoThumbs } from "./vidthumbs.js";
import {
  applyFeatures,
  askConfirm,
  can,
  describeCapacity,
  formatBytes,
  formatCheckReport,
  formatSalvageReport,
  growConfirmText,
  LIMITS,
  resetFeatures,
  validateCreate,
} from "./container.js";
import { $ } from "./util.js";
import {
  allEntries,
  clearBrowser,
  currentFolder,
  extraFolders,
  initBrowser,
  isSearching,
  navigate,
  refresh,
  slideshowImages,
  visibleImages,
} from "./browser.js";
import {
  closeViewer,
  initViewer,
  openSettings as openSlideshowSettings,
  openViewer,
  playbackActive,
  slideshowSettings,
  startSlideshow,
} from "./viewer.js";
import {
  attachStrengthMeter,
  closeSecurityDialogs,
  currentSettings,
  initSettings,
  loadAppInfo,
  loadSettings,
  openSettingsPanel,
  useSettings,
} from "./settings.js";
import { initAutoLock } from "./autolock.js";
import { describeRekey, passwordChangedRekeyFailed } from "./keytext.js";
import { initDropzone } from "./dropzone.js";
import { clearFileManager, fmHooks, initFileManager } from "./filemanager.js";
import { describeAdd, WIPE_WARNING, wipeQuestion } from "./wipe.js";
import { DELETE_WARNING, deleteQuestion, describeDelete, folderChoices, sharedBanner, sharedQuestion } from "./plaindelete.js";
import { clearError, errorCode, showError } from "./errors.js";
import { initQuickUnlock, refreshQuickUnlock } from "./quickui.js";
import { createPicker } from "./kdf.js";
import { progressText } from "./messages.js";
import { initScrollHints } from "./scrollhint.js";
import { closeTagDialogs, initTags, tagsChanged } from "./tags.js";
import { clearTagPanel, initTagPanel, tagPanelChanged } from "./tagpanel.js";
import { closeMore, initLayout, setWipePill } from "./layout.js";
import { folderName } from "./layouttext.js";
// Skip link and focus-after-dialog (keyboard and screen-reader help).
import { initA11y } from "./a11y.js";
// The phone shell (Android only): bottom navigation, sheets, Back (docs/MOBILE-UI.md).
import "./mobile.js";
// What this device allows (Android: no desktop Export or overwrite-wipe; Save to device instead).
import { allows, isAndroid, loadPlatform, platformInfo } from "./platform.js";

// The freeze log (diag.js): before anything else runs.
startDiag();

// ---- Screens ---------------------------------------------------------------

const screens = ["screen-start", "screen-password", "screen-vault"];

function show(name) {
  for (const id of screens) {
    $(id).classList.toggle("hidden", id !== name);
  }
}

// What Rust told us about the folder the user picked.
let folder = null; // { path, kind }

// ---- Start screen ----------------------------------------------------------

/**
 * Shows "Unlock <folder>" for the remembered vault, if there is one
 * (Settings → "Remember the last vault folder"). Only the path is stored.
 */
let lastVault = null; // { name, path } from the settings

function renderLastVault(settings) {
  const last = settings.lastVault;
  lastVault = last ?? null;
  $("last-vault").classList.toggle("hidden", !last);
  // With a remembered vault, "Choose folder…" is the second choice.
  $("btn-pick").classList.toggle("primary", !last);
  if (!last) return;
  $("btn-last-vault").textContent = `Unlock ${last.name}`;
  $("btn-last-vault").setAttribute("aria-label", `Unlock the vault in ${last.path}`);
  $("last-vault-path").textContent = last.path;
}

$("btn-last-vault").addEventListener("click", async () => {
  clearError($("start-error"));
  $("start-note").textContent = "";
  try {
    // Rust uses the path from its own settings file and checks that the
    // folder is still there and still a vault.
    folder = await invoke("open_last_vault");
    openPasswordScreen();
  } catch (e) {
    showError($("start-error"), e);
  }
});

$("btn-forget-vault").addEventListener("click", async () => {
  try {
    useSettings(await invoke("forget_last_vault"));
    $("start-note").textContent = "Forgotten. The vault itself is untouched.";
    $("btn-pick").focus();
  } catch (e) {
    showError($("start-error"), e);
  }
});

$("btn-move-vault").addEventListener("click", async () => {
  const last = lastVault;
  if (!last) return;
  if (await moveVault(last.path)) useSettings(await invoke("get_settings"));
});

/**
 * "Move vault…": Rust asks where, copies the encrypted files, checks them
 * and deletes the old ones (relocate.rs). `vault` is a remembered folder
 * or (Android) a name inside Pyxis. True if it moved.
 */
async function moveVault(vault) {
  clearError($("start-error"));
  $("start-note").textContent = "";
  try {
    const moved = await invoke("move_vault", { vault });
    if (!moved) return false; // backed out of the picker
    $("start-note").textContent = moved.oldLeft
      ? `Moved to ${moved.place}. Some old files couldn't be deleted.`
      : `Moved to ${moved.place}.`;
    return true;
  } catch (e) {
    showError($("start-error"), e);
    return false;
  }
}

// ---- Android: vaults inside Pyxis, and (sideload build) anywhere ---------------

const anywhere = () => isAndroid() && platformInfo().vaultsAnywhere === true;

const WHERE_HELP = {
  app: "Saved privately in Pyxis on this device. Uninstalling Pyxis deletes it.",
  other: "Kept on this device. Uninstalling Pyxis doesn't delete it.",
};

function showWhereHelp() {
  const inApp = !anywhere() || $("new-vault-where").value === "app";
  $("new-vault-help").textContent = inApp ? WHERE_HELP.app : WHERE_HELP.other;
}
$("new-vault-where").addEventListener("change", showWhereHelp);

/** Lists the vaults on this device (Android start screen). */
async function renderMobileVaults() {
  if (!isAndroid()) return;
  const list = $("mobile-vault-list");
  const wide = anywhere();
  $("new-vault-where-row").classList.toggle("hidden", !wide);
  $("btn-open-vault").classList.toggle("hidden", !wide);
  showWhereHelp();
  let vaults = [];
  try {
    vaults = await invoke("mobile_vaults");
  } catch (e) {
    showError($("start-error"), e);
  }
  list.replaceChildren();
  for (const vault of vaults) {
    // Older answers were plain names.
    const { name, place = "", path = null } = typeof vault === "string" ? { name: vault } : vault;
    const item = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.className = "mobile-vault";
    // Names and places are text, never HTML.
    if (wide) {
      const title = document.createElement("span");
      title.className = "vault-name";
      title.textContent = name;
      const where = document.createElement("span");
      where.className = "vault-place";
      where.textContent = place || "Inside Pyxis";
      button.append(title, where);
    } else {
      button.textContent = name;
    }
    button.setAttribute("aria-label", `Open the vault ${name}`);
    button.addEventListener("click", () =>
      path ? openKnownVault(path) : chooseMobileVault(name, false),
    );
    item.append(button);
    if (wide) {
      item.classList.add("with-move");
      const move = document.createElement("button");
      move.type = "button";
      move.className = "mobile-vault-move";
      move.textContent = "Move";
      move.setAttribute("aria-label", `Move the vault ${name}`);
      move.addEventListener("click", async () => {
        if (await moveVault(path ?? name)) renderMobileVaults();
      });
      item.append(move);
    }
    list.append(item);
  }
  $("mobile-vaults-none").classList.toggle("hidden", vaults.length > 0);
  // The first vault is the likely choice; otherwise "New vault".
  $("btn-new-vault").classList.toggle("primary", vaults.length === 0);
}

async function openKnownVault(path) {
  clearError($("start-error"));
  $("start-note").textContent = "";
  try {
    folder = await invoke("open_known_vault", { path });
    openPasswordScreen();
  } catch (e) {
    showError($("start-error"), e);
  }
}

$("btn-open-vault").addEventListener("click", async () => {
  clearError($("start-error"));
  $("start-note").textContent = "";
  try {
    const picked = await invoke("pick_vault"); // null if the user backed out
    if (!picked) return;
    folder = picked;
    openPasswordScreen();
  } catch (e) {
    showError($("start-error"), e);
  }
});

async function chooseMobileVault(name, create) {
  clearError($("start-error"));
  $("start-note").textContent = "";
  try {
    // Rust checks the name and the place. Inside Pyxis the page only ever
    // sees the name.
    const args = { name, create };
    if (create && anywhere()) args.place = $("new-vault-where").value;
    const picked = await invoke("mobile_choose_vault", args);
    if (picked.kind === "other") {
      showError($("start-error"), {
        code: "not-a-vault",
        message: "That isn't a vault.",
        hint: "Choose another vault, or make a new one.",
      });
      return;
    }
    folder = picked;
    $("new-vault-name").value = "";
    openPasswordScreen();
  } catch (e) {
    showError($("start-error"), e);
  }
}

$("new-vault-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const name = $("new-vault-name").value.trim();
  if (!name) {
    showError($("start-error"), {
      code: "invalid-input",
      message: "Type a name for the new vault.",
      hint: "For example: Photos.",
    });
    $("new-vault-name").focus();
    return;
  }
  chooseMobileVault(name, true);
});

$("btn-pick").addEventListener("click", async () => {
  clearError($("start-error"));
  $("start-note").textContent = "";
  try {
    const picked = await invoke("pick_vault"); // null if the user cancelled
    if (!picked) return;
    folder = picked;
    openPasswordScreen();
  } catch (e) {
    showError($("start-error"), e);
  }
});

$("btn-new").addEventListener("click", async () => {
  clearError($("start-error"));
  $("start-note").textContent = "";
  try {
    const picked = await invoke("pick_folder"); // null if the user cancelled
    if (!picked) return;

    if (picked.kind === "other") {
      showError($("start-error"), {
        code: "invalid-input",
        message: "Choose an empty folder.",
      });
      return;
    }

    folder = picked;
    openPasswordScreen();

    if (picked.kind === "vault") {
      $("password-status").textContent = "That folder already has a vault.";
      $("start-note").textContent = "That folder already has a vault.";
    }
  } catch (e) {
    showError($("start-error"), e);
  }
});

// ---- Password screen -------------------------------------------------------

// One plain-language line per algorithm for the "Encryption" dropdown. Both
// are strong; the difference is speed on different computers.
const ALGORITHM_HELP = {
  xchacha20poly1305:
    "Recommended. Consistently fast across all devices, with or without dedicated hardware.",
  aes256gcm:
    "Industry standard. Fastest on CPUs with AES hardware acceleration.",
};

function showAlgorithmHelp() {
  $("algorithm-help").textContent = ALGORITHM_HELP[$("algorithm").value] ?? "";
}

function readCreateCapacity() {
  const preset = $("container-preset").value;
  if (preset === "custom") {
    return {
      pageSize: Number($("container-page-size").value),
      pageCount: Number($("container-pages").value),
    };
  }
  return { pageSize: LIMITS.defaultPageSize, pageCount: Number(preset) };
}

function syncCreateCapacity() {
  const creating = folder?.kind === "empty";
  $("container-capacity").classList.toggle("hidden", !creating);
  $("container-custom").classList.toggle(
    "hidden",
    !creating || $("container-preset").value !== "custom",
  );
  if (creating) {
    const { pageSize, pageCount } = readCreateCapacity();
    $("container-capacity-help").textContent = describeCapacity(pageSize, pageCount);
  }
}

function applyActionAvailability() {
  const importOk = !busy && can("import");
  $("btn-add").disabled = !importOk;
  $("btn-add-folder").disabled = !importOk;
  $("btn-new-folder").disabled = busy || !can("folders");
  $("btn-new-folder").title = can("folders")
    ? "Create an empty folder here (Ctrl+Shift+N)"
    : "Can't create a folder in this vault right now";
  $("btn-slideshow").disabled = busy;
  $("btn-settings").disabled = busy;
}

$("algorithm").addEventListener("change", showAlgorithmHelp);
$("container-preset").addEventListener("change", syncCreateCapacity);
$("container-pages").addEventListener("input", syncCreateCapacity);
$("container-page-size").addEventListener("change", syncCreateCapacity);

function openPasswordScreen() {
  const creating = folder.kind === "empty";
  $("password-title").textContent = creating ? "Create a new vault" : "Unlock vault";
  $("password-folder").textContent = folder.path;
  $("btn-password-go").textContent = creating ? "Create vault" : "Unlock";
  // Only ask twice when creating, so a typo can't lock you out of new data.
  // (The whole block hides, so its label goes too.)
  $("password-confirm-field").classList.toggle("hidden", !creating);
  $("password-confirm").required = creating;
  // The algorithm is chosen once, when the vault is created. Unlocking reads
  // it from the vault itself, so the menu is hidden then.
  $("algorithm-field").classList.toggle("hidden", !creating);
  // A strength hint only when choosing a NEW password.
  $("create-strength").classList.toggle("hidden", !creating);
  $("algorithm").value = "xchacha20poly1305"; // the default, every time
  showAlgorithmHelp();
  // The Argon2 strength (only when creating): presets from Rust, then a
  // one-off measurement on a Rust worker thread for the time estimate.
  $("kdf-field").classList.toggle("hidden", !creating);
  $("container-preset").value = String(LIMITS.defaultPageCount);
  $("container-pages").value = String(LIMITS.defaultPageCount);
  $("container-page-size").value = String(LIMITS.defaultPageSize);
  syncCreateCapacity();
  if (creating) strengthPicker.refresh();
  $("password").value = "";
  $("password-confirm").value = "";
  clearError($("password-error"));
  $("password-status").textContent = "";
  updateCreateMeter();
  show("screen-password");
  $("password").focus();
  // Android: "Unlock with fingerprint", if Rust's rules allow it now.
  refreshQuickUnlock(creating);
}

const strengthPicker = createPicker();

const updateCreateMeter = attachStrengthMeter(
  $("password"),
  $("create-meter"),
  $("create-strength-label"),
  $("create-strength-hint"),
);

$("btn-back").addEventListener("click", () => {
  invoke("lock"); // also clears the picked folder on the Rust side
  folder = null;
  show("screen-start");
  renderMobileVaults();
});

$("password-form").addEventListener("submit", async (event) => {
  event.preventDefault(); // stop the browser from reloading the page
  const button = $("btn-password-go");
  if (button.disabled) return;
  button.disabled = true;
  const creating = folder.kind === "empty";
  const password = $("password").value;

  clearError($("password-error"));
  if (creating && password !== $("password-confirm").value) {
    button.disabled = false;
    // Same red box as every other error on this screen.
    showError($("password-error"), {
      code: "invalid-input",
      message: "The two passwords don't match.",
      hint: "Type the same password in both fields.",
    });
    return;
  }
  // Argon2 is deliberately slow (about a second), so tell the user why.
  $("password-status").textContent = "Working… (the key derivation is slow on purpose)";
  try {
    if (creating) {
      const { pageSize, pageCount } = readCreateCapacity();
      const problem = validateCreate(pageSize, pageCount);
      if (problem) {
        showError($("password-error"), { code: "invalid-input", message: problem });
        return;
      }
      await invoke("create_vault", {
        password,
        algorithm: $("algorithm").value,
        strength: strengthPicker.value(),
        pageSize,
        pageCount,
      });
    } else {
      await invoke("unlock", { password });
    }
    // Clear the password from the page as soon as we can. Note that
    // JavaScript can't truly wipe strings from memory; Rust can.
    $("password").value = "";
    $("password-confirm").value = "";
    updateCreateMeter();
    await openVault();
    // Rust may have just remembered this folder: refresh the settings copy.
    await loadSettings();
    // Android: files shared while locked are imported now (or discarded).
    checkShared();
  } catch (e) {
    showError($("password-error"), e);
    // Any failure: don't leave the password sitting in the page.
    $("password").value = "";
    $("password-confirm").value = "";
    updateCreateMeter();
  } finally {
    button.disabled = false;
    $("password-status").textContent = "";
  }
});

// ---- Vault screen ----------------------------------------------------------

async function openVault() {
  const session = vaultSession;
  // The toolbar shows the folder's name; the full path is the tooltip
  // (and in Settings → About).
  $("vault-folder").textContent = folderName(folder.path);
  $("vault-folder").title = folder.path;
  // Show which cipher this vault uses (it is stored, readable, in the header).
  $("vault-algorithm").textContent = "";
  try {
    const info = await invoke("vault_info");
    $("vault-algorithm").textContent = info.algorithm;
    applyFeatures(info.features);
    const note = $("container-note");
    $("container-note-text").textContent = info.warning ?? "";
    note.classList.toggle("hidden", !info.warning);
    $("container-recover-actions").classList.toggle("hidden", !info.readOnly);
    if (!info.readOnly) $("container-check-result").classList.add("hidden");
    applyActionAvailability();
  } catch {
    // Not important enough to block opening the vault.
  }
  // Locked while vault_info ran: stay on the start screen.
  if (session !== vaultSession) return;
  setVaultMessage("");
  // The red "Wipe originals: ON" sign follows the setting.
  setWipePill(wipeWanted());
  navigate("");
  show("screen-vault");
  // Usually instant (the encrypted index already knows every name). The
  // first time, or if the index was lost, Rust shows "Indexing…" progress;
  // `run` keeps Cancel working and hides the bar when it's done.
  await run(async () => {
    await refresh();
  });
}

// Buttons that start long operations are disabled while one runs.
const busyButtons = ["btn-add", "btn-add-folder", "btn-new-folder", "btn-slideshow", "btn-settings", "btn-check-container", "btn-recover-container"];
let busy = false;
// Bumped on every Lock. A task started before the lock can't clear
// `busy` for the next vault, and Lock itself clears it: Rust has already
// stopped that task, and the next vault must not wait for its answer
// (it might never come, and the first listing would be skipped).
let vaultSession = 0;
// True while a rekey runs: Lock is disabled then (see runRekey).
let rekeying = false;
// True while a copy runs (filemanager.js). Lock is greyed out until it ends.
let lockBlocked = false;

function setLockBlocked(on) {
  lockBlocked = on;
  $("btn-lock").disabled = on || rekeying;
  $("btn-lock").title = on ? "Wait for the copy to finish" : "Lock the vault now";
}

// ---- Messages: the grey status line and the red alert box -------------------
//
// Two different places on purpose:
//   #vault-message  role="status": results and notes ("Moved 2 files.").
//                   Grey, small, polite (a screen reader reads it when idle).
//   #vault-alert    role="alert": something went WRONG and needs attention
//                   ("The vault was changed by another program…"). A red box
//                   with ⚠, announced at once, with the "Technical details"
//                   fold from errors.js. It stays until dismissed (✕) or the
//                   next action starts, so it can't flash by unnoticed.
// Showing one hides the other, so an old error never sits next to a new
// success message.

/** Shows a normal (non-error) message, and clears any old error box. */
function setVaultMessage(text) {
  hideVaultAlert();
  $("vault-message").textContent = text ?? "";
}

/** Shows an error in the red alert box (plain words, hint, details). */
function showVaultError(raw) {
  $("vault-message").textContent = "";
  const e = showError($("vault-alert-body"), raw);
  // The code also goes on the box itself, so tests (and CSS, if ever
  // needed) can tell which kind of error is shown.
  $("vault-alert").dataset.code = e.code;
  $("vault-alert").classList.remove("hidden");
}

function hideVaultAlert() {
  $("vault-alert").classList.add("hidden");
  delete $("vault-alert").dataset.code;
  clearError($("vault-alert-body"));
}

$("vault-alert-close").addEventListener("click", () => {
  hideVaultAlert();
  // Put the keyboard focus somewhere sensible (the ✕ just disappeared).
  $("btn-add").focus();
});

/**
 * Runs a task, showing its result in the status line or its error in the
 * red alert box. Only one long task runs at a time.
 */
/**
 * If a write failed because the container needs more reserved space, ask
 * and grow, then return true so the caller can retry. Cancel or any other
 * error returns false.
 */
async function offerGrow(err) {
  const code = errorCode(err);
  const growth = err && err.growth;
  if (code !== "container-needs-growth" || !growth) return false;
  if (!(await askConfirm(growConfirmText(growth), "Grow"))) return false;
  await invoke("grow_container", { pageCount: growth.proposedPages });
  return true;
}

async function withGrowRetry(task) {
  try {
    return await task();
  } catch (e) {
    if (await offerGrow(e)) return await task();
    throw e;
  }
}

async function run(task) {
  if (busy) return;
  busy = true;
  const session = vaultSession;
  for (const id of busyButtons) {
    const el = $(id);
    if (el) el.disabled = true;
  }
  setVaultMessage("");
  try {
    const message = (await withGrowRetry(task)) ?? "";
    if (session === vaultSession) setVaultMessage(message);
  } catch (e) {
    if (session === vaultSession) showVaultError(e);
  } finally {
    // After a Lock, the next vault's state is not ours to change.
    if (session === vaultSession) {
      busy = false;
      applyActionAvailability();
      $("progress-box").classList.add("hidden");
      $("btn-cancel").disabled = false;
    }
  }
}

// ---- Importing (Add files…, Add folder…, drag and drop) ----------------------

// "Delete originals after import (best-effort wipe)" lives in Settings →
// Import only (it used to be a checkbox in the main toolbar, where it was
// too easy to tick by accident). While it is ON:
//   - a red "Wipe originals: ON" sign shows in the toolbar (layout.js), and
//   - EVERY import asks first (askWipe below): Cancel (focused), "Import,
//     keep originals", or "Import and delete originals".
// While it is OFF, imports never delete anything and never ask.
const wipeWanted = () => allows("wipeOriginals") && Boolean(currentSettings().wipeAfterImport);

/**
 * Asks "delete the originals?" for a waiting import. Resolves to "wipe",
 * "keep" or "cancel". Cancel has the focus: Enter alone deletes nothing.
 */
function askWipe(pending) {
  return new Promise((resolve) => {
    const dialog = $("wipe-dialog");
    $("wipe-text").textContent = wipeQuestion(pending);
    $("wipe-warning").textContent = WIPE_WARNING;
    dialog.returnValue = "";
    const onClose = () => {
      dialog.removeEventListener("close", onClose);
      const choice = dialog.returnValue;
      resolve(choice === "wipe" || choice === "keep" ? choice : "cancel");
    };
    dialog.addEventListener("close", onClose);
    dialog.showModal();
    $("wipe-cancel").focus();
  });
}

// Android: "Delete originals after import (plain delete, not a secure
// wipe)" (Settings → Import). A different option from the wipe above, with
// its own dialog; Rust enforces both (platform.rs).
const deleteWanted = () => allows("deleteOriginals") && Boolean(currentSettings().deleteAfterImport);

/** Asks "delete the originals (plain delete)?". Resolves to "delete", "keep" or "cancel". */
function askDelete(pending) {
  return new Promise((resolve) => {
    const dialog = $("orig-delete-dialog");
    $("orig-delete-title").textContent = "Delete the originals?";
    $("orig-delete-text").textContent = deleteQuestion(pending);
    $("orig-delete-warning").textContent = DELETE_WARNING;
    $("orig-delete-ok").textContent = "Import and delete originals";
    dialog.returnValue = "";
    const onClose = () => {
      dialog.removeEventListener("close", onClose);
      const choice = dialog.returnValue;
      resolve(choice === "delete" || choice === "keep" ? choice : "cancel");
    };
    dialog.addEventListener("close", onClose);
    dialog.showModal();
    $("orig-delete-cancel").focus();
  });
}

/**
 * Runs one import command ("add_files", "add_folder", "import_dropped" or
 * "import_shared"). With the box ticked, Rust only PLANS the import and
 * returns `pending` (how many files, never their paths); after the user
 * answers, the import runs through `confirm_import` with the token, or is
 * dropped. `args` replaces the default { prefix: current folder }.
 */
async function importWith(command, args = { prefix: currentFolder() }) {
  if (!can("import")) {
    throw { code: "unsupported", message: "Importing isn't available while this container vault is read-only." };
  }
  const wipe = wipeWanted();
  const request = command === "import_shared" ? { ...args } : { ...args, wipe };
  // Only sent on Android, so a computer's requests stay as they were.
  if (deleteWanted()) request.delete = true;
  let result = await invoke(command, request);
  if (result.pendingGrow) {
    if (!(await askConfirm(growConfirmText(result.pendingGrow), "Grow and import"))) {
      await invoke("discard_import", { token: result.pendingGrow.token });
      throw {
        code: "container-needs-growth",
        message: "Nothing was imported: the container needs more space first.",
        hint: "Add the files again and allow it to grow, or choose \u201cGrow automatically\u201d in Settings.",
      };
    }
    result = await invoke("confirm_container_grow", { token: result.pendingGrow.token });
  }
  if (result.pending) {
    const plain = result.pending.mode === "delete";
    const choice = plain ? await askDelete(result.pending) : await askWipe(result.pending);
    if (choice === "cancel") {
      await invoke("discard_import", { token: result.pending.token });
      return "Nothing was imported or deleted.";
    }
    result = await invoke(
      "confirm_import",
      plain
        ? { token: result.pending.token, wipe: false, delete: choice === "delete" }
        : { token: result.pending.token, wipe: choice === "wipe" },
    );
  }
  await refresh();
  const text = [describeAdd(result), describeDelete(result.deleted)].filter(Boolean).join(" ");
  // Stopped part-way because the container is full: an error, not a status.
  if (result.needsGrowth) throw { code: "container-needs-growth", message: text };
  return text;
}

// ---- Android share sheet ("Share → Pyxis") -----------------------------------
// Rust keeps the shared files (memory only, share.rs); the page only ever
// learns how many there are. Locked: the start screen says so. Unlocked:
// ask where to import them, right away (Android's read permission for
// shared files is temporary).

let askingShared = false;

async function sharedCount() {
  if (!isAndroid()) return 0;
  try {
    return Number(await invoke("shared_waiting")) || 0;
  } catch {
    return 0;
  }
}

function showSharedBanner(n) {
  const text = sharedBanner(n);
  $("shared-banner").textContent = text;
  $("shared-banner").classList.toggle("hidden", !text);
}

/**
 * Asks where to import the waiting shared files; resolves to a prefix or null.
 */
function askShared(n) {
  return new Promise((resolve) => {
    const dialog = $("shared-dialog");
    const vaultName = folder ? folderName(folder.path) : "this vault";
    $("shared-title").textContent = "Import shared files";
    $("shared-text").textContent = sharedQuestion(n, vaultName);
    $("shared-note").textContent = "For another vault: Discard, lock, open that vault and share the files again. Shared files wait at most 30 minutes and never across a lock.";
    const select = $("shared-folder");
    select.replaceChildren();
    for (const path of folderChoices(allEntries(), extraFolders())) {
      const option = document.createElement("option");
      option.value = path;
      option.textContent = path === "" ? "Top level" : path;
      select.append(option);
    }
    select.value = folderChoices(allEntries(), extraFolders()).includes(currentFolder()) ? currentFolder() : "";
    dialog.returnValue = "";
    const onClose = () => {
      dialog.removeEventListener("close", onClose);
      resolve(dialog.returnValue === "import" ? select.value : null);
    };
    dialog.addEventListener("close", onClose);
    dialog.showModal();
    $("shared-import").focus();
  });
}

/** Locked: show the count. Unlocked and idle: offer the import. */
async function checkShared() {
  const n = await sharedCount();
  if (!isUnlocked()) {
    showSharedBanner(n);
    return;
  }
  showSharedBanner(0);
  if (!n || busy || askingShared) return;
  if (!can("import")) {
    await invoke("discard_shared");
    setVaultMessage("Importing isn't available while this container vault is read-only.");
    return;
  }
  askingShared = true;
  try {
    const prefix = await askShared(n);
    if (prefix === null) {
      await invoke("discard_shared");
      setVaultMessage("The shared files were not imported.");
    } else {
      await run(() => importWith("import_shared", { prefix }));
    }
  } finally {
    askingShared = false;
  }
}

// New files go into the folder you're looking at.
$("btn-add").addEventListener("click", () => run(() => importWith("add_files")));
$("btn-add-folder").addEventListener("click", () => run(() => importWith("add_folder")));

$("btn-cancel").addEventListener("click", () => {
  invoke("cancel_operation");
  $("progress-label").textContent = rekeying ? "Cancelling… (putting everything back)" : "Cancelling…";
});

// ---- Drag and drop (see dropzone.js) -----------------------------------------

function importDropped() {
  if (busy) {
    setVaultMessage("Busy: wait for the current task to finish, then drop again.");
    return;
  }
  run(async () => (await importWith("import_dropped")) || "Nothing was added.");
}

// ---- Rekey ------------------------------------------------------------------------

/**
 * Runs a rekey (password from the Rekey dialog) with the normal progress
 * bar. While it runs: Lock and the other buttons are disabled, the file list
 * is hidden, and Cancel works until Rust says the new key is in place
 * (progress events with `cancellable: false`).
 */
async function runRekey(password, { afterPasswordChange = false } = {}) {
  if (busy) return;
  rekeying = true;
  $("btn-lock").disabled = true;
  $("screen-vault").classList.add("rekeying");
  cancelVideoThumbs(); // sealed thumbs are dropped by rekey; remake after
  clearBrowser(); // names and thumbnails come back after the switch
  await run(async () => {
    try {
      // The sentences live in keytext.js (shared, and tested with Node).
      return describeRekey(await invoke("rekey_vault", { password }), afterPasswordChange);
    } catch (e) {
      // Right after a password change, never leave the user guessing
      // whether the password changed: it did.
      if (afterPasswordChange) return passwordChangedRekeyFailed(e);
      throw e;
    } finally {
      rekeying = false;
      $("btn-lock").disabled = false;
      $("screen-vault").classList.remove("rekeying");
      // Show the files again (unlocked with the new key, or unchanged).
      if (!$("screen-vault").classList.contains("hidden")) await refresh().catch(() => {});
    }
  });
}

$("btn-slideshow").addEventListener("click", () => {
  const images = slideshowImages(slideshowSettings().recursive);
  if (!images.length) {
    setVaultMessage(
      isSearching() ? "No images in the search results." : "No images in this folder (or its sub-folders).",
    );
    return;
  }
  // From the browser the show starts at the first image. `source` lets the
  // settings dialog switch "recursive" on/off while it runs.
  startSlideshow(images, null, (recursive) => slideshowImages(recursive));
});

/**
 * Locks: the Lock button, the viewer's lock, and auto-lock all come here.
 * `reason` (auto-lock) is shown on the start screen.
 */
async function lockVault(reason = "", { force = false } = {}) {
  // A rekey can't be interrupted after its commit, so Lock is disabled
  // while one runs (Cancel is the way to stop it before the commit).
  // `force`: Rust has ALREADY locked (Android, app sent to the background),
  // so a copy that was running is stopped anyway; the page must follow.
  if (rekeying || (lockBlocked && !force)) return;
  resetFeatures();
  const noteText = $("container-note-text");
  if (noteText) noteText.textContent = "";
  const checkResult = $("container-check-result");
  if (checkResult) {
    checkResult.textContent = "";
    checkResult.classList.add("hidden");
  }
  const recoverActions = $("container-recover-actions");
  if (recoverActions) recoverActions.classList.add("hidden");
  $("container-note").classList.add("hidden");
  // Forget the file manager's clipboard, Undo and open dialogs first.
  clearFileManager();
  // Close the viewer first: it clears every image `src` and stops any video
  // or slideshow, so nothing decrypted stays on screen. Then close dialogs
  // (their password fields are emptied), forget names and the key.
  closeViewer();
  closeSecurityDialogs();
  closeTagDialogs();
  // Close EVERY remaining open <dialog> (shared/wipe/sheets/…) so none
  // stays in the top layer over the start screen after Lock, and clear any
  // folder names those dialogs still held.
  for (const d of document.querySelectorAll("dialog[open]")) {
    try {
      d.close();
    } catch (_) {
      /* already closed */
    }
  }
  const sharedFolder = $("shared-folder");
  if (sharedFolder) sharedFolder.replaceChildren();
  for (const id of [
    "shared-text",
    "wipe-text",
    "orig-delete-text",
  ]) {
    const el = $(id);
    if (el) el.textContent = "";
  }
  await invoke("lock");
  endVaultSession();
  cancelVideoThumbs(); // stop frame grabs; forget session failures
  clearBrowser();
  clearTagPanel(); // the tag browser's search text and drawn tags
  $("progress-box").classList.add("hidden");
  folder = null;
  $("vault-algorithm").textContent = "";
  setVaultMessage(""); // also removes an error box (no names left on screen)
  clearError($("start-error"));
  $("start-note").textContent = typeof reason === "string" ? reason : "";
  hideOverlays();
  show("screen-start");
  renderMobileVaults();
  // Rust dropped any waiting shared files with the lock.
  showSharedBanner(0);
}

/** Lock: forget the running task (Rust stopped it) so the next vault starts idle. */
function endVaultSession() {
  vaultSession += 1;
  busy = false;
  applyActionAvailability();
  $("btn-cancel").disabled = false;
}

function hideOverlays() {
  $("autolock-toast").classList.add("hidden");
  $("drop-overlay").classList.add("hidden");
  closeMore(false); // the "⋯ More" menu
}

$("btn-lock").addEventListener("click", () => lockVault());
$("btn-settings").addEventListener("click", () => {
  if (!busy) openSettingsPanel();
});

// "⋯ More", the floating message card and the "Wipe originals: ON" sign
// (clicking the sign opens Settings, like ⚙).
initLayout({
  openSettings: () => {
    if (!busy) openSettingsPanel();
  },
});

// ---- Wiring the modules together -------------------------------------------

// After every listing or tag-filter change: the "Manage tags…" link and the tag
// manager (tags.js), and the tag browser and tag bar (tagpanel.js).
initBrowser({
  openViewer,
  run,
  fm: fmHooks,
  tagsChanged: () => {
    tagsChanged();
    tagPanelChanged();
  },
});
initFileManager({
  run,
  isBusy: () => busy,
  settings: currentSettings,
  setLockBlocked,
  message: setVaultMessage,
  error: showVaultError,
});
initTagPanel();
initA11y();
initTags({
  isBusy: () => busy,
  message: setVaultMessage,
});
initViewer({
  // Space/▶ in the viewer: with "recursive" on, play the current folder and
  // everything below it (or the search results, if searching).
  recursiveImages: () => (isSearching() ? visibleImages() : slideshowImages(true)),
  onClose: () => {},
  lock: () => lockVault(),
});

const isUnlocked = () => !$("screen-vault").classList.contains("hidden");

initSettings({
  isBusy: () => busy,
  runRekey,
  runGrow: () =>
    run(async () => {
      const cap = await invoke("grow_container");
      return cap?.reservedBytes ? `Vault grown to ${formatBytes(cap.reservedBytes)}.` : "Vault grown.";
    }),
  openSlideshowSettings,
  onChange: (settings) => {
    renderLastVault(settings);
    setWipePill(allows("wipeOriginals") && Boolean(settings?.wipeAfterImport));
  },
});

initAutoLock({
  isUnlocked,
  isBusy: () => busy,
  isPlaying: playbackActive,
  // On Android "lock when hidden" is always on (Rust locks on its own
  // when the app goes to the background; see "locked-in-background").
  settings: () => (isAndroid() ? { ...currentSettings(), lockWhenHidden: true } : currentSettings()),
  lock: lockVault,
  // Android: the system file picker hides the page too; Rust locks (or,
  // for the picker, doesn't) and tells us with "locked-in-background".
  ignoreVisibility: isAndroid,
});

// Android quick unlock (quickui.js): after a fingerprint unlock, the same
// steps as after the password; "Lock and require password" locks here.
initQuickUnlock({
  afterUnlock: async () => {
    $("password").value = "";
    await openVault();
    await loadSettings();
    checkShared();
  },
  lock: (reason) => lockVault(reason, { force: true }),
});

// Android: Rust locked the vault because the app went to the background
// (lib.rs lock_in_background). Show the start screen at once.
listen("locked-in-background", () => {
  note("locked-in-background");
  if (!isUnlocked()) return;
  lockVault("Locked because Pyxis went to the background.", { force: true });
});

initDropzone({
  targetName: () => (currentFolder() ? `“${currentFolder().split("/").pop()}”` : "the top folder"),
  onDrop: () => {
    if (isUnlocked()) importDropped();
  },
  onRefused: () => {
    if (isUnlocked()) {
      setVaultMessage("Can't add files right now (a rekey is running).");
    } else {
      $("start-error").textContent = "Unlock a vault first; nothing was added.";
    }
  },
});

// Start-up: app facts (minimum password length) and the settings (which
// may offer the remembered vault on the start screen). What the device
// allows comes first on Android (the start screen lists vaults by name).
loadPlatform().then(() => {
  renderMobileVaults();
  // Cold start from "Share → Pyxis": say how many files wait.
  checkShared();
});

// Android: Pyxis came back to the front with new shared files (warm start).
listen("shared-waiting", () => checkShared());
loadAppInfo();
loadSettings();
// "▾ More below" on dialogs that scroll in a small window (scrollhint.js).
initScrollHints();

// ---- Progress events from Rust ---------------------------------------------

// Rust calls `app.emit("progress", ...)` while it works; we move the bar.
// The words come from messages.js: "Indexing… 61 of 100,000 files (0%)",
// or the step's own label plus a percentage ("Exporting… 14%").
listen("progress", (event) => {
  const { label, done, total, cancellable } = event.payload;
  $("progress-box").classList.remove("hidden");
  $("progress-label").textContent = progressText(label, done, total);
  const bar = $("progress");
  if (total > 0) {
    bar.max = total;
    bar.value = Math.min(done, total);
  } else {
    // No total yet: a <progress> WITHOUT a value attribute is drawn as
    // "busy, amount unknown" (an indeterminate bar) instead of stuck at 0.
    bar.removeAttribute("value");
  }
  // A rekey can't be cancelled once the new key is in place.
  $("btn-cancel").disabled = cancellable === false;
});


function showCheckResult(text) {
  const box = $("container-check-result");
  box.textContent = text || "";
  box.classList.toggle("hidden", !text);
}

$("btn-check-container").addEventListener("click", () => {
  run(async () => {
    const report = await invoke("check_container");
    showCheckResult(formatCheckReport(report));
    return report.fullyOk ? "This container checked out." : "The check found problems. This vault was not changed.";
  });
});

$("btn-recover-container").addEventListener("click", () => {
  clearError($("recover-error"));
  $("recover-password").value = "";
  $("recover-password-confirm").value = "";
  $("recover-include-partial").checked = false;
  if (isAndroid()) {
    $("recover-name").value = "";
  } else if (!$("recover-dest").value) {
    $("recover-dest").value = "";
  }
  $("recover-dialog").showModal();
  (isAndroid() ? $("recover-name") : $("recover-browse")).focus();
});

$("recover-browse").addEventListener("click", async () => {
  clearError($("recover-error"));
  try {
    const path = await invoke("pick_recover_dest");
    if (path) $("recover-dest").value = path;
  } catch (e) {
    showError($("recover-error"), e);
  }
});

function clearRecoverPasswords() {
  $("recover-password").value = "";
  $("recover-password-confirm").value = "";
}
$("recover-cancel").addEventListener("click", () => {
  clearRecoverPasswords();
  $("recover-dialog").close();
});
// Escape closes the dialog too ("cancel" event).
$("recover-dialog").addEventListener("cancel", clearRecoverPasswords);

$("recover-form").addEventListener("submit", (event) => {
  event.preventDefault();
  clearError($("recover-error"));
  const password = $("recover-password").value;
  const confirm = $("recover-password-confirm").value;
  if (!password || password.length < 8) {
    showError($("recover-error"), {
      code: "invalid-input",
      message: "Choose a password of at least 8 characters for the new container.",
    });
    $("recover-password").focus();
    return;
  }
  if (password !== confirm) {
    showError($("recover-error"), {
      code: "invalid-input",
      message: "The two passwords do not match.",
    });
    $("recover-password-confirm").focus();
    return;
  }
  const includePartial = $("recover-include-partial").checked;
  $("recover-dialog").close();
  run(async () => {
    let dest;
    if (isAndroid()) {
      const name = $("recover-name").value.trim();
      if (!name) {
        $("recover-dialog").showModal();
        showError($("recover-error"), {
          code: "invalid-input",
          message: "Type a name for the new vault.",
        });
        $("recover-name").focus();
        return "";
      }
      dest = await invoke("recover_dest_from_name", { name });
    } else {
      dest = $("recover-dest").value.trim();
      if (!dest) {
        $("recover-dialog").showModal();
        showError($("recover-error"), {
          code: "invalid-input",
          message: "Choose an empty folder for the recovered container.",
        });
        return "";
      }
    }
    try {
      const report = await invoke("recover_container", {
        dest,
        password,
        includePartial,
      });
      showCheckResult(formatSalvageReport(report));
      const n = (report.recovered?.length || 0) + (report.partialRecovered?.length || 0);
      return `Recovered ${n} ${n === 1 ? "entry" : "entries"} into a new container. This vault was not changed.`;
    } finally {
      $("recover-password").value = "";
      $("recover-password-confirm").value = "";
    }
  });
});
