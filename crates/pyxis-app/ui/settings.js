// The Settings panel (gear button) and the two security dialogs it opens:
// "Change password" and "Rekey".
//
// What lives where:
//   - The settings themselves (auto-lock, remember the last vault, ...) are
//     kept by RUST in the app's settings file (src/config.rs). The page asks
//     for them with `get_settings` and changes them with `save_settings`.
//     No setting is secret. One exception to "kept by Rust": the
//     Diagnostics log switch is kept by diag.js in this device's
//     localStorage, because the log must know it before Rust answers.
//   - Passwords typed here go straight to Rust (`change_password`,
//     `rekey_vault`) and the fields are emptied right after, also when a
//     dialog is closed with Esc or Cancel.

import { invoke } from "./api.js";
import { clearDiag, diagEnabled, diagText, noteDiagBuild, setDiagEnabled } from "./diag.js";
import { askConfirm, can, compactConfirmText, formatBytes, growConfirmText, reservedFileBytes } from "./container.js";
import { $, el } from "./util.js";
import { checkNewPassword, passwordStrength } from "./strength.js";
import { AUTO_LOCK_CHOICES } from "./idle.js";
import { PASSWORD_CHANGED, REKEY_OPTION_HELP, rekeySizeHint } from "./keytext.js";
import { SHORTCUTS } from "./fm.js";
import { clearError, errorCode, showError } from "./errors.js";
import { refreshQuickSettings } from "./quickui.js";
import { strengthPicker } from "./kdf.js";
import { plural } from "./messages.js";
import { allows, isAndroid } from "./platform.js";
import { DELETE_SETTING_QUESTION, DELETE_WARNING } from "./plaindelete.js";

// ---- Shared state -------------------------------------------------------------

// The last SettingsView from Rust (see panel.rs). Defaults until loaded, so
// the rest of the page can always read it.
let current = {
  autoLockMinutes: 15,
  lockWhenHidden: false,
  playbackKeepsUnlocked: false,
  rememberLastVault: true,
  lastVault: null,
  wipeAfterImport: false,
  deleteAfterImport: false,
  containerGrow: "ask",
  autoLockChoices: AUTO_LOCK_CHOICES,
  notice: null,
};
// Facts from `app_info` (version, license, the minimum password length).
let info = { version: "?", license: "?", minPasswordChars: 8, configFile: null };

let hooks = {
  isBusy: () => false, // an import/rekey is running
  // main.js runs it with progress; `options.afterPasswordChange` changes
  // the final message (it must say that the password DID change).
  runRekey: async (_password, _options) => {},
  // main.js grows with the progress bar (Rust sends "Growing vault… 42%").
  runGrow: async () => {},
  openSlideshowSettings: () => {},
  onChange: (_settings) => {}, // auto-lock and the start screen re-read
};

/** The current settings (always an object). */
export const currentSettings = () => current;

/** The shortest password Rust accepts (pyxis_core::MIN_PASSWORD_CHARS). */
export const minPasswordChars = () => info.minPasswordChars;

/** Reads the settings from Rust. Never throws: on error, keeps defaults. */
export async function loadSettings() {
  try {
    current = await invoke("get_settings");
  } catch {
    // The page works without settings; the defaults above stay.
  }
  hooks.onChange(current);
  return current;
}

/** Reads app facts (version, minimum password length) once at startup. */
export async function loadAppInfo() {
  try {
    info = await invoke("app_info");
    noteDiagBuild(info.version, info.git);
  } catch {
    // Keep the defaults; Rust still enforces the real minimum.
  }
  for (const update of meters) update(); // the hints mention the minimum
  return info;
}

/** Applies a SettingsView from Rust: remember it, tell the others, redraw. */
export function useSettings(view) {
  current = view;
  hooks.onChange(current);
  if ($("settings-dialog").open) renderSettings();
}

// ---- Settings dialog ----------------------------------------------------------

function minutesLabel(minutes) {
  if (minutes === 0) return "Never (off)";
  return minutes === 1 ? "1 minute" : `${minutes} minutes`;
}

function renderSettings() {
  const select = $("set-autolock");
  select.replaceChildren();
  for (const minutes of current.autoLockChoices ?? AUTO_LOCK_CHOICES) {
    const option = el("option", "", minutesLabel(minutes));
    option.value = String(minutes);
    select.append(option);
  }
  select.value = String(current.autoLockMinutes);
  $("set-lock-hidden").checked = current.lockWhenHidden;
  renderDiag();
  $("set-playback").checked = current.playbackKeepsUnlocked;
  $("set-remember").checked = current.rememberLastVault;
  const growAuto = current.containerGrow === "auto";
  $("set-grow-ask").checked = !growAuto;
  $("set-grow-auto").checked = growAuto;
  $("set-wipe").checked = current.wipeAfterImport === true;
  $("set-delete").checked = current.deleteAfterImport === true;
  const remembered = current.lastVault ? current.lastVault.path : "";
  $("set-remembered").textContent = remembered ? `Remembered: ${remembered}` : "No folder remembered.";
  $("set-forget").disabled = !remembered;
  $("settings-notice").textContent = current.notice ?? "";
  $("settings-notice").classList.toggle("hidden", !current.notice);
  const busy = hooks.isBusy();
  $("set-change-password").disabled = busy;
  $("set-rekey").disabled = busy || !can("rekey");
  $("set-rekey").title = can("rekey")
    ? "Re-encrypts every file: takes about as long as copying the whole vault"
    : "Re-encrypting the vault with a new master key isn't available right now";
}

/** One "label: value" row in About. */
function aboutRow(term, value) {
  $("about-list").append(el("dt", "", term), el("dd", "", value));
}

async function renderAbout() {
  clearGrowAction();
  clearCompactAction();
  $("about-list").replaceChildren();
  aboutRow("Version", `Pyxis ${info.version}`);
  aboutRow("License", info.license);
  try {
    const d = await invoke("vault_details");
    aboutRow("Vault", d.folder);
    aboutRow(
      "Encryption",
      d.algorithm,
    );
    aboutRow(
      "Password → key",
      `Argon2id · ${Math.round(d.kdfMemoryKib / 1024)} MiB · ${plural(d.kdfIterations, "pass", "passes")} · ${plural(d.kdfParallelism, "lane")}`,
    );
    // The preset name, or "Custom" for settings that match none (made by
    // by hand or with custom values). Change it with Change password.
    aboutRow("Unlock strength", d.strength ?? "Custom");
    if (d.reservedBytes) aboutRow("Reserved size", formatBytes(d.reservedBytes));
    if (d.pageCount != null && d.freePages != null) {
      const used = d.pageCount - d.freePages;
      aboutRow(
        "Pages in use",
        `${used} of ${d.pageCount}`,
      );
    }
    renderGrowAction(d);
    await renderCompactAction(d);
  } catch {
    // Locked or busy: the vault part is simply left out.
  }
  aboutRow("Min. password", `${info.minPasswordChars} characters`);
  if (info.configFile) aboutRow("Settings file", info.configFile);
}

function clearGrowAction() {
  $("about-grow")?.remove();
}

function renderGrowAction(d) {
  clearGrowAction();
  if (!can("grow") || d.pageCount == null) return;
  const next = d.nextPageCount ?? null;
  const box = el("div");
  box.id = "about-grow";
  const btn = el("button", "", next ? "Grow…" : "At maximum size");
  btn.type = "button";
  btn.id = "set-grow-container";
  btn.disabled = !next;
  if (next) {
    btn.addEventListener("click", () => growContainer(d, next));
  }
  const hint = el(
    "p",
    "hint",
    "Anyone can see the file get bigger.",
  );
  box.append(btn, hint);
  $("about-list").after(box);
}

async function growContainer(d, nextPages) {
  const nextBytes = d.nextReservedBytes ?? reservedFileBytes(d.pageSize, nextPages);
  const currentBytes = d.reservedBytes ?? reservedFileBytes(d.pageSize, d.pageCount);
  const extra = Math.max(0, nextBytes - currentBytes);
  const ok = await askConfirm(
    growConfirmText({
      currentBytes,
      proposedBytes: nextBytes,
      extraBytes: extra,
      availableBytes: d.availableBytes,
    }),
    "Grow",
  );
  if (!ok) return;
  // Growing writes the new space in full, which can take a minute on a
  // phone: close Settings so the progress bar (and the rest of the
  // window) stays in view, like a rekey.
  $("settings-dialog").close();
  await hooks.runGrow();
}

function clearCompactAction() {
  $("about-compact")?.remove();
}

async function renderCompactAction(d) {
  clearCompactAction();
  if (!can("grow") || d.pageCount == null) return;
  let plan = null;
  try {
    plan = await invoke("container_compaction_plan");
  } catch {
    return;
  }
  if (!plan) return;
  const box = el("div");
  box.id = "about-compact";
  const btn = el("button", "", "Compact…");
  btn.type = "button";
  btn.id = "set-compact-container";
  btn.addEventListener("click", () => compactContainer(plan));
  const hint = el(
    "p",
    "hint",
    "Anyone can see the file get smaller.",
  );
  box.append(btn, hint);
  const anchor = $("about-grow") || $("about-list");
  anchor.after(box);
}

async function compactContainer(plan) {
  const ok = await askConfirm(compactConfirmText(plan), "Compact");
  if (!ok) return;
  try {
    await invoke("compact_container");
    await renderAbout();
  } catch (e) {
    showError($("settings-notice"), e, "Could not compact the container: ");
    $("settings-notice").classList.remove("hidden");
  }
}

/** Opens the Settings panel (gear button). */
export async function openSettingsPanel() {
  renderSettings();
  refreshQuickSettings(); // Android quick unlock (quickui.js)
  $("settings-dialog").showModal();
  $("set-autolock").focus();
  await renderAbout();
}

/** Sends the four switches to Rust, which validates and saves them. */
async function saveFromForm() {
  const settings = {
    autoLockMinutes: Number($("set-autolock").value),
    lockWhenHidden: $("set-lock-hidden").checked,
    playbackKeepsUnlocked: $("set-playback").checked,
    rememberLastVault: $("set-remember").checked,
    wipeAfterImport: $("set-wipe").checked,
    containerGrow: $("set-grow-auto").checked ? "auto" : "ask",
  };
  // Android only (a computer's page sends exactly what it always sent).
  if (allows("deleteOriginals")) settings.deleteAfterImport = $("set-delete").checked;
  try {
    useSettings(await invoke("save_settings", { settings }));
  } catch (e) {
    showError($("settings-notice"), e, "Not saved: ");
    $("settings-notice").classList.remove("hidden");
  }
}

for (const id of ["set-autolock", "set-lock-hidden", "set-playback", "set-remember", "set-wipe", "set-grow-ask", "set-grow-auto"]) {
  $(id).addEventListener("change", saveFromForm);
}

/**
 * Android: asks before "delete originals (plain delete)" is switched on.
 * Resolves true for "Turn on". Cancel has the focus.
 */
function confirmDeleteSetting() {
  return new Promise((resolve) => {
    const dialog = $("orig-delete-dialog");
    $("orig-delete-title").textContent = "Delete originals after import?";
    $("orig-delete-text").textContent = DELETE_SETTING_QUESTION;
    $("orig-delete-warning").textContent = DELETE_WARNING;
    $("orig-delete-keep").classList.add("hidden");
    $("orig-delete-ok").textContent = "Turn on";
    dialog.returnValue = "";
    const onClose = () => {
      dialog.removeEventListener("close", onClose);
      $("orig-delete-keep").classList.remove("hidden");
      resolve(dialog.returnValue === "delete");
    };
    dialog.addEventListener("close", onClose);
    dialog.showModal();
    $("orig-delete-cancel").focus();
  });
}

$("set-delete").addEventListener("change", async () => {
  if ($("set-delete").checked && !(await confirmDeleteSetting())) {
    $("set-delete").checked = false;
    return;
  }
  await saveFromForm();
});

$("set-forget").addEventListener("click", async () => {
  useSettings(await invoke("forget_last_vault"));
});

$("set-slideshow").addEventListener("click", () => {
  $("settings-dialog").close();
  hooks.openSlideshowSettings();
});

$("set-change-password").addEventListener("click", () => {
  $("settings-dialog").close();
  openChangePassword();
});

$("set-rekey").addEventListener("click", () => {
  if (!can("rekey")) return;
  $("settings-dialog").close();
  openRekey();
});

// Back to the gear button when the panel closes (keyboard users). Not on
// Android: the gear is display:none there (Settings opens from the bottom
// bar), so focus() moved nothing; it only forced a synchronous style and
// layout of the file grid that mobile.js has just un-skipped (.modal-open)
// inside the close event, instead of in the next frame.
$("settings-dialog").addEventListener("close", () => {
  if (isAndroid()) return;
  if (!document.querySelector("dialog[open]")) $("btn-settings").focus({ preventScroll: true });
});

// Diagnostics (diag.js): off by default. On: the log box shows, filled when
// opened, with Copy for a bug report. Off: no log, nothing stored.
function renderDiag() {
  const on = diagEnabled();
  $("set-diag").checked = on;
  $("diag-box").hidden = !on;
  if (!on) $("diag-box").open = false;
}
$("set-diag").addEventListener("change", () => {
  setDiagEnabled($("set-diag").checked);
  if ($("set-diag").checked) noteDiagBuild(info.version, info.git);
  renderDiag();
});
function showDiag() {
  $("diag-log").value = diagText();
  $("diag-log").scrollTop = $("diag-log").scrollHeight;
}
$("diag-box").addEventListener("toggle", () => {
  if ($("diag-box").open) showDiag();
});
$("diag-copy").addEventListener("click", async () => {
  showDiag();
  try {
    await navigator.clipboard.writeText($("diag-log").value);
    $("diag-copy").textContent = "Copied";
  } catch {
    $("diag-log").select(); // copy by hand
  }
});
$("diag-clear").addEventListener("click", () => {
  clearDiag();
  showDiag();
});

// ---- Password strength meter (also used on the create-vault screen) ---------

/**
 * Connects a password input to a <meter> + label (+ optional hint line).
 * Everything happens on this computer; nothing is sent or stored.
 */
const meters = [];
export function attachStrengthMeter(input, meter, label, hint) {
  const update = () => {
    const r = passwordStrength(input.value, info.minPasswordChars);
    meter.value = r.score;
    label.textContent = input.value ? r.label : "";
    if (hint) hint.textContent = input.value ? r.hint : `At least ${info.minPasswordChars} characters.`;
  };
  input.addEventListener("input", update);
  meters.push(update);
  update();
  return update;
}

// ---- Vault size hint (change password + rekey dialogs) -------------------------

/** Fills `target` with "This vault: 1.2 GB in 340 files. ..." (from Rust). */
async function showSizeHint(target) {
  target.textContent = "";
  target.classList.remove("error");
  let size = null;
  try {
    size = await invoke("vault_size");
  } catch {
    // Unknown size: the hint then speaks in general terms.
  }
  const hint = rekeySizeHint(size);
  target.textContent = hint.text;
  target.classList.toggle("error", hint.short);
}

// ---- Change password dialog ---------------------------------------------------

$("pw-rekey-help").textContent = REKEY_OPTION_HELP;

const pwFields = ["pw-current", "pw-new", "pw-confirm"];
// "Unlock strength": first option "Keep the current setting" (value "").
const pwStrength = strengthPicker({
  select: $("pw-kdf"),
  numbers: $("pw-kdf-numbers"),
  help: $("pw-kdf-help"),
  estimate: $("pw-kdf-estimate"),
  warnings: $("pw-kdf-warnings"),
  keepLabel: "Keep the current setting",
});

const updatePwMeter = attachStrengthMeter($("pw-new"), $("pw-meter"), $("pw-strength-label"), $("pw-hint"));

function wipePasswordFields() {
  for (const id of pwFields) $(id).value = "";
  $("rekey-password").value = "";
  updatePwMeter();
}

export function openChangePassword() {
  wipePasswordFields();
  $("pw-fields").classList.remove("hidden");
  $("pw-done").classList.add("hidden");
  $("pw-submit").classList.remove("hidden");
  $("pw-rekey").classList.add("hidden");
  $("pw-cancel").textContent = "Cancel";
  clearError($("pw-error"));
  $("pw-status").textContent = "";
  // Off by default: a rekey is slow and needs free disk space.
  $("pw-also-rekey").checked = false;
  const rekeyOk = can("rekey");
  $("pw-also-rekey").closest("label")?.classList.toggle("hidden", !rekeyOk);
  $("pw-rekey-help").classList.toggle("hidden", !rekeyOk);
  $("pw-rekey-size").classList.toggle("hidden", !rekeyOk);
  $("pw-dialog").showModal();
  $("pw-current").focus();
  showSizeHint($("pw-rekey-size"));
  // Show the vault's current preset in the "keep" option.
  invoke("vault_details")
    .then((d) => pwStrength.refresh(d.strength ?? "Custom"))
    .catch(() => pwStrength.refresh());
}

$("pw-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const currentPassword = $("pw-current").value;
  const newPassword = $("pw-new").value;
  const problem = checkNewPassword(currentPassword, newPassword, $("pw-confirm").value, info.minPasswordChars);
  $("pw-error").textContent = problem;
  if (problem) {
    // Put the cursor where the problem is, without scrolling away from the
    // error (in a small window the dialog scrolls and the error is lower).
    $(problem.startsWith("Type") ? "pw-current" : problem.includes("match") ? "pw-confirm" : "pw-new").focus({
      preventScroll: true,
    });
    revealError($("pw-error"));
    return;
  }
  $("pw-submit").disabled = true;
  $("pw-status").textContent = "Working… (checking the password takes a moment on purpose)";
  const alsoRekey = can("rekey") && $("pw-also-rekey").checked;
  try {
    await invoke("change_password", { currentPassword, newPassword, strength: pwStrength.value() });
    wipePasswordFields();
    if (alsoRekey) {
      // Step 2 of 2: replace the master key, with the NEW password (it is
      // the vault's password now). Same progress bar, same Cancel rule and
      // Lock disabled, exactly like Rekey from Settings; main.js reports
      // the outcome, always starting with "the password WAS changed".
      $("pw-dialog").close();
      hooks.runRekey(newPassword, { afterPasswordChange: true });
      return;
    }
    $("pw-done-title").textContent = PASSWORD_CHANGED[0];
    $("pw-done-text").textContent = PASSWORD_CHANGED[1];
    $("pw-fields").classList.add("hidden");
    $("pw-done").classList.remove("hidden");
    $("pw-submit").classList.add("hidden");
    if (can("rekey")) $("pw-rekey").classList.remove("hidden");
    $("pw-cancel").textContent = "Done";
    $("pw-cancel").focus();
  } catch (e) {
    showError($("pw-error"), e);
    // A wrong current password: clear it and try again. Keep the new ones.
    if (errorCode(e) === "wrong-password") {
      $("pw-current").value = "";
      $("pw-current").focus({ preventScroll: true });
    }
    revealError($("pw-error"));
  } finally {
    $("pw-submit").disabled = false;
    $("pw-status").textContent = "";
  }
});

$("pw-cancel").addEventListener("click", () => $("pw-dialog").close());
$("pw-rekey").addEventListener("click", () => {
  $("pw-dialog").close();
  openRekey();
});
// Esc, Cancel, Done: the fields are emptied every time the dialog closes.
$("pw-dialog").addEventListener("close", wipePasswordFields);

/**
 * Scrolls a dialog just enough that an error under its (long) form is in
 * view. In an 800x600 window the Change password dialog scrolls inside, and
 * an error at the bottom was easy to miss.
 */
function revealError(node) {
  if (node.textContent) node.scrollIntoView({ block: "nearest" });
}

// ---- Rekey dialog -----------------------------------------------------------------

export function openRekey() {
  if (hooks.isBusy()) return;
  $("rekey-password").value = "";
  $("rekey-error").textContent = "";
  $("rekey-dialog").showModal();
  $("rekey-password").focus();
  showSizeHint($("rekey-size"));
}

$("rekey-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const password = $("rekey-password").value;
  if (!password) {
    $("rekey-error").textContent = "Type the vault's password to confirm.";
    return;
  }
  $("rekey-password").value = "";
  $("rekey-dialog").close();
  // main.js shows the progress bar, disables Lock and refreshes afterwards.
  hooks.runRekey(password);
});
$("rekey-cancel").addEventListener("click", () => $("rekey-dialog").close());
$("rekey-dialog").addEventListener("close", () => ($("rekey-password").value = ""));

/** Closes every dialog of this module and empties the password fields (Lock). */
export function closeSecurityDialogs() {
  for (const id of ["settings-dialog", "pw-dialog", "rekey-dialog", "quick-dialog"]) {
    if ($(id).open) $(id).close();
  }
  wipePasswordFields();
}

export function initSettings(newHooks) {
  hooks = { ...hooks, ...newHooks };
}

// ---- Static texts ------------------------------------------------------------------
// Filled once from fm.js, so the words live in one tested place.

for (const [keys, what] of SHORTCUTS) {
  $("shortcut-list").append(el("dt", "", keys), el("dd", "", what));
}
