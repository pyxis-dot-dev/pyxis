// Quick unlock with biometrics (Android): the unlock-screen button and the
// Settings section. Rust decides everything (src/quick/); this file only
// shows what `quick_status` says and sends the user's choices back, where
// they are checked again. On a computer (no `quickUnlock` in platform_info)
// nothing here ever shows.

import { invoke } from "./api.js";
import { clearError, errorCode, showError } from "./errors.js";
import { platformInfo } from "./platform.js";
import { QUICK_BUTTON, QUICK_CHOICES, QUICK_PRESETS, QUICK_TRADE_OFF, describeRules, durationLabel, presetOf } from "./quickunlock.js";
import { $ } from "./util.js";

let hooks = { afterUnlock: async () => {}, lock: async () => {} };
const available = () => platformInfo().quickUnlock === true;
// The automatic prompt runs once per visit of the unlock screen.
let autoTried = false;
let status = null; // the last quick_status answer (Settings)
let mode = "enable"; // the dialog: "enable" or "rules"

// ---- Unlock screen -------------------------------------------------------------

function hideUnlockBox() {
  $("quick-box").classList.add("hidden");
  $("btn-quick").classList.add("hidden");
  $("quick-note").classList.add("hidden");
  $("quick-note").textContent = "";
}

/** Called when the password screen opens (and after a failed try). */
export async function refreshQuickUnlock(creating, { auto = true } = {}) {
  hideUnlockBox();
  if (!available() || creating) return;
  if (auto) autoTried = false;
  let s;
  try {
    s = await invoke("quick_status");
  } catch {
    return; // the password works as always
  }
  if (!s.enabled && !s.turnedOff) return;
  $("quick-box").classList.remove("hidden");
  if (s.allowed) {
    $("btn-quick").classList.remove("hidden");
  } else {
    // Why the password is needed, in plain words, from Rust.
    $("quick-note").textContent = s.message;
    $("quick-note").classList.remove("hidden");
  }
  if (s.allowed && s.autoPrompt && !autoTried) {
    autoTried = true;
    quickUnlock();
  }
}

async function quickUnlock() {
  const button = $("btn-quick");
  button.disabled = true;
  $("btn-password-go").disabled = true;
  clearError($("password-error"));
  try {
    await invoke("quick_unlock");
    await hooks.afterUnlock();
  } catch (e) {
    // "Use password" / Back: no error, the password field is right there.
    if (errorCode(e) !== "cancelled") showError($("password-error"), e);
    await refreshQuickUnlock(false, { auto: false });
    $("password").focus();
  } finally {
    button.disabled = false;
    $("btn-password-go").disabled = false;
  }
}

$("btn-quick").textContent = QUICK_BUTTON;
$("btn-quick").addEventListener("click", quickUnlock);

// ---- Settings ----------------------------------------------------------------

/** Fills the Settings section (called when Settings opens). */
export async function refreshQuickSettings() {
  const box = $("quick-settings");
  if (!available()) {
    box.classList.add("hidden");
    return;
  }
  box.classList.remove("hidden");
  try {
    status = await invoke("quick_status");
  } catch (e) {
    status = null;
    $("quick-status").textContent = e.message ?? "Quick unlock's status couldn't be read.";
  }
  const on = Boolean(status?.enabled);
  if (status) {
    $("quick-status").textContent = on
      ? `${status.message} Rules: ${describeRules(status.policy)} Key kept in: ${status.keyLevel}.`
      : (status.turnedOff ?? "Off. Unlocking needs the password every time.");
  }
  $("quick-on").classList.toggle("hidden", on);
  for (const id of ["quick-rules", "quick-off", "quick-lock"]) $(id).classList.toggle("hidden", !on);
}

function fillSelect(id, values, label) {
  const select = $(id);
  select.replaceChildren();
  for (const v of values) {
    const option = document.createElement("option");
    option.value = String(v);
    option.textContent = label(v);
    select.append(option);
  }
}

fillSelect("quick-every", QUICK_CHOICES.passwordEveryMins, durationLabel);
fillSelect("quick-idle", QUICK_CHOICES.idleMins, durationLabel);
fillSelect("quick-tries", QUICK_CHOICES.maxFailures, (n) => (n === 1 ? "1 try" : `${n} tries`));
fillSelect("quick-count", QUICK_CHOICES.quickUnlocks, (n) => `${n} quick unlocks`);
$("quick-tradeoff").textContent = QUICK_TRADE_OFF;

function showPolicy(p) {
  $("quick-every").value = String(p.passwordEveryMins);
  $("quick-idle").value = String(p.idleMins);
  $("quick-tries").value = String(p.maxFailures);
  $("quick-count").value = String(p.quickUnlocks);
  $("quick-restart").checked = p.passwordAfterAppRestart;
}

function formPolicy() {
  return {
    passwordEveryMins: Number($("quick-every").value),
    idleMins: Number($("quick-idle").value),
    maxFailures: Number($("quick-tries").value),
    quickUnlocks: Number($("quick-count").value),
    passwordAfterAppRestart: $("quick-restart").checked,
  };
}

function presetChanged() {
  const preset = $("quick-preset").value;
  if (preset !== "custom") showPolicy(QUICK_PRESETS[preset]);
  // The custom fields are always visible (they show what a preset means);
  // changing one switches the menu to "Custom".
  $("quick-preset-help").textContent = describeRules(formPolicy());
}

$("quick-preset").addEventListener("change", presetChanged);
for (const id of ["quick-every", "quick-idle", "quick-tries", "quick-count", "quick-restart"]) {
  $(id).addEventListener("change", () => {
    $("quick-preset").value = presetOf(formPolicy());
    $("quick-preset-help").textContent = describeRules(formPolicy());
  });
}

function showPasswordField(show, help) {
  $("quick-password-field").classList.toggle("hidden", !show);
  $("quick-password").required = show;
  $("quick-password-help").textContent = help;
}

function openDialog(newMode) {
  mode = newMode;
  clearError($("quick-error"));
  $("quick-password").value = "";
  const enabling = mode === "enable";
  $("quick-title").textContent = enabling ? "Turn on quick unlock" : "Quick-unlock rules";
  $("quick-tradeoff").classList.toggle("hidden", !enabling);
  $("quick-save").textContent = enabling ? "Turn on" : "Save rules";
  const policy = enabling || !status?.policy ? QUICK_PRESETS.balanced : status.policy;
  $("quick-preset").value = presetOf(policy);
  showPolicy(policy);
  $("quick-preset-help").textContent = describeRules(policy);
  $("quick-auto").checked = enabling ? false : Boolean(status?.autoPrompt);
  showPasswordField(
    enabling,
    enabling ? "Your vault password, to confirm it's you. Then Android asks for your fingerprint." : "",
  );
  $("quick-dialog").showModal();
  (enabling ? $("quick-password") : $("quick-preset")).focus();
}

$("quick-on").addEventListener("click", () => openDialog("enable"));
$("quick-rules").addEventListener("click", () => openDialog("rules"));
$("quick-cancel").addEventListener("click", () => $("quick-dialog").close());
// Never leave a password in a closed dialog.
$("quick-dialog").addEventListener("close", () => ($("quick-password").value = ""));

$("quick-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError($("quick-error"));
  const preset = $("quick-preset").value;
  const policy = formPolicy();
  const autoPrompt = $("quick-auto").checked;
  const passwordShown = !$("quick-password-field").classList.contains("hidden");
  const password = $("quick-password").value;
  const button = $("quick-save");
  button.disabled = true;
  try {
    if (mode === "enable") {
      await invoke("quick_enable", { password, preset, policy: preset === "custom" ? policy : null, autoPrompt });
    } else {
      const answer = await invoke("quick_set_policy", {
        preset,
        policy: preset === "custom" ? policy : null,
        autoPrompt,
        password: passwordShown ? password : null,
      });
      if (answer?.needsPassword) {
        showPasswordField(true, "These rules are looser than before: type the vault password to confirm.");
        $("quick-password").focus();
        return;
      }
    }
    $("quick-password").value = "";
    $("quick-dialog").close();
    await refreshQuickSettings();
  } catch (e) {
    if (errorCode(e) === "cancelled") {
      showError($("quick-error"), { code: "cancelled", message: "Cancelled: quick unlock was not turned on.", hint: "", detail: "" });
    } else {
      showError($("quick-error"), e);
    }
    if (errorCode(e) === "wrong-password") $("quick-password").value = "";
  } finally {
    button.disabled = false;
  }
});

$("quick-off").addEventListener("click", async () => {
  try {
    await invoke("quick_disable");
  } finally {
    await refreshQuickSettings();
  }
});

$("quick-lock").addEventListener("click", async () => {
  try {
    await invoke("quick_lock_require_password");
  } finally {
    await hooks.lock("Locked. The password is needed to unlock next time.");
  }
});

export function initQuickUnlock(newHooks) {
  hooks = { ...hooks, ...newHooks };
}
