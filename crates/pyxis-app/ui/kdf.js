// The Argon2 strength picker: on the "Create a new vault" screen and in the
// Change password dialog. Words in kdftext.js; numbers from Rust.
//
// How it works:
//   1. `kdf_presets` (instant) fills the <select> with Low / Balanced /
//      High / Paranoid and their real numbers and warnings.
//   2. `kdf_benchmark` runs ONE real Argon2 derivation in Rust, on a worker
//      thread (the page stays responsive; the line says "Measuring…"
//      meanwhile), and returns an estimate per preset. Rust caches it for
//      the rest of the run, so opening the screen again is instant.
//   3. Only the preset NAME goes back to Rust (`create_vault` /
//      `change_password`), which enforces the floors and ceilings itself.

import { invoke } from "./api.js";
import { $, el } from "./util.js";
import { estimateText, presetLabel, presetNumbers, presetWarnings, PRESET_HELP } from "./kdftext.js";

let choices = null; // { presets, default } from Rust
let estimates = null; // { id: ms } once measured
let measuring = null; // the running benchmark (a Promise), shared

async function loadChoices() {
  if (!choices) choices = await invoke("kdf_presets");
  return choices;
}

/** Starts the benchmark once; later calls reuse the result. */
function measure() {
  if (estimates) return Promise.resolve(estimates);
  measuring ??= invoke("kdf_benchmark")
    .then((list) => {
      estimates = Object.fromEntries(list.map((e) => [e.id, e.millis]));
      return estimates;
    })
    .catch(() => {
      measuring = null; // try again next time; the picker works without it
      return null;
    });
  return measuring;
}

/**
 * Connects a <select> to its info lines. `keepLabel` (change password) adds
 * a first option "Keep the current setting" with the value "".
 * Returns `{ value(), refresh() }`.
 */
export function strengthPicker({ select, numbers, help, estimate, warnings, keepLabel = null }) {
  const show = () => {
    const p = choices?.presets.find((x) => x.id === select.value);
    if (!p) {
      numbers.textContent = "";
      help.textContent = keepLabel ? "The password changes; the Argon2 setting stays as it is." : "";
      estimate.textContent = "";
      warnings.replaceChildren();
      warnings.classList.add("hidden");
      return;
    }
    numbers.textContent = `Argon2id: ${presetNumbers(p)}`;
    help.textContent = PRESET_HELP[p.id] ?? "";
    estimate.textContent = estimateText(estimates ? estimates[p.id] : null);
    const list = presetWarnings(p);
    warnings.replaceChildren(...list.map((w) => el("li", "", w)));
    warnings.classList.toggle("hidden", list.length === 0);
  };
  select.addEventListener("change", show);

  const refresh = async (current = null) => {
    try {
      await loadChoices();
    } catch {
      return; // no presets (old Rust side?): the select stays as it was
    }
    select.replaceChildren();
    if (keepLabel) select.append(new Option(current ? `${keepLabel} (${current})` : keepLabel, ""));
    for (const p of choices.presets) select.append(new Option(presetLabel(p, choices.default), p.id));
    select.value = keepLabel ? "" : choices.default;
    show();
    // Measure after the list is shown; update the line when it's done.
    measure().then(show);
  };
  return { value: () => select.value || null, refresh, show };
}

/** For the create screen: the picker on the password screen. */
export const createPicker = () =>
  strengthPicker({
    select: $("kdf-strength"),
    numbers: $("kdf-numbers"),
    help: $("kdf-help"),
    estimate: $("kdf-estimate"),
    warnings: $("kdf-warnings"),
  });
