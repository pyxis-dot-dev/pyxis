// Drag and drop files or folders onto the window to add them.
//
// The OS gives the dropped PATHS to Rust (see panel.rs `on_drag_drop`),
// not to this page. Rust only tells us "N items, accepted or not"
// (the "file-drop" event). On a drop we call `import_dropped`, which runs
// the same import as "Add files…" / "Add folder…" (same progress bar and
// Cancel), into the folder you're looking at. JavaScript never reads a file.

import { listen } from "./api.js";
import { $ } from "./util.js";

let hooks = {
  targetName: () => "this folder",
  onDrop: (_count) => {}, // accepted: main.js runs the import
  onRefused: () => {}, // locked: main.js explains
};

function showOverlay(count, accepted) {
  const items = count === 1 ? "1 item" : `${count} items`;
  $("drop-text").textContent = accepted
    ? `Drop to encrypt ${items} into ${hooks.targetName()}`
    : "Unlock a vault first. Nothing will be added.";
  $("drop-overlay").classList.toggle("refused", !accepted);
  $("drop-overlay").classList.remove("hidden");
}

const hideOverlay = () => $("drop-overlay").classList.add("hidden");

export function initDropzone(newHooks) {
  hooks = { ...hooks, ...newHooks };
  listen("file-drop", (event) => {
    const { phase, count, accepted } = event.payload;
    if (phase === "enter") {
      showOverlay(count, accepted);
      return;
    }
    hideOverlay(); // "leave" or "drop"
    if (phase !== "drop") return;
    if (accepted) hooks.onDrop(count);
    else hooks.onRefused();
  });
}
