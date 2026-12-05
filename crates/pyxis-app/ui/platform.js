// What this device allows, as Rust reports it (`platform_info`, see
// src/platform.rs). Rust enforces every rule itself; the page only uses
// this to HIDE what can't work here (no folder picker, no export, no wipe,
// no drag and drop on Android; no plain delete or "Save to device" on a
// computer), so nobody is offered a button that only leads to an error.
//
// On a computer everything stays exactly as before: until (and unless) Rust
// says "android", the page behaves as a desktop page.

import { invoke } from "./api.js";

const DESKTOP = Object.freeze({
  platform: "desktop",
  folderPicker: true,
  addFolder: true,
  dropImport: true,
  export: true,
  wipeOriginals: true,
  deleteOriginals: false,
  saveToDevice: false,
  alwaysLockInBackground: false,
});

let info = DESKTOP;

/** The facts from Rust (or the desktop defaults before they arrive). */
export const platformInfo = () => info;

/** True on Android (the phone layout and touch handling are on). */
export const isAndroid = () => info.platform === "android";

/** Whether a feature (a key of platformInfo, e.g. "export") is offered. */
export const allows = (feature) => info[feature] !== false;

/**
 * Asks Rust once at start-up. The answer goes on <html data-platform="…">
 * so style.css can hide desktop-only controls and switch to the touch
 * layout. A failure keeps the desktop defaults (Rust still refuses what
 * this device can't do).
 */
export async function loadPlatform() {
  try {
    info = Object.freeze({ ...DESKTOP, ...(await invoke("platform_info")) });
  } catch {
    info = DESKTOP;
  }
  document.documentElement.dataset.platform = info.platform;
  return info;
}
