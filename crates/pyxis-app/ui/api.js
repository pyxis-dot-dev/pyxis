// Everything that talks to Rust goes through this file.
//
// `withGlobalTauri` in tauri.conf.json is what puts `window.__TAURI__` here.
// Keeping all Tauri calls in one module means the rest of the UI is plain
// web code, and the browser test (ui-test/) only has to fake this one object.

import { toPyxisError } from "./errors.js";
import { traced } from "./diag.js";

const tauri = window.__TAURI__;

/**
 * Calls a `#[tauri::command]` in lib.rs by name. A failure always arrives
 * as a `PyxisError` (errors.js) with a stable `code`, a readable message
 * and a technical detail, whatever shape Rust (or the test mock) used.
 */
export const invoke = traced((command, args) =>
  tauri.core.invoke(command, args).catch((e) => {
    throw toPyxisError(e);
  }),
);

/** Subscribes to events Rust sends with `app.emit(...)`. */
export const listen = (event, handler) => tauri.event.listen(event, handler);

// The address of our private `pyxis://` image protocol (see src/media.rs).
//
// The URL looks different per platform, which is why we let Tauri build it:
//   Linux / macOS:     pyxis://localhost/
//   Windows / Android: http://pyxis.localhost/
// `convertFileSrc` URL-encodes its argument (a "/" would become "%2F"), so we
// ask it for the base address only and add our own path after it.
const base = tauri.core.convertFileSrc("", "pyxis").replace(/\/?$/, "/");

/** URL of the full image for an entry id. */
export const fullUrl = (id) => `${base}full/${id}`;

/** URL of the small preview for an entry id. */
export const thumbUrl = (id) => `${base}thumb/${id}`;

/**
 * URL of a video for an entry id. The <video> element asks for it piece by
 * piece with HTTP Range requests, and Rust decrypts only those pieces (see
 * src/video.rs). On Windows this becomes http://pyxis.localhost/video/<id>.
 * On Linux this is NOT used: WebKitGTK can't play video from custom schemes,
 * so video.js asks Rust (`video_source`) for the loopback server's address.
 */
export const videoUrl = (id) => `${base}video/${id}`;

/** Switches the real window to/from fullscreen (needs the capability). */
export async function setFullscreen(on) {
  try {
    await tauri.window.getCurrentWindow().setFullscreen(on);
    return true;
  } catch (e) {
    console.warn("fullscreen not available:", e);
    return false;
  }
}

/** Asks whether the window is fullscreen (e.g. after the user pressed F11). */
export async function isFullscreen() {
  try {
    return await tauri.window.getCurrentWindow().isFullscreen();
  } catch {
    return false;
  }
}
