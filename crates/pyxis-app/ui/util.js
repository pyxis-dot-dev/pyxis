// Small helpers shared by the other modules. Nothing here touches Tauri.

/** Finds an element by its id. */
export const $ = (id) => document.getElementById(id);

/**
 * Creates an element: el("button", "primary", "Export…").
 *
 * IMPORTANT: `text` is set with `textContent`, never `innerHTML`. File names
 * come from decrypted data, and a file called `<img src=x onerror=...>` must
 * be shown as plain text, not run as code. Using this helper everywhere makes
 * that the default.
 */
export function el(tag, className = "", text = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text) node.textContent = text;
  return node;
}

/** Formats a byte count as "3.2 MB" and so on. */
export function formatSize(bytes) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${unit === 0 ? value : value.toFixed(1)} ${units[unit]}`;
}

/** Reads a JSON value from localStorage, or `fallback` if missing/broken. */
export function loadJson(key, fallback) {
  try {
    const text = localStorage.getItem(key);
    return text ? JSON.parse(text) : fallback;
  } catch {
    return fallback; // corrupt JSON, or storage disabled
  }
}

/** Saves a JSON value. Only settings go here, never anything secret. */
export function saveJson(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // storage full or disabled: settings just won't be remembered
  }
}

/** Keeps `value` between `min` and `max`. */
export const clamp = (value, min, max) => Math.min(max, Math.max(min, value));
