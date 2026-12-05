// Android only: "Save to device…" (src/devicesave.rs). The texts and small
// pure helpers, so Node can test them (ui-test/devicesave.test.mjs).
//
// One file goes through Android's "Save as" picker; several files, folders
// or both into one folder the user picks, keeping the vault's folders.
// Rust decrypts straight into the new documents; the copies are NOT
// encrypted, so the page asks first, once per save.

import { plural } from "./messages.js";

/** The warning in the confirmation, word for word. */
export const SAVE_WARNING = "The saved copy is not encrypted. Other apps may be able to read it.";

/** The hidden entry that keeps an empty folder (pyxis-core ops.rs). */
const FOLDER_MARKER = ".pyxis-folder";

/** Anything selected can be saved: files, folders, or both. */
export const canSave = (items) => Array.isArray(items) && items.length > 0;

/** Exactly one file: the "Save as" picker (Rust decides the same way). */
export const isSingleFile = (items) => items.length === 1 && items[0]?.type === "entry";

/**
 * How many files a save writes: each selected file, plus every file inside
 * each selected folder (`entries`: the vault's list, { id, name }), each
 * file once.
 */
export function countFiles(items, entries) {
  const ids = new Set();
  for (const item of items ?? []) {
    if (item?.type === "entry") ids.add(item.id);
  }
  for (const item of items ?? []) {
    if (item?.type !== "folder" || !item.path) continue;
    const inside = `${item.path}/`;
    for (const e of entries ?? []) {
      const name = String(e?.name ?? "");
      if (name.startsWith(inside) && name.split("/").pop() !== FOLDER_MARKER) ids.add(e.id);
    }
  }
  return ids.size;
}

/** The question before saving `n` files (`single`: the "Save as" picker). */
export function saveQuestion(n, single = n === 1) {
  const count = Math.max(0, Number(n) || 0);
  if (single) return `Save a decrypted copy to this device? ${SAVE_WARNING}`;
  return `Save decrypted copies of ${plural(count, "file")} to a folder on this device? The copies are not encrypted. Other apps may be able to read them.`;
}

/** The sentence afterwards, from Rust's SaveResult ("" if nothing to say). */
export function describeSave(result) {
  if (!result) return "";
  const saved = Number(result.saved) || 0;
  const folders = Number(result.folders) || 0;
  const failedCount = Number(result.failedCount) || 0;
  const failed = result.failed ?? [];
  const parts = [];
  if (result.cancelled) {
    parts.push(`Saving cancelled after ${plural(saved, "file")}; the file in progress was removed.`);
  } else if (saved === 1 && !failedCount && !folders && !result.folder) {
    parts.push(`Saved \u201c${result.names?.[0] ?? "file"}\u201d.`);
  } else {
    const inFolders = folders ? ` in ${plural(folders, "folder")}` : "";
    parts.push(`Saved ${plural(saved, "file")}${inFolders}${result.folder ? ` to ${result.folder}` : ""}.`);
  }
  if (failedCount) {
    const shown = failed.slice(0, 3).map((f) => `${f.file} (${f.reason})`).join("; ");
    const more = failedCount > 3 ? `; and ${failedCount - 3} more` : "";
    parts.push(`Not saved: ${plural(failedCount, "item")}: ${shown}${more}.`);
  }
  if (result.leftPartial) {
    const them = result.leftPartial === 1 ? "it" : "them";
    parts.push(`${plural(result.leftPartial, "incomplete copy", "incomplete copies")} couldn't be removed; delete ${them} in Files.`);
  }
  return parts.join(" ");
}
