// Android only: "Delete originals after import (plain delete, not a secure
// wipe)" and the share sheet ("Share → Pyxis"). The texts and small pure
// helpers, so Node can test them (ui-test/plaindelete.test.mjs).
//
// The plain delete is NOT the desktop wipe and is never called one: on a
// phone, Pyxis asks the app that holds each original (Files, Gallery, …)
// to delete it, after its encrypted copy is saved and checked. Flash
// storage, trash folders and backups may still keep copies.

import { formatSize } from "./util.js";
import { formatCount, plural } from "./messages.js";

/** The setting's label, word for word (also in index.html). */
export const DELETE_LABEL =
  "Delete originals after import (plain delete, not a secure wipe; flash storage and trash/backups may keep copies)";

/** The warning in both confirmation dialogs. */
export const DELETE_WARNING =
  "This is a plain delete, not a secure wipe: phone flash storage, trash folders, " +
  "cloud backups and the app the file came from may still keep copies. " +
  "Android asks you once to allow deleting gallery items. " +
  "Originals that can't be deleted are kept and listed.";

/** The question when the setting is switched on. */
export const DELETE_SETTING_QUESTION =
  "Turn on \u201cdelete originals after import\u201d? Every import will still ask first, " +
  "with the number of files. Each original is deleted only after its encrypted copy " +
  "is saved and checked.";

/** The per-import question, from Rust's PendingView ({ files, bytes }). */
export function deleteQuestion(pending) {
  const n = Math.max(0, Number(pending?.files) || 0);
  const size = formatSize(Math.max(0, Number(pending?.bytes) || 0));
  const them = n === 1 ? "its original" : `the ${formatCount(n)} originals`;
  return (
    `Encrypt ${plural(n, "file")} (${size}) into the vault, check each copy, ` +
    `then delete ${them} (plain delete)? This can't be undone.`
  );
}

/** One line about the plain delete from AddResult.deleted. */
export function describeDelete(deleted) {
  if (!deleted) return "";
  const parts = [`Deleted ${plural(deleted.deleted ?? 0, "original")} (plain delete, not a secure wipe).`];
  const kept = (deleted.notDeleted ?? []).map((p) =>
    [`${p.file}: ${p.message}`, p.hint].filter(Boolean).join(" "),
  );
  const notImported = Number(deleted.notImported) || 0;
  if (kept.length || notImported) {
    let line = `Kept ${plural(deleted.kept ?? kept.length + notImported, "original")}`;
    if (notImported) line += ` (${notImported} not imported, see above)`;
    parts.push(kept.length ? `${line}: ${kept.join("; ")}` : `${line}.`);
  }
  return parts.join(" ");
}

/** "3 files waiting – unlock to import" for the start screen ("" if none). */
export function sharedBanner(n) {
  const count = Math.max(0, Number(n) || 0);
  if (!count) return "";
  return `${plural(count, "shared file")} waiting \u2013 unlock a vault to import ${count === 1 ? "it" : "them"}.`;
}

/** The question in the "Import shared files" dialog. */
export function sharedQuestion(n, vaultName) {
  const count = Math.max(0, Number(n) || 0);
  return `Import ${plural(count, "shared file")} into \u201c${vaultName}\u201d now?`;
}

/**
 * The folders a shared import can go to: "" (top level) plus every folder
 * that has files or is kept empty, sorted, no duplicates.
 */
export function folderChoices(entries, extraFolders = []) {
  const set = new Set([""]);
  const addParents = (path) => {
    const parts = String(path).split("/");
    for (let i = 1; i <= parts.length; i++) set.add(parts.slice(0, i).join("/"));
  };
  for (const e of entries ?? []) {
    const name = String(e?.name ?? "");
    const cut = name.lastIndexOf("/");
    if (cut > 0) addParents(name.slice(0, cut));
  }
  for (const f of extraFolders ?? []) if (f) addParents(f);
  return [...set].sort((a, b) => a.localeCompare(b));
}
