// Small, shared wording helpers for messages the page shows: counts with
// proper plurals, big numbers with separators, progress percentages, and
// the list of names in the Delete dialog.
//
// Why a separate file? The same patterns ("1 file" / "2 files",
// "61 of 100,000 (0%)") were written by hand in many places, and a few
// slipped ("Moved 1 file(s)."). One tested helper keeps them all the same.
//
// Like fm.js and tree.js this module has NO DOM and NO Tauri code, so plain
// Node can test it (ui-test/messages.test.mjs). It only RETURNS strings;
// the callers put them on the page with `textContent`, never as HTML, so a
// file name inside a message can never become markup.

/**
 * A whole number with thousands separators: 100000 -> "100,000".
 * We fix the format to English ("en-US") because every other word on the
 * page is English too; mixing "100.000 files" with English text reads oddly.
 * Anything that isn't a finite number is shown as "0" rather than "NaN".
 */
export function formatCount(n) {
  const value = Number.isFinite(n) ? Math.trunc(n) : 0;
  return value.toLocaleString("en-US");
}

/**
 * "1 file", "2 files", "1,234 files". `many` defaults to `one` + "s"; pass
 * it for irregular words: plural(3, "copy", "copies").
 */
export function plural(n, one, many = `${one}s`) {
  return `${formatCount(n)} ${n === 1 ? one : many}`;
}

/**
 * How far along, as a whole percentage (0–100), or null when we can't tell
 * (no total yet). Rounded DOWN so "100%" only shows when it is really done.
 */
export function percent(done, total) {
  if (!Number.isFinite(done) || !Number.isFinite(total) || total <= 0) return null;
  return Math.max(0, Math.min(100, Math.floor((done / total) * 100)));
}

/**
 * "61 of 100,000 (0%)". With no usable total (an indeterminate step) it
 * returns "" so the caller can show just its label and a moving bar.
 */
export function progressCount(done, total) {
  const p = percent(done, total);
  if (p === null) return "";
  return `${formatCount(done)} of ${formatCount(total)} (${p}%)`;
}

/**
 * The text over the progress bar. Rust sends a label plus done/total.
 *
 * - "Indexing… 61/100000" (the index rebuild, done/total = files) becomes
 *   "Indexing… 61 of 100,000 files (0%)".
 * - Any other label keeps its own words and gets the percentage at the
 *   end: "Exporting (decrypting)… 14%". We don't add "3 of 21" there,
 *   because for some steps done/total count BYTES, not files.
 * - Without a total, the label is shown as it is (the bar is
 *   indeterminate, see main.js).
 */
export function progressText(label, done, total) {
  const text = String(label ?? "");
  const indexing = /^Indexing…\s*(\d+)\s*\/\s*(\d+)\s*$/.exec(text);
  if (indexing) {
    const [, a, b] = indexing;
    const count = progressCount(Number(a), Number(b));
    return count ? `Indexing… ${count.replace(" (", " files (")}` : "Indexing…";
  }
  const p = percent(done, total);
  return p === null ? text : `${text} ${p}%`;
}

/**
 * The names to list in the Delete dialog: at most `max` of them, plus how
 * many more there are. Folders get a trailing "/" so "Docs/" can't be
 * mistaken for a file called "Docs". Only the last part of a path is used
 * (the dialog is about the folder you are looking at).
 *
 *   deleteNames([{name:"a.jpg"}, {type:"folder", name:"Docs"}]) ->
 *     { names: ["a.jpg", "Docs/"], more: 0 }
 */
export function deleteNames(items, max = 5) {
  const leaf = (item) => String(item.name ?? "").split("/").filter(Boolean).pop() ?? "";
  const names = items.slice(0, max).map((item) => (item.type === "folder" ? `${leaf(item)}/` : leaf(item)));
  return { names, more: Math.max(0, items.length - max) };
}

/** "…and 2 more" under the list of names (empty when nothing is left out). */
export const andMore = (more) => (more > 0 ? `…and ${formatCount(more)} more` : "");

/**
 * The Delete dialog's title and red button. Saying WHAT the button does
 * ("Delete 3 items") is safer than a bare "Delete".
 *   one file      -> { title: "Delete this file?",   button: "Delete file" }
 *   one folder    -> { title: "Delete this folder?", button: "Delete folder" }
 *   several items -> { title: "Delete 3 items?",     button: "Delete 3 items" }
 */
export function deleteLabels(items) {
  if (items.length === 1) {
    const what = items[0].type === "folder" ? "folder" : "file";
    return { title: `Delete this ${what}?`, button: `Delete ${what}` };
  }
  const what = plural(items.length, "item");
  return { title: `Delete ${what}?`, button: `Delete ${what}` };
}

/**
 * The summary-line note about damaged files the browser hides:
 * "1 damaged file hidden" / "3 damaged files hidden".
 */
export const damagedNote = (n) => (n > 0 ? `${plural(n, "damaged file")} hidden` : "");

/** What the damaged-files note explains when clicked (see browser.js). */
export const DAMAGED_HELP =
  "Damaged files failed their integrity check, so Pyxis can't show their names or contents. " +
  "They stay in the vault folder untouched. Restore them from a backup. To see which " +
  "entry files are affected, run “pyxis list” on the vault from the command line: it " +
  "prints a warning for each damaged one.";

/** "3 files not indexed yet" (indexing was cancelled part-way). */
export const pendingNote = (n) => (n > 0 ? `${plural(n, "file")} not indexed yet` : "");

/**
 * What the empty file area says, and which buttons it offers.
 * `view` describes what is being shown:
 *   { loading, searching, query, tagCount, tagMode, vaultEmpty }
 * Returns { title, text, actions } where actions are names the page turns
 * into buttons: "add-files", "add-folder", "clear-search", "clear-tags".
 *
 * While the vault is still being read (`loading`) we must NOT say "This
 * vault is empty": on a big vault that would be frightening and wrong.
 */
export function emptyState({ loading = false, searching = false, query = "", tagCount = 0, tagMode = "and", vaultEmpty = false } = {}) {
  if (loading) {
    return {
      title: "Reading the vault…",
      text: "Your files appear here as soon as they are indexed.",
      actions: [],
    };
  }
  if (searching) {
    if (tagCount > 0 && !query.trim()) {
      return tagCount > 1 && tagMode === "and"
        ? { title: "No file has all of these tags", text: "Try “Any” to see files with at least one of them.", actions: ["clear-tags"] }
        : { title: "No files have this tag", text: "", actions: ["clear-tags"] };
    }
    return { title: "No files match your search", text: "Check the spelling, or search all files instead of this folder.", actions: ["clear-search"] };
  }
  if (vaultEmpty) {
    return {
      title: "Your vault is empty",
      text: "Add files or a whole folder to encrypt them. You can also drag files onto this window.",
      actions: ["add-files", "add-folder"],
    };
  }
  return { title: "This folder is empty", text: "Add files here, or drag files onto this window.", actions: ["add-files"] };
}
