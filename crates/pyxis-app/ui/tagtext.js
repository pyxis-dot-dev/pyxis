// Tag rules and sentences for the page. Pure functions (no DOM, no Tauri),
// tested with Node in ui-test/tagtext.test.mjs.
//
// Rust (pyxis-core tags.rs) is the authority: it normalizes and checks
// every tag again and refuses anything wrong. The checks here only give
// instant feedback while typing, with the same words.

export const MAX_TAG_CHARS = 48;
export const MAX_TAGS_PER_ITEM = 32;

// Same character classes as tags.rs (`is_bidi_control`, `is_invisible`).
const BIDI = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/u;
const INVISIBLE = /[\u00AD\u034F\u180E\u200B-\u200D\u2028\u2029\u2060-\u2064\uFEFF\u{E0000}-\u{E007F}]/u;
const CONTROL = /\p{Cc}/u;

/**
 * What Rust will store for `text`, or why it won't:
 * { tag: "Beach Day", problem: "" } or { tag: "", problem: "…" }.
 */
export function normalizeTag(text) {
  const nfc = String(text ?? "").normalize("NFC");
  if (BIDI.test(nfc)) {
    return { tag: "", problem: "A tag can't contain text-direction control characters (they can disguise text)." };
  }
  if (INVISIBLE.test(nfc)) {
    return { tag: "", problem: "A tag can't contain invisible characters (zero-width spaces and similar)." };
  }
  // Tabs and line breaks are control characters too (checked before the
  // whitespace squeeze below, like Rust does).
  if (CONTROL.test(nfc)) {
    return { tag: "", problem: "A tag can't contain control characters (tabs, line breaks)." };
  }
  const tag = nfc.trim().replace(/\s+/gu, " ");
  if (!tag) return { tag: "", problem: "A tag can't be empty." };
  if ([...tag].length > MAX_TAG_CHARS) {
    return { tag: "", problem: `A tag can have at most ${MAX_TAG_CHARS} characters.` };
  }
  return { tag, problem: "" };
}

/** The comparison form: "Beach", "BEACH" and "beach" are one tag. */
export const tagKey = (tag) => String(tag).toLowerCase().normalize("NFC");

/** Does this entry carry `tag` (ignoring case)? */
export const hasTag = (entry, tag) => (entry.tags ?? []).some((t) => tagKey(t) === tagKey(tag));

/** The entries that carry `tag`. */
export const filterByTag = (entries, tag) => entries.filter((e) => hasTag(e, tag));

/**
 * The tags on a selection of FILE entries, for the tag dialog: each tag with
 * how many of the selected files carry it, sorted ignoring case.
 * [{ name: "Beach", count: 2, all: true }]
 */
export function selectionTags(entries) {
  const counts = new Map();
  for (const e of entries) {
    for (const t of e.tags ?? []) {
      const key = tagKey(t);
      const slot = counts.get(key) ?? { name: t, count: 0 };
      slot.count += 1;
      counts.set(key, slot);
    }
  }
  return [...counts.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([, v]) => ({ ...v, all: v.count === entries.length }));
}

/** "Added “Beach” to 2 files (1 already had it)." and friends. */
export function describeTagChange(result, verb) {
  const n = result.changed;
  const files = (k) => `${k} file${k === 1 ? "" : "s"}`;
  const tag = `“${result.tag}”`;
  switch (verb) {
    case "add": {
      const already = result.files - n;
      const extra = already > 0 ? ` (${already} already had it)` : "";
      return n ? `Added ${tag} to ${files(n)}${extra}.` : `All ${files(result.files)} already had ${tag}.`;
    }
    case "remove":
      return n ? `Removed ${tag} from ${files(n)}.` : `None of the selected files had ${tag}.`;
    case "rename":
      return `Renamed the tag to ${tag} on ${files(n)}.`;
    case "delete":
      return `Deleted the tag ${tag} from ${files(n)}. The files themselves are unchanged.`;
    default:
      return "";
  }
}

/** The filter dropdown's label for one tag: "Beach (3)". */
export const tagOptionLabel = ({ name, count }) => `${name} (${count})`;
