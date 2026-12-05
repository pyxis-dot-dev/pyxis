// The tag browser's logic (tagpanel.js draws it). Pure functions, tested by
// ui-test/tagcloud.test.mjs.
//
// Tags and counts come from Rust's in-memory list (decrypted while the
// vault is unlocked). Nothing here stores them anywhere.

import { tagKey } from "./tagtext.js";

/** How many size steps the cloud uses (CSS classes cloud-0 … cloud-5). */
export const CLOUD_LEVELS = 6;
/** How many tags are drawn at first; "Show more" adds this many again. */
export const CLOUD_PAGE = 200;

/**
 * The size step (0 … levels-1) for a tag used `count` times, when counts in
 * the cloud go from `min` to `max`. Logarithmic, because tag use is very
 * uneven (one tag on 2,000 files would otherwise make every other tag
 * tiny). All equal -> the middle step.
 */
export function cloudLevel(count, min, max, levels = CLOUD_LEVELS) {
  if (!(max > min)) return Math.floor((levels - 1) / 2);
  const c = Math.min(Math.max(count, min), max);
  const t = (Math.log(c) - Math.log(Math.max(min, 1))) / (Math.log(max) - Math.log(Math.max(min, 1)));
  return Math.min(levels - 1, Math.max(0, Math.round(t * (levels - 1))));
}

/** The tags whose name contains `query` (ignoring case), in their order. */
export function findTags(tags, query) {
  const q = tagKey(String(query ?? "").trim());
  return q ? tags.filter((t) => tagKey(t.name).includes(q)) : tags;
}

/**
 * The cloud to draw: the tags (already filtered), each with its size step,
 * capped to `limit`. Size steps are computed over ALL tags in the vault, so
 * a tag keeps its size while you type in the search box.
 */
export function cloudItems(allTags, shownTags, limit) {
  const counts = allTags.map((t) => t.count);
  const min = counts.length ? Math.min(...counts) : 0;
  const max = counts.length ? Math.max(...counts) : 0;
  const items = shownTags.slice(0, limit).map((t) => ({ ...t, level: cloudLevel(t.count, min, max) }));
  return { items, more: Math.max(0, shownTags.length - limit) };
}

/** Adds `tag` to the selection, or takes it out (ignoring case). */
export function toggleTag(selected, tag) {
  const key = tagKey(tag);
  return selected.some((t) => tagKey(t) === key) ? selected.filter((t) => tagKey(t) !== key) : [...selected, tag];
}

export const isSelected = (selected, tag) => selected.some((t) => tagKey(t) === tagKey(tag));

/**
 * Does an entry match the selected tags? "and": it has every one of them;
 * "or": it has at least one. No tags selected: everything matches.
 */
export function matchesTags(entry, selected, mode = "and") {
  if (!selected.length) return true;
  const have = new Set((entry.tags ?? []).map(tagKey));
  const hit = (t) => have.has(tagKey(t));
  return mode === "or" ? selected.some(hit) : selected.every(hit);
}

export const filterByTags = (entries, selected, mode = "and") =>
  entries.filter((e) => matchesTags(e, selected, mode));

/** Drops selected tags that no longer exist (renamed or deleted). */
export function pruneTags(selected, tags) {
  const exist = new Set(tags.map((t) => tagKey(t.name)));
  return selected.filter((t) => exist.has(tagKey(t)));
}

/**
 * The indicator text: 'Tag “beach”', 'Tags “beach” and “kids”',
 * 'Tags “a”, “b” or “c”'.
 */
export function describeTags(selected, mode = "and") {
  const q = selected.map((t) => `“${t}”`);
  if (q.length === 0) return "";
  if (q.length === 1) return `Tag ${q[0]}`;
  const word = mode === "or" ? "or" : "and";
  return `Tags ${q.slice(0, -1).join(", ")} ${word} ${q[q.length - 1]}`;
}

/** Only the tab name may be stored (never a tag): validates it. */
export const validTab = (tab) => (tab === "tags" ? "tags" : "folders");
