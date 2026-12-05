// Folders, search and sorting, worked out from the entry names.
//
// The vault has no real folders: an entry called "Trip/day1/img.jpg" simply
// has slashes in its (encrypted) name. This module turns the flat list Rust
// gives us into folders the browser can show.
//
// It is a "pure" module: no DOM, no Tauri, just data in and data out. That's
// why it can be unit-tested with plain Node (see ../ui-test/).

// "Natural" order: img2 before img10, like a file manager. `numeric: true`
// compares runs of digits as numbers; `sensitivity: "base"` ignores case and
// accents when ordering.
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
export const naturalCompare = (a, b) => collator.compare(a, b);

/**
 * Adds handy fields to each entry from Rust ({ id, name, size, kind }):
 *   parts: ["Trip", "day1", "img.jpg"], base: "img.jpg", dir: "Trip/day1"
 * Empty parts are dropped, so even an odd name from an old vault can't
 * break navigation.
 */
export function normalizeEntries(entries) {
  return entries.map((entry) => {
    const parts = String(entry.name).split("/").filter((p) => p.length > 0);
    if (parts.length === 0) parts.push("(unnamed)");
    return {
      ...entry,
      parts,
      base: parts[parts.length - 1],
      dir: parts.slice(0, -1).join("/"),
    };
  });
}

/** "a/b/c" -> ["a", "a/b", "a/b/c"] (used for breadcrumbs). */
export function folderChain(folder) {
  const parts = folder ? folder.split("/") : [];
  return parts.map((_, i) => parts.slice(0, i + 1).join("/"));
}

/** The folder above: "a/b" -> "a", "a" -> "" (the top level). */
export function parentFolder(folder) {
  const cut = folder.lastIndexOf("/");
  return cut < 0 ? "" : folder.slice(0, cut);
}

/** Is `entry` somewhere inside `folder` (at any depth)? "" = whole vault. */
function isInside(entry, folder) {
  return folder === "" || entry.dir === folder || entry.dir.startsWith(folder + "/");
}

/**
 * Does this folder exist? A folder exists through the entries in it, or
 * through `extraFolders`: empty folders, kept alive by a hidden marker
 * entry in the vault (Rust lists them separately as `folders`).
 */
export function folderExists(entries, folder, extraFolders = []) {
  return (
    folder === "" ||
    entries.some((e) => isInside(e, folder)) ||
    extraFolders.some((f) => f === folder || f.startsWith(folder + "/"))
  );
}

/**
 * What to show when looking at `folder`:
 *   folders: sub-folders, each with how many files it holds (recursively)
 *   files:   entries directly in this folder
 * `extraFolders` (empty folders, see folderExists) show up with count 0.
 */
export function listFolder(entries, folder, extraFolders = []) {
  const depth = folder === "" ? 0 : folder.split("/").length;
  const folders = new Map();
  const files = [];
  for (const entry of entries) {
    if (!isInside(entry, folder)) continue;
    if (entry.parts.length === depth + 1) {
      files.push(entry);
    } else {
      const name = entry.parts[depth];
      const path = folder === "" ? name : `${folder}/${name}`;
      const info = folders.get(path) ?? { type: "folder", name, path, count: 0, size: 0, images: 0 };
      info.count += 1;
      info.size += entry.size;
      if (entry.kind === "image") info.images += 1;
      folders.set(path, info);
    }
  }
  for (const extra of extraFolders) {
    if (extra === folder || !(folder === "" || extra.startsWith(folder + "/"))) continue;
    const name = extra.split("/")[depth];
    const path = folder === "" ? name : `${folder}/${name}`;
    if (!folders.has(path)) folders.set(path, { type: "folder", name, path, count: 0, size: 0, images: 0 });
  }
  return { folders: [...folders.values()], files };
}

/**
 * Every entry whose path contains `query` (case-insensitive). With
 * `folder`, only entries inside that folder (at any depth), matched on the
 * part of the name below it.
 */
export function searchEntries(entries, query, folder = "") {
  const q = query.trim().toLowerCase();
  if (!q) return [];
  const cut = folder ? folder.length + 1 : 0;
  return entries.filter((e) => isInside(e, folder) && e.name.slice(cut).toLowerCase().includes(q));
}

/** The extension in lower case, "" if none. */
export function extensionOf(name) {
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(dot + 1).toLowerCase() : "";
}

/**
 * Sorts folders and files for display. Folders always come first (sorted by
 * name), then files by `key` ("name" | "size" | "type"), ascending or not.
 * Ties fall back to the name so the order never "jumps".
 */
export function sortItems(folders, files, key = "name", ascending = true) {
  const sign = ascending ? 1 : -1;
  const byName = (a, b) => naturalCompare(a.base ?? a.name, b.base ?? b.name);
  const compare = {
    name: byName,
    size: (a, b) => a.size - b.size || byName(a, b),
    type: (a, b) =>
      naturalCompare(a.kind, b.kind) ||
      naturalCompare(extensionOf(a.base), extensionOf(b.base)) ||
      byName(a, b),
  }[key] ?? byName;
  const sortedFolders = [...folders].sort((a, b) => sign * naturalCompare(a.name, b.name));
  const sortedFiles = [...files].sort((a, b) => sign * compare(a, b));
  return { folders: sortedFolders, files: sortedFiles };
}

/**
 * Compares two entries by path the way a file browser walks a tree: inside
 * each folder, its own files come first, then its sub-folders, each in
 * natural order. So "a/1.jpg" < "a/2.jpg" < "a/sub/1.jpg" < "b/1.jpg".
 */
export function comparePaths(a, b) {
  const pa = a.parts;
  const pb = b.parts;
  for (let i = 0; i < Math.min(pa.length, pb.length); i++) {
    const aIsFile = i === pa.length - 1;
    const bIsFile = i === pb.length - 1;
    if (aIsFile !== bIsFile) return aIsFile ? -1 : 1; // files before sub-folders
    const c = naturalCompare(pa[i], pb[i]);
    if (c !== 0) return c;
  }
  return pa.length - pb.length || naturalCompare(a.id ?? "", b.id ?? "");
}

/**
 * The images in `folder`; with `recursive` also every image in every folder
 * below it (folders in folders in folders...), in path order.
 */
export function imagesIn(entries, folder, recursive) {
  return entries
    .filter((e) => e.kind === "image")
    .filter((e) => (recursive ? isInside(e, folder) : e.dir === folder))
    .sort(comparePaths);
}
