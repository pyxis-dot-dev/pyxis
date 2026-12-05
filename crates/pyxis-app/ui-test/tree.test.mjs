// Unit tests for folder derivation, search and sorting.
import test from "node:test";
import assert from "node:assert/strict";
import {
  comparePaths,
  folderChain,
  folderExists,
  imagesIn,
  listFolder,
  normalizeEntries,
  parentFolder,
  searchEntries,
  sortItems,
} from "../ui/tree.js";

const kindOf = (n) => (/\.(jpe?g|png|gif|webp|bmp)$/i.test(n) ? "image" : n.endsWith(".mp4") ? "video" : "other");
const make = (names) =>
  normalizeEntries(names.map((name, i) => ({ id: `id${i}`, name, size: (i + 1) * 100, kind: kindOf(name) })));

const entries = make([
  "cover.png",
  "notes.txt",
  "Vacation/2024/img10.jpg",
  "Vacation/2024/img2.jpg",
  "Vacation/2024/img1.jpg",
  "Vacation/2024/Day trip/a.png",
  "Vacation/2023/x.jpg",
  "Vacation/beach.jpg",
  "Vacation/clip.mp4",
  "Family/kid.webp",
]);

test("top level lists folders and files", () => {
  const { folders, files } = listFolder(entries, "");
  assert.deepEqual(folders.map((f) => f.name).sort(), ["Family", "Vacation"]);
  assert.deepEqual(files.map((f) => f.base).sort(), ["cover.png", "notes.txt"]);
  const vac = folders.find((f) => f.name === "Vacation");
  assert.equal(vac.count, 7);
  assert.equal(vac.images, 6);
});

test("nested folder listing", () => {
  const { folders, files } = listFolder(entries, "Vacation/2024");
  assert.deepEqual(folders.map((f) => f.path), ["Vacation/2024/Day trip"]);
  assert.equal(files.length, 3);
});

test("odd names with empty parts don't break anything", () => {
  const odd = make(["a//b.jpg", "/c.jpg", "d/"]);
  assert.deepEqual(odd.map((e) => e.parts), [["a", "b.jpg"], ["c.jpg"], ["d"]]);
});

test("breadcrumbs and parent", () => {
  assert.deepEqual(folderChain("a/b/c"), ["a", "a/b", "a/b/c"]);
  assert.deepEqual(folderChain(""), []);
  assert.equal(parentFolder("a/b"), "a");
  assert.equal(parentFolder("a"), "");
  assert.equal(folderExists(entries, "Vacation/2024"), true);
  assert.equal(folderExists(entries, "Vacation/20"), false, "prefix of a name is not a folder");
});

test("natural sort by name, folders first, descending too", () => {
  const { folders, files } = listFolder(entries, "Vacation/2024");
  const asc = sortItems(folders, files, "name", true);
  assert.deepEqual(asc.files.map((f) => f.base), ["img1.jpg", "img2.jpg", "img10.jpg"]);
  const desc = sortItems(folders, files, "name", false);
  assert.deepEqual(desc.files.map((f) => f.base), ["img10.jpg", "img2.jpg", "img1.jpg"]);
});

test("sort by size and type", () => {
  const { files } = listFolder(entries, "Vacation");
  const bySize = sortItems([], files, "size", true).files.map((f) => f.size);
  assert.deepEqual(bySize, [...bySize].sort((a, b) => a - b));
  const byType = sortItems([], files, "type", true).files.map((f) => f.kind);
  assert.deepEqual(byType, ["image", "video"]);
});

test("search is case-insensitive over the whole path", () => {
  assert.deepEqual(searchEntries(entries, "IMG").map((e) => e.base).sort(), ["img1.jpg", "img10.jpg", "img2.jpg"]);
  assert.equal(searchEntries(entries, "day trip").length, 1);
  assert.equal(searchEntries(entries, "   ").length, 0);
});

test("images: recursive vs only this folder, in path order", () => {
  assert.deepEqual(imagesIn(entries, "Vacation", false).map((e) => e.name), ["Vacation/beach.jpg"]);
  assert.deepEqual(imagesIn(entries, "Vacation", true).map((e) => e.name), [
    "Vacation/beach.jpg",
    "Vacation/2023/x.jpg",
    "Vacation/2024/img1.jpg",
    "Vacation/2024/img2.jpg",
    "Vacation/2024/img10.jpg",
    "Vacation/2024/Day trip/a.png",
  ]);
  assert.equal(imagesIn(entries, "", true).length, 8);
  assert.equal(imagesIn(entries, "", false).length, 1);
});

test("comparePaths puts a folder's files before its sub-folders", () => {
  const [a, b] = make(["z/sub/1.jpg", "z/2.jpg"]);
  assert.ok(comparePaths(b, a) < 0);
});

test("empty folders (marker entries) are listed and exist", () => {
  const few = make(["a/x.jpg"]);
  const { folders } = listFolder(few, "", ["Empty", "a/Sub/Deeper"]);
  assert.deepEqual(folders.map((f) => `${f.name}:${f.count}`).sort(), ["Empty:0", "a:1"]);
  const inA = listFolder(few, "a", ["a/Sub/Deeper"]);
  assert.deepEqual(inA.folders.map((f) => f.path), ["a/Sub"]);
  assert.ok(folderExists(few, "a/Sub", ["a/Sub/Deeper"]));
  assert.ok(folderExists(few, "Empty", ["Empty"]));
  assert.ok(!folderExists(few, "Emp", ["Empty"]));
  // The folder itself isn't listed inside itself.
  assert.deepEqual(listFolder(few, "Empty", ["Empty"]).folders, []);
});

test("search can be limited to the current folder", () => {
  const all = searchEntries(entries, "img").length;
  assert.equal(searchEntries(entries, "img", "Vacation/2024").length, 3);
  assert.equal(searchEntries(entries, "img", "Family").length, 0);
  assert.ok(all >= 3);
  // Only the part BELOW the folder is matched: "vacation" doesn't match
  // everything in Vacation just because of the folder's own name.
  assert.equal(searchEntries(entries, "vacation", "Vacation").length, 0);
});
