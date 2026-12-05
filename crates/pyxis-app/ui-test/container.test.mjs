// Tests for ui/container.js (create-capacity copy and feature flags).
// Run: node --test crates/pyxis-app/ui-test/*.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import {
  LIMITS,
  applyFeatures,
  can,
  compactConfirmText,
  describeCapacity,
  formatBytes,
  formatCheckReport,
  formatSalvageReport,
  growConfirmText,
  payloadPerPage,
  reservedFileBytes,
  resetFeatures,
  validateCreate,
} from "../ui/container.js";

test("reserved file size is two superblock slots plus the data pages", () => {
  assert.equal(reservedFileBytes(1024 * 1024, 64), 66 * 1024 * 1024);
  assert.equal(reservedFileBytes(LIMITS.defaultPageSize, LIMITS.defaultPageCount), 66 * 1024 * 1024);
});

test("payload per page subtracts the envelope and the per-page header", () => {
  assert.equal(payloadPerPage(1024 * 1024), 1024 * 1024 - 61);
});

test("describeCapacity reports reserved size and does not invent usable bytes", () => {
  const text = describeCapacity(1024 * 1024, 64);
  assert.match(text, /66 MiB/);
  assert.match(text, /reserved size is not the same as usable storage/);
  assert.doesNotMatch(text, /exactly .* usable/i);
});

test("small page counts mention the recommended minimum", () => {
  const text = describeCapacity(1024 * 1024, 8);
  assert.match(text, /16 pages is a more comfortable minimum/);
});

test("validateCreate rejects out-of-range sizes", () => {
  assert.equal(validateCreate(1024 * 1024, 64), "");
  assert.match(validateCreate(512, 64), /Page size/);
  assert.match(validateCreate(1024 * 1024, 4), /page count/);
  assert.match(validateCreate(1024 * 1024, 2_000_000), /page count/);
});

test("formatBytes uses binary units", () => {
  assert.equal(formatBytes(66 * 1024 * 1024), "66 MiB");
  assert.equal(formatBytes(1024), "1 KiB");
});

test("growConfirmText names current size, new size, extra space and free space", () => {
  const text = growConfirmText({
    currentBytes: 128 * 1024 * 1024 * 1024,
    proposedBytes: 160 * 1024 * 1024 * 1024,
    extraBytes: 32 * 1024 * 1024 * 1024,
    availableBytes: 200 * 1024 * 1024 * 1024,
  });
  assert.match(text, /128 GiB/);
  assert.match(text, /160 GiB/);
  assert.match(text, /32 GiB more disk space/);
  assert.match(text, /200 GiB is free/);
  assert.match(text, /visible without a password/);
  const noFree = growConfirmText({
    currentBytes: 1024,
    proposedBytes: 2048,
    extraBytes: 1024,
  });
  assert.doesNotMatch(noFree, /is free/);
});

test("compactConfirmText names current size, new size, and freed space", () => {
  const text = compactConfirmText({
    currentBytes: 160 * 1024 * 1024 * 1024,
    proposedBytes: 128 * 1024 * 1024 * 1024,
    freedBytes: 32 * 1024 * 1024 * 1024,
  });
  assert.match(text, /160 GiB/);
  assert.match(text, /128 GiB/);
  assert.match(text, /frees 32 GiB/);
  assert.match(text, /Anyone can see the file get smaller/);
});

test("feature flags enable folders, tags, grow and rekey on a writable container, and reset to folder defaults", () => {
  applyFeatures({
    rename: true,
    moveCopy: true,
    folders: true,
    tags: true,
    rekey: true,
    grow: true,
    import: true,
    delete: true,
    export: true,
  });
  assert.equal(can("rename"), true);
  assert.equal(can("folders"), true);
  assert.equal(can("tags"), true);
  assert.equal(can("rekey"), true);
  assert.equal(can("grow"), true);
  assert.equal(can("import"), true);
  assert.equal(can("export"), true);
  applyFeatures({ import: false, delete: false, export: true });
  assert.equal(can("import"), false);
  assert.equal(can("delete"), false);
  assert.equal(can("export"), true);
  resetFeatures();
  assert.equal(can("rename"), true);
  assert.equal(can("folders"), true);
  assert.equal(can("rekey"), true);
});


test("formatCheckReport names healthy and damaged entries and the recover hint", () => {
  const text = formatCheckReport({
    headerOk: true,
    slots: [
      { authentic: true, generation: 3 },
      { authentic: false, reason: "a page failed its integrity check" },
    ],
    health: "degraded",
    generation: 3,
    usedOlderGeneration: false,
    indexOk: true,
    fullyOk: false,
    healthy: [{ name: "Album", kind: "folder", size: 0, thumbnailOk: false }, { name: "Album/cat.jpg", kind: "file", size: 12345, thumbnailOk: true }],
    damaged: [{ name: "Album/video.mp4", reason: "a data page failed its integrity check" }],
    partial: [{ name: "big.bin", authenticPages: 1, totalPages: 3, authenticBytes: 1024, originalSize: 3000 }],
  });
  assert.match(text, /Superblock slot 0:\s+ok \(generation 3\)/);
  assert.match(text, /Superblock slot 1:\s+failed/);
  assert.match(text, /degraded/);
  assert.match(text, /Album\/cat.jpg/);
  assert.match(text, /thumbnail ok/);
  assert.match(text, /Album\/video.mp4/);
  assert.match(text, /big.bin/);
  assert.match(text, /Recover to new container/);
});

test("formatSalvageReport reports recovered, lost and skipped partial files", () => {
  const text = formatSalvageReport({
    dest: "/home/user/recovered",
    usedOlderGeneration: true,
    generation: 2,
    recovered: [{ name: "ok.txt", kind: "file", size: 4 }],
    partialRecovered: [],
    lost: [{ name: "gone.bin", reason: "a data page failed its integrity check" }],
    partialSkipped: [{ name: "part.bin", authenticBytes: 1024, originalSize: 4096 }],
  });
  assert.match(text, /Recovered 1 entry into \/home\/user\/recovered/);
  assert.match(text, /older superblock \(generation 2\)/);
  assert.match(text, /gone.bin/);
  assert.match(text, /part.bin/);
});
