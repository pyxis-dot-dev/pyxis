// "Delete originals after import (best-effort wipe)": the texts and the
// result sentence. Pure functions (no page, no Tauri), so Node can test them
// (ui-test/wipe.test.mjs).
//
// The page never sends a file path. When the box is ticked, Rust keeps the
// exact list it found (picker, folder walk or drop) and only tells us how
// many files; we ask the user, then answer "yes, that list" with a token.

import { formatSize } from "./util.js";
import { formatCount, plural } from "./messages.js";

/**
 * The limits, word for word as in Rust (pyxis_core::wipe::LIMITS_WARNING).
 * A Node test compares the two, so they can't drift apart.
 */
export const WIPE_WARNING =
  "On SSDs, journaling or copy-on-write filesystems (btrfs, ZFS, NTFS, ext4 journal), " +
  "snapshots, backups, cloud sync and trash folders can keep copies. " +
  "For strong protection use full-disk encryption.";

/** The label of the per-import checkbox (and of the setting). */
export const WIPE_LABEL = "Delete originals after import";

const files = (n) => plural(n, "file");

/**
 * The question in the confirmation dialog, from Rust's PendingView
 * ({ files, bytes }).
 */
export function wipeQuestion(pending) {
  const n = Math.max(0, Number(pending?.files) || 0);
  const size = formatSize(Math.max(0, Number(pending?.bytes) || 0));
  const them = n === 1 ? "it" : `all ${formatCount(n)}`;
  return (
    `Encrypt ${files(n)} (${size}) into the vault, check each copy, ` +
    `then overwrite and delete ${them} from your disk? This can't be undone.`
  );
}

/**
 * Turns an AddResult from Rust into one readable sentence:
 * "Added 3 files. Deleted 2 originals (best-effort wipe); kept 1: a.txt: kept, it changed…"
 */
export function describeAdd(result) {
  const parts = [];
  const wipe = result?.wipe ?? null;
  const added = result?.added ?? 0;
  const cancelled = Boolean(result?.cancelled);
  const errors = result?.errors ?? [];
  if (added > 0 || cancelled || wipe) parts.push(`Added ${plural(added, "file")}.`);
  if (cancelled) {
    parts.push(
      wipe
        ? "Cancelled; the file in progress was not kept, and originals not yet deleted were kept."
        : "Cancelled; the file in progress was not kept.",
    );
  }
  // Android picker: per-file errors in the usual {code, message, hint} form.
  const problems = (result?.problems ?? []).map((p) =>
    [`${p.file}: ${p.message}`, p.hint].filter(Boolean).join(" "),
  );
  const all = [...errors, ...problems];
  if (all.length) parts.push(`Problems: ${all.join("; ")}`);
  if (wipe) {
    let line = `Deleted ${plural(wipe.wiped, "original")} (best-effort wipe); kept ${wipe.kept}`;
    line += wipe.reasons?.length ? `: ${wipe.reasons.join("; ")}.` : ".";
    parts.push(line);
    if (wipe.foldersRemoved > 0) parts.push(`Removed ${plural(wipe.foldersRemoved, "empty folder")}.`);
    if (wipe.notes?.length) parts.push(`Notes: ${wipe.notes.join("; ")}.`);
  }
  return parts.join(" ");
}
