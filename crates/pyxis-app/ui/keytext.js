// The sentences Pyxis shows about passwords, the master key and rekey,
// kept in one place so every dialog says the same thing in the same words.
// No DOM code here, so Node can test it (ui-test/keytext.test.mjs).
//
// The idea to explain, in plain words:
//   - Your files are encrypted with the vault's MASTER KEY.
//   - Your PASSWORD only locks that master key (inside the small header
//     file, vault.pxh).
//   - Changing the password changes the lock, not the key. So an old copy
//     of the header plus the old password still unlocks the same key.
//   - Rekey makes a brand-new master key and re-encrypts every file, so
//     that old copy stops working on the vault from now on.

import { formatSize } from "./util.js";
import { plural } from "./messages.js";

/** Change-password dialog: what the "also rekey" checkbox does. */
export const REKEY_OPTION_HELP =
  "Changing the password only changes the lock on the master key. The master key itself, " +
  "which actually encrypts your files, stays the same. If someone already has an old copy " +
  "of your vault's small header file AND your old password, they can still get that key. " +
  "Rekey makes a brand-new key, so that stops working. Recommended if your old password " +
  "may have leaked.";

/** Success after changing the password only. Two short paragraphs. */
export const PASSWORD_CHANGED = [
  "Password changed. Your vault now opens with the new password.",
  "Copies of the vault made before this change (backups, cloud sync history) still open " +
    "with the old password, as expected. If your old password may have been exposed, use " +
    "Rekey in Settings: after that, an old copy of the header file plus the old password " +
    "can't open your vault's files any more, including anything you add later.",
];

/** Success after changing the password AND replacing the key. */
export const PASSWORD_CHANGED_AND_REKEYED =
  "Password changed and the vault key replaced. Old copies still open with the old password, " +
  "but only for the files that were in them; nothing you add from now on can be opened with " +
  "an old header + old password.";

/** The password change worked, the key replacement was cancelled. */
export const PASSWORD_CHANGED_REKEY_CANCELLED =
  "Your password WAS changed. The key replacement was cancelled, so nothing else was changed " +
  "and the vault keeps its old master key. You can run Rekey later from Settings.";

/** The password change worked, the key replacement failed. */
export function passwordChangedRekeyFailed(error) {
  return (
    `Your password WAS changed. The key replacement was not completed: ${error} ` +
    "You can run Rekey later from Settings."
  );
}

/**
 * "This vault: 1.2 GB in 340 files. ..." for the rekey hints.
 * `size` is Rust's VaultSize ({ bytes, files, freeBytes|null }) or null.
 * Returns { text, short } where `short` = true if the disk looks too full.
 * There is no time estimate: we have no measured rekey speed to base it on.
 */
export function rekeySizeHint(size) {
  const slow = "It can take several minutes for large vaults; keep Pyxis open until it's done.";
  if (!size) return { text: `It needs about as much free disk space as the vault. ${slow}`, short: false };
  const files = plural(size.files, "file");
  let text = `This vault: ${formatSize(size.bytes)} in ${files}. Rekey needs about that much free disk space`;
  const known = typeof size.freeBytes === "number";
  const short = known && size.freeBytes < size.bytes;
  if (known) text += ` (${formatSize(size.freeBytes)} free now)`;
  text += ".";
  if (short) text += " That is not enough: free some space first (if it runs out, nothing is changed).";
  return { text: `${text} ${slow}`, short };
}

/**
 * The message after a rekey (`result` = Rust's RekeyResult).
 * `afterPasswordChange`: it ran right after a successful password change,
 * so every message must say clearly that the password DID change.
 */
export function describeRekey(result, afterPasswordChange = false) {
  if (result.cancelled) {
    return afterPasswordChange
      ? PASSWORD_CHANGED_REKEY_CANCELLED
      : "Rekey cancelled. Nothing was changed; the vault keeps its old master key.";
  }
  const parts = [
    afterPasswordChange
      ? PASSWORD_CHANGED_AND_REKEYED
      : `Rekey done: ${plural(result.reencrypted, "file")} now ${result.reencrypted === 1 ? "uses" : "use"} the new master key. ` +
        "Old copies of the vault still open with the old password, but only for the files " +
        "that were in them.",
  ];
  if (result.damaged) {
    parts.push(
      result.damaged === 1
        ? "1 damaged file was left as it was (it couldn't be read before either)."
        : `${plural(result.damaged, "damaged file")} were left as they were (they couldn't be read before either).`,
    );
  }
  if (result.indexError) parts.push(`The file list will be rebuilt: ${result.indexError}`);
  return parts.join(" ");
}
