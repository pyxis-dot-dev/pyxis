// Errors from Rust, shown in plain language.
//
// Every command in Rust fails with the same small object (src/errors.rs):
//
//   { code: "disk-full", message: "The disk is full.",
//     hint: "Free some space and try again. …", detail: "No space left on device (os error 28)" }
//
// `code` is stable (it never changes wording), so the page can react to a
// kind of failure (e.g. clear the password field on "wrong-password")
// without matching English text. `message` + `hint` is what people read;
// `detail` is folded away under "Technical details" for bug reports.
//
// api.js turns every rejection into a `PyxisError` (also plain strings, from
// older code paths and the test mock), so the rest of the page can always
// use `e.code`, and `${e}` / String(e) still gives a readable sentence.
//
// No Tauri and no DOM at import time: Node's tests import this file.

/** The stable codes (same list as pyxis-core problem.rs). */
export const CODES = [
  "wrong-password",
  "not-a-vault",
  "unsupported-version",
  "damaged",
  "disk-full",
  "permission-denied",
  "read-only",
  "not-found",
  "already-exists",
  "vault-locked",
  "vault-changed",
  "busy",
  "cancelled",
  "invalid-input",
  "not-on-this-device",
  "not-enough-memory",
  "delete-not-allowed",
  "original-changed",
  "other",
  // Android quick unlock (biometrics).
  "quick-unlock-unavailable",
  "quick-unlock-expired",
  "quick-unlock-invalidated",
  "quick-unlock-failed",
  "quick-unlock-lockout",
  "container-needs-growth",
];

export class PyxisError extends Error {
  constructor({ code = "other", message = "", hint = "", detail = "", growth = null } = {}) {
    super(message || "Something went wrong.");
    this.name = "PyxisError";
    // An unknown code (a newer Rust side?) is treated as "other".
    this.code = CODES.includes(code) ? code : "other";
    this.hint = hint || "";
    this.detail = detail || "";
    this.growth = growth && typeof growth === "object" ? growth : null;
  }

  /** "The disk is full. Free some space and try again." */
  toString() {
    return this.hint ? `${this.message} ${this.hint}` : this.message;
  }
}

/**
 * Turns whatever a rejected `invoke` gave us into a PyxisError: the object
 * from Rust, a plain string, or a JavaScript Error (a bug on our side).
 */
export function toPyxisError(raw) {
  if (raw instanceof PyxisError) return raw;
  if (raw && typeof raw === "object" && typeof raw.message === "string" && typeof raw.code === "string") {
    return new PyxisError(raw);
  }
  if (raw instanceof Error) return new PyxisError({ message: raw.message, detail: raw.name });
  return new PyxisError({ message: String(raw ?? "") });
}

/** The code of any rejection ("other" for plain text). */
export const errorCode = (raw) => toPyxisError(raw).code;

/**
 * Shows an error in `node` (a <p class="error"> or the status line):
 * the message, the hint, and, if there is one, a folded "Technical
 * details" part with the code and the detail. Everything is set as TEXT,
 * never as HTML (a file name inside a message must not become markup).
 * `prefix` goes before the message ("Error: ", "Not saved: ").
 */
export function showError(node, raw, prefix = "") {
  const e = toPyxisError(raw);
  node.replaceChildren();
  node.dataset.code = e.code;
  node.append(document.createTextNode(`${prefix}${e.message}`));
  if (e.hint) {
    const hint = document.createElement("span");
    hint.className = "error-hint";
    hint.textContent = ` ${e.hint}`;
    node.append(hint);
  }
  if (e.detail) {
    const details = document.createElement("details");
    details.className = "error-details";
    const summary = document.createElement("summary");
    summary.textContent = "Technical details";
    const code = document.createElement("code");
    code.textContent = `${e.code}: ${e.detail}`;
    details.append(summary, code);
    node.append(details);
  }
  return e;
}

/** Empties an error line shown with `showError`. */
export function clearError(node) {
  node.replaceChildren();
  delete node.dataset.code;
}
