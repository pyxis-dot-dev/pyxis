// A simple, honest password-strength hint for the "new password" fields.
//
// It runs entirely on this computer (no network, nothing stored) and only
// looks at LENGTH and CHARACTER VARIETY, plus a few obvious patterns. It
// can't know whether a password is common, reused, or about you, so the
// words it shows are deliberately modest. Rust enforces the one hard rule
// (at least MIN_PASSWORD_CHARS characters, `pyxis_core::new_password_ok`);
// this meter only gives advice.
//
// No DOM code here, so Node can test it (ui-test/strength.test.mjs).

/** Labels for scores 0..4. */
export const STRENGTH_LABELS = ["Too short", "Weak", "Fair", "Good", "Strong"];

// A tiny list of the most common choices. Not a real dictionary check (that
// would need a big word list); just enough to not call "password123" good.
const COMMON = [
  "password", "passwort", "qwerty", "azerty", "letmein", "welcome", "iloveyou",
  "admin", "monkey", "dragon", "football", "baseball", "abc123", "123456",
  "sunshine", "princess", "trustno1", "secret", "pyxis",
];

/** Counts characters the way Rust does: Unicode characters, not bytes. */
export const charCount = (text) => [...text].length;

/** True if `text` is one character repeated, or a straight run like "12345678" / "abcdefgh". */
function isTrivialPattern(text) {
  const chars = [...text.toLowerCase()];
  if (chars.length < 2) return true;
  if (chars.every((c) => c === chars[0])) return true;
  const codes = chars.map((c) => c.codePointAt(0));
  const step = codes[1] - codes[0];
  return Math.abs(step) === 1 && codes.every((c, i) => i === 0 || c - codes[i - 1] === step);
}

/**
 * Rates a NEW password.
 * Returns { score: 0..4, label, ok, hint }:
 *   ok    = long enough for Rust to accept it;
 *   score = 0 if too short; otherwise 1..4 from length and variety;
 *   hint  = one short sentence of advice.
 */
export function passwordStrength(password, minChars = 8) {
  const length = charCount(password);
  if (length < minChars) {
    return {
      score: 0,
      label: STRENGTH_LABELS[0],
      ok: false,
      hint: `Use at least ${minChars} characters (${length} so far).`,
    };
  }
  // Variety: lowercase, uppercase, digits, anything else (spaces, symbols,
  // letters from other alphabets).
  const classes = [/\p{Ll}/u, /\p{Lu}/u, /\p{Nd}/u, /[^\p{Ll}\p{Lu}\p{Nd}]/u].filter((re) =>
    re.test(password),
  ).length;
  let score = 1;
  if (length >= 12) score += 1;
  if (length >= 16) score += 1;
  if (classes >= 3 || length >= 24) score += 1;
  score = Math.min(score, 4);

  const lower = password.toLowerCase();
  const common = COMMON.some((word) => lower.includes(word));
  if (isTrivialPattern(password) || (common && length < 20)) {
    return {
      score: 1,
      label: STRENGTH_LABELS[1],
      ok: true,
      hint: "That's a very common pattern. Several unrelated words are much harder to guess.",
    };
  }
  const hints = {
    1: "Accepted, but short. A phrase of several random words is easier to remember and stronger.",
    2: "Fair. Adding another word makes a big difference.",
    3: "Good. Make sure you don't use it anywhere else.",
    4: "Strong (for its length and variety). Don't use it anywhere else.",
  };
  return { score, label: STRENGTH_LABELS[score], ok: true, hint: hints[score] };
}

/**
 * Checks the change-password form before asking Rust. Returns an error
 * sentence, or "" if it looks fine. (Rust checks the same things again and
 * has the final word, e.g. whether the current password is right.)
 */
export function checkNewPassword(current, next, again, minChars = 8) {
  if (!current) return "Type your current password.";
  if (charCount(next) < minChars) return `The new password needs at least ${minChars} characters.`;
  if (next !== again) return "The two new passwords don't match.";
  if (next === current) return "The new password is the same as the current one.";
  return "";
}
