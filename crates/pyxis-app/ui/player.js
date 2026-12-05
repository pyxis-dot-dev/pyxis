// Pure helpers for the video player: no DOM, no Tauri, so Node can test them
// (see ui-test/player.test.mjs). The part that touches the page is video.js.

/** Playback speeds offered in the speed menu. */
export const SPEEDS = [0.25, 0.5, 0.75, 1, 1.25, 1.5, 2];

/** Defaults for the remembered player settings (no secrets, just prefs). */
export const DEFAULT_PLAYER = { volume: 1, muted: false, speed: 1, loop: false };

/**
 * Cleans settings read from localStorage. Anything missing, broken or out of
 * range falls back to the default, so a hand-edited value can't break playback.
 */
export function validatePlayer(raw) {
  const p = raw && typeof raw === "object" ? raw : {};
  const volume = Number(p.volume);
  return {
    volume: Number.isFinite(volume) ? Math.min(1, Math.max(0, volume)) : DEFAULT_PLAYER.volume,
    muted: p.muted === true,
    speed: SPEEDS.includes(Number(p.speed)) ? Number(p.speed) : DEFAULT_PLAYER.speed,
    loop: p.loop === true,
  };
}

/**
 * Seconds as "m:ss", or "h:mm:ss" from one hour on. Unknown or negative
 * durations (a video that hasn't loaded yet reports NaN) show as "0:00".
 */
export function formatTime(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) seconds = 0;
  const total = Math.floor(seconds);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = String(total % 60).padStart(2, "0");
  return h > 0 ? `${h}:${String(m).padStart(2, "0")}:${s}` : `${m}:${s}`;
}

/**
 * Where a relative seek ends up: `current + delta`, kept inside the video.
 * (Seeking past the end would just finish the video, and before 0 is an
 * error in some players.)
 */
export function seekTarget(current, delta, duration) {
  const end = Number.isFinite(duration) ? duration : Infinity;
  return Math.min(end, Math.max(0, current + delta));
}

/**
 * How far the video is buffered, from the range that contains `current`.
 * `ranges` is a list of [start, end] pairs (a <video>'s TimeRanges, copied).
 * After a seek there can be several ranges; only the one we're in matters
 * for the "buffered" bar.
 */
export function bufferedEnd(ranges, current) {
  for (const [start, end] of ranges) {
    if (current >= start - 0.5 && current <= end) return end;
  }
  return current;
}

/** Fraction 0..1 of `value` in a video of `duration` (0 if unknown). */
export const fraction = (value, duration) =>
  Number.isFinite(duration) && duration > 0 ? Math.min(1, Math.max(0, value / duration)) : 0;

/**
 * The message shown when a video can't play.
 *
 * `problem` comes from Rust's `video_problem` command:
 *   "damaged"     - a chunk failed its integrity check (tampered or corrupt)
 *   "unsupported" - not one of the video types Pyxis streams
 *   "locked"      - the vault was locked
 *   null          - Rust served the bytes fine, so the webview itself can't
 *                   decode this format (missing codecs on this system)
 * `linux`: the codec hint differs per system.
 */
export function problemMessage(problem, linux) {
  switch (problem) {
    case "damaged":
      return {
        title: "This video failed its integrity check.",
        detail:
          "Part of the encrypted file is damaged or was modified, so Pyxis refused to play it. " +
          "Nothing that failed the check was shown.",
      };
    case "unsupported":
      return {
        title: "Pyxis can't stream this file type.",
        detail: "Supported: MP4, M4V, WebM, OGV, MOV, MKV. Use Export to open it in another app.",
      };
    case "locked":
      return { title: "The vault is locked.", detail: "Unlock it again to play videos." };
    default:
      return {
        title: "Can't play this format on this system.",
        detail: linux
          ? "The video decrypted fine, but this system has no decoder for it. On Arch Linux install " +
            "the GStreamer codecs, then restart Pyxis: sudo pacman -S gst-libav gst-plugins-bad gst-plugins-good " +
            "(other distributions: the gstreamer \"libav\", \"bad\" and \"good\" plugin packages)."
          : "The video decrypted fine, but this system can't decode its format. Use Export to open it in another app.",
      };
  }
}
