// The video player inside the viewer: one <video id="player"> plus our own
// control bar (#vc). viewer.js decides WHEN a video is shown; this file
// handles playing it.
//
// Where the bytes come from (and why it differs per system):
//   * Windows / macOS: pyxis://localhost/video/<id> (http://pyxis.localhost/... on
//     Windows), our private protocol, exactly like images.
//   * Linux: http://127.0.0.1:<port>/v/<token>/video/<id>. WebKitGTK's video
//     engine (GStreamer) only accepts http/https/blob URLs, so Rust runs a
//     tiny locked-down server on this computer only (src/loopback.rs).
// Rust tells us which one with the `video_source` command, every time a
// video opens, so a new unlock (new port, new secret token) is always used.
//
// In both cases the <video> element asks for pieces of the file with HTTP
// Range requests, and Rust decrypts only those pieces (src/video.rs). Nothing
// decrypted is written to disk.
//
// IMPORTANT, Linux: the element's `loop` property is ALWAYS true here, and
// the Loop button is our own setting (`p.prefs.loop`). Reason, found by
// testing in the real window: WebKitGTK normally "download-buffers" a video
// while it plays, i.e. GStreamer copies the WHOLE decrypted file into a
// hidden temp file in /var/tmp (WebKit-Media-XXXXXX, deleted right after it
// is created, but its blocks are on disk while the video is open). WebKit
// switches that off for looping media (MediaPlayerPrivateGStreamer::
// updateDownloadBufferingFlag, "Media is looping"), and then keeps only a
// small buffer in memory. So the element always loops, and when Loop is OFF
// we stop it ourselves when it wraps around to the start (see "seeking").
//
// Releasing a video: pausing is not enough. The element keeps its buffered
// (decrypted) data and its connection until the source is removed AND load()
// is called. `releaseVideo()` does both; it runs on close, on Lock, and when
// you step from a video to an image.

import { invoke, videoUrl } from "./api.js";
import { $, loadJson, saveJson } from "./util.js";
import { isAndroid } from "./platform.js";
import {
  SPEEDS,
  bufferedEnd,
  formatTime,
  fraction,
  problemMessage,
  seekTarget,
  validatePlayer,
} from "./player.js";

const PREFS_KEY = "pyxis.player.v1";
const SEEK_SMALL = 5; // ← / →
const SEEK_BIG = 10; // J / L
const player = $("player");

const p = {
  entry: null, // the entry being played, or null
  token: 0, // bumped on every show/release; late async results are ignored
  loopback: false, // true when served by the Linux loopback server
  failed: false, // the current video could not be played
  dragging: false, // the user is dragging the seek bar
  ourSeek: false, // the current "seeking" was started by us (keys, seek bar)
  lastTime: 0, // where playback was at the previous "timeupdate"
  lastSeek: 0,
  prefs: validatePlayer(loadJson(PREFS_KEY, null)),
};

// What the viewer wants to hear about.
let hooks = {
  loading: (_on) => {},
  error: (_message) => {},
  ready: () => {},
  wake: () => {},
};

export function initVideo(newHooks) {
  hooks = { ...hooks, ...newHooks };
}

export const videoActive = () => p.entry !== null;
export const videoPaused = () => p.entry !== null && !p.failed && player.paused;
/** A video is open and actually playing (used by auto-lock). */
export const videoPlaying = () => p.entry !== null && !p.failed && !player.paused;
/** Facts for the info panel. */
export const videoInfo = () => ({
  width: player.videoWidth,
  height: player.videoHeight,
  duration: player.duration,
});

/** Starts playing `entry` (a video entry). */
export async function showVideo(entry) {
  const token = ++p.token;
  p.entry = entry;
  p.failed = false;
  player.classList.remove("hidden");
  $("vc").classList.remove("hidden");
  hooks.loading(true);
  updateControls();

  let base;
  try {
    base = await invoke("video_source");
  } catch {
    if (token === p.token) fail("locked");
    return;
  }
  if (token !== p.token) return; // the user moved on meanwhile
  p.loopback = base != null;
  p.lastTime = 0;
  applyPrefs(); // sets loop = true BEFORE the source is set (see the top)
  player.src = p.loopback ? `${base}video/${entry.id}` : videoUrl(entry.id);
  // Autoplay can be refused by the webview; then the user presses play.
  player.play().catch(() => {});
}

/**
 * Stops the video and lets the webview free everything it decoded or
 * buffered: pause, drop the source, and load() "nothing".
 *
 * Hiding happens at once; pausing and dropping the source happen a moment
 * later, after the screen has been redrawn. Reason (seen in the real window
 * with the H.264 decoder from gst-libav): `pause()` can block the page for
 * several seconds while GStreamer waits for its decoder threads, and if we
 * did it first the viewer would look frozen instead of closed. It's still
 * released within a few frames, and on Lock the Rust side has already
 * stopped serving, so no more video data can arrive in between.
 */
export function releaseVideo() {
  const token = ++p.token;
  p.entry = null;
  p.failed = false;
  p.dragging = false;
  player.classList.add("hidden");
  $("vc").classList.add("hidden");
  $("vc-seek").value = "0";
  $("vc-time").textContent = "0:00 / 0:00";
  $("vc-buffered").style.setProperty("--b", "0");
  afterPaint(() => {
    // A new video opened meanwhile replaces the source anyway; don't touch it.
    if (token === p.token) dropSource();
  });
}

/** Removes the source and makes the element let go of it. */
function dropSource() {
  player.pause();
  if (!player.hasAttribute("src")) return;
  player.removeAttribute("src");
  player.load();
}

/** Runs `fn` after the browser has drawn the next frame. */
function afterPaint(fn) {
  requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(fn, 50)));
}

/** Asks Rust why the video failed, then shows the matching message. */
async function onError() {
  const entry = p.entry;
  const token = p.token;
  if (!entry || !player.error) return;
  let problem = null;
  try {
    problem = await invoke("video_problem", { id: entry.id });
  } catch {
    problem = "locked";
  }
  if (token !== p.token) return;
  fail(problem);
}

function fail(problem) {
  p.failed = true;
  const token = ++p.token; // ignore anything the element still reports
  player.pause();
  hooks.loading(false);
  player.classList.add("hidden");
  $("vc").classList.add("hidden");
  hooks.error(problemMessage(problem, p.loopback));
  // Drop the broken source too, so nothing keeps retrying in the background.
  afterPaint(() => {
    if (token === p.token) dropSource();
  });
}

// ---- Controls ------------------------------------------------------------------

function savePrefs() {
  p.prefs = validatePlayer({
    volume: player.volume,
    muted: player.muted,
    speed: player.playbackRate,
    loop: p.prefs.loop, // (the element itself always loops, see the top)
  });
  saveJson(PREFS_KEY, p.prefs);
}

function applyPrefs() {
  player.volume = p.prefs.volume;
  player.muted = p.prefs.muted;
  player.playbackRate = p.prefs.speed;
  player.defaultPlaybackRate = p.prefs.speed;
  player.loop = true; // always: keeps WebKitGTK from writing a temp file
  updateControls();
}

function updateControls() {
  const playing = !player.paused && !player.ended;
  $("vc-play").textContent = playing ? "❚❚" : "▶\uFE0E";
  $("vc-play").setAttribute("aria-label", playing ? "Pause" : "Play");
  const muted = player.muted || player.volume === 0;
  $("vc-mute").textContent = muted ? "🔇\uFE0E" : "🔊\uFE0E";
  $("vc-mute").classList.toggle("active", muted);
  $("vc-mute").setAttribute("aria-pressed", String(muted));
  $("vc-volume").value = String(player.muted ? 0 : player.volume);
  $("vc-speed").value = String(player.playbackRate);
  $("vc-loop").classList.toggle("active", p.prefs.loop);
  $("vc-loop").setAttribute("aria-pressed", String(p.prefs.loop));
  updateTime();
}

function updateTime() {
  const duration = player.duration;
  $("vc-time").textContent = `${formatTime(player.currentTime)} / ${formatTime(duration)}`;
  if (!p.dragging) $("vc-seek").value = String(Math.round(fraction(player.currentTime, duration) * 1000));
  const ranges = [];
  for (let i = 0; i < player.buffered.length; i++) ranges.push([player.buffered.start(i), player.buffered.end(i)]);
  const end = bufferedEnd(ranges, player.currentTime);
  $("vc-buffered").style.setProperty("--b", String(fraction(end, duration)));
}

export function togglePlay() {
  if (!p.entry || p.failed) return;
  if (player.paused || player.ended) player.play().catch(() => {});
  else player.pause();
}

function seekBy(delta) {
  if (!p.entry) return;
  p.ourSeek = true;
  player.currentTime = seekTarget(player.currentTime, delta, player.duration);
  updateTime();
}

/** Skips by `delta` seconds (the viewer's double tap). False when nothing plays. */
export function videoSeek(delta) {
  if (!p.entry || p.failed) return false;
  seekBy(delta);
  return true;
}

function seekTo(seconds) {
  if (!p.entry || !Number.isFinite(player.duration)) return;
  p.ourSeek = true;
  player.currentTime = seekTarget(0, seconds, player.duration);
  updateTime();
}

function toggleMute() {
  // Unmuting at volume 0 would still be silent, so bring the volume back.
  if (player.muted || player.volume === 0) {
    player.muted = false;
    if (player.volume === 0) player.volume = 0.5;
  } else {
    player.muted = true;
  }
}

function changeVolume(delta) {
  player.muted = false;
  player.volume = Math.min(1, Math.max(0, Math.round((player.volume + delta) * 20) / 20));
}

for (const speed of SPEEDS) {
  const option = document.createElement("option");
  option.value = String(speed);
  option.textContent = `${speed}×`;
  $("vc-speed").append(option);
}

$("vc-play").addEventListener("click", togglePlay);
$("vc-back").addEventListener("click", () => seekBy(-SEEK_BIG));
$("vc-fwd").addEventListener("click", () => seekBy(SEEK_BIG));
$("vc-mute").addEventListener("click", toggleMute);
$("vc-loop").addEventListener("click", () => {
  p.prefs = { ...p.prefs, loop: !p.prefs.loop };
  savePrefs();
  updateControls();
});
$("vc-volume").addEventListener("input", () => {
  player.volume = Number($("vc-volume").value);
  player.muted = player.volume === 0;
});
$("vc-speed").addEventListener("change", () => {
  player.playbackRate = Number($("vc-speed").value);
  player.defaultPlaybackRate = player.playbackRate;
});
// Seek bar: while dragging, update the time label continuously but only ask
// the player to seek every 150 ms (each seek can start new range requests);
// the final position is always applied on release ("change").
$("vc-seek").addEventListener("input", () => {
  p.dragging = true;
  const target = (Number($("vc-seek").value) / 1000) * player.duration;
  $("vc-time").textContent = `${formatTime(target)} / ${formatTime(player.duration)}`;
  const now = performance.now();
  if (now - p.lastSeek > 150 && Number.isFinite(target)) {
    p.lastSeek = now;
    p.ourSeek = true;
    player.currentTime = target;
  }
});
$("vc-seek").addEventListener("change", () => {
  const target = (Number($("vc-seek").value) / 1000) * player.duration;
  if (Number.isFinite(target)) {
    p.ourSeek = true;
    player.currentTime = target;
  }
  p.dragging = false;
  updateTime();
});
// Click on the video itself = play/pause, like most players. On a phone a
// tap shows or hides the controls instead (viewer.js onTap), like phone
// players; ▶ / ❚❚ is in the control bar. Doing both made every tap pause
// or play the video AND show the bars, which the tap then hid again: the
// controls flashed and vanished.
let lastPointer = "mouse";
player.addEventListener("pointerdown", (event) => (lastPointer = event.pointerType));
player.addEventListener("click", () => {
  if (isAndroid() && lastPointer === "touch") return;
  togglePlay();
});

// ---- Events from the <video> element ---------------------------------------------

const ours = (handler) => () => {
  if (p.entry && !p.failed) handler();
};
player.addEventListener("loadedmetadata", ours(() => {
  hooks.ready();
  updateControls();
}));
player.addEventListener("waiting", ours(() => hooks.loading(true)));
player.addEventListener("seeking", ours(() => hooks.loading(true)));
for (const name of ["canplay", "playing", "seeked"]) {
  player.addEventListener(name, ours(() => hooks.loading(false)));
}
for (const name of ["play", "pause", "ended", "ratechange", "durationchange"]) {
  player.addEventListener(name, ours(updateControls));
}
// Only a real play / pause brings the controls back (they stay while
// paused, see viewer.js wake()). "durationchange" can fire again and again
// while a stream loads, and woke the bars each time.
for (const name of ["play", "pause", "ended"]) {
  player.addEventListener(name, ours(() => hooks.wake()));
}
player.addEventListener("timeupdate", ours(() => {
  if (!player.seeking) p.lastTime = player.currentTime;
  updateTime();
}));
// The end of the video: the element loops (always, see the top). If the
// user's Loop setting is off, stop at the start instead of playing on.
player.addEventListener("seeking", ours(() => {
  const wrapped = !p.ourSeek && player.currentTime < 1 && p.lastTime > player.duration - 1.5;
  p.ourSeek = false;
  p.lastTime = player.currentTime;
  if (wrapped && !p.prefs.loop) player.pause();
}));
player.addEventListener("progress", ours(updateTime));
player.addEventListener("volumechange", ours(() => {
  savePrefs();
  updateControls();
}));
player.addEventListener("ratechange", ours(savePrefs));
player.addEventListener("error", ours(onError));

// ---- Keyboard ------------------------------------------------------------------

/**
 * Video shortcuts. Returns true if the key was handled (viewer.js then does
 * nothing else with it). F, I, PageUp/PageDown and Esc stay with the viewer.
 */
export function videoKey(event) {
  // After an error the arrows go back to meaning "previous/next file".
  if (!p.entry || p.failed) return false;
  const handled = () => {
    event.preventDefault();
    return true;
  };
  switch (event.key) {
    case " ":
    case "k":
    case "K":
      togglePlay();
      return handled();
    case "ArrowLeft":
      seekBy(-SEEK_SMALL);
      return handled();
    case "ArrowRight":
      seekBy(SEEK_SMALL);
      return handled();
    case "j":
    case "J":
      seekBy(-SEEK_BIG);
      return handled();
    case "l":
    case "L":
      seekBy(SEEK_BIG);
      return handled();
    case "ArrowUp":
      changeVolume(0.05);
      return handled();
    case "ArrowDown":
      changeVolume(-0.05);
      return handled();
    case "m":
    case "M":
      toggleMute();
      return handled();
    case "Home":
      seekTo(0);
      return handled();
    case "End":
      seekTo(player.duration);
      return handled();
    // Zoom/rotate/fit keys mean nothing for a video; swallow them so they
    // don't change hidden image state.
    case "+":
    case "=":
    case "-":
    case "_":
    case "0":
    case "1":
    case "2":
    case "r":
    case "R":
    case "s":
    case "S":
      return handled();
    default:
      return false;
  }
}
