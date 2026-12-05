// The image viewer (a full-window overlay) and the slideshow. Videos open
// in the same viewer (so ←/→ in the file list and the filmstrip just work);
// while one is shown, video.js plays it and the image tools are hidden.
// Slideshows stay images-only.
//
// How images get here: each <img> points at `pyxis://localhost/full/<id>` (see
// api.js). Rust decrypts that entry in memory and answers the request, so no
// decrypted file is ever written to disk. The webview keeps the decoded
// pixels in *its* memory while they're shown; we drop our references (clear
// every `src`) when the viewer closes or the vault locks.
//
// Pictures are "slides": a few <img> elements (the current picture and its
// neighbours, gallery.js) that stay loaded while you step through. Rust
// sends `Cache-Control: no-store`, so pointing another <img> at the same
// URL would decrypt the file again; moving the loaded element is free. A
// slide is shown only once it has loaded AND decoded, so there are no
// half-drawn pictures, and in a slideshow the old one crossfades out. On a
// phone the neighbours sit left and right of the picture and follow the
// finger, like a phone gallery.

import { fullUrl, thumbUrl, setFullscreen } from "./api.js";
import { isAndroid } from "./platform.js";
import { distance, pinchFactor, swipeStep } from "./touch.js";
import { DOUBLE_TAP_MS, doubleTapScale, isDoubleTap, isSwipeDown, isTap } from "./gestures.js";
import { SLIDE_GAP_PX, backdropFor, dragAxis, dragClosed, dragOffset, settleStep, wantedIndexes } from "./gallery.js";
import { $, el, formatSize, clamp, loadJson, saveJson } from "./util.js";
import { extensionOf } from "./tree.js";
import { initVideo, releaseVideo, showVideo, videoActive, videoInfo, videoKey, videoPaused, videoPlaying, videoSeek } from "./video.js";
import { formatTime } from "./player.js";
import { pauseVideoThumbs } from "./vidthumbs.js";
// Reduced motion and the fade slider (seconds on screen, ms in the setting).
import { effectiveFadeMs, formatFade, msToSeconds, prefersReducedMotion, secondsToMs } from "./motion.js";
import {
  DEFAULT_SETTINGS,
  Playlist,
  SlideTimer,
  stepInterval,
  validateSettings,
} from "./slideshow.js";

const SETTINGS_KEY = "pyxis.slideshow.v1";
const IDLE_MS = 2500; // hide the toolbar and cursor after this long without input
const MIN_SCALE = 0.02;
const MAX_SCALE = 16;
const ZOOM_STEP = 1.25;
const FILMSTRIP_RADIUS = 40; // thumbnails shown on each side of the current one
const PRESETS = [2, 3, 5, 10, 20, 30];
const SETTLE_MS = 220; // the glide to the next picture after a swipe (style.css)
const VIDEO_TAP_SEEK = 10; // double tap on a video: seconds back / forward

const viewerEl = $("viewer");
const stage = $("stage");
const player = $("player"); // slides go before it, so the video covers them

// ---- State -------------------------------------------------------------------

const v = {
  open: false,
  list: [], // the entries we can step through
  index: 0,
  slides: new Map(), // entry id -> { id, img, state: "loading" | "ready" | "failed", at }
  cur: null, // the slide for the current picture (null for a video)
  shown: null, // the slide on screen (can still be the old one while the next loads)
  dir: 1, // the way you are stepping (+1 / -1): preload further that way
  token: 0, // bumped on every navigation and on close
  mode: "fit", // "fit" | "actual" | "fill" | "custom" (after zooming by hand)
  scale: 1,
  tx: 0, // pan offset in screen pixels
  ty: 0,
  rotation: 0, // 0, 90, 180, 270 (view only; the file is never changed)
  natural: { w: 0, h: 0 },
  info: false,
  fullscreen: false,
  failed: false, // the current image failed to load
  drag: null,
  idleTimer: 0,
  overChrome: false,
  filmCache: new Map(), // id -> filmstrip button (reused, so thumbs don't reload)
  settings: validateSettings(loadJson(SETTINGS_KEY, null)),
  show: null, // the running slideshow, see startSlideshow()
};

let hooks = {
  // Images of the current folder AND all sub-folders (for a recursive show).
  recursiveImages: () => [],
  onClose: () => {},
  lock: () => {},
};

// ---- Opening and closing -------------------------------------------------------

/** Opens the viewer on `list` (entries), showing `list[index]`. */
export function openViewer(list, index = 0) {
  if (!list.length) return;
  v.list = list;
  v.open = true;
  pauseVideoThumbs(true);
  viewerEl.classList.remove("hidden");
  viewerEl.focus({ preventScroll: true });
  wake();
  showImage(index);
}

/**
 * Closes the viewer and forgets every image: every slide (current and neighbours) and
 * the filmstrip lose their `src`, so the webview can free the decoded pixels.
 * Called by Lock too, so no image stays on screen or in our DOM after locking.
 */
export function closeViewer() {
  stopSlideshow();
  const dialog = $("ss-dialog");
  if (dialog.open) dialog.close();
  // Stop the video and let the webview free its buffers (see video.js).
  releaseVideo();
  viewerEl.classList.remove("video-mode");
  v.token++;
  for (const slide of v.slides.values()) dropSlide(slide);
  v.slides.clear();
  v.cur = null;
  v.shown = null;
  resetDrag();
  $("filmstrip").replaceChildren();
  v.filmCache.clear();
  $("info-list").replaceChildren();
  $("viewer-name").textContent = "";
  $("viewer-counter").textContent = "";
  $("viewer-error").classList.add("hidden");
  $("viewer-spinner").classList.add("hidden");
  if (v.fullscreen) toggleFullscreen(false);
  const wasOpen = v.open;
  v.open = false;
  pauseVideoThumbs(false);
  v.list = [];
  viewerEl.classList.add("hidden");
  if (wasOpen) hooks.onClose();
}

export const viewerIsOpen = () => v.open;

/**
 * Is something playing right now: a slideshow that isn't paused, or a video
 * that isn't paused? Auto-lock asks this (see autolock.js): by default
 * playback does NOT keep the vault unlocked, but Settings can change that.
 */
export function playbackActive() {
  if (!v.open) return false;
  const timer = v.show ? v.show.timer : null;
  const slideshowRunning = timer !== null && (timer.state === "running" || timer.state === "waiting");
  return slideshowRunning || videoPlaying();
}

// ---- Loading and showing an image -----------------------------------------

function current() {
  return v.list[v.index] ?? null;
}

/** Shows `v.list[index]`, from a ready slide at once or when it has loaded. */
function showImage(index) {
  if (!v.list.length) return;
  const before = v.index;
  v.index = clamp(index, 0, v.list.length - 1);
  if (v.index !== before) v.dir = v.index > before ? 1 : -1;
  const entry = current();
  v.token++;

  updateLabels();
  $("viewer-error").classList.add("hidden");
  $("viewer-spinner").classList.remove("hidden");
  v.failed = false;

  if (entry.kind === "video") return showVideoEntry(entry);
  // Coming from a video: stop it and free it before showing the image.
  if (videoActive()) releaseVideo();
  viewerEl.classList.remove("video-mode");

  v.cur = v.slides.get(entry.id) ?? makeSlide(entry.id);
  refreshSlides(v.cur.state !== "loading");
  if (v.cur.state === "ready") onLoaded(v.cur);
  else if (v.cur.state === "failed") onFailed(entry);
  // Still loading: settleSlide() finishes the job (neighbours wait for it,
  // so the picture you asked for is never queued behind them).

  if (!v.show) renderFilmstrip();
}

/** A video in the list: hide the pictures and let video.js play it. */
function showVideoEntry(entry) {
  viewerEl.classList.add("video-mode");
  v.cur = null;
  if (v.shown) v.shown.img.classList.remove("shown");
  v.shown = null;
  v.natural = { w: 0, h: 0 };
  v.rotation = 0;
  refreshSlides(true); // neighbouring pictures load meanwhile
  renderFilmstrip(); // hidden in video mode, but up to date when we leave it
  renderInfo();
  showVideo(entry);
  wake();
}

/** A new slide: an <img> that starts loading `id` at once. */
function makeSlide(id) {
  const img = document.createElement("img");
  img.className = "layer";
  img.alt = "";
  img.draggable = false;
  img.decoding = "async";
  const slide = { id, img, state: "loading", at: -1 };
  img.onload = () => {
    // Decode off the main thread before the slide can be shown, so the
    // swap never stalls a frame (big phone photos take a while).
    const done = () => settleSlide(slide, "ready");
    if (typeof img.decode === "function") img.decode().then(done, done);
    else done();
  };
  img.onerror = () => settleSlide(slide, "failed");
  stage.insertBefore(img, player);
  img.src = fullUrl(id);
  v.slides.set(id, slide);
  return slide;
}

/** Forgets a slide: no source (the webview frees the pixels), out of the page. */
function dropSlide(slide) {
  slide.img.onload = slide.img.onerror = null;
  slide.img.removeAttribute("src");
  slide.img.remove();
}

/** A slide finished loading (or failed). */
function settleSlide(slide, state) {
  if (!v.open || v.slides.get(slide.id) !== slide || slide.state !== "loading") return;
  slide.state = state;
  if (slide === v.cur) {
    if (state === "ready") onLoaded(slide);
    else onFailed(current());
    refreshSlides(true); // now the neighbours may load
  } else {
    arrange();
  }
}

/**
 * Keeps the wanted slides (gallery.js wantedIndexes; in a slideshow: this
 * one and the playlist's next) and drops the rest. The slide on screen is
 * kept until its replacement is shown. `neighbours`: also start loading
 * missing neighbours (false while the current picture is still loading).
 */
function refreshSlides(neighbours) {
  const keep = new Map(); // id -> list index
  if (v.show) {
    const entry = current();
    if (entry && entry.kind === "image") keep.set(entry.id, v.index);
    const next = v.show.playlist.sequence[v.show.playlist.pos + 1];
    if (next && next.kind === "image") keep.set(next.id, -1);
  } else {
    for (const i of wantedIndexes(v.list.length, (i) => v.list[i].kind, v.index, v.dir)) {
      keep.set(v.list[i].id, i);
    }
  }
  for (const [id, slide] of v.slides) {
    if (keep.has(id) || slide === v.cur) continue;
    if (slide === v.shown) {
      slide.at = -1; // stays on screen until the next picture is ready
      continue;
    }
    dropSlide(slide);
    v.slides.delete(id);
  }
  for (const [id, at] of keep) {
    let slide = v.slides.get(id);
    if (!slide && neighbours) slide = makeSlide(id);
    if (slide) slide.at = at;
  }
  arrange();
}

/** The width of one step in the carousel (the stage plus a small gap). */
const slideWidth = () => stageSize().sw + SLIDE_GAP_PX;

/**
 * Puts every slide in its place. The current one is in the middle; outside
 * a slideshow its loaded neighbours wait one width to the left or right
 * (`--slide`), at their own "fit" size, so a drag brings them in. In a
 * slideshow everything stays in the middle and crossfades.
 */
function arrange() {
  stage.style.setProperty("--slide-w", `${slideWidth()}px`);
  for (const slide of v.slides.values()) {
    const img = slide.img;
    if (slide === v.cur) {
      img.classList.remove("neighbor");
      img.style.setProperty("--slide", "0");
      continue;
    }
    if (v.show || slide.at < 0) {
      // A slideshow's next picture, or the old picture still on screen.
      img.classList.remove("neighbor");
      img.style.setProperty("--slide", "0");
      continue;
    }
    if (slide === v.shown) {
      img.classList.remove("shown");
      v.shown = null;
    }
    img.style.setProperty("--slide", String(clamp(slide.at - v.index, -2, 2)));
    img.classList.toggle("neighbor", slide.state === "ready");
    if (slide.state === "ready") fitNeighbour(slide);
  }
}

/** A neighbour shows whole ("fit"), unturned, like the picture will. */
function fitNeighbour(slide) {
  const img = slide.img;
  const w = img.naturalWidth;
  const h = img.naturalHeight;
  const { sw, sh } = stageSize();
  const scale = w && h ? Math.min(sw / w, sh / h, 1) : 1;
  img.style.setProperty("--tx", "0px");
  img.style.setProperty("--ty", "0px");
  img.style.setProperty("--s", String(scale));
  img.style.setProperty("--r", "0deg");
}

function onLoaded(slide) {
  const old = v.shown;
  const target = slide.img;
  v.natural = { w: target.naturalWidth, h: target.naturalHeight };
  v.rotation = 0; // rotation is per viewing, not saved
  setMode(v.show ? v.settings.fit : "fit");

  // Crossfade only during a slideshow; normal browsing should feel instant.
  // If the system asks for reduced motion, there is no fade at all
  // (motion.js); the saved setting itself stays as it is.
  const fade = effectiveFadeMs({
    inSlideshow: Boolean(v.show),
    transition: v.settings.transition,
    transitionMs: v.settings.transitionMs,
    reduced: prefersReducedMotion(),
  });
  stage.style.setProperty("--fade", `${fade}ms`);
  target.classList.remove("neighbor");
  target.classList.add("shown");
  v.shown = slide;
  if (old && old !== slide) {
    old.img.classList.remove("shown");
    // After the fade, let go of the old picture unless it is still wanted.
    const token = v.token;
    setTimeout(() => {
      if (v.open && token === v.token) refreshSlides(false);
    }, fade + 50);
  }

  $("viewer-spinner").classList.add("hidden");
  renderInfo();
  if (v.show) v.show.timer.shown(performance.now());
}

function onFailed(entry) {
  $("viewer-spinner").classList.add("hidden");
  if (v.show) {
    // In a slideshow a broken image is skipped (and never tried again).
    v.show.playlist.markFailed(entry.id);
    advanceSlideshow();
    return;
  }
  v.failed = true;
  v.natural = { w: 0, h: 0 };
  for (const slide of v.slides.values()) slide.img.classList.remove("shown"); // no stale picture
  v.shown = null;
  $("viewer-error-title").textContent = "This image couldn't be shown.";
  $("viewer-error-detail").textContent =
    "It may be damaged, larger than 100 MiB, or in a format this window can't display.";
  $("viewer-error").classList.remove("hidden");
  renderInfo();
}

function updateLabels() {
  const entry = current();
  const counter = v.show
    ? `${v.show.playlist.position} / ${v.show.playlist.length}`
    : `${v.index + 1} / ${v.list.length}`;
  $("viewer-counter").textContent = counter;
  $("ss-counter").textContent = counter;
  $("viewer-name").textContent = entry.base; // textContent: names are untrusted
  $("viewer-name").title = entry.name;
  $("v-prev").disabled = !v.show && v.index === 0;
  $("v-next").disabled = !v.show && v.index === v.list.length - 1;
  if (v.show) {
    const mode = v.settings.caption;
    $("ss-caption").textContent =
      mode === "name" ? entry.base : mode === "path" ? entry.dir || "Top level" : "";
    $("ss-caption").classList.toggle("hidden", mode === "none");
  }
}

// ---- Navigation ----------------------------------------------------------------

function go(delta) {
  if (v.show) return slideshowStep(delta);
  const next = v.index + delta;
  if (next >= 0 && next < v.list.length) showImage(next);
}

function goTo(index) {
  if (v.show) return;
  showImage(index);
}

// ---- Zoom, pan, rotate -----------------------------------------------------------

/** Width/height of the image as displayed (swapped when turned 90°). */
function rotatedSize() {
  const sideways = v.rotation % 180 !== 0;
  return sideways ? { w: v.natural.h, h: v.natural.w } : { w: v.natural.w, h: v.natural.h };
}

function stageSize() {
  return { sw: stage.clientWidth || 1, sh: stage.clientHeight || 1 };
}

function scaleFor(mode) {
  const { w, h } = rotatedSize();
  if (!w || !h) return 1;
  const { sw, sh } = stageSize();
  if (mode === "actual") return 1;
  if (mode === "fill") return Math.max(sw / w, sh / h);
  return Math.min(sw / w, sh / h, 1); // "fit": never enlarge small images
}

function setMode(mode) {
  v.mode = mode;
  v.scale = scaleFor(mode);
  v.tx = 0;
  v.ty = 0;
  apply();
}

/**
 * Zooms by `factor` keeping the point (px, py) (relative to the stage centre)
 * fixed on screen, so the spot under the mouse stays under the mouse.
 */
function zoomBy(factor, px = 0, py = 0) {
  if (v.failed || !v.natural.w) return;
  const minScale = Math.min(MIN_SCALE, scaleFor("fit"));
  const next = clamp(v.scale * factor, minScale, MAX_SCALE);
  const k = next / v.scale;
  v.tx = px - (px - v.tx) * k;
  v.ty = py - (py - v.ty) * k;
  v.scale = next;
  v.mode = "custom";
  apply();
}

/** Keeps the image from being dragged completely off screen. */
function clampPan() {
  const { w, h } = rotatedSize();
  const { sw, sh } = stageSize();
  const maxX = Math.max(0, (w * v.scale - sw) / 2);
  const maxY = Math.max(0, (h * v.scale - sh) / 2);
  v.tx = clamp(v.tx, -maxX, maxX);
  v.ty = clamp(v.ty, -maxY, maxY);
  return maxX > 0 || maxY > 0;
}

/**
 * Pushes the zoom/pan/rotation to the visible layer. We set CSS custom
 * properties (variables) and the stylesheet builds the transform from them.
 * Setting properties from JS is allowed by our CSP; inline style="" in HTML
 * is not.
 */
function apply() {
  const canPan = clampPan();
  const img = v.cur?.img;
  if (img) {
    img.style.setProperty("--tx", `${v.tx}px`);
    img.style.setProperty("--ty", `${v.ty}px`);
    img.style.setProperty("--s", String(v.scale));
    img.style.setProperty("--r", `${v.rotation}deg`);
  }
  stage.classList.toggle("can-pan", canPan);
  $("v-zoom-level").textContent = `${Math.round(v.scale * 100)}%`;
  for (const [id, mode] of [["v-fit", "fit"], ["v-actual", "actual"], ["v-fill", "fill"]]) {
    $(id).classList.toggle("active", v.mode === mode);
    // aria-pressed: screen readers hear which fit mode is on, not just see it.
    $(id).setAttribute("aria-pressed", String(v.mode === mode));
  }
}

function rotate(delta) {
  v.rotation = (v.rotation + delta + 360) % 360;
  if (v.mode === "custom") apply();
  else setMode(v.mode);
  renderInfo();
}

/** Mouse position relative to the stage centre. */
function fromCentre(event) {
  const rect = stage.getBoundingClientRect();
  return [event.clientX - rect.left - rect.width / 2, event.clientY - rect.top - rect.height / 2];
}

stage.addEventListener(
  "wheel",
  (event) => {
    event.preventDefault(); // don't scroll the page behind
    // Trackpad pinch arrives as a wheel event with ctrlKey set and small
    // deltas, so it gets a smooth factor; a mouse wheel zooms in steps.
    const factor = event.ctrlKey
      ? Math.exp(-event.deltaY * 0.01)
      : event.deltaY < 0
        ? 1.15
        : 1 / 1.15;
    zoomBy(factor, ...fromCentre(event));
    wake();
  },
  { passive: false }, // needed so preventDefault() works for wheel events
);

stage.addEventListener("dblclick", (event) => {
  // Android: a double TAP is handled below (gestures.js); ignore the
  // dblclick a touch screen may send after it.
  if (isAndroid() && event.timeStamp - lastTouchAt < 1000) return;
  if (v.mode === "actual") setMode("fit");
  else {
    zoomBy(1 / v.scale, ...fromCentre(event)); // to 100% around the cursor
    v.mode = "actual";
    apply();
  }
});

// Dragging to pan. Pointer events cover mouse, pen and touch in one API;
// "capture" keeps the events coming even if the pointer leaves the stage.
stage.addEventListener("pointerdown", (event) => {
  if (event.button !== 0 || !stage.classList.contains("can-pan")) return;
  v.drag = { x: event.clientX, y: event.clientY, tx: v.tx, ty: v.ty };
  stage.setPointerCapture(event.pointerId);
  stage.classList.add("dragging");
});
stage.addEventListener("pointermove", (event) => {
  if (!v.drag) return;
  v.tx = v.drag.tx + (event.clientX - v.drag.x);
  v.ty = v.drag.ty + (event.clientY - v.drag.y);
  apply();
});
const endDrag = () => {
  v.drag = null;
  stage.classList.remove("dragging");
};
stage.addEventListener("pointerup", endDrag);
stage.addEventListener("pointercancel", endDrag);

// Android: the picture follows a finger sideways and glides to the next /
// previous one (only when the image isn't zoomed in, where a drag pans),
// and pinch with two fingers to zoom. The ‹ › buttons and − + still work
// too. Phone gestures (gestures.js, gallery.js, docs/MOBILE-UI.md): a tap
// shows or hides the bars, a double tap zooms in there (or back to fit; on
// a video it skips back / forward), a drag or swipe down closes.
const touches = new Map(); // pointerId -> { x, y }
let swipe = null; // { x, y, t, axis } where a one-finger drag started
let pinch = 0; // the finger distance at the last pinch step (0 = none)
let press = null; // { x, y, t } where a one-finger touch started (tap, swipe down)
let lastTap = null; // { x, y, t } the last tap, for a double tap
let tapTimer = 0; // a single tap waits DOUBLE_TAP_MS for a second one
let lastTouchAt = -Infinity; // when a finger last lifted (event time)
let settleTimer = 0;
const touchPoint = (e) => ({ x: e.clientX, y: e.clientY });
const canStep = (delta) => v.index + delta >= 0 && v.index + delta < v.list.length;
// The picture itself follows the finger only outside a slideshow and for
// pictures; a video still changes on a swipe, it just doesn't slide.
const followsFinger = () => !v.show && v.cur !== null;

/** Moves every slide by (x, y) px with the finger, and fades the backdrop on a drag down. */
function setDrag(x, y) {
  stage.style.setProperty("--drag", `${x}px`);
  stage.style.setProperty("--drag-y", `${y}px`);
  viewerEl.style.setProperty("--backdrop", String(backdropFor(y, stageSize().sh)));
}

/** Back to rest at once (no glide). */
function resetDrag() {
  clearTimeout(settleTimer);
  stage.classList.remove("settling");
  setDrag(0, 0);
}

/** Glides from where the finger left the slides back to rest. */
function glideHome() {
  void stage.offsetWidth; // apply the start position first, so the change animates
  stage.classList.add("settling");
  setDrag(0, 0);
  clearTimeout(settleTimer);
  settleTimer = setTimeout(() => stage.classList.remove("settling"), SETTLE_MS + 50);
}

/**
 * The finger let go after moving the slides by `offset` px: step to the
 * neighbour at once (so the counter and the next preload don't wait), then
 * glide it from where it was on screen into the middle.
 */
function slideTo(step, offset) {
  if (!followsFinger() || !canStep(step)) {
    resetDrag();
    go(step);
    return;
  }
  go(step);
  setDrag(offset + step * slideWidth(), 0);
  glideHome();
}

stage.addEventListener("pointerdown", (event) => {
  if (!isAndroid() || event.pointerType !== "touch") return;
  touches.set(event.pointerId, touchPoint(event));
  if (touches.size === 1) {
    press = { ...touchPoint(event), t: event.timeStamp };
    swipe = stage.classList.contains("can-pan") ? null : { ...touchPoint(event), t: event.timeStamp, axis: null };
    if (swipe) resetDrag(); // a new touch ends a glide at once
  } else if (touches.size === 2) {
    // Two fingers: a pinch, not a pan or a swipe.
    endDrag();
    resetDrag();
    swipe = null;
    press = null;
    const [a, b] = [...touches.values()];
    pinch = distance(a, b);
  }
});
stage.addEventListener("pointermove", (event) => {
  if (!touches.has(event.pointerId)) return;
  touches.set(event.pointerId, touchPoint(event));
  if (touches.size === 1 && swipe) {
    const dx = event.clientX - swipe.x;
    const dy = event.clientY - swipe.y;
    swipe.axis ??= dragAxis(dx, dy);
    if (!followsFinger()) return;
    if (swipe.axis === "x") setDrag(dragOffset(dx, canStep(-1), canStep(1)), 0);
    else if (swipe.axis === "y") setDrag(0, Math.max(0, dy));
  } else if (touches.size === 2 && pinch) {
    const [a, b] = [...touches.values()];
    const now = distance(a, b);
    const rect = stage.getBoundingClientRect();
    const mid = [(a.x + b.x) / 2 - rect.left - rect.width / 2, (a.y + b.y) / 2 - rect.top - rect.height / 2];
    zoomBy(pinchFactor(pinch, now), ...mid);
    pinch = now;
  }
});
const endTouch = (event) => {
  if (!touches.has(event.pointerId)) return;
  touches.delete(event.pointerId);
  if (touches.size < 2) pinch = 0;
  if (touches.size === 0 && event.type === "pointerup") {
    lastTouchAt = event.timeStamp;
    const end = { ...touchPoint(event), t: event.timeStamp };
    let step = 0;
    let close = false;
    let offset = 0;
    if (swipe) {
      const dx = end.x - swipe.x;
      const dy = end.y - swipe.y;
      const ms = end.t - swipe.t;
      const axis = swipe.axis ?? dragAxis(dx, dy);
      const { sw, sh } = stageSize();
      if (axis === "x") {
        step = followsFinger() ? settleStep(dx, dy, ms, sw) : swipeStep(dx, dy, ms);
        offset = dragOffset(dx, canStep(-1), canStep(1));
      } else if (axis === "y") {
        close = isSwipeDown(dx, dy, ms) || (followsFinger() && dragClosed(dy, sh));
      }
    }
    if (step && (v.show || canStep(step))) slideTo(step, offset);
    else if (close) {
      resetDrag();
      closeViewer();
    } else {
      if (swipe && followsFinger()) glideHome();
      if (isTap(press, end)) onTap(end);
    }
  } else if (touches.size === 0 && swipe) {
    glideHome(); // the system took the touch (pointercancel)
  }
  if (touches.size === 0) {
    swipe = null;
    press = null;
  }
};

/** A tap on the picture: bars on/off, or (the second of two) zoom. */
function onTap(at) {
  clearTimeout(tapTimer);
  if (isDoubleTap(lastTap, at)) {
    lastTap = null;
    doubleTapZoom(at);
    return;
  }
  lastTap = at;
  tapTimer = setTimeout(() => {
    lastTap = null;
    toggleChrome();
  }, DOUBLE_TAP_MS);
}

function doubleTapZoom(at) {
  if (videoActive()) {
    // A video: the left half skips back, the right half forward.
    const rect = stage.getBoundingClientRect();
    const delta = at.x < rect.left + rect.width / 2 ? -VIDEO_TAP_SEEK : VIDEO_TAP_SEEK;
    if (videoSeek(delta)) notice(delta < 0 ? `−${VIDEO_TAP_SEEK} s` : `+${VIDEO_TAP_SEEK} s`, 700);
    return;
  }
  if (v.failed || !v.natural.w) return;
  const fit = scaleFor("fit");
  const target = doubleTapScale(v.scale, fit);
  if (target === fit) setMode("fit");
  else zoomBy(target / v.scale, ...fromCentre({ clientX: at.x, clientY: at.y }));
}

/** Shows the bars (they hide again after a while) or hides them now. */
function toggleChrome() {
  if (!v.open) return;
  if (viewerEl.classList.contains("idle")) wake();
  else {
    clearTimeout(v.idleTimer);
    viewerEl.classList.add("idle");
  }
}
stage.addEventListener("pointerup", endTouch);
stage.addEventListener("pointercancel", endTouch);

window.addEventListener("resize", () => {
  if (!v.open) return;
  arrange();
  if (v.mode === "custom") apply();
  else setMode(v.mode);
});

// ---- Fullscreen, info panel, auto-hiding chrome ----------------------------------

async function toggleFullscreen(on = !v.fullscreen) {
  if (await setFullscreen(on)) v.fullscreen = on;
  // Two fullscreen buttons (viewer bar + slideshow controls) share one state.
  $("v-fullscreen").classList.toggle("active", v.fullscreen);
  $("ss-fullscreen").classList.toggle("active", v.fullscreen);
}

function toggleInfo() {
  v.info = !v.info;
  $("info-panel").classList.toggle("hidden", !v.info);
  $("v-info").classList.toggle("active", v.info);
  renderInfo();
}

function renderInfo() {
  const list = $("info-list");
  list.replaceChildren();
  const entry = current();
  if (!v.info || !entry) return;
  const ext = extensionOf(entry.base);
  let dims = v.natural.w ? `${v.natural.w} × ${v.natural.h} px` : v.failed ? "unavailable" : "…";
  const video = entry.kind === "video" && videoActive() ? videoInfo() : null;
  if (video) dims = video.width ? `${video.width} × ${video.height} px` : "…";
  const rows = [
    ["Name", entry.base],
    ["Folder", entry.dir || "(top level)"],
    ["Size", `${formatSize(entry.size)} (${entry.size.toLocaleString()} bytes)`],
    ["Dimensions", dims],
    ["Type", ext ? ext.toUpperCase() : "unknown"],
    ["Kind", entry.kind],
    ["Position", `${v.index + 1} of ${v.list.length}`],
  ];
  if (video) rows.splice(4, 0, ["Duration", Number.isFinite(video.duration) ? formatTime(video.duration) : "…"]);
  if (v.rotation) rows.push(["Rotation", `${v.rotation}° (view only)`]);
  for (const [label, value] of rows) {
    list.append(el("dt", "", label), el("dd", "", value)); // textContent: safe
  }
}

/** Shows the toolbars and cursor, and schedules hiding them again. */
function wake() {
  viewerEl.classList.remove("idle");
  clearTimeout(v.idleTimer);
  v.idleTimer = setTimeout(() => {
    // A paused video keeps its controls on screen, like other players.
    if (v.open && !v.overChrome && !$("ss-dialog").open && !videoPaused()) viewerEl.classList.add("idle");
  }, IDLE_MS);
}

// A finger on the picture itself doesn't wake the bars: there a tap
// toggles them (Android, onTap above).
const wakeUnlessTouch = (event) => {
  if (isAndroid() && event.pointerType === "touch" && stage.contains(event.target)) return;
  wake();
};
viewerEl.addEventListener("pointermove", wakeUnlessTouch);
viewerEl.addEventListener("pointerdown", wakeUnlessTouch);
for (const node of viewerEl.querySelectorAll(".chrome, .info-panel")) {
  node.addEventListener("pointerenter", () => (v.overChrome = true));
  node.addEventListener("pointerleave", () => (v.overChrome = false));
}
// After clicking a toolbar button, give focus back to the viewer so that
// Space/Enter don't "click" the same button again.
viewerEl.addEventListener("click", (event) => {
  if (event.target instanceof HTMLButtonElement) viewerEl.focus({ preventScroll: true });
});

// ---- Filmstrip -----------------------------------------------------------------

/**
 * A strip of thumbnails around the current image. Only a window of
 * ±FILMSTRIP_RADIUS items is in the DOM, so a folder with 10,000 photos stays
 * fast. Buttons are reused between renders, so their thumbnails don't reload.
 */
function renderFilmstrip() {
  const strip = $("filmstrip");
  // The phone layout has no filmstrip (mobile.css): don't build it, or
  // its thumbnails would ask Rust for work nobody sees.
  if (isAndroid()) {
    if (strip.childElementCount) strip.replaceChildren();
    v.filmCache.clear();
    return;
  }
  const start = Math.max(0, v.index - FILMSTRIP_RADIUS);
  const end = Math.min(v.list.length, v.index + FILMSTRIP_RADIUS + 1);
  const keep = new Map();
  const buttons = [];
  for (let i = start; i < end; i++) {
    const entry = v.list[i];
    let button = v.filmCache.get(entry.id);
    if (!button && entry.kind === "video") {
      // Videos have no thumbnail (yet): a play symbol, and no request at all.
      button = el("button", "film video-film");
      button.title = entry.base;
      button.append(el("span", "film-video", "▶\uFE0E"));
    }
    if (!button) {
      button = el("button", "film");
      button.title = entry.base;
      const img = el("img");
      img.alt = "";
      img.loading = "lazy";
      img.draggable = false;
      img.addEventListener("error", () => {
        img.removeAttribute("src");
        button.classList.add("no-thumb"); // grey tile instead of a broken icon
      });
      img.src = thumbUrl(entry.id);
      button.append(img);
    }
    button.onclick = () => goTo(i); // index can change between renders
    button.classList.toggle("current", i === v.index);
    keep.set(entry.id, button);
    buttons.push(button);
  }
  v.filmCache = keep;
  strip.replaceChildren(...buttons);
  const cur = buttons[v.index - start];
  if (cur) strip.scrollLeft = cur.offsetLeft - (strip.clientWidth - cur.offsetWidth) / 2;
}

// ---- Slideshow -------------------------------------------------------------------

/**
 * Starts a slideshow over `items` (entries, already in path order).
 * `startId`: the image to begin with (null = the first one).
 * `source`: rebuilds the item list if the "recursive" setting changes mid-show.
 */
export function startSlideshow(items, startId = null, source = null) {
  if (!items.length) {
    if (v.open) notice("There are no images to show here.");
    return false;
  }
  stopSlideshow();
  const s = v.settings;
  const playlist = new Playlist(items, { order: s.order, loop: s.loop, startId });
  const timer = new SlideTimer(s.interval * 1000);
  v.show = {
    playlist,
    timer,
    source,
    pausedByBlur: false,
    pausedBySettings: false,
    tick: setInterval(tick, 100),
  };
  v.list = playlist.items;
  timer.start();
  if (!v.open) {
    v.open = true;
    pauseVideoThumbs(true);
    viewerEl.classList.remove("hidden");
    viewerEl.focus({ preventScroll: true });
  }
  viewerEl.classList.add("slideshow");
  $("ss-controls").classList.remove("hidden");
  $("filmstrip").classList.add("hidden");
  updateSlideshowControls();
  wake();
  showEntry(playlist.current());
  return true;
}

function showEntry(entry) {
  showImage(v.list.indexOf(entry));
}

export function stopSlideshow() {
  if (!v.show) return;
  clearInterval(v.show.tick);
  v.show = null;
  viewerEl.classList.remove("slideshow");
  for (const id of ["ss-controls", "ss-caption", "ss-timer"]) $(id).classList.add("hidden");
  $("filmstrip").classList.remove("hidden");
  if (v.open && v.list.length) {
    updateLabels();
    renderFilmstrip();
  }
}

/** Runs 10 times a second: moves the timer bar and changes slides when due. */
function tick() {
  const show = v.show;
  if (!show) return;
  const now = performance.now();
  $("ss-timer-fill").style.setProperty("--p", String(show.timer.progress(now)));
  if (show.timer.due(now)) advanceSlideshow();
}

function advanceSlideshow() {
  const show = v.show;
  if (!show) return;
  show.timer.wait();
  const next = show.playlist.next();
  if (next) showEntry(next);
  else endSlideshow();
}

function endSlideshow() {
  const show = v.show;
  show.timer.stop();
  updateSlideshowControls();
  notice(show.playlist.hasPlayable() ? "End of slideshow" : "None of these images could be shown.", 4000);
}

/** Manual next/previous while a slideshow runs. */
function slideshowStep(delta) {
  const show = v.show;
  const now = performance.now();
  if (show.playlist.ended && delta > 0) return;
  if (v.settings.pauseOnNavigate) show.timer.pause(now);
  else if (show.timer.state === "stopped") show.timer.start();
  show.timer.wait();
  const entry = delta > 0 ? show.playlist.next() : show.playlist.prev();
  if (entry) showEntry(entry);
  else endSlideshow();
  updateSlideshowControls();
}

function togglePlay() {
  const show = v.show;
  if (!show) return startFromViewer();
  const now = performance.now();
  if (show.playlist.ended || show.timer.state === "stopped") {
    // Play again from the start after the end.
    startSlideshow(show.playlist.items, null, show.source);
    return;
  }
  if (show.timer.state === "paused") {
    show.timer.resume(now);
    notice("Playing", 900);
  } else {
    show.timer.pause(now);
    notice("Paused", 900);
  }
  updateSlideshowControls();
}

function updateSlideshowControls() {
  const show = v.show;
  if (!show) return;
  const playing = show.timer.playing;
  // "\uFE0E" asks for the plain text glyph instead of a colour emoji.
  $("ss-toggle").textContent = playing ? "❚❚" : "▶\uFE0E";
  $("ss-toggle").title = playing ? "Pause (Space)" : "Play (Space)";
  // The glyph alone ("❚❚") means nothing to a screen reader: name it too.
  $("ss-toggle").setAttribute("aria-label", playing ? "Pause" : "Play");
  $("ss-speed").textContent = `${v.settings.interval} s`;
  // The shuffle button mirrors the "Order" setting, so the two never disagree.
  const shuffled = v.settings.order === "shuffle";
  $("ss-shuffle").classList.toggle("active", shuffled);
  $("ss-shuffle").setAttribute("aria-pressed", String(shuffled));
  $("ss-timer").classList.toggle("hidden", !v.settings.showProgress);
  $("ss-caption").classList.toggle("hidden", v.settings.caption === "none");
}

function toggleShuffle() {
  const order = v.settings.order === "shuffle" ? "sequential" : "shuffle";
  saveSettings({ ...v.settings, order });
}

function changeSpeed(direction) {
  const interval = stepInterval(v.settings.interval, direction);
  saveSettings({ ...v.settings, interval });
  notice(`${interval} s per image`, 900);
}

/** Started with Space or the ▶ button inside the viewer. */
function startFromViewer() {
  const entry = current();
  // The viewer's list may contain videos; a slideshow is images only.
  const plain = v.list.filter((e) => e.kind === "image");
  const source = (recursive) => (recursive ? hooks.recursiveImages() : plain);
  const items = source(v.settings.recursive);
  const startId = v.settings.startFrom === "current" && entry ? entry.id : null;
  // `v.list` is replaced by the playlist, so `plain` (remembered above) is
  // used for rebuilding when "recursive" is switched off mid-show.
  startSlideshow(items, startId, (recursive) => (recursive ? hooks.recursiveImages() : plain));
}

function notice(text, ms = 2500) {
  const box = $("ss-notice");
  box.textContent = text;
  box.classList.remove("hidden");
  clearTimeout(notice.timer);
  notice.timer = setTimeout(() => box.classList.add("hidden"), ms);
}

window.addEventListener("blur", () => {
  const show = v.show;
  if (show && v.settings.pauseOnBlur && show.timer.playing) {
    show.timer.pause(performance.now());
    show.pausedByBlur = true;
    updateSlideshowControls();
  }
});
window.addEventListener("focus", () => {
  const show = v.show;
  if (show && show.pausedByBlur) {
    show.pausedByBlur = false;
    show.timer.resume(performance.now());
    updateSlideshowControls();
  }
});

// ---- Settings ------------------------------------------------------------------

/** Validates, stores and applies new settings (also mid-slideshow). */
function saveSettings(next) {
  const old = v.settings;
  v.settings = validateSettings(next);
  saveJson(SETTINGS_KEY, v.settings);
  const show = v.show;
  if (!show) return;
  show.timer.setInterval(v.settings.interval * 1000);
  if (old.fit !== v.settings.fit) setMode(v.settings.fit);
  const orderChanged =
    old.order !== v.settings.order || old.loop !== v.settings.loop || old.recursive !== v.settings.recursive;
  if (orderChanged) {
    // Rebuild the playlist, carrying on from the image on screen.
    const items = show.source ? show.source(v.settings.recursive) : show.playlist.items;
    const cur = current();
    if (items.length) {
      show.playlist = new Playlist(items, { order: v.settings.order, loop: v.settings.loop, startId: cur?.id });
      v.list = show.playlist.items;
      v.index = Math.max(0, v.list.indexOf(show.playlist.current()));
      if (cur && show.playlist.current()?.id !== cur.id) showEntry(show.playlist.current());
    }
  }
  updateLabels();
  updateSlideshowControls();
}

function fillForm(s) {
  $("ss-interval").value = String(s.interval);
  $("ss-recursive").checked = s.recursive;
  $("ss-start").value = s.startFrom;
  $("ss-order").value = s.order;
  $("ss-loop").checked = s.loop;
  $("ss-transition").value = s.transition;
  // The setting is in milliseconds; the slider shows seconds (motion.js).
  $("ss-fade").value = String(msToSeconds(s.transitionMs));
  updateFadeControls();
  $("ss-fit").value = s.fit;
  $("ss-caption-mode").value = s.caption;
  $("ss-show-progress").checked = s.showProgress;
  $("ss-pause-blur").checked = s.pauseOnBlur;
  $("ss-pause-nav").checked = s.pauseOnNavigate;
}

function readForm() {
  return {
    interval: $("ss-interval").value,
    recursive: $("ss-recursive").checked,
    startFrom: $("ss-start").value,
    order: $("ss-order").value,
    loop: $("ss-loop").checked,
    transition: $("ss-transition").value,
    transitionMs: secondsToMs($("ss-fade").value),
    fit: $("ss-fit").value,
    caption: $("ss-caption-mode").value,
    showProgress: $("ss-show-progress").checked,
    pauseOnBlur: $("ss-pause-blur").checked,
    pauseOnNavigate: $("ss-pause-nav").checked,
  };
}

export function openSettings() {
  const show = v.show;
  if (show && show.timer.state === "running") {
    show.timer.pause(performance.now());
    show.pausedBySettings = true;
    updateSlideshowControls();
  }
  fillForm(v.settings);
  $("ss-dialog").showModal();
}

/**
 * Keeps the "Fade length" slider in step with the form: its readout
 * ("0.6 s" / "Off"), disabled while the transition is "None", and a note
 * when the system's reduced-motion setting switches the fade off anyway.
 */
function updateFadeControls() {
  const none = $("ss-transition").value !== "crossfade";
  $("ss-fade").disabled = none;
  const label = formatFade($("ss-fade").value);
  $("ss-fade-out").textContent = label;
  // aria-valuetext makes screen readers say "0.6 s" instead of "0.6".
  $("ss-fade").setAttribute("aria-valuetext", label);
  $("ss-motion-note").classList.toggle("hidden", !prefersReducedMotion());
}
$("ss-fade").addEventListener("input", updateFadeControls);
$("ss-transition").addEventListener("change", updateFadeControls);

// Quick interval buttons ("2 s", "3 s", ...).
for (const seconds of PRESETS) {
  const button = el("button", "small", `${seconds}s`);
  button.type = "button";
  button.addEventListener("click", () => ($("ss-interval").value = String(seconds)));
  $("ss-presets").append(button);
}
$("ss-form").addEventListener("submit", () => saveSettings(readForm())); // method=dialog closes it
$("ss-cancel").addEventListener("click", () => $("ss-dialog").close());
$("ss-reset").addEventListener("click", () => fillForm(DEFAULT_SETTINGS));
$("ss-dialog").addEventListener("close", () => {
  const show = v.show;
  if (show && show.pausedBySettings) {
    show.pausedBySettings = false;
    show.timer.resume(performance.now());
    updateSlideshowControls();
  }
  viewerEl.focus({ preventScroll: true });
});

/** The current settings (read by the browser's Slideshow button). */
export const slideshowSettings = () => v.settings;

// ---- Buttons and keys ---------------------------------------------------------------

export function initViewer(newHooks) {
  hooks = { ...hooks, ...newHooks };
}

initVideo({
  loading: (on) => $("viewer-spinner").classList.toggle("hidden", !on),
  error: ({ title, detail }) => {
    $("viewer-spinner").classList.add("hidden");
    $("viewer-error-title").textContent = title;
    $("viewer-error-detail").textContent = detail;
    $("viewer-error").classList.remove("hidden");
    renderInfo();
  },
  ready: () => {
    $("viewer-error").classList.add("hidden");
    renderInfo();
  },
  wake: () => wake(),
});

const click = (id, action) => $(id).addEventListener("click", action);
click("v-prev", () => go(-1));
click("v-next", () => go(+1));
click("v-zoom-in", () => zoomBy(ZOOM_STEP));
click("v-zoom-out", () => zoomBy(1 / ZOOM_STEP));
click("v-fit", () => setMode("fit"));
click("v-actual", () => setMode("actual"));
click("v-fill", () => setMode("fill"));
click("v-rot-left", () => rotate(-90));
click("v-rot-right", () => rotate(90));
click("v-info", () => toggleInfo());
click("v-play", () => togglePlay());
click("v-settings", () => openSettings());
click("v-fullscreen", () => toggleFullscreen());
click("ss-fullscreen", () => toggleFullscreen());
click("v-close", () => closeViewer());
click("v-lock", () => hooks.lock());
click("ss-lock", () => hooks.lock()); // same Lock, reachable during a slideshow
click("ss-prev", () => go(-1));
click("ss-next", () => go(+1));
// Flipping shuffle mid-show rebuilds the playlist from the image on screen
// (saveSettings does that), so the slideshow carries on from where it is.
click("ss-shuffle", toggleShuffle);
click("ss-toggle", () => togglePlay());
click("ss-slower", () => changeSpeed(+1));
click("ss-faster", () => changeSpeed(-1));
click("ss-settings", () => openSettings());
click("ss-exit", () => stopSlideshow());

document.addEventListener("keydown", (event) => {
  if (!v.open || $("ss-dialog").open) return; // the dialog handles its own keys
  if (event.ctrlKey || event.metaKey || event.altKey) return; // leave shortcuts alone
  wake();
  // A video gets first go at the keys (Space, arrows = seek, J/K/L, M...).
  if (!v.show && videoKey(event)) return;
  const key = event.key;
  const handled = () => event.preventDefault();
  switch (key) {
    case "ArrowRight":
    case "PageDown":
      handled();
      return go(+1);
    case "ArrowLeft":
    case "PageUp":
      handled();
      return go(-1);
    case "Home":
      handled();
      return v.show ? null : goTo(0);
    case "End":
      handled();
      return v.show ? null : goTo(v.list.length - 1);
    case "+":
    case "=":
      handled();
      return zoomBy(ZOOM_STEP);
    case "-":
    case "_":
      handled();
      return zoomBy(1 / ZOOM_STEP);
    case "0":
      return setMode("fit");
    case "1":
      return setMode("actual");
    case "2":
      return setMode("fill");
    case "r":
      return rotate(90);
    case "R":
      return rotate(-90);
    case "f":
    case "F":
      return toggleFullscreen();
    case "s":
    case "S":
      if (!v.show) return; // shuffle only means something during a slideshow
      return toggleShuffle();
    case "i":
    case "I":
      return toggleInfo();
    case " ":
      handled();
      return togglePlay();
    case "Escape":
      handled();
      // One step at a time: leave fullscreen, then the slideshow, then the viewer.
      if (v.fullscreen) return toggleFullscreen(false);
      if (v.show) return stopSlideshow();
      return closeViewer();
  }
});
