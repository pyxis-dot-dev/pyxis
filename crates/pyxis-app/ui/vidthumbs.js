// Video thumbnails for the browser grid.
//
// Flow (nothing plaintext is written to disk):
//   1. Try `pyxis://thumb/<id>` first. If a sealed preview already exists
//      in the container, Rust serves it like an image thumb. A previously
//      saved all-black frame (an earlier WebKitGTK canvas grab) is spotted
//      after the <img> loads and remade.
//   2. On miss (or after a black cached thumb):
//      * Desktop: ask Rust (`generate_video_thumb`) to have the system
//        ffmpeg grab one JPEG from the decrypted loopback stream and seal
//        it. Webview canvas capture is not used: WebKitGTK often yields a
//        solid-black frame.
//      * Android: grab a frame with a hidden <video> + <canvas> and send
//        the bytes to Rust (`save_video_thumb`), which still works there.
//      All-black frames are never saved: we retry later timestamps, then
//      keep the ▶ tile so a later unlock can try again.
//   3. If ffmpeg is missing, or a codec can't be decoded, we keep the ▶
//      tile for this unlock only: the failure is remembered in memory.
//
// Concurrency is capped (one at a time) so a folder of videos doesn't spawn
// dozens of decoders. Lock cancels the queue and aborts the in-flight grab.

import { invoke, thumbUrl, videoUrl } from "./api.js";
import { isAndroid } from "./platform.js";
import { countDiag } from "./diag.js";

const MAX_SIDE = 320;
const JPEG_QUALITY = 0.85;
const MAX_SEEK_SEC = 30;
const CONCURRENCY = 1;
// HTMLMediaElement.HAVE_CURRENT_DATA: a frame is available to draw.
const HAVE_CURRENT_DATA = 2;
// A decoded "no picture yet" frame is typically solid 0. A dark scene almost
// always has some pixels brighter than this.
const BLACK_MAX_CHANNEL = 8;
// If fewer than this fraction of pixels are brighter, the frame is unused.
const BLACK_MIN_BRIGHT_FRACTION = 0.005;

/** ids that failed this unlock (unsupported codec, etc.). Session only. */
const failed = new Set();
/** id -> list of { img, art } waiting for a result. */
const waiters = new Map();
/** ids queued, in order. */
const queue = [];
const queued = new Set();
let running = 0;
let paused = false; // the viewer is open: no new grabs (see pauseVideoThumbs)
let generation = 0; // bumped on cancelAll / lock
let hiddenVideo = null;

/**
 * Puts a video card's art in motion: try the sealed thumb URL; on miss,
 * schedule a frame grab. `art` is the .card-art element.
 */
export function bindVideoThumb(entry, art) {
  if (!entry?.id || entry.kind !== "video") return;
  // Already know this one can't decode this unlock: keep the ▶ tile.
  if (failed.has(entry.id)) {
    showIcon(art);
    return;
  }
  const img = document.createElement("img");
  img.className = "thumb-img";
  img.alt = "";
  img.loading = "lazy";
  img.decoding = "async";
  img.draggable = false;
  // Needed so we can sample pixels of a loaded thumb (pyxis:// is another
  // origin). The protocol already echoes CORS for our page origin.
  img.crossOrigin = "anonymous";
  img.addEventListener("load", () => {
    // An earlier WebKitGTK grab could have sealed a solid-black JPEG.
    // Don't keep it: remake the frame instead of showing a black tile.
    // Skip the sample after a grab we just saved (same isNearlyBlack check
    // already passed) so a downsample mismatch can't enqueue forever.
    if (img.dataset.thumbOk !== "1" && imageLooksBlack(img)) {
      if (failed.has(entry.id)) {
        showIcon(art);
        return;
      }
      enqueue(entry, img, art);
      return;
    }
    img.dataset.thumbOk = "1";
    art.classList.add("loaded");
  });
  img.addEventListener("error", () => {
    // No sealed thumb yet (or it went bad): grab a frame, unless we already
    // failed this id or a reload right after saving still failed.
    if (failed.has(entry.id) || img.dataset.thumbOk === "1") {
      failed.add(entry.id);
      showIcon(art);
      return;
    }
    enqueue(entry, img, art);
  });
  // Caller appends the type badge after this returns.
  art.append(img);
  img.dataset.thumbSrc = thumbUrl(entry.id);
}

// ---- Deferred src: only load thumbs near the viewport --------------------------------

let thumbIo = null;

/** Drop the observer (the grid is about to be rebuilt). */
export function resetThumbWatch() {
  if (thumbIo) {
    thumbIo.disconnect();
    thumbIo = null;
  }
}

/** Stop watching the thumbnails inside `root` (a card leaving the page). */
export function unwatchThumbs(root) {
  if (!thumbIo || !root) return;
  for (const img of root.querySelectorAll("img.thumb-img")) thumbIo.unobserve(img);
}

/**
 * Assign each card's thumb URL only once it is near the file list's
 * viewport. Off-screen <img> elements then have no src, so a style or
 * attribute change that un-skips content-visibility cards cannot decode
 * every thumbnail (that was ~10ms per card on a phone).
 */
export function watchThumbs(root) {
  if (!root) return;
  const imgs = root.querySelectorAll("img.thumb-img[data-thumb-src]");
  if (imgs.length === 0) return;
  if (typeof IntersectionObserver !== "function") {
    for (const img of imgs) {
      if (!img.getAttribute("src")) {
        img.parentElement?.classList.add("loading");
        img.src = img.dataset.thumbSrc;
      }
    }
    return;
  }
  if (!thumbIo) {
    const scroller = document.getElementById("file-area");
    thumbIo = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        const img = entry.target;
        const url = img.dataset.thumbSrc;
        if (url && img.getAttribute("src") !== url) {
          img.parentElement?.classList.add("loading");
          img.src = url;
          countDiag("thumbs started"); // a burst here = many decodes at once
        }
        thumbIo.unobserve(img);
      }
    }, { root: scroller, rootMargin: "300px" });
  }
  for (const img of imgs) {
    if (img.getAttribute("src")) continue;
    thumbIo.observe(img);
  }
}

/** Forget every pending and in-flight grab. Call on Lock. */
export function cancelVideoThumbs() {
  generation += 1;
  queue.length = 0;
  queued.clear();
  waiters.clear();
  failed.clear();
  running = 0;
  teardownVideo();
}

/**
 * Holds new grabs while the viewer is open (`on`), so a background frame
 * grab (a hidden video, a canvas, a container write) never competes with
 * the picture you are swiping to. A grab already running finishes.
 */
export function pauseVideoThumbs(on) {
  paused = Boolean(on);
  if (!paused) pump();
}

/** Drop the session-only failure memory (e.g. after unlock). */
export function resetVideoThumbs() {
  cancelVideoThumbs();
}

// ---- Internals --------------------------------------------------------------

function showIcon(art) {
  art.classList.remove("loaded");
  art.classList.add("no-thumb");
  // Keep a ▶ so the card still looks like a video.
  const icon = document.createElement("span");
  icon.className = "video-icon";
  icon.textContent = "▶\uFE0E";
  // Preserve any type-badge the card already appended.
  const badge = art.querySelector(".type-badge");
  art.replaceChildren(icon);
  if (badge) art.append(badge);
}

function enqueue(entry, img, art) {
  const id = entry.id;
  if (failed.has(id)) {
    showIcon(art);
    return;
  }
  let list = waiters.get(id);
  if (!list) {
    list = [];
    waiters.set(id, list);
  }
  list.push({ img, art, entry });
  if (!queued.has(id)) {
    queued.add(id);
    queue.push(id);
  }
  pump();
}

function pump() {
  while (!paused && running < CONCURRENCY && queue.length > 0) {
    const id = queue.shift();
    queued.delete(id);
    // Cards that left the page (the desktop grid only keeps the ones near
    // the viewport) don't need a frame any more. If none is left, skip the
    // grab; the card asks again if it comes back.
    const list = (waiters.get(id) || []).filter((w) => w.img.isConnected);
    if (list.length === 0) {
      waiters.delete(id);
      continue;
    }
    waiters.set(id, list);
    const entry = list[0].entry;
    running += 1;
    const gen = generation;
    grabAndSave(entry, gen)
      .then((ok) => {
        if (gen !== generation) return;
        const wait = waiters.get(id) || [];
        waiters.delete(id);
        if (ok) {
          for (const w of wait) {
            w.art.classList.remove("no-thumb");
            // We already sampled this frame; don't black-check the reload.
            w.img.dataset.thumbOk = "1";
            // Cache-bust so the <img> reloads even if it already errored.
            w.img.src = `${thumbUrl(id)}?t=${Date.now()}`;
          }
        } else {
          failed.add(id);
          for (const w of wait) showIcon(w.art);
        }
      })
      .finally(() => {
        running -= 1;
        if (gen === generation) pump();
      });
  }
}

/**
 * Makes one usable thumbnail and seals it. Desktop asks Rust/ffmpeg;
 * Android still grabs a frame in the webview. Returns true on success,
 * false on any failure or if every attempt was all-black (nothing is saved).
 */
async function grabAndSave(entry, gen) {
  if (!isAndroid()) {
    try {
      if (gen !== generation) return false;
      return Boolean(await invoke("generate_video_thumb", { id: entry.id }));
    } catch {
      return false;
    }
  }
  let video;
  try {
    if (gen !== generation) return false;
    const src = await resolveSrc(entry.id);
    if (gen !== generation || !src) return false;
    video = ensureVideo();
    await loadSrc(video, src);
    if (gen !== generation) return false;
    const duration = Number.isFinite(video.duration) ? video.duration : 0;
    for (const target of seekTimes(duration)) {
      if (gen !== generation) return false;
      if (target > 0) {
        await seekTo(video, target);
        if (gen !== generation) return false;
      }
      await waitForPaintedFrame(video);
      if (gen !== generation) return false;
      const blob = await frameToJpeg(video);
      if (gen !== generation) return false;
      if (!blob) continue; // missing dimensions, or the frame was all-black
      const buf = new Uint8Array(await blob.arrayBuffer());
      if (gen !== generation) return false;
      await invoke("save_video_thumb", { id: entry.id, bytes: Array.from(buf) });
      return true;
    }
    return false;
  } catch {
    return false;
  } finally {
    // Drop the source so the decoder frees its buffers (same idea as
    // releaseVideo in video.js). Keep the element for the next grab.
    if (video) {
      try {
        video.pause();
        video.removeAttribute("src");
        video.load();
      } catch {
        /* ignore */
      }
    }
  }
}

function seekTime(duration) {
  if (!(duration > 0)) return 0;
  // Very short clips: take a frame near the start, not past the end.
  if (duration < 0.25) return 0;
  const tenth = duration * 0.1;
  const capped = Math.min(tenth, MAX_SEEK_SEC);
  // Stay a little before the end so seeked always fires.
  return Math.min(capped, Math.max(0, duration - 0.05));
}

/** Primary seek (≈10%, capped) plus later retries if that frame is black. */
function seekTimes(duration) {
  const first = seekTime(duration);
  if (!(duration > 0) || duration < 0.25) return [first];
  const end = Math.max(0, duration - 0.05);
  const later = [duration * 0.25, duration * 0.5]
    .map((t) => Math.min(t, end))
    .filter((t) => t > first + 0.05);
  return [first, ...later];
}

/**
 * True when `rgba` (4 bytes/pixel) is a solid unused frame, not a dark scene.
 * A real picture almost always has some pixels above BLACK_MAX_CHANNEL.
 */
function isNearlyBlack(rgba) {
  const pixels = Math.floor((rgba?.length ?? 0) / 4);
  if (pixels <= 0) return true;
  let bright = 0;
  for (let i = 0; i < pixels; i++) {
    const o = i * 4;
    if (
      rgba[o] > BLACK_MAX_CHANNEL ||
      rgba[o + 1] > BLACK_MAX_CHANNEL ||
      rgba[o + 2] > BLACK_MAX_CHANNEL
    ) {
      bright += 1;
    }
  }
  return bright / pixels < BLACK_MIN_BRIGHT_FRACTION;
}

async function resolveSrc(id) {
  // Linux needs the loopback server; everywhere else uses pyxis://.
  let base;
  try {
    base = await invoke("video_source");
  } catch {
    return null;
  }
  return base != null ? `${base}video/${id}` : videoUrl(id);
}

function ensureVideo() {
  if (hiddenVideo) return hiddenVideo;
  const v = document.createElement("video");
  v.muted = true;
  v.playsInline = true;
  v.preload = "auto";
  v.setAttribute("aria-hidden", "true");
  v.tabIndex = -1;
  // The video URL is a different origin than the page (Linux:
  // http://127.0.0.1 vs tauri://localhost; Windows: http://pyxis.localhost
  // vs http://tauri.localhost). Without this, drawImage taints the canvas
  // and toBlob returns null — every thumbnail then falls back to the ▶ tile.
  v.crossOrigin = "anonymous";
  // Keep it off-screen with a real box. display:none or 0×0 can stop
  // WebKitGTK/GStreamer from decoding or painting a frame, so canvas
  // drawImage comes out solid black.
  v.style.cssText =
    "position:fixed;left:-9999px;top:0;width:16px;height:16px;opacity:0;pointer-events:none;";
  document.body.appendChild(v);
  hiddenVideo = v;
  return v;
}

function teardownVideo() {
  if (!hiddenVideo) return;
  try {
    hiddenVideo.removeAttribute("src");
    hiddenVideo.load();
    hiddenVideo.remove();
  } catch {
    /* ignore */
  }
  hiddenVideo = null;
}

function loadSrc(video, src) {
  return new Promise((resolve, reject) => {
    const onReady = () => {
      cleanup();
      resolve();
    };
    const onErr = () => {
      cleanup();
      reject(new Error("video load failed"));
    };
    const cleanup = () => {
      video.removeEventListener("loadeddata", onReady);
      video.removeEventListener("error", onErr);
    };
    video.addEventListener("loadeddata", onReady, { once: true });
    video.addEventListener("error", onErr, { once: true });
    video.src = src;
    // Kick decode on engines that wait for play().
    const p = video.play();
    if (p && typeof p.catch === "function") p.catch(() => {});
  });
}

function seekTo(video, time) {
  return new Promise((resolve, reject) => {
    const onSeeked = () => {
      cleanup();
      resolve();
    };
    const onErr = () => {
      cleanup();
      reject(new Error("seek failed"));
    };
    const cleanup = () => {
      video.removeEventListener("seeked", onSeeked);
      video.removeEventListener("error", onErr);
    };
    video.addEventListener("seeked", onSeeked, { once: true });
    video.addEventListener("error", onErr, { once: true });
    try {
      video.currentTime = time;
    } catch (e) {
      cleanup();
      reject(e);
    }
  });
}

/**
 * WebKitGTK often fires seeked/loadeddata before a frame is actually
 * painted. Wait until readyState says a frame exists, kick play(), then
 * prefer requestVideoFrameCallback, falling back to two animation frames.
 */
function waitForPaintedFrame(video) {
  return new Promise((resolve, reject) => {
    let started = false;
    const start = () => {
      if (started) return;
      started = true;
      const play = video.play();
      if (play && typeof play.catch === "function") play.catch(() => {});
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        try {
          video.pause();
        } catch {
          /* ignore */
        }
        resolve();
      };
      if (typeof video.requestVideoFrameCallback === "function") {
        video.requestVideoFrameCallback(() => finish());
      } else if (typeof requestAnimationFrame === "function") {
        requestAnimationFrame(() => requestAnimationFrame(finish));
      } else {
        finish();
        return;
      }
      // If the callback never runs (paused surface, no rAF), don't hang.
      setTimeout(finish, 400);
    };
    if (video.readyState >= HAVE_CURRENT_DATA) {
      start();
      return;
    }
    const onReady = () => {
      if (video.readyState >= HAVE_CURRENT_DATA) {
        cleanup();
        start();
      }
    };
    const onErr = () => {
      cleanup();
      reject(new Error("video became unreadable"));
    };
    const cleanup = () => {
      video.removeEventListener("loadeddata", onReady);
      video.removeEventListener("canplay", onReady);
      video.removeEventListener("error", onErr);
    };
    video.addEventListener("loadeddata", onReady);
    video.addEventListener("canplay", onReady);
    video.addEventListener("error", onErr, { once: true });
    // After seeked, readyState is usually already >= 2. If it never is,
    // still try to draw so the grab queue can't stall on one clip.
    setTimeout(() => {
      cleanup();
      start();
    }, 400);
  });
}

function frameToJpeg(video) {
  const vw = video.videoWidth || 0;
  const vh = video.videoHeight || 0;
  if (vw < 2 || vh < 2) return Promise.resolve(null);
  const scale = Math.min(1, MAX_SIDE / Math.max(vw, vh));
  const w = Math.max(1, Math.round(vw * scale));
  const h = Math.max(1, Math.round(vh * scale));
  const canvas = document.createElement("canvas");
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext("2d", { alpha: false, willReadFrequently: true });
  if (!ctx) return Promise.resolve(null);
  try {
    ctx.drawImage(video, 0, 0, w, h);
  } catch {
    return Promise.resolve(null);
  }
  try {
    if (isNearlyBlack(ctx.getImageData(0, 0, w, h).data)) {
      return Promise.resolve(null);
    }
  } catch {
    // Can't sample (unexpected): still try to encode what we drew.
  }
  return new Promise((resolve) => {
    canvas.toBlob((blob) => resolve(blob), "image/jpeg", JPEG_QUALITY);
  });
}

function imageLooksBlack(img) {
  try {
    const iw = img.naturalWidth || 0;
    const ih = img.naturalHeight || 0;
    if (iw < 1 || ih < 1) return false;
    const w = Math.min(iw, 64);
    const h = Math.min(ih, 64);
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext("2d", { alpha: false, willReadFrequently: true });
    if (!ctx) return false;
    ctx.drawImage(img, 0, 0, w, h);
    return isNearlyBlack(ctx.getImageData(0, 0, w, h).data);
  } catch {
    // Tainted canvas: don't treat as black (that would retry forever).
    return false;
  }
}

// Pure helpers exported for node tests (no DOM).
export const _seekTime = seekTime;
export const _seekTimes = seekTimes;
export const _isNearlyBlack = isNearlyBlack;
export const _MAX_SIDE = MAX_SIDE;
export const _BLACK_MAX_CHANNEL = BLACK_MAX_CHANNEL;
export const _BLACK_MIN_BRIGHT_FRACTION = BLACK_MIN_BRIGHT_FRACTION;
