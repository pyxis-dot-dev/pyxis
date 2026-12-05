// Pure helpers for video thumbnail scheduling (no DOM).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// vidthumbs.js imports api.js which reads window.__TAURI__ at load.
globalThis.window = {
  __TAURI__: {
    core: {
      invoke: async () => null,
      convertFileSrc: () => "pyxis://localhost/",
    },
  },
};

const {
  _seekTime,
  _seekTimes,
  _isNearlyBlack,
  _MAX_SIDE,
  _BLACK_MAX_CHANNEL,
  _BLACK_MIN_BRIGHT_FRACTION,
} = await import("../ui/vidthumbs.js");

const src = readFileSync(new URL("../ui/vidthumbs.js", import.meta.url), "utf8");

test("vidthumbs seeks to ~10% capped at 30s, and handles short clips", () => {
  assert.equal(_seekTime(0), 0);
  assert.equal(_seekTime(0.1), 0);
  assert.equal(_seekTime(10), 1);
  assert.equal(_seekTime(400), 30); // 10% would be 40, capped at 30
  assert.ok(_seekTime(0.5) > 0 && _seekTime(0.5) < 0.5);
  assert.equal(_MAX_SIDE, 320);
  // Source still contains the same constants/logic the UI uses.
  assert.match(src, /const MAX_SEEK_SEC = 30/);
  assert.match(src, /const MAX_SIDE = 320/);
  assert.match(src, /const CONCURRENCY = 1/);
  assert.match(src, /save_video_thumb/);
  assert.match(src, /cancelVideoThumbs/);
  // Cross-origin video + canvas: must opt into CORS or toBlob is null.
  assert.match(src, /crossOrigin = "anonymous"/);
});

test("vidthumbs retries later timestamps when the first frame is black", () => {
  // Short / empty clips have nowhere later to seek.
  assert.deepEqual(_seekTimes(0), [0]);
  assert.deepEqual(_seekTimes(0.1), [0]);
  // Typical clip: ~10%, then 25% and 50%.
  assert.deepEqual(_seekTimes(10), [1, 2.5, 5]);
  // Long clip: first seek is capped at 30s, retries still use 25%/50%.
  assert.deepEqual(_seekTimes(400), [30, 100, 200]);
  // Retries must stay before the end and be distinct from the first seek.
  const mid = _seekTimes(0.5);
  assert.equal(mid[0], _seekTime(0.5));
  for (let i = 1; i < mid.length; i++) {
    assert.ok(mid[i] > mid[0]);
    assert.ok(mid[i] < 0.5);
  }
  assert.match(src, /duration \* 0\.25/);
  assert.match(src, /duration \* 0\.5/);
});

test("isNearlyBlack rejects solid unused frames but keeps a dark scene", () => {
  const thresh = _BLACK_MAX_CHANNEL;
  const frac = _BLACK_MIN_BRIGHT_FRACTION;
  assert.equal(thresh, 8);
  assert.equal(frac, 0.005);

  const fill = (n, r, g, b) => {
    const out = new Uint8ClampedArray(n * 4);
    for (let i = 0; i < n; i++) {
      out[i * 4] = r;
      out[i * 4 + 1] = g;
      out[i * 4 + 2] = b;
      out[i * 4 + 3] = 255;
    }
    return out;
  };

  // No pixels, all zeros, or every channel at/under the threshold: unused.
  assert.equal(_isNearlyBlack(new Uint8ClampedArray(0)), true);
  assert.equal(_isNearlyBlack(null), true);
  assert.equal(_isNearlyBlack(fill(64, 0, 0, 0)), true);
  assert.equal(_isNearlyBlack(fill(64, thresh, thresh, thresh)), true);

  // One brighter pixel in a small frame is a real picture, not noise.
  const tiny = fill(16, 0, 0, 0);
  tiny[0] = thresh + 1;
  assert.equal(_isNearlyBlack(tiny), false);

  // In a larger frame, a few leftover non-black pixels still look unused.
  const n = 1000;
  const sparse = fill(n, 0, 0, 0);
  const justUnder = Math.floor(n * frac) - 1; // 4 of 1000
  for (let i = 0; i < justUnder; i++) sparse[i * 4] = 255;
  assert.equal(_isNearlyBlack(sparse), true);
  sparse[justUnder * 4] = 255; // 5 of 1000 == the fraction, so not black
  assert.equal(_isNearlyBlack(sparse), false);

  // A dim-but-real scene (most pixels just above the threshold) is kept.
  assert.equal(_isNearlyBlack(fill(64, thresh + 1, 0, 0)), false);
});

test("desktop asks Rust/ffmpeg; Android keeps webview capture; black thumbs are remade", () => {
  // Desktop: the webview canvas path is a dead end on WebKitGTK (black frames).
  assert.match(src, /generate_video_thumb/);
  assert.match(src, /if \(!isAndroid\(\)\)/);
  // Android still grabs a frame in the page and seals it itself.
  assert.match(src, /save_video_thumb/);
  assert.match(src, /readyState\s*>=\s*HAVE_CURRENT_DATA/);
  assert.match(src, /requestVideoFrameCallback/);
  // Cached black thumbs (encrypted JPEGs in the container) are remade on load.
  assert.match(src, /imageLooksBlack\(img\)/);
  assert.match(src, /isNearlyBlack\(ctx\.getImageData/);
  assert.match(src, /if \(!blob\) continue/);
});

test("lockVault cancels video thumb generation", () => {
  const main = readFileSync(new URL("../ui/main.js", import.meta.url), "utf8");
  assert.match(main, /cancelVideoThumbs/);
  const start = main.indexOf("async function lockVault");
  assert.ok(start >= 0);
  const after = main.slice(start);
  const endMatch = after.slice(1).search(/\n(?:async function |function |const |\$\()/);
  const body = endMatch < 0 ? after : after.slice(0, endMatch + 1);
  assert.match(body, /cancelVideoThumbs\(\)/);
});

test("browser binds video thumbs instead of a static icon only", () => {
  const browser = readFileSync(new URL("../ui/browser.js", import.meta.url), "utf8");
  assert.match(browser, /bindVideoThumb/);
  assert.doesNotMatch(
    browser.slice(browser.indexOf('entry.kind === "video"'), browser.indexOf('entry.kind === "video"') + 200),
    /No poster frame yet/,
  );
});

test("app CSP allows loopback CORS preflight used to grab a video frame", () => {
  // The hidden <video crossOrigin> loads http://127.0.0.1:<port>/v/<token>/...
  // A Range seek may send an OPTIONS preflight. That preflight is a connect-src
  // fetch, not a media-src load; without 127.0.0.1 in connect-src, WebKit
  // blocks it, grabAndSave fails, and every video falls back to the ▶ tile.
  const conf = readFileSync(new URL("../tauri.conf.json", import.meta.url), "utf8");
  const csp = /"csp":\s*"([^"]+)"/.exec(conf);
  assert.ok(csp, "tauri.conf.json must have a csp string");
  const policy = csp[1];
  const connect = /connect-src\s+([^;]+)/.exec(policy);
  assert.ok(connect, "csp must set connect-src");
  assert.match(connect[1], /http:\/\/127\.0\.0\.1:\*/);
  const media = /media-src\s+([^;]+)/.exec(policy);
  assert.ok(media, "csp must set media-src");
  assert.match(media[1], /http:\/\/127\.0\.0\.1:\*/);
});

test("builtin dev-server origin is allowed only in debug builds, without setting devUrl", () => {
  // tauri-cli 2.12.4 starts the built-in static server only when build.devUrl
  // is absent; setting it with no beforeDevCommand makes `cargo tauri dev` wait
  // for an external server that nobody starts.
  const conf = readFileSync(new URL("../tauri.conf.json", import.meta.url), "utf8");
  const loopback = readFileSync(new URL("../../pyxis-service/src/loopback.rs", import.meta.url), "utf8");
  assert.doesNotMatch(conf, /"devUrl"/);
  assert.match(loopback, /"tauri:\/\/localhost"/);
  assert.match(loopback, /"http:\/\/tauri\.localhost"/);
  assert.match(loopback, /"https:\/\/tauri\.localhost"/);
  // Debug builds accept http://127.0.0.1:<port> and http://localhost:<port>
  // (tauri dev starts at 1430 and takes the next free port). Release builds
  // allow only the packaged origins above; is_dev_server_origin is compiled out.
  assert.match(loopback, /#\[cfg\(debug_assertions\)\]\s*fn is_dev_server_origin/);
  assert.match(loopback, /matches!\(host, "127\.0\.0\.1" \| "localhost"\)/);
  assert.doesNotMatch(loopback, /const DEV_ORIGINS/);
});
