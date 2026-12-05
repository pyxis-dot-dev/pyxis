// Auto-lock: locks the vault after a stretch of no mouse/keyboard/touch
// input, and (if chosen) when the window is minimized or hidden.
//
// How it works, step by step:
//   1. Every input event updates `lastActivity` (a timestamp).
//   2. Once a second, `tick()` asks idle.js which phase we're in:
//      idle → nothing; warn → show "Locking in 0:29" (any input cancels);
//      lock → do exactly what the Lock button does (main.js `lockVault`,
//      which also stops any video or slideshow).
//   3. Long operations (import, indexing, rekey) count as activity, so they
//      are never cut off. Playback only counts if Settings say so.
//
// Times come from Date.now() (not from counting ticks), so a computer that
// slept, or a background window whose timers were slowed down, still locks
// on the first tick after the time is up.

import { listen } from "./api.js";
import { $ } from "./util.js";
import { formatCountdown, idlePhase, keepsAwake } from "./idle.js";

let hooks = {
  isUnlocked: () => false,
  isBusy: () => false, // import / indexing / rekey running
  isPlaying: () => false, // video or slideshow playing
  settings: () => ({ autoLockMinutes: 0, lockWhenHidden: false, playbackKeepsUnlocked: false }),
  lock: async (_reason) => {},
  // True on Android: there Rust decides when going to the background locks
  // (it knows when the system file picker caused it; lib.rs
  // lock_in_background), so the page ignores visibilitychange.
  ignoreVisibility: () => false,
};

let lastActivity = Date.now();
let locking = false;
// "Lock when hidden" while an import runs: lock as soon as it's done,
// unless the window comes back first.
let lockWhenIdleAgain = false;

function hideToast() {
  $("autolock-toast").classList.add("hidden");
}

function noteActivity() {
  lastActivity = Date.now();
  hideToast();
}

async function lockNow(reason) {
  if (locking) return;
  locking = true;
  lockWhenIdleAgain = false;
  hideToast();
  try {
    await hooks.lock(reason);
  } finally {
    locking = false;
    lastActivity = Date.now();
  }
}

function minutesText(minutes) {
  return minutes === 1 ? "1 minute" : `${minutes} minutes`;
}

/** Runs once a second (exported for clarity; the tests use fake timers). */
export function tick() {
  if (!hooks.isUnlocked() || locking) {
    // Nothing to lock. Start counting fresh after the next unlock.
    lastActivity = Date.now();
    lockWhenIdleAgain = false;
    hideToast();
    return;
  }
  const settings = hooks.settings();
  const busy = hooks.isBusy();
  if (lockWhenIdleAgain && !busy) {
    lockNow("Locked because the window was hidden.");
    return;
  }
  if (keepsAwake({ busy, playing: hooks.isPlaying(), playbackKeepsUnlocked: settings.playbackKeepsUnlocked })) {
    noteActivity();
    return;
  }
  const { phase, leftMs } = idlePhase(Date.now(), lastActivity, settings.autoLockMinutes);
  if (phase === "warn") {
    $("autolock-text").textContent = `No activity: locking in ${formatCountdown(leftMs)}.`;
    $("autolock-toast").classList.remove("hidden");
  } else if (phase === "lock") {
    lockNow(`Locked automatically after ${minutesText(settings.autoLockMinutes)} without activity.`);
  } else {
    hideToast();
  }
}

/** The window was minimized or hidden (another app's window on top doesn't count). */
function windowHidden() {
  if (!hooks.settings().lockWhenHidden || !hooks.isUnlocked()) return;
  if (hooks.isBusy()) {
    // Don't cancel an import (or a rekey, which can't be locked) halfway.
    lockWhenIdleAgain = true;
    return;
  }
  lockNow("Locked because the window was hidden.");
}

export function initAutoLock(newHooks) {
  hooks = { ...hooks, ...newHooks };
  // Capture phase + passive: we only note the time; nothing is blocked.
  for (const type of ["pointerdown", "pointermove", "keydown", "wheel", "touchstart"]) {
    window.addEventListener(type, noteActivity, { capture: true, passive: true });
  }
  $("autolock-stay").addEventListener("click", noteActivity);
  document.addEventListener("visibilitychange", () => {
    if (hooks.ignoreVisibility()) return;
    if (document.hidden) windowHidden();
    else lockWhenIdleAgain = false;
  });
  // From Rust when the window is minimized (some systems don't fire
  // visibilitychange for that; see lib.rs `run()`).
  listen("window-hidden", windowHidden);
  setInterval(tick, 1000);
}
