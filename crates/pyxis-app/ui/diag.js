// Diagnostics: a short log of UI steps and timings, to find out why the
// app seems to freeze (Settings → About → Diagnostics, with Copy).
//
// What it records: names of dialogs, buttons (their id), Rust commands
// (name and how long they took), Back/history steps, and times when the
// page's thread was stuck (a timer fired much later than asked). Never a
// file name, a folder, a password or any argument of a command.
//
// It is kept in localStorage so it survives a force-close: after a freeze,
// reopen Pyxis and read the previous run's last steps. At most MAX lines.
//
// Off by default (Settings → About → Diagnostics log). Off at start-up: no
// listeners, observers, timers or storage writes at all. Switched off while
// running: everything stops recording at once (one flag check per event
// until the next start) and the stored log is deleted.

const KEY = "pyxis-diag";
const ALIVE_KEY = "pyxis-diag-alive";
/** What the page's thread is doing right now ("click item 1700000000000"). */
const FLIGHT_KEY = "pyxis-diag-flight";
/** "1" when the user switched the log on (Settings). */
export const ENABLED_KEY = "pyxis-diag-on";
/** A long task this long is logged as "stuck", naming the step in flight. */
export const STUCK_TASK_MS = 2000;
export const MAX = 300;
/** A timer that fires this much (ms) later than asked means a stuck thread. */
export const STALL_MS = 1000;
const TICK_MS = 250;

// ---- In flight: the step the page's thread is in -----------------------------
// Marked (one small localStorage write) when an input event or a Rust call
// starts, cleared right after. A marker still there at the next start-up
// means the previous run froze (or was killed) inside that step.

let flight = null; // { n: name, t: wall ms }
let lastStep = ""; // the newest step marked, kept after it is cleared
let flightSeq = 0;

/** "click item 1700000000000" <-> { n, t } (no JSON: it is written often). */
export const flightText = (f) => (f ? `${f.n} ${f.t}` : "");
export function parseFlight(text) {
  const m = /^(.*) (\d+)$/.exec(String(text ?? ""));
  return m ? { n: m[1], t: Number(m[2]) } : null;
}

/** The start-up line for a marker the previous run left behind, or "". */
export function hungNote(text) {
  const f = parseFlight(text);
  return f ? `previous run hung in ${f.n} since ${new Date(f.t).toISOString().slice(11, 23)}` : "";
}

/** Recent steps with their page time, to name the one a long task ran. */
const recent = [];

/**
 * The step a long task ran: the first one marked during the task (the
 * task's own event or timer), else the last one marked before it began.
 * A step marked after the task (e.g. a Lock that ran once it ended) is
 * never blamed.
 */
export function stepFor(steps, start, duration) {
  const inside = steps.find((s) => s.at >= start && s.at <= start + duration);
  if (inside) return inside.n;
  const before = steps.filter((s) => s.at < start);
  return before.length ? before[before.length - 1].n : "";
}

function markFlight(name) {
  if (!active) return 0;
  flight = { n: name, t: Date.now() };
  lastStep = name;
  recent.push({ n: name, at: globalThis.performance?.now?.() ?? 0 });
  if (recent.length > 40) recent.shift();
  const seq = ++flightSeq;
  try {
    storage?.setItem(FLIGHT_KEY, flightText(flight));
  } catch {
    // ignore
  }
  return seq;
}

function clearFlight(seq) {
  if (seq !== flightSeq || !flight) return; // a newer step is in flight
  flight = null;
  try {
    storage?.setItem(FLIGHT_KEY, "");
  } catch {
    // ignore
  }
}

let stepHook = null;
/** The page was hidden or frozen since the last heartbeat tick. */
let pausedSinceTick = false;

/**
 * Marks a step that is not an input event (e.g. a long-press timer) as in
 * flight until the next frame, and logs a frame that came 500 ms or more
 * after it. Costs one small storage write.
 */
export function diagStep(name) {
  stepHook?.(name);
}

/** Appends one line and drops the oldest past `max`. Returns the new list. */
export function pushEntry(list, entry, max = MAX) {
  const next = list.concat([entry]);
  return next.length > max ? next.slice(next.length - max) : next;
}

/** How long the thread was stuck (ms) between two ticks, or 0. */
export function stallMs(previousTick, now, tickMs = TICK_MS, threshold = STALL_MS) {
  const late = now - previousTick - tickMs;
  return late >= threshold ? Math.round(late) : 0;
}

/** Ages (ms) at which a Rust call still waiting is logged again. */
export const WAIT_MARKS = [3000, 10000, 30000, 120000];

/** The next mark a call of this age has passed but not yet logged, or 0. */
/** A late heartbeat: stuck only if the page stayed visible the whole gap. */
export function stallText(ms, stayedVisible) {
  return stayedVisible ? `stuck ${ms}ms` : `timers paused ${ms}ms (hidden)`;
}

export function waitMark(ageMs, logged = 0) {
  let due = 0;
  for (const mark of WAIT_MARKS) if (ageMs >= mark && mark > logged) due = mark;
  return due;
}

/** Log lines for a `diag_ping` answer (main-thread delays), maybe none. */
export function lagNotes(lag) {
  const out = [];
  // App lifecycle steps Rust saw (Suspended / Resumed), oldest first.
  if (Array.isArray(lag?.events)) for (const e of lag.events) out.push(String(e).slice(0, 80));
  if (lag?.worstMs >= 500) out.push(`main thread delayed ${lag.worstMs}ms`);
  if (lag?.waitingMs >= 1000) out.push(`main thread not answering for ${lag.waitingMs}ms`);
  return out;
}

/** Counts observer callbacks etc. per second; bursts are logged (see `bursts`). */
const counts = new Map();
/** At or above this many per second, a counter is logged. */
export const BURST = 50;

/** Adds `n` to the counter `name` (cheap; logged only when it bursts). */
export function countDiag(name, n = 1) {
  if (!active) return;
  counts.set(name, (counts.get(name) ?? 0) + n);
}

/** Log lines for counters that burst, then resets them. */
export function bursts(map = counts, threshold = BURST) {
  const out = [];
  for (const [name, n] of map) if (n >= threshold) out.push(`${name} ${n}/s`);
  map.clear();
  return out;
}

/** Strips names, paths and quoted text from an error, for the log. */
export function safeError(message) {
  let text = String(message ?? "");
  text = text.replace(/['"`][^'"`]{0,200}['"`]/g, "…");
  text = text.replace(/(?:file:\/\/|https?:\/\/)\S+/gi, "…");
  text = text.replace(/[A-Za-z]:[\\/][^\s'"`]+/g, "…");
  text = text.replace(/(?:^|[\s(=])(?:\/|\.\.\/|\.\/)[^\s'"`]+/g, " …");
  // Anything that looks like a file name ("name.ext"), whatever the type.
  text = text.replace(/[^\s'"`(),:;]+\.[A-Za-z0-9]{1,8}\b/g, "…");
  text = text.replace(/\bpassword\s*[:=]\s*\S+/gi, "password …");
  text = text.trim().slice(0, 80);
  return text || "error";
}

/** Keeps a button or element reference short and free of names. */
export function describeTarget(node) {
  if (!node || typeof node.closest !== "function") return "?";
  const withId = node.closest("[id]");
  if (node.closest("[data-key]")) return "item"; // a file or folder: never its name
  const button = node.closest("button");
  if (button?.id) return `#${button.id}`;
  if (button) return `button${withId ? ` in #${withId.id}` : ""}`;
  return withId ? `in #${withId.id}` : node.tagName?.toLowerCase() ?? "?";
}

/** The log as text: "+12.345s step" lines, newest last. */
export function formatLog(entries) {
  if (entries.length === 0) return "Nothing recorded yet.";
  const t0 = entries[0].t;
  return entries
    .map((e) => {
      const at = e.wall ? new Date(e.wall).toISOString().slice(11, 23) : `+${((e.t - t0) / 1000).toFixed(3)}s`;
      return `${at} ${e.m}`;
    })
    .join("\n");
}

let entries = [];
let storage = null;
let lastTick = 0;
let started = false;
/** Recording right now (the user's switch; listeners stay but do nothing when off). */
let active = false;
let rawInvoke = null;
/** Rust calls not answered yet: id -> { command, t, logged }. */
const pending = new Map();
let nextCall = 0;

function load() {
  try {
    const raw = storage?.getItem(KEY);
    const list = raw ? JSON.parse(raw) : [];
    return Array.isArray(list) ? list.filter((e) => e && typeof e.m === "string") : [];
  } catch {
    return [];
  }
}

function save() {
  try {
    storage?.setItem(KEY, JSON.stringify(entries));
  } catch {
    // Storage full or off: the log stays in memory only.
  }
}

/** Records one step. `now` is for tests. */
export function note(message, now = Date.now()) {
  if (!active) return;
  entries = pushEntry(entries, { t: now, wall: now, m: String(message).slice(0, 160) });
  // Written at once: if the thread freezes next, this line is already kept.
  save();
}

/** Adds "Pyxis <version> <git>" to the start line once app_info is known. */
export function noteDiagBuild(version, git) {
  const bits = ["Pyxis", version, git].filter(Boolean).join(" ");
  if (bits === "Pyxis" || !active) return;
  let start = null;
  for (let i = entries.length - 1; i >= 0; i--) {
    if (String(entries[i].m).startsWith("start ")) {
      start = entries[i];
      break;
    }
  }
  if (!start || /\bPyxis\b/.test(start.m)) return;
  start.m = `${start.m} ${bits}`.trim().slice(0, 160);
  save();
}

/** The current log as text (Settings → Diagnostics). */
export const diagText = () => formatLog(entries);

/** Empties the log. */
export function clearDiag() {
  entries = [];
  save();
}

/** Wraps an `invoke` so each Rust call is logged by name with its time. */
export function traced(invoke) {
  rawInvoke = invoke;
  return (command, args) => {
    if (!active) return invoke(command, args);
    const t = performance.now();
    const id = ++nextCall;
    pending.set(id, { command, t, logged: 0 });
    note(`invoke ${command}`);
    // The call itself is synchronous on some platforms (a bridge into Rust).
    const seq = markFlight(`invoke ${command}`);
    let call;
    try {
      call = invoke(command, args);
    } finally {
      clearFlight(seq);
    }
    return call.then(
      (value) => {
        pending.delete(id);
        note(`done ${command} ${Math.round(performance.now() - t)}ms`);
        return value;
      },
      (error) => {
        pending.delete(id);
        note(`fail ${command} ${Math.round(performance.now() - t)}ms`);
        throw error;
      },
    );
  };
}

/** Every few seconds: calls still waiting, and the main thread's delays. */
function checkWaits() {
  const now = performance.now();
  for (const call of pending.values()) {
    const mark = waitMark(now - call.t, call.logged);
    if (mark) {
      call.logged = mark;
      note(`still waiting for ${call.command} ${mark / 1000}s`);
    }
  }
}

let pingBusy = false;
async function ping() {
  if (!active || !rawInvoke || pingBusy) return;
  pingBusy = true;
  const t = performance.now();
  const timer = setTimeout(() => note("diag_ping not answered in 3s"), 3000);
  try {
    for (const line of lagNotes(await rawInvoke("diag_ping"))) note(line);
  } catch {
    // Older Rust or the test page: no watchdog.
  } finally {
    clearTimeout(timer);
    const ms = Math.round(performance.now() - t);
    if (ms >= 3000) note(`diag_ping answered after ${ms}ms`);
    pingBusy = false;
  }
}

function storageOf(win) {
  try {
    return win?.localStorage ?? null;
  } catch {
    return null;
  }
}

/** Whether the user switched the log on (stored on this device). */
export function diagEnabled(win = globalThis.window) {
  try {
    return storageOf(win)?.getItem(ENABLED_KEY) === "1";
  } catch {
    return false;
  }
}

/** Starts recording at start-up, only if the user switched the log on. */
export function startDiag(win = globalThis.window) {
  if (started || !diagEnabled(win)) return;
  // A diagnostic must never break the app: anything odd here, and it stays off.
  try {
    install(win);
  } catch {
    // Not a full browser page (e.g. a unit test's stub).
    active = false;
  }
}

/**
 * The Settings switch. On: records from now (no restart needed). Off: stops
 * recording at once and deletes the stored log and markers.
 */
export function setDiagEnabled(on, win = globalThis.window) {
  const store = storageOf(win);
  try {
    if (on) store?.setItem(ENABLED_KEY, "1");
    else store?.removeItem(ENABLED_KEY);
  } catch {
    // Storage off: the switch lasts until restart.
  }
  if (on) {
    if (started) {
      active = true;
      lastTick = Date.now(); // the time it was off is not a stall
      pausedSinceTick = false;
      note("log switched on");
    } else {
      try {
        install(win);
      } catch {
        active = false;
      }
    }
    return;
  }
  active = false;
  entries = [];
  pending.clear();
  recent.length = 0;
  counts.clear();
  flight = null;
  lastStep = "";
  for (const key of [KEY, ALIVE_KEY, FLIGHT_KEY]) {
    try {
      store?.removeItem(key);
    } catch {
      // ignore
    }
  }
}

/** Recording right now (for Settings). */
export const diagActive = () => active;

function install(win) {
  if (typeof win?.document?.addEventListener !== "function" || typeof win.addEventListener !== "function") return;
  started = true;
  active = true;
  storage = storageOf(win);
  entries = load();
  // "1700000000000" or "1700000000000 click item" (the newest step then).
  const aliveText = String(storage?.getItem(ALIVE_KEY) ?? "");
  const alive = parseInt(aliveText, 10);
  const lastSeen = aliveText.includes(" ") ? aliveText.slice(aliveText.indexOf(" ") + 1) : "";
  if (alive) {
    const at = new Date(alive).toISOString().slice(11, 23);
    note(`(previous run last alive ${at}${lastSeen ? `, last step ${lastSeen}` : ""})`);
  }
  const hung = hungNote(storage?.getItem(FLIGHT_KEY));
  if (hung) note(hung);
  try {
    storage?.setItem(FLIGHT_KEY, "");
  } catch {
    // ignore
  }
  note(`start ${win.navigator?.userAgent?.match(/Chrome\/[\d.]+/)?.[0] ?? ""}`);

  const doc = win.document;
  // In flight: an input event is marked before any handler (capture on
  // window runs first) and cleared once the next frame is drawn, so a
  // freeze in the handlers or in that frame's style/layout keeps it.
  // Hidden pages draw no frames: hiding clears it too.
  stepHook = (name) => {
    if (!active) return;
    const seq = markFlight(name);
    const at = win.performance.now();
    win.requestAnimationFrame?.(() => {
      const ms = Math.round(win.performance.now() - at);
      if (ms >= 500) note(`frame ${ms}ms after ${name}`);
    });
    afterFrame(seq);
  };
  const afterFrame = (seq) => {
    const clear = () => win.setTimeout(() => clearFlight(seq), 0);
    if (typeof win.requestAnimationFrame === "function" && doc.visibilityState === "visible") win.requestAnimationFrame(clear);
    else clear();
  };
  for (const type of ["pointerdown", "click", "keydown", "contextmenu"]) {
    win.addEventListener(
      type,
      (e) => afterFrame(markFlight(`${type === "pointerdown" ? "down" : type} ${describeTarget(e.target)}`)),
      true,
    );
  }
  win.addEventListener("popstate", () => afterFrame(markFlight("popstate")), true);
  doc.addEventListener("visibilitychange", () => {
    if (doc.visibilityState === "hidden") clearFlight(flightSeq);
  });
  // Dialogs: open and close ("close" doesn't bubble: capture phase).
  doc.addEventListener("close", (e) => note(`close #${e.target.id || "dialog"}`), true);
  doc.addEventListener("cancel", (e) => note(`cancel #${e.target.id || "dialog"}`), true);
  doc.addEventListener("submit", (e) => note(`submit #${e.target.id || "form"}`), true);
  doc.addEventListener("pointerdown", (e) => note(`down ${describeTarget(e.target)}`), true);
  // A click: logged first (capture), timed to the end of its handlers
  // (window, bubble) and to the next frame. "click item" with no "click
  // took" after it means a handler never returned; a late frame means the
  // page's own handlers were done and drawing was what stalled.
  let clickAt = 0;
  doc.addEventListener(
    "click",
    (e) => {
      clickAt = win.performance.now();
      note(`click ${describeTarget(e.target)}`);
    },
    true,
  );
  win.addEventListener("click", () => {
    const at = clickAt;
    const ms = Math.round(win.performance.now() - at);
    if (ms >= 100) note(`click took ${ms}ms`);
    win.requestAnimationFrame?.(() => {
      const frame = Math.round(win.performance.now() - at);
      if (frame >= 500) note(`frame ${frame}ms after click`);
    });
  });
  // Android sends contextmenu for a long press (that selects an item).
  // Timed like a click: slow handlers vs. a slow browser default action.
  let pressAt = 0;
  doc.addEventListener(
    "contextmenu",
    (e) => {
      pressAt = win.performance.now();
      note(`press ${describeTarget(e.target)}`);
    },
    true,
  );
  win.addEventListener("contextmenu", () => {
    const ms = Math.round(win.performance.now() - pressAt);
    if (ms >= 100) note(`press handlers took ${ms}ms`);
  });
  // A frame after a press: if it is late but the handlers were quick, the
  // time went to the WebView's own long-press handling.
  doc.addEventListener(
    "contextmenu",
    () => {
      const at = win.performance.now();
      win.requestAnimationFrame?.(() => {
        const ms = Math.round(win.performance.now() - at);
        if (ms >= 500) note(`frame ${ms}ms after press`);
      });
    },
    true,
  );
  for (const type of ["pagehide", "pageshow", "blur", "focus"]) {
    win.addEventListener(type, (e) => {
      if (e.target === win || e.target === doc) note(type);
    });
  }
  doc.addEventListener("freeze", () => {
    pausedSinceTick = true;
    note("freeze");
  });
  doc.addEventListener("visibilitychange", () => {
    if (doc.visibilityState !== "visible") pausedSinceTick = true;
  });
  doc.addEventListener("resume", () => note("resume"));
  doc.addEventListener("visibilitychange", () => note(`visibility ${doc.visibilityState}`));
  win.addEventListener("popstate", () => note("popstate"));
  win.addEventListener("error", (e) => note(`error ${safeError(e.message)}`));
  win.addEventListener("unhandledrejection", () => note("unhandled rejection"));
  for (const dialog of doc.querySelectorAll("dialog")) {
    new win.MutationObserver(() => {
      if (dialog.open) note(`open #${dialog.id}`);
    }).observe(dialog, { attributes: true, attributeFilter: ["open"] });
  }
  const { pushState, back } = win.history;
  win.history.pushState = function (...a) {
    note("history push");
    return pushState.apply(this, a);
  };
  win.history.back = function () {
    note("history back");
    return back.apply(this);
  };
  // Long tasks (Chrome): the page's thread busy for 50 ms or more.
  try {
    new win.PerformanceObserver((list) => {
      for (const e of list.getEntries()) {
        if (e.duration >= STUCK_TASK_MS) {
          note(`stuck ${Math.round(e.duration)}ms in ${stepFor(recent, e.startTime, e.duration) || "?"}`);
        }
        else if (e.duration >= 200) note(`long task ${Math.round(e.duration)}ms`);
      }
    }).observe({ entryTypes: ["longtask"] });
  } catch {
    // Not supported here.
  }
  // Stalls: a timer every 250 ms; a big gap means the thread was stuck.
  // Tests set window.__PYXIS_DIAG_QUIET so a fake clock jumping minutes
  // does not fire thousands of ticks (auto-lock tests).
  lastTick = Date.now();
  if (win.__PYXIS_DIAG_QUIET) return;
  let lastAlive = 0;
  win.setInterval(() => {
    if (!active) return;
    const now = Date.now();
    const stuck = stallMs(lastTick, now);
    // A gap that spans a hidden or frozen page is a pause, not a stuck thread.
    if (stuck) note(stallText(stuck, doc.visibilityState === "visible" && !pausedSinceTick));
    pausedSinceTick = doc.visibilityState !== "visible";
    lastTick = now;
    if (now - lastAlive >= 1000) {
      lastAlive = now;
      try {
        storage?.setItem(ALIVE_KEY, lastStep ? `${now} ${lastStep}` : String(now));
      } catch {
        // ignore
      }
    }
  }, TICK_MS);
  let second = 0;
  let lastMem = "";
  win.setInterval(() => {
    if (!active) return;
    checkWaits();
    for (const line of bursts()) note(line);
    second += 1;
    // Memory: JS heap and how many thumbnails have a source, every 30 s
    // when it moved (a "leak" shows as numbers that only grow).
    if (second % 30 === 0) {
      const heap = win.performance?.memory?.usedJSHeapSize;
      const mb = heap ? Math.round(heap / 1048576 / 16) * 16 : "?";
      const thumbs = Math.round(doc.querySelectorAll("img.thumb-img[src]").length / 50) * 50;
      const line = `memory js ~${mb}MB, ~${thumbs} thumbs`;
      if (line !== lastMem) note(line);
      lastMem = line;
    }
    if (second % 2 === 0 && doc.visibilityState === "visible") ping();
  }, 1000);
}
