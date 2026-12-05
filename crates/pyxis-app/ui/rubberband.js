// Rubber-band selection in the file grid and list: press on EMPTY space,
// drag, and every item the rectangle touches is selected.
//
//   plain drag   select only what the rectangle touches
//   Ctrl/⌘+drag  add those items to the selection
//   Shift+drag   flip those items (selected ones are unselected)
//   Esc          while dragging: put the old selection back
//
// The maths (rectangles, hit-testing, modes, auto-scroll speed) is in
// marquee.js and tested in Node. This file only listens to the pointer and
// draws the rectangle.
//
// What it deliberately does NOT touch:
//   - Pressing on an item (card, row, tick box, name link) is left alone, so
//     clicking, the tick boxes and dragging items onto folders work exactly
//     as before. The band only starts on empty space.
//   - Right-click (the context menu) and touch are ignored.
//   - Keyboard selection is unchanged (it's the accessible alternative).
//   - A short press without movement stays a normal click (which clears
//     the selection on empty space, as before).

import { $ } from "./util.js";
import { autoScrollStep, bandMode, combineSelection, hitTest, movedEnough, prepareHits, rectFromPoints } from "./marquee.js";

let hooks = {
  items: () => [], // [{ key, node }] of the items drawn right now
  rects: () => null, // optional pre-computed [{ key, rect }] in #file-area coordinates
  selection: () => new Set(), // the current selection (keys)
  apply: (_next) => {}, // show a new selection while dragging
  finish: (_next) => {}, // the drag ended with this selection
  enabled: () => true, // false while a rekey hides the names, for example
};

// The drag in progress, or null. Fields:
//   start      where the button went down, relative to the file area
//   client     the latest pointer position (window coordinates)
//   base       the selection when the drag started
//   mode       "replace" | "add" | "toggle" (marquee.js combineSelection)
//   active     true once the pointer moved far enough to be a drag
//   prepared   measured item rectangles (only once active)
//   current    the selection shown right now
let drag = null;
let frame = 0; // requestAnimationFrame id of the auto-scroll loop
let swallowClick = false; // the click that ends a band must not clear it

/**
 * Window coordinates -> "list coordinates": relative to the top-left corner
 * of the file area's CONTENT. The file area is the part of the screen that
 * scrolls, so its scroll offset is added: a point keeps the same list
 * coordinates however far the list is scrolled. Everything (the start
 * point, the items, the band) is kept this way, so the band stays glued to
 * the items when the list auto-scrolls during a drag.
 */
function toArea(p) {
  const area = $("file-area");
  const r = area.getBoundingClientRect();
  return { x: p.x - r.left + area.scrollLeft, y: p.y - r.top + area.scrollTop };
}

/**
 * Keeps a band inside the list's content. Without this, a band dragged past
 * the bottom would make the list taller, which scrolls further, which makes
 * the band taller... for ever.
 */
function clampToContent(band) {
  const { width, height } = drag.limits;
  const clamp = (v, max) => Math.max(0, Math.min(v, max));
  return {
    left: clamp(band.left, width),
    top: clamp(band.top, height),
    right: clamp(band.right, width),
    bottom: clamp(band.bottom, height),
  };
}

/** Pressing here starts a band? Only on empty space, with the left button. */
function startsBand(e) {
  if (e.button !== 0 || e.pointerType === "touch" || !hooks.enabled()) return false;
  const t = e.target;
  if (!(t instanceof Element)) return false;
  // Items and anything clickable keep their own behaviour.
  if (t.closest("[data-key], button, input, select, a, label, textarea")) return false;
  // The list scrolls, so it has a scrollbar: pressing on the scrollbar
  // means "scroll", not "start a band". clientWidth/clientHeight are the
  // inside of the box WITHOUT the scrollbar.
  const area = $("file-area");
  const r = area.getBoundingClientRect();
  if (e.clientX >= r.left + area.clientLeft + area.clientWidth) return false;
  if (e.clientY >= r.top + area.clientTop + area.clientHeight) return false;
  return true;
}

function onPointerDown(e) {
  swallowClick = false; // a new press: any old band is long over
  if (!startsBand(e)) return;
  const client = { x: e.clientX, y: e.clientY };
  drag = {
    pointerId: e.pointerId,
    start: toArea(client),
    client,
    base: new Set(hooks.selection()),
    mode: bandMode(e),
    active: false,
    prepared: null,
    current: null,
  };
}

/** Turns a press into a real band drag (once the pointer moved a little). */
function activate() {
  drag.active = true;
  // Measure every item once, in list coordinates (see toArea).
  const area = $("file-area");
  const precomputed = hooks.rects();
  const measured = precomputed ?? (() => {
    const box = area.getBoundingClientRect();
    const dx = area.scrollLeft - box.left;
    const dy = area.scrollTop - box.top;
    return hooks.items().map(({ key, node }) => {
      const r = node.getBoundingClientRect();
      return { key, rect: { left: r.left + dx, top: r.top + dy, right: r.right + dx, bottom: r.bottom + dy } };
    });
  })();
  // How big the list's content is right now (the band never goes past it).
  drag.limits = { width: area.scrollWidth, height: area.scrollHeight };
  drag.prepared = prepareHits(measured);
  try {
    // Keep getting pointer events even when the pointer leaves the list
    // (or the window), so the band can auto-scroll.
    $("file-area").setPointerCapture(drag.pointerId);
  } catch {
    // Not fatal: without capture the band just stops at the window edge.
  }
  document.body.classList.add("banding");
  $("band").classList.remove("hidden");
  loop();
}

/** Redraws the rectangle and the selection for the latest pointer position. */
function update() {
  if (!drag?.active) return;
  const band = clampToContent(rectFromPoints(drag.start, toArea(drag.client)));
  // #band sits INSIDE the file area (position: absolute there), so list
  // coordinates are exactly its position. Set via CSS variables: our CSP
  // forbids inline style attributes.
  const node = $("band");
  node.style.setProperty("--bx", `${band.left}px`);
  node.style.setProperty("--by", `${band.top}px`);
  node.style.setProperty("--bw", `${band.right - band.left}px`);
  node.style.setProperty("--bh", `${band.bottom - band.top}px`);
  const next = combineSelection(drag.base, hitTest(drag.prepared, band), drag.mode);
  if (!sameSet(next, drag.current)) {
    drag.current = next;
    hooks.apply(next);
  }
}

const sameSet = (a, b) => b !== null && a.size === b.size && [...a].every((k) => b.has(k));

/** While dragging: scroll the LIST when the pointer is near its top/bottom. */
function loop() {
  cancelAnimationFrame(frame);
  frame = requestAnimationFrame(() => {
    if (!drag?.active) return;
    const area = $("file-area");
    const r = area.getBoundingClientRect();
    const step = autoScrollStep(drag.client.y, r.top, r.bottom);
    if (step) {
      const before = area.scrollTop;
      area.scrollTop += step;
      if (area.scrollTop !== before) update(); // the band grows with the list
    }
    loop();
  });
}

function onPointerMove(e) {
  if (!drag || e.pointerId !== drag.pointerId) return;
  drag.client = { x: e.clientX, y: e.clientY };
  if (!drag.active) {
    if (!movedEnough(toArea(drag.client), drag.start)) return;
    activate();
  }
  e.preventDefault();
  update();
}

/** Ends the drag. `keep` = false puts the old selection back (Esc). */
function end(keep = true) {
  if (!drag) return;
  const was = drag;
  drag = null;
  cancelAnimationFrame(frame);
  if (!was.active) return; // just a click: the normal click handlers run
  swallowClick = true;
  // A click may not follow (pointer released outside the list): forget the
  // flag a moment later so the NEXT real click isn't swallowed.
  setTimeout(() => {
    swallowClick = false;
  }, 0);
  try {
    $("file-area").releasePointerCapture(was.pointerId);
  } catch {
    // Already released.
  }
  document.body.classList.remove("banding");
  $("band").classList.add("hidden");
  hooks.finish(keep ? (was.current ?? was.base) : was.base);
}

/** On Lock or navigation: stop any band drag without changing anything. */
export function cancelRubberBand() {
  if (!drag) return;
  const was = drag;
  drag = null;
  cancelAnimationFrame(frame);
  document.body.classList.remove("banding");
  $("band").classList.add("hidden");
  if (was.active) {
    try {
      $("file-area").releasePointerCapture(was.pointerId);
    } catch {
      // Already released.
    }
  }
}

/** Is a band being dragged right now? (Tests and other modules ask.) */
export const isBanding = () => drag?.active === true;

export function initRubberBand(newHooks) {
  hooks = { ...hooks, ...newHooks };
  const area = $("file-area");
  area.addEventListener("pointerdown", onPointerDown);
  area.addEventListener("pointermove", onPointerMove);
  area.addEventListener("pointerup", (e) => {
    if (drag && e.pointerId === drag.pointerId) end(true);
  });
  area.addEventListener("pointercancel", () => end(false));
  area.addEventListener("lostpointercapture", () => {
    if (drag?.active) end(true);
  });
  // The click that ends a band must not reach the "click on empty space
  // clears the selection" handlers (browser.js). Capture phase on the
  // parent runs before them, so stopping it here is enough.
  area.addEventListener(
    "click",
    (e) => {
      if (!swallowClick) return;
      swallowClick = false;
      e.stopPropagation();
      e.preventDefault();
    },
    true,
  );
  // Esc while dragging restores the old selection. (Capture phase, so the
  // file manager's Esc = "clear the selection" doesn't run as well.)
  document.addEventListener(
    "keydown",
    (e) => {
      if (e.key === "Escape" && drag?.active) {
        e.preventDefault();
        e.stopPropagation();
        end(false);
      }
    },
    true,
  );
  // The window losing focus mid-drag (Alt+Tab): keep what's shown.
  window.addEventListener("blur", () => end(true));
}
