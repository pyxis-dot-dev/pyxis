// What you see while dragging files onto a folder (in the tree, on a folder
// card or row, or on a breadcrumb). Words and numbers are in dragtext.js.
//
// The problem it solves: the browser's drag "ghost" (a picture of what you
// drag) used to sit right under the pointer and hide the folder you were
// aiming at. Now:
//   1. the ghost is a SMALL card with an icon and a count badge, placed to
//      the lower-right of the pointer (setDragImage with a transparent
//      margin, see dragtext.js GHOST_GAP);
//   2. the folder under the pointer gets a strong highlight (CSS
//      `.drop-target`, a different colour from the selection);
//   3. a small tip just ABOVE that folder says "Move here → 2024";
//   4. a fixed status line at the bottom of the window says
//      "Move 3 files to: Holidays/2024", updated live (role=status, so
//      screen readers hear it too).
//
// Folder names only ever go in with textContent (util.js `el`).

import { $, el } from "./util.js";
import { dragStatus, dropTip, ghostBadge, GHOST_GAP, GHOST_POINTER, tipPosition } from "./dragtext.js";

let active = null; // { items, target, copy } while one of OUR drags runs
let lastNode = null; // the highlighted target node

const ICONS = { image: "🖼", video: "🎞", other: "📄" };

/** The small card shown under the pointer while dragging. */
function ghostFor(items) {
  const first = items[0];
  const icon = first.type === "folder" ? "📁" : ICONS[first.entry?.kind] ?? "📄";
  const ghost = el("div", "drag-ghost");
  ghost.style.setProperty("--gap", `${GHOST_GAP}px`);
  const card = el("div", "drag-ghost-card");
  const art = el("span", "drag-ghost-icon", icon);
  art.setAttribute("aria-hidden", "true");
  card.append(art, el("span", "drag-ghost-badge", ghostBadge(items.length)));
  ghost.append(card);
  return ghost;
}

/** Call from dragstart (after setData). */
export function startDrag(e, items) {
  active = { items, target: null, copy: false };
  const ghost = ghostFor(items);
  document.body.append(ghost);
  try {
    // The ghost is drawn from the element right now; it can go right after.
    e.dataTransfer.setDragImage(ghost, GHOST_POINTER.x, GHOST_POINTER.y);
  } catch {
    // Some engines refuse custom images: the default ghost is used.
  }
  setTimeout(() => ghost.remove(), 0);
  showStatus();
}

function showStatus() {
  const status = $("drag-status");
  const text = dragStatus(active.items, active.target, active.copy);
  if (status.textContent !== text) status.textContent = text;
  status.classList.remove("hidden");
}

/**
 * The pointer is over `node`, a folder that accepts the drop (`folder` =
 * its path). Called on every dragover there; cheap when nothing changed.
 */
export function hoverTarget(e, folder, node) {
  if (!active) return;
  const copy = Boolean(e.ctrlKey || e.altKey);
  const changed = active.target !== folder || active.copy !== copy || lastNode !== node;
  active.target = folder;
  active.copy = copy;
  if (lastNode && lastNode !== node) lastNode.classList.remove("drop-target");
  lastNode = node ?? null;
  if (!changed) return;
  showStatus();
  const tip = $("drag-tip");
  if (!node) {
    tip.classList.add("hidden");
    return;
  }
  tip.textContent = dropTip(folder, copy);
  tip.classList.remove("hidden");
  const at = tipPosition(node.getBoundingClientRect(), tip.offsetWidth, tip.offsetHeight, window.innerWidth);
  tip.style.setProperty("--x", `${at.x}px`);
  tip.style.setProperty("--y", `${at.y}px`);
}

/** The pointer is over something that isn't a drop target. */
export function noTarget(e) {
  if (!active) return;
  const copy = Boolean(e?.ctrlKey || e?.altKey);
  if (active.target === null && active.copy === copy && !lastNode) return;
  active.target = null;
  active.copy = copy;
  lastNode?.classList.remove("drop-target");
  lastNode = null;
  $("drag-tip").classList.add("hidden");
  showStatus();
}

/** Drop, dragend, Esc or Lock: hide everything. */
export function endDrag() {
  active = null;
  lastNode?.classList.remove("drop-target");
  lastNode = null;
  $("drag-status").classList.add("hidden");
  $("drag-status").textContent = "";
  $("drag-tip").classList.add("hidden");
  $("drag-tip").textContent = "";
}

/** Is one of our drags running? (tests) */
export const dragActive = () => active !== null;

// Targets call preventDefault() in their own dragover handler when they
// accept the drop; those handlers run before this one (it's on the
// document). So "not prevented" means "not over a target".
document.addEventListener("dragover", (e) => {
  if (active && !e.defaultPrevented) noTarget(e);
});
document.addEventListener("dragend", endDrag);
document.addEventListener("drop", () => setTimeout(endDrag, 0));
