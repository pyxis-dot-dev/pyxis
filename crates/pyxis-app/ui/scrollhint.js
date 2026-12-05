// "There is more below": a hint for dialogs that scroll in a small window.
//
// In an 800x600 window the Settings and Rekey dialogs are taller than the
// window, so they scroll inside. Nothing told you that, and the last
// section looked cut off. Here we add the class `more-below` to a dialog
// while its content continues below the visible part; style.css then draws
// a shadow over the sticky button row and the words "▾ More below".
//
// The hint must not change the dialog's size (no extra border or in-flow
// label): that would fire ResizeObserver again and loop. Only classes are
// toggled (our CSP forbids inline styles), and nothing here reads or shows
// any file name.

/** True when part of `node`'s content is hidden below its visible area. */
export function hasMoreBelow({ scrollTop, clientHeight, scrollHeight }) {
  // 2 px of slack: browsers round fractional sizes differently.
  return scrollTop + clientHeight < scrollHeight - 2;
}

/** Watches every <dialog class="scroll-hint"> on the page. */
export function initScrollHints(root = document) {
  for (const dialog of root.querySelectorAll("dialog.scroll-hint")) {
    let scheduled = false;
    const update = () => {
      scheduled = false;
      const on = dialog.open && hasMoreBelow(dialog);
      if (dialog.classList.contains("more-below") === on) return;
      dialog.classList.toggle("more-below", on);
    };
    // One pass per frame: ResizeObserver must not toggle in its own callback.
    const schedule = () => {
      if (scheduled) return;
      scheduled = true;
      requestAnimationFrame(update);
    };
    dialog.addEventListener("scroll", schedule, { passive: true });
    // Opening a dialog sets its `open` attribute: check once it is drawn.
    new MutationObserver(schedule).observe(dialog, {
      attributes: true,
      attributeFilter: ["open"],
    });
    // Content can change height while open (an error appears, a <details>
    // opens), and so can the window.
    const resize = new ResizeObserver(schedule);
    resize.observe(dialog);
    if (dialog.firstElementChild) resize.observe(dialog.firstElementChild); // the <form>
    dialog.addEventListener("toggle", schedule, true); // <details> inside
    window.addEventListener("resize", schedule);
  }
}
