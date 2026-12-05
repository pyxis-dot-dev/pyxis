import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// 1. Check HTML markup for the start screen buttons and hint text.
test("the desktop start screen has both buttons and updated hint", () => {
  const html = readFileSync(new URL("../ui/index.html", import.meta.url), "utf8");
  const startMatch = html.match(/<main id="screen-start"[\s\S]*?<\/main>/);
  assert.ok(startMatch, "screen-start exists in index.html");
  const startHtml = startMatch[0];

  assert.match(
    startHtml,
    /<button id="btn-pick" class="[^"]*desktop-only[^"]*">Open vault…<\/button>/,
    "has #btn-pick desktop-only button",
  );
  assert.match(
    startHtml,
    /<button id="btn-new" class="[^"]*desktop-only[^"]*">New vault…<\/button>/,
    "has #btn-new desktop-only button",
  );
  assert.match(
    startHtml,
    /Open a vault, or create a new one\./,
    "has minimal hint text",
  );
});

// 2. Test #btn-new click handling for empty, vault, and other kinds.
const origSetInterval = globalThis.setInterval;
globalThis.setInterval = (...args) => {
  const timer = origSetInterval(...args);
  timer.unref?.();
  return timer;
};

const elements = new Map();
function getEl(id) {
  if (!elements.has(id)) {
    const listeners = new Map();
    const classListSet = new Set();
    const el = {
      id,
      classList: {
        toggle: (c, force) => {
          if (force === undefined) {
            if (classListSet.has(c)) classListSet.delete(c);
            else classListSet.add(c);
          } else if (force) {
            classListSet.add(c);
          } else {
            classListSet.delete(c);
          }
        },
        add: (c) => classListSet.add(c),
        remove: (c) => classListSet.delete(c),
        contains: (c) => classListSet.has(c),
      },
      addEventListener: (type, fn) => {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      dispatchEvent: async (event) => {
        for (const fn of listeners.get(event.type) || []) {
          await fn(event);
        }
      },
      setAttribute: () => {},
      getAttribute: () => null,
      replaceChildren: (...nodes) => {
        el.children = nodes;
        el.textContent = nodes
          .map((n) => (typeof n === "string" ? n : (n.textContent ?? "")))
          .join("");
      },
      append: (...nodes) => {
        el.children.push(...nodes);
        el.textContent += nodes
          .map((n) => (typeof n === "string" ? n : (n.textContent ?? "")))
          .join("");
      },
      focus: () => {},
      style: { setProperty: () => {} },
      dataset: {},
      value: "",
      textContent: "",
      children: [],
      querySelector: () => null,
      querySelectorAll: () => [],
    };
    elements.set(id, el);
  }
  return elements.get(id);
}

let mockFolder = null;

globalThis.Option = class {
  constructor(text, value) {
    this.text = text;
    this.value = value;
  }
};
globalThis.Image = class {};
globalThis.MutationObserver = class {
  observe() {}
  disconnect() {}
};
globalThis.ResizeObserver = class {
  observe() {}
  disconnect() {}
};
globalThis.window = {
  __TAURI__: {
    core: {
      invoke: async (cmd) => {
        if (cmd === "app_info") return { version: "0.1.0", debug: false };
        if (cmd === "get_settings") return { lastVault: null };
        if (cmd === "kdf_presets") return { presets: [], default: "" };
        if (cmd === "pick_folder") return mockFolder;
        return null;
      },
      convertFileSrc: () => "",
    },
    event: {
      listen: () => () => {},
    },
  },
  addEventListener: () => {},
  matchMedia: () => ({ matches: false, addEventListener: () => {} }),
};

globalThis.document = {
  getElementById: (id) => getEl(id),
  querySelector: () => null,
  querySelectorAll: () => [],
  createElement: (tag) => getEl(`dyn-${tag}`),
  createTextNode: (t) => ({ textContent: t }),
  documentElement: { dataset: { platform: "desktop" } },
  addEventListener: () => {},
};

globalThis.localStorage = {
  getItem: () => null,
  setItem: () => {},
};

await import("../ui/main.js");

test("#btn-new with kind 'empty' reaches the 'Create a new vault' password screen", async () => {
  mockFolder = { path: "/path/to/empty", kind: "empty" };
  await getEl("btn-new").dispatchEvent({ type: "click" });

  assert.equal(getEl("password-title").textContent, "Create a new vault");
  assert.equal(getEl("password-folder").textContent, "/path/to/empty");
  assert.equal(getEl("btn-password-go").textContent, "Create vault");
  assert.equal(getEl("screen-password").classList.contains("hidden"), false);
  assert.equal(getEl("screen-start").classList.contains("hidden"), true);
});

test("#btn-new with kind 'vault' unlocks existing vault and shows note", async () => {
  mockFolder = { path: "/path/to/vault", kind: "vault" };
  await getEl("btn-new").dispatchEvent({ type: "click" });

  assert.equal(getEl("password-title").textContent, "Unlock vault");
  assert.equal(getEl("password-folder").textContent, "/path/to/vault");
  assert.equal(getEl("btn-password-go").textContent, "Unlock");
  assert.match(
    getEl("password-status").textContent,
    /That folder already has a vault\./,
  );
  assert.equal(getEl("screen-password").classList.contains("hidden"), false);
});

test("#btn-new with kind 'other' shows error 'Choose an empty folder.'", async () => {
  getEl("password-title").textContent = "unchanged";
  mockFolder = { path: "/path/to/other", kind: "other" };
  await getEl("btn-new").dispatchEvent({ type: "click" });

  assert.equal(getEl("password-title").textContent, "unchanged");
  assert.match(getEl("start-error").textContent, /Choose an empty folder\./);
});
