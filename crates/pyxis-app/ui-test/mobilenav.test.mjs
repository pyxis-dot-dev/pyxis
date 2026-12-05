// Node tests for ui/mobilenav.js (the phone's Back and bottom navigation). Run: node --test crates/pyxis-app/ui-test/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { activeTab, backAction, keyboardInset, wantsBackEntry } from "../ui/mobilenav.js";

const vault = (more = {}) => ({
  screen: "vault",
  dialogs: 0,
  menu: false,
  viewer: false,
  searchOpen: false,
  selecting: false,
  filtered: false,
  folder: "",
  ...more,
});

test("Back closes what is on top first, one step at a time", () => {
  // Everything at once: the order is dialog, menu, viewer, selection, filter, search row, folder.
  let s = vault({ dialogs: 2, menu: true, viewer: true, selecting: true, filtered: true, searchOpen: true, folder: "a/b" });
  const steps = [];
  for (;;) {
    const action = backAction(s);
    steps.push(action);
    if (action === "lock") break;
    if (action === "close-dialog") s = { ...s, dialogs: s.dialogs - 1 };
    else if (action === "close-menu") s = { ...s, menu: false };
    else if (action === "close-viewer") s = { ...s, viewer: false };
    else if (action === "clear-selection") s = { ...s, selecting: false };
    else if (action === "clear-filter") s = { ...s, filtered: false };
    else if (action === "close-search") s = { ...s, searchOpen: false };
    else if (action === "up") s = { ...s, folder: s.folder.includes("/") ? s.folder.slice(0, s.folder.lastIndexOf("/")) : "" };
    else assert.fail(`unexpected ${action}`);
    assert.ok(steps.length < 20, "terminates");
  }
  assert.deepEqual(steps, [
    "close-dialog",
    "close-dialog",
    "close-menu",
    "close-viewer",
    "clear-selection",
    "clear-filter",
    "close-search",
    "up",
    "up",
    "lock",
  ]);
});

test("Back in a nested folder goes up one level at a time and stays armed until the top", () => {
  let folder = "photos/vacation/2024";
  const steps = [];
  for (;;) {
    const s = vault({ folder });
    assert.equal(wantsBackEntry(s), true, `re-arm while in ${folder || "the top folder"}`);
    const action = backAction(s);
    steps.push([action, folder]);
    if (action === "lock") {
      assert.equal(folder, "");
      break;
    }
    assert.equal(action, "up");
    folder = folder.includes("/") ? folder.slice(0, folder.lastIndexOf("/")) : "";
  }
  assert.deepEqual(steps, [
    ["up", "photos/vacation/2024"],
    ["up", "photos/vacation"],
    ["up", "photos"],
    ["lock", ""],
  ]);
});

test("Back at the top of the vault locks; it never just leaves an open vault", () => {
  assert.equal(backAction(vault()), "lock");
  assert.equal(wantsBackEntry(vault()), true, "the vault screen always keeps its history entry");
});

test("Back on the password screen goes to the start screen; on the start screen it leaves", () => {
  assert.equal(backAction({ screen: "password", dialogs: 0 }), "back-to-start");
  assert.equal(backAction({ screen: "start", dialogs: 0 }), "exit");
  assert.equal(wantsBackEntry({ screen: "start", dialogs: 0 }), false);
  // A dialog on the start screen (e.g. an error) closes first.
  assert.equal(backAction({ screen: "start", dialogs: 1 }), "close-dialog");
  assert.equal(wantsBackEntry({ screen: "start", dialogs: 1 }), true);
});

test("the bottom navigation lights the open sheet's tab", () => {
  assert.equal(activeTab(), "files");
  assert.equal(activeTab({ settingsOpen: true }), "settings");
  assert.equal(activeTab({ browseOpen: true, browseTab: "tags" }), "tags");
  assert.equal(activeTab({ browseOpen: true, browseTab: "folders" }), "files");
  assert.equal(activeTab({ browseOpen: false, browseTab: "tags" }), "files");
});

test("the keyboard inset ignores toolbars and rounding", () => {
  assert.equal(keyboardInset(844, 844, 0), 0);
  assert.equal(keyboardInset(844, 800, 0), 0, "a 44px toolbar is not a keyboard");
  assert.equal(keyboardInset(844, 508, 0), 336);
  assert.equal(keyboardInset(844, 508, 20), 316, "scrolled visual viewport");
  assert.equal(keyboardInset(844, NaN, 0), 0);
});
