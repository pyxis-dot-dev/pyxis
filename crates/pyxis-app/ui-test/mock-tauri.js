// A fake `window.__TAURI__` for testing the real ui/ files in a normal browser.
// It is injected (by run_ui_tests.py) before any page script runs.
// `window.__MOCK_FILES` (a list of [name, size]) is injected just before this.
//
// NOT part of the shipped app.
(() => {
  // Frequent diag.js timers would fire thousands of times when a test jumps
  // the fake clock (auto-lock). The diagnostics test turns this off.
  window.__PYXIS_DIAG_QUIET = true;

  const mock = {
    calls: [], // every invoke: { cmd, args }
    listeners: {}, // event name -> [handlers]
    fullscreen: false,
    unlocked: false,
    cancelRequested: false,
    nextId: 1,
    entries: [],
    // Stands in for the Linux loopback server's secret: a new one per unlock.
    videoToken: null,
    // What "Choose folder…" returns: "vault" (unlock) or "empty" (create).
    pickKind: "vault",
    // The algorithm of the existing test vault, and of the open one.
    vaultAlgorithm: "AES-256-GCM",
    algorithm: null,
    // The vault's password (change_password changes it).
    password: "correct horse",
    // Rekey simulation: how many steps, and at which one the new key is
    // "committed" (after that, Cancel no longer stops it).
    rekeySteps: 20,
    rekeyCommitAt: 12,
    rekeyStepMs: 25,
    // Paths "dropped" on the window (Rust keeps them; the page never sees them).
    dropped: null,
    // Set by a test to pretend the remembered folder was moved away.
    lastVaultMissing: false,
    // "Delete originals" (importer.rs): the import waiting for the dialog,
    // the originals "wiped" so far (vault names), names that pretend to
    // change during the import (kept), and how fast each step is.
    pendingImport: null,
    wipedOriginals: [],
    changedOriginals: [],
    discardedImports: 0,
    importStepMs: 15,
    // Step 11c. The vault's Argon2 preset ("balanced" unless created
    // otherwise), how long the fake benchmark takes, a tags problem to
    // report (an error object like Rust's), read-only tags, an error the
    // next unlock fails with, and "the vault changed on disk".
    strength: "balanced",
    benchmarkMs: 150,
    tagsProblem: null,
    tagsReadOnly: false,
    unlockFails: null,
    vaultChanged: false,
    // Commands that never answer (see invoke below).
    hang: new Set(),
  };
  window.__mock = mock;

  // Rust's errors are objects (src/errors.rs): { code, message, hint, detail }.
  // Some handlers below still throw plain strings, like older code paths;
  // the page must handle both (ui/errors.js).
  const fail = (code, message, hint = "", detail = "") => {
    throw { code, message, hint, detail };
  };
  const WRONG = [
    "wrong-password",
    "Wrong password, or the vault's key file (vault.pxh) is damaged. The two look the same to the encryption, on purpose.",
    "Check Caps Lock and the keyboard layout, then try again. If you're sure the password is right, restore vault.pxh from a backup.",
    "wrong password or corrupted vault header",
  ];
  // Same presets as pyxis-core kdf.rs (numbers and warnings).
  const PRESETS = [
    { id: "low", label: "Low", memoryMib: 19, iterations: 2, parallelism: 1, warning: "Low makes each password guess cheap for an attacker. Use it only for slow devices, with a long passphrase.", memoryWarning: null },
    { id: "balanced", label: "Balanced", memoryMib: 64, iterations: 3, parallelism: 1, warning: null, memoryWarning: null },
    { id: "high", label: "High", memoryMib: 256, iterations: 3, parallelism: 1, warning: null, memoryWarning: null },
    { id: "paranoid", label: "Paranoid", memoryMib: 1024, iterations: 4, parallelism: 1, warning: "Paranoid needs 1 GiB of free memory on EVERY device that opens this vault.", memoryWarning: "This computer has little free memory for this setting (about 1.5 GiB available)." },
  ];
  const checkStrength = (name) => {
    if (name === undefined || name === null) return null;
    if (!PRESETS.some((p) => p.id === name)) fail("invalid-input", `Unknown strength "${name}".`, "Choose Low, Balanced, High or Paranoid.");
    return name;
  };
  // A rough copy of tags.rs normalize_tag (Rust is the real authority).
  const tagRule = (raw) => {
    const t = String(raw).normalize("NFC");
    if (/[\u200B-\u200D\u2060\uFEFF\u202A-\u202E\u2066-\u2069\p{Cc}]/u.test(t)) fail("invalid-input", "That tag contains characters that aren't allowed.", "Use letters, numbers, spaces and punctuation.");
    const tag = t.trim().replace(/\s+/gu, " ");
    if (!tag) fail("invalid-input", "A tag can't be empty.", "Type a name for the tag.");
    if ([...tag].length > 48) fail("invalid-input", "A tag can have at most 48 characters.", "Choose a shorter tag.");
    return tag;
  };
  const tagKey = (t) => t.toLowerCase().normalize("NFC");
  const tagged = (e, tag) => (e.tags ?? []).some((t) => tagKey(t) === tagKey(tag));
  const allTags = () => {
    const counts = new Map();
    for (const e of mock.entries) {
      for (const t of e.tags ?? []) {
        const slot = counts.get(tagKey(t)) ?? { name: t, count: 0 };
        slot.count += 1;
        counts.set(tagKey(t), slot);
      }
    }
    return [...counts.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, v]) => v);
  };
  // Like tagcmds.rs: folders stand for every file inside.
  const filesFor = (items) => {
    const ids = new Set();
    for (const item of items) {
      if (item.type === "folder") mock.entries.filter((e) => e.name.startsWith(`${item.path}/`)).forEach((e) => ids.add(e.id));
      else ids.add(item.id);
    }
    return mock.entries.filter((e) => ids.has(e.id) && !isMarker(e.name));
  };
  const tagsWritable = () => {
    if (!mock.unlocked) fail("vault-locked", "The vault is locked.", "Unlock it first.");
    if (mock.tagsReadOnly) fail("unsupported-version", "The tags were saved by a newer version of Pyxis.", "Update Pyxis to change tags.");
  };

  // "Delete originals" ticked: like lib.rs start_import, keep the list
  // here and only tell the page how many (never which paths).
  function park(prefix, names, mode) {
    const token = `t${Math.random().toString(16).slice(2)}`;
    mock.pendingImport = { token, prefix, names, mode };
    const pending = { token, files: names.length, bytes: names.length * 100 };
    // Android plain delete: PendingView.mode = "delete" (absent on a computer).
    if (mode) pending.mode = mode;
    return { added: 0, errors: [], cancelled: false, wipe: null, pending };
  }

  // The app's settings file (Rust: config.rs). Kept in sessionStorage so it
  // survives page.reload(), like the real file survives a restart.
  // (Test-only: the real page never stores settings in the browser.)
  const CONFIG_KEY = "__mock_settings_file";
  const DEFAULT_CONFIG = {
    autoLockMinutes: 15,
    lockWhenHidden: false,
    playbackKeepsUnlocked: false,
    rememberLastVault: true,
    lastVault: null,
    wipeAfterImport: false,
    containerGrow: "ask",
  };
  const readConfig = () => ({ ...DEFAULT_CONFIG, ...JSON.parse(sessionStorage.getItem(CONFIG_KEY) ?? "{}") });
  const writeConfig = (c) => sessionStorage.setItem(CONFIG_KEY, JSON.stringify(c));
  mock.config = readConfig;
  mock.setConfig = (patch) => writeConfig({ ...readConfig(), ...patch });
  const settingsView = (notice = null) => {
    const c = readConfig();
    return {
      ...c,
      lastVault: c.lastVault ? { path: c.lastVault, name: c.lastVault.split("/").pop() } : null,
      autoLockChoices: [0, 1, 5, 15, 30],
      notice,
    };
  };
  const remember = (path) => {
    const c = readConfig();
    if (c.rememberLastVault) writeConfig({ ...c, lastVault: path });
  };

  // Same rules as media::kind_of in Rust.
  const kindOf = (name) => {
    const last = name.split("/").pop();
    const dot = last.lastIndexOf(".");
    const ext = dot > 0 ? last.slice(dot + 1).toLowerCase() : "";
    if (["jpg", "jpeg", "jfif", "png", "gif", "webp", "bmp", "avif"].includes(ext)) return "image";
    if (["mp4", "m4v", "webm", "mov", "mkv", "avi", "ogv"].includes(ext)) return "video";
    return "other";
  };
  const hexId = (n) => n.toString(16).padStart(32, "0");
  const addEntry = (name, size) => {
    const entry = { id: hexId(mock.nextId++), name, size, kind: kindOf(name) };
    mock.entries.push(entry);
    return entry;
  };
  for (const [name, size] of window.__MOCK_FILES) addEntry(name, size);

  const emit = (event, payload) => (mock.listeners[event] ?? []).forEach((h) => h({ event, payload }));
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  const handlers = {
    pick_vault: () => ({ path: "/home/user/test-vault", kind: mock.pickKind }),
    pick_folder: () => ({ path: "/home/user/test-vault", kind: mock.pickKind }),
    unlock: ({ password }) => {
      if (mock.unlockFails) fail(...mock.unlockFails);
      if (password !== mock.password) fail(...WRONG);
      mock.unlocked = true;
      remember("/home/user/test-vault");
      mock.algorithm = mock.vaultAlgorithm; // read from the vault, not chosen
      mock.videoToken = `tok${Math.random().toString(16).slice(2)}`;
    },
    // Same rules as lib.rs::parse_algorithm.
    create_vault: ({ algorithm, strength }) => {
      mock.strength = checkStrength(strength) ?? "balanced";
      const names = { xchacha20poly1305: "XChaCha20-Poly1305", aes256gcm: "AES-256-GCM" };
      if (algorithm !== undefined && !names[algorithm]) throw `Unknown encryption algorithm "${algorithm}".`;
      mock.unlocked = true;
      remember("/home/user/test-vault");
      mock.algorithm = names[algorithm ?? "xchacha20poly1305"];
      mock.videoToken = `tok${Math.random().toString(16).slice(2)}`;
    },
    vault_info: () => {
      if (!mock.unlocked) throw "The vault is locked.";
      return {
        algorithm: mock.algorithm,
        algorithmId: mock.algorithm === "AES-256-GCM" ? 2 : 1,
        format: mock.format ?? "folder",
        readOnly: !!mock.readOnly,
        warning: mock.warning ?? null,
        features: mock.features,
      };
    },
    check_container: () => {
      if (!mock.unlocked) throw "The vault is locked.";
      return mock.checkReport ?? { headerOk: true, slots: [], fullyOk: true, healthy: [], damaged: [], partial: [] };
    },
    pick_recover_dest: () => mock.recoverDest ?? "/home/user/recovered",
    recover_dest_from_name: ({ name }) => `/data/vaults/${name}`,
    recover_container: ({ dest, password, includePartial }) => {
      if (!mock.unlocked) throw "The vault is locked.";
      if (!password || password.length < 8) fail("invalid-input", "Choose a longer password.");
      return mock.salvageReport ?? { dest, usedOlderGeneration: false, recovered: [], partialRecovered: [], lost: [], partialSkipped: includePartial ? [] : [] };
    },
    lock: () => {
      mock.unlocked = false;
      mock.cancelRequested = true; // Rust's Lock raises the cancel flag too
      mock.algorithm = null;
      mock.videoToken = null; // the server "stops"
      mock.dropped = null;
      mock.pendingImport = null; // Rust forgets a waiting import on Lock
    },

    // ---- Settings (panel.rs) ----
    get_settings: () => settingsView(),
    // watchdog.rs: tests can set mock.lag = { worstMs, waitingMs } once.
    diag_ping: () => {
      const lag = mock.lag ?? { worstMs: 0, waitingMs: 0 };
      mock.lag = null;
      return lag;
    },
    // Like Rust's `deny_unknown_fields`: these keys only (wipeAfterImport
    // and the other optionals below).
    save_settings: ({ settings }) => {
      const keys = ["autoLockMinutes", "lockWhenHidden", "playbackKeepsUnlocked", "rememberLastVault"];
      const sent = Object.keys(settings).filter((k) => k !== "wipeAfterImport" && k !== "deleteAfterImport" && k !== "containerGrow");
      // Android only (platform.rs Feature::DeleteOriginals).
      if (settings.deleteAfterImport === true && mock.platform !== "android") {
        fail("not-on-this-device", "The plain \"delete originals\" is only for Android.", "On a computer, use \"Delete originals after import\" in Settings.");
      }
      if (settings.wipeAfterImport !== undefined && typeof settings.wipeAfterImport !== "boolean") {
        throw "mock: wipeAfterImport must be true or false";
      }
      if (sent.sort().join() !== [...keys].sort().join()) throw "mock: unexpected settings keys";
      if (![0, 1, 5, 15, 30].includes(settings.autoLockMinutes)) throw "That auto-lock time isn't one of the choices.";
      if (settings.containerGrow !== undefined && !["auto", "ask"].includes(settings.containerGrow)) {
        throw "That container grow mode isn't one of the choices.";
      }
      const c = { ...readConfig(), ...settings };
      if (!c.rememberLastVault) c.lastVault = null;
      writeConfig(c);
      return settingsView();
    },
    forget_last_vault: () => {
      writeConfig({ ...readConfig(), lastVault: null });
      return settingsView();
    },
    open_last_vault: () => {
      const c = readConfig();
      if (!c.lastVault) throw "No vault is remembered.";
      if (mock.lastVaultMissing) throw "The remembered folder isn't there (moved, renamed, or on a drive that isn't connected).";
      return { path: c.lastVault, kind: "vault" };
    },
    app_info: () => ({
      version: "0.1.0",
      git: "testhash",
      license: "MIT OR Apache-2.0",
      minPasswordChars: 8,
      configFile: "/home/user/.config/dev.pyxis.app/settings.json",
    }),
    vault_details: () => {
      if (!mock.unlocked) throw "The vault is locked.";
      return {
        folder: "/home/user/test-vault",
        algorithm: mock.algorithm,
        kdfMemoryKib: PRESETS.find((p) => p.id === mock.strength).memoryMib * 1024,
        kdfIterations: PRESETS.find((p) => p.id === mock.strength).iterations,
        kdfParallelism: 1,
        strength: PRESETS.find((p) => p.id === mock.strength).label,
        index: "present (4 KiB, encrypted)",
        // Container sizes only when a test sets `mock.pages` (Grow…).
        ...(mock.pages
          ? { pageSize: 1048576, pageCount: mock.pages, freePages: 2, reservedBytes: mock.pages * 1048576,
              nextPageCount: mock.pages * 2, nextReservedBytes: mock.pages * 2 * 1048576 }
          : {}),
      };
    },
    // Like panel.rs grow_container plus lib.rs grow_progress_event: the
    // grow reports bytes written ("Growing vault… 50%"), then an open bar
    // while it saves. `mock.growMs` slows each step down.
    grow_container: async () => {
      if (!mock.unlocked) throw "The vault is locked.";
      const next = (mock.pages ?? 8) * 2;
      const total = (next - (mock.pages ?? 8)) * 1048576;
      for (const done of [0, total / 2, total]) {
        emit("progress", { label: "Growing vault…", done, total, cancellable: false });
        await sleep(mock.growMs ?? 50);
      }
      emit("progress", { label: "Saving the larger vault…", done: 0, total: 0, cancellable: false });
      await sleep(mock.growMs ?? 50);
      mock.pages = next;
      return { pageSize: 1048576, pageCount: next, reservedBytes: next * 1048576, freePages: next / 2 };
    },
    // Like panel.rs vault_size: sizes of the encrypted files + free space.
    // `mock.freeBytes` lets a test pretend the disk is (nearly) full.
    vault_size: () => {
      if (!mock.unlocked) throw "The vault is locked.";
      const bytes = mock.entries.reduce((sum, e) => sum + e.size + 100, 0);
      return { bytes, files: mock.entries.length, freeBytes: mock.freeBytes ?? 50 * 1024 ** 3 };
    },
    // Same checks and messages as panel.rs change_password.
    change_password: async ({ currentPassword, newPassword, strength }) => {
      if (!mock.unlocked) throw "The vault is locked.";
      const wanted = checkStrength(strength);
      if ([...newPassword].length < 8) throw "The new password is too short: use at least 8 characters.";
      if (newPassword === currentPassword) throw "The new password is the same as the current one.";
      await sleep(50); // Argon2 "takes a moment"
      if (currentPassword !== mock.password) {
        fail("wrong-password", "The current password is wrong.", "Type it again; nothing was changed.", "wrong password or corrupted vault header");
      }
      mock.password = newPassword;
      if (wanted) mock.strength = wanted;
    },
    // Re-encrypts in `rekeySteps` steps. Before `rekeyCommitAt`, Cancel or
    // Lock roll back; after it, it always finishes (like pyxis-core).
    rekey_vault: async ({ password }) => {
      if (!mock.unlocked) throw "The vault is locked.";
      if (mock.rekeying) throw "A rekey is already running.";
      mock.cancelRequested = false;
      await sleep(20);
      if (password !== mock.password) throw "Wrong password. Nothing was changed.";
      if (mock.rekeyFails) throw mock.rekeyFails; // e.g. a full disk
      mock.rekeying = true;
      try {
        // Read the step count every time, so a test can end a long rekey.
        for (let done = 0; done < mock.rekeySteps; done += 1) {
          const total = mock.rekeySteps;
          const committed = done >= mock.rekeyCommitAt;
          if (!committed && (mock.cancelRequested || !mock.unlocked)) {
            return { reencrypted: 0, damaged: 0, indexError: null, cancelled: true, locked: !mock.unlocked };
          }
          emit("progress", {
            label: committed ? "Rekey: finishing (can't be cancelled now)…" : `Rekey: re-encrypting [${done + 1}/${total}]`,
            done,
            total,
            cancellable: !committed,
          });
          await sleep(mock.rekeyStepMs);
        }
        mock.rekeys = (mock.rekeys ?? 0) + 1;
        return { reencrypted: mock.entries.length, damaged: 0, indexError: null, cancelled: false, locked: !mock.unlocked };
      } finally {
        mock.rekeying = false;
      }
    },
    // Imports what Rust kept from the last drop (see mock.drop below).
    import_dropped: async ({ prefix, wipe }) => {
      if (!mock.unlocked) throw "The vault is locked.";
      const names = mock.dropped;
      mock.dropped = null;
      if (!names) throw "Nothing was dropped (or the drop is too old). Drop the files again.";
      if (wipe) return park(prefix, names);
      mock.cancelRequested = false;
      let added = 0;
      for (const name of names) {
        if (mock.cancelRequested) break;
        emit("progress", { label: `Encrypting [${added + 1}/${names.length}] ${name}`, done: added, total: names.length, cancellable: true });
        await sleep(15);
        addEntry(prefix ? `${prefix}/${name}` : name, 100);
        added += 1;
      }
      return { added, errors: [], cancelled: mock.cancelRequested };
    },
    // Like the Linux build: videos come from a loopback URL with a token.
    // (run_ui_tests.py serves http://pyxis.test/loop/<token>/video/<id>.)
    video_source: () => {
      if (!mock.unlocked) throw "The vault is locked.";
      return `http://pyxis.test/loop/${mock.videoToken}/`;
    },
    // Sealed video thumbnail (container pages). The real Rust side validates
    // JPEG/WebP; the mock just records the call.
    save_video_thumb: ({ id, bytes }) => {
      if (!mock.unlocked) throw "The vault is locked.";
      if (!mock.entries.some((e) => e.id === id && e.kind === "video")) {
        fail("invalid-input", "only videos can have a video thumbnail");
      }
      if (!Array.isArray(bytes) || bytes.length < 3) {
        fail("invalid-input", "thumbnail refused (empty image)");
      }
      mock.videoThumbs = mock.videoThumbs || {};
      mock.videoThumbs[id] = bytes.length;
    },
    // Same answers as video::note_problem in Rust, for the test files.
    video_problem: ({ id }) => {
      if (!mock.unlocked) throw "The vault is locked.";
      const entry = mock.entries.find((e) => e.id === id);
      if (!entry) return null;
      if (entry.name.includes("broken")) return "damaged";
      if (entry.name.endsWith(".avi")) return "unsupported";
      return null;
    },
    // With `mock.indexing = { left: N }` set, this behaves like a listing
    // that has to (re)build the index: "Indexing…" progress, stoppable with
    // Cancel or Lock, unchecked files reported as `pending` (like Rust).
    list_entries: async () => {
      if (!mock.unlocked) throw "The vault is locked.";
      if (mock.vaultChanged) {
        fail("vault-changed", "The vault was changed by another program while it was open here.", "Lock and unlock it again to see the current state.", "vault.pxh differs from the copy read at unlock");
      }
      let pending = 0;
      if (mock.indexing) {
        mock.cancelRequested = false;
        const total = mock.indexing.left;
        let done = 0;
        while (done < total && !mock.cancelRequested && mock.unlocked) {
          done += 1;
          emit("progress", { label: `Indexing… ${done}/${total}`, done, total });
          await sleep(10);
        }
        mock.indexing.left = total - done;
        pending = mock.indexing.left;
        if (pending === 0) mock.indexing = null;
        // Rust refuses to hand names to a page that locked meanwhile.
        // `answerAfterLock` pretends it didn't, to test the page's own guard.
        if (!mock.unlocked && !mock.answerAfterLock) throw "The vault is locked.";
      }
      // Files not indexed yet aren't listed (the real list holds only what
      // was checked); the mock just hides the last one.
      const shown = pending > 0 ? mock.entries.slice(0, -1) : mock.entries;
      // Like lib.rs list_entries: empty-folder markers become `folders`.
      const files = shown.filter((e) => !isMarker(e.name));
      const folders = shown.filter((e) => isMarker(e.name)).map((e) => parentOf(e.name));
      return {
        entries: files.map((e) => ({ ...e, tags: [...(e.tags ?? [])] })),
        tags: allTags(),
        tagsProblem: mock.tagsProblem,
        tagsReadOnly: mock.tagsReadOnly,
        folders,
        damaged: 1,
        pending,
      };
    },
    add_files: async ({ prefix, wipe }) => {
      // Android's picker is another app's screen: the page is hidden while
      // it is open (Rust doesn't lock for that; lib.rs lock_in_background).
      if (mock.pickerHides) {
        const setHidden = (hidden) => {
          Object.defineProperty(document, "hidden", { configurable: true, get: () => hidden });
          Object.defineProperty(document, "visibilityState", {
            configurable: true,
            get: () => (hidden ? "hidden" : "visible"),
          });
          document.dispatchEvent(new Event("visibilitychange"));
        };
        setHidden(true);
        await sleep(100);
        setHidden(false);
      }
      if (wipe) return park(prefix, mock.pickFiles ?? ["new-photo.jpg"]);
      const name = prefix ? `${prefix}/new-photo.jpg` : "new-photo.jpg";
      for (let done = 0; done <= 100; done += 50) {
        emit("progress", { label: `Encrypting [1/1] ${name}`, done, total: 100 });
        await sleep(30);
      }
      addEntry(name, 100);
      if (mock.pickProblems) return { added: 1, errors: [], cancelled: false, problems: mock.pickProblems };
      return { added: 1, errors: [], cancelled: false };
    },
    // Simulates a long import that only ends when Cancel is pressed.
    add_folder: async ({ prefix, wipe }) => {
      if (wipe) return park(prefix, mock.folderFiles ?? ["Imported/a.jpg", "Imported/b.jpg", "Imported/c.jpg"]);
      mock.cancelRequested = false;
      let done = 0;
      while (!mock.cancelRequested && done < 1000) {
        emit("progress", { label: `Encrypting [2/50] ${prefix}/Imported/file.jpg`, done: done * 1000, total: 1e6 });
        done += 1;
        await sleep(20);
      }
      return { added: 1, errors: ["Imported/link.jpg: symbolic link, skipped (links are never followed)"], cancelled: mock.cancelRequested };
    },
    // ---- Tags (tagcmds.rs) ----
    tags_add: ({ items, tag }) => {
      tagsWritable();
      const name = tagRule(tag);
      const files = filesFor(items);
      let changed = 0;
      for (const e of files) {
        if (tagged(e, name)) continue;
        if ((e.tags ?? []).length >= 32) fail("invalid-input", "A file can have at most 32 tags.", "Remove a tag first.");
        // Reuse the existing spelling, like Rust (one tag, one spelling).
        const existing = allTags().find((t) => tagKey(t.name) === tagKey(name));
        e.tags = [...(e.tags ?? []), existing ? existing.name : name];
        changed += 1;
      }
      return { changed, files: files.length, tag: allTags().find((t) => tagKey(t.name) === tagKey(name))?.name ?? name };
    },
    tags_remove: ({ items, tag }) => {
      tagsWritable();
      const name = tagRule(tag);
      const files = filesFor(items);
      let changed = 0;
      for (const e of files) {
        if (!tagged(e, name)) continue;
        e.tags = e.tags.filter((t) => tagKey(t) !== tagKey(name));
        changed += 1;
      }
      return { changed, files: files.length, tag: name };
    },
    tags_rename: ({ from, to }) => {
      tagsWritable();
      const name = tagRule(to);
      const hits = mock.entries.filter((e) => tagged(e, from));
      if (!hits.length) fail("not-found", `There is no tag “${from}”.`, "It may have been renamed or deleted meanwhile.");
      for (const e of hits) {
        e.tags = e.tags.filter((t) => tagKey(t) !== tagKey(from) && tagKey(t) !== tagKey(name));
        e.tags.push(name);
      }
      return { changed: hits.length, files: hits.length, tag: name };
    },
    tags_delete: ({ tag }) => {
      tagsWritable();
      const hits = mock.entries.filter((e) => tagged(e, tag));
      if (!hits.length) fail("not-found", `There is no tag “${tag}”.`, "It may have been renamed or deleted meanwhile.");
      for (const e of hits) e.tags = e.tags.filter((t) => tagKey(t) !== tagKey(tag));
      return { changed: hits.length, files: hits.length, tag };
    },

    // ---- Argon2 strength (strength.rs) ----
    kdf_presets: () => ({ presets: PRESETS, default: "balanced" }),
    kdf_benchmark: async () => {
      mock.benchmarks = (mock.benchmarks ?? 0) + 1;
      await sleep(mock.benchmarkMs);
      const base = 400; // "Balanced takes 0.4 s here"
      const work = (p) => p.memoryMib * p.iterations;
      const ref = work(PRESETS[1]);
      return PRESETS.map((p) => ({ id: p.id, millis: Math.round((base * work(p)) / ref) }));
    },

    cancel_operation: () => {
      mock.cancelRequested = true;
    },
    // Like lib.rs: only the waiting list, once, by its token.
    confirm_import: async ({ token, wipe, delete: plainDelete }) => {
      const waiting = mock.pendingImport;
      mock.pendingImport = null;
      if (!waiting || waiting.token !== token) throw "That import is no longer waiting; please choose the files again.";
      if (!mock.unlocked) throw "The vault is locked.";
      mock.cancelRequested = false;
      const { prefix, names } = waiting;
      const stopped = () => mock.cancelRequested || !mock.unlocked;
      let added = 0;
      let cancelled = false;
      for (const name of names) {
        if (stopped()) {
          cancelled = true;
          break;
        }
        emit("progress", { label: `Encrypting [${added + 1}/${names.length}] ${name}`, done: added, total: names.length, cancellable: true });
        await sleep(mock.importStepMs);
        addEntry(prefix ? `${prefix}/${name}` : name, 100);
        added += 1;
      }
      // Android plain delete (importer::delete_originals): only for a list
      // parked for it, never after Cancel; apps may refuse (mock.undeletable).
      if (!wipe && plainDelete && waiting.mode === "delete") {
        const deleted = { deleted: 0, kept: 0, deletedFiles: [], notDeleted: [], notImported: names.length - added };
        for (const name of names.slice(0, added)) {
          if (cancelled) {
            deleted.notDeleted.push({ file: name, code: "cancelled", message: "The import was cancelled, so no original was deleted.", hint: "", detail: "" });
          } else if (mock.undeletable.includes(name)) {
            deleted.notDeleted.push({ file: name, code: "delete-not-allowed", message: "The app that holds the original didn't let Pyxis delete it.", hint: "The copy in the vault is fine. Delete the original yourself in the app it came from (Gallery, Files, ...).", detail: "" });
          } else {
            deleted.deleted += 1;
            deleted.deletedFiles.push(name);
            mock.deletedOriginals.push(name);
          }
        }
        deleted.kept = names.length - deleted.deleted;
        return { added, errors: [], cancelled, wipe: null, pending: null, deleted };
      }
      if (!wipe) return { added, errors: [], cancelled, wipe: null, pending: null };
      // The wipe phase (importer::wipe_originals): nothing at all after a
      // cancelled import; otherwise one file at a time, Cancel between files.
      const report = { wiped: 0, kept: 0, reasons: [], notes: [], foldersRemoved: 0 };
      if (cancelled) {
        if (added) report.reasons.push(`${added} imported file${added === 1 ? "" : "s"} kept: the import was cancelled, so nothing was deleted`);
      } else {
        for (const [n, name] of names.entries()) {
          if (stopped()) {
            report.reasons.push(`${names.length - n} file${names.length - n === 1 ? "" : "s"} kept: cancelled before ${names.length - n === 1 ? "it was" : "they were"} deleted`);
            cancelled = true;
            break;
          }
          emit("progress", { label: `Deleting originals [${n + 1}/${names.length}] ${name}`, done: n, total: names.length, cancellable: true });
          await sleep(mock.importStepMs);
          if (mock.changedOriginals.includes(name)) {
            report.reasons.push(`${name}: kept, it changed during the import`);
          } else {
            mock.wipedOriginals.push(name);
            report.wiped += 1;
          }
        }
      }
      report.kept = names.length - report.wiped;
      return { added, errors: [], cancelled, wipe: report, pending: null };
    },
    discard_import: ({ token }) => {
      if (mock.pendingImport?.token === token) {
        mock.pendingImport = null;
        mock.discardedImports += 1;
      }
    },
    export_entry: ({ id }) => `/home/user/Desktop/${id}.out`,

    // ---- File manager (src/files.rs, rules from pyxis-core ops.rs) ----
    fm_check: ({ request }) => {
      fmReady();
      const moves = plan(request);
      const { conflicts, caseTwins } = findConflicts(moves, request.op === "copy");
      return {
        count: moves.length,
        conflicts: conflicts.map(({ from, target, kind }) => ({ from, target, kind, canReplace: kind === "exists" })),
        caseTwins,
      };
    },
    fm_apply: async ({ request, decisions = {} }) => {
      fmReady();
      const copy = request.op === "copy";
      const moves = plan(request);
      const { conflicts } = findConflicts(moves, copy);
      const byFrom = new Map(conflicts.map((c) => [c.from, c]));
      // Moves/renames are instant (same id). Copies write new ids; Rust does
      // not report progress or honour Cancel for a copy.
      const out = { done: [], skipped: [], failed: [], replaced: 0, cancelled: false, indexError: null, undo: null, mode: copy ? "reencrypt" : "instant" };
      const taken = new Set(mock.entries.map((e) => e.name));
      mock.cancelRequested = false;
      for (const m of moves) {
        const c = byFrom.get(m.from);
        let to = m.to;
        if (c) {
          const d = decisions[m.from] ?? "skip";
          if (d === "skip" || (d === "replace" && c.kind !== "exists")) {
            out.skipped.push({ from: m.from, reason: "skipped" });
            continue;
          }
          if (d === "keepBoth") {
            for (let n = 2; ; n += 1) {
              const candidate = joinPath(parentOf(to), withNumber(leafOf(to), n));
              if (!taken.has(candidate) && !mock.entries.some((e) => e.name.startsWith(candidate + "/"))) {
                to = candidate;
                break;
              }
            }
          } else if (d === "replace") {
            mock.entries = mock.entries.filter((e) => e.name !== to);
            out.replaced += 1;
          }
        }
        const entry = mock.entries.find((e) => e.id === m.id);
        taken.delete(m.from);
        taken.add(to);
        if (copy) {
          const fresh = addEntry(to, entry.size);
          fresh.tags = [...(entry.tags ?? [])]; // tags follow copies (tags.rs carry_over)
          out.done.push({ from: m.from, to, id: fresh.id });
        } else {
          entry.name = to;
          entry.kind = kindOf(to);
          out.done.push({ from: m.from, to, id: m.id });
        }
      }
      if (!copy) out.undo = out.done.map((d) => ({ id: d.id, name: d.from }));
      return out;
    },
    fm_undo: ({ items }) => {
      fmReady();
      for (const { id, name } of items) {
        if (mock.entries.some((e) => e.name === name && e.id !== id)) {
          throw "Can't undo: one of the old names is in use now. Nothing was changed.";
        }
      }
      const done = [];
      for (const { id, name } of items) {
        const entry = mock.entries.find((e) => e.id === id);
        if (!entry) continue;
        done.push({ from: entry.name, to: name, id });
        entry.name = name;
        entry.kind = kindOf(name);
      }
      return { done, skipped: [], failed: [], replaced: 0, cancelled: false, indexError: null, undo: null, mode: "instant" };
    },
    fm_mkdir: ({ path }) => {
      fmReady();
      if (mock.entries.some((e) => e.name === path || e.name.startsWith(path + "/"))) throw `"${path}" already exists.`;
      addEntry(`${path}/${MARKER}`, 0);
      return path;
    },
    fm_delete: ({ items }) => {
      fmReady();
      const before = mock.entries.length;
      for (const item of items) {
        if (item.type === "folder") mock.entries = mock.entries.filter((e) => !e.name.startsWith(item.path + "/"));
        else mock.entries = mock.entries.filter((e) => e.id !== item.id);
      }
      return { deleted: before - mock.entries.length, errors: [] };
    },
    // Export to a folder (src/files.rs fm_export, pyxis-core export.rs).
    // `mock.exportDest` plays the folder dialog (null = the user closed
    // it). What was "written" is kept in `mock.exported` for the tests.
    fm_export: async ({ items }) => {
      fmReady();
      if (!Array.isArray(items) || !items.length) throw "Nothing is selected.";
      const jobs = [];
      const seen = new Set();
      for (const item of items) {
        if (item.type === "folder") {
          const inside = mock.entries.filter((e) => e.name.startsWith(item.path + "/"));
          if (!inside.length) throw `"${item.path}" was not found`;
          for (const e of inside) {
            if (seen.has(e.id)) continue;
            seen.add(e.id);
            const rel = joinPath(leafOf(item.path), e.name.slice(item.path.length + 1));
            jobs.push(isMarker(rel) ? { dir: parentOf(rel), from: e.name } : { file: rel, from: e.name, size: e.size });
          }
        } else {
          const e = mock.entries.find((x) => x.id === item.id);
          if (!e) throw `"${item.id}" was not found`;
          if (isMarker(e.name) || seen.has(e.id)) continue;
          seen.add(e.id);
          jobs.push({ file: leafOf(e.name), from: e.name, size: e.size });
        }
      }
      const dest = mock.exportDest === undefined ? "/home/user/Exports" : mock.exportDest;
      if (dest === null) return null;
      mock.cancelRequested = false;
      const out = { dest, files: 0, folders: 0, bytes: 0, skipped: [], renamed: [], cancelled: false };
      const written = [];
      const dirs = new Set();
      const fileJobs = jobs.filter((j) => j.file);
      let step = 0;
      for (const j of jobs) {
        if (mock.cancelRequested || !mock.unlocked) {
          out.cancelled = true;
          break;
        }
        const path = j.file ?? j.dir;
        if (path.split("/").some((p) => p === ".." || p === "." || p === "")) {
          out.skipped.push({ from: j.from, reason: `the name "${path}" can't be used safely` });
          continue;
        }
        const parents = (j.file ? parentOf(path) : path).split("/").filter(Boolean);
        for (let i = 1; i <= parents.length; i += 1) {
          const d = parents.slice(0, i).join("/");
          if (!dirs.has(d)) {
            dirs.add(d);
            out.folders += 1;
          }
        }
        if (j.dir) continue;
        emit("progress", { label: "Exporting (decrypting)…", done: step, total: fileJobs.length, cancellable: true });
        await sleep(mock.copyStepMs ?? 10);
        if (mock.cancelRequested || !mock.unlocked) {
          out.cancelled = true; // the file in progress is removed
          break;
        }
        step += 1;
        written.push(path);
        out.files += 1;
        out.bytes += j.size;
      }
      mock.exported = { dest, items, written, dirs: [...dirs].sort() };
      return out;
    },
  };

  // ---- File manager helpers (same rules as pyxis-core ops.rs) ----
  const MARKER = ".pyxis-folder";
  function isMarker(name) {
    return leafOf(name) === MARKER;
  }
  function parentOf(path) {
    const cut = path.lastIndexOf("/");
    return cut < 0 ? "" : path.slice(0, cut);
  }
  function leafOf(path) {
    return path.slice(path.lastIndexOf("/") + 1);
  }
  function joinPath(folder, leaf) {
    return folder ? `${folder}/${leaf}` : leaf;
  }
  function withNumber(leaf, n) {
    const dot = leaf.lastIndexOf(".");
    let stem = dot > 0 ? leaf.slice(0, dot) : leaf;
    const ext = dot > 0 ? leaf.slice(dot) : "";
    stem = stem.replace(/ \(\d+\)$/, "");
    return `${stem} (${n})${ext}`;
  }
  function fmReady() {
    if (!mock.unlocked) throw "The vault is locked.";
    if (mock.rekeying) throw "A rekey is running; try again when it's done.";
  }
  // Request -> [{ id, from, to }] (a folder expands to every entry in it).
  function plan(request) {
    if (!request.items.length) throw "Nothing is selected.";
    const moves = [];
    for (const item of request.items) {
      if (item.type === "entry") {
        if (!/^[0-9a-f]{32}$/.test(item.id)) throw "That isn't a valid entry id.";
        const e = mock.entries.find((x) => x.id === item.id);
        if (!e) throw "That file isn't in the vault any more.";
        const to = request.op === "rename" ? joinPath(parentOf(e.name), request.newName) : joinPath(request.dest ?? "", leafOf(e.name));
        moves.push({ id: e.id, from: e.name, to });
      } else {
        const path = item.path;
        const inside = mock.entries.filter((x) => x.name.startsWith(path + "/"));
        if (!inside.length) throw `No folder called "${path}".`;
        const dest = request.op === "rename" ? joinPath(parentOf(path), request.newName) : joinPath(request.dest ?? "", leafOf(path));
        if (request.op !== "rename" && (dest === path || (request.dest ?? "").startsWith(path + "/") || request.dest === path)) {
          throw `Can't move "${path}" into itself.`;
        }
        for (const x of inside) moves.push({ id: x.id, from: x.name, to: dest + x.name.slice(path.length) });
      }
    }
    if (request.op === "rename" && (!request.newName || request.newName.includes("/"))) throw "That isn't a valid name.";
    return request.op === "copy" ? moves : moves.filter((m) => m.from !== m.to);
  }
  function findConflicts(moves, copy) {
    const moving = new Set(copy ? [] : moves.map((m) => m.id));
    const staying = mock.entries.filter((e) => !moving.has(e.id));
    const names = new Set(staying.map((e) => e.name));
    const conflicts = [];
    const caseTwins = [];
    const seen = new Set();
    for (const m of moves) {
      let kind = null;
      if (names.has(m.to)) kind = "exists";
      else if (staying.some((e) => e.name.startsWith(m.to + "/"))) kind = "folderInTheWay";
      else {
        for (let p = parentOf(m.to); p; p = parentOf(p)) if (names.has(p)) kind = "fileInTheWay";
      }
      if (!kind && seen.has(m.to)) kind = "sameTarget";
      seen.add(m.to);
      if (kind) conflicts.push({ from: m.from, target: m.to, kind });
      const twin = staying.find((e) => e.name !== m.to && e.name.toLowerCase() === m.to.toLowerCase());
      if (twin) caseTwins.push({ name: m.to, twin: twin.name });
    }
    return { conflicts, caseTwins };
  }

  // ---- What the OS + Rust do on drag and drop (lib.rs → panel::on_drag_drop) ----
  mock.emit = emit;
  const accepted = () => mock.unlocked && !mock.rekeying;
  mock.dragEnter = (count) => emit("file-drop", { phase: "enter", count, accepted: accepted() });
  mock.dragLeave = () => emit("file-drop", { phase: "leave", count: 0, accepted: accepted() });
  // `names` are vault names the dropped items become ("Trip/a.jpg" for a
  // dropped folder "Trip"), i.e. what import::plan_dropped would produce.
  mock.drop = (names) => {
    const ok = accepted();
    if (ok) mock.dropped = names;
    emit("file-drop", { phase: "drop", count: names.length, accepted: ok });
  };

  // ---- Android (src/platform.rs) ----------------------------------------------
  // `window.__MOCK_PLATFORM = "android"` (set by run_ui_tests.py for the
  // phone scenarios) makes the mock answer like the Android build: vaults
  // by name in the app's storage, and the same refusals Rust makes.
  mock.platform = window.__MOCK_PLATFORM ?? "desktop";
  mock.mobileVaults = ["Photos"]; // vaults already in the app's storage
  // Sideload build (lib.rs vaults anywhere): `window.__MOCK_ANYWHERE = true`.
  mock.vaultsAnywhere = window.__MOCK_ANYWHERE ?? false;
  mock.knownVaults = []; // folders of vaults elsewhere (settings knownVaults)
  mock.pickedFolder = "/storage/emulated/0/Vaults"; // the folder picker's answer (null = backed out)
  mock.moves = [];
  const android = () => mock.platform === "android";
  const NOT_HERE = {
    pick_folder: "On Android, vaults are kept inside Pyxis itself; you can't choose a folder.",
    import_dropped: "Dropping files isn't available on Android.",
    export_entry: "Exporting isn't available on Android yet: it would put unencrypted copies where other apps can read them.",
    fm_export: "Exporting isn't available on Android yet: it would put unencrypted copies where other apps can read them.",
  };
  {
    const desktopPick = handlers.pick_vault;
    handlers.pick_vault = (args) => {
      if (!android()) return desktopPick(args);
      if (!mock.vaultsAnywhere) fail("not-on-this-device", "On Android, vaults are kept inside Pyxis itself; you can't choose a folder.", "Use Pyxis on a computer for this.");
      if (mock.pickedFolder === null) return null;
      mock.pickKind = "vault";
      return { path: mock.pickedFolder, kind: "vault" };
    };
  }
  for (const [cmd, message] of Object.entries(NOT_HERE)) {
    const real = handlers[cmd];
    handlers[cmd] = (args) => {
      if (android()) fail("not-on-this-device", message, "Use Pyxis on a computer for this.");
      return real(args);
    };
  }
  handlers.platform_info = () => {
    const desktop = !android();
    return {
      platform: desktop ? "desktop" : "android",
      folderPicker: desktop,
      addFolder: true,
      dropImport: desktop,
      export: desktop,
      wipeOriginals: desktop,
      deleteOriginals: !desktop,
      alwaysLockInBackground: !desktop,
      vaultsAnywhere: desktop || mock.vaultsAnywhere,
      // Rust leaves it out of a computer's answer (platform.rs).
      ...(desktop ? {} : { saveToDevice: true }),
    };
  };
  // "Save to device…" (src/devicesave.rs). `mock.saveFolder` plays the
  // picker: the folder's name, null = backed out. What was "saved"
  // (paths under the picked folder) is kept in `mock.savedToDevice`.
  mock.saveFolder = "Download";
  mock.savedToDevice = [];
  handlers.save_to_device = ({ items }) => {
    if (!android()) fail("not-on-this-device", "\"Save to device\" is only for Android.", "On a computer, use Export.");
    if (!Array.isArray(items) || !items.length) throw "Nothing is selected.";
    const files = [];
    const seen = new Set();
    const dirs = new Set();
    for (const item of items) {
      if (item.type === "folder") {
        const inside = mock.entries.filter((e) => e.name.startsWith(item.path + "/"));
        if (!inside.length) throw `"${item.path}" was not found`;
        for (const e of inside) {
          const rel = joinPath(leafOf(item.path), e.name.slice(item.path.length + 1));
          for (let d = parentOf(rel); d; d = parentOf(d)) dirs.add(d);
          if (isMarker(e.name) || seen.has(e.id)) continue;
          seen.add(e.id);
          files.push({ path: rel, size: e.size });
        }
      } else {
        const e = mock.entries.find((x) => x.id === item.id);
        if (!e) throw "That file was not found.";
        if (seen.has(e.id)) continue;
        seen.add(e.id);
        files.push({ path: leafOf(e.name), size: e.size });
      }
    }
    if (mock.saveFolder === null) return null;
    mock.savedToDevice.push(...files.map((f) => f.path));
    const single = items.length === 1 && items[0].type === "entry";
    return {
      saved: files.length,
      bytes: files.reduce((n, f) => n + (f.size || 0), 0),
      folders: dirs.size,
      names: files.map((f) => leafOf(f.path)),
      folder: single ? null : mock.saveFolder,
      failed: [],
      failedCount: 0,
      cancelled: false,
      leftPartial: 0,
    };
  };
  const placeOf = (path) => {
    const parent = path.split("/").slice(0, -1).join("/");
    return parent.replace(/^\/storage\/emulated\/0\/?/, "") || "Phone";
  };
  const baseName = (path) => path.split("/").pop();
  handlers.mobile_vaults = () => {
    if (!android()) return [];
    const inside = [...mock.mobileVaults].sort().map((name) => ({ name, place: "", path: null }));
    if (!mock.vaultsAnywhere) return inside;
    return inside.concat(mock.knownVaults.map((path) => ({ name: baseName(path), place: placeOf(path), path })));
  };
  handlers.open_known_vault = ({ path }) => {
    if (!mock.knownVaults.includes(path)) fail("other", "That vault isn't on the list any more.", "");
    mock.pickKind = "vault";
    mock.mobileChosen = null;
    return { path, kind: "vault" };
  };
  handlers.move_vault = ({ vault }) => {
    if (android() && !mock.vaultsAnywhere) fail("not-on-this-device", "Moving vaults isn't available in this version.", "");
    if (mock.pickedFolder === null) return null;
    const name = vault.startsWith("/") ? baseName(vault) : vault;
    const dest = `${mock.pickedFolder}/${name}`;
    if (vault.startsWith("/")) mock.knownVaults = mock.knownVaults.filter((p) => p !== vault);
    else mock.mobileVaults = mock.mobileVaults.filter((n) => n !== vault);
    mock.knownVaults.unshift(dest);
    mock.moves.push([vault, dest]);
    if (!android()) {
      const c = readConfig();
      if (c.lastVault === vault) writeConfig({ ...c, lastVault: dest });
    }
    return { path: dest, place: placeOf(dest), oldLeft: false };
  };
  // Like lib.rs mobile_choose_vault + platform::validate_vault_name.
  handlers.mobile_choose_vault = ({ name, create, place }) => {
    if (!android()) fail("not-on-this-device", "Choose the vault folder with \"Choose folder…\" on a computer.", "Use Pyxis on a computer for this.");
    const n = String(name ?? "").trim();
    if (!n || [...n].length > 64 || n.startsWith(".") || n.endsWith(".") || /[/\\:*?"<>|\p{Cc}\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/u.test(n)) {
      fail("invalid-input", "That name can't be used for a vault.", "Use letters, numbers and spaces, up to 64 characters.");
    }
    const exists = mock.mobileVaults.includes(n);
    if (create && exists) fail("already-exists", `There is already a vault called "${n}".`, "Choose another name.");
    if (!create && !exists) fail("not-found", "That vault isn't there any more.", "");
    mock.pickKind = create ? "empty" : "vault";
    mock.mobileChosen = n;
    mock.createdPlace = place ?? null;
    if (create && place && place !== "app") {
      const parent = place === "pick" ? mock.pickedFolder : "/storage/emulated/0/Documents/Pyxis";
      mock.mobileChosen = null;
      mock.pendingKnown = `${parent}/${n}`;
      return { path: mock.pendingKnown, kind: "empty" };
    }
    return { path: n, kind: mock.pickKind };
  };
  // ---- Android: quick unlock with biometrics (src/quick/cmds.rs) ----
  // mock.quick: what Rust would know. `blockedBy` = a rule that asks for the
  // password now (Rust's reason code), `outcome` = what the fingerprint
  // prompt answers next ("match", "cancelled", "failed", "lockout",
  // "invalidated"). No real keys, of course.
  {
    const PRESETS = {
      strict: { passwordEveryMins: 60, idleMins: 15, maxFailures: 3, quickUnlocks: 5, passwordAfterAppRestart: true },
      balanced: { passwordEveryMins: 1440, idleMins: 60, maxFailures: 3, quickUnlocks: 10, passwordAfterAppRestart: false },
      relaxed: { passwordEveryMins: 10080, idleMins: 240, maxFailures: 3, quickUnlocks: 25, passwordAfterAppRestart: false },
    };
    const MESSAGES = {
      "since-password": "Password needed: it's been more than 24 hours since you last typed it.",
      idle: "Password needed: the vault wasn't used for more than 1 hour.",
      count: "Password needed: quick unlock was used 10 times since you last typed it.",
      failures: "Password needed: the fingerprint didn't match 3 times in a row.",
      restarted: "Password needed: the phone was restarted (or its clock went back).",
      manual: 'Password needed: you chose "Require password now".',
      lockout: "Password needed: Android paused fingerprint unlock after too many tries.",
    };
    const INVALIDATED = "Quick unlock was turned off: the phone's fingerprints or screen lock changed. Turn it on again in Settings after unlocking with the password.";
    mock.quick = { enabled: false, policy: null, autoPrompt: false, blockedBy: null, outcome: "match", used: 0, prompts: 0, turnedOff: null, enableCalls: [] };
    const q = () => mock.quick;
    const presetOf = (p) => Object.keys(PRESETS).find((k) => Object.keys(p).every((f) => PRESETS[k][f] === p[f])) ?? "custom";
    const resolve = (preset, policy) => {
      if (preset && preset !== "custom") {
        if (!PRESETS[preset]) fail("invalid-input", "Unknown quick-unlock rules.");
        return { ...PRESETS[preset] };
      }
      if (!policy) fail("invalid-input", "Those quick-unlock rules aren't allowed.");
      return { ...policy };
    };
    const loosens = (n, o) =>
      n.passwordEveryMins > o.passwordEveryMins || n.idleMins > o.idleMins || n.maxFailures > o.maxFailures || n.quickUnlocks > o.quickUnlocks || (o.passwordAfterAppRestart && !n.passwordAfterAppRestart);
    const off = () => Object.assign(q(), { enabled: false, policy: null, autoPrompt: false, blockedBy: null, used: 0 });
    const notHere = () => {
      if (!android()) fail("not-on-this-device", "Quick unlock is only on Android.", "");
    };
    const info = handlers.platform_info;
    handlers.platform_info = () => (android() ? { ...info(), quickUnlock: true } : info());
    handlers.quick_status = () => {
      notHere();
      if (!q().enabled) {
        return { enabled: false, allowed: false, autoPrompt: false, reason: null, message: q().turnedOff ?? "Quick unlock is off.", policy: null, preset: null, keyLevel: null, turnedOff: q().turnedOff };
      }
      const left = q().policy.quickUnlocks - q().used;
      const blocked = q().blockedBy ?? (left <= 0 ? "count" : null);
      return {
        enabled: true,
        allowed: !blocked,
        autoPrompt: q().autoPrompt,
        reason: blocked,
        message: blocked
          ? MESSAGES[blocked]
          : `Quick unlock is on. The password is needed again in 24 h at the latest, after 1 h without use, or after ${left} more quick unlock${left === 1 ? "" : "s"}.`,
        policy: { ...q().policy },
        preset: presetOf(q().policy),
        keyLevel: "TEE",
        turnedOff: null,
      };
    };
    handlers.quick_unlock = () => {
      notHere();
      if (!q().enabled) fail("quick-unlock-unavailable", "Quick unlock isn't set up for this vault.", "Use the password.");
      const s = handlers.quick_status();
      if (!s.allowed) fail("quick-unlock-expired", s.message, "Type the password.");
      q().prompts += 1;
      const outcome = q().outcome;
      if (outcome === "cancelled") fail("cancelled", "Cancelled.");
      if (outcome === "failed") {
        q().blockedBy = "failures";
        fail("quick-unlock-failed", "The fingerprint didn't match.", "Type the password.");
      }
      if (outcome === "lockout") {
        q().blockedBy = "lockout";
        fail("quick-unlock-lockout", "Too many fingerprint tries: Android has paused fingerprint unlock.", "Type the password.");
      }
      if (outcome === "invalidated") {
        off();
        q().turnedOff = INVALIDATED;
        fail("quick-unlock-invalidated", INVALIDATED, "");
      }
      q().used += 1;
      mock.unlocked = true;
      mock.algorithm = mock.vaultAlgorithm;
      mock.videoToken = `tok${Math.random().toString(16).slice(2)}`;
    };
    handlers.quick_enable = ({ password, preset, policy, autoPrompt }) => {
      notHere();
      if (!mock.unlocked) fail("vault-locked", "The vault is locked.", "Unlock it first.");
      q().enableCalls.push({ preset, policy, autoPrompt, withPassword: Boolean(password) });
      if (password !== mock.password) fail(...WRONG);
      const rules = resolve(preset, policy);
      q().prompts += 1;
      if (q().outcome === "cancelled") fail("cancelled", "Cancelled.");
      Object.assign(q(), { enabled: true, policy: rules, autoPrompt: autoPrompt === true, blockedBy: null, used: 0, turnedOff: null });
    };
    handlers.quick_set_policy = ({ preset, policy, autoPrompt, password }) => {
      notHere();
      if (!q().enabled) fail("quick-unlock-unavailable", "Quick unlock is off.");
      const rules = resolve(preset, policy);
      if (password) {
        if (password !== mock.password) fail(...WRONG);
      } else if (loosens(rules, q().policy)) {
        return { needsPassword: true };
      }
      Object.assign(q(), { policy: rules, autoPrompt: autoPrompt === true });
      return { needsPassword: false };
    };
    handlers.quick_disable = () => {
      notHere();
      off();
    };
    handlers.quick_lock_require_password = () => {
      notHere();
      if (q().enabled) q().blockedBy = "manual";
    };
    // Typing the password clears the "password needed" rules (Rust: marks).
    const unlock = handlers.unlock;
    handlers.unlock = (args) => {
      unlock(args);
      if (android() && q().enabled) Object.assign(q(), { blockedBy: null, used: 0 });
    };
  }
  {
    const presets = handlers.kdf_presets;
    handlers.kdf_presets = () => {
      const all = presets();
      return android() ? { ...all, presets: all.presets.filter((p) => p.id !== "paranoid") } : all;
    };
    const create = handlers.create_vault;
    handlers.create_vault = (args) => {
      if (android() && args.strength === "paranoid") {
        fail("not-on-this-device", "Paranoid needs 1 GiB of free memory every time the vault is opened; phones can't promise that.", "Choose Balanced or High.");
      }
      const result = create(args);
      if (android() && mock.mobileChosen && !mock.mobileVaults.includes(mock.mobileChosen)) mock.mobileVaults.push(mock.mobileChosen);
      if (android() && mock.pendingKnown) {
        mock.knownVaults = [mock.pendingKnown, ...mock.knownVaults.filter((p) => p !== mock.pendingKnown)];
        mock.pendingKnown = null;
      }
      return result;
    };
  }
  // ---- Android: plain delete, Add folder (SAF), share sheet ----
  mock.undeletable = []; // names whose app refuses the plain delete
  mock.deletedOriginals = [];
  mock.shared = []; // share.rs SharedInbox (only the count reaches the page)
  const deleteOn = () => android() && readConfig().deleteAfterImport === true;
  {
    // add_files / add_folder / import_shared with `delete`: like
    // start_import, park the list for the plain delete (Android, setting on).
    const parkOrRun = (cmd, names) => {
      const real = handlers[cmd];
      handlers[cmd] = async (args) => {
        if (args.delete === true && !android()) {
          fail("not-on-this-device", "The plain \"delete originals\" is only for Android.", "");
        }
        if (args.delete === true && deleteOn()) return park(args.prefix, names(args));
        return real(args);
      };
    };
    const folderNames = () => mock.androidFolder ?? ["Camera/a.jpg", "Camera/2024/b.mp4"];
    const desktopFolder = handlers.add_folder;
    handlers.add_folder = async (args) => {
      if (!android()) return desktopFolder(args);
      // tree.rs: the structure under prefix/<picked folder>/..., virtual
      // documents reported per file.
      const names = folderNames();
      for (const [n, name] of names.entries()) {
        emit("progress", { label: `Encrypting [${n + 1}/${names.length}] ${name}`, done: n, total: names.length });
        await sleep(20);
        addEntry(args.prefix ? `${args.prefix}/${name}` : name, 100);
      }
      return {
        added: names.length,
        errors: [],
        cancelled: false,
        problems: [{ file: "Camera/Notes", code: "not-on-this-device", message: "It is a virtual file (for example an online document) with no content of its own; skipped.", hint: "", detail: "" }],
      };
    };
    parkOrRun("add_files", () => mock.pickFiles ?? ["new-photo.jpg"]);
    parkOrRun("add_folder", folderNames);
    handlers.shared_waiting = () => (android() ? mock.shared.length : 0);
    handlers.import_shared = async ({ prefix, delete: plainDelete }) => {
      if (!mock.unlocked) fail("vault-locked", "The vault is locked.", "Unlock it first.");
      const taken = mock.shared;
      mock.shared = [];
      if (!taken.length) throw "The shared files are no longer waiting; please share them again.";
      const names = taken.map((_, n) => `shared-${n + 1}.jpg`);
      if (plainDelete === true && deleteOn()) return park(prefix, names, "delete");
      for (const name of names) addEntry(prefix ? `${prefix}/${name}` : name, 100);
      return { added: names.length, errors: [], cancelled: false };
    };
    handlers.discard_shared = () => {
      mock.shared = [];
    };
    // A delete-mode park for add_files / add_folder too.
    const plainPark = park;
    park = (prefix, names, mode) => plainPark(prefix, names, mode ?? (deleteOn() ? "delete" : undefined));
    // Lock drops waiting shared files (lib.rs lock).
    const lock = handlers.lock;
    handlers.lock = () => {
      if (mock.unlocked) mock.shared = [];
      lock();
    };
    // Something shared to Pyxis (MainActivity → SharedInbox → Rust).
    mock.share = (n = 1) => {
      for (let i = 0; i < n; i++) mock.shared.push(`content://media/external/images/media/${mock.shared.length + 1}`);
      emit("shared-waiting", mock.shared.length);
    };
  }

  // What Rust does when Android sends the app to the background
  // (lib.rs lock_in_background): lock, then tell the page.
  mock.background = () => {
    if (!mock.unlocked) return;
    handlers.lock();
    emit("locked-in-background", null);
  };

  window.__TAURI__ = {
    core: {
      invoke: async (cmd, args = {}) => {
        // Heartbeat for the diagnostics log: not an app command tests assert on.
        if (cmd !== "diag_ping") mock.calls.push({ cmd, args: JSON.parse(JSON.stringify(args)) });
        // A test can make a command never answer (a lost Android callback).
        if (mock.hang.has(cmd)) return new Promise(() => {});
        const handler = handlers[cmd];
        if (!handler) throw `mock: unknown command ${cmd}`;
        return handler(args);
      },
      // Like Tauri's: encodes the path. The tests serve http://pyxis.test/...
      convertFileSrc: (path, protocol = "asset") => `http://${protocol}.test/${encodeURIComponent(path)}`,
    },
    event: {
      listen: async (name, handler) => {
        (mock.listeners[name] ??= []).push(handler);
        return () => {};
      },
    },
    window: {
      getCurrentWindow: () => ({
        setFullscreen: async (on) => {
          mock.fullscreen = on;
        },
        isFullscreen: async () => mock.fullscreen,
      }),
    },
  };
})();
