// Helpers for the experimental container vault: create-capacity figures
// and which actions the page may offer. The Rust side enforces the same
// rules; this file only keeps the UI honest.

export const LIMITS = {
  minPageSize: 1024,
  maxPageSize: 16 * 1024 * 1024,
  minPageCount: 8,
  maxPageCount: 1048576,
  defaultPageSize: 1024 * 1024,
  recommendedMinPageCount: 16,
  defaultPageCount: 64,
};

const ENVELOPE_AND_HEADER = 61; // 32-byte page envelope + 29-byte data header

export function reservedFileBytes(pageSize, pageCount) {
  return (Number(pageSize) + 0) * (Number(pageCount) + 2);
}

export function payloadPerPage(pageSize) {
  return Math.max(0, Number(pageSize) - ENVELOPE_AND_HEADER);
}

export function formatBytes(n) {
  const value = Number(n);
  if (!Number.isFinite(value) || value < 0) return "unknown";
  if (value < 1024) return `${value} bytes`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let x = value / 1024;
  let i = 0;
  while (x >= 1024 && i < units.length - 1) {
    x /= 1024;
    i += 1;
  }
  const digits = x >= 10 || i === 0 ? 0 : 1;
  return `${x.toFixed(digits)} ${units[i]}`;
}

export function validateCreate(pageSize, pageCount) {
  const size = Number(pageSize);
  const count = Number(pageCount);
  if (!Number.isInteger(size) || size < LIMITS.minPageSize || size > LIMITS.maxPageSize) {
    return "Page size must be between 1 KiB and 16 MiB.";
  }
  if (!Number.isInteger(count) || count < LIMITS.minPageCount || count > LIMITS.maxPageCount) {
    return "The reserved page count must be between 8 and 1,048,576.";
  }
  return "";
}

export function describeCapacity(pageSize, pageCount) {
  const error = validateCreate(pageSize, pageCount);
  if (error) return error;
  const reserved = reservedFileBytes(pageSize, pageCount);
  const payload = payloadPerPage(pageSize);
  let text =
    `This reserves ${formatBytes(reserved)} on disk (${pageCount} data pages of ${formatBytes(pageSize)} each, plus two copies of the container directory). ` +
    `Each data page can hold about ${formatBytes(payload)} of file contents after encryption overhead. ` +
    `Some free pages stay unused so the encrypted index can be rewritten after each change, so the reserved size is not the same as usable storage.`;
  if (pageCount < LIMITS.recommendedMinPageCount) {
    text += ` ${LIMITS.recommendedMinPageCount} pages is a more comfortable minimum.`;
  }
  return text;
}

export const DEFAULT_FEATURES = {
  rename: true,
  moveCopy: true,
  folders: true,
  tags: true,
  rekey: true,
  grow: true,
  import: true,
  delete: true,
  export: true,
};

let features = { ...DEFAULT_FEATURES };

export function applyFeatures(next = {}) {
  features = { ...DEFAULT_FEATURES, ...next };
  return features;
}

export function can(name) {
  return features[name] !== false;
}

export function resetFeatures() {
  features = { ...DEFAULT_FEATURES };
}

/**
 * Confirm-dialog text when a write needs the reserved file to grow.
 * `g` is the `growth` object from a container-needs-growth error, or the
 * `pendingGrow` object from an import result (same field names).
 */
export function growConfirmText(g) {
  if (!g) return "";
  const from = formatBytes(g.currentBytes);
  const to = formatBytes(g.proposedBytes);
  const extra = formatBytes(g.extraBytes);
  let text = `This vault needs to grow from ${from} to ${to} (${extra} more disk space).`;
  if (g.availableBytes != null) {
    text += ` ${formatBytes(g.availableBytes)} is free on this disk.`;
  }
  text += " Grow now? The larger file is visible without a password.";
  return text;
}

/**
 * Confirm-dialog text when compacting a container.
 * `plan` is the CompactionPlan object (`CompactionPlanDto`).
 */
export function compactConfirmText(plan) {
  if (!plan) return "";
  const from = formatBytes(plan.currentBytes);
  const to = formatBytes(plan.proposedBytes);
  const freed = formatBytes(plan.freedBytes);
  return `Shrink reserved container capacity from ${from} to ${to} (frees ${freed})? Anyone can see the file get smaller.`;
}


function kindLabel(kind) {
  return kind === "folder" ? "folder" : "file";
}

function entryLine(e) {
  let line = e.name || "(name could not be read)";
  const bits = [];
  if (e.kind) bits.push(kindLabel(e.kind));
  if (e.kind !== "folder" && e.size != null) bits.push(formatBytes(e.size));
  if (e.thumbnailOk) bits.push("thumbnail ok");
  if (bits.length) line += `  (${bits.join(", ")})`;
  return line;
}

/**
 * Human-readable check report for the degraded-container banner.
 * `report` is the camelCase object returned by the `check_container` command.
 */
export function formatCheckReport(report) {
  if (!report) return "";
  const lines = ["Container check"];
  lines.push(`  Header:              ${report.headerOk ? "ok" : "failed"}`);
  (report.slots || []).forEach((slot, i) => {
    let status;
    if (slot.authentic) {
      status = slot.generation != null ? `ok (generation ${slot.generation})` : "ok";
    } else {
      status = slot.reason ? `failed (${slot.reason})` : "failed to authenticate";
    }
    lines.push(`  Superblock slot ${i}:   ${status}`);
  });
  let index;
  if (report.indexOk) {
    if (report.generation != null && report.usedOlderGeneration) {
      index = `ok (generation ${report.generation}, older copy used)`;
    } else if (report.generation != null) {
      index = `ok (generation ${report.generation})`;
    } else {
      index = "ok";
    }
  } else {
    index = report.indexReason ? `failed (${report.indexReason})` : "failed";
  }
  lines.push(`  Index:               ${index}`);
  const health =
    report.health === "clean" ? "clean"
    : report.health === "degraded" ? "degraded (writes are refused)"
    : "unreadable";
  lines.push(`  Health:              ${health}`);
  if (report.healthy && report.healthy.length) {
    lines.push("", `  Healthy (${report.healthy.length}):`);
    for (const e of report.healthy) lines.push(`    ${entryLine(e)}`);
  }
  if (report.partial && report.partial.length) {
    lines.push("", `  Partial (${report.partial.length}):`);
    for (const e of report.partial) {
      lines.push(
        `    ${e.name}  ${e.authenticPages} of ${e.totalPages} pages authenticated (${formatBytes(e.authenticBytes)} of ${formatBytes(e.originalSize)})`,
      );
    }
  }
  if (report.damaged && report.damaged.length) {
    lines.push("", `  Damaged or unreadable (${report.damaged.length}):`);
    for (const e of report.damaged) {
      const name = e.name || "(name could not be read)";
      lines.push(`    ${name}  (${e.reason})`);
    }
  }
  if (!report.fullyOk) {
    lines.push("", "Use Recover to new container… to copy every fully authenticated entry. This vault is not changed.");
  }
  return lines.join("\n");
}

/**
 * Human-readable salvage report. `report` is the camelCase object returned
 * by the `recover_container` command.
 */
export function formatSalvageReport(report) {
  if (!report) return "";
  const n = (report.recovered?.length || 0) + (report.partialRecovered?.length || 0);
  const lines = [`Recovered ${n} ${n === 1 ? "entry" : "entries"} into ${report.dest}`];
  if (report.usedOlderGeneration) {
    lines.push(report.generation != null
      ? `  Used the older superblock (generation ${report.generation}).`
      : "  Used the older superblock.");
  }
  if (report.partialRecovered?.length) {
    lines.push(`  Copied authenticated prefixes of ${report.partialRecovered.length} damaged file(s):`);
    for (const e of report.partialRecovered) {
      lines.push(`    ${e.name}  ${formatBytes(e.authenticBytes)} of ${formatBytes(e.originalSize)}`);
    }
  }
  if (report.lost?.length) {
    lines.push(`  Lost (${report.lost.length}):`);
    for (const e of report.lost) {
      lines.push(`    ${e.name || "(name could not be read)"}  (${e.reason})`);
    }
  }
  if (report.partialSkipped?.length) {
    lines.push(`  Partial, not copied (${report.partialSkipped.length}):`);
    for (const e of report.partialSkipped) {
      lines.push(`    ${e.name}  ${formatBytes(e.authenticBytes)} of ${formatBytes(e.originalSize)}`);
    }
  }
  return lines.join("\n");
}

/**
 * Asks a yes/no question in the page's own dialog and resolves to true only
 * for the OK button. Never use `window.confirm`: on a computer the Tauri
 * dialog plugin replaces it with an async function (a Promise, which is
 * always "truthy"), and the page has no dialog permission, so the question
 * was never shown and the action just ran.
 */
export function askConfirm(text, okLabel = "OK") {
  return new Promise((resolve) => {
    const dialog = document.getElementById("confirm-dialog");
    document.getElementById("confirm-text").textContent = text;
    document.getElementById("confirm-ok").textContent = okLabel;
    dialog.returnValue = "";
    const onClose = () => {
      dialog.removeEventListener("close", onClose);
      resolve(dialog.returnValue === "ok");
    };
    dialog.addEventListener("close", onClose);
    dialog.showModal();
    document.getElementById("confirm-cancel").focus();
  });
}
