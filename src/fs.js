import fs from "node:fs";
import path from "node:path";
import { SKIP_DIRS, BINARY_EXT, KEYSTORE_EXT, DER_EXT, MAX_SIZE } from "./constants.js";
import { newRun, scanText, finishChecks } from "./leaks.js";
import { newRunQ, addQ, scanTextQ, scanDerQ } from "./quantum.js";

function toPosix(p) {
  return String(p).replace(/\\/g, "/");
}

function readHead(filePath, length = 4096) {
  const fd = fs.openSync(filePath, "r");
  try {
    const buf = Buffer.alloc(length);
    const bytesRead = fs.readSync(fd, buf, 0, length, 0);
    return buf.subarray(0, bytesRead);
  } finally {
    fs.closeSync(fd);
  }
}

function buildIgnoreSet(ignore) {
  const set = new Set();
  if (!ignore) return set;
  for (const item of ignore) {
    const clean = String(item).trim().replace(/^\/+|\/+$/g, "");
    if (clean) set.add(clean);
  }
  return set;
}

function shouldIgnoreRel(relPath, extraIgnore) {
  if (!extraIgnore.size) return false;
  const posix = toPosix(relPath);
  if (extraIgnore.has(posix)) return true;
  const parts = posix.split("/");
  return parts.some(seg => extraIgnore.has(seg));
}

function collectFiles(targetPath, extraIgnore, skipped) {
  const absTarget = path.resolve(targetPath);
  const stat = fs.lstatSync(absTarget);
  if (stat.isFile()) {
    return [{ absPath: absTarget, relPath: path.basename(absTarget), size: stat.size }];
  }
  if (!stat.isDirectory()) {
    return [];
  }
  const files = [];
  const countedDirs = new Set();

  function walk(currentAbs, relPrefix) {
    let entries;
    try {
      entries = fs.readdirSync(currentAbs, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const fullPath = path.join(currentAbs, entry.name);
      const relPath = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name) || shouldIgnoreRel(relPath, extraIgnore)) {
          if (!countedDirs.has(entry.name)) {
            countedDirs.add(entry.name);
            skipped.folders++;
          }
          continue;
        }
        walk(fullPath, relPath);
      } else if (entry.isFile()) {
        if (shouldIgnoreRel(relPath, extraIgnore)) continue;
        try {
          const st = fs.statSync(fullPath);
          files.push({ absPath: fullPath, relPath, size: st.size });
        } catch {
          skipped.binary++;
        }
      }
    }
  }

  walk(absTarget, "");
  return files;
}

/**
 * Scan a directory or file on disk for leaked secrets and .env issues.
 */
export function scanLeaksPath(targetPath, options = {}) {
  const maxSize = options.maxSize ?? MAX_SIZE;
  const extraIgnore = buildIgnoreSet(options.ignore);
  const run = newRun();
  const entries = collectFiles(targetPath, extraIgnore, run.skipped);

  for (const { absPath, relPath, size } of entries) {
    if (BINARY_EXT.test(relPath)) {
      run.skipped.binary++;
      continue;
    }
    if (size > maxSize) {
      run.skipped.large++;
      continue;
    }
    try {
      const head = readHead(absPath, Math.min(4096, size));
      if (head.includes(0)) {
        run.skipped.binary++;
        continue;
      }
      const text = fs.readFileSync(absPath, "utf8");
      scanText(run, text, relPath);
      run.files++;
    } catch {
      run.skipped.binary++;
    }
  }

  finishChecks(run);
  run.findings.sort(
    (a, b) => (a.sev === b.sev ? 0 : a.sev === "bahaya" ? -1 : 1) || a.path.localeCompare(b.path) || a.line - b.line
  );
  return run;
}

/**
 * Scan a directory or file on disk for cryptographic assets and quantum readiness.
 */
export function scanQuantumPath(targetPath, options = {}) {
  const maxSize = options.maxSize ?? MAX_SIZE;
  const extraIgnore = buildIgnoreSet(options.ignore);
  const run = newRunQ();
  const entries = collectFiles(targetPath, extraIgnore, run.skipped);

  for (const { absPath, relPath, size } of entries) {
    if (KEYSTORE_EXT.test(relPath)) {
      addQ(run, {
        path: relPath,
        line: 0,
        snippet: "(berkas biner, tidak dibuka)",
        kind: "key",
        algo: "KEYSTORE",
        conf: "mungkin",
        note: "Berkas penyimpanan kunci atau sertifikat",
        param: null
      });
      run.files++;
      continue;
    }
    if (BINARY_EXT.test(relPath)) {
      run.skipped.binary++;
      continue;
    }
    if (size > maxSize) {
      run.skipped.large++;
      continue;
    }
    try {
      const head = readHead(absPath, Math.min(4096, size));
      if (head.includes(0)) {
        if (DER_EXT.test(relPath) && head[0] === 0x30) {
          const raw = new Uint8Array(fs.readFileSync(absPath));
          if (scanDerQ(run, raw, relPath)) run.files++;
          else run.skipped.binary++;
        } else {
          run.skipped.binary++;
        }
        continue;
      }
      const text = fs.readFileSync(absPath, "utf8");
      scanTextQ(run, text, relPath);
      run.files++;
    } catch {
      run.skipped.binary++;
    }
  }

  run.q.sort((a, b) => a.path.localeCompare(b.path) || a.line - b.line);
  return run;
}
