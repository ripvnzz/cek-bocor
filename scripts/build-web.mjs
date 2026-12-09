#!/usr/bin/env node
/**
 * Builds the standalone single-file index.html from web/template.html + src/{version,constants,leaks,der,quantum}.js.
 * Usage:
 *   node scripts/build-web.mjs          # write index.html
 *   node scripts/build-web.mjs --check  # exit 1 if index.html is out of sync
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MODULES = [
  "src/version.js",
  "src/constants.js",
  "src/leaks.js",
  "src/der.js",
  "src/quantum.js"
];

function stripEsm(source, relPath) {
  let code = source.replace(/\r\n/g, "\n");
  // Remove local relative ESM imports (single-line or multi-line)
  code = code.replace(/^import\s+[\s\S]*?\s+from\s+["']\.\/[^"']+["'];?\n?/gm, "");
  if (/^\s*import\s+/m.test(code)) {
    throw new Error(`Unexpected non-local import in browser module ${relPath}`);
  }
  // Remove leading `export ` keywords on top-level declarations
  code = code.replace(/^export\s+(?=(?:const|let|var|async\s+function|function|class)\b)/gm, "");
  if (/^\s*export\s+/m.test(code)) {
    throw new Error(`Unsupported export syntax in browser module ${relPath}`);
  }
  return `/* === ${relPath} === */\n${code.trim()}`;
}

export function buildHtml() {
  const template = fs.readFileSync(path.join(ROOT, "web", "template.html"), "utf8").replace(/\r\n/g, "\n");
  const marker = "/* __CEK_BOCOR_ENGINE__ */";
  if (!template.includes(marker)) {
    throw new Error("Missing /* __CEK_BOCOR_ENGINE__ */ marker in web/template.html");
  }
  const bundle = MODULES.map(rel => stripEsm(fs.readFileSync(path.join(ROOT, rel), "utf8"), rel)).join("\n\n");
  return template.replace(marker, bundle);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const outPath = path.join(ROOT, "index.html");
  const built = buildHtml();
  if (process.argv.includes("--check")) {
    const existing = fs.existsSync(outPath) ? fs.readFileSync(outPath, "utf8").replace(/\r\n/g, "\n") : "";
    if (existing !== built) {
      console.error("index.html is out of sync with src/ and web/template.html. Run: npm run build");
      process.exit(1);
    }
    console.log("OK: index.html is in sync.");
  } else {
    fs.writeFileSync(outPath, built, "utf8");
    console.log(`Built index.html (${built.length} bytes) from ${MODULES.length} modules.`);
  }
}
