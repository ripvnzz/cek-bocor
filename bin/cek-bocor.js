#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import {
  VERSION,
  QA,
  CONF,
  scanLeaksPath,
  scanLeaksText,
  scanQuantumPath,
  scanQuantumText,
  reportText,
  reportTextQ,
  cbom,
  csvOf,
  sarifLeaks,
  sarifQuantum,
  sarifCombined
} from "../src/index.js";

const HELP = `Cek Bocor v${VERSION}
Zero-dependency secret leak scanner & post-quantum cryptography (CycloneDX 1.6 CBOM) inventory CLI.

Usage:
  cek-bocor <command> [path] [options]

Commands:
  leaks [path]      Scan for leaked API keys, tokens, private keys, and .env files (alias: secrets)
  quantum [path]    Scan for weak, quantum-vulnerable, and post-quantum crypto (aliases: cbom, pqc)
  scan [path]       Run both leaks and quantum scans (alias: both)

Options:
  -f, --format <fmt>      Stdout format: text (default), json, cbom, csv, sarif
  -o, --out <file>        Write primary formatted output to a file
  --cbom <file>           Write CycloneDX 1.6 CBOM JSON (quantum / scan)
  --csv <file>            Write CSV crypto inventory (quantum / scan)
  --sarif <file>          Write SARIF 2.1.0 report (GitHub Code Scanning)
  --json <file>           Write structured JSON report
  --fail-on <level>       Exit code 1 threshold:
                            leaks:   danger (default), check, none
                            quantum: none (default), weak, vulnerable
                            scan:    danger (default), check, weak, vulnerable, any, none
  --ignore <dir>          Extra directory or path to ignore (repeatable or comma-separated)
  --stdin                 Read source text from stdin instead of scanning a path
  --filename <name>       Virtual filename when using --stdin (default: stdin.txt)
  --github-output         Write summary counts and file paths to $GITHUB_OUTPUT
  -q, --quiet             Suppress text report on stdout
  --no-color              Disable ANSI colors
  -v, --version           Print version
  -h, --help              Show this help

Examples:
  cek-bocor leaks .
  cek-bocor quantum . --cbom cbom.json --csv crypto.csv
  cek-bocor scan . --sarif cek-bocor.sarif --fail-on danger
  git diff --cached | cek-bocor leaks --stdin --filename diff.patch
`;

function parseArgs(argv) {
  const opts = {
    command: null,
    target: ".",
    format: "text",
    out: null,
    cbom: null,
    csv: null,
    sarif: null,
    json: null,
    failOn: null,
    ignore: [],
    stdin: false,
    filename: "stdin.txt",
    githubOutput: false,
    quiet: false,
    color: process.stdout.isTTY && !process.env.NO_COLOR,
    help: false,
    version: false
  };

  const pos = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${a}`);
      return argv[++i];
    };
    if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "-v" || a === "--version") opts.version = true;
    else if (a === "-q" || a === "--quiet") opts.quiet = true;
    else if (a === "--no-color") opts.color = false;
    else if (a === "--stdin") opts.stdin = true;
    else if (a === "--github-output") opts.githubOutput = true;
    else if (a === "-f" || a === "--format") opts.format = next().toLowerCase();
    else if (a === "-o" || a === "--out") opts.out = next();
    else if (a === "--cbom") opts.cbom = next();
    else if (a === "--csv") opts.csv = next();
    else if (a === "--sarif") opts.sarif = next();
    else if (a === "--json") opts.json = next();
    else if (a === "--fail-on") opts.failOn = next().toLowerCase();
    else if (a === "--filename") opts.filename = next();
    else if (a === "--ignore") {
      for (const item of next().split(",")) {
        if (item.trim()) opts.ignore.push(item.trim());
      }
    } else if (a.startsWith("-")) {
      throw new Error(`Unknown option: ${a}`);
    } else {
      pos.push(a);
    }
  }

  if (pos.length > 0) {
    const cmd = pos[0].toLowerCase();
    if (cmd === "leaks" || cmd === "secrets") opts.command = "leaks";
    else if (cmd === "quantum" || cmd === "cbom" || cmd === "pqc") opts.command = "quantum";
    else if (cmd === "scan" || cmd === "both") opts.command = "scan";
    else throw new Error(`Unknown command: ${pos[0]}. Expected: leaks, quantum, or scan.`);
    if (pos.length > 1) opts.target = pos[1];
    if (pos.length > 2) throw new Error(`Unexpected extra argument: ${pos[2]}`);
  }

  return opts;
}

function writeOutFile(filePath, content) {
  const dir = path.dirname(path.resolve(filePath));
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

function colorize(useColor) {
  if (!useColor) {
    return { red: s => s, yellow: s => s, green: s => s, bold: s => s, dim: s => s };
  }
  return {
    red: s => `\x1b[31m${s}\x1b[0m`,
    yellow: s => `\x1b[33m${s}\x1b[0m`,
    green: s => `\x1b[32m${s}\x1b[0m`,
    bold: s => `\x1b[1m${s}\x1b[0m`,
    dim: s => `\x1b[2m${s}\x1b[0m`
  };
}

function summarizeLeaks(run) {
  const danger = run.findings.filter(f => f.sev === "bahaya").length;
  const check = run.findings.length - danger;
  return { danger, check, total: run.findings.length };
}

function summarizeQuantum(run) {
  let weak = 0, vulnerable = 0, ready = 0;
  for (const f of run.q) {
    const cat = QA[f.algo]?.cat;
    if (cat === "lemah") weak++;
    else if (cat === "rentan") vulnerable++;
    else if (cat === "siap") ready++;
  }
  return { weak, vulnerable, ready, total: run.q.length };
}

function serializeLeakRun(run) {
  return {
    version: VERSION,
    mode: "leaks",
    files: run.files,
    skipped: run.skipped,
    summary: summarizeLeaks(run),
    findings: run.findings
  };
}

function serializeQuantumRun(run) {
  return {
    version: VERSION,
    mode: "quantum",
    files: run.files,
    skipped: run.skipped,
    summary: summarizeQuantum(run),
    findings: run.q
  };
}

function formatLeaksHuman(run, c) {
  const s = summarizeLeaks(run);
  const lines = [];
  if (s.danger > 0) {
    lines.push(c.bold(c.red(`[LEAKS] ${s.danger} bahaya, ${s.check} periksa (${run.files} file diperiksa)`)));
  } else if (s.check > 0) {
    lines.push(c.bold(c.yellow(`[LEAKS] 0 bahaya, ${s.check} periksa (${run.files} file diperiksa)`)));
  } else {
    lines.push(c.bold(c.green(`[LEAKS] Tidak ada kunci bocor ditemukan (${run.files} file diperiksa)`)));
  }
  for (const f of run.findings) {
    const tag = f.sev === "bahaya" ? c.red("BAHAYA ") : c.yellow("PERIKSA");
    const loc = `${f.path}${f.line ? ":" + f.line : ""}`;
    lines.push(`  ${tag}  ${c.bold(loc)}  ${f.name}  ${c.dim(f.shown)}`);
  }
  return lines.join("\n");
}

function formatQuantumHuman(run, c) {
  const s = summarizeQuantum(run);
  const lines = [];
  const headline = `[QUANTUM] ${s.weak} lemah, ${s.vulnerable} rentan kuantum, ${s.ready} pascakuantum (${run.files} file diperiksa)`;
  if (s.weak > 0) lines.push(c.bold(c.red(headline)));
  else if (s.vulnerable > 0) lines.push(c.bold(c.yellow(headline)));
  else lines.push(c.bold(c.green(headline)));

  for (const f of run.q) {
    const meta = QA[f.algo];
    const tag =
      meta.cat === "lemah"
        ? c.red("LEMAH ")
        : meta.cat === "rentan"
          ? c.yellow("RENTAN")
          : c.green("SIAP  ");
    const loc = `${f.path}${f.line ? ":" + f.line : ""}`;
    const label = `${meta.label}${f.param ? " " + f.param : ""}`;
    lines.push(`  ${tag}  ${c.bold(loc)}  ${label}  ${c.dim(`[${CONF[f.conf]}]`)}`);
  }
  return lines.join("\n");
}

function readStdin() {
  return fs.readFileSync(0, "utf8");
}

function shouldFail(command, failOn, leakSummary, quantumSummary) {
  const effective = failOn || (command === "quantum" ? "none" : "danger");
  if (effective === "none") return false;
  if (effective === "danger") return (leakSummary?.danger || 0) > 0;
  if (effective === "check") return (leakSummary?.total || 0) > 0;
  if (effective === "weak") return (quantumSummary?.weak || 0) > 0;
  if (effective === "vulnerable") return (quantumSummary?.weak || 0) + (quantumSummary?.vulnerable || 0) > 0;
  if (effective === "any") return (leakSummary?.danger || 0) + (quantumSummary?.weak || 0) > 0;
  throw new Error(`Invalid --fail-on value: ${effective}`);
}

function appendGithubOutput(entries) {
  const outPath = process.env.GITHUB_OUTPUT;
  if (!outPath) return;
  const lines = Object.entries(entries).map(([k, v]) => `${k}=${v == null ? "" : String(v)}`);
  fs.appendFileSync(outPath, lines.join("\n") + "\n", "utf8");
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}\nRun "cek-bocor --help" for usage.`);
    process.exit(2);
  }

  if (opts.version) {
    console.log(VERSION);
    process.exit(0);
  }
  if (opts.help || !opts.command) {
    console.log(HELP);
    process.exit(0);
  }

  const validFormats = new Set(["text", "json", "cbom", "csv", "sarif"]);
  if (!validFormats.has(opts.format)) {
    console.error(`Error: Invalid --format "${opts.format}". Expected: text, json, cbom, csv, sarif.`);
    process.exit(2);
  }
  if ((opts.format === "cbom" || opts.format === "csv") && opts.command === "leaks") {
    console.error(`Error: --format ${opts.format} is only supported in "quantum" or "scan" mode.`);
    process.exit(2);
  }

  let stdinText = null;
  if (opts.stdin) {
    stdinText = readStdin();
  } else if (!fs.existsSync(opts.target)) {
    console.error(`Error: Path not found: ${opts.target}`);
    process.exit(2);
  }

  const scanOpts = { ignore: opts.ignore };
  const leakRun =
    opts.command === "leaks" || opts.command === "scan"
      ? opts.stdin
        ? scanLeaksText(stdinText, opts.filename)
        : scanLeaksPath(opts.target, scanOpts)
      : null;
  const quantumRun =
    opts.command === "quantum" || opts.command === "scan"
      ? opts.stdin
        ? scanQuantumText(stdinText, opts.filename)
        : scanQuantumPath(opts.target, scanOpts)
      : null;

  const leakSummary = leakRun ? summarizeLeaks(leakRun) : null;
  const quantumSummary = quantumRun ? summarizeQuantum(quantumRun) : null;

  // Write dedicated artifact outputs if requested
  if (opts.cbom && quantumRun) {
    writeOutFile(opts.cbom, JSON.stringify(cbom(quantumRun), null, 2) + "\n");
  }
  if (opts.csv && quantumRun) {
    writeOutFile(opts.csv, csvOf(quantumRun));
  }
  if (opts.sarif) {
    const sarifDoc =
      opts.command === "leaks"
        ? sarifLeaks(leakRun)
        : opts.command === "quantum"
          ? sarifQuantum(quantumRun)
          : sarifCombined(leakRun, quantumRun);
    writeOutFile(opts.sarif, JSON.stringify(sarifDoc, null, 2) + "\n");
  }
  if (opts.json) {
    const payload =
      opts.command === "leaks"
        ? serializeLeakRun(leakRun)
        : opts.command === "quantum"
          ? serializeQuantumRun(quantumRun)
          : { version: VERSION, mode: "scan", leaks: serializeLeakRun(leakRun), quantum: serializeQuantumRun(quantumRun) };
    writeOutFile(opts.json, JSON.stringify(payload, null, 2) + "\n");
  }

  // Primary formatted output
  const c = colorize(opts.color && !opts.out && opts.format === "text");
  let primary = "";
  if (opts.format === "text") {
    const sections = [];
    if (leakRun) sections.push(opts.out ? reportText(leakRun) : formatLeaksHuman(leakRun, c));
    if (quantumRun) sections.push(opts.out ? reportTextQ(quantumRun) : formatQuantumHuman(quantumRun, c));
    primary = sections.join("\n\n") + "\n";
  } else if (opts.format === "json") {
    const payload =
      opts.command === "leaks"
        ? serializeLeakRun(leakRun)
        : opts.command === "quantum"
          ? serializeQuantumRun(quantumRun)
          : { version: VERSION, mode: "scan", leaks: serializeLeakRun(leakRun), quantum: serializeQuantumRun(quantumRun) };
    primary = JSON.stringify(payload, null, 2) + "\n";
  } else if (opts.format === "cbom") {
    primary = JSON.stringify(cbom(quantumRun), null, 2) + "\n";
  } else if (opts.format === "csv") {
    primary = csvOf(quantumRun);
  } else if (opts.format === "sarif") {
    const sarifDoc =
      opts.command === "leaks"
        ? sarifLeaks(leakRun)
        : opts.command === "quantum"
          ? sarifQuantum(quantumRun)
          : sarifCombined(leakRun, quantumRun);
    primary = JSON.stringify(sarifDoc, null, 2) + "\n";
  }

  if (opts.out) {
    writeOutFile(opts.out, primary);
  } else if (!opts.quiet) {
    process.stdout.write(primary);
  }

  if (opts.githubOutput) {
    appendGithubOutput({
      "leaks-danger": leakSummary ? leakSummary.danger : 0,
      "leaks-check": leakSummary ? leakSummary.check : 0,
      "quantum-weak": quantumSummary ? quantumSummary.weak : 0,
      "quantum-vulnerable": quantumSummary ? quantumSummary.vulnerable : 0,
      "quantum-ready": quantumSummary ? quantumSummary.ready : 0,
      "cbom-path": opts.cbom || "",
      "csv-path": opts.csv || "",
      "sarif-path": opts.sarif || ""
    });
  }

  let failed = false;
  try {
    failed = shouldFail(opts.command, opts.failOn, leakSummary, quantumSummary);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  }
  process.exit(failed ? 1 : 0);
}

main();
