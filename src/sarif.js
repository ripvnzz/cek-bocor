import { VERSION } from "./version.js";
import { RULES, LOOSE, ENV_RULE } from "./leaks.js";
import { QA, CONF } from "./quantum.js";

const SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
const REPO_URL = "https://github.com/ripvnzz/cek-bocor";

function makeLocation(filePath, line) {
  const uri = String(filePath || "stdin").replace(/\\/g, "/").replace(/^\.\//, "");
  const physicalLocation = {
    artifactLocation: { uri }
  };
  if (line && line > 0) {
    physicalLocation.region = { startLine: line };
  }
  return { physicalLocation };
}

function makeTool(rules) {
  return {
    driver: {
      name: "Cek Bocor",
      semanticVersion: VERSION,
      informationUri: REPO_URL,
      rules
    }
  };
}

/**
 * Convert a leak-mode scan run into a SARIF 2.1.0 log (compatible with GitHub Code Scanning).
 * All finding snippets are already masked by the leak engine; raw secrets are never written.
 */
export function sarifLeaks(run) {
  const allRules = [
    ...RULES,
    ...LOOSE,
    ENV_RULE,
    {
      id: "gitignore",
      name: ".env belum ada di .gitignore",
      sev: "periksa",
      fix: "Tambahkan .env ke file .gitignore agar file rahasia tidak ikut ter-upload."
    }
  ];

  const ruleMap = new Map();
  for (const r of allRules) {
    if (!ruleMap.has(r.id)) {
      ruleMap.set(r.id, {
        id: `cek-bocor/leak/${r.id}`,
        name: r.id,
        shortDescription: { text: r.name },
        help: { text: r.fix },
        defaultConfiguration: {
          level: r.sev === "bahaya" ? "error" : "warning"
        },
        properties: {
          tags: ["security", "secrets"],
          "security-severity": r.sev === "bahaya" ? "8.5" : "5.0"
        }
      });
    }
  }

  const results = run.findings.map(f => ({
    ruleId: `cek-bocor/leak/${f.id}`,
    level: f.sev === "bahaya" ? "error" : "warning",
    message: {
      text: `${f.name}: ${f.shown}`
    },
    locations: [makeLocation(f.path, f.line)]
  }));

  return {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        tool: makeTool([...ruleMap.values()]),
        results
      }
    ]
  };
}

/**
 * Convert a quantum-mode scan run into a SARIF 2.1.0 log (compatible with GitHub Code Scanning).
 * Private key contents are never included.
 */
export function sarifQuantum(run) {
  const levelOf = cat => (cat === "lemah" ? "error" : cat === "rentan" ? "warning" : "note");
  const sevScoreOf = cat => (cat === "lemah" ? "7.5" : cat === "rentan" ? "4.5" : "1.0");
  const tagsOf = cat =>
    cat === "lemah"
      ? ["security", "cryptography", "weak-crypto"]
      : cat === "rentan"
        ? ["security", "cryptography", "post-quantum", "quantum-vulnerable"]
        : ["security", "cryptography", "post-quantum"];

  const rules = Object.entries(QA).map(([algo, meta]) => ({
    id: `cek-bocor/quantum/${algo}`,
    name: algo,
    shortDescription: { text: meta.label },
    fullDescription: { text: meta.why },
    help: { text: meta.fix },
    defaultConfiguration: {
      level: levelOf(meta.cat)
    },
    properties: {
      tags: tagsOf(meta.cat),
      "security-severity": sevScoreOf(meta.cat)
    }
  }));

  const results = run.q.map(f => {
    const meta = QA[f.algo];
    const paramText = f.param && !f.note.includes(f.param) ? ` (${f.param})` : "";
    return {
      ruleId: `cek-bocor/quantum/${f.algo}`,
      level: levelOf(meta.cat),
      message: {
        text: `${meta.label}${paramText} [${CONF[f.conf]}]: ${f.note}`
      },
      locations: [makeLocation(f.path, f.line)],
      properties: {
        category: meta.cat,
        confidence: f.conf,
        algorithm: f.algo,
        ...(f.param ? { parameter: f.param } : {})
      }
    };
  });

  return {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        tool: makeTool(rules),
        results
      }
    ]
  };
}

/**
 * Combine leak and quantum runs into a single multi-run SARIF 2.1.0 document.
 */
export function sarifCombined(leakRun, quantumRun) {
  const runs = [];
  if (leakRun) runs.push(...sarifLeaks(leakRun).runs);
  if (quantumRun) runs.push(...sarifQuantum(quantumRun).runs);
  return {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs
  };
}
