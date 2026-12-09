export { VERSION } from "./version.js";
export { SKIP_DIRS, BINARY_EXT, KEYSTORE_EXT, DER_EXT, MAX_SIZE, skipDir } from "./constants.js";
export {
  RULES,
  LOOSE,
  ENV_RULE,
  PLACEHOLDER,
  mask,
  keepThenMask,
  isPlaceholder,
  newRun,
  add,
  scanText,
  finishChecks,
  reportText
} from "./leaks.js";
export {
  derAt,
  derKids,
  derOid,
  intBits,
  KEY_OIDS,
  PQ_OIDS,
  CURVE_OIDS,
  SIG_HASH,
  SIG_NAME,
  algIdInfo,
  spkiInfo,
  parseCert,
  parseCsr,
  parsePkcs8,
  parsePkcs1,
  parseEcPriv,
  b64
} from "./der.js";
export {
  QA,
  CONF,
  CONF_RANK,
  CAT_ORDER,
  QRULES,
  DEPS,
  normCurve,
  curveOf,
  rsaSize,
  javaAlgo,
  tlsLine,
  manifestOf,
  newRunQ,
  snippet,
  inComment,
  addQ,
  scanTextQ,
  scanPem,
  scanDerQ,
  groupsOf,
  reportTextQ,
  cbom,
  csvOf
} from "./quantum.js";
export { sarifLeaks, sarifQuantum, sarifCombined } from "./sarif.js";
export { scanLeaksPath, scanQuantumPath } from "./fs.js";

import { newRun, scanText, finishChecks } from "./leaks.js";
import { newRunQ, scanTextQ } from "./quantum.js";

/**
 * Convenience helper: scan a single text string for leaked secrets.
 */
export function scanLeaksText(text, filePath = "input.txt") {
  const run = newRun();
  scanText(run, text, filePath);
  run.files = 1;
  finishChecks(run);
  return run;
}

/**
 * Convenience helper: scan a single text string for cryptography usage.
 */
export function scanQuantumText(text, filePath = "input.txt") {
  const run = newRunQ();
  scanTextQ(run, text, filePath);
  run.files = 1;
  run.q.sort((a, b) => a.path.localeCompare(b.path) || a.line - b.line);
  return run;
}
