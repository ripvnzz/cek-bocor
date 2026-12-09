export declare const VERSION: string;

export declare const SKIP_DIRS: Set<string>;
export declare const BINARY_EXT: RegExp;
export declare const KEYSTORE_EXT: RegExp;
export declare const DER_EXT: RegExp;
export declare const MAX_SIZE: number;

export declare function skipDir(path: string, extraSkipDirs?: Set<string>): boolean;

export type LeakSeverity = "bahaya" | "periksa";

export interface LeakRule {
  id: string;
  name: string;
  sev: LeakSeverity;
  re: RegExp;
  group?: number;
  show?: (match: RegExpMatchArray) => string;
  soft?: (match: RegExpMatchArray) => boolean;
  fix: string;
}

export interface LeakFinding {
  id: string;
  name: string;
  sev: LeakSeverity;
  fix: string;
  path: string;
  line: number;
  shown: string;
}

export interface SkipStats {
  folders: number;
  binary: number;
  large: number;
}

export interface LeakRun {
  findings: LeakFinding[];
  files: number;
  skipped: SkipStats;
  gitignores: Array<{ path: string; text: string }>;
  envFiles: string[];
}

export declare const RULES: LeakRule[];
export declare const LOOSE: LeakRule[];
export declare const ENV_RULE: Pick<LeakRule, "id" | "name" | "sev" | "fix">;
export declare const PLACEHOLDER: RegExp;

export declare function mask(value: string): string;
export declare function keepThenMask(value: string, keepChars: number): string;
export declare function isPlaceholder(value: string): boolean;
export declare function newRun(): LeakRun;
export declare function add(
  run: LeakRun,
  rule: Pick<LeakRule, "id" | "name" | "sev" | "fix">,
  path: string,
  line: number,
  shown: string,
  sevOverride?: LeakSeverity | null
): void;
export declare function scanText(run: LeakRun, text: string, path: string): void;
export declare function finishChecks(run: LeakRun): void;
export declare function reportText(run: LeakRun): string;
export declare function scanLeaksText(text: string, filePath?: string): LeakRun;

export type QuantumCategory = "lemah" | "rentan" | "siap";
export type QuantumConfidence = "ditemukan" | "mungkin" | "vendor";

export interface QuantumAlgoMeta {
  label: string;
  cat: QuantumCategory;
  prim?: string;
  oid?: string;
  mode?: string;
  proto?: string;
  why: string;
  fix: string;
}

export interface QuantumFinding {
  path: string;
  line: number;
  snippet: string;
  kind: "code" | "dep" | "key" | "cert";
  algo: string;
  conf: QuantumConfidence;
  note: string;
  param: string | null;
  oid?: string;
}

export interface QuantumRun {
  q: QuantumFinding[];
  idx: Map<string, QuantumFinding>;
  byLine: Map<string, QuantumFinding[]>;
  files: number;
  skipped: SkipStats;
}

export declare const QA: Record<string, QuantumAlgoMeta>;
export declare const CONF: Record<QuantumConfidence, string>;
export declare const CONF_RANK: Record<QuantumConfidence, number>;
export declare const CAT_ORDER: QuantumCategory[];
export declare const QRULES: Array<Record<string, unknown>>;
export declare const DEPS: Record<string, Array<[string, string, string]>>;

export declare function normCurve(name: string): string;
export declare function curveOf(line: string): string | null;
export declare function rsaSize(line: string): number | null;
export declare function javaAlgo(transform: string): string[];
export declare function tlsLine(line: string): Array<{ a: string; n: string; c: QuantumConfidence; p?: string | null }>;
export declare function manifestOf(path: string): [string, (name: string) => RegExp] | null;
export declare function newRunQ(): QuantumRun;
export declare function snippet(line: string): string;
export declare function inComment(line: string, idx: number): boolean;
export declare function addQ(run: QuantumRun, finding: QuantumFinding): QuantumFinding;
export declare function scanTextQ(run: QuantumRun, text: string, path: string): void;
export declare function scanPem(run: QuantumRun, text: string, path: string): void;
export declare function scanDerQ(run: QuantumRun, bytes: Uint8Array, path: string): boolean;
export declare function groupsOf(run: QuantumRun): Record<string, QuantumFinding[]>;
export declare function reportTextQ(run: QuantumRun): string;
export declare function cbom(run: QuantumRun): Record<string, unknown>;
export declare function csvOf(run: QuantumRun): string;
export declare function scanQuantumText(text: string, filePath?: string): QuantumRun;

export interface ParsedKeyInfo {
  algo: string | null;
  param: string | null;
  oid?: string;
  bits?: number;
}

export interface ParsedCert {
  key: ParsedKeyInfo;
  sig: string;
  sigName: string;
  weakHash: string | null;
}

export declare function parseCert(bytes: Uint8Array): ParsedCert;
export declare function parseCsr(bytes: Uint8Array): { key: ParsedKeyInfo };
export declare function parsePkcs8(bytes: Uint8Array): ParsedKeyInfo;
export declare function parsePkcs1(bytes: Uint8Array): ParsedKeyInfo;
export declare function parseEcPriv(bytes: Uint8Array): ParsedKeyInfo;

export interface ScanPathOptions {
  ignore?: string[];
  maxSize?: number;
}

export declare function scanLeaksPath(targetPath: string, options?: ScanPathOptions): LeakRun;
export declare function scanQuantumPath(targetPath: string, options?: ScanPathOptions): QuantumRun;

export declare function sarifLeaks(run: LeakRun): Record<string, unknown>;
export declare function sarifQuantum(run: QuantumRun): Record<string, unknown>;
export declare function sarifCombined(leakRun: LeakRun | null, quantumRun: QuantumRun | null): Record<string, unknown>;
