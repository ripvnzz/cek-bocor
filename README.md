# Cek Bocor

[![CI](https://github.com/ripvnzz/cek-bocor/actions/workflows/ci.yml/badge.svg)](https://github.com/ripvnzz/cek-bocor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](package.json)
[![CycloneDX 1.6 CBOM](https://img.shields.io/badge/CBOM-CycloneDX%201.6-0F1B33.svg)](https://cyclonedx.org/)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-0F7A55.svg)](https://sarifweb.azurewebsites.net/)

**Zero-dependency secret leak scanner and post-quantum cryptography (CycloneDX 1.6 CBOM) inventory tool** — available as a standalone browser app, CLI, Node.js/TypeScript library, and reusable GitHub Action.

- **Kunci bocor (Leak mode):** catches leaked API keys, tokens, passwords, private keys, and `.env` files before they reach GitHub.
- **Kesiapan kuantum (Quantum mode):** inventories quantum-vulnerable cryptography (RSA, elliptic curves, Diffie-Hellman, DSA), weak/broken cryptography (MD5, SHA-1, DES, 3DES, RC4, ECB, TLS 1.0/1.1, SSL 3.0), and post-quantum / hybrid cryptography (ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768) across source code, configs, certificates/keys (PEM & DER), and manifests — exporting **CycloneDX 1.6 CBOM JSON**, **CSV**, and **SARIF 2.1.0**.

Everything runs locally with zero runtime dependencies and zero network calls. Discovered secrets are always masked, and private key bodies are never printed or exported.

**Try in your browser:** https://ripvnzz.github.io/cek-bocor/ (quantum mode: https://ripvnzz.github.io/cek-bocor/#kuantum)

---

## Quick Start

### 1. Browser (zero install)

Open https://ripvnzz.github.io/cek-bocor/ (or download `index.html` and open it offline), pick **Kunci bocor** or **Kesiapan kuantum**, and drag in your project folder. *(The web UI is in Bahasa Indonesia.)*

### 2. CLI (Node.js ≥ 20, zero dependencies)

Run instantly with npx (no install needed), install globally with `npm i -g cek-bocor`, or run from a local clone:

```bash
# Scan for leaked secrets & .env issues (exits 1 if any Bahaya leak is found)
npx cek-bocor leaks .

# Scan cryptography & generate CycloneDX 1.6 CBOM + CSV + SARIF
npx cek-bocor quantum . --cbom cbom.json --csv crypto.csv --sarif crypto.sarif

# Run both checks at once
npx cek-bocor scan . --sarif cek-bocor.sarif --fail-on danger

# Scan staged git changes before committing (pre-commit friendly)
git diff --cached | npx cek-bocor leaks --stdin --filename staged.diff
```

Key CLI options:

| Flag | Description |
|---|---|
| `-f, --format <fmt>` | Stdout format: `text` (default), `json`, `cbom`, `csv`, `sarif` |
| `-o, --out <file>` | Write primary formatted output to a file |
| `--cbom <file>` | Write CycloneDX 1.6 CBOM JSON (`quantum` / `scan`) |
| `--csv <file>` | Write CSV inventory (`quantum` / `scan`) |
| `--sarif <file>` | Write SARIF 2.1.0 report for GitHub Code Scanning |
| `--fail-on <level>` | Exit code `1` threshold: `none`, `danger`, `check`, `weak`, `vulnerable`, `any` |
| `--ignore <dir>` | Extra directory or path segment to ignore (repeatable or comma-separated) |
| `--stdin` | Read text from stdin (pair with `--filename <name>`) |

### 3. GitHub Action

Add secret scanning, CycloneDX 1.6 CBOM generation, and GitHub Code Scanning (SARIF) to any repository:

```yaml
name: Security & CBOM Scan

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  cek-bocor:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Cek Bocor
        uses: ripvnzz/cek-bocor@v2
        with:
          mode: scan
          path: .
          fail-on: danger
          cbom-output: cbom-cek-bocor.json
          sarif-output: cek-bocor.sarif

      - name: Upload SARIF to GitHub Security
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: cek-bocor.sarif

      - name: Upload CycloneDX 1.6 CBOM artifact
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: cbom-cyclonedx-1.6
          path: cbom-cek-bocor.json
```

### 4. Node.js / TypeScript Library

Full TypeScript declarations (`src/index.d.ts`) are included:

```js
import {
  scanLeaksPath,
  scanQuantumPath,
  cbom,
  csvOf,
  sarifCombined
} from "cek-bocor";

const leaks = scanLeaksPath("./my-project", { ignore: ["dist"] });
const quantum = scanQuantumPath("./my-project", { ignore: ["dist"] });

const cycloneDxBom = cbom(quantum);     // CycloneDX 1.6 JSON object
const csvReport = csvOf(quantum);       // Spreadsheet-safe CSV (formula-escaped)
const sarif = sarifCombined(leaks, quantum); // SARIF 2.1.0 JSON object
```

---

## Leak mode: what it catches

- **Private keys:** RSA, EC, DSA, OpenSSH, PGP, encrypted PEM blocks
- **AI keys:** Anthropic, OpenAI, Google (Gemini, Firebase, Maps), Groq, Hugging Face
- **Cloud, VCS & dev tools:** AWS access & secret keys, GitHub (`ghp_`, `github_pat_`), GitLab (`glpat-`), npm, PyPI, DigitalOcean, SendGrid, Supabase (`sb_secret_`), Postman, Shopify, Slack
- **Bots & webhooks:** Discord bot tokens & webhooks, Telegram bot tokens, Slack webhooks
- **Payment gateways (global & Indonesia):** Stripe, Midtrans server keys, Xendit secret keys
- **Database URLs** with embedded passwords (`postgres://`, `mongodb+srv://`, `mysql://`, `redis://`, `amqp://`, etc.)
- **`.env` secrets**, plus a check when `.env` is missing from `.gitignore`
- **Hardcoded passwords/secrets & JWTs** (marked **Periksa** / warning)

Skips `node_modules`, `.git`, `.venv`, `vendor`, `.next`, and other dependency folders, as well as binaries and files over 2 MB.

---

## Quantum mode: why and what

A large quantum computer running Shor's algorithm would break RSA, elliptic-curve cryptography, and Diffie-Hellman. Traffic recorded today can be decrypted later ("harvest now, decrypt later"), so data that must stay secret for years is already exposed. NIST IR 8547 (final, October 2026) schedules RSA, ECDSA, EdDSA, DH, and ECDH to be deprecated after 2030 and disallowed after 2035. The migration guides from NIST, CISA, NSA, the G7 Cyber Expert Group, and the BIS all start with the same first step: **a cryptographic inventory (CBOM)**.

The report has three groups:

| Group | What lands there |
|---|---|
| **Lemah sekarang** (weak today) | MD5, SHA-1, DES, 3DES, RC4, ECB mode, RSA under 2048 bits, TLS 1.0 and 1.1, SSL 3.0, NULL and EXPORT cipher suites, certificates signed with SHA-1 or MD5 |
| **Rentan kuantum** (quantum-vulnerable) | RSA, ECDSA, ECDH, EC keys and curves, Ed25519, Ed448, X25519, X448, DH, DSA, unreadable/encrypted keys, keystores, and classical crypto libraries named in dependency files |
| **Sudah pascakuantum atau hibrida** (post-quantum or hybrid) | ML-KEM, ML-DSA, SLH-DSA, FN-DSA (Falcon), hybrid TLS groups (`X25519MLKEM768`), hybrid SSH key exchange (`mlkem768x25519-sha256`, `sntrup761x25519`), pre-standard Kyber and Dilithium, and post-quantum libraries |

Where it looks:

- **Source code:** Python, JavaScript/TypeScript, Java/Kotlin, Go, C#, PHP, Ruby, and Rust
- **Shell commands:** `openssl`, `ssh-keygen`, `keytool`, `curl`
- **Server configs:** nginx, Apache, HAProxy, OpenSSL, PostgreSQL, `sshd_config`, Node.js & Go TLS options, IANA cipher suites
- **Infrastructure & tokens:** YAML, Terraform, JSON (cert-manager, KMS `KeySpec`, JWK), JWT algorithms
- **Certificates & keys (PEM & binary DER):** reads algorithm, curve, key size, signature hash, and NIST PQC OIDs without exposing key material
- **Dependency manifests:** `package.json`, `requirements*.txt`, `pyproject.toml`, `Pipfile`, `go.mod`, `pom.xml`, Gradle, `composer.json`, `Gemfile`, `Cargo.toml`

Each result carries a confidence label:

- **Ditemukan** (found): the code clearly invokes the algorithm, or a key/certificate uses it.
- **Mungkin** (maybe): a bare mention, comment, documentation, TLS 1.2 cipher list option, or classical fallback next to a hybrid group.
- **Cek pustaka** (check the library): a library named in a dependency manifest (a lead, not proof of use; kept out of CBOM).

Export formats:

- **CBOM (CycloneDX 1.6 JSON):** one `cryptographic-asset` component per algorithm and parameter, with OID, curve or parameter set, NIST quantum security level (`0` for quantum-vulnerable), and every file/line as `evidence.occurrences`.
- **CSV:** spreadsheet-safe UTF-8 BOM CSV with formula-injection neutralization.
- **SARIF 2.1.0:** native integration with GitHub Code Scanning.

An empty result means nothing was detected by these patterns. It does **not** mean the project is quantum-safe.

---

## How accurate quantum mode is

The test suite measures it on two labeled sets of code and config lines, counted per file, line, and algorithm:

| Set | Files | Lines | Precision | Recall |
|---|---|---|---|---|
| Tuning set, written together with the rules | 20 | 155 | 100% | 100% |
| Held-out set, written after the rules, first run | 13 | 53 | 95.0% | 47.5% |

Read these numbers with care. The tuning set was written alongside the rules, so 100% only shows the rules do what they were built to do. The held-out set is the honest one: on unseen code, the first run found 19 of 40 real uses with 1 false alarm (Java's `RSA/ECB/OAEP...` read as ECB mode). Rules for those misses were added afterwards, so that set now scores 100% too and is no longer independent.

Expect it to miss a real share of cryptography in unseen codebases. Use it as a fast first draft of a cryptographic inventory, then verify manually and with your vendors.

---

## Limits & Privacy

- **Pattern matching only:** does not perform data-flow analysis, read git history, inspect compiled binaries, scan lines longer than 20,000 characters or files over 2 MB, or decrypt PKCS#12/JKS keystores.
- **Zero network requests:** both the browser app and the Node.js CLI/library make zero outbound network requests.
- **No secret/key leakage:** detected secrets are always masked; private keys are parsed locally solely for algorithm/curve/bit-length metadata and never displayed or exported in text, CSV, CBOM, or SARIF outputs.

See [SECURITY.md](SECURITY.md) for the full security policy.

---

## Development & Tests

`index.html` is generated from the modular engine in `src/` and `web/template.html` so the browser app, CLI, library, and GitHub Action share one single source of truth.

```bash
# Rebuild standalone index.html from src/ + web/template.html
npm run build

# Verify index.html matches src/
npm run build:check

# Run Node.js unit, CBOM, SARIF, and CLI tests (zero dependencies)
npm test
```

Browser + official CycloneDX 1.6 JSON Schema test suite:

```bash
pip install playwright cryptography jsonschema
playwright install chromium
python3 test/smoke.py . shots /path/to/cyclonedx-schemas
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add new secret patterns or cryptographic rules.

---

## References

- NIST, [FIPS 203 (ML-KEM)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) and [FIPS 204 (ML-DSA)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf), August 2024
- NIST, [IR 8547, Transition to Post-Quantum Cryptography Standards](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf), October 2026
- CISA, NSA and NIST, [Quantum-Readiness: Migration to Post-Quantum Cryptography](https://www.nccoe.nist.gov/sites/default/files/2023-08/quantum-readiness-fact-sheet.pdf), August 2023
- G7 Cyber Expert Group, [quantum roadmap for the financial sector](https://home.treasury.gov/system/files/136/G7-CEG-Quantum-Roadmap.pdf), January 2026
- BIS, [BIS Papers No 158, on quantum-readiness for the financial system](https://www.bis.org/publ/bppdf/bispap158.htm)
- OWASP CycloneDX, [Authoritative Guide to CBOM](https://cyclonedx.org/guides/OWASP_CycloneDX-Authoritative-Guide-to-CBOM-en.pdf)
- [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996) (TLS 1.0 and 1.1 deprecated) and [RFC 7465](https://www.rfc-editor.org/rfc/rfc7465) (RC4 prohibited in TLS)
- [OpenSSL 3.5 release notes](https://openssl-library.org/news/openssl-3.5-notes), [Go 1.24 release notes](https://go.dev/doc/go1.24), and [OpenSSH release notes](https://www.openssh.org/releasenotes.html)

Similar tools for larger codebases: [sonar-cryptography](https://github.com/PQCA/sonar-cryptography) and [CBOMkit](https://github.com/cbomkit/cbomkit), which perform deeper AST/static analysis. No code was copied from them.

---

## Bahasa Indonesia

Cek Bocor punya dua mode yang bisa dijalankan di **browser**, **CLI**, **library Node.js**, maupun **GitHub Action** tanpa dependensi eksternal dan tanpa mengirim file ke mana pun:

- **Kunci bocor:** mencari API key, token, password, private key, dan file `.env` yang bocor sebelum di-upload ke GitHub (termasuk Midtrans & Xendit).
- **Kesiapan kuantum:** mendaftar pemakaian RSA, kurva eliptik, dan kripto yang sudah lemah, plus yang sudah pascakuantum. Hasilnya bisa diunduh sebagai **CBOM (CycloneDX 1.6)**, **CSV**, atau **SARIF 2.1.0**.

Pemindai ini mencocokkan pola, jadi pasti ada yang terlewat. Di kode yang belum pernah ia lihat, uji pertamanya hanya menemukan sekitar separuh pemakaian kripto, dengan presisi 95%. Hasil kosong berarti tidak terdeteksi, bukan berarti aman kuantum. Pakai sebagai draf pertama inventaris, lalu cek manual.

## License

MIT. See [LICENSE](LICENSE). Security policy: [SECURITY.md](SECURITY.md).
