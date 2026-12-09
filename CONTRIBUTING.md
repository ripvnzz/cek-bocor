# Contributing to Cek Bocor

Thank you for helping improve Cek Bocor! New secret patterns, cryptographic detection rules, bug fixes, and false-positive reports are all welcome.

## Safety rule (read first)

**Never commit or paste real API keys, tokens, passwords, or private keys** in issues, pull requests, or test fixtures. Always generate synthetic/random dummy keys at test runtime.

## Architecture

Cek Bocor keeps a single source of truth for its scanning rules so the browser app, CLI, Node.js library, and GitHub Action always behave consistently:

- `src/leaks.js` — Secret leak rules (`RULES`, `LOOSE`, `ENV_RULE`) and masking helpers
- `src/der.js` — Minimal ASN.1/DER parser for X.509 certificates, CSRs, PKCS#8, PKCS#1, EC keys, and NIST PQC OIDs
- `src/quantum.js` — Quantum-readiness rules (`QA`, `QRULES`, `tlsLine`, `DEPS`), CycloneDX 1.6 CBOM builder, and CSV exporter
- `src/sarif.js` — SARIF 2.1.0 report exporter
- `src/fs.js` — Node.js filesystem walker
- `bin/cek-bocor.js` — Zero-dependency CLI
- `web/template.html` + `scripts/build-web.mjs` — Generates the standalone zero-request `index.html`

## Local development

Requires Node.js 20+ (no `npm install` needed — zero runtime dependencies):

```bash
# After editing anything in src/ or web/template.html, rebuild index.html:
npm run build

# Verify index.html is in sync:
npm run build:check

# Run the Node.js unit, CBOM, SARIF, and CLI test suite:
npm test
```

To run the full browser + CycloneDX 1.6 JSON schema suite:

```bash
pip install playwright cryptography jsonschema
playwright install chromium
python3 test/smoke.py . shots /path/to/cyclonedx-schemas
```

## Adding a new pattern

### Secret leak rule
1. Add the rule to `RULES` in `src/leaks.js` (prefer distinctive, high-precision token prefixes to avoid false positives).
2. Add a runtime-generated positive test case (and any negative edge cases) in `test/engine.test.mjs` and `test/smoke.py`.
3. Run `npm run build && npm test`.

### Quantum / cryptography rule
1. Add the rule to `QRULES`, `tlsLine()`, or `DEPS` in `src/quantum.js` (and `QA` if introducing a new algorithm/protocol).
2. Add labeled test lines (both positive and potential false-positive cases) to `test/engine.test.mjs` and `test/smoke.py`.
3. Run `npm run build && npm test`.
