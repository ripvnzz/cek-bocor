# Changelog

All notable changes to **Cek Bocor** are documented in this file.

## [2.1.1] - 2026-12-10

### Fixed
- Normalized `bin` path in `package.json` so `npx cek-bocor` works after npm publish.

### Docs
- Updated README with npm install instructions.

## [2.1.0] - 2026-12-09

### Added
- **Modular zero-dependency Node.js / ESM package** (`src/`) with full TypeScript declarations (`src/index.d.ts`).
- **CLI (`bin/cek-bocor.js`)** supporting `leaks`, `quantum`, and `scan` subcommands, `--stdin` piping (for pre-commit hooks / `git diff --cached`), `--cbom`, `--csv`, `--sarif`, `--json`, `--ignore`, and `--fail-on` exit code thresholds.
- **SARIF 2.1.0 exporter (`src/sarif.js`)** for native GitHub Code Scanning alerts in both leak and quantum modes.
- **Reusable GitHub Action (`action.yml`)** with structured outputs (`leaks-danger`, `quantum-weak`, `cbom-path`, `sarif-path`, etc.).
- **Single-source-of-truth web builder (`scripts/build-web.mjs`)** generating standalone zero-request `index.html` from `src/` + `web/template.html` with `--check` CI verification.
- **Additional high-precision secret rules:** GitLab (`glpat-`), Groq (`gsk_`), Supabase (`sb_secret_`), PyPI (`pypi-`), DigitalOcean (`dop_v1_`), Shopify (`shpat_`), and Postman (`PMAK-`).
- **Node.js test suite (`test/engine.test.mjs`)** and **GitHub Actions CI (`.github/workflows/ci.yml`)** running Node tests, Playwright `test/smoke.py`, CycloneDX 1.6 schema validation, and local GitHub Action verification.

## [2.0.0] - 2026-12-05

### Added
- **Quantum-readiness mode (Kesiapan kuantum)** with multi-language crypto pattern detection, ASN.1/DER certificate & key parser (PEM/DER, RSA/EC/Ed25519/X25519/ML-KEM/ML-DSA/SLH-DSA), CycloneDX 1.6 CBOM export, and formula-safe CSV export.
- Browser smoke test suite (`test/smoke.py`) with precision/recall corpora and CycloneDX 1.6 schema validation.

## [1.0.0] - 2026-12-05

### Added
- Initial client-side browser secret scanner (`index.html`) for API keys, tokens, private keys, database URLs, Indonesian payment gateways (Midtrans, Xendit), and `.env`/`.gitignore` checks.
