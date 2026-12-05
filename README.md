# Cek Bocor

Two checks for your project, both run entirely in your browser:

- **Kunci bocor** (leak mode) finds leaked API keys, tokens, passwords, private keys and `.env` files before you push to GitHub.
- **Kesiapan kuantum** (quantum mode) lists the cryptography your project uses that a large quantum computer could break (RSA, elliptic curves, Diffie-Hellman), the cryptography that is already weak today (MD5, SHA-1, DES, RC4, old TLS), and what is already post-quantum. You can download the list as a CBOM, a cryptography bill of materials in CycloneDX 1.6 format.

No file is uploaded anywhere. Keys it finds are shown masked, and the contents of private keys are never shown.

**Try it:** https://ripvnzz.github.io/cek-bocor/ (quantum mode: https://ripvnzz.github.io/cek-bocor/#kuantum)

The interface is in Bahasa Indonesia.

## Leak mode: what it catches

- Private keys (RSA, EC, OpenSSH, PGP)
- AI keys: Anthropic, OpenAI, Google (Gemini, Firebase, Maps), Hugging Face
- Cloud and dev tools: AWS, GitHub, npm, Slack, SendGrid, Stripe
- Bots and webhooks: Discord bot tokens and webhooks, Telegram bot tokens, Slack webhooks
- Indonesian payment gateways: Midtrans server keys and Xendit secret keys
- Database URLs with a password inside
- Secret values in `.env` files, plus a warning when `.env` isn't listed in `.gitignore`
- Passwords and secrets written straight into code, and JWTs (marked **Periksa**, meaning worth a look)

It skips `node_modules`, `.git`, virtual environments and other dependency folders, as well as images, binaries and files over 2 MB.

## Quantum mode: why and what

A large quantum computer running Shor's algorithm would break RSA, elliptic-curve cryptography and Diffie-Hellman. Traffic recorded today can be decrypted later, so data that must stay secret for years is already exposed. NIST IR 8547 (final, October 2026) schedules RSA, ECDSA, EdDSA, DH and ECDH to be deprecated after 2030 and disallowed after 2035; check the PDF for the exact rows per security strength. The migration guides from NIST, CISA and NSA, the G7 Cyber Expert Group and the BIS all put the same step at or near the start: an inventory of where cryptography is used. Quantum mode gives a small team a first draft of that inventory in seconds.

The report has three groups:

| Group | What lands there |
|---|---|
| **Lemah sekarang** (weak today) | MD5, SHA-1, DES, 3DES, RC4, ECB mode, RSA under 2048 bits, TLS 1.0 and 1.1, SSL 3.0, NULL and EXPORT cipher suites, certificates signed with SHA-1 or MD5 |
| **Rentan kuantum** (quantum-vulnerable) | RSA, ECDSA, ECDH, EC keys and curves, Ed25519, Ed448, X25519, X448, DH, DSA, keys whose algorithm can't be read, keystores, and classical crypto libraries named in dependency files |
| **Sudah pascakuantum atau hibrida** (post-quantum or hybrid) | ML-KEM, ML-DSA, SLH-DSA, FN-DSA (Falcon), hybrid TLS groups such as X25519MLKEM768, hybrid SSH key exchange (mlkem768x25519-sha256, sntrup761x25519), pre-standard Kyber and Dilithium, and post-quantum libraries |

Where it looks:

- Source code in Python, JavaScript and TypeScript, Java and Kotlin, Go, C#, PHP, Ruby and Rust: key generation, signing, encryption, hashing and cipher modes in the common libraries
- Shell commands: `openssl`, `ssh-keygen`, `keytool`, `curl`
- Server settings: nginx, Apache, HAProxy, OpenSSL, PostgreSQL, `sshd_config`, Node.js and Go TLS options, IANA cipher suite names
- Key settings in YAML, Terraform and JSON (cert-manager, KMS key specs, JWKs) and JWT algorithm names
- PEM and DER certificates, keys and certificate requests: it reads the algorithm, curve, key size and signature hash
- Dependency files: `package.json`, `requirements*.txt`, `pyproject.toml`, `Pipfile`, `go.mod`, `pom.xml`, Gradle, `composer.json`, `Gemfile`, `Cargo.toml`

Each result carries a confidence label:

- **Ditemukan** (found): the code clearly calls that algorithm, or a key or certificate uses it.
- **Mungkin** (maybe): a bare mention, a comment, documentation, an algorithm offered in a TLS 1.2 cipher list, or a classical fallback listed next to a hybrid group.
- **Cek pustaka** (check the library): a library named in a dependency file. It is a lead, not proof of use.

Downloads:

- **CBOM (CycloneDX 1.6 JSON):** one `cryptographic-asset` component per algorithm and parameter, with OID, curve or parameter set, NIST quantum security level (0 for quantum-vulnerable algorithms), and every file and line as evidence. Libraries stay out of the CBOM because they are not algorithms.
- **CSV** with one row per finding, for spreadsheets.

An empty result means nothing was detected by these patterns. It does not mean the project is quantum-safe.

## How accurate quantum mode is

The test suite measures it on two labeled sets of code and config lines, counted per file, line and algorithm:

| Set | Files | Lines | Precision | Recall |
|---|---|---|---|---|
| Tuning set, written together with the rules | 20 | 155 | 100% | 100% |
| Held-out set, written after the rules, first run | 13 | 53 | 95.0% | 47.5% |

Read these numbers with care. The tuning set was written alongside the rules, so 100% only shows the rules do what they were built to do. The held-out set is the honest one: on code the rules had not seen, the first run found 19 of 40 real uses with 1 false alarm (Java's `RSA/ECB/OAEP...` read as ECB mode). The misses came from Terraform and KMS key settings, JWKs, cert-manager, Go cipher suite constants, .NET TLS settings, `curl` and HAProxy flags, `openssl enc`, paramiko, Node's `createSign`, Android Keystore and crypto wallet libraries. Rules for all of those were added afterwards, so that set now scores 100% too and is no longer independent.

Expect it to miss a real share of the cryptography in code it has not seen. Use it as a first draft of an inventory, then check by hand and with your vendors.

The test suite also checks that 19 keys and certificates generated at test time (RSA, EC, Ed25519, X25519, DSA, DH, OpenSSH, ML-KEM, ML-DSA, encrypted keys, a DER certificate, a PKCS#12 keystore, a key pasted into source code) are read correctly, that none of their contents appear on the page, in the CSV or in the CBOM, and that every CBOM validates against the CycloneDX 1.6 JSON schema.

## How to use

1. Open the link above, or download `index.html` and open it in a browser.
2. Pick a mode at the top: **Kunci bocor** or **Kesiapan kuantum**.
3. Drag your project folder in, pick files, or paste code. **Coba dengan proyek contoh** runs it on a made-up project.
4. In leak mode, fix everything marked **Bahaya**: create a new key, revoke the old one, and move secrets into environment variables. If a key was ever pushed to GitHub, deleting it from the file isn't enough, because it stays in the commit history. Rotate it.
5. In quantum mode, fix **Lemah sekarang** first, keep the CBOM as your starting inventory, and plan migration starting with internet-facing systems and data that must stay secret for more than 10 years.

## Limits

- Both modes match patterns. They don't follow variables, so `Cipher.getInstance(name)` with `name` read from a config file is invisible.
- They don't read git history, compiled code, binaries, lines longer than 20,000 characters, files over 2 MB, or the inside of PKCS#12 and JKS keystores.
- Dependency folders such as `node_modules` and `vendor` are skipped, and cryptography inside third-party services, cloud providers and vendor products can't be seen from your code. Ask your vendors for their post-quantum plans.
- "Nothing found" is not a guarantee in either mode, and quantum mode is not a substitute for a professional cryptography audit.

## Privacy

Everything runs in the page. The tests confirm it makes no network requests. In quantum mode, private keys are decoded in the browser only to read their algorithm, curve and key size; their contents are never shown. Code snippets in the report hide the body of any PEM block and any long base64 string.

## Run the tests

```
pip install playwright cryptography jsonschema
playwright install chromium
python3 test/smoke.py . shots /path/to/cyclonedx-schemas
```

The schema folder needs `bom-1.6.schema.json`, `spdx.schema.json` and `jsf-0.82.schema.json` from the [CycloneDX specification, tag 1.6.1](https://github.com/CycloneDX/specification/tree/1.6.1/schema). The `openssl` command must be installed. The run covers both modes at phone and desktop sizes and prints the precision and recall above.

## Add a pattern

- Leak mode: the `RULES` list near the top of the script in `index.html`. Each rule has a name, a regular expression, a severity and a fix.
- Quantum mode: `QRULES` for code, `tlsLine()` for TLS settings, `DEPS` for dependency files, and `QA` for the labels and explanations.
- Add a line with the expected result to the corpus in `test/smoke.py` for every new rule.

New key formats and new crypto patterns are welcome as issues or pull requests.

## References

- NIST, [FIPS 203 (ML-KEM)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) and [FIPS 204 (ML-DSA)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf), August 2024
- NIST, [IR 8547, Transition to Post-Quantum Cryptography Standards](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf), October 2026
- CISA, NSA and NIST, [Quantum-Readiness: Migration to Post-Quantum Cryptography](https://www.nccoe.nist.gov/sites/default/files/2023-08/quantum-readiness-fact-sheet.pdf), August 2023
- G7 Cyber Expert Group, [quantum roadmap for the financial sector](https://home.treasury.gov/system/files/136/G7-CEG-Quantum-Roadmap.pdf), January 2026
- BIS, [BIS Papers No 158, on quantum-readiness for the financial system](https://www.bis.org/publ/bppdf/bispap158.htm)
- OWASP CycloneDX, [Authoritative Guide to CBOM](https://cyclonedx.org/guides/OWASP_CycloneDX-Authoritative-Guide-to-CBOM-en.pdf)
- [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996) (TLS 1.0 and 1.1 deprecated) and [RFC 7465](https://www.rfc-editor.org/rfc/rfc7465) (RC4 prohibited in TLS)
- [OpenSSL 3.5 release notes](https://openssl-library.org/news/openssl-3.5-notes), [Go 1.24 release notes](https://go.dev/doc/go1.24) and [OpenSSH release notes](https://www.openssh.org/releasenotes.html) for hybrid key exchange support

Similar tools for larger codebases: [sonar-cryptography](https://github.com/PQCA/sonar-cryptography) and [CBOMkit](https://github.com/cbomkit/cbomkit), which analyse code more deeply than pattern matching. No code was copied from them.

## Bahasa Indonesia

Cek Bocor punya dua mode, semuanya jalan di browser dan tidak ada file yang dikirim:

- **Kunci bocor:** mencari API key, password, dan file .env yang bocor sebelum di-upload ke GitHub.
- **Kesiapan kuantum:** mendaftar pemakaian RSA, kurva eliptik, dan kripto yang sudah lemah, plus yang sudah pascakuantum. Hasilnya bisa diunduh sebagai CBOM (inventaris kripto format CycloneDX 1.6) atau CSV.

Pemindai ini mencocokkan pola, jadi pasti ada yang terlewat. Di kode yang belum pernah ia lihat, uji pertamanya hanya menemukan sekitar separuh pemakaian kripto, dengan presisi 95%. Hasil kosong berarti tidak terdeteksi, bukan berarti aman kuantum. Pakai sebagai draf pertama inventaris, lalu cek manual.

## License

MIT. See [LICENSE](LICENSE). Security notes: [SECURITY.md](SECURITY.md).

Built by Fin with Claude.
