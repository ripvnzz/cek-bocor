import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  VERSION,
  RULES,
  QA,
  mask,
  newRun,
  scanText,
  finishChecks,
  reportText,
  scanLeaksText,
  scanLeaksPath,
  newRunQ,
  scanTextQ,
  scanDerQ,
  scanQuantumText,
  scanQuantumPath,
  cbom,
  csvOf,
  reportTextQ,
  sarifLeaks,
  sarifQuantum,
  sarifCombined,
  parseCert,
  b64
} from "../src/index.js";
import { buildHtml } from "../scripts/build-web.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "bin", "cek-bocor.js");

const AN = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const U64 = AN + "_-";
const HEX = "0123456789abcdef";
const NUM = "0123456789";
const UPPER_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

function randStr(chars, len) {
  const bytes = crypto.randomBytes(len);
  let out = "";
  for (let i = 0; i < len; i++) out += chars[bytes[i] % chars.length];
  return out;
}

function derWrap(tag, body) {
  const n = body.length;
  const lenBytes =
    n < 128
      ? Buffer.from([n])
      : n < 256
        ? Buffer.from([0x81, n])
        : Buffer.from([0x82, (n >> 8) & 0xff, n & 0xff]);
  return Buffer.concat([Buffer.from([tag]), lenBytes, body]);
}

test("leak mode: catches all positive secret rules and masks every secret", () => {
  const cases = [
    ["anthropic", `key = "${"sk-" + "ant-" + "api03-"}${randStr(U64, 93)}"`],
    ["openai", `OPENAI = "${"sk-" + "proj-"}${randStr(U64, 60)}"`],
    ["google", `const k = "${"AI" + "za"}${randStr(U64, 35)}"`],
    ["groq", `GROQ_API_KEY="${"gsk_"}${randStr(AN, 52)}"`],
    ["aws-id", `aws_access_key_id = ${"AK" + "IA"}${randStr(UPPER_ALNUM, 16)}`],
    ["aws-secret", `aws_secret_access_key = ${randStr(AN + "/+", 40)}`],
    ["github", `token: ${"ghp_"}${randStr(AN, 36)}`],
    ["github", `GH=${"github_pat_"}${randStr(AN + "_", 60)}`],
    ["gitlab", `GITLAB_TOKEN=${"glpat-"}${randStr(U64, 24)}`],
    ["slack", `SLACK=${"xoxb-"}${randStr(NUM, 12)}-${randStr(AN, 24)}`],
    ["slack-hook", `https://hooks.slack.com/services/T${randStr("ABCDEFGHIJKLMNOPQRSTUVWXYZ", 8)}/B${randStr("ABCDEFGHIJKLMNOPQRSTUVWXYZ", 8)}/${randStr(AN, 24)}`],
    ["discord-hook", `https://discord.com/api/webhooks/${randStr(NUM, 18)}/${randStr(U64, 68)}`],
    ["discord-bot", `BOT = 'M${randStr(AN, 25)}.${randStr(U64, 6)}.${randStr(U64, 38)}'`],
    ["telegram", `TOKEN = "${randStr(NUM, 10)}:${"AA"}${randStr(U64, 33)}"`],
    ["stripe", `${"sk_live_"}${randStr(AN, 30)}`],
    ["midtrans", `MIDTRANS=${"Mid-server-"}${randStr(U64, 24)}`],
    ["xendit", `${"xnd_production_"}${randStr(AN, 50)}`],
    ["supabase", `SUPABASE=${"sb_secret_"}${randStr(U64, 32)}`],
    ["huggingface", `HF=${"hf_"}${randStr(AN, 34)}`],
    ["sendgrid", `${"SG."}${randStr(U64, 22)}.${randStr(U64, 43)}`],
    ["npm", `//registry.npmjs.org/:_authToken=${"npm_"}${randStr(AN, 36)}`],
    ["pypi", `TWINE_PASSWORD=${"pypi-AgEIcHlwaS5vcmc"}${randStr(U64, 60)}`],
    ["digitalocean", `DO_TOKEN=${"dop_v1_"}${randStr(HEX, 64)}`],
    ["shopify", `SHOPIFY=${"shpat_"}${randStr(HEX, 32)}`],
    ["postman", `POSTMAN=${"PMAK-"}${randStr(HEX, 24)}-${randStr(HEX, 34)}`],
    ["private-key", `${"-----BEGIN "}${"RSA PRIVATE KEY-----"}`],
    ["private-key", `${"-----BEGIN "}${"OPENSSH PRIVATE KEY-----"}`],
    ["db-url", `DB=mongodb+srv://app:${randStr(AN, 16)}@cluster0.mongo.example/db`],
    ["generic", `'password' => "${randStr(AN, 14)}",`],
    ["jwt", `eyJ${randStr(U64, 20)}.eyJ${randStr(U64, 30)}.${randStr(U64, 43)}`]
  ];

  for (const [expectedId, sample] of cases) {
    const run = scanLeaksText(sample, "sample.txt");
    const ids = run.findings.map(f => f.id);
    assert.ok(ids.includes(expectedId), `Expected rule "${expectedId}" to match, got [${ids.join(", ")}]`);

    // Verify masking: no long secret token appears unmasked
    if (expectedId !== "private-key") {
      const tokens = sample
        .replace(/["'=,;:]/g, " ")
        .split(/\s+/)
        .filter(w => w.length >= 20 && !w.startsWith("http") && !w.startsWith("//") && !w.includes("@"));
      for (const f of run.findings) {
        for (const tok of tokens) {
          assert.ok(!f.shown.includes(tok), `Unmasked secret leaked in shown for ${expectedId}`);
        }
      }
      const sarif = JSON.stringify(sarifLeaks(run));
      for (const tok of tokens) {
        assert.ok(!sarif.includes(tok), `Unmasked secret leaked in SARIF for ${expectedId}`);
      }
    }
  }
});

test("leak mode: harmless strings produce no Bahaya findings", () => {
  const harmless = [
    "const apiKey = process.env.API_KEY;",
    'password = "your_password_here"',
    'API_KEY="xxxxxxxxxxxxxxxx"',
    'secret: "<your-secret>"',
    "const sk = 'sk-test';",
    "AIza is the prefix of Google keys",
    "postgres://user:password@localhost:5432/app",
    'token = "${TOKEN}"',
    "Selamat datang di toko kami, password minimal 8 karakter."
  ];
  for (const line of harmless) {
    const run = scanLeaksText(line, "safe.js");
    const bahaya = run.findings.filter(f => f.sev === "bahaya");
    assert.equal(bahaya.length, 0, `Unexpected Bahaya for "${line}": ${JSON.stringify(bahaya)}`);
  }
});

test("leak mode: .env and .gitignore checks work properly", () => {
  const run1 = newRun();
  scanText(run1, `APP_SECRET=${randStr(AN, 20)}\n`, ".env");
  scanText(run1, "node_modules/\n", ".gitignore");
  finishChecks(run1);
  assert.ok(run1.findings.some(f => f.id === "env-value" && f.sev === "bahaya"));
  assert.ok(run1.findings.some(f => f.id === "gitignore" && f.sev === "periksa"));

  const run2 = newRun();
  scanText(run2, `APP_SECRET=${randStr(AN, 20)}\n`, ".env");
  scanText(run2, "node_modules/\n.env\n", ".gitignore");
  finishChecks(run2);
  assert.ok(!run2.findings.some(f => f.id === "gitignore"));

  const run3 = newRun();
  scanText(run3, `APP_SECRET=${randStr(AN, 20)}\n`, ".env.example");
  finishChecks(run3);
  assert.equal(run3.findings.length, 0);
});

test("quantum mode: detects weak, vulnerable, hybrid, and post-quantum crypto across languages", () => {
  const samples = [
    ["py/app.py", "key = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n", ["RSA", "RSA_SMALL"]],
    ["py/hash.py", "h = hashlib.md5(data).hexdigest()\n", ["MD5"]],
    ["js/auth.js", "const token = jwt.sign(payload, privateKey, { algorithm: 'ES256' });\n", ["ECDSA"]],
    ["java/App.java", 'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\nkpg.initialize(1024);\n', ["RSA", "RSA_SMALL"]],
    ["java/NoFp.java", 'Cipher rc = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");\n', ["RSA"]],
    ["go/main.go", "cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}\n", ["HYBRID_TLS", "X25519"]],
    ["conf/nginx.conf", "ssl_protocols TLSv1 TLSv1.2;\nssl_ecdh_curve X25519MLKEM768:X25519;\n", ["TLS10", "HYBRID_TLS", "X25519"]],
    ["conf/sshd_config", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n", ["HYBRID_SSH", "X25519"]],
    ["infra/kms.json", '{ "KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY" }\n', ["RSA"]],
    ["web/package.json", '{\n  "dependencies": { "jsonwebtoken": "^9.0.0", "@noble/post-quantum": "^0.5.0" }\n}\n', ["DEP", "PQLIB"]]
  ];

  for (const [file, code, expectedAlgos] of samples) {
    const run = scanQuantumText(code, file);
    const algos = new Set(run.q.map(f => f.algo));
    for (const a of expectedAlgos) {
      assert.ok(algos.has(a), `Expected ${a} in ${file}, got [${[...algos].join(", ")}]`);
    }
    if (file === "java/NoFp.java") {
      assert.ok(!algos.has("ECB"), "RSA/ECB/OAEP should not be flagged as ECB");
    }
    if (file === "go/main.go") {
      const x = run.q.find(f => f.algo === "X25519");
      assert.equal(x.conf, "mungkin", "Classical X25519 alongside hybrid should be downgraded to mungkin");
    }
  }
});

test("quantum mode: parses generated PEM keys, PQC OIDs, and never leaks key material", () => {
  const rsa1024 = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });
  const rsaPem = rsa1024.privateKey.export({ type: "pkcs1", format: "pem" }).toString();
  const ec384 = crypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" });
  const ecPem = ec384.privateKey.export({ type: "sec1", format: "pem" }).toString();
  const ed = crypto.generateKeyPairSync("ed25519");
  const edPem = ed.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const encPem = rsa1024.privateKey
    .export({ type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: "test-passphrase-value" })
    .toString();

  // Hand-built ML-KEM-768 SPKI & ML-DSA-65 PKCS#8 (same NIST OIDs)
  const mlkemOid = derWrap(0x06, Buffer.from("608648016503040402", "hex"));
  const mlkemSpki = derWrap(0x30, Buffer.concat([derWrap(0x30, mlkemOid), derWrap(0x03, Buffer.concat([Buffer.from([0x00]), crypto.randomBytes(64)]))]));
  const mlkemPem = `-----BEGIN PUBLIC KEY-----\n${mlkemSpki.toString("base64")}\n-----END PUBLIC KEY-----\n`;

  const mldsaOid = derWrap(0x06, Buffer.from("608648016503040312", "hex"));
  const mldsaP8 = derWrap(0x30, Buffer.concat([derWrap(0x02, Buffer.from([0x00])), derWrap(0x30, mldsaOid), derWrap(0x04, crypto.randomBytes(32))]));
  const mldsaPem = `-----BEGIN PRIVATE KEY-----\n${mldsaP8.toString("base64")}\n-----END PRIVATE KEY-----\n`;

  const run = newRunQ();
  scanTextQ(run, rsaPem, "rsa1024.key");
  scanTextQ(run, ecPem, "ec384.key");
  scanTextQ(run, edPem, "ed25519.key");
  scanTextQ(run, encPem, "encrypted.key");
  scanTextQ(run, mlkemPem, "mlkem768.pub");
  scanTextQ(run, mldsaPem, "mldsa65.key");
  scanTextQ(run, `KEY = RSA.import_key("${rsaPem.replace(/\n/g, "\\n")}")\n`, "embedded.py");

  const has = (p, a, param) => run.q.some(f => f.path === p && f.algo === a && (param === undefined || f.param === param));
  assert.ok(has("rsa1024.key", "RSA", "1024"));
  assert.ok(has("rsa1024.key", "RSA_SMALL", "1024"));
  assert.ok(has("ec384.key", "EC", "P-384"));
  assert.ok(has("ed25519.key", "Ed25519", null));
  assert.ok(has("encrypted.key", "KEY", null));
  assert.ok(has("mlkem768.pub", "MLKEM", "768"));
  assert.ok(has("mldsa65.key", "MLDSA", "65"));
  assert.ok(has("embedded.py", "RSA", "1024"));

  const bom = cbom(run);
  const csv = csvOf(run);
  const sarif = JSON.stringify(sarifQuantum(run));
  const txt = reportTextQ(run);
  const bomText = JSON.stringify(bom);

  assert.equal(bom.bomFormat, "CycloneDX");
  assert.equal(bom.specVersion, "1.6");
  assert.equal(bom.metadata.tools.components[0].version, VERSION);
  const refs = bom.components.map(c => c["bom-ref"]);
  assert.equal(new Set(refs).size, refs.length, "CBOM bom-refs must be unique");

  const mlkemComp = bom.components.find(c => c.name === "ML-KEM 768");
  assert.equal(mlkemComp.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel, 3);
  const mldsaComp = bom.components.find(c => c.name === "ML-DSA 65");
  assert.equal(mldsaComp.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel, 3);

  // Private key body chunks must NEVER appear in any output
  const secretTexts = [rsaPem, ecPem, edPem, encPem, mldsaPem];
  for (const pem of secretTexts) {
    const bodyLines = pem.split(/\r?\n/).filter(l => l.length >= 24 && !l.startsWith("-----"));
    for (const line of bodyLines) {
      const chunk = line.slice(0, 24);
      for (const [label, out] of [["CBOM", bomText], ["CSV", csv], ["SARIF", sarif], ["Text", txt]]) {
        assert.ok(!out.includes(chunk), `Private key material leaked into ${label}`);
      }
    }
  }
});

test("quantum mode: CSV neutralizes spreadsheet formula injection", () => {
  const run = newRunQ();
  scanTextQ(run, "h = hashlib.md5(x)\n", "=HYPERLINK(\"http://evil\")/a.py");
  const csv = csvOf(run);
  assert.ok(csv.startsWith("\uFEFF"), "CSV should start with UTF-8 BOM");
  assert.ok(csv.includes("\"'=HYPERLINK"), "Leading = must be escaped with leading apostrophe");
});

test("filesystem scanner + CLI end-to-end (leaks, quantum, scan, artifacts, stdin, exit codes)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cek-bocor-test-"));
  try {
    fs.mkdirSync(path.join(tmp, "src"));
    fs.mkdirSync(path.join(tmp, "node_modules", "ignored-pkg"), { recursive: true });
    fs.mkdirSync(path.join(tmp, "custom-skip"));

    const fakeToken = "ghp_" + randStr(AN, 36);
    fs.writeFileSync(path.join(tmp, "src", "app.js"), `const t = "${fakeToken}";\nconst h = crypto.createHash('md5');\n`);
    fs.writeFileSync(path.join(tmp, "node_modules", "ignored-pkg", "bad.js"), `const leak = "sk_live_${randStr(AN, 30)}";\n`);
    fs.writeFileSync(path.join(tmp, "custom-skip", "skip.js"), `const skip = "hf_${randStr(AN, 34)}";\n`);
    fs.writeFileSync(path.join(tmp, "logo.png"), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x00]));
    fs.writeFileSync(path.join(tmp, "store.p12"), Buffer.from([0x30, 0x82, 0x00, 0x01]));

    // Binary DER certificate (taken from public sample cert in template)
    const sampleCertB64 =
      "MIIBezCCASKgAwIBAgIUH/f8e02aM4fmcSO9AnyX4dTER3YwCgYIKoZIzj0EAwIw" +
      "PjEUMBIGA1UEAwwLdG9rby5jb250b2gxJjAkBgNVBAoMHUNvbnRvaCwgYnVrYW4g" +
      "c2VydGlmaWthdCBhc2xpMB4XDTI2MDEwMTAwMDAwMFoXDTM1MTIzMDAwMDAwMFow" +
      "PjEUMBIGA1UEAwwLdG9rby5jb250b2gxJjAkBgNVBAoMHUNvbnRvaCwgYnVrYW4g" +
      "c2VydGlmaWthdCBhc2xpMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEmJWUEsns" +
      "xqE1SQIj02zfPv1oVMLW5ziImH/UjwjcHPXlVVwDTaTuvtSlsWibu7EDLc79YHY1" +
      "hoQsWQRiERvxkTAKBggqhkjOPQQDAgNHADBEAiBIg2nPsiu3d5xDSuF10KC0Bmbm" +
      "au324NH/Aroek+yEHgIgVYvPzv1DCVWfPj82Xz6OaRwVgLEiWYBzOc100QGX7lc=";
    fs.writeFileSync(path.join(tmp, "cert.der"), Buffer.from(sampleCertB64, "base64"));

    // Direct API test
    const lRun = scanLeaksPath(tmp, { ignore: ["custom-skip"] });
    assert.equal(lRun.findings.length, 1);
    assert.equal(lRun.findings[0].id, "github");
    assert.equal(lRun.skipped.folders, 2); // node_modules + custom-skip
    assert.ok(lRun.skipped.binary >= 1);

    const qRun = scanQuantumPath(tmp, { ignore: ["custom-skip"] });
    assert.ok(qRun.q.some(f => f.path === "src/app.js" && f.algo === "MD5"));
    assert.ok(qRun.q.some(f => f.path === "store.p12" && f.algo === "KEYSTORE"));
    assert.ok(qRun.q.some(f => f.path === "cert.der" && f.algo === "EC" && f.param === "P-256"));

    // CLI: scan mode with CBOM, CSV, SARIF, and GITHUB_OUTPUT
    const cbomPath = path.join(tmp, "out", "cbom.json");
    const csvPath = path.join(tmp, "out", "crypto.csv");
    const sarifPath = path.join(tmp, "out", "results.sarif");
    const ghOutPath = path.join(tmp, "gh-output.txt");
    fs.writeFileSync(ghOutPath, "");

    const res = spawnSync(
      process.execPath,
      [
        CLI,
        "scan",
        tmp,
        "--ignore",
        "custom-skip",
        "--cbom",
        cbomPath,
        "--csv",
        csvPath,
        "--sarif",
        sarifPath,
        "--fail-on",
        "danger",
        "--github-output"
      ],
      { encoding: "utf8", env: { ...process.env, GITHUB_OUTPUT: ghOutPath, NO_COLOR: "1" } }
    );
    assert.equal(res.status, 1, "CLI should exit 1 when danger leak is found");
    assert.ok(!res.stdout.includes(fakeToken), "CLI stdout must mask raw secrets");
    assert.ok(fs.existsSync(cbomPath));
    assert.ok(fs.existsSync(csvPath));
    assert.ok(fs.existsSync(sarifPath));

    const parsedCbom = JSON.parse(fs.readFileSync(cbomPath, "utf8"));
    assert.equal(parsedCbom.bomFormat, "CycloneDX");
    assert.equal(parsedCbom.specVersion, "1.6");

    const parsedSarif = JSON.parse(fs.readFileSync(sarifPath, "utf8"));
    assert.equal(parsedSarif.version, "2.1.0");
    assert.equal(parsedSarif.runs.length, 2);
    assert.ok(!fs.readFileSync(sarifPath, "utf8").includes(fakeToken));

    const ghOut = fs.readFileSync(ghOutPath, "utf8");
    assert.match(ghOut, /leaks-danger=1/);
    assert.match(ghOut, /quantum-weak=1/);

    // CLI: --fail-on none exits 0
    const resZero = spawnSync(process.execPath, [CLI, "leaks", tmp, "--fail-on", "none", "--format", "json"], {
      encoding: "utf8"
    });
    assert.equal(resZero.status, 0);
    const jsonOut = JSON.parse(resZero.stdout);
    assert.equal(jsonOut.summary.danger, 2); // src/app.js + custom-skip/skip.js

    // CLI: --stdin mode
    const stdinRes = spawnSync(process.execPath, [CLI, "leaks", "--stdin", "--filename", ".env"], {
      input: `STRIPE_SECRET=sk_live_${randStr(AN, 30)}\n`,
      encoding: "utf8"
    });
    assert.equal(stdinRes.status, 1);
    assert.match(stdinRes.stdout, /Stripe secret key/);

    // CLI: --version
    const ver = execFileSync(process.execPath, [CLI, "--version"], { encoding: "utf8" }).trim();
    assert.equal(ver, VERSION);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("web build: index.html is in sync with src/ and has valid inline JavaScript", () => {
  const expected = buildHtml();
  const actual = fs.readFileSync(path.join(ROOT, "index.html"), "utf8").replace(/\r\n/g, "\n");
  assert.equal(actual, expected, "index.html is out of sync — run: npm run build");

  const match = actual.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(match, "index.html must contain an inline <script> block");
  // Syntax check without executing DOM code
  assert.doesNotThrow(() => new Function(match[1]));
});

test("leak mode: sample project produces exact 6 Bahaya and 2 Periksa findings", () => {
  const run = newRun();
  const files = {
    "toko-online/README.md": "# Toko Online\nProyek latihan kelas web.\n",
    "toko-online/.gitignore": "node_modules/\ndist/\n",
    "toko-online/.env": `APP_NAME=toko-online\nDATABASE_URL=postgres://admin:${randStr(AN, 18)}@db.tokoku.example:5432/toko\nMIDTRANS_SERVER_KEY=${"Mid-server-"}${randStr(U64, 24)}\nDEBUG=true\n`,
    "toko-online/src/ai.js": `const client = new Anthropic({ apiKey: "${"sk-" + "ant-" + "api03-"}${randStr(U64, 93)}AA" });\n`,
    "toko-online/src/firebase.js": `export const firebaseConfig = {\n  apiKey: "${"AI" + "za"}${randStr(U64, 35)}",\n  projectId: "tokoku-demo"\n};\n`,
    "toko-online/bot/notif.py": `TOKEN = "${randStr(NUM, 10)}:${"AA"}${randStr(U64, 33)}"\nDISCORD = "${"https://" + "discord.com/api/webhooks/"}${randStr(NUM, 18)}/${randStr(U64, 68)}"\n`,
    "toko-online/config/app.php": `<?php\nreturn ['db_password' => getenv('DB_PASSWORD'), 'password' => "${randStr(AN, 14)}"];\n`
  };
  for (const [p, t] of Object.entries(files)) scanText(run, t, p);
  finishChecks(run);
  assert.equal(run.findings.filter(f => f.sev === "bahaya").length, 6);
  assert.equal(run.findings.filter(f => f.sev === "periksa").length, 2);
});

