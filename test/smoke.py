"""Browser test for Cek Bocor, both modes.

Leak mode: fake keys generated here are caught by the right rule, harmless text raises no Bahaya, the sample
project finds its 6 leaks, and no full secret reaches the screen or the copied report.

Quantum mode:
1. Two labeled corpora give the precision and recall that the README publishes: a tuning set (155 lines) written
   together with the rules, and a held-out set (53 lines) written after them. The held-out set's first run is
   the honest number; its misses were then fixed, so it no longer measures unseen code.
2. Keys and certificates generated at runtime (RSA, EC, Ed25519, X25519, DSA, DH, OpenSSH, ML-KEM, ML-DSA,
   encrypted keys, a DER certificate, a PKCS#12 keystore, a key pasted into source code) are read correctly,
   and no key material appears on the page, in the CSV or in the CBOM.
3. The sample project, the CBOM (validated against the CycloneDX 1.6 JSON schema), the CSV, the copied summary,
   the empty result, the mode switch and the #kuantum link.
4. No request leaves the page and no page error, at phone and desktop sizes.

Run:  python3 test/smoke.py <folder with index.html> <folder for screenshots> <folder with the CycloneDX schemas>
The schemas are bom-1.6.schema.json, spdx.schema.json and jsf-0.82.schema.json from
https://github.com/CycloneDX/specification/tree/1.6.1/schema
Needs: playwright (with Chromium), cryptography, jsonschema, and the openssl command.
"""
import asyncio, csv, http.server, io, json, pathlib, random, string, subprocess, sys, tempfile, threading
from playwright.async_api import async_playwright

DIST = pathlib.Path(sys.argv[1]).resolve()
OUT = pathlib.Path(sys.argv[2]).resolve(); OUT.mkdir(parents=True, exist_ok=True)
SCHEMAS = pathlib.Path(sys.argv[3]).resolve()
AN = string.ascii_letters + string.digits
U64 = AN + "_-"
r = lambda chars, n: "".join(random.choice(chars) for _ in range(n))

# ---------------------------------------------------------------- leak mode (unchanged from v1)
POSITIVE = [
    ("anthropic", 'key = "sk-ant-api03-%s"' % r(U64, 93)),
    ("openai", 'OPENAI = "sk-proj-%s"' % r(U64, 60)),
    ("google", 'const k = "AIza%s"' % r(U64, 35)),
    ("aws-id", "aws_access_key_id = AKIA%s" % r(string.ascii_uppercase + string.digits, 16)),
    ("aws-secret", "aws_secret_access_key = %s" % r(AN + "/+", 40)),
    ("github", "token: ghp_%s" % r(AN, 36)),
    ("github", "GH=github_pat_%s" % r(AN + "_", 60)),
    ("slack", "SLACK=xoxb-%s-%s" % (r(string.digits, 12), r(AN, 24))),
    ("slack-hook", "https://hooks.slack.com/services/T%s/B%s/%s" % (r(string.ascii_uppercase, 8), r(string.ascii_uppercase, 8), r(AN, 24))),
    ("discord-hook", "https://discord.com/api/webhooks/%s/%s" % (r(string.digits, 18), r(U64, 68))),
    ("discord-bot", "BOT = '%s.%s.%s'" % ("M" + r(AN, 25), r(U64, 6), r(U64, 38))),
    ("telegram", 'TOKEN = "%s:AA%s"' % (r(string.digits, 10), r(U64, 33))),
    ("stripe", "sk_live_%s" % r(AN, 30)),
    ("midtrans", "MIDTRANS=Mid-server-%s" % r(U64, 24)),
    ("xendit", "xnd_production_%s" % r(AN, 50)),
    ("huggingface", "HF=hf_%s" % r(AN, 34)),
    ("sendgrid", "SG.%s.%s" % (r(U64, 22), r(U64, 43))),
    ("npm", "//registry.npmjs.org/:_authToken=npm_%s" % r(AN, 36)),
    ("private-key", "-----BEGIN RSA PRIVATE KEY-----"),
    ("private-key", "-----BEGIN OPENSSH PRIVATE KEY-----"),
    ("db-url", "DB=mongodb+srv://app:%s@cluster0.mongo.example/db" % r(AN, 16)),
    ("generic", "'password' => \"%s\"," % r(AN, 14)),
    ("generic", 'client_secret: "%s"' % r(AN, 30)),
    ("jwt", "eyJ%s.eyJ%s.%s" % (r(U64, 20), r(U64, 30), r(U64, 43))),
]
NEGATIVE = [
    "const apiKey = process.env.API_KEY;",
    'password = "your_password_here"',
    'API_KEY="xxxxxxxxxxxxxxxx"',
    'secret: "<your-secret>"',
    "const sk = 'sk-test';",
    "AIza is the prefix of Google keys",
    "postgres://user:password@localhost:5432/app",
    'token = "${TOKEN}"',
    "Selamat datang di toko kami, password minimal 8 karakter.",
]

# ---------------------------------------------------------------- quantum mode: labeled corpus
# Each row: (line, want) or (line, want, maybe). "want" is what the line really uses. "maybe" may be reported only
# as Mungkin (comments, docs, a bare mention); reporting it as Ditemukan counts as a false positive.
S = lambda *a: set(a)
CORPUS = {
 "py/kripto.py": [
  ("from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding", S()),
  ("key = rsa.generate_private_key(public_exponent=65537, key_size=3072)", S("RSA")),
  ("weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)", S("RSA", "RSA_SMALL")),
  ("ct = pub.encrypt(msg, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))", S("RSA")),
  ("sig = priv.sign(data, ec.ECDSA(hashes.SHA256()))", S("ECDSA")),
  ("k = ec.generate_private_key(ec.SECP384R1())", S("EC")),
  ("shared = priv.exchange(ec.ECDH(), peer_pub)", S("ECDH")),
  ("sk = Ed25519PrivateKey.generate()", S("Ed25519")),
  ("xk = X25519PrivateKey.generate()", S("X25519")),
  ("params = dh.generate_parameters(generator=2, key_size=2048)", S("DH")),
  ("h = hashlib.md5(data).hexdigest()", S("MD5")),
  ("h2 = hashlib.sha1(data).hexdigest()", S("SHA1")),
  ("h3 = hashlib.sha256(data).hexdigest()", S()),
  ("aes = AES.new(key, AES.MODE_ECB)", S("ECB")),
  ("aes2 = AES.new(key, AES.MODE_GCM, nonce=nonce)", S()),
  ("c = DES.new(key, DES.MODE_CBC, iv)", S("DES")),
  ("c3 = DES3.new(key, DES3.MODE_CBC, iv)", S("TDES")),
  ("rc = ARC4.new(key)", S("RC4")),
  ("rsakey = RSA.generate(1024)", S("RSA", "RSA_SMALL")),
  ("signer = pkcs1_15.new(rsakey)", S("RSA")),
  ("ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)", S("TLS10")),
  ("ctx.minimum_version = ssl.TLSVersion.TLSv1_2", S()),
  ("ctx2.minimum_version = ssl.TLSVersion.TLSv1_1", S("TLS11")),
  ("# dulu pakai rsa.newkeys(512), sekarang tidak lagi", S(), S("RSA", "RSA_SMALL")),
  ("password_hash = argon2.hash(password)", S()),
 ],
 "js/auth.js": [
  ("const { generateKeyPairSync } = require('crypto');", S()),
  ("const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });", S("RSA")),
  ("const ed = crypto.generateKeyPairSync('ed25519');", S("Ed25519")),
  ("const ecdh = crypto.createECDH('secp256k1');", S("ECDH")),
  ("const token = jwt.sign(payload, privateKey, { algorithm: 'ES256' });", S("ECDSA")),
  ("const t2 = jwt.sign(payload, secret, { algorithm: 'HS256' });", S()),
  ("jwt.verify(token, pub, { algorithms: ['RS256'] });", S("RSA")),
  ("const md = crypto.createHash('md5').update(s).digest('hex');", S("MD5")),
  ("const sh = crypto.createHash('sha256').update(s).digest('hex');", S()),
  ("const enc = crypto.publicEncrypt(pubKey, Buffer.from(msg));", S("RSA")),
  ("const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);", S()),
  ("const bad = crypto.createCipheriv('aes-128-ecb', key, null);", S("ECB")),
  ("const des = crypto.createCipheriv('des-ede3-cbc', key, iv);", S("TDES")),
  ('const k = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign", "verify"]);', S("ECDSA")),
  ('const k2 = await crypto.subtle.generateKey({ name: "RSA-OAEP", modulusLength: 4096, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["encrypt", "decrypt"]);', S("RSA")),
  ('const k3 = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);', S()),
  ("const dh = crypto.createDiffieHellmanGroup('modp14');", S("DH")),
  ("const ec = new EC('secp256k1');", S("ECDSA"), S("EC")),
  ("const sig = secp256k1.ecdsaSign(msgHash, privKey);", S("ECDSA")),
  ("const box = nacl.box(msg, nonce, theirPub, mySecret);", S("X25519")),
  ("const signed = nacl.sign(msg, secretKey);", S("Ed25519")),
  ("const srv = tls.createServer({ key, cert, minVersion: 'TLSv1' });", S("TLS10")),
  ("const srv2 = tls.createServer({ key, cert, minVersion: 'TLSv1.2' });", S()),
  ("// const old = crypto.createHash('sha1')", S(), S("SHA1")),
  ("const parsa = 'Parsa'; const desain = 'desain';", S()),
  ("const rsaLabel = 'RSA';", S()),
  ("const keys = forge.pki.rsa.generateKeyPair(1024);", S("RSA", "RSA_SMALL")),
  ("if (algorithm === 'RS256') verifyRsa(token);", S("RSA")),
  ("const ES256 = 'ES256';", S(), S("ECDSA")),
  ("const dilithiumCrystals = 3; const kyberPunk = true;", S()),
  ("const sha1Commit = 'a94a8fe5ccb19ba61c4c0873d391e987982fbbd3';", S()),
 ],
 "java/Kripto.java": [
  ('KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");', S("RSA")),
  ("kpg.initialize(1024);", S("RSA_SMALL")),
  ('Signature s = Signature.getInstance("SHA256withECDSA");', S("ECDSA")),
  ('Signature s1 = Signature.getInstance("SHA1withRSA");', S("RSA", "SHA1")),
  ('Cipher c = Cipher.getInstance("AES/GCM/NoPadding");', S()),
  ('Cipher e = Cipher.getInstance("AES");', S("ECB")),
  ('Cipher d = Cipher.getInstance("DESede/CBC/PKCS5Padding");', S("TDES")),
  ('KeyAgreement ka = KeyAgreement.getInstance("X25519");', S("X25519")),
  ('MessageDigest md = MessageDigest.getInstance("MD5");', S("MD5")),
  ('MessageDigest sha = MessageDigest.getInstance("SHA-256");', S()),
  ('SSLContext ctx = SSLContext.getInstance("TLSv1.1");', S("TLS11")),
  ('SSLContext ctx2 = SSLContext.getInstance("TLSv1.3");', S()),
  ('KeyPairGenerator ml = KeyPairGenerator.getInstance("ML-KEM");', S("MLKEM")),
  ('KeyPairGenerator mld = KeyPairGenerator.getInstance("ML-DSA-65");', S("MLDSA")),
  ('KeyFactory kf = KeyFactory.getInstance("EC");', S("EC")),
 ],
 "go/main.go": [
  ("priv, _ := rsa.GenerateKey(rand.Reader, 2048)", S("RSA")),
  ("small, _ := rsa.GenerateKey(rand.Reader, 1024)", S("RSA", "RSA_SMALL")),
  ("ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", S("ECDSA")),
  ("pub, sk, _ := ed25519.GenerateKey(rand.Reader)", S("Ed25519")),
  ("cfg := &tls.Config{MinVersion: tls.VersionTLS10}", S("TLS10")),
  ("cfg2 := &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}", S("HYBRID_TLS", "X25519")),
  ("h := md5.Sum(data)", S("MD5")),
  ("h1 := sha1.Sum(data)", S("SHA1")),
  ("block, _ := des.NewTripleDESCipher(key)", S("TDES")),
  ("x, _ := ecdh.X25519().GenerateKey(rand.Reader)", S("X25519")),
  ("k, _ := mlkem.GenerateKey768()", S("MLKEM")),
  ('import "crypto/rand"', S()),
 ],
 "cs/Program.cs": [
  ("using var rsa = RSA.Create(1024);", S("RSA", "RSA_SMALL")),
  ("using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);", S("ECDSA")),
  ("var md5 = MD5.Create();", S("MD5")),
  ("var aes = Aes.Create(); aes.Mode = CipherMode.ECB;", S("ECB")),
  ("var sha = SHA256.Create();", S()),
  ("using var tdes = new TripleDESCryptoServiceProvider();", S("TDES")),
 ],
 "php/app.php": [
  ("$res = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 1024]);", S("RSA", "RSA_SMALL")),
  ("openssl_public_encrypt($data, $crypted, $pubkey);", S("RSA")),
  ("$hash = md5($password);", S("MD5")),
  ("$h = hash('sha256', $data);", S()),
  ("$ec = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);", S("EC")),
  ("$sig = sha1($token);", S("SHA1")),
 ],
 "rb/kunci.rb": [
  ("key = OpenSSL::PKey::RSA.new(2048)", S("RSA")),
  ("ec = OpenSSL::PKey::EC.generate('prime256v1')", S("EC")),
  ("digest = Digest::MD5.hexdigest(data)", S("MD5")),
 ],
 "rs/main.rs": [
  ("let key = RsaPrivateKey::new(&mut rng, 2048)?;", S("RSA")),
  ("let sk = ed25519_dalek::SigningKey::generate(&mut csprng);", S("Ed25519")),
  ("#[derive(Debug)]", S()),
 ],
 "sh/setup.sh": [
  ("openssl genrsa -out server.key 1024", S("RSA", "RSA_SMALL")),
  ("openssl req -new -newkey rsa:4096 -nodes -keyout a.key -out a.csr", S("RSA")),
  ('ssh-keygen -t ed25519 -C "deploy"', S("Ed25519")),
  ("ssh-keygen -t rsa -b 1024 -f old_key", S("RSA", "RSA_SMALL")),
  ("openssl ecparam -name prime256v1 -genkey -out ec.key", S("EC")),
  ("openssl dhparam -out dh.pem 2048", S("DH")),
  ("md5sum release.tar.gz > release.md5", S(), S("MD5")),
  ("openssl genpkey -algorithm ED25519 -out ed.key", S("Ed25519")),
  ("keytool -genkeypair -keyalg RSA -keysize 1024 -alias app", S("RSA", "RSA_SMALL")),
  ("openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out k.pem", S("RSA")),
 ],
 "conf/nginx.conf": [
  ("ssl_protocols TLSv1 TLSv1.1 TLSv1.2;", S("TLS10", "TLS11")),
  ("ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:RC4-SHA:!aNULL';", S("RC4", "ECDH", "ECDSA")),
  ("ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;", S("HYBRID_TLS", "X25519", "ECDH")),
  ("ssl_protocols TLSv1.2 TLSv1.3;", S()),
  ("# ssl_protocols TLSv1;", S(), S("TLS10")),
  ("ssl_ciphers HIGH:!aNULL:!MD5;", S()),
 ],
 "conf/apache.conf": [
  ("SSLProtocol all -SSLv3", S("TLS10", "TLS11")),
  ("SSLProtocol -all +TLSv1.2 +TLSv1.3", S()),
  ("SSLCipherSuite HIGH:!aNULL:!MD5:!3DES", S()),
  ("SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519", S("HYBRID_TLS", "X25519")),
 ],
 "conf/sshd_config": [
  ("KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256", S("HYBRID_SSH", "X25519")),
  ("HostKeyAlgorithms ssh-ed25519,rsa-sha2-512", S("Ed25519", "RSA")),
  ("Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com", S()),
  ("KexAlgorithms diffie-hellman-group14-sha256", S("DH")),
 ],
 "conf/openssl.cnf": [
  ("MinProtocol = TLSv1.2", S()),
  ("CipherString = DEFAULT@SECLEVEL=2", S()),
  ("Groups = X25519:P-256", S("X25519", "ECDH")),
 ],
 "conf/postgresql.conf": [
  ("ssl_min_protocol_version = 'TLSv1.2'", S()),
  ("ssl_min_protocol_version = 'TLSv1'", S("TLS10")),
 ],
 "conf/app.yml": [
  ("jwt:", S()),
  ("  algorithm: RS256", S("RSA")),
  ("  issuer: toko-online", S()),
 ],
 "conf/.env": [
  ("JWT_ALGORITHM=ES384", S("ECDSA")),
  ("APP_ENV=production", S()),
 ],
 "web/package.json": [
  ("{", S()),
  ('  "dependencies": {', S()),
  ('    "jsonwebtoken": "^9.0.2",', S("DEP")),
  ('    "express": "^4.19.2",', S()),
  ('    "elliptic": "^6.5.7",', S("DEP")),
  ('    "@noble/post-quantum": "^0.5.0"', S("PQLIB")),
  ("  }", S()),
  ("}", S()),
 ],
 "py/requirements.txt": [
  ("requests==2.32.3", S()),
  ("pycryptodome==3.20.0", S("DEP")),
  ("cryptography>=43", S()),
  ("rsa==4.9", S("DEP")),
  ("liboqs-python==0.10.0", S("PQLIB")),
 ],
 "docs/README.md": [
  ("# Aplikasi Kasir", S()),
  ("Kami memakai RSA-2048 untuk tanda tangan.", S(), S("RSA")),
  ("Rencana: pindah ke ML-KEM tahun depan.", S(), S("MLKEM")),
  ("Bank sentral Eropa (ECB) mengumumkan suku bunga.", S()),
  ("Roket Falcon 9 meluncur dari Florida.", S()),
  ("Cyber security itu penting.", S()),
 ],
 "deploy/authorized_keys": [
  ("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC%s fin@laptop" % r(AN + "+/", 300), S("RSA")),
 ],
}

# A second corpus, written after the rules were finished and run once without changing them, to see how the
# rules do on code they were not tuned for. Its first-run numbers are recorded in the README.
HELDOUT = {
 "h/app.py": [
  ("from Crypto.PublicKey import RSA", S()),
  ("key = RSA.importKey(open('k.pem').read())", S("RSA")),
  ('token = jwt.encode(payload, key, algorithm="RS512")', S("RSA")),
  ("k = paramiko.RSAKey.generate(1024)", S("RSA", "RSA_SMALL")),
  ("f = Fernet(key)", S()),
  ("hashed = bcrypt.hashpw(pw, bcrypt.gensalt())", S()),
  ("s = ssl.wrap_socket(sock, ssl_version=ssl.PROTOCOL_TLSv1_1)", S("TLS11")),
  ("mac = hmac.new(key, msg, hashlib.sha1).hexdigest()", S("SHA1")),
  ("md5_checksum_column = models.CharField(max_length=32)", S()),
  ("assert sha1 is not None", S()),
 ],
 "h/web.js": [
  ("const key = ec.keyFromPrivate(priv, 'hex');", S("EC"), S("ECDSA")),
  ("const pair = bitcoin.ECPair.makeRandom();", S("ECDSA")),
  ("const hash = CryptoJS.SHA1(msg).toString();", S("SHA1")),
  ("const encrypted = CryptoJS.AES.encrypt(msg, pass).toString();", S(), S("MD5")),
  ("const signer = crypto.createSign('RSA-SHA256');", S("RSA")),
  ("const signer2 = crypto.createSign('SHA256');", S(), S("RSA", "ECDSA")),
  ("const { privateKey } = await jose.generateKeyPair('PS256');", S("RSA")),
  ("const des = document.querySelector('#description');", S()),
  ('let rsaVersion = "2.0";', S()),
 ],
 "h/Svc.java": [
  ('KeyPairGenerator g = KeyPairGenerator.getInstance("RSA", "BC");', S("RSA")),
  ('Cipher rc = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");', S("RSA")),
  ('Signature ed = Signature.getInstance("Ed25519");', S("Ed25519")),
  ('KeyGenerator kg = KeyGenerator.getInstance("DES");', S("DES")),
  ('SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1");', S(), S("SHA1")),
  ('val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")', S("EC")),
 ],
 "h/srv.go": [
  ("cfg := &tls.Config{CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}}", S("RC4", "RSA")),
  ("k, err := x509.ParsePKCS1PrivateKey(block.Bytes)", S("RSA")),
  ("sum := sha256.Sum256(data)", S()),
 ],
 "h/Legacy.cs": [
  ("var rsa = new RSACryptoServiceProvider(2048);", S("RSA")),
  ("using var hmac = new HMACSHA1(key);", S(), S("SHA1")),
  ("ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls;", S("TLS10")),
 ],
 "h/sign.php": [
  ("openssl_sign($data, $signature, $pkey, OPENSSL_ALGO_SHA1);", S("SHA1"), S("RSA")),
  ('$cipher = "aes-128-ecb";', S("ECB")),
  ("$h = password_hash($pw, PASSWORD_DEFAULT);", S()),
 ],
 "h/legacy.rb": [
  ("cipher = OpenSSL::Cipher.new('des-ede3-cbc')", S("TDES")),
  ("d = OpenSSL::Digest::SHA1.new", S("SHA1")),
 ],
 "h/ops.sh": [
  ("openssl req -x509 -newkey rsa:2048 -sha1 -keyout k.pem -out c.pem", S("RSA", "SHA1")),
  ("openssl enc -des3 -in a -out b", S("TDES")),
  ("ssh-keygen -t dsa -f lama", S("DSA")),
  ("curl --tlsv1.0 https://example.com", S("TLS10")),
 ],
 "h/web.conf": [
  ("ssl_protocols SSLv3 TLSv1;", S("SSL3", "TLS10")),
  ("ssl-default-bind-options ssl-min-ver TLSv1.0", S("TLS10")),
 ],
 "h/cert.yaml": [
  ("cert-manager.io/private-key-algorithm: ECDSA", S("ECDSA")),
  ("  privateKey:", S()),
  ("    algorithm: RSA", S("RSA")),
  ("    size: 4096", S()),
 ],
 "h/main.tf": [
  ('  algorithm = "RSA"', S("RSA")),
  ('  rsa_bits  = 4096', S()),
  ('  ecdsa_curve = "P384"', S("EC")),
 ],
 "h/kms.json": [
  ('{ "KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY" }', S("RSA")),
  ('{ "kty": "EC", "crv": "P-256", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU" }', S("EC")),
  ('{ "alg": "RS256", "typ": "JWT" }', S("RSA")),
 ],
 "h/NOTES.md": [
  ("ECDSA signatures are explained in chapter 4.", S(), S("ECDSA")),
 ],
}

def score(found, corpus=None):
    """found: list of [path, line, algo, conf]. Returns counts and the misses, per (file, line, algorithm)."""
    best = {}
    rank = {"ditemukan": 3, "mungkin": 2, "vendor": 1}
    for path, line, algo, conf in found:
        k = (path, line, algo)
        if k not in best or rank[conf] > rank[best[k]]: best[k] = conf
    corpus = corpus or CORPUS
    want, maybe = set(), set()
    for path, rows in corpus.items():
        for i, row in enumerate(rows, 1):
            want |= {(path, i, a) for a in row[1]}
            if len(row) > 2: maybe |= {(path, i, a) for a in row[2]}
    tp = [k for k in best if k in want]
    fp = [k for k, c in best.items() if k not in want and not (k in maybe and c != "ditemukan")]
    fn = [k for k in want if k not in best]
    strong = [k for k, c in best.items() if c == "ditemukan"]
    strong_ok = [k for k in strong if k in want]
    p = len(tp) / (len(tp) + len(fp)) if tp or fp else 0
    rc = len(tp) / (len(tp) + len(fn)) if tp or fn else 0
    return dict(tp=len(tp), fp=fp, fn=fn, strong=len(strong), strong_ok=len(strong_ok), precision=p, recall=rc,
                lines=sum(len(v) for v in corpus.values()), files=len(corpus))

# ---------------------------------------------------------------- quantum mode: keys and certificates made now
def make_keys(d):
    """Writes keys and certificates into d. Returns (expectations, private key texts that must never be shown)."""
    import datetime
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, x25519, dsa, dh
    from cryptography.hazmat.primitives.serialization import pkcs12
    E, PKCS8, TRAD, OSSH = ser.Encoding, ser.PrivateFormat.PKCS8, ser.PrivateFormat.TraditionalOpenSSL, ser.PrivateFormat.OpenSSH
    NONE = ser.NoEncryption()
    secret, expect = [], {}
    def priv(name, key, fmt, enc=NONE, want=None):
        t = key.private_bytes(E.PEM, fmt, enc).decode(); (d / name).write_text(t); secret.append(t); expect[name] = want
    def pub(name, key, want):
        (d / name).write_text(key.public_key().public_bytes(E.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode()); expect[name] = want
    def cert(key, cn, h):
        n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]); now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        return (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365)).sign(key, h))
    r2048, r1024 = rsa.generate_private_key(65537, 2048), rsa.generate_private_key(65537, 1024)
    priv("rsa2048.key", r2048, PKCS8, want={("RSA", "2048")})
    priv("rsa1024.key", r1024, TRAD, want={("RSA", "1024"), ("RSA_SMALL", "1024")})
    e384 = ec.generate_private_key(ec.SECP384R1())
    priv("ec384.key", e384, TRAD, want={("EC", "P-384")})
    priv("ed25519.key", ed25519.Ed25519PrivateKey.generate(), PKCS8, want={("Ed25519", None)})
    pub("x25519.pub", x25519.X25519PrivateKey.generate(), {("X25519", None)})
    priv("dsa.key", dsa.generate_private_key(2048), TRAD, want={("DSA", None)})
    (d / "dhparams.pem").write_text(dh.generate_parameters(2, 512).parameter_bytes(E.PEM, ser.ParameterFormat.PKCS3).decode()); expect["dhparams.pem"] = {("DH", None)}
    priv("id_ed25519", ed25519.Ed25519PrivateKey.generate(), OSSH, want={("Ed25519", None)})
    priv("id_ecdsa", ec.generate_private_key(ec.SECP256R1()), OSSH, want={("ECDSA", "P-256")})
    priv("terenkripsi.key", r2048, PKCS8, ser.BestAvailableEncryption(b"contoh-sandi-uji"), want={("KEY", None)})
    priv("lama-terenkripsi.key", r1024, TRAD, ser.BestAvailableEncryption(b"contoh-sandi-uji"), want={("RSA", None)})
    (d / "server.crt").write_text(cert(r2048, "uji.contoh", hashes.SHA256()).public_bytes(E.PEM).decode()); expect["server.crt"] = {("RSA", "2048")}
    tmpkey = d.parent / "sha1-throwaway.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha1", "-nodes", "-keyout", str(tmpkey), "-out", str(d / "lama-sha1.pem"),
                    "-days", "30", "-subj", "/CN=lama.uji"], check=True, capture_output=True)
    tmpkey.unlink(); expect["lama-sha1.pem"] = {("RSA", "2048"), ("SHA1", None)}
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "csr.uji")])).sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    (d / "permintaan.csr").write_text(csr.public_bytes(E.PEM).decode()); expect["permintaan.csr"] = {("EC", "P-256")}
    (d / "server.der").write_bytes(cert(e384, "der.uji", hashes.SHA384()).public_bytes(E.DER)); expect["server.der"] = {("EC", "P-384")}
    (d / "toko.p12").write_bytes(pkcs12.serialize_key_and_certificates(b"toko", r2048, None, None, ser.BestAvailableEncryption(b"contoh-sandi-uji"))); expect["toko.p12"] = {("KEYSTORE", None)}
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa
        pub("mlkem768.pub", mlkem.MLKEM768PrivateKey.generate(), {("MLKEM", "768")})
        priv("mldsa65.key", mldsa.MLDSA65PrivateKey.generate(), PKCS8, want={("MLDSA", "65")})
    except Exception as e:  # older cryptography: build the same structures by hand (only the OIDs are read)
        print("   note: ML-KEM/ML-DSA built by hand:", str(e)[:60])
        import base64
        def der(tag, body):
            n = len(body); return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x82, n >> 8, n & 255])) + body
        oid = lambda last: der(0x06, bytes.fromhex("608648016503040" + last))
        spki = der(0x30, der(0x30, oid("402")) + der(0x03, b"\x00" + bytes(random.getrandbits(8) for _ in range(1184))))
        (d / "mlkem768.pub").write_text("-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(spki).decode() + "-----END PUBLIC KEY-----\n"); expect["mlkem768.pub"] = {("MLKEM", "768")}
        p8 = der(0x30, der(0x02, b"\x00") + der(0x30, oid("312")) + der(0x04, bytes(random.getrandbits(8) for _ in range(32))))
        t = "-----BEGIN PRIVATE KEY-----\n" + base64.encodebytes(p8).decode() + "-----END PRIVATE KEY-----\n"; (d / "mldsa65.key").write_text(t); secret.append(t); expect["mldsa65.key"] = {("MLDSA", "65")}
    # a key pasted into source code as one escaped string
    k = rsa.generate_private_key(65537, 1024).private_bytes(E.PEM, TRAD, NONE).decode(); secret.append(k)
    (d / "tertanam.py").write_text('KUNCI = RSA.import_key("%s")\n' % k.replace("\n", "\\n")); expect["tertanam.py"] = {("RSA", "1024"), ("RSA_SMALL", "1024")}
    return expect, secret

def schema_errors(bom):
    import jsonschema
    from referencing import Registry, Resource
    docs = [json.loads((SCHEMAS / n).read_text()) for n in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")]
    reg = Registry().with_resources([(x["$id"], Resource.from_contents(x)) for x in docs])
    V = jsonschema.validators.validator_for(docs[0])
    return [f"{'/'.join(map(str, e.absolute_path))}: {e.message[:120]}" for e in V(docs[0], registry=reg, format_checker=V.FORMAT_CHECKER).iter_errors(bom)]

async def download(page, button):
    async with page.expect_download() as dl:
        await page.click(button)
    d = await dl.value
    return d.suggested_filename, pathlib.Path(await d.path()).read_text(encoding="utf-8")

# ---------------------------------------------------------------- the run
async def run(url, viewport, label, full, keydir, expect, secret, stats):
    fails, notes = [], []
    def check(c, msg): (notes if c else fails).append(("ok   " if c else "FAIL ") + msg)
    async with async_playwright() as p:
        b = await p.chromium.launch()
        ctx = await b.new_context(viewport=viewport, accept_downloads=True)
        await ctx.grant_permissions(["clipboard-read", "clipboard-write"], origin=url.rstrip("/"))
        page = await ctx.new_page()
        errors, outside = [], []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: errors.append("console: " + m.text) if m.type == "error" else None)
        page.on("request", lambda q: outside.append(q.url) if not q.url.startswith((url, "data:", "blob:")) else None)
        await page.goto(url)
        await page.wait_for_selector("#drop")

        # ---------------- leak mode
        check(await page.get_attribute("#mBocor", "aria-pressed") == "true", "opens in leak mode")
        if label == "phone":
            for rule, text in POSITIVE:
                got = await page.evaluate("t => { const r = newRun(); scanText(r, t, 'x.txt'); return r.findings.map(f => [f.id, f.sev, f.shown]); }", text)
                ids = [g[0] for g in got]
                check(rule in ids, f"leak: catches {rule}" + ("" if rule in ids else f" (got {ids})"))
                leaked = [g[2] for g in got if len(text) > 30 and any(len(w) >= 20 and w in g[2] for w in text.replace('"', ' ').replace("'", " ").split())]
                check(not leaked, f"leak: {rule} is masked on screen")
            for text in NEGATIVE:
                got = await page.evaluate("t => { const r = newRun(); scanText(r, t, 'x.txt'); return r.findings.map(f => [f.id, f.sev]); }", text)
                check(not [g for g in got if g[1] == "bahaya"], f"leak: no Bahaya for harmless: {text[:40]}" + (f" (got {got})" if got else ""))

        texts = await page.evaluate("async () => { const l = sampleProject(); window.__t = await Promise.all(l.map(x => x.file.text())); await scanFiles(l); return window.__t; }")
        await page.wait_for_selector(".summary")
        head = await page.inner_text(".summary h2")
        check(head.startswith("6 kebocoran"), f"leak: sample finds 6 leaks (got '{head}')")
        body = await page.inner_text("#out")
        for want in ["Anthropic API key", "Google API key", "Telegram bot token", "Discord webhook", "Midtrans server key", "Password di alamat database", ".env belum ada di .gitignore", "Password atau secret"]:
            check(want in body, f"leak: sample report lists {want}")
        secrets = {w.strip('"\',;()[]{}') for t in texts for w in t.replace("=", " ").replace(":", " ").split() if len(w) >= 20}
        shown = [s for s in secrets if s in body]
        check(not shown, "leak: no full secret from the sample appears on the page" + (f": {shown[:2]}" if shown else ""))
        check("1 folder seperti node_modules" in body, "leak: node_modules is skipped and counted")
        await page.click("#btnCopy"); await page.wait_for_timeout(200)
        clip = await page.evaluate("navigator.clipboard.readText()")
        check(clip.startswith("Laporan Cek Bocor") and not any(s in clip for s in secrets), "leak: copied report is masked")
        await page.screenshot(path=str(OUT / f"{label}-2-bocor-contoh.png"), full_page=full)

        await page.click("#btnAgain"); await page.click("#btnPaste")
        await page.fill("#pasteText", "const gh = 'ghp_%s';" % r(AN, 36)); await page.click("#btnScanPaste")
        await page.wait_for_selector(".summary")
        check("GitHub token" in await page.inner_text("#out"), "leak: paste finds a GitHub token")
        await page.fill("#pasteText", "print('halo dunia')\n"); await page.click("#btnScanPaste")
        await page.wait_for_function("document.querySelector('.summary h2') && document.querySelector('.summary h2').textContent.startsWith('Tidak ada')")
        check(True, "leak: clean paste reports nothing found")

        tmp = pathlib.Path(tempfile.mkdtemp())
        (tmp / "deploy.sh").write_text("export AWS_ACCESS_KEY_ID=AKIA%s\n" % r(string.ascii_uppercase + string.digits, 16))
        (tmp / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n" + bytes(200))
        (tmp / "dump.sql").write_text("x" * (2 * 1024 * 1024 + 10))
        await page.set_input_files("#pickFiles", [str(tmp / "deploy.sh"), str(tmp / "logo.png"), str(tmp / "dump.sql")])
        await page.wait_for_function("document.querySelector('.skips') && document.querySelector('.skips').textContent.includes('2 MB')")
        out = await page.inner_text("#out")
        check("AWS access key" in out and "1 file gambar" in out and "1 file di atas 2 MB" in out, "leak: file picker scans text, skips binary and oversized files")
        proj = tmp / "proyek"; (proj / "src").mkdir(parents=True); (proj / "node_modules" / "x").mkdir(parents=True)
        (proj / "src" / "main.py").write_text('HF_TOKEN = "hf_%s"\n' % r(AN, 34))
        (proj / "node_modules" / "x" / "i.js").write_text('k="ghp_%s"\n' % r(AN, 36))
        try:
            await page.set_input_files("#pickDir", str(proj))
            await page.wait_for_function("document.querySelector('.skips') && document.querySelector('.skips').textContent.includes('node_modules')", timeout=8000)
            out = await page.inner_text("#out")
            check("Hugging Face token" in out and "GitHub token" not in out, "leak: folder picker scans src and skips node_modules")
        except Exception as e:
            notes.append("note folder picker not testable here: " + str(e).splitlines()[0][:90])

        # ---------------- mode switch
        await page.click("#mKuantum")
        check(await page.get_attribute("#mKuantum", "aria-pressed") == "true" and await page.get_attribute("#mBocor", "aria-pressed") == "false", "switch: quantum button is pressed")
        check((await page.inner_text("#h1")).startswith("Cek kripto mana"), "switch: heading changes")
        check(await page.evaluate("location.hash") == "#kuantum" and "Mode Kuantum" in await page.title(), "switch: link and title change")
        check(await page.inner_text("#out") == "", "switch: old results are cleared")
        await page.click("#mBocor")
        check(await page.evaluate("location.hash") == "" and (await page.inner_text("#h1")).startswith("Cek kunci"), "switch: back to leak mode")
        await page.evaluate("location.hash = 'kuantum'"); await page.wait_for_timeout(100)
        check(await page.get_attribute("#mKuantum", "aria-pressed") == "true", "switch: changing the link to #kuantum switches mode")
        await page.goto("about:blank"); await page.goto(url + "#kuantum"); await page.wait_for_selector("#drop")
        check(await page.get_attribute("#mKuantum", "aria-pressed") == "true", "switch: opening the #kuantum link starts in quantum mode")
        await page.screenshot(path=str(OUT / f"{label}-1-kuantum-awal.png"), full_page=full)

        # ---------------- quantum: corpus
        if label == "phone":
            scan = """files => { const out = [];
              for (const [p, t] of Object.entries(files)) { const r = CB.newRunQ(); CB.scanTextQ(r, t, p); for (const f of r.q) out.push([f.path, f.line, f.algo, f.conf]); }
              return out; }"""
            text = lambda c: {path: "\n".join(row[0] for row in rows) + "\n" for path, rows in c.items()}
            sc = score(await page.evaluate(scan, text(CORPUS)))
            prec, rec = sc["precision"], sc["recall"]
            stats.update(sc)
            stats["held"] = score(await page.evaluate(scan, text(HELDOUT)), HELDOUT)
            check(prec >= 0.95, f"corpus: precision {prec:.1%} (target 95%)" + (f" FP {sc['fp'][:6]}" if sc["fp"] else ""))
            check(rec >= 0.95, f"corpus: recall {rec:.1%} (target 95%)" + (f" FN {sc['fn'][:6]}" if sc["fn"] else ""))
            check(sc["strong_ok"] == sc["strong"], f"corpus: every 'Ditemukan' is real ({sc['strong_ok']}/{sc['strong']})")

        # ---------------- quantum: sample project
        await page.click("#btnSample")
        await page.wait_for_selector(".summary")
        head = await page.inner_text(".summary h2")
        check("lemah" in head and "rentan kuantum" in head, f"sample: summary names weak and quantum-vulnerable crypto (got '{head}')")
        out = await page.inner_text("#out")
        for want in ["Lemah sekarang", "Rentan kuantum", "Sudah pascakuantum atau hibrida", "MD5", "SHA-1", "RSA di bawah 2048 bit", "DES", "Mode ECB", "TLS 1.0",
                     "3DES (Triple DES)", "ECDH", "X25519", "Ed25519", "Kurva eliptik (EC)", "Pustaka kripto klasik", "TLS hibrida pascakuantum", "SSH hibrida pascakuantum",
                     "ML-KEM", "Pustaka pascakuantum", "Langkah setelah ini", "cadangan untuk klien lama"]:
            check(want in out, f"sample: report shows {want}")
        check("1 folder seperti node_modules" in out, "sample: node_modules is skipped")
        sample = await page.evaluate("RQ.q.map(f => [f.path.split('/').pop(), f.algo, f.param, f.conf])")
        has = lambda fn, algo, param=None: any(x[0] == fn and x[1] == algo and (param is None or x[2] == param) for x in sample)
        check(has("lama.crt", "RSA", "1024") and has("lama.crt", "RSA_SMALL") and has("lama.crt", "SHA1"), "sample: weak certificate read as RSA 1024 signed with SHA-1")
        check(has("toko.pem", "EC", "P-256"), "sample: EC certificate read as P-256")
        check(has("Signer.java", "RSA", "1024") and has("Signer.java", "RSA_SMALL"), "sample: Java key size read from initialize()")
        check(has("nginx.conf", "HYBRID_TLS", "X25519MLKEM768"), "sample: hybrid TLS group found")
        stats["sample"] = await page.inner_text(".counts")
        await page.screenshot(path=str(OUT / f"{label}-3-kuantum-contoh.png"), full_page=full)

        name, cb = await download(page, "#btnCbom")
        bom = json.loads(cb)
        errs = schema_errors(bom)
        check(name == "cbom-cek-bocor.json" and not errs, "sample CBOM is valid CycloneDX 1.6" + (f": {errs[:3]}" if errs else ""))
        refs = [c["bom-ref"] for c in bom["components"]]
        check(len(refs) == len(set(refs)), "sample CBOM: bom-refs are unique")
        names = {c["name"]: c for c in bom["components"]}
        hyb = names.get("TLS hibrida pascakuantum X25519MLKEM768", {}).get("cryptoProperties", {}).get("algorithmProperties", {})
        check(hyb.get("nistQuantumSecurityLevel") == 3, "sample CBOM: X25519MLKEM768 has quantum security level 3")
        r1024 = names.get("RSA 1024", {}).get("cryptoProperties", {})
        check(r1024.get("oid") == "1.2.840.113549.1.1.1" and r1024.get("algorithmProperties", {}).get("nistQuantumSecurityLevel") == 0, "sample CBOM: RSA has its OID and level 0")
        tls = [c for c in bom["components"] if c["cryptoProperties"]["assetType"] == "protocol"]
        check(any(c["cryptoProperties"]["protocolProperties"] == {"type": "tls", "version": "1.0"} for c in tls), "sample CBOM: TLS 1.0 is a protocol asset")
        check(not any(n.startswith(("Pustaka", "Kunci dengan")) for n in names), "sample CBOM: libraries are left out")
        occ = sum(len(c["evidence"]["occurrences"]) for c in bom["components"])
        check(occ == await page.evaluate("RQ.q.filter(f => f.kind !== 'dep' && f.algo !== 'DEP' && f.algo !== 'PQLIB').length"), "sample CBOM: every finding appears as evidence")
        name, cv = await download(page, "#btnCsv")
        rows = list(csv.reader(io.StringIO(cv.lstrip("﻿"))))
        check(cv.startswith("﻿") and rows[0] == ["kategori", "algoritma atau protokol", "parameter", "keyakinan", "berkas", "baris", "catatan"], "sample CSV: BOM and header")
        check(len(rows) - 1 == await page.evaluate("RQ.q.length"), "sample CSV: one row per finding")
        await page.click("#btnCopyQ"); await page.wait_for_timeout(200)
        clip = await page.evaluate("navigator.clipboard.readText()")
        check(clip.startswith("Inventaris kripto Cek Bocor") and "LEMAH" in clip, "sample: summary copies")

        # ---------------- quantum: keys and certificates
        await page.click("#btnAgain")
        await page.set_input_files("#pickFiles", [str(f) for f in sorted(keydir.iterdir())])
        await page.wait_for_function("document.querySelector('.skips') && document.querySelector('.skips').textContent.startsWith('Diperiksa')")
        got = await page.evaluate("RQ.q.map(f => [f.path, f.algo, f.param, f.conf])")
        for fn, want in expect.items():
            mine = {(a, p) for path, a, p, c in got if path == fn}
            check(want <= mine, f"keys: {fn} read as {sorted(map(str, want))}" + ("" if want <= mine else f" (got {sorted(map(str, mine))})"))
        out = await page.inner_text("#out")
        _, cv = await download(page, "#btnCsv")
        _, cb = await download(page, "#btnCbom")
        bom = json.loads(cb); errs = schema_errors(bom)
        check(not errs, "keys CBOM is valid CycloneDX 1.6, with key material and keystore assets" + (f": {errs[:3]}" if errs else ""))
        chunks = {ln[i:i + 24] for t in secret for ln in t.splitlines() if not ln.startswith("-----") and ":" not in ln for i in range(0, max(1, len(ln) - 24), 12) if len(ln) >= 24}
        for where, text in (("page", out), ("CSV", cv), ("CBOM", cb)):
            hit = [c for c in chunks if c in text]
            check(not hit, f"keys: no private key material in the {where}" + (f" ({len(hit)} pieces)" if hit else ""))
        check("[isi disembunyikan]" in out, "keys: a key pasted into code shows as [isi disembunyikan]")
        await page.screenshot(path=str(OUT / f"{label}-4-kuantum-kunci.png"), full_page=full)

        # ---------------- quantum: empty result
        await page.click("#btnAgain"); await page.click("#btnPaste")
        await page.fill("#pasteText", "print('halo dunia')\n"); await page.click("#btnScanPaste")
        await page.wait_for_selector(".summary.none")
        out = await page.inner_text("#out")
        check("Tidak ada kripto yang terdeteksi oleh pola Cek Bocor" in out and "tidak berarti proyekmu aman kuantum" in out, "empty: says not detected, not quantum-safe")
        check(await page.query_selector("#btnCbom") is None, "empty: no download buttons")

        overflow = await page.evaluate("document.documentElement.scrollWidth - innerWidth")
        check(overflow <= 0, f"no sideways scrolling ({overflow}px)")
        check(not outside, "no requests leave the page" + (": " + ", ".join(outside[:3]) if outside else ""))
        check(not errors, "no page errors" + (": " + " | ".join(errors[:4]) if errors else ""))
        await b.close()
    return label, fails, notes

class Quiet(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k): super().__init__(*a, directory=str(DIST), **k)
    def log_message(self, *a): pass

async def main():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/"
    work = pathlib.Path(tempfile.mkdtemp()); keydir = work / "kunci"; keydir.mkdir()
    expect, secret = make_keys(keydir)
    stats = {}
    try:
        results = [await run(url, {"width": 390, "height": 844}, "phone", True, keydir, expect, secret, stats),
                   await run(url, {"width": 1280, "height": 860}, "desktop", False, keydir, expect, secret, stats)]
    finally:
        srv.shutdown()
    bad = 0
    for label, fails, notes in results:
        print(f"== {label}")
        for n in notes + fails: print("  ", n)
        bad += len(fails)
    if "precision" in stats:
        print(f"== corpus: {stats['files']} files, {stats['lines']} lines; precision {stats['precision']:.1%}, recall {stats['recall']:.1%}; "
              f"TP {stats['tp']}, FP {len(stats['fp'])}, FN {len(stats['fn'])}; Ditemukan correct {stats['strong_ok']}/{stats['strong']}")
        for k in stats["fp"]: print("   FP", k)
        for k in stats["fn"]: print("   FN", k)
    if "held" in stats:
        h = stats["held"]
        print(f"== held-out corpus: {h['files']} files, {h['lines']} lines; precision {h['precision']:.1%}, recall {h['recall']:.1%}; "
              f"TP {h['tp']}, FP {len(h['fp'])}, FN {len(h['fn'])}; Ditemukan correct {h['strong_ok']}/{h['strong']}")
        for k in h["fp"]: print("   FP", k)
        for k in h["fn"]: print("   FN", k)
    print("== sample counts:", stats.get("sample", "").replace("\n", " "))
    sys.exit(1 if bad else 0)

asyncio.run(main())
