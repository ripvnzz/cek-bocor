import { VERSION } from "./version.js";
import { RULES, LOOSE, mask } from "./leaks.js";
import {
  derAt,
  derOid,
  CURVE_OIDS,
  spkiInfo,
  parseCert,
  parseCsr,
  parsePkcs8,
  parsePkcs1,
  parseEcPriv,
  b64
} from "./der.js";

/* ===================== Mode Kuantum =====================
   Finds where a project uses cryptography that a large quantum computer could break (RSA, elliptic curves,
   DH, DSA), cryptography that is already weak today (MD5, SHA-1, DES, RC4, ECB, old TLS), and markers of
   post-quantum or hybrid cryptography. Pattern matching only: it cannot follow data flow, so every result
   carries a confidence label, and an empty result means "not detected", never "quantum-safe". */

export const WHY_SHOR =
  "Algoritma ini aman dari komputer biasa, tapi bisa dipecahkan algoritma Shor di komputer kuantum skala besar. Data yang direkam hari ini bisa dibuka nanti. NIST IR 8547 (Oktober 2026) menjadwalkan algoritma seperti ini dihapus bertahap: usang setelah 2030, dilarang setelah 2035.";
export const FIX_KEX =
  "Untuk pertukaran kunci, pindah ke ML-KEM atau mode hibrida seperti X25519MLKEM768. Untuk tanda tangan, rencanakan ML-DSA. Dahulukan data yang harus tetap rahasia lebih dari 10 tahun.";
export const FIX_SIG =
  "Rencanakan ML-DSA untuk tanda tangan, mulai dari yang berumur panjang seperti firmware, dokumen, dan sertifikat.";
export const WHY_TLS = "TLS 1.0 dan 1.1 sudah dinyatakan usang (RFC 8996), dan SSL 3.0 sudah lama dipatahkan.";
export const FIX_TLS = "Atur versi minimum ke TLS 1.2, idealnya TLS 1.3.";
export const FIX_SYM = "Pakai AES-GCM atau ChaCha20-Poly1305.";

export const QA = {
  RSA: { label: "RSA", cat: "rentan", prim: "pke", oid: "1.2.840.113549.1.1.1", why: WHY_SHOR, fix: FIX_KEX },
  EC: { label: "Kurva eliptik (EC)", cat: "rentan", prim: "unknown", oid: "1.2.840.10045.2.1", why: WHY_SHOR, fix: FIX_KEX },
  ECDSA: { label: "ECDSA", cat: "rentan", prim: "signature", why: WHY_SHOR, fix: FIX_SIG },
  ECDH: { label: "ECDH", cat: "rentan", prim: "key-agree", why: WHY_SHOR, fix: FIX_KEX },
  Ed25519: { label: "Ed25519", cat: "rentan", prim: "signature", oid: "1.3.101.112", why: WHY_SHOR, fix: FIX_SIG },
  Ed448: { label: "Ed448", cat: "rentan", prim: "signature", oid: "1.3.101.113", why: WHY_SHOR, fix: FIX_SIG },
  X25519: { label: "X25519", cat: "rentan", prim: "key-agree", oid: "1.3.101.110", why: WHY_SHOR, fix: "Pakai mode hibrida X25519MLKEM768, yang tetap memakai X25519 tetapi menambahkan ML-KEM." },
  X448: { label: "X448", cat: "rentan", prim: "key-agree", oid: "1.3.101.111", why: WHY_SHOR, fix: FIX_KEX },
  DH: { label: "Diffie-Hellman (DH)", cat: "rentan", prim: "key-agree", oid: "1.2.840.113549.1.3.1", why: WHY_SHOR, fix: FIX_KEX },
  DSA: { label: "DSA", cat: "rentan", prim: "signature", oid: "1.2.840.10040.4.1", why: WHY_SHOR + " DSA juga sudah tidak disetujui untuk membuat tanda tangan baru (FIPS 186-5).", fix: FIX_SIG },
  DEP: { label: "Pustaka kripto klasik", cat: "rentan", why: "Pustaka ini memakai RSA atau kurva eliptik di dalamnya, sehingga ikut rentan kuantum kalau fitur itu yang kamu pakai.", fix: "Cek fitur mana yang kamu pakai, dan apakah pustakanya punya rencana pascakuantum." },
  KEY: { label: "Kunci dengan algoritma tidak terbaca", cat: "rentan", prim: "unknown", why: "Kunci ini terenkripsi atau formatnya tidak dikenali, jadi algoritmanya tidak bisa dibaca dari browser. Kebanyakan kunci seperti ini RSA atau kurva eliptik.", fix: "Cek dengan openssl atau keytool. Jangan simpan kunci privat di repo." },
  KEYSTORE: { label: "Berkas keystore (PKCS#12, JKS)", cat: "rentan", prim: "unknown", why: "Keystore biasanya berisi kunci RSA atau ECDSA beserta sertifikatnya.", fix: "Cek isinya dengan keytool -list -v atau openssl pkcs12 -info. Jangan simpan di repo kalau berisi kunci privat." },
  RSA_SMALL: { label: "RSA di bawah 2048 bit", cat: "lemah", prim: "pke", oid: "1.2.840.113549.1.1.1", why: "Kunci RSA sependek ini sudah di bawah standar keamanan saat ini, bahkan tanpa komputer kuantum.", fix: "Ganti dengan kunci minimal 2048 bit untuk sementara, lalu rencanakan migrasi pascakuantum." },
  MD5: { label: "MD5", cat: "lemah", prim: "hash", why: "Tabrakan MD5 bisa dibuat dengan komputer biasa, jadi MD5 tidak aman untuk password, tanda tangan, atau integritas.", fix: "Untuk password pakai Argon2id, bcrypt, atau scrypt. Untuk integritas pakai SHA-256 atau SHA-3. MD5 hanya boleh untuk checksum yang bukan untuk keamanan." },
  SHA1: { label: "SHA-1", cat: "lemah", prim: "hash", why: "Tabrakan SHA-1 sudah dibuktikan nyata sejak 2017, jadi SHA-1 tidak aman untuk tanda tangan.", fix: "Pakai SHA-256 atau SHA-3." },
  DES: { label: "DES", cat: "lemah", prim: "block-cipher", why: "Kunci DES hanya 56 bit dan bisa ditebak dengan mencoba semua kemungkinan.", fix: FIX_SYM },
  TDES: { label: "3DES (Triple DES)", cat: "lemah", prim: "block-cipher", why: "NIST tidak lagi mengizinkan 3DES untuk enkripsi baru sejak 2024, dan 3DES rentan serangan Sweet32 pada data besar.", fix: FIX_SYM },
  RC4: { label: "RC4", cat: "lemah", prim: "stream-cipher", why: "RC4 punya bias yang bisa dieksploitasi dan sudah dilarang di TLS (RFC 7465).", fix: FIX_SYM },
  ECB: { label: "Mode ECB", cat: "lemah", prim: "block-cipher", mode: "ecb", why: "Mode ECB membocorkan pola data, karena blok yang sama selalu menghasilkan sandi yang sama.", fix: "Pakai mode terautentikasi seperti AES-GCM." },
  WEAKSUITE: { label: "Cipher suite tanpa enkripsi atau versi ekspor", cat: "lemah", prim: "other", why: "Cipher suite NULL, aNULL, atau EXPORT mematikan enkripsi, autentikasi, atau memakai kunci yang sengaja dilemahkan.", fix: "Hapus dari daftar cipher, atau tulis dengan tanda seru (misalnya !aNULL) supaya dikecualikan." },
  TLS10: { label: "TLS 1.0", cat: "lemah", proto: "1.0", why: WHY_TLS, fix: FIX_TLS },
  TLS11: { label: "TLS 1.1", cat: "lemah", proto: "1.1", why: WHY_TLS, fix: FIX_TLS },
  SSL3: { label: "SSL 3.0 atau lebih lama", cat: "lemah", proto: "SSL 3.0", why: WHY_TLS, fix: FIX_TLS },
  HYBRID_TLS: { label: "TLS hibrida pascakuantum", cat: "siap", prim: "kem", why: "Pertukaran kunci hibrida menggabungkan kurva eliptik klasik dengan ML-KEM, jadi tetap aman selama salah satunya aman.", fix: "Pertahankan, dan pastikan klien serta server lain di sistemmu juga mendukungnya." },
  HYBRID_SSH: { label: "SSH hibrida pascakuantum", cat: "siap", prim: "kem", why: "Pertukaran kunci SSH yang menggabungkan X25519 dengan ML-KEM atau NTRU Prime.", fix: "Pertahankan. OpenSSH 10 memakai mlkem768x25519-sha256 secara bawaan." },
  HYBRID_OLD: { label: "TLS hibrida versi draf (X25519Kyber768)", cat: "siap", prim: "kem", why: "Ini kode titik draf sebelum standar. Browser modern sudah beralih ke X25519MLKEM768.", fix: "Ganti ke X25519MLKEM768." },
  MLKEM: { label: "ML-KEM", cat: "siap", prim: "kem", why: "Standar NIST untuk pertukaran kunci pascakuantum (FIPS 203).", fix: "Pastikan memakai pustaka yang terawat dan versi standar, bukan Kyber versi draf." },
  MLDSA: { label: "ML-DSA", cat: "siap", prim: "signature", why: "Standar NIST untuk tanda tangan pascakuantum (FIPS 204).", fix: "Pastikan memakai pustaka yang terawat." },
  SLHDSA: { label: "SLH-DSA", cat: "siap", prim: "signature", why: "Standar NIST untuk tanda tangan berbasis hash (FIPS 205).", fix: "Cocok untuk tanda tangan yang jarang dibuat tapi harus tahan lama, misalnya firmware." },
  FNDSA: { label: "FN-DSA (Falcon)", cat: "siap", prim: "signature", why: "Tanda tangan berbasis kisi. Per Desember 2026 standarnya (FIPS 206) masih disusun NIST, jadi belum ada versi final.", fix: "Pakai hanya implementasi yang sudah diuji, karena sampler Falcon sulit dibuat aman." },
  KYBER: { label: "Kyber (versi pra-standar)", cat: "siap", prim: "kem", why: "Nama lama ML-KEM. Versi draf tidak kompatibel dengan ML-KEM final.", fix: "Perbarui ke pustaka yang mendukung ML-KEM (FIPS 203)." },
  DILITHIUM: { label: "Dilithium (versi pra-standar)", cat: "siap", prim: "signature", why: "Nama lama ML-DSA. Versi draf tidak kompatibel dengan ML-DSA final.", fix: "Perbarui ke pustaka yang mendukung ML-DSA (FIPS 204)." },
  PQLIB: { label: "Pustaka pascakuantum", cat: "siap", prim: "other", why: "Pustaka yang menyediakan algoritma pascakuantum.", fix: "Cek bahwa yang dipakai algoritma standar dan pustakanya terawat. liboqs sendiri menyatakan belum untuk produksi." }
};

export const CONF = { ditemukan: "Ditemukan", mungkin: "Mungkin", vendor: "Cek pustaka" };
export const CONF_RANK = { ditemukan: 3, mungkin: 2, vendor: 1 };
export const CAT_ORDER = ["lemah", "rentan", "siap"];

/* --- small helpers for rules --- */
export function normCurve(s) {
  const u = String(s).toLowerCase().replace(/[-_\s]/g, "");
  if (/brainpool/.test(u)) return s;
  if (/256k1/.test(u)) return "secp256k1";
  if (/256r1|prime256v1|^p256$|nistp256|curvep256|^p256\b/.test(u) || u === "p256") return "P-256";
  if (/384/.test(u)) return "P-384";
  if (/521/.test(u)) return "P-521";
  if (/25519/.test(u)) return "X25519";
  return s;
}

export function curveOf(line) {
  const m = line.match(
    /\b(SECP256R1|SECP384R1|SECP521R1|SECP256K1|prime256v1|secp256r1|secp384r1|secp521r1|secp256k1|P-?256|P-?384|P-?521|nistp(?:256|384|521)|Curve[Pp](?:256|384|521)|brainpoolP\d+r1)\b/i
  );
  return m ? normCurve(m[1]) : null;
}

export const RSA_SIZE_RES = [
  /(?:key_?size|keySize|modulusLength|modulus_length|keysize|dwKeySize)\s*[:=]\s*(\d{3,5})\b/i,
  /\brsa:(\d{3,5})\b/i,
  /\b(?:RSA\.generate|newkeys)\s*\(\s*(\d{3,5})\b/,
  /\bGenerateKey\s*\([^,()]*,\s*(\d{3,5})\s*\)/,
  /-keysize\s+(\d{3,5})\b/i,
  /\b(?:RSA\.Create|RSACryptoServiceProvider)\s*\(\s*(\d{3,5})\s*\)/,
  /\bgenrsa\b.*?\s(\d{3,5})\s*$/,
  /private_key_bits['"]?\s*(?:=>|:|=)\s*(\d{3,5})\b/i,
  /\bRSA\.new\s*\(\s*(\d{3,5})\b/,
  /\bRsaPrivateKey::new\s*\([^,()]*,\s*(\d{3,5})\s*\)/,
  /\bssh-keygen\b[^\n]*?-b\s*(\d{3,5})\b/,
  /\brsa_keygen_bits:(\d{3,5})\b/,
  /\bRSAKey\.generate\s*\(\s*(?:bits\s*=\s*)?(\d{3,5})\b/,
  /\brsa\.generateKeyPair\s*\(\s*(?:\{\s*bits\s*:\s*)?(\d{3,5})\b/
];

export function rsaSize(line) {
  for (const re of RSA_SIZE_RES) {
    const m = line.match(re);
    if (m) return +m[1];
  }
  return null;
}

export function javaAlgo(t) {
  const u = t.toUpperCase(), out = [];
  if (/^RSA(\/|$)|WITHRSA|RSASSA/.test(u)) out.push("RSA");
  if (/^EC$/.test(u)) out.push("EC");
  if (/^ECDSA$|WITHECDSA/.test(u)) out.push("ECDSA");
  if (/^(ECDH|ECDHC|ECMQV)$/.test(u)) out.push("ECDH");
  if (/^(ED25519|EDDSA)$/.test(u)) out.push("Ed25519");
  if (u === "ED448") out.push("Ed448");
  if (/^(X25519|XDH)$/.test(u)) out.push("X25519");
  if (u === "X448") out.push("X448");
  if (/^(DH|DIFFIEHELLMAN)$/.test(u)) out.push("DH");
  if (/^DSA$|WITHDSA/.test(u)) out.push("DSA");
  if (/^DES(\/|$)/.test(u)) out.push("DES");
  if (/^(DESEDE|TRIPLEDES)(\/|$)/.test(u)) out.push("TDES");
  if (/^(RC4|ARCFOUR)(\/|$)/.test(u)) out.push("RC4");
  if (/\/ECB(\/|$)/.test(u) && !/^RSA\//.test(u)) out.push("ECB");
  if (/^SHA-?1WITH/.test(u)) out.push("SHA1");
  if (/^MD5WITH/.test(u)) out.push("MD5");
  if (/^ML-?KEM/.test(u)) out.push("MLKEM");
  if (/^ML-?DSA/.test(u)) out.push("MLDSA");
  if (/^SLH-?DSA/.test(u)) out.push("SLHDSA");
  return out;
}

export const JAVA_AES_DEFAULT = /\bCipher\.getInstance\s*\(\s*"AES"\s*\)/;
export const cfgAlgo = v => {
  const u = v.toUpperCase();
  return /^RSA/.test(u) ? "RSA" : u === "ECDSA" ? "ECDSA" : /^(EC|ECC_)/.test(u) ? "EC" : u === "ED25519" ? "Ed25519" : u === "DSA" ? "DSA" : null;
};
export const cfgParam = v => {
  const u = v.toUpperCase(), n = u.match(/^RSA_(\d{4})$/), c = u.match(/^ECC_NIST_P(\d{3})$/);
  return n ? n[1] : c ? "P-" + c[1] : u === "ECC_SECG_P256K1" ? "secp256k1" : null;
};
export const sshAlgo = s =>
  /rsa/.test(s) ? "RSA" : /dss/.test(s) ? "DSA" : /ed25519/.test(s) ? "Ed25519" : /curve25519/.test(s) ? "X25519" : /ecdh-sha2/.test(s) ? "ECDH" : /diffie-hellman/.test(s) ? "DH" : "ECDSA";
export const jwtAlgo = s => (/^eddsa$/i.test(s) ? "Ed25519" : /^es/i.test(s) ? "ECDSA" : "RSA");
export const cliAlgo = m => {
  const s = (m[1] || m[2] || "").toUpperCase();
  return !s ? "EC" : s === "RSA" ? "RSA" : s === "DSA" ? "DSA" : s === "DH" ? "DH" : s === "ECDSA" ? "ECDSA" : s === "EC" ? "EC" : s === "ED25519" ? "Ed25519" : s === "ED448" ? "Ed448" : s === "X25519" ? "X25519" : s === "X448" ? "X448" : "EC";
};

/* --- line rules: a = algorithm key, an array, or a function of the match; c = confidence (default "ditemukan");
       sz = look for an RSA key size on the line; cv = look for a curve name on the line --- */
export const QRULES = [
  { a: "RSA", re: /\brsa\.generate_private_key\s*\(/g, n: "Python cryptography: membuat kunci RSA", sz: 1 },
  { a: "RSA", re: /\bpadding\.(?:OAEP|PKCS1v15|PSS)\s*\(/g, n: "Python cryptography: padding RSA" },
  { a: "RSA", re: /\b(?:RSA\.(?:generate|import_key|importKey|construct)|PKCS1_(?:OAEP|v1_5)\.new|pkcs1_15\.new)\s*\(/g, n: "PyCryptodome: RSA", sz: 1 },
  { a: "RSA", re: /\brsa\.(?:newkeys|encrypt|decrypt|sign|verify)\s*\(/g, n: "python-rsa", sz: 1 },
  { a: "RSA", re: /\bgenerateKeyPair(?:Sync)?\s*\(\s*['"`]rsa(?:-pss)?['"`]/g, n: "Node.js crypto: membuat kunci RSA", sz: 1 },
  { a: "RSA", re: /\b(?:publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)\s*\(/g, n: "Node.js crypto: enkripsi RSA" },
  { a: "RSA", re: /\bRSA_(?:PKCS1(?:_OAEP|_PSS)?|NO)_PADDING\b/g, n: "Padding RSA" },
  { a: "RSA", re: /['"`](?:RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS)['"`]/g, n: "Web Crypto API: RSA", sz: 1 },
  { a: "RSA", re: /\b(?:forge\.pki\.rsa|new\s+(?:JSEncrypt|NodeRSA)\s*\()/g, n: "Pustaka JavaScript untuk RSA", sz: 1 },
  { a: m => javaAlgo(m[1]), re: /\b(?:KeyPairGenerator|KeyFactory|Cipher|Signature|KeyAgreement|KeyGenerator|SecretKeyFactory)\.getInstance\s*\(\s*"([^"]+)"/g, n: "Java (JCA)", java: 1 },
  { a: "RSA", re: /\brsa\.(?:GenerateKey|GenerateMultiPrimeKey|EncryptOAEP|DecryptOAEP|EncryptPKCS1v15|DecryptPKCS1v15|SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\s*\(/g, n: "Go crypto/rsa", sz: 1 },
  { a: "RSA", re: /\b(?:RSA\.Create\s*\(|RSACryptoServiceProvider\b|RSACng\b|RSAOpenSsl\b)/g, n: ".NET: RSA", sz: 1 },
  { a: "RSA", re: /\b(?:OPENSSL_KEYTYPE_RSA|openssl_(?:public_encrypt|private_decrypt|private_encrypt|public_decrypt))\b/g, n: "PHP OpenSSL: RSA", sz: 1 },
  { a: "RSA", re: /\bOpenSSL::PKey::RSA\b/g, n: "Ruby OpenSSL: RSA", sz: 1 },
  { a: "RSA", re: /\bRsa(?:Private|Public)Key\b/g, n: "Rust: crate rsa", sz: 1 },
  { a: "RSA", re: /\bopenssl\s+(?:genrsa|rsautl|rsa)\b|-newkey\s+rsa(?::\d+)?\b|\bssh-keygen\b[^\n]*?-t\s*rsa\b|-keyalg\s+["']?RSA\b/gi, n: "Perintah membuat kunci RSA", sz: 1 },
  { a: m => sshAlgo(m[1]), re: /\b(ssh-rsa|rsa-sha2-(?:256|512)|ecdsa-sha2-nistp(?:256|384|521)|ssh-ed25519|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com|ssh-dss|curve25519-sha256(?:@libssh\.org)?|ecdh-sha2-nistp(?:256|384|521)|diffie-hellman-group[\w-]*)\b/g, n: "SSH: kunci atau algoritma" },
  { a: m => jwtAlgo(m[1]), re: /(?:\b|_)alg(?:orithms?)?["']?\s*[:=]\s*\[?\s*['"`]?((?:RS|PS|ES)(?:256|384|512)|ES256K|EdDSA)\b/gi, n: "Algoritma JWT" },
  { a: m => jwtAlgo(m[1]), re: /['"`]((?:RS|PS|ES)(?:256|384|512)|ES256K)['"`]/g, c: "mungkin", n: "Nama algoritma JWT" },
  { a: "EC", re: /\bec\.(?:generate_private_key|derive_private_key)\s*\(/g, n: "Python cryptography: kunci kurva eliptik", cv: 1 },
  { a: "ECDH", re: /\bec\.ECDH\s*\(/g, n: "Python cryptography: ECDH" },
  { a: "ECDSA", re: /\bec\.ECDSA\s*\(/g, n: "Python cryptography: ECDSA" },
  { a: m => ({ ed25519: "Ed25519", ed448: "Ed448", x25519: "X25519", x448: "X448" })[m[1].toLowerCase()], re: /\b(Ed25519|Ed448|X25519|X448)PrivateKey\.(?:generate|from_private_bytes)\s*\(/g, n: "Python cryptography" },
  { a: "ECDSA", re: /\b(?:SigningKey\.(?:generate|from_string|from_pem)|VerifyingKey\.from_(?:string|pem))\s*\(/g, n: "python-ecdsa", cv: 1 },
  { a: "EC", re: /\b(?:ECC\.(?:generate|import_key|construct)|DSS\.new)\s*\(/g, n: "PyCryptodome: kurva eliptik", cv: 1 },
  { a: m => ({ ec: "EC", ed25519: "Ed25519", ed448: "Ed448", x25519: "X25519", x448: "X448", dsa: "DSA", dh: "DH" })[m[1]], re: /\bgenerateKeyPair(?:Sync)?\s*\(\s*['"`](ec|ed25519|ed448|x25519|x448|dsa|dh)['"`]/g, n: "Node.js crypto: membuat kunci", cv: 1 },
  { a: "ECDH", re: /\bcreateECDH\s*\(/g, n: "Node.js crypto: ECDH", cv: 1 },
  { a: m => ({ ed25519_dalek: "Ed25519", x25519_dalek: "X25519" })[m[1]] || "ECDSA", re: /\b(ed25519_dalek|x25519_dalek|p256::ecdsa|p384::ecdsa|k256::ecdsa)::/g, n: "Rust", p: m => (/^p256/.test(m[1]) ? "P-256" : /^p384/.test(m[1]) ? "P-384" : /^k256/.test(m[1]) ? "secp256k1" : null) },
  { a: "DH", re: /\b(?:createDiffieHellman(?:Group)?|getDiffieHellman)\s*\(/g, n: "Node.js crypto: Diffie-Hellman" },
  { a: m => (m[1] === "ECDSA" ? "ECDSA" : m[1] === "ECDH" ? "ECDH" : m[1]), re: /\bname\s*:\s*['"`](ECDSA|ECDH|Ed25519|X25519|Ed448|X448)['"`]/g, n: "Web Crypto API", cv: 1 },
  { a: m => (/ed25519/i.test(m[1]) ? "Ed25519" : /25519/.test(m[1]) ? "X25519" : "ECDSA"), re: /\bnew\s+(?:EC|ec|elliptic\.ec|EdDSA|elliptic\.eddsa)\s*\(\s*['"`](secp256k1|p256|p384|p521|curve25519|ed25519)['"`]/g, n: "Pustaka elliptic (JavaScript)", cv: 1 },
  { a: "ECDSA", re: /\bsecp256k1\.(?:sign|verify|ecdsaSign|ecdsaVerify|getPublicKey)\s*\(/g, n: "secp256k1 (dompet kripto)", p: () => "secp256k1" },
  {
    a: m => (/^ecdsa/.test(m[0]) ? "ECDSA" : /^ecdh\.X25519|^curve25519/.test(m[0]) ? "X25519" : /^ecdh/.test(m[0]) ? "ECDH" : /^ed25519/.test(m[0]) ? "Ed25519" : "EC"),
    re: /\b(?:ecdsa\.(?:GenerateKey|Sign|SignASN1|Verify|VerifyASN1)|ecdh\.(?:P256|P384|P521|X25519)|elliptic\.(?:P224|P256|P384|P521)|ed25519\.(?:GenerateKey|Sign|Verify|NewKeyFromSeed)|curve25519\.(?:X25519|ScalarMult(?:Base)?))\s*\(/g,
    n: "Go crypto",
    cv: 1
  },
  { a: m => (/Diffie/.test(m[0]) ? "ECDH" : "ECDSA"), re: /\b(?:ECDsa|ECDiffieHellman)(?:\.Create\s*\(|Cng\b|OpenSsl\b)/g, n: ".NET: kurva eliptik", cv: 1 },
  { a: m => ({ EC: "EC", DH: "DH", DSA: "DSA" })[m[1]], re: /\bOPENSSL_KEYTYPE_(EC|DH|DSA)\b/g, n: "PHP OpenSSL" },
  { a: "ECDH", re: /\bopenssl_pkey_derive\s*\(/g, n: "PHP OpenSSL: penurunan kunci" },
  { a: m => (m[1] === "sign" ? "Ed25519" : "X25519"), re: /\bsodium[._]crypto_(sign|box|kx|scalarmult)\w*/g, n: "libsodium" },
  { a: m => (m[1] === "sign" ? "Ed25519" : "X25519"), re: /\bnacl\.(sign|box)\b/g, n: "TweetNaCl" },
  { a: m => ({ EC: "EC", DSA: "DSA", DH: "DH" })[m[1]], re: /\bOpenSSL::PKey::(EC|DSA|DH)\b/g, n: "Ruby OpenSSL" },
  { a: cliAlgo, re: /\bopenssl\s+(?:ecparam|ec)\b|\bopenssl\s+genpkey\b[^\n]*?-algorithm\s+["']?(EC|ED25519|ED448|X25519|X448|RSA|DH|DSA)\b|\bssh-keygen\b[^\n]*?-t\s*(ecdsa|ed25519|dsa)\b/gi, n: "Perintah membuat kunci", cv: 1, sz: 1 },
  { a: "DH", re: /\bdh\.generate_parameters\s*\(|\bopenssl\s+dhparam\b/g, n: "Parameter Diffie-Hellman" },
  { a: "DSA", re: /\bdsa\.generate_private_key\s*\(|\bdsa\.(?:GenerateKey|GenerateParameters|Sign|Verify)\s*\(/g, n: "DSA" },
  { a: m => ({ RSAKey: "RSA", DSSKey: "DSA", ECDSAKey: "ECDSA", Ed25519Key: "Ed25519" })[m[1]], re: /\bparamiko\.(RSAKey|DSSKey|ECDSAKey|Ed25519Key)\b/g, n: "paramiko (SSH di Python)", sz: 1 },
  {
    a: m => {
      const v = m[1].toUpperCase(), out = [/ECDSA/.test(v) ? "ECDSA" : /RSA/.test(v) ? "RSA" : "DSA"];
      if (/SHA1\b|SHA-1|SHA1$/.test(v)) out.push("SHA1");
      if (/MD5/.test(v)) out.push("MD5");
      return out;
    },
    re: /\bcreate(?:Sign|Verify)\s*\(\s*['"`](RSA-[\w-]+|[\w-]*WithRSAEncryption|ecdsa-with-[\w-]+|DSA-[\w-]+)['"`]/gi,
    n: "Node.js crypto: tanda tangan"
  },
  { a: m => (/PKCS1|RSA/.test(m[0]) ? "RSA" : "EC"), re: /\bx509\.(?:ParsePKCS1PrivateKey|ParsePKCS1PublicKey|MarshalPKCS1PrivateKey|MarshalPKCS1PublicKey|ParseECPrivateKey|MarshalECPrivateKey)\s*\(/g, n: "Go crypto/x509" },
  { a: m => (m[1] === "RSA" ? "RSA" : "EC"), re: /\bKeyProperties\.KEY_ALGORITHM_(RSA|EC)\b/g, n: "Android Keystore" },
  { a: "EC", re: /\.(?:keyFromPrivate|keyFromPublic|genKeyPair)\s*\(/g, n: "Pustaka elliptic (JavaScript)" },
  { a: "ECDSA", re: /\bECPair(?:Factory)?\b|\bethers\.Wallet\b|\bWallet\.createRandom\s*\(|\bweb3\.eth\.accounts\.(?:create|sign|privateKeyToAccount)\s*\(/g, n: "Dompet kripto (kurva secp256k1)", p: () => "secp256k1" },
  { a: m => cfgAlgo(m[1]), re: /\b(?:algorithm|key[_-]?algorithm|private-key-algorithm|keyAlgorithm|key_type|keyType|kty|KeySpec|key_spec|keySpec)["']?\s*[:=]\s*["']?(RSA(?:_\d{4})?|ECDSA|EC|ECC_NIST_P(?:256|384|521)|ECC_SECG_P256K1|ED25519|DSA)\b/gi, n: "Konfigurasi kunci", p: m => cfgParam(m[1]) },
  { a: "EC", re: /\b(?:ecdsa_curve|crv|curve|namedCurve)["']?\s*[:=]\s*["']?(P-?(?:256|384|521)|secp256k1|secp256r1|secp384r1|prime256v1)\b/gi, n: "Kurva di konfigurasi", p: m => normCurve(m[1]) },
  { a: m => (/sha1/i.test(m[0]) ? "SHA1" : "MD5"), re: /\bOPENSSL_ALGO_(?:SHA1|MD5)\b|\bopenssl\b[^\n]*?\s-(?:sha1|md5)\b/g, n: "OpenSSL: hash" },
  { a: m => ({ des3: "TDES", "des-ede3": "TDES", "des-ede3-cbc": "TDES", des: "DES", "des-cbc": "DES", "des-ecb": "DES", rc4: "RC4" })[m[1].toLowerCase()], re: /\bopenssl\s+enc\b[^\n]*?\s-(des3|des-ede3(?:-cbc)?|des(?:-cbc|-ecb)?|rc4)\b/gi, n: "openssl enc" },
  { a: m => (/ECB/i.test(m[1]) ? "ECB" : null), re: /\bopenssl\s+enc\b[^\n]*?\s-(aes-\d+-ecb)\b/gi, n: "openssl enc" },
  { a: "MD5", re: /\b(?:hashlib\.md5|MD5\.Create|md5\.(?:New|Sum)|Digest::MD5|CryptoJS\.MD5|DigestUtils\.md5(?:Hex)?)\b|\bcreateHash\s*\(\s*['"`]md5['"`]|\bMessageDigest\.getInstance\s*\(\s*"MD5"|(?<![\w$.>])md5\s*\(/gi, n: "MD5" },
  { a: "SHA1", re: /\b(?:hashlib\.sha1|SHA1\.Create|sha1\.(?:New|Sum)|Digest::SHA1|CryptoJS\.SHA1|DigestUtils\.sha1(?:Hex)?)\b|\bcreateHash\s*\(\s*['"`]sha-?1['"`]|\bMessageDigest\.getInstance\s*\(\s*"SHA-?1"|(?<![\w$.>])sha1\s*\(|\becdsa-with-SHA1\b/gi, n: "SHA-1" },
  { a: m => (/3|ede|triple/i.test(m[0]) ? "TDES" : "DES"), re: /\b(?:DES3|DES)\.new\s*\(|\bdes\.New(?:TripleDES)?Cipher\s*\(|\b(?:TripleDES|DES)CryptoServiceProvider\b|\bCryptoJS\.(?:TripleDES|DES)\b|\balgorithms\.TripleDES\b|['"`]des(?:-ede3?)?(?:-(?:cbc|ecb|cfb|ofb|cfb8))?['"`]/gi, n: "DES atau 3DES" },
  { a: "RC4", re: /\b(?:ARC4\.new|algorithms\.ARC4|rc4\.NewCipher|CryptoJS\.RC4)\b|['"`](?:rc4|arcfour)['"`]/gi, n: "RC4" },
  { a: "ECB", re: /\bMODE_ECB\b|\bmodes\.ECB\s*\(|['"`]aes-(?:128|192|256)-ecb['"`]|\bCipherMode\.ECB\b|\bNewECB(?:En|De)crypter\b/gi, n: "Mode ECB" },
  { a: "HYBRID_TLS", re: /\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b/gi, n: "Pertukaran kunci TLS hibrida", p: m => m[0] },
  { a: "HYBRID_SSH", re: /\b(?:mlkem768x25519-sha256|sntrup761x25519-sha512(?:@openssh\.com)?)\b/g, n: "Pertukaran kunci SSH hibrida", p: m => m[0].replace(/@.*/, "") },
  { a: "HYBRID_OLD", re: /\bX25519Kyber768(?:Draft00)?\b/gi, n: "Hibrida versi draf" },
  { a: "MLKEM", re: /\b(?:ML-KEM|MLKEM|ml_kem|mlkem)[-_]?(512|768|1024)?\b/gi, n: "ML-KEM", p: m => m[1] || null },
  { a: "MLDSA", re: /\b(?:ML-DSA|MLDSA|ml_dsa|mldsa)[-_]?(44|65|87)?\b/gi, n: "ML-DSA", p: m => m[1] || null },
  { a: "SLHDSA", re: /\b(?:SLH-DSA|SLHDSA|slh_dsa|SPHINCS\+?|sphincsplus)\b/gi, n: "SLH-DSA" },
  { a: "FNDSA", re: /\b(?:FN-DSA|FNDSA|Falcon-?(?:512|1024)|falcon_?(?:512|1024))\b/gi, n: "FN-DSA (Falcon)" },
  { a: "KYBER", re: /\b(?:CRYSTALS-)?Kyber(?:-?(?:512|768|1024))?\b/gi, n: "Kyber" },
  { a: "DILITHIUM", re: /\b(?:CRYSTALS-)?Dilithium[-_]?[235]?\b/gi, n: "Dilithium" },
  { a: "PQLIB", re: /@noble\/post-quantum|\bliboqs\b|\bimport\s+oqs\b|\bpqcrypto\b|circl\/kem\/mlkem|\bmlkem-native\b/gi, n: "Pustaka pascakuantum" }
];
for (const r of QRULES) r.c = r.c || "ditemukan";

/* --- TLS configuration lines: versions, cipher suites, key-exchange groups --- */
export const PROTO = t => {
  const u = t.replace(/^[+]/, "").replace(/_method$/i, "").replace(/_/g, ".").toUpperCase();
  return /^SSLV[23]$|^SSL30$|^SSL$/.test(u) ? "SSL3" : /^TLSV1(\.0)?$|^TLS10$/.test(u) ? "TLS10" : /^TLSV1\.1$|^TLS11$/.test(u) ? "TLS11" : null;
};

export function tlsLine(line) {
  const out = [], put = (a, n, c = "ditemukan", p) => a && out.push({ a, n, c, p });
  let m;
  if ((m = line.match(/\bssl_protocols\s+([^;#]+)/i))) for (const t of m[1].trim().split(/\s+/)) put(PROTO(t), "nginx ssl_protocols");
  if ((m = line.match(/^\s*SSLProtocol\s+(.+)$/i))) {
    const on = new Set();
    for (const t of m[1].trim().split(/\s+/)) {
      const tt = t.replace(/^[+-]/, "").toLowerCase();
      const set = tt === "all" ? ["tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"] : [tt];
      set.forEach(x => (t.startsWith("-") ? on.delete(x) : on.add(x)));
    }
    for (const x of on) put(PROTO(x), "Apache SSLProtocol");
  }
  if ((m = line.match(/\b(?:MinProtocol|ssl_min_protocol_version)\s*=?\s*['"]?(SSLv3|TLSv1(?:\.1)?)(?![.\d_])/i))) put(PROTO(m[1]), "Versi minimum TLS");
  if ((m = line.match(/\bminVersion\s*:\s*['"`](SSLv3|TLSv1(?:\.1)?)['"`]/))) put(PROTO(m[1]), "Node.js: versi minimum TLS");
  if ((m = line.match(/\bsecureProtocol\s*:\s*['"`](SSLv3|TLSv1|TLSv1_1)_method['"`]/))) put(PROTO(m[1]), "Node.js: secureProtocol");
  if ((m = line.match(/\bPROTOCOL_(TLSv1(?:_1)?|SSLv3|SSLv2)\b/))) put(PROTO(m[1]), "Python ssl");
  if ((m = line.match(/\bTLSVersion\.(TLSv1(?:_1)?|SSLv3)\b/))) put(PROTO(m[1]), "Python ssl: versi minimum");
  if ((m = line.match(/\bSSLContext\.getInstance\s*\(\s*"(TLSv1(?:\.1)?|SSLv3|SSL)"\s*\)/))) put(PROTO(m[1]), "Java SSLContext");
  if ((m = line.match(/\b(?:MinVersion|MaxVersion|minVersion|maxVersion)\s*[:=]\s*(?:tls\.)?["']?Version(TLS10|TLS11|SSL30)\b/))) put(PROTO(m[1]), "Versi minimum TLS");
  for (const g of line.matchAll(/\b(?:SecurityProtocolType|SslProtocols)\.(Tls11|Tls|Ssl3)\b/g)) put(g[1] === "Tls11" ? "TLS11" : g[1] === "Tls" ? "TLS10" : "SSL3", ".NET: versi TLS");
  for (const g of line.matchAll(/(?:^|\s)--(tlsv1(?:\.[01])?|sslv3)(?![.\d\w-])/g)) put(g[1] === "sslv3" ? "SSL3" : g[1] === "tlsv1.1" ? "TLS11" : "TLS10", "curl: versi TLS");
  if ((m = line.match(/\bssl-min-ver\s+(SSLv3|TLSv1\.[01])\b/))) put(PROTO(m[1]), "HAProxy: versi minimum TLS");
  for (const g of line.matchAll(/\bTLS_(?:(ECDHE|DHE|ECDH|DH)_)?(RSA|ECDSA|DSS)_WITH_([A-Z0-9_]+)\b/g)) {
    const [, kx, au, ci] = g;
    if (kx) put(/^EC/.test(kx) ? "ECDH" : "DH", "Pertukaran kunci di cipher suite TLS 1.2", "mungkin");
    put(au === "RSA" ? "RSA" : au === "ECDSA" ? "ECDSA" : "DSA", "Autentikasi di cipher suite TLS 1.2", "mungkin");
    if (/RC4/.test(ci)) put("RC4", "Cipher suite");
    if (/3DES|DES_EDE/.test(ci)) put("TDES", "Cipher suite");
    else if (/(^|_)DES_/.test(ci)) put("DES", "Cipher suite");
    if (/^NULL|EXPORT/.test(ci)) put("WEAKSUITE", "Cipher suite");
    if (/_MD5$/.test(ci)) put("MD5", "Cipher suite (MAC)");
  }
  if ((m = line.match(/\b(?:ssl_ciphers|SSLCipherSuite|CipherString|Ciphersuites|ciphers)\b\s*[:=]?\s*['"`]?([A-Za-z0-9:+!@_,.\-]{6,}(?:\s+[A-Za-z0-9:+!@_,.\-]+)*)/))) {
    for (const t0 of m[1].split(/[:,\s]+/)) {
      if (!t0 || /^[!-]/.test(t0)) continue;
      const t = t0.replace(/^\+/, "").toUpperCase();
      if (/RC4/.test(t)) put("RC4", "Cipher suite");
      if (/DES-CBC3|3DES|DES-EDE/.test(t)) put("TDES", "Cipher suite");
      else if (/(^|-)DES(-|$)|DES-CBC-/.test(t)) put("DES", "Cipher suite");
      if (/(^|-)E?NULL(-|$)|^ANULL$|EXPORT|^EXP-/.test(t)) put("WEAKSUITE", "Cipher suite");
      if (/-MD5$/.test(t)) put("MD5", "Cipher suite (MAC)");
      if (/^ECDHE?-/.test(t)) put("ECDH", "Pertukaran kunci di cipher suite TLS 1.2", "mungkin");
      if (/^(DHE|EDH|DH)-/.test(t)) put("DH", "Pertukaran kunci di cipher suite TLS 1.2", "mungkin");
      if (/(^|-)RSA(-|$)/.test(t)) put("RSA", "Autentikasi di cipher suite TLS 1.2", "mungkin");
      if (/(^|-)ECDSA(-|$)/.test(t)) put("ECDSA", "Autentikasi di cipher suite TLS 1.2", "mungkin");
    }
  }
  if (/\b(?:ssl_ecdh_curve|Groups|Curves|ecdhCurve|CurvePreferences|groups|curves)\b/.test(line)) {
    for (const g of line.matchAll(/\b(X25519|X448|prime256v1|secp256r1|secp384r1|secp521r1|P-?256|P-?384|P-?521|CurveP256|CurveP384|CurveP521)\b/g)) {
      const a = /^X25519$/i.test(g[1]) ? "X25519" : /^X448$/i.test(g[1]) ? "X448" : "ECDH";
      put(a, "Kelompok pertukaran kunci klasik", "ditemukan", a === "ECDH" ? normCurve(g[1]) : null);
    }
  }
  return out;
}

/* --- dependencies named in manifest files --- */
export const DEPS = {
  npm: [
    ["node-forge", "DEP", "RSA dan sertifikat"],
    ["jsencrypt", "DEP", "RSA"],
    ["node-rsa", "DEP", "RSA"],
    ["elliptic", "DEP", "kurva eliptik"],
    ["secp256k1", "DEP", "kurva secp256k1"],
    ["@noble/curves", "DEP", "kurva eliptik"],
    ["@noble/secp256k1", "DEP", "kurva secp256k1"],
    ["@noble/ed25519", "DEP", "Ed25519"],
    ["tweetnacl", "DEP", "Ed25519 dan X25519"],
    ["libsodium-wrappers", "DEP", "Ed25519 dan X25519"],
    ["jsonwebtoken", "DEP", "JWT; RS256 atau ES256 rentan kuantum, HS256 tidak"],
    ["jose", "DEP", "JWT dan JWE"],
    ["ethers", "DEP", "kurva secp256k1 (dompet kripto)"],
    ["web3", "DEP", "kurva secp256k1 (dompet kripto)"],
    ["bitcoinjs-lib", "DEP", "kurva secp256k1 (dompet kripto)"],
    ["ssh2", "DEP", "SSH"],
    ["openpgp", "DEP", "PGP"],
    ["@noble/post-quantum", "PQLIB", "ML-KEM, ML-DSA, SLH-DSA"],
    ["mlkem", "PQLIB", "ML-KEM"],
    ["crystals-kyber", "PQLIB", "Kyber versi draf"]
  ],
  pip: [
    ["pycryptodome", "DEP", "RSA, ECC, dan lainnya"],
    ["pycryptodomex", "DEP", "RSA, ECC, dan lainnya"],
    ["rsa", "DEP", "RSA"],
    ["ecdsa", "DEP", "ECDSA"],
    ["pynacl", "DEP", "Ed25519 dan X25519"],
    ["paramiko", "DEP", "SSH"],
    ["pyjwt", "DEP", "JWT; RS256 atau ES256 rentan kuantum, HS256 tidak"],
    ["python-jose", "DEP", "JWT"],
    ["web3", "DEP", "kurva secp256k1 (dompet kripto)"],
    ["eth-account", "DEP", "kurva secp256k1 (dompet kripto)"],
    ["bitcoinlib", "DEP", "kurva secp256k1 (dompet kripto)"],
    ["fastecdsa", "DEP", "ECDSA"],
    ["liboqs-python", "PQLIB", "Open Quantum Safe"],
    ["pqcrypto", "PQLIB", "algoritma pascakuantum"]
  ],
  go: [
    ["github.com/btcsuite/btcd/btcec", "DEP", "kurva secp256k1"],
    ["github.com/ethereum/go-ethereum", "DEP", "kurva secp256k1 (dompet kripto)"],
    ["github.com/golang-jwt/jwt", "DEP", "JWT"],
    ["github.com/cloudflare/circl", "PQLIB", "ML-KEM, ML-DSA, dan lainnya"]
  ],
  maven: [
    ["jjwt", "DEP", "JWT"],
    ["jjwt-api", "DEP", "JWT"],
    ["nimbus-jose-jwt", "DEP", "JWT dan JWE"]
  ],
  composer: [
    ["phpseclib/phpseclib", "DEP", "RSA, ECC, dan SSH"],
    ["firebase/php-jwt", "DEP", "JWT"],
    ["lcobucci/jwt", "DEP", "JWT"]
  ],
  gem: [
    ["jwt", "DEP", "JWT"],
    ["rbnacl", "DEP", "Ed25519 dan X25519"],
    ["ed25519", "DEP", "Ed25519"]
  ],
  cargo: [
    ["rsa", "DEP", "RSA"],
    ["p256", "DEP", "kurva P-256"],
    ["k256", "DEP", "kurva secp256k1"],
    ["ed25519-dalek", "DEP", "Ed25519"],
    ["x25519-dalek", "DEP", "X25519"],
    ["secp256k1", "DEP", "kurva secp256k1"],
    ["ml-kem", "PQLIB", "ML-KEM"],
    ["pqcrypto", "PQLIB", "algoritma pascakuantum"],
    ["oqs", "PQLIB", "Open Quantum Safe"]
  ]
};

export const reEsc = s => s.replace(/[.*+?^${}()|[\]\\\/]/g, "\\$&");

export function manifestOf(path) {
  const f = String(path).replace(/\\/g, "/").split("/").pop().toLowerCase();
  if (f === "package.json") return ["npm", n => new RegExp(`"${reEsc(n)}"\\s*:\\s*"`)];
  if (/^requirements.*\.txt$|^pipfile$|^pyproject\.toml$|^setup\.cfg$/.test(f))
    return ["pip", n => new RegExp(`^\\s*["']?${reEsc(n)}\\s*(?:[<>=!~;\\[\\s"',]|$)`, "i")];
  if (f === "go.mod") return ["go", n => new RegExp(`^\\s*(?:require\\s+)?${reEsc(n)}(?:/v\\d+)?\\s+v`)];
  if (f === "pom.xml") return ["maven", n => new RegExp(`<artifactId>${reEsc(n)}</artifactId>`)];
  if (/^build\.gradle(\.kts)?$/.test(f)) return ["maven", n => new RegExp(`['"][\\w.-]+:${reEsc(n)}:`)];
  if (f === "composer.json") return ["composer", n => new RegExp(`"${reEsc(n)}"\\s*:`)];
  if (f === "gemfile") return ["gem", n => new RegExp(`^\\s*gem\\s+['"]${reEsc(n)}['"]`)];
  if (f === "cargo.toml") return ["cargo", n => new RegExp(`^\\s*${reEsc(n)}\\s*=`)];
  return null;
}

/* --- one quantum-mode run --- */
export function newRunQ() {
  return { q: [], idx: new Map(), byLine: new Map(), files: 0, skipped: { folders: 0, binary: 0, large: 0 } };
}

/* The line shown under a finding. Secrets are masked like in leak mode, the body of any PEM block and any long
   base64 run are hidden entirely, so key material never reaches the screen. */
export function snippet(line) {
  let s = line.trim();
  s = s.replace(/(-----BEGIN [A-Z0-9 ]+-----)[\s\S]*?(?:-----END [A-Z0-9 ]+-----|$)/g, "$1 [isi disembunyikan]");
  s = s.replace(/[A-Za-z0-9+\/]{40,}={0,2}/g, "[data panjang disembunyikan]");
  for (const r of RULES.concat(LOOSE)) {
    s = s.replace(new RegExp(r.re.source, r.re.flags), (...m) => {
      const sec = r.group ? m[r.group] : m[0];
      return typeof sec === "string" && sec ? m[0].replace(sec, mask(sec)) : m[0];
    });
  }
  return s.length > 160 ? s.slice(0, 157) + "…" : s;
}

export function inComment(line, idx) {
  if (/^\s*(?:\/\/|#(?!include|define|!|\[)|\*|\/\*|<!--|--\s|;|REM\b)/i.test(line)) return true;
  const before = line.slice(0, idx);
  return /(?:^|[^:"'\\])\/\/|(?:^|\s)#\s/.test(before);
}

/* Adds a finding once per (file, line, algorithm, parameter). A plain "EC" finding gives way to ECDSA or ECDH found
   on the same line, since those say more about the same use. */
export function addQ(run, f) {
  const k = [f.path, f.line, f.algo, f.param || ""].join("\u0000"), same = run.idx.get(k);
  if (same) {
    if (CONF_RANK[f.conf] > CONF_RANK[same.conf]) Object.assign(same, f);
    return same;
  }
  const lk = f.path + "\u0000" + f.line, onLine = run.byLine.get(lk) || [];
  const kin = onLine.find(x => x.algo === f.algo && (!x.param || !f.param));
  if (kin) {
    if (!kin.param && f.param) {
      run.idx.delete([kin.path, kin.line, kin.algo, ""].join("\u0000"));
      kin.param = f.param;
      run.idx.set(k, kin);
    }
    if (CONF_RANK[f.conf] > CONF_RANK[kin.conf]) Object.assign(kin, f, { param: kin.param });
    return kin;
  }
  if (f.algo === "EC") {
    const more = onLine.find(x => x.algo === "ECDSA" || x.algo === "ECDH");
    if (more) return more;
  }
  if (f.algo === "ECDSA" || f.algo === "ECDH") {
    const plain = onLine.find(x => x.algo === "EC");
    if (plain) {
      run.idx.delete([plain.path, plain.line, plain.algo, plain.param || ""].join("\u0000"));
      Object.assign(plain, f, {
        param: f.param || plain.param,
        conf: CONF_RANK[plain.conf] > CONF_RANK[f.conf] ? plain.conf : f.conf
      });
      run.idx.set([plain.path, plain.line, plain.algo, plain.param || ""].join("\u0000"), plain);
      return plain;
    }
  }
  run.idx.set(k, f);
  onLine.push(f);
  run.byLine.set(lk, onLine);
  run.q.push(f);
  return f;
}

export const HYBRID_RE = /X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|mlkem768x25519|sntrup761x25519/i;
export const CLASSIC_KEX = new Set(["X25519", "X448", "ECDH", "DH"]);

export function scanTextQ(run, text, path) {
  const normPath = String(path).replace(/\\/g, "/");
  const doc = /\.(md|markdown|txt|rst|adoc|org)$/i.test(normPath), lines = text.split(/\r?\n/), man = manifestOf(normPath);
  let lastRsaGen = null, inPem = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    /* lines inside a PEM block are key or certificate data; scanPem reads those, the line rules never look at them */
    if (inPem) {
      if (/-----END [A-Z0-9 ]+-----/.test(line)) inPem = false;
      continue;
    }
    if (/^\s*-----BEGIN [A-Z0-9 ]+-----\s*$/.test(line)) {
      inPem = true;
      continue;
    }
    if (line.length < 3 || line.length > 20000) continue;
    const ln = i + 1, hybrid = HYBRID_RE.test(line);
    let snip = null;
    const base = () => ({ path: normPath, line: ln, snippet: snip === null ? (snip = snippet(line)) : snip, kind: "code" });
    const put = (algo, conf, note, param, idx = 0) => {
      if (!algo || !QA[algo]) return null;
      let c = conf, n = note;
      if (c === "ditemukan" && (doc || inComment(line, idx))) {
        c = "mungkin";
        n += doc ? " (di dokumentasi)" : " (di komentar)";
      }
      if (c === "ditemukan" && hybrid && CLASSIC_KEX.has(algo)) {
        c = "mungkin";
        n += " (cadangan untuk klien lama, di samping hibrida)";
      }
      return addQ(run, { ...base(), algo, conf: c, note: n, param: param || null });
    };
    for (const r of QRULES) {
      r.re.lastIndex = 0;
      for (const m of line.matchAll(r.re)) {
        let algos = typeof r.a === "function" ? r.a(m) : r.a;
        algos = (Array.isArray(algos) ? algos : [algos]).filter(Boolean);
        for (const a of algos) {
          let param = r.p ? r.p(m) : null;
          if (!param && r.cv && QA[a] && QA[a].cat === "rentan" && !/25519|448/.test(a)) param = curveOf(line);
          if (!param && a === "RSA" && r.sz) {
            const s = rsaSize(line);
            if (s) param = String(s);
          }
          const f = put(a, r.c, r.n, param, m.index);
          if (a === "RSA" && param && +param < 2048) put("RSA_SMALL", "ditemukan", "Ukuran kunci " + param + " bit", param, m.index);
          if (a === "RSA" && r.java && /KeyPairGenerator/.test(m[0])) lastRsaGen = f;
        }
      }
    }
    if (JAVA_AES_DEFAULT.test(line)) put("ECB", "mungkin", "Java memakai mode ECB kalau mode tidak disebut", null, line.search(JAVA_AES_DEFAULT));
    const init = line.match(/\.initialize\s*\(\s*(\d{3,5})\s*[,)]/);
    if (init && lastRsaGen && ln - lastRsaGen.line <= 6) {
      lastRsaGen.param = init[1];
      if (+init[1] < 2048) put("RSA_SMALL", "ditemukan", "Ukuran kunci " + init[1] + " bit", init[1], init.index);
    }
    for (const t of tlsLine(line)) put(t.a, t.c, t.n, t.p);
    if (man) {
      const [eco, mk] = man;
      for (const [name, algo, what] of DEPS[eco]) {
        if (mk(name).test(line)) addQ(run, { ...base(), algo, conf: "vendor", note: `${name}: ${what}`, param: null, kind: "dep" });
      }
    }
  }
  scanPem(run, text, normPath);
}

export function scanPem(run, text, path) {
  const normPath = String(path).replace(/\\/g, "/");
  if (!text.includes("-----BEGIN ")) return;
  const re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
  for (const m of text.matchAll(re)) {
    const type = m[1], body = m[2].replace(/\\[nr]/g, "\n"), line = text.slice(0, m.index).split("\n").length;
    const key = (algo, conf, note, param, extra = {}) =>
      addQ(run, { path: normPath, line, snippet: `-----BEGIN ${type}-----`, kind: "key", algo, conf, note, param: param || null, ...extra });
    if (/Proc-Type:\s*4,ENCRYPTED/.test(body) || type === "ENCRYPTED PRIVATE KEY") {
      const t = (type.match(/^(RSA|EC|DSA) PRIVATE KEY$/) || [])[1];
      if (t) key(t, "ditemukan", `Kunci privat ${t === "EC" ? "kurva eliptik" : t} terenkripsi. Jangan simpan di repo`);
      else key("KEY", "mungkin", "Kunci privat terenkripsi. Jangan simpan di repo");
      continue;
    }
    try {
      if (/^(X509 |TRUSTED )?CERTIFICATE$/.test(type)) {
        const c = parseCert(b64(body));
        if (c.key.algo) {
          key(c.key.algo, "ditemukan", `Sertifikat X.509, kunci publik ${QA[c.key.algo].label}${c.key.param ? " " + c.key.param : ""}, ditandatangani ${c.sigName}`, c.key.param, { kind: "cert", oid: c.key.oid });
          if (c.key.algo === "RSA" && c.key.bits && c.key.bits < 2048) key("RSA_SMALL", "ditemukan", `Sertifikat dengan kunci RSA ${c.key.bits} bit`, String(c.key.bits), { kind: "cert" });
        } else key("KEY", "mungkin", "Sertifikat dengan algoritma kunci yang tidak dikenali (" + c.key.oid + ")");
        if (c.weakHash) key(c.weakHash, "ditemukan", `Sertifikat ditandatangani ${c.sigName}`, null, { kind: "cert" });
      } else if (type === "CERTIFICATE REQUEST" || type === "NEW CERTIFICATE REQUEST") {
        const c = parseCsr(b64(body));
        key(c.key.algo || "KEY", c.key.algo ? "ditemukan" : "mungkin", "Permintaan sertifikat (CSR)", c.key.param);
      } else if (type === "PUBLIC KEY") {
        const raw = b64(body), k = spkiInfo(raw, derAt(raw, 0));
        key(k.algo || "KEY", k.algo ? "ditemukan" : "mungkin", "Kunci publik", k.param);
        if (k.algo === "RSA" && k.bits < 2048) key("RSA_SMALL", "ditemukan", `Kunci publik RSA ${k.bits} bit`, String(k.bits));
      } else if (type === "PRIVATE KEY") {
        const k = parsePkcs8(b64(body));
        key(k.algo || "KEY", k.algo ? "ditemukan" : "mungkin", "Kunci privat. Jangan simpan di repo", k.param);
        if (k.algo === "RSA" && k.bits < 2048) key("RSA_SMALL", "ditemukan", `Kunci privat RSA ${k.bits} bit`, String(k.bits));
      } else if (type === "RSA PRIVATE KEY" || type === "RSA PUBLIC KEY") {
        const k = parsePkcs1(b64(body));
        key("RSA", "ditemukan", type === "RSA PRIVATE KEY" ? "Kunci privat RSA. Jangan simpan di repo" : "Kunci publik RSA", k.param);
        if (k.bits < 2048) key("RSA_SMALL", "ditemukan", `Kunci RSA ${k.bits} bit`, String(k.bits));
      } else if (type === "EC PRIVATE KEY") {
        const k = parseEcPriv(b64(body));
        key("EC", "ditemukan", "Kunci privat kurva eliptik. Jangan simpan di repo", k.param);
      } else if (type === "EC PARAMETERS") {
        const b = b64(body), node = derAt(b, 0);
        key("EC", "ditemukan", "Parameter kurva eliptik", node.tag === 0x06 ? CURVE_OIDS[derOid(b, node)] || null : null);
      } else if (type === "DSA PRIVATE KEY") {
        key("DSA", "ditemukan", "Kunci privat DSA. Jangan simpan di repo");
      } else if (type === "DH PARAMETERS" || type === "X9.42 DH PARAMETERS") {
        key("DH", "ditemukan", "Parameter Diffie-Hellman");
      } else if (type === "OPENSSH PRIVATE KEY") {
        const s = new TextDecoder("latin1").decode(b64(body));
        const t = (s.match(/ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|ssh-dss/) || [])[0];
        key(t ? sshAlgo(t) : "KEY", t ? "ditemukan" : "mungkin", "Kunci privat OpenSSH. Jangan simpan di repo", t && /ecdsa/.test(t) ? normCurve(t.slice(-8)) : null);
      } else if (/^PGP (PUBLIC|PRIVATE) KEY BLOCK$/.test(type)) {
        key("KEY", "mungkin", "Kunci PGP, biasanya RSA atau EdDSA");
      }
    } catch (e) {
      key("KEY", "mungkin", "Isi " + type.toLowerCase() + " tidak bisa dibaca");
    }
  }
}

export function scanDerQ(run, bytes, path) {
  const normPath = String(path).replace(/\\/g, "/");
  try {
    const c = parseCert(bytes);
    if (c.key.algo) addQ(run, { path: normPath, line: 0, snippet: "(berkas biner DER)", kind: "cert", algo: c.key.algo, conf: "ditemukan", note: `Sertifikat X.509 (DER), ditandatangani ${c.sigName}`, param: c.key.param || null });
    if (c.key.algo === "RSA" && c.key.bits < 2048) addQ(run, { path: normPath, line: 0, snippet: "(berkas biner DER)", kind: "cert", algo: "RSA_SMALL", conf: "ditemukan", note: `Sertifikat dengan kunci RSA ${c.key.bits} bit`, param: String(c.key.bits) });
    if (c.weakHash) addQ(run, { path: normPath, line: 0, snippet: "(berkas biner DER)", kind: "cert", algo: c.weakHash, conf: "ditemukan", note: `Sertifikat ditandatangani ${c.sigName}`, param: null });
    return true;
  } catch (e) {
    return false;
  }
}

export function groupsOf(run) {
  const g = {};
  for (const f of run.q) (g[f.algo] = g[f.algo] || []).push(f);
  return g;
}

export function reportTextQ(run) {
  const tag = { lemah: "LEMAH ", rentan: "RENTAN", siap: "SIAP  " };
  return [
    "Inventaris kripto Cek Bocor (Mode Kuantum)",
    ...run.q.map(f => `${tag[QA[f.algo].cat]}  ${QA[f.algo].label}${f.param ? " " + f.param : ""}  ${f.path}${f.line ? ":" + f.line : ""}  ${CONF[f.conf]}`)
  ].join("\n");
}

export const NQ = { MLKEM: { 512: 1, 768: 3, 1024: 5 }, MLDSA: { 44: 2, 65: 3, 87: 5 } };

export function uuid() {
  if (globalThis.crypto && typeof globalThis.crypto.randomUUID === "function") return globalThis.crypto.randomUUID();
  const b = globalThis.crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6] & 15) | 64;
  b[8] = (b[8] & 63) | 128;
  const h = [...b].map(x => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export function cbom(run) {
  /* One component per algorithm and parameter, with every place it was seen as evidence. Libraries named in
     manifests are leads, not algorithms, so they stay in the CSV only. */
  const comps = new Map(), slug = s => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
  for (const f of run.q) {
    if (f.kind === "dep" || f.algo === "DEP" || f.algo === "PQLIB") continue;
    const A = QA[f.algo], key = f.algo + "|" + (f.param || "");
    let c = comps.get(key);
    if (!c) {
      let props;
      if (A.proto) props = { assetType: "protocol", protocolProperties: { type: f.algo === "SSL3" ? "other" : "tls", version: A.proto } };
      else if (f.algo === "KEY" || f.algo === "KEYSTORE") props = { assetType: "related-crypto-material", relatedCryptoMaterialProperties: { type: f.algo === "KEY" ? "key" : "other" } };
      else {
        const ap = { primitive: A.prim || "unknown" };
        if (f.param && /^(EC|ECDH|ECDSA)$/.test(f.algo)) ap.curve = f.param;
        else if (f.param) ap.parameterSetIdentifier = String(f.param);
        if (A.mode) ap.mode = A.mode;
        let nq = 0;
        if (A.cat === "siap") nq = NQ[f.algo] ? NQ[f.algo][f.param] : /^HYBRID/.test(f.algo) ? (/1024/.test(f.param || "") ? 5 : /768/.test(f.param || "") ? 3 : undefined) : undefined;
        if (nq !== undefined) ap.nistQuantumSecurityLevel = nq;
        props = { assetType: "algorithm", algorithmProperties: ap };
        if (A.oid) props.oid = A.oid;
      }
      c = {
        type: "cryptographic-asset",
        "bom-ref": `crypto-${slug(f.algo + "-" + (f.param || ""))}-${comps.size + 1}`,
        name: A.label + (f.param ? " " + f.param : ""),
        cryptoProperties: props,
        evidence: { occurrences: [] }
      };
      comps.set(key, c);
    }
    const o = { location: f.path };
    if (f.line) o.line = f.line;
    o.additionalContext = `${CONF[f.conf]}: ${f.note}`;
    c.evidence.occurrences.push(o);
  }
  return {
    $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: "urn:uuid:" + uuid(),
    version: 1,
    metadata: {
      timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      tools: {
        components: [
          {
            type: "application",
            name: "Cek Bocor",
            version: VERSION,
            externalReferences: [{ type: "website", url: "https://ripvnzz.github.io/cek-bocor/" }]
          }
        ]
      }
    },
    components: [...comps.values()]
  };
}

export function csvOf(run) {
  /* a cell starting with = + - @ could run as a formula in a spreadsheet, so it gets a leading apostrophe */
  const q = s => {
    let v = String(s == null ? "" : s);
    if (/^[=+\-@\t\r]/.test(v)) v = "'" + v;
    return `"${v.replace(/"/g, '""')}"`;
  };
  const cat = { lemah: "Lemah sekarang", rentan: "Rentan kuantum", siap: "Pascakuantum" };
  return (
    "\uFEFF" +
    [
      ["kategori", "algoritma atau protokol", "parameter", "keyakinan", "berkas", "baris", "catatan"].map(q).join(","),
      ...run.q.map(f => [cat[QA[f.algo].cat], QA[f.algo].label, f.param, CONF[f.conf], f.path, f.line || "", f.note].map(q).join(","))
    ].join("\r\n")
  );
}
