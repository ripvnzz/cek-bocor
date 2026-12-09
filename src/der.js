/* --- minimal DER reader for certificates and keys (never shows key material) --- */

export function derAt(b, p) {
  const tag = b[p];
  let len = b[p + 1], s = p + 2;
  if (len === undefined) throw new Error("der");
  if (len & 0x80) {
    const n = len & 0x7f;
    if (!n || n > 4) throw new Error("der");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[s++];
  }
  if (s + len > b.length) throw new Error("der");
  return { tag, start: s, end: s + len };
}

export function derKids(b, node) {
  const out = [];
  let p = node.start;
  while (p < node.end) {
    const c = derAt(b, p);
    out.push(c);
    p = c.end;
  }
  return out;
}

export function derOid(b, node) {
  const x = b.subarray(node.start, node.end), parts = [Math.floor(x[0] / 40), x[0] % 40];
  let v = 0;
  for (let i = 1; i < x.length; i++) {
    v = v * 128 + (x[i] & 0x7f);
    if (!(x[i] & 0x80)) {
      parts.push(v);
      v = 0;
    }
  }
  return parts.join(".");
}

export function intBits(b, node) {
  let s = node.start;
  while (s < node.end && b[s] === 0) s++;
  if (s >= node.end) return 0;
  let bits = (node.end - s) * 8, top = b[s];
  while (!(top & 0x80)) {
    bits--;
    top = (top << 1) & 0xff;
  }
  return bits;
}

export const KEY_OIDS = {
  "1.2.840.113549.1.1.1": "RSA",
  "1.2.840.113549.1.1.10": "RSA",
  "1.2.840.10045.2.1": "EC",
  "1.3.101.112": "Ed25519",
  "1.3.101.113": "Ed448",
  "1.3.101.110": "X25519",
  "1.3.101.111": "X448",
  "1.2.840.10040.4.1": "DSA",
  "1.2.840.113549.1.3.1": "DH",
  "1.2.840.10046.2.1": "DH"
};

export const PQ_OIDS = {
  "2.16.840.1.101.3.4.3.17": ["MLDSA", "44"],
  "2.16.840.1.101.3.4.3.18": ["MLDSA", "65"],
  "2.16.840.1.101.3.4.3.19": ["MLDSA", "87"],
  "2.16.840.1.101.3.4.4.1": ["MLKEM", "512"],
  "2.16.840.1.101.3.4.4.2": ["MLKEM", "768"],
  "2.16.840.1.101.3.4.4.3": ["MLKEM", "1024"]
};
for (let i = 20; i <= 31; i++) PQ_OIDS["2.16.840.1.101.3.4.3." + i] = ["SLHDSA", null];

export const CURVE_OIDS = {
  "1.2.840.10045.3.1.7": "P-256",
  "1.3.132.0.34": "P-384",
  "1.3.132.0.35": "P-521",
  "1.3.132.0.10": "secp256k1",
  "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1"
};

export const SIG_HASH = {
  "1.2.840.113549.1.1.5": "SHA1",
  "1.2.840.113549.1.1.4": "MD5",
  "1.2.840.10045.4.1": "SHA1",
  "1.2.840.10040.4.3": "SHA1"
};

export const SIG_NAME = {
  "1.2.840.113549.1.1.5": "SHA-1 dengan RSA",
  "1.2.840.113549.1.1.4": "MD5 dengan RSA",
  "1.2.840.113549.1.1.11": "SHA-256 dengan RSA",
  "1.2.840.113549.1.1.12": "SHA-384 dengan RSA",
  "1.2.840.113549.1.1.13": "SHA-512 dengan RSA",
  "1.2.840.113549.1.1.10": "RSA-PSS",
  "1.2.840.10045.4.1": "SHA-1 dengan ECDSA",
  "1.2.840.10045.4.3.2": "SHA-256 dengan ECDSA",
  "1.2.840.10045.4.3.3": "SHA-384 dengan ECDSA",
  "1.2.840.10045.4.3.4": "SHA-512 dengan ECDSA",
  "1.3.101.112": "Ed25519",
  "1.2.840.10040.4.3": "SHA-1 dengan DSA",
  "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
  "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
  "2.16.840.1.101.3.4.3.19": "ML-DSA-87"
};

export function algIdInfo(b, algNode) {
  const k = derKids(b, algNode), oid = derOid(b, k[0]);
  if (PQ_OIDS[oid]) return { algo: PQ_OIDS[oid][0], param: PQ_OIDS[oid][1], oid };
  const algo = KEY_OIDS[oid] || null;
  const param = algo === "EC" && k[1] && k[1].tag === 0x06 ? CURVE_OIDS[derOid(b, k[1])] || derOid(b, k[1]) : null;
  return { algo, param, oid };
}

export function spkiInfo(b, spki) {
  const k = derKids(b, spki), info = algIdInfo(b, k[0]);
  if (info.algo === "RSA") {
    const inner = derAt(b, k[1].start + 1), ik = derKids(b, inner);
    info.bits = intBits(b, ik[0]);
    info.param = String(info.bits);
  }
  return info;
}

export function parseCert(b) {
  const root = derAt(b, 0), k = derKids(b, root), tbs = derKids(b, k[0]);
  const i = tbs[0].tag === 0xA0 ? 1 : 0;
  const key = spkiInfo(b, tbs[i + 5]), sig = derOid(b, derKids(b, k[1])[0]);
  return { key, sig, sigName: SIG_NAME[sig] || sig, weakHash: SIG_HASH[sig] || null };
}

export function parseCsr(b) {
  const root = derAt(b, 0), info = derKids(b, derKids(b, root)[0]);
  return { key: spkiInfo(b, info[2]) };
}

export function parsePkcs8(b) {
  const k = derKids(b, derAt(b, 0)), info = algIdInfo(b, k[1]);
  if (info.algo === "RSA") {
    const rk = derKids(b, derAt(b, k[2].start));
    info.bits = intBits(b, rk[1]);
    info.param = String(info.bits);
  }
  return info;
}

export function parsePkcs1(b) {
  const k = derKids(b, derAt(b, 0));
  const bits = Math.max(intBits(b, k[0]), k[1] ? intBits(b, k[1]) : 0);
  return { algo: "RSA", bits, param: String(bits) };
}

export function parseEcPriv(b) {
  const k = derKids(b, derAt(b, 0)), p = k.find(x => x.tag === 0xA0);
  const curve = p ? CURVE_OIDS[derOid(b, derKids(b, p)[0])] || null : null;
  return { algo: "EC", param: curve };
}

export const b64 = s => Uint8Array.from(atob(s.replace(/[^A-Za-z0-9+/=]/g, "")), c => c.charCodeAt(0));
