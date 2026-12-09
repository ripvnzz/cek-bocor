/* ---------- leak detection rules ----------
   sev "bahaya": almost certainly a real secret. sev "periksa": worth a look, may be harmless.
   show(m) returns what is displayed; every displayed secret goes through mask(). */

export const mask = s =>
  s.length <= 8
    ? "•".repeat(s.length)
    : s.slice(0, 4) + "•".repeat(Math.min(14, s.length - 7)) + s.slice(-3);

export const keepThenMask = (s, n) => s.slice(0, n) + mask(s.slice(n));

export const ROTATE =
  "Buat kunci baru di dashboard penyedianya, matikan yang lama, lalu simpan kunci di environment variable, bukan di kode.";

export const RULES = [
  {
    id: "private-key",
    name: "Private key",
    sev: "bahaya",
    re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g,
    show: m => m[0],
    fix: "Private key tidak boleh ikut di proyek. Hapus filenya dari proyek, buat pasangan kunci baru, dan cabut kunci lama di server atau layanan yang memakainya."
  },
  { id: "anthropic", name: "Anthropic API key", sev: "bahaya", re: /sk-ant-[a-z]+\d*-[A-Za-z0-9_-]{20,}/g, fix: ROTATE },
  { id: "openai", name: "OpenAI API key", sev: "bahaya", re: /\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}/g, fix: ROTATE },
  {
    id: "google",
    name: "Google API key (Gemini, Maps, Firebase, dll.)",
    sev: "bahaya",
    re: /AIza[0-9A-Za-z_-]{35}/g,
    fix: "Kalau ini kunci Firebase untuk aplikasi web, kunci itu memang terlihat publik, tapi pastikan Security Rules dan pembatasan kuncinya aktif. Untuk kunci lain seperti Gemini: " + ROTATE
  },
  { id: "groq", name: "Groq API key", sev: "bahaya", re: /\bgsk_[A-Za-z0-9]{48,}\b/g, fix: ROTATE },
  { id: "aws-id", name: "AWS access key", sev: "bahaya", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, fix: ROTATE },
  { id: "aws-secret", name: "AWS secret key", sev: "bahaya", re: /aws_?secret_?access_?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})/gi, group: 1, fix: ROTATE },
  {
    id: "github",
    name: "GitHub token",
    sev: "bahaya",
    re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b/g,
    fix: "Cabut token ini di GitHub (Settings, Developer settings), lalu buat token baru dengan izin sekecil mungkin."
  },
  {
    id: "gitlab",
    name: "GitLab access token",
    sev: "bahaya",
    re: /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
    fix: "Cabut token ini di GitLab (Preferences -> Access Tokens), lalu buat token baru dengan izin minimal."
  },
  { id: "slack", name: "Slack token", sev: "bahaya", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/g, fix: ROTATE },
  {
    id: "slack-hook",
    name: "Slack webhook",
    sev: "bahaya",
    re: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9\/_-]{20,}/g,
    show: m => keepThenMask(m[0], 34),
    fix: "Siapa pun yang punya URL ini bisa mengirim pesan ke channel-mu. Hapus webhook ini di pengaturan Slack dan buat yang baru."
  },
  {
    id: "discord-hook",
    name: "Discord webhook",
    sev: "bahaya",
    re: /https:\/\/(?:canary\.|ptb\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{20,}/g,
    show: m => keepThenMask(m[0], 33),
    fix: "Siapa pun yang punya URL ini bisa mengirim pesan ke server Discord-mu. Hapus webhook ini di Server Settings, Integrations, lalu buat yang baru."
  },
  {
    id: "discord-bot",
    name: "Discord bot token",
    sev: "bahaya",
    re: /\b[MNO][A-Za-z\d_-]{23,27}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,40}\b/g,
    fix: "Dengan token ini orang lain bisa mengendalikan bot-mu. Reset token di Discord Developer Portal."
  },
  {
    id: "telegram",
    name: "Telegram bot token",
    sev: "bahaya",
    re: /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/g,
    fix: "Minta token baru lewat @BotFather (perintah /revoke), lalu simpan di environment variable."
  },
  { id: "stripe", name: "Stripe secret key", sev: "bahaya", re: /\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b/g, fix: ROTATE },
  {
    id: "midtrans",
    name: "Midtrans server key",
    sev: "bahaya",
    re: /\b(?:SB-)?Mid-server-[A-Za-z0-9_-]{16,}\b/g,
    fix: "Server key Midtrans harus hanya ada di server. " + ROTATE
  },
  {
    id: "xendit",
    name: "Xendit secret key",
    sev: "bahaya",
    re: /\bxnd_(?:production|development)_[A-Za-z0-9]{30,}\b/g,
    fix: "Secret key Xendit harus hanya ada di server. " + ROTATE
  },
  { id: "supabase", name: "Supabase secret key", sev: "bahaya", re: /\bsb_secret_[A-Za-z0-9_-]{20,}\b/g, fix: ROTATE },
  { id: "huggingface", name: "Hugging Face token", sev: "bahaya", re: /\bhf_[A-Za-z0-9]{30,}\b/g, fix: ROTATE },
  { id: "sendgrid", name: "SendGrid API key", sev: "bahaya", re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, fix: ROTATE },
  {
    id: "npm",
    name: "npm token",
    sev: "bahaya",
    re: /\bnpm_[A-Za-z0-9]{36}\b/g,
    fix: "Cabut token ini di pengaturan akun npm, lalu buat token baru."
  },
  {
    id: "pypi",
    name: "PyPI API token",
    sev: "bahaya",
    re: /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b/g,
    fix: "Cabut token ini di pengaturan akun PyPI, lalu buat token baru dengan cakupan proyek tertentu."
  },
  { id: "digitalocean", name: "DigitalOcean personal access token", sev: "bahaya", re: /\bdop_v1_[a-f0-9]{64}\b/g, fix: ROTATE },
  { id: "shopify", name: "Shopify Admin API access token", sev: "bahaya", re: /\bshpat_[a-fA-F0-9]{32}\b/g, fix: ROTATE },
  { id: "postman", name: "Postman API key", sev: "bahaya", re: /\bPMAK-[a-fA-F0-9]{24}-[a-fA-F0-9]{34}\b/g, fix: ROTATE },
  {
    id: "db-url",
    name: "Password di alamat database",
    sev: "bahaya",
    re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql):\/\/([^\s:@\/'"]+):([^\s@\/'"]+)@[^\s'"<>]+/gi,
    show: m => m[0].replace(":" + m[2] + "@", ":" + mask(m[2]) + "@"),
    soft: m => isPlaceholder(m[2]),
    fix: "Ganti password database-nya, lalu taruh alamat lengkapnya di environment variable."
  }
];

export const LOOSE = [
  {
    id: "jwt",
    name: "Token JWT",
    sev: "periksa",
    re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
    fix: 'Bisa jadi token login atau kunci Supabase. Kunci "anon" Supabase memang boleh publik, tapi "service_role" dan token login harus rahasia.'
  },
  {
    id: "generic",
    name: "Password atau secret yang ditulis langsung",
    sev: "periksa",
    re: /\b[\w-]*?(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)[\w-]*["']?\s*(?:=>|:=|[:=])\s*["']([^"'\s]{8,})["']/gi,
    group: 1,
    fix: "Jangan menulis password atau kunci langsung di kode. Pindahkan ke environment variable, dan kalau ini kunci asli yang pernah di-upload, ganti kuncinya."
  }
];

export const ENV_RULE = {
  id: "env-value",
  name: "Nilai rahasia di file .env",
  sev: "bahaya",
  fix: "File .env berisi rahasia dan tidak boleh ikut di-upload. Tambahkan .env ke .gitignore, dan kalau file ini pernah ter-upload, ganti semua kunci di dalamnya."
};

export const PLACEHOLDER = /^(?:x{3,}|\*{3,}|\.{3,}|<.*>|\$\{.*\}|\{\{.*\}\}|%.*%|your[_-]|my[_-]|example|changeme|change[_-]?me|placeholder|dummy|sample|test|todo|replace|insert|enter|none|null|undefined|password|passwd|secret|pass|root|admin|user)/i;

export const isPlaceholder = v => {
  const s = String(v).replace(/^["']|["']$/g, "");
  return !s || PLACEHOLDER.test(s) || /^process\.env|^os\.environ|^import\.meta\.env|getenv/i.test(s) || /^(.)\1+$/.test(s);
};

export function newRun() {
  return { findings: [], files: 0, skipped: { folders: 0, binary: 0, large: 0 }, gitignores: [], envFiles: [] };
}

export function add(run, rule, path, line, shown, sevOverride) {
  run.findings.push({ id: rule.id, name: rule.name, sev: sevOverride || rule.sev, fix: rule.fix, path, line, shown });
}

export function scanText(run, text, path) {
  const normPath = String(path).replace(/\\/g, "/");
  const isEnv = /(^|\/)\.env(\.[\w.-]+)?$/i.test(normPath) && !/\.(example|sample|template|dist|defaults)$/i.test(normPath);
  if (/(^|\/)\.gitignore$/.test(normPath)) run.gitignores.push({ path: normPath, text });
  if (isEnv) run.envFiles.push(normPath);
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i], spans = [];
    if (line.length < 8) continue;
    for (const r of RULES) {
      r.re.lastIndex = 0;
      for (const m of line.matchAll(r.re)) {
        spans.push([m.index, m.index + m[0].length]);
        const secret = r.group ? m[r.group] : m[0];
        add(run, r, normPath, i + 1, r.show ? r.show(m) : mask(secret), r.soft && r.soft(m) ? "periksa" : null);
      }
    }
    const overlaps = (a, b) => spans.some(([s, e]) => a < e && b > s);
    for (const r of LOOSE) {
      r.re.lastIndex = 0;
      for (const m of line.matchAll(r.re)) {
        const val = r.group ? m[r.group] : m[0], start = m.index + m[0].lastIndexOf(val);
        if (overlaps(start, start + val.length) || isPlaceholder(val)) continue;
        spans.push([start, start + val.length]);
        add(
          run,
          r,
          normPath,
          i + 1,
          r.group ? m[0].slice(0, m[0].lastIndexOf(val)) + mask(val) + m[0].slice(m[0].lastIndexOf(val) + val.length) : mask(val)
        );
      }
    }
    if (isEnv) {
      const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
      if (m && !spans.length) {
        const name = m[1], val = m[2].replace(/^["']|["']$/g, "");
        if (/(KEY|SECRET|TOKEN|PASSWORD|PASSWD|PASS|PWD|CREDENTIAL|PRIVATE|WEBHOOK|DSN|DATABASE_URL)/i.test(name) && val.length >= 6 && !isPlaceholder(val))
          add(run, ENV_RULE, normPath, i + 1, name + "=" + mask(val));
      }
    }
  }
}

export function finishChecks(run) {
  if (!run.envFiles.length) return;
  const ignored = run.gitignores.some(g =>
    g.text.split(/\r?\n/).some(l => /^\s*\/?\*?\.env(\*|\.\*)?\s*$/.test(l) || /^\s*\/?\.env\b/.test(l))
  );
  if (!ignored) {
    run.findings.push({
      id: "gitignore",
      name: ".env belum ada di .gitignore",
      sev: "periksa",
      path: run.gitignores[0] ? run.gitignores[0].path : "(tidak ada .gitignore)",
      line: 0,
      shown: run.gitignores[0] ? "Tambahkan baris: .env" : "Buat file .gitignore berisi: .env",
      fix: "Tanpa ini, file .env bisa ikut ter-upload waktu kamu push ke GitHub. Tambahkan baris .env ke file .gitignore di folder utama proyek."
    });
  }
}

export function reportText(run) {
  return [
    "Laporan Cek Bocor",
    ...run.findings.map(
      x => `${x.sev === "bahaya" ? "BAHAYA " : "PERIKSA"}  ${x.path}${x.line ? ":" + x.line : ""}  ${x.name}  ${x.shown}`
    )
  ].join("\n");
}
