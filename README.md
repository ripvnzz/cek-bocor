# Cek Bocor

Find leaked API keys, tokens, passwords, private keys and `.env` files in your project before you push it to GitHub. Drop a folder into the page and get a report in seconds.

Everything runs in your browser. No file is uploaded anywhere, and the keys it finds are shown masked.

**Try it:** https://ripvnzz.github.io/cek-bocor/

The interface is in Bahasa Indonesia.

## What it catches

- Private keys (RSA, EC, OpenSSH, PGP)
- AI keys: Anthropic, OpenAI, Google (Gemini, Firebase, Maps), Hugging Face
- Cloud and dev tools: AWS, GitHub, npm, Slack, SendGrid, Stripe
- Bots and webhooks: Discord bot tokens and webhooks, Telegram bot tokens, Slack webhooks
- Indonesian payment gateways: Midtrans server keys and Xendit secret keys
- Database URLs with a password inside
- Secret values in `.env` files, plus a warning when `.env` isn't listed in `.gitignore`
- Passwords and secrets written straight into code, and JWTs (marked **Periksa**, meaning worth a look)

It skips `node_modules`, `.git`, virtual environments and other dependency folders, as well as images, binaries and files over 2 MB.

## How to use

1. Open the link above, or download `index.html` and open it in a browser.
2. Drag your project folder in, pick files, or paste code. **Coba dengan proyek contoh** runs it on a made-up project with fake keys.
3. Fix everything marked **Bahaya**: create a new key, revoke the old one, and move secrets into environment variables.

If a key was ever pushed to GitHub, deleting it from the file isn't enough, because it stays in the commit history. Rotate it.

## Limits

Cek Bocor matches known key patterns, so "nothing found" doesn't guarantee a project is clean. It doesn't read git history.

## Add a pattern

Rules live in the `RULES` list near the top of the script in `index.html`. Each one has a name, a regular expression, a severity and a fix. New key formats are welcome as issues or pull requests.

## Bahasa Indonesia

Tarik folder proyekmu ke https://ripvnzz.github.io/cek-bocor/ untuk mencari API key, password, dan file .env yang bocor sebelum di-upload ke GitHub. Semua dicek di browser, tidak ada file yang dikirim.

## License

MIT. See [LICENSE](LICENSE).

Built by Fin with Claude.
