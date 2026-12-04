# SafeShip

**Is your vibe-coded app leaking?** Paste a link. SafeShip finds the mistakes AI app builders make most, and gives you a prompt to fix them.

Live: https://safeship.sadickabbeyquaye.workers.dev

## What it checks
- **Secret keys shipped to the browser:** OpenAI, Anthropic, Groq, OpenRouter, Google, Stripe and Paystack secret keys, AWS, GitHub, Resend, private keys.
- **Supabase `service_role` key in the frontend.** This key ignores Row Level Security.
- **Open Supabase tables and public buckets:** tables anyone can read with your public anon key. Runs only after you prove the site is yours.
- **Hygiene:** HTTPS, Content-Security-Policy, clickjacking protection, public source maps.

Every result comes with a plain-English fix and a **"Fix it with AI"** prompt for Lovable, Bolt, v0, Cursor or Claude Code.

## Why
- **CVE-2025-48757:** many Lovable apps shipped Supabase tables without working Row Level Security.
- **Escape.tech:** scans of thousands of vibe-coded apps found hundreds of leaked secrets.
- **Existing scanners:** tools like gitleaks and TruffleHog check repositories. SafeShip checks the app people actually use.

## Safe by design
- **Read-only.** It never writes, deletes or changes anything.
- **Proof of ownership for database checks.** You publish a signed token at `/.well-known/safeship.txt`.
- **Counts only.** For open tables it reports that rows are readable, never the rows. Found keys are masked.
- **No private networks.** IPs, localhost and custom ports are refused. Scans are limited to 10 a minute per person.

## Run your own (free)
```
npm install
npx wrangler secret put TOKEN_SECRET   # any long random string
npx wrangler deploy
```
It runs on the Cloudflare Workers free plan. There is no database.

## Develop
```
npm test
npx wrangler dev
```

## License
MIT
