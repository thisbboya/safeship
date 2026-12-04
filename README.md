# safeship

Paste a link to your app and it tells you if you've leaked API keys or left your Supabase tables open.

https://safeship.safeship.workers.dev

I built this after seeing how many Lovable/Bolt apps ship with a service_role key in the JS bundle, or with RLS turned off (see CVE-2025-48757). gitleaks and TruffleHog scan your repo. This looks at the deployed site, which is what everyone else can actually see.

## What it looks for

- secret keys in the page or its JS: OpenAI, Anthropic, Groq, OpenRouter, Google, Stripe, Paystack, AWS, GitHub, Resend, private keys
- a Supabase `service_role` key in the frontend (it skips RLS)
- Supabase tables and storage buckets anyone can read with your anon key (only after you prove the site is yours, see below)
- the basics: HTTPS, CSP, clickjacking headers, public source maps

Each finding has a short explanation and a prompt you can paste into Lovable, Bolt, Cursor etc. to fix it.

## What it doesn't do

It only reads. Nothing gets written or deleted. For open tables it tells you rows are readable but never shows the rows, and any key it finds is masked.

The table check needs a token at `/.well-known/safeship.txt` on your site, so you can't use it to poke at someone else's database. It also won't scan IPs, localhost or odd ports, and there's a limit of 10 scans a minute.

## Run it yourself

Runs on the Cloudflare Workers free plan. No database.

```
npm install
npx wrangler secret put TOKEN_SECRET   # any long random string
npx wrangler deploy
```

Dev:

```
npm test
npx wrangler dev
```

## License

MIT
