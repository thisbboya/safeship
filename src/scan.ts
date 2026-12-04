/**
 * SafeShip scanner. Looks at a deployed web app the way an attacker would, but only reads:
 *  1. Secrets shipped in the page and its JavaScript (keys that must never reach a browser).
 *  2. Supabase: is a service_role key exposed? Which tables can the public anon key read?
 *     The table check only runs when the owner has proved the site is theirs (see verify.ts),
 *     and it reports row *presence* only — never the data.
 *  3. Basic hygiene: HTTPS, security headers, source maps left public.
 */

export type Severity = "critical" | "high" | "medium" | "low";
export type Finding = { id: string; severity: Severity; title: string; where: string; detail: string; fix: string };
export type ScanResult = { url: string; scannedAt: string; files: number; findings: Finding[]; supabase?: { url: string; anonKey: boolean; tablesChecked: number; ownerVerified: boolean }; fixPrompt: string };
type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

const MAX_FILES = 25, MAX_BYTES = 4_000_000;

// Each rule: a pattern for a key that should only ever live on a server.
const RULES: { id: string; re: RegExp; severity: Severity; title: string; fix: string }[] = [
  { id: "openai", re: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b/g, severity: "critical", title: "OpenAI API key in the browser", fix: "Revoke the key at platform.openai.com, then call OpenAI from a server function (Supabase Edge Function or Cloudflare Worker) that keeps the key in a secret." },
  { id: "anthropic", re: /\bsk-ant-[A-Za-z0-9_-]{30,}\b/g, severity: "critical", title: "Anthropic API key in the browser", fix: "Revoke it in the Anthropic console and move the call to a server function." },
  { id: "gemini", re: /\bAIza[0-9A-Za-z_-]{35}\b/g, severity: "medium", title: "Google API key in the browser", fix: "If this key is for Gemini or another paid API, revoke it and call the API from a server. If it is a Firebase or Maps key, restrict it to your domain in Google Cloud Console." },
  { id: "stripe", re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g, severity: "critical", title: "Stripe secret key in the browser", fix: "Roll the key in the Stripe dashboard now. Only the publishable key (pk_live_) may be in the browser." },
  { id: "paystack", re: /\bsk_(?:live|test)_[a-f0-9]{30,}\b/g, severity: "critical", title: "Paystack secret key in the browser", fix: "Regenerate the key in Paystack Settings → API Keys. Only pk_ keys may be in the browser." },
  { id: "aws", re: /\bAKIA[0-9A-Z]{16}\b/g, severity: "critical", title: "AWS access key in the browser", fix: "Deactivate the key in AWS IAM and use a server or signed URLs instead." },
  { id: "github", re: /\b(?:ghp|gho|ghs|github_pat)_[A-Za-z0-9_]{30,}\b/g, severity: "critical", title: "GitHub token in the browser", fix: "Revoke it at github.com/settings/tokens." },
  { id: "resend", re: /\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}\b/g, severity: "high", title: "Resend email key in the browser", fix: "Delete the key at resend.com/api-keys; anyone can send email as you with it. Send email from a server." },
  { id: "groq", re: /\bgsk_[A-Za-z0-9]{40,}\b/g, severity: "critical", title: "Groq API key in the browser", fix: "Revoke it in the Groq console and call Groq from a server." },
  { id: "openrouter", re: /\bsk-or-v1-[a-f0-9]{40,}\b/g, severity: "critical", title: "OpenRouter key in the browser", fix: "Revoke it on openrouter.ai and call it from a server." },
  { id: "private_key", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, severity: "critical", title: "Private key in the browser", fix: "Replace this key pair everywhere it is used; a private key must never be shipped." },
];

const JWT = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
const SUPA_URL = /https:\/\/([a-z0-9]{20})\.supabase\.co/g;

export const mask = (s: string) => (s.length <= 12 ? "•".repeat(s.length) : `${s.slice(0, 6)}…${s.slice(-4)}`);

function jwtRole(t: string): string | null {
  try {
    const p = t.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(atob(p + "=".repeat((4 - (p.length % 4)) % 4))).role ?? null;
  } catch { return null; }
}

/** Finds secrets in one file's text. Pure, so it is easy to test. */
export function findSecrets(text: string, where: string): Finding[] {
  const out: Finding[] = [];
  const seen = new Set<string>();
  for (const r of RULES) for (const m of text.matchAll(r.re)) {
    if (seen.has(m[0])) continue; seen.add(m[0]);
    out.push({ id: r.id, severity: r.severity, title: r.title, where, detail: `Found ${mask(m[0])}`, fix: r.fix });
  }
  for (const m of text.matchAll(JWT)) {
    if (seen.has(m[0])) continue; seen.add(m[0]);
    if (jwtRole(m[0]) === "service_role")
      out.push({ id: "supabase_service_role", severity: "critical", where, title: "Supabase service_role key in the browser", detail: `Found ${mask(m[0])}. This key ignores every Row Level Security rule: anyone can read, change or delete all your data.`, fix: "In Supabase → Project Settings → API, roll the JWT secret / service_role key now. Use only the anon key in the browser, and put service_role code in an Edge Function." });
  }
  return out;
}

export function scriptUrls(html: string, base: string): string[] {
  const urls = new Set<string>();
  for (const m of html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)) urls.add(m[1]);
  for (const m of html.matchAll(/<link[^>]+href=["']([^"']+\.m?js)["']/gi)) urls.add(m[1]);
  const origin = new URL(base).origin;
  return [...urls].map((u) => { try { return new URL(u, base).toString(); } catch { return ""; } })
    .filter((u) => u && new URL(u).origin === origin).slice(0, MAX_FILES);
}

async function getText(f: Fetch, url: string): Promise<{ text: string; res: Response } | null> {
  try {
    const res = await f(url, { redirect: "follow", headers: { "user-agent": "SafeShip/1.0 (+https://github.com/thisbboya/safeship)" }, signal: AbortSignal.timeout(10_000) });
    if (!res.ok) return null;
    const buf = await res.arrayBuffer();
    return { text: new TextDecoder().decode(buf.slice(0, MAX_BYTES)), res };
  } catch { return null; }
}

/** Which tables does the anon key let anyone read? Reports presence of rows only. */
export async function probeSupabase(f: Fetch, projectUrl: string, anon: string): Promise<{ readable: string[]; checked: number; buckets: string[] }> {
  const h = { apikey: anon, Authorization: `Bearer ${anon}` };
  const readable: string[] = []; let checked = 0; const buckets: string[] = [];
  try {
    const spec = await (await f(`${projectUrl}/rest/v1/`, { headers: { ...h, Accept: "application/openapi+json" } })).json() as any;
    const tables = Object.keys(spec?.paths ?? {}).map((p) => p.replace(/^\//, "")).filter((t) => t && !t.startsWith("rpc/")).slice(0, 40);
    for (const t of tables) {
      checked++;
      const r = await f(`${projectUrl}/rest/v1/${encodeURIComponent(t)}?select=*&limit=1`, { headers: { ...h, Range: "0-0" } });
      if (r.ok) { const rows = await r.json().catch(() => []) as unknown[]; if (Array.isArray(rows) && rows.length) readable.push(t); }
    }
  } catch { /* not reachable: nothing to report */ }
  try {
    const b = await f(`${projectUrl}/storage/v1/bucket`, { headers: h });
    if (b.ok) for (const x of (await b.json()) as any[]) if (x?.public) buckets.push(String(x.name));
  } catch { /* ignore */ }
  return { readable, checked, buckets };
}

export function fixPrompt(r: Pick<ScanResult, "url" | "findings">): string {
  const lines = r.findings.filter((x) => x.severity !== "low").map((x, i) => `${i + 1}. ${x.title} (${x.where}). ${x.fix}`);
  if (!lines.length) return "";
  return `My app at ${r.url} has these security problems found by SafeShip. Fix each one without breaking features, explain what you changed, and never put secret keys in frontend code:\n${lines.join("\n")}\nFor every Supabase table, make sure Row Level Security is ON and each policy checks auth.uid() so users can only read their own rows.`;
}

export async function scan(target: string, opts: { fetch?: Fetch; ownerVerified?: boolean } = {}): Promise<ScanResult> {
  const f = opts.fetch ?? ((u, i) => fetch(u, i));
  const url = new URL(target).toString();
  const findings: Finding[] = [];
  const page = await getText(f, url);
  if (!page) throw new Error("could_not_load");
  const files: { where: string; text: string }[] = [{ where: "page HTML", text: page.text }];
  for (const s of scriptUrls(page.text, url)) {
    const js = await getText(f, s);
    if (js) files.push({ where: new URL(s).pathname, text: js.text });
    if (js && /\/\/# sourceMappingURL=(?!data:)/.test(js.text.slice(-300))) {
      const map = await getText(f, s + ".map").catch(() => null);
      if (map) findings.push({ id: "sourcemap", severity: "low", where: new URL(s).pathname + ".map", title: "Source maps are public", detail: "Anyone can read your original source code, comments included.", fix: "Turn off production source maps (Vite: build.sourcemap = false) or block *.map on your host." });
    }
  }
  for (const x of files) findings.push(...findSecrets(x.text, x.where));

  // Headers
  const hd = page.res.headers;
  if (!url.startsWith("https://")) findings.push({ id: "https", severity: "high", where: url, title: "Site is not on HTTPS", detail: "Logins and data travel in plain text.", fix: "Serve the site over HTTPS only." });
  if (!hd.get("content-security-policy")) findings.push({ id: "csp", severity: "low", where: "response headers", title: "No Content-Security-Policy", detail: "A CSP limits the damage of an XSS bug.", fix: "Add a Content-Security-Policy header that only allows your own scripts." });
  if (!hd.get("x-frame-options") && !/frame-ancestors/.test(hd.get("content-security-policy") ?? "")) findings.push({ id: "frame", severity: "low", where: "response headers", title: "Page can be framed by other sites", detail: "Allows clickjacking.", fix: "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'." });

  // Supabase
  const all = files.map((x) => x.text).join("\n");
  const supa = [...all.matchAll(SUPA_URL)][0]?.[0];
  const anon = [...all.matchAll(JWT)].map((m) => m[0]).find((t) => jwtRole(t) === "anon");
  let supabase: ScanResult["supabase"];
  if (supa) {
    supabase = { url: supa, anonKey: !!anon, tablesChecked: 0, ownerVerified: !!opts.ownerVerified };
    if (anon && opts.ownerVerified) {
      const p = await probeSupabase(f, supa, anon);
      supabase.tablesChecked = p.checked;
      for (const t of p.readable) findings.push({ id: "rls_open", severity: "critical", where: `table ${t}`, title: `Anyone can read the "${t}" table`, detail: "Using only the public anon key from your site, SafeShip could read rows from this table. Data was not saved or shown.", fix: `Enable Row Level Security on "${t}" and add a policy like: using (auth.uid() = user_id). If the table is meant to be public, ignore this.` });
      for (const b of p.buckets) findings.push({ id: "bucket_public", severity: "medium", where: `storage bucket ${b}`, title: `Storage bucket "${b}" is public`, detail: "Every file in it can be downloaded by anyone with the link.", fix: `If "${b}" holds private files (IDs, photos, documents), make it private and use signed URLs.` });
    }
  }
  const order: Severity[] = ["critical", "high", "medium", "low"];
  findings.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
  const result = { url, scannedAt: new Date().toISOString(), files: files.length, findings, supabase, fixPrompt: "" };
  result.fixPrompt = fixPrompt(result);
  return result;
}
