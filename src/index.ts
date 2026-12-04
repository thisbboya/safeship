import { scan } from "./scan";

export interface Env {
  ASSETS: Fetcher;
  SCAN_LIMIT?: { limit(o: { key: string }): Promise<{ success: boolean }> };
  TOKEN_SECRET?: string;
}

const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });

/** Only public web addresses: no IPs, no localhost, no odd ports (stops the scanner being used to reach private networks). */
export function safeTarget(raw: string): URL | null {
  let u: URL;
  try { u = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`); } catch { return null; }
  if (!/^https?:$/.test(u.protocol) || u.port || u.username || u.password) return null;
  const h = u.hostname.toLowerCase();
  if (!h.includes(".") || /^[\d.]+$/.test(h) || h.includes(":") || /(^|\.)(localhost|local|internal|lan|home|arpa)$/.test(h)) return null;
  return u;
}

async function hmac(secret: string, msg: string) {
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const s = new Uint8Array(await crypto.subtle.sign("HMAC", k, new TextEncoder().encode(msg)));
  return "safeship-" + [...s.slice(0, 12)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
export const ownerToken = (secret: string, host: string) => hmac(secret, host.toLowerCase());

/** The owner proves the site is theirs by serving the token at /.well-known/safeship.txt. */
async function isOwner(env: Env, u: URL): Promise<boolean> {
  if (!env.TOKEN_SECRET) return false;
  try {
    const r = await fetch(`${u.origin}/.well-known/safeship.txt`, { redirect: "manual", signal: AbortSignal.timeout(5000) });
    return r.ok && (await r.text()).includes(await ownerToken(env.TOKEN_SECRET, u.hostname));
  } catch { return false; }
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname === "/api/token" && req.method === "GET") {
      const t = safeTarget(url.searchParams.get("url") ?? "");
      if (!t || !env.TOKEN_SECRET) return json({ error: "invalid_url" }, 400);
      return json({ host: t.hostname, file: "/.well-known/safeship.txt", token: await ownerToken(env.TOKEN_SECRET, t.hostname) });
    }
    if (url.pathname === "/api/scan" && req.method === "POST") {
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      if (env.SCAN_LIMIT && !(await env.SCAN_LIMIT.limit({ key: ip })).success) return json({ error: "slow_down", message: "Too many scans. Try again in a minute." }, 429);
      const body = (await req.json().catch(() => ({}))) as { url?: string; deep?: boolean };
      const t = safeTarget(body.url ?? "");
      if (!t) return json({ error: "invalid_url", message: "Enter a public website address, like myapp.lovable.app." }, 400);
      const owner = body.deep ? await isOwner(env, t) : false;
      try {
        const r = await scan(t.toString(), { ownerVerified: owner });
        return json({ ...r, deepRequested: !!body.deep });
      } catch {
        return json({ error: "could_not_load", message: "SafeShip couldn't open that page." }, 422);
      }
    }
    return env.ASSETS.fetch(req);
  },
};
