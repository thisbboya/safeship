import { describe, it, expect } from "vitest";
import { findSecrets, scriptUrls, scan, mask } from "../src/scan";
import { safeTarget } from "../src/index";

const b64 = (o: object) => btoa(JSON.stringify(o)).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
const jwt = (role: string) => `eyJhbGciOiJIUzI1NiJ9.${b64({ role, iss: "supabase" })}.c2lnbmF0dXJlc2lnbmF0dXJl`;
const OPENAI = "sk-proj-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";

describe("findSecrets", () => {
  it("finds server keys and masks them", () => {
    const f = findSecrets(`const k="${OPENAI}"`, "app.js");
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("critical");
    expect(f[0].detail).not.toContain(OPENAI);
  });
  it("flags a Supabase service_role key but not the anon key", () => {
    expect(findSecrets(jwt("service_role"), "x")[0].id).toBe("supabase_service_role");
    expect(findSecrets(jwt("anon"), "x")).toHaveLength(0);
  });
  it("ignores Stripe publishable keys", () => {
    expect(findSecrets("pk_live_51Habcdefghijklmnopqrstuv", "x")).toHaveLength(0);
  });
  it("masks", () => expect(mask("abcdefghijklmnop")).toBe("abcdef…mnop"));
});

describe("scriptUrls", () => {
  it("keeps same-origin scripts only", () => {
    const u = scriptUrls('<script src="/assets/a.js"></script><script src="https://cdn.other.com/b.js"></script>', "https://app.test/");
    expect(u).toEqual(["https://app.test/assets/a.js"]);
  });
});

describe("safeTarget", () => {
  it("blocks private and odd targets", () => {
    for (const bad of ["http://localhost", "http://127.0.0.1", "https://10.0.0.1", "https://x.internal", "https://a.com:8080", "file:///etc/passwd", "https://u:p@a.com"]) expect(safeTarget(bad)).toBeNull();
    expect(safeTarget("myapp.lovable.app")?.toString()).toBe("https://myapp.lovable.app/");
  });
});

describe("scan", () => {
  const site: Record<string, Response | (() => Response)> = {};
  const fakeFetch = async (u: string) => { const r = site[u.split("?")[0]]; return typeof r === "function" ? r() : r ?? new Response("nope", { status: 404 }); };

  it("reports secrets, skips table checks without ownership, and writes a fix prompt", async () => {
    site["https://app.test/"] = () => new Response('<script src="/a.js"></script>', { headers: { "x-frame-options": "DENY" } });
    site["https://app.test/a.js"] = () => new Response(`x("${OPENAI}");y("https://abcdefghijklmnopqrst.supabase.co","${jwt("anon")}")`);
    const r = await scan("https://app.test/", { fetch: fakeFetch as any });
    expect(r.findings.some((f) => f.id === "openai")).toBe(true);
    expect(r.supabase?.ownerVerified).toBe(false);
    expect(r.findings.some((f) => f.id === "rls_open")).toBe(false);
    expect(r.fixPrompt).toContain("OpenAI");
  });

  it("finds readable tables and public buckets when the owner verified", async () => {
    const S = "https://abcdefghijklmnopqrst.supabase.co";
    site[`${S}/rest/v1/`] = () => Response.json({ paths: { "/": {}, "/profiles": {}, "/notes": {} } });
    site[`${S}/rest/v1/profiles`] = () => Response.json([{ id: 1 }]);
    site[`${S}/rest/v1/notes`] = () => Response.json([]);
    site[`${S}/storage/v1/bucket`] = () => Response.json([{ name: "avatars", public: true }, { name: "ids", public: false }]);
    const r = await scan("https://app.test/", { fetch: fakeFetch as any, ownerVerified: true });
    const open = r.findings.filter((f) => f.id === "rls_open").map((f) => f.where);
    expect(open).toEqual(["table profiles"]);
    expect(r.findings.some((f) => f.id === "bucket_public" && f.where.includes("avatars"))).toBe(true);
    expect(JSON.stringify(r)).not.toContain('"id":1');
  });
});
