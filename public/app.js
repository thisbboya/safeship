const $ = (s) => document.querySelector(s);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const form = $("#f"), input = $("#u"), go = $("#go"), deep = $("#deep"), own = $("#own"), out = $("#out");

deep.addEventListener("change", async () => {
  own.hidden = !deep.checked;
  if (!deep.checked) return;
  if (!input.value.trim()) { own.textContent = "Enter your app's address first."; return; }
  own.textContent = "Getting your file…";
  const r = await fetch(`/api/token?url=${encodeURIComponent(input.value.trim())}`).then((x) => x.json()).catch(() => ({}));
  own.innerHTML = r.token
    ? `To prove <b>${esc(r.host)}</b> is yours, publish a file at <code>${esc(r.file)}</code> containing:<br><code>${esc(r.token)}</code><br>In Lovable/Vite, put it in <code>public/.well-known/safeship.txt</code> and redeploy. Then press Scan.`
    : "That address doesn't look right.";
});
input.addEventListener("change", () => { if (deep.checked) deep.dispatchEvent(new Event("change")); });

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  go.disabled = true; go.innerHTML = '<span class="spin"></span> Scanning';
  out.hidden = false; out.innerHTML = '<div class="card">Reading your page and its JavaScript…</div>';
  try {
    const res = await fetch("/api/scan", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url: input.value.trim(), deep: deep.checked }) });
    const r = await res.json();
    if (!res.ok) throw new Error(r.message || "Scan failed.");
    render(r);
  } catch (err) {
    out.innerHTML = `<div class="card err"><b>Couldn't scan.</b> ${esc(err.message)}</div>`;
  } finally { go.disabled = false; go.textContent = "Scan"; }
});

function render(r) {
  const n = (s) => r.findings.filter((f) => f.severity === s).length;
  const tiles = [["critical", n("critical"), "Critical"], ["high", n("high"), "High"], ["medium", n("medium"), "Medium"], ["ok", r.files, "Files checked"]]
    .map(([c, v, l]) => `<div class="tile ${c}"><b>${v}</b><span>${l}</span></div>`).join("");
  let supa = "";
  if (r.supabase) {
    supa = !r.supabase.ownerVerified
      ? `<div class="card"><b>Supabase found.</b> ${r.deepRequested ? "We couldn't find your ownership file yet, so tables were not checked." : "Tick “It's my app” to check which tables anyone can read."}</div>`
      : `<div class="card"><b>Supabase checked.</b> ${r.supabase.tablesChecked} tables tested with your public key.</div>`;
  }
  const items = r.findings.length
    ? r.findings.map((f) => `<article class="finding ${f.severity}"><h3>${esc(f.title)} <span class="badge ${f.severity}">${f.severity}</span></h3>
        <div class="where">${esc(f.where)}</div><p>${esc(f.detail)}</p><div class="fix"><b>Fix:</b> ${esc(f.fix)}</div></article>`).join("")
    : `<div class="card allclear"><b>No leaks found.</b> Nothing secret in the ${r.files} files we read.</div>`;
  const prompt = r.fixPrompt
    ? `<div class="card"><div class="head"><h2>Fix it with AI</h2><button class="btn small" id="copy" type="button">Copy prompt</button></div>
        <p class="hint">Paste this into Lovable, Cursor, Bolt or Claude Code.</p><pre class="prompt" id="p">${esc(r.fixPrompt)}</pre></div>` : "";
  out.innerHTML = `<div class="head"><h2>Results for ${esc(new URL(r.url).hostname)}</h2></div><div class="summary">${tiles}</div>${supa}${items}${prompt}`;
  $("#copy")?.addEventListener("click", async (e) => { await navigator.clipboard.writeText(r.fixPrompt); e.target.textContent = "Copied"; });
}
