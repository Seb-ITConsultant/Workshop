// GET    /api/vulndone          -> all dealt-with records { CVE: { t, tk, note, by } }
// POST   /api/vulndone          -> body { id, tk, note } marks a CVE dealt with (or updates it)
// DELETE /api/vulndone?id=CVE   -> undo
// Signed-in users only (staticwebapp.config.json). Optional app setting VULN_TEAM: comma separated sign-in emails allowed to use shared notes.
const { app } = require("@azure/functions");
const { listDone, putDone, delDone, listSent } = require("../lib/store.js");

function who(req) {
  try { const p = JSON.parse(Buffer.from(req.headers.get("x-ms-client-principal") || "", "base64").toString("utf8")); return String(p.userDetails || "").slice(0, 120); } catch (e) { return ""; }
}
const CVE = /^(CVE-\d{4}-\d{4,7}|[A-Z0-9][A-Z0-9_.-]{2,60})$/i;

app.http("vulndone", {
  methods: ["GET", "POST", "DELETE"],
  authLevel: "anonymous",
  handler: async (req) => {
    const user = who(req);
    if (!user) return { status: 401, jsonBody: { error: "Sign in to the site first" } };
    const allow = String(process.env.VULN_TEAM || "").toLowerCase().split(/[,;\s]+/).filter(Boolean);
    if (allow.length && !allow.includes(user.toLowerCase())) return { status: 403, jsonBody: { error: "Your account is not in the VULN_TEAM list, so shared notes are read only for you", user, readonly: true, done: req.method === "GET" ? await listDone().catch(() => ({})) : undefined } };
    try {
      if (req.method === "GET") { let sent = {}; try { const all = await listSent(); Object.keys(all).forEach((k) => { if (!all[k].baseline) sent[k] = all[k].t; }); } catch (e) {} return { jsonBody: { done: await listDone(), sent, user }, headers: { "Cache-Control": "no-store" } }; }
      if (req.method === "DELETE") {
        const id = String(req.query.get("id") || "").toUpperCase();
        if (!CVE.test(id)) return { status: 400, jsonBody: { error: "Bad id" } };
        await delDone(id);
        return { status: 204 };
      }
      const b = await req.json().catch(() => ({}));
      const list = Array.isArray(b.items) ? b.items.slice(0, 2000) : [b];
      for (const x of list) {
        const id = String(x.id || "").toUpperCase();
        if (!CVE.test(id)) continue;
        await putDone(id, { t: x.t && !isNaN(new Date(x.t)) ? new Date(x.t).toISOString() : new Date().toISOString(), tk: String(x.tk || "").slice(0, 80), note: String(x.note || "").slice(0, 2000), edited: x.edited && !isNaN(new Date(x.edited)) ? new Date(x.edited).toISOString() : undefined, tier: String(x.tier || "").slice(0, 8), prod: String(x.prod || "").slice(0, 160), by: x.by && list.length > 1 ? String(x.by).slice(0, 120) : user });
      }
      return { jsonBody: { ok: true, done: await listDone() } };
    } catch (e) {
      return { status: 503, jsonBody: { error: "Shared storage unavailable: " + String(e.message || e).slice(0, 160) } };
    }
  }
});
