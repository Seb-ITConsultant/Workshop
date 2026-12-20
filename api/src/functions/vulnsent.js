// GET /api/vulnsent -> which public CVE IDs have been emailed as ACT NOW alerts, and when. Signed-in users only.
// Nothing personal is stored on the site: dealt-with notes stay in each browser.
const { app } = require("@azure/functions");
const { listSent, purgeOldNotes } = require("../lib/store.js");

app.http("vulnsent", {
  methods: ["GET"],
  authLevel: "anonymous",
  handler: async () => {
    purgeOldNotes().catch(() => {});
    let sent = {};
    try { const all = await listSent(); Object.keys(all).forEach((k) => { if (!all[k].baseline) sent[k] = all[k].t; }); } catch (e) {}
    return { jsonBody: { sent }, headers: { "Cache-Control": "no-store" } };
  }
});
