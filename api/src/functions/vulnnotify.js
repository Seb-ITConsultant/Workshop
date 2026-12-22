// POST /api/vulnnotify  -> emails each new ACT NOW alert once. Called every 30 minutes by a GitHub Action.
//   Needs header x-alert-key matching the VULN_ALERT_KEY app setting.
// GET /api/vulnalertcfg -> signed-in users: email alert status. POST { test: true } sends a test email.
const { app } = require("@azure/functions");
const crypto = require("crypto");
const LIM = require("../lib/limit.js");
const { runAlerts, sendTest, cfg, qualifying } = require("../lib/alertmail.js");
const { listSent } = require("../lib/store.js");
const { mailReady, recipients } = require("../lib/mail.js");

function safeEq(a, b) { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); }
// Links in emails always point at the public site (the host header behind Azure is an internal name). Override with VULN_SITE_URL if the site moves.
const siteOf = () => String(process.env.VULN_SITE_URL || "https://www.sebit.uk").replace(/\/+$/, "");
function who(req) { try { return String(JSON.parse(Buffer.from(req.headers.get("x-ms-client-principal") || "", "base64").toString("utf8")).userDetails || ""); } catch (e) { return ""; } }
function team(user) { const allow = String(process.env.VULN_TEAM || "").toLowerCase().split(/[,;\s]+/).filter(Boolean); return !allow.length || allow.includes(user.toLowerCase()); }
const mask = (e) => e.replace(/^(.).*(@.*)$/, "$1***$2");

app.http("vulnnotify", {
  methods: ["POST"],
  authLevel: "anonymous",
  handler: async (req) => {
    const key = process.env.VULN_ALERT_KEY || "";
    const given = req.headers.get("x-alert-key") || "";
    if (!key) return { status: 200, jsonBody: { skipped: "VULN_ALERT_KEY is not set yet" } };
    if (!given || !safeEq(key, given)) { const b = LIM.take("ntf:" + LIM.clientIp(req), 5, 5, 1); return { status: b.ok ? 401 : 429, jsonBody: { error: "Missing or wrong alert key" } }; }
    const rl = LIM.take("ntfok", 4, 2, 1);
    if (!rl.ok) return { status: 429, jsonBody: { error: "Too soon, try again in " + rl.retry + " seconds" } };
    try { return { jsonBody: await runAlerts(siteOf(req), 15) }; }
    catch (e) { return { status: 502, jsonBody: { error: String(e.message || e).slice(0, 300) } }; }
  }
});

app.http("vulnalertcfg", {
  methods: ["GET", "POST"],
  authLevel: "anonymous",
  handler: async (req) => {
    const user = who(req);
    if (!user) return { status: 401, jsonBody: { error: "Sign in first" } };
    const to = recipients("VULN_ALERT_TO", "VULN_REPORT_TO");
    try {
      if (req.method === "GET") {
        const c = await cfg();
        let sent = 0; try { sent = Object.values(await listSent()).filter((x) => !x.baseline).length; } catch (e) {}
        let matching = null; try { const q = await qualifying(c); matching = q ? q.length : null; } catch (e) {}
        return { jsonBody: { configured: mailReady() && to.length > 0, keySet: !!process.env.VULN_ALERT_KEY, to: to.map(mask), from: process.env.VULN_MAIL_FROM || "", on: c.on, stackOnly: c.stackOnly, terms: c.terms, baselined: c.baselined, sent, matching }, headers: { "Cache-Control": "no-store" } };
      }
      if (!team(user)) return { status: 403, jsonBody: { error: "Your account is not in the VULN_TEAM list" } };
      const b = await req.json().catch(() => ({}));
      if (b.test) {
        const rl = LIM.take("test:" + user, 3, 1, 1);
        if (!rl.ok) return { status: 429, jsonBody: { error: "Wait " + rl.retry + " seconds before another test" } };
        return { jsonBody: Object.assign({ ok: true }, await sendTest(siteOf(req))) };
      }
      return { status: 400, jsonBody: { error: "Email alert settings are changed in the Azure app settings (VULN_ALERT_VENDORS, VULN_ALERTS_OFF), not on the page" } };
    } catch (e) { return { status: 502, jsonBody: { error: String(e.message || e).slice(0, 300) } }; }
  }
});
