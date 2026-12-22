// POST /api/vulnsend { to, subject, text } -> sends "Email details" straight from the site through Azure Communication Services.
// Signed-in users only (route role "authenticated"), and only to allowed addresses so the site can't be used to email anyone:
//   the signed-in user's own email, VULN_SEND_ALLOW (comma separated addresses or @domain entries) and VULN_ALERT_TO are the only recipients accepted.
//   With no "to", it sends to the signed-in user's own email.
// Nothing is stored: the text is formatted and sent, then forgotten.
const { app } = require("@azure/functions");
const LIM = require("../lib/limit.js");
const { mailReady, sendMail } = require("../lib/mail.js");

const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;" }[c]));
function who(req) { try { return JSON.parse(Buffer.from(req.headers.get("x-ms-client-principal") || "", "base64").toString("utf8")) || null; } catch (e) { return null; } }
function team(user) { const allow = String(process.env.VULN_TEAM || "").toLowerCase().split(/[,;\s]+/).filter(Boolean); return !allow.length || allow.includes(String(user || "").toLowerCase()); }
function allowList() {
  return String((process.env.VULN_SEND_ALLOW || "") + "," + (process.env.VULN_ALERT_TO || "")).toLowerCase().split(/[,;\s]+/).filter((x) => /@/.test(x));
}
function allowed(addr, list) { const a = addr.toLowerCase(); return list.some((x) => x === a || (x.startsWith("@") && a.endsWith(x))); }

// Turns the plain "Email details" text into a tidy HTML email: headings, lists, links.
function linkify(t) { return esc(t).replace(/https?:\/\/[^\s<]+/g, (u) => `<a href="${u}" style="color:#0f766e">${u.length > 70 ? u.slice(0, 67) + "&hellip;" : u}</a>`); }
function toHtml(subject, text, site) {
  const lines = String(text).replace(/\r/g, "").split("\n");
  const out = []; let list = null;
  const close = () => { if (list) { out.push(list === "ol" ? "</ol>" : "</ul>"); list = null; } };
  lines.forEach((ln, i) => {
    const t = ln.trim();
    if (!t) { close(); return; }
    if (/^-{6,}$/.test(t)) { close(); out.push(`<hr style="border:0;border-top:1px solid #e5e7eb;margin:14px 0">`); return; }
    if (i === 0) { out.push(`<div style="font-size:19px;font-weight:700;margin-bottom:2px">${linkify(t)}</div>`); return; }
    if (/^[A-Z0-9][A-Z0-9 ()&,'/.-]{2,}$/.test(t) && /[A-Z]{3}/.test(t)) { close(); out.push(`<h3 style="margin:18px 0 6px;font-size:13px;letter-spacing:.04em;color:#6b7280">${esc(t)}</h3>`); return; }
    let m = t.match(/^-\s+(.*)$/);
    if (m) { if (list !== "ul") { close(); out.push(`<ul style="margin:0;padding-left:20px">`); list = "ul"; } out.push(`<li style="margin:3px 0">${linkify(m[1])}</li>`); return; }
    m = t.match(/^\d+\.\s+(.*)$/);
    if (m) { if (list !== "ol") { close(); out.push(`<ol style="margin:0;padding-left:20px">`); list = "ol"; } out.push(`<li style="margin:3px 0">${linkify(m[1])}</li>`); return; }
    close(); out.push(`<p style="margin:4px 0">${linkify(t)}</p>`);
  });
  close();
  return `<!DOCTYPE html><html><body style="margin:0;background:#f3f4f6;font-family:Segoe UI,Arial,sans-serif;color:#111827;font-size:15px;line-height:1.5"><div style="max-width:700px;margin:0 auto;padding:16px"><div style="background:#fff;border-radius:12px;padding:20px 22px;border-top:5px solid ${/ACT NOW/.test(subject) ? "#dc2626" : "#0d9488"}">${out.join("\n")}
<p style="margin:22px 0 0"><a href="${esc(site)}/vuln-alerts.html" style="background:#0d9488;color:#fff;padding:10px 16px;border-radius:8px;text-decoration:none;font-weight:600">Open Vulnerability Alerts</a></p></div>
<p style="color:#9ca3af;font-size:12px;text-align:center">Sent from Vulnerability Alerts using Email details.</p></div></body></html>`;
}

app.http("vulnsend", {
  methods: ["GET", "POST"],
  authLevel: "anonymous",
  handler: async (req) => {
    const p = who(req);
    if (!p) return { status: 401, jsonBody: { error: "Sign in first" } };
    if (!team(p.userDetails)) return { status: 403, jsonBody: { error: "Your account is not allowed to send" } };
    const me = /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(String(p.userDetails || "")) ? String(p.userDetails).toLowerCase() : "";
    const list = allowList().concat(me ? [me] : []);
    if (req.method === "GET") return { jsonBody: { ready: mailReady(), me } };
    if (!mailReady()) return { status: 503, jsonBody: { error: "Email sending is not set up in Azure yet" } };
    const rl = LIM.take("send:" + String(p.userId || p.userDetails), 30, 0.5, 1);
    if (!rl.ok) return { status: 429, jsonBody: { error: "Too many emails, try again in " + Math.ceil(rl.retry / 60) + " minutes" } };
    let b = {}; try { b = await req.json(); } catch (e) {}
    let to = String(b.to || "").split(/[,;\s]+/).filter(Boolean);
    if (!to.length && me) to = [me];
    const subject = String(b.subject || "").replace(/[\r\n]+/g, " ").slice(0, 200);
    const text = String(b.text || "").slice(0, 30000);
    if (!to.length || to.length > 3 || !to.every((x) => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(x))) return { status: 400, jsonBody: { error: "Enter up to 3 valid email addresses" } };
    const bad = to.filter((x) => !allowed(x, list));
    if (bad.length) return { status: 403, jsonBody: { error: bad.join(", ") + " is not on the allowed list. You can send to your own sign-in email" + (me ? " (" + me + ")" : "") + ", or add the address to VULN_SEND_ALLOW in Azure." } };
    if (!subject || !text) return { status: 400, jsonBody: { error: "Nothing to send" } };
    const site = String(process.env.VULN_SITE_URL || "https://www.sebit.uk").replace(/\/+$/, "");
    try {
      await sendMail(to, subject, toHtml(subject, text, site), text);
      return { jsonBody: { sent: true, to } };
    } catch (e) {
      return { status: 502, jsonBody: { error: String(e.message || e).slice(0, 300) } };
    }
  }
});
module.exports = { toHtml };
