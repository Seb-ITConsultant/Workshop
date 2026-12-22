// POST /api/vulnreport          -> builds the weekly vulnerability report and emails it (called by the weekly GitHub Action)
// GET  /api/vulnreport?preview=1 -> returns the report as HTML without sending
// Both need header x-report-key matching VULN_REPORT_KEY, or VULN_ALERT_KEY if that is not set.
// App settings: VULN_REPORT_KEY, ACS_CONNECTION (Azure Communication Services connection string),
//   VULN_MAIL_FROM (verified sender), VULN_REPORT_TO (optional, falls back to VULN_ALERT_TO)
const { app } = require("@azure/functions");
const crypto = require("crypto");
const { getAlerts, latestMonth, dLocal } = require("./apiv1.js");
const { getMsrc, loadFeeds } = require("./vulnfeeds.js");
const { getHealth } = require("../lib/store.js");
const LIM = require("../lib/limit.js");

const DAY = 86400000;
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;" }[c]));
const LINUX_V = /^(linux|canonical|ubuntu|debian|redhat|red_hat|suse|opensuse|fedoraproject|fedora|centos|rockylinux|almalinux|gentoo|archlinux|oracle_linux|kernel)$/;
function isLinux(a) {
  if (/^In the Linux kernel/i.test(a.description || "")) return true;
  const ps = a.products || [];
  return ps.length > 0 && ps.every((p) => LINUX_V.test(String(p.vendor || "").toLowerCase()) || /linux_kernel|^linux$|enterprise_linux|ubuntu_linux|debian_linux/.test(String(p.product || "").toLowerCase()));
}
function safeEq(a, b) { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); }

async function buildReport(site) {
  const w = await getAlerts(7);
  if (!w) throw new Error("Alert data is still building, try again in a minute");
  const since = Date.now() - 7 * DAY;
  const isNew = (a) => new Date(a.published).getTime() >= since || (a.known_exploited && new Date(a.known_exploited.date_added).getTime() >= since);
  const dueMs = (a) => a.known_exploited && a.known_exploited.due_date ? new Date(a.known_exploited.due_date).getTime() : Infinity;
  const act = w.items.filter((a) => a.tier === "act" && !isLinux(a)).sort((a, b) => (dueMs(a) - dueMs(b)) || ((b.cvss && b.cvss.score || 0) - (a.cvss && a.cvss.score || 0)));
  const overdue = act.filter((a) => a.overdue);
  const dueSoon = act.filter((a) => !a.overdue && a.sla_days_left !== null && a.sla_days_left <= 7);
  const fresh = act.filter(isNew);
  let pt = null; try { const m = latestMonth(); const d = await getMsrc(m); pt = { m, ex: d.rows.filter((r) => r.ex) }; } catch (e) {}
  let feeds = null; try { feeds = await loadFeeds(); } catch (e) {}
  const names = (feeds && feeds.names) || {};
  let health = {}; try { health = await getHealth(); } catch (e) {}
  const badSrc = Object.keys(health).map((k) => health[k]).filter((h) => h.failSince && Date.now() - h.failSince > DAY);

  const byVendor = new Map();
  act.forEach((a) => { const v = (a.products && a.products[0] && a.products[0].vendor) || a.product.split(" ")[0] || "Other"; const k = String(v).replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase()); if (!byVendor.has(k)) byVendor.set(k, []); byVendor.get(k).push(a); });
  const vendors = Array.from(byVendor.entries()).sort((x, y) => (y[1].some((a) => a.overdue) - x[1].some((a) => a.overdue)) || (y[1].length - x[1].length) || x[0].localeCompare(y[0]));

  const pill = (t, bg, fg) => `<span style="display:inline-block;background:${bg};color:${fg};border-radius:6px;padding:1px 6px;font-size:11px;font-weight:700;margin-left:4px">${esc(t)}</span>`;
  const status = (a) => a.overdue ? pill("OVERDUE " + -a.sla_days_left + "D", "#fee2e2", "#b91c1c") : a.sla_days_left !== null && a.sla_days_left <= 7 ? pill("DUE " + dLocal(a.known_exploited.due_date), "#fef3c7", "#92400e") : a.known_exploited && a.known_exploited.due_date ? pill("Due " + dLocal(a.known_exploited.due_date), "#f3f4f6", "#374151") : "";
  const row = (a) => `<tr><td style="padding:8px 0;border-bottom:1px solid #e5e7eb;vertical-align:top"><a href="${esc(a.nvd_url)}" style="color:#0f766e;font-family:Consolas,monospace;font-weight:600;text-decoration:none">${esc(a.cve)}</a>${names[a.cve] ? pill(names[a.cve], "#0d9488", "#fff") : ""}${isNew(a) ? pill("NEW", "#dbeafe", "#1e40af") : ""}${status(a)}<div style="font-size:14px;margin-top:2px">${esc(a.product)}${a.cvss && a.cvss.score != null ? ` <span style="color:#6b7280">&middot; CVSS ${esc(a.cvss.score)}</span>` : ""}</div><div style="color:#6b7280;font-size:13px;margin-top:2px">${esc(String(a.description || "").slice(0, 170))}${String(a.description || "").length > 170 ? "&hellip;" : ""}</div></td></tr>`;
  const tile = (n, label, c) => `<td style="padding:10px 12px;border:1px solid #e5e7eb;border-top:4px solid ${c};border-radius:8px;width:25%;vertical-align:top"><div style="font-size:26px;font-weight:700;color:${c}">${n}</div><div style="color:#6b7280;font-size:12px">${esc(label)}</div></td>`;
  const range = dLocal(new Date(since).toISOString()) + " to " + dLocal(new Date().toISOString());

  const html = `<!DOCTYPE html><html><body style="margin:0;background:#f3f4f6;font-family:Segoe UI,Arial,sans-serif;color:#111827;font-size:15px;line-height:1.45">
<div style="max-width:700px;margin:0 auto;padding:16px"><div style="background:#fff;border-radius:12px;padding:20px 22px">
<div style="color:#dc2626;font-weight:700;font-size:13px">WEEKLY SUMMARY</div><h2 style="margin:2px 0 4px;font-size:22px">ACT NOW vulnerabilities</h2>
<div style="color:#6b7280;font-size:13px">${esc(range)}. Everything currently rated ACT NOW (known exploited, or critical and likely to be exploited). Linux kernel and distro alerts left out.</div>
<table style="border-spacing:6px;margin:14px -6px;width:calc(100% + 12px)"><tr>${tile(act.length, "Act now in total", "#dc2626")}${tile(fresh.length, "New this week", "#2563eb")}${tile(overdue.length, "Past CISA fix date", "#b91c1c")}${tile(dueSoon.length, "Fix due in 7 days", "#d97706")}</tr></table>
${badSrc.length ? `<p style="background:#fff7ed;border-left:4px solid #ea580c;padding:8px 12px;margin:8px 0;font-size:14px">Sources failing for over a day: ${esc(badSrc.map((h) => h.name).join(", "))}. Some alerts may be missing.</p>` : ""}
${pt && pt.ex.length ? `<div style="background:#fef2f2;border-radius:8px;padding:10px 12px;margin:8px 0;font-size:14px"><b>Microsoft ${esc(pt.m)}:</b> ${pt.ex.length} exploited, ${pt.ex.map((r) => esc(r.id) + (names[r.id] ? " (" + esc(names[r.id]) + ")" : "")).join(", ")}. See the Microsoft tab for the updates.</div>` : ""}
${act.length ? vendors.map(([v, list]) => `<h3 style="margin:20px 0 2px;font-size:16px">${esc(v)} <span style="color:#6b7280;font-weight:400;font-size:14px">${list.length}</span></h3><table style="border-collapse:collapse;width:100%">${list.slice(0, 15).map(row).join("")}</table>${list.length > 15 ? `<p style="color:#6b7280;font-size:13px">+${list.length - 15} more on the site.</p>` : ""}`).join("") : `<p style="color:#6b7280">Nothing rated ACT NOW right now.</p>`}
<p style="margin:24px 0 0"><a href="${esc(site)}/vuln-alerts.html#all-vendors" style="background:#0d9488;color:#fff;padding:10px 16px;border-radius:8px;text-decoration:none;font-weight:600">Open Vulnerability Alerts</a></p>
</div><p style="color:#9ca3af;font-size:12px;text-align:center">Sent every Wednesday morning, after Microsoft Patch Tuesday. Sources: CISA KEV, NIST NVD, FIRST EPSS, Microsoft MSRC.</p></div></body></html>`;
  const subject = "Weekly ACT NOW summary: " + act.length + " to action" + (fresh.length ? ", " + fresh.length + " new" : "") + (overdue.length ? ", " + overdue.length + " overdue" : "");
  const T = [subject, range, "----------------------------------------", "", "AT A GLANCE", "- Act now in total: " + act.length, "- New this week: " + fresh.length, "- Past CISA fix date: " + overdue.length, "- Fix due in 7 days: " + dueSoon.length];
  if (pt && pt.ex.length) T.push("", "MICROSOFT " + pt.m, "- " + pt.ex.length + " exploited: " + pt.ex.map((r) => r.id).join(", "));
  vendors.forEach(([v, list]) => { T.push("", v.toUpperCase() + " (" + list.length + ")"); list.slice(0, 15).forEach((a) => T.push("- " + a.cve + (names[a.cve] ? " \"" + names[a.cve] + "\"" : "") + ": " + a.product + (a.overdue ? " (OVERDUE)" : a.known_exploited && a.known_exploited.due_date ? " (fix by " + dLocal(a.known_exploited.due_date) + ")" : "") + (isNew(a) ? " NEW" : ""))); });
  T.push("", "----------------------------------------", site + "/vuln-alerts.html#all-vendors");
  return { subject, html, text: T.join("\n") };
}

async function sendReport(rep) {
  const { recipients, sendMail } = require("../lib/mail.js");
  const to = recipients("VULN_REPORT_TO", "VULN_ALERT_TO");
  const id = await sendMail(to, rep.subject, rep.html, rep.text);
  return { id, to };
}

app.http("vulnreport", {
  methods: ["GET", "POST"],
  authLevel: "anonymous",
  handler: async (req) => {
    const key = process.env.VULN_REPORT_KEY || process.env.VULN_ALERT_KEY || "";
    const given = req.headers.get("x-report-key") || req.query.get("key") || "";
    if (!key || !given || !safeEq(key, given)) {
      const bad = LIM.take("rep:" + LIM.clientIp(req), 5, 5, 1);
      return { status: bad.ok ? 401 : 429, jsonBody: { error: key ? "Missing or wrong report key" : "Set the VULN_ALERT_KEY app setting first" } };
    }
    const rl = LIM.take("repok", 6, 2, 1);
    if (!rl.ok) return { status: 429, jsonBody: { error: "Slow down, try again in " + rl.retry + " seconds" } };
    const site = String(process.env.VULN_SITE_URL || "https://www.sebit.uk").replace(/\/+$/, "");
    try {
      const rep = await buildReport(site);
      if (req.method === "GET") return { body: rep.html, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } };
      const r = await sendReport(rep);
      return { jsonBody: Object.assign({ sent: true, subject: rep.subject }, r) };
    } catch (e) {
      return { status: 502, jsonBody: { error: String(e.message || e).slice(0, 300) } };
    }
  }
});
module.exports = { buildReport };
