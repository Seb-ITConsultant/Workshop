// POST /api/vulnreport          -> builds the weekly vulnerability report and emails it (called by the weekly GitHub Action)
// GET  /api/vulnreport?preview=1 -> returns the report as HTML without sending
// Both need header x-report-key matching the VULN_REPORT_KEY app setting.
// App settings: VULN_REPORT_KEY, ACS_CONNECTION (Azure Communication Services connection string),
//   VULN_MAIL_FROM (verified sender, e.g. DoNotReply@xxxx.azurecomm.net), VULN_REPORT_TO (comma separated recipients)
const { app } = require("@azure/functions");
const crypto = require("crypto");
const { getAlerts, latestMonth, dLocal } = require("./apiv1.js");
const { getMsrc, loadFeeds } = require("./vulnfeeds.js");
const { listDone, getHealth } = require("../lib/store.js");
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
  const done = await listDone().catch(() => ({}));
  const all = w.items.filter((a) => !isLinux(a));
  const since = Date.now() - 7 * DAY;
  const recent = (a) => new Date(a.published).getTime() >= since || (a.known_exploited && new Date(a.known_exploited.date_added).getTime() >= since);
  const openAct = all.filter((a) => a.tier === "act" && !done[a.cve]);
  const overdue = all.filter((a) => a.overdue && !done[a.cve]);
  const dueSoon = all.filter((a) => !a.overdue && a.sla_days_left !== null && a.sla_days_left <= 7 && !done[a.cve]);
  const newHigh = all.filter((a) => a.tier === "high" && recent(a) && !done[a.cve]);
  const dealt = Object.keys(done).map((id) => Object.assign({ id }, done[id])).filter((d) => new Date(d.edited || d.t).getTime() >= since).sort((a, b) => String(b.t).localeCompare(String(a.t)));
  let pt = null; try { const m = latestMonth(); const d = await getMsrc(m); pt = { m, total: d.rows.length, ex: d.rows.filter((r) => r.ex), crit: d.rows.filter((r) => r.sev === "Critical").length }; } catch (e) {}
  let feeds = null; try { feeds = await loadFeeds(); } catch (e) {}
  const names = (feeds && feeds.names) || {};
  const ids = new Set(w.items.map((a) => a.cve));
  const early = feeds ? feeds.items.filter((i) => (!i.cves.length || !i.cves.every((c) => ids.has(c))) && i.date && new Date(i.date).getTime() >= since) : [];
  let health = {}; try { health = await getHealth(); } catch (e) {}
  const badSrc = Object.keys(health).map((k) => health[k]).filter((h) => h.failSince && Date.now() - h.failSince > DAY);

  const nm = (id) => names[id] ? ` <b style="background:#0d9488;color:#fff;border-radius:9px;padding:1px 7px;font-size:12px">${esc(names[id])}</b>` : "";
  const row = (a, extra) => `<tr><td style="padding:6px 8px;border-bottom:1px solid #e5e7eb;white-space:nowrap"><a href="${esc(site)}/vuln-alerts.html" style="color:#0d9488;font-family:monospace">${esc(a.cve)}</a>${nm(a.cve)}</td><td style="padding:6px 8px;border-bottom:1px solid #e5e7eb">${esc(a.product)}<div style="color:#6b7280;font-size:12px">${esc(String(a.description || "").slice(0, 160))}</div></td><td style="padding:6px 8px;border-bottom:1px solid #e5e7eb;white-space:nowrap;font-size:13px">${extra(a)}</td></tr>`;
  const table = (title, colour, list, extra, empty) => `<h3 style="margin:22px 0 6px;color:${colour};font-size:16px">${esc(title)} (${list.length})</h3>` + (list.length ? `<table style="border-collapse:collapse;width:100%;font-size:14px">${list.slice(0, 40).map((a) => row(a, extra)).join("")}</table>${list.length > 40 ? `<p style="color:#6b7280">+${list.length - 40} more on the site.</p>` : ""}` : `<p style="color:#6b7280;margin:0">${esc(empty)}</p>`);
  const dueTxt = (a) => a.known_exploited && a.known_exploited.due_date ? (a.overdue ? `<b style="color:#dc2626">Overdue ${-a.sla_days_left}d</b>` : `Due ${esc(dLocal(a.known_exploited.due_date))}`) : (a.cvss && a.cvss.score != null ? "CVSS " + esc(a.cvss.score) : "");
  const tile = (n, label, c) => `<td style="padding:10px 12px;border:1px solid #e5e7eb;border-left:4px solid ${c};border-radius:8px;width:25%"><div style="font-size:24px;font-weight:700">${n}</div><div style="color:#6b7280;font-size:12px">${esc(label)}</div></td>`;

  const range = dLocal(new Date(since).toISOString()) + " to " + dLocal(new Date().toISOString());
  const html = `<!DOCTYPE html><html><body style="margin:0;background:#f8fafc;font-family:Segoe UI,Arial,sans-serif;color:#111827">
<div style="max-width:760px;margin:0 auto;padding:20px;background:#fff">
<h2 style="margin:0 0 4px">Weekly vulnerability report</h2><div style="color:#6b7280;font-size:13px">${esc(range)}. Linux kernel and distro alerts left out.</div>
<table style="border-spacing:8px;margin:12px -8px;width:100%"><tr>${tile(openAct.length, "Act now, open", "#dc2626")}${tile(overdue.length, "Overdue CISA deadlines", "#dc2626")}${tile(newHigh.length, "New high this week", "#ea580c")}${tile(dealt.length, "Dealt with this week", "#16a34a")}</tr></table>
${badSrc.length ? `<p style="background:#fff7ed;border-left:4px solid #ea580c;padding:8px 12px;margin:8px 0">Sources failing for over a day: ${esc(badSrc.map((h) => h.name).join(", "))}. Some alerts may be missing.</p>` : ""}
${table("Act now, not yet dealt with", "#dc2626", openAct, dueTxt, "Nothing open at Act now level.")}
${table("Overdue or due within 7 days", "#b91c1c", overdue.concat(dueSoon.filter((a) => a.tier !== "act")), dueTxt, "No CISA deadlines overdue or due this week.")}
${table("New high this week", "#ea580c", newHigh, (a) => a.cvss && a.cvss.score != null ? "CVSS " + esc(a.cvss.score) : "", "No new high alerts.")}
<h3 style="margin:22px 0 6px;color:#16a34a;font-size:16px">Dealt with this week (${dealt.length})</h3>${dealt.length ? `<table style="border-collapse:collapse;width:100%;font-size:14px">${dealt.slice(0, 40).map((d) => `<tr><td style="padding:6px 8px;border-bottom:1px solid #e5e7eb;font-family:monospace;white-space:nowrap">${esc(d.id)}${nm(d.id)}</td><td style="padding:6px 8px;border-bottom:1px solid #e5e7eb">${esc(d.prod || "")}${d.note ? `<div style="color:#6b7280;font-size:12px">${esc(String(d.note).slice(0, 160))}</div>` : ""}</td><td style="padding:6px 8px;border-bottom:1px solid #e5e7eb;font-size:13px;white-space:nowrap">${esc(d.tk || "")}${d.by ? "<br>" + esc(String(d.by).split("@")[0]) : ""}</td></tr>`).join("")}</table>` : `<p style="color:#6b7280;margin:0">Nothing marked dealt with this week.</p>`}
${pt ? `<h3 style="margin:22px 0 6px;font-size:16px">Microsoft ${esc(pt.m)}</h3><p style="margin:0">${pt.total} CVEs, ${pt.crit} critical, <b style="color:#dc2626">${pt.ex.length} exploited</b>${pt.ex.length ? ": " + pt.ex.map((r) => esc(r.id) + (names[r.id] ? " (" + esc(names[r.id]) + ")" : "") + " " + esc(r.title)).join("; ") : ""}.</p>` : ""}
${early.length ? `<h3 style="margin:22px 0 6px;font-size:16px">News and early warnings this week (${early.length})</h3><ul style="margin:0;padding-left:18px;font-size:14px">${early.slice(0, 10).map((i) => `<li style="margin:4px 0"><a href="${esc(i.link)}" style="color:#0d9488">${esc(i.title)}</a> <span style="color:#6b7280">${esc(i.name)}</span></li>`).join("")}</ul>` : ""}
<p style="margin:26px 0 0"><a href="${esc(site)}/vuln-alerts.html" style="background:#0d9488;color:#fff;padding:10px 16px;border-radius:8px;text-decoration:none;font-weight:600">Open Vulnerability Alerts</a></p>
<p style="color:#9ca3af;font-size:12px;margin-top:20px">Sources: CISA KEV, NIST NVD, FIRST EPSS, Microsoft MSRC, NCSC, CISA, vendor PSIRTs and security news.</p>
</div></body></html>`;
  const subject = "Weekly vulnerability report: " + openAct.length + " act now open" + (overdue.length ? ", " + overdue.length + " overdue" : "") + ", " + dealt.length + " dealt with";
  const text = [subject, range, "", "Act now open: " + openAct.map((a) => a.cve + (names[a.cve] ? " (" + names[a.cve] + ")" : "") + " " + a.product).join("; "), "Overdue: " + overdue.map((a) => a.cve).join(", "), "Dealt with: " + dealt.map((d) => d.id + (d.tk ? " " + d.tk : "")).join(", "), "", site + "/vuln-alerts.html"].join("\n");
  return { subject, html, text };
}

async function sendMail(rep) {
  const conn = process.env.ACS_CONNECTION, from = process.env.VULN_MAIL_FROM;
  const to = String(process.env.VULN_REPORT_TO || "").split(/[,;\s]+/).filter((x) => /@/.test(x));
  if (!conn || !from || !to.length) throw new Error("Set ACS_CONNECTION, VULN_MAIL_FROM and VULN_REPORT_TO in the app settings");
  const { EmailClient } = require("@azure/communication-email");
  const client = new EmailClient(conn);
  const poller = await client.beginSend({ senderAddress: from, recipients: { to: to.map((address) => ({ address })) }, content: { subject: rep.subject, html: rep.html, plainText: rep.text } });
  const res = await poller.pollUntilDone();
  return { status: res.status, id: res.id, to };
}

app.http("vulnreport", {
  methods: ["GET", "POST"],
  authLevel: "anonymous",
  handler: async (req) => {
    const key = process.env.VULN_REPORT_KEY || "";
    const given = req.headers.get("x-report-key") || req.query.get("key") || "";
    if (!key || !given || !safeEq(key, given)) {
      const bad = LIM.take("rep:" + LIM.clientIp(req), 5, 5, 1);
      return { status: bad.ok ? 401 : 429, jsonBody: { error: key ? "Missing or wrong report key" : "Set the VULN_REPORT_KEY app setting first" } };
    }
    const rl = LIM.take("repok", 6, 2, 1);
    if (!rl.ok) return { status: 429, jsonBody: { error: "Slow down, try again in " + rl.retry + " seconds" } };
    const site = "https://" + (req.headers.get("x-forwarded-host") || req.headers.get("host") || "www.sebit.uk").split(",")[0].trim();
    try {
      const rep = await buildReport(site);
      if (req.method === "GET") return { body: rep.html, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } };
      const r = await sendMail(rep);
      return { jsonBody: Object.assign({ sent: true, subject: rep.subject }, r) };
    } catch (e) {
      return { status: 502, jsonBody: { error: String(e.message || e).slice(0, 300) } };
    }
  }
});
