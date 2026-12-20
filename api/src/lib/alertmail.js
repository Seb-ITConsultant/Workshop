// Act now email alerts: which alerts qualify, and the email for one alert.
const { getAlerts, ticketText, aln } = require("../functions/apiv1.js");
const { loadFeeds } = require("../functions/vulnfeeds.js");
const { listSent, putSent, getCfg, putCfg } = require("./store.js");
const { mailReady, recipients, sendMail } = require("./mail.js");

const LINUX_V = /^(linux|canonical|ubuntu|debian|redhat|red_hat|suse|opensuse|fedoraproject|fedora|centos|rockylinux|almalinux|gentoo|archlinux|oracle_linux|kernel)$/;
function isLinux(a) {
  if (/^In the Linux kernel/i.test(a.description || "")) return true;
  const ps = a.products || [];
  return ps.length > 0 && ps.every((p) => LINUX_V.test(String(p.vendor || "").toLowerCase()) || /linux_kernel|^linux$|enterprise_linux|ubuntu_linux|debian_linux/.test(String(p.product || "").toLowerCase()));
}
// Same matching as the page's My stack
function stackHit(a, terms) {
  const names = [a.vendor, a.product].concat(a.products.map((p) => p.vendor + " " + p.product)).concat([a._raw.kvendor || "", a._raw.kproduct || ""]).join(" ").toLowerCase().replace(/_/g, " ");
  const tokens = new Set(names.split(/[^a-z0-9]+/).filter(Boolean));
  const nameAln = aln(names);
  return terms.some((entry) => String(entry).split("|").map((x) => x.trim()).filter(Boolean).some((x) => {
    const t = aln(x); if (!t) return false;
    if (t.length < 5) return tokens.has(t);
    if (nameAln.includes(t)) return true;
    return x.length >= 5 && new RegExp("\\b" + x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\b", "i").test(a.description || "");
  }));
}
// Settings come from app settings only, so nothing chosen on the page is stored on the site.
// VULN_ALERT_VENDORS: optional comma separated vendor or product names (same style as My stack). Empty = all vendors.
// VULN_ALERTS_OFF: set to 1 to pause. The vulncfg table only holds an internal "first run done" flag.
async function cfg() {
  const terms = String(process.env.VULN_ALERT_VENDORS || "").split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
  const st = await getCfg("alerts", {});
  return { on: !/^(1|true|yes)$/i.test(process.env.VULN_ALERTS_OFF || ""), stackOnly: terms.length > 0, terms, baselined: !!st.baselined };
}

const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;" }[c]));
function buildEmail(a, name, site, test) {
  const tk = ticketText(Object.assign({}, a, { known_name: name || a.known_name || null }));
  const subject = (test ? "[TEST] " : "") + tk.subject;
  const html = `<!DOCTYPE html><html><body style="margin:0;background:#f8fafc;font-family:Segoe UI,Arial,sans-serif;color:#111827"><div style="max-width:760px;margin:0 auto;padding:18px;background:#fff">
${test ? `<p style="background:#fef9c3;padding:8px 12px;border-radius:8px;margin:0 0 12px">Test email from Vulnerability Alerts. Real alerts look exactly like this.</p>` : ""}
<div style="border-left:5px solid #dc2626;padding:4px 0 4px 12px;margin-bottom:12px"><div style="color:#dc2626;font-weight:700;font-size:13px">ACT NOW</div><div style="font-size:20px;font-weight:700">${esc(a.cve)}${name ? ` <span style="background:#0d9488;color:#fff;border-radius:10px;padding:2px 9px;font-size:14px">${esc(name)}</span>` : ""}</div><div style="color:#374151">${esc(a.product)}</div></div>
<pre style="white-space:pre-wrap;font-family:Consolas,Menlo,monospace;font-size:13px;line-height:1.5;background:#f3f4f6;padding:12px;border-radius:8px;margin:0">${esc(tk.body)}</pre>
<p style="margin:18px 0 0"><a href="${esc(site)}/vuln-alerts.html" style="background:#0d9488;color:#fff;padding:10px 16px;border-radius:8px;text-decoration:none;font-weight:600">Open Vulnerability Alerts</a></p>
<p style="color:#9ca3af;font-size:12px">Sent automatically for a new ACT NOW alert. Each CVE is only emailed once.</p></div></body></html>`;
  return { subject, html, text: tk.subject + "\n\n" + tk.body };
}

async function qualifying(c) {
  const w = await getAlerts(7);
  if (!w) return null;
  return w.items.filter((a) => a.tier === "act" && !isLinux(a) && (!c.stackOnly || stackHit(a, c.terms || [])));
}
async function names() { try { return (await loadFeeds()).names || {}; } catch (e) { return {}; } }

// The scheduled run
async function runAlerts(site, max) {
  const to = recipients("VULN_ALERT_TO", "VULN_REPORT_TO");
  if (!mailReady() || !to.length) return { skipped: "Email is not configured yet (ACS_CONNECTION, VULN_MAIL_FROM, VULN_ALERT_TO)" };
  const c = await cfg();
  if (!c.on) return { skipped: "Email alerts are paused (VULN_ALERTS_OFF)" };
  const list = await qualifying(c);
  if (!list) return { skipped: "Alert data is still building" };
  const sent = await listSent();
  const fresh = list.filter((a) => !sent[a.cve]);
  if (!c.baselined) {
    for (const a of fresh) await putSent(a.cve, { t: new Date().toISOString(), baseline: true });
    await putCfg("alerts", { baselined: true });
    return { baselined: fresh.length, note: "First run: existing alerts recorded without emailing. Only new ones will be emailed from now on." };
  }
  const nm = await names();
  const out = [];
  for (const a of fresh.slice(0, max || 15)) {
    const e = buildEmail(a, nm[a.cve], site, false);
    try { await sendMail(to, e.subject, e.html, e.text); await putSent(a.cve, { t: new Date().toISOString(), to: to.length }); out.push(a.cve); }
    catch (x) { return { sent: out, error: String(x.message || x).slice(0, 200) }; }
  }
  return { sent: out, waiting: Math.max(0, fresh.length - out.length) };
}

async function sendTest(site) {
  const to = recipients("VULN_ALERT_TO", "VULN_REPORT_TO");
  const c = await cfg();
  const list = (await qualifying(Object.assign({}, c, { stackOnly: false }))) || [];
  if (!list.length) throw new Error("No ACT NOW alerts available to use as a sample yet");
  const nm = await names();
  const a = list.find((x) => nm[x.cve]) || list[0];
  const e = buildEmail(a, nm[a.cve], site, true);
  await sendMail(to, e.subject, e.html, e.text);
  return { to, cve: a.cve };
}
module.exports = { runAlerts, sendTest, cfg, qualifying };
