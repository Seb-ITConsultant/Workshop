// Act now email alerts: which alerts qualify, and the email for one alert.
const { getAlerts, ticketText, ticketParts, aln } = require("../functions/apiv1.js");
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
  // Short names like "ui" or "qnap" only match the vendor, never a word in a product name ("Nginx UI")
  const tokens = new Set([a.vendor, a._raw.kvendor].concat(a.products.map((p) => p.vendor)).map((x) => aln(x)).filter(Boolean));
  const nw = names.split(/[^a-z0-9]+/).filter(Boolean);
  // Any part of a vendor name, or the start of a product name ("chrome" matches Google Chrome, not "Extension for Chrome")
  const nameAln = new Set();
  const words = (x) => String(x || "").toLowerCase().replace(/_/g, " ").split(/[^a-z0-9]+/).filter(Boolean);
  [a.vendor, a._raw.kvendor].concat(a.products.map((p) => p.vendor)).forEach((v) => { const w = words(v); w.forEach((x, i) => { nameAln.add(x); if (w[i + 1]) nameAln.add(x + w[i + 1]); if (w[i + 2]) nameAln.add(x + w[i + 1] + w[i + 2]); }); if (w.length) nameAln.add(w.join("")); });
  [a.product, a._raw.kproduct].concat(a.products.map((p) => p.product)).forEach((p) => { const w = words(p); if (w[0]) nameAln.add(w[0]); if (w[1]) nameAln.add(w[0] + w[1]); if (w[2]) nameAln.add(w[0] + w[1] + w[2]); });
  return terms.some((entry) => String(entry).split("|").map((x) => x.trim()).filter(Boolean).some((x) => {
    const t = aln(x); if (!t) return false;
    if (t.length < 5) return tokens.has(t);
    if (nameAln.has(t)) return true;
    // Description only when the alert has no vendor or product data, so passing mentions ("Sign in with Apple") don't count
    return !nw.length && x.length >= 5 && new RegExp("\\b" + x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\b", "i").test(a.description || "");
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
  const a2 = Object.assign({}, a, { known_name: name || a.known_name || null });
  const tk = ticketText(a2), t = ticketParts(a2);
  const subject = (test ? "[TEST] " : "") + tk.subject;
  const H = (x) => `<h3 style="margin:20px 0 6px;font-size:13px;letter-spacing:.04em;color:#6b7280;text-transform:uppercase">${x}</h3>`;
  const glance = t.glance.map(([k, v]) => `<tr><td style="padding:5px 12px 5px 0;color:#6b7280;white-space:nowrap;vertical-align:top">${esc(k)}</td><td style="padding:5px 0;${/^(Exploited|Fix by)$/.test(k) && /YES|OVERDUE/.test(v) ? "color:#b91c1c;font-weight:600" : ""}">${esc(v)}</td></tr>`).join("");
  const html = `<!DOCTYPE html><html><body style="margin:0;background:#f3f4f6;font-family:Segoe UI,Arial,sans-serif;color:#111827;font-size:15px;line-height:1.5"><div style="max-width:680px;margin:0 auto;padding:16px"><div style="background:#fff;border-radius:12px;padding:20px 22px">
${test ? `<p style="background:#fef9c3;padding:8px 12px;border-radius:8px;margin:0 0 14px">Test email from Vulnerability Alerts. Real alerts look exactly like this.</p>` : ""}
<div style="border-left:5px solid #dc2626;padding:2px 0 2px 12px"><div style="color:#dc2626;font-weight:700;font-size:13px">${esc(t.rating)} &middot; ${esc(a.priority)}</div><div style="font-size:21px;font-weight:700">${esc(a.cve)}${a2.known_name ? ` <span style="background:#0d9488;color:#fff;border-radius:10px;padding:2px 9px;font-size:14px;vertical-align:middle">${esc(a2.known_name)}</span>` : ""}</div><div style="color:#374151">${esc(t.prod)}</div></div>
${H("At a glance")}<table style="border-collapse:collapse;font-size:14px">${glance}</table>
${H("What to do")}<ol style="margin:0;padding-left:20px">${t.todo.map((x) => `<li style="margin:3px 0">${esc(x)}</li>`).join("")}</ol>${t.guidance ? `<p style="margin:8px 0 0;font-size:14px;color:#374151"><b>CISA guidance:</b> ${esc(t.guidance)}</p>` : ""}
${H("What it is")}<p style="margin:0">${esc(t.desc)}</p>
${t.versions.length ? H("Affected versions") + `<ul style="margin:0;padding-left:20px">${t.versions.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}
${H("Links")}<ul style="margin:0;padding-left:20px">${t.noFix ? `<li>No patch link tagged yet, check the vendor advisory.</li>` : ""}${t.links.map(([k, u]) => `<li><a href="${esc(u)}" style="color:#0f766e">${esc(k)}</a></li>`).join("")}</ul>
<p style="margin:22px 0 0"><a href="${esc(site)}/vuln-alerts.html" style="background:#0d9488;color:#fff;padding:10px 16px;border-radius:8px;text-decoration:none;font-weight:600">Open Vulnerability Alerts</a></p>
</div><p style="color:#9ca3af;font-size:12px;text-align:center">Sent automatically for a new ACT NOW alert. Each CVE is only emailed once. Sources: CISA KEV, NIST NVD, FIRST EPSS.</p></div></body></html>`;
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
module.exports = { runAlerts, sendTest, cfg, qualifying, buildEmail };
