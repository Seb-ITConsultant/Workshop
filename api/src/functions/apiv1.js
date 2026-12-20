// Vulnerability Alerts public API, version 1. Base URL: /api/v1
// Auth: header "x-api-key: <key>" (or "Authorization: Bearer <key>", or ?key=). Keys come from the VULN_API_KEYS app setting (comma separated).
// Browser access from other sites: list allowed origins in VULN_API_ORIGINS (comma separated, or *).
// Endpoints: GET status, alerts, alerts/{CVE}, digest, advisories, patch-tuesday; POST inventory-match. Full docs: /api-docs.html
const LIM = require("../lib/limit.js");
const crypto2 = require("crypto");
const { app } = require("@azure/functions");
const zlib = require("zlib");
const crypto = require("crypto");
const { getWindow, DAYS_OK } = require("./vulnwindow.js");
const { loadFeeds, getMsrc } = require("./vulnfeeds.js");

const VERSION = "1.0";
const DAY = 86400000;
const TIER_NAMES = { act: "act_now", high: "high", med: "medium", low: "low" };
const TIER_RANK = { act: 4, high: 3, med: 2, low: 1 };
const PRIORITY = { act: "P1", high: "P2", med: "P3", low: "P4" };

/* ---------- helpers ---------- */
function keys() { return String(process.env.VULN_API_KEYS || "").split(",").map((s) => s.trim()).filter(Boolean); }
function safeEq(a, b) { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); }
function corsHeaders(req) {
  const allowed = String(process.env.VULN_API_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean);
  const origin = req.headers.get("origin") || "";
  if (!origin || !allowed.length) return {};
  if (allowed.includes("*") || allowed.includes(origin)) return { "Access-Control-Allow-Origin": allowed.includes("*") ? "*" : origin, "Access-Control-Allow-Headers": "x-api-key, authorization, content-type", "Access-Control-Allow-Methods": "GET, POST, OPTIONS", "Access-Control-Max-Age": "86400", Vary: "Origin" };
  return {};
}
const RLH = new WeakMap();
function send(req, status, body, extra) {
  const headers = Object.assign({ "Cache-Control": "private, max-age=60", "X-API-Version": VERSION }, RLH.get(req) || {}, corsHeaders(req), extra || {});
  if (status === 200 && req.method === "GET") {
    const etag = "\"" + require("crypto").createHash("sha1").update(typeof body === "string" ? body : JSON.stringify(body)).digest("base64").slice(0, 22) + "\"";
    headers.ETag = etag;
    if ((req.headers.get("if-none-match") || "") === etag) return { status: 304, headers };
  }
  if (typeof body === "string") { headers["Content-Type"] = headers["Content-Type"] || "text/plain; charset=utf-8"; return { status, body, headers }; }
  const json = JSON.stringify(body);
  headers["Content-Type"] = "application/json; charset=utf-8";
  if (json.length > 20000 && /gzip/.test(req.headers.get("accept-encoding") || "")) { headers["Content-Encoding"] = "gzip"; return { status, body: zlib.gzipSync(json), headers }; }
  return { status, body: json, headers };
}
const err = (req, status, code, message, extra) => send(req, status, { error: { code, message } }, extra);
const list = (v) => String(v || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
const aln = (x) => String(x || "").toLowerCase().replace(/[^a-z0-9]+/g, "");
const title = (s) => String(s || "").replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
function dLocal(s) { if (!s) return ""; const d = new Date(/^\d{4}-\d{2}-\d{2}$/.test(s) ? s + "T12:00:00Z" : s); return isNaN(d) ? String(s).slice(0, 10) : d.toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric", timeZone: "Europe/London" }); }
function pct(x) { return x == null || isNaN(x) ? "n/a" : (x * 100).toFixed(x < 0.1 ? 2 : 1) + "%"; }

/* ---------- rating (same rules as the web page) ---------- */
function rate(it) {
  const s = it.cvss && typeof it.cvss.s === "number" ? it.cvss.s : null;
  const e = it.epss ? it.epss.e : null;
  if (it.kev || (s !== null && s >= 9 && e !== null && e >= 0.5)) return "act";
  if ((s !== null && s >= 7) || (e !== null && e >= 0.1)) return "high";
  if ((s !== null && s >= 4) || (e !== null && e >= 0.01)) return "med";
  return "low";
}
function slaDays(it) {
  if (!it.kev || !it.kev.due) return null;
  const d = new Date(it.kev.due + "T23:59:59Z");
  return isNaN(d) ? null : Math.ceil((d.getTime() - Date.now()) / DAY) - 1;
}
function primaryVendor(it) { return (it.prods && it.prods[0] ? it.prods[0].vendor : it.kvendor || it.vendor || "").replace(/_/g, " "); }
function productName(it) { return (it.prods && it.prods[0] ? title(it.prods[0].vendor) + " " + title(it.prods[0].product) : title(it.vendor) + " " + title(it.product)).trim(); }

const enrichedCache = new Map();
async function getAlerts(days) {
  const w = await getWindow(days, 38000);
  if (!w) return null;
  const hit = enrichedCache.get(days);
  if (hit && hit.t === w.t) return hit;
  let feeds = { items: [], t: 0 };
  try { feeds = await loadFeeds(); } catch (e) {}
  const adv = new Map();
  feeds.items.forEach((a) => (a.cves || []).forEach((c) => { if (!adv.has(c)) adv.set(c, []); const l = adv.get(c); if (l.length < 8 && !l.some((x) => x.link === a.link)) l.push(a); }));
  const items = w.items.map((it) => {
    const advs = adv.get(it.id) || [];
    let tier = rate(it);
    let raised = false;
    if (advs.some((a) => a.gov) && (tier === "low" || tier === "med")) { tier = "high"; raised = true; }
    const sla = slaDays(it);
    const fixes = (it.refs || []).filter((r) => (r.tags || []).some((t) => ["Patch", "Vendor Advisory", "Mitigation", "Release Notes"].includes(t))).map((r) => r.url);
    return {
      cve: it.id, known_name: (feeds.names || {})[it.id] || null, rating: TIER_NAMES[tier], priority: PRIORITY[tier], tier,
      vendor: primaryVendor(it), product: productName(it),
      products: (it.prods || []).map((p) => ({ vendor: p.vendor, product: p.product, affected_versions: p.ranges })),
      description: it.desc || "", published: it.pub || "", nvd_status: it.status || "",
      cvss: it.cvss ? { score: it.cvss.s, severity: it.cvss.sev || "", vector: it.cvss.v || "", version: it.cvss.ver || "" } : null,
      epss: it.epss ? { probability: it.epss.e, percentile: it.epss.p } : null,
      known_exploited: it.kev ? { date_added: it.kev.added || "", due_date: it.kev.due || "", required_action: it.kev.action || "", ransomware: !!it.kev.rw } : null,
      sla_days_left: sla, overdue: sla !== null && sla < 0,
      cwe: it.cwe || "", fixes, references: (it.refs || []).map((r) => r.url),
      advisories: advs.map((a) => ({ source: a.name, title: a.title, link: a.link, date: a.date, government: !!a.gov })),
      raised_by_government_advisory: raised,
      nvd_url: "https://nvd.nist.gov/vuln/detail/" + it.id,
      _raw: it
    };
  });
  const out = { t: w.t, days, items, sources: w.sources, partial: w.partial };
  enrichedCache.set(days, out);
  return out;
}
function publicItem(a) { const o = Object.assign({}, a); delete o._raw; delete o.tier; return o; }

function filterAlerts(items, q) {
  const tiers = list(q.get("rating") || q.get("tier")).map((t) => (t === "act_now" || t === "act" || t === "critical" ? "act" : t === "medium" ? "med" : t));
  const vendors = list(q.get("vendor")).map(aln);
  const text = String(q.get("q") || "").toLowerCase();
  const cves = list(q.get("cve")).map((c) => c.toUpperCase());
  const kev = q.get("kev") === "1" || q.get("kev") === "true";
  const due = q.get("due") != null && q.get("due") !== "" ? parseInt(q.get("due"), 10) : null;
  const since = q.get("since") ? new Date(q.get("since")).getTime() : null;
  let out = items.filter((a) => {
    if (tiers.length && !tiers.includes(a.tier)) return false;
    if (kev && !a.known_exploited) return false;
    if (due !== null && !(a.sla_days_left !== null && a.sla_days_left <= due)) return false;
    if (cves.length && !cves.includes(a.cve)) return false;
    if (since && !(new Date(a.published).getTime() >= since || (a.known_exploited && new Date(a.known_exploited.date_added).getTime() >= since))) return false;
    if (vendors.length) {
      const names = aln([a.vendor, a.product].concat(a.products.map((p) => p.vendor + " " + p.product)).join(" ") + " " + (a._raw.kvendor || "") + " " + (a._raw.kproduct || ""));
      if (!vendors.some((v) => names.includes(v))) return false;
    }
    if (text && !(a.cve + " " + (a.known_name || "") + " " + a.product + " " + a.description + " " + a.vendor).toLowerCase().includes(text)) return false;
    return true;
  });
  const sort = q.get("sort") || "risk";
  const ep = (a) => (a.epss ? a.epss.probability : 0), cv = (a) => (a.cvss && a.cvss.score) || 0;
  const risk = (a) => TIER_RANK[a.tier] * 1000 + ep(a) * 100 + cv(a) * 10;
  if (sort === "due") out.sort((x, y) => ((x.sla_days_left ?? 9999) - (y.sla_days_left ?? 9999)) || risk(y) - risk(x));
  else if (sort === "newest") out.sort((x, y) => String(y.published).localeCompare(String(x.published)));
  else if (sort === "epss") out.sort((x, y) => ep(y) - ep(x));
  else if (sort === "cvss") out.sort((x, y) => cv(y) - cv(x));
  else out.sort((x, y) => risk(y) - risk(x));
  return out;
}

function ticketParts(a) {
  const ke = a.known_exploited;
  const rating = a.rating.replace("_", " ").toUpperCase();
  const prod = a.products.length ? Array.from(new Set(a.products.map((p) => title(p.vendor) + " " + title(p.product)))).slice(0, 6).join(", ") : a.product;
  const glance = [["Priority", a.priority + ", " + rating]];
  glance.push(["Exploited", ke ? "YES, on the CISA exploited list since " + dLocal(ke.date_added) + (ke.ransomware ? ", used by ransomware" : "") : "not known to be"]);
  if (ke && ke.due_date) glance.push(["Fix by", dLocal(ke.due_date) + (a.sla_days_left !== null ? (a.overdue ? " (OVERDUE by " + -a.sla_days_left + (a.sla_days_left === -1 ? " day)" : " days)") : " (" + a.sla_days_left + (a.sla_days_left === 1 ? " day left)" : " days left)")) : "")]);
  glance.push(["Severity", a.cvss && a.cvss.score != null ? "CVSS " + a.cvss.score + (a.cvss.severity ? " " + a.cvss.severity : "") : "not yet scored"]);
  if (a.epss) glance.push(["Likely to be exploited", pct(a.epss.probability) + " chance in the next 30 days"]);
  glance.push(["Published", dLocal(a.published)]);
  const todo = ["Find affected devices.", "Apply the vendor fix" + (ke && ke.due_date ? " by " + dLocal(ke.due_date) : "") + " (links at the bottom).", "Check the fixed version is installed, record the devices, then close."];
  const versions = a.products.filter((p) => p.affected_versions && p.affected_versions.length).slice(0, 8).map((p) => title(p.vendor) + " " + title(p.product) + ": " + p.affected_versions.join("; "));
  const links = a.fixes.slice(0, 6).map((u) => ["Fix or advisory", u]);
  (a.advisories || []).slice(0, 4).forEach((x) => links.push([x.source, x.link]));
  links.push(["Full record (NVD)", a.nvd_url]);
  return { rating, head: rating + " (" + a.priority + "): " + a.cve + (a.known_name ? " \"" + a.known_name + "\"" : ""), prod, glance, todo, guidance: ke && ke.required_action ? String(ke.required_action).trim() : "", desc: a.description || "No description yet.", versions, links, noFix: !a.fixes.length };
}
function ticketText(a) {
  const t = ticketParts(a), HR = "----------------------------------------";
  const L = [t.head, t.prod, HR, "", "AT A GLANCE"];
  t.glance.forEach(([k, v]) => L.push("- " + k + ": " + v));
  L.push("", "WHAT TO DO"); t.todo.forEach((x, i) => L.push((i + 1) + ". " + x));
  if (t.guidance) L.push("CISA guidance: " + t.guidance);
  L.push("", "WHAT IT IS", t.desc);
  if (t.versions.length) { L.push("", "AFFECTED VERSIONS"); t.versions.forEach((x) => L.push("- " + x)); }
  L.push("", "LINKS");
  if (t.noFix) L.push("- No patch link tagged yet, check the vendor advisory.");
  t.links.forEach(([k, u]) => L.push("- " + k + ": " + u));
  L.push("", HR, "From Vulnerability Alerts, " + new Date().toLocaleString("en-GB", { timeZone: "Europe/London" }) + ". Sources: CISA KEV, NIST NVD, FIRST EPSS.");
  return { subject: "[" + t.rating + "] " + a.cve + (a.known_name ? " " + a.known_name : "") + " " + a.product + (a.known_exploited ? " (actively exploited)" : ""), body: L.join("\n") };
}

/* ---------- inventory matching (same logic as the web page) ---------- */
const VSTOP = new Set(["inc", "corp", "corporation", "llc", "ltd", "limited", "software", "systems", "technologies", "the", "co", "gmbh", "project", "foundation"]);
const tok = (s) => String(s || "").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
const vnum = (s) => String(s || "").split(/[^0-9]+/).filter(Boolean).map(Number);
function vcmp(a, b) { const pa = vnum(a), pb = vnum(b); for (let i = 0; i < Math.max(pa.length, pb.length); i++) { const x = pa[i] || 0, y = pb[i] || 0; if (x !== y) return x < y ? -1 : 1; } return 0; }
function inRange(ver, r) {
  if (!ver || !vnum(ver).length) return null;
  if (r.v) return vcmp(ver, r.v) === 0 ? true : null;
  if (!r.si && !r.se && !r.ee && !r.ei) return null;
  if (r.si && vcmp(ver, r.si) < 0) return false;
  if (r.se && vcmp(ver, r.se) <= 0) return false;
  if (r.ee && vcmp(ver, r.ee) >= 0) return false;
  if (r.ei && vcmp(ver, r.ei) > 0) return false;
  return true;
}
function buildInventory(rows) {
  const agg = new Map();
  rows.forEach((r) => {
    const n = String(r.name || r.software || r.product || "").trim(); if (!n) return;
    const v = String(r.version || "").trim(), vd = String(r.vendor || r.publisher || "").trim(), d = String(r.device || r.computer || r.host || "unknown").trim();
    const k = (n + "|" + v).toLowerCase();
    if (!agg.has(k)) agg.set(k, { n, v, vd, devs: new Set(), tk: new Set(tok(n + " " + vd)) });
    agg.get(k).devs.add(d);
  });
  const ent = Array.from(agg.values()), idx = new Map();
  ent.forEach((e, i) => e.tk.forEach((t) => { if (!idx.has(t)) idx.set(t, []); idx.get(t).push(i); }));
  return { ent, idx };
}
function matchProd(inv, vendor, product) {
  const vt = tok(vendor).filter((t) => !VSTOP.has(t)), pt = tok(product).filter((t) => !/^\d+h\d$/.test(t));
  if (!pt.length) return [];
  const key = pt.slice().sort((a, b) => b.length - a.length)[0];
  return (inv.idx.get(key) || []).filter((i) => { const e = inv.ent[i]; return pt.every((t) => e.tk.has(t)) && (!vt.length || vt.some((t) => e.tk.has(t)) || vt.join("") === pt.join("")); });
}
function invMatch(inv, raw) {
  const conf = new Set(), poss = new Set(), ok = new Set();
  let any = false;
  (raw.prods || []).forEach((p) => matchProd(inv, p.vendor, p.product).forEach((i) => {
    any = true; const e = inv.ent[i]; let res = null;
    if (p.raw && p.raw.length) { const rs = p.raw.map((r) => inRange(e.v, r)); if (rs.includes(true)) res = true; else if (rs.every((x) => x === false)) res = false; }
    e.devs.forEach((d) => (res === true ? conf : res === false ? ok : poss).add(d));
  }));
  if (!(raw.prods || []).length && raw.kproduct) matchProd(inv, raw.kvendor, raw.kproduct).forEach((i) => { any = true; inv.ent[i].devs.forEach((d) => poss.add(d)); });
  if (!any) return null;
  conf.forEach((d) => { poss.delete(d); ok.delete(d); }); poss.forEach((d) => ok.delete(d));
  return { affected: Array.from(conf).sort(), possibly_affected: Array.from(poss).sort(), patched_count: ok.size };
}

/* ---------- Patch Tuesday ---------- */
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
function patchTuesday(y, m) { const d = new Date(Date.UTC(y, m, 1)); return new Date(Date.UTC(y, m, 1 + ((2 - d.getUTCDay() + 7) % 7) + 7, 18)); }
function latestMonth() { const now = new Date(); let y = now.getUTCFullYear(), m = now.getUTCMonth(); if (patchTuesday(y, m) > now) { m--; if (m < 0) { m = 11; y--; } } return y + "-" + MON[m]; }
const FAM = [[/\.NET Framework/i, ".NET Framework"], [/ASP\.NET Core|\.NET \d|\.NET$|\bNuGet\b|PowerShell \d/i, ".NET and PowerShell"], [/Exchange Server/i, "Exchange Server"], [/SharePoint/i, "SharePoint"], [/SQL Server/i, "SQL Server"], [/Office|Microsoft 365 Apps|\bWord\b|\bExcel\b|Outlook|PowerPoint|Visio|\bProject\b|\bAccess\b|OneNote|Publisher/i, "Office and Microsoft 365 Apps"], [/Visual Studio|\bGit\b|Python|VS Code/i, "Developer tools"], [/\bEdge\b/i, "Edge"], [/Azure|Defender|Intune|Entra/i, "Azure and cloud agents"], [/Dynamics|Business Central/i, "Dynamics"], [/Teams|Skype|Lync/i, "Teams and Skype"], [/Windows Server/i, "Windows Server"], [/Windows (10|11)|Windows App|Remote Desktop client/i, "Windows client"]];
function famOf(n) { const f = FAM.find((x) => x[0].test(n)); return f ? f[1] : String(n).replace(/^Microsoft /, "").split(" ").slice(0, 2).join(" "); }
function famMain(prods) { const c = new Map(); prods.forEach((p) => { const f = famOf(p); c.set(f, (c.get(f) || 0) + 1); }); let best = "Other", n = 0; c.forEach((v, k) => { if (v > n) { n = v; best = k; } }); return best; }
function shortProd(p) { return String(p).replace(/^Microsoft /, "").replace(/ for (x64|32-bit|ARM64|x86|Itanium)[- ]based Systems/gi, "").replace(/ \(Server Core installation\)/gi, " Core").replace(/Windows Server /g, "Server ").replace(/ version /gi, " ").trim(); }

/* ---------- routes ---------- */
async function routeAlerts(req, path) {
  const q = req.query;
  const days = parseInt(q.get("days") || "7", 10);
  if (!DAYS_OK.includes(days)) return err(req, 400, "bad_days", "days must be one of " + DAYS_OK.join(", "));
  const one = path[1];
  const data = await getAlerts(one ? 30 : days);
  if (!data) return send(req, 202, { status: "building", message: "The alert list is being built, try again in about 30 seconds." }, { "Retry-After": "30" });
  if (one) {
    const a = data.items.find((x) => x.cve === one.toUpperCase());
    if (!a) return err(req, 404, "not_found", one.toUpperCase() + " is not in the last 30 days of alerts.");
    const t = ticketText(a);
    if (q.get("format") === "text") return send(req, 200, t.subject + "\n\n" + t.body);
    return send(req, 200, Object.assign(publicItem(a), { ticket: t }));
  }
  const all = filterAlerts(data.items, q);
  const limit = Math.min(Math.max(parseInt(q.get("limit") || "200", 10) || 200, 1), 5000), offset = Math.max(parseInt(q.get("offset") || "0", 10) || 0, 0);
  const page = all.slice(offset, offset + limit);
  if (q.get("format") === "csv") {
    const rows = [["CVE", "Rating", "Priority", "CVSS", "EPSS", "Known exploited", "KEV due", "SLA days left", "Vendor", "Product", "Published", "Summary", "Required action", "NVD"]];
    page.forEach((a) => rows.push([a.cve, a.rating, a.priority, a.cvss ? a.cvss.score : "", a.epss ? a.epss.probability : "", a.known_exploited ? "Yes" : "No", a.known_exploited ? a.known_exploited.due_date : "", a.sla_days_left ?? "", a.vendor, a.product, String(a.published).slice(0, 10), a.description, a.known_exploited ? a.known_exploited.required_action : "", a.nvd_url]));
    return send(req, 200, rows.map((r) => r.map((v) => "\"" + String(v).replace(/"/g, "\"\"") + "\"").join(",")).join("\n"), { "Content-Type": "text/csv; charset=utf-8" });
  }
  return send(req, 200, { generated: new Date().toISOString(), data_built: new Date(data.t).toISOString(), days, total: all.length, count: page.length, offset, limit, items: page.map(publicItem) });
}

async function routeDigest(req) {
  const q = req.query;
  if (!q.get("rating") && !q.get("tier")) q.set("rating", "act_now,high");
  const days = parseInt(q.get("days") || "7", 10);
  const data = await getAlerts(DAYS_OK.includes(days) ? days : 7);
  if (!data) return send(req, 202, { status: "building", message: "Try again in about 30 seconds." }, { "Retry-After": "30" });
  const listA = filterAlerts(data.items, q).slice(0, Math.min(parseInt(q.get("limit") || "20", 10) || 20, 100));
  const L = ["VULNERABILITY DIGEST: " + listA.length + " priority alerts", "Generated " + new Date().toLocaleString("en-GB", { timeZone: "Europe/London" }), ""];
  listA.forEach((a, n) => {
    L.push((n + 1) + ". [" + a.rating.replace("_", " ").toUpperCase() + "] " + a.cve + " " + a.product);
    L.push("   CVSS " + (a.cvss && a.cvss.score != null ? a.cvss.score : "n/a") + " | EPSS " + pct(a.epss && a.epss.probability) + (a.known_exploited ? " | KEV due " + dLocal(a.known_exploited.due_date) : "") + (a.overdue ? " | OVERDUE" : ""));
    if (a.known_exploited && a.known_exploited.required_action) L.push("   Action: " + a.known_exploited.required_action);
    L.push("   " + a.nvd_url, "");
  });
  const out = { subject: "[Vuln digest] " + listA.length + " priority alerts " + new Date().toLocaleDateString("en-GB", { timeZone: "Europe/London" }), body: L.join("\n"), count: listA.length };
  if (q.get("format") === "text") return send(req, 200, out.subject + "\n\n" + out.body);
  return send(req, 200, out);
}

async function routeAdvisories(req) {
  const q = req.query;
  const f = await loadFeeds();
  const srcs = list(q.get("source") || q.get("src")), cve = String(q.get("cve") || "").toUpperCase(), text = String(q.get("q") || "").toLowerCase();
  const gov = q.get("government") === "1" || q.get("gov") === "1";
  const days = parseInt(q.get("days") || "45", 10), cut = Date.now() - days * DAY;
  const items = f.items.filter((a) => (!srcs.length || srcs.includes(a.src)) && (!cve || (a.cves || []).includes(cve)) && (!gov || a.gov) && (!text || (a.title + " " + a.summary + " " + a.name).toLowerCase().includes(text)) && (!a.date || new Date(a.date).getTime() >= cut));
  const limit = Math.min(parseInt(q.get("limit") || "200", 10) || 200, 1200);
  return send(req, 200, { generated: new Date().toISOString(), data_built: new Date(f.t).toISOString(), sources: f.feeds, total: items.length, items: items.slice(0, limit).map((a) => ({ source_id: a.src, source: a.name, government: !!a.gov, title: a.title, link: a.link, date: a.date, summary: a.summary, cves: a.cves, severity: a.sev })) });
}

async function routePatch(req) {
  const q = req.query;
  const month = q.get("month") || latestMonth();
  if (!/^\d{4}-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$/.test(month)) return err(req, 400, "bad_month", "month must look like 2026-Dec");
  const d = await getMsrc(month);
  let nm = {}; try { nm = (await loadFeeds()).names || {}; } catch (e) {}
  const text = String(q.get("q") || "").toLowerCase();
  const LV = ["low", "medium", "high", "act_now"];
  const ptLvl = (r) => r.ex ? 3 : (r.sev === "Critical" || r.ml || r.pd || (r.cvss || 0) >= 8) ? 2 : (r.sev === "Important" || (r.cvss || 0) >= 6) ? 1 : 0;
  const minL = Math.max(0, LV.indexOf(String(q.get("min_level") || "low").toLowerCase()));
  const rows = d.rows.filter((r) => ptLvl(r) >= minL && (q.get("exploited") !== "1" || r.ex) && (q.get("critical") !== "1" || r.sev === "Critical") && (q.get("disclosed") !== "1" || r.pd) && (!text || (r.id + " " + r.title + " " + r.prods.join(" ")).toLowerCase().includes(text)));
  const m = new Map();
  rows.forEach((r) => r.kbs.forEach((k) => {
    if (!m.has(k.kb)) m.set(k.kb, { kb: k.kb, url: k.url, type: k.sub || "", restart_required: k.rs === "Yes", products: new Set(), cves: new Set(), replaces: new Set(), exploited: false, critical: false });
    const e = m.get(k.kb); e.cves.add(r.id); if (r.ex) e.exploited = true; if (r.sev === "Critical") e.critical = true; k.prods.forEach((p) => e.products.add(p)); (k.sup || []).forEach((x) => e.replaces.add(x));
  }));
  const supBy = new Map(); m.forEach((e) => e.replaces.forEach((x) => { if (!supBy.has(x)) supBy.set(x, e.kb); }));
  const updates = Array.from(m.values()).map((e) => ({ kb: e.kb, family: famMain(Array.from(e.products)), products: Array.from(new Set(Array.from(e.products).map(shortProd))), cves: Array.from(e.cves), cve_count: e.cves.size, exploited: e.exploited, critical: e.critical, type: e.type, restart_required: e.restart_required, replaces: Array.from(e.replaces), superseded_by: supBy.get(e.kb) || null, url: e.url })).sort((a, b) => (b.exploited - a.exploited) || (b.critical - a.critical) || (b.cve_count - a.cve_count));
  return send(req, 200, {
    month, release_date: (() => { const [y, mo] = month.split("-"); return patchTuesday(+y, MON.indexOf(mo)).toISOString().slice(0, 10); })(),
    summary: { cves: d.rows.length, exploited: d.rows.filter((r) => r.ex).length, critical: d.rows.filter((r) => r.sev === "Critical").length, publicly_disclosed: d.rows.filter((r) => r.pd).length, azure_linux_hidden: d.skippedLinux || 0 },
    updates,
    vulnerabilities: rows.map((r) => ({ cve: r.id, known_name: nm[r.id] || null, level: LV[ptLvl(r)], exploitation_more_likely: !!r.ml, title: r.title, severity: r.sev, cvss: r.cvss, exploited: r.ex, publicly_disclosed: r.pd, impact: r.impact, extra_steps: r.steps ? { workarounds: r.steps.wk, mitigations: r.steps.mit, notes: r.steps.faq, other_fixes: r.steps.fix.map((f) => ({ text: f.t, url: f.u })) } : null, family: famMain(r.prods), kbs: r.kbs.map((k) => k.kb), products: Array.from(new Set(r.prods.map(shortProd))), update_guide: "https://msrc.microsoft.com/update-guide/vulnerability/" + r.id }))
  });
}

async function routeMatch(req) {
  let body;
  try { body = await req.json(); } catch (e) { return err(req, 400, "bad_json", "Send JSON: { \"items\": [ { \"device\": \"PC01\", \"name\": \"Google Chrome\", \"version\": \"130.0.1\", \"vendor\": \"Google\" } ] }"); }
  const rows = Array.isArray(body) ? body : body && Array.isArray(body.items) ? body.items : null;
  if (!rows || !rows.length) return err(req, 400, "no_items", "Body needs an items array of { device, name, version, vendor }.");
  if (rows.length > 50000) return err(req, 413, "too_many", "Maximum 50,000 rows per request.");
  const days = parseInt(req.query.get("days") || (body && body.days) || "30", 10);
  const data = await getAlerts(DAYS_OK.includes(days) ? days : 30);
  if (!data) return send(req, 202, { status: "building", message: "Try again in about 30 seconds." }, { "Retry-After": "30" });
  const inv = buildInventory(rows);
  const byDevice = {};
  const matches = [];
  data.items.forEach((a) => {
    const m = invMatch(inv, a._raw);
    if (!m || (!m.affected.length && !m.possibly_affected.length)) return;
    matches.push({ cve: a.cve, rating: a.rating, priority: a.priority, product: a.product, known_exploited: !!a.known_exploited, sla_days_left: a.sla_days_left, affected: m.affected, possibly_affected: m.possibly_affected, already_patched: m.patched_count, nvd_url: a.nvd_url });
    m.affected.forEach((d) => { (byDevice[d] = byDevice[d] || { affected: [], possibly: [] }).affected.push(a.cve); });
    m.possibly_affected.forEach((d) => { (byDevice[d] = byDevice[d] || { affected: [], possibly: [] }).possibly.push(a.cve); });
  });
  matches.sort((x, y) => (TIER_RANK[y.rating === "act_now" ? "act" : y.rating === "medium" ? "med" : y.rating] - TIER_RANK[x.rating === "act_now" ? "act" : x.rating === "medium" ? "med" : x.rating]) || (y.affected.length - x.affected.length));
  return send(req, 200, { generated: new Date().toISOString(), days, rows_received: rows.length, unique_products: inv.ent.length, devices: new Set(rows.map((r) => r.device || r.computer || r.host || "unknown")).size, matched_alerts: matches.length, matches, by_device: byDevice, note: "Inventory is processed in memory for this request only and is not stored." });
}

async function routeStatus(req) {
  const w = await getWindow(7, 1000).catch(() => null);
  let f = null; try { f = await loadFeeds(); } catch (e) {}
  return send(req, 200, { api_version: VERSION, time: new Date().toISOString(), alerts: w ? { built: new Date(w.t).toISOString(), count: w.items.length, sources: w.sources, partial: w.partial } : { status: "building" }, advisories: f ? { built: new Date(f.t).toISOString(), count: f.items.length, sources: f.feeds } : null, endpoints: ["GET /api/v1/status", "GET /api/v1/alerts", "GET /api/v1/alerts/{CVE}", "GET /api/v1/digest", "GET /api/v1/advisories", "GET /api/v1/patch-tuesday", "POST /api/v1/inventory-match"], docs: "/api-docs.html" });
}

app.http("apiv1", {
  route: "v1/{*path}",
  methods: ["GET", "POST", "OPTIONS"],
  authLevel: "anonymous",
  handler: async (req) => {
    if (req.method === "OPTIONS") return { status: 204, headers: corsHeaders(req) };
    const k = keys();
    if (!k.length) return err(req, 503, "api_disabled", "The API is not enabled yet. Add an app setting VULN_API_KEYS with one or more keys.");
    const given = req.headers.get("x-api-key") || (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "") || req.query.get("key") || "";
    if (!given || !k.some((x) => safeEq(x, given))) {
      const bad = LIM.take("bad:" + LIM.clientIp(req), 10, 10, 1);
      if (!bad.ok) return err(req, 429, "too_many_attempts", "Too many invalid key attempts. Try again in " + bad.retry + " seconds.", LIM.headers(bad));
      return err(req, 401, "unauthorised", "Missing or invalid API key. Send it in the x-api-key header.");
    }
    const keyId = crypto2.createHash("sha256").update(given).digest("hex").slice(0, 16);
    const perMin = Math.max(1, parseInt(process.env.VULN_API_RATE || "60", 10) || 60);
    const pathCost = String(req.params.path || "").startsWith("inventory-match") ? 10 : 1;
    const rl = LIM.take("key:" + keyId, Math.max(10, Math.round(perMin / 2)), perMin, pathCost);
    if (!rl.ok) return err(req, 429, "rate_limited", "Rate limit reached (" + perMin + " requests a minute per key). Data only changes every 30 minutes, so poll every 5 to 15 minutes. Retry in " + rl.retry + " seconds.", LIM.headers(rl));
    RLH.set(req, LIM.headers(rl));
    const path = String(req.params.path || "").split("/").filter(Boolean);
    try {
      switch (path[0] || "status") {
        case "status": return await routeStatus(req);
        case "alerts": return await routeAlerts(req, path);
        case "digest": return await routeDigest(req);
        case "advisories": return await routeAdvisories(req);
        case "patch-tuesday": return await routePatch(req);
        case "inventory-match": return req.method === "POST" ? await routeMatch(req) : err(req, 405, "method", "Use POST with a JSON body.");
        default: return err(req, 404, "not_found", "Unknown endpoint. See /api/v1/status for the list.");
      }
    } catch (e) {
      return err(req, 502, "upstream_error", String(e.message || e).slice(0, 200));
    }
  }
});
module.exports = { getAlerts, latestMonth, dLocal, ticketText, ticketParts, aln };
