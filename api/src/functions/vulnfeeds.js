// GET /api/vulnfeeds      -> merged security advisory RSS/Atom feeds (vendor PSIRTs, NCSC, CISA) as JSON, with CVE IDs extracted
// GET /api/msrc?id=2026-Dec -> Microsoft Patch Tuesday (MSRC CVRF) slimmed to one row per CVE, with KB numbers
// Optional app setting VULN_FEEDS_EXTRA: extra feeds as "Name|https://url;Name 2|https://url2"
// No storage needed: results are cached in memory (feeds 30 min, MSRC 6 hours).
const { app } = require("@azure/functions");
const zlib = require("zlib");

const FEEDS = [
  { id: "ncsc", name: "NCSC (UK)", url: "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", gov: true },
  { id: "cisa", name: "CISA advisories", url: "https://www.cisa.gov/cybersecurity-advisories/all.xml", gov: true },
  { id: "msrcblog", name: "Microsoft MSRC", url: "https://msrc.microsoft.com/blog/feed", vendor: "microsoft" },
  { id: "fortinet", name: "Fortinet PSIRT", url: "https://filestore.fortinet.com/fortiguard/rss/ir.xml", vendor: "fortinet" },
  { id: "cisco", name: "Cisco PSIRT", url: "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", vendor: "cisco" },
  { id: "paloalto", name: "Palo Alto Networks", url: "https://security.paloaltonetworks.com/rss.xml", vendor: "paloaltonetworks" },
  { id: "watchguard", name: "WatchGuard PSIRT", url: "https://psirt.watchguard.com/feeds/rss.xml", vendor: "watchguard" },
  { id: "ubiquiti", name: "Ubiquiti (UniFi)", url: "https://community.ui.com/rss/releases/Security/f3f45fa2-1784-4594-b48d-28baf317b208", vendor: "ui" },
  { id: "teamviewer", name: "TeamViewer", url: "https://www.teamviewer.com/en/resources/trust-center/security-bulletins/", vendor: "teamviewer", custom: "teamviewer" },
  { id: "draytek", name: "DrayTek", url: "https://www.draytek.com/about/security-advisory/", vendor: "draytek", html: /\/about\/security-advisory\/[a-z0-9][a-z0-9,\-]+\/?$/i, base: "https://www.draytek.com" }
];

const FEED_TTL = 30 * 60000, MSRC_TTL = 6 * 3600000, MAX_AGE_DAYS = 45;
let feedCache = null;
const msrcCache = new Map();

function extraFeeds() {
  return String(process.env.VULN_FEEDS_EXTRA || "").split(";").map((s) => s.trim()).filter(Boolean).map((s, i) => {
    const [name, url] = s.split("|").map((x) => (x || "").trim());
    return url && /^https:\/\//.test(url) ? { id: "extra" + i, name: name || "Extra feed " + (i + 1), url } : null;
  }).filter(Boolean);
}

const ENT = { amp: "&", lt: "<", gt: ">", quot: "\"", apos: "'", nbsp: " " };
function clean(s) { return decode(decode(s)); }
function decode(s) {
  return String(s || "")
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/<[^>]+>/g, " ")
    .replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, (m, e) => {
      if (e[0] === "#") { const n = e[1].toLowerCase() === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10); return isFinite(n) ? String.fromCodePoint(n) : m; }
      return ENT[e.toLowerCase()] ?? m;
    })
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ").trim();
}
function tag(block, names) {
  for (const n of names) {
    const m = new RegExp("<" + n + "(?:\\s[^>]*)?>([\\s\\S]*?)</" + n + ">", "i").exec(block);
    if (m) return m[1];
  }
  return "";
}
function link(block) {
  const atom = /<link\b[^>]*rel=["']alternate["'][^>]*href=["']([^"']+)["']/i.exec(block) || /<link\b[^>]*href=["']([^"']+)["']/i.exec(block);
  if (atom) return atom[1];
  return clean(tag(block, ["link", "guid"]));
}

function parseHtml(html, feed) {
  const seen = new Set(), out = [];
  const re = /<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(html)) && out.length < 25) {
    let href = m[1];
    if (!feed.html.test(href.split("?")[0])) continue;
    if (href.startsWith("/")) href = feed.base + href;
    const title = clean(m[2]);
    if (!title || title.length < 8 || seen.has(href)) continue;
    seen.add(href);
    const cves = Array.from(new Set((title.match(/CVE-\d{4}-\d{4,7}/gi) || []).map((c) => c.toUpperCase())));
    out.push({ src: feed.id, name: feed.name, gov: false, vendor: feed.vendor || "", title: title.slice(0, 300), link: href.slice(0, 500), date: "", summary: "", cves, sev: /critical/i.test(title) ? "critical" : "" });
  }
  return out;
}

function parseTeamViewer(html, feed) {
  const text = clean(html);
  const re = /(TV-\d{4}-\d{4})\s+([A-Z][a-z]{2,8}\.? \d{1,2}, \d{4})\s+([\s\S]*?)(?=TV-\d{4}-\d{4}\s+[A-Z][a-z]{2,8}\.? \d{1,2}, \d{4}|$)/g;
  const cutoff = Date.now() - MAX_AGE_DAYS * 86400000;
  const seen = new Set(), out = [];
  let m;
  while ((m = re.exec(text)) && out.length < 30) {
    const id = m[1];
    if (seen.has(id)) continue;
    seen.add(id);
    const seg = m[3].slice(0, 900);
    const cves = Array.from(new Set((seg.match(/CVE-\d{4}-\d{4,7}/gi) || []).map((c) => c.toUpperCase())));
    let t = seg.replace(/CVE-\d{4}-\d{4,7},?\s*/gi, "");
    const cut = t.search(/\s(Up to )?\d{1,2}\.\d \(|\s(Informative|Important|Critical|Moderate|Low)\b/);
    const title = (cut > 0 ? t.slice(0, cut) : t.slice(0, 160)).trim();
    const sevTxt = (seg.match(/\((Critical|High|Medium|Low)\)/i) || [])[1] || (seg.match(/\b(Critical|Important|Moderate|Low|Informative)\b/) || [])[1] || "";
    const d = new Date(m[2]);
    if (!isNaN(d) && d.getTime() < cutoff) continue;
    const lm = new RegExp("href=[\"']([^\"']*" + id.toLowerCase() + "[^\"']*)[\"']", "i").exec(html);
    let link = lm ? lm[1] : feed.url + "#" + id;
    if (link.startsWith("/")) link = "https://www.teamviewer.com" + link;
    out.push({ src: feed.id, name: feed.name, gov: false, vendor: feed.vendor, title: (id + " " + title).slice(0, 300), link: link.slice(0, 500), date: isNaN(d) ? "" : d.toISOString(), summary: "", cves, sev: /critical/i.test(sevTxt) ? "critical" : /high|important/i.test(sevTxt) ? "high" : "" });
  }
  return out;
}

function parseFeed(xml, feed) {
  if (feed.custom === "teamviewer") return parseTeamViewer(xml, feed);
  if (feed.html) return parseHtml(xml, feed);
  const blocks = xml.match(/<item\b[\s\S]*?<\/item>/gi) || xml.match(/<entry\b[\s\S]*?<\/entry>/gi) || [];
  const cutoff = Date.now() - MAX_AGE_DAYS * 86400000;
  return blocks.map((b) => {
    const title = clean(tag(b, ["title"]));
    const summary = clean(tag(b, ["description", "summary", "content:encoded", "content"])).slice(0, 600);
    const raw = clean(tag(b, ["pubDate", "published", "updated", "dc:date"]));
    const d = new Date(raw);
    const text = title + " " + summary + " " + b;
    const cves = Array.from(new Set((text.match(/CVE-\d{4}-\d{4,7}/gi) || []).map((c) => c.toUpperCase()))).slice(0, 40);
    const sevText = (title + " " + summary).replace(/critical infrastructure|critical manufacturing|critical sectors?/gi, "");
    const sev = /severity:\s*critical|\bcritical\b/i.test(sevText) ? "critical" : /severity:\s*high|\bhigh\b/i.test(sevText) ? "high" : "";
    const lnk = link(b).slice(0, 500);
    const ics = feed.id === "cisa" && /ics-(medical-)?advisories/i.test(lnk);
    return { src: ics ? "cisaics" : feed.id, name: ics ? "CISA ICS" : feed.name, gov: !!feed.gov && !ics, vendor: feed.vendor || "", title: title.slice(0, 300), link: lnk, date: isNaN(d) ? "" : d.toISOString(), summary: summary.slice(0, 400), cves, sev };
  }).filter((x) => x.title && (!x.date || new Date(x.date).getTime() >= cutoff));
}

async function getText(url, accept) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 15000);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { "User-Agent": "Mozilla/5.0 (compatible; WorkshopVulnFeeds/1.0)", Accept: accept || "application/rss+xml, application/atom+xml, application/xml, text/xml, */*" } });
    if (!r.ok) throw new Error("HTTP " + r.status);
    return await r.text();
  } finally { clearTimeout(t); }
}

async function loadFeeds() {
  if (feedCache && Date.now() - feedCache.t < FEED_TTL) return feedCache;
  const list = FEEDS.concat(extraFeeds());
  const results = await Promise.all(list.map(async (f) => {
    try {
      const items = parseFeed(await getText(f.url, f.html || f.custom ? "text/html,*/*" : undefined), f);
      return { feed: { id: f.id, name: f.name, ok: true, count: items.length }, items };
    } catch (e) {
      return { feed: { id: f.id, name: f.name, ok: false, count: 0, error: String(e.message || e).slice(0, 120) }, items: [] };
    }
  }));
  const items = results.flatMap((r) => r.items).sort((a, b) => String(b.date).localeCompare(String(a.date))).slice(0, 800);
  const fresh = { t: Date.now(), feeds: results.map((r) => r.feed), items };
  if (results.some((r) => r.feed.ok)) feedCache = fresh;
  return fresh;
}

const SEVR = { Critical: 4, Important: 3, Moderate: 2, Low: 1 };
function slimCvrf(doc) {
  const pn = {};
  ((doc.ProductTree || {}).FullProductName || []).forEach((p) => { pn[p.ProductID] = p.Value; });
  return (doc.Vulnerability || []).map((v) => {
    let sev = "", ex = false, pd = false, impact = "";
    const prods = new Set();
    (v.Threats || []).forEach((t) => {
      const val = String((t.Description && t.Description.Value) || "");
      if (/Exploited:/i.test(val)) { if (/Exploited:\s*Yes/i.test(val)) ex = true; if (/Publicly Disclosed:\s*Yes/i.test(val)) pd = true; }
      else if (SEVR[val]) { if (SEVR[val] > (SEVR[sev] || 0)) sev = val; }
      else if (t.Type === 0 && !impact) impact = val;
      (t.ProductID || []).forEach((id) => { if (pn[id]) prods.add(pn[id]); });
    });
    const kbs = new Map();
    (v.Remediations || []).forEach((r) => {
      const d = String((r.Description && r.Description.Value) || "").trim();
      if (r.Type === 2 && /^\d{6,8}$/.test(d)) {
        if (!kbs.has(d)) kbs.set(d, { kb: "KB" + d, url: r.URL || "", prods: new Set(), sup: new Set(), sub: r.SubType || "", rs: "" });
        const kk = kbs.get(d);
        String(r.Supercedence || r.Supersedence || "").split(/[^0-9]+/).filter((x) => x.length >= 6).forEach((x) => kk.sup.add("KB" + x));
        const rr = String((r.RestartRequired && r.RestartRequired.Value) || r.RestartRequired || ""); if (/yes/i.test(rr)) kk.rs = "Yes"; else if (!kk.rs && /maybe/i.test(rr)) kk.rs = "Maybe";
        (r.ProductID || []).forEach((id) => { if (pn[id]) kbs.get(d).prods.add(pn[id]); });
      }
      (r.ProductID || []).forEach((id) => { if (pn[id]) prods.add(pn[id]); });
    });
    const sc = (v.CVSSScoreSets || []).reduce((m, s) => Math.max(m, s.BaseScore || 0), 0);
    return { id: v.CVE, title: (v.Title && v.Title.Value) || "", sev, ex, pd, impact, cvss: sc || null,
      linuxOnly: prods.size > 0 && Array.from(prods).every((p) => /Azure Linux|CBL[- ]Mariner/i.test(p)),
      kbs: Array.from(kbs.values()).map((k) => ({ kb: k.kb, url: k.url, prods: Array.from(k.prods).slice(0, 40), sup: Array.from(k.sup).slice(0, 6), sub: k.sub, rs: k.rs })), prods: Array.from(prods).slice(0, 60) };
  });
}

app.http("vulnfeeds", {
  methods: ["GET"],
  authLevel: "anonymous",
  handler: async () => {
    try {
      const data = await loadFeeds();
      return { jsonBody: data, headers: { "Cache-Control": "public, max-age=600" } };
    } catch (e) {
      return { status: 502, jsonBody: { error: String(e.message || e) } };
    }
  }
});

function gz(req, entry) {
  const headers = { "Content-Type": "application/json", "Cache-Control": "public, max-age=3600", Vary: "Accept-Encoding" };
  if (/gzip/.test(req.headers.get("accept-encoding") || "")) {
    if (!entry.gz) entry.gz = zlib.gzipSync(JSON.stringify(entry.data));
    headers["Content-Encoding"] = "gzip";
    return { body: entry.gz, headers };
  }
  return { jsonBody: entry.data, headers };
}

app.http("msrc", {
  methods: ["GET"],
  authLevel: "anonymous",
  handler: async (req) => {
    const id = String(req.query.get("id") || "");
    if (!/^\d{4}-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$/.test(id)) return { status: 400, jsonBody: { error: "id must look like 2026-Dec" } };
    const hit = msrcCache.get(id);
    if (hit && Date.now() - hit.t < MSRC_TTL) return gz(req, hit);
    try {
      const doc = JSON.parse(await getText("https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/" + id, "application/json"));
      const all = slimCvrf(doc);
      const data = { id, t: Date.now(), skippedLinux: all.filter((r) => r.linuxOnly).length, rows: all.filter((r) => !r.linuxOnly).map((r) => { delete r.linuxOnly; return r; }) };
      const entry = { t: Date.now(), data };
      msrcCache.set(id, entry);
      return gz(req, entry);
    } catch (e) {
      return { status: 502, jsonBody: { error: "MSRC fetch failed: " + String(e.message || e) } };
    }
  }
});
