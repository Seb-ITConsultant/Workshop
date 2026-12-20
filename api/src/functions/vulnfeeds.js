// GET /api/vulnfeeds      -> merged security advisory RSS/Atom feeds (vendor PSIRTs, NCSC, CISA) as JSON, with CVE IDs extracted
// GET /api/msrc?id=2026-Dec -> Microsoft Patch Tuesday (MSRC CVRF) slimmed to one row per CVE, with KB numbers
// Optional app setting VULN_FEEDS_EXTRA: extra feeds as "Name|https://url;Name 2|https://url2"
// No storage needed: results are cached in memory (feeds 30 min, MSRC 6 hours).
const { pageGuard } = require("../lib/limit.js");
const { recordHealth, getHealth, addUsage, getUsage } = require("../lib/store.js");
function sendTagged(req, obj, etag, extraHeaders) {
  const headers = Object.assign({ "Content-Type": "application/json", "Cache-Control": "no-cache", ETag: "\"" + etag + "\"", Vary: "Accept-Encoding" }, extraHeaders || {});
  if ((req.headers.get("if-none-match") || "") === headers.ETag) { addUsage(300); return { status: 304, headers }; }
  let body = Buffer.from(JSON.stringify(obj));
  if (/gzip/.test(req.headers.get("accept-encoding") || "")) { body = zlib.gzipSync(body); headers["Content-Encoding"] = "gzip"; }
  addUsage(body.length);
  return { body, headers };
}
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
  { id: "bleeping", name: "BleepingComputer (news)", url: "https://www.bleepingcomputer.com/feed/", news: true },
  { id: "thn", name: "The Hacker News (news)", url: "https://feeds.feedburner.com/TheHackersNews", news: true },
  { id: "securityweek", name: "SecurityWeek (news)", url: "https://www.securityweek.com/feed/", news: true },
  { id: "draytek", name: "DrayTek", url: "https://www.draytek.com/about/security-advisory/", vendor: "draytek", html: /\/about\/security-advisory\/[a-z0-9][a-z0-9,\-]+\/?$/i, base: "https://www.draytek.com" }
];

// Extra vendors: each tries its candidate URLs in order; a feed is parsed as RSS/Atom, a web page is scanned for advisory links
const AUTO = [
  { id: "sophos", name: "Sophos", vendor: "sophos", urls: ["https://www.sophos.com/en-us/security-advisories/feed", "https://www.sophos.com/en-us/security-advisories"] },
  { id: "ivanti", name: "Ivanti", vendor: "ivanti", urls: ["https://www.ivanti.com/blog/topics/security-advisory/rss", "https://www.ivanti.com/blog/topics/security-advisory"] },
  { id: "checkpoint", name: "Check Point", vendor: "checkpoint", urls: ["https://advisories.checkpoint.com/rss/", "https://www.checkpoint.com/advisories/"] },
  { id: "connectwise", name: "ConnectWise", vendor: "connectwise", urls: ["https://www.connectwise.com/company/trust/security-bulletins"] },
  { id: "veeam", name: "Veeam", vendor: "veeam", urls: ["https://www.veeam.com/services/kb-rss.xml?type=security", "https://www.veeam.com/knowledge-base.html?type=security"] },
  { id: "3cx", name: "3CX", vendor: "3cx", urls: ["https://www.3cx.com/blog/category/security/feed/", "https://www.3cx.com/blog/feed/"], match: /security|vulnerab|CVE-|patch|hotfix/i },
  { id: "mitel", name: "Mitel", vendor: "mitel", urls: ["https://www.mitel.com/support/security-advisories"] },
  { id: "yealink", name: "Yealink", vendor: "yealink", urls: ["https://www.yealink.com/en/trust-center/security-advisories", "https://www.yealink.com/en/trust-center"] },
  { id: "synology", name: "Synology", vendor: "synology", urls: ["https://www.synology.com/en-global/security/advisory?rss=1", "https://www.synology.com/en-global/security/advisory"] },
  { id: "qnap", name: "QNAP", vendor: "qnap", urls: ["https://www.qnap.com/en/security-advisories/rss", "https://www.qnap.com/en/security-advisories"] },
  { id: "zyxel", name: "Zyxel", vendor: "zyxel", urls: ["https://www.zyxel.com/global/en/support/security-advisories"] },
  { id: "tplink", name: "TP-Link", vendor: "tp-link", urls: ["https://www.tp-link.com/us/press/security-advisory/"] },
  { id: "netgear", name: "Netgear", vendor: "netgear", urls: ["https://www.netgear.com/about/security/"] },
  { id: "chrome", name: "Google Chrome", vendor: "google", urls: ["https://chromereleases.googleblog.com/feeds/posts/default"], match: /Stable Channel Update for Desktop|Extended Stable/i },
  { id: "firefox", name: "Mozilla Firefox", vendor: "mozilla", urls: ["https://www.mozilla.org/en-US/security/advisories/feed/", "https://www.mozilla.org/en-US/security/advisories/"] },
  { id: "apple", name: "Apple", vendor: "apple", urls: ["https://support.apple.com/en-us/100100"] },
  { id: "vmware", name: "VMware (Broadcom)", vendor: "vmware", urls: ["https://support.broadcom.com/web/ecx/security-advisory?segment=VC"] }
];

// Well-known names the media uses; newer names are picked up automatically from vendor and news headlines
const KNOWN_NAMES = {
  "CVE-2021-44228": "Log4Shell", "CVE-2021-45046": "Log4Shell", "CVE-2022-22965": "Spring4Shell", "CVE-2022-42889": "Text4Shell",
  "CVE-2021-26855": "ProxyLogon", "CVE-2021-27065": "ProxyLogon", "CVE-2021-34473": "ProxyShell", "CVE-2021-34523": "ProxyShell", "CVE-2021-31207": "ProxyShell",
  "CVE-2022-41040": "ProxyNotShell", "CVE-2022-41082": "ProxyNotShell", "CVE-2021-34527": "PrintNightmare", "CVE-2021-1675": "PrintNightmare",
  "CVE-2020-1472": "Zerologon", "CVE-2019-0708": "BlueKeep", "CVE-2017-0144": "EternalBlue", "CVE-2022-30190": "Follina",
  "CVE-2023-4966": "CitrixBleed", "CVE-2025-5777": "CitrixBleed 2", "CVE-2014-0160": "Heartbleed", "CVE-2014-6271": "Shellshock",
  "CVE-2024-6387": "regreSSHion", "CVE-2025-53770": "ToolShell", "CVE-2025-53771": "ToolShell", "CVE-2023-4911": "Looney Tunables",
  "CVE-2023-44487": "HTTP/2 Rapid Reset", "CVE-2021-36942": "PetitPotam", "CVE-2020-0796": "SMBGhost", "CVE-2022-0847": "Dirty Pipe",
  "CVE-2016-5195": "Dirty COW", "CVE-2023-48795": "Terrapin", "CVE-2020-1350": "SIGRed", "CVE-2022-26923": "Certifried",
  "CVE-2024-21413": "MonikerLink", "CVE-2024-47575": "FortiJump", "CVE-2025-55182": "React2Shell", "CVE-2025-14847": "MongoBleed",
  "CVE-2019-19781": "Shitrix", "CVE-2018-13379": "FortiOS path traversal", "CVE-2024-3400": "GlobalProtect zero-day"
};
const NICK_SUFFIX = /\b([A-Z][a-z0-9]*[A-Z]?[a-z0-9]*(?:Bleed|Shell|Nightmare|Logon|Hammer|Jack|Doom|Ghost|Blue|Leak|Storm|Spoof|Smash|Rider|Jump|Hole|Pwn|Breach|Gate|Bomb|Crash|Squad|Bait|Lock|Down|Loop)(?: \d)?)\b/;
const NICK_QUOTE = /(?:dubbed|named|codenamed|code-named|called|known as|tracked as)\s+["'\u2018\u201c]?([A-Za-z][A-Za-z0-9.+\-]{2,22}(?: [A-Z0-9][A-Za-z0-9.\-]{0,12}){0,2})["'\u2019\u201d]?|["'\u2018\u201c]([A-Z][A-Za-z0-9.+\-]{2,22}(?: [A-Z0-9][A-Za-z0-9.\-]{0,12}){0,2})["'\u2019\u201d]\s*(?:\(CVE|flaw|vulnerabilit|bug|exploit|attack|zero-day|RCE)/;
const NICK_STOP = /^(Critical|High|Medium|Low|Important|Security|Update|Patch|Remote|Microsoft|Windows|Google|Apple|Cisco|Fortinet|Ivanti|Citrix|The|This|New|Zero-Day|Zero Day|CVE|Exploited|Actively|Hackers?|Attackers?|Users?|Customers?|Firewall|Server|Client|Root|Admin|Severe|Major|Unknown|Several|Multiple|Two|Three|Linux|Android|Chrome|Exchange|SharePoint|Teams|Outlook|PowerShell|FortiGate|Webshell|WebShell|ReverseShell|Shell|Hole|Lock|Down|Gate|Blue|Ghost)$/i;
function nickOf(text) {
  const t = String(text || "");
  const q = NICK_QUOTE.exec(t);
  const n = q ? (q[1] || q[2]) : (NICK_SUFFIX.exec(t) || [])[1];
  if (!n || NICK_STOP.test(n) || /^CVE-/i.test(n) || n.length < 4) return "";
  return n.replace(/[.,;:]+$/, "");
}
// Undated items (scraped pages) often list years-old advisories. Work out a rough date from the link, advisory ID or CVE years.
const MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];
function monthDate(i) {
  const m = /(january|february|march|april|may|june|july|august|september|october|november|december)[\s,_-]+(20\d\d)/i.exec(i.link + " " + i.title);
  return m ? Date.UTC(+m[2], MONTHS.indexOf(m[1].toLowerCase()), 15) : null;
}
function guessDate(i) {
  const txt = i.link + " " + i.title;
  let m = /(?:^|[\/_-])(20\d\d)[\/_-](0[1-9]|1[0-2])(?:[\/_-]|$)/.exec(i.link);
  if (m) return Date.UTC(+m[1], +m[2], 0);
  const years = [];
  (txt.match(/CVE-(20\d\d)-/gi) || []).forEach((c) => years.push(+c.slice(4, 8)));
  (txt.match(/\b[A-Z]{2,6}-(20\d\d)-\d{2,5}\b/g) || []).forEach((c) => { const y = /(20\d\d)/.exec(c); if (y && !/^CVE/i.test(c)) years.push(+y[1]); });
  m = /\bFG-IR-(\d\d)-/i.exec(txt); if (m) years.push(2000 + +m[1]);
  m = /[\/_-](20\d\d)(?:[\/_-]|$)/.exec(i.link); if (m) years.push(+m[1]);
  if (!years.length) return null;
  return Date.UTC(Math.max.apply(null, years), 11, 31);
}
function buildNames(items) {
  const names = Object.assign({}, KNOWN_NAMES), seen = new Set(Object.keys(KNOWN_NAMES));
  items.forEach((i) => {
    const n = nickOf(i.title) || nickOf(i.summary);
    if (n) i.nick = n;
    if (!n || !i.cves.length || i.cves.length > 3) return;
    i.cves.forEach((c) => { if (!seen.has(c)) { names[c] = n; seen.add(c); } });
  });
  return names;
}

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
  const atom = /<link\b[^>]*rel=["']alternate["'][^>]*href=["']([^"']+)["']/i.exec(block) || /<link\b[^>]*href=["']([^"']+)["'][^>]*rel=["']alternate["']/i.exec(block) || /<link\b(?![^>]*rel=["'](?:replies|self|edit)["'])[^>]*href=["']([^"']+)["']/i.exec(block);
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

const DATE_RE = /(\d{4}-\d{2}-\d{2})|((?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.? \d{1,2},? \d{4})|(\d{1,2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]* \d{4})/i;
const NAV_RE = /^(security advisories|security bulletins?|subscribe|report( a)? (vulnerability|security issue)|privacy|learn more|read more|view all|see all|home|support|contact|next|previous|more)$/i;
function parseGeneric(html, f, baseUrl) {
  const seen = new Set(), out = [];
  const host = new URL(baseUrl).hostname.split(".").slice(-2).join(".");
  const re = /<a\b[^>]*href=["']([^"'#]+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  const cutoff = Date.now() - MAX_AGE_DAYS * 86400000;
  let m;
  while ((m = re.exec(html)) && out.length < 25) {
    let href;
    try { href = new URL(m[1], baseUrl).toString(); } catch (e) { continue; }
    if (!href.includes(host) || href.replace(/\/$/, "") === baseUrl.replace(/\/$/, "")) continue;
    const title = clean(m[2]);
    if (title.length < 14 || title.length > 260 || NAV_RE.test(title) || /click here|sort (a|de)scending|product security policy|subscribe|newsletter/i.test(title) || /[?&](order|sort|page)=/i.test(href)) continue;
    const near = clean(html.slice(m.index, m.index + 900));
    if (!/CVE-\d{4}-\d{4,}|vulnerab|advisor|bulletin|security (update|fix|release|issue)|PSIRT|exploit|injection|overflow|bypass|privilege/i.test(title + " " + href)) continue;
    if (f.match && !f.match.test(title)) continue;
    if (seen.has(href)) continue;
    seen.add(href);
    const dm = DATE_RE.exec(near);
    const d = dm ? new Date(dm[0].replace(/(\d+) (\w+) (\d{4})/, "$2 $1, $3")) : null;
    if (d && !isNaN(d) && d.getTime() < cutoff) continue;
    const cves = Array.from(new Set((near.match(/CVE-\d{4}-\d{4,7}/gi) || []).map((c) => c.toUpperCase()))).slice(0, 20);
    out.push({ src: f.id, name: f.name, gov: false, vendor: f.vendor || "", title: title.slice(0, 300), link: href.slice(0, 500), date: d && !isNaN(d) ? d.toISOString() : "", summary: "", cves, sev: /critical/i.test(near.slice(0, 400)) ? "critical" : "" });
  }
  return out;
}

async function loadAuto(f) {
  let lastErr = "no advisories found";
  for (const u of f.urls) {
    try {
      const text = await getText(u, "application/rss+xml, application/atom+xml, application/xml, text/html, */*", 9000);
      let items;
      if (/<(rss|feed|rdf:RDF)\b/i.test(text.slice(0, 1500))) items = parseFeed(text, f).filter((x) => !f.match || f.match.test(x.title + " " + x.summary));
      else {
        const a1 = /<link[^>]+type=["']application\/(?:rss|atom)\+xml["'][^>]*href=["']([^"']+)["']/i.exec(text) || /<link[^>]+href=["']([^"']+)["'][^>]*type=["']application\/(?:rss|atom)\+xml["']/i.exec(text);
        const alt = a1 ? a1[1] : "";
        items = parseGeneric(text, f, u);
        if (!items.length && alt) {
          const fu = new URL(alt, u).toString();
          try { items = parseFeed(await getText(fu, undefined, 9000), f).filter((x) => !f.match || f.match.test(x.title)); } catch (e) {}
        }
      }
      if (items.length) return { items, url: u };
    } catch (e) { lastErr = String(e.message || e).slice(0, 80); }
  }
  throw new Error(lastErr);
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

async function getText(url, accept, ms) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), ms || 12000);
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
  const auto = await Promise.all(AUTO.map(async (f) => {
    try { const r = await loadAuto(f); return { feed: { id: f.id, name: f.name, ok: true, count: r.items.length }, items: r.items }; }
    catch (e) { return { feed: { id: f.id, name: f.name, ok: false, count: 0, error: String(e.message || e).slice(0, 120) }, items: [] }; }
  }));
  results.push(...auto);
  const newsIds = new Set(list.filter((f) => f.news).map((f) => f.id));
  results.forEach((r) => { if (newsIds.has(r.feed.id)) { r.items = r.items.filter((i) => i.cves.length || nickOf(i.title)); r.feed.count = r.items.length; r.feed.news = true; } });
  const cutoffAll = Date.now() - MAX_AGE_DAYS * 86400000;
  results.forEach((r) => {
    r.items = r.items.filter((i) => { if (i.date) return true; const md = monthDate(i); if (md) { i.date = new Date(md).toISOString(); i.approx = true; return md >= cutoffAll - 31 * 86400000; } const g = guessDate(i); if (g === null) { i.undated = true; return true; } return g >= cutoffAll; });
    if (r.feed.ok) r.feed.count = r.items.length;
  });
  const items = results.flatMap((r) => r.items).sort((a, b) => String(b.date).localeCompare(String(a.date))).slice(0, 1200);
  recordHealth(results.map((r) => ({ id: r.feed.id, name: r.feed.name, ok: r.feed.ok, error: r.feed.error }))).catch(() => {});
  const names = buildNames(items);
  const fresh = { t: Date.now(), feeds: results.map((r) => r.feed), items, names };
  if (results.some((r) => r.feed.ok)) feedCache = fresh;
  return fresh;
}

const SEVR = { Critical: 4, Important: 3, Moderate: 2, Low: 1 };
function txt(h, n) {
  const t = clean(String(h || "").replace(/<\/(p|li|div|h\d|tr)>|<br\s*\/?>/gi, " \u0007 ").replace(/<li[^>]*>/gi, " \u0007 - ").replace(/<[^>]+>/g, " ")).replace(/\s*\u0007\s*/g, "\n").replace(/[ \t]+/g, " ").replace(/\n{2,}/g, "\n").trim();
  return n && t.length > n ? t.slice(0, n).replace(/\s\S*$/, "") + "..." : t;
}
const STEP_RX = /(additional|further|extra) (steps|action|configuration)|must (also|then|manually)|need to (also )?(manually|enable|configure|apply|install|run|set)|registry (key|value|setting)|reg(istry)? key|manually (enable|install|apply|configure|update)|enforcement (phase|mode)|set the .{0,40}(value|key|policy)|run the .{0,40}script|re-?run (setup|the)|Group Policy|after (installing|applying) (this|the) update.{0,80}(must|need|should)/i;
function steps(v) {
  const out = { wk: [], mit: [], fix: [], faq: [], act: false };
  (v.Remediations || []).forEach((r) => {
    const d = String((r.Description && r.Description.Value) || "").trim();
    if (r.Type === 0 && d) out.wk.push(txt(d, 700));
    else if (r.Type === 1 && d) out.mit.push(txt(d, 700));
    else if (r.Type === 2 && d && !/^\d{6,8}$/.test(d)) out.fix.push({ t: txt(d, 160), u: r.URL || "" });
  });
  (v.Notes || []).forEach((n) => {
    const ttl = String(n.Title || ""); const val = String(n.Value || "");
    if (/FAQ|Mitigat|Workaround/i.test(ttl) || n.Type === 4) {
      const paras = txt(val).split(/\n+/);
      paras.forEach((p, i) => { if (STEP_RX.test(p) && out.faq.length < 3) { const q = i > 0 && /\?$/.test(paras[i - 1]) ? paras[i - 1] + " " : ""; out.faq.push((q + p).slice(0, 600)); } });
    }
  });
  const uniq = (a) => Array.from(new Set(a)).slice(0, 4);
  out.wk = uniq(out.wk); out.mit = uniq(out.mit); out.faq = uniq(out.faq);
  const seen = new Set(); out.fix = out.fix.filter((f) => { const k = f.t + f.u; if (seen.has(k)) return false; seen.add(k); return true; }).slice(0, 6);
  if ((v.Remediations || []).some((r) => r.Type === 2 && /^\d{6,8}$/.test(String((r.Description && r.Description.Value) || "").trim()))) out.fix = [];
  out.fix.forEach((f) => { if (/^release notes$/i.test(f.t) && f.u) { try { f.t = "Release notes: " + new URL(f.u).hostname.replace(/^www\./, ""); } catch (e) {} } });
  return (out.wk.length || out.mit.length || out.faq.length || out.fix.length) ? out : null;
}
function slimCvrf(doc) {
  const pn = {};
  ((doc.ProductTree || {}).FullProductName || []).forEach((p) => { pn[p.ProductID] = p.Value; });
  return (doc.Vulnerability || []).map((v) => {
    let sev = "", ex = false, pd = false, impact = "", ml = false;
    const prods = new Set();
    (v.Threats || []).forEach((t) => {
      const val = String((t.Description && t.Description.Value) || "");
      if (/Exploited:/i.test(val)) { if (/Exploited:\s*Yes/i.test(val)) ex = true; if (/Publicly Disclosed:\s*Yes/i.test(val)) pd = true; if (/Exploitation (More Likely|Detected)/i.test(val)) ml = true; }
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
    return { id: v.CVE, title: (v.Title && v.Title.Value) || "", sev, ex, pd, ml, impact, cvss: sc || null, steps: steps(v),
      linuxOnly: prods.size > 0 && Array.from(prods).every((p) => /Azure Linux|CBL[- ]Mariner/i.test(p)),
      kbs: Array.from(kbs.values()).map((k) => ({ kb: k.kb, url: k.url, prods: Array.from(k.prods).slice(0, 40), sup: Array.from(k.sup).slice(0, 6), sub: k.sub, rs: k.rs })), prods: Array.from(prods).slice(0, 60) };
  });
}

app.http("vulnfeeds", {
  methods: ["GET"],
  authLevel: "anonymous",
  handler: async (req) => {
    { const g = pageGuard(req); if (g) return g; }
    try {
      const data = await loadFeeds();
      const src = String((req && req.query && req.query.get("src")) || "").toLowerCase();
      const cve = String((req && req.query && req.query.get("cve")) || "").toUpperCase();
      if (src || cve) return sendTagged(req, Object.assign({}, data, { items: data.items.filter((i) => (!src || i.src === src) && (!cve || (i.cves || []).includes(cve))) }), "f" + data.t + src + cve);
      let health = {}; try { health = await getHealth(); } catch (e) {}
      let usage = null; try { usage = await getUsage(); } catch (e) {}
      const hs = JSON.stringify(health).length + "-" + (usage ? Math.floor(usage.pct) : "");
      return sendTagged(req, Object.assign({}, data, { health, usage }), "f" + data.t + "-" + hs);
    } catch (e) {
      return { status: 502, jsonBody: { error: String(e.message || e) } };
    }
  }
});

function gz(req, entry) {
  const etag = "\"m" + (entry.data.id || "") + "-" + (entry.data.t || entry.t || 0) + "\"";
  const headers = { "Content-Type": "application/json", "Cache-Control": "no-cache", ETag: etag, Vary: "Accept-Encoding" };
  if ((req.headers.get("if-none-match") || "") === etag) { addUsage(300); return { status: 304, headers }; }
  if (/gzip/.test(req.headers.get("accept-encoding") || "")) {
    if (!entry.gz) entry.gz = zlib.gzipSync(JSON.stringify(entry.data));
    headers["Content-Encoding"] = "gzip";
    addUsage(entry.gz.length);
    return { body: entry.gz, headers };
  }
  addUsage(JSON.stringify(entry.data).length);
  return { jsonBody: entry.data, headers };
}

async function getMsrc(id) {
  const hit = msrcCache.get(id);
  if (hit && Date.now() - hit.t < MSRC_TTL) return hit.data;
  const doc = JSON.parse(await getText("https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/" + id, "application/json"));
  const all = slimCvrf(doc);
  const data = { id, t: Date.now(), skippedLinux: all.filter((r) => r.linuxOnly).length, rows: all.filter((r) => !r.linuxOnly).map((r) => { delete r.linuxOnly; return r; }) };
  msrcCache.set(id, { t: Date.now(), data });
  return data;
}

app.http("msrc", {
  methods: ["GET"],
  authLevel: "anonymous",
  handler: async (req) => {
    { const g = pageGuard(req); if (g) return g; }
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

module.exports = { loadFeeds, getMsrc };
