// GET /api/vulnwindow?days=7 -> pre-built alert list for the Vulnerability Alerts page:
//   NVD (new CVEs + newly exploited) merged with CISA KEV and FIRST EPSS, cached in memory for 30 minutes.
//   Returns 202 { building: true } while a cold build is still running, so the page can poll or fall back.
// Optional app setting NVD_API_KEY (free from nvd.nist.gov) makes cold builds much faster.
const { pageGuard } = require("../lib/limit.js");
const { recordHealth, addUsage, getUsage } = require("../lib/store.js");
const LIM = require("../lib/limit.js");
const PAGE_EST = 90000; // rough size of the page itself (HTML and fonts) per first visit, for the usage meter
const { app } = require("@azure/functions");
const zlib = require("zlib");

const DAYS_OK = [1, 3, 7, 14, 30];
const TTL = 30 * 60000;
const WAIT_MS = 30000;
const DAY = 86400000;
const NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const KEV_URLS = [
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
  "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
];
const cache = new Map();
const inflight = new Map();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function getJSON(url, headers) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 25000);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: Object.assign({ "User-Agent": "WorkshopVulnAlerts/1.0", Accept: "application/json" }, headers || {}) });
    if (!r.ok) throw new Error("HTTP " + r.status);
    return await r.json();
  } finally { clearTimeout(t); }
}

const nvdDate = (d) => d.toISOString().slice(0, 23);
async function nvdQuery(params) {
  const key = process.env.NVD_API_KEY || "";
  const hdr = key ? { apiKey: key } : {};
  const gap = key ? 700 : 6500;
  let start = 0, total = 1, out = [];
  while (start < total) {
    const url = NVD + "?" + params + "&noRejected&resultsPerPage=2000&startIndex=" + start;
    let j = null;
    for (let a = 0; a < 3 && !j; a++) {
      try { j = await getJSON(url, hdr); } catch (e) { if (a === 2) throw e; await sleep(gap + 2000); }
    }
    total = j.totalResults || 0;
    out = out.concat(j.vulnerabilities || []);
    start += j.resultsPerPage || 2000;
    if (start < total) await sleep(gap);
  }
  return out;
}

function pickCvss(m) {
  if (!m) return null;
  const names = { cvssMetricV40: "v4.0", cvssMetricV31: "v3.1", cvssMetricV30: "v3.0", cvssMetricV2: "v2.0" };
  for (const k of Object.keys(names)) {
    const arr = m[k]; if (!arr || !arr.length) continue;
    const pri = arr.find((x) => x.type === "Primary") || arr[0];
    const d = pri.cvssData || {};
    return { s: d.baseScore, sev: d.baseSeverity || pri.baseSeverity || "", v: String(d.vectorString || "").replace(/\/[A-Z]+:X(?=\/|$)/g, ""), ver: names[k] };
  }
  return null;
}

function parseCpes(cfgs) {
  const prods = new Map();
  (cfgs || []).forEach((c) => (c.nodes || []).forEach((n) => (n.cpeMatch || []).forEach((m) => {
    if (!m.vulnerable) return;
    const p = String(m.criteria || "").split(":");
    const vendor = p[3] || "", product = p[4] || "", ver = p[5] || "*";
    const key = vendor + ":" + product;
    if (!prods.has(key)) prods.set(key, { vendor, product, ranges: [], raw: [] });
    const e = prods.get(key);
    const raw = { si: m.versionStartIncluding || "", se: m.versionStartExcluding || "", ei: m.versionEndIncluding || "", ee: m.versionEndExcluding || "", v: (ver !== "*" && ver !== "-") ? ver : "" };
    let r = "";
    if (raw.si) r += "from " + raw.si + " ";
    if (raw.se) r += "after " + raw.se + " ";
    if (raw.ee) r += "before " + raw.ee + " (fixed in " + raw.ee + ")";
    else if (raw.ei) r += "up to and including " + raw.ei;
    else if (raw.v) r += "version " + raw.v;
    r = r.trim();
    if (e.raw.length < 12) e.raw.push(raw);
    if (r && e.ranges.length < 6 && !e.ranges.includes(r)) e.ranges.push(r);
  })));
  return Array.from(prods.values()).slice(0, 20);
}

// New CVEs that NVD has not analysed yet have no CPE configurations, only the vendor's own "affected" list (CNA data).
// Use it so brand-new alerts still get a vendor, products and fixed versions.
function parseAffected(aff) {
  const prods = new Map();
  const slug = (x) => String(x || "").toLowerCase().replace(/[,.()]/g, " ").replace(/\s+/g, " ").trim().replace(/ (inc|incorporated|ltd|limited|llc|corp|corporation|co|gmbh|ag|sa|plc)$/, "").replace(/ /g, "_");
  (aff || []).forEach((a) => (a.affectedData || []).forEach((d) => {
    const cpe = String((d.cpes || [])[0] || "").split(":");
    const vendor = cpe[3] && cpe[3] !== "*" ? cpe[3] : slug(d.vendor);
    const product = cpe[4] && cpe[4] !== "*" ? cpe[4] : slug(d.product);
    if (!vendor || vendor === "n/a") return;
    const key = vendor + ":" + product;
    if (!prods.has(key)) prods.set(key, { vendor, product, ranges: [], raw: [] });
    const e = prods.get(key);
    (d.versions || []).filter((x) => (x.status || "affected") === "affected").forEach((x) => {
      const from = x.version && x.version !== "0" && x.version !== "*" ? x.version : "";
      const raw = { si: (x.lessThan || x.lessThanOrEqual) ? from : "", se: "", ei: x.lessThanOrEqual || "", ee: x.lessThan || "", v: (!x.lessThan && !x.lessThanOrEqual) ? from : "" };
      let r = "";
      if (raw.si) r += "from " + raw.si + " ";
      if (raw.ee) r += "before " + raw.ee + " (fixed in " + raw.ee + ")";
      else if (raw.ei) r += "up to and including " + raw.ei;
      else if (raw.v) r += "version " + raw.v;
      r = r.trim();
      if (e.raw.length < 12) e.raw.push(raw);
      if (r && e.ranges.length < 6 && !e.ranges.includes(r)) e.ranges.push(r);
    });
  }));
  return Array.from(prods.values()).slice(0, 20);
}
function fromNvd(v) {
  const c = v.cve || {};
  const desc = ((c.descriptions || []).find((d) => d.lang === "en") || {}).value || "";
  let prods = parseCpes(c.configurations);
  if (!prods.length) prods = parseAffected(c.affected);
  return {
    id: c.id, pub: c.published, status: c.vulnStatus || "",
    desc: desc.slice(0, 900), cvss: pickCvss(c.metrics), prods,
    refs: (c.references || []).filter((r) => (r.tags || []).length).concat((c.references || []).filter((r) => !(r.tags || []).length)).slice(0, 8).map((r) => ({ url: r.url, tags: r.tags || [] })),
    cwe: ((c.weaknesses || []).flatMap((w) => (w.description || []).map((d) => d.value)).filter((x) => /^CWE-\d+/.test(x)))[0] || "",
    vendor: prods[0] ? prods[0].vendor : "", product: prods[0] ? prods[0].product : "",
    kev: c.cisaExploitAdd ? { added: c.cisaExploitAdd, due: c.cisaActionDue, action: c.cisaRequiredAction, name: c.cisaVulnerabilityName } : null
  };
}

function mergeKev(it, k) {
  it.kev = it.kev || {};
  it.kev.added = it.kev.added || k.dateAdded;
  it.kev.due = it.kev.due || k.dueDate;
  it.kev.action = it.kev.action || k.requiredAction;
  it.kev.name = it.kev.name || k.vulnerabilityName;
  it.kev.rw = k.knownRansomwareCampaignUse === "Known";
  if (!it.vendor) it.vendor = k.vendorProject;
  if (!it.product) it.product = k.product;
  it.kvendor = k.vendorProject; it.kproduct = k.product;
  if (!it.desc) it.desc = k.shortDescription;
}

async function loadKev() {
  for (const u of KEV_URLS) {
    try { const j = await getJSON(u); if (j && j.vulnerabilities) return j.vulnerabilities; } catch (e) {}
  }
  return [];
}

async function loadEpss(ids) {
  const map = {};
  const chunks = [];
  for (let i = 0; i < ids.length; i += 100) chunks.push(ids.slice(i, i + 100));
  const worker = async () => {
    while (chunks.length) {
      const c = chunks.shift();
      try {
        const j = await getJSON("https://api.first.org/data/v1/epss?cve=" + c.join(","));
        (j.data || []).forEach((d) => { map[d.cve] = { e: parseFloat(d.epss), p: parseFloat(d.percentile) }; });
      } catch (e) {}
    }
  };
  await Promise.all([worker(), worker(), worker(), worker()]);
  return map;
}

async function build(days) {
  const t0 = Date.now();
  const end = new Date(), start = new Date(end.getTime() - days * DAY);
  const notes = [];
  const [kevAll, pub, kq] = await Promise.all([
    loadKev(),
    nvdQuery("pubStartDate=" + nvdDate(start) + "&pubEndDate=" + nvdDate(end)).catch((e) => { notes.push("NVD new CVEs: " + e.message); return null; }),
    nvdQuery("kevStartDate=" + nvdDate(start) + "&kevEndDate=" + nvdDate(end)).catch((e) => { notes.push("NVD newly exploited: " + e.message); return null; })
  ]);
  if (!pub && !kq && !kevAll.length) throw new Error("All sources failed: " + notes.join("; "));
  const kevIdx = new Map(kevAll.map((k) => [k.cveID, k]));
  const map = new Map();
  (pub || []).forEach((v) => { const it = fromNvd(v); if (it.id) map.set(it.id, it); });
  (kq || []).forEach((v) => { const it = fromNvd(v); if (!it.id) return; it.newKev = true; map.set(it.id, it); });
  const cut = start.getTime() - DAY;
  kevAll.forEach((k) => {
    if (new Date(k.dateAdded).getTime() >= cut && !map.has(k.cveID)) {
      map.set(k.cveID, { id: k.cveID, pub: k.dateAdded, desc: k.shortDescription, cvss: null, prods: [], refs: [], cwe: (k.cwes || [])[0] || "", vendor: k.vendorProject, product: k.product, newKev: true });
    }
  });
  map.forEach((it) => { const k = kevIdx.get(it.id); if (k) mergeKev(it, k); });
  const items = Array.from(map.values());
  const ep = await loadEpss(items.map((i) => i.id));
  items.forEach((it) => { it.epss = ep[it.id] || null; });
  recordHealth([
    { id: "core-kev", name: "CISA KEV", ok: kevAll.length > 0, error: kevAll.length ? "" : "no data" },
    { id: "core-nvd", name: "NIST NVD", ok: !!(pub && kq), error: notes.join("; ") },
    { id: "core-epss", name: "FIRST EPSS", ok: items.length === 0 || Object.keys(ep).length > 0, error: "no scores returned" }
  ]).catch(() => {});
  return {
    t: Date.now(), days, buildMs: Date.now() - t0, partial: !pub || !kq, notes,
    sources: { kev: kevAll.length, nvd: (pub || []).length + (kq || []).length, epss: Object.keys(ep).length },
    kevIds: kevAll.map((k) => k.cveID), items
  };
}

function getBuild(days) {
  if (!inflight.has(days)) {
    const p = build(days)
      .then((d) => { cache.set(days, d); return d; })
      .finally(() => inflight.delete(days));
    p.catch(() => {});
    inflight.set(days, p);
  }
  return inflight.get(days);
}

const cacheGz = new Map();
// Light version for first load: only what can be ACT NOW (on KEV, or CVSS 9+ with EPSS 50%+)
const topCache = new Map();
function topOf(data, feedCves) {
  const k = data.t + ":" + data.days;
  const hit = topCache.get(data.days);
  if (hit && hit.k === k) return hit.d;
  const keep = data.items.filter((it) => it.kev || (it.cvss && it.cvss.s >= 9 && it.epss && it.epss.e >= 0.5));
  const d = Object.assign({}, data, { items: keep, top: true, totalItems: data.items.length, allIds: data.items.map((it) => it.id) });
  topCache.set(data.days, { k, d });
  return d;
}
function signedIn(req) { return !!req.headers.get("x-ms-client-principal"); }
function send(req, data, status, key) {
  const etag = "\"" + key + "-" + data.t + "\"";
  const headers = { "Content-Type": "application/json", "Cache-Control": "no-cache", ETag: etag, Vary: "Accept-Encoding" };
  if ((req.headers.get("if-none-match") || "") === etag) { addUsage(300); return { status: 304, headers }; }
  let body;
  if (/gzip/.test(req.headers.get("accept-encoding") || "")) {
    let gz = cacheGz.get(key);
    if (!gz || gz.t !== data.t) { gz = { t: data.t, buf: zlib.gzipSync(JSON.stringify(data)) }; cacheGz.set(key, gz); }
    headers["Content-Encoding"] = "gzip";
    body = gz.buf;
  } else body = Buffer.from(JSON.stringify(data));
  addUsage(body.length + PAGE_EST);
  return { status: status || 200, body, headers };
}

app.http("vulnwindow", {
  methods: ["GET"],
  authLevel: "anonymous",
  handler: async (req) => {
    { const g = pageGuard(req); if (g) return g; }
    const days = parseInt(req.query.get("days") || "7", 10);
    if (!DAYS_OK.includes(days)) return { status: 400, jsonBody: { error: "days must be one of " + DAYS_OK.join(", ") } };
    const wantFull = req.query.get("full") === "1";
    let full = wantFull;
    if (full) {
      const u = await getUsage().catch(() => ({ pct: 0 }));
      if (u.pct >= 80 && !signedIn(req)) full = false;
      else if (!signedIn(req)) { const r = LIM.take("full:" + LIM.clientIp(req), 20, 20 / 60, 1); if (!r.ok) full = false; }
    }
    const pack = async (d) => {
      if (full) return send(req, d, 200, "f" + days);
      let t = topOf(d, null);
      if (wantFull) t = Object.assign({}, t, { limited: true });
      return send(req, t, 200, "t" + days + (wantFull ? "x" : ""));
    };
    const hit = cache.get(days);
    const fresh = hit && Date.now() - hit.t < TTL;
    if (fresh) return pack(hit);
    const p = getBuild(days);
    if (hit) return pack(hit);
    try {
      const d = await Promise.race([p, sleep(WAIT_MS).then(() => null)]);
      if (d) return pack(d);
      return { status: 202, jsonBody: { building: true }, headers: { "Cache-Control": "no-store" } };
    } catch (e) {
      return { status: 502, jsonBody: { error: String(e.message || e) } };
    }
  }
});

async function getWindow(days, waitMs) {
  const hit = cache.get(days);
  if (hit && Date.now() - hit.t < TTL) return hit;
  const p = getBuild(days);
  if (hit) return hit;
  return Promise.race([p, sleep(waitMs || 35000).then(() => null)]);
}
module.exports = { getWindow, DAYS_OK };
