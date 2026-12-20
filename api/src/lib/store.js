// Azure Table Storage helpers for the Vulnerability Alerts tool. Uses the STORAGE_CONNECTION app setting.
const { TableClient } = require("@azure/data-tables");
const made = new Set();
async function table(name) {
  if (!process.env.STORAGE_CONNECTION) throw new Error("STORAGE_CONNECTION is not set");
  const t = TableClient.fromConnectionString(process.env.STORAGE_CONNECTION, name);
  if (!made.has(name)) { await t.createTable().catch(() => {}); made.add(name); }
  return t;
}
const rk = (s) => String(s).replace(/[\/\\#?\u0000-\u001f]/g, "_").slice(0, 200);

// Dealt-with notes are kept in each browser only. This removes the table used by an earlier version, once per instance.
let purged = false;
async function purgeOldNotes() {
  if (purged || !process.env.STORAGE_CONNECTION) return;
  purged = true;
  try { await TableClient.fromConnectionString(process.env.STORAGE_CONNECTION, "vulndone").deleteTable(); } catch (e) {}
}

// Source health: last success and last failure per source
let healthMem = {}, healthWritten = 0;
async function recordHealth(results) {
  const now = Date.now();
  results.forEach((r) => {
    const h = healthMem[r.id] || {};
    if (r.ok) { h.lastOk = now; h.err = ""; delete h.failSince; } else { h.lastErr = now; h.err = String(r.error || "").slice(0, 160); if (!h.failSince) h.failSince = now; }
    h.name = r.name; healthMem[r.id] = h;
  });
  if (!process.env.STORAGE_CONNECTION || now - healthWritten < 5 * 60000) return;
  healthWritten = now;
  try {
    const t = await table("vulnhealth");
    let saved = {};
    try { saved = JSON.parse((await t.getEntity("health", "all")).data); } catch (x) {}
    Object.keys(healthMem).forEach((k) => { saved[k] = Object.assign({}, saved[k] || {}, healthMem[k]); });
    healthMem = saved;
    await t.upsertEntity({ partitionKey: "health", rowKey: "all", data: JSON.stringify(saved) }, "Replace");
  } catch (x) {}
}
let healthLoaded = false;
async function getHealth() {
  if (!healthLoaded && process.env.STORAGE_CONNECTION) {
    healthLoaded = true;
    try { const t = await table("vulnhealth"); const saved = JSON.parse((await t.getEntity("health", "all")).data); Object.keys(saved).forEach((k) => { healthMem[k] = Object.assign({}, saved[k], healthMem[k] || {}); }); } catch (x) {}
  }
  return healthMem;
}
// Email alert log (one row per CVE emailed) and settings
let sentCache = null;
async function listSent() {
  if (sentCache && Date.now() - sentCache.t < 15000) return sentCache.data;
  const t = await table("vulnsent");
  const out = {};
  for await (const e of t.listEntities({ queryOptions: { filter: "PartitionKey eq 'sent'" } })) { try { out[e.rowKey] = JSON.parse(e.data); } catch (x) {} }
  sentCache = { t: Date.now(), data: out };
  return out;
}
async function putSent(id, rec) {
  const t = await table("vulnsent");
  await t.upsertEntity({ partitionKey: "sent", rowKey: rk(id), data: JSON.stringify(rec) }, "Replace");
  sentCache = null;
}
async function getCfg(name, def) {
  try { const t = await table("vulncfg"); return JSON.parse((await t.getEntity("cfg", rk(name))).data); } catch (e) { return def; }
}
async function putCfg(name, val) {
  const t = await table("vulncfg");
  await t.upsertEntity({ partitionKey: "cfg", rowKey: rk(name), data: JSON.stringify(val) }, "Replace");
}
// Bandwidth meter: bytes served by the alerts functions this calendar month (plus an estimate for page loads)
const LIMIT_GB = 100;
let use = { m: "", bytes: 0, loaded: false, savedAt: 0, saved: 0 };
const monthKey = () => new Date().toISOString().slice(0, 7);
async function usageLoad() {
  if (use.loaded || !process.env.STORAGE_CONNECTION) { use.loaded = true; return; }
  use.loaded = true;
  try { const t = await table("vulncfg"); const d = JSON.parse((await t.getEntity("usage", monthKey())).data); use.m = monthKey(); use.bytes = Math.max(use.bytes, d.bytes || 0); use.saved = use.bytes; } catch (e) {}
}
function addUsage(n) {
  const m = monthKey();
  if (use.m !== m) { use.m = m; use.bytes = 0; use.saved = 0; }
  use.bytes += n;
  if (process.env.STORAGE_CONNECTION && Date.now() - use.savedAt > 5 * 60000) {
    use.savedAt = Date.now();
    (async () => {
      try {
        const t = await table("vulncfg");
        let prev = 0; try { prev = JSON.parse((await t.getEntity("usage", m)).data).bytes || 0; } catch (e) {}
        const add = use.bytes - use.saved; use.saved = use.bytes;
        const total = prev + Math.max(0, add);
        await t.upsertEntity({ partitionKey: "usage", rowKey: m, data: JSON.stringify({ bytes: total }) }, "Replace");
        use.bytes = Math.max(use.bytes, total); use.saved = use.bytes;
      } catch (e) {}
    })();
  }
}
async function getUsage() { await usageLoad(); if (use.m !== monthKey()) { use.m = monthKey(); use.bytes = 0; use.saved = 0; } return { month: use.m, gb: Math.round(use.bytes / 1e7) / 100, limitGb: LIMIT_GB, pct: Math.round((use.bytes / (LIMIT_GB * 1e9)) * 1000) / 10 }; }
module.exports = { addUsage, getUsage, purgeOldNotes, recordHealth, getHealth, listSent, putSent, getCfg, putCfg };
