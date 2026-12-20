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

// Dealt-with records, shared by everyone who signs in
let doneCache = null;
async function listDone() {
  if (doneCache && Date.now() - doneCache.t < 15000) return doneCache.data;
  const t = await table("vulndone");
  const out = {};
  for await (const e of t.listEntities({ queryOptions: { filter: "PartitionKey eq 'done'" } })) {
    try { out[e.rowKey] = JSON.parse(e.data); } catch (x) {}
  }
  doneCache = { t: Date.now(), data: out };
  return out;
}
async function putDone(id, rec) {
  const t = await table("vulndone");
  await t.upsertEntity({ partitionKey: "done", rowKey: rk(id), data: JSON.stringify(rec) }, "Replace");
  doneCache = null;
}
async function delDone(id) {
  const t = await table("vulndone");
  await t.deleteEntity("done", rk(id)).catch(() => {});
  doneCache = null;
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
module.exports = { listDone, putDone, delDone, recordHealth, getHealth, listSent, putSent, getCfg, putCfg };
