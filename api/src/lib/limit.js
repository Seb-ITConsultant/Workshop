// Simple in-memory token buckets. Each running instance keeps its own counts.
const buckets = new Map();
function clientIp(req) {
  const h = (n) => (req.headers && req.headers.get(n)) || "";
  return (h("x-azure-clientip") || h("x-forwarded-for").split(",")[0] || h("x-client-ip") || "unknown").trim().replace(/:\d+$/, "");
}
// cap = burst size, perMin = sustained requests per minute, cost = tokens this request uses
function take(id, cap, perMin, cost) {
  const now = Date.now();
  let b = buckets.get(id);
  if (!b) { b = { t: cap, at: now }; buckets.set(id, b); }
  b.t = Math.min(cap, b.t + ((now - b.at) / 60000) * perMin);
  b.at = now;
  const c = cost || 1;
  if (b.t >= c) { b.t -= c; return { ok: true, remaining: Math.floor(b.t), limit: perMin }; }
  return { ok: false, remaining: 0, limit: perMin, retry: Math.max(1, Math.ceil(((c - b.t) / perMin) * 60)) };
}
setInterval(() => { const cut = Date.now() - 15 * 60000; buckets.forEach((b, k) => { if (b.at < cut) buckets.delete(k); }); }, 5 * 60000).unref();
function headers(r) {
  const h = { "X-RateLimit-Limit": String(r.limit) + "/min", "X-RateLimit-Remaining": String(r.remaining) };
  if (!r.ok) h["Retry-After"] = String(r.retry);
  return h;
}
// For the page's own endpoints: generous per visitor limit
function pageGuard(req, name) {
  const ip = clientIp(req);
  if (!ip || ip === "unknown") return null;
  const r = take("page:" + ip, 240, 180, 1);
  if (r.ok) return null;
  return { status: 429, headers: Object.assign({ "Content-Type": "application/json", "Cache-Control": "no-store" }, headers(r)), jsonBody: { error: "Too many requests from this address. Try again in " + r.retry + " seconds." } };
}
module.exports = { take, clientIp, headers, pageGuard };
