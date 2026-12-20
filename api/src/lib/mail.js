// Sends email through Azure Communication Services. App settings: ACS_CONNECTION, VULN_MAIL_FROM.
function mailReady() { return !!(process.env.ACS_CONNECTION && process.env.VULN_MAIL_FROM); }
function recipients(...names) {
  for (const n of names) { const v = String(process.env[n] || "").split(/[,;\s]+/).filter((x) => /@/.test(x)); if (v.length) return v; }
  return [];
}
async function sendMail(to, subject, html, text) {
  if (!mailReady()) throw new Error("Set ACS_CONNECTION and VULN_MAIL_FROM in the app settings");
  if (!to.length) throw new Error("No recipients set (VULN_ALERT_TO)");
  const { EmailClient } = require("@azure/communication-email");
  const client = new EmailClient(process.env.ACS_CONNECTION);
  const poller = await client.beginSend({ senderAddress: process.env.VULN_MAIL_FROM, recipients: { to: to.map((address) => ({ address })) }, content: { subject, html, plainText: text } });
  const res = await poller.pollUntilDone();
  if (res.status !== "Succeeded") throw new Error("Send status " + res.status + (res.error ? ": " + res.error.message : ""));
  return res.id;
}
module.exports = { mailReady, recipients, sendMail };
