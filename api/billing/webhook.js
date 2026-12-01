// POST /api/billing/webhook: Dodo Payments notifications (Standard Webhooks). Checked 2026-12-01:
//   https://docs.dodopayments.com/developer-resources/webhooks (manual verification): signed content is
//   `${webhook-id}.${webhook-timestamp}.${rawBody}`, key = base64-decode(secret without "whsec_"), HMAC-SHA256, base64;
//   header `webhook-signature` holds space-separated `v1,<b64>` (any match passes: rotation overlap); timestamps more
//   than 5 min off are rejected. `webhook-id` is the dedupe key.
//   envelope {business_id, type, timestamp, data}; subscription data {payload_type: "Subscription", subscription_id,
//   status, product_id, customer: {customer_id, email}, metadata}. Respond 2xx fast; order is not guaranteed.
// Never logs the body or the signature.
const crypto = require("crypto");
const L = require("../_lib");
const { planOfProduct, STATUS, signedUid } = require("./_common");

const MAX_RAW = 512 * 1024;
const SKEW_S = 300;

async function rawBody(req) {
  const chunks = [];
  let n = 0;
  for await (const c of req) {
    n += c.length;
    if (n > MAX_RAW) throw new L.HttpError(413, "body too large");
    chunks.push(Buffer.from(c));
  }
  return Buffer.concat(chunks);
}

// true only for a fresh, correctly signed body.
function verify(raw, headers, secret, nowMs = Date.now()) {
  const id = headers["webhook-id"], ts = headers["webhook-timestamp"], sig = headers["webhook-signature"];
  if (!secret || typeof id !== "string" || !id || typeof sig !== "string" || !/^\d{1,12}$/.test(ts || "")) return false;
  if (Math.abs(nowMs / 1000 - Number(ts)) > SKEW_S) return false;
  const key = Buffer.from(secret.replace(/^whsec_/, ""), "base64");
  const want = crypto.createHmac("sha256", key).update(`${id}.${ts}.`).update(raw).digest();
  return sig.split(" ").reduce((ok, part) => {
    const [v, b64] = part.split(",", 2);
    const got = v === "v1" && b64 ? Buffer.from(b64, "base64") : null;
    return (got && got.length === want.length && crypto.timingSafeEqual(got, want)) || ok;
  }, false);
}

// Which of our users an event is for: metadata signed by our checkout, then ids we already stored, then the customer's
// email only for a confirmed user with no subscription on file (checkout emails are unverified: a stranger may gift a
// plan to a free user, never replace a paying user's subscription).
async function bindUser(d) {
  const uid = signedUid(d.metadata);
  if (uid) {
    const rows = await L.sql(`SELECT id FROM users WHERE id = $1 AND confirmed`, [uid]);
    if (rows.length) return rows[0].id;
  }
  const cust = d.customer && d.customer.customer_id;
  const rows = await L.sql(`SELECT id FROM users WHERE (billing_subscription_id = $1 OR billing_customer_id = $2) AND confirmed`,
    [d.subscription_id || null, cust || null]);
  if (rows.length === 1) return rows[0].id;
  const email = d.customer && typeof d.customer.email === "string" ? d.customer.email.trim().toLowerCase() : "";
  if (!email) return null;
  const byEmail = await L.sql(`SELECT id FROM users WHERE email = $1 AND confirmed AND billing_subscription_id IS NULL`, [email]);
  return byEmail.length === 1 ? byEmail[0].id : null;
}

// Applies one subscription event as a snapshot; an older event than the last one applied changes nothing.
async function apply(ev) {
  const d = ev.data || {};
  if (d.payload_type !== "Subscription" || typeof d.subscription_id !== "string") return "ignored";
  const plan = planOfProduct(d.product_id);
  const status = STATUS[d.status];
  if (!plan || !status) return "ignored";
  const userId = await bindUser(d);
  if (!userId) { console.error(`billing webhook: ${ev.type} matched no user`); return "unbound"; }
  const at = typeof ev.timestamp === "string" && !Number.isNaN(Date.parse(ev.timestamp)) ? ev.timestamp : new Date().toISOString();
  await L.sql(
    `UPDATE users SET plan = $2, plan_status = $3, billing_subscription_id = $4, billing_customer_id = COALESCE($5, billing_customer_id),
       plan_updated_at = $6::timestamptz,
       past_due_since = CASE WHEN $3 = 'past_due' THEN COALESCE(past_due_since, $6::timestamptz) ELSE NULL END
     WHERE id = $1 AND (plan_updated_at IS NULL OR plan_updated_at < $6::timestamptz)`,
    [userId, plan, status, d.subscription_id, (d.customer && d.customer.customer_id) || null, at]);
  return "applied";
}

module.exports = L.handler(async (req, res) => {
  if (!L.billingEnabled()) throw new L.HttpError(404, "not found");
  if (req.method !== "POST") throw new L.HttpError(405, "POST only");
  const raw = await rawBody(req);
  if (!verify(raw, req.headers, process.env.DODO_WEBHOOK_SECRET)) throw new L.HttpError(401, "invalid signature");
  const eventId = req.headers["webhook-id"];
  if (eventId.length > 100) throw new L.HttpError(400, "webhook-id too long");
  let ev;
  try { ev = JSON.parse(raw.toString("utf8")); } catch (_) { throw new L.HttpError(400, "invalid JSON"); }
  await L.ensureSchema();
  const fresh = await L.sql(`INSERT INTO webhook_events (event_id) VALUES ($1) ON CONFLICT DO NOTHING RETURNING event_id`, [eventId]);
  if (!fresh.length) return L.send(res, 200, { ok: true, duplicate: true });
  try {
    L.send(res, 200, { ok: true, result: await apply(ev) });
  } catch (e) {
    // let Dodo's retry run it again: forget the event id, answer non-2xx
    await L.sql(`DELETE FROM webhook_events WHERE event_id = $1`, [eventId]).catch(() => {});
    throw e;
  }
});
module.exports.verify = verify;
module.exports.apply = apply;
