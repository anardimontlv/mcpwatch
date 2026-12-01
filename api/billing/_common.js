// Shared by /api/billing/*: everything here is unreachable unless BILLING_ENABLED is set.
const L = require("../_lib");

const PLAN_PRODUCT = (plan) => ({ pro: process.env.DODO_PRODUCT_PRO, team: process.env.DODO_PRODUCT_TEAM }[plan]);

// Dodo product id -> plan
function planOfProduct(id) {
  if (id && id === process.env.DODO_PRODUCT_TEAM) return "team";
  if (id && id === process.env.DODO_PRODUCT_PRO) return "pro";
  return null;
}

// Dodo subscription status -> ours (EFFECTIVE_PLAN and mcpwatch/digest.py read ours). Dodo statuses: pending, active,
// on_hold (renewal payment failed), paused, cancelled, failed, expired (OpenAPI list_subscriptions_handler, 2026-12-01).
// on_hold gets the past_due 7-day grace; pending (never paid) maps to nothing and is ignored.
// Keep in step with STATUS in mcpwatch/billing_sync.py.
const STATUS = { active: "active", on_hold: "past_due", past_due: "past_due", paused: "paused",
  cancelled: "canceled", expired: "canceled", failed: "canceled" };

// POST bodies for checkout/portal: billing on, valid manage token. Disabled looks like a missing route.
async function billingUser(req) {
  if (!L.billingEnabled()) throw new L.HttpError(404, "not found");
  const body = await L.readJson(req);
  if (typeof body.token !== "string" || !L.TOKEN.test(body.token)) throw new L.HttpError(403, "invalid or expired manage link");
  await L.ensureSchema();
  if (await L.limited("bill-ip", L.clientIp(req), 30)) throw new L.HttpError(429, "too many requests, try again in an hour");
  const user = await L.tokenUser("manage", body.token);
  if (!user) throw new L.HttpError(403, "invalid or expired manage link");
  return { body, user };
}

module.exports = { PLAN_PRODUCT, planOfProduct, STATUS, billingUser };
