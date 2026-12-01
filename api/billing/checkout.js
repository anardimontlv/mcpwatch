// POST /api/billing/checkout {token (manage), plan: "pro"|"team"} -> {url} of a Dodo Payments hosted checkout.
// POST /checkouts {product_cart:[{product_id, quantity}], customer: {email, name} | {customer_id}, metadata, return_url}
// -> {session_id, checkout_url}; metadata is copied onto the subscription and its webhooks. Checked 2026-12-01:
//   https://docs.dodopayments.com/developer-resources/checkout-session, https://docs.dodopayments.com/api-reference/metadata
// return_url carries no token: Dodo appends its own query (subscription_id, status) and we don't hand it our secrets.
const L = require("../_lib");
const { PLAN_PRODUCT, billingUser, userSig } = require("./_common");

module.exports = L.handler(async (req, res) => {
  const { body, user } = await billingUser(req);
  const product = PLAN_PRODUCT(body.plan);
  if (!["pro", "team"].includes(body.plan) || !product) throw new L.HttpError(400, "unknown plan");
  if (!process.env.DODO_WEBHOOK_SECRET) throw new L.HttpError(503, "checkout is not available yet");
  if (user.plan !== "free") throw new L.HttpError(409, "you already have a paid plan: use Manage billing to change it");
  const s = await L.billing("POST", "/checkouts", {
    product_cart: [{ product_id: product, quantity: 1 }],
    customer: user.billing_customer_id ? { customer_id: user.billing_customer_id } : { email: user.email, name: user.email.split("@")[0] },
    metadata: { user_id: String(user.id), user_sig: userSig(String(user.id)) },
    return_url: "https://www.mcpwatch.io/watch?billing=done",
  });
  const url = s && s.checkout_url;
  if (!url || !/^https:\/\//.test(url)) throw new L.HttpError(503, "checkout is not available yet");
  L.send(res, 200, { ok: true, url });
});
