// POST /api/billing/portal {token (manage)} -> {url} of a Dodo customer portal session (cancel, card, invoices).
// POST /customers/{customer_id}/customer-portal/session?return_url=... -> {link}. Sessions are short-lived: create one
// per click, never store it. Checked 2026-12-01:
//   https://docs.dodopayments.com/api-reference/customers/create-customer-portal-session
const L = require("../_lib");
const { billingUser } = require("./_common");

module.exports = L.handler(async (req, res) => {
  const { user } = await billingUser(req);
  if (!user.billing_customer_id) throw new L.HttpError(409, "no billing account yet: upgrade first");
  const s = await L.billing("POST", `/customers/${encodeURIComponent(user.billing_customer_id)}/customer-portal/session?return_url=${
    encodeURIComponent("https://www.mcpwatch.io/watch")}`);
  const url = s && s.link;
  if (!url || !/^https:\/\//.test(url)) throw new L.HttpError(502, "the billing provider is unavailable, try again shortly");
  L.send(res, 200, { ok: true, url });
});
