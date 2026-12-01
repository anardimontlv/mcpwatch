#!/usr/bin/env python3
"""Daily billing reconciliation: make every user's plan agree with Dodo Payments (repairs missed or failed webhooks).

  python -m mcpwatch.billing_sync [--dry-run]

Lists subscriptions from Dodo, then fixes users whose plan/status disagree. Users we think are paid but whose
subscription isn't live in the list are fetched one by one (it may be cancelled). Skips cleanly without DODO_API_KEY
or DATABASE_URL, and never fails the pipeline (sanitized message, exit 0). Stdlib only.

Dodo Payments API (checked 2026-12-01, docs.dodopayments.com/api-reference):
  GET /subscriptions?page_size=100&page_number=N (from 0) -> {items: [...]}; status filters one value only, so we list all
  GET /subscriptions/{subscription_id} -> the subscription
  subscription {subscription_id, status, product_id, customer: {customer_id}, metadata}
"""
import argparse, hashlib, hmac, json, os, re, sys, urllib.parse, urllib.request

from mcpwatch.digest import neon_query

BASES = {"live": "https://live.dodopayments.com", "test": "https://test.dodopayments.com"}
PAGE = 100
# Dodo status -> ours; keep in step with STATUS in api/billing/_common.js. pending maps to nothing (never paid).
STATUS = {"active": "active", "on_hold": "past_due", "past_due": "past_due", "paused": "paused",
          "cancelled": "canceled", "expired": "canceled", "failed": "canceled"}
LIVE = ("active", "past_due", "paused")  # ours


def signed_uid(md):
    """metadata.user_id only when our checkout's user_sig matches (same as signedUid in api/billing/_common.js)."""
    secret, uid, sig = os.environ.get("DODO_WEBHOOK_SECRET", ""), str((md or {}).get("user_id") or ""), (md or {}).get("user_sig")
    if not secret or not re.fullmatch(r"\d{1,18}", uid) or not isinstance(sig, str) or not re.fullmatch(r"[0-9a-f]{32}", sig):
        return None
    want = hmac.new(secret.encode(), f"mcpwatch-checkout:{uid}".encode(), hashlib.sha256).hexdigest()[:32]
    return uid if hmac.compare_digest(sig, want) else None


def dodo_get(path):
    base = BASES["live" if os.environ.get("DODO_ENV") == "live" else "test"]
    req = urllib.request.Request(base + path, headers={"Authorization": f"Bearer {os.environ['DODO_API_KEY']}", "User-Agent": "mcpwatch-billing-sync/0.2"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def plan_of(sub, products):
    for plan in ("team", "pro"):
        if products.get(plan) and products[plan] == sub.get("product_id"):
            return plan
    return None


def list_subscriptions(get):
    subs, n = [], 0
    while True:
        items = get(f"/subscriptions?page_size={PAGE}&page_number={n}").get("items") or []
        subs += items
        if len(items) < PAGE:
            return subs
        n += 1


def reconcile(query, get, products, dry_run=False):
    """Returns the number of users fixed. `query` and `get` are injected (tests use fakes)."""
    users = query("SELECT id, plan, plan_status, billing_subscription_id, billing_customer_id FROM users "
                  "WHERE confirmed AND (billing_subscription_id IS NOT NULL OR plan <> 'free')", [])
    by_sub = {u["billing_subscription_id"]: u for u in users if u.get("billing_subscription_id")}
    by_id = {u["id"]: u for u in users}
    seen, fixes = set(), []
    for s in list_subscriptions(get):
        plan, status, sid = plan_of(s, products), STATUS.get(s.get("status")), s.get("subscription_id")
        if not plan or status not in LIVE or not sid:
            continue  # not one of our products, or not live (dead ones are checked one by one below)
        u = by_sub.get(sid)
        uid = signed_uid(s.get("metadata"))
        if not u and uid:
            u = by_id.get(uid) or {"id": uid}  # paid but never recorded (webhook missed): bind by our own metadata
            if not by_id.get(uid) and not query("SELECT id FROM users WHERE id = $1 AND confirmed", [uid]):
                continue
        if not u:
            continue
        seen.add(sid)
        if (u.get("plan"), u.get("plan_status"), u.get("billing_subscription_id")) != (plan, status, sid):
            fixes.append((u["id"], plan, status, sid, (s.get("customer") or {}).get("customer_id")))
    for sub_id, u in by_sub.items():  # paid in our DB but not listed as live: ask for that subscription directly
        if sub_id in seen or u.get("plan_status") == "canceled":
            continue
        s = get(f"/subscriptions/{urllib.parse.quote(sub_id)}") or {}
        status = STATUS.get(s.get("status"))
        if status and status != u.get("plan_status"):
            fixes.append((u["id"], plan_of(s, products) or u.get("plan") or "free", status, sub_id, (s.get("customer") or {}).get("customer_id")))
    for uid, plan, status, sub_id, cust in fixes:
        if not dry_run:
            query("UPDATE users SET plan = $2, plan_status = $3, billing_subscription_id = $4, "
                  "billing_customer_id = COALESCE($5, billing_customer_id), plan_updated_at = now(), "
                  "past_due_since = CASE WHEN $3 = 'past_due' THEN COALESCE(past_due_since, now()) ELSE NULL END WHERE id = $1",
                  [uid, plan, status, sub_id, cust])
    print(f"billing-sync: {len(fixes)} user(s) {'would be ' if dry_run else ''}fixed")
    return len(fixes)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    if not os.environ.get("DODO_API_KEY") or not os.environ.get("DATABASE_URL"):
        print("billing-sync: DODO_API_KEY or DATABASE_URL not set, skipping")
        return 0
    try:
        reconcile(neon_query, dodo_get, {"pro": os.environ.get("DODO_PRODUCT_PRO"), "team": os.environ.get("DODO_PRODUCT_TEAM")}, a.dry_run)
    except Exception as e:  # sanitized: never print bodies, keys or addresses
        print(f"billing-sync: failed ({type(e).__name__}{': HTTP ' + str(e.code) if hasattr(e, 'code') else ''})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
