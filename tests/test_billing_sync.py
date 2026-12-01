"""mcpwatch.billing_sync: reconciliation against Dodo Payments with fakes (no network)."""
import io, os, unittest
from contextlib import redirect_stdout
from unittest import mock
from mcpwatch import billing_sync

SECRET = "whsec_test"
os.environ["DODO_WEBHOOK_SECRET"] = SECRET  # signed_uid reads it

PRODUCTS = {"pro": "pdt_pro", "team": "pdt_team"}


def sub(sid, status="active", product="pdt_pro", uid=None):
    return {"subscription_id": sid, "status": status, "product_id": product, "customer": {"customer_id": "cus_" + sid},
            "metadata": {"user_id": uid, "user_sig": sig(uid)} if uid else {}}


def sig(uid):
    import hashlib, hmac
    return hmac.new(SECRET.encode(), f"mcpwatch-checkout:{uid}".encode(), hashlib.sha256).hexdigest()[:32]


class FakeDB:
    def __init__(self, users):
        self.users, self.updates = {u["id"]: dict(u) for u in users}, []

    def __call__(self, q, p):
        if q.startswith("SELECT id, plan, plan_status"):
            return [dict(u) for u in self.users.values() if u.get("confirmed", True) and (u.get("billing_subscription_id") or u["plan"] != "free")]
        if q.startswith("SELECT id FROM users WHERE id = $1 AND confirmed"):
            return [{"id": p[0]}] if p[0] in self.users and self.users[p[0]].get("confirmed", True) else []
        if q.startswith("UPDATE users SET plan = $2"):
            self.updates.append(p)
            self.users[p[0]].update(plan=p[1], plan_status=p[2], billing_subscription_id=p[3])
            return []
        raise AssertionError(q)


class FakeDodo:
    def __init__(self, pages, single=None):
        self.pages, self.single, self.calls = pages, single or {}, []

    def __call__(self, path):
        self.calls.append(path)
        if path.startswith("/subscriptions?"):
            n = int(path.rsplit("page_number=", 1)[1])
            return {"items": self.pages[n] if n < len(self.pages) else []}
        return self.single[path.rsplit("/", 1)[1]]


class Reconcile(unittest.TestCase):
    def run_sync(self, db, dodo, **kw):
        with redirect_stdout(io.StringIO()) as out:
            n = billing_sync.reconcile(db, dodo, PRODUCTS, **kw)
        return n, out.getvalue()

    def test_fixes_mismatched_plans_across_pages(self):
        db = FakeDB([
            {"id": "1", "plan": "free", "plan_status": None, "billing_subscription_id": "sub_a"},     # missed activation
            {"id": "2", "plan": "pro", "plan_status": "active", "billing_subscription_id": "sub_b"},  # upgraded to team, missed
            {"id": "3", "plan": "pro", "plan_status": "active", "billing_subscription_id": "sub_c"},  # correct already
            {"id": "4", "plan": "pro", "plan_status": "active", "billing_subscription_id": "sub_d"},  # canceled, not listed
            {"id": "5", "plan": "free", "plan_status": None, "billing_subscription_id": None},       # never recorded; custom_data binds
        ])
        full = [sub(f"sub_f{i}", status="cancelled") for i in range(billing_sync.PAGE - 2)]  # a full first page
        pages = [[sub("sub_a"), sub("sub_b", product="pdt_team")] + full,
                 [sub("sub_c"), sub("sub_e", uid="5"), sub("sub_x", product="pdt_other", uid="3"), sub("sub_d", status="cancelled")]]
        dodo = FakeDodo(pages, single={"sub_d": sub("sub_d", status="cancelled")})
        n, out = self.run_sync(db, dodo)
        self.assertEqual(n, 4)
        self.assertEqual({k: (u["plan"], u["plan_status"], u["billing_subscription_id"]) for k, u in db.users.items()}, {
            "1": ("pro", "active", "sub_a"), "2": ("team", "active", "sub_b"), "3": ("pro", "active", "sub_c"),
            "4": ("pro", "canceled", "sub_d"), "5": ("pro", "active", "sub_e")})
        self.assertEqual(dodo.calls[:2], ["/subscriptions?page_size=100&page_number=0", "/subscriptions?page_size=100&page_number=1"])
        self.assertIn("/subscriptions/sub_d", dodo.calls)

    def test_on_hold_is_past_due_and_pending_is_ignored(self):
        db = FakeDB([{"id": "1", "plan": "pro", "plan_status": "active", "billing_subscription_id": "sub_a"},
                     {"id": "2", "plan": "free", "plan_status": None, "billing_subscription_id": None}])
        dodo = FakeDodo([[sub("sub_a", status="on_hold"), sub("sub_p", status="pending", uid="2")]])
        n, _ = self.run_sync(db, dodo)
        self.assertEqual((n, db.users["1"]["plan_status"], db.users["2"]["plan"]), (1, "past_due", "free"))

    def test_dry_run_and_unknown_users_change_nothing(self):
        db = FakeDB([{"id": "1", "plan": "free", "plan_status": None, "billing_subscription_id": "sub_a"},
                     {"id": "9", "plan": "free", "confirmed": False}])
        forged = dict(sub("sub_w", uid="1"), metadata={"user_id": "1"})  # unsigned (e.g. payment-link URL metadata)
        odd = dict(sub("sub_v", uid="1"), metadata={"user_id": "1", "user_sig": "é" * 32})  # must not crash the run
        pages = [[odd, sub("sub_a"), sub("sub_z", uid="9"), sub("sub_y", uid="77"), forged]]
        n, _ = self.run_sync(db, FakeDodo(pages), dry_run=True)
        self.assertEqual((n, db.updates), (1, []))

    def test_main_skips_without_key_and_never_raises(self):
        with mock.patch.dict(os.environ, {"DODO_API_KEY": "", "DATABASE_URL": "x"}), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(billing_sync.main([]), 0)
        self.assertIn("skipping", out.getvalue())
        with mock.patch.dict(os.environ, {"DODO_API_KEY": "dodo_secret_key", "DATABASE_URL": "postgresql://u:hunter2@h/db"}), \
                mock.patch.object(billing_sync, "neon_query", side_effect=RuntimeError("postgresql://u:hunter2@h/db dodo_secret_key")), \
                redirect_stdout(io.StringIO()) as out:
            self.assertEqual(billing_sync.main([]), 0)
        self.assertNotIn("hunter2", out.getvalue())
        self.assertNotIn("dodo_secret_key", out.getvalue())


if __name__ == "__main__":
    unittest.main()
