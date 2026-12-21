import io, json, os, re, tempfile, unittest, urllib.error
from contextlib import redirect_stdout
from unittest import mock
from mcpwatch import announce as a

STATS = {"servers": 69322, "open": 27865}
def changes(date="2026-11-23", names=("x.y/one", "x.y/two")):
    items = [{"name": n, "slug": "s", "changes": [{"kind": "auth_dropped"}], "notable": ["endpoint stopped requiring credentials"]} for n in names]
    items.append({"name": "z/routine", "slug": "r", "changes": [{"kind": "tool_changed"}], "notable": []})
    return [{"date": date, "items": items}]


class AnnounceTest(unittest.TestCase):
    def test_post_never_names_servers_and_fits(self):
        t = a.short_post(a.summary(STATS, changes()))
        self.assertLessEqual(len(t), 300)
        for n in ("x.y/one", "x.y/two", "z/routine"):
            self.assertNotIn(n, t)
        self.assertIn("2 stopped requiring auth", t)
        self.assertIn("automated", t)

    def test_long_reason_list_is_truncated_to_fit(self):
        s = {"date": "2026-11-23", "changed": 123456, "notable": 99999, "servers": 999999, "open": 1,
             "reasons": {k: 99999 for k, _ in a.LABELS}}
        self.assertLessEqual(len(a.short_post(s)), 300)

    def test_skips_without_credentials_and_posts_once_per_day(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(f"{d}/site")
            json.dump(STATS, open(f"{d}/site/stats.json", "w")); json.dump(changes(), open(f"{d}/site/changes.json", "w"))
            env = {k: "" for k in ("BLUESKY_HANDLE", "BLUESKY_APP_PASSWORD", "MASTODON_TOKEN", "MASTODON_INSTANCE", "DEVTO_API_KEY")}
            with mock.patch.dict(os.environ, env), mock.patch.object(a, "http") as h:
                self.assertEqual(a.main(["--site", f"{d}/site", "--state", f"{d}/st"]), 0)
                h.assert_not_called()  # nothing configured: nothing sent, no marker
            self.assertFalse(os.path.exists(f"{d}/st/.announced-2026-11-23"))
            with mock.patch.dict(os.environ, {**env, "MASTODON_INSTANCE": "https://m.example", "MASTODON_TOKEN": "t"}), \
                 mock.patch.object(a, "http", return_value={}) as h:
                a.main(["--site", f"{d}/site", "--state", f"{d}/st"])
                a.main(["--site", f"{d}/site", "--state", f"{d}/st"])
                self.assertEqual(h.call_count, 1)  # second run sees the marker

    def test_failure_on_one_channel_does_not_raise(self):
        import urllib.error
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(f"{d}/site")
            json.dump(STATS, open(f"{d}/site/stats.json", "w")); json.dump(changes(), open(f"{d}/site/changes.json", "w"))
            def boom(*x, **k):
                raise urllib.error.HTTPError("u", 401, "no", {}, None)
            with mock.patch.dict(os.environ, {"MASTODON_INSTANCE": "https://m.example", "MASTODON_TOKEN": "t"}), mock.patch.object(a, "http", boom):
                self.assertEqual(a.main(["--site", f"{d}/site", "--state", f"{d}/st"]), 0)

    def test_weekly_article_has_no_server_names(self):
        art = a.weekly_article(STATS, changes())["article"]["body_markdown"]
        self.assertNotIn("x.y/one", art)


class Release(unittest.TestCase):
    def test_release_post_from_changelog(self):
        from mcpwatch import announce
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "CHANGELOG.md")
            open(p, "w").write("# Changelog\n\n## 0.3.1\nShort note about pins.\n\n## 0.3.0\nOlder.\n")
            self.assertEqual(announce.changelog_entry(p, "v0.3.1"), "Short note about pins.")
            open(p, "w").write("# Changelog\n\n## 0.3.3 (2026-12-01)\nFix.\n\n## 0.3.2 (2026-12-01)\nPlugin.\n\n## 0.3.1 (2026-11-23)\nPins.\n")
            with mock.patch.object(announce, "post_bluesky", side_effect=AssertionError("posted")), \
                    mock.patch.object(announce, "post_mastodon", side_effect=AssertionError("posted")), redirect_stdout(io.StringIO()) as out:
                self.assertEqual(announce.announce_release("v0.3.3", p), 0)
            self.assertIn("not posted", out.getvalue())
            self.assertIsNone(announce.changelog_entry(p, "v9.9.9"))
            text = announce.release_post("v0.3.1", "x " * 400)
            self.assertLessEqual(len(text), 300)
            self.assertTrue(text.startswith("mcpwatch v0.3.1: ") and text.endswith("https://www.mcpwatch.io"))
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(announce.main(["--release", "v9.9.9", "--changelog", p]), 0)
            self.assertIn("no CHANGELOG entry", out.getvalue())

    def test_every_url_is_clickable_on_bluesky(self):
        from mcpwatch import announce
        t = "café demo: https://github.com/a/b/tree/main/x and https://www.mcpwatch.io."
        f = announce.link_facets(t)
        self.assertEqual([x["features"][0]["uri"] for x in f], ["https://github.com/a/b/tree/main/x", "https://www.mcpwatch.io"])
        b = t.encode()
        self.assertEqual(b[f[0]["index"]["byteStart"]:f[0]["index"]["byteEnd"]].decode(), "https://github.com/a/b/tree/main/x")

    def test_real_changelog_has_an_entry_for_the_current_version(self):
        from mcpwatch import announce
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        v = re.search(r'^version = "([^"]+)"', open(os.path.join(root, "pyproject.toml")).read(), re.M).group(1)  # no tomllib on 3.10
        self.assertIsNotNone(announce.changelog_entry(os.path.join(root, "CHANGELOG.md"), v), "add a CHANGELOG.md entry before tagging")
        self.assertNotEqual(announce.changelog_title(os.path.join(root, "CHANGELOG.md"), v), v, "give the CHANGELOG heading a ': <title>'")

    def test_release_title_from_changelog_heading(self):
        from mcpwatch import announce
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "CHANGELOG.md")
            open(p, "w").write("## 1.2.0 (2026-12-21): faster checks\nText A.\n\n## 1.1.0 (2026-12-01)\nText B.\n\n## 1.0.0: first\nText C.\n")
            self.assertEqual(announce.changelog_title(p, "v1.2.0"), "1.2.0: faster checks")
            self.assertEqual(announce.changelog_title(p, "v1.1.0"), "1.1.0")  # no title: just the version
            self.assertEqual(announce.changelog_title(p, "v1.0.0"), "1.0.0: first")
            self.assertEqual(announce.changelog_title(p, "v1.2"), "1.2")  # not a prefix match
            self.assertEqual([e[:2] for e in announce.changelog_releases(p)], [("1.2.0", "2026-12-21"), ("1.1.0", "2026-12-01"), ("1.0.0", None)])
            self.assertEqual(announce.changelog_entry(p, "v1.2.0"), "Text A.")  # a titled heading keeps its paragraph


class WeeklyShipped(unittest.TestCase):
    def test_weekly_article_counts_same_version_servers(self):
        ch = [{"date": "2026-12-08", "items": [
            {"slug": "a", "name": "p/a", "notable": ["endpoint stopped requiring credentials"], "same_version": True},
            {"slug": "b", "name": "p/b", "notable": ["endpoint stopped requiring credentials"]}]}]
        body = a.weekly_article(STATS, ch)["article"]["body_markdown"]
        self.assertIn("| stopped requiring auth | 1 | 2 | 1 |", body)

    def test_weekly_article_lists_releases_of_that_week_only(self):
        from mcpwatch import announce
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "CHANGELOG.md")
            open(p, "w").write("# Changelog\n\n## 0.4.0 (2026-11-25)\nNew thing.\n\n## 0.1.0 (2026-10-01)\nOld thing.\n")
            changes = [{"date": "2026-11-30", "items": []}, {"date": "2026-11-24", "items": []}]
            body = announce.weekly_article({"servers": 1, "open": 1}, changes, changelog=p)["article"]["body_markdown"]
            self.assertIn("## What shipped in mcpwatch this week", body)
            self.assertIn("**0.4.0**: New thing.", body)
            self.assertNotIn("Old thing", body)
            self.assertEqual(announce.changelog_entry(p, "v0.4.0"), "New thing.")
            quiet = announce.weekly_article({"servers": 1, "open": 1}, [{"date": "2026-12-20", "items": []}], changelog=p)
            self.assertNotIn("What shipped", quiet["article"]["body_markdown"])


class DeleteRelease(unittest.TestCase):
    def test_deletes_only_exact_release_posts(self):
        from mcpwatch import announce
        calls = []

        def fake(method, url, body=None, headers=None, timeout=20):
            calls.append((method, url, body))
            if url.endswith("verify_credentials"):
                return {"id": "1"}
            if "/statuses?" in url:
                return [{"id": "a", "content": "<p>mcpwatch v0.3.3: Fix.</p>"}, {"id": "b", "content": "<p>mcpwatch v0.3.2: Plugin.</p>"},
                        {"id": "c", "content": "<p>Radar: mcpwatch v0.3.3: is not a release post</p>"}, {"id": "d", "content": "<p>mcpwatch v0.3.33: other</p>"}]
            if url.endswith("createSession"):
                return {"did": "did:x", "accessJwt": "t"}
            if "listRecords" in url:
                return {"records": [{"uri": "at://did:x/app.bsky.feed.post/r1", "value": {"text": "mcpwatch v0.3.4: Fix."}},
                                    {"uri": "at://did:x/app.bsky.feed.post/r2", "value": {"text": "mcpwatch v0.3.5: Final."}}]}
            return {}
        env = {"MASTODON_INSTANCE": "https://m.example", "MASTODON_TOKEN": "t", "BLUESKY_HANDLE": "h", "BLUESKY_APP_PASSWORD": "p"}
        with mock.patch.object(announce, "http", side_effect=fake), mock.patch.dict(os.environ, env), redirect_stdout(io.StringIO()):
            done = announce.delete_release_posts(["v0.3.3", "0.3.4"])
        self.assertEqual(done, {"bluesky": 1, "mastodon": 1})
        self.assertIn(("DELETE", "https://m.example/api/v1/statuses/a", None), calls)
        self.assertEqual([b["rkey"] for m, u, b in calls if u.endswith("deleteRecord")], ["r1"])


class Devto(unittest.TestCase):
    def test_no_shared_canonical_and_readable_422(self):
        from mcpwatch import announce
        art = announce.weekly_article({"servers": 1, "open": 1}, [{"date": "2026-11-30", "items": []}])
        self.assertNotIn("canonical_url", art["article"])  # one canonical for every week made dev.to refuse week 2
        err = urllib.error.HTTPError("u", 422, "x", {}, io.BytesIO(b'{"error":"Canonical url has already been taken <x>","status":422}'))
        with mock.patch.object(announce, "http", side_effect=err), mock.patch.dict(os.environ, {"DEVTO_API_KEY": "k"}):
            self.assertEqual(announce.post_devto(art), "failed (HTTP 422: Canonical url has already been taken x)")
