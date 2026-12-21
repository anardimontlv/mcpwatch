"""mcp-tool-set-digest/1: the vendored reference implementation, and how the index reads and publishes digests."""
import json, os, tempfile, unittest
from unittest import mock
from mcpwatch import index, tool_set_digest as tsd

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "tool_set_digest_vectors.json")


class VectorsTest(unittest.TestCase):
    def test_published_vectors(self):
        with mock.patch("builtins.print"):  # check_vectors prints a summary line
            self.assertEqual(tsd.check_vectors(VECTORS), 0)

    def test_parsed_objects_give_the_text_digest(self):
        # the index hashes json.loads output, not raw text: same digest as the reference path for ordinary lists
        text = '[{"name":"b","description":"x","inputSchema":{"type":"object","properties":{"n":{"type":"number","default":1.0}}}},' \
               '{"name":"a","title":"A","annotations":{"readOnlyHint":true}}]'
        tools = json.loads(text)
        self.assertEqual(tsd.digests(text), (tsd.contract(tools)[0], tsd.extras(tools)[0]))


class PagedProbeTest(unittest.TestCase):
    def _run(self, pages, fail_at=None):
        calls = []

        def rpc(url, body=None, sid=None, deadline=None):
            calls.append(body)
            if body.get("method") == "initialize":
                return {"result": {}}, "sid"
            if body.get("method") != "tools/list":
                return {}, None
            i = len([c for c in calls if c.get("method") == "tools/list"]) - 1
            if i == fail_at:
                raise TimeoutError()
            res = {"tools": pages[i]}
            if i + 1 < len(pages):
                res["nextCursor"] = f"c{i + 1}"
            return {"result": res}, None

        with mock.patch.object(index, "rpc", rpc), mock.patch.object(index, "_close", lambda u, s: None):
            out = index._probe("https://x.example.com/mcp")
        return out, [c.get("params") for c in calls if c.get("method") == "tools/list"]

    def test_follows_every_page(self):
        (status, tools, complete), params = self._run([[{"name": "a"}], [{"name": "b"}], [{"name": "c"}]])
        self.assertEqual((status, [t["name"] for t in tools], complete), ("open", ["a", "b", "c"], True))
        self.assertEqual(params, [None, {"cursor": "c1"}, {"cursor": "c2"}])

    def test_total_size_budget_stops_paging(self):
        big = [{"name": f"t{i}", "description": "x" * 900_000} for i in range(4)]
        (status, tools, complete), params = self._run([[t] for t in big])
        self.assertEqual((status, len(tools), complete), ("open", 2, False))
        self.assertEqual(len(params), 3)  # the third page went over and was dropped; no fourth request

    def test_every_exit_returns_three_values(self):
        for init in (None, {"error": {"code": -1}}):
            with mock.patch.object(index, "rpc", lambda *a, **k: (init, None)):
                self.assertEqual(index._probe("https://x.example.com/mcp"), ("down", [], False))

    def test_a_failed_later_page_keeps_tools_but_is_incomplete(self):
        (status, tools, complete), _ = self._run([[{"name": "a"}], [{"name": "b"}]], fail_at=1)
        self.assertEqual((status, len(tools), complete), ("open", 1, False))

    def test_digest_only_for_complete_lists_and_feed_written(self):
        t = [{"name": "z", "description": "d"}, {"name": "a", "inputSchema": {"type": "object"}}]
        with mock.patch.object(index, "public_host", lambda u: True), mock.patch.object(index, "robots_allowed", lambda u: True):
            with mock.patch.object(index, "probe", lambda u: ("open", t, True)):
                full = index.assess({"name": "io.x/full", "version": "1.0.0", "remotes": [{"url": "https://x.example.com/mcp"}]})
            with mock.patch.object(index, "probe", lambda u: ("open", t, False)):
                part = index.assess({"name": "io.x/part", "remotes": [{"url": "https://y.example.com/mcp"}]})
        self.assertEqual(full["tsd"]["digest"], tsd.contract(t)[0])
        self.assertIsNone(full["tsd"]["extras"])
        self.assertIsNone(part["tsd"])
        with tempfile.TemporaryDirectory() as d:
            index.write_digests([part, full], d)
            rows = [json.loads(l) for l in open(os.path.join(d, "digests.jsonl"))]
        # HISTOR's peer format: name, endpoint, digest (SRI), read_at (RFC 3339)
        self.assertEqual([(r["name"], r["endpoint"], r["digest"], r["read_at"][-1]) for r in rows],
                         [("io.x/full", "https://x.example.com/mcp", tsd.contract(t)[0], "Z")])
        self.assertEqual(rows[0]["protocol"], index.PROBE_PROTOCOL)  # the MCP protocol version the reading used

    def test_unhashable_list_gets_no_digest(self):
        self.assertIsNone(index.tool_set_digests([{"description": "no name"}], "https://x.example.com/mcp"))


if __name__ == "__main__":
    unittest.main()
