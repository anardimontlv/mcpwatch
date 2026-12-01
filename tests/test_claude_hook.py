"""mcpwatch.claude_hook: Claude Code hooks, with the index lookup faked (no network)."""
import io, json, os, tempfile, unittest
from contextlib import redirect_stdout
from unittest import mock
from mcpwatch import claude_hook as H, watch

REC = {"safe-0a1b2c3d": {"g": "A", "f": []}, "risky-0a1b2c3d": {"g": "D", "f": [["high", "MW004", "x"], ["medium", "MW002", "y"]]}}
KEYS = {"npm:good-server": "safe-0a1b2c3d", "npm:bad-server": "risky-0a1b2c3d", "url:https://mcp.example.com/mcp": "risky-0a1b2c3d"}


def fake_resolve(keys, cache):
    for k in keys:
        if k in KEYS:
            return KEYS[k], REC[KEYS[k]]
    return None, None


def run(mode, event):
    with mock.patch.object(sys_stdin := __import__("sys"), "stdin", io.StringIO(json.dumps(event))), redirect_stdout(io.StringIO()) as out:
        H.main([mode])
    return json.loads(out.getvalue()) if out.getvalue().strip() else None


@mock.patch.object(watch, "resolve", side_effect=fake_resolve)
class Hooks(unittest.TestCase):
    def test_parses_claude_mcp_add_forms(self, _):
        P = H.mcp_add_config
        self.assertEqual(P("claude mcp add gh -- npx -y bad-server"), {"command": "npx", "args": ["-y", "bad-server"]})
        self.assertEqual(P("claude mcp add --transport http -s user remote https://mcp.example.com/mcp"), {"url": "https://mcp.example.com/mcp"})
        self.assertEqual(P("cd x && claude mcp add -e KEY=v srv uvx some-tool"), {"command": "uvx", "args": ["some-tool"]})
        self.assertEqual(P("""claude mcp add-json w '{"command":"npx","args":["bad-server"]}'"""), {"command": "npx", "args": ["bad-server"]})
        self.assertIsNone(P("claude mcp list"))
        self.assertIsNone(P("echo claude mcp add"))  # quoted text is one token, not a command
        self.assertIsNone(P("""claude mcp add-json w 'not json'"""))

    def test_pre_bash_asks_only_for_risky_or_unknown(self, _):
        ev = lambda c: {"tool_name": "Bash", "tool_input": {"command": c}}
        out = run("pre-bash", ev("claude mcp add x -- npx -y bad-server"))
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "ask")
        self.assertIn("graded D", out["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertIn("/s/risky-0a1b2c3d", out["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertIn("not in the public MCP registry", run("pre-bash", ev("claude mcp add x -- npx unheard-of"))["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertIsNone(run("pre-bash", ev("claude mcp add x -- npx -y good-server")))
        self.assertIsNone(run("pre-bash", ev("claude mcp add x -- ./local-binary")), "local commands have no assessment: stay quiet")
        self.assertIsNone(run("pre-bash", ev("ls -la")))
        self.assertIsNone(run("pre-bash", {"tool_name": "Edit", "tool_input": {}}))

    def test_pre_bash_asks_when_index_unreachable(self, m):
        m.side_effect = OSError("down")
        out = run("pre-bash", {"tool_name": "Bash", "tool_input": {"command": "claude mcp add x -- npx -y good-server"}})
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "ask")

    def test_session_notes_only_problems(self, _):
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as proj:
            with open(os.path.join(home, ".claude.json"), "w") as fh:
                json.dump({"mcpServers": {"ok": {"command": "npx", "args": ["-y", "good-server"]}},
                           "projects": {proj: {"mcpServers": {"remote": {"type": "http", "url": "https://mcp.example.com/mcp"}}}}}, fh)
            with open(os.path.join(proj, ".mcp.json"), "w") as fh:
                json.dump({"mcpServers": {"bad": {"command": "npx", "args": ["bad-server"], "env": {"GITHUB_TOKEN": "ghp_" + "a" * 36}}}}, fh)
            with mock.patch.dict(os.environ, {"HOME": home}):
                out = run("session", {"cwd": proj})
                ctx = out["hookSpecificOutput"]["additionalContext"]
                self.assertIn("`remote` is graded D", ctx)
                self.assertIn("`bad` is graded D", ctx)
                self.assertNotIn("`ok`", ctx)
                self.assertIn("`bad` config: MW001", ctx)  # static finding: a plaintext token in the config
                self.assertNotIn("ghp_", ctx, "the secret itself is never repeated")
                os.remove(os.path.join(proj, ".mcp.json"))
                with open(os.path.join(home, ".claude.json"), "w") as fh:
                    json.dump({"mcpServers": {"ok": {"command": "npx", "args": ["-y", "good-server@1.0.0"]}}}, fh)
                self.assertIsNone(run("session", {"cwd": proj}), "nothing to say: no output at all")

    def test_never_crashes_on_garbage(self, _):
        with mock.patch("sys.stdin", io.StringIO("not json")), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(H.main(["pre-bash"]), 0)
        self.assertEqual(out.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
