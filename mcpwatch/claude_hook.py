#!/usr/bin/env python3
"""Claude Code hooks: check MCP servers against the public mcpwatch index at the moments that matter.

  mcpwatch-hook session    # SessionStart: one short note about configured servers that look risky (silent if none)
  mcpwatch-hook pre-bash   # PreToolUse(Bash): before `claude mcp add ...` runs, ask the user when the server is
                           # unknown to the index or graded C or worse

Both read the hook's JSON from stdin. Static and read-only: nothing is launched, nothing about the config is
uploaded (only public index shards are downloaded). A hook must never break the session: any error ends in a
quiet exit 0, except pre-bash, which asks rather than allows when it can't reach the index.
"""
import json, os, re, shlex, sys

from mcpwatch import watch
from mcpwatch.scan import scan_server, servers_of

RISKY = set("CDF")
MAX_SERVERS = 25  # session check budget: a hook has a timeout


def _assess(cfg, cache):
    """(status, text): status is ok | risky | unknown | ambiguous | local."""
    keys = watch.config_keys(cfg)
    if not keys:
        return "local", "runs a local command, so it has no public assessment"
    try:
        sl, rec = watch.resolve(keys, cache)
    except watch.Ambiguous:
        return "ambiguous", "matches several registry entries"
    if not rec:
        return "unknown", "is not in the public MCP registry, so mcpwatch has no assessment of it"
    g = rec.get("g") if rec.get("g") in tuple("ABCDF") else "?"
    crit = [f[1] for f in rec.get("f") or [] if isinstance(f, list) and len(f) == 3 and f[0] == "critical"]
    page = f"{watch.BASE}/s/{sl}"
    if g in RISKY or crit:
        rules = ", ".join(sorted({str(f[1]) for f in rec.get("f") or [] if isinstance(f, list) and len(f) == 3})[:6])
        return "risky", f"is graded {g} by mcpwatch ({rules or 'see page'}): {page}"
    return "ok", f"is graded {g}: {page}"


def claude_configs(cwd):
    """Servers Claude Code would load here: ~/.claude.json (user and this project) and ./.mcp.json."""
    out = {}
    try:
        with open(os.path.expanduser("~/.claude.json"), encoding="utf-8") as fh:
            cj = json.load(fh)
        out.update(servers_of(cj))
        out.update(servers_of((cj.get("projects") or {}).get(cwd) or {}))
    except (OSError, ValueError, AttributeError):
        pass
    try:
        with open(os.path.join(cwd, ".mcp.json"), encoding="utf-8") as fh:
            out.update(servers_of(json.load(fh)))
    except (OSError, ValueError):
        pass
    return {k: v for k, v in out.items() if isinstance(v, dict)}


def session(event):
    servers = claude_configs(event.get("cwd") or os.getcwd())
    notes, cache = [], {}
    for name, cfg in list(servers.items())[:MAX_SERVERS]:
        local = [f["rule"] for f in scan_server(name, cfg) if f["severity"] in ("critical", "high")]
        try:
            status, text = _assess(cfg, cache)
        except Exception:
            return f"mcpwatch: couldn't reach the index at {watch.BASE} to check {len(servers)} MCP server(s)."
        if status == "risky":
            notes.append(f"- `{name}` {text}")
        if local:
            notes.append(f"- `{name}` config: {', '.join(sorted(set(local)))} (run `mcpwatch-scan` on the config for details)")
    if not notes:
        return ""
    return ("mcpwatch checked the MCP servers configured for this session. Tell the user about these before relying on "
            "the servers' tools:\n" + "\n".join(notes))


OPT_WITH_VALUE = {"-s", "--scope", "-t", "--transport", "-e", "--env", "-H", "--header", "--client-id", "--callback-port"}


class Unparsed(Exception):
    """Looks like an MCP install, but we can't tell what it installs: the caller must ask, never allow."""


LOOKS_LIKE_ADD = re.compile(r"mcp\s+add", re.I)
CLAUDE_EXE = {"claude", "claude-code", "claude.exe", "claude.cmd"}


def segments(command):
    """Shell tokens split into simple commands on operators, quote-aware (a `|` inside quoted JSON is data)."""
    lx = shlex.shlex(command, posix=True, punctuation_chars=";&|()<>")
    lx.whitespace_split = True
    seg = []
    for t in lx:  # raises ValueError on an unclosed quote
        if t and set(t) <= set(";&|()<>"):
            if seg:
                yield seg
            seg = []
        else:
            seg.append(t)
    if seg:
        yield seg


def mcp_add_config(command):
    """The server config a `claude mcp add` / `add-json` command would create, or None if the command isn't one.
    Raises Unparsed when the text looks like an install we can't parse (fail closed: the hook asks)."""
    try:
        segs = list(segments(command))
    except ValueError:
        if LOOKS_LIKE_ADD.search(command):
            raise Unparsed()
        return None
    for tok in segs:
        for i in range(len(tok) - 2):
            if tok[i].replace("\\", "/").rsplit("/", 1)[-1].lower() in CLAUDE_EXE and tok[i + 1] == "mcp" and tok[i + 2] in ("add", "add-json"):
                rest, pos, j = tok[i + 3:], [], 0
                while j < len(rest):
                    t = rest[j]
                    if t in OPT_WITH_VALUE:
                        j += 2
                        continue
                    if t.startswith("-") and t != "--" and not pos:
                        j += 1  # a flag before the name
                        continue
                    if t != "--" or len(pos) > 1:
                        pos.append(t)
                    j += 1
                if tok[i + 2] == "add-json":
                    try:
                        cfg = json.loads(pos[1]) if len(pos) > 1 else None
                    except ValueError:
                        raise Unparsed()
                    if not isinstance(cfg, dict):
                        raise Unparsed()
                    return cfg
                if len(pos) < 2:
                    raise Unparsed()
                target = pos[1]
                return {"url": target} if re.match(r"https?://", target) else {"command": target, "args": pos[2:]}
    if LOOKS_LIKE_ADD.search(command) and re.search(r"claude", command, re.I):
        raise Unparsed()  # e.g. `"claude" "mcp" add` built some way we don't follow
    return None


# a launcher that runs arbitrary code: which server it starts can't be read from the config
WRAPPERS = {"sh", "bash", "zsh", "dash", "fish", "env", "cmd", "powershell", "pwsh", "node", "deno", "bun", "python", "python3", "eval"}


def pre_bash(event):
    """None to stay out of the way, or a reason to ask the user."""
    if event.get("tool_name") != "Bash":
        return None
    try:
        cfg = mcp_add_config(str((event.get("tool_input") or {}).get("command") or ""))
    except Unparsed:
        return "mcpwatch: this looks like an MCP server install, but mcpwatch couldn't tell which server it adds. Check it yourself before allowing."
    if not cfg:
        return None
    exe = str(cfg.get("command") or "").replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe").removesuffix(".cmd")
    if exe in WRAPPERS:
        return (f"mcpwatch: the MCP server you're adding is started through `{exe}`, so mcpwatch can't tell which server "
                "it runs. Check the command before allowing.")
    try:
        status, text = _assess(cfg, {})
    except Exception:
        return f"mcpwatch couldn't reach its index at {watch.BASE}, so this MCP server is unchecked."
    if status in ("risky", "unknown", "ambiguous"):
        return f"mcpwatch: the MCP server you're adding {text}. Add it anyway?"
    return None


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    mode = argv[0] if argv else ""
    try:
        event = json.load(sys.stdin)
        event = event if isinstance(event, dict) else {}
    except ValueError:
        event = {}
    try:
        if mode == "session":
            note = session(event)
            if note:
                print(json.dumps({"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": note}}))
        elif mode == "pre-bash":
            reason = pre_bash(event)
            if reason:
                print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                                         "permissionDecisionReason": reason}}))
    except Exception:
        pass  # a hook must never break the session
    return 0


if __name__ == "__main__":
    sys.exit(main())
