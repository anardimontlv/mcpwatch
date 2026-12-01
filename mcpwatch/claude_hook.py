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


def mcp_add_config(command):
    """The server config a `claude mcp add` / `add-json` command would create, or None if the command isn't one."""
    for seg in re.split(r"&&|\|\||;|\|", command):
        try:
            tok = shlex.split(seg)
        except ValueError:
            continue
        for i in range(len(tok) - 2):
            if tok[i].rsplit("/", 1)[-1] == "claude" and tok[i + 1] == "mcp" and tok[i + 2] in ("add", "add-json"):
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
                        return None
                    return cfg if isinstance(cfg, dict) else None
                if len(pos) < 2:
                    return None
                target = pos[1]
                return {"url": target} if re.match(r"https?://", target) else {"command": target, "args": pos[2:]}
    return None


def pre_bash(event):
    """None to stay out of the way, or a reason to ask the user."""
    if event.get("tool_name") != "Bash":
        return None
    cfg = mcp_add_config(str((event.get("tool_input") or {}).get("command") or ""))
    if not cfg:
        return None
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
