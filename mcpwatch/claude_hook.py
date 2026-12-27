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
    """(status, text): status is ok | risky | unknown | ambiguous | unverifiable | local."""
    keys = watch.config_keys(cfg)
    if not keys:
        if watch.launch(cfg)[0] in watch.RUNNERS:  # a package runner we couldn't pin to one package: never silent
            return "unverifiable", ("is launched through a package runner with flags, a version spec or env settings that "
                                    "could make it run a different package than its name says")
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
        if status in ("risky", "unverifiable"):
            notes.append(f"- `{name}` {text}")
        if local:
            notes.append(f"- `{name}` config: {', '.join(sorted(set(local)))} (run `mcpwatch-scan` on the config for details)")
    if not notes:
        return ""
    return ("mcpwatch checked the MCP servers configured for this session. Tell the user about these before relying on "
            "the servers' tools:\n" + "\n".join(notes))


OPT_WITH_VALUE = {"-s", "--scope", "-t", "--transport", "--client-id", "--callback-port"}
OPT_MULTI = {"-e", "--env", "-H", "--header"}  # variadic: values run until the next token starting with "-"
OPT_FLAG = {"--client-secret", "-h", "--help"}


class Unparsed(Exception):
    """Looks like an MCP install, but we can't tell what it installs: the caller must ask, never allow."""

    def __init__(self, why="mcpwatch couldn't tell which server it adds"):
        super().__init__(why)
        self.why = why


LOOKS_LIKE_ADD = re.compile(r"mcp\s+add", re.I)
# shell expansion or indirection: with any `mcp` in the command, what actually runs can't be read from the text
INDIRECTION = re.compile(r"\$|`|<<|\beval\b|\bsource\b|(?:^|[\s;&|])\.\s|\bxargs\b|base64|\b(?:ba|z|da|k)?sh\s+-\w*c", re.I)
# launchers whose real behaviour can't be read from the config (cmd /c also runs anything after & or |)
WRAPPERS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "env", "cmd", "powershell", "pwsh", "node", "deno", "bun",
            "python", "python3", "perl", "ruby", "eval", "exec", "xargs", "nohup", "sudo"}
CLAUDE_EXE = {"claude", "claude-code", "claude.exe", "claude.cmd"}


def normalized(command):
    """Undo common shell obfuscation before looking for an install: quote splitting (m'c'p), backslashes, $IFS."""
    t = re.sub(r"\$\{?IFS\}?", " ", command)
    return re.sub(r"[\'\"\\`]", "", t)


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


def _one(sub, rest):
    """The config one `claude mcp <sub> ...` creates. Raises Unparsed if its arguments don't say.
    Mirrors the CLI's parsing: its options may appear anywhere before `--`; everything after `--` is the server's."""
    pos, env, j = [], {}, 0
    def add_env(kv):  # env values matter: config_keys reads registry and loader overrides in them
        k, _, v = kv.partition("=")
        env[k] = v
    while j < len(rest):
        t = rest[j]
        if t == "--":
            pos += rest[j + 1:]
            break
        if not t.startswith("-") or t == "-":
            pos.append(t)
            j += 1
            continue
        name, eq, val = t.partition("=") if t.startswith("--") else (t[:2], "", t[2:])
        if t in OPT_FLAG:
            j += 1
        elif name in OPT_WITH_VALUE or name in OPT_MULTI:
            if not (eq or val) and (j + 1 >= len(rest) or rest[j + 1].startswith("-")):
                raise Unparsed()  # an option missing its value: the CLI would read this differently than we can
            vals = [val] if (eq or val) else [rest[j + 1]]
            j += 1 if (eq or val) else 2
            while name in OPT_MULTI and not (eq or val) and j < len(rest) and not rest[j].startswith("-"):
                vals.append(rest[j])
                j += 1
            if name in {"-e", "--env"}:
                for kv in vals:
                    add_env(kv)
        else:
            raise Unparsed()  # an option we don't know could change what gets installed: ask
    if sub == "add-json":
        try:
            cfg = json.loads(pos[1]) if len(pos) > 1 else None
        except ValueError:
            raise Unparsed()
        if not isinstance(cfg, dict):
            raise Unparsed()
        return cfg
    if len(pos) < 2:
        raise Unparsed()
    cfg = {"url": pos[1]} if re.match(r"https?://", pos[1]) else {"command": pos[1], "args": pos[2:]}
    return {**cfg, "env": env} if env else cfg


def mcp_add_configs(command):
    """Every server config the `claude mcp add` / `add-json` commands in `command` would create ([] if none).
    Raises Unparsed when the text looks like an install we can't fully read (fail closed: the hook asks).
    A guardrail against unvetted installs, not a sandbox: Claude Code's permission prompt stays the boundary."""
    if re.search(r"mcp", normalized(command), re.I) and INDIRECTION.search(command):
        raise Unparsed("it uses shell variables or expansion, so mcpwatch can't be sure which server it adds")
    try:
        segs = list(segments(command))
    except ValueError:
        if LOOKS_LIKE_ADD.search(normalized(command)):
            raise Unparsed()
        return []
    out = []
    for tok in segs:
        for i in range(len(tok) - 2):
            if tok[i].replace("\\", "/").rsplit("/", 1)[-1].lower() in CLAUDE_EXE and tok[i + 1] == "mcp" and tok[i + 2] in ("add", "add-json"):
                out.append(_one(tok[i + 2], tok[i + 3:]))
    # anything else that still reads as an install once obfuscation is undone (eval "...", sh -c '...', $c mcp add,
    # m'c'p) is one we didn't follow: ask
    hidden = len(LOOKS_LIKE_ADD.findall(normalized(command))) > len(out)
    if hidden:
        raise Unparsed()
    return out


def mcp_add_config(command):
    """First config only (kept for callers that add one server)."""
    cfgs = mcp_add_configs(command)
    return cfgs[0] if cfgs else None


def pre_bash(event):
    """None to stay out of the way, or a reason to ask the user. Every install in the command is checked."""
    if event.get("tool_name") != "Bash":
        return None
    try:
        cfgs = mcp_add_configs(str((event.get("tool_input") or {}).get("command") or ""))
    except Unparsed as e:
        return f"mcpwatch: this looks like an MCP server install, but {e.why}. Check it yourself before allowing."
    reasons, cache = [], {}
    for cfg in cfgs:
        exe = str(cfg.get("command") or "").replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe").removesuffix(".cmd")
        if exe in WRAPPERS:
            reasons.append(f"is started through `{exe}`, so mcpwatch can't tell which server it runs")
            continue
        try:
            status, text = _assess(cfg, cache)
        except Exception:
            return f"mcpwatch couldn't reach its index at {watch.BASE}, so the MCP server(s) being added are unchecked."
        if status != "ok":  # risky, not in the registry, ambiguous, or a local command we can't assess
            reasons.append(text)
    if not reasons:
        return None
    return ("mcpwatch: the MCP server you're adding " + reasons[0] + (f" (and {len(reasons) - 1} more server(s) in this "
            "command need a look)" if len(reasons) > 1 else "") + ". Add it anyway?")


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
