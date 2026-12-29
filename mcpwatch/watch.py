#!/usr/bin/env python3
"""Rug-pull radar: pin the exact MCP tools your agents trust, then detect drift.

  python3 -m mcpwatch.watch lock  CONFIG.json [--lock mcpwatch.lock]   # pin today's tools
  python3 -m mcpwatch.watch check CONFIG.json [--lock mcpwatch.lock]   # exit 1 if anything drifted
  MCPWATCH_REPORT_KEY=... python3 -m mcpwatch.watch report CONFIG.json [--repo owner/name]   # Team org view + policy
  MCPWATCH_REPORT_KEY=... mcpwatch report --local [--device LABEL]   # this machine's Claude/Cursor/VS Code servers
  mcpwatch gateway CONFIG.json [--min-grade B]   # local HTTP gateway: credentials, approved tools, grade rules, audit log
  mcpwatch lock --live / check --live   # also pin the tool text itself; check prints a diff of what changed
  mcpwatch guard --name NAME -- <server command>   # stdio proxy: your agent only sees approved tools

Fingerprints come from the public daily index (one hash per tool over its description and input
schema), so nothing is executed and nothing about your config is uploaded: the CLI only downloads
public index shards. `report` (Team) sends only the public server ids and the scanner's rule codes for this
repo, and exits 1 on team policy violations. Exit codes: 0 no drift, 1 drift, 2 bad input.
"""
import argparse, hashlib, json, os, re, shlex, sys, urllib.error, urllib.request
from urllib.parse import urlsplit
from mcpwatch import __version__

BASE = os.environ.get("MCPWATCH_URL", "https://www.mcpwatch.io").rstrip("/")
DRIFT_SEV = {"tool_changed": "high", "auth_dropped": "high", "tool_added": "medium", "tool_removed": "medium",
             "grade_changed": "medium", "package_changed": "low", "auth_added": "medium",  # auth can hide later tool changes
             "fingerprints_lost": "medium", "gone": "high", "reassigned": "high", "stale": "medium"}


# ---- fingerprints and lookup keys (shared with the indexer) ----

def tool_hash(tool):
    body = json.dumps({"d": str(tool.get("description", "")), "s": tool.get("inputSchema", {})}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(body.encode()).hexdigest()[:12]


def fingerprints(tools):
    return {str(t.get("name", "?")): tool_hash(t) for t in tools if isinstance(t, dict)}


def url_key(url):
    try:
        p = urlsplit(url.strip())
        return f"url:{p.scheme.lower()}://{(p.hostname or '').lower()}{p.path.rstrip('/')}" if p.hostname else None
    except ValueError:
        return None


def pkg_key(kind, ident):
    ident = ident.strip()
    if kind == "npm":
        name = ident[1:] if ident.startswith("@") else ident
        name = name.split("@", 1)[0] if "@" in name else name
        return "npm:" + ("@" if ident.startswith("@") else "") + name.lower()
    if kind == "pypi":
        return "pypi:" + re.split(r"[=<>~!\[@]", ident, 1)[0].lower().replace("_", "-")
    if kind == "oci":
        img = ident.split("@", 1)[0]
        last = img.rsplit("/", 1)[-1]
        if ":" in last:
            img = img[: img.rfind(":")]
        return "oci:" + img.lower()
    return None


def registry_keys(server):
    """Lookup keys for a registry entry (packages and remotes)."""
    keys = []
    for r in server.get("remotes") or []:
        if isinstance(r, dict) and isinstance(r.get("url"), str) and "{" not in r["url"]:
            keys.append(url_key(r["url"]))
    kinds = {"npm": "npm", "pypi": "pypi", "oci": "oci", "docker": "oci"}
    for p in server.get("packages") or []:
        if isinstance(p, dict) and kinds.get(str(p.get("registryType", "")).lower()):
            keys.append(pkg_key(kinds[str(p["registryType"]).lower()], str(p.get("identifier", ""))))
    return [k for k in keys if k]


RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx"}
# env names that change which package a runner fetches or what code it loads; NODE_ENV/PYTHONUNBUFFERED-style names are fine
RUNNER_ENV = re.compile(r"^(NPM_CONFIG_|BUN_|UV_|PIP_|PIPX_|YARN_|PNPM_|COREPACK_|LD_|DYLD_)|"
                        r"^(PATH|HOME|USERPROFILE|APPDATA|LOCALAPPDATA|HOMEDRIVE|HOMEPATH|XDG_CONFIG_HOME|XDG_CONFIG_DIRS|XDG_CACHE_HOME|XDG_DATA_HOME|"
                        r"NODE_OPTIONS|NODE_PATH|NODE_EXTRA_CA_CERTS|NODE_TLS_REJECT_UNAUTHORIZED|PYTHONPATH|PYTHONHOME|PYTHONSTARTUP|"
                        r"HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|SSL_CERT_FILE|SSL_CERT_DIR|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE)$")
# what may follow a package name: a dist-tag, a semver version or range (npm), or a PEP 440 specifier list / @version
# (PyPI). Unambiguous patterns (each separator is required), a length cap, and tarball names refused case-insensitively.
_NPM_VER = r"(?:\^|~|[<>]=?|=)?v?(?:\d+|[xX*])(?:\.(?:\d+|[xX*])){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?"
NPM_SUFFIX = re.compile(rf"[A-Za-z][A-Za-z0-9-]*|\*|{_NPM_VER}(?:(?: +| *\|\| *| - ){_NPM_VER})*", re.ASCII)
_PEP440 = r"(?:===|==|!=|<=|>=|~=|<|>) *[A-Za-z0-9.*+!-]+"
_PEP440_VER = r"v?(?:\d+!)?\d+(?:\.\d+)*(?:[-_.]?(?:alpha|beta|preview|pre|rc|a|b|c)\d*)?(?:[-_.]?(?:post|rev|r)\d*)?(?:[-_.]?dev\d*)?(?:\+[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*)?"
PYPI_SUFFIX = re.compile(rf"(?:@(?:latest|{_PEP440_VER})| *{_PEP440}(?: *, *{_PEP440})*)?", re.ASCII)  # \d: ASCII digits only, as in JS
TARBALL = re.compile(r"\.(tgz|tar\.gz|tar|whl|zip|tar\.bz2|tar\.xz)$", re.I)  # archives: a file, not a registry release
SPEC_MAX = 100


def suffix_ok(suffix, pattern):
    return len(suffix) <= SPEC_MAX and not TARBALL.search(suffix) and bool(pattern.fullmatch(suffix))


def launch(cfg):
    """(exe, args, npm_exec) for a command config, with `cmd /c`, `pnpm dlx`, `yarn dlx` and `npm exec`/`npm x` unwrapped."""
    cmd = cfg.get("command") if isinstance(cfg.get("command"), str) else ""
    args = cfg.get("args")
    args = shlex.split(args) if isinstance(args, str) else [str(a) for a in args] if isinstance(args, list) else []
    exe = cmd.replace("\\", "/").rsplit("/", 1)[-1].removesuffix(".cmd").removesuffix(".exe")
    if exe == "cmd" and len(args) >= 2 and args[0].lower() == "/c":  # Windows: `cmd /c npx -y pkg`
        exe = args[1].replace("\\", "/").rsplit("/", 1)[-1].removesuffix(".cmd").removesuffix(".exe")
        args = args[2:]
    npm_exec = exe == "npm" and args[:1] in (["exec"], ["x"])
    if npm_exec or (exe in {"pnpm", "yarn"} and args[:1] == ["dlx"]):
        exe, args = "npx", args[1:]  # same unwrap as scan.scan_server
    return exe, args, npm_exec


def runner_keys(exe, args, plain, npm_exec, env):
    """The one package a runner launch fetches, or [] when its shape leaves any doubt (fail closed: the hook asks).
    Only simple shapes are trusted: a few known-harmless flags before the package, a plain version after its name,
    and no env that redirects the registry or loads other code."""
    if isinstance(env, dict) and any(RUNNER_ENV.search(str(k).upper()) for k in env):
        return []
    if exe in {"npx", "bunx", "pnpx"}:
        if not plain:
            return []
        spec = plain[0]
        head = args[:args.index(spec)]
        if npm_exec:  # npm parses its own flags anywhere before a literal `--`
            head = [a for a in (args[:args.index("--")] if "--" in args else args) if a.startswith("-")]
        at = spec.find("@", 1)
        if any(a not in {"-y", "--yes", "--"} for a in head) or (at > 0 and not suffix_ok(spec[at + 1:], NPM_SUFFIX)):
            return []
        return [pkg_key("npm", spec)]
    if exe == "pipx":  # `pipx run [flags] pkg [args]`: no flag may come before the package (--spec, --index-url ...)
        if len(plain) < 2 or plain[0] != "run":
            return []
        spec, head = plain[1], [a for a in args[:args.index(plain[1])] if a.startswith("-")]
        allowed = set()
    else:  # uvx [-q] [--from pkg] tool [args]: read left to right; everything after the tool belongs to the tool
        spec, tool, j, head = None, None, 0, []
        while j < len(args) and tool is None:
            a = args[j]
            if a == "--from" and spec is None and j + 1 < len(args):
                spec, j = args[j + 1], j + 2
            elif a in {"-q", "--quiet"}:
                j += 1
            elif a.startswith("-"):
                return []
            else:
                tool = a
        if tool is None:
            return []
        spec = spec or tool
        allowed = set()
    m = re.match(r"[A-Za-z0-9._-]+(\[[^\]]*\])?", spec)
    if any(a not in allowed for a in head) or not m or not suffix_ok(spec[m.end():], PYPI_SUFFIX):
        return []
    return [pkg_key("pypi", spec)]


def config_keys(cfg):
    """Lookup keys for one server entry in a client config (.mcp.json etc.)."""
    url = cfg.get("url") or cfg.get("serverUrl")
    if isinstance(url, str):
        k = url_key(url)
        return [k] if k else []
    exe, args, npm_exec = launch(cfg)
    plain = [a for a in args if not a.startswith("-")]
    if exe in RUNNERS:
        return runner_keys(exe, args, plain, npm_exec, cfg.get("env"))
    if exe in {"docker", "podman"}:
        return [pkg_key("oci", a) for a in plain[1:] if "/" in a or ":" in a][-1:]  # shortcut: last image-looking arg; ok for `docker run [flags] image`
    return []


def shard2(text):
    return hashlib.sha256(text.encode()).hexdigest()[:2]


# ---- drift detection (used daily by the indexer and on demand by `check`) ----

def diff(prev, cur):
    """Changes between two index records ({h: tool hashes|None, a: auth, g: grade, p: packages}). Unknown != changed."""
    out = []
    add = lambda kind, detail: out.append({"kind": kind, "sev": DRIFT_SEV[kind], "detail": detail})
    ph, ch = prev.get("h"), cur.get("h")
    if ph and not ch:
        add("fingerprints_lost", "tools are no longer publicly verifiable")
    if ph and ch and cur.get("a") == "open":
        for t in sorted(set(ph) & set(ch)):
            if ph[t] != ch[t]:
                add("tool_changed", t)
        for t in sorted(set(ch) - set(ph)):
            add("tool_added", t)
        for t in sorted(set(ph) - set(ch)):
            add("tool_removed", t)
    pa, ca = prev.get("a"), cur.get("a")
    if pa == "auth" and ca == "open":
        add("auth_dropped", "endpoint stopped requiring credentials")
    elif pa == "open" and ca == "auth":
        add("auth_added", "endpoint now requires credentials")
    for k in sorted(set(prev.get("p") or {}) & set(cur.get("p") or {})):
        if prev["p"][k] != cur["p"][k]:
            add("package_changed", f"{k} {prev['p'][k]} -> {cur['p'][k]}")
    # a grade change across a rules release is OUR change, not the server's: never report it as drift (it would fail
    # every customer's CI on a rules release and mislabel servers on the public radar). Same rules version: report it.
    if prev.get("g") and cur.get("g") and prev["g"] != cur["g"] and prev.get("rv") == cur.get("rv"):
        add("grade_changed", f"{prev['g']} -> {cur['g']}")
    return out


# ---- CLI ----

def fresh(vd, max_days):
    """True only for a parseable, non-future date within max_days. Anything else is stale (fail closed)."""
    import datetime
    try:
        d = datetime.date.fromisoformat(str(vd))
    except ValueError:
        return False
    today = datetime.datetime.now(datetime.timezone.utc).date()
    return today - datetime.timedelta(days=max_days) <= d <= today

def fetch(path):
    req = urllib.request.Request(f"{BASE}/{path}", headers={"User-Agent": f"mcpwatch-cli/{__version__}"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read(20_000_000))


class Ambiguous(Exception):
    pass


def resolve(keys, cache):
    """(slug, record) or (None, None) if not indexed. Fetch errors propagate: a security check must fail closed."""
    for k in keys:
        sh = shard2(k)
        if ("m", sh) not in cache:
            try:
                cache[("m", sh)] = fetch(f"m/{sh}.json")
            except urllib.error.HTTPError as e:
                if e.code != 404:  # 404 = no key in this shard; anything else is an outage, not "not indexed"
                    raise
                cache[("m", sh)] = {}
        sl = cache[("m", sh)].get(k)
        if isinstance(sl, list):
            raise Ambiguous(f"{k} is claimed by {len(sl)} registry entries ({', '.join(sl[:3])}); refusing to guess")
        if sl:
            if ("d", sl[-8:-6]) not in cache:
                cache[("d", sl[-8:-6])] = fetch(f"d/{sl[-8:-6]}.json")
            rec = cache[("d", sl[-8:-6])].get(sl)
            if rec:
                return sl, rec
    return None, None


def snapshot(servers):
    cache, out = {}, {}
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        try:
            sl, rec = resolve(config_keys(cfg), cache)
        except Ambiguous as e:
            out[name] = {"slug": None, "ambiguous": str(e)}
            continue
        out[name] = {"slug": sl, "name": rec.get("n"), "h": rec.get("h"), "a": rec.get("a"), "g": rec.get("g"), "p": rec.get("p"),
                     "vd": rec.get("vd"), "rv": rec.get("rv")} if rec else {"slug": None}
    return out


def drift_items(locked, now, max_stale):
    """The single source of drift rules (CLI and MCP server both use it). Fails closed by design."""
    items = []
    add = lambda name, kind, sev, detail: items.append({"server": name, "kind": kind, "sev": sev, "detail": detail})
    for name, cur in now.items():
        prev = locked.get(name)
        if prev is None:
            add(name, "not_locked", "medium", "not in the lock file; run `lock` to pin it")
            continue
        if not prev.get("slug") and cur.get("slug"):
            add(name, "newly_indexed", "low", "now in the public index; run `lock` to pin its tools")
            continue
        if prev.get("slug") and not cur.get("slug"):
            add(name, "gone", "high", cur.get("ambiguous") or "no longer in the public index")
            continue
        if prev.get("slug") and cur["slug"] != prev["slug"]:
            add(name, "reassigned", "high", f"now resolves to {cur['slug']}, pinned {prev['slug']}")
            continue
        # a server that hides from the indexer (blocks us, goes "down") must not keep passing on old fingerprints
        if prev.get("h") and not fresh(cur.get("vd"), max_stale):
            add(name, "stale", "medium", f"tools last verified {cur.get('vd') or 'never'}, not within {max_stale} day(s)")
        for c in diff(prev, cur):
            add(name, c["kind"], c["sev"], c["detail"])
    for name in sorted(set(locked) - set(now)):
        add(name, "removed_from_config", "low", "pinned in the lock file but no longer in the config")
    return items


APPROVED_KEYS = ("slug", "h", "live", "live_instr")  # what a reviewer approved; a change here restarts the approval


def stamp_approved(now, lock_path):
    """Set "approved" (UTC date) per server: kept from the existing lock while the approved tools are unchanged, today
    when anything in APPROVED_KEYS changed. Git history of the lock then counts re-approvals."""
    import datetime
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    try:
        with open(lock_path, encoding="utf-8") as fh:
            old = json.load(fh).get("servers") or {}
    except (OSError, ValueError, AttributeError):
        old = {}
    for name, rec in now.items():
        prev = old.get(name) if isinstance(old, dict) else None
        kept = isinstance(prev, dict) and all(prev.get(k) == rec.get(k) for k in APPROVED_KEYS) and \
            isinstance(prev.get("approved"), str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", prev["approved"]) and prev["approved"] <= today
        rec["approved"] = prev["approved"] if kept else today


def approval_age(approved):
    """'approved 2026-10-22 (60 days ago)' for a lock entry's approved date, or None if missing or malformed."""
    import datetime
    try:
        d = datetime.date.fromisoformat(str(approved))
    except ValueError:
        return None
    n = (datetime.datetime.now(datetime.timezone.utc).date() - d).days
    return None if n < 0 else f"approved {d} ({'today' if n == 0 else f'{n} day' + ('s' if n != 1 else '') + ' ago'})"


def report_payload(servers, now):
    """What `report` sends: per server, its public index id (or None) and the scanner's rule codes. Nothing else."""
    from mcpwatch.scan import scan_server
    out = []
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        rules = sorted({f["rule"] for f in scan_server(name, cfg)})
        out.append({"slug": (now.get(name) or {}).get("slug"), "rules": rules})
    return out


def local_configs(home=None):
    """{"client:name": cfg} for the MCP servers this machine's clients load: Claude Code (user and per-project, in
    ~/.claude.json), Claude Desktop, Cursor, VS Code and Windsurf. Repo .mcp.json files are covered by CI reports."""
    from mcpwatch.scan import servers_of
    home = home or os.path.expanduser("~")
    bases = [os.path.join(home, "Library", "Application Support"), os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config"),
             os.environ.get("APPDATA") or ""]
    files = [("claude-code", os.path.join(home, ".claude.json")), ("cursor", os.path.join(home, ".cursor", "mcp.json")),
             ("windsurf", os.path.join(home, ".codeium", "windsurf", "mcp_config.json"))]
    files += [(c, os.path.join(b, *rel)) for b in bases if b for c, rel in
              (("claude-desktop", ("Claude", "claude_desktop_config.json")), ("vscode", ("Code", "User", "mcp.json")))]
    out = {}
    for client, path in files:
        try:
            with open(path, encoding="utf-8") as fh:
                cfg = json.load(fh)
        except (OSError, ValueError):
            continue
        groups = [servers_of(cfg)]
        if client == "claude-code" and isinstance(cfg, dict) and isinstance(cfg.get("projects"), dict):
            groups += [servers_of(p) for p in cfg["projects"].values()]
        for g in groups:
            for n, c in g.items():
                if not isinstance(c, dict) or c in out.values():
                    continue  # the same server configured in two projects counts once
                k, i = f"{client}:{n}", 2
                while k in out:
                    k, i = f"{client}:{n}#{i}", i + 1
                out[k] = c
    return out


def device_label(name=None):
    import platform
    return re.sub(r"[^A-Za-z0-9_.-]", "-", (name or platform.node().split(".")[0] or "device"))[:64].strip(".") or "device"


def send_report(repo, payload, key, device=None):
    if not BASE.startswith("https://"):
        raise ValueError("refusing to send the report key to a non-https MCPWATCH_URL")
    target = {"device": device} if device else {"repo": repo}
    req = urllib.request.Request(f"{BASE}/api/report", method="POST", data=json.dumps({"key": key, **target, "servers": payload}).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": f"mcpwatch-cli/{__version__}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            msg = json.load(e).get("error", "")
        except Exception:
            msg = ""
        raise RuntimeError(f"HTTP {e.code}{': ' + msg if msg else ''}") from None


def main(argv=None):
    from mcpwatch.scan import servers_of
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["guard"]:
        from mcpwatch.guard import main as guard_main
        return guard_main(argv[1:])
    if argv[:1] == ["gateway"]:
        from mcpwatch.gateway import main as gateway_main
        return gateway_main(argv[1:])
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["lock", "check", "report"])
    ap.add_argument("config", nargs="?", help="MCP client config (not needed with report --local)")
    ap.add_argument("--lock", default="mcpwatch.lock")
    ap.add_argument("--max-stale", type=int, default=3, help="check: fail if pinned tools were last verified more than N days ago")
    ap.add_argument("--live", action="store_true", help="lock/check: also fetch each server's tools directly (launches stdio servers) "
                    "and keep the approved text, so check shows exactly what changed")
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""), help="report: owner/name (default: $GITHUB_REPOSITORY)")
    ap.add_argument("--local", action="store_true", help="report: this machine's MCP client configs instead of CONFIG")
    ap.add_argument("--device", help="report --local: label shown in the org view (default: this machine's hostname)")
    a = ap.parse_args(argv)
    if a.local:
        if a.cmd != "report" or a.config:
            ap.error("--local goes with `report` and replaces CONFIG")
        servers = local_configs()
    else:
        if not a.config:
            ap.error("give the MCP client config file")
        try:
            with open(a.config, encoding="utf-8") as fh:
                servers = servers_of(json.load(fh))
        except (OSError, ValueError) as e:
            print(f"mcpwatch: cannot read config: {e}", file=sys.stderr)
            return 2
    if not servers:
        print("mcpwatch: no MCP servers in config", file=sys.stderr)
        return 2
    try:
        now = snapshot(servers)
    except Exception as e:
        print(f"mcpwatch: cannot reach the index at {BASE}: {e}", file=sys.stderr)
        return 2
    unindexed = [n for n, r in now.items() if not r["slug"]]
    if a.cmd == "report":
        key = os.environ.get("MCPWATCH_REPORT_KEY", "").strip()  # env only: never a CLI argument (process lists, logs)
        device = device_label(a.device) if a.local else None
        if not key or not (a.repo or device):
            print("mcpwatch: report needs MCPWATCH_REPORT_KEY and --repo owner/name (or --local)", file=sys.stderr)
            return 2
        try:
            res = send_report(a.repo, report_payload(servers, now), key, device) if device else send_report(a.repo, report_payload(servers, now), key)
        except Exception as e:
            print(f"mcpwatch: report failed: {e}", file=sys.stderr)
            return 2
        for v in res.get("violations", []):
            print(f"  [POLICY] {v.get('server')}: {v.get('rule')}: {v.get('message')}")
        n = len(res.get("violations", []))
        print(f"mcpwatch: reported {res.get('servers', 0)} server(s) for {res.get('repo') or a.repo}; {n} policy violation(s). Org view: {res.get('dashboard', BASE + '/watch')}")
        return 1 if n else 0
    if a.cmd == "lock":
        if a.live:
            from mcpwatch.live import read_server, snapshot_tools, cert_info
            print("mcpwatch: --live launches each stdio server in your config and calls each remote one to read its tools", file=sys.stderr)
            for name, cfg in servers.items():
                if not isinstance(cfg, dict):
                    continue
                try:
                    tools, instr = read_server(cfg)
                    rec = now.setdefault(name, {"slug": None})
                    rec["live"], rec["live_instr"] = snapshot_tools(tools), instr  # instructions reach the client too
                    if cert := cert_info(cfg):
                        rec["live_cert"] = cert  # observation only: not in APPROVED_KEYS, so a renewal never restarts approval
                except Exception as e:
                    print(f"  live: could not read tools from {name}: {type(e).__name__}: {str(e)[:120]}", file=sys.stderr)
        stamp_approved(now, a.lock)
        with open(a.lock, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "servers": now}, fh, indent=2, sort_keys=True)
        pinned = sum(1 for r in now.values() if r.get("h"))
        live = sum(1 for r in now.values() if r.get("live") is not None)
        print(f"mcpwatch: locked {len(now)} server(s) to {a.lock}; {pinned} with index fingerprints" + (f", {live} with live tool text" if a.live else ""))
        for n in unindexed:
            why = now[n].get("ambiguous") or "not in the public index (private or local server)"
            print(f"  not pinned: {n}: {why}")
        return 0
    try:
        with open(a.lock, encoding="utf-8") as fh:
            locked = json.load(fh).get("servers", {})
    except (OSError, ValueError) as e:
        print(f"mcpwatch: cannot read lock file ({e}); run `lock` first", file=sys.stderr)
        return 2
    items = drift_items(locked, now, a.max_stale)
    diffs = {}
    if a.live:
        import datetime
        from mcpwatch.live import read_server, snapshot_tools, live_diff, instructions_diff, cert_info, cert_note
        today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        for name, rec in locked.items():
            if rec.get("live") is None:
                continue
            cfg = servers.get(name)
            try:
                if not isinstance(cfg, dict):
                    raise ValueError("server is no longer in the config")
                tools, instr = read_server(cfg)
                found = live_diff(rec["live"], snapshot_tools(tools))
                if "live_instr" in rec and (lines := instructions_diff(rec["live_instr"], instr)):
                    found.append(("high", "instructions_changed", "server instructions", lines))
                if rec.get("live_cert"):  # low: reported, never fails the check
                    cert = cert_info(cfg)
                    if cert is None:
                        found.append(("low", "cert_unreadable", "TLS certificate", ["the certificate recorded in the lock could not be read now"]))
                    elif note := cert_note(rec["live_cert"], cert, today):
                        found.append(("low", "cert_changed", "TLS certificate", [note]))
            except Exception as e:  # fail closed: an unreadable server is not a clean one
                items.append({"server": name, "sev": "high", "kind": "live_check_failed", "detail": f"{type(e).__name__}: {str(e)[:120]}"})
                continue
            for sev, kind, tool, lines in found:
                items.append({"server": name, "sev": sev, "kind": kind, "detail": tool})
                diffs[(name, kind, tool)] = lines  # kind in the key: a tool can't be named to hide another finding's lines
    aged = set()
    for i in items:
        print(f"  [{i['sev'].upper():8}] {i['server']}: {i['kind']} {i['detail']}")
        for l in diffs.get((i["server"], i["kind"], i["detail"]), [])[:60]:
            print(f"      {l}")
        if i["server"] not in aged and (age := approval_age((locked.get(i["server"]) or {}).get("approved"))):
            aged.add(i["server"])  # once per server: how old the approval this drift breaks is
            print(f"      {i['server']}: {age}")
    drift = any(i["sev"] in ("high", "medium") for i in items)
    print(f"mcpwatch: {'DRIFT DETECTED' if drift else 'no drift'} across {len(now)} server(s)")
    return 1 if drift else 0


if __name__ == "__main__":
    sys.exit(main())
