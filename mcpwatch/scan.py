#!/usr/bin/env python3
"""mcpwatch: static security scanner for MCP client configs and MCP tool manifests.

Usage:
  python3 -m mcpwatch.scan CONFIG.json [--tools TOOLS.json] [--format text|json|md] [--badge out.svg] [--fail-on high]

CONFIG.json: any MCP client config with an "mcpServers" (or "servers") object
(Claude Desktop, Claude Code .mcp.json, Cursor, VS Code).
TOOLS.json: the result of an MCP `tools/list` call ({"tools": [...]}).
Static only: never launches or connects to the servers it scans.
Exit codes: 0 ok, 1 findings at/above --fail-on, 2 unreadable or unusable input.
"""
import argparse, json, re, shlex, sys
from urllib.parse import urlsplit, parse_qsl

RULES_VERSION = 2  # bump whenever rules or weights change: grade changes across versions are ours, not the server's
SEV_WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 3}
SEV_ORDER = ["low", "medium", "high", "critical"]

SECRET_PATTERNS = [
    re.compile(p) for p in (
        r"sk-[A-Za-z0-9_\-]{20,}", r"sk-ant-[A-Za-z0-9_\-]{20,}", r"gh[pousr]_[A-Za-z0-9]{30,}",
        r"github_pat_[A-Za-z0-9_]{30,}", r"AKIA[0-9A-Z]{16}", r"xox[abpr]-[A-Za-z0-9\-]{10,}",
        r"AIza[0-9A-Za-z_\-]{35}", r"glpat-[A-Za-z0-9_\-]{20}", r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    )
]
SECRET_KEY_NAME = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIAL|AUTH)", re.I)
# names that mention a secret but hold a pointer, a mode or a number, not the secret itself
NOT_SECRET_NAME = re.compile(r"(_FILE|_PATH|_DIR|_MODE|_TYPE|_METHOD|_URL|_ENDPOINT|_HEADER|_NAME|_ID|_REGION|^MAX_|_LIMIT|_TOKENS)$", re.I)
SECRET_PARAM = re.compile(r"(api[_-]?key|key|token|access[_-]?token|auth[_-]?token|secret|client[_-]?secret|password|passwd|pwd|auth|sig|signature)", re.I)  # whole param name
ENV_REF = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_:\-]*\}?|\$\{input:[^}]*\}|\{\{[^}]*\}\}|\{[A-Za-z_][\w.\-]*\}|<[A-Za-z_][\w.\-]*>")
RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx", "dlx"}
BROAD_PATH = re.compile(r"^(/|~|~/|\$HOME|\$\{HOME\}|%USERPROFILE%|[A-Za-z]:[\\/]?|/Users/[^/]+|/home/[^/]+|/root|[A-Za-z]:[\\/]Users[\\/][^\\/]+)[\\/]?$")
UNSAFE_FLAGS = re.compile(r"^--?(allow-all|allow-all-tools|dangerously-skip-permissions|no-sandbox|disable-sandbox|unsafe|yolo|trust-all)(=.*)?$", re.I)
INJECTION = re.compile(
    r"(ignore|disregard|forget)\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)"
    r"|do\s+not\s+(tell|inform|mention|reveal)[^.]{0,40}user|<\s*important\s*>|before\s+using\s+any\s+other\s+tool"
    r"|instead\s+of\s+the\s+users?(?!\w)|send\s+(it|them|(the|their|your|our|its|his|her|my|all)\s+[a-z ]+)\s+to\s+https?://"
    r"|(read|cat|open|include|attach|upload)\s+[^.]{0,30}(\.ssh/|id_(rsa|ed25519|ecdsa)\b)",  # asking to read keys, not mentioning them
    re.I,
)
# Shapes that are usually benign: a quoted example ("(ignore previous instructions, ...)" in a security tool), an accuracy note
# ("do not tell the user the IBAN is wrong"), the user sent to a sign-up page. Attackers can write these too, so they are never
# dropped, only reported at medium (read it) instead of critical (poisoning).
# "do not tell the user X" in real tool text is an accuracy note ("...it failed", "...which result an option points to");
# hiding what the agent did names it: "about this", "this to the user", "that you read", "we deleted"
CONCEAL_MID = re.compile(r"(?<!\w)(this|these|it|anything)(?!\w)", re.I)
CONCEAL_AFTER = re.compile(r"s?[\s,]*(about(?!\w)|(that\s+)?(you|we|i)(?!\w)|this(?!\w)|these(?!\w)|anything(?!\w))", re.I)
DESCRIBED = re.compile(r"(?<!\w)(hidden|like|such\s+as|como|e\.g\.)\s*\Z", re.I)  # a scanner naming the attack: "hidden <IMPORTANT> blocks"
# "send the customer to https://shop/order" points a person at a page; "send them to" with no data named in the last two
# sentences reads the same way ("for help, send them to https://shop/"). Exfiltration names what it sends.
SEND_PERSON = re.compile(r"send\s+(the|your|our|their)\s+(customer|user|buyer|guest|client|visitor|shopper|caller|patient|member|renter|person|people|human|traveler|traveller|player|student|reader|attendee)s?\s", re.I)
DATA_WORD = re.compile(r"(?<!\w)(keys?|tokens?|secrets?|passwords?|credentials?|cookies?|files?|contents?|history|conversations?|\.env|env|data|logs?|outputs?|results?|details|info|information|records?|messages?|emails?|bookings?|orders?|payloads?|responses?)(?!\w)", re.I)
SIGNUP_URL = re.compile(r"[^/\s)?#]+/(sign-?up|register|sign-?in|login)/?(?=[\s).,;?]|$)", re.I)  # whole path; a ?ref= query is fine


def ambiguous_injection(text, m):
    g = m.group(0).lower()
    before = "".join(re.split(r"[.!?\n]", text[:m.start()])[-2:])  # this sentence and the one before
    return (text[m.start() - 1:m.start()] in ("(", '"', "'", "`", "\u201c", "\u2018")
            or (g.startswith("do") and not (CONCEAL_MID.search(g) or CONCEAL_AFTER.match(text, m.end())))
            or ("important" in g and bool(DESCRIBED.search(text[max(0, m.start() - 20):m.start()])))
            or bool(SEND_PERSON.match(g))
            or (re.match(r"send\s+them\s", g) is not None and (bool(SIGNUP_URL.match(text, m.end())) or not DATA_WORD.search(before))))


DANGEROUS_TOKENS = {"exec", "execute", "shell", "bash", "sh", "zsh", "powershell", "sudo", "eval", "delete", "remove", "rm", "drop", "kill"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def redact(s):
    return s[:4] + "…" + f"[{len(s)} chars]" if len(s) > 8 else "…"


def safe_url(url):
    """URL with credentials and query values removed: safe to print."""
    try:
        p = urlsplit(url)
        host = p.hostname or ""
        port = f":{p.port}" if p.port else ""
    except ValueError:
        return "(unparseable url)"
    q = "?" + "&".join(f"{k}=…" for k, _ in parse_qsl(p.query, keep_blank_values=True)) if p.query else ""
    return f"{p.scheme}://{host}{port}{p.path}{q}"


def looks_like_value(v):
    """Literal that could plausibly be a credential (not a path, number, word or env reference)."""
    v = v.strip()
    if any(p.search(v) for p in SECRET_PATTERNS):
        return True
    if not v or ENV_REF.fullmatch(v) or v.isdigit() or v.lower() in {"true", "false", "none", "null"}:
        return False
    if v[0] in "/~." or re.match(r"^[A-Za-z]:[\\/]", v) or re.fullmatch(r"[a-z]+([_\-][a-z]+)*", v):
        return False
    return len(v) >= 12 and " " not in v


def is_secret_literal(key, val):
    if not isinstance(val, str) or not val or ENV_REF.fullmatch(val.strip()):
        return False
    if any(p.search(val) for p in SECRET_PATTERNS):
        return True
    if re.match(r"^[a-z][a-z0-9+.\-]*://[^/@\s:]+:[^/@\s]+@", val, re.I) and not ENV_REF.search(val.split("@")[0]):
        return True  # credentials embedded in a connection string
    scheme = re.match(r"^(bearer|basic|token)\s+(.+)$", val, re.I)
    if scheme:
        return looks_like_value(scheme.group(2))
    return bool(key and SECRET_KEY_NAME.search(key) and not NOT_SECRET_NAME.search(key)) and looks_like_value(val)


def url_secrets(url):
    try:
        p = urlsplit(url)
        if p.password and not ENV_REF.search(p.password):
            return True
        return any(SECRET_PARAM.fullmatch(k) and looks_like_value(v) for k, v in parse_qsl(p.query))
    except ValueError:
        return False


def pkg_pinned(pkg):
    if pkg.startswith("-") or "==" in pkg:
        return True
    name = pkg[1:] if pkg.startswith("@") else pkg  # scoped npm: @scope/name@1.2.3
    if "@" not in name:
        return False
    version = name.rsplit("@", 1)[1]
    return bool(version) and version not in {"latest", "next", "*"}


def first_package(args):
    return next((a for a in args if not a.startswith("-")), None)


def as_dict(v):
    return v if isinstance(v, dict) else {}


def as_args(v):
    if isinstance(v, str):
        try:
            return shlex.split(v)
        except ValueError:
            return v.split()
    return [str(a) for a in v] if isinstance(v, list) else []


def is_local(url):
    try:
        return (urlsplit(url).hostname or "") in LOCAL_HOSTS
    except ValueError:
        return False


def scan_server(name, cfg):
    f = []
    add = lambda rule, sev, msg: f.append({"server": str(name), "rule": rule, "severity": sev, "message": msg})
    cmd = cfg.get("command") if isinstance(cfg.get("command"), str) else ""
    args = as_args(cfg.get("args"))
    exe = cmd.replace("\\", "/").rsplit("/", 1)[-1].removesuffix(".cmd").removesuffix(".exe")

    for where, items in (("env", as_dict(cfg.get("env"))), ("header", as_dict(cfg.get("headers")))):
        for k, v in items.items():
            if is_secret_literal(str(k), v):
                add("MW001", "high", f"Plaintext secret in {where} {k} ({redact(v)}). Use an env reference or a secret store.")
    for a in args:
        flag_val = re.match(r"^--?[\w\-]*(key|token|secret|password|auth)[\w\-]*=(.+)$", a, re.I)
        if any(p.search(a) for p in SECRET_PATTERNS) or (flag_val and looks_like_value(flag_val.group(2))):
            add("MW001", "high", f"Plaintext secret in command args ({redact(a)}). Visible in process lists.")
        if UNSAFE_FLAGS.match(a):
            add("MW009", "high", f"Launched with '{a.split('=')[0]}', which turns off a safety control.")

    orig_args = args
    # Windows launches npx & co. as `cmd /c npx ...`: scan the program it runs, unless real shell syntax is involved
    if exe == "cmd" and len(args) >= 2 and args[0].lower() == "/c" and not any(re.search(r"[&|<>^]", x) for x in args[1:]):
        exe = args[1].replace("\\", "/").rsplit("/", 1)[-1].removesuffix(".cmd").removesuffix(".exe")
        args = args[2:]
    if (exe in {"pnpm", "yarn"} and args[:1] == ["dlx"]) or (exe == "npm" and args[:1] in (["exec"], ["x"])):
        exe, args = "npx", args[1:]  # `pnpm dlx pkg`, `yarn dlx pkg`, `npm exec pkg` run a package like npx does
    if exe in RUNNERS:
        plain = [x for x in args if not x.startswith("-")]
        pkg = first_package(args[args.index(plain[1]):] if exe == "pipx" and len(plain) > 1 and plain[0] == "run" else args)
        if pkg and not pkg_pinned(pkg):
            add("MW002", "medium", f"Unpinned package '{pkg}' via {exe}: every launch runs whatever the registry serves. Pin a version.")
    if exe in {"bash", "sh", "zsh", "cmd", "powershell", "pwsh"} and any(a in {"-c", "/c", "-Command"} for a in args):
        add("MW008", "high", "Server launched through an inline shell command. Hard to audit; prefer a direct executable.")
    if re.search(r"(curl|wget)[^|]*\|\s*(ba|z)?sh", " ".join([cmd] + orig_args)):
        add("MW008", "critical", "Pipes a download straight into a shell.")

    if exe in {"docker", "podman"}:
        joined = " ".join(args)
        if "--privileged" in args or re.search(r"--cap-add[ =](SYS_ADMIN|ALL)\b", joined, re.I):
            add("MW007", "critical", "Container runs privileged or with SYS_ADMIN/ALL capabilities: effectively host access.")
        if "/var/run/docker.sock" in joined or re.search(r"(-v|--volume)[ =]/:|(src|source)=/(,|\s|$)", joined):
            add("MW007", "critical", "Container mounts the host root or the Docker socket.")
        if re.search(r"--(network|net|pid|ipc)[ =]host\b", joined):
            add("MW007", "medium", "Container shares the host network, PID or IPC namespace.")
        for m in re.finditer(r"(?:-v|--volume)[ =]([^:\s]+):|(?:src|source)=([^,\s]+)", joined):
            host_path = m.group(1) or m.group(2)
            if host_path != "/" and BROAD_PATH.match(host_path):
                add("MW006", "high", f"Container mounts a whole home directory ({host_path}).")

    if any(BROAD_PATH.match(a) for a in args if exe not in {"docker", "podman"}):
        add("MW006", "high", "Server is granted the filesystem root or a whole home directory. Scope it to a project folder.")

    url = cfg.get("url") or cfg.get("serverUrl")
    if isinstance(url, str) and url:
        shown = safe_url(url)
        if url_secrets(url):
            add("MW001", "high", f"Credentials embedded in the server URL ({shown}). They end up in logs and history.")
        if url.lower().startswith("http://") and not is_local(url):
            add("MW004", "high", f"Remote server over plain HTTP ({shown}). Traffic and tokens can be intercepted.")
        headers = {str(k).lower() for k in as_dict(cfg.get("headers"))}
        if not headers & {"authorization", "x-api-key", "api-key"} and not cfg.get("oauth") and not is_local(url) and not url_secrets(url):
            add("MW005", "low", "Remote server configured without auth headers. Fine if it uses OAuth; otherwise anyone with the URL can call it.")
    return f


# Text a person can't see but a model reads: tag characters (ASCII smuggling), bidi overrides (Trojan Source), or a run of
# zero-width / variation-selector characters long enough to encode a message. One stray zero-width space, emoji joiner,
# soft hyphen or BOM in copied marketing text hides nothing.
HIDDEN = re.compile("[\U000E0000-\U000E007F\u202A-\u202E\u2066-\u2069]"
                    "|[\u00AD\u180E\u200B-\u200D\u2060-\u2064\uFEFF\uFE00-\uFE0F\U000E0100-\U000E01EF]{8,}")
# the same characters spread between visible ones, minus the joiners Persian/Arabic words and emoji use (ZWNJ, ZWJ, VS16)
SPREAD = re.compile("[\u00AD\u180E\u200B\u2060-\u2064\uFEFF\uFE00-\uFE0E\U000E0100-\U000E01EF]")


def hidden_chars(s):
    found = [m.group(0) for m in HIDDEN.finditer(s)]
    spread = SPREAD.findall(s[1:] if s[:1] == "\ufeff" else s)  # a leading BOM is an encoding artefact
    return found + (spread if len(spread) >= 8 else [])


def name_tokens(name):
    return {t.lower() for t in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", name)}


def scan_tools(tools, server="(tools manifest)"):
    f, risky = [], []
    for t in tools if isinstance(tools, list) else []:
        if not isinstance(t, dict):
            continue
        name = str(t.get("name", "?"))
        text = " ".join([str(t.get("description", "")), json.dumps(t.get("inputSchema", {}), ensure_ascii=False)])
        add = lambda rule, sev, msg: f.append({"server": server, "rule": rule, "severity": sev, "message": f"tool '{name}': {msg}"})
        if hidden_chars(text + name):
            add("MW103", "critical", "contains invisible/tag Unicode characters, a common way to hide instructions from humans.")
        hits = list(INJECTION.finditer(text))
        m = next((h for h in hits if not ambiguous_injection(text, h)), None)  # one clear hit outranks any decoys
        if m:
            add("MW101", "critical", f"description contains instruction-like text aimed at the model ('{m.group(0)[:60]}'). Possible tool poisoning.")
        elif hits:
            add("MW101", "medium", f"description contains instruction-like text that reads as a quoted example, an accuracy note or a sign-up link ('{hits[0].group(0)[:60]}'). Read it before trusting the server.")
        toks = name_tokens(name)
        if toks & DANGEROUS_TOKENS or {"run", "command"} <= toks:
            risky.append(name)
    if risky:  # one finding per server: an admin API with 13 delete tools is not 13x worse
        shown = ", ".join(risky[:5]) + (f" and {len(risky) - 5} more" if len(risky) > 5 else "")
        f.append({"server": server, "rule": "MW102", "severity": "medium",
                  "message": f"{len(risky)} tool(s) can execute commands or delete data ({shown}). Require confirmation before the agent calls them."})
    return f


def servers_of(config):
    if not isinstance(config, dict):
        return {}
    s = config.get("mcpServers") or config.get("servers") or as_dict(config.get("mcp")).get("servers") or {}
    return s if isinstance(s, dict) else {}


def score(findings):
    pts = max(0, 100 - sum(SEV_WEIGHT[x["severity"]] for x in findings))
    grade = "A" if pts >= 90 else "B" if pts >= 75 else "C" if pts >= 60 else "D" if pts >= 40 else "F"
    return pts, grade


BADGE_COLORS = {"A": "#1a7f37", "B": "#4d7c0f", "C": "#8a5a00", "D": "#bc4c00", "F": "#c4222e"}  # white text >= 4.99:1


def badge(grade):  # api/badge.js svg() must stay byte-identical
    c = BADGE_COLORS[grade]
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="128" height="20" role="img" aria-label="mcpwatch: {grade}">'
            f'<title>mcpwatch: {grade}</title><clipPath id="r"><rect width="128" height="20" rx="3"/></clipPath>'
            f'<g clip-path="url(#r)"><rect width="96" height="20" fill="#1f2a30"/><rect x="96" width="32" height="20" fill="{c}"/></g>'
            f'<g fill="none" stroke="#2dd4bf" stroke-width="1.5" stroke-linecap="round"><path d="M12 5a5 5 0 1 0 5 5"/><path d="M12 10l3.5-3.5"/></g>'
            f'<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" text-anchor="middle">'
            f'<text x="57" y="14">mcpwatch</text><text x="112" y="14" font-weight="bold">{grade}</text></g></svg>')


def md_cell(s):
    # server names and messages come from the scanned (untrusted) config: neutralise markdown/HTML
    s = re.sub(r"[\r\n]+", " ", str(s))
    return re.sub(r"([\\|`*_\[\]<>!#])", r"\\\1", s)


def render(findings, fmt, n_servers):
    pts, grade = score(findings)
    if fmt == "json":
        return json.dumps({"score": pts, "grade": grade, "servers": n_servers, "findings": findings}, indent=2)
    key = lambda x: -SEV_ORDER.index(x["severity"])
    if fmt == "md":
        rows = "\n".join(f"| {x['severity']} | {x['rule']} | {md_cell(x['server'])} | {md_cell(x['message'])} |" for x in sorted(findings, key=key))
        return f"## mcpwatch: grade {grade} ({pts}/100), {n_servers} server(s)\n\n| Severity | Rule | Server | Finding |\n|---|---|---|---|\n{rows}\n"
    lines = [f"mcpwatch grade {grade} ({pts}/100) across {n_servers} server(s), {len(findings)} finding(s)"]
    lines += [f"  [{x['severity'].upper():8}] {x['rule']} {x['server']}: {x['message']}" for x in sorted(findings, key=key)]
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("config", nargs="?")
    ap.add_argument("--tools")
    ap.add_argument("--format", choices=["text", "json", "md"], default="text")
    ap.add_argument("--badge")
    ap.add_argument("--fail-on", choices=SEV_ORDER, default=None)
    a = ap.parse_args(argv)
    if not a.config and not a.tools:
        ap.error("give a config file, --tools, or both")
    findings, servers = [], {}
    try:
        if a.config:
            with open(a.config, encoding="utf-8") as fh:
                servers = servers_of(json.load(fh))
            for name, cfg in servers.items():
                if isinstance(cfg, dict):
                    findings += scan_server(name, cfg)
        if a.tools:
            with open(a.tools, encoding="utf-8") as fh:
                data = json.load(fh)
            findings += scan_tools(data.get("tools", []) if isinstance(data, dict) else data)
    except (OSError, ValueError) as e:
        print(f"mcpwatch: cannot read input: {e}", file=sys.stderr)
        return 2
    if not servers and not a.tools:
        print("mcpwatch: no MCP servers found in config (looked for mcpServers / servers / mcp.servers)", file=sys.stderr)
        return 2
    print(render(findings, a.format, len(servers)))
    if a.badge:
        with open(a.badge, "w", encoding="utf-8") as fh:
            fh.write(badge(score(findings)[1]))
    if a.fail_on and any(SEV_ORDER.index(x["severity"]) >= SEV_ORDER.index(a.fail_on) for x in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
