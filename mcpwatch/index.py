#!/usr/bin/env python3
"""Build the public mcpwatch index from the official MCP registry.

  python3 -m mcpwatch.index --out site [--limit N] [--no-probe]

Remote servers get a read-only MCP handshake + tools/list (no tool is ever called).
Package servers get static checks only: third-party code is never run.
"""
import argparse, html, json, os, re, sys, time, urllib.error, urllib.parse, urllib.request, urllib.robotparser
from mcpwatch import __version__
from datetime import datetime, timezone
import hashlib, http.client, ipaddress, socket, threading
from urllib.parse import urlsplit
from mcpwatch.scan import scan_server, scan_tools, score, badge, safe_url, is_secret_literal, RULES_VERSION
from mcpwatch.explain import EXPLAIN
from mcpwatch.watch import fingerprints, registry_keys, shard2, diff
from mcpwatch.webscan import write_scan_assets
from mcpwatch.tool_set_digest import DigestError, contract as tsd_contract, extras as tsd_extras

REGISTRY = "https://registry.modelcontextprotocol.io/v0/servers"
UA = "mcpwatch-index/0.2 (+https://www.mcpwatch.io/probe)"
PROBE_PROTOCOL = "2025-06-18"  # what the probe sends in initialize; server pages state it
MAX_BYTES = 1_000_000
esc = html.escape


def get_json(url, timeout=30, tries=4):
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=timeout) as r:
                return json.loads(r.read(MAX_BYTES * 20))
        except (TimeoutError, urllib.error.URLError) as e:
            if i == tries - 1:
                raise
            print(f"registry retry {i + 1}: {e}", file=sys.stderr)
            time.sleep(2 ** i)


def fetch_registry(limit=None):
    out, cursor, pages = {}, None, 0
    while True:
        url = REGISTRY + "?limit=100&version=latest" + (f"&cursor={urllib.request.quote(cursor)}" if cursor else "")
        d = get_json(url)
        pages += 1
        if pages % 10 == 0:
            print(f"registry: {pages} pages, {len(out)} servers", file=sys.stderr)
        for item in d.get("servers", []):
            s = item.get("server", {})
            meta = item.get("_meta", {}).get("io.modelcontextprotocol.registry/official", {})
            if meta.get("status", "active") == "active" and meta.get("isLatest", True):
                out[s["name"]] = s
        cursor = d.get("metadata", {}).get("nextCursor")
        if not cursor or (limit and len(out) >= limit):
            return list(out.values())[:limit] if limit else list(out.values())


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None  # a redirect could point at an internal address we never vetted


def _check_peer(sock):
    # checked on the live socket, before any request bytes are sent: defeats DNS rebinding
    if not ipaddress.ip_address(sock.getpeername()[0].split("%")[0]).is_global:
        sock.close()
        raise ConnectionRefusedError("refusing non-public address")
    with _reap_lock:
        _reap.append((time.monotonic() + CONN_LIMIT, sock))


# A server can drip one byte every few seconds into the status line or headers: no socket timeout fires and our
# deadlines are only checked once the body is read. The reaper shuts every connection down CONN_LIMIT s after connect.
CONN_LIMIT = 25
_reap, _reap_lock = [], threading.Lock()


def _reaper():
    while True:
        time.sleep(1)
        now = time.monotonic()
        with _reap_lock:
            due = [s for t, s in _reap if t <= now]
            _reap[:] = [(t, s) for t, s in _reap if t > now]
        for s in due:
            try:
                s.shutdown(socket.SHUT_RDWR)  # unblocks a recv in another thread; already-closed sockets just raise
            except OSError:
                pass


threading.Thread(target=_reaper, daemon=True).start()


class _GuardedHTTP(http.client.HTTPConnection):
    def connect(self):
        super().connect()
        _check_peer(self.sock)


class _GuardedHTTPS(http.client.HTTPSConnection):
    def connect(self):
        super().connect()
        _check_peer(self.sock)


class _GuardedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_GuardedHTTP, req)


class _GuardedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_GuardedHTTPS, req, context=self._context)


# ProxyHandler({}) ignores env proxies, which would otherwise hide the real peer
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect, _GuardedHTTPHandler, _GuardedHTTPSHandler)
PROBE_DEADLINE = 20  # seconds for the whole handshake, however slowly a server drips bytes


def public_host(url):
    """True only if every address the host resolves to is public (blocks SSRF to metadata/private ranges)."""
    try:
        p = urlsplit(url)
        if p.scheme not in ("http", "https") or not p.hostname:
            return False
        infos = socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
        # fast pre-filter only; the authoritative check is _check_peer on the connected socket
        return bool(infos) and all(ipaddress.ip_address(i[4][0].split("%")[0]).is_global for i in infos)
    except (OSError, ValueError):
        return False


def rpc(url, body, session=None, timeout=8, deadline=None):
    headers = {"User-Agent": UA, "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": "2025-06-18"}
    if session:
        headers["Mcp-Session-Id"] = session
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    deadline = deadline or time.monotonic() + PROBE_DEADLINE
    with _opener.open(req, timeout=timeout) as r:
        buf = b""
        while len(buf) < MAX_BYTES:
            if time.monotonic() > deadline:
                raise TimeoutError("probe deadline exceeded")
            chunk = r.read1(16384) if hasattr(r, "read1") else r.read(16384)
            if not chunk:
                break
            buf += chunk
            if b"data:" in buf and sse_response(buf.decode("utf-8", "replace")):
                break  # SSE streams may stay open after answering; stop once we have the response
        raw = buf[:MAX_BYTES].decode("utf-8", "replace")
        sid = r.headers.get("Mcp-Session-Id") or session
    if not raw.strip():
        return None, sid
    if raw.lstrip().startswith("{"):
        return json.loads(raw), sid
    return sse_response(raw), sid


def sse_response(raw):
    for line in raw.splitlines():  # first complete data line that is a JSON-RPC response
        if line.startswith("data:"):
            try:
                msg = json.loads(line[5:].strip())
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict) and ("result" in msg or "error" in msg):
                return msg
    return None


_host_slots, _host_lock, _host_used = {}, threading.Lock(), {}
# Probe seconds one hostname may use per run (15 min wall at PER_HOST=2). 2026-12-11: gateway.pipeworx.io took 11-14 s
# per probe for 2,075 servers (3.5 h on 2 slots) and the job hit its limit. The run order is shuffled daily, so the
# budget covers a different subset of a slow host's servers each day.
HOST_BUDGET = 1800
PER_HOST = 2  # never more than 2 concurrent probes to one hostname (shared hosting has many servers)


MAX_TOOL_PAGES = 50  # tools/list pages per server; a longer list is fingerprinted as read but gets no digest
MAX_TOOL_BYTES = 2 * MAX_BYTES  # all pages together: 48 parallel probes must not each hold 50 x 1 MB


def probe(url):
    """Return (status, tools, complete). status: 'auth' | 'open' | 'down' | 'robots' (robots.txt disallows us);
    complete: every tools/list page was read."""
    if not public_host(url):
        return "down", [], False
    if not robots_allowed(url):
        return "robots", [], False
    host = (urlsplit(url).hostname or "").lower()
    with _host_lock:
        slot = _host_slots.setdefault(host, threading.Semaphore(PER_HOST))
    with slot:
        if _host_used.get(host, 0) >= HOST_BUDGET:
            return "skipped", [], False  # not probed: keeps yesterday's data, never published as down (shared hosts)
        t = time.monotonic()
        res = _probe(url)
        with _host_lock:
            _host_used[host] = _host_used.get(host, 0) + time.monotonic() - t
        return res


ROBOTS_BYTES = 500 * 1024  # RFC 9309 2.5: parse at least 500 KiB
_robots, _robots_lock = {}, threading.Lock()


def _fetch_robots(origin):
    """RFC 9309 2.3.1: 2xx -> rules, 4xx -> allow all, 5xx / network error / redirect loop -> disallow all (None)."""
    url, deadline = origin + "/robots.txt", time.monotonic() + PROBE_DEADLINE  # one budget for every hop and byte
    for _ in range(5):  # RFC 9309 2.3.1.2: follow at least five redirects
        if not public_host(url):  # every hop; _opener also re-checks the connected peer
            return None
        try:
            with _opener.open(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=8) as r:
                buf = b""
                while len(buf) < ROBOTS_BYTES:
                    if time.monotonic() > deadline:
                        return None
                    chunk = r.read1(16384) if hasattr(r, "read1") else r.read(16384)
                    if not chunk:
                        break
                    buf += chunk
                return buf[:ROBOTS_BYTES].decode("utf-8", "replace").splitlines()
        except urllib.error.HTTPError as e:
            loc = e.headers.get("Location") if 300 <= e.code < 400 else None
            if not loc:
                return [] if 400 <= e.code < 500 else None
            try:
                url = urllib.parse.urljoin(url, loc)
            except ValueError:
                return None
            if not url.startswith(("http://", "https://")) or time.monotonic() > deadline:
                return None
        except (OSError, ValueError, http.client.HTTPException):
            return None
    return None


def _load_robots(origin, ev):
    try:
        lines = _fetch_robots(origin)
        rp = None
        if lines is not None:
            rp = urllib.robotparser.RobotFileParser()
            rp.parse(lines)
    except Exception:
        rp = None
    with _robots_lock:
        if not ev[0].is_set():  # a waiter that gave up already settled this origin as disallowed
            ev[1] = rp
            ev[0].set()


def robots_allowed(url):
    """Whether the host's robots.txt lets mcpwatch fetch this MCP endpoint (one robots.txt fetch per origin per run).
    Any failure means disallow (RFC 9309: unreachable robots.txt = complete disallow)."""
    p = urlsplit(url)
    origin = f"{p.scheme}://{p.netloc}".lower()
    with _robots_lock:
        ev = _robots.get(origin)
        if ev is None:
            ev = _robots[origin] = [threading.Event(), None]
            # own thread: a connect that outlives every timeout (8 s per resolved address) must not hold a probe worker
            threading.Thread(target=_load_robots, args=(origin, ev), daemon=True).start()
    if not ev[0].wait(PROBE_DEADLINE + 5):
        with _robots_lock:
            ev[0].set()  # settle as disallowed once: thousands of servers on one origin must not each wait 25 s
    rp = ev[1]
    try:
        return bool(rp) and rp.can_fetch(UA, url)
    except Exception:
        return False


def _close(url, sid):
    """End the MCP session (DELETE per the streamable-HTTP transport spec) so servers don't keep it open."""
    if not sid:
        return
    try:
        req = urllib.request.Request(url, method="DELETE", headers={"User-Agent": UA, "Mcp-Session-Id": sid})
        _opener.open(req, timeout=5).close()
    except Exception:
        pass  # best effort: many servers don't support DELETE


def _probe(url):
    dl = time.monotonic() + PROBE_DEADLINE
    sid = None
    try:
        init, sid = rpc(url, deadline=dl, body={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": PROBE_PROTOCOL, "capabilities": {}, "clientInfo": {"name": "mcpwatch", "version": __version__}}})
        if not init or "error" in init:
            return "down", [], False
        try:
            rpc(url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, sid, deadline=dl)
        except urllib.error.HTTPError:
            pass  # many servers answer 202/4xx to notifications; tools/list is what matters
        tools, cursor, complete, size = [], None, False, 0
        for page in range(MAX_TOOL_PAGES):
            try:
                res, _ = rpc(url, {"jsonrpc": "2.0", "id": 2 + page, "method": "tools/list",
                                   **({"params": {"cursor": cursor}} if cursor else {})}, sid, deadline=dl)
            except Exception:
                if not page:
                    raise
                break  # a later page failed: keep what was read, but it isn't the whole list
            r = (res or {}).get("result") if isinstance(res, dict) else None
            r = r if isinstance(r, dict) else {}
            page_tools = r["tools"] if isinstance(r.get("tools"), list) else []
            size += len(json.dumps(page_tools, separators=(",", ":")))
            if page and size > MAX_TOOL_BYTES:
                break  # over the budget: keep the pages within it, no digest
            tools += page_tools  # as served: a bad entry must void the digest
            cursor = r.get("nextCursor")
            if not isinstance(cursor, str) or not cursor:
                complete = True
                break
        _close(url, sid)
        return "open", tools, complete
    except urllib.error.HTTPError as e:
        # only 401 means "auth required" (MCP spec); 403 is usually a firewall/rate limit: unknown, not auth
        return ("auth" if e.code == 401 else "down"), [], False
    except Exception:
        return "down", [], False


def load_optout():
    """Server names or hostnames whose owners asked us not to probe (one per line, # comments)."""
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "optout.txt")
    try:
        with open(path, encoding="utf-8") as fh:
            return {l.split("#", 1)[0].strip().lower() for l in fh} - {""}
    except OSError:
        return set()


OPTOUT = load_optout()


def opted_out(name, url):
    host = (urlsplit(url).hostname or "").lower() if url else ""
    return name.lower() in OPTOUT or (host and host in OPTOUT)


def tool_set_digests(tools, endpoint):
    """MTL/1 contract and extras digests (mcp-tool-set-digest/1) of a complete tools/list, or None if the spec gives none."""
    try:
        return {"endpoint": endpoint, "read_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "digest": tsd_contract(tools)[0], "extras": tsd_extras(tools)[0]}
    except (DigestError, TypeError, RecursionError):
        return None


def write_digests(results, out):
    """digests.jsonl: one row per server whose complete tool list we read today, in the format HISTOR's peer cross-check
    reads (name, endpoint, digest, read_at; docs/cross-check.md in alexar76/histor), so independent observers can catch
    each other's errors."""
    with open(f"{out}/digests.jsonl", "w", encoding="utf-8") as fh:
        for r in sorted(results, key=lambda r: r["name"]):
            if r.get("tsd"):
                fh.write(json.dumps({"name": r["name"], **r["tsd"], "version": r["version"], "protocol": PROBE_PROTOCOL}, separators=(",", ":")) + "\n")


def assess(s, do_probe=True):
    lst = lambda v: [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []  # registry data is untrusted
    name, findings, notes, tools = str(s.get("name") or "unnamed"), [], [], []
    tsd = None  # mcp-tool-set-digest/1 of the fingerprinted endpoint's complete tool list (published in digests.jsonl)
    auth = "none"  # none: no probeable remote; open/auth/down: first definitive probe result wins
    skipped = False  # a remote was left unprobed because its host used up its time budget
    # sorted: registry order can change between runs and must not change which endpoints/tools we fingerprint
    for r in sorted(lst(s.get("remotes")), key=lambda r: str(r.get("url", "")))[:3]:  # cap per-server probe work
        url = r.get("url") if isinstance(r.get("url"), str) else ""
        hdrs = {str(h.get("name", "")): h.get("value", "") for h in lst(r.get("headers"))}
        cfg = {"url": url, "headers": hdrs}
        if any(h.get("isRequired") or h.get("isSecret") for h in lst(r.get("headers"))):
            cfg["headers"] = {**hdrs, "Authorization": "${declared}"}
        f = [x for x in scan_server(name, cfg) if x["rule"] != "MW005"]  # MW005 decided by the live probe below
        findings += f
        if do_probe and opted_out(name, url):
            notes.append(f"{safe_url(url)}: not probed (owner opt-out)")
        elif do_probe and "{" not in url and url.startswith("http"):
            status, t, complete = probe(url)
            skipped = skipped or status == "skipped"
            if status in ("robots", "skipped"):
                why = "robots.txt" if status == "robots" else "this host stalled other probes in this run"
                notes.append(f"{safe_url(url)}: not probed ({why})")
                continue
            # order-independent: any open endpoint makes the server open; otherwise auth beats down
            auth = max(auth, status, key=["none", "down", "auth", "open"].index)
            notes.append(f"{safe_url(url)}: {'requires auth' if status == 'auth' else 'answers without auth' if status == 'open' else 'not reachable'}")
            if status == "open" and t:
                findings.append({"server": name, "rule": "MW005", "severity": "low",
                                 "message": f"Remote endpoint lists {len(t)} tool(s) to anyone, no credentials needed."})
                if not tools:  # first open endpoint (in sorted order) defines the fingerprints
                    tools = t
                    findings += scan_tools(t, name)
                    if complete:
                        tsd = tool_set_digests(t, url)
    pk = {}
    for p in lst(s.get("packages")):
        ident, ver = str(p.get("identifier", "")), str(p.get("version", ""))
        pk[ident[:100]] = ver[:40]
        if not ver or ver in {"latest", "*"}:
            findings.append({"server": name, "rule": "MW002", "severity": "medium", "message": f"Package {ident} is published without a fixed version."})
        for ev in lst(p.get("environmentVariables")):
            if ev.get("isSecret") and is_secret_literal("SECRET", str(ev.get("default") or "")):  # "guest"/"test" defaults are not leaks
                findings.append({"server": name, "rule": "MW001", "severity": "high", "message": f"Secret env {ev.get('name')} ships with a default value."})
        notes.append(f"{p.get('registryType', 'package')}: {ident}@{ver or '?'} (static checks only; code not executed)")
    # one finding per rule per message is enough for the public page
    uniq = list({(x["rule"], x["message"]): x for x in findings}.values())
    pts, grade = score(uniq)
    now = datetime.now(timezone.utc)
    repo = s.get("repository") if isinstance(s.get("repository"), dict) else {}
    return {"name": name, "title": str(s.get("title") or name), "description": str(s.get("description", "")), "version": str(s.get("version", "")),
            "repo": str(repo.get("url", "")), "score": pts, "grade": grade, "findings": uniq,
            "notes": notes, "tools": [str(t.get("name", "?")) for t in lst(tools)][:100],
            "auth": auth, "fp": fingerprints(lst(tools)) if auth == "open" else None, "pk": pk,
            "verified": now.strftime("%Y-%m-%d") if auth == "open" else None, "skipped": skipped,
            "verified_at": now.strftime("%Y-%m-%dT%H:%M:%SZ") if auth == "open" else None,
            "keys": registry_keys(s), "tsd": tsd, "tool_text": {str(t.get("name", "?")): str(t.get("description", ""))[:4000] for t in lst(tools)}}


def slug(name):
    # hash suffix: "a.b/c" and "a-b/c" must never share a page or badge
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:80] + "-" + hashlib.sha256(name.encode()).hexdigest()[:8]


# Design tokens: docs/brand.md has the hex values and contrast ratios. Grade chip colours are theme-independent.
CSS = """:root{color-scheme:light dark;--bg:#fff;--sf:#f6f8f9;--fg:#0e1417;--mut:#55616b;--line:#e1e6ea;--acc:#0f766e;--on:#fff;--soft:#e6f4f2;--r:10px;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
@media (prefers-color-scheme:dark){:root{--bg:#0b0f12;--sf:#12191d;--fg:#e6edf0;--mut:#9aa7b0;--line:#243038;--acc:#2dd4bf;--on:#042f2b;--soft:#0f2a28}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.6 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased}
a{color:var(--acc);text-underline-offset:2px}a:hover{text-decoration-thickness:2px}
:focus-visible{outline:2px solid var(--acc);outline-offset:2px;border-radius:4px}
.in,main{max-width:1040px;margin:0 auto;padding:0 16px}main{padding-top:40px;padding-bottom:24px}
.skip{position:absolute;left:-999px}.skip:focus{left:16px;top:8px;z-index:9;background:var(--bg);padding:8px 12px}
.top{border-bottom:1px solid var(--line)}.top .in{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:4px 24px;min-height:60px}
.brand{display:inline-flex;align-items:center;gap:10px;color:var(--fg);font-weight:650;font-size:1.0625rem;letter-spacing:-.01em;text-decoration:none}
.logo rect{fill:var(--acc)}.logo .k{stroke:var(--on)}.logo circle{fill:var(--on)}
nav{display:flex;flex-wrap:wrap;gap:0 20px;font-size:.9375rem}nav a{color:var(--mut);text-decoration:none;padding:8px 0}nav a:hover{color:var(--fg)}
footer{border-top:1px solid var(--line);margin-top:64px;font-size:.875rem;color:var(--mut)}footer .in{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0 24px;padding:16px}footer p{margin:8px 0}footer nav{gap:0 16px;font-size:inherit}
h1,h2,h3{line-height:1.2;letter-spacing:-.02em;margin:0 0 .5em}h1{font-size:clamp(1.875rem,4.6vw,2.75rem)}
h2{font-size:1.375rem;margin-top:2.4em}h3{font-size:1rem;margin:0 0 .25em}p{margin:0 0 1em}ul{padding-left:1.2em}li{margin:.3em 0}
.mut{color:var(--mut)}.sm{font-size:.875rem}.wrap{overflow-wrap:anywhere}.min0{min-width:0}.crumb{font-size:.875rem;margin-bottom:20px}
.vh{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.card{background:var(--sf);border:1px solid var(--line);border-radius:var(--r);padding:20px;margin:16px 0}.card h2{font-size:1.0625rem;margin-top:0}
.hero{max-width:780px;padding-bottom:8px}.lede{font-size:1.125rem;color:var(--mut)}ul.lede{padding-left:1.2em;margin-top:-4px}ul.lede li{margin:4px 0}ul.lede b{color:var(--fg)}
.eye{display:inline-block;font:500 .8125rem/1 var(--mono);color:var(--acc);background:var(--soft);padding:6px 10px;border-radius:99px;margin-bottom:16px}
[hidden]{display:none!important}.feat{list-style:none;padding:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px}.feat li{margin:0;border:1px solid var(--line);border-radius:var(--r);padding:16px;background:var(--sf)}.feat h3 a{color:var(--fg);text-decoration:none}.feat h3 a:hover{color:var(--acc)}.feat p{margin:0}#lookup{scroll-margin-top:24px}a.stat{color:inherit;text-decoration:none;transition:border-color .15s}a.stat:hover{border-color:var(--acc)}a.stat:hover span{color:var(--acc)}a.gl{color:inherit;text-decoration:none;display:inline-flex;align-items:center;gap:6px;border-radius:8px;padding:2px 4px}a.gl:hover{background:var(--sf)}
.cta{display:flex;flex-wrap:wrap;gap:12px;margin:28px 0 20px}
.btn{display:inline-flex;align-items:center;min-height:44px;padding:0 18px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);font-weight:600;text-decoration:none;transition:border-color .15s,box-shadow .15s}
.btn:hover{border-color:var(--mut)}.btn.pri{background:var(--acc);border-color:var(--acc);color:var(--on)}
button.btn{font:inherit;font-weight:600;cursor:pointer}
textarea{width:100%;min-height:220px;padding:12px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;resize:vertical}
textarea:focus{outline:2px solid var(--acc);outline-offset:1px}.btn.pri:hover{box-shadow:inset 0 0 0 99px rgb(0 0 0/.14)}
.trust{list-style:none;padding:0;margin:0;display:flex;flex-wrap:wrap;gap:4px 20px;font-size:.875rem;color:var(--mut)}.trust li::before{content:"\\2713\\00a0";color:var(--acc);font-weight:700}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:40px 0 12px}
.stat{border:1px solid var(--line);border-radius:var(--r);padding:14px 16px}.stat b{display:block;font-size:clamp(1.25rem,5vw,1.625rem);letter-spacing:-.02em;font-variant-numeric:tabular-nums}.stat span{font-size:.8125rem;color:var(--mut)}
.dist{display:flex;height:8px;border-radius:4px;overflow:hidden;background:var(--line);margin:20px 0 10px}
.legend{list-style:none;padding:0;margin:0;display:flex;flex-wrap:wrap;gap:4px 18px;font-size:.875rem;font-variant-numeric:tabular-nums}
.steps{list-style:none;padding:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;counter-reset:s}
.steps li{margin:0;border:1px solid var(--line);border-radius:var(--r);padding:16px;background:var(--sf);min-width:0}
.steps h3::before{counter-increment:s;content:counter(s);display:inline-grid;place-items:center;width:22px;height:22px;margin-right:8px;border-radius:50%;background:var(--acc);color:var(--on);font-size:.75rem}
code,pre{font-family:var(--mono);font-size:.875em}pre{margin:0;padding:12px 14px;background:var(--bg);border:1px solid var(--line);border-radius:8px;white-space:pre-wrap;overflow-wrap:anywhere;font-size:.8125rem;line-height:1.6}
.card pre,.steps pre{margin-top:8px}
input[type=search]{width:100%;min-height:48px;padding:0 16px;border:1px solid var(--line);border-radius:var(--r);background:var(--bg);color:var(--fg);font:inherit}input[type=search]:focus-visible{outline-offset:0;border-color:var(--acc)}
table{width:100%;border-collapse:separate;border-spacing:0;border:1px solid var(--line);border-radius:var(--r);overflow:hidden;font-size:.9375rem;background:var(--bg);margin:12px 0}
td,th{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}tr:last-child td{border-bottom:0}
th{font-size:.75rem;text-transform:uppercase;letter-spacing:.05em;color:var(--mut);background:var(--sf)}.n{text-align:right;font-variant-numeric:tabular-nums}
.g{display:inline-grid;place-items:center;min-width:1.75rem;height:1.5rem;padding:0 6px;border-radius:6px;color:#fff;font-weight:700;font-size:.875rem;line-height:1}
.g.lg{min-width:3.25rem;height:3.25rem;font-size:1.75rem;border-radius:12px;flex:none}
.gA{background:#1a7f37}.gB{background:#4d7c0f}.gC{background:#8a5a00}.gD{background:#bc4c00}.gF{background:#c4222e}
.sh{display:flex;gap:16px;align-items:center;margin-bottom:16px}.sh h1{margin:0}.sh p{margin:4px 0 0}
.sev{display:inline-block;padding:0 6px;border:1px solid var(--line);border-radius:4px;font-size:.8125rem;font-weight:600;white-space:nowrap}
.feed{list-style:none;padding:0}.feed li{padding:12px 0;border-top:1px solid var(--line)}.chg{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}
.tag{font:.8125rem/1.5 var(--mono);padding:2px 8px;border-radius:6px;background:var(--sf);border:1px solid var(--line);overflow-wrap:anywhere;min-width:0}
.tiers{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:16px;margin:32px 0}
.tier{display:flex;flex-direction:column;border:1px solid var(--line);border-radius:var(--r);padding:24px}.tier h2{margin:0;font-size:1.0625rem}.tier ul{flex:1;margin:16px 0}
.price{font-size:2.25rem;font-weight:700;letter-spacing:-.03em;margin:8px 0 0}.price small{font-size:.875rem;font-weight:400;color:var(--mut);letter-spacing:0}
.soon{margin:0;padding:10px;border:1px dashed var(--line);border-radius:8px;text-align:center;color:var(--mut);font-size:.875rem}
.prose{max-width:720px}.prose h2{font-size:1.125rem;margin-top:2em}
.rlist li.rrow{padding:14px 0}.rhd{display:flex;flex-wrap:wrap;align-items:center;gap:6px 8px}.rname{font-weight:600;margin-right:4px}.rsum{margin:4px 0 0}
.badge{display:inline-flex;align-items:center;padding:1px 9px;border-radius:99px;font-size:.75rem;font-weight:600;line-height:1.7;white-space:nowrap;border:1px solid transparent}
.b-cr{background:rgb(196 34 46/.1);color:#a8151f;border-color:rgb(196 34 46/.35)}.b-hi{background:rgb(188 76 0/.1);color:#8f3a00;border-color:rgb(188 76 0/.35)}.b-md{background:rgb(138 90 0/.1);color:#6e4800;border-color:rgb(138 90 0/.35)}
@media (prefers-color-scheme:dark){.b-cr{color:#ffa3a3}.b-hi{color:#ffb98a}.b-md{color:#ecc66e}}
.rbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:16px 0 8px}
.chip{font:inherit;font-size:.875rem;min-height:36px;padding:0 12px;border-radius:99px;border:1px solid var(--line);background:var(--bg);color:var(--fg);cursor:pointer}
.chip b{margin-left:6px;font-variant-numeric:tabular-nums}.chip[aria-pressed=true]{background:var(--acc);border-color:var(--acc);color:var(--on)}
.rbar input[type=search]{flex:1 1 220px;width:auto;min-height:36px;border-radius:99px;font-size:.875rem}
.rdet summary,.legend-why summary,.routine summary{cursor:pointer;color:var(--acc);font-size:.875rem;margin-top:6px}
.legend-why{margin:0 0 8px}.why{border-left:3px solid var(--line);padding:2px 0 2px 12px;margin:10px 0;font-size:.9375rem}.why p{margin:0 0 4px}
.tdiff{margin:10px 0;font-size:.875rem}.tdiff code{font-size:.8125rem;font-weight:600}.dh{margin:4px 0 0;line-height:1.5}
del{background:#fde2e1;color:#8a1c14;text-decoration:line-through}ins{background:#dcf5e3;color:#14532d;text-decoration:none}
@media (prefers-color-scheme:dark){del{background:#4a1d1a;color:#fecaca}ins{background:#123524;color:#bbf7d0}}
.tl{font-size:.875rem;margin:8px 0}.tl code{font-size:.8125rem}.routine{margin-top:16px}
.b-lo{background:var(--sf);color:var(--mut);border-color:var(--line)}.b-ok{background:rgb(26 127 55/.1);color:#116329;border-color:rgb(26 127 55/.35)}
@media (prefers-color-scheme:dark){.b-ok{color:#7ee2a0}}
.khd{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px}.khd h2{margin:0}
.okline{color:#1a7f37;font-weight:600;margin:8px 0 0}.desc{margin:4px 0 8px}.acts{margin:16px 0}
.tchips{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0 12px}.sm-btn{min-height:36px;font-size:.875rem}
.mgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:24px}.mgrid h3{margin:0 0 8px}.mgrid img{display:block;margin:0 0 8px}
.card .rlist{margin:0}.card .rlist li.rrow:first-child{border-top:0}.card h3{font-size:.9375rem;margin:16px 0 4px}
@media (max-width:600px){.card{padding:16px}td,th{padding:8px}}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}"""

_MARK = ('<rect width="24" height="24" rx="6"{f}/><g fill="none" stroke-width="2" stroke-linecap="round">'
         '<path class="k"{s} d="M12 5.5a6.5 6.5 0 1 0 6.5 6.5"/><path class="k"{s} d="M12 12l4.6-4.6"/></g><circle cx="12" cy="12" r="1.8"{c}/>')
# radar ring with a gap: the sweep points at the part that changed
LOGO = f'<svg class="logo" width="24" height="24" viewBox="0 0 24 24" aria-hidden="true">{_MARK.format(f="", s="", c="")}</svg>'
_FAV = _MARK.format(f=' fill="#0f766e"', s=' stroke="#fff"', c=' fill="#fff"')
FAVICON = "data:image/svg+xml," + urllib.request.quote('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">' + _FAV + '</svg>', safe="")
GH = "https://github.com/anardimontlv/mcpwatch"
HOW = GH + "/blob/main/docs/how-it-works.md"


def page(title, body, desc, noindex=False, path=None, ld=None):
    # canonical: the site is also served on *.vercel.app, so every indexable page names its www URL
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            + ('<meta name="robots" content="noindex">' if noindex else '') +
            (f'<link rel="canonical" href="{BASE}{path}"><meta property="og:url" content="{BASE}{path}">' if path and not noindex else '')
            + ('<script type="application/ld+json">' + json.dumps(ld).replace("</", "<\\/") + '</script>' if ld else '') +
            f'<title>{esc(title)}</title><meta name="description" content="{esc(desc)}"><link rel="icon" href="{FAVICON}">'
            f'<meta property="og:type" content="website"><meta property="og:site_name" content="mcpwatch"><meta property="og:title" content="{esc(title)}">'
            f'<meta property="og:description" content="{esc(desc)}"><meta property="og:image" content="{BASE}/og.png"><meta property="og:image:width" content="1200">'
            f'<meta property="og:image:height" content="630"><meta name="twitter:card" content="summary_large_image"><style>{CSS}</style>'
            # Vercel Web Analytics: cookieless, aggregate page views only (named on the privacy page)
            '<script>window.va=window.va||function(){(window.vaq=window.vaq||[]).push(arguments)}</script><script defer src="/_vercel/insights/script.js"></script></head>'
            f'<body><a class="skip" href="#main">Skip to content</a><header class="top"><div class="in"><a class="brand" href="/">{LOGO}mcpwatch</a>'
            f'<nav aria-label="Main"><a href="/scan">Scan</a><a href="/changes">Radar</a><a href="/pricing">Pricing</a><a href="{GH}#quickstart">Docs</a><a href="{GH}">GitHub</a></nav></div></header>'
            f'<main id="main">{body}</main><footer><div class="in"><p>Automated, read-only checks. A grade is not a guarantee of safety. Servers listed here are third-party projects from the public MCP registry; mcpwatch does not sell, operate or endorse them. mcpwatch sells one product: developer security monitoring (<a href="/pricing">pricing</a>).</p>'
            f'<nav aria-label="Footer"><a href="/">Index</a><a href="/changes">Radar</a><a href="/pricing">Pricing</a><a href="{GH}">GitHub</a>'
            f'<a href="/terms">Terms</a><a href="/privacy">Privacy</a><a href="/refunds">Refunds</a></nav></div></footer></body></html>')


def g(grade, cls=""):
    return f'<span class="g g{grade}{cls}"><span class="vh">Grade </span>{grade}</span>'


def sev(s):
    return f"<span class='sev'>{esc(str(s).capitalize())}</span>"


BASE = os.environ.get("MCPWATCH_URL", "https://www.mcpwatch.io").rstrip("/")
DISPUTE = "https://github.com/anardimontlv/mcpwatch/issues/new?labels=dispute&title=Dispute%3A+"
GRADE_ORDER = "FDCBA"


def shard_of(sl):
    return sl[-8:-6]  # first 2 hex chars of the slug's hash suffix: 256 shards


def compact(r):
    """What the public page needs; keeps 69k records small enough for a static deploy."""
    return {"n": r["name"], "t": r["title"][:120], "d": r["description"][:400], "v": r["version"][:40],
            "r": r["repo"] if r["repo"].startswith("https://") else "", "s": r["score"], "g": r["grade"],
            "f": [[x["severity"], x["rule"], x["message"][:300]] for x in r["findings"][:20]],
            "o": r["notes"][:6], "k": r["tools"][:30], "h": r.get("fp"), "a": r.get("auth"), "p": r.get("pk") or {},
            "vd": r.get("verified"),  # last day the fingerprints were observed live ("v" is the version)
            "vt": r.get("verified_at"),  # the UTC time of that reading
            "rv": RULES_VERSION}


SERVER_JS = r"""
const $=(t,txt,cls)=>{const e=document.createElement(t);if(txt!=null)e.textContent=txt;if(cls)e.className=cls;return e};
const card=t=>{const k=$('section',null,'card');if(t)k.append($('h2',t));return k};
const sl=location.pathname.split('/').filter(Boolean).pop().replace(/\.html$/,'');
const m=document.getElementById('m');
// our own words per rule: [title, why it matters]
const RU={MW001:['Plaintext secret','A credential is readable in the published config, so anyone can reuse it.'],
MW002:['Unpinned package','Every launch runs whatever version the registry serves that day, including a compromised one.'],
MW004:['Plain HTTP endpoint','Traffic and tokens can be read or changed in transit.'],
MW005:['Tools listed without auth','Anyone with the URL can list and call these tools. Fine for public data, risky if the tools touch accounts.'],
MW006:['Broad filesystem access','The server can read or change files far beyond a project folder.'],
MW007:['Host-level container access','The container can effectively control the host machine.'],
MW008:['Inline shell launch','Hard to audit what actually runs; a download piped into a shell runs unreviewed code.'],
MW009:['Safety control disabled','A launch flag turns off a protection the client would otherwise apply.'],
MW101:['Instructions aimed at the model','Tool text tells the AI what to do, for example to ignore earlier rules or read files. Agents follow tool descriptions, so this can hijack them.'],
MW102:['Can execute commands or delete data','An agent steered by a prompt or a poisoned document could misuse these tools.'],
MW103:['Hidden characters in tool text','Characters people can’t see but models read: a known way to hide instructions.']};
const SEV=['critical','high','medium','low'],SC={critical:'cr',high:'hi',medium:'md',low:'lo'};
const LBL={'intended':'Maintainer: intended behavior','fixing':'Maintainer: a fix is coming','false-positive':'Maintainer: says this is a false positive'};
const AUTH={open:['Lists tools without auth','md'],auth:['Requires auth','ok'],down:['Endpoint not reachable','lo']};
const cap=s=>String(s).charAt(0).toUpperCase()+String(s).slice(1);
const badge=(t,c)=>$('span',t,'badge b-'+c);
if(!/^[a-z0-9-]{1,100}$/.test(sl)){m.replaceChildren($('p','Unknown server.'))}else{
Promise.all([fetch('/d/'+sl.slice(-8,-6)+'.json').then(r=>r.json()),fetch('/api/claim?slug='+sl).then(r=>r.ok?r.json():{}).catch(()=>({}))]).then(([d,cl])=>{const r=d[sl];if(!r){m.replaceChildren($('p','Unknown server.'));return}
const resp=(cl&&cl.claimed&&cl.responses)||{};
document.title=r.t+' MCP server: security check (grade '+r.g+')';
const out=[];
// ---- header ----
const gr=$('span',null,'g lg g'+r.g);gr.append($('span','Grade ','vh'),r.g);
const tx=$('div',null,'min0');tx.append($('h1',r.t,'wrap'),$('p',r.n+' · v'+r.v+' · score '+r.s+'/100'+(r.vd?' · tools verified '+(r.vt&&r.vt.slice(0,10)===r.vd?r.vt.slice(0,16).replace('T',' ')+' UTC':r.vd):''),'mut sm wrap'));
const hd=$('div',null,'sh');hd.append(gr,tx);out.push(hd);
const st=$('div',null,'rhd');const au=AUTH[r.a]||['Package-based: static checks only','lo'];st.append(badge(au[0],au[1]));
if((r.k||[]).length)st.append(badge(r.k.length+' public tool'+(r.k.length===1?'':'s'),'lo'));
if(cl&&cl.claimed)st.append(badge('Claimed by maintainers','ok'));
out.push(st);
const act=$('div',null,'cta acts');const wa=$('a','Watch this server','btn pri');wa.href='/watch?add='+sl;act.append(wa);
if(/^https:\/\//.test(r.r)){const a=$('a','Source code','btn');a.href=r.r;a.rel='nofollow';act.append(a)}
const dl=$('a','Dispute a finding','btn');dl.href='DISPUTE'+encodeURIComponent(r.n);dl.rel='nofollow';act.append(dl);out.push(act);
if(r.d){const ds=$('p',null,'desc wrap');ds.append($('span','From the registry: ','mut'),String(r.d).slice(0,600));out.push(ds)}
if(cl&&cl.claimed){out.push($('p','Claimed by the maintainers of github.com/'+cl.repo+' (verified '+String(cl.verified_at).slice(0,10)+'). Their responses use fixed labels; grades are unchanged.','mut sm wrap'))}
// ---- findings, grouped by rule ----
const k=card(null),kh=$('div',null,'khd');kh.append($('h2','Findings'));
if(!r.f.length){k.append(kh,$('p','✓ No issues found by current checks.','okline'))}else{
 const groups=new Map();r.f.forEach(f=>{const g=groups.get(f[1])||{rule:f[1],sev:f[0],items:[]};g.items.push(f[2]);if(SEV.indexOf(f[0])<SEV.indexOf(g.sev))g.sev=f[0];groups.set(f[1],g)});
 const gs=[...groups.values()].sort((a,b)=>SEV.indexOf(a.sev)-SEV.indexOf(b.sev));
 const cnt={};gs.forEach(g=>{cnt[g.sev]=(cnt[g.sev]||0)+1});
 const sm=$('div',null,'rhd');SEV.filter(s=>cnt[s]).forEach(s=>sm.append(badge(cnt[s]+' '+s,SC[s])));kh.append(sm);k.append(kh);
 const ul=$('ul',null,'feed rlist');
 gs.forEach(g=>{const li=$('li',null,'rrow'),h=$('div',null,'rhd'),ru=RU[g.rule]||[g.rule,''];
  h.append(badge(cap(g.sev),SC[g.sev]||'lo'),$('strong',ru[0]),$('span',g.rule,'mut sm'));
  if(g.items.length>1)h.append($('span',g.items.length+' tools','mut sm'));
  if(LBL[resp[g.rule]])h.append(badge(LBL[resp[g.rule]],'ok'));
  li.append(h);if(ru[1])li.append($('p',ru[1],'rsum mut sm'));
  const names=g.items.map(x=>{const mm=/^tool '([^']{1,120})'/.exec(x);return mm?mm[1]:null});
  if(names.every(Boolean)&&g.items.length>1){const p=$('p',null,'tl');p.append($('strong','Tools: '),$('code',names.join(', '),'wrap'));const dd=$('details',null,'rdet');dd.append($('summary','Show affected tools'),p);li.append(dd)}
  else{const dd=$('details',null,'rdet');dd.append($('summary','Details'));g.items.forEach(x=>dd.append($('p',x,'tl wrap')));li.append(dd)}
  ul.append(li)});
 k.append(ul)}
out.push(k);
// ---- what was checked ----
const c=card('What was checked'),eu=$('ul',null,'feed rlist');
const NS=[[/: answers without auth$/,'Answers without auth','md'],[/: requires auth$/,'Requires auth','ok'],[/: not reachable$/,'Not reachable','lo'],[/: not probed \(owner opt-out\)$/,'Not probed (owner opt-out)','lo'],[/: not probed \(robots\.txt\)$/,'Not probed (robots.txt)','lo']];
(r.o||[]).forEach(o=>{const li=$('li',null,'rrow'),h=$('div',null,'rhd'),hit=NS.find(n=>n[0].test(o));
 if(hit){h.append($('code',o.replace(hit[0],''),'wrap'),badge(hit[1],hit[2]))}else h.append($('span',o,'wrap'));li.append(h);eu.append(li)});
if(!(r.o||[]).length)eu.append($('li','No remote endpoint: this server runs locally from a package, so only its published config was checked.','rrow mut'));
c.append(eu);
const tl=r.k||[];
if(tl.length){const box=$('div',null,'tchips');tl.forEach((t,i)=>{const s=$('code',t,'tag');if(i>=24)s.hidden=true;box.append(s)});
 c.append($('h3','Public tools ('+tl.length+')'),box);
 if(tl.length>24){const b=$('button','Show all '+tl.length+' tools','btn sm-btn');b.type='button';b.addEventListener('click',()=>{box.querySelectorAll('[hidden]').forEach(x=>x.hidden=false);b.remove()});c.append(b)}}
else c.append($('p','Tools: not listed publicly.','mut sm'));
c.append($('p','Seen as an anonymous client: no credentials, MCP protocol PROBEVER, client name "mcpwatch". A server that varies its tools by user or feature flag may show your agent other tools; pin your own view with mcpwatch lock --live.','mut sm wrap'));
out.push(c);
// ---- maintainer ----
const b=card('For maintainers'),bg=$('div',null,'mgrid'),b1=$('div'),b2=$('div');
const im=$('img');im.src='/badge/'+sl+'.svg';im.alt='mcpwatch grade badge';im.height=20;
b1.append($('h3','Add the badge'),im,$('pre','[![mcpwatch](BASE/badge/'+sl+'.svg)](BASE/s/'+sl+')'));
b2.append($('h3','Respond to findings'));
if(/^https:\/\/github\.com\//.test(r.r)){
 const ex='claim: '+sl+'\n'+(r.f.length?[...new Set(r.f.map(f=>f[1]))].map(x=>'# '+x+': intended | fixing | false-positive').join('\n'):'');
 const vb=$('button','Verify my claim','btn'),vm=$('p',null,'sm wrap');vb.type='button';
 vb.addEventListener('click',async()=>{vb.disabled=true;try{const q=await fetch('/api/claim',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({slug:sl})});const j=await q.json();
  vm.textContent=q.ok?'Verified. Reload the page to see your responses.':'Not verified: '+(j.error||'unknown error')+'.'}catch(e){vm.textContent='Network error, try again.'}vb.disabled=false});
 b2.append($('p','Commit a file named .mcpwatch to the default branch of the repository the MCP registry lists, then verify. Responses use fixed labels; grades don’t change.','sm mut'),$('pre',ex),vb,vm)}
else{const p=$('p','This server’s registry entry lists no GitHub repository. ','sm mut');const a=$('a','Open a dispute');a.href=dl.href;a.rel='nofollow';p.append(a,' instead.');b2.append(p)}
bg.append(b1,b2);b.append(bg);
const hw=$('a','How grading works');hw.href='HOWURL';const nt=$('p','Automated, read-only signal from public data, not an audit or an accusation. ','mut sm');nt.append(hw,'.');
out.push(b,nt);
m.replaceChildren(...out)})
.catch(()=>m.replaceChildren($('p','Could not load data.')))}
"""
SERVER_JS = SERVER_JS.replace("PROBEVER", PROBE_PROTOCOL)

CHANGES_JS = r"""
const $=(t,txt,cls)=>{const e=document.createElement(t);if(txt!=null)e.textContent=txt;if(cls)e.className=cls;return e};
const box=document.getElementById('c');
// notable reason -> [short label, severity class]; order = display priority
const R={'new tool text matches a tool-poisoning pattern':['Tool-poisoning text','cr'],'new tool text contains invisible characters':['Hidden characters','cr'],
'endpoint stopped requiring credentials':['Auth removed','hi'],'a newly added tool can execute commands or delete data':['Exec/delete tool added','hi'],'grade dropped':['Grade dropped','md']};
const ORDER=Object.keys(R);
const key=w=>String(w).split(' (')[0];
const lab=w=>{const k=key(w),m=/\(([A-F]) -> ([A-F])\)/.exec(w);return k==='grade dropped'&&m?'Grade '+m[1]+' → '+m[2]:(R[k]||[w])[0]};
const KIND={tool_added:'Added',tool_changed:'Changed',tool_removed:'Removed'};
const plural=(n,w)=>n.toLocaleString()+' '+w+(n===1?'':'s');
function row(it){
 const li=$('li',null,'rrow'),hd=$('div',null,'rhd'),a=$('a',it.name,'rname wrap');a.href='/s/'+it.slug;hd.append(a);
 const nb=it.notable||[],ks=[...new Set(nb.map(key))];
 nb.slice().sort((x,y)=>ORDER.indexOf(key(x))-ORDER.indexOf(key(y))).forEach(w=>{const k=key(w),b=$('span',lab(w),'badge b-'+((R[k]||[0,'md'])[1]));if(EX[k])b.title=EX[k].why;hd.append(b)});
 if(it.same_version){const b=$('span','Same version','badge b-md');b.title='The registry still lists the version it had before this change, so pinning a version did not catch it';hd.append(b)}
 li.append(hd);
 const g={},other=[];(it.changes||[]).forEach(c=>{if(KIND[c.kind])(g[c.kind]=g[c.kind]||[]).push(c.detail);else other.push(c)});
 const parts=[];if(g.tool_added)parts.push(plural(g.tool_added.length,'tool')+' added');if(g.tool_changed)parts.push(plural(g.tool_changed.length,'tool')+' changed');if(g.tool_removed)parts.push(plural(g.tool_removed.length,'tool')+' removed');
 other.forEach(c=>{if((c.kind==='auth_dropped'&&ks.includes('endpoint stopped requiring credentials'))||(c.kind==='grade_changed'&&ks.includes('grade dropped')))return;parts.push(String(c.kind).replace(/_/g,' ')+(c.detail?': '+c.detail:''))});
 li.append($('p',parts.join(' · ')||(ks.includes('endpoint stopped requiring credentials')?'Tools newly observed: no earlier tool list to compare, so this is the new baseline':'No tool changes'),'rsum mut sm'));
 const why=ks.filter(k=>EX[k]);
 const df=it.diff||{},dk=Object.keys(df),sch=(it.changes||[]).filter(c=>c.schema).map(c=>c.detail);
 if(Object.keys(g).length||why.length){const d=$('details',null,'rdet');const hasT=Object.keys(g).length;d.append($('summary',dk.length?(why.length?'What changed and why it matters':'What changed'):why.length&&hasT?'Why it matters and tool details':why.length?'Why it matters':'Tool details'));
  why.forEach(k=>{const w=$('div',null,'why');w.append($('p',EX[k].why),$('p','What to do: '+EX[k].do,'mut'));d.append(w)});
  dk.slice(0,12).forEach(t=>{const w=$('div',null,'tdiff');w.append($('code',t,'wrap'));
   (df[t]||[]).forEach(h=>{if(h.more){w.append($('p','… more changes in this description','mut sm'));return}
    const p=$('p',null,'dh wrap');if(h.c)p.append($('span','…'+h.c,'mut'));if(h['-'])p.append($('del',h['-']));if(h['+'])p.append($('ins',h['+']));w.append(p)});d.append(w)});
  if(dk.length>12)d.append($('p','… and '+(dk.length-12)+' more changed descriptions','mut sm'));
  if(sch.length)d.append($('p','Input schema changed (same description): '+sch.slice(0,20).join(', ')+(sch.length>20?' …':''),'tl mut'));
  Object.keys(KIND).forEach(k=>{if(!g[k])return;const p=$('p',null,'tl');p.append($('strong',KIND[k]+' ('+g[k].length+') '));
   p.append($('code',g[k].slice(0,40).join(', ')+(g[k].length>40?' … and '+(g[k].length-40)+' more':''),'wrap'));d.append(p)});
  li.append(d)}
 li.dataset.k=ks.join('|');li.dataset.n=String(it.name).toLowerCase();
 return li}
function day(d){const s=$('section',null,'day'),hot=d.items.filter(i=>i.notable&&i.notable.length),rest=d.items.filter(i=>!(i.notable&&i.notable.length));
 const sv=hot.filter(i=>i.same_version).length;
 s.append($('h2',d.date),$('p',plural(d.items.length,'server')+' changed their tools · '+hot.length+' notable'+(sv?' · '+sv+' of them with no new version':''),'mut'));
 if(!hot.length){s.append($('p','Nothing matched our checks for dropped auth, falling grades or suspicious tool text.','mut'))}
 else{const cnt={};hot.forEach(i=>[...new Set(i.notable.map(key))].forEach(k=>{cnt[k]=(cnt[k]||0)+1}));
  const bar=$('div',null,'rbar'),ul=$('ul',null,'feed rlist'),empty=$('p','No notable changes match.','mut sm');empty.hidden=true;
  let sel='all',q='';
  const apply=()=>{let v=0;for(const li of ul.children){const ok=(sel==='all'||li.dataset.k.split('|').includes(sel))&&(!q||li.dataset.n.includes(q));li.hidden=!ok;if(ok)v++}empty.hidden=v>0};
  const chip=(id,text,n)=>{const b=$('button',null,'chip');b.type='button';b.setAttribute('aria-pressed',String(id===sel));b.append(text,$('b',String(n)));
   b.addEventListener('click',()=>{sel=id;bar.querySelectorAll('.chip').forEach(c=>c.setAttribute('aria-pressed',String(c===b)));apply()});return b};
  bar.append(chip('all','All notable',hot.length));ORDER.filter(k=>cnt[k]).forEach(k=>bar.append(chip(k,R[k][0],cnt[k])));
  const f=$('input');f.type='search';f.placeholder='Filter by server name';f.setAttribute('aria-label','Filter notable changes by server name');
  f.addEventListener('input',()=>{q=f.value.trim().toLowerCase();apply()});bar.append(f);
  const lg=$('details',null,'legend-why'),ls=$('summary','What these labels mean');lg.append(ls);
  ORDER.filter(k=>cnt[k]&&EX[k]).forEach(k=>{const w=$('div',null,'why'),t=$('p');t.append($('span',R[k][0],'badge b-'+R[k][1]),' ',EX[k].why);w.append(t,$('p','What to do: '+EX[k].do,'mut'));lg.append(w)});
  const worst=i=>Math.min(...i.notable.map(w=>{const x=ORDER.indexOf(key(w));return x<0?99:x}));
  hot.slice().sort((x,y)=>worst(x)-worst(y)).slice(0,200).forEach(i=>ul.append(row(i)));s.append(bar,lg,ul,empty)}
 if(rest.length){const det=$('details',null,'routine'),sm=$('summary',plural(rest.length,'routine update')+' (reworded descriptions, new or removed tools)');
  const pub=i=>String(i.name).split('/')[0],by=new Map();rest.forEach(i=>{const k=pub(i);if(!by.has(k))by.set(k,[]);by.get(k).push(i)});
  const ul=$('ul',null,'feed rlist');let shown=0;
  [...by.keys()].sort((x,y)=>by.get(y).length-by.get(x).length).forEach(p=>{const g=by.get(p);
   if(g.length>10){const li=$('li',null,'rrow'),d2=$('details'),s2=$('summary',p+': '+g.length+' servers from one publisher updated their tools'),u2=$('ul',null,'feed rlist');
    g.slice(0,100).forEach(i=>u2.append(row(i)));d2.append(s2,u2);li.append(d2);ul.append(li)}
   else g.forEach(i=>{if(shown++<300)ul.append(row(i))})});
  det.append(sm,ul);s.append(det)}
 return s}
fetch('/changes.json').then(r=>r.json()).then(days=>{box.replaceChildren();
if(!days.length){box.append($('p','No history yet: the radar records its first baseline today. Changes appear from tomorrow.','card'));return}
days.forEach(d=>{try{box.append(day(d))}catch(e){box.append($('p','Could not render the changes for '+String(d&&d.date),'mut'))}})}).catch(()=>box.replaceChildren($('p','Could not load the feed.')));
"""

SEARCH_JS = r"""
const $=(t,txt,cls)=>{const e=document.createElement(t);if(txt!=null)e.textContent=txt;if(cls)e.className=cls;return e};
const q=document.getElementById('q'),out=document.getElementById('res'),T=document.getElementById('rt'),rc=document.getElementById('rc'),gb=document.getElementById('gf');let L=null;
let G=new URLSearchParams(location.search).get('grade');if(!/^[A-F]$/.test(G||''))G=null;
const syncChips=()=>gb.querySelectorAll('button').forEach(b=>b.setAttribute('aria-pressed',String((b.dataset.g||null)===G)));
async function run(){const v=q.value.trim().toLowerCase();if(v.length<2&&!G){out.replaceChildren();T.hidden=true;rc.textContent='';return}
if(!L){try{L=await (await fetch('/list.json')).json()}catch(e){rc.textContent='Could not load the index.';return}}
let all=L.filter(x=>(!G||x[2]===G)&&(v.length<2||x[0].includes(v)||x[1].toLowerCase().includes(v)));
if(G&&v.length<2)all=all.slice().sort((x,y)=>y[3]-x[3]);
const hits=all.slice(0,50),what=G?' with grade '+G:'';
rc.textContent=!all.length?'No servers'+what+' match.':all.length>50?'Showing 50 of '+all.length.toLocaleString()+' servers'+what+'.':all.length+(all.length===1?' server':' servers')+what+'.';
T.hidden=!hits.length;
out.replaceChildren(...hits.map(x=>{const tr=$('tr'),a=$('a',x[1]);a.href='/s/'+x[0];
const td=$('td',null,'wrap');td.append(a);const g=$('td'),c=$('span',null,'g g'+x[2]);c.append($('span','Grade ','vh'),x[2]);g.append(c);tr.append(g,td,$('td',String(x[3]),'n'));return tr}))}
q.addEventListener('input',run);
gb.querySelectorAll('button').forEach(b=>b.addEventListener('click',()=>{G=b.dataset.g||null;syncChips();
history.replaceState(null,'',(G?'?grade='+G:location.pathname)+'#lookup');run()}));
syncChips();if(G)run();
"""


def fresh_html(scan):
    """How old the radar's data can be: the last scan's length, and per large host what wasn't read live today."""
    if not scan or "max_unprobed_age_days" not in scan:  # stats.json from before the unprobed/unreachable split
        return ""
    days = lambda n: "-" if not n else f"{n} day" + ("s" if n != 1 else "")
    off = lambda e: f" <span class='mut'>(offline, last answered {esc(e['offline_last_answered'])})</span>" if e.get("offline_last_answered") else ""
    rows = "".join(f"<tr><td class='wrap'>{esc(e['host'])}{off(e)}</td><td class='n'>{e['servers']:,}</td>"
                   f"<td class='n'>{e['unprobed']:,} ({days(e['unprobed_age_days'])})</td>"
                   f"<td class='n'>{e['unreachable']:,} ({days(e['unreachable_age_days'])})</td></tr>" for e in scan["hosts"][:10])
    table = ("<table><thead><tr><th>Host</th><th class='n'>Servers</th><th class='n'>Not probed (oldest)</th>"
             f"<th class='n'>Not answering (oldest)</th></tr></thead><tbody>{rows}</tbody></table>") if rows else ""
    dark = [e for e in scan["hosts"] if e.get("offline_last_answered")]
    # the rest of a host's servers never listed tools to us (e.g. login required), so "2 servers" alone misleads
    count = lambda e: f"{e['unreachable']:,}" if e["unreachable"] == e["servers"] else f"{e['unreachable']:,} of {e['servers']:,}"
    if dark:
        table = (f"<p><strong>Offline hosts:</strong> " + ", ".join(f"{esc(e['host'])} ({count(e)} servers, last answered "
                 f"{esc(e['offline_last_answered'])})" for e in dark) + ". None of their servers answered for "
                 f"{OFFLINE_DAYS}+ days; their pages show the last tools we read. Probing them used "
                 f"{scan.get('offline_probe_seconds', 0):,} s, {scan.get('offline_share', 0):.1%} of this run's worker time.</p>") + table
    slow = ", ".join(f"{esc(e['host'])} {e['probe_seconds']:,} s" for e in scan.get("slowest", [])[:5])
    if slow:
        table += f"<p class='mut'>Most probe time this run (budget {scan.get('host_budget', HOST_BUDGET):,} s per host): {slow}.</p>"
    return (f"<details class='sm'><summary>Freshness: last scan {esc(scan['date'])}, {scan['probe_seconds'] // 60} min, "
            f"{scan['hosts_over_budget']} host(s) over time budget; oldest unprobed data {days(scan['max_unprobed_age_days'])}</summary>"
            "<p class='mut'>Not probed: the host used up its time budget, so these servers keep their last data; the least "
            "recently verified go first next run. Not answering: probed today but down or no longer listing tools, so their "
            "last tool data is shown. <a href='/probe'>How the index checks servers</a></p>" + table + "</details>")


def write_site(results, out, changes=None, scan=None):
    os.makedirs(f"{out}/s", exist_ok=True)
    os.makedirs(f"{out}/d", exist_ok=True)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    shards, listing, notable = {}, [], []
    for r in results:
        sl = slug(r["name"])
        shards.setdefault(shard_of(sl), {})[sl] = compact(r)
        listing.append([sl, r["title"][:120], r["grade"], len(r["findings"])])
        if r["grade"] != "A":
            notable.append((sl, r))
    for k, v in shards.items():
        with open(f"{out}/d/{k}.json", "w", encoding="utf-8") as fh:
            json.dump(v, fh, separators=(",", ":"))
    with open(f"{out}/list.json", "w", encoding="utf-8") as fh:
        json.dump(listing, fh, separators=(",", ":"))
    os.makedirs(f"{out}/m", exist_ok=True)  # package/url -> slug, for `mcpwatch lock`
    claims = {}
    for r in results:
        for k in set(r.get("keys", [])):
            claims.setdefault(k, []).append(slug(r["name"]))
    lookup = {}
    for k, sls in claims.items():  # a key claimed twice is ambiguous: never silently pick one (squatting)
        lookup.setdefault(shard2(k), {})[k] = sls[0] if len(sls) == 1 else sorted(sls)
    for k, v in lookup.items():
        with open(f"{out}/m/{k}.json", "w", encoding="utf-8") as fh:
            json.dump(v, fh, separators=(",", ":"))
    web = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web")
    entity = esc(os.environ.get("MCPWATCH_LEGAL_ENTITY", "the mcpwatch project"))
    titles = {"pricing": "Pricing", "terms": "Terms of Service", "privacy": "Privacy Policy", "refunds": "Refund Policy",
              "probe": "How the index checks servers", "scan": "Scan your MCP config", "watch": "Watch servers"}
    for name, title in titles.items():
        with open(os.path.join(web, f"{name}.html"), encoding="utf-8") as fh:
            body = fh.read().replace("{{LEGAL_ENTITY}}", entity)
        with open(f"{out}/{name}.html", "w", encoding="utf-8") as fh:
            fh.write(page(f"{title}: mcpwatch", body, f"mcpwatch {title.lower()}.", path=f"/{name}"))
    with open(f"{out}/404.html", "w", encoding="utf-8") as fh:  # Vercel serves this for any unknown path
        fh.write(page("Page not found: mcpwatch",
                      "<div class='hero'><h1>Page not found</h1><p class='lede'>That address doesn't exist on mcpwatch. "
                      "Looking for a server? Search the index from the home page.</p>"
                      "<div class='cta'><a class='btn pri' href='/#lookup'>Search the index</a><a class='btn' href='/scan'>Scan your config</a></div></div>",
                      "Page not found.", noindex=True))
    write_scan_assets(out)  # /scan.js for the in-browser scanner, /watch.js for the watchlist
    with open(f"{out}/changes.json", "w", encoding="utf-8") as fh:
        json.dump(changes or [], fh, separators=(",", ":"))
    with open(f"{out}/changes.html", "w", encoding="utf-8") as fh:
        fh.write(page("MCP rug-pull radar: tool changes across every public MCP server",
                      "<div class='hero'><span class='eye'>Updated daily</span><h1>Rug-pull radar</h1><p class='lede'>Every remote MCP server that lists its tools publicly is fingerprinted daily. "
                      "When a tool's description or input schema changes after you trusted it, it shows up here. Last 14 days.</p></div>"
                      + fresh_html(scan) +
                      "<div id='c'><p class='mut'>Loading…</p></div>"
                      "<script>const EX=" + json.dumps(EXPLAIN).replace("</", "<\\/") + ";" + CHANGES_JS + "</script>",
                      "Daily feed of MCP tool changes across every server in the official registry.", path="/changes"))

    # static, crawlable pages only where there is something to say (grade below A); /s/<slug> covers the rest
    for sl, r in notable:
        rows = "".join(f"<tr><td>{sev(x['severity'])}</td><td>{esc(x['rule'])}</td><td class='wrap'>{esc(x['message'])}</td></tr>"
                       for x in r["findings"])
        notes = "".join(f"<li class='wrap'>{esc(n)}</li>" for n in r["notes"])
        tools = ", ".join(esc(t) for t in r["tools"][:30]) or "not listed publicly"
        md = f"[![mcpwatch]({BASE}/badge/{sl}.svg)]({BASE}/s/{sl})"
        rules = {}
        for x in r["findings"]:
            rules.setdefault(x["rule"], x["severity"])
        summary = "".join(f"<li>{sev(v)} {esc(k)}</li>" for k, v in rules.items())
        body = (f"<p class='crumb'><a href='/#lookup'>← Search all servers</a></p><div id='m'><div class='sh'>{g(esc(r['grade']), ' lg')}<div class='min0'>"
                f"<h1 class='wrap'>{esc(r['title'])}</h1><p class='mut sm wrap'>{esc(r['name'])} · v{esc(r['version'])} · "
                f"score {esc(str(r['score']))}/100 · checked {now}</p></div></div>"
                f"<p class='wrap'>{esc(r['description'][:600])}</p>"
                f"<section class='card'><h2>Findings</h2><ul>{summary}</ul></section></div>"
                f"<script>{SERVER_JS.replace('BASE', BASE).replace('DISPUTE', DISPUTE).replace('HOWURL', HOW)}</script>")
        with open(f"{out}/s/{sl}.html", "w", encoding="utf-8") as fh:
            fh.write(page(f"{r['title']} MCP server: security check (grade {r['grade']})", body,
                          f"Automated, read-only security check of the {r['title']} MCP server: grade, findings, auth, tools. Updated daily.",
                          path=f"/s/{sl}"))
    # every other /s/<slug> is rendered by api/s.js into this template (cached at the edge): crawlable HTML for all
    # servers without a static file each. Placeholders are filled in one pass there; keep the body shape of the
    # static pages above. p/<3 hex>.json holds just what that page needs (4,096 small files, bundled into the function).
    os.makedirs(f"{out}/p", exist_ok=True)
    psh = {}
    for r in results:
        sl = slug(r["name"])
        rules = {}
        for x in r["findings"]:
            rules.setdefault(x["rule"], x["severity"])
        psh.setdefault(sl[-8:-5], {})[sl] = [r["title"][:120], r["name"], r["version"][:40], r["score"], r["grade"],
                                             r["description"][:600], [[v, k] for k, v in rules.items()], r.get("verified_at") or r.get("verified") or ""]
    for k, v in psh.items():
        with open(f"{out}/p/{k}.json", "w", encoding="utf-8") as fh:
            json.dump(v, fh, separators=(",", ":"))
    with open(f"{out}/p/tpl.html", "w", encoding="utf-8") as fh:
        fh.write(page("__T__", "<p class='crumb'><a href='/#lookup'>← Search all servers</a></p><div id='m'>__B__</div>"
                      f"<script>{SERVER_JS.replace('BASE', BASE).replace('DISPUTE', DISPUTE).replace('HOWURL', HOW)}</script>",
                      "__D__", path="/s/__S__"))
    with open(f"{out}/s.html", "w", encoding="utf-8") as fh:  # client-rendered fallback for every other server
        fh.write(page("MCP server security grade: mcpwatch", "<p class='crumb'><a href='/#lookup'>← Search all servers</a></p><div id='m'><p class='mut'>Loading…</p></div>"
                      f"<script>{SERVER_JS.replace('BASE', BASE).replace('DISPUTE', DISPUTE).replace('HOWURL', HOW)}</script>", "mcpwatch security grade for an MCP server.", noindex=True))

    counts = {k: sum(r["grade"] == k for r in results) for k in "ABCDF"}
    open_n = sum(any(x["rule"] == "MW005" for x in r["findings"]) for r in results)
    total = max(len(results), 1)
    dist = "".join(f"<span class='g{k}' style='width:{v * 100 / total:.3f}%'></span>" for k, v in counts.items() if v)
    latest = (changes or [{}])[0]
    radar = f"{len(latest['items']):,}" if latest.get("items") is not None else "–"
    radar_lbl = f"servers changed on {esc(latest['date'])}" if latest.get("date") else "servers changed (baseline pending)"
    # what actually happens over the radar's window (14 days), counted by publisher (namespace before "/"): one publisher
    # rolling a tool out to 1,800 servers is one event, not 1,800
    seen = lambda reason: len({str(it.get("name", "")).split("/")[0] for d in changes or [] for it in d.get("items", [])
                               if reason in (it.get("notable") or [])})
    auth14, exec14 = seen("endpoint stopped requiring credentials"), seen("a newly added tool can execute commands or delete data")
    days_n = len(changes or [])
    steps = [("Scan", "Flag leaked secrets, unpinned packages, plain HTTP and root filesystem access.", "mcpwatch-scan ~/.cursor/mcp.json"),
             ("Lock", "Pin the exact tools your servers expose today. Commit mcpwatch.lock.", "mcpwatch lock .mcp.json"),
             ("Check", "Fail CI when any pinned tool changes: exit 1 on drift. Add --live to see the exact sentence that changed.", "mcpwatch check .mcp.json"),
             ("Guard", "Block changed tools at runtime: your agent only sees the tools you approved.", "mcpwatch guard --name gh -- <server cmd>")]
    recent = (f"<p class='lede'>mcpwatch grades all {len(results):,} servers in the official MCP registry every day and records what changes. "
              f"In the last {days_n} days:</p><ul class='lede'>"
              f"<li><b>{auth14:,}</b> publishers had a server endpoint stop asking for credentials</li>"
              f"<li><b>{exec14:,}</b> publishers added a tool that can run commands or delete data</li>"
              f"<li>Every rewritten tool description is diffed word by word, so a changed instruction can't hide</li></ul>"
              if days_n else
              f"<p class='lede'>mcpwatch grades all {len(results):,} servers in the official MCP registry every day for leaked secrets, "
              f"plain HTTP, missing login and poisoned tool text, and records every change to their tools.</p>")
    body = (f"<section class='hero'><span class='eye'>MCP server security, checked daily</span><h1>Check an MCP server before your agent connects to it.</h1>"
            + recent +
            f"<p><strong>The grade tells you how it looked; the lock tells you when it changed.</strong></p>"
            f"<div class='cta'><a class='btn pri' href='/#lookup'>Look up a server</a><a class='btn' href='/scan'>Scan your config</a>"
            f"<a class='btn' href='/changes'>Today's changes →</a></div>"
            f"<ul class='trust'><li>Read-only checks</li><li>Never runs third-party code</li><li>Nothing leaves your machine</li>"
            f"<li>No cookies or trackers</li></ul></section>"
            f"<section aria-label='Index statistics'><div class='stats'>"
            f"<a class='stat' href='/#lookup'><b>{len(results):,}</b><span>servers graded daily →</span></a>"
            f"<a class='stat' href='/probe'><b>{open_n:,}</b><span>servers exposing tools without login →</span></a>"
            f"<a class='stat' href='/changes'><b>{radar}</b><span>{radar_lbl} →</span></a>"
            f"<div class='stat'><b>{now}</b><span>last run (UTC)</span></div></div>"
            f"<div class='dist' aria-hidden='true'>{dist}</div><ul class='legend'>"
            + "".join(f"<li><a class='gl' href='/?grade={k}#lookup' aria-label='Show the {v:,} servers with grade {k}'>{g(k)} {v:,}</a></li>" for k, v in counts.items()) + "</ul></section>"
            f"<h2>Quickstart</h2><p class='mut'>Zero dependencies, Python 3.10+. Works with Claude Desktop, Claude Code (.mcp.json), Cursor and VS Code configs.</p>"
            f"<pre>pipx install mcpwatch-io</pre><ol class='steps'>"
            + "".join(f"<li><h3>{t}</h3><p class='mut sm'>{d}</p><pre>{esc(c)}</pre></li>" for t, d, c in steps) + "</ol>"
            f"<p class='sm'><a href='{GH}/tree/main/examples/rug-pull-demo'>See a rug pull caught and blocked in a 10-second demo →</a> · <a href='{GH}#github-action'>Run it as a GitHub Action →</a></p>"
            f"<h2>Everything in mcpwatch</h2><ul class='feat'><li><h3><a href='/watch'>Watchlist alerts</a></h3><p class='mut sm'>An email or Slack message when a server you depend on changes, with a plain-language note on why it matters.</p></li><li><h3><a href='/pricing'>For teams</a></h3><p class='mut sm'>Teammates on one watchlist, an org view of every repo's MCP config with CI policy rules, and audit export.</p></li><li><h3><a href='{GH}/blob/main/docs/gateway.md'>Gateway</a></h3><p class='mut sm'>One local endpoint for all your MCP servers: tokens stay out of client configs, only approved tools pass, low-graded servers are refused or narrowed to tools you allow, every call is logged.</p></li><li><h3><a href='{GH}#lookup-api'>Lookup API</a></h3><p class='mut sm'>One call to grade any MCP server by URL or package. Rule codes only, safe to hand to a model.</p></li><li><h3><a href='{GH}#quickstart'>MCP server</a></h3><p class='mut sm'>Let your agent check a server before it connects: uvx mcpwatch-io.</p></li><li><h3><a href='{GH}#for-maintainers-claim-your-page'>For maintainers</a></h3><p class='mut sm'>Claim your server's page with a file in your repo and respond to findings.</p></li><li><h3><a href='{GH}/tree/main/examples/rug-pull-demo'>See it work</a></h3><p class='mut sm'>A 10-second demo: a server turns malicious, check fails with the exact diff, and guard blocks it. Open source, Apache-2.0.</p></li></ul>"
            f"<h2 id='lookup'><label for='q'>Look up a server</label></h2>"
            f"<input id='q' type='search' autocomplete='off' spellcheck='false' placeholder='Search {len(results):,} servers by name…'>"
            "<div id='gf' class='rbar' role='group' aria-label='Filter by grade'><button type='button' class='chip' data-g=''>All grades</button>"
            + "".join(f"<button type='button' class='chip' data-g='{k}'>{k} <b>{v:,}</b></button>" for k, v in counts.items()) + "</div>"
            "<script>addEventListener('load',()=>{if(location.hash==='#lookup')document.getElementById('q').focus({preventScroll:true})})</script>"
            f"<p id='rc' class='mut sm' aria-live='polite'></p>"
            f"<table id='rt' hidden><thead><tr><th>Grade</th><th>Server</th><th class='n'>Findings</th></tr></thead><tbody id='res'></tbody></table>"
            f"<h2>Recent tool changes across the ecosystem</h2><p class='mut'>Every day mcpwatch compares each server's tools with the day before: "
            f"changed tool descriptions, added or removed tools, auth and grade changes.</p><p><a class='btn' href='/changes'>Open the radar →</a></p>"
            f"<script>{SEARCH_JS}</script>")
    with open(f"{out}/index.html", "w", encoding="utf-8") as fh:
        fh.write(page("MCP Server Security Index: mcpwatch", body, "Daily security grades for every MCP server in the official registry.", path="/", ld={
            "@context": "https://schema.org", "@type": "SoftwareApplication", "name": "mcpwatch", "url": BASE + "/",
            "description": "Security index, rug-pull radar, lockfile, CI check and runtime guard for MCP servers.",
            "applicationCategory": "SecurityApplication", "operatingSystem": "macOS, Linux, Windows",
            "downloadUrl": "https://pypi.org/project/mcpwatch-io/", "license": "https://www.apache.org/licenses/LICENSE-2.0",
            "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"}, "sameAs": [GH]}))
    with open(f"{out}/stats.json", "w", encoding="utf-8") as fh:
        json.dump({"generated": now, "servers": len(results), "grades": counts, "open": open_n, "scan": scan,
                   "rules": {k: sum(x["rule"] == k for r in results for x in r["findings"]) for k in
                             sorted({x["rule"] for r in results for x in r["findings"]})}}, fh)
    # every server has a crawlable page now (static or api/s.js): sitemap index over files of at most 45,000 URLs
    pages = ["/", "/changes", "/scan", "/pricing"] + sorted({f"/s/{slug(r['name'])}" for r in results})
    parts = [pages[i:i + 45000] for i in range(0, len(pages), 45000)]
    for i, part in enumerate(parts):
        with open(f"{out}/sitemap-{i}.xml", "w", encoding="utf-8") as fh:
            fh.write('<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                     + "".join(f"<url><loc>{BASE}{u}</loc></url>" for u in part) + "</urlset>")
    with open(f"{out}/sitemap.xml", "w", encoding="utf-8") as fh:
        fh.write('<?xml version="1.0" encoding="UTF-8"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                 + "".join(f"<sitemap><loc>{BASE}/sitemap-{i}.xml</loc></sitemap>" for i in range(len(parts))) + "</sitemapindex>")
    with open(f"{out}/robots.txt", "w", encoding="utf-8") as fh:
        fh.write(f"User-agent: *\nAllow: /\nSitemap: {BASE}/sitemap.xml\n")


def host_of(s):
    """Hostname of the remote that assess probes (the first by sorted URL); "" when there is none."""
    rem = s.get("remotes") if isinstance(s.get("remotes"), list) else []  # registry data is untrusted
    urls = sorted(str(r.get("url", "")) for r in rem if isinstance(r, dict))
    try:
        return (urlsplit(urls[0]).hostname or "").lower() if urls else ""
    except ValueError:
        return ""


WORKERS = 48


def run_pool(items, fn, host, workers=WORKERS, per_host=PER_HOST):
    """fn over items in order, at most per_host at a time per host(item). Work-conserving: a worker never waits behind
    a busy host; it takes the next item whose host has a free slot. A busy host's items are parked and the host's
    next item goes back to the front of the queue as each of its probes finishes. Host "" is unlimited."""
    import collections
    queue, parked, busy = collections.deque(range(len(items))), {}, {}
    results, left, cond, errors = [None] * len(items), [len(items)], threading.Condition(), []

    def take():
        with cond:
            while True:
                while queue:
                    i = queue.popleft()
                    h = host(items[i])
                    if h and busy.get(h, 0) >= per_host:
                        parked.setdefault(h, collections.deque()).append(i)
                        continue
                    busy[h] = busy.get(h, 0) + 1
                    return i, h
                if not left[0] or errors:
                    return None, None
                cond.wait()  # everything left is parked behind a busy host, or in flight

    def worker():
        while True:
            i, h = take()
            if i is None:
                return
            try:
                results[i] = fn(items[i])
            except BaseException as e:  # re-raised in the caller once the workers stop
                errors.append(e)
            with cond:
                busy[h] -= 1
                left[0] -= 1
                if parked.get(h):
                    queue.appendleft(parked[h].popleft())
                cond.notify_all()
    threads = [threading.Thread(target=worker, daemon=True) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if errors:
        raise errors[0]
    return results


OFFLINE_DAYS = 3  # a host dark this long is labeled offline on the radar, not just slow


def freshness(servers, results, today, probe_s, over, used=None):
    """Per host with 20+ servers, two different kinds of old data: servers we did not probe this run (the host was
    over its time budget; bounded by least-recently-verified-first ordering) and servers we probed that no longer list
    tools (down or now behind auth; their last tool data is carried forward). Never-verified servers don't count."""
    d0, hosts = datetime.strptime(today, "%Y-%m-%d"), {}
    age = lambda vd: (d0 - datetime.strptime(vd, "%Y-%m-%d")).days
    for s, r in zip(servers, results):
        h, vd = host_of(s), r.get("verified")
        if not h:
            continue
        e = hosts.setdefault(h, {"host": h, "servers": 0, "unprobed": 0, "unprobed_age_days": 0,
                                 "unreachable": 0, "unreachable_age_days": 0, "known": 0, "last": ""})
        e["servers"] += 1
        if not (isinstance(vd, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", vd)):
            continue
        e["known"] += 1  # servers we have ever read tools from
        if vd >= today:
            continue
        k = "unprobed" if r.get("skipped") else "unreachable"
        e[k] += 1
        e[k + "_age_days"] = max(e[k + "_age_days"], age(vd))
        if k == "unreachable":
            e["last"] = max(e["last"], vd)
    rows = []
    for e in hosts.values():
        known, last = e.pop("known"), e.pop("last")
        if e["servers"] >= 20 and (e["unprobed"] or e["unreachable"]):
            # offline: every server we ever read on this host was probed and none answered for OFFLINE_DAYS+
            if known and e["unreachable"] == known and age(last) >= OFFLINE_DAYS:
                e["offline_last_answered"] = last
            rows.append(dict(e, over_budget=e["host"] in over))
    rows.sort(key=lambda e: (-e["unprobed_age_days"], -e["unreachable_age_days"], -e["servers"]))
    # what dark hosts cost: worker time live hosts could have used (tripwire for probing them less often)
    off_s = sum((used or {}).get(e["host"], 0) for e in rows if e.get("offline_last_answered"))
    cap = probe_s * WORKERS
    return {"date": today, "probe_seconds": round(probe_s), "hosts_over_budget": len(over),
            "max_unprobed_age_days": max((e["unprobed_age_days"] for e in rows), default=0), "hosts": rows[:25],
            # probe-seconds per host against HOST_BUDGET: shows a host slowing down before it stalls anything
            "slowest": [{"host": h, "probe_seconds": round(t)} for h, t in sorted((used or {}).items(), key=lambda x: -x[1])[:10]],
            "host_budget": HOST_BUDGET,
            "offline_probe_seconds": round(off_s), "offline_share": round(off_s / cap, 4) if cap else 0}


def probe_order(servers, prev, today):
    """Shuffle by date, then within each host put the least recently verified servers (never verified first) into
    that host's slots. Hosts stay spread through the run, and a host over its budget probes the servers it skipped
    yesterday before the ones it just probed: with N of M probed a day, all M refresh every ceil(M/N) days."""
    import random
    servers = list(servers)
    random.Random(today).shuffle(servers)
    by_host = {}
    for i, s in enumerate(servers):
        by_host.setdefault(host_of(s), []).append(i)
    out = list(servers)
    for host, idx in by_host.items():
        if host:
            for i, s in zip(idx, sorted((servers[i] for i in idx), key=lambda s: str((prev.get(slug(s["name"])) or {}).get("vd") or ""))):
                out[i] = s
    return out


def load_prev(d):
    prev = {}
    for f in os.listdir(d) if os.path.isdir(d) else []:
        if f.endswith(".json"):
            try:
                with open(os.path.join(d, f), encoding="utf-8") as fh:
                    prev.update(json.load(fh))
            except (OSError, ValueError):
                pass  # a corrupt shard only loses change detection for its servers
    return prev


# a standalone count ("7,867 tools", "2062 sources."), never part of an IP, URL, path, date, version or identifier
NUM = re.compile(r"(?<![\w./:@#-])\d[\d,]*(?![\w/:@-]|[.,]\d|\.\w)")


def numbers_only(a, b):
    """True when two texts differ only in standalone counts ("7,867 tools" -> "7,901 tools"): live counters, not changes.
    A changed address, URL, version or date is a real change."""
    return a != b and NUM.sub("#", a) == NUM.sub("#", b)


def text_diff(a, b, hunks=3, cap=240):
    """Word-level before/after snippets for the radar: [{"c": context before, "-": removed, "+": added}], at most `hunks`."""
    import difflib
    wa, wb = re.split(r"(\s+)", a), re.split(r"(\s+)", b)
    out = []
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, wa, wb, autojunk=False).get_opcodes():
        if op == "equal":
            continue
        if len(out) == hunks:
            out.append({"more": True})
            break
        out.append({"c": "".join(wa[max(0, i1 - 12):i1])[-80:], "-": "".join(wa[i1:i2])[:cap], "+": "".join(wb[j1:j2])[:cap]})
    return out


def tool_texts(results, old_text):
    """Tool hash -> description for every tool in today's index (tomorrow's diffs need it). A server not re-read today
    keeps its texts from the previous store."""
    out = {}
    for r in results:
        for n, h in (r.get("fp") or {}).items():
            t = r["tool_text"].get(n)
            t = t if t is not None else old_text.get(h)
            if t is not None:
                out[h] = t
    return out


def track_changes(results, prev, today=None, old_text=None):
    """Diff each server against yesterday; servers unreachable today keep yesterday's fingerprints (and their
    old verified date, so clients can fail on staleness). With yesterday's texts (old_text: hash -> description),
    a description whose only change is its numbers is dropped, and real description changes carry a word diff."""
    today = today or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    old_text = old_text or {}
    items = []
    for r in results:
        old = prev.get(slug(r["name"])) or {}
        if not old:
            continue
        carried = r["fp"] is None and old.get("h") and r["auth"] in ("down", "none")
        if carried:
            r["fp"] = old["h"]  # unknown is not "all tools removed"
            vd = old.get("vd")  # only a real, non-future date may be carried forward
            r["verified"] = vd if isinstance(vd, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", vd) and vd <= today else None
            vt = old.get("vt")  # the time goes with its date, never alone
            r["verified_at"] = vt if r["verified"] and isinstance(vt, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", vt) and vt[:10] == r["verified"] else None
        if carried and old.get("g") and old.get("rv") == RULES_VERSION:
            # unprobed: no tool findings today, so a "better" grade would be an artifact of not looking
            r["grade"], r["score"] = old["g"], old.get("s", r["score"])
        cur = {"h": r["fp"], "a": r["auth"] if r["auth"] != "down" else old.get("a"), "g": r["grade"], "p": r["pk"], "rv": RULES_VERSION}
        ch, diffs = diff(old, cur), {}
        for c in ch[:]:
            if c["kind"] != "tool_changed":
                continue
            t = c["detail"]
            ot, nt = old_text.get((old.get("h") or {}).get(t)), r["tool_text"].get(t)
            if ot is None or nt is None:
                continue
            if ot == nt:
                c["schema"] = True  # same description, new fingerprint: the input schema changed
            elif numbers_only(ot, nt):
                ch.remove(c)
            else:
                diffs[t] = text_diff(ot, nt)
        if ch:
            full = {c["detail"]: r["tool_text"].get(c["detail"], "") for c in ch if c["kind"] in ("tool_changed", "tool_added")}
            why = notable_reasons(ch, full)
            # a notable change shipped under yesterday's registry version: invisible to anyone pinning versions
            silent = bool(why) and "v" in old and old["v"] == r.get("version", "")[:40]
            items.append({"slug": slug(r["name"]), "name": r["name"], "changes": ch, "notable": why, **({"same_version": True} if silent else {}),
                          "new_text": {k: v[:300] for k, v in full.items()}, **({"diff": diffs} if diffs else {})})
    items.sort(key=lambda x: (not x["notable"], -sum(c["sev"] == "high" for c in x["changes"])))
    return items


def notable_reasons(changes, new_text):
    """Why a change matters beyond a routine update. Empty list = routine (rewording, new features)."""
    why = []
    if any(c["kind"] == "auth_dropped" for c in changes):
        why.append("endpoint stopped requiring credentials")
    for c in changes:
        if c["kind"] == "grade_changed" and re.fullmatch(r"[A-F] -> [A-F]", c["detail"]) and c["detail"][-1] > c["detail"][0]:
            why.append(f"grade dropped ({c['detail']})")
    added = {c["detail"] for c in changes if c["kind"] == "tool_added"}
    for f in scan_tools([{"name": n, "description": t} for n, t in new_text.items()], "radar"):
        if f["rule"] == "MW103" or (f["rule"] == "MW101" and f["severity"] == "critical"):
            why.append("new tool text matches a tool-poisoning pattern" if f["rule"] == "MW101" else "new tool text contains invisible characters")
        elif f["rule"] == "MW102" and any(n in f["message"] for n in added):
            why.append("a newly added tool can execute commands or delete data")
    return sorted(set(why))


def results_from_site(d):
    """Rebuild render inputs from a published site's d/ shards (render-only mode: no registry fetch, no probes)."""
    out = []
    for name, rec in sorted(load_prev(os.path.join(d, "d")).items()):
        out.append({"name": rec.get("n", name), "title": rec.get("t", ""), "description": rec.get("d", ""), "version": rec.get("v", ""),
                    "repo": rec.get("r", ""), "score": rec.get("s", 100), "grade": rec.get("g", "A"),
                    "findings": [{"server": rec.get("n", name), "severity": f[0], "rule": f[1], "message": f[2]} for f in rec.get("f", [])],
                    "notes": rec.get("o", []), "tools": rec.get("k", []), "fp": rec.get("h"), "auth": rec.get("a"), "pk": rec.get("p", {}),
                    "verified": rec.get("vd"), "verified_at": rec.get("vt"), "keys": [], "tool_text": {}})
    return out


def render_only(src, out):
    import shutil
    results = results_from_site(src)
    if len(results) < 1000:  # a missing/broken source must not wipe the public site
        sys.exit(f"render-only: only {len(results)} records in {src}; refusing to publish")
    try:
        with open(os.path.join(src, "changes.json"), encoding="utf-8") as fh:
            changes = json.load(fh)
    except (OSError, ValueError):
        changes = []
    for day in changes:  # items recorded before notability / the grade-only rule existed
        day["items"] = [it for it in day.get("items", []) if any(c.get("kind") != "grade_changed" for c in it.get("changes", []))]
        for it in day["items"]:
            if "notable" not in it:
                it["notable"] = notable_reasons(it.get("changes", []), it.get("new_text", {}))
    try:
        with open(os.path.join(src, "stats.json"), encoding="utf-8") as fh:
            scan = json.load(fh).get("scan")  # only a probing run measures it: keep the published one
    except (OSError, ValueError, AttributeError):
        scan = None
    write_site(results, out, changes, scan)
    shutil.rmtree(os.path.join(out, "m"), ignore_errors=True)  # lookup keys aren't in d/: keep the published ones
    shutil.copytree(os.path.join(src, "m"), os.path.join(out, "m"))
    if os.path.exists(os.path.join(src, "digests.jsonl")):  # only a probing run can write it
        shutil.copy(os.path.join(src, "digests.jsonl"), os.path.join(out, "digests.jsonl"))
    print(f"rendered {len(results)} servers from {src} into {out}/", file=sys.stderr)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="site")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--no-probe", action="store_true")
    ap.add_argument("--prev", help="previous site's d/ shard dir, for change detection")
    ap.add_argument("--history", help="dir of daily change files (the history branch checkout)")
    ap.add_argument("--render-from", help="re-render pages from a published site dir (no registry fetch, no probes)")
    ap.add_argument("--text-prev", help="yesterday's tool-text store (text.json.gz), for word diffs on the radar")
    ap.add_argument("--text-out", help="write today's tool-text store here")
    a = ap.parse_args(argv)
    if a.render_from:
        return render_only(a.render_from, a.out)
    servers = fetch_registry(a.limit)
    print(f"registry: {len(servers)} active servers", file=sys.stderr)
    prev = load_prev(a.prev) if a.prev else {}
    servers = probe_order(servers, prev, datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    import faulthandler
    faulthandler.dump_traceback_later(95 * 60)  # if a run nears the 120-min job limit, log where every thread is stuck
    t0, done = time.monotonic(), [0]

    def one(s):
        r = assess(s, not a.no_probe)
        done[0] += 1  # shortcut: unlocked counter, only for progress lines
        if done[0] % 5000 == 0:
            print(f"probed {done[0]}/{len(servers)} in {time.monotonic() - t0:.0f}s", file=sys.stderr, flush=True)
        return r
    results = run_pool(servers, one, host_of)
    faulthandler.cancel_dump_traceback_later()
    probe_s = time.monotonic() - t0
    over = sorted(h for h, t in _host_used.items() if t >= HOST_BUDGET)
    print(f"probe phase {probe_s:.0f}s; hosts over budget (rest not probed): {over}", file=sys.stderr)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    old_text = {}
    if a.text_prev and os.path.exists(a.text_prev):
        import gzip
        try:
            with gzip.open(a.text_prev, "rt", encoding="utf-8") as fh:
                old_text = json.load(fh)
        except (OSError, ValueError):
            old_text = {}  # a broken store only costs today's diffs
    items = track_changes(results, prev, today, old_text)
    if a.text_out:
        import gzip
        with gzip.open(a.text_out, "wt", encoding="utf-8", compresslevel=9) as fh:
            json.dump(tool_texts(results, old_text), fh, separators=(",", ":"))
    changes = []
    if a.history:
        os.makedirs(a.history, exist_ok=True)
        if prev:  # first run only sets the baseline
            with open(f"{a.history}/{today}.json", "w", encoding="utf-8") as fh:
                json.dump(items, fh, separators=(",", ":"))
        days = sorted(f for f in os.listdir(a.history) if re.fullmatch(r"\d{4}-\d{2}-\d{2}\.json", f))[-14:]
        for f in reversed(days):
            with open(f"{a.history}/{f}", encoding="utf-8") as fh:
                changes.append({"date": f[:10], "items": json.load(fh)})
    print(f"changes: {len(items)} server(s) changed since last run", file=sys.stderr)
    scan = freshness(servers, results, today, probe_s, over, _host_used) if not a.no_probe else None  # after carry-forward of vd
    write_site(results, a.out, changes, scan)
    if not a.no_probe:
        write_digests(results, a.out)
    print(f"indexed {len(results)} servers into {a.out}/", file=sys.stderr)


if __name__ == "__main__":
    main()
