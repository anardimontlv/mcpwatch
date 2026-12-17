"""mcpwatch gateway: one local endpoint in front of your MCP servers, local (stdio) or remote (HTTP).

  mcpwatch lock --live .mcp.json                         # approve each server's tools (once, and after reviewing changes)
  mcpwatch gateway .mcp.json --min-grade B               # serve them on http://127.0.0.1:8765/mcp/<name>
  mcpwatch gateway .mcp.json --client-config             # print the config your MCP client uses instead

What it does for every server in the config:
  * Credentials stay here. Tokens in the server's env/headers (${VAR}) are expanded from the gateway's environment
    only; your MCP client connects with a local gateway token and never sees them.
  * Only approved tools. Tools whose description, schema or any field changed since `mcpwatch lock --live`, and new
    tools, are removed from tools/list and their calls refused (rug pulls blocked live). Server instructions are
    served as approved.
  * Grades become rules. With --min-grade, a server the public index grades below it is refused, unless its config
    lists "allow_tools": [...]; then only those (approved) tools pass, so a flagged server can still be used narrowly.
    If the index can't be reached, servers count as below the minimum (fail closed). Private servers (not in the
    index) pass on lock approval alone.
  * Every tool call is logged as one JSON line (time, server, tool, argument names, allowed/blocked, duration,
    error), never argument values.

Clients authenticate with a bearer token read from $MCPWATCH_GATEWAY_TOKEN, else ~/.mcpwatch/gateway-token (created
0600 on first run). The gateway listens on loopback only and rejects foreign Host/Origin headers (DNS rebinding).
"""
import argparse, http.client, json, os, queue, secrets, subprocess, sys, threading, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mcpwatch.guard import Guard
from mcpwatch.live import PROTOCOL, expand

MAX_BODY = 4 * 1024 * 1024
MAX_RESPONSE = 20_000_000
MAX_SESSIONS = 32  # a stdio server is one process per session
IDLE_SECONDS = 3600
CALL_TIMEOUT = 120
VERIFY_SECONDS = 300  # a tools/call is forwarded only after the gateway itself read tools/list within this window
GRADES = "ABCDF"
HOME = os.path.expanduser("~/.mcpwatch")


def plans(servers, lock, min_grade=None, grades=None):
    """{name: (approved {tool: full_hash} or None, instructions, note)}: what the gateway lets through per server.
    grades: {name: "A".."F" | None (not indexed) | "?" (index unreachable)}."""
    out = {}
    for name, cfg in servers.items():
        entry = lock.get(name) if isinstance(lock.get(name), dict) else {}
        live = entry.get("live")
        if not isinstance(live, dict):
            out[name] = (None, None, "refused: no approved tools in the lock file; run `mcpwatch lock --live`")
            continue
        approved = {n: t["f"] for n, t in live.items() if isinstance(t, dict) and isinstance(t.get("f"), str)}
        allow = cfg.get("allow_tools")
        allow = {str(x) for x in allow} if isinstance(allow, list) else None
        note = f"{len(approved)} approved tool(s)"
        g = (grades or {}).get(name)
        if min_grade and g is not None and not (g in GRADES and g <= min_grade):
            why = "the index could not be reached" if g == "?" else f"graded {g}, below {min_grade}"
            if allow is None:
                out[name] = (None, None, f"refused: {why}; list the tools you accept in allow_tools to use it restricted")
                continue
            note = f"restricted ({why})"
        if allow is not None:
            approved = {n: f for n, f in approved.items() if n in allow}
            note += f"; allow_tools: {len(approved)} tool(s) pass"
        out[name] = (approved, entry.get("live_instr", Guard.UNPINNED), note)
    return out


class StdioUpstream:
    def __init__(self, cfg, log):
        cmd = [expand(cfg["command"])] + [expand(a) for a in cfg.get("args") or []]
        env = {**os.environ, **{str(k): expand(v) for k, v in (cfg.get("env") or {}).items()}}
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, cwd=cfg.get("cwd"))  # stderr: ours
        self.waiters, self.lock, self.wlock, self.log = {}, threading.Lock(), threading.Lock(), log
        threading.Thread(target=self._read, daemon=True).start()

    def _write(self, msg):
        try:
            with self.wlock:
                self.p.stdin.write(json.dumps(msg, ensure_ascii=False).encode() + b"\n")
                self.p.stdin.flush()
            return True
        except (OSError, ValueError):
            return False

    def _read(self):
        for line in self.p.stdout:
            try:
                msg = json.loads(line)
            except ValueError:
                continue  # servers that log to stdout
            if not isinstance(msg, dict):
                continue
            if "method" in msg:
                if "id" in msg:  # a server request (sampling, roots, ...): no way back to the client in JSON mode
                    self._write({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "not supported through mcpwatch gateway"}})
                continue
            with self.lock:
                q = self.waiters.pop(msg.get("id"), None) if isinstance(msg.get("id"), str) else None
            if q:
                q.put(msg)
        with self.lock:
            for q in self.waiters.values():
                q.put(None)
            self.waiters.clear()

    def send(self, msg, expect, proto=None):
        q = queue.Queue(1) if expect else None
        if q:
            with self.lock:
                self.waiters[msg["id"]] = q
        if self.p.poll() is not None or not self._write(msg) or not q:
            return None
        try:
            return q.get(timeout=CALL_TIMEOUT)
        except queue.Empty:
            with self.lock:
                self.waiters.pop(msg["id"], None)
            return None

    def close(self):
        self.p.kill()
        self.p.wait(timeout=5)
        for f in (self.p.stdin, self.p.stdout):
            try:
                f.close()
            except OSError:
                pass


class HttpUpstream:
    def __init__(self, cfg, log):
        self.url, self.sid, self.log = expand(cfg["url"]), None, log
        self.headers = {str(k): expand(v) for k, v in (cfg.get("headers") or {}).items()}

    def _req(self, method, data=None, proto=None):
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "User-Agent": "mcpwatch-gateway",
             **self.headers, **({"Mcp-Session-Id": self.sid} if self.sid else {}), **({"MCP-Protocol-Version": proto} if proto else {})}
        return urllib.request.Request(self.url, data=data, headers=h, method=method)

    def send(self, msg, expect, proto=None):
        from mcpwatch.index import sse_response
        proto = None if msg.get("method") == "initialize" else (proto or PROTOCOL)
        try:
            with urllib.request.urlopen(self._req("POST", json.dumps(msg).encode(), proto), timeout=CALL_TIMEOUT) as r:
                self.sid = r.headers.get("Mcp-Session-Id") or self.sid
                raw = r.read(MAX_RESPONSE).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32603, "message": f"upstream server answered HTTP {e.code}"}} if expect else None
        except (OSError, ValueError, http.client.HTTPException) as e:
            u = urllib.parse.urlsplit(self.url)
            self.log(f"upstream {u.scheme}://{u.hostname}: {type(e).__name__}")  # never the expanded URL: it may carry a token
            return None
        if not expect or not raw.strip():
            return None
        try:
            return json.loads(raw) if raw.lstrip().startswith("{") else sse_response(raw)
        except ValueError:
            return None

    def close(self):
        if self.sid:
            try:
                urllib.request.urlopen(self._req("DELETE"), timeout=10).close()
            except (OSError, ValueError, http.client.HTTPException):
                pass


class Session:
    def __init__(self, name, cfg, approved, instructions, log):
        self.name, self.used, self.verified, self.n = name, time.monotonic(), None, 0
        self.guard = Guard(approved, False, log=lambda m: log(f"{name}: {m}"), instructions=instructions)
        self.up = HttpUpstream(cfg, log) if isinstance(cfg.get("url"), str) else StdioUpstream(cfg, log)


class Gateway:
    def __init__(self, servers, plan, token, log_path=None, log=None):
        self.servers, self.plan, self.token, self.log_path = servers, plan, token, log_path
        self.log = log or (lambda m: print(f"mcpwatch gateway: {m}", file=sys.stderr, flush=True))
        self.sessions, self.lock, self.alock = {}, threading.Lock(), threading.Lock()

    def audit(self, **rec):
        if not self.log_path:
            return
        line = json.dumps({"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), **rec}, ensure_ascii=False)
        with self.alock, open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    def _reap(self):
        now = time.monotonic()
        with self.lock:
            idle = [k for k, s in self.sessions.items() if now - s.used > IDLE_SECONDS]
            dead = [self.sessions.pop(k) for k in idle]
        for s in dead:
            s.up.close()

    def close_session(self, sid):
        with self.lock:
            s = self.sessions.pop(sid, None)
        if s:
            s.up.close()
        return s is not None

    def close(self):
        with self.lock:
            dead, self.sessions = list(self.sessions.values()), {}
        for s in dead:
            s.up.close()

    def verify(self, s, proto=None):
        """Read the server's live tools/list through the guard, so a call can't reach a tool the client never listed:
        changed or new tools land in guard.blocked, and approved tools the server no longer lists are blocked too."""
        seen, cursor = set(), None
        for _ in range(50):
            s.n += 1
            fwd, _ = s.guard.from_client({"jsonrpc": "2.0", "id": f"mcpwatch-verify-{s.n}", "method": "tools/list",
                                          **({"params": {"cursor": cursor}} if cursor else {})})
            resp = s.up.send(fwd, True, proto)
            with s.guard.lock:
                s.guard.pending.pop(fwd["id"], None)  # answered here, never relayed to the client
            res = resp.get("result") if isinstance(resp, dict) and resp.get("id") == fwd["id"] else None
            if not isinstance(res, dict) or not isinstance(res.get("tools"), list):
                return False  # fail closed: no answer, an answer to something else, or no tool list
            for t in res["tools"]:
                if isinstance(t, dict):
                    seen.add(t.get("name"))
                    if not s.guard.allowed(t):
                        s.guard.blocked.add(t.get("name"))
            cursor = res.get("nextCursor")
            if not cursor:
                s.guard.blocked |= set(s.guard.approved) - seen
                s.verified = time.monotonic()
                return True
        return False

    def handle(self, name, sid, msg, proto=None):
        """(status, body or None, extra headers) for one POSTed JSON-RPC message."""
        if not isinstance(msg, dict):
            return 400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "send one JSON-RPC message per request"}}, {}
        approved, instructions, note = self.plan[name]
        rid, method = msg.get("id"), msg.get("method")
        if approved is None:
            self.audit(server=name, event="refused", method=method, reason=note)
            return (200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32001, "message": f"mcpwatch gateway {note}"}}, {}) if "id" in msg and method else (202, None, {})
        headers = {}
        if method == "initialize":
            self._reap()
            with self.lock:
                if len(self.sessions) >= MAX_SESSIONS:
                    return 503, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": "too many open sessions"}}, {}
            try:
                s = Session(name, self.servers[name], approved, instructions, self.log)
            except (OSError, ValueError, KeyError, TypeError) as e:
                return 200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32603, "message": f"could not start the upstream server: {type(e).__name__}"}}, {}
            sid = secrets.token_urlsafe(24)
            with self.lock:
                self.sessions[sid] = s
            headers["Mcp-Session-Id"] = sid
        else:
            if not sid:
                return 400, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32600, "message": "missing Mcp-Session-Id"}}, {}
            with self.lock:
                s = self.sessions.get(sid)
            if s is None or s.name != name:
                return 404, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32001, "message": "unknown session: initialize again"}}, {}
        s.used = time.monotonic()
        call = method == "tools/call"
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        tool, args = params.get("name"), params.get("arguments")
        argnames = sorted(str(k) for k in args)[:50] if isinstance(args, dict) else []  # names only: values may be secrets
        if call and (s.verified is None or time.monotonic() - s.verified > VERIFY_SECONDS) and not self.verify(s, proto):
            self.audit(server=name, session=sid[:8], event="blocked", tool=tool, args=argnames, reason="could not read the server's current tools")
            return 200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32603, "message": "mcpwatch gateway could not verify the server's current tools"}}, headers
        fwd, reply = s.guard.from_client(msg)
        if reply is not None:
            if call:
                self.audit(server=name, session=sid[:8], event="blocked", tool=tool, args=argnames, reason="not an approved tool")
            return 200, reply, headers
        if fwd is None:
            return 400, None, headers
        expect = "method" in fwd and "id" in fwd
        t0 = time.monotonic()
        resp = s.up.send(fwd, expect, proto)
        if not expect:
            return 202, None, headers
        if resp is None:
            resp = {"jsonrpc": "2.0", "id": fwd["id"], "error": {"code": -32603, "message": "mcpwatch gateway: no answer from the upstream server"}}
        if isinstance(resp, dict) and resp.get("id") is None:
            resp = {**resp, "id": fwd["id"]}  # an HTTP error answer built before the id mapping
        out = s.guard.from_server(resp)
        if out is None:
            return 502, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32603, "message": "upstream answer did not match the request"}}, headers
        if call:
            res = out.get("result") if isinstance(out.get("result"), dict) else {}
            self.audit(server=name, session=sid[:8], event="call", tool=tool, args=argnames, ms=round((time.monotonic() - t0) * 1000),
                       error=bool(out.get("error") or res.get("isError")))
        return 200, out, headers


def handler_for(gw, port):
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
    origins = {f"http://{h}" for h in hosts}

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass  # the audit log records what matters; no request lines with session ids on stderr

        def reply(self, status, body=None, headers=None):
            data = json.dumps(body, ensure_ascii=False).encode() if body is not None else b""
            self.send_response(status)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            if data:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def checked(self):
            """The server name for an authorised request to /mcp/<name>, else None (reply already sent)."""
            if self.headers.get("Host") not in hosts or (self.headers.get("Origin") and self.headers.get("Origin") not in origins):
                self.reply(403, {"error": "forbidden host or origin"})
                return None
            auth = self.headers.get("Authorization") or ""
            if not (auth.startswith("Bearer ") and secrets.compare_digest(auth[7:].strip().encode(), gw.token.encode())):
                self.reply(401, {"error": "missing or wrong gateway token"}, {"WWW-Authenticate": "Bearer"})
                return None
            name = urllib.parse.unquote(self.path.split("?")[0][len("/mcp/"):]) if self.path.startswith("/mcp/") else None
            if name not in gw.servers:
                self.reply(404, {"error": "no such server on this gateway"})
                return None
            return name

        def do_POST(self):
            name = self.checked()
            if name is None:
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if not 0 < n <= MAX_BODY:
                return self.reply(413 if n > MAX_BODY else 400, {"error": "bad request body"})
            try:
                msg = json.loads(self.rfile.read(n))
            except ValueError:
                return self.reply(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
            status, body, headers = gw.handle(name, self.headers.get("Mcp-Session-Id"), msg, self.headers.get("MCP-Protocol-Version"))
            self.reply(status, body, headers)

        def do_GET(self):
            if self.checked() is not None:
                self.reply(405, None, {"Allow": "POST, DELETE"})  # no server-initiated stream: answers come back as JSON

        def do_DELETE(self):
            if self.checked() is not None:
                self.reply(204 if gw.close_session(self.headers.get("Mcp-Session-Id") or "") else 404)
    return H


def gateway_token():
    t = os.environ.get("MCPWATCH_GATEWAY_TOKEN", "").strip()
    if t:
        return t
    path = os.path.join(HOME, "gateway-token")
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except FileNotFoundError:
        os.makedirs(HOME, mode=0o700, exist_ok=True)
        t = secrets.token_urlsafe(32)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(t + "\n")
        return t


def client_config(servers, port):
    """What the MCP client uses instead: every server through the gateway, the token from the environment."""
    return {"mcpServers": {n: {"type": "http", "url": f"http://127.0.0.1:{port}/mcp/{urllib.parse.quote(n, safe='')}",
                               "headers": {"Authorization": "Bearer ${MCPWATCH_GATEWAY_TOKEN}"}} for n in servers}}


def main(argv=None):
    from mcpwatch.scan import servers_of
    ap = argparse.ArgumentParser(prog="mcpwatch gateway", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("config", help="an MCP client config with the real servers (env/headers may use ${VAR})")
    ap.add_argument("--lock", default="mcpwatch.lock")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--min-grade", choices=list(GRADES), help="refuse servers the public index grades below this (unless allow_tools)")
    ap.add_argument("--log", default=os.path.join(HOME, "gateway.jsonl"), help="tool-call audit log (JSON lines); '' to disable")
    ap.add_argument("--client-config", action="store_true", help="print the client config that points at this gateway, then exit")
    a = ap.parse_args(argv)
    try:
        with open(a.config, encoding="utf-8") as fh:
            servers = {n: c for n, c in servers_of(json.load(fh)).items() if isinstance(c, dict) and n and "/" not in n}
    except (OSError, ValueError) as e:
        print(f"mcpwatch gateway: cannot read config: {e}", file=sys.stderr)
        return 2
    if not servers:
        print("mcpwatch gateway: no MCP servers in config", file=sys.stderr)
        return 2
    if a.client_config:
        print(json.dumps(client_config(servers, a.port), indent=2))
        print("# export MCPWATCH_GATEWAY_TOKEN=$(cat ~/.mcpwatch/gateway-token) before starting your MCP client", file=sys.stderr)
        return 0
    try:
        with open(a.lock, encoding="utf-8") as fh:
            lock = json.load(fh).get("servers") or {}
    except (OSError, ValueError, AttributeError):
        lock = {}
    grades = None
    if a.min_grade:
        from mcpwatch import watch
        try:
            grades = {n: "?" if r.get("ambiguous") else (r.get("g") or "?") if r.get("slug") else None
                      for n, r in watch.snapshot(servers).items()}  # ambiguous or ungraded: unknown, not private
        except Exception:
            grades = {n: "?" for n in servers}  # fail closed: unknown grade is below any minimum
    plan = plans(servers, lock, a.min_grade, grades)
    gw = Gateway(servers, plan, gateway_token(), a.log or None)
    if a.log:
        os.makedirs(os.path.dirname(os.path.abspath(a.log)), exist_ok=True)
    for n, (_, _, note) in plan.items():
        gw.log(f"{n}: {note}")
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), handler_for(gw, a.port))  # shortcut: loopback only, no TLS; a shared team gateway needs TLS and per-user tokens
    srv.daemon_threads = True
    gw.log(f"listening on http://127.0.0.1:{a.port}/mcp/<name>; audit log: {a.log or 'off'}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        gw.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
