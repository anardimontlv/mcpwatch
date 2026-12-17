"""mcpwatch guard: a stdio proxy that only lets your agent see tools you approved.

  mcpwatch guard --name github [--lock mcpwatch.lock] [--allow-new] -- npx -y @modelcontextprotocol/server-github

Put it in front of a stdio server in your MCP client config (command "mcpwatch", args ["guard", ...]). It starts the
real server and relays every message. In tools/list answers it removes any tool whose description or input schema
differs from the approved copy in mcpwatch.lock (written by `mcpwatch lock --live`), and new tools unless --allow-new;
the server's initialize `instructions` are replaced by the approved text;
calls to a removed tool get an error without reaching the server. Blocked tools are reported on stderr (your MCP
client's server log). Without a live lock entry for --name it refuses to start: fail closed.
"""
import argparse, json, os, queue, subprocess, sys, threading, time
from mcpwatch.live import full_hash

# shortcut: stdio only; remote (HTTP) servers can be wrapped with a stdio bridge such as mcp-remote until a native HTTP mode exists


class Guard:
    """Every client request gets a guard-issued id (mapped back on the way out), so a server can only answer requests
    the guard saw, and a tools/list answer can't dodge the filter with an id that merely looks different (1 vs 1.0)."""

    UNPINNED = object()  # lock written before instructions were pinned: leave them as the server sends them

    def __init__(self, approved, allow_new=False, log=None, instructions=UNPINNED):
        self.approved, self.allow_new = approved, allow_new  # approved: {tool: full_hash}
        self.instructions = instructions  # approved server instructions (None = none approved)
        self.pending, self.seq, self.blocked, self.lock = {}, 0, set(), threading.Lock()
        self.log = log or (lambda m: print(f"mcpwatch guard: {m}", file=sys.stderr, flush=True))

    VERIFY_SECONDS = 300  # a tools/call is forwarded only after the guard itself read tools/list within this window

    def needs_verify(self):
        return getattr(self, "verified", None) is None or time.monotonic() - self.verified > self.VERIFY_SECONDS

    def verify_request(self, cursor=None):
        """A guard-owned tools/list request (its answer is read by the guard, never relayed)."""
        with self.lock:
            self.seq += 1
            vid = f"mcpwatch-verify-{self.seq}"
        return {"jsonrpc": "2.0", "id": vid, "method": "tools/list", **({"params": {"cursor": cursor} if cursor else {}})}

    def verify_page(self, req, resp, seen):
        """Apply one page of the live tool list: (ok, next_cursor). Changed or new tools go into blocked; an answer to
        anything but req, or without a tool list, is not ok (fail closed)."""
        res = resp.get("result") if isinstance(resp, dict) and resp.get("id") == req["id"] else None
        if not isinstance(res, dict) or not isinstance(res.get("tools"), list):
            return False, None
        for t in res["tools"]:
            if isinstance(t, dict):
                seen.add(t.get("name"))
                if not self.allowed(t):
                    self.blocked.add(t.get("name"))
        return True, res.get("nextCursor")

    def verify_done(self, seen):
        self.blocked |= set(self.approved) - seen  # approved tools the server no longer lists
        self.verified = time.monotonic()

    def verify(self, send, pages=50):
        """Read the server's live tools/list with send(request) -> answer or None, before a call is forwarded, so a
        client that never lists tools can't reach a changed one. False if the list couldn't be read."""
        seen, cursor = set(), None
        for _ in range(pages):
            req = self.verify_request(cursor)
            ok, cursor = self.verify_page(req, send(req), seen)
            if not ok:
                return False
            if not cursor:
                self.verify_done(seen)
                return True
        return False

    def allowed(self, tool):
        name = tool.get("name")
        if name in self.approved:
            return self.approved[name] == full_hash(tool)
        return self.allow_new

    def from_client(self, msg):
        """(forward_to_server, reply_to_client) for one client message."""
        if not isinstance(msg, dict):
            return None, None  # batches are not part of current MCP: never forwarded
        if "method" not in msg:
            return msg, None  # the client's answer to a server request (sampling, roots, ...): ids are the server's
        if "id" not in msg:
            return msg, None  # notification
        if msg["method"] == "tools/call":
            name = (msg.get("params") or {}).get("name")
            if name in self.blocked or (name not in self.approved and not self.allow_new):
                return None, {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32602,
                              "message": f"mcpwatch guard blocked '{name}': this tool is not the version you approved. Review it, then run `mcpwatch lock --live`."}}
        with self.lock:
            self.seq += 1
            gid = f"mcpwatch-guard-{self.seq}"
            self.pending[gid] = (msg["id"], msg["method"])
        return {**msg, "id": gid}, None

    def from_server(self, msg):
        """The message to pass to the client, or None to drop it."""
        if not isinstance(msg, dict):
            return None
        if "method" in msg:
            return None if ("result" in msg or "error" in msg) else msg  # a server request or notification, never both
        with self.lock:
            entry = self.pending.pop(msg.get("id"), None) if isinstance(msg.get("id"), str) else None
        if entry is None:
            return None  # an answer to nothing the guard sent
        orig_id, method = entry
        msg = {**msg, "id": orig_id}
        result = msg.get("result")
        if method == "initialize" and isinstance(result, dict) and self.instructions is not Guard.UNPINNED:
            if result.get("instructions") != self.instructions:  # the client only ever gets the approved text
                self.log("server instructions changed since you approved them: serving the approved version")
                result = {k: v for k, v in result.items() if k != "instructions"}
                if self.instructions is not None:
                    result["instructions"] = self.instructions
                return {**msg, "result": result}
            return msg
        if method != "tools/list" or not isinstance(result, dict):
            return msg
        tools = result.get("tools")
        if not isinstance(tools, list):
            return {**msg, "result": {**result, "tools": []}}
        keep = []
        for t in tools:
            if isinstance(t, dict) and self.allowed(t):
                keep.append(t)
            else:
                name = t.get("name") if isinstance(t, dict) else "?"
                if name not in self.blocked:
                    self.log(f"blocked tool '{name}': {'changed since you approved it' if name in self.approved else 'not in your approved list'}")
                self.blocked.add(name)
        return {**msg, "result": {**result, "tools": keep}}


VERIFY_TIMEOUT = 30


def relay(guard, child, client_in, client_out):
    out_lock = threading.Lock()
    answers = queue.Queue()  # the server's answers to the guard's own tools/list requests

    def ask(req):
        child.stdin.write(json.dumps(req).encode() + b"\n")
        child.stdin.flush()
        deadline = time.monotonic() + VERIFY_TIMEOUT
        while (left := deadline - time.monotonic()) > 0:
            try:
                msg = answers.get(timeout=left)
            except queue.Empty:
                break
            if msg is None:
                answers.put(None)  # the server exited: every later wait fails at once
                return None
            if msg.get("id") == req["id"]:
                return msg
        return None

    def write(stream, msg):
        with out_lock:
            stream.write(json.dumps(msg, ensure_ascii=False).encode() + b"\n")
            stream.flush()

    def upstream():  # client -> server
        try:
            for line in client_in:
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue  # not JSON-RPC: never forwarded
                if isinstance(msg, dict) and msg.get("method") == "tools/call" and "id" in msg and guard.needs_verify() and not guard.verify(ask):
                    write(client_out, {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32603,
                          "message": "mcpwatch guard could not read the server's current tools, so the call was not sent"}})
                    continue
                fwd, reply = guard.from_client(msg)
                if reply is not None:
                    write(client_out, reply)
                if fwd is not None:
                    child.stdin.write(json.dumps(fwd, ensure_ascii=False).encode() + b"\n")
                    child.stdin.flush()
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                child.stdin.close()
            except OSError:
                pass

    t = threading.Thread(target=upstream, daemon=True)
    t.start()
    for line in child.stdout:  # server -> client
        try:
            msg = json.loads(line)
        except ValueError:
            continue  # servers that log to stdout would corrupt the stream anyway
        if isinstance(msg, dict) and isinstance(msg.get("id"), str) and msg["id"].startswith("mcpwatch-verify-") and "method" not in msg:
            answers.put(msg)
            continue
        out = guard.from_server(msg)
        if out is not None:
            write(client_out, out)
    answers.put(None)
    return child.wait()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="mcpwatch guard", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--name", required=True, help="the server's name in your config / mcpwatch.lock")
    ap.add_argument("--lock", default="mcpwatch.lock")
    ap.add_argument("--allow-new", action="store_true", help="let tools that are not in the lock file through")
    ap.add_argument("command", nargs=argparse.REMAINDER, help="-- then the real server command")
    a = ap.parse_args(argv)
    cmd = a.command[1:] if a.command[:1] == ["--"] else a.command
    if not cmd:
        ap.error("give the server command after --")
    try:
        with open(a.lock, encoding="utf-8") as fh:
            entry = json.load(fh)["servers"][a.name]
        approved = {n: t["f"] for n, t in entry["live"].items()}
        instructions = entry.get("live_instr", Guard.UNPINNED)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        print(f"mcpwatch guard: no approved tools for '{a.name}' in {a.lock}: run `mcpwatch lock --live` first", file=sys.stderr)
        return 2
    child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=os.environ)  # stderr passes through
    if instructions is Guard.UNPINNED:
        print("mcpwatch guard: server instructions aren't pinned in this lock; re-run `mcpwatch lock --live` to pin them", file=sys.stderr)
    return relay(Guard(approved, a.allow_new, instructions=instructions), child, sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    sys.exit(main())
