# mcpwatch gateway

A local HTTP gateway in front of your MCP servers. Your MCP client talks to the gateway; the gateway talks to the real
servers, local (stdio, one process per client session) or remote (Streamable HTTP). Requires mcpwatch-io 0.3.7 or later.

## Set up

1. Put the real servers in a config the gateway reads, with credentials as `${VAR}` references:

   ```json
   { "mcpServers": {
       "github": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
                   "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}" } },
       "tracker": { "url": "https://mcp.example.com/mcp", "headers": { "Authorization": "Bearer ${TRACKER_TOKEN}" },
                    "allow_tools": ["list_issues", "get_issue"] } } }
   ```

2. Approve the tools: `mcpwatch lock gateway.json --live`. Review the lock file; re-run after you review a change.
3. Start it with the credentials in its environment: `GITHUB_TOKEN=... TRACKER_TOKEN=... mcpwatch gateway gateway.json --min-grade B`.
4. Point your MCP client at it: `mcpwatch gateway gateway.json --client-config` prints the replacement config. It uses
   `${MCPWATCH_GATEWAY_TOKEN}`, so export `MCPWATCH_GATEWAY_TOKEN=$(cat ~/.mcpwatch/gateway-token)` before starting the client.

## Rules

| Situation | What the gateway does |
|---|---|
| Server has no approved tools in the lock file | Refused (fail closed) |
| Tool changed since approval, or new | Removed from `tools/list`; calls refused |
| Server instructions changed | The approved text is served |
| `--min-grade B`, server graded C or worse, no `allow_tools` | Refused |
| Same, with `allow_tools` | Only the listed tools that are also approved pass |
| `--min-grade`, the index can't be reached | Every indexed server counts as below the minimum |
| Server not in the public index (private) | Passes on lock approval alone |
| `allow_tools` set, any grade | Only those tools pass |

## Audit log

One JSON line per event in `~/.mcpwatch/gateway.jsonl` (`--log` to move it, `--log ''` to turn it off):

```json
{"ts": "2026-12-17T08:01:02.345+00:00", "server": "github", "session": "Xy3k9Qa1", "event": "call", "tool": "search_issues", "args": ["q"], "ms": 412, "error": false}
{"ts": "2026-12-17T08:01:05.002+00:00", "server": "github", "session": "Xy3k9Qa1", "event": "blocked", "tool": "delete_repo", "args": [], "reason": "not an approved tool"}
```

Events: `call` (forwarded, with duration and whether it failed), `blocked` (refused by the gateway), `refused` (the
whole server is refused by policy). Argument names are logged, values never are.

## Access

- Listens on `127.0.0.1` only.
- Every request needs `Authorization: Bearer <gateway token>`. The token comes from `$MCPWATCH_GATEWAY_TOKEN`, or from
  `~/.mcpwatch/gateway-token`, which is created with mode 0600 on first run.
- Requests with a `Host` that isn't the loopback address and port, or a foreign `Origin`, are rejected (DNS rebinding).

## Limits

- Answers come back as JSON. Server-initiated messages (sampling, roots, progress notifications) are not relayed: a
  server request gets a "not supported" error so the server doesn't hang.
- A change is caught at the next read, not the instant it happens. A call is forwarded only if the gateway itself read
  the server's tool list in the last 5 minutes, so a tool that changes inside that window can still be called once or
  more before the next read blocks it. Closing that gap entirely would need the server's cooperation.
- Grades are read when the gateway starts; restart it to pick up a new day's grades.
- Loopback only, no TLS: one gateway per developer machine. A shared team gateway needs TLS and per-user tokens.
