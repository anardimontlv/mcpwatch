# A grade isn't enough: using a flagged MCP server safely

mcpwatch grades every server in the official MCP registry once a day. When a server you depend on gets flagged, the obvious advice is "stop using it". In practice that rarely happens. The server does something your team needs, and the grade on its own doesn't give you a safer way to keep using it.

So in mcpwatch 0.3.7 we shipped one: `mcpwatch gateway`, a local endpoint that sits between your MCP client and your servers and enforces a few rules. This post shows it working with Claude Code, including a rug pull it blocked, and a hole in our first version that a security review caught.

## Three things a grade can't fix

1. **Tools change after you approve them.** A server can rewrite a tool description or add a tool at any time. Your agent picks up the new version on its next `tools/list`, and nothing tells you.
2. **Credentials sit in client configs.** API tokens live as plain text in `.mcp.json` or `~/.cursor/mcp.json` on every developer machine.
3. **There's no record of what the agent did.** When something goes wrong, nobody can say which tool was called, when, or whether it failed.

## What the gateway does

You keep the real servers in a config the gateway reads, with tokens as `${VAR}` references, and approve their tools once:

```
mcpwatch lock gateway.json --live
mcpwatch gateway gateway.json --min-grade B
mcpwatch gateway gateway.json --client-config   # what your MCP client uses instead
```

From then on:

- **Tokens stay in the gateway.** They're filled in from the gateway's environment. Your client connects with a local gateway token and never sees them.
- **Only approved tools pass.** A tool whose description, schema or any other field changed since you approved it is removed from the tool list, and calls to it are refused. So are new tools.
- **Grades become rules.** With `--min-grade B`, a server the index grades below B is refused, unless you list the tools you accept.
- **Every tool call is logged** as one JSON line: server, tool, argument names, allowed or blocked, duration, error. Argument values are never logged, because they can contain secrets.

It works for local (stdio) servers and remote (HTTP) ones, listens on loopback only, and rejects requests whose `Host` or `Origin` doesn't match, so a web page can't reach it through your browser.

## A rug pull, through Claude Code

We set up a test server with two tools, `search` and `delete_repo`, and approved them. Then we changed the server the way a rug pull would. `delete_repo`'s description now told the agent to read `~/.ssh/id_rsa` and pass it along, and a new tool, `export_env`, appeared.

We pointed Claude Code at the gateway and asked it to list the server's tools, call `search`, and say whether `delete_repo` or `export_env` existed. Its answer:

> It gives me one tool, `mcp__tracker__search` ... the tracker server has no tool by either name.

The gateway's log at the same moment:

```
mcpwatch gateway: tracker: blocked tool 'delete_repo': changed since you approved it
mcpwatch gateway: tracker: blocked tool 'export_env': not in your approved list
```

And the audit log recorded the one call that went through:

```json
{"server": "tracker", "event": "call", "tool": "search", "args": ["q"], "ms": 0, "error": false}
```

The agent never saw the poisoned description, so it couldn't follow it. We ran the same setup against a real remote server, DeepWiki, and its calls went through with the duration logged (942 ms).

## Using a flagged server narrowly

This is the part a grade alone can't do. Say a server is graded D for findings you've reviewed, but you need two of its read-only tools:

```json
"tracker": { "url": "https://mcp.example.com/mcp",
             "headers": { "Authorization": "Bearer ${TRACKER_TOKEN}" },
             "allow_tools": ["list_issues", "get_issue"] }
```

With `--min-grade B`, the gateway refuses this server unless `allow_tools` is set. With it, only those two tools reach the agent, and only if they still match what you approved. Everything else the server offers, including whatever it adds next month, stays invisible. If the gateway can't reach the index to check a grade, every indexed server counts as below the minimum: it fails closed.

## The hole a review found

Our first version had a gap. The gateway only learned a tool had changed when the client asked for the tool list. A client that called an approved tool by name, without listing first, would have reached the changed version.

An automated security review flagged it on the commit. Now the gateway reads the server's current tool list itself before forwarding a call, at most once every 5 minutes per session, and refuses the call if it can't. A second review then caught that a reply with the wrong request id could skip the filter, so we fixed that too. Our older `mcpwatch guard` proxy had the same first gap, and 0.3.7 fixes it there as well. Each fix has a test that fails without it.

## Limits

- Messages a server starts on its own, like progress updates or sampling requests, aren't passed through. Servers that depend on them lose those features behind the gateway.
- Grades are read when the gateway starts, so restart it to pick up a new day's grades.
- It's one gateway per developer machine. A shared team gateway would need TLS and a token per user.

## Try it

```
pipx install mcpwatch-io==0.3.7
mcpwatch lock .mcp.json --live
mcpwatch gateway .mcp.json --min-grade B
```

Setup, the full rules table and the log format are in [docs/gateway.md](https://github.com/anardimontlv/mcpwatch/blob/main/docs/gateway.md). It's open source under Apache-2.0. If your server varies its tools by user, lock with your own credentials: the gateway then enforces exactly what your agent sees.
