# mcpwatch for Claude Code

Checks MCP servers against the public [mcpwatch index](https://www.mcpwatch.io) (daily grades for every server in the
official MCP registry) at the two moments that matter:

- **Before you install one.** When Claude runs `claude mcp add ...` (or `add-json`), the plugin looks the server up and
  asks you first if it is graded C or worse, has a critical finding, is not in the public registry, or is a local command mcpwatch cannot assess. Every server in the command is checked.
- **When a session starts.** If a server already configured for this project (`.mcp.json`, `~/.claude.json`) is graded
  C or worse, or its config has a plaintext secret or a plain-HTTP endpoint, Claude is told so it can mention it.
  Nothing is said when everything looks fine.

It also adds the mcpwatch MCP server, so Claude can check a server on request ("is this MCP server safe?").

## Install

```
claude plugin marketplace add anardimontlv/mcpwatch
claude plugin install mcpwatch@mcpwatch
```

Needs [uv](https://docs.astral.sh/uv/) (`uvx`). The hooks run the pinned `mcpwatch-io` package from PyPI.

## What it sends

Nothing about your config. Checks are static: no server is launched, and the only network traffic is downloading
public index shards from www.mcpwatch.io. A grade is an automated signal, not a guarantee of safety.
