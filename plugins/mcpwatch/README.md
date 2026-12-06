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

## What it runs, reads and sends

- **Runs:** `uvx` downloads and runs the `mcpwatch-io` package from PyPI, pinned to an exact version (source:
  [github.com/anardimontlv/mcpwatch](https://github.com/anardimontlv/mcpwatch), Apache-2.0). The SessionStart hook,
  the PreToolUse hook on Bash, and the MCP server (stdio) all run that package. No MCP server you configure is launched.
- **Reads, locally:** the text of each Bash command Claude is about to run (only to spot `claude mcp add`),
  `~/.claude.json` and the project's `.mcp.json`. Nothing it reads is written anywhere or uploaded.
- **Sends:** only GET requests for public index files at `https://www.mcpwatch.io/m/<xx>.json` and `/d/<xx>.json`,
  where `<xx>` is two hex characters of a hash, so a request names one of 256 buckets, not the server being checked.
  No config, command text, secret or identifier is sent, and there is no telemetry.
- **Changes:** nothing. The PreToolUse hook can only ask you to confirm a command; it never allows or blocks one on
  its own, and it never edits settings or permissions.

A grade is an automated signal, not a guarantee of safety.
