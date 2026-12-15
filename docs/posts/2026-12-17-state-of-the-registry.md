# 91,466 MCP servers: what the official registry looks like in December

mcpwatch grades every server in the official MCP registry every day. Here is a snapshot from the December 15 scan: what is out there, what we flag, and how fast it moves. When we [last wrote this up](https://dev.to/anardimontlv/state-of-mcp-security-what-we-saw-grading-69322-servers-52hd) on November 23, the registry had 69,322 servers. Three weeks later it has 91,466.

## The grades

| Grade | Servers | Share |
|---|---|---|
| A | 86,224 | 94.3% |
| B | 5,109 | 5.6% |
| C | 70 | <0.1% |
| D | 58 | <0.1% |
| F | 5 | <0.1% |

Most servers get an A, and that's expected. A grade reflects only what we can check from outside: the registry entry, the package, and, for remote servers, the live tool list. An A means *nothing we can see is wrong*. It does not mean the server is safe to give your files to.

## What we flag most

Counts are findings, not servers, except where noted.

**Tools listed without credentials: 35,148 servers (38%).** These remote servers sent us their full tool list with no login (rule MW005, low severity). Often that's fine: a public weather API should be public. It matters when the tools *do* something: anyone with the URL can call them, not only your agent.

**Tools that execute commands or delete data: 4,637 servers.** Tool names like `execute_query`, `delete_file`, `run_command` (MW102, medium, reported once per server). These turn a prompt injection into data loss. Your client should ask before each call.

**Unpinned packages: 4,516 findings.** A server installed as `npx some-server` or with no version runs whatever was published last (MW002). If the package is hijacked, you get the new code on your next restart.

**Tool poisoning: 181 findings.** Text in a tool description that seems to steer the model (MW101). After [we cut our false positives](https://dev.to/anardimontlv/we-flagged-34-mcp-tool-descriptions-as-tool-poisoning-31-were-our-mistake-1877) on December 8, nearly all of these are reported at medium: *read this before you trust it*. Only a handful are critical.

**Plaintext secrets: 4. Invisible Unicode: 4.** Rare, but each one is real enough to read. A key in a registry entry is a key anyone can copy.

## How fast it moves

The registry grew by about 1,000 servers a day this week. And each day about **3,000 servers change**: a tool added or removed, a description rewritten, auth switched on or off.

That's why a one-time review isn't enough. A server you approved last month may not be the server you're running today. The "rug pull" case is a tool whose description changes *after* you approved it, and the only way to catch it is to compare against what you approved.

## What to do with this

- **Look before you add.** Search any server at [www.mcpwatch.io](https://www.mcpwatch.io) and read its findings, not only its grade.
- **Pin what you install.** A version number on `npx` and `uvx` packages closes the biggest supply-chain gap on the list.
- **Get told when tools change.** The [change radar](https://www.mcpwatch.io/changes) lists every server whose tools changed today. The `mcpwatch` CLI (`pip install mcpwatch-io`) records the tool text you approved in a lockfile (`mcpwatch lock .mcp.json --live`) and tells you when it changes.

All numbers come from the public daily scan. The rules and the scanner are open source: [rules](https://github.com/anardimontlv/mcpwatch/blob/main/docs/rules.md), [how it works](https://github.com/anardimontlv/mcpwatch/blob/main/docs/how-it-works.md).
