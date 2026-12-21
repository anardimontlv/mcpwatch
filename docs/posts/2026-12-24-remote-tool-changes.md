# 31% of remote MCP servers changed their tools in 19 days. Most didn't bump a version.

When a team approves an MCP server, it usually approves a version: this package, at this version, from this publisher. That works for packages. It doesn't work for a remote server, where your agent talks to a URL and the operator can change the tools behind it at any time.

We wanted to know how often that happens, so we measured it. mcpwatch reads the tool list of every remote server in the official MCP registry that answers without a login, every day, and keeps a fingerprint of each tool (its description and input schema). When a fingerprint changes, the change goes into our daily history.

## The numbers

We used the window from December 2 to 20 (19 days), after we stopped counting changes where only a number moved, such as a catalog count in a description.

- **37,826** remote servers whose tools we can read and that ship no package to pin.
- **11,668** of them (**31%**) changed their tool list at least once in those 19 days.
- **5,624** changed on two or more different days.

That's tool descriptions rewritten, input schemas changed, tools added and tools removed. Not every change is a risk; many are new tools or a tweaked parameter. But each one means the server your agent uses today is not the one someone looked at last week.

## Did the version change too?

The registry records a version for each server, and a new entry when the publisher bumps it. So we sampled 400 of the servers that changed and checked each change against the registry's version history.

**844 of 988 changes (85%) came with no new version published that day or the day before.**

For remote servers, the registry version says very little about what your agent will see. A team that approved "version 1.4" approved a label, not a tool list.

The same holds for the changes that matter most. Our radar flags a server when it adds a tool that can execute commands or delete data. In this week's report, 114 of the 140 servers that added such tools did it without changing their registry version.

## Isn't this just noise?

We checked the obvious sources:

- **Live counters.** Descriptions like "routes to one of 20,466 tools" change every time the catalog grows. The radar ignores changes where only a number moved, and those aren't counted above.
- **Whitespace.** Of about 84,000 description changes across the whole index in this period, 54 were whitespace-only (0.07%). Almost every quiet edit changes actual words.

What's left is real: the text your agent reads as instructions, changing without notice.

## What to do about it

Approve the tool list, not the version. Concretely:

1. **Pin the tools.** `mcpwatch lock .mcp.json` records a fingerprint for every tool your servers expose today. Commit the file.
2. **Fail on change.** `mcpwatch check .mcp.json` in CI exits 1 when any pinned tool changes, and shows what changed. The approval reopens instead of carrying over.
3. **Block at runtime.** `mcpwatch gateway` only forwards tools that match the lock, and re-reads the live tool list before forwarding a call, so a changed tool is blocked until someone re-approves it.

```bash
pipx install mcpwatch-io
mcpwatch lock .mcp.json
mcpwatch check .mcp.json
```

## How we counted

- "Remote server" means a registry entry with a remote endpoint we could read without credentials and no npm, PyPI or OCI package.
- A change is any difference in a tool's fingerprint (description plus input schema), or a tool added or removed, between two daily readings.
- The version check used a random sample of 400 changed servers (3 couldn't be looked up). A change counts as "versioned" if any version of that server was published in the registry on the day of the change or the day before. A bump made earlier and deployed later would be missed, so 85% is an estimate, not an exact figure.

The daily changes are public on the [rug-pull radar](https://www.mcpwatch.io/changes), and [how the scan works](https://github.com/anardimontlv/mcpwatch/blob/main/docs/how-it-works.md) is documented in the repo.

The grade tells you how a server looked. The lock tells you when it changed.
