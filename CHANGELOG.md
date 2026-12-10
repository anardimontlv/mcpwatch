# Changelog

One short paragraph per release, headed `## <version> (<YYYY-MM-DD>)`. The release workflow posts it to Bluesky and
Mastodon, and the weekly dev.to article lists the releases of that week.

## 0.3.6 (2026-12-09)
Far fewer false tool-poisoning alarms: accuracy notes, shop links and security tools that quote attacks are no longer graded D/F. The check now also catches "send their <data> to https://..." and invisible characters spread between letters, and it reads every page of a server's tool list.

## 0.3.5 (2026-12-01)
The install check also asks when a server is started through a shell, `cmd /c` or another wrapper, and when an MCP command uses shell variables or expansion it can't see through.

## 0.3.4 (2026-12-01)
The plugin's install check now looks at every server a command adds, sees through common shell obfuscation, and asks about local commands it can't assess.

## 0.3.3 (2026-12-01)
The Claude Code plugin's install check is harder to slip past: it reads quoted commands properly, asks when it can't tell what an install adds, and asks about servers started through a shell or other wrapper.

## 0.3.2 (2026-12-01)
A Claude Code plugin: it asks before `claude mcp add` installs a server graded C or worse or missing from the registry, and flags risky configured servers when a session starts. The radar now shows the exact words that changed in a tool description and ignores live counters.

## 0.3.1 (2026-11-23)
Pins each server's instructions too: check --live diffs them and guard serves only the approved text. Plus a 10-second demo of a rug pull being caught and blocked.

## 0.3.0 (2026-11-23)
Runtime guard (a stdio proxy so your agent only sees approved tools), --live lock/check with readable diffs, and Team org reports.
