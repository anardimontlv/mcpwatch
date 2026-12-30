# Changelog

One short paragraph per release, headed `## <version> (<YYYY-MM-DD>): <title>`; the title names the GitHub release. The release workflow posts it to Bluesky and
Mastodon, and the weekly dev.to article lists the releases of that week.

## 0.3.14 (2026-12-30): certificate serial in the live lock
`lock --live` now records the TLS certificate's serial number, and a `check --live` certificate note prints the old and new serials, so it says exactly which certificate was replaced. A matching serial alone never counts as the same certificate, since serials are unique only per issuer.

## 0.3.13 (2026-12-30): certificate notes show their inputs
When `check --live` reports a certificate change, the line now prints the old and new issue and expiry dates and how many days of the old certificate's lifetime were left, so the verdict can be re-checked rather than trusted. Known limit: revocation status is not checked; a reissue after revocation is flagged only when it lands in the first half of the old certificate's lifetime.

## 0.3.12 (2026-12-30): certificate renewals read correctly
`check --live` no longer flags a routine certificate renewal as early when the CA renews well before expiry (Amazon renews 60 days out). A replacement now counts as early only when the old certificate was swapped in the first half of its lifetime, so Let's Encrypt and Amazon renewals stay silent; the lock now also records the certificate's start date.

## 0.3.11 (2026-12-29): TLS certificate in the live lock
For remote `https` servers, `mcpwatch lock --live` now also records the TLS certificate's issuer, names and expiry, and `check --live` reports a change as `cert_changed` without failing the check. A plain renewal near the old expiry is silent; a certificate from a different issuer, for different names, or replaced weeks before the old one expired is flagged as worth a look, since a DNS or hosting takeover would look like that. A certificate change never resets the server's approval date. Suggested by OBSIDIAN Studio on dev.to.

## 0.3.10 (2026-12-27): stricter install check, pnpm dlx and npm exec
The Claude Code install check now vouches for a server only when its launch command names exactly one package: an extra flag before the package (`--package=`, `--registry`, `--index-url`), an alias, file or URL in place of a version, or an env setting that redirects downloads (`npm_config_*`, `UV_*`, `PIP_*`, proxies, CA bundles) now makes it ask instead. It reads `claude mcp add` the way the CLI does, and reports at session start any configured server it can't pin to one package. The scanner and index lookup also recognise `pnpm dlx`, `yarn dlx` and `npm exec`, and the version mcpwatch reports to servers is now the real package version.

## 0.3.9 (2026-12-21): approval age in check output
When `mcpwatch check` finds drift on a server, it now also prints how old that server's approval is, for example `approved 2026-10-22 (60 days ago)`, so you can tell a long-stable server that just changed from one that changes often.

## 0.3.8 (2026-12-21): approval dates in the lock, reading times, offline hosts
`mcpwatch lock` now records `approved`, the date the current tools were first locked: it is kept while the tools stay the same and resets when a change is re-approved, so the lock shows how old an approval is and its git history counts re-approvals. The index records the UTC time of each tool reading, shown on server pages and returned by `check_server` as `last_verified_at`, and the rug-pull radar labels hosts that have stopped answering as offline, with the last day they answered.

## 0.3.7 (2026-12-17): gateway and developer machines in the org view
New `mcpwatch gateway`: one local endpoint in front of your MCP servers, local or remote, that keeps tokens out of client configs, serves only the tools you approved (a changed tool is blocked even if the client never lists it), refuses servers graded below your minimum unless you allow specific tools, and logs every tool call. `mcpwatch report --local` adds developer machines (Claude Code, Claude Desktop, Cursor, VS Code, Windsurf) to the team org view, and `guard` now checks a server's current tools before forwarding a call.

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
