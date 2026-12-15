# We let an independent index check our MCP tool data every day. Here's how it went.

mcpwatch says what each MCP server's tools looked like on a given day. Our radar flags a server when its tools change, and our tool fingerprints are what `mcpwatch lock` compares against. If we read a server wrong, every one of those claims is wrong too.

So since December 11, an independent project checks us every day. [HISTOR](https://histor.modelmarket.dev) keeps its own history of MCP tool lists, read on its own schedule. Every day around 12:00 UTC it takes a different slice of our latest scan (about 1 row in 38), compares our digest for each server with what it saw, and publishes the result. All reports are public: [histor.modelmarket.dev/datasets/peers/mcpwatch/](https://histor.modelmarket.dev/datasets/peers/mcpwatch/).

## What a digest is

For each remote server that lists its tools without login, we hash the tool list using an open format, [mcp-tool-set-digest/1](https://github.com/alexar76/mcp-tool-set-digest), which HISTOR computes too. It covers each tool's name, description, and input and output schemas. We always ask for protocol version 2025-06-18, so the digest is that version's view of the server. If two readers fetch the same tool list, they get the same digest. If a single character of a description changes, the digest changes.

## The first four reports

| Report | Rows checked | Agree | Disagree | Only numbers differ | HISTOR has no reading |
|---|---|---|---|---|---|
| Dec 11 | 872 | 764 | 1 | 1 | 106 |
| Dec 12 | 906 | 755 | 8 | 3 | 130 |
| Dec 13 | 875 | 788 | 2 | 0 | 75 |
| Dec 14 | 866 | 715 | 0 | 48 | 96 |

"Agree" includes HISTOR's nearby and other-revision matches. The remaining rows are servers HISTOR doesn't list.

Where both sides had a reading, we disagreed on **11 of about 3,100 servers**.

## The disagreements

We read the 8 from December 12 one by one. In every case HISTOR's last reading ended on December 11, and our radar shows the same server **changed** on December 11, mostly a tool description rewrite. Our reading came the next morning. Both sides were right; they read different versions of the server.

That's what a cross-check is for: it can't tell which side is right, but each disagreement points at something worth reading. Here every one pointed at a real change.

## The 48 "numbers differ" rows

On December 14, 48 rows came back as `differ_numbers_only`: the two digests differ, but HISTOR's comparison found that only numbers changed. All 48 are servers on one gateway, and HISTOR itself saw two different digests for each of them within a single day.

We looked at the tool text. Every server on that gateway has a shared tool whose description includes a live count of its catalog: "routes the question to the right one of 20,466 tools across 5442 verified sources". When the catalog grows, the number changes, and so does the digest of every server that carries that tool. Neither side misread anything; the servers changed.

It's a good example of why the verdict exists. A digest is meant to change when a tool's text changes, and here it did. But a count going up is not a change anyone needs to review, and a cross-check that can say "only numbers moved" saves people from reading 48 diffs to find that out.

## What the cross-check changed on our side

HISTOR's checks have already made us fix things:

- **robots.txt.** We now fetch it for every origin and skip anything it disallows (RFC 9309). An origin that doesn't answer in time counts as disallowed.
- **Protocol version, in writing.** Our docs now say which protocol version our digests describe, so a reader with another version knows why the numbers differ.
- **Rows HISTOR can't check.** The "no reading" count fell from 130 to 75 in the first report after the robots.txt change. We haven't confirmed that it's the cause.

## Why do this at all

A security index asks you to trust its readings. "Trust us" is weak. "Here's an independent reader, and here's every row where we don't match" is better. The reports are published every day, including the bad ones.

Our side is open too: [how the scan works](https://github.com/anardimontlv/mcpwatch/blob/main/docs/how-it-works.md), and daily digests at [www.mcpwatch.io](https://www.mcpwatch.io).
