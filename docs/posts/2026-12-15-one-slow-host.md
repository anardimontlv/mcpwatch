# One slow host stalled our daily scan of 90,000 MCP servers

mcpwatch connects to every remote server in the official MCP registry once a day, asks for its tool list, and grades what it finds. That is about 90,000 servers now, and the whole job has two hours on a GitHub Actions runner.

On December 11 the job ran out of time and was cancelled. Two reruns hung the same way. Here is what was going on, and what we changed so it can't happen again.

## The setup

The probe runs 48 worker threads. To be polite, it allows at most 2 connections at a time to any one hostname, so a big host gets 2 slots no matter how many servers it runs. Each probe has a 20-second deadline.

## What we found

We added a stack dump that fires shortly before the job's time limit. The next hung run showed 46 of the 48 workers waiting on the *same hostname*, and the other 2 stuck reading from it.

That hostname is a gateway serving about 2,000 MCP servers from one domain. Nothing was wrong with it. It answered every probe, just slowly: 11 to 14 seconds each, always under our 20-second deadline. So no single probe ever looked like a problem.

The arithmetic is what hurt: 2,000 servers × ~12 seconds ÷ 2 slots ≈ 3.3 hours. Once the workers had picked up every other job, all 48 ended up queued behind that one host, and the run hit its two-hour limit.

## What didn't work

Our first guess was robots.txt. We fetch it once per origin before probing, and a slow robots.txt could block every worker that needs that origin. We timed all 23,565 origins locally: 256 seconds in total, with the slowest at about 65 seconds. Not the cause. We hardened it anyway: robots.txt is now fetched in its own thread, and an origin that doesn't answer within 25 seconds is treated as *disallowed* (RFC 9309 says to assume the worst).

Our second fix was a strike rule: after 3 probes to a host run into the deadline, stop probing it. A security review caught a problem before it mattered. The rule marked the host's remaining servers as **down**. On a shared host, one slow tenant would make every other tenant look dead, and change their grades. We changed those servers to "not probed" instead. The strike rule also didn't help here anyway: this host never hit the deadline.

## What fixed it

**A time budget per hostname.** Each hostname gets 30 minutes of probe time per run, counted across its probes. When a host has used its budget, its remaining servers are marked *not probed* for that day.

Two details make that safe:

- **A server we didn't probe keeps yesterday's result.** Same grade, same tool fingerprint, a note saying it wasn't probed today, and no entry on the change radar. Skipping a server must never look like the server changed.
- **The order is shuffled daily** (seeded by the date). If a host runs out of budget, a *different* subset goes unprobed tomorrow, so nothing goes stale for long.

We also cap every connection at 25 seconds from connect, so a server that sends one byte at a time can't hold a worker forever.

## Results

| Scan | Probe phase | Hosts over budget |
|---|---|---|
| Dec 12 | 38 min | 1 |
| Dec 13 | 26 min | none |
| Dec 14 | 22 min | none |
| Dec 15 | 28 min | none |

The slow gateway sped up again on its own after Dec 12, and every server has been probed since. But the next slow host won't take the scan down with it.

## What we took away

1. **Per-request timeouts don't bound a job.** Every probe stayed inside its deadline, yet the run didn't finish. You need a limit on the total time one host can take.
2. **Dump stacks before the deadline.** "Cancelled after 120 minutes" says nothing. One stack dump pointed straight at the cause.
3. **"Not checked" must not become "broken".** In a public security index, a bad default turns *we ran out of time* into *this server is down*.

The code is open source: [the probe](https://github.com/anardimontlv/mcpwatch/blob/main/mcpwatch/index.py), and [how the index works](https://github.com/anardimontlv/mcpwatch/blob/main/docs/how-it-works.md). Today's grades are at [www.mcpwatch.io](https://www.mcpwatch.io).
