#!/usr/bin/env python3
"""Radar bot: after the daily scan, post today's aggregate radar summary to Bluesky and Mastodon,
and (on Mondays) a weekly "This week in MCP security" article to dev.to.

  python3 -m mcpwatch.announce --site site [--dry-run]

Aggregates only: public posts never name a server (named details live on the site, next to the dispute link).
Each channel is skipped unless its secrets are set, and a failure on one channel never fails the pipeline.
Posts are idempotent per day via a marker file in the history branch checkout (--state).
"""
import argparse, datetime, json, os, sys, urllib.error, urllib.parse, urllib.request
from mcpwatch.explain import EXPLAIN

SITE = "https://www.mcpwatch.io"
UA = "mcpwatch-announce/0.1 (+https://www.mcpwatch.io)"


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def summary(stats, changes):
    """Today's numbers from the published site. Returns None when there is nothing to say."""
    if not changes:
        return None
    day = changes[0]
    items = day.get("items", [])
    reasons = {}
    for it in items:
        for w in it.get("notable") or []:
            key = w.split(" (")[0]
            reasons[key] = reasons.get(key, 0) + 1
    return {"date": day.get("date"), "changed": len(items), "notable": sum(1 for i in items if i.get("notable")),
            "reasons": reasons, "servers": stats.get("servers"), "open": stats.get("open")}


LABELS = [("endpoint stopped requiring credentials", "stopped requiring auth"),
          ("a newly added tool can execute commands or delete data", "added exec/delete tools"),
          ("grade dropped", "dropped a grade"),
          ("new tool text matches a tool-poisoning pattern", "new text matching a tool-poisoning pattern"),
          ("new tool text contains invisible characters", "new invisible Unicode in tool text")]


def short_post(s):
    """<= 300 chars (Bluesky limit), plain text, no server names."""
    parts = [f"{n} {label}" for key, label in LABELS if (n := s["reasons"].get(key))]
    lines = [f"MCP radar {s['date']}: {s['changed']:,} of {s['servers']:,} servers changed their tools; {s['notable']} notable."]
    if parts:
        lines.append("Notable: " + "; ".join(parts) + ".")
    lines.append(f"{SITE}/changes")
    lines.append("(automated daily post)")
    text = "\n".join(lines)
    while len(text) > 300 and parts:  # drop the least important detail until it fits
        parts.pop()
        lines[1] = ("Notable: " + "; ".join(parts) + ".") if parts else ""
        text = "\n".join(l for l in lines if l)
    return text[:300]


def http(method, url, body=None, headers=None, timeout=20):
    data = json.dumps(body).encode() if body is not None else None
    h = {"User-Agent": UA, **({"Content-Type": "application/json"} if data else {}), **(headers or {})}
    with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=h, method=method), timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


def link_facets(text):
    """Bluesky link facets for every URL in the text (byte offsets in UTF-8)."""
    import re
    out, b = [], text.encode()
    for m in re.finditer(r"https?://[^\s)]+", text):
        url = m.group(0).rstrip(".,;:")
        start = len(text[:m.start()].encode())
        out.append({"index": {"byteStart": start, "byteEnd": start + len(url.encode())},
                    "features": [{"$type": "app.bsky.richtext.facet#link", "uri": url}]})
    return out


def post_bluesky(text):
    handle, pw = os.environ.get("BLUESKY_HANDLE"), os.environ.get("BLUESKY_APP_PASSWORD")
    if not (handle and pw):
        return "skipped (no credentials)"
    # https://docs.bsky.app/docs/advanced-guides/posts : createSession, then createRecord app.bsky.feed.post
    sess = http("POST", "https://bsky.social/xrpc/com.atproto.server.createSession", {"identifier": handle, "password": pw})
    record = {"$type": "app.bsky.feed.post", "text": text,
              "createdAt": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")}
    if facets := link_facets(text):  # make URLs clickable
        record["facets"] = facets
    http("POST", "https://bsky.social/xrpc/com.atproto.repo.createRecord",
         {"repo": sess["did"], "collection": "app.bsky.feed.post", "record": record},
         {"Authorization": f"Bearer {sess['accessJwt']}"})
    return "posted"


def post_mastodon(text, key):
    inst, token = os.environ.get("MASTODON_INSTANCE", "").rstrip("/"), os.environ.get("MASTODON_TOKEN")
    if not (inst and token):
        return "skipped (no credentials)"
    if not inst.startswith("https://"):
        return "skipped (instance must be https)"
    # https://docs.joinmastodon.org/methods/statuses/#create ; Idempotency-Key prevents duplicates on retry
    http("POST", f"{inst}/api/v1/statuses", {"status": text, "visibility": "public"},
         {"Authorization": f"Bearer {token}", "Idempotency-Key": key})
    return "posted"


def delete_release_posts(versions):
    """Delete this account's own release posts for exactly these versions (text starts with 'mcpwatch vX.Y.Z: ').
    Only the 40 most recent posts are looked at; anything else is left alone."""
    import html as H, re
    prefixes = tuple(f"mcpwatch v{v.lstrip('v')}: " for v in versions)
    done = {"bluesky": 0, "mastodon": 0}
    inst, token = os.environ.get("MASTODON_INSTANCE", "").rstrip("/"), os.environ.get("MASTODON_TOKEN")
    def mastodon():
        auth = {"Authorization": f"Bearer {token}"}
        try:
            me = http("GET", f"{inst}/api/v1/accounts/verify_credentials", headers=auth)
        except urllib.error.HTTPError:  # a write-only token can't read its account: our posts are public, look them up
            me = http("GET", f"{inst}/api/v1/accounts/lookup?acct=" + urllib.parse.quote(os.environ.get("MASTODON_ACCOUNT", "mcpwatch")))
        for st in http("GET", f"{inst}/api/v1/accounts/{me['id']}/statuses?limit=40&exclude_reblogs=true"):
            text = H.unescape(re.sub(r"<[^>]+>", "", st.get("content", "").replace("<br>", "\n").replace("</p><p>", "\n\n")))
            if text.startswith(prefixes):
                http("DELETE", f"{inst}/api/v1/statuses/{st['id']}", headers=auth)  # only our own can be deleted
                done["mastodon"] += 1

    def bluesky():
        sess = http("POST", "https://bsky.social/xrpc/com.atproto.server.createSession", {"identifier": handle, "password": pw})
        auth = {"Authorization": f"Bearer {sess['accessJwt']}"}
        recs = http("GET", "https://bsky.social/xrpc/com.atproto.repo.listRecords?repo=" + urllib.parse.quote(sess["did"])
                    + "&collection=app.bsky.feed.post&limit=40", headers=auth)
        for r in recs.get("records", []):
            if str(r.get("value", {}).get("text", "")).startswith(prefixes):
                http("POST", "https://bsky.social/xrpc/com.atproto.repo.deleteRecord",
                     {"repo": sess["did"], "collection": "app.bsky.feed.post", "rkey": r["uri"].rsplit("/", 1)[-1]}, auth)
                done["bluesky"] += 1

    handle, pw = os.environ.get("BLUESKY_HANDLE"), os.environ.get("BLUESKY_APP_PASSWORD")
    for name, ok, fn in (("mastodon", inst.startswith("https://") and token, mastodon), ("bluesky", handle and pw, bluesky)):
        if ok:
            try:
                fn()
            except Exception as e:  # one network failing must not stop the other
                print(f"{name}: failed ({type(e).__name__}{' ' + str(e.code) if hasattr(e, 'code') else ''})")
    print(f"deleted release posts: bluesky={done['bluesky']}, mastodon={done['mastodon']}")
    return done


def weekly_article(stats, changes, changelog=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "CHANGELOG.md")):
    week = changes[:7]
    if not week:
        return None
    # distinct servers and publishers (namespace before "/"), not server-days: one publisher rolling a change out to
    # 1,800 servers, or a server that changes every day, must not read as thousands of events
    pub = lambda it: str(it.get("name") or it.get("slug") or "").split("/")[0]
    servers = {it.get("slug") for d in week for it in d.get("items", [])}
    publishers = {pub(it) for d in week for it in d.get("items", [])}
    srv, pubs, same = {}, {}, {}
    for d in week:
        for it in d.get("items", []):
            for w in it.get("notable") or []:
                k = w.split(" (")[0]
                srv.setdefault(k, set()).add(it.get("slug"))
                pubs.setdefault(k, set()).add(pub(it))
                if it.get("same_version"):
                    same.setdefault(k, set()).add(it.get("slug"))
    reasons = {k: len(v) for k, v in pubs.items()}
    rows = "\n".join(f"| {label} | {len(pubs.get(key, ())):,} | {len(srv.get(key, ())):,} | {len(same.get(key, ())):,} |" for key, label in LABELS)
    first, last = week[-1].get("date"), week[0].get("date")
    shipped = [(v, t) for v, d, t in changelog_releases(changelog) if d and first and last and first <= d <= last]
    shipped_md = ("## What shipped in mcpwatch this week\n\n" + "".join(f"- **{v}**: {t}\n" for v, t in shipped)
                  + "\nUpgrade with `pipx install -U mcpwatch-io`.\n\n") if shipped else ""
    meaning = "".join(f"**{label[0].upper() + label[1:]}.** {EXPLAIN[key]['why']} *What to do:* {EXPLAIN[key]['do']}\n\n"
                      for key, label in LABELS if reasons.get(key) and key in EXPLAIN)
    meaning = "## What these mean\n\n" + meaning if meaning else ""
    body = f"""Automated weekly summary from the [mcpwatch rug-pull radar]({SITE}/changes), {first} to {last}.

mcpwatch checks every server in the official MCP registry daily ({stats.get('servers', 0):,} servers this week) and fingerprints the tools of every remote server it can reach without credentials ({stats.get('open', 0):,}). When a tool's description or input schema changes, it shows up on the radar.

## This week

- **{len(servers):,}** servers from **{len(publishers):,}** publishers changed their tools across {len(week)} daily scans.

| Notable change | Publishers | Servers | Same version |
|---|---|---|---|
{rows}

*Same version*: servers whose registry entry still listed the same version as the day before the change, so anyone pinning versions got the new tools anyway.

{meaning}Most changes are routine (reworded descriptions, new features). Notable ones are changes that affect what your agent can do or who can call a server. Server-level details, with a dispute link for maintainers, are on [the radar]({SITE}/changes).

{shipped_md}## What to do

- Pin the tools you trust: `pipx install mcpwatch-io && mcpwatch lock .mcp.json`, then run `mcpwatch check` in CI ([GitHub Action](https://github.com/marketplace/actions/mcpwatch-mcp-security-check)).
- Get an email when a server you depend on changes: [free beta]({SITE}/watch).

*This post is generated automatically from public data. Grades are automated signals, not audits.*
"""
    return {"article": {"title": f"This week in MCP security: {last}", "body_markdown": body, "published": True,
                        "tags": ["mcp", "security", "ai", "devops"]}}  # no canonical_url: dev.to refuses one already taken (422 from week 2)


def post_devto(article):
    key = os.environ.get("DEVTO_API_KEY")
    if not key:
        return "skipped (no credentials)"
    # https://developers.forem.com/api/v1#tag/articles/operation/createArticle
    try:
        http("POST", "https://dev.to/api/articles", article, {"api-key": key, "Accept": "application/vnd.forem.api-v1+json"})
    except urllib.error.HTTPError as e:
        if e.code != 422:
            raise
        import re
        try:  # a validation message only ("Canonical url has already been taken"), never the full body
            why = re.sub(r"[^A-Za-z0-9 ,.'-]", "", str(json.loads(e.read() or b"{}").get("error", "")))[:120]
        except ValueError:
            why = ""
        return f"failed (HTTP 422{': ' + why if why else ''})"
    return "posted"


def changelog_releases(path):
    """[(version, date or None, text)] from CHANGELOG.md headings '## <version>', '## <version> (<YYYY-MM-DD>)', either
    optionally followed by ': <title>' (see changelog_title)."""
    import re
    try:
        text = open(path, encoding="utf-8").read()
    except OSError:
        return []
    out = []
    for m in re.finditer(r"^## (\S+)(?: \((\d{4}-\d{2}-\d{2})\))?(?:: [^\n]*)?\n(.*?)(?=^## |\Z)", text, re.M | re.S):
        out.append((m.group(1), m.group(2), m.group(3).strip()))
    return out


def changelog_title(path, version):
    """The GitHub release title for this version: '<version>: <title>' from a heading '## <version> (<date>): <title>',
    or just the version when the heading has no title."""
    import re
    v = version.lstrip("v")
    try:
        text = open(path, encoding="utf-8").read()
    except OSError:
        return v
    m = re.search(rf"^## {re.escape(v)}(?: \(\d{{4}}-\d{{2}}-\d{{2}}\))?: ([^\n]+)$", text, re.M)
    return f"{v}: {m.group(1).strip()[:100]}" if m else v


def changelog_entry(path, version):
    """The paragraph for this version in CHANGELOG.md, or None."""
    v = version.lstrip("v")
    return next((t for ver, _, t in changelog_releases(path) if ver == v and t), None)


def release_post(version, entry):
    """<= 300 chars: version, what's new, how to get it."""
    tail = f"\n\npipx install -U mcpwatch-io\n{SITE}"
    head = f"mcpwatch {version}: "
    room = 300 - len(head) - len(tail)
    body = entry if len(entry) <= room else entry[:room - 1].rsplit(" ", 1)[0] + "\u2026"
    return head + body + tail


def announce_release(version, changelog, dry_run=False):
    entry = changelog_entry(changelog, version)
    if not entry:
        print(f"announce: no CHANGELOG entry for {version}; nothing posted")
        return 0
    # one release post per day: follow-up patch releases the same day stay quiet (the weekly article lists them)
    rel = changelog_releases(changelog)
    v = version.lstrip("v")
    mine = next((i for i, r in enumerate(rel) if r[0] == v), None)
    if mine is not None and rel[mine][1] and any(r[1] == rel[mine][1] for r in rel[mine + 1:]):
        print(f"announce: an earlier release already went out on {rel[mine][1]}; {version} not posted")
        return 0
    text = release_post(version, entry)
    if dry_run:
        print(text)
        return 0
    results = {}
    for name, fn in (("bluesky", lambda: post_bluesky(text)), ("mastodon", lambda: post_mastodon(text, f"mcpwatch-release-{version}"))):
        try:
            results[name] = fn()
        except urllib.error.HTTPError as e:
            results[name] = f"failed (HTTP {e.code})"
        except Exception as e:
            results[name] = f"failed ({type(e).__name__})"
    print("announce release:", ", ".join(f"{k}={v}" for k, v in results.items()))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--site", default="site")
    ap.add_argument("--state", default="hist", help="dir where per-day 'posted' markers are kept")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--release", help="post a release announcement for this tag (e.g. v0.3.1) instead of the radar")
    ap.add_argument("--changelog", default="CHANGELOG.md")
    ap.add_argument("--delete-release", nargs="+", metavar="VERSION", help="delete our own release posts for these versions")
    a = ap.parse_args(argv)
    if a.delete_release:
        delete_release_posts(a.delete_release)
        return 0
    if a.release:
        return announce_release(a.release, a.changelog, a.dry_run)
    try:
        stats, changes = load(f"{a.site}/stats.json"), load(f"{a.site}/changes.json")
    except (OSError, ValueError) as e:
        print(f"announce: cannot read site data: {e}")
        return 0
    s = summary(stats, changes)
    if not s:
        print("announce: no radar data yet; nothing to post")
        return 0
    marker = os.path.join(a.state, f".announced-{s['date']}")
    if os.path.exists(marker):
        print(f"announce: already posted for {s['date']}")
        return 0
    text = short_post(s)
    is_monday = datetime.date.fromisoformat(s["date"]).weekday() == 0 if s["date"] else False
    article = weekly_article(stats, changes) if is_monday else None
    if a.dry_run:
        print(text)
        print(f"--- weekly article: {'yes' if article else 'no (not Monday)'}")
        return 0
    results = {}
    for name, fn in (("bluesky", lambda: post_bluesky(text)), ("mastodon", lambda: post_mastodon(text, f"mcpwatch-{s['date']}")),
                     ("devto", (lambda: post_devto(article)) if article else (lambda: "skipped (not Monday)"))):
        try:
            results[name] = fn()
        except urllib.error.HTTPError as e:
            results[name] = f"failed (HTTP {e.code})"  # never print bodies: they can echo credentials
        except Exception as e:
            results[name] = f"failed ({type(e).__name__})"
    print("announce:", ", ".join(f"{k}={v}" for k, v in results.items()))
    if any(v == "posted" for v in results.values()):
        os.makedirs(a.state, exist_ok=True)
        open(marker, "w").close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
