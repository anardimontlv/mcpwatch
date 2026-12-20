// GET /s/<slug> (rewrite; static pages for graded-below-A servers win) -> crawlable HTML for any indexed server.
// Data and template come from site/p/ (written by mcpwatch/index.py, bundled via vercel.json includeFiles), with a
// same-deployment fetch as fallback. Body must keep the shape of the static pages in index.py write_site.
const fs = require("fs");
const path = require("path");

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#x27;" }[c]));
const grade = (x) => `<span class="g g${x} lg"><span class="vh">Grade </span>${x}</span>`;
const cap = (s) => esc(String(s).charAt(0).toUpperCase() + String(s).slice(1));

async function load(file, json) {
  try { // bundled copy first (no network)
    const t = fs.readFileSync(path.join(process.cwd(), "site", "p", file), "utf8");
    return json ? JSON.parse(t) : t;
  } catch (_) { /* fall back to this deployment's own static file */ }
  const host = process.env.VERCEL_PROJECT_PRODUCTION_URL || process.env.VERCEL_URL; // never the request's Host header
  const r = await fetch(`https://${host}/p/${file}`);
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return json ? r.json() : r.text();
}

const PROBE_PROTOCOL = "2025-06-18"; // keep equal to PROBE_PROTOCOL in mcpwatch/index.py (tested)

// "2026-12-20T03:14:15Z" -> "2026-12-20 03:14 UTC"; a plain date stays as it is
const when = (v) => /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(String(v)) ? String(v).slice(0, 16).replace("T", " ") + " UTC" : String(v);

function render(tpl, slug, rec) {
  const [title, name, version, score, g, desc, rules, verified] = rec;
  const findings = rules.length ? rules.map(([sev, rule]) => `<li><span class='sev'>${cap(sev)}</span> ${esc(rule)}</li>`).join("")
    : "<li>No findings from our static checks.</li>";
  const body = `<div class='sh'>${grade(esc(g))}<div class='min0'><h1 class='wrap'>${esc(title)}</h1><p class='mut sm wrap'>${esc(name)} · v${esc(version)} · ` +
    `score ${esc(score)}/100${verified ? ` · tools verified ${esc(when(verified))}` : ""}</p></div></div><p class='wrap'>${esc(desc)}</p>` +
    `<section class='card'><h2>Findings</h2><ul>${findings}</ul></section>` +
    `<p class='mut sm'>Tools as seen by an anonymous client: no credentials, MCP protocol ${PROBE_PROTOCOL}, client name "mcpwatch". ` +
    `A server that varies its tools by user may show your agent other tools. <a href='/probe'>How the index checks servers</a></p>`;
  const vals = {
    T: esc(`${title} MCP server: security check (grade ${g})`),
    D: esc(`Automated, read-only security check of the ${title} MCP server: grade, findings, auth, tools. Updated daily.`),
    S: slug, B: body,
  };
  return tpl.replace(/__([TDSB])__/g, (_, k) => vals[k]); // one pass: a value can never introduce another placeholder
}

module.exports = async (req, res) => {
  const slug = String(req.query.slug || "");
  let rec;
  try {
    rec = /^[a-z0-9-]{10,140}$/.test(slug) && /[0-9a-f]{8}$/.test(slug) ? (await load(`${slug.slice(-8, -5)}.json`, true))[slug] : undefined;
    if (rec) {
      const html = render(await load("tpl.html", false), slug, rec);
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.setHeader("Cache-Control", "public, max-age=3600, s-maxage=21600, stale-while-revalidate=86400");
      return res.status(200).send(html);
    }
  } catch (e) {
    console.error(`server page: ${e.message}`);
    res.setHeader("Cache-Control", "no-store");
    return res.status(503).send("Temporarily unavailable, try again shortly.");
  }
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Cache-Control", "public, max-age=600");
  res.status(404).send(await load("../404.html", false).catch(() => "Not found"));
};
module.exports.render = render;
