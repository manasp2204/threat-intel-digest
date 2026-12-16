"""HTML templates for the Threat Intel Digest: archive index, article page, emails."""
from __future__ import annotations

import html
import re
from collections import OrderedDict

SITE_TITLE = "Threat Intel Digest"
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2}
SEVERITY_COLORS = {"Critical": "#ef4444", "High": "#f97316", "Medium": "#eab308"}


def esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _strip_bullet(line: str) -> str:
    return re.sub(r"^[-*\u2022]\s+", "", line)


def format_text(text: str) -> str:
    """Turn plain model text into safe HTML paragraphs and bullet lists."""
    blocks = re.split(r"\n\s*\n", (text or "").strip())
    out = []
    for block in blocks:
        lines = [ln.strip() for ln in block.splitlines() if ln.strip()]
        if not lines:
            continue
        if all(re.match(r"^[-*\u2022]\s+", ln) for ln in lines):
            items = "".join("<li>" + esc(_strip_bullet(ln)) + "</li>" for ln in lines)
            out.append("<ul>" + items + "</ul>")
        else:
            out.append("<p>" + "<br>".join(esc(ln) for ln in lines) + "</p>")
    return "\n".join(out)


def fallback_svg(category: str, severity: str) -> str:
    """Generic attacker -> vector -> victim banner used when the model SVG is unusable."""
    color = SEVERITY_COLORS.get(severity, "#eab308")
    cat = esc((category or "Cyber Incident")[:28])
    return (
        '<svg viewBox="0 0 600 220" role="img" aria-label="Attack overview">'
        '<defs><marker id="ah" markerWidth="10" markerHeight="10" refX="8" refY="5" orient="auto">'
        '<path d="M0,0 L10,5 L0,10 z" fill="#93a0ba"/></marker></defs>'
        '<rect width="600" height="220" rx="14" fill="#121826"/>'
        '<rect x="30" y="70" width="130" height="80" rx="10" fill="#182033" stroke="#ef4444" stroke-width="2"/>'
        '<text x="95" y="106" fill="#e5e9f2" font-family="sans-serif" font-size="15" text-anchor="middle">Threat</text>'
        '<text x="95" y="128" fill="#e5e9f2" font-family="sans-serif" font-size="15" text-anchor="middle">Actor</text>'
        '<line x1="160" y1="110" x2="225" y2="110" stroke="#93a0ba" stroke-width="2" marker-end="url(#ah)"/>'
        '<rect x="230" y="70" width="140" height="80" rx="10" fill="#182033" stroke="' + color + '" stroke-width="2"/>'
        '<text x="300" y="106" fill="#e5e9f2" font-family="sans-serif" font-size="14" text-anchor="middle">' + cat + '</text>'
        '<text x="300" y="128" fill="#93a0ba" font-family="sans-serif" font-size="12" text-anchor="middle">attack vector</text>'
        '<line x1="370" y1="110" x2="435" y2="110" stroke="#93a0ba" stroke-width="2" marker-end="url(#ah)"/>'
        '<rect x="440" y="70" width="130" height="80" rx="10" fill="#182033" stroke="#5eead4" stroke-width="2"/>'
        '<text x="505" y="106" fill="#e5e9f2" font-family="sans-serif" font-size="15" text-anchor="middle">Victim</text>'
        '<text x="505" y="128" fill="#e5e9f2" font-family="sans-serif" font-size="15" text-anchor="middle">Impact</text>'
        '</svg>'
    )


BASE_CSS = """
:root{--bg:#0b0f17;--panel:#121826;--panel2:#182033;--border:#232d45;--text:#e5e9f2;--muted:#93a0ba;--accent:#5eead4}
*{box-sizing:border-box}
[hidden]{display:none!important}
html{color-scheme:dark}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.65 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
.wrap{max-width:960px;margin:0 auto;padding:24px 16px 64px}
.site-header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:24px;flex-wrap:wrap}
.site-header h1{margin:0;font-size:1.5rem;letter-spacing:-.01em}
.muted{color:var(--muted)}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:800;letter-spacing:.05em;text-transform:uppercase;color:#0b0f17}
.badge.Critical{background:#ef4444}
.badge.High{background:#f97316}
.badge.Medium{background:#eab308}
.tag{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;border:1px solid var(--border);color:var(--muted);background:var(--panel2)}
footer{margin-top:48px;color:var(--muted);font-size:13px;text-align:center}
"""

INDEX_CSS = """
.controls{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:8px}
.controls input,.controls select{background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:10px;padding:10px 12px;font:inherit}
.controls input{flex:1 1 220px}
.count{margin:0 0 20px;font-size:14px}
.day h2{font-size:1rem;color:var(--muted);margin:28px 0 10px;text-transform:uppercase;letter-spacing:.08em}
.card{display:block;background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:16px 18px;margin-bottom:12px;color:var(--text);transition:border-color .15s,transform .15s}
.card:hover{border-color:var(--accent);transform:translateY(-1px);text-decoration:none}
.card .meta{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:8px}
.card h3{margin:0 0 4px;font-size:1.1rem;line-height:1.35}
.card p{margin:0;color:var(--muted);font-size:.95rem}
.empty{text-align:center;padding:40px 0}
"""

INDEX_JS = """
const q=document.getElementById('q'),cat=document.getElementById('cat'),sev=document.getElementById('sev');
const cards=[...document.querySelectorAll('.card')];
function apply(){
  const term=q.value.trim().toLowerCase();let shown=0;
  cards.forEach(c=>{
    const ok=(!term||c.dataset.q.includes(term))&&(!cat.value||c.dataset.cat===cat.value)&&(!sev.value||c.dataset.sev===sev.value);
    c.hidden=!ok;if(ok)shown++;
  });
  document.querySelectorAll('section.day').forEach(s=>{s.hidden=!s.querySelector('.card:not([hidden])')});
  document.getElementById('empty').hidden=shown>0;
  document.getElementById('count').textContent=shown+' incident'+(shown===1?'':'s');
}
[q,cat,sev].forEach(el=>el.addEventListener('input',apply));
apply();
"""

ARTICLE_CSS = """
.back{display:inline-block;margin-bottom:16px;font-size:14px}
h1.title{font-size:1.9rem;line-height:1.25;margin:10px 0 8px;letter-spacing:-.01em}
.meta{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.lede{font-size:1.1rem;color:var(--muted);margin:6px 0 20px}
.figure{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:10px;margin:18px 0}
.figure svg{display:block;width:100%;height:auto}
section.block{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:6px 20px 14px;margin:16px 0}
section.block h2{font-size:1.15rem;margin:14px 0 6px}
section.block p{margin:.5em 0}
section.block ul{margin:.5em 0;padding-left:22px}
.diagram{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:16px;margin:16px 0;overflow-x:auto}
.diagram h2{font-size:1.15rem;margin:0 0 10px}
pre.mermaid{margin:0;text-align:center;background:transparent;color:var(--text)}
pre.mermaid-failed{text-align:left;white-space:pre-wrap;font-size:13px;color:var(--muted)}
.sources li{margin:6px 0}
"""


def render_index(records: list[dict], updated: str) -> str:
    recs = sorted(
        records,
        key=lambda r: (r["date"], 3 - SEVERITY_ORDER.get(r["severity"], 3)),
        reverse=True,
    )
    categories = sorted({r["category"] for r in recs})
    cat_options = "".join('<option value="' + esc(c) + '">' + esc(c) + "</option>" for c in categories)

    groups: "OrderedDict[str, list[dict]]" = OrderedDict()
    for r in recs:
        groups.setdefault(r["date"], []).append(r)

    sections = []
    for day, items in groups.items():
        cards = []
        for r in items:
            search_blob = " ".join(
                [r["headline"], r["one_line_summary"], r["category"], r["severity"]]
            ).lower()
            cards.append(
                '<a class="card" href="articles/' + esc(r["filename"]) + '"'
                ' data-cat="' + esc(r["category"]) + '"'
                ' data-sev="' + esc(r["severity"]) + '"'
                ' data-q="' + esc(search_blob) + '">'
                '<div class="meta"><span class="badge ' + esc(r["severity"]) + '">' + esc(r["severity"]) + "</span>"
                '<span class="tag">' + esc(r["category"]) + "</span></div>"
                "<h3>" + esc(r["headline"]) + "</h3>"
                "<p>" + esc(r["one_line_summary"]) + "</p></a>"
            )
        sections.append('<section class="day"><h2>' + esc(day) + "</h2>" + "".join(cards) + "</section>")

    body = "".join(sections) if sections else '<p class="muted empty">No verified incidents archived yet.</p>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(SITE_TITLE)}</title>
<meta name="description" content="Daily verified cyberattack breakdowns with attack-chain diagrams.">
<style>{BASE_CSS}{INDEX_CSS}</style>
</head>
<body>
<div class="wrap">
  <div class="site-header">
    <h1>&#128737;&#65039; {esc(SITE_TITLE)}</h1>
    <span class="muted">Updated {esc(updated)}</span>
  </div>
  <div class="controls">
    <input id="q" type="search" placeholder="Search incidents..." aria-label="Search incidents">
    <select id="cat" aria-label="Filter by category"><option value="">All categories</option>{cat_options}</select>
    <select id="sev" aria-label="Filter by severity"><option value="">All severities</option><option>Critical</option><option>High</option><option>Medium</option></select>
  </div>
  <p class="count muted" id="count"></p>
  {body}
  <p class="muted empty" id="empty" hidden>No incidents match your filters.</p>
  <footer>AI-generated analysis from cross-checked public sources. Always verify against the linked originals.</footer>
</div>
<script>{INDEX_JS}</script>
</body>
</html>
"""


MERMAID_SCRIPT = """
import mermaid from 'https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs';
mermaid.initialize({startOnLoad:false,theme:'dark',securityLevel:'strict',suppressErrorRendering:true,flowchart:{htmlLabels:true,curve:'basis'}});
const el=document.querySelector('pre.mermaid');
if(el){
  const code=el.textContent;
  try{ await mermaid.run({nodes:[el]}); }
  catch(e){
    console.error('Mermaid render failed',e);
    el.removeAttribute('data-processed');
    el.className='mermaid-failed';
    el.textContent=code;
  }
}
"""


def render_article(rec: dict) -> str:
    sev = rec["severity"]
    sources_li = []
    for s in rec["sources"]:
        sources_li.append(
            '<li><a href="' + esc(s["url"]) + '" target="_blank" rel="noopener noreferrer">'
            + esc(s["title"]) + '</a> <span class="muted">&mdash; ' + esc(s["source"]) + "</span></li>"
        )
    sources_html = "".join(sources_li)
    what = format_text(rec["what_happened"])
    how = format_text(rec["how_it_happened"])
    why = format_text(rec["why_it_happened"])
    mermaid_code = esc(rec["mermaid_flowchart"])
    svg = rec["svg_illustration"]
    verification = ""
    if rec.get("verification_note"):
        verification = (
            '<p class="muted"><strong>Cross-source verification:</strong> '
            + esc(rec["verification_note"]) + "</p>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(rec["headline"])} | {esc(SITE_TITLE)}</title>
<meta name="description" content="{esc(rec["one_line_summary"])}">
<style>{BASE_CSS}{ARTICLE_CSS}</style>
</head>
<body>
<div class="wrap">
  <a class="back" href="../index.html">&larr; Back to archive</a>
  <div class="meta">
    <span class="badge {esc(sev)}">{esc(sev)}</span>
    <span class="tag">{esc(rec["category"])}</span>
    <span class="muted">{esc(rec["date"])}</span>
  </div>
  <h1 class="title">{esc(rec["headline"])}</h1>
  <p class="lede">{esc(rec["one_line_summary"])}</p>

  <div class="figure" role="img" aria-label="Visual memory anchor">{svg}</div>

  <section class="block"><h2>&#128269; What happened</h2>{what}</section>
  <section class="block"><h2>&#9881;&#65039; How it happened</h2>{how}</section>

  <div class="diagram">
    <h2>&#129504; Attack chain</h2>
    <pre class="mermaid">{mermaid_code}</pre>
  </div>

  <section class="block"><h2>&#10067; Why it happened</h2>{why}</section>

  <section class="block sources">
    <h2>&#128279; Verified sources</h2>
    {verification}
    <ul>{sources_html}</ul>
  </section>
  <footer>AI-generated analysis. Verify details against the original sources above.</footer>
</div>
<script type="module">{MERMAID_SCRIPT}</script>
</body>
</html>
"""


def render_digest_email(date_str: str, items: list[dict], base_url: str) -> tuple[str, str]:
    """Headline-only digest. Returns (html, plain_text)."""
    rows = []
    text_lines = [f"Threat Intel Digest - {date_str}", ""]
    for it in items:
        url = base_url + "/articles/" + it["filename"]
        color = SEVERITY_COLORS.get(it["severity"], "#eab308")
        rows.append(
            '<tr><td style="padding:14px 0;border-bottom:1px solid #232d45;">'
            '<span style="display:inline-block;background:' + color + ';color:#0b0f17;font-size:11px;'
            'font-weight:800;letter-spacing:.05em;text-transform:uppercase;padding:2px 9px;border-radius:999px;">'
            + esc(it["severity"]) + "</span> "
            '<span style="display:inline-block;border:1px solid #2d3956;color:#93a0ba;font-size:12px;'
            'padding:1px 9px;border-radius:999px;">' + esc(it["category"]) + "</span><br>"
            '<a href="' + esc(url) + '" style="color:#e5e9f2;font-size:17px;font-weight:600;'
            'line-height:1.4;text-decoration:none;display:inline-block;margin-top:8px;">'
            + esc(it["headline"]) + "</a></td></tr>"
        )
        text_lines.append("[" + it["severity"] + "] [" + it["category"] + "] " + it["headline"])
        text_lines.append(url)
        text_lines.append("")

    html_body = (
        '<!DOCTYPE html><html><body style="margin:0;padding:0;background:#0b0f17;">'
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#0b0f17;">'
        '<tr><td align="center" style="padding:20px 12px;">'
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
        'style="max-width:560px;background:#121826;border:1px solid #232d45;border-radius:14px;'
        'font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;">'
        '<tr><td style="padding:22px 22px 6px;">'
        '<div style="color:#e5e9f2;font-size:20px;font-weight:700;">&#128737;&#65039; Threat Intel Digest</div>'
        '<div style="color:#93a0ba;font-size:14px;margin-top:2px;">' + esc(date_str) + " &middot; "
        + str(len(items)) + " verified incident" + ("" if len(items) == 1 else "s") + "</div></td></tr>"
        '<tr><td style="padding:0 22px 18px;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0">'
        + "".join(rows) + "</table></td></tr></table></td></tr></table></body></html>"
    )
    return html_body, "\n".join(text_lines)


def render_all_clear_email(date_str: str, feeds_ok: int, feeds_total: int) -> tuple[str, str]:
    msg = (
        "No new verified cyberattacks were found in the last 24 hours "
        f"({feeds_ok}/{feeds_total} sources reachable)."
    )
    html_body = (
        '<!DOCTYPE html><html><body style="margin:0;padding:0;background:#0b0f17;">'
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#0b0f17;">'
        '<tr><td align="center" style="padding:20px 12px;">'
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
        'style="max-width:560px;background:#121826;border:1px solid #232d45;border-radius:14px;'
        'font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;">'
        '<tr><td style="padding:22px;">'
        '<div style="color:#e5e9f2;font-size:20px;font-weight:700;">&#9989; All Clear &mdash; ' + esc(date_str) + "</div>"
        '<p style="color:#93a0ba;font-size:15px;line-height:1.6;">' + esc(msg) + "</p>"
        "</td></tr></table></td></tr></table></body></html>"
    )
    return html_body, f"All Clear - {date_str}\n\n{msg}\n"
