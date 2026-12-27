#!/usr/bin/env python3
"""
Writes readable HTML pages for the Markdown documents people read on the site.

    python3 tools/render_docs.py           # write the pages
    python3 tools/render_docs.py --check   # fail if a committed page is not what its Markdown says

The Markdown stays the source: tools and agents read it, and it is what is versioned. Each page is rendered
from it, with a table of contents, linkable headings, the site's look, dark mode and print styles. The
renderer handles the Markdown these documents use (headings, paragraphs, nested lists, tables, code,
quotes, emphasis, links) with the standard library only, and escapes everything it does not render, so a
document can never inject markup. The self-test runs --check.
"""
from __future__ import annotations

import html
import os
import re
import sys

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# (Markdown source, page written, page title, its address on the site)
DOCS = [
    ("spec/baseline-protocol-v0.1.md", "spec/index.html", "The Baseline Protocol", "/spec/"),
    ("ADOPTING.md", "adopting/index.html", "Adopting Baseline", "/adopting/"),
    ("CHANGELOG.md", "changelog/index.html", "Changelog", "/changelog/"),
    ("examples/iso_27001-statement-of-applicability.md", "examples/iso_27001-statement-of-applicability.html",
     "Example: ISO 27001 Statement of Applicability", "/examples/iso_27001-statement-of-applicability.html"),
    ("examples/iso_42001-statement-of-applicability.md", "examples/iso_42001-statement-of-applicability.html",
     "Example: ISO 42001 Statement of Applicability", "/examples/iso_42001-statement-of-applicability.html"),
    ("examples/iso_9001-evidence-map.md", "examples/iso_9001-evidence-map.html",
     "Example: ISO 9001 evidence map", "/examples/iso_9001-evidence-map.html"),
    ("examples/soc2-controls-matrix.md", "examples/soc2-controls-matrix.html",
     "Example: SOC 2 controls matrix", "/examples/soc2-controls-matrix.html"),
    ("examples/hipaa-safeguard-matrix.md", "examples/hipaa-safeguard-matrix.html",
     "Example: HIPAA safeguard matrix", "/examples/hipaa-safeguard-matrix.html"),
    ("examples/nist_800_53-ssp-and-poam.md", "examples/nist_800_53-ssp-and-poam.html",
     "Example: SP 800-53 SSP summary and POA&M", "/examples/nist_800_53-ssp-and-poam.html"),
    ("examples/nist_800_171-ssp-and-poam.md", "examples/nist_800_171-ssp-and-poam.html",
     "Example: SP 800-171 SSP summary and POA&M", "/examples/nist_800_171-ssp-and-poam.html"),
    ("examples/nist_ai_rmf-profile.md", "examples/nist_ai_rmf-profile.html",
     "Example: NIST AI RMF profile", "/examples/nist_ai_rmf-profile.html"),
]
RENDERED = {src: url for src, _, _, url in DOCS}


def slug(text: str, seen: dict) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", re.sub(r"<[^>]+>", "", text).lower()).strip("-") or "section"
    n = seen.get(s, 0)
    seen[s] = n + 1
    return s if n == 0 else f"{s}-{n}"


DROPPED: list = []  # links left as plain text, reported as warnings


def link_target(href: str, src: str) -> str | None:
    """Where a link in the Markdown at src should go on the site, or None to drop the link (keep the text)."""
    href = href.strip()
    # A backslash, whitespace or control character can make a browser read a link differently from
    # how it looks here (a backslash counts as a slash), so such a link is never kept.
    if re.search(r"[\\\s\x00-\x1f\x7f]", href):
        DROPPED.append((src, href))
        return None
    if re.match(r"^(https://|mailto:)", href, re.I):
        return href
    if re.match(r"^[a-z][a-z0-9+.-]*:", href, re.I):  # any other scheme (javascript:, data:, http:) is not linked
        DROPPED.append((src, href))
        return None
    if href.startswith("#"):
        return href
    path, _, frag = href.partition("#")
    base = "" if path.startswith("/") else os.path.dirname(src)
    full = os.path.normpath(os.path.join(base, path.lstrip("/"))).replace(os.sep, "/")
    if full.startswith("..") or full.startswith("/"):
        DROPPED.append((src, href))
        return None
    frag = f"#{frag}" if frag else ""
    if full in RENDERED:
        return RENDERED[full] + frag
    on_disk = os.path.join(HOME, full)
    if os.path.isdir(on_disk):
        # a folder the site serves only if it has a page; otherwise its README
        if os.path.isfile(os.path.join(on_disk, "index.html")):
            return "/" + full.rstrip("/") + "/" + frag
        if os.path.isfile(os.path.join(on_disk, "README.md")):
            return "/" + full.rstrip("/") + "/README.md" + frag
    return "/" + full + frag


def inline(text: str, src: str) -> str:
    """Inline Markdown to HTML. Text is escaped first; only the constructs below become markup."""
    out, codes = [], []

    def keep_code(m):
        codes.append(m.group(1))
        return f"\x00{len(codes) - 1}\x00"
    text = re.sub(r"`([^`]+)`", keep_code, text)
    links = []

    def keep_link(m):
        links.append((m.group(1), m.group(2)))
        return f"\x01{len(links) - 1}\x01"
    text = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", keep_link, text)
    text = re.sub(r"<(https://[^>\s]+)>", lambda m: keep_link(re.match(r"(.*)\x02(.*)", m.group(1) + "\x02"
                                                                        + m.group(1))), text)
    # Entities the Markdown writes (&lt;) are shown as the characters they stand for, then escaped once.
    text = html.escape(html.unescape(text), quote=False)
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<![\w*])\*([^*\n]+)\*(?![\w*])", r"<em>\1</em>", text)
    text = re.sub(r"(?<![\w_])_([^_\n]+)_(?![\w_])", r"<em>\1</em>", text)

    def put_link(m):
        label, href = links[int(m.group(1))]
        label = re.sub(r"\x00(\d+)\x00", lambda c: "`" + codes[int(c.group(1))] + "`", label)
        label_html = inline(label, src)
        target = link_target(href, src)
        if target is None:
            return label_html
        return f'<a href="{html.escape(target, quote=True)}">{label_html}</a>'
    text = re.sub(r"\x01(\d+)\x01", put_link, text)
    text = re.sub(r"\x00(\d+)\x00", lambda m: f"<code>{html.escape(codes[int(m.group(1))], quote=False)}</code>",
                  text)
    return text


def render(md: str, src: str) -> tuple[str, list]:
    """(body HTML, table of contents [(level, id, text)])."""
    # \x00-\x02 are the renderer's own placeholders; a document cannot use them.
    lines = re.sub(r"[\x00-\x02]", "", md.replace("\r\n", "\n")).split("\n")
    out, toc, seen = [], [], {}
    i, para = 0, []
    list_stack = []  # (indent, tag)

    def flush_para():
        if para:
            out.append("<p>" + inline(" ".join(x.strip() for x in para), src) + "</p>")
            para.clear()

    def close_lists(to_indent=-1):
        while list_stack and list_stack[-1][0] > to_indent:
            out.append(f"</li></{list_stack.pop()[1]}>")

    while i < len(lines):
        line = lines[i]
        fence = re.match(r"^(\s*)(`{3,}|~{3,})(.*)$", line)
        if fence:
            flush_para()
            if not (list_stack and len(fence.group(1)) > list_stack[-1][0]):  # a fence indented under an item stays in it
                close_lists()
            mark, body = fence.group(2), []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith(mark):
                body.append(lines[i])
                i += 1
            out.append("<pre><code>" + html.escape("\n".join(body), quote=False) + "</code></pre>")
            i += 1
            continue
        h = re.match(r"^(#{1,6})\s+(.*?)(?:\s+#+)?\s*$", line)
        if h:
            flush_para()
            close_lists()
            level, text = len(h.group(1)), inline(h.group(2), src)
            hid = slug(h.group(2), seen)
            if level in (2, 3):
                toc.append((level, hid, text))
            out.append(f'<h{level} id="{hid}">{text}<a class="anchor" href="#{hid}" aria-label="Link to this section">#</a>'
                       f"</h{level}>")
            i += 1
            continue
        if re.match(r"^\s*(-{3,}|\*{3,}|_{3,})\s*$", line):
            flush_para()
            close_lists()
            out.append("<hr>")
            i += 1
            continue
        if line.lstrip().startswith("|") and i + 1 < len(lines) and re.match(r"^\s*\|?\s*:?-{2,}", lines[i + 1]):
            flush_para()
            close_lists()
            split = lambda r: [c.strip() for c in re.split(r"(?<!\\)\|", r.strip().strip("|"))]
            head = split(line)
            i += 2
            rows = []
            while i < len(lines) and lines[i].lstrip().startswith("|"):
                rows.append(split(lines[i]))
                i += 1
            t = ['<div class="table"><table><thead><tr>'] + [f"<th>{inline(c, src)}</th>" for c in head] + [
                "</tr></thead><tbody>"]
            for r in rows:
                t.append("<tr>" + "".join(f"<td>{inline(c.replace(chr(92) + '|', '|'), src)}</td>" for c in r) + "</tr>")
            t.append("</tbody></table></div>")
            out.append("".join(t))
            continue
        q = re.match(r"^\s*>\s?(.*)$", line)
        if q:
            flush_para()
            close_lists()
            body = []
            while i < len(lines) and re.match(r"^\s*>", lines[i]):
                body.append(re.sub(r"^\s*>\s?", "", lines[i]))
                i += 1
            inner, _ = render("\n".join(body), src)
            out.append(f"<blockquote>{inner}</blockquote>")
            continue
        item = re.match(r"^(\s*)([-*+]|\d+[.)])\s+(.*)$", line)
        if item:
            flush_para()
            indent, tag = len(item.group(1)), ("ol" if item.group(2)[0].isdigit() else "ul")
            if not list_stack or indent > list_stack[-1][0]:
                out.append(f"<{tag}><li>")
                list_stack.append((indent, tag))
            else:
                close_lists(indent)
                if list_stack and list_stack[-1][0] == indent:
                    out.append("</li><li>")
                else:
                    out.append(f"<{tag}><li>")
                    list_stack.append((indent, tag))
            text = [item.group(3)]
            i += 1
            while i < len(lines) and lines[i].strip() and not re.match(r"^\s*([-*+]|\d+[.)])\s+", lines[i]) \
                    and not lines[i].lstrip().startswith(("|", "#", "```", ">")) \
                    and (len(lines[i]) - len(lines[i].lstrip())) > indent:
                text.append(lines[i].strip())
                i += 1
            out.append(inline(" ".join(text), src))
            continue
        if not line.strip():
            flush_para()
            if list_stack:
                # a blank line ends the list unless the next line continues it (more indented, or another item)
                j = i + 1
                while j < len(lines) and not lines[j].strip():
                    j += 1
                nxt = lines[j] if j < len(lines) else ""
                ind = len(nxt) - len(nxt.lstrip())
                if not (nxt.strip() and (re.match(r"^\s*([-*+]|\d+[.)])\s+", nxt) or ind > list_stack[0][0])):
                    close_lists()
                elif not re.match(r"^\s*([-*+]|\d+[.)])\s+", nxt) and ind > list_stack[-1][0] \
                        and not nxt.lstrip().startswith(("```", "~~~")):
                    # an indented paragraph inside the current item
                    block = []
                    i = j
                    while i < len(lines) and lines[i].strip() and (len(lines[i]) - len(lines[i].lstrip())) > \
                            list_stack[-1][0] and not re.match(r"^\s*([-*+]|\d+[.)])\s+", lines[i]):
                        block.append(lines[i].strip())
                        i += 1
                    out.append("<p>" + inline(" ".join(block), src) + "</p>")
                    continue
            i += 1
            continue
        if list_stack and (len(line) - len(line.lstrip())) == 0:
            close_lists()
        para.append(line)
        i += 1
    flush_para()
    close_lists()
    return "\n".join(out), toc


CSS = """
:root{--paper:#F7F4ED;--card:#FCFAF5;--ink:#161D2B;--soft:#3F4859;--mute:#5F6878;--accent:#9A6230;--rule:#DCD5C6;
--code:#EFE9DC;--serif:"Iowan Old Style","Palatino Linotype",Palatino,Georgia,serif;
--mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace}
@media (prefers-color-scheme:dark){:root{--paper:#12161F;--card:#1A2030;--ink:#ECE7DC;--soft:#CFC9BC;--mute:#9AA2B2;
--accent:#E0A868;--rule:#2E3647;--code:#232A3A}}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--paper);color:var(--ink);font-family:var(--serif);font-size:17.5px;line-height:1.62}
.layout{display:grid;grid-template-columns:260px minmax(0,760px);gap:48px;max-width:1120px;margin:0 auto;padding:36px 28px 64px}
nav.toc{position:sticky;top:24px;align-self:start;max-height:calc(100vh - 48px);overflow:auto;font-size:14px;
border-right:1px solid var(--rule);padding-right:18px}
nav.toc a{display:block;text-decoration:none;color:var(--soft);padding:3px 0;line-height:1.35}
nav.toc a.l3{padding-left:14px;font-size:13px;color:var(--mute)}
nav.toc a:hover{color:var(--accent)}
.eyebrow{font-family:var(--mono);font-size:11px;letter-spacing:.16em;text-transform:uppercase;color:var(--accent)}
.eyebrow a{color:inherit;text-decoration:none}
article h1{font-size:clamp(28px,4vw,40px);line-height:1.1;margin:.35em 0 .5em;letter-spacing:-.015em}
article h2{font-size:25px;margin:1.9em 0 .5em;padding-top:.6em;border-top:1px solid var(--rule)}
article h3{font-size:19px;margin:1.5em 0 .4em}article h4{font-size:17px;margin:1.2em 0 .3em}
.anchor{margin-left:.4em;color:var(--mute);text-decoration:none;opacity:0;font-size:.8em}
h1:hover .anchor,h2:hover .anchor,h3:hover .anchor,h4:hover .anchor,.anchor:focus{opacity:1}
a{color:var(--accent)}
code{font-family:var(--mono);font-size:.86em;background:var(--code);padding:.08em .35em;border-radius:4px}
pre{background:var(--code);padding:14px 16px;border-radius:8px;overflow:auto;font-size:14px;line-height:1.5}
pre code{background:none;padding:0}
blockquote{margin:1em 0;padding:.2em 1em;border-left:3px solid var(--accent);color:var(--soft)}
.table{overflow-x:auto;margin:1em 0}table{border-collapse:collapse;font-size:14.5px;min-width:100%}
th,td{border:1px solid var(--rule);padding:6px 9px;text-align:left;vertical-align:top}th{background:var(--card)}
ul,ol{padding-left:1.4em}li{margin:.2em 0}hr{border:0;border-top:1px solid var(--rule);margin:2em 0}
hr+h2{border-top:0;margin-top:0;padding-top:0}
.fictional{margin:0 0 18px;padding:10px 14px;border:1px solid var(--rule);border-left:3px solid var(--accent);
background:var(--card);font-family:var(--mono);font-size:13px;color:var(--soft)}
.source{margin-top:40px;padding-top:14px;border-top:1px solid var(--rule);color:var(--mute);font-size:14px}
@media (max-width:900px){.layout{grid-template-columns:1fr;gap:12px}nav.toc{position:static;max-height:none;
border-right:0;border-bottom:1px solid var(--rule);padding:0 0 12px}}
@media print{nav.toc{display:none}.layout{display:block;padding:0}body{background:#fff;color:#000;font-size:11.5pt}
a{color:#000}.anchor{display:none}h2{break-after:avoid}pre,table{break-inside:avoid}}
"""


def page(src: str, title: str, url: str) -> str:
    with open(os.path.join(HOME, src), encoding="utf-8") as fh:
        body, toc = render(fh.read(), src)
    nav = "".join(f'<a class="l{lvl}" href="#{hid}">{re.sub(r"<[^>]+>", "", text)}</a>' for lvl, hid, text in toc)
    e = html.escape
    banner = ('<p class="fictional">Example: a fictional system, acme-api. Its results show what the output looks '
              'like; they say nothing about any real organization.</p>\n') if src.startswith("examples/") else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{e(title)} — Baseline</title>
<link rel="canonical" href="https://thebaselinefoundation.org{e(url)}">
<link rel="alternate" type="text/markdown" href="/{e(src)}">
<link rel="icon" href="/brand/baseline-self-run.svg" type="image/svg+xml">
<style>{CSS}</style>
</head>
<body>
<div class="layout">
<nav class="toc" aria-label="Contents"><div class="eyebrow"><a href="/">Baseline</a></div>{nav}</nav>
<article>
{banner}{body}
<p class="source">This page is rendered from <a href="/{e(src)}">{e(src)}</a>, which is the source: tools and agents
read that file, and it is the version that counts.</p>
</article>
</div>
</body>
</html>
"""


def main():
    check = "--check" in sys.argv[1:]
    bad = 0
    for src, out, title, url in DOCS:
        text = page(src, title, url)
        path = os.path.join(HOME, out)
        if check:
            try:
                current = open(path, encoding="utf-8").read()
            except OSError:
                current = ""
            if current != text:
                print(f"{out} is not what {src} says: run python3 tools/render_docs.py")
                bad += 1
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"wrote {out}")
    for where, href in sorted(set(DROPPED)):
        print(f"{where}: link {href!r} is shown as plain text (only https, mailto and links within the repository are kept)")
        bad += check
    if check:
        for problem in broken_links():
            print(problem)
            bad += 1
    if check and not bad:
        print(f"ok: {len(DOCS)} rendered pages match their Markdown, and every link in them resolves")
    return 1 if bad else 0


def broken_links() -> list:
    """Every link within the site from a rendered page must reach a file in the repository, and an anchor on it."""
    pages = {out: open(os.path.join(HOME, out), encoding="utf-8").read() for _, out, _, _ in DOCS}
    by_url = {url: out for _, out, _, url in DOCS}
    ids = {out: set(re.findall(r'\sid="([^"]+)"', text)) for out, text in pages.items()}
    problems = []
    for out, text in pages.items():
        for href in re.findall(r'<a href="([^"]+)"', text):
            href = html.unescape(href)
            if href.startswith(("https://", "mailto:")):
                continue
            path, _, frag = href.partition("#")
            if not path:
                target = out
            elif path in by_url:
                target = by_url[path]
            else:
                rel = path.lstrip("/")
                target = rel + "index.html" if rel.endswith("/") or not rel else rel
                if not os.path.isfile(os.path.join(HOME, target)):
                    problems.append(f"{out}: link {href} reaches nothing in the repository")
                    continue
            if frag and target in ids and frag not in ids[target]:
                problems.append(f"{out}: link {href} names an anchor {target} does not have")
    return problems


if __name__ == "__main__":
    sys.exit(main())
