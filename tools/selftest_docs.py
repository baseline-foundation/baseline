#!/usr/bin/env python3
"""Self-test gate 25: the readable pages say what their Markdown says, and nothing a document holds can become
markup it did not ask for. Checks the renderer on hostile and ordinary input, then breaks it in scratch copies."""
from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
problems: list[str] = []
count = 0


def ok(label, cond, detail=""):
    global count
    count += 1
    if not cond:
        problems.append(label + (f"\n        {detail}" if detail else ""))


def load(path):
    spec = importlib.util.spec_from_file_location("docs_" + str(abs(hash(path))), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def rules_hold(R) -> list[str]:
    bad = []
    r = lambda md, src="ADOPTING.md": R.render(md, src)[0]
    out = r("Text <script>alert(1)</script> and <img src=x onerror=alert(1)>")
    if "<script" in out or "<img" in out:
        bad.append("raw HTML in a document becomes markup")
    for href in ("javascript:alert(1)", "JaVaScRiPt:alert(1)", "data:text/html,x", "http://example.org/x",
                 "vbscript:x", "../../../etc/passwd"):
        if "href" in r(f"[click]({href})"):
            bad.append(f"a link to {href} is kept")
    if '<a href="https://example.org/x">site</a>' not in r("[site](https://example.org/x)"):
        bad.append("an https link is lost")
    if '<a href="/spec/">' not in r("[spec](spec/baseline-protocol-v0.1.md)"):
        bad.append("a link to a rendered document does not go to its page")
    if '<a href="/examples/x.json">' not in r("[x](examples/x.json)"):
        bad.append("a link to another file in the repository is lost")
    if "<code>&lt;b&gt;</code>" not in r("Use `<b>` here"):
        bad.append("code is not escaped")
    if "<code>" in r("```\n<b>x</b>\n```") and "&lt;b&gt;" not in r("```\n<b>x</b>\n```"):
        bad.append("a code block is not escaped")
    t = r("| a | b |\n|---|---|\n| <i>x</i> | `y` |")
    if "<table>" not in t or "<i>" in t or "<code>y</code>" not in t:
        bad.append("a table is not rendered, or its cells are not escaped")
    n = r("- one\n  - two\n- three")
    if n.count("<ul>") != 2 or n.count("</ul>") != 2:
        bad.append("a nested list is not nested")
    h = R.render("## A\n## A\n### b", "x.md")
    if [x[1] for x in h[1]] != ["a", "a-1", "b"]:
        bad.append("headings do not get unique ids for the contents")
    if not r('## x" onmouseover="alert(1)').startswith('<h2 id="x-onmouseover-alert-1">'):
        bad.append("a heading can break out of its id")
    return bad


R = load(os.path.join(HOME, "tools", "render_docs.py"))
issues = rules_hold(R)
ok("the renderer escapes what it does not render, keeps only safe links, and renders tables, lists and code",
   not issues, "; ".join(issues))
r = subprocess.run([sys.executable, os.path.join(HOME, "tools", "render_docs.py"), "--check"], capture_output=True)
ok("every committed page is exactly what its Markdown renders to", r.returncode == 0, r.stdout.decode()[-300:])
for src, out, _, url in R.DOCS:
    page = open(os.path.join(HOME, out), encoding="utf-8").read()
    ok(f"{out} links back to its Markdown source and supports dark mode",
       f'href="/{src}"' in page and "prefers-color-scheme:dark" in page)

SRC = open(os.path.join(HOME, "tools", "render_docs.py"), encoding="utf-8").read()
MUTATIONS = [
    ("text is not escaped", "    text = html.escape(text, quote=False)\n", ""),
    ("any link scheme is kept", '    if re.match(r"^[a-z][a-z0-9+.-]*:", href, re.I):', "    if False:"),
    ("links may climb out of the repository", '        if full.startswith(".."):\n            return None',
     '        if False:\n            return None'),
    ("code blocks are not escaped", '            out.append("<pre><code>" + html.escape("\\n".join(body), quote=False)',
     '            out.append("<pre><code>" + ("\\n".join(body))'),
]
caught = 0
for what, old, new in MUTATIONS:
    if SRC.count(old) != 1:
        problems.append(f"mutation '{what}': its target is not in render_docs.py exactly once")
        continue
    d = tempfile.mkdtemp(prefix="bl-gate25-")
    os.makedirs(os.path.join(d, "tools"))
    p = os.path.join(d, "tools", "render_docs.py")
    open(p, "w", encoding="utf-8").write(SRC.replace(old, new))
    if rules_hold(load(p)):
        caught += 1
    else:
        problems.append(f"mutation '{what}' went unnoticed")
    shutil.rmtree(d, ignore_errors=True)

if problems:
    for p in problems:
        print(f"  FAIL {p}")
    sys.exit(1)
print(f"  ok   {count} cases: the readable pages match their Markdown, and no document can inject markup or an "
      f"unsafe link; {caught} of {len(MUTATIONS)} mutations caught")
