#!/usr/bin/env python3
"""
Writes coverage/index.html: one page that shows how much Baseline covers and how it decides what applies.

    python3 tools/coverage_page.py           # write the page
    python3 tools/coverage_page.py --check   # fail if the committed page is not what the catalog says

Every number on the page comes from the catalog (crosswalk, coverage, requirements, checks, applicability,
discovery, the management-system clauses) and from the published example record, so the page cannot claim
more than the toolkit holds. The self-test runs --check.
"""
from __future__ import annotations

import glob
import html
import json
import os
import sys

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(HOME, "coverage", "index.html")

SHORT = {  # how each framework is named on the page, and the auditor output for it, if any
    "nist_800_53_r5": ("NIST SP 800-53 Rev. 5", "moderate baseline", "OSCAL package, SSP summary and POA&M"),
    "nist_800_171_r3": ("NIST SP 800-171 Rev. 3", "CUI requirements", "SSP summary and POA&M"),
    "iso_27001_2022": ("ISO/IEC 27001:2022", "Annex A", "Statement of Applicability"),
    "soc2_tsc": ("SOC 2", "all Trust Services Criteria", "controls matrix"),
    "hipaa_security_rule": ("HIPAA Security Rule", "45 CFR 164 Subpart C", "safeguard matrix"),
    "iso_42001": ("ISO/IEC 42001:2023", "AI management, Annex A", "Statement of Applicability"),
    "nist_ai_rmf": ("NIST AI RMF 1.0", "subcategories", "profile"),
}


def load(rel):
    with open(os.path.join(HOME, rel), encoding="utf-8") as fh:
        return json.load(fh)


def evaluated_count() -> int:
    """How many requirements the applicability rules decide (the same count applicability.py --check gives)."""
    sys.path.insert(0, os.path.join(HOME, "tools"))
    import applicability
    req = load("catalog/requirements.json")
    return sum(1 for fw, s in req["frameworks"].items() for e in s["requirements"] if applicability.evaluated(fw, e))


def facts() -> dict:
    cw, cov = load("catalog/crosswalk.json"), load("catalog/coverage.json")
    checks = [load(os.path.relpath(f, HOME)) for f in sorted(glob.glob(os.path.join(HOME, "checks", "chk-*.json")))]
    appl, disc = load("catalog/applicability.json"), load("catalog/discovery.json")
    ms = load("catalog/management-system-clauses.json")
    example = load("examples/example-artifact.json").get("applicability", {})
    fws = []
    for key, f in cov["frameworks"].items():
        n_controls = sum(1 for c in cw["controls"] if c["maps"].get(key))
        name, part, output = SHORT.get(key, (f["name"], "", ""))
        ex = dict((example.get("frameworks") or {}).get(key, {}))
        if ex.get("detail") is not None:
            # Report the example only for the requirements counted here (SOC 2's example also
            # decides the optional categories, which this row does not count).
            ids = {r["id"] for r in f["detail"]}
            states = [d["state"] for d in ex["detail"] if d["id"] in ids]
            ex.update({"evaluated": len(states), "checked": states.count("checked"),
                       "applicable": sum(s in ("checked", "no-check-yet", "scoped-out") for s in states),
                       "question": states.count("question")})
        fws.append({"key": key, "name": name, "part": part, "output": output, "requirements": f["requirements"],
                    "mapped": f["mapped"], "controls": n_controls, "example": ex})
    return {
        "crosswalk": cw["crosswalk_version"], "status": cw.get("crosswalk_status", "seed"),
        "controls": len(cw["controls"]),
        "checks": len(checks), "deterministic": sum(c["kind"] == "deterministic" for c in checks),
        "judgment": sum(c["kind"] == "judgment" for c in checks),
        "requirements": sum(f["requirements"] for f in fws), "mapped": sum(f["mapped"] for f in fws),
        "frameworks": fws,
        "facts": len(disc["facts"]), "rules": len(appl["rules"]),
        "detected": sum("detect" in x for x in disc["facts"]),
        "derived": sum("derived_from" in x and "detect" not in x for x in disc["facts"]),
        "evaluated": evaluated_count(),
        "clauses": {k: len(v["clauses"]) for k, v in ms["standards"].items()},
        "ex_questions": len(example.get("questions", [])),
        "outputs": [(x["name"], x["output"]) for x in fws if x["output"]]
                   + [("ISO 9001:2026", "evidence map (clauses 4-10)")] * ("iso_9001" in ms["standards"]),
    }


CSS = """
:root{--paper:#F7F4ED;--card:#FCFAF5;--ink:#161D2B;--soft:#4C5566;--mute:#5F6878;--accent:#9A6230;--verify:#1E6B4B;
--rule:#DCD5C6;--bar:#E7E0D2;--serif:"Iowan Old Style","Palatino Linotype",Palatino,Georgia,serif;
--mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace}
@media (prefers-color-scheme:dark){:root{--paper:#12161F;--card:#1A2030;--ink:#ECE7DC;--soft:#C3BDB0;--mute:#9AA2B2;
--accent:#E0A868;--verify:#5FC598;--rule:#2E3647;--bar:#2A3142}}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font-family:var(--serif);
font-size:17px;line-height:1.55}
.wrap{max-width:1040px;margin:0 auto;padding:40px 28px 56px}
a{color:inherit}
.eyebrow{font-family:var(--mono);font-size:11px;letter-spacing:.18em;text-transform:uppercase;color:var(--accent)}
h1{font-size:clamp(30px,4.4vw,46px);line-height:1.08;margin:.3em 0 .25em;letter-spacing:-.015em}
.lede{color:var(--soft);max-width:760px;margin:0 0 28px}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:0 0 34px}
.stat{background:var(--card);border:1px solid var(--rule);border-radius:10px;padding:16px 18px}
.stat b{display:block;font-size:34px;line-height:1;font-family:var(--serif)}
.stat span{display:block;margin-top:6px;color:var(--soft);font-size:14px}
h2{font-size:22px;margin:0 0 12px}
.fw{display:grid;grid-template-columns:230px 1fr 120px;gap:14px;align-items:center;padding:10px 0;
border-top:1px solid var(--rule)}
.fw:last-child{border-bottom:1px solid var(--rule)}
.fw .n{font-weight:700}.fw .p{display:block;color:var(--mute);font-size:13px;font-family:var(--mono)}
.track{height:14px;background:var(--bar);border-radius:7px;overflow:hidden}
.fill{height:100%;background:var(--verify);border-radius:7px}
.meta{font-family:var(--mono);font-size:13px;color:var(--soft);margin-top:5px}
.fw .r{text-align:right;font-family:var(--mono);font-size:13px;color:var(--soft)}
.fw .r b{display:block;color:var(--ink);font-size:15px}
.steps{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:8px 0 18px}
.step{background:var(--card);border:1px solid var(--rule);border-radius:10px;padding:16px 18px}
.step .k{font-family:var(--mono);font-size:12px;color:var(--accent);letter-spacing:.1em}
.step h3{margin:6px 0 6px;font-size:18px}.step p{margin:0;color:var(--soft);font-size:15px}
.cols{display:grid;grid-template-columns:1.3fr 1fr;gap:28px;margin-top:34px}
.note{color:var(--mute);font-size:14px;border-top:1px solid var(--rule);padding-top:14px;margin-top:30px}
.chip{display:inline-block;font-family:var(--mono);font-size:12px;border:1px solid var(--rule);border-radius:999px;
padding:2px 9px;margin:3px 4px 0 0;color:var(--soft)}
@media (max-width:760px){.stats{grid-template-columns:repeat(2,1fr)}.fw{grid-template-columns:1fr}.fw .r{text-align:left}
.steps,.cols{grid-template-columns:1fr}}
@media print{body{background:#fff}.wrap{padding:16px}.stat,.step{break-inside:avoid}}
"""


def page(f: dict) -> str:
    e = html.escape
    # Rounded down, so a framework shows 100% only when every requirement is mapped.
    pct = lambda a, b: 0 if not b else 100 * a // b
    rows = []
    for fw in f["frameworks"]:
        ex = fw["example"]
        exline = (f"In the example system: {ex.get('applicable', 0)} apply and {ex.get('checked', 0)} have a Baseline "
                  f"check defined" + (f"; {ex['question']} more wait on an answer to decide" if ex.get("question") else "")
                  if ex.get("evaluated") else "")
        if ex and ex.get("applies") is False:
            exline = "In the example system: does not apply"
        rows.append(
            f'<div class="fw"><div><span class="n">{e(fw["name"])}</span><span class="p">{e(fw["part"])}</span></div>'
            f'<div><div class="track" role="img" aria-label="{fw["mapped"]} of {fw["requirements"]} mapped">'
            f'<div class="fill" style="width:{pct(fw["mapped"], fw["requirements"])}%"></div></div>'
            f'<div class="meta">{fw["mapped"]} of {fw["requirements"]} requirements mapped · {fw["controls"]} Baseline '
            f'controls' + (f' · {e(fw["output"])}' if fw["output"] else "") + "</div>"
            + (f'<div class="meta">{e(exline)}</div>' if exline else "")
            + f'</div><div class="r"><b>{pct(fw["mapped"], fw["requirements"])}%</b>mapped</div></div>')
    cl = f["clauses"]
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Baseline — what it covers</title>
<link rel="canonical" href="https://thebaselinefoundation.org/coverage/">
<link rel="icon" href="/brand/baseline-self-run.svg" type="image/svg+xml">
<meta name="description" content="Baseline links {f['mapped']} requirements across {len(f['frameworks'])} frameworks to {f['controls']} controls and {f['checks']} checks, and works out which apply from the repository and a person's answers.">
<style>{CSS}</style>
</head>
<body>
<main class="wrap">
<div class="eyebrow"><a href="/" style="text-decoration:none">Baseline</a> · Coverage · crosswalk {e(f['crosswalk'])}</div>
<h1>One run. {len(f['frameworks'])} frameworks. {f['mapped']} requirements.</h1>
<p class="lede">Baseline maps every requirement it counts in the frameworks below (the part each row names) to its own
controls and checks, then reads
the repository it runs on, and asks a person what it cannot see, to decide which ones apply. One set of evidence answers all of them, and auditors get their
own formats.</p>

<div class="stats">
<div class="stat"><b>{f['mapped']}</b><span>framework requirements mapped, of {f['requirements']} counted</span></div>
<div class="stat"><b>{f['controls']}</b><span>Baseline controls behind them</span></div>
<div class="stat"><b>{f['checks']}</b><span>checks: {f['deterministic']} run by script, {f['judgment']} answered by a person</span></div>
<div class="stat"><b>{len(f['outputs'])}</b><span>standards with an auditor's output: {e(', '.join(n for n, _ in f['outputs']))}</span></div>
</div>

<h2>What it covers</h2>
{''.join(rows)}

<div class="cols">
<section>
<h2>How it knows what applies</h2>
<div class="steps">
<div class="step"><div class="k">1 · DISCOVER</div><h3>Reads the system</h3><p>Of {f['facts']} facts, {f['detected']} can be
detected from the repository itself (code, packages, pipelines, hosting, data stores, AI agents), citing where each was
seen, and {f['derived']} follow from others. The rest are asked. It cannot see live cloud consoles, identity providers,
endpoints or people.</p></div>
<div class="step"><div class="k">2 · DECIDE</div><h3>Rules, not guesses</h3><p>{f['rules']} rules decide, for each
of {f['evaluated']} requirements, whether it applies. An unknown fact is never taken as no: Baseline asks.</p></div>
<div class="step"><div class="k">3 · TEST</div><h3>Only what applies</h3><p>Checks run for what applies, and the
record says why anything else was left out. The example system had {f['ex_questions']} questions for a person.</p></div>
</div>
</section>
<section>
<h2>Also judged clause by clause</h2>
<p style="color:var(--soft);margin:0 0 8px">Management-system clauses, from one register of documents and records,
judged separately for each standard:</p>
<span class="chip">ISO 27001: {cl.get('iso_27001', 0)} clauses</span>
<span class="chip">ISO 42001: {cl.get('iso_42001', 0)} clauses</span>
<span class="chip">ISO 9001:2026: {cl.get('iso_9001', 0)} clauses</span>
<p style="color:var(--soft);margin:12px 0 0;font-size:15px">Results are Met, Partial, Missing, Needs a person or Not
applicable. Clauses that need a person's judgment are never Met by software alone.</p>
</section>
</div>

<p class="note">The mappings are Baseline's {e(f['status'])} proposals, open for review. The mappings were drafted with AI
assistance and are not yet independently reviewed; check them against each standard's own text. "Mapped" means a
requirement is linked to a Baseline control. It does not mean a system meets it; a run shows that. "Counted" means the part of each framework Baseline maps in full: the SP 800-53 moderate baseline's
controls and control enhancements, and the current SP 800-171 requirements; every requirement of the other frameworks is counted, including the
optional SOC 2 categories. A Baseline record shows evidence. It is not a certification:
only an accredited body certifies. Every number on this page is generated from the published catalog
(<a href="/catalog/coverage.json">coverage.json</a>, <a href="/catalog/crosswalk.json">crosswalk.json</a>,
<a href="/checks/">the checks</a>).</p>
</main>
</body>
</html>
"""


WORDS = {44: "Forty-four", 70: "seventy", 71: "seventy-one", 72: "seventy-two", 73: "seventy-three", 74: "seventy-four",
         80: "eighty", 81: "eighty-one", 82: "eighty-two", 107: "a hundred and seven", 108: "a hundred and eight", 109: "a hundred and nine"}


def typed_counts(f: dict) -> list:
    """Counts typed by hand into other pages, which must agree with the catalog."""
    def read(rel):
        try:
            with open(os.path.join(HOME, rel), encoding="utf-8") as fh:
                return fh.read()
        except OSError:
            return ""
    want = [("index.html", f"<p>{f['controls']} Baseline controls"), ("index.html", f"Registry · {f['checks']} checks"),
            ("index.html", f"works out which of {f['evaluated']} requirements"),
            ("README.md", f"{f['controls']} controls covering"), ("checks/index.html", f"<span>{f['checks']} checks ·")]
    for n, key in ((f["deterministic"], "automatic checks"), (f["judgment"], "answered by a person")):
        w = WORDS.get(n)
        want.append(("index.html", f"{w.lower() if w else n} {key}" if key.startswith("answered") else f"{w or n} {key}"))
    want.append(("index.html", f"{f['detected']} of {f['facts']} facts can be detected"))
    return [f"{rel} does not say {text!r}" for rel, text in want if text not in read(rel)]


def main():
    f = facts()
    text = page(f)
    if "--check" in sys.argv[1:]:
        stale = typed_counts(f)
        if stale:
            print("other pages disagree with the catalog:\n  " + "\n  ".join(stale))
            return 1
        try:
            with open(OUT, encoding="utf-8") as fh:
                current = fh.read()
        except OSError:
            current = ""
        if current != text:
            print("coverage/index.html is not what the catalog says: run python3 tools/coverage_page.py")
            return 1
        print("ok: coverage/index.html matches the catalog")
        return 0
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(f"wrote {os.path.relpath(OUT, HOME)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
