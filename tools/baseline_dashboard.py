#!/usr/bin/env python3
"""Baseline dashboard: one self-contained HTML page from one Baseline record.

    python3 tools/baseline_dashboard.py artifact.json baseline-dashboard.html

Run it where the record already is. It reads the record and writes one HTML file, and that is all: it makes no
network call, and the page it writes loads nothing from anywhere. Open the page in a browser on the same machine,
or keep it wherever the record itself may be kept. What the page holds is a summary of the record: statuses,
counts, and each control's title. It holds no file contents, no evidence and no secrets, because the record holds
none.

The page shows how many of the requirements that apply are evidenced as met, waiting on a person's answer, or
held back by a failing control, for each standard and in all; and each Baseline control's status, with a list, opened
from the control, of every requirement it serves, by standard, and where that requirement stands. It is not a
compliance score: only an auditor decides that. Python 3.9 or newer, standard library only.
"""
import collections
import html
import json
import os
import re
import sys

NAMES = {"nist_800_53_r5": "NIST SP 800-53 (moderate)", "nist_800_171_r3": "NIST SP 800-171 Rev 3",
         "iso_27001_2022": "ISO 27001 Annex A", "soc2_tsc": "SOC 2", "hipaa_security_rule": "HIPAA Security Rule",
         "iso_42001": "ISO 42001 Annex A", "nist_ai_rmf": "NIST AI RMF"}
BUCKET = {"exception": "failing", "partial": "failing", "undetermined": "undecided",
          "awaiting-attestation": "waiting", "deviation-accepted": "accepted", "satisfied": "met",
          "no-check-defined": "not_tested"}
ORDER = ["failing", "undecided", "waiting", "accepted", "not_tested", "met"]
LABEL = {"met": "Met", "waiting": "Waiting on an answer", "failing": "Failing", "undecided": "Undecided",
         "not_tested": "Not tested here", "accepted": "Risk accepted"}
STATUS = {"satisfied": "Passes", "awaiting-attestation": "Waiting on an answer", "exception": "Failing",
          "partial": "Partly failing", "undetermined": "Could not decide", "deviation-accepted": "Risk accepted",
          "not-applicable": "Does not apply", "no-check-defined": "No check yet"}
STATUS_ORDER = ["Failing", "Partly failing", "Could not decide", "Waiting on an answer", "Risk accepted",
                "No check yet", "Passes", "Does not apply"]
CHIP = {"Passes": "ok", "Waiting on an answer": "warn", "Failing": "bad", "Partly failing": "bad"}


def summarize(a: dict):
    fw = (a.get("applicability") or {}).get("frameworks") or {}
    stds = []
    for key, name in NAMES.items():
        detail = (fw.get(key) or {}).get("detail", [])
        c = collections.Counter()
        for x in detail:
            st = x.get("state")
            if st == "not-applicable":
                c["not_applicable"] += 1
            elif st == "question":
                c["question"] += 1   # whether it applies is still to be decided: not counted as applying
            elif st != "checked":
                c["not_tested" if st in ("scoped-out", "no-check-yet") else "undecided"] += 1
            else:
                live = [k.get("status") for k in x.get("controls", []) if k.get("status") != "not-applicable"]
                buckets = [BUCKET.get(s, "undecided") for s in live] or ["not_tested"]
                c[min(buckets, key=ORDER.index)] += 1
        applies = sum(v for k, v in c.items() if k not in ("not_applicable", "question"))
        stds.append({"name": name, "applies": applies, "not_applicable": c["not_applicable"],
                     "question": c["question"], "total": len(detail),
                     **{k: c[k] for k in ORDER}})
    serves = collections.Counter()
    reqs = collections.defaultdict(list)
    for key, f in fw.items():
        for x in f.get("detail", []):
            st = x.get("state")
            if st in ("not-applicable", "question"):
                continue
            if st == "checked":
                live = [k.get("status") for k in x.get("controls", []) if isinstance(k, dict) and k.get("status") != "not-applicable"]
                overall = min([BUCKET.get(s, "undecided") for s in live] or ["not_tested"], key=ORDER.index)
            else:
                overall = "not_tested" if st in ("scoped-out", "no-check-yet") else "undecided"
            for k in x.get("controls", []) if isinstance(x.get("controls"), list) else []:
                if isinstance(k, dict):
                    serves[k.get("id")] += 1
                    reqs[k.get("id")].append({"standard": NAMES.get(key, key), "id": str(x.get("id", "")),
                                              "title": str(x.get("title", "")), "overall": overall})
    checks = {k.get("id"): k for k in a.get("checks", [])}
    ctl = []
    for c in a.get("controls", []):
        ks = [checks[i] for i in c.get("checks", []) if i in checks]
        ctl.append({"id": c.get("id", ""), "title": c.get("title", ""),
                    "status": STATUS.get(c.get("status_detail"), str(c.get("status_detail"))),
                    "pass": sum(k.get("status") == "pass" for k in ks),
                    "fail": sum(k.get("status") == "fail" for k in ks),
                    "wait": sum(k.get("status") == "requires-attestation" for k in ks),
                    "serves": serves[c.get("id")], "reqs": reqs[c.get("id")]})
    ctl.sort(key=lambda r: (STATUS_ORDER.index(r["status"]) if r["status"] in STATUS_ORDER else 99, -r["serves"]))
    return stds, ctl


def bar(r: dict, big: bool = False) -> str:
    total = r["applies"]
    if not total:
        return '<div class="bar%s"></div>' % (" big" if big else "")
    parts = "".join(f'<span class="c-{k}" style="width:{100 * r[k] / total:.3f}%" title="{r[k]} {LABEL[k].lower()}"></span>'
                    for k in ORDER[::-1] if r[k])
    label = ", ".join(f"{r[k]} {LABEL[k].lower()}" for k in ORDER[::-1] if r[k]) + f" of {total}"
    return f'<div class="bar{" big" if big else ""}" role="img" aria-label="{html.escape(label)}">{parts}</div>'


CSS = """
:root{--bg:#F7F4ED;--panel:#FCFAF5;--fg:#161D2B;--muted:#5F6878;--line:#DCD5C6;--ok:#1E6B4B;--warn:#A9782A;
--bad:#A3302A;--grey:#B9B4A8;--ref:#7C8597}
@media (prefers-color-scheme:dark){:root{--bg:#12161F;--panel:#1A2030;--fg:#ECE7DC;--muted:#9AA2B2;--line:#2E3647;
--ok:#5FC598;--warn:#E0A868;--bad:#F08A80;--grey:#4A5364;--ref:#8D97A8}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font-family:-apple-system,BlinkMacSystemFont,
"Segoe UI",Roboto,Helvetica,Arial,sans-serif;font-size:16px;line-height:1.5}
.wrap{max-width:1100px;margin:0 auto;padding:28px 22px 60px}
.top{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:8px}
h1{font-family:Georgia,"Times New Roman",serif;font-weight:400;font-size:32px;margin:0}
.sys{font-size:13px;color:var(--muted);border:1px solid var(--line);border-radius:8px;padding:4px 10px}
.lede{color:var(--muted);max-width:70ch;margin:10px 0 24px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin-bottom:24px}
.card,.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:18px}
.card .k{font-size:13px;color:var(--muted)}.card .v{font-family:Georgia,serif;font-size:34px;line-height:1.1;margin-top:6px;
font-variant-numeric:tabular-nums}.card .s{font-size:13px;color:var(--muted);margin-top:4px}
.panel{margin-bottom:24px}h2{font-size:18px;margin:0 0 4px}.sub{font-size:13px;color:var(--muted);margin:0 0 14px}
.bar{display:flex;height:22px;border-radius:11px;overflow:hidden;background:var(--line)}.bar.big{height:30px;border-radius:15px}
.bar span{display:block;height:100%}.c-met{background:var(--ok)}.c-waiting{background:var(--warn)}.c-failing{background:var(--bad)}
.c-undecided,.c-not_tested{background:var(--grey)}.c-accepted{background:var(--ref)}
.legend{display:flex;flex-wrap:wrap;gap:6px 16px;font-size:13px;color:var(--muted);margin-top:10px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:6px;vertical-align:-1px}
.std{display:grid;grid-template-columns:minmax(150px,230px) 1fr 64px;gap:6px 14px;align-items:center;padding:10px 0;
border-top:1px solid var(--line)}.std:first-child{border-top:0}.std .n{font-weight:600}
.std .m{font-size:13px;color:var(--muted);font-variant-numeric:tabular-nums}.std .p{text-align:right;font-family:Georgia,serif;
font-size:22px;font-variant-numeric:tabular-nums}
@media (max-width:560px){.nums{grid-template-columns:repeat(2,1fr)}.std{grid-template-columns:1fr 56px}.std .b{grid-column:1/-1;grid-row:2}}
.tools{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:10px}
select{font:inherit;font-size:14px;padding:6px 8px;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--fg)}
.tw{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:15px}th{text-align:left;font-size:13px;color:var(--muted);
font-weight:600;padding:8px;border-bottom:1px solid var(--line);white-space:nowrap}td{padding:8px;border-bottom:1px solid var(--line);
vertical-align:top;font-variant-numeric:tabular-nums}.num{text-align:right}
.chip{display:inline-block;padding:2px 8px;border-radius:10px;font-size:13px;white-space:nowrap;border:1px solid var(--line)}
.chip.ok{color:var(--ok);border-color:var(--ok)}.chip.warn{color:var(--warn);border-color:var(--warn)}.chip.bad{color:var(--bad);border-color:var(--bad)}
.score{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px;margin-bottom:24px}.score .panel{margin:0}
.nums{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin:6px 0 14px}.nums .k{font-size:12px;color:var(--muted)}
.nums .v{font-family:Georgia,serif;font-size:30px;line-height:1.1;font-variant-numeric:tabular-nums}.mt{margin:10px 0 0}
.nx{margin:6px 0 0;padding-left:22px}.nx li{margin:6px 0}
.foot{font-size:13px;color:var(--muted);max-width:80ch}
button.open{all:unset;cursor:pointer;display:inline-flex;align-items:center;gap:6px;font-weight:600;color:var(--fg);white-space:nowrap}
button.open:focus-visible{outline:2px solid var(--fg);outline-offset:2px;border-radius:2px}
button.open .caret::before{content:"\\25B8";color:var(--muted)}button.open[aria-expanded=true] .caret::before{content:"\\25BE"}
tr.reqs td{background:var(--bg)}.grp{margin:6px 0 14px}.grp h3{font-size:13px;font-weight:600;color:var(--muted);margin:0 0 4px}
.grp ul{list-style:none;margin:0;padding:0}.grp li{display:grid;grid-template-columns:9em 1fr auto;gap:4px 12px;align-items:baseline;
padding:4px 0;border-top:1px solid var(--line)}.grp .rid{font-weight:600;font-variant-numeric:tabular-nums}
@media (max-width:560px){.grp li{grid-template-columns:1fr auto}.grp .rt{grid-column:1/-1;grid-row:2}}
@media print{tr.reqs{display:none}}
"""


def next_panel(a: dict) -> str:
    """The next five controls worth working on, as tools/baseline_next.py ranks them."""
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import baseline_next  # noqa: E402 - beside this file in the toolkit
    except ImportError:
        return ""
    p = baseline_next.plan(a, 5)
    if not p["next"]:
        return ""
    items = "".join(
        f'<li><b>{html.escape(str(r["control"]))}</b> {html.escape(str(r["title"]))}<span class="foot"> · about {r["gain"]} more '
        f'requirement{"s" if r["gain"] != 1 else ""} met · needs {r["needs"]} '
        f'{"answer" if r["needs"] == 1 else "answers or fixes"}</span></li>' for r in p["next"])
    return ('<section class="panel"><h2>Next five</h2><p class="sub">The controls that would raise the number most for '
            'each answer or fix they still need. Run <code>tools/baseline_next.py</code> on this record for each '
            'check\'s question, the evidence it needs and a template to start from. A person approves every document '
            'and answers every judgment check; an AI may only draft.</p><ol class="nx">' + items + '</ol></section>')


REQ_CHIP = {"met": "ok", "waiting": "warn", "failing": "bad"}


def _natural(v: str):
    return [int(p) if p.isdigit() else p for p in re.split(r"(\d+)", v)]


def req_list(reqs: list) -> str:
    """The requirements one control serves, grouped by standard in the usual order, each with where it stands."""
    if not reqs:
        return '<p class="sub">This control serves no requirement that applies here.</p>'
    e = html.escape
    order = list(NAMES.values())
    out = []
    by = collections.defaultdict(list)
    for q in reqs:
        by[q["standard"]].append(q)
    for std in sorted(by, key=lambda n: order.index(n) if n in order else 99):
        items = sorted(by[std], key=lambda q: _natural(q["id"]))
        lis = "".join(f'<li><span class="rid">{e(q["id"])}</span><span class="rt">{e(q["title"])}</span>'
                      f'<span class="chip {REQ_CHIP.get(q["overall"], "")}">{LABEL[q["overall"]]}</span></li>' for q in items)
        out.append(f'<div class="grp"><h3>{e(std)} · {len(items)}</h3><ul>{lis}</ul></div>')
    return "".join(out)


def page(a: dict) -> str:
    stds, ctl = summarize(a)
    t = {k: sum(s[k] for s in stds) for k in ORDER + ["applies", "not_applicable", "question", "total"]}
    pct = round(100 * t["met"] / t["applies"], 1) if t["applies"] else 0
    cc = collections.Counter(r["status"] for r in ctl)
    c_total = len(ctl)
    c_apply = c_total - cc["Does not apply"]
    c_pass = cc["Passes"]
    c_wait = cc["Waiting on an answer"]
    c_fail = cc["Failing"] + cc["Partly failing"]
    c_pct = round(100 * c_pass / c_apply, 1) if c_apply else 0
    links = sum(r["serves"] for r in ctl)
    cbar = {"applies": c_apply, "met": c_pass, "waiting": c_wait, "failing": c_fail,
            "undecided": cc["Could not decide"], "accepted": cc["Risk accepted"], "not_tested": cc["No check yet"]}
    maybe = (f' {t["question"]} more may apply, once a question about the system is answered.' if t["question"] else "")
    e = html.escape
    subj, run = a.get("subject") or {}, a.get("run") or {}
    system = e(str(subj.get("name", "this system")))
    when = e(str(run.get("finished", ""))[:10])
    rows = []
    for s in stds:
        m = (f'{s["met"]} met of {s["applies"]} that apply ({s["total"]} in the standard) · {s["waiting"]} waiting · {s["failing"]} failing'
             + (f' · {s["question"]} may apply' if s["question"] else "") if s["applies"]
             else f'Does not apply: all {s["not_applicable"]} ruled out')
        p = f'{round(100 * s["met"] / s["applies"], 1)}%' if s["applies"] else "n/a"
        rows.append(f'<div class="std"><div><div class="n">{e(s["name"])}</div><div class="m">{m}</div></div>'
                    f'<div class="b">{bar(s)}</div><div class="p">{p}</div></div>')
    trs = "".join(
        f'<tr data-status="{e(r["status"])}"><td><button type="button" class="open" aria-expanded="false" '
        f'aria-controls="r-{e(r["id"])}"><span class="caret" aria-hidden="true"></span>{e(r["id"])}</button></td><td>{e(r["title"])}</td>'
        f'<td><span class="chip {CHIP.get(r["status"], "")}">{e(r["status"])}</span></td><td class="num">{r["pass"]}</td>'
        f'<td class="num">{r["fail"]}</td><td class="num">{r["wait"]}</td><td class="num">{r["serves"]}</td></tr>'
        f'<tr class="reqs" id="r-{e(r["id"])}" hidden><td colspan="7">{req_list(r["reqs"])}</td></tr>' for r in ctl)
    counts = collections.Counter(r["status"] for r in ctl)
    opts = '<option value="">All statuses</option>' + "".join(
        f'<option value="{e(s)}">{e(s)} ({counts[s]})</option>' for s in STATUS_ORDER if counts[s])
    legend = "".join(f'<span><i class="c-{k}"></i>{LABEL[k]}</span>' for k in ["met", "waiting", "failing", "undecided", "not_tested", "accepted"])
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark"><title>Baseline dashboard: {system}</title><style>{CSS}</style></head>
<body><main class="wrap">
<div class="top"><h1>Baseline dashboard</h1><span class="sys">System: {system} · record of {when}</span></div>
<p class="lede">The seven standards hold {t["total"]} requirements. {t["applies"]} apply to this system, and {t["met"]} of them
are evidenced as met.{maybe} Baseline answers them with {c_total} controls: {c_apply} apply here, and {c_pass} pass.</p>
<div class="score">
<section class="panel sc"><h2>Requirements</h2><p class="sub">Across all seven standards</p>
<div class="nums"><div><div class="k">In the standards</div><div class="v">{t["total"]}</div></div>
<div><div class="k">Apply here</div><div class="v">{t["applies"]}</div></div>
<div><div class="k">Met</div><div class="v">{t["met"]}</div></div>
<div><div class="k">Share met</div><div class="v">{pct}%</div></div></div>
{bar(t, True)}
<p class="sub mt">{t["waiting"]} wait on a person's answer · {t["failing"]} held back by a failing control · {t["not_applicable"]} do not apply</p></section>
<section class="panel sc"><h2>Baseline controls</h2><p class="sub">What the requirements map to</p>
<div class="nums"><div><div class="k">Controls</div><div class="v">{c_total}</div></div>
<div><div class="k">Apply here</div><div class="v">{c_apply}</div></div>
<div><div class="k">Passing</div><div class="v">{c_pass}</div></div>
<div><div class="k">Share passing</div><div class="v">{c_pct}%</div></div></div>
{bar(cbar, True)}
<p class="sub mt">{c_wait} wait on a person's answer · {c_fail} failing · {cc["Does not apply"]} do not apply</p></section>
</div>
<section class="panel"><h2>How the requirements map to the controls</h2><p class="sub">One control can answer requirements in
several standards at once, so fixing one control can move many requirements.</p>
<p>The {t["applies"]} requirements that apply are answered by {c_apply} controls, through {links} links between a requirement and a
control: on average {round(links / c_apply, 1) if c_apply else 0} requirements per control. A requirement counts as met only when every
control behind it passes. The table below shows how many requirements each control serves.</p>
<div class="legend">{legend}</div></section>
{next_panel(a)}
<section class="panel"><h2>By standard</h2><p class="sub">The share on the right is evidenced as met. It is not a compliance score: only an auditor decides that.</p>
{''.join(rows)}</section>
<section class="panel"><h2>Control by control</h2><p class="sub">Baseline's {len(ctl)} controls, failing first. Each one answers requirements in several standards at once.
Select a control to see every requirement it serves, by standard, and where each requirement stands across all the controls behind it.</p>
<div class="tools"><select id="f" aria-label="Status">{opts}</select><span class="foot" id="shown">{len(ctl)} controls shown</span></div>
<div class="tw"><table><thead><tr><th>Control</th><th>What it covers</th><th>Status</th><th class="num">Checks passing</th>
<th class="num">Failing</th><th class="num">Waiting</th><th class="num">Requirements served</th></tr></thead><tbody id="rows">{trs}</tbody></table></div></section>
<p class="foot">A Baseline record shows evidence; it is not a certification. Generated by tools/baseline_dashboard.py from {system}'s
own record. Each requirement is counted once, by the worst status among the Baseline controls behind it.</p>
</main>
<script>
(function(){{var f=document.getElementById('f'),rows=document.querySelectorAll('#rows tr[data-status]'),shown=document.getElementById('shown');
function det(r){{return document.getElementById(r.querySelector('button.open').getAttribute('aria-controls'));}}
rows.forEach(function(r){{var b=r.querySelector('button.open');b.addEventListener('click',function(){{var o=b.getAttribute('aria-expanded')!=='true';
b.setAttribute('aria-expanded',String(o));det(r).hidden=!o;}});}});
f.addEventListener('change',function(){{var n=0;rows.forEach(function(r){{var on=!f.value||r.getAttribute('data-status')===f.value;
r.hidden=!on;det(r).hidden=!on||r.querySelector('button.open').getAttribute('aria-expanded')!=='true';if(on)n++;}});shown.textContent=n+' controls shown';}});}})();
</script></body></html>
"""


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        a = json.load(fh)
    try:
        out = page(a)
    except (AttributeError, TypeError, KeyError, ValueError) as exc:
        print(f"baseline_dashboard: {argv[1]} is not a Baseline record this tool can read ({exc.__class__.__name__})", file=sys.stderr)
        return 1
    with open(argv[2], "w", encoding="utf-8") as fh:
        fh.write(out)
    print(f"wrote {argv[2]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
