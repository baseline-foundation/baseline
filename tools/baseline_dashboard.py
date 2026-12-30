#!/usr/bin/env python3
"""Baseline dashboard: one self-contained HTML page from one Baseline record.

    python3 tools/baseline_dashboard.py artifact.json baseline-dashboard.html [--target DIR]
                                         [--management-register PATH] [--no-reports]

Run it where the record already is. It reads the record and writes one HTML file, and that is all: it makes no
network call, and the page it writes loads nothing from anywhere. Open the page in a browser on the same machine,
or keep it wherever the record itself may be kept. What the page holds is a summary of the record (statuses,
counts, and each control's title) and, unless --no-reports, the auditor reports below, which also carry the
record's implementation statements, evidence ids and owners, and what the management-system register names. It holds
no file contents and no secrets, because the record and the reports hold none; treat the page like the record.

The page shows how many of the requirements that apply are evidenced as met, waiting on a person's answer, or
held back by a failing control, for each standard and in all; and each Baseline control's status, with a list, opened
from the control, of every requirement it serves, by standard, and where that requirement stands; for a control that
does not pass, the same list says why each open check is open (what the check printed, or the state of its answer),
the open findings with their due dates, and what would close it: the check's question, the evidence that would satisfy
it and the remediation template to start from, as tools/baseline_next.py gives them. It is not a
compliance score: only an auditor decides that.

It also holds the reports an auditor of each standard expects (the ISO statements of applicability and the ISO 9001
evidence map, the SOC 2 and HIPAA matrices, the SP 800-53 and SP 800-171 SSP and POA&M, the AI RMF profile). They are
written by tools/auditor_outputs.py from this same record, in this same run, so they cannot disagree with the page.
Pick a standard and a format (HTML or Markdown) to view one inside the page or save it as a file. Like the rest of
the page they load nothing and link nowhere. --target and --management-register say where the system and its
management-system register are, as for the validator, so the ISO clause results are judged from the register; without
them each ISO report says it was built without one. --no-reports leaves the reports out.
Python 3.9 or newer, standard library only.
"""
import collections
import html
import json
import os
import re
import sys
import tempfile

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


CSS = """.fx{margin:4px 0 10px}.fx h3{font-size:13px;font-weight:600;color:var(--muted);margin:8px 0 4px}
.fx-c{margin:0;padding-left:20px}.fx-c li{padding:6px 0;border-top:1px solid var(--line)}.fx-c li div{margin-top:3px}
.fx-why{color:var(--bad)}.fx-f{margin:0 0 6px;padding-left:20px}
@media (max-width:760px){tr.reqs td>.fx,tr.reqs td>.grp,tr.reqs td>p{position:sticky;left:12px;max-width:calc(100vw - 104px)}}
.btn{font:inherit;font-size:14px;padding:6px 12px;border:1px solid var(--line);border-radius:6px;background:var(--panel);color:var(--fg);cursor:pointer}
#rs,#rf{max-width:100%}
.btn:focus-visible,#rs:focus-visible,#rf:focus-visible{outline:2px solid var(--fg);outline-offset:2px}
.rview{margin-top:12px;border-top:1px solid var(--line);padding-top:8px;overflow-x:auto}.rview table{font-size:13px}
.rview th,.rview td{border:1px solid var(--line);padding:5px 7px;vertical-align:top;text-align:left}.rview h1{font-size:20px}
.rview h2{font-size:17px;margin-top:22px}.rview pre{white-space:pre-wrap;font:12px ui-monospace,Menlo,Consolas,monospace}
.rview blockquote{margin:8px 0;padding:4px 12px;border-left:3px solid var(--line);color:var(--muted)}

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


def _why(k: dict) -> str:
    """Why one check does not pass, in the record's own words: what the check printed, or the state of its answer."""
    st = k.get("status")
    if k.get("kind") == "judgment" or st == "requires-attestation":
        if st == "requires-attestation":
            return "Waiting for a person's answer: nobody has answered it yet."
        if k.get("attested_answer") == "no":
            return ("Answered no" + (f" on {k['attested_on']}" if k.get("attested_on") else "")
                    + (f" by the {k['attester_shown_as'] if k.get('attester_shown_as') not in (None, 'role') else 'accountable person'}"))
        return {"fail": "The answer given does not meet it.", "inconclusive": "The answer could not be judged."}.get(st, st or "")
    lines = []
    for ev in k.get("evidence") or []:
        if isinstance(ev, dict) and ev.get("type") == "command-output":
            for line in str(ev.get("stdout", "")).splitlines():
                if re.match(r"\s*(FAIL|INCONCLUSIVE)\b", line):
                    lines.append(line.strip())
    text = " ".join(lines[:3]) or ("The check failed." if st == "fail" else "The check could not decide.")
    return text if len(text) <= 400 else text[:397] + "..."


def fix_lists(a: dict) -> dict:
    """For each control that does not pass: its open checks, why each is open, and what would close it, from
    tools/baseline_next.py and the record's findings. Nothing here is written by a model."""
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import baseline_next  # noqa: E402 - beside this file in the toolkit
    except ImportError:
        return {}
    checks = {c.get("id"): c for c in a.get("checks", [])}
    findings = collections.defaultdict(list)
    for f in a.get("findings", []):
        if isinstance(f, dict) and f.get("state") != "closed":
            findings[f.get("control")].append(f)
    out = {}
    for r in baseline_next.plan(a, 10 ** 6)["next"]:
        items = []
        for c in r["checks"]:
            k = checks.get(c["check"], {})
            if c["kind"] == "deterministic" and c["status"] == "fail":
                what = "Fix what it found, then run Baseline again."
            elif c["status"] == "inconclusive":
                what = "Give the check what it needs to decide, then run Baseline again."
            elif c["status"] == "requires-attestation":
                what = "The accountable person answers it, with evidence, in an attestation."
            else:
                what = "Change what it asks about, then answer it again, with evidence."
            arts = [r for ev in k.get("evidence") or [] if isinstance(ev, dict) for r in ev.get("artifacts") or []]
            items.append({"check": c["check"], "title": k.get("title", ""), "why": _why(k), "what": what,
                          "asks": c["question"], "evidence": c["evidence"], "template": c["template"],
                          "kind": c["kind"], "artifacts": arts})
        out[r["control"]] = {"gain": r["gain"], "checks": items, "findings": findings.get(r["control"], [])}
    return out


LOCKER_STATE = {"matches": "matches what was added", "held-privately": "held privately, hash recorded",
                "changed": "changed since it was added", "missing": "missing", "expired": "expired",
                "unknown": "not in the evidence locker", "no-manifest": "the locker's manifest cannot be read"}


def piece(r: dict) -> str:
    """One piece from the evidence locker: what it shows, how long it counts, and whether it still matches."""
    e = html.escape
    bad = r.get("state") not in ("matches", "held-privately")
    return (f'<div><b>Evidence {e(str(r.get("artifact")))}:</b> {e(str(r.get("shows") or ""))} '
            f'({e(str(r.get("kind") or ""))}, counts until {e(str(r.get("expires") or ""))}): '
            f'<span class="{"fx-why" if bad else ""}">{e(LOCKER_STATE.get(r.get("state"), str(r.get("state"))))}</span></div>')


def proof_block(control: dict, checks: dict) -> str:
    """What the control's passing checks rest on: a script's own result, or a person's answer with what it cites."""
    e = html.escape
    items = []
    for cid in control.get("checks", []):
        k = checks.get(cid)
        if not k or k.get("status") != "pass":
            continue
        answers = [ev for ev in k.get("evidence") or [] if isinstance(ev, dict) and ev.get("type") == "attestation"]
        bits = []
        if not answers:
            said = next((str(ev.get("stdout") or "").strip().splitlines() for ev in k.get("evidence") or []
                         if isinstance(ev, dict) and ev.get("type") == "command-output"), [])
            bits.append("<div><b>Tested by a script.</b>" + (f" It said: {e(said[0][:300])}" if said else "") + "</div>")
        for ev in answers:
            kind = "" if ev.get("attester_kind") == "human" else " (the answer does not say it was a person)"
            bits.append(f'<div><b>Answered: {e(str(ev.get("answer") or ""))}{kind}.</b></div>')
            if ev.get("scope_note"):
                bits.append(f'<div><b>Limits stated with it:</b> {e(str(ev["scope_note"]))}</div>')
            if any(isinstance(x, dict) and x.get("type") == "command-output" for x in k.get("evidence") or []):
                bits.append('<div class="sub">A script tried this first and could not decide.</div>')
            bits += [piece(r) for r in ev.get("artifacts") or []]
            for c in ev.get("cites") or []:
                if isinstance(c, dict) and c.get("description"):
                    where = f' <span class="sub">({e(str(c["location"]))})</span>' if c.get("location") else ""
                    bits.append(f'<div><b>Cites:</b> {e(str(c["description"]))}{where}</div>')
                elif isinstance(c, str):
                    bits.append(f'<div><b>Cites:</b> {e(c)}</div>')
        items.append(f'<li><span class="rid">{e(cid)}</span> {e(str(k.get("title") or ""))}{"".join(bits)}</li>')
    if not items:
        return ""
    return (f'<div class="fx"><h3>What it rests on</h3><p class="sub">{len(items)} check{"s" if len(items) != 1 else ""} '
            f'passing, and the evidence behind {"each" if len(items) != 1 else "it"}.</p><ol class="fx-c">{"".join(items)}</ol></div>')


def fix_block(fx: dict | None) -> str:
    if not fx:
        return ""
    e = html.escape
    fs = "".join(f'<li>{e(str(f.get("id", "")))}: {e(str(f.get("severity", "")))} severity, opened {e(str(f.get("opened", "")))}, '
                 f'due {e(str(f.get("due", "")))}</li>' for f in fx["findings"])
    items = []
    for c in fx["checks"]:
        bits = [f'<div class="fx-why"><b>Why:</b> {e(c["why"])}</div>',
                f'<div><b>To fix:</b> {e(c["what"])}</div>']
        if c["asks"]:
            bits.append(f'<div><b>It asks:</b> {e(c["asks"])}</div>')
        if c["evidence"]:
            bits.append(f'<div><b>Evidence that would satisfy it:</b> {e(c["evidence"])}</div>')
        if c["template"]:
            bits.append(f'<div><b>Start from:</b> <code>{e(c["template"])}</code> in the Baseline toolkit</div>')
        bits += [piece(r) for r in c["artifacts"]]
        if c["kind"] != "deterministic" and not c["artifacts"]:
            bits.append(f'<div><b>Add evidence:</b> <code>tools/evidence_add.py FILE --check {e(c["check"])} '
                        f'--shows "what it shows" --added-by human|agent</code>, then cite it in the answer</div>')
        items.append(f'<li><span class="rid">{e(c["check"])}</span> {e(c["title"])}{"".join(bits)}</li>')
    gain = (f' Passing it would meet about {fx["gain"]} more requirement{"s" if fx["gain"] != 1 else ""}.'
            if fx["gain"] else "")
    return (f'<div class="fx"><h3>Why it does not pass, and how to fix it</h3><p class="sub">{len(fx["checks"])} check'
            f'{"s" if len(fx["checks"]) != 1 else ""} still open.{gain} A person approves every document and answers every '
            f'judgment check; an AI may only draft.</p>'
            + (f'<p class="sub">Open findings:</p><ul class="fx-f">{fs}</ul>' if fs else "")
            + f'<ol class="fx-c">{"".join(items)}</ol></div>')


SERVES = '<div class="fx"><h3>Requirements it serves</h3></div>'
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


REPORT_STD = {"iso_27001": "iso_27001_2022", "iso_42001": "iso_42001", "soc2": "soc2_tsc",
              "hipaa": "hipaa_security_rule", "nist_800_53": "nist_800_53_r5", "nist_800_171": "nist_800_171_r3",
              "nist_ai_rmf": "nist_ai_rmf", "iso_9001": None}
REPORT_ORDER = ["nist_800_53", "nist_800_171", "iso_27001", "soc2", "hipaa", "iso_42001", "nist_ai_rmf", "iso_9001"]
DOC_CSS = """body{margin:0;font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;color:#161d2b;background:#fff}
.doc{max-width:1100px;margin:0 auto;padding:24px}h1{font-size:24px}h2{font-size:19px;margin-top:28px}h3{font-size:16px}
table{border-collapse:collapse;width:100%;font-size:13px;margin:10px 0}th,td{border:1px solid #d5d9e0;padding:5px 7px;
text-align:left;vertical-align:top}th{background:#f2f4f7}code{font:12px ui-monospace,Menlo,Consolas,monospace;
background:#f2f4f7;padding:1px 3px;border-radius:3px}pre{white-space:pre-wrap;font:12px ui-monospace,Menlo,Consolas,monospace}
blockquote{margin:8px 0;padding:4px 12px;border-left:3px solid #d5d9e0;color:#4a5363}
@media (prefers-color-scheme:dark){body{color:#e6e9ef;background:#14171c}th{background:#20242b}th,td{border-color:#3a404a}
code{background:#20242b}blockquote{border-color:#3a404a;color:#b5bcc8}}"""


def _plain_links(body: str) -> str:
    """A report is read where it is kept, so its links become their words and the heading anchors go: the page links
    nowhere, and no id in a report can clash with one of the page's own."""
    body = re.sub(r'<a class="anchor"[^>]*>#</a>', "", body)
    body = re.sub(r"(<h[1-6]) id=\"[^\"]*\"", r"\1", body)
    return re.sub(r"<a\b[^>]*>(.*?)</a>", r"\1", body, flags=re.S)


def reports(a: dict, target: str | None, register: str | None) -> list[dict]:
    """Each auditor report this record supports, written by tools/auditor_outputs.py from this record, read back."""
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    import auditor_outputs
    import render_docs
    fw = (a.get("applicability") or {}).get("frameworks") or {}
    out = []
    with tempfile.TemporaryDirectory() as tmp:
        for key in REPORT_ORDER:
            fkey = REPORT_STD[key]
            if fkey is not None:
                detail = (fw.get(fkey) or {}).get("detail", [])
                if detail and not any(x.get("state") not in ("not-applicable",) for x in detail):
                    out.append({"key": key, "skipped": NAMES.get(fkey, key)})
                    continue  # the standard does not apply here: no report rather than an empty one
            try:
                docs = auditor_outputs.write(a, key, tmp, register, target)
                md_name = next(d for d in docs if d.endswith(".md"))
                with open(os.path.join(tmp, md_name), encoding="utf-8") as fh:
                    md = fh.read()
                body, _ = render_docs.render(md, "reports/" + md_name)
            except Exception as exc:  # one report's failure is named, never hidden, and stops no other
                out.append({"key": key, "error": f"{type(exc).__name__}: {exc}"})
                continue
            first = next((l[2:].strip() for l in md.splitlines() if l.startswith("# ")), key)
            out.append({"key": key, "name": md_name[:-3], "title": first, "md": md, "html": _plain_links(body)})
    return out


def report_panel(reps: list[dict]) -> str:
    if not reps:
        return ""
    e = html.escape
    skipped = [r["skipped"] for r in reps if "skipped" in r]
    reps = [r for r in reps if "skipped" not in r]
    if not reps:
        return ""
    opts = "".join(f'<option value="{e(r["key"])}"{" disabled" if "error" in r else ""}>'
                   f'{e(r.get("title") or r["key"])}{" (could not be built)" if "error" in r else ""}</option>' for r in reps)
    errs = "".join(f'<li>{e(r["key"])}: {e(r["error"])}</li>' for r in reps if "error" in r)
    tpls = "".join(f'<template id="rh-{e(r["key"])}" data-name="{e(r["name"])}" data-title="{e(r["title"])}">{r["html"]}</template>'
                   f'<template id="rm-{e(r["key"])}"><pre>{e(r["md"])}</pre></template>' for r in reps if "error" not in r)
    return (f'<section class="panel" id="reports"><h2>Reports for auditors</h2><p class="sub">What an auditor of each standard '
            f'expects, written from this same record. Pick a standard and a format, then view it here or save it as a file. '
            f'Nothing leaves this page.</p><div class="tools"><select id="rs" aria-label="Standard">{opts}</select>'
            f'<select id="rf" aria-label="Format"><option value="html">HTML</option><option value="md">Markdown</option></select>'
            f'<button type="button" class="btn" id="rv">View</button><button type="button" class="btn" id="rd">Save as a file</button></div>'
            + (f'<ul class="sub">{errs}</ul>' if errs else "")
            + (f'<p class="sub">No report for {e(", ".join(skipped))}: it does not apply to this system.</p>' if skipped else "")
            + f'<div id="rview" class="rview" hidden></div><template id="rcss">{e(DOC_CSS)}</template>{tpls}</section>')


def page(a: dict, reps: list | None = None) -> str:
    stds, ctl = summarize(a)
    fixes = fix_lists(a)
    by_id = {c.get("id"): c for c in a.get("controls", [])}
    by_check = {c.get("id"): c for c in a.get("checks", [])}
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
        f'<tr class="reqs" id="r-{e(r["id"])}" hidden><td colspan="7">{fix_block(fixes.get(r["id"]))}{proof_block(by_id.get(r["id"], {}), by_check)}{SERVES}{req_list(r["reqs"])}</td></tr>' for r in ctl)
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
{report_panel(reps or [])}
<section class="panel"><h2>Control by control</h2><p class="sub">Baseline's {len(ctl)} controls, failing first. Each one answers requirements in several standards at once.
Select a control to see every requirement it serves, by standard, and where each requirement stands across all the controls behind it.
For a control that does not pass, it also says why each open check is open and what would close it.</p>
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
(function(){{var rs=document.getElementById('rs');if(!rs)return;var rf=document.getElementById('rf'),view=document.getElementById('rview');
function pick(){{return document.getElementById((rf.value==='md'?'rm-':'rh-')+rs.value);}}
document.getElementById('rv').addEventListener('click',function(){{var t=pick();if(!t)return;view.replaceChildren(t.content.cloneNode(true));
view.className='rview'+(rf.value==='md'?' md':'');view.hidden=false;view.scrollIntoView({{block:'start'}});}});
document.getElementById('rd').addEventListener('click',function(){{var h=document.getElementById('rh-'+rs.value);if(!h)return;var t=pick(),text,type,ext;
if(rf.value==='md'){{text=t.content.querySelector('pre').textContent;type='text/markdown';ext='.md';}}
else{{var d=document.createElement('div');d.appendChild(t.content.cloneNode(true));
text='<!DOCTYPE html>\\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>'
+h.getAttribute('data-title').replace(/[<&]/g,'')+'</title><style>'+document.getElementById('rcss').content.textContent+'</style></head><body><main class="doc">'+d.innerHTML+'</main></body></html>\\n';type='text/html';ext='.html';}}
var a=document.createElement('a');a.href=URL.createObjectURL(new Blob([text],{{type:type+';charset=utf-8'}}));a.download=h.getAttribute('data-name')+ext;
document.body.appendChild(a);a.click();setTimeout(function(){{URL.revokeObjectURL(a.href);a.remove();}},0);}});}})();
</script></body></html>
"""


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(prog="baseline_dashboard.py", description="One self-contained HTML page from one Baseline record.")
    ap.add_argument("record")
    ap.add_argument("out")
    ap.add_argument("--target", default=None, help="the system the record is of, for the ISO clause results")
    ap.add_argument("--management-register", default=None,
                    help="its management-system register (default: TARGET/evidence/management-system.json)")
    ap.add_argument("--no-reports", action="store_true", help="leave the auditor reports out of the page")
    args = ap.parse_args(argv[1:])
    with open(args.record, encoding="utf-8") as fh:
        a = json.load(fh)
    register = args.management_register or (os.path.join(args.target, "evidence", "management-system.json")
                                            if args.target else None)
    try:
        reps = [] if args.no_reports else reports(a, args.target, register)
        out = page(a, reps)
    except (AttributeError, TypeError, KeyError, ValueError) as exc:
        print(f"baseline_dashboard: {args.record} is not a Baseline record this tool can read ({exc.__class__.__name__})", file=sys.stderr)
        return 1
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(out)
    built = [r["key"] for r in reps if "error" not in r and "skipped" not in r]
    print(f"wrote {args.out}" + (f" with {len(built)} auditor report(s)" if reps else ""))
    for r in reps:
        if "error" in r:
            print(f"  auditor report for {r['key']} NOT included: {r['error']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
