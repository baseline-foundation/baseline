#!/usr/bin/env python3
"""Baseline next: the controls worth working on next, five at a time.

    python3 tools/baseline_next.py artifact.json
    python3 tools/baseline_next.py artifact.json --count 5 --format markdown

It reads one Baseline record and, for every control that does not yet pass, works out how
many of the requirements that apply would become met if that control passed, and how many
checks it still needs. It ranks them by requirements gained for each answer needed, and
prints the next batch: for each control, what is missing, each check's question in plain
words, the evidence that would satisfy it, and the template to start from where there is one.

It only reads. It makes no network call and writes nothing but its output. It decides
nothing: a judgment check is answered by the accountable person, who reads and approves the
final text of any document before it is attested (Protocol section 3.9). An AI assistant may
draft that text; it may not approve it or attest.

A requirement counts as met when every control behind it that applies passes, as the
dashboard counts it. A gain is the requirements that become met when this one control
passes and nothing else changes, so two controls that share requirements can each show less
than they unlock together.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OPEN = {"pass", "not-applicable"}
KIND_WORD = {"judgment": "a person's answer", "deterministic": "an automatic check", "mixed": "both"}


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def requirement_rows(a):
    """Each requirement that applies and is checked, with the controls behind it, and how many apply."""
    rows, applies = [], 0
    for key, f in ((a.get("applicability") or {}).get("frameworks") or {}).items():
        for x in f.get("detail", []) or []:
            if x.get("state") not in ("not-applicable", "question"):
                applies += 1
            if x.get("state") != "checked":
                continue
            ctl = [c.get("id") for c in x.get("controls", []) or [] if isinstance(c, dict)]
            if ctl:
                rows.append((key, x.get("id"), ctl))
    return rows, applies


def met_count(rows, status):
    n = 0
    for _, _, ctl in rows:
        live = [c for c in ctl if status.get(c) != "not-applicable"]
        if live and all(status.get(c) == "satisfied" for c in live):
            n += 1
    return n


def check_text(cid):
    """The check's question and expected evidence, from this toolkit's registry."""
    p = os.path.join(ROOT, "checks", f"{cid}.json")
    if not os.path.isfile(p):
        return {}
    try:
        c = load(p)
    except (OSError, ValueError):
        return {}
    return {"question": c.get("question") or c.get("title", ""),
            "expect": (c.get("evidence") or {}).get("expect", ""),
            "title": c.get("title", "")}


def templates():
    p = os.path.join(ROOT, "templates", "remediation", "index.json")
    try:
        return load(p).get("checks", {})
    except (OSError, ValueError):
        return {}


def plan(a, count):
    status = {c.get("id"): c.get("status_detail") for c in a.get("controls", [])}
    checks = {c.get("id"): c for c in a.get("checks", [])}
    rows, applies = requirement_rows(a)
    now = met_count(rows, status)
    tmpl = templates()
    out = []
    for c in a.get("controls", []):
        cid = c.get("id")
        if status.get(cid) in ("satisfied", "not-applicable"):
            continue
        need = [checks[k] for k in c.get("checks", []) if k in checks and checks[k].get("status") not in OPEN]
        if not need:
            continue
        trial = dict(status)
        trial[cid] = "satisfied"
        gain = met_count(rows, trial) - now
        items = []
        for k in need:
            t = check_text(k.get("id"))
            items.append({"check": k.get("id"), "kind": k.get("kind"), "status": k.get("status"),
                          "question": t.get("question", k.get("title", "")),
                          "evidence": t.get("expect", ""),
                          "template": tmpl.get(k.get("id"))})
        # A failing deterministic check needs a fix, not an answer: count it as harder.
        effort = sum(2 if (i["kind"] == "deterministic" and i["status"] == "fail") else 1 for i in items)
        out.append({"control": cid, "title": c.get("title", ""), "status": status.get(cid),
                    "gain": gain, "needs": len(items), "effort": effort, "checks": items})
    out.sort(key=lambda r: (-(r["gain"] / r["effort"]), -r["gain"], r["control"]))
    return {"met_now": now, "applies": applies, "next": out[:count], "open_controls": len(out)}


def text(p, md):
    lines = []
    head = (f"{p['met_now']} of {p['applies']} requirements that apply are met. "
            f"{p['open_controls']} controls do not pass yet. The next {len(p['next'])}:")
    lines.append(("## " if md else "") + head)
    lines.append("")
    for i, r in enumerate(p["next"], 1):
        lines.append(("### " if md else "") + f"{i}. {r['control']} {r['title']}"
                     f" (about {r['gain']} more requirement{'s' if r['gain'] != 1 else ''} met; needs {r['needs']})")
        for c in r["checks"]:
            what = ("fix and re-run" if c["kind"] == "deterministic" and c["status"] == "fail"
                    else "could not decide: give it what it needs" if c["status"] == "inconclusive"
                    else "answer, with evidence")
            lines.append(f"{'- ' if md else '  - '}**{c['check']}** ({KIND_WORD.get(c['kind'], c['kind'])}; {what})"
                         if md else f"  - {c['check']} ({KIND_WORD.get(c['kind'], c['kind'])}; {what})")
            if c["question"]:
                lines.append(f"{'  ' if md else '      '}Asks: {c['question']}")
            if c["evidence"]:
                lines.append(f"{'  ' if md else '      '}Evidence: {c['evidence']}")
            if c["template"]:
                lines.append(f"{'  ' if md else '      '}Start from: {c['template']}")
        lines.append("")
    lines.append("A person answers each judgment check and approves the final text of any document "
                 "before it is attested. An AI may draft; it may not approve or attest.")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="The controls worth working on next.")
    ap.add_argument("record", help="a Baseline record (artifact.json)")
    ap.add_argument("--count", type=int, default=5)
    ap.add_argument("--format", choices=["text", "markdown", "json"], default="text")
    args = ap.parse_args(argv)
    try:
        a = load(args.record)
        p = plan(a, max(1, args.count))
    except (OSError, ValueError, AttributeError, TypeError, KeyError) as exc:
        print(f"baseline_next: {args.record} is not a Baseline record this tool can read ({exc.__class__.__name__})",
              file=sys.stderr)
        return 1
    if args.format == "json":
        print(json.dumps(p, indent=1, ensure_ascii=False))
    else:
        sys.stdout.write(text(p, args.format == "markdown"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
