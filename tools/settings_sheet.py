#!/usr/bin/env python3
"""The security settings questionnaire, and the record built from its answers.

    python3 tools/settings_sheet.py questions [--scope baseline-scope.json] > settings.csv
    python3 tools/settings_sheet.py record settings.csv --role maintainer > evidence/security-settings.json

`questions` writes one row for every setting in catalog/settings.json, with what it asks, what
passes, and whether it applies to the system (from the facts in the scope file, where they are
answered; an unanswered fact counts as applying, as the check counts it). Open it in any
spreadsheet, and fill in two columns for each setting that applies: `answer` (the value, or yes or
no) and `where` (where it is set: a console, an identity provider, a file). `evidence` is
optional: a committed file or a short description. For a setting that does not apply, leave
`answer` empty and give the reason in `where`.

`record` reads the filled-in file and writes `evidence/security-settings.json` in the form
chk-security-settings-* reads, with the role that checked each setting and today's date. It
writes what the person answered; it decides nothing. A row with no answer is left out, so the
check reports it as missing. The person who checked the settings then attests the record
(chk-security-settings-attested), after it is committed and final.
"""
import argparse
import csv
import datetime
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIELDS = ["setting", "control", "applies", "question", "passes_when", "answer", "where", "evidence"]


def catalog():
    with open(os.path.join(ROOT, "catalog", "settings.json"), encoding="utf-8") as fh:
        return json.load(fh)["settings"]


def facts(scope):
    if not scope:
        return {}
    with open(scope, encoding="utf-8") as fh:
        f = json.load(fh).get("facts", {}) or {}
    return {k: (v.get("value") if isinstance(v, dict) else v) for k, v in f.items()}


def applies(expr, fx):
    """True, False, or None when a fact it needs is unanswered (which counts as applying)."""
    if expr == "always":
        return True
    if isinstance(expr, str):
        v = fx.get(expr)
        return None if v is None else bool(v)
    if "any" in expr:
        vals = [applies(e, fx) for e in expr["any"]]
        return True if True in vals else (None if None in vals else False)
    if "all" in expr:
        vals = [applies(e, fx) for e in expr["all"]]
        return False if False in vals else (None if None in vals else True)
    if "not" in expr:
        v = applies(expr["not"], fx)
        return None if v is None else not v
    return None


def passes_when(t):
    k = t.get("kind")
    if k == "true":
        return "yes"
    if k == "min":
        return f"at least {t['value']}" + (" (0 means indefinitely)" if t.get("zero_means") else "")
    if k == "max":
        return f"at most {t['value']}"
    if k == "one_of":
        return "one of: " + ", ".join(t["values"])
    return json.dumps(t)


def questions(args):
    fx = facts(args.scope)
    w = csv.DictWriter(sys.stdout, fieldnames=FIELDS)
    w.writeheader()
    for s in catalog():
        a = applies(s["applies"], fx)
        w.writerow({"setting": s["id"], "control": s["control"],
                    "applies": {True: "yes", False: "no", None: "yes (a fact is unanswered)"}[a],
                    "question": s["what"], "passes_when": passes_when(s["test"]),
                    "answer": "", "where": "", "evidence": ""})
    return 0


def value(raw, test):
    v = raw.strip()
    low = v.lower()
    if test.get("kind") == "true":
        if low in ("yes", "true", "y"):
            return True
        if low in ("no", "false", "n"):
            return False
        return v
    if test.get("kind") in ("min", "max"):
        try:
            return int(v)
        except ValueError:
            return v  # "not known" and the like stay as written, and fail the check
    return v


def record(args):
    cat = {s["id"]: s for s in catalog()}
    today = datetime.date.today().isoformat()
    out = {"reviewed_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "settings": {}, "not_applicable": {}}
    with open(args.csv, encoding="utf-8-sig", newline="") as fh:
        for row in csv.DictReader(fh):
            sid = (row.get("setting") or "").strip()
            if sid not in cat:
                continue
            ans, where = (row.get("answer") or "").strip(), (row.get("where") or "").strip()
            if not ans and where and (row.get("applies") or "").startswith("no"):
                out["not_applicable"][sid] = where
                continue
            if not ans:
                continue
            ev = [e.strip() for e in (row.get("evidence") or "").split(";") if e.strip()] or [where]
            out["settings"][sid] = {"value": value(ans, cat[sid]["test"]), "where": where or "not recorded",
                                    "checked_on": today, "checked_by": {"kind": "human", "role": args.role},
                                    "evidence": ev}
    json.dump(out, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    missing = [s for s in cat if s not in out["settings"] and s not in out["not_applicable"]]
    print(f"settings_sheet: {len(out['settings'])} answered, {len(out['not_applicable'])} not applicable, "
          f"{len(missing)} left for the check to report", file=sys.stderr)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="The security settings questionnaire and its record.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("questions")
    q.add_argument("--scope", default="")
    r = sub.add_parser("record")
    r.add_argument("csv")
    r.add_argument("--role", required=True, help="the scope file's role for the person who checked them")
    a = ap.parse_args(argv)
    return questions(a) if a.cmd == "questions" else record(a)


if __name__ == "__main__":
    sys.exit(main())
