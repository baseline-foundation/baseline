#!/usr/bin/env python3
"""
Impact diff between two Baseline artifacts.

Answers the question that actually costs an organization time when a standard moves:
not "what changed in the framework" but "what changed for my system, and what do I
have to re-run".

    python3 tools/baseline-diff.py before/artifact.json after/artifact.json \
        --out impact.md --json impact.json

Artifacts are self-describing — each carries its crosswalk version and every control's
mappings — so the diff needs nothing but the two files. Where the later artifact comes
from a newer crosswalk, the mapping changes are read straight out of it.

What it reports:
  1. result transitions — regressions first, then fixes
  2. mapping changes — references added or removed against each control
  3. objective changes — checks whose statement changed, so prior evidence may no
     longer answer the question it was collected for
  4. what to re-run — the specific check ids affected
  5. per-framework impact — which of the framework's own references moved

Standard library only.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys

# Must stay in step with DETAIL_SEVERITY in baseline-validate.py. A status this tool does
# not know about used to raise ValueError half way through a diff; now it sorts to the
# worst end and says so, because a crash is the one outcome that tells a reader nothing.
SEVERITY_ORDER = ["exception", "partial", "deviation-accepted", "undetermined",
                  "awaiting-attestation", "no-check-defined", "not-applicable", "satisfied"]

LABEL = {
    "satisfied": "Satisfied", "exception": "Exception", "partial": "Partially satisfied",
    "deviation-accepted": "Exception — deviation accepted",
    "undetermined": "Undetermined", "awaiting-attestation": "Awaiting attestation",
    "no-check-defined": "No check defined", "not-applicable": "Not applicable",
}


def rank(detail: str) -> int:
    """Severity index for a status, including one written by a newer validator."""
    try:
        return SEVERITY_ORDER.index(detail)
    except ValueError:
        return -1


def label(detail: str) -> str:
    return LABEL.get(detail, f"{detail} (unrecognised status)")

STANDARD_NAMES = {
    "nist_800_53_r5": "NIST SP 800-53 Rev. 5",
    "nist_800_171_r3": "NIST SP 800-171 Rev. 3",
    "iso_27001_2022": "ISO/IEC 27001:2022",
    "soc2_tsc": "AICPA TSC (SOC 2)",
    "hipaa_security_rule": "HIPAA Security Rule",
    "iso_42001": "ISO/IEC 42001:2023",
    "nist_ai_rmf": "NIST AI RMF 1.0",
    "scf": "Secure Controls Framework",
}


def worsened(before: str, after: str) -> bool:
    return rank(after) < rank(before)


def _answer(row: dict):
    """The attested yes/no behind a check row. Records from before 0.8.0 do not carry it;
    for those, an attested row's pass or fail is the answer, and anything else is none: a
    status that moved to inconclusive is not an answer that changed."""
    if row.get("attested_answer") is not None:
        return row["attested_answer"]
    if row.get("attested_on") and row.get("status") in ("pass", "fail"):
        return "yes" if row["status"] == "pass" else "no"
    return None


def diff(before: dict, after: dict) -> dict:
    b_ctl = {c["id"]: c for c in before["controls"]}
    a_ctl = {c["id"]: c for c in after["controls"]}
    b_chk = {c["id"]: c for c in before["checks"]}
    a_chk = {c["id"]: c for c in after["checks"]}

    transitions, mapping_changes, objective_changes = [], [], []
    rerun = set()

    for cid, a in a_ctl.items():
        b = b_ctl.get(cid)
        if b is None:
            mapping_changes.append({"control": cid, "title": a["title"], "kind": "new-control",
                                    "added": {k: v for k, v in a["maps"].items()}, "removed": {}})
            rerun.update(a.get("checks", []))
            continue

        if b["status_detail"] != a["status_detail"]:
            transitions.append({
                "control": cid, "title": a["title"],
                "from": b["status_detail"], "to": a["status_detail"],
                "direction": "regression" if worsened(b["status_detail"], a["status_detail"]) else "improvement",
                "checks": a.get("checks", []),
                "affects": a["maps"],
            })
            if worsened(b["status_detail"], a["status_detail"]):
                rerun.update(a.get("checks", []))

        added, removed = {}, {}
        for std in set(a["maps"]) | set(b["maps"]):
            a_refs, b_refs = set(a["maps"].get(std, [])), set(b["maps"].get(std, []))
            if a_refs - b_refs:
                added[std] = sorted(a_refs - b_refs)
            if b_refs - a_refs:
                removed[std] = sorted(b_refs - a_refs)
        if added or removed:
            mapping_changes.append({"control": cid, "title": a["title"], "kind": "remapped",
                                    "added": added, "removed": removed})
            rerun.update(a.get("checks", []))

    for cid in set(b_ctl) - set(a_ctl):
        mapping_changes.append({"control": cid, "title": b_ctl[cid]["title"], "kind": "withdrawn",
                                "added": {}, "removed": b_ctl[cid]["maps"]})

    for chk_id, a in a_chk.items():
        b = b_chk.get(chk_id)
        if b is None:
            objective_changes.append({"check": chk_id, "kind": "new", "title": a["title"]})
            rerun.add(chk_id)
        elif (b.get("objective") or "") != (a.get("objective") or "") or b["title"] != a["title"]:
            objective_changes.append({"check": chk_id, "kind": "changed", "title": a["title"],
                                      "was": b.get("objective") or b["title"],
                                      "now": a.get("objective") or a["title"]})
            rerun.add(chk_id)
    for chk_id in set(b_chk) - set(a_chk):
        objective_changes.append({"check": chk_id, "kind": "withdrawn", "title": b_chk[chk_id]["title"]})

    # Protocol 3.8: an attestation whose answer changed. Named whether or not the control's
    # status moved, because a "no" quietly becoming "yes" is exactly what a reader must see.
    answer_changes = []
    for chk_id, a in a_chk.items():
        b = b_chk.get(chk_id)
        if b is None:
            continue
        was, now_ = _answer(b), _answer(a)
        if was in ("yes", "no") and now_ in ("yes", "no") and was != now_:
            sup = a.get("supersedes") or {}
            answer_changes.append({"check": chk_id, "title": a["title"], "was": was, "now": now_,
                                   "attested_on": a.get("attested_on"),
                                   # Declared only if the block names the answer that was there.
                                   "declared": bool(not sup.get("malformed") and sup.get("attested_on")
                                                    and str(sup.get("answer", "")).lower() == was
                                                    and (not b.get("attested_on")
                                                         or sup["attested_on"] == b["attested_on"]))})

    framework_impact = {}
    for std in set(list(after["standards"]) + list(before["standards"])):
        b_refs = before["standards"].get(std, {}).get("references", {})
        a_refs = after["standards"].get(std, {}).get("references", {})
        moved, new_refs = [], sorted(set(a_refs) - set(b_refs))
        for ref, a_entry in a_refs.items():
            b_entry = b_refs.get(ref)
            if b_entry and b_entry["status_detail"] != a_entry["status_detail"]:
                moved.append({"reference": ref, "from": b_entry["status_detail"],
                              "to": a_entry["status_detail"]})
        if moved or new_refs:
            framework_impact[std] = {"moved": moved, "new_references": new_refs,
                                     "withdrawn_references": sorted(set(b_refs) - set(a_refs))}

    return {
        "generated": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "subject": after["subject"]["name"],
        "from": {"crosswalk": before["baseline"]["crosswalk_version"], "run": before["run"]["finished"]},
        "to": {"crosswalk": after["baseline"]["crosswalk_version"], "run": after["run"]["finished"]},
        "transitions": sorted(transitions, key=lambda t: 0 if t["direction"] == "regression" else 1),
        "mapping_changes": mapping_changes,
        "objective_changes": objective_changes,
        "answer_changes": answer_changes,
        "rerun": sorted(rerun),
        "framework_impact": framework_impact,
    }


def render(d: dict) -> str:
    L = [f"# Impact report — {d['subject']}\n"]
    L.append(f"Crosswalk {d['from']['crosswalk']} → **{d['to']['crosswalk']}** · "
             f"runs {d['from']['run'][:10]} → {d['to']['run'][:10]} · generated {d['generated'][:10]}\n")

    regressions = [t for t in d["transitions"] if t["direction"] == "regression"]
    improvements = [t for t in d["transitions"] if t["direction"] == "improvement"]
    remapped = [m for m in d["mapping_changes"] if m["kind"] == "remapped"]
    new_controls = [m for m in d["mapping_changes"] if m["kind"] == "new-control"]

    L.append("## What this means for you\n")
    L.append(f"- **{len(regressions)}** control(s) moved in the wrong direction")
    L.append(f"- **{len(remapped)}** control(s) now map differently — prior evidence still stands, "
             "but it answers to different references")
    L.append(f"- **{len(new_controls)}** control(s) are new in this crosswalk and have no evidence yet")
    L.append(f"- **{len(d['objective_changes'])}** check(s) changed what they ask")
    L.append(f"- **{len(d['rerun'])}** check(s) to re-run\n")

    if regressions:
        L.append("## 1. Regressions\n")
        L.append("| Control | Was | Now | Re-run |")
        L.append("|---|---|---|---|")
        for t in regressions:
            L.append(f"| **{t['control']}** — {t['title']} | {label(t['from'])} | {label(t['to'])} "
                     f"| {', '.join(t['checks']) or '—'} |")
        L.append("")
        for t in regressions:
            affected = "; ".join(f"{STANDARD_NAMES.get(k, k)}: {', '.join(v)}" for k, v in sorted(t["affects"].items()))
            L.append(f"- `{t['control']}` now affects {affected}")
        L.append("")

    if improvements:
        L.append("## 2. Closed since the last run\n")
        for t in improvements:
            L.append(f"- **{t['control']}** — {t['title']}: {label(t['from'])} → {label(t['to'])}")
        L.append("")

    if remapped or new_controls:
        L.append("## 3. Mapping changes\n")
        L.append("Your evidence did not change. What it answers to did.\n")
        for m in remapped + new_controls:
            tag = "**new control**" if m["kind"] == "new-control" else "remapped"
            L.append(f"**{m['control']}** — {m['title']} ({tag})  ")
            for std, refs in sorted(m["added"].items()):
                L.append(f"  - added → {STANDARD_NAMES.get(std, std)}: {', '.join(refs)}")
            for std, refs in sorted(m["removed"].items()):
                L.append(f"  - removed → {STANDARD_NAMES.get(std, std)}: {', '.join(refs)}")
            L.append("")

    if d["objective_changes"]:
        L.append("## 4. Checks whose question changed\n")
        L.append("Evidence collected against the old wording may not answer the new one.\n")
        for c in d["objective_changes"]:
            if c["kind"] == "changed":
                L.append(f"**{c['check']}** — {c['title']}  ")
                L.append(f"  was: _{c['was']}_  ")
                L.append(f"  now: _{c['now']}_\n")
            else:
                L.append(f"- **{c['check']}** ({c['kind']}) — {c['title']}")
        L.append("")

    if d.get("answer_changes"):
        L.append("## 4b. Attestations whose answer changed\n")
        for c in d["answer_changes"]:
            note = "" if c["declared"] else " — **the new attestation does not say what it replaced** (Protocol §3.8)"
            L.append(f"- **{c['check']}** — {c['title']}: answer {c['was']} → {c['now']}"
                     f" (attested {c.get('attested_on') or '?'}){note}")
        L.append("")

    if d["framework_impact"]:
        L.append("## 5. Framework impact\n")
        L.append("| Framework | References that moved | New references |")
        L.append("|---|---|---|")
        for std, imp in sorted(d["framework_impact"].items()):
            moved = ", ".join(f"{m['reference']} ({label(m['from'])}→{label(m['to'])})" for m in imp["moved"][:6])
            if len(imp["moved"]) > 6:
                moved += f" +{len(imp['moved']) - 6} more"
            new = ", ".join(imp["new_references"][:8]) or "—"
            if len(imp["new_references"]) > 8:
                new += f" +{len(imp['new_references']) - 8} more"
            L.append(f"| {STANDARD_NAMES.get(std, std)} | {moved or '—'} | {new} |")
        L.append("")

    L.append("## 6. What to re-run\n")
    if d["rerun"]:
        L.append("```")
        L.append("python3 tools/baseline-validate.py --target . --oscal-dir oscal \\")
        L.append("    --out artifact.json --report report.md")
        L.append("```")
        L.append("\nChecks affected by this change:\n")
        for c in d["rerun"]:
            L.append(f"- `{c}`")
        L.append("\nEvidence for every other control carries forward with its original citation and "
                 "date. Re-map, don't re-audit.\n")
    else:
        L.append("Nothing. No control's meaning, mapping or result changed.\n")
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(description="Impact diff between two Baseline artifacts")
    ap.add_argument("before")
    ap.add_argument("after")
    ap.add_argument("--out", default="impact.md")
    ap.add_argument("--json", dest="json_out", default="")
    args = ap.parse_args()

    with open(args.before, encoding="utf-8") as fh:
        before = json.load(fh)
    with open(args.after, encoding="utf-8") as fh:
        after = json.load(fh)

    d = diff(before, after)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(render(d))
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(d, fh, indent=2)
            fh.write("\n")

    regressions = sum(1 for t in d["transitions"] if t["direction"] == "regression")
    print(f"{regressions} regression(s), {len(d['mapping_changes'])} mapping change(s), "
          f"{len(d['rerun'])} check(s) to re-run → {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
