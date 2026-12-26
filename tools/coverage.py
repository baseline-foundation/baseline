#!/usr/bin/env python3
"""Coverage: where every requirement in the seven frameworks stands against the crosswalk.

    python3 tools/coverage.py            write catalog/coverage.json and print the summary
    python3 tools/coverage.py --check    fail unless every mapping is valid, every unmapped
                                         requirement has a planned home, and coverage.json
                                         matches what the crosswalk gives now

Reads catalog/requirements.json (every requirement, with a planned control for those not yet
mapped) and catalog/crosswalk.json. It fails when:
  - the crosswalk maps to a requirement that is not in the framework's list, or that the
    framework has withdrawn (for SP 800-171 r3 it names what replaced it);
  - the crosswalk names a framework requirements.json does not list;
  - a counted requirement is neither mapped nor planned, so nobody has decided where it goes;
  - a requirement is planned for a control the crosswalk now has but does not map it to
    (the plan was carried out but the mapping was not made, or the plan is stale);
  - outside the two AI frameworks, a requirement is mapped only through AI controls (BL-AI-*)
    without a general_plan naming the general control meant to take it (a system that uses no
    AI scopes those controls out, so the requirement would go untested unseen), or a
    general_plan is stale (the requirement is no longer mapped only through AI controls);
  - with --check, catalog/coverage.json is not what this run computes.

Standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "catalog", "coverage.json")

# How many requirements each framework's list holds, withdrawn ones included. Pinned here, in
# code a reviewer reads, so a requirement deleted from catalog/requirements.json is caught
# rather than quietly dropping out of the count. Change a number only with the source that
# justifies it.
LISTED = {"nist_800_53_r5": 1196, "nist_800_171_r3": 130, "iso_27001_2022": 93, "soc2_tsc": 61,
          "hipaa_security_rule": 65, "iso_42001": 38, "nist_ai_rmf": 72}
# How many of those count, and how many are withdrawn, pinned for the same reason: flipping a
# flag (withdrawn, moderate) would otherwise shrink the denominator unseen.
COUNTED = {"nist_800_53_r5": 287, "nist_800_171_r3": 97, "iso_27001_2022": 93, "soc2_tsc": 61,
           "hipaa_security_rule": 65, "iso_42001": 38, "nist_ai_rmf": 72}
WITHDRAWN = {"nist_800_53_r5": 182, "nist_800_171_r3": 33}


AI_FRAMEWORKS = {"iso_42001", "nist_ai_rmf"}


def counted(fw: str, entry: dict) -> bool:
    """Whether a requirement is in the coverage denominator."""
    if entry.get("withdrawn"):
        return False
    if fw == "nist_800_53_r5":
        return bool(entry.get("moderate"))
    return True


def units(fw: str, ref: str) -> list[str]:
    """The counted requirements a crosswalk reference covers: itself, and for an SP 800-53 control
    enhancement also its base control (a control is met through its enhancements)."""
    if fw == "nist_800_53_r5" and "(" in ref:
        return [ref, ref.split("(")[0]]
    return [ref]


CONTROL_ID = re.compile(r"^BL-[A-Z]{2}-\d{2}$")


def general_plan_problem(gp, rid: str, mapped: dict, control_ids: set) -> str:
    """Why a general_plan is not acceptable, or '' if it is."""
    if not isinstance(gp, dict) or not isinstance(gp.get("control"), str):
        return "give it a general_plan naming the general (non-AI) control meant to take it"
    c = gp["control"]
    if not CONTROL_ID.match(c) or c.startswith("BL-AI-"):
        return f"its general_plan names {c!r}, which is not a general (non-AI) Baseline control id"
    if gp.get("kind") not in ("script", "judgment", "organizational"):
        return "its general_plan needs a kind: script, judgment or organizational"
    action = gp.get("action")
    if action == "new" and c in control_ids:
        return f"its general_plan says {c} is new, but it exists and does not map it: map it, or re-plan it"
    if action == "extend" and c not in control_ids:
        return f"its general_plan extends {c}, which is not a control"
    if action not in ("new", "extend"):
        return "its general_plan needs an action: new or extend"
    if c in mapped.get(rid, []):
        return f"its general_plan names {c}, which already maps it"
    return ""


def compute(crosswalk: dict, req: dict) -> tuple[dict, list[str]]:
    problems: list[str] = []
    result = {"crosswalk_version": crosswalk.get("crosswalk_version"), "generated_from": "catalog/requirements.json",
              "frameworks": {}}
    known_fw = req["frameworks"]
    control_ids = {c["id"] for c in crosswalk["controls"]}
    for c in crosswalk["controls"]:
        for fw in c.get("maps", {}):
            if fw not in known_fw:
                problems.append(f"{c['id']}: maps to {fw!r}, which catalog/requirements.json does not list")
    for fw in sorted(set(LISTED) - set(known_fw)):
        problems.append(f"catalog/requirements.json no longer lists {fw}")
    for fw, spec in known_fw.items():
        entries = spec["requirements"]
        if fw not in LISTED:
            problems.append(f"{fw}: not a framework this tool knows; add it to LISTED with its source")
        elif len(entries) != LISTED[fw]:
            problems.append(f"{fw}: {len(entries)} requirements listed, but its source has {LISTED[fw]}; "
                            f"a requirement was added or deleted")
        by_id = {e["id"]: e for e in entries}
        if len(by_id) != len(entries):
            problems.append(f"{fw}: a requirement id is listed twice")
        aliases = spec.get("aliases") or {}
        mapped: dict[str, list[str]] = {}
        via: dict[str, list[str]] = {}  # a base control mapped only through its enhancements
        for c in crosswalk["controls"]:
            for ref in c.get("maps", {}).get(fw, []):
                target = aliases.get(ref, ref)
                e = by_id.get(target)
                if e is None:
                    problems.append(f"{c['id']}: {fw} {ref} is not a requirement in that framework")
                    continue
                if e.get("withdrawn"):
                    into = ", ".join(e.get("replaced_by") or [])
                    problems.append(f"{c['id']}: {fw} {ref} was withdrawn" + (f"; it was replaced by {into}" if into else ""))
                    continue
                for u in units(fw, target):
                    (mapped if u == target else via).setdefault(u, []).append(c["id"])
        for k, v in via.items():
            mapped.setdefault(k, v)
        rows, kinds = [], {"script": 0, "judgment": 0, "organizational": 0}
        n_counted = n_mapped = 0
        for e in entries:
            gp = e.get("general_plan")
            ai_only = e["id"] in mapped and all(c.startswith("BL-AI-") for c in mapped[e["id"]])
            # Requirements applicability decides: the counted ones (SOC 2's optional categories included).
            decided = counted(fw, e)
            gp_row = None
            if decided and fw not in AI_FRAMEWORKS and ai_only:
                why = general_plan_problem(gp, e["id"], mapped, control_ids)
                if why:
                    problems.append(f"{fw} {e['id']}: mapped only through {', '.join(sorted(set(mapped[e['id']])))}, "
                                    f"which a system without AI scopes out; {why}")
                else:
                    gp_row = {"control": gp["control"], "kind": gp["kind"]}
            elif gp is not None:
                problems.append(f"{fw} {e['id']}: carries a general_plan but is not a decided requirement mapped only "
                                f"through AI controls; remove it")
            plan = e.get("planned")
            if isinstance(plan, dict) and not CONTROL_ID.match(str(plan.get("control", ""))):
                problems.append(f"{fw} {e['id']}: planned for {plan.get('control')!r}, which is not a Baseline control id")
            elif fw not in AI_FRAMEWORKS and isinstance(plan, dict) and str(plan.get("control", "")).startswith("BL-AI-"):
                problems.append(f"{fw} {e['id']}: planned for {plan['control']}, an AI control a system without AI "
                                f"scopes out; plan it for a general control")
            if not counted(fw, e):
                continue
            n_counted += 1
            row = {"id": e["id"]}
            if gp_row:
                row["general_plan"] = gp_row
            if e["id"] in mapped:
                n_mapped += 1
                row["mapped_by"] = sorted(set(mapped[e["id"]]))
                if plan is not None:
                    problems.append(f"{fw} {e['id']}: mapped by {', '.join(row['mapped_by'])} but still carries a plan; "
                                    f"remove the plan")
            else:
                if not isinstance(plan, dict) or not plan.get("control") or plan.get("kind") not in kinds:
                    problems.append(f"{fw} {e['id']}: not mapped and no planned control, so nobody has decided where it goes")
                    continue
                action = plan.get("action")
                if action not in ("new", "extend"):
                    problems.append(f"{fw} {e['id']}: plan action must be new or extend, not {action!r}")
                elif action == "new" and plan["control"] in control_ids:
                    problems.append(f"{fw} {e['id']}: planned for {plan['control']}, which now exists but does not map it; "
                                    f"add the mapping or re-plan it")
                elif action == "extend" and plan["control"] not in control_ids:
                    problems.append(f"{fw} {e['id']}: planned to extend {plan['control']}, which is not a control")
                kinds[plan["kind"]] += 1
                row["planned"] = {"control": plan["control"], "kind": plan["kind"]}
            rows.append(row)
        if fw in COUNTED and n_counted != COUNTED[fw]:
            problems.append(f"{fw}: {n_counted} requirements counted, but its source has {COUNTED[fw]}; a flag "
                            f"(withdrawn, moderate) was changed")
        n_withdrawn = sum(1 for e in entries if e.get("withdrawn"))
        if n_withdrawn != WITHDRAWN.get(fw, 0):
            problems.append(f"{fw}: {n_withdrawn} requirements marked withdrawn, but its source has {WITHDRAWN.get(fw, 0)}")
        result["frameworks"][fw] = {"name": spec["name"], "counted": spec["counted"], "requirements": n_counted,
                                    "mapped": n_mapped, "unmapped": n_counted - n_mapped, "unmapped_by_kind": kinds,
                                    "detail": rows}
    return result, problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    with open(os.path.join(ROOT, "catalog", "crosswalk.json"), encoding="utf-8") as fh:
        crosswalk = json.load(fh)
    with open(os.path.join(ROOT, "catalog", "requirements.json"), encoding="utf-8") as fh:
        req = json.load(fh)
    result, problems = compute(crosswalk, req)
    text = json.dumps(result, indent=1, ensure_ascii=False) + "\n"
    if problems:
        print(f"FAIL: {len(problems)} problem(s):")
        for p in problems:
            print(f"  {p}")
        return 1
    if args.check:
        try:
            current = open(OUT, encoding="utf-8").read()
        except OSError:
            current = ""
        if current != text:
            print("FAIL: catalog/coverage.json does not match the crosswalk; run python3 tools/coverage.py and commit it")
            return 1
    else:
        with open(OUT, "w", encoding="utf-8") as fh:
            fh.write(text)
    for fw, r in result["frameworks"].items():
        k = r["unmapped_by_kind"]
        print(f"  {r['name']}: {r['mapped']} of {r['requirements']} mapped; unmapped {r['unmapped']} "
              f"({k['script']} script, {k['judgment']} judgment, {k['organizational']} organizational)")
    print("ok: every mapping is valid and every unmapped requirement has a planned home"
          + ("" if args.check else f"; wrote {os.path.relpath(OUT, ROOT)}"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
