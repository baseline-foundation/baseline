#!/usr/bin/env python3
# baseline-toolkit-file: discovery (tools/discover.py skips copies of this file)
"""Applicability: which framework requirements apply to a system (Protocol 0.4.0 section 3.10).

    python3 tools/applicability.py --check             fail unless the catalogs are complete
    python3 tools/applicability.py --target PATH       print what applies to a system

Reads catalog/requirements.json, catalog/applicability.json, catalog/discovery.json and
catalog/crosswalk.json from this toolkit. For each requirement (every counted requirement, and
every SOC 2 optional-category criterion) it decides, from the facts discovery found:

  applies, checked        it applies and a Baseline control maps it, so the run tests it
  applies, scoped out     it applies, but every control that maps it is declared not applicable,
                          so nothing tests it (never counted as checked)
  applies, no check yet   it applies and no control maps it yet; the planned control is named
  not applicable          a rule shows it cannot apply, and says why
  question                it turns on a fact only a person can answer

A question is asked whenever its answer, with every fact that follows from it worked out again,
changes at least one requirement. A fact defined as "any of" others (ai.in_use) is asked through
those others, and a question about a framework's details waits until whether the framework
applies is known. A requirement is never dropped silently: a rule that rules it out says why, an override in the
scope file needs a written reason, and an unknown fact is asked, not assumed. --check fails on
a requirement no rule matches, a rule that decides nothing (an id that does not exist, or one
always beaten by a more specific rule), a rule or framework that names a fact discovery does not
define, a malformed expression, and a discovery catalog that cannot be compiled.

Standard library only.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
MIN_REASON = 20
KINDS = {"path", "content", "dependency", "git_author", "scope"}


def _load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


coverage = _load_module("baseline_coverage", "coverage.py")
discover = _load_module("baseline_discover", "discover.py")


def load_catalogs(root: str = ROOT) -> dict:
    def j(*p):
        with open(os.path.join(root, *p), encoding="utf-8") as fh:
            return json.load(fh)
    return {"requirements": j("catalog", "requirements.json"), "applicability": j("catalog", "applicability.json"),
            "discovery": j("catalog", "discovery.json"), "crosswalk": j("catalog", "crosswalk.json")}


def evaluated(fw: str, entry: dict) -> bool:
    """Requirements applicability decides: the counted ones (SOC 2's optional categories are counted)."""
    return coverage.counted(fw, entry)


# ---------------------------------------------------------------- expressions

def facts_in(expr) -> set[str]:
    if expr == "always":
        return set()
    if isinstance(expr, str):
        return {expr}
    if isinstance(expr, dict) and len(expr) == 1:
        (op, items), = expr.items()
        if op in ("any", "all") and isinstance(items, list) and items:
            out = set()
            for i in items:
                out |= facts_in(i)
            return out
    raise ValueError(f"not an expression: {expr!r}")


def evaluate(expr, values: dict):
    """True, False or None (unknown), with three-valued any/all."""
    if expr == "always":
        return True
    if isinstance(expr, str):
        return values.get(expr)
    (op, items), = expr.items()
    vals = [evaluate(i, values) for i in items]
    if op == "any":
        if any(v is True for v in vals):
            return True
        return False if all(v is False for v in vals) else None
    if any(v is False for v in vals):
        return False
    return True if all(v is True for v in vals) else None


def rule_for(fw: str, rid: str, rules: list[dict]):
    """The most specific rule matching a requirement id: exact beats prefix, longer prefix wins. An SP
    800-53 control enhancement, such as AC-18(1), follows its base control's own rule (AC-18) unless a
    rule names the enhancement itself (AC-18(3) has its own)."""
    best, best_key = None, None
    base = rid.split("(")[0] if fw == "nist_800_53_r5" and "(" in rid else None
    for r in rules:
        if r.get("framework") != fw:
            continue
        for pat in r.get("ids") or []:
            if pat == rid:
                key = (3, len(pat))
            elif base and pat == base:
                key = (2, len(pat))
            elif pat.endswith("*") and rid.startswith(pat[:-1]):
                key = (1, len(pat))
            else:
                continue
            if best_key is None or key > best_key:
                best, best_key = (r, pat), key
    return best


# ---------------------------------------------------------------- catalog check

def check_catalogs(cat: dict) -> list[str]:
    problems: list[str] = []
    disc, app, req = cat["discovery"], cat["applicability"], cat["requirements"]
    fact_ids = [f.get("id") for f in disc.get("facts", [])]
    if len(set(fact_ids)) != len(fact_ids):
        problems.append("discovery.json: a fact id is listed twice")
    known = set(fact_ids)
    for f in disc.get("facts", []):
        fid = f.get("id")
        for k in ("title", "question"):
            if not isinstance(f.get(k), str) or len(f[k]) < 10:
                problems.append(f"discovery.json {fid}: needs a {k}")
        if f.get("absent", "ask") != "ask" or "absent_reason" in f:
            problems.append(f"discovery.json {fid}: a fact is never false for lack of detection (Protocol 3.10); "
                            f"absent can only be 'ask'")
        for src in f.get("derived_from") or []:
            if src not in known:
                problems.append(f"discovery.json {fid}: derived from {src}, which is not a fact")
        if f.get("derived_from") and f.get("derived_mode", "or") not in ("or", "implies"):
            problems.append(f"discovery.json {fid}: derived_mode must be 'or' or 'implies'")
        seen = set()
        for d in (f.get("detect") or []) + (f.get("hints") or []):
            did = d.get("id")
            if did in seen:
                problems.append(f"discovery.json {fid}: detector {did} listed twice")
            seen.add(did)
            kind = d.get("kind")
            if kind not in KINDS:
                problems.append(f"discovery.json {fid}/{did}: unknown kind {kind!r}")
                continue
            need = {"path": "patterns", "content": "files", "dependency": "names", "git_author": "regex",
                    "scope": "pointers"}[kind]
            if not d.get(need):
                problems.append(f"discovery.json {fid}/{did}: needs {need}")
            if kind in ("content", "git_author"):
                try:
                    re.compile(d.get("regex", ""))
                    if not d.get("regex"):
                        raise re.error("empty")
                except re.error as exc:
                    problems.append(f"discovery.json {fid}/{did}: regex does not compile ({exc})")
    try:
        discover.order_facts(disc.get("facts", []))
    except ValueError as exc:
        problems.append(f"discovery.json: {exc}")

    def check_expr(where, expr):
        try:
            for fact in facts_in(expr):
                if fact not in known:
                    problems.append(f"{where}: names {fact!r}, which discovery.json does not define")
        except ValueError as exc:
            problems.append(f"{where}: {exc}")

    fws = req["frameworks"]
    gates = app.get("frameworks") or {}
    for fw in fws:
        if fw not in gates:
            problems.append(f"applicability.json: framework {fw} has no 'when'")
        else:
            check_expr(f"applicability.json framework {fw}", gates[fw].get("when"))
            if gates[fw].get("when") != "always" and not gates[fw].get("why"):
                problems.append(f"applicability.json framework {fw}: a conditional framework needs a 'why'")
    for fw in gates:
        if fw not in fws:
            problems.append(f"applicability.json: framework {fw} is not in requirements.json")
    rules = app.get("rules") or []
    used: dict[tuple[int, str], int] = {}
    for i, r in enumerate(rules):
        where = f"applicability.json rule {i + 1} ({r.get('framework')} {', '.join(r.get('ids') or [])})"
        if r.get("framework") not in fws:
            problems.append(f"{where}: unknown framework")
            continue
        if not r.get("ids"):
            problems.append(f"{where}: no ids")
        check_expr(where, r.get("when"))
        if r.get("when") != "always" and not (isinstance(r.get("why"), str) and len(r["why"]) >= 10):
            problems.append(f"{where}: a conditional rule needs a 'why' saying what is true when it does not apply")
        for pat in r.get("ids") or []:
            used[(i, pat)] = 0
    for fw, spec in fws.items():
        for e in spec["requirements"]:
            if not evaluated(fw, e):
                continue
            hit = rule_for(fw, e["id"], rules)
            if hit is None:
                problems.append(f"{fw} {e['id']}: no applicability rule matches it")
                continue
            r, pat = hit
            used[(rules.index(r), pat)] += 1
    for (i, pat), n in sorted(used.items()):
        if n == 0:
            problems.append(f"applicability.json rule {i + 1} ({rules[i].get('framework')}): {pat!r} decides no "
                            f"requirement (no such id, or a more specific rule always wins)")
    return problems


# ---------------------------------------------------------------- deciding

def mapping(crosswalk: dict, req: dict) -> dict[str, dict[str, list[str]]]:
    """For each framework, requirement id -> the Baseline controls that map it."""
    out: dict[str, dict[str, list[str]]] = {}
    for fw, spec in req["frameworks"].items():
        aliases = spec.get("aliases") or {}
        ids = {e["id"] for e in spec["requirements"]}
        direct: dict[str, list[str]] = {}
        via: dict[str, list[str]] = {}
        for c in crosswalk.get("controls", []):
            for ref in (c.get("maps") or {}).get(fw, []):
                t = aliases.get(ref, ref)
                if t not in ids:
                    continue
                for u in coverage.units(fw, t):
                    (direct if u == t else via).setdefault(u, []).append(c["id"])
        # A base control is tested by the controls that map it; only where none does is it tested
        # through the controls that map its enhancements (IA-2 through IA-2(1)). Crediting it with
        # every enhancement's control would let an unrelated control keep it "checked".
        out[fw] = {k: sorted(set(direct.get(k) or via.get(k) or [])) for k in set(direct) | set(via)}
    return out


def read_overrides(scope: dict, req: dict):
    out, problems = {}, []
    raw = (scope or {}).get("requirement_overrides")
    if raw is None:
        return out, problems
    if not isinstance(raw, list):
        return out, ["requirement_overrides is not a list; none were used"]
    for i, o in enumerate(raw):
        where = f"requirement_overrides[{i}]"
        if not isinstance(o, dict):
            problems.append(f"{where}: not an object; ignored"); continue
        fw, rid = o.get("framework"), o.get("id")
        spec = req["frameworks"].get(fw) if isinstance(fw, str) else None
        if spec is None or not any(e["id"] == rid and evaluated(fw, e) for e in spec["requirements"]):
            problems.append(f"{where}: {fw} {rid} is not a requirement Baseline decides; ignored"); continue
        if not isinstance(o.get("applies"), bool):
            problems.append(f"{where}: needs a true or false 'applies'; ignored"); continue
        reason = o.get("reason")
        if not isinstance(reason, str) or len(reason.strip()) < MIN_REASON:
            problems.append(f"{where}: needs a 'reason' of at least {MIN_REASON} characters; ignored"); continue
        if (fw, rid) in out:
            problems.append(f"{where}: {fw} {rid} is overridden twice; the first is used"); continue
        out[(fw, rid)] = {"applies": o["applies"], "reason": reason.strip()}
    return out, problems


def decide(profile: dict, cat: dict, scope: dict | None = None, control_status: dict | None = None,
           declared_na: dict | None = None, previous: dict | None = None) -> dict:
    """The 'applicability' section of an artifact."""
    scope = scope or {}
    req, app, disc = cat["requirements"], cat["applicability"], cat["discovery"]
    values = {fid: r["value"] for fid, r in profile["facts"].items()}
    maps = mapping(cat["crosswalk"], req)
    overrides, problems = read_overrides(scope, req)
    problems = list(profile.get("problems") or []) + problems
    rules = app["rules"]
    gates = app["frameworks"]
    control_status = control_status or {}
    declared_na = declared_na or {}
    frameworks, conflict_reqs = {}, {}

    def outcome(fw, e, vals):
        gate = gates[fw]
        g = evaluate(gate["when"], vals)
        r, _ = rule_for(fw, e["id"], rules)
        v = evaluate(r["when"], vals)
        # The facts named are the ones that decided: those that are false where it does not
        # apply, those that are true where it does.
        if g is False:
            return False, gate.get("why", ""), sorted(f for f in facts_in(gate["when"]) if vals.get(f) is False)
        if v is False:
            return False, r.get("why", ""), sorted(f for f in facts_in(r["when"]) if vals.get(f) is False)
        if g is True and v is True:
            return True, "", sorted(f for f in facts_in(gate["when"]) | facts_in(r["when"]) if vals.get(f) is True)
        unknown = sorted(f for f in facts_in(gate["when"]) | facts_in(r["when"]) if vals.get(f) is None)
        return None, "", unknown

    for fw, spec in req["frameworks"].items():
        rows, counts = [], {"applicable": 0, "checked": 0, "scoped_out": 0, "no_check_yet": 0, "not_applicable": 0,
                            "question": 0}
        for e in spec["requirements"]:
            if not evaluated(fw, e):
                continue
            applies, why, facts = outcome(fw, e, values)
            row = {"id": e["id"]}
            if e.get("title"):
                row["title"] = e["title"]
            if e.get("optional_category"):
                row["optional"] = True
            ov = overrides.get((fw, e["id"]))
            base = e["id"].split("(")[0] if fw == "nist_800_53_r5" and "(" in e["id"] else None
            base_ov = overrides.get((fw, base)) if base else None
            own_rule = base is not None and any(e["id"] in (r.get("ids") or []) for r in rules
                                                if r.get("framework") == fw)
            if own_rule:
                base_ov = None  # it is decided by its own rule, not by its base control (AC-18(3))
            if ov is None and base_ov is not None and base_ov["applies"] is False:
                # An enhancement applies only where its base control does: a person's ruling that the
                # base does not apply rules out its enhancements too, with the same reason.
                ov = dict(base_ov, reason=f"{base} does not apply: {base_ov['reason']}")
            elif ov is not None and ov["applies"] is True and base_ov is not None and base_ov["applies"] is False:
                problems.append(f"requirement_overrides: {fw} {e['id']} is said to apply, but its base control {base} "
                                f"is said not to; an enhancement applies only where its base control does")
            if ov is not None:
                row["override"] = {"from": applies, "reason": ov["reason"]}
                # The result is the person's, not the facts': no fact is credited with it.
                applies, why, facts = ov["applies"], ov["reason"], []
            if applies is True:
                counts["applicable"] += 1
                controls = maps[fw].get(e["id"])
                na = [c for c in (controls or []) if c in declared_na]
                if controls and len(na) == len(controls):
                    # It applies, but every control that would test it is scoped out, so nothing
                    # tests it. Where a fact brought it in (the rule is not "always"), the facts
                    # contradict the scoping claim; otherwise it is a gap in what Baseline maps.
                    row["state"] = "scoped-out"
                    row["controls"] = [{"id": c, "status": "not-applicable"} for c in controls]
                    if e.get("general_plan"):
                        row["general_plan"] = {"control": e["general_plan"].get("control"),
                                               "kind": e["general_plan"].get("kind")}
                    counts["scoped_out"] += 1
                    # A general requirement only AI controls map is a crosswalk gap (its general plan
                    # is shown), not a scoping claim a fact contradicts.
                    if facts and not e.get("general_plan"):
                        for c in na:
                            conflict_reqs.setdefault(c, {"requirements": [], "facts": set()})
                            conflict_reqs[c]["requirements"].append(f"{fw} {e['id']}")
                            conflict_reqs[c]["facts"].update(facts)
                elif controls:
                    row["state"] = "checked"
                    row["controls"] = [{"id": c, "status": control_status.get(c, "not-run")} for c in controls]
                    counts["checked"] += 1
                else:
                    row["state"] = "no-check-yet"
                    plan = e.get("planned") or {}
                    if plan:
                        row["planned"] = {"control": plan.get("control"), "kind": plan.get("kind")}
                    counts["no_check_yet"] += 1
            elif applies is False:
                row["state"] = "not-applicable"
                row["why"] = why
                counts["not_applicable"] += 1
            else:
                row["state"] = "question"
                row["waiting_on"] = facts
                counts["question"] += 1
            if facts and applies is not None and "override" not in row:
                row["facts"] = facts
            rows.append(row)
        g = evaluate(gates[fw]["when"], values)
        frameworks[fw] = {"name": spec["name"], "applies": g, "reference": bool(gates[fw].get("reference")),
                          "evaluated": len(rows), **counts, "detail": rows}
        if gates[fw].get("note"):
            frameworks[fw]["note"] = gates[fw]["note"]
        if g is False:
            frameworks[fw]["why"] = gates[fw].get("why", "")

    conflicts = [{"control": c, "requirements": sorted(set(v["requirements"])), "facts": sorted(v["facts"]),
                  "said": f"the scope file declares {c} not applicable, but {', '.join(sorted(v['facts']))} "
                          f"{'is' if len(v['facts']) == 1 else 'are'} true, so {len(set(v['requirements']))} "
                          f"requirement(s) that only {c} tests apply"}
                 for c, v in sorted(conflict_reqs.items())]

    # Questions: an unknown fact is asked only if its answer changes at least one requirement,
    # working out again every fact that follows from it. A fact defined as "any of" others is not
    # asked itself; its sources are. A requirement in a framework whose own gate is still unknown
    # does not make a question (answer the gate first), unless the fact is part of that gate.
    titles = {f["id"]: f for f in disc["facts"]}
    questions = []
    pf = profile["facts"]

    def upstream(ids):
        """Facts plus everything they are derived from, so the sources of a derived gate count."""
        out, todo = set(), list(ids)
        while todo:
            x = todo.pop()
            if x in out:
                continue
            out.add(x)
            todo += (titles.get(x) or {}).get("derived_from") or []
        return out

    for fid, val in values.items():
        if val is not None:
            continue
        f_def = titles[fid]
        if f_def.get("derived_from") and f_def.get("derived_mode", "or") == "or":
            continue
        vt = discover.rederive(pf, disc, dict(values, **{fid: True}), fixed=fid)
        vf = discover.rederive(pf, disc, dict(values, **{fid: False}), fixed=fid)
        affected = []
        for fw, spec in req["frameworks"].items():
            gate_facts = upstream(facts_in(gates[fw]["when"]))
            if evaluate(gates[fw]["when"], values) is None and fid not in gate_facts:
                continue
            for e in spec["requirements"]:
                if not evaluated(fw, e) or (fw, e["id"]) in overrides:
                    continue
                if outcome(fw, e, vt)[0] != outcome(fw, e, vf)[0]:
                    affected.append(f"{fw} {e['id']}")
        if affected:
            q = {"fact": fid, "question": f_def["question"], "requirements_affected": len(affected),
                 "requirements": affected}
            hints = pf[fid].get("hints")
            if hints:
                q["hints"] = hints
            questions.append(q)
    questions.sort(key=lambda q: (-q["requirements_affected"], q["fact"]))

    changes = None
    prev_app = (previous or {}).get("applicability") if isinstance(previous, dict) else None
    if isinstance(prev_app, dict) and prev_app.get("error"):
        changes = {"note": "the previous record could not work out applicability, so there is nothing to compare"}
    prev_facts = ((prev_app or {}).get("profile") or {}).get("facts") if isinstance(prev_app, dict) else None
    if isinstance(prev_facts, dict):
        fact_changes = []
        for fid, r in profile["facts"].items():
            if fid not in prev_facts:
                fact_changes.append({"fact": fid, "was": "not in the previous record", "now": r["value"], "source": r["source"]})
                continue
            before = prev_facts[fid].get("value") if isinstance(prev_facts.get(fid), dict) else None
            if not isinstance(before, (bool, type(None))):
                before = "unreadable in the previous record"
            if before != r["value"]:
                fact_changes.append({"fact": fid, "was": before, "now": r["value"], "source": r["source"]})
        applies_states = ("checked", "scoped-out", "no-check-yet")
        newly, no_longer, dropped = [], [], []
        for fw, f in frameworks.items():
            pfw = (prev_app.get("frameworks") or {}).get(fw)
            before = ({d.get("id"): d.get("state") for d in (pfw or {}).get("detail") or []
                       if isinstance(d, dict) and isinstance(d.get("id"), str)}
                      if isinstance(pfw, dict) else {})
            now_ids = set()
            for d in f["detail"]:
                now_ids.add(d["id"])
                was = before.get(d["id"])
                if d["state"] in applies_states and was not in applies_states:
                    newly.append(f"{fw} {d['id']}")
                elif d["state"] not in applies_states and was in applies_states:
                    no_longer.append(f"{fw} {d['id']}")
            dropped += [f"{fw} {i}" for i in sorted(set(before) - now_ids) if i]
        changes = {"facts": fact_changes, "now_apply": newly, "no_longer_apply": no_longer,
                   "no_longer_listed": dropped}

    return {
        "protocol_section": "3.10",
        "discovery_version": disc.get("discovery_version"),
        "applicability_version": app.get("applicability_version"),
        "profile": {k: v for k, v in profile.items() if k != "problems"},
        "frameworks": frameworks,
        "questions": questions,
        "conflicts": conflicts,
        "changes_since_previous": changes,
        "problems": problems,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--target", default=None)
    ap.add_argument("--scope", default=None)
    args = ap.parse_args(argv)
    cat = load_catalogs()
    problems = check_catalogs(cat)
    if problems:
        print(f"FAIL: {len(problems)} problem(s):")
        for p in problems:
            print(f"  {p}")
        return 1
    if args.check and not args.target:
        n = sum(1 for fw, s in cat["requirements"]["frameworks"].items() for e in s["requirements"] if evaluated(fw, e))
        print(f"ok: {n} requirements, each decided by one rule; {len(cat['discovery']['facts'])} facts; "
              f"{len(cat['applicability']['rules'])} rules, each deciding at least one requirement")
        return 0
    target = args.target or "."
    scope = {}
    path = args.scope or os.path.join(target, "baseline-scope.json")
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            scope = json.load(fh)
    result = decide(discover.discover(target, scope), cat, scope, declared_na=scope.get("not_applicable") or {})
    for fw, f in result["frameworks"].items():
        state = {True: "applies", False: "does not apply", None: "unknown"}[f["applies"]]
        print(f"  {f['name']}: {state}; {f['checked']} checked, {f['scoped_out']} scoped out, {f['no_check_yet']} no check yet, "
              f"{f['not_applicable']} not applicable, {f['question']} waiting on a question")
    for q in result["questions"]:
        print(f"  ? {q['fact']} ({q['requirements_affected']} requirements): {q['question']}")
    for c in result["conflicts"]:
        print(f"  ! {c['said']}: {', '.join(c['requirements'])}")
    for p in result["problems"]:
        print(f"  problem: {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
