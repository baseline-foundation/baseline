#!/usr/bin/env python3
"""
Auditor outputs: what an auditor of a given standard expects, generated from a Baseline record.

    python3 tools/auditor_outputs.py artifact.json --standard iso_27001 --out-dir audit/

or, from the validator, --auditor-output iso_27001 (repeatable). For ISO/IEC 27001:2022 it writes the files
below; for ISO/IEC 42001:2023 the same three, named iso_42001-...; for ISO 9001:2026 an evidence map and gap
report (iso_9001-evidence-map.md and .xlsx), judged from the organization's management-system register; for
SOC 2 a controls matrix (soc2-controls-matrix.md and .xlsx): each Trust Services Criterion the record decides,
whether it is in scope, the controls that meet it, how each was tested, the result and the exceptions; for the
HIPAA Security Rule a safeguard matrix (hipaa-safeguard-matrix.md and .xlsx): each standard and required or
addressable specification, whether it applies, how it is met and tested, and what the rule asks; for SP 800-53
and SP 800-171 a system security plan summary and POA&M (nist_800_53-ssp-and-poam, nist_800_171-ssp-and-poam);
and for the NIST AI RMF a current profile (nist_ai_rmf-profile).

  iso_27001-statement-of-applicability.md    the Statement of Applicability (clause 6.1.3 d) and
                                             the risk treatment plan (6.1.3 e), for reading
  iso_27001-statement-of-applicability.xlsx  the same as a workbook, with a third sheet for the
                                             management-system clauses 4 to 10

Every row comes from the record: applicability (Protocol section 3.10) says whether an Annex A
control applies, the results of the Baseline controls that map it say how far it is implemented,
and the record's findings are the risk treatment plan. So the SoA cannot disagree with the
results, and a control is never shown as excluded without the reason the record gives. A
control whose applicability waits on an answer is shown as "decision needed", never as excluded.

The SoA's justification for including a control is the organization's to give, from its own
risk assessment (Baseline control BL-RA-02 asks for it). This tool says where each control's
selection comes from and leaves that judgment to the organization; it is a draft for the
organization to adopt, not a document an auditor certifies.

The workbook is written with the standard library only (zip and XML), so the toolkit keeps no
dependencies.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))


def escape(text: str) -> str:
    """XML-escape text for an element or attribute value."""
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))
STANDARDS = {"iso_27001": "iso_27001_2022", "iso_9001": "iso_9001_2026", "iso_42001": "iso_42001", "soc2": "soc2_tsc",
             "hipaa": "hipaa_security_rule", "nist_800_53": "nist_800_53_r5", "nist_800_171": "nist_800_171_r3",
             "nist_ai_rmf": "nist_ai_rmf"}

# Implementation status, from the worst status among the Baseline controls that map the requirement.
IMPLEMENTED = {
    "satisfied": "Implemented",
    "deviation-accepted": "Not fully implemented: the risk is accepted (a recorded deviation)",
    "exception": "Not fully implemented: see the risk treatment plan",
    "partial": "Not fully implemented: see the risk treatment plan",
    "awaiting-attestation": "Awaiting the accountable person's attestation",
    "undetermined": "Not determined: a check could not decide",
    "no-check-defined": "Not assessed by Baseline",
    "not-applicable": "Not applicable",
}
SEVERITY = ["exception", "partial", "undetermined", "awaiting-attestation", "no-check-defined",
            "deviation-accepted", "satisfied", "not-applicable"]


def worst(statuses):
    """The worst status among them. A status this tool does not know is refused, never skipped: skipping
    it could let a failure read as implemented."""
    unknown = sorted(set(statuses) - set(SEVERITY))
    if unknown:
        raise ValueError(f"the record has a status this tool does not know: {', '.join(unknown)}")
    for s in SEVERITY:
        if s in statuses:
            return s
    return "no-check-defined"


def soa_rows(artifact: dict, std: str) -> list[dict]:
    """One row per Annex A control, in catalog order."""
    appl = (artifact.get("applicability") or {}).get("frameworks", {}).get(std)
    if not appl:
        raise ValueError(f"the record has no applicability for {std}; it cannot give a Statement of Applicability")
    if not appl.get("detail"):
        raise ValueError(f"the record's applicability for {std} lists no requirements")
    controls = {c["id"]: c for c in artifact.get("controls", [])}
    refs = artifact.get("standards", {}).get(std, {}).get("references", {})
    risk = next((v.get("risk_control") for k, v in load_catalog()["standards"].items() if STANDARDS.get(k) == std),
                None) or "BL-RA-02"
    rows = []
    for d in appl["detail"]:
        rid, state = d["id"], d["state"]
        bl = [c["id"] for c in d.get("controls", [])]
        statuses = [c.get("status", "") for c in d.get("controls", [])]
        evidence = refs.get(rid, {}).get("evidence_ids", [])
        statements = []
        for cid in bl:
            imp = (controls.get(cid) or {}).get("implementation") or {}
            if imp.get("statement"):
                statements.append(f"{cid}: {imp['statement']}")
        row = {"id": rid, "title": d.get("title", ""), "baseline_controls": bl, "evidence_ids": evidence,
               "implementation_statements": statements}
        if state == "checked":
            w = worst(statuses)
            row.update(applicable="Yes", included_because=(
                "Applies to this system, and is treated by " + ", ".join(bl) +
                f". Confirm the selection against your risk assessment ({risk})."),
                excluded_because="", status=IMPLEMENTED[w], status_detail=w)
        elif state == "no-check-yet":
            row.update(applicable="Yes", included_because=(
                "Applies to this system. No Baseline control tests it yet"
                + (f" (planned: {d['planned']['control']})" if d.get("planned") else "")
                + "; the organization must evidence it directly."),
                excluded_because="", status=IMPLEMENTED["no-check-defined"], status_detail="no-check-defined")
        elif state == "scoped-out":
            # The requirement applies; only the Baseline controls that would test it are scoped out. That is
            # not an exclusion from the SoA: the organization still answers for it.
            reasons = [f"{c}: {(controls.get(c) or {}).get('justification', '').strip()}" for c in bl]
            row.update(applicable="Yes", included_because=(
                "Applies to this system, but every Baseline control that would test it is declared not applicable "
                "(" + "; ".join(reasons) + "). Confirm against your risk assessment (" + risk + ") and evidence it "
                "directly."), excluded_because="", status="Not tested here: its Baseline controls are scoped out",
                status_detail="scoped-out")
        elif state == "not-applicable":
            why = (d.get("why") or "").strip()
            if not why:
                raise ValueError(f"{rid}: the record says it does not apply but gives no reason")
            row.update(applicable="No", included_because="", excluded_because=why,
                       status="Excluded", status_detail="not-applicable")
        elif state == "question":
            row.update(applicable="Decision needed", included_because="", excluded_because="",
                       status="Decision needed: answer " + ", ".join(d.get("waiting_on", [])) +
                              " in the scope file", status_detail="question")
        else:
            raise ValueError(f"{rid}: unknown applicability state {state!r}")
        rows.append(row)
    return rows


def treatment_rows(artifact: dict, std: str) -> list[dict]:
    """The risk treatment plan: each open finding, with the Annex A controls it treats."""
    out = []
    for f in artifact.get("findings", []):
        out.append({"id": f["id"], "control": f["control"], "condition": f.get("condition", ""),
                    "annex_a": f.get("affects", {}).get(std, []), "severity": f.get("severity", ""),
                    "owner": f.get("owner_role", "") or f.get("owner", ""), "opened": f.get("opened", ""),
                    "due": f.get("due", ""), "state": f.get("state", "")})
    return out


def other_rows(artifact: dict, std: str, applies: bool) -> list[dict]:
    """The record's open findings that no requirement row of std carries: their Baseline control maps to nothing
    in std, or only to requirements the record rules out. They are still open weaknesses of the same system, so an
    auditor of std sees them too, in their own table. Nothing is listed when std does not apply at all."""
    if not applies:
        return []
    return [p for p, f in zip(treatment_rows(artifact, std), artifact.get("findings", []))
            if not (f.get("affects") or {}).get(std)]


OTHER_HEAD = ["Finding", "Baseline control", "Not met", "Severity", "Owner", "Opened", "Due", "State"]


def other_sheet(others: list[dict]) -> tuple:
    return ("Other open findings", OTHER_HEAD,
            [[p["id"], p["control"], "Not met: " + p["condition"], p["severity"], p["owner"], p["opened"], p["due"],
              p["state"]] for p in others],
            [9, 14, 60, 10, 22, 12, 12, 10])


def other_markdown(others: list[dict], name: str) -> list[str]:
    """The table of open findings outside the standard's mapping, or nothing when there are none."""
    if not others:
        return []
    L = ["", "## Other open findings\n",
         f"Open findings in the same record whose Baseline controls map to no requirement of {name}. No row above "
         "carries them, but they are open weaknesses of the same system, and an auditor should see every one.\n",
         "| " + " | ".join(OTHER_HEAD) + " |", "|" + "---|" * len(OTHER_HEAD)]
    for p in others:
        L.append(f"| {_md(p['id'])} | {_md(p['control'])} | {_md('Not met: ' + p['condition'])} | {_md(p['severity'])} | "
                 f"{_md(p['owner'])} | {_md(p['opened'])} | {_md(p['due'])} | {_md(p['state'])} |")
    return L


CLAUSE_RANK = ["Missing", "Partial", "Needs a person", "Not applicable", "Met"]
NEXT_STEP = {
    "Met": "Keep the evidence current; it is checked again on every run.",
    "Partial": "Close the gap named here; the risk treatment plan has the open findings.",
    "Missing": "Answer it from the management system's own documents, or add the evidence Baseline can test.",
    "Needs a person": "The accountable person answers the Baseline judgment checks behind it.",
    "Not applicable": "Confirm the reason still holds at the next review.",
}


def clause_result(rows_controls: list[dict], needs_a_person: bool, may_be_excluded: bool = False):
    """(result, gap) for one clause, from the Baseline controls whose results give its evidence. Inconclusive is
    never Met, and a clause only a person can judge is Met only when a person's attested answer is behind it."""
    if not rows_controls:
        return "Missing", ("This record holds no evidence for it, and only a person can judge it." if needs_a_person
                           else "This record holds no evidence for it.")
    statuses = [c["status_detail"] for c in rows_controls]
    worst(statuses)   # refuses a status this tool does not know
    if all(s == "not-applicable" for s in statuses):
        reasons = " ".join(f"{c['id']}: {c.get('justification', '').strip()}" for c in rows_controls)
        if not may_be_excluded:
            return "Missing", ("This clause cannot be excluded, but every Baseline control behind it is declared "
                               "not applicable (" + reasons + "). Evidence it directly.")
        return "Not applicable", reasons
    live = [c for c in rows_controls if c["status_detail"] != "not-applicable"]
    w = worst([c["status_detail"] for c in live])
    named = lambda pick: ", ".join(c["id"] for c in live if c["status_detail"] in pick)
    if w in ("exception", "partial"):
        return "Partial", f"Not fully implemented: {named(('exception', 'partial'))}."
    if w == "undetermined":
        return "Partial", f"A check could not decide: {named(('undetermined',))}. Inconclusive is never Met."
    if w == "awaiting-attestation":
        return "Needs a person", f"Waiting for the accountable person's answer: {named(('awaiting-attestation',))}."
    if w == "no-check-defined":
        return "Missing", f"No Baseline check tests {named(('no-check-defined',))} yet."
    if w == "deviation-accepted":
        return "Partial", f"Met only with an accepted deviation: {named(('deviation-accepted',))}."
    if needs_a_person and not any(c.get("verifiability") in ("judgment", "mixed") for c in live):
        return "Needs a person", "Only a person can judge this clause, and no person's answer is behind it."
    return "Met", ""


# ---------------------------------------------------------------- the management-system register

RECORD_KINDS = {"leadership", "customer-focus", "competence", "monitoring", "customer-satisfaction", "analysis",
                "internal-audit", "management-review", "improvement", "corrective-actions", "change-records",
                "release-records", "design-records", "nonconforming-outputs"}
DATE_RE = __import__("re").compile(r"^\d{4}-\d{2}-\d{2}$")


def load_catalog() -> dict:
    with open(os.path.join(HERE, "..", "catalog", "management-system-clauses.json"), encoding="utf-8") as fh:
        return json.load(fh)


EMPTY_REGISTER = {"items": [], "judgments": {}, "not_applicable": {}}


def _str(v) -> str | None:
    return v if isinstance(v, str) else None


def load_register(path: str | None) -> tuple[dict, list[str]]:
    """The organization's management-system register, and what is wrong with it as a whole. A missing register is
    not an error: every clause that needs it then says Missing. Anything of the wrong shape is reported and left
    out, never allowed to crash the outputs."""
    empty = json.loads(json.dumps(EMPTY_REGISTER))
    if not path or not os.path.exists(path):
        return empty, []
    try:
        with open(path, encoding="utf-8") as fh:
            reg = json.load(fh)
    except (OSError, ValueError, RecursionError) as exc:
        return empty, [f"the register cannot be read: {type(exc).__name__}"]
    if not isinstance(reg, dict):
        return empty, ["the register is not a JSON object"]
    problems, out = [], json.loads(json.dumps(EMPTY_REGISTER))
    items = reg.get("items", [])
    if not isinstance(items, list):
        problems.append("items is not a list")
        items = []
    for n, it in enumerate(items):
        if not isinstance(it, dict):
            problems.append(f"item {n + 1} is not an object")
        else:
            out["items"].append(it)
    for key in ("judgments", "not_applicable"):
        block = reg.get(key, {})
        if not isinstance(block, dict):
            problems.append(f"{key} is not an object")
            continue
        for std, entries in block.items():
            if not isinstance(entries, dict):
                problems.append(f"{key}.{std} is not an object")
                continue
            out[key][std] = {k: v for k, v in entries.items() if isinstance(v, dict)}
            bad = [k for k, v in entries.items() if not isinstance(v, dict)]
            if bad:
                problems.append(f"{key}.{std}: {', '.join(map(str, bad))} not an object")
    ids = [_str(i.get("id")) for i in out["items"]]
    dup = sorted({i for i in ids if i and ids.count(i) > 1})
    if dup:
        problems.append("these ids are used by more than one item, so none of those items counts: " + ", ".join(dup))
    if any(i is None for i in ids):
        problems.append("an item has no id (a string), so it does not count")
    return out, problems


def _date(v):
    import datetime as dt
    if not isinstance(v, str) or not DATE_RE.match(v):
        return None
    try:
        return dt.date.fromisoformat(v)
    except ValueError:
        return None


def _plus_months(d, months: int):
    """The same day `months` calendar months later (or the month's last day)."""
    import calendar
    import datetime as dt
    y, m = divmod(d.month - 1 + months, 12)
    y, m = d.year + y, m + 1
    return dt.date(y, m, min(d.day, calendar.monthrange(y, m)[1]))


def _https(loc: str) -> bool:
    from urllib.parse import urlsplit
    if any(ch.isspace() for ch in loc) or any(ch in loc for ch in "<>\"'`"):
        return False
    try:
        u = urlsplit(loc)
    except ValueError:
        return False
    try:
        u.port
    except ValueError:
        return False
    host = u.hostname or ""
    labels = host.split(".")
    return (u.scheme == "https" and "@" not in u.netloc and len(labels) >= 2
            and all(re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", lab) for lab in labels))


def register_not_committed(register_path: str, target: str | None) -> str:
    """'' if the register is a file committed in the target at HEAD and unchanged since; otherwise why not."""
    import subprocess
    if not target:
        return "no repository was given to check it against"
    real_t, real_r = os.path.realpath(target), os.path.realpath(register_path)
    rel = os.path.relpath(real_r, real_t).replace(os.sep, "/")
    if rel == ".." or rel.startswith("../") or os.path.isabs(rel):
        return "it is outside the repository"
    try:
        head = subprocess.run(["git", "-C", real_t, "show", f"HEAD:{rel}"], capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return "the repository could not be read"
    if head.returncode != 0:
        return "it is not in the last commit"
    with open(real_r, "rb") as fh:
        if fh.read() != head.stdout:
            return "it has changes since the last commit"
    return ""


def tracked_files(target: str | None) -> set | None:
    """Files committed at HEAD in the target (not merely staged), or None if that cannot be read."""
    if not target:
        return None
    import subprocess
    try:
        out = subprocess.run(["git", "-C", target, "ls-tree", "-r", "-z", "--name-only", "HEAD"],
                             capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return {p.decode("utf-8", "replace") for p in out.stdout.split(b"\0") if p}


def item_check(item: dict, roles: set, today, tracked: set | None, catalog_kinds) -> tuple[list[str], str]:
    """(problems, how it was checked) for one register item. Only what software can check: that the item is
    listed with a location someone else can open, its owner and approver are roles of the system, it is recorded
    as approved by a person, and its approval (and, for a record, its latest record) is current."""
    p, how = [], []
    kind = _str(item.get("kind"))
    if kind not in catalog_kinds:
        p.append("its kind is not one Baseline knows")
    systems = item.get("systems")
    if not isinstance(systems, list) or not systems or not all(isinstance(x, str) for x in systems):
        p.append("systems is not a list of the management systems it serves")
    loc = _str(item.get("location")) or ""
    if loc.startswith("https:"):
        if _https(loc):
            how.append("location is an https address (listed; not opened by Baseline)")
        else:
            p.append("its address is not a well-formed https address with a host name")
    elif loc and "://" not in loc and not loc.startswith(("/", "..", "./")) and "/../" not in loc and ":" not in loc:
        if tracked is None:
            p.append("its file could not be checked, because the repository could not be read")
        elif loc in tracked:
            how.append("file committed in the repository")
        else:
            p.append(f"{loc} is not a file committed in the repository")
    else:
        p.append("it has no location someone else can open (a committed file or an https address)")
    if _str(item.get("owner_role")) not in roles:
        p.append("its owner is not one of the system's roles")
    ap = item.get("approved_by")
    if not isinstance(ap, dict) or ap.get("kind") != "human":
        p.append("it is not recorded as approved by a person (an AI agent's approval does not count)")
    elif _str(ap.get("role")) not in roles:
        p.append("its approver is not one of the system's roles")
    months = item.get("review_months", 12)
    if not isinstance(months, int) or isinstance(months, bool) or not 1 <= months <= 36:
        p.append("review_months is not a whole number from 1 to 36")
        months = 12
    for field, what in (("approved_on", "approval"), ("latest_record_on", "latest record")):
        if field == "latest_record_on" and kind not in RECORD_KINDS:
            continue
        d = _date(item.get(field))
        if d is None:
            p.append(f"its {what} date is missing or not a real date")
        elif d > today:
            p.append(f"its {what} date is in the future")
        elif _plus_months(d, months) < today:
            p.append(f"its {what} ({d}) is older than its {months}-month review period")
    if kind == "internal-audit" and item.get("auditor_independent") is not True:
        p.append("the auditor is not recorded as independent of the work audited (an AI agent is not independent)")
    how.append("owner, approver and dates read from the register")
    return p, "; ".join(how)


def _person(entry, roles: set, today, what: str) -> str:
    """'' if entry is a current record by one of the system's roles, recorded as a person; else why not."""
    if entry.get("by_kind") != "human":
        return f"the {what} is not recorded as a person's (an AI agent's never counts)"
    if _str(entry.get("by_role")) not in roles:
        return f"the {what} was not recorded by one of the system's roles"
    d = _date(entry.get("on"))
    if d is None or d > today:
        return f"the {what} has no valid date"
    if _plus_months(d, 12) < today:
        return f"the {what} ({d}) is more than twelve months old"
    return ""


def judgment_check(j, roles: set, today) -> tuple[str, str]:
    """('yes'|'no'|'', problem) for a person's judgment of a clause."""
    if not isinstance(j, dict):
        return "", "no person has judged it"
    why = _person(j, roles, today, "judgment")
    if why:
        return "", why
    if j.get("answer") not in ("yes", "no"):
        return "", "the judgment is neither yes nor no"
    return j["answer"], ""


def clause_rows(artifact: dict, standard: str = "iso_27001", register: dict | None = None,
                target: str | None = None, register_problems: list | None = None) -> list[dict]:
    cat = load_catalog()
    spec = cat["standards"][standard]
    system = spec["system"]
    reg = register if register is not None else json.loads(json.dumps(EMPTY_REGISTER))
    controls = {c["id"]: c for c in artifact.get("controls", [])}
    roles = {r.get("id") for r in (artifact.get("subject") or {}).get("roles", [])
             if isinstance(r, dict) and isinstance(r.get("id"), str)}
    today = _date(((artifact.get("run") or {}).get("finished") or "")[:10])
    if today is None:
        raise ValueError("the record has no run date, so nothing in the register can be judged current")
    tracked = tracked_files(target)
    items = [it for it in reg.get("items", []) if isinstance(it, dict)]
    ids = [_str(it.get("id")) for it in items]
    uncommitted = any("register is not committed" in x for x in (register_problems or []))
    checked = []
    for it, i in zip(items, ids):
        probs, how = item_check(it, roles, today, tracked, cat["kinds"])
        if i is None:
            probs = ["it has no id"] + probs
        elif ids.count(i) > 1:
            probs = ["its id is used by another item too"] + probs
        if uncommitted:
            probs = ["the register itself is not committed, so this entry cannot be traced to a commit"] + probs
        checked.append((it, probs, how))
    judgments = reg.get("judgments", {}).get(standard) or {}
    fw = (((artifact.get("applicability") or {}).get("frameworks") or {}).get(STANDARDS.get(standard, "")) or {})
    undecided = sum(1 for x in fw.get("detail", []) if x.get("state") == "question")
    exclusions = reg.get("not_applicable", {}).get(standard) or {}
    out = []
    for c in spec["clauses"]:
        bl = c.get("baseline", [])
        present = [controls[x] for x in bl if x in controls]
        serves = lambda it: isinstance(it.get("systems"), list) and system in it["systems"]
        mine = [(it, pr, h) for it, pr, h in checked if it.get("kind") in c["kinds"] and serves(it)]
        other = [it for it, pr, h in checked if it.get("kind") in c["kinds"] and not serves(it)]
        gaps, evidence, how = [], [], set()
        for it, pr, h in mine:
            rec = it.get("latest_record_on")
            evidence.append(f"{_clean(it.get('title', it.get('id')))} ({_clean(it.get('location', ''))}; approved "
                            f"{_clean(it.get('approved_on', '?'))}" + (f"; latest record {_clean(rec)}" if rec else "")
                            + ")")
            if h:
                how.add(h)
            gaps += [f"{_clean(it.get('id'))}: {x}" for x in pr]
        current = [it for it, pr, h in mine if not pr]
        if present:
            how.add("Baseline controls: " + ", ".join(sorted({m for x in present for m in x.get("methods", [])})
                                                       or ["-"]))
        na = exclusions.get(c["id"])
        judged, jprob = judgment_check(judgments.get(c["id"]), roles, today)

        if spec.get("controls_answer") and bl:
            result, gap = clause_result(present, c["needs_a_person"], False)
            if len(present) < len(bl):
                result, gap = "Missing", "A Baseline control it names is not in this record: " + ", ".join(
                    x for x in bl if x not in controls) + "."
            # The register's own problems with the documents this clause names still count: a stale or unapproved
            # document is a gap in the clause, whatever the controls say.
            register_gaps = gaps
            gaps = [gap] if gap else []
            if register_gaps:
                gaps += register_gaps
                if result == "Met":
                    result = "Partial"
            # A management-system clause asks for documented information the organization keeps. A Baseline
            # control can evidence part of it, but without a document for it in the register it is not Met.
            if not mine and c["kinds"]:
                gaps.append("no document for it (" + ", ".join(c["kinds"]) + ") is listed in the register for the "
                            + system + " management system")
                if result == "Met":
                    result = "Partial"
            if c.get("needs_soa_resolved") and result == "Met" and undecided:
                result = "Partial"
                gaps.append(f"{undecided} Annex A control(s) in the Statement of Applicability wait on a decision.")
        else:
            na_why = ""
            if isinstance(na, dict):
                if not c.get("may_be_excluded"):
                    na_why = "this clause cannot be excluded"
                elif not isinstance(na.get("reason"), str) or len(na["reason"].strip()) < 20:
                    na_why = "it needs a written reason of at least 20 characters"
                else:
                    na_why = _person(na, roles, today, "exclusion")
            if isinstance(na, dict) and not na_why:
                result, gaps = "Not applicable", [na["reason"].strip() + f" (decided by the {na['by_role']})"]
            else:
                if na_why:
                    gaps.append("a not-applicable claim was ignored: " + na_why)
                if not mine:
                    result = "Missing"
                    gaps.insert(0, "No evidence for it is listed in the register for the " + system
                                + " management system" + (", and only a person can judge it" if c["needs_a_person"]
                                                          else "") + "."
                                + (" Items listed only for another management system ("
                                   + ", ".join(_clean(i.get("id", "")) for i in other) + ") do not count."
                                   if other else ""))
                elif len(current) == len(mine):
                    result = "Met"
                else:
                    result = "Partial"
                lowered = [x for x in present if x["status_detail"] in (
                    "exception", "partial", "undetermined", "deviation-accepted", "awaiting-attestation")]
                if lowered and result == "Met":
                    result = "Partial"
                if lowered:
                    gaps.append("Baseline's tests of related controls do not pass or are not answered: "
                                + ", ".join(x["id"] for x in lowered))
                if c["needs_a_person"] and result == "Met":
                    if judged == "yes":
                        pass
                    elif judged == "no":
                        result = "Partial"
                        gaps.append("the accountable person judged that this is not yet met")
                    else:
                        result = "Needs a person"
                        gaps.append(jprob or "no person has judged it")
        owners = {(x.get("implementation") or {}).get("responsible_role", "") for x in present}
        owners |= {it["owner_role"] for it, pr, h in mine if isinstance(it.get("owner_role"), str)}
        out.append({"clause": c["id"], "title": c["title"], "baseline": bl, "result": result,
                    "gap": " ".join(g if g.endswith(".") else g + "." for g in gaps),
                    "evidence": c.get("gives", "") if present else "",
                    "register": evidence,
                    "evidence_ids": sorted({e for x in present for e in x.get("evidence_ids", [])}),
                    "checked_how": "; ".join(sorted(how)),
                    "owner": ", ".join(sorted(owners - {""})),
                    "judged_by_person": judged, "next_step": NEXT_STEP[result]})
    return out


def independence_note(artifact: dict, register: dict) -> str:
    roles = [r for r in (artifact.get("subject") or {}).get("roles", []) if isinstance(r, dict)]
    audits = [i for i in register.get("items", []) if isinstance(i, dict) and i.get("kind") == "internal-audit"
              and isinstance(i.get("systems"), list) and "quality" in i["systems"]]
    notes = []
    if len(roles) <= 1:
        notes.append("One role is accountable for everything in this system, so no one inside it can review it "
                     "independently. An outside reviewer should check this evidence.")
    if not audits or any(i.get("auditor_independent") is not True for i in audits):
        notes.append("No internal audit by someone independent of the work is recorded. An AI agent's review does "
                     "not count as independent.")
    return " ".join(notes) or "Independent internal audit is recorded; see clause 9.2."


def _md(s) -> str:
    return _clean(s).replace("|", "\\|").replace("\n", " ")


def markdown(artifact, rows, plan, clauses, register_problems=(), standard="iso_27001") -> str:
    name = load_catalog()["standards"][standard]["name"]
    subj = artifact.get("subject", {})
    run = artifact.get("run", {})
    counts = {}
    for r in rows:
        counts[r["applicable"]] = counts.get(r["applicable"], 0) + 1
    L = [f"# Statement of Applicability: {name} Annex A\n",
         f"- **Edition:** {name} (Annex A, {len(rows)} controls).",
         f"- **System and scope:** {_md(subj.get('name', ''))}. {_md(subj.get('boundary', ''))}",
         f"- **Record:** {run.get('finished', '')[:10]}, commit {str(subj.get('commit', ''))[:12]}, "
         + ("run by an independent party." if (artifact.get("baseline") or {}).get("tier") == "certified"
            else "run and reported by the organization itself."),
         "- **Limits:** generated by Baseline from that record, as a draft for the organization to adopt "
         "(clause 6.1.3 d). It is not an audit and does not certify anything; only an accredited certification "
         "body can do that. Mappings to ISO are Baseline's proposals and should be checked against a licensed "
         "copy of the standard.\n",
         f"{len(rows)} Annex A controls: {counts.get('Yes', 0)} applicable, {counts.get('No', 0)} excluded, "
         f"{counts.get('Decision needed', 0)} waiting on a decision.\n",
         "The justification for including a control comes from the organization's risk assessment. Where this "
         "says a control is treated by Baseline controls, confirm the selection against that assessment "
         f"({load_catalog()['standards'][standard].get('risk_control', 'BL-RA-02')}).\n",
         "| Control | Title | Applicable | Justification | Implementation | Baseline controls | Evidence |",
         "|---|---|---|---|---|---|---|"]
    for r in rows:
        just = r["included_because"] or r["excluded_because"]
        L.append(f"| {_md(r['id'])} | {_md(r['title'])} | {r['applicable']} | {_md(just)} | {_md(r['status'])} | "
                 f"{_md(', '.join(r['baseline_controls']))} | {_md(', '.join(r['evidence_ids']))} |")
    L += ["", "## Risk treatment plan (clause 6.1.3 e)\n",
          "Each finding in the record, with the Annex A controls it treats. This is the record's plan of action "
          "and milestones.\n",
          "| Finding | Baseline control | Annex A | Condition | Severity | Owner | Opened | Due | State |",
          "|---|---|---|---|---|---|---|---|---|"]
    for p in plan:
        L.append(f"| {_md(p['id'])} | {_md(p['control'])} | {_md(', '.join(p['annex_a']))} | {_md(p['condition'])} | "
                 f"{_md(p['severity'])} | {_md(p['owner'])} | {_md(p['opened'])} | {_md(p['due'])} | {_md(p['state'])} |")
    if not plan:
        L.append("| none | | | | | | | | |")
    L += ["", "## Management-system clauses 4 to 10\n",
          "One result for each clause: Met, Partial, Missing, Needs a person or Not applicable. Inconclusive "
          "evidence is never Met, and a clause only a person can judge is Met only when a person's attested "
          "answer is behind it. Where this record holds no evidence, the management system's own documents "
          "must answer.\n",
          *(["**The management-system register has problems:** " + "; ".join(_md(x) for x in register_problems)
             + "\n"] if register_problems else []),
          "| Clause | Title | Result | Baseline controls | Evidence | Checked how | Owner | Gap | Next step |",
          "|---|---|---|---|---|---|---|---|---|"]
    for c in clauses:
        L.append(f"| {c['clause']} | {_md(c['title'])} | {c['result']} | {', '.join(c['baseline'])} | "
                 f"{_md(c['evidence'])} {', '.join(c['evidence_ids'])} {_md('; '.join(c['register']))} | "
                 f"{_md(c['checked_how'])} | {_md(c['owner'])} | "
                 f"{_md(c['gap'])} | {_md(c['next_step'])} |")
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- SOC 2 controls matrix

SOC2_CATEGORY = {"CC": "Common criteria", "A": "Availability", "C": "Confidentiality", "PI": "Processing integrity",
                 "P": "Privacy"}
CHECK_RESULT = dict(zip(("pass", "fail", "inconclusive", "requires-attestation"),
                        ("passed", "failed", "could not decide", "waiting on a person's answer")))


def soc2_category(rid: str) -> str:
    import re as _re
    m = _re.match(r"^([A-Z]+)\d", rid)
    if not m or m.group(1) not in SOC2_CATEGORY:
        raise ValueError(f"{rid}: not a SOC 2 criterion this tool knows")
    return SOC2_CATEGORY[m.group(1)]


SOC2_RESULT = {**IMPLEMENTED, "exception": "Not fully implemented: see Exceptions",
               "partial": "Not fully implemented: see Exceptions"}


def soc2_rows(artifact: dict) -> list[dict]:
    """One row per Trust Services Criterion the record decides: the common criteria, then the optional
    categories. Each row says whether it is in scope, which controls meet it, how each was tested and with
    what result, the evidence, and the findings that are exceptions to it.

    The row must agree with the rest of the record. A control or check the record does not hold, a status
    that differs from the control's own, a criterion shown as implemented beside a failed test or an open
    finding, or a finding on a criterion the record does not decide, is refused rather than shown."""
    appl = (artifact.get("applicability") or {}).get("frameworks", {}).get("soc2_tsc")
    if not appl or not appl.get("detail"):
        raise ValueError("the record has no applicability for soc2_tsc; it cannot give a SOC 2 controls matrix")
    controls = {c["id"]: c for c in artifact.get("controls", [])}
    checks = {c["id"]: c for c in artifact.get("checks", [])}
    refs = artifact.get("standards", {}).get("soc2_tsc", {}).get("references", {})
    decided = {d["id"] for d in appl["detail"]}
    exceptions = {}
    for f in artifact.get("findings", []):
        for rid in (f.get("affects") or {}).get("soc2_tsc", []):
            if rid not in decided:
                raise ValueError(f"{f.get('id')}: a finding on SOC 2 {rid}, which the record's applicability does "
                                 f"not decide")
            exceptions.setdefault(rid, []).append(f["id"])
    rows = []
    for d in appl["detail"]:
        rid, state = d["id"], d["state"]
        category = soc2_category(rid)
        bl = [c["id"] for c in d.get("controls", [])]
        row = {"id": rid, "title": d.get("title", ""), "category": category, "baseline_controls": bl,
               "controls": [], "tests": [], "evidence_ids": refs.get(rid, {}).get("evidence_ids", []),
               "exceptions": exceptions.get(rid, [])}
        why_not = _contradiction(rid, state, d.get("controls", []))
        if why_not:
            raise ValueError(why_not)
        if state == "not-applicable" and row["exceptions"]:
            raise ValueError(f"{rid}: does not apply, yet {', '.join(row['exceptions'])} is a finding on it")
        failed = False
        for dc in d.get("controls", []):
            cid = dc["id"]
            if cid not in controls:
                raise ValueError(f"{rid}: names {cid}, which the record's controls do not hold")
            c = controls[cid]
            if dc.get("status") != c.get("status_detail"):
                raise ValueError(f"{rid}: says {cid} is {dc.get('status')!r}, but the control's result is "
                                 f"{c.get('status_detail')!r}")
            stmt = ((c.get("implementation") or {}).get("statement") or "").strip()
            row["controls"].append(f"{cid} {c.get('title', '')}".strip() + (f": {stmt}" if stmt else
                                                                              ": no statement of how it is met"))
            for chk in c.get("checks", []):
                k = checks.get(chk)
                if k is None:
                    raise ValueError(f"{cid}: lists {chk}, which the record's checks do not hold")
                if k.get("status") not in CHECK_RESULT:
                    raise ValueError(f"{chk}: the record has a check status this tool does not know: {k.get('status')!r}")
                failed = failed or (k["status"] == "fail" and dc.get("status") != "not-applicable")  # a scoped-out control's test decides nothing
                how = "script" if k.get("kind") == "deterministic" else "a person's attested answer"
                row["tests"].append(f"{chk} ({how}, {k.get('method', '')}): {CHECK_RESULT[k['status']]}"
                                    + (" (its control is scoped out)" if dc.get("status") == "not-applicable" else ""))
        if state == "checked":
            w = worst([c.get("status", "") for c in d.get("controls", [])])
            if w == "satisfied" and (failed or row["exceptions"]):
                raise ValueError(f"{rid}: every control is satisfied, yet a test failed or a finding is open on it")
            row.update(in_scope="Yes", result=SOC2_RESULT[w], result_detail=w, why="")
        elif state == "no-check-yet":
            row.update(in_scope="Yes", result="No Baseline control yet: the organization must evidence it directly",
                       result_detail="no-check-defined", why="")
        elif state == "scoped-out":
            row.update(in_scope="Yes", result="Not tested here: its Baseline controls are declared not applicable",
                       result_detail="scoped-out", why="")
        elif state == "not-applicable":
            why = (d.get("why") or "").strip()
            if not why:
                raise ValueError(f"{rid}: the record says it does not apply but gives no reason")
            # A common criterion stays part of the examination even where it does not apply to this system
            # (for example, physical access met by a carved-out provider); an optional category is simply
            # not included.
            if category == "Common criteria":
                row.update(in_scope="Not applicable to this system", result="Not applicable to this system",
                           result_detail="not-applicable", why=why)
            else:
                row.update(in_scope="No", result="Not in scope", result_detail="not-applicable", why=why)
        elif state == "question":
            row.update(in_scope="Decision needed", result="Decision needed: answer " + ", ".join(d.get("waiting_on", []))
                       + " in the scope file", result_detail="question", why="")
        else:
            raise ValueError(f"{rid}: unknown applicability state {state!r}")
        rows.append(row)
    return rows


def soc2_markdown(artifact: dict, rows: list[dict], plan: list[dict]) -> str:
    subj, run = artifact.get("subject", {}), artifact.get("run", {})
    counts = {}
    for r in rows:
        counts[r["in_scope"]] = counts.get(r["in_scope"], 0) + 1
    cats = list(dict.fromkeys(r["category"] for r in rows))
    L = ["# SOC 2 controls matrix\n",
         "- **Criteria:** AICPA Trust Services Criteria (2017, revised points of focus 2022). Titles are abbreviated "
         "and the points of focus are not listed: use the AICPA's text.",
         f"- **System and boundary:** {_md(subj.get('name', ''))}. {_md(subj.get('boundary', ''))}",
         f"- **Record:** {_md(run.get('finished', '')[:10])}, commit {_md(str(subj.get('commit', ''))[:12])}, "
         + ("run by an independent party." if (artifact.get("baseline") or {}).get("tier") == "certified"
            else "run and reported by the organization itself."),
         "- **Limits:** a readiness matrix generated by Baseline from one record, for the organization and its "
         "service auditor. It is not a SOC 2 report and expresses no opinion: only a licensed CPA firm can examine "
         "and report. One record shows one point in time (a Type 1 view). A Type 2 examination tests how the "
         "controls operated across a period; keep every run's record across it as part of that evidence. The "
         "mappings are Baseline's proposals.\n",
         f"{len(rows)} criteria: {counts.get('Yes', 0)} in scope, "
         f"{counts.get('Not applicable to this system', 0)} common criteria not applicable to this system, "
         f"{counts.get('No', 0)} optional criteria not in scope, {counts.get('Decision needed', 0)} waiting on a "
         "decision. The common criteria are part of every SOC 2 examination; some may not apply to a system, with "
         "the reason given (for example, physical access where a provider's facilities are carved out). Each "
         "optional category is in scope when the organization includes it in the examination.\n"]
    for cat in cats:
        L += [f"## {cat}\n", "| Criterion | Title | In scope | Controls and how they are met | How tested | Result | "
              "Evidence | Exceptions |", "|---|---|---|---|---|---|---|---|"]
        for r in rows:
            if r["category"] != cat:
                continue
            L.append(f"| {_md(r['id'])} | {_md(r['title'])} | {_md(r['in_scope'])}"
                     f"{(': ' + _md(r['why'])) if r['why'] else ''} | "
                     f"{_md('; '.join(r['controls']))} | {_md('; '.join(r['tests']))} | {_md(r['result'])} | "
                     f"{_md(', '.join(r['evidence_ids']))} | {_md(', '.join(r['exceptions']))} |")
        L.append("")
    L += ["## Exceptions\n", "Each finding in the record that bears on a SOC 2 criterion, with the criteria it "
          "affects: the items of the record's plan of action and milestones that bear on SOC 2.\n",
          "| Finding | Baseline control | Criteria | Condition | Severity | Owner | Opened | Due | State |",
          "|---|---|---|---|---|---|---|---|---|"]
    shown = [p for p in plan if p["annex_a"]]
    for p in shown:
        L.append(f"| {_md(p['id'])} | {_md(p['control'])} | {_md(', '.join(p['annex_a']))} | {_md(p['condition'])} | "
                 f"{_md(p['severity'])} | {_md(p['owner'])} | {_md(p['opened'])} | {_md(p['due'])} | {_md(p['state'])} |")
    if not shown:
        L.append("| none | | | | | | | | |")
    L += other_markdown(other_rows(artifact, "soc2_tsc", any(r["in_scope"] == "Yes" for r in rows)), "SOC 2")
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- HIPAA safeguard matrix

HIPAA_GROUP = {"164.308": "Administrative safeguards", "164.310": "Physical safeguards", "164.312": "Technical safeguards",
               "164.314": "Organizational requirements", "164.316": "Policies, procedures and documentation"}
HIPAA_TYPE = {"standard": "Standard", "required": "Required", "addressable": "Addressable"}
HIPAA_RESULT = {**IMPLEMENTED, "exception": "Not fully implemented: see the risk findings",
                "partial": "Not fully implemented: see the risk findings"}
HIPAA_ASKS = {"standard": "Meet the standard.", "required": "Implement it.",
              "addressable": "Assess it. Implement it if reasonable and appropriate; if not, document why, and implement "
                             "an equivalent measure if that is reasonable and appropriate (45 CFR 164.306(d)(3))."}


def _framework(std: str) -> dict:
    with open(os.path.join(HERE, "..", "catalog", "requirements.json"), encoding="utf-8") as fh:
        return json.load(fh)["frameworks"][std]


def hipaa_types() -> dict:
    return {e["id"]: e.get("type") for e in _framework("hipaa_security_rule")["requirements"]}


def _evidence(refs: dict, rid: str, aliases: dict) -> list:
    """Evidence for a requirement from every reference key that resolves to it (164.308(a)(3) holds the
    evidence for 164.308(a)(3)(i))."""
    return sorted({e for k, v in refs.items() if aliases.get(k, k) == rid for e in (v or {}).get("evidence_ids", [])})


def _contradiction(rid: str, state: str, listed: list) -> str:
    """Why a row's state disagrees with the statuses of the controls it lists, or ''."""
    na = [c for c in listed if c.get("status") == "not-applicable"]
    if state == "scoped-out" and (not listed or len(na) != len(listed)):
        return f"{rid}: shown as scoped out, but not every control that tests it is declared not applicable"
    if state == "no-check-yet" and listed:
        return f"{rid}: shown as having no control yet, but it lists controls"
    if state == "checked" and listed and len(na) == len(listed):
        return f"{rid}: shown as tested, but every control that tests it is declared not applicable"
    if state == "checked" and not listed:
        return f"{rid}: shown as tested, but it lists no control"
    return ""


def hipaa_required_specs(sid: str, rows: list[dict]) -> list[dict]:
    """The implementation specifications that apply under a standard, required and addressable: those whose
    section number continues the standard's (164.308(a)(1)(ii)(A) under 164.308(a)(1)(i); 164.316(b)(2)(i)
    under 164.316(b)(1)). An addressable one counts too: it is met by implementing it, or by documenting why
    not and implementing an equivalent (164.306(d)(3)); a record that shows neither leaves the standard unmet."""
    parent = sid[:-3] if sid.endswith(("(1)", "(i)")) else None
    return [x for x in rows if parent and x["id"] != sid and x["id"].startswith(parent)
            and x["kind"] in ("required", "addressable") and x["applies"] in ("Yes", "Decision needed")]


NOT_ACCEPTABLE = ("Not fully implemented: a standard or required implementation specification cannot be accepted "
                  "as a risk; it must be implemented (45 CFR 164.306(d)(2))")


def hipaa_rows(artifact: dict) -> list[dict]:
    """One row per Security Rule standard and implementation specification the record decides, in order.
    Each row says whether it is a standard or a required or addressable specification, whether it applies,
    which controls meet it, how each was tested and with what result, what the rule asks of the organization,
    the evidence, and the findings against it. A row that disagrees with the rest of the record is refused."""
    appl = (artifact.get("applicability") or {}).get("frameworks", {}).get("hipaa_security_rule")
    if not appl or not appl.get("detail"):
        raise ValueError("the record has no applicability for hipaa_security_rule; it cannot give a HIPAA safeguard matrix")
    types = hipaa_types()
    aliases = _framework("hipaa_security_rule").get("aliases") or {}
    controls = {c["id"]: c for c in artifact.get("controls", [])}
    checks = {c["id"]: c for c in artifact.get("checks", [])}
    refs = artifact.get("standards", {}).get("hipaa_security_rule", {}).get("references", {})
    decided = {d["id"] for d in appl["detail"]}
    findings = {}
    for f in artifact.get("findings", []):
        for rid in (f.get("affects") or {}).get("hipaa_security_rule", []):
            target = aliases.get(rid, rid)
            if target not in decided:
                raise ValueError(f"{f.get('id')}: a finding on HIPAA {rid}, which the record's applicability does not decide")
            findings.setdefault(target, []).append(f["id"])
    rows = []
    for d in appl["detail"]:
        rid, state = d["id"], d["state"]
        kind = types.get(rid)
        if kind not in HIPAA_TYPE:
            raise ValueError(f"{rid}: not a HIPAA Security Rule standard or specification this tool knows")
        group = HIPAA_GROUP.get(rid[:7])
        if not group:
            raise ValueError(f"{rid}: not in a Security Rule section this tool knows")
        row = {"id": rid, "title": d.get("title", ""), "group": group, "type": HIPAA_TYPE[kind], "kind": kind,
               "controls": [], "tests": [], "evidence_ids": _evidence(refs, rid, aliases),
               "findings": sorted(set(findings.get(rid, [])))}
        why_not = _contradiction(rid, state, d.get("controls", []))
        if why_not:
            raise ValueError(why_not)
        if state == "not-applicable" and row["findings"]:
            raise ValueError(f"{rid}: does not apply, yet {', '.join(row['findings'])} is a finding on it")
        failed = False
        for dc in d.get("controls", []):
            cid = dc["id"]
            if cid not in controls:
                raise ValueError(f"{rid}: names {cid}, which the record's controls do not hold")
            c = controls[cid]
            if dc.get("status") != c.get("status_detail"):
                raise ValueError(f"{rid}: says {cid} is {dc.get('status')!r}, but the control's result is "
                                 f"{c.get('status_detail')!r}")
            stmt = ((c.get("implementation") or {}).get("statement") or "").strip()
            row["controls"].append(f"{cid} {c.get('title', '')}".strip() + (f": {stmt}" if stmt else
                                                                              ": no statement of how it is met"))
            for chk in c.get("checks", []):
                k = checks.get(chk)
                if k is None:
                    raise ValueError(f"{cid}: lists {chk}, which the record's checks do not hold")
                if k.get("status") not in CHECK_RESULT:
                    raise ValueError(f"{chk}: the record has a check status this tool does not know: {k.get('status')!r}")
                failed = failed or (k["status"] == "fail" and dc.get("status") != "not-applicable")  # a scoped-out control's test decides nothing
                how = "script" if k.get("kind") == "deterministic" else "a person's attested answer"
                row["tests"].append(f"{chk} ({how}, {k.get('method', '')}): {CHECK_RESULT[k['status']]}"
                                    + (" (its control is scoped out)" if dc.get("status") == "not-applicable" else ""))
        if state == "checked":
            w = worst([c.get("status", "") for c in d.get("controls", [])])
            if w == "satisfied" and (failed or row["findings"]):
                raise ValueError(f"{rid}: every control is satisfied, yet a test failed or a finding is open on it")
            asks = "Implemented." if w == "satisfied" else HIPAA_ASKS[kind]
            row.update(applies="Yes", result=HIPAA_RESULT[w], result_detail=w, why="", asks=asks)
        elif state == "no-check-yet":
            row.update(applies="Yes", result="No Baseline control yet: the organization must evidence it directly",
                       result_detail="no-check-defined", why="", asks=HIPAA_ASKS[kind])
        elif state == "scoped-out":
            row.update(applies="Yes", result="Not tested here: its Baseline controls are declared not applicable",
                       result_detail="scoped-out", why="", asks=HIPAA_ASKS[kind])
        elif state == "not-applicable":
            why = (d.get("why") or "").strip()
            if not why:
                raise ValueError(f"{rid}: the record says it does not apply but gives no reason")
            row.update(applies="No", result="Does not apply", result_detail="not-applicable", why=why, asks="")
        elif state == "question":
            row.update(applies="Decision needed", result="Decision needed: answer " + ", ".join(d.get("waiting_on", []))
                       + " in the scope file", result_detail="question", why="", asks="")
        else:
            raise ValueError(f"{rid}: unknown applicability state {state!r}")
        rows.append(row)
    # A standard and a required implementation specification must be implemented: HIPAA has no risk acceptance
    # for them (45 CFR 164.306(d)(2)). An accepted risk there is shown as not implemented. For an addressable
    # specification, a recorded acceptance is the documented decision 164.306(d)(3) asks for.
    for r in rows:
        if r["kind"] in ("standard", "required") and r["result_detail"] == "deviation-accepted":
            r.update(result=NOT_ACCEPTABLE, result_detail="exception")
    # A standard is met only with its implementation specifications (45 CFR 164.306(c)-(d)): a standard whose own
    # controls pass reads no better than the specifications under it that apply.
    for r in rows:
        if r["kind"] != "standard" or r["applies"] != "Yes":
            continue
        specs = hipaa_required_specs(r["id"], rows)
        # A requirement nobody tests here (scoped out, or no control yet) is at best not assessed: that holds for
        # the standard's own reading and for each required specification under it.
        own = "no-check-defined" if r["result_detail"] == "scoped-out" else r["result_detail"]
        level = {x["id"]: ("no-check-defined" if x["result_detail"] == "scoped-out" else
                           "satisfied" if x["kind"] == "addressable" and x["result_detail"] == "deviation-accepted"
                           else x["result_detail"]) for x in specs}
        worse = [x for x in specs if level[x["id"]] in SEVERITY and own in SEVERITY
                 and SEVERITY.index(level[x["id"]]) < SEVERITY.index(own)]
        waiting = [x["id"] for x in specs if x["result_detail"] == "question"]
        if worse:
            w = worst([level[x["id"]] for x in worse])
            r.update(result=HIPAA_RESULT[w] + f" (through its implementation specifications: {', '.join(x['id'] for x in worse)})",
                     result_detail=w, asks=HIPAA_ASKS["standard"] + " Its implementation specifications are part of it.")
        if waiting:
            if r["result_detail"] == "satisfied":  # its own controls pass, but the standard is not met until they are decided
                r.update(result="Decision needed: its own controls pass",
                         asks=HIPAA_ASKS["standard"] + " Its implementation specifications are part of it.")
            r["result"] += f" (implementation specifications waiting on a decision: {', '.join(waiting)})"
    return rows


def hipaa_markdown(artifact: dict, rows: list[dict], plan: list[dict]) -> str:
    subj, run = artifact.get("subject", {}), artifact.get("run", {})
    applies = (artifact.get("applicability") or {}).get("frameworks", {}).get("hipaa_security_rule", {}).get("applies")
    counts = {}
    for r in rows:
        counts[(r["applies"], r["type"])] = counts.get((r["applies"], r["type"]), 0) + 1
    n = lambda a, t=None: sum(v for (x, y), v in counts.items() if x == a and (t is None or y == t))
    L = ["# HIPAA Security Rule safeguard matrix\n",
         "- **Rule:** 45 CFR Part 164 Subpart C, the Security Rule as in force. HHS proposed in January 2025 to remove "
         "the addressable category; that rule is not final, and the matrix follows the current one.",
         f"- **System and boundary:** {_md(subj.get('name', ''))}. {_md(subj.get('boundary', ''))}",
         f"- **Record:** {_md(run.get('finished', '')[:10])}, commit {_md(str(subj.get('commit', ''))[:12])}, "
         + ("run by an independent party." if (artifact.get("baseline") or {}).get("tier") == "certified"
            else "run and reported by the organization itself."),
         "- **Limits:** a safeguard matrix generated by Baseline from one record. It is not a risk analysis, a legal "
         "opinion or a finding of compliance; HHS does not certify compliance or recognize any outside certification of it. The risk "
         "analysis the rule requires (164.308(a)(1)(ii)(A)) is the organization's own; this record is evidence for it. "
         "The mappings are Baseline's proposals.\n"]
    if applies is False:
        L.append("**The Security Rule does not apply to this system, by the record's facts.** Each row says why.\n")
    L.append(f"{len(rows)} standards and implementation specifications: {n('Yes')} apply "
             f"({n('Yes', 'Standard')} standards, {n('Yes', 'Required')} required and {n('Yes', 'Addressable')} "
             f"addressable specifications), {n('No')} do not, {n('Decision needed')} wait on a decision. A standard must be "
             "met and a required specification implemented. An addressable specification must be assessed: implemented "
             "if reasonable and appropriate, or its reason documented and an equivalent measure implemented if that is "
             "reasonable and appropriate.\n")
    for group in dict.fromkeys(r["group"] for r in rows):
        L += [f"## {group}\n", "| Section | Title | Type | Applies | Controls and how they are met | How tested | Result | "
              "What the rule asks | Evidence | Findings |", "|---|---|---|---|---|---|---|---|---|---|"]
        for r in rows:
            if r["group"] != group:
                continue
            L.append(f"| {_md(r['id'])} | {_md(r['title'])} | {_md(r['type'])} | {_md(r['applies'])}"
                     f"{(': ' + _md(r['why'])) if r['why'] else ''} | {_md('; '.join(r['controls']))} | "
                     f"{_md('; '.join(r['tests']))} | {_md(r['result'])} | {_md(r['asks'])} | "
                     f"{_md(', '.join(r['evidence_ids']))} | {_md(', '.join(r['findings']))} |")
        L.append("")
    L += ["## Risk findings\n", "The findings in the record that bear on the Security Rule, with the sections they "
          "affect: an input to the organization's risk analysis and risk management (164.308(a)(1)(ii)(A) and (B)), "
          "not a substitute for them.\n",
          "| Finding | Baseline control | Sections | Not met | Severity | Owner | Opened | Due | State |",
          "|---|---|---|---|---|---|---|---|---|"]
    shown = [p for p in plan if p["annex_a"]]
    for p in shown:
        not_met = _md("Not met: " + p["condition"])
        L.append(f"| {_md(p['id'])} | {_md(p['control'])} | {_md(', '.join(p['annex_a']))} | {not_met} | "
                 f"{_md(p['severity'])} | {_md(p['owner'])} | {_md(p['opened'])} | {_md(p['due'])} | {_md(p['state'])} |")
    if not shown:
        L.append("| none | | | | | | | | |")
    L += other_markdown(other_rows(artifact, "hipaa_security_rule", any(r["applies"] == "Yes" for r in rows)),
                        "the Security Rule")
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- NIST: system security plan, POA&M, AI RMF profile

NIST_FAMILY_53 = {"AC": "Access Control", "AT": "Awareness and Training", "AU": "Audit and Accountability",
                  "CA": "Assessment, Authorization, and Monitoring", "CM": "Configuration Management",
                  "CP": "Contingency Planning", "IA": "Identification and Authentication", "IR": "Incident Response",
                  "MA": "Maintenance", "MP": "Media Protection", "PE": "Physical and Environmental Protection",
                  "PL": "Planning", "PM": "Program Management", "PS": "Personnel Security",
                  "PT": "PII Processing and Transparency", "RA": "Risk Assessment",
                  "SA": "System and Services Acquisition", "SC": "System and Communications Protection",
                  "SI": "System and Information Integrity", "SR": "Supply Chain Risk Management"}
NIST_FAMILY_171 = {"01": "Access Control", "02": "Awareness and Training", "03": "Audit and Accountability",
                   "04": "Configuration Management", "05": "Identification and Authentication", "06": "Incident Response",
                   "07": "Maintenance", "08": "Media Protection", "09": "Personnel Security", "10": "Physical Protection",
                   "11": "Risk Assessment", "12": "Security Assessment and Monitoring",
                   "13": "System and Communications Protection", "14": "System and Information Integrity",
                   "15": "Planning", "16": "System and Services Acquisition", "17": "Supply Chain Risk Management"}
AI_RMF_FUNCTION = {"GOVERN": "Govern", "MAP": "Map", "MEASURE": "Measure", "MANAGE": "Manage"}
STATED = {"implemented": "Implemented", "alternative": "Alternative implementation", "partial": "Partially implemented",
          "planned": "Planned", "not-applicable": "Not applicable"}
STATED_ORDER = ["planned", "partial", "alternative", "implemented", "not-applicable"]
NIST_RESULT = {**IMPLEMENTED, "exception": "Not fully implemented: see the POA&M",
               "partial": "Not fully implemented: see the POA&M"}


def nist_group(std: str, rid: str) -> str:
    import re as _re
    if std == "nist_800_53_r5":
        m = _re.match(r"^([A-Z]{2})-\d+(\(\d+\))?$", rid)
        g = NIST_FAMILY_53.get(m.group(1)) if m else None
    elif std == "nist_800_171_r3":
        m = _re.match(r"^03\.(\d{2})\.\d{2}$", rid)
        g = NIST_FAMILY_171.get(m.group(1)) if m else None
    else:
        m = _re.match(r"^([A-Z]+) \d+\.\d+$", rid)
        g = AI_RMF_FUNCTION.get(m.group(1)) if m else None
    if not g:
        raise ValueError(f"{rid}: not a {std} requirement this tool knows")
    return g


def _outside_moderate(rid: str) -> bool:
    """An SP 800-53 control the catalog lists but the moderate baseline does not select (PM-1, PM-5, CA-8). A
    finding on one is listed in the POA&M on no row, unless it is an enhancement of a control the record
    decides (SA-11(1)), which, as in the validator, is attached to its base control's row."""
    with open(os.path.join(HERE, "..", "catalog", "requirements.json"), encoding="utf-8") as fh:
        req = {e["id"]: e for e in json.load(fh)["frameworks"]["nist_800_53_r5"]["requirements"]}
    e = req.get(rid) or req.get(rid.split("(")[0])
    return e is not None and not e.get("moderate") and not e.get("withdrawn")


def nist_rows(artifact: dict, std: str) -> list[dict]:
    """One row per requirement the record decides, in order: whether it applies, the implementation status the
    organization states, the controls that meet it and who is responsible, how each was tested and with what
    result, the evidence, and the POA&M items against it. A row that disagrees with the rest of the record is
    refused, as for the SOC 2 and HIPAA outputs."""
    appl = (artifact.get("applicability") or {}).get("frameworks", {}).get(std)
    if not appl or not appl.get("detail"):
        raise ValueError(f"the record has no applicability for {std}; it cannot give this output")
    controls = {c["id"]: c for c in artifact.get("controls", [])}
    checks = {c["id"]: c for c in artifact.get("checks", [])}
    refs = artifact.get("standards", {}).get(std, {}).get("references", {})
    decided = {d["id"] for d in appl["detail"]}
    poam = {}
    for f in artifact.get("findings", []):
        for rid in (f.get("affects") or {}).get(std, []):
            target = rid if rid in decided or std != "nist_800_53_r5" else rid.split("(")[0]
            if target not in decided:
                if std == "nist_800_53_r5" and _outside_moderate(rid):
                    continue  # outside the moderate baseline: listed in the POA&M, on no row
                raise ValueError(f"{f.get('id')}: a finding on {std} {rid}, which the record's applicability does not decide")
            poam.setdefault(target, []).append(f["id"])
    rows = []
    for d in appl["detail"]:
        rid, state = d["id"], d["state"]
        row = {"id": rid, "title": d.get("title", ""), "group": nist_group(std, rid), "controls": [], "roles": [],
               "tests": [], "evidence_ids": (refs.get(rid) or {}).get("evidence_ids", []),
               "poam": sorted(set(poam.get(rid, [])))}
        why_not = _contradiction(rid, state, d.get("controls", []))
        if why_not:
            raise ValueError(why_not)
        if state == "not-applicable" and row["poam"]:
            raise ValueError(f"{rid}: does not apply, yet {', '.join(row['poam'])} is a POA&M item on it")
        failed, stated = False, []
        for dc in d.get("controls", []):
            cid = dc["id"]
            if cid not in controls:
                raise ValueError(f"{rid}: names {cid}, which the record's controls do not hold")
            c = controls[cid]
            if dc.get("status") != c.get("status_detail"):
                raise ValueError(f"{rid}: says {cid} is {dc.get('status')!r}, but the control's result is "
                                 f"{c.get('status_detail')!r}")
            imp = c.get("implementation") or {}
            stmt = (imp.get("statement") or "").strip()
            row["controls"].append(f"{cid} {c.get('title', '')}".strip() + (f": {stmt}" if stmt else
                                                                              ": no statement of how it is met"))
            if imp.get("responsible_role") and imp["responsible_role"] not in row["roles"]:
                row["roles"].append(imp["responsible_role"])
            stated.append(imp.get("status"))
            for chk in c.get("checks", []):
                k = checks.get(chk)
                if k is None:
                    raise ValueError(f"{cid}: lists {chk}, which the record's checks do not hold")
                if k.get("status") not in CHECK_RESULT:
                    raise ValueError(f"{chk}: the record has a check status this tool does not know: {k.get('status')!r}")
                failed = failed or (k["status"] == "fail" and dc.get("status") != "not-applicable")  # a scoped-out control's test decides nothing
                how = "script" if k.get("kind") == "deterministic" else "a person's attested answer"
                row["tests"].append(f"{chk} ({how}, {k.get('method', '')}): {CHECK_RESULT[k['status']]}"
                                    + (" (its control is scoped out)" if dc.get("status") == "not-applicable" else ""))
        known = [x for x in stated if x in STATED]
        status_stated = (STATED[min(known, key=STATED_ORDER.index)] + ("" if len(known) == len(stated) else
                         "; some controls state none") if known else ("Not stated" if stated else ""))
        if state == "checked":
            w = worst([c.get("status", "") for c in d.get("controls", [])])
            if w == "satisfied" and (failed or row["poam"]):
                raise ValueError(f"{rid}: every control is satisfied, yet a test failed or a POA&M item is open on it")
            row.update(applies="Yes", stated=status_stated, result=NIST_RESULT[w], result_detail=w, why="")
        elif state == "no-check-yet":
            row.update(applies="Yes", stated="Not stated (no Baseline control yet)",
                       result="No Baseline control yet: the organization must evidence it directly",
                       result_detail="no-check-defined", why="")
        elif state == "scoped-out":
            row.update(applies="Yes", stated=status_stated,
                       result="Not tested here: its Baseline controls are declared not applicable",
                       result_detail="scoped-out", why="")
        elif state == "not-applicable":
            why = (d.get("why") or "").strip()
            if not why:
                raise ValueError(f"{rid}: the record says it does not apply but gives no reason")
            row.update(applies="No", stated="Not applicable", result="Does not apply", result_detail="not-applicable",
                       why=why)
        elif state == "question":
            row.update(applies="Decision needed", stated="",
                       result="Decision needed: answer " + ", ".join(d.get("waiting_on", [])) + " in the scope file",
                       result_detail="question", why="")
        else:
            raise ValueError(f"{rid}: unknown applicability state {state!r}")
        rows.append(row)
    return rows


NIST_OUTPUT = {
    "nist_800_53": ("nist_800_53-ssp-and-poam", "SP 800-53 system security plan summary and POA&M",
                    "NIST SP 800-53 Rev. 5, the moderate baseline's controls and their enhancements",
                    "a summary of the system security plan's control implementation and a plan of action and "
                    "milestones, as workbook tables. The OSCAL system security plan, assessment results and POA&M "
                    "from the same record (--oscal-dir) are the machine-readable versions. An authorization to operate "
                    "is the authorizing official's decision, which no record makes."),
    "nist_800_171": ("nist_800_171-ssp-and-poam", "SP 800-171 system security plan summary and POA&M",
                     "NIST SP 800-171 Rev. 3",
                     "a summary of the system security plan (requirement 03.15.02) and a plan of action and milestones "
                     "(03.12.02). It gives no SPRS score: the DoD Assessment Methodology scores SP 800-171 Rev. 2, "
                     "which DoD contracts still require, and this record assesses Rev. 3; a Rev. 3 score would not be "
                     "the one DoD accepts."),
    "nist_ai_rmf": ("nist_ai_rmf-profile", "NIST AI RMF profile", "NIST AI RMF 1.0 (AI 100-1), its 72 subcategories",
                    "a current profile: for each subcategory, whether it applies and how far the organization's AI "
                    "risk management meets it. The AI RMF is voluntary; there is nothing to certify against it."),
}


def nist_markdown(artifact: dict, rows: list[dict], plan: list[dict], output: str) -> str:
    _, title, scope, what = NIST_OUTPUT[output]
    subj, run = artifact.get("subject", {}), artifact.get("run", {})
    counts = {}
    for r in rows:
        counts[r["applies"]] = counts.get(r["applies"], 0) + 1
    L = [f"# {title}\n", f"- **Requirements:** {scope}.",
         f"- **System and boundary:** {_md(subj.get('name', ''))}. {_md(subj.get('boundary', ''))}",
         f"- **Record:** {_md(run.get('finished', '')[:10])}, commit {_md(str(subj.get('commit', ''))[:12])}, "
         + ("run by an independent party." if (artifact.get("baseline") or {}).get("tier") == "certified"
            else "run and reported by the organization itself."),
         f"- **What this is:** {what} It is generated from the record, so it cannot disagree with it, and it is a "
         "draft for the organization to adopt, not an assessment or an authorization. The mappings are Baseline's "
         "proposals.\n",
         f"{len(rows)} requirements: {counts.get('Yes', 0)} apply, {counts.get('No', 0)} do not, "
         f"{counts.get('Decision needed', 0)} wait on a decision.\n"]
    for group in dict.fromkeys(r["group"] for r in rows):
        L += [f"## {group}\n", "| Requirement | Title | Applies | Stated status | Controls and how they are met | "
              "Responsible | How tested | Result | Evidence | POA&M |", "|---|---|---|---|---|---|---|---|---|---|"]
        for r in rows:
            if r["group"] != group:
                continue
            L.append(f"| {_md(r['id'])} | {_md(r['title'])} | {_md(r['applies'])}"
                     f"{(': ' + _md(r['why'])) if r['why'] else ''} | {_md(r['stated'])} | "
                     f"{_md('; '.join(r['controls']))} | {_md(', '.join(r['roles']))} | {_md('; '.join(r['tests']))} | "
                     f"{_md(r['result'])} | {_md(', '.join(r['evidence_ids']))} | {_md(', '.join(r['poam']))} |")
        L.append("")
    L += ["## Plan of action and milestones\n", "Each finding in the record that bears on these requirements: the "
          "weakness, who owns it, and when it is due.\n",
          "| Item | Baseline control | Requirements | Weakness (not met) | Severity | Point of contact | Detected | Scheduled completion | Status |",
          "|---|---|---|---|---|---|---|---|---|"]
    shown = [p for p in plan if p["annex_a"]]
    for p in shown:
        L.append(f"| {_md(p['id'])} | {_md(p['control'])} | {_md(', '.join(p['annex_a']))} | "
                 f"{_md('Not met: ' + p['condition'])} | "
                 f"{_md(p['severity'])} | {_md(p['owner'])} | {_md(p['opened'])} | {_md(p['due'])} | {_md(p['state'])} |")
    if not shown:
        L.append("| none | | | | | | | | |")
    L += other_markdown(other_rows(artifact, STANDARDS[output], any(r["applies"] == "Yes" for r in rows)),
                        {"nist_800_53": "SP 800-53", "nist_800_171": "SP 800-171"}.get(output, "the AI RMF"))
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- the workbook

def _col(i: int) -> str:
    s = ""
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        s = chr(65 + r) + s
    return s


CELL_MAX = 32767   # Excel's limit on the characters in one cell


def _clean(v) -> str:
    """Text XML 1.0 can carry, and Excel can hold: no control characters, lone surrogates or U+FFFE/U+FFFF,
    and at most CELL_MAX characters. A cell must never break the file."""
    text = "".join(ch for ch in str(v) if (ch in "\t\n\r" or 32 <= ord(ch) < 0xD800
                                           or 0xE000 <= ord(ch) < 0xFFFE or ord(ch) >= 0x10000))
    if len(text) > CELL_MAX:
        text = text[:CELL_MAX - 30] + " [cut: longer than a cell]"
    return text


def _sheet(header, data, widths) -> str:
    rows = [header] + data
    out = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
           '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
           '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" '
           'state="frozen"/></sheetView></sheetViews>', "<cols>"]
    for i, w in enumerate(widths):
        out.append(f'<col min="{i + 1}" max="{i + 1}" width="{w}" customWidth="1"/>')
    out.append("</cols><sheetData>")
    for r, row in enumerate(rows):
        out.append(f'<row r="{r + 1}">')
        for c, v in enumerate(row):
            style = ' s="1"' if r == 0 else ' s="2"'
            out.append(f'<c r="{_col(c)}{r + 1}" t="inlineStr"{style}><is><t xml:space="preserve">'
                       f'{escape(_clean(v))}</t></is></c>')
        out.append("</row>")
    last = f"{_col(len(header) - 1)}{len(rows)}"
    out.append(f'</sheetData><autoFilter ref="A1:{last}"/></worksheet>')
    return "".join(out)


def workbook(path: str, sheets: list) -> None:
    """sheets: [(name, header, rows, widths)]."""
    ct = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
          '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
          '<Default Extension="xml" ContentType="application/xml"/>',
          '<Override PartName="/xl/workbook.xml" '
          'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
          '<Override PartName="/xl/styles.xml" '
          'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>']
    wb = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
          '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
          'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>']
    rels = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">']
    parts = {}
    for i, (name, header, data, widths) in enumerate(sheets, 1):
        ct.append(f'<Override PartName="/xl/worksheets/sheet{i}.xml" '
                  'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>')
        wb.append(f'<sheet name="{escape(name[:31])}" sheetId="{i}" r:id="rId{i}"/>')
        rels.append(f'<Relationship Id="rId{i}" '
                    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
                    f'Target="worksheets/sheet{i}.xml"/>')
        parts[f"xl/worksheets/sheet{i}.xml"] = _sheet(header, data, widths)
    n = len(sheets) + 1
    rels.append(f'<Relationship Id="rId{n}" '
                'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
                'Target="styles.xml"/>')
    ct.append("</Types>")
    wb.append("</sheets></workbook>")
    rels.append("</Relationships>")
    styles = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
              '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
              '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
              '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
              '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>'
              '<fill><patternFill patternType="solid"><fgColor rgb="FFDDE4EE"/></patternFill></fill></fills>'
              '<borders count="1"><border/></borders><cellStyleXfs count="1"><xf/></cellStyleXfs>'
              '<cellXfs count="3"><xf/>'
              '<xf fontId="1" fillId="2" applyFont="1" applyFill="1"><alignment wrapText="1" vertical="top"/></xf>'
              '<xf applyAlignment="1"><alignment wrapText="1" vertical="top"/></xf></cellXfs>'
              '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>')
    root_rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                 '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                 '<Relationship Id="rId1" '
                 'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
                 'Target="xl/workbook.xml"/></Relationships>')
    tmp = path + ".tmp"
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
        # a fixed date keeps the workbook byte-for-byte reproducible from the same record
        def put(name, text):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, text.encode("utf-8"))
        put("[Content_Types].xml", "".join(ct))
        put("_rels/.rels", root_rels)
        put("xl/workbook.xml", "".join(wb))
        put("xl/_rels/workbook.xml.rels", "".join(rels))
        put("xl/styles.xml", styles)
        for name, text in parts.items():
            put(name, text)
    os.replace(tmp, path)


def evidence_map_markdown(artifact, clauses, register_problems, independence) -> str:
    cat = load_catalog()["standards"]["iso_9001"]
    subj, run = artifact.get("subject", {}), artifact.get("run", {})
    counts = {}
    for c in clauses:
        counts[c["result"]] = counts.get(c["result"], 0) + 1
    L = ["# Evidence map and gap report: ISO 9001:2026\n",
         f"- **Edition:** {cat['numbers_source']}",
         f"- **System and scope:** {_md(subj.get('name', ''))}. {_md(subj.get('boundary', ''))} The quality "
         "management system's own scope is clause 4.3 below.",
         f"- **Record:** {run.get('finished', '')[:10]}, commit {str(subj.get('commit', ''))[:12]}.",
         "- **Limits:** generated by Baseline from that record and the organization's management-system register. "
         "It is not an audit and certifies nothing; only an accredited certification body can do that. Software "
         "can check that evidence is listed, owned, approved and current; whether it is any good is a person's "
         "judgment, and a clause that needs one is never Met without it.",
         f"- **Independence:** {independence}\n",
         " · ".join(f"{k}: {counts.get(k, 0)}" for k in ("Met", "Partial", "Missing", "Needs a person",
                                                          "Not applicable")) + f" (of {len(clauses)} clauses)\n"]
    if register_problems:
        L.append("**The register has problems:** " + "; ".join(_md(x) for x in register_problems) + "\n")
    L += ["| Clause | Title | Result | Evidence | Checked how | Owner | Gap | Next step |",
          "|---|---|---|---|---|---|---|---|"]
    for c in clauses:
        ev = "; ".join(c["register"]) or "none listed"
        L.append(f"| {c['clause']} | {_md(c['title'])} | {c['result']} | {_md(ev)} | {_md(c['checked_how'])} | "
                 f"{_md(c['owner'])} | {_md(c['gap'])} | {_md(c['next_step'])} |")
    return "\n".join(L) + "\n"


def write(artifact: dict, standard: str, out_dir: str, register_path: str | None = None,
          target: str | None = None) -> list[str]:
    if standard not in STANDARDS:
        raise ValueError(f"no auditor output for {standard!r}; available: {', '.join(STANDARDS)}")
    std = STANDARDS[standard]
    register, register_problems = load_register(register_path)
    if register_path and os.path.exists(register_path):
        why = register_not_committed(register_path, target)
        if why:
            register_problems.append(f"the register is not committed as it stands ({why}): nothing in it counts "
                                     "until it is, because an uncommitted entry cannot be traced to a commit")
    if standard == "iso_9001":
        clauses = clause_rows(artifact, standard, register, target, register_problems)
        os.makedirs(out_dir, exist_ok=True)
        base = os.path.join(out_dir, "iso_9001-evidence-map")
        with open(base + ".md", "w", encoding="utf-8") as fh:
            fh.write(evidence_map_markdown(artifact, clauses, register_problems, independence_note(artifact, register)))
        workbook(base + ".xlsx", [
            ("Evidence map", ["Clause", "Title", "Result", "Evidence", "Checked how", "Owner", "Gap", "Next step"],
             [[c["clause"], c["title"], c["result"], "\n".join(c["register"]), c["checked_how"], c["owner"],
               c["gap"], c["next_step"]] for c in clauses],
             [9, 40, 14, 60, 40, 16, 60, 44]),
            ("Register", ["Id", "Kind", "Title", "Serves", "Location", "Owner", "Approved by", "Approved on",
                          "Latest record", "Review months"],
             [[i.get("id", ""), i.get("kind", ""), i.get("title", ""),
               ", ".join(map(str, i["systems"])) if isinstance(i.get("systems"), list) else i.get("systems", ""),
               i.get("location", ""), i.get("owner_role", ""),
               i["approved_by"].get("role", "") if isinstance(i.get("approved_by"), dict) else "",
               i.get("approved_on", ""), i.get("latest_record_on", ""), i.get("review_months", 12)]
              for i in register["items"] if isinstance(i, dict)],
             [14, 20, 40, 14, 50, 14, 14, 12, 12, 10]),
        ])
        return [os.path.basename(base + ".md"), os.path.basename(base + ".xlsx")]
    if standard in NIST_OUTPUT:
        rows, plan = nist_rows(artifact, std), treatment_rows(artifact, std)
        os.makedirs(out_dir, exist_ok=True)
        base = os.path.join(out_dir, NIST_OUTPUT[standard][0])
        with open(base + ".md", "w", encoding="utf-8") as fh:
            fh.write(nist_markdown(artifact, rows, plan, standard))
        workbook(base + ".xlsx", [
            ("Requirements",
             ["Requirement", "Title", "Family or function", "Applies", "Why it does not apply", "Stated status",
              "Controls and how they are met", "Responsible", "How tested", "Result", "Evidence", "POA&M"],
             [[r["id"], r["title"], r["group"], r["applies"], r["why"], r["stated"], "\n".join(r["controls"]),
               ", ".join(r["roles"]), "\n".join(r["tests"]), r["result"], ", ".join(r["evidence_ids"]),
               ", ".join(r["poam"])] for r in rows],
             [14, 34, 26, 14, 40, 22, 70, 16, 60, 34, 18, 14]),
            ("POA&M",
             ["Item", "Baseline control", "Requirements", "Weakness (not met)", "Severity", "Point of contact",
              "Detected", "Scheduled completion", "Status"],
             [[p["id"], p["control"], ", ".join(p["annex_a"]), "Not met: " + p["condition"], p["severity"], p["owner"],
               p["opened"], p["due"], p["state"]] for p in plan if p["annex_a"]],
             [9, 14, 30, 60, 10, 22, 12, 14, 10]),
            other_sheet(other_rows(artifact, std, any(r["applies"] == "Yes" for r in rows))),
        ])
        return [os.path.basename(base + ".md"), os.path.basename(base + ".xlsx")]
    if standard == "hipaa":
        rows, plan = hipaa_rows(artifact), treatment_rows(artifact, std)
        os.makedirs(out_dir, exist_ok=True)
        base = os.path.join(out_dir, "hipaa-safeguard-matrix")
        with open(base + ".md", "w", encoding="utf-8") as fh:
            fh.write(hipaa_markdown(artifact, rows, plan))
        workbook(base + ".xlsx", [
            ("Safeguard matrix",
             ["Section", "Title", "Safeguard", "Type", "Applies", "Why it does not apply",
              "Controls and how they are met", "How tested", "Result", "What the rule asks", "Evidence", "Findings"],
             [[r["id"], r["title"], r["group"], r["type"], r["applies"], r["why"], "\n".join(r["controls"]),
               "\n".join(r["tests"]), r["result"], r["asks"], ", ".join(r["evidence_ids"]), ", ".join(r["findings"])]
              for r in rows],
             [18, 34, 22, 12, 14, 40, 70, 60, 34, 50, 18, 14]),
            ("Risk findings",
             ["Finding", "Baseline control", "Sections", "Not met", "Severity", "Owner", "Opened", "Due", "State"],
             [[p["id"], p["control"], ", ".join(p["annex_a"]), "Not met: " + p["condition"], p["severity"], p["owner"],
               p["opened"], p["due"], p["state"]] for p in plan if p["annex_a"]],
             [9, 14, 30, 60, 10, 22, 12, 12, 10]),
            other_sheet(other_rows(artifact, std, any(r["applies"] == "Yes" for r in rows))),
        ])
        return [os.path.basename(base + ".md"), os.path.basename(base + ".xlsx")]
    if standard == "soc2":
        rows, plan = soc2_rows(artifact), treatment_rows(artifact, std)
        os.makedirs(out_dir, exist_ok=True)
        base = os.path.join(out_dir, "soc2-controls-matrix")
        with open(base + ".md", "w", encoding="utf-8") as fh:
            fh.write(soc2_markdown(artifact, rows, plan))
        subj = artifact.get("subject", {})
        workbook(base + ".xlsx", [
            ("Controls matrix",
             ["Criterion", "Title", "Category", "In scope", "Why not in scope", "Controls and how they are met",
              "How tested", "Result", "Evidence", "Exceptions"],
             [[r["id"], r["title"], r["category"], r["in_scope"], r["why"], "\n".join(r["controls"]),
               "\n".join(r["tests"]), r["result"], ", ".join(r["evidence_ids"]), ", ".join(r["exceptions"])]
              for r in rows],
             [9, 34, 16, 14, 40, 70, 60, 34, 18, 14]),
            ("Exceptions",
             ["Finding", "Baseline control", "Criteria", "Condition", "Severity", "Owner", "Opened", "Due", "State"],
             [[p["id"], p["control"], ", ".join(p["annex_a"]), p["condition"], p["severity"], p["owner"],
               p["opened"], p["due"], p["state"]] for p in plan if p["annex_a"]],
             [9, 14, 18, 60, 10, 22, 12, 12, 10]),
            ("System",
             ["Component", "Type", "Description"],
             [[c.get("name", ""), c.get("type", ""), c.get("description", "")] for c in subj.get("components", [])]
             + [["Boundary", "", subj.get("boundary", "")]],
             [24, 14, 90]),
            other_sheet(other_rows(artifact, std, any(r["in_scope"] == "Yes" for r in rows))),
        ])
        return [os.path.basename(base + ".md"), os.path.basename(base + ".xlsx")]
    rows, plan = soa_rows(artifact, std), treatment_rows(artifact, std)
    clauses = clause_rows(artifact, standard, register, target, register_problems)
    os.makedirs(out_dir, exist_ok=True)
    base = os.path.join(out_dir, f"{standard}-statement-of-applicability")
    with open(base + ".md", "w", encoding="utf-8") as fh:
        fh.write(markdown(artifact, rows, plan, clauses, register_problems, standard))
    workbook(base + ".xlsx", [
        ("Statement of Applicability",
         ["Control", "Title", "Applicable", "Justification for inclusion", "Justification for exclusion",
          "Implementation status", "Baseline controls", "Evidence", "How it is implemented"],
         [[r["id"], r["title"], r["applicable"], r["included_because"], r["excluded_because"], r["status"],
           ", ".join(r["baseline_controls"]), ", ".join(r["evidence_ids"]),
           "\n".join(r["implementation_statements"])] for r in rows],
         [9, 36, 12, 48, 48, 30, 18, 16, 70]),
        ("Risk treatment plan",
         ["Finding", "Baseline control", "Annex A controls", "Condition", "Severity", "Owner", "Opened", "Due",
          "State"],
         [[p["id"], p["control"], ", ".join(p["annex_a"]), p["condition"], p["severity"], p["owner"],
           p["opened"], p["due"], p["state"]] for p in plan],
         [9, 14, 18, 60, 10, 22, 12, 12, 10]),
        ("ISMS clauses 4-10",
         ["Clause", "Title", "Result", "Baseline controls", "What Baseline gives", "Evidence", "Checked how", "Owner",
          "Gap", "Next step"],
         [[c["clause"], c["title"], c["result"], ", ".join(c["baseline"]), c["evidence"],
           ", ".join(c["evidence_ids"] + c["register"]), c["checked_how"], c["owner"], c["gap"], c["next_step"]]
          for c in clauses],
         [8, 34, 14, 20, 44, 18, 16, 14, 44, 44]),
    ])
    return [os.path.basename(base + ".md"), os.path.basename(base + ".xlsx")]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("artifact")
    ap.add_argument("--standard", required=True, choices=sorted(STANDARDS))
    ap.add_argument("--out-dir", default=".")
    ap.add_argument("--register", default="", help="the management-system register (evidence/management-system.json)")
    ap.add_argument("--target", default="", help="the repository the register's file paths are in")
    args = ap.parse_args()
    with open(args.artifact, encoding="utf-8") as fh:
        artifact = json.load(fh)
    try:
        names = write(artifact, args.standard, args.out_dir, args.register or None, args.target or None)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print("wrote " + ", ".join(os.path.join(args.out_dir, n) for n in names), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
