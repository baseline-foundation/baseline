#!/usr/bin/env python3
"""
Auditor outputs: what an auditor of a given standard expects, generated from a Baseline record.

    python3 tools/auditor_outputs.py artifact.json --standard iso_27001 --out-dir audit/

or, from the validator, --auditor-output iso_27001 (repeatable). Today it writes, for ISO/IEC 27001:2022:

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
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))


def escape(text: str) -> str:
    """XML-escape text for an element or attribute value."""
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))
STANDARDS = {"iso_27001": "iso_27001_2022", "iso_9001": "iso_9001_2026"}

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
    controls = {c["id"]: c for c in artifact.get("controls", [])}
    refs = artifact.get("standards", {}).get(std, {}).get("references", {})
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
                ". Confirm the selection against your risk assessment (BL-RA-02)."),
                excluded_because="", status=IMPLEMENTED[w], status_detail=w)
        elif state == "no-check-yet":
            row.update(applicable="Yes", included_because=(
                "Applies to this system. No Baseline control tests it yet"
                + (f" (planned: {d['planned']['control']})" if d.get("planned") else "")
                + "; the organization evidences it directly."),
                excluded_because="", status=IMPLEMENTED["no-check-defined"], status_detail="no-check-defined")
        elif state == "scoped-out":
            # The requirement applies; only the Baseline controls that would test it are scoped out. That is
            # not an exclusion from the SoA: the organization still answers for it.
            reasons = [f"{c}: {(controls.get(c) or {}).get('justification', '').strip()}" for c in bl]
            row.update(applicable="Yes", included_because=(
                "Applies to this system, but every Baseline control that would test it is declared not applicable "
                "(" + "; ".join(reasons) + "). Confirm against your risk assessment (BL-RA-02) and evidence it "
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


def load_register(path: str | None) -> tuple[dict, list[str]]:
    """The organization's management-system register, and what is wrong with it as a whole. A missing register is
    not an error: every clause that needs it then says Missing."""
    if not path or not os.path.exists(path):
        return {"items": [], "judgments": {}, "not_applicable": {}}, []
    try:
        with open(path, encoding="utf-8") as fh:
            reg = json.load(fh)
    except (OSError, ValueError) as exc:
        return {"items": [], "judgments": {}, "not_applicable": {}}, [f"the register cannot be read: {exc}"]
    problems = []
    if not isinstance(reg, dict) or not isinstance(reg.get("items", []), list) \
            or not isinstance(reg.get("judgments", {}), dict) or not isinstance(reg.get("not_applicable", {}), dict):
        return {"items": [], "judgments": {}, "not_applicable": {}}, ["the register is not an object with items, "
                                                                     "judgments and not_applicable"]
    reg.setdefault("items", [])
    reg.setdefault("judgments", {})
    reg.setdefault("not_applicable", {})
    ids = [i.get("id") for i in reg["items"] if isinstance(i, dict)]
    if len(ids) != len(set(ids)):
        problems.append("two register items share an id")
    return reg, problems


def _months_ago(on: str, today: str) -> float:
    import datetime as dt
    a, b = dt.date.fromisoformat(on), dt.date.fromisoformat(today)
    return (b - a).days / 30.44


def tracked_files(target: str | None) -> set | None:
    """Files committed at HEAD in the target, or None if that cannot be read."""
    if not target:
        return None
    import subprocess
    try:
        out = subprocess.run(["git", "-C", target, "ls-files", "-z", "--with-tree=HEAD"], capture_output=True,
                             timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return {p.decode("utf-8", "replace") for p in out.stdout.split(b"\0") if p}


def item_check(item, roles: set, today: str, tracked: set | None, catalog_kinds) -> tuple[list[str], str]:
    """(problems, how it was checked) for one register item. Only what software can check: that the item is
    listed with a location someone else can open, its owner and approver are roles of the system, a person
    approved it, and its approval (and, for a record, its latest record) is current."""
    if not isinstance(item, dict):
        return ["a register item is not an object"], ""
    p, how = [], []
    if item.get("kind") not in catalog_kinds:
        p.append(f"its kind {item.get('kind')!r} is not one Baseline knows")
    loc = str(item.get("location", "")).strip()
    if loc.startswith("https://") and "." in loc[8:].split("/")[0] and "@" not in loc.split("/")[2]:
        how.append("location is an https address (listed; not opened by Baseline)")
    elif loc and not loc.startswith(("http:", "/", "..")) and "://" not in loc:
        if tracked is None:
            how.append("location is a file path (not checked: the repository could not be read)")
            p.append("its file could not be checked")
        elif loc in tracked:
            how.append("file committed in the repository")
        else:
            p.append(f"{loc} is not a file committed in the repository")
    else:
        p.append("it has no location someone else can open (a committed file or an https address)")
    if item.get("owner_role") not in roles:
        p.append("its owner is not one of the system's roles")
    ap = item.get("approved_by") or {}
    if not isinstance(ap, dict) or ap.get("kind") != "human":
        p.append("no person approved it (an AI agent's approval does not count)")
    elif ap.get("role") not in roles:
        p.append("its approver is not one of the system's roles")
    months = item.get("review_months", 12)
    if not isinstance(months, int) or isinstance(months, bool) or not 1 <= months <= 36:
        p.append("review_months is not a whole number from 1 to 36")
        months = 12
    for field, what in (("approved_on", "approval"), ("latest_record_on", "latest record")):
        if field == "latest_record_on" and item.get("kind") not in RECORD_KINDS:
            continue
        on = str(item.get(field, ""))
        if not DATE_RE.match(on):
            p.append(f"its {what} date is missing")
        elif on > today:
            p.append(f"its {what} date is in the future")
        elif _months_ago(on, today) > months:
            p.append(f"its {what} ({on}) is older than its {months}-month review period")
    if item.get("kind") == "internal-audit" and item.get("auditor_independent") is not True:
        p.append("the auditor is not recorded as independent of the work audited (an AI agent is not independent)")
    how.append("owner, approver and dates read from the register")
    return p, "; ".join(how)


def judgment_check(j, roles: set, today: str) -> tuple[str, str]:
    """('yes'|'no'|'', problem) for a person's judgment of a clause."""
    if not isinstance(j, dict):
        return "", "no person has judged it"
    if j.get("by_kind") != "human":
        return "", "the judgment is not recorded as a person's (an AI agent cannot make it)"
    if j.get("by_role") not in roles:
        return "", "the judgment was not made by one of the system's roles"
    on = str(j.get("on", ""))
    if not DATE_RE.match(on) or on > today:
        return "", "the judgment has no valid date"
    if _months_ago(on, today) > 12:
        return "", f"the judgment ({on}) is more than twelve months old"
    if j.get("answer") not in ("yes", "no"):
        return "", "the judgment is neither yes nor no"
    return j["answer"], ""


def clause_rows(artifact: dict, standard: str = "iso_27001", register: dict | None = None,
                target: str | None = None) -> list[dict]:
    cat = load_catalog()
    spec = cat["standards"][standard]
    system = spec["system"]
    reg = register if register is not None else {"items": [], "judgments": {}, "not_applicable": {}}
    controls = {c["id"]: c for c in artifact.get("controls", [])}
    roles = {r.get("id") for r in (artifact.get("subject") or {}).get("roles", []) if isinstance(r, dict)}
    today = (artifact.get("run") or {}).get("finished", "")[:10] or "9999-12-31"
    tracked = tracked_files(target)
    checked = {}
    for it in reg["items"]:
        if isinstance(it, dict) and it.get("id"):
            checked[it["id"]] = item_check(it, roles, today, tracked, cat["kinds"])
    out = []
    for c in spec["clauses"]:
        bl = c.get("baseline", [])
        present = [controls[x] for x in bl if x in controls]
        items = [it for it in reg["items"] if isinstance(it, dict) and it.get("kind") in c["kinds"]
                 and system in (it.get("systems") or [])]
        other = [it for it in reg["items"] if isinstance(it, dict) and it.get("kind") in c["kinds"]
                 and system not in (it.get("systems") or [])]
        gaps, evidence, how = [], [], set()
        for it in items:
            probs, h = checked.get(it.get("id"), (["a register item has no id"], ""))
            evidence.append(f"{it.get('title', it.get('id'))} ({it.get('location', '')}; approved "
                            f"{it.get('approved_on', '?')}" + (f"; latest record {it['latest_record_on']}"
                                                                 if it.get("latest_record_on") else "") + ")")
            if h:
                how.add(h)
            gaps += [f"{it.get('id')}: {x}" for x in probs]
        current = [it for it in items if not checked.get(it.get("id"), (["x"], ""))[0]]
        if present:
            how.add("Baseline controls " + ", ".join(sorted({m for x in present for m in x.get("methods", [])}) or ["-"]))
        na = (reg.get("not_applicable", {}).get(standard) or {}).get(c["id"])
        judged, jprob = judgment_check((reg.get("judgments", {}).get(standard) or {}).get(c["id"]), roles, today)

        if standard == "iso_27001" and present:
            result, gap = clause_result(present, c["needs_a_person"], False)
            if len(present) < len(bl):
                result, gap = "Missing", "A Baseline control it names is not in this record: " + ", ".join(
                    x for x in bl if x not in controls) + "."
            gaps = [gap] if gap else []
        elif isinstance(na, dict) and c.get("may_be_excluded") and len(str(na.get("reason", "")).strip()) >= 20 \
                and na.get("by_role") in roles:
            result, gaps = "Not applicable", [str(na["reason"]).strip() + f" (decided by the {na['by_role']})"]
        else:
            if na is not None:
                gaps.append("a not-applicable claim was ignored: " + (
                    "this clause cannot be excluded" if not c.get("may_be_excluded")
                    else "it needs a reason of at least 20 characters from one of the system's roles"))
            if not items:
                result = "Missing"
                gaps.insert(0, "No evidence for it is listed in the register for the " + system + " management system."
                            + (f" Items listed for another management system ({', '.join(i.get('id', '') for i in other)}) "
                               "do not count." if other else ""))
            elif not current:
                result = "Partial"
            else:
                result = "Met" if len(current) == len(items) else "Partial"
            lowered = [x for x in present if x["status_detail"] in ("exception", "partial", "undetermined",
                                                                   "deviation-accepted")]
            if lowered and result == "Met":
                result = "Partial"
            if lowered:
                gaps.append("Baseline's tests of related controls do not pass: " + ", ".join(x["id"] for x in lowered))
            if c["needs_a_person"] and result == "Met":
                if judged == "yes":
                    pass
                elif judged == "no":
                    result = "Partial"
                    gaps.append("the accountable person judged that this is not yet met")
                else:
                    result = "Needs a person"
                    gaps.append(jprob or "no person has judged it")
        out.append({"clause": c["id"], "title": c["title"], "baseline": bl, "result": result,
                    "gap": " ".join(g if g.endswith(".") else g + "." for g in gaps),
                    "evidence": c.get("gives", "") if present else "",
                    "register": evidence,
                    "evidence_ids": sorted({e for x in present for e in x.get("evidence_ids", [])}),
                    "checked_how": "; ".join(sorted(how)),
                    "owner": ", ".join(sorted(({(x.get("implementation") or {}).get("responsible_role", "")
                                                for x in present} | {str(it.get("owner_role", "")) for it in items})
                                              - {""})),
                    "judged_by_person": judged, "next_step": NEXT_STEP[result]})
    return out


def independence_note(artifact: dict, register: dict) -> str:
    roles = [r for r in (artifact.get("subject") or {}).get("roles", []) if isinstance(r, dict)]
    audits = [i for i in register.get("items", []) if isinstance(i, dict) and i.get("kind") == "internal-audit"]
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


def markdown(artifact, rows, plan, clauses) -> str:
    subj = artifact.get("subject", {})
    run = artifact.get("run", {})
    counts = {}
    for r in rows:
        counts[r["applicable"]] = counts.get(r["applicable"], 0) + 1
    L = [f"# Statement of Applicability: ISO/IEC 27001:2022 Annex A\n",
         f"- **Edition:** ISO/IEC 27001:2022 (Annex A, 93 controls).",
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
         "(BL-RA-02).\n",
         "| Control | Title | Applicable | Justification | Implementation | Baseline controls | Evidence |",
         "|---|---|---|---|---|---|---|"]
    for r in rows:
        just = r["included_because"] or r["excluded_because"]
        L.append(f"| {r['id']} | {_md(r['title'])} | {r['applicable']} | {_md(just)} | {_md(r['status'])} | "
                 f"{', '.join(r['baseline_controls'])} | {', '.join(r['evidence_ids'])} |")
    L += ["", "## Risk treatment plan (clause 6.1.3 e)\n",
          "Each finding in the record, with the Annex A controls it treats. This is the record's plan of action "
          "and milestones.\n",
          "| Finding | Baseline control | Annex A | Condition | Severity | Owner | Opened | Due | State |",
          "|---|---|---|---|---|---|---|---|---|"]
    for p in plan:
        L.append(f"| {p['id']} | {p['control']} | {', '.join(p['annex_a'])} | {_md(p['condition'])} | "
                 f"{p['severity']} | {_md(p['owner'])} | {p['opened']} | {p['due']} | {p['state']} |")
    if not plan:
        L.append("| none | | | | | | | | |")
    L += ["", "## Management-system clauses 4 to 10\n",
          "One result for each clause: Met, Partial, Missing, Needs a person or Not applicable. Inconclusive "
          "evidence is never Met, and a clause only a person can judge is Met only when a person's attested "
          "answer is behind it. Where this record holds no evidence, the management system's own documents "
          "must answer.\n",
          "| Clause | Title | Result | Baseline controls | Evidence | Checked how | Owner | Gap | Next step |",
          "|---|---|---|---|---|---|---|---|---|"]
    for c in clauses:
        L.append(f"| {c['clause']} | {_md(c['title'])} | {c['result']} | {', '.join(c['baseline'])} | "
                 f"{_md(c['evidence'])} {', '.join(c['evidence_ids'])} {_md('; '.join(c['register']))} | "
                 f"{_md(c['checked_how'])} | {_md(c['owner'])} | "
                 f"{_md(c['gap'])} | {_md(c['next_step'])} |")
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
    if standard == "iso_9001":
        clauses = clause_rows(artifact, standard, register, target)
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
             [[i.get("id", ""), i.get("kind", ""), i.get("title", ""), ", ".join(i.get("systems") or []),
               i.get("location", ""), i.get("owner_role", ""), (i.get("approved_by") or {}).get("role", ""),
               i.get("approved_on", ""), i.get("latest_record_on", ""), i.get("review_months", 12)]
              for i in register["items"] if isinstance(i, dict)],
             [14, 20, 40, 14, 50, 14, 14, 12, 12, 10]),
        ])
        return [os.path.basename(base + ".md"), os.path.basename(base + ".xlsx")]
    rows, plan = soa_rows(artifact, std), treatment_rows(artifact, std)
    clauses = clause_rows(artifact, standard, register, target)
    os.makedirs(out_dir, exist_ok=True)
    base = os.path.join(out_dir, f"{standard}-statement-of-applicability")
    with open(base + ".md", "w", encoding="utf-8") as fh:
        fh.write(markdown(artifact, rows, plan, clauses))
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
