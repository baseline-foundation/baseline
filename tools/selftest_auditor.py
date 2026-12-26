#!/usr/bin/env python3
"""Self-test gate 22: auditor outputs say what the record says (ISO/IEC 27001:2022).

tools/auditor_outputs.py turns a Baseline record into the Statement of Applicability, the risk
treatment plan and the ISMS clause table an ISO 27001 auditor expects, as Markdown and as a
workbook. This gate checks that:

- every Annex A control has exactly one row, in catalog order;
- each row's applicability and implementation status follow from the record (recomputed here
  independently), so a control is never shown as excluded without the record's reason, and a
  control waiting on an answer is never shown as excluded;
- the risk treatment plan is the record's findings, and the clause table covers clauses 4 to 10;
- the workbook is a valid package whose cells match the rows exactly, survives hostile text,
  and is the same bytes every time from the same record;
- the Markdown table matches the rows;
- the validator offers exactly the standards the tool supports.

Then it breaks the tool in scratch copies, and the checks must notice.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
import xml.etree.ElementTree as ET

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
problems: list[str] = []
count = 0


def ok(label, cond, detail=""):
    global count
    count += 1
    if not cond:
        problems.append(label + (f"\n        {detail}" if detail else ""))


def load(path):
    spec = importlib.util.spec_from_file_location("auditor_" + str(abs(hash(path))), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


A = load(os.path.join(HOME, "tools", "auditor_outputs.py"))
ART = json.load(open(os.path.join(HOME, "examples", "example-artifact.json"), encoding="utf-8"))
ISO = [q["id"] for q in json.load(open(os.path.join(HOME, "catalog", "requirements.json")))
       ["frameworks"]["iso_27001_2022"]["requirements"]]
# Worked out here, not taken from the tool: any failing, inconclusive, unanswered or deviated control makes the
# requirement not implemented; only satisfied controls (alongside scoped-out ones) make it implemented.
ORDER = ["exception", "partial", "deviation-accepted", "undetermined", "awaiting-attestation", "no-check-defined",
         "satisfied", "not-applicable"]
NOT_IMPLEMENTED = {"exception", "partial", "deviation-accepted"}


def expected(d):
    """What a row must say, worked out here from the record's applicability, not from the tool."""
    st = d["state"]
    if st == "checked":
        statuses = [c["status"] for c in d.get("controls", [])]
        w = next((s for s in ORDER if s in statuses), "no-check-defined")
        return "Yes", w
    if st == "no-check-yet":
        return "Yes", "no-check-defined"
    if st == "scoped-out":
        return "Yes", "scoped-out"
    if st == "not-applicable":
        return "No", "not-applicable"
    if st == "question":
        return "Decision needed", "question"
    return None, None


def sheet_cells(xlsx, n):
    with zipfile.ZipFile(xlsx) as z:
        root = ET.fromstring(z.read(f"xl/worksheets/sheet{n}.xml"))
    out = []
    for row in root.find("m:sheetData", NS).findall("m:row", NS):
        out.append(["".join(t.text or "" for t in c.iter(f"{{{NS['m']}}}t")) for c in row.findall("m:c", NS)])
    return out


def run(mod, artifact):
    d = tempfile.mkdtemp(prefix="bl-gate22-")
    names = mod.write(artifact, "iso_27001", d)
    return d, names


def verify(mod, artifact, label="") -> list[str]:
    """Everything that must hold of the tool's output for this record; the list of what does not."""
    bad = []
    try:
        rows = mod.soa_rows(artifact, "iso_27001_2022")
        d, names = run(mod, artifact)
    except Exception as exc:
        return [f"the tool failed: {type(exc).__name__}: {exc}"]
    detail = {x["id"]: x for x in artifact["applicability"]["frameworks"]["iso_27001_2022"]["detail"]}
    if [r["id"] for r in rows] != ISO:
        bad.append("rows are not exactly the Annex A controls in catalog order")
    for r in rows:
        want_app, want_detail = expected(detail.get(r["id"], {"state": "?"}))
        if r.get("applicable") != want_app or r.get("status_detail") != want_detail:
            bad.append(f"{r['id']}: says {r.get('applicable')}/{r.get('status_detail')}, the record says "
                       f"{want_app}/{want_detail}")
        if r.get("applicable") == "No" and (len(r.get("excluded_because", "")) < 20
                                            or r["excluded_because"] != (detail[r["id"]].get("why") or "").strip()):
            bad.append(f"{r['id']}: excluded without the record's own reason")
        if r.get("status_detail") in NOT_IMPLEMENTED and not r["status"].startswith("Not fully implemented"):
            bad.append(f"{r['id']}: a failed or deviated control does not read as not fully implemented")
        if r.get("status_detail") != "satisfied" and r.get("status", "").startswith("Implemented"):
            bad.append(f"{r['id']}: reads as implemented without every control satisfied")
        if r.get("applicable") == "Yes" and not r.get("included_because"):
            bad.append(f"{r['id']}: included without saying why")
        if r.get("status_detail") in A.IMPLEMENTED and r["status"] != A.IMPLEMENTED[r["status_detail"]] \
                and r["applicable"] != "No":
            bad.append(f"{r['id']}: status text does not match its status")
    xlsx = os.path.join(d, "iso_27001-statement-of-applicability.xlsx")
    md = open(os.path.join(d, "iso_27001-statement-of-applicability.md"), encoding="utf-8").read()
    try:
        with zipfile.ZipFile(xlsx) as z:
            if z.testzip() is not None:
                bad.append("the workbook is corrupt")
            for n in z.namelist():
                if n.endswith(".xml") or n.endswith(".rels"):
                    ET.fromstring(z.read(n))
        cells = sheet_cells(xlsx, 1)
        if len(cells) != len(rows) + 1:
            bad.append(f"the SoA sheet has {len(cells) - 1} rows, not {len(rows)}")
        for r, c in zip(rows, cells[1:]):
            want = [r["id"], r["title"], r["applicable"], r["included_because"], r["excluded_because"], r["status"],
                    ", ".join(r["baseline_controls"]), ", ".join(r["evidence_ids"]),
                    "\n".join(r["implementation_statements"])]
            if c != [A._clean(x) for x in want]:
                bad.append(f"the workbook's row for {r['id']} does not match the SoA")
                break
        plan = sheet_cells(xlsx, 2)
        if len(plan) - 1 != len(artifact.get("findings", [])):
            bad.append("the risk treatment plan does not have one row per finding")
        clauses = sheet_cells(xlsx, 3)
        if [c[0] for c in clauses[1:]] != [c["id"] for c in json.load(open(os.path.join(
                HOME, "catalog", "management-system-clauses.json")))["standards"]["iso_27001"]["clauses"]]:
            bad.append("the clause sheet does not list clauses 4 to 10")
        for c in mod.clause_rows(artifact):
            if c["result"] not in ("Met", "Partial", "Missing", "Needs a person", "Not applicable"):
                bad.append(f"clause {c['clause']} has no result from the five")
            if c["result"] != "Met" and not c["gap"]:
                bad.append(f"clause {c['clause']} is not Met but names no gap")
            if c["result"] == "Met":
                cs = [x for x in artifact["controls"] if x["id"] in c["baseline"]]
                if not cs or any(x["status_detail"] not in ("satisfied", "not-applicable") for x in cs):
                    bad.append(f"clause {c['clause']} is Met without satisfied evidence behind it")
    except Exception as exc:
        bad.append(f"the workbook does not read back: {type(exc).__name__}: {exc}")
    low = md.lower()
    if re.search(r"\bcompliant\b|\bcertified\b", low):
        bad.append("the output says compliant or certified")
    if not all(k in md for k in ("**Edition:**", "**System and scope:**", "**Record:**", "**Limits:**")):
        bad.append("the first page does not state the edition, scope, record date and limits")
    table = [ln for ln in md.splitlines() if re.match(r"\| A\.\d+\.\d+ \|", ln)]
    with zipfile.ZipFile(xlsx) as z:
        sheet_text = " ".join(z.read(n).decode("utf-8") for n in z.namelist() if n.startswith("xl/worksheets/"))
    if re.search(r"\bcompliant\b|\bcertified\b", sheet_text.lower()):
        bad.append("the workbook says compliant or certified")
    if [ln.split(" | ")[0][2:] for ln in table] != ISO:
        bad.append("the Markdown table does not list every Annex A control once, in order")
    for r, ln in zip(rows, table):
        if f"| {r['applicable']} |" not in ln:
            bad.append(f"the Markdown row for {r['id']} does not match")
            break
    d2, _ = run(mod, artifact)
    if open(xlsx, "rb").read() != open(os.path.join(d2, os.path.basename(xlsx)), "rb").read():
        bad.append("the workbook is not the same bytes from the same record")
    shutil.rmtree(d, ignore_errors=True)
    shutil.rmtree(d2, ignore_errors=True)
    return bad


# --- the example record ----------------------------------------------------------------------------
issues = verify(A, ART)
ok("the SoA, plan and clause table follow the example record exactly", not issues, "; ".join(issues[:5]))
states = {x["state"] for x in ART["applicability"]["frameworks"]["iso_27001_2022"]["detail"]}
ok("the example record exercises the applicability states (no-check-yet is forced below)",
   {"checked", "scoped-out", "not-applicable", "question"} <= states, sorted(states))

# --- each kind of row, forced ----------------------------------------------------------------------
forced = json.loads(json.dumps(ART))
det = forced["applicability"]["frameworks"]["iso_27001_2022"]["detail"]
kinds = ["exception", "partial", "undetermined", "awaiting-attestation", "deviation-accepted", "satisfied",
         "no-check-defined"]
for i, k in enumerate(kinds):
    det[i] = {"id": det[i]["id"], "title": det[i]["title"], "state": "checked",
              "controls": [{"id": "BL-AC-01", "status": "satisfied"}, {"id": "BL-AC-02", "status": k}]}
det[len(kinds)] = {"id": det[len(kinds)]["id"], "title": det[len(kinds)]["title"], "state": "not-applicable",
                   "why": "The system holds no information on paper, so this does not apply."}
det[len(kinds) + 1] = {"id": det[len(kinds) + 1]["id"], "title": det[len(kinds) + 1]["title"],
                       "state": "no-check-yet", "planned": {"control": "BL-XX-01", "kind": "judgment"}}
issues = verify(A, forced)
ok("every implementation status takes the worst of its controls' results", not issues, "; ".join(issues[:5]))
rows = A.soa_rows(forced, "iso_27001_2022")
ok("a satisfied control beside a failing one is not implemented", rows[0]["status_detail"] == "exception")

# --- hostile text --------------------------------------------------------------------------------
hostile = json.loads(json.dumps(ART))
hd = hostile["applicability"]["frameworks"]["iso_27001_2022"]["detail"]
hd[0]["title"] = "A <b>&amp;</b> \"quoted\" ]]> \x01\x08 \ud800 \ufffe\uffff =HYPERLINK(\"x\") title"
hd[1]["title"] = "long " * 9000
for c in hostile["controls"]:
    c.setdefault("implementation", {})["statement"] = "Statement with <tags> & \x0b control characters"
issues = verify(A, hostile)
ok("markup, quotes, control characters, lone surrogates, U+FFFE, formulas and over-long text keep it valid",
   not issues,
   "; ".join(issues[:3]))

indep = json.loads(json.dumps(ART))
indep["baseline"]["tier"] = "certified"
issues = verify(A, indep)
ok("a record from Baseline's independent tier still never says certified", not issues, "; ".join(issues[:3]))

# --- refusals ------------------------------------------------------------------------------------
noappl = json.loads(json.dumps(ART))
noappl["applicability"] = {"error": "discovery failed"}
d = tempfile.mkdtemp(prefix="bl-gate22-")
try:
    A.write(noappl, "iso_27001", d)
    ok("a record without applicability gives no SoA (it would have to guess)", False)
except ValueError:
    ok("a record without applicability gives no SoA (it would have to guess)", not os.listdir(d))
try:
    A.write(ART, "soc_2", d)
    ok("an unknown standard is refused", False)
except ValueError:
    ok("an unknown standard is refused", True)
unknown = json.loads(json.dumps(ART))
unknown["applicability"]["frameworks"]["iso_27001_2022"]["detail"][0]["state"] = "maybe"
try:
    A.soa_rows(unknown, "iso_27001_2022")
    ok("an applicability state the tool does not know is refused, not guessed", False)
except ValueError:
    ok("an applicability state the tool does not know is refused, not guessed", True)

# --- the clauses catalog and the validator -----------------------------------------------------------
CATALOG = json.load(open(os.path.join(HOME, "catalog", "management-system-clauses.json")))
cl = CATALOG["standards"]["iso_27001"]["clauses"]
crosswalk_ids = {c["id"] for c in json.load(open(os.path.join(HOME, "catalog", "crosswalk.json")))["controls"]}
ok("the shared clause catalog covers 4.1 to 10.2, names only controls that exist, and says what each gives",
   [c["id"] for c in cl][:1] == ["4.1"] and cl[-1]["id"] == "10.2" and len(cl) == 25
   and all(set(c["baseline"]) <= crosswalk_ids for c in cl) and all(c["gives"] for c in cl if c["baseline"]))
ok("no ISO 27001 clause may be excluded, and each names the kinds of evidence that answer it",
   all(c["may_be_excluded"] is False and c["kinds"] and set(c["kinds"]) <= set(CATALOG["kinds"]) for c in cl))


def ctl(i, st, v="judgment", why=""):
    return {"id": i, "status_detail": st, "verifiability": v, "justification": why}


R = A.clause_result
ok("a clause with no evidence is Missing", R([], False)[0] == "Missing")
ok("inconclusive evidence is never Met", R([ctl("BL-X", "satisfied"), ctl("BL-Y", "undetermined")], False)[0] == "Partial")
ok("evidence waiting on a person's answer Needs a person", R([ctl("BL-X", "awaiting-attestation")], False)[0] == "Needs a person")
ok("a clause only a person can judge is not Met on software checks alone",
   R([ctl("BL-X", "satisfied", "deterministic")], True)[0] == "Needs a person")
ok("...and is Met when a person's attested answer is behind it", R([ctl("BL-X", "satisfied", "judgment")], True)[0] == "Met")
ok("an accepted deviation is Partial, not Met", R([ctl("BL-X", "deviation-accepted")], False)[0] == "Partial")
na = R([ctl("BL-X", "not-applicable", why="No premises of its own.")], False)
ok("a clause may be Not applicable only where its standard allows it, and then with the reason given",
   na[0] == "Missing" and R([ctl("BL-X", "not-applicable", why="No premises of its own.")], False, True)[0] == "Not applicable")
try:
    R([ctl("BL-X", "satisfied"), ctl("BL-Y", "fail")], False)
    ok("a status the tool does not know is refused, not skipped", False)
except ValueError:
    ok("a status the tool does not know is refused, not skipped", True)
weird = json.loads(json.dumps(ART))
weird["applicability"]["frameworks"]["iso_27001_2022"]["detail"][0] = {**weird["applicability"]["frameworks"][
    "iso_27001_2022"]["detail"][0], "state": "checked", "controls": [{"id": "BL-PL-01", "status": "satisfied"},
                                                                       {"id": "BL-AI-09", "status": "not-run"}]}
try:
    A.soa_rows(weird, "iso_27001_2022")
    ok("...in the SoA too", False)
except ValueError:
    ok("...in the SoA too", True)
noreason = json.loads(json.dumps(ART))
nd = noreason["applicability"]["frameworks"]["iso_27001_2022"]["detail"]
nd[0] = {"id": nd[0]["id"], "title": nd[0]["title"], "state": "not-applicable", "why": ""}
try:
    A.soa_rows(noreason, "iso_27001_2022")
    ok("an exclusion with no reason in the record is refused", False)
except ValueError:
    ok("an exclusion with no reason in the record is refused", True)
# the clause table through the catalog: ISO 27001 allows no exclusion, and a person's clause needs a person
allna = json.loads(json.dumps(ART))
for c in allna["controls"]:
    if c["id"] == "BL-GV-01":
        c["status_detail"], c["justification"] = "not-applicable", "x"
rows93 = {c["clause"]: c for c in A.clause_rows(allna)}
ok("an ISO 27001 clause whose controls are all scoped out is Missing, never Not applicable",
   rows93["9.3"]["result"] == "Missing" and "cannot be excluded" in rows93["9.3"]["gap"])
det_only = json.loads(json.dumps(ART))
for c in det_only["controls"]:
    if c["id"] == "BL-CA-01":
        c["status_detail"], c["verifiability"] = "satisfied", "deterministic"
ok("clause 9.1 is not Met on a deterministic check alone",
   {c["clause"]: c for c in A.clause_rows(det_only)}["9.1"]["result"] == "Needs a person")
gone = json.loads(json.dumps(ART))
gone["controls"] = [c for c in gone["controls"] if c["id"] != "BL-GV-01"]
ok("a clause whose Baseline control is missing from the record is Missing",
   {c["clause"]: c for c in A.clause_rows(gone)}["5.1"]["result"] == "Missing")
ok("a scoped-out requirement stays applicable in the SoA",
   all(r["applicable"] == "Yes" for r in A.soa_rows(ART, "iso_27001_2022") if r["status_detail"] == "scoped-out"))
val = open(os.path.join(HOME, "tools", "baseline-validate.py"), encoding="utf-8").read()
m = re.search(r'"--auditor-output".*?choices=(\[[^\]]*\])', val, re.S)
ok("the validator offers exactly the standards the tool supports",
   m is not None and sorted(json.loads(m.group(1))) == sorted(A.STANDARDS))
try:
    import openpyxl  # optional: a second reader, when it is installed
    wb = openpyxl.load_workbook(os.path.join(run(A, ART)[0], "iso_27001-statement-of-applicability.xlsx"))
    ok("openpyxl reads the workbook with its three sheets",
       [ws.title for ws in wb] == ["Statement of Applicability", "Risk treatment plan", "ISMS clauses 4-10"]
       and wb.worksheets[0].max_row == len(ISO) + 1)
except ImportError:
    pass

# --- ISO/IEC 42001: the same engine, its own Annex A and clauses ---------------------------------------
ISO42 = [q["id"] for q in json.load(open(os.path.join(HOME, "catalog", "requirements.json")))
         ["frameworks"]["iso_42001"]["requirements"]]
rows42 = A.soa_rows(ART, "iso_42001")
det42 = {x["id"]: x for x in ART["applicability"]["frameworks"]["iso_42001"]["detail"]}
ok("the ISO 42001 SoA has every Annex A control once, in order, each following the record",
   [r["id"] for r in rows42] == ISO42 and len(ISO42) == 38
   and all((r["applicable"], r["status_detail"]) == expected(det42[r["id"]]) for r in rows42))
ok("...and points to the AI risk assessment, not the security one",
   all("BL-AI-12" in r["included_because"] for r in rows42 if det42[r["id"]]["state"] == "checked"))
d42 = tempfile.mkdtemp(prefix="bl-gate22-42-")
names42 = A.write(ART, "iso_42001", d42)
md42 = open(os.path.join(d42, names42[0]), encoding="utf-8").read()
ok("its first page names ISO/IEC 42001:2023 and its 38 controls, and never says compliant or certified",
   "**Edition:** ISO/IEC 42001:2023 (Annex A, 38 controls)" in md42
   and not re.search(r"\bcompliant\b|\bcertified\b", md42.lower()))
c42 = {c["clause"]: c for c in A.clause_rows(ART, "iso_42001")}
ok("its clause table has the AI clauses, 6.1.4 and 8.2 to 8.4, and no clause is ever Not applicable",
   {"6.1.2", "6.1.3", "6.1.4", "8.2", "8.3", "8.4"} <= set(c42)
   and all(c["result"] != "Not applicable" for c in c42.values()))
cells42 = sheet_cells(os.path.join(d42, names42[1]), 1)
ok("its workbook reads back with one row per Annex A control", len(cells42) == 39 and cells42[1][0] == ISO42[0])
for c in CATALOG["standards"]["iso_42001"]["clauses"]:
    if c["baseline"] and not c["gives"]:
        problems.append(f"ISO 42001 clause {c['id']} names controls but not what they give")
ok("every ISO 42001 clause names known kinds and existing controls",
   all(set(c["kinds"]) <= set(CATALOG["kinds"]) and set(c["baseline"]) <= crosswalk_ids
       for c in CATALOG["standards"]["iso_42001"]["clauses"]))

ok("ISO 27001 still points to the security risk assessment",
   all("BL-RA-02" in r["included_because"] for r in A.soa_rows(ART, "iso_27001_2022")
       if r["included_because"] and "Baseline control" in r["included_because"]))
# the positive path: satisfied AI controls meet a clause; a person's clause needs a person's answer
good42 = json.loads(json.dumps(ART))
for c in good42["controls"]:
    if c["id"].startswith("BL-AI-") or c["id"] == "BL-CA-02":
        c["status_detail"], c["verifiability"] = "satisfied", "judgment"
for x in good42["applicability"]["frameworks"]["iso_42001"]["detail"]:
    if x["state"] == "question":
        x["state"] = "no-check-yet"
g42 = {c["clause"]: c for c in A.clause_rows(good42, "iso_42001")}
ok("an ISO 42001 clause backed by satisfied AI controls is Met", g42["6.1.4"]["result"] == "Met", g42["6.1.4"])
ok("clause 6.1.3 is not Met while Annex A controls wait on a decision",
   {c["clause"]: c for c in A.clause_rows(json.loads(json.dumps(good42 | {"applicability": ART["applicability"]})),
                                         "iso_42001")}["6.1.3"]["result"] == "Partial")
ok("scope and documented information are not met by an AI control alone",
   g42["4.3"]["result"] == "Missing" and g42["7.5"]["result"] == "Missing")
regai = {"items": [{"id": "AIS", "kind": "context", "title": "AI context", "systems": ["ai"],
                    "location": "https://docs.example.org/ai/context", "owner_role": ART["subject"]["roles"][0]["id"],
                    "approved_by": {"kind": "human", "role": ART["subject"]["roles"][0]["id"]},
                    "approved_on": ART["run"]["finished"][:10]},
                   {"id": "QS", "kind": "change-plan", "title": "Quality change plan", "systems": ["quality"],
                    "location": "https://docs.example.org/q/changes", "owner_role": ART["subject"]["roles"][0]["id"],
                    "approved_by": {"kind": "human", "role": ART["subject"]["roles"][0]["id"]},
                    "approved_on": ART["run"]["finished"][:10]}],
         "judgments": {}, "not_applicable": {}}
r42 = {c["clause"]: c for c in A.clause_rows(good42, "iso_42001", regai)}
ok("a register item serving ai answers an ISO 42001 clause no AI control tests", r42["4.1"]["result"] == "Met")
ok("...and an item serving only quality does not", r42["6.3"]["result"] == "Missing")
d42e = tempfile.mkdtemp(prefix="bl-gate22-42e-")
open(os.path.join(d42e, "x"), "w").write("x\n")

# --- SOC 2: a controls matrix ------------------------------------------------------------------------
def verify_soc2(mod, artifact) -> list[str]:
    """Everything that must hold of the SOC 2 matrix for this record; the list of what does not."""
    bad = []
    try:
        d = tempfile.mkdtemp(prefix="bl-gate22-soc2-")
        names = mod.write(artifact, "soc2", d)
        rows = mod.soc2_rows(artifact)
        md = open(os.path.join(d, "soc2-controls-matrix.md"), encoding="utf-8").read()
        cells = sheet_cells(os.path.join(d, "soc2-controls-matrix.xlsx"), 1)
        exc = sheet_cells(os.path.join(d, "soc2-controls-matrix.xlsx"), 2)
    except Exception as e:  # noqa: BLE001 - any failure is a problem to report
        return [f"the SOC 2 matrix could not be written: {e!r}"]
    if names != ["soc2-controls-matrix.md", "soc2-controls-matrix.xlsx"]:
        bad.append(f"names {names}")
    detail = artifact["applicability"]["frameworks"]["soc2_tsc"]["detail"]
    if [r["id"] for r in rows] != [x["id"] for x in detail]:
        bad.append("the matrix does not have every criterion once, in the record's order")
    controls = {c["id"]: c for c in artifact["controls"]}
    checks = {c["id"]: c for c in artifact["checks"]}
    affected = {}
    for f in artifact.get("findings", []):
        for rid in f.get("affects", {}).get("soc2_tsc", []):
            affected.setdefault(rid, []).append(f["id"])
    sev = ["exception", "partial", "undetermined", "awaiting-attestation", "no-check-defined", "deviation-accepted",
           "satisfied", "not-applicable"]
    words = dict(zip(("pass", "fail", "inconclusive", "requires-attestation"),
                     ("passed", "failed", "could not decide", "waiting on a person's answer")))
    for r, x in zip(rows, detail):
        st = x["state"]
        want_scope = {"checked": "Yes", "no-check-yet": "Yes", "scoped-out": "Yes", "not-applicable": "No",
                      "question": "Decision needed"}[st]
        if r["in_scope"] != want_scope:
            bad.append(f"{r['id']}: in scope {r['in_scope']!r}, the record says {st}")
        if st == "checked":
            w = next(s_ for s_ in sev if s_ in [c["status"] for c in x["controls"]])
            if r["result_detail"] != w or (w != "satisfied" and r["result"].startswith("Implemented")):
                bad.append(f"{r['id']}: result {r['result_detail']}, its worst control is {w}")
        if st == "not-applicable" and not r["why"]:
            bad.append(f"{r['id']}: out of scope with no reason")
        if st == "question" and not r["result"].startswith("Decision needed"):
            bad.append(f"{r['id']}: a question does not say a decision is needed")
        if sorted(r["exceptions"]) != sorted(affected.get(r["id"], [])):
            bad.append(f"{r['id']}: exceptions {r['exceptions']}, the record's findings say {affected.get(r['id'], [])}")
        want_tests = [f"{k}: {words[checks[k]['status']]}" for c in x.get("controls", [])
                      for k in (controls.get(c["id"]) or {}).get("checks", []) if k in checks]
        got_tests = [re.sub(r" \(.*?\):", ":", t, count=1) for t in r["tests"]]
        if got_tests != want_tests:
            bad.append(f"{r['id']}: tests {got_tests[:2]} do not follow the record {want_tests[:2]}")
    if len(cells) != len(rows) + 1 or [c[0] for c in cells[1:]] != [r["id"] for r in rows] \
            or any(c[3] != r["in_scope"] or c[7] != r["result"] for c, r in zip(cells[1:], rows)):
        bad.append("the workbook does not read back row for row")
    n_exc = sum(1 for f in artifact.get("findings", []) if f.get("affects", {}).get("soc2_tsc"))
    if len(exc) != n_exc + 1:
        bad.append(f"the exceptions sheet has {len(exc) - 1} rows, the record has {n_exc} findings on SOC 2")
    low = md.lower()
    if "not a soc 2 report" not in low or "no opinion" not in low or "licensed cpa" not in low:
        bad.append("the matrix does not say it is not a SOC 2 report and expresses no opinion")
    for word in ("compliant", "certified", "no exceptions noted", "unqualified"):
        if word in low:
            bad.append(f"the matrix says {word!r}")
    cats = [h[3:] for h in re.findall(r"^## .+$", md, re.M) if h[3:] != "Exceptions"]
    if cats != list(dict.fromkeys(r["category"] for r in rows)):
        bad.append(f"the matrix sections {cats} do not follow the categories in order")
    return bad


issues = verify_soc2(A, ART)
ok("the SOC 2 matrix follows the example record criterion by criterion, as Markdown and as a workbook",
   not issues, "; ".join(issues[:5]))
ok("...and the example exercises in-scope, out-of-scope and undecided criteria",
   {x["state"] for x in ART["applicability"]["frameworks"]["soc2_tsc"]["detail"]} >= {"checked", "not-applicable",
                                                                                       "question"})
issues = verify_soc2(A, forced) + verify_soc2(A, hostile)
ok("...and the forced and hostile records too", not issues, "; ".join(issues[:5]))


def refused(label, mutate):
    bad_ = json.loads(json.dumps(ART))
    mutate(bad_)
    try:
        A.soc2_rows(bad_)
        ok(label, False)
    except ValueError:
        ok(label, True)
    return bad_


refused("an unknown SOC 2 criterion is refused", lambda a: a["applicability"]["frameworks"]["soc2_tsc"]["detail"]
        .append({"id": "ZZ1.1", "title": "x", "state": "checked", "controls": []}))
soc_bad = refused("a check result the tool does not know is refused",
                  lambda a: next(c for c in a["checks"] if c["status"] == "pass").update(status="skipped"))
soc_na = refused("a criterion out of scope with no reason is refused",
                 lambda a: next(x for x in a["applicability"]["frameworks"]["soc2_tsc"]["detail"]
                                if x["state"] == "not-applicable").update(why=""))
soc_mixed = json.loads(json.dumps(ART))
cc = next(x for x in soc_mixed["applicability"]["frameworks"]["soc2_tsc"]["detail"] if x["state"] == "checked")
cc["controls"] = [{"id": cc["controls"][0]["id"], "status": "satisfied"}, {"id": "BL-ZZ-01", "status": "exception"}]
ok("a criterion with a satisfied control beside a failing one is not implemented",
   next(r for r in A.soc2_rows(soc_mixed) if r["id"] == cc["id"])["result_detail"] == "exception")
d_soc = tempfile.mkdtemp(prefix="bl-gate22-soc2-2-")
A.write(ART, "soc2", d_soc)
first = open(os.path.join(d_soc, "soc2-controls-matrix.xlsx"), "rb").read()
A.write(ART, "soc2", d_soc)
ok("the SOC 2 workbook is reproducible byte for byte",
   first == open(os.path.join(d_soc, "soc2-controls-matrix.xlsx"), "rb").read())

# --- end to end: the validator's flag, the artifact field and the report appendix ----------------------
e2e = tempfile.mkdtemp(prefix="bl-gate22-e2e-")
subprocess.run(["git", "init", "-q", e2e], check=True)
open(os.path.join(e2e, "README.md"), "w").write("fixture\n")
subprocess.run(["git", "-C", e2e, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "add", "-A"], check=True)
subprocess.run(["git", "-C", e2e, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "x"],
               check=True)
out = os.path.join(e2e, "out")
os.makedirs(out)
r = subprocess.run([sys.executable, os.path.join(HOME, "tools", "baseline-validate.py"), "--target", e2e,
                    "--no-previous", "--fail-on", "never", "--out", os.path.join(out, "a.json"),
                    "--report", os.path.join(out, "r.md"), "--auditor-output", "iso_27001",
                    "--auditor-output", "iso_42001", "--auditor-output", "soc2"],
                   capture_output=True, text=True, timeout=600)
try:
    ea = json.load(open(os.path.join(out, "a.json")))
    rep_md = open(os.path.join(out, "r.md")).read()
    ok("the validator writes the auditor outputs, records them and lists them in the report",
       r.returncode == 0 and ea.get("auditor_outputs", [{}])[0].get("documents") == [
           "iso_27001-statement-of-applicability.md", "iso_27001-statement-of-applicability.xlsx"]
       and all(os.path.exists(os.path.join(out, n)) for n in ea["auditor_outputs"][0]["documents"])
       and "## Appendix B. Auditor outputs" in rep_md and "## Appendix C. Limitations" in rep_md
       and os.path.exists(os.path.join(out, "iso_42001-statement-of-applicability.md"))
       and os.path.exists(os.path.join(out, "soc2-controls-matrix.xlsx")), r.stderr[-400:])
except (OSError, ValueError) as exc:
    ok("the validator writes the auditor outputs, records them and lists them in the report", False, str(exc))
shutil.rmtree(e2e, ignore_errors=True)

# --- the checks are load-bearing -------------------------------------------------------------------
SRC = open(os.path.join(HOME, "tools", "auditor_outputs.py"), encoding="utf-8").read()
MUTATIONS = [
    ("an exception reads as implemented", '    "exception": "Not fully implemented: see the risk treatment plan",',
     '    "exception": "Implemented",'),
    ("the best result wins instead of the worst", 'SEVERITY = ["exception", "partial",',
     'SEVERITY = ["satisfied", "exception", "partial",'),
    ("a scoped-out requirement reads as excluded", '            row.update(applicable="Yes", included_because=(\n'
     '                "Applies to this system, but every', '            row.update(applicable="No", included_because=(\n'
     '                "Applies to this system, but every'),
    ("an accepted deviation reads as implemented",
     '    "deviation-accepted": "Not fully implemented: the risk is accepted (a recorded deviation)",',
     '    "deviation-accepted": "Implemented, with an accepted deviation",'),
    ("an unknown status is skipped", '    if unknown:\n        raise ValueError(', '    if False:\n        raise ValueError('),
    ("an ISO 27001 clause can be excluded", '        if not may_be_excluded:\n', '        if False:\n'),
    ("surrogates are not removed", "32 <= ord(ch) < 0xD800", "32 <= ord(ch)"),
    ("a question reads as excluded", 'row.update(applicable="Decision needed"', 'row.update(applicable="No"'),
    ("a row is dropped", "        rows.append(row)\n    return rows\n\n\ndef treatment_rows",
     "        if rid != 'A.8.34':\n            rows.append(row)\n    return rows\n\n\ndef treatment_rows"),
    ("text is not escaped in the workbook", "f'{escape(_clean(v))}</t></is></c>'", "f'{_clean(v)}</t></is></c>'"),
    ("control characters are not removed", 'if (ch in "\\t\\n\\r" or 32 <= ord(ch) < 0xD800',
     'if (True or 32 <= ord(ch) < 0xD800'),
    ("inconclusive counts as Met", '    if w == "undetermined":\n        return "Partial",',
     '    if w == "undetermined":\n        return "Met",'),
    ("software alone can meet a clause that needs a person",
     '    if needs_a_person and not any(c.get("verifiability") in ("judgment", "mixed") for c in live):',
     '    if False:'),
    ("the first page drops its limits", '"- **Limits:** generated by Baseline from that record, as a draft',
     '"- generated by Baseline from that record, as a draft'),
    ("the SoA does not hold back risk treatment", '            if c.get("needs_soa_resolved") and result == "Met" and undecided:',
     '            if False:'),
    ("a SOC 2 criterion out of scope needs no reason",
     '                raise ValueError(f"{rid}: the record says it does not apply but gives no reason")\n            row.update(in_scope="No"',
     '                pass\n            row.update(in_scope="No"'),
    ("findings are not listed as exceptions", '            exceptions.setdefault(rid, []).append(f["id"])', '            pass'),
    ("a failed check reads as passed", '("passed", "failed", "could not decide"', '("passed", "passed", "could not decide"'),
    ("a SOC 2 question reads as in scope", 'row.update(in_scope="Decision needed"', 'row.update(in_scope="Yes"'),
    ("the matrix drops its limits", '"service auditor. It is not a SOC 2 report and expresses no opinion',
     '"service auditor. It is a SOC 2 report and expresses an opinion'),
    ("a SOC 2 criterion is dropped", "        rows.append(row)\n    return rows\n\n\ndef soc2_markdown",
     "        if rid != 'CC9.2':\n            rows.append(row)\n    return rows\n\n\ndef soc2_markdown"),
    ("the workbook carries a timestamp", "date_time=(2026, 1, 1, 0, 0, 0)",
     "date_time=__import__('time').localtime()[:5] + (__import__('time').time_ns() % 60,)"),
]
caught = 0
for what, old, new in MUTATIONS:
    if SRC.count(old) != 1:
        problems.append(f"mutation '{what}': its target is not in auditor_outputs.py exactly once")
        continue
    d = tempfile.mkdtemp(prefix="bl-gate22-mut-")
    os.makedirs(os.path.join(d, "tools"))
    shutil.copytree(os.path.join(HOME, "catalog"), os.path.join(d, "catalog"))
    path = os.path.join(d, "tools", "auditor_outputs.py")
    open(path, "w", encoding="utf-8").write(SRC.replace(old, new))
    M = load(path)
    noticed = bool(verify(M, ART)) or bool(verify(M, forced)) or bool(verify(M, hostile)) or bool(verify_soc2(M, ART))
    for refuse in (soc_bad, soc_na):
        if not noticed:
            try:
                M.soc2_rows(refuse)
                noticed = True
            except ValueError:
                pass
    if not noticed:
        try:
            noticed = (M.clause_result([ctl("BL-X", "satisfied"), ctl("BL-Y", "undetermined")], False)[0] == "Met"
                       or M.clause_result([ctl("BL-X", "satisfied", "deterministic")], True)[0] == "Met"
                       or {c["clause"]: c for c in M.clause_rows(allna)}["9.3"]["result"] == "Not applicable"
                       or {c["clause"]: c for c in M.clause_rows(json.loads(json.dumps(
                           good42 | {"applicability": ART["applicability"]})), "iso_42001")}["6.1.3"]["result"] == "Met")
        except Exception:
            noticed = True
    if not noticed:
        try:
            M.soa_rows(weird, "iso_27001_2022")
            noticed = True
        except ValueError:
            pass
    if what == "the workbook carries a timestamp" and not noticed:
        import time
        time.sleep(1.1)
        noticed = bool(verify(M, ART))
    if noticed:
        caught += 1
    else:
        problems.append(f"mutation '{what}' went unnoticed")

if problems:
    for p in problems:
        print(f"  FAIL {p}")
    sys.exit(1)
print(f"  ok   {count} cases: the Statement of Applicability, risk treatment plan, clause table and SOC 2 matrix follow the "
      f"record row for row, as Markdown and as a workbook that reads back exactly and is reproducible; "
      f"{caught} of {len(MUTATIONS)} mutations caught")
