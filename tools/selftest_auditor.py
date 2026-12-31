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
_kinds42 = sorted({k for c in CATALOG["standards"]["iso_42001"]["clauses"] for k in c["kinds"]})
REG42 = {"items": [{"id": f"D{i}", "kind": k, "title": k, "systems": ["ai"], "location": f"https://docs.example.org/ai/{k}",
                    "owner_role": ART["subject"]["roles"][0]["id"],
                    "approved_by": {"kind": "human", "role": ART["subject"]["roles"][0]["id"]},
                    "approved_on": ART["run"]["finished"][:10], "review_months": 12,
                    **({"latest_record_on": ART["run"]["finished"][:10]} if k in A.RECORD_KINDS else {})}
                   for i, k in enumerate(_kinds42)]}
g42r = {c["clause"]: c for c in A.clause_rows(good42, "iso_42001", REG42)}
ok("an ISO 42001 clause backed by satisfied AI controls and a current document is Met", g42r["6.1.4"]["result"] == "Met",
   g42r["6.1.4"])
ok("...and not without a document for it in the register", g42["6.1.4"]["result"] == "Partial", g42["6.1.4"])
ok("clause 6.1.3 is not Met while Annex A controls wait on a decision",
   {c["clause"]: c for c in A.clause_rows(json.loads(json.dumps(good42 | {"applicability": ART["applicability"]})),
                                         "iso_42001", REG42)}["6.1.3"]["result"] == "Partial")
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

# --- the record: a requirement its facts rule out is not applicable, never an exception --------------
_na = {std: {d["id"]: d.get("why", "") for d in f["detail"] if d["state"] == "not-applicable"}
       for std, f in ART["applicability"]["frameworks"].items()}
_aliases = {std: f.get("aliases") or {} for std, f in json.load(open(os.path.join(
    HOME, "catalog", "requirements.json"), encoding="utf-8"))["frameworks"].items()}


def _ruled(std, r):
    r = _aliases.get(std, {}).get(r, r)
    return (r.split("(")[0] if std == "nist_800_53_r5" else r) in _na.get(std, {})
ok("every requirement the facts rule out reads Not applicable in the record's per-standard results, with the reason",
   all(e["status_detail"] == "not-applicable" and e.get("not_applicable_because")
       for std, b in ART["standards"].items() for r, e in b["references"].items() if _ruled(std, r))
   and any(_ruled(std, r) for std, b in ART["standards"].items() for r in b["references"]))
ok("...and no finding lists one among what it affects",
   not [r for f in ART["findings"] for std, rs in f["affects"].items() for r in rs if _ruled(std, r)])
_hipaa_off = ART["applicability"]["frameworks"].get("hipaa_security_rule", {}).get("applies") is False
ok("where a framework does not apply at all, every reference to it reads Not applicable, paragraph names included",
   not _hipaa_off or all(e["status_detail"] == "not-applicable"
                         for e in ART["standards"]["hipaa_security_rule"]["references"].values()))
ok("...and the example has such a framework", _hipaa_off)
_ar = json.load(open(os.path.join(HOME, "examples", "oscal", "assessment-results.json"), encoding="utf-8"))
_targets = {f["target"]["target-id"] for r in _ar["assessment-results"]["results"] for f in r.get("findings", [])}
_na53 = {r for r, e in ART["standards"]["nist_800_53_r5"]["references"].items() if e["status_detail"] == "not-applicable"}
_norm53 = lambda r: re.sub(r"\((\d+)\)$", r".\1", r.strip()).lower() + "_obj"
ok("the OSCAL assessment results assess no SP 800-53 objective the record says does not apply",
   _na53 and not (_targets & {_norm53(r) for r in _na53}), sorted(_targets & {_norm53(r) for r in _na53})[:5])
_emp = [f for f in ART["findings"] if not f["affects"]]
ok("a finding all of whose references are ruled out still says what it would have touched",
   all(f.get("affects_ruled_out") for f in _emp))
ok("...and nothing else is marked not applicable that way",
   all(_ruled(std, r) for std, b in ART["standards"].items() for r, e in b["references"].items()
       if e.get("not_applicable_because")))

# --- SOC 2: a controls matrix ------------------------------------------------------------------------
SOC2_RESULT_START = {"satisfied": "Implemented", "exception": "Not fully implemented: see Exceptions",
                     "partial": "Not fully implemented: see Exceptions", "awaiting-attestation": "Awaiting",
                     "undetermined": "Not determined", "no-check-defined": "Not assessed",
                     "deviation-accepted": "Not fully implemented: the risk is accepted"}
SOC2_WORDS = dict(zip(("pass", "fail", "inconclusive", "requires-attestation"),
                      ("passed", "failed", "could not decide", "waiting on a person's answer")))
SEV = ["exception", "partial", "undetermined", "awaiting-attestation", "no-check-defined", "deviation-accepted",
       "satisfied", "not-applicable"]


def md_cells(line: str) -> list[str]:
    """The cells of a Markdown table row, splitting only on unescaped pipes."""
    return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", line.strip())[1:-1]]


def soc2_expected(artifact) -> list[dict]:
    """What each row must say, worked out from the record without the tool."""
    controls = {c["id"]: c for c in artifact["controls"]}
    checks = {c["id"]: c for c in artifact["checks"]}
    affected = {}
    for f in artifact.get("findings", []):
        for rid in f.get("affects", {}).get("soc2_tsc", []):
            affected.setdefault(rid, []).append(f["id"])
    out = []
    for x in artifact["applicability"]["frameworks"]["soc2_tsc"]["detail"]:
        st, cc = x["state"], x["id"].startswith("CC")
        e = {"id": x["id"], "exceptions": affected.get(x["id"], []), "controls": [c["id"] for c in x.get("controls", [])],
             "tests": [f"{k}: {SOC2_WORDS[checks[k]['status']]}"
                       + (" (its control is scoped out)" if c.get("status") == "not-applicable" else "")
                       for c in x.get("controls", [])
                       for k in controls[c["id"]].get("checks", [])],
             "why": x.get("why", ""),
             "evidence": artifact.get("standards", {}).get("soc2_tsc", {}).get("references", {})
             .get(x["id"], {}).get("evidence_ids", [])}
        if st == "checked":
            w = next(s_ for s_ in SEV if s_ in [c["status"] for c in x["controls"]])
            e.update(in_scope="Yes", result=SOC2_RESULT_START[w])
        elif st == "no-check-yet":
            e.update(in_scope="Yes", result="No Baseline control yet")
        elif st == "scoped-out":
            e.update(in_scope="Yes", result="Not tested here")
        elif st == "not-applicable":
            e.update(in_scope="Not applicable to this system" if cc else "No",
                     result="Not applicable to this system" if cc else "Not in scope")
        else:
            e.update(in_scope="Decision needed", result="Decision needed")
        out.append(e)
    return out


def other_problems(artifact, std, applies_any, md, xlsx, sheet_no, label) -> list[str]:
    """Every open finding of the record is in the output: on a requirement row and in the findings table, or in the
    table of other open findings when its control maps nothing in std. Worked out here, not by the tool."""
    exp = [f["id"] for f in artifact.get("findings", []) if applies_any and not (f.get("affects") or {}).get(std)]
    sec = md.split("## Other open findings", 1)
    md_ids = [md_cells(l)[0] for l in sec[1].splitlines() if l.startswith("| ") and not l.startswith("| Finding")] \
        if len(sec) == 2 else []
    try:
        wb = sheet_cells(xlsx, sheet_no)
    except KeyError:
        wb = []
    wb_ids = [r[0] for r in wb[1:]]
    bad = []
    if md_ids != exp:
        bad.append(f"{label}: the Markdown's other open findings are {md_ids}, the record's are {exp}")
    if wb_ids != exp:
        bad.append(f"{label}: the workbook's other open findings are {wb_ids}, the record's are {exp}")
    if any(not (r[2] if len(r) > 2 else "").startswith("Not met: ") for r in wb[1:]):
        bad.append(f"{label}: an other open finding does not say what is not met")
    return bad


def verify_soc2(mod, artifact) -> list[str]:
    """Everything that must hold of the SOC 2 matrix for this record; the list of what does not."""
    bad = []
    try:
        d = tempfile.mkdtemp(prefix="bl-gate22-soc2-")
        names = mod.write(artifact, "soc2", d)
        md = open(os.path.join(d, "soc2-controls-matrix.md"), encoding="utf-8").read()
        cells = sheet_cells(os.path.join(d, "soc2-controls-matrix.xlsx"), 1)
        exc = sheet_cells(os.path.join(d, "soc2-controls-matrix.xlsx"), 2)
    except Exception as e:  # noqa: BLE001 - any failure is a problem to report
        return [f"the SOC 2 matrix could not be written: {e!r}"]
    if names != ["soc2-controls-matrix.md", "soc2-controls-matrix.xlsx"]:
        bad.append(f"names {names}")
    want = soc2_expected(artifact)
    # The Markdown, read back cell by cell.
    sections = re.split(r"^## ", md, flags=re.M)
    mdrows = [md_cells(line) for sec in sections[1:] if not sec.startswith(("Exceptions", "Other open findings"))
              for line in sec.splitlines() if line.startswith("| ") and not line.startswith("| Criterion")]
    if any(len(r) != 8 for r in mdrows):
        bad.append("a Markdown row does not have its 8 cells (a cell broke the table)")
    if [r[0] for r in mdrows] != [w["id"] for w in want]:
        bad.append("the Markdown does not have every criterion once, in the record's order")
    titles = {x["id"]: _clean_text(x.get("title", "")) for x in artifact["applicability"]["frameworks"]["soc2_tsc"]["detail"]}
    for r, w in zip(mdrows, want):
        if len(r) != 8:
            continue
        if r[1] != titles[w["id"]]:
            bad.append(f"{w['id']}: Markdown title {r[1]!r}, the record's is {titles[w['id']]!r}")
        if not r[2].startswith(w["in_scope"]) or (w["why"] and _clean_text(w["why"]) not in r[2]):
            bad.append(f"{w['id']}: Markdown in scope {r[2][:60]!r}, expected {w['in_scope']!r} with its reason")
        if not r[5].startswith(w["result"]):
            bad.append(f"{w['id']}: Markdown result {r[5]!r}, expected {w['result']!r}")
        if [t for t in r[7].split(", ") if t] != w["exceptions"]:
            bad.append(f"{w['id']}: Markdown exceptions {r[7]!r}, the record's findings say {w['exceptions']}")
        if any(c not in r[3] for c in w["controls"]):
            bad.append(f"{w['id']}: Markdown does not name its controls {w['controls']}")
        if [t for t in r[6].split(", ") if t] != w["evidence"]:
            bad.append(f"{w['id']}: Markdown evidence {r[6]!r}, the record's references say {w['evidence']}")
        if [re.sub(r" \(.*?\):", ":", t, count=1) for t in r[4].split("; ") if t] != w["tests"]:
            bad.append(f"{w['id']}: Markdown tests do not follow the record")
    # The workbook, read back cell by cell.
    if len(cells) != len(want) + 1 or [c[0] for c in cells[1:]] != [w["id"] for w in want]:
        bad.append("the workbook does not have every criterion once, in order")
    for c, w in zip(cells[1:], want):
        if c[3] != w["in_scope"] or not c[7].startswith(w["result"]) or c[9] != ", ".join(w["exceptions"]) \
                or c[8] != ", ".join(w["evidence"]) \
                or any(x not in c[5] for x in w["controls"]):
            bad.append(f"{w['id']}: the workbook row does not follow the record")
    on_soc2 = [f for f in artifact.get("findings", []) if f.get("affects", {}).get("soc2_tsc")]
    if [(r[0], r[2]) for r in exc[1:]] != [(f["id"], ", ".join(f["affects"]["soc2_tsc"])) for f in on_soc2]:
        bad.append("the exceptions sheet does not list the record's findings on SOC 2, with their criteria")
    exc_md = [md_cells(line) for line in md.split("## Exceptions", 1)[-1].split("## Other open findings")[0].splitlines()
              if line.startswith("| ") and not line.startswith("| Finding")]
    if [(r[0], r[2]) for r in exc_md if r and r[0] != "none"] != \
            [(f["id"], ", ".join(f["affects"]["soc2_tsc"])) for f in on_soc2]:
        bad.append("the Markdown exceptions table does not list the record's findings on SOC 2")
    low = md.lower()
    for need in ("not a soc 2 report", "no opinion", "licensed cpa", "type 1", "type 2"):
        if need not in low:
            bad.append(f"the matrix's limits do not say {need!r}")
    for word in ("compliant", "certified", "no exceptions noted", "unqualified"):
        if word in low:
            bad.append(f"the matrix says {word!r}")
    cats = [h for h in re.findall(r"^## (.+)$", md, re.M) if h not in ("Exceptions", "Other open findings")]
    want_cats = list(dict.fromkeys({"CC": "Common criteria", "A": "Availability", "C": "Confidentiality",
                                    "PI": "Processing integrity", "P": "Privacy"}[re.match(r"[A-Z]+", w["id"]).group(0)]
                                   for w in want))
    if cats != want_cats:
        bad.append(f"the matrix sections {cats} do not follow the categories in order")
    bad += other_problems(artifact, "soc2_tsc", any(w.get("in_scope") == "Yes" for w in want), md,
                          os.path.join(d, "soc2-controls-matrix.xlsx"), 4, "soc2")
    return bad


def _clean_text(s: str) -> str:
    return " ".join(A._clean(s).split())


def soc2_record(mutate):
    rec = json.loads(json.dumps(ART))
    mutate(rec)
    return rec


SOC2 = lambda rec: rec["applicability"]["frameworks"]["soc2_tsc"]["detail"]


def _force(rec):
    """A SOC 2 record that reaches every state and every status a criterion can show."""
    det = SOC2(rec)
    checked = [x for x in det if x["state"] == "checked" and x["id"].startswith("CC")]
    na_ctl = next(c for c in rec["controls"] if c["status_detail"] == "not-applicable")
    checked[0].update(state="no-check-yet", controls=[], planned={"control": "BL-ZZ-01", "kind": "judgment"})
    checked[1].update(state="scoped-out", controls=[{"id": na_ctl["id"], "status": "not-applicable"}])
    for n, st in enumerate(("deviation-accepted", "no-check-defined", "undetermined", "partial", "exception",
                            "awaiting-attestation", "satisfied")):
        c = json.loads(json.dumps(rec["controls"][0]))
        c.update(id=f"BL-ZZ-9{n}", status_detail=st, checks=[])
        rec["controls"].append(c)
        checked[2 + n]["controls"] = [{"id": c["id"], "status": st}]
        for f in rec.get("findings", []):
            if checked[2 + n]["id"] in f.get("affects", {}).get("soc2_tsc", []):
                f["affects"]["soc2_tsc"].remove(checked[2 + n]["id"])
    opt = next(x for x in det if x["state"] == "question")
    opt.update(state="not-applicable", why="the organization has not included this category in the examination")
    for f in rec.get("findings", []):  # a finding cannot stand on a criterion that does not apply
        if opt["id"] in f.get("affects", {}).get("soc2_tsc", []):
            f["affects"]["soc2_tsc"].remove(opt["id"])


def _hostile(rec):
    det = SOC2(rec)
    nasty = "a | b\nc <script>x</script> =cmd() \\| **d**"
    for x in det[:5]:
        x["title"] = nasty
    lone = next(x for x in det if x["state"] == "checked" and not any(
        x["id"] in f.get("affects", {}).get("soc2_tsc", []) for f in rec.get("findings", [])))
    refs = rec["standards"]["soc2_tsc"]["references"]
    if lone["id"] in refs:
        refs[lone["id"] + "|x"] = refs.pop(lone["id"])
    lone["id"] += "|x"
    next(x for x in det if x["state"] == "not-applicable")["why"] = "carved out | to a provider\nwith <b>markup</b>"


soc_forced, soc_hostile = soc2_record(_force), soc2_record(_hostile)
issues = verify_soc2(A, ART)
ok("the SOC 2 matrix follows the example record criterion by criterion, as Markdown and as a workbook",
   not issues, "; ".join(issues[:5]))
ok("...and the example exercises in-scope, not-applicable and undecided criteria",
   {x["state"] for x in SOC2(ART)} >= {"checked", "not-applicable", "question"})
issues = verify_soc2(A, soc_forced)
ok("...and a record reaching every state and status", not issues, "; ".join(issues[:5]))
ok("...which it really does", {x["state"] for x in SOC2(soc_forced)} == {"checked", "no-check-yet", "scoped-out",
                                                                         "not-applicable", "question"}
   and {c["status"] for x in SOC2(soc_forced) for c in x.get("controls", [])} >= set(SEV))
issues = verify_soc2(A, soc_hostile)
ok("...and a record whose ids, titles and reasons carry pipes, newlines and markup", not issues, "; ".join(issues[:5]))
issues = verify_soc2(A, indep)
ok("...and a record from the independent tier, which still never says certified", not issues, "; ".join(issues[:5]))
ok("a common criterion that does not apply is shown as not applicable to this system, never as out of scope",
   all(r["in_scope"] == "Not applicable to this system" for r in A.soc2_rows(ART)
       if r["category"] == "Common criteria" and r["result_detail"] == "not-applicable"))


def _undecided_finding(rec):
    rec["findings"][0].setdefault("affects", {})["soc2_tsc"] = ["CC6.9"]


def _satisfied_but_failed(rec):
    x = next(x for x in SOC2(rec) if x["state"] == "checked" and x["id"] in
             {r for f in rec["findings"] for r in f.get("affects", {}).get("soc2_tsc", [])})
    ids = {c["id"] for c in x["controls"]}
    for cc in rec["controls"]:
        if cc["id"] in ids:
            cc["status_detail"] = "satisfied"
    for y in SOC2(rec):  # keep every SOC 2 row consistent, so only the failed test is wrong
        for c in y.get("controls", []):
            if c["id"] in ids:
                c["status"] = "satisfied"


REFUSE = [
    ("an unknown SOC 2 criterion", lambda r: SOC2(r).append({"id": "ZZ1.1", "title": "x", "state": "checked",
                                                             "controls": json.loads(json.dumps(next(
                                                                 x for x in SOC2(r) if x["state"] == "checked")["controls"]))})),
    ("a check result the tool does not know", lambda r: next(
        c for c in r["checks"] if c["status"] == "pass" and any(
            c["id"] in k["checks"] for k in r["controls"] if k["id"] in
            {y["id"] for x in SOC2(r) for y in x.get("controls", [])})).update(status="skipped")),
    ("a criterion not applicable with no reason", lambda r: next(x for x in SOC2(r) if x["state"] == "not-applicable")
     .update(why="")),
    ("a control the record does not hold", lambda r: next(x for x in SOC2(r) if x["state"] == "checked")["controls"]
     .append({"id": "BL-NOPE-01", "status": "satisfied"})),
    ("a check the record does not hold", lambda r: next(c for c in r["controls"] if c["checks"])["checks"]
     .append("chk-nope")),
    ("a criterion's status that differs from its control's",
     lambda r: next(x for x in SOC2(r) if x["state"] == "checked")["controls"][0].update(status="satisfied")
     if next(x for x in SOC2(r) if x["state"] == "checked")["controls"][0]["status"] != "satisfied"
     else next(x for x in SOC2(r) if x["state"] == "checked")["controls"][0].update(status="exception")),
    ("a criterion implemented beside a failed test or open finding", _satisfied_but_failed),
    ("a finding on a criterion the record does not decide", _undecided_finding),
    ("a record with no SOC 2 criteria", lambda r: SOC2(r).clear()),
]
REFUSE_RECORDS = [(what, soc2_record(fn)) for what, fn in REFUSE]
for what, rec in REFUSE_RECORDS:
    try:
        A.soc2_rows(rec)
        ok(f"{what} is refused", False)
    except ValueError:
        ok(f"{what} is refused", True)
soc_mixed = json.loads(json.dumps(soc_forced))
cc = next(x for x in SOC2(soc_mixed) if x["state"] == "checked" and len(x["controls"]) == 1
          and x["controls"][0]["status"] == "deviation-accepted")
sat = next(c for c in soc_mixed["controls"] if c["status_detail"] == "satisfied")
cc["controls"].insert(0, {"id": sat["id"], "status": "satisfied"})
ok("a satisfied control beside a lesser one does not make a criterion implemented",
   next(r for r in A.soc2_rows(soc_mixed) if r["id"] == cc["id"])["result_detail"] == "deviation-accepted")
d_soc = tempfile.mkdtemp(prefix="bl-gate22-soc2-2-")
A.write(ART, "soc2", d_soc)
first = open(os.path.join(d_soc, "soc2-controls-matrix.xlsx"), "rb").read()
A.write(ART, "soc2", d_soc)
ok("the SOC 2 workbook is reproducible byte for byte",
   first == open(os.path.join(d_soc, "soc2-controls-matrix.xlsx"), "rb").read())

# --- HIPAA safeguard matrix and the NIST outputs ------------------------------------------------------
MATRIX = {  # output: (framework, file stem, workbook column of the result)
    "hipaa": ("hipaa_security_rule", "hipaa-safeguard-matrix", 8),
    "nist_800_53": ("nist_800_53_r5", "nist_800_53-ssp-and-poam", 9),
    "nist_800_171": ("nist_800_171_r3", "nist_800_171-ssp-and-poam", 9),
    "nist_ai_rmf": ("nist_ai_rmf", "nist_ai_rmf-profile", 9),
}
MATRIX_START = {"satisfied": "Implemented", "exception": "Not fully implemented: see", "partial": "Not fully implemented: see",
                "awaiting-attestation": "Awaiting", "undetermined": "Not determined", "no-check-defined": "Not assessed",
                "deviation-accepted": "Not fully implemented: the risk is accepted"}


def matrix_expected(artifact, std):
    controls = {c["id"]: c for c in artifact["controls"]}
    checks = {c["id"]: c for c in artifact["checks"]}
    out = []
    for x in artifact["applicability"]["frameworks"][std]["detail"]:
        st = x["state"]
        e = {"id": x["id"], "controls": [c["id"] for c in x.get("controls", [])],
             "tests": [f"{k}: {SOC2_WORDS[checks[k]['status']]}"
                       + (" (its control is scoped out)" if c.get("status") == "not-applicable" else "")
                       for c in x.get("controls", [])
                       for k in controls[c["id"]].get("checks", [])], "why": x.get("why", "")}
        if st == "checked":
            w = next(s_ for s_ in SEV if s_ in [c["status"] for c in x["controls"]])
            e.update(applies="Yes", result=MATRIX_START[w], level=w)
        elif st == "no-check-yet":
            e.update(applies="Yes", result="No Baseline control yet", level="no-check-defined")
        elif st == "scoped-out":
            e.update(applies="Yes", result="Not tested here", level="scoped-out")
        elif st == "not-applicable":
            e.update(applies="No", result="Does not apply", level="not-applicable")
        else:
            e.update(applies="Decision needed", result="Decision needed", level="question")
        out.append(e)
    if std == "hipaa_security_rule":
        _gate_rollup(out)
    return out


def _gate_rollup(rows):
    """The gate's own reading of 164.306(c): a standard that applies reads no better than its required
    specifications that apply; one scoped out here counts as not assessed; one waiting on a decision is named."""
    for e in rows:
        if _gate_kind(e["id"]) in ("Standard", "Required") and e["level"] == "deviation-accepted":
            e.update(result="Not fully implemented: a standard or required", level="exception")
    for e in rows:
        e.update(through=[], waiting=[])
        if e["id"] not in HIPAA_STD_GATE or e["applies"] != "Yes":
            continue
        parent = e["id"][:-3] if e["id"].endswith(("(1)", "(i)")) else None
        specs = [x for x in rows if parent and x["id"] != e["id"] and x["id"].startswith(parent)
                 and _gate_kind(x["id"]) in ("Required", "Addressable") and x["applies"] in ("Yes", "Decision needed")]
        lv = {x["id"]: "no-check-defined" if x["level"] == "scoped-out" else
              "satisfied" if _gate_kind(x["id"]) == "Addressable" and x["level"] == "deviation-accepted" else x["level"]
              for x in specs}
        own = "no-check-defined" if e["level"] == "scoped-out" else e["level"]
        worse = []
        if own in SEV:
            worse = [x["id"] for x in specs if lv[x["id"]] in SEV and SEV.index(lv[x["id"]]) < SEV.index(own)]
            if worse:
                w = min((lv[i] for i in worse), key=SEV.index)
                e.update(result=MATRIX_START[w], through=worse)
        e["waiting"] = [x["id"] for x in specs if x["level"] == "question"]
        if e["waiting"] and not worse and e["level"] == "satisfied":
            e["result"] = "Decision needed: its own controls pass"


def _rollup_ok(text, w):
    """Whether a result cell says exactly what the rollup expects: its start, and the specifications it names."""
    thr = f"(through its implementation specifications: {', '.join(w['through'])})" if w.get("through") else ""
    wai = f"(implementation specifications waiting on a decision: {', '.join(w['waiting'])})" if w.get("waiting") else ""
    return (text.startswith(w["result"]) and (thr in text if thr else "through its implementation" not in text)
            and (wai in text if wai else "waiting on a decision:" not in text))


HIPAA_STD_GATE = {"164.308(a)(1)(i)", "164.308(a)(2)", "164.308(a)(3)(i)", "164.308(a)(4)(i)", "164.308(a)(5)(i)",
                  "164.308(a)(6)(i)", "164.308(a)(7)(i)", "164.308(a)(8)", "164.308(b)(1)", "164.310(a)(1)", "164.310(b)",
                  "164.310(c)", "164.310(d)(1)", "164.312(a)(1)", "164.312(b)", "164.312(c)(1)", "164.312(d)",
                  "164.312(e)(1)", "164.314(a)(1)", "164.314(b)(1)", "164.316(a)", "164.316(b)(1)"}
HIPAA_ADDR_GATE = {"164.308(a)(3)(ii)(A)", "164.308(a)(3)(ii)(B)", "164.308(a)(3)(ii)(C)", "164.308(a)(4)(ii)(B)",
                   "164.308(a)(4)(ii)(C)", "164.308(a)(5)(ii)(A)", "164.308(a)(5)(ii)(B)", "164.308(a)(5)(ii)(C)",
                   "164.308(a)(5)(ii)(D)", "164.308(a)(7)(ii)(D)", "164.308(a)(7)(ii)(E)", "164.310(a)(2)(i)",
                   "164.310(a)(2)(ii)", "164.310(a)(2)(iii)", "164.310(a)(2)(iv)", "164.310(d)(2)(iii)", "164.310(d)(2)(iv)",
                   "164.312(a)(2)(iii)", "164.312(a)(2)(iv)", "164.312(c)(2)", "164.312(e)(2)(i)", "164.312(e)(2)(ii)"}
GROUP_GATE = {"164.308": "Administrative safeguards", "164.310": "Physical safeguards", "164.312": "Technical safeguards",
              "164.314": "Organizational requirements", "164.316": "Policies, procedures and documentation",
              "AC": "Access Control", "CM": "Configuration Management", "SC": "System and Communications Protection",
              "03.01": "Access Control", "03.13": "System and Communications Protection", "03.17": "Supply Chain Risk Management",
              "GOVERN": "Govern", "MAP": "Map", "MEASURE": "Measure", "MANAGE": "Manage"}
STATED_GATE = ["planned", "partial", "alternative", "implemented", "not-applicable"]
STATED_WORDS = {"implemented": "Implemented", "alternative": "Alternative implementation", "partial": "Partially implemented",
                "planned": "Planned", "not-applicable": "Not applicable"}


def _gate_group(rid):
    for k in (rid[:7], rid[:5], rid.split("-")[0], rid.split(" ")[0]):
        if k in GROUP_GATE:
            return GROUP_GATE[k]
    return None


def _gate_kind(rid):
    return "Standard" if rid in HIPAA_STD_GATE else "Addressable" if rid in HIPAA_ADDR_GATE else "Required"


def verify_matrix(mod, artifact, output) -> list[str]:
    std, stem, rcol = MATRIX[output]
    bad = []
    try:
        d = tempfile.mkdtemp(prefix="bl-gate22-mx-")
        names = mod.write(artifact, output, d)
        md = open(os.path.join(d, stem + ".md"), encoding="utf-8").read()
        cells = sheet_cells(os.path.join(d, stem + ".xlsx"), 1)
        plan = sheet_cells(os.path.join(d, stem + ".xlsx"), 2)
    except Exception as e:  # noqa: BLE001 - any failure is a problem to report
        return [f"{output}: could not be written: {e!r}"]
    if names != [stem + ".md", stem + ".xlsx"]:
        bad.append(f"{output}: names {names}")
    want = matrix_expected(artifact, std)
    titles = {x["id"]: _clean_text(x.get("title", "")) for x in artifact["applicability"]["frameworks"][std]["detail"]}
    body = md.split("\n## ", 1)[1] if "\n## " in md else ""
    rows = [md_cells(line) for sec in re.split(r"^## ", "## " + body, flags=re.M)
            if not sec.startswith(("Risk findings", "Plan of action", "Other open findings")) for line in sec.splitlines()
            if line.startswith("| ") and not line.startswith(("| Section", "| Requirement"))]
    if any(len(r) != 10 for r in rows):
        bad.append(f"{output}: a Markdown row does not have its 10 cells")
    if [r[0] for r in rows] != [w["id"] for w in want]:
        bad.append(f"{output}: the Markdown does not have every requirement once, in the record's order")
    a_col, c_col, t_col, res_col = (3, 4, 5, 6) if output == "hipaa" else (2, 4, 6, 7)
    for r, w in zip(rows, want):
        if len(r) != 10:
            continue
        if r[1] != titles[w["id"]]:
            bad.append(f"{output} {w['id']}: Markdown title {r[1]!r}")
        if not r[a_col].startswith(w["applies"]) or (w["why"] and _clean_text(w["why"]) not in r[a_col]):
            bad.append(f"{output} {w['id']}: Markdown applies {r[a_col][:50]!r}, expected {w['applies']!r} with its reason")
        if not _rollup_ok(r[res_col], w):
            bad.append(f"{output} {w['id']}: Markdown result {r[res_col]!r}, expected {w['result']!r}")
        if any(c not in r[c_col] for c in w["controls"]):
            bad.append(f"{output} {w['id']}: Markdown does not name its controls")
        if [re.sub(r" \(.*?\):", ":", t, count=1) for t in r[t_col].split("; ") if t] != w["tests"]:
            bad.append(f"{output} {w['id']}: Markdown tests do not follow the record")
    if [c[0] for c in cells[1:]] != [w["id"] for w in want] or any(
            not _rollup_ok(c[rcol], w) for c, w in zip(cells[1:], want)):
        bad.append(f"{output}: the workbook does not read back row for row")
    refs_ = artifact.get("standards", {}).get(std, {}).get("references", {})
    ctl_ = {c["id"]: c for c in artifact["controls"]}
    ev_col, grp_col = (10, 2) if output == "hipaa" else (10, 2)
    for c, x in zip(cells[1:], artifact["applicability"]["frameworks"][std]["detail"]):
        ev = sorted({e for k, v in refs_.items() if _aliases.get(std, {}).get(k, k) == x["id"] for e in v.get("evidence_ids", [])})
        if output != "hipaa":
            ev = refs_.get(x["id"], {}).get("evidence_ids", [])
        if c[ev_col] != ", ".join(ev):
            bad.append(f"{output} {c[0]}: evidence {c[ev_col]!r}, the record's references hold {ev}")
        g = _gate_group(c[0])
        if g and c[grp_col] != g:
            bad.append(f"{output} {c[0]}: filed under {c[grp_col]!r}, not {g!r}")
        if output == "hipaa":
            if c[3] != _gate_kind(c[0]):
                bad.append(f"hipaa {c[0]}: type {c[3]!r}, the rule says {_gate_kind(c[0])!r}")
            if c[4] != "Yes" and c[9]:
                bad.append(f"hipaa {c[0]}: asks something of a row that does not apply")
            if c[4] == "Yes" and not c[8].startswith("Implemented"):
                want_ask = {"Standard": "Meet the standard.", "Required": "Implement it.", "Addressable": "Assess it."}[c[3]]
                if not c[9].startswith(want_ask):
                    bad.append(f"hipaa {c[0]}: asks {c[9]!r}, expected {want_ask!r}")
        else:
            listed = [ctl_[d_["id"]] for d_ in x.get("controls", []) if d_["id"] in ctl_]
            st = [(cc.get("implementation") or {}).get("status") for cc in listed]
            known = [k for k in st if k in STATED_WORDS]
            if x["state"] == "no-check-yet" and not c[5].startswith("Not stated"):
                bad.append(f"{output} {c[0]}: stated {c[5]!r} for a requirement with no Baseline control yet")
            if x["state"] in ("checked", "scoped-out") and known:
                exp = STATED_WORDS[min(known, key=STATED_GATE.index)]
                if not c[5].startswith(exp):
                    bad.append(f"{output} {c[0]}: stated {c[5]!r}, the statements say {exp!r}")
            roles = []
            for cc in listed:
                r_ = (cc.get("implementation") or {}).get("responsible_role")
                if r_ and r_ not in roles:
                    roles.append(r_)
            if c[7] != ", ".join(roles):
                bad.append(f"{output} {c[0]}: responsible {c[7]!r}, the statements say {roles}")
    if output == "hipaa":
        rows_ = {c[0]: c for c in cells[1:]}
        for sid in HIPAA_STD_GATE:
            parent = sid[:-3] if sid.endswith(("(1)", "(i)")) else None
            if not parent or sid not in rows_ or rows_[sid][4] != "Yes":
                continue
            failing = [k for k, c in rows_.items() if k.startswith(parent) and k != sid and c[3] == "Required"
                       and c[4] == "Yes" and c[8].startswith("Not fully implemented")]
            if failing and rows_[sid][8].startswith("Implemented"):
                bad.append(f"hipaa {sid}: the standard reads Implemented while its required {failing[0]} is not")
        line = next((l for l in md.splitlines() if "standards and implementation specifications:" in l), "")
        ys = [c for c in cells[1:] if c[4] == "Yes"]
        exp_line = (f"{len(ys)} apply ({sum(c[3] == 'Standard' for c in ys)} standards, "
                    f"{sum(c[3] == 'Required' for c in ys)} required and {sum(c[3] == 'Addressable' for c in ys)} addressable")
        if exp_line not in line:
            bad.append(f"hipaa: the summary line does not count what applies ({exp_line!r})")
    fcol = 11
    md_rows = {r[0]: r for r in rows if len(r) == 10}
    same = {"hipaa": [(7, 9, "what the rule asks"), (2, 3, "type")]}.get(output, [(3, 5, "stated status")])
    for c in cells[1:]:
        for mi, wi, what in same:
            if c[0] in md_rows and md_rows[c[0]][mi] != c[wi]:
                bad.append(f"{output} {c[0]}: the Markdown {what} says {md_rows[c[0]][mi]!r}, the workbook {c[wi]!r}")
    for c in cells[1:]:
        if c[0] in md_rows and md_rows[c[0]][9] != c[fcol]:
            bad.append(f"{output} {c[0]}: the Markdown findings column says {md_rows[c[0]][9]!r}, the workbook {c[fcol]!r}")
    tail = md.split("## Risk findings" if output == "hipaa" else "## Plan of action", 1)[-1].split("## Other open findings")[0]
    bad += other_problems(artifact, std, any(w["applies"] == "Yes" for w in want), md,
                          os.path.join(d, stem + ".xlsx"), 3, output)
    table = [md_cells(l) for l in tail.splitlines() if l.startswith("| ") and not l.startswith(("| Finding", "| Item"))]
    on_ = [f for f in artifact.get("findings", []) if f.get("affects", {}).get(std)]
    if [r[0] for r in table if r and r[0] != "none"] != [f["id"] for f in on_] or any(
            not r[3].startswith("Not met: ") for r in table if r and r[0] != "none"):
        bad.append(f"{output}: the Markdown findings table does not list the record's findings as not met")
    decided_ = {w["id"] for w in want}
    attached = {}
    for f in artifact.get("findings", []):
        for rid in f.get("affects", {}).get(std, []):
            t = _aliases.get(std, {}).get(rid, rid)
            if t not in decided_ and std == "nist_800_53_r5":
                t = t.split("(")[0]
            if t in decided_:
                attached.setdefault(t, set()).add(f["id"])
    if any(set(x for x in c[11].split(", ") if x) != attached.get(c[0], set()) for c in cells[1:]):
        bad.append(f"{output}: the findings column does not follow the record's findings")
    on = [f for f in artifact.get("findings", []) if f.get("affects", {}).get(std)]
    if [r[0] for r in plan[1:]] != [f["id"] for f in on] or any(
            not any(str(v).startswith("Not met: ") for v in r) for r in plan[1:]):
        bad.append(f"{output}: the findings sheet does not list the record's findings on {std}")
    low = md.lower()
    for word in ("compliant", "certified", "authorized to operate", "no exceptions noted"):
        if word in low:
            bad.append(f"{output}: says {word!r}")
    if output == "nist_800_171" and ("no sprs score" not in low or "rev. 2" not in low):
        bad.append("nist_800_171: does not say why it gives no SPRS score")
    if output == "hipaa":
        kinds = [c[3] for c in cells[1:]]
        if (kinds.count("Standard"), kinds.count("Required"), kinds.count("Addressable")) != (22, 21, 22):
            bad.append("hipaa: the types do not read back as 22 standards, 21 required and 22 addressable")
        for c in cells[1:]:
            if c[4] == "Yes" and c[3] == "Addressable" and not c[8].startswith("Implemented") and "164.306(d)(3)" not in c[9]:
                bad.append(f"hipaa {c[0]}: an addressable specification not implemented does not say what the rule asks")
    return bad


def _applies_everywhere(rec, std):
    """The record as if every requirement of std applied, tested by the controls the crosswalk maps to it."""
    sys.path.insert(0, os.path.join(HOME, "tools"))
    import applicability as _app  # noqa: E402 - the toolkit's own module
    cat = _app.load_catalogs(HOME)
    maps = _app.mapping(cat["crosswalk"], cat["requirements"])[std]
    status = {c["id"]: c["status_detail"] for c in rec["controls"]}
    for fd in rec.get("findings", []):  # the findings that the facts had ruled out now count again
        back = (fd.get("affects_ruled_out") or {}).pop(std, [])
        if back:
            fd.setdefault("affects", {})[std] = fd["affects"].get(std, []) + back
    f = rec["applicability"]["frameworks"][std]
    f["applies"] = True
    for x in f["detail"]:
        ctl = [c for c in maps.get(x["id"], []) if c in status]
        x.pop("why", None)
        st = ("no-check-yet" if not ctl else
              "scoped-out" if all(status[c] == "not-applicable" for c in ctl) else "checked")
        x.update(state=st, controls=[{"id": c, "status": status[c]} for c in ctl])
    return rec


hipaa_on = _applies_everywhere(json.loads(json.dumps(ART)), "hipaa_security_rule")
stated_mix = json.loads(json.dumps(ART))  # statement statuses of every kind, so worst-of is tested
for _i, _c in enumerate(stated_mix["controls"]):
    _c["implementation"] = {**(_c.get("implementation") or {"statement": "stated for the test", "responsible_role": "owner"}),
                            "status": ["implemented", "planned", "alternative", "partial", "implemented"][_i % 5]}
none_yet = json.loads(json.dumps(ART))  # rows with no Baseline control yet, which read "not stated"
for _x in [x for x in none_yet["applicability"]["frameworks"]["nist_800_53_r5"]["detail"] if x["state"] == "checked"][:3]:
    _x.update(state="no-check-yet", controls=[])
    for _f in none_yet["findings"]:
        if _x["id"] in _f.get("affects", {}).get("nist_800_53_r5", []):
            _f["affects"]["nist_800_53_r5"].remove(_x["id"])
# A standard whose own controls pass, over a required specification scoped out here and one waiting on a
# decision: the standard reads no better than not assessed, and names both.
rollup = json.loads(json.dumps(hipaa_on))
_hd = {x["id"]: x for x in rollup["applicability"]["frameworks"]["hipaa_security_rule"]["detail"]}
_ok_ctl = next(c for c in _hd["164.316(a)"]["controls"] if c["status"] == "satisfied")
_hd["164.308(a)(7)(i)"]["controls"] = [dict(_ok_ctl)]
_hd["164.308(a)(7)(ii)(B)"].update(state="question", controls=[])
_hd["164.308(b)(1)"]["controls"] = [dict(_ok_ctl)]  # passes, over a required specification not yet decided
_hd["164.308(b)(3)"].update(state="question", controls=[])
_na_ctl = next(c["id"] for c in rollup["controls"] if c.get("status_detail") == "not-applicable")
_hd["164.312(a)(1)"].update(state="scoped-out", controls=[{"id": _na_ctl, "status": "not-applicable"}])
_alias_f = {**json.loads(json.dumps(rollup["findings"][0])), "id": "F-900",
            "affects": {"hipaa_security_rule": ["164.308(a)(3)"]}}  # cites the paragraph, as control maps do
rollup["findings"].append(_alias_f)
for _f in rollup["findings"]:
    _a = _f.get("affects", {})
    if "hipaa_security_rule" in _a:
        _a["hipaa_security_rule"] = [i for i in _a["hipaa_security_rule"] if i not in (
            "164.308(a)(7)(i)", "164.308(a)(7)(ii)(B)", "164.308(b)(1)", "164.308(b)(3)", "164.312(a)(1)")]
ruled = json.loads(json.dumps(ART))  # a finding that bears on SOC 2 only through a criterion the record rules out
_rf = next(f for f in ruled["findings"] if (f.get("affects") or {}).get("soc2_tsc"))
_rf.setdefault("affects_ruled_out", {})["soc2_tsc"] = _rf["affects"].pop("soc2_tsc")
issues = verify_soc2(A, ruled)
ok("...and a finding that bears on SOC 2 only through a criterion ruled out is still listed among its other open findings",
   not issues, "; ".join(issues[:4]))
# Addressable specifications and accepted risks: a failed addressable specification pulls its standard down; an
# addressable one whose risk is accepted is a documented decision and does not; a required one cannot be accepted.
rollup2 = json.loads(json.dumps(hipaa_on))
rollup2["controls"].append({"id": "BL-ZZ-01", "title": "accepted for the test", "status_detail": "deviation-accepted",
                            "checks": [], "evidence_ids": []})
_h2 = {x["id"]: x for x in rollup2["applicability"]["frameworks"]["hipaa_security_rule"]["detail"]}
_bad_ctl = next(c for x in _h2.values() if x["state"] == "checked" for c in x["controls"] if c["status"] == "exception")
_acc = {"id": "BL-ZZ-01", "status": "deviation-accepted"}
for _k, _v in (("164.310(a)(1)", [dict(_ok_ctl)]), ("164.310(a)(2)(i)", [dict(_acc)]), ("164.310(a)(2)(ii)", [dict(_bad_ctl)]),
               ("164.310(a)(2)(iii)", [dict(_ok_ctl)]), ("164.310(a)(2)(iv)", [dict(_ok_ctl)]),
               ("164.308(a)(1)(ii)(A)", [dict(_acc)])):
    _h2[_k].update(state="checked", controls=_v)
for _f in rollup2["findings"]:
    _a = _f.get("affects", {})
    if "hipaa_security_rule" in _a:
        _a["hipaa_security_rule"] = [i for i in _a["hipaa_security_rule"] if not i.startswith(("164.310(a)", "164.308(a)(1)(ii)(A)"))]
issues = verify_matrix(A, rollup2, "hipaa")
_r2 = {r["id"]: r for r in A.hipaa_rows(rollup2)}
ok("...where a failed addressable specification pulls its standard down, a documented one does not, and a required "
   "one cannot be risk-accepted",
   not issues and "164.310(a)(2)(ii)" in _r2["164.310(a)(1)"]["result"] and "164.310(a)(2)(i)," not in _r2["164.310(a)(1)"]["result"]
   and _r2["164.308(a)(1)(ii)(A)"]["result"].startswith("Not fully implemented: a standard or required"),
   "; ".join(issues[:4]) or f'{_r2["164.310(a)(1)"]["result"]} / {_r2["164.308(a)(1)(ii)(A)"]["result"]}')
POS_MATRIX = [(hipaa_on, "hipaa"), (rollup, "hipaa"), (rollup2, "hipaa"), (stated_mix, "nist_800_53"), (none_yet, "nist_800_53")]
for out_ in MATRIX:
    issues = verify_matrix(A, ART, out_)
    ok(f"the {out_} output follows the example record requirement by requirement, as Markdown and as a workbook",
       not issues, "; ".join(issues[:4]))
issues = verify_matrix(A, hipaa_on, "hipaa")
ok("...and the HIPAA matrix where the Security Rule applies, saying what each addressable specification asks",
   not issues and any(r["kind"] == "addressable" and r["applies"] == "Yes" and r["result_detail"] != "satisfied"
                      for r in A.hipaa_rows(hipaa_on)), "; ".join(issues[:4]))
issues = (verify_matrix(A, hostile, "nist_800_53") + verify_matrix(A, indep, "nist_800_171")
          + verify_matrix(A, stated_mix, "nist_800_53") + verify_matrix(A, none_yet, "nist_800_53"))
issues = verify_matrix(A, rollup, "hipaa")
_r7 = next(r for r in A.hipaa_rows(rollup) if r["id"] == "164.308(a)(7)(i)")
ok("...and a standard whose controls pass reads no better than a required specification scoped out or undecided",
   not issues and not _r7["result"].startswith("Implemented") and "164.308(a)(7)(ii)(A)" in _r7["result"]
   and "waiting on a decision: 164.308(a)(7)(ii)(B)" in _r7["result"], "; ".join(issues[:4]) or _r7["result"])
_rr = {r["id"]: r for r in A.hipaa_rows(rollup)}
ok("...where a standard that passes over an undecided specification needs a decision, a scoped-out standard still "
   "names its failing specification, and a finding citing a paragraph shows on its section",
   _rr["164.308(b)(1)"]["result"].startswith("Decision needed") and "through its implementation" in _rr["164.312(a)(1)"]["result"]
   and "F-900" in _rr["164.308(a)(3)(i)"]["findings"],
   f'{_rr["164.308(b)(1)"]["result"]} / {_rr["164.312(a)(1)"]["result"]} / {_rr["164.308(a)(3)(i)"]["findings"]}')
ok("...and rows with no control yet read as not stated, never as planned",
   not issues and all(r["stated"].startswith("Not stated") for r in A.nist_rows(none_yet, "nist_800_53_r5")
                      if r["result_detail"] == "no-check-defined"), "; ".join(issues[:4]))
ok("...and the NIST outputs for the hostile record and the independent tier", not issues, "; ".join(issues[:4]))
_mx_ref = [
    ("hipaa", lambda r: r["applicability"]["frameworks"]["hipaa_security_rule"]["detail"].append(
        {"id": "164.999(z)", "title": "x", "state": "not-applicable", "why": "a reason that is given here"})),
    ("nist_800_171", lambda r: next(x for x in r["applicability"]["frameworks"]["nist_800_171_r3"]["detail"]
                                    if x["state"] == "checked")["controls"].append({"id": "BL-NOPE-01", "status": "satisfied"})),
    ("nist_ai_rmf", lambda r: r["applicability"]["frameworks"]["nist_ai_rmf"]["detail"].clear()),
    ("nist_800_53", lambda r: next(x for x in r["applicability"]["frameworks"]["nist_800_53_r5"]["detail"]
                                   if x["state"] == "not-applicable").update(why="")),
]
def _first_checked(r, std, pred=lambda x: True):
    return next(x for x in r["applicability"]["frameworks"][std]["detail"] if x["state"] == "checked" and pred(x))


def _mismatch(r, std):
    x = _first_checked(r, std)
    x["controls"][0]["status"] = "satisfied" if x["controls"][0]["status"] != "satisfied" else "exception"


def _sat_but_failed(r, std):
    ctl = next(c for c in r["controls"] if any(ch == k["id"] and k["status"] == "fail" for ch in c["checks"] for k in r["checks"]))
    x = _first_checked(r, std, lambda x: any(c["id"] == ctl["id"] for c in x["controls"]))
    for c in x["controls"]:
        c["status"] = "satisfied"
        next(cc for cc in r["controls"] if cc["id"] == c["id"])["status_detail"] = "satisfied"
    for y in r["applicability"]["frameworks"][std]["detail"]:
        for c in y.get("controls", []):
            c["status"] = next(cc for cc in r["controls"] if cc["id"] == c["id"])["status_detail"]


def _scoped_not(r, std):
    _first_checked(r, std)["state"] = "scoped-out"


def _finding_on_na(r, std):
    x = next(x for x in r["applicability"]["frameworks"][std]["detail"] if x["state"] == "not-applicable")
    r["findings"][0].setdefault("affects", {}).setdefault(std, []).append(x["id"])


for _std, _out in (("hipaa_security_rule", "hipaa"), ("nist_800_53_r5", "nist_800_53")):
    for _fn in (_mismatch, _sat_but_failed, _scoped_not):
        _mx_ref.append((_out, (lambda fn, st: lambda r: fn(_applies_everywhere(r, st) if st == "hipaa_security_rule" else r, st))(_fn, _std)))
_mx_ref.append(("nist_800_53", lambda r: _finding_on_na(r, "nist_800_53_r5")))
_mx_ref.append(("hipaa", lambda r: _finding_on_na(r, "hipaa_security_rule")))
_mx_ref.append(("soc2", lambda r: _finding_on_na(r, "soc2_tsc")))
_mx_ref.append(("soc2", lambda r: _scoped_not(r, "soc2_tsc")))
_mx_ref.append(("soc2", lambda r: _mismatch(r, "soc2_tsc")))


def _none_yet_listed(r, std):
    _first_checked(r, std)["state"] = "no-check-yet"


def _checked_all_na(r, std):
    """A tested row whose controls are all declared not applicable, with every status consistent."""
    x = _first_checked(r, std)
    ids = {c["id"] for c in x["controls"]}
    for cc in r["controls"]:
        if cc["id"] in ids:
            cc["status_detail"] = "not-applicable"
    for fw in r["applicability"]["frameworks"].values():
        for y in fw["detail"]:
            for c in y.get("controls", []):
                if c["id"] in ids:
                    c["status"] = "not-applicable"


for _std, _out in (("soc2_tsc", "soc2"), ("hipaa_security_rule", "hipaa"), ("nist_800_53_r5", "nist_800_53")):
    for _fn in (_none_yet_listed, _checked_all_na):
        _mx_ref.append((_out, (lambda fn, st: lambda r: fn(_applies_everywhere(r, st) if st == "hipaa_security_rule" else r, st))(_fn, _std)))


def _failed_no_finding(r, std):
    """A requirement shown as satisfied beside a failed check, with no finding to give it away."""
    _sat_but_failed(r, std)
    x = next(x for x in r["applicability"]["frameworks"][std]["detail"]
             if x["state"] == "checked" and all(c["status"] == "satisfied" for c in x["controls"])
             and any(k["status"] == "fail" for c in x["controls"] for cc in r["controls"] if cc["id"] == c["id"]
                     for k in r["checks"] if k["id"] in cc["checks"]))
    for f in r["findings"]:
        f.get("affects", {}).pop(std, None)  # no finding anywhere on it: only the failed test can give it away


_mx_ref.append(("nist_800_53", lambda r: _failed_no_finding(r, "nist_800_53_r5")))


def _moderate_undecided(r):
    """A finding on a moderate control the record's applicability leaves out: refused, never skipped."""
    d = r["applicability"]["frameworks"]["nist_800_53_r5"]["detail"]
    d[:] = [x for x in d if x["id"] != "AC-2"]
    r["findings"][0]["affects"]["nist_800_53_r5"] = ["AC-2"]


_mx_ref.append(("nist_800_53", _moderate_undecided))
_mx_ref.append(("nist_800_171", lambda r: next(c for c in r["checks"] if c["status"] == "pass").update(status="skipped")))
MATRIX_REFUSE = [(o, soc2_record(fn)) for o, fn in _mx_ref]
for o, rec in MATRIX_REFUSE:
    try:
        A.write(rec, o, tempfile.mkdtemp(prefix="bl-gate22-mxr-"))
        ok(f"{o}: a record that disagrees with itself is refused", False)
    except ValueError:
        ok(f"{o}: a record that disagrees with itself is refused", True)



def _scoped_out_test_fails(r, std):
    """A satisfied requirement that a scoped-out control also names, where that control's test fails: the
    test of a control that does not apply decides nothing, so the record does not disagree with itself."""
    applies = {x["id"]: x for x in r["applicability"]["frameworks"][std]["detail"]}
    ctl = {c["id"]: c for c in r["controls"]}
    chk = {c["id"]: c for c in r["checks"]}
    x = next(x for x in applies.values() if x["state"] == "checked" and len(x["controls"]) > 1
             and any(set(ctl[c["id"]]["checks"]) - {k for d in x["controls"] if d is not c for k in ctl[d["id"]]["checks"]}
                     for c in x["controls"]))
    out = next(c for c in x["controls"] if set(ctl[c["id"]]["checks"])
               - {k for d in x["controls"] if d is not c for k in ctl[d["id"]]["checks"]})
    keep = [c for c in x["controls"] if c is not out]
    ctl[out["id"]].update(status="not-evidenced", status_detail="not-applicable", justification="Not in this system.")
    for c in keep:
        ctl[c["id"]].update(status="pass", status_detail="satisfied")
        for k in ctl[c["id"]]["checks"]:
            chk[k]["status"] = "pass"
    own = sorted(set(ctl[out["id"]]["checks"]) - {k for c in keep for k in ctl[c["id"]]["checks"]})
    for k in own:
        chk[k]["status"] = "fail"
    for d in applies.values():
        for c in d.get("controls", []):
            c["status"] = ctl[c["id"]]["status_detail"]
    for f in r["findings"]:
        f["affects"][std] = [i for i in f.get("affects", {}).get(std, []) if i != x["id"]]
    applies_only = [x]
    r["applicability"]["frameworks"][std]["detail"][:] = applies_only
    for f in r["findings"]:
        f["affects"][std] = []


SCOPED_FAIL = []
for _std, _row in (("soc2_tsc", "soc2_rows"), ("hipaa_security_rule", "hipaa_rows"), ("nist_800_53_r5", "nist_rows")):
    SCOPED_FAIL.append((_row, _std, soc2_record((lambda st: lambda r: _scoped_out_test_fails(
        _applies_everywhere(r, st) if st == "hipaa_security_rule" else r, st))(_std))))


def scoped_fail_accepted(M):
    """Every output reads the record above without refusing it."""
    for row, std, rec in SCOPED_FAIL:
        try:
            getattr(M, row)(rec, std) if row == "nist_rows" else getattr(M, row)(rec)
        except ValueError:
            return False
    return True




def _shared_test_fails(r, std):
    """The same record, with a failing test the scoped-out control shares with one that applies: that failure
    is the applying control's too, so the record does disagree with itself."""
    _scoped_out_test_fails(r, std)
    x = r["applicability"]["frameworks"][std]["detail"][0]
    ctl = {c["id"]: c for c in r["controls"]}
    out = next(c for c in x["controls"] if c["status"] == "not-applicable")
    live = next(c for c in x["controls"] if c["status"] != "not-applicable")
    ctl[live["id"]]["checks"].append(next(k for k in ctl[out["id"]]["checks"]
                                          if any(y["id"] == k and y["status"] == "fail" for y in r["checks"])))


SHARED_FAIL = [(_row, _std, soc2_record((lambda st: lambda r: _shared_test_fails(
    _applies_everywhere(r, st) if st == "hipaa_security_rule" else r, st))(_std)))
    for _std, _row in (("soc2_tsc", "soc2_rows"), ("hipaa_security_rule", "hipaa_rows"), ("nist_800_53_r5", "nist_rows"))]
for _row, _std, _rec in SHARED_FAIL:
    try:
        getattr(A, _row)(_rec, _std) if _row == "nist_rows" else getattr(A, _row)(_rec)
        ok(f"{_row}: a failed test shared with a control that applies still counts", False)
    except ValueError as exc:
        ok(f"{_row}: a failed test shared with a control that applies still counts", "yet a test failed" in str(exc), str(exc))

ok("a scoped-out control's failed test does not make a satisfied requirement disagree with itself (SOC 2, HIPAA, NIST)",
   scoped_fail_accepted(A))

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


def mutate(src, old, new):
    """The source with old replaced by new, or None unless old occurs exactly once. "@name@" before old
    limits the search to the function called name, where several outputs share a line."""
    if old.startswith("@"):
        name, old = old[1:].split("@", 1)
        a = src.find(f"\ndef {name}(")
        b = src.find("\ndef ", a + 1)
        if a < 0 or b < 0 or src[a:b].count(old) != 1:
            return None
        return src[:a] + src[a:b].replace(old, new) + src[b:]
    return src.replace(old, new) if src.count(old) == 1 else None
MUTATIONS = [
    ("findings outside a standard's mapping are dropped", '    if not applies:\n        return []\n    return [p for p, f',
     '    if True:\n        return []\n    return [p for p, f'),
    ("the SOC 2 Markdown leaves out the other open findings",
     '    L += other_markdown(other_rows(artifact, "soc2_tsc", any(r["in_scope"] == "Yes" for r in rows)), "SOC 2")', '    pass'),
    ("the HIPAA Markdown leaves out the other open findings",
     '    L += other_markdown(other_rows(artifact, "hipaa_security_rule", any(r["applies"] == "Yes" for r in rows)),',
     '    L += [] or ('),
    ("the other open findings say only the condition", '            [[p["id"], p["control"], "Not met: " + p["condition"], p["severity"], p["owner"], p["opened"], p["due"],',
     '            [[p["id"], p["control"], p["condition"], p["severity"], p["owner"], p["opened"], p["due"],'),
    ("a finding ruled out of a standard is dropped from it",
     '            if not (f.get("affects") or {}).get(std)]',
     '            if not (f.get("affects") or {}).get(std) and not (f.get("affects_ruled_out") or {}).get(std)]'),
    ("a HIPAA finding citing a paragraph is not resolved", '@hipaa_rows@            target = aliases.get(rid, rid)', '            target = rid'),
    ("every SP 800-53 finding off the record reads as outside moderate",
     '    return e is not None and not e.get("moderate") and not e.get("withdrawn")', '    return True'),
    ("a scoped-out standard ignores its specifications",
     '        own = "no-check-defined" if r["result_detail"] == "scoped-out" else r["result_detail"]', '        own = r["result_detail"]'),
    ("a passing standard over an undecided specification reads implemented",
     '                r.update(result="Decision needed: its own controls pass",', '                r.update(result=r["result"],'),
    ("the SOC 2 matrix does not refuse a contradictory state", '@soc2_rows@        if why_not:\n            raise ValueError(why_not)',
     '        if False:\n            raise ValueError(why_not)'),
    ("the HIPAA matrix does not refuse a contradictory state", '@hipaa_rows@        if why_not:\n            raise ValueError(why_not)',
     '        if False:\n            raise ValueError(why_not)'),
    ("a SOC 2 finding may sit on a criterion that does not apply", '        if state == "not-applicable" and row["exceptions"]:',
     '        if False:'),
    ("a HIPAA finding may sit on a section that does not apply", '        if state == "not-applicable" and row["findings"]:',
     '        if False:'),
    ("a row with no control yet may list controls", '    if state == "no-check-yet" and listed:', '    if False:'),
    ("a tested row may have only not-applicable controls", '    if state == "checked" and listed and len(na) == len(listed):',
     '    if False:'),
    ("a scoped-out control's failed test counts in SOC 2", '@soc2_rows@(k["status"] == "fail" and dc.get("status") != "not-applicable")',
     '(k["status"] == "fail")'),
    ("a scoped-out control's failed test counts in HIPAA", '@hipaa_rows@(k["status"] == "fail" and dc.get("status") != "not-applicable")',
     '(k["status"] == "fail")'),
    ("a scoped-out control's failed test counts in NIST", '@nist_rows@(k["status"] == "fail" and dc.get("status") != "not-applicable")',
     '(k["status"] == "fail")'),
    ("the rollup covers only (1) standards", '    parent = sid[:-3] if sid.endswith(("(1)", "(i)")) else None',
     '    parent = sid[:-3] if sid.endswith("(1)") else None'),
    ("the rollup ignores addressable specifications", '            and x["kind"] in ("required", "addressable") and x["applies"] in ("Yes", "Decision needed")]',
     '            and x["kind"] == "required" and x["applies"] in ("Yes", "Decision needed")]'),
    ("a required specification may be risk-accepted",
     '        if r["kind"] in ("standard", "required") and r["result_detail"] == "deviation-accepted":',
     '        if False:'),
    ("an addressable specification's documented decision counts as a failure",
     '                           "satisfied" if x["kind"] == "addressable" and x["result_detail"] == "deviation-accepted"',
     '                           "exception" if x["kind"] == "addressable" and x["result_detail"] == "deviation-accepted"'),
    ("a scoped-out required specification lets its standard read implemented",
     '        level = {x["id"]: ("no-check-defined" if x["result_detail"] == "scoped-out" else\n',
     '        level = {x["id"]: ("scoped-out" if x["result_detail"] == "scoped-out" else\n'),
    ("the rollup does not name its specifications", "+ f\" (through its implementation specifications: {', '.join(x['id'] for x in worse)})\",",
     ","),
    ("specifications waiting on a decision are not named",
     '            r["result"] += f" (implementation specifications waiting on a decision: {\', \'.join(waiting)})"',
     '            pass'),
    ("the HIPAA Markdown asks column is fixed", "{_md(r['result'])} | {_md(r['asks'])} | ", "{_md(r['result'])} | Assess it. | "),
    ("the NIST Markdown stated column is fixed", "{(': ' + _md(r['why'])) if r['why'] else ''} | {_md(r['stated'])} | ",
     "{(': ' + _md(r['why'])) if r['why'] else ''} | Implemented | "),
    ("the HIPAA risk sheet drops Not met", '"Not met", "Severity", "Owner", "Opened", "Due", "State"],\n             [[p["id"], p["control"], ", ".join(p["annex_a"]), "Not met: " + p["condition"],',
     '"Not met", "Severity", "Owner", "Opened", "Due", "State"],\n             [[p["id"], p["control"], ", ".join(p["annex_a"]), p["condition"],'),
    ("the NIST POA&M sheet drops Not met", '"Detected", "Scheduled completion", "Status"],\n             [[p["id"], p["control"], ", ".join(p["annex_a"]), "Not met: " + p["condition"],',
     '"Detected", "Scheduled completion", "Status"],\n             [[p["id"], p["control"], ", ".join(p["annex_a"]), p["condition"],'),
    ("a NIST row with no control yet reads as planned", '            row.update(applies="Yes", stated="Not stated (no Baseline control yet)",',
     '            row.update(applies="Yes", stated="Planned",'),
    ("a NIST failed check is not noticed", '            if w == "satisfied" and (failed or row["poam"]):', '            if w == "satisfied" and row["poam"]:'),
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
     '                raise ValueError(f"{rid}: the record says it does not apply but gives no reason")\n            # A common',
     '                pass\n            # A common'),
    ("findings are not listed as exceptions", '            exceptions.setdefault(rid, []).append(f["id"])', '            pass'),
    ("a failed check reads as passed", '("passed", "failed", "could not decide"', '("passed", "passed", "could not decide"'),
    ("a SOC 2 question reads as in scope", 'row.update(in_scope="Decision needed"', 'row.update(in_scope="Yes"'),
    ("the matrix drops its limits", '"service auditor. It is not a SOC 2 report and expresses no opinion',
     '"service auditor. It is a SOC 2 report and expresses an opinion'),
    ("a SOC 2 criterion is dropped", "        rows.append(row)\n    return rows\n\n\ndef soc2_markdown",
     "        if rid != 'CC9.2':\n            rows.append(row)\n    return rows\n\n\ndef soc2_markdown"),
    ("a scoped-out criterion reads as implemented",
     '@soc2_rows@result="Not tested here: its Baseline controls are declared not applicable",\n                       result_detail="scoped-out"',
     'result="Implemented",\n                       result_detail="scoped-out"'),
    ("a criterion with no control reads as implemented",
     '@soc2_rows@result="No Baseline control yet: the organization must evidence it directly"', 'result="Implemented"'),
    ("the Markdown result is fixed", "{_md('; '.join(r['tests']))} | {_md(r['result'])} | \"",
     "{_md('; '.join(r['tests']))} | Implemented | \""),
    ("the Markdown hides failing criteria", '            if r["category"] != cat:\n                continue',
     '            if r["category"] != cat or r["result_detail"] in ("exception", "partial"):\n                continue'),
    ("a SOC 2 title is not escaped", "L.append(f\"| {_md(r['id'])} | {_md(r['title'])} | {_md(r['in_scope'])}\"",
     "L.append(f\"| {_md(r['id'])} | {r['title']} | {_md(r['in_scope'])}\""),
    ("the reason is dropped", "f\"{(': ' + _md(r['why'])) if r['why'] else ''} | \"", "f\" | \""),
    ("the exceptions table lists every finding", '@soc2_markdown@    shown = [p for p in plan if p["annex_a"]]', '    shown = list(plan)'),
    ("the exceptions table lists none", '@soc2_markdown@    shown = [p for p in plan if p["annex_a"]]', '    shown = []'),
    ("the controls column is emptied", '@soc2_rows@            row["controls"].append(', '            [].append('),
    ("the workbook's exceptions are blanked", '", ".join(r["evidence_ids"]), ", ".join(r["exceptions"])]',
     '", ".join(r["evidence_ids"]), ""]'),
    ("an unknown criterion is filed as a common criterion",
     '        raise ValueError(f"{rid}: not a SOC 2 criterion this tool knows")', '        return "Common criteria"'),
    ("the Type 1 and Type 2 limits are dropped",
     '"and report. One record shows one point in time (a Type 1 view). A Type 2 examination tests how the "',
     '"and report. "'),
    ("a control the record does not hold is shown", '@soc2_rows@            if cid not in controls:\n                raise',
     '            if cid not in controls:\n                continue\n                raise'),
    ("a check the record does not hold is skipped", '@soc2_rows@                if k is None:\n                    raise',
     '                if k is None:\n                    continue\n                    raise'),
    ("a criterion's status may differ from its control's", '@soc2_rows@if dc.get("status") != c.get("status_detail"):', 'if False:'),
    ("a criterion may be implemented beside a failed test", 'if w == "satisfied" and (failed or row["exceptions"]):',
     'if False:'),
    ("a finding may sit on a criterion the record does not decide", '            if rid not in decided:\n', '            if False:\n'),
    ("the SOC 2 evidence is dropped", '"tests": [], "evidence_ids": refs.get(rid, {}).get("evidence_ids", []),',
     '"tests": [], "evidence_ids": [],'),
    ("a SOC 2 criterion id is not escaped", "L.append(f\"| {_md(r['id'])} | {_md(r['title'])} | {_md(r['in_scope'])}\"",
     "L.append(f\"| {r['id']} | {_md(r['title'])} | {_md(r['in_scope'])}\""),
    ("an independent record says certified",
     '("run by an independent party." if (artifact.get("baseline") or {}).get("tier") == "certified"\n'
     '            else "run and reported by the organization itself."),\n         "- **Limits:** a readiness',
     '("run by an independent party; certified." if (artifact.get("baseline") or {}).get("tier") == "certified"\n'
     '            else "run and reported by the organization itself."),\n         "- **Limits:** a readiness'),
    ("a common criterion not applicable reads as out of scope", '            if category == "Common criteria":',
     '            if False:'),
    ("an addressable specification not implemented asks nothing",
     '            asks = "Implemented." if w == "satisfied" else HIPAA_ASKS[kind]', '            asks = "Implemented."'),
    ("HIPAA types are not read", '    return {e["id"]: e.get("type") for e in _framework("hipaa_security_rule")["requirements"]}',
     '    return {e["id"]: "required" for e in _framework("hipaa_security_rule")["requirements"]}'),
    ("a NIST exception reads as implemented", 'NIST_RESULT = {**IMPLEMENTED, "exception": "Not fully implemented: see the POA&M",',
     'NIST_RESULT = {**IMPLEMENTED, "exception": "Implemented",'),
    ("the SPRS caveat is dropped", '"(03.12.02). It gives no SPRS score:', '"(03.12.02). It gives an SPRS score:'),
    ("NIST POA&M items are not attached", '            poam.setdefault(target, []).append(f["id"])', '            pass'),
    ("a NIST control the record does not hold is shown", '@nist_rows@            if cid not in controls:\n                raise',
     '            if cid not in controls:\n                continue\n                raise'),
    ("a NIST requirement is dropped", '@nist_rows@        rows.append(row)', '        if rid != "AC-2":\n            rows.append(row)'),
    ("HIPAA findings are not attached", '            findings.setdefault(target, []).append(f["id"])', '            pass'),
    ("HIPAA aliases are not read", '    aliases = _framework("hipaa_security_rule").get("aliases") or {}', '    aliases = {}'),
    ("HIPAA evidence is dropped", '"evidence_ids": _evidence(refs, rid, aliases),', '"evidence_ids": [],'),
    ("a standard ignores its required specifications", '        if worse:\n            w = worst(', '        if False:\n            w = worst('),
    ("164.310 is filed as technical", '"164.310": "Physical safeguards"', '"164.310": "Technical safeguards"'),
    ("a required specification asks nothing", '"standard": "Meet the standard.", "required": "Implement it.",', '"standard": "Meet the standard.", "required": "",'),
    ("the stated status is the best, not the worst", 'STATED_ORDER = ["planned", "partial", "alternative", "implemented", "not-applicable"]',
     'STATED_ORDER = ["not-applicable", "implemented", "alternative", "partial", "planned"]'),
    ("roles are dropped", '            if imp.get("responsible_role") and imp["responsible_role"] not in row["roles"]:',
     '            if False:'),
    ("the families are wrong", '"AC": "Access Control", "AT": "Awareness and Training"', '"AC": "Audit and Accountability", "AT": "Awareness and Training"'),
    ("AI RMF functions all read Govern", 'AI_RMF_FUNCTION = {"GOVERN": "Govern", "MAP": "Map",', 'AI_RMF_FUNCTION = {"GOVERN": "Govern", "MAP": "Govern",'),
    ("a contradictory state is shown", '        why_not = _contradiction(rid, state, d.get("controls", []))\n        if why_not:\n            raise ValueError(why_not)\n        if state == "not-applicable" and row["poam"]:',
     '        why_not = ""\n        if why_not:\n            raise ValueError(why_not)\n        if state == "not-applicable" and row["poam"]:'),
    ("a weakness reads as the control's goal", "f\"{_md('Not met: ' + p['condition'])} | \"", "f\"{_md(p['condition'])} | \""),
    ("NIST satisfied beside a POA&M item is shown", '@nist_rows@            if w == "satisfied" and (failed or row["poam"]):', '            if False:'),
    ("HIPAA satisfied beside a finding is shown", '@hipaa_rows@            if w == "satisfied" and (failed or row["findings"]):', '            if False:'),
    ("the workbook carries a timestamp", "date_time=(2026, 1, 1, 0, 0, 0)",
     "date_time=__import__('time').localtime()[:5] + (__import__('time').time_ns() % 60,)"),
]
caught = 0
for what, old, new in MUTATIONS:
    mutated = mutate(SRC, old, new)
    if mutated is None:
        problems.append(f"mutation '{what}': its target is not in auditor_outputs.py exactly once")
        continue
    d = tempfile.mkdtemp(prefix="bl-gate22-mut-")
    os.makedirs(os.path.join(d, "tools"))
    shutil.copytree(os.path.join(HOME, "catalog"), os.path.join(d, "catalog"))
    path = os.path.join(d, "tools", "auditor_outputs.py")
    open(path, "w", encoding="utf-8").write(mutated)
    M = load(path)
    noticed = bool(verify(M, ART)) or bool(verify(M, forced)) or bool(verify(M, hostile)) or bool(verify_soc2(M, ART))
    if not noticed:
        noticed = (bool(verify_soc2(M, soc_forced)) or bool(verify_soc2(M, soc_hostile)) or bool(verify_soc2(M, indep))
                   or bool(verify_soc2(M, ruled)))
    if not noticed:
        noticed = (any(verify_matrix(M, ART, o_) for o_ in MATRIX)
                   or any(verify_matrix(M, r_, o_) for r_, o_ in POS_MATRIX))
    if not noticed:
        noticed = not scoped_fail_accepted(M)
    for o_, rec_ in ([] if noticed else MATRIX_REFUSE):
        try:
            M.write(rec_, o_, tempfile.mkdtemp(prefix="bl-gate22-mxm-"))
            noticed = True
            break
        except ValueError:
            pass
        except Exception:  # noqa: BLE001 - a crash in place of a refusal is also a change
            noticed = True
            break
    for _, refuse in REFUSE_RECORDS:
        if not noticed:
            try:
                M.soc2_rows(refuse)
                noticed = True
            except ValueError:
                pass
            except Exception:  # noqa: BLE001 - a crash in place of a refusal is also a change
                noticed = True
    if not noticed:
        try:
            noticed = (M.clause_result([ctl("BL-X", "satisfied"), ctl("BL-Y", "undetermined")], False)[0] == "Met"
                       or M.clause_result([ctl("BL-X", "satisfied", "deterministic")], True)[0] == "Met"
                       or {c["clause"]: c for c in M.clause_rows(allna)}["9.3"]["result"] == "Not applicable"
                       or {c["clause"]: c for c in M.clause_rows(json.loads(json.dumps(
                           good42 | {"applicability": ART["applicability"]})), "iso_42001", REG42)}["6.1.3"]["result"] == "Met")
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
print(f"  ok   {count} cases: the Statement of Applicability, risk treatment plan, clause table, SOC 2 matrix, HIPAA matrix and NIST outputs follow the "
      f"record row for row, as Markdown and as a workbook that reads back exactly and is reproducible; "
      f"{caught} of {len(MUTATIONS)} mutations caught")
