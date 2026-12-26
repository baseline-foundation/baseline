#!/usr/bin/env python3
"""Self-test gate 23: the management-system register and the ISO 9001 evidence map keep to their rules.

The organization lists its management-system documents and records once, in a register; each
standard's clauses are judged from it separately. This gate checks that:

- the ISO 9001:2026 clause catalog has every requirement clause, with the 2026 numbering
  (6.1.1 to 6.1.3, no 10.3) and its sources named;
- an item counts only for the management systems it says it serves (a security policy never
  answers a quality clause), and one item can serve two standards without being entered twice;
- software checks only what software can (listed, committed or https, owned, approved by a
  person, current), and anything it cannot confirm is not Met;
- a clause only a person can judge is never Met without a person's current judgment;
- a clause is Not applicable only where the standard allows it, with the accountable person's
  reason; Baseline's security tests can lower an ISO 9001 result but never raise one;
- independence is stated: one accountable role, or no independent internal audit, is said;
- the outputs never say compliant or certified, and the workbook reads back;
- the validator writes the ISO 9001 output end to end.

Then it breaks the engine in scratch copies, and the checks must notice.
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

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
problems: list[str] = []
count = 0


def ok(label, cond, detail=""):
    global count
    count += 1
    if not cond:
        problems.append(label + (f"\n        {detail}" if detail else ""))


def load(path):
    spec = importlib.util.spec_from_file_location("ms_" + str(abs(hash(path))), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


A = load(os.path.join(HOME, "tools", "auditor_outputs.py"))
CAT = json.load(open(os.path.join(HOME, "catalog", "management-system-clauses.json"), encoding="utf-8"))
ART = json.load(open(os.path.join(HOME, "examples", "example-artifact.json"), encoding="utf-8"))
TODAY = ART["run"]["finished"][:10]
ROLE = ART["subject"]["roles"][0]["id"]
H = {"kind": "human", "role": ROLE}

# --- the catalog ---------------------------------------------------------------------------------
s9 = CAT["standards"]["iso_9001"]
ids = [c["id"] for c in s9["clauses"]]
crosswalk_ids = {c["id"] for c in json.load(open(os.path.join(HOME, "catalog", "crosswalk.json")))["controls"]}
ok("the ISO 9001 catalog lists every requirement clause once, in order, with the 2026 numbering",
   len(ids) == len(set(ids)) == 59 and ids[0] == "4.1" and ids[-1] == "10.2" and "10.3" not in ids
   and {"6.1.1", "6.1.2", "6.1.3", "9.2.2", "9.1.2", "8.7"} <= set(ids), ids[-3:])
ok("every clause names known kinds of evidence and existing Baseline controls",
   all(c["kinds"] and set(c["kinds"]) <= set(CAT["kinds"]) and set(c["baseline"]) <= crosswalk_ids
       for st in CAT["standards"].values() for c in st["clauses"]))
ok("the catalog says where its ISO 9001 numbers come from, and to confirm them",
   "qualityfieldguides.com" in s9["numbers_source"] and "qlause.app" in s9["numbers_source"]
   and "licensed copy" in s9["numbers_source"])
ok("leadership, policy, competence, customer satisfaction, internal audit and management review need a person",
   all(c["needs_a_person"] for c in s9["clauses"] if c["id"] in
       {"5.1.1", "5.1.2", "5.2.1", "7.2", "9.1.2", "9.2.1", "9.2.2", "9.3.1", "9.3.2", "9.3.3"}))


# --- a fixture repository with committed records ---------------------------------------------------
def fixture():
    d = tempfile.mkdtemp(prefix="bl-gate23-")
    subprocess.run(["git", "init", "-q", d], check=True)
    os.makedirs(os.path.join(d, "qms"))
    for n in ("policy", "objectives", "review", "audit", "capa", "scope", "supplier"):
        open(os.path.join(d, "qms", n + ".md"), "w").write(f"# {n}\n")
    open(os.path.join(d, "qms", "uncommitted.md"), "w").write("not committed\n")
    subprocess.run(["git", "-C", d, "add", "qms/policy.md", "qms/objectives.md", "qms/review.md", "qms/audit.md",
                    "qms/capa.md", "qms/scope.md", "qms/supplier.md"], check=True)
    subprocess.run(["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "x"],
                   check=True)
    return d


REPO = fixture()


def item(i, kind, loc, systems=("quality",), **kw):
    d = {"id": i, "kind": kind, "title": i, "systems": list(systems), "location": loc, "owner_role": ROLE,
         "approved_by": dict(H), "approved_on": TODAY, "review_months": 12}
    if kind in A.RECORD_KINDS:
        d["latest_record_on"] = TODAY
    d.update(kw)
    return d


def rows(reg, artifact=None, standard="iso_9001", mod=None, target=REPO):
    m = mod or A
    return {c["clause"]: c for c in m.clause_rows(artifact or ART, standard, reg, target)}


GOOD = {"items": [item("P", "policy", "qms/policy.md"), item("O", "objectives", "qms/objectives.md",
                                                             systems=("quality", "security")),
                  item("R", "management-review", "qms/review.md"),
                  item("S", "scope", "https://docs.example.org/qms/scope"),
                  item("A", "internal-audit", "qms/audit.md", auditor_independent=True)],
        "judgments": {"iso_9001": {"5.2.1": {"answer": "yes", "by_role": ROLE, "by_kind": "human", "on": TODAY},
                                   "9.2.1": {"answer": "yes", "by_role": ROLE, "by_kind": "human", "on": TODAY},
                                   "9.2.2": {"answer": "yes", "by_role": ROLE, "by_kind": "human", "on": TODAY},
                                   "9.3.1": {"answer": "no", "by_role": ROLE, "by_kind": "human", "on": TODAY}},
                      "iso_27001": {"6.2": {"answer": "yes", "by_role": ROLE, "by_kind": "human", "on": TODAY}}},
        "not_applicable": {"iso_9001": {"8.5.4": {"reason": "A hosted service has no physical outputs to preserve.",
                                                  "by_role": ROLE}}}}
r = rows(GOOD)
ok("a current, committed, person-approved item meets a clause that needs no judgment", r["6.2"]["result"] == "Met",
   r["6.2"])
ok("an https location counts as listed, and the output says Baseline did not open it",
   r["4.3"]["result"] == "Met" and "not opened" in r["4.3"]["checked_how"])
ok("a clause only a person can judge is Met with a person's current yes", r["5.2.1"]["result"] == "Met")
ok("...is Partial with a person's no", r["9.3.1"]["result"] == "Partial" and "judged" in r["9.3.1"]["gap"])
ok("...and Needs a person with no judgment", r["9.3.2"]["result"] == "Needs a person")
ok("a clause with nothing listed is Missing, with its gap", r["8.7"]["result"] == "Missing" and r["8.7"]["gap"])
ok("an allowed exclusion with the accountable person's reason is Not applicable", r["8.5.4"]["result"] == "Not applicable")
ok("every clause has one of the five results and every result but Met names a gap",
   all(c["result"] in ("Met", "Partial", "Missing", "Needs a person", "Not applicable") for c in r.values())
   and all(c["gap"] for c in r.values() if c["result"] != "Met"))
both = {c["clause"]: c for c in A.clause_rows(ART, "iso_27001", GOOD, REPO)}
ok("one item serving two management systems answers both standards without being entered twice",
   r["6.2"]["result"] == "Met" and both["6.2"]["result"] == "Met")
ok("a person's judgment for one standard does not count for another", r["6.2"]["judged_by_person"] == "")


def variant(**changes):
    reg = json.loads(json.dumps(GOOD))
    for k, v in changes.items():
        it = next(x for x in reg["items"] if x["id"] == "O")
        if v is None:
            it.pop(k, None)
        else:
            it[k] = v
    return rows(reg)["6.2"]


for label, ch in (("an approval older than its review period", {"approved_on": "2020-01-01"}),
                  ("an approval dated in the future", {"approved_on": "2999-01-01"}),
                  ("a file that is not committed", {"location": "qms/uncommitted.md"}),
                  ("a plain-http address", {"location": "http://docs.example.org/x"}),
                  ("an approval by an AI agent", {"approved_by": {"kind": "ai", "role": ROLE}}),
                  ("an owner who is not one of the system's roles", {"owner_role": "someone"}),
                  ("an unknown kind", {"kind": "vibes"}),
                  ("no approval date", {"approved_on": None})):
    v = variant(**ch)
    ok(f"{label} is not Met, and the gap says why", v["result"] != "Met" and v["gap"], v)
sec_only = {"items": [item("SP", "policy", "qms/policy.md", systems=("security",))], "judgments": {}, "not_applicable": {}}
v = rows(sec_only)["5.2.1"]
ok("a security policy never answers the quality policy clause", v["result"] == "Missing" and "SP" in v["gap"], v)
rec = json.loads(json.dumps(GOOD))
rec["items"].append(item("C", "corrective-actions", "qms/capa.md", latest_record_on="2019-01-01"))
ok("a record whose latest entry is older than its review period is not Met",
   rows(rec)["10.2"]["result"] == "Partial")
dep = json.loads(json.dumps(GOOD))
dep["items"].append(item("AU", "internal-audit", "qms/audit.md", auditor_independent=False))
ok("an internal audit by someone not independent of the work is not Met", rows(dep)["9.2.2"]["result"] == "Partial")
na = json.loads(json.dumps(GOOD))
na["not_applicable"]["iso_9001"] = {"8.5.4": {"reason": "short", "by_role": ROLE},
                                    "9.3.2": {"reason": "Management review does not apply to us at all.", "by_role": ROLE}}
nr = rows(na)
ok("an exclusion without a real reason is ignored and said so", nr["8.5.4"]["result"] == "Missing"
   and "ignored" in nr["8.5.4"]["gap"])
ok("a clause the standard does not let you exclude is never Not applicable",
   nr["9.3.2"]["result"] != "Not applicable" and "cannot be excluded" in nr["9.3.2"]["gap"])
jdg_ai = json.loads(json.dumps(GOOD))
jdg_ai["judgments"]["iso_9001"]["5.2.1"] = {"answer": "yes", "by_role": ROLE, "by_kind": "ai", "on": TODAY}
ok("an AI agent's judgment does not meet a clause that needs a person", rows(jdg_ai)["5.2.1"]["result"] == "Needs a person")
jdg = json.loads(json.dumps(GOOD))
jdg["judgments"]["iso_9001"]["5.2.1"] = {"answer": "yes", "by_role": ROLE, "by_kind": "human", "on": "2020-01-01"}
ok("nor does a judgment more than twelve months old", rows(jdg)["5.2.1"]["result"] == "Needs a person")

# Baseline's security tests lower a quality result but never raise one
failing = json.loads(json.dumps(ART))
for c in failing["controls"]:
    if c["id"] == "BL-CM-02":
        c["status_detail"] = "exception"
chg = json.loads(json.dumps(GOOD))
chg["items"].append(item("CH", "change-records", "qms/review.md"))
ok("a failing Baseline control lowers a quality clause to Partial", rows(chg, failing)["8.5.6"]["result"] == "Partial")
passing = json.loads(json.dumps(ART))
for c in passing["controls"]:
    if c["id"] == "BL-CM-02":
        c["status_detail"] = "satisfied"
ok("a passing Baseline control alone does not meet a quality clause", rows(GOOD, passing)["8.5.6"]["result"] == "Missing")

# a broken register fails closed with its problems said
for bad in ([], {"items": "x"}, "not json"):
    p = os.path.join(tempfile.mkdtemp(prefix="bl-gate23-"), "r.json")
    open(p, "w").write(bad if isinstance(bad, str) else json.dumps(bad))
    reg, probs = A.load_register(p)
    ok(f"a broken register ({str(bad)[:12]}) is reported and gives no evidence", probs and reg["items"] == [])

# --- the written output ---------------------------------------------------------------------------
out = tempfile.mkdtemp(prefix="bl-gate23-out-")
regp = os.path.join(out, "reg.json")
json.dump(GOOD, open(regp, "w"))
names = A.write(ART, "iso_9001", out, regp, REPO)
md = open(os.path.join(out, "iso_9001-evidence-map.md"), encoding="utf-8").read()
ok("the evidence map is Markdown and a workbook", names == ["iso_9001-evidence-map.md", "iso_9001-evidence-map.xlsx"])
ok("its first page states the edition and number source, scope, record, limits and independence",
   all(k in md for k in ("**Edition:** ISO 9001:2026", "**System and scope:**", "**Record:**", "**Limits:**",
                         "**Independence:**")) and "licensed copy" in md)
table = [ln for ln in md.splitlines() if re.match(r"\| \d+\.\d", ln)]
ok("every clause appears in the map once, none left out", [ln.split(" | ")[0][2:] for ln in table] == ids)
with zipfile.ZipFile(os.path.join(out, "iso_9001-evidence-map.xlsx")) as z:
    sheets = " ".join(z.read(n).decode() for n in z.namelist() if n.startswith("xl/worksheets/"))
ok("Baseline's own wording never says compliant or certified",
   not re.search(r"\bcompliant\b|\bcertified\b", (md + sheets).lower()))
one = json.loads(json.dumps(ART))
one["subject"]["roles"] = one["subject"]["roles"][:1]
ok("one accountable role is said, with a call for an outside reviewer",
   "outside reviewer" in A.independence_note(one, GOOD))
ok("no independent internal audit is said", "independent" in A.independence_note(ART, {"items": []}))
out2 = tempfile.mkdtemp(prefix="bl-gate23-out-")
A.write(ART, "iso_9001", out2, regp, REPO)
ok("the workbook is the same bytes from the same record and register",
   open(os.path.join(out, "iso_9001-evidence-map.xlsx"), "rb").read()
   == open(os.path.join(out2, "iso_9001-evidence-map.xlsx"), "rb").read())

# --- end to end through the validator -------------------------------------------------------------
os.makedirs(os.path.join(REPO, "evidence"), exist_ok=True)
json.dump(GOOD, open(os.path.join(REPO, "evidence", "management-system.json"), "w"))
eo = os.path.join(tempfile.mkdtemp(prefix="bl-gate23-e2e-"), "out")
os.makedirs(eo)
r = subprocess.run([sys.executable, os.path.join(HOME, "tools", "baseline-validate.py"), "--target", REPO,
                    "--no-previous", "--fail-on", "never", "--out", os.path.join(eo, "a.json"),
                    "--report", os.path.join(eo, "r.md"), "--auditor-output", "iso_9001"],
                   capture_output=True, text=True, timeout=600)
ok("the validator writes the ISO 9001 evidence map from the target's register",
   r.returncode == 0 and os.path.exists(os.path.join(eo, "iso_9001-evidence-map.md"))
   and "iso_9001" in open(os.path.join(eo, "r.md")).read(), r.stderr[-400:])

# --- the checks are load-bearing -------------------------------------------------------------------
SRC = open(os.path.join(HOME, "tools", "auditor_outputs.py"), encoding="utf-8").read()


def broken(mod) -> bool:
    """True if the engine at mod gets any of the core rules wrong."""
    try:
        r = rows(GOOD, mod=mod)
        sec = {c["clause"]: c for c in mod.clause_rows(ART, "iso_9001", sec_only, REPO)}
        stale = json.loads(json.dumps(GOOD))
        stale["items"][1]["approved_on"] = "2020-01-01"
        aiap = json.loads(json.dumps(GOOD))
        aiap["items"][1]["approved_by"] = {"kind": "ai", "role": ROLE}
        return (r["9.3.2"]["result"] != "Needs a person" or sec["5.2.1"]["result"] != "Missing"
                or rows(stale, mod=mod)["6.2"]["result"] == "Met" or rows(aiap, mod=mod)["6.2"]["result"] == "Met"
                or rows(dep, mod=mod)["9.2.2"]["result"] == "Met"
                or rows(na, mod=mod)["9.3.2"]["result"] == "Not applicable"
                or rows(GOOD, passing, mod=mod)["8.5.6"]["result"] != "Missing"
                or rows(chg, failing, mod=mod)["8.5.6"]["result"] != "Partial"
                or rows(jdg, mod=mod)["5.2.1"]["result"] != "Needs a person"
                or rows(jdg_ai, mod=mod)["5.2.1"]["result"] != "Needs a person")
    except Exception:
        return True


MUTATIONS = [
    ("a clause needing a person is Met without one", '            if c["needs_a_person"] and result == "Met":',
     '            if False:'),
    ("an item counts for every management system", '                 and system in (it.get("systems") or [])]\n        other',
     '                 ]\n        other'),
    ("old approvals still count", '        elif _months_ago(on, today) > months:', '        elif False:'),
    ("an AI agent's approval counts", '    if not isinstance(ap, dict) or ap.get("kind") != "human":',
     '    if not isinstance(ap, dict):'),
    ("a non-independent audit counts",
     '    if item.get("kind") == "internal-audit" and item.get("auditor_independent") is not True:',
     '    if False:'),
    ("any clause can be excluded", '        elif isinstance(na, dict) and c.get("may_be_excluded") and',
     '        elif isinstance(na, dict) and'),
    ("Baseline's tests can meet a quality clause alone", '            if not items:\n                result = "Missing"',
     '            if not items and not present:\n                result = "Missing"'),
    ("failing tests do not lower a quality clause", '            if lowered and result == "Met":', '            if False:'),
    ("an AI agent's judgment counts", '    if j.get("by_kind") != "human":', '    if False:'),
    ("old judgments count", '    if _months_ago(on, today) > 12:\n        return "", f"the judgment',
     '    if False:\n        return "", f"the judgment'),
]
caught = 0
for what, old, new in MUTATIONS:
    if SRC.count(old) != 1:
        problems.append(f"mutation '{what}': its target is not in auditor_outputs.py exactly once")
        continue
    d = tempfile.mkdtemp(prefix="bl-gate23-mut-")
    os.makedirs(os.path.join(d, "tools"))
    shutil.copytree(os.path.join(HOME, "catalog"), os.path.join(d, "catalog"))
    path = os.path.join(d, "tools", "auditor_outputs.py")
    open(path, "w", encoding="utf-8").write(SRC.replace(old, new))
    if broken(load(path)):
        caught += 1
    else:
        problems.append(f"mutation '{what}' went unnoticed")
ok("the unmutated engine holds every rule", not broken(A))
shutil.rmtree(REPO, ignore_errors=True)

if problems:
    for p in problems:
        print(f"  FAIL {p}")
    sys.exit(1)
print(f"  ok   {count} cases: the register counts an item only for the systems it serves, checks only what "
      f"software can, never meets a person's clause without a person, excludes only what the standard allows "
      f"with a reason, and the ISO 9001 map lists every clause; {caught} of {len(MUTATIONS)} mutations caught")
