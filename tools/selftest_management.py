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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selftest_clock  # noqa: E402

selftest_clock.steady_day()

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
        "not_applicable": {"iso_9001": {"8.3.1": {"reason": "We design nothing ourselves; we resell a finished service.",
                                                  "by_role": ROLE, "by_kind": "human", "on": TODAY}}}}
r = rows(GOOD)
ok("a current, committed, person-approved item meets a clause that needs no judgment", r["6.2"]["result"] == "Met",
   r["6.2"])
ok("an https location counts as listed, and the output says Baseline did not open it",
   r["4.3"]["result"] == "Met" and "not opened" in r["4.3"]["checked_how"])
ok("a clause only a person can judge is Met with a person's current yes", r["5.2.1"]["result"] == "Met")
ok("...is Partial with a person's no", r["9.3.1"]["result"] == "Partial" and "judged" in r["9.3.1"]["gap"])
ok("...and Needs a person with no judgment", r["9.3.2"]["result"] == "Needs a person")
ok("a clause with nothing listed is Missing, with its gap", r["8.7"]["result"] == "Missing" and r["8.7"]["gap"])
ok("an allowed exclusion with the accountable person's reason is Not applicable", r["8.3.1"]["result"] == "Not applicable")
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
rec["items"].append(item("M", "monitoring", "qms/capa.md", latest_record_on="2019-01-01"))
ok("a record whose latest entry is older than its review period is not Met", rows(rec)["9.1.1"]["result"] == "Partial")
fresh = json.loads(json.dumps(GOOD))
fresh["items"].append(item("M", "monitoring", "qms/capa.md"))
ok("...while a current one is", rows(fresh)["9.1.1"]["result"] == "Met")

# duplicate ids: the bad twin must not hide behind the good one
dup = json.loads(json.dumps(GOOD))
dup["items"] = [item("X", "objectives", "qms/objectives.md", approved_on="2001-01-01"), item("X", "policy", "qms/policy.md")]
ok("a bad item cannot hide behind a good one with the same id", rows(dup)["6.2"]["result"] != "Met")
dup2 = json.loads(json.dumps(GOOD))
dup2["items"] = [item("X", "objectives", "qms/objectives.md"), item("X", "policy", "qms/policy.md")]
ok("two items sharing an id do not count at all", rows(dup2)["6.2"]["result"] != "Met")
# shapes that must not crash
for label, bad in (("an id that is a list", {"id": ["x"], "kind": "policy"}),
                   ("a kind that is a dict", {"id": "k", "kind": {"a": 1}}),
                   ("an owner that is a list", dict(item("o", "objectives", "qms/objectives.md"), owner_role=["x"])),
                   ("an approver role that is a list", dict(item("a", "objectives", "qms/objectives.md"),
                                                            approved_by={"kind": "human", "role": ["x"]})),
                   ("a date that does not exist", dict(item("d", "objectives", "qms/objectives.md"),
                                                       approved_on="2026-02-30")),
                   ("systems as a string", dict(item("s", "objectives", "qms/objectives.md"), systems="unquality-x")),
                   ("systems holding a number", dict(item("n", "objectives", "qms/objectives.md"),
                                                     systems=["quality", 1]))):
    try:
        res = rows({"items": [bad], "judgments": {}, "not_applicable": {}})
        ok(f"{label} is handled without a crash and does not count", res["6.2"]["result"] != "Met")
    except Exception as exc:
        ok(f"{label} is handled without a crash and does not count", False, repr(exc))
for label, url in (("a host with no dot", "https://x"), ("a lone dot", "https://."), ("userinfo", "https://u:p@h.org/x"),
                   ("whitespace and markup", "https://a. b/<script>"), ("an at sign", "https://@h.org")):
    v = variant(location=url)
    ok(f"an address with {label} is not Met", v["result"] != "Met", v)
staged_repo = fixture()
open(os.path.join(staged_repo, "qms", "staged.md"), "w").write("staged\n")
subprocess.run(["git", "-C", staged_repo, "add", "qms/staged.md"], check=True)
sv = json.loads(json.dumps(GOOD))
next(x for x in sv["items"] if x["id"] == "O")["location"] = "qms/staged.md"
ok("a file only staged, not committed, does not count", rows(sv, target=staged_repo)["6.2"]["result"] != "Met")
shutil.rmtree(staged_repo, ignore_errors=True)
nodate = json.loads(json.dumps(ART))
nodate["run"]["finished"] = ""
try:
    rows(GOOD, nodate)
    ok("a record with no run date is refused, not judged against the far future", False)
except ValueError:
    ok("a record with no run date is refused, not judged against the far future", True)
leap = json.loads(json.dumps(ART))
leap["run"]["finished"] = "2028-03-01T00:00:00+00:00"
lp = json.loads(json.dumps(GOOD))
for x in lp["items"]:
    x["approved_on"] = "2027-03-01"
ok("an approval exactly twelve calendar months old is still current, leap year or not",
   rows(lp, leap)["6.2"]["result"] == "Met")
# ISO 27001 uses the register for clauses no control tests, and never when a named control is missing
r27 = {c["clause"]: c for c in A.clause_rows(ART, "iso_27001", GOOD, REPO)}
ok("ISO 27001 counts a security item for a clause no Baseline control tests", r27["6.2"]["result"] == "Met")
gone = json.loads(json.dumps(ART))
gone["controls"] = [c for c in gone["controls"] if c["id"] != "BL-PL-04"]
ip = json.loads(json.dumps(GOOD))
ip["items"].append(item("IP", "interested-parties", "qms/scope.md", systems=("security",)))
ok("an ISO 27001 clause whose Baseline control is missing stays Missing, whatever the register says",
   {c["clause"]: c for c in A.clause_rows(gone, "iso_27001", ip, REPO)}["4.2"]["result"] == "Missing")
# A clause a Baseline control answers still carries the register's problems with its documents
art_sat = json.loads(json.dumps(ART))
for _c in art_sat["controls"]:
    if _c["id"] == "BL-PL-03":
        _c["status_detail"] = "satisfied"
sc_ok = json.loads(json.dumps(GOOD))
sc_ok["items"].append(item("SC", "scope", "qms/scope.md", systems=("security",)))
sc_stale = json.loads(json.dumps(sc_ok))
sc_stale["items"][-1]["approved_on"] = "2020-01-01"
_ok43, _st43 = rows(sc_ok, art_sat, "iso_27001")["4.3"], rows(sc_stale, art_sat, "iso_27001")["4.3"]
ok("an ISO 27001 clause its control answers is not Met while the register's document for it is stale",
   _ok43["result"] == "Met" and _st43["result"] == "Partial" and "SC:" in _st43["gap"], f"{_ok43['result']} / {_st43}")
_none43 = rows({"items": []}, art_sat, "iso_27001")["4.3"]
ok("an ISO 27001 clause its control answers is not Met with no document for it in the register",
   _none43["result"] == "Partial" and "no document for it" in _none43["gap"], str(_none43))
dep = json.loads(json.dumps(GOOD))
dep["items"].append(item("AU", "internal-audit", "qms/audit.md", auditor_independent=False))
ok("an internal audit by someone not independent of the work is not Met", rows(dep)["9.2.2"]["result"] == "Partial")
na = json.loads(json.dumps(GOOD))
P = {"by_role": ROLE, "by_kind": "human", "on": TODAY}
na["not_applicable"]["iso_9001"] = {"8.3.1": {"reason": "short", **P},
                                    "8.3.2": {"reason": ["a"] * 30, **P},
                                    "8.3.3": {"reason": "We design nothing ourselves; we resell a finished service.",
                                              "by_role": ROLE, "by_kind": "ai", "on": TODAY},
                                    "8.3.4": {"reason": "We design nothing ourselves; we resell a finished service.",
                                              "by_role": "someone", "by_kind": "human", "on": TODAY},
                                    "8.5.4": {"reason": "A hosted service has no physical outputs to preserve.", **P},
                                    "9.3.2": {"reason": "Management review does not apply to us at all.", **P}}
nr = rows(na)
ok("an exclusion without a real reason is ignored and said so", nr["8.3.1"]["result"] == "Missing"
   and "ignored" in nr["8.3.1"]["gap"] and nr["8.3.2"]["result"] == "Missing")
ok("an exclusion recorded as an AI agent's, or by someone who is not a role, is ignored",
   nr["8.3.3"]["result"] == "Missing" and nr["8.3.4"]["result"] == "Missing")
ok("preservation applies to any service, so it cannot be excluded", nr["8.5.4"]["result"] != "Not applicable")
ok("a clause the standard does not let you exclude is never Not applicable",
   nr["9.3.2"]["result"] != "Not applicable" and "cannot be excluded" in nr["9.3.2"]["gap"])
jdg_ai = json.loads(json.dumps(GOOD))
jdg_ai["judgments"]["iso_9001"]["5.2.1"] = {"answer": "yes", "by_role": ROLE, "by_kind": "ai", "on": TODAY}
ok("an AI agent's judgment does not meet a clause that needs a person", rows(jdg_ai)["5.2.1"]["result"] == "Needs a person")
jdg_role = json.loads(json.dumps(GOOD))
jdg_role["judgments"]["iso_9001"]["5.2.1"] = {"answer": "yes", "by_role": "someone", "by_kind": "human", "on": TODAY}
ok("nor does a judgment by someone who is not one of the system's roles",
   rows(jdg_role)["5.2.1"]["result"] == "Needs a person")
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
waiting = json.loads(json.dumps(ART))
for c in waiting["controls"]:
    if c["id"] == "BL-CM-02":
        c["status_detail"] = "awaiting-attestation"
ok("a related control still awaiting its answer lowers a quality clause", rows(chg, waiting)["8.5.6"]["result"] == "Partial")

# a broken register fails closed with its problems said
for bad in ([], {"items": "x"}, "not json", {"judgments": {"iso_9001": []}}, {"not_applicable": []},
            {"items": [1, "x"]}):
    p = os.path.join(tempfile.mkdtemp(prefix="bl-gate23-"), "r.json")
    open(p, "w").write(bad if isinstance(bad, str) else json.dumps(bad))
    reg, probs = A.load_register(p)
    ok(f"a broken register ({str(bad)[:20]}) is reported and gives no evidence", probs and reg["items"] == [])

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
uo = tempfile.mkdtemp(prefix="bl-gate23-out-")
A.write(ART, "iso_9001", uo, os.path.join(REPO, "evidence", "management-system.json"), REPO)
umd = open(os.path.join(uo, "iso_9001-evidence-map.md")).read()
ok("an uncommitted register is said, and nothing in it is Met",
   "not committed" in umd and "| Met |" not in umd)
json.dump({"subject": "fixture", "boundary": "A fixture repository for gate 23's end-to-end case.",
           "roles": [{"id": ROLE, "title": "Owner"}]}, open(os.path.join(REPO, "baseline-scope.json"), "w"))
subprocess.run(["git", "-C", REPO, "add", "evidence/management-system.json", "baseline-scope.json"], check=True)
subprocess.run(["git", "-C", REPO, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "reg"],
               check=True)
eo = os.path.join(tempfile.mkdtemp(prefix="bl-gate23-e2e-"), "out")
os.makedirs(eo)
r = subprocess.run([sys.executable, os.path.join(HOME, "tools", "baseline-validate.py"), "--target", REPO,
                    "--no-previous", "--fail-on", "never", "--out", os.path.join(eo, "a.json"),
                    "--report", os.path.join(eo, "r.md"), "--auditor-output", "iso_9001"],
                   capture_output=True, text=True, timeout=600)
ok("the validator writes the ISO 9001 evidence map from the target's register",
   r.returncode == 0 and os.path.exists(os.path.join(eo, "iso_9001-evidence-map.md"))
   and "iso_9001" in open(os.path.join(eo, "r.md")).read() and "| Met |" in open(
       os.path.join(eo, "iso_9001-evidence-map.md")).read(), r.stderr[-400:])
# the register must be committed in the target and unchanged since
regpath = os.path.join(REPO, "evidence", "management-system.json")
ok("a committed, unchanged register counts", A.register_not_committed(regpath, REPO) == "")
edited = json.loads(json.dumps(GOOD))
edited["items"].append(item("Z", "monitoring", "qms/capa.md"))
open(regpath, "w").write(json.dumps(edited))
ok("a committed register edited since is not committed as it stands",
   "changes since" in A.register_not_committed(regpath, REPO))
eo2 = tempfile.mkdtemp(prefix="bl-gate23-out-")
A.write(ART, "iso_9001", eo2, regpath, REPO)
ok("...and nothing in it is Met", "| Met |" not in open(os.path.join(eo2, "iso_9001-evidence-map.md")).read())
subprocess.run(["git", "-C", REPO, "checkout", "-q", "--", "evidence/management-system.json"], check=True)
outside = os.path.join(tempfile.mkdtemp(prefix="bl-gate23-"), "outside.json")
json.dump(GOOD, open(outside, "w"))
ok("a register outside the repository does not count", "outside" in A.register_not_committed(outside, REPO))
link = os.path.join(REPO, "evidence", "link.json")
os.symlink(outside, link)
ok("...nor does a link inside it that points outside", "outside" in A.register_not_committed(link, REPO))
os.unlink(link)
nogit = tempfile.mkdtemp(prefix="bl-gate23-nogit-")
ng = os.path.join(nogit, "r.json")
json.dump(GOOD, open(ng, "w"))
ok("...nor does a register in a folder that is not a repository", A.register_not_committed(ng, nogit) != "")
ok("...nor one given with no repository at all", A.register_not_committed(ng, None) != "")
dots = os.path.join(REPO, "..x.json")
json.dump(GOOD, open(dots, "w"))
subprocess.run(["git", "-C", REPO, "add", "..x.json"], check=True)
subprocess.run(["git", "-C", REPO, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "d"],
               check=True)
ok("a committed file whose name starts with two dots is inside the repository",
   A.register_not_committed(dots, REPO) == "")
bp = os.path.join(tempfile.mkdtemp(prefix="bl-gate23-"), "bad.json")
json.dump({"items": [{"id": ["x"], "kind": "policy"}], "judgments": {"iso_9001": []}}, open(bp, "w"))
r = subprocess.run([sys.executable, os.path.join(HOME, "tools", "baseline-validate.py"), "--target", REPO,
                    "--no-previous", "--fail-on", "never", "--out", os.path.join(eo, "b.json"),
                    "--report", os.path.join(eo, "b.md"), "--auditor-output", "iso_9001", "--auditor-output",
                    "iso_27001", "--management-register", bp], capture_output=True, text=True, timeout=600)
ok("a malformed register does not stop the validator, and both outputs are still written",
   r.returncode == 0 and "Traceback" not in r.stderr and all(os.path.exists(os.path.join(eo, n)) for n in (
       "iso_9001-evidence-map.md", "iso_27001-statement-of-applicability.md")), r.stderr[-400:])

# --- the checks are load-bearing -------------------------------------------------------------------
SRC = open(os.path.join(HOME, "tools", "auditor_outputs.py"), encoding="utf-8").read()


staged_saved = fixture()
open(os.path.join(staged_saved, "qms", "staged.md"), "w").write("staged\n")
subprocess.run(["git", "-C", staged_saved, "add", "qms/staged.md"], check=True)
sv_saved = sv


def edited_register_counts(mod) -> bool:
    """Edit the committed register in the working tree; True if mod still treats it as committed."""
    p = os.path.join(REPO, "evidence", "management-system.json")
    before = open(p).read()
    open(p, "w").write(before + " ")
    try:
        return mod.register_not_committed(p, REPO) == ""
    finally:
        open(p, "w").write(before)


def variant_with(mod, **changes):
    reg = json.loads(json.dumps(GOOD))
    it = next(x for x in reg["items"] if x["id"] == "O")
    it.update(changes)
    return rows(reg, mod=mod)["6.2"]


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
                or rows(sc_stale, art_sat, "iso_27001", mod=mod)["4.3"]["result"] == "Met"
                or rows({"items": []}, art_sat, "iso_27001", mod=mod)["4.3"]["result"] == "Met"
                or rows(na, mod=mod)["9.3.2"]["result"] == "Not applicable"
                or rows(GOOD, passing, mod=mod)["8.5.6"]["result"] != "Missing"
                or rows(chg, failing, mod=mod)["8.5.6"]["result"] != "Partial"
                or rows(chg, waiting, mod=mod)["8.5.6"]["result"] != "Partial"
                or rows(na, mod=mod)["8.3.1"]["result"] == "Not applicable"
                or edited_register_counts(mod)
                or rows(jdg, mod=mod)["5.2.1"]["result"] != "Needs a person"
                or rows(jdg_ai, mod=mod)["5.2.1"]["result"] != "Needs a person"
                or rows(jdg_role, mod=mod)["5.2.1"]["result"] != "Needs a person"
                or rows(rec, mod=mod)["9.1.1"]["result"] == "Met"
                or rows(dup, mod=mod)["6.2"]["result"] == "Met" or rows(dup2, mod=mod)["6.2"]["result"] == "Met"
                or any(rows(na, mod=mod)[k]["result"] == "Not applicable" for k in ("8.3.3", "8.3.4", "8.3.2"))
                or variant_with(mod, location="https://a. b/<script>")["result"] == "Met"
                or rows(sv_saved, target=staged_saved, mod=mod)["6.2"]["result"] == "Met"
                or {c["clause"]: c for c in mod.clause_rows(gone, "iso_27001", ip, REPO)}["4.2"]["result"] != "Missing")
    except Exception:
        return True


MUTATIONS = [
    ("a clause a control answers needs no document", '            if not mine and c["kinds"]:', '            if False:'),
    ("a clause a control answers ignores the register", '            if register_gaps:\n                gaps += register_gaps',
     '            if False:\n                gaps += register_gaps'),
    ("a clause needing a person is Met without one", '                if c["needs_a_person"] and result == "Met":',
     '                if False:'),
    ("an item counts for every management system",
     '        serves = lambda it: isinstance(it.get("systems"), list) and system in it["systems"]',
     '        serves = lambda it: True'),
    ("old approvals still count", '        elif _plus_months(d, months) < today:', '        elif False:'),
    ("an AI agent's approval counts", '    if not isinstance(ap, dict) or ap.get("kind") != "human":',
     '    if not isinstance(ap, dict):'),
    ("a non-independent audit counts",
     '    if kind == "internal-audit" and item.get("auditor_independent") is not True:', '    if False:'),
    ("any clause can be excluded", '                if not c.get("may_be_excluded"):\n                    na_why =',
     '                if False:\n                    na_why ='),
    ("Baseline's tests can meet a quality clause alone", '                if not mine:\n                    result = "Missing"',
     '                if not mine and not present:\n                    result = "Missing"'),
    ("failing tests do not lower a quality clause", '                if lowered and result == "Met":', '                if False:'),
    ("an AI agent's judgment counts", '    if entry.get("by_kind") != "human":', '    if False:'),
    ("old judgments count", '    if _plus_months(d, 12) < today:', '    if False:'),
    ("anyone's judgment or exclusion counts", '    if _str(entry.get("by_role")) not in roles:', '    if False:'),
    ("latest records are not checked", '        if field == "latest_record_on" and kind not in RECORD_KINDS:',
     '        if field == "latest_record_on":'),
    ("duplicate ids are not caught", '        elif ids.count(i) > 1:', '        elif False:'),
    ("any https string counts", '        if _https(loc):', '        if True:'),
    ("staged files count", '["git", "-C", target, "ls-tree", "-r", "-z", "--name-only", "HEAD"]',
     '["git", "-C", target, "ls-files", "-z", "--with-tree=HEAD"]'),
    ("related controls awaiting an answer do not lower a quality clause",
     '"exception", "partial", "undetermined", "deviation-accepted", "awaiting-attestation")]',
     '"exception", "partial", "undetermined", "deviation-accepted")]'),
    ("any reason is long enough", '                elif not isinstance(na.get("reason"), str) or len(na["reason"].strip()) < 20:',
     '                elif not isinstance(na.get("reason"), str):'),
    ("an edited register counts", '        if fh.read() != head.stdout:', '        if False:'),
    ("the register can stand in for a missing ISO 27001 control", '        if spec.get("controls_answer") and bl:',
     '        if spec.get("controls_answer") and present:'),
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
shutil.rmtree(staged_saved, ignore_errors=True)

if problems:
    for p in problems:
        print(f"  FAIL {p}")
    sys.exit(1)
print(f"  ok   {count} cases: the register counts an item only for the systems it serves, checks only what "
      f"software can, never meets a person's clause without a person, excludes only what the standard allows "
      f"with a reason, and the ISO 9001 map lists every clause; {caught} of {len(MUTATIONS)} mutations caught")
