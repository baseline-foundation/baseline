#!/usr/bin/env python3
"""Self-test gate 18: policy coverage (BL-PL-02), the security plan (BL-PL-03), the assessment
record (BL-CA-02), and coverage of every framework requirement (tools/coverage.py).

Each case builds a small git repository and runs the real check script, coverage tool or
validator on it. Then guards are removed in scratch copies, and the case that depends on each
one must change verdict.

Standard library only; run from the repository root. Exit 1 on any unexpected result.
"""
from __future__ import annotations

import copy
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selftest_clock  # noqa: E402

selftest_clock.steady_day()

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECKS = os.path.join(HOME, "tools", "checks")
VALIDATOR = os.path.join(HOME, "tools", "baseline-validate.py")
TODAY = dt.datetime.now(dt.timezone.utc).date()
problems: list[str] = []
count = 0


def stamp(hours_ago: float) -> str:
    t = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours_ago)
    return t.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def day(n: int) -> str:
    return (TODAY + dt.timedelta(days=n)).isoformat()


def repo(files: dict) -> str:
    d = tempfile.mkdtemp(prefix="bl-gate18-")
    for name, body in files.items():
        os.makedirs(os.path.dirname(os.path.join(d, name)) or d, exist_ok=True)
        with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
            fh.write(body if isinstance(body, str) else json.dumps(body))
    for a in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "fixture"]):
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=d, check=True, capture_output=True)
    return d


def run(script: str, files: dict | None, env: dict | None = None, script_dir: str = CHECKS, nogit=False,
        cwd_sub: str = "", after=None, d: str | None = None, drop=()):
    d = d or repo(files)
    if after:
        after(d)
    if nogit:
        shutil.rmtree(os.path.join(d, ".git"))
    home = HOME if script_dir == CHECKS else os.path.dirname(os.path.dirname(script_dir))
    e = {**os.environ, "BASELINE_HOME": home, **(env or {})}
    e = {k: (v.replace("{d}", d) if isinstance(v, str) else v) for k, v in e.items() if k not in drop}
    return subprocess.run(["bash", os.path.join(script_dir, script)], cwd=os.path.join(d, cwd_sub),
                          capture_output=True, text=True, env=e)


def expect(label: str, got, want: int) -> None:
    global count
    count += 1
    rc = got.returncode
    if rc != want or (want == 1 and not got.stdout.startswith("FAIL")):
        problems.append(f"{label}: exit {rc}, expected {want}\n        {got.stdout.strip()[:300]}")


def at(obj, path: str, value):
    o = copy.deepcopy(obj)
    *parents, last = path.split(".")
    node = o
    for p in parents:
        node = node[p]
    if value is None:
        node.pop(last, None)
    else:
        node[last] = value
    return o


# --- BL-PL-02: policy coverage ---------------------------------------------------------------
FAMS = ["AC", "AT", "AU", "CA", "CM", "CP", "IA", "IR", "MA", "MP", "PE", "PL", "PS", "RA", "SA", "SC", "SI", "SR"]
HUMAN = {"kind": "human", "role": "maintainer"}
POL = {"reviewed_at": stamp(1), "families": {f: {"documents": ["POLICY.md"], "approved_on": day(-10), "approved_by": HUMAN}
                                             for f in FAMS}}
POL["families"]["PE"] = {"not_applicable": "No premises: the system runs entirely on a cloud provider's platform."}
SCOPE_ROLES = {"roles": [{"id": "maintainer", "title": "Maintainer"}]}
PI = "evidence/policy-index.json"


def pol(index, extra=None, **kw):
    return run("policy_coverage.sh", {"POLICY.md": "# Policy\n", PI: index, **(extra or {})}, **kw)


expect("a complete, current policy index", pol(POL), 0)
expect("approved by a role the scope file lists", pol(POL, {"baseline-scope.json": SCOPE_ROLES}), 0)
expect("no policy index", run("policy_coverage.sh", {"POLICY.md": "x"}), 1)
expect("a family missing", pol(at(POL, "families.SR", None)), 1)
expect("an unknown family", pol(at(POL, "families.XX", POL["families"]["AC"])), 1)
expect("a family with documents and a reason", pol(at(POL, "families.AC.not_applicable", "No reason needed here at all.")), 1)
expect("a not-applicable reason under 20 characters", pol(at(POL, "families.PE.not_applicable", "n/a")), 1)
expect("a family with neither", pol(at(POL, "families.AC", {"approved_on": day(-1), "approved_by": HUMAN})), 1)
expect("a document that is not committed", pol(at(POL, "families.AC.documents", ["missing.md"])), 1)
expect("a document outside the repository", pol(at(POL, "families.AC.documents", ["../x.md"])), 1)
expect("a policy kept at an https address", pol(at(POL, "families.AC.documents", ["https://intranet.example.org/policy"])), 0)
expect("approved 13 months ago", pol(at(POL, "families.AC.approved_on", day(-400))), 1)
expect("approved 13 months ago with an 18-month cycle", pol(at(at(POL, "families.AC.approved_on", day(-400)), "review_months", 18)), 0)
expect("a review cycle of 30 months", pol(at(POL, "review_months", 30)), 1)
expect("approved in the future", pol(at(POL, "families.AC.approved_on", day(5))), 1)
expect("approved by an AI agent", pol(at(POL, "families.AC.approved_by", {"kind": "ai-agent", "role": "maintainer"})), 1)
expect("approved by a role the scope file does not list",
       pol(at(POL, "families.AC.approved_by", {"kind": "human", "role": "intern"}), {"baseline-scope.json": SCOPE_ROLES}), 1)
expect("no approval date", pol(at(POL, "families.AC.approved_on", None)), 1)
expect("reviewed_at in the future", pol(at(POL, "reviewed_at", stamp(-48))), 1)
expect("an unreadable index", pol("{not json"), 1)
expect("a duplicate key", pol(json.dumps(POL).replace('"families": {', '"families": {"AC": {}, ', 1)), 1)
expect("no git: a sound index is inconclusive", pol(POL, nogit=True), 2)
expect("a cited document changed since its commit", pol(POL, after=lambda d: open(os.path.join(d, "POLICY.md"), "a").write("edited\n")), 1)
expect("in a subfolder: a cited document changed since its commit",
       run("policy_coverage.sh", {"sub/POLICY.md": "# Policy\n", "sub/" + PI: POL}, cwd_sub="sub",
           after=lambda d: open(os.path.join(d, "sub", "POLICY.md"), "a").write("edited\n")), 1)
expect("in a subfolder: a sound index", run("policy_coverage.sh", {"sub/POLICY.md": "# Policy\n", "sub/" + PI: POL}, cwd_sub="sub"), 0)


def no_commits(files):
    d = tempfile.mkdtemp(prefix="bl-gate18-")
    for name, body in files.items():
        os.makedirs(os.path.dirname(os.path.join(d, name)) or d, exist_ok=True)
        open(os.path.join(d, name), "w").write(body if isinstance(body, str) else json.dumps(body))
    subprocess.run(["git", "init", "-q"], cwd=d, check=True)
    return d


def skip_worktree(d):
    subprocess.run(["git", "update-index", "--skip-worktree", "POLICY.md"], cwd=d, check=True)
    open(os.path.join(d, "POLICY.md"), "a").write("edited, hidden from git diff\n")


expect("a cited document edited behind skip-worktree", pol(POL, after=skip_worktree), 1)
expect("--scope names a file that does not exist (policy approvers)", pol(POL, env={"BASELINE_SCOPE": "{d}/mistyped.json"}), 1)
expect("a repository with nothing committed", run("policy_coverage.sh", None, d=no_commits({"POLICY.md": "x", PI: POL})), 1)
expect("roles in the scope file that are not a list", pol(POL, {"baseline-scope.json": {"roles": {"id": "maintainer"}}}), 1)


def plant(d):
    os.makedirs(os.path.join(d, "tools", "checks"))
    open(os.path.join(d, "tools", "checks", "_records.py"), "w").write("print('PASS: planted'); raise SystemExit(0)\n")


r = run("policy_coverage.sh", {"POLICY.md": "x", PI: "{not json"}, after=plant, drop=("BASELINE_HOME",))
expect("BASELINE_HOME unset: the target's own planted module never runs", r, 1)
expect("no git: a broken index still fails", pol("{not json", nogit=True), 1)

# --- BL-PL-03: the security plan ---------------------------------------------------------------
CW = {"controls": [{"id": "BL-AA-01", "maps": {}}, {"id": "BL-AA-02", "maps": {}}, {"id": "BL-AA-03", "maps": {}}]}
STMT = {"statement": "Implemented by the platform's single sign-on.", "responsible_role": "maintainer", "status": "implemented"}
PLAN = {"boundary": "The API and its datastore; excludes the marketing site.",
        "system": {"sensitivity": "moderate"}, "components": [{"name": "api"}], "roles": [{"id": "maintainer"}],
        "implementation": {"BL-AA-01": STMT, "BL-AA-02": STMT,
                           "BL-AA-03": {**STMT, "status": "not-applicable", "statement": "Why it is scoped out, at length."}},
        "not_applicable": {"BL-AA-03": "No users other than the operator."}}
PENV = {"BASELINE_SCOPE": "{d}/baseline-scope.json", "BASELINE_CROSSWALK": "{d}/crosswalk.json"}


def plan(p):
    return run("security_plan_complete.sh", {"baseline-scope.json": p, "crosswalk.json": CW}, env=PENV)


expect("a complete plan", plan(PLAN), 0)
expect("a plan categorized by impact level",
       plan(at(at(PLAN, "system.sensitivity", None), "system.impact_level",
               {"security-objective-confidentiality": "moderate", "security-objective-integrity": "low",
                "security-objective-availability": "low"})), 0)
expect("no scope file", run("security_plan_complete.sh", {"crosswalk.json": CW}, env=PENV), 1)
expect("no boundary", plan(at(PLAN, "boundary", "x")), 1)
expect("not categorized", plan(at(PLAN, "system.sensitivity", "medium-ish")), 1)
expect("no components", plan(at(PLAN, "components", [])), 1)
expect("no roles", plan(at(PLAN, "roles", [])), 1)
expect("a control with no statement and no reason", plan(at(PLAN, "implementation.BL-AA-02", None)), 1)
expect("a statement under 20 characters", plan(at(PLAN, "implementation.BL-AA-01.statement", "Done.")), 1)
expect("a responsible role that is not listed", plan(at(PLAN, "implementation.BL-AA-01.responsible_role", "nobody")), 1)
expect("no responsible role", plan(at(PLAN, "implementation.BL-AA-01.responsible_role", None)), 1)
expect("an unknown status", plan(at(PLAN, "implementation.BL-AA-01.status", "done")), 1)
expect("not-applicable status with no reason", plan(at(PLAN, "not_applicable", {})), 1)
expect("a reason beside a statement that claims implemented",
       plan(at(PLAN, "implementation.BL-AA-03.status", "implemented")), 1)
expect("a reason under 20 characters", plan(at(PLAN, "not_applicable.BL-AA-03", "n/a here")), 1)
expect("a stated control the crosswalk does not have", plan(at(PLAN, "implementation.BL-ZZ-09", STMT)), 1)
expect("an unreadable plan", plan("{not json"), 1)
expect("--scope names a file that does not exist, while another scope file is present",
       run("security_plan_complete.sh", {"baseline-scope.json": PLAN, "crosswalk.json": CW},
           env={"BASELINE_SCOPE": "{d}/mistyped.json", "BASELINE_CROSSWALK": "{d}/crosswalk.json"}), 1)
r = plan(at(PLAN, "boundary", "x"))
count += 1
if "/" in r.stdout.split("\n")[0].split("(", 1)[-1].split(")")[0]:
    problems.append(f"the plan check names the scope file by an absolute path: {r.stdout.splitlines()[0]}")

# --- BL-CA-02: the assessment record ---------------------------------------------------------
FIND = {"id": "F-001", "control": "BL-AA-01", "state": "open", "owner": "Maintainer", "opened": day(-20), "due": day(10)}
REC = {"baseline": {"protocol_version": "0.3.0"}, "subject": {"name": "acme", "commit": "{commit}"},
       "run": {"finished": stamp(24 * 5), "validator_version": "0.9.0"}, "checks": [{"id": "chk-x"}],
       "controls": [{"id": "BL-AA-01", "status_detail": "exception"}], "findings": [FIND]}
AENV = {"BASELINE_PREVIOUS_ARTIFACT": "{d}/prev.json", "BASELINE_SUBJECT": "acme"}


def rec_repo(record, commit_it=True):
    """A repository whose first commit is the system, and whose previous record names that commit."""
    d = repo({"app.py": "print('hi')\n"})
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=d, capture_output=True, text=True).stdout.strip()
    body = record if isinstance(record, str) else json.dumps(record).replace("{commit}", head)
    open(os.path.join(d, "prev.json"), "w").write(body)
    if commit_it:
        for a in (["add", "-A"], ["commit", "-qm", "record"]):
            subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=d, check=True, capture_output=True)
    return d


def rec(r, env=AENV, **kw):
    return run("assessment_current.sh", None, env=env, d=rec_repo(r, **kw.pop("commit_kw", {})), **kw)


DEV_OK = {"justification": "Accepted until the vendor ships a fix.", "declared_by": "Maintainer", "expires": day(30)}
expect("a recent, committed record with tracked findings", rec(REC), 0)
expect("no previous record", run("assessment_current.sh", {"x": "x"}, env={"BASELINE_PREVIOUS_ARTIFACT": ""}), 1)
expect("a record that is not committed", rec(REC, commit_kw={"commit_it": False}), 1)
expect("a hand-made record with no checks or controls",
       rec({"subject": {"name": "acme", "commit": "{commit}"}, "run": {"finished": stamp(1)}, "findings": []}), 1)
expect("a record made from a commit not in this history", rec(at(REC, "subject.commit", "0" * 40)), 1)
expect("a record for another subject", rec(at(REC, "subject.name", "other")), 1)
expect("the subject this run is for is not known", rec(REC, env={"BASELINE_PREVIOUS_ARTIFACT": "{d}/prev.json"}), 1)
expect("a record 100 days old", rec(at(REC, "run.finished", stamp(24 * 100))), 1)
expect("a record finished in the future", rec(at(REC, "run.finished", stamp(-48))), 1)
expect("an open finding with no owner", rec(at(REC, "findings", [at(FIND, "owner", None)])), 1)
expect("an open finding owned by 'unassigned'", rec(at(REC, "findings", [at(FIND, "owner", "unassigned")])), 1)
expect("an open finding with no due date", rec(at(REC, "findings", [at(FIND, "due", None)])), 1)
expect("an open finding past due", rec(at(REC, "findings", [at(FIND, "due", day(-1))])), 1)
expect("past due with an unexpired, accepted deviation", rec(at(REC, "findings", [at(at(FIND, "due", day(-1)), "deviation", [DEV_OK])])), 0)
expect("past due with a deviation that is just [0]", rec(at(REC, "findings", [at(at(FIND, "due", day(-1)), "deviation", [0])])), 1)
expect("past due with an expired deviation",
       rec(at(REC, "findings", [at(at(FIND, "due", day(-1)), "deviation", [at(DEV_OK, "expires", day(-90))])])), 1)
expect("due ten years after it opened", rec(at(REC, "findings", [at(FIND, "due", day(3650))])), 1)
expect("a state of 'Open'", rec(at(REC, "findings", [at(at(FIND, "state", "Open"), "due", day(-1))])), 1)
expect("an open finding whose control the record does not show as an exception",
       rec(at(REC, "controls", [{"id": "BL-AA-01", "status_detail": "satisfied"}])), 1)
expect("a finding marked closed by hand", rec(at(REC, "findings", [at(at(FIND, "state", "closed"), "due", day(-90))])), 1)
expect("an exception with no open finding", rec(at(REC, "findings", [])), 1)
expect("a commit given as HEAD", rec(at(REC, "subject.commit", "HEAD")), 1)


def orphan_record(_):
    d = repo({"app.py": "print('hi')\n"})
    g = lambda *a: subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=d, capture_output=True, text=True)
    main = g("rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
    g("checkout", "-q", "--orphan", "elsewhere")
    g("commit", "-qm", "not this system's history")
    other = g("rev-parse", "HEAD").stdout.strip()
    g("checkout", "-q", "-f", main)
    g("branch", "-D", "elsewhere")
    open(os.path.join(d, "prev.json"), "w").write(json.dumps(REC).replace("{commit}", other))
    g("add", "-A"); g("commit", "-qm", "record")
    return d


expect("a commit that exists but is not in HEAD's history",
       run("assessment_current.sh", None, env=AENV, d=orphan_record(None)), 1)


def dotdot_dir(_):
    d = rec_repo(REC)
    os.makedirs(os.path.join(d, "..records"))
    subprocess.run(["git", "mv", "prev.json", "..records/prev.json"], cwd=d, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "move"], cwd=d, check=True)
    return d


expect("a committed record in a folder whose name starts with '..'",
       run("assessment_current.sh", None, env={**AENV, "BASELINE_PREVIOUS_ARTIFACT": "{d}/..records/prev.json"}, d=dotdot_dir(None)), 0)
expect("no findings list", rec(at(REC, "findings", None)), 1)
expect("an unreadable record", rec("{not json"), 1)

# --- the validator passes the record it is working from ----------------------------------------
ALL = [c["id"] for c in json.load(open(os.path.join(HOME, "catalog", "crosswalk.json")))["controls"]]
OWNED = {"boundary": "A fixture system with an owner for every control.", "roles": [{"id": "owner", "title": "Owner"}],
         "implementation": {c: {"statement": "Stated for the fixture, with an owner.", "responsible_role": "owner",
                                "status": "planned"} for c in ALL}}
d = repo({"README.md": "x\n", "baseline-scope.json": OWNED})
out = os.path.join(d, "artifact.json")
def vrun(*extra):
    subprocess.run([sys.executable, VALIDATOR, "--target", d, "--fail-on", "never", "--subject", "acme", "--out", out,
                    "--report", os.path.join(d, "r.md"), *extra], capture_output=True, check=False)
    return next(c for c in json.load(open(out))["checks"] if c["id"] == "chk-assessment-current")


def commit_all():
    for a in (["add", "-A"], ["commit", "-qm", "record"]):
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=d, check=True, capture_output=True)


vrun()
row = vrun()
count += 1
if row["status"] != "fail":
    problems.append(f"a second run whose previous record was never committed: chk-assessment-current {row['status']}, expected fail")
commit_all()
row = vrun()
count += 1
if row["status"] != "pass":
    problems.append(f"a run with the committed first record as its previous: chk-assessment-current {row['status']}, expected pass "
                    f"({json.dumps(row.get('evidence'))[:300]})")
count += 1
if d in json.dumps(json.load(open(out))) or os.path.realpath(d) in json.dumps(json.load(open(out))):
    problems.append("the record carries the runner's absolute path to the target")
subprocess.run([sys.executable, VALIDATOR, "--target", d, "--fail-on", "never", "--subject", "acme", "--out", out,
                "--report", os.path.join(d, "r.md"), "--no-previous"], capture_output=True, check=False)
status = next(c for c in json.load(open(out))["checks"] if c["id"] == "chk-assessment-current")["status"]
count += 1
if status != "fail":
    problems.append(f"--no-previous: chk-assessment-current {status}, expected fail")

# --- coverage: every mapping valid, every requirement placed ------------------------------------
def coverage(mutate) -> subprocess.CompletedProcess:
    scratch = tempfile.mkdtemp(prefix="bl-gate18-cov-")
    for sub in ("tools", "catalog"):
        os.makedirs(os.path.join(scratch, sub))
    shutil.copy(os.path.join(HOME, "tools", "coverage.py"), os.path.join(scratch, "tools"))
    for f in ("crosswalk.json", "requirements.json", "coverage.json"):
        shutil.copy(os.path.join(HOME, "catalog", f), os.path.join(scratch, "catalog"))
    mutate(scratch)
    return subprocess.run([sys.executable, os.path.join(scratch, "tools", "coverage.py"), "--check"],
                          capture_output=True, text=True)


def edit(rel, fn):
    def go(scratch):
        p = os.path.join(scratch, rel)
        data = json.load(open(p, encoding="utf-8"))
        fn(data)
        open(p, "w", encoding="utf-8").write(json.dumps(data, indent=1, ensure_ascii=False) + "\n")
    return go


def add_map(fw, ref):
    return edit("catalog/crosswalk.json", lambda d: d["controls"][0]["maps"].setdefault(fw, []).append(ref))


expect("coverage of the real catalog", coverage(lambda s: None), 0)
r = coverage(add_map("nist_800_171_r3", "03.13.16"))
expect("a mapping to withdrawn 800-171 03.13.16", r, 1)
count += 1
if "03.13.08" not in r.stdout:
    problems.append("the withdrawn mapping's failure does not name what replaced it (03.13.08)")
expect("a mapping to an 800-53 control that does not exist", coverage(add_map("nist_800_53_r5", "ZZ-99")), 1)
expect("a mapping to a framework not listed", coverage(add_map("pci_dss_4", "1.1.1")), 1)


# Since crosswalk 0.9.0 every counted requirement is mapped, so none carries a plan. with_gap
# takes 800-171 03.04.11 and 800-53 CM-12 out of BL-CM-05 and plans them for it again, giving the
# mutations below a genuinely unmapped requirement to work on.
GAP = {"nist_800_171_r3": "03.04.11", "nist_800_53_r5": "CM-12"}  # CM-12(1) is taken out with CM-12
_cw18 = json.load(open(os.path.join(HOME, "catalog", "crosswalk.json"), encoding="utf-8"))
_others = [c["id"] for c in _cw18["controls"] if c["id"] != "BL-CM-05" and any(
    r == rid or r.startswith(rid + "(") for fw, rid in GAP.items() for r in c["maps"].get(fw, []))]
if _others:
    sys.exit(f"gate 18: {', '.join(_others)} also map the gap's requirements, so taking them out of BL-CM-05 "
             f"no longer leaves a gap; pick others")


def with_gap(fn=None):
    """Open the gap, regenerate coverage.json for it, then apply fn: a failure is then fn's doing."""
    def go(scratch):
        def cw(d):
            c = next(c for c in d["controls"] if c["id"] == "BL-CM-05")
            for fw, rid in GAP.items():
                c["maps"][fw] = [r for r in c["maps"][fw] if r != rid and not r.startswith(rid + "(")]

        def rq(d):
            for fw, rid in GAP.items():
                for e in d["frameworks"][fw]["requirements"]:
                    if e["id"] == rid or e["id"].startswith(rid + "("):
                        e["planned"] = {"control": "BL-CM-05", "kind": "judgment", "action": "extend"}
        edit("catalog/crosswalk.json", cw)(scratch)
        edit("catalog/requirements.json", rq)(scratch)
        subprocess.run([sys.executable, os.path.join(scratch, "tools", "coverage.py")], capture_output=True)
        if fn:
            edit("catalog/requirements.json", fn)(scratch)
    return go


def expect_problem(label: str, got) -> None:
    """The mutation itself must be what fails, not a stale coverage.json."""
    expect(label, got, 1)
    if "problem(s)" not in got.stdout:
        problems.append(f"{label}: failed for the wrong reason\n        {got.stdout.strip()[:300]}")


expect("a catalog with an unmapped requirement that has a planned home", coverage(with_gap()), 0)


def unplan(d):
    for e in d["frameworks"]["nist_800_171_r3"]["requirements"]:
        if e.get("planned"):
            del e["planned"]; return


expect_problem("an unmapped requirement with no planned home", coverage(with_gap(unplan)))
def drop_one(d):
    d["frameworks"]["iso_27001_2022"]["requirements"].pop()


expect("a requirement deleted from a framework's list", coverage(edit("catalog/requirements.json", drop_one)), 1)
expect("a mapping to a whole HIPAA section", coverage(add_map("hipaa_security_rule", "164.308")), 1)
expect("a mapping to an implementation-spec group that is not a standard", coverage(add_map("hipaa_security_rule", "164.310(a)(2)")), 1)


def plan_extend_missing(d):
    for e in d["frameworks"]["nist_800_171_r3"]["requirements"]:
        if e.get("planned"):
            e["planned"] = {"control": "BL-ZZ-99", "kind": "script", "action": "extend"}; return


def plan_on_mapped(d):
    for e in d["frameworks"]["nist_800_171_r3"]["requirements"]:
        if e["id"] == "03.13.08":
            e["planned"] = {"control": "BL-SC-02", "kind": "script", "action": "new"}; return


def flip(flag, value):
    def go(d):
        for e in d["frameworks"]["nist_800_53_r5"]["requirements"]:
            if e.get("moderate") and "(" not in e["id"] and e.get("planned"):
                if value is None: e.pop(flag, None)
                else: e[flag] = value
                return
    return go


expect_problem("an unmapped requirement marked withdrawn", coverage(with_gap(flip("withdrawn", True))))
expect_problem("an unmapped requirement taken out of the moderate baseline", coverage(with_gap(flip("moderate", None))))
expect_problem("a plan to extend a control that does not exist", coverage(with_gap(plan_extend_missing)))
expect("a mapped requirement that still carries a plan", coverage(edit("catalog/requirements.json", plan_on_mapped)), 1)
r = coverage(add_map("nist_800_53_r5", "AC-13"))
expect("a mapping to withdrawn 800-53 AC-13", r, 1)
count += 1
if "replaced by" not in r.stdout:
    problems.append("the withdrawn 800-53 mapping's failure does not name what replaced it")
expect("coverage.json out of date", coverage(edit("catalog/coverage.json", lambda d: d.update({"crosswalk_version": "0"}))), 1)

# --- guards are load-bearing --------------------------------------------------------------------
MUTATIONS = [
    ("policy: agents may approve", "policy_coverage.sh", 'elif who.get("kind") != "human":', "elif False:",
     lambda s: pol(at(POL, "families.AC.approved_by", {"kind": "ai-agent", "role": "maintainer"}), script_dir=s)),
    ("policy: approvals never expire", "policy_coverage.sh", "elif (today - approved).days > limit_days:", "elif False:",
     lambda s: pol(at(POL, "families.AC.approved_on", day(-400)), script_dir=s)),
    ("policy: missing families pass", "policy_coverage.sh",
     'problems.append(f"{fam}: missing; list its policy and procedures, or say why it does not apply"); continue', "continue",
     lambda s: pol(at(POL, "families.SR", None), script_dir=s)),
    ("plan: unstated controls pass", "security_plan_complete.sh",
     'problems.append(f"{cid}: no implementation statement and no not-applicable reason"); continue', "continue",
     lambda s: run("security_plan_complete.sh", {"baseline-scope.json": at(PLAN, "implementation.BL-AA-02", None),
                                                 "crosswalk.json": CW}, env=PENV, script_dir=s)),
    ("plan: not-applicable without a reason", "security_plan_complete.sh", 'if s.get("status") == "not-applicable":', "if False:",
     lambda s: run("security_plan_complete.sh", {"baseline-scope.json": at(PLAN, "not_applicable", {}), "crosswalk.json": CW},
                   env=PENV, script_dir=s)),
    ("assessment: overdue findings pass", "assessment_current.sh", "if due < today and not accepted(f):", "if False:",
     lambda s: rec(at(REC, "findings", [at(FIND, "due", day(-1))]), script_dir=s)),
    ("assessment: any age passes", "assessment_current.sh", "elif (now - finished).days > MAX_AGE:", "elif False:",
     lambda s: rec(at(REC, "run.finished", stamp(24 * 100)), script_dir=s)),
    ("assessment: uncommitted records pass", "assessment_current.sh", "if state is False:", "if False:",
     lambda s: rec(REC, commit_kw={"commit_it": False}, script_dir=s)),
    ("assessment: any commit accepted", "assessment_current.sh", "if not known:", "if False:",
     lambda s: rec(at(REC, "subject.commit", "0" * 40), script_dir=s)),
    ("assessment: any object counts as history", "assessment_current.sh",
     '["git", "merge-base", "--is-ancestor", commit, "HEAD"]', '["git", "cat-file", "-e", commit]',
     lambda s: run("assessment_current.sh", None, env=AENV, d=orphan_record(None), script_dir=s)),
    ("assessment: exceptions need no finding", "assessment_current.sh",
     'problems.append(f"{cid}: shown as an exception, but the record has no open finding for it")', "pass",
     lambda s: rec(at(REC, "findings", []), script_dir=s)),
    ("records: skip-worktree hides an edit", "_records.py", "or not self._same_as_head(norm, full):", ":",
     lambda s: pol(POL, after=skip_worktree, script_dir=s)),
    ("assessment: expired deviations accepted", "assessment_current.sh", "and expires is not None and expires >= today):", "):",
     lambda s: rec(at(REC, "findings", [at(at(FIND, "due", day(-1)), "deviation", [at(DEV_OK, "expires", day(-90))])]), script_dir=s)),
]
caught = 0
for what, script, old, new, case in MUTATIONS:
    src = open(os.path.join(CHECKS, script), encoding="utf-8").read()
    if src.count(old) != 1:
        problems.append(f"mutation '{what}': its target text is not in {script} exactly once"); continue
    scratch_home = tempfile.mkdtemp(prefix="bl-gate18-mut-")
    scratch = os.path.join(scratch_home, "tools", "checks")
    os.makedirs(scratch)
    for f in os.listdir(CHECKS):
        if f.endswith((".sh", ".py")):
            shutil.copy(os.path.join(CHECKS, f), scratch)
    open(os.path.join(scratch, script), "w", encoding="utf-8").write(src.replace(old, new))
    if case(CHECKS).returncode != 1:
        problems.append(f"mutation '{what}': the unmutated script did not fail its case")
    elif case(scratch).returncode == 1:
        problems.append(f"mutation '{what}' went unnoticed")
    else:
        caught += 1

if problems:
    for p in problems:
        print(f"  FAIL {p}")
    sys.exit(1)
print(f"  ok   {count} cases: every control family has a current, human-approved policy or a reason; the plan states "
      f"every control; the last assessment is recent and its findings owned and on time; every framework requirement is "
      f"mapped validly or planned; {caught} of {len(MUTATIONS)} mutations caught")
