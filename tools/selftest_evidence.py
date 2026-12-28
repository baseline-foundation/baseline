#!/usr/bin/env python3
"""Self-test gate 14: evidence freshness, the two 0.8.0 checks, attestation fields, and
finding dates that survive regeneration.

Each case builds a small git repository, runs the real validator or check script on it, and
compares the result with what the Protocol says it must be. Fixtures that would look like
findings to Baseline's own checks are assembled at run time.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selftest_clock  # noqa: E402

selftest_clock.steady_day()

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VALIDATOR = os.path.join(HOME, "tools", "baseline-validate.py")
TODAY = dt.datetime.now(dt.timezone.utc).date()
problems: list[str] = []
count = 0


def day(n: int) -> str:
    return (TODAY - dt.timedelta(days=n)).isoformat()


def stamp(hours_ago: float) -> str:
    t = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours_ago)
    return t.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def repo(files: dict, commit_date: str | None = None, dirty: dict | None = None) -> str:
    d = tempfile.mkdtemp(prefix="bl-gate14-")
    for name, body in files.items():
        os.makedirs(os.path.dirname(os.path.join(d, name)) or d, exist_ok=True)
        with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
            fh.write(body if isinstance(body, str) else json.dumps(body))
    env = {**os.environ}
    if commit_date:
        env["GIT_COMMITTER_DATE"] = env["GIT_AUTHOR_DATE"] = commit_date + "T12:00:00+00:00"
    for a in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "fixture"]):
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=d,
                       check=True, capture_output=True, env=env)
    for name, body in (dirty or {}).items():
        with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
            fh.write(body)
    return d


def validate(d: str, *extra: str) -> dict:
    out = os.path.join(d, ".bl-artifact.json")
    subprocess.run([sys.executable, VALIDATOR, "--target", d, "--fail-on", "never", "--out", out,
                    "--report", os.path.join(d, ".bl-report.md"), *extra],
                   capture_output=True, text=True, check=False)
    with open(out, encoding="utf-8") as fh:
        return json.load(fh)


def row(a: dict, check: str) -> dict:
    return next(c for c in a["checks"] if c["id"] == check)


def expect(label: str, got, want) -> None:
    global count
    count += 1
    if got != want:
        problems.append(f"{label}: got {got!r}, expected {want!r}")


def script(name: str, d: str) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", os.path.join(HOME, "tools", "checks", name)], cwd=d,
                          capture_output=True, text=True, env={**os.environ, "BASELINE_HOME": HOME})


LOCK = {"package-lock.json": "{}\n"}

# --- 1. freshness (Protocol 3.7), through chk-dependency-scan --------------------------
a = validate(repo({**LOCK, "evidence/dependency-scan.json": {"generated_at": day(80)}}))
expect("a scan report dated 80 days ago (limit 30)", row(a, "chk-dependency-scan")["status"], "inconclusive")
a = validate(repo({**LOCK, "evidence/dependency-scan.json": {"generated_at": day(5)}}))
expect("a scan report dated 5 days ago", row(a, "chk-dependency-scan")["status"], "pass")
expect("its age is recorded", row(a, "chk-dependency-scan")["evidence_freshness"]["age_days"], 5)
a = validate(repo({**LOCK, "evidence/dependency-scan.json": {"generated_at": day(-10)}}))
expect("a scan report dated in the future", row(a, "chk-dependency-scan")["status"], "inconclusive")
a = validate(repo({**LOCK, "evidence/dependency-scan.json": "{}\n"}, commit_date=day(60)))
expect("an undated report last committed 60 days ago", row(a, "chk-dependency-scan")["status"], "inconclusive")
a = validate(repo({**LOCK, "evidence/dependency-scan.json": "{}\n"}, commit_date=day(3)))
expect("an undated report last committed 3 days ago", row(a, "chk-dependency-scan")["status"], "pass")
a = validate(repo({**LOCK, "evidence/dependency-scan.json": "{}\n"}, commit_date=day(3),
                  dirty={"evidence/dependency-scan.json": "{\"x\": 1}\n"}))
expect("an undated report with uncommitted changes", row(a, "chk-dependency-scan")["status"], "inconclusive")
a = validate(repo({"index.html": "<p>no third-party code</p>\n"}))
expect("no components and no report: the pass does not rest on one", row(a, "chk-dependency-scan")["status"], "pass")
a = validate(repo({**LOCK}))
expect("components but no report", row(a, "chk-dependency-scan")["status"], "fail")
a = validate(repo({**LOCK, "evidence/dependency-scan.json": {"generated_at": (TODAY + dt.timedelta(days=1)).isoformat()}}))
expect("a scan report dated tomorrow", row(a, "chk-dependency-scan")["status"], "inconclusive")
a = validate(repo({**LOCK, "evidence/dependency-scan.json": {"generated_at": day(0)}}, commit_date=day(60)))
expect("a fresh date inside a file committed 60 days ago: the earlier date counts",
       row(a, "chk-dependency-scan")["status"], "inconclusive")
a = validate(repo({"index.html": "<p>x</p>\n", "evidence/dependency-scan.json": {"generated_at": day(300)}}))
expect("a stale report the pass did not rest on", row(a, "chk-dependency-scan")["status"], "pass")
outside = tempfile.mkdtemp(prefix="bl-gate14-outside-")
with open(os.path.join(outside, "scan.json"), "w") as fh:
    json.dump({"generated_at": day(1)}, fh)
d = repo({**LOCK})
os.makedirs(os.path.join(d, "evidence"), exist_ok=True)
os.symlink(os.path.join(outside, "scan.json"), os.path.join(d, "evidence", "dependency-scan.json"))
subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "add", "-A"], cwd=d, check=True)
subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "link"], cwd=d, check=True)
a = validate(d)
expect("an evidence file that is a link to outside the repository", row(a, "chk-dependency-scan")["status"], "inconclusive")
# A shallow clone: the one commit it has says nothing about when the report changed.
d = repo({**LOCK, "evidence/dependency-scan.json": "{}\n"}, commit_date=day(90))
env = {**os.environ, "GIT_COMMITTER_DATE": day(0) + "T12:00:00+00:00", "GIT_AUTHOR_DATE": day(0) + "T12:00:00+00:00"}
open(os.path.join(d, "README"), "w").write("later\n")
subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "add", "-A"], cwd=d, check=True, env=env)
subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "later"], cwd=d, check=True, env=env)
a = validate(d)
expect("an undated report last committed 90 days ago, full history", row(a, "chk-dependency-scan")["status"], "inconclusive")
shallow = tempfile.mkdtemp(prefix="bl-gate14-shallow-")
subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + d, shallow], check=True, capture_output=True)
a = validate(shallow)
expect("the same report in a shallow clone (cannot be dated)", row(a, "chk-dependency-scan")["status"], "inconclusive")
deep = tempfile.mkdtemp(prefix="bl-gate14-deep-")
subprocess.run(["git", "clone", "-q", "--depth", "3", "file://" + d, deep], check=True, capture_output=True)
a = validate(deep)
expect("a shallow clone deep enough to hold the report's own commit", row(a, "chk-dependency-scan")["status"], "inconclusive")
expect("dated by that commit, 90 days ago", row(a, "chk-dependency-scan")["evidence_freshness"]["age_days"], 90)
d = repo({**LOCK, "old/scan.json": "{}\n"}, commit_date=day(200))
os.makedirs(os.path.join(d, "evidence"), exist_ok=True)
os.symlink("../old/scan.json", os.path.join(d, "evidence", "dependency-scan.json"))
subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "add", "-A"], cwd=d, check=True)
subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "link"], cwd=d, check=True)
a = validate(d)
expect("a link committed today to a report committed 200 days ago", row(a, "chk-dependency-scan")["status"], "inconclusive")
a = validate(repo({**LOCK, "evidence/dependency-scan.json": {"generated_at": day(80)},
                   "attestations/chk-dependency-scan.json": {"check": "chk-dependency-scan", "answer": "yes",
                       "attested_by": "Ops lead", "attested_on": day(1), "evidence": ["the scanner ran"]}}))
expect("an attestation cannot rescue a pass on stale evidence", row(a, "chk-dependency-scan")["status"], "inconclusive")

# --- 2. chk-code-analysis (BL-SA-01) -------------------------------------------------------
SEMGREP = {".semgrep.yml": "rules: []\n"}


def sarif(results, end=None):
    run = {"tool": {"driver": {"name": "Semgrep OSS"}}, "results": results}
    if end:
        run["invocations"] = [{"executionSuccessful": True, "endTimeUtc": end}]
    return {"version": "2.1.0", "runs": [run]}


R_OPEN = {"ruleId": "py.eval", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 3}}}]}
R_OK = {**R_OPEN, "suppressions": [{"kind": "inSource", "justification": "input is a constant"}]}
R_BAD = {**R_OPEN, "suppressions": [{"kind": "inSource"}]}
REPORT = "evidence/code-analysis.sarif.json"
r = script("code_analysis.sh", repo({"a.py": "x = 1\n"}))
expect("no analyser configured", r.returncode, 1)
r = script("code_analysis.sh", repo({**SEMGREP}))
expect("an analyser but no committed results", r.returncode, 1)
r = script("code_analysis.sh", repo({**SEMGREP, REPORT: sarif([R_OPEN, R_OK], stamp(48))}))
expect("results with an open finding and a justified suppression", r.returncode, 0)
r = script("code_analysis.sh", repo({**SEMGREP, REPORT: sarif([R_OPEN, R_BAD], stamp(48))}))
expect("a suppression with no justification", r.returncode, 1)
r = script("code_analysis.sh", repo({**SEMGREP, REPORT: {"not": "sarif"}}))
expect("a report that is not SARIF", r.returncode, 1)
r = script("code_analysis.sh", repo({**SEMGREP, REPORT: {"version": "2.1.0", "runs": [7]}}))
expect("a malformed SARIF run is inconclusive, not a crash read as a failure", r.returncode, 2)
WF = {".github/workflows/scan.yml": "jobs:\n  s:\n    steps:\n      - uses: github/codeql-action/analyze@v3\n"}
r = script("code_analysis.sh", repo({**WF, REPORT: sarif([], stamp(1))}))
expect("CodeQL run by a workflow counts as configured", r.returncode, 0)
R_REJ = {**R_OPEN, "suppressions": [{"kind": "inSource", "status": "rejected"}]}
r = script("code_analysis.sh", repo({**SEMGREP, REPORT: sarif([R_REJ], stamp(1))}))
expect("a rejected suppression leaves the finding open, not unjustified", r.returncode, 0)
for label, rep in (("a run with nothing in it", {"version": "2.1.0", "runs": [{}]}),
                   ("SARIF version 1.0.0", {**sarif([], stamp(1)), "version": "1.0.0"}),
                   ("a run with no results array", {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep OSS"}}}]}),
                   ("a run that records failed execution",
                    {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep OSS"}}, "results": [],
                                                   "invocations": [{"executionSuccessful": False}]}]})):
    r = script("code_analysis.sh", repo({**SEMGREP, REPORT: rep}))
    expect(label, r.returncode, 1)
for label, cfg in (("a workflow that only mentions an analyser in a comment",
                    {".github/workflows/ci.yml": "jobs:\n  t:\n    steps:\n      # TODO: add semgrep ci someday\n      - run: make test\n"}),
                   ("a Snyk ignore-policy file", {".snyk": "\n"}),
                   ("a semgrep.yml away from the root", {"docs/semgrep.yml": "rules: []\n"})):
    r = script("code_analysis.sh", repo({**cfg, REPORT: sarif([], stamp(1))}))
    expect(label + " is not a configured analyser", r.returncode, 1)
for label, wf in (("bare semgrep", "      - run: semgrep --config auto --sarif -o x.sarif\n"),
                  ("the CodeQL CLI", "      - run: codeql database analyze db --format=sarif-latest\n"),
                  ("gosec's action", "      - uses: securego/gosec@master\n")):
    r = script("code_analysis.sh", repo({".github/workflows/scan.yml": "jobs:\n  s:\n    steps:\n" + wf,
                                         REPORT: sarif([], stamp(1))}))
    expect(label + " in a workflow is a configured analyser", r.returncode, 0)
for label, wf in (("a step only named after semgrep", "      - name: semgrep ci (disabled)\n        run: make\n"),
                  ("an echo of semgrep", "      - run: echo 'TODO semgrep ci'\n")):
    r = script("code_analysis.sh", repo({".github/workflows/scan.yml": "jobs:\n  s:\n    steps:\n" + wf,
                                         REPORT: sarif([], stamp(1))}))
    expect(label + " is not a configured analyser", r.returncode, 1)
r = script("code_analysis.sh", repo({**SEMGREP, REPORT: {"version": "2.1.0", "runs": [{
    "tool": {"driver": {"name": "Semgrep OSS"}}, "results": [], "invocations": [{"executionSuccessful": "false"}]}]}}))
expect("executionSuccessful that is not true", r.returncode, 1)
a = validate(repo({**SEMGREP, REPORT: sarif([], None)}, commit_date=day(45)))
expect("results with no run time, committed 45 days ago", row(a, "chk-code-analysis")["status"], "inconclusive")
a = validate(repo({**SEMGREP, REPORT: sarif([], stamp(24 * 45))}))
expect("results whose run ended 45 days ago (limit 30)", row(a, "chk-code-analysis")["status"], "inconclusive")
expect("dated by the SARIF run end time", "endTimeUtc" in row(a, "chk-code-analysis")["evidence_freshness"]["dated_by"], True)
a = validate(repo({**SEMGREP, REPORT: sarif([], stamp(24 * 3))}))
expect("results from 3 days ago", row(a, "chk-code-analysis")["status"], "pass")

# --- 3. chk-control-heartbeats (BL-CA-01) ----------------------------------------------------
HB = "evidence/control-heartbeats.json"


def beats(*jobs, generated=None):
    return {"generated_at": generated or stamp(1), "jobs": list(jobs)}


r = script("control_heartbeats.sh", repo({"a.txt": "x\n"}))
expect("no heartbeat record", r.returncode, 1)
r = script("control_heartbeats.sh", repo({HB: beats({"name": "scan", "interval_hours": 24, "last_success": stamp(30)})}))
expect("a daily job last seen 30 h ago (within twice its interval)", r.returncode, 0)
r = script("control_heartbeats.sh", repo({HB: beats({"name": "scan", "interval_hours": 24, "last_success": stamp(50)})}))
expect("a daily job last seen 50 h ago", r.returncode, 1)
r = script("control_heartbeats.sh", repo({HB: beats({"name": "backup", "interval_days": 7, "last_success": stamp(24 * 10)})}))
expect("a weekly job, interval in days, last seen 10 days ago", r.returncode, 0)
r = script("control_heartbeats.sh", repo({HB: beats({"name": "scan", "last_success": stamp(1)})}))
expect("a job with no interval", r.returncode, 1)
r = script("control_heartbeats.sh", repo({HB: beats({"name": "scan", "interval_hours": 24})}))
expect("a job with no last success", r.returncode, 1)
r = script("control_heartbeats.sh", repo({HB: beats({"name": "scan", "interval_hours": 24, "last_success": stamp(-48)})}))
expect("a last success in the future", r.returncode, 1)
for label, iv in (("NaN", float("nan")), ("Infinity", float("inf")), ("a billion hours", 1e9), ("true", True)):
    r = script("control_heartbeats.sh", repo({HB: json.dumps(beats({"name": "scan", "interval_hours": iv,
                                                                    "last_success": "2001-01-01T00:00:00Z"}))}))
    expect(f"an interval of {label} never lets a 2001 success pass", r.returncode, 1)
r = script("control_heartbeats.sh", repo({HB: beats({"name": "scan", "interval_hours": 24,
                                                     "last_success": stamp(1)[:-1]})}))
expect("a last success with no time-zone offset", r.returncode, 1)
r = script("control_heartbeats.sh", repo({HB: {"generated_at": stamp(1), "jobs": ["scan"]}}))
expect("a job that is not an object", r.returncode, 1)
r = script("control_heartbeats.sh", repo({HB: {"jobs": []}}))
expect("a record with no jobs", r.returncode, 1)
a = validate(repo({HB: beats({"name": "scan", "interval_hours": 24, "last_success": stamp(2)}, generated=stamp(24 * 9))}))
expect("a record generated 9 days ago (limit 7), even with a recent job time",
       row(a, "chk-control-heartbeats")["status"], "inconclusive")

# --- 4. attestations: role-only attesters (3.6) and replaced answers (3.8) ---------------------
BASE_ATT = {"check": "chk-policy-approved", "answer": "yes", "attested_by": "Security lead",
            "attested_on": day(2), "evidence": ["Policy v3, approved minutes 2026-12-01"]}
a = validate(repo({"attestations/chk-policy-approved.json": {**BASE_ATT, "attester_shown_as": "role"}}))
expect("an attester shown by role with no signatory record", row(a, "chk-policy-approved")["status"], "inconclusive")
a = validate(repo({"attestations/chk-policy-approved.json": {**BASE_ATT, "attester_shown_as": "role",
                                                             "signatory_record": "Signatory record, disclosed on request"}}))
expect("an attester shown by role with a signatory record", row(a, "chk-policy-approved")["status"], "pass")
a = validate(repo({"attestations/chk-policy-approved.json": {**BASE_ATT, "attester_shown_as": "alias"}}))
expect("attester_shown_as that is neither name nor role", row(a, "chk-policy-approved")["status"], "inconclusive")
a = validate(repo({"attestations/chk-policy-approved.json": {**BASE_ATT, "supersedes": {
    "attested_on": day(40), "answer": "no", "kept_at": "attestations/superseded/chk-policy-approved.2026-11.json",
    "reason": "policy approved since"}}}))
expect("a replaced answer is carried into the record", row(a, "chk-policy-approved").get("supersedes", {}).get("answer"), "no")


def report_of(d):
    return open(os.path.join(d, ".bl-report.md"), encoding="utf-8").read()


SUP = {"attested_on": day(40), "answer": "no", "reason": "policy approved since"}
d = repo({"attestations/chk-policy-approved.json": {**BASE_ATT, "supersedes": {
    **SUP, "kept_at": "attestations/superseded/old.json"}}, "attestations/superseded/old.json": {"answer": "no"}})
validate(d)
rep = report_of(d)
expect("the report lists the replaced answer", "replaces **no** of " + day(40) in rep, True)
expect("and the kept copy it found", "kept at `attestations/superseded/old.json`" in rep, True)
d = repo({"attestations/chk-policy-approved.json": {**BASE_ATT, "supersedes": {**SUP, "kept_at": "attestations/superseded/gone.json"}}})
validate(d)
expect("a kept copy that is not there is called out", "which is not in the repository" in report_of(d), True)
d = repo({"attestations/chk-policy-approved.json": {**BASE_ATT, "supersedes": {"reason": "changed"}}})
a = validate(d)
expect("a malformed supersedes is still listed", "malformed `supersedes`" in report_of(d), True)

# baseline-diff names answer changes, and only those.
DIFF = os.path.join(HOME, "tools", "baseline-diff.py")


def answer_changes(before_files, after_files):
    b = validate(repo(before_files))
    a = validate(repo(after_files))
    tmp = tempfile.mkdtemp(prefix="bl-gate14-diff-")
    for n, art in (("b.json", b), ("a.json", a)):
        json.dump(art, open(os.path.join(tmp, n), "w"))
    subprocess.run([sys.executable, DIFF, os.path.join(tmp, "b.json"), os.path.join(tmp, "a.json"),
                    "--out", os.path.join(tmp, "impact.md"), "--json", os.path.join(tmp, "impact.json")],
                   capture_output=True, text=True)
    path = os.path.join(tmp, "impact.json")
    if os.path.exists(path):
        return json.load(open(path)).get("answer_changes")
    return "no json"


ATT = "attestations/chk-policy-approved.json"
ch = answer_changes({ATT: BASE_ATT}, {ATT: {**BASE_ATT, "attester_shown_as": "role"}})
expect("a status that moved to inconclusive is not an answer change", ch, [])
ch = answer_changes({ATT: BASE_ATT}, {ATT: {**BASE_ATT, "answer": "no", "attested_on": day(1)}})
expect("yes became no, undeclared", [(c["was"], c["now"], c["declared"]) for c in ch], [("yes", "no", False)])
ch = answer_changes({ATT: BASE_ATT}, {ATT: {**BASE_ATT, "answer": "no", "attested_on": day(1),
                                           "supersedes": {"attested_on": day(2), "answer": "yes"}}})
expect("yes became no, declared", [(c["was"], c["now"], c["declared"]) for c in ch], [("yes", "no", True)])
ch = answer_changes({ATT: BASE_ATT}, {ATT: {**BASE_ATT, "answer": "no", "attested_on": day(1),
                                           "supersedes": {"attested_on": day(30), "answer": "no"}}})
expect("a supersedes block that names the wrong earlier answer is not a declaration",
       [(c["was"], c["now"], c["declared"]) for c in ch], [("yes", "no", False)])
old_b = validate(repo({ATT: BASE_ATT}))
for c in old_b["checks"]:
    c.pop("attested_answer", None)
old_a = validate(repo({ATT: {**BASE_ATT, "answer": "no", "attested_on": day(1)}}))
for c in old_a["checks"]:
    c.pop("attested_answer", None)
tmp = tempfile.mkdtemp(prefix="bl-gate14-old-")
json.dump(old_b, open(os.path.join(tmp, "b.json"), "w")); json.dump(old_a, open(os.path.join(tmp, "a.json"), "w"))
subprocess.run([sys.executable, DIFF, os.path.join(tmp, "b.json"), os.path.join(tmp, "a.json"), "--out",
                os.path.join(tmp, "i.md"), "--json", os.path.join(tmp, "i.json")], capture_output=True)
expect("records from before 0.8.0 still show a changed answer",
       [(c["was"], c["now"]) for c in json.load(open(os.path.join(tmp, "i.json")))["answer_changes"]], [("yes", "no")])
d = repo({**LOCK, "attestations/chk-dependency-scan.json": {"check": "chk-dependency-scan", "answer": "yes",
          "attested_by": "Ops lead", "attested_on": day(1), "evidence": ["scan"],
          "supersedes": {"attested_on": day(9), "answer": "no"}}, "evidence/dependency-scan.json": {"generated_at": day(1)}})
a = validate(d)
expect("a test that passed, with an attestation kept as a fallback",  row(a, "chk-dependency-scan")["status"], "pass")
expect("the fallback's declared replacement is still listed", "replaces **no** of " + day(9) in report_of(d), True)

# --- 5. a finding keeps the date it was first opened ------------------------------------------
d = repo({**LOCK})
first = validate(d)
f1 = next(f for f in first["findings"] if f["control"] == "BL-RA-01")
prev = dict(first)
prev["findings"] = [dict(f, opened=day(20)) if f["control"] == "BL-RA-01" else f for f in first["findings"]]
with open(os.path.join(d, ".bl-artifact.json"), "w", encoding="utf-8") as fh:
    json.dump(prev, fh)
again = validate(d)
f2 = next(f for f in again["findings"] if f["control"] == "BL-RA-01")
expect("a finding still open keeps its first-opened date", f2["opened"], day(20))
expect("and its due date counts from then",
       (dt.date.fromisoformat(f2["due"]) - dt.date.fromisoformat(f2["opened"])).days,
       (dt.date.fromisoformat(f1["due"]) - dt.date.fromisoformat(f1["opened"])).days)
prev["findings"] = [dict(f, opened=(TODAY + dt.timedelta(days=30)).isoformat()) if f["control"] == "BL-RA-01" else f
                    for f in first["findings"]]
with open(os.path.join(d, ".bl-artifact.json"), "w", encoding="utf-8") as fh:
    json.dump(prev, fh)
again = validate(d)
expect("a first-opened date in the future is ignored",
       next(f for f in again["findings"] if f["control"] == "BL-RA-01")["opened"], TODAY.isoformat())
expect("and the record says so", bool(again["run"]["previous_artifact"].get("rejected_dates")), True)
other = dict(first, subject=dict(first["subject"], name="someone-else"))
other["findings"] = [dict(f, opened=day(20)) for f in first["findings"]]
with open(os.path.join(d, ".bl-artifact.json"), "w", encoding="utf-8") as fh:
    json.dump(other, fh)
again = validate(d)
expect("a previous record for another subject is not used",
       next(f for f in again["findings"] if f["control"] == "BL-RA-01")["opened"], TODAY.isoformat())
prev2 = dict(first, run=dict(first["run"], finished=day(10) + "T00:00:00+00:00"))
prev2["findings"] = [dict(f, opened=day(5)) for f in first["findings"]]
with open(os.path.join(d, ".bl-artifact.json"), "w", encoding="utf-8") as fh:
    json.dump(prev2, fh)
again = validate(d)
expect("a first-opened date after the previous run finished is ignored",
       next(f for f in again["findings"] if f["control"] == "BL-RA-01")["opened"], TODAY.isoformat())
again = validate(d, "--previous", os.path.join(d, "no-such.json"))
expect("a --previous that does not exist is recorded", again["run"]["previous_artifact"]["note"].startswith("not found"), True)
fresh = validate(d, "--no-previous")
expect("--no-previous opens it today", next(f for f in fresh["findings"] if f["control"] == "BL-RA-01")["opened"],
       TODAY.isoformat())

# 0.28.0: BL-PS-01 separates people who work on the system from people who use the product
# (an adopter's note). The four cases from that note, with the social media rule answered yes.
def ps01(staff, users):
    att = lambda c, ans: {**BASE_ATT, "check": c, "answer": ans}
    files = {"attestations/chk-social-media-rules.json": att("chk-social-media-rules", "yes")}
    if staff is not None:
        files["attestations/chk-access-agreements.json"] = att("chk-access-agreements", staff)
    if users is not None:
        files["attestations/chk-product-user-rules.json"] = att("chk-product-user-rules", users)
    a = validate(repo(files))
    return next(c for c in a["controls"] if c["id"] == "BL-PS-01")["status_detail"]
expect("staff all signed; product users get the rules in a welcome email", ps01("yes", "yes"), "satisfied")
expect("staff all signed; product users are given no rules: partly met", ps01("yes", "no"), "partial")
# Not met either way; the record says which check failed, so a staff gap is never hidden behind users' terms.
expect("product users accepted terms; one contractor never signed: not met", ps01("no", "yes"), "partial")
expect("internal system, no outside users (said so); all staff signed", ps01("yes", "yes"), "satisfied")
expect("product users' rules not yet answered", ps01("yes", None), "awaiting-attestation")

if problems:
    for p in problems:
        print(f"  FAIL {p}")
    sys.exit(1)
print(f"  ok   {count} cases: stale, future and undatable evidence is inconclusive; code analysis and "
      f"heartbeats pass and fail as defined; role-only attesters need a signatory record; replaced "
      f"answers are recorded; open findings keep their first date")
