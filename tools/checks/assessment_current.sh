#!/usr/bin/env bash
# BL-CA-02 — the system is assessed, and its open findings are tracked to closure.
#
# A Baseline run is a control assessment (SP 800-53 CA-2), and the findings it records with an
# owner and a due date are the plan of action and milestones (CA-5). This check reads the
# previous record for this subject: the artifact the validator was given as --previous, or
# the one at --out it is about to replace. It fails when:
#   - there is no previous record, so the system has never been assessed on the record
#     (commit the artifact, and pass it as --previous on the next run);
#   - the record is for another subject, or malformed;
#   - it finished more than 92 days ago, or in the future;
#   - an open finding has no owner (or is "unassigned"), no opened date, or no due date;
#   - an open finding is past its due date with no accepted deviation recorded against it.
# The current run's own findings are not judged here: they are the next record's.
# Whether anyone independent of the work has reviewed the system is chk-independent-review.
set -uo pipefail
command -v python3 >/dev/null 2>&1 || { echo "INCONCLUSIVE: python3 not on PATH"; exit 2; }
prev="${BASELINE_PREVIOUS_ARTIFACT:-}"
if [ -z "$prev" ] || [ ! -f "$prev" ]; then
  echo "FAIL: no previous assessment record for this subject, so nothing shows the system has been assessed before; commit the artifact this run writes and pass it as --previous next time"
  exit 1
fi
python3 -I - "$prev" "${BASELINE_SUBJECT:-}" "${BASELINE_HOME:-.}" <<'PY'
import datetime as dt, os, sys
path, subject, home = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, os.path.join(home, "tools", "checks"))
import _records as R
R.fail_on_error(path)

MAX_AGE = 92
a = R.load(path)
if not isinstance(a, dict):
    print(f"FAIL: {path} is not an assessment record"); sys.exit(1)
problems = []
name = ((a.get("subject") or {}) if isinstance(a.get("subject"), dict) else {}).get("name")
if subject and name != subject:
    print(f"FAIL: {path} is the record for {name!r}, not {subject!r}, so it says nothing about this system"); sys.exit(1)
now = R.now()
finished = R.when(((a.get("run") or {}) if isinstance(a.get("run"), dict) else {}).get("finished"))
if finished is None:
    problems.append("the record has no run.finished time with a time-zone offset")
elif finished > now + R.SKEW:
    problems.append("the record finished in the future")
elif (now - finished).days > MAX_AGE:
    problems.append(f"the last assessment finished {(now - finished).days} days ago (allowed: {MAX_AGE})")
findings = a.get("findings")
if not isinstance(findings, list):
    problems.append("the record has no findings list")
    findings = []
today = now.date()
open_n = 0
for i, f in enumerate(findings):
    if not isinstance(f, dict):
        problems.append(f"finding {i + 1}: not an object"); continue
    if f.get("state") != "open":
        continue
    open_n += 1
    fid = R.clean(f.get("id")) or f"finding {i + 1}"
    label = f"{fid} ({R.clean(f.get('control')) or 'no control'})"
    owner = R.clean(f.get("owner"))
    if owner is None or owner.lower() == "unassigned":
        problems.append(f"{label}: no owner")
    opened, due = R.day(f.get("opened")), R.day(f.get("due"))
    if opened is None:
        problems.append(f"{label}: no opened date")
    if due is None:
        problems.append(f"{label}: no due date")
    elif due < today and not (isinstance(f.get("deviation"), list) and f["deviation"]):
        problems.append(f"{label}: past its due date ({due.isoformat()}) with no accepted deviation")
R.finish(problems, [], f"the previous assessment record ({os.path.basename(path)})",
         f"assessed {(now - finished).days} day(s) ago; {open_n} open finding(s), each with an owner and "
         f"a due date not yet passed (or an accepted deviation)")
PY
exit $?
