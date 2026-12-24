#!/usr/bin/env bash
# BL-CA-02 — the system is assessed, and its open findings are tracked to closure.
#
# A Baseline run is a control assessment (SP 800-53 CA-2), and the findings it records with an
# owner and a due date are the plan of action and milestones (CA-5). This check reads the
# previous record for this subject: the artifact the validator was given as --previous, or
# the one at --out it is about to replace. It fails when:
#   - there is no previous record, or it is not a file committed in the assessed repository
#     and unchanged since (a record on the record: commit it, and pass it as --previous);
#   - it is malformed, or does not look like a validator's record (no protocol version,
#     validator version, checks or controls), or is for another subject; or the subject this
#     run is for is not known;
#   - the commit it records is not a full commit id, or not an ancestor of HEAD (it was not
#     made from this system's history); in a shallow clone, where git cannot tell, the result
#     is inconclusive;
#   - it finished more than 92 days ago, or in the future;
#   - a finding's state is not exactly "open" (the validator writes no other), or a control
#     the record shows as an exception has no open finding, or an open finding names a
#     control the record does not show as an exception;
#   - an open finding has no owner (or is "unassigned"), no opened date, or no due date, or
#     a due date before it opened or more than a year after;
#   - an open finding is past its due date, unless the record carries an accepted deviation
#     for it that has a justification, says who declared it, and has not expired.
# The current run's own findings are not judged here: they are the next record's. The check
# reads a committed record; it cannot tell a record the validator wrote from one edited by
# hand and committed. History shows who committed it, and the Certified tier, where an
# independent party runs the validator, is what rules that out. Deviations are judged as
# the record carries them, not against the current scope file.
# Whether anyone independent of the work has reviewed the system is chk-independent-review.
set -uo pipefail
command -v python3 >/dev/null 2>&1 || { echo "INCONCLUSIVE: python3 not on PATH"; exit 2; }
home="${BASELINE_HOME:-}"
[ -n "$home" ] || home="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"   # never the target's own tools
prev="${BASELINE_PREVIOUS_ARTIFACT:-}"
if [ -z "$prev" ] || [ ! -f "$prev" ]; then
  echo "FAIL: no previous assessment record for this subject, so nothing shows the system has been assessed before; commit the artifact this run writes and pass it as --previous next time"
  exit 1
fi
python3 -I - "$prev" "${BASELINE_SUBJECT:-}" "$home" <<'PY'
import os, re, subprocess, sys
path, subject, home = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, os.path.join(home, "tools", "checks"))
import _records as R
rel = os.path.relpath(os.path.realpath(path), os.path.realpath("."))
outside = rel.split(os.sep)[0] == ".."
shown = os.path.basename(path) if outside else rel
R.fail_on_error(shown)

MAX_AGE, MAX_SPAN = 92, 366
if not subject:
    print("FAIL: the subject this run is for is not known (BASELINE_SUBJECT), so the record cannot be matched to it"); sys.exit(1)
a = R.load(path, shown)
if not isinstance(a, dict):
    print(f"FAIL: {shown} is not an assessment record"); sys.exit(1)
base = a.get("baseline") if isinstance(a.get("baseline"), dict) else {}
run = a.get("run") if isinstance(a.get("run"), dict) else {}
subj = a.get("subject") if isinstance(a.get("subject"), dict) else {}
if not (R.text(base.get("protocol_version")) and R.text(run.get("validator_version"))
        and isinstance(a.get("checks"), list) and a["checks"] and isinstance(a.get("controls"), list) and a["controls"]):
    print(f"FAIL: {shown} does not look like a Baseline validator's record (no protocol or validator version, checks or controls)")
    sys.exit(1)
if str(subj.get("name")) != subject:
    print(f"FAIL: {shown} is the record for {subj.get('name')!r}, not {subject!r}, so it says nothing about this system"); sys.exit(1)

problems = []
committed = R.Committed()
state = committed.is_committed(rel) if not outside else False
undecided = []
if state is False:
    problems.append(f"{shown} is not a file committed in this repository, unchanged since; an assessment that is "
                    f"not on the record cannot show the system was assessed")
elif state is None:
    undecided.append(f"{shown}: git could not say whether it is committed")
commit = R.clean(subj.get("commit"))
if not commit:
    problems.append("the record names no commit, so it cannot be tied to this repository")
elif not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
    problems.append(f"the record's commit {commit!r} is not a full commit id")
elif committed.git and not committed.no_commits:
    # In the history of what is assessed now: an ancestor of HEAD, not merely an object git has.
    known = subprocess.run(["git", "merge-base", "--is-ancestor", commit, "HEAD"], capture_output=True,
                           timeout=60).returncode == 0
    if not known:
        shallow = subprocess.run(["git", "rev-parse", "--is-shallow-repository"], capture_output=True, text=True,
                                 timeout=60).stdout.strip() == "true"
        if shallow:
            undecided.append(f"commit {commit[:12]} is not in this shallow clone, so it cannot be confirmed as this "
                             f"repository's (fetch full history)")
        else:
            problems.append(f"the record was made from commit {commit[:12]}, which is not in this repository's history")

now = R.now()
today = now.date()
finished = R.when(run.get("finished"))
if finished is None:
    problems.append("the record has no run.finished time with a time-zone offset")
elif finished > now + R.SKEW:
    problems.append("the record finished in the future")
elif (now - finished).days > MAX_AGE:
    problems.append(f"the last assessment finished {(now - finished).days} days ago (allowed: {MAX_AGE})")

exceptions = {c.get("id") for c in a["controls"] if isinstance(c, dict)
              and c.get("status_detail") in ("exception", "partial", "deviation-accepted")}
findings = a.get("findings")
if not isinstance(findings, list):
    problems.append("the record has no findings list")
    findings = []
open_n = 0


def accepted(f) -> bool:
    devs = f.get("deviation")
    if not isinstance(devs, list) or not devs:
        return False
    for d in devs:
        expires = R.day(d.get("expires")) if isinstance(d, dict) else None
        if (isinstance(d, dict) and R.text(d.get("justification")) and R.text(d.get("declared_by"))
                and expires is not None and expires >= today):
            return True
    return False


with_finding = set()
for i, f in enumerate(findings):
    if not isinstance(f, dict):
        problems.append(f"finding {i + 1}: not an object"); continue
    fid = R.clean(f.get("id")) or f"finding {i + 1}"
    label = f"{fid} ({R.clean(f.get('control')) or 'no control'})"
    st = f.get("state")
    if st != "open":
        # The validator writes every finding open: one per control shown as an exception. A
        # finding is closed by the next run no longer finding it, not by editing the record.
        problems.append(f"{label}: state {st!r}; a validator's record holds only open findings"); continue
    with_finding.add(f.get("control"))
    open_n += 1
    if f.get("control") not in exceptions:
        problems.append(f"{label}: open, but the record does not show its control as an exception")
    owner = R.clean(f.get("owner"))
    if owner is None or owner.lower() == "unassigned":
        problems.append(f"{label}: no owner")
    opened, due = R.day(f.get("opened")), R.day(f.get("due"))
    if opened is None:
        problems.append(f"{label}: no opened date")
    if due is None:
        problems.append(f"{label}: no due date"); continue
    if opened is not None and (due < opened or (due - opened).days > MAX_SPAN):
        problems.append(f"{label}: due {due.isoformat()}, not within a year after it opened ({opened.isoformat()})")
    if due < today and not accepted(f):
        problems.append(f"{label}: past its due date ({due.isoformat()}) with no unexpired, accepted deviation")

for cid in sorted(c for c in exceptions if c not in with_finding):
    problems.append(f"{cid}: shown as an exception, but the record has no open finding for it")
if problems:
    R.finish(problems, [], f"the previous assessment record ({shown})", "")
if undecided:
    print("INCONCLUSIVE: everything else in the previous record passed, but:")
    for u in undecided:
        print(f"  {u}")
    sys.exit(2)
R.finish([], [], "", f"assessed {(now - finished).days} day(s) ago ({shown}, committed); {open_n} open finding(s), "
         f"each with an owner and a due date not yet passed (or an unexpired, accepted deviation)")
PY
exit $?
