#!/usr/bin/env bash
# BL-CA-01 — automated security controls prove they are still running.
#
# A scheduled scan, backup, alert rule or log shipper that silently stops is one of the
# commonest ways a control fails: nothing errors, the evidence simply stops arriving. This
# check reads evidence/control-heartbeats.json, which lists each automated control with
# how often it should run and when it last succeeded:
#
#   {"generated_at": "2026-12-20T07:30:00Z",
#    "jobs": [{"name": "dependency scan", "interval_hours": 24,
#              "last_success": "2026-12-20T05:43:00Z"}]}
#
# It fails when any job listed last succeeded longer ago than twice its interval, measured
# from now, or gives no usable interval (positive, finite, at most 366 days) or no success
# time with a time-zone offset. It can check only the jobs listed: whether every automated
# control is listed is for the organization to state and an assessor to examine. The file is meant to be written by the
# system itself (each job stamps it, or a monitor exports it); the validator also requires
# the file to be no more than 7 days old (Protocol §3.7), so a file nobody updates cannot
# keep passing.
set -uo pipefail
command -v python3 >/dev/null 2>&1 || { echo "INCONCLUSIVE: python3 not on PATH"; exit 2; }

file=evidence/control-heartbeats.json
if [ ! -f "$file" ]; then
  echo "FAIL: no heartbeat record at $file, so nothing shows the automated controls are still running"
  exit 1
fi
python3 -I - "$file" <<'PY'
import datetime as dt, json, math, sys
path = sys.argv[1]
def unexpected(kind, value, tb):
    print(f"INCONCLUSIVE: {path} could not be interpreted ({kind.__name__}: {value})")
    sys.exit(2)
sys.excepthook = unexpected

def when(v):
    """An ISO 8601 time with an explicit offset (Z or +hh:mm). A time with no offset is
    rejected: read as UTC it can be hours wrong, and the check cannot know."""
    if not isinstance(v, str) or not v.strip():
        return None
    try:
        d = dt.datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else None

MAX_HOURS = 366 * 24        # a "heartbeat" less often than yearly would prove nothing

def interval(j):
    for key, mult in (("interval_hours", 1), ("interval_days", 24)):
        v = j.get(key)
        if v is None:
            continue
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v <= 0:
            return None
        h = v * mult
        return h if math.isfinite(h) and h <= MAX_HOURS else None
    return None

try:
    doc = json.load(open(path, encoding="utf-8"))
except (OSError, ValueError) as e:
    print(f"FAIL: {path} is not readable JSON ({e})"); sys.exit(1)
jobs = doc.get("jobs") if isinstance(doc, dict) else None
if not isinstance(jobs, list) or not jobs:
    print(f"FAIL: {path} lists no jobs"); sys.exit(1)
now = dt.datetime.now(dt.timezone.utc)
bad, ok = [], []
for j in jobs:
    if not isinstance(j, dict):
        bad.append(f"{j!r}: not a job object"); continue
    name = str(j.get("name") or "unnamed job")
    hours = interval(j)
    last = when(j.get("last_success"))
    if hours is None:
        bad.append(f"{name}: no usable interval (interval_hours or interval_days: a positive number, at most 366 days)"); continue
    if last is None:
        bad.append(f"{name}: no last_success time with a time-zone offset"); continue
    age_h = (now - last).total_seconds() / 3600
    if age_h > 2 * hours:
        bad.append(f"{name}: last succeeded {age_h:.0f} h ago, expected every {hours:g} h")
    elif age_h < -5 / 60:           # five minutes' allowance for clock skew
        bad.append(f"{name}: last_success is in the future ({j.get('last_success')})")
    else:
        ok.append(name)
if bad:
    print(f"FAIL: {len(bad)} of {len(jobs)} automated control(s) have not shown they are running:")
    for b in bad:
        print(f"  {b}")
    sys.exit(1)
print(f"PASS: all {len(ok)} automated control(s) in {path} succeeded within twice their interval:")
for n in ok[:20]:
    print(f"  {n}")
PY
exit $?
