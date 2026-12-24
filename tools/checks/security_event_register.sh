#!/usr/bin/env bash
# BL-IR-02 — security events are assessed, and closed only with evidence.
#
# Reads evidence/security-events.json, the organization's register of security events:
#
#   {"reviewed_at": "2026-12-24T15:00:00Z",
#    "closers": ["Maintainer"],
#    "independent_closer": false,
#    "events": [{
#       "id": "EV-2026-001", "detected_at": "2026-12-20T14:02:00Z",
#       "summary": "...", "caused_by": "ai-agent",
#       "assessment": {"assessed_at": "...", "assessed_by": {"kind": "human", "role": "Maintainer"},
#                      "drafted_by": {"kind": "ai-agent", "name": "..."},
#                      "severity": "moderate", "incident": false, "reason": "..."},
#       "status": "closed",
#       "closure": {"closed_at": "...", "closed_by": {"kind": "human", "role": "Maintainer"},
#                   "actions": "...", "evidence": ["evidence/...", "https://..."],
#                   "verified": "...", "independent": false,
#                   "independence_note": "Sole accountable person; no independent closer."}}]}
#
# It fails when any event:
#   - is older than 72 hours and has no assessment;
#   - was assessed or closed by anyone but a human (an AI agent may draft, never decide:
#     Protocol §3.9), or closed by a role not listed in "closers";
#   - is open past its due date, or open and assessed with no due date;
#   - is closed without the actions taken, at least one piece of evidence, and a statement of
#     what the evidence shows; or cites a repository path that does not exist;
#   - is closed as independent when the register says no independent closer exists, or not
#     independent with no note saying so (a one-person organization says so; it does not
#     imply a separation it lacks);
#   - has times out of order, in the future, or without a time-zone offset.
# A register with no events passes: it states that none occurred. The validator requires
# reviewed_at to be no more than 31 days old (Protocol §3.7), so the statement is current.
# Whether every event was recorded, and whether the evidence really shows each one was
# resolved, is the judgment check chk-event-closure-evidence.
set -uo pipefail
command -v python3 >/dev/null 2>&1 || { echo "INCONCLUSIVE: python3 not on PATH"; exit 2; }

file=evidence/security-events.json
if [ ! -f "$file" ]; then
  echo "FAIL: no security event register at $file, so nothing shows events are assessed and closed with evidence"
  exit 1
fi
python3 -I - "$file" <<'PY'
import datetime as dt, json, os, sys
path = sys.argv[1]
def unexpected(kind, value, tb):
    print(f"INCONCLUSIVE: {path} could not be interpreted ({kind.__name__}: {value})")
    sys.exit(2)
sys.excepthook = unexpected

def when(v):
    """An ISO 8601 time with an explicit offset. A time with no offset is rejected: read
    as UTC it can be hours wrong, and the check cannot know."""
    if not isinstance(v, str) or not v.strip():
        return None
    try:
        d = dt.datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else None

def day(v):
    """A calendar date (YYYY-MM-DD), or a time with an offset (its UTC date)."""
    if not isinstance(v, str) or not v.strip():
        return None
    try:
        return dt.date.fromisoformat(v.strip())
    except ValueError:
        t = when(v)
        return t.astimezone(dt.timezone.utc).date() if t else None

def text(v):
    return isinstance(v, str) and v.strip() != ""

SEVERITIES = {"low", "moderate", "high", "critical"}
CAUSES = {"ai-agent", "person", "external", "system", "unknown"}
GRACE_H = 72                    # time allowed to assess a new event
SKEW = dt.timedelta(minutes=5)  # clock skew allowed on "not in the future"

try:
    doc = json.load(open(path, encoding="utf-8"))
except (OSError, ValueError) as e:
    print(f"FAIL: {path} is not readable JSON ({e})"); sys.exit(1)
if not isinstance(doc, dict):
    print(f"FAIL: {path} is not a register object"); sys.exit(1)
events = doc.get("events")
if not isinstance(events, list):
    print(f"FAIL: {path} has no events list (an empty list states that no events occurred)"); sys.exit(1)
if when(doc.get("reviewed_at")) is None:
    print(f"FAIL: {path} has no reviewed_at time with a time-zone offset, so it does not say when it was last confirmed complete"); sys.exit(1)
closers = doc.get("closers")
if not isinstance(closers, list) or not closers or not all(text(c) for c in closers):
    print(f"FAIL: {path} names no closers: the accountable roles allowed to close an event"); sys.exit(1)
closers = {c.strip() for c in closers}
independent_closer = doc.get("independent_closer")
if not isinstance(independent_closer, bool):
    print(f"FAIL: {path} does not say whether anyone independent of the work can close an event (independent_closer: true or false)"); sys.exit(1)

now = dt.datetime.now(dt.timezone.utc)
today = now.date()
problems, seen = [], set()
counts = {"open": 0, "closed": 0, "unassessed": 0}

def human(who, what, name):
    """who must be a human in an accountable role. Returns a problem or None."""
    if not isinstance(who, dict):
        return f"{name}: {what} does not say who (kind and role)"
    kind = who.get("kind")
    if kind != "human":
        return (f"{name}: {what} is recorded as {kind!r}; an AI agent may draft an assessment "
                f"or a closure, but a human must make it (Protocol §3.9)")
    if not text(who.get("role")):
        return f"{name}: {what} names no role"
    return None

for i, e in enumerate(events):
    if not isinstance(e, dict):
        problems.append(f"event {i + 1}: not an event object"); continue
    name = e.get("id") if text(e.get("id")) else f"event {i + 1}"
    if not text(e.get("id")):
        problems.append(f"{name}: no id")
    elif name in seen:
        problems.append(f"{name}: id used twice")
    seen.add(name)
    detected = when(e.get("detected_at"))
    if detected is None:
        problems.append(f"{name}: no detected_at time with a time-zone offset"); continue
    if detected > now + SKEW:
        problems.append(f"{name}: detected_at is in the future"); continue
    if not text(e.get("summary")):
        problems.append(f"{name}: no summary of what happened")
    if e.get("caused_by") not in CAUSES:
        problems.append(f"{name}: caused_by must be one of {', '.join(sorted(CAUSES))}")
    status = e.get("status")
    if status not in ("open", "closed"):
        problems.append(f"{name}: status must be open or closed"); continue
    counts[status] += 1

    a = e.get("assessment")
    assessed_at = None
    if a is None:
        if status == "closed":
            problems.append(f"{name}: closed without ever being assessed")
        elif (now - detected).total_seconds() / 3600 > GRACE_H:
            problems.append(f"{name}: detected {(now - detected).days} day(s) ago and still not assessed (allowed: {GRACE_H} hours)")
        else:
            counts["unassessed"] += 1
    elif not isinstance(a, dict):
        problems.append(f"{name}: assessment is not an object")
    else:
        p = human(a.get("assessed_by"), "the assessment", name)
        if p: problems.append(p)
        assessed_at = when(a.get("assessed_at"))
        if assessed_at is None:
            problems.append(f"{name}: assessment has no assessed_at time with a time-zone offset")
        elif assessed_at < detected:
            problems.append(f"{name}: assessed before it was detected")
        elif assessed_at > now + SKEW:
            problems.append(f"{name}: assessed_at is in the future")
        if a.get("severity") not in SEVERITIES:
            problems.append(f"{name}: assessment severity must be one of {', '.join(sorted(SEVERITIES))}")
        if not isinstance(a.get("incident"), bool):
            problems.append(f"{name}: assessment does not decide whether it is an incident (incident: true or false)")
        if not text(a.get("reason")):
            problems.append(f"{name}: assessment gives no reason")

    if status == "open":
        if e.get("closure") is not None:
            problems.append(f"{name}: open but carries a closure")
        if a is not None:
            due = day(e.get("due"))
            if due is None:
                problems.append(f"{name}: open and assessed with no due date")
            elif due < today:
                problems.append(f"{name}: open past its due date ({due.isoformat()})")
        continue

    c = e.get("closure")
    if not isinstance(c, dict):
        problems.append(f"{name}: closed with no closure record"); continue
    who = c.get("closed_by")
    p = human(who, "the closure", name)
    if p:
        problems.append(p)
    elif who["role"].strip() not in closers:
        problems.append(f"{name}: closed by {who['role'].strip()!r}, which is not one of the closers ({', '.join(sorted(closers))})")
    closed_at = when(c.get("closed_at"))
    if closed_at is None:
        problems.append(f"{name}: closure has no closed_at time with a time-zone offset")
    elif closed_at > now + SKEW:
        problems.append(f"{name}: closed_at is in the future")
    elif assessed_at is not None and closed_at < assessed_at:
        problems.append(f"{name}: closed before it was assessed")
    if not text(c.get("actions")):
        problems.append(f"{name}: closure does not say what was done")
    if not text(c.get("verified")):
        problems.append(f"{name}: closure does not say what the evidence shows")
    ev = c.get("evidence")
    if not isinstance(ev, list) or not ev or not all(text(x) for x in ev):
        problems.append(f"{name}: closed with no evidence")
    else:
        for x in ev:
            x = x.strip()
            if "://" in x:
                if not x.startswith("https://"):
                    problems.append(f"{name}: evidence {x!r} is not an https address")
                continue
            ref = x.split("#", 1)[0]
            root = os.path.realpath(".")
            real = os.path.realpath(ref) if ref else root
            if (os.path.isabs(ref) or ".." in ref.split("/") or not os.path.isfile(real)
                    or os.path.commonpath([root, real]) != root):
                problems.append(f"{name}: evidence {x!r} is not a file in this repository")
    ind = c.get("independent")
    if not isinstance(ind, bool):
        problems.append(f"{name}: closure does not say whether the closer was independent of the work (independent: true or false)")
    elif ind and not independent_closer:
        problems.append(f"{name}: closure claims an independent closer, but the register says none exists")
    elif not ind and not text(c.get("independence_note")):
        problems.append(f"{name}: closed by someone not independent of the work, with no independence_note saying so")

if problems:
    print(f"FAIL: {len(problems)} problem(s) in the security event register ({len(events)} event(s)):")
    for p in problems:
        print(f"  {p}")
    sys.exit(1)
if not events:
    print(f"PASS: {path} records no security events, reviewed {doc['reviewed_at']}")
    sys.exit(0)
extra = f", {counts['unassessed']} new and awaiting assessment" if counts["unassessed"] else ""
print(f"PASS: {len(events)} security event(s) in {path}: {counts['closed']} closed by an accountable human "
      f"with evidence, {counts['open']} open within their due dates{extra}")
PY
exit $?
