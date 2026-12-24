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
# "closers" lists the accountable roles: the only roles that may assess or close an event.
# The register is the organization's own statement, so the roles in it are self-declared;
# whether they are real and accountable is for the judgment check and an assessor.
#
# It fails when the register, or any event in it:
#   - is malformed: wrong types, a duplicate JSON key, a duplicate id;
#   - has reviewed_at in the future;
#   - is older than 72 hours and not assessed, or was assessed more than 72 hours after it
#     was detected;
#   - was assessed or closed by anyone but a human in one of the closer roles (an AI agent
#     may draft, never decide: Protocol §3.9);
#   - is open with no due date (once assessed), or past its due date, or with a due date
#     before it was detected or more than a year after;
#   - is closed without the actions taken, at least one piece of evidence, and a statement
#     of what the evidence shows; evidence is a file tracked in the repository (not under
#     .git/, not the register itself) or an https address with a host;
#   - is closed as independent when the register says no independent closer exists, or
#     not independent with no note saying so (a one-person organization says so; it does
#     not imply a separation it lacks);
#   - has times out of order, in the future, or without a time-zone offset.
# Malformed input is a failure, never inconclusive: an inconclusive result can be answered
# by attestation (Protocol §6.16), and a register too broken to read is not evidence.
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
# Files git tracks, NUL-separated: evidence must be something the repository records.
tracked=$(mktemp) || { echo "INCONCLUSIVE: could not create a temporary file"; exit 2; }
trap 'rm -f "$tracked"' EXIT
if ! git -c core.quotePath=false ls-files -z > "$tracked" 2>/dev/null; then
  echo "INCONCLUSIVE: not a git repository, so cited evidence cannot be checked against tracked files"
  exit 2
fi
python3 -I - "$file" "$tracked" <<'PY'
import datetime as dt, json, os, sys, unicodedata, urllib.parse
path, tracked_list = sys.argv[1], sys.argv[2]
def unexpected(kind, value, tb):
    # A register this check cannot interpret is not evidence of anything: fail, never
    # inconclusive, which an attestation could answer (Protocol §6.16).
    print(f"FAIL: {path} could not be interpreted ({kind.__name__}: {value})")
    sys.exit(1)
sys.excepthook = unexpected

with open(tracked_list, "rb") as fh:
    TRACKED = {p.decode("utf-8", "surrogateescape") for p in fh.read().split(b"\0") if p}

def clean(v):
    """A string with invisible format characters removed and whitespace trimmed, or None."""
    if not isinstance(v, str):
        return None
    v = "".join(ch for ch in v if unicodedata.category(ch) != "Cf").strip()
    return v or None

def text(v):
    return clean(v) is not None

def when(v):
    """An ISO 8601 time with an explicit offset. A time with no offset is rejected: read
    as UTC it can be hours wrong, and the check cannot know."""
    v = clean(v)
    if v is None:
        return None
    try:
        d = dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else None

def day(v):
    """A calendar date (YYYY-MM-DD), or a time with an offset (its UTC date)."""
    v2 = clean(v)
    if v2 is None:
        return None
    try:
        return dt.date.fromisoformat(v2)
    except ValueError:
        t = when(v2)
        return t.astimezone(dt.timezone.utc).date() if t else None

def no_duplicate_keys(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise ValueError(f"the key {k!r} appears twice in one object; readers disagree on which counts")
        seen.add(k)
    return dict(pairs)

SEVERITIES = {"low", "moderate", "high", "critical"}
CAUSES = {"ai-agent", "person", "external", "system", "unknown"}
GRACE = dt.timedelta(hours=72)        # time allowed to assess a new event
SKEW = dt.timedelta(minutes=5)        # clock skew allowed on "not in the future"
MAX_OPEN = dt.timedelta(days=366)     # the furthest a due date may be set past detection

try:
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh, object_pairs_hook=no_duplicate_keys)
except (OSError, ValueError, RecursionError) as e:
    print(f"FAIL: {path} is not readable JSON ({e})"); sys.exit(1)
if not isinstance(doc, dict):
    print(f"FAIL: {path} is not a register object"); sys.exit(1)
events = doc.get("events")
if not isinstance(events, list):
    print(f"FAIL: {path} has no events list (an empty list states that no events occurred)"); sys.exit(1)
now = dt.datetime.now(dt.timezone.utc)
today = now.date()
reviewed = when(doc.get("reviewed_at"))
if reviewed is None:
    print(f"FAIL: {path} has no reviewed_at time with a time-zone offset, so it does not say when it was last confirmed complete"); sys.exit(1)
if reviewed > now + SKEW:
    print(f"FAIL: {path} has reviewed_at in the future"); sys.exit(1)
closers = doc.get("closers")
if not isinstance(closers, list) or not closers or not all(text(c) for c in closers):
    print(f"FAIL: {path} names no closers: the accountable roles allowed to assess and close an event"); sys.exit(1)
closers = {clean(c) for c in closers}
independent_closer = doc.get("independent_closer")
if not isinstance(independent_closer, bool):
    print(f"FAIL: {path} does not say whether anyone independent of the work can close an event (independent_closer: true or false)"); sys.exit(1)

problems, seen = [], set()
counts = {"open": 0, "closed": 0, "unassessed": 0}

def decider(who, what, name):
    """who must be a human in one of the closer roles. Returns a problem or None."""
    if not isinstance(who, dict):
        return f"{name}: {what} does not say who (kind and role)"
    kind = clean(who.get("kind"))
    if kind != "human":
        return (f"{name}: {what} is recorded as {who.get('kind')!r}; an AI agent may draft an assessment "
                f"or a closure, but a human must make it (Protocol §3.9)")
    role = clean(who.get("role"))
    if role is None:
        return f"{name}: {what} names no role"
    if role not in closers:
        return f"{name}: {what} is by {role!r}, which is not one of the closer roles ({', '.join(sorted(closers))})"
    return None

def evidence_problem(name, x):
    x = clean(x)
    if x is None:
        return f"{name}: an empty evidence entry"
    if "\0" in x:
        return f"{name}: evidence {x!r} contains a NUL character"
    if "://" in x:
        u = urllib.parse.urlsplit(x)
        if u.scheme != "https" or not u.hostname:
            return f"{name}: evidence {x!r} is not an https address with a host"
        return None
    ref = x.split("#", 1)[0]
    norm = os.path.normpath(ref) if ref else ""
    if (not ref or os.path.isabs(ref) or ".." in ref.split("/") or norm != ref.rstrip("/")
            or norm.split("/")[0] == ".git" or norm == path):
        return f"{name}: evidence {x!r} is not a file in this repository other than the register"
    if norm not in TRACKED:
        return f"{name}: evidence {x!r} is not a file git tracks in this repository"
    root = os.path.realpath(".")
    real = os.path.realpath(norm)
    if not os.path.isfile(real) or os.path.commonpath([root, real]) != root:
        return f"{name}: evidence {x!r} does not resolve to a file inside this repository"
    return None

for i, e in enumerate(events):
    if not isinstance(e, dict):
        problems.append(f"event {i + 1}: not an event object"); continue
    eid = clean(e.get("id"))
    name = eid or f"event {i + 1}"
    if eid is None:
        problems.append(f"{name}: no id")
    elif eid in seen:
        problems.append(f"{name}: id used twice")
    seen.add(eid)
    detected = when(e.get("detected_at"))
    if detected is None:
        problems.append(f"{name}: no detected_at time with a time-zone offset"); continue
    if detected > now + SKEW:
        problems.append(f"{name}: detected_at is in the future"); continue
    if not text(e.get("summary")):
        problems.append(f"{name}: no summary of what happened")
    cause = e.get("caused_by")
    if not isinstance(cause, str) or cause not in CAUSES:
        problems.append(f"{name}: caused_by must be one of {', '.join(sorted(CAUSES))}")
    status = e.get("status")
    if not isinstance(status, str) or status not in ("open", "closed"):
        problems.append(f"{name}: status must be open or closed"); continue
    counts[status] += 1

    a = e.get("assessment")
    assessed_at = None
    if a is None:
        if status == "closed":
            problems.append(f"{name}: closed without ever being assessed")
        elif now - detected > GRACE:
            problems.append(f"{name}: detected {(now - detected).days} day(s) ago and still not assessed (allowed: 72 hours)")
        else:
            counts["unassessed"] += 1
    elif not isinstance(a, dict):
        problems.append(f"{name}: assessment is not an object")
    else:
        p = decider(a.get("assessed_by"), "the assessment", name)
        if p: problems.append(p)
        assessed_at = when(a.get("assessed_at"))
        if assessed_at is None:
            problems.append(f"{name}: assessment has no assessed_at time with a time-zone offset")
        elif assessed_at < detected:
            problems.append(f"{name}: assessed before it was detected")
        elif assessed_at > now + SKEW:
            problems.append(f"{name}: assessed_at is in the future")
        elif assessed_at - detected > GRACE:
            problems.append(f"{name}: assessed {(assessed_at - detected).days} day(s) after it was detected (allowed: 72 hours)")
        sev = a.get("severity")
        if not isinstance(sev, str) or sev not in SEVERITIES:
            problems.append(f"{name}: assessment severity must be one of {', '.join(sorted(SEVERITIES))}")
        if not isinstance(a.get("incident"), bool):
            problems.append(f"{name}: assessment does not decide whether it is an incident (incident: true or false)")
        if not text(a.get("reason")):
            problems.append(f"{name}: assessment gives no reason")

    if status == "open":
        if e.get("closure") is not None:
            problems.append(f"{name}: open but carries a closure")
        raw_due = e.get("due")
        due = day(raw_due)
        if raw_due is not None and due is None:
            problems.append(f"{name}: due is not a date")
        elif due is None and a is not None:
            problems.append(f"{name}: open and assessed with no due date")
        elif due is not None:
            if due < today:
                problems.append(f"{name}: open past its due date ({due.isoformat()})")
            if due < detected.astimezone(dt.timezone.utc).date():
                problems.append(f"{name}: due before it was detected")
            if due > (detected + MAX_OPEN).date():
                problems.append(f"{name}: due more than a year after it was detected ({due.isoformat()})")
        continue

    c = e.get("closure")
    if not isinstance(c, dict):
        problems.append(f"{name}: closed with no closure record"); continue
    p = decider(c.get("closed_by"), "the closure", name)
    if p: problems.append(p)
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
    if not isinstance(ev, list) or not ev:
        problems.append(f"{name}: closed with no evidence")
    else:
        for x in ev:
            p = evidence_problem(name, x)
            if p: problems.append(p)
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
