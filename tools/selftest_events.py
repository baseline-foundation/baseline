#!/usr/bin/env python3
"""Self-test gate 17: the security event register check (BL-IR-02, Protocol §3.9).

Each case writes a register into a small git repository and runs the real check script on
it. Then each rule is broken in a scratch copy of the script, and the case that guards it
must change verdict: a rule no case can catch is a rule nobody knows still works.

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

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(HOME, "tools", "checks", "security_event_register.sh")
VALIDATOR = os.path.join(HOME, "tools", "baseline-validate.py")
REG = "evidence/security-events.json"
problems: list[str] = []
count = 0


def stamp(hours_ago: float) -> str:
    t = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours_ago)
    return t.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def day(days_ahead: int) -> str:
    return (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=days_ahead)).isoformat()


def repo(files: dict) -> str:
    d = tempfile.mkdtemp(prefix="bl-gate17-")
    for name, body in files.items():
        os.makedirs(os.path.dirname(os.path.join(d, name)) or d, exist_ok=True)
        with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
            fh.write(body if isinstance(body, str) else json.dumps(body))
    for a in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "fixture"]):
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=d,
                       check=True, capture_output=True)
    return d


HUMAN = {"kind": "human", "role": "Maintainer"}
AGENT = {"kind": "ai-agent", "name": "coding agent"}
AGENT_IN_ROLE = {"kind": "ai-agent", "role": "Maintainer"}     # an agent recorded in a closer's role


def closed_event(**over) -> dict:
    e = {
        "id": "EV-1", "detected_at": stamp(72), "summary": "Token printed to CI output.",
        "caused_by": "ai-agent",
        "assessment": {"assessed_at": stamp(70), "assessed_by": dict(HUMAN), "drafted_by": dict(AGENT),
                       "severity": "moderate", "incident": True, "reason": "A live credential was exposed."},
        "status": "closed",
        "closure": {"closed_at": stamp(48), "closed_by": dict(HUMAN), "actions": "Token revoked; line removed.",
                    "evidence": ["evidence/ev-1.txt", "https://example.org/run/1"],
                    "verified": "The revoked token is refused.", "independent": False,
                    "independence_note": "Sole accountable person; no independent closer."},
    }
    e.update(over)
    return e


def open_event(**over) -> dict:
    e = closed_event(id="EV-2", status="open", due=day(7))
    del e["closure"]
    e.update(over)
    return e


def register(*events, **over) -> dict:
    r = {"reviewed_at": stamp(1), "closers": ["Maintainer"], "independent_closer": False, "events": list(events)}
    r.update(over)
    return r


def with_(event: dict, path: str, value) -> dict:
    """A copy of event with the dotted path set to value (None deletes the key)."""
    e = copy.deepcopy(event)
    *parents, last = path.split(".")
    node = e
    for p in parents:
        node = node[p]
    if value is None:
        node.pop(last, None)
    else:
        node[last] = value
    return e


def run(reg, script: str = SCRIPT, files: dict | None = None) -> subprocess.CompletedProcess:
    content = reg if isinstance(reg, str) else json.dumps(reg)
    d = repo({**(files if files is not None else {"evidence/ev-1.txt": "run log\n"}), REG: content})
    return subprocess.run(["bash", script], cwd=d, capture_output=True, text=True,
                          env={**os.environ, "BASELINE_HOME": HOME})


def expect(label: str, reg, want: int, **kw) -> None:
    global count
    count += 1
    r = run(reg, **kw)
    if r.returncode != want:
        problems.append(f"{label}: exit {r.returncode}, expected {want}\n        {r.stdout.strip()[:400]}")


C = closed_event()
O = open_event()

# --- passes -----------------------------------------------------------------------------
expect("an empty register (a statement that nothing happened)", register(), 0)
expect("an agent-caused event assessed and closed by the one human, saying so", register(C), 0)
expect("an open event within its due date", register(O), 0)
expect("a new event not yet assessed, inside 72 hours", register(open_event(id="EV-3", detected_at=stamp(10),
                                                                              assessment=None, due=None)), 0)
expect("an independent closure where the register says one exists",
       register(with_(with_(C, "closure.independent", True), "closure.independence_note", None),
                independent_closer=True), 0)
expect("evidence cited with a #fragment", register(with_(C, "closure.evidence", ["evidence/ev-1.txt#L3"])), 0)

# --- the register itself ------------------------------------------------------------------
expect("no register at all", None, 1)
expect("not JSON", "{not json", 1)
expect("no events list", {k: v for k, v in register().items() if k != "events"}, 1)
expect("no reviewed_at", register(reviewed_at=None), 1)
expect("reviewed_at with no time-zone offset", register(reviewed_at=stamp(1)[:-1]), 1)
expect("no closers", register(closers=[]), 1)
expect("independent_closer not stated", register(independent_closer=None), 1)
expect("an event that is not an object", register("EV-1"), 1)
expect("the same id twice", register(C, with_(C, "summary", "again")), 1)

# --- an AI agent may draft, never decide (Protocol §3.9) ---------------------------------
expect("assessed by the agent", register(with_(C, "assessment.assessed_by", dict(AGENT))), 1)
expect("closed by the agent", register(with_(C, "closure.closed_by", dict(AGENT))), 1)
expect("closed by the agent, recorded in the closer's role", register(with_(C, "closure.closed_by", dict(AGENT_IN_ROLE))), 1)
expect("assessed by the agent, recorded in the closer's role",
       register(with_(C, "assessment.assessed_by", dict(AGENT_IN_ROLE))), 1)
expect("closed by someone whose kind is not stated", register(with_(C, "closure.closed_by", {"role": "Maintainer"})), 1)
expect("assessed by someone whose kind is not stated",
       register(with_(C, "assessment.assessed_by", {"role": "Maintainer"})), 1)
expect("closed by a human in a role not listed as a closer",
       register(with_(C, "closure.closed_by", {"kind": "human", "role": "Intern"})), 1)

# --- assessment -----------------------------------------------------------------------------
expect("unassessed for more than 72 hours", register(open_event(assessment=None, due=None, detected_at=stamp(80))), 1)
expect("closed without an assessment", register(with_(C, "assessment", None)), 1)
expect("no severity", register(with_(C, "assessment.severity", None)), 1)
expect("an unknown severity", register(with_(C, "assessment.severity", "meh")), 1)
expect("no decision on whether it is an incident", register(with_(C, "assessment.incident", None)), 1)
expect("no reason", register(with_(C, "assessment.reason", " ")), 1)
expect("assessed before it was detected", register(with_(C, "assessment.assessed_at", stamp(100))), 1)
expect("an unknown cause", register(with_(C, "caused_by", "gremlins")), 1)
expect("no summary", register(with_(C, "summary", None)), 1)
expect("detected in the future", register(with_(C, "detected_at", stamp(-48))), 1)

# --- open events ----------------------------------------------------------------------------
expect("open past its due date", register(open_event(due=day(-1))), 1)
expect("open and assessed with no due date", register(open_event(due=None)), 1)
expect("open but carrying a closure", register(with_(O, "closure", C["closure"])), 1)

# --- closure needs evidence -------------------------------------------------------------------
expect("closed with no closure record", register(with_(C, "closure", None)), 1)
expect("closed with no evidence", register(with_(C, "closure.evidence", [])), 1)
expect("closed citing a file that does not exist", register(with_(C, "closure.evidence", ["evidence/nope.txt"])), 1)
expect("closed citing a path outside the repository", register(with_(C, "closure.evidence", ["../etc/passwd"])), 1)
expect("closed citing an absolute path", register(with_(C, "closure.evidence", ["/etc/hostname"])), 1)
expect("closed citing a plain-http address", register(with_(C, "closure.evidence", ["http://example.org/x"])), 1)
expect("closed with no actions", register(with_(C, "closure.actions", "")), 1)
expect("closed with nothing saying what the evidence shows", register(with_(C, "closure.verified", None)), 1)
expect("closed before it was assessed", register(with_(C, "closure.closed_at", stamp(71))), 1)
expect("closed in the future", register(with_(C, "closure.closed_at", stamp(-48))), 1)

# --- independence is stated, not implied -------------------------------------------------------
expect("not independent, and no note saying so", register(with_(C, "closure.independence_note", None)), 1)
expect("claims an independent closer the register says does not exist",
       register(with_(C, "closure.independent", True)), 1)
expect("independence not stated", register(with_(C, "closure.independent", None)), 1)

# --- through the validator: freshness (Protocol §3.7) ----------------------------------------
d = repo({REG: json.dumps(register(reviewed_at=stamp(24 * 40)))})
out = os.path.join(d, ".a.json")
subprocess.run([sys.executable, VALIDATOR, "--target", d, "--fail-on", "never", "--out", out,
                "--report", os.path.join(d, ".r.md")], capture_output=True, check=False)
status = next(c for c in json.load(open(out))["checks"] if c["id"] == "chk-security-event-register")["status"]
count += 1
if status != "inconclusive":
    problems.append(f"a register reviewed 40 days ago (limit 31): got {status}, expected inconclusive")

# --- each rule is load-bearing: break it, and its case must notice ------------------------------
MUTATIONS = [
    ("agents allowed to decide", 'if kind != "human":', "if False:",
     register(with_(C, "closure.closed_by", dict(AGENT_IN_ROLE)))),
    ("closer roles not enforced", "elif who[\"role\"].strip() not in closers:", "elif False:",
     register(with_(C, "closure.closed_by", {"kind": "human", "role": "Intern"}))),
    ("evidence not required", "if not isinstance(ev, list) or not ev or not all(text(x) for x in ev):",
     "if False:", register(with_(C, "closure.evidence", []))),
    ("cited files not checked", "or os.path.commonpath([root, real]) != root):", "and False):",
     register(with_(C, "closure.evidence", ["evidence/nope.txt"]))),
    ("overdue open events pass", "elif due < today:", "elif False:", register(open_event(due=day(-1)))),
    ("unassessed events pass", "elif (now - detected).total_seconds() / 3600 > GRACE_H:", "elif False:",
     register(open_event(assessment=None, due=None, detected_at=stamp(80)))),
    ("silent self-closure", 'elif not ind and not text(c.get("independence_note")):', "elif False:",
     register(with_(C, "closure.independence_note", None))),
    ("false independence", "elif ind and not independent_closer:", "elif False:",
     register(with_(C, "closure.independent", True))),
    ("closure order unchecked", "elif assessed_at is not None and closed_at < assessed_at:", "elif False:",
     register(with_(C, "closure.closed_at", stamp(71)))),
    ("no statement of what evidence shows", 'if not text(c.get("verified")):', "if False:",
     register(with_(C, "closure.verified", None))),
]
original = open(SCRIPT, encoding="utf-8").read()
scratch = tempfile.mkdtemp(prefix="bl-gate17-mut-")
caught = 0
for what, old, new, reg in MUTATIONS:
    if original.count(old) != 1:
        problems.append(f"mutation '{what}': its target text is not in the script exactly once")
        continue
    path = os.path.join(scratch, "mutant.sh")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(original.replace(old, new))
    if run(reg).returncode != 1:
        problems.append(f"mutation '{what}': the unmutated script did not fail its case")
    elif run(reg, script=path).returncode == 1:
        problems.append(f"mutation '{what}' went unnoticed: the case still fails with the rule removed")
    else:
        caught += 1
shutil.rmtree(scratch, ignore_errors=True)

if problems:
    for p in problems:
        print(f"  FAIL {p}")
    sys.exit(1)
print(f"  ok   {count} cases: agents draft but never assess or close; closures need evidence that exists; "
      f"overdue and unassessed events fail; one-person closures say so; stale registers are inconclusive; "
      f"{caught} of {len(MUTATIONS)} mutations caught")
