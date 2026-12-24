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


class Link(str):
    """A fixture entry committed as a symbolic link to this target."""


def repo(files: dict) -> str:
    d = tempfile.mkdtemp(prefix="bl-gate17-")
    for name, body in files.items():
        os.makedirs(os.path.dirname(os.path.join(d, name)) or d, exist_ok=True)
        if isinstance(body, Link):
            os.symlink(str(body), os.path.join(d, name))
            continue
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


def run(reg, script: str = SCRIPT, files: dict | None = None, after=None, nogit=False) -> subprocess.CompletedProcess:
    content = reg if isinstance(reg, str) else json.dumps(reg)
    d = repo({**(files if files is not None else {"evidence/ev-1.txt": "run log\n"}), REG: content})
    if nogit:
        shutil.rmtree(os.path.join(d, ".git"))      # a zip copy: no repository at all
    if after:
        after(d)                    # change the work tree after the commit (untracked files, links)
    return subprocess.run(["bash", script], cwd=d, capture_output=True, text=True,
                          env={**os.environ, "BASELINE_HOME": HOME})


def expect(label: str, reg, want: int, **kw) -> None:
    global count
    count += 1
    r = run(reg, **kw)
    if r.returncode != want or (want == 1 and not r.stdout.startswith("FAIL")):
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


# --- 0.9.0 review: malformed input fails, never inconclusive (an attestation could answer that)
expect("caused_by given as a list", register(with_(C, "caused_by", ["ai-agent"])), 1)
expect("severity given as an object", register(with_(C, "assessment.severity", {"x": 1})), 1)
expect("status given as a list", register(with_(C, "status", ["closed"])), 1)
expect("a NUL in an evidence path", register(with_(C, "closure.evidence", ["evidence/ev-1.txt\u0000x"])), 1)
expect("nesting deep enough to exhaust the parser", "[" * 100000, 1)
expect("a duplicate key (ai-agent, then human)",
       json.dumps(register(C)).replace('"closed_by": {"kind": "human"', '"closed_by": {"kind": "ai-agent", "kind": "human"'), 1)
expect("reviewed_at in the future", register(reviewed_at=stamp(-48)), 1)

# --- evidence must be something the repository tracks, or a real https address -------------
for label, ref in (("https:// with no host", "https://"), ("https:// and a space", "https:// "),
                   ("https://#", "https://#"), (".git/HEAD", ".git/HEAD"), ("the register itself", REG),
                   ("./evidence/ev-1.txt", "./evidence/ev-1.txt")):
    expect(f"evidence {label}", register(with_(C, "closure.evidence", [ref])), 1)


def untracked(d):
    with open(os.path.join(d, "evidence", "late.txt"), "w") as fh:
        fh.write("written after the commit\n")


def link_out(d):
    os.symlink("/etc/hostname", os.path.join(d, "evidence", "out.txt"))


expect("evidence that is an untracked file", register(with_(C, "closure.evidence", ["evidence/late.txt"])), 1, after=untracked)
expect("evidence that is a gitignored file",
       register(with_(C, "closure.evidence", ["build/out.log"])), 1,
       files={".gitignore": "build/\n", "build/out.log": "x\n", "evidence/ev-1.txt": "run log\n"})


def tracked_link_out(d):
    os.remove(os.path.join(d, "evidence", "ev-1.txt"))
    os.symlink("/etc/hostname", os.path.join(d, "evidence", "ev-1.txt"))


expect("tracked evidence replaced by a link out of the repository", register(C), 1, after=tracked_link_out)

# --- assessment: on time, by an accountable role ------------------------------------------
expect("assessed 27 days after it was detected",
       register(with_(with_(C, "detected_at", stamp(24 * 30)), "assessment.assessed_at", stamp(24 * 3))), 1)
expect("assessed by a human in a role that is not a closer",
       register(with_(C, "assessment.assessed_by", {"kind": "human", "role": "Intern"})), 1)
expect("a role made only of invisible characters", register(with_(C, "closure.closed_by", {"kind": "human", "role": "\u200b"}),
                                                              closers=["\u200b"]), 1)
expect("ids differing only by a trailing space", register(C, with_(C, "id", "EV-1 ")), 1)

# --- due dates ------------------------------------------------------------------------------
expect("due in the year 9999", register(open_event(due="9999-12-31")), 1)
expect("due before it was detected", register(open_event(detected_at=stamp(24 * 5), due=day(-6))), 1)
expect("a new, unassessed event already past a due date it was given",
       register(open_event(id="EV-3", detected_at=stamp(10), assessment=None, due=day(-1))), 1)
expect("due that is not a date", register(open_event(due="soon")), 1)


# --- second review: links, committed state, addresses, exact kinds, no git ------------------
LINK_TO_REGISTER = {"evidence/ev-1.txt": "run log\n", "evidence/l.txt": Link("security-events.json")}
expect("a committed link to the register", register(with_(C, "closure.evidence", ["evidence/l.txt"])), 1,
       files=LINK_TO_REGISTER)
expect("a committed link out of the repository", register(with_(C, "closure.evidence", ["evidence/out.txt"])), 1,
       files={"evidence/ev-1.txt": "run log\n", "evidence/out.txt": Link("/etc/hostname")})
expect("a committed link into .git", register(with_(C, "closure.evidence", ["evidence/h.txt"])), 1,
       files={"evidence/ev-1.txt": "run log\n", "evidence/h.txt": Link("../.git/HEAD")})


def staged_only(d):
    with open(os.path.join(d, "evidence", "staged.txt"), "w") as fh:
        fh.write("added, never committed\n")
    subprocess.run(["git", "add", "evidence/staged.txt"], cwd=d, check=True, capture_output=True)


def modified(d):
    with open(os.path.join(d, "evidence", "ev-1.txt"), "a") as fh:
        fh.write("changed after the commit\n")


expect("evidence staged but never committed", register(with_(C, "closure.evidence", ["evidence/staged.txt"])), 1, after=staged_only)
expect("evidence changed since it was committed", register(C), 1, after=modified)


def sub_repo_modified(d):
    os.makedirs(os.path.join(d, "sub", "evidence"))
    shutil.copy(os.path.join(d, REG), os.path.join(d, "sub", REG))
    shutil.copy(os.path.join(d, "evidence", "ev-1.txt"), os.path.join(d, "sub", "evidence", "ev-1.txt"))
    for a in (["add", "-A"], ["commit", "-qm", "sub"]):
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=d, check=True, capture_output=True)
    open(os.path.join(d, "sub", "evidence", "ev-1.txt"), "a").write("changed after the commit\n")


def in_sub(reg, after):
    d = repo({"evidence/ev-1.txt": "run log\n", REG: json.dumps(reg)})
    after(d)
    return subprocess.run(["bash", SCRIPT], cwd=os.path.join(d, "sub"), capture_output=True, text=True,
                          env={**os.environ, "BASELINE_HOME": HOME})


count += 1
if in_sub(register(C), sub_repo_modified).returncode != 1:
    problems.append("in a subfolder: evidence changed since its commit passed")


def sub_repo_clean(d):
    sub_repo_modified(d)
    subprocess.run(["git", "checkout", "--", "sub/evidence/ev-1.txt"], cwd=d, check=True)


count += 1
if in_sub(register(C), sub_repo_clean).returncode != 0:
    problems.append("in a subfolder: a sound register with committed evidence did not pass")
for label, ref in (("a space in the host", "https://a b"), ("a host of -", "https://-"), ("a host of .", "https://."),
                   ("an out-of-range port", "https://example.org:99999"), ("credentials", "https://user:pw@example.org/x"),
                   ("a trailing slash on a file", "evidence/ev-1.txt/"), ("a doubled slash", "evidence//ev-1.txt")):
    expect(f"evidence with {label}", register(with_(C, "closure.evidence", [ref])), 1)
expect("evidence https://example.org/path is accepted", register(with_(C, "closure.evidence", ["https://example.org/path"])), 0)
for label, kind in (("padded", " human "), ("zero-width inside", "hu\u200bman"), ("capitalised", "Human")):
    expect(f"a {label} 'human' kind", register(with_(C, "closure.closed_by", {"kind": kind, "role": "Maintainer"})), 1)
expect("a register over 5 MB", json.dumps(register()) + " " * (5 * 1024 * 1024), 1)

# with no git at all (a zip copy): the register is still judged; only file evidence waits
expect("no git: an unreadable register fails", "{not json", 1, nogit=True)
expect("no git: a closure by an agent fails", register(with_(C, "closure.closed_by", dict(AGENT_IN_ROLE))), 1, nogit=True)
expect("no git: an empty register passes", register(), 0, nogit=True)
expect("no git: a sound register citing a file is inconclusive", register(C), 2, nogit=True)
expect("no git: a sound register citing only https passes",
       register(with_(C, "closure.evidence", ["https://example.org/run/1"])), 0, nogit=True)

# --- through the validator: freshness (Protocol §3.7) ----------------------------------------
d = repo({REG: json.dumps(register(reviewed_at=stamp(24 * 40)))})
out = os.path.join(d, ".a.json")
subprocess.run([sys.executable, VALIDATOR, "--target", d, "--fail-on", "never", "--out", out,
                "--report", os.path.join(d, ".r.md")], capture_output=True, check=False)
row = next(c for c in json.load(open(out))["checks"] if c["id"] == "chk-security-event-register")
count += 1
if row["status"] != "inconclusive" or (row.get("evidence_freshness") or {}).get("stale") is not True:
    problems.append(f"a register reviewed 40 days ago (limit 31): got {row['status']} "
                    f"(freshness {row.get('evidence_freshness')}), expected inconclusive for staleness")


def validate(files: dict) -> dict:
    d = repo(files)
    out = os.path.join(d, ".a.json")
    subprocess.run([sys.executable, VALIDATOR, "--target", d, "--fail-on", "never", "--out", out,
                    "--report", os.path.join(d, ".r.md")], capture_output=True, check=False)
    a = json.load(open(out))
    return {c["id"]: c["status"] for c in a["checks"]} | {c["id"]: c["status"] for c in a["controls"]}


ATT = {"answer": "yes", "attested_by": "Claude (AI agent)", "attested_on": day(0),
       "evidence": ["evidence/security-events.json"]}
st = validate({REG: json.dumps(register()),
               "attestations/chk-event-closure-evidence.json": json.dumps(
                   {**ATT, "check": "chk-event-closure-evidence", "attester_kind": "ai-agent"})})
count += 1
if st["chk-event-closure-evidence"] != "inconclusive":
    problems.append(f"an attestation recording an AI agent as attester: got {st['chk-event-closure-evidence']}, expected inconclusive")
st = validate({REG: json.dumps(register(with_(with_(C, "caused_by", ["ai-agent"]), "closure.closed_by",
                                              {"kind": "ai-agent", "role": "Maintainer"}))),
               "evidence/ev-1.txt": "run log\n",
               "attestations/chk-security-event-register.json": json.dumps(
                   {**ATT, "attested_by": "Maintainer", "check": "chk-security-event-register"})})
count += 1
if st["chk-security-event-register"] != "fail":
    problems.append(f"a malformed register with an attestation beside it: got {st['chk-security-event-register']}, expected fail")

# --- each rule is load-bearing: break it, and its case must notice ------------------------------
MUTATIONS = [
    ("agents allowed to decide", 'if kind != "human":', "if False:",
     register(with_(C, "closure.closed_by", dict(AGENT_IN_ROLE)))),
    ("evidence not required", "if not isinstance(ev, list) or not ev:",
     "if False:", register(with_(C, "closure.evidence", []))),
    ("links to .git or the register followed", "or real == REGISTER or not os.path.isfile(real)):", "or not os.path.isfile(real)):",
     (register(with_(C, "closure.evidence", ["evidence/l.txt"])), {"files": LINK_TO_REGISTER})),
    ("credentials in an https address", "if (u.scheme != \"https\" or u.username is not None", "if (u.scheme != \"https\"",
     register(with_(C, "closure.evidence", ["https://user:pw@example.org/x"]))),
    ("near-miss kinds normalised", 'kind = who.get("kind")', 'kind = clean(who.get("kind"))',
     register(with_(C, "closure.closed_by", {"kind": " human ", "role": "Maintainer"}))),
    ("broken registers inconclusive without git", "git_ok=1\n", "git_ok=1\n[ -d .git ] || { echo 'INCONCLUSIVE: no git'; exit 2; }\n",
     ("{not json", {"nogit": True})),
    ("overdue open events pass", "if due < today:", "if False:", register(open_event(due=day(-1)))),
    ("unassessed events pass", "elif now - detected > GRACE:", "elif False:",
     register(open_event(assessment=None, due=None, detected_at=stamp(80)))),
    ("silent self-closure", 'elif not ind and not text(c.get("independence_note")):', "elif False:",
     register(with_(C, "closure.independence_note", None))),
    ("false independence", "elif ind and not independent_closer:", "elif False:",
     register(with_(C, "closure.independent", True))),
    ("closure order unchecked", "elif assessed_at is not None and closed_at < assessed_at:", "elif False:",
     register(with_(C, "closure.closed_at", stamp(71)))),
    ("no statement of what evidence shows", 'if not text(c.get("verified")):', "if False:",
     register(with_(C, "closure.verified", None))),
    ("symlinks followed out of the repository", "real = os.path.realpath(norm)", "real = os.path.abspath(norm)",
     (register(with_(C, "closure.evidence", ["evidence/out.txt"])),
      {"files": {"evidence/ev-1.txt": "run log\n", "evidence/out.txt": Link("/etc/hostname")}})),
    ("uncommitted files accepted as evidence", "if norm not in COMMITTED or norm in CHANGED:", "if False:",
     (register(with_(C, "closure.evidence", ["evidence/late.txt"])), {"after": untracked})),
    ("https without a real host", 'or not HOST.match(host.rstrip("."))):', "):",
     register(with_(C, "closure.evidence", ["https://"]))),
    ("late assessments pass", "elif assessed_at - detected > GRACE:", "elif False:",
     register(with_(with_(C, "detected_at", stamp(24 * 30)), "assessment.assessed_at", stamp(24 * 3)))),
    ("assessor role unchecked", "if role not in closers:", "if False:",
     register(with_(C, "assessment.assessed_by", {"kind": "human", "role": "Intern"}))),
    ("duplicate keys accepted", "raise ValueError(f\"the key", "print(f\"the key",
     json.dumps(register(C)).replace('"closed_by": {"kind": "human"', '"closed_by": {"kind": "ai-agent", "kind": "human"')),
    ("reviewed_at in the future accepted", "if reviewed > now + SKEW:", "if False:", register(reviewed_at=stamp(-48))),
    ("due dates unbounded", "if due > (detected + MAX_OPEN).date():", "if False:", register(open_event(due="9999-12-31"))),
]
original = open(SCRIPT, encoding="utf-8").read()
scratch = tempfile.mkdtemp(prefix="bl-gate17-mut-")
caught = 0
for what, old, new, case in MUTATIONS:
    reg, kw = case if isinstance(case, tuple) else (case, {})
    if original.count(old) != 1:
        problems.append(f"mutation '{what}': its target text is not in the script exactly once")
        continue
    path = os.path.join(scratch, "mutant.sh")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(original.replace(old, new))
    if run(reg, **kw).returncode != 1:
        problems.append(f"mutation '{what}': the unmutated script did not fail its case")
    elif (m := run(reg, script=path, **kw)).returncode == 1:
        problems.append(f"mutation '{what}' went unnoticed: the case still fails with the rule removed\n        {m.stdout.strip()[:300]}")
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
