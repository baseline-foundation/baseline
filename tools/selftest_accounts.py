#!/usr/bin/env python3
"""Self-test of tools/account_watch.py: each thing it must notice, and a clean list it must pass."""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import account_watch as w  # noqa: E402

w.KEEPER_SHA256 = hashlib.sha256(b"keeper").hexdigest()   # a made-up maintainer

NOW = w.parse("2027-02-01T00:00:00Z")
MAIN, WORK = "refs/heads/main", "refs/heads/work"


def row(who, kind, ref, when="2027-01-20T00:00:00Z"):
    return {"actor": {"login": who}, "activity_type": kind, "ref": ref, "timestamp": when}


GOOD = [row("keeper", "pr_merge", MAIN), row(w.BUILD, "branch_creation", WORK), row("dependabot[bot]", "push", WORK),
        row("former", "push", WORK, "2026-12-01T00:00:00Z")]
CASES = [
    ("a clean list passes", GOOD, NOW, None),
    ("the build account merging", GOOD + [row(w.BUILD, "pr_merge", MAIN)], NOW, "the build agent's account changed main"),
    ("the build account pushing to main", GOOD + [row(w.BUILD, "push", MAIN)], NOW, "the build agent's account changed main"),
    ("an account nobody approved", GOOD + [row("stranger", "push", WORK)], NOW, "1 account(s) acted that nobody approved"),
    ("a second account merging", GOOD + [row("second", "pr_merge", MAIN)], NOW, "another account changed main"),
    ("a stranger as the only one who merged", GOOD[1:] + [row("stranger", "pr_merge", MAIN)], NOW, "another account changed main"),
    ("a bot nobody approved merging", GOOD + [row("odd[bot]", "pr_merge", MAIN)], NOW, "another account changed main"),
    ("a bot nobody approved pushing a branch", GOOD + [row("odd[bot]", "push", WORK)], NOW, "acted that nobody approved"),
    ("an approved bot merging", GOOD + [row("dependabot[bot]", "pr_merge", MAIN)], NOW, "another account changed main"),
    ("the maintainer pushing past a pull request", GOOD + [row("keeper", "force_push", MAIN)], NOW, "maintainer's account changed main by force_push"),
    ("a maintainer never seen", [GOOD[1]], w.parse("2027-06-02T00:00:00Z"), "the maintainer's account has not acted"),
    ("an unused build account", [row("keeper", "pr_merge", MAIN, "2027-06-01T00:00:00Z"), GOOD[1]], w.parse("2027-06-02T00:00:00Z"),
     "build agent's account has not acted"),
    ("a build account never seen", [row("keeper", "pr_merge", MAIN, "2027-06-01T00:00:00Z")], w.parse("2027-06-02T00:00:00Z"),
     "build agent's account has not acted"),
    ("an unused maintainer's account", [GOOD[0], row(w.BUILD, "push", WORK, "2027-06-01T00:00:00Z")], w.parse("2027-06-02T00:00:00Z"),
     "maintainer's account has not acted"),
]
bad = []
for name, rows, now, want in CASES:
    problems, notes = w.judge(rows, now)
    said = " | ".join(problems + notes)
    if (want is None and problems) or (want is not None and want not in said):
        bad.append(f"{name}: said {said!r}")
    if "keeper" in said or "stranger" in said or "second" in said or "odd[" in said:
        bad.append(f"{name}: names an account")
for name, rows in (("a row with no actor", [{"activity_type": "push", "ref": MAIN, "timestamp": "2027-01-20T00:00:00Z"}]),
                   ("a row with no time", [{"actor": {"login": "x"}, "activity_type": "push", "ref": MAIN}])):
    try:
        w.judge(rows, NOW)
        bad.append(f"{name} was read as clean")
    except (KeyError, ValueError):
        pass
if bad:
    print("account watch FAILED:\n  " + "\n  ".join(bad))
    sys.exit(1)
print(f"  ok   account watch: {len(CASES) + 2} cases; strangers, bots nobody approved, any change to main but the maintainer's merge, and unused accounts are noticed, "
      "nobody is named, and a list it cannot read is never clean")
