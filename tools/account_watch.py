#!/usr/bin/env python3
"""Watch the accounts that change the Foundation's repository (BL-AC-01).

    python3 tools/account_watch.py [--activity FILE] [--today YYYY-MM-DD]

GitHub lists who pushed, merged or created a branch in the last 90 days. This reads that list and fails when:
- an account acts that is not on the approved list below: the maintainer's, the build agent's, Dependabot, GitHub Actions;
- main changed in any way but the maintainer's account merging a pull request;
- an account that should be in use has not acted for 90 days, so it is due to be disabled (evidence/access-policy.md).

The maintainer's account is known by the SHA-256 of its name, and never named here or in the output: this log is
public, and the Foundation shows its maintainer by role. A changed account name is a stranger until the list is updated. It sees only accounts that act: one that was given access and has done
nothing is found by the access review, not here. Reads GITHUB_TOKEN when set. Standard library only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
import urllib.request

REPO = os.environ.get("GITHUB_REPOSITORY", "baseline-foundation/baseline")
BUILD = "ao-build-agent"
KEEPER_SHA256 = "4ab782fad7133f497e79408fa42af8d35b0776d3d868929b2639b080f6cb7280"
BOTS = {"dependabot[bot]", "github-actions[bot]"}
# The build agent has worked from its own account since this moment. Before it, the agent acted through the maintainer's.
SINCE = "2026-12-30T15:35:00Z"
LIMIT_DAYS = 90
MERGES = {"pr_merge", "merge_queue_merge"}


def parse(t: str) -> dt.datetime:
    return dt.datetime.fromisoformat(t.replace("Z", "+00:00"))


def fetch() -> list[dict]:
    url = f"https://api.github.com/repos/{REPO}/activity?per_page=100&time_period=quarter"
    rows: list[dict] = []
    while url:
        req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "baseline"})
        if os.environ.get("GITHUB_TOKEN"):
            req.add_header("Authorization", "Bearer " + os.environ["GITHUB_TOKEN"])
        with urllib.request.urlopen(req, timeout=60) as r:  # nosec B310 - a fixed https address, and GitHub's own next links
            rows += json.load(r)
            m = re.search(r'<(https://api\.github\.com/[^>]+)>; rel="next"', r.headers.get("Link") or "")
            url = m.group(1) if m else ""
    return rows


def judge(rows: list[dict], now: dt.datetime) -> tuple[list[str], list[str]]:
    """(problems, notes). Raises on a row it cannot read: an unread row is not a clean one."""
    since = parse(SINCE)
    last: dict[str, dt.datetime] = {}
    problems, strangers, kept = [], set(), set()
    for r in rows:
        who = (r.get("actor") or {})["login"]
        when, kind, ref = parse(r["timestamp"]), r["activity_type"], r["ref"]
        keeper = hashlib.sha256(who.lower().encode()).hexdigest() == KEEPER_SHA256
        last[who] = max(when, last.get(who, when))
        if keeper:
            kept.add(who)
        if when < since:
            continue
        if not keeper and who != BUILD and who not in BOTS:
            strangers.add(who)
        if ref == "refs/heads/main" and not (keeper and kind in MERGES):
            name = "the maintainer's account" if keeper else "the build agent's account" if who == BUILD else "another account"
            problems.append(f"{name} changed main by {kind}, not by the maintainer merging a pull request ({when:%Y-%m-%d %H:%M} UTC)")
    if strangers:
        problems.append(f"{len(strangers)} account(s) acted that nobody approved; see the repository's Activity page")
    notes = []
    for name, accounts in (("the maintainer's account", kept), ("the build agent's account", {BUILD})):
        seen = [last[w] for w in accounts if w in last]
        if seen:
            days = (now - max(seen)).days
            notes.append(f"{name} last acted {days} day(s) ago")
            if days >= LIMIT_DAYS:
                problems.append(f"{name} has not acted for {days} days: disable it, or record why it is kept")
        elif now - since >= dt.timedelta(days=LIMIT_DAYS):
            problems.append(f"{name} has not acted for {LIMIT_DAYS} days: disable it, or record why it is kept")
    return problems, notes


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--activity", help="read the activity from this file instead of GitHub")
    ap.add_argument("--today", help="judge as of this day (for tests)")
    a = ap.parse_args(argv)
    now = parse(a.today + "T23:59:59Z") if a.today else dt.datetime.now(dt.timezone.utc)
    try:
        rows = json.load(open(a.activity, encoding="utf-8")) if a.activity else fetch()
        if not isinstance(rows, list) or not rows:
            raise ValueError("GitHub listed no activity at all")
        problems, notes = judge(rows, now)
    except Exception as exc:  # noqa: BLE001 - whatever went wrong, nothing was checked
        print(f"FAIL: the account watch could not read the repository's activity ({type(exc).__name__}: {exc})")
        return 1
    for n in notes:
        print("  " + n)
    for p in problems:
        print("FAIL: " + p)
    if not problems:
        print("ok: every account that acted is an approved one, main changed only by the maintainer merging, and none is due to be disabled")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
