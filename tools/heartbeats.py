#!/usr/bin/env python3
"""
Write the record that the Foundation's automated controls are still running (BL-CA-01).

    python3 tools/heartbeats.py [--out evidence/control-heartbeats.json]

Each automated control is a GitHub Actions workflow on a schedule. This asks GitHub for
each one's last successful run on main and writes evidence/control-heartbeats.json in the
form chk-control-heartbeats reads (evidence/README.md): the interval each control is meant
to run at, and when it last succeeded. Nothing in the record is typed by hand; every
time in it comes from GitHub's own run history.

The daily heartbeat watch (.github/workflows/heartbeat-watch.yml) runs this and then
chk-control-heartbeats on the result. A control GitHub has disabled fails the watch the
next day; one that has stopped succeeding fails it once its last success is more than
twice its interval old (two days for a daily control, fourteen for a weekly one). The
watch then opens an issue in the repository, so the failure reaches whoever watches it.
The record committed with each release is the same file, written the same way.

A workflow GitHub has disabled is reported as such and given no last success, so it fails
at once rather than when its last run grows old.

Reads GITHUB_TOKEN when set (the Actions token, read-only); without it, GitHub's public
API is used, which works for this public repository. Standard library only.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import urllib.parse
import urllib.request

REPO = os.environ.get("GITHUB_REPOSITORY", "baseline-foundation/baseline")
API = "https://api.github.com"

# The automated controls, what each one does, and how often it is meant to run. The
# interval is the schedule's; chk-control-heartbeats fails a control whose last success
# is more than twice that old, which allows one missed or failed run.
CONTROLS = [
    {"name": "self-test and reference validator (each change, and weekly)",
     "workflow": ".github/workflows/self-validate.yml", "interval_days": 7},
    {"name": "code analysis, Bandit and ShellCheck (each change, and weekly)",
     "workflow": ".github/workflows/code-analysis.yml", "interval_days": 7},
    {"name": "live site matches main byte for byte (daily)",
     "workflow": ".github/workflows/site-check.yml", "interval_days": 1},
    {"name": "heartbeat watch (daily)",
     "workflow": ".github/workflows/heartbeat-watch.yml", "interval_days": 1},
    {"name": "upstream standards currency check (monthly)",
     "workflow": ".github/workflows/upstream-check.yml", "interval_days": 31},
    {"name": "advisory watch, weaknesses being used in attacks (weekly)",
     "workflow": ".github/workflows/advisory-watch.yml", "interval_days": 7},
    # hourly-pages.yml and host-files.yml join this list in the release after they first run: a control with no run yet
    # fails the record.
    {"name": "Dependabot update scan (weekly)",
     "workflow": "dynamic/dependabot/dependabot-updates", "interval_days": 7},
]


OWN_EVENTS = {"schedule", "push", "workflow_dispatch", "dynamic"}


def get(path: str, params: dict | None = None) -> dict:
    url = f"{API}{path}" + (("?" + urllib.parse.urlencode(params)) if params else "")
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
               "User-Agent": "baseline-heartbeats/1.0"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if urllib.parse.urlsplit(url).scheme != "https":      # never file:// or another scheme
        raise ValueError(f"refusing to fetch a non-https address: {url}")
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", default="evidence/control-heartbeats.json")
    args = ap.parse_args()

    workflows = {w["path"]: w for w in get(f"/repos/{REPO}/actions/workflows", {"per_page": 100})["workflows"]}
    # Inside the heartbeat watch, leave the watch itself out: it cannot vouch for itself,
    # and before its first success it would fail for want of one, and so never succeed.
    # The record committed with a release, written outside it, does include the watch.
    me = os.environ.get("GITHUB_WORKFLOW_REF", "").split("@", 1)[0]
    me = me[len(REPO) + 1:] if me.startswith(REPO + "/") else ""
    jobs, problems = [], []
    for c in CONTROLS:
        if c["workflow"] == me:
            continue
        job = {"name": c["name"], "interval_days": c["interval_days"], "source": c["workflow"]}
        w = workflows.get(c["workflow"])
        if w is None:
            job["last_success"] = None
            job["note"] = "no such workflow in the repository"
        elif w.get("state") != "active":
            job["last_success"] = None
            job["note"] = f"GitHub reports this workflow as {w.get('state')}"
        else:
            runs = get(f"/repos/{REPO}/actions/workflows/{w['id']}/runs",
                       {"branch": "main", "status": "success", "per_page": 50}).get("workflow_runs", [])
            # Only runs of main's own code count: a schedule, a push to main, a run started
            # by hand, or Dependabot's. A pull request from a fork whose branch happens to be
            # called main runs the fork's code and is not a heartbeat of this repository.
            runs = [r for r in runs if r.get("event") in OWN_EVENTS
                    and ((r.get("head_repository") or {}).get("full_name") == REPO)]
            # updated_at is when the run finished; a successful run is complete.
            job["last_success"] = runs[0]["updated_at"] if runs else None
            if runs:
                job["run"] = runs[0]["html_url"]
            else:
                job["note"] = "no successful run on main yet"
        if not job["last_success"]:
            problems.append(f"{c['name']}: {job.get('note')}")
        jobs.append(job)

    record = {
        "$comment": "Written by tools/heartbeats.py from GitHub's run history; not edited by hand. "
                    "Read by chk-control-heartbeats (BL-CA-01).",
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repository": REPO,
        "jobs": jobs,
    }
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=2)
        fh.write("\n")
    print(f"wrote {args.out}: {len(jobs)} controls")
    for p in problems:
        print(f"  {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
