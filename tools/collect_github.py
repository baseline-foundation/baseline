#!/usr/bin/env python3
"""Read a repository's security settings from GitHub's API and put them in the evidence locker as an export.

    GITHUB_TOKEN=... python3 tools/collect_github.py --repo OWNER/REPO [--org ORG] --check CHECK_ID ...
        [--target DIR] [--expires-days N]

An export read from the system by a tool is stronger evidence than a screenshot: it is the system's own answer,
it says exactly how it was read, and it can be read again to compare. This collector asks GitHub for the settings
Baseline's checks most often need (branch protection and rulesets, secret scanning and push protection, Dependabot
alerts and security updates, and whether the organization requires two-factor sign-in), keeps only those
settings, and writes them with the requests it made, each request's HTTP status and a SHA-256 of each answer.
It then adds the file to the locker (tools/evidence_add.py) as kind "export", added by a tool, so an attestation
can cite it by id.

It only reads. A setting the token is not allowed to see is written as "not visible to this token", never
guessed. The token is read from GITHUB_TOKEN and is never written anywhere. Python 3.9 or newer, standard
library only; its one network host is api.github.com.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import sys
import tempfile
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import evidence_add as ea  # noqa: E402

VERSION = "1.0.0"
HIDDEN = "not visible to this token"


def http_fetch(token: str):
    def fetch(endpoint: str):
        req = urllib.request.Request("https://api.github.com/" + endpoint, headers={
            "Accept": "application/vnd.github+json", "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "baseline-collect-github"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                body = r.read()
                return r.status, (json.loads(body) if body else None)
        except urllib.error.HTTPError as exc:
            return exc.code, None
    return fetch


def collect(repo: str, org: str | None, fetch) -> dict:
    read = []

    def get(ep):
        status, body = fetch(ep)
        read.append({"endpoint": ep, "status": status,
                     "sha256": hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()})
        return status, body
    s = {}
    st, r = get(f"repos/{repo}")
    r = r if st == 200 and isinstance(r, dict) else {}
    branch = r.get("default_branch")
    s["visibility"] = r.get("visibility", HIDDEN)
    s["default_branch"] = branch or HIDDEN
    sa = r.get("security_and_analysis") if isinstance(r.get("security_and_analysis"), dict) else None
    for key, name in (("secret_scanning", "secret_scanning"), ("secret_scanning_push_protection", "push_protection"),
                      ("dependabot_security_updates", "dependabot_security_updates_setting")):
        v = (sa or {}).get(key, {}).get("status") if sa else None
        s[name] = (v == "enabled") if v in ("enabled", "disabled") else HIDDEN
    if branch:
        st, p = get(f"repos/{repo}/branches/{branch}/protection")
        if st == 200 and isinstance(p, dict):
            rsc = p.get("required_status_checks") or {}
            rev = p.get("required_pull_request_reviews") or {}
            s["branch_protection"] = {
                "required_checks": sorted(rsc.get("contexts") or [c.get("context") for c in rsc.get("checks") or []]),
                "up_to_date_before_merge": bool(rsc.get("strict")),
                "applies_to_admins": bool((p.get("enforce_admins") or {}).get("enabled")),
                "required_approving_reviews": rev.get("required_approving_review_count", 0) if rev else 0,
                "force_pushes_allowed": bool((p.get("allow_force_pushes") or {}).get("enabled")),
                "deletions_allowed": bool((p.get("allow_deletions") or {}).get("enabled"))}
        else:
            s["branch_protection"] = "none" if st == 404 else HIDDEN
    st, rs = get(f"repos/{repo}/rulesets")
    s["rulesets"] = len(rs) if st == 200 and isinstance(rs, list) else HIDDEN
    st, _ = get(f"repos/{repo}/vulnerability-alerts")
    s["dependabot_alerts"] = True if st == 204 else False if st == 404 else HIDDEN
    st, af = get(f"repos/{repo}/automated-security-fixes")
    s["dependabot_security_updates"] = bool(af.get("enabled")) if st == 200 and isinstance(af, dict) else HIDDEN
    if org:
        st, o = get(f"orgs/{org}")
        v = o.get("two_factor_requirement_enabled") if st == 200 and isinstance(o, dict) else None
        s["org_requires_2fa"] = v if isinstance(v, bool) else HIDDEN
    return {"export": "baseline-github-settings", "collector": f"tools/collect_github.py {VERSION}",
            "repository": repo, "organization": org, "settings": s, "read": read}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--repo", required=True, help="OWNER/REPO")
    ap.add_argument("--org", help="the organization, to read whether it requires two-factor sign-in")
    ap.add_argument("--check", action="append", default=[], required=True, help="a check it supports (repeat)")
    ap.add_argument("--target", default=".")
    ap.add_argument("--expires-days", type=int, default=90)
    a = ap.parse_args(argv)
    token = os.environ.get("GITHUB_TOKEN", "")
    if not token:
        print("collect_github: set GITHUB_TOKEN to a token that can read the repository's settings", file=sys.stderr)
        return 2
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
    out = collect(a.repo, a.org, http_fetch(token))
    out["collected_at"] = now
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "github-settings.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=2)
            fh.write("\n")
        try:
            item = ea.add(path, a.check, f"GitHub settings of {a.repo} as read from GitHub's API at {now}", "export",
                          a.expires_days, "collect_github.py", None, a.target, captured_by_kind="tool",
                          collector={"tool": out["collector"], "endpoints": [r["endpoint"] for r in out["read"]]})
        except ea.Refused as exc:
            print(f"collect_github: not added: {exc}", file=sys.stderr)
            return 1
    hidden = [k for k, v in out["settings"].items() if v == HIDDEN]
    print(f"added {item['id']}: {item['file']}; counts until {item['expires']}")
    if hidden:
        print("not visible to this token: " + ", ".join(hidden))
    return 0


if __name__ == "__main__":
    sys.exit(main())
