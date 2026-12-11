#!/usr/bin/env bash
set -uo pipefail
command -v gh >/dev/null 2>&1 || { echo "INCONCLUSIVE: gh not on PATH"; exit 2; }
repo=$(gh repo view --json nameWithOwner -q .nameWithOwner 2>/dev/null) || { echo "INCONCLUSIVE: host API unreachable"; exit 2; }
branch=$(gh repo view --json defaultBranchRef -q .defaultBranchRef.name 2>/dev/null) || { echo "INCONCLUSIVE"; exit 2; }
prot=$(gh api "repos/$repo/branches/$branch/protection" 2>/dev/null) || {
  echo "FAIL: no branch protection on $repo@$branch, so anything that can push can change"
  echo "production without review. (If protection exists but this token cannot read it, that"
  echo "is also a finding: a control nobody can verify is not evidence.)"
  exit 1
}

# Report what protection exists, not merely whether it clears the bar. A finding that says
# "no approving review" when status checks, force-push and deletion protection are all on
# describes a different system from one with nothing at all, and the remediation differs.
printf '%s' "$prot" | python3 -I - <<'PY'
import json, sys
d = json.load(sys.stdin)
reviews = d.get("required_pull_request_reviews") or {}
count = reviews.get("required_approving_review_count", 0)
checks = (d.get("required_status_checks") or {}).get("contexts") or \
         [c.get("context") for c in ((d.get("required_status_checks") or {}).get("checks") or [])]
present = []
if checks:
    present.append(f"required status checks: {', '.join(c for c in checks if c)}")
if (d.get("allow_force_pushes") or {}).get("enabled") is False:
    present.append("force pushes blocked")
if (d.get("allow_deletions") or {}).get("enabled") is False:
    present.append("branch deletion blocked")
if reviews.get("dismiss_stale_reviews"):
    present.append("stale reviews dismissed")
if d.get("enforce_admins", {}).get("enabled"):
    present.append("enforced for administrators")

if count >= 1:
    print(f"PASS: {count} approving review(s) required before merge")
    for p in present:
        print(f"  also: {p}")
    sys.exit(0)

print("FAIL: no approving review is required, so a change can reach the default branch")
print("without a second person having looked at it.")
if present:
    print("Protection that IS in place:")
    for p in present:
        print(f"  {p}")
    print("That constrains how a change lands; it does not supply review.")
print("A single maintainer cannot satisfy this control alone — closing it means a second")
print("person with merge rights, not a settings change.")
sys.exit(1)
PY
