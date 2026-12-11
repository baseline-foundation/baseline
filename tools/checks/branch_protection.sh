#!/usr/bin/env bash
set -uo pipefail
command -v gh >/dev/null 2>&1 || { echo "INCONCLUSIVE: gh not on PATH"; exit 2; }
repo=$(gh repo view --json nameWithOwner -q .nameWithOwner 2>/dev/null) || { echo "INCONCLUSIVE: host API unreachable"; exit 2; }
branch=$(gh repo view --json defaultBranchRef -q .defaultBranchRef.name 2>/dev/null) || { echo "INCONCLUSIVE"; exit 2; }
prot=$(gh api "repos/$repo/branches/$branch/protection" 2>/dev/null) || { echo "FAIL: no protection on $branch (or no permission to read it)"; exit 1; }
count=$(printf '%s' "$prot" | python3 -I -c 'import sys,json;d=json.load(sys.stdin);print(d.get("required_pull_request_reviews",{}).get("required_approving_review_count",0))' 2>/dev/null || echo 0)
if [ "${count:-0}" -ge 1 ]; then echo "PASS: $repo@$branch requires $count approving review(s)"; exit 0; fi
echo "FAIL: $repo@$branch does not require an approving review"; exit 1
