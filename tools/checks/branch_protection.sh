#!/usr/bin/env bash
set -uo pipefail
command -v gh >/dev/null 2>&1 || { echo "INCONCLUSIVE: gh not on PATH"; exit 2; }
repo=$(gh repo view --json nameWithOwner -q .nameWithOwner 2>/dev/null) || { echo "INCONCLUSIVE: host API unreachable"; exit 2; }
branch=$(gh repo view --json defaultBranchRef -q .defaultBranchRef.name 2>/dev/null) || { echo "INCONCLUSIVE"; exit 2; }
prot=$(gh api "repos/$repo/branches/$branch/protection" 2>/dev/null) || {
  # Reading the protection detail needs admin scope. The branch object itself does not,
  # and it says whether the branch is protected at all — enough to tell "no protection"
  # apart from "protection this token cannot read", which are different findings with
  # different remediations. Reporting them identically was the previous behaviour.
  protected=$(gh api "repos/$repo/branches/$branch" -q .protected 2>/dev/null || echo "")
  if [ "$protected" = "true" ]; then
    echo "INCONCLUSIVE: $repo@$branch is protected, but the details are not readable with"
    echo "this token — the protection endpoint needs admin scope, and the default CI token"
    echo "does not have it. So this cannot tell you whether an approving review is required."
    echo
    echo "Closing this on the record means either an admin-scoped token in the assessment"
    echo "environment, which is a long-lived credential with rights over the repository and"
    echo "a real trade, or an attestation citing the settings page. Prefer the attestation."
    exit 2
  fi
  if [ -z "$protected" ]; then
    echo "INCONCLUSIVE: neither the protection settings nor the branch object could be read."
    echo "That is an access problem, not a finding about the branch."
    exit 2
  fi
  echo "FAIL: no branch protection on $repo@$branch, so anything that can push can change"
  echo "what is published without review, and history can be rewritten or the branch deleted."
  exit 1
}

# Report what protection exists, not merely whether it clears the bar. A finding that says
# "no approving review" when status checks, force-push and deletion protection are all on
# describes a different system from one with nothing at all, and the remediation differs.
# The settings go in through the environment: the heredoc below is Python's standard
# input, so anything piped in as well would be lost. Until 0.8.2 they were piped, the
# script read an empty input and crashed, and the crash's exit 1 read as FAIL.
BASELINE_PROTECTION="$prot" python3 -I - <<'PY'
import json, os, sys
def unexpected(kind, value, tb):
    print(f"INCONCLUSIVE: the branch protection settings could not be interpreted ({kind.__name__}: {value})")
    sys.exit(2)
sys.excepthook = unexpected
d = json.loads(os.environ["BASELINE_PROTECTION"])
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
print("The host will not let an account approve its own change, so whoever writes a change and")
print("whoever approves it need different accounts: a second person, or, where an agent writes the")
print("changes, an account of the agent's own that cannot merge.")
sys.exit(1)
PY
