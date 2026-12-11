#!/usr/bin/env bash
set -uo pipefail
command -v gh >/dev/null 2>&1 || { echo "INCONCLUSIVE: gh not on PATH — query your identity provider instead"; exit 2; }
org=${BASELINE_ORG:-$(gh repo view --json owner -q .owner.login 2>/dev/null)} || { echo "INCONCLUSIVE"; exit 2; }
[ -n "${org:-}" ] || { echo "INCONCLUSIVE: no organization resolved"; exit 2; }
val=$(gh api "orgs/$org" -q .two_factor_requirement_enabled 2>/dev/null) || { echo "INCONCLUSIVE: cannot read org settings (admin scope required)"; exit 2; }
[ "$val" = "true" ] && { echo "PASS: $org requires two-factor authentication"; exit 0; }
echo "FAIL: $org does not require two-factor authentication"; exit 1
