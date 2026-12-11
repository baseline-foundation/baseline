#!/usr/bin/env bash
# This check can read one thing: a GitHub organization's two-factor requirement. For a
# personal account, or an identity provider it cannot query, it has no view at all — and
# an absent view is inconclusive, never a pass.
#
# Where the control is enforced somewhere this check cannot see, a signed attestation at
# attestations/chk-mfa-enforced.json supplies the answer. The validator records it as
# Examine/Interview, not as a test, so the report says plainly how it was established.
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"

explain() {
  echo "$1"
  echo
  echo "Enforcement lives at the identity provider, not in this repository. If MFA is"
  echo "required for everyone who can reach the system, record it at"
  echo "attestations/chk-mfa-enforced.json citing the provider's policy page or export —"
  echo "it is then reported as an assertion you signed, not as something tested here."
  exit 2
}

command -v gh >/dev/null 2>&1 || explain "INCONCLUSIVE: gh not on PATH, so no organization policy can be read."

org=${BASELINE_ORG:-$(gh repo view --json owner -q .owner.login 2>/dev/null || true)}
[ -n "${org:-}" ] || explain "INCONCLUSIVE: no GitHub organization resolved for this repository."

kind=$(gh api "users/$org" -q .type 2>/dev/null || true)
if [ "$kind" = "User" ]; then
  explain "INCONCLUSIVE: $org is a personal account, which has no organization-wide two-factor setting."
fi

val=$(gh api "orgs/$org" -q .two_factor_requirement_enabled 2>/dev/null || true)
case "$val" in
  true)  echo "PASS: the $org organization requires two-factor authentication"; exit 0 ;;
  false) echo "FAIL: the $org organization does not require two-factor authentication"; exit 1 ;;
  *)     explain "INCONCLUSIVE: the two-factor setting for $org is not readable with the current token (owner scope required)." ;;
esac
