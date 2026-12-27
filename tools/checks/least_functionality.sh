#!/usr/bin/env bash
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read — an empty list is not an absence of files"; exit 2; }

# This used to match any .yaml in the repository, so it would search a test workflow for
# world-open ingress, find none, and pass. Finding no violations in files that could not
# contain one is not evidence of least functionality.
iac=$(baseline_infra_files "$(git -c core.quotePath=false ls-files || true)")
if [ -z "$iac" ]; then
  echo "INCONCLUSIVE: no infrastructure declarations are tracked here, so there is no"
  echo "declared service or port surface to inspect. A system provisioned elsewhere and a"
  echo "system with nothing exposed look identical from here. Point the check at the"
  echo "repository holding the declarations, attest to the surface, or scope the control"
  echo "out in baseline-scope.json with a justification."
  exit 2
fi

# Each world-open rule is read with its own ports, and a trailing comment does not hide it
# (tools/checks/infra_scan.py). Public HTTP and HTTPS (ports 80 and 443) are a web endpoint's purpose, not
# excess functionality; any other world-open port fails.
command -v python3 >/dev/null 2>&1 || { echo "INCONCLUSIVE: python3 not on PATH"; exit 2; }
rows=$(printf '%s\n' "$iac" | tr '\n' '\0' | xargs -0 python3 -I "${BASELINE_HOME}/tools/checks/infra_scan.py" ingress) \
  || { echo "INCONCLUSIVE: the infrastructure declarations could not be read"; exit 2; }
open=$(printf '%s\n' "$rows" | grep -E '^OPEN ' || true)
unknown=$(printf '%s\n' "$rows" | grep -E '^UNKNOWN ' || true)
web=$(printf '%s\n' "$rows" | grep -E '^WEB ' || true)
mgmt=$(baseline_search "$iac" -rInE '^[[:space:]]*EXPOSE[[:space:]]+(22|23|3389|5432|3306|6379|27017|9200)\b') || baseline_search_failed

fail=0
if [ -n "$open" ]; then echo "FAIL: world-open ingress declared:"; echo "$open" | head -10; fail=1; fi
if [ -n "$mgmt" ]; then echo "FAIL: management or datastore port exposed in an image:"; echo "$mgmt" | head -10; fail=1; fi
[ "$fail" -eq 1 ] && exit 1
if [ -n "$unknown" ]; then echo "INCONCLUSIVE: these declarations could not be read:"; echo "$unknown" | head -10; exit 2; fi
[ -n "$web" ] && { echo "World-open web ports (80 and 443 only), which are allowed:"; printf '%s\n' "$web" | head -5; }
echo "PASS: no world-open ingress beyond web ports and no management port exposed across $(echo "$iac" | wc -l | tr -d ' ') tracked declaration(s)"
