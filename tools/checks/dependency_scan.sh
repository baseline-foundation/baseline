#!/usr/bin/env bash
set -uo pipefail
command -v git >/dev/null 2>&1 || exit 2
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read — an empty list is not an absence of files"; exit 2; }
files=$(git ls-files || true)
lock=$(printf '%s\n' "$files" | grep -E '(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|requirements\.txt|Pipfile\.lock|go\.sum|Cargo\.lock|composer\.lock|Gemfile\.lock)$' || true)
manifest=$(printf '%s\n' "$files" | grep -E '(^|/)(package\.json|pyproject\.toml|Pipfile|go\.mod|Cargo\.toml|composer\.json|Gemfile|pom\.xml|build\.gradle(\.kts)?)$' || true)

if [ -z "$lock" ] && [ -z "$manifest" ]; then
  echo "PASS: this repository declares no third-party dependencies, so there is no"
  echo "component inventory to pin and no transitive surface to scan."
  echo "(Verified by the absence of any dependency manifest, not merely of a lockfile.)"
  exit 0
fi
if [ -z "$lock" ]; then
  echo "FAIL: dependencies are declared but not pinned — no lockfile is tracked, so two"
  echo "builds of the same commit can contain different code. Declared in:"
  printf '%s\n' "$manifest" | head -5 | sed 's/^/  /'
  exit 1
fi
report=evidence/dependency-scan.json
if [ ! -f "$report" ]; then echo "FAIL: lockfile present but no scan report at $report"; exit 1; fi
age_days=$(python3 -I - "$report" <<'PY'
import sys,os,time
print(int((time.time()-os.path.getmtime(sys.argv[1]))//86400))
PY
)
if [ "$age_days" -gt 30 ]; then echo "FAIL: scan report is $age_days days old (limit 30)"; exit 1; fi
echo "PASS: lockfile tracked and scan report $age_days day(s) old"
