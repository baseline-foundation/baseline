#!/usr/bin/env bash
set -uo pipefail
command -v git >/dev/null 2>&1 || exit 2
lock=$(git ls-files | grep -E '(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|requirements\.txt|Pipfile\.lock|go\.sum|Cargo\.lock|composer\.lock|Gemfile\.lock)$' || true)
if [ -z "$lock" ]; then echo "FAIL: no dependency lockfile tracked — component inventory is not pinned"; exit 1; fi
report=evidence/dependency-scan.json
if [ ! -f "$report" ]; then echo "FAIL: lockfile present but no scan report at $report"; exit 1; fi
age_days=$(python3 -I - "$report" <<'PY'
import sys,os,time
print(int((time.time()-os.path.getmtime(sys.argv[1]))//86400))
PY
)
if [ "$age_days" -gt 30 ]; then echo "FAIL: scan report is $age_days days old (limit 30)"; exit 1; fi
echo "PASS: lockfile tracked and scan report $age_days day(s) old"
