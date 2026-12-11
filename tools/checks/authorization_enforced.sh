#!/usr/bin/env bash
# 0 pass, 1 fail, 2 inconclusive, 3 not applicable
set -uo pipefail
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree"; exit 2; }
files=$(git ls-files | grep -vE '(^|/)(vendor|node_modules|third_party)/' || true)
[ -z "$files" ] && { echo "INCONCLUSIVE: no tracked files"; exit 2; }

layer=$(grep -rIlEi '\b(authoriz|rbac|abac|permission|require_role|has_permission|can_access|@?pre_?authorize|policy_check|casbin|oso|cerbos|opa)\b' -- $files 2>/dev/null | head -8 || true)
deny=$(grep -rIlEi '\b(403|forbidden|unauthoriz|permissiondenied|access_denied|not_?authorized)\b' -- $files 2>/dev/null | head -8 || true)
tests=$(printf '%s\n' $deny | grep -iE '(test|spec)' | head -5 || true)

if [ -z "$layer" ]; then
  echo "FAIL: no authorization layer found in tracked source — access appears to rely on convention"; exit 1
fi
echo "authorization layer:"; echo "$layer" | head -5
if [ -z "$tests" ]; then
  echo "FAIL: authorization layer present but no test exercises a denial path"; exit 1
fi
echo "denial-path tests:"; echo "$tests"
echo "PASS: authorization enforced in code and a denial path is tested"
