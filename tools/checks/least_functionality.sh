#!/usr/bin/env bash
set -uo pipefail
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read — an empty list is not an absence of files"; exit 2; }
iac=$(git ls-files | grep -E '(\.tf$|\.tfvars$|\.ya?ml$|Dockerfile|docker-compose\.ya?ml$|template\.ya?ml$)' || true)
[ -z "$iac" ] && { echo "INCONCLUSIVE: no tracked infrastructure declarations to inspect"; exit 2; }

open=$(grep -rInE '(0\.0\.0\.0/0|"::/0"|::/0)' -- $iac 2>/dev/null | grep -viE '(egress|outbound|#|//)' || true)
mgmt=$(grep -rInE '^[[:space:]]*EXPOSE[[:space:]]+(22|23|3389|5432|3306|6379|27017|9200)\b' -- $iac 2>/dev/null || true)

fail=0
if [ -n "$open" ]; then echo "FAIL: world-open ingress declared:"; echo "$open" | head -10; fail=1; fi
if [ -n "$mgmt" ]; then echo "FAIL: management or datastore port exposed in an image:"; echo "$mgmt" | head -10; fail=1; fi
[ "$fail" -eq 1 ] && exit 1
echo "PASS: no world-open ingress and no management port exposed across $(echo "$iac" | wc -l | tr -d ' ') tracked declaration(s)"
