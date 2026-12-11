#!/usr/bin/env bash
set -uo pipefail
command -v git >/dev/null 2>&1 || exit 2
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read — an empty list is not an absence of files"; exit 2; }
files=$(git ls-files | grep -iE '(log|audit|observability|telemetry)' || true)
[ -z "$files" ] && { echo "FAIL: no logging or audit configuration tracked"; exit 1; }
need_actor=$(grep -rIlE '\b(actor|user_id|principal|subject)\b' -- $files 2>/dev/null | head -5)
need_action=$(grep -rIlE '\b(action|event|operation)\b' -- $files 2>/dev/null | head -5)
need_time=$(grep -rIlE '\b(timestamp|ts|time|@timestamp)\b' -- $files 2>/dev/null | head -5)
if [ -n "$need_actor" ] && [ -n "$need_action" ] && [ -n "$need_time" ]; then
  echo "PASS: structured event fields present (actor/action/time) in:"; echo "$need_actor" | head -3; exit 0
fi
echo "FAIL: logging configuration found but actor/action/timestamp fields not all evidenced"; exit 1
