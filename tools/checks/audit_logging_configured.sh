#!/usr/bin/env bash
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read — an empty list is not an absence of files"; exit 2; }
files=$(git -c core.quotePath=false ls-files | grep -iE '(log|audit|observability|telemetry)' || true)
files=$(baseline_drop_toolkit_copies "$files")
[ -z "$files" ] && { echo "FAIL: no logging or audit configuration tracked"; exit 1; }
need_actor=$(baseline_search "$files" -rIlE '\b(actor|user_id|principal|subject)\b') || baseline_search_failed
need_action=$(baseline_search "$files" -rIlE '\b(action|event|operation)\b') || baseline_search_failed
need_time=$(baseline_search "$files" -rIlE '\b(timestamp|ts|time|@timestamp)\b') || baseline_search_failed
if [ -n "$need_actor" ] && [ -n "$need_action" ] && [ -n "$need_time" ]; then
  echo "PASS: structured event fields present (actor/action/time) in:"; echo "$need_actor" | head -3; exit 0
fi
echo "FAIL: logging configuration found but actor/action/timestamp fields not all evidenced"; exit 1
