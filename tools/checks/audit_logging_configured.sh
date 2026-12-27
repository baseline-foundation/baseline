#!/usr/bin/env bash
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read — an empty list is not an absence of files"; exit 2; }
# A file counts by what it is, not by holding the letters "log": CHANGELOG, catalog and blog did before.
files=$(git -c core.quotePath=false ls-files \
  | grep -iE '(^|/)(logs?|logging|audit|audit[-_]?logs?|observability|telemetry|otel|opentelemetry|fluent(d|-bit)?|loki|promtail|filebeat|logstash|log4j2?|logback|vector)([._/-]|$)' \
  | grep -viE '(^|/)(changelog|catalog|blog|dialog|backlog)' || true)
files=$(baseline_drop_toolkit_copies "$files")
[ -z "$files" ] && { echo "FAIL: no logging or audit configuration tracked"; exit 1; }
need_actor=$(baseline_search "$files" -rIlE '\b(actor|user_id|principal|subject)\b') || baseline_search_failed
need_action=$(baseline_search "$files" -rIlE '\b(action|event|operation)\b') || baseline_search_failed
need_time=$(baseline_search "$files" -rIlE '\b(timestamp|ts|time|@timestamp)\b') || baseline_search_failed
# All three in the same file: an actor field in one file and a timestamp in another is not one event record.
both=$(comm -12 <(printf '%s\n' "$need_actor" | sort -u) <(printf '%s\n' "$need_action" | sort -u) | awk 'NF')
all3=$(comm -12 <(printf '%s\n' "$both" | sort -u) <(printf '%s\n' "$need_time" | sort -u) | awk 'NF')
if [ -n "$all3" ]; then
  echo "PASS: structured event fields present (actor/action/time) together in:"; echo "$all3" | head -3; exit 0
fi
echo "FAIL: logging configuration found but actor/action/timestamp fields not all evidenced"; exit 1
