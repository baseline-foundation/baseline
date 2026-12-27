#!/usr/bin/env bash
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read — an empty list is not an absence of files"; exit 2; }
# A file counts by what it is, not by holding the letters "log": CHANGELOG, catalog and blog did before.
# A file counts by what it is, not by holding the letters "log": CHANGELOG, catalog and blog did before. Prose
# documentation does not count: a README that says what is not logged is not logging configuration.
files=$(git -c core.quotePath=false ls-files \
  | grep -iE '(^|/|[._-])(logs?|logger|logging|audit|audit[-_]?logs?|observability|telemetry|otel|opentelemetry|fluent(d|-bit)?|loki|promtail|filebeat|logstash|log4j2?|logback|vector)([._/-]|$)' \
  | grep -viE '(^|/)(changelog|catalog|blog|dialog|backlog)|\.(md|txt|rst|adoc)$' || true)
files=$(baseline_drop_toolkit_copies "$files")
[ -z "$files" ] && { echo "FAIL: no logging or audit configuration tracked"; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "INCONCLUSIVE: python3 not on PATH"; exit 2; }
# The actor, the action and the time together in one file, outside comments (tools/checks/infra_scan.py).
rows=$(printf '%s\n' "$files" | tr '\n' '\0' | xargs -0 python3 -I "${BASELINE_HOME}/tools/checks/infra_scan.py" logfields) \
  || { echo "INCONCLUSIVE: the logging configuration could not be read"; exit 2; }
all3=$(printf '%s\n' "$rows" | sed -n 's/^FIELDS //p')
if [ -n "$all3" ]; then
  echo "PASS: structured event fields present (actor/action/time) together in:"; echo "$all3" | head -3; exit 0
fi
unread=$(printf '%s\n' "$rows" | sed -n 's/^UNKNOWN //p')
if [ -n "$unread" ]; then
  echo "INCONCLUSIVE: logging configuration could not be read:"; printf '%s\n' "$unread" | sed -n '1,5p'; exit 2
fi
echo "FAIL: logging configuration found but actor/action/timestamp fields not all evidenced"; exit 1
