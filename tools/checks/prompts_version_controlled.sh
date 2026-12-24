#!/usr/bin/env bash
# The previous version passed on any file containing "system:" — which includes status
# pages and YAML front matter. A prompt is an artifact: it is either a tracked file whose
# job is to hold prompt text, or a path the AI inventory names. Nothing else counts.
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read — an empty list is not an absence of files"; exit 2; }

files=$(git -c core.quotePath=false ls-files | grep -vE '(^|/)(vendor|node_modules|third_party)/' || true)
files=$(baseline_drop_toolkit_copies "$files")
[ -z "$files" ] && { echo "INCONCLUSIVE: no tracked files"; exit 2; }

uses_ai=$(baseline_uses_ai "$files") || baseline_search_failed
if [ -z "$uses_ai" ]; then
  echo "INCONCLUSIVE: no AI client library found in tracked source, so there is no prompt"
  echo "to find. Scope the control out in baseline-scope.json if the system uses no model."
  exit 2
fi

# Files whose purpose is to hold prompt text, by path, not by contents.
prompt_files=$(printf '%s\n' "$files" | grep -iE \
  '(^|/)prompts?/|(^|/)prompts?\.(ya?ml|json|txt|md|jinja|j2)$|(^|/)system[-_]prompt[^/]*$|\.prompt(\.[a-z0-9]+)?$' \
  || true)

# Paths the AI inventory declares as prompt sources.
declared=""
inv=$(printf '%s\n' "$files" | grep -iE '(^|/)ai-inventory\.json$' | head -1 || true)
if [ -n "$inv" ]; then
  declared=$(python3 -I -c '
import json, sys
try:
    doc = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception as e:
    print(f"{sys.argv[1]}: {e}", file=sys.stderr)
    sys.exit(3)
if not isinstance(doc, dict):
    print(f"{sys.argv[1]}: holds a JSON {type(doc).__name__}, not an object", file=sys.stderr)
    sys.exit(3)
for p in (doc.get("prompt_sources") or []):
    print(p)
for m in (doc.get("models") or doc.get("systems") or []):
    if isinstance(m, dict):
        for p in (m.get("prompt_sources") or []):
            print(p)
' "$inv") || {
    echo "INCONCLUSIVE: $inv could not be read as a JSON object, so the prompt sources it declares"
    echo "cannot be checked (the error is recorded with this output)."
    exit 2
  }
fi

missing=""
while IFS= read -r p; do
  [ -z "$p" ] && continue
  [ -e "$p" ] || missing="$missing  $p"$'\n'
done <<< "${declared:-}"
if [ -n "$missing" ]; then
  echo "FAIL: ai-inventory.json names prompt sources that are not in the repository:"
  printf '%s' "$missing"
  exit 1
fi

found=$(printf '%s\n%s\n' "$prompt_files" "$declared" | grep -v '^$' | sort -u || true)
if [ -z "$found" ]; then
  echo "FAIL: this system calls an AI service, but no prompt or model configuration is"
  echo "tracked as an artifact. The instruction given to a model determines what it does;"
  echo "if it is not in version control, a change to it leaves no record and no reviewer."
  echo "Add the prompts to the repository, or name them in ai-inventory.json under"
  echo "prompt_sources. AI client libraries referenced in:"
  echo "$uses_ai" | head -5
  exit 1
fi

# Empty files satisfy a path pattern and nothing else.
empty=""
while IFS= read -r f; do
  [ -z "$f" ] && continue
  [ -f "$f" ] || continue
  [ -s "$f" ] || empty="$empty  $f"$'\n'
done <<< "$found"
if [ -n "$empty" ]; then
  echo "FAIL: prompt artifacts are tracked but empty:"
  printf '%s' "$empty"
  exit 1
fi

count=$(printf '%s\n' "$found" | grep -c . || true)
echo "PASS: $count prompt artifact(s) are version controlled"
printf '%s\n' "$found" | head -12 | sed 's/^/  /'
[ -n "$declared" ] && echo "  (declared in $inv)"
exit 0
