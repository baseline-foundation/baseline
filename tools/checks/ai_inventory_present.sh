#!/usr/bin/env bash
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read — an empty list is not an absence of files"; exit 2; }

files=$(git -c core.quotePath=false ls-files | grep -vE '(^|/)(vendor|node_modules|third_party)/' || true)
files=$(baseline_drop_toolkit_copies "$files")
[ -z "$files" ] && { echo "INCONCLUSIVE: no tracked files"; exit 2; }

inv=$(printf '%s\n' "$files" | grep -iE '(ai[-_]inventory|ai/inventory|models?[-_]inventory|agents?[-_]inventory)\.(json|ya?ml|csv|md)$' || true)
if [ -z "$inv" ]; then
  uses_ai=$(baseline_uses_ai "$files") || baseline_search_failed
  if [ -z "$uses_ai" ] && [ -n "${BASELINE_DISCOVERY:-}" ] && [ -f "${BASELINE_DISCOVERY}" ]; then
    # Discovery (Protocol 3.10) may have found AI where no client library is imported: agents
    # that write the code (their commits, CLAUDE.md, an agent in CI) or a model reached over plain
    # HTTP. It names where, never what; those places are cited here.
    uses_ai=$(python3 -I - "$BASELINE_DISCOVERY" <<'PY'
import json, sys
try:
    facts = json.load(open(sys.argv[1], encoding="utf-8"))["facts"]
except Exception:
    sys.exit(3)   # unreadable: said so, never read as "no AI"
out = []
for fid, what in (("ai.in_product", "AI in the product"), ("ai.agent_operations", "AI agents at work")):
    r = facts.get(fid) or {}
    if r.get("value") is not True:
        continue
    for e in (r.get("evidence") or [])[:3]:
        if "commit" in e:
            out.append(f"commit {e['commit']} ({e.get('field', 'author')}): {what}, found by discovery")
        elif "path" in e and not any(s in ("vendor", "node_modules", "third_party") for s in e["path"].split("/")[:-1]):
            out.append(f"{e['path']}: {what}, found by discovery")
    if not r.get("evidence") and r.get("source") == "answered":
        out.append(f"{what}: answered in the scope file's facts")
print("\n".join(out[:5]))
PY
) || { uses_ai=""; discovery_note="discovery's findings could not be read, so only the code was searched."; }
  elif [ -z "$uses_ai" ]; then
    discovery_note="no discovery findings were given to this check, so only the code was searched."
  fi
  if [ -z "$uses_ai" ]; then
    echo "INCONCLUSIVE: no AI inventory is tracked, and no AI client library is referenced"
    echo "in source either. Nothing here distinguishes a system that uses no AI from one"
    echo "that reaches a model over plain HTTP. If nothing in scope uses a model, scope the"
    echo "control out in baseline-scope.json with a justification; chk-shadow-ai-detection"
    echo "is the judgment check that asks a human the same question."
    [ -n "${discovery_note:-}" ] && echo "Note: $discovery_note"
    exit 2
  fi
  echo "FAIL: this system uses AI (a client library, or what discovery found) but tracks no inventory of what"
  echo "it runs, for what purpose, and who owns it. Expected ai-inventory.json|yaml or"
  echo "ai/inventory.*. Referenced in:"
  echo "$uses_ai" | head -5
  exit 1
fi
# Each inventory is read whole (a name with a space is one file), and a file grep cannot
# read is inconclusive, not a missing owner.
missing=0
while IFS= read -r f; do
  [ -z "$f" ] && continue
  [ -r "$f" ] || { echo "INCONCLUSIVE: $f is tracked but cannot be read here"; exit 2; }
  rc=0; grep -qiE '\b(owner|accountable|responsible)\b' -- "$f" || rc=$?
  [ "$rc" -gt 1 ] && { echo "INCONCLUSIVE: $f could not be searched"; exit 2; }
  [ "$rc" -eq 1 ] && { echo "FAIL: $f lists AI systems but names no owner"; missing=1; }
  rc=0; grep -qiE '\b(purpose|use|description|intended)\b' -- "$f" || rc=$?
  [ "$rc" -gt 1 ] && { echo "INCONCLUSIVE: $f could not be searched"; exit 2; }
  [ "$rc" -eq 1 ] && { echo "FAIL: $f names no purpose or intended use"; missing=1; }
done <<< "$inv"
[ "$missing" -eq 1 ] && exit 1
echo "PASS: AI inventory tracked with owner and purpose:"; echo "$inv"
