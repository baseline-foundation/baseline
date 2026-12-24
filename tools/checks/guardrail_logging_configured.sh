#!/usr/bin/env bash
# A guardrail is a declared control point, not a word in a file. The previous version of
# this check passed on any repository containing "blocked" — weather forecasts included.
# It now reads the guardrail declarations out of ai-inventory.json and verifies them.
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read — an empty list is not an absence of files"; exit 2; }

files=$(git -c core.quotePath=false ls-files | grep -vE '(^|/)(vendor|node_modules|third_party)/' || true)
files=$(baseline_drop_toolkit_copies "$files")
[ -z "$files" ] && { echo "INCONCLUSIVE: no tracked files"; exit 2; }

uses_ai=$(baseline_uses_ai "$files") || baseline_search_failed
if [ -z "$uses_ai" ]; then
  echo "INCONCLUSIVE: no AI client library found in tracked source, so this check has"
  echo "nothing to inspect. If the system genuinely uses no model or AI service, scope the"
  echo "control out in baseline-scope.json under not_applicable, with a justification — a"
  echo "check cannot make that call for you."
  exit 2
fi

inv=$(git -c core.quotePath=false ls-files | grep -iE '(^|/)ai-inventory\.json$' | head -1 || true)
if [ -z "$inv" ]; then
  echo "INCONCLUSIVE: this repository uses an AI service but declares no ai-inventory.json,"
  echo "so there is nothing to verify guardrails against. Declare them there — see"
  echo "examples/ai-inventory.example.json — then this check becomes a test rather than a guess."
  echo "AI client libraries referenced in:"
  echo "$uses_ai" | head -5
  exit 2
fi

python3 -I - "$inv" <<'PY'
import json, os, sys

PLACEHOLDER = {"", "none", "n/a", "na", "null", "tbd", "todo", "pending", "unknown",
               "not recorded", "none recorded", "placeholder", "changeme"}

def real(v):
    if v is None or isinstance(v, bool):
        return False
    if isinstance(v, (list, dict)):
        return len(v) > 0
    return str(v).strip().lower() not in PLACEHOLDER

path = sys.argv[1]
try:
    doc = json.load(open(path, encoding="utf-8"))
except Exception as exc:
    print(f"INCONCLUSIVE: {path} does not parse ({exc})")
    sys.exit(2)

guards = doc.get("guardrails")
if not guards:
    print(f"FAIL: {path} declares no guardrails. This system calls an AI service, so there "
          f"is a point where a model's output is accepted or refused; whatever makes that "
          f"decision is the guardrail, and it has to be named before it can be evidenced.")
    sys.exit(1)

problems, verified = [], []
for i, g in enumerate(guards):
    label = g.get("name") or g.get("id") or f"guardrail {i}"
    point = g.get("control_point") or g.get("path")
    action = g.get("action_on_violation") or g.get("action")
    sink = g.get("log_sink") or g.get("logs_to") or g.get("sink")

    if not real(point):
        problems.append(f"{label}: no control_point naming the file that enforces it")
    elif not os.path.exists(point):
        problems.append(f"{label}: control_point {point!r} does not exist in this repository")
    if not real(action):
        problems.append(f"{label}: no action_on_violation — a guardrail that does nothing "
                        f"on a violation is a log line, not a control")
    if not real(sink):
        problems.append(f"{label}: no log_sink, so a refusal leaves no record")
    elif real(point) and os.path.exists(point):
        try:
            body = open(point, encoding="utf-8", errors="replace").read()
        except OSError as exc:
            problems.append(f"{label}: cannot read {point} ({exc})")
            continue
        if str(sink) not in body:
            problems.append(f"{label}: {point} does not reference the declared log sink "
                            f"{sink!r}, so the declaration is not borne out by the code")
        else:
            verified.append(f"{label}: {point} → {sink} (on violation: {action})")

if problems:
    print(f"FAIL: {len(problems)} guardrail declaration(s) are not borne out")
    for p in problems[:20]:
        print(f"  {p}")
    sys.exit(1)

print(f"PASS: {len(verified)} declared guardrail(s), each with an enforcement point that "
      f"exists and references its declared log sink")
for v in verified:
    print(f"  {v}")
PY
