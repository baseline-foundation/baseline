#!/usr/bin/env bash
# Structural, not lexical. A registry that merely contains the word "evaluation" tells an
# assessor nothing; this reads the fields and requires each one to hold a real value.
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read — an empty list is not an absence of files"; exit 2; }

files=$(git -c core.quotePath=false ls-files | grep -vE '(^|/)(vendor|node_modules|third_party)/' || true)
files=$(baseline_drop_toolkit_copies "$files")
[ -z "$files" ] && { echo "INCONCLUSIVE: no tracked files"; exit 2; }

uses_ai=$(baseline_uses_ai "$files") || baseline_search_failed
if [ -z "$uses_ai" ]; then
  echo "INCONCLUSIVE: no AI client library is referenced in tracked source, so there is no"
  echo "model whose version this check could expect to find pinned. If nothing in scope"
  echo "calls a model, scope the control out in baseline-scope.json with a justification."
  exit 2
fi

reg=$(printf '%s\n' "$files" | grep -iE '(model[-_]registry|models|ai/models?)\.(json|ya?ml)$' || true)
if [ -z "$reg" ]; then
  echo "FAIL: this system calls a model but tracks no registry recording which one."
  echo "A model is a dependency whose behaviour changes without its name changing;"
  echo "without a pinned version there is nothing to compare an incident against."
  echo "AI client libraries referenced in:"
  echo "$uses_ai" | head -5
  exit 1
fi

# One argument per file, so a name with a space stays whole.
reg_files=()
while IFS= read -r f; do [ -n "$f" ] && reg_files+=("$f"); done <<< "$reg"
python3 -I - "${reg_files[@]}" <<'PY'
import json, sys, os

PLACEHOLDER = {"", "none", "n/a", "na", "null", "nil", "tbd", "todo", "pending",
               "unknown", "not recorded", "none recorded", "not applicable",
               "placeholder", "changeme", "example", "xxx"}

def real(v):
    if v is None or isinstance(v, bool):
        return False
    if isinstance(v, (list, dict)):
        return len(v) > 0
    return str(v).strip().lower() not in PLACEHOLDER

def first(entry, *names):
    for n in names:
        if n in entry:
            return entry[n]
    return None

def load(path):
    text = open(path, encoding="utf-8").read()
    if path.endswith((".yml", ".yaml")):
        try:
            import yaml
        except ImportError:
            return None, "PyYAML not installed, cannot parse YAML registry"
        return yaml.safe_load(text), None
    return json.loads(text), None

problems, inconclusive, entries_seen = [], [], 0

for path in sys.argv[1:]:
    try:
        doc, note = load(path)
    except OSError as exc:
        inconclusive.append(f"{path}: cannot be read here ({exc.strerror})")
        continue
    except Exception as exc:
        problems.append(f"{path}: unparseable ({exc})")
        continue
    if note:
        inconclusive.append(f"{path}: {note}")
        continue

    if isinstance(doc, dict):
        entries = doc.get("models") or doc.get("registry") or doc.get("entries")
        if entries is None:
            entries = [doc]
    else:
        entries = doc
    if not isinstance(entries, list) or not entries:
        problems.append(f"{path}: no model entries found (expected a list under 'models')")
        continue

    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            problems.append(f"{path}[{i}]: entry is not an object")
            continue
        entries_seen += 1
        label = entry.get("name") or entry.get("id") or f"entry {i}"
        EVAL_NAMES = ("evaluation", "eval", "dataset", "training_data", "data")
        for field, names in (
            ("a pinned version or model id", ("version", "model_id", "modelId",
                                              "revision", "checkpoint", "snapshot")),
            ("a training or evaluation reference", EVAL_NAMES),
            ("a named approver", ("approved_by", "approver", "sign_off",
                                  "signed_off_by", "reviewed_by")),
        ):
            value = first(entry, *names)
            if value is None:
                problems.append(f"{path} :: {label}: no field recording {field} "
                                f"(looked for {', '.join(names)})")
            elif not real(value):
                problems.append(f"{path} :: {label}: {field} is present but empty or a "
                                f"placeholder ({value!r})")

        # One model can serve several purposes, and an evaluation for one says nothing
        # about another. An entry-level check passed when a use recorded "none recorded"
        # beside a use that cited data — which is the placeholder problem again, one level
        # down. Every listed use needs its own evaluation reference.
        uses = entry.get("uses") or entry.get("use_cases") or entry.get("purposes")
        if isinstance(uses, list):
            for j, use in enumerate(uses):
                if not isinstance(use, dict):
                    continue
                use_label = use.get("name") or use.get("purpose") or use.get("id") or f"use {j}"
                ev = first(use, *EVAL_NAMES)
                if ev is None:
                    problems.append(f"{path} :: {label} :: {use_label}: this use cites no "
                                    f"evaluation of its own. A model evaluated for one "
                                    f"purpose is not evaluated for another.")
                elif not real(ev):
                    problems.append(f"{path} :: {label} :: {use_label}: evaluation is "
                                    f"{ev!r}, which records an absence rather than a result.")

if problems:
    print(f"FAIL: model registry does not record what it claims to ({len(problems)} problem(s))")
    for p in problems[:20]:
        print(f"  {p}")
    sys.exit(1)
if inconclusive:
    print("INCONCLUSIVE: the registry could not be read or parsed")
    for p in inconclusive:
        print(f"  {p}")
    sys.exit(2)
print(f"PASS: {entries_seen} model entry/entries each pin a version, cite data or "
      f"evaluation, and name an approver")
for path in sys.argv[1:]:
    print(f"  {path}")
PY
