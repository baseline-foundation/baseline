#!/usr/bin/env bash
set -uo pipefail
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
inv=$(git ls-files | grep -iE '(ai[-_]inventory|ai/inventory|models?[-_]inventory|agents?[-_]inventory)\.(json|ya?ml|csv|md)$' || true)
if [ -z "$inv" ]; then
  echo "FAIL: no AI system or agent inventory tracked in source (expected ai-inventory.json|yaml or ai/inventory.*)"; exit 1
fi
missing=0
for f in $inv; do
  if ! grep -qiE '\b(owner|accountable|responsible)\b' "$f"; then
    echo "FAIL: $f lists AI systems but names no owner"; missing=1
  fi
  if ! grep -qiE '\b(purpose|use|description|intended)\b' "$f"; then
    echo "FAIL: $f names no purpose or intended use"; missing=1
  fi
done
[ "$missing" -eq 1 ] && exit 1
echo "PASS: AI inventory tracked with owner and purpose:"; echo "$inv"
