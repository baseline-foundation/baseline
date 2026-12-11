#!/usr/bin/env bash
set -uo pipefail
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
reg=$(git ls-files | grep -iE '(model[-_]registry|models|ai/models?)\.(json|ya?ml)$' || true)
[ -z "$reg" ] && { echo "FAIL: no model registry tracked in source"; exit 1; }
fail=0
for f in $reg; do
  grep -qiE '\b(version|model_id|revision|checkpoint|snapshot)\b' "$f" || { echo "FAIL: $f pins no model version or id"; fail=1; }
  grep -qiE '\b(data|dataset|training_data|eval|evaluation)\b' "$f" || { echo "FAIL: $f references no training or evaluation data"; fail=1; }
  grep -qiE '\b(approved_by|approver|sign_?off|reviewed_by)\b' "$f" || { echo "FAIL: $f records no approver for deployment"; fail=1; }
done
[ "$fail" -eq 1 ] && exit 1
echo "PASS: model registry pins version, data reference and approver:"; echo "$reg"
