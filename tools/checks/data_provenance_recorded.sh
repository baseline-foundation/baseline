#!/usr/bin/env bash
set -uo pipefail
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
train=$(git ls-files | grep -iE '(train|fine[-_]?tun|dataset|corpus)' | head -5 || true)
prov=$(git ls-files | grep -iE '((data[-_]provenance|datasets?|data[-_]cards?)\.(json|ya?ml)|DATASETS?\.md|data[-_]card.*\.md)$' || true)
if [ -z "$train" ] && [ -z "$prov" ]; then
  echo "NOT APPLICABLE: no training, fine-tuning or dataset artefacts tracked in this repository"; exit 3
fi
[ -z "$prov" ] && { echo "FAIL: training or dataset artefacts are present but no provenance record is tracked"; exit 1; }
fail=0
for f in $prov; do
  grep -qiE '\b(source|origin|provider|collected_from|url)\b' "$f" || { echo "FAIL: $f names no source for its data"; fail=1; }
  grep -qiE '\b(licen[cs]e|rights|terms|consent|lawful_basis)\b' "$f" || { echo "FAIL: $f records no licence or rights basis"; fail=1; }
  grep -qiE '(personal|pii|phi|sensitive|anonymi[sz]ed|no_?personal)' "$f" || { echo "FAIL: $f does not state whether the data contains personal information"; fail=1; }
done
[ "$fail" -eq 1 ] && exit 1
echo "PASS: data provenance recorded with source, rights basis and personal-data status:"; echo "$prov"
