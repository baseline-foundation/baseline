#!/usr/bin/env bash
set -uo pipefail
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read — an empty list is not an absence of files"; exit 2; }
# A file counts by a word in its own name, not by holding the letters: constraints.txt held "train".
# People's training is not a model's: security-training.md, awareness_training/ and the like
# are a training programme's records, and are left out.
train=$(git -c core.quotePath=false ls-files \
  | grep -iE '(^|/|[._-])(train(ing)?|fine[-_]?tun(e|ed|ing)|datasets?|corpus|corpora)([._/-]|$)' \
  | grep -viE '(security|awareness|staff|employee|compliance|privacy|onboarding|personnel|role[-_]based|phishing)[._-]?training' \
  | head -5 || true)
prov=$(git -c core.quotePath=false ls-files | grep -iE '((data[-_]provenance|datasets?|data[-_]cards?)\.(json|ya?ml)|DATASETS?\.md|data[-_]card.*\.md)$' || true)
if [ -z "$train" ] && [ -z "$prov" ]; then
  echo "INCONCLUSIVE: no training, fine-tuning or dataset artefacts are tracked here."
  echo "A system that calls a hosted model, or loads data from outside the repository,"
  echo "looks exactly like one that uses no data at all. If no data feeds a model in"
  echo "scope, record that in baseline-scope.json under not_applicable with a"
  echo "justification — this check cannot make that determination for you."
  exit 2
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
