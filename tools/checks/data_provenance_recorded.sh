#!/usr/bin/env bash
set -uo pipefail
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read — an empty list is not an absence of files"; exit 2; }
# A file counts by a word in its own name, not by holding the letters: constraints.txt held "train".
# People's training is not a model's. A document whose own name says it is a people-training
# record (security-training.md, chk-security-training.json) is left out, but only when
# nothing else in its path points at data: a folder named for datasets, a corpus or data,
# or a data file's extension keeps it in (phishing_training.csv is a classifier's data).
people='(security|awareness|staff|employee|compliance|privacy|onboarding|personnel|role[-_]based|phishing|hipaa|new[-_]hire|sales|safety|harassment|ethics)[._-]?training[^/]*\.(md|txt|pdf|docx?|html?|json|ya?ml|rst)$'
# A log of who was trained is people's too, but only as a document: training-records.json could be a dataset.
logs='(^|/)training[._-](records?|log|register|policy|plan|matrix)\.(md|pdf|docx?|html?|rst)$'
modelish='(^|/)([^/]*[._-])?(models?|ml|ai|train(ing)?|fine[-_]?tun(e|ed|ing)|experiments?|notebooks?|checkpoints?)([._-][^/]*)?/'
dataish='(^|/)(datasets?|corpus|corpora|data)(/|$)|\.(csv|tsv|jsonl|parquet|arrow|tfrecords?|npy|npz|h5|pkl|pt)$'
train=$(git -c core.quotePath=false ls-files \
  | grep -iE '(^|/|[._-])(train(ing)?|fine[-_]?tun(e|ed|ing)|datasets?|corpus|corpora)([._/-]|$)' \
  | while IFS= read -r f; do
      base=${f##*/}
      if { grep -qiE "^[^/]*$people" <<< "$base" || { grep -qiE "$logs" <<< "$base" && ! grep -qiE "$modelish" <<< "$f"; }; } && ! grep -qiE "$dataish" <<< "$f"; then continue; fi
      printf '%s\n' "$f"
    done | head -5 || true)
prov=$(git -c core.quotePath=false ls-files | grep -iE '((data[-_]provenance|datasets?|data[-_]cards?)\.(json|ya?ml)|DATASETS?\.md|data[-_]card.*\.md)$' || true)
if [ -z "$train" ] && [ -z "$prov" ]; then
  echo "INCONCLUSIVE: no training, fine-tuning or dataset artefacts are tracked here."
  echo "A system that calls a hosted model, or loads data from outside the repository,"
  echo "looks exactly like one that uses no data at all. If no data feeds a model in"
  echo "scope, record that in baseline-scope.json under not_applicable with a"
  echo "justification — this check cannot make that determination for you."
  exit 2
fi
[ -z "$prov" ] && { echo "FAIL: training or dataset artefacts are present but no provenance record is tracked"; echo "Read as training or dataset artefacts:"; echo "$train"; exit 1; }
fail=0
for f in $prov; do
  grep -qiE '\b(source|origin|provider|collected_from|url)\b' "$f" || { echo "FAIL: $f names no source for its data"; fail=1; }
  grep -qiE '\b(licen[cs]e|rights|terms|consent|lawful_basis)\b' "$f" || { echo "FAIL: $f records no licence or rights basis"; fail=1; }
  grep -qiE '(personal|pii|phi|sensitive|anonymi[sz]ed|no_?personal)' "$f" || { echo "FAIL: $f does not state whether the data contains personal information"; fail=1; }
done
[ "$fail" -eq 1 ] && exit 1
echo "PASS: data provenance recorded with source, rights basis and personal-data status:"; echo "$prov"
