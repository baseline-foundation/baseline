#!/usr/bin/env bash
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read — an empty list is not an absence of files"; exit 2; }
PAT='sk-[A-Za-z0-9]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|(OPENAI|ANTHROPIC|COHERE|MISTRAL|HUGGINGFACE|GEMINI|GROQ)_API_KEY[[:space:]]*[:=][[:space:]]*["'"'"'][^"'"'"'${<]{12,}'
hits=0
while IFS= read -r f; do
  case "$f" in *.lock|*.sum|*.min.js|*.map|attestations/*|evidence/*) continue ;; esac
  baseline_is_output_path "$f" && continue
  # A search that cannot run is inconclusive, never a pass (see no_secrets_in_repo.sh).
  out=$(grep -InE -e "$PAT" -- "$f" 2>&1); rc=$?
  if [ "$rc" -ge 2 ]; then echo "INCONCLUSIVE: could not search $f: $out"; exit 2; fi
  if [ "$rc" -eq 0 ]; then
    kept=$(printf '%s\n' "$out" | grep -vE 'EXAMPLE|PLACEHOLDER|CHANGEME|REDACTED|xxx|\$\{|<[A-Z_]+>' || true)
    if [ -n "$kept" ]; then printf '%s\n' "$kept"; hits=$((hits+1)); fi
  fi
done < <(git ls-files)
[ "$hits" -gt 0 ] && { echo "FAIL: $hits file(s) contain an AI provider credential"; exit 1; }
echo "PASS: no AI provider credentials in $(git ls-files | wc -l | tr -d ' ') tracked files"
