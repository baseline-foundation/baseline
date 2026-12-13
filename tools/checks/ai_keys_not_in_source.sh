#!/usr/bin/env bash
# Exit 0 pass, 1 fail, 2 inconclusive.
#
# What this matches, in tracked files read as UTF-8 text: OpenAI-style (sk-), Anthropic
# (sk-ant-) and Google (AIza) key shapes, and a quoted value assigned to a provider's
# *_API_KEY variable.
# What it does not see, stated rather than implied: binary files (grep skips any file with a
# NUL byte), UTF-16 and other encodings, unquoted values, and files skipped by rule below.
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not available"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree"; exit 2; }

PATTERNS='sk-[A-Za-z0-9]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|(OPENAI|ANTHROPIC|COHERE|MISTRAL|HUGGINGFACE|GEMINI|GROQ)_API_KEY[[:space:]]*[:=][[:space:]]*["'"'"'][^"'"'"'${<]{12,}'
# A match is excused only when the matched text itself is a placeholder. Until 0.7.4 a whole
# line was excused if the word appeared anywhere on it, so a real key beside a comment
# saying EXAMPLE passed.
EXCUSE='EXAMPLE|PLACEHOLDER|CHANGEME|REDACTED|xxx|\$\{|<[A-Z_]+>'

list=$(mktemp); trap 'rm -f "$list"' EXIT
git ls-files -z > "$list" || { echo "INCONCLUSIVE: git could not list the tracked files"; exit 2; }
[ -s "$list" ] || { echo "INCONCLUSIVE: no tracked files — an empty list is not an absence of secrets"; exit 2; }

hits=0; searched=0; skipped=0
while IFS= read -r -d '' f; do
  case "$f" in
    *.lock|*.sum|*.min.js|*.map|attestations/*|evidence/*) skipped=$((skipped+1)); continue ;;
  esac
  # Baseline's own committed output quotes what this check matched last time.
  if baseline_is_output_path "$f"; then skipped=$((skipped+1)); continue; fi
  # Deleted from the work tree, a symbolic link, or a submodule: nothing here to read.
  if [ ! -f "$f" ] || [ -L "$f" ]; then skipped=$((skipped+1)); continue; fi
  searched=$((searched+1))
  # A search that cannot run is inconclusive, never a pass (see no_secrets_in_repo.sh).
  out=$(grep -InoE -e "$PATTERNS" -- "$f" 2>&1); rc=$?
  if [ "$rc" -ge 2 ]; then echo "INCONCLUSIVE: could not search $f: $out"; exit 2; fi
  [ "$rc" -eq 0 ] || continue
  found=0
  while IFS= read -r m; do
    [[ "${m#*:}" =~ $EXCUSE ]] && continue
    printf '%s:%s\n' "$f" "$m"; found=1
  done <<< "$out"
  [ "$found" -eq 1 ] && hits=$((hits+1))
done < "$list"

if [ "$hits" -gt 0 ]; then echo "FAIL: $hits file(s) contain an AI provider credential (lines above)"; exit 1; fi
echo "PASS: no AI provider credentials in $searched searched file(s); $skipped skipped by rule (lock, sum, minified and map files, attestations/, evidence/, output paths, links, deleted files)"
