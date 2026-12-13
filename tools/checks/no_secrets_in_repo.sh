#!/usr/bin/env bash
# Exit 0 pass, 1 fail, 2 inconclusive.
#
# What this matches, in tracked files read as UTF-8 text: private key headers of any type,
# AWS access key ids, and a quoted value of 16+ letters, digits or / + = _ - assigned to a
# name such as password, secret, api_key or token.
# What it does not see, stated rather than implied: binary files (grep skips any file with a
# NUL byte), UTF-16 and other encodings, unquoted values, values containing other symbols,
# and files skipped by rule below. tools/preflight-deploy.py, which guards the published
# site, matches far more; this check will move to its patterns.
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not available"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree"; exit 2; }

PATTERNS='-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|(secret|password|passwd|api_?key|token)[[:space:]]*[:=][[:space:]]*["'"'"'][A-Za-z0-9/+=_-]{16,}["'"'"']'
# A match is excused only when the matched text itself is a placeholder. Until 0.7.4 a whole
# line was excused if the word appeared anywhere on it, so a real key beside a comment
# saying EXAMPLE passed.
EXCUSE='EXAMPLE|PLACEHOLDER|CHANGEME|\$\{|<[A-Z_]+>'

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
  # -e: the pattern begins with "-----BEGIN", which grep would otherwise read as an option.
  # Until 0.7.4 it did: grep exited 2 on every file, the error was discarded, and the check
  # passed whatever the repository held. A search that cannot run is now inconclusive.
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

if [ "$hits" -gt 0 ]; then echo "FAIL: $hits file(s) contain candidate secrets (lines above)"; exit 1; fi
echo "PASS: no candidate secrets in $searched searched file(s); $skipped skipped by rule (lock, sum, minified and map files, attestations/, evidence/, output paths, links, deleted files)"
