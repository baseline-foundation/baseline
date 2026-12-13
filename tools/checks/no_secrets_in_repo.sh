#!/usr/bin/env bash
# Exit 0 pass, 1 fail, 2 inconclusive.
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not available"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree"; exit 2; }

PATTERNS='-----BEGIN (RSA|OPENSSH|DSA|EC|PGP) PRIVATE KEY-----|AKIA[0-9A-Z]{16}|(secret|password|passwd|api_?key|token)[[:space:]]*[:=][[:space:]]*["'"'"'][A-Za-z0-9/+=_-]{16,}["'"'"']'
hits=0
while IFS= read -r f; do
  case "$f" in
    *.lock|*.sum|*.min.js|*.map|attestations/*|evidence/*) continue ;;
  esac
  # Baseline's own committed output quotes what this check matched last time.
  baseline_is_output_path "$f" && continue
  # -e: the pattern begins with "-----BEGIN", which grep would otherwise read as an option.
  # Until 0.7.4 it did: grep exited 2 on every file, the error was discarded, and the check
  # passed whatever the repository held. A search that cannot run is now inconclusive.
  out=$(grep -InE -e "$PATTERNS" -- "$f" 2>&1); rc=$?
  if [ "$rc" -ge 2 ]; then echo "INCONCLUSIVE: could not search $f: $out"; exit 2; fi
  if [ "$rc" -eq 0 ]; then
    kept=$(printf '%s\n' "$out" | grep -vE 'EXAMPLE|PLACEHOLDER|CHANGEME|\$\{|<[A-Z_]+>' || true)
    if [ -n "$kept" ]; then printf '%s\n' "$kept"; hits=$((hits+1)); fi
  fi
done < <(git ls-files)

if [ "$hits" -gt 0 ]; then echo "FAIL: $hits file(s) contain candidate secrets (lines above)"; exit 1; fi
echo "PASS: no candidate secrets in $(git ls-files | wc -l | tr -d ' ') tracked files"
