#!/usr/bin/env bash
# Exit 0 pass, 1 fail, 2 inconclusive.
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "git not available"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "not a git work tree"; exit 2; }

PATTERNS='-----BEGIN (RSA|OPENSSH|DSA|EC|PGP) PRIVATE KEY-----|AKIA[0-9A-Z]{16}|(secret|password|passwd|api_?key|token)[[:space:]]*[:=][[:space:]]*["'"'"'][A-Za-z0-9/+=_-]{16,}["'"'"']'
hits=0
while IFS= read -r f; do
  case "$f" in
    *.lock|*.sum|*.min.js|*.map|attestations/*|evidence/*) continue ;;
  esac
  # Baseline's own committed output quotes what this check matched last time.
  baseline_is_output_path "$f" && continue
  if grep -InE "$PATTERNS" -- "$f" 2>/dev/null | grep -vE 'EXAMPLE|PLACEHOLDER|CHANGEME|\$\{|<[A-Z_]+>'; then
    hits=$((hits+1))
  fi
done < <(git ls-files)

if [ "$hits" -gt 0 ]; then echo "FAIL: $hits file(s) contain candidate secrets (lines above)"; exit 1; fi
echo "PASS: no candidate secrets in $(git ls-files | wc -l | tr -d ' ') tracked files"
