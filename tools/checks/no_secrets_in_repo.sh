#!/usr/bin/env bash
# Exit 0 pass, 1 fail, 2 inconclusive. The scan, what it matches and what it does not
# search are in _secret_scan.py and in checks/chk-no-secrets-in-repo.json.
set -uo pipefail
command -v python3 >/dev/null 2>&1 || { echo "INCONCLUSIVE: python3 not available"; exit 2; }
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not available"; exit 2; }
exec python3 "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_secret_scan.py" general
