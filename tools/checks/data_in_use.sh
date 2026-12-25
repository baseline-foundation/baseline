#!/usr/bin/env bash
# BL-SC-07 — sensitive data is masked where it need not be seen, and test data is protected.
#
# Reads evidence/security-settings.json, the system's record of how its security settings are
# set, for BL-SC-07's settings in catalog/settings.json. Each applicable setting must pass its test
# and be proven: by text in a committed file, or by a dated check of the system where it is set,
# with committed evidence. See tools/checks/security_settings.py for every rule.
set -uo pipefail
command -v python3 >/dev/null 2>&1 || { echo "INCONCLUSIVE: python3 not on PATH"; exit 2; }
home="${BASELINE_HOME:-}"
[ -n "$home" ] || home="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"   # never the target's own tools
exec python3 -I "$home/tools/checks/security_settings.py" BL-SC-07 "$home"
