#!/usr/bin/env bash
# Exit 0 pass, 1 fail, 2 inconclusive. What is searched and what is not: see
# baseline_secret_scan in _lib.sh, and this check's definition.
#
# Matches, ignoring case: a private key header of any type, including PKCS#8, encrypted and
# PGP ("PRIVATE KEY BLOCK") headers; an AWS access key id; and a quoted value of 16 or more
# letters, digits or / + = _ - assigned with = or : to a name containing password, passwd,
# secret, api_key, apikey or token (DB_PASSWORD, client_secret, access_token).
# Not matched: unquoted values, values containing other symbols, and other providers'
# token shapes (GitHub, Slack, Stripe). tools/preflight-deploy.py, which guards the
# published site, matches those; this check will move to its patterns.
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
PATTERN='-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY( BLOCK)?-----|AKIA[0-9A-Z]{16}|[A-Za-z0-9_]*(secret|password|passwd|api_?key|token)[A-Za-z0-9_]*[[:space:]]*[:=][[:space:]]*["'"'"'][A-Za-z0-9/+=_-]{16,}["'"'"']'
EXCUSE='EXAMPLE|PLACEHOLDER|CHANGEME'
baseline_secret_scan "candidate secrets" "$PATTERN" "$EXCUSE"
