#!/usr/bin/env bash
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read — an empty list is not an absence of files"; exit 2; }
iac=$(git -c core.quotePath=false ls-files | grep -E '(\.tf$|\.ya?ml$|\.json$)' | grep -vE '(package-lock|node_modules)' || true)
iac=$(baseline_drop_toolkit_copies "$iac")
[ -z "$iac" ] && { echo "INCONCLUSIVE: no tracked infrastructure declarations"; exit 2; }

stores=$(baseline_search "$iac" -rIlEi '(aws_db_instance|aws_rds_cluster|aws_s3_bucket|aws_ebs_volume|aws_dynamodb_table|google_sql_database_instance|azurerm_storage_account|persistentvolumeclaim)') \
  || baseline_search_failed
if [ -z "$stores" ]; then
  echo "INCONCLUSIVE: no datastore or bucket is declared in the tracked infrastructure."
  echo "That is not the same as the system holding no data at rest — a managed database"
  echo "provisioned outside this repository looks identical from here. If the control"
  echo "genuinely does not apply, say so in baseline-scope.json under not_applicable with"
  echo "a justification; if it does, point this check at the infrastructure that declares"
  echo "the store, or attest to the encryption configuration."
  exit 2
fi

disabled=$(baseline_search "$stores" -rInEi '(storage_encrypted[[:space:]]*=[[:space:]]*false|encrypted[[:space:]]*=[[:space:]]*false|enable_encryption[[:space:]]*:[[:space:]]*false)') \
  || baseline_search_failed
enabled=$(baseline_search "$stores" -rIlEi '(storage_encrypted|server_side_encryption|kms_key_id|kms_key_arn|encryption_configuration|sse_algorithm|encryption_at_rest|customer_managed_key)') \
  || baseline_search_failed

if [ -n "$disabled" ]; then echo "FAIL: encryption explicitly disabled:"; echo "$disabled" | head -10; exit 1; fi
if [ -z "$enabled" ]; then
  echo "FAIL: datastore declarations found but none declares encryption at rest:"; echo "$stores" | head -10; exit 1
fi
echo "PASS: encryption at rest declared on tracked datastores:"; echo "$enabled" | head -8
