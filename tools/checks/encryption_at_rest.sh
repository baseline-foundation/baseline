#!/usr/bin/env bash
set -uo pipefail
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
iac=$(git ls-files | grep -E '(\.tf$|\.ya?ml$|\.json$)' | grep -vE '(package-lock|node_modules)' || true)
[ -z "$iac" ] && { echo "INCONCLUSIVE: no tracked infrastructure declarations"; exit 2; }

stores=$(grep -rIlEi '(aws_db_instance|aws_rds_cluster|aws_s3_bucket|aws_ebs_volume|aws_dynamodb_table|google_sql_database_instance|azurerm_storage_account|persistentvolumeclaim)' -- $iac 2>/dev/null || true)
[ -z "$stores" ] && { echo "NOT APPLICABLE: no datastore or bucket declared in tracked infrastructure"; exit 3; }

disabled=$(grep -rInEi '(storage_encrypted[[:space:]]*=[[:space:]]*false|encrypted[[:space:]]*=[[:space:]]*false|enable_encryption[[:space:]]*:[[:space:]]*false)' -- $stores 2>/dev/null || true)
enabled=$(grep -rIlEi '(storage_encrypted|server_side_encryption|kms_key_id|kms_key_arn|encryption_configuration|sse_algorithm|encryption_at_rest|customer_managed_key)' -- $stores 2>/dev/null || true)

if [ -n "$disabled" ]; then echo "FAIL: encryption explicitly disabled:"; echo "$disabled" | head -10; exit 1; fi
if [ -z "$enabled" ]; then
  echo "FAIL: datastore declarations found but none declares encryption at rest:"; echo "$stores" | head -10; exit 1
fi
echo "PASS: encryption at rest declared on tracked datastores:"; echo "$enabled" | head -8
