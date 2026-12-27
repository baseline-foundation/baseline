#!/usr/bin/env bash
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read — an empty list is not an absence of files"; exit 2; }
iac=$(git -c core.quotePath=false ls-files | grep -E '(\.tf$|\.ya?ml$|\.json$)' | grep -vE '(package-lock|node_modules)' || true)
iac=$(baseline_drop_toolkit_copies "$iac")
[ -z "$iac" ] && { echo "INCONCLUSIVE: no tracked infrastructure declarations"; exit 2; }

stores=$(baseline_search "$iac" -rIlEi '(aws_db_instance|aws_rds_cluster|aws_s3_bucket|aws_ebs_volume|aws_efs_file_system|aws_elasticache_replication_group|aws_redshift_cluster|aws_docdb_cluster|aws_dynamodb_table|google_sql_database_instance|azurerm_storage_account|persistentvolumeclaim|AWS::RDS::DB(Instance|Cluster)|AWS::EC2::Volume|AWS::EFS::FileSystem|AWS::ElastiCache::ReplicationGroup|AWS::Redshift::Cluster|AWS::DocDB::DBCluster|AWS::S3::Bucket|AWS::DynamoDB::Table)') \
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

# Each datastore is judged by its own declaration: one encrypted store in a file does not vouch for another
# beside it (tools/checks/infra_scan.py).
command -v python3 >/dev/null 2>&1 || { echo "INCONCLUSIVE: python3 not on PATH"; exit 2; }
home="${BASELINE_HOME:-}"
rows=$(printf '%s\n' "$stores" | tr '\n' '\0' | xargs -0 python3 -I "$home/tools/checks/infra_scan.py" encryption) \
  || { echo "INCONCLUSIVE: the datastore declarations could not be read"; exit 2; }
bad=$(printf '%s\n' "$rows" | grep -E '^(DISABLED|UNDECLARED) ' || true)
unknown=$(printf '%s\n' "$rows" | grep -E '^UNKNOWN ' || true)
if [ -n "$bad" ]; then
  echo "FAIL: a datastore is not encrypted at rest:"; printf '%s\n' "$bad" | head -10
  [ -n "$unknown" ] && { echo "Also not readable here:"; printf '%s\n' "$unknown" | head -5; }
  exit 1
fi
if [ -n "$unknown" ]; then
  echo "INCONCLUSIVE: whether these stores are encrypted is not declared where this check can read it:"
  printf '%s\n' "$unknown" | head -10
  exit 2
fi
if [ -z "$rows" ]; then
  echo "INCONCLUSIVE: the files that name a datastore declare none that this check can read as a resource:"
  printf '%s\n' "$stores" | head -10
  exit 2
fi
echo "PASS: every declared datastore is encrypted at rest:"; printf '%s\n' "$rows" | head -10
