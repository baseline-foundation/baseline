#!/usr/bin/env python3
"""Resource-by-resource reading of tracked infrastructure declarations, for two checks.

The checks this serves used to search whole files: encryption at rest passed when any declaration in a file
mentioned a KMS key, so one encrypted bucket vouched for an unencrypted database beside it; and least
functionality dropped any line holding '#', so a world-open rule with a trailing comment passed. Here each
resource is read on its own.

    infra_scan.py encryption FILE...   one line per datastore: ENCRYPTED / DEFAULT / DISABLED / UNDECLARED / UNKNOWN
    infra_scan.py ingress FILE...      one line per world-open ingress: WEB (ports 80 and 443 only) or OPEN

It reads Terraform (HCL), CloudFormation (JSON or YAML) and Kubernetes YAML as text. It does not evaluate
modules, variables or anything provisioned outside these files; what it cannot read it reports as UNKNOWN,
never as encrypted or closed. Python 3.9, standard library only.
"""
import os
import re
import subprocess  # nosec B404 - git, with a fixed argument list, to read a file staged in the index
import sys

# Datastores, and whether the provider encrypts them at rest when the declaration says nothing.
# Provider defaults are cited so the check can say why a silent declaration still counts:
#   S3: SSE-S3 applies to every new object since 5 January 2023.
#   DynamoDB, Cloud SQL, Azure Storage: encryption at rest cannot be turned off.
STORES = {
    "aws_db_instance": None, "aws_rds_cluster": None, "aws_ebs_volume": None, "aws_efs_file_system": None,
    "aws_elasticache_replication_group": None, "aws_redshift_cluster": None, "aws_docdb_cluster": None,
    "aws_s3_bucket": "AWS applies SSE-S3 encryption to every new S3 object by default (since 2023-01-05)",
    "aws_dynamodb_table": "DynamoDB encrypts every table at rest; it cannot be turned off",
    "google_sql_database_instance": "Cloud SQL encrypts data at rest; it cannot be turned off",
    "azurerm_storage_account": "Azure Storage encrypts data at rest; it cannot be turned off",
    "AWS::RDS::DBInstance": None, "AWS::RDS::DBCluster": None, "AWS::EC2::Volume": None, "AWS::EFS::FileSystem": None,
    "AWS::S3::Bucket": "AWS applies SSE-S3 encryption to every new S3 object by default (since 2023-01-05)",
    "AWS::DynamoDB::Table": "DynamoDB encrypts every table at rest; it cannot be turned off",
    "PersistentVolumeClaim": None,
}
ON = re.compile(r'(storage_encrypted|encrypted|enable_encryption|StorageEncrypted|Encrypted|at_rest_encryption_enabled)'
                r'["\']?\s*[:=]\s*["\']?true\b|kms_key_id|kms_key_arn|KmsKeyId|sse_algorithm|SSEAlgorithm|'
                r'server_side_encryption_configuration|BucketEncryption|customer_managed_key|encryption_configuration',
                re.I)
OFF = re.compile(r'(storage_encrypted|encrypted|enable_encryption|StorageEncrypted|Encrypted|SSEEnabled)'
                 r'["\']?\s*[:=]\s*["\']?false\b', re.I)
START = re.compile(r'^\s*resource\s+"([A-Za-z0-9_]+)"\s+"([^"]+)"|'            # Terraform
                   r'^\s*"?Type"?\s*:\s*"?(AWS::[A-Za-z0-9:]+)"?|'              # CloudFormation
                   r'^\s*kind\s*:\s*(PersistentVolumeClaim|Service|Ingress)\b', re.M)


def strip_comment(line: str) -> str:
    """The line without a trailing comment: '#' anywhere outside quotes, '//' at the start or after a space."""
    out, quote = [], None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote and line[i - 1] != "\\":
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#" or (ch == "/" and line[i:i + 2] == "//" and (i == 0 or line[i - 1].isspace())):
            break
        out.append(ch)
    return "".join(out)


def code(text: str) -> str:
    return "\n".join(strip_comment(l) for l in text.splitlines())


def blocks(text: str):
    """(kind, name, body, first line) for each resource, its body running to the next resource's start."""
    marks = [(m.start(), m.group(1) or m.group(3) or m.group(4), m.group(2) or "") for m in START.finditer(text)]
    for i, (pos, kind, name) in enumerate(marks):
        end = marks[i + 1][0] if i + 1 < len(marks) else len(text)
        yield kind, name, text[pos:end], text.count("\n", 0, pos) + 1


def read(p: str) -> str:
    """The file's text; a tracked file deleted from the work tree is read as it is staged in the index, as the
    checks' grep searches do (tools/checks/_lib.sh, baseline_search)."""
    if os.path.exists(p):
        with open(p, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    r = subprocess.run(["git", "cat-file", "blob", ":" + p], capture_output=True, check=False)  # nosec B603 B607
    if r.returncode != 0:
        raise OSError(r.returncode, "neither on disk nor staged in the index")
    return r.stdout.decode("utf-8", errors="replace")


def encryption(paths):
    rows = []
    for p in paths:
        try:
            text = code(read(p))
        except OSError as e:
            rows.append(f"UNKNOWN {p}: could not be read ({e.strerror})")
            continue
        found = list(blocks(text))
        separate = {n for k, n, b, _ in found if k == "aws_s3_bucket_server_side_encryption_configuration"
                    for n in re.findall(r'aws_s3_bucket\.([A-Za-z0-9_-]+)\.(?:id|bucket)', b)}
        for kind, name, body, line in found:
            if kind not in STORES:
                continue
            where = f"{p}:{line} {kind}" + (f".{name}" if name else "")
            if OFF.search(body):
                rows.append(f"DISABLED {where}: encryption is declared off")
            elif ON.search(body) or name in separate:
                rows.append(f"ENCRYPTED {where}")
            elif STORES[kind]:
                rows.append(f"DEFAULT {where}: nothing declared; {STORES[kind]}")
            elif kind == "PersistentVolumeClaim":
                rows.append(f"UNKNOWN {where}: whether a volume is encrypted is set by its storage class, "
                            "which is not declared here")
            else:
                rows.append(f"UNDECLARED {where}: no encryption at rest is declared, and this store is not "
                            "encrypted by default")
    return rows


OPEN = re.compile(r'0\.0\.0\.0/0|::/0')
PORT = re.compile(r'(?:from_port|to_port|port|FromPort|ToPort|containerPort|targetPort|nodePort)["\']?\s*[:=]\s*'
                  r'["\']?(\d+)', re.I)


HEAD = re.compile(r'^\s*(ingress|egress)\b|^\s*resource\s+"|SecurityGroupIngress|SecurityGroupEgress|^\s*-\s*IpProtocol', re.I)
EGRESS = re.compile(r'\begress\b|\boutbound\b|SecurityGroupEgress', re.I)


def ingress(paths):
    rows = []
    for p in paths:
        try:
            raw = read(p)
        except OSError as e:
            rows.append(f"UNKNOWN {p}: could not be read ({e.strerror})")
            continue
        lines = code(raw).splitlines()
        for i, l in enumerate(lines):
            if not OPEN.search(l):
                continue
            # The rule this line belongs to: from the nearest rule header above to the next one below.
            top = next((j for j in range(i, max(-1, i - 15), -1) if HEAD.search(lines[j])), max(0, i - 8))
            bottom = next((j for j in range(i + 1, min(len(lines), i + 15)) if HEAD.search(lines[j])),
                          min(len(lines), i + 9))
            window = lines[top:bottom]
            if EGRESS.search(lines[top]) or EGRESS.search(l):
                continue  # an outbound rule: world-open egress is not exposure
            ports = {int(x) for w in window for x in PORT.findall(w)}
            kind = "WEB" if ports and ports <= {80, 443} else "OPEN"
            what = ("ports " + ", ".join(str(x) for x in sorted(ports))) if ports else "no port declared nearby"
            rows.append(f"{kind} {p}:{i + 1}: world-open ingress ({what}): {raw.splitlines()[i].strip()[:120]}")
    return rows


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in ("encryption", "ingress"):
        print("usage: infra_scan.py encryption|ingress FILE...", file=sys.stderr)
        sys.exit(2)
    for row in (encryption if sys.argv[1] == "encryption" else ingress)(sys.argv[2:]):
        print(row)
