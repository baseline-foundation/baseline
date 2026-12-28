#!/usr/bin/env python3
"""Resource-by-resource reading of tracked infrastructure declarations, for two checks.

The checks this serves used to search whole files: encryption at rest passed when any declaration in a file
mentioned a KMS key, so one encrypted bucket vouched for an unencrypted database beside it; and least
functionality dropped any line holding '#', so a world-open rule with a trailing comment passed. Here each
resource is read on its own, comments and tags are set aside, and a block that is not a resource (an output,
a variable, a CloudFormation Outputs section) ends the resource above it.

    infra_scan.py encryption FILE...   one line per datastore: ENCRYPTED / DEFAULT / DISABLED / UNDECLARED / UNKNOWN
    infra_scan.py ingress FILE...      one line per world-open ingress: WEB (ports 80 and 443 only) or OPEN

It reads Terraform (HCL), CloudFormation (JSON or YAML) and Kubernetes YAML as text. It does not evaluate
modules, variables or anything provisioned outside these files. What it cannot read or cannot decide it
reports as UNKNOWN or OPEN, never as encrypted or closed. Python 3.9, standard library only.
"""
import json
import os
import re
import subprocess  # nosec B404 - git, with a fixed argument list, to read a file staged in the index
import sys

# Datastores, and whether the provider encrypts them at rest when the declaration says nothing.
#   S3: SSE-S3 applies to every new object since 5 January 2023.
#   DynamoDB, Cloud SQL, Azure Storage: encryption at rest cannot be turned off.
S3_DEFAULT = "AWS applies SSE-S3 encryption to every new S3 object by default (since 2023-01-05)"
STORES = {
    "aws_db_instance": None, "aws_rds_cluster": None, "aws_ebs_volume": None, "aws_efs_file_system": None,
    "aws_elasticache_replication_group": None, "aws_redshift_cluster": None, "aws_docdb_cluster": None,
    "aws_s3_bucket": S3_DEFAULT,
    "aws_dynamodb_table": "DynamoDB encrypts every table at rest; it cannot be turned off",
    "google_sql_database_instance": "Cloud SQL encrypts data at rest; it cannot be turned off",
    "azurerm_storage_account": "Azure Storage encrypts data at rest; it cannot be turned off",
    "AWS::RDS::DBInstance": None, "AWS::RDS::DBCluster": None, "AWS::EC2::Volume": None, "AWS::EFS::FileSystem": None,
    "AWS::ElastiCache::ReplicationGroup": None, "AWS::Redshift::Cluster": None, "AWS::DocDB::DBCluster": None,
    "AWS::S3::Bucket": S3_DEFAULT,
    "AWS::DynamoDB::Table": "DynamoDB encrypts every table at rest; it cannot be turned off",
    "PersistentVolumeClaim": None,
}
# An encryption setting counts only as an attribute of the resource itself, at the start of its own line: a
# longer attribute that merely ends in kms_key_id (performance_insights_kms_key_id) is about something else.
ATTR = r'^\s*"?(?:{})"?\s*[:=]\s*'
ON = re.compile(ATTR.format(r'storage_encrypted|encrypted|enable_encryption|StorageEncrypted|Encrypted|'
                            r'at_rest_encryption_enabled|AtRestEncryptionEnabled') + r'"?true\b|'
                + ATTR.format(r'kms_key_id|kms_key_arn|KmsKeyId|sse_algorithm|SSEAlgorithm|customer_managed_key') +
                r'|^\s*"?(?:server_side_encryption_configuration|BucketEncryption|encryption_configuration|'
                r'SSESpecification)"?\s*[:={]', re.M)
OFF = re.compile(ATTR.format(r'storage_encrypted|encrypted|enable_encryption|StorageEncrypted|Encrypted|SSEEnabled|'
                             r'at_rest_encryption_enabled|AtRestEncryptionEnabled') + r'"?false\b', re.M)
# Where a resource starts, and the top-level blocks that are not resources but still end the one above.
START = re.compile(r'^\s*resource\s+"([A-Za-z0-9_]+)"\s+"([^"]+)"|'                       # Terraform resource
                   r'^\s*"?Type"?\s*:\s*"?(AWS::[A-Za-z0-9:]+)"?|'                         # CloudFormation
                   r'^\s*kind\s*:\s*(PersistentVolumeClaim|Service|Ingress|NetworkPolicy)\b|'  # Kubernetes
                   r'^(?:data|output|variable|module|locals|provider|terraform)\b()|'       # other Terraform blocks
                   r'^\s{0,2}"?(?:Outputs|Parameters|Mappings|Conditions|Metadata)"?\s*:()', re.M)
# An encryption setting given by a variable or reference: what it resolves to is not in these files.
VARIABLE = re.compile(ATTR.format(r'storage_encrypted|encrypted|enable_encryption|StorageEncrypted|Encrypted|'
                                  r'kms_key_id|KmsKeyId') + r'"?(?:var\.|local\.|module\.|\$\{|!Ref|Ref\b|\{\s*"?Ref|Fn::|!If)',
                      re.M)
TAGS = re.compile(r'\b(?:tags|tags_all|labels|default_tags)\s*=\s*\{[^{}]*\}', re.S)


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
    """The text with comments and tag maps set aside, its line numbers kept."""
    text = re.sub(r'/\*.*?\*/', lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    text = TAGS.sub(lambda m: "\n" * m.group(0).count("\n"), text)
    return "\n".join(strip_comment(l) for l in text.splitlines())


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


def blocks(text: str):
    """(kind, name, body, first line) for each block, its body running to the next block's start. A block that
    is not a resource has kind ''."""
    marks = [(m.start(), m.group(1) or m.group(3) or m.group(4) or "", m.group(2) or "") for m in START.finditer(text)]
    for i, (pos, kind, name) in enumerate(marks):
        end = marks[i + 1][0] if i + 1 < len(marks) else len(text)
        yield kind, name, text[pos:end], text.count("\n", 0, pos) + 1


def cfn_resources(raw: str, text: str):
    """(logical id, type, body text, first line) for each resource of a CloudFormation template, read by its
    structure: a resource's Properties may come before or after its Type, so a Type line cannot mark its start.
    None when the file is not a CloudFormation template."""
    if "AWS::" not in text or "Resources" not in text:
        return None
    try:
        doc = json.loads(raw)
    except ValueError:
        doc = None
    if isinstance(doc, dict):
        res = doc.get("Resources")
        if not isinstance(res, dict):
            return None
        return [(k, str(v.get("Type", "")), json.dumps(v.get("Properties", {}), indent=1), 1)
                for k, v in res.items() if isinstance(v, dict)]
    lines = text.splitlines()
    start = next((i for i, l in enumerate(lines) if re.match(r'^Resources\s*:\s*$', l)), None)
    if start is None:
        return None
    out, cur, ind = [], None, None
    for i in range(start + 1, len(lines)):
        l = lines[i]
        if not l.strip():
            continue
        lead = len(l) - len(l.lstrip())
        if lead == 0:
            break
        if ind is None:
            ind = lead
        if lead == ind and re.match(r'^\s*[A-Za-z0-9]+\s*:\s*$', l):
            cur = [l.strip()[:-1].strip(), "", [], i + 1]
            out.append(cur)
        elif cur is not None:
            cur[2].append(l)
            m = re.match(r'^\s*Type\s*:\s*"?(AWS::[A-Za-z0-9:]+)', l)
            if m and not cur[1]:  # the resource's own Type is the first one in its block
                cur[1] = m.group(1)
    return [(k, t, "\n".join(b), n) for k, t, b, n in out]


def judge_store(kind: str, body: str, separate: bool = False):
    if OFF.search(body):
        return "DISABLED", "encryption is declared off"
    if ON.search(body) or separate:
        return "ENCRYPTED", ""
    if VARIABLE.search(body):
        return "UNKNOWN", "its encryption is set by a variable or reference that is not resolved here"
    if STORES[kind]:
        return "DEFAULT", "nothing declared; " + STORES[kind]
    if kind == "PersistentVolumeClaim":
        return "UNKNOWN", "whether a volume is encrypted is set by its storage class, which is not declared here"
    return "UNDECLARED", "no encryption at rest is declared, and this store is not encrypted by default"


def encryption(paths):
    rows = []
    for p in paths:
        try:
            raw = read(p)
            text = code(raw)
        except OSError as e:
            rows.append(f"UNKNOWN {p}: could not be read ({e.strerror})")
            continue
        cfn = cfn_resources(raw, text)
        if cfn is not None:
            for lid, kind, body, line in cfn:
                if kind in STORES:
                    verdict, why = judge_store(kind, body)
                    rows.append(f"{verdict} {p}:{line} {kind} {lid}" + (f": {why}" if why else ""))
            continue
        found = list(blocks(text))
        separate = {n for k, _, b, _ in found if k == "aws_s3_bucket_server_side_encryption_configuration"
                    for n in re.findall(r'aws_s3_bucket\.([A-Za-z0-9_-]+)\.(?:id|bucket)', b)}
        for kind, name, body, line in found:
            if kind not in STORES:
                continue
            where = f"{p}:{line} {kind}" + (f".{name}" if name else "")
            verdict, why = judge_store(kind, body, name in separate)
            rows.append(f"{verdict} {where}" + (f": {why}" if why else ""))
    return rows


OPEN = re.compile(r'0\.0\.0\.0/0|::/0|source_address_prefix(?:es)?\s*=\s*\[?\s*"(?:\*|Internet|Any)"', re.I)
# The header of one rule. Everything from it to the next header is that rule.
HEAD = re.compile(r'^\s*(?:dynamic\s+")?(?:ingress|egress)"?\s*\{|^\s*resource\s+"|^\s*-\s+"?[A-Za-z][A-Za-z0-9]*"?\s*:|'
                  r'^\s*"?(?:SecurityGroupIngress|SecurityGroupEgress)"?\s*:|^\s*\{\s*"IpProtocol"|'
                  r'^\s*"?Type"?\s*:\s*"?AWS::', re.I | re.M)
EGRESS = re.compile(r'^\s*(?:dynamic\s+")?egress"?\s*\{|\btype\s*=\s*"egress"|_egress_rule\b|'
                    r'direction\s*=\s*"(?:EGRESS|Outbound)"|SecurityGroupEgress|^\s*egress\s*:', re.I | re.M)
FROM = re.compile(r'(?:from_port|FromPort)"?\s*[:=]\s*"?(-?\d+)', re.I)
TO = re.compile(r'(?:to_port|ToPort)"?\s*[:=]\s*"?(-?\d+)', re.I)
SINGLE = re.compile(r'(?<![a-z_])(?:port|containerPort|targetPort|nodePort)"?\s*[:=]\s*"?(\d+)', re.I)
AZURE_PORTS = re.compile(r'destination_port_ranges?\s*=\s*\[?\s*((?:"[^"]*"\s*,?\s*)+)', re.I)
ALL_PROTOCOLS = re.compile(r'(?:protocol|IpProtocol|ip_protocol)"?\s*[:=]\s*"?(-1|all)"?', re.I)


def judge(window: list) -> tuple:
    """WEB when the rule opens only ports 80 and 443, one port at a time; otherwise OPEN, with why."""
    text = "\n".join(window)
    if ALL_PROTOCOLS.search(text):
        return "OPEN", "every protocol and port"
    if re.search(r'\bfor_each\b|\bdynamic\b|\$\{|\bvar\.', text):
        return "OPEN", "ports set by a variable or loop, which this check cannot read"
    froms, tos = [int(x) for x in FROM.findall(text)], [int(x) for x in TO.findall(text)]
    ranges = list(zip(froms, tos)) if froms and len(froms) == len(tos) else []
    if (froms or tos) and not ranges:
        return "OPEN", "a port range whose ends cannot be paired"
    ranges += [(int(x), int(x)) for x in SINGLE.findall(text)]
    for group in AZURE_PORTS.findall(text):
        for v in re.findall(r'"([^"]*)"', group):
            if v.strip() == "*":
                return "OPEN", "every port"
            m = re.fullmatch(r'\s*(\d+)\s*(?:-\s*(\d+))?\s*', v)
            if not m:
                return "OPEN", f"a port range this check cannot read ({v})"
            ranges.append((int(m.group(1)), int(m.group(2) or m.group(1))))
    if not ranges:
        return "OPEN", "no port declared"
    desc = ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in ranges)
    if all(a == b and a in (80, 443) for a, b in ranges):
        return "WEB", "ports " + desc
    return "OPEN", "ports " + desc


def outbound_parent(lines: list, top: int) -> bool:
    """Whether the YAML keys enclosing a list item make it an outbound rule (SecurityGroupEgress, egress)."""
    ind = len(lines[top]) - len(lines[top].lstrip())
    for j in range(top - 1, max(-1, top - 40), -1):
        l = lines[j]
        if not l.strip():
            continue
        lead = len(l) - len(l.lstrip())
        if lead < ind or (lead == ind and not l.lstrip().startswith("-")):
            if re.match(r'^\s*"?(?:SecurityGroupEgress|egress)"?\s*:', l, re.I):
                return True
            if re.match(r'^\s*"?(?:SecurityGroupIngress|ingress)"?\s*:', l, re.I):
                return False
            ind = lead
    return False


def ingress(paths):
    rows = []
    for p in paths:
        try:
            raw = read(p)
        except OSError as e:
            rows.append(f"UNKNOWN {p}: could not be read ({e.strerror})")
            continue
        lines = code(raw).splitlines()
        raw_lines = raw.splitlines()
        heads = [j for j, l in enumerate(lines) if HEAD.search(l)]
        for i, l in enumerate(lines):
            if not OPEN.search(l):
                continue
            top = max([j for j in heads if j <= i], default=max(0, i - 8))
            bottom = min([j for j in heads if j > i], default=min(len(lines), i + 9))
            window = lines[top:bottom]
            # A Terraform resource that is itself one rule (aws_security_group_rule, ..._egress_rule) holds its
            # direction in its own line or a type attribute, which may sit above the nested header.
            res = max([j for j in heads if j <= i and lines[j].lstrip().startswith("resource")], default=top)
            own = "\n".join(lines[res:bottom]) if res != top and not re.search(
                r'^\s*(?:dynamic\s+")?(?:ingress|egress)"?\s*\{', "\n".join(lines[res + 1:top + 1]), re.M) else ""
            if outbound_parent(lines, top) or EGRESS.search("\n".join(window)) or EGRESS.search(lines[res]) or \
                    (own and re.search(r'\btype\s*=\s*"egress"|direction\s*=\s*"EGRESS"', own, re.I)):
                continue  # an outbound rule: world-open egress is not exposure
            kind, what = judge(window)
            rows.append(f"{kind} {p}:{i + 1}: world-open ingress ({what}): {raw_lines[i].strip()[:120]}")
    return rows


def without_comments(text: str) -> str:
    """Code and configuration with comment lines and trailing comments removed."""
    text = re.sub(r'/\*.*?\*/', "", text, flags=re.S)
    return "\n".join(strip_comment(l) for l in text.splitlines())


ACTOR = re.compile(r'(?<![A-Za-z0-9])(?:actor|user_?id|principal|subject)(?![A-Za-z0-9])', re.I)
ACTION = re.compile(r'(?<![A-Za-z0-9])(?:action|event|operation)(?![A-Za-z0-9])', re.I)
WHEN = re.compile(r'(?<![A-Za-z0-9])(?:timestamp|ts|time|asctime|@timestamp)(?![A-Za-z0-9])', re.I)


def logfields(paths):
    """The files that name an actor, an action and a time together, outside comments: an event record's shape."""
    rows = []
    for p in paths:
        try:
            t = without_comments(read(p))
        except OSError as e:
            rows.append(f"UNKNOWN {p}: could not be read ({e.strerror})")
            continue
        if ACTOR.search(t) and ACTION.search(t) and WHEN.search(t):
            rows.append(f"FIELDS {p}")
    return rows


def policyformat(paths):
    """The files written in a policy engine's own format: Cerbos policies, Cedar's JSON form, Casbin models."""
    rows = []
    for p in paths:
        try:
            raw = read(p)
        except OSError as e:
            rows.append(f"UNKNOWN {p}: could not be read ({e.strerror})")
            continue
        t = without_comments(raw)
        if re.search(r'^apiVersion\s*:\s*"?api\.cerbos\.dev/', t, re.M) and \
                re.search(r'^(?:resourcePolicy|principalPolicy|derivedRoles|exportVariables|rolePolicy)\s*:', t, re.M):
            rows.append(f"CERBOS {p}")
        elif re.search(r'^\[request_definition\]', t, re.M) and re.search(r'^\[policy_definition\]', t, re.M):
            rows.append(f"CASBIN {p}")
        elif p.endswith(".json"):
            try:
                doc = json.loads(raw)
            except ValueError:
                continue
            items = doc if isinstance(doc, list) else list(doc.values()) if isinstance(doc, dict) and \
                "effect" not in doc else [doc]
            if items and all(isinstance(x, dict) and x.get("effect") in ("permit", "forbid")
                             and {"principal", "action", "resource"} <= set(x) for x in items):
                rows.append(f"CEDAR {p}")
    return rows


COMMANDS = {"encryption": encryption, "ingress": ingress, "logfields": logfields, "policyformat": policyformat}

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        print("usage: infra_scan.py " + "|".join(COMMANDS) + " FILE...", file=sys.stderr)
        sys.exit(2)
    for row in COMMANDS[sys.argv[1]](sys.argv[2:]):
        print(row)
