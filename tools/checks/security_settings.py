#!/usr/bin/env python3
"""The security settings record, for one control (0.13.0).

    python3 -I security_settings.py CONTROL HOME

Run from the target's top folder by the wrappers chk-log-protection, chk-boundary-protection,
chk-session-controls, chk-auth-hardening and chk-identifiers. It reads catalog/settings.json
from the toolkit (HOME, never the target) and the target's evidence/security-settings.json:

  {"reviewed_at": "2026-12-25T12:00:00Z",
   "settings": {
     "logs.retention_days": {"value": 400, "where": "repository",
                             "proof": {"path": "infra/logs.tf", "contains": "retention_in_days = 400"}},
     "auth.lockout_attempts": {"value": 10, "where": "GitHub organization settings",
                               "checked_on": "2026-12-25", "evidence": ["evidence/github-sign-in.md"]}},
   "not_applicable": {"network.admin_separated": "The system has no administration of its own ..."}}

For each of the control's settings it decides whether the setting applies, from discovery's
facts (BASELINE_DISCOVERY). An unknown fact counts as applying (Protocol 3.10). It fails when
an applicable setting:
  - is missing, or its value fails the catalog's test (stricter when a fact asks, such as six
    years of log retention for health data);
  - is said to be set in the repository, but the named file is not committed and unchanged,
    or does not contain the named text;
  - is said to be set elsewhere, without naming where, without a checked_on date within 366
    days (and not in the future), or without committed evidence (a file committed and unchanged,
    or an https address).
It also fails on a not-applicable reason under 20 characters, on a setting id the catalog
does not know, and on a malformed record.

Infrastructure code is read directly too. For BL-SC-03, a Terraform or CloudFormation (JSON)
security group open to the whole internet on an administrative port fails the check, whatever
the record says. For BL-AU-03, a Terraform CloudWatch log group kept for less time than
required fails it. CloudFormation in YAML is not read, and the output says so.

Malformed input is a FAIL, never inconclusive: an inconclusive result can be answered by
attestation (Protocol 6.16). Only "git cannot say whether a cited file is committed" is
inconclusive. Standard library only.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import subprocess
import sys

control, home = sys.argv[1], sys.argv[2]
sys.path.insert(0, os.path.join(home, "tools", "checks"))
import _records as R  # noqa: E402

RECORD = "evidence/security-settings.json"
R.fail_on_error(RECORD)
MIN_REASON = 20
ADMIN_PORTS = {22, 23, 3389, 5900, 5985, 5986, 1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017, 2375, 2376,
               2379, 6443, 10250}
VENDORED = {"vendor", "node_modules", "third_party"}

with open(os.path.join(home, "catalog", "settings.json"), encoding="utf-8") as fh:
    CATALOG = json.load(fh)
ALL_IDS = {s["id"] for s in CATALOG["settings"]}
MINE = [s for s in CATALOG["settings"] if s["control"] == control]
if not MINE:
    print(f"FAIL: the toolkit's settings catalog has no settings for {control}")
    sys.exit(1)


# ---------------------------------------------------------------- facts

def load_facts() -> tuple[dict, str]:
    path = os.environ.get("BASELINE_DISCOVERY", "")
    if not path:
        return {}, "no discovery findings were given, so every setting is treated as applying"
    try:
        with open(path, encoding="utf-8") as fh:
            facts = json.load(fh)["facts"]
        return {k: (v or {}).get("value") for k, v in facts.items() if isinstance(v, dict)}, ""
    except Exception:
        return {}, "discovery's findings could not be read, so every setting is treated as applying"


def evaluate(expr, values):
    if expr == "always":
        return True
    if isinstance(expr, str):
        return values.get(expr)
    (op, items), = expr.items()
    vals = [evaluate(i, values) for i in items]
    if op == "any":
        return True if any(v is True for v in vals) else (False if all(v is False for v in vals) else None)
    return False if any(v is False for v in vals) else (True if all(v is True for v in vals) else None)


FACTS, FACTS_NOTE = load_facts()


# ---------------------------------------------------------------- the record

problems: list[str] = []
notes: list[str] = []
if FACTS_NOTE:
    notes.append(FACTS_NOTE)

if not os.path.isfile(RECORD):
    print(f"FAIL: no security settings record at {RECORD}, so nothing shows how {control}'s settings are set")
    for s in MINE:
        print(f"  needed: {s['id']}: {s['what']}")
    sys.exit(1)
doc = R.load(RECORD)
if not isinstance(doc, dict):
    print(f"FAIL: {RECORD} is not an object"); sys.exit(1)
reviewed = R.when(doc.get("reviewed_at"))
if reviewed is None:
    problems.append("no reviewed_at time with a time-zone offset")
elif reviewed > R.now() + R.SKEW:
    problems.append("reviewed_at is in the future")
settings = doc.get("settings")
na = doc.get("not_applicable", {})
if not isinstance(settings, dict):
    print(f"FAIL: {RECORD} has no settings object"); sys.exit(1)
if not isinstance(na, dict):
    problems.append("not_applicable is not an object"); na = {}
for sid in sorted(set(settings) | set(na)):
    if sid not in ALL_IDS:
        problems.append(f"{sid}: not a setting Baseline knows (catalog/settings.json)")
for sid in sorted(set(settings) & set(na)):
    problems.append(f"{sid}: both recorded and declared not applicable")

committed = R.Committed(exclude=(RECORD,))
today = R.now().date()


def passes(s: dict, value):
    t = s["test"]
    limit = t.get("value")
    for st in s.get("stricter_when") or []:
        if FACTS.get(st["fact"]) is not False:     # unknown counts as true: the stricter value holds
            limit = st["value"]
            if FACTS.get(st["fact"]) is None:
                notes.append(f"{s['id']}: {limit} applies because {st['fact']} is not known ({st['why']}); "
                             f"answering it in the scope file's facts settles which value applies")
    if t["kind"] in ("min", "max"):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return f"needs a whole number, not {value!r}"
        if t.get("zero_means") and value == 0:
            return None
        if t["kind"] == "min" and value < limit:
            return f"is {value}; at least {limit} is required"
        if t["kind"] == "max" and value > limit:
            return f"is {value}; at most {limit} is allowed"
        return None
    if t["kind"] == "true":
        return None if value is True else f"is {value!r}; it must be true"
    if t["kind"] == "one_of":
        return None if value in t["values"] else f"is {value!r}; one of {', '.join(t['values'])} is required"
    return f"has a test Baseline does not know ({t['kind']})"


checked = []
for s in MINE:
    sid = s["id"]
    applies = evaluate(s.get("applies", "always"), FACTS)
    if applies is False:
        notes.append(f"{sid}: does not apply to this system (from discovery's facts)")
        continue
    if sid in na:
        if not R.text(na[sid], MIN_REASON):
            problems.append(f"{sid}: declared not applicable without a reason of at least {MIN_REASON} characters")
        else:
            notes.append(f"{sid}: declared not applicable: {R.clean(na[sid])}")
        continue
    entry = settings.get(sid)
    if not isinstance(entry, dict):
        problems.append(f"{sid}: not recorded ({s['what']})")
        continue
    why = passes(s, entry.get("value"))
    if why:
        problems.append(f"{sid}: {why}")
    where = R.clean(entry.get("where"))
    if where is None:
        problems.append(f"{sid}: does not say where it is set")
        continue
    if where.lower() == "repository":
        proof = entry.get("proof")
        if not isinstance(proof, dict) or not R.text(proof.get("path")) or not R.text(proof.get("contains"), 3):
            problems.append(f"{sid}: set in the repository, but no proof (a committed path and text it contains)")
            continue
        bad = committed.problem(proof["path"], allow_https=False)
        if bad:
            problems.append(f"{sid}: proof {bad}")
            continue
        needle = proof["contains"]
        if len(needle) > 400:
            problems.append(f"{sid}: the proof text is over 400 characters")
            continue
        try:
            with open(R.clean(proof["path"]), encoding="utf-8", errors="replace") as fh:
                body = fh.read(R.MAX_BYTES)
        except OSError:
            problems.append(f"{sid}: proof file {R.clean(proof['path'])!r} could not be read")
            continue
        if needle not in body:
            problems.append(f"{sid}: {R.clean(proof['path'])} does not contain the text the record names")
            continue
    else:
        if len(where) < 3:
            problems.append(f"{sid}: 'where' must name the system where it is set")
        on = R.day(entry.get("checked_on"))
        if on is None:
            problems.append(f"{sid}: set in {where}, but no checked_on date")
        elif on > today + dt.timedelta(days=1):
            problems.append(f"{sid}: checked_on is in the future")
        elif (today - on).days > 366:
            problems.append(f"{sid}: last checked {on}, more than 366 days ago")
        ev = entry.get("evidence")
        if not isinstance(ev, list) or not ev:
            problems.append(f"{sid}: set in {where}, but no evidence is cited")
        else:
            for ref in ev:
                bad = committed.problem(ref)
                if bad:
                    problems.append(f"{sid}: evidence {bad}")
    checked.append(sid)


# ---------------------------------------------------------------- infrastructure code

def tracked(patterns):
    try:
        out = subprocess.run(["git", "-c", "core.quotePath=false", "-c", "core.fsmonitor=false", "ls-files", "-z"],
                             capture_output=True, timeout=60)
        names = [n for n in out.stdout.decode("utf-8", "replace").split("\0") if n] if out.returncode == 0 else []
    except (OSError, subprocess.SubprocessError):
        names = []
    keep = []
    for n in names:
        parts = n.split("/")
        if ".." in parts or any(p in VENDORED for p in parts[:-1]) or os.path.islink(n) or not os.path.isfile(n):
            continue
        if any(re.search(p, n) for p in patterns):
            keep.append(n)
    return keep


def tf_blocks(text: str, types: set):
    """(type, name, body, line) for each Terraform resource block of the given types."""
    for m in re.finditer(r'resource\s+"([\w-]+)"\s+"([\w-]+)"\s*\{', text):
        if m.group(1) not in types:
            continue
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        yield m.group(1), m.group(2), text[m.end():i - 1], text.count("\n", 0, m.start()) + 1


def sub_blocks(body: str, name: str):
    for m in re.finditer(r"\b" + name + r"\s*\{", body):
        depth, i = 1, m.end()
        while i < len(body) and depth:
            depth += {"{": 1, "}": -1}.get(body[i], 0)
            i += 1
        yield body[m.end():i - 1]


def num(body: str, key: str):
    m = re.search(r"\b" + key + r"\s*=\s*\"?(-?\d+)\"?", body)
    return int(m.group(1)) if m else None


def world_open(lo, hi, proto) -> bool:
    if proto in ("-1", "all"):
        return True
    if lo is None or hi is None:
        return False
    return any(lo <= p <= hi for p in ADMIN_PORTS)


def scan_boundary():
    found = []
    for f in tracked([r"\.tf$"]):
        try:
            text = open(f, encoding="utf-8", errors="replace").read(R.MAX_BYTES)
        except OSError:
            continue
        for typ, name, body, line in tf_blocks(text, {"aws_security_group", "aws_security_group_rule",
                                                       "aws_vpc_security_group_ingress_rule"}):
            rules = list(sub_blocks(body, "ingress")) if typ == "aws_security_group" else (
                [body] if typ != "aws_security_group_rule" or re.search(r'\btype\s*=\s*"ingress"', body) else [])
            for rule in rules:
                if not re.search(r'"0\.0\.0\.0/0"|"::/0"', rule):
                    continue
                pm = re.search(r'\b(?:ip_)?protocol\s*=\s*"([^"]*)"', rule)
                if world_open(num(rule, "from_port"), num(rule, "to_port"), pm.group(1) if pm else ""):
                    found.append(f"{f} line {line}: {typ} {name} lets the whole internet reach an administrative port")
    yaml_cfn = 0
    for f in tracked([r"\.(json|template)$", r"\.ya?ml$"]):
        try:
            text = open(f, encoding="utf-8", errors="replace").read(R.MAX_BYTES)
        except OSError:
            continue
        if "AWS::EC2::SecurityGroup" not in text:
            continue
        if f.endswith((".yml", ".yaml")):
            yaml_cfn += 1
            continue
        try:
            res = (json.loads(text).get("Resources") or {})
        except (ValueError, AttributeError, RecursionError):
            continue
        for name, r in res.items() if isinstance(res, dict) else []:
            if not isinstance(r, dict):
                continue
            props = r.get("Properties") or {}
            rules = props.get("SecurityGroupIngress") if r.get("Type") == "AWS::EC2::SecurityGroup" else (
                [props] if r.get("Type") == "AWS::EC2::SecurityGroupIngress" else [])
            for rule in rules if isinstance(rules, list) else []:
                if not isinstance(rule, dict) or rule.get("CidrIp") not in ("0.0.0.0/0",) and rule.get("CidrIpv6") != "::/0":
                    continue
                lo, hi = rule.get("FromPort"), rule.get("ToPort")
                lo = int(lo) if str(lo).lstrip("-").isdigit() else None
                hi = int(hi) if str(hi).lstrip("-").isdigit() else None
                if world_open(lo, hi, str(rule.get("IpProtocol", ""))):
                    found.append(f"{f}: {name} lets the whole internet reach an administrative port")
    if yaml_cfn:
        notes.append(f"{yaml_cfn} CloudFormation YAML file(s) declare security groups; YAML is not read, so the "
                     f"record's network settings stand for them")
    return found


def scan_log_retention():
    s = next(x for x in MINE if x["id"] == "logs.retention_days")
    need = s["test"]["value"]
    for st in s.get("stricter_when") or []:
        if FACTS.get(st["fact"]) is not False:
            need = st["value"]
    found = []
    for f in tracked([r"\.tf$"]):
        try:
            text = open(f, encoding="utf-8", errors="replace").read(R.MAX_BYTES)
        except OSError:
            continue
        for typ, name, body, line in tf_blocks(text, {"aws_cloudwatch_log_group"}):
            days = num(body, "retention_in_days")
            if days is not None and days != 0 and days < need:
                found.append(f"{f} line {line}: log group {name} keeps logs {days} days; at least {need} are required")
    return found


if control == "BL-SC-03":
    problems += scan_boundary()
if control == "BL-AU-03":
    problems += scan_log_retention()

try:
    R.finish(problems, committed.pending, f"{RECORD} for {control}",
             f"{len(checked)} of {control}'s settings recorded, meeting their tests and proven"
             + (f" ({', '.join(checked)})" if checked else ""))
except SystemExit as done:   # the verdict first, then what the reader should also know
    for n in notes:
        print(f"  note: {n}")
    raise done
