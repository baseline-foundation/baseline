#!/usr/bin/env python3
"""The security settings record, for one control (0.13.0).

    python3 -I security_settings.py CONTROL HOME

Run from the target's top folder by the wrapper of each settings control's check (the checks whose
command runs tools/checks/<name>.sh and whose control has settings in catalog/settings.json, such
as chk-log-protection or chk-remote-access). It reads catalog/settings.json
from the toolkit (HOME, never the target) and the target's evidence/security-settings.json:

  {"reviewed_at": "2026-12-25T12:00:00Z",
   "settings": {
     "logs.retention_days": {"value": 400, "where": "repository",
                             "proof": {"path": "infra/logs.tf", "contains": "retention_in_days = 400"}},
     "auth.lockout_attempts": {"value": 5, "where": "Okta sign-on policy", "checked_on": "2026-12-20",
                               "checked_by": {"kind": "human", "role": "security-lead"},
                               "evidence": ["evidence/okta-sign-on-policy.pdf"]}},
   "not_applicable": {"network.outbound_restricted": "No servers of our own: ..."}}

Two kinds of proof, and only one of them is this check's to decide (Protocol 3.3):
  - set in the repository: the record names a committed configuration or infrastructure file and
    text on a line of it that is not a comment, and that text carries the recorded value (for a
    setting the catalog gives a key, the key's pattern must capture exactly that value). This
    check confirms it: a deterministic result.
  - set elsewhere (a console, an identity provider, a code host): the record names the system,
    the person who checked it (a human, by a role the scope file declares) and when (within 366
    days), and evidence. This check confirms the entry is complete, but whether the setting
    really is as recorded rests on that person's word, which chk-security-settings-attested
    carries as an attestation (Protocol 3.5, 3.9). The output says how many settings rest on it.

A setting applies when its 'applies' expression over discovery's facts (BASELINE_DISCOVERY) is
not false; an unknown fact counts as applying (Protocol 3.10). It may be declared not
applicable only when its expression is not "always" and its facts are not all true; a setting
that does apply is waived only by a deviation. The check fails when an applicable setting is
missing, fails its test (a maximum needs at least 1 unless the catalog says what 0 means) or is
not proven as above; on a short not-applicable reason, an unknown setting id, or a malformed
record.

Infrastructure code is read too, as far as this check can read it. For BL-SC-03, a Terraform
(.tf or .tf.json) or CloudFormation (JSON) security group open to the whole internet on an
administrative port fails the check; for BL-AU-03, a Terraform or CloudFormation (JSON) log
group kept too short fails it. Comments are ignored, braces inside strings are not counted,
and the scan is linear in file size. What it cannot read (values from variables or modules,
dynamic blocks, CloudFormation YAML, vendored code, other providers' firewalls) it names in a
note, and those settings then stand on the record.

Malformed input is a FAIL, never inconclusive: an inconclusive result can be answered by
attestation (Protocol 6.16). Inconclusive is only for what git cannot say: whether a cited file
is committed, or which infrastructure files are tracked. Standard library only.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
import re
import subprocess
import sys

control, home = sys.argv[1], sys.argv[2]
RECORD = "evidence/security-settings.json"
try:
    with open(os.path.join(home, "catalog", "settings.json"), encoding="utf-8") as fh:
        CATALOG = json.load(fh)
    ALL = {s["id"]: s for s in CATALOG["settings"]}
except Exception as exc:  # the toolkit's fault, not the target's
    print(f"FAIL: the toolkit's settings catalog could not be read ({type(exc).__name__}: {exc})")
    sys.exit(1)
sys.path.insert(0, os.path.join(home, "tools", "checks"))
import _records as R  # noqa: E402

R.fail_on_error(RECORD)
MIN_REASON = 20
MAX_NUMBER = 1_000_000
ADMIN_PORTS = {22, 23, 445, 2082, 2083, 2086, 2087, 2222, 2375, 2376, 2379, 3306, 3389, 5432, 5601, 5900, 5985,
               5986, 6379, 6443, 8443, 8880, 9200, 9300, 10000, 10250, 11211, 15672, 1433, 1521, 27017}
VENDORED = {"vendor", "node_modules", "third_party"}
CONFIG_EXT = (".tf", ".tf.json", ".hcl", ".json", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".config",
              ".properties", ".xml", ".template", ".bicep", ".tfvars")
MINE = [s for s in CATALOG["settings"] if s["control"] == control]
if not MINE:
    print(f"FAIL: the toolkit's settings catalog has no settings for {control}")
    sys.exit(1)


def say(x) -> str:
    """Text from the record or the target, safe to print into a report: no control characters, no
    backticks, kept short."""
    t = re.sub(r"[\x00-\x1f\x7f]+", " ", str(x)).replace("`", "'")
    return t if len(t) <= 300 else t[:297] + "..."


# ---------------------------------------------------------------- facts

def load_facts():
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
        v = values.get(expr)
        return v if isinstance(v, bool) else None
    (op, items), = expr.items()
    vals = [evaluate(i, values) for i in items]
    if op == "any":
        return True if any(v is True for v in vals) else (False if all(v is False for v in vals) else None)
    return False if any(v is False for v in vals) else (True if all(v is True for v in vals) else None)


FACTS, FACTS_NOTE = load_facts()
problems: list[str] = []
notes: list[str] = []
if FACTS_NOTE:
    notes.append(FACTS_NOTE)


def limit_of(s: dict):
    """The test's value, raised (or lowered) where a fact that is true, or not known, asks for more."""
    limit = s["test"].get("value")
    for st in s.get("stricter_when") or []:
        v = FACTS.get(st["fact"])
        if v is not False:                     # unknown counts as true: the stricter value holds
            limit = st["value"]
            if v is not True:
                notes.append(f"{s['id']}: {limit} applies because {st['fact']} is not known ({st['why']})")
    return limit


# ---------------------------------------------------------------- the record

if not os.path.isfile(RECORD):
    print(f"FAIL: no security settings record at {RECORD}, so nothing shows how {control}'s settings are set")
    for s in MINE:
        if evaluate(s.get("applies", "always"), FACTS) is not False:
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
for sid in sorted(set(settings) | set(na), key=str):
    if sid not in ALL:
        problems.append(f"{say(sid)}: not a setting Baseline knows (catalog/settings.json)")
for sid in sorted(set(settings) & set(na), key=str):
    problems.append(f"{say(sid)}: both recorded and declared not applicable")

roles = set()
scope_file = os.environ.get("BASELINE_SCOPE") or "baseline-scope.json"
if os.path.isfile(scope_file):
    try:
        scope = R.load(scope_file)
        for r in (scope.get("roles") if isinstance(scope, dict) and isinstance(scope.get("roles"), list) else []):
            if isinstance(r, dict):
                for k in ("id", "title"):
                    if R.text(r.get(k)):
                        roles.add(R.clean(r[k]))
    except SystemExit:
        raise
    except Exception:
        problems.append("the scope file could not be read, so who checked each setting cannot be confirmed")
committed = R.Committed(exclude=(RECORD,))
today = R.now().date()


def value_problem(s: dict, value):
    t = s["test"]
    if t["kind"] in ("min", "max"):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > MAX_NUMBER:
            return f"needs a whole number from 0 to {MAX_NUMBER}, not {say(repr(value))}"
        if value == 0:
            return None if t.get("zero_means") else "is 0, which usually means the protection is off; it is not accepted"
        limit = limit_of(s)
        if t["kind"] == "min" and value < limit:
            return f"is {value}; at least {limit} is required"
        if t["kind"] == "max" and value > limit:
            return f"is {value}; at most {limit} is allowed"
        return None
    if t["kind"] == "true":
        return None if value is True else f"is {say(repr(value))}; it must be true"
    if t["kind"] == "one_of":
        return None if value in t["values"] else f"is {say(repr(value))}; one of {', '.join(t['values'])} is required"
    return f"has a test Baseline does not know ({say(t['kind'])})"


COMMENT = re.compile(r"^\s*(#|//|;|--|/\*|\*|<!--|REM\b)")


def repository_proof(s: dict, entry: dict):
    """None if the committed file proves the value; otherwise what is wrong."""
    proof = entry.get("proof")
    if not isinstance(proof, dict) or not R.text(proof.get("path")) or not isinstance(proof.get("contains"), str):
        return "set in the repository, but no proof (a committed path and the text on one of its lines)"
    path, needle = R.clean(proof["path"]), proof["contains"].strip()
    if "#" in path or "\\" in path:
        return "the proof path may not contain '#' or a backslash"
    if not path.lower().endswith(CONFIG_EXT):
        return f"proof must be a configuration or infrastructure file, not {say(path)}"
    if not 8 <= len(needle) <= 400 or "\n" in needle or "\r" in needle:
        return "the proof text must be one line of 8 to 400 characters"
    bad = committed.problem(path, allow_https=False)
    if bad:
        return f"proof {say(bad)}"
    try:
        with open(os.path.normpath(path), encoding="utf-8", errors="replace") as fh:
            lines = fh.read(R.MAX_BYTES).splitlines()
    except OSError:
        return f"proof file {say(path)} could not be read"
    hits = [ln for ln in lines if needle in ln and not COMMENT.match(ln)]
    if not hits:
        return f"{say(path)} has no line (outside a comment) with the text the record names"
    value = entry.get("value")
    if s.get("key"):
        m = re.search(s["key"], needle)
        if not m or m.group(1) != str(value):
            return f"the proof text does not set {s['id']} to {say(value)} (a line matching the setting's key is needed)"
        return None
    want = "true" if value is True else str(value)
    if not re.search(r"(?<![\w.-])" + re.escape(want) + r"(?![\w.-])", needle, re.I):
        return f"the proof text does not carry the recorded value {say(want)}"
    return None


checked, attested = [], []
for s in MINE:
    sid = s["id"]
    expr = s.get("applies", "always")
    applies = evaluate(expr, FACTS)
    if applies is False:
        notes.append(f"{sid}: does not apply to this system (from discovery's facts)")
        continue
    if sid in na:
        if expr == "always" or applies is True:
            problems.append(f"{sid}: declared not applicable, but it applies to every system (or the facts say it "
                            f"applies here); only a deviation can waive it")
        elif not R.text(na[sid], MIN_REASON):
            problems.append(f"{sid}: declared not applicable without a reason of at least {MIN_REASON} characters")
        else:
            notes.append(f"{sid}: declared not applicable: {say(R.clean(na[sid]))}")
        continue
    entry = settings.get(sid)
    if not isinstance(entry, dict):
        problems.append(f"{sid}: not recorded ({s['what']})")
        continue
    why = value_problem(s, entry.get("value"))
    if why:
        problems.append(f"{sid}: {why}")
    where = R.clean(entry.get("where"))
    if where is None:
        problems.append(f"{sid}: does not say where it is set")
        continue
    if where.lower() == "repository":
        bad = repository_proof(s, entry)
        if bad:
            problems.append(f"{sid}: {bad}")
        elif not why:
            checked.append(sid)
        continue
    entry_problems = []
    if len(where) < 3:
        entry_problems.append("'where' must name the system where it is set")
    who = entry.get("checked_by")
    if not isinstance(who, dict) or who.get("kind") != "human" or not R.text(who.get("role")):
        entry_problems.append("set elsewhere, so it needs checked_by: a human (kind 'human') and their role")
    elif roles and R.clean(who["role"]) not in roles:
        entry_problems.append(f"checked by {say(who['role'])}, which is not a role in the scope file")
    on = R.day(entry.get("checked_on"))
    if on is None:
        entry_problems.append("no checked_on date")
    elif on > today + dt.timedelta(days=1):
        entry_problems.append("checked_on is in the future")
    elif (today - on).days > 366:
        entry_problems.append(f"last checked {on}, more than 366 days ago")
    ev = entry.get("evidence")
    if not isinstance(ev, list) or not ev:
        entry_problems.append("no evidence is cited")
    else:
        links_only = True
        for ref in ev:
            bad = committed.problem(ref)
            if bad:
                entry_problems.append(f"evidence {say(bad)}")
            elif isinstance(ref, str) and "://" not in ref:
                links_only = False
                p = os.path.normpath(R.clean(ref).split("#", 1)[0])
                if os.path.isfile(p) and os.path.getsize(p) == 0:
                    entry_problems.append(f"evidence {say(ref)} is empty")
        if links_only and not entry_problems:
            notes.append(f"{sid}: its evidence is only a link; a committed export or screenshot is stronger")
    if entry_problems:
        problems += [f"{sid}: {p}" for p in entry_problems]
        continue
    if not why:
        attested.append(sid)


# ---------------------------------------------------------------- infrastructure code

def listed():
    """Tracked files, or None if git cannot say."""
    try:
        out = subprocess.run(["git", "-c", "core.quotePath=false", "-c", "core.fsmonitor=false", "ls-files", "-z"],
                             capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return [n for n in out.stdout.decode("utf-8", "replace").split("\0") if n]


NAMES = listed()
skipped_vendored = 0


def tracked(suffixes):
    global skipped_vendored
    if NAMES is None:
        return []
    keep = []
    for n in NAMES:
        if not n.endswith(suffixes):
            continue
        parts = n.split("/")
        if ".." in parts or os.path.islink(n) or not os.path.isfile(n):
            continue
        if any(p in VENDORED for p in parts[:-1]):
            skipped_vendored += 1
            continue
        keep.append(n)
    return keep


def read(f):
    try:
        with open(f, encoding="utf-8-sig", errors="replace") as fh:
            return fh.read(R.MAX_BYTES)
    except OSError:
        return None


HEREDOC = re.compile(r"<<-?([A-Za-z_]\w*)")


def mask_hcl(text: str) -> str:
    """HCL with comments blanked, heredocs blanked, and braces and brackets inside strings masked,
    so they count for nothing ('#' and '//' inside a string are not comments either, since the
    string is consumed first). Same length and line breaks as the input; one pass."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"' and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            j = min(j, n)
            out.append('"' + re.sub(r"[{}\[\]]", "_", text[i + 1:j]))
            if j < n and text[j] == '"':
                out.append('"'); j += 1
            i = j
        elif c == "#" or text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i)); i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", text[i:j])); i = j
        elif c == "<" and text.startswith("<<", i) and HEREDOC.match(text, i):
            m = HEREDOC.match(text, i)
            end = re.compile(r"^[ \t]*" + re.escape(m.group(1)) + r"[ \t]*$", re.M).search(text, m.end())
            j = n if not end else end.end()
            out.append(re.sub(r"[^\n]", " ", text[i:j])); i = j
        else:
            out.append(c); i += 1
    return "".join(out)


def pairs(masked: str) -> dict:
    """Index of each opening brace or bracket to its partner, in one pass."""
    stack, match = [], {}
    for i, c in enumerate(masked):
        if c in "{[":
            stack.append(i)
        elif c in "}]" and stack:
            match[stack.pop()] = i
    return match


_lines_cache: dict[int, list] = {}
unclosed = [0]


def line_of(masked: str, pos: int) -> int:
    import bisect
    key = id(masked)
    if key not in _lines_cache:
        _lines_cache.clear()
        _lines_cache[key] = [i for i, c in enumerate(masked) if c == "\n"]
    return bisect.bisect_right(_lines_cache[key], pos) + 1


def blocks(masked: str, match: dict, pattern: str, start=0, end=None):
    """(header match, body start, body end, line) for each block whose header matches pattern and
    ends in an opening brace. A block that is never closed is malformed: it is skipped and
    counted, so a hostile file cannot make the scan quadratic."""
    end = len(masked) if end is None else end
    for m in re.compile(pattern).finditer(masked, start, end):
        o = m.end() - 1
        c = match.get(o)
        if c is None or c > end:
            unclosed[0] += 1
            continue
        yield m, o + 1, c, line_of(masked, m.start())


def attr(body: str, key: str):
    """The literal value of key in body: a number, a quoted string or a list of them; None if
    absent; 'nonliteral' if set from a variable or expression."""
    m = re.search(r"(?m)^\s*" + key + r"\s*=\s*(.+?)\s*$", body)
    if not m:
        return None
    v = m.group(1).rstrip(",")
    if re.fullmatch(r"-?\d+", v):
        return int(v)
    if re.fullmatch(r'"[^"]*"', v):
        return v.strip('"')
    if v.startswith("["):
        return re.findall(r'"([^"]*)"', v) if re.fullmatch(r'\[\s*("[^"]*"\s*,?\s*)*\]', v) else "nonliteral"
    return "nonliteral"


def is_world(cidr) -> bool:
    try:
        return ipaddress.ip_network(str(cidr).strip(), strict=False).prefixlen == 0
    except ValueError:
        return False


def open_to_world(lo, hi, proto) -> bool:
    p = str(proto).strip().lower()
    if p in ("-1", "all"):
        return True
    if p in ("icmp", "1", "icmpv6", "58"):
        return False
    if not isinstance(lo, int) or not isinstance(hi, int):
        return False
    return any(lo <= port <= hi for port in ADMIN_PORTS)


def judge_rule(rule: dict, where: str, found: list, unread: list):
    """rule: from_port, to_port, protocol, cidrs; any may be 'nonliteral'."""
    if rule.get("cidrs") == "nonliteral" or any(rule.get(k) == "nonliteral" for k in ("from_port", "to_port", "protocol")):
        unread.append(f"{where}: an ingress rule whose addresses, ports or protocol come from variables")
        return
    if not any(is_world(c) for c in rule.get("cidrs") or []):
        return
    if open_to_world(rule.get("from_port"), rule.get("to_port"), rule.get("protocol", "")):
        found.append(f"{where}: lets the whole internet reach an administrative port")


def hcl_rule(body: str) -> dict:
    cidrs = []
    for k in ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"):
        v = attr(body, k)
        if v == "nonliteral":
            return {"cidrs": "nonliteral"}
        if isinstance(v, list):
            cidrs += v
        elif isinstance(v, str):
            cidrs.append(v)
    proto = attr(body, "protocol")
    if proto is None:
        proto = attr(body, "ip_protocol")
    return {"from_port": attr(body, "from_port"), "to_port": attr(body, "to_port"),
            "protocol": "" if proto is None else proto, "cidrs": cidrs}


SG_TYPES = ("aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule")


def scan_terraform_boundary(found, unread):
    for f in tracked((".tf",)):
        raw = read(f)
        if raw is None:
            continue
        masked = mask_hcl(raw)
        match = pairs(masked)
        for m, b0, b1, line in blocks(masked, match, r'resource\s+"(' + "|".join(SG_TYPES) + r')"\s+"([\w-]+)"\s*\{'):
            typ, name, body = m.group(1), m.group(2), masked[b0:b1]
            where = f"{f} line {line} ({typ} {name})"
            if typ == "aws_security_group":
                for _, s0, s1, _ in blocks(masked, match, r"\bingress\s*\{", b0, b1):
                    judge_rule(hcl_rule(masked[s0:s1]), where, found, unread)
                for _ in blocks(masked, match, r'\bdynamic\s+"ingress"\s*\{', b0, b1):
                    unread.append(f"{where}: a dynamic ingress block, whose rules come from a variable")
                lm = re.compile(r"\bingress\s*=\s*\[").search(masked, b0, b1)
                if lm:
                    lo = lm.end() - 1
                    for _, s0, s1, _ in blocks(masked, match, r"\{", lo, match.get(lo, b1)):
                        judge_rule(hcl_rule(masked[s0:s1].replace(",", "\n")), where, found, unread)
            elif typ == "aws_security_group_rule":
                t = attr(body, "type")
                if t == "nonliteral":
                    unread.append(f"{where}: a rule whose direction comes from a variable")
                elif t == "ingress":
                    judge_rule(hcl_rule(body), where, found, unread)
            else:
                judge_rule(hcl_rule(body), where, found, unread)
        if re.search(r'\bmodule\s+"[\w-]+"\s*\{', masked) and re.search(r"(?i)security.?group|ingress", masked):
            unread.append(f"{f}: security groups made by a module")
    for f in tracked((".tf.json",)):
        raw = read(f)
        try:
            doc = json.loads(raw or "", object_pairs_hook=R._no_duplicate_keys)
        except Exception:
            if raw and "security_group" in raw:
                unread.append(f"{f}: could not be parsed")
            continue
        for typ, items in ((doc.get("resource") or {}) if isinstance(doc, dict) else {}).items():
            if typ not in SG_TYPES or not isinstance(items, dict):
                continue
            for name, r in items.items():
                if not isinstance(r, dict):
                    continue
                where = f"{f} ({typ} {name})"
                if typ == "aws_security_group":
                    rules = r.get("ingress")
                elif typ == "aws_security_group_rule":
                    rules = [r] if r.get("type") == "ingress" else []
                else:
                    rules = [r]
                for rule in rules if isinstance(rules, list) else []:
                    if not isinstance(rule, dict):
                        continue
                    raw_cidrs = [c for k in ("cidr_blocks", "ipv6_cidr_blocks") for c in (rule.get(k) or [])] + \
                        [rule[k] for k in ("cidr_ipv4", "cidr_ipv6") if isinstance(rule.get(k), str)]
                    judge_rule({"from_port": json_int(rule.get("from_port")), "to_port": json_int(rule.get("to_port")),
                                "protocol": rule.get("protocol", rule.get("ip_protocol", "")),
                                "cidrs": "nonliteral" if any("${" in str(c) for c in raw_cidrs) else raw_cidrs},
                               where, found, unread)


def json_int(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)) and float(v).is_integer():
        return int(v)
    if isinstance(v, str):
        if "${" in v:
            return "nonliteral"
        try:
            x = float(v.strip())
            return int(x) if x.is_integer() else None
        except ValueError:
            return None
    return "nonliteral" if isinstance(v, (dict, list)) else None


def cfn_documents(type_hint: str, unread):
    """(file, Resources) for each CloudFormation JSON template naming type_hint."""
    for f in tracked((".json", ".template")):
        if f.endswith(".tf.json"):
            continue
        raw = read(f)
        if not raw or type_hint not in raw:
            continue
        try:
            doc = json.loads(raw, object_pairs_hook=R._no_duplicate_keys)
            res = doc.get("Resources") if isinstance(doc, dict) else None
        except Exception:
            unread.append(f"{f}: mentions {type_hint} but could not be parsed as JSON")
            continue
        if isinstance(res, dict):
            yield f, res
    yml = [f for f in tracked((".yml", ".yaml")) if type_hint in (read(f) or "")]
    if yml:
        unread.append(f"{len(yml)} CloudFormation YAML file(s) declaring {type_hint} (YAML is not read)")


def scan_cfn_boundary(found, unread):
    for f, res in cfn_documents("AWS::EC2::SecurityGroup", unread):
        for name, r in res.items():
            if not isinstance(r, dict):
                continue
            props = r.get("Properties") or {}
            if r.get("Type") == "AWS::EC2::SecurityGroup":
                rules = props.get("SecurityGroupIngress") if isinstance(props, dict) else None
            elif r.get("Type") == "AWS::EC2::SecurityGroupIngress":
                rules = [props]
            else:
                continue
            if isinstance(rules, dict):
                unread.append(f"{f} ({name}): ingress rules built by an intrinsic function")
                continue
            for rule in rules if isinstance(rules, list) else []:
                if not isinstance(rule, dict):
                    unread.append(f"{f} ({name}): an ingress rule built by an intrinsic function")
                    continue
                cidrs = [rule.get(k) for k in ("CidrIp", "CidrIpv6") if k in rule]
                if any(not isinstance(c, str) for c in cidrs):
                    unread.append(f"{f} ({name}): an ingress rule whose address comes from a parameter or function")
                    continue
                judge_rule({"from_port": json_int(rule.get("FromPort")), "to_port": json_int(rule.get("ToPort")),
                            "protocol": rule.get("IpProtocol", ""), "cidrs": cidrs}, f"{f} ({name})", found, unread)


def scan_log_retention(found, unread):
    need = limit_of(ALL["logs.retention_days"])
    for f in tracked((".tf",)):
        raw = read(f)
        if raw is None:
            continue
        masked = mask_hcl(raw)
        match = pairs(masked)
        for m, b0, b1, line in blocks(masked, match, r'resource\s+"aws_cloudwatch_log_group"\s+"([\w-]+)"\s*\{'):
            days = attr(masked[b0:b1], "retention_in_days")
            if days == "nonliteral":
                unread.append(f"{f} line {line} (log group {m.group(1)}): retention comes from a variable")
            elif isinstance(days, int) and days != 0 and days < need:
                found.append(f"{f} line {line}: log group {m.group(1)} keeps logs {days} days; at least {need} are required")
    for f, res in cfn_documents("AWS::Logs::LogGroup", unread):
        for name, r in res.items():
            if isinstance(r, dict) and r.get("Type") == "AWS::Logs::LogGroup":
                props = r.get("Properties") if isinstance(r.get("Properties"), dict) else {}
                days = json_int(props.get("RetentionInDays"))
                if days == "nonliteral":
                    unread.append(f"{f} ({name}): retention comes from a parameter or function")
                elif isinstance(days, int) and 0 < days < need:
                    found.append(f"{f} ({name}): log group keeps logs {days} days; at least {need} are required")


if control in ("BL-SC-03", "BL-AU-03"):
    if NAMES is None:
        committed.pending.append("infrastructure code (git could not say which files are tracked, so none was read)")
    found, unread = [], []
    if control == "BL-SC-03":
        scan_terraform_boundary(found, unread)
        scan_cfn_boundary(found, unread)
    else:
        scan_log_retention(found, unread)
    problems += [say(x) for x in found]
    for u in unread[:10]:
        notes.append(f"not read: {u}; the record's settings stand for it")
    if len(unread) > 10:
        notes.append(f"and {len(unread) - 10} more places that could not be read")
    if skipped_vendored:
        notes.append(f"{skipped_vendored} vendored infrastructure file(s) were not read")
    if unclosed[0]:
        notes.append(f"not read: {unclosed[0]} block(s) in infrastructure code that are never closed; the record's "
                     f"settings stand for them")

if attested:
    notes.append(f"{len(attested)} setting(s) are set outside the repository and rest on the word of the person who "
                 f"checked them, which chk-security-settings-attested carries: {', '.join(attested)}")
try:
    R.finish(problems, committed.pending, f"{RECORD} for {control}",
             f"{len(checked) + len(attested)} of {control}'s settings recorded and meeting their tests: "
             f"{len(checked)} proven in the repository, {len(attested)} attested elsewhere")
except SystemExit as done:   # the verdict first, then what the reader should also know
    for n in notes:
        print(f"  note: {say(n)}")
    raise done
