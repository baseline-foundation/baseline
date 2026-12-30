#!/usr/bin/env python3
"""The security settings record, for one control (0.13.0).

    python3 -I security_settings.py CONTROL HOME

Run from the target's top folder by the wrapper of each settings control's check (the checks whose
command runs tools/checks/<name>.sh and whose control has settings in catalog/settings.json, such
as chk-log-protection or chk-remote-access). It reads catalog/settings.json
from the toolkit (HOME, never the target) and the target's evidence/security-settings.json:

  {"reviewed_at": "2026-12-25T12:00:00Z",
   "settings": {
     "logs.retention_days": {"value": 400, "where": "Terraform, infra/logs.tf", "checked_on": "2026-12-20",
                             "checked_by": {"kind": "human", "role": "security-lead"},
                             "evidence": ["infra/logs.tf"]},
     "auth.lockout_attempts": {"value": 5, "where": "Okta sign-on policy", "checked_on": "2026-12-20",
                               "checked_by": {"kind": "human", "role": "security-lead"},
                               "evidence": ["evidence/okta-sign-on-policy.pdf"]}},
   "not_applicable": {"network.outbound_restricted": "No servers of our own: ..."}}

What this check decides, and what it does not (Protocol 3.3): every setting names where it is
set (a console, an identity provider, a code host, or a committed Terraform file), the person who
checked it (a human, by a role the scope file declares) and when (within 366 days), and evidence,
which may be a committed file. This check confirms the record is complete, committed and meets
the floors, but whether each setting really is as recorded rests on that person's word, which
chk-security-settings-attested carries as an attestation bound to the record (Protocol 3.5, 3.9,
3.11). No setting is decided from the repository alone in this release; the infrastructure scans
below can only add failures, never prove a setting.

A setting applies when its 'applies' expression over discovery's facts (BASELINE_DISCOVERY) is
not false; an unknown fact counts as applying (Protocol 3.10). It may be declared not
applicable only when its expression is not "always" and its facts are not all true; a setting
that does apply is waived only by a deviation. The check fails when an applicable setting is
missing, fails its test (a maximum needs at least 1 unless the catalog says what 0 means) or its
entry is incomplete; on a short not-applicable reason, an unknown setting id, or a malformed
record.

Where evidence/aws-readings.json exists (tools/collect_aws.py writes it), a setting it contradicts fails.

Infrastructure code is read too, as far as this check can read it, as committed at HEAD (so a
file missing from, staged in or edited in the work tree is read as committed, and a tracked
symlink is followed to the tracked file it names). For BL-SC-03, a Terraform or OpenTofu (.tf, .tofu,
.tf.json, .tofu.json) or CloudFormation (JSON) security group open to the internet (at least
a /8 of public IPv4, or a /32 of public IPv6, in total) on an administrative port fails the
check; for BL-AU-03, a log group kept too short fails it, unless the record lists it under
log_groups_without_security_logs with a reason (it then rests on the attestation). Comments and heredocs are blanked,
strings' interpolations are read as not literal, braces inside strings are ignored, attributes
are read only at a block's own level, and
each file is read in one pass with headers inside an already-read block skipped. What it cannot
read (values from variables or modules, dynamic blocks, intrinsic functions, CloudFormation
YAML, vendored code, other providers' firewalls, servers whose provider may leave ports open)
it names in a note; Terragrunt inputs, CDK and Pulumi programs are not read at all, and those settings then
stand on the record. Reading that does not finish within the time allowed is a FAIL.

Malformed input is a FAIL, never inconclusive: an inconclusive result can be answered by
attestation (Protocol 6.16). Inconclusive is only for what git cannot say: whether a cited file
is committed, or which infrastructure files are tracked. Standard library only.
"""
from __future__ import annotations

import time
START = time.monotonic()     # the budget runs from the process's start
import datetime as dt  # noqa: E402
import ipaddress  # noqa: E402
import math  # noqa: E402
import unicodedata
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
import _aws_readings as AWS  # noqa: E402
import _records as R  # noqa: E402

R.fail_on_error(RECORD)
R.DEADLINE = START + 100      # every git call ends before the validator's 120-second limit
MIN_REASON = 20
MIN_EVIDENCE = 16
BUDGET_SECONDS = 60
MAX_NUMBER = 1_000_000
ADMIN_PORTS = {111, 135, 139, 2049, 2181, 4848, 5984, 7001, 8006, 9042, 9090, 21, 990, 2077, 2078, 22, 23, 445, 2082, 2083, 2086, 2087, 2222, 2375, 2376, 2379, 3306, 3389, 5432, 5601, 5900, 5985,
               5986, 6379, 6443, 9200, 9300, 10000, 10250, 11211, 15672, 1433, 1521, 27017}
VENDORED = {"vendor", "node_modules", "third_party"}
CONFIG_EXT = (".tf", ".tf.json", ".hcl", ".json", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".config",
              ".properties", ".xml", ".template", ".bicep", ".tfvars")
MINE = [s for s in CATALOG["settings"] if s["control"] == control]
if not MINE:
    print(f"FAIL: the toolkit's settings catalog has no settings for {control}")
    sys.exit(1)


def say(x) -> str:
    """Text from the record or the target, safe to print into a report: no control characters (C0,
    C1, line and paragraph separators), no format characters (bidirectional overrides), no
    backticks, kept short."""
    t = re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+", " ", str(x))
    t = "".join(ch for ch in t if unicodedata.category(ch) != "Cf").replace("`", "'")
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
unread_notes: list[str] = []
exempt_notes: list[str] = []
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
elif (R.now() - reviewed).days > 366:
    problems.append("reviewed_at is more than 366 days ago; the record needs reviewing")
settings = doc.get("settings")
na = doc.get("not_applicable", {})
if not isinstance(settings, dict):
    print(f"FAIL: {RECORD} has no settings object"); sys.exit(1)
if not isinstance(na, dict):
    problems.append("not_applicable is not an object"); na = {}
for sid in sorted(set(settings) | set(na), key=str):
    if sid not in ALL:
        problems.append(f"{say(sid)}: not a setting Baseline knows (catalog/settings.json)")
NOT_SECURITY_LOGS = {}
EXEMPT_USED: dict = {}
_nsl = doc.get("log_groups_without_security_logs", {})
_nsl_problems = problems if control == "BL-AU-03" else []
if not isinstance(_nsl, dict):
    _nsl_problems.append("log_groups_without_security_logs is not an object of log group addresses and reasons")
else:
    for k, v in _nsl.items():
        if "#" not in k:
            _nsl_problems.append(f"log_groups_without_security_logs: {say(k)} must be written file#address (for example "
                            f"infra/logs.tf#aws_cloudwatch_log_group.debug, or stack.json#LogicalId)")
        elif not R.text(v, MIN_REASON):
            _nsl_problems.append(f"log_groups_without_security_logs: {say(k)} needs a reason of at least {MIN_REASON} characters")
        else:
            NOT_SECURITY_LOGS[k] = R.clean(v)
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
_rec = R.Committed().is_committed(RECORD)
if _rec is False:
    problems.append(f"{RECORD} is not committed, unchanged since; a record nobody committed is not the system's record")
elif _rec is None:
    committed.pending.append(RECORD)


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


class OutOfTime(Exception):
    pass


def tick():
    if time.monotonic() - START > BUDGET_SECONDS:
        raise OutOfTime


UNREAD: list = []
HEREDOC = re.compile(r"<<-?([A-Za-z_]\w*)")


def _string_end(text: str, i: int) -> tuple:
    """For a string opening at text[i] == '"': (index after its closing quote, whether it holds an
    interpolation). Interpolations ${...} and directives %{...} nest, and may hold strings."""
    n, j, interp = len(text), i + 1, False
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if c == '"':
            return j + 1, interp
        if c == "\n":
            return j, interp
        if text.startswith(("$${", "%%{"), j):     # an escaped, literal ${ or %{
            j += 3
            continue
        if c in "$%" and text.startswith("{", j + 1):
            interp, depth, j = True, 1, j + 2
            while j < n and depth:
                tick() if j % 65536 == 0 else None
                d = text[j]
                if d == '"':
                    j, _ = _string_end(text, j)
                    continue
                depth += 1 if d == "{" else -1 if d == "}" else 0
                j += 1
            continue
        j += 1
    return n, interp


HIDE = str.maketrans({":": "\x02", ",": "\x03", "=": "\x04", "\\": "\x05", "'": "\x06"})
SHOW = str.maketrans({"\x02": ":", "\x03": ",", "\x04": "=", "\x05": "\\", "\x06": "'"})


def mask_hcl(text: str, name: str = "") -> str:
    """HCL with comments, heredocs and strings' interpolations blanked; inside a literal string,
    braces and brackets are masked and the punctuation an attribute needs (: , = \\ ') is swapped
    for control characters that _value() swaps back, so text in a string can never be read as an
    attribute. A string with an interpolation becomes "$___", which attr() reads as not literal.
    Same length and line breaks as the input."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j, interp = _string_end(text, i)
            closed = j - 1 > i and text[j - 1] == '"'
            body = text[i + 1:j - 1] if closed else text[i + 1:j]
            if interp:
                inner = re.sub(r"[^\n]", "_", body)
                if inner and inner[0] != "\n":
                    inner = "$" + inner[1:]
            else:
                inner = re.sub(r"[{}\[\]]", "_", body).translate(HIDE)
            out.append('"' + inner + ('"' if closed else ""))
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
            end = re.compile(r"^[ \t]*" + re.escape(m.group(1)) + r"[ \t]*\r?$", re.M).search(text, m.end())
            if not end and name:
                UNREAD.append(f"{name} line {text.count(chr(10), 0, i) + 1}: an unterminated heredoc, so the rest of "
                              f"the file was not read")
            j = n if not end else end.end()
            out.append(re.sub(r"[^\n]", " ", text[i:j])); i = j
        else:
            out.append(c); i += 1
    return "".join(out)


COMMENT = re.compile(r"^\s*(#|//|;|--|/\*|\*|<!--|REM\b)")
# ---------------------------------------------------------------- infrastructure code

class GitFailed(Exception):
    pass


def git_out(*args, data=None):
    """git's output, or None if it fails; a call that would outlast the time left raises OutOfTime."""
    left = BUDGET_SECONDS - (time.monotonic() - START)
    if left <= 0:
        raise OutOfTime
    try:
        r = subprocess.run(["git", "-c", "core.quotePath=false", "-c", "core.fsmonitor=false", *args],
                           input=data, capture_output=True, timeout=max(1.0, left))
    except subprocess.TimeoutExpired:
        raise OutOfTime
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


def index_entries():
    """{path: (mode, blob, size)} for every file committed at HEAD (paths from the working
    directory), or None if git cannot say. The commit, not the index or the work tree, is read."""
    out = git_out("ls-tree", "-r", "-l", "-z", "HEAD")
    if out is None:   # sizes may need objects a partial clone lacks; the names alone still list the files
        plain = git_out("ls-tree", "-r", "-z", "HEAD")
        if plain is None:
            return None
        out = plain
    entries = {}
    for rec in out.decode("utf-8", "replace").split("\0"):
        m = re.match(r"(\d+) blob ([0-9a-f]+)(?: +(\S+))?\t(.*)", rec, re.S)
        if m:   # a size git cannot give (BAD, or none listed) is read, and fails to read if missing, below
            size = int(m.group(3)) if (m.group(3) or "").isdigit() else R.MAX_BYTES   # unknown: chunk as the largest
            entries[m.group(4)] = (m.group(1), m.group(2), size)
        else:
            sm = re.match(r"160000 commit [0-9a-f]+(?: +\S+)?\t(.*)", rec, re.S)
            if sm:
                SUBMODULES.append(sm.group(1))
    return entries


SUBMODULES: list = []


INDEX_OUT_OF_TIME = False
try:
    INDEX = index_entries()
except OutOfTime:
    INDEX, INDEX_OUT_OF_TIME = None, True
NAMES = None if INDEX is None else sorted(INDEX)
skipped_vendored = 0
CHUNK_BYTES = 64 * 1024 * 1024
FAILED = "\0failed"
TOO_BIG = "\0too-big"


def load_blobs(shas: list) -> dict:
    """{sha: text or FAILED} for blobs of at most R.MAX_BYTES, read through one git cat-file --batch.
    A blob git cannot give is FAILED, never treated as empty."""
    want = list(dict.fromkeys(shas))
    if not want:
        return {}
    out = git_out("cat-file", "--batch", data=("\n".join(want) + "\n").encode())
    if out is None:
        return {x: FAILED for x in want}
    got, i = {}, 0
    for x in want:
        nl = out.find(b"\n", i)
        if nl < 0:
            got[x] = FAILED
            continue
        head = out[i:nl].split()
        if len(head) < 3 or head[1] != b"blob":
            got[x] = FAILED
            i = nl + 1
            continue
        size = int(head[2])
        got[x] = TOO_BIG if size > R.MAX_BYTES else out[nl + 1:nl + 1 + size].decode("utf-8-sig", "replace")
        i = nl + 1 + size + 1
    return got


def worktree(suffixes):
    """Where git cannot list committed files (no repository, or git unusable), read the work tree
    instead, so an open port still fails; whether those files are committed stays undecided."""
    global skipped_vendored
    for root, dirs, files in os.walk("."):
        tick()
        rel = os.path.relpath(root, ".")
        parts = [] if rel == "." else rel.replace(os.sep, "/").split("/")
        if ".git" in dirs:
            dirs.remove(".git")
        if any(p in VENDORED for p in parts):
            skipped_vendored += sum(1 for f in files if f.lower().endswith(suffixes))
            dirs[:] = []
            continue
        for fn in sorted(files):
            if not fn.lower().endswith(suffixes):
                continue
            path = os.path.join(root, fn)
            n = "/".join(parts + [fn])
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            if os.path.getsize(path) > R.MAX_BYTES:
                if n.lower().endswith(HCL_FILES + JSON_FILES):
                    UNREAD.append(f"{n}: larger than {R.MAX_BYTES // (1024 * 1024)} MB, so not read")
                continue
            try:
                with open(path, encoding="utf-8-sig", errors="replace") as fh:
                    yield n, fh.read()
            except OSError:
                UNREAD.append(f"{n}: could not be read")


def tracked(suffixes):
    """Committed infrastructure files with these suffixes, as (name, text), read from HEAD in chunks
    so memory stays bounded. A tracked symlink is followed to the tracked file it names; one that
    leaves the repository or names nothing tracked is reported as not read. Vendored files are
    skipped before they are read. A file git cannot read makes the result inconclusive."""
    global skipped_vendored
    if INDEX is None:
        yield from worktree(suffixes)
        return
    plan = []
    for n in NAMES:
        if not n.lower().endswith(suffixes):
            continue
        if any(p in VENDORED for p in n.split("/")[:-1]):
            skipped_vendored += 1
            continue
        mode, sha, size = INDEX[n]
        if mode == "120000":
            link = load_blobs([sha]).get(sha)
            if link in (None, FAILED):
                committed.pending.append(f"{n} (a symlink git could not read as committed)")
                continue
            target = link
            dest = os.path.normpath(os.path.join(os.path.dirname(n), target)).replace(os.sep, "/")
            if not target or target.startswith("/") or dest.startswith("../") or dest not in INDEX \
                    or INDEX[dest][0] == "120000":
                UNREAD.append(f"{n}: a symlink to something outside the tracked files")
                continue
            mode, sha, size = INDEX[dest]
        if mode not in ("100644", "100755"):
            continue
        if size > R.MAX_BYTES:
            if n.lower().endswith(HCL_FILES + JSON_FILES):   # a CloudFormation template cannot exceed 1 MB
                UNREAD.append(f"{n}: larger than {R.MAX_BYTES // (1024 * 1024)} MB, so not read")
            continue
        plan.append((n, sha, size))
    chunk, total = [], 0
    for item in plan + [None]:
        if item is not None and (total + item[2] <= CHUNK_BYTES or not chunk):
            chunk.append(item); total += item[2]
            continue
        texts = load_blobs([sha for _, sha, _ in chunk])
        for n, sha, _ in chunk:
            tick()
            text = texts.get(sha, FAILED)
            if text == FAILED:
                committed.pending.append(f"{n} (git could not read it as committed)")
                continue
            if text == TOO_BIG:
                if n.lower().endswith(HCL_FILES + JSON_FILES):
                    UNREAD.append(f"{n}: larger than {R.MAX_BYTES // (1024 * 1024)} MB, so not read")
                continue
            yield n, text
        texts = None
        chunk, total = ([item], item[2]) if item is not None else ([], 0)


def top_level_opens(masked: str) -> set:
    """Positions of the braces that open a top-level block."""
    tops, depth = set(), 0
    for i, c in enumerate(masked):
        if c == "{":
            if depth == 0:
                tops.add(i)
            depth += 1
        elif c == "}":
            depth = max(0, depth - 1)
    return tops


def pairs(masked: str) -> dict:
    """Index of each opening brace or bracket to its partner, in one pass."""
    stack, match = [], {}
    for i, c in enumerate(masked):
        if c in "{[":
            stack.append(i)
        elif c in "}]" and stack:
            match[stack.pop()] = i
    return match


_lines_cache: dict = {}
unclosed = [0]


def line_of(masked: str, pos: int) -> int:
    import bisect
    if _lines_cache.get("text") is not masked:
        _lines_cache.clear()
        _lines_cache["text"] = masked
        _lines_cache["nl"] = [i for i, c in enumerate(masked) if c == "\n"]
    return bisect.bisect_right(_lines_cache["nl"], pos) + 1


def blocks(masked: str, match: dict, pattern: str, start=0, end=None):
    """(header match, body start, body end, line) for each block whose header matches pattern and
    ends in an opening brace. A header inside a block already yielded is skipped, and a block
    that is never closed is counted as malformed, so no file makes the scan quadratic."""
    end = len(masked) if end is None else end
    done = start
    for m in re.compile(pattern).finditer(masked, start, end):
        tick()
        if m.start() < done:
            continue
        o = m.end() - 1
        c = match.get(o)
        if c is None or c > end:
            unclosed[0] += 1
            continue
        done = c
        yield m, o + 1, c, line_of(masked, m.start())


def level(body: str) -> str:
    """body with the insides of nested { } blanked, so only its own attributes are seen."""
    out, depth = [], 0
    for c in body:
        if c == "{":
            depth += 1
            out.append(c if depth == 1 else " ")
        elif c == "}":
            out.append(c if depth == 1 else " ")
            depth = max(0, depth - 1)
        else:
            out.append(c if depth == 0 or c == "\n" else " ")
    return "".join(out)


def _value(v: str):
    v = v.strip().rstrip(",").strip()
    if re.fullmatch(r'"?-?\d{1,9}"?', v) and v.count('"') in (0, 2):
        return int(v.strip('"'))
    if v in ("true", "false"):
        return v == "true"
    if re.fullmatch(r'"[^"]*"', v):
        x = v[1:-1]
        return "nonliteral" if x.startswith("$") else x.translate(SHOW)
    if v.startswith("["):
        items = [x.strip() for x in v[1:-1].replace("\n", ",").split(",") if x.strip()]
        return [x[1:-1].translate(SHOW) if re.fullmatch(r'"[^"$]*"', x) else "nonliteral" for x in items]
    return "nonliteral"


def attr(body: str, key: str):
    """The literal value of key at body's own level: a number (quoted or not), a string or a list of
    strings (on one line or several); None if absent; 'nonliteral' if set from a variable or an
    expression."""
    flat = level(body)
    m = re.search(r'(?:^|[\n,{])[ \t]*"?' + key + r'"?[ \t]*[=:][ \t]*', flat)
    if not m:
        return None
    i = m.end()
    if flat.startswith("[", i):
        depth, j = 0, i
        while j < len(flat):
            depth += 1 if flat[j] == "[" else -1 if flat[j] == "]" else 0
            j += 1
            if depth == 0:
                break
        return _value(flat[i:j])
    e = len(flat)
    for stop in ("\n", ",", "}"):
        k = flat.find(stop, i)
        if k >= 0:
            e = min(e, k)
    return _value(flat[i:e])


PRIVATE = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                             "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128",
                                             "2001:db8::/32")]
WORLD = {4: 2 ** 24, 6: 2 ** 96}   # a /8 of IPv4, a /32 of IPv6: the internet, for this check


def is_world(cidrs) -> bool:
    """True if the addresses, taken together, open a rule to the internet: at least a /8 of public
    IPv4 or a /32 of public IPv6, however the ranges are split."""
    nets = {4: [], 6: []}
    for c in cidrs:
        try:
            n = ipaddress.ip_network(str(c).strip(), strict=False)
        except ValueError:
            continue   # judge_rule names it
        if not any(n.version == p.version and n.subnet_of(p) for p in PRIVATE):
            nets[n.version].append(n)
    return any(sum(x.num_addresses for x in ipaddress.collapse_addresses(v)) >= WORLD[k]
               for k, v in nets.items() if v)


UDP_ADMIN_PORTS = {69, 161, 623, 3389, 11211}   # TFTP, SNMP, IPMI, RDP over UDP, memcached


def open_to_world(lo, hi, proto) -> bool:
    p = str(proto).strip().lower()
    if p in ("icmp", "1", "icmpv6", "58"):
        return False
    if not isinstance(lo, int) or not isinstance(hi, int):
        return False
    ports = UDP_ADMIN_PORTS if p in ("udp", "17") else ADMIN_PORTS
    return any(lo <= port <= hi for port in ports)


PROTO_NAME = {"6": "tcp", "17": "udp"}


def parses(c) -> bool:
    try:
        ipaddress.ip_network(str(c).strip(), strict=False)
        return True
    except ValueError:
        return False


def admin_ports_in(lo, hi, proto) -> list:
    p = str(proto).strip().lower()
    ports = UDP_ADMIN_PORTS if p in ("udp", "17") else ADMIN_PORTS
    return sorted(x for x in ports if lo <= x <= hi) if isinstance(lo, int) and isinstance(hi, int) else []


def judge_rule(rule: dict, where: str, found: list, unread: list):
    """rule: from_port, to_port, protocol, cidrs (a list, with 'nonliteral' standing for any part
    not read). What is literal is judged; only what cannot be decided is reported as unread."""
    cidrs = rule.get("cidrs") or []
    literal = [c for c in cidrs if c != "nonliteral" and parses(c)]
    some_unread = len(literal) != len(cidrs)
    if rule.get("prefix_lists"):
        unread.append(f"{where}: an ingress rule from a prefix list, whose addresses this check does not read")
    proto = rule.get("protocol", "")
    if is_world(literal):
        p = str(proto).strip().lower()
        if p in ("-1", "all"):
            found.append(f"{where}: lets the internet reach every port"); return
        if any(rule.get(k) == "nonliteral" for k in ("from_port", "to_port", "protocol")):
            unread.append(f"{where}: an ingress rule open to the internet whose ports or protocol are not literal values")
            return
        if open_to_world(rule.get("from_port"), rule.get("to_port"), proto):
            hit = admin_ports_in(rule.get("from_port"), rule.get("to_port"), proto)
            found.append(f"{where}: lets the internet reach an administrative port ("
                         + ", ".join(f"{x}/{PROTO_NAME.get(str(proto).strip().lower(), str(proto).strip().lower() or 'tcp')}"
                                     for x in hit[:6]) + ")")
        return
    if some_unread:
        unread.append(f"{where}: an ingress rule whose addresses are not literal values")


def hcl_rule(body: str) -> dict:
    cidrs = []
    for k in ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"):
        v = attr(body, k)
        if v == "nonliteral":
            cidrs.append("nonliteral")
        elif isinstance(v, list):
            cidrs += v
        elif isinstance(v, str):
            cidrs.append(v)
    proto = attr(body, "protocol")
    if proto is None:
        proto = attr(body, "ip_protocol")
    return {"from_port": attr(body, "from_port"), "to_port": attr(body, "to_port"),
            "protocol": "" if proto is None else proto, "cidrs": cidrs,
            "prefix_lists": any(attr(body, k) not in (None, []) for k in ("prefix_list_ids", "prefix_list_id"))}


SG_TYPES = ("aws_security_group", "aws_default_security_group", "aws_security_group_rule",
            "aws_vpc_security_group_ingress_rule")
OTHER_FIREWALLS = re.compile(r'\bresource\s+"?((?![\w]*egress)[a-z0-9]+_[\w]*(?:firewall|security_group|security_list|'
                             r'security_rule|secgroup|network_acl|nsg|public_ports|network_policy)[\w]*)"?\s+"?([\w-]+)"?')
DEFAULT_OPEN_TYPES = ("aws_lightsail_instance", "digitalocean_droplet", "hcloud_server", "linode_instance",
                      "vultr_instance", "google_compute_instance", "oci_core_instance", "scaleway_instance_server",
                      "upcloud_server", "equinix_metal_device")
DEFAULT_OPEN = re.compile(r'\bresource\s+"?(' + "|".join(DEFAULT_OPEN_TYPES) + r')"?\s+"?([\w-]+)"?')
OVERRIDE = re.compile(r"(^|/)(override|[^/]*_override)\.(tf|tofu)(\.json)?$")
HCL_FILES = (".tf", ".tofu")
JSON_FILES = (".tf.json", ".tofu.json")


def resource_re(types) -> str:
    return r'\bresource\s+"?(' + "|".join(types) + r')"?\s+"?([\w-]+)"?\s*\{'


def name_overrides(unread):
    for n in NAMES or []:
        if OVERRIDE.search(n):
            unread.append(f"{n}: an override file, which Terraform merges into other files' resources; this check "
                          f"does not merge it")


def scan_terraform_boundary(found, unread):
    name_overrides(unread)
    for f, raw in tracked(HCL_FILES):
        masked = mask_hcl(raw, f)
        match = pairs(masked)
        for m, b0, b1, line in blocks(masked, match, resource_re(SG_TYPES)):
            typ, name, body = m.group(1), m.group(2), masked[b0:b1]
            where = f"{f} line {line} ({typ} {name})"
            if typ in ("aws_security_group", "aws_default_security_group"):
                for _, s0, s1, _ in blocks(masked, match, r"\bingress\s*\{", b0, b1):
                    judge_rule(hcl_rule(masked[s0:s1]), where, found, unread)
                for _ in blocks(masked, match, r'\bdynamic\s+"?ingress"?\s*\{', b0, b1):
                    unread.append(f"{where}: a dynamic ingress block, whose rules come from a variable")
                flat = level(body)
                lm = re.compile(r"(?:^|\n)[ \t]*ingress[ \t]*=[ \t]*").search(flat)
                if lm:
                    lo = b0 + lm.end()
                    if masked.startswith("[", lo):
                        inner = masked[lo + 1:match.get(lo, b1)]
                        if re.search(r"(?:^|,)\s*[A-Za-z_]", level(inner.replace("[", " ").replace("]", " "))):
                            unread.append(f"{where}: an ingress list element that is a reference, not an object")
                        for _, s0, s1, _ in blocks(masked, match, r"\{", lo, match.get(lo, b1)):
                            r = hcl_rule(masked[s0:s1])
                            if masked[s0:s1].strip() and not r["cidrs"] and r["from_port"] is None:
                                unread.append(f"{where}: an ingress list element whose keys could not be read")
                            judge_rule(r, where, found, unread)
                    else:
                        unread.append(f"{where}: ingress set from a variable or expression")
            elif typ == "aws_security_group_rule":
                t = attr(body, "type")
                if t == "nonliteral":
                    unread.append(f"{where}: a rule whose direction comes from a variable")
                elif t == "ingress":
                    judge_rule(hcl_rule(body), where, found, unread)
            else:
                judge_rule(hcl_rule(body), where, found, unread)
        for m in re.finditer(r'\bmodule\s+"?([\w-]+)"?\s*\{', masked):
            unread.append(f"{f} line {line_of(masked, m.start())} (module {m.group(1)}): a module, whose firewall rules "
                          f"this check does not read")
        for m in re.finditer(r'\bresource\s+"?(aws_eks_cluster|google_container_cluster|azurerm_kubernetes_cluster)"?'
                             r'\s+"?([\w-]+)"?', masked):
            unread.append(f"{f} line {line_of(masked, m.start())} ({m.group(1)} {m.group(2)}): a managed Kubernetes "
                          f"cluster, whose API endpoint may be public by default; this check does not read it")
        for m in DEFAULT_OPEN.finditer(masked):
            unread.append(f"{f} line {line_of(masked, m.start())} ({m.group(1)} {m.group(2)}): a server whose provider "
                          f"may leave administrative ports open unless a firewall says otherwise, which this check "
                          f"does not read")
        for m in OTHER_FIREWALLS.finditer(masked):
            if m.group(1) not in SG_TYPES:
                unread.append(f"{f} line {line_of(masked, m.start())} ({m.group(1)} {m.group(2)}): a firewall this check "
                              f"does not read")
    for f, doc in tf_json():
        for top in objs(doc):
            for mods in objs(top.get("module")):
                for mname in mods:
                    unread.append(f"{f} (module {mname}): a module, whose firewall rules this check does not read")
            for res in objs(top.get("resource")):
                for typ in res:
                    if typ in DEFAULT_OPEN_TYPES:
                        unread.append(f"{f} ({typ}): a server whose provider may leave administrative ports open "
                                      f"unless a firewall says otherwise, which this check does not read")
                    elif typ not in SG_TYPES and OTHER_FIREWALLS.match(f'resource "{typ}" "x"'):
                        unread.append(f"{f} ({typ}): a firewall this check does not read")
                    elif typ in SG_TYPES:
                        for named in objs(res[typ]):
                            for nm, items in named.items():
                                for r in objs(items):
                                    if "dynamic" in r:
                                        unread.append(f"{f} ({typ} {nm}): a dynamic block, whose rules come from a variable")
        for typ, name, r in tf_resources(doc, SG_TYPES):
            where = f"{f} ({typ} {name})"
            if typ in ("aws_security_group", "aws_default_security_group"):
                rules = r.get("ingress")
                if isinstance(rules, dict):
                    rules = [rules]
            elif typ == "aws_security_group_rule":
                t = r.get("type")
                if isinstance(t, str) and "${" in t:
                    unread.append(f"{where}: a rule whose direction comes from a variable"); continue
                rules = [r] if t == "ingress" else []
            else:
                rules = [r]
            if isinstance(rules, str):
                unread.append(f"{where}: ingress set from an expression"); continue
            if rules is not None and not isinstance(rules, list):
                unread.append(f"{where}: ingress is not a list of rules"); continue
            for rule in rules or []:
                if not isinstance(rule, dict):
                    unread.append(f"{where}: an ingress rule that is not an object"); continue
                raw_cidrs, bad = [], False
                for k in ("cidr_blocks", "ipv6_cidr_blocks"):
                    v = rule.get(k)
                    if v is None:
                        continue
                    if isinstance(v, list) and all(isinstance(x, str) for x in v):
                        raw_cidrs += v
                    else:
                        bad = True
                for k in ("cidr_ipv4", "cidr_ipv6"):
                    if isinstance(rule.get(k), str):
                        raw_cidrs.append(rule[k])
                    elif rule.get(k) is not None:
                        bad = True
                cidrs = [("nonliteral" if "${" in c else c) for c in raw_cidrs] + (["nonliteral"] if bad else [])
                judge_rule({"from_port": json_int(rule.get("from_port")), "to_port": json_int(rule.get("to_port")),
                            "protocol": json_proto(rule.get("protocol", rule.get("ip_protocol", ""))),
                            "cidrs": cidrs, "prefix_lists": bool(rule.get("prefix_list_ids") or rule.get("prefix_list_id"))},
                           where, found, unread)


def json_proto(v):
    if isinstance(v, str):
        return "nonliteral" if "${" in v else v
    return json_int(v) if v is not None else ""


def objs(x) -> list:
    """The objects at one level of Terraform JSON: an object, or a list of objects."""
    if isinstance(x, dict):
        return [x]
    if isinstance(x, list):
        return [i for i in x if isinstance(i, dict)]
    return []


def tf_json():
    for f, raw in tracked(JSON_FILES):
        tick()
        if '"resource"' not in raw and '"module"' not in raw and "\\u" not in raw:
            continue
        try:
            doc = json.loads(raw, object_pairs_hook=R._no_duplicate_keys)
        except Exception:
            UNREAD.append(f"{f}: could not be parsed as JSON")
            continue
        yield f, doc


def tf_resources(doc, types):
    for top in objs(doc):
        for res in objs(top.get("resource")):
            for typ, by_name in res.items():
                if typ not in types:
                    continue
                for named in objs(by_name):
                    for name, items in named.items():
                        for r in objs(items):
                            yield typ, name, r


def json_int(v):
    if isinstance(v, bool):
        return "nonliteral"
    if isinstance(v, int):
        return v if abs(v) < 10 ** 9 else "nonliteral"
    if isinstance(v, float):
        return int(v) if math.isfinite(v) and v.is_integer() and abs(v) < 1e9 else "nonliteral"
    if isinstance(v, str):
        if "${" in v:
            return "nonliteral"
        t = v.strip()
        if re.fullmatch(r"-?\d{1,9}(\.0+)?", t):
            return int(float(t))
        return "nonliteral" if t else None
    return "nonliteral" if isinstance(v, (dict, list)) else None


def cfn_documents(want: str, unread):
    """(file, Resources) for each tracked JSON template; every file is parsed, so a type name
    written with escapes is still seen."""
    for f, raw in tracked((".json", ".template")):
        if f.lower().endswith(JSON_FILES):
            continue
        tick()
        if '"Resources"' not in raw and "AWSTemplateFormatVersion" not in raw and "\\u" not in raw:
            continue
        try:
            doc = json.loads(raw, object_pairs_hook=R._no_duplicate_keys)
        except Exception:
            if "AWS::" in raw:
                unread.append(f"{f}: mentions AWS resources but could not be parsed as JSON")
            continue
        res = doc.get("Resources") if isinstance(doc, dict) else None
        if isinstance(res, dict):
            yield f, res
    yml = [f for f, raw in tracked((".yml", ".yaml")) if want in raw or "AWSTemplateFormatVersion" in raw]
    if yml:
        unread.append(f"{len(yml)} CloudFormation YAML file(s) (YAML is not read)")


def intrinsic(x) -> bool:
    return isinstance(x, dict) and any(str(k).startswith("Fn::") or k == "Ref" for k in x)


CFN_UNREAD = re.compile(r"^AWS::(Lightsail::|NetworkFirewall::|EC2::NetworkAcl|RDS::DBSecurityGroup|WAFv2::)")


def scan_cfn_boundary(found, unread):
    for f, res in cfn_documents("AWS::EC2::SecurityGroup", unread):
        for name, r in res.items():
            if not isinstance(r, dict):
                continue
            typ = r.get("Type")
            if isinstance(typ, str) and CFN_UNREAD.match(typ):
                unread.append(f"{f} ({name}): {typ}, which this check does not read")
                continue
            if typ in ("AWS::EC2::SecurityGroup", "AWS::EC2::SecurityGroupIngress") and "Properties" in r and \
                    (not isinstance(r.get("Properties"), dict) or intrinsic(r["Properties"])):
                unread.append(f"{f} ({name}): properties built by an intrinsic function")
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
                if not isinstance(rule, dict) or intrinsic(rule):
                    unread.append(f"{f} ({name}): an ingress rule built by an intrinsic function")
                    continue
                cidrs = [rule.get(k) for k in ("CidrIp", "CidrIpv6") if k in rule]
                if any(not isinstance(c, str) for c in cidrs):
                    unread.append(f"{f} ({name}): an ingress rule whose address comes from a parameter or function")
                    continue
                judge_rule({"from_port": json_int(rule.get("FromPort")), "to_port": json_int(rule.get("ToPort")),
                            "protocol": json_proto(rule.get("IpProtocol", "")), "cidrs": cidrs,
                            "prefix_lists": "SourcePrefixListId" in rule},
                           f"{f} ({name})", found, unread)


LOG_TYPES = ("aws_cloudwatch_log_group",)


def scan_log_retention(found, unread):
    need = limit_of(ALL["logs.retention_days"])

    def judge(where, days, address):
        if days == "nonliteral":
            unread.append(f"{where}: retention is not a literal value")
        elif isinstance(days, int) and days != 0 and days < need:
            if address in NOT_SECURITY_LOGS:
                EXEMPT_USED[address] = EXEMPT_USED.get(address, 0) + 1
                exempt_notes.append(f"{where}: keeps logs {days} days; the record says it holds no security logs: "
                                    f"{say(NOT_SECURITY_LOGS[address])}")
            else:
                found.append(f"{where}: keeps logs {days} days; at least {need} are required (if it holds no "
                             f"security logs, list {address} in the record's log_groups_without_security_logs, "
                             f"with the reason)")
    name_overrides(unread)
    for f, raw in tracked(HCL_FILES):
        masked = mask_hcl(raw, f)
        match = pairs(masked)
        for m, b0, b1, line in blocks(masked, match, resource_re(LOG_TYPES)):
            judge(f"{f} line {line} (log group {m.group(2)})", attr(masked[b0:b1], "retention_in_days"),
                  f"{f}#aws_cloudwatch_log_group.{m.group(2)}")
        for m in re.finditer(r'\bmodule\s+"?([\w-]+)"?\s*\{', masked):
            unread.append(f"{f} line {line_of(masked, m.start())} (module {m.group(1)}): a module, whose log groups "
                          f"this check does not read")
    for f, doc in tf_json():
        for _, name, r in tf_resources(doc, LOG_TYPES):
            judge(f"{f} (log group {name})", json_int(r.get("retention_in_days")), f"{f}#aws_cloudwatch_log_group.{name}")
        for top in objs(doc):
            for mods in objs(top.get("module")):
                for mname in mods:
                    unread.append(f"{f} (module {mname}): a module, whose log groups this check does not read")
    for f, res in cfn_documents("AWS::Logs::LogGroup", unread):
        for name, r in res.items():
            if isinstance(r, dict) and r.get("Type") == "AWS::Logs::LogGroup":
                if ("Properties" in r and (not isinstance(r.get("Properties"), dict) or intrinsic(r["Properties"]))) \
                        or "Fn::Transform" in json.dumps(r):
                    unread.append(f"{f} ({name}): a log group whose properties are built by a function")
                    continue
                props = r.get("Properties") if isinstance(r.get("Properties"), dict) else {}
                days = json_int(props.get("RetentionInDays"))
                judge(f"{f} ({name})", days if days is not None or "RetentionInDays" not in props else "nonliteral",
                      f"{f}#{name}")


# ---------------------------------------------------------------- the settings

attested = []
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
        problems.append(f"{sid}: 'repository' is not a place a setting is set; name the system (for example "
                        f"'Terraform, infra/logs.tf' or 'AWS console'). A committed file can be the evidence, but no "
                        f"setting is decided from the repository alone")
        continue
    entry_problems = []
    if len(where) < 3:
        entry_problems.append("'where' must name the system where it is set")
    who = entry.get("checked_by")
    if not isinstance(who, dict) or who.get("kind") != "human" or not R.text(who.get("role")):
        entry_problems.append("set elsewhere, so it needs checked_by: a human (kind 'human') and their role")
    elif not roles:
        entry_problems.append("the scope file declares no roles, so who checked it cannot be confirmed")
    elif R.clean(who["role"]) not in roles:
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
                if os.path.isfile(p) and os.path.getsize(p) < MIN_EVIDENCE:
                    entry_problems.append(f"evidence {say(ref)} is under {MIN_EVIDENCE} bytes, too small to show a setting")
        if links_only and not entry_problems:
            notes.append(f"{sid}: its evidence is only a link; a committed export or screenshot is stronger")
    if entry_problems:
        problems += [f"{sid}: {p}" for p in entry_problems]
        continue
    if not why:
        attested.append(sid)

# What tools/collect_aws.py read from AWS, where the system commits it. It can only add a failure.
if control in ("BL-AU-03", "BL-SC-03", "BL-IA-03", "BL-IA-04") and os.path.lexists(AWS.READINGS):
    aws = R.load(AWS.READINGS)
    bad = AWS.problem_with(aws)
    read_on = None if bad else R.when(aws["collected_at"])
    if bad:
        problems.append(f"{AWS.READINGS} {bad}")
    elif read_on is None or read_on > R.now() + R.SKEW:
        problems.append(f"{AWS.READINGS} has no usable time it was read")
    else:
        mine = {s["id"] for s in MINE}
        clash, compared = AWS.compare(doc, aws["readings"])
        clash, compared = [(k, v) for k, v in clash if k in mine], sorted(compared & mine)
        problems += [f"{k}: AWS contradicts the record: {say(v)}" for k, v in clash]
        age = (R.now() - read_on).days
        if age > 100:
            notes.append(f"{AWS.READINGS} was read {age} days ago; read it again (tools/collect_aws.py)")
        elif not compared:
            notes.append(f"{AWS.READINGS} has nothing to hold these settings against, so AWS was not compared")
        elif not clash:
            notes.append(f"held against AWS as read on {read_on.date()}, with no contradiction: {', '.join(compared)}. That "
                         f"alone does not show they are met")


if control in ("BL-SC-03", "BL-AU-03"):
    if INDEX_OUT_OF_TIME:
        problems.append(f"git could not list the committed files within {BUDGET_SECONDS} seconds, so whether the "
                        f"infrastructure code opens the system cannot be said; that is a failure, not a pass")
    elif INDEX is None:
        committed.pending.append("infrastructure code (git could not say which files are committed, so the work tree "
                                 "was read instead)")
    found, unread = [], UNREAD
    try:
        if control == "BL-SC-03":
            scan_terraform_boundary(found, unread)
            scan_cfn_boundary(found, unread)
        else:
            scan_log_retention(found, unread)
    except OutOfTime:
        problems.append(f"the infrastructure code could not be read within {BUDGET_SECONDS} seconds, so whether it "
                        f"opens the system cannot be said; that is a failure, not a pass")
    problems += [say(x) for x in found]
    for u in unread[:15]:
        unread_notes.append(f"not read: {u}; the record's settings stand for it")
    if len(unread) > 15:
        unread_notes.append(f"and {len(unread) - 15} more places that could not be read")
    if control == "BL-AU-03":
        for k in sorted(NOT_SECURITY_LOGS):
            if k not in EXEMPT_USED:
                unread_notes.append(f"log_groups_without_security_logs names {say(k)}, which matches no short log group")
        unread_notes.extend(exempt_notes[:20])
        if len(exempt_notes) > 20:
            unread_notes.append(f"and {len(exempt_notes) - 20} more log groups the record says hold no security logs")
    if skipped_vendored:
        unread_notes.append(f"{skipped_vendored} vendored infrastructure file(s) were not read")
    for sm in SUBMODULES[:5]:
        unread_notes.append(f"not read: the submodule at {sm}; its infrastructure code is another repository's, and the "
                     f"record's settings stand for it")
    if unclosed[0]:
        unread_notes.append(f"not read: {unclosed[0]} block(s) in infrastructure code that are never closed; the record's "
                     f"settings stand for them")

if attested:
    notes.append(f"{len(attested)} setting(s) rest on the word of the person who checked them, which "
                 f"chk-security-settings-attested carries: {', '.join(attested)}")
MAX_SHOWN = 25
if len(problems) > MAX_SHOWN:
    problems = problems[:MAX_SHOWN] + [f"and {len(problems) - MAX_SHOWN} more problem(s)"]
if len(notes) > 12:
    notes = notes[:12] + [f"and {len(notes) - 12} more note(s)"]
notes = unread_notes + notes
if not attested:
    headline = (f"none of {control}'s settings applies to this system, from discovery's facts and the record's "
                f"not_applicable reasons, which rest on chk-security-settings-attested")
else:
    headline = (f"the record of {control}'s settings is complete and meets Baseline's floors; all {len(attested)} "
                f"rest on chk-security-settings-attested"
                + (", and the infrastructure code read does not contradict it" if control in ("BL-SC-03", "BL-AU-03") else ""))
try:
    R.finish(problems, committed.pending, f"{RECORD} for {control}", headline)
except SystemExit as done:   # the verdict first, then what the reader should also know
    for n in notes:
        print(f"  note: {say(n)}")
    raise done
