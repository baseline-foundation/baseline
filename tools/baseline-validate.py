#!/usr/bin/env python3
"""
Baseline reference validator (Protocol v0.3.0).

Runs the check registry against a repository from OUTSIDE the build, rolls results
up to controls and then to every standard those controls map to, and writes one
audit-ready artifact plus an assessment report laid out the way a third-party
assessor reads one: control by control, in each framework's own numbering, with
every status tied to a hashed, dated piece of evidence.

Design rules this implements, from the Protocol:
  - A check that cannot be executed is UNDETERMINED. It never becomes a pass.
  - A judgment check is never decided by this program. It waits for a signed
    attestation naming a human and citing evidence.
  - A control with no check is reported as "no check defined" — a gap in the
    tooling — and is never conflated with a control scoped out as not applicable,
    which requires a written justification.
  - The artifact records the executor. Self-hosted execution can only ever
    support the Attested tier.

Standard library only. Python 3.9+.

  python3 tools/baseline-validate.py --target . --out artifact.json --report report.md

Optional, read from the target repository:
  baseline-scope.json   boundary, component inventory, and justified exclusions
                        (see examples/baseline-scope.example.json)
"""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

VALIDATOR_VERSION = "0.23.0"
OSCAL_TARGET = "1.2.3"

# worst-wins ordering for check results
STATUS_RANK = ["pass", "requires-attestation", "inconclusive", "fail"]

# Values shaped like credentials are masked everywhere this program writes check output.
# A report that quotes the string a secret scanner matched becomes the next run's finding,
# and an assessment record should not be a place secrets go to live.
#
# The masking uses the same rules as the secret checks (tools/checks/_secret_scan.py), so
# what a check can find is what a report masks. Until 0.7.4 the two had separate patterns:
# ANTHROPIC_API_KEY = "..." passed into reports unmasked, and ordinary prose such as
# "password: not-configured-yet" was masked.
def _load_scanner():
    import importlib.util
    path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "checks", "_secret_scan.py")
    spec = importlib.util.spec_from_file_location("baseline_secret_scan", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_SCANNER = _load_scanner()


def redact(text: str) -> str:
    """Mask credential-shaped values. File names and line numbers survive; the value does not.

    Report mode: check output is prose, so a value assigned to a credential name is masked
    even when text follows it, and from 8 characters. Overlapping matches are merged before
    anything is replaced, so no surrounding text is lost."""
    if not text:
        return text
    out = []
    for line in text.split("\n"):
        for s, e, what in reversed(_SCANNER.find(line, "general", report=True)):
            line = line[:s] + ("<redacted private key>" if what == "private key" else "<redacted>") + line[e:]
        out.append(line)
    return "\n".join(out)

# control-level detail codes, in reporting order of severity
DETAIL_LABEL = {
    "satisfied": "Satisfied",
    "exception": "Exception",
    "deviation-accepted": "Exception — deviation accepted",
    "partial": "Partially satisfied",
    "undetermined": "Undetermined (not tested)",
    "awaiting-attestation": "Awaiting attestation",
    "no-check-defined": "No check defined",
    "not-applicable": "Not applicable",
}

# how each detail code maps into the vocabulary each audience already uses
VOCABULARY = [
    ("satisfied", "satisfied", "No exceptions noted", "Conforming"),
    ("exception", "other than satisfied", "Exception noted", "Nonconformity"),
    ("deviation-accepted", "other than satisfied (deviation approved)", "Exception noted, accepted by management", "Nonconformity with accepted justification"),
    ("partial", "other than satisfied", "Exception noted", "Minor nonconformity"),
    ("undetermined", "not assessed", "Test not performed", "Not assessed"),
    ("awaiting-attestation", "not assessed", "Management assertion outstanding", "Evidence outstanding"),
    ("no-check-defined", "not assessed", "Not covered by this engagement", "Outside current scope of testing"),
    ("not-applicable", "not applicable", "Not applicable", "Excluded in SoA, justified"),
]

DETAIL_FROM_CONTROL_STATUS = {
    "pass": "satisfied",
    "fail": "exception",
    "partial": "partial",
    "inconclusive": "undetermined",
}

# assessment method, in SP 800-53A terms
METHOD = {"deterministic": "Test", "judgment": "Examine / Interview"}

REMEDIATION_DAYS = {"high": 30, "moderate": 90, "low": 180}

STANDARD_META = {
    "nist_800_53_r5": ("NIST SP 800-53 Rev. 5", "Control"),
    "nist_800_171_r3": ("NIST SP 800-171 Rev. 3", "Requirement"),
    "iso_27001_2022": ("ISO/IEC 27001:2022 Annex A", "Control"),
    "soc2_tsc": ("AICPA Trust Services Criteria (SOC 2)", "Criterion"),
    "hipaa_security_rule": ("HIPAA Security Rule, 45 CFR Part 164 Subpart C", "Section"),
    "scf": ("Secure Controls Framework", "Control"),
    "iso_42001": ("ISO/IEC 42001:2023 Annex A (AI management)", "Control"),
    "nist_ai_rmf": ("NIST AI Risk Management Framework 1.0", "Subcategory"),
}


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def today() -> dt.date:
    return dt.datetime.now(dt.timezone.utc).date()


def load_json(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def natural_key(ref: str):
    """Sort AC-2 before AC-10, CC1.1 before CC6.1, A.5.9 before A.5.15."""
    return [int(p) if p.isdigit() else p.lower() for p in re.split(r"(\d+)", ref)]


# --------------------------------------------------------------------------- run

def resolve_subject(given, scope: dict, target: str) -> str:
    """The subject this run is for, as a string; a scope subject that is not one is ignored with a
    warning rather than crashing the run or being compared as something else."""
    name = given or scope.get("subject")
    if name is not None and not isinstance(name, str):
        print(f"warning: ignoring a scope subject that is not text ({name!r})", file=sys.stderr)
        name = None
    return name or os.path.basename(target)


def shown_path(path: str, target: str) -> str:
    """A path as the record shows it: relative to the target when inside it, otherwise its file
    name. The record must not carry the machine's directory layout."""
    real, top = os.path.realpath(path), os.path.realpath(target)
    if real == top or real.startswith(top + os.sep):
        return os.path.relpath(real, top)
    return os.path.basename(path)


def strip_paths(text: str, target: str, baseline_home: str) -> str:
    """Remove the runner's absolute paths from check output before it enters the record: a
    published record must not carry the machine's directory layout (it can name a person or an
    account). The target becomes '.', the toolkit '$BASELINE_HOME', the home folder '~'."""
    pairs = [(os.path.realpath(target), "."), (os.path.abspath(target), "."),
             (os.path.realpath(baseline_home), "$BASELINE_HOME"), (os.path.abspath(baseline_home), "$BASELINE_HOME"),
             (os.path.expanduser("~"), "~")]
    # Longest first, so a toolkit inside the home folder is named as the toolkit. A path is
    # replaced only where it stands as a whole path: after the start, whitespace, a quote, a
    # bracket, '=' or ':' that is not part of '://', and before the end, '/', whitespace or
    # punctuation. /tmp/a is left alone inside /tmp/ab, and /root inside https://h.org/root.
    for path, shown in sorted({p for p in pairs if p[0] and p[0] not in ("/", "~")}, key=lambda p: -len(p[0])):
        pattern = r"(?:(?<=^)|(?<=[\s\"'`(\[=,])|(?<=(?<!:/):))" + re.escape(path) + r"(?=$|[/\s\"'`)\],:;.])"
        text = re.sub(pattern, shown, text, flags=re.M)
    return text


def run_deterministic(check, target, baseline_home, output_paths=(), timeout_default=120, context=None):
    spec = check.get("run") or {}
    command = spec.get("command")
    if not command:
        return "inconclusive", [{"type": "note", "detail": "deterministic check has no run.command"}]

    for tool in spec.get("requires", []):
        if shutil.which(tool) is None:
            return "inconclusive", [{"type": "note", "detail": f"required tool not on PATH: {tool}"}]

    timeout = spec.get("timeout_seconds", timeout_default)
    try:
        env = dict(os.environ)
        env["BASELINE_HOME"] = baseline_home   # check scripts live here
        env["BASELINE_TARGET"] = target        # the repository under assessment
        # Paths holding Baseline's own output, declared in baseline-scope.json. Source-scanning
        # checks skip them so a committed report does not become the next run's finding. The
        # list is printed in §1 of the report: an exclusion nobody can see is a hole.
        env["BASELINE_OUTPUT_PATHS"] = "\n".join(output_paths)
        # What this run is working from, for checks that read the record itself (0.10.0):
        # BASELINE_SCOPE, BASELINE_CROSSWALK, BASELINE_SUBJECT, and BASELINE_PREVIOUS_ARTIFACT
        # (empty when there is no previous record or --no-previous was given); and, from 0.11.0,
        # BASELINE_DISCOVERY, a file holding discovery's profile (empty if discovery failed).
        env.update(context or {})
        proc = subprocess.run(["bash", "-c", command], cwd=target, env=env,
                              capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "inconclusive", [{"type": "note", "detail": f"timed out after {timeout}s"}]
    except OSError as exc:
        return "inconclusive", [{"type": "note", "detail": f"could not execute: {exc}"}]

    out = redact(strip_paths((proc.stdout or "").strip(), target, baseline_home))
    err = redact(strip_paths((proc.stderr or "").strip(), target, baseline_home))
    findings = (finding_texts(out) if proc.returncode == 1 and
                (check.get("evidence") or {}).get("findings_format") == "path:line" else None)
    evidence = [{
        "type": "command-output",
        "command": command,
        "exit_code": proc.returncode,
        "stdout": out[-4000:],
        "stderr": err[-1000:],
        "redacted": True,
        "collected": now(),
    }]
    if findings is not None:
        # Every finding, from the complete output: stdout above is cut to its last 4000
        # characters, and a deviation must be judged against everything the check found.
        evidence[0]["findings"] = findings
        evidence[0]["stdout_truncated"] = len(out) > 4000
    if proc.returncode == 127:
        evidence[0]["detail"] = "check script not found"
        return "inconclusive", evidence
    if proc.returncode == 126:
        # A copy that arrived as a zip has no executable bits. Every check command invokes
        # its interpreter explicitly for this reason; if one still shells out directly, say
        # so loudly rather than returning a bare inconclusive that looks like a quiet gap.
        evidence[0]["detail"] = ("check script is not executable and was invoked directly. "
                                 "Check commands must invoke the interpreter "
                                 '(bash "$BASELINE_HOME/tools/checks/...") so a copy '
                                 "without permission bits still runs.")
        return "inconclusive", evidence
    if proc.returncode == 0:
        return "pass", evidence
    if proc.returncode == 1:
        return "fail", evidence
    if proc.returncode == 3:
        # Exit 3 used to mean not-applicable. A check cannot scope a control out: it sees
        # an absence of files, which is indistinguishable from a system it cannot read.
        # Only a justified entry in baseline-scope.json makes a control not applicable.
        evidence[0]["detail"] = ("check reported not-applicable (exit 3); a check cannot scope a "
                                 "control out, so this is recorded as inconclusive. To exclude the "
                                 "control, add a justified entry to not_applicable in baseline-scope.json")
        return "inconclusive", evidence
    return "inconclusive", evidence


# Protocol §3.7: evidence freshness. A check that rests on an evidence file declares
# evidence.freshness {path, max_age_days}. A pass rests on the file when the check's output
# names its path; then the validator dates the file and a pass on stale, future-dated or
# undatable evidence becomes inconclusive. A fail stays a fail.
#
# How a file is dated, never from its modification time (a clone sets that to now, which
# made chk-dependency-scan pass on any clone until 0.8.0):
#   - committed and unchanged: the EARLIER of the date inside it and its last commit. A date
#     inside the file that is later than the commit that wrote it cannot be honest.
#   - committed, but the commit is the boundary of a shallow clone (git clone --depth 1, the
#     default for actions/checkout): that commit date is the clone's, not the file's, so only
#     a date inside the file can date it, and the report says it was not cross-checked.
#   - uncommitted or untracked: only a date inside the file.
# Dates are compared in UTC; anything dated after today is future-dated.
DATE_KEYS = ("generated_at", "generated", "created_at", "CreatedAt", "date", "timestamp",
             "scanned_at", "descriptor/timestamp")
SARIF_DATES = ("runs/0/invocations/0/endTimeUtc", "runs/0/invocations/0/startTimeUtc")


def _json_pointer(doc, pointer):
    for part in pointer.lstrip("/").split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(doc, list) and part.isdigit() and int(part) < len(doc):
            doc = doc[int(part)]
        elif isinstance(doc, dict) and part in doc:
            doc = doc[part]
        else:
            return None
    return doc


def _parse_date(value):
    """An ISO 8601 date or time as a UTC date; a time with no offset is read as UTC."""
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip().replace("Z", "+00:00")
    try:
        d = dt.datetime.fromisoformat(v)
    except ValueError:
        try:
            return dt.date.fromisoformat(v[:10])
        except ValueError:
            return None
    if d.tzinfo is not None:
        d = d.astimezone(dt.timezone.utc)
    return d.date()


def _git(target, *args):
    try:
        r = subprocess.run(["git", "--no-replace-objects", "-C", target, *args],
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def _inside_date(path, freshness):
    try:
        doc = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError):
        return None, None
    if isinstance(doc, dict) and isinstance(doc.get("runs"), list) and doc["runs"]:
        # SARIF: every run must be dated, and the oldest run dates the file.
        dates = []
        for run in doc["runs"]:
            inv = (run.get("invocations") or [{}])[0] if isinstance(run, dict) else {}
            d = _parse_date(inv.get("endTimeUtc")) or _parse_date(inv.get("startTimeUtc")) if isinstance(inv, dict) else None
            if not d:
                dates = []
                break
            dates.append(d)
        if dates:
            return min(dates), "/runs/*/invocations/0/endTimeUtc (the oldest run)"
    pointers = [p for p in (freshness.get("date_pointers") or []) if isinstance(p, str)] \
        + ["/" + k for k in DATE_KEYS + SARIF_DATES[:0]]
    for ptr in pointers:
        d = _parse_date(_json_pointer(doc, ptr))
        if d:
            return d, ptr
    return None, None


def evidence_date(target, freshness):
    """(date, how it was dated), or (None, why it cannot be dated)."""
    rel = freshness["path"]
    inside, ptr = _inside_date(os.path.join(target, rel), freshness)
    inside_txt = f"the date at {ptr} inside {rel}" if inside else None
    # The earlier of author and committer date: a rebase or squash merge resets the committer
    # date to the day it happened, which would make an old file look new.
    commit_line = _git(target, "log", "-1", "--format=%H %aI %cI", "--", rel)
    dirty = _git(target, "status", "--porcelain", "--", rel)
    if not commit_line or dirty:
        state = "has uncommitted changes" if commit_line else "is not committed"
        if inside:
            return inside, f"{inside_txt} ({rel} {state}, so only that date can date it)"
        return None, f"{rel} {state} and holds no date, so its age cannot be established"
    sha, _, when = commit_line.partition(" ")
    when = min((d for d in (_parse_date(w) for w in when.split()) if d), default=None)
    shallow_file = _git(target, "rev-parse", "--git-path", "shallow")
    if shallow_file and not os.path.isabs(shallow_file):
        shallow_file = os.path.join(target, shallow_file)
    boundary = False
    if shallow_file and os.path.isfile(shallow_file):
        boundary = sha in open(shallow_file).read().split()
    if boundary:
        if inside:
            return inside, (f"{inside_txt}; not cross-checked against history, because this is a "
                            f"shallow clone and its oldest commit says nothing about when {rel} changed")
        return None, (f"{rel} holds no date, and this is a shallow clone, whose oldest commit says "
                      f"nothing about when the file changed; fetch full history (fetch-depth: 0) "
                      f"or put a date inside the file")
    committed = when
    if inside and inside > today():
        return inside, f"{inside_txt}, a date after the day of this run"
    if inside and committed and inside > committed:
        return committed, (f"last commit to {rel} ({committed}); the date inside it ({inside}) is "
                           f"later than the commit that wrote it, so the earlier is used")
    if inside:
        return inside, inside_txt
    return committed, f"last commit to {rel}"


def apply_freshness(check, target, status, evidence, today_date):
    ev = check.get("evidence")
    fr = ev.get("freshness") if isinstance(ev, dict) else None
    if fr is None or status != "pass":
        return status, evidence, None

    def undatable(why, path=None, limit=None):
        return ("inconclusive",
                evidence + [{"type": "note", "detail": f"evidence freshness (Protocol §3.7): {why}"}],
                {"path": path, "max_age_days": limit, "age_days": None, "dated_by": why, "stale": True})

    if not isinstance(fr, dict):
        return undatable("the check's evidence.freshness is not an object")
    rel, limit = fr.get("path"), fr.get("max_age_days")
    if (not isinstance(rel, str) or not rel or isinstance(limit, bool) or not isinstance(limit, int)
            or not 1 <= limit <= 3660 or not isinstance(fr.get("date_pointers", []), list)):
        return undatable("the check's evidence.freshness needs a path, max_age_days from 1 to 3660, "
                         "and date_pointers (if any) as a list", rel if isinstance(rel, str) else None)
    root = os.path.realpath(target)
    full = os.path.realpath(os.path.join(target, rel))
    if os.path.isabs(rel) or not full.startswith(root + os.sep):
        return undatable(f"{rel} is outside the repository under assessment", rel, limit)
    if not os.path.isfile(full):
        # The check passed without the file (chk-dependency-scan passes a system with no
        # third-party components): there is nothing to date. A check that needs the file
        # fails when it is missing.
        return status, evidence, {"path": rel, "max_age_days": limit, "age_days": None,
                                  "dated_by": "no such file; the pass did not rest on one"}
    if fr.get("when_cited"):
        stdout = " ".join(str(e.get("stdout", "")) for e in evidence if e.get("type") == "command-output")
        if f"evidence: {rel}" not in stdout:
            return status, evidence, {"path": rel, "max_age_days": limit, "age_days": None,
                                      "dated_by": "present, but the check's pass did not rest on it "
                                                  "(it printed no 'evidence: " + rel + "' line)"}
    # A link inside the repository is dated by what it points to, not by the link's commit.
    real_rel = os.path.relpath(full, root)
    date, source = evidence_date(target, dict(fr, path=real_rel))
    if real_rel != rel:
        source = f"{source} (through the link {rel})"
    if date is None:
        return undatable(source + "; a pass resting on undated evidence is recorded as inconclusive", rel, limit)
    age = (today_date - date).days
    info = {"path": rel, "max_age_days": limit, "dated_by": source,
            "evidence_date": date.isoformat(), "age_days": age}
    if age > limit or age < 0:
        why = (f"is {age} days old (limit {limit})" if age > limit
               else f"is dated {date.isoformat()}, after today")
        info["stale"] = True
        detail = (f"evidence freshness (Protocol §3.7): {rel} {why}, dated by {source}; "
                  f"a pass resting on stale or future-dated evidence is recorded as inconclusive")
        return "inconclusive", evidence + [{"type": "note", "detail": detail}], info
    return status, evidence, info


ATTESTATION_YES = ("yes", "true", "pass")
ATTESTATION_NO = ("no", "false", "fail")


def bound_digest(target, rel):
    """(SHA-256 of the bytes committed for rel, None) where the target is a git repository and rel
    is committed and unchanged; (SHA-256 of the file, None) where there is no repository; (None,
    why) otherwise. The committed bytes are hashed so a checkout's line endings do not matter."""
    path = os.path.join(target, rel)
    if not os.path.isfile(path):
        return None, "is missing"
    def git(*a):
        try:
            r = subprocess.run(["git", "-C", target, "-c", "core.fsmonitor=false", *a], capture_output=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            return None
        return r.stdout if r.returncode == 0 else None
    if git("rev-parse", "--is-inside-work-tree") is None:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest(), None
    head = git("rev-parse", f"HEAD:./{rel}")
    work = git("hash-object", "--", rel)
    if head is None:
        return None, "is not committed"
    if work is None or work.strip() != head.strip():
        return None, "has changed since its last commit"
    data = git("cat-file", "blob", head.strip().decode())
    return (hashlib.sha256(data).hexdigest(), None) if data is not None else (None, "could not be read from git")


def check_binds(check, att, target):
    """Protocol §3.11 (0.5.0): an attestation vouches for the record its attester saw. Each file the
    check binds must carry its SHA-256 in the attestation and still hash to it. Returns the rows
    (attested and current hash for each bound file) and notes for those that do not match."""
    binds = (check.get("evidence") or {}).get("binds") or []
    rows, notes = {}, []
    if not binds:
        return rows, notes
    given = att.get("binds") if isinstance(att, dict) and isinstance(att.get("binds"), dict) else {}
    for b in binds:
        want = given.get(b)
        now_sha, why = bound_digest(target, b)
        ok = (isinstance(want, str) and re.fullmatch(r"[0-9A-Fa-f]{64}", want) is not None
              and now_sha is not None and want.lower() == now_sha)
        rows[b] = {"attested": want if isinstance(want, str) else None, "current": now_sha, "matches": ok}
        if not ok:
            if now_sha is None:
                what = why
            elif want is None:
                what = "has no hash in the attestation"
            elif not (isinstance(want, str) and re.fullmatch(r"[0-9A-Fa-f]{64}", want)):
                what = "has a hash in the attestation that is not a SHA-256 (64 hexadecimal characters)"
            else:
                what = "has changed since it was attested"
            notes.append(f"{b} {what} (Protocol §3.11); the attestation does not cover it as it is now")
    extra = sorted(k for k in given if k not in binds)
    if extra:
        notes.append("binds names files the check does not bind, which are ignored: " + ", ".join(map(str, extra))[:200])
    return rows, notes


def check_artifacts(cited, target):
    """Protocol §3.12 (0.6.0): an attestation may cite evidence from the locker by id ({"artifact": "EV-001"}).
    Each cited piece must be in evidence/artifacts/manifest.json, unexpired at the run, and, unless it is held
    privately, still hash to what the manifest recorded. Returns (rows, notes); a note means the piece does not
    support the answer as it stands."""
    ids = [c.get("artifact") for c in cited if isinstance(c, dict) and c.get("artifact") is not None]
    if not ids:
        return [], []
    path = os.path.join(target, "evidence", "artifacts", "manifest.json")
    try:
        items = {x.get("id"): x for x in load_json(path).get("items", []) if isinstance(x, dict)}
    except (OSError, ValueError, AttributeError):
        items = None
    rows, notes = [], []
    for ev in ids:
        if items is None:
            rows.append({"artifact": str(ev), "state": "no-manifest"})
            notes.append(f"cites {ev}, but evidence/artifacts/manifest.json cannot be read (Protocol §3.12)")
            continue
        x = items.get(ev)
        if x is None:
            rows.append({"artifact": str(ev), "state": "unknown"})
            notes.append(f"cites {ev}, which is not in the evidence locker (Protocol §3.12)")
            continue
        row = {"artifact": ev, "kind": x.get("kind"), "shows": x.get("shows"), "added_on": x.get("added_on"),
               "expires": x.get("expires"), "recorded": x.get("sha256")}
        try:
            expired = dt.date.fromisoformat(str(x.get("expires"))) < today()
        except ValueError:
            expired = True
        if x.get("held_privately"):
            row.update({"state": "held-privately", "held_at": x["held_privately"]})
        else:
            cur, why = bound_digest(target, str(x.get("file", "")))
            row.update({"file": x.get("file"), "current": cur})
            if cur is None:
                row["state"] = "missing"
                notes.append(f"{ev} ({x.get('file')}) {why} (Protocol §3.12)")
            elif cur != str(x.get("sha256", "")).lower():
                row["state"] = "changed"
                notes.append(f"{ev} ({x.get('file')}) has changed since it was added to the locker (Protocol §3.12)")
            else:
                row["state"] = "matches"
        if expired:
            row["state"] = "expired" if row["state"] in ("matches", "held-privately") else row["state"]
            notes.append(f"{ev} stopped counting on {x.get('expires')} (Protocol §3.12)")
        rows.append(row)
    return rows, notes


def with_binds(rows):
    """The binding rows, as a fragment to merge into an evidence item, so a rejected attestation
    still shows the attested and current hashes (Protocol §3.11)."""
    return {"binds": rows} if rows else {}


def read_attestation(check, target, required=True):
    rel = check.get("attestation_path") or f"attestations/{check['id']}.json"
    path = os.path.join(target, rel)
    if not os.path.exists(path):
        if not required:
            return None, None, None, None
        return "requires-attestation", [{"type": "note", "detail": f"no attestation at {rel}"}], None, None
    try:
        att = load_json(path)
    except (OSError, json.JSONDecodeError) as exc:
        return "inconclusive", [{"type": "note", "detail": f"unreadable attestation {rel}: {exc}"}], None, None

    bind_rows, bind_notes = check_binds(check, att, target)
    answer = str(att.get("answer", "")).lower()
    attester = att.get("attested_by")
    date = att.get("attested_on")
    cited = att.get("evidence") or []
    if not attester or not date:
        return "inconclusive", [with_binds(bind_rows) | {"type": "note", "detail": f"{rel} lacks attested_by/attested_on"}], attester, date
    if not cited:
        return "inconclusive", [with_binds(bind_rows) | {"type": "note", "detail": f"{rel} cites no evidence"}], attester, date
    # Protocol §3.6: an attester shown by role must point to the non-public signatory record
    # naming the human. Until 0.8.0 this was only in prose and the validator could not tell a
    # role from a name; attester_shown_as makes it a field it can check.
    shown = att.get("attester_shown_as", "name")
    if shown not in ("name", "role"):
        return "inconclusive", [with_binds(bind_rows) | {"type": "note", "detail": (
            f"{rel}: attester_shown_as must be \"name\" or \"role\", not {shown!r}")}], attester, date
    record = att.get("signatory_record")
    if shown == "role" and not (isinstance(record, str) and len(record.strip()) >= 3):
        return "inconclusive", [with_binds(bind_rows) | {"type": "note", "detail": (
            f"{rel} shows the attester by role but gives no signatory_record (text saying where the "
            f"record naming them is kept); under Protocol §3.6 a role with no signatory record "
            f"behind it is not an attestation")}], attester, date
    # Protocol §3.9 (0.3.0): an AI agent may draft an attestation but never makes one. An
    # attestation that records its attester as anything but a human is not an attestation.
    # The field is optional, because free text cannot be read for it; where it is absent the
    # record says the kind was not stated, rather than assuming either way.
    kind = att.get("attester_kind")
    if kind is not None and kind != "human":
        return "inconclusive", [with_binds(bind_rows) | {"type": "note", "detail": (
            f"{rel} records its attester as {kind!r}; under Protocol §3.9 an AI agent may draft an "
            f"attestation but a human makes it, so this is not an attestation")}], attester, date
    notes = []
    evidence = [{"type": "attestation", "path": rel, "cites": cited, "collected": now(),
                 "attester_shown_as": shown, "attester_kind": kind or "not stated", "answer": answer}]
    if shown == "role":
        evidence[0]["signatory_record"] = record
    # What the person said the answer does not cover. It belongs beside the answer wherever the answer is shown.
    if isinstance(att.get("scope_note"), str) and att["scope_note"].strip():
        evidence[0]["scope_note"] = att["scope_note"].strip()
    # Protocol §3.8: an attestation that replaces an earlier one says what it replaced. Every
    # declared replacement is carried into the record, a malformed one included and marked.
    sup = att.get("supersedes")
    if sup is not None:
        block = {k: sup[k] for k in ("attested_on", "answer", "kept_at", "reason")
                 if isinstance(sup, dict) and sup.get(k)}
        if not (isinstance(sup, dict) and sup.get("attested_on") and sup.get("answer")):
            block["malformed"] = True
            notes.append("supersedes lacks attested_on or answer, so it does not say what was replaced")
        if block.get("kept_at"):
            kept = os.path.realpath(os.path.join(target, str(block["kept_at"])))
            block["kept_at_found"] = os.path.isfile(kept) and kept.startswith(os.path.realpath(target) + os.sep)
            if not block["kept_at_found"]:
                notes.append(f"supersedes.kept_at {block['kept_at']} is not a file in the repository")
        evidence[0]["supersedes"] = block
    oob = att.get("out_of_band")
    if isinstance(oob, dict):
        missing = [k for k in ("reason", "collected_at", "collected_from") if not oob.get(k)]
        if missing:
            notes.append("out_of_band is present but incomplete, missing " + ", ".join(missing)
                         + "; it is recorded but adds nothing a reviewer can act on")
        evidence[0]["out_of_band"] = oob
    if bind_rows:
        evidence[0]["binds"] = bind_rows
        notes.extend(bind_notes)
    art_rows, art_notes = check_artifacts(cited, target)
    if art_rows:
        evidence[0]["artifacts"] = art_rows
        notes.extend(art_notes)
    if notes:
        evidence[0]["detail"] = "; ".join(notes)
    if answer in ATTESTATION_YES:
        if bind_rows and not all(r["matches"] for r in bind_rows.values()):
            return "inconclusive", evidence, attester, date
        if art_notes:
            return "inconclusive", evidence, attester, date
        return "pass", evidence, attester, date
    if answer in ATTESTATION_NO:
        return "fail", evidence, attester, date
    if answer in ("n/a", "na", "not-applicable"):
        # Not applicable is a scoping decision with a written justification, recorded once in
        # baseline-scope.json. Accepting it here would let the same claim be made in two places
        # with different reasons, and only one of them reaches the assessor.
        evidence[0]["detail"] = ("attestation answers 'not applicable'; scoping a control out "
                                 "belongs in not_applicable in baseline-scope.json, with a "
                                 "justification. Recorded as inconclusive.")
        return "inconclusive", evidence, attester, date
    evidence[0]["detail"] = (f"answer {answer!r} is not one of "
                             f"{', '.join(ATTESTATION_YES + ATTESTATION_NO)}")
    return "inconclusive", evidence, attester, date


# ------------------------------------------------------------------- aggregation

def load_deviations(scope, today_date, formats=None):
    """Return {check_id: [deviation, ...]} with each marked active or lapsed.

    A deviation never changes what a check found. It records that a named human accepted
    the finding, for a stated reason, until a stated date."""
    out = {}
    for check_id, entries in (scope.get("deviations") or {}).items():
        rows = []
        for d in entries:
            row = dict(d)
            missing = [k for k in ("type", "justification", "declared_by", "declared_on", "expires")
                       if not d.get(k)]
            if not d.get("paths") and not d.get("matches"):
                missing.append("paths or matches")
            for field in ("paths", "matches"):
                v = d.get(field)
                if v is not None and not (isinstance(v, list) and all(isinstance(x, str) and x.strip() for x in v)):
                    missing.append(f"{field} as a list of non-empty strings")
            if isinstance(d.get("paths"), list):
                # A pattern that names no folder or file is the silencer §6.14 forbids.
                missing += [pp for pp in (path_problem(x) for x in d["paths"]) if pp]
            if isinstance(d.get("matches"), list) and (formats or {}).get(check_id) == "path:line":
                bad = [m for m in d["matches"] if not re.match(r"^.+:[0-9]+$", _norm(m))]
                if bad:
                    missing.append("matches as path:line references for this check, not "
                                   + ", ".join(f"'{m}'" for m in bad[:3]))
            row["problems"] = missing
            try:
                expires = dt.date.fromisoformat(str(d.get("expires", "")))
                row["lapsed"] = expires < today_date
                row["days_remaining"] = (expires - today_date).days
            except ValueError:
                row["problems"] = missing + ["expires is not a date"]
                row["lapsed"] = True
                row["days_remaining"] = None
            row["active"] = not row["lapsed"] and not row["problems"]
            rows.append(row)
        out[check_id] = rows
    return out


# A deviation covers only what it names. Until 0.8.1 a valid deviation for a check covered
# every finding of that check, so a new file that tripped it was reported as "deviation
# accepted" (found by an adopter). Checks whose definition declares
# evidence.findings_format "path:line" print one finding per line as "<path>:<line>: <what>";
# for them each finding is matched against the deviation's paths and path:line matches, and
# the control is an accepted deviation only when every finding is covered. Other checks
# report one result, which a deviation covers as a whole; the reviewer compares it with the
# raw output by eye (Protocol §6.14, known limitation).
FINDING = re.compile(r"^(?P<path>.+?):(?P<line>[0-9]+): (?P<what>.+)$")
GLOB_CHARS = set("*?[")


def finding_texts(stdout):
    """A path:line check's findings, from its complete output: every line but the closing
    headline. Split on newlines only: a file name may hold other line-break characters."""
    lines = [l for l in (stdout or "").split("\n") if l.strip()]
    if lines and re.match(r"^(FAIL|PASS|INCONCLUSIVE): ", lines[-1]):
        lines = lines[:-1]
    return lines


def parse_finding(text, tracked):
    """(path, line) for a finding, or (None, None). A file name may itself contain ':12: ',
    so every split point is tried and only one naming a tracked file is accepted; none, or
    more than one, leaves the finding unparsed, and nothing can cover it."""
    cands = [(text[:m.start()], int(m.group(1))) for m in re.finditer(r":([0-9]+): ", text)
             if m.start() > 0 and text[:m.start()] in tracked]
    return cands[0] if len(cands) == 1 else (None, None)


def _norm(p):
    p = str(p).strip()
    while p.startswith("./"):
        p = p[2:]
    return p


def _segments_match(pat, parts):
    if not pat:
        return not parts
    if pat[0] == "**":
        return any(_segments_match(pat[1:], parts[i:]) for i in range(len(parts) + 1))
    return bool(parts) and fnmatch.fnmatchcase(parts[0], pat[0]) and _segments_match(pat[1:], parts[1:])


def path_covers(pattern, path):
    """A file, a folder ending in '/', or a pattern in which '*' and '?' stay within one
    folder level and '**' spans levels."""
    pattern = _norm(pattern)
    parts = path.split("/")
    if pattern.endswith("/"):
        # A folder covers what is inside it, not a file of the same name.
        segs = pattern.rstrip("/").split("/")
        return _segments_match(segs + ["**"], parts) and not _segments_match(segs, parts)
    return _segments_match(pattern.split("/"), parts)


def path_problem(p):
    """Why a deviation path names nothing in particular, or None."""
    if not isinstance(p, str) or not _norm(p).strip("/"):
        return "a path that is empty or not text"
    q = _norm(p)
    if q.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", q):
        return f"a repository-relative path, not '{p}'"
    segs = [x for x in q.strip("/").split("/")]
    if any(x in ("..", ".") for x in segs):
        return f"a path without '..' or '.' segments, not '{p}'"
    if all(GLOB_CHARS & set(x) for x in segs):
        return f"a path that names a folder or file by name, not only by pattern ('{p}')"
    return None


def deviation_coverage(check, check_row, deviations, tracked=frozenset()):
    """(covered, not_covered) for a failing check, by its active deviations."""
    active = [d for d in deviations if d.get("active")]
    if not active:
        return [], ["(no active deviation)"]
    if check_row.get("evidenced_by_attestation") or check_row["kind"] != "deterministic":
        return ["(the attested answer)"], []
    if (check.get("evidence") or {}).get("findings_format") != "path:line":
        return ["(the check's result as a whole; compare the deviation with the raw output in §6.1)"], []
    findings = next((e.get("findings") for e in check_row["evidence"]
                     if e.get("type") == "command-output"), None)
    if not findings:
        return [], ["(the check failed without listing findings)"]
    covered, uncovered = [], []
    for text in findings:
        path, line = parse_finding(text, tracked)
        ok = path is not None and any(
            any(path_covers(p, path) for p in d.get("paths") or []) or
            any(_norm(m) == f"{path}:{line}" for m in d.get("matches") or [])
            for d in active)
        (covered if ok else uncovered).append(text)
    return covered, uncovered


def control_status(ids, status_by_check):
    """Return (status, detail) for one control from its checks' statuses."""
    if not ids:
        return "not-evidenced", "no-check-defined"

    statuses = [status_by_check[c] for c in ids]

    mapped = []
    for s in statuses:
        if s == "pass":
            mapped.append("pass")
        elif s == "fail":
            mapped.append("fail")
        elif s == "requires-attestation":
            mapped.append("awaiting")
        else:
            mapped.append("undetermined")

    if all(m == "pass" for m in mapped):
        return "pass", "satisfied"
    if "fail" in mapped:
        return ("partial", "partial") if "pass" in mapped else ("fail", "exception")
    if "undetermined" in mapped:
        return "inconclusive", "undetermined"
    return "not-evidenced", "awaiting-attestation"


DETAIL_SEVERITY = ["exception", "partial", "deviation-accepted", "undetermined",
                   "awaiting-attestation", "no-check-defined", "not-applicable", "satisfied"]


def worst_detail(details):
    for d in DETAIL_SEVERITY:
        if d in details:
            return d
    return "no-check-defined"


# ------------------------------------------------------------------------- main


def requirement_decided(std: str, ref: str, aliases: dict, decided_ids: dict) -> str:
    """The requirement applicability decides for a crosswalk reference. A HIPAA standard named by its
    paragraph resolves through the catalog's aliases. An SP 800-53 enhancement that applicability
    decides in its own right (it is counted, and may have its own rule, as AC-18(3) does) is its own
    requirement; one it does not decide (outside the moderate baseline) follows its base control."""
    ref = aliases.get(std, {}).get(ref, ref)
    if std == "nist_800_53_r5" and "(" in ref and ref not in decided_ids.get(std, set()):
        return ref.split("(")[0]
    return ref

def main():
    ap = argparse.ArgumentParser(description="Baseline reference validator")
    ap.add_argument("--target", default=".", help="repository to assess")
    ap.add_argument("--crosswalk", default=None)
    ap.add_argument("--checks", default=None)
    ap.add_argument("--out", default="artifact.json")
    ap.add_argument("--report", default="report.md")
    ap.add_argument("--subject", default=None)
    ap.add_argument("--boundary", default="", help="one line stating what is in scope")
    ap.add_argument("--scope", default=None, help="path to baseline-scope.json (default: <target>/baseline-scope.json)")
    ap.add_argument("--executor", choices=["self-hosted", "independent"], default="self-hosted")
    ap.add_argument("--executor-id", default="")
    ap.add_argument("--period-start", default="", help="start of the coverage period, if this run closes one")
    ap.add_argument("--oscal-dir", default="", help="also emit OSCAL 1.2.x SSP, assessment-plan and assessment-results here")
    ap.add_argument("--auditor-output", action="append", default=[], choices=["iso_27001", "iso_9001", "iso_42001", "soc2", "hipaa", "nist_800_53", "nist_800_171",
                             "nist_ai_rmf"],
                    help="also write what an auditor of STANDARD expects, as Markdown and a workbook: iso_27001 "
                         "or iso_42001 (Statement of Applicability, risk treatment plan, clauses 4 to 10) or "
                         "iso_9001 (evidence map and gap report, clause by clause), soc2 (SOC 2 controls matrix) or "
                         "hipaa (HIPAA safeguard matrix), nist_800_53 or nist_800_171 (system security plan summary and "
                         "POA&M) or nist_ai_rmf (AI RMF profile); "
                         "repeatable")
    ap.add_argument("--management-register", default="",
                    help="the management-system register (default: <target>/evidence/management-system.json)")
    ap.add_argument("--auditor-dir", default="", help="where auditor outputs go (default: beside the report)")
    ap.add_argument("--fail-on", choices=["fail", "any", "never"], default="fail")
    ap.add_argument("--previous", default=None,
                    help="the previous artifact for this subject, so a finding still open keeps the "
                         "date it was first opened (default: --out, if it exists and names the same subject)")
    ap.add_argument("--no-previous", action="store_true",
                    help="open every finding today, ignoring any previous artifact")
    args = ap.parse_args()

    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    if here not in sys.path:
        sys.path.insert(0, here)
    crosswalk = load_json(args.crosswalk or os.path.join(root, "catalog", "crosswalk.json"))
    checks_dir = args.checks or os.path.join(root, "checks")
    target = os.path.abspath(args.target)

    scope_path = args.scope or os.path.join(target, "baseline-scope.json")
    scope = {}
    if os.path.exists(scope_path):
        try:
            scope = load_json(scope_path)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"warning: ignoring unreadable {scope_path}: {exc}", file=sys.stderr)
    excluded = scope.get("not_applicable") or {}
    implementation = scope.get("implementation") or {}
    output_paths = scope.get("output_paths") or []

    checks = [load_json(p) for p in sorted(glob.glob(os.path.join(checks_dir, "chk-*.json")))]
    by_id = {c["id"]: c for c in checks}
    deviations = load_deviations(scope, today(), {c["id"]: (c.get("evidence") or {}).get("findings_format")
                                                   for c in checks})
    tracked = set()
    try:
        # The secret checks print paths from the top of the repository, whatever folder is
        # the target, so the tracked list is taken from there too.
        top = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=target,
                             capture_output=True, text=True, timeout=60).stdout.strip()
        if top:
            tracked = set(subprocess.run(["git", "-c", "core.quotePath=false", "ls-files", "-z"], cwd=top,
                                         capture_output=True, text=True, timeout=60).stdout.split("\0")) - {""}
    except (OSError, subprocess.SubprocessError):
        pass
    for rows in deviations.values():
        for d in rows:
            if isinstance(d.get("paths"), list) and tracked:
                d["unmatched_paths"] = [p for p in d["paths"] if isinstance(p, str)
                                        and not any(path_covers(p, t) for t in tracked)]

    # The previous record, resolved here as well as below, because a check (chk-assessment-current)
    # reads it: whether the system was assessed before, and whether its open findings are tracked.
    candidate = None if args.no_previous else (args.previous or args.out)
    check_context = {
        # The path this run was told to use, even if it does not exist: a check must not fall back
        # to some other scope file when --scope was mistyped.
        "BASELINE_SCOPE": os.path.abspath(scope_path),
        "BASELINE_CROSSWALK": os.path.abspath(args.crosswalk or os.path.join(root, "catalog", "crosswalk.json")),
        "BASELINE_SUBJECT": resolve_subject(args.subject, scope, target),
        "BASELINE_PREVIOUS_ARTIFACT": os.path.abspath(candidate) if candidate and os.path.isfile(candidate) else "",
    }

    # Discovery runs before the checks, so a check can use what it found (chk-ai-inventory-present
    # reads whether AI agents work on the system). Its profile is handed over as a file.
    _profile, _profile_error, _profile_file = None, None, ""
    try:
        import applicability as _applicability
        _cat = _applicability.load_catalogs(root)
        _problems = _applicability.check_catalogs(_cat)
        if _problems:
            raise ValueError("the toolkit's applicability catalogs are incomplete: " + "; ".join(_problems[:3]))
        _profile = _applicability.discover.discover(target, scope, _cat["discovery"], toolkit_root=root)
        import tempfile as _tempfile
        import atexit as _atexit
        import signal as _signal
        _fd, _profile_file = _tempfile.mkstemp(prefix="baseline-discovery-", suffix=".json")

        def _drop_profile(path=_profile_file):
            try:
                os.unlink(path)
            except OSError:
                pass
        # Removed however the run ends: normally, on an exception or Ctrl-C (atexit), or on
        # SIGTERM (turned into a normal exit so atexit runs).
        _atexit.register(_drop_profile)
        for _sig, _code in (("SIGTERM", 143), ("SIGHUP", 129)):
            try:
                _signal.signal(getattr(_signal, _sig), lambda *_a, _c=_code: sys.exit(_c))
            except (ValueError, OSError, AttributeError):
                pass
        with os.fdopen(_fd, "w", encoding="utf-8") as _fh:
            json.dump(_profile, _fh)
    except Exception as exc:  # recorded below, never hidden
        _profile_error = f"{type(exc).__name__}: {exc}"
    check_context["BASELINE_DISCOVERY"] = _profile_file

    started = now()
    results, evidence_index = [], []
    ev_seq = 0

    for check in checks:
        fallback = False
        out_of_band = None
        freshness = None
        if check["kind"] == "deterministic":
            status, evidence = run_deterministic(check, target, root, output_paths, context=check_context)
            status, evidence, freshness = apply_freshness(check, target, status, evidence, today())
            attester = date = None
            if status == "inconclusive" and not (freshness or {}).get("stale"):
                # A test that cannot run leaves the question open, not answered. Where the
                # organization has signed an answer anyway, record it — as Examine/Interview,
                # plainly marked, never as a test result.
                a_status, a_evidence, a_attester, a_date = read_attestation(
                    check, target, required=False)
                if a_status in ("pass", "fail"):
                    fallback = True
                    evidence = evidence + a_evidence
                    status, attester, date = a_status, a_attester, a_date
                    out_of_band = next((e.get("out_of_band") for e in a_evidence
                                        if e.get("out_of_band")), None)
        else:
            status, evidence, attester, date = read_attestation(check, target)

        ev_ids = []
        for item in evidence:
            ev_seq += 1
            ev_id = f"E-{ev_seq:03d}"
            ev_ids.append(ev_id)
            if item.get("type") == "command-output":
                content = f"$ {item['command']}\nexit {item['exit_code']}\n{item.get('stdout','')}\n{item.get('stderr','')}"
                source = item["command"]
            elif item.get("type") == "attestation":
                content = json.dumps(item.get("cites", []), sort_keys=True)
                if item.get("scope_note"):   # the limits are part of what was said, so the hash covers them too
                    content += "\n" + item["scope_note"]
                source = item.get("path", "")
            else:
                content = item.get("detail", "")
                source = "validator"
            item["id"] = ev_id
            evidence_index.append({
                "id": ev_id,
                "type": item.get("type"),
                "source": source,
                "collected": item.get("collected", now()),
                "sha256": sha256(content),
                "bytes": len(content.encode("utf-8", "replace")),
                "supports_check": check["id"],
                "supports_controls": check["controls"],
                "retention_days": (check.get("evidence") or {}).get("retention_days", 400),
            })

        dev_rows = deviations.get(check["id"], [])
        row = {"id": check["id"], "kind": check["kind"], "status": status,
               "deviations": dev_rows,
               "title": check["title"], "controls": check["controls"],
               "severity": check.get("severity", "moderate"),
               "method": (("Examine (test performed elsewhere)" if out_of_band
                           else "Examine / Interview (test not executable)") if fallback
                          else METHOD[check["kind"]]),
               "evidenced_by_attestation": fallback,
               "out_of_band": out_of_band,
               "objective": check.get("question") or (check.get("evidence") or {}).get("expect", ""),
               "evidence": evidence, "evidence_ids": ev_ids}
        if freshness:
            row["evidence_freshness"] = freshness
        att_ev = next((e for e in evidence if e.get("type") == "attestation"), None)
        if att_ev:
            ans = att_ev.get("answer", "")
            row["attested_answer"] = ("yes" if ans in ATTESTATION_YES else "no" if ans in ATTESTATION_NO
                                      else ans or None)
        if att_ev and att_ev.get("supersedes"):
            row["supersedes"] = att_ev["supersedes"]
        elif not att_ev and check["kind"] == "deterministic":
            # An attestation kept as a fallback for a test that ran is not used for the result,
            # but a replacement it declares is still listed (Protocol §3.8).
            _, unused_ev, _, _ = read_attestation(check, target, required=False)
            unused = next((e for e in (unused_ev or []) if e.get("type") == "attestation"), None)
            if unused and unused.get("supersedes"):
                row["supersedes"] = dict(unused["supersedes"], attestation_used=False,
                                         current_answer=("yes" if unused.get("answer") in ATTESTATION_YES
                                                         else "no" if unused.get("answer") in ATTESTATION_NO
                                                         else unused.get("answer")))
        if att_ev and att_ev.get("attester_shown_as") == "role":
            row["attester_shown_as"] = "role"
            row["signatory_record"] = att_ev.get("signatory_record")
        if attester:
            row["attested_by"] = attester
        if date:
            row["attested_on"] = date
        results.append(row)
        print(f"  {status:<22} {check['id']}", file=sys.stderr)

    finished = now()
    status_by_check = {r["id"]: r["status"] for r in results}
    ev_by_check = {r["id"]: r["evidence_ids"] for r in results}
    method_by_check = {r["id"]: r["method"] for r in results}

    roles_by_id = {r["id"]: r for r in (scope.get("roles") or []) if r.get("id")}

    def owner_of(control_id):
        """The role the organization named for this control, resolved to a person or party."""
        role_id = (implementation.get(control_id) or {}).get("responsible_role") or ""
        if not role_id:
            return "unassigned", "", ""
        role = roles_by_id.get(role_id, {})
        label = role.get("title") or role_id
        party = role.get("party") or ""
        return (f"{label} ({party})" if party else label), role_id, party

    # ---- what each failing check's deviations cover
    coverage_by_check = {}
    for r in results:
        if r["status"] == "fail" and any(d.get("active") for d in deviations.get(r["id"], [])):
            cov, unc = deviation_coverage(by_id[r["id"]], r, deviations[r["id"]], tracked)
            coverage_by_check[r["id"]] = (cov, unc)
            r["deviation_coverage"] = {"covered": cov, "not_covered": unc}

    # ---- controls
    controls_out = []
    for control in crosswalk["controls"]:
        ids = [cid for cid in control.get("checks", []) if cid in by_id]
        if control["id"] in excluded:
            status, detail = "not-evidenced", "not-applicable"
        else:
            status, detail = control_status(ids, status_by_check)
            # A deviation does not change the check's result; it records that a human
            # accepted it. The control stays an exception, flagged as deviated.
            if detail in ("exception", "partial"):
                failing = [c for c in ids if status_by_check[c] == "fail"]
                covered = [c for c in failing if coverage_by_check.get(c) and not coverage_by_check[c][1]
                           and coverage_by_check[c][0]]
                if failing and len(covered) == len(failing):
                    detail = "deviation-accepted"
        controls_out.append({
            "id": control["id"],
            "title": control["title"],
            "intent": control.get("intent", ""),
            "status": status,
            "status_detail": detail,
            "verifiability": control.get("verifiability", ""),
            "checks": ids,
            "methods": sorted({method_by_check[c] for c in ids}) if ids else [],
            "evidence_ids": [e for c in ids for e in ev_by_check[c]],
            "justification": excluded.get(control["id"], ""),
            "implementation": implementation.get(control["id"], {}),
            "maps": control["maps"],
        })
    by_control = {c["id"]: c for c in controls_out}

    # ---- per-standard pivot: each framework's own reference numbers
    standards = {}
    for control in controls_out:
        for std, refs in control["maps"].items():
            bucket = standards.setdefault(std, {"controls_touched": 0, "pass": 0, "fail": 0,
                                                "partial": 0, "inconclusive": 0, "not_evidenced": 0,
                                                "references": {}})
            bucket["controls_touched"] += 1
            bucket[control["status"].replace("-", "_")] += 1
            for ref in refs:
                entry = bucket["references"].setdefault(ref, {"baseline_controls": [], "details": [],
                                                              "evidence_ids": []})
                entry["baseline_controls"].append(control["id"])
                entry["details"].append(control["status_detail"])
                entry["evidence_ids"].extend(control["evidence_ids"])
    for std, bucket in standards.items():
        for ref, entry in bucket["references"].items():
            entry["status_detail"] = worst_detail(entry["details"])
            entry["status"] = DETAIL_LABEL[entry["status_detail"]]
            entry.pop("details")
            entry["evidence_ids"] = sorted(set(entry["evidence_ids"]))

    # ---- exceptions register
    # A finding that was already open in the previous artifact for this subject keeps the date
    # it was first opened, so its remediation clock does not restart each time the record is
    # regenerated (until 0.8.0 every regeneration moved every due date forward).
    first_opened = {}
    prev_doc = None
    previous_used = {"path": None, "note": "none: every finding opened today"}
    prev_path = None if args.no_previous else (args.previous or args.out)
    if args.no_previous:
        previous_used["note"] = "--no-previous: every finding opened today, any earlier dates discarded"
    if prev_path and os.path.isfile(prev_path):
        try:
            raw_prev = open(prev_path, encoding="utf-8").read()
            prev = json.loads(raw_prev)
            prev_doc = prev
            subject_name = args.subject or scope.get("subject") or os.path.basename(target)
            prev_finished = _parse_date(((prev.get("run") or {}).get("finished")) or "")
            if (prev.get("subject") or {}).get("name") != subject_name:
                previous_used = {"path": shown_path(prev_path, target), "note": "for another subject; not used"}
                prev_doc = None
            else:
                previous_used = {"path": shown_path(prev_path, target), "sha256": hashlib.sha256(raw_prev.encode("utf-8")).hexdigest(),
                                 "run_finished": (prev.get("run") or {}).get("finished"), "note": "used"}
                rejected = []
                for f in prev.get("findings") or []:
                    if not isinstance(f, dict) or f.get("state") != "open":
                        continue
                    if not isinstance(f.get("control"), str) or not isinstance(f.get("opened"), str):
                        continue
                    try:
                        o = dt.date.fromisoformat(f["opened"])
                    except ValueError:
                        rejected.append(f"{f['control']} ({f['opened']!r})"); continue
                    # A first-opened date after today, or after the previous run finished, is
                    # impossible; it is ignored rather than allowed to postpone a deadline.
                    if o > today() or (prev_finished and o > prev_finished):
                        rejected.append(f"{f['control']} ({f['opened']})"); continue
                    first_opened[f["control"]] = o
                if rejected:
                    previous_used["rejected_dates"] = rejected
        except (OSError, ValueError, AttributeError, TypeError) as exc:
            first_opened = {}
            previous_used = {"path": shown_path(prev_path, target), "note": f"not read ({exc}); every finding opened today"}
    elif args.previous:
        previous_used = {"path": shown_path(args.previous, target), "note": "not found; every finding opened today"}
    findings, f_seq = [], 0
    for control in controls_out:
        if control["status_detail"] not in ("exception", "partial", "deviation-accepted"):
            continue
        f_seq += 1
        sev = "moderate"
        for cid in control["checks"]:
            if status_by_check[cid] == "fail":
                s = by_id[cid].get("severity", "moderate")
                if REMEDIATION_DAYS[s] < REMEDIATION_DAYS[sev]:
                    sev = s
        failed = [c for c in control["checks"] if status_by_check[c] == "fail"]
        owner, owner_role, owner_party = owner_of(control["id"])
        findings.append({
            "id": f"F-{f_seq:03d}",
            "control": control["id"],
            "control_title": control["title"],
            "severity": sev,
            "condition": "; ".join(by_id[c]["title"] for c in failed) or control["title"],
            "failed_checks": failed,
            "evidence_ids": sorted({e for c in failed for e in ev_by_check[c]}),
            "affects": {std: refs for std, refs in control["maps"].items()},
            "owner": owner,
            "owner_role": owner_role,
            "owner_party": owner_party,
            "opened": str(first_opened.get(control["id"], today())),
            "due": str(first_opened.get(control["id"], today()) + dt.timedelta(days=REMEDIATION_DAYS[sev])),
            "state": "open",
            "deviation": ([dict(d, check=c) for c in control["checks"] for d in deviations.get(c, []) if d["active"]]
                          if control["status_detail"] == "deviation-accepted" else []),
        })

    # ---- what applies to this system (Protocol 0.4.0 section 3.10)
    # Discovery reads the target; applicability says which framework requirements its facts bring
    # in. A failure here is recorded in the artifact and does not stop the run, but it is never
    # silent: the report and the console say what went wrong.
    try:
        if _profile_error:
            raise RuntimeError(_profile_error)
        applicability_out = _applicability.decide(
            _profile, _cat, scope,
            control_status={c["id"]: c["status_detail"] for c in controls_out},
            declared_na=excluded, previous=prev_doc)
    except Exception as exc:  # recorded, never hidden
        applicability_out = {"protocol_section": "3.10", "error": f"{type(exc).__name__}: {exc}",
                             "conformance": "this record does not conform to Protocol section 3.10"}
        print(f"  applicability NOT worked out: {exc}", file=sys.stderr)
    if _profile_file:
        try:
            os.unlink(_profile_file)
        except OSError:
            pass

    # A framework requirement applicability rules out is not applicable to this system, whatever
    # the result of the Baseline controls that map it: say so in the per-standard results, and keep
    # it out of what a finding affects, so a criterion outside the system's scope never reads as an
    # exception. (An enhancement such as IA-2(1) follows its base control's decision.)
    ruled_out = {std: {d["id"]: d.get("why", "") for d in f.get("detail", []) if d.get("state") == "not-applicable"}
                 for std, f in (applicability_out.get("frameworks") or {}).items()}
    decided_ids = {std: {d["id"] for d in f.get("detail", [])} for std, f in (applicability_out.get("frameworks") or {}).items()}
    try:
        _aliases = {std: spec.get("aliases") or {} for std, spec in _cat["requirements"]["frameworks"].items()}
    except Exception:  # noqa: BLE001 - no catalog, no aliases: nothing is ruled out through one
        _aliases = {}

    def _requirement(std, ref):
        return requirement_decided(std, ref, _aliases, decided_ids)

    def _ruled_out(std, ref):
        return _requirement(std, ref) in ruled_out.get(std, {})

    for std, bucket in standards.items():
        for ref, entry in bucket["references"].items():
            if _ruled_out(std, ref):
                entry["status_detail"] = "not-applicable"
                entry["status"] = DETAIL_LABEL["not-applicable"]
                entry["not_applicable_because"] = ruled_out[std][_requirement(std, ref)]
    for f in findings:
        gone = {std: [r for r in refs if _ruled_out(std, r)] for std, refs in f["affects"].items()}
        f["affects"] = {std: [r for r in refs if not _ruled_out(std, r)] for std, refs in f["affects"].items()}
        f["affects"] = {std: refs for std, refs in f["affects"].items() if refs}
        gone = {std: refs for std, refs in gone.items() if refs}
        if gone:
            f["affects_ruled_out"] = gone

    artifact = {
        "baseline": {
            "protocol_version": crosswalk.get("protocol_version", "0.1.0"),
            "crosswalk_version": crosswalk.get("crosswalk_version", "0.1.0"),
            "crosswalk_status": crosswalk.get("status", "seed"),
            "tier": "certified" if args.executor == "independent" else "attested",
            "oscal_target": OSCAL_TARGET,
        },
        "subject": {
            "name": args.subject or scope.get("subject") or os.path.basename(target),
            "repository": git_remote(target),
            "commit": git_commit(target),
            "boundary": args.boundary or scope.get("boundary", ""),
            "output_paths": output_paths,
            "components": scope.get("components", []),
            "roles": scope.get("roles", []),
            "system": scope.get("system", {}),
        },
        "run": {
            "started": started,
            "finished": finished,
            "period_start": args.period_start,
            "coverage": "period" if args.period_start else "point-in-time",
            "previous_artifact": previous_used,
            "executor": {"type": args.executor, "identifier": args.executor_id},
            "validator_version": VALIDATOR_VERSION,
        },
        "assessor": {
            "reviewed_by": "", "role": "", "credential": "", "reviewed_on": "",
            "independence": ("Execution and reporting were controlled by a party other than the "
                             "assessed organization." if args.executor == "independent" else
                             "Execution and reporting were controlled by the assessed organization. "
                             "This record supports the Attested tier only and carries no independence claim."),
        },
        "checks": results,
        "controls": controls_out,
        "deviations": {k: v for k, v in deviations.items() if v},
        "standards": standards,
        "applicability": applicability_out,
        "findings": findings,
        "evidence_index": evidence_index,
        "caveat": ("Per-standard results describe control coverage evidenced by this run. They are "
                   "not a statement of compliance with any standard, and the crosswalk they rest on "
                   "is marked '%s'." % crosswalk.get("status", "seed")),
    }

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(artifact, fh, indent=2)
        fh.write("\n")
    with open(args.report, "w", encoding="utf-8") as fh:
        fh.write(render_report(artifact))

    if args.oscal_dir:
        import oscal_export
        names, problems = oscal_export.export(artifact, scope, by_id, args.oscal_dir)
        artifact["oscal_package"] = {"oscal_version": oscal_export.OSCAL_VERSION,
                                     "directory": args.oscal_dir, "documents": names,
                                     "structural_problems": problems}
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(artifact, fh, indent=2); fh.write("\n")
        with open(args.report, "w", encoding="utf-8") as fh:
            fh.write(render_report(artifact))
        for prob in problems:
            print(f"  OSCAL structural problem: {prob}", file=sys.stderr)
        print(f"OSCAL written to {args.oscal_dir}/: " + ", ".join(names)
              + (f"  ({len(problems)} structural problem(s))" if problems else "  (structural check clean)"),
              file=sys.stderr)

    if args.auditor_output:
        import auditor_outputs
        out_dir = args.auditor_dir or os.path.dirname(args.report) or "."
        written = []
        for standard in dict.fromkeys(args.auditor_output):
            try:
                register = args.management_register or os.path.join(target, "evidence", "management-system.json")
                written.append({"standard": standard, "directory": out_dir,
                                "documents": auditor_outputs.write(artifact, standard, out_dir, register, target)})
            except Exception as exc:  # recorded, never hidden; one standard's failure does not stop another's
                print(f"  auditor output for {standard} NOT written: {type(exc).__name__}: {exc}", file=sys.stderr)
                written.append({"standard": standard, "directory": out_dir, "documents": [],
                                "error": str(exc)})
        artifact["auditor_outputs"] = written
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(artifact, fh, indent=2); fh.write("\n")
        with open(args.report, "w", encoding="utf-8") as fh:
            fh.write(render_report(artifact))
        for w in written:
            if w["documents"]:
                print(f"{w['standard']} auditor output written to {out_dir}/: " + ", ".join(w["documents"]),
                      file=sys.stderr)

    deviated_n = sum(1 for c in controls_out if c["status_detail"] == "deviation-accepted")
    failed_n = sum(1 for c in controls_out
                   if c["status"] in ("fail", "partial") and c["status_detail"] != "deviation-accepted")
    unclear = sum(1 for c in controls_out if c["status_detail"] in
                  ("undetermined", "awaiting-attestation", "no-check-defined"))
    lapsed = [(c, d) for c, rows in deviations.items() for d in rows if d["lapsed"]]
    invalid = [(c, d) for c, rows in deviations.items() for d in rows if d["problems"]]
    for check_id, d in lapsed:
        print(f"  deviation LAPSED for {check_id} (expired {d.get('expires')}) — not applied",
              file=sys.stderr)
    for check_id, d in invalid:
        print(f"  deviation INVALID for {check_id}: missing {', '.join(d['problems'])} — not applied",
              file=sys.stderr)
    if "frameworks" in applicability_out:
        _a = applicability_out["frameworks"]
        print(f"  applies to this system: {sum(f['applicable'] for f in _a.values())} requirement(s), "
              f"{sum(f['checked'] for f in _a.values())} checked, {sum(f['no_check_yet'] for f in _a.values())} "
              f"with no check yet; {len(applicability_out['questions'])} question(s) for a person, "
              f"{len(applicability_out['conflicts'])} scoping claim(s) to look at again", file=sys.stderr)
    print(f"\n{len(controls_out)} controls: {failed_n} exception(s), {deviated_n} deviated, "
          f"{unclear} not tested, {len(findings)} finding(s). "
          f"Artifact: {args.out}  Report: {args.report}", file=sys.stderr)

    if "error" in applicability_out:
        print("  this record does not conform to Protocol §3.10: applicability was not worked out", file=sys.stderr)
        if args.fail_on != "never":
            return 1
    if args.fail_on == "never":
        return 0
    if args.fail_on == "any":
        return 1 if (failed_n or unclear or deviated_n) else 0
    return 1 if failed_n else 0


def git_remote(target):
    try:
        out = subprocess.run(["git", "-C", target, "remote", "get-url", "origin"],
                             capture_output=True, text=True, timeout=10)
        return out.stdout.strip() if out.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def git_commit(target):
    try:
        out = subprocess.run(["git", "-C", target, "rev-parse", "HEAD"],
                             capture_output=True, text=True, timeout=10)
        return out.stdout.strip() if out.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


# ------------------------------------------------------------------- rendering

SHORT_NAME = {"nist_800_53_r5": "800-53", "nist_800_171_r3": "800-171", "iso_27001_2022": "ISO 27001",
              "soc2_tsc": "SOC 2", "hipaa_security_rule": "HIPAA", "iso_42001": "ISO 42001", "nist_ai_rmf": "AI RMF"}


def _md(text) -> str:
    """Text from a scope file or a target, safe in a Markdown table cell or list item: no new
    lines, no HTML, and every character Markdown gives a meaning (pipes, emphasis, links,
    images, code spans, headings) escaped, backslash first, so the text reads as written."""
    t = re.sub(r"[\x00-\x1f\x7f]+", " ", str(text))
    t = t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`*_\[\]()!|#~])", r"\\\1", t)


def _code(text) -> str:
    """A path or name from the target as a code span that cannot be broken out of. A backtick
    cannot appear inside a span, so one is shown as U+02CB."""
    t = re.sub(r"[\x00-\x1f\x7f]+", "?", str(text)).replace("`", "\u02cb").replace("|", "\\|")
    return f"`{t}`"


def _word(v) -> str:
    if v is True:
        return "yes"
    if v is False:
        return "no"
    if v is None:
        return "not known yet"
    return _md(v)


def _cite(ev: dict) -> str:
    if "commit" in ev:
        return f"commit {_code(ev['commit'])} ({_md(ev.get('field', 'author'))})"
    if "scope" in ev:
        return f"scope file {_code(ev['scope'])}"
    where = _code(ev.get("path", "")) + (f" line {int(ev['line'])}" if isinstance(ev.get("line"), int) else "")
    if ev.get("package"):
        where += f" (package {_code(ev['package'])})"
    return where


def _ref(r: str) -> str:
    fw, _, rid = r.partition(" ")
    return f"{SHORT_NAME.get(fw, fw)} {_md(rid)}"


def render_applicability(ap) -> list[str]:
    """Section 4a: what discovery found and which requirements apply (Protocol 0.4.0 section 3.10)."""
    L = ["## 4a. What applies to this system\n"]
    if not isinstance(ap, dict):
        L.append("This record was made by a validator that does not work out applicability.\n")
        return L
    if ap.get("error"):
        L.append(f"**Applicability was not worked out:** {_md(ap['error'])}. This record does not conform to "
                 f"Protocol §3.10, and nothing in this section can be relied on; fix the toolkit and run again.\n")
        return L
    fws = ap["frameworks"]
    L.append("Before reporting results, Baseline reads the system to see what is in use, and from that works out "
             "which requirements in each framework apply to it (Protocol §3.10). A requirement is *checked* when it "
             "applies and a Baseline control tests it; *scoped out* when it applies but every control that would "
             "test it is declared not applicable; *no check yet* when it applies and no control tests it yet; *not "
             "applicable* when a rule shows it cannot apply, with the reason below; and *waiting on a question* when "
             "it turns on something only a person can say. For SP 800-53 the requirements decided are the moderate "
             "baseline's controls and their enhancements; for every framework, those `catalog/requirements.json` "
             "counts, SOC 2's optional categories included. Discovery reads the repository only: what it cannot see there, such as resources "
             "made by hand in a cloud console, it asks about or misses, so check §4a.1.\n")
    L.append("| Framework | Applies to this system | Checked | Scoped out | No check yet | Not applicable | Waiting on a question |")
    L.append("|---|---|---|---|---|---|---|")
    word = {True: "yes", False: "no", None: "not known yet"}
    for fw, f in fws.items():
        applies = "reported for every system" if (f.get("reference") and f["applies"] is True) else word[f["applies"]]
        L.append(f"| {_md(f['name'])} | {applies} | {f['checked']} | {f.get('scoped_out', 0)} | {f['no_check_yet']} "
                 f"| {f['not_applicable']} | {f['question']} |")
    L.append("")
    notes = [(f["name"], f.get("why") or f.get("note")) for f in fws.values() if f.get("why") or f.get("note")]
    for name, n in notes:
        L.append(f"- *{_md(name)}:* {_md(n)}")
    if notes:
        L.append("")

    prof = ap["profile"]
    L.append("### 4a.1 What discovery found\n")
    src = {"git": "the files git tracks, as they are in the working copy",
           "walk": "every file in the folder"}.get(prof.get("file_source"), _md(prof.get("file_source")))
    para = f"Discovery {_md(prof.get('discovery_version'))} read {prof.get('files_examined', 0)} files: {src}."
    if prof.get("file_note"):
        para += f" Note: {_md(prof['file_note'])}."
    if prof.get("history_note"):
        para += f" **Note: {_md(prof['history_note'])}.**"
    skipped = prof.get("skipped") or {}
    label = {"toolkit_copy": "copies of Baseline's own discovery files", "symlink": "symbolic links",
             "submodule": "submodules", "large": "files over 2 MB", "binary": "binary files",
             "outside": "paths outside the target", "unreadable": "unreadable files", "odd_name": "odd file names",
             "excluded": "files excluded by the scope file", "over_limit": "files past the limit",
             "manifest_unread": "manifests that could not be parsed", "toml_unread": "TOML manifests (needs Python 3.11)",
             "generated_folder": "build, dist and similar generated folders",
             "vendored": "vendored third-party folders or files (vendor/, node_modules/, third_party/; "
                         "a scope file can name its own in discovery_include)"}
    if isinstance(skipped, dict) and skipped:
        para += " Skipped: " + ", ".join(f"{n} {label.get(k, _md(str(k).replace('_', ' ')))}"
                                         for k, n in sorted(skipped.items(), key=lambda kv: str(kv[0]))) + "."
    if prof.get("excluded_paths"):
        para += " Excluded by the scope file: " + ", ".join(_code(x) for x in prof["excluded_paths"]) + "."
    if prof.get("included_paths"):
        para += (" Read although vendored, as the scope file asks: "
                 + ", ".join(_code(x) for x in prof["included_paths"]) + ".")
    if not prof.get("files_examined"):
        para += " **No files were read, so nothing below was found in the system itself.**"
    L.append(para + "\n")
    L.append("| Fact | Value | How it is known | Where |")
    L.append("|---|---|---|---|")
    how = {"detected": "found in the system", "answered": "answered in the scope file", "derived": "follows from other facts",
           "unknown": "not known"}
    asked = {q["fact"] for q in ap.get("questions") or []}
    waited = {x for f in fws.values() for d in f["detail"] for x in (d.get("waiting_on") or [])}
    for fid, r in prof["facts"].items():
        where = ""
        if r.get("evidence"):
            where = "; ".join(_cite(e) for e in r["evidence"][:2])
            if r.get("evidence_count", 0) > 2:
                where += f"; and {r['evidence_count'] - 2} more"
        if r.get("answer"):
            where = _md(r["answer"]["reason"]) + (f" ({_md(r['answer']['answered_by'])})" if r["answer"].get("answered_by") else "") \
                + (f". Found: {where}" if where else "")
        elif r.get("note"):
            where = _md(r["note"])
        h = how.get(r["source"], _md(r["source"]))
        if r["value"] is None:
            if fid in asked:
                h += ": a question below"
            elif fid in waited:
                h += ": asked once a question it depends on is answered"
            else:
                h += ": recorded for information; no requirement turns on it here"
        if r.get("overrides") and r["overrides"].get("how") == "hinted":
            h += (" (**answered no, though signs were found that it may be yes: "
                  + "; ".join(_cite(x) for x in (r.get("hints") or [])[:3]) + "**)")
        elif r.get("overrides"):
            h += (f" (**overrides what was {'found' if r['overrides']['how'] == 'detected' else 'worked out'}: "
                  f"{word[r['overrides']['found']]}**)")
        L.append(f"| {_md(r['title'])} | {word[r['value']]} | {h} | {where} |")
    L.append("")

    L.append("### 4a.2 Questions for a person\n")
    if not ap.get("questions"):
        L.append("None.\n")
    else:
        L.append("Each answer goes in the scope file's `facts`, with a reason. Until then the requirements it decides "
                 "are listed as waiting on it. A question about a framework's details waits until whether the "
                 "framework applies is answered.\n")
        for q in ap["questions"]:
            line = f"- **{_md(q['question'])}** ({_code(q['fact'])}; decides {q['requirements_affected']} requirement(s)"
            reqs = q.get("requirements") or []
            if reqs:
                line += ": " + ", ".join(_ref(r) for r in reqs[:25]) + (f", and {len(reqs) - 25} more" if len(reqs) > 25 else "")
            line += ")"
            if q.get("hints"):
                line += " Found that may bear on it: " + "; ".join(_cite(h) for h in q["hints"][:3]) + "."
            L.append(line)
        L.append("")

    L.append("### 4a.3 Scoping claims to look at again\n")
    if not ap.get("conflicts"):
        L.append("None.\n")
    else:
        L.append("The scope file declares these controls not applicable, but a fact that is true brings in requirements "
                 "that only they test. Either the fact is wrong (answer it in `facts`) or the control's not-applicable "
                 "reason needs revisiting.\n")
        for c in ap["conflicts"]:
            L.append(f"- **{_md(c['control'])}** ({', '.join(_code(x) for x in c.get('facts') or [])} true): "
                     + ", ".join(_ref(r) for r in c["requirements"]))
        L.append("")

    gaps: dict[str, list[str]] = {}
    scoped: dict[str, list[str]] = {}
    conflicted = {r for c in ap.get("conflicts") or [] for r in c["requirements"]}
    for fw, f in fws.items():
        for d in f["detail"]:
            ref = f"{fw} {d['id']}"
            if d["state"] == "no-check-yet":
                key = (d.get("planned") or {}).get("control") or "no plan recorded"
                gaps.setdefault(key, []).append(ref)
            elif d["state"] == "scoped-out" and ref not in conflicted:
                plan = (d.get("general_plan") or {}).get("control")
                key = ", ".join(c["id"] for c in d.get("controls") or []) + (f" → planned general control {plan}" if plan else "")
                scoped.setdefault(key, []).append(ref)
    L.append("### 4a.4 Requirements that apply but nothing tests yet\n")
    if not gaps and not scoped:
        L.append("None.\n")
    else:
        L.append("Gaps in what Baseline tests today, not findings against the system. Grouped by the control planned "
                 "to test them:\n")
        for ctl in sorted(gaps):
            L.append(f"- **{_md(ctl)}**: " + ", ".join(_ref(r) for r in gaps[ctl]))
        gap = {k: v for k, v in scoped.items() if "planned general control" in k}
        own = {k: v for k, v in scoped.items() if k not in gap}
        if gap:
            L.append("\nThese apply, but only AI controls map them, and those are scoped out here, so nothing tests "
                     "them. Each is a gap in the crosswalk until the general control planned for it ships:\n")
            for ctl in sorted(gap):
                L.append(f"- **{_md(ctl)}**: " + ", ".join(_ref(r) for r in gap[ctl]))
        if own:
            L.append("\nThese apply, but the scope file declares the only controls that test them not applicable, so "
                     "nothing tests them here. That is this system's scoping choice, shown so it stays visible:\n")
            for ctl in sorted(own):
                L.append(f"- **{_md(ctl)}**: " + ", ".join(_ref(r) for r in own[ctl]))
        L.append("")

    ruled: dict[str, list[str]] = {}
    overrides = []
    off = []
    for fw, f in fws.items():
        if f["applies"] is False and not any(d.get("override") for d in f["detail"]):
            off.append(f)
            continue
        for d in f["detail"]:
            ref = f"{fw} {d['id']}"
            if d.get("override"):
                overrides.append((ref, d))
            elif d["state"] == "not-applicable":
                ruled.setdefault(d.get("why") or "no reason recorded", []).append(ref)
    L.append("### 4a.5 Requirements that do not apply, and why\n")
    if not ruled and not off:
        L.append("None.\n")
    else:
        for f in off:
            L.append(f"- **{_md(f['name'])}**, all {f['evaluated']} requirements: *{_md(f.get('why') or '')}*")
        for why in sorted(ruled):
            L.append(f"- *{_md(why)}*: " + ", ".join(_ref(r) for r in ruled[why]))
        L.append("")
    L.append("### 4a.6 Overridden in the scope file\n")
    if not overrides:
        L.append("None.\n")
    else:
        for ref, d in overrides:
            now_ = "applies" if d["state"] in ("checked", "scoped-out", "no-check-yet") else "does not apply"
            L.append(f"- {_ref(ref)}: {now_} (the rules gave {word[d['override']['from']]}). "
                     f"Reason: {_md(d['override']['reason'])}")
        L.append("")

    ch = ap.get("changes_since_previous")
    L.append("### 4a.7 Changes since the previous record\n")
    if ch is None:
        L.append("No previous record with applicability to compare against.\n")
    elif ch.get("note"):
        L.append(_md(ch["note"]) + ".\n")
    elif not (ch["facts"] or ch["now_apply"] or ch["no_longer_apply"] or ch.get("no_longer_listed")):
        L.append("Nothing changed: the same facts, and the same requirements apply.\n")
    else:
        for c in ch["facts"]:
            L.append(f"- {_code(c['fact'])} was {_word(c['was'])}, now {_word(c['now'])} "
                     f"({how.get(c['source'], _md(c['source']))})")
        if ch["now_apply"]:
            L.append(f"- **Now apply ({len(ch['now_apply'])}):** " + ", ".join(_ref(r) for r in ch["now_apply"]))
        if ch["no_longer_apply"]:
            L.append(f"- **No longer apply ({len(ch['no_longer_apply'])}):** " + ", ".join(_ref(r) for r in ch["no_longer_apply"]))
        if ch.get("no_longer_listed"):
            L.append(f"- **No longer listed by the catalog ({len(ch['no_longer_listed'])}):** "
                     + ", ".join(_ref(r) for r in ch["no_longer_listed"]))
        L.append("")
    L.append("### 4a.8 Notes on the scope file's answers\n")
    if not ap.get("problems"):
        L.append("None.\n")
    else:
        for p in ap["problems"]:
            L.append(f"- {_md(p)}")
        L.append("")
    return L


def render_report(a):
    L = []
    s, run, base = a["subject"], a["run"], a["baseline"]
    L.append(f"# Assessment report — {s['name']}\n")
    L.append(f"Baseline Protocol {base['protocol_version']} · crosswalk {base['crosswalk_version']} "
             f"({base['crosswalk_status']}) · validator {run['validator_version']}\n")

    # 1. scope
    L.append("## 1. Scope and basis of assessment\n")
    L.append("| | |")
    L.append("|---|---|")
    L.append(f"| Subject | {s['name']} |")
    L.append(f"| Boundary | {s['boundary'] or '**not stated** — this record cannot be compared to another'} |")
    L.append(f"| Repository | {s['repository'] or '—'} |")
    L.append(f"| Commit assessed | `{s['commit'] or 'unknown'}` |")
    L.append(f"| Coverage | {run['coverage']}"
             + (f", {run['period_start']} → {run['finished'][:10]}" if run.get("period_start") else
                f" as at {run['finished'][:10]}") + " |")
    L.append(f"| Executed by | {run['executor']['type']}"
             + (f" ({run['executor']['identifier']})" if run['executor']['identifier'] else "") + " |")
    L.append(f"| Verification tier | {base['tier']} |")
    L.append(f"| Run | {run['started']} → {run['finished']} |")
    pv = run.get("previous_artifact") or {}
    if pv.get("note") == "used":
        L.append(f"| Finding dates carried from | `{os.path.basename(pv['path'])}`, run finished "
                 f"{(pv.get('run_finished') or '?')[:19]}, sha256 `{pv['sha256'][:16]}…`"
                 + (f"; impossible dates ignored for {', '.join(pv['rejected_dates'])}" if pv.get("rejected_dates") else "")
                 + " |")
    else:
        L.append(f"| Finding dates carried from | {pv.get('note', 'none')} |")
    L.append("")
    L.append(f"**Independence.** {a['assessor']['independence']}\n")

    # §6.17: every path the source-scanning checks skip is listed, not only the declared
    # ones. Until 0.7.5 this section listed the declared output paths and then said nothing
    # else was excluded, while the secret checks also skipped attestations/, evidence/ and
    # lock, sum, minified and map files by rule. The rule list is read from the scanner, so
    # the report cannot drift from what the checks do.
    L.append("**Paths excluded from source scanning.** The secret checks "
             "(`chk-no-secrets-in-repo`, `chk-ai-keys-not-in-source`) do not search:\n")
    L.append("- by rule, in every repository: the top-level folders "
             + ", ".join(f"`{p}`" for p in _SCANNER.SKIP_PREFIXES)
             + ", and files ending "
             + ", ".join(f"`{x}`" for x in _SCANNER.SKIP_SUFFIXES)
             + ". Attestations and evidence are records about the system, written to be "
               "read, and may quote what a scanner matched; the files skipped by suffix are "
               "generated by tools, not written by hand.")
    if s.get("output_paths"):
        L.append("- declared in `baseline-scope.json` as Baseline's own output, which would "
                 "otherwise quote what a secret scanner matched and become the next run's finding: "
                 + ", ".join(f"`{p}`" for p in s["output_paths"]) + ".")
    L.append("\nThe checks also do not search binary, empty or untracked files, submodules or "
             "history; each check's definition under `checks/` says exactly what it reads. "
             "Values matching credential patterns are masked in §6.1 wherever they appear — the "
             "file and line survive, the value does not.\n")

    if s.get("components"):
        L.append("### 1.1 Components in scope\n")
        L.append("| Component | Type | Description |")
        L.append("|---|---|---|")
        for c in s["components"]:
            L.append(f"| {c.get('name','—')} | {c.get('type','—')} | {c.get('description','')} |")
        L.append("")
    else:
        L.append("_No component inventory supplied. Add `baseline-scope.json` to the assessed "
                 "repository to record what the boundary contains._\n")

    # 2. summary
    L.append("## 2. Summary of results\n")
    counts = {}
    for c in a["controls"]:
        counts[c["status_detail"]] = counts.get(c["status_detail"], 0) + 1
    L.append("| Result | Controls |")
    L.append("|---|---|")
    for code in DETAIL_SEVERITY:
        if counts.get(code):
            L.append(f"| {DETAIL_LABEL[code]} | {counts[code]} |")
    L.append(f"| **Total** | **{len(a['controls'])}** |")
    L.append("")
    if a["findings"]:
        L.append(f"**{len(a['findings'])} exception(s)** are listed in §5 with remediation dates.\n")
    else:
        L.append("No exceptions were identified in the controls that were tested.\n")

    L.append("### 2.1 Coverage by framework\n")
    L.append("| Framework | References touched | Satisfied | Exceptions | Not tested | Not applicable |")
    L.append("|---|---|---|---|---|---|")
    for std in sorted(a["standards"]):
        refs = a["standards"][std]["references"]
        sat = sum(1 for r in refs.values() if r["status_detail"] == "satisfied")
        exc = sum(1 for r in refs.values() if r["status_detail"] in ("exception", "partial"))
        na = sum(1 for r in refs.values() if r["status_detail"] == "not-applicable")
        nt = len(refs) - sat - exc - na
        name = STANDARD_META.get(std, (std, "Control"))[0]
        L.append(f"| {name} | {len(refs)} | {sat} | {exc} | {nt} | {na} |")
    L.append("")
    L.append("> Coverage is not compliance. These counts describe the control references this "
             "assessment reached, not an opinion on the framework as a whole.\n")

    # 3. control by control
    L.append("## 3. Control-by-control results\n")
    L.append("Baseline control identifiers. Each framework's own numbering follows in §4.\n")
    L.append("| Control | Implementation | Result | Method | Evidence |")
    L.append("|---|---|---|---|---|")
    for c in a["controls"]:
        ev = ", ".join(c["evidence_ids"]) or "—"
        method = " / ".join(c["methods"]) or "—"
        impl = c.get("implementation") or {}
        istat = impl.get("status", "") or ("not applicable" if c["status_detail"] == "not-applicable" else "")
        L.append(f"| **{c['id']}** — {c['title']} | {istat or '— not stated'} "
                 f"| {DETAIL_LABEL[c['status_detail']]} | {method} | {ev} |")
    L.append("")
    for c in a["controls"]:
        if c["status_detail"] == "not-applicable" and c["justification"]:
            L.append(f"- `{c['id']}` excluded: {c['justification']}")
    L.append("")

    # 3.1 implementation statements
    roles = {r["id"]: r for r in a["subject"].get("roles", [])}
    stated = [c for c in a["controls"] if (c.get("implementation") or {}).get("statement")]
    L.append("### 3.1 Implementation statements\n")
    if not stated:
        L.append("_None recorded. Add an `implementation` block to `baseline-scope.json`: an assessor "
                 "needs to know how a control is implemented and who owns it, not only that a test "
                 "passed._\n")
    else:
        L.append("How the system owner says each control is implemented, and who is accountable for it. "
                 "These are assertions by the organization; §3 records what was independently tested.\n")
        for c in stated:
            impl = c["implementation"]
            role = roles.get(impl.get("responsible_role", ""), {})
            who = role.get("title", impl.get("responsible_role", "—"))
            if role.get("party"):
                who += f" ({role['party']})"
            L.append(f"**{c['id']} — {c['title']}**  ")
            L.append(f"Status: {impl.get('status', 'not stated')} · Responsible role: {who}"
                     + (f" · Components: {', '.join(impl['components'])}" if impl.get("components") else "")
                     + "  ")
            L.append(f"{impl['statement']}\n")

    # 3.2 statement vs test coverage — the two halves an assessor reconciles
    L.append("### 3.2 Statement and evidence coverage\n")
    tested = {c["id"] for c in a["controls"] if c["status_detail"] in ("satisfied", "exception", "partial")}
    with_stmt = {c["id"] for c in stated}
    na = {c["id"] for c in a["controls"] if c["status_detail"] == "not-applicable"}
    all_ids = {c["id"] for c in a["controls"]}
    L.append("| | Controls |")
    L.append("|---|---|")
    L.append(f"| Stated **and** evidenced | {', '.join(sorted(tested & with_stmt)) or '—'} |")
    L.append(f"| Stated, not yet evidenced | {', '.join(sorted(with_stmt - tested - na)) or '—'} |")
    L.append(f"| Evidenced, no statement | {', '.join(sorted(tested - with_stmt)) or '—'} |")
    L.append(f"| Neither | {', '.join(sorted(all_ids - tested - with_stmt - na)) or '—'} |")
    L.append(f"| Not applicable | {', '.join(sorted(na)) or '—'} |")
    L.append("")
    L.append("An assertion with no evidence and evidence with no assertion are both incomplete, and "
             "they fail differently: the first is unverified, the second is unexplained.\n")

    # 4. framework views
    L.append("## 4. Results in each framework's own numbering\n")
    L.append("The same evidence, pivoted onto the reference numbers an assessor works from.\n")
    for std in sorted(a["standards"]):
        name, label = STANDARD_META.get(std, (std, "Control"))
        refs = a["standards"][std]["references"]
        L.append(f"### 4.{sorted(a['standards']).index(std) + 1} {name}\n")
        _fa = ((a.get("applicability") or {}).get("frameworks") or {}).get(std) or {}
        if _fa.get("applies") is False:
            L.append(f"*This framework does not apply to this system ({_md(_fa.get('why', ''))}; §4a). The results "
                     f"below are what Baseline's controls show, kept for completeness.*\n")
        L.append(f"| {label} | Result | Baseline control | Evidence |")
        L.append("|---|---|---|---|")
        for ref in sorted(refs, key=natural_key):
            e = refs[ref]
            L.append(f"| `{ref}` | {e['status']} | {', '.join(sorted(set(e['baseline_controls'])))} "
                     f"| {', '.join(e['evidence_ids']) or '—'} |")
        L.append("")

    # 4a. what applies
    try:
        L.extend(render_applicability(a.get("applicability")))
    except Exception as exc:  # a corrupt record must not take the report down with it
        L.append("## 4a. What applies to this system\n")
        L.append(f"**This section could not be rendered** ({_md(type(exc).__name__)}: {_md(exc)}). The record does "
                 f"not conform to Protocol §3.10 as shown.\n")

    # 5. exceptions
    L.append("## 5. Exceptions and corrective actions\n")
    if not a["findings"]:
        L.append("None identified in the controls tested.\n")
    else:
        L.append("| Finding | Control | Severity | Condition | Evidence | Owner | Opened | Due |")
        L.append("|---|---|---|---|---|---|---|---|")
        for f in a["findings"]:
            mark = " · **deviation accepted**" if f.get("deviation") else ""
            L.append(f"| **{f['id']}** | {f['control']}{mark} | {f['severity']} | {f['condition']} "
                     f"| {', '.join(f['evidence_ids']) or '—'} | {f['owner']} | {f['opened']} | {f['due']} |")
        L.append("")
        for f in a["findings"]:
            affected = "; ".join(f"{STANDARD_META.get(k,(k,''))[0]}: {', '.join(v)}"
                                 for k, v in sorted(f["affects"].items()))
            ruled = "; ".join(f"{STANDARD_META.get(k,(k,''))[0]}: {', '.join(v)}"
                              for k, v in sorted((f.get("affects_ruled_out") or {}).items()))
            L.append(f"**{f['id']} — {f['control_title']}**  ")
            L.append(f"Affects {affected}.  " if affected else
                     "Affects no requirement that applies to this system; the control's check still failed.  ")
            if ruled:
                L.append(f"Not counted against requirements this system's facts rule out: {ruled}.  ")
            L.append(f"Remediation due {f['due']} ({REMEDIATION_DAYS[f['severity']]} days, "
                     f"{f['severity']} severity). Owner: {f['owner']}.\n")

    # 5.1 deviations
    devs = a.get("deviations") or {}
    active = [(cid, d) for cid, rows in devs.items() for d in rows if d.get("active")]
    lapsed = [(cid, d) for cid, rows in devs.items() for d in rows if d.get("lapsed")]
    invalid = [(cid, d) for cid, rows in devs.items() for d in rows if d.get("problems")]
    if devs:
        L.append("### 5.1 Accepted deviations\n")
        L.append("A deviation records that a named person accepted a failing result. It does not "
                 "change what the check found, and it never makes a control satisfied — the raw "
                 "output is in §6.1, beside each deviation, so you can judge whether the "
                 "justification covers everything the check reported.\n")
        status_now = {r["id"]: r["status"] for r in a["checks"]}
        if active:
            L.append("| Check | Type | Covers | Declared by | On | Expires | Justification |")
            L.append("|---|---|---|---|---|---|---|")
            for cid, d in active:
                covers = ", ".join(d.get("paths", []) or d.get("matches", []))
                L.append(f"| `{cid}` | {d['type']} | {covers} | {d['declared_by']} | {d['declared_on']} "
                         f"| {d['expires']} ({d['days_remaining']} days) | {d['justification']} |")
            L.append("")
        def tick(t):
            t = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in str(t)[:160])
            return "`" + t.replace("`", "'") + "`"
        cov_rows = [r for r in a["checks"] if r.get("deviation_coverage")]
        if cov_rows:
            L.append("**What each deviation covers.** For checks that list findings by file and line, "
                     "every finding is matched against the deviation's paths and path:line matches. "
                     "A control is an accepted deviation only when nothing is left uncovered.\n")
            for r in cov_rows:
                cov = r["deviation_coverage"]
                L.append(f"- `{r['id']}`: {len(cov['covered'])} covered, "
                         + (f"**{len(cov['not_covered'])} not covered**" if cov["not_covered"] else "none uncovered"))
                for t in cov["not_covered"][:50]:
                    L.append(f"  - not covered: {tick(t)}")
                for t in cov["covered"][:50]:
                    L.append(f"  - covered: {tick(t)}")
                more = max(0, len(cov["not_covered"]) - 50) + max(0, len(cov["covered"]) - 50)
                if more:
                    L.append(f"  - and {more} more, listed in the artifact under `deviation_coverage`")
            L.append("")
        stray = [(cid, d) for cid, rows in devs.items() for d in rows if d.get("unmatched_paths")]
        if stray:
            L.append("**Paths that match no tracked file.** Check the spelling: a deviation path "
                     "is relative to the repository root.\n")
            for cid, d in stray:
                L.append(f"- `{cid}`: " + ", ".join(tick(p) for p in d["unmatched_paths"]))
            L.append("")
        unused = [(cid, d) for cid, d in active if status_now.get(cid) != "fail"]
        if unused:
            L.append("**Declared but not needed this run.** These deviations stand against checks "
                     "that did not fail. Nothing was suppressed, but a deviation outliving the "
                     "finding it was written for is how a standing exemption forms unnoticed — "
                     "withdraw them or let them expire.\n")
            for cid, d in unused:
                L.append(f"- `{cid}` — currently **{status_now.get(cid, 'not run')}**, declared by "
                         f"{d.get('declared_by','—')}, expires {d.get('expires')}")
            L.append("")
        if lapsed:
            L.append("**Lapsed — not applied.** These deviations expired; the findings they covered "
                     "are reported as ordinary exceptions again.\n")
            for cid, d in lapsed:
                L.append(f"- `{cid}` expired {d.get('expires')} — declared by {d.get('declared_by','—')}")
            L.append("")
        if invalid:
            L.append("**Incomplete — not applied.** A deviation needs a type, a justification, a named "
                     "person, a date, an expiry, and the paths or matches it covers.\n")
            for cid, d in invalid:
                L.append(f"- `{cid}`: missing {', '.join(d['problems'])}")
            L.append("")

    # 6. evidence index
    dated = [c for c in a["checks"] if (c.get("evidence_freshness") or {}).get("age_days") is not None
             or "evidence freshness" in " ".join(str(e.get("detail", "")) for e in c.get("evidence", []))]
    replaced = [c for c in a["checks"] if c.get("supersedes")]
    if dated or replaced:
        L.append("## 5a. Dated evidence and replaced attestations\n")
    if dated:
        L.append("Evidence a pass rests on is dated from inside the file or its last commit "
                 "(Protocol §3.7); stale or undatable evidence makes the check inconclusive.\n")
        L.append("| Check | Evidence | Dated | Age | Limit | Result |")
        L.append("|---|---|---|---|---|---|")
        for c in dated:
            f = c.get("evidence_freshness") or {}
            age = f.get("age_days")
            L.append(f"| {c['id']} | `{f.get('path', '?')}` | {f.get('dated_by', '—')} | "
                     f"{'—' if age is None else str(age) + ' d'} | {f.get('max_age_days', '?')} d | {c['status']} |")
        L.append("")
    if replaced:
        L.append("These attestations declare that they replace an earlier one (Protocol §3.8). "
                 "A replacement that does not declare itself is visible only by comparing "
                 "records, which `tools/baseline-diff.py` does.\n")
        for c in replaced:
            sp = c["supersedes"]
            if sp.get("malformed"):
                L.append(f"- **{c['id']}**: declares that it replaces an earlier attestation but does not "
                         f"say its date and answer (malformed `supersedes`).")
                continue
            kept = ""
            if sp.get("kept_at"):
                kept = (f", kept at `{sp['kept_at']}`" if sp.get("kept_at_found")
                        else f"; it names `{sp['kept_at']}` as the kept copy, **which is not in the repository**")
            used = "" if sp.get("attestation_used", True) else (
                " The attestation is kept as a fallback; this check's result above is from the test.")
            L.append(f"- **{c['id']}**: answer now **{c.get('attested_answer') or sp.get('current_answer') or '?'}**; "
                     f"replaces **{sp['answer']}** of {sp['attested_on']}{kept}"
                     + (f" — {sp['reason'].rstrip('.')}" if sp.get("reason") else "") + "." + used)
        L.append("")

    L.append("## 6. Evidence index\n")
    L.append("Every status above resolves to a row here. Hashes are of the captured content at "
             "collection time, so an assessor can confirm nothing was edited afterwards.\n")
    L.append("| ID | Type | Source | Collected | SHA-256 | Supports |")
    L.append("|---|---|---|---|---|---|")
    for e in a["evidence_index"]:
        src = e["source"].replace('"$BASELINE_HOME/', "").rstrip('"')
        src = src if len(src) <= 48 else src[:45] + "…"
        L.append(f"| {e['id']} | {e['type']} | `{src}` | {e['collected'][:19]} | "
                 f"`{e['sha256'][:16]}…` | {e['supports_check']} |")
    L.append("")

    L.append("### 6.1 Test detail\n")
    for r in a["checks"]:
        L.append(f"**{r['id']}** — {r['title']}  ")
        L.append(f"Method: {r['method']} · Controls: {', '.join(r['controls'])} · "
                 f"Result: {r['status']} · Evidence: {', '.join(r['evidence_ids'])}  ")
        if r.get("objective"):
            L.append(f"Objective: {r['objective']}  ")
        if r.get("attested_by"):
            L.append(f"Attested by {r['attested_by']} on {r['attested_on']}  ")
        if r.get("evidenced_by_attestation"):
            oob = r.get("out_of_band")
            if oob:
                L.append(f"_Examine — the test could not run here ({oob.get('reason')}), and was "
                         f"performed out of band: evidence collected {oob.get('collected_at')} "
                         f"from {oob.get('collected_from')}._  ")
                if oob.get("procedure"):
                    L.append(f"Procedure: `{oob['procedure']}`  ")
                if oob.get("output_digest"):
                    L.append(f"Captured output SHA-256: `{oob['output_digest'][:32]}…`  ")
                L.append("_A test performed elsewhere is still an assertion to this record: it "
                         "rests on the named person having run it, and on the conditions above "
                         "still holding._  ")
            else:
                L.append("_This test could not be executed here, and no out-of-band collection is "
                         "recorded. The result below comes from a signed attestation, not from a "
                         "test — the command output states why the test could not run._  ")
        for d in r.get("deviations", []):
            state = "accepted" if d.get("active") else ("lapsed" if d.get("lapsed") else "not applied")
            covers = ", ".join(d.get("paths", []) or d.get("matches", []))
            L.append(f"Deviation ({d.get('type')}, {state}): {d.get('justification')}  ")
            L.append(f"Covers {covers}. Declared by {d.get('declared_by')} on {d.get('declared_on')}, "
                     f"expires {d.get('expires')}.  ")
        for e in r["evidence"]:
            if e.get("type") == "command-output":
                head = (e.get("stdout") or "").splitlines()[:6]
                L.append("\n```\n$ " + e["command"] + f"  (exit {e['exit_code']})\n" + "\n".join(head) + "\n```")
            elif e.get("type") == "attestation":
                L.append(f"\nCited: {', '.join(map(str, e['cites']))}")
            else:
                L.append(f"\n> {e.get('detail','')}")
        L.append("")

    # 6a. the evidence locker (Protocol §3.12)
    locker = [(c["id"], r) for c in a.get("checks", []) for e in c.get("evidence", []) if isinstance(e, dict)
              for r in e.get("artifacts", []) or []]
    if locker:
        L.append("## 6a. Evidence from the locker\n")
        L.append("Pieces of evidence that attestations cite from evidence/artifacts/ (Protocol §3.12). A piece that "
                 "has changed, gone missing or expired does not support a yes. One held privately is not in the "
                 "repository: its hash is recorded so it can be compared when it is shown.\n")
        L.append("| Piece | Check | Kind | Shows | Added | Counts until | State |")
        L.append("|---|---|---|---|---|---|---|")
        word = {"matches": "matches what was added", "held-privately": "held privately; hash recorded",
                "changed": "CHANGED since added", "missing": "MISSING", "expired": "EXPIRED",
                "unknown": "not in the locker", "no-manifest": "locker manifest unreadable"}
        for cid, r in locker:
            L.append(f"| {r.get('artifact')} | {cid} | {r.get('kind') or ''} | {str(r.get('shows') or '').replace('|', '/')} "
                     f"| {r.get('added_on') or ''} | {r.get('expires') or ''} | {word.get(r.get('state'), r.get('state'))} |")
        L.append("")

    # 7. sign-off
    L.append("## 7. Review and sign-off\n")
    L.append("| | |")
    L.append("|---|---|")
    L.append(f"| Reviewed by | {a['assessor']['reviewed_by'] or '_________________________'} |")
    L.append(f"| Role | {a['assessor']['role'] or '_________________________'} |")
    L.append(f"| Credential / licence | {a['assessor']['credential'] or '_________________________'} |")
    L.append(f"| Date | {a['assessor']['reviewed_on'] or '_____________'} |")
    L.append("")
    L.append("Signing confirms the reviewer examined the evidence index in §6 and agrees the "
             "results in §3 follow from it. It is not an opinion on compliance with any framework.\n")

    # appendices
    L.append("## Appendix A. Result vocabulary\n")
    L.append("| This report | OSCAL / SAR | SOC 2 | ISO 27001 |")
    L.append("|---|---|---|---|")
    for code, oscal, soc2, iso in VOCABULARY:
        L.append(f"| {DETAIL_LABEL[code]} | {oscal} | {soc2} | {iso} |")
    L.append("")
    L.append("*Not applicable* requires a written justification in `baseline-scope.json`, recorded "
             "in §3. **A check cannot make a control not applicable.** A check that finds nothing "
             "to inspect cannot tell the difference between a control that does not apply and a "
             "system it could not read, so it reports *undetermined*. *No check defined* means the "
             "Baseline registry has no test for that control yet — a gap in the tooling, not a "
             "finding against the system. The three are never merged.\n")

    if a.get("oscal_package"):
        L.append("## Appendix B. Machine-readable package\n")
        L.append("The same run is published as OSCAL " + a["oscal_package"]["oscal_version"] + ":\n")
        for n in a["oscal_package"]["documents"]:
            L.append(f"- `{n}`")
        L.append("")
        L.append("Frameworks with no published OSCAL catalog — ISO/IEC 27001, SOC 2, the HIPAA "
                 "Security Rule — are carried as properties on each finding rather than invented "
                 "into control identifiers they do not have. The Baseline artifact remains the "
                 "complete record.\n")
    letter = "C" if a.get("oscal_package") else "B"
    if a.get("auditor_outputs"):
        L.append(f"## Appendix {letter}. Auditor outputs\n")
        L.append("Generated from this record, as drafts for the organization to adopt:\n")
        for w in a["auditor_outputs"]:
            if w.get("error"):
                L.append(f"- {w['standard']}: not written ({w['error']})")
            for n in w["documents"]:
                L.append(f"- `{n}` ({w['standard']})")
        L.append("")
        letter = chr(ord(letter) + 1)
    L.append(f"## Appendix {letter}. Limitations\n")
    L.append(f"- {a['caveat']}")
    L.append(f"- Coverage is **{a['run']['coverage']}**. A point-in-time record says nothing about "
             "the period before or after it; period-of-coverage reporting requires a run history.")
    L.append("- Automated tests establish the state of code and configuration at the commit named in "
             "§1. They do not establish operating effectiveness over time, which requires sampling "
             "across a period.")
    L.append("- Judgment items were decided by the named attester, not by this program. Their "
             "sufficiency is a matter for the reviewer in §7.")
    if a.get("deviations"):
        L.append("- A check reports an exit code, not a list of findings, so this record cannot "
                 "verify that a deviation covers exactly what the check reported and nothing "
                 "more. §5.1 and §6.1 give both halves; the comparison is the reviewer's.")
    if a["baseline"]["tier"] == "attested":
        L.append("- This is an **Attested** record. Execution and reporting were controlled by the "
                 "assessed organization and carry no independence claim.")
    L.append("")
    return "\n".join(L)


if __name__ == "__main__":
    sys.exit(main())
