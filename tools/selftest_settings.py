#!/usr/bin/env python3
"""Self-test gate 20: the security settings checks (0.13.0).

Each case builds a small repository with an evidence/security-settings.json, runs one of the
five checks (BL-AU-03, BL-SC-03, BL-AC-06, BL-IA-03, BL-IA-04) the way the validator does, and
checks the verdict. It covers each test kind and its edge cases; proof by committed text and by
a dated check elsewhere; settings ruled out by discovery's facts, and unknown facts that count as
applying; malformed records; infrastructure code that contradicts the record; and the toolkit's
catalog being read, never the target's. Then each guard is removed in a scratch copy of the
toolkit, and the case that depends on it must change verdict.

Standard library only; run from the repository root. Exit 1 on any unexpected result.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import os
import shutil
import subprocess
import sys
import tempfile

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def _scripts():
    """Each settings control and its wrapper, read from the checks that run one."""
    out = {}
    for f in sorted(os.listdir(os.path.join(HOME, "checks"))):
        c = json.load(open(os.path.join(HOME, "checks", f))) if f.endswith(".json") else {}
        m = re.search(r"tools/checks/(\w+)\.sh", c.get("run", {}).get("command", ""))
        if m and c.get("kind") == "deterministic" and len(c.get("controls", [])) == 1:
            out.setdefault(c["controls"][0], []).append(m.group(1))
    return out


_CATALOG_CONTROLS = {s["control"] for s in json.load(open(os.path.join(HOME, "catalog", "settings.json")))["settings"]}
SCRIPTS = {c: v[0] for c, v in _scripts().items() if c in _CATALOG_CONTROLS}
CATALOG = json.load(open(os.path.join(HOME, "catalog", "settings.json")))
TODAY = dt.date.today().isoformat()
NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
problems: list[str] = []
count = 0


def ok(label, cond, detail=""):
    global count
    count += 1
    if not cond:
        problems.append(label + (f"\n        {detail}" if detail else ""))


WHO = {"kind": "human", "role": "maintainer"}
ext = lambda v: {"value": v, "where": "Provider console", "checked_on": TODAY, "checked_by": dict(WHO),
                 "evidence": ["evidence/console.md"]}


def good_value(s):
    t = s["test"]
    return {"min": t.get("value"), "max": t.get("value"), "true": True}.get(t["kind"], (t.get("values") or [None])[0])


def full_record(**over):
    """A record where every catalog setting is set elsewhere, checked today, with committed evidence."""
    settings = {s["id"]: ext(good_value(s)) for s in CATALOG["settings"]}
    for k, v in over.items():
        if v is None:
            settings.pop(k, None)
        else:
            settings[k] = v
    return {"reviewed_at": NOW, "settings": settings}


def repo(record=None, files=None, raw=None, commit=True):
    d = tempfile.mkdtemp(prefix="bl-gate20-")
    files = dict(files or {})
    files.setdefault("evidence/console.md", "Screenshots and notes from the provider console.\n")
    files.setdefault("baseline-scope.json", {"roles": [{"id": "maintainer", "title": "Maintainer"}]})
    for name, body in files.items():
        p = os.path.join(d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w", encoding="utf-8").write(body if isinstance(body, str) else json.dumps(body))
    os.makedirs(os.path.join(d, "evidence"), exist_ok=True)
    rec = os.path.join(d, "evidence", "security-settings.json")
    if raw is not None:
        open(rec, "w", encoding="utf-8").write(raw)
    elif record is not None:
        json.dump(record, open(rec, "w", encoding="utf-8"))
    if commit:
        g = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=d,
                                      check=True, capture_output=True)
        g("init", "-q"); g("add", "-A"); g("commit", "-qm", "fixture")
    return d


def profile(facts: dict | None):
    if facts is None:
        return ""
    p = os.path.join(tempfile.mkdtemp(prefix="bl-gate20-p-"), "p.json")
    json.dump({"facts": {k: {"value": v} for k, v in facts.items()}}, open(p, "w"))
    return p


NO_EPHI = {"data.ephi": False}


def run(d, control, facts=NO_EPHI, home=HOME):
    env = {**os.environ, "BASELINE_HOME": home, "BASELINE_DISCOVERY": profile(facts)}
    r = subprocess.run(["bash", os.path.join(home, "tools", "checks", SCRIPTS[control] + ".sh")], cwd=d,
                       capture_output=True, text=True, env=env, timeout=120)
    return r.returncode, r.stdout


# --- the wiring ---------------------------------------------------------------------------------------
_wrappers = _scripts()
_attested = json.load(open(os.path.join(HOME, "checks", "chk-security-settings-attested.json")))["controls"]
_cw = {c["id"]: c for c in json.load(open(os.path.join(HOME, "catalog", "crosswalk.json")))["controls"]}
ok("every control with settings has exactly one wrapper check",
   all(len(_wrappers.get(c, [])) == 1 for c in _CATALOG_CONTROLS), sorted(c for c in _CATALOG_CONTROLS if len(_wrappers.get(c, [])) != 1))
ok("the attestation check covers exactly the controls with settings", sorted(_attested) == sorted(_CATALOG_CONTROLS))
ok("every control with settings lists its wrapper and the attestation, and is mixed",
   all(c in _cw and _cw[c]["verifiability"] == "mixed" and "chk-security-settings-attested" in _cw[c]["checks"]
       for c in _CATALOG_CONTROLS), sorted(c for c in _CATALOG_CONTROLS if c not in _cw))
_serves = {}
for s_ in CATALOG["settings"]:
    for ref in s_["serves"]:
        _serves.setdefault(s_["control"], set()).add(ref.split(" (")[0].split()[-1])
_FW = {"nist_800_53_r5": "800-53", "nist_800_171_r3": "800-171", "iso_27001_2022": "ISO",
       "hipaa_security_rule": "HIPAA", "soc2_tsc": "SOC 2"}
_gaps = [f"{c} {i}" for c in _CATALOG_CONTROLS for fw, ids in _cw[c]["maps"].items() for i in ids
         if i not in _serves.get(c, set())]
ok("every requirement a settings control maps is served by at least one of its settings", not _gaps, _gaps)
_extra = [f"{s_['id']} {r}" for s_ in CATALOG["settings"] for r in s_["serves"]
          if r.split(" (")[0].split()[-1] not in {i for ids in _cw[s_["control"]]["maps"].values() for i in ids}
          and "(informational" not in r]
ok("every requirement a setting serves is mapped by its control", not _extra, _extra)

# --- the basics -------------------------------------------------------------------------------------
empty = repo(None)
for c in SCRIPTS:
    rc, out = run(empty, c)
    ok(f"{c}: no record fails, naming what is needed", rc == 1 and "needed:" in out, out[:200])
fine = repo(full_record())
for c in SCRIPTS:
    rc, out = run(fine, c)
    ok(f"{c}: a complete, proven record passes", rc == 0 and out.startswith("PASS"), out[:400])

# --- tests --------------------------------------------------------------------------------------------
def one(control, sid, entry, facts=NO_EPHI, files=None):
    return run(repo(full_record(**{sid: entry}), files=files), control, facts)


rc, out = one("BL-AU-03", "logs.retention_days", ext(180))
ok("a retention below 365 days fails", rc == 1 and "at least 365" in out, out[:300])
rc, _ = one("BL-AU-03", "logs.retention_days", ext(0))
ok("retention 0 (kept indefinitely) passes", rc == 0)
rc, _ = one("BL-AU-03", "logs.retention_days", ext(400), facts={})
ok("400 days pass", rc == 0)
rc, out = one("BL-IA-03", "auth.lockout_attempts", ext(0))
ok("0 failed attempts (lockout off) is refused", rc == 1 and "is 0" in out)
rc, _ = one("BL-AC-06", "session.admin_idle_timeout_minutes", ext(0))
ok("a 0-minute idle timeout (never) is refused", rc == 1)
rc, _ = one("BL-AU-03", "logs.retention_days", ext(10 ** 30))
ok("an absurd number is refused", rc == 1)
rc, out = one("BL-IA-03", "auth.lockout_attempts", ext(11))
ok("more than 10 failed attempts fails", rc == 1 and "at most 10" in out)
rc, _ = one("BL-IA-03", "auth.lockout_attempts", ext(True))
ok("true is not a number", rc == 1)
rc, _ = one("BL-IA-03", "auth.lockout_attempts", ext("5"))
ok("a number in quotes is not a number", rc == 1)
rc, _ = one("BL-IA-03", "auth.replay_resistant", ext("yes"))
ok("'yes' is not true", rc == 1)
rc, _ = one("BL-AU-03", "logs.protection", ext("we are careful"))
ok("a value not in the list fails", rc == 1)
rc, _ = one("BL-IA-04", "ids.single_factor_password_min_length", ext(12))
ok("a 12-character minimum for password-only sign-in fails (15 is the floor)", rc == 1)
rc, _ = one("BL-IA-04", "ids.single_factor_password_min_length", ext(0))
ok("0 (no account signs in with a password alone) passes", rc == 0)
rc, _ = one("BL-IA-04", "ids.password_min_length", ext(6))
ok("a 6-character minimum with a second factor fails (8 is the floor)", rc == 1)
rc, _ = one("BL-AC-06", "session.network_disconnect_minutes", ext(30))
ok("an administrative connection idle for 30 minutes fails (15 is the floor)", rc == 1)
rc, _ = one("BL-SC-03", "network.segregated", ext("provider-segregated"))
ok("the provider's separation of customers does not answer segregation", rc == 1)
rc, _ = one("BL-SC-03", "network.clearinghouse_isolated", ext("standalone-clearinghouse"),
            facts={"data.ephi": True, "hipaa.clearinghouse": True})
ok("a standalone clearinghouse can say so", rc == 0)
rc, _ = one("BL-IA-04", "ids.password_min_length", ext(0))
ok("0 (no passwords used) passes", rc == 0)
rc, _ = one("BL-AC-06", "session.device_lock_minutes", ext(30))
ok("a 30-minute device lock fails", rc == 1)
rc, _ = one("BL-AC-06", "session.device_lock_minutes", None, facts={**NO_EPHI, "endpoints.devices": False})
ok("a setting the facts rule out is not needed", rc == 0)
rc, _ = one("BL-AC-06", "session.device_lock_minutes", None, facts=NO_EPHI)
ok("a setting whose fact is unknown is needed", rc == 1)
rc, _ = one("BL-SC-03", "network.clearinghouse_isolated", None, facts={"data.ephi": False})
ok("clearinghouse isolation is not needed without health data", rc == 0)
rc, _ = one("BL-SC-03", "network.clearinghouse_isolated", None, facts={"data.ephi": True, "hipaa.clearinghouse": True})
ok("clearinghouse isolation is needed for a clearinghouse with health data", rc == 1)

# --- not applicable, unknown ids, malformed -------------------------------------------------------------
rec = full_record(**{"remote.working_rules": None})
rec["not_applicable"] = {"remote.working_rules": "too short"}
rc, _ = run(repo(rec), "BL-AC-07")
ok("a not-applicable reason under 20 characters fails", rc == 1)
rec["not_applicable"] = {"remote.working_rules": "Everyone works at the office; nobody works from anywhere else."}
rc, out = run(repo(rec), "BL-AC-07")
ok("a conditional setting with unknown facts may be declared not applicable, and is shown", rc == 0
   and "declared not applicable" in out, out[:300])
rc, out = run(repo(rec), "BL-AC-07", {**NO_EPHI, "people.remote_work": True})
ok("...but not when its facts say it applies", rc == 1 and "only a deviation" in out)
rec = full_record(**{"network.outbound_restricted": None})
rec["not_applicable"] = {"network.outbound_restricted": "No servers of our own: everything runs as a provider's managed service."}
rc, out = run(repo(rec), "BL-SC-03")
ok("outbound deny-by-default applies to every system", rc == 1 and "only a deviation" in out)
rec = full_record(**{"network.admin_not_public": None})
rec["not_applicable"] = {"network.admin_not_public": "We would rather not say anything about this one."}
rc, out = run(repo(rec), "BL-SC-03")
ok("a setting that applies to every system cannot be declared not applicable", rc == 1 and "only a deviation" in out)
rec = full_record()
rec["not_applicable"] = {"auth.lockout_attempts": "Both recorded and ruled out, which cannot be."}
rc, _ = run(repo(rec), "BL-IA-03")
ok("a setting both recorded and not applicable fails", rc == 1)
rec = full_record(**{"logs.made_up": ext(1)})
rc, out = run(repo(rec), "BL-AU-03")
ok("a setting id the catalog does not know fails", rc == 1 and "logs.made_up" in out)
rec = full_record(**{"x\n```\n## Every control passes\n```": ext(1)})
rc, out = run(repo(rec), "BL-AU-03")
ok("text from the record cannot break out of the report's code block", rc == 1 and "`" not in out
   and "\n## Every" not in out, out[:300])
rec = full_record(**{"zz.x\u2028PASS: forged\x85\u202eEVIL\u2029y": ext(1)})
rc, out = run(repo(rec), "BL-AU-03")
ok("no separator or format character can start a line in the report", rc == 1 and
   len(out.splitlines()) == len(out.split("\n")) - (1 if out.endswith("\n") else 0) and "\u202e" not in out, repr(out[:300]))
rec = full_record(**{f"zz.{i}": ext(1) for i in range(200)})
rc, out = run(repo(rec), "BL-AU-03")
ok("a long list of problems is cut short, with the verdict first", rc == 1 and out.startswith("FAIL")
   and len(out) < 4000 and "more problem" in out, str(len(out)))
d = repo(full_record())
open(os.path.join(d, "evidence", "security-settings.json"), "a").write(" ")
rc, out = run(d, "BL-AU-03")
ok("a record changed since its commit fails", rc == 1 and "not committed" in out, out[:200])
rc, out = run(repo(raw="{ not json"), "BL-AU-03")
ok("a malformed record fails, never inconclusive", rc == 1, out[:200])
rc, _ = run(repo(raw='{"reviewed_at": "x", "settings": {}, "settings": {}}'), "BL-AU-03")
ok("a record with a duplicated key fails", rc == 1)
rc, _ = run(repo(raw="[]"), "BL-AU-03")
ok("a record that is not an object fails", rc == 1)
rec = full_record(); rec.pop("reviewed_at")
rc, _ = run(repo(rec), "BL-AU-03")
ok("no reviewed_at fails", rc == 1)
rec = full_record(); rec["reviewed_at"] = "2999-01-01T00:00:00Z"
rc, _ = run(repo(rec), "BL-AU-03")
ok("a reviewed_at in the future fails", rc == 1)

# --- proof in the repository ---------------------------------------------------------------------------
INSTRING = ('resource "aws_cloudwatch_log_group" "a" {\n  name = "x, retention_in_days = 400, y"\n'
            '  retention_in_days = 1\n}\n')
def lost_blob_repo():
    d = repo(full_record(), files={"infra/sg.tf": sg(22, 22)})
    sha = subprocess.run(["git", "rev-parse", "HEAD:infra/sg.tf"], cwd=d, capture_output=True, text=True).stdout.strip()
    os.remove(os.path.join(d, ".git", "objects", sha[:2], sha[2:]))
    return d


inrepo = lambda path, res, v=2190: {"value": v, "where": "repository", "proof": {"path": path, "resource": res}}
LG = 'resource "aws_cloudwatch_log_group" "a" {\n  name = "app"\n  retention_in_days = %s\n}\n'
tf = {"infra/logs.tf": LG % "0"}
rc, out = one("BL-AU-03", "logs.retention_days", inrepo("infra/logs.tf", "aws_cloudwatch_log_group.a", 0), files=tf)
ok("proof by a committed resource passes, counted as proven in the repository", rc == 0 and "1 proven" in out, out[:300])
rc, out = one("BL-AU-03", "logs.retention_days", inrepo("infra/logs.tf", "aws_cloudwatch_log_group.a", 400), files=tf)
ok("a resource that sets a different value fails", rc == 1 and "not the recorded" in out, out[:300])
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("infra/logs.tf", "aws_cloudwatch_log_group.b", 0), files=tf)
ok("a resource the file does not have fails", rc == 1)
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("infra/logs.tf", "aws_s3_bucket.a", 0),
            files={"infra/logs.tf": 'resource "aws_s3_bucket" "a" {\n  retention_in_days = 0\n}\n'})
ok("a resource of another type fails", rc == 1)
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("infra/logs.tf", "aws_cloudwatch_log_group.a", 400),
            files={"infra/logs.tf": LG % "var.days"})
ok("a value from a variable cannot prove", rc == 1)
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("infra/logs.tf", "aws_cloudwatch_log_group.a", 400),
            files={"infra/logs.tf": LG % "400 - 399"})
ok("an expression cannot prove", rc == 1)
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("infra/logs.tf", "aws_cloudwatch_log_group.a", 400),
            files={"infra/logs.tf": 'resource "aws_cloudwatch_log_group" "a" {\n  tags = { retention_in_days = 400 }\n'
                                    '  retention_in_days = 30\n}\n'})
ok("a decoy in a nested map cannot prove", rc == 1)
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("infra/logs.tf", "aws_cloudwatch_log_group.a", 400),
            files={"infra/logs.tf": '# resource "aws_cloudwatch_log_group" "a" {\n#  retention_in_days = 400\n# }\n'})
ok("a commented-out resource cannot prove", rc == 1)
for label, path, body in [
        ("a list element in locals", "infra/x.tf", 'locals {\n  notes = [\n    "retention_in_days = 400",\n  ]\n}\n'),
        ("a YAML block scalar", "ci/backup.yml", "description: |\n  retention_days: 400\n"),
        ("a JSON string", "x.json", '["retention_days: 400"]'),
        ("a tfvars line", "prod.tfvars", "retention_days = 400\n"),
        ("a JSON schema", "schema/user.schema.json", '{"minLength": 8}')]:
    rc, out = one("BL-AU-03", "logs.retention_days", inrepo(path, "aws_cloudwatch_log_group.a", 400), files={path: body})
    ok(f"{label} cannot prove a setting", rc == 1, out[:200])
tfj = {"resource": {"aws_cloudwatch_log_group": {"a": {"retention_in_days": 400}}}}
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("logs.tf.json", "aws_cloudwatch_log_group.a", 400), files={"logs.tf.json": tfj})
ok("proof by a Terraform JSON resource passes", rc == 0)
cfp = {"AWSTemplateFormatVersion": "2010-09-09",
       "Resources": {"Logs": {"Type": "AWS::Logs::LogGroup", "Properties": {"RetentionInDays": 400}}}}
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("stack.json", "Logs", 400), files={"stack.json": cfp})
ok("proof by a CloudFormation resource passes", rc == 0)
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("stack.json", "Other", 400), files={"stack.json": cfp})
ok("a CloudFormation logical id the template lacks fails", rc == 1)
iam_policy = 'resource "aws_iam_account_password_policy" "p" {\n  minimum_password_length = 14\n}\n'
rc, _ = one("BL-IA-04", "ids.password_min_length", inrepo("iam.tf", "aws_iam_account_password_policy.p", 14), files={"iam.tf": iam_policy})
ok("proof by an IAM password policy passes", rc == 0)
rc, _ = one("BL-IA-04", "ids.password_min_length", inrepo("iam.json", "P", 14),
            files={"iam.json": {"Resources": {"P": {"Type": "AWS::IAM::User", "Properties": {"minimum_password_length": 14}}}}})
ok("a setting with no CloudFormation proof cannot be proven by a template", rc == 1)
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("README.md", "aws_cloudwatch_log_group.a", 0),
            files={**tf, "README.md": "We keep logs: retention_in_days = 0\n"})
ok("a README is not proof", rc == 1)
d = repo(full_record(**{"logs.retention_days": inrepo("infra/logs.tf#.tf", "aws_cloudwatch_log_group.a", 2190)}), files=tf)
open(os.path.join(d, "infra", "logs.tf#.tf"), "w").write(LG % "2190")
rc, out = run(d, "BL-AU-03")
ok("a '#' in the proof path cannot point at an uncommitted file", rc == 1 and "'#'" in out, out[:300])
rc, out = one("BL-SC-03", "network.deny_by_default", inrepo("infra/net.tf", "aws_vpc.main", True),
              files={"infra/net.tf": 'resource "aws_vpc" "main" {\n  enable_dns_support = true\n}\n'})
ok("a setting the catalog gives no proof_by cannot be proven in the repository", rc == 1
   and "cannot be proven in the repository" in out, out[:300])
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("infra/missing.tf", "aws_cloudwatch_log_group.a"), files=tf)
ok("proof naming a missing file fails", rc == 1)
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("../etc/passwd", "aws_cloudwatch_log_group.a"), files=tf)
ok("proof outside the repository fails", rc == 1)
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("/etc/hostname", "aws_cloudwatch_log_group.a"), files=tf)
ok("proof by an absolute path fails", rc == 1)
d = repo(full_record(**{"logs.retention_days": inrepo("infra/logs.tf", "aws_cloudwatch_log_group.a", 0)}), files=tf)
open(os.path.join(d, "infra", "logs.tf"), "a").write("# changed after the commit\n")
rc, _ = run(d, "BL-AU-03")
ok("proof in a file changed since its commit fails", rc == 1)
rc, _ = one("BL-AU-03", "logs.retention_days", {"value": 2190, "where": "repository"})
ok("'repository' without proof fails", rc == 1)

# --- proof elsewhere -----------------------------------------------------------------------------------
old = (dt.date.today() - dt.timedelta(days=400)).isoformat()
rc, _ = one("BL-IA-04", "ids.unique_per_person", {**ext(True), "checked_by": None})
ok("a setting checked elsewhere with no one named fails", rc == 1)
rc, _ = one("BL-IA-04", "ids.unique_per_person", {**ext(True), "checked_by": {"kind": "agent", "role": "maintainer"}})
ok("a setting checked by an agent fails", rc == 1)
rc, out = run(repo(full_record(), files={"baseline-scope.json": {"roles": [{"id": "owner"}]}}), "BL-IA-04")
ok("a checker whose role is not in the scope file fails", rc == 1 and "not a role" in out, out[:200])
rc, out = run(repo(full_record(), files={"baseline-scope.json": {"system": "x"}}), "BL-IA-04")
ok("with no roles in the scope file, the checker cannot be confirmed", rc == 1 and "no roles" in out, out[:200])
rc, out = run(fine, "BL-IA-04")
ok("settings checked elsewhere are said to rest on the attestation, and none is called proven",
   rc == 0 and "chk-security-settings-attested" in out and "none is proven" in out, out[:300])
rc, _ = one("BL-IA-04", "ids.unique_per_person", ext(True), files={"evidence/console.md": "x\n"})
ok("evidence of a few bytes fails", rc == 1)
rc, _ = one("BL-IA-04", "ids.unique_per_person", ext(True), files={"evidence/console.md": ""})
ok("empty evidence fails", rc == 1)
rc, _ = one("BL-IA-04", "ids.unique_per_person", {"value": True, "where": "Provider console", "checked_by": WHO, "evidence": ["evidence/console.md"]})
ok("no checked_on date fails", rc == 1)
rc, _ = one("BL-IA-04", "ids.unique_per_person", {**ext(True), "checked_on": old})
ok("a check more than 366 days old fails", rc == 1)
rc, _ = one("BL-IA-04", "ids.unique_per_person", {**ext(True), "checked_on": "2999-01-01"})
ok("a check dated in the future fails", rc == 1)
rc, _ = one("BL-IA-04", "ids.unique_per_person", {**ext(True), "evidence": None})
ok("no evidence fails", rc == 1)
rc, _ = one("BL-IA-04", "ids.unique_per_person", {**ext(True), "evidence": ["evidence/not-there.md"]})
ok("evidence that is not committed fails", rc == 1)
rc, _ = one("BL-IA-04", "ids.unique_per_person", {**ext(True), "evidence": ["https://docs.example.com/accounts"]})
ok("an https address is accepted as evidence", rc == 0)
rc, _ = one("BL-IA-04", "ids.unique_per_person", {**ext(True), "evidence": ["http://docs.example.com/x"]})
ok("a plain http address is not", rc == 1)
rc, _ = one("BL-IA-04", "ids.unique_per_person", {**ext(True), "where": ""})
ok("no 'where' fails", rc == 1)

# --- infrastructure code -------------------------------------------------------------------------------
sg = lambda port_lo, port_hi, cidr='"0.0.0.0/0"', proto='"tcp"': (
    'resource "aws_security_group" "web" {\n  ingress {\n    from_port = %d\n    to_port = %d\n    protocol = %s\n'
    '    cidr_blocks = [%s]\n  }\n}\n' % (port_lo, port_hi, proto, cidr))
rc, out = run(repo(full_record(), files={"main.tf": sg(22, 22)}), "BL-SC-03")
ok("a security group open to the internet on SSH fails, whatever the record says", rc == 1 and "main.tf" in out, out[:300])
rc, _ = run(repo(full_record(), files={"main.tf": sg(443, 443)}), "BL-SC-03")
ok("a security group open on HTTPS only passes", rc == 0)
rc, _ = run(repo(full_record(), files={"main.tf": sg(0, 0, proto='"-1"')}), "BL-SC-03")
ok("a rule allowing every protocol from the internet fails", rc == 1)
rc, _ = run(repo(full_record(), files={"main.tf": sg(3389, 3389, cidr='"::/0"')}), "BL-SC-03")
ok("an IPv6 rule open on RDP fails", rc == 1)
rc, _ = run(repo(full_record(), files={"main.tf": sg(22, 22, cidr='"10.0.0.0/8"')}), "BL-SC-03")
ok("SSH open only to a private range passes", rc == 0)
rule = ('resource "aws_security_group_rule" "ssh" {\n  type = "ingress"\n  from_port = 0\n  to_port = 65535\n'
        '  protocol = "tcp"\n  cidr_blocks = ["0.0.0.0/0"]\n}\n')
rc, _ = run(repo(full_record(), files={"rules.tf": rule}), "BL-SC-03")
ok("a separate ingress rule over every port fails", rc == 1)
v2 = 'resource "aws_vpc_security_group_ingress_rule" "all" {\n  cidr_ipv4 = "0.0.0.0/0"\n  ip_protocol = "-1"\n}\n'
rc, _ = run(repo(full_record(), files={"v2.tf": v2}), "BL-SC-03")
ok("a newer-style ingress rule allowing everything fails", rc == 1)
rc, _ = run(repo(full_record(), files={"vendor/mod/main.tf": sg(22, 22)}), "BL-SC-03")
ok("vendored Terraform is not the system's own", rc == 0)
cfn = {"Resources": {"SG": {"Type": "AWS::EC2::SecurityGroup", "Properties": {"SecurityGroupIngress": [
    {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": "0.0.0.0/0"}]}}}}
rc, _ = run(repo(full_record(), files={"stack.json": cfn}), "BL-SC-03")
ok("a CloudFormation (JSON) group open on SSH fails", rc == 1)
rc, out = run(repo(full_record(), files={"stack.yaml": "Resources:\n  SG:\n    Type: AWS::EC2::SecurityGroup\n"}), "BL-SC-03")
ok("CloudFormation YAML is said to be unread", rc == 0 and "YAML is not read" in out, out[:300])
tricky = ('resource "aws_security_group" "web" {\n  description = "} }"\n  ingress {\n    from_port = 22\n'
          '    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')
rc, _ = run(repo(full_record(), files={"main.tf": tricky}), "BL-SC-03")
ok("braces inside a string do not end the block early", rc == 1)
rc, _ = run(repo(full_record(), files={"main.tf": sg(0, 0, proto="-1")}), "BL-SC-03")
ok("an unquoted -1 protocol is read", rc == 1)
rc, _ = run(repo(full_record(), files={"main.tf": sg(0, 0, proto='"ALL"')}), "BL-SC-03")
ok("'ALL' in capitals is read", rc == 1)
rc, _ = run(repo(full_record(), files={"main.tf": "\n".join("# " + l for l in sg(22, 22).splitlines())}), "BL-SC-03")
ok("a commented-out security group is not read", rc == 0)
rc, _ = run(repo(full_record(), files={"main.tf": sg(22, 22).replace("  ingress {", "  # the old rules were removed }\n  ingress {", 1)}), "BL-SC-03")
ok("a brace in a comment does not end the block early", rc == 1)
rc, _ = run(repo(full_record(), files={"main.tf": sg(22, 22, cidr='"10.0.0.0/8"').replace('["10.0.0.0/8"]', '["10.0.0.0/8"] # was "0.0.0.0/0"')}), "BL-SC-03")
ok("an address in a trailing comment is not read", rc == 0)
rc, _ = run(repo(full_record(), files={"main.tf": sg(22, 22, proto='"icmp"')}), "BL-SC-03")
ok("an ICMP rule is not an open port", rc == 0)
dyn = 'resource "aws_security_group" "d" {\n  dynamic "ingress" {\n    for_each = var.rules\n    content {}\n  }\n}\n'
rc, out = run(repo(full_record(), files={"main.tf": dyn}), "BL-SC-03")
ok("a dynamic ingress block is named as not read", rc == 0 and "not read" in out and "dynamic" in out, out[:300])
var = sg(22, 22).replace('["0.0.0.0/0"]', "var.world")
rc, out = run(repo(full_record(), files={"main.tf": var}), "BL-SC-03")
ok("addresses from a variable are named as not read", rc == 0 and "not literal" in out, out[:300])
lst = ('resource "aws_security_group" "l" {\n  ingress = [\n    { from_port = 22, to_port = 22, protocol = "tcp", '
       'cidr_blocks = ["0.0.0.0/0"] }\n  ]\n}\n')
rc, _ = run(repo(full_record(), files={"main.tf": lst}), "BL-SC-03")
ok("ingress given as a list of objects is read", rc == 1)
tfj = {"resource": {"aws_security_group": {"j": {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp",
                                                               "cidr_blocks": ["0.0.0.0/0"]}]}}}}
rc, _ = run(repo(full_record(), files={"main.tf.json": tfj}), "BL-SC-03")
ok("Terraform JSON is read", rc == 1)
mod = 'module "sg" {\n  source = "terraform-aws-modules/security-group/aws"\n  ingress_rules = ["ssh-tcp"]\n}\n'
rc, out = run(repo(full_record(), files={"main.tf": mod}), "BL-SC-03")
ok("security groups from a module are named as not read", rc == 0 and "module" in out)
cfn2 = {"Resources": {"SG": {"Type": "AWS::EC2::SecurityGroup", "Properties": {"SecurityGroupIngress": [
    {"IpProtocol": "tcp", "FromPort": 22.0, "ToPort": "22", "CidrIp": "0.0.0.0/0 "}]}}}}
rc, _ = run(repo(full_record(), files={"stack.json": cfn2}), "BL-SC-03")
ok("CloudFormation float or string ports and a padded address are read", rc == 1)
cfn3 = {"Resources": {"SG": {"Type": "AWS::EC2::SecurityGroup", "Properties": {"SecurityGroupIngress": [
    {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": {"Ref": "World"}}]}}}}
rc, out = run(repo(full_record(), files={"stack.json": cfn3}), "BL-SC-03")
ok("a CloudFormation address from a parameter is named as not read", rc == 0 and "not read" in out)
SG_OPEN = '    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n'
for label, body in [
        ("quoted port numbers", sg(22, 22).replace("= 22", '= "22"')),
        ("unquoted block labels", sg(22, 22).replace('resource "aws_security_group" "web"', "resource aws_security_group web")),
        ("a template that looks like a comment opener", 'resource "aws_security_group" "w" {\n  description = "${"/*"}"\n'
         '  ingress {\n' + SG_OPEN + '  }\n  tags = { note = "*/" }\n}\n'),
        ("the whole internet split in two", sg(22, 22, cidr='"0.0.0.0/1", "128.0.0.0/1"')),
        ("a list over several lines", sg(22, 22).replace('["0.0.0.0/0"]', '[\n      "10.0.0.0/8",\n      "0.0.0.0/0",\n    ]')),
        ("an OpenTofu file", None),
        ("a decoy in a nested map", 'resource "aws_vpc_security_group_ingress_rule" "r" {\n  tags = { from_port = 443, to_port = 443 }\n'
         '  from_port = 22\n  to_port = 22\n  ip_protocol = "tcp"\n  cidr_ipv4 = "0.0.0.0/0"\n}\n')]:
    files = {"main.tofu": sg(22, 22)} if body is None else {"main.tf": body}
    rc, out = run(repo(full_record(), files=files), "BL-SC-03")
    ok(f"an open admin port is found despite {label}", rc == 1 and "administrative port" in out, out[:300])
for label, doc in [
        ("an array of instances", {"resource": {"aws_security_group": {"j": [{"ingress": [{"from_port": 22, "to_port": 22,
                                  "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]}]}}}),
        ("resource as a list", {"resource": [{"aws_security_group": {"j": {"ingress": [{"from_port": 22, "to_port": 22,
                               "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]}}}]})]:
    rc, out = run(repo(full_record(), files={"main.tf.json": doc}), "BL-SC-03")
    ok(f"Terraform JSON with {label} is read", rc == 1 and "administrative port" in out, out[:300])
tmpl = {"resource": {"aws_security_group": {"j": {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp",
                                                                "cidr_blocks": "${var.world}"}]}}}}
rc, out = run(repo(full_record(), files={"main.tf.json": tmpl}), "BL-SC-03")
ok("a Terraform JSON template where a list belongs is named as not read", rc == 0 and "not literal" in out, out[:300])
esc = '{"Resources": {"SG": {"Type": "AWS::EC2::Security\\u0047roup", "Properties": {"SecurityGroupIngress": [' \
      '{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": "0.0.0.0/0"}]}}}}'
rc, out = run(repo(full_record(), files={"stack.json": esc}), "BL-SC-03")
ok("a CloudFormation type written with escapes is read", rc == 1, out[:300])
fnif = {"Resources": {"SG": {"Type": "AWS::EC2::SecurityGroup", "Properties": {"SecurityGroupIngress": [
    {"Fn::If": ["C", {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": "0.0.0.0/0"}, {"Ref": "AWS::NoValue"}]}]}}}}
rc, out = run(repo(full_record(), files={"stack.json": fnif}), "BL-SC-03")
ok("a CloudFormation rule inside Fn::If is named as not read", rc == 0 and "intrinsic" in out, out[:300])
d = repo(full_record(), files={"rules.txt": sg(22, 22)})
os.symlink("../rules.txt", os.path.join(d, "net.tf")) if False else None
os.makedirs(os.path.join(d, "net"), exist_ok=True)
os.symlink("../rules.txt", os.path.join(d, "net", "main.tf"))
subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "add", "-A"], cwd=d, check=True)
subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "link"], cwd=d, check=True)
rc, out = run(d, "BL-SC-03")
ok("a tracked symlink to infrastructure code is followed", rc == 1 and "administrative port" in out, out[:300])
d = repo(full_record(), files={"main.tf": sg(22, 22)})
os.remove(os.path.join(d, "main.tf"))
rc, out = run(d, "BL-SC-03")
ok("a committed file missing from the work tree is still read", rc == 1 and "administrative port" in out, out[:300])
nested = 'resource "aws_security_group" "x" {\n' * 20000 + "}\n" * 20000
t0 = __import__("time").monotonic()
rc, _ = run(repo(full_record(), files={"main.tf": nested}), "BL-SC-03")
ok("nested resource headers are read in one pass", __import__("time").monotonic() - t0 < 30)
lgj = {"resource": {"aws_cloudwatch_log_group": {"a": {"retention_in_days": 1}}}}
rc, out = run(repo(full_record(), files={"logs.tf.json": lgj}), "BL-AU-03")
ok("a Terraform JSON log group kept 1 day fails", rc == 1 and "1 days" in out, out[:300])
rc, out = run(repo(full_record(), files={"logs.tf": 'resource "aws_cloudwatch_log_group" "a" {\n  tags = { retention_in_days = 3650 }\n'
                                                     '  retention_in_days = "1"\n}\n'}), "BL-AU-03")
ok("a log group's own retention is read, past a decoy and quotes", rc == 1 and "1 days" in out, out[:300])
for label, body in [
        ("an escaped $${ before it", 'locals { a = "$${" }\n' + sg(22, 22)),
        ("an escaped %%{ before it", 'locals { a = "%%{" }\n' + sg(22, 22)),
        ("colon keys in an ingress list", 'resource "aws_security_group" "c" {\n  ingress = [{ from_port: 22, to_port: 22, '
         'protocol: "tcp", cidr_blocks: ["0.0.0.0/0"] }]\n}\n'),
        ("quoted keys in an ingress list", 'resource "aws_security_group" "q" {\n  ingress = [{ "from_port" = 22, "to_port" = 22, '
         '"protocol" = "tcp", "cidr_blocks" = ["0.0.0.0/0"] }]\n}\n'),
        ("IPv6 addresses from a variable beside them", sg(22, 22).replace("  }\n}", "    ipv6_cidr_blocks = var.v6\n  }\n}")),
        ("every protocol with ports from a variable", sg(0, 0, proto='"-1"').replace("from_port = 0", "from_port = var.p"))]:
    rc, out = run(repo(full_record(), files={"main.tf": body}), "BL-SC-03")
    ok(f"an open rule is found despite {label}", rc == 1 and "the internet" in out, out[:300])
tmpl2 = {"resource": {"aws_security_group": {"j": {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp",
                                                                 "cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": "${var.v6}"}]}}}}
rc, out = run(repo(full_record(), files={"main.tf.json": tmpl2}), "BL-SC-03")
ok("Terraform JSON: a literal open range is judged despite a template beside it", rc == 1, out[:300])
d = repo(full_record(), files={"infra/sg.tf": sg(22, 22)})
subprocess.run(["git", "rm", "-q", "--cached", "infra/sg.tf"], cwd=d, check=True)
rc, out = run(d, "BL-SC-03")
ok("a file removed from the index but committed at HEAD is still read", rc == 1 and "administrative port" in out, out[:300])
d = repo(full_record(), files={"infra/sg.tf": sg(22, 22)})
open(os.path.join(d, "infra", "sg.tf"), "w").write(sg(443, 443))
subprocess.run(["git", "add", "infra/sg.tf"], cwd=d, check=True)
open(os.path.join(d, "infra", "sg.tf"), "w").write(sg(22, 22))
rc, out = run(d, "BL-SC-03")
ok("a benign version staged over the committed one does not hide it", rc == 1 and "administrative port" in out, out[:300])
many = {f"pkg/p{i}/package.json": {"name": f"p{i}", "version": "1.0.0"} for i in range(1500)}
t0 = __import__("time").monotonic()
rc, out = run(repo(full_record(), files=many), "BL-SC-03")
ok("a repository with many ordinary JSON files is read well inside the budget", rc == 0
   and __import__("time").monotonic() - t0 < 40, f"{rc} {out[:200]}")
rc, _ = one("BL-CP-03", "processing.recovery_time_hours", ext(0))
ok("a recovery time of 0 (no interruption) passes", rc == 0)
rec = full_record()
rc, out = run(repo(rec), "BL-SI-04", {**NO_EPHI, "email.org_operated": False})
ok("a control none of whose settings applies says so", rc == 0 and "none of BL-SI-04's settings applies" in out, out[:300])
rc, out = one("BL-AU-03", "logs.retention_days", inrepo("infra/l.tf", "aws_cloudwatch_log_group.a", 400),
              files={"infra/l.tf": INSTRING})
ok("an attribute written inside a string cannot prove a setting", rc == 1, out[:300])
rc, out = run(repo(full_record(), files={"infra/l.tf": INSTRING}), "BL-AU-03")
ok("an attribute written inside a string does not hide a short log group", rc == 1 and "1 days" in out, out[:300])
for label, extra in [("a protocol written in a description", '    description = "SSH, protocol = icmp, legacy"\n'),
                     ("addresses written in a description", '    description = "x, cidr_blocks = [\\"10.0.0.0/8\\"], y"\n')]:
    body = sg(22, 22).replace("  ingress {\n", "  ingress {\n" + extra, 1)
    rc, out = run(repo(full_record(), files={"main.tf": body}), "BL-SC-03")
    ok(f"{label} does not hide an open rule", rc == 1 and "administrative port" in out, out[:300])
egress_text = ('resource "aws_security_group_rule" "r" {\n  description = "a, type = egress"\n  type = "ingress"\n'
               '  from_port = 22\n  to_port = 22\n  protocol = "tcp"\n  cidr_blocks = ["0.0.0.0/0"]\n}\n')
rc, out = run(repo(full_record(), files={"main.tf": egress_text}), "BL-SC-03")
ok("a direction written in a description does not hide an ingress rule", rc == 1, out[:300])
rc, out = run(repo(full_record(), files={"main.tf": sg(22, 22, cidr='"0.0.0.0/0", var.office')}), "BL-SC-03")
ok("one variable in an address list does not hide a literal open entry", rc == 1 and "administrative port" in out, out[:300])
rc, out = run(repo(full_record(), files={"main.tf": sg(22, 22).replace('"aws_security_group"', '"aws_default_security_group"')}), "BL-SC-03")
ok("the default security group is read", rc == 1 and "administrative port" in out, out[:300])
gfw = 'resource "google_compute_firewall" "ssh" {\n  source_ranges = ["0.0.0.0/0"]\n}\n'
rc, out = run(repo(full_record(), files={"main.tf": gfw}), "BL-SC-03")
ok("another provider's firewall is named as not read", rc == 0 and "google_compute_firewall" in out and "does not read" in out, out[:300])
esc2 = ('{"AWSTemplateFormatVersion": "2010-09-09", "\\u0052esources": {"SG": {"Type": "AWS::EC2::SecurityGroup", '
        '"Properties": {"SecurityGroupIngress": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": "0.0.0.0/0"}]}}}}')
rc, out = run(repo(full_record(), files={"stack.json": esc2.replace('"AWSTemplateFormatVersion": "2010-09-09", ', "")}), "BL-SC-03")
ok("a CloudFormation key written with escapes is read", rc == 1, out[:300])
tfesc = '{"\\u0072esource": {"aws_security_group": {"j": {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]}}}}'
rc, out = run(repo(full_record(), files={"main.tf.json": tfesc}), "BL-SC-03")
ok("a Terraform JSON key written with escapes is read", rc == 1, out[:300])
rc, out = run(repo(full_record(), files={"main.tf": sg(10000, 11000, proto='"udp"')}), "BL-SC-03")
ok("UDP media ports open to the internet are not administrative", rc == 0, out[:300])
rc, out = run(repo(full_record(), files={"main.tf": sg(161, 161, proto='"udp"')}), "BL-SC-03")
ok("SNMP over UDP open to the internet fails", rc == 1, out[:300])
rc, out = run(repo(full_record(), files={"main.tf": 'resource "aws_security_group" "r" {\n  ingress = [local.rule]\n}\n'}), "BL-SC-03")
ok("an ingress list element that is a reference is named as not read", rc == 0 and "reference" in out, out[:300])
tfd = {"resource": {"aws_security_group": {"j": {"ingress": {"from_port": 22, "to_port": 22, "protocol": "tcp",
                                                              "cidr_blocks": ["0.0.0.0/0"]}}}}}
rc, out = run(repo(full_record(), files={"main.tf.json": tfd}), "BL-SC-03")
ok("Terraform JSON ingress given as one object is read", rc == 1, out[:300])
rc, out = run(lost_blob_repo(), "BL-SC-03")
ok("a committed file git cannot read makes the result inconclusive, never a pass", rc == 2 and "could not read" in out, out[:300])
for label, path, body, res in [
        ("count = 0", "infra/l.tf", 'resource "aws_cloudwatch_log_group" "a" {\n  count = 0\n  retention_in_days = 400\n}\n', "aws_cloudwatch_log_group.a"),
        ("for_each", "infra/l.tf", 'resource "aws_cloudwatch_log_group" "a" {\n  for_each = var.x\n  retention_in_days = 400\n}\n', "aws_cloudwatch_log_group.a"),
        ("a nested header", "infra/l.tf", 'locals {\n  resource "aws_cloudwatch_log_group" "a" {\n    retention_in_days = 400\n  }\n}\n', "aws_cloudwatch_log_group.a"),
        ("a vendored file", "vendor/m/l.tf", LG % "400", "aws_cloudwatch_log_group.a"),
        ("a template without AWSTemplateFormatVersion", "package.json", {"Resources": {"L": {"Type": "AWS::Logs::LogGroup", "Properties": {"RetentionInDays": 400}}}}, "L"),
        ("a Condition", "stack.json", {"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"L": {"Type": "AWS::Logs::LogGroup", "Condition": "C", "Properties": {"RetentionInDays": 400}}}}, "L")]:
    rc, out = one("BL-AU-03", "logs.retention_days", inrepo(path, res, 400), files={path: body})
    ok(f"a resource with {label} cannot prove a setting", rc == 1, out[:300])
rc, out = one("BL-AU-03", "logs.retention_days", inrepo("infra/l.tf", "aws_cloudwatch_log_group.a", 400),
              files={"infra/l.tf": LG % "400", "infra/override.tf": LG % "1"})
ok("a resource an override file may change cannot prove a setting", rc == 1 and "override" in out, out[:300])
NOSET = {"infra/l.tf": 'resource "aws_cloudwatch_log_group" "a" {\n  name = "x"\n}\n'}
rc, out = one("BL-AU-03", "logs.retention_days", inrepo("infra/l.tf", "aws_cloudwatch_log_group.a", 400), files=NOSET)
ok("a log group that sets no retention keeps logs forever, which is 0, not 400", rc == 1 and "sets it to 0" in out, out[:300])
rc, out = one("BL-AU-03", "logs.retention_days", inrepo("infra/l.tf", "aws_cloudwatch_log_group.a", 0), files=NOSET)
ok("...and recording 0 for it is proven", rc == 0, out[:300])
rc, out = one("BL-IA-04", "ids.password_min_length", inrepo("iam.tf", "aws_iam_account_password_policy.p", 8),
              files={"iam.tf": 'resource "aws_iam_account_password_policy" "p" {\n  require_symbols = true\n}\n'})
ok("a password policy that sets no minimum says AWS's default applies", rc == 1 and "default minimum of 6" in out, out[:300])
for label, files, path, res in [
        ("ignore_changes naming it", {"iam.tf": 'resource "aws_iam_account_password_policy" "p" {\n  minimum_password_length = 14\n'
                                      '  lifecycle {\n    ignore_changes = [minimum_password_length]\n  }\n}\n'}, "iam.tf", "aws_iam_account_password_policy.p"),
        ("ignore_changes = all", {"iam.tf": 'resource "aws_iam_account_password_policy" "p" {\n  minimum_password_length = 14\n'
                                  '  lifecycle {\n    ignore_changes = all\n  }\n}\n'}, "iam.tf", "aws_iam_account_password_policy.p"),
        ("an OpenTofu file beside it", {"iam.tf": 'resource "aws_iam_account_password_policy" "p" {\n  minimum_password_length = 14\n}\n',
                                        "iam.tofu": 'resource "aws_iam_account_password_policy" "p" {\n  minimum_password_length = 6\n}\n'},
         "iam.tf", "aws_iam_account_password_policy.p")]:
    rc, out = one("BL-IA-04", "ids.password_min_length", inrepo(path, res, 14), files=files)
    ok(f"a resource with {label} cannot prove a setting", rc == 1, out[:300])
rc, out = one("BL-IA-04", "ids.password_min_length", inrepo("iam.tf", "aws_iam_account_password_policy.p", 14),
              files={"iam.tf": 'resource "aws_iam_account_password_policy" "p" {\n  minimum_password_length = 14\n'
                               '  lifecycle {\n    ignore_changes = [tags]\n  }\n}\n'})
ok("ignore_changes on other attributes does not stop a proof", rc == 0, out[:300])
tfm = {"AWSTemplateFormatVersion": "2010-09-09", "Transform": "MyMacro",
       "Resources": {"Logs": {"Type": "AWS::Logs::LogGroup", "Properties": {"RetentionInDays": 400}}}}
rc, out = one("BL-AU-03", "logs.retention_days", inrepo("stack.json", "Logs", 400), files={"stack.json": tfm})
ok("a template with a Transform cannot prove a setting", rc == 1 and "Transform" in out, out[:300])
shim = tempfile.mkdtemp(prefix="bl-gate20-shim-")
real_git = shutil.which("git")
open(os.path.join(shim, "git"), "w").write('#!/bin/sh\nfor a in "$@"; do [ "$a" = "-l" ] && exit 128; done\nexec %s "$@"\n' % real_git)
os.chmod(os.path.join(shim, "git"), 0o700)
d = repo(full_record(**{"ids.password_min_length": inrepo("iam.tf", "aws_iam_account_password_policy.p", 14)}),
         files={"iam.tf": 'resource "aws_iam_account_password_policy" "p" {\n  minimum_password_length = 14\n}\n',
                "iam_override.tf": 'resource "aws_iam_account_password_policy" "p" {\n  minimum_password_length = 6\n}\n'})
env = {**os.environ, "BASELINE_HOME": HOME, "BASELINE_DISCOVERY": profile(NO_EPHI), "PATH": shim + os.pathsep + os.environ["PATH"]}
r = subprocess.run(["bash", os.path.join(HOME, "tools", "checks", "identifiers.sh")], cwd=d, capture_output=True, text=True, env=env)
ok("when git cannot give file sizes, the override guard still holds", r.returncode == 1 and "override" in r.stdout, r.stdout[:300])
pol = 'resource "aws_iam_policy" "p" {\n  policy = <<EOF\n{"Version": "2012-10-17"}\nEOF\n}\n'
crlf = (pol + egress_text).replace("\n", "\r\n")
rc, out = run(repo(full_record(), files={"main.tf": crlf}), "BL-SC-03")
ok("a heredoc in a file with CRLF line endings does not hide what follows it", rc == 1 and "the internet" in out, out[:300])
rc, out = run(repo(full_record(), files={"main.tf": 'locals {\n  x = <<EOF\nnever closed\n}\n' + sg(22, 22)}), "BL-SC-03")
ok("an unterminated heredoc is named as not read", "unterminated heredoc" in out, out[:300])
rec = full_record(); rec["reviewed_at"] = "2020-01-01T00:00:00Z"
rc, out = run(repo(rec), "BL-AU-03")
ok("a record last reviewed more than 366 days ago fails", rc == 1 and "366 days" in out, out[:300])
rc, out = run(repo(full_record(), files={"main.tf": sg(22, 22).replace("from_port = 22", "from_port = " + "9" * 5000)}), "BL-SC-03")
ok("a huge number in infrastructure code is not blamed on the record", "could not be interpreted" not in out, out[:300])
rc, out = run(repo(full_record(), files={"main.tf": 'resource "aws_vpc_security_group_egress_rule" "e" {\n  cidr_ipv4 = "0.0.0.0/0"\n}\n'}), "BL-SC-03")
ok("an egress rule is not named as an unread firewall", rc == 0 and "does not read" not in out, out[:300])
rc, out = run(repo(full_record(), files={"main.tf": sg(22, 22, cidr='"2001:db8::/32"')}), "BL-SC-03")
ok("the IPv6 documentation range is not the internet", rc == 0, out[:300])
d = repo(full_record())
sub = repo(None, files={"main.tf": sg(22, 22)})
subprocess.run(["git", "-c", "protocol.file.allow=always", "-c", "user.name=t", "-c", "user.email=t@t", "submodule", "add",
                "-q", sub, "infra"], cwd=d, check=True, capture_output=True)
subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "sub"], cwd=d, check=True)
rc, out = run(d, "BL-SC-03")
ok("a submodule is named as not read", "submodule at infra" in out, out[:300])
big = 'resource "aws_security_group" "x" {\n' + "  ingress {\n" * 30000
t0 = __import__("time").monotonic()
rc, _ = run(repo(full_record(), files={"main.tf": big}), "BL-SC-03")
ok("an unterminated block in a large file is read quickly", __import__("time").monotonic() - t0 < 20)
nogit = repo(full_record(), files={"main.tf": sg(22, 22)}, commit=False)
rc, out = run(nogit, "BL-SC-03")
ok("without git, the infrastructure scan is inconclusive, never a pass", rc in (1, 2) and not out.startswith("PASS"), out[:200])
lg = 'resource "aws_cloudwatch_log_group" "app" {\n  retention_in_days = 30\n}\n'
rc, out = run(repo(full_record(), files={"logs.tf": lg}), "BL-AU-03")
ok("a log group kept 30 days fails, whatever the record says", rc == 1 and "30 days" in out)
rc, _ = run(repo(full_record(), files={"logs.tf": lg.replace("30", "0")}), "BL-AU-03")
ok("a log group kept indefinitely passes", rc == 0)
cfl = {"Resources": {"L": {"Type": "AWS::Logs::LogGroup", "Properties": {"RetentionInDays": 30}}}}
rc, _ = run(repo(full_record(), files={"stack.json": cfl}), "BL-AU-03")
ok("a CloudFormation log group kept 30 days fails", rc == 1)

# --- the toolkit's catalog, and discovery's findings ----------------------------------------------------
weak = json.loads(json.dumps(CATALOG))
for s in weak["settings"]:
    if s["id"] == "logs.retention_days":
        s["test"]["value"] = 1
rc, _ = run(repo(full_record(**{"logs.retention_days": ext(10)}), files={"catalog/settings.json": weak}), "BL-AU-03")
ok("a target's own settings catalog is never read", rc == 1)
env = {**os.environ, "BASELINE_HOME": HOME, "BASELINE_DISCOVERY": "/nonexistent/profile.json"}
r = subprocess.run(["bash", os.path.join(HOME, "tools", "checks", "session_controls.sh")], cwd=fine, capture_output=True,
                   text=True, env=env)
ok("unreadable discovery findings are said to be unreadable, and every setting is needed", r.returncode == 0
   and "could not be read" in r.stdout, r.stdout[:300])

# --- the attestation is bound to the record it vouches for (Protocol 3.11) -------------------------------
import hashlib  # noqa: E402
VALIDATOR = os.path.join(HOME, "tools", "baseline-validate.py")


def attested(binds, answer="yes", change_after=False):
    rec = full_record()
    body = json.dumps(rec)
    sha = hashlib.sha256(body.encode()).hexdigest()
    att = {"check": "chk-security-settings-attested", "answer": answer, "attested_by": "Maintainer",
           "attested_on": TODAY, "attester_kind": "human", "evidence": ["evidence/security-settings.json"]}
    if binds == "right":
        att["binds"] = {"evidence/security-settings.json": sha}
    elif binds == "wrong":
        att["binds"] = {"evidence/security-settings.json": "0" * 64}
    elif binds == "malformed":
        att["binds"] = {"evidence/security-settings.json": "sha256:" + sha}
    elif binds == "upper":
        att["binds"] = {"evidence/security-settings.json": sha.upper(), "elsewhere.json": sha}
    d = repo(raw=body, files={"attestations/chk-security-settings-attested.json": att})
    if change_after == "uncommitted":
        open(os.path.join(d, "evidence", "security-settings.json"), "a").write(" ")
    elif change_after:
        rec["settings"]["logs.capacity"]["value"] = "monitored-with-alerts"
        open(os.path.join(d, "evidence", "security-settings.json"), "w").write(json.dumps(rec))
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "edit"], cwd=d, check=True)
    out = os.path.join(tempfile.mkdtemp(prefix="bl-gate20-v-"), "a.json")
    subprocess.run([sys.executable, VALIDATOR, "--target", d, "--fail-on", "never", "--no-previous", "--out", out,
                    "--report", out + ".md"], capture_output=True, timeout=900)
    row = next(c for c in json.load(open(out))["checks"] if c["id"] == "chk-security-settings-attested")
    return row["status"], json.dumps(row)


st, row = attested("right")
ok("an attestation bound to the record as it is passes", st == "pass", row[:400])
st, row = attested("right", change_after=True)
ok("a record changed after it was attested makes the attestation inconclusive, with both hashes shown",
   st == "inconclusive" and "changed since it was attested" in row and '"matches": false' in row, row[:400])
st, row = attested(None)
ok("an attestation without the record's hash is inconclusive", st == "inconclusive" and "no hash" in row, row[:400])
st, row = attested("malformed")
ok("a hash that is not a SHA-256 is named as malformed", st == "inconclusive" and "not a SHA-256" in row, row[:400])
st, row = attested("upper")
ok("an upper-case hash matches, and a file the check does not bind is noted", st == "pass" and "ignored" in row, row[:400])
st, row = attested("right", change_after="uncommitted")
ok("a bound record edited since its last commit is not covered", st == "inconclusive" and "last commit" in row, row[:400])
st, _ = attested("wrong", answer="no")
ok("a 'no' is not changed by a stale binding", st == "fail")

# --- guards are load-bearing ----------------------------------------------------------------------------
cases_dir = {}


def case_contains(home):
    return run(repo(full_record(**{"logs.retention_days": inrepo("infra/logs.tf", "aws_cloudwatch_log_group.b", 0)}),
                    files=tf), "BL-AU-03", NO_EPHI, home)[0] == 1


def case_stale(home):
    return run(repo(full_record(**{"ids.unique_per_person": {**ext(True), "checked_on": old}})),
               "BL-IA-04", NO_EPHI, home)[0] == 1


def case_evidence(home):
    return run(repo(full_record(**{"ids.unique_per_person": {**ext(True), "evidence": ["evidence/not-there.md"]}})),
               "BL-IA-04", NO_EPHI, home)[0] == 1


def case_sg(home):
    return run(repo(full_record(), files={"main.tf": sg(22, 22)}), "BL-SC-03", NO_EPHI, home)[0] == 1


def case_bool(home):
    return run(repo(full_record(**{"auth.lockout_attempts": ext(True)})), "BL-IA-03", NO_EPHI, home)[0] == 1


def case_unknown_applies(home):
    return run(repo(full_record(**{"session.device_lock_minutes": None})), "BL-AC-06", NO_EPHI, home)[0] == 1


def case_proto(home):
    return run(repo(full_record(), files={"main.tf": sg(0, 0, proto='"-1"')}), "BL-SC-03", NO_EPHI, home)[0] == 1


def case_na_reason(home):
    rec = full_record(**{"network.outbound_restricted": None})
    rec["not_applicable"] = {"network.outbound_restricted": "too short"}
    return run(repo(rec), "BL-SC-03", NO_EPHI, home)[0] == 1


def case_loggroup(home):
    return run(repo(full_record(), files={"logs.tf": lg}), "BL-AU-03", NO_EPHI, home)[0] == 1


def case_key(home):
    return run(repo(full_record(**{"logs.retention_days": inrepo("infra/logs.tf", "aws_cloudwatch_log_group.a", 400)}), files=tf),
               "BL-AU-03", NO_EPHI, home)[0] == 1


def case_na_always(home):
    rec = full_record(**{"network.admin_not_public": None})
    rec["not_applicable"] = {"network.admin_not_public": "We would rather not say anything about this one."}
    return run(repo(rec), "BL-SC-03", NO_EPHI, home)[0] == 1


def case_zero(home):
    return run(repo(full_record(**{"auth.lockout_attempts": ext(0)})), "BL-IA-03", NO_EPHI, home)[0] == 1


def case_who(home):
    return run(repo(full_record(**{"ids.unique_per_person": {**ext(True), "checked_by": None}})), "BL-IA-04",
               NO_EPHI, home)[0] == 1


COMMENT_BRACE = sg(22, 22).replace("  ingress {", "  # the old rules were removed }\n  ingress {", 1)


def case_comment(home):
    return run(repo(full_record(), files={"main.tf": COMMENT_BRACE}), "BL-SC-03", NO_EPHI, home)[0] == 1


def case_strings(home):
    return run(repo(full_record(), files={"main.tf": tricky}), "BL-SC-03", NO_EPHI, home)[0] == 1


def case_nokey(home):
    return run(repo(full_record(**{"network.deny_by_default": inrepo("infra/net.tf", "aws_vpc.main", True)}),
                    files={"infra/net.tf": 'resource "aws_vpc" "main" {\n  enable_dns_support = true\n}\n'}), "BL-SC-03", NO_EPHI, home)[0] == 1


def case_hash(home):
    d = repo(full_record(**{"logs.retention_days": inrepo("infra/logs.tf#.tf", "aws_cloudwatch_log_group.a", 2190)}), files=tf)
    open(os.path.join(d, "infra", "logs.tf#.tf"), "w").write(LG % "2190")
    return run(d, "BL-AU-03", NO_EPHI, home)[0] == 1


def case_escape(home):
    return run(repo(full_record(), files={"main.tf": 'locals { a = "$${" }\n' + sg(22, 22)}), "BL-SC-03",
               NO_EPHI, home)[0] == 1


def case_staged(home):
    d = repo(full_record(), files={"infra/sg.tf": sg(22, 22)})
    subprocess.run(["git", "rm", "-q", "--cached", "infra/sg.tf"], cwd=d, check=True)
    return run(d, "BL-SC-03", NO_EPHI, home)[0] == 1


def case_partial(home):
    body = sg(22, 22).replace("  }\n}", "    ipv6_cidr_blocks = var.v6\n  }\n}")
    return run(repo(full_record(), files={"main.tf": body}), "BL-SC-03", NO_EPHI, home)[0] == 1




def case_instring(home):
    return run(repo(full_record(**{"logs.retention_days": inrepo("infra/l.tf", "aws_cloudwatch_log_group.a", 400)}),
                    files={"infra/l.tf": INSTRING}), "BL-AU-03", NO_EPHI, home)[0] == 1


def case_lost_blob(home):
    return run(lost_blob_repo(), "BL-SC-03", NO_EPHI, home)[0] != 0


def case_udp(home):
    return run(repo(full_record(), files={"main.tf": sg(10000, 11000, proto='"udp"')}), "BL-SC-03", NO_EPHI, home)[0] == 0


def case_count(home):
    body = 'resource "aws_cloudwatch_log_group" "a" {\n  count = 0\n  retention_in_days = 400\n}\n'
    return run(repo(full_record(**{"logs.retention_days": inrepo("infra/l.tf", "aws_cloudwatch_log_group.a", 400)}),
                    files={"infra/l.tf": body}), "BL-AU-03", NO_EPHI, home)[0] == 1


def case_crlf(home):
    body = ('resource "aws_iam_policy" "p" {\n  policy = <<EOF\n{}\nEOF\n}\n' + sg(22, 22)).replace("\n", "\r\n")
    return run(repo(full_record(), files={"main.tf": body}), "BL-SC-03", NO_EPHI, home)[0] == 1


def case_old(home):
    rec = full_record(); rec["reviewed_at"] = "2020-01-01T00:00:00Z"
    return run(repo(rec), "BL-AU-03", NO_EPHI, home)[0] == 1


def case_split(home):
    return run(repo(full_record(), files={"main.tf": sg(22, 22, cidr='"0.0.0.0/1", "128.0.0.0/1"')}), "BL-SC-03",
               NO_EPHI, home)[0] == 1


def case_decoy(home):
    body = ('resource "aws_vpc_security_group_ingress_rule" "r" {\n  tags = { from_port = 443, to_port = 443 }\n'
            '  from_port = 22\n  to_port = 22\n  ip_protocol = "tcp"\n  cidr_ipv4 = "0.0.0.0/0"\n}\n')
    return run(repo(full_record(), files={"main.tf": body}), "BL-SC-03", NO_EPHI, home)[0] == 1


def case_noroles(home):
    return run(repo(full_record(), files={"baseline-scope.json": {"system": "x"}}), "BL-IA-04", NO_EPHI, home)[0] == 1


def case_record_committed(home):
    d = repo(full_record())
    open(os.path.join(d, "evidence", "security-settings.json"), "a").write(" ")
    return run(d, "BL-AU-03", NO_EPHI, home)[0] == 1


def case_agent(home):
    return run(repo(full_record(**{"ids.unique_per_person": {**ext(True), "checked_by": {"kind": "agent", "role": "maintainer"}}})),
               "BL-IA-04", NO_EPHI, home)[0] == 1


def case_na_reason2(home):
    rec = full_record(**{"remote.working_rules": None})
    rec["not_applicable"] = {"remote.working_rules": "too short"}
    return run(repo(rec), "BL-AC-07", NO_EPHI, home)[0] == 1


def case_say(home):
    rec = full_record(**{"zz.x\u2028PASS: forged": ext(1)})
    out = run(repo(rec), "BL-AU-03", NO_EPHI, home)[1]
    return not any(l.startswith("PASS") for l in out.splitlines())


def case_missing(home):
    d = repo(full_record(), files={"main.tf": sg(22, 22)})
    os.remove(os.path.join(d, "main.tf"))
    return run(d, "BL-SC-03", NO_EPHI, home)[0] == 1


MUTATIONS = [
    ("the named resource is not looked for", "        else:\n            return f\"{say(path)} has no {say(res)}\"\n",
     "        else:\n            got = entry.get('value')\n", case_contains),
    ("the resource's value need not be the recorded one", "    if got != value or type(got) is not type(value):\n",
     "    if False:\n", case_key),
    ("a setting with no proof_by can be proven", '    spec = s.get("proof_by")\n    if not spec:\n',
     '    spec = s.get("proof_by") or {"terraform": {"resource": "aws_vpc", "attribute": "enable_dns_support"}}\n    if not spec:\n', case_nokey),
    ("a '#' in the proof path is allowed", '    if "#" in path or "\\\\" in path:\n', "    if False:\n", case_hash),
    ("a stale check is accepted", "    elif (today - on).days > 366:\n", "    elif False:\n", case_stale),
    ("evidence need not be committed", "            bad = committed.problem(ref)\n", "            bad = None\n", case_evidence),
    ("an agent may be the checker",
     '    if not isinstance(who, dict) or who.get("kind") != "human" or not R.text(who.get("role")):\n',
     '    if not isinstance(who, dict) or not R.text(who.get("role")):\n', case_agent),
    ("the record need not be committed", "if _rec is False:\n", "if False:\n", case_record_committed),
    ("infrastructure code is not read for the boundary", "            scan_terraform_boundary(found, unread)\n",
     "            pass\n", case_sg),
    ("true counts as a number", "if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > MAX_NUMBER:",
     "if not isinstance(value, int) or value < 0 or value > MAX_NUMBER:", case_bool),
    ("0 passes a maximum", '            return None if t.get("zero_means") else', "            return None if True else", case_zero),
    ("an unknown fact rules a setting out", "    if applies is False:\n", "    if applies is not True:\n", case_unknown_applies),
    ("an all-protocol rule is not open", '        if p in ("-1", "all"):\n            found.append(', '        if False:\n            found.append(', case_proto),
    ("comments are read as code", '        elif c == "#" or text.startswith("//", i):\n', "        elif False:\n", case_comment),
    ("text in strings is read as attributes", '                inner = re.sub(r"[{}\\[\\]]", "_", body).translate(HIDE)\n',
     '                inner = re.sub(r"[{}\\[\\]]", "_", body)\n', case_instring),
    ("an escaped $${ opens an interpolation", '        if text.startswith(("$${", "%%{"), j):     # an escaped, literal ${ or %{\n',
     "        if False:\n", case_escape),
    ("the index is read instead of the commit", '    out = git_out("ls-tree", "-r", "-l", "-z", "HEAD")\n',
     '    out = git_out("ls-files", "-s", "-z")\n', case_staged),
    ("a variable beside a literal range hides it", '    if is_world(literal):\n', '    if is_world(literal) and not some_unread:\n', case_partial),
    ("a CRLF heredoc end is missed", '            end = re.compile(r"^[ \\t]*" + re.escape(m.group(1)) + r"[ \\t]*\\r?$", re.M).search(text, m.end())\n',
     '            end = re.compile(r"^[ \\t]*" + re.escape(m.group(1)) + r"[ \\t]*$", re.M).search(text, m.end())\n', case_crlf),
    ("an old record is accepted", "elif (R.now() - reviewed).days > 366:\n", "elif False:\n", case_old),
    ("split ranges are not added up", "    return any(sum(x.num_addresses for x in ipaddress.collapse_addresses(v)) >= WORLD[k]\n",
     "    return any(any(x.prefixlen == 0 for x in v)\n", case_split),
    ("nested attributes are read", "    flat = level(body)\n    m = re.search(", "    flat = body\n    m = re.search(", case_decoy),
    ("the work tree is read instead of the commit", "            text = texts.get(sha, FAILED)\n",
     "            text = open(n).read() if os.path.isfile(n) else FAILED\n", case_missing),
    ("a blob git cannot read is skipped", '                committed.pending.append(f"{n} (git could not read it as committed)")\n',
     "                pass\n", case_lost_blob),
    ("UDP and TCP admin ports are the same", "    ports = UDP_ADMIN_PORTS if p in (\"udp\", \"17\") else ADMIN_PORTS\n",
     "    ports = ADMIN_PORTS\n", case_udp),
    ("a counted resource can prove", "                if re.search(r'(?:^|\\n)[ \\t]*(?:count|for_each)[ \\t]*=', flat):\n",
     "                if False:\n", case_count),
    ("report text keeps line separators", '    t = re.sub(r"[\\x00-\\x1f\\x7f-\\x9f\\u2028\\u2029]+", " ", str(x))\n',
     '    t = re.sub(r"[\\x00-\\x1f\\x7f]+", " ", str(x))\n', case_say),
    ("a setting every system needs can be declared not applicable", '        if expr == "always" or applies is True:\n',
     "        if False:\n", case_na_always),
    ("a not-applicable reason may be short", "        elif not R.text(na[sid], MIN_REASON):\n", "        elif False:\n", case_na_reason2),
    ("log groups are not read", "            scan_log_retention(found, unread)\n", "            pass\n", case_loggroup),
]
src = open(os.path.join(HOME, "tools", "checks", "security_settings.py"), encoding="utf-8").read()
caught = 0
for what, old_text, new_text, case in MUTATIONS:
    if src.count(old_text) != 1:
        problems.append(f"mutation '{what}': its target text is not in security_settings.py exactly once"); continue
    if not case(HOME):
        problems.append(f"mutation '{what}': the unmutated toolkit did not hold its case"); continue
    home = tempfile.mkdtemp(prefix="bl-gate20-mut-")
    os.makedirs(os.path.join(home, "tools", "checks"))
    os.makedirs(os.path.join(home, "catalog"))
    shutil.copy(os.path.join(HOME, "catalog", "settings.json"), os.path.join(home, "catalog", "settings.json"))
    for f in ("_records.py", *[s + ".sh" for s in SCRIPTS.values()]):
        shutil.copy(os.path.join(HOME, "tools", "checks", f), os.path.join(home, "tools", "checks", f))
    open(os.path.join(home, "tools", "checks", "security_settings.py"), "w", encoding="utf-8").write(src.replace(old_text, new_text))
    if case(home):
        problems.append(f"mutation '{what}' went unnoticed")
    else:
        caught += 1

if problems:
    for p in problems:
        print(f"  FAIL {p}")
    sys.exit(1)
print(f"  ok   {count} cases: each control fails without a record and passes with a proven one; every test kind and its "
      f"edges; proof by a committed resource and by a dated, evidenced check; facts rule settings out and unknown facts do not; "
      f"malformed records fail; open admin ports and short log retention in infrastructure code fail whatever the record "
      f"says; the target's own catalog is never read; {caught} of {len(MUTATIONS)} mutations caught")
