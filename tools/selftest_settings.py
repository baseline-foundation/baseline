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
import os
import shutil
import subprocess
import sys
import tempfile

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = {"BL-AU-03": "log_protection", "BL-SC-03": "boundary_protection", "BL-AC-06": "session_controls",
           "BL-IA-03": "auth_hardening", "BL-IA-04": "identifiers"}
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


def good_value(s):
    t = s["test"]
    return {"min": t.get("value"), "max": t.get("value"), "true": True}.get(t["kind"], (t.get("values") or [None])[0])


def full_record(**over):
    """A record where every catalog setting is set elsewhere, checked today, with committed evidence."""
    settings = {s["id"]: {"value": good_value(s), "where": "Provider console", "checked_on": TODAY,
                          "evidence": ["evidence/console.md"]} for s in CATALOG["settings"]}
    # health data unknown means six years of log retention; give the full value
    settings["logs.retention_days"]["value"] = 2190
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


ext = lambda v: {"value": v, "where": "Provider console", "checked_on": TODAY, "evidence": ["evidence/console.md"]}
rc, out = one("BL-AU-03", "logs.retention_days", ext(180))
ok("a retention below 365 days fails", rc == 1 and "at least 365" in out, out[:300])
rc, _ = one("BL-AU-03", "logs.retention_days", ext(0))
ok("retention 0 (kept indefinitely) passes", rc == 0)
rc, out = one("BL-AU-03", "logs.retention_days", ext(400), facts={"data.ephi": True})
ok("with health data, six years are required", rc == 1 and "2190" in out)
rc, out = one("BL-AU-03", "logs.retention_days", ext(400), facts={})
ok("health data unknown counts as health data, and says so", rc == 1 and "not known" in out, out[:400])
rc, _ = one("BL-AU-03", "logs.retention_days", ext(400), facts=NO_EPHI)
ok("without health data, 400 days pass", rc == 0)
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
rc, _ = one("BL-IA-04", "ids.password_min_length", ext(8))
ok("an 8-character minimum fails", rc == 1)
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
rec = full_record(**{"session.use_notice_shown": None})
rec["not_applicable"] = {"session.use_notice_shown": "too short"}
rc, _ = run(repo(rec), "BL-AC-06")
ok("a not-applicable reason under 20 characters fails", rc == 1)
rec["not_applicable"] = {"session.use_notice_shown": "Nobody signs in anywhere: the system has no sign-in of any kind."}
rc, out = run(repo(rec), "BL-AC-06")
ok("a not-applicable setting with a reason passes and is shown", rc == 0 and "declared not applicable" in out)
rec = full_record()
rec["not_applicable"] = {"auth.lockout_attempts": "Both recorded and ruled out, which cannot be."}
rc, _ = run(repo(rec), "BL-IA-03")
ok("a setting both recorded and not applicable fails", rc == 1)
rec = full_record(**{"logs.made_up": ext(1)})
rc, out = run(repo(rec), "BL-AU-03")
ok("a setting id the catalog does not know fails", rc == 1 and "logs.made_up" in out)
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
inrepo = lambda path, text, v=2190: {"value": v, "where": "repository", "proof": {"path": path, "contains": text}}
tf = {"infra/logs.tf": 'resource "aws_cloudwatch_log_group" "a" {\n  retention_in_days = 0\n}\n'}
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("infra/logs.tf", "retention_in_days = 0", 0), files=tf)
ok("proof by text in a committed file passes", rc == 0)
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("infra/logs.tf", "retention_in_days = 3650", 3650), files=tf)
ok("proof whose text the file does not contain fails", rc == 1)
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("infra/missing.tf", "x = 1"), files=tf)
ok("proof naming a missing file fails", rc == 1)
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("../etc/passwd", "root"), files=tf)
ok("proof outside the repository fails", rc == 1)
rc, _ = one("BL-AU-03", "logs.retention_days", inrepo("/etc/hostname", "a"), files=tf)
ok("proof by an absolute path fails", rc == 1)
d = repo(full_record(**{"logs.retention_days": inrepo("infra/logs.tf", "retention_in_days = 0", 0)}), files=tf)
open(os.path.join(d, "infra", "logs.tf"), "a").write("# changed after the commit\n")
rc, _ = run(d, "BL-AU-03")
ok("proof in a file changed since its commit fails", rc == 1)
rc, _ = one("BL-AU-03", "logs.retention_days", {"value": 2190, "where": "repository"})
ok("'repository' without proof fails", rc == 1)

# --- proof elsewhere -----------------------------------------------------------------------------------
old = (dt.date.today() - dt.timedelta(days=400)).isoformat()
rc, _ = one("BL-IA-04", "ids.unique_per_person", {"value": True, "where": "Provider console", "evidence": ["evidence/console.md"]})
ok("no checked_on date fails", rc == 1)
rc, _ = one("BL-IA-04", "ids.unique_per_person", {"value": True, "where": "Provider console", "checked_on": old, "evidence": ["evidence/console.md"]})
ok("a check more than 366 days old fails", rc == 1)
rc, _ = one("BL-IA-04", "ids.unique_per_person", {"value": True, "where": "Provider console", "checked_on": "2999-01-01", "evidence": ["evidence/console.md"]})
ok("a check dated in the future fails", rc == 1)
rc, _ = one("BL-IA-04", "ids.unique_per_person", {"value": True, "where": "Provider console", "checked_on": TODAY})
ok("no evidence fails", rc == 1)
rc, _ = one("BL-IA-04", "ids.unique_per_person", {"value": True, "where": "Provider console", "checked_on": TODAY, "evidence": ["evidence/not-there.md"]})
ok("evidence that is not committed fails", rc == 1)
rc, _ = one("BL-IA-04", "ids.unique_per_person", {"value": True, "where": "Provider console", "checked_on": TODAY, "evidence": ["https://docs.example.com/accounts"]})
ok("an https address is accepted as evidence", rc == 0)
rc, _ = one("BL-IA-04", "ids.unique_per_person", {"value": True, "where": "Provider console", "checked_on": TODAY, "evidence": ["http://docs.example.com/x"]})
ok("a plain http address is not", rc == 1)
rc, _ = one("BL-IA-04", "ids.unique_per_person", {"value": True, "where": "", "checked_on": TODAY, "evidence": ["evidence/console.md"]})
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
lg = 'resource "aws_cloudwatch_log_group" "app" {\n  retention_in_days = 30\n}\n'
rc, out = run(repo(full_record(), files={"logs.tf": lg}), "BL-AU-03")
ok("a log group kept 30 days fails, whatever the record says", rc == 1 and "30 days" in out)
rc, _ = run(repo(full_record(), files={"logs.tf": lg.replace("30", "0")}), "BL-AU-03")
ok("a log group kept indefinitely passes", rc == 0)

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

# --- guards are load-bearing ----------------------------------------------------------------------------
cases_dir = {}


def case_unknown_ephi(home):
    return run(repo(full_record(**{"logs.retention_days": ext(400)})), "BL-AU-03", {}, home)[0] == 1


def case_contains(home):
    return run(repo(full_record(**{"logs.retention_days": inrepo("infra/logs.tf", "retention_in_days = 3650", 3650)}),
                    files=tf), "BL-AU-03", NO_EPHI, home)[0] == 1


def case_stale(home):
    return run(repo(full_record(**{"ids.unique_per_person": {"value": True, "where": "Provider console",
                                                             "checked_on": old, "evidence": ["evidence/console.md"]}})),
               "BL-IA-04", NO_EPHI, home)[0] == 1


def case_evidence(home):
    return run(repo(full_record(**{"ids.unique_per_person": {"value": True, "where": "Provider console", "checked_on": TODAY,
                                                             "evidence": ["evidence/not-there.md"]}})),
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
    rec = full_record(**{"session.use_notice_shown": None})
    rec["not_applicable"] = {"session.use_notice_shown": "too short"}
    return run(repo(rec), "BL-AC-06", NO_EPHI, home)[0] == 1


def case_loggroup(home):
    return run(repo(full_record(), files={"logs.tf": lg}), "BL-AU-03", NO_EPHI, home)[0] == 1


MUTATIONS = [
    ("an unknown fact does not raise the bar", 'if FACTS.get(st["fact"]) is not False:     # unknown counts as true',
     'if FACTS.get(st["fact"]) is True:     # unknown counts as true', case_unknown_ephi),
    ("proof text is not looked for", "        if needle not in body:\n", "        if False:\n", case_contains),
    ("a stale check is accepted", "        elif (today - on).days > 366:\n", "        elif False:\n", case_stale),
    ("evidence need not be committed", "                bad = committed.problem(ref)\n", "                bad = None\n", case_evidence),
    ("infrastructure code is not read for the boundary", "    problems += scan_boundary()\n", "    pass\n", case_sg),
    ("true counts as a number", "if isinstance(value, bool) or not isinstance(value, int) or value < 0:",
     "if not isinstance(value, int) or value < 0:", case_bool),
    ("an unknown fact rules a setting out", "    if applies is False:\n", "    if applies is not True:\n", case_unknown_applies),
    ("an all-protocol rule is not open", '    if proto in ("-1", "all"):\n        return True\n', "", case_proto),
    ("a not-applicable reason may be short", "        if not R.text(na[sid], MIN_REASON):\n", "        if False:\n", case_na_reason),
    ("log groups are not read", "    problems += scan_log_retention()\n", "    pass\n", case_loggroup),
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
      f"edges; proof by committed text and by a dated, evidenced check; facts rule settings out and unknown facts do not; "
      f"malformed records fail; open admin ports and short log retention in infrastructure code fail whatever the record "
      f"says; the target's own catalog is never read; {caught} of {len(MUTATIONS)} mutations caught")
