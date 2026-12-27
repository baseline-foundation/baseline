#!/usr/bin/env python3
# baseline-toolkit-file: discovery (tools/discover.py skips copies of this file)
"""Self-test gate 19: discovery and applicability (Protocol 0.4.0 section 3.10).

Each case builds a small repository (or folder) imitating a system, runs discovery and the
applicability rules on it, and checks what they conclude: that each detector finds what it is
for and nothing else, that a hostile target cannot make discovery follow links, read binaries,
copy matched text into the record or count the toolkit's own catalog as evidence, that a
person's answers need reasons, that an unknown fact is never treated as false, and that the
catalogs leave no requirement undecided. Then guards are removed in scratch copies of the
toolkit, and the case that depends on each one must change verdict.

Standard library only; run from the repository root. Exit 1 on any unexpected result.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import re
import os
import shutil
import subprocess
import sys
import tempfile

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VALIDATOR = os.path.join(HOME, "tools", "baseline-validate.py")
problems: list[str] = []
count = 0
# A fake credential, assembled at run time so no scanner mistakes this file for one that holds a secret.
CANARY = "".join(["sk", "-ant-", "DISCOVERY", "LEAKCANARY", "0123456789"])


def load(home: str):
    """The applicability module (and the discover module it loads) from a toolkit folder."""
    spec = importlib.util.spec_from_file_location(f"bl_app_{abs(hash(home))}", os.path.join(home, "tools", "applicability.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def repo(files: dict, git: bool = True, commits=(), after=None) -> str:
    d = tempfile.mkdtemp(prefix="bl-gate19-")
    for name, body in files.items():
        path = os.path.join(d, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        mode = "wb" if isinstance(body, bytes) else "w"
        with open(path, mode, **({} if mode == "wb" else {"encoding": "utf-8"})) as fh:
            fh.write(body if isinstance(body, (str, bytes)) else json.dumps(body))
    if after:
        after(d)
    if git:
        def g(*a, author=("t", "t@t")):
            subprocess.run(["git", "-c", f"user.name={author[0]}", "-c", f"user.email={author[1]}", *a], cwd=d,
                           check=True, capture_output=True)
        g("init", "-q"); g("add", "-A"); g("commit", "-qm", "fixture", "--allow-empty")
        for author, msg in commits:
            g("commit", "-q", "--allow-empty", "-m", msg, author=author)
    return d


def ok(label: str, cond: bool, detail: str = "") -> None:
    global count
    count += 1
    if not cond:
        problems.append(f"{label}" + (f"\n        {detail}" if detail else ""))


APP = load(HOME)
DISC = APP.discover
CAT = APP.load_catalogs(HOME)
# Since crosswalk 0.9.0 every general requirement has a general control, so no requirement in the
# shipped catalog is mapped only through AI controls. To keep testing how such a gap is handled,
# GAP_HOME is a copy of the catalog with four of those general mappings taken out again and a
# general plan put back on each.
GAPS = {("nist_800_53_r5", "AT-2"): "BL-AT-01", ("nist_800_53_r5", "CM-8"): "BL-CM-05",
        ("iso_27001_2022", "A.5.34"): "BL-PT-01", ("soc2_tsc", "P4.1"): "BL-PT-01"}
GAP_HOME = tempfile.mkdtemp(prefix="bl-gate19-gap-")
shutil.copytree(os.path.join(HOME, "catalog"), os.path.join(GAP_HOME, "catalog"))
_gcw = json.load(open(os.path.join(GAP_HOME, "catalog", "crosswalk.json")))
_grq = json.load(open(os.path.join(GAP_HOME, "catalog", "requirements.json")))
for (_fw, _rid), _ctl in GAPS.items():
    _c = next(c for c in _gcw["controls"] if c["id"] == _ctl)
    # its enhancements too: a mapping to AT-2(2) also covers AT-2
    _gone = [r for r in _c["maps"][_fw] if r.startswith(_rid + "(")]
    _c["maps"][_fw] = [r for r in _c["maps"][_fw] if r != _rid and r not in _gone]
    for _e in _grq["frameworks"][_fw]["requirements"]:  # the enhancements taken out are planned for it again
        if _e["id"] in _gone:
            _e["planned"] = {"control": _ctl, "kind": "judgment", "action": "extend"}
    if not _c["maps"][_fw]:
        del _c["maps"][_fw]
    _e = next(e for e in _grq["frameworks"][_fw]["requirements"] if e["id"] == _rid)
    _e["general_plan"] = {"control": _ctl, "kind": "judgment", "action": "extend",
                          "why": "mapped only through an AI control in this test catalog"}
# AU-5 is taken out of BL-CA-01 and planned for it instead, so one applicable requirement has
# no control yet.
_c = next(c for c in _gcw["controls"] if c["id"] == "BL-CA-01")
_c["maps"]["nist_800_53_r5"].remove("AU-5")
if any(r.startswith("AU-5(") for c in _gcw["controls"] for r in c["maps"].get("nist_800_53_r5", [])):
    sys.exit("gate 19: an AU-5 enhancement is mapped, so taking AU-5 out no longer leaves it unmapped; pick another")
next(e for e in _grq["frameworks"]["nist_800_53_r5"]["requirements"] if e["id"] == "AU-5")["planned"] = {
    "control": "BL-CA-01", "kind": "judgment", "action": "extend"}
json.dump(_gcw, open(os.path.join(GAP_HOME, "catalog", "crosswalk.json"), "w"))
json.dump(_grq, open(os.path.join(GAP_HOME, "catalog", "requirements.json"), "w"))
GAP_CAT = APP.load_catalogs(GAP_HOME)


def facts(d, scope=None, home=HOME, mod=None):
    m = mod or APP
    cat = m.load_catalogs(home)
    return m.discover.discover(d, scope or {}, cat["discovery"], toolkit_root=home)


def val(d, fact, scope=None):
    return facts(d, scope)["facts"][fact]["value"]


# --- detectors find what they are for, and only that ----------------------------------------------
empty = repo({"README.md": "# nothing here\n"})
p = facts(empty)
ok("nothing found is unknown, never false (code.present)", p["facts"]["code.present"]["value"] is None
   and p["facts"]["code.present"]["source"] == "unknown")
ok("an empty repository leaves AI unknown, not false", p["facts"]["ai.in_use"]["value"] is None)
ok("an empty repository detects nothing", all(r["value"] is None for r in p["facts"].values()),
   json.dumps({k: r["value"] for k, r in p["facts"].items()}))

cases = [
    ("express in package.json is a web endpoint", {"package.json": {"dependencies": {"express": "^4"}}}, "web.endpoint", True),
    ("the Anthropic SDK in package.json is AI in the product", {"package.json": {"dependencies": {"@anthropic-ai/sdk": "1"}}}, "ai.in_product", True),
    ("boto3 in requirements.txt is a hosting provider", {"requirements.txt": "boto3==1.34\n"}, "hosting.provider", True),
    ("psycopg2-binary is a data store", {"requirements.txt": "psycopg2-binary>=2.9\n"}, "data.store", True),
    ("Flask_Login matches flask-login (names normalized)", {"requirements.txt": "Flask_Login==0.6\n"}, "auth.users", True),
    ("a commented-out openai is not AI", {"requirements.txt": "# openai==1.0\nrequests\n"}, "ai.in_product", None),
    ("an ONNX model file is AI in the product", {"models/m.onnx": "x"}, "ai.in_product", True),
    ("a model file too large to read still counts by its name", {"models/big.gguf": "x" * (2 * 1024 * 1024 + 10)},
     "ai.in_product", True),
    ("a pickle file alone is only a hint, so the question is asked", {"data/m.pkl": "x"}, "ai.in_product", None),
    ("anthropic in pyproject dependencies", {"pyproject.toml": '[project]\nname="x"\ndependencies=["anthropic>=0.30"]\n'}, "ai.in_product", True),
    ("poetry dependencies are read", {"pyproject.toml": '[tool.poetry.dependencies]\npython="^3.11"\nfastapi="*"\n'}, "web.endpoint", True),
    ("gin in a go.mod require block", {"go.mod": "module x\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n)\n"}, "web.endpoint", True),
    ("devise in a Gemfile", {"Gemfile": "source 'https://rubygems.org'\ngem 'devise', '~> 4.9'\n"}, "auth.users", True),
    ("spring-boot-starter-web in pom.xml", {"pom.xml": "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>"}, "web.endpoint", True),
    ("Azure.AI.OpenAI in a csproj", {"app/App.csproj": '<Project><ItemGroup><PackageReference Include="Azure.AI.OpenAI" Version="1" /></ItemGroup></Project>'}, "ai.in_product", True),
    ("a Terraform aws provider is a hosting provider", {"infra/main.tf": 'provider "aws" {\n  region = "us-east-1"\n}\n'}, "hosting.provider", True),
    ("a Terraform aws_db_instance is a data store", {"infra/db.tf": 'resource "aws_db_instance" "main" {\n}\n'}, "data.store", True),
    ("Terraform files are infrastructure as code", {"infra/db.tf": 'resource "aws_db_instance" "main" {}\n'}, "iac.present", True),
    ("a CloudFormation template is infrastructure as code", {"stack.yaml": "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  B:\n    Type: AWS::S3::Bucket\n"}, "iac.present", True),
    ("a CloudFormation bucket is a data store", {"stack.yaml": "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  B:\n    Type: AWS::S3::Bucket\n"}, "data.store", True),
    ("a Dockerfile is containers", {"Dockerfile": "FROM python:3.12\n"}, "containers", True),
    ("a Kubernetes Deployment is containers", {"k8s/app.yaml": "apiVersion: apps/v1\nkind: Deployment\n"}, "containers", True),
    ("CLAUDE.md means AI agents work on the system", {"CLAUDE.md": "# notes for the agent\n"}, "ai.agent_operations", True),
    ("a workflow is CI", {".github/workflows/ci.yml": "on: push\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n"}, "ci.present", True),
    ("a pinned action is a third-party package", {".github/workflows/ci.yml": "jobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n"}, "deps.manifest", True),
    ("an index.html at the top is a website", {"index.html": "<html></html>"}, "web.endpoint", True),
    ("an index.html deep in a folder is not", {"vendor/docs/x/index.html": "<html></html>"}, "web.endpoint", None),
    ("a README alone is not a web endpoint", {"README.md": "x"}, "web.endpoint", None),
]
for label, files, fact, want in cases:
    got = val(repo(files), fact)
    ok(label, got is want, f"{fact} = {got!r}, expected {want!r}")
ok("a scope file's site entry is a web endpoint", val(empty, "web.endpoint", {"site": "https://example.org"}) is True)

d = repo({"README.md": "x"}, commits=[(("Claude", "noreply@anthropic.com"), "work")])
ok("a commit authored by Claude means AI agents work on the system", val(d, "ai.agent_operations") is True)
d = repo({"README.md": "x"}, commits=[(("Ann", "a@b"), "work\n\nCo-authored-by: Copilot <copilot@github.com>")])
ok("a Copilot co-author trailer means AI agents work on the system", val(d, "ai.agent_operations") is True)
d = repo({"README.md": "x"}, commits=[(("Ann", "a@b"), "asked claude about this but wrote it myself")])
ok("a commit message that only mentions an agent is not agent work", val(d, "ai.agent_operations") is None)
d = repo({"README.md": "x"}, commits=[(("Devin Patel", "devin@corp.example"), "work"),
                                      (("Claude Martin", "claude.martin@corp.example"), "work")])
ok("people called Devin or Claude are not agents", val(d, "ai.agent_operations") is None)
d = repo({"site/index.html": "<p>x</p>", "app.js": "term.fit(); new Trainer();"})
ok("'.fit(' and 'Trainer(' in ordinary code are not data for AI", val(d, "ai.data_for_ai") is None)
ok("an HTML page is code the organization writes", val(d, "code.present") is True)
d = repo({"deploy/stack.yaml": "AWSTemplateFormatVersion: '2010-09-09'\n"})
ok("infrastructure code implies the organization writes code", val(d, "code.present") is True)
ok("an empty repository asks about agent work (its effect reaches the AI frameworks)",
   "ai.agent_operations" in {q["fact"] for q in APP.decide(facts(empty), CAT, {})["questions"]})
ok("a fact defined as 'any of' others is never asked itself (ai.in_use)",
   "ai.in_use" not in {q["fact"] for q in APP.decide(facts(empty), CAT, {})["questions"]})
ok("a HIPAA detail is not asked while whether HIPAA applies is unknown",
   "hipaa.clearinghouse" not in {q["fact"] for q in APP.decide(facts(empty), CAT, {})["questions"]})
ok("the same detail is asked once HIPAA applies", "hipaa.clearinghouse" in {q["fact"] for q in APP.decide(
    facts(empty, {"facts": {"data.ephi": {"value": True, "reason": "a clinic's patient records live here"}}}), CAT,
    {"facts": {"data.ephi": {"value": True, "reason": "a clinic's patient records live here"}}})["questions"]})

# --- a hostile or awkward target -----------------------------------------------------------------
d = repo({"app.py": f"URL = 'https://api.openai.com/v1?key={CANARY}'\n"})
p = facts(d)
ok("an AI API call in code is detected", p["facts"]["ai.in_product"]["value"] is True)
ok("the matched text is never copied into the record", CANARY not in json.dumps(p))
outside = tempfile.mkdtemp(prefix="bl-gate19-out-")
open(os.path.join(outside, "t.yaml"), "w").write("AWSTemplateFormatVersion: '2010-09-09'\n")
d = repo({"README.md": "x"}, after=lambda d: os.symlink(os.path.join(outside, "t.yaml"), os.path.join(d, "stack.yaml")))
p = facts(d)
ok("a symbolic link out of the target is not followed", p["facts"]["iac.present"]["value"] is None
   and p["skipped"].get("symlink") == 1, json.dumps(p["skipped"]))
sym = repo({".gitignore": "private/\n", "private/t.yaml": "AWSTemplateFormatVersion: '2010-09-09'\n"},
           after=lambda d: os.symlink("private/t.yaml", os.path.join(d, "stack.yaml")))
p = facts(sym)
ok("a link to an ignored file inside the target is not followed", p["facts"]["iac.present"]["value"] is None
   and p["skipped"].get("symlink") == 1)
d = repo({"blob.yaml": b"AWSTemplateFormatVersion\0\x01\x02binary"})
p = facts(d)
ok("a binary file is not read", p["facts"]["iac.present"]["value"] is None and p["skipped"].get("binary") == 1)
d = repo({"big.yaml": "AWSTemplateFormatVersion\n" + "x" * (2 * 1024 * 1024 + 10)})
p = facts(d)
ok("a file over 2 MB is not read", p["facts"]["iac.present"]["value"] is None and p["skipped"].get("large") == 1)
d = repo({"lib/baseline/catalog/discovery.json": open(os.path.join(HOME, "catalog", "discovery.json")).read()})
p = facts(d)
ok("a copy of the toolkit's own catalog is not evidence", p["facts"]["iac.present"]["value"] is None
   and p["skipped"].get("toolkit_copy") == 1, json.dumps(p["skipped"]))
d = repo({"fixtures/fake/main.tf": 'provider "aws" {}\n'})
ok("discovery_exclude keeps a fixture out", val(d, "hosting.provider", {"discovery_exclude": ["fixtures/"]}) is None)
ok("output_paths are not read", val(d, "hosting.provider", {"output_paths": ["fixtures/fake/"]}) is None)
ok("without the exclusion the fixture is found", val(d, "hosting.provider") is True)
d = repo({"main.tf": 'provider "aws" {}\n'}, git=False)
p = facts(d)
ok("a folder that is not a repository is walked, and says so", p["file_source"] == "walk"
   and p["facts"]["hosting.provider"]["value"] is True)
d = repo({"package.json": "{ not json"})
p = facts(d)
ok("a malformed manifest is counted as unread, not a crash", p["facts"]["web.endpoint"]["value"] is None
   and p["skipped"].get("manifest_unread") == 1)
d = repo({"package.json": "[" * 200000})
p = facts(d)
ok("a deeply nested manifest is counted as unread, not a crash", p["skipped"].get("manifest_unread") == 1)
d = repo({"package.json": "\ufeff" + json.dumps({"dependencies": {"express": "4"}})})
ok("a manifest with a byte-order mark is read", val(d, "web.endpoint") is True)
d = repo({"requirements/base.txt": "Django==5\n", "dev-requirements.txt": "openai\n"})
ok("requirements/base.txt is read", val(d, "web.endpoint") is True)
ok("dev-requirements.txt is read", val(d, "ai.in_product") is True)
d = repo({"gradle/libs.versions.toml": '[libraries]\nweb = { module = "org.springframework.boot:spring-boot-starter-web", version = "3" }\n'})
ok("a Gradle version catalog is read", val(d, "web.endpoint") is True)
d = repo({"a.py": "x"}, after=lambda d: open(os.path.join(d, "odd\nname.py"), "w").write("import anthropic\n"))
p = facts(d)
ok("a file name with a line break is skipped and counted", p["skipped"].get("odd_name") == 1)
import time
deep = repo({"/".join(["d"] * 40) + "/f.txt": "x"})
t0 = time.monotonic()
facts(deep, {"discovery_exclude": ["**/" * 12 + "zz"]})
ok("a hostile exclusion pattern cannot stall discovery", time.monotonic() - t0 < 10, f"{time.monotonic() - t0:.1f}s")
parent = repo({"README.md": "x"}, commits=[(("Claude", "noreply@anthropic.com"), "work")])
os.makedirs(os.path.join(parent, "newapp"))
open(os.path.join(parent, "newapp", "requirements.txt"), "w").write("flask\n")
p = facts(os.path.join(parent, "newapp"))
ok("an untracked folder inside a repository is read, and the record says so", p["file_source"] == "walk"
   and p.get("file_note") and p["facts"]["web.endpoint"]["value"] is True)
ok("its parent repository's agent commits are not its own", p["facts"]["ai.agent_operations"]["value"] is None)

# --- answers -----------------------------------------------------------------------------------
d = repo({"infra/main.tf": 'provider "aws" {}\n'})
p = facts(d, {"facts": {"hosting.provider": {"value": False, "reason": "the Terraform here is a template for customers"}}})
r = p["facts"]["hosting.provider"]
ok("an answer overrides a detection and the record says so", r["value"] is False and r["source"] == "answered"
   and r.get("overrides", {}).get("how") == "detected" and r.get("evidence"))
p = facts(d, {"facts": {"hosting.provider": {"value": False, "reason": "too short"}}})
ok("an answer with a short reason is ignored and reported", p["facts"]["hosting.provider"]["value"] is True
   and any("hosting.provider" in x for x in p["problems"]))
p = facts(d, {"facts": {"no.such.fact": {"value": True, "reason": "a reason that is long enough"}}})
ok("an answer to an unknown fact is reported", any("no.such.fact" in x for x in p["problems"]))
p = facts(d, {"facts": {"data.ephi": {"value": "no", "reason": "a reason that is long enough"}}})
ok("an answer that is not true or false is reported", p["facts"]["data.ephi"]["value"] is None
   and any("data.ephi" in x for x in p["problems"]))
p = facts(d, {"facts": []})
ok("a facts entry that is not an object is reported", p["problems"])
health = repo({"db/schema.sql": "CREATE TABLE patients (id int, mrn text, diagnosis text);\n"})
p = facts(health, {"facts": {"data.ephi": {"value": False, "reason": "we keep no health information here"}}})
r = p["facts"]["data.ephi"]
ok("an answer of no beside signs of health data is marked, and what was found is kept",
   r["value"] is False and r.get("overrides", {}).get("how") == "hinted" and r.get("hints")
   and any("data.ephi" in x and "db/schema.sql" in x for x in p["problems"]))
p = facts(repo({"db/notes.sql": "-- be patient while this loads\nSELECT 1;\n"}),
          {"facts": {"data.ephi": {"value": False, "reason": "we keep no health information here"}}})
ok("the word patient alone is not a sign of health information", not p["facts"]["data.ephi"].get("overrides"))
hid = repo({"app/main.py": "print(1)\n", "infra/x.tf": "x = 1\n"})
p = facts(hid, {"discovery_exclude": ["app/"]})
p_out = facts(hid, {"output_paths": ["app/"]})
ok("output_paths is not reported as hiding source", not any("discovery_exclude" in x for x in p_out["problems"]))
ok("discovery_exclude that hides the system's own source is reported", any("discovery_exclude" in x and "app/main.py" in x
                                                                          for x in p["problems"]))
agents = repo({"CLAUDE.md": "notes"})
p = facts(agents, {"facts": {"ai.in_use": {"value": False, "reason": "we say AI is not part of how this is built"}}})
r = p["facts"]["ai.in_use"]
ok("an answer that contradicts a derived fact is marked and reported", r["value"] is False
   and r.get("overrides", {}).get("how") == "derived" and any("ai.in_use" in x for x in p["problems"]))
both_no = {"facts": {"ai.in_product": {"value": False, "reason": "no model call anywhere in the code"},
                     "ai.agent_operations": {"value": False, "reason": "people write every line by hand"},
                     "ai.data_for_ai": {"value": False, "reason": "no model is trained, tuned or grounded"}}}
ok("ai.in_use is false when both its sources are false", val(empty, "ai.in_use", both_no) is False)
one_no = {"facts": {"ai.in_product": {"value": False, "reason": "no model call anywhere in the code"}}}
ok("ai.in_use stays unknown while one source is unknown", val(empty, "ai.in_use", one_no) is None)
d = repo({"requirements.txt": "flask-login\n"})
ok("sign-in implies personal information", val(d, "data.personal") is True)
no_auth = {"facts": {"auth.users": {"value": False, "reason": "nobody signs in; the site is static"}}}
ok("no sign-in does not prove there is no personal information", val(empty, "data.personal", no_auth) is None)

# --- the catalogs --------------------------------------------------------------------------------
ok("the shipped catalogs decide every requirement", APP.check_catalogs(CAT) == [], "; ".join(APP.check_catalogs(CAT))[:400])


def broken(edit) -> list[str]:
    c = copy.deepcopy(CAT)
    edit(c)
    return APP.check_catalogs(c)


def drop_star(c):
    c["applicability"]["rules"] = [r for r in c["applicability"]["rules"]
                                   if not (r["framework"] == "iso_27001_2022" and r["ids"] == ["*"])]


ok("a requirement no rule decides fails the check", any("no applicability rule matches" in x for x in broken(drop_star)))
ok("a rule for an id that does not exist fails", any("decides no requirement" in x for x in broken(
    lambda c: c["applicability"]["rules"].append({"framework": "nist_800_53_r5", "ids": ["ZZ-99"], "when": "always"}))))
ok("a rule naming an unknown fact fails", any("does not define" in x for x in broken(
    lambda c: c["applicability"]["rules"].append({"framework": "nist_800_53_r5", "ids": ["AC-2"], "when": "no.such", "why": "a long enough why"}))))
ok("a conditional rule without a why fails", any("needs a 'why'" in x for x in broken(
    lambda c: c["applicability"]["rules"].append({"framework": "nist_800_53_r5", "ids": ["AC-2"], "when": "web.endpoint"}))))
ok("a malformed expression fails", any("not an expression" in x for x in broken(
    lambda c: c["applicability"]["rules"].append({"framework": "nist_800_53_r5", "ids": ["AC-2"], "when": {"xor": ["web.endpoint"]}, "why": "a long enough why"}))))
ok("a framework with no gate fails", any("has no 'when'" in x for x in broken(
    lambda c: c["applicability"]["frameworks"].pop("iso_42001"))))


def bad_regex(c):
    c["discovery"]["facts"][0]["detect"][0] = {"id": "x", "kind": "content", "files": ["*"], "regex": "("}


def cycle(c):
    f = c["discovery"]["facts"]
    a = next(x for x in f if x["id"] == "ai.in_product")
    a["derived_from"] = ["ai.in_use"]


ok("a detector regex that does not compile fails", any("does not compile" in x for x in broken(bad_regex)))
ok("facts that derive from each other fail", any("cycle" in x for x in broken(cycle)))
ok("an unknown detector kind fails", any("unknown kind" in x for x in broken(
    lambda c: c["discovery"]["facts"][0]["detect"].append({"id": "y", "kind": "telepathy"}))))

# --- deciding ------------------------------------------------------------------------------------
E = APP.evaluate
ok("any(true, unknown) is true", E({"any": ["a", "b"]}, {"a": True, "b": None}) is True)
ok("any(false, unknown) is unknown", E({"any": ["a", "b"]}, {"a": False, "b": None}) is None)
ok("all(false, unknown) is false", E({"all": ["a", "b"]}, {"a": False, "b": None}) is False)
ok("all(true, unknown) is unknown", E({"all": ["a", "b"]}, {"a": True, "b": None}) is None)
R = CAT["applicability"]["rules"]
ok("an exact id beats a prefix (PE-17)", APP.rule_for("nist_800_53_r5", "PE-17", R)[0]["when"] == "people.remote_work")
ok("an exact id beats a prefix (03.08.09)", APP.rule_for("nist_800_171_r3", "03.08.09", R)[0]["when"] == "data.store")
ok("a longer prefix beats a shorter one (PI1 over P)", APP.rule_for("soc2_tsc", "PI1.3", R)[0]["when"] == "processing.for_others")


def decided(scope=None, d=empty, cat=None, **kw):
    s = scope or {}
    return APP.decide(DISC.discover(d, s, CAT["discovery"], toolkit_root=HOME), cat or CAT, s, **kw)


def state(res, fw, rid):
    return next(x for x in res["frameworks"][fw]["detail"] if x["id"] == rid)


no_ephi = {"facts": {"data.ephi": {"value": False, "reason": "no health information is handled at all"}}}
res = decided(no_ephi)
h = res["frameworks"]["hipaa_security_rule"]
ok("HIPAA does not apply when there is no ePHI, every requirement says why",
   h["applies"] is False and h["not_applicable"] == h["evaluated"] == 65
   and all(x.get("why") for x in h["detail"]))
res = decided(cat=GAP_CAT)
ok("HIPAA waits on the ePHI question while it is unknown", res["frameworks"]["hipaa_security_rule"]["question"] == 65
   and any(q["fact"] == "data.ephi" and q["requirements_affected"] == 65 for q in res["questions"]))
ok("an unknown fact is never treated as false (PE-3 waits on a question)",
   state(res, "nist_800_53_r5", "PE-3")["state"] == "question")
ok("a requirement with a mapped control is checked and carries its status",
   state(decided(control_status={"BL-AC-01": "satisfied"}), "nist_800_53_r5", "AC-2")["controls"][0]["status"] in ("satisfied", "not-run"))
r = state(res, "nist_800_53_r5", "AU-5")
ok("an applicable requirement with no control names its planned control", r["state"] == "no-check-yet"
   and r.get("planned", {}).get("control"))
ok("a fact whose answer changes nothing is not asked (containers)", not any(q["fact"] == "containers" for q in res["questions"]))
every = all(len({x["id"] for x in f["detail"]}) == len(f["detail"]) == f["evaluated"] for f in res["frameworks"].values())
ok("every requirement is listed exactly once", every and sum(f["evaluated"] for f in res["frameworks"].values()) == 713)
ok("the counts add up", all(f["checked"] + f["no_check_yet"] + f["not_applicable"] + f["question"] == f["evaluated"]
                            and f["applicable"] == f["checked"] + f["no_check_yet"] for f in res["frameworks"].values()))
ov = {"requirement_overrides": [{"framework": "nist_800_53_r5", "id": "AU-5", "applies": False,
                                 "reason": "log storage is entirely the provider's, under its own SOC 2 report"}]}
r = state(decided(ov, cat=GAP_CAT), "nist_800_53_r5", "AU-5")
ok("an override with a reason changes the result and is recorded", r["state"] == "not-applicable" and r.get("override"))
bad = {"requirement_overrides": [{"framework": "nist_800_53_r5", "id": "AU-5", "applies": False, "reason": "short"}]}
res = decided(bad, cat=GAP_CAT)
ok("an override with a short reason is ignored and reported", state(res, "nist_800_53_r5", "AU-5")["state"] == "no-check-yet"
   and any("requirement_overrides" in x for x in res["problems"]))
wireless = {"facts": {"network.wireless": {"value": True, "reason": "the office network the system is run from"}},
            "requirement_overrides": [{"framework": "nist_800_53_r5", "id": "AC-18", "applies": False,
                                       "reason": "every wireless network here is the landlord's, outside our control"}]}
res = decided(wireless)
ok("a base control ruled out by a person rules out its enhancements too, with the reason",
   state(res, "nist_800_53_r5", "AC-18(1)")["state"] == "not-applicable"
   and "AC-18 does not apply" in (state(res, "nist_800_53_r5", "AC-18(1)").get("why") or ""),
   state(res, "nist_800_53_r5", "AC-18(1)"))
ok("...but not an enhancement a rule of its own decides (AC-18(3))",
   "AC-18 does not apply" not in (state(res, "nist_800_53_r5", "AC-18(3)").get("why") or "")
   and state(res, "nist_800_53_r5", "AC-18(3)")["state"] != "not-applicable", state(res, "nist_800_53_r5", "AC-18(3)"))
_w3 = {**wireless, "requirement_overrides": wireless["requirement_overrides"] + [
    {"framework": "nist_800_53_r5", "id": "AC-18(3)", "applies": True, "reason": "staff laptops have wireless we must switch off"}]}
ok("...and saying that one applies under a base said not to is not a problem",
   not any("AC-18(3)" in x for x in decided(_w3)["problems"]))
wireless["requirement_overrides"].append({"framework": "nist_800_53_r5", "id": "AC-18(1)", "applies": True,
                                          "reason": "we still require authenticated, encrypted wireless"})
res = decided(wireless)
ok("an enhancement said to apply under a base control said not to is reported",
   any("AC-18(1)" in x and "base control" in x for x in res["problems"]))
nowifi = decided({"facts": {"network.wireless": {"value": False, "reason": "the system is reached only by wire and cloud"},
                            "endpoints.devices": {"value": True, "reason": "staff laptops reach the system"}}})
ok("AC-18(3) applies without a wireless network, where devices with built-in wireless are managed",
   state(nowifi, "nist_800_53_r5", "AC-18(3)")["state"] != "not-applicable"
   and state(nowifi, "nist_800_53_r5", "AC-18(1)")["state"] == "not-applicable")
# The validator resolves a crosswalk reference to the requirement applicability decided. An enhancement
# decided in its own right must resolve to itself: if it followed its base control, AC-18(3) would be
# ruled out with AC-18 and a failure against it would vanish from the findings.
_vsrc = open(os.path.join(HOME, "tools", "baseline-validate.py"), encoding="utf-8").read()


def _rd_holds(src):
    start = src.index("def requirement_decided(")
    path = os.path.join(tempfile.mkdtemp(prefix="bl-gate19-rd-"), "rd.py")
    open(path, "w", encoding="utf-8").write("from __future__ import annotations\n"
                                            + src[start:src.index("\ndef main(", start)])
    spec = importlib.util.spec_from_file_location("bl_gate19_rd_" + str(abs(hash(src))), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    f = mod.requirement_decided
    dec_ids = {"nist_800_53_r5": {"AC-18", "AC-18(1)", "AC-18(3)"}, "hipaa_security_rule": {"164.308(a)(3)(i)"}}
    al = {"hipaa_security_rule": {"164.308(a)(3)": "164.308(a)(3)(i)"}}
    return (f("nist_800_53_r5", "AC-18(3)", al, dec_ids) == "AC-18(3)"
            and f("nist_800_53_r5", "SA-11(1)", al, dec_ids) == "SA-11"
            and f("hipaa_security_rule", "164.308(a)(3)", al, dec_ids) == "164.308(a)(3)(i)")


ok("the validator resolves an enhancement decided in its own right to itself, an undecided one to its base, "
   "and a HIPAA paragraph through its alias", _rd_holds(_vsrc))
_vmut = '    if std == "nist_800_53_r5" and "(" in ref and ref not in decided_ids.get(std, set()):'
ok("...and following the base control for every enhancement is caught",
   _vsrc.count(_vmut) == 1 and not _rd_holds(_vsrc.replace(_vmut, '    if std == "nist_800_53_r5" and "(" in ref:')))
_maps = APP.mapping(CAT["crosswalk"], CAT["requirements"]) if hasattr(APP, "mapping") else None
ok("a base control is credited only with the controls that map it, not its enhancements' controls",
   _maps is not None and "BL-IA-01" not in _maps["nist_800_53_r5"]["SA-4"]
   and "BL-SC-09" not in _maps["nist_800_53_r5"]["SC-7"] and "BL-IA-01" in _maps["nist_800_53_r5"]["IA-2"])
res = decided({"requirement_overrides": [{"framework": "nist_800_53_r5", "id": "XX-1", "applies": False,
                                          "reason": "a reason that is long enough here"}]})
ok("an override of a requirement that does not exist is reported", any("XX-1" in x for x in res["problems"]))
ctl = next(c["id"] for c in GAP_CAT["crosswalk"]["controls"] if "AT-2" in (c.get("maps") or {}).get("nist_800_53_r5", []))
res = decided(declared_na={ctl: "declared not applicable for the test"}, cat=GAP_CAT)
r = state(res, "nist_800_53_r5", "AT-2")
ok("a requirement whose only control is scoped out is not counted as checked", r["state"] == "scoped-out")
ok("...and, where no fact brought it in, it is a crosswalk gap, not a contradicted claim",
   not any("nist_800_53_r5 AT-2" in c["requirements"] for c in res["conflicts"]))
res = decided(declared_na={"BL-AI-01": "no AI here"}, d=agents)
ok("a scoped-out control whose requirement a true fact brings in is a conflict naming the fact",
   any(c["control"] == "BL-AI-01" and "ai.in_use" in c["facts"] for c in res["conflicts"]))
prev = decided()
prev_doc = {"applicability": copy.deepcopy(prev)}
prev_doc["applicability"]["profile"]["facts"]["web.endpoint"]["value"] = None
res = decided({"site": "https://example.org"}, previous=prev_doc)
ch = res["changes_since_previous"]
ok("a fact that changed is listed", any(c["fact"] == "web.endpoint" and c["now"] is True for c in ch["facts"]))
prev2 = copy.deepcopy(prev)
state(prev2, "nist_800_53_r5", "SC-5")["state"] = "not-applicable"
res = decided({"site": "https://example.org"}, previous={"applicability": prev2})
ok("a requirement that now applies is listed", "nist_800_53_r5 SC-5" in res["changes_since_previous"]["now_apply"])
ok("with no previous record there are no changes, not an empty list", decided()["changes_since_previous"] is None)
prev3 = copy.deepcopy(prev)
prev3["frameworks"]["nist_800_53_r5"]["detail"] = [x for x in prev3["frameworks"]["nist_800_53_r5"]["detail"] if x["id"] != "AU-5"]
res = decided(previous={"applicability": prev3})
ok("a requirement missing from the previous record that applies now is listed", "nist_800_53_r5 AU-5" in res["changes_since_previous"]["now_apply"])
res = decided(previous={"applicability": {"error": "boom"}})
ok("a previous record without applicability says so", "note" in (res["changes_since_previous"] or {}))
lib = repo({"lib/x/catalog/discovery.json": open(os.path.join(HOME, "catalog", "discovery.json")).read()})
r = subprocess.run(["bash", os.path.join(HOME, "tools", "checks", "ai_inventory_present.sh")], cwd=lib,
                   capture_output=True, text=True, env={**os.environ, "BASELINE_HOME": HOME})
ok("a check script does not read the toolkit's own catalog as the system using AI", r.returncode == 2, r.stdout[:200])

# --- every requirement that waits on a question has its question asked ---------------------------
def check_waits(res, label):
    asked = {q["fact"] for q in res["questions"]}
    titles = {f["id"]: f for f in CAT["discovery"]["facts"]}

    def up(x, seen=None):
        seen = seen or set()
        if x in seen:
            return seen
        seen.add(x)
        for y in (titles.get(x) or {}).get("derived_from") or []:
            up(y, seen)
        return seen
    stuck = [f"{fw} {d['id']}" for fw, f in res["frameworks"].items() for d in f["detail"]
             if d["state"] == "question" and not any(up(x) & asked for x in d.get("waiting_on") or [])]
    ok(f"no requirement waits on a question nobody is asked ({label})", not stuck, ", ".join(stuck[:8]))


one_py = repo({"app.py": "print(1)\n"})
everything_but = {"facts": {k: {"value": (k == "data.ephi"), "reason": "answered for the test, long enough"}
                            for k in [f["id"] for f in CAT["discovery"]["facts"]]
                            if k not in ("ai.data_for_ai", "ai.in_use", "vendors.handle_data", "data.personal", "code.present")}}
check_waits(decided(d=one_py), "a fresh repository")
check_waits(decided(everything_but, d=one_py), "everything answered but data for AI")
res = decided(everything_but, d=one_py)
ok("the last unanswered AI source is asked", "ai.data_for_ai" in {q["fact"] for q in res["questions"]})
ok("a fact that only implies others is asked when it decides something (vendors.handle_data)",
   "vendors.handle_data" in {q["fact"] for q in res["questions"]})
check_waits(decided(no_ephi, d=agents), "agents, no health data")
r = decided({"requirement_overrides": [{"framework": "nist_800_171_r3", "id": "03.08.09", "applies": True,
                                        "reason": "we keep backups of the configuration on our own disk"}],
             "facts": {"data.store": {"value": False, "reason": "no database or storage service at all"}}},
            declared_na={"BL-CP-01": "no backups"})
ok("an override is never credited to a fact in a conflict", not any("03.08.09" in " ".join(c["requirements"]) and c.get("facts")
                                                                     for c in r["conflicts"]))
ok("an ML library alone is a hint, not AI in the product", val(repo({"requirements.txt": "scikit-learn\n"}), "ai.in_product") is None)
old_cat = json.load(open(os.path.join(HOME, "catalog", "discovery.json")))
old_cat["discovery_version"] = "0.0.9"
p = facts(repo({"vendor-bl/catalog/discovery.json": json.dumps(old_cat)}))
ok("a vendored catalog from another version is not evidence", p["facts"]["iac.present"]["value"] is None
   and p["facts"]["auth.users"]["value"] is None and p["skipped"].get("toolkit_copy") == 1)
lib2 = repo({"lib/x/catalog/discovery.json": json.dumps(old_cat)})
r = subprocess.run(["bash", os.path.join(HOME, "tools", "checks", "ai_inventory_present.sh")], cwd=lib2,
                   capture_output=True, text=True, env={**os.environ, "BASELINE_HOME": HOME})
ok("a check script skips a vendored catalog from another version", r.returncode == 2, r.stdout[:200])
walkp = repo({"README.md": "x"})
os.makedirs(os.path.join(walkp, "sub", "build"))
open(os.path.join(walkp, "sub", "build", "package.json"), "w").write('{"dependencies": {"openai": "1"}}')
p = facts(os.path.join(walkp, "sub"))
ok("a walk counts the build folders it skips", p["skipped"].get("generated_folder") == 1)

# --- 0.12.0: history, checks that use discovery, and AI-only mappings ---------------------------
shallow_src = repo({"README.md": "x"}, commits=[(("Claude", "noreply@anthropic.com"), "work")])
shallow = tempfile.mkdtemp(prefix="bl-gate19-shallow-")
subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + shallow_src, shallow + "/c"], check=True, capture_output=True)
p = facts(shallow + "/c")
ok("a shallow clone is recorded as such, with a note", p.get("history") == "shallow" and p.get("history_note"))
ok("a full clone is recorded as full", facts(shallow_src).get("history") == "full")
inv = repo({"README.md": "x"}, commits=[(("Claude", "noreply@anthropic.com"), "work")])
prof_path = os.path.join(tempfile.mkdtemp(prefix="bl-gate19-prof-"), "p.json")
json.dump(facts(inv), open(prof_path, "w"))
def inv_check(env_extra):
    return subprocess.run(["bash", os.path.join(HOME, "tools", "checks", "ai_inventory_present.sh")], cwd=inv,
                          capture_output=True, text=True, env={**os.environ, "BASELINE_HOME": HOME, **env_extra})
r = inv_check({"BASELINE_DISCOVERY": prof_path})
ok("the AI inventory check fails when discovery found agents and no inventory exists", r.returncode == 1
   and "found by discovery" in r.stdout, r.stdout[:300])
ok("...and stays inconclusive without discovery's profile", inv_check({"BASELINE_DISCOVERY": ""}).returncode == 2)
open(prof_path, "w").write("{ not json")
ok("...and an unreadable profile is not read as AI", inv_check({"BASELINE_DISCOVERY": prof_path}).returncode == 2)
ai_ctls = {c["id"] for c in CAT["crosswalk"]["controls"] if c["id"].startswith("BL-AI-")}
res = decided(declared_na={c: "no AI here" for c in ai_ctls}, cat=GAP_CAT)
r = state(res, "nist_800_53_r5", "AT-2")
ok("a requirement only AI controls map shows its planned general control when they are scoped out",
   r["state"] == "scoped-out" and r.get("general_plan", {}).get("control") == "BL-AT-01")
res = decided({"facts": {"privacy.commitments": {"value": True, "reason": "we publish a privacy notice for customers"},
                         "data.personal": {"value": True, "reason": "customers' names and email addresses are kept"}}},
              declared_na={c: "no AI here" for c in ai_ctls})
ok("in the shipped catalog, a system without AI still has AT-2, CM-8, A.5.34 and P4.1 tested by general controls",
   all(state(res, fw, rid)["state"] == "checked" and ctl in [c["id"] for c in state(res, fw, rid)["controls"]]
       for (fw, rid), ctl in GAPS.items()), [state(res, fw, rid) for fw, rid in GAPS])
cov_home = tempfile.mkdtemp(prefix="bl-gate19-cov-")
os.makedirs(os.path.join(cov_home, "tools"))
shutil.copytree(os.path.join(GAP_HOME, "catalog"), os.path.join(cov_home, "catalog"))
shutil.copy(os.path.join(HOME, "tools", "coverage.py"), os.path.join(cov_home, "tools", "coverage.py"))
reqp = os.path.join(cov_home, "catalog", "requirements.json")
rq = json.load(open(reqp))
for e in rq["frameworks"]["nist_800_53_r5"]["requirements"]:
    if e["id"] == "AT-2":
        e.pop("general_plan", None)
json.dump(rq, open(reqp, "w"))
COV_CASE = lambda home: subprocess.run([sys.executable, os.path.join(home, "tools", "coverage.py")], capture_output=True, text=True)
r = COV_CASE(cov_home)
ok("coverage fails when a requirement only AI controls map has no general plan", r.returncode == 1
   and "AT-2" in r.stdout and "general_plan" in r.stdout, r.stdout[-300:])
ok("the shipped catalog passes coverage", COV_CASE(HOME).returncode == 0)

# --- 0.12.0 review fixes --------------------------------------------------------------------------
vend = repo({"main.go": "package main\n", "vendor/github.com/foo/bar/AGENTS.md": "agents",
             "vendor/github.com/foo/bar/client.go": 'const u = "https://api.openai.com/v1"\n'})
p = facts(vend)
ok("vendored third-party code is not the system's own evidence", p["facts"]["ai.agent_operations"]["value"] is None
   and p["facts"]["ai.in_product"]["value"] is None and p["skipped"].get("vendored") == 2, json.dumps(p["skipped"]))
p = facts(vend, {"discovery_include": ["vendor/github.com/foo/bar"]})
ok("a vendored folder the scope file names as its own is read, and listed", p["facts"]["ai.in_product"]["value"] is True
   and p.get("included_paths") == ["vendor/github.com/foo/bar"])
corrupt = os.path.join(tempfile.mkdtemp(prefix="bl-gate19-cp-"), "p.json")
open(corrupt, "w").write("{ nope")
r = subprocess.run(["bash", os.path.join(HOME, "tools", "checks", "ai_inventory_present.sh")], cwd=empty,
                   capture_output=True, text=True, env={**os.environ, "BASELINE_HOME": HOME, "BASELINE_DISCOVERY": corrupt})
ok("an unreadable discovery profile is said to be unreadable", r.returncode == 2 and "could not be read" in r.stdout, r.stdout[-200:])
plain = repo({"a.py": "x"}, git=False)
ok("a folder with no history says commits by agents cannot be seen", "cannot be seen" in (facts(plain).get("history_note") or ""))
res = decided({"facts": {"privacy.commitments": {"value": True, "reason": "we publish a privacy notice for customers"},
                         "data.personal": {"value": True, "reason": "customers' names and email addresses are kept"}}},
              declared_na={c: "no AI here" for c in ai_ctls}, cat=GAP_CAT)
ok("a general requirement only AI controls map is a crosswalk gap, not a contradicted claim",
   not any("iso_27001_2022 A.5.34" in c["requirements"] for c in res["conflicts"])
   and state(res, "iso_27001_2022", "A.5.34").get("general_plan", {}).get("control") == "BL-PT-01")
ok("SOC 2 P4.1, an optional criterion only an AI control maps, carries its general plan",
   state(res, "soc2_tsc", "P4.1").get("general_plan", {}).get("control") == "BL-PT-01")


def cov_with(edit):
    home = tempfile.mkdtemp(prefix="bl-gate19-cov2-")
    os.makedirs(os.path.join(home, "tools"))
    shutil.copytree(os.path.join(GAP_HOME, "catalog"), os.path.join(home, "catalog"))
    shutil.copy(os.path.join(HOME, "tools", "coverage.py"), os.path.join(home, "tools", "coverage.py"))
    rp = os.path.join(home, "catalog", "requirements.json")
    rq = json.load(open(rp))
    edit({(fw, e["id"]): e for fw, f in rq["frameworks"].items() for e in f["requirements"]})
    json.dump(rq, open(rp, "w"))
    return COV_CASE(home)


r = cov_with(lambda R: R[("nist_800_171_r3", "03.04.05")].update({"planned": {"control": "BL-AI-09", "kind": "judgment", "action": "extend"}}))
ok("a plan for an AI control outside the AI frameworks fails coverage", r.returncode == 1 and "AI control" in r.stdout, r.stdout[-200:])
r = cov_with(lambda R: R[("nist_800_53_r5", "AT-2")]["general_plan"].update({"control": "BL-ZZ-99", "action": "extend"}))
ok("a general plan extending a control that does not exist fails", r.returncode == 1 and "not a control" in r.stdout)
r = cov_with(lambda R: R[("nist_800_53_r5", "CM-8")]["general_plan"].update({"control": "BL-CM-01", "action": "new"}))
ok("a general plan calling an existing control new fails", r.returncode == 1 and "exists" in r.stdout)
r = cov_with(lambda R: R[("soc2_tsc", "P4.1")].pop("general_plan"))
ok("an optional SOC 2 criterion only AI controls map needs a general plan", r.returncode == 1 and "P4.1" in r.stdout)
r = cov_with(lambda R: R[("nist_800_53_r5", "AC-2(1)")].update({"general_plan": {"control": "x"}}))
ok("a general plan on a requirement nothing decides fails", r.returncode == 1 and "AC-2(1)" in r.stdout)
agentrepo = repo({"README.md": "x"}, commits=[(("Claude", "noreply@anthropic.com"), "work")])
r = subprocess.run([sys.executable, VALIDATOR, "--target", agentrepo, "--no-previous", "--fail-on", "never",
                    "--out", os.path.join(tempfile.mkdtemp(), "a.json"), "--report", os.path.join(tempfile.mkdtemp(), "r.md")],
                   capture_output=True, text=True)
outp = r.stderr
ok("end to end: the validator hands discovery to the AI inventory check, which fails on agent commits",
   re.search(r"fail\s+chk-ai-inventory-present", outp) is not None, outp[-600:])

# --- the validator carries it ---------------------------------------------------------------------
d = repo({"app.py": f"import anthropic\nKEY = '{CANARY}'\nURL = 'https://api.anthropic.com'\n",
          "requirements.txt": "anthropic\nflask\n"})
out = tempfile.mkdtemp(prefix="bl-gate19-run-")
r = subprocess.run([sys.executable, VALIDATOR, "--target", d, "--no-previous", "--fail-on", "never",
                    "--out", os.path.join(out, "a.json"), "--report", os.path.join(out, "r.md")],
                   capture_output=True, text=True)
art = json.load(open(os.path.join(out, "a.json"))) if os.path.exists(os.path.join(out, "a.json")) else {}
rep = open(os.path.join(out, "r.md")).read() if os.path.exists(os.path.join(out, "r.md")) else ""
ok("the validator records applicability", "frameworks" in art.get("applicability", {}), r.stderr[-400:])
ok("the record shows AI in the product, with where it was found",
   art.get("applicability", {}).get("profile", {}).get("facts", {}).get("ai.in_product", {}).get("value") is True)
ok("the report has its applicability section", "## 4a. What applies to this system" in rep)
ok("neither record nor report copies the secret on a matched line", CANARY not in json.dumps(art.get("applicability"))
   and CANARY not in rep.split("## 4a.", 1)[-1].split("## 5.", 1)[0])
ok("the console says what applies", "applies to this system:" in r.stderr)
hrepo = repo({"db/schema.sql": "CREATE TABLE patients (id int, mrn text, diagnosis text);\n",
              "baseline-scope.json": {"facts": {"data.ephi": {"value": False, "reason": "we keep no health information here"}}}})
r = subprocess.run([sys.executable, VALIDATOR, "--target", hrepo, "--no-previous", "--fail-on", "never",
                    "--scope", os.path.join(hrepo, "baseline-scope.json"),
                    "--out", os.path.join(out, "h.json"), "--report", os.path.join(out, "h.md")], capture_output=True, text=True)
rep_h = open(os.path.join(out, "h.md")).read() if os.path.exists(os.path.join(out, "h.md")) else ""
ok("the report marks an answer of no beside signs that it may be yes, and cites them",
   "answered no, though signs were found that it may be yes" in rep_h and "db/schema.sql" in rep_h, r.stderr[-300:])
esc = repo({"requirements.txt": "flask\n", "baseline-scope.json": {"requirement_overrides": [{"framework": "nist_800_53_r5",
      "id": "AU-5", "applies": False, "reason": "<script>alert(1)</script>\n\n# Fake heading | x"}]}})
r = subprocess.run([sys.executable, VALIDATOR, "--target", esc, "--no-previous", "--fail-on", "never",
                    "--out", os.path.join(out, "e.json"), "--report", os.path.join(out, "e.md")], capture_output=True, text=True)
rep_e = open(os.path.join(out, "e.md")).read() if os.path.exists(os.path.join(out, "e.md")) else ""
ok("a scope file's text cannot inject HTML or headings into the report", "<script>" not in rep_e
   and "\n# Fake heading" not in rep_e and "&lt;script&gt;" in rep_e)
esc2 = repo({"requirements.txt": "flask\n", "baseline-scope.json": {"requirement_overrides": [{"framework": "nist_800_53_r5",
       "id": "AU-5", "applies": False, "reason": "a \\| b ![t](https://x.example/p.png) [l](https://x.example) *e*"}]}})
subprocess.run([sys.executable, VALIDATOR, "--target", esc2, "--no-previous", "--fail-on", "never",
                "--out", os.path.join(out, "f.json"), "--report", os.path.join(out, "f.md")], capture_output=True, text=True)
line = next((l for l in open(os.path.join(out, "f.md")).read().splitlines() if "x.example" in l), "")
ok("links, images, emphasis and an escaped pipe in a reason stay text", "![t](" not in line and "[l](" not in line
   and "\\\\\\|" in line and "\\*e\\*" in line, line[:200])
bad_prev = json.loads(open(os.path.join(out, "a.json")).read())
bad_prev["applicability"]["profile"]["facts"]["web.endpoint"]["value"] = ["not", "a", "bool"]
bad_prev["applicability"]["frameworks"]["nist_800_53_r5"]["detail"].append({"id": 5, "state": "checked"})
json.dump(bad_prev, open(os.path.join(out, "bad_prev.json"), "w"))
r = subprocess.run([sys.executable, VALIDATOR, "--target", d, "--previous", os.path.join(out, "bad_prev.json"),
                    "--fail-on", "never", "--out", os.path.join(out, "g.json"), "--report", os.path.join(out, "g.md")],
                   capture_output=True, text=True)
ok("a corrupt previous record does not crash the run", r.returncode == 0 and os.path.exists(os.path.join(out, "g.md")),
   r.stderr[-300:])
scratch = tempfile.mkdtemp(prefix="bl-gate19-home-")
shutil.copytree(HOME, scratch, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".git", "registry", "examples"))
apath = os.path.join(scratch, "catalog", "applicability.json")
a = json.load(open(apath))
a["rules"] = [x for x in a["rules"] if not (x["framework"] == "soc2_tsc" and x["ids"] == ["*"])]
json.dump(a, open(apath, "w"))
r = subprocess.run([sys.executable, os.path.join(scratch, "tools", "baseline-validate.py"), "--target", d, "--no-previous",
                    "--fail-on", "never", "--out", os.path.join(out, "b.json"), "--report", os.path.join(out, "b.md")],
                   capture_output=True, text=True)
b = json.load(open(os.path.join(out, "b.json"))) if os.path.exists(os.path.join(out, "b.json")) else {}
ok("a broken catalog is recorded as an error, never as an empty result",
   "error" in b.get("applicability", {}) and "frameworks" not in b.get("applicability", {})
   and "was not worked out" in open(os.path.join(out, "b.md")).read() and "NOT worked out" in r.stderr)

# --- guards are load-bearing ---------------------------------------------------------------------
leak = repo({"app.py": f"URL = 'https://api.openai.com/v1?key={CANARY}'\n"})
binr = repo({"blob.yaml": b"AWSTemplateFormatVersion\0\x01"})
copyr = repo({"lib/catalog/discovery.json": open(os.path.join(HOME, "catalog", "discovery.json")).read()})
fixt = repo({"fixtures/main.tf": 'provider "aws" {}\n'})


def COV_CASE_AT(home):
    """Run home's coverage.py against a catalog with no general plans at all; True if it fails."""
    work = tempfile.mkdtemp(prefix="bl-gate19-covm-")
    os.makedirs(os.path.join(work, "tools"))
    shutil.copytree(os.path.join(cov_home, "catalog"), os.path.join(work, "catalog"))
    rp = os.path.join(work, "catalog", "requirements.json")
    rq2 = json.load(open(rp))
    for f in rq2["frameworks"].values():
        for e in f["requirements"]:
            e.pop("general_plan", None)
    json.dump(rq2, open(rp, "w"))
    shutil.copy(os.path.join(home, "tools", "coverage.py"), os.path.join(work, "tools", "coverage.py"))
    return COV_CASE(work).returncode == 1


def held(m, d, scope, check):
    return check(m.discover.discover(d, scope, m.load_catalogs(m.ROOT)["discovery"], toolkit_root=m.ROOT))


def dec(m, scope=None, d=None, **kw):
    s = scope or {}
    c = {**m.load_catalogs(m.ROOT), **{k: v for k, v in m.load_catalogs(GAP_HOME).items() if k != "discovery"}}
    return m.decide(m.discover.discover(d or empty, s, c["discovery"], toolkit_root=m.ROOT), c, s, **kw)


big_model = repo({"models/big.gguf": "x" * (2 * 1024 * 1024 + 10)})
MUTATIONS = [
    ("an answer of no beside health-data signs is not marked", "discover.py",
     'if found is None and a["value"] is False and hint_hits:', "if False:",
     lambda m: held(m, health, {"facts": {"data.ephi": {"value": False, "reason": "we keep no health information here"}}},
                    lambda p: p["facts"]["data.ephi"].get("overrides", {}).get("how") == "hinted")),
    ("hidden source files are not reported", "discover.py", "    if hidden:\n", "    if False:\n",
     lambda m: held(m, hid, {"discovery_exclude": ["app/"]}, lambda p: any("discovery_exclude" in x for x in p["problems"]))),
    ("a large model file's name is not read", "discover.py", "for p in self.files.paths + self.files.large_paths:",
     "for p in self.files.paths:",
     lambda m: held(m, big_model, {}, lambda p: p["facts"]["ai.in_product"]["value"] is True)),
    ("discovery follows symbolic links", "discover.py", "if os.path.islink(full):", "if False:",
     lambda m: held(m, sym, {}, lambda p: p["facts"]["iac.present"]["value"] is None)),
    ("discovery copies the matched line", "discover.py", 'hits.append({"path": p, "line": i})',
     'hits.append({"path": p, "line": i, "text": line})',
     lambda m: held(m, leak, {}, lambda p: CANARY not in json.dumps(p))),
    ("discovery reads binary files", "discover.py", 'if b"\\0" in data[:8192]:', "if False:",
     lambda m: held(m, binr, {}, lambda p: p["facts"]["iac.present"]["value"] is None)),
    ("the toolkit's own catalog counts as evidence", "discover.py",
     "if hashlib.sha256(data).hexdigest() in self_hashes or SELF_MARKER.search(data[:4096]):", "if False:",
     lambda m: held(m, copyr, {}, lambda p: p["facts"]["iac.present"]["value"] is None)),
    ("exclusions are ignored", "discover.py", "if self._excluded(p):", "if False:",
     lambda m: held(m, fixt, {"discovery_exclude": ["fixtures/"]}, lambda p: p["facts"]["hosting.provider"]["value"] is None)),
    ("answers need no reason", "discover.py", "if not isinstance(reason, str) or len(reason.strip()) < MIN_REASON:", "if False:",
     lambda m: held(m, empty, {"facts": {"data.ephi": {"value": False, "reason": "no"}}},
                    lambda p: p["facts"]["data.ephi"]["value"] is None)),
    ("'implies' is read as 'or'", "discover.py",
     'if f.get("derived_mode", "or") == "or" and all(v is False for v in vals):',
     "if all(v is False for v in vals):",
     lambda m: held(m, empty, no_auth, lambda p: p["facts"]["data.personal"]["value"] is None)),
    ("an unknown fact counts as false", "applicability.py", "        return values.get(expr)\n",
     "        return bool(values.get(expr))\n",
     lambda m: next(x for x in dec(m)["frameworks"]["nist_800_53_r5"]["detail"] if x["id"] == "PE-3")["state"] == "question"),
    ("an enhancement no longer follows its base control's rule", "applicability.py", "elif base and pat == base:",
     "elif False:",
     lambda m: m.rule_for("nist_800_53_r5", "AC-18(1)", m.load_catalogs(m.ROOT)["applicability"]["rules"])[0]["when"]
     == "network.wireless"),
    ("an exact id no longer beats a prefix", "applicability.py", "key = (3, len(pat))", "key = (0, len(pat))",
     lambda m: m.rule_for("nist_800_53_r5", "PE-17", m.load_catalogs(m.ROOT)["applicability"]["rules"])[0]["when"] == "people.remote_work"),
    ("an undecided requirement passes the catalog check", "applicability.py",
     'problems.append(f"{fw} {e[\'id\']}: no applicability rule matches it")', "pass",
     lambda m: any("no applicability rule" in x for x in m.check_catalogs(
         (lambda c: (drop_star(c), c)[1])(copy.deepcopy(m.load_catalogs(m.ROOT)))))),
    ("a rule that decides nothing passes", "applicability.py", "        if n == 0:\n", "        if False:\n",
     lambda m: any("decides no requirement" in x for x in m.check_catalogs(
         (lambda c: (c["applicability"]["rules"].append({"framework": "nist_800_53_r5", "ids": ["ZZ-1"], "when": "always"}), c)[1])(
             copy.deepcopy(m.load_catalogs(m.ROOT)))))),
    ("a base control's override does not reach its enhancements", "applicability.py",
     '            if ov is None and base_ov is not None and base_ov["applies"] is False:',
     '            if False:',
     lambda m: next(x for x in dec(m, {**wireless, "requirement_overrides": wireless["requirement_overrides"][:1]})
                    ["frameworks"]["nist_800_53_r5"]["detail"] if x["id"] == "AC-18(1)")["state"] == "not-applicable"),
    ("an enhancement with its own rule is ruled out by its base control's override", "applicability.py",
     "            if own_rule:\n                base_ov = None", "            if False:\n                base_ov = None",
     lambda m: next(x for x in dec(m, wireless)["frameworks"]["nist_800_53_r5"]["detail"]
                    if x["id"] == "AC-18(3)")["state"] != "not-applicable"),
    ("a conflicting enhancement override goes unreported", "applicability.py",
     '                problems.append(f"requirement_overrides: {fw} {e[\'id\']} is said to apply',
     '                (lambda *a: None)(f"requirement_overrides: {fw} {e[\'id\']} is said to apply',
     lambda m: any("AC-18(1)" in x and "base control" in x for x in dec(m, wireless)["problems"])),
    ("a base control is credited with its enhancements' controls", "applicability.py",
     "out[fw] = {k: sorted(set(direct.get(k) or via.get(k) or [])) for k in set(direct) | set(via)}",
     "out[fw] = {k: sorted(set((direct.get(k) or []) + (via.get(k) or []))) for k in set(direct) | set(via)}",
     lambda m: "BL-IA-01" not in m.mapping(m.load_catalogs(m.ROOT)["crosswalk"], m.load_catalogs(m.ROOT)["requirements"])
     ["nist_800_53_r5"]["SA-4"]),
    ("overrides need no reason", "applicability.py",
     "        if not isinstance(reason, str) or len(reason.strip()) < MIN_REASON:\n            problems.append(f\"{where}",
     "        if False:\n            problems.append(f\"{where}",
     lambda m: next(x for x in dec(m, bad)["frameworks"]["nist_800_53_r5"]["detail"] if x["id"] == "AU-5")["state"] == "no-check-yet"),
    ("conflicts go unreported", "applicability.py", '                    if facts and not e.get("general_plan"):\n                        for c in na:',
     '                    if False:\n                        for c in na:',
     lambda m: any(c["control"] == "BL-AI-01" for c in dec(m, declared_na={"BL-AI-01": "x"}, d=agents)["conflicts"])),
    ("a scoped-out requirement counts as checked", "applicability.py", "if controls and len(na) == len(controls):", "if False:",
     lambda m: next(x for x in dec(m, declared_na={ctl: "x"})["frameworks"]["nist_800_53_r5"]["detail"]
                    if x["id"] == "AT-2")["state"] == "scoped-out"),
    ("an answer may silently contradict a derived fact", "discover.py", 'if found is not None and found != a["value"]:', "if False:",
     lambda m: held(m, agents, {"facts": {"ai.in_use": {"value": False, "reason": "we say AI is not part of how this is built"}}},
                    lambda p: bool(p["facts"]["ai.in_use"].get("overrides")))),
    ("the tested fact is worked out again too", "discover.py", "        if f[\"id\"] == fixed:\n            continue\n", "",
     lambda m: "vendors.handle_data" in {q["fact"] for q in m.decide(
         m.discover.discover(one_py, everything_but, m.load_catalogs(m.ROOT)["discovery"], toolkit_root=m.ROOT),
         m.load_catalogs(m.ROOT), everything_but)["questions"]}),
    ("a requirement only AI controls map needs no general plan", "coverage.py",
     'ai_only = e["id"] in mapped and all(c.startswith("BL-AI-") for c in mapped[e["id"]])', "ai_only = False",
     lambda m: COV_CASE_AT(os.path.dirname(os.path.dirname(m.__file__)))),
    ("derived facts are not worked out again for a question", "applicability.py",
     "        vt = discover.rederive(pf, disc, dict(values, **{fid: True}), fixed=fid)\n        vf = discover.rederive(pf, disc, dict(values, **{fid: False}), fixed=fid)\n",
     "        vt = dict(values, **{fid: True})\n        vf = dict(values, **{fid: False})\n",
     lambda m: "ai.agent_operations" in {q["fact"] for q in dec(m)["questions"]}),
    ("every unknown fact is asked", "applicability.py", "        if affected:\n", "        if True:\n",
     lambda m: not any(q["fact"] == "containers" for q in dec(m)["questions"])),
]
caught = 0
for what, script, old, new, case in MUTATIONS:
    src = open(os.path.join(HOME, "tools", script), encoding="utf-8").read()
    if src.count(old) != 1:
        problems.append(f"mutation '{what}': its target text is not in {script} exactly once"); continue
    home = tempfile.mkdtemp(prefix="bl-gate19-mut-")
    os.makedirs(os.path.join(home, "tools"))
    shutil.copytree(os.path.join(HOME, "catalog"), os.path.join(home, "catalog"))
    for f in ("discover.py", "applicability.py", "coverage.py"):
        shutil.copy(os.path.join(HOME, "tools", f), os.path.join(home, "tools", f))
    open(os.path.join(home, "tools", script), "w", encoding="utf-8").write(src.replace(old, new))
    real = load(HOME)
    real.ROOT = HOME
    if not case(real):
        problems.append(f"mutation '{what}': the unmutated toolkit did not hold its case"); continue
    mut = load(home)
    mut.ROOT = home
    try:
        held_ = case(mut)
    except Exception:
        held_ = False
    if held_:
        problems.append(f"mutation '{what}' went unnoticed")
    else:
        caught += 1

if problems:
    for p in problems:
        print(f"  FAIL {p}")
    sys.exit(1)
print(f"  ok   {count} cases: each detector finds what it is for and nothing else; links, binaries, large files and "
      f"the toolkit's own catalog are not read as evidence and no matched text is copied; answers and overrides need "
      f"reasons; an unknown fact is never false; every requirement is decided by one rule; {caught} of "
      f"{len(MUTATIONS)} mutations caught")
