#!/usr/bin/env python3
"""
Self-test gate: a deviation must never produce a satisfied control.

Builds a throwaway repository containing a credential-shaped fixture and a valid
deviation covering it, runs the validator, and asserts three things the Protocol
requires (§6.14):

  1. the control is reported as an exception with an accepted deviation, not as satisfied;
  2. the check's own result is unchanged — it still failed;
  3. the evidence it produced is still in the evidence index.

If a future change ever makes a deviation silence a finding, this fails.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Mixes letters and digits, as a real key does: the scanner ignores "sk-aaaa…", which
# reads as a word, not a key.
FAKE_KEY = "sk-" + "a1B2c3D4" * 4


def main() -> int:
    tmp = tempfile.mkdtemp()
    today = dt.date.today()

    subprocess.run(["git", "init", "-q", tmp], check=True)
    pathlib.Path(tmp, "leak.txt").write_text(f'OPENAI_API_KEY = "{FAKE_KEY}"\n')
    pathlib.Path(tmp, "baseline-scope.json").write_text(json.dumps({
        "boundary": "Self-test fixture for the deviation gate.",
        "deviations": {
            "chk-ai-keys-not-in-source": [{
                "type": "false-positive",
                "paths": ["leak.txt"],
                "justification": "Fixture for the self-test; the string was never a real credential.",
                "declared_by": "Baseline self-test",
                "declared_on": str(today),
                "expires": str(today + dt.timedelta(days=30)),
            }]
        },
    }, indent=2))
    subprocess.run(["git", "-C", tmp, "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", tmp, "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "fixture"], check=True, capture_output=True)

    out = os.path.join(tmp, "artifact.json")
    subprocess.run([sys.executable, str(ROOT / "tools" / "baseline-validate.py"),
                    "--target", tmp, "--fail-on", "never",
                    "--out", out, "--report", os.path.join(tmp, "report.md")],
                   capture_output=True)

    artifact = json.load(open(out, encoding="utf-8"))
    control = next(c for c in artifact["controls"] if c["id"] == "BL-AI-03")
    check = next(c for c in artifact["checks"] if c["id"] == "chk-ai-keys-not-in-source")

    problems = []
    if control["status_detail"] != "deviation-accepted":
        problems.append(f"expected status_detail 'deviation-accepted', got '{control['status_detail']}'")
    if control["status"] == "pass":
        problems.append("a deviated control was reported as passing — this must never happen")
    if check["status"] != "fail":
        problems.append(f"the deviation changed the check's own result to '{check['status']}'")
    if not any(e["supports_check"] == "chk-ai-keys-not-in-source" for e in artifact["evidence_index"]):
        problems.append("the deviated check's evidence was dropped from the index")

    # a lapsed deviation must not apply
    scope = json.loads(pathlib.Path(tmp, "baseline-scope.json").read_text())
    scope["deviations"]["chk-ai-keys-not-in-source"][0]["expires"] = str(today - dt.timedelta(days=1))
    pathlib.Path(tmp, "baseline-scope.json").write_text(json.dumps(scope, indent=2))
    subprocess.run([sys.executable, str(ROOT / "tools" / "baseline-validate.py"),
                    "--target", tmp, "--fail-on", "never",
                    "--out", out, "--report", os.path.join(tmp, "report.md")],
                   capture_output=True)
    lapsed_control = next(c for c in json.load(open(out, encoding="utf-8"))["controls"]
                          if c["id"] == "BL-AI-03")
    if lapsed_control["status_detail"] == "deviation-accepted":
        problems.append("an expired deviation was still applied")

    problems += coverage_cases(tmp, today)

    if problems:
        print("\n".join("  FAIL " + p for p in problems))
        return 1
    print("  ok   deviation recorded, control still an exception, evidence kept, expiry enforced")
    print("  ok   a deviation covers only the findings it names; OSCAL ids stay unique (0.8.1)")
    return 0


def run(tmp, oscal=None):
    out = os.path.join(tmp, "artifact.json")
    report = os.path.join(tmp, "report.md")
    cmd = [sys.executable, str(ROOT / "tools" / "baseline-validate.py"), "--target", tmp,
           "--fail-on", "never", "--no-previous", "--out", out, "--report", report]
    if oscal:
        cmd += ["--oscal-dir", oscal]
    subprocess.run(cmd, capture_output=True)
    return json.load(open(out, encoding="utf-8")), open(report, encoding="utf-8").read()


def commit(tmp, scope):
    pathlib.Path(tmp, "baseline-scope.json").write_text(json.dumps(scope, indent=2))
    subprocess.run(["git", "-C", tmp, "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", tmp, "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "case"], check=True, capture_output=True)


def detail(a, cid):
    return next(c for c in a["controls"] if c["id"] == cid)["status_detail"]


def coverage_cases(tmp, today):
    """Adopter feedback on 0.7.5: a deviation naming one path covered every finding of the
    check, and two deviations one person declared on one day shared an OSCAL UUID."""
    problems = []
    dev = {"type": "false-positive", "justification": "Fixture for the self-test; never a real credential.",
           "declared_by": "Baseline self-test", "declared_on": str(today),
           "expires": str(today + dt.timedelta(days=30))}
    os.makedirs(os.path.join(tmp, "fixtures"), exist_ok=True)
    pathlib.Path(tmp, "fixtures", "one.txt").write_text(f'OPENAI_API_KEY = "{FAKE_KEY}"\n')
    pathlib.Path(tmp, "new.txt").write_text(f'OPENAI_API_KEY = "{FAKE_KEY}"\n')
    scope = json.loads(pathlib.Path(tmp, "baseline-scope.json").read_text())

    # 1. a path-scoped deviation does not cover a finding in another file
    scope["deviations"] = {"chk-ai-keys-not-in-source": [dict(dev, paths=["leak.txt", "fixtures/"])]}
    commit(tmp, scope)
    a, rep = run(tmp)
    cov = next(c for c in a["checks"] if c["id"] == "chk-ai-keys-not-in-source").get("deviation_coverage") or {}
    if detail(a, "BL-AI-03") != "exception":
        problems.append(f"a finding outside the deviation's paths left the control '{detail(a, 'BL-AI-03')}'")
    if [l.split(":")[0] for l in cov.get("not_covered", [])] != ["new.txt"]:
        problems.append(f"uncovered findings misreported: {cov.get('not_covered')}")
    if len(cov.get("covered", [])) != 2:
        problems.append(f"a folder path did not cover the file inside it: {cov.get('covered')}")
    if "Not covered by the deviation" not in rep or "new.txt" not in rep:
        problems.append("the report does not list the finding the deviation does not cover")

    # 2. a glob, and a match, each cover it
    for extra in ({"paths": ["leak.txt", "fixtures/", "*.txt"]},
                  {"paths": ["leak.txt", "fixtures/"], "matches": ["new.txt:1"]}):
        scope["deviations"] = {"chk-ai-keys-not-in-source": [dict(dev, **extra)]}
        commit(tmp, scope)
        a, _ = run(tmp)
        if detail(a, "BL-AI-03") != "deviation-accepted":
            problems.append(f"{extra} should cover every finding, got '{detail(a, 'BL-AI-03')}'")

    # 3. a path that only shares a prefix does not cover
    scope["deviations"] = {"chk-ai-keys-not-in-source": [dict(dev, paths=["leak.txt", "fixtures/", "new"])]}
    commit(tmp, scope)
    a, _ = run(tmp)
    if detail(a, "BL-AI-03") != "exception":
        problems.append("the path 'new' covered 'new.txt'")

    # 3b. a pattern that names nothing is not a deviation
    scope["deviations"] = {"chk-ai-keys-not-in-source": [dict(dev, paths=["*"])]}
    commit(tmp, scope)
    a, _ = run(tmp)
    row = a["deviations"]["chk-ai-keys-not-in-source"][0]
    if detail(a, "BL-AI-03") != "exception" or row.get("active"):
        problems.append("a deviation with the path '*' was applied")

    # 4. two deviations, one person, one day, two checks: the OSCAL package still validates,
    #    and a check shared by two failing controls is one observation in the POA&M
    scope["deviations"] = {
        "chk-ai-keys-not-in-source": [dict(dev, paths=["leak.txt", "fixtures/", "new.txt"])],
        "chk-no-secrets-in-repo": [dict(dev, paths=["leak.txt"]), dict(dev, paths=["fixtures/", "new.txt"])],
    }
    commit(tmp, scope)
    oscal = os.path.join(tmp, "oscal")
    a, _ = run(tmp, oscal)
    if detail(a, "BL-IA-02") != "deviation-accepted":
        problems.append(f"two deviations together covering every finding left BL-IA-02 '{detail(a, 'BL-IA-02')}'")
    uuids = []
    def walk(o):
        if isinstance(o, dict):
            if "uuid" in o:
                uuids.append(o["uuid"])
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    for name in os.listdir(oscal):
        uuids.clear()
        walk(json.load(open(os.path.join(oscal, name), encoding="utf-8")))
        dup = {u for u in uuids if uuids.count(u) > 1}
        if dup:
            problems.append(f"{name} repeats a UUID: {sorted(dup)[:2]}")
    return problems


if __name__ == "__main__":
    sys.exit(main())
