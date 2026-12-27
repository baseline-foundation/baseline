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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selftest_clock  # noqa: E402

selftest_clock.steady_day()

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


def uuids_in(path):
    out = []
    def walk(o):
        if isinstance(o, dict):
            if "uuid" in o:
                out.append(o["uuid"])
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(json.load(open(path, encoding="utf-8")))
    return out


def coverage_cases(tmp, today):
    """Adopter feedback on 0.7.5 and the 0.8.1 review: a deviation must cover only the
    findings it names, judged on everything the check found, and its OSCAL ids must be
    unique."""
    problems = []
    dev = {"type": "false-positive", "justification": "Fixture for the self-test; never a real credential.",
           "declared_by": "Baseline self-test", "declared_on": str(today),
           "expires": str(today + dt.timedelta(days=30))}
    KEYLINE = f'OPENAI_API_KEY = "{FAKE_KEY}"\n'
    for rel in ("fixtures/one.txt", "fixtures/sub/two.txt", "new.txt", "renew.txt", "(marketing)/x.env",
                "FAIL.env"):
        os.makedirs(os.path.dirname(os.path.join(tmp, rel)) or tmp, exist_ok=True)
        pathlib.Path(tmp, rel).write_text(KEYLINE)
    scope = json.loads(pathlib.Path(tmp, "baseline-scope.json").read_text())
    ALL = ["leak.txt", "fixtures/", "new.txt", "renew.txt", "(marketing)/x.env", "FAIL.env"]

    def case(label, devs, want, control="BL-AI-03", check="chk-ai-keys-not-in-source", oscal=None):
        scope["deviations"] = devs if isinstance(devs, dict) else {check: devs}
        commit(tmp, scope)
        a, rep = run(tmp, oscal)
        got = detail(a, control)
        if got != want:
            problems.append(f"{label}: expected '{want}', got '{got}'")
        return a, rep

    # every finding named: accepted
    case("every file named", [dict(dev, paths=ALL)], "deviation-accepted")
    # one file left out, including files whose names look like a headline or a note
    for left in ("new.txt", "(marketing)/x.env", "FAIL.env"):
        a, rep = case(f"'{left}' left out", [dict(dev, paths=[p for p in ALL if p != left])], "exception")
        cov = next(c for c in a["checks"] if c["id"] == "chk-ai-keys-not-in-source").get("deviation_coverage") or {}
        if [l.split(":")[0] for l in cov.get("not_covered", [])] != [left]:
            problems.append(f"'{left}' left out: not_covered is {cov.get('not_covered')}")
        if "not covered: `" + left not in rep:
            problems.append(f"'{left}' left out: the report does not list it as not covered")
    # '*' stays within one folder; '**' spans folders
    case("'fixtures/*' does not reach fixtures/sub/",
         [dict(dev, paths=["leak.txt", "fixtures/*", "new.txt", "renew.txt", "(marketing)/x.env", "FAIL.env"])], "exception")
    case("'fixtures/**' reaches fixtures/sub/",
         [dict(dev, paths=["leak.txt", "fixtures/**", "new.txt", "renew.txt", "(marketing)/x.env", "FAIL.env"])],
         "deviation-accepted")
    # a path sharing a prefix, or a match on another line or file, does not cover
    case("the path 'new' and 'renew.txt'", [dict(dev, paths=["leak.txt", "fixtures/", "new", "(marketing)/x.env", "FAIL.env"],
                                                matches=["renew.txt:1"])], "exception")
    case("a path:line match covers its own line", [dict(dev, paths=["leak.txt", "fixtures/", "(marketing)/x.env", "FAIL.env"],
                                                        matches=["new.txt:1", "./renew.txt:1"])], "deviation-accepted")
    # patterns and matches that name nothing are not deviations
    for label, extra in (("'*'", {"paths": ["*"]}), ("'[a-z]*'", {"paths": ["[a-z]*"]}),
                         ("'**/*'", {"paths": ["**/*"]}), ("'../x'", {"paths": ["../x"]}),
                         ("a string, not a list", {"paths": ALL, "matches": "xyz"}),
                         ("a text match on a path:line check", {"paths": ALL, "matches": ["AI provider key"]})):
        a, _ = case(f"deviation with {label}", [dict(dev, **extra)], "exception")
        if a["deviations"]["chk-ai-keys-not-in-source"][0].get("active"):
            problems.append(f"deviation with {label} was applied")
    # findings past the 4000 characters of output kept in the record still count
    for i in range(160):
        pathlib.Path(tmp, "fixtures", f"k{i:03d}.txt").write_text(KEYLINE)
    pathlib.Path(tmp, "a_real.py").write_text(KEYLINE)
    a, _ = case("a finding cut from the kept output", [dict(dev, paths=ALL)], "exception")
    cov = next(c for c in a["checks"] if c["id"] == "chk-ai-keys-not-in-source").get("deviation_coverage") or {}
    if not any(l.startswith("a_real.py:") for l in cov.get("not_covered", [])):
        problems.append("a finding beyond the kept output was not judged")
    os.remove(os.path.join(tmp, "a_real.py"))

    # file names that read back two ways are never covered, and a folder path does not
    # cover a file of the same name (0.8.1 second review)
    for odd in ("\x0cfixtures/prod.env", "fixtures:1: x/prod.env", "fixtures"):
        if odd == "fixtures":
            continue
        os.makedirs(os.path.dirname(os.path.join(tmp, odd)) or tmp, exist_ok=True)
        pathlib.Path(tmp, odd).write_text(KEYLINE)
        case(f"the file {odd!r}", [dict(dev, paths=ALL)], "exception")
        os.remove(os.path.join(tmp, odd))
    if not hasattr(sys.modules[__name__], "_bv"):
        import importlib.util
        spec = importlib.util.spec_from_file_location("bv", str(ROOT / "tools" / "baseline-validate.py"))
        bv = importlib.util.module_from_spec(spec); spec.loader.exec_module(bv)
        if bv.path_covers("fixtures/", "fixtures") or not bv.path_covers("fixtures/", "fixtures/a"):
            problems.append("a folder path covered a file of the same name, or missed a file inside it")

    # two deviations, one person, one day, one check, same scope but different reasons;
    # and a check shared by two failing controls: every OSCAL document keeps unique ids
    oscal = os.path.join(tmp, "oscal")
    a, _ = case("several deviations", {
        "chk-ai-keys-not-in-source": [dict(dev, paths=ALL)],
        "chk-no-secrets-in-repo": [dict(dev, paths=["leak.txt"]), dict(dev, paths=ALL[1:]),
                                   dict(dev, paths=ALL[1:], justification="The same fixtures, named again for the test.")],
    }, "deviation-accepted", control="BL-IA-02", oscal=oscal)
    for name in sorted(os.listdir(oscal)):
        u = uuids_in(os.path.join(oscal, name))
        dup = {x for x in u if u.count(x) > 1}
        if dup:
            problems.append(f"{name} repeats a UUID: {sorted(dup)[:2]}")
    return problems


if __name__ == "__main__":
    sys.exit(main())
