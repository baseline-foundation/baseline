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

    if problems:
        print("\n".join("  FAIL " + p for p in problems))
        return 1
    print("  ok   deviation recorded, control still an exception, evidence kept, expiry enforced")
    return 0


if __name__ == "__main__":
    sys.exit(main())
