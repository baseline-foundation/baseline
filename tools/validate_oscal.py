#!/usr/bin/env python3
"""
Validate an emitted OSCAL package against the NIST models.

Run it after the validator has written an --oscal-dir:

    pip install compliance-trestle
    python3 tools/validate_oscal.py oscal/

Two levels, both run:

  1. model validation — each document is read through compliance-trestle's OSCAL
     models, which is schema validation against the NIST schema the models were
     generated from.
  2. workspace validation — the documents are imported into a scratch trestle
     workspace and `trestle validate -a` runs the full validator set (duplicate
     UUIDs, link references, role references). This also exercises profile
     resolution, which is how we found that pointing import-profile at NIST's
     published *profile* fails in consuming tools while the *resolved catalog*
     imports cleanly.

Exits non-zero if any document fails. A missing compliance-trestle is reported as
a skip, not a pass — the same rule the Protocol applies to checks.
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

DOCS = [
    ("system-security-plan.json", "trestle.oscal.ssp", "SystemSecurityPlan"),
    ("assessment-plan.json", "trestle.oscal.assessment_plan", "AssessmentPlan"),
    ("assessment-results.json", "trestle.oscal.assessment_results", "AssessmentResults"),
    ("plan-of-action-and-milestones.json", "trestle.oscal.poam", "PlanOfActionAndMilestones"),
]


def main(argv):
    out_dir = pathlib.Path(argv[1] if len(argv) > 1 else "oscal")
    if not out_dir.is_dir():
        print(f"no such directory: {out_dir}")
        return 2

    try:
        import importlib
        import trestle.oscal as to
    except ImportError:
        print("SKIPPED (not a pass): compliance-trestle is not installed.\n"
              "  pip install compliance-trestle")
        return 2

    print(f"compliance-trestle models target OSCAL {to.OSCAL_VERSION}\n")

    failed = False
    print("1. model validation")
    for name, module, cls_name in DOCS:
        path = out_dir / name
        if not path.exists():
            print(f"   MISSING {name}")
            failed = True
            continue
        cls = getattr(importlib.import_module(module), cls_name)
        try:
            cls.oscal_read(path)
            print(f"   valid   {name}")
        except Exception as exc:                      # noqa: BLE001 - report everything
            failed = True
            print(f"   INVALID {name}\n           {str(exc)[:1500]}")

    if shutil.which("trestle") is None:
        print("\n2. workspace validation SKIPPED: trestle CLI not on PATH")
        return 1 if failed else 2

    print("\n2. workspace validation (duplicate uuids, link and role references)")
    with tempfile.TemporaryDirectory() as tmp:
        ws = pathlib.Path(tmp)
        subprocess.run(["trestle", "init", "--local"], cwd=ws, capture_output=True, text=True, timeout=180)
        for name, _, _ in DOCS:
            path = (out_dir / name).resolve()
            if not path.exists():
                continue
            # Importing the SSP fetches NIST's resolved profile over the network. A failed download
            # ("Cache update failure") says nothing about our documents, so it is retried, twice, with a
            # pause; any other failure, or a third failed download, still fails the check.
            for attempt in range(3):
                proc = subprocess.run(
                    ["trestle", "import", "-f", str(path), "-o", "baseline-" + path.stem],
                    cwd=ws, capture_output=True, text=True, timeout=600)
                if proc.returncode == 0 or "Cache update failure" not in (proc.stderr or "") + (proc.stdout or ""):
                    break
                shutil.rmtree(ws / "system-security-plans" / ("baseline-" + path.stem), ignore_errors=True)
                print(f"   (download of NIST's profile failed for {name}; retrying, attempt {attempt + 2} of 3)")
                time.sleep(20 * (attempt + 1))
            if proc.returncode != 0:
                failed = True
                print(f"   IMPORT FAILED {name}\n           "
                      + (proc.stderr or proc.stdout).strip()[-800:])
        proc = subprocess.run(["trestle", "validate", "-a"], cwd=ws,
                              capture_output=True, text=True, timeout=600)
        out = (proc.stdout or "") + (proc.stderr or "")
        for line in out.splitlines():
            if line.startswith("VALID:"):
                print("   valid   " + line.split("/")[-1])
            elif "WARNING" in line or "ERROR" in line:
                print("   " + line.strip())
                if "ERROR" in line:
                    failed = True
        if proc.returncode != 0:
            failed = True

    print("\n" + ("FAILED" if failed else "OK — the OSCAL package validates"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
