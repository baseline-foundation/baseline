#!/usr/bin/env python3
"""
Prove the deploy gates work, rather than assuming they do.

The deploy runs with nobody watching, so the gates are the only thing standing between a
mistake and a published mistake. A gate nobody tests is a gate nobody knows the state of.

Checks, in order of how much it would cost to be wrong about them:
  1. preflight actually rejects a planted credential  (negative test, not an assertion)
  2. preflight actually rejects a bundle containing tools/
  3. preflight accepts the real bundle
  4. the workflow never runs on pull_request — the usual way a secret leaves a repo
  5. the workflow's actions are pinned to commit SHAs, not movable tags
  6. the workflow uses an environment, and asks for no more permission than it needs
  7. the bundle builder and the preflight agree about what must not be published

Standard library only; run from the repository root.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "deploy.yml")
PREFLIGHT = os.path.join(ROOT, "tools", "preflight-deploy.py")
BUILDER = os.path.join(ROOT, "tools", "build-site-bundle.sh")

problems: list[str] = []
notes: list[str] = []


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def build(dest: str) -> bool:
    r = run(["bash", BUILDER, dest])
    if r.returncode != 0:
        problems.append(f"build-site-bundle.sh failed: {r.stderr.strip()[:200]}")
        return False
    return True


with tempfile.TemporaryDirectory() as tmp:
    bundle = os.path.join(tmp, "site")
    if build(bundle):

        # 3. The real bundle passes. Checked first: if this fails the rest is noise.
        r = run([sys.executable, PREFLIGHT, bundle])
        if r.returncode != 0:
            problems.append("preflight rejects the current bundle:\n    "
                            + "\n    ".join(r.stderr.strip().splitlines()[:6]))
        else:
            notes.append("preflight accepts the current bundle")

        # 1. Plant a credential and confirm it is caught. The string below is not a
        #    credential — no provider issued it — but it is shaped like one, which is
        #    exactly what the gate claims to detect.
        planted = os.path.join(bundle, "planted-for-selftest.md")
        with open(planted, "w", encoding="utf-8") as fh:
            fh.write("api_key = \"AKIAIOSFODNN7EXAMPLE\"\n")
        r = run([sys.executable, PREFLIGHT, bundle])
        if r.returncode == 0:
            problems.append("preflight PASSED a bundle containing a credential-shaped "
                            "string — the gate does not work")
        else:
            notes.append("preflight rejects a planted credential")
        os.remove(planted)

        # 2. Plant tools/ and confirm it is caught. This one matters because the host's
        #    malware scanner quarantines those scripts, and a silent re-inclusion would
        #    reintroduce a problem that took a support ticket to understand.
        os.makedirs(os.path.join(bundle, "tools", "checks"), exist_ok=True)
        with open(os.path.join(bundle, "tools", "checks", "x.sh"), "w") as fh:
            fh.write("#!/usr/bin/env bash\n")
        r = run([sys.executable, PREFLIGHT, bundle])
        if r.returncode == 0:
            problems.append("preflight PASSED a bundle containing tools/ — the exclusion "
                            "is not enforced")
        else:
            notes.append("preflight rejects a bundle containing tools/")
        shutil.rmtree(os.path.join(bundle, "tools"))

# ---- the workflow itself -------------------------------------------------------------

if not os.path.exists(WORKFLOW):
    problems.append("no .github/workflows/deploy.yml — the deploy is not automated, so "
                    "this gate cannot say anything about it")
else:
    text = open(WORKFLOW, encoding="utf-8").read()

    # 4. The one trigger that must never appear.
    if re.search(r"^\s*pull_request", text, re.M):
        problems.append("deploy.yml runs on pull_request, which exposes the deploy "
                        "credential to any pull request, including one from a fork")
    else:
        notes.append("deploy.yml does not run on pull_request")

    # 6. Environment, and least privilege.
    if "environment:" not in text:
        problems.append("deploy.yml does not use a GitHub Environment, so the credential "
                        "cannot be restricted to the main branch")
    else:
        notes.append("deploy.yml runs in an environment")
    perms = re.search(r"^permissions:\s*\n((?:\s+\S+:\s*\S+\n)+)", text, re.M)
    if not perms:
        problems.append("deploy.yml declares no permissions block, so it inherits more "
                        "than it needs")
    elif re.search(r":\s*write", perms.group(1)):
        problems.append("deploy.yml requests write permission; publishing needs only read")
    else:
        notes.append("deploy.yml asks for read permission only")

    # Verification must happen, or a failed upload reports success.
    if "verify-deployment.py" not in text:
        problems.append("deploy.yml never runs verify-deployment.py, so it would report "
                        "success whenever the upload did not error")
    else:
        notes.append("deploy.yml verifies the live site after publishing")

# 7. The builder and the gate must agree, or one of them is decorative.
if os.path.exists(BUILDER):
    builder_text = open(BUILDER, encoding="utf-8").read()
    pre_text = open(PREFLIGHT, encoding="utf-8").read()
    for name in ("tools", ".github", ".git"):
        in_builder = f"--exclude='{name}'" in builder_text
        in_preflight = f'"{name}/"' in pre_text
        if in_builder != in_preflight:
            problems.append(f"{name}: excluded by the builder={in_builder} but forbidden "
                            f"by preflight={in_preflight} — the two have drifted")
    if not problems:
        notes.append("builder and preflight agree on what must not be published")

# 9. Pinned actions, in every workflow — not only the deploy one.
#
# A movable tag like @v7 resolves to whatever commit its owner last pointed it at. That
# is a supply-chain hole wherever it appears: self-validation decides whether this
# repository's own record is honest, so an action that silently changes under it matters
# as much as one in the deploy. Pinning also freezes the version, which is why this gate
# exists alongside Dependabot rather than instead of it — Dependabot proposes the bump,
# a person reads it, and the pin moves in a reviewable commit.
WORKFLOW_DIR = os.path.join(ROOT, ".github", "workflows")
if os.path.isdir(WORKFLOW_DIR):
    unpinned = []
    for name in sorted(os.listdir(WORKFLOW_DIR)):
        if not name.endswith((".yml", ".yaml")):
            continue
        wf = open(os.path.join(WORKFLOW_DIR, name), encoding="utf-8").read()
        for u in re.findall(r"uses:\s*(\S+)", wf):
            ref = u.split("@")[1] if "@" in u else ""
            if not re.fullmatch(r"[0-9a-f]{40}", ref):
                unpinned.append(f"{name}: {u}")
    if unpinned:
        problems.append("workflows use actions not pinned to a commit SHA: "
                        + ", ".join(unpinned))
    else:
        notes.append("every action in every workflow is pinned to a commit SHA")

if problems:
    print(f"  FAIL deploy pipeline: {len(problems)} problem(s)")
    for p in problems:
        print(f"    {p}")
    sys.exit(1)

print(f"  ok   deploy gates verified ({len(notes)} checks: planted credential rejected, "
      f"tools/ rejected, no pull_request trigger, actions SHA-pinned)")
sys.exit(0)
