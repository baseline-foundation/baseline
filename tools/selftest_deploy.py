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
  and, after the 0.7.x review: scanning fails closed, the verifier fails closed, every
  job names bash, no checkout persists its token, the credentialed job installs nothing
  and publishes only the approved digest, the target is read before it is written,
  FTPS is explicit, and nothing deploys from a ref other than main.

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

        # 2a. Scanning must fail closed. The scan used to read only an allowlist of text
        #     extensions, so a credential in a .php or .xml file shipped unread. Plant one
        #     in an extension nobody listed.
        planted = os.path.join(bundle, "contact.php")
        with open(planted, "w", encoding="utf-8") as fh:
            fh.write('<?php $k = "AKIAIOSFODNN7EXAMPLE";\n')
        r = run([sys.executable, PREFLIGHT, bundle])
        if r.returncode == 0:
            problems.append("preflight PASSED a credential in a .php file — the scan only "
                            "reads extensions it was told about, so it fails open")
        else:
            notes.append("preflight scans files of every type, not an allowlist")
        os.remove(planted)

        # 2b. A file whose name says it is a key is refused whatever it contains.
        planted = os.path.join(bundle, "deploy.pem")
        open(planted, "w").close()
        r = run([sys.executable, PREFLIGHT, bundle])
        if r.returncode == 0:
            problems.append("preflight PASSED a bundle containing a .pem file")
        else:
            notes.append("preflight refuses key and credential files by name")
        os.remove(planted)

        # 2c. The post-deploy verifier must not count "could not check" as "absent".
        #     Drive it against a fake site that serves the real bundle but drops the
        #     connection when asked for a path that must not be published. A positive
        #     control with a 404 for those paths shows the fake is faithful — a test
        #     that always fails proves as little as one that always passes.
        import importlib.util
        import io
        import urllib.error
        spec = importlib.util.spec_from_file_location(
            "verify_deployment", os.path.join(ROOT, "tools", "verify-deployment.py"))
        vd = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vd)
        types = {".md": "text/plain", ".json": "application/json",
                 ".svg": "image/svg+xml", ".html": "text/html", "": "text/plain"}

        def fake_site(absent_behaviour):
            def fetch(url, timeout=30):
                rel = url.split("://", 1)[1].split("/", 1)[1].split("?", 1)[0]
                if any(rel == a for a in vd.ABSENT):
                    return absent_behaviour(url)
                path = os.path.join(bundle, rel)
                if rel.endswith("/") or rel == "":
                    path = os.path.join(path, "index.html")
                if not os.path.isfile(path):
                    raise urllib.error.HTTPError(url, 404, "nf", {}, io.BytesIO())
                ext = os.path.splitext(path)[1]
                with open(path, "rb") as fh:
                    return 200, types.get(ext, "application/octet-stream"), fh.read()
            return fetch

        def drop(url):
            raise OSError("connection reset by peer")

        def not_found(url):
            raise urllib.error.HTTPError(url, 404, "nf", {}, io.BytesIO())

        def verify_with(fetch):
            vd.fetch = fetch
            vd.time.sleep = lambda s: None
            argv, sys.argv = sys.argv, ["verify-deployment.py", bundle, "--retries", "1"]
            out, err = sys.stdout, sys.stderr
            sys.stdout = sys.stderr = io.StringIO()
            try:
                return vd.main()
            finally:
                sys.argv, sys.stdout, sys.stderr = argv, out, err

        if verify_with(fake_site(not_found)) != 0:
            problems.append("verify-deployment fails a site that is correct — the fake "
                            "site in this test, or the verifier, is wrong")
        elif verify_with(fake_site(drop)) == 0:
            problems.append("verify-deployment PASSED when it could not reach a path that "
                            "must be absent — a check that cannot run reported as a pass")
        else:
            notes.append("verifier treats an unreachable must-be-absent path as a failure")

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

# 10. Every job that runs a shell command names its shell.
#
# This gate exists because of a real failure, not a hypothetical one. GitHub's implicit
# shell on Linux is `bash -e`, which does not set pipefail. The deploy's preflight step
# was written as
#
#     python3 tools/preflight-deploy.py "$dir" | tee -a "$GITHUB_OUTPUT"
#
# so the step's exit status was tee's, always 0. A preflight that FAILED would have been
# reported as passed and the upload would have gone ahead — a false pass in the one gate
# whose whole purpose is to stop a bad bundle. The run that exposed it only failed by
# luck, on an unrelated output-format error.
#
# Naming the shell (`shell: bash`, at the job's defaults or on the step) gets
# `bash -eo pipefail`, where a failure anywhere in a pipeline fails the step. Checking
# for the declaration is exact; trying to find unguarded pipes by pattern is not.
#
# Checked per job, not per file: with more than one job in a workflow, one defaults
# block would otherwise vouch for a job that has none.


def jobs_of(text: str) -> dict[str, str]:
    """Split a workflow's `jobs:` section into {job id: its text}. Standard library only."""
    m = re.search(r"^jobs:\s*\n", text, re.M)
    if not m:
        return {}
    body = text[m.end():]
    heads = list(re.finditer(r"^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$", body, re.M))
    return {h.group(1): body[h.end():(heads[i + 1].start() if i + 1 < len(heads) else None)]
            for i, h in enumerate(heads)}


workflows = {}
if os.path.isdir(WORKFLOW_DIR):
    for name in sorted(os.listdir(WORKFLOW_DIR)):
        if name.endswith((".yml", ".yaml")):
            workflows[name] = open(os.path.join(WORKFLOW_DIR, name), encoding="utf-8").read()

unguarded = []
for name, wf in workflows.items():
    for job, body in jobs_of(wf).items():
        runs = len(re.findall(r"^\s*(?:-\s+)?run:", body, re.M))
        if not runs:
            continue
        if re.search(r"^\s*defaults:\s*\n\s*run:\s*\n\s*shell:\s*bash\s*$", body, re.M):
            continue
        if len(re.findall(r"^\s*shell:\s*bash\s*$", body, re.M)) >= runs:
            continue
        unguarded.append(f"{name}/{job}")
if unguarded:
    problems.append(
        "jobs run shell commands without naming the shell, so they get `bash -e` with no "
        "pipefail and a failing command in a pipeline is reported as success: "
        + ", ".join(unguarded))
else:
    notes.append("every job that runs commands names bash, so pipefail is on")

# 11. No checkout leaves the job's token on disk. actions/checkout writes GITHUB_TOKEN
#     into .git/config unless told not to. The builder excludes .git, so it should never
#     reach the web root — this makes "should" not the only thing standing in the way.
leaky = []
for name, wf in workflows.items():
    checkouts = len(re.findall(r"uses:\s*actions/checkout@", wf))
    guarded = len(re.findall(r"persist-credentials:\s*false", wf))
    if guarded < checkouts:
        leaky.append(f"{name} ({checkouts - guarded} of {checkouts})")
if leaky:
    problems.append("checkouts that leave the job token in .git/config: " + ", ".join(leaky))
else:
    notes.append("no checkout persists the job token")

# 12. self-validation and every other workflow say what they need, so none inherits the
#     repository default — which can include write.
unscoped = [n for n, wf in workflows.items() if not re.search(r"^permissions:", wf, re.M)]
if unscoped:
    problems.append("workflows with no top-level permissions block: " + ", ".join(unscoped))
else:
    notes.append("every workflow declares its permissions")

# 13–17. The deploy workflow's structure. Each line here is a decision that was made for
#        a stated reason in deploy.yml's header; this is what stops one being undone
#        quietly.
deploy_jobs = jobs_of(workflows.get("deploy.yml", ""))
credentialed = {j: b for j, b in deploy_jobs.items() if re.search(r"^\s*environment:", b, re.M)}
if len(credentialed) != 1:
    problems.append(f"deploy.yml should have exactly one job that holds the credential, "
                    f"found {len(credentialed)}")
else:
    cj, cb = next(iter(credentialed.items()))

    # 13. Nothing from a package registry runs where the password is.
    installs = re.findall(r"(pip3? install|python3? -m pip install|npm (?:install|ci)|"
                          r"gem install|curl[^\n|]*\|\s*(?:ba)?sh)", cb)
    if installs:
        problems.append(f"deploy.yml/{cj} holds the credential and also installs packages "
                        f"({', '.join(sorted(set(installs)))}) — any of them could read it. "
                        f"Install in a job without the environment")
    else:
        notes.append("the job holding the credential installs nothing from a registry")

    # 14. It publishes only what the validating job approved.
    if not (re.search(r"^\s*needs:", cb, re.M) and "needs." in cb and "outputs.digest" in cb):
        problems.append(f"deploy.yml/{cj} does not compare its bundle with the digest the "
                        f"validating job approved")
    else:
        notes.append("the credentialed job publishes only the approved digest")

    # 15. It reads the target before it writes to it.
    read_at = cb.find(".well-known/baseline.json -o")
    write_at = cb.find("mirror --reverse")
    if read_at < 0 or write_at < 0 or read_at > write_at:
        problems.append(f"deploy.yml/{cj} does not confirm the FTP account reaches Baseline's "
                        f"document root before writing — a wrong directory in cPanel would "
                        f"overwrite another site")
    else:
        notes.append("the target is confirmed before anything is written")

    # 16. Explicit FTPS, and never a plaintext fallback. cPanel does not support implicit
    #     FTPS (ftps://, port 990); explicit is AUTH TLS on 21, which ssl-force makes
    #     mandatory.
    if "ftps://" in cb or "ftp://" not in cb or cb.count("ftp:ssl-force true") < cb.count("open -u"):
        problems.append(f"deploy.yml/{cj} must use explicit FTPS — ftp:// with "
                        f"ftp:ssl-force true on every connection, never ftps://")
    else:
        notes.append("every FTP connection is explicit TLS with no plaintext fallback")

# 17. Every deploy job refuses any ref but main, so a manual dispatch from a branch cannot
#     publish that branch — whatever the environment's settings page says.
unguarded_ref = [j for j, b in deploy_jobs.items()
                 if not re.search(r"^\s*if:\s*github\.ref\s*==\s*'refs/heads/main'\s*$", b, re.M)]
if unguarded_ref:
    problems.append("deploy.yml jobs that would run on a ref other than main: "
                    + ", ".join(unguarded_ref))
elif deploy_jobs:
    notes.append("every deploy job refuses refs other than main")

if problems:
    print(f"  FAIL deploy pipeline: {len(problems)} problem(s)")
    for p in problems:
        print(f"    {p}")
    sys.exit(1)

print(f"  ok   deploy gates verified ({len(notes)} checks: planted credentials rejected in "
      f"any file type, verifier fails closed, credential job installs nothing, target "
      f"confirmed before write, explicit FTPS, main only, actions pinned, pipefail on)")
sys.exit(0)
