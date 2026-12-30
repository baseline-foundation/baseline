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

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "deploy.yml")
PREFLIGHT = os.path.join(ROOT, "tools", "preflight-deploy.py")
BUILDER = os.path.join(ROOT, "tools", "build-site-bundle.sh")

# Fake credentials for planting. None was issued by anyone, but each is shaped like a real
# one, which is what the gates claim to detect. They are assembled at run time so that no
# line of this file is itself credential-shaped: the repository's own secret scan
# (chk-no-secrets-in-repo) has no exception for test files, and a real key in a test file
# would still be a real leaked key.
FAKE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
FAKE_PASSWORD = "Hunter2" + "Hunter2Real"
FAKE_PEM_HEADER = "-----BEGIN RSA " + "PRIVATE KEY-----"
FAKE_TOKEN = "Zq9xReal" + "SecretValue77"
FAKE_FTP_PASSWORD = "Corr3ct-" + "Horse-Battery"

problems: list[str] = []
notes: list[str] = []


def triggers(text: str):
    """The event names under a workflow's `on:` key, in block or flow style."""
    m = re.search(r"""^(?:on|"on"|'on'|true):[ \t]*(.*)$""", text, re.M)
    if not m:
        return None
    inline = m.group(1).split("#", 1)[0].strip()
    if inline:
        return [x.strip().strip("'\"") for x in inline.strip("[]").split(",") if x.strip()]
    names, child = [], None
    for line in text[m.end():].splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        ind = len(line) - len(line.lstrip())
        if ind == 0:
            break
        child = ind if child is None else child
        if ind == child:
            names.append(line.strip().split(":", 1)[0].lstrip("- ").strip("'\""))
    return names


def steps_of(job_text: str) -> list:
    """(name, text) for each step of a job, from its `steps:` list."""
    m = re.search(r"^(\s*)steps:\s*$", job_text, re.M)
    if not m:
        return []
    item = " " * (len(m.group(1)) + 2) + "- "
    parts = re.split(r"(?m)^" + re.escape(item), job_text[m.end():])[1:]
    out = []
    for part in parts:
        s = item + part
        nm = re.search(r"^\s*(?:-\s+)?name:\s*(.+)$", s, re.M)
        out.append(((nm.group(1).strip() if nm else ""), s))
    return out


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
    # SELFTEST_DEPLOY_ONLY=workflow skips the bundle half. selftest_mutations.py sets it for
    # mutations of the workflow file alone, which the bundle half never reads.
    if os.environ.get("SELFTEST_DEPLOY_ONLY") != "workflow" and build(bundle):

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
            fh.write(f'api_key = "{FAKE_AWS_KEY}"\n')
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
            fh.write(f'<?php $k = "{FAKE_AWS_KEY}";\n')
        r = run([sys.executable, PREFLIGHT, bundle])
        if r.returncode == 0:
            problems.append("preflight PASSED a credential in a .php file — the scan only "
                            "reads extensions it was told about, so it fails open")
        else:
            notes.append("preflight scans files of every type, not an allowlist")
        os.remove(planted)

        # 2a-ii. Every match on a line is judged. A redacted example first on a line used to
        #        end the search for that line -- and minified files are one line long.
        #        Two matches of the SAME pattern, the first redacted: the exact bypass.
        planted = os.path.join(bundle, "minified.js")
        with open(planted, "w", encoding="utf-8") as fh:
            fh.write('var a={token: "ab<redacted>cdefghij"},b={token: "' + FAKE_TOKEN + '"};\n')
        r = run([sys.executable, PREFLIGHT, bundle])
        if r.returncode == 0:
            problems.append("preflight PASSED a credential that followed a redacted example on "
                            "the same line -- only the first match per line is judged")
        else:
            notes.append("preflight judges every match on a line")
        os.remove(planted)

        # 2a-iii. A symbolic link is refused: its target is never walked or scanned.
        outside = tempfile.mkdtemp()
        with open(os.path.join(outside, "a.md"), "w") as fh:
            fh.write(f'k = "{FAKE_AWS_KEY}"\n')
        os.symlink(outside, os.path.join(bundle, "linked"))
        r = run([sys.executable, PREFLIGHT, bundle])
        if r.returncode == 0:
            problems.append("preflight PASSED a bundle containing a symbolic link -- the "
                            "linked directory is never scanned")
        else:
            notes.append("preflight refuses symbolic links")
        os.remove(os.path.join(bundle, "linked")); shutil.rmtree(outside)

        # 2b. A file whose name says it is a key is refused whatever it contains.
        planted = os.path.join(bundle, "deploy.pem")
        open(planted, "w").close()
        r = run([sys.executable, PREFLIGHT, bundle])
        if r.returncode == 0:
            problems.append("preflight PASSED a bundle containing a .pem file")
        else:
            notes.append("preflight refuses key and credential files by name")
        os.remove(planted)

        # 2b-ii. Every credential shape, credential file name, encoding and version rule
        #        preflight claims is planted once, alone, and must be refused. Dropping any
        #        one of them used to leave this test green.
        import gzip as _gzip
        import importlib.util

        def refused(label, writer):
            box = tempfile.mkdtemp()
            copy = os.path.join(box, "site")
            shutil.copytree(bundle, copy, symlinks=True)
            writer(copy)
            r = run([sys.executable, PREFLIGHT, copy])
            shutil.rmtree(box)
            if r.returncode == 0:
                problems.append(f"preflight PASSED {label}")
                return False
            return True

        def text_plant(name, body, enc="utf-8"):
            def w(root):
                with open(os.path.join(root, name), "wb") as fh:
                    fh.write(body.encode(enc))
            return w

        before = len(problems)
        shapes = [
            ("an OpenAI-style key", "k = sk-" + "a1B2" * 6),
            ("an AWS access key id", FAKE_AWS_KEY),
            ("a GitHub token", "ghp_" + "a1B2c3D4" * 5),
            ("a fine-grained GitHub token", "github_pat_" + "a1B2c3D4_" * 6),
            ("a Slack token", "xoxb-" + "1234567890-" * 3),
            ("a Stripe key", "sk_live_" + "a1B2c3D4" * 3),
            ("a Google API key", "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"),
            ("a private key header", FAKE_PEM_HEADER),
            ("a PGP private key block", "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----"),
            ("a quoted assigned credential", f'password = "{FAKE_PASSWORD}"'),
            ("a JSON credential", '{"password": "' + FAKE_PASSWORD + '"}'),
            ("an env-file credential", "API_KEY=" + FAKE_PASSWORD),
            ("a credential behind a redaction marker", 'token = "<redacted>' + "RealSecret" + 'Value77"'),
        ]
        for label, body in shapes:
            refused(label, text_plant("plant.txt", body + "\n"))
        refused("a UTF-16 file holding a credential",
                text_plant("plant.txt", f'password = "{FAKE_PASSWORD}"\n', "utf-16"))
        def gz(root):
            with open(os.path.join(root, "notes.txt.gz"), "wb") as fh:
                fh.write(_gzip.compress(b"nothing to see"))
        refused("a compressed file", gz)
        # The list is written out here, not read from preflight, so dropping one there is
        # noticed rather than dropped from this test too.
        for magic in (b"\x1f\x8b", b"PK\x03\x04", b"BZh", b"\xfd7zXZ\x00",
                      b"7z\xbc\xaf\x27\x1c", b"\x28\xb5\x2f\xfd"):
            refused(f"a file beginning {magic!r}", lambda root, m=magic: open(
                os.path.join(root, "blob.bin"), "wb").write(m + b"\x00" * 32))
        refused("a credential on line 5000 of a long file",
                text_plant("long.txt", "ordinary text\n" * 4999 + FAKE_AWS_KEY + "\n"))
        for name in (".git-credentials", ".dockercfg", ".env", ".env.production", "id_rsa",
                     "credentials.json", ".npmrc", ".pypirc", ".netrc", "wp-config.php",
                     "server.key", "site.p12", ".htpasswd"):
            refused(f"a file named {name}", text_plant(name, "x\n"))
        def utf16be(root):
            with open(os.path.join(root, "plant.txt"), "wb") as fh:
                fh.write(b"\xfe\xff" + f'password = "{FAKE_PASSWORD}"\n'.encode("utf-16-be"))
        refused("a big-endian UTF-16 file holding a credential", utf16be)
        def zipped(root):
            with open(os.path.join(root, "bundle.zip"), "wb") as fh:
                fh.write(b"PK\x03\x04" + b"\x00" * 26)
        refused("a zip file", zipped)
        for prefix in (".git", ".github"):
            def under(root, prefix=prefix):
                os.makedirs(os.path.join(root, prefix), exist_ok=True)
                open(os.path.join(root, prefix, "config"), "w").write("x\n")
            refused(f"a bundle containing {prefix}/", under)
        for label, body in (("a prefixed env-style key", "DB_PASSWORD=" + FAKE_PASSWORD),
                            ("a secret with a suffix", "AWS_SECRET_ACCESS_KEY=" + "abcdEFGH" + "ijklMNOP1234"),
                            ("a credential behind an allowed example",
                             'password = "ghp_<redacted>' + FAKE_PASSWORD + '"')):
            refused(label, text_plant("plant.txt", body + "\n"))
        # The digest is of contents and names, so one changed byte or one renamed file is a
        # different bundle -- otherwise the publish job's digest check proves nothing.
        def digest(root):
            out = run([sys.executable, PREFLIGHT, root]).stdout
            m = re.search(r"^BUNDLE_DIGEST=(\w+)$", out, re.M)
            return m.group(1) if m else None
        box = tempfile.mkdtemp()
        one, two = os.path.join(box, "one"), os.path.join(box, "two")
        shutil.copytree(bundle, one, symlinks=True); shutil.copytree(bundle, two, symlinks=True)
        with open(os.path.join(two, "ADOPTING.md"), "ab") as fh:
            fh.write(b" ")
        d1, d2 = digest(one), digest(two)
        os.rename(os.path.join(two, "ADOPTING.md"), os.path.join(two, "ADOPTING2.md"))
        with open(os.path.join(two, "ADOPTING2.md"), "rb+") as fh:
            fh.truncate(os.path.getsize(os.path.join(one, "ADOPTING.md")))
        d3 = digest(two)
        shutil.rmtree(box)
        if not d1 or d1 == d2 or d1 == d3:
            problems.append("the bundle digest does not change when a file's bytes or name "
                            "change")
        def drop_key(key):
            def w(root):
                path = os.path.join(root, ".well-known", "baseline.json")
                doc = json.load(open(path, encoding="utf-8"))
                doc.pop(key, None)
                json.dump(doc, open(path, "w", encoding="utf-8"))
            return w
        refused("a bundle stating no protocol_version", drop_key("protocol_version"))
        refused("a bundle stating no crosswalk_version", drop_key("crosswalk_version"))
        refused("a bundle with no release number", text_plant("VERSION", "dev\n"))
        def wrong_version(root):
            with open(os.path.join(root, "VERSION"), "w") as fh:
                fh.write("9.9.9\n")
        refused("a VERSION that disagrees with the CHANGELOG", wrong_version)
        # A redacted example on its own is not a credential: the positive control.
        box = tempfile.mkdtemp(); copy = os.path.join(box, "site")
        shutil.copytree(bundle, copy, symlinks=True)
        with open(os.path.join(copy, "example.md"), "w") as fh:
            fh.write('token: "ab<redacted>cdefghij"\n')
        if run([sys.executable, PREFLIGHT, copy]).returncode != 0:
            problems.append("preflight refuses a redacted example -- the plants above prove "
                            "nothing if it refuses everything")
        shutil.rmtree(box)
        if len(problems) == before:
            notes.append(f"preflight refuses each of {len(shapes)} credential shapes, ten "
                         f"credential file names, UTF-16, compressed files and every "
                         f"missing or disagreeing version")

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

        # 2d. The verifier must notice a wrong file and a wrong media type. Without these,
        #     switching off its byte comparison or its type check left this test green.
        def tamper(fetch, rel_target, mode):
            def f(url, timeout=30):
                status, ctype, body = fetch(url, timeout)
                rel = url.split("://", 1)[1].split("/", 1)[1].split("?", 1)[0]
                if rel == rel_target:
                    if mode == "bytes":
                        body = body + b"\n<!-- tampered -->"
                    else:
                        ctype = "application/octet-stream"
                return status, ctype, body
            return f

        ordinary = "examples/example-impact-report.md"      # not one of the six named files
        if verify_with(tamper(fake_site(not_found), ordinary, "bytes")) == 0:
            problems.append("verify-deployment PASSED a live site serving different bytes for "
                            f"{ordinary} -- it does not compare every file")
        elif verify_with(tamper(fake_site(not_found), "ADOPTING.md", "type")) == 0:
            problems.append("verify-deployment PASSED ADOPTING.md served as "
                            "application/octet-stream -- the media-type check does not work")
        else:
            notes.append("verifier fails on one wrong file anywhere, and on a wrong media type")

        # 2e. Absence means 403/404/410 and nothing else, for every tracked tools/ file, and a
        #     bundle file that is missing or different fails whatever its type. The second
        #     0.7.4 review found each of these could be switched off with this test green.
        def serve_absent(status):
            def f(url):
                return status, "text/plain", b"x"
            return f

        def override(fetch, rel_target, behaviour):
            def f(url, timeout=30):
                rel = url.split("://", 1)[1].split("/", 1)[1].split("?", 1)[0]
                if urllib.parse.unquote(rel) == rel_target:
                    return behaviour(url)
                return fetch(url, timeout)
            return f

        before = len(problems)
        if verify_with(fake_site(serve_absent(200))) == 0:
            problems.append("verify-deployment PASSED a site serving the toolkit with HTTP 200")
        def server_error(url):
            raise urllib.error.HTTPError(url, 500, "err", {}, io.BytesIO())
        if verify_with(fake_site(server_error)) == 0:
            problems.append("verify-deployment counted HTTP 500 on a must-be-absent path as absent")
        if verify_with(fake_site(serve_absent(204))) == 0:
            problems.append("verify-deployment counted HTTP 204 on a must-be-absent path as absent")
        if verify_with(override(fake_site(not_found), "tools/selftest.sh",
                                serve_absent(200))) == 0:
            problems.append("verify-deployment PASSED a site serving tools/selftest.sh -- it "
                            "probes only a few named tools/ files, not every tracked one")
        if verify_with(override(fake_site(not_found), "examples/example-impact-report.md",
                                not_found)) == 0:
            problems.append("verify-deployment PASSED a site missing one bundle file")
        for target in ("pricing/index.html", "checks/chk-iac-present.json",
                       "brand/baseline-self-run.svg"):
            if verify_with(tamper(fake_site(not_found), target, "bytes")) == 0:
                problems.append(f"verify-deployment PASSED different bytes for {target}")
        if verify_with(override(fake_site(not_found), ".github/workflows/self-validate.yml",
                                serve_absent(200))) == 0:
            problems.append("verify-deployment PASSED a site serving .github/ files")
        if verify_with(tamper(fake_site(not_found), "registry/blr-baseline-foundation/report.md",
                              "bytes")) == 0:
            problems.append("verify-deployment PASSED a site serving a different registry report")
        real_run = vd.subprocess.run
        def no_git(*a, **k):
            raise OSError("git: not found")
        vd.subprocess.run = no_git
        try:
            if verify_with(fake_site(not_found)) == 0:
                problems.append("verify-deployment PASSED when it could not list tools/ to "
                                "probe -- it fell back to a few named paths in silence")
        finally:
            vd.subprocess.run = real_run
        if len(problems) == before:
            notes.append("verifier: anything but 403/404/410 is not absent; every tracked "
                         "tools/ and .github/ file probed; a missing or altered file of any "
                         "type fails; no git means failure")

        # 2f. The same verifier over real HTTP. Everything above replaces its fetch(); this
        #     runs its own, against a local server that serves the bundle, so a change to
        #     how it builds URLs or reads responses is tested too.
        import http.server
        import threading

        class Site(http.server.BaseHTTPRequestHandler):
            extra = {}
            def log_message(self, *a):
                pass
            def do_GET(self):
                rel = urllib.parse.unquote(self.path.split("?", 1)[0].lstrip("/"))
                if rel in Site.extra:
                    body, ctype = Site.extra[rel], "text/plain"
                else:
                    path = os.path.join(bundle, rel)
                    if rel == "" or rel.endswith("/"):
                        path = os.path.join(path, "index.html")
                    if rel == ".htaccess" or not os.path.isfile(path):
                        self.send_response(404); self.end_headers(); return
                    body = open(path, "rb").read()
                    ctype = types.get(os.path.splitext(path)[1], "application/octet-stream")
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        verifier = [sys.executable, os.path.join(ROOT, "tools", "verify-deployment.py"),
                    bundle, "--base", base, "--retries", "1"]
        try:
            ok_real = run(verifier).returncode == 0
            Site.extra = {"tools/selftest.sh": b"#!/usr/bin/env bash\n"}
            bad_real = run(verifier).returncode == 0
        finally:
            server.shutdown()
        if not ok_real:
            problems.append("verify-deployment fails a correct site served over real HTTP")
        elif bad_real:
            problems.append("verify-deployment PASSED a real HTTP site serving tools/selftest.sh")
        else:
            notes.append("verifier works over real HTTP, and fails there when tools/ is served")

# ---- the workflow itself -------------------------------------------------------------

if not os.path.exists(WORKFLOW):
    problems.append("no .github/workflows/deploy.yml — the deploy is not automated, so "
                    "this gate cannot say anything about it")
else:
    text = open(WORKFLOW, encoding="utf-8").read()

    # 4. Only push-to-main and manual dispatch may start the deploy. This used to grep
    #    for lines beginning `pull_request`, which missed the flow style
    #    `on: [push, pull_request_target]` -- and pull_request_target runs with the BASE
    #    ref, refs/heads/main, so it would pass every main-only guard and hand a fork's
    #    pull request the credential. The `on:` key is now parsed, both styles.
    trig = triggers(text)
    allowed = {"push", "workflow_dispatch"}
    if trig is None:
        problems.append("deploy.yml: could not read its `on:` triggers")
    elif set(trig) - allowed:
        problems.append("deploy.yml can be started by " + ", ".join(sorted(set(trig) - allowed))
                        + " -- only push to main and manual dispatch may start the deploy")
    elif set(trig) != allowed:
        problems.append(f"deploy.yml triggers are {sorted(trig)}; expected push and "
                        f"workflow_dispatch")
    else:
        notes.append("deploy.yml starts only on push and manual dispatch")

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


# 7. The builder and the gate must agree, or one of them is decorative. Judged by what
#    the builder produces, not by reading its source for a string.
if os.environ.get("SELFTEST_DEPLOY_ONLY") != "workflow" and os.path.exists(BUILDER):
    with tempfile.TemporaryDirectory() as tmp7:
        out = os.path.join(tmp7, "site")
        if build(out):
            leaked = [n for n in ("tools", ".github", ".git", "DEPLOY.md")
                      if os.path.lexists(os.path.join(out, n))]
            if leaked:
                problems.append(f"the builder shipped {', '.join(leaked)}, which preflight "
                                f"forbids -- the two have drifted")
            else:
                notes.append("the builder leaves out everything preflight forbids")
        # 7b. What ships is what git tracks. A scratch copy gets an untracked file the
        #     builder must leave behind, and loses .htaccess from the index, which the
        #     builder must refuse.
        copy = os.path.join(tmp7, "repo")
        shutil.copytree(ROOT, copy, symlinks=True,
                        ignore=shutil.ignore_patterns("__pycache__"))
        open(os.path.join(copy, "stray-untracked.env"), "w").write("LOCAL=1\n")
        out2 = os.path.join(tmp7, "site2")
        r = run(["bash", os.path.join(copy, "tools", "build-site-bundle.sh"), out2])
        if r.returncode != 0:
            problems.append(f"builder failed on a clean copy: {r.stderr.strip()[:200]}")
        elif os.path.lexists(os.path.join(out2, "stray-untracked.env")):
            problems.append("the builder shipped a file git does not track")
        else:
            notes.append("the builder ships tracked files only")
        subprocess.run(["git", "-C", copy, "rm", "-q", "--cached", ".htaccess"],
                       capture_output=True, check=False)
        r = run(["bash", os.path.join(copy, "tools", "build-site-bundle.sh"), out2])
        if r.returncode == 0:
            problems.append("the builder built a bundle without .htaccess")
        else:
            notes.append("the builder refuses a bundle without .htaccess")

        # 7c. A tools/ folder below the top level is site content and ships; a tracked file
        #     missing from the working tree stops the build; a folder that is not a git
        #     checkout stops the build rather than being copied whole.
        def fresh_copy(name, keep_git=True):
            dest = os.path.join(tmp7, name)
            shutil.copytree(ROOT, dest, symlinks=True, ignore=shutil.ignore_patterns(
                *(["__pycache__"] if keep_git else ["__pycache__", ".git"])))
            return dest

        c = fresh_copy("nested")
        os.makedirs(os.path.join(c, "examples", "tools"), exist_ok=True)
        open(os.path.join(c, "examples", "tools", "keep.txt"), "w").write("site content\n")
        subprocess.run(["git", "-C", c, "add", "-f", "examples/tools/keep.txt"],
                       capture_output=True, check=False)
        out3 = os.path.join(tmp7, "site3")
        r = run(["bash", os.path.join(c, "tools", "build-site-bundle.sh"), out3])
        if r.returncode != 0 or not os.path.exists(os.path.join(out3, "examples", "tools", "keep.txt")):
            problems.append("the builder drops a tools/ folder below the top level -- only "
                            "the top-level tools/ is excluded")
        else:
            notes.append("the builder excludes only the top-level tools/")
        c = fresh_copy("missing")
        os.remove(os.path.join(c, "ADOPTING.md"))
        if run(["bash", os.path.join(c, "tools", "build-site-bundle.sh"), out3]).returncode == 0:
            problems.append("the builder built a bundle with a tracked file missing")
        else:
            notes.append("the builder refuses when a tracked file is missing")
        c = fresh_copy("submodule")
        # The submodule's folder exists, as it would after a checkout, so the build can only
        # stop because it is a submodule -- not because a tracked path is missing.
        os.makedirs(os.path.join(c, "vendored", "tools"))
        open(os.path.join(c, "vendored", "tools", "x.sh"), "w").write("echo\n")
        subprocess.run(["git", "-C", c, "update-index", "--add", "--cacheinfo",
                        "160000," + "a" * 40 + ",vendored"], capture_output=True, check=False)
        if run(["bash", os.path.join(c, "tools", "build-site-bundle.sh"), out3]).returncode == 0:
            problems.append("the builder built a repository containing a submodule")
        else:
            notes.append("the builder refuses a submodule")
        outer = os.path.join(tmp7, "outer")
        inner = os.path.join(outer, "repo")
        # A clean copy: the builder must stop at the path test, not at a later one.
        shutil.copytree(ROOT, inner, symlinks=True, ignore=shutil.ignore_patterns("__pycache__"))
        for label, dest in (("inside the repository", os.path.join(inner, "catalog")),
                            ("that contains the repository", outer)):
            r = run(["bash", os.path.join(inner, "tools", "build-site-bundle.sh"), dest])
            if r.returncode == 0 or not os.path.isfile(os.path.join(inner, "catalog", "crosswalk.json")):
                problems.append(f"the builder accepted an output directory {label}")
                break
        else:
            notes.append("the builder refuses an output directory inside or above the repository")
        # Through a symbolic link to the checkout, as on macOS where /tmp is one: a path
        # test against the unresolved repository path missed this and deleted catalog/.
        link = os.path.join(tmp7, "linked-checkout")
        os.symlink(inner, link)
        r = run(["bash", os.path.join(link, "tools", "build-site-bundle.sh"),
                 os.path.join(link, "catalog")])
        if r.returncode == 0 or not os.path.isfile(os.path.join(inner, "catalog", "crosswalk.json")):
            problems.append("the builder, run through a symlinked checkout, built into the "
                            "repository's own catalog/")
        else:
            notes.append("the builder's path test holds through a symlinked checkout")
        c = fresh_copy("nogit", keep_git=False)
        if run(["bash", os.path.join(c, "tools", "build-site-bundle.sh"), out3]).returncode == 0:
            problems.append("the builder built from a folder that is not a git checkout")
        else:
            notes.append("the builder refuses a folder that is not a git checkout")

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

# 11b. A workflow that runs the validator checks out the full history: discovery reads who made
#      the commits (AI agents included) and evidence is dated by its last commit, and a shallow
#      clone shows neither.
def _jobs(wf: str) -> list[str]:
    """Each job's text, comments removed, so a commented-out setting or another job's cannot count."""
    text = "\n".join(re.sub(r"(^|\s)#.*$", "", line) for line in wf.splitlines())
    body = text.split("\njobs:", 1)[-1]
    return re.split(r"\n  (?=[A-Za-z0-9_-]+:\s*\n)", body)[1:]


shallow = [n for n, wf in workflows.items()
           for job in _jobs(wf) if "baseline-validate.py" in job
           and not re.search(r"fetch-depth:\s*['\"]?0['\"]?\s*$", job, re.M)]
_probe = workflows.get("deploy.yml", "").replace("fetch-depth: 0", "fetch-depth: 1  # fetch-depth: 0 is required", 1)
if any(re.search(r"fetch-depth:\s*['\"]?0['\"]?\s*$", j, re.M) for j in _jobs(_probe) if "baseline-validate.py" in j):
    problems.append("the shallow-clone gate is fooled by a comment that mentions fetch-depth: 0")
if shallow:
    problems.append("workflows that run the validator on a shallow clone: " + ", ".join(shallow))
else:
    notes.append("every workflow that runs the validator checks out the full history")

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

    steps = steps_of(cb)
    by_name = {n: s for n, s in steps}
    order = [n for n, _ in steps]

    def step(name):
        s = by_name.get(name)
        if s is None:
            problems.append(f"deploy.yml/{cj}: step {name!r} is missing")
        return s or ""

    def must(name, *needles, why):
        s = step(name)
        if not s:
            return False
        missing = [n for n in needles if n not in s]
        if missing:
            problems.append(f"deploy.yml/{cj} step {name!r} no longer contains "
                            f"{missing[0]!r} -- {why}")
            return False
        return True

    # Each check here used to accept the guarded line's mere presence somewhere in the job.
    # The 0.7.4 independent review found nine ways to break a gate that way and keep this
    # self-test green -- `if false; then` around a comparison, `if False:` around the
    # identity test, verify-certificate off. Each guarantee is now asserted as the exact
    # text of the step that provides it, and tools/selftest_mutations.py breaks each one to
    # prove the assertion notices.

    # 14–15. The gates are run, not read. Each gate step's own shell is extracted from the
    #        workflow and executed the way GitHub runs it (bash -eo pipefail), with fakes
    #        for git and lftp, against inputs it must accept and inputs it must refuse. A
    #        gate that has been edited to pass everything -- `exit 0` added, a variable
    #        overwritten, a condition inverted -- fails here whatever its text looks like.
    #        The second 0.7.4 review broke eighteen gates that a text check had let through.
    if not re.search(r"^\s*needs:\s*gate\s*$", cb, re.M):
        problems.append(f"deploy.yml/{cj} does not wait for the validating job")

    def run_block(step_text):
        m = re.search(r"^(\s*)run:\s*\|\s*\n", step_text, re.M)
        if m:
            lines, base = [], None
            for line in step_text[m.end():].splitlines():
                if line.strip() and len(line) - len(line.lstrip()) <= len(m.group(1)):
                    break
                if base is None and line.strip():
                    base = len(line) - len(line.lstrip())
                lines.append(line[base:] if base and len(line) >= base else line.strip())
            return "\n".join(lines)
        m = re.search(r"^\s*run:\s*(\S.*)$", step_text, re.M)
        return m.group(1) if m else ""

    def gate_case(name, env, expect_ok, label, setup=None, step_text=None, check=None):
        """Run one gate step's own shell. Refusals are tried under both events that can
        start the workflow, so a gate that skips itself on one of them is caught."""
        events = ["push"] if expect_ok else ["push", "workflow_dispatch"]
        return all(_gate_case(name, env, expect_ok, label, setup, step_text, check, ev)
                   for ev in events)

    def _gate_case(name, env, expect_ok, label, setup, step_text, check, event):
        script = run_block(step_text if step_text is not None else by_name.get(name, ""))
        if not script:
            problems.append(f"deploy.yml/{cj}: step {name!r} is missing or has no run block")
            return False
        with tempfile.TemporaryDirectory() as box:
            fakebin = os.path.join(box, "bin")
            os.makedirs(fakebin)
            rt = os.path.join(box, "runner")
            os.makedirs(rt)
            # Each fake refuses any call but the one reviewed, so a step that asks a different
            # question (git rev-parse HEAD instead of ls-remote) fails here as well.
            for tool, body in (("git", 'if [ "$*" != "ls-remote https://github.com/o/r.git '
                                       'refs/heads/main" ]; then echo "unexpected git $*" >&2; '
                                       'exit 97; fi\n'
                                       'if [ -n "${FAKE_GIT_FAIL:-}" ]; then exit 128; fi\n'
                                       'printf "%s\\trefs/heads/main\\n" "$FAKE_MAIN"\n'),
                               # The target file lands before a failure, so a step that
                               # ignores lftp's exit status is caught, not saved by luck.
                               # lftp: one script via -c, nothing else; the script's
                               # commands are checked line by line in 16 below.
                               ("lftp", 'if [ "$#" -ne 2 ] || [ "$1" != "-c" ]; then '
                                        'echo "unexpected lftp $*" >&2; exit 97; fi\n'
                                        'printf "%s\\n" "$@" >> "$RUNNER_TEMP/lftp.args"\n'
                                        'if [ -n "${FAKE_TARGET:-}" ]; then cp "$FAKE_TARGET" '
                                        '"$RUNNER_TEMP/target.json"; fi\n'
                                        'if [ -n "${FAKE_LFTP_FAIL:-}" ]; then exit 1; fi\n'),
                               # grep: exactly `-rqF -f <pattern-fd> -- $RUNNER_TEMP/site`.
                               # A flag added (-I skips binary files, -w whole words) or a
                               # path narrowed is a different search.
                               ("grep", 'if [ "$#" -ne 5 ] || [ "$1" != "-rqF" ] || [ "$2" != "-f" ] '
                                        '|| [ "$4" != "--" ] || [ "$5" != "$RUNNER_TEMP/site" ]; then '
                                        'echo "unexpected grep $*" >&2; exit 96; fi\n'
                                        'if [ -n "${FAKE_GREP_RC:-}" ]; then exit "$FAKE_GREP_RC"; fi\n'
                                        'exec ' + (shutil.which("grep") or "/bin/grep") + ' "$@"\n')):
                path = os.path.join(fakebin, tool)
                with open(path, "w") as fh:
                    fh.write("#!/usr/bin/env bash\n" + body)
                os.chmod(path, 0o755)
            out_file = os.path.join(box, "github_output")
            open(out_file, "w").close()
            # What GitHub sets for every step. Nothing else from this machine leaks in.
            full = {"PATH": fakebin + os.pathsep + os.environ.get("PATH", ""),
                    "HOME": box, "RUNNER_TEMP": rt, "GITHUB_REPOSITORY": "o/r",
                    "CI": "true", "GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": event,
                    "GITHUB_REF": "refs/heads/main", "GITHUB_REF_NAME": "main",
                    "GITHUB_SHA": "a" * 40, "GITHUB_OUTPUT": out_file,
                    "GITHUB_STEP_SUMMARY": os.path.join(box, "summary"), "LANG": "C.UTF-8"}
            cwd = ROOT
            if setup:
                cwd = setup(rt, box, full) or ROOT
            full.update(env)
            script_path = os.path.join(box, "step.sh")
            with open(script_path, "w") as fh:
                fh.write(script)
            r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", script_path],
                               cwd=cwd, env=full, capture_output=True, text=True, timeout=60)
            outputs = open(out_file).read()
        if (r.returncode == 0) != expect_ok:
            problems.append(f"deploy.yml/{cj} step {name!r} "
                            f"{'refused' if expect_ok else 'ACCEPTED'} {label} on {event} "
                            f"(exit {r.returncode})")
            return False
        if check and not check(outputs):
            problems.append(f"deploy.yml/{cj} step {name!r}: wrong step output for {label}: "
                            f"{outputs.strip()!r}")
            return False
        return True

    DIGEST = "Confirm this is the bundle the validating job approved"
    HEAD = "Confirm this commit is still the head of main"
    WORDS = "Refuse nonpublic words in tracked files"
    CRED = "Check the credential is present and well-formed"
    PWSCAN = "Refuse a bundle that contains the deploy password"
    TARGET = "Confirm the FTP account points at Baseline's document root"
    good = {"FTP_HOST": "ftp.example.org", "FTP_USER": "deploy@example.org",
            "LFTP_PASSWORD": FAKE_FTP_PASSWORD}

    before = len(problems)
    gate_case(DIGEST, {"APPROVED": "abc", "BUILT": "abc"}, True, "matching digests")
    gate_case(DIGEST, {"APPROVED": "abc", "BUILT": "abd"}, False, "different digests")
    gate_case(DIGEST, {"APPROVED": "", "BUILT": ""}, False, "no approved digest")
    if len(problems) == before:
        notes.append("run: the digest gate passes the approved bundle and refuses any other")

    before = len(problems)
    gate_case(HEAD, {"GITHUB_SHA": "a" * 40, "FAKE_MAIN": "a" * 40}, True, "the head of main")
    gate_case(HEAD, {"GITHUB_SHA": "a" * 40, "FAKE_MAIN": "b" * 40}, False, "an older commit")
    gate_case(HEAD, {"GITHUB_SHA": "a" * 40, "FAKE_GIT_FAIL": "1"}, False,
              "a commit when main could not be read")
    if len(problems) == before:
        notes.append("run: only the head of main is published; an unreadable main stops it")

    # The scanner itself is tested by self-test gate 27. Here it is a stand-in that exits as
    # told, to show what the step does with each answer: 0 clean, 1 found, 2 no terms given
    # (said aloud, does not block), anything else could not run.
    def scanner_exiting(rc):
        def setup(rt, box, env):
            os.makedirs(os.path.join(box, "repo", "tools"))
            with open(os.path.join(box, "repo", "tools", "nonpublic_scan.py"), "w") as fh:
                fh.write(f"raise SystemExit({rc})\n")
            return os.path.join(box, "repo")
        return setup
    before = len(problems)
    gate_case(WORDS, {}, True, "a clean tree", scanner_exiting(0))
    gate_case(WORDS, {}, True, "a tree when no terms are set", scanner_exiting(2))
    gate_case(WORDS, {}, False, "a tree holding a nonpublic word", scanner_exiting(1))
    gate_case(WORDS, {}, False, "a search that could not run", scanner_exiting(3))
    if len(problems) == before:
        notes.append("run: a nonpublic word, or a search that could not run, stops the publish")

    before = len(problems)
    gate_case(CRED, good, True, "a well-formed credential")
    for label, bad in (("a host with a newline", {"FTP_HOST": "h\nx"}),
                       ("a user with a carriage return", {"FTP_USER": "u\rx"}),
                       ("a host with a space", {"FTP_HOST": "h x"}),
                       ("a user with a quote", {"FTP_USER": "u'x"}),
                       ("a missing password", {"LFTP_PASSWORD": ""})):
        gate_case(CRED, {**good, **bad}, False, label)
    if len(problems) == before:
        notes.append("run: the credential check refuses empty values and unsafe characters")

    def site_with(content):
        def setup(rt, box, env):
            os.makedirs(os.path.join(rt, "site"))
            with open(os.path.join(rt, "site", "index.html"), "w") as fh:
                fh.write(content)
        return setup

    before = len(problems)
    gate_case(PWSCAN, good, True, "a clean bundle", site_with("<p>hello</p>"))
    gate_case(PWSCAN, good, False, "a bundle containing the password",
              site_with(f"<p>{FAKE_FTP_PASSWORD}</p>"))
    gate_case(PWSCAN, good, False, "the password inside a word",
              site_with(f"x{FAKE_FTP_PASSWORD}x"))
    def json_leak(rt, box, env):
        os.makedirs(os.path.join(rt, "site", "data"))
        with open(os.path.join(rt, "site", "data", "x.json"), "w") as fh:
            fh.write('{"p": "' + FAKE_FTP_PASSWORD + '"}')
    gate_case(PWSCAN, good, False, "the password in a .json file deep in the bundle", json_leak)
    def binary_leak(rt, box, env):
        os.makedirs(os.path.join(rt, "site"))
        with open(os.path.join(rt, "site", "logo.png"), "wb") as fh:
            fh.write(b"\x89PNG\r\n\x1a\n\x00\x00" + FAKE_FTP_PASSWORD.encode() + b"\x00\xff")
    gate_case(PWSCAN, good, False, "the password inside a binary file", binary_leak)
    gate_case(PWSCAN, good, False, "a bundle it could not search (no bundle)")
    gate_case(PWSCAN, {**good, "LFTP_PASSWORD": ""}, False, "an empty password",
              site_with("<p>hello</p>"))
    gate_case(PWSCAN, {**good, "FAKE_GREP_RC": "2"}, False, "a search that errored",
              site_with("<p>hello</p>"))
    if len(problems) == before:
        notes.append("run: the password scan refuses a leak and a search that cannot run")

    def target_file(doc):
        def setup(rt, box, env):
            path = os.path.join(box, "target.json")
            with open(path, "w") as fh:
                fh.write(doc)
            env["FAKE_TARGET"] = path
        return setup

    ours = '{"organization": "Baseline Foundation", "site": "https://thebaselinefoundation.org"}'
    before = len(problems)
    gate_case(TARGET, good, True, "Baseline's own document root", target_file(ours))
    gate_case(TARGET, good, False, "another site's directory",
              target_file('{"organization": "Someone else", "site": "https://another-site.example"}'))
    gate_case(TARGET, good, False, "an unreadable target file", target_file("{not json"))
    gate_case(TARGET, good, False, "a target file with no site field",
              target_file('{"organization": "Baseline Foundation"}'))
    gate_case(TARGET, good, False, "a target file with no organization field",
              target_file('{"site": "https://thebaselinefoundation.org"}'))
    gate_case(TARGET, good, False, "Baseline's organization at another site (a staging copy)",
              target_file('{"organization": "Baseline Foundation", "site": "https://staging.example.org"}'))
    gate_case(TARGET, good, False, "another organization at Baseline's site",
              target_file('{"organization": "Someone else", "site": "https://thebaselinefoundation.org"}'))
    gate_case(TARGET, {**good, "FAKE_LFTP_FAIL": "1"}, False, "a failed FTP login",
              target_file(ours))
    if len(problems) == before:
        notes.append("run: the target is confirmed as Baseline's before anything is written")

    # The Preflight step is the digest's only source. Run it against a stand-in preflight
    # that passes, fails while still printing a digest, or passes without one: only the
    # first may succeed, and its output must be exactly the digest. Both jobs' Preflight
    # steps must be the same text, so testing one tests both.
    gate_jobs_all = [j for j in deploy_jobs if j != cj]
    gate_pf = dict(steps_of(deploy_jobs[gate_jobs_all[0]])).get("Preflight", "") if gate_jobs_all else ""
    if run_block(gate_pf) != run_block(by_name.get("Preflight", "")) or not gate_pf:
        problems.append("deploy.yml: the two jobs' Preflight steps differ, or one is missing")

    def stub_preflight(mode):
        def setup(rt, box, env):
            work = os.path.join(box, "work")
            os.makedirs(os.path.join(work, "tools"))
            body = {"ok": 'print("preflight ok"); print("BUNDLE_DIGEST=" + "d" * 64)',
                    "fail": 'import sys; print("BUNDLE_DIGEST=" + "d" * 64); sys.exit(1)',
                    "none": 'print("preflight ok")'}[mode]
            with open(os.path.join(work, "tools", "preflight-deploy.py"), "w") as fh:
                fh.write(body + "\n")
            return work
        return setup

    before = len(problems)
    for job_label, text in (("publish", by_name.get("Preflight", "")), ("validate", gate_pf)):
        gate_case("Preflight", {}, True, f"a passing preflight ({job_label})",
                  stub_preflight("ok"), step_text=text,
                  check=lambda o: o.strip() == "BUNDLE_DIGEST=" + "d" * 64)
        gate_case("Preflight", {}, False, f"a failing preflight ({job_label})",
                  stub_preflight("fail"), step_text=text)
        gate_case("Preflight", {}, False, f"a preflight with no digest ({job_label})",
                  stub_preflight("none"), step_text=text)
    if len(problems) == before:
        notes.append("run: a failing preflight stops both jobs; only its digest is passed on")

    BUILD_RUN = 'bash tools/build-site-bundle.sh "$RUNNER_TEMP/site"'
    VALIDATE_RUN = ('python3 tools/baseline-validate.py --target . --fail-on never \\\n'
                    '  --oscal-dir /tmp/oscal --out /tmp/artifact.json --report /tmp/report.md\n'
                    'python -m pip install --quiet --upgrade pip\n'
                    'python -m pip install --quiet compliance-trestle\n'
                    'python3 tools/validate_oscal.py /tmp/oscal')
    exact = [(cj, "Build the site bundle", by_name.get("Build the site bundle", ""), BUILD_RUN)]
    if gate_jobs_all:
        gby_all = dict(steps_of(deploy_jobs[gate_jobs_all[0]]))
        exact += [(gate_jobs_all[0], "Build the site bundle", gby_all.get("Build the site bundle", ""), BUILD_RUN),
                  (gate_jobs_all[0], "Validate this repository and its OSCAL package",
                   gby_all.get("Validate this repository and its OSCAL package", ""), VALIDATE_RUN)]
    for job, nm, text, want in exact:
        if run_block(text).strip() != want:
            problems.append(f"deploy.yml/{job} step {nm!r} is not exactly the reviewed command")
    # An expression inside a script is substituted by GitHub before the shell sees it, and
    # nothing here can render it -- so a gate could behave differently there than in this
    # test. Expressions belong in env:, where the tests above supply them.
    in_run = [n or "(unnamed)" for j, b in deploy_jobs.items() for n, s in steps_of(b)
              if "${{" in run_block(s)]
    if in_run:
        problems.append("deploy.yml: ${{ }} expressions inside run scripts: " + ", ".join(in_run))
    else:
        notes.append("no deploy script contains a ${{ }} expression; inputs arrive via env")

    # Each gate gets its inputs from exactly the place reviewed: the secret or output it
    # names, under the variable its shell reads. Renaming one silently empties it.
    def env_of(step_text):
        m = re.search(r"^(\s*)env:\s*\n((?:\1\s+\S.*\n)+)", step_text, re.M)
        if not m:
            return {}
        return dict(re.findall(r"^\s+([A-Za-z_][A-Za-z0-9_]*):\s*(.+?)\s*$", m.group(2), re.M))
    cred_env = {"FTP_HOST": "${{ secrets.CPANEL_FTP_HOST }}",
                "FTP_USER": "${{ secrets.CPANEL_FTP_USER }}",
                "LFTP_PASSWORD": "${{ secrets.CPANEL_FTP_PASSWORD }}"}
    want_env = {DIGEST: {"APPROVED": "${{ needs.gate.outputs.digest }}",
                         "BUILT": "${{ steps.preflight.outputs.BUNDLE_DIGEST }}"},
                CRED: cred_env, TARGET: cred_env, "Publish over FTPS": cred_env,
                PWSCAN: {"LFTP_PASSWORD": "${{ secrets.CPANEL_FTP_PASSWORD }}"},
                WORDS: {"BASELINE_NONPUBLIC_TERMS": "${{ secrets.NONPUBLIC_TERMS }}"}}
    wrong_env = [n for n, e in want_env.items() if env_of(by_name.get(n, "")) != e]
    if wrong_env:
        problems.append(f"deploy.yml/{cj}: these gates no longer receive exactly the inputs "
                        f"reviewed: {', '.join(wrong_env)}")
    else:
        notes.append("each gate reads exactly the secret or output it was reviewed with")

    # Order, and no step switched off. Every gate must run, in this order, unconditionally;
    # only the summary step may run after a failure.
    PUBLISH_ORDER = ["", "Build the site bundle", "Preflight", DIGEST, HEAD, WORDS,
                     "Install lftp",
                     CRED, PWSCAN, TARGET, "Publish over FTPS", "Verify the deployment",
                     "Record what was published"]
    if order != PUBLISH_ORDER:
        problems.append(f"deploy.yml/{cj}: steps are {order}, expected exactly {PUBLISH_ORDER}")
    conditional = [n or "(checkout)" for n, s in steps
                   if re.search(r"^\s*(-\s+)?if:", s, re.M) and n != "Record what was published"]
    if conditional:
        problems.append(f"deploy.yml/{cj}: conditional steps: {', '.join(conditional)}")
    if order == PUBLISH_ORDER and not conditional:
        notes.append("every publish gate runs, unconditionally, in the stated order")

    # The validating job: the self-test and the validator must run, unconditionally, before
    # the bundle is approved. Deleting the self-test step used to leave this test green.
    gate_jobs = [j for j in deploy_jobs if j != cj]
    if len(gate_jobs) != 1:
        problems.append(f"deploy.yml should have exactly one validating job, found {gate_jobs}")
    else:
        gsteps = steps_of(deploy_jobs[gate_jobs[0]])
        gorder = [n for n, _ in gsteps]
        GATE_ORDER = ["", "", "Self-test", "Validate this repository and its OSCAL package",
                      "Build the site bundle", "Preflight"]
        gby = dict(gsteps)
        if gorder != GATE_ORDER:
            problems.append(f"deploy.yml/{gate_jobs[0]}: steps are {gorder}, expected {GATE_ORDER}")
        elif run_block(gby["Self-test"]).strip() != "bash tools/selftest.sh":
            problems.append("deploy.yml: the Self-test step no longer runs `bash tools/selftest.sh`")
        elif any(re.search(r"^\s*(-\s+)?if:", s, re.M) for _, s in gsteps):
            problems.append(f"deploy.yml/{gate_jobs[0]}: a validating step is conditional")
        elif "--fail-on never" not in run_block(gby["Validate this repository and its OSCAL package"]) \
                or "validate_oscal.py" not in run_block(gby["Validate this repository and its OSCAL package"]):
            problems.append("deploy.yml: the validate step no longer runs the validator and OSCAL check")
        else:
            notes.append("the validating job runs the self-test and validator, unconditionally")

    # 16. Every lftp session: explicit TLS, data channel protected, certificate verified,
    #     fail on any error, password from the environment and never on the command line.
    sessions = re.findall(r'lftp -c "(.*?)"\s*(?:\|\||$)', cb, re.S | re.M)
    tls = ["set ftp:ssl-force true;", "set ftp:ssl-protect-data true;",
           "set ssl:verify-certificate true;", "set cmd:fail-exit true;",
           "--env-password 'ftp://$FTP_HOST';"]
    bad16 = []
    if len(sessions) != 2:
        bad16.append(f"expected two lftp sessions (read, then publish), found {len(sessions)}")
    ALLOWED_SETS = {("ftp:ssl-force", "true"), ("ftp:ssl-protect-data", "true"),
                    ("ssl:verify-certificate", "true"), ("net:max-retries", "3"),
                    ("net:timeout", "20"), ("cmd:fail-exit", "true")}
    for s in sessions:
        bad16 += [f"missing {x!r}" for x in tls if x not in s]
        sets = set(re.findall(r"^\s*set\s+(\S+)\s+([^;\s]+)\s*;", s, re.M))
        if sets != ALLOWED_SETS:
            bad16.append(f"settings differ from the reviewed set: "
                         f"{sorted(sets ^ ALLOWED_SETS)}")
        if len(re.findall(r"\bset\b", s)) != len(ALLOWED_SETS):
            bad16.append("a setting was added outside the reviewed list")
        if re.search(r"(ssl-force|ssl-protect-data|verify-certificate|fail-exit)\s+(false|no|off)", s) \
                or "ftps://" in s or "LFTP_PASSWORD" in s:
            bad16.append("a session weakens TLS, uses ftps://, or puts the password on the command line")
    # The commands each session runs, exactly. A session that reads the target from
    # somewhere else (`!cp` runs a local command) or mirrors somewhere else is not the
    # session that was reviewed.
    def commands(session):
        flat = re.sub(r"\\\s*\n\s*", " ", session)
        return [re.sub(r"\s+", " ", c).strip() for c in flat.split(";") if c.strip()]
    SETS = ["set ftp:ssl-force true", "set ftp:ssl-protect-data true",
            "set ssl:verify-certificate true", "set net:max-retries 3", "set net:timeout 20",
            "set cmd:fail-exit true", "open -u '$FTP_USER' --env-password 'ftp://$FTP_HOST'"]
    want_sessions = [SETS + ["get .well-known/baseline.json -o '$RUNNER_TEMP/target.json'", "bye"],
                     SETS + ["mirror --reverse --no-perms --parallel=4 --exclude-glob "
                             ".well-known/acme-challenge/ '$RUNNER_TEMP/site/' ./", "bye"]]
    if [commands(s) for s in sessions] != want_sessions:
        bad16.append("the FTP sessions' commands differ from the reviewed read-then-mirror")
    if bad16:
        problems.append(f"deploy.yml/{cj} FTP sessions: " + "; ".join(sorted(set(bad16))))
    else:
        notes.append("every FTP session is explicit TLS, verified, password via environment")

    # 16a. The live site is verified -- an unconditional step, after the upload.
    v = by_name.get("Verify the deployment", "")
    if not re.search(r'^\s*run:\s*python3 tools/verify-deployment\.py "\$RUNNER_TEMP/site"\s*$', v, re.M):
        problems.append(f"deploy.yml/{cj}: the verify step does not run "
                        f"`python3 tools/verify-deployment.py \"$RUNNER_TEMP/site\"`")
    elif re.search(r"^\s*(if|continue-on-error):", v, re.M):
        problems.append(f"deploy.yml/{cj}: the verify step is conditional or allowed to fail")
    elif "Publish over FTPS" in order and order.index("Verify the deployment") < order.index("Publish over FTPS"):
        problems.append(f"deploy.yml/{cj}: the verify step runs before the upload")
    else:
        notes.append("the live site is verified after every upload")

    # 16b. Nothing may be allowed to fail; nothing may write; no foreign action or extra
    #      secret where the credential is; the password reaches only the steps that need it.
    whole = workflows.get("deploy.yml", "")
    before = len(problems)
    if re.search(r"^\s*continue-on-error:", whole, re.M):
        problems.append("deploy.yml: a step or job is allowed to fail (continue-on-error)")
    if re.search(r"^\s*permissions:\s*write-all", whole, re.M) or \
            re.search(r"^\s+[\w-]+:\s*write\s*$", whole, re.M):
        problems.append("deploy.yml requests write permission somewhere")
    foreign = [u for u in re.findall(r"uses:\s*(\S+)", cb) if not u.startswith("actions/checkout@")]
    if foreign:
        problems.append(f"deploy.yml/{cj} runs actions other than checkout where the "
                        f"credential is: {', '.join(foreign)}")
    expected = {"CPANEL_FTP_HOST", "CPANEL_FTP_USER", "CPANEL_FTP_PASSWORD", "NONPUBLIC_TERMS"}
    # The private words are readable only from main: no other workflow may ask for them.
    elsewhere = sorted(f for f, t in workflows.items()
                       if f != "deploy.yml" and "NONPUBLIC_TERMS" in t)
    if elsewhere:
        problems.append("NONPUBLIC_TERMS is read outside the production environment, in "
                        + ", ".join(elsewhere))
    extra = set(re.findall(r"secrets\.([A-Za-z0-9_]+)", whole)) - expected
    if extra:
        problems.append("deploy.yml reads unexpected secrets: " + ", ".join(sorted(extra)))
    pw_steps = {"Check the credential is present and well-formed",
                "Refuse a bundle that contains the deploy password", TARGET, "Publish over FTPS"}
    leaky = [n or "(unnamed)" for n, s in steps if "secrets.CPANEL_FTP_PASSWORD" in s and n not in pw_steps]
    if leaky:
        problems.append(f"deploy.yml/{cj}: the password is given to {', '.join(leaky)}")
    if len(problems) == before:
        notes.append("the credential reaches only the steps that need it; nothing may fail or write")

# 16c. tools/selftest.sh is the gate this whole file runs inside, so it cannot fully test
#      itself; a change to it is judged by the changed script (DEPLOY.md, "two limits").
#      What can be checked from here is that it still ends by reporting what it found.
st = open(os.path.join(ROOT, "tools", "selftest.sh"), encoding="utf-8").read()
st_lines = [l.strip() for l in st.splitlines() if l.strip() and not l.strip().startswith("#")]
if not st_lines or st_lines[-1] != 'exit "$fail"' or re.search(r"^\s*exit\s+0\b", st, re.M) \
        or "set +e" in st:
    problems.append('tools/selftest.sh no longer ends with exit "$fail", or exits 0 early')
else:
    notes.append("the self-test script still reports its own result")

# 17. Every deploy job checks it is running for main. This stops an ACCIDENTAL run from
#     another ref. It is not a control against a branch author, who can edit their copy of
#     this file; the production environment's branch rule is (0.7.2 overstated this).
unguarded_ref = [j for j, b in deploy_jobs.items()
                 if not re.search(r"^\s*if:\s*github\.ref\s*==\s*'refs/heads/main'\s*$", b, re.M)]
if unguarded_ref:
    problems.append("deploy.yml jobs that would run on a ref other than main: "
                    + ", ".join(unguarded_ref))
elif deploy_jobs:
    notes.append("every deploy job checks it is running for main")

if problems:
    print(f"  FAIL deploy pipeline: {len(problems)} problem(s)")
    for p in problems:
        print(f"    {p}")
    sys.exit(1)

if os.environ.get("SELFTEST_DEPLOY_ONLY") == "workflow":
    print(f"  ok   WORKFLOW CHECKS ONLY ({len(notes)}) -- the bundle half was skipped; "
          f"this is not a full pass")
    sys.exit(3)      # not 0: a partial run is not a pass, even when nothing failed

print(f"  ok   deploy gates verified ({len(notes)} checks: planted credentials rejected in "
      f"any file type, verifier fails closed, credential job installs nothing, target "
      f"confirmed before write, explicit FTPS, environment-bound, actions pinned, pipefail on)")
sys.exit(0)
