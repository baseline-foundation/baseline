#!/usr/bin/env python3
"""
Prove the deploy self-test can fail.

    python3 tools/selftest_mutations.py

A self-test that cannot fail reports the same thing whether the gate it guards works or
not, so it is worse than none: it is trusted. 0.7.2 claimed "eleven mutations, eleven
caught". The 0.7.4 independent review then found nine more ways to break a deploy gate that
left the self-test green, because it checked that the right text existed somewhere rather
than that the gate still did its job.

So each mutation below breaks one guarantee — in a scratch copy of the repository, never
in place — and runs tools/selftest_deploy.py, which must then fail. The first group is the
review's own list; the rest cover everything the self-test claims to hold. When a gate is
added, add the mutation that breaks it.

Standard library only; run from the repository root. Exit 1 if any mutation goes unnoticed.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
D = ".github/workflows/deploy.yml"
P = "tools/preflight-deploy.py"
V = "tools/verify-deployment.py"
B = "tools/build-site-bundle.sh"
S = "tools/selftest.sh"

PUBLISH_OPEN = "open -u '$FTP_USER' --env-password 'ftp://$FTP_HOST';\n            mirror"

# (what is broken, file, exact text to replace, replacement)
MUTATIONS = [
    # --- the 0.7.4 independent review's list -------------------------------------------
    ("digest comparison disabled", D,
     'if [ -z "$APPROVED" ] || [ "$APPROVED" != "$BUILT" ]; then', "if false; then"),
    ("target identity test replaced with if False", D,
     'if (d.get("organization") != "Baseline Foundation"\n'
     '                  or d.get("site") != "https://thebaselinefoundation.org"):', "if False:"),
    ("certificate verification off", D,
     "set ssl:verify-certificate true;", "set ssl:verify-certificate false;"),
    ("data channel left unencrypted", D,
     "set ftp:ssl-protect-data true;", "set ftp:ssl-protect-data false;"),
    ("verify step commented out", D,
     'run: python3 tools/verify-deployment.py "$RUNNER_TEMP/site"',
     'run: echo skipped # python3 tools/verify-deployment.py "$RUNNER_TEMP/site"'),
    ("password on the lftp command line", D,
     PUBLISH_OPEN, "open -u '$FTP_USER,$LFTP_PASSWORD' 'ftp://$FTP_HOST';\n            mirror"),
    ("publish job given write-all", D,
     "    name: publish\n", "    name: publish\n    permissions: write-all\n"),
    ("third-party action handed the password", D,
     "      - name: Install lftp\n",
     "      - uses: someone/action@" + "a" * 40 + "\n"
     "        with:\n          pw: ${{ secrets.CPANEL_FTP_PASSWORD }}\n\n"
     "      - name: Install lftp\n"),
    ("pull_request_target, flow style", D,
     "on:\n  push:\n    branches: [main]\n  workflow_dispatch:\n",
     "on: [push, workflow_dispatch, pull_request_target]\n"),
    ("verifier byte comparison off", V,
     'if got not in (want, "error"):', "if False:"),
    ("verifier media-type check off", V,
     "elif expect_type not in ctype:", "elif False:"),
    # --- everything else the self-test claims to hold ---------------------------------
    ("pull_request, block style", D,
     "  workflow_dispatch:\n\npermissions:", "  workflow_dispatch:\n  pull_request:\n\npermissions:"),
    ("TLS no longer forced", D,
     "set ftp:ssl-force true;\n            set ftp:ssl-protect-data true;\n"
     "            set ssl:verify-certificate true;\n            set net:max-retries 3;\n"
     "            set net:timeout 20;\n            set cmd:fail-exit true;\n            " + PUBLISH_OPEN,
     "set ftp:ssl-protect-data true;\n"
     "            set ssl:verify-certificate true;\n            set net:max-retries 3;\n"
     "            set net:timeout 20;\n            set cmd:fail-exit true;\n            " + PUBLISH_OPEN),
    ("implicit ftps:// on publish", D,
     PUBLISH_OPEN, "open -u '$FTP_USER' --env-password 'ftps://$FTP_HOST';\n            mirror"),
    ("errors no longer fatal in lftp", D,
     "set cmd:fail-exit true;", "set cmd:fail-exit false;"),
    ("verify step allowed to fail", D,
     '      - name: Verify the deployment\n',
     '      - name: Verify the deployment\n        continue-on-error: true\n'),
    ("publish no longer waits for validation", D, "    needs: gate\n", ""),
    ("head-of-main check disabled", D,
     'if [ -z "$head" ] || [ "$head" != "$GITHUB_SHA" ]; then', "if false; then"),
    ("password scan disabled", D,
     'grep -rqF -f <(printf \'%s\\n\' "$LFTP_PASSWORD") -- "$RUNNER_TEMP/site" || rc=$?',
     'true || rc=$?'),
    ("target mismatch exits 0", D,
     "document root. Nothing was written.\")\n              sys.exit(1)",
     "document root. Nothing was written.\")\n              sys.exit(0)"),
    ("unreadable target exits 0", D,
     "\"Nothing was written.\")\n              sys.exit(1)\n          if (d.get",
     "\"Nothing was written.\")\n              sys.exit(0)\n          if (d.get"),
    ("target check short-circuited with || true", D,
     "python3 - \"$RUNNER_TEMP/target.json\" <<'PY'", "python3 - \"$RUNNER_TEMP/target.json\" <<'PY' || true"),
    ("publish job no longer names its shell", D,
     "    environment:\n      name: production\n      url: https://thebaselinefoundation.org\n"
     "    defaults:\n      run:\n        shell: bash\n",
     "    environment:\n      name: production\n      url: https://thebaselinefoundation.org\n"),
    ("checkout persists its token", D,
     "persist-credentials: false", "persist-credentials: true"),
    ("action pinned to a movable tag", D,
     "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/checkout@v7"),
    ("package installed in the credentialed job", D,
     "      - name: Install lftp\n        run: sudo apt-get update -qq && sudo apt-get install -y -qq lftp",
     "      - name: Install lftp\n        run: sudo apt-get update -qq && sudo apt-get install -y -qq lftp && pip install requests"),
    ("unexpected secret read", D,
     "FTP_HOST: ${{ secrets.CPANEL_FTP_HOST }}", "FTP_HOST: ${{ secrets.OTHER_TOKEN }}"),
    ("preflight judges only the first match per line", P,
     "for m in pattern.finditer(line):", "for m in [x for x in [pattern.search(line)] if x]:"),
    ("preflight follows no symlink check", P, "for link in symlinks(root):", "for link in []:"),
    ("preflight back to a text-extension allowlist", P,
     "    for full, rel in files:\n        try:",
     "    for full, rel in files:\n        if os.path.splitext(rel)[1] in ('.php',):\n            continue\n        try:"),
    ("preflight lets tools/ through", P,
     'MUST_NOT_EXIST_PREFIXES = ["tools/", ".git/", ".github/"]',
     'MUST_NOT_EXIST_PREFIXES = [".git/", ".github/"]'),
    ("builder copies the folder, not the tracked files", B,
     "done < <(git -C \"$SRC\" ls-files -z)", "done < <(find . -type f ! -path './.git/*' -printf '%P\\0')"),
    ("builder ships tools/", B,
     ".github/*|tools/*|DEPLOY.md", ".github/*|DEPLOY.md"),
    ("builder skips the .htaccess check", B,
     'if [ ! -f "$OUT/.htaccess" ]; then', 'if false; then'),
    ("verifier compares only the six named files", V,
     "    chosen = bundle_files(args.bundle)", "    chosen = list(EXACT)"),
    ("verifier counts unreachable as absent", V,
     'problems.append(f"{rel}: could not confirm it is absent ({exc})")', "checked += 1"),
    # --- the second 0.7.4 review: gates broken in ways a text check cannot see ----------
    ("head check moved after the upload", D, "MOVE_HEAD_AFTER_PUBLISH", None),
    ("head check: exit 0 first", D,
     '          head="$(git ls-remote', '          exit 0\n          head="$(git ls-remote'),
    ("head check: head overwritten", D,
     '          if [ -z "$head" ] || [ "$head" != "$GITHUB_SHA" ]; then',
     '          head="$GITHUB_SHA"\n          if [ -z "$head" ] || [ "$head" != "$GITHUB_SHA" ]; then'),
    ("nonpublic words: a finding no longer stops the publish", D,
     '            *) echo "::error::the nonpublic-words search found a term or could not run. Nothing was written."\n               exit 1 ;;',
     '            *) echo "::error::the nonpublic-words search found a term or could not run. Nothing was written." ;;'),
    ("nonpublic words: terms read from the wrong secret", D,
     "          BASELINE_NONPUBLIC_TERMS: ${{ secrets.NONPUBLIC_TERMS }}\n",
     "          BASELINE_NONPUBLIC_TERM: ${{ secrets.NONPUBLIC_TERMS }}\n"),
    ("nonpublic words read where any branch can reach them", ".github/workflows/self-validate.yml",
     "      - name: Self-test\n        run: bash tools/selftest.sh\n",
     "      - name: Self-test\n        env:\n          T: ${{ secrets.NONPUBLIC_TERMS }}\n        run: bash tools/selftest.sh\n"),
    ("password scan step switched off", D,
     "      - name: Refuse a bundle that contains the deploy password\n",
     "      - name: Refuse a bundle that contains the deploy password\n        if: false\n"),
    ("password scan reads the wrong variable", D,
     "      - name: Refuse a bundle that contains the deploy password\n        env:\n"
     "          LFTP_PASSWORD: ${{ secrets.CPANEL_FTP_PASSWORD }}\n",
     "      - name: Refuse a bundle that contains the deploy password\n        env:\n"
     "          LFTP_PASSWORD_X: ${{ secrets.CPANEL_FTP_PASSWORD }}\n"),
    ("password scan: grep error counted as clean", D,
     "            1) echo \"the deploy password appears nowhere in the bundle\" ;;",
     "            1|2) echo \"the deploy password appears nowhere in the bundle\" ;;"),
    ("certificate verification set to 0", D,
     "set ssl:verify-certificate true;\n            set net:max-retries 3;\n"
     "            set net:timeout 20;\n            set cmd:fail-exit true;\n            " + PUBLISH_OPEN,
     "set ssl:verify-certificate true;\n            set ssl:verify-certificate 0;\n"
     "            set net:max-retries 3;\n"
     "            set net:timeout 20;\n            set cmd:fail-exit true;\n            " + PUBLISH_OPEN),
    ("hostname check off", D,
     "            set cmd:fail-exit true;\n            " + PUBLISH_OPEN,
     "            set cmd:fail-exit true;\n            set ssl:check-hostname no;\n            " + PUBLISH_OPEN),
    ("digest gate: BUILT overwritten", D,
     '          if [ -z "$APPROVED" ] || [ "$APPROVED" != "$BUILT" ]; then',
     '          BUILT="$APPROVED"\n          if [ -z "$APPROVED" ] || [ "$APPROVED" != "$BUILT" ]; then'),
    ("validating job: self-test step removed", D,
     "      - name: Self-test\n        run: bash tools/selftest.sh\n", ""),
    ("validating job: self-test made conditional", D,
     "      - name: Self-test\n        run: bash tools/selftest.sh\n",
     "      - name: Self-test\n        if: false\n        run: bash tools/selftest.sh\n"),
    ("credential check: newline no longer refused", D, "|*$'\\n'*|*$'\\r'*)", ")"),
    ("credential check: exit 0 first", D,
     "          # Name the secret the maintainer creates", "          exit 0\n          # Name the secret the maintainer creates"),
    ("target check: lftp failure ignored", D,
     "            exit 1\n          }\n          python3 -", "            true\n          }\n          python3 -"),
    ("verifier: 200 on a must-be-absent path accepted", V,
     "        # Any answer but 403/404/410 is not absence", "        continue\n        # Any answer but 403/404/410 is not absence"),
    ("verifier: tracked tools/ files not probed", V,
     "    return sorted(set(ABSENT) | set(tracked))", "    return list(ABSENT)"),
    ("verifier: .html files skipped", V,
     "            if rel not in NOT_SERVED:", "            if rel not in NOT_SERVED and not rel.endswith('.html'):"),
    ("verifier: 404 on a bundle file ignored", V,
     '                problems.append(f"{rel}: HTTP {exc.code}")\n                got = "error"',
     '                got = "error"'),
    ("preflight: Stripe shape dropped", P,
     '    (re.compile(r"\\b(sk|rk)_(live|test)_[A-Za-z0-9]{16,}"), "Stripe key"),\n', ""),
    ("preflight: Google shape dropped", P,
     '    (re.compile(r"\\bAIza[0-9A-Za-z_\\-]{35}"), "Google API key"),\n', ""),
    ("preflight: missing protocol_version accepted", P,
     '        if not protocol:\n            problems.append(".well-known/baseline.json states no protocol_version")',
     '        if not protocol:\n            pass'),
    (".git-credentials allowed again", P, '".git-credentials", ', ""),
    ("preflight: redaction excuses the whole match", P,
     "                    if rest != m.group(0) and not pattern.search(rest):",
     "                    if rest != m.group(0):"),
    ("preflight: compressed files read as text", P,
     "        if data.startswith(COMPRESSED_MAGIC):", "        if False:"),
    ("preflight: JSON-style key no longer matched", P,
     "[A-Za-z0-9_]*\"\n                r\"[\\\"']?\\s*[:=]", "[A-Za-z0-9_]*\"\n                r\"\\s*[:=]"),
    ("builder: a missing tracked file tolerated", B,
     '  echo "build-site-bundle: refusing to build a bundle that differs from the commit." >&2\n  exit 1',
     "  :"),
    ("builder: submodules allowed", B,
     "awk '$1 == \"160000\" { found = 1 } END { exit !found }'", "awk 'END { exit 1 }'"),
    ("builder: tools/ excluded at any depth", B,
     ".github/*|tools/*|DEPLOY.md", ".github/*|tools/*|*/tools/*|DEPLOY.md"),
    ("builder: not a git checkout, so copy the folder", B,
     '  echo "to build from. Refusing to guess by copying the folder." >&2\n  exit 1',
     '  echo "to build from. Refusing to guess by copying the folder." >&2\n  rm -rf "$OUT"; cp -a . "$OUT"; exit 0'),
    # --- the third review: gates still broken in ways the harness could not see ------
    ("head check reads local HEAD (git rev-parse)", D,
     'head="$(git ls-remote "https://github.com/${GITHUB_REPOSITORY}.git" refs/heads/main | cut -f1)"',
     'head="$(git rev-parse HEAD | cut -f1)"'),
    ("target check reads the repo's own baseline.json, not the server's", D,
     "get .well-known/baseline.json -o '$RUNNER_TEMP/target.json';",
     "!cp .well-known/baseline.json '$RUNNER_TEMP/target.json';"),
    ("password scan only .html", D,
     "grep -rqF -f", "grep -rqF --include=*.html -f"),
    ("preflight failure ignored in both jobs (constant digest)", D,
     'python3 tools/preflight-deploy.py "$RUNNER_TEMP/site" \\\n',
     '{ python3 tools/preflight-deploy.py "$RUNNER_TEMP/site" || echo BUNDLE_DIGEST=x; } \\\n'),
    ("digest gate skipped on GitHub only (expression the harness never renders)", D,
     '          if [ -z "$APPROVED" ] || [ "$APPROVED" != "$BUILT" ]; then',
     "          [ '${{ github.event_name }}' = push ] && exit 0\n          if [ -z \"$APPROVED\" ] || [ \"$APPROVED\" != \"$BUILT\" ]; then"),
    ("OSCAL validation failure ignored", D,
     "python3 tools/validate_oscal.py /tmp/oscal", "python3 tools/validate_oscal.py /tmp/oscal || true"),
    ("selftest.sh always exits 0", S, 'exit "$fail"', "exit 0"),
    ("verifier skips registry/", V,
     "            if rel not in NOT_SERVED:", "            if rel not in NOT_SERVED and not rel.startswith('registry/'):"),
    ("verifier probes tools/ only, not .github/", V,
     '"--", "tools", ".github"]', '"--", "tools"]'),
    ("verifier: git failure silently falls back to 5 paths", V,
     '        problems.append(f"could not list tools/ and .github/ to confirm they are not served "\n                        f"({exc})")\n', ""),
    ("preflight allows .netrc", P, '".env", ".netrc", ', '".env", '),
    ("preflight allows zip", P, 'b"\\x1f\\x8b", b"PK\\x03\\x04", ', 'b"\\x1f\\x8b", '),
    ("preflight allows .git/ and .github/", P,
     'MUST_NOT_EXIST_PREFIXES = ["tools/", ".git/", ".github/"]', 'MUST_NOT_EXIST_PREFIXES = ["tools/"]'),
    ("preflight digest ignores contents", P,
     "            digest.update(hashlib.sha256(fh.read()).digest())", "            pass"),
    ("preflight UTF-16BE not decoded", P, 'data.startswith((b"\\xff\\xfe", b"\\xfe\\xff"))', 'data.startswith((b"\\xff\\xfe",))'),
    ("verifier fetch rewrites tools/ probes", V,
     "    req = urllib.request.Request(url, headers={", "    url = url.replace('/tools/', '/tool/').replace('/.github/', '/.gh/')\n    req = urllib.request.Request(url, headers={"),
    ("builder ships untracked-but-not-ignored files", B,
     "done < <(git -C \"$SRC\" ls-files -z)", "done < <(git -C \"$SRC\" ls-files -z --cached --others --exclude-standard)"),
    ("password scan: case-insensitive word match only", D, "grep -rqF -f", "grep -rqFw -f"),
    # --- the fourth review ---------------------------------------------------------------
    ("password scan skips binary files", D, "grep -rqF -f", "grep -rqFI -f"),
    ("preflight scans only the first 500 lines", P,
     "        for lineno, line in enumerate(text.splitlines(), 1):",
     "        for lineno, line in enumerate(text.splitlines()[:500], 1):"),
    ("preflight forgets zstd", P, ',\n                    b"\\x28\\xb5\\x2f\\xfd")', ")"),
    ("verifier counts 5xx as absent", V,
     "            if exc.code in (403, 404, 410):", "            if exc.code in (403, 404, 410, 500, 502, 503):"),
    ("builder accepts an output directory above the repository", B,
     '[ "$inside" = 1 ] || [ "$above" = 1 ] || [ "$OUT" = / ]', '[ "$inside" = 1 ] || [ "$OUT" = / ]'),
    ("builder accepts an output directory inside the repository", B,
     '[ "$inside" = 1 ] || [ "$above" = 1 ] || [ "$OUT" = / ]', '[ "$above" = 1 ] || [ "$OUT" = / ]'),
    ("target check no longer tests the site", D,
     'if (d.get("organization") != "Baseline Foundation"\n'
     '                  or d.get("site") != "https://thebaselinefoundation.org"):',
     'if (d.get("organization") != "Baseline Foundation"):'),
    ("builder compares against the unresolved repository path", B,
     'SRC="$(pwd -P)"', 'SRC="$PWD"'),
]


def mutate(text: str, old, new):
    """The mutated text, or None when the anchor is gone."""
    if old == "MOVE_HEAD_AFTER_PUBLISH":
        a = text.find("      # A re-run of an old run")
        b = text.find("      - name: Install lftp")
        if min(a, b, text.find("      # The live site is what was sent.")) < 0:
            return None
        block = text[a:b]
        text = text[:a] + text[b:]
        c = text.find("      # The live site is what was sent.")
        return text[:c] + block + text[c:]
    if text.count(old) < 1:
        return None
    return text.replace(old, new, 1)


def trial(mutation):
    """'caught', 'missed', 'crashed' or 'broken' for one mutation, in its own copy."""
    what, rel, old, new = mutation
    with tempfile.TemporaryDirectory() as tmp:
        copy = os.path.join(tmp, "repo")
        shutil.copytree(ROOT, copy, symlinks=True, ignore=shutil.ignore_patterns("__pycache__"))
        path = os.path.join(copy, rel)
        mutated = mutate(open(path, encoding="utf-8").read(), old, new)
        if mutated is None:
            return "broken"
        open(path, "w", encoding="utf-8").write(mutated)
        env = dict(os.environ)
        if rel == D:
            env["SELFTEST_DEPLOY_ONLY"] = "workflow"   # the bundle half never reads it
        else:
            env.pop("SELFTEST_DEPLOY_ONLY", None)
        r = subprocess.run([sys.executable, "tools/selftest_deploy.py"], cwd=copy,
                           capture_output=True, text=True, env=env)
    # Caught means the self-test reported the problem -- not that it crashed. 0 is a full
    # pass and 3 a pass of the workflow half alone: either way, unnoticed.
    if r.returncode in (0, 3):
        return "missed"
    if r.returncode == 1 and "FAIL deploy pipeline" in r.stdout:
        return "caught"
    return "crashed"


def main() -> int:
    from concurrent.futures import ThreadPoolExecutor
    # An argument runs only the mutations whose description contains it -- for working on
    # one gate. A subset is never a pass: it exits 3, and selftest.sh passes no argument.
    only = sys.argv[1] if len(sys.argv) > 1 else None
    chosen = [m for m in MUTATIONS if only is None or only in m[0]]
    with ThreadPoolExecutor(max_workers=max(2, os.cpu_count() or 2)) as pool:
        results = list(pool.map(trial, chosen))
    bad = []
    for (what, rel, _, _), result in zip(chosen, results):
        if result == "missed":
            bad.append(f"the deploy self-test did not notice: {what}")
        elif result == "crashed":
            bad.append(f"the deploy self-test crashed instead of reporting: {what}")
        elif result == "broken":
            bad.append(f"{what}: its anchor is no longer in {rel} -- update the mutation")
    if bad:
        for b in bad:
            print(f"  FAIL {b}")
        return 1
    if only is not None:
        print(f"  ok   SUBSET: {len(chosen)} of {len(MUTATIONS)} mutations caught -- not a full run")
        return 3
    print(f"  ok   all {len(MUTATIONS)} mutations caught by the deploy self-test")
    return 0


if __name__ == "__main__":
    sys.exit(main())
