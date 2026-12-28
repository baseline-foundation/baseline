#!/usr/bin/env python3
"""Gate 15: two check-script bugs found by ShellCheck in 0.8.2 stay fixed.

- chk-branch-protection piped the API's answer into Python while Python's own program came
  from a heredoc, so the answer was lost, Python crashed, and the crash's exit 1 read as
  FAIL whatever the branch settings were.
- chk-tls-minimum-version piped openssl's output into `grep -q` under pipefail. grep stops
  at its first match; the writer can then die of SIGPIPE and the pipeline report failure
  for a line that was found, so a completed TLS 1.1 handshake could read as refused: a
  false pass.

Both are tested with stand-in tools first on PATH, as gates 12 and 13 do. The gate also
holds tools/code_analysis.py to refusing every way found in review to hide a finding.
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent


def shim(bindir: pathlib.Path, name: str, body: str) -> None:
    p = bindir / name
    p.write_text("#!/usr/bin/env bash\n" + body)
    p.chmod(0o755)


def run(script: str, cwd: str, bindir: pathlib.Path, env_extra: dict | None = None):
    env = dict(os.environ, BASELINE_HOME=str(ROOT), PATH=f"{bindir}:{os.environ['PATH']}", **(env_extra or {}))
    p = subprocess.run(["bash", str(ROOT / "tools" / "checks" / script)], cwd=cwd, env=env,
                       capture_output=True, text=True, timeout=300)
    return p.returncode, p.stdout


def branch_cases(tmp: pathlib.Path) -> list[str]:
    problems = []
    bindir = tmp / "bin-gh"
    bindir.mkdir()
    shim(bindir, "gh", r'''
case "$*" in
  *nameWithOwner*) echo "acme/site" ;;
  *defaultBranchRef*) echo "main" ;;
  *"/protection"*) cat "$FAKE_PROTECTION" ;;
  *) exit 1 ;;
esac
''')
    cases = [
        ("one approving review required", {"required_pull_request_reviews": {"required_approving_review_count": 1},
                                           "allow_force_pushes": {"enabled": False}}, 0, "PASS: 1 approving review"),
        ("status checks but no review", {"required_status_checks": {"contexts": ["validate"]},
                                         "allow_force_pushes": {"enabled": False}}, 1, "required status checks: validate"),
    ]
    for label, prot, want_rc, want_text in cases:
        f = tmp / "prot.json"
        f.write_text(json.dumps(prot))
        rc, out = run("branch_protection.sh", str(tmp), bindir, {"FAKE_PROTECTION": str(f)})
        if rc != want_rc or want_text not in out:
            problems.append(f"branch protection, {label}: exit {rc}, expected {want_rc} with "
                            f"'{want_text}'; got: {out.strip()[:200]}")
    f = tmp / "prot.json"
    f.write_text("this is not json")
    rc, out = run("branch_protection.sh", str(tmp), bindir, {"FAKE_PROTECTION": str(f)})
    if rc != 2:
        problems.append(f"branch protection, unreadable settings: exit {rc}, expected 2 (inconclusive)")
    return problems


def tls_cases(tmp: pathlib.Path) -> list[str]:
    problems = []
    bindir = tmp / "bin-openssl"
    bindir.mkdir()
    # A server that completes a TLS 1.1 handshake, with a large transcript after the line
    # that shows it: enough that grep -q exits while the writer still has output to send.
    shim(bindir, "openssl", r'''
cat >/dev/null
echo "CONNECTED(00000003)"
echo "New, TLSv1.1, Cipher is ECDHE-RSA-AES128-SHA"
head -c 4000000 /dev/zero | tr '\0' 'x'
echo
''')
    shim(bindir, "timeout", 'shift; exec "$@"\n')
    work = tmp / "tls"
    (work / "evidence").mkdir(parents=True)
    (work / "evidence" / "endpoints.txt").write_text("example.test\n")
    for i in range(5):
        rc, out = run("tls_minimum_version.sh", str(work), bindir)
        if rc != 1 or "completed a TLS 1.1 handshake" not in out:
            problems.append(f"TLS, a server that completes TLS 1.1 (try {i + 1}): exit {rc}, expected 1; "
                            f"got: {out.strip()[:200]}")
            break
    # 0.26.0: a client that cannot offer TLS 1.1 at all (OpenSSL 3 at its default security
    # level stops with "no protocols available") has not been refused by the server.
    bindir2 = tmp / "bin-openssl3"
    bindir2.mkdir()
    shim(bindir2, "openssl", r'''
cat >/dev/null
echo "CONNECTED(00000003)"
case "$*" in
  *-tls1_1*SECLEVEL=0*) echo "New, TLSv1.0, Cipher is ECDHE-RSA-AES256-SHA" ;;
  *-tls1_1*) echo "error:0A0000BF:SSL routines:tls_setup_handshake:no protocols available"; echo "New, (NONE), Cipher is (NONE)" ;;
  *-tls1_2*) echo "New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256" ;;
esac
''')
    shim(bindir2, "timeout", 'shift; exec "$@"\n')
    rc, out = run("tls_minimum_version.sh", str(work), bindir2)
    if rc != 1 or "completed a TLS 1.1 handshake" not in out:
        problems.append(f"TLS, a server that accepts TLS 1.1 when the client is allowed to offer it: exit {rc}, "
                        f"expected 1; got: {out.strip()[:200]}")
    bindir3 = tmp / "bin-openssl3-noprobe"
    bindir3.mkdir()
    shim(bindir3, "openssl", r'''
cat >/dev/null
echo "CONNECTED(00000003)"
case "$*" in
  *-tls1_1*) echo "error:0A0000BF:SSL routines:tls_setup_handshake:no protocols available"; echo "New, (NONE), Cipher is (NONE)" ;;
  *-tls1_2*) echo "New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256" ;;
esac
''')
    shim(bindir3, "timeout", 'shift; exec "$@"\n')
    rc, out = run("tls_minimum_version.sh", str(work), bindir3)
    if rc != 2:
        problems.append(f"TLS, a client that could not offer TLS 1.1: exit {rc}, expected 2 (inconclusive); "
                        f"got: {out.strip()[:200]}")
    # A server that refuses TLS 1.0 and 1.1, with OpenSSL 3's real refusal transcript: it says
    # "Secure Renegotiation IS NOT supported", which a loose "not supported" read as unprobeable.
    bindir4 = tmp / "bin-openssl3-refused"
    bindir4.mkdir()
    shim(bindir4, "openssl", r'''
cat >/dev/null
echo "CONNECTED(00000003)"
case "$*" in
  *-tls1_2*) echo "New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256" ;;
  *) echo "error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version"
     echo "New, (NONE), Cipher is (NONE)"
     echo "Secure Renegotiation IS NOT supported" ;;
esac
''')
    shim(bindir4, "timeout", 'shift; exec "$@"\n')
    rc, out = run("tls_minimum_version.sh", str(work), bindir4)
    if rc != 0 or "PASS" not in out:
        problems.append(f"TLS, a server that refuses TLS 1.0 and 1.1 (real OpenSSL 3 transcript): exit {rc}, "
                        f"expected 0; got: {out.strip()[:200]}")
    # A server that refuses TLS 1.1 but completes TLS 1.0 is no better.
    bindir5 = tmp / "bin-openssl3-tls10"
    bindir5.mkdir()
    shim(bindir5, "openssl", r'''
cat >/dev/null
echo "CONNECTED(00000003)"
case "$*" in
  *-tls1_2*) echo "New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256" ;;
  *-tls1_1*) echo "New, (NONE), Cipher is (NONE)"; echo "Secure Renegotiation IS NOT supported" ;;
  *"-tls1 "*) echo "New, TLSv1.0, Cipher is ECDHE-RSA-AES256-SHA" ;;
esac
''')
    shim(bindir5, "timeout", 'shift; exec "$@"\n')
    rc, out = run("tls_minimum_version.sh", str(work), bindir5)
    if rc != 1 or "completed a TLS 1.0 handshake" not in out:
        problems.append(f"TLS, a server that completes TLS 1.0: exit {rc}, expected 1; got: {out.strip()[:200]}")
    return problems


def hiding_cases(tmp: pathlib.Path) -> list[str]:
    """tools/code_analysis.py refuses every way found to drop a finding without a triage
    entry: ShellCheck directives in any spelling, a second config, and any setting beyond
    the allow-list in .bandit and .shellcheckrc."""
    import importlib.util
    problems = []
    clone = tmp / "clone"
    subprocess.run(["git", "clone", "-q", "--no-hardlinks", str(ROOT), str(clone)], check=True,
                   capture_output=True)
    for f in (".bandit", ".shellcheckrc"):          # the working-tree versions under test
        shutil.copy(ROOT / f, clone / f)
    spec = importlib.util.spec_from_file_location("code_analysis", ROOT / "tools" / "code_analysis.py")
    ca = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ca)
    ca.ROOT = str(clone)
    if ca.hidden_in_source():
        problems.append(f"the repository's own settings are refused: {ca.hidden_in_source()}")
    lib = clone / "tools" / "checks" / "_lib.sh"
    original = lib.read_text()
    for label, line in (("plain", "# shellcheck disable=SC2086"), ("no space", "#shellcheck disable=SC2086"),
                        ("two spaces", "# shellcheck  disable=SC2086"), ("a tab", "# shellcheck\tdisable=SC2086"),
                        ("combined", "# shellcheck source=/dev/null disable=SC2086")):
        lib.write_text(original + line + "\n")
        if not ca.hidden_in_source():
            problems.append(f"a ShellCheck directive ({label}) was not refused")
    lib.write_text(original)
    for f, extra in ((".bandit", "exclude = tools/x.py"), (".bandit", "confidence = high"),
                     (".bandit", "skips = B602"), (".shellcheckrc", "disable=SC1091,SC2086"),
                     (".shellcheckrc", "severity=error")):
        before = (clone / f).read_text()
        (clone / f).write_text(before + extra + "\n")
        if not ca.hidden_in_source():
            problems.append(f"'{extra}' in {f} was not refused")
        (clone / f).write_text(before)
    return problems


def main() -> int:
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="bl-gate15-"))
    try:
        problems = branch_cases(tmp) + tls_cases(tmp) + hiding_cases(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if problems:
        print("\n".join("  FAIL " + p for p in problems))
        return 1
    print("  ok   branch protection is read from the API's answer (pass, fail, inconclusive); "
          "a TLS 1.1 handshake is found however long openssl's output; code analysis refuses "
          "every known way to hide a finding")
    return 0


if __name__ == "__main__":
    sys.exit(main())
