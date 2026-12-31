#!/usr/bin/env python3
"""Self-test gate 36: the host file check (tools/host_files.py), the last-published build and their workflows.

Runs against a made-up host in a scratch folder and a scratch repository. It proves that an added file, a changed
.htaccess, a changed old file and a short list all fail; that what we published, and an unchanged old file, pass; that an
added file is never named; and that the workflow holding the login only reads. Then each guard is broken on purpose.
"""
from __future__ import annotations

import contextlib
import functools
import http.server
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
HOME = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import host_files as h  # noqa: E402

problems: list[str] = []


def expect(label, got, want):
    if got != want:
        problems.append(f"{label}: got {got!r}, expected {want!r}")


def write(root, rel, body):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as fh:
        fh.write(body)


def listing(root):
    out = ["./"]
    for d, dirs, files in os.walk(root):
        rel = os.path.relpath(d, root)
        pre = "./" if rel == "." else f"./{rel}/"
        out += [pre + x + "/" for x in dirs] + [pre + x for x in files]
    return "\n".join(out) + "\n"


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


@contextlib.contextmanager
def site():
    """A scratch repository with an old release and a new one, the bundle, and a host folder served on this machine."""
    with tempfile.TemporaryDirectory() as d:
        repo, bundle, host = (os.path.join(d, x) for x in ("repo", "bundle", "host"))
        g = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=repo, check=True, capture_output=True)
        os.makedirs(repo)
        g("init", "-q", "-b", "main")
        for rel, body in (("index.html", b"one"), (".htaccess", b"rules"), ("old/page.html", b"old one"), ("a/b.json", b"{}")):
            write(repo, rel, body)
        g("add", "-A")
        g("commit", "-qm", "1")
        write(repo, "old/page.html", b"old two")
        g("commit", "-qam", "2")
        g("rm", "-q", "old/page.html")
        write(repo, "index.html", b"two")
        g("add", "-A")
        g("commit", "-qm", "3")
        shutil.copytree(repo, bundle, ignore=shutil.ignore_patterns(".git"))
        shutil.copytree(bundle, host)
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=host))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            yield repo, bundle, host, f"http://127.0.0.1:{srv.server_port}"
        finally:
            srv.shutdown()
            srv.server_close()


def judge(repo, bundle, host, base, text=None, ht="same"):
    ht = open(os.path.join(host, ".htaccess"), "rb").read() if ht == "same" else ht
    return h.compare(bundle, listing(host) if text is None else text, ht, h.history(repo), lambda p: h.serves(base, p))


def run():
    with site() as (repo, bundle, host, base):
        at = (repo, bundle, host, base)
        expect("as published", judge(*at), ([], []))
        write(host, "old/page.html", b"old one")
        wrong, notes = judge(*at)
        expect("a file left from an older release, unchanged", (wrong, len(notes), "old/page.html" in notes[0] if notes else None), ([], 1, True))
        write(host, "old/page.html", b"old one, with a script")
        wrong, notes = judge(*at)
        expect("an old file that was changed", (len(wrong), "not what we published" in wrong[0] if wrong else None), (1, True))
        shutil.rmtree(os.path.join(host, "old"))
        for rel in ("secret-door.php", ".hidden", "a/secret-door.html", "newdir/x.html", ".well-known/acme-challenge/secret-door.php",
                    ".well-known/acme-challenge/short", "line\nbreak.php", "index.html "):
            write(host, rel, b"bad")
            wrong, _ = judge(*at)
            expect(f"an added file, {rel!r}", len(wrong), 1)
            expect(f"{rel!r} is not named", any(w in " ".join(wrong) for w in ("secret-door", "hidden", "newdir", "break.php")), False)
            top = rel.split("/")[0]
            p = os.path.join(host, top if top not in ("a",) else rel)
            shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
        os.makedirs(os.path.join(host, "emptydir"))
        expect("an added empty folder", len(judge(*at)[0]), 1)
        os.rmdir(os.path.join(host, "emptydir"))
        write(host, ".well-known/acme-challenge/" + "aB3_-" * 9, b"token")
        wrong, _ = judge(*at)
        expect("the certificate's own check, in a folder we did not publish", len(wrong), 1)
        os.makedirs(os.path.join(bundle, ".well-known"))
        write(bundle, ".well-known/baseline.json", b"{}")
        write(host, ".well-known/baseline.json", b"{}")
        expect("the certificate's own check, in the usual place", judge(*at)[0], [])
        for rel in (".well-known/acme-challenge/secret-door.php", ".well-known/acme-challenge/short", ".well-known/acme-challenge/x/" + "a" * 43):
            write(host, rel, b"bad")
            expect(f"something else in the certificate's folder, {rel[27:]!r}", len(judge(*at)[0]), 1)
            os.remove(os.path.join(host, rel))
        os.rmdir(os.path.join(host, ".well-known/acme-challenge/x"))
        expect("a changed .htaccess", len(judge(*at, ht=b"rules\nRedirect / https://elsewhere.example/")[0]), 1)
        expect(".htaccess not fetched", len(judge(*at, ht=None)[0]), 1)
        expect("an empty list", len(judge(*at, text="")[0]), 1)
        cut = "\n".join(x for x in listing(host).splitlines() if not x.endswith("a/b.json"))
        expect("a list with one file missing", len(judge(*at, text=cut)[0]), 1)
        nohidden = "\n".join(x for x in listing(host).splitlines() if "/." not in x)
        expect("a list without hidden files", len(judge(*at, text=nohidden)[0]), 1)

        # The command: exit codes.
        lf, hf = os.path.join(repo, "l.txt"), os.path.join(host, ".htaccess")
        open(lf, "w").write(listing(host))
        home, h.HOME = h.HOME, repo
        try:
            for label, args, want in (("as published", [bundle, lf, hf, "--base", base], 0), ("no list", [bundle, lf + "x", hf, "--base", base], 2),
                                      ("no .htaccess", [bundle, lf, hf + "x", "--base", base], 1)):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    expect(f"the command, {label}", h.main(args), want)
            os.rename(os.path.join(repo, ".git"), os.path.join(repo, "git-away"))
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                expect("the command, no history to compare with", h.main([bundle, lf, hf, "--base", base]), 2)
        finally:
            h.HOME = home
    try:
        h.serves("file:///etc", "passwd")
        expect("another scheme is refused", "opened", "refused")
    except ValueError:
        pass


def workflow_problems(text: str) -> list[str]:
    """The rules for the workflow that holds the login."""
    out = []
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    on = code.partition("\non:")[2].partition("\npermissions:")[0]
    if re.findall(r"^  (\w+):", on, re.M) != ["schedule", "workflow_dispatch"]:
        out.append("it can be started by something other than its schedule or by hand")
    job, _, report = code.partition("\n  report:")
    if "if: github.ref == 'refs/heads/main'" not in job or not re.search(r"environment:\s*\n\s+name: production", job):
        out.append("the job with the login is not held to main and the production environment")
    if re.search(r":\s*write", job) or "secrets." in report or "environment:" in report:
        out.append("one job can both hold the login and write")
    uses = re.findall(r"uses:\s*(\S+)", job)
    if len(uses) != 1 or not re.fullmatch(r"actions/checkout@[0-9a-f]{40}", uses[0]) or re.search(r"\b(pip|npm|curl|wget)\b", job):
        out.append("the job with the login runs something from outside")
    holders = [s for s in re.split(r"\n      - ", job) if "secrets." in s]
    if len(holders) != 1 or set(re.findall(r"secrets\.(\w+)", code)) != {"CPANEL_FTP_HOST", "CPANEL_FTP_USER", "CPANEL_FTP_PASSWORD"}:
        out.append("the login reaches more than the one step that lists files")
        return out
    session = re.search(r'lftp -c "(.*?)"\n', holders[0] + "\n", re.S)
    lines = [x.strip().rstrip(";") for x in session[1].strip().splitlines()] if session else []
    need = ["set ftp:ssl-force true", "set ftp:ssl-protect-data true", "set ssl:verify-certificate true", "set ftp:list-options -a", "set cmd:fail-exit true",
            "set net:max-retries 3", "set net:timeout 20", "open -u '$FTP_USER' --env-password 'ftp://$FTP_HOST'",
            "find . > '$RUNNER_TEMP/listing.txt'", "get .htaccess -o '$RUNNER_TEMP/htaccess'", "bye"]
    if sorted(lines) != sorted(need) or holders[0].count("lftp ") != 1:
        out.append("the session with the host is not exactly the reads it should be")
    if "continue-on-error" in code or "|| true" in job:
        out.append("a step is allowed to fail")
    return out


def workflows():
    with open(os.path.join(HOME, ".github", "workflows", "host-files.yml"), encoding="utf-8") as fh:
        text = fh.read()
    for p in workflow_problems(text):
        problems.append(f"host-files.yml: {p}")
    for label, a, b in (("a write to the host", "find . >", "put x; find . >"), ("a pull request can start it", "  workflow_dispatch:", "  pull_request_target:\n  workflow_dispatch:"),
                        ("not held to main", "if: github.ref == 'refs/heads/main'", "if: true"), ("a package installed beside the login", "sudo apt-get update -qq", "pip install x && sudo apt-get update -qq"),
                        ("the certificate not verified", "set ssl:verify-certificate true", "set ssl:verify-certificate false"),
                        ("the login in a second step", 'run: python3 tools/host_files.py', 'env:\n          P: ${{ secrets.CPANEL_FTP_PASSWORD }}\n        run: python3 tools/host_files.py'),
                        ("the job may write", "      contents: read\n      actions: read", "      contents: write\n      actions: read"),
                        ("an unpinned action", re.search(r"checkout@[0-9a-f]{40}", text)[0], "checkout@v7")):
        if text.count(a) < 1 or not workflow_problems(text.replace(a, b, 1)):
            problems.append(f"host-files.yml with {label} was not noticed")
    with open(os.path.join(HOME, ".github", "workflows", "hourly-pages.yml"), encoding="utf-8") as fh:
        hourly = fh.read()
    if "secrets." in hourly or "environment:" in hourly:
        problems.append("hourly-pages.yml holds a login it does not need")
    named = re.findall(r"--only (\S+)", hourly)
    gone = [x for x in named if not os.path.exists(os.path.join(HOME, x))]
    if len(named) < 5 or gone:
        problems.append(f"hourly-pages.yml checks {len(named)} pages; missing here: {gone}")


def last_published():
    """The commit is taken from GitHub's list of deploys, must be on main, and is built by its own script."""
    with tempfile.TemporaryDirectory() as d:
        repo, binr = os.path.join(d, "r"), os.path.join(d, "bin")
        g = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
        os.makedirs(os.path.join(repo, "tools"))
        os.makedirs(binr)
        g("init", "-q", "-b", "main")
        for n in ("build-site-bundle.sh", "last-published.sh"):
            shutil.copy(os.path.join(HERE, n), os.path.join(repo, "tools", n))
        write(repo, ".htaccess", b"r")
        write(repo, "index.html", b"one")
        g("add", "-A")
        g("commit", "-qm", "1")
        first = g("rev-parse", "HEAD")
        write(repo, "index.html", b"two")
        g("commit", "-qam", "2")
        g("checkout", "-q", "--orphan", "side")
        g("commit", "-qm", "side")
        side = g("rev-parse", "HEAD")
        g("checkout", "-q", "main")
        gh = os.path.join(binr, "gh")
        open(gh, "w").write('#!/bin/sh\nprintf "%s\\n" "$FAKE_SHA"\n')
        os.chmod(gh, 0o700)
        for label, sha, want in (("the last deploy", first, 0), ("no deploy", "", 1), ("not a commit id", "$(id)", 1), ("a commit that is not on main", side, 1)):
            out = os.path.join(d, "out")
            shutil.rmtree(out, ignore_errors=True)
            r = subprocess.run(["bash", "tools/last-published.sh", out], cwd=repo, capture_output=True, text=True,
                               env={**os.environ, "PATH": binr + os.pathsep + os.environ["PATH"], "FAKE_SHA": sha})
            expect(f"last published, {label}", min(r.returncode, 1), want)
            if want == 0 and r.returncode == 0:
                expect("it is the published page, not main's", open(os.path.join(out, "index.html")).read(), "one")


def caught(target, name, new):
    global problems
    keep, problems = problems, []
    old = getattr(target, name)
    setattr(target, name, new)
    try:
        run()
        return bool(problems)
    except Exception:  # a broken guard that crashes the gate is caught too
        return True
    finally:
        setattr(target, name, old)
        problems = keep


run()
workflows()
last_published()
if not problems:
    real = h.compare
    for label, args in (("the certificate folder accepts anything", (h, "CHALLENGE", re.compile(r"\.well-known/acme-challenge/.+"))),
                        ("an old name is enough", (h, "serves", lambda base, p: next(iter(h.history(h.HOME).get(p, {"x"})), "x"))),
                        ("hidden files not required in the list", (h, "published", lambda b, f=h.published: {p for p in f(b) if not p.startswith(".")})),
                        ("nothing is ever wrong", (h, "compare", lambda *a: ([], real(*a)[1])))):
        if not caught(*args):
            problems.append(f"not caught: {label}")
if problems:
    print("gate 36 FAILED:\n  " + "\n  ".join(problems))
    sys.exit(1)
print("  ok   the host file check: an added, changed or missing file and a changed .htaccess all fail, an added file is never named, "
      "the job with the login only reads, and the check compares with what was last published; 12 broken guards caught")
