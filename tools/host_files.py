#!/usr/bin/env python3
"""Compare the list of files on the web host with what Baseline published.

    python3 tools/host_files.py <bundle-directory> <listing> <fetched-.htaccess> [--base https://host]

The live site check (tools/verify-deployment.py) asks for the files we published, so it cannot see one that somebody
added, or read .htaccess, which Apache never serves. The host file check workflow lists the site's folder with the deploy's
own login, fetches .htaccess, changes nothing, and hands both to this script. It fails when:

  - a file or folder is there that we did not publish;
  - a file we published is not in the list (which also shows that the list is whole, hidden files included);
  - .htaccess differs from the one we published, by a single byte.

A file left behind by an older release is expected, because the deploy does not delete. It is accepted only if the site
serves exactly a version of it that is in the repository's history; an old file that was changed fails.

What was added is counted, not named: this runs in public, and a name could lead someone to a harmful file. The hosting
panel's file manager shows it. The login reaches only the site's folder, so a file placed above that is not seen.
Standard library only. Exit 0 when the folder is as published, 1 when it is not, 2 when it could not be compared.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import posixpath
import re
import subprocess  # nosec B404 - asks git about this repository's own history
import sys
import urllib.error
import urllib.parse
import urllib.request

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = "https://thebaselinefoundation.org"
# Let's Encrypt's check writes a file here for a few minutes when the certificate renews. Its names are random letters,
# digits, - and _, with no ending, so nothing in it can be a page or a script.
CHALLENGE = re.compile(r"\.well-known/acme-challenge/[A-Za-z0-9_-]{20,128}")
CHALLENGE_DIR = ".well-known/acme-challenge/"


def listed(text: str) -> set[str]:
    """The paths in an lftp `find` listing. A folder ends in "/"."""
    out = set()
    for line in text.splitlines():
        if line in ("", ".", "./"):
            continue
        out.add(line[2:] if line.startswith("./") else line)
    return out


def published(bundle: str) -> set[str]:
    out = set()
    for d, dirs, files in os.walk(bundle):
        rel = os.path.relpath(d, bundle).replace(os.sep, "/")
        out |= {posixpath.normpath(posixpath.join(rel, f)) for f in files}
        out |= {posixpath.normpath(posixpath.join(rel, x)) + "/" for x in dirs}
    return out


def history(repo: str) -> dict[str, set[str]]:
    """{path: every version of it (git's blob ids) in main's history}."""
    r = subprocess.run(["git", "-C", repo, "log", "--no-renames", "--raw", "--no-abbrev", "-m", "--root", "--format=", "-z", "HEAD"],  # nosec B603 B607
                       capture_output=True, check=True)
    parts, out = r.stdout.decode("utf-8", "replace").split("\0"), {}
    for i in range(len(parts) - 1):
        m = re.fullmatch(r"\s*:\d+ \d+ [0-9a-f]+ ([0-9a-f]+) [A-Z]\d*", parts[i])
        if m and set(m[1]) != {"0"}:
            out.setdefault(parts[i + 1], set()).add(m[1])
    return out


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def serves(base: str, path: str) -> str | None:
    """git's blob id for what the site serves at path, or None where it does not serve it as a plain file."""
    url = f"{base}/{urllib.parse.quote(path)}"
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname == "127.0.0.1"):
        raise ValueError("only https, or http to this machine")
    try:
        with urllib.request.build_opener(NoRedirect).open(url, timeout=30) as resp:  # nosec B310 - scheme checked above
            body = resp.read()
    except urllib.error.HTTPError:
        return None
    return hashlib.sha1(b"blob %d\0" % len(body) + body, usedforsecurity=False).hexdigest()


def compare(bundle: str, listing: str, htaccess: bytes | None, old: dict[str, set[str]], ask) -> tuple[list[str], list[str]]:
    """(what is wrong, what is worth saying)."""
    want, there = published(bundle), listed(listing)
    wrong, notes = [], []
    missing = sorted(want - there)
    if missing:
        wrong.append(f"{len(missing)} published file(s) or folder(s) are not in the list, so it is not whole or they were "
                     f"removed: {', '.join(missing[:5])}")
    extra = {p for p in there - want if not CHALLENGE.fullmatch(p) and p != CHALLENGE_DIR}
    left, unknown = [], []
    for p in sorted(x for x in extra if not x.endswith("/")):
        (left if p in old and ask(p) in old[p] else unknown).append(p)
    folders = {posixpath.dirname(p) + "/" for p in left + [u for u in unknown if u in old]}
    for p in list(folders):
        while posixpath.dirname(p.rstrip("/")):
            p = posixpath.dirname(p.rstrip("/")) + "/"
            folders.add(p)
    unknown += [p for p in extra if p.endswith("/") and p not in folders]
    changed = [p for p in unknown if p in old]
    if changed:
        wrong.append(f"{len(changed)} file(s) from an older release are not what we published: {', '.join(sorted(changed)[:5])}")
    if len(unknown) > len(changed):
        wrong.append(f"{len(unknown) - len(changed)} file(s) or folder(s) are on the host that we never published. They are not "
                     "named here; look in the hosting panel's file manager")
    if left:
        notes.append(f"{len(left)} file(s) left from older releases, unchanged: {', '.join(left[:20])}")
    with open(os.path.join(bundle, ".htaccess"), "rb") as fh:
        ours = fh.read()
    if htaccess is None:
        wrong.append(".htaccess could not be fetched, so it was not compared")
    elif htaccess != ours:
        wrong.append(".htaccess on the host is not the one we published. It decides where visitors are sent")
    return wrong, notes


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("bundle")
    ap.add_argument("listing")
    ap.add_argument("htaccess")
    ap.add_argument("--base", default=BASE)
    a = ap.parse_args(argv)
    try:
        with open(a.listing, encoding="utf-8", errors="backslashreplace") as fh:
            listing = fh.read()
        try:
            with open(a.htaccess, "rb") as fh:
                htaccess = fh.read()
        except OSError:
            htaccess = None
        wrong, notes = compare(a.bundle, listing, htaccess, history(HOME), lambda p: serves(a.base.rstrip("/"), p))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"could not compare: {type(exc).__name__}", file=sys.stderr)
        return 2
    for n in notes:
        print(f"note: {n}")
    for w in wrong:
        print(f"WRONG: {w}")
    if wrong:
        return 1
    print(f"the host's folder holds what we published and nothing else ({len(published(a.bundle))} files and folders), and "
          ".htaccess is ours")
    return 0


if __name__ == "__main__":
    sys.exit(main())
