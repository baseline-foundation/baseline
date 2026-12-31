#!/usr/bin/env python3
"""Compare the list of files on the web host with what Baseline published.

    python3 tools/host_files.py <bundle-directory> <listing> <raw-listings> <fetched-.htaccess> [--base https://host]

The live site check (tools/verify-deployment.py) asks for the files we published, so it cannot see one that somebody
added, or read .htaccess, which Apache never serves. The host file check workflow lists the site's folder with the deploy's
own login, fetches .htaccess, changes nothing, and hands both to this script. It fails when:

  - a file or folder is there that we did not publish;
  - a file we published is not in the list (which also shows that the list is whole, hidden files included);
  - .htaccess differs from the one we published, by a single byte.

A file left behind by an older release is expected, because the deploy does not delete. It is accepted only if the site
serves exactly a version of it that is in the repository's history; an old file that was changed fails.

What was added or changed is counted, not named: this runs in public, and a name could lead someone to a harmful file. The
hosting panel's file manager shows it. A few things the hosting panel makes itself (an error log, an empty cgi-bin) are noted, not
compared. The login reaches only the site's folder, so a file placed above that is not seen.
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
# Let's Encrypt's check writes a file here for a few minutes when the certificate renews. The file holds its own name, a dot
# and a 43-character fingerprint, and nothing else.
CHALLENGE = re.compile(r"\.well-known/acme-challenge/([A-Za-z0-9_-]{20,128})")
CHALLENGE_DIR = ".well-known/acme-challenge/"
# What the hosting panel itself puts in a site's folder. cgi-bin may be there only empty: anything in it is reported.
PANEL = {"cgi-bin/", "error_log", ".ftpquota"}


MARK = "=== folder "
# One line of a server's own folder listing: kind and permissions, links, owner, group, size, date, name.
ENTRY = re.compile(r"([-dl])[-rwxsStT]{9}[.+@]?\s+\d+\s+\S+\s+\S+\s+\d+\s+[A-Z][a-z]{2}\s+\d{1,2}\s+(?:\d{1,2}:\d{2}|\d{4}) (.+)")


def commands(bundle: str, raw: str, old) -> str:
    """The lftp commands that save the server's own listing of every folder we could accept. They only read.

    That is each folder we published now or in an older release, and the two the host makes. A folder that is not there is
    passed over; compare() fails when a folder in the list of files has no listing of its own. Each runs in its own group,
    and goes into the folder first: some servers do not take a folder's name together with the "-a" option."""
    dirs = {p for p in published(bundle) if p.endswith("/")} | {"cgi-bin/", CHALLENGE_DIR, posixpath.dirname(CHALLENGE_DIR.rstrip("/")) + "/"}
    for p in old:
        while posixpath.dirname(p.rstrip("/")):
            p = posixpath.dirname(p.rstrip("/")) + "/"
            dirs.add(p)
    plain = re.compile(r"[A-Za-z0-9._/-]*")
    if not plain.fullmatch(raw):
        raise ValueError("the output file's name is not plain")
    out = ["set cmd:fail-exit false"]
    out += [f"( cd './{d}' && echo '{MARK}{d}' >> '{raw}' && ls >> '{raw}' )" for d in ["", *sorted(dirs)] if plain.fullmatch(d)]
    return "\n".join([*out, "set cmd:fail-exit true"]) + "\n"


def folders(raw: str) -> tuple[dict[str, set[str]], int]:
    """({folder: what the server says is in it}, how many lines are not one plain entry).

    A name may hold a line break, to look like two harmless files. In the server's own listing the second half is then a
    line with no permissions and date, or a name that comes twice. lftp's `find` merges such lines, so it is not enough.

    One limit: some servers leave a name with a control character out of every listing. No check over FTP can see that file;
    the hosting panel's file manager can (evidence/incident-plan.md, step 5)."""
    out, odd, here, first, dots = {}, 0, None, False, {}
    for line in (raw[:-1] if raw.endswith("\n") else raw).split("\n"):
        line = line[:-1] if line.endswith("\r") else line
        if line.startswith(MARK):
            here = line[len(MARK):]
            odd += here in out
            out[here], dots[here], first = set(), [], True
            continue
        top, first = first, False
        # Only as the first line: "total 3" can be the second half of a name.
        if top and re.fullmatch(r"total \d+", line):
            continue
        m = ENTRY.fullmatch(line)
        if not m or here is None or not line.isprintable() or m[1] == "l":
            odd += 1
            continue
        name = m[2] + ("/" if m[1] == "d" else "")
        if name in ("./", "../"):
            dots[here].append(name)
            continue
        odd += here + name in out[here]
        out[here].add(here + name)
    # "." and ".." come once in each folder, or in none: a folder named to look like them would hide what is in it.
    kinds = [sorted(d) for d in dots.values()]
    odd += sum(d not in ([], ["../", "./"]) for d in kinds) or int([] in kinds and ["../", "./"] in kinds)
    return out, odd


def listed(text: str) -> tuple[set[str], int]:
    """(the paths in an lftp `find` listing, how many lines are not a plain path). A folder ends in "/"."""
    out, odd = set(), 0
    for line in text.split("\n")[:-1] if text.endswith("\n") else text.split("\n"):
        path = line[2:] if line.startswith("./") else None
        if path is None or path in out or not line.isprintable():
            odd += 1
        else:
            out.add(path)
    out.discard("")
    return out, odd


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


def serves(base: str, path: str) -> bytes | None:
    """What the site serves at path, or None where it does not serve it as a plain file."""
    url = f"{base}/{urllib.parse.quote(path)}"
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname == "127.0.0.1"):
        raise ValueError("only https, or http to this machine")
    try:
        with urllib.request.build_opener(NoRedirect).open(url, timeout=30) as resp:  # nosec B310 - scheme checked above
            return resp.read()
    except urllib.error.HTTPError:
        return None


def blob(body: bytes) -> str:
    """git's id for these bytes."""
    return hashlib.sha1(b"blob %d\0" % len(body) + body, usedforsecurity=False).hexdigest()


def is_challenge(path: str, ask) -> bool:
    m = CHALLENGE.fullmatch(path)
    return bool(m) and re.fullmatch(re.escape(m[1]).encode() + rb"\.[A-Za-z0-9_-]{43}\s*", ask(path) or b"") is not None


def compare(bundle: str, listing: str, raw: str, htaccess: bytes | None, old: dict[str, set[str]], ask) -> tuple[list[str], list[str]]:
    """(what is wrong, what is worth saying)."""
    want, (there, odd), (inside, odd2) = published(bundle), listed(listing), folders(raw)
    wrong, notes = [], []
    odd += odd2
    # The two listings must agree about every folder that is there.
    ours_in = {d: {p for p in there if p.startswith(d) and p != d and "/" not in p[len(d):].rstrip("/")}
               for d in ["", *(p for p in want | there if p.endswith("/"))]}
    differ = sum(inside.get(d) != names for d, names in ours_in.items())
    if differ or set(inside) != set(ours_in):
        wrong.append("the server's own listing and the list of files do not agree. A name can be made to look like others")
    if odd:
        wrong.append(f"{odd} line(s) of the list are not plain file names. A name can be made to hide a file")
    missing = sorted(want - there)
    if missing:
        wrong.append(f"{len(missing)} published file(s) or folder(s) are not in the list, so it is not whole or they were "
                     f"removed: {', '.join(missing[:5])}")
    extra = {p for p in there - want if p != CHALLENGE_DIR and not is_challenge(p, ask)}
    panel = sorted(extra & PANEL)
    left, unknown = [], []
    for p in sorted(x for x in extra - PANEL if not x.endswith("/")):
        body = ask(p) if p in old else None
        (left if body is not None and blob(body) in old[p] else unknown).append(p)
    parents = set()
    for p in left + [u for u in unknown if u in old]:
        while posixpath.dirname(p.rstrip("/")):
            p = posixpath.dirname(p.rstrip("/")) + "/"
            parents.add(p)
    unknown += [p for p in extra - PANEL if p.endswith("/") and p not in parents]
    changed = sum(p in old for p in unknown)
    if changed:
        wrong.append(f"{changed} file(s) from an older release are not what we published then")
    if len(unknown) > changed:
        wrong.append(f"{len(unknown) - changed} file(s) or folder(s) are on the host that we never published")
    if unknown:
        wrong.append("they are not named here, because this is public; look in the hosting panel's file manager")
    if left:
        notes.append(f"{len(left)} file(s) left from older releases, unchanged: {', '.join(left[:20])}")
    if panel:
        notes.append(f"made by the hosting panel, not compared: {', '.join(panel)}")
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
    ap.add_argument("listing", nargs="?", help="lftp's `find` of the whole folder")
    ap.add_argument("raw", nargs="?", help="the server's own listing of each folder, made with --commands")
    ap.add_argument("htaccess", nargs="?")
    ap.add_argument("--commands", metavar="FILE", help="print the lftp commands that write the server's own listings to FILE")
    ap.add_argument("--base", default=BASE)
    a = ap.parse_args(argv)
    if a.commands:
        print(commands(a.bundle, a.commands, history(HOME)), end="")
        return 0
    if a.htaccess is None:
        ap.error("give the bundle, the list of files, the server's own listings and .htaccess")
    try:
        with open(a.listing, encoding="utf-8", errors="surrogateescape", newline="") as fh:
            listing = fh.read()
        with open(a.raw, encoding="utf-8", errors="surrogateescape", newline="") as fh:
            raw = fh.read()
        try:
            with open(a.htaccess, "rb") as fh:
                htaccess = fh.read()
        except OSError:
            htaccess = None
        wrong, notes = compare(a.bundle, listing, raw, htaccess, history(HOME), lambda p: serves(a.base.rstrip("/"), p))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"could not compare: {type(exc).__name__}", file=sys.stderr)
        return 2
    for n in notes:
        print(f"note: {n}")
    for w in wrong:
        print(f"WRONG: {w}")
    if wrong:
        return 1
    print(f"the host's folder holds what we published, and nothing else but what is noted above ({len(published(a.bundle))} files and folders), and "
          ".htaccess is ours")
    return 0


if __name__ == "__main__":
    sys.exit(main())
