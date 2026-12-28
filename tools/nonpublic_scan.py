#!/usr/bin/env python3
"""Refuse nonpublic words in anything the repository publishes (BL-AC-08).

    BASELINE_NONPUBLIC_TERMS="term one
    term two" python3 tools/nonpublic_scan.py

The terms (a person's name, a private domain, an account name, a home path) are given in
the environment, from a repository secret, because writing them into a tracked file would
publish them. Every tracked file, and every file name, is searched for each term, ignoring
case. A finding is reported by file and line only: the term itself is never printed, so the
log of a public workflow does not publish it either.

Exit 0: nothing found. Exit 1: a term was found. Exit 2: no terms were given, so nothing
was checked (this is said plainly, and is never a pass).
"""
import os
import subprocess  # nosec B404 - runs git with fixed arguments
import sys


def main():
    raw = os.environ.get("BASELINE_NONPUBLIC_TERMS", "")
    terms = sorted({t.strip().lower() for t in raw.replace(",", "\n").splitlines() if len(t.strip()) >= 3})
    if not terms:
        print("NOT CHECKED: BASELINE_NONPUBLIC_TERMS is empty, so no nonpublic words were searched for.")
        return 2
    files = subprocess.run(["git", "ls-files", "-z"], capture_output=True, check=True).stdout.split(b"\0")  # nosec B603 B607
    found = 0
    for raw_name in files:
        if not raw_name:
            continue
        name = raw_name.decode("utf-8", "replace")
        for i, t in enumerate(terms, 1):
            if t in name.lower():
                print(f"FOUND: term {i} in the file name {name}")
                found += 1
        try:
            with open(name, "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        text = data.decode("utf-8", "replace").lower()
        for i, t in enumerate(terms, 1):
            pos = text.find(t)
            while pos != -1:
                print(f"FOUND: term {i} in {name}, line {text.count(chr(10), 0, pos) + 1}")
                found += 1
                pos = text.find(t, pos + 1)
    if found:
        print(f"FAIL: {found} occurrence(s) of nonpublic terms in tracked files")
        return 1
    print(f"ok: none of the {len(terms)} nonpublic term(s) appears in the {len([f for f in files if f])} tracked files or their names")
    return 0


if __name__ == "__main__":
    sys.exit(main())
