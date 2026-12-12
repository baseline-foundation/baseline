#!/usr/bin/env python3
"""
Refuse to publish a bundle that should not be published.

    python3 tools/preflight-deploy.py <bundle-directory>

This runs between building the bundle and uploading it, and it exists because an
automated deploy removes the person who would otherwise have noticed. Every check here
corresponds to something that actually went wrong, or that would be unrecoverable if it
did: a credential published to a public web root cannot be unpublished, because it has
already been fetched.

Exit 0 to publish, non-zero to stop. There is no warning level on purpose — a deploy
gate that can be ignored is not a gate.

Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys

# Same patterns the credential checks use. A bundle is the last place to catch one,
# and the only place where catching it still matters.
SECRET_SHAPES = [
    (re.compile(r"(?i)\b(sk|rk)-[A-Za-z0-9_\-]{20,}"), "provider API key"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "GitHub token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{20,}"), "Slack token"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key"),
    (re.compile(r"(?i)\b(password|passwd|api[_-]?key|secret|token)\b\s*[:=]\s*"
                r"[\"'][^\"'\s]{12,}[\"']"), "assigned credential"),
]

# Strings that look like credentials but are published on purpose. Each one is a
# deliberate, reviewed exception — not a pattern, so it cannot widen by accident.
ALLOWED_LITERALS = {
    "sk-<redacted>",
    "ghp_<redacted>",
    "AKIA<redacted>",
    "xox<redacted>",
    "-----BEGIN PRIVATE KEY----- <redacted>",
}

MUST_EXIST = [".htaccess", "index.html", ".well-known/baseline.json", "VERSION"]
MUST_NOT_EXIST_PREFIXES = ["tools/", ".git/", ".github/"]

# Files whose name alone says they hold a key or a credential. Refused outright,
# whatever they contain — an empty .pem in a web root is still a mistake worth stopping.
CREDENTIAL_FILE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore",
                            ".env", ".netrc", ".pgpass", ".htpasswd")
CREDENTIAL_FILE_NAMES = {"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", ".env",
                         "credentials", "credentials.json", ".npmrc", ".pypirc"}

# Every file is scanned. This used to be an allowlist of text extensions, which failed
# open: a .php, .xml, .ini or .toml file — or anything else nobody thought to list —
# shipped unread. The patterns are specific enough that random bytes in an image do not
# match them, so there is nothing to gain by skipping any file.


def walk(root):
    for dirpath, dirnames, filenames in os.walk(root):
        for name in filenames:
            full = os.path.join(dirpath, name)
            yield full, os.path.relpath(full, root)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    root = sys.argv[1]
    if not os.path.isdir(root):
        print(f"preflight: {root} is not a directory", file=sys.stderr)
        return 2

    problems: list[str] = []
    files = list(walk(root))
    rels = {rel for _, rel in files}

    # 1. The bundle is what we think it is.
    for required in MUST_EXIST:
        if required not in rels:
            problems.append(f"missing required file: {required}")
    for full, rel in files:
        for prefix in MUST_NOT_EXIST_PREFIXES:
            if rel.startswith(prefix):
                problems.append(f"must not be published: {rel}")
        name = os.path.basename(rel).lower()
        if name in CREDENTIAL_FILE_NAMES or name.endswith(CREDENTIAL_FILE_SUFFIXES):
            problems.append(f"must not be published: {rel} — the file name says it holds "
                            f"a key or credential")

    if not 50 <= len(files) <= 2000:
        problems.append(f"bundle has {len(files)} files, which is outside the expected "
                        f"range of 50 to 2000 — the build probably went wrong")

    # 2. Nothing credential-shaped goes to a public web root. This is the check that
    #    cannot be undone if it is wrong, so it is the strictest.
    for full, rel in files:
        try:
            with open(full, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            problems.append(f"cannot read {rel}: {exc}")
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for pattern, what in SECRET_SHAPES:
                m = pattern.search(line)
                if not m:
                    continue
                if any(lit in m.group(0) for lit in ALLOWED_LITERALS):
                    continue
                if "<redacted>" in m.group(0):
                    continue
                problems.append(f"{rel}:{lineno}: looks like a {what} — refusing to "
                                f"publish it to a public web root")

    # 3. The bundle's own version strings agree. A site claiming a version it is not
    #    is a small lie that makes every other number in it unverifiable.
    try:
        version = open(os.path.join(root, "VERSION"), encoding="utf-8").read().strip()
        wk = json.load(open(os.path.join(root, ".well-known/baseline.json"), encoding="utf-8"))
        index = open(os.path.join(root, "index.html"), encoding="utf-8").read()
        protocol = wk.get("protocol_version", "")
        crosswalk = wk.get("crosswalk_version", "")
        if protocol and f"Protocol {protocol}" not in index:
            problems.append(f"index.html does not state Protocol {protocol}, which "
                            f".well-known/baseline.json claims")
        if crosswalk and f"Crosswalk {crosswalk}" not in index:
            problems.append(f"index.html does not state Crosswalk {crosswalk}, which "
                            f".well-known/baseline.json claims")
        changelog = open(os.path.join(root, "CHANGELOG.md"), encoding="utf-8").read()
        m = re.search(r"^## \[([0-9]+\.[0-9]+\.[0-9]+)\]", changelog, re.M)
        if m and m.group(1) != version:
            problems.append(f"VERSION is {version} but the newest CHANGELOG entry is "
                            f"{m.group(1)}")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        problems.append(f"could not reconcile version strings: {exc}")

    # 4. Record what is about to be published, so the deploy log says exactly what went up.
    digest = hashlib.sha256()
    for _, rel in sorted(files, key=lambda t: t[1]):
        digest.update(rel.encode("utf-8"))
        with open(os.path.join(root, rel), "rb") as fh:
            digest.update(hashlib.sha256(fh.read()).digest())

    if problems:
        print(f"PREFLIGHT FAILED — {len(problems)} problem(s), nothing was published:\n",
              file=sys.stderr)
        for p in problems:
            print(f"  {p}", file=sys.stderr)
        return 1

    print(f"preflight ok: {len(files)} files, tree digest {digest.hexdigest()[:16]}…")
    print(f"BUNDLE_DIGEST={digest.hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
