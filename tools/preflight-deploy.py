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

# Separate from the repository's secret checks (tools/checks/_secret_scan.py), and tuned
# differently: a bundle is the last place to catch a credential, so here a false alarm is the
# cheaper mistake. Neither pattern set contains the other.
SECRET_SHAPES = [
    (re.compile(r"(?i)\b(sk|rk)-[A-Za-z0-9_\-]{20,}"), "provider API key"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "GitHub token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{20,}"), "Slack token"),
    (re.compile(r"\b(sk|rk)_(live|test)_[A-Za-z0-9]{16,}"), "Stripe key"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}"), "Google API key"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}"), "GitHub fine-grained token"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----"), "private key"),
    # key = "value", key: 'value', "key": "value" (JSON), KEY=value (env files, shell).
    # The key may carry a prefix or suffix (DB_PASSWORD, client_secret, access_token,
    # AWS_SECRET_ACCESS_KEY). Values shorter than 12 characters or containing spaces are
    # not caught: the pattern would fire on ordinary prose.
    (re.compile(r"(?i)\b[A-Za-z0-9_]*(password|passwd|api[_-]?key|secret|token)[A-Za-z0-9_]*"
                r"[\"']?\s*[:=]\s*[\"']?[^\"'\s,;}]{12,}"), "assigned credential"),
]

# Strings that look like credentials but are published on purpose. Each one is a
# deliberate, reviewed exception — not a pattern, so it cannot widen by accident.
ALLOWED_LITERALS = {
    "sk-<redacted>",
    "ghp_<redacted>",
    "AKIA<redacted>",
    "xox<redacted>",
    # A redacted private key is "<redacted private key>", which matches no pattern here.
}

MUST_EXIST = [".htaccess", "index.html", ".well-known/baseline.json", "VERSION"]
MUST_NOT_EXIST_PREFIXES = ["tools/", ".git/", ".github/"]

# Files whose name alone says they hold a key or a credential. Refused outright,
# whatever they contain — an empty .pem in a web root is still a mistake worth stopping.
CREDENTIAL_FILE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore",
                            ".env", ".netrc", ".pgpass", ".htpasswd")
CREDENTIAL_FILE_NAMES = {"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", ".env",
                         "credentials", "credentials.json", ".npmrc", ".pypirc",
                         ".git-credentials", ".dockercfg", "wp-config.php"}

# Every file is scanned. This used to be an allowlist of text extensions, which failed
# open: a .php, .xml, .ini or .toml file — or anything else nobody thought to list —
# shipped unread. The patterns are specific enough that random bytes in an image do not
# match them, so there is nothing to gain by skipping any file.
#
# What this cannot see, stated rather than implied: text stored compressed inside another
# format (a PNG's zTXt chunk, a PDF stream), and encodings other than UTF-8 and BOM-marked
# UTF-16. A file that begins with a compressed-archive signature is refused, because it
# would hide everything; compressed data that does not begin a file (a zip appended to an
# image, a raw zlib stream, WOFF2 or Brotli) is not detected.
COMPRESSED_MAGIC = (b"\x1f\x8b", b"PK\x03\x04", b"BZh", b"\xfd7zXZ\x00", b"7z\xbc\xaf\x27\x1c",
                    b"\x28\xb5\x2f\xfd")


def walk(root):
    for dirpath, dirnames, filenames in os.walk(root):
        for name in filenames:
            full = os.path.join(dirpath, name)
            yield full, os.path.relpath(full, root)


def symlinks(root):
    """Every symbolic link in the bundle, file or directory.

    os.walk does not descend into a linked directory, so its contents were never scanned
    or digested. An uploader that follows links would publish them unread. The bundle is
    built from tracked files and has no reason to contain a link, so any link is refused.
    """
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                yield os.path.relpath(full, root)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    root = sys.argv[1]
    if not os.path.isdir(root):
        print(f"preflight: {root} is not a directory", file=sys.stderr)
        return 2

    problems: list[str] = []
    for link in symlinks(root):
        problems.append(f"symbolic link in the bundle: {link} — its target is not scanned, "
                        f"so it is refused rather than published unread")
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
        if name in CREDENTIAL_FILE_NAMES or name.endswith(CREDENTIAL_FILE_SUFFIXES) \
                or name.startswith(".env"):
            problems.append(f"must not be published: {rel} — the file name says it holds "
                            f"a key or credential")

    if not 50 <= len(files) <= 2000:
        problems.append(f"bundle has {len(files)} files, which is outside the expected "
                        f"range of 50 to 2000 — the build probably went wrong")

    # 2. Nothing credential-shaped goes to a public web root. This is the check that
    #    cannot be undone if it is wrong, so it is the strictest.
    for full, rel in files:
        try:
            with open(full, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            problems.append(f"cannot read {rel}: {exc}")
            continue
        if data.startswith(COMPRESSED_MAGIC):
            problems.append(f"{rel}: a compressed archive — its contents cannot be scanned, "
                            f"so it is refused rather than published unread")
            continue
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            text = data.decode("utf-16", errors="replace")
        else:
            text = data.decode("utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            for pattern, what in SECRET_SHAPES:
                # Every match is judged, not just the first. A redacted example earlier on
                # a line used to end the search for that line — and minified JSON or JS
                # puts a whole file on one line.
                for m in pattern.finditer(line):
                    # A published example or a redaction marker excuses a match only if,
                    # with it removed, what is left no longer looks like a credential.
                    # Excusing the whole match let "<redacted>RealSecret…" and
                    # "ghp_<redacted>RealSecret…" through.
                    rest = m.group(0)
                    for lit in sorted(ALLOWED_LITERALS, key=len, reverse=True):
                        rest = rest.replace(lit, "")
                    rest = rest.replace("<redacted>", "")
                    if rest != m.group(0) and not pattern.search(rest):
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
        # Each comparison used to be skipped when its input was missing, so a bundle with
        # no version at all reconciled perfectly. A missing value is now a failure.
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
            problems.append(f"VERSION is {version!r}, not a release number")
        if not protocol:
            problems.append(".well-known/baseline.json states no protocol_version")
        elif f"Protocol {protocol}" not in index:
            problems.append(f"index.html does not state Protocol {protocol}, which "
                            f".well-known/baseline.json claims")
        if not crosswalk:
            problems.append(".well-known/baseline.json states no crosswalk_version")
        elif f"Crosswalk {crosswalk}" not in index:
            problems.append(f"index.html does not state Crosswalk {crosswalk}, which "
                            f".well-known/baseline.json claims")
        changelog = open(os.path.join(root, "CHANGELOG.md"), encoding="utf-8").read()
        m = re.search(r"^## \[([0-9]+\.[0-9]+\.[0-9]+)\]", changelog, re.M)
        if not m:
            problems.append("CHANGELOG.md has no release heading of the form ## [x.y.z]")
        elif m.group(1) != version:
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
