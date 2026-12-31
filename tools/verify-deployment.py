#!/usr/bin/env python3
"""
Confirm the live site is the bundle that was just published.

    python3 tools/verify-deployment.py <bundle-directory> [--base https://host]

An automated deploy that reports success because the upload returned no error has
checked the transport, not the result. This fetches the published site and compares it
with what was sent: every file in the bundle byte-for-byte (except .htaccess, which Apache
never serves), media types on a sample, and every tracked file under tools/ and .github/
confirmed absent. It does not list the server, so a file someone added, or one left there from an
older release, is not seen here: tools/host_files.py looks for those, and reads .htaccess. A partial upload, a stale cache, a permissions problem or a file the host
rejected all look like success to the uploader and like a failure here.

Exit 0 when the live site matches, non-zero otherwise. Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import json
import os
import posixpath
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_BASE = "https://thebaselinefoundation.org"

# Every file in the bundle is compared byte-for-byte, except those the web server is
# configured never to serve. These six are named because they matter most — the version
# block, the machine-readable entry point and the published record — and the check fails
# if any of them is missing from the bundle, rather than quietly comparing fewer files.
NOT_SERVED = {".htaccess"}   # Apache refuses .ht* by default; the type checks prove it landed.
EXACT = [
    "index.html",
    ".well-known/baseline.json",
    "registry/index.json",
    "registry/blr-baseline-foundation/entry.json",
    "catalog/crosswalk.json",
    "VERSION",
]

# Checked for status and media type only — enough to catch a path that stopped serving.
REACHABLE = [
    ("spec/baseline-protocol-v0.1.md", "text/plain"),
    ("ADOPTING.md", "text/plain"),
    ("AI-USE.md", "text/plain"),
    ("schema/attestation.schema.json", "application/json"),
    ("examples/example-report.md", "text/plain"),
    ("pricing/", "text/html"),
    ("registry/", "text/html"),
    ("registry/unlisted.schema.json", "application/json"),
    ("registry/unlisted.json", "application/json"),
    ("catalog/management-system-clauses.json", "application/json"),
    ("examples/iso_27001-statement-of-applicability.md", "text/plain"),
    ("examples/iso_9001-evidence-map.md", "text/plain"),
    ("examples/iso_42001-statement-of-applicability.md", "text/plain"),
    ("coverage/", "text/html"),
    ("spec/", "text/html"),
    ("adopting/", "text/html"),
    ("changelog/", "text/html"),
    ("examples/iso_27001-statement-of-applicability.html", "text/html"),
    ("examples/iso_42001-statement-of-applicability.html", "text/html"),
    ("examples/iso_9001-evidence-map.html", "text/html"),
    ("examples/soc2-controls-matrix.md", "text/plain"),
    ("examples/soc2-controls-matrix.html", "text/html"),
    ("examples/hipaa-safeguard-matrix.md", "text/plain"),
    ("examples/hipaa-safeguard-matrix.html", "text/html"),
    ("examples/nist_800_53-ssp-and-poam.md", "text/plain"),
    ("examples/nist_800_53-ssp-and-poam.html", "text/html"),
    ("examples/nist_800_171-ssp-and-poam.md", "text/plain"),
    ("examples/nist_800_171-ssp-and-poam.html", "text/html"),
    ("examples/nist_ai_rmf-profile.md", "text/plain"),
    ("examples/nist_ai_rmf-profile.html", "text/html"),
    ("examples/example-dashboard.html", "text/html"),
    ("ai-inventory.json", "application/json"),
    ("examples/management-system.example.json", "application/json"),
    ("templates/management-system/README.md", "text/plain"),
    ("checks/", "text/html"),
    ("brand/baseline-self-run.svg", "image/svg+xml"),
]

# Must NOT be published. The check scripts contain the credential patterns they hunt
# for, which the host's upload scanner treats as malware; they are served from GitHub.
# These are always probed; every file git tracks under tools/ and .github/ is added
# at run time, so "tools/ is not served" is checked file by file rather than by example.
ABSENT = ["tools/baseline-validate.py", "tools/checks/no_secrets_in_repo.sh",
          "tools/preflight-deploy.py", ".github/workflows/deploy.yml", "DEPLOY.md",
          "CNAME", ".nojekyll", ".gitignore"]
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def absent_paths(problems: list[str]) -> list[str]:
    try:
        out = subprocess.run(["git", "-C", REPO, "ls-files", "-z", "--", "tools", ".github"],
                             capture_output=True, check=True).stdout.decode("utf-8")
    except (OSError, subprocess.CalledProcessError) as exc:
        problems.append(f"could not list tools/ and .github/ to confirm they are not served "
                        f"({exc})")
        return list(ABSENT)
    tracked = [p for p in out.split("\0") if p]
    if not tracked:
        problems.append("git lists nothing under tools/ or .github/, so their absence from "
                        "the site cannot be confirmed")
    return sorted(set(ABSENT) | set(tracked))


def bundle_files(bundle: str) -> list[str]:
    out = []
    for dirpath, _, filenames in os.walk(bundle):
        for name in filenames:
            rel = os.path.relpath(os.path.join(dirpath, name), bundle).replace(os.sep, "/")
            if rel not in NOT_SERVED:
                out.append(rel)
    return sorted(out)


LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def allowed(url: str) -> bool:
    """https anywhere; plain http only to this machine (the self-test serves a bundle on a
    local port). urlopen would otherwise also open file:// and other schemes, so a --base
    given by mistake could turn a site check into a local file read."""
    parts = urllib.parse.urlsplit(url)
    return parts.scheme == "https" or (parts.scheme == "http" and (parts.hostname or "") in LOOPBACK)


# --no-redirects: every answer must come from the address asked, not one it points to.
# A restore check uses it, so a test address that merely redirects to the live site
# cannot pass for a restored copy.
NO_REDIRECTS = False


class SameRulesRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is held to the same rule as the first address, or refused outright."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if NO_REDIRECTS:
            raise urllib.error.HTTPError(newurl, code, f"redirect refused (--no-redirects): {newurl}", headers, fp)
        if not allowed(newurl):
            raise urllib.error.HTTPError(newurl, code, f"redirect to a disallowed address: {newurl}", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(SameRulesRedirect)


def fetch(url: str, timeout: int = 30):
    if not allowed(url):
        raise ValueError(f"refusing to fetch {url}: only https, or http to this machine")
    req = urllib.request.Request(url, headers={
        "User-Agent": "baseline-deploy-verify/1.0",
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
    })
    with OPENER.open(req, timeout=timeout) as resp:
        return resp.status, resp.headers.get("Content-Type", ""), resp.read()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("bundle")
    ap.add_argument("--base", default=DEFAULT_BASE)
    ap.add_argument("--retries", type=int, default=4,
                    help="the host's cache can serve the previous file briefly")
    ap.add_argument("--delay", type=int, default=15)
    ap.add_argument("--only", action="append", metavar="FILE",
                    help="compare just this file from the bundle (repeat); for a quick check between full ones")
    ap.add_argument("--no-redirects", action="store_true",
                    help="fail on any redirect, so every file is proven to come from --base itself")
    args = ap.parse_args()
    global NO_REDIRECTS
    NO_REDIRECTS = args.no_redirects
    base = args.base.rstrip("/")
    if not allowed(base + "/"):
        print(f"refusing --base {base}: only https, or http to this machine")
        return 2

    problems: list[str] = []
    checked = 0

    for rel in [] if args.only else EXACT:
        if not os.path.exists(os.path.join(args.bundle, rel)):
            problems.append(f"{rel}: not in the bundle, so nothing to compare")

    chosen = bundle_files(args.bundle)
    if args.only:
        unknown = sorted(set(args.only) - set(chosen))
        problems += [f"{rel}: not in the bundle, so nothing to compare" for rel in unknown]
        chosen = [rel for rel in chosen if rel in args.only]

    for rel in chosen:
        local_path = os.path.join(args.bundle, rel)
        with open(local_path, "rb") as fh:
            want = hashlib.sha256(fh.read()).hexdigest()

        url = f"{base}/{urllib.parse.quote(rel)}"
        got = None
        for attempt in range(args.retries):
            try:
                status, _, body = fetch(f"{url}?v={int(time.time())}")
            except urllib.error.HTTPError as exc:
                problems.append(f"{rel}: HTTP {exc.code}")
                got = "error"
                break
            except OSError as exc:
                problems.append(f"{rel}: could not fetch ({exc})")
                got = "error"
                break
            if status != 200:
                problems.append(f"{rel}: HTTP {status}")
                got = "error"
                break
            got = hashlib.sha256(body).hexdigest()
            if got == want:
                break
            if attempt < args.retries - 1:
                time.sleep(args.delay)
        checked += 1
        if got not in (want, "error"):
            problems.append(f"{rel}: the live file differs from what was published "
                            f"(sent {want[:12]}…, serving {got[:12]}…)")

    # People open "/", not "/index.html". The host could answer the two differently (an added index.php, a rule in .htaccess).
    for rel in (r for r in chosen if posixpath.basename(r) == "index.html"):
        folder = rel[:-len("index.html")]
        with open(os.path.join(args.bundle, rel), "rb") as fh:
            want = fh.read()
        for attempt in range(args.retries):
            try:
                status, _, body = fetch(f"{base}/{urllib.parse.quote(folder)}?v={int(time.time())}")
                said = None if status == 200 and body == want else f"HTTP {status}, and not the page we published"
            except urllib.error.HTTPError as exc:
                said = f"HTTP {exc.code}"
            except OSError as exc:
                said = f"could not fetch ({exc})"
            if said is None or attempt == args.retries - 1:
                break
            time.sleep(args.delay)
        checked += 1
        if said:
            problems.append(f"/{folder}: {said}")

    for rel, expect_type in [] if args.only else REACHABLE:
        url = f"{base}/{rel}"
        try:
            status, ctype, _ = fetch(f"{url}?v={int(time.time())}")
        except urllib.error.HTTPError as exc:
            problems.append(f"{rel}: HTTP {exc.code}")
            continue
        except OSError as exc:
            problems.append(f"{rel}: could not fetch ({exc})")
            continue
        checked += 1
        if status != 200:
            problems.append(f"{rel}: HTTP {status}")
        elif expect_type not in ctype:
            problems.append(f"{rel}: served as {ctype.split(';')[0]}, expected "
                            f"{expect_type} — .htaccess may not have landed, and the "
                            f"published source files will download instead of display")

    absent = [] if args.only else absent_paths(problems)
    for rel in absent:
        try:
            status, _, _ = fetch(f"{base}/{urllib.parse.quote(rel)}?v={int(time.time())}")
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 404, 410):
                checked += 1
                continue
            problems.append(f"{rel}: unexpected HTTP {exc.code} while confirming absence")
            continue
        except OSError as exc:
            # A timeout or a dropped connection is not evidence the file is gone. This
            # used to count as "confirmed absent", which is a check that cannot run
            # reported as a pass — the one thing this project's checks must never do.
            problems.append(f"{rel}: could not confirm it is absent ({exc})")
            continue
        # Any answer but 403/404/410 is not absence — a 204 or a 206 included.
        problems.append(f"{rel}: answered HTTP {status} and should not be served at all — "
                        f"the toolkit is published from GitHub, not from this host")

    if problems:
        print(f"DEPLOYMENT VERIFICATION FAILED — {len(problems)} problem(s):\n",
              file=sys.stderr)
        for p in problems:
            print(f"  {p}", file=sys.stderr)
        print("\nThe upload may have partly succeeded. The live site is in an unknown "
              "state and should be checked by hand.", file=sys.stderr)
        return 1

    if args.only:
        print(f"{len(chosen)} file(s) on {base} are as published")
        return 0
    compared = len(chosen)
    print(f"deployment verified: {compared} files byte-for-byte, "
          f"{len(REACHABLE)} media types, {len(absent)} paths confirmed absent — "
          f"{checked} checks against {base}")
    try:
        wk = json.loads(fetch(f"{base}/.well-known/baseline.json?v={int(time.time())}")[2])
        print(f"  live: protocol {wk.get('protocol_version')} · "
              f"crosswalk {wk.get('crosswalk_version')} · "
              f"validator {wk.get('validator_version')}")
    except Exception as exc:  # noqa: BLE001 — informational only; the result is already decided
        print(f"  (could not read the live version line: {type(exc).__name__})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
