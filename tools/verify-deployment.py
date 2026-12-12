#!/usr/bin/env python3
"""
Confirm the live site is the bundle that was just published.

    python3 tools/verify-deployment.py <bundle-directory> [--base https://host]

An automated deploy that reports success because the upload returned no error has
checked the transport, not the result. This fetches the published site and compares it
with what was sent: byte-for-byte on the files that matter, status and content type on
the rest. A partial upload, a stale cache, a permissions problem or a file the host
rejected all look like success to the uploader and like a failure here.

Exit 0 when the live site matches, non-zero otherwise. Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request

DEFAULT_BASE = "https://thebaselinefoundation.org"

# Compared byte-for-byte. These carry the version block, the machine-readable entry
# point and the published record, so a mismatch means the record a reader fetches is
# not the record that was validated.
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
    ("checks/", "text/html"),
    ("brand/baseline-verified-attested.svg", "image/svg+xml"),
]

# Must NOT be published. The check scripts contain the credential patterns they hunt
# for, which the host's upload scanner treats as malware; they are served from GitHub.
ABSENT = ["tools/baseline-validate.py", "tools/checks/no_secrets_in_repo.sh"]


def fetch(url: str, timeout: int = 30):
    req = urllib.request.Request(url, headers={
        "User-Agent": "baseline-deploy-verify/1.0",
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.headers.get("Content-Type", ""), resp.read()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("bundle")
    ap.add_argument("--base", default=DEFAULT_BASE)
    ap.add_argument("--retries", type=int, default=4,
                    help="the host's cache can serve the previous file briefly")
    ap.add_argument("--delay", type=int, default=15)
    args = ap.parse_args()
    base = args.base.rstrip("/")

    problems: list[str] = []
    checked = 0

    for rel in EXACT:
        local_path = os.path.join(args.bundle, rel)
        if not os.path.exists(local_path):
            problems.append(f"{rel}: not in the bundle, so nothing to compare")
            continue
        with open(local_path, "rb") as fh:
            want = hashlib.sha256(fh.read()).hexdigest()

        url = f"{base}/{rel}"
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

    for rel, expect_type in REACHABLE:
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

    for rel in ABSENT:
        try:
            status, _, _ = fetch(f"{base}/{rel}?v={int(time.time())}")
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
        if status == 200:
            problems.append(f"{rel}: is being served and should not be — the toolkit is "
                            f"published from GitHub, not from this host")

    if problems:
        print(f"DEPLOYMENT VERIFICATION FAILED — {len(problems)} problem(s):\n",
              file=sys.stderr)
        for p in problems:
            print(f"  {p}", file=sys.stderr)
        print("\nThe upload may have partly succeeded. The live site is in an unknown "
              "state and should be checked by hand.", file=sys.stderr)
        return 1

    print(f"deployment verified: {checked} checks against {base}")
    try:
        wk = json.loads(fetch(f"{base}/.well-known/baseline.json?v={int(time.time())}")[2])
        print(f"  live: protocol {wk.get('protocol_version')} · "
              f"crosswalk {wk.get('crosswalk_version')} · "
              f"validator {wk.get('validator_version')}")
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
