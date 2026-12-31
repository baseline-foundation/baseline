#!/usr/bin/env python3
"""Read CISA's Known Exploited Vulnerabilities catalog for the Foundation's own components (BL-SI-01).

    python3 tools/advisory_watch.py [--catalog FILE] [--days N] [--today YYYY-MM-DD]

An entry whose CVE has a row in evidence/advisories.md that says DONE has been dealt with: it is named, not raised.

Prints each entry added in the last N days (default 15, so weekly runs overlap) whose vendor and product is one the
system or its maintainer's devices use. Exit 1 when there is one, for a person to look at; exit 1 too when the
catalog could not be read, or is so old that a week could go unread between two runs, because then nothing was checked. The list below
follows evidence/supply-chain-plan.md; change both together. Standard library only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.request

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# (vendor, product): each a pattern for whole words; None is any product of that vendor.
OURS = [("github", None), ("git", None), ("python|python software foundation", None), ("cpanel", None), ("webpros", None),
        ("apache", "http server"), ("litespeed", None), ("openssl", None), ("canonical|ubuntu", None), ("linux", "kernel"),
        ("apple", None), ("google", "chrom(e|ium).*"), ("anthropic", None), ("namecheap", None), ("isc", "bind.*"), ("proftpd|pureftpd|pure-ftpd", None),
        ("cloudlinux", None), ("exim", None), ("openbsd|openssh", None), ("apache", "spamassassin"), ("dovecot", None), ("php|php group", None),
        ("red hat", None)]


def ours(vendor: str, product: str) -> bool:
    v, p = vendor.strip().lower(), product.strip().lower()
    return any(re.fullmatch(f"(?:{a})", v) and (b is None or re.search(rf"\b(?:{b})", p)) for a, b in OURS)


LOG = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "evidence", "advisories.md")


def dealt_with(text: str) -> set[str]:
    """The CVEs in the table under "Advisories acted on" with nothing left to do: every row that names one says DONE,
    alone or followed by a colon and what was done. One unfinished row keeps the CVE raised."""
    done, waiting = set(), set()
    for line in text.partition("## Advisories acted on")[2].splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if line.strip().startswith("|"):
            cves = set(re.findall(r"\bCVE-\d{4}-\d{4,}\b", cells[1] if len(cells) > 1 else line))
            (done if len(cells) == 4 and re.fullmatch(r"DONE(: .+)?", cells[3]) else waiting).update(cves)
    return done - waiting


def read(cat: dict, today: dt.date, days: int) -> list[dict]:
    released = dt.date.fromisoformat(cat["dateReleased"][:10])
    # A run each week must overlap the last: what this copy is too old to hold, the next run must still reach back to.
    if not -1 <= (today - released).days <= days - 7:
        raise ValueError(f"the catalog is dated {released}, so it is not current")
    rows = cat["vulnerabilities"]
    if len(rows) < 1000:
        raise ValueError(f"the catalog holds only {len(rows)} entries")
    since = today - dt.timedelta(days=days)
    return [r for r in rows if dt.date.fromisoformat(r["dateAdded"]) >= since and ours(r["vendorProject"], r["product"])]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--catalog", help="read the catalog from this file instead of CISA")
    ap.add_argument("--days", type=int, default=15)
    ap.add_argument("--today")
    ap.add_argument("--log", default=LOG, help="the record of what was done (default: evidence/advisories.md)")
    a = ap.parse_args(argv)
    today = dt.date.fromisoformat(a.today) if a.today else dt.datetime.now(dt.timezone.utc).date()
    try:
        if a.catalog:
            with open(a.catalog, encoding="utf-8") as fh:
                cat = json.load(fh)
        else:
            req = urllib.request.Request(URL, headers={"User-Agent": "baseline-foundation advisory watch"})
            with urllib.request.urlopen(req, timeout=60) as r:  # nosec B310 - a fixed https address
                cat = json.load(r)
        hits = read(cat, today, a.days)
    except Exception as exc:  # noqa: BLE001 - whatever went wrong, nothing was checked
        print(f"FAIL: CISA's catalog could not be read ({type(exc).__name__}: {exc})")
        return 1
    try:
        with open(a.log, encoding="utf-8") as fh:
            done = dealt_with(fh.read())
    except OSError:
        done = set()      # without the log, everything is raised
    old = [h["cveID"] for h in hits if h["cveID"] in done]
    hits = [h for h in hits if h["cveID"] not in done]
    if old:
        print("already dealt with (evidence/advisories.md): " + ", ".join(old))
    for h in hits:
        print(f"LOOK: {h['cveID']} {h['vendorProject']} {h['product']}, added {h['dateAdded']}: {h.get('vulnerabilityName', '')}")
    if hits:
        print(f"{len(hits)} weakness(es) used in attacks now, in something we use. Follow evidence/advisories.md and record what was done.")
        return 1
    print(f"ok: nothing added in the last {a.days} days needs a look ({len(cat['vulnerabilities'])} entries read)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
