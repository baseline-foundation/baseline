#!/usr/bin/env python3
"""Self-test of tools/advisory_watch.py: what touches us is found, what does not is left, and an unread catalog is never clean."""
import datetime as dt
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import advisory_watch as w  # noqa: E402

TODAY = dt.date(2027, 1, 20)


def e(v, p, added="2027-01-15"):
    return {"cveID": "CVE-2027-0001", "vendorProject": v, "product": p, "dateAdded": added}


FILL = [e("Other", "Thing", "2020-01-01")] * 1200


def cat(*rows, released="2027-01-19T10:00:00Z"):
    return {"dateReleased": released, "vulnerabilities": FILL + list(rows)}


bad = []
for name, c, want in [("our host's panel", cat(e("cPanel", "cPanel and WHM")), 1), ("Apple", cat(e("Apple", "Multiple Products")), 1),
                      ("Chromium", cat(e("Google", "Chromium V8")), 1), ("Linux kernel", cat(e("Linux", "Kernel")), 1),
                      ("Apache's web server", cat(e("Apache", "HTTP Server")), 1), ("another Apache product", cat(e("Apache", "Struts")), 0),
                      ("a vendor whose name holds ours", cat(e("GitLab", "GitLab CE")), 0), ("old news", cat(e("Apple", "macOS", "2026-12-01")), 0),
                      ("Google Android", cat(e("Google", "Android")), 0), ("our host's mail server", cat(e("Exim", "Exim Internet Mailer")), 1),
                      ("our host's system", cat(e("CloudLinux", "CloudLinux OS")), 1)]:
    got = len(w.read(c, TODAY, 15))
    if got != want:
        bad.append(f"{name}: {got}, expected {want}")
for name, c in [("a stale catalog", cat(released="2026-11-01T00:00:00Z")), ("a catalog too old for weekly runs to overlap", cat(released="2027-01-11T00:00:00Z")), ("a cut-off catalog", {"dateReleased": "2027-01-19", "vulnerabilities": FILL[:5]}),
                ("a catalog with no date", {"vulnerabilities": FILL})]:
    try:
        w.read(c, TODAY, 15)
        bad.append(f"{name} was read as clean")
    except (KeyError, ValueError):
        pass
if bad:
    print("advisory watch FAILED:\n  " + "\n  ".join(bad))
    sys.exit(1)
print("  ok   advisory watch: 15 cases; what we use is found by vendor and product, look-alike names are not, and a stale or cut-off catalog is never clean")
