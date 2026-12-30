#!/usr/bin/env python3
"""The site's security headers, written into .htaccess from the pages themselves.

    python3 tools/csp.py           rewrite the headers block in .htaccess
    python3 tools/csp.py --check   fail if the block is not what the pages need now
    python3 tools/csp.py --live https://thebaselinefoundation.org/
                                   fail if the live site does not send exactly those headers

The Content Security Policy lets a page run only scripts from this site and the inline scripts the site itself
ships, each named by its SHA-256 hash, so a script injected into a page would not run. Style blocks are named the
same way; only style attributes are allowed without a hash (the reason is beside that line below). The hashes are worked out
from every tracked HTML page, so a page whose inline script or style block changes needs this run again; the self-test fails
until it is. The block sits inside <IfModule mod_headers.c>: a host without that module serves the site as before
rather than failing every request. Python 3.9, standard library only.
"""
import base64
import hashlib
import os
import re
import subprocess  # nosec B404 - git ls-files, with a fixed argument list, to list the tracked pages
import sys
import urllib.error
import urllib.request

HOME = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
HTACCESS = os.path.join(HOME, ".htaccess")
BEGIN = "# BEGIN security headers (written by tools/csp.py; do not edit by hand)"
END = "# END security headers"


def pages():
    out = subprocess.run(["git", "ls-files", "-z", "*.html"], cwd=HOME, capture_output=True, check=True)  # nosec B603 B607
    return sorted(p for p in out.stdout.decode("utf-8").split("\0") if p)


def hashes():
    found = set()
    for p in pages():
        with open(os.path.join(HOME, p), encoding="utf-8") as fh:
            text = fh.read()
        for body in re.findall(r"<script(?![^>]*(?<![-\w])src=)[^>]*>(.*?)</script>", text, flags=re.S | re.I):
            found.add("'sha256-" + base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode() + "'")
    return sorted(found)


def style_hashes():
    """Each <style> block the site ships. A block built by a page's own script is not one, and would not apply."""
    found = set()
    for p in pages():
        with open(os.path.join(HOME, p), encoding="utf-8") as fh:
            text = re.sub(r"<script\b.*?</script>", "", fh.read(), flags=re.S | re.I)
        for body in re.findall(r"<style[^>]*>(.*?)</style>", text, flags=re.S | re.I):
            found.add("'sha256-" + base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode() + "'")
    return sorted(found)


def block():
    csp = "; ".join([
        "default-src 'self'",
        "script-src 'self' " + " ".join(hashes()),
        # Browsers from 2022 on follow the two lines below it. An older one knows only this line, and keeps its styles.
        "style-src 'self' 'unsafe-inline'",
        "style-src-elem 'self' " + " ".join(style_hashes()),
        # Style attributes only. The dashboard and coverage pages draw each bar with its own width, so no fixed list of
        # hashes could hold them. An attribute can change how one element looks; it cannot run a script or add a rule.
        "style-src-attr 'unsafe-inline'",
        "img-src 'self' data:",
        "connect-src 'self'",
        "font-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
        "upgrade-insecure-requests",
    ])
    return "\n".join([
        BEGIN,
        "<IfModule mod_headers.c>",
        f'  Header always set Content-Security-Policy "{csp}"',
        '  Header always set Strict-Transport-Security "max-age=31536000"',
        '  Header always set X-Content-Type-Options "nosniff"',
        '  Header always set Referrer-Policy "strict-origin-when-cross-origin"',
        '  Header always set X-Frame-Options "DENY"',
        '  Header always set Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()"',
        "</IfModule>",
        END,
    ])


def current(text):
    m = re.search(re.escape(BEGIN) + r".*?" + re.escape(END), text, flags=re.S)
    return m.group(0) if m else None


def expected_headers():
    return dict(re.findall(r'Header always set (\S+) "([^"]*)"', block()))


def live(base):
    """Ask the live site for its pages and compare each security header with what .htaccess sets."""
    if not base.startswith("https://"):
        print("FAIL: --live takes an https:// address"); return 1
    want = expected_headers()
    problems, checked = [], 0
    for path in ["", "pricing/", "registry/", "coverage/", "checks/", "examples/example-dashboard.html"]:
        url = base.rstrip("/") + "/" + path
        req = urllib.request.Request(url, method="GET", headers={"User-Agent": "baseline-site-check"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:  # nosec B310 - https only, checked above
                got = resp.headers
        except Exception as exc:  # noqa: BLE001 - any failure to fetch is reported, not a pass
            problems.append(f"{url}: could not be fetched ({exc})"); continue
        checked += 1
        for name, value in want.items():
            sent = got.get_all(name) or []
            if sent != [value]:
                problems.append(f"{url}: {name} is sent as {sent!r}, expected exactly {value!r} once")
    # Plain HTTP must be sent to HTTPS, not served.
    plain = "http://" + base[len("https://"):].rstrip("/") + "/"

    class NoFollow(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    try:
        urllib.request.build_opener(NoFollow).open(plain, timeout=20)  # nosec B310 - fixed http:// address of the site, to see that it redirects
        problems.append(f"{plain}: served over plain HTTP instead of redirecting to HTTPS")
    except urllib.error.HTTPError as exc:
        loc = exc.headers.get("Location", "")
        if exc.code not in (301, 308) or not loc.startswith("https://"):
            problems.append(f"{plain}: answered {exc.code} {loc!r}, expected a permanent redirect to https://")
    except Exception as exc:  # noqa: BLE001
        problems.append(f"{plain}: could not be fetched ({exc})")
    for p_ in problems:
        print("FAIL: " + p_)
    if problems:
        return 1
    print(f"ok: {checked} live page(s) send all {len(want)} security headers exactly as .htaccess sets them, and plain HTTP redirects to HTTPS")
    return 0


def main():
    if "--live" in sys.argv[1:]:
        i = sys.argv.index("--live")
        return live(sys.argv[i + 1] if i + 1 < len(sys.argv) else "")
    with open(HTACCESS, encoding="utf-8") as fh:
        text = fh.read()
    want = block()
    if "--check" in sys.argv[1:]:
        if current(text) != want:
            print("FAIL: .htaccess's security headers do not match the site's inline scripts; run tools/csp.py")
            return 1
        print(f"ok: .htaccess carries the security headers, with {len(hashes())} inline script hash(es)")
        return 0
    have = current(text)
    text = text.replace(have, want) if have else text.rstrip("\n") + "\n\n" + want + "\n"
    with open(HTACCESS, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(f"wrote the security headers to .htaccess ({len(hashes())} inline script hash(es))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
