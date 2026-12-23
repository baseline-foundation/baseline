#!/usr/bin/env python3
"""Check that the site's TLS certificates are valid and not close to expiry.

For each host: connect on 443, verify the certificate chain and the host name with the
system trust store (the same check a browser makes), and fail if the certificate expires
in fewer than --min-days days. The site's certificate renews itself about 30 days before
expiry (DEPLOY.md, "Certificate"), so a certificate inside the default 21-day window means
renewal has stopped working, while there is still time to fix it by hand.

Standard library only. Reads nothing but the certificates; holds no credential.

Exit status: 0 all good, 1 a certificate failed, 2 bad arguments.
"""
import argparse
import datetime
import socket
import ssl
import sys

DEFAULT_HOSTS = ["thebaselinefoundation.org", "www.thebaselinefoundation.org"]


def check(host, min_days, now):
    """Return (ok, message) for one host."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=20) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return False, f"{host}: certificate not valid for this host ({exc.verify_message})"
    except (OSError, ssl.SSLError) as exc:
        return False, f"{host}: could not complete a TLS connection ({exc})"
    expires = datetime.datetime.fromtimestamp(
        ssl.cert_time_to_seconds(cert["notAfter"]), tz=datetime.timezone.utc)
    days = (expires - now).total_seconds() / 86400
    issuer = dict(item[0] for item in cert.get("issuer", ())).get("organizationName", "?")
    message = f"{host}: valid, issued by {issuer}, expires {expires:%Y-%m-%d} ({days:.0f} days)"
    if days < min_days:
        return False, message + f"; fewer than {min_days} days left, so renewal is not working"
    return True, message


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("hosts", nargs="*", default=DEFAULT_HOSTS)
    parser.add_argument("--min-days", type=int, default=21)
    args = parser.parse_args(argv)
    if args.min_days < 1:
        parser.error("--min-days must be at least 1")
    now = datetime.datetime.now(datetime.timezone.utc)
    failed = 0
    for host in args.hosts:
        ok, message = check(host, args.min_days, now)
        print(("ok   " if ok else "FAIL ") + message)
        failed += not ok
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
