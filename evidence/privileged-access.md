# Privileged access — the Baseline Foundation's system

Approved 2026-12-30 by the Maintainer · Reviewed every 12 months, and when anyone joins or leaves (BL-AC-02)

## Who holds it

| Privilege | Who | How it is used |
|---|---|---|
| Owner of the GitHub organization: settings, members, secrets, the rule on `main` | the maintainer's account | approving and merging changes, and changing settings |
| The hosting account: the site's files, the certificate, the deploy's login | the maintainer | by hand, rarely; the deploy does the routine work |
| The registrar: the domain and its DNS | the maintainer | by hand, rarely |

No one else has any. The list is authorized by the maintainer and reviewed each year, and whenever
someone joins or leaves. A privilege no longer needed is removed the same day.

## Ordinary work is done without it

The specification, code and site are written from `ao-build-agent`, an account with no administrative
rights. It cannot change settings, read the deploy's secrets, or merge to `main`: GitHub refuses, and refused in a
test on 2026-12-30 (`evidence/merge-refusal-test-2026-12-30.md`). The maintainer's account is used to
approve, merge and administer, not to write changes.

## How its use is recorded

- **GitHub** records every change to settings, members and permissions in the organization's audit
  log, with who made it. Its users cannot edit that log.
- **Every day** the account watch (`tools/account_watch.py`) reads who changed the repository, and
  opens an issue if an account nobody approved has acted, if the build account changed `main`, or if
  an account has gone 90 days unused.
- **The hosting account and the registrar** are outside the system's boundary (`baseline-scope.json`).
  Their logs are the providers' own, and the Foundation cannot show them. They are listed here because
  they can affect the site.
