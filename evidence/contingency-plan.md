# Contingency plan — the Baseline Foundation's system

Approved 2026-12-31 by the Maintainer · Tested 2026-12-23 and 2026-12-28 · Reviewed and tested every 12 months (BL-CP-02)

## Objectives

| | |
|---|---|
| Recovery time objective | 24 hours for the site to be served again |
| Recovery point objective | none lost for content: everything published is in git, on GitHub and in every clone. For the live site, the last deploy, which is the `main` commit it was built from |
| Restoration priority | 1. the site and `/.well-known/baseline.json`; 2. the Registry; 3. everything else |

**Essential functions and the assets behind them:** publishing the specification, catalog and
tooling (the repository on GitHub) and serving them (the site at the host). Nothing else depends on
the system, so there are no other functions to keep running.

## Who does what

The maintainer runs the plan, decides when to invoke it and does every step that needs a sign-in.
The AI agents may prepare bundles and checks under AI-USE.md. There is no one else to coordinate.

## What happens in each case

| If | Then |
|---|---|
| The host is down or the site is lost | Restore from the off-GitHub backup or rebuild from `main`, as DEPLOY.md "Restoring from backup" sets out. If the host stays down past 12 hours, serve from GitHub Pages instead (DEPLOY.md "GitHub Pages setup"): a DNS change at the registrar |
| GitHub is unavailable | Nothing is lost: every clone holds the full history. Changes wait; the site keeps serving from the host |
| The registrar or DNS fails | The site keeps its address while cached; the maintainer works with the registrar, and the repository is unaffected |
| The maintainer's own connection fails | Work from another network (a phone hotspot). No essential function needs the maintainer online: the site serves without them |
| A compromise | Handle as a security event (SECURITY.md); change the misused login first, then restore from a known-good commit (evidence/incident-plan.md) |

**Emergency access:** the maintainer, through the host's and GitHub's own sign-ins. No break-glass
account exists. If the maintainer cannot act, the site keeps serving, but no one else can yet sign in
to change it.

**Alternate telecommunications:** the Foundation buys no carrier service of its own. Its traffic is
carried by GitHub's and the host's networks, so their provision applies, and the GitHub Pages
fallback serves from a different provider altogether. Telecommunications Service Priority is not
requested: it applies to a common-carrier service the organization buys, and there is none.

## Coordination with other plans

This plan uses the incident handling in SECURITY.md and the backup and restore procedure in
DEPLOY.md, and relies on GitHub's and the host's own recovery. In a wide-area disruption the two
providers are in different networks, which is why the fallback is GitHub Pages rather than a second
account at the same host.

## Tests

| Date | What was tested | Result | Acted on |
|---|---|---|---|
| 2026-12-23 | Restore of the published site from its off-GitHub backup into an empty document root, verified byte for byte (`evidence/restore-test-2026-12-23.md`) | passed | the certificate step took about 30 minutes; the 24-hour objective allows for it |
| 2026-12-28 | The GitHub Pages fallback, by the `fallback rehearsal` workflow at its default address, compared byte for byte (`evidence/fallback-rehearsal-2026-12-28.md`) | first run failed: three hidden files were not served. Second run passed: all 377 files identical | 0.28.0 packs hidden files into what Pages publishes |

Both tests are repeated by 2027-12-23. Two things the fallback rehearsal cannot show: the DNS change
has never been made for real, and GitHub Pages does not send the security headers `.htaccess` sets.
