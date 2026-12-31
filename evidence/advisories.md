# Security advisories and updates — the Baseline Foundation's system

Approved 2026-12-30 by the Maintainer · Reviewed every 12 months (BL-SI-01)

The maintainer receives these, decides what each means for the system, and acts on it. The build agent
may read them and draft what to do.

## Where they come from

| Source | What it tells us | How it arrives |
|---|---|---|
| GitHub Dependabot | a newer version of the workflow actions and the pinned packages, and a known weakness in the packages | updates proposed weekly as pull requests, except for packages that `compliance-trestle` holds at one exact version, which move when it does; alerts for the packages (GitHub gives no alerts for actions pinned by hash, so those rest on the weekly updates) |
| GitHub's advisory database and status | weaknesses in GitHub's own services and in open-source packages | Dependabot, and GitHub's notices to account owners |
| CISA's Known Exploited Vulnerabilities catalog | weaknesses being used in attacks now | read by the advisory watch each week, starting with release 0.36.0 |
| The hosting provider and the registrar | incidents and maintenance on their services | email to the account owner |
| Apple | security updates for the maintainer's computer and phone | installed automatically |
| NIST, SCF and the other standards bodies | changes to the standards Baseline maps | the monthly standards check opens an issue |

## What is done with one

1. **Does it touch us?** Compare it with the components in `evidence/supply-chain-plan.md`.
2. **If it does,** fix it within the access policy's times: critical or high within 30 days, others
   within 90. One being used in attacks now is fixed at once.
3. **Write it down** in the table below, with what was done. One that does not touch us needs no entry,
   unless it was close enough to have to check.

Write the advisory's CVE number in the row, and start the last column with `DONE:` once nothing is left to
do anywhere. The advisory watch reads this table. It stops raising a CVE only when every row that names it says so.

If it affects people who use Baseline, they are told in the changelog and by a public advisory.

## Whether our components are up to date

Dependabot checks the workflow actions and the pinned analysers every week and proposes each update. The
heartbeat watch checks every day that it is still running. macOS and iOS install updates by themselves.
The website is static files, so it has no software of its own to update; the server's is the hosting
provider's to patch.

## Advisories acted on

| Date | Advisory or update | Touches us? | What was done |
|---|---|---|---|
| 2026-12-27 | pygments update, proposed by Dependabot (pull request 22) | yes, used by code analysis | merged the same day |
| 2026-12-30 | Apache HTTP Server 2.4.72, released 2026-12-09, fixes 14 weaknesses, one critical | yes: the hosting provider's web server | looked at the hosting panel: the provider had already installed it. Nothing for the Foundation to do |
| 2026-12-30 | CVE-2026-145459, Apple iOS, being used in attacks; fixed in iOS 27.3.1 | yes: the maintainer's phone | DONE: the maintainer confirmed his phone already runs 27.3.1 |
| 2026-12-30 | CVE-2022-32793 and CVE-2022-26771, Apple; fixed in 2022 | no: the maintainer's computer and phone run far newer releases | DONE: nothing to do |
| 2026-12-30 | CVE-2024-3157, Google Chromium; fixed in 2024 | no: browsers here update themselves, and are years past it | DONE: nothing to do |
| 2026-12-30 | CVE-2024-38474, Apache HTTP Server; fixed in 2.4.60 | no: the hosting provider runs 2.4.72 | DONE: nothing to do |
| 2026-12-30 | CVE-2026-120506 (critical), CVE-2026-111182, CVE-2026-111186 and CVE-2026-111189, in orjson up to 3.13.0, a package `compliance-trestle` needs | yes, slightly: it runs only in the checks on GitHub, on documents Baseline made itself, on a fresh machine that never holds the deploy's login | waiting: its makers have released no fix. `compliance-trestle` holds it at 3.13.0, so it moves when both release. Look again by 2027-01-29; if there is still none, decide whether to stop using it |
