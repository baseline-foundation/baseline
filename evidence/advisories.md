# Security advisories and updates — the Baseline Foundation's system

Approved 2026-12-30 by the Maintainer · Reviewed every 12 months (BL-SI-01)

The maintainer receives these, decides what each means for the system, and acts on it. The build agent
may read them and draft what to do.

## Where they come from

| Source | What it tells us | How it arrives |
|---|---|---|
| GitHub Dependabot | a newer version of the workflow actions and the pinned packages, and a known weakness in the packages | updates proposed weekly as pull requests; alerts for the packages (GitHub gives no alerts for actions pinned by hash, so those rest on the weekly updates) |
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
