# Supply-chain risk plan — the Baseline Foundation's system

Approved 2026-12-30 by the Maintainer · Reviewed every 12 months (BL-SR-02)

**Responsible for supply-chain risk:** the maintainer.

## Suppliers

| Supplier | What it provides | How it is assessed | How it would tell us of a compromise |
|---|---|---|---|
| GitHub | repository, Actions, sign-in | its published security reports and terms, read when engaged and at each yearly review | GitHub's security advisories and notice under its terms |
| The hosting provider | servers, the site's disk, mail, backups | its terms and published security practice, at engagement and yearly | notice under its terms; the daily live site check detects a changed site |
| The registrar | domain and DNS | its terms and its accreditation, yearly | notice under its terms |
| Anthropic | the AI agents and their workspace | its published security and usage terms, yearly | notice under its terms; recorded in the security event register |
| PyPI: compliance-trestle, for validating the OSCAL output in CI | the OSCAL validator | pinned by hash with everything it needs in `tools/requirements-oscal.txt`, updated only through reviewed pull requests; CI holds no write credential in that job | GitHub's advisory database, through Dependabot |
| PyPI (Bandit and its dependencies, for code analysis only) | analysers used in CI | pinned by hash in `tools/requirements-analysis.txt`, updated only through reviewed Dependabot pull requests | GitHub's advisory database, through Dependabot |

The Foundation signs no custom contracts: it accepts the providers' standard terms, which set their
security obligations. A supplier whose terms change materially is reassessed before use continues.

## Development

All development is the Foundation's own. The only development done for it by others is the AI
agents', which the maintainer directs, which work on branches, and whose every change is reviewed
before merge (AI-USE.md). Their functions, interfaces and the services they use are in
`ai-inventory.json`; the system's ports, protocols and services are in DEPLOY.md "External
connections".

## Components

Hardware is bought from its maker or an authorised seller. The Mac in use today came new from Apple
through the maintainer's employer. Software is
taken from the publisher's own channel and, where the Foundation pins it, by hash, so a substituted
package fails to install. A device sent for repair is wiped or encrypted before it goes and checked
before it is used again.
