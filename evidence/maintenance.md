# Maintenance — the Baseline Foundation's system

Approved 2026-12-28 by the Maintainer · Reviewed every 12 months (BL-MA-01)

| What is maintained | By whom | How it is scheduled, approved and recorded |
|---|---|---|
| The repository, tooling, site and workflows | the maintainer, with the AI agents in `ai-inventory.json` | every change is a pull request, checked and merged by the maintainer; git records it |
| Dependencies and analysers | Dependabot proposes, the maintainer merges | weekly, as reviewed pull requests |
| The maintainer's computer | the maintainer | operating system and app updates install automatically; anything else is done by the maintainer and noted in the security event register if it touches the Foundation's work |
| GitHub's and the host's servers | the providers | their own maintenance, under their terms and published security practice (recorded in `evidence/supply-chain-plan.md`); the Foundation relies on their assurance |

- **After maintenance**, the controls it could affect are checked: the self-test and validator run on
  every change, and the daily live site check confirms the published site and its security headers.
- **Repairs:** a device is wiped or encrypted before it leaves for repair, and checked before it is
  used again (`evidence/supply-chain-plan.md`).
- **Maintenance tools** are git, Python, the toolkit's own scripts and the analysers pinned by hash
  in `tools/requirements-analysis.txt`. They are tracked, so a change to them is reviewed like any
  other change. No outside maintenance staff bring tools or media; if one ever did, the tool would be
  inspected and its media scanned before use, and no equipment holding the Foundation's information
  would leave without being checked or sanitized, or its removal approved.
- **Only the maintainer and the listed agents** do maintenance; anyone else works only under the
  maintainer's supervision (SECURITY.md).
- **Support after a failure:** a replacement computer within 7 days, working from a fresh clone and
  the maintainer's own sign-ins; the providers' support under their terms.
