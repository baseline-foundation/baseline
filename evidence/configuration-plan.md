# Configuration management plan — the Baseline Foundation's system

Approved 2026-12-30 by the Maintainer · Reviewed every 12 months (BL-CM-01)

**Roles.** The maintainer approves every change, by merging it. The AI agents may propose changes on
branches (AI-USE.md). No one else can change the system.

**What is under configuration management.** Everything that makes up the system is a tracked file in
the repository: the specification, catalog, checks, tooling, the site's pages and `.htaccess`, the
workflows, `baseline-scope.json`, attestations and evidence. Settings held outside it (GitHub's
organisation settings, the hosting account, DNS) are recorded in `evidence/security-settings.json`,
and attested. The first eight controls' settings are in it; the rest are being added.

**Through the life cycle.** A change is made on a branch, checked by the self-test and the validator
on its pull request, approved by the maintainer there, and merged to `main` by the maintainer
(`evidence/change-control.md`). `main` is protected: a pull request, the maintainer's approval and
passing checks are required, and force pushes are refused. The deploy publishes only
`main`, and verifies the published files against it.

**The baseline is kept current automatically.** The repository at `main` is the baseline
configuration; the validator and self-test run on every change and weekly, so the baseline cannot
drift without a failing run. Every previous version is kept in git, so rollback is a revert and a
deploy.

**This plan is protected** the same way: it is a tracked file, changed only through a merged pull
request.

**Devices taken somewhere riskier.** When the maintainer's computer travels, it
keeps FileVault on, a screen lock of at most 15 minutes and no saved passwords outside the password
manager. When it comes back, it is updated and checked before Foundation work resumes.
