# Security architecture and development life cycle — the Baseline Foundation's system

Approved 2026-12-31 by the Maintainer · Reviewed when the system changes substantially, and yearly (BL-SA-02)

## What the system protects

- **Integrity** of what it publishes: the specification, catalog, checks, tooling and the site. A
  wrong result published as right is the worst outcome (SECURITY.md).
- **Confidentiality** of the little that is private: vulnerability reports and reporters' contact
  details, and the deploy credential.
- **Availability** of the site, within the contingency plan's 24 hours.

## Trust boundaries

| Boundary | What crosses it | Protection |
|---|---|---|
| Contributor or agent → repository | proposed changes | only through branches and pull requests; the maintainer merges; branch protection on `main` |
| Repository → CI | code to run | workflows pinned by commit hash; read-only tokens except where a job needs more |
| CI → host | the built site | the publish job and the daily host file check hold the FTPS credential, in a protected environment only `main` can use; the first verifies what it published, and the second only reads |
| Visitor → site | requests | static files only; HTTPS; a Content Security Policy; no forms that write |
| Maintainer's sign-ins → GitHub, host, registrar | administration | the providers' own sign-in; no credential is given to an agent (AI-USE.md) |

It depends on GitHub, the hosting provider, the registrar and Anthropic (`evidence/supply-chain-plan.md`).

## Which code may run in a browser or a document (BL-SC-04)

- **On the site:** only the site's own scripts and styles, each named by its hash in the Content Security Policy
  (`tools/csp.py` writes it, and a daily check confirms it is sent). Styles set on a single element are allowed, because the
  charts need them; they cannot run code. No plug-ins, and nothing from another site.
- **In what we publish and use for this work:** no Office files with macros, and no browser plug-ins.
- **On the maintainer's computer:** the device rules.

## Principles applied

Least privilege (read-only tokens, a folder-limited deploy account, agents on branches only); fail
closed (a check that cannot look is inconclusive, never a pass); no inference at runtime (nothing in
the boundary calls a model); minimal dependencies (the toolkit is Python's standard library and POSIX shell; CI also installs analysers and an OSCAL validator, all pinned by hash);
every claim traceable to evidence a person checked; defence in depth (self-test, independent review,
deploy verification and the daily live check each catch what another misses).

## Life cycle

| Stage | Security in it |
|---|---|
| Requirements | each change states the control or defect it serves; a false pass is treated as the most serious defect |
| Design | changes that touch a boundary above are checked against it; this document is updated |
| Build | on a branch; secrets are never written to files; the code analysers run on every change |
| Test | the self-test, including mutations that prove each gate catches what it should |
| Review | an independent agent that did not write the change looks for what is false in it; findings are fixed |
| Release | the maintainer merges; the deploy verifies the published files; the release is tagged |

The maintainer holds the security role at every stage. Every change that alters the system is a
pull request, so its security consideration is recorded there and in the CHANGELOG.
