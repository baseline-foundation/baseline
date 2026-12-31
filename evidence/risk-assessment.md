# Risk assessment — the Baseline Foundation's system

Approved 2026-12-31 by the Maintainer · Assessed 2026-12-30 · Repeated each December, and when a component, a supplier or the kind of information changes (BL-RA-02)

AI has its own assessment (`evidence/ai-impact-assessment.md`). This one covers the rest of the system.

## What we are protecting, in order

1. **What Baseline says is true.** People rely on a pass meaning a pass.
2. **What people download is what we wrote.**
3. **What someone tells us in private stays private** until it is fixed.
4. **The site and repository are there** when they are needed. A day without them does little harm.

## The information, and how sensitive it is

| Class | What | Where |
|---|---|---|
| Public | the specification, catalog, tools, site and the Foundation's own record | the public repository and the site |
| Confidential | vulnerability reports, until fixed, and the reporter's contact details | private GitHub advisories, or the security mailbox |
| Confidential | evidence held privately, and who gave each answer | the maintainer's private project notes |
| Restricted | the deploy's login and the repository's other secrets | GitHub's `production` environment |

**The system is categorized low**, for all three: a loss of confidentiality, integrity or availability would have a
limited effect. Integrity is the highest of the three. A wrong or tampered tool could mislead people about their own
security, but they can read the code, and each release is checked against the repository every day. This rates the harm to
people and organizations, today, with few of them using Baseline. The table of risks below rates the effect on Baseline's
own purpose, which is why a false pass is "high" there. The category is looked at again when more organizations rely on it.

**What we have promised to keep private** is one thing: a vulnerability report, and who sent it. It is known by how it
arrives: a private advisory or the security mailbox. On GitHub, only the reporter and the maintainer can open it. The
mailbox is the maintainer's, and its host could reach it. How long
each is kept is in `evidence/retention-schedule.md`, and only the maintainer could delete either; neither is deleted before then.

## What the system cannot do without

| Component | If it failed or was tampered with | How critical |
|---|---|---|
| The checks and the validator | wrong results, for everyone who runs them | highest |
| `main`, and who may change it | anything could be published as ours | highest |
| The deploy and its login | the site could show something we did not write | high |
| The domain and its DNS | visitors could be sent to another site | high |
| GitHub | no changes or downloads until it is back | moderate |
| The hosting account | the site is down or changed until it is restored | moderate |

This list is checked at each release that adds or removes a component, and at the yearly review. The AI agents that
write the code must do the same (CONTRIBUTING.md): a pull request that touches a highest or high component names it and
says what would happen if the change were wrong. That is the depth used: one sentence for each component, not a formal
method.

## The risks

Likelihood and effect are the maintainer's judgment: low, medium or high. Every risk is owned by the maintainer.

| # | Risk | Likelihood | Effect | What we do | What is left |
|---|---|---|---|---|---|
| 1 | A check passes when it should not | medium | high | each check is tested against broken examples; a separate reviewer looks for false passes; a found one is announced | low to medium: accepted, and the reason for the planned outside review |
| 2 | Someone takes over an account that can change the system | low | high | two-factor sign-in for everyone; the build account cannot merge; a daily watch of who changed what | low: accepted |
| 3 | A tool or package we install is tampered with | low | high | every action, and every package from PyPI, is pinned by hash; a job that holds the deploy's login installs only `lftp`, from Ubuntu's signed archive | low: accepted |
| 4 | The hosting account is broken into through another site on it | low | medium | the site is compared with the repository every day; it can be restored in a day | medium: accepted. The hosting account is outside the boundary |
| 5 | The domain is lost or pointed elsewhere | low | high | two-factor sign-in at the registrar; the daily check notices | low: accepted |
| 6 | The one maintainer cannot act | medium | high | the repository holds what is needed to run it; a private guide says how to take over; the site needs no daily work. Nobody else can sign in yet | medium: accepted until there is a second maintainer |
| 7 | One person does something wrong, by mistake or on purpose | low | high | changes are written and approved from different accounts; the history is public, and GitHub refuses to rewrite it while its rule is on | medium: accepted until there is a second maintainer |
| 8 | Something private is written into the public repository or site | medium: it has happened (EV-2026-001; EV-2026-002 is still open) | medium | reports stay in private advisories; a check looks for private words before the site is published, though the repository is public as soon as a change is merged | medium: accepted while the open event is closed, by 2027-01-31 |
| 9 | Someone claims a Baseline result they did not earn (fraud) | medium | medium | records carry the fingerprints of what was checked; the Registry says a listing is not an endorsement | medium: accepted |
| 10 | A supplier changes its terms, fails or closes | low | medium | the whole history is in every copy; a second place to serve the site has been rehearsed | low: accepted |

## Where findings go

A failed check, a review finding or an event is recorded in the Foundation's record or the event register, with a
severity and a due date (`evidence/access-policy.md`). If it shows a new risk, or that one here is rated wrong, this
page changes in the same release.

**Changes this year that affected risk:** the build agent got its own account (2, 7); the validator's own packages were
pinned (3); the backup site was rehearsed (10).

## How this relates to the controls

Baseline's 84 controls are the starting set. The scope file says which do not apply, and why. The controls that treat
the risks above are: 1, BL-CA-01, BL-CA-02 and BL-CM-02; 2, BL-IA-01, BL-AC-01 and BL-AC-02; 3, BL-SR-02 and BL-SI-03;
4 and 5, BL-CP-01, BL-SC-06 and BL-SI-03; 6, BL-CP-02; 7, BL-AC-04; 8, BL-AC-08 and BL-PT-01; 9, BL-CA-02; 10, BL-CP-03.
