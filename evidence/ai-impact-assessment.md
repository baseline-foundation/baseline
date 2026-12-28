# AI impact and risk assessment — the Baseline Foundation's AI systems

Approved 2026-12-28 by the Maintainer · Assessed 2026-12-28 · Repeated when an AI system changes substantially, and yearly (BL-AI-12)

Covers the two AI systems in `ai-inventory.json`: the development agent and the review agent.

## Purpose, value and context

The agents draft and check the Foundation's specification, catalog, tooling and site. Their value is
speed: one maintainer can build and keep current a standard that maps seven frameworks. The context is
a public security standard that others rely on, built in the open, with every change reviewed.
The people involved in this assessment: the maintainer, who holds the security, development and
governance roles; the Foundation has no one else.

## Requirements it must meet

AI-USE.md 1.3, the providers' terms (`evidence/ai-suppliers.md`), and the Foundation's own standard.

## Benefits, and the cost of errors

| If an agent gets it wrong | Who is affected | How bad |
|---|---|---|
| A false mapping between a control and a requirement | adopters and auditors reading the crosswalk | moderate: mappings are labelled as unreviewed proposals |
| A check that passes when it should not (a false pass) | adopters who rely on the result | the most serious: the project treats it as its worst defect class |
| A false statement in the Foundation's own record | relying parties | moderate: every statement is adopted by the maintainer first |
| Private material sent to the provider | the maintainer, reporters | low: the agents see public material and shared drafts only |

Limits of intended use: the agents never decide a control result, merge, hold credentials or close
a security event (AI-USE.md section 3).

**Affected people and how they are engaged:** adopters and auditors. They are engaged through the
public repository, issues and private security advisories, and told of every fix that affects a
result through the CHANGELOG. That engagement continues while the agents are in use.

## Decision

The maintainer, as the Foundation's leadership, decided to use both agents, given the risks below.

## Risk register

Ranked against the tolerance in AI-USE.md section 7.

| Rank | Risk | Treatment | Residual risk, accepted by the maintainer |
|---|---|---|---|
| 1 | A false pass in a check | mutation tests in the self-test prove each check fails when it should; an independent review agent; public disclosure of any false pass found | low |
| 2 | A false or overstated statement | the maintainer adopts every statement; reviews look for overclaiming | low |
| 3 | A false mapping | mappings labelled `seed` and `review_required` until expert review | moderate, disclosed |
| 4 | The review agent misses what the development agent got wrong (they share a model) | the self-test and the maintainer's own reading as further layers; an external reviewer is the plan (BL-CA-02) | moderate, disclosed |
| 5 | Private material reaches the provider | public-only inputs; no credentials; training setting off | low |

Responses ready for the highest: a false pass found is recorded as a security event, fixed, and
disclosed in the CHANGELOG with the versions affected. Risks the agents find are recorded the same way,
in reviews and in the event register.

## Oversight

| Role | Who | What they do |
|---|---|---|
| Reviews outputs and merges | the maintainer | reads every change and the review findings before merging |
| Checks outputs | the review agent | looks for what is false in a change it did not write |
| Can override or stop | the maintainer | can reject any change, and stop either agent at any time by ending its session or removing its access |

The maintainer is proficient for the role: a systems security manager by profession. Decisions are
taken by one person, so the range of backgrounds is limited; the planned external review is the
counterweight. Raising problems is encouraged: reviews look for faults, and every one found is fixed
in the open.
