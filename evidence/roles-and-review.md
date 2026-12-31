# Security roles and management review — the Baseline Foundation's system

Approved 2026-12-31 by the Maintainer · Reviewed every 12 months, and when anyone joins or leaves (BL-GV-01)

## Who is responsible

Names are held in the Foundation's private record, and given to an assessor on request.

| Role | Held by | May decide | Answers to |
|---|---|---|---|
| Owner, accountable for the system | the maintainer | everything about the system, including accepting a risk | nobody: the Foundation is one person |
| Security | the maintainer | settings, access, fixing and closing events | the owner |
| Incident response and continuity | the maintainer | when to act, and whom to tell | the owner |
| Privacy | the maintainer | how reporters' details are used and deleted | the owner |
| Building and drafting | the build agent (AI) | nothing: it proposes | the maintainer |
| Checking a change it did not write | the review agent (AI) | nothing: it reports | the maintainer |

The maintainer accepted these roles on the date this page is approved. AI-USE.md binds the agents.

**There is no independent oversight.** The Foundation has no board. What makes up for it: every change and result is
public, GitHub enforces who approves, and an outside review is planned.

## What security needs, and has

| Need | How it is met |
|---|---|
| Time | the maintainer's own, with the daily, weekly and monthly checks doing the watching |
| Money | the domain, the hosting and the AI subscription; GitHub is free for public repositories |
| Tools | the self-test, the code analyzers, Dependabot and the scheduled checks |

## Security objectives

1. No check passes when it should not.
2. What is published is what was approved.
3. A critical or high weakness is fixed within 30 days, and any other within 90.
4. A private report is answered within five working days.

They are told to people through this page, SECURITY.md and CONTRIBUTING.md. Anyone given access reads them first.

## Audits and tests that touch the live system

- Baseline's own checks read the repository and change nothing.
- The site and certificate checks only read public pages: the main ones every hour, all of them once a day.
- The host file check signs in to the hosting account once a day with the deploy's login. It lists the site's files, reads
  `.htaccess`, and changes nothing. The owner approved it on 2026-12-31.
- Anything more, such as a penetration test, needs the owner's written agreement first: what, when, by whom, how it
  stops, and read-only access where that is enough. The hosting provider's rules apply too. None has been done.

## Management review, 2026-12-31

**By** the maintainer, as owner, from a draft prepared the day before. **Using** the Foundation's record for release 0.36.0, its open findings, the event
register, the independent AI reviews of 0.35.0 and 0.36.0, and the pull requests of the last month.

**What it showed**

- 36 of 74 controls pass and 244 of 551 requirements are met, up from 6 and 18 on 2026-12-27.
- Every open finding has a due date. None is overdue. The first are due 2027-01-25.
- No incident. One event is still open, due 2027-01-31 (EV-2026-002). The reviews found answers that claimed too much, which were corrected before release.
- The largest gaps: one person, nobody independent, logs that nobody regularly reads, and no practiced incident at the time of
  this review. The first one was held later the same day (`evidence/incident-exercise-2026-12-31.md`).

**Decisions**

1. Keep closing gaps in groups of five, and never by claiming more than is true.
2. Practice an incident now, and once a year.
3. Move the Foundation's work to a computer the maintainer owns by 2027-06-30.
4. Look for a second maintainer and an outside reviewer before 1.0.
5. People who run the system follow the security policies. Breaking them means losing access, as SECURITY.md says.

**Next review:** by 2027-12-31.
