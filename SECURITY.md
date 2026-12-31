# Reporting a security issue

Baseline is a project about evidence, so a vulnerability report here is held to the same
standard as anything else: it gets an owner, a date and a written outcome.

## What to report

- A defect in the reference validator or the check scripts — particularly anything that
  could cause a check to report **pass** when it should not. A false pass is the most
  serious class of bug this project can have.
- A way to make a Baseline artifact, Registry entry or OSCAL document assert something
  the evidence does not support.
- A vulnerability in the published site.

## What is not a vulnerability here

- A check that fails to detect a weakness in an assessed system is a coverage gap, not a
  vulnerability in Baseline. Open a normal issue — those are welcome and useful.
- A disagreement with a crosswalk mapping. Also welcome, also a normal issue.

## How

Email `security@thebaselinefoundation.org`, or open a private security advisory through
GitHub's "Report a vulnerability" on this repository. Please include what you did, what
happened, and what you expected.

We will acknowledge within five working days and tell you what we intend to do. If the
issue is a false pass, we will say so publicly in the changelog when it is fixed, naming
which check and which versions were affected — an adopter who relied on that check needs
to know their artifact overstated their position.

## How security events are recorded and closed

Every security event is recorded in the register at
[`evidence/security-events.json`](evidence/security-events.json), which is public and
checked on every run (BL-IR-02). That includes a report made through this page, an issue
opened by one of the scheduled checks, something found in review, and anything the AI agent
that works on this repository causes.

- **Recorded** when it is found, with when it was detected, what happened and its cause.
- **Assessed within 72 hours** by the maintainer: how serious it is, whether it is an
  incident, and why.
- **Closed only with evidence:** what was done, the commit, run or record that shows it,
  and a sentence saying what that evidence shows. An open event carries a due date.
- **Decided by a human.** The AI agent may draft an entry, including for an event it
  caused, but never assesses or closes one ([Protocol §3.9](spec/baseline-protocol-v0.1.md),
  [AI-USE.md](AI-USE.md) §3). The Foundation has one accountable person, so no closure is
  independent of the work, and each one says so.

Details that could harm someone are not published in the register while the event is open.
It records that an event exists and when it was assessed, and the full entry is added when
it is closed.

The records an event is investigated from stay where they are made: GitHub Actions run logs
for the self-test, deploy, live site check and heartbeat watch (kept for the repository's
log retention period; GitHub's default is 90 days), the issues those checks open, and the
pull request and commit history. A closure cites them by link. Anything needed beyond the
log retention period is copied into the repository before it lapses.

## Scope note

The validator executes check scripts with the assessed repository as the working
directory. Scripts shipped here are intended to be safe to run against untrusted code —
they read, they do not write, and Python is invoked in isolated mode so a module planted
in the assessed repository cannot be imported. If you find a way around that, it is
exactly the kind of report this page is for.

## Who is told about an incident, and how fast

Inside the Foundation, anyone who suspects an incident reports it to the maintainer at once, by a
private security advisory or `security@`, and it is recorded in the register (above). The scheduled
checks report by themselves: the hourly page check, the live site check, the host file check, the
heartbeat watch and the self-validation each open an issue when they fail. What is then done is in
`evidence/incident-plan.md`.

Outside the Foundation:

| Who | When | By whom |
|---|---|---|
| Visitors who may have been harmed by something published in our place (a false link or download, say) | within 24 hours of finding it, before every answer is known: what happened, that we are looking into it, and that we will post what we learn | the maintainer, by a notice on the site and on GitHub |
| People whose personal information was exposed (a reporter's contact details, say) | as soon as possible, aiming for 7 days and never later than the breach notification laws of the states where the affected people live allow | the maintainer, by email |
| The provider whose product or service is involved (GitHub, the hosting provider, the registrar, Anthropic) | within 72 hours, through its security contact | the maintainer |
| Adopters, when a result they rely on was affected | when it is fixed, by a public advisory and the CHANGELOG, as "What to report" says | the maintainer |
| Law enforcement | when a crime is suspected | the maintainer |

Current contacts are each provider's published security page, kept with the hosting notes; reporters'
contacts are in their advisory or email. **Help with handling** an incident comes from GitHub
Security (for the repository), the hosting provider's support (for the site) and Anthropic's
security contact (for the agents); the maintainer handles it. Security advisories published on
GitHub give users the incident information and how to get support.

## Who may have access, and what is expected of them

- **Roles and their risk.** The maintainer role is designated high risk: it can merge to
  `main`, publish the site and change the record. Today it is held by one person, the
  Foundation's founder.
- **Screening.** Anyone given access later (a second maintainer, a contractor or someone
  doing maintenance) has their identity verified and two references checked before access
  is granted, recorded with the date in the access review.
- **Who may do maintenance.** Only the maintainer, and the AI agents listed in
  [`ai-inventory.json`](ai-inventory.json) under [AI-USE.md](AI-USE.md). Anyone else
  works only while the maintainer supervises, and gets no standing access.
- **Duties.** Anyone with access agrees to this page and to AI-USE.md before access is
  granted. That is a condition of merge rights.
- **Breaches.** A breach of these policies means access is removed at once, the event is
  recorded and assessed as above, and access is restored only by the maintainer's decision,
  recorded with the reason.
