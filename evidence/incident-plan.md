# Incident response plan — the Baseline Foundation's system

Approved 2026-12-31 by the Maintainer, and changed the same day after the first practice · Reviewed every 12 months, and after every incident or exercise (BL-IR-01)

SECURITY.md says how to report something and who is told. This page says what is done.

## First: which system is this?

The maintainer runs more than one system, so say which one it is before anything else. This plan is for the Baseline
Foundation's website and repository. It does not run on a cloud account of its own. It runs in these places:

| Part | Where it is | Who or what can change it | Where its records are |
|---|---|---|---|
| The website's files | a shared hosting account | the deploy's login (FTPS), and the hosting panel | the host's access logs, in the hosting panel; ask the host's support for the login records |
| The code, and `main` | GitHub | the maintainer; the build agent on branches only | GitHub's history, audit log and run logs (90 days) |
| The domain and its DNS | the registrar | the registrar's account, which also opens the hosting panel | the registrar's account page |
| Mail to the security mailbox | the hosting account | the hosting panel | the host |

How long the host keeps its records, and whether it can warn of an unknown login, is being asked by 2027-01-31. Until
then, save them the same day.

## Who

The maintainer leads, decides and tells people. The build agent looks things up, recommends
what to do next and in what order, gathers records and drafts. It never decides, closes an event or writes to anyone
outside. This plan must work without it too: it may be unavailable, or its account may be the one misused. In that case,
remove its access first.

## When it is an incident

An **event** is anything odd. It is an **incident** when one of these is true, or likely:

- someone else changed what is published, or `main`;
- an account, a secret or the domain was used by someone else;
- private information was exposed in a way that could harm someone;
- a released check passed something it should have failed.

## How we find out

| Sign | Where it comes from |
|---|---|
| A main page differs from what we published | the hourly page check opens an issue |
| Any published file differs | the daily site check opens an issue |
| A file was added on the host, or `.htaccess` changed | the daily host file check opens an issue |
| An account nobody approved, or a change to `main` that was not an approved merge | the daily account watch opens an issue |
| A weakness being used in attacks, in something we use | the weekly advisory watch opens an issue |
| A secret in the code | GitHub's secret scanning, and the check before each publish |
| A report from outside | a private advisory, or the security mailbox |
| Baseline's own check of itself fails | the weekly self-validation opens an issue |

An unexpected change to software or published files is always treated as a possible incident.

## What we do

1. **Write it down** in the event register: when, what, how we know. Start a list of what is done, with times.
2. **Close the way in first,** or at the same moment as you fix what visitors see. While a stolen login works, a fixed page
   can be changed back. Save a copy of what is there before you change it, but do not leave visitors at risk while you
   collect the rest. Pick what fits:
   - an account: sign it out everywhere, change its password, remove its access;
   - the deploy's login: change it, then run the deploy again;
   - the site: publish the last good release again. If that takes too long, put up a short notice in place of what is wrong;
   - `main`: stop merging, and find the last commit that was approved;
   - a wrong check: say so on the release, and tell people not to rely on it.
3. **Keep the evidence.** Save the logs and screenshots before anything is cleaned up. GitHub's run logs last 90 days.
4. **Remove the cause,** and look for the same thing elsewhere.
5. **Recover** with the steps in the contingency plan and DEPLOY.md. Publishing again puts our files back, but does not remove
   a file someone added: delete those in the hosting panel. Then run the live site check and the host file check by
   hand. Together they show that every file is ours, that nothing was added, and that `.htaccess` is ours. Two things they
   leave to a person: a file the hosting panel makes, such as `error_log`, is named and must be read; and a file whose name
   holds a control character may be missing from every list, so look through the panel's file manager too. Look for new
   accounts and logins as well.
6. **Tell people,** as SECURITY.md says. Visitors who may have been harmed are told within 24 hours, before every answer is
   known: what happened, that we are looking into it, and that we will post what we learn.
7. **Learn from it.** Within two weeks, write what happened, what worked, what did not and what changes, with a date.
   Change this plan, the risk assessment or a control in the same release.

## Practicing

Once a year, together with the contingency plan, the backup and the deploy steps, because an incident uses all of them.
The record says who took part, the timeline, what was learned and what was changed.

**A lesson that changed something:** on 2026-12-28 the first rehearsal of the backup site failed, because hidden files
were left out. The next release packed them, and the second run passed (`evidence/fallback-rehearsal-2026-12-28.md`).

**The first practice** was on 2026-12-31 (`evidence/incident-exercise-2026-12-31.md`). It added this plan's first section,
the order in step 2, the help of an AI agent, the 24 hours in step 6, the hourly page check and the host file check.
