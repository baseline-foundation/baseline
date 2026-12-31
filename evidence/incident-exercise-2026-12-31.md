# Practice incident, December 31, 2026

Approved 2026-12-31 by the Maintainer (BL-IR-01)

**What it was.** A practice in conversation, for BL-IR-01. Nothing real happened, and nothing was changed.

**Who took part.** The maintainer, who made every decision. An AI agent wrote the scenario, asked the questions and drafted this record. In a real incident the maintainer would work through it with an AI agent, which would recommend what to do and in what order, using this record and the plan. The maintainer would still decide each step.

**When.** December 31, 2026, 6:40 to 6:59 AM Central.

**Plans used.** The incident plan, and through it the steps for publishing and restoring the site and for telling people.

## The scenario

The daily site check reports that the home page differs from the repository. The link to Baseline's code now leads to a copy of our GitHub page that offers a download we did not make. Someone used the login that publishes the site, from an unknown address. The link was up for about 31 hours, and about 40 people opened the page.

## Timeline and decisions

| Time in the scenario | What was known | What the maintainer decided |
|---|---|---|
| Friday, 2:40 AM | Nobody knew yet | |
| Saturday, 9:10 AM | The daily check opened an issue | It is an incident, because a public page points somewhere we don't recognize. First rule out a normal explanation, then review the logs |
| Saturday, before any fix | One page changed; nothing was merged | Save everything first: the changed page, a copy of the site, and any logs that are kept only a short time. Change every password that could have been the way in |
| Saturday, 10:00 AM | The publishing login was used by someone else, and still works | Remove the bad link at once, or put up a notice until the right link is back. Remove the login's access. Find out separately how it was misused |
| After the fix | | Check the logs for any other change, and compare the whole site with earlier releases |
| Within 24 hours | | Tell everyone we can reach what happened, that we are investigating, and that we will post what we learn |

## What worked

- It was called an incident straight away.
- Evidence was saved before anything was fixed.
- Visitors were protected first, with a stopgap ready.
- People would be told within 24 hours, before every answer was known.

## What did not

1. **The first answers were about the wrong system.** The maintainer runs more than one, and began with the logs of another. The plan does not say where this one runs or where its logs are.
2. **The order was not clear.** While a stolen login works, a fixed page can be changed back. The AI agent pointed this out during the exercise, and the maintainer agreed: close the login first, or at the same moment, and then fix the page.
3. **A change could stay up for a day.** The site is checked once a day.
4. **The daily check has two blind spots.** It cannot see a file someone added, and it cannot read the web server's settings file.
5. **The plan does not cover visitors** who may have followed a harmful link.
6. **We don't know** whether the hosting provider can warn us of an unknown login, or how long it keeps its logs.

## What changes

The maintainer is responsible for each one.

| # | Change | By |
|---|---|---|
| 1 | The incident plan starts with: which system is this, where does it run, where are its logs, and which logins can change it | January 15, 2027 |
| 2 | The plan says to close a misused login first, then fix the page. It also says how an AI agent helps: it recommends the next step and its order, and the maintainer decides. The plan must work without one too, in case the agent is unavailable or its account is the one misused | January 15, 2027 |
| 3 | SECURITY.md says visitors who may have been harmed are told within 24 hours, by a notice on the site and on GitHub | January 15, 2027 |
| 4 | A second, smaller check compares the main pages every hour and opens an issue if one changes. The full check stays daily | January 15, 2027 |
| 5 | Find a safe way for the checks to see added files and the settings file. Until then, the plan says to compare both by hand | January 31, 2027 |
| 6 | Ask the hosting provider about login warnings and how long logs are kept, and review what the publishing login can reach | January 31, 2027 |

## Since then

Added when release 0.38.0 was built, the same day. Changes 1 to 5 are in that release: the plan, SECURITY.md, the hourly
page check (`hourly-pages.yml`) and the host file check (`host-files.yml`). The two new checks had not yet run on the live
site when this was written. Change 6 is open.
