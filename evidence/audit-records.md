# Audit records — the Baseline Foundation's system

Approved 2026-12-28 by the Maintainer · Reviewed every 12 months (BL-AU-01)

| Component | What it records | Content of each record | Who can change what it logs |
|---|---|---|---|
| GitHub organization and repository | the audit log: membership, permission and settings changes, app installs, secrets, branch protection, sign-ins | the actor, the action, the time, and the IP address where GitHub records it | GitHub fixes the events it logs; no one at the Foundation can change them |
| GitHub Actions | every run of every workflow: self-test, validation, code analysis, deploy, live site check | the trigger, the commit, the actor, each step's output and result, times | the workflow files, changed only by a merged pull request |
| git history | every change to the system | the author, the committer, the time and the change | no one: history on `main` cannot be rewritten (force pushes are refused) |
| The hosting provider | web access logs and cPanel's own logs | the client address, time, request and result; for cPanel, the session | the provider fixes what they record; the maintainer sets how long the web access logs are kept (one year) |
| The security event register | every security event | what happened, when it was found and by whom, its assessment and closure with evidence | changed only by a merged pull request |

**Additional content the Foundation requires:** the person or named agent behind every privileged
action. The Foundation has no shared accounts: every account belongs to one person, and the agents
act through their own identities (`ao-build-agent` on GitHub for the build agent, and the deploy job), so every record names who
acted.
