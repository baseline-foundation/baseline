# Change control — the Baseline Foundation's system

Approved 2026-12-30 by the Maintainer · Reviewed every 12 months (BL-CM-02)

**Who approves.** The maintainer, who also holds the security and privacy roles, is the change control
body. Nothing reaches `main` without the maintainer's approval and merge.

**For every change, in order:**

1. **Its effect is written down first.** The pull request says what the change does to security and to
   personal information, which controls it touches, and what to look at closely. "None" is an answer,
   and is written.
2. **It is tested.** The self-test and the validator, and the code analysis, must pass on the pull
   request.
3. **It is approved.** The maintainer reads the change and approves it on GitHub, from an account that
   did not write it. A new commit cancels the approval.
4. **It is tested again and published.** The deploy runs the self-test and the validator again from
   `main`, publishes, and compares every published file with the repository.
5. **The controls it touched are checked.** The Foundation's own record is regenerated with each
   release and compared with the last one, so a control that got worse is named. The daily live site
   check follows.

**In an emergency** the same steps apply. If a check is itself broken, the maintainer may lift the
rule for as long as the fix takes, and records it as a security event.

**Kept as proof:** the pull request with its approval and checks, the deploy's run, the changelog and
the record committed with each release.

## Who can change the system

Reviewed 2026-12-30, because the build agent's account was added.

| Account or connection | Whose | What it can do | Decision |
|---|---|---|---|
| The maintainer's GitHub account | the maintainer | everything: owner of the organization, the only account that may merge to `main` | keep |
| `ao-build-agent` on GitHub | the maintainer; the build agent works from it | write: push branches and open pull requests. No administrative rights, and cannot merge to `main`. It is also used for the maintainer's other projects | added |
| The Claude GitHub App | the maintainer installed it; the build agent connects through it | acts for the account that signed in, so today for `ao-build-agent`, and no further than that account can | keep |
| The deploy's FTP account | the deploy workflow | write to the site's folder only | keep |
| The hosting account | the maintainer | everything at the host, including the site's files | keep |

There are no deploy keys and no other outside collaborator: checked by the maintainer in the
repository's settings on 2026-12-30.
