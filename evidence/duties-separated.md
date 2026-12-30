# Who builds and who approves — the Baseline Foundation's system

Approved 2026-12-30 by the Maintainer · Reviewed every 12 months, and when anyone joins or leaves (BL-AC-04)

The Foundation has one person, the maintainer, and one AI agent that does most of the building. Where
two duties conflict, they are split between the agent's account and the maintainer's. Where they
cannot be split, this says so and names what makes up for it.

## Split, and enforced

| Duty | Who | The other half | Who | What enforces it |
|---|---|---|---|---|
| Writing a change | the build agent, from its own GitHub account | Approving it and merging it to `main` | the maintainer, from the maintainer's own account | GitHub: a change needs an approval from an account that did not write it, and only the maintainer's account may push or merge to `main`, administrators included |
| Drafting a change | the build agent | Publishing it | the deploy workflow, from `main` only | the deploy password is in an environment only `main` can use |
| Drafting an answer about a control | the build agent | Giving the answer | the maintainer | AI-USE.md; the validator refuses an answer marked as not a person's |
| Asking for access | anyone | Granting it | the maintainer | GitHub: the build account has no administrative rights |

Tested on 2026-12-30: with every check passed, the build account's attempt to merge was refused by
GitHub (`evidence/merge-refusal-test-2026-12-30.md`).

## Not split, and what makes up for it

| Conflict | Why it remains | What makes up for it |
|---|---|---|
| The maintainer could still get a change through alone | the maintainer owns both accounts and can change GitHub's settings | in practice changes are written by the agent; every change passes the self-test and code analysis first; the whole history is public, so anyone can see and question it |
| One person can sign in to both accounts | The maintainer owns both | each account has its own two-factor sign-in, which GitHub requires, so a stolen password alone opens neither |
| The maintainer runs the system and reads its logs | one person | the daily checks open public issues when they fail, and GitHub's own audit log cannot be edited by its users |
| The maintainer grants access and reviews it | one person | GitHub records every change to access; each review is written down |
| The build agent's work is reviewed by another agent from the same supplier | no second person | the maintainer decides; the reviewing agent did not write the work |

A second maintainer would close the first three. Until then they are accepted, and named here.
