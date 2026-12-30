# Access, identity and system integrity — the Baseline Foundation's system

Approved 2026-12-30 by the Maintainer · Reviewed every 12 months (policy for the AC, IA and SI families)

## Accounts and access (AC)

- **Accounts:** one per person; no shared accounts. Today: the maintainer; `ao-build-agent`,
  which the build agent works from, through the Claude GitHub App; and the folder-limited deploy account.
- **Least privilege:** owner rights only where needed; the agents push branches and GitHub refuses their merges to `main`;
  the deploy account reaches only the site's folder.
- **Before access is given,** the maintainer approves it, and the approval is recorded in the access review.
- **When someone leaves, or no longer needs access,** it is removed the same day: accounts and
  credentials are revoked, anything of the Foundation's is returned, and they are reminded in writing
  of what they must still keep confidential. The same applies to an agent's account.
- **Reviews:** access is reviewed yearly and whenever someone joins or leaves, and recorded.
- **Sessions:** devices lock within 15 minutes; administrative sign-ins are the providers'.

## Identity (IA)

- **Before an account is given:** the person's identity is checked against a government ID over a
  video call, two references are checked, and their email address is confirmed by a code sent to it separately (out of band). Their
  status (maintainer, contributor, contractor) is recorded in the access review. The founder's own
  identity was established when the organization was created, by the maintainer creating it.
- **Account management is automated** where the providers allow: GitHub invitations expire after
  seven days, GitHub logs every account and permission change, and there are no temporary or
  emergency accounts. An account in the system not used for 90 days is reviewed and removed, and an account that poses
  significant risk is disabled at once.
- **Signing out:** people sign out of the hosting panel when they finish with it, and lock the computer
  whenever they leave it.
- **Sign-in:** two-factor sign-in on every account that can change the system,
  required by GitHub for everyone in the organization; passwords in a password manager, never shared.

## System integrity (SI)

- **Flaws** are fixed by severity: a false pass at once; a critical or high one within 30 days; others within 90 days.
- **Malicious code:** the providers' protection on their servers; the maintainer's devices as the
  device rules say; dependencies pinned and reviewed.
- **Monitoring:** the scheduled checks (the live site check, the heartbeat watch and the self-validation)
  open issues when they fail; Dependabot proposes dependency updates as pull requests.
- **Integrity:** the deploy verifies the published files against the repository, and the live site
  check repeats that daily.
