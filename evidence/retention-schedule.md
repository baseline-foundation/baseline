# Records retention and deletion — the Baseline Foundation's system

Approved 2026-12-31 by the Maintainer · Reviewed every 12 months (BL-MP-01)

| Record | Kept for | Why | Protected by |
|---|---|---|---|
| The repository and its history (specification, catalog, tooling, statements) | permanently | it is the Foundation's record, and published versions are cited by adopters | git history on GitHub and in every clone; branch protection on `main` |
| Attestations, the security event register, assessment records | permanently, in git | evidence for every published result | as above; superseded attestations are kept, not deleted |
| Published site and releases | permanently | adopters cite specific releases | GitHub Releases; the off-GitHub backup |
| Vulnerability reports | private until the fix is published; then the advisory is published and kept | people who relied on the affected version need it | private GitHub advisories or the mailbox until then |
| Vulnerability reporters' contact details | until one year after their report is closed | needed only to handle the report | private GitHub advisories or the mailbox; never committed |
| The website's access logs, which hold visitors' addresses | one year | to look back after an incident, and to count visits | in the hosting account, readable only with its sign-in; the host deletes them after a year |
| Daily visit counts | permanently | they name nobody | in the hosting account |
| Provider logs (GitHub audit log, Actions logs, the host's other logs) | as long as each provider keeps them | the providers set them | held read-only by the providers |

## Deletion

- A reporter's contact details are deleted one year after the report is closed: the advisory's
  private details and the email are removed, and the deletion is recorded in the security event
  register with its date.
- Information at the providers (GitHub, the host) is deleted through their own deletion, and
  their media are sanitized under their own certified practice, which the Foundation relies on.
- The maintainer's own devices are wiped (a full erase of an encrypted disk) before disposal, sale
  or reuse, and the wipe is recorded in the register. The Mac belongs to the maintainer's employer:
  the Foundation's files are removed from it before it goes back or changes hands, and that is
  recorded too.
