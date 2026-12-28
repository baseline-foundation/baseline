# Authorization to operate — the Baseline Foundation's system

**Authorizing official:** the Maintainer (name held in the Foundation's signatory record, disclosed on request)
**Authorized:** (not yet signed) · **Renew by:** one year after signing, or sooner when the risk changes (BL-CA-03)

## The system

The specification, catalog, reference tooling and the static site at thebaselinefoundation.org, as
`baseline-scope.json` bounds them. Its security plan is that file; its current assessment is the
record at `registry/blr-baseline-foundation/artifact.json`.

## Controls inherited from others, and accepted

| From | What the Foundation relies on it for |
|---|---|
| GitHub | the repository's storage, encryption at rest, availability and backups; Actions runners; sign-in, audit log and branch protection |
| The hosting provider | the servers, their physical security, operating system patching, network protection, the site's disk and the host's backups, mail |
| The registrar | domain registration and DNS |
| Anthropic | the isolated workspace the AI agents run in |

I accept the use of these controls as their providers describe them. I have not assessed them
myself, and the Foundation's record says so where it relies on them.

## The risk accepted

The system holds public material only, apart from private vulnerability reports. Its open findings
and exceptions are in the record, each with its plan and due date. The largest are two-factor
sign-in (F-001), the security settings record, and a second maintainer for review. With those open,
I accept the residual risk of operating the system as it is: a static site and a public repository,
where the worst outcome is a false or defaced publication, which the daily live site check would
detect within a day.

## When this is renewed early

When the boundary changes, when an open finding becomes an incident, when a new kind of data enters
the system, or when an inherited provider changes.

DRAFT — not yet signed by the authorizing official.
