# AI acceptable use — Baseline Foundation

**Version 1.0 · 2026-12-11 · Approved by: Ari Orlinsky, Maintainer**
Review period: 12 months. Next review due 2027-12-11.

Baseline publishes ten controls covering AI governance. A project that asks others to
declare how they use AI, and does not declare its own, is asking for a courtesy it will
not extend. This document is that declaration. It is deliberately short, because a policy
nobody reads governs nothing.

## 1. What is used

The specification, the crosswalk, the check registry, the reference tooling and the
published site are written **with AI assistance** — currently Anthropic's Claude, used
interactively by the maintainer.

This is disclosed rather than inventoried under BL-AI-01, because the assistance is used
*to build* the system and is not a component *of* it. Nothing in the boundary calls a
model at runtime. The reference tooling is Python standard library and POSIX shell with no
inference path anywhere in it, deliberately, so that an adopter can read every line that
produces their evidence.

## 2. What it may be used for

- Drafting and revising specification text, documentation and site copy.
- Writing and refactoring tooling code, check scripts and schemas.
- Proposing crosswalk mappings **as candidates for review** — never as settled.
- Research into upstream standards, always resolved against the primary source.

## 3. What it may not be used for

- **Deciding a control's result.** No judgment check is ever answered by a model. Every
  attestation in `attestations/` names a human who examined the evidence.
- **Writing an implementation statement.** Those are assertions the organization makes to
  an assessor; one invented from what the code appears to do is worse than an absent one.
- **Justifying an exclusion.** A `not_applicable` entry is a claim with consequences and
  requires a person to stand behind it.
- **Handling credentials, or acting on the hosting account or registrar without the
  maintainer approving the specific action.**

## 4. Review

Every line in this repository is reviewed by the maintainer before it is committed,
regardless of how it was drafted. Authorship by a model is not a defence for a mistake and
does not transfer responsibility: the maintainer owns everything published here.

The crosswalk is marked `status: "seed"` and `review_required: true` precisely because
mappings drafted this way have not yet been through independent expert review. That label
is not modesty; it is the honest state of the artifact.

## 5. Who this applies to

Everyone with commit rights to `baseline-foundation/baseline`. Today that is one person.
A second maintainer accepts this document as a condition of merge rights, and BL-CM-02
stays an open exception until there is one.

## 6. Changes

This document is version controlled. Material changes increment the version and reset the
review date. The attestation for `chk-ai-acceptable-use` cites a specific version; if this
file changes, that attestation is stale and must be renewed.
