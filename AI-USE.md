# AI acceptable use — Baseline Foundation

**Version 1.4 · 2026-12-30 · Approved by: the Maintainer**
Review period: 12 months, and sooner when the AI used, the law on it, or the Foundation's use of
it changes. Next review due 2027-12-30.

Baseline publishes fifteen controls covering AI governance. A project that asks others to
declare how they use AI, and does not declare its own, is asking for a courtesy it will
not extend. This document is that declaration. It is deliberately short, because a policy
nobody reads governs nothing.

## 1. What is used

The specification, the crosswalk, the check registry, the reference tooling and the
published site are written **with AI assistance** — currently Anthropic's Claude. It is used
in three ways:

- **Interactively,** by the maintainer, in conversation.
- **As a working agent.** Claude edits files, runs the self-test, and commits and pushes to
  working branches, through GitHub access the maintainer grants. It works from a
  GitHub account of its own, `ao-build-agent`, which has no administrative rights. It does not
  merge to `main`; only the maintainer does, and GitHub enforces that. A change also needs the
  maintainer's approval on its pull request before it can be merged (BL-CM-02, BL-AC-04).
- **As an independent reviewer.** Before the maintainer proposes a change for merge, the
  maintainer's practice is to have a separate Claude agent that did not write it look for what is false
  in it. Its findings go to the maintainer. The repository does not enforce this.

Both agents are listed in [`ai-inventory.json`](ai-inventory.json) under BL-AI-01, with the
tools and resources each depends on, although the assistance is used *to build* the system
and is not a component *of* it. Nothing in the boundary calls a
model at runtime. The reference tooling is Python standard library and POSIX shell with no
inference path anywhere in it, deliberately, so that an adopter can read every line that
produces their evidence.

## 2. What it may be used for

- Drafting and revising specification text, documentation and site copy.
- Writing and refactoring tooling code, check scripts and schemas.
- Proposing crosswalk mappings **as candidates for review** — never as settled.
- Research into upstream standards, always resolved against the primary source.
- Drafting the Foundation's statements, under §4.
- Reviewing changes it did not write, as an independent reviewer.

## 3. What it may not be used for

- **Deciding a result.** No model answers a judgment check or decides whether a control is
  met. Every attestation in `attestations/` is given by the person who examined the evidence.
  Under Protocol §3.6 it shows that person's role, and the Foundation's non-public
  signatory record names them.
- **Handling credentials.** No model is told, types or stores a password for the
  system's accounts: GitHub, cPanel, the FTP account or the registrar. The maintainer
  enters them. The agent reaches the repository only through the GitHub connection
  the maintainer set up; the tool environment holds that connection's token, and the agent
  never types or stores it.
- **Assessing or closing a security event,** including one the agent caused. The agent
  records the event in [`evidence/security-events.json`](evidence/security-events.json) when
  it finds or causes one, and may draft the assessment and the closure and gather the
  evidence; the maintainer assesses and closes it (Protocol §3.9, [SECURITY.md](SECURITY.md)).
- **Merging to `main`.** Only the maintainer merges.
- **Acting on the hosting account or registrar** without the maintainer approving the
  specific action.

## 4. Statements the Foundation makes

Implementation statements, attestation wording, not-applicable and deviation reasons, and
boundary text may be drafted with AI assistance. A model may propose the words. It may not
decide what is true. The maintainer checks each draft against the evidence, corrects it, and
adopts the final wording. From then on the statement is the maintainer's, and the maintainer
answers for it.

A security baseline should not need a specialist to write every sentence. It needs one
accountable person, named in the Foundation's records if not on its site, who has read each statement, understands what it claims, and stands behind it.

## 5. Review

Every change reaches `main` only through a pull request, which the maintainer merges after
the self-test passes. The maintainer approves each change before merging it, however it was drafted,
and reads the independent reviewer's findings. Authorship by a model is not a defence for a
mistake and does not transfer responsibility: the maintainer owns everything published here.

The crosswalk is marked `status: "seed"` and `review_required: true` precisely because
mappings drafted this way have not yet been through independent expert review. That label
is not modesty; it is the honest state of the artifact.

## 6. Who this applies to

Everyone with commit rights to `baseline-foundation/baseline`, and any AI agent working
through access they grant. Today that is one person.
A second maintainer accepts this document as a condition of merge rights, and BL-CM-02
stays an open exception until there is one.

## 7. Risk tolerance and objectives

The Foundation accepts AI drafting only where a person can check the result before it
counts. So the tolerance is set by §3: a model never decides a control result, merges, holds
a credential or closes a security event, and anything it drafts is published only after the
maintainer adopts it. A risk that would need more than that, such as a model acting on its
own in production, is not accepted.

The objectives for using AI responsibly here are:

- every published claim can be traced to evidence a person checked;
- AI-drafted material is labelled as such until it has been reviewed (`status: "seed"`);
- every change an agent makes is independently reviewed before it is merged;
- the AI systems in use are inventoried and kept current.

They are reviewed with this document.

## 8. Legal and contractual requirements

No law that governs AI systems specifically applies to the Foundation today. It deploys no
AI system to others and puts none on the market. The obligations that do apply are its
providers' terms of use for the AI it uses, and the general law on the content it publishes.
This is checked again at every review of this document, and whenever the Foundation's use of
AI changes.

## 9. Retiring an AI system

When an AI system or agent stops being used, the maintainer:

1. removes its access: its GitHub account's place in the repository, the GitHub App installation or
   token, and any connection it used;
2. marks it retired, with the date, in `ai-inventory.json`;
3. keeps the record of what it produced, which stays in the repository's history;
4. records any open concern about it as a security event.

## 10. Changes

This document is version controlled. Material changes increment the version and reset the
review date. The attestation for `chk-ai-acceptable-use` cites a specific version; if this
file changes, that attestation is stale and must be renewed.
