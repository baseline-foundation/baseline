# The Baseline Protocol

**Version 0.6.0 · 2026-12-29 · Status: draft for public comment**
Published by the Baseline Foundation · <https://thebaselinefoundation.org>
Licensed CC BY 4.0. Implementations are not required to be licensed to anyone.

---

## 0. What this document is

The Protocol is the part of Baseline that other people have to agree with. It defines
how a system's applicable controls are resolved, what counts as a valid piece of
evidence, what a Baseline artifact contains, and what each verification tier is
allowed to claim.

It deliberately does **not** define a product. Baseline Core is one implementation;
any implementation that produces conforming artifacts is a Baseline implementation.

Key words **MUST**, **MUST NOT**, **SHOULD** and **MAY** are used in the RFC 2119 sense.

---

## 1. Principles

1. **Compliance is a build property, not an audit output.** Controls are resolved at
   design time and evidenced continuously, not reconstructed at assessment time.
2. **Map once, satisfy many.** A control is evidenced once and reported against every
   standard it maps to. The mapping lives in a crosswalk, never in the evidence.
3. **Independence is a property of who controls execution and reporting** — not of a
   tool's license. An implementation MUST NOT claim independence on the basis of being
   open source.
4. **The system grading the build MUST NOT be the system that built it.** Validation
   runs as its own process against finished artifacts.
5. **Judgment is narrowed, never abolished.** Where a standard requires a human
   opinion, the Protocol requires one too, scoped as tightly as possible.
6. **Inability to decide is not a pass.** A check that cannot run is `inconclusive`.

---

## 2. Control resolution

2.1 An implementation MUST derive the applicable control set from declared system
characteristics — data classification, deployment model, user population, regulatory
regime, and connected parties — rather than from a standard chosen by the operator.

2.2 Resolution MUST be expressed against an existing published catalog. This version
uses NIST OSCAL catalogs as the control source and the Secure Controls Framework as
the cross-standard ontology. Implementations MUST NOT introduce a private control
taxonomy as the primary identifier space.

2.3 Baseline control identifiers (`BL-XX-NN`) are an indexing convenience over those
catalogs. They carry no authority of their own. Where the Baseline crosswalk and the
SCF disagree, **the SCF mapping governs**.

2.4 The crosswalk MUST state the exact upstream versions it was built against, and
MUST carry a status of `seed`, `reviewed` or `ratified`. A crosswalk marked `seed`
MUST NOT be presented as an assessment-grade mapping.

---

## 3. Checks

3.1 A **check** is one atomically verifiable statement about a system, tagged with the
control identifiers it evidences. Checks conform to `schema/check.schema.json`.

3.2 Every check MUST declare a `kind`:

- **deterministic** — decided by executing code against the system or its artifacts,
  with no human opinion. Exit 0 = pass, 1 = fail, 2 = inconclusive, 3 = not applicable.
- **judgment** — decided by a named human answering one narrowly scoped question,
  supported by cited evidence.

3.3 The two kinds MUST remain visibly distinct in the registry, in the artifact, and in
any published report. An implementation MUST NOT present an attested judgment result as
a deterministic one.

3.4 A deterministic check whose required tooling is unavailable MUST report
`inconclusive`. Treating an unavailable check as a pass is a conformance failure.

3.5 A judgment check with no attestation MUST report `requires-attestation`. An
attestation MUST name the human, carry a date, and cite at least one piece of evidence,
or it is `inconclusive`. A published record may show the human by role (§3.6).

3.6 A published record MAY show an attester by role rather than by name, where naming a
private individual in public is not appropriate. Where it does: the attestation MUST say so;
the organization MUST keep a non-public signatory record naming the human behind each such
attestation, with its date; and it MUST disclose that record to an assessor or relying party
on request. The human is still named and still answerable; the name is simply not
published. A role with no signatory record behind it is not an attestation. The
attestation records this in fields an implementation can check: `attester_shown_as: "role"`
and `signatory_record`, saying where the record is kept. An implementation MUST record an
attestation shown by role with no `signatory_record` as `inconclusive`.

3.7 **Evidence freshness.** A check whose passing result rests on an evidence file
(a scan report, an export, a heartbeat record) MUST declare it in `evidence.freshness`:
the file's path and the oldest it may be, in days. Where the file exists, the pass rests on
it, unless the check declares `when_cited` because it can pass without the file, in which
case the pass rests on it only when the check's output says so (`evidence: <path>`). The
validator MUST date the file without using its modification time, which a copy or clone
resets: for a committed, unchanged file, the earliest of a date inside it (the check may
name where, as JSON Pointers) and its last commit's author and committer dates; where the last
commit is the boundary of a shallow clone, or the file is uncommitted, only a date inside
it. Dates are compared in UTC. A pass resting on evidence that is older than the limit,
dated after the day of the run, or that cannot be dated MUST be recorded as
`inconclusive`, never as a pass, and an attestation MUST NOT then stand in for the test
(§6.16 applies to a test that could not run, not to one whose evidence is stale); a fail is
not changed. The artifact records how the evidence was dated and its age.

3.8 **Replaced attestations.** When an attestation's answer or evidence changes, the new
attestation SHOULD carry `supersedes`: the replaced attestation's date and answer, where it
is kept (by convention `attestations/superseded/`), and why it changed. The old file is kept,
not overwritten in place without trace. An implementation MUST list every replaced answer in
the report, so a reader sees that "no" became "yes" and when, not only the latest answer.
A replacement that does not declare itself is visible only by comparing records; the diff
tool names every changed answer and flags one that does not say what it replaced.

3.9 **Decisions an AI agent may not make.** An AI agent MAY draft an attestation's
wording, an assessment of a security event or its closure, and gather the evidence for
them; a separate agent MAY review the draft. The decision is a human's: an attestation is
made by the human it names (§3.5), and a security event is assessed and closed by a human
in an accountable role, including an event the agent itself caused. A security event
register MUST record, for each assessment and closure, whether a human made it and in which
role, and a check that reads it MUST fail where it records anyone but a human as having
decided. An attestation MAY record `attester_kind`; one that records anything but `human`
is not an attestation and MUST be recorded as `inconclusive` (§3.5). An implementation cannot
tell from free text whether a named attester is a person, so this rests on the organization
answering truthfully, as every attestation does. Where nobody independent of the work is
available to decide, as in an organization of one accountable person, the record MUST say
so rather than imply a separation that does not exist; a decision by someone not independent
of the work is still a decision, and stating the limit is what keeps it honest.

3.10 **What applies to the system.** Before reporting results, an implementation MUST work
out which requirements in each mapped framework apply to the system, from facts about what
the system uses. The requirements decided are those the published requirements list counts
(for SP 800-53, the moderate baseline's controls and their enhancements; for SOC 2, every
criterion, its optional categories included).

- A fact is *detected* in the system itself, *answered* by a person in the scope file with a
  written reason, or *derived* from other facts. Otherwise it is *unknown*. An unknown fact
  MUST NOT be treated as false: the requirements it decides are reported as waiting on it,
  and it is asked as a question whenever its answer, with every fact that follows from it
  worked out again, would change at least one requirement. A fact defined as any of several
  others MAY be asked through those others, and a question that only bears on a framework
  whose own applicability is unknown MAY wait until that is answered; either way, every
  requirement waiting on a fact MUST have a question asked that can settle it.
- A detection MUST cite where it was found (a path and line, a commit, or a scope-file field)
  and MUST NOT copy the text it matched.
- A person's answer MAY contradict what was detected or derived. The record MUST show that
  it does, and the reason given.
- Each requirement then applies, does not apply (with the reason the deciding rule gives),
  or waits on a question. A framework MAY be reported for every system as a reference, and
  the record MUST say that it is a reference rather than an obligation.
- The record MUST list every requirement that applies, and for each say whether a control
  tests it, whether every control that would test it is scoped out, or whether no control
  tests it yet. A requirement whose only controls are scoped out MUST NOT be counted as
  tested.
- Where a fact that is true brings in a requirement that only scoped-out controls test, the
  record MUST say so: either the fact or the scoping claim is wrong.
- The scope file MAY override the result for one requirement, with a written reason, and
  the record MUST list every such override.
- The record SHOULD say which requirements newly apply, or no longer apply, since the
  previous record for the subject.

The detectors and rules are published with the crosswalk (`catalog/discovery.json`,
`catalog/applicability.json`). A requirement that no rule decides is a defect in the
catalog, never a requirement that does not apply. Discovery can only see what is in the
repository it reads; what it cannot see it asks about, and the record says what it read and
skipped. An implementation that cannot work out applicability MUST say so in the record,
which then does not conform to this section.

3.11 **Attestations bound to a record.** Where a judgment check asks a person to vouch for
the contents of a record in the repository (for example, a list of settings checked in
consoles no script can see), the check SHOULD declare that record in `evidence.binds`, and
its attestation MUST then carry `binds`: the SHA-256 of each bound file as it was when the
person attested (in a git repository, of the bytes committed for it, which must be
unchanged). An implementation MUST compare each with the file as it is at the run, and
MUST record an attestation answering yes as `inconclusive` where a bound file is missing,
has no recorded hash, or has changed since: an attestation vouches for the record its
attester saw, not for later edits. A "no" is not changed. The record MUST show, for each
bound file, the attested and current hashes.

3.12 **Evidence in a locker.** An attestation MAY cite a piece of evidence (a screenshot, an
export read from the system by a tool, a document or a record) by an identifier, where an
evidence manifest in the repository lists each piece with what it shows, the checks it
supports, its kind, who or what added it and when, the date it stops counting, and the
SHA-256 of its bytes. A piece kept outside the repository MAY be listed with its hash and
where it is held instead of a file. An implementation MUST record an attestation answering
yes as `inconclusive` where a piece it cites is not in the manifest, is missing, has
changed since it was added, or has stopped counting at the run. A "no" is not changed. A
piece held outside the repository counts, and the record MUST say it is held privately and
give its recorded hash, so an assessor can ask to see it. The record MUST show, for each
cited piece, its kind and its state. An implementation that adds pieces SHOULD remove
hidden metadata from pictures and SHOULD refuse text that holds a credential.

---

## 4. Execution

4.1 Validation MUST execute as a separate process against the finished system or
repository — a distinct invocation, job or service.

4.2 An implementation MUST NOT satisfy a check by asking the same agent or session that
produced the code whether the code is compliant.

4.3 The artifact MUST record the executor as either `self-hosted` or `independent`.
`independent` is permitted only when execution **and** reporting are controlled by a
party other than the assessed organization.

---

## 5. Aggregation

5.1 A control's status derives from its checks: `pass` when all pass; `fail` when all
fail; `partial` when some pass and some fail; `inconclusive` when any check is
inconclusive and none fail; `not-evidenced` when no check covers it or a judgment
check is unanswered.

5.2 Standard-level results are **coverage counts**, never a compliance verdict. An
implementation MUST NOT emit "compliant with X" from an aggregation. Reports MUST
carry the caveat that coverage is not compliance.

5.3 Controls not covered by any check MUST appear in the artifact as `not-evidenced`.
Silently omitting them is a conformance failure.

---

## 6. The artifact

6.1 Each run produces one artifact conforming to `schema/artifact.schema.json`, plus a
human-readable rendering of the same data.

6.2 The artifact MUST cite, for every control status, the specific evidence behind it —
file and line, command output, or an attestation reference.

6.3 The artifact MUST state the system boundary. A record without a boundary MUST NOT
be compared to another record.

6.4 The artifact is shaped for transformation into an OSCAL assessment-results document
without re-gathering evidence. This version targets OSCAL 1.2.x.

6.5 Fixing a finding and re-running updates the same trail. An implementation SHOULD
treat each failure as a scoped fix tied to one control and one piece of evidence,
rather than restarting an assessment cycle.

6.6 **Reporting in the assessor's own numbering.** The human-readable rendering MUST
present results both under Baseline control identifiers and, separately, under each
mapped standard's own reference numbers — AC-2, CC6.1, A.8.24, 164.312(e)(1) — with the
result and the evidence reference for each. A report that forces an assessor to traverse
a private identifier space to find their own control is not conformant.

6.7 **Distinguishing absence of evidence.** The artifact MUST distinguish, for every
control it reports:

- `satisfied` — every check covering it passed;
- `exception` / `partial` — at least one check failed;
- `undetermined` — a check could not be executed;
- `awaiting-attestation` — a judgment check has no valid attestation;
- `no-check-defined` — no check covers the control, a gap in the registry;
- `not-applicable` — the control is scoped out, which MUST carry a written
  justification recorded in the artifact.

`no-check-defined` and `not-applicable` MUST NOT be merged. The first is a statement
about the tooling; the second is a statement about the system, and only the second is a
claim the assessed organization is making.

6.8 **Evidence index.** The artifact MUST carry an index of every piece of evidence
captured, each with an identifier, its collection timestamp, and a cryptographic digest
of the captured content, so a reviewer can confirm the evidence was not altered after
collection. Every control result MUST reference the evidence entries that support it.

6.9 **Exceptions register.** Each control reporting an exception MUST appear in a
register carrying a severity, the framework references affected, an owner field, the
date opened, and a remediation date. Rendering a failure only as a row in a results
table is not sufficient for the corrective-action tracking every framework expects.

6.10 **Vocabulary.** An implementation MUST NOT adopt the terms of art of a particular
assurance regime — "no exceptions noted", "satisfied", "nonconformity" — as its own
status values, since each carries a meaning conferred by that regime's process rather
than by this one. A report MAY publish a mapping between its statuses and those terms,
and SHOULD do so where it helps a reader, provided the mapping is presented as a
convenience and not as a result issued under that regime.

6.11 **Period of coverage.** A single run is point-in-time and MUST be reported as such.
An implementation MUST NOT describe a point-in-time record as evidence of operating
effectiveness over a period; that requires a run history across a stated period, and the
artifact MUST state which of the two it is.

6.12 **Implementation statements.** A record of what was tested is not reviewable on its
own. An implementation MUST carry, for each control in scope, the system owner's
statement of how that control is implemented and the role accountable for it, or MUST
record explicitly that no statement exists. The statement is an assertion by the
assessed organization and MUST be presented separately from the test result, never
merged into it.

6.13 **Machine-readable export.** An implementation SHOULD be able to express a run in
NIST OSCAL. Where it does, it MUST emit the implementation statements as an OSCAL
system-security-plan, the check registry as an assessment-plan, and the run as
assessment-results, so that a finding cites both the plan that produced it and the
implementation it tests. Where exceptions exist, it SHOULD also emit a
plan-of-action-and-milestones derived from the same findings, so corrective actions are
never maintained separately from the assessment that produced them.

A control scoped out as not applicable MUST be carried in `exclude-controls` with its
justification, and MUST NOT be emitted as a finding with status `satisfied`. OSCAL
offers only `satisfied` and `not-satisfied`; reporting an untested control as satisfied
misstates the assessment, and the Protocol forbids it.

Frameworks with no published OSCAL catalog MUST be carried as properties rather than
mapped onto control identifiers they do not have.

6.14 **Deviations.** A check may fail for a reason the operator judges not to be a
defect — a credential pattern matched inside a fixture, a port opened only in a test
harness. An implementation MAY let the assessed organization record a **deviation**, and
where it does:

- the check MUST still execute, its real result MUST be recorded, and its evidence MUST
  remain in the evidence index. A deviation adds information; it never removes a result;
- the deviation MUST name the human who declared it, the date, a justification, and the
  specific paths or matches it covers. A deviation that names a check and nothing else is
  not a deviation, it is a silencer;
- the deviation MUST carry an expiry date. An implementation MUST NOT supply a default:
  an unexpiring deviation becomes invisible, and invisible suppression is how a check
  stops being a control;
- an expired deviation MUST be ignored and reported as lapsed, not dropped;
- the control MUST NOT be reported as satisfied. Its status is an exception with an
  accepted deviation. Baseline records that a human accepted a finding; it does not decide
  the finding was wrong. Whether to accept it is the assessor's judgment, which is exactly
  the kind of judgment §3.2 says the Protocol narrows rather than eliminates;
- the report MUST present each deviation beside the raw output of the check it covers.

An implementation MUST NOT infer a deviation from a path. Excluding test, fixture or
example directories from a credential check by convention would make a real leaked key in
a test file invisible, which is a common way real credentials escape.

A deviation covers only what it names. Where a check's definition declares that it reports
one finding per line with its path and line (`evidence.findings_format: "path:line"`), an
implementation MUST match every finding the check produced, not only the part of its output
kept in the record, against the deviation's paths and path:line matches, and MUST NOT
report the control as an accepted deviation while any finding falls outside them. The
record MUST list the findings each deviation covers and those it does not, and the report
MUST show them or say where in the record the rest are listed. A path or match
that names no file or line in particular (a bare `*`, a pattern with no literal folder or
file name, free text matched against a path:line finding) is not a valid deviation. This
was always the meaning of naming "the specific paths or matches it covers"; 0.2.1 states
it, after an implementation was found applying a path-scoped deviation to the whole check.

**Known limitation.** Only checks that declare a findings format can be matched finding by
finding. For any other check, and for an attested answer (a judgment check's, or one
given where a test could not run), a deviation covers the result as a whole; the reviewer compares the justification with the raw output by eye, and
the report MUST give them both halves to compare.

6.15 **Not applicable has one source.** A control is not applicable only where the assessed
organization declares it so, with a written justification, in its scope declaration. An
implementation MUST NOT derive "not applicable" from a check result or from an attestation.

A check that finds nothing to inspect has not established that a control does not apply. It
has established that it found nothing, and a system whose infrastructure is provisioned
elsewhere looks identical from where the check stands to one that has no infrastructure at
all. The two differ in the only way that matters to an assessor, and only the organization
can tell them apart. Such a check MUST report inconclusive, and SHOULD say what would have
to be true for the control to be scoped out.

The same reasoning excludes attestations. Scoping a control out is a single claim with a
single justification; accepting it in two places invites two different reasons, of which the
assessor sees one.

6.16 **Attestation where a test cannot run.** Where a deterministic check cannot be executed
— the tool is absent, the endpoint unreachable, the setting held in a system the check cannot
query — an implementation MAY accept a signed attestation in its place. Where it does:

 - the result MUST be recorded as Examine/Interview, never as Test;
 - the record MUST retain the check's own output stating why the test could not run; and
 - the report MUST say, at the point the result appears, that it rests on an assertion.

This is not a weakening. An assessor distinguishes tested from asserted as a matter of
course, and a named person's signed answer is worth more than an inconclusive that reflects
only the workspace the check happened to run in. What matters is that the record never lets
the second be mistaken for the first.

6.17 **The record MUST NOT leak what it reports.** A report quotes check output, and a
credential check's output contains the string it matched. An implementation MUST mask
credential-shaped values in any check output it reproduces, preserving the file and line so
the finding stays actionable. Where Baseline's own committed output would otherwise be
re-scanned as source, the paths excluded MUST be declared by the organization and listed in
the report: an exclusion the reader cannot see is indistinguishable from a blind spot. This
does not relax 6.14 — paths are still never inferred, only declared.

6.18 **A finding keeps the date it was first opened.** Regenerating the record does not
restart a remediation clock. Where the previous record for the same subject held an open
finding on a control that is still not satisfied, the new record MUST carry that finding's
first-opened date, and its due date MUST count from it. The record MUST say which previous
record it carried dates from (or that it carried none), and MUST NOT accept a first-opened
date later than the day of the run or than the previous record's own run.

---

## 7. Policy

7.1 Where a control requires a written policy, an implementation MAY generate the text,
but the generated policy MUST route to the accountable human role for approval before
it is cited as evidence.

7.2 The approval record MUST name the approving role and the version approved.
Approving a request to generate policy is not approval of the policy.

---

## 8. Verification tiers

| | **Attested** (mark: Baseline Self-run) | **Certified** (mark: Baseline Verified — Certified) |
|---|---|---|
| Execution | Self-run with any conforming implementation | Executed and reported by an independent operator |
| Human sign-off | Self-attested judgment checks | Licensed assessor sign-off where a standard legally requires it |
| Cost barrier | None | Commercial |
| May claim | "Evidenced against the Baseline crosswalk" | "Independently executed and signed off" |

8.1 A self-run result MUST NOT be published as Certified.

8.2 Neither tier may be described as certification against NIST, ISO, AICPA, HHS or any
other body. Baseline is not an accreditation body and MUST NOT present itself as one.

8.3 Use of the Baseline marks is governed by `brand/BRAND.md`. The single-check mark
denotes Attested and is named "Baseline Self-run"; the two-check mark denotes Certified and is named
"Baseline Verified — Certified". A self-run result MUST NOT be described as verified.

---

## 9. Conformance

An implementation conforms to Protocol 0.6.0 when it:

1. resolves controls from a published catalog and states the crosswalk version used;
2. distinguishes deterministic from judgment checks, and never converts one to the other;
3. reports unavailable checks as inconclusive;
4. executes validation outside the build;
5. records the executor type and the system boundary;
6. emits an artifact conforming to the artifact schema, with evidence citations; and
7. makes no compliance claim from a coverage count, and no independence claim from a
   software license;
8. reports results in each mapped standard's own numbering, not only its own;
9. distinguishes "no check defined" from "not applicable", and carries a justification
   for the second;
10. carries, or explicitly records the absence of, an implementation statement and an
    accountable role for every control in scope;
11. where it supports deviations, never reports a deviated control as satisfied, requires
    an expiry on every deviation, and keeps the underlying result and its evidence in the
    record;
12. accepts "not applicable" **only** from the assessed organization's scope declaration,
    never from a check result, and never from an attestation (§6.15);
13. records a result established by attestation as Examine/Interview, distinctly from one
    established by Test, including where an attestation answered a deterministic check
    that could not be executed (§6.16); and
14. masks credential-shaped values in any check output it reproduces, and declares in the
    record any path excluded from scanning (§6.17);
15. dates the evidence a pass rests on from inside the file or its last commit, never from
    its modification time, and records a pass on stale or undatable evidence as
    inconclusive (§3.7);
16. records an attestation shown by role with no signatory record as inconclusive (§3.6);
17. lists every attestation that declares it replaced an earlier one (§3.8), and keeps a
    finding's first-opened date when the record is regenerated while it is still open,
    recording which previous record the date came from (§6.18);
18. fails a check whose security event register records anyone but a human as having
    assessed or closed an event, and records as inconclusive an attestation whose
    `attester_kind` is anything but `human` (§3.9);
19. works out from the system's facts which requirements apply, never treats an unknown
    fact as false, cites where each detected fact was found without copying it, lists every
    requirement that applies and whether it is tested, scoped out or not yet tested, never
    counts a requirement whose only controls are scoped out as tested, reports a scoped-out
    control that a true fact contradicts, and shows every answer that contradicts a
    detection or derivation and every per-requirement override, each with its reason (§3.10);
20. records as inconclusive an attestation answering yes whose bound records are missing,
    unhashed or changed since it was made (§3.11); and
21. records as inconclusive an attestation answering yes that cites a piece of evidence that
    is not in the manifest, is missing, has changed or has stopped counting, and shows each
    cited piece's kind and state (§3.12).

---

## 10. Versioning and currency

10.1 The Protocol uses semantic versioning. Changes that alter what conforming
implementations must do increment the minor version while below 1.0.0.

10.2 `catalog/upstream.json` pins every upstream standard version the crosswalk rests
on, with the date each was last verified. The Foundation re-verifies on a monthly
cadence and records drift in `CHANGELOG.md`.

10.3 An artifact MUST reference the protocol and crosswalk versions used, so a record
can be re-interpreted after an upstream revision without re-running it.

---

## 11. Open questions for comment (v0.1.0)

- Whether `BL-XX-NN` identifiers should exist at all, or whether the SCF control ID
  should be the only primary key.
- Minimum evidence retention: the schema defaults to 400 days; assessors may need more.
- How a Registry entry should expire — by time since last run, or by drift from the
  commit it was issued against.
- Whether attestations should require cryptographic signing at Tier One, or only at
  Tier Two.

Comments: open an issue in the repository.
