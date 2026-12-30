# Adopting Baseline

For an organization that wants to evidence its own system. No account, no license, no
contact with the Foundation required.

---

## 1. Take the files

```bash
git clone https://github.com/baseline-foundation/baseline.git baseline
```

Or fetch just what you need — every file is served over HTTPS at
`https://thebaselinefoundation.org/<path>`, and
`https://thebaselinefoundation.org/.well-known/baseline.json` lists all of them with
the current versions.

## 2. Declare your boundary

Write one sentence saying what is in scope. The validator records it in the artifact,
and an artifact without a boundary cannot be compared with any other artifact.

> "The production API, its PostgreSQL datastore, and the CI pipeline that deploys them.
> Excludes the marketing site and internal analytics."

## 2b. Record the scope file

Copy [`examples/baseline-scope.example.json`](examples/baseline-scope.example.json) to
`baseline-scope.json` in your repository. The validator reads it automatically. It carries
four things an assessor asks for before looking at a single test result:

- **the boundary** and a **component inventory** — what is actually in scope;
- **system characteristics** — status, sensitivity, impact level, information types;
- **roles** — who is accountable, by name;
- **implementation statements** — how each control is implemented, in your words.

- **`not_applicable`** — any control you are scoping out, each with a written
  justification, because "not applicable" is a claim you are making and "we have no check
  for it" is not;
- **`output_paths`** — where you commit Baseline's own output, so the source-scanning
  checks skip it.

The implementation statements matter as much as the tests. A report that says a control
passed, with no statement of how it is implemented or who owns it, is not reviewable —
§3.2 of the report reconciles the two halves and names every control that has one
without the other.

### Why `output_paths` exists

If you commit `report.md`, the next run scans it. The report quotes what the secret
scanner matched, so the record of a finding becomes the next finding. Declare the folder:

```json
"output_paths": ["compliance/baseline/"]
```

Values matching credential patterns are masked wherever check output is reproduced — the
file and line survive, the value does not — and every declared exclusion is printed in §1
of the report, because an exclusion the reader cannot see is indistinguishable from a
blind spot. Scope it to the output folder and nothing else. This is not a way to exclude
source: §6.14 of the Protocol still forbids inferring exclusions from paths.

### What applies to your system, from the first run

Before reporting results, the validator reads your repository to see what is in use: code and
packages, AI models and agents, infrastructure code and cloud providers, databases, web
frameworks, sign-in libraries, CI. From that it works out which requirements in each framework
apply to you. For SP 800-53 those are the moderate baseline's controls and their enhancements; for
every framework, the requirements `catalog/requirements.json` counts (713 in all), with each optional
SOC 2 category decided by whether your examination includes it. §4a of the report lists every one as:

- *checked*: a control tests it;
- *scoped out*: it applies, but every control that would test it is declared not applicable;
- *no check yet*: it applies, and the control planned to test it is named;
- *not applicable*: a rule rules it out, with the reason;
- *waiting on a question*.

SP 800-53, SP 800-171, ISO 27001 and SOC 2's common criteria are reported for every system
as references. The report says so; it does not claim you are legally bound by them.

Some facts no scan can see, such as whether you run premises, have staff, or handle health
information. Those come back as questions in §4a.2, each listing the requirements it
decides. Answer them in the scope file, with a reason:

```json
"facts": {
  "data.ephi": {"value": false, "reason": "We handle no health information for anyone.", "answered_by": "owner"},
  "facility.controlled": {"value": false, "reason": "All equipment and data are at our cloud provider; we all work remotely."}
}
```

An answer can also correct a detection, for example Terraform that is a template for your
customers rather than your own infrastructure. The report then marks it as overriding what
was found. If one rule gets a single requirement wrong for you, override that requirement
alone in `requirement_overrides`, with a reason. If discovery reads fixtures that imitate
other systems, list them in `discovery_exclude`. All of these are shown in the report.

**What discovery cannot see.** It reads the repository only: the files git tracks, as they
are in your working copy (a folder with nothing tracked in it yet is read as it is on disk,
and the report says so). It does not look at your cloud accounts, SaaS tools or running
systems, so anything made by hand in a console has to come from your answers. Its detectors
can be wrong in both directions: a library you only use for tests, or a stack it does not
recognise. Read §4a.1 and correct anything wrong in `facts`.

**How it treats your repository.** It records where it found each fact (file and line, or
commit), never the text there, so a secret on a matched line is not copied into your record.
It skips links, submodules, binaries, files over 2 MB and odd file names, and counts what it
skipped. It executes no file from your repository; it runs git there with the file-system
monitor turned off.

**What it tells you next.** If a fact that is true brings in a requirement that only a control
you declared not applicable tests, §4a.3 says so: either the fact or the scoping claim needs
another look. When something new appears in the repository, such as an AI library, §4a.7
lists the requirements it brought in since your last record.

### Your security settings

Twenty-two controls ask about settings that usually live outside your code: log retention and
protection, the network boundary, sessions, sign-in, accounts, remote access, privileged
accounts, malware protection, supported components, certificates and DNS, environment
separation, masking and test data, spam filtering, alternate sites, capacity, browser
sessions and mobile code, integrity, authorized software, outside users, information flow,
application safety, and documentation. `catalog/settings.json` lists every setting, what it
serves, when it applies, and the value it needs.

Record them in `evidence/security-settings.json` (see `evidence/README.md`). For each setting,
name where it is set (a console, an identity provider, a hosting panel, or a Terraform file),
who checked it (by role, from your scope file), the date they checked (within the last year),
and evidence such as an export, a screenshot or the committed Terraform file itself. No script
can see a console, and a committed configuration file does not prove what is deployed, so every
setting rests on that person's word. The judgment check `chk-security-settings-attested`
carries it. Its attestation records the SHA-256 of the record in `binds`, so any later change to
the record needs a new attestation (Protocol §3.11). Commit the record first, then take the
hash of the committed bytes: `git cat-file blob HEAD:evidence/security-settings.json | sha256sum`
(`examples/attestation-bound.example.json` shows the whole file). The attestation also covers
the record's `not_applicable` reasons and its log-group exemptions. An AI agent may prepare the
record but not attest it.

Where a setting is set in several places (several log stores, consoles or identity
providers), record the weakest value among them.

A setting that only applies to some systems (for example, one about devices you manage) can be
declared not applicable with a reason, unless discovery's facts say it applies. A setting every
system needs cannot be waived that way; if you cannot meet it, record a deviation. Each check
lists exactly what it still needs.

The limits in `catalog/settings.json` are Baseline's floors: logs kept at least 365 days, at
most 10 failed sign-ins in any 15 minutes, administrative sessions and connections ending
after 15 idle minutes, passwords of at least 8 characters with a second factor and 15 where a
password can be the only factor, accounts disabled after 90 days unused. Your authorization or contract may ask for
stricter limits; where it does, meet those (the catalog does not enforce them for you). If you
keep Terraform or OpenTofu (HCL or JSON) or CloudFormation JSON in the repository, the checks
read it too: a security group open to the internet on SSH, RDP, FTP, a database or a
hosting-panel port fails the boundary check, and a log group kept too short fails the log
check, whatever the record says. What the checks cannot read (values from variables,
modules, dynamic blocks, other providers' firewalls, CloudFormation YAML, vendored code) is
named in the result, and the record stands for it. A log group that holds no security logs
(Lambda debug output, say) can be listed in the record's `log_groups_without_security_logs`
as `file#address` (for example `infra/logs.tf#aws_cloudwatch_log_group.debug`) with a
reason; it is then named, not failed, and rests on the attestation.

### The part that actually moves the numbers

Most of what reads as "not tested" on a first run is not a tooling gap. It is scope work
nobody has done yet. The Foundation's own record went from 4 satisfied and 19 untested of
26, to 8 satisfied, 6 exceptions, 1 accepted deviation, 9 justified exclusions and 2
untested — without hiding anything. Three moves did it:

1. **Write justified exclusions.** The test to apply: *could a reasonable assessor read my
   boundary and disagree?* If yes, the control stays in scope and reads as untested or as
   an exception, however that looks. If no, write the sentence and scope it out. This is
   the Statement of Applicability every ISO certificate carries.
2. **Declare what the checks need.** `evidence/endpoints.txt` makes transport security
   testable instead of skipped. An inventory file makes the AI checks testable.
3. **Answer the judgment controls honestly** (§4). Several of the Foundation's own answers
   are *no*. Those became exceptions with owners and due dates — a better document than one
   calling them untested.

Resist the fourth move, which is widening a check until it passes. Two checks were widened
that way in 0.5.0 and both produced false passes that an outside run caught within a day.
The score is not the artifact; the record is.

## 3. Run the validator from outside the build

```bash
python3 baseline/tools/baseline-validate.py \
  --target . \
  --subject "acme-api" \
  --boundary "Production API, datastore and deploy pipeline" \
  --out artifact.json --report report.md
```

A separate invocation or CI job — never a follow-up question inside the session that
wrote the code. That separation is what makes the artifact mean anything.

Exit codes: `0` all evidenced controls pass · `1` at least one control fails ·
`--fail-on any` also fails on inconclusive or unevidenced controls.

Add `--oscal-dir oscal/` to also emit the OSCAL 1.2.x package:

```
oscal/system-security-plan.json    your implementation statements and boundary
oscal/assessment-plan.json         the check registry, as the plan that was executed
oscal/assessment-results.json      observations, findings and risks from this run
```

Controls you scoped out appear in `exclude-controls` with their justification — never as
a finding marked satisfied. Frameworks with no OSCAL catalog (ISO 27001, SOC 2, HIPAA)
travel as properties on each finding; the Baseline artifact stays the complete record.

Check it before you hand it to anyone:

```bash
pip install compliance-trestle
python3 baseline/tools/validate_oscal.py oscal/
```

That reads all three documents through the NIST models and then imports them into a
scratch trestle workspace for the full validator set — duplicate UUIDs, link and role
references, and profile resolution. A missing trestle is reported as a skip, never a pass.

One default worth knowing: `import-profile` points at NIST's **resolved** moderate
baseline catalog rather than the published profile. NIST's profile imports its catalog
with `../..` relative hrefs, which consuming tools refuse to resolve, so an SSP that
references the profile fails to import in trestle while the resolved catalog is fine. Set
`system.profile_href` in `baseline-scope.json` to point at your own profile — and validate
afterwards, because whatever you point at has to resolve in your assessor's tooling too.

## 4. Answer the judgment checks

Judgment checks wait for a human. Create `attestations/<check-id>.json` (template: [`examples/attestation.example.json`](examples/attestation.example.json)):

```json
{
  "check": "chk-restore-test-evidence",
  "answer": "yes",
  "attested_by": "Dana Reyes, Head of Infrastructure",
  "attested_on": "2026-11-14",
  "evidence": [
    "Restore drill record 2026-11-14, ticket OPS-4471",
    "Checksum comparison output attached to that ticket"
  ]
}
```

An attestation with no named human, no date, or no cited evidence is `inconclusive`,
not a pass. The validator checks that someone is named; it cannot check that the name
belongs to a real, answerable person, which is the attester's responsibility. A published
record may show the attester's role instead of their name (Protocol §3.6) when the
organization keeps a non-public signatory record naming the person, disclosed to an
assessor or relying party on request. Say so in two fields: `"attester_shown_as": "role"`
and `"signatory_record"` (where the record is kept — never the name). An attestation that
declares `role` with no `signatory_record` is recorded as `inconclusive`; the validator
cannot tell a role from a name in free text, so the field is how you say it. The only two answers are `yes` and `no` — scoping a
control out is a separate claim, made once in `not_applicable` with a justification, so
that the same claim cannot be made in two places for two different reasons.

**When an answer changes, keep the old one.** Move the previous file to
`attestations/superseded/` (for example `chk-mfa-enforced.2026-12-11.json`) and give the
new attestation a `supersedes` block: the old `attested_on` and `answer`, `kept_at` and a
`reason`. The report lists every replaced answer and `tools/baseline-diff.py` names the
change, so a reader sees that "no" became "yes" and when (Protocol §3.8).

**Answering `no` is worth doing.** It produces an exception with an owner and a due date,
which is a stronger record than leaving the control untested. Six of the Foundation's own
thirteen attestations say no.

### Three controls that read your own record

- **BL-PL-02** asks for a policy and procedures for each of the 18 control families in SP
  800-53's moderate baseline. List them
  in `evidence/policy-index.json` ([format](evidence/README.md)). One document can cover
  several families; a family that does not apply (physical security, for a system with no
  premises) gets a one-line reason. Listing a family you have no policy for is how you find
  out what to write.
- **BL-PL-03** reads your scope file as the system security plan: boundary, categorization
  (`system.sensitivity`), components, roles, and a statement or a reason for every control.
  When a new release adds controls, this check tells you which ones your plan does not yet
  mention.
- **BL-CA-02** reads your previous record: assessed within 92 days, every open finding owned
  and on time. The record must be committed in your repository, made from a commit in its
  history (check out with full history), and for the same subject: set `subject` in your
  scope file, so a run from any folder or CI checkout is the same subject. The check reads
  the record as committed, so it cannot tell a hand-edited record from the validator's;
  history shows who committed it. **Your first run fails
  it,** because there is no previous record yet. Commit the artifact the run writes, and pass
  it as `--previous` from then on, as the CI recipe in section 6 does. Its judgment check asks whether anyone independent of the work has reviewed
  the system in the last year. An AI agent's review does not count: it is not independent of
  the organization that runs it.

### When an AI agent does some of the work

An agent may draft an attestation, gather its evidence, and be reviewed by a second agent.
It never answers one: the attestation is the named human's (Protocol §3.9). The same goes
for security events (BL-IR-02). Keep a register at `evidence/security-events.json`
([format](evidence/README.md)). Every event, including one the agent caused, is assessed
within 72 hours and closed by a human in a role you list under `closers`; the agent appears
only as `drafted_by`. The check takes your roles as you state them: it can tell that you
recorded a human, not that the human is real, which is the judgment check's question.

**If you are one person,** you are the closer for everything, including your own mistakes
and the agent's. There is nobody independent to hand it to, so do not pretend there is: set
`"independent_closer": false`, and each closure says `"independent": false` with a short
`independence_note` ("sole accountable person; no independent closer"). That is a complete,
honest record. For a high-severity event, consider asking an outside adviser to read the
closed record and note it in the closure's evidence.

**Say it in your policy too.** Whatever document is your incident or security policy should
name the register's location, who may close an event, that an agent never does, and where
the logs events are investigated from are kept and for how long. The judgment check asks
this, because a register nobody's policy points to is one the next person won't know to
use. The Foundation's own is [SECURITY.md](SECURITY.md).

**Closing means evidence, not a status change.** A closure lists what was done, the
evidence (files in the repository, or https links to the ticket, log extract or re-run),
and in `verified` what that evidence shows. Files must be committed and unchanged since,
so commit an export or log extract before you cite it. "Fixed" is not a closure. An empty register is
a statement that nothing happened since `reviewed_at`; keep that date current (31 days at
most), because it is what the statement rests on.

### When a deterministic check cannot run where you assess

A test that could not execute leaves the question open — but if you performed it
*somewhere else*, say so. An attestation can answer a deterministic check, and
`out_of_band` records the circumstances (template:
[`examples/attestation-out-of-band.example.json`](examples/attestation-out-of-band.example.json)):

```json
"out_of_band": {
  "reason": "The CI runner has no outbound egress, so the check cannot reach the endpoints.",
  "collected_at": "2026-12-11T09:14:00Z",
  "collected_from": "ops-workstation-04, corporate network",
  "procedure": "echo | openssl s_client -connect www.example.com:443 -tls1_2",
  "output_digest": "<sha256 of the captured output>"
}
```

The report then reads *"Examine — the test could not run here (reason), and was performed
out of band: evidence collected &lt;time&gt; from &lt;host&gt;"*, with the procedure printed
so a reviewer can repeat it. The result is recorded as **Examine**, never as **Test**, and
the check's own output saying why it could not run stays in the record. It is still an
assertion: it rests on the named person having run it, and on the stated conditions still
holding. Write the real command.

### When your infrastructure is built by scripts

Three checks look at infrastructure: `chk-iac-present`, `chk-least-functionality` and
`chk-encryption-at-rest`. They read only declarative files: Terraform, CloudFormation,
Kubernetes manifests (under `k8s/` or named `*deployment.yaml`), Compose files, Dockerfiles
and the like; `chk-encryption-at-rest` reads `.tf`, YAML and JSON files for a declared
datastore. `chk-iac-present` also accepts a CI workflow that deploys. None of them reads a
shell or CLI script, so servers built by reviewed scripts are invisible to them. What you
see depends on what else the repository holds:

- **No declarative files at all:** the checks come back **inconclusive**. That is correct:
  nothing in the repository states the resulting configuration in a form a check can test.
- **Some declarative files beside the scripts:** `chk-iac-present` can **pass** on a
  Dockerfile or on a workflow that runs the scripts, and `chk-least-functionality` can pass
  on a Dockerfile, on those files alone. A pass then says nothing about what the scripts
  set — a script that opens port 22 to the world is not read. (`chk-encryption-at-rest`
  passes only on a declared datastore, so it usually stays inconclusive.)

Either way, when scripts build the servers, give evidence for those controls another way,
whatever the checks say:

- **An implementation statement plus an attestation.** Say in the control's statement that
  the scripts in a named folder build the infrastructure, how a change to them is reviewed,
  and what they set (open ports, encryption, logging). Answer the check with an attestation
  that cites the scripts and the review. Where the check is inconclusive, the record then
  reads **Examine**. Where it passed, the validator records the pass and does not read the
  attestation, so the statement must say plainly that the pass covers only the declarative
  files, and the export below is what an assessor should look at for the rest.
- **The deployed state, exported.** Most platforms can export what is actually running —
  for example AWS Config, `aws ec2 describe-security-groups`, `gcloud ... describe` or
  `az ... show`. Commit a dated export under `evidence/` and cite it from the attestation, or
  record it with `out_of_band` (above) if it was collected elsewhere. This is stronger than
  the scripts alone: it shows what is there, not what was meant to be there. **Scrub it
  first:** exports can carry environment variables, user data and keys, and the secret
  checks do not search `evidence/`.

Moving to a declarative tool later turns these back into tests, with no change on
Baseline's side.

## 4b. Evidence a person vouches for: the locker

Many judgment checks need evidence: a screenshot of a console setting, an export, a signed record. Put it in the
evidence locker and cite it from the attestation, so the answer is tied to that exact file:

```
python3 baseline/tools/evidence_add.py org-2fa.png --check chk-mfa-enforced \
    --shows "The organization requires two-factor sign-in for every member" --expires-days 90 --added-by human
```

Whoever runs the tool says which they are: `--added-by human`, or `--added-by agent --by NAME` for an AI agent, named
as your AI inventory lists it. It is never assumed. Up to 0.34.0 the tool wrote "human" whoever ran it, so check the
`added_by` of anything an agent added with an earlier release.

The tool copies the file to `evidence/artifacts/`, removes hidden metadata from PNG and JPEG pictures (where and on
what device they were taken), refuses text that holds a credential, and lists the piece in
`evidence/artifacts/manifest.json` with what it shows, who added it, when it stops counting and the SHA-256 of its
bytes. Cite it in the attestation's evidence as `{"artifact": "EV-001"}`. From then on a "yes" counts only while every
piece it cites is unchanged and current: a piece that is edited, removed or past its date makes the answer
inconclusive until someone answers again (Protocol §3.12). Evidence that should not sit in the repository (a public
one above all) can be listed with `--private "where it is kept"`: only its hash is recorded, and the record says it is
held privately so an assessor can ask to see it.

Prefer stronger evidence where you can. An export read from the system by a tool is harder to fake than a
screenshot, says exactly how it was read, and can be read again. `tools/collect_github.py` is the first collector: it
reads a repository's branch protection, rulesets, secret scanning and push protection, Dependabot settings and the
organization's two-factor requirement from GitHub's API, and adds them to the locker as an export, with each request
and a hash of each answer. A setting the token cannot see is written as such, never guessed.

```
GITHUB_TOKEN=... python3 baseline/tools/collect_github.py --repo OWNER/REPO --org ORG \
    --check chk-branch-protection --check chk-mfa-enforced
```

### If the system runs on AWS

`tools/collect_aws.py` reads the account's own settings: open administrative ports, disks and databases that are not
encrypted, how long logs are kept, IAM users with no second factor, unused keys, activity trails and more. It then holds
them against `evidence/security-settings.json` and says where AWS contradicts what was recorded.

```
python3 baseline/tools/collect_aws.py --expect-account 111122223333 --profile audit \
    --out evidence/aws-readings.json --details ~/private/aws-details.json --compare evidence/security-settings.json
```

- **It only reads.** Every request it can make is in one short list in the file. Give it a role that can read settings and
  nothing else; AWS's `SecurityAudit` policy is made for this. It uses the AWS command-line tool and never handles a credential.
- **`--out` holds counts and yes-or-no answers.** It names no account, person, server, bucket or address. It does say how
  many weak points there are, so do not commit it to a public repository.
- **`--details` names each weak point** for whoever will fix it. It is refused inside a git repository. Keep it private, and
  delete it when the work is done.
- **What it could not see is written as such,** never as "none".
- **It has limits.** It reads IAM users, not people who sign in through IAM Identity Center or another provider. It does not
  read network ACLs. An open port on something with no public IPv4 address, or open only over
  IPv6, is reported (`network.open_groups_to_look_at`) but never fails a check. It can still be a real opening, so look. In
  GovCloud, name the regions with `--region`, `us-gov-west-1` first.

Commit `evidence/aws-readings.json` in a private repository and the settings checks make the same comparison on every
run: a setting AWS contradicts fails. Agreement never passes a setting, because AWS is one part of the system and a person
answers for the whole. Read it again at least every 100 days.

A person still reads each piece and answers the check. An AI may describe what a picture seems to show; it may not
decide.

## 5. Close gaps, then re-run — don't re-audit

Each `fail` is tied to one control and one piece of evidence. Fix it, re-run, and the
same trail updates in minutes. There is no assessment cycle to restart.

To see where you stand at a glance, write a dashboard page from the record:

```
python3 baseline/tools/baseline_dashboard.py artifact.json baseline-dashboard.html --target .
```

It shows how many of the requirements that apply are evidenced as met, waiting on a person's answer or held
back by a failing control, for each standard and in all, and each control's status. Select a control to see every
requirement it serves. It also carries the report an auditor of each standard that applies expects (statements of
applicability, the SOC 2 and HIPAA matrices, the SSP and POA&M, the AI RMF profile, the ISO 9001 evidence map),
written from the same record in the same run: pick one, view it in the page, or save it as HTML or Markdown.
`--target` (and `--management-register`, if yours is not at `evidence/management-system.json`) lets the ISO
clause results be judged from your register; `--no-reports` leaves the reports out.

It is one HTML file that loads nothing from anywhere and makes no network call. Keep it wherever the record is
kept. With the reports it holds what they hold: your implementation statements, evidence ids, owners and the
locations named in your register, so treat it like the record itself. Its percentage is the share evidenced as
met, not a compliance score.
An example is at [`examples/example-dashboard.html`](examples/example-dashboard.html).

### Raise your number five at a time

Most of what keeps a new system's number low is waiting on a person's answer, not on a fix. To see
what to work on next:

```
python3 baseline/tools/baseline_next.py artifact.json
```

It ranks the controls that do not pass yet by how many requirements each would make met, for each
answer or fix it still needs, and prints the next five. For each one it gives every check's question
in plain words, the evidence that would satisfy it, and, for the common written plans, a template in
[`templates/remediation/`](templates/remediation/README.md) to start from. The dashboard shows the
same five.

Work the list a batch at a time:

1. For each check, decide whether the honest answer is yes today. If it is not, fix the system or
   write the plan that makes it so, starting from the template.
2. The accountable person reads the final text of every document and approves it.
3. Only then is the check answered, by that person, citing the approved document (Protocol §3.6).
4. Re-run the validator and the planner, and take the next five.

An AI assistant may do the ranking and the drafting. It may not approve a document or answer a
check, and nothing should be recorded in a person's name before they have approved its final text
(Protocol §3.9). A "no" is a good answer when it is the true one: it becomes a finding with a plan,
which is worth more to an auditor than a "yes" that would not hold.

## 6. Wire it into CI

```yaml
# .github/workflows/baseline.yml
name: baseline
on: [push, pull_request]
jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # full history: evidence files are dated by their last commit
      - run: git clone --depth 1 https://github.com/baseline-foundation/baseline.git /tmp/baseline
      # Pass the last published artifact as --previous so open findings keep their first date.
      - run: python3 /tmp/baseline/tools/baseline-validate.py --target . --previous published/artifact.json --out artifact.json --report report.md
      - uses: actions/upload-artifact@v4
        with:
          name: baseline-artifact
          path: |
            artifact.json
            report.md
```

Two things the recipe gets right, and why. **Full history** (`fetch-depth: 0`): an evidence
file with no date inside it is dated by its last commit, and a shallow clone's only commit
says nothing about when the file changed, so in a shallow clone such a file cannot be dated
and its check is `inconclusive`. Discovery also reads who made the commits, so a shallow clone
hides AI agents' work from it; the report says when the clone was shallow. **The previous record** (`--previous`): a finding keeps the
date it was first opened only if the validator can see the record that opened it; a fresh
CI checkout has no `artifact.json` of its own. Commit the last published artifact in the
repository, where the job can read it: BL-CA-02 accepts only a committed record. The report says which previous record dates came from, or that none did.

## 7. Extend the registry

Add a check: write `checks/chk-<name>.json` against `schema/check.schema.json`, tag it
with the Baseline control ids it evidences, and add the id to those controls in
`catalog/crosswalk.json`. Deterministic checks exit `0` pass, `1` fail, `2`
inconclusive. (Exit `3` is recorded as inconclusive too: a check cannot scope a control
out — that is a justified entry in `baseline-scope.json`.) If your check cannot run, it
must say `inconclusive` — never pass. If its pass rests on an evidence file, declare it in
`evidence.freshness` (Protocol §3.7). If the check can also pass without the file, set
`when_cited` and print `evidence: <path>` when the pass does rest on it.

Checks worth contributing back are the ones that are true for everyone, not the ones
specific to your stack.

Your check runs with the assessed repository as its working directory. `$BASELINE_HOME`
points at the Baseline checkout and `$BASELINE_TARGET` at the repository under
assessment, so a script shipped with Baseline is referenced as
`"$BASELINE_HOME/tools/checks/<name>.sh"`. A command that cannot be found exits 127 and
is reported inconclusive — never a pass.

## 7b. What the report gives an assessor

`report.md` is laid out the way a third-party assessor reads one:

1. scope, boundary, component inventory, and who controlled execution
2. summary of results and coverage per framework
3. control-by-control under Baseline identifiers
4. **the same results pivoted onto each framework's own numbering** — AC-2, CC6.1,
   A.8.24, 164.312(e)(1) — so nobody has to learn our identifiers to find theirs
5. exceptions register with severity, affected references, owner and remediation date
6. evidence index, every item hashed at collection time, plus the test detail
7. a review and sign-off block
8. appendices: the machine-readable OSCAL package, how our statuses map to OSCAL,
   SOC 2 and ISO vocabulary, and the limitations of a point-in-time automated run

An example for a fictional system is published at
[`examples/example-report.md`](examples/example-report.md).

### Outputs for a particular auditor

```bash
python3 baseline/tools/baseline-validate.py --target . --auditor-output iso_27001
```

This writes what an ISO/IEC 27001:2022 auditor expects, beside the report, as Markdown and as
an Excel workbook (`iso_27001-statement-of-applicability.md` and `.xlsx`):

- **Statement of Applicability (clause 6.1.3 d).** It has a row for each of the 93 Annex A
  controls. Each row says whether the control applies, why it is included or excluded, how far
  it is implemented, which Baseline controls and evidence stand behind it, and your own
  implementation statements.
  - A control is excluded only for the reason the record gives.
  - A control that applies, but whose Baseline controls you have scoped out, stays applicable
    and shows as not tested here.
  - A control whose applicability waits on one of your answers shows as "decision needed".
- **Risk treatment plan (clause 6.1.3 e).** Your open findings, each with the Annex A
  controls it treats.
- **Management-system clauses 4 to 10.** Each clause gets one result:
  - Met: current evidence, checked.
  - Partial: some evidence, with the gap named.
  - Missing: no evidence in this record.
  - Needs a person: a judgment software cannot make, not yet made.
  - Not applicable: only with your reason, and never for ISO 27001, which allows no clause from
    4 to 10 to be excluded.

  Inconclusive evidence is never Met. A clause only a person can judge, such as leadership
  or management review, is Met only when a person's attested answer is behind it.

These files are drafts for you to adopt. They are generated from the record, so they cannot
disagree with it. They do not certify anything, and Baseline's own wording in them never says "compliant" or
"certified": only an accredited certification body can certify. The justification for including a control is
yours to give from your own risk assessment, which BL-RA-02 asks for. The clause evidence is
recorded once (`catalog/management-system-clauses.json`) and judged separately for each
standard, so that other management-system standards can be added without collecting it
again. An example is at
[`examples/iso_27001-statement-of-applicability.md`](examples/iso_27001-statement-of-applicability.md).
Its workbook is not published, because the site's deploy refuses zip-format files; run the
command above to make your own.

#### ISO/IEC 42001 (AI management)

```bash
python3 baseline/tools/baseline-validate.py --target . --auditor-output iso_42001
```

This writes the same three things for ISO/IEC 42001:2023 as for ISO 27001: a Statement of Applicability for its 38 Annex A controls, the risk treatment plan, and the clauses 4 to 10. The clauses include the AI risk assessment, AI risk treatment and AI system impact assessment (6.1.2 to 6.1.4 and 8.2 to 8.4). Baseline's AI controls (BL-AI-01 to BL-AI-15) are their main evidence. Register items that serve `ai` count for clauses no AI control tests. If your system uses AI only as a development tool, as many do, answer discovery's AI questions in the scope file: they decide which Annex A controls apply.

#### HIPAA Security Rule

```bash
python3 baseline/tools/baseline-validate.py --target . --auditor-output hipaa
```

This writes a safeguard matrix (`hipaa-safeguard-matrix.md` and `.xlsx`). It has a row for each of the Security Rule's 65 standards and implementation specifications, grouped as administrative, physical and technical safeguards, organizational requirements, and policies and documentation. Each row says:
- whether it is a standard, a required specification or an addressable one;
- whether it applies, and why not;
- the controls that meet it, how they were tested, and the result;
- what the rule asks of you. An addressable specification that is not yet implemented has to be assessed: implement it if reasonable and appropriate, or document why not and implement an equivalent measure if that is reasonable and appropriate (45 CFR 164.306(d)(3)).

A second sheet lists the findings that bear on the rule, as input to the risk analysis and risk management the rule requires. That analysis is yours; the matrix is evidence for it, not a substitute. HHS proposed removing the addressable category in January 2025; that rule is not final, so the matrix follows the rule in force. A standard reads no better than its implementation specifications that apply: it is met only with them (164.306(c)). That includes an addressable specification, which is met by implementing it or by documenting why not and implementing an equivalent (164.306(d)(3)). An accepted deviation on an addressable specification is that documented decision. A standard or a required specification cannot be accepted as a risk, so an accepted deviation there reads as not implemented. A specification not tested here counts as not assessed. One waiting on a decision is named on the standard's row, and a standard whose own controls pass then reads "Decision needed". An example is at [`examples/hipaa-safeguard-matrix.md`](examples/hipaa-safeguard-matrix.md). The example system handles no health information, so every row there reads "Does not apply", with the reason.

#### SP 800-53, SP 800-171 and the NIST AI RMF

```bash
python3 baseline/tools/baseline-validate.py --target . --auditor-output nist_800_53 --auditor-output nist_800_171 --auditor-output nist_ai_rmf
```

For SP 800-53 (the moderate baseline, enhancements included) and SP 800-171 Rev. 3, this writes a system security plan summary and a plan of action and milestones as workbook tables. Each requirement shows whether it applies, the implementation status your statements give, the controls that meet it and who is responsible, how it was tested and the result, and its POA&M items. For SP 800-53 the OSCAL package (`--oscal-dir`) is the machine-readable version of the same record.

There is no SPRS score. DoD's assessment methodology scores SP 800-171 Rev. 2, which DoD contracts still require, and Baseline assesses Rev. 3; a Rev. 3 score would not be the one DoD accepts.

For the NIST AI RMF it writes a current profile: for each of the 72 subcategories, whether it applies and how far your AI risk management meets it. Examples are at [`examples/nist_800_53-ssp-and-poam.md`](examples/nist_800_53-ssp-and-poam.md), [`examples/nist_800_171-ssp-and-poam.md`](examples/nist_800_171-ssp-and-poam.md) and [`examples/nist_ai_rmf-profile.md`](examples/nist_ai_rmf-profile.md).

#### SOC 2 (Trust Services Criteria)

```bash
python3 baseline/tools/baseline-validate.py --target . --auditor-output soc2
```

This writes a SOC 2 controls matrix, as Markdown and as a workbook (`soc2-controls-matrix.md` and `.xlsx`). It has a row for each Trust Services Criterion the record decides: the common criteria, then each optional category (availability, confidentiality, processing integrity, privacy). Each row says:
- whether the criterion is in scope, and if not, why;
- which Baseline controls meet it, with your statement of how;
- how each control was tested (a script, or a person's attested answer) and the result;
- the evidence, and the findings that are exceptions to it.

A second sheet lists those exceptions with owners and due dates. A third describes the system, its boundary and components: a starting point for the system description that management prepares and asserts.

The matrix is a readiness view for you and your service auditor. It is not a SOC 2 report and expresses no opinion: only a licensed CPA firm can examine a system and report on it. One record shows one point in time. A Type 2 examination tests how the controls operated across a period, so keep every run's record across it as part of that evidence. The common criteria are part of every SOC 2 examination. Some may not apply to your system, such as physical access where a provider's facilities are carved out, and the matrix then shows the reason. Decide each optional category by answering its question in the scope file, such as `privacy.commitments`. An example is at [`examples/soc2-controls-matrix.md`](examples/soc2-controls-matrix.md).

#### The management-system register, and ISO 9001

List your management system's documents and records once, in `evidence/management-system.json`. The example at
[`examples/management-system.example.json`](examples/management-system.example.json) shows the format, and
[`templates/management-system/`](templates/management-system/) has short templates for the records small
teams most often lack.

Each item says:
- its kind, which matches the kinds in `catalog/management-system-clauses.json`;
- which management systems it serves: quality, security or AI;
- where it is: a committed file, or an https address in whatever tool you keep it in;
- its owner role, the person who approved it (by role) and when;
- its review period;
- for a record, the date of its latest entry.

Baseline checks only that the item is listed (a committed file or a well-formed https address), owned, recorded as approved by a person, and current. Whether it is any good is a person's judgment. Commit the register: nothing in it counts until it is. Two items must not share an id.

```bash
python3 baseline/tools/baseline-validate.py --target . --auditor-output iso_9001
```

This writes an evidence map and gap report for ISO 9001:2026 (`iso_9001-evidence-map.md` and `.xlsx`). It gives one result for every requirement clause from 4 to 10, with the evidence, its dates and owner, how it was checked, the gap and the next step.

Some clauses only a person can judge: whether the policy fits, competence, customer satisfaction, internal audit independence and management review. For those, record the accountable person's yes or no in the register's `judgments`, with `by_role`, `by_kind: "human"` and the date `on`. Until then the result is "Needs a person". Software alone never makes it Met, and a judgment recorded as an AI agent's never counts. Baseline reads what the committed register says; it cannot check who typed it, so keep the register's history and your signatory record honest.

To exclude a requirement, give the accountable person's reason in `not_applicable`, with `by_role`, `by_kind: "human"` and the date `on`. This works only where the standard allows it: design and development if you do none, monitoring and measuring resources, customer property and post-delivery activities where there are none. Supplier control, identification and preservation apply to any service, software included, and cannot be excluded.

The same register feeds `--auditor-output iso_27001`, for clauses no Baseline control tests. `--management-register` reads a register from another path inside the target repository. Wherever it is, it counts only when it is committed and unchanged since the last commit.

The clause numbers follow published summaries of the 2026 edition. Check them against your licensed copy.

### A security overview for each client you host

If you host several clients, each will ask how its own system is protected. Run Baseline once for what they share (for
example, your AWS organization and its shared services) and once for each client's own part (its account, stack or
site). List the records in one file, and write a page for each client:

```bash
python3 baseline/tools/client_overview.py clients.json --out-dir overviews/
```

[`examples/clients.example.json`](examples/clients.example.json) shows the file. Each page says how many safeguards are
in place, partly in place and not yet shown, by area; which systems it covers and when each was checked; the AI used
for that client, the data it sees and what it may do by itself; and what stays with the client. In the AI list, say whose it is
(`client`, the client's id) and when it was last checked (`reviewed_on`).

- **A safeguard counts as in place only when every record behind that client says so.** A gap in the shared platform is
  a gap for every client on it.
- **What is open is counted, but not named,** because which safeguard is missing helps an attacker. The page tells the
  client to ask you.
- **A record belongs to one client.** Give each system's `subject`, as its own scope file has it. No two
  systems may share a subject. A record or AI list put beside the wrong client, or used twice, is refused.
- **It prints what you type.** Use roles rather than people's names, and leave out account numbers.
- **No client is named to another.** The tool looks for every other client's name and id in each page, and writes
  nothing if it finds one, whatever the spacing, punctuation, accents or company ending. A name of under six
  letters is found only as a word of its own. It cannot know a nickname, a project name or a misspelling, so read each page
  before you send it.
- **It says DRAFT until a person approves that exact page.** Each run prints a fingerprint of the page and the files
  behind it; the approval records it. If a record, the AI list or a word changes, the page is a draft again.
- **It is a summary, not a certificate,** and says so.

Keep `clients.json` and the pages private: together they are your client list.

## 8. Claiming a tier

Running this yourself supports the Attested tier and its **Baseline Self-run** mark, and you may use the
single-check mark. Publishing the artifact alongside it is what makes the claim
checkable.

**Certified** requires execution and reporting controlled by someone other than you,
plus assessor sign-off where a standard legally requires it. You cannot self-issue it.
See [`brand/BRAND.md`](brand/BRAND.md).

## 8b. When a check fails for the wrong reason

A credential pattern matching a fixture in a redaction test, a port opened only in a test
harness — a real failure of the check, not a defect in the system. Do not teach the check
to skip test paths: a real key in a test file is still a real leaked key, and that is a
common way credentials escape.

Some values are not credentials at all and the checks already let them through: a regular
expression, a placeholder such as `<your-key>`, a reference such as `${API_KEY}`, and, from
0.8.1, a short hash fingerprint with a length such as `'805309a500/108'` (8 to 12 hex
characters in one case mixing letters and digits, or 10 to 12 digits, then a slash and a
length of up to four digits), the form used to confirm a secret is set without storing it. The flip side: a
password of exactly that shape would not be caught either, so don't use one. If a value
that is plainly not a credential still fails, tell us: it is a defect in the check.

For anything else there are two honest ways out.

**Build the test value at run time,** for example `"AKIA" + "ABCDEFGHIJKLMNOP"`, so no file
holds a credential-shaped string. Baseline does this in its own tests. It is not a way to
hide a key: a real one is never stored split in two, and splitting one would not make it
any less leaked.

**Record a deviation** in `baseline-scope.json`, when the value cannot be built at run time:

```json
"deviations": {
  "chk-ai-keys-not-in-source": [{
    "type": "false-positive",
    "paths": ["src/export-to-git.php"],
    "justification": "Fixtures in the redaction self-test; never issued keys.",
    "declared_by": "Dana Reyes, Head of Security",
    "declared_on": "2026-12-11",
    "expires": "2027-06-11"
  }]
}
```

What that does, and does not do:

- the check still runs, still fails, and its output stays in the evidence index;
- it covers only what it names. For the two secret checks, which list findings as
  `path:line: what`, every finding is matched against the `paths` and `matches`. A path is
  a file, a folder ending in `/`, or a pattern with at least one real folder or file name in
  it: `tests/*.json` (`*` stays within one folder) or `tests/**` (all folders below). A
  match is an exact `path:line` reference such as `src/app.py:42`. If any finding falls
  outside them — a new file tripping the same check, say — the control stays a plain
  exception and report §5.1 lists what is not covered. A bare `*`, a pattern with no name in
  it, or free-text matches are not accepted for these checks. For other checks a deviation
  covers the result as a whole, and you compare it with the raw output. Before 0.8.1 a
  deviation for one file covered every finding of the check;
- the control becomes **an exception with an accepted deviation** — never satisfied;
- `--fail-on fail` stops treating it as a build break, so the check does not get deleted
  out of frustration; `--fail-on any` still reports it;
- the expiry is required and has no default. On expiry it lapses, the finding returns as
  an ordinary exception, and someone looks again;
- the report prints the deviation beside the raw output, because the validator cannot
  verify the justification covers everything the check reported. That comparison is the
  reviewer's, and §5.1 gives them both halves.

## 9. See what changed, then re-run only what moved

```bash
python3 baseline/tools/baseline-diff.py last-run/artifact.json artifact.json --out impact.md
```

The impact report names regressions first, then mapping changes (your evidence did not
change — what it answers to did), then checks whose question changed, then the specific
check ids to re-run. Everything else carries forward with its original citation and date.

## 10. Register, if you want to be checkable

```bash
python3 baseline/tools/registry_entry.py artifact.json --unlisted
```

Run it in a terminal on your own machine, not in CI. It writes `baseline-registry-entry.json`:
your entry (the tier, dates, versions, result counts and your artifact's SHA-256), sealed. It
shows two secrets once, on the terminal, and stores neither:

- the **registry ID** (`blr-u-…`), which you give to whoever should look you up (an auditor,
  an insurer, a customer). They enter it on the Registry page, which opens the entry in their
  browser; then they hash the `artifact.json` you give them and compare. Once your entry is
  published, the ID cannot change or withdraw it. Share it only after that, once you have
  opened your entry on the Registry page yourself: until then, anyone holding the ID could
  send in an entry of their own under it first. Yours would then be refused; the Foundation
  retires that name, and you make a new entry.
- the **owner key** (`blr-k-…`), which you keep. Only it can replace your entry
  (`--unlisted --replaces`, with the new record) or withdraw it (`--withdraw`). Both ask for
  the old owner key on the terminal, never on the command line. The file they write holds a
  withdraw token, so keep it as secret as the key until it is published.

Without the ID, a sealed entry is an opaque blob of fixed size, and nothing in it can be read.
Send the file, and nothing else, to hello@thebaselinefoundation.org. Keep it private until it
is published, and do not commit it to a public repository or fork. The Foundation sees who sent it, adds entries in a monthly batch,
and deletes your email once the entry is published. The public page shows only how many
sealed entries it has received; the Foundation cannot read them, so it vouches for nothing
more.

Two things stay visible. Every published entry stays in the repository's history as the same
opaque blob, even after it is withdrawn. And a replacement removes your old entry in the same
batch that adds the new one, so in a small batch someone reading the history could guess that
the two are linked, though not whose they are.

A full, listed entry (`--id blr-your-system --artifact-url …`, with your artifact hosted
yourself) is still possible, but a full record names your gaps, which helps an attacker too.
An entry is a pointer to evidence, not a certification.

## 11. Keep your copy current

Watch [`CHANGELOG.md`](CHANGELOG.md) or diff `catalog/upstream.json` against your pinned
copy. When an upstream standard moves, the crosswalk's `basis` changes and the controls
you evidenced may map differently — re-run rather than assume.
