# Changelog

All notable changes to the Baseline Protocol, crosswalk and reference tooling.
Dates are UTC. Upstream-version drift is recorded here even when nothing else changes.

## [0.7.3] — 2026-12-12

**Three implementation statements in the Foundation's own record said things that were not
true, and one of them had been untrue since it was written.** Found while bringing BL-CM-01
up to date after the first automated deploy.

- **BL-CM-02** said the self-validation check must pass before a change can land and that
  the rules were enforced for administrators. Branch protection on `main` enforced neither:
  it blocked force pushes and deletion, and nothing else. **BL-CM-01** said every change
  lands through a pull request and that a failure blocks the merge — also unenforced.
  The maintainer chose to make the claims true rather than reword them: `main` now requires
  a pull request (no approvals, since there is one maintainer), requires the `validate`
  check to pass, and applies both to administrators.
- **BL-IA-02** said the system holds no credential. Since 0.7.0 it holds one — the deploy's
  FTP password — and the statement now says so, with how it is scoped.
- **BL-CM-01** now describes what it is actually about: the build and deploy are declared in
  source, and the three things still configured by hand (the FTP sub-account, the
  environment's branch rule, the secrets) are named rather than left out.

**BL-CM-02 was reported as "not tested", not as the exception its statement described.**
The branch-protection check needs GitHub's admin API, which the record is not generated
with, so it was inconclusive and nothing stood in for it. The maintainer now attests the
answer — *no*: `main` blocks direct pushes but requires no approving review, because there
is one maintainer — so the record shows BL-CM-02 as the exception the statement says it is.

Foundation record at 0.7.3: 26 controls — 10 satisfied, 6 exceptions, 0 accepted
deviations, 9 not applicable, 1 not tested. BL-CM-01 moved from exception to satisfied (by
the deterministic check, not by attestation); BL-CM-02 moved from not tested to exception.

The maintainer's attestation for `chk-iac-present` changes from *no* to *yes*: its own
closing condition was "declaring the build and deploy", and run #3 of the deploy workflow
did that end to end on 2026-12-12.

**`chk-iac-present` now recognises an lftp reverse mirror as a deploy.** Its rule has always
been that a CI job which demonstrably deploys counts, verified by content; its list of
deploy commands simply did not include lftp, so it reported this repository's deploy as
"none of them deploys anything", which was false. This check was once widened to improve
this project's own score and passed on web server rules (introduced in 0.5.0, reverted in 0.6.0), so the change is held
by a new self-test gate: five fixture repositories — one real deploy and four near-misses
(lftp installed but unused, a mirror in a comment, tests only, `mirror` without lftp). Both
directions were mutation-tested: reverting the detector fails the real deploy; widening it
to "lftp alone" fails two near-misses. The change makes BL-CM-01 satisfied by a
deterministic check rather than by attestation — which is why it is called out here.

Also: the deploy's credential check names the secret to create (`CPANEL_FTP_HOST`), not the
variable it is read into (`FTP_HOST`); and `/VERSION` is served as `text/plain` instead of
downloading, via a `<Files>` rule in `.htaccess`.

## [0.7.2] — 2026-12-12

**An independent review of the deploy before its first real run found two blockers, two
security gaps and two more fail-open paths.** None had published anything — no run has
reached the upload yet — but every one would have, or would have failed only by luck.

Blockers — the deploy could not have worked:

- **`ftps://` is implicit FTPS on port 990, which cPanel does not support.** It is now
  `ftp://` with `ftp:ssl-force true`: explicit AUTH TLS on port 21, still refusing
  plaintext, still encrypting the data channel, still verifying the certificate.
- **The `production` environment already existed, with no branch restriction.** GitHub
  creates an environment automatically the first time a workflow names it, so the 0.7.0
  run made one. The setup instructions said to create it. Both jobs now also refuse any
  ref but `main` themselves, so a manual dispatch from a branch cannot publish that
  branch, whatever the settings page says.

Security:

- **Unpinned PyPI packages ran in the job that held the password.** Validation installs
  compliance-trestle and its dependency tree; any of those runs code on its machine, and
  the FTP password arrived in a later step on the same machine. The workflow is now two
  jobs on two machines. Only the second holds the credential, and it runs nothing from a
  package registry. It rebuilds the bundle and refuses to publish unless the digest
  matches the one the first job approved — confirmed deterministic across builds.
- **Nothing checked the FTP account was pointed at the right directory**, and cPanel's
  default for a new FTP account is a folder under `public_html` — on this hosting account,
  a different live site. The publish job now reads `.well-known/baseline.json` through the
  account and refuses to write unless it names Baseline Foundation and this site.
- No checkout leaves the job token in `.git/config`; `self-validate` declares read-only
  permissions instead of inheriting the repository default.

Fail-open paths, the class this project treats as most serious:

- **Preflight scanned only an allowlist of text extensions.** A credential in a `.php`,
  `.xml` or `.ini` file — anything nobody listed — shipped unread. Demonstrated: the old
  preflight passed a `.php` containing an AWS-key-shaped string. It now scans every file,
  and refuses any file named like a key (`.pem`, `.key`, `.env`, `id_rsa`…) outright.
- **The verifier counted "could not reach it" as "confirmed absent"** for the paths that
  must not be served. A timeout is not evidence a file is gone; it is now a failure.

`tools/selftest_deploy.py` grows from 10 checks to 20, including a fake-site test of the
verifier with a positive control. Gate 10 now checks the shell per job rather than per
file, since one defaults block would otherwise vouch for a second job without one. Every
new check was mutation-tested — eleven deliberate breakages, eleven caught.

Not tested here: the two lftp commands. Installing lftp in the review sandbox was blocked,
so their syntax is checked but not exercised. If either is wrong, the step fails before
anything is written.

## [0.7.1] — 2026-12-12

**0.7.0 said the site deploys itself. On its first run it did not, and the way it failed
was worse than the failure.** The preflight step was written as

```
python3 tools/preflight-deploy.py "$RUNNER_TEMP/site" | tee -a "$GITHUB_OUTPUT"
```

GitHub's implicit shell on Linux is `bash -e`, which does **not** set `pipefail`. In a
pipeline, the step's exit status is the last command's — `tee`'s — which is always 0. So a
preflight that *failed* would have been reported as passed and the upload would have gone
ahead. That is a false pass in the one gate whose entire purpose is to stop a bad bundle
reaching the web root, and a gate that can silently report success is worse than no gate,
because it is trusted.

The run that exposed it failed for an unrelated reason: `tee -a "$GITHUB_OUTPUT"` appended
every line of preflight's output, including the human-readable `preflight ok: 113 files,
tree digest d50ae4fb…`, which is not `KEY=value`, so GitHub rejected the output file. The
preflight itself had passed. Had its output happened to be key-value only, the defect would
have stayed hidden until the first genuinely bad bundle — and then published it.

- **Every job that runs a shell command now names its shell** (`shell: bash` at the job's
  defaults), which gets `bash -eo pipefail`. All three workflows.
- **The preflight step reads its one output deliberately** rather than piping the whole
  stream into `$GITHUB_OUTPUT`, and fails if `BUNDLE_DIGEST` is absent rather than
  publishing with an empty digest in the record.
- **`tools/selftest_deploy.py` gate 10** fails the build if any workflow runs commands
  without naming bash. Checking for the declaration is exact; hunting for unguarded pipes
  by pattern is not.

Nothing was published during the failed run, which is what the design intended: a preflight
failure means nothing was uploaded and the live site is untouched.

## [0.7.0] — 2026-12-12

**The site deploys itself.** A push to `main` publishes thebaselinefoundation.org, with
nobody in the loop — so the gates are the loop. `.github/workflows/deploy.yml` plus
`tools/build-site-bundle.sh`, `tools/preflight-deploy.py` and
`tools/verify-deployment.py`.

The security design matters more than the automation:

- **The credential is a cPanel FTP sub-account scoped to the one document root**, not the
  cPanel account password. That password controls ten domains, their mail and their
  databases; putting it in CI would mean a single leaked secret costs all of that, to
  publish a static site. Scope the claim to what you can defend, applied to our own
  credential.
- **It lives in a GitHub Environment restricted to `main`**, not in repository secrets,
  and the workflow never runs on `pull_request` — the usual way a secret leaves a
  repository.
- **No third-party action touches it.** The upload is lftp over FTPS with
  `ssl-force`, `ssl-protect-data` and `verify-certificate` all on, so a silent downgrade
  to plaintext is a hard failure rather than a quiet one. The password reaches lftp
  through `LFTP_PASSWORD` and never appears in a command line or the process table.
  Actions that do run are pinned to commit SHAs, because a tag can be moved.

**Every workflow's actions are pinned, not just the deploy's.** `actions/checkout`,
`actions/setup-python` and `actions/upload-artifact` now carry full commit SHAs in all
three workflows. Self-validation decides whether this repository's own record is honest,
so an action that changes silently underneath it matters as much as one in the deploy.
`tools/selftest_deploy.py` gate 9 fails the build if any workflow goes back to a movable
tag; Dependabot still proposes the bumps, so the pin moves in a commit someone read.

**`self-validate` no longer runs on a push to every branch.** Work reaches `main`
through a pull request, and the `pull_request` trigger already validates it there, once,
against the finished branch. Running on every push meant a branch assembled over several
commits reported a failure for each half-finished state — which teaches the maintainer to
ignore the mail. A failure should be rare enough to be worth reading.

**Preflight refuses to publish a bundle that is wrong** — anything credential-shaped,
a missing `.htaccess` or entry point, an included `tools/` or `.github/`, disagreeing
version strings. No warning level: a gate that can be ignored is not a gate. A credential
published to a public web root cannot be unpublished, because it has already been fetched.

**The live site is verified after publishing.** Files are fetched back and compared
byte-for-byte with what was sent, media types are checked so a missing `.htaccess` is
caught, and `tools/` is confirmed absent. A deploy that reports success because the upload
did not error has checked the transport, not the result.

**Added — self-test gate 9 proves the gates work.** It plants a credential-shaped string
in a bundle and fails if preflight accepts it; plants `tools/` and fails if preflight
accepts that; and fails if the workflow ever gains a `pull_request` trigger, loses its
SHA pins, asks for write permission or stops verifying. A gate nobody tests is a gate
nobody knows the state of.

**Fixed — the published examples carried unredacted fixture strings.** `examples/example-artifact.json`
and `examples/example-report.md` were generated before redaction existed in 0.4.0 and were
never regenerated, so the live site was serving the raw credential-shaped test fixtures.
Harmless in themselves — invented, never issued — but it is the exact class of thing the
record should not contain, and **the new preflight gate caught it on its first run**,
before it had ever guarded a deploy. Regenerated at validator 0.6.0, with the OSCAL
examples alongside them.

## [0.6.1] — 2026-12-11

**`chk-branch-protection` could not tell "unprotected" from "unreadable".** Reading the
protection settings needs admin scope, which a CI token does not have, so a protected
branch and an unprotected one produced the same failure. The branch object itself is
readable without admin scope and says whether the branch is protected at all, so the check
now distinguishes the two and says what closing it would cost: an admin-scoped token in the
assessment environment is a long-lived credential with rights over the repository, and an
attestation is the better trade.

**`ADOPTING.md` taught the tooling and not the work.** It never mentioned `output_paths`,
`not_applicable` or out-of-band attestations, so an adopter following it would arrive at a
first run full of untested controls with no idea that most of them were scope work rather
than a tooling gap. It now says where the numbers actually move — justified exclusions,
declaring what checks need, answering judgment controls honestly — and warns against the
fourth move, which is widening a check until it passes. Two were widened that way in 0.5.0
and both were false passes.

**Registry schema is 0.2.0, and says so.** The summary shape changed incompatibly in 0.5.0
— seven counts that reconcile, where `not_tested` had folded three outcomes together and
accepted deviations were not counted at all — but `registry_version` stayed at 0.1.0. A
consumer written against the old shape under-reports what was left untested.

**`.well-known/baseline.json` now publishes** the attestation schema, both attestation
examples, `AI-USE.md` and this project's own scope file. They existed and were unreachable
from the machine-readable entry point, which is the only thing an adopter's tooling reads.

## [0.6.0] — 2026-12-11

Protocol 0.1.1 · crosswalk 0.2.0 · validator 0.6.0.

**Two of the fixes in 0.5.0 were themselves false passes, and both were introduced while
improving this project's own score.** That is worth stating plainly rather than burying:
the widening looked like a defensible generalisation at the time, it raised the
Foundation's satisfied count, and nobody would have caught it from the inside. An external
run did, the same day. The Foundation's own record drops from 10 satisfied to 8 as a
result, and the two controls concerned are now undetermined, which is what they always
were.

**Fixed — `chk-iac-present` accepted `.htaccess` as a baseline configuration.** A repository
passed BL-CM-01 on five files of web access rules, which declare what a server permits on a
path and nothing about how the system or the account hosting it is provisioned. Also
reverted: any CI workflow counting as configuration. A pipeline now counts only where it
**demonstrably deploys**, verified by what the file does — `terraform apply`, `kubectl
apply`, `aws s3 sync`, `docker push` and the like — not by living in `.github/workflows/`.
When web server rules are present the check says explicitly that they are not evidence for
this control, and where they might be evidence instead.

**Fixed — `chk-dependency-scan` read "no lockfile" as "no dependencies".** A repository
passed BL-RA-01 while loading five libraries from public CDNs, one pinned to a GitHub
branch, none carrying Subresource Integrity hashes. An absence of a manifest is not an
absence of components — the same mistake the not-applicable rule was written to stop, three
sections further down the same release. Before concluding there is nothing to scan, the
check now looks for remotely loaded scripts and stylesheets, vendored minified libraries,
native project files and submodules, and reports inconclusive with the list and an SRI
count when it finds any. Inconclusive rather than failing, because the detection is
heuristic and a scan may exist outside the repository.

**Fixed — `chk-least-functionality` searched files that could not contain the problem.** It
matched any `.yaml` in the repository, so it would scan a test workflow for world-open
ingress, find none, and pass. All three checks now share one definition of what counts as
an infrastructure declaration, in `tools/checks/_lib.sh`, because they had drifted apart
once already.

**Fixed — `chk-model-registry-versioned` checked evaluation per model, not per use.** An
entry passed while citing evaluation data for one use and `"none recorded"` for another
under the same model. A model evaluated for triage is not thereby evaluated for
summarisation. Each listed use now needs its own evaluation reference.

**Added — `out_of_band` on an attestation.** Where a deterministic check cannot run in the
assessment environment but the test was genuinely performed somewhere else, the attestation
can now record why it could not run, when and where the evidence was collected, the
procedure, and a digest of the captured output. The report then reads *"Examine — the test
could not run here (reason), and was performed out of band: evidence collected
&lt;time&gt; from &lt;host&gt;"* rather than leaving the control undetermined or implying it
was tested in place. It remains an assertion, and the report says so: it rests on the named
person having run it and on the stated conditions still holding.
`examples/attestation-out-of-band.example.json` shows the shape.

## [0.5.0] — 2026-12-11

Protocol 0.1.1 · crosswalk 0.2.0 · validator 0.6.0.

The Foundation's own published record went from 4 satisfied and 19 untested of 26, to
**10 satisfied, 5 exceptions, 1 accepted deviation, 8 justified exclusions and 2
untested**. Nothing was hidden to achieve that. The work was: scoping out what genuinely
does not apply and writing down why, answering the judgment controls honestly, and fixing
two checks that were reporting an absence of files as an absence of configuration.

**Added — `AI-USE.md`.** Baseline publishes ten AI governance controls, so it now declares
its own AI use: this repository is written with AI assistance, the assistance may not
decide a control result, write an implementation statement or justify an exclusion, and
authorship by a model transfers no responsibility. A project that asks others to declare
how they use AI and does not declare its own is asking for a courtesy it will not extend.

**Added — the Foundation's attestations are committed**, not ignored. Ten of them, each
naming a human, a date and what was examined. Four say **no**: multi-factor authentication
is not enabled on the only account that can publish, backups have never been restore-tested,
the incident response process has never been exercised, and no remediation window is
defined. Those are now exceptions with owners and due dates in the record, which is a
better document than one that called them untested. `.gitignore` no longer excludes
`attestations/` or `evidence/endpoints.txt` for this repository, because an attestation
that exists only on a maintainer's laptop is not evidence.

**Fixed — the Registry merged "not applicable" with "not tested".** The Protocol says those
must never be conflated, and the Registry page conflated them, while dropping accepted
deviations from the summary entirely so the counts did not add up to the control total. The
entry now carries seven separate counts, `registry_entry.py` refuses to write an entry whose
arithmetic does not reconcile, and the page explains what each one means and why a record
showing its gaps is more credible than one without.

**Fixed — two checks read an absence of files as a finding.** `chk-iac-present` looked only
for Terraform, Kubernetes and Docker, so a system built and deployed by a pipeline — with
its configuration sitting in `.github/workflows/` all along — was reported as having no
baseline configuration. It now recognises CI pipeline definitions and web server config.
`chk-branch-protection` reported "no approving review required" identically whether
protection was absent or merely incomplete; it now lists what protection exists, and says
plainly that a single maintainer cannot satisfy the control alone.

**Fixed — the OSCAL plan of action carried a field OSCAL does not have.** `responsible-parties`
is not valid on a `poam-item`; the owner now travels as namespaced properties with the role
id and party uuid resolving against metadata. Caught by the validation gate, which is what
it is for.

## [0.4.0] — 2026-12-11

Protocol 0.1.1 · crosswalk 0.2.0 · validator 0.6.0.

Everything here came out of the first run against a real codebase that nobody had tuned
for. The findings were almost all of one kind — a result that looked more definite than
the evidence behind it — which is the failure mode this project exists to prevent, so
they are fixed as defects rather than filed as improvements.

**A check can no longer declare a control not applicable** (Protocol §6.15, conformance
clause 12). Two checks returned NOT APPLICABLE when they found no infrastructure or
dataset files, and the report duly excluded the controls — for a system whose scope file
carried implementation statements for both. A check that finds nothing has established
that it found nothing; a system provisioned elsewhere looks identical from where it
stands. Exit code 3 is retired: the validator records it as inconclusive, with a note
saying where the claim belongs, and the self-test fails any check script that still uses
it. Attestations answering "not applicable" are treated the same way.

**Four checks that passed on a word now parse structure.** They were matching keywords and
reporting the match as evidence: a guardrail check that passed on weather-forecast files
containing "blocked"; a prompt check that passed on status pages containing `system:`; an
authorization check that passed on patch scripts mentioning authorization; a model-registry
check that passed on field *names*, so `"evaluation": "none recorded"` satisfied it.

- `chk-guardrail-logging-configured` reads the `guardrails` block of `ai-inventory.json`,
  requires a control point that exists, an action on violation, and a log sink the control
  point actually references.
- `chk-prompts-version-controlled` requires prompt artifacts — tracked files whose purpose
  is to hold prompt text, or paths the AI inventory declares — and fails on empty ones.
- `chk-model-registry-versioned` parses the registry and rejects placeholder values:
  `none`, `n/a`, `tbd`, `pending`, `not recorded` and the like are absences, not answers.
- `chk-authorization-enforced` passes only on a policy artifact a policy engine evaluates
  (OPA, Casbin, Cerbos, Oso). With keyword matches alone it returns inconclusive **and
  prints them with file and line**, so a reviewer can settle in a minute what a pattern
  cannot settle at all.

**A check that cannot reach something says so.** `chk-tls-minimum-version` tested
reachability first; run without network egress it had been reporting an endpoint that
refuses TLS 1.0/1.1 and completes 1.2/1.3 as a failed handshake. A false fail is the mirror
of a false pass and damages the record the same way. Partial coverage is no longer a pass
either. `chk-mfa-enforced` now detects a personal account rather than returning an
indefinite inconclusive, and says what would close it.

**Added — attestation where a test cannot run** (Protocol §6.16, conformance clause 13).
A deterministic check that comes back inconclusive can be answered by a signed attestation.
The result is recorded as Examine/Interview, never as Test; the check's own output saying
why it could not run stays in the record; and the report says at the point of the result
that it rests on an assertion. This is what makes `chk-mfa-enforced` closable for an
organization whose MFA is enforced at an identity provider no check can query.

**Added — findings carry an owner.** Every finding and every POA&M item now resolves the
`responsible_role` from the scope file through `roles` to a named party, instead of
reporting `Owner: unassigned` beside a scope file that named someone for every control.
The OSCAL POA&M carries it as `responsible-parties` with the party resolved in metadata.

**Added — the record no longer leaks what it reports** (Protocol §6.17, conformance clause
14). A committed `report.md` quotes check output, including the credential-shaped strings a
secret scanner matched, so committing it made the next run fail on the report itself.
Credential-shaped values are now masked wherever check output is reproduced — file and line
survive, the value does not — and `output_paths` in the scope file declares where Baseline's
own output lives so source scanning skips it. Declared exclusions are printed in §1 of every
report: an exclusion the reader cannot see is indistinguishable from a blind spot. Paths are
still never inferred, only declared (§6.14 is unchanged).

**Fixed — `baseline-diff.py` crashed on a deviated artifact.** `SEVERITY_ORDER` predated
`deviation-accepted`, so comparing two artifacts raised `ValueError` part way through. It
now ranks an unknown status at the worst end and labels it as unrecognised, and a new
self-test gate diffs an artifact in every status the validator can emit, plus one it cannot,
so the two files cannot drift apart again.

**Fixed — version strings disagreed.** `VERSION` said 0.1.0 while the changelog said 0.3.1,
which makes an artifact citing a validator version unreproducible by anyone else. A
self-test gate now checks `VERSION`, the newest changelog entry, `.well-known/baseline.json`,
`catalog/crosswalk.json` and the version block in `index.html` against each other.

**Fixed — a copy without executable bits ran no checks at all.** Check commands invoked
their scripts directly, so they needed the executable bit set. Anyone who obtained Baseline
as a zip — or through a filesystem that drops permission bits — got all sixteen
deterministic checks back as inconclusive while the run still printed a tidy summary. That
is the exact failure this project exists to catch, in its own distribution path. Every
command now invokes the interpreter explicitly (`bash "$BASELINE_HOME/tools/checks/…"`),
exit code 126 is reported with the reason rather than as a bare inconclusive, and a
self-test gate rejects any check definition that shells out directly. Verified by stripping
every executable bit from a copy and running it: sixteen of sixteen still execute.

**Added — `schema/attestation.schema.json`.** The example used `"answer": "yes"` with nothing
anywhere stating the allowed answers. There are two, and the schema says why there are not
three.

**Changed — the repository moved** to `baseline-foundation/baseline`, under its own GitHub
organization. A specification published from an individual's account asks a reader to trust a
person; one published from an organization asks them to trust a body that can take
maintainers, outlive its founder and be audited.

## [0.3.1] — 2026-12-11

**Added — deviations.** A check can fail for a reason that is not a defect: a credential
pattern matching a fixture in a redaction self-test, for instance. The answer is neither
to edit the fixture nor to teach the check to skip test paths — a real key in a test file
is still a real leaked key. A `deviations` block in `baseline-scope.json` now records that
a named person accepted a failing result, with a justification, a date and a **required**
expiry.

- The check still runs, still fails, and its evidence stays in the index. A deviation adds
  information; it never removes a result.
- The control becomes `deviation-accepted` — an exception, **never satisfied**. Baseline
  records that a human accepted a finding; it does not decide the finding was wrong.
- Expiry is required with no default, and a lapsed deviation is reported as lapsed rather
  than dropped. An incomplete one is reported and not applied.
- Report §5.1 lists deviations beside the raw check output, because the validator cannot
  verify a justification covers everything the check reported — a limitation now stated in
  the spec and in the report's appendix.
- OSCAL: the risk carries `status: deviation-approved` with a `risk-log` entry recording
  who accepted it and why; the finding stays `not-satisfied`. (`risk` has no `remarks`
  field — found by validation, not by reading.)
- `--fail-on fail` no longer breaks on a deviated exception; `--fail-on any` still does.
- Protocol §6.14 and conformance clause 11. New `schema/scope.schema.json`.
- Self-test gate 8 asserts a deviation can never produce a satisfied control, that the
  check's own result is untouched, that evidence is retained, and that expiry is enforced.
- Validator 0.5.0.

## [0.3.0] — 2026-12-11

Crosswalk 0.2.0. AI governance, the three missing checks, and the pieces the architecture
described but did not serve.

**Added**
- **AI control family** `BL-AI-01` … `BL-AI-10`: AI and agent inventory, model/prompt change
  control, provider credentials, adversarial testing, guardrail logging, supplier
  classification, shadow-AI discovery, AI incident exercises, acceptable use, and training
  data provenance. Six are deterministic.
- **Two new frameworks in the crosswalk**: ISO/IEC 42001:2023 Annex A and the NIST AI RMF,
  alongside the existing SOC 2 common criteria that an examination applies to AI. Eight
  frameworks, 26 controls, 27 checks.
- **Checks for the three controls that had none**: `chk-authorization-enforced`,
  `chk-least-functionality`, `chk-encryption-at-rest`.
- **`tools/baseline-diff.py`** — impact diff between two artifacts: regressions, mapping
  changes, checks whose question changed, and the specific checks to re-run.
- **OSCAL plan-of-action-and-milestones** as a fourth document, derived from the same
  findings so corrective actions are never maintained separately.
- **The Registry** (`/registry/`): entry schema, `tools/registry_entry.py`, a rendered
  index, and the Foundation's own repository as the first entry — exceptions and all.
- **`tools/selftest.sh`** — eight gates, run locally and in CI: JSON, registry/crosswalk
  agreement, check-script syntax, validator against a bare repo and against itself,
  artifact schema, OSCAL structural gate, diff, and registry digests.

**Changed**
- Crosswalk 0.2.0; validator 0.4.0. The hero band now shows all eight frameworks, and the
  site carries an AI assurance section, a Registry, and twelve adoption-kit resources.
- `catalog/upstream.json` tracks fourteen sources: ISO/IEC 42001, ISO/IEC 42006, the NIST
  AI RMF, AICPA TQA 9561 and the EU AI Act join the nine security sources. The five AI
  entries carry `confidence: secondary-source` — they were verified against advisory and
  vendor reporting rather than the standards bodies, and the monthly drift job says so
  rather than implying they were confirmed at the source.
- CI runs the self-test, then the validator, then real OSCAL validation.

## [0.2.0] — 2026-12-11

The output is now a package an assessor can work from directly.

**Added**
- **OSCAL 1.2.3 export** (`--oscal-dir`): system-security-plan, assessment-plan and
  assessment-results. The check registry becomes the plan; the implementation statements
  become the SSP; the run becomes the results, with observations, findings and risks.
  Risks carry the remediation deadline, so a POA&M falls out of the same data.
- **Implementation statements**: `baseline-scope.json` now carries system characteristics,
  named accountable roles, and a statement per control of how it is implemented. Report
  §3.1 renders them and §3.2 reconciles statement against evidence, naming every control
  that has one without the other.
- Protocol §6.12–6.13 (implementation statements, machine-readable export) and two more
  conformance clauses in §9.
- `tools/validate_oscal.py`: reads all three documents through the NIST models, then
  imports them into a scratch trestle workspace and runs the full validator set. CI calls
  the same script on every push, and also fails if the published examples drift from the
  current crosswalk. A missing trestle is a skip, never a pass.
- Published example package under `examples/oscal/`.

**Validated**
- All three documents validate against compliance-trestle 5.2.2 (OSCAL 1.2.1 models) and
  pass `trestle validate -a` with no warnings, across three shapes: a fully populated
  system, a bare repository with nothing evidenced, and this repository itself.

**Fixed during validation** — found by running the real tool, not by reading the spec:
- Empty arrays were emitted for controls with no observations. Every OSCAL array is
  `minItems: 1`, so empty lists are now pruned rather than serialised, and the structural
  gate flags them.
- `import-profile` pointed at NIST's published 800-53 profile, whose own imports use
  `../..` relative hrefs that consuming tools refuse to resolve — any SSP referencing it
  failed to import. It now points at the **resolved** baseline catalog, which is
  self-contained.
- Back-matter resources that nothing referenced were replaced by direct links, removing
  the link-validator warnings.

**Changed**
- A control scoped out as not applicable is carried in OSCAL `exclude-controls` with its
  justification instead of being emitted as a finding with status `satisfied` — OSCAL has
  only satisfied/not-satisfied, and marking an untested control satisfied misstates the
  assessment. Protocol §6.13 now forbids it.
- Finding reasons use the conventional `fail` / `other` tokens, with the precise Baseline
  result carried as a property.
- Validator 0.3.0.

## [0.1.1] — 2026-12-11

Reporting rebuilt so the output is laid out the way a third-party assessor reads one.

**Added**
- Protocol §6.6–6.11: reporting in the assessor's own numbering, distinguishing the six
  reasons a control is not satisfied, the evidence index, the exceptions register,
  vocabulary mapping, and period-of-coverage honesty.
- Report §4 pivots every result onto each framework's own reference numbers.
- Exceptions register with severity, affected references, owner and remediation dates
  (30/90/180 days by severity).
- Evidence index: every item identified, timestamped and SHA-256 hashed at collection.
- `baseline-scope.json`: boundary, component inventory, and justified exclusions
  (`examples/baseline-scope.example.json`).
- Review and sign-off block, independence statement, and a limitations appendix.
- Appendix mapping Baseline results to OSCAL/SAR, SOC 2 and ISO 27001 vocabulary.
- Published example report and artifact for a fictional system under `examples/`.

**Fixed**
- Check commands resolved relative to the assessed repository rather than the Baseline
  checkout, so every deterministic check reported `inconclusive` when run against any
  repository other than Baseline's own. Commands now resolve through `$BASELINE_HOME`,
  and exit 127 is reported as inconclusive rather than silently mis-ranked.

**Changed**
- `not-evidenced` is no longer a single bucket: `no-check-defined` (tooling gap) and
  `not-applicable` (a scoping claim, requiring justification) are now distinct.
- Validator 0.2.0. Artifact schema gains `findings`, `evidence_index`, `assessor`,
  `controls[].status_detail` and `standards[].references`; existing fields unchanged.

## [0.1.0] — 2026-12-07

Initial public release of the adoption kit.

**Added**
- Baseline Protocol v0.1.0 (draft for public comment).
- Seed control crosswalk: 16 Baseline controls mapped to NIST SP 800-53 Rev. 5, NIST SP
  800-171 Rev. 3, ISO/IEC 27001:2022 Annex A, AICPA TSC (SOC 2) common criteria, and the
  HIPAA Security Rule.
- JSON Schemas for checks, artifacts and the crosswalk.
- Check registry: 13 checks (7 deterministic, 6 judgment).
- Reference validator (`tools/baseline-validate.py`), standard library only.
- Verification marks and brand rules.
- `catalog/upstream.json` pinning every upstream standard version, with verification dates.
- Monthly upstream currency check (`.github/workflows/upstream-check.yml`).

**Upstream versions pinned at release**
| Source | Version | Verified |
|---|---|---|
| NIST SP 800-53 | Rev. 5.2.0 | 2026-12-07 |
| OSCAL | 1.2.3 (2026-08-07) | 2026-12-07 |
| NIST OSCAL content | 1.6.0 (2026-10-22) | 2026-12-07 |
| NIST SP 800-171 | Rev. 3 | 2026-12-07 |
| Secure Controls Framework | 2026.3 | 2026-12-07 |
| FedRAMP | 2026 Consolidated Rules (Rev5 / 20x) | 2026-12-07 |
| ISO/IEC 27001 | 2022 (incl. Amd 1:2024) | 2026-12-07 |
| AICPA TSC | 2017 (2022 points of focus) | 2026-12-07 |
| HIPAA Security Rule | 2013 Omnibus; update still proposed | 2026-12-07 |

**Known limitations**
- The crosswalk is `seed`: informative, not assessment-grade. Every mapping needs review
  against the authoritative sources before it is relied on.
- `BL-AC-02`, `BL-CM-03` and `BL-SC-02` have no checks yet and will report `not-evidenced`.
