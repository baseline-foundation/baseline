# Assessment report — baseline

Baseline Protocol 0.1.2 · crosswalk 0.2.0 (seed) · validator 0.6.1

## 1. Scope and basis of assessment

| | |
|---|---|
| Subject | baseline |
| Boundary | The Baseline Protocol specification, the control crosswalk, the check registry and the reference tooling in this repository, together with the static site published from it. Excludes any system assessed using Baseline, and excludes the hosting account the site is served from. |
| Repository | https://github.com/baseline-foundation/baseline |
| Commit assessed | `24bbc699acdb2d6d0cd59206ef13570248ebb67f` |
| Coverage | point-in-time as at 2026-12-14 |
| Executed by | self-hosted |
| Verification tier | attested |
| Run | 2026-12-14T13:10:27+00:00 → 2026-12-14T13:10:29+00:00 |

**Independence.** Execution and reporting were controlled by the assessed organization. This record supports the Attested tier only and carries no independence claim.

### 1.1 Components in scope

| Component | Type | Description |
|---|---|---|
| specification | documentation | spec/, catalog/ and schema/ — the Protocol, the crosswalk and the record formats. |
| reference-tooling | software | tools/ — the validator, the OSCAL exporter, the impact diff and the check scripts. Runs on the assessed repository from outside it. |
| site | service | The static site at thebaselinefoundation.org, deployed from this tree. |

## 2. Summary of results

| Result | Controls |
|---|---|
| Exception | 6 |
| Undetermined (not tested) | 2 |
| Not applicable | 8 |
| Satisfied | 10 |
| **Total** | **26** |

**6 exception(s)** are listed in §5 with remediation dates.

### 2.1 Coverage by framework

| Framework | References touched | Satisfied | Exceptions | Not tested |
|---|---|---|---|---|
| HIPAA Security Rule, 45 CFR Part 164 Subpart C | 18 | 8 | 7 | 3 |
| ISO/IEC 27001:2022 Annex A | 27 | 10 | 10 | 7 |
| ISO/IEC 42001:2023 Annex A (AI management) | 20 | 7 | 0 | 13 |
| NIST SP 800-171 Rev. 3 | 24 | 11 | 8 | 5 |
| NIST SP 800-53 Rev. 5 | 39 | 11 | 11 | 17 |
| NIST AI Risk Management Framework 1.0 | 22 | 6 | 0 | 16 |
| AICPA Trust Services Criteria (SOC 2) | 22 | 6 | 9 | 7 |

> Coverage is not compliance. These counts describe the control references this assessment reached, not an opinion on the framework as a whole.

## 3. Control-by-control results

Baseline control identifiers. Each framework's own numbering follows in §4.

| Control | Implementation | Result | Method | Evidence |
|---|---|---|---|---|
| **BL-AC-01** — Account lifecycle is managed and evidenced | partial | Satisfied | Examine / Interview | E-001 |
| **BL-AC-02** — Access is enforced by policy, not convention | implemented | Satisfied | Examine / Interview (test not executable) | E-009, E-010 |
| **BL-IA-01** — Multi-factor authentication for privileged and remote access | planned | Exception | Examine / Interview (test not executable) | E-021, E-022 |
| **BL-IA-02** — Secrets are not stored in source | implemented | Satisfied | Test | E-024 |
| **BL-AU-01** — Security-relevant events are logged with sufficient content | implemented | Satisfied | Test | E-008 |
| **BL-AU-02** — Logs are reviewed and anomalies are actioned | planned | Exception | Examine / Interview | E-020 |
| **BL-CM-01** — A baseline configuration exists and is version controlled | implemented | Satisfied | Test | E-017 |
| **BL-CM-02** — Changes are reviewed before they reach production | partial | Exception | Examine / Interview (test not executable) | E-011, E-012 |
| **BL-CM-03** — Least functionality — unused services and ports are off | not-applicable | Not applicable | Test | E-019 |
| **BL-SC-01** — Data in transit is encrypted with current protocols | implemented | Undetermined (not tested) | Test | E-030 |
| **BL-SC-02** — Data at rest is encrypted | implemented | Undetermined (not tested) | Test | E-015 |
| **BL-RA-01** — Dependencies are scanned and known vulnerabilities are tracked | implemented | Satisfied | Test | E-014 |
| **BL-SI-01** — Flaws are remediated within a defined window | partial | Exception | Examine / Interview | E-027 |
| **BL-CP-01** — Backups exist and restoration has been tested | planned | Exception | Examine / Interview | E-028 |
| **BL-IR-01** — An incident response process exists and has been exercised | partial | Exception | Examine / Interview | E-018 |
| **BL-PL-01** — Policy exists, is current, and is approved by an accountable role | implemented | Satisfied | Examine / Interview | E-025 |
| **BL-AI-01** — AI systems and agents are inventoried | not applicable | Not applicable | Test | E-005 |
| **BL-AI-02** — Model, prompt and configuration changes are version controlled | not applicable | Not applicable | Test | E-023, E-026 |
| **BL-AI-03** — AI credentials and service accounts are scoped and owned | implemented | Satisfied | Test | E-006 |
| **BL-AI-04** — Adversarial and red-team testing is performed and recorded | not applicable | Not applicable | Examine / Interview | E-003 |
| **BL-AI-05** — Guardrail decisions are logged and reviewable | not applicable | Not applicable | Test | E-016 |
| **BL-AI-06** — AI suppliers are classified and contracted | not applicable | Not applicable | Examine / Interview | E-007 |
| **BL-AI-07** — Unsanctioned AI use is detected | partial | Satisfied | Examine / Interview | E-029 |
| **BL-AI-08** — AI incident scenarios have been exercised | not applicable | Not applicable | Examine / Interview | E-004 |
| **BL-AI-09** — AI acceptable use is governed and understood | implemented | Satisfied | Examine / Interview | E-002 |
| **BL-AI-10** — Training and fine-tuning data provenance is recorded | not applicable | Not applicable | Test | E-013 |

- `BL-CM-03` excluded: The boundary excludes the hosting account the site is served from, and that account is where this control's subject lives: the services running on the server and the ports it listens on are administered by the hosting provider, not by this project. What is inside the boundary — static files with no server-side execution and tooling with no third-party runtime dependency — has no service surface to reduce. Note what this exclusion does not claim: that the server is minimally configured. Nobody here can see that, and saying so would be asserting something we cannot check.
- `BL-AI-01` excluded: No AI system, model or agent is in scope. The repository publishes a crosswalk covering AI governance controls and a check registry that tests for them; it operates none itself. An inventory of nothing is not evidence of anything.
- `BL-AI-02` excluded: No model, prompt or inference configuration exists in the boundary. The reference tooling is deterministic Python and shell with no model call anywhere in it — deliberately, so that an adopter can read every line that produces their evidence.
- `BL-AI-04` excluded: Adversarial testing presumes a model to test. The tooling has no inference path and no prompt surface; the thing worth attacking here is the crosswalk's correctness, which is handled by review and by the check-defect issue template, not by red-teaming.
- `BL-AI-05` excluded: No guardrail exists because no model output is accepted or refused anywhere in the system. Declaring one to satisfy the control would be inventing a control point that does not exist.
- `BL-AI-06` excluded: No third-party model or AI service is a supplier to this system. GitHub and the hosting provider are suppliers, and they are covered by the supply-chain and availability controls rather than this one.
- `BL-AI-08` excluded: An AI incident scenario presumes an AI system that could have one. BL-IR-01 covers incident response for the system that does exist.
- `BL-AI-10` excluded: No training or fine-tuning data exists. Nothing in the boundary trains, tunes or embeds anything.

### 3.1 Implementation statements

How the system owner says each control is implemented, and who is accountable for it. These are assertions by the organization; §3 records what was independently tested.

**BL-AC-01 — Account lifecycle is managed and evidenced**  
Status: partial · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request)  
The access list is one organization owner, the maintainer, and one installed GitHub App, Claude, through which Claude pushes working branches (AI-USE.md section 1). Reviewed on 2026-12-13, after the app was added; the review at the organization's creation on 2026-12-11 found the owner alone, with no outside collaborators or deploy keys. No recurring review cadence is defined yet; the attestation expires 2027-06-30 to force the next one.

**BL-AC-02 — Access is enforced by policy, not convention**  
Status: implemented · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request)  
Access is decided by GitHub organization membership and repository role, not by convention. The system itself makes no runtime authorization decision: it is a static site and a repository, with no authenticated users of its own.

**BL-IA-01 — Multi-factor authentication for privileged and remote access**  
Status: planned · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request)  
Not implemented. Two-factor authentication is not enabled on the sole account holding push and organization-owner rights. One unprotected credential controls a published specification and the body that owns it. Remediation requires nothing but doing it.

**BL-IA-02 — Secrets are not stored in source**  
Status: implemented · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request) · Components: reference-tooling  
Running Baseline needs no credential. The system holds one of its own: the FTP password the deploy uses. It is stored as a secret in GitHub's production environment, which only main can use, and cPanel limits the account to this site's folder. The deploy passes it to the upload tool through an environment variable, never on the command line. The maintainer entered it in cPanel and GitHub himself; no AI tool has handled it. Operating the system also involves the maintainer's own GitHub, cPanel and registrar logins (BL-IA-01), the GitHub connection he set up through which Claude pushes working branches, and the short-lived token GitHub issues to each workflow run. chk-no-secrets-in-repo tests this control by searching the staged content of every tracked file for private keys, provider tokens and literal values assigned to credential names. Until 0.7.4 it could not fail; it has been rebuilt, is tested against planted secrets and deliberate breakages, and passes. chk-ai-keys-not-in-source also searches for AI provider keys and passes. Exactly what each matches, and what it does not search, is stated in its definition under checks/. Both run on every pull request and every push to main; a failure is reported but does not block a merge by itself. Separately, every deploy refuses to send a bundle that matches its own credential patterns or contains the FTP password; tools/preflight-deploy.py states what those patterns cannot see.

**BL-AU-01 — Security-relevant events are logged with sufficient content**  
Status: implemented · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request) · Components: specification  
GitHub records every push, pull request, workflow run and settings change in the organization audit log. The repository holds no runtime logs of its own because it runs nothing at runtime.

**BL-AU-02 — Logs are reviewed and anomalies are actioned**  
Status: planned · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request)  
Not implemented. GitHub retains an organization audit log and the full Actions history, so the events exist and are reviewable, but no review cadence is defined and none has been performed. BL-AU-01 covers the logs existing; this control covers somebody looking at them, and nobody does.

**BL-CM-01 — A baseline configuration exists and is version controlled**  
Status: implemented · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request) · Components: reference-tooling, specification, site  
The site's build and deployment are declared in this repository. tools/build-site-bundle.sh defines what ships. .github/workflows/deploy.yml publishes it on every push to main, or when started by hand in GitHub. Before writing anything, the self-test, the OSCAL check and a preflight scan must pass; the validator also runs, but its findings are reported, not used to stop the deploy. After writing, it compares every published file byte for byte with the live site, except .htaccess, which is never served. Every deploy since run #3 (12 December 2026) has gone through this workflow; DEPLOY.md keeps a by-hand deploy as a fallback. Set by hand, not declared here: the FTP account and the folder it is limited to (the deploy checks that folder before writing); the production environment's rule that only main may deploy; the deploy secrets, which by design never enter source; and main's branch protection. The environment rule is the real control: the workflow's own main-only conditions only prevent accidents, because a branch runs its own copy of the workflow. The hosting account is outside the boundary.

**BL-CM-02 — Changes are reviewed before they reach production**  
Status: partial · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request) · Components: specification, reference-tooling  
The default branch requires a pull request and a passing self-validation check before anything merges, blocks force pushes and deletion, and applies these rules to administrators. It does NOT require an approving review, because the project has one maintainer and nobody else can supply one. Reported as an exception rather than scoped out: one person can still land a change to a published specification unreviewed. Closing it means recruiting a second maintainer with merge rights.

**BL-CM-03 — Least functionality — unused services and ports are off**  
Status: not-applicable · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request) · Components: reference-tooling, site  
Inside the boundary there is no service surface: the published site is static files with no server-side execution, and the reference tooling is Python standard library and POSIX shell with no third-party runtime dependency. The server's own services and ports are the hosting provider's to administer and sit outside the boundary, which is why this control is scoped out rather than claimed.

**BL-SC-01 — Data in transit is encrypted with current protocols**  
Status: implemented · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request) · Components: site  
thebaselinefoundation.org is served over TLS by the hosting provider, with HTTP redirected to HTTPS. The endpoint is declared in evidence/endpoints.txt and tested on every CI run, which refuses the result if TLS 1.1 completes or if TLS 1.2 does not.

**BL-SC-02 — Data at rest is encrypted**  
Status: implemented · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request) · Components: site  
In scope, and met by inheritance. Everything the system holds at rest is published on purpose: the specification, the crosswalk, the check registry, the tooling and the site. Encryption at rest would protect nothing there. The one non-public value the system holds, the FTP deploy password, is kept for the deploy as a GitHub Actions environment secret. Its protection at rest is GitHub's, not this repository's: GitHub encrypts secrets before they reach it and controls how they are stored afterwards. Every deploy refuses to send a bundle that contains it. The FTP account itself is held by cPanel, inside the hosting account, which is outside the boundary. chk-encryption-at-rest finds no datastore declared in this repository and reports inconclusive, so the control is recorded as not tested: nothing here can verify GitHub's encryption. It is kept in scope rather than excluded because a reasonable assessor could hold that a secret in this repository's own environment is data at rest within the boundary.

**BL-RA-01 — Dependencies are scanned and known vulnerabilities are tracked**  
Status: implemented · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request) · Components: reference-tooling  
Dependabot scans the GitHub Actions workflows weekly; the reference tooling has no third-party runtime dependencies at all, by design, so that an adopter can read every line that produces their evidence.

**BL-SI-01 — Flaws are remediated within a defined window**  
Status: partial · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request)  
Partially implemented. Findings have in practice been remediated the same day — three dependency pull requests and nine reported defects on 2026-12-11 — but no severity scheme or remediation window is written down. Prompt because the maintainer is attentive, which is a habit rather than a control.

**BL-CP-01 — Backups exist and restoration has been tested**  
Status: planned · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request)  
Not implemented. The repository exists on GitHub and in local clones, and the workflow can republish the site from it at any time. But rebuilding on an empty or new host needs a one-time upload by hand and a new FTP account (DEPLOY.md), and that procedure has never been rehearsed. Redundancy is not a tested restore.

**BL-IR-01 — An incident response process exists and has been exercised**  
Status: partial · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request)  
Partially implemented. SECURITY.md sets out how to report a vulnerability and how the project responds, and names a false pass as the most serious defect class. The process has never been exercised, by incident or tabletop, so nobody knows whether it works.

**BL-PL-01 — Policy exists, is current, and is approved by an accountable role**  
Status: implemented · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request)  
Three policies are published, version controlled and approved by the maintainer within their review periods: SECURITY.md, CONTRIBUTING.md and AI-USE.md. No wider information-security policy set exists, which is proportionate to a boundary containing a specification and a static site.

**BL-AI-03 — AI credentials and service accounts are scoped and owned**  
Status: implemented · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request)  
No AI credential exists in the system, because nothing in the boundary calls a model: no file imports a model SDK or calls a model provider's API. chk-ai-keys-not-in-source passes. The tests that plant fake keys build them at run time, so no tracked file holds a key the check matches, and the published examples show only redacted copies. The check has no exception for test files; exactly what it matches, and what it does not search, is stated in its definition. The deviation recorded on 11 December 2026 is withdrawn in 0.7.4.

**BL-AI-07 — Unsanctioned AI use is detected**  
Status: partial · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request)  
AI assistance used to build this project is declared in AI-USE.md section 1 and is therefore known, sanctioned and disclosed rather than shadow. With one person holding commit rights, and the only other access being the AI agent that section declares, this is self-knowledge, not a detection capability, and the attestation expires accordingly.

**BL-AI-09 — AI acceptable use is governed and understood**  
Status: implemented · Responsible role: Maintainer (Name held in the Foundation's signatory record, disclosed on request)  
AI-USE.md version 1.1, approved 2026-12-13, states how AI assistance is used: interactively, as a working agent that commits to branches, and as an independent reviewer. It bars a model from deciding a control result, handling credentials, merging to main, and acting on the hosting account or registrar without the maintainer approving the specific action. It allows statements, attestation wording and exclusion, deviation and boundary text to be drafted with AI assistance, provided the maintainer checks each against the evidence and adopts the final wording, and it states that authorship by a model transfers no responsibility. Everyone in scope has seen it: one person holds commit rights, and the AI agent working through access he grants is bound by it.

### 3.2 Statement and evidence coverage

| | Controls |
|---|---|
| Stated **and** evidenced | BL-AC-01, BL-AC-02, BL-AI-03, BL-AI-07, BL-AI-09, BL-AU-01, BL-AU-02, BL-CM-01, BL-CM-02, BL-CP-01, BL-IA-01, BL-IA-02, BL-IR-01, BL-PL-01, BL-RA-01, BL-SI-01 |
| Stated, not yet evidenced | BL-SC-01, BL-SC-02 |
| Evidenced, no statement | — |
| Neither | — |
| Not applicable | BL-AI-01, BL-AI-02, BL-AI-04, BL-AI-05, BL-AI-06, BL-AI-08, BL-AI-10, BL-CM-03 |

An assertion with no evidence and evidence with no assertion are both incomplete, and they fail differently: the first is unverified, the second is unexplained.

## 4. Results in each framework's own numbering

The same evidence, pivoted onto the reference numbers an assessor works from.

### 4.1 HIPAA Security Rule, 45 CFR Part 164 Subpart C

| Section | Result | Baseline control | Evidence |
|---|---|---|---|
| `164.308(a)(1)(ii)(A)` | Satisfied | BL-RA-01 | E-014 |
| `164.308(a)(1)(ii)(D)` | Exception | BL-AU-02 | E-020 |
| `164.308(a)(3)` | Satisfied | BL-AC-01 | E-001 |
| `164.308(a)(4)` | Satisfied | BL-AC-01 | E-001 |
| `164.308(a)(5)(ii)(B)` | Exception | BL-CM-03, BL-SI-01 | E-019, E-027 |
| `164.308(a)(5)(ii)(D)` | Satisfied | BL-IA-02 | E-024 |
| `164.308(a)(6)(ii)` | Exception | BL-IR-01 | E-018 |
| `164.308(a)(7)(ii)(A)` | Exception | BL-CP-01 | E-028 |
| `164.308(a)(7)(ii)(D)` | Exception | BL-CP-01 | E-028 |
| `164.308(a)(8)` | Exception | BL-CM-01, BL-CM-02 | E-011, E-012, E-017 |
| `164.312(a)(1)` | Satisfied | BL-AC-02 | E-009, E-010 |
| `164.312(a)(2)(iv)` | Undetermined (not tested) | BL-SC-02 | E-015 |
| `164.312(b)` | Satisfied | BL-AU-01 | E-008 |
| `164.312(d)` | Exception | BL-IA-01 | E-021, E-022 |
| `164.312(e)(1)` | Undetermined (not tested) | BL-SC-01 | E-030 |
| `164.312(e)(2)(ii)` | Undetermined (not tested) | BL-SC-01 | E-030 |
| `164.316(a)` | Satisfied | BL-PL-01 | E-025 |
| `164.316(b)(1)` | Satisfied | BL-PL-01 | E-025 |

### 4.2 ISO/IEC 27001:2022 Annex A

| Control | Result | Baseline control | Evidence |
|---|---|---|---|
| `A.5.1` | Satisfied | BL-AI-09, BL-PL-01 | E-002, E-025 |
| `A.5.9` | Not applicable | BL-AI-01 | E-005 |
| `A.5.15` | Satisfied | BL-AC-02 | E-009, E-010 |
| `A.5.16` | Satisfied | BL-AC-01 | E-001 |
| `A.5.17` | Satisfied | BL-AI-03, BL-IA-02 | E-006, E-024 |
| `A.5.18` | Satisfied | BL-AC-01 | E-001 |
| `A.5.19` | Not applicable | BL-AI-06 | E-007 |
| `A.5.21` | Not applicable | BL-AI-06 | E-007 |
| `A.5.24` | Exception | BL-AI-08, BL-IR-01 | E-004, E-018 |
| `A.5.26` | Exception | BL-AI-08, BL-IR-01 | E-004, E-018 |
| `A.5.29` | Exception | BL-CP-01 | E-028 |
| `A.5.34` | Not applicable | BL-AI-10 | E-013 |
| `A.5.37` | Satisfied | BL-PL-01 | E-025 |
| `A.6.3` | Satisfied | BL-AI-09 | E-002 |
| `A.8.2` | Satisfied | BL-AC-02 | E-009, E-010 |
| `A.8.3` | Satisfied | BL-AC-02 | E-009, E-010 |
| `A.8.5` | Exception | BL-IA-01 | E-021, E-022 |
| `A.8.8` | Exception | BL-AI-04, BL-RA-01, BL-SI-01 | E-003, E-014, E-027 |
| `A.8.9` | Satisfied | BL-CM-01 | E-017 |
| `A.8.12` | Not applicable | BL-AI-10 | E-013 |
| `A.8.13` | Exception | BL-CP-01 | E-028 |
| `A.8.15` | Exception | BL-AI-05, BL-AU-01, BL-AU-02 | E-008, E-016, E-020 |
| `A.8.16` | Exception | BL-AI-05, BL-AU-02 | E-016, E-020 |
| `A.8.19` | Not applicable | BL-AI-07, BL-CM-03 | E-019, E-029 |
| `A.8.24` | Undetermined (not tested) | BL-IA-02, BL-SC-01, BL-SC-02 | E-015, E-024, E-030 |
| `A.8.29` | Exception | BL-AI-04, BL-CM-02 | E-003, E-011, E-012 |
| `A.8.32` | Exception | BL-AI-02, BL-CM-02 | E-011, E-012, E-023, E-026 |

### 4.3 ISO/IEC 42001:2023 Annex A (AI management)

| Control | Result | Baseline control | Evidence |
|---|---|---|---|
| `A.2.2` | Satisfied | BL-AI-09 | E-002 |
| `A.2.3` | Satisfied | BL-AI-09 | E-002 |
| `A.3.2` | Satisfied | BL-AI-09 | E-002 |
| `A.4.2` | Not applicable | BL-AI-01 | E-005 |
| `A.4.5` | Satisfied | BL-AI-03 | E-006 |
| `A.4.6` | Satisfied | BL-AI-09 | E-002 |
| `A.6.2.3` | Not applicable | BL-AI-02 | E-023, E-026 |
| `A.6.2.4` | Not applicable | BL-AI-04 | E-003 |
| `A.6.2.5` | Not applicable | BL-AI-02 | E-023, E-026 |
| `A.6.2.6` | Not applicable | BL-AI-02, BL-AI-05, BL-AI-08 | E-004, E-016, E-023, E-026 |
| `A.6.2.7` | Not applicable | BL-AI-01 | E-005 |
| `A.6.2.8` | Not applicable | BL-AI-10 | E-013 |
| `A.7.3` | Not applicable | BL-AI-10 | E-013 |
| `A.7.4` | Not applicable | BL-AI-10 | E-013 |
| `A.7.5` | Not applicable | BL-AI-10 | E-013 |
| `A.8.4` | Not applicable | BL-AI-05, BL-AI-08 | E-004, E-016 |
| `A.9.2` | Satisfied | BL-AI-07 | E-029 |
| `A.9.4` | Satisfied | BL-AI-07 | E-029 |
| `A.10.2` | Not applicable | BL-AI-06 | E-007 |
| `A.10.3` | Not applicable | BL-AI-03, BL-AI-06 | E-006, E-007 |

### 4.4 NIST SP 800-171 Rev. 3

| Requirement | Result | Baseline control | Evidence |
|---|---|---|---|
| `03.01.01` | Satisfied | BL-AC-01 | E-001 |
| `03.01.02` | Satisfied | BL-AC-02 | E-009, E-010 |
| `03.01.05` | Satisfied | BL-AC-02 | E-009, E-010 |
| `03.03.01` | Satisfied | BL-AU-01 | E-008 |
| `03.03.02` | Satisfied | BL-AU-01 | E-008 |
| `03.03.05` | Exception | BL-AU-02 | E-020 |
| `03.04.01` | Satisfied | BL-CM-01 | E-017 |
| `03.04.02` | Satisfied | BL-CM-01 | E-017 |
| `03.04.03` | Exception | BL-CM-02 | E-011, E-012 |
| `03.04.06` | Not applicable | BL-CM-03 | E-019 |
| `03.05.03` | Exception | BL-IA-01 | E-021, E-022 |
| `03.05.07` | Satisfied | BL-IA-02 | E-024 |
| `03.06.01` | Exception | BL-IR-01 | E-018 |
| `03.06.03` | Exception | BL-IR-01 | E-018 |
| `03.08.09` | Exception | BL-CP-01 | E-028 |
| `03.11.02` | Satisfied | BL-RA-01 | E-014 |
| `03.13.08` | Undetermined (not tested) | BL-SC-01 | E-030 |
| `03.13.10` | Undetermined (not tested) | BL-SC-02 | E-015 |
| `03.13.11` | Undetermined (not tested) | BL-SC-01 | E-030 |
| `03.13.16` | Undetermined (not tested) | BL-SC-02 | E-015 |
| `03.14.01` | Exception | BL-SI-01 | E-027 |
| `03.14.06` | Exception | BL-AU-02 | E-020 |
| `03.15.01` | Satisfied | BL-PL-01 | E-025 |
| `03.15.02` | Satisfied | BL-PL-01 | E-025 |

### 4.5 NIST SP 800-53 Rev. 5

| Control | Result | Baseline control | Evidence |
|---|---|---|---|
| `AC-2` | Satisfied | BL-AC-01, BL-AI-03 | E-001, E-006 |
| `AC-3` | Satisfied | BL-AC-02 | E-009, E-010 |
| `AC-6` | Satisfied | BL-AC-02, BL-AI-03 | E-006, E-009, E-010 |
| `AT-2` | Satisfied | BL-AI-09 | E-002 |
| `AU-2` | Not applicable | BL-AI-05, BL-AU-01 | E-008, E-016 |
| `AU-3` | Not applicable | BL-AI-05, BL-AU-01 | E-008, E-016 |
| `AU-6` | Exception | BL-AU-02 | E-020 |
| `CA-8` | Not applicable | BL-AI-04 | E-003 |
| `CM-2` | Satisfied | BL-CM-01 | E-017 |
| `CM-3` | Exception | BL-AI-02, BL-CM-02 | E-011, E-012, E-023, E-026 |
| `CM-4` | Not applicable | BL-AI-02 | E-023, E-026 |
| `CM-6` | Satisfied | BL-CM-01 | E-017 |
| `CM-7` | Not applicable | BL-AI-07, BL-CM-03 | E-019, E-029 |
| `CM-8` | Not applicable | BL-AI-01, BL-AI-07 | E-005, E-029 |
| `CP-9` | Exception | BL-CP-01 | E-028 |
| `CP-10` | Exception | BL-CP-01 | E-028 |
| `IA-2(1)` | Exception | BL-IA-01 | E-021, E-022 |
| `IA-2(2)` | Exception | BL-IA-01 | E-021, E-022 |
| `IA-5` | Satisfied | BL-AI-03, BL-IA-02 | E-006, E-024 |
| `IR-4` | Exception | BL-AI-08, BL-IR-01 | E-004, E-018 |
| `IR-8` | Exception | BL-AI-08, BL-IR-01 | E-004, E-018 |
| `PL-1` | Satisfied | BL-PL-01 | E-025 |
| `PL-4` | Satisfied | BL-AI-09 | E-002 |
| `PM-1` | Satisfied | BL-PL-01 | E-025 |
| `PM-5` | Not applicable | BL-AI-01, BL-AI-10 | E-005, E-013 |
| `RA-5` | Not applicable | BL-AI-04, BL-RA-01 | E-003, E-014 |
| `SA-9` | Not applicable | BL-AI-06 | E-007 |
| `SA-11` | Exception | BL-AI-04, BL-CM-02 | E-003, E-011, E-012 |
| `SA-15` | Satisfied | BL-IA-02 | E-024 |
| `SC-8` | Undetermined (not tested) | BL-SC-01 | E-030 |
| `SC-8(1)` | Undetermined (not tested) | BL-SC-01 | E-030 |
| `SC-12` | Undetermined (not tested) | BL-SC-02 | E-015 |
| `SC-13` | Undetermined (not tested) | BL-SC-01 | E-030 |
| `SC-28` | Undetermined (not tested) | BL-SC-02 | E-015 |
| `SC-28(1)` | Undetermined (not tested) | BL-SC-02 | E-015 |
| `SI-2` | Exception | BL-SI-01 | E-027 |
| `SI-4` | Exception | BL-AI-05, BL-AU-02 | E-016, E-020 |
| `SI-12` | Not applicable | BL-AI-10 | E-013 |
| `SR-3` | Not applicable | BL-AI-06, BL-RA-01 | E-007, E-014 |

### 4.6 NIST AI Risk Management Framework 1.0

| Subcategory | Result | Baseline control | Evidence |
|---|---|---|---|
| `GOVERN 1.1` | Satisfied | BL-AI-09 | E-002 |
| `GOVERN 1.2` | Not applicable | BL-AI-10 | E-013 |
| `GOVERN 1.5` | Satisfied | BL-AI-07 | E-029 |
| `GOVERN 1.6` | Not applicable | BL-AI-01 | E-005 |
| `GOVERN 2.1` | Satisfied | BL-AI-09 | E-002 |
| `GOVERN 2.2` | Satisfied | BL-AI-09 | E-002 |
| `GOVERN 6.1` | Not applicable | BL-AI-03, BL-AI-06 | E-006, E-007 |
| `GOVERN 6.2` | Not applicable | BL-AI-06 | E-007 |
| `MANAGE 2.2` | Not applicable | BL-AI-04 | E-003 |
| `MANAGE 3.1` | Satisfied | BL-AI-03 | E-006 |
| `MANAGE 4.1` | Not applicable | BL-AI-02, BL-AI-05 | E-016, E-023, E-026 |
| `MANAGE 4.3` | Not applicable | BL-AI-08 | E-004 |
| `MAP 1.1` | Not applicable | BL-AI-01 | E-005 |
| `MAP 1.5` | Satisfied | BL-AI-07 | E-029 |
| `MAP 2.1` | Not applicable | BL-AI-01 | E-005 |
| `MAP 2.2` | Not applicable | BL-AI-02 | E-023, E-026 |
| `MAP 2.3` | Not applicable | BL-AI-10 | E-013 |
| `MAP 4.1` | Not applicable | BL-AI-06 | E-007 |
| `MEASURE 2.2` | Not applicable | BL-AI-10 | E-013 |
| `MEASURE 2.6` | Not applicable | BL-AI-05 | E-016 |
| `MEASURE 2.7` | Not applicable | BL-AI-04 | E-003 |
| `MEASURE 3.3` | Not applicable | BL-AI-08 | E-004 |

### 4.7 AICPA Trust Services Criteria (SOC 2)

| Criterion | Result | Baseline control | Evidence |
|---|---|---|---|
| `A1.2` | Exception | BL-CP-01 | E-028 |
| `A1.3` | Exception | BL-CP-01 | E-028 |
| `CC1.1` | Satisfied | BL-AI-09, BL-PL-01 | E-002, E-025 |
| `CC1.4` | Satisfied | BL-AI-09 | E-002 |
| `CC2.2` | Satisfied | BL-AI-09 | E-002 |
| `CC3.2` | Not applicable | BL-AI-01, BL-AI-07, BL-AI-10 | E-005, E-013, E-029 |
| `CC4.1` | Not applicable | BL-AI-04 | E-003 |
| `CC5.3` | Satisfied | BL-PL-01 | E-025 |
| `CC6.1` | Exception | BL-AC-01, BL-AC-02, BL-AI-01, BL-AI-03, BL-IA-01, BL-IA-02 | E-001, E-005, E-006, E-009, E-010, E-021, E-022, E-024 |
| `CC6.2` | Satisfied | BL-AC-01 | E-001 |
| `CC6.3` | Satisfied | BL-AC-01, BL-AC-02, BL-AI-03 | E-001, E-006, E-009, E-010 |
| `CC6.6` | Not applicable | BL-CM-03 | E-019 |
| `CC6.7` | Undetermined (not tested) | BL-SC-01, BL-SC-02 | E-015, E-030 |
| `CC6.8` | Not applicable | BL-AI-07, BL-CM-03 | E-019, E-029 |
| `CC7.1` | Exception | BL-AI-04, BL-RA-01, BL-SI-01 | E-003, E-014, E-027 |
| `CC7.2` | Exception | BL-AI-05, BL-AU-01, BL-AU-02 | E-008, E-016, E-020 |
| `CC7.3` | Exception | BL-AU-02 | E-020 |
| `CC7.4` | Exception | BL-AI-08, BL-IR-01 | E-004, E-018 |
| `CC7.5` | Exception | BL-AI-08, BL-IR-01 | E-004, E-018 |
| `CC8.1` | Exception | BL-AI-02, BL-CM-01, BL-CM-02 | E-011, E-012, E-017, E-023, E-026 |
| `CC9.2` | Not applicable | BL-AI-06 | E-007 |
| `P4.1` | Not applicable | BL-AI-10 | E-013 |

## 5. Exceptions and corrective actions

| Finding | Control | Severity | Condition | Evidence | Owner | Opened | Due |
|---|---|---|---|---|---|---|---|
| **F-001** | BL-IA-01 | high | Multi-factor authentication is enforced for privileged access | E-021, E-022 | Maintainer (Name held in the Foundation's signatory record, disclosed on request) | 2026-12-14 | 2027-01-13 |
| **F-002** | BL-AU-02 | moderate | Security events are reviewed on the stated cadence | E-020 | Maintainer (Name held in the Foundation's signatory record, disclosed on request) | 2026-12-14 | 2027-03-14 |
| **F-003** | BL-CM-02 | high | The default branch requires review before merge | E-011, E-012 | Maintainer (Name held in the Foundation's signatory record, disclosed on request) | 2026-12-14 | 2027-01-13 |
| **F-004** | BL-SI-01 | moderate | Findings are remediated within the defined window | E-027 | Maintainer (Name held in the Foundation's signatory record, disclosed on request) | 2026-12-14 | 2027-03-14 |
| **F-005** | BL-CP-01 | high | A restoration from backup has been tested and evidenced | E-028 | Maintainer (Name held in the Foundation's signatory record, disclosed on request) | 2026-12-14 | 2027-01-13 |
| **F-006** | BL-IR-01 | moderate | The incident response process has been exercised | E-018 | Maintainer (Name held in the Foundation's signatory record, disclosed on request) | 2026-12-14 | 2027-03-14 |

**F-001 — Multi-factor authentication for privileged and remote access**  
Affects HIPAA Security Rule, 45 CFR Part 164 Subpart C: 164.312(d); ISO/IEC 27001:2022 Annex A: A.8.5; NIST SP 800-171 Rev. 3: 03.05.03; NIST SP 800-53 Rev. 5: IA-2(1), IA-2(2); AICPA Trust Services Criteria (SOC 2): CC6.1.  
Remediation due 2027-01-13 (30 days, high severity). Owner: Maintainer (Name held in the Foundation's signatory record, disclosed on request).

**F-002 — Logs are reviewed and anomalies are actioned**  
Affects HIPAA Security Rule, 45 CFR Part 164 Subpart C: 164.308(a)(1)(ii)(D); ISO/IEC 27001:2022 Annex A: A.8.15, A.8.16; NIST SP 800-171 Rev. 3: 03.03.05, 03.14.06; NIST SP 800-53 Rev. 5: AU-6, SI-4; AICPA Trust Services Criteria (SOC 2): CC7.2, CC7.3.  
Remediation due 2027-03-14 (90 days, moderate severity). Owner: Maintainer (Name held in the Foundation's signatory record, disclosed on request).

**F-003 — Changes are reviewed before they reach production**  
Affects HIPAA Security Rule, 45 CFR Part 164 Subpart C: 164.308(a)(8); ISO/IEC 27001:2022 Annex A: A.8.32, A.8.29; NIST SP 800-171 Rev. 3: 03.04.03; NIST SP 800-53 Rev. 5: CM-3, SA-11; AICPA Trust Services Criteria (SOC 2): CC8.1.  
Remediation due 2027-01-13 (30 days, high severity). Owner: Maintainer (Name held in the Foundation's signatory record, disclosed on request).

**F-004 — Flaws are remediated within a defined window**  
Affects HIPAA Security Rule, 45 CFR Part 164 Subpart C: 164.308(a)(5)(ii)(B); ISO/IEC 27001:2022 Annex A: A.8.8; NIST SP 800-171 Rev. 3: 03.14.01; NIST SP 800-53 Rev. 5: SI-2; AICPA Trust Services Criteria (SOC 2): CC7.1.  
Remediation due 2027-03-14 (90 days, moderate severity). Owner: Maintainer (Name held in the Foundation's signatory record, disclosed on request).

**F-005 — Backups exist and restoration has been tested**  
Affects HIPAA Security Rule, 45 CFR Part 164 Subpart C: 164.308(a)(7)(ii)(A), 164.308(a)(7)(ii)(D); ISO/IEC 27001:2022 Annex A: A.8.13, A.5.29; NIST SP 800-171 Rev. 3: 03.08.09; NIST SP 800-53 Rev. 5: CP-9, CP-10; AICPA Trust Services Criteria (SOC 2): A1.2, A1.3.  
Remediation due 2027-01-13 (30 days, high severity). Owner: Maintainer (Name held in the Foundation's signatory record, disclosed on request).

**F-006 — An incident response process exists and has been exercised**  
Affects HIPAA Security Rule, 45 CFR Part 164 Subpart C: 164.308(a)(6)(ii); ISO/IEC 27001:2022 Annex A: A.5.24, A.5.26; NIST SP 800-171 Rev. 3: 03.06.01, 03.06.03; NIST SP 800-53 Rev. 5: IR-4, IR-8; AICPA Trust Services Criteria (SOC 2): CC7.4, CC7.5.  
Remediation due 2027-03-14 (90 days, moderate severity). Owner: Maintainer (Name held in the Foundation's signatory record, disclosed on request).

## 6. Evidence index

Every status above resolves to a row here. Hashes are of the captured content at collection time, so an assessor can confirm nothing was edited afterwards.

| ID | Type | Source | Collected | SHA-256 | Supports |
|---|---|---|---|---|---|
| E-001 | attestation | `attestations/chk-access-review-recorded.json` | 2026-12-14T13:10:27 | `440fe9e194460fca…` | chk-access-review-recorded |
| E-002 | attestation | `attestations/chk-ai-acceptable-use.json` | 2026-12-14T13:10:27 | `c42b93c358221c12…` | chk-ai-acceptable-use |
| E-003 | note | `validator` | 2026-12-14T13:10:27 | `96dbb841d0c00700…` | chk-ai-adversarial-testing |
| E-004 | note | `validator` | 2026-12-14T13:10:27 | `4aa985915b4d37ea…` | chk-ai-incident-exercise |
| E-005 | command-output | `bash tools/checks/ai_inventory_present.sh` | 2026-12-14T13:10:27 | `ed3ed9962702f3c2…` | chk-ai-inventory-present |
| E-006 | command-output | `bash tools/checks/ai_keys_not_in_source.sh` | 2026-12-14T13:10:27 | `5d0323caadef64ab…` | chk-ai-keys-not-in-source |
| E-007 | note | `validator` | 2026-12-14T13:10:27 | `c8d52fdd20dbb752…` | chk-ai-supplier-terms |
| E-008 | command-output | `bash tools/checks/audit_logging_configured.sh` | 2026-12-14T13:10:27 | `ddf8c681cb96d942…` | chk-audit-logging-configured |
| E-009 | command-output | `bash tools/checks/authorization_enforced.sh` | 2026-12-14T13:10:27 | `f488188e467e4503…` | chk-authorization-enforced |
| E-010 | attestation | `attestations/chk-authorization-enforced.json` | 2026-12-14T13:10:27 | `f988987932445fbb…` | chk-authorization-enforced |
| E-011 | command-output | `bash tools/checks/branch_protection.sh` | 2026-12-14T13:10:28 | `b1f0ffa0aa5cb696…` | chk-branch-protection |
| E-012 | attestation | `attestations/chk-branch-protection.json` | 2026-12-14T13:10:28 | `36ad8d8e207ff923…` | chk-branch-protection |
| E-013 | command-output | `bash tools/checks/data_provenance_recorded.sh` | 2026-12-14T13:10:28 | `9f21797d6dac57d5…` | chk-data-provenance-recorded |
| E-014 | command-output | `bash tools/checks/dependency_scan.sh` | 2026-12-14T13:10:28 | `a2c2cbe27228a723…` | chk-dependency-scan |
| E-015 | command-output | `bash tools/checks/encryption_at_rest.sh` | 2026-12-14T13:10:28 | `a92368777bb27542…` | chk-encryption-at-rest |
| E-016 | command-output | `bash tools/checks/guardrail_logging_configure…` | 2026-12-14T13:10:28 | `39dbc28a2edcc47d…` | chk-guardrail-logging-configured |
| E-017 | command-output | `bash tools/checks/iac_present.sh` | 2026-12-14T13:10:28 | `ada0aa0c9ea01e86…` | chk-iac-present |
| E-018 | attestation | `attestations/chk-ir-exercise-evidence.json` | 2026-12-14T13:10:28 | `f2e1b3e749076b1a…` | chk-ir-exercise-evidence |
| E-019 | command-output | `bash tools/checks/least_functionality.sh` | 2026-12-14T13:10:28 | `bd39132f3df26dce…` | chk-least-functionality |
| E-020 | attestation | `attestations/chk-log-review-cadence.json` | 2026-12-14T13:10:28 | `d5fe4336a70d57d9…` | chk-log-review-cadence |
| E-021 | command-output | `bash tools/checks/mfa_enforced.sh` | 2026-12-14T13:10:28 | `8bd3ccf6727ed392…` | chk-mfa-enforced |
| E-022 | attestation | `attestations/chk-mfa-enforced.json` | 2026-12-14T13:10:28 | `4e644d32626fdcfe…` | chk-mfa-enforced |
| E-023 | command-output | `bash tools/checks/model_registry_versioned.sh` | 2026-12-14T13:10:28 | `6a75291060913038…` | chk-model-registry-versioned |
| E-024 | command-output | `bash tools/checks/no_secrets_in_repo.sh` | 2026-12-14T13:10:28 | `a86fde4fde955b35…` | chk-no-secrets-in-repo |
| E-025 | attestation | `attestations/chk-policy-approved.json` | 2026-12-14T13:10:28 | `bcf62993524b5bff…` | chk-policy-approved |
| E-026 | command-output | `bash tools/checks/prompts_version_controlled.sh` | 2026-12-14T13:10:28 | `bb2eea120a72445c…` | chk-prompts-version-controlled |
| E-027 | attestation | `attestations/chk-remediation-sla.json` | 2026-12-14T13:10:28 | `bdb336ea53dc9b6c…` | chk-remediation-sla |
| E-028 | attestation | `attestations/chk-restore-test-evidence.json` | 2026-12-14T13:10:28 | `a7cd861af07d1daa…` | chk-restore-test-evidence |
| E-029 | attestation | `attestations/chk-shadow-ai-detection.json` | 2026-12-14T13:10:28 | `15313be48acc11bc…` | chk-shadow-ai-detection |
| E-030 | command-output | `bash tools/checks/tls_minimum_version.sh` | 2026-12-14T13:10:29 | `0dcede5f624fb269…` | chk-tls-minimum-version |

### 6.1 Test detail

**chk-access-review-recorded** — Access was reviewed within the defined period and the outcome recorded  
Method: Examine / Interview · Controls: BL-AC-01 · Result: pass · Evidence: E-001  
Objective: Within the last review period, did an accountable owner review every account with access to the system boundary, and is the outcome — including revocations — recorded?  
Attested by Maintainer (name held in the Foundation's signatory record, disclosed on request) on 2026-12-13  

Cited: {'description': "Review of the organization's access on 2026-12-13, after Claude's GitHub connection was added: one member, the maintainer, who is the owner; one installed GitHub App, Claude, through which Claude pushes working branches (AI-USE.md section 1).", 'location': "github.com/orgs/baseline-foundation/people; the organization's installed GitHub Apps", 'collected_on': '2026-12-13'}, {'description': 'Review of the complete access list at the creation of the baseline-foundation organization: one owner, no other members, no outside collaborators, no deploy keys on the repository, no stale access to remove.', 'location': 'github.com/orgs/baseline-foundation/people', 'collected_on': '2026-12-11'}

**chk-ai-acceptable-use** — AI acceptable use is published, approved and acknowledged  
Method: Examine / Interview · Controls: BL-AI-09 · Result: pass · Evidence: E-002  
Objective: Is there a current, approved AI acceptable-use policy, and have the people in scope acknowledged it within the review period?  
Attested by Maintainer (name held in the Foundation's signatory record, disclosed on request) on 2026-12-13  

Cited: {'description': 'AI-USE.md version 1.1, approved 2026-12-13 by the maintainer, review period 12 months. States how AI assistance is used (interactively, as a working agent on branches, and as an independent reviewer) and what it may not be used for: deciding a control result, handling credentials, merging to main, or acting on the hosting account or registrar without the maintainer approving the specific action. Statements, attestation wording and exclusion, deviation and boundary text may be drafted with AI assistance, but the maintainer checks and adopts the final wording, and authorship by a model transfers no responsibility.', 'location': 'AI-USE.md', 'collected_on': '2026-12-13'}, {'description': 'Everyone in scope has seen it: commit rights are held by one person, the author and approver of the document, and the AI agent working through access he grants is bound by it.', 'collected_on': '2026-12-13'}

**chk-ai-adversarial-testing** — Adversarial testing has been performed and the findings actioned  
Method: Examine / Interview · Controls: BL-AI-04 · Result: requires-attestation · Evidence: E-003  
Objective: Within the last twelve months, was this system tested adversarially — prompt injection, jailbreak, training-data extraction, tool misuse — and were the findings either fixed or accepted with a recorded reason?  

> no attestation at attestations/chk-ai-adversarial-testing.json

**chk-ai-incident-exercise** — An AI-specific incident scenario has been exercised  
Method: Examine / Interview · Controls: BL-AI-08 · Result: requires-attestation · Evidence: E-004  
Objective: Within the last twelve months, was the incident process exercised against an AI failure — harmful output, model compromise, agent taking an unintended action, provider outage — with lessons assigned?  

> no attestation at attestations/chk-ai-incident-exercise.json

**chk-ai-inventory-present** — An AI system and agent inventory is maintained in source  
Method: Test · Controls: BL-AI-01 · Result: inconclusive · Evidence: E-005  
Objective: A tracked inventory (ai-inventory.json/yaml, or ai/inventory.*) listing each model, agent or AI service with a named owner and purpose.  

```
$ bash "$BASELINE_HOME/tools/checks/ai_inventory_present.sh"  (exit 2)
INCONCLUSIVE: no AI inventory is tracked, and no AI client library is referenced
in source either. Nothing here distinguishes a system that uses no AI from one
that reaches a model over plain HTTP. If nothing in scope uses a model, scope the
control out in baseline-scope.json with a justification; chk-shadow-ai-detection
is the judgment check that asks a human the same question.
```

**chk-ai-keys-not-in-source** — AI provider credentials are not committed to the repository  
Method: Test · Controls: BL-AI-03, BL-IA-02 · Result: pass · Evidence: E-006  
Objective: No AI provider credential in tracked files: an sk- key (OpenAI sk-, sk-proj-, sk-svcacct-; Anthropic sk-ant-; OpenRouter sk-or-) whose body has a letter-and-digit run of five or more; a Google AIza key; or a value assigned to a credential name beginning, in any case or style (OPENAI_API_KEY, openAiApiKey), with OPENAI, ANTHROPIC, CLAUDE, COHERE, MISTRAL, HUGGINGFACE, HF, GEMINI, GOOGLE_AI, GOOGLE_GENAI, GROQ, TOGETHER, REPLICATE, PERPLEXITY, DEEPSEEK, XAI, AZURE_OPENAI, FIREWORKS or VOYAGE. A quoted value assigned to a credential name counts when it is 12 or more characters with no whitespace. In configuration, .env, shell and other non-code files an unquoted value counts too, when nothing but a comment follows it; in source-code files (.py, .js, .ts, .go, .java and similar) an unquoted value is code and does not count. A value does not count when it is made only of letters, is a constant name, a path, a URL, an environment or template reference ($VAR, ${...}, $(...), {{...}}, os.environ, getenv), a format string, lower-case words joined by - _ . # : / with no letter-and-digit run of five or more, or a placeholder (EXAMPLE, PLACEHOLDER, CHANGEME, REDACTED, xxx, your_, <...>, dummy). Not matched: values containing whitespace, names with a further suffix, and other providers' key shapes. Searched: the staged content of every tracked file (so a file deleted or cleaned in the work tree is still searched), read by the check itself, with git's replace objects switched off, so neither .gitattributes nor other repository settings can hide a file. UTF-8 text, and UTF-16 or UTF-32 with a byte-order mark. Not searched: binary files (a NUL byte in the first 8000 bytes), empty and intent-to-add files, submodules, untracked files, history before the current index, and lock, sum, minified and map files, attestations/, evidence/ and declared output paths. Inconclusive when git cannot list or read the files, when a merge is unresolved, or when nothing in scope could be searched. A finding names the file, line and kind, and shows only the first four characters of the value.  

```
$ bash "$BASELINE_HOME/tools/checks/ai_keys_not_in_source.sh"  (exit 0)
PASS: no AI provider credentials in 122 tracked file(s) searched; 20 binary, 1 empty, 15 skipped by rule, 0 submodule(s) not searched
```

**chk-ai-supplier-terms** — AI suppliers are classified and their terms recorded  
Method: Examine / Interview · Controls: BL-AI-06 · Result: requires-attestation · Evidence: E-007  
Objective: For every third-party model or AI service in the inventory, has it been classified as a subservice organization (carved out or included), and do the signed terms state retention and whether your data trains their models?  

> no attestation at attestations/chk-ai-supplier-terms.json

**chk-audit-logging-configured** — Security-relevant events are logged with actor, action, object and time  
Method: Test · Controls: BL-AU-01 · Result: pass · Evidence: E-008  
Objective: A tracked logging configuration emits structured events carrying actor, action, object and timestamp fields.  

```
$ bash "$BASELINE_HOME/tools/checks/audit_logging_configured.sh"  (exit 0)
PASS: structured event fields present (actor/action/time) in:
checks/chk-audit-logging-configured.json
tools/checks/audit_logging_configured.sh
```

**chk-authorization-enforced** — Authorization is enforced in code, not left to convention  
Method: Examine / Interview (test not executable) · Controls: BL-AC-02 · Result: pass · Evidence: E-009, E-010  
Objective: Tracked source contains an authorization layer (policy, middleware, decorator or guard) and at least one test exercising a denial path.  
Attested by Maintainer (name held in the Foundation's signatory record, disclosed on request) on 2026-12-11  
_This test could not be executed here, and no out-of-band collection is recorded. The result below comes from a signed attestation, not from a test — the command output states why the test could not run._  

```
$ bash "$BASELINE_HOME/tools/checks/authorization_enforced.sh"  (exit 2)
INCONCLUSIVE: no policy artifact found, so this check cannot establish that
authorization is enforced rather than merely mentioned.

Authorization calls appear here — a reviewer can confirm in a minute whether these
sit on the request path or are incidental:
  examples/example-artifact.json:368:          "stdout": "INCONCLUSIVE: no policy artifact found, so this check cannot establish that\nauthorization is enforced r
```

Cited: {'description': 'GitHub organization and repository permission model. The baseline-foundation organization has one owner and no other members or outside collaborators; push to the default branch requires org membership with write access, which is granted by role rather than by convention.', 'location': 'github.com/orgs/baseline-foundation/people', 'collected_on': '2026-12-11'}

**chk-branch-protection** — The default branch requires review before merge  
Method: Examine / Interview (test not executable) · Controls: BL-CM-02 · Result: fail · Evidence: E-011, E-012  
Objective: Default branch requires at least one approving review and blocks direct pushes. Reports inconclusive when the host API is unreachable.  
Attested by Maintainer (name held in the Foundation's signatory record, disclosed on request) on 2026-12-12  
_This test could not be executed here, and no out-of-band collection is recorded. The result below comes from a signed attestation, not from a test — the command output states why the test could not run._  

```
$ bash "$BASELINE_HOME/tools/checks/branch_protection.sh"  (exit 2)
INCONCLUSIVE: host API unreachable
```

Cited: {'description': 'Branch protection on main, as configured 2026-12-12: a pull request is required, the `validate` status check must pass, force pushes and deletion are blocked, and these apply to administrators. Required approving reviews: 0.', 'location': 'https://github.com/baseline-foundation/baseline/settings/branches', 'collected_on': '2026-12-12'}

**chk-data-provenance-recorded** — Training and fine-tuning data provenance is recorded  
Method: Test · Controls: BL-AI-10 · Result: inconclusive · Evidence: E-013  
Objective: A tracked provenance record naming each dataset's source, licence or rights basis, and whether it contains personal data.  

```
$ bash "$BASELINE_HOME/tools/checks/data_provenance_recorded.sh"  (exit 2)
INCONCLUSIVE: no training, fine-tuning or dataset artefacts are tracked here.
A system that calls a hosted model, or loads data from outside the repository,
looks exactly like one that uses no data at all. If no data feeds a model in
scope, record that in baseline-scope.json under not_applicable with a
justification — this check cannot make that determination for you.
```

**chk-dependency-scan** — Dependencies are inventoried and scanned for known vulnerabilities  
Method: Test · Controls: BL-RA-01 · Result: pass · Evidence: E-014  
Objective: A lockfile is tracked and a scan report dated within 30 days exists at evidence/dependency-scan.json.  

```
$ bash "$BASELINE_HOME/tools/checks/dependency_scan.sh"  (exit 0)
PASS: no dependency manifest, no remotely loaded script or stylesheet, no vendored
library and no native project file. Nothing third-party enters this system, so
there is no component inventory to pin and no transitive surface to scan.
```

**chk-encryption-at-rest** — Stored data is declared encrypted  
Method: Test · Controls: BL-SC-02 · Result: inconclusive · Evidence: E-015  
Objective: Every tracked datastore or bucket declaration enables encryption, and none disables it explicitly.  

```
$ bash "$BASELINE_HOME/tools/checks/encryption_at_rest.sh"  (exit 2)
INCONCLUSIVE: no datastore or bucket is declared in the tracked infrastructure.
That is not the same as the system holding no data at rest — a managed database
provisioned outside this repository looks identical from here. If the control
genuinely does not apply, say so in baseline-scope.json under not_applicable with
a justification; if it does, point this check at the infrastructure that declares
the store, or attest to the encryption configuration.
```

**chk-guardrail-logging-configured** — Guardrail and moderation decisions are logged  
Method: Test · Controls: BL-AI-05 · Result: inconclusive · Evidence: E-016  
Objective: A tracked guardrail, filter or moderation path that records its verdict, the input reference and the decision reason.  

```
$ bash "$BASELINE_HOME/tools/checks/guardrail_logging_configured.sh"  (exit 2)
INCONCLUSIVE: no AI client library found in tracked source, so this check has
nothing to inspect. If the system genuinely uses no model or AI service, scope the
control out in baseline-scope.json under not_applicable, with a justification — a
check cannot make that call for you.
```

**chk-iac-present** — Infrastructure and application configuration is declared in source  
Method: Test · Controls: BL-CM-01 · Result: pass · Evidence: E-017  
Objective: At least one tracked declarative configuration file (Terraform, Kubernetes manifest, Compose, Ansible, CloudFormation, Helm), or a tracked GitHub Actions workflow with a push trigger (branch filters are not evaluated) in which an enabled step publishes to a remote target, in a form the check recognises. A deploy tool that is only named, echoed, conditional on anything but a recognised branch or event test, nested in shell logic, or run as a dry run does not count; neither does another CI system's pipeline, nor a file that cannot be read. A deploy the check cannot see is recorded by attestation.  

```
$ bash "$BASELINE_HOME/tools/checks/iac_present.sh"  (exit 0)
PASS: the system's configuration is declared and version controlled:
  .github/workflows/deploy.yml
```

**chk-ir-exercise-evidence** — The incident response process has been exercised  
Method: Examine / Interview · Controls: BL-IR-01 · Result: fail · Evidence: E-018  
Objective: Within the last twelve months, was the incident response process exercised or invoked, and were lessons recorded and assigned?  
Attested by Maintainer (name held in the Foundation's signatory record, disclosed on request) on 2026-12-11  

Cited: {'description': 'SECURITY.md describes how to report a vulnerability and how the project will respond. No incident has occurred and no tabletop exercise has been run against that process in the last twelve months.', 'location': 'SECURITY.md', 'collected_on': '2026-12-11'}

**chk-least-functionality** — No service is exposed to the world by default  
Method: Test · Controls: BL-CM-03 · Result: inconclusive · Evidence: E-019  
Objective: No tracked infrastructure declares 0.0.0.0/0 or ::/0 ingress, and no container image exposes a management port.  

```
$ bash "$BASELINE_HOME/tools/checks/least_functionality.sh"  (exit 2)
INCONCLUSIVE: no infrastructure declarations are tracked here, so there is no
declared service or port surface to inspect. A system provisioned elsewhere and a
system with nothing exposed look identical from here. Point the check at the
repository holding the declarations, attest to the surface, or scope the control
out in baseline-scope.json with a justification.
```

**chk-log-review-cadence** — Security events are reviewed on the stated cadence  
Method: Examine / Interview · Controls: BL-AU-02 · Result: fail · Evidence: E-020  
Objective: Over the last three cadence periods, was the security event review performed on time, and were anomalies either actioned or explicitly dismissed with a reason?  
Attested by Maintainer (name held in the Foundation's signatory record, disclosed on request) on 2026-12-11  

Cited: {'description': 'GitHub retains an organization audit log and the full Actions run history, so the events exist and are reviewable. No cadence for reviewing them is defined, no review has been performed, and no anomaly-handling process exists.', 'location': 'github.com/organizations/baseline-foundation/settings/audit-log', 'collected_on': '2026-12-11'}

**chk-mfa-enforced** — Multi-factor authentication is enforced for privileged access  
Method: Examine / Interview (test not executable) · Controls: BL-IA-01 · Result: fail · Evidence: E-021, E-022  
Objective: The identity provider or code-hosting organization reports MFA required for all members. Inconclusive when the provider cannot be queried.  
Attested by Maintainer (name held in the Foundation's signatory record, disclosed on request) on 2026-12-11  
_This test could not be executed here, and no out-of-band collection is recorded. The result below comes from a signed attestation, not from a test — the command output states why the test could not run._  

```
$ bash "$BASELINE_HOME/tools/checks/mfa_enforced.sh"  (exit 2)
INCONCLUSIVE: no GitHub organization resolved for this repository.

Enforcement lives at the identity provider, not in this repository. If MFA is
required for everyone who can reach the system, record it at
attestations/chk-mfa-enforced.json citing the provider's policy page or export —
it is then reported as an assertion you signed, not as something tested here.
```

Cited: {'description': 'GitHub account security settings for the sole account with push and organization-owner rights; two-factor authentication is not enabled.', 'location': 'github.com/settings/security', 'collected_on': '2026-12-11'}

**chk-model-registry-versioned** — Models are registered with version, data reference and approval  
Method: Test · Controls: BL-AI-02 · Result: inconclusive · Evidence: E-023  
Objective: A tracked model registry where each entry carries a version or pinned model id, a training or evaluation data reference, and an approver.  

```
$ bash "$BASELINE_HOME/tools/checks/model_registry_versioned.sh"  (exit 2)
INCONCLUSIVE: no AI client library is referenced in tracked source, so there is no
model whose version this check could expect to find pinned. If nothing in scope
calls a model, scope the control out in baseline-scope.json with a justification.
```

**chk-no-secrets-in-repo** — No credentials, keys or tokens committed to the repository  
Method: Test · Controls: BL-IA-02 · Result: pass · Evidence: E-024  
Objective: No credential in tracked files: a private key header of any type, in any case (including PKCS#8, OPENSSH, EC, encrypted and PGP); an AWS (AKIA, ASIA), GitHub, Slack or Stripe token; an sk- key (OpenAI, Anthropic, OpenRouter) or Google AIza key; or a value assigned in code, JSON, YAML, INI or .env form to a name whose last word is password, passwd, pwd, passphrase, secret, token, apikey or credential(s), or key after api, secret, private, access, auth, client, master, signing, encryption, app, service, account or license. A quoted value assigned to a credential name counts when it is 12 or more characters with no whitespace. In configuration, .env, shell and other non-code files an unquoted value counts too, when nothing but a comment follows it; in source-code files (.py, .js, .ts, .go, .java and similar) an unquoted value is code and does not count. A value does not count when it is made only of letters, is a constant name, a path, a URL, an environment or template reference ($VAR, ${...}, $(...), {{...}}, os.environ, getenv), a format string, lower-case words joined by - _ . # : / with no letter-and-digit run of five or more, or a placeholder (EXAMPLE, PLACEHOLDER, CHANGEME, REDACTED, xxx, your_, <...>, dummy). Not matched: values containing whitespace, names with a further suffix (DB_PASSWORD_PROD), credentials inside URLs, and other providers' token shapes. Searched: the staged content of every tracked file (so a file deleted or cleaned in the work tree is still searched), read by the check itself, with git's replace objects switched off, so neither .gitattributes nor other repository settings can hide a file. UTF-8 text, and UTF-16 or UTF-32 with a byte-order mark. Not searched: binary files (a NUL byte in the first 8000 bytes), empty and intent-to-add files, submodules, untracked files, history before the current index, and lock, sum, minified and map files, attestations/, evidence/ and declared output paths. Inconclusive when git cannot list or read the files, when a merge is unresolved, or when nothing in scope could be searched. A finding names the file, line and kind, and shows only the first four characters of the value.  

```
$ bash "$BASELINE_HOME/tools/checks/no_secrets_in_repo.sh"  (exit 0)
PASS: no candidate secrets in 122 tracked file(s) searched; 20 binary, 1 empty, 15 skipped by rule, 0 submodule(s) not searched
```

**chk-policy-approved** — Policy is current and approved by the accountable role  
Method: Examine / Interview · Controls: BL-PL-01 · Result: pass · Evidence: E-025  
Objective: Is each policy in scope within its review period and approved by the named accountable role — and for generated policy, did that role review the generated text rather than only the request to generate it?  
Attested by Maintainer (name held in the Foundation's signatory record, disclosed on request) on 2026-12-13  

Cited: {'description': "SECURITY.md — vulnerability reporting and the project's position that a false pass is its most serious defect class. Current, in version control, approved by the maintainer.", 'location': 'SECURITY.md', 'collected_on': '2026-12-11'}, {'description': 'CONTRIBUTING.md — how changes are proposed and what a crosswalk correction must carry.', 'location': 'CONTRIBUTING.md', 'collected_on': '2026-12-11'}, {'description': 'AI-USE.md version 1.1 — AI acceptable use, approved 2026-12-13, review period 12 months. Drafted with AI assistance; the maintainer read and approved the final text of version 1.1, not only the request to draft it.', 'location': 'AI-USE.md', 'collected_on': '2026-12-13'}

**chk-prompts-version-controlled** — System prompts and AI configuration are version controlled  
Method: Test · Controls: BL-AI-02 · Result: inconclusive · Evidence: E-026  
Objective: Prompts and model parameters live in tracked files rather than being assembled from untracked configuration at runtime.  

```
$ bash "$BASELINE_HOME/tools/checks/prompts_version_controlled.sh"  (exit 2)
INCONCLUSIVE: no AI client library found in tracked source, so there is no prompt
to find. Scope the control out in baseline-scope.json if the system uses no model.
```

**chk-remediation-sla** — Findings are remediated within the defined window  
Method: Examine / Interview · Controls: BL-SI-01 · Result: fail · Evidence: E-027  
Objective: For findings opened in the last period, were severities assigned and deadlines met — and where missed, is there a recorded, time-bounded exception approved by an accountable role?  
Attested by Maintainer (name held in the Foundation's signatory record, disclosed on request) on 2026-12-11  

Cited: {'description': 'Three Dependabot pull requests opened and merged the same day, 2026-12-11, closing a Node 20 deprecation across three actions.', 'location': 'github.com/baseline-foundation/baseline/pulls?q=is:pr+is:merged', 'collected_on': '2026-12-11'}, {'description': 'Nine defects reported from the first external run were fixed and released as 0.4.0 the same day.', 'location': 'CHANGELOG.md', 'collected_on': '2026-12-11'}

**chk-restore-test-evidence** — A restoration from backup has been tested and evidenced  
Method: Examine / Interview · Controls: BL-CP-01 · Result: fail · Evidence: E-028  
Objective: Within the last twelve months, was data restored from backup into a usable state, and does the record show what was restored, by whom, and how success was confirmed?  
Attested by Maintainer (name held in the Foundation's signatory record, disclosed on request) on 2026-12-13  

Cited: {'description': 'No restore has been performed or verified. The repository exists on GitHub and in local clones, which is redundancy, not a tested recovery: nobody has rebuilt the published site or the repository from a backup and confirmed the result works.', 'collected_on': '2026-12-11'}

**chk-shadow-ai-detection** — Unsanctioned AI use is actively looked for  
Method: Examine / Interview · Controls: BL-AI-07 · Result: pass · Evidence: E-029  
Objective: In the last period, did someone actively look for AI tools in use outside the inventory — egress, SSO, expense or endpoint signals — and was anything found reconciled?  
Attested by Maintainer (name held in the Foundation's signatory record, disclosed on request) on 2026-12-13  

Cited: {'description': "AI-USE.md version 1.1 section 1 declares the AI assistance used to build this project — Anthropic's Claude, used interactively by the maintainer, as a working agent on branches, and as an independent reviewer. The use is known, disclosed and sanctioned, which is the opposite of shadow.", 'location': 'AI-USE.md', 'collected_on': '2026-12-13'}, {'description': 'Complete list of people with commit rights: one, the maintainer, who is the person making this attestation.', 'location': 'github.com/orgs/baseline-foundation/people', 'collected_on': '2026-12-13'}

**chk-tls-minimum-version** — External interfaces negotiate TLS 1.2 or higher  
Method: Test · Controls: BL-SC-01 · Result: inconclusive · Evidence: E-030  
Objective: Every host in evidence/endpoints.txt refuses TLS 1.0/1.1 and completes a TLS 1.2+ handshake.  

```
$ bash "$BASELINE_HOME/tools/checks/tls_minimum_version.sh"  (exit 2)
INCONCLUSIVE: thebaselinefoundation.org could not be reached from this workspace — no TLS conclusion
  (network egress may be restricted here; run this check from a host that can
   reach the endpoint, or record the result by attestation)
INCONCLUSIVE: no endpoint could be tested (1 unreachable or unprobeable)
```

## 7. Review and sign-off

| | |
|---|---|
| Reviewed by | _________________________ |
| Role | _________________________ |
| Credential / licence | _________________________ |
| Date | _____________ |

Signing confirms the reviewer examined the evidence index in §6 and agrees the results in §3 follow from it. It is not an opinion on compliance with any framework.

## Appendix A. Result vocabulary

| This report | OSCAL / SAR | SOC 2 | ISO 27001 |
|---|---|---|---|
| Satisfied | satisfied | No exceptions noted | Conforming |
| Exception | other than satisfied | Exception noted | Nonconformity |
| Exception — deviation accepted | other than satisfied (deviation approved) | Exception noted, accepted by management | Nonconformity with accepted justification |
| Partially satisfied | other than satisfied | Exception noted | Minor nonconformity |
| Undetermined (not tested) | not assessed | Test not performed | Not assessed |
| Awaiting attestation | not assessed | Management assertion outstanding | Evidence outstanding |
| No check defined | not assessed | Not covered by this engagement | Outside current scope of testing |
| Not applicable | not applicable | Not applicable | Excluded in SoA, justified |

*Not applicable* requires a written justification in `baseline-scope.json`, recorded in §3. **A check cannot make a control not applicable.** A check that finds nothing to inspect cannot tell the difference between a control that does not apply and a system it could not read, so it reports *undetermined*. *No check defined* means the Baseline registry has no test for that control yet — a gap in the tooling, not a finding against the system. The three are never merged.

## Appendix B. Limitations

- Per-standard results describe control coverage evidenced by this run. They are not a statement of compliance with any standard, and the crosswalk they rest on is marked 'seed'.
- Coverage is **point-in-time**. A point-in-time record says nothing about the period before or after it; period-of-coverage reporting requires a run history.
- Automated tests establish the state of code and configuration at the commit named in §1. They do not establish operating effectiveness over time, which requires sampling across a period.
- Judgment items were decided by the named attester, not by this program. Their sufficiency is a matter for the reviewer in §7.
- This is an **Attested** record. Execution and reporting were controlled by the assessed organization and carry no independence claim.
